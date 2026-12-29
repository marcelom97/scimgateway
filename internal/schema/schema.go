// Package schema applies a schema table to a document: it turns a request
// body into a resource of the type, checks a resource against the table,
// and strips what must never leave a store.
//
// It is the schema-driven decoder of the design. Every rule here reads a
// column: the type decides what a value may be, mutability what a client
// may write, required what must be present, returned what may leave. The
// quirk table decides what is tolerated beyond the RFCs.
package schema

import (
	"encoding/json"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Options are fixed for one resource type of one mounted backend.
type Options struct {
	Type   *scim.ResourceType
	Quirks quirk.Set
}

func isURN(key string) bool { return len(key) > 4 && strings.EqualFold(key[:4], "urn:") }

func invalid(format string, args ...any) error {
	return scim.Errorf(scim.ErrInvalidValue, format, args...)
}

// Normalize turns the body of a POST or PUT into a document of the type:
//
//   - names are matched without case and stored as the schema spells them;
//   - a value of the wrong type is invalidValue with its path, except where
//     the quirk table tolerates it (a boolean written as a string);
//   - read-only attributes are dropped (RFC 7644 sections 3.3 and 3.5.1), as
//     is anything the type does not hold;
//   - data under an extension that is not registered is kept as sent, or
//     dropped when the type says DropUnregistered;
//   - schemas is not taken from the client: it is derived from the data.
func Normalize(body map[string]any, o Options) (doc.Doc, error) {
	t := o.Type
	out, core := doc.Doc{}, doc.Doc{}
	for _, key := range slices.Sorted(maps.Keys(body)) { // see put
		v := body[key]
		if doc.Empty(v) {
			continue // null, [] and absent are the same
		}
		if isURN(key) {
			obj, isObject := v.(map[string]any)
			if !isObject {
				return nil, invalid("%s must be an object", key)
			}
			ext := t.SchemaFor(key)
			switch {
			case ext == t.Schema: // core attributes under the core URN
				inner, err := Normalize(obj, o)
				if err != nil {
					return nil, err
				}
				for k, val := range inner {
					core[k] = val
				}
			case ext != nil:
				m, err := o.attrs(obj, ext.Attributes, ext.ID+":")
				if err != nil {
					return nil, err
				}
				if len(m) > 0 {
					put(out, ext.ID, key, m)
				}
			case t.DropUnregistered:
			case o.Quirks.Has(quirk.UnregisteredExtension):
				out[key] = v // kept as sent, untyped
			default:
				return nil, invalid("schema %s is not registered", key)
			}
			continue
		}
		attr, _, ok := t.Lookup("", key, "")
		switch {
		case !ok && o.Quirks.Has(quirk.UnknownAttribute):
			continue
		case !ok:
			return nil, invalid("unknown attribute %s", key)
		case attr.Mutability == scim.ReadOnly || strings.EqualFold(attr.Name, "schemas"):
			continue
		}
		val, err := o.Value(attr, v, attr.Name)
		if list, isList := val.([]any); err == nil && isList && attr.Sub("$ref") != nil {
			val, err = References(attr, list)
		}
		if err != nil {
			return nil, err
		}
		if !doc.Empty(val) {
			put(out, attr.Name, key, val)
		}
	}
	for k, v := range core {
		if _, has := out[k]; !has {
			out[k] = v
		}
	}
	if !o.Quirks.Has(quirk.UnknownSchemaURN) {
		listed, _ := body["schemas"].([]any)
		for _, s := range listed {
			if urn, _ := s.(string); t.SchemaFor(urn) == nil {
				return nil, invalid("schema %v is not registered", s)
			}
		}
	}
	SetSchemas(out, t)
	return out, nil
}

// put stores what a client sent under key. Names compare without case, so a
// body can hold one attribute under several: the schema's own spelling wins,
// and otherwise the first in the order of the text. Go walks a map in a
// different order each time; without a rule so would the outcome.
func put(into map[string]any, name, key string, v any) {
	if _, has := into[name]; !has || key == name {
		into[name] = v
	}
}

// SetSchemas derives schemas from the data a resource holds: the core
// schema, and each extension it has data for.
func SetSchemas(d doc.Doc, t *scim.ResourceType) {
	var extensions []string
	for key, v := range d {
		if isURN(key) && !doc.Empty(v) {
			extensions = append(extensions, key)
		}
	}
	sort.Strings(extensions) // one order, so that two derivations of one resource are equal
	schemas := []any{t.Schema.ID}
	for _, urn := range extensions {
		schemas = append(schemas, urn)
	}
	d["schemas"] = schemas
}

func (o Options) attrs(obj map[string]any, rows []*scim.Attribute, prefix string) (map[string]any, error) {
	out := map[string]any{}
	for _, key := range slices.Sorted(maps.Keys(obj)) {
		v := obj[key]
		if doc.Empty(v) {
			continue
		}
		var row *scim.Attribute
		for _, a := range rows {
			if strings.EqualFold(a.Name, key) {
				row = a
			}
		}
		switch {
		case row == nil && o.Quirks.Has(quirk.UnknownAttribute):
			continue
		case row == nil:
			return nil, invalid("unknown attribute %s%s", prefix, key)
		case row.Mutability == scim.ReadOnly:
			continue
		}
		val, err := o.Value(row, v, prefix+row.Name)
		if err != nil {
			return nil, err
		}
		if !doc.Empty(val) {
			put(out, row.Name, key, val)
		}
	}
	return out, nil
}

// References checks a list that refers to resources, such as the members of a
// group, and returns it with each of them once: what refers to one resource
// is one value, whatever else is said about it. The first stays.
func References(row *scim.Attribute, list []any) ([]any, error) {
	return ChangedReferences(row, list, nil)
}

// ChangedReferences is References for a list that takes the place of was:
// what is stored already is not this request's to answer for.
func ChangedReferences(row *scim.Attribute, list, was []any) ([]any, error) {
	stored := make(map[string]bool, len(was))
	for _, e := range was {
		obj, _ := e.(map[string]any)
		value, _ := obj["value"].(string)
		stored[value] = true
	}
	id := row.Sub("value")
	seen := make(map[string]bool, len(list))
	out := make([]any, 0, len(list))
	for _, e := range list {
		obj, _ := e.(map[string]any)
		value, _ := obj["value"].(string)
		switch {
		case stored[value]:
		case value == "":
			return nil, invalid("a value of %s needs a value: the id of a resource", row.Name)
		case !doc.IsID(value):
			return nil, invalid("%q in %s cannot be the id of a resource", value, row.Name)
		}
		if id != nil && !id.CaseExact {
			value = strings.ToLower(value)
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, e)
		}
	}
	return out, nil
}

// Value checks one attribute value against its row and returns it in the
// form the document holds
func (o Options) Value(row *scim.Attribute, v any, path string) (any, error) {
	if !row.MultiValued {
		return o.single(row, v, path)
	}
	list, isList := v.([]any)
	if !isList {
		return nil, invalid("%s must be an array", path)
	}
	out := make([]any, 0, len(list))
	var primary map[string]any // the last that says so: at most one is (RFC 7643 section 2.4)
	for _, e := range list {
		val, err := o.single(row, e, path)
		if err != nil {
			return nil, err
		}
		if doc.Empty(val) || o.Blank(row, val) {
			continue
		}
		if obj, _ := val.(map[string]any); obj["primary"] == true {
			delete(primary, "primary")
			primary = obj
		}
		out = append(out, val)
	}
	if primary != nil { // one that said nothing else is no value now
		out = slices.DeleteFunc(out, doc.Empty)
	}
	return out, nil
}

// Entries returns the value that a PATCH has for a multi-valued attribute
// without the entries that say nothing (see [quirk.EmptyEntry]): one that has
// no other is an empty list, and a replace with it clears the attribute.
// Every other value is returned as it is.
func (o Options) Entries(row *scim.Attribute, v any) any {
	if !o.dropsBlank(row) {
		return v
	}
	list, isList := v.([]any)
	if !isList {
		if blank(row, v) { // one entry, as a PATCH may send it
			return []any{}
		}
		return v
	}
	// {"value": null} is {} by now
	none := func(entry any) bool { return doc.Empty(entry) || blank(row, entry) }
	if !slices.ContainsFunc(list, none) {
		return v
	}
	return slices.DeleteFunc(slices.Clone(list), none) // the request is read again when a write lost a race
}

// Blank reports whether an entry of a multi-valued attribute, as it is stored,
// says nothing, and so is none. What a client cannot write is not looked at: it
// goes with the rest, as in a PUT.
func (o Options) Blank(row *scim.Attribute, entry any) bool {
	if !o.dropsBlank(row) {
		return false
	}
	_, isObject := entry.(map[string]any)
	return isObject && !contents(row, entry).says
}

func (o Options) dropsBlank(row *scim.Attribute) bool {
	return o.Quirks.Has(quirk.EmptyEntry) && row != nil && row.MultiValued && row.Type == scim.Complex && row.Sub("$ref") == nil
}

// blank reports whether an entry that a client sent says nothing but, perhaps,
// that it is primary. The flag is about the entry, and no entry by itself. One
// that has only names nobody knows is not blank: it asks for nothing.
func blank(row *scim.Attribute, entry any) bool {
	c := contents(row, entry)
	return !c.says && (c.empty || c.flag && !c.other)
}

// has is what an entry has in it
type has struct {
	empty bool // "" or null for something a client can write
	flag  bool // whether it is primary
	other bool // a name that no schema describes, or that a client cannot write
	says  bool // anything else, also what is of the wrong type: the check of types refuses that
}

func contents(row *scim.Attribute, entry any) (c has) {
	obj, isObject := entry.(map[string]any)
	if !isObject {
		return has{says: true}
	}
	for name, v := range obj {
		sub := row.Sub(name)
		text, isText := v.(string)
		_, isFlag := v.(bool)
		switch {
		case sub == nil || sub.Mutability == scim.ReadOnly:
			c.other = true
		case doc.Empty(v), isText && text == "" && (sub.Type == scim.String || sub.Type == scim.Reference || sub.Type == scim.Binary):
			c.empty = true
		case sub.Type == scim.Boolean && strings.EqualFold(name, "primary") && (isFlag || strings.EqualFold(text, "true") || strings.EqualFold(text, "false")):
			c.flag = true
		default:
			c.says = true
		}
	}
	return c
}

func (o Options) single(row *scim.Attribute, v any, path string) (any, error) {
	switch row.Type {
	case scim.Complex:
		if named := o.Named(row, "", v); named != nil {
			v = named
		} else if v != nil {
			return nil, nil
		}
		if !row.MultiValued && row.Sub("value") != nil && o.Quirks.Has(quirk.ValueForComplex) {
			if list, isList := v.([]any); isList && len(list) == 1 {
				v = list[0] // "manager": [{"value": "<id>"}]
			}
			if s, isString := v.(string); isString {
				v = map[string]any{"value": s} // "manager": "<id>", as v1 stored it
			}
		}
		obj, ok := v.(map[string]any)
		if !ok {
			return nil, invalid("%s must be an object", path)
		}
		return o.attrs(obj, row.SubAttributes, path+".")
	case scim.Boolean:
		if b, ok := v.(bool); ok {
			return b, nil
		}
		if s, ok := v.(string); ok && o.Quirks.Has(quirk.StringBoolean) {
			if strings.EqualFold(s, "true") || strings.EqualFold(s, "false") {
				return strings.EqualFold(s, "true"), nil
			}
		}
		return nil, invalid("%s must be true or false", path)
	case scim.Integer:
		if i, ok := v.(int64); ok {
			return i, nil
		}
		return nil, invalid("%s must be an integer", path)
	case scim.Decimal:
		switch v.(type) {
		case int64, json.Number:
			return v, nil
		}
		return nil, invalid("%s must be a number", path)
	}
	s, ok := v.(string)
	if _, isBool := v.(bool); !ok && !isBool && row.Type == scim.String && isURN(path) && o.Quirks.Has(quirk.NumberAsText) {
		s, ok = textOf(v)
	}
	if !ok {
		return nil, invalid("%s must be a string", path)
	}
	if row.Type == scim.DateTime {
		if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
			return nil, invalid("%s must be a date and time (RFC 3339)", path)
		}
	}
	return s, nil
}

// Defaults sets, on a new resource, the attributes that have a default and
// no value. It is where "active is true unless the client says otherwise"
// lives: a column, for every caller, and no code that names User.
func Defaults(d doc.Doc, t *scim.ResourceType) {
	for _, a := range t.Schema.Attributes {
		if _, has := d[a.Name]; !has && a.Default != nil {
			d[a.Name] = a.Default
		}
	}
}

// Validate checks what must hold for every resource the gateway hands to a
// store, whichever request produced it: POST, PUT, the result of a PATCH,
// and each of them in bulk.
//
//   - A required attribute is present and, when it is a string, not blank.
//   - Every value has the type and shape of its row.
//   - A string that must be unique holds no control character (v1.3.0's rule
//     for userName, read from the uniqueness column).
func Validate(d doc.Doc, t *scim.ResourceType) error { return ValidateChange(d, nil, t) }

// ValidateChange is Validate for a resource that replaces a stored one. The
// gateway checks what a request writes, not what a store already holds: a
// value that is the same in prev is not checked for type and shape again.
//
// Without that rule one odd value in a stored extension would refuse every
// later change to that extension, also the change that repairs it. v1 kept
// the enterprise extension as a map and checked nothing in it, so such
// values are in real stores (scim/testdata/v1stored). Required attributes
// are checked whatever prev holds, but for one that is never returned: the
// store may hold it, and an absent one tells it to keep it.
func ValidateChange(d, prev doc.Doc, t *scim.ResourceType) error {
	strict := Options{Type: t, Quirks: quirk.Strict}
	check := func(rows []*scim.Attribute, m, was map[string]any, prefix string) error {
		for _, a := range rows {
			v, has := m[a.Name]
			s, isString := v.(string)
			if a.Required && (!has || doc.Empty(v) || isString && strings.TrimSpace(s) == "") {
				if prev != nil && !has && a.Returned == scim.ReturnedNever {
					continue
				}
				return invalid("attribute %s%s is required", prefix, a.Name)
			}
			if !has || a.Mutability == scim.ReadOnly {
				continue
			}
			if old, had := was[a.Name]; had && doc.Equal(old, v) {
				continue // stored like this before the request; not this request's to answer for
			}
			if _, err := strict.Value(a, v, prefix+a.Name); err != nil {
				return err
			}
			if obj, isObject := v.(map[string]any); isObject && a.Sub("$ref") != nil { // a manager
				old, _ := was[a.Name].(map[string]any)
				if id, _ := obj["value"].(string); id != "" && id != old["value"] && !doc.IsID(id) {
					return invalid("%q in %s%s cannot be the id of a resource", id, prefix, a.Name)
				}
			}
			if isString && a.Uniqueness != scim.UniqueNone && strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				return invalid("attribute %s%s holds a control character", prefix, a.Name)
			}
		}
		return nil
	}
	if err := check(t.Schema.Attributes, d, prev, ""); err != nil {
		return err
	}
	for _, e := range t.Extensions {
		v, has := d[e.Schema.ID]
		if e.Required && (!has || doc.Empty(v)) {
			if prev != nil && doc.Empty(prev[e.Schema.ID]) && hasNever(e.Schema.Attributes) {
				continue // it may hold what is never returned, and nothing else
			}
			return invalid("extension %s is required", e.Schema.ID)
		}
		if m, decoded := v.(map[string]any); decoded { // raw: the engine did not touch it
			var was map[string]any
			switch old := prev[e.Schema.ID].(type) {
			case map[string]any:
				was = old
			case json.RawMessage:
				if decoded, err := doc.Decode(old); err == nil { // a copy: prev stays as the store returned it
					was, _ = decoded.(map[string]any)
					Stored(was, e.Schema.Attributes)
				}
			}
			if err := check(e.Schema.Attributes, m, was, e.Schema.ID+":"); err != nil {
				return err
			}
		}
	}
	return nil
}

// Stored reads extension data that came from a store the way the typed
// view of the enterprise extension does (scim.EnterpriseUser): a number or
// a boolean where the row says string is its text, and a string where the
// row is one complex value with a "value" is that value. It changes m in
// place, once, when the engine opens an extension to write to it; the data
// is then stored in the form the schema describes. What has no such reading
// (an object for a string, a list for one value) stays as it is.
func Stored(m map[string]any, rows []*scim.Attribute) {
	for _, a := range rows {
		if a.MultiValued {
			continue
		}
		for key, v := range m {
			if !strings.EqualFold(key, a.Name) {
				continue
			}
			switch a.Type {
			case scim.String:
				if text, ok := textOf(v); ok {
					m[key] = text
				}
			case scim.Complex:
				if s, isString := v.(string); isString && a.Sub("value") != nil {
					m[key] = map[string]any{"value": s}
				} else if obj, isObject := v.(map[string]any); isObject {
					Stored(obj, a.SubAttributes)
				}
			}
		}
	}
}

// textOf is the text of a JSON number or boolean
func textOf(v any) (string, bool) {
	switch x := v.(type) {
	case bool:
		return strconv.FormatBool(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case json.Number:
		return x.String(), true
	}
	return "", false
}

// StripNever removes from a document that came from a store everything
// whose row says it is never returned. The codec of User already leaves the
// password out; this covers what a schema table adds: a never-returned
// attribute of an extension, or of a resource type the gateway has no
// struct for. After it, nothing downstream can see such a value: not a
// response, a filter, a sort, a hash, a comparison or a later Replace.
//
// Names compare without case (RFC 7643 section 2.1), and every spelling
// goes: for these values this is the only line, because a test cannot see
// that a store returns what is then removed.
//
// The core schema's URN is no extension: the gateway never writes anything
// under it, and what is there could hold a password too.
func StripNever(d doc.Doc, t *scim.ResourceType) {
	stripNever(d, t.Schema.Attributes)
	for key := range d {
		if strings.EqualFold(key, t.Schema.ID) {
			delete(d, key)
		}
	}
	for _, e := range t.Extensions {
		if !hasNever(e.Schema.Attributes) {
			continue // most extensions: stays raw, costs nothing
		}
		for key, v := range d {
			if !strings.EqualFold(key, e.Schema.ID) {
				continue
			}
			if raw, isRaw := v.(json.RawMessage); isRaw {
				v, _ = doc.Decode(raw)
			}
			ext, isObject := v.(map[string]any)
			if !isObject {
				delete(d, key) // not extension data, and nothing here can tell what it holds
				continue
			}
			if stripNever(ext, e.Schema.Attributes); len(ext) == 0 {
				delete(d, key)
				continue
			}
			d[key] = ext
		}
	}
}

func hasNever(rows []*scim.Attribute) bool {
	for _, a := range rows {
		if a.Returned == scim.ReturnedNever || hasNever(a.SubAttributes) {
			return true
		}
	}
	return false
}

// stripNever leaves nothing empty behind: an object that held only such
// values is absent, as any empty value is, and does not show that they exist
func stripNever(m map[string]any, rows []*scim.Attribute) {
	for _, a := range rows {
		never := a.Returned == scim.ReturnedNever
		if !never && !hasNever(a.SubAttributes) {
			continue
		}
		for key, v := range m {
			if !strings.EqualFold(key, a.Name) {
				continue
			}
			if never {
				delete(m, key)
				continue
			}
			switch x := v.(type) {
			case map[string]any:
				if stripNever(x, a.SubAttributes); len(x) == 0 {
					delete(m, key)
				}
			default: // not the object the schema describes, and nothing here can tell what it holds
				delete(m, key)
			}
		}
	}
}

// ExtensionWith returns the URN of the one extension of a type that has an
// attribute of this name, and "" when none has, or several.
func ExtensionWith(t *scim.ResourceType, name string) (urn string) {
	for _, e := range t.Extensions {
		if _, _, ok := t.Lookup(e.Schema.ID, name, ""); ok {
			if urn != "" {
				return ""
			}
			urn = e.Schema.ID
		}
	}
	return urn
}

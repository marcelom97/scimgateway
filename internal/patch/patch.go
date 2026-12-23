// Package patch decodes, binds and applies PATCH operations (RFC 7644
// section 3.5.2) to a document.
//
// The gateway is the only place a PATCH is interpreted. A store receives
// the resulting resource through Replace, or, for a group whose membership
// has its own store, a net change of members; it never parses a path.
//
// Three steps, each run once per request:
//
//   - Decode reads the body, counts the operations and their values against
//     the limits, parses every path with the one path parser and binds it to
//     the schema. What can be refused without the resource is refused here:
//     an unknown or read-only target, a malformed path, an add without a
//     value.
//   - Apply runs the operations on a copy of the attributes they touch. The
//     stored document is never changed, so a failing operation leaves
//     nothing half done.
//   - The caller validates the result with schema.Validate, as it validates
//     every resource it hands to a store.
//
// The semantics are those v1.2.0 settled, on the schema instead of on
// reflection. v1's own PATCH tests are their specification (v1_test.go).
package patch

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/eval"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/internal/schema"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Kind is the op of an operation.
type Kind uint8

// The operation kinds.
const (
	Add Kind = iota
	Remove
	Replace
)

// Op is one operation after binding: no text is left in it.
type Op struct {
	Kind  Kind
	Path  *scim.Path // nil for an add or replace without a path
	Value any        // the document data model; nil when the request has none

	// urn is the path as the client wrote it, when it is under a URN that no
	// registered schema claims: what it names can depend on the resource
	urn string
}

// Options are fixed for one resource type of one mounted backend.
type Options struct {
	Type          *scim.ResourceType
	Quirks        quirk.Set
	MaxOperations int // the operations of one PATCH; 0: no limit (the service always sets one)
	MaxValues     int // the values all operations of one PATCH carry; 0: no limit
	// NoSchemas accepts a message without schemas, as the data of a bulk
	// operation: RFC 7644's own example (section 3.7.3) has none there
	NoSchemas bool
}

func (o Options) parse() scim.ParseOptions {
	return scim.ParseOptions{
		Type: o.Type, Target: true,
		Strict:         !o.Quirks.Has(quirk.UnknownAttribute | quirk.UnregisteredExtension),
		StringBooleans: o.Quirks.Has(quirk.StringBoolean),
	}
}

func (o Options) schema() schema.Options { return schema.Options{Type: o.Type, Quirks: o.Quirks} }

const patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

// Decode reads a PatchOp message.
func Decode(body []byte, o Options) ([]Op, error) {
	var msg struct {
		Schemas    []string `json:"schemas"`
		Operations []struct {
			Op    string          `json:"op"`
			Path  string          `json:"path"`
			Value json.RawMessage `json:"value"`
		} `json:"Operations"`
	}
	if err := json.Unmarshal(body, &msg); err != nil {
		return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "the body is not a PatchOp message")
	}
	isPatch := o.NoSchemas && len(msg.Schemas) == 0
	for _, s := range msg.Schemas {
		isPatch = isPatch || strings.EqualFold(s, patchSchema)
	}
	if !isPatch {
		return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "schemas must hold %s", patchSchema)
	}
	if len(msg.Operations) == 0 {
		return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "a PATCH needs at least one operation")
	}
	if o.MaxOperations > 0 && len(msg.Operations) > o.MaxOperations {
		return nil, scim.Errorf(scimerr.ErrTooLarge, "a PATCH may hold at most %d operations", o.MaxOperations)
	}
	ops := make([]Op, len(msg.Operations))
	values := 0
	for i, raw := range msg.Operations {
		name := raw.Op
		if o.Quirks.Has(quirk.OpAnyCase) {
			name = strings.ToLower(name)
		}
		switch name {
		case "add":
			ops[i].Kind = Add
		case "remove":
			ops[i].Kind = Remove
		case "replace":
			ops[i].Kind = Replace
		default:
			return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "operation %d: unknown op %q", i+1, raw.Op)
		}
		if len(raw.Value) > 0 {
			v, err := doc.Decode(raw.Value)
			if err != nil {
				return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "operation %d: the value is not valid JSON", i+1)
			}
			ops[i].Value = v
			// Every value an operation carries is work: each is compared
			// with the values that are there. Count them, as operations are.
			if values += count(v); o.MaxValues > 0 && values > o.MaxValues {
				return nil, scim.Errorf(scimerr.ErrTooLarge, "a PATCH may carry at most %d values", o.MaxValues)
			}
		}
		if ops[i].Kind == Add && ops[i].Value == nil {
			return nil, scim.Errorf(scim.ErrInvalidValue, "operation %d: add needs a value", i+1)
		}
		var path scim.Path
		if strings.TrimSpace(raw.Path) != "" {
			var err error
			if path, ops[i].urn, err = o.locate(raw.Path, ops[i].Value, false); err != nil {
				return nil, err
			}
		}
		if path.Schema == "" && path.Name == "" { // no path, or the core schema's URN alone, which says the same
			if ops[i].Kind == Remove {
				return nil, scim.Errorf(scimerr.ErrNoTarget, "operation %d: remove needs an attribute in its path", i+1)
			}
			ops[i].Value = o.plain(ops[i].Value)
			continue
		}
		if !writable(path.AttrPath) {
			return nil, scim.Errorf(scimerr.ErrMutability, "operation %d: attribute %s is read-only", i+1, path.AttrPath)
		}
		if leaf := path.Leaf(); leaf.Known && (leaf.Mutability == scim.WriteOnly || leaf.Returned == scim.ReturnedNever) && (ops[i].Kind == Remove || doc.Empty(ops[i].Value) || ops[i].Value == "") {
			// "no password" cannot be stored: an absent one means "keep"
			return nil, scim.Errorf(scim.ErrInvalidValue, "operation %d: %s cannot be removed; replace it with a new value", i+1, path.AttrPath)
		}
		ops[i].Path = &path
	}
	return ops, nil
}

// MapReferences passes every value of the operations that names a resource
// through f; see [schema.MapReferences].
func MapReferences(ops []Op, t *scim.ResourceType, f func(string) string) {
	for i, op := range ops {
		values, isObject := op.Value.(map[string]any)
		switch {
		case op.Path == nil && isObject:
			ops[i].Value = schema.MapReferences(values, t, f)
		case op.Path == nil:
		case op.Path.Name == "" && isObject: // a whole extension
			ops[i].Value = schema.MapReferences(map[string]any{op.Path.Schema: values}, t, f)[op.Path.Schema]
		default:
			ops[i].Value = schema.MapReference(t, op.Path.Schema, op.Path.Name, op.Path.Sub, op.Value, f)
		}
	}
}

// locate resolves the path of an operation, or with key set a key of a value
// without a path.
//
// A path under a URN that no registered schema claims can be read in two
// ways: "urn:a:b:c" is the extension of that name, or the attribute c of
// "urn:a:b". A POST body has only the first reading. So here:
//
//   - A URN that cannot end in an attribute name is the extension.
//   - An object is the whole extension, unless it is the value of a path
//     whose URN ends in the resource type's name, as RFC 7643 has them: then
//     it is a complex attribute.
//   - Anything else is an attribute.
//
// Apply then prefers a reading that names data the resource already holds.
// It is given the text as urn for that.
func (o Options) locate(text string, value any, key bool) (path scim.Path, urn string, err error) {
	path, err = scim.ParsePath(text, o.parse())
	text = strings.TrimSpace(text)
	if !o.Quirks.Has(quirk.UnregisteredExtension) || len(text) <= 4 || !strings.EqualFold(text[:4], "urn:") ||
		strings.ContainsAny(text, " \t\"[]") || o.claimed(text) {
		return path, "", err
	}
	whole := scim.Path{AttrPath: scim.AttrPath{Schema: text}}
	_, isObject := value.(map[string]any)
	switch {
	case err != nil && (isObject || value == nil):
		return whole, text, nil
	case err != nil:
		return path, "", err
	case isObject && (key || !strings.HasSuffix(path.Schema, ":"+o.Type.Name)):
		return whole, text, nil
	}
	return path, text, nil
}

// claimed reports whether a registered schema's URN is the start of a path
func (o Options) claimed(text string) bool {
	under := func(id string) bool {
		return len(text) >= len(id) && strings.EqualFold(text[:len(id)], id) && (len(text) == len(id) || text[len(id)] == ':')
	}
	for _, e := range o.Type.Extensions {
		if under(e.Schema.ID) {
			return true
		}
	}
	return under(o.Type.Schema.ID)
}

// plain spells the keys of a value without a path as attribute names: with
// the spaces a path may have around it removed, and the core schema's URN,
// in front of a key or as an object around it, however often. SplitMembers,
// MapReferences and Apply then see one spelling.
func (o Options) plain(value any) any {
	values, ok := value.(map[string]any)
	if !ok {
		return value
	}
	id := o.Type.Schema.ID
	isCore := func(key string) bool { return len(key) >= len(id) && strings.EqualFold(key[:len(id)], id) }
	out, core := make(map[string]any, len(values)), map[string]any{}
	put := func(into map[string]any, name string, v any) { o.put(into, "", name, v) }
	for _, key := range slices.Sorted(maps.Keys(values)) { // sorted: two spellings of one name have one outcome
		v, name, under := values[key], strings.TrimSpace(key), false
		for isCore(name) && len(name) > len(id) && name[len(id)] == ':' {
			name, under = strings.TrimSpace(name[len(id)+1:]), true
		}
		inner, isObject := v.(map[string]any)
		switch {
		case isCore(name) && len(name) == len(id) && isObject:
			for k, e := range o.plain(inner).(map[string]any) {
				put(core, k, e)
			}
		case under:
			put(core, name, v)
		default:
			put(out, name, v)
		}
	}
	for k, v := range core {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(out)), func(have string) bool { return strings.EqualFold(have, k) }) {
			out[k] = v
		}
	}
	return out
}

// put adds a member of an object to into. Names compare without case, so an
// object can name one attribute twice: the schema's own spelling wins, and
// otherwise the one that was put first.
func (o Options) put(into map[string]any, urn, name string, v any) {
	for other := range into {
		if strings.EqualFold(other, name) {
			if row, _, known := o.Type.Lookup(urn, name, ""); !known || name != row.Name {
				return
			}
			delete(into, other)
			break
		}
	}
	into[name] = v
}

// count is the number of values in a decoded value: the elements of a list,
// the members of a path-less object, or one
func count(v any) int {
	switch x := v.(type) {
	case []any:
		return max(len(x), 1)
	case map[string]any:
		n := 0
		for _, e := range x {
			n += count(e)
		}
		return max(n, 1)
	}
	return 1
}

// writable is the mutability column, read for a PATCH target. schemas is
// derived from the data a resource holds, so no operation may set it.
func writable(p scim.AttrPath) bool {
	if p.Attr.Known && (p.Attr.Mutability == scim.ReadOnly || p.Schema == "" && strings.EqualFold(p.Name, "schemas")) {
		return false
	}
	return !p.SubAttr.Known || p.SubAttr.Mutability != scim.ReadOnly
}

// Apply returns the document that results from the operations. cur is not
// changed. An error means nothing was applied.
func Apply(cur doc.Doc, ops []Op, o Options) (doc.Doc, error) {
	a := &applier{o: o, next: make(doc.Doc, len(cur)), owned: map[string]bool{}}
	for k, v := range cur {
		a.next[k] = v
	}
	for i, op := range ops {
		var err error
		if op.Path == nil {
			err = a.pathless(op)
		} else {
			err = a.at(op.Kind, a.target(*op.Path, op.urn), op.Value)
		}
		if err != nil {
			return nil, withOp(err, i)
		}
	}
	schema.SetSchemas(a.next, o.Type)
	return a.next, nil
}

func withOp(err error, i int) error {
	var e *scim.Error
	if errors.As(err, &e) && e.Detail != "" {
		e.Detail = "operation " + strconv.Itoa(i+1) + ": " + e.Detail
	}
	return err
}

// target settles what a path under an unregistered URN names, now that the
// resource is there to ask: an extension it holds under exactly this name,
// or an attribute of one it holds under the shorter name.
func (a *applier) target(p scim.Path, urn string) scim.Path {
	if urn == "" {
		return p
	}
	holds := func(schemaURN string) bool {
		for k := range a.next {
			if strings.EqualFold(k, schemaURN) {
				return true
			}
		}
		return false
	}
	if holds(urn) {
		return scim.Path{AttrPath: scim.AttrPath{Schema: urn}}
	}
	if p.Name == "" {
		if attr, err := scim.ParsePath(urn, a.o.parse()); err == nil && attr.Name != "" && holds(attr.Schema) {
			return attr
		}
	}
	return p
}

type applier struct {
	o     Options
	next  doc.Doc
	owned map[string]bool // attributes already copied for this request
}

// container returns the object that holds the attributes of a schema: the
// document, or an extension object in it. An extension is decoded from its
// raw form here, the first time an operation reaches into it, and copied
// before its first change.
func (a *applier) container(schemaURN string, create bool) map[string]any {
	if schemaURN == "" {
		return a.next
	}
	key := schemaURN
	for k := range a.next {
		if strings.EqualFold(k, schemaURN) {
			key = k
		}
	}
	var ext map[string]any
	switch v := a.next[key].(type) {
	case json.RawMessage:
		decoded, _ := doc.Decode(v) // a fresh value: already ours
		ext, _ = decoded.(map[string]any)
		if s := a.o.Type.SchemaFor(schemaURN); s != nil && ext != nil {
			schema.Stored(ext, s.Attributes) // what v1 stored unchecked is read as the typed view reads it
		}
	case map[string]any:
		ext = v
		if !a.owned[key] {
			ext = make(map[string]any, len(v))
			for k, e := range v {
				ext[k] = e
			}
		}
	}
	if ext == nil {
		if !create {
			return nil
		}
		ext = map[string]any{}
	}
	a.owned[key] = true
	a.next[key] = ext
	return ext
}

// drop removes an extension object that an operation left empty
func (a *applier) drop(schemaURN string) {
	if schemaURN == "" {
		return
	}
	for k, v := range a.next {
		if m, ok := v.(map[string]any); ok && strings.EqualFold(k, schemaURN) && len(m) == 0 {
			delete(a.next, k)
		}
	}
}

// own returns the value of an attribute, deep-copied the first time one
// request touches it, so that the stored document is never written to
func (a *applier) own(c map[string]any, schemaURN, name string) (key string, value any) {
	key = name
	if _, ok := c[name]; !ok {
		for k := range c {
			if strings.EqualFold(k, name) {
				key = k
			}
		}
	}
	id := schemaURN + "\x00" + strings.ToLower(key)
	value = c[key]
	if !a.owned[id] && value != nil {
		value = doc.Copy(value)
		c[key] = value
	}
	a.owned[id] = true
	return key, value
}

// pathless applies an add or replace whose value is an object of
// attributes. Its keys go through the same path parser as a path would.
func (a *applier) pathless(op Op) error {
	values, ok := op.Value.(map[string]any)
	if !ok {
		return scim.Errorf(scim.ErrInvalidValue, "an operation without a path needs an object as its value")
	}
	tolerant := a.o.Quirks.Has(quirk.UnknownAttribute)
	for _, key := range slices.Sorted(maps.Keys(values)) { // "name" before "name.givenName"
		v := values[key]
		path, urn, err := a.o.locate(key, v, true)
		if err != nil {
			if tolerant { // a key that is no path names nothing: ignored, as v1.2.0 settled
				continue
			}
			return err
		}
		if path.Where != nil || (path.Sub != "" || path.Schema != "" && path.Name != "") && !a.o.Quirks.Has(quirk.PathKeysInValue) {
			return scim.Errorf(scim.ErrInvalidPath, "%q is a path, not an attribute name", key)
		}
		if !writable(path.AttrPath) {
			if a.o.Quirks.Has(quirk.ReadOnlyInValue) {
				continue
			}
			return scim.Errorf(scimerr.ErrMutability, "attribute %s is read-only", key)
		}
		if err := a.at(op.Kind, a.target(path, urn), v); err != nil {
			return err
		}
	}
	return nil
}

func (a *applier) at(kind Kind, p scim.Path, value any) error {
	t := a.o.Type
	if p.Name == "" { // a schema URN alone: the whole extension
		if kind == Remove || value == nil {
			for k := range a.next {
				if strings.EqualFold(k, p.Schema) {
					delete(a.next, k)
				}
			}
			return nil
		}
		members, ok := value.(map[string]any)
		if !ok {
			return scim.Errorf(scim.ErrInvalidValue, "an extension needs an object as its value")
		}
		named := make(map[string]any, len(members))
		for _, k := range slices.Sorted(maps.Keys(members)) {
			a.o.put(named, p.Schema, k, members[k])
		}
		for k, v := range named {
			if err := a.at(kind, scim.Path{AttrPath: a.bind(p.Schema, k, "")}, v); err != nil {
				return err
			}
		}
		return nil
	}
	registered := p.Schema == "" || t.SchemaFor(p.Schema) != nil
	switch {
	case p.Attr.Known && (p.Sub == "" || p.SubAttr.Known):
	case !a.o.Quirks.Has(quirk.UnknownAttribute):
		return scim.Errorf(scim.ErrInvalidPath, "unknown attribute %s", p.AttrPath)
	case registered:
		return nil // an attribute or sub-attribute no schema describes: one answer in every spelling, nothing happens
	case t.DropUnregistered || !a.o.Quirks.Has(quirk.UnregisteredExtension):
		if t.DropUnregistered {
			return nil // the backend has nowhere to keep it; the store is not called for it
		}
		return scim.Errorf(scim.ErrInvalidPath, "schema %s is not registered", p.Schema)
	}
	row, subRow, _ := t.Lookup(p.Schema, p.Name, p.Sub)
	value, err := a.coerce(row, subRow, p, value)
	if err != nil {
		return err
	}
	c := a.container(p.Schema, kind != Remove && value != nil)
	if c == nil {
		return nil
	}
	defer a.drop(p.Schema)
	key, cur := a.own(c, p.Schema, p.Name)
	list, isList := cur.([]any)
	multi := isList || p.Attr.Known && p.Attr.MultiValued
	set := func(v any) {
		if doc.Empty(v) {
			delete(c, key)
		} else {
			c[key] = v
		}
	}
	// An immutable value may be given once and not changed afterwards
	fixed := func(stored any) error {
		if leaf := p.Leaf(); leaf.Known && leaf.Mutability == scim.Immutable && stored != nil && !doc.Equal(stored, value) {
			return scim.Errorf(scimerr.ErrMutability, "attribute %s cannot be changed once it is set", p.AttrPath)
		}
		return nil
	}

	switch {
	case !multi && p.Where != nil:
		return scim.Errorf(scim.ErrInvalidPath, "%s is not multi-valued", p.Name)

	case !multi && p.Sub == "": // a single-valued attribute
		if kind == Remove || value == nil {
			if p.Attr.Known && p.Attr.Required {
				return scim.Errorf(scimerr.ErrMutability, "attribute %s is required", p.Name)
			}
			if err := fixed(cur); err != nil && cur != nil {
				return err
			}
			delete(c, key)
			return nil
		}
		if err := fixed(cur); err != nil {
			return err
		}
		if obj, ok := value.(map[string]any); ok { // complex: sub-attributes not named stay
			merged, _ := cur.(map[string]any)
			if merged == nil {
				merged = map[string]any{}
			}
			for k, v := range obj {
				merged[k] = v
			}
			value = merged
		}
		set(value)

	case !multi: // a sub-attribute of a single-valued complex attribute
		obj, _ := cur.(map[string]any)
		if obj == nil {
			obj = map[string]any{}
		}
		if err := fixed(obj[p.Sub]); err != nil {
			return err
		}
		if kind == Remove || value == nil {
			delete(obj, p.Sub)
		} else {
			obj[p.Sub] = value
		}
		set(obj)

	case p.Where == nil && p.Sub == "": // a whole multi-valued attribute
		incoming, _ := value.([]any)
		if value != nil && incoming == nil {
			incoming = []any{value}
		}
		exact := true
		if _, sub, ok := t.Lookup(p.Schema, p.Name, "value"); ok {
			exact = sub.CaseExact
		}
		switch {
		case kind == Remove && len(incoming) > 0 && a.o.Quirks.Has(quirk.RemoveWithValue):
			gone := index(incoming, exact)
			set(without(list, gone.has))
		case kind == Remove || kind == Replace && len(incoming) == 0:
			delete(c, key)
		case kind == Replace:
			set(exclusivePrimary(incoming, 0))
		default: // add: values that are there already are not added again
			fresh := len(list)
			present := index(list, exact) // built once: adding n values to m costs n+m, not n*m
			for _, e := range incoming {
				if !present.has(e) {
					list = append(list, e)
					present.add(e)
				}
			}
			set(exclusivePrimary(list, fresh))
		}

	default: // selected values: attr[filter], attr[filter].sub, attr.sub
		matched := 0
		if kind == Remove && p.Sub == "" {
			set(without(list, func(e any) bool { return eval.MatchElement(p.Where, e) }))
			return nil
		}
		for i, e := range list {
			if !eval.MatchElement(p.Where, e) {
				continue
			}
			matched++
			obj, _ := e.(map[string]any)
			switch {
			case p.Sub == "": // replace or add the selected value itself
				list[i] = value
			case obj == nil:
			default:
				if err := fixed(obj[p.Sub]); err != nil {
					return err
				}
				if kind == Remove || value == nil {
					delete(obj, p.Sub)
				} else {
					obj[p.Sub] = value
				}
			}
		}
		if matched == 0 && kind != Remove {
			if !a.o.Quirks.Has(quirk.ReplaceCreatesTarget) || p.Where == nil {
				return scim.Errorf(scimerr.ErrNoTarget, "no value of %s matches", p.Name)
			}
			created := map[string]any{}
			equalities(p.Where, created)
			if obj, ok := value.(map[string]any); ok && p.Sub == "" {
				for k, v := range obj {
					created[k] = v
				}
			} else if p.Sub != "" {
				created[p.Sub] = value
			}
			list = append(list, created)
		}
		set(exclusivePrimary(list, -1))
	}
	return nil
}

// bind resolves the name of an attribute under a schema, as the path parser
// would
func (a *applier) bind(schemaURN, name, sub string) scim.AttrPath {
	p := scim.AttrPath{Schema: schemaURN, Name: name, Sub: sub}
	if row, subRow, ok := a.o.Type.Lookup(schemaURN, name, sub); ok || row != nil {
		p.Name, p.Attr = row.Name, row.Info()
		if subRow != nil {
			p.Sub, p.SubAttr = subRow.Name, subRow.Info()
		}
	}
	if s := a.o.Type.SchemaFor(schemaURN); s != nil && s != a.o.Type.Schema {
		p.Schema = s.ID
	}
	return p
}

// coerce checks a value against the row it is written to, with the same
// function that checks a POST body. It is where a boolean spelled as a
// string is accepted, for every boolean attribute and in one way, or
// refused, and where a value of the wrong type stops.
func (a *applier) coerce(row, subRow *scim.Attribute, p scim.Path, value any) (any, error) {
	if value == nil || row == nil {
		return value, nil // nothing to check, or data under an extension that is not registered: kept as sent
	}
	o := a.o.schema()
	switch {
	case subRow != nil:
		return o.Value(&scim.Attribute{Name: subRow.Name, Type: subRow.Type}, value, p.AttrPath.String())
	case p.Sub != "":
		return value, nil
	case p.Where != nil || !row.MultiValued:
		single := *row
		single.MultiValued = false
		return o.Value(&single, value, p.AttrPath.String())
	}
	if _, isList := value.([]any); !isList {
		value = []any{value} // one value for a multi-valued attribute, as PATCH allows
	}
	return o.Value(row, value, p.AttrPath.String())
}

func without(list []any, drop func(any) bool) []any {
	out := make([]any, 0, len(list))
	for _, e := range list {
		if !drop(e) {
			out = append(out, e)
		}
	}
	return out
}

// values is an index of the values of a multi-valued attribute: by "value"
// where the elements have one, compared with the case the schema gives that
// sub-attribute, and by full equality otherwise
type values struct {
	exact bool
	keyed map[string]bool
	rest  []any
}

func index(list []any, exact bool) *values {
	v := &values{exact: exact, keyed: make(map[string]bool, len(list))}
	for _, e := range list {
		v.add(e)
	}
	return v
}

func (v *values) key(e any) (string, bool) {
	s, ok := e.(string)
	if m, isObject := e.(map[string]any); isObject {
		s, ok = m["value"].(string)
	}
	if ok && !v.exact {
		s = strings.ToLower(s)
	}
	return s, ok
}

func (v *values) add(e any) {
	if k, ok := v.key(e); ok {
		v.keyed[k] = true
	} else {
		v.rest = append(v.rest, e)
	}
}

func (v *values) has(e any) bool {
	if k, ok := v.key(e); ok {
		return v.keyed[k]
	}
	for _, x := range v.rest {
		if doc.Equal(x, e) {
			return true
		}
	}
	return false
}

// exclusivePrimary keeps at most one value primary (RFC 7644 section
// 3.5.2): when a value at or after from is primary, every other value loses
// the flag. from < 0 means the last primary value wins.
func exclusivePrimary(list []any, from int) []any {
	winner := -1
	for i, e := range list {
		if m, ok := e.(map[string]any); ok && m["primary"] == true && (i >= from || winner < 0) {
			winner = i
		}
	}
	for i, e := range list {
		if m, ok := e.(map[string]any); ok && i != winner {
			delete(m, "primary")
		}
	}
	return list
}

// equalities copies the sub eq "value" terms of a value filter into a new
// value, for a replace that has to create its target
func equalities(f scim.Filter, into map[string]any) {
	switch x := f.(type) {
	case scim.And:
		equalities(x.Left, into)
		equalities(x.Right, into)
	case scim.Compare:
		if x.Op == scim.OpEq && x.Value != nil {
			into[x.Path.Sub] = x.Value
		}
	}
}

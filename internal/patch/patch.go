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
//     the schema. An operation without a path becomes one operation with a
//     path for each attribute its value names, so nothing after Decode knows
//     that there are two ways to write a PATCH. What can be refused without
//     the resource is refused here: an unknown or read-only target, a
//     malformed path, an add without a value.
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
	"bytes"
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
	Kind Kind
	Path scim.Path // an attribute, or a schema URN alone: an extension
	// Value is the document data model; nil when the request has none. An
	// object in it may have null and empty members. Null takes away what it
	// stands for, wherever it stands; [] takes away a multi-valued
	// attribute; and a part of an object goes with any of them. {} for a
	// whole object or extension adds nothing and takes nothing away. See
	// [doc.DecodeChange].
	Value any

	number int // its place in the request, from 1, for messages
	// urn is the path as the client wrote it, when it is under a URN that no
	// registered schema claims: what it names can depend on the resource
	urn string
}

// failed names the operation in an error, as the client counts them
func (op Op) failed(err error) error {
	var e *scim.Error
	if errors.As(err, &e) && e.Detail != "" {
		e.Detail = "operation " + strconv.Itoa(op.number) + ": " + e.Detail
	}
	return err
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
	MaxFilter scim.ParseOptions // MaxBytes, MaxDepth and MaxComparisons of a filter in a path
	Work      *Work             // what Apply may do; nil: no limit
}

// Work bounds what the operations of one HTTP request do to long lists.
// Operations, comparisons and the length of the list multiply, and only the
// first two are the request's: ten thousand comparisons with each of a
// hundred thousand members take a minute. So do the size of a value and the
// number of places it is written into: a megabyte for each of ten thousand
// addresses is ten gigabytes in the response.
type Work struct {
	Left  int   // how often a stored value may still be looked at; see looks
	Bytes int64 // that may still be written into further values a path selects; see size
	Reads int64 // the resources that operations may still read, by their size and 32 more for each value; see Read

	used  int // by the last Apply; one that is tried again counts once
	wrote int64
	read  bool // whether a resource was read for this request before
}

// Spent returns an error when nothing is left, so that the operations that
// follow in a bulk request do not even read their resource
func (w *Work) Spent() error {
	if w == nil || w.Reads >= 0 {
		return nil
	}
	return scim.Errorf(scimerr.ErrTooLarge, "the operations read too many or too large resources; send fewer in one request")
}

// Read counts a resource that an operation read: whatever the operation
// changes, all of it is read and written. The first is free, as a
// request must be able to change a resource of any size.
func (w *Work) Read(d doc.Doc) {
	if w == nil {
		return
	}
	if w.read {
		w.Reads -= size(map[string]any(d)) + 32*values(map[string]any(d))
	}
	w.read = true
}

// Done takes what the last Apply used off what is left
func (w *Work) Done() {
	w.Left -= w.used
	w.Bytes -= w.wrote
	w.used, w.wrote = 0, 0
}

// look counts a walk over a list that compares each value a number of times,
// and some of them without case
func (a *applier) look(list []any, comparisons, folded int) error {
	w := a.o.Work
	if w == nil {
		return nil
	}
	for _, e := range list {
		bytes := int(size(e))
		w.used += looks(bytes)*max(comparisons, 1) + folded*(max(bytes-16, 0)/16)
	}
	if w.used > w.Left {
		return scim.Errorf(scimerr.ErrTooLarge, "the operations go through a long list too often; name its values with value eq, or send fewer")
	}
	return nil
}

// looks is what one comparison with a value of a list counts: one, and one
// more for every 8 bytes that it is larger than a member is. That is about
// what it costs to read its numbers and to look for its names. To compare its
// texts without case costs one more for every 16 bytes beyond the first 16.
func looks(bytes int) int { return 1 + max(bytes-96, 0)/8 }

// size is about how many bytes a value has as JSON, and at least 8
func size(v any) (n int64) {
	switch x := v.(type) {
	case string:
		n = int64(len(x))
	case json.Number:
		n = int64(len(x))
	case json.RawMessage:
		n = int64(len(x))
	case map[string]any:
		for name, inside := range x {
			n += int64(len(name)) + size(inside)
		}
	case []any:
		for _, inside := range x {
			n += size(inside)
		}
	}
	return max(n, 8)
}

// values is about how many values one holds, itself included
func values(v any) int64 {
	n := int64(1)
	switch x := v.(type) {
	case json.RawMessage:
		n += 2 * int64(bytes.Count(x, []byte{','})) // as many as a list of small objects
	case map[string]any:
		for _, inside := range x {
			n += values(inside)
		}
	case []any:
		for _, inside := range x {
			n += values(inside)
		}
	}
	return n
}

// write counts a value that is written into one more place than the request
// names
func (a *applier) write(bytes int64) error {
	w := a.o.Work
	if w == nil {
		return nil
	}
	if w.wrote += bytes; w.wrote > w.Bytes {
		return scim.Errorf(scimerr.ErrTooLarge, "the operations write a long value into too many places; select fewer")
	}
	return nil
}

// comparisons is how many a filter makes for one value, at most, and how many
// of them fold the case of its text
func comparisons(f scim.Filter) (all, folded int) {
	both := func(left, right scim.Filter) (int, int) {
		l, lf := comparisons(left)
		r, rf := comparisons(right)
		return l + r, lf + rf
	}
	switch x := f.(type) {
	case scim.And:
		return both(x.Left, x.Right)
	case scim.Or:
		return both(x.Left, x.Right)
	case scim.Not:
		return comparisons(x.Term)
	case scim.Compare:
		text, isText := x.Value.(string)
		if leaf := x.Path.Leaf(); isText && (!leaf.Known || !leaf.CaseExact) {
			folded = 1
		}
		if x.Op == scim.OpCo {
			return 1 + len(text)>>12, folded // the search can cost the product of both lengths
		}
	}
	return 1, folded
}

func (o Options) parse() scim.ParseOptions {
	return scim.ParseOptions{
		Type: o.Type, Target: true,
		MaxBytes: o.MaxFilter.MaxBytes, MaxDepth: o.MaxFilter.MaxDepth, MaxComparisons: o.MaxFilter.MaxComparisons,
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
	ops := make([]Op, 0, len(msg.Operations))
	values := 0
	for i, raw := range msg.Operations {
		op := Op{number: i + 1}
		name := raw.Op
		if o.Quirks.Has(quirk.OpAnyCase) {
			name = strings.ToLower(name)
		}
		switch name {
		case "add":
			op.Kind = Add
		case "remove":
			op.Kind = Remove
		case "replace":
			op.Kind = Replace
		default:
			return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "operation %d: unknown op %q", op.number, raw.Op)
		}
		if len(raw.Value) > 0 {
			var err error
			if op.Value, err = doc.DecodeChange(raw.Value); err != nil {
				return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "operation %d: the value is not valid JSON", op.number)
			}
			// Every value an operation carries is work: each is compared
			// with the values that are there. Count them, as operations are.
			if values += count(op.Value); o.MaxValues > 0 && values > o.MaxValues {
				return nil, scim.Errorf(scimerr.ErrTooLarge, "a PATCH may carry at most %d values", o.MaxValues)
			}
		}
		if op.Kind == Add && op.Value == nil {
			return nil, scim.Errorf(scim.ErrInvalidValue, "operation %d: add needs a value", op.number)
		}
		if strings.TrimSpace(raw.Path) != "" {
			var err error
			if op.Path, op.urn, err = o.locate(raw.Path, op.Value, false); err != nil {
				return nil, err
			}
		}
		if op.Path.Schema == "" && op.Path.Name == "" { // no path, or the core schema's URN alone, which says the same
			named, err := o.named(op)
			if err != nil {
				return nil, op.failed(err)
			}
			ops = append(ops, named...)
			continue
		}
		if !writable(op.Path.AttrPath) {
			return nil, scim.Errorf(scimerr.ErrMutability, "operation %d: attribute %s is read-only", op.number, op.Path.AttrPath)
		}
		if op.clearsHidden() {
			return nil, scim.Errorf(scim.ErrInvalidValue, "operation %d: %s cannot be removed; replace it with a new value", op.number, op.Path.AttrPath)
		}
		ops = append(ops, op)
	}
	return o.memberLists(ops)
}

// memberLists reads the values of the operations on the whole member list of
// a group, once for both kinds of backend: one that keeps the members in the
// group, and one that is told what to add and remove. A member is known by
// its value, so one without a value cannot be added, and names nobody to
// remove. An operation that names nothing a member has does nothing.
func (o Options) memberLists(ops []Op) ([]Op, error) {
	out := ops[:0]
	for _, op := range ops {
		row, _, known := o.Type.Lookup("", "members", "")
		p := op.Path
		if !known || p.Schema != "" || p.Sub != "" || p.Where != nil || !strings.EqualFold(p.Name, row.Name) || doc.Empty(op.Value) {
			out = append(out, op)
			continue
		}
		sent, isList := op.Value.([]any)
		if !isList { // one member, without a list around it
			sent = []any{op.Value}
		}
		v, err := o.schema().Value(row, sent, row.Name)
		if err != nil {
			return nil, op.failed(err)
		}
		list, _ := v.([]any)
		if doc.Empty(list) {
			continue
		}
		if op.Kind == Remove {
			list = slices.DeleteFunc(list, func(m any) bool {
				obj, _ := m.(map[string]any)
				return doc.Empty(obj["value"]) || obj["value"] == ""
			})
		} else if list, err = schema.References(row, list); err != nil {
			return nil, op.failed(err)
		}
		op.Value = list
		out = append(out, op)
	}
	return out, nil
}

// clearsHidden reports whether an operation takes away a value that is never
// returned. Nothing can: what the gateway writes has no such value, and the
// store reads that as "keep".
func (op Op) clearsHidden() bool {
	leaf := op.Path.Leaf()
	return leaf.Known && (leaf.Mutability == scim.WriteOnly || leaf.Returned == scim.ReturnedNever) &&
		(op.Kind == Remove || doc.Empty(op.Value) || op.Value == "")
}

// named turns an operation without a path into one operation for each
// attribute that its value names. The keys go through the same path parser
// as a path would.
//
// A client that has no path often sends the whole resource. So a key that
// this client may not write, or that asks for nothing that can be done, is
// left out, where a path that says the same is refused.
func (o Options) named(op Op) ([]Op, error) {
	if op.Kind == Remove {
		return nil, scim.Errorf(scimerr.ErrNoTarget, "remove needs an attribute in its path")
	}
	values, ok := op.Value.(map[string]any)
	if !ok {
		return nil, scim.Errorf(scim.ErrInvalidValue, "an operation without a path needs an object as its value")
	}
	values = o.plain(values)
	ops := make([]Op, 0, len(values))
	for _, key := range slices.Sorted(maps.Keys(values)) { // "name" before "name.givenName"
		next := op
		next.Value = values[key]
		var err error
		if next.Path, next.urn, err = o.locate(key, next.Value, true); err != nil {
			if o.Quirks.Has(quirk.UnknownAttribute) { // a key that is no path names nothing: ignored, as v1.2.0 settled
				continue
			}
			return nil, err
		}
		p := next.Path
		switch {
		case p.Name == "" && p.Schema == "":
			return nil, scim.Errorf(scim.ErrInvalidValue, "%s needs an object as its value", key)
		case (p.Where != nil || p.Sub != "" || p.Schema != "" && p.Name != "") && !o.Quirks.Has(quirk.PathKeysInValue):
			return nil, scim.Errorf(scim.ErrInvalidPath, "%q is a path, not an attribute name", key)
		case !writable(p.AttrPath) && !o.Quirks.Has(quirk.ReadOnlyInValue):
			return nil, scim.Errorf(scimerr.ErrMutability, "attribute %s is read-only", key)
		case !writable(p.AttrPath) || next.clearsHidden():
			continue
		}
		ops = append(ops, next)
	}
	return ops, nil
}

// MapReferences passes every value of the operations that names a resource
// through f; see [schema.MapReferences].
func MapReferences(ops []Op, t *scim.ResourceType, f func(string) string) {
	for i, op := range ops {
		if values, isObject := op.Value.(map[string]any); isObject && op.Path.Name == "" { // a whole extension
			ops[i].Value = schema.MapReferences(map[string]any{op.Path.Schema: values}, t, f)[op.Path.Schema]
			continue
		}
		reference := func(sub string, v any) any {
			return schema.MapReference(t, op.Path.Schema, op.Path.Name, sub, v, f)
		}
		ops[i].Value = reference(op.Path.Sub, op.Value)
		ops[i].Path.Where = mapFilter(op.Path.Where, reference)
	}
}

// mapFilter returns a value filter with what its terms compare with passed
// through f, under the name of the sub-attribute
func mapFilter(filter scim.Filter, f func(sub string, v any) any) scim.Filter {
	switch x := filter.(type) {
	case scim.And:
		return scim.And{Left: mapFilter(x.Left, f), Right: mapFilter(x.Right, f)}
	case scim.Or:
		return scim.Or{Left: mapFilter(x.Left, f), Right: mapFilter(x.Right, f)}
	case scim.Not:
		return scim.Not{Term: mapFilter(x.Term, f)}
	case scim.Compare:
		x.Value = f(x.Path.Sub, x.Value)
		return x
	}
	return filter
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
	if err == nil && path.Schema == "" && !path.Attr.Known && o.Quirks.Has(quirk.ExtensionWithoutURN) {
		if urn := schema.ExtensionWith(o.Type, path.Name); urn != "" {
			if core := o.Type.Schema.ID + ":"; len(text) > len(core) && strings.EqualFold(text[:len(core)], core) {
				text = text[len(core):]
			}
			path, err = scim.ParsePath(urn+":"+text, o.parse())
			return path, "", err
		}
	}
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
// in front of a key or as an object around it, however often. A name that
// stands there without the URN wins over the same name with it.
func (o Options) plain(values map[string]any) map[string]any {
	out, core := o.fields(""), o.fields("")
	o.spread(values, out, core)
	for name, v := range core.values {
		if _, has := out.keys[scim.Fold(name)]; !has {
			out.put(name, v)
		}
	}
	return out.values
}

func (o Options) spread(values map[string]any, out, core fields) {
	id := o.Type.Schema.ID
	isCore := func(key string) bool { return len(key) >= len(id) && strings.EqualFold(key[:len(id)], id) }
	for _, key := range slices.Sorted(maps.Keys(values)) { // sorted: two spellings of one name have one outcome
		v, name, into := values[key], strings.TrimSpace(key), out
		for isCore(name) && len(name) > len(id) && name[len(id)] == ':' {
			name, into = strings.TrimSpace(name[len(id)+1:]), core
		}
		if inner, isObject := v.(map[string]any); isObject && isCore(name) && len(name) == len(id) {
			o.spread(inner, core, core)
		} else {
			into.put(name, v)
		}
	}
}

// fields is an object that is put together from names a client sent. Names
// compare without case, so it can send one twice: the schema's own spelling
// wins, and otherwise the one that was put first.
type fields struct {
	o      Options
	urn    string
	values map[string]any
	keys   map[string]string // the name in values, by its folded form
}

func (o Options) fields(urn string) fields {
	return fields{o, urn, map[string]any{}, map[string]string{}}
}

func (f fields) put(name string, v any) {
	folded := scim.Fold(name)
	if have, twice := f.keys[folded]; twice {
		if row, _, known := f.o.Type.Lookup(f.urn, name, ""); !known || name != row.Name {
			return
		}
		delete(f.values, have)
	}
	f.values[name], f.keys[folded] = v, name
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
	if o.Work != nil {
		o.Work.used = 0
	}
	a := &applier{o: o, next: make(doc.Doc, len(cur)), owned: map[string]bool{}, indexes: map[string]map[string]int{}, names: map[string]map[string]string{}}
	for k, v := range cur {
		a.next[k] = v
	}
	for len(ops) > 0 {
		op, n := ops[0], 1
		if a.named = map[string]bool{}; a.removesNamed(op, op) {
			for n < len(ops) && a.removesNamed(op, ops[n]) {
				n++
			}
		} else {
			a.named = nil
		}
		if err := a.at(op.Kind, a.target(op.Path, op.urn), op.Value); err != nil {
			return nil, op.failed(err)
		}
		ops = ops[n:]
	}
	schema.SetSchemas(a.next, o.Type)
	return a.next, nil
}

// removesNamed reports whether op removes references by value, with a filter
// such as members[value eq "a"] or with a list of them, from the list that
// first removes from, and if so adds the values to a.named. Clients remove
// many members with an operation each; a run of those reads the list once.
func (a *applier) removesNamed(first, op Op) bool {
	if op.Kind != Remove || op.urn != "" || op.Path.Sub != "" || op.Path.Schema != first.Path.Schema || op.Path.Name != first.Path.Name {
		return false
	}
	if row, _, _ := a.o.Type.Lookup(op.Path.Schema, op.Path.Name, ""); row == nil || row.Sub("$ref") == nil || row.Sub("value") == nil || !row.Sub("value").CaseExact {
		return false
	}
	var values []string
	if op.Path.Where != nil {
		named, byValue := valuesEqual(op.Path.Where)
		if !byValue {
			return false
		}
		values = named
	} else {
		list, isList := op.Value.([]any)
		if !isList || !a.o.Quirks.Has(quirk.RemoveWithValue) {
			return false // the whole list
		}
		for _, e := range list {
			obj, _ := e.(map[string]any)
			value, isText := obj["value"].(string)
			if !isText {
				return false
			}
			values = append(values, value)
		}
	}
	for _, v := range values {
		a.named[v] = true
	}
	return true
}

// removed is the test for the values that the operation at hand removes:
// those of its whole run, or else what the operation itself says
func (a *applier) removed(itself func(any) bool) func(any) bool {
	if a.named == nil {
		return itself
	}
	return func(e any) bool {
		obj, _ := e.(map[string]any)
		value, _ := obj["value"].(string)
		return a.named[value]
	}
}

// target settles what a path under an unregistered URN names, now that the
// resource is there to ask: an extension it holds under exactly this name,
// or an attribute of one it holds under the shorter name.
func (a *applier) target(p scim.Path, urn string) scim.Path {
	if urn == "" {
		return p
	}
	holds := func(schemaURN string) bool {
		_, has := a.next[a.spelled(a.next, "", schemaURN)]
		return has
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
	// indexes are the values of lists by identity, for lists that only adds
	// have touched since: many operations that each add one value to a long
	// list then read the list once
	indexes map[string]map[string]int
	// names are the attributes of a container by their folded name, so that
	// an operation that names thousands does not go through all for each
	names map[string]map[string]string
	// named are the values that the operation at hand removes, when that is
	// all its filter says; see removesNamed
	named map[string]bool
}

// container returns the object that holds the attributes of a schema: the
// document, or an extension object in it. An extension is decoded from its
// raw form here, the first time an operation reaches into it, and copied
// before its first change.
func (a *applier) container(schemaURN string, create bool) map[string]any {
	if schemaURN == "" {
		return a.next
	}
	key := a.spelled(a.next, "", schemaURN)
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
	key := a.spelled(a.next, "", schemaURN)
	if m, ok := a.next[key].(map[string]any); ok && len(m) == 0 {
		delete(a.next, key)
	}
}

// own returns the value of an attribute, deep-copied the first time one
// request touches it, so that the stored document is never written to
func (a *applier) own(c map[string]any, schemaURN, name string) (id, key string, value any) {
	key = a.spelled(c, schemaURN, name)
	id = scim.Fold(schemaURN + "\x00" + key)
	value = c[key]
	if !a.owned[id] && value != nil {
		value = doc.Copy(value)
		c[key] = value
	}
	a.owned[id] = true
	return id, key, value
}

// spelled is the key under which a container (see container; an extension is
// itself a member of the document, the container "") holds a name, or the
// name itself. The caller puts what it writes under that key.
func (a *applier) spelled(c map[string]any, schemaURN, name string) string {
	if _, has := c[name]; has {
		return name
	}
	container := scim.Fold(schemaURN)
	if a.names[container] == nil {
		a.names[container] = spellings(c)
	}
	names, folded := a.names[container], scim.Fold(name)
	if key, known := names[folded]; known {
		if _, has := c[key]; has {
			return key
		}
	}
	names[folded] = name
	return name
}

// spellings are the names of an object by their folded form
func spellings(m map[string]any) map[string]string {
	names := make(map[string]string, len(m))
	for k := range m {
		names[scim.Fold(k)] = k
	}
	return names
}

// at applies one operation. A null value takes away what the path names
// (RFC 7643 section 2.5), whatever the kind of the operation.
func (a *applier) at(kind Kind, p scim.Path, value any) (failed error) {
	t := a.o.Type
	if p.Name == "" { // a schema URN alone: the whole extension
		if kind == Remove || value == nil {
			delete(a.next, a.spelled(a.next, "", p.Schema))
			clear(a.indexes) // its lists are gone
			return nil
		}
		members, ok := value.(map[string]any)
		if !ok {
			return scim.Errorf(scim.ErrInvalidValue, "an extension needs an object as its value")
		}
		sent := a.o.fields(p.Schema)
		for _, k := range slices.Sorted(maps.Keys(members)) {
			sent.put(k, members[k])
		}
		for _, k := range slices.Sorted(maps.Keys(sent.values)) {
			if err := a.at(kind, scim.Path{AttrPath: a.bind(p.Schema, k, "")}, sent.values[k]); err != nil {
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
	whole := p.Where == nil && p.Sub == ""
	selects := whole && (row == nil || row.MultiValued) && a.o.Quirks.Has(quirk.RemoveWithValue)
	if kind == Remove && !selects {
		value = nil // RFC 7644 gives remove no value; only a list of what to remove means something
	}
	value = a.o.schema().Named(row, p.Sub, value)
	if whole {
		value = a.o.schema().Entries(row, value)
	}
	gone, sent := cleared(row, value), value
	value, err := a.coerce(row, subRow, p, value)
	if err != nil {
		return err
	}
	if doc.Empty(value) && !doc.Empty(sent) && len(gone) == 0 {
		return nil // it holds only names no schema describes: nothing happens, and what is stored is not lost for it
	}
	c := a.container(p.Schema, kind != Remove && value != nil)
	if c == nil {
		return nil
	}
	defer a.drop(p.Schema)
	id, key, cur := a.own(c, p.Schema, p.Name)
	list, isList := cur.([]any)
	multi := isList || p.Attr.Known && p.Attr.MultiValued
	present := a.indexes[id]
	delete(a.indexes, id)
	if p.Attr.Known && p.Attr.Mutability == scim.Immutable && !doc.Empty(cur) {
		defer func() { // any other change of it is found when the result is compared with what is stored
			if _, stays := c[key]; !stays && failed == nil {
				failed = scim.Errorf(scimerr.ErrMutability, "attribute %s cannot be removed once it is set", p.Name)
			}
		}()
	}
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
	// null for an immutable part that is stored would remove it, as a path to
	// it would
	removes := func(stored map[string]any) error {
		if row == nil || len(gone) == 0 {
			return nil
		}
		names := spellings(stored)
		for _, name := range gone {
			if key, has := names[scim.Fold(name)]; has && row.Sub(name).Mutability == scim.Immutable && !doc.Empty(stored[key]) {
				return scim.Errorf(scimerr.ErrMutability, "attribute %s.%s cannot be removed once it is set", p.Name, name)
			}
		}
		return nil
	}
	// merge adds the value, an object, to one that is stored: the
	// sub-attributes it does not name stay
	merge := func(into map[string]any) map[string]any {
		if into == nil {
			into = map[string]any{}
		}
		if len(gone) > 0 {
			names := spellings(into)
			for _, name := range gone {
				key, has := names[scim.Fold(name)]
				switch {
				case has && a.o.schema().IsID(row, name):
					clear(into) // what stands beside an id is about the one that is gone
				case has:
					delete(into, key)
				}
			}
		}
		obj, _ := doc.Compact(value).(map[string]any)
		for k, v := range obj {
			into[k] = v
		}
		return into
	}
	object, isObject := value.(map[string]any)

	one, single := cur.(map[string]any)
	switch { // the walks over the list; to add values reads it once for a run of operations
	case !multi && single && (len(gone) > 0 || p.Sub != "" && one[p.Sub] == nil):
		err = a.look([]any{one}, 1, 0) // all its names are read, to find one in any spelling
	case !multi || whole && (kind == Replace || kind == Remove && value == nil):
	case whole && kind == Add && present != nil:
	case a.named != nil:
		err = a.look(list, 1, 0)
	default:
		all, folded := comparisons(p.Where)
		err = a.look(list, all, folded)
	}
	if err != nil {
		return err
	}

	switch {
	case !multi && p.Where != nil:
		return scim.Errorf(scim.ErrInvalidPath, "%s is not multi-valued", p.Name)

	case !multi && whole: // a single-valued attribute
		if kind == Remove || value == nil {
			if p.Attr.Known && p.Attr.Required {
				return scim.Errorf(scimerr.ErrMutability, "attribute %s is required", p.Name)
			}
			if err := fixed(cur); err != nil {
				return err
			}
			delete(c, key)
			return nil
		}
		if err := fixed(cur); err != nil {
			return err
		}
		if isObject {
			stored, _ := cur.(map[string]any)
			if err := removes(stored); err != nil {
				return err
			}
			set(merge(stored))
			return nil
		}
		set(doc.Compact(value))

	case !multi: // a sub-attribute of a single-valued complex attribute
		obj, _ := cur.(map[string]any)
		if obj == nil {
			obj = map[string]any{}
		}
		if _, has := obj[p.Sub]; !has { // what something else wrote may have another spelling
			if key, known := spellings(obj)[scim.Fold(p.Sub)]; known {
				p.Sub = key
			}
		}
		if err := fixed(obj[p.Sub]); err != nil {
			return err
		}
		switch {
		case kind != Remove && value != nil:
			obj[p.Sub] = doc.Compact(value)
		case obj[p.Sub] != nil && a.o.schema().IsID(row, p.Sub):
			clear(obj) // as in merge
		default:
			delete(obj, p.Sub)
		}
		set(obj)

	case whole: // a whole multi-valued attribute
		incoming, given := value.([]any)
		if value != nil && !given {
			incoming, given = []any{value}, true
		}
		same := identity{exact: true}
		if row != nil {
			if sub := row.Sub("value"); sub != nil {
				same.exact = sub.CaseExact
			}
			same.reference = row.Sub("$ref") != nil
		}
		switch {
		case kind == Remove && given: // the values it names, and none when it names none
			set(slices.DeleteFunc(list, a.removed(same.among(incoming)))) // the list is ours: see own
			return nil
		case kind == Remove || kind == Replace && len(incoming) == 0:
			delete(c, key)
			return nil
		case kind == Replace:
			list, present = nil, map[string]int{}
		case present == nil: // built once: adding n values to m costs n+m, not n*m
			present = make(map[string]int, len(list)+len(incoming))
			for i, e := range list {
				present[same.key(e)] = i
			}
		}
		winner := -1
		for _, e := range incoming {
			e = doc.Compact(e)
			k := same.key(e)
			i, there := present[k]
			switch {
			case !there:
				i = len(list)
				list = append(list, e)
				present[k] = i
			case same.reference:
				continue // a member is one member, whatever is said about it
			default: // a value that is there is completed with what is said about it
				stored, _ := list[i].(map[string]any)
				sent, _ := e.(map[string]any)
				for name, v := range sent {
					if stored != nil && name != "value" && name != "type" { // these are the same, but perhaps for case
						stored[name] = v
					}
				}
			}
			if isPrimary(e) {
				winner = i
			}
		}
		if winner >= 0 {
			if err := a.look(list, 1, 0); err != nil {
				return err
			}
		}
		a.indexes[id] = present
		set(onePrimary(list, winner))

	case p.Sub == "" && (kind == Remove || kind == Replace && doc.Empty(value)): // the selected values themselves
		set(slices.DeleteFunc(list, a.removed(eval.Compile(p.Where).MatchElement)))

	default: // something of the selected values: attr[filter], attr[filter].sub, attr.sub
		matched, winner, emptied := false, -1, false
		where, bytes := eval.Compile(p.Where), int64(len(p.Sub))+size(value)
		for i, e := range list {
			if !where.MatchElement(e) {
				continue
			}
			if matched {
				if err := a.write(bytes); err != nil {
					return err
				}
			}
			matched = true
			obj, _ := e.(map[string]any)
			switch {
			case p.Sub == "" && kind == Add && isObject && obj != nil:
				if err := removes(obj); err != nil {
					return err
				}
				merge(obj)
			case p.Sub == "":
				list[i] = doc.Compact(value) // each match gets its own
			case obj == nil:
			default:
				if err := fixed(obj[p.Sub]); err != nil {
					return err
				}
				if kind == Remove || value == nil {
					delete(obj, p.Sub)
				} else {
					obj[p.Sub] = doc.Compact(value)
				}
			}
			if doc.Empty(list[i]) || a.o.schema().Blank(row, list[i]) { // a PUT of what is stored would take it away
				list[i], emptied = nil, true
			}
			if kind != Remove && isPrimary(list[i]) {
				winner = i
			}
		}
		if !matched && kind != Remove && !doc.Empty(value) {
			if !a.o.Quirks.Has(quirk.ReplaceCreatesTarget) || p.Where == nil {
				return scim.Errorf(scimerr.ErrNoTarget, "no value of %s matches", p.Name)
			}
			created := map[string]any{}
			equalities(p.Where, created)
			switch {
			case p.Sub != "":
				created[p.Sub] = doc.Compact(value)
			case object != nil:
				merge(created)
			}
			if a.o.schema().Blank(row, created) {
				created = nil
			}
			if isPrimary(created) {
				winner = len(list)
			}
			if len(created) > 0 { // primary: false is not in it, and says nothing
				list = append(list, created)
			}
		}
		if list = onePrimary(list, winner); emptied {
			list = slices.DeleteFunc(list, func(e any) bool { return e == nil })
		}
		set(list)
	}
	return nil
}

// cleared are the sub-attributes that an object, the value of a complex
// attribute, takes away with null, [] or {}
func cleared(row *scim.Attribute, value any) (names []string) {
	obj, _ := value.(map[string]any)
	for name, v := range obj {
		if !doc.Empty(v) {
			continue
		}
		if row != nil {
			sub := row.Sub(name)
			if sub == nil || sub.Mutability == scim.ReadOnly {
				continue
			}
			name = sub.Name
		}
		names = append(names, name)
	}
	return names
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
		if p.Where != nil {
			o.Quirks &^= quirk.ValueForComplex | quirk.EmptyReference // those are for one manager, not for one e-mail address or member of several
		}
		return o.Value(&single, value, p.AttrPath.String())
	}
	if _, isList := value.([]any); !isList {
		value = []any{value} // one value for a multi-valued attribute, as PATCH allows
	}
	return o.Value(row, value, p.AttrPath.String())
}

// identity says when two values of a multi-valued attribute are the same
// value (RFC 7643 section 2.4). A reference to a resource, such as a member,
// is its "value". Any other object with a "value" is that and its "type": one
// address may be there for work and for home. Everything else is the same
// when all of it is. The primary flag is no part of it: it says which value
// is preferred, not what a value is, and moves from one to another.
type identity struct {
	exact     bool // whether "value" compares with case
	reference bool
}

func (d identity) key(e any) string {
	key, typed := d.parts(e)
	return key + typed
}

// parts returns the identity in two: by the value, and by the type
func (d identity) parts(e any) (key, typed string) {
	s, ok := e.(string)
	obj, isObject := e.(map[string]any)
	if isObject {
		s, ok = obj["value"].(string)
	}
	if !ok {
		if _, flagged := obj["primary"]; flagged {
			obj = maps.Clone(obj)
			delete(obj, "primary")
			e = obj
		}
		data, _ := json.Marshal(e)
		return "json " + string(data), ""
	}
	if !d.exact {
		s = strings.ToLower(s)
	}
	if kind, has := obj["type"].(string); has && !d.reference {
		typed = "\x00" + strings.ToLower(kind)
	}
	return "value " + s, typed
}

// among returns the test for the values that a remove names. One that is
// named without a type is named whatever its type.
func (d identity) among(named []any) func(any) bool {
	keys := make(map[string]bool, len(named))
	for _, e := range named {
		keys[d.key(e)] = true
	}
	return func(e any) bool {
		key, typed := d.parts(e)
		return keys[key] || keys[key+typed]
	}
}

// isPrimary reports whether a value that an operation has just written is
// primary. A flag that is false says the same as none, and is removed.
func isPrimary(e any) bool {
	obj, _ := e.(map[string]any)
	if obj["primary"] == false {
		delete(obj, "primary")
	}
	return obj["primary"] == true
}

// onePrimary takes the flag from every value but the one an operation has
// just made primary (RFC 7644 section 3.5.2). When it made none primary,
// winner is -1 and the flags stay as they are.
func onePrimary(list []any, winner int) []any {
	if winner < 0 {
		return list
	}
	for i, e := range list {
		if obj, ok := e.(map[string]any); ok && i != winner {
			delete(obj, "primary")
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

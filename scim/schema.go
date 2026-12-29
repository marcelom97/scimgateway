package scim

import (
	"strconv"
	"strings"
)

// AttrType is the data type of an attribute (RFC 7643 section 2.3).
type AttrType uint8

// The attribute types. The zero value is String, the most common.
const (
	String AttrType = iota
	Boolean
	Decimal
	Integer
	DateTime
	Binary
	Reference
	Complex
)

// named is the name of a value of an enumeration. One that does not exist is
// refused at mount, and must not panic where it is printed.
func named[T ~uint8](v T, names ...string) string {
	if int(v) < len(names) {
		return names[v]
	}
	return "unknown(" + strconv.Itoa(int(v)) + ")"
}

func (t AttrType) String() string {
	return named(t, "string", "boolean", "decimal", "integer", "dateTime", "binary", "reference", "complex")
}

// Mutability says who may write an attribute (RFC 7643 section 7).
//
// What a PUT leaves out and a client cannot write stays as it is stored. The
// entries of a list that a request changes are less certain:
//
//   - A read-only part stays with an entry that is found again by its "value".
//     Entries that have none, such as addresses, lose it, so a store that sets
//     such a part has to set it again in Replace.
//   - An immutable part goes when the client leaves it out.
type Mutability uint8

// The mutabilities. The zero value is ReadWrite.
const (
	ReadWrite Mutability = iota
	ReadOnly
	Immutable
	WriteOnly
)

func (m Mutability) String() string {
	return named(m, "readWrite", "readOnly", "immutable", "writeOnly")
}

// Returned says when an attribute is part of a response.
type Returned uint8

// The returned rules. The zero value is ReturnedDefault.
const (
	ReturnedDefault Returned = iota
	ReturnedAlways
	ReturnedNever
	ReturnedRequest
)

func (r Returned) String() string {
	return named(r, "default", "always", "never", "request")
}

// Uniqueness says how far a value must be unique. The gateway publishes it,
// and takes no control characters in a text that must be unique: two names
// would look like one. Only a store can enforce it atomically, and answers
// ErrUniqueness.
type Uniqueness uint8

// The uniqueness rules. The zero value is UniqueNone.
const (
	UniqueNone Uniqueness = iota
	UniqueServer
	UniqueGlobal
)

func (u Uniqueness) String() string {
	return named(u, "none", "server", "global")
}

// Attribute is one row of a schema table. The engine reads its policy from
// these columns and from nowhere else: what is read-only, what is never
// returned, what compares with case, what is required. /Schemas serves the
// same rows.
//
// A backend is not mounted with a table that contradicts itself: names are
// unique without case, and an attribute that is WriteOnly is ReturnedNever
// too, because Returned alone decides whether clients can read it.
type Attribute struct {
	Name        string // as RFC 7643 spells it; matched without case
	Type        AttrType
	MultiValued bool
	Required    bool // for a sub-attribute it is published, and not checked
	CaseExact   bool
	Mutability  Mutability
	Returned    Returned
	Uniqueness  Uniqueness
	Description string
	// CanonicalValues are what a client is told to use, in /Schemas. The
	// gateway takes any other value too: a store that does not refuses it
	// with ErrInvalidValue. The test kit writes the first two of them.
	CanonicalValues []string
	ReferenceTypes  []string
	SubAttributes   []*Attribute // for Complex
	// Default is the value a new resource gets when the request has none,
	// such as true for a user's active. It is applied on create, for every
	// caller, and is not published in /Schemas. A PUT without the attribute
	// keeps what is stored.
	// Only a top-level attribute of the core schema that holds one plain
	// value may have one.
	Default any
}

// AttrInfo is what a bound path knows about an attribute: a copy of the
// columns of its schema row. It is a value with no pointers, so nothing a
// store receives points into the gateway's tables.
type AttrInfo struct {
	Known       bool // false: no schema describes the attribute
	Type        AttrType
	MultiValued bool
	Required    bool
	CaseExact   bool
	Mutability  Mutability
	Returned    Returned
	Uniqueness  Uniqueness
}

// Info returns the columns of a row as a value. A nil row is unknown.
func (a *Attribute) Info() AttrInfo {
	if a == nil {
		return AttrInfo{}
	}
	return AttrInfo{
		Known: true, Type: a.Type, MultiValued: a.MultiValued, Required: a.Required, CaseExact: a.CaseExact,
		Mutability: a.Mutability, Returned: a.Returned, Uniqueness: a.Uniqueness,
	}
}

// Sub returns the sub-attribute with this name, or nil.
func (a *Attribute) Sub(name string) *Attribute {
	if a == nil {
		return nil
	}
	for _, s := range a.SubAttributes {
		if strings.EqualFold(s.Name, name) {
			return s
		}
	}
	return nil
}

// Schema is a schema in the form of RFC 7643 section 7.
type Schema struct {
	ID          string // the URN
	Name        string
	Description string
	Attributes  []*Attribute
}

// Attr returns the attribute with this name, or nil. A backend uses it to
// adjust a copy of a built-in schema before mounting:
//
//	t := scim.UserType()
//	t.Schema.Attr("title").Mutability = scim.ReadOnly // the HR system owns it
func (s *Schema) Attr(name string) *Attribute {
	if s == nil {
		return nil
	}
	for _, a := range s.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a
		}
	}
	return nil
}

// Remove takes an attribute out of the schema: the backend does not store
// it. /Schemas no longer lists it, and a client that sends it gets it
// dropped, so the store never sees it.
func (s *Schema) Remove(name string) {
	for i, a := range s.Attributes {
		if strings.EqualFold(a.Name, name) {
			s.Attributes = append(s.Attributes[:i:i], s.Attributes[i+1:]...)
			return
		}
	}
}

// SchemaExtension attaches an extension schema to a resource type.
type SchemaExtension struct {
	Schema   *Schema
	Required bool
}

// ResourceType describes one resource type by its schemas (RFC 7643
// section 6). /ResourceTypes serves it.
//
// Get one from [UserType] or [GroupType], change the copy, and pass it as
// [Backend.UserType] or [Backend.GroupType]. Mount checks the result
// against the Go struct and clones it; the gateway never changes its copy,
// and nothing it hands to a store points into it.
type ResourceType struct {
	Name        string // "User"
	Endpoint    string // "/Users"
	Description string
	Schema      *Schema
	Extensions  []SchemaExtension
	// DropUnregistered: the backend has nowhere to keep extension data
	// whose schema is not in Extensions. The gateway then drops such data
	// from requests, and operations on it change nothing, so the store
	// never sees it and is not called for it. Without it, the default, such
	// data is kept in the Extensions map of the resource, untyped, which is
	// how the custom extensions of Entra ID survive.
	DropUnregistered bool

	// common holds this type's own copy of the attributes every resource
	// has. externalId may be removed from it; the others are fixed.
	common []*Attribute
}

// Clone returns a deep copy.
func (t *ResourceType) Clone() *ResourceType {
	if t == nil {
		return nil
	}
	c := *t
	c.Schema = t.Schema.clone()
	c.Extensions = make([]SchemaExtension, len(t.Extensions))
	for i, e := range t.Extensions {
		c.Extensions[i] = SchemaExtension{Schema: e.Schema.clone(), Required: e.Required}
	}
	c.common = cloneAttrs(t.commonRows())
	return &c
}

func (t *ResourceType) commonRows() []*Attribute {
	if t.common != nil {
		return t.common
	}
	return cloneAttrs(commonSchema.Attributes) // a type built by hand: a fresh copy each time, never the shared table
}

func (s *Schema) clone() *Schema {
	if s == nil {
		return nil
	}
	c := *s
	c.Attributes = cloneAttrs(s.Attributes)
	return &c
}

func cloneAttrs(in []*Attribute) []*Attribute {
	if in == nil {
		return nil
	}
	out := make([]*Attribute, len(in))
	for i, a := range in {
		c := *a
		c.CanonicalValues = append([]string(nil), a.CanonicalValues...)
		c.ReferenceTypes = append([]string(nil), a.ReferenceTypes...)
		c.SubAttributes = cloneAttrs(a.SubAttributes)
		out[i] = &c
	}
	return out
}

// Attr returns the row of a core or common attribute of this type, or nil.
// Use it on a copy from UserType or GroupType to tighten a row:
//
//	t := scim.UserType()
//	t.Attr("title").Mutability = scim.ReadOnly // the HR system owns it
func (t *ResourceType) Attr(name string) *Attribute {
	if a := t.Schema.Attr(name); a != nil {
		return a
	}
	if t.common == nil {
		t.common = cloneAttrs(commonSchema.Attributes)
	}
	for _, a := range t.common {
		if strings.EqualFold(a.Name, name) {
			return a
		}
	}
	return nil
}

// Remove takes an attribute out of this type: the backend does not store
// it. It works for a core attribute and for externalId. The gateway then
// drops the attribute from requests, so the store never sees it, and
// /Schemas no longer lists it. id, meta and schemas cannot be removed.
func (t *ResourceType) Remove(name string) {
	t.Schema.Remove(name)
	if strings.EqualFold(name, "externalId") {
		if t.common == nil {
			t.common = cloneAttrs(commonSchema.Attributes)
		}
		for i, a := range t.common {
			if strings.EqualFold(a.Name, name) {
				t.common = append(t.common[:i:i], t.common[i+1:]...)
				return
			}
		}
	}
}

// Common returns this type's copy of the attributes every resource has.
func (t *ResourceType) Common() []*Attribute { return cloneAttrs(t.commonRows()) }

// SchemaFor returns the schema of this type with the given URN: the core
// schema or one of the extensions. An empty URN is the core schema.
func (t *ResourceType) SchemaFor(urn string) *Schema {
	if urn == "" || strings.EqualFold(urn, t.Schema.ID) {
		return t.Schema
	}
	for _, e := range t.Extensions {
		if strings.EqualFold(e.Schema.ID, urn) {
			return e.Schema
		}
	}
	return nil
}

// Lookup finds an attribute of this type. schema is the URN the client
// wrote, or "" for the core schema; sub may be "". The common attributes
// (id, externalId, meta, schemas) are rows of every type, so no code needs
// to know them by name.
//
// The rows it returns belong to the type. The gateway calls it on its own
// frozen copy; what it passes on to a store is [AttrInfo], a value.
func (t *ResourceType) Lookup(schema, name, sub string) (attr, subAttr *Attribute, ok bool) {
	s := t.SchemaFor(schema)
	if s == nil {
		return nil, nil, false
	}
	attr = s.Attr(name)
	if attr == nil && s == t.Schema {
		for _, a := range t.commonRows() {
			if strings.EqualFold(a.Name, name) {
				attr = a
			}
		}
	}
	if attr == nil {
		return nil, nil, false
	}
	if sub == "" {
		return attr, nil, true
	}
	subAttr = attr.Sub(sub)
	return attr, subAttr, subAttr != nil
}

// splitURN cuts a path that starts with a schema URN into the URN and the
// rest.
//
//   - A URN this type registers wins, the longest first, so a core URN that
//     is a prefix of an extension URN cannot capture it.
//   - A URN it does not know ends at the segment that names the resource
//     type, as RFC 7643 section 10 has schema URNs end ("...:2.0:User").
//     So "urn:acme:hr:2.0:User" is a schema and "urn:acme:hr:2.0:User:badge"
//     is its attribute badge, registered or not.
//   - Failing both, it cuts at the last colon. Register the schema to
//     remove the guess. A PATCH also looks at the value and at what the
//     resource holds before it takes the guess; see internal/patch.
func (t *ResourceType) splitURN(path string) (urn, rest string, known bool) {
	best := ""
	try := func(id string) {
		if len(id) > len(best) && len(path) >= len(id) && strings.EqualFold(path[:len(id)], id) &&
			(len(path) == len(id) || path[len(id)] == ':') {
			best = id
		}
	}
	if t != nil {
		try(t.Schema.ID)
		for _, e := range t.Extensions {
			try(e.Schema.ID)
		}
	}
	if best != "" {
		return best, strings.TrimPrefix(path[len(best):], ":"), true
	}
	if t != nil && t.Name != "" {
		lower, marker := strings.ToLower(path), ":"+strings.ToLower(t.Name)
		if i := strings.LastIndex(lower, marker); i >= 0 {
			end := i + len(marker)
			switch {
			case end == len(path) && strings.HasSuffix(lower[:i], marker):
				return path[:i], path[i+1:], false // an attribute that has the type's name
			case end == len(path):
				return path, "", false
			case path[end] == ':' && !strings.Contains(path[end+1:], ":"):
				return path[:end], path[end+1:], false
			}
		}
	}
	i := strings.LastIndexByte(path, ':')
	return path[:i], path[i+1:], false
}

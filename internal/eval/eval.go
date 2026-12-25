// Package eval evaluates a bound filter on a document.
//
// It is the only evaluator: list filters, the value filters of PATCH paths
// and the in-memory helpers all come here, so "members[value eq x]" selects
// the same members whichever request carries it. How two values compare is
// read from the schema row the path was bound to: its type and caseExact.
//
// A path that names no attribute of the schema matches nothing when it is
// a core attribute: such data is never stored. Under an extension that was
// not registered the data is there, untyped, and is compared as it is,
// strings without case.
//
// A filter is compiled once and then asked about each resource: its texts are
// folded, and its times parsed, once and not for every value. A client
// chooses how long they are.
package eval

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/number"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Matcher is a compiled filter. It is safe for concurrent use.
type Matcher struct{ matches condition }

// condition is one node of a filter. elem is the value of a list inside a
// value filter, and nil outside of one.
type condition func(root, elem map[string]any) bool

// Compile prepares a filter. A nil filter matches everything.
func Compile(f scim.Filter) Matcher {
	if f == nil {
		return Matcher{func(_, _ map[string]any) bool { return true }}
	}
	return Matcher{compile(f)}
}

// Match reports whether d satisfies the filter
func (m Matcher) Match(d doc.Doc) bool { return m.matches(d, nil) }

// MatchElement reports whether one element of a multi-valued attribute
// satisfies a value filter, as in members[value eq "42"]
func (m Matcher) MatchElement(element any) bool { return m.matches(nil, object(element)) }

// Match reports whether d satisfies f, for one that is asked once
func Match(f scim.Filter, d doc.Doc) bool { return Compile(f).Match(d) }

// object is an element of a multi-valued attribute, which can also be a
// plain value
func object(element any) map[string]any {
	if m, ok := element.(map[string]any); ok {
		return m
	}
	return map[string]any{"value": element}
}

func compile(f scim.Filter) condition {
	switch x := f.(type) {
	case scim.And:
		l, r := compile(x.Left), compile(x.Right)
		return func(root, elem map[string]any) bool { return l(root, elem) && r(root, elem) }
	case scim.Or:
		l, r := compile(x.Left), compile(x.Right)
		return func(root, elem map[string]any) bool { return l(root, elem) || r(root, elem) }
	case scim.Not:
		term := compile(x.Term)
		return func(root, elem map[string]any) bool { return !term(root, elem) }
	case scim.Present:
		return func(root, elem map[string]any) bool { return present(x.Path, root, elem) }
	case scim.Compare:
		if x.Value == nil { // eq null is "has no value", so the opposite of pr
			return func(root, elem map[string]any) bool {
				return x.Op == scim.OpEq && !present(x.Path, root, elem) || x.Op == scim.OpNe && present(x.Path, root, elem)
			}
		}
		c := comparisonOf(x)
		return func(root, elem map[string]any) bool { return c.holds(Values(x.Path, root, elem, false)) }
	case scim.ValuePath:
		where, then := compile(x.Where), condition(nil)
		if x.Then != nil {
			then = compile(x.Then)
		}
		return func(root, _ map[string]any) bool {
			list, _ := first(Values(x.Path, root, nil, true)).([]any)
			return slices.ContainsFunc(list, func(e any) bool {
				m := object(e)
				return where(root, m) && (then == nil || then(root, m))
			})
		}
	}
	return func(_, _ map[string]any) bool { return false }
}

func present(p scim.AttrPath, root, elem map[string]any) bool {
	for _, v := range Values(p, root, elem, true) {
		if s, isString := v.(string); !doc.Empty(v) && (!isString || s != "") {
			return true
		}
	}
	return false
}

func first(vs []any) any {
	if len(vs) == 0 {
		return nil
	}
	return vs[0]
}

// member reads the sub-attribute p names from one value. For a comparison, a
// primary that is not there is false: "If not specified, the value of
// 'primary' SHALL be assumed to be 'false'" (RFC 7643 section 2.4). For pr,
// which asks for the attribute as it is, it is absent.
func member(m map[string]any, p scim.AttrPath, whole bool) (any, bool) {
	v, ok := doc.Lookup(m, p.Sub)
	if !ok && !whole && p.Attr.MultiValued && p.SubAttr.Known && p.SubAttr.Type == scim.Boolean && strings.EqualFold(p.Sub, "primary") {
		return false, true
	}
	return v, ok
}

// Values returns the values a path names. With whole, a multi-valued or
// complex attribute is returned as it is; without, as the plain values a
// comparison sees: each element of a multi-valued attribute, and "value" of
// a complex one when the path names no sub-attribute (RFC 7644 3.4.2.2).
func Values(p scim.AttrPath, root, elem map[string]any, whole bool) []any {
	if elem != nil {
		if v, ok := member(elem, p, whole); ok {
			return []any{v}
		}
		return nil
	}
	container := root
	switch {
	case p.Schema != "":
		if whole && p.Sub == "" && p.Name != "" && !p.Attr.Known {
			// Nothing in "urn:a:b:c" says whether c is an attribute or the
			// end of the URN; the data does
			if ext, ok := doc.Extension(root, p.Schema+":"+p.Name); ok && len(ext) > 0 {
				return []any{ext}
			}
		}
		ext, ok := doc.Extension(root, p.Schema) // decoded here, the first time a path looks inside
		if !ok || len(ext) == 0 {
			return nil
		}
		if p.Name == "" {
			return []any{ext}
		}
		container = ext
	case !p.Attr.Known && !p.Untyped:
		return nil // a core attribute no schema describes: never stored, so never a match
	}
	v, ok := doc.Lookup(container, p.Name)
	if !ok {
		return nil
	}
	if p.Sub == "" && whole {
		return []any{v}
	}
	pick := func(e any) (any, bool) {
		m, isObject := e.(map[string]any)
		switch {
		case !isObject:
			return e, p.Sub == ""
		case p.Sub == "":
			return doc.Lookup(m, "value")
		}
		return member(m, p, whole)
	}
	var out []any
	if list, isList := v.([]any); isList {
		for _, e := range list {
			if x, ok := pick(e); ok {
				out = append(out, x)
			}
		}
		return out
	}
	if x, ok := pick(v); ok {
		out = append(out, x)
	}
	return out
}

// comparison is a scim.Compare whose value is not null, with what comparing
// needs of that value
type comparison struct {
	op            scim.Op
	value         any
	text          string // the value, when it is one; folded, unless exact
	raw           string // as it was written
	isText        bool
	exact, asText bool
	time          time.Time
	isTime        bool // the attribute is a time, and so is the value
}

func comparisonOf(x scim.Compare) comparison {
	leaf := x.Path.Leaf()
	c := comparison{op: x.Op, value: x.Value, exact: leaf.Known && leaf.CaseExact, asText: leaf.Known && leaf.Type == scim.String}
	if c.raw, c.isText = x.Value.(string); !c.isText {
		return c
	}
	if c.text = c.raw; !c.exact {
		c.text = scim.Fold(c.raw)
	}
	if leaf.Known && leaf.Type == scim.DateTime {
		t, err := time.Parse(time.RFC3339Nano, c.raw)
		c.time, c.isTime = t, err == nil
	}
	return c
}

// holds tests the values of a path. An empty string is no value, as it is
// none for pr.
func (c comparison) holds(values []any) bool {
	some := func(test func(any) bool) bool {
		return slices.ContainsFunc(values, func(v any) bool {
			if v == "" {
				return false
			}
			if c.asText {
				v = Text(v)
			}
			return test(v)
		})
	}
	switch c.op {
	case scim.OpNe: // no value is equal; also true when there is none
		return !some(c.equal)
	case scim.OpEq:
		return some(c.equal)
	}
	return some(c.test)
}

// short is a text that costs less to compare than to fold
const short = 64

func (c comparison) equal(v any) bool {
	switch a := v.(type) {
	case string:
		if !c.isText {
			return false
		}
		if c.isTime {
			if t, err := time.Parse(time.RFC3339Nano, a); err == nil {
				return t.Equal(c.time)
			}
		}
		switch {
		case c.exact:
			return a == c.text
		case len(a) <= short:
			return strings.EqualFold(a, c.raw)
		}
		return scim.Fold(a) == c.text
	case bool:
		// A boolean written as a string was turned into a boolean by the
		// parser, when the quirk table allows it. Nothing is tolerated here.
		b, ok := c.value.(bool)
		return ok && a == b
	}
	n, ok := number.Compare(v, c.value)
	return ok && n == 0
}

func (c comparison) test(v any) bool {
	a, ok := v.(string)
	if !ok {
		n, ok := number.Compare(v, c.value)
		return ok && ordered(c.op, n)
	}
	if !c.isText {
		return false
	}
	if c.isTime {
		if t, err := time.Parse(time.RFC3339Nano, a); err == nil {
			return ordered(c.op, t.Compare(c.time))
		}
	}
	if !c.exact {
		a = scim.Fold(a)
	}
	switch c.op {
	case scim.OpCo:
		return strings.Contains(a, c.text)
	case scim.OpSw:
		return strings.HasPrefix(a, c.text)
	case scim.OpEw:
		return strings.HasSuffix(a, c.text)
	}
	return ordered(c.op, strings.Compare(a, c.text))
}

func ordered(op scim.Op, cmp int) bool {
	switch op {
	case scim.OpGt:
		return cmp > 0
	case scim.OpGe:
		return cmp >= 0
	case scim.OpLt:
		return cmp < 0
	case scim.OpLe:
		return cmp <= 0
	}
	return false
}

// Text is a value of an attribute that is a string. The attribute's type
// decides how a value compares, not the Go type it happens to be stored as:
// a number or a boolean that a store holds for a string attribute (v1
// checked nothing inside the enterprise extension) compares as its text.
func Text(v any) any {
	switch x := v.(type) {
	case bool:
		return strconv.FormatBool(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	}
	return v
}

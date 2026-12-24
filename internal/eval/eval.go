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
// It interprets the filter tree for each resource. Compiling a filter once
// per request is an optimisation that waits for a measurement that asks for
// it.
package eval

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Match reports whether d satisfies f. A nil filter matches everything.
func Match(f scim.Filter, d doc.Doc) bool {
	return f == nil || match(f, d, nil)
}

// MatchElement reports whether one element of a multi-valued attribute
// satisfies a value filter, as in members[value eq "42"].
func MatchElement(where scim.Filter, element any) bool {
	m, ok := element.(map[string]any)
	if !ok {
		m = map[string]any{"value": element} // a multi-valued attribute of plain values
	}
	return where == nil || match(where, nil, m)
}

func match(f scim.Filter, root map[string]any, elem map[string]any) bool {
	switch x := f.(type) {
	case scim.And:
		return match(x.Left, root, elem) && match(x.Right, root, elem)
	case scim.Or:
		return match(x.Left, root, elem) || match(x.Right, root, elem)
	case scim.Not:
		return !match(x.Term, root, elem)
	case scim.Present:
		return present(x.Path, root, elem)
	case scim.Compare:
		if x.Value == nil { // eq null is "has no value", so the opposite of pr
			return x.Op == scim.OpEq && !present(x.Path, root, elem) || x.Op == scim.OpNe && present(x.Path, root, elem)
		}
		return compare(x, Values(x.Path, root, elem, false))
	case scim.ValuePath:
		list, _ := first(Values(x.Path, root, nil, true)).([]any)
		for _, e := range list {
			m, ok := e.(map[string]any)
			if !ok {
				m = map[string]any{"value": e}
			}
			if match(x.Where, root, m) && (x.Then == nil || match(x.Then, root, m)) {
				return true
			}
		}
		return false
	}
	return false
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

// compare tests the values of a path against a value that is not null. An
// empty string is no value, as it is none for pr.
func compare(c scim.Compare, values []any) bool {
	values = slices.DeleteFunc(values, func(v any) bool { return v == "" })
	leaf := c.Path.Leaf()
	exact := leaf.Known && leaf.CaseExact
	isTime := leaf.Known && leaf.Type == scim.DateTime
	if leaf.Known && leaf.Type == scim.String {
		for i, v := range values {
			values[i] = Text(v)
		}
	}
	switch c.Op {
	case scim.OpNe: // no value is equal; also true when there is none
		for _, v := range values {
			if equal(v, c.Value, exact, isTime) {
				return false
			}
		}
		return true
	case scim.OpEq:
		for _, v := range values {
			if equal(v, c.Value, exact, isTime) {
				return true
			}
		}
		return false
	}
	for _, v := range values {
		if test(c.Op, v, c.Value, exact, isTime) {
			return true
		}
	}
	return false
}

func equal(v, want any, exact, isTime bool) bool {
	switch a := v.(type) {
	case string:
		b, ok := want.(string)
		if !ok {
			return false
		}
		if isTime {
			if ta, tb, ok := times(a, b); ok {
				return ta.Equal(tb)
			}
		}
		if exact {
			return a == b
		}
		return strings.EqualFold(a, b)
	case bool:
		// A boolean written as a string was turned into a boolean by the
		// parser, when the quirk table allows it. Nothing is tolerated here.
		b, ok := want.(bool)
		return ok && a == b
	}
	a, okA := number(v)
	b, okB := number(want)
	return okA && okB && a == b
}

func test(op scim.Op, v, want any, exact, isTime bool) bool {
	if a, ok := v.(string); ok {
		b, ok := want.(string)
		if !ok {
			return false
		}
		if isTime {
			if ta, tb, ok := times(a, b); ok {
				return ordered(op, ta.Compare(tb))
			}
		}
		if !exact {
			a, b = scim.Fold(a), scim.Fold(b)
		}
		switch op {
		case scim.OpCo:
			return strings.Contains(a, b)
		case scim.OpSw:
			return strings.HasPrefix(a, b)
		case scim.OpEw:
			return strings.HasSuffix(a, b)
		}
		return ordered(op, strings.Compare(a, b))
	}
	a, okA := number(v)
	b, okB := number(want)
	if !okA || !okB {
		return false
	}
	switch {
	case a < b:
		return ordered(op, -1)
	case a > b:
		return ordered(op, 1)
	}
	return ordered(op, 0)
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

func times(a, b string) (ta, tb time.Time, ok bool) {
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	return ta, tb, errA == nil && errB == nil
}

func number(v any) (float64, bool) {
	switch x := v.(type) {
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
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

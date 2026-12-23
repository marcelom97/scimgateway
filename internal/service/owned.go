package service

import (
	"net/url"
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/eval"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// undescribed reports whether a path names a core attribute, or a
// sub-attribute of one, that no schema row describes. The gateway never
// stores such data, so it has no value. A store must not be asked about it:
// one that searches its stored JSON could find something there, such as the
// password hash v1 kept, for a backend that removed the password row.
func undescribed(p scim.AttrPath) bool {
	return p.Schema == "" && p.Name != "" && !p.Untyped && (!p.Attr.Known || p.Sub != "" && !p.SubAttr.Known)
}

// foldOwned answers the parts of a filter that are about attributes the
// gateway sets and a store does not keep: meta.resourceType, schemas and
// meta.location. A store answers every filter exactly, so these must not
// reach it: meta.resourceType eq "User", the example of RFC 7644 section
// 3.4.2.1, would otherwise match only where a store happened to keep the
// value.
//
//   - meta.resourceType is the same for every resource of the kind: the
//     condition is a constant.
//   - schemas eq <the core URN> is true; schemas eq <an extension URN>
//     means "has data for that extension", which the store can answer.
//   - meta.location eq <url> names one id.
//   - An attribute no schema describes has no value: the condition is what
//     it is for a resource without the attribute, a constant.
//
// It returns the filter that is left for the store, or that the filter is
// true for every resource of the kind, or for none.
func foldOwned(f scim.Filter, t *scim.ResourceType, location string) (rest scim.Filter, always, never bool) {
	constant := func(b bool) (scim.Filter, bool, bool) { return nil, b, !b }
	owned := func(p scim.AttrPath) string {
		switch {
		case p.Schema != "":
		case strings.EqualFold(p.Name, "meta") && strings.EqualFold(p.Sub, "resourceType"):
			return "resourceType"
		case strings.EqualFold(p.Name, "meta") && strings.EqualFold(p.Sub, "location"):
			return "location"
		case strings.EqualFold(p.Name, "schemas") && p.Sub == "":
			return "schemas"
		}
		return ""
	}
	switch x := f.(type) {
	case nil:
		return nil, true, false
	case scim.And:
		l, lAlways, lNever := foldOwned(x.Left, t, location)
		r, rAlways, rNever := foldOwned(x.Right, t, location)
		switch {
		case lNever || rNever:
			return constant(false)
		case lAlways && rAlways:
			return constant(true)
		case lAlways:
			return r, false, false
		case rAlways:
			return l, false, false
		}
		return scim.And{Left: l, Right: r}, false, false
	case scim.Or:
		l, lAlways, lNever := foldOwned(x.Left, t, location)
		r, rAlways, rNever := foldOwned(x.Right, t, location)
		switch {
		case lAlways || rAlways:
			return constant(true)
		case lNever && rNever:
			return constant(false)
		case lNever:
			return r, false, false
		case rNever:
			return l, false, false
		}
		return scim.Or{Left: l, Right: r}, false, false
	case scim.Not:
		inner, a, n := foldOwned(x.Term, t, location)
		if a || n {
			return constant(n)
		}
		return scim.Not{Term: inner}, false, false
	case scim.ValuePath:
		if undescribed(x.Path) {
			return constant(eval.Match(x, doc.Doc{}))
		}
	case scim.Present:
		if owned(x.Path) != "" {
			return constant(true)
		}
		if undescribed(x.Path) {
			return constant(eval.Match(x, doc.Doc{}))
		}
	case scim.Compare:
		if undescribed(x.Path) {
			return constant(eval.Match(x, doc.Doc{}))
		}
		value, isString := x.Value.(string)
		switch owned(x.Path) {
		case "resourceType":
			return constant(isString && text(x.Op, t.Name, value))
		case "schemas":
			if isString && x.Op == scim.OpEq {
				if s := t.SchemaFor(value); s != nil && s != t.Schema {
					return scim.Present{Path: scim.AttrPath{Schema: s.ID}}, false, false
				}
			}
			return constant(isString && text(x.Op, t.Schema.ID, value))
		case "location":
			id, err := url.PathUnescape(strings.TrimPrefix(value, location))
			if !isString || x.Op != scim.OpEq || !strings.HasPrefix(value, location) || err != nil || id == "" {
				return constant(false)
			}
			row, _, _ := t.Lookup("", "id", "")
			return scim.Compare{Path: scim.AttrPath{Name: "id", Attr: row.Info()}, Op: scim.OpEq, Value: id}, false, false
		}
	}
	return f, false, false
}

// text compares two strings without case with a filter operator
func text(op scim.Op, have, want string) bool {
	have, want = strings.ToLower(have), strings.ToLower(want)
	switch op {
	case scim.OpEq:
		return have == want
	case scim.OpNe:
		return have != want
	case scim.OpCo:
		return strings.Contains(have, want)
	case scim.OpSw:
		return strings.HasPrefix(have, want)
	case scim.OpEw:
		return strings.HasSuffix(have, want)
	}
	return false
}

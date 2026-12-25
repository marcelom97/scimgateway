package service

import (
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/eval"
	"github.com/marcelom97/scimgateway/v2/internal/schema"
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

// stampedRef reports whether a path is the $ref of a value of a list, which
// the gateway makes from the value in each response. If so it returns the
// path of that value.
func stampedRef(p scim.AttrPath, t *scim.ResourceType) (value scim.AttrPath, ok bool) {
	row, _, known := t.Lookup(p.Schema, p.Name, "")
	if p.Schema != "" || !strings.EqualFold(p.Sub, "$ref") || !known || !row.MultiValued || row.Sub("$ref") == nil || row.Sub("value") == nil {
		return p, false
	}
	p.Sub, p.SubAttr = "value", row.Sub("value").Info()
	return p, true
}

// qualify reads a condition on a name that is no core attribute as one on
// the attribute of the one extension that has it: manager eq "7". See
// quirk.ExtensionWithoutURN.
func qualify(f scim.Filter, o scim.ParseOptions) (scim.Filter, error) {
	both := func(a, b scim.Filter) (scim.Filter, scim.Filter, error) {
		l, err := qualify(a, o)
		if err != nil {
			return nil, nil, err
		}
		r, err := qualify(b, o)
		return l, r, err
	}
	extension := func(p scim.AttrPath) string {
		if p.Schema != "" || p.Attr.Known {
			return ""
		}
		return schema.ExtensionWith(o.Type, p.Name)
	}
	again := func(f scim.Filter) (scim.Filter, error) { // binds the path, and refuses what is never returned
		text := f.String()
		o.MaxBytes = len(text)
		return scim.ParseFilter(text, o)
	}
	switch x := f.(type) {
	case scim.And:
		l, r, err := both(x.Left, x.Right)
		return scim.And{Left: l, Right: r}, err
	case scim.Or:
		l, r, err := both(x.Left, x.Right)
		return scim.Or{Left: l, Right: r}, err
	case scim.Not:
		term, err := qualify(x.Term, o)
		return scim.Not{Term: term}, err
	case scim.Compare:
		if x.Path.Schema = extension(x.Path); x.Path.Schema != "" {
			return again(x)
		}
	case scim.Present:
		if x.Path.Schema = extension(x.Path); x.Path.Schema != "" {
			return again(x)
		}
	case scim.ValuePath:
		if x.Path.Schema = extension(x.Path); x.Path.Schema != "" {
			return again(x)
		}
	}
	return f, nil
}

// answerable refuses the conditions on what the gateway sets that neither
// foldOwned nor a store can answer. To find nobody would be a wrong answer.
func answerable(f scim.Filter, t *scim.ResourceType) error {
	both := func(a, b scim.Filter) error {
		if err := answerable(a, t); err != nil {
			return err
		}
		return answerable(b, t)
	}
	switch x := f.(type) {
	case scim.And:
		return both(x.Left, x.Right)
	case scim.Or:
		return both(x.Left, x.Right)
	case scim.Not:
		return answerable(x.Term, t)
	case scim.ValuePath:
		return both(x.Where, x.Then)
	case scim.Compare:
		if _, made := stampedRef(x.Path, t); made {
			return scim.Errorf(scim.ErrInvalidFilter, "%s cannot be compared; compare the value beside it", x.Path)
		}
		if x.Path.Schema == "" && strings.EqualFold(x.Path.Name, "meta") && strings.EqualFold(x.Path.Sub, "location") && x.Op != scim.OpEq && x.Op != scim.OpNe {
			return scim.Errorf(scim.ErrInvalidFilter, "meta.location can be compared with eq and ne")
		}
	}
	return nil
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
//   - schemas holds the core URN and the URN of each extension the resource
//     has data for. A condition the core URN meets is true; one that
//     extension URNs meet means "has data for one of these", which the store
//     can answer. An extension nobody registered is only found by eq.
//   - meta.location eq <url> names one id. The other operators, but for ne,
//     are refused before; see answerable.
//   - The $ref of a member is there when its value is.
//   - meta.version is compared with what the store keeps, which is what
//     stands between the quotes of the ETag that a client was shown.
//   - An attribute no schema describes has no value: the condition is what
//     it is for a resource without the attribute, a constant. The same holds
//     inside a value filter, for a sub-attribute of the element.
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
		if strings.EqualFold(x.Path.Name, "schemas") {
			break
		}
		where, always, never := foldOwned(x.Where, t, location)
		then, thenAlways, thenNever := foldOwned(x.Then, t, location) // always, when there is none
		switch {
		case never || thenNever:
			return constant(false)
		case always && thenAlways: // any element will do
			return scim.Present{Path: x.Path}, false, false
		case always:
			where, then = then, nil
		case thenAlways:
			then = nil
		}
		return scim.ValuePath{Path: x.Path, Where: where, Then: then}, false, false
	case scim.Present:
		if owned(x.Path) != "" {
			return constant(true)
		}
		if value, made := stampedRef(x.Path, t); made {
			return scim.Present{Path: value}, false, false
		}
		if undescribed(x.Path) {
			return constant(eval.Match(x, doc.Doc{}))
		}
	case scim.Compare:
		if undescribed(x.Path) {
			return constant(eval.Match(x, doc.Doc{}))
		}
		value, isString := x.Value.(string)
		if isString && x.Path.Schema == "" && strings.EqualFold(x.Path.Name, "meta") && strings.EqualFold(x.Path.Sub, "version") {
			if tag, weak := strings.CutPrefix(value, `W/"`); weak {
				x.Value = strings.TrimSuffix(tag, `"`)
			}
			return x, false, false
		}
		switch owned(x.Path) {
		case "resourceType":
			if !isString { // null, or what no text is equal to
				return constant(x.Op == scim.OpNe)
			}
			return constant(text(x.Op, t.Name, value))
		case "schemas":
			if x.Op == scim.OpNe { // none is equal
				eq, a, n := foldOwned(scim.Compare{Path: x.Path, Op: scim.OpEq, Value: x.Value}, t, location)
				if a || n {
					return constant(n)
				}
				return scim.Not{Term: eq}, false, false
			}
			if !isString || text(x.Op, t.Schema.ID, value) {
				return constant(isString)
			}
			var has scim.Filter
			for _, e := range t.Extensions {
				if !text(x.Op, e.Schema.ID, value) {
					continue
				}
				if one := (scim.Present{Path: scim.AttrPath{Schema: e.Schema.ID}}); has == nil {
					has = one
				} else {
					has = scim.Or{Left: has, Right: one}
				}
			}
			if has == nil && x.Op == scim.OpEq && !t.DropUnregistered && pathURN(value) {
				has = scim.Present{Path: scim.AttrPath{Schema: value}}
			}
			return has, false, has == nil
		case "location":
			if x.Op == scim.OpNe {
				return foldOwned(scim.Not{Term: scim.Compare{Path: x.Path, Op: scim.OpEq, Value: x.Value}}, t, location)
			}
			id, err := ParseID(strings.TrimPrefix(value, location))
			if !isString || x.Op != scim.OpEq || !strings.HasPrefix(value, location) || err != nil || id == "" {
				return constant(false)
			}
			row, _, _ := t.Lookup("", "id", "")
			return scim.Compare{Path: scim.AttrPath{Name: "id", Attr: row.Info()}, Op: scim.OpEq, Value: id}, false, false
		}
	}
	return f, false, false
}

// pathURN reports whether text can be the URN of an extension. It becomes
// part of a path a store is given, so it holds only what a path from the
// parser holds: a store may rely on that when it builds its query.
func pathURN(text string) bool {
	const core = "urn:ietf:params:scim:schemas:core:" // of another resource type: no extension
	if len(text) >= len(core) && strings.EqualFold(text[:len(core)], core) {
		return false
	}
	return len(text) > 4 && strings.EqualFold(text[:4], "urn:") && !strings.ContainsFunc(text, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-_.:", r)
	})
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
	case scim.OpGt:
		return have > want
	case scim.OpGe:
		return have >= want
	case scim.OpLt:
		return have < want
	case scim.OpLe:
		return have <= want
	}
	return false
}

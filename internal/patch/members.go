package patch

import (
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// MemberOps is what the operations of one PATCH do to the members of a
// group, folded into one net change, and the operations that are about
// something else.
type MemberOps struct {
	// Change is the net change of membership. Add and Remove are disjoint:
	// "remove A, add A" folds to "add A".
	Change scim.MemberChange
	// Rest are the operations that do not touch members, in order
	Rest []Op
	// Touched: some operation changes members
	Touched bool
	// Simple: every operation on members says which members by value, so
	// the change can be made without reading the list. An operation such
	// as members[display eq "x"] is not simple; the caller then reads the
	// group, applies everything in memory and sets the whole list.
	Simple bool
}

// SplitMembers takes the operations on a group's members apart, once, for
// every backend. It knows the five spellings Entra ID and Okta use for a
// membership change: add with a list, remove with a list, remove with a
// value filter, replace with the full list, and members inside a value
// without a path. In v1 every plugin that could not afford to load a large
// group wrote this function itself.
func SplitMembers(ops []Op) (MemberOps, error) {
	out := MemberOps{Simple: true}
	f := folder{add: map[string]scim.MemberRef{}, remove: map[string]bool{}}
	for _, op := range ops {
		switch {
		case op.Path == nil:
			values, _ := op.Value.(map[string]any)
			key, members, has := "", any(nil), false
			for k, v := range values {
				if strings.EqualFold(k, "members") {
					key, members, has = k, v, true
				}
			}
			if !has {
				out.Rest = append(out.Rest, op)
				continue
			}
			refs, err := refsOf(members)
			if err != nil {
				return out, err
			}
			if out.Touched = true; op.Kind == Replace {
				f.replaceAll(refs)
			} else {
				f.adds(refs)
			}
			if len(values) > 1 {
				rest := make(map[string]any, len(values)-1)
				for k, v := range values {
					if k != key {
						rest[k] = v
					}
				}
				out.Rest = append(out.Rest, Op{Kind: op.Kind, Value: rest})
			}

		case op.Path.Schema != "" || !strings.EqualFold(op.Path.Name, "members"):
			out.Rest = append(out.Rest, op)

		case op.Path.Sub != "":
			out.Touched, out.Simple = true, false

		case op.Path.Where != nil:
			out.Touched = true
			ids, byValue := valuesEqual(op.Path.Where)
			if op.Kind != Remove || !byValue {
				out.Simple = false
				continue
			}
			f.removes(ids)

		default: // path "members"
			refs, err := refsOf(op.Value)
			if err != nil {
				return out, err
			}
			out.Touched = true
			switch {
			case op.Kind == Add:
				f.adds(refs)
			case op.Kind == Replace || len(refs) == 0:
				f.replaceAll(refs)
			default: // quirk RemoveWithValue
				ids := make([]string, len(refs))
				for i, r := range refs {
					ids[i] = r.Value
				}
				f.removes(ids)
			}
		}
	}
	out.Change = f.change()
	return out, nil
}

// folder keeps the net change of a sequence of member operations
type folder struct {
	all      bool
	add      map[string]scim.MemberRef
	remove   map[string]bool
	addOrder []string
	remOrder []string
}

func (f *folder) adds(refs []scim.MemberRef) {
	for _, r := range refs {
		delete(f.remove, r.Value)
		if _, seen := f.add[r.Value]; !seen {
			f.addOrder = append(f.addOrder, r.Value)
		}
		f.add[r.Value] = r
	}
}

func (f *folder) removes(ids []string) {
	for _, id := range ids {
		delete(f.add, id)
		if !f.all && !f.remove[id] {
			f.remove[id] = true
			f.remOrder = append(f.remOrder, id)
		}
	}
}

func (f *folder) replaceAll(refs []scim.MemberRef) {
	*f = folder{all: true, add: map[string]scim.MemberRef{}, remove: map[string]bool{}}
	f.adds(refs)
}

func (f *folder) change() scim.MemberChange {
	c := scim.MemberChange{ReplaceAll: f.all}
	for _, id := range f.addOrder {
		if r, ok := f.add[id]; ok {
			c.Add = append(c.Add, r)
			delete(f.add, id)
		}
	}
	for _, id := range f.remOrder {
		if f.remove[id] {
			c.Remove = append(c.Remove, id)
		}
	}
	return c
}

// refsOf reads the value of a member operation: one member or a list
func refsOf(v any) ([]scim.MemberRef, error) {
	if v == nil {
		return nil, nil
	}
	if _, isList := v.([]any); !isList {
		v = []any{v}
	}
	refs := doc.ListToMembers(v)
	if len(refs) != len(v.([]any)) {
		return nil, scim.Errorf(scim.ErrInvalidValue, "a member is an object with a value")
	}
	for _, r := range refs {
		if r.Value == "" {
			return nil, scim.Errorf(scim.ErrInvalidValue, "a member needs a value")
		}
	}
	return refs, nil
}

// valuesEqual reads a filter made only of value eq "x" terms joined by or
func valuesEqual(f scim.Filter) (ids []string, ok bool) {
	switch x := f.(type) {
	case scim.Or:
		left, okL := valuesEqual(x.Left)
		right, okR := valuesEqual(x.Right)
		return append(left, right...), okL && okR
	case scim.Compare:
		s, isString := x.Value.(string)
		return []string{s}, isString && x.Op == scim.OpEq && strings.EqualFold(x.Path.Sub, "value")
	}
	return nil, false
}

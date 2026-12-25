package patch

import (
	"slices"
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
	// group, applies everything in memory and sets the whole list. Nor is
	// one that removes a value which can be no id: a store may put what it
	// is to remove into a URL.
	Simple bool
}

// SplitMembers takes the operations on a group's members apart, once, for
// every backend. It knows the five spellings Entra ID and Okta use for a
// membership change: add with a list, remove with a list, remove with a
// value filter, replace with the full list, and members inside a value
// without a path, which Decode has already made one of the others. In v1
// every plugin that could not afford to load a large group wrote this
// function itself.
func SplitMembers(ops []Op) MemberOps {
	out := MemberOps{Simple: true}
	f := folder{add: map[string]scim.MemberRef{}, remove: map[string]bool{}}
	for _, op := range ops {
		if op.Path.Schema != "" || !strings.EqualFold(op.Path.Name, "members") {
			out.Rest = append(out.Rest, op)
			continue
		}
		out.Touched = true
		switch {
		case op.Path.Sub != "" || op.Path.Where != nil && op.Kind != Remove:
			out.Simple = false
		case op.Path.Where != nil:
			ids, byValue := valuesEqual(op.Path.Where)
			if !byValue {
				out.Simple = false
				continue
			}
			out.Simple = out.Simple && allIDs(ids)
			f.removes(ids)
		case op.Kind == Remove && op.Value == nil:
			f.replaceAll(nil)
		default:
			refs := doc.ListToMembers(op.Value) // Decode has read them
			switch op.Kind {
			case Add:
				f.adds(refs)
			case Replace:
				f.replaceAll(refs)
			default: // quirk RemoveWithValue: the members of the list, also when it is empty
				ids := make([]string, len(refs))
				for i, r := range refs {
					ids[i] = r.Value
				}
				out.Simple = out.Simple && allIDs(ids)
				f.removes(ids)
			}
		}
	}
	out.Change = f.change()
	return out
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

func allIDs(values []string) bool {
	return !slices.ContainsFunc(values, func(v string) bool { return !doc.IsID(v) })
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

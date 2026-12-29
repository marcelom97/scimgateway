package service

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/schema"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// mergeForPut computes the state a PUT asks for (RFC 7644 section 3.5.1):
// what the request holds, and of what is stored the part that is not the
// client's to clear. sent is already normalised: it holds no read-only
// attribute and nothing the type does not hold. body is the request as it
// was decoded. Both serve every round of the write loop and are not changed.
func mergeForPut(cur, sent doc.Doc, body map[string]any, t *scim.ResourceType) (doc.Doc, error) {
	next := make(doc.Doc, len(sent))
	for key, v := range sent {
		next[key] = v
	}
	// Extension data the client did not send and the type does not register
	// is the backend's or another client's: a PUT from a client that does
	// not know an extension does not clear it. One that names it and sends
	// nothing for it does.
	named := make(map[string]bool, len(body))
	addNames(named, body, t)
	for key, v := range cur {
		if isURN(key) && !named[scim.Fold(key)] && t.SchemaFor(key) == nil {
			next[key] = v
		}
	}
	// What has a default is never left to a guess: a PUT that does not say
	// whether a user is active neither enables nor disables them
	for _, a := range t.Schema.Attributes {
		if v, has := cur[a.Name]; has && a.Default != nil && !named[scim.Fold(a.Name)] {
			next[a.Name] = v
		}
	}
	return next, settle(cur, next, t)
}

// addNames adds the names that a body has a value for, also when that is
// null, folded. The attributes of the core schema can stand under its URN.
func addNames(named map[string]bool, body map[string]any, t *scim.ResourceType) {
	for key, v := range body {
		named[scim.Fold(key)] = true
		if core, _ := v.(map[string]any); isURN(key) && t.SchemaFor(key) == t.Schema {
			addNames(named, core, t)
		}
	}
}

// settle puts back into next, the state a request asks for, what a client
// cannot set. PUT and PATCH both end with it, so they cannot disagree.
//
//   - A read-only attribute has its stored value.
//   - An immutable attribute that is stored cannot get another value, and
//     stays when next lacks it: otherwise two requests could change it.
//   - The same goes for the attributes of a registered extension, also when
//     next lacks the whole extension.
//   - A list that refers to resources names each of them once.
//
// next is a document of this round. What it holds may be shared with cur or
// with the request, so it is copied before it is changed.
func settle(cur, next doc.Doc, t *scim.ResourceType) error {
	if err := keep(append(t.Common(), t.Schema.Attributes...), cur, next, ""); err != nil {
		return err
	}
	for _, a := range t.Schema.Attributes { // members: each once, and one that is new can be an id
		list, _ := next[a.Name].([]any)
		if len(list) == 0 || a.Sub("$ref") == nil || a.Mutability == scim.ReadOnly || doc.Equal(cur[a.Name], next[a.Name]) {
			continue
		}
		was, _ := cur[a.Name].([]any)
		checked, err := schema.ChangedReferences(a, list, was)
		if err != nil {
			return err
		}
		next[a.Name] = checked
	}
	for _, e := range t.Extensions {
		urn, rows := e.Schema.ID, e.Schema.Attributes
		if !kept(rows) {
			continue // nothing in it is the server's; what is stored is not even decoded
		}
		spelled, held := find(next, urn)
		if _, untouched := held.(json.RawMessage); untouched {
			continue // as the store returned it: this request did not write to it
		}
		_, was := find(cur, urn)
		sent, _ := held.(map[string]any)
		into := clone(sent)
		if err := keep(rows, openStored(was, rows), into, urn+":"); err != nil {
			return err
		}
		delete(next, spelled)
		if len(into) > 0 {
			next[urn] = into
		}
	}
	schema.SetSchemas(next, t)
	return nil
}

// keep copies into next, level by level, the stored values a client cannot
// set. next is a map of this round; what it holds may be shared and is
// copied before it is changed.
func keep(rows []*scim.Attribute, stored, next map[string]any, prefix string) error {
	for _, a := range rows {
		_, was := find(stored, a.Name)
		value, sentIt := next[a.Name]
		switch {
		case doc.Empty(was):
			if a.Mutability == scim.ReadOnly {
				delete(next, a.Name)
			}
		case a.Mutability == scim.ReadOnly:
			next[a.Name] = was
		case a.Mutability == scim.Immutable:
			if sentIt && !doc.Equal(was, value) {
				return scim.Errorf(scimerr.ErrMutability, "attribute %s%s cannot be changed once it is set", prefix, a.Name)
			}
			next[a.Name] = was
		case !sentIt && a.MultiValued:
		case doc.Equal(was, value): // the request did not touch it
		case a.Type == scim.Complex && kept(a.SubAttributes):
			if !sentIt { // what is the server's in it stays, as it does when the object is sent without it
				value = map[string]any{}
			}
			merged, err := keepInside(a, was, value, prefix+a.Name+".")
			if err != nil {
				return err
			}
			if doc.Empty(merged) {
				delete(next, a.Name)
			} else {
				next[a.Name] = merged
			}
		}
	}
	return nil
}

// keepInside is keep for a complex attribute that next holds.
//
// What the server says about a value belongs to that value: with another
// manager, the stored manager.displayName is the name of somebody else. So
// where an object has a "value", its read-only parts stay only while the
// value is the same, and the objects of a list are matched by it. In a list
// an immutable part is not held against the request: an object with another
// one is another object, and a client may replace the objects of a list.
func keepInside(a *scim.Attribute, was, value any, prefix string) (any, error) {
	id := a.Sub("value")
	var readOnly []*scim.Attribute
	for _, s := range a.SubAttributes {
		if s.Mutability == scim.ReadOnly {
			readOnly = append(readOnly, s)
		}
	}
	// other is an object whose value is not the stored one: nothing the
	// server said applies to it
	other := func(obj map[string]any) map[string]any {
		out := clone(obj)
		for _, s := range readOnly {
			delete(out, s.Name)
		}
		return out
	}
	if !a.MultiValued {
		old, isObject := was.(map[string]any)
		obj, ok := value.(map[string]any)
		if !isObject || !ok {
			return value, nil
		}
		if _, stored := find(old, "value"); id != nil && id.Mutability != scim.Immutable && !doc.Equal(stored, obj["value"]) {
			return other(obj), nil
		}
		out := clone(obj)
		return out, keep(a.SubAttributes, old, out, prefix)
	}
	list, isList := value.([]any)
	if readOnly == nil || !isList {
		return value, nil
	}
	stored, _ := was.([]any)
	if slices.EqualFunc(stored, list, func(old, sent any) bool {
		x, isObject := old.(map[string]any)
		y, ok := sent.(map[string]any)
		return isObject && ok && doc.Equal(other(x), other(y))
	}) {
		return was, nil // a PUT of the list as it was, without what a client cannot write
	}
	if id == nil {
		return value, nil
	}
	byValue := map[string]map[string]any{}
	for _, e := range stored {
		if obj, ok := e.(map[string]any); ok {
			if _, v := find(obj, "value"); v != nil {
				if text, ok := v.(string); ok {
					byValue[text] = obj
				}
			}
		}
	}
	out := make([]any, len(list))
	for i, e := range list {
		obj, ok := e.(map[string]any)
		if !ok {
			out[i] = e
			continue
		}
		v, _ := obj["value"].(string)
		merged := other(obj)
		if err := keep(readOnly, byValue[v], merged, prefix); err != nil {
			return nil, err
		}
		out[i] = merged
	}
	return out, nil
}

// kept reports whether any of these attributes is not wholly the client's
func kept(rows []*scim.Attribute) bool {
	for _, a := range rows {
		if a.Mutability == scim.ReadOnly || a.Mutability == scim.Immutable || kept(a.SubAttributes) {
			return true
		}
	}
	return false
}

// openStored returns the data of an extension as a map of its own
func openStored(v any, rows []*scim.Attribute) map[string]any {
	switch x := v.(type) {
	case json.RawMessage:
		decoded, _ := doc.Decode(x)
		m, _ := decoded.(map[string]any)
		schema.Stored(m, rows)
		return m
	case map[string]any:
		return x
	}
	return nil
}

// find looks a name up in stored data, whose spelling is the store's
func find(m map[string]any, name string) (spelled string, v any) {
	if v, ok := m[name]; ok {
		return name, v
	}
	for key, v := range m {
		if strings.EqualFold(key, name) {
			return key, v
		}
	}
	return name, nil
}

func isURN(name string) bool { return len(name) > 4 && strings.EqualFold(name[:4], "urn:") }

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for key, v := range m {
		out[key] = v
	}
	return out
}

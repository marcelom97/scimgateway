package schema

import (
	"maps"
	"slices"
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Named returns the value of an attribute, or of its sub-attribute sub, with
// null for an empty text where the attribute names one resource, as manager
// does (see [quirk.EmptyReference]). An object without an id is null as a
// whole: what else it says is about nobody. Every other value is returned as
// it is.
func (o Options) Named(row *scim.Attribute, sub string, v any) any {
	if !o.namesOne(row) {
		return v
	}
	if sub != "" {
		if v == "" && strings.EqualFold(sub, "value") {
			return nil
		}
		return v
	}
	one := v
	if list, isList := v.([]any); isList && len(list) == 1 {
		one = list[0] // see [quirk.ValueForComplex]
	}
	if one == "" {
		return nil
	}
	obj, _ := one.(map[string]any)
	id, sent, more := any(nil), false, false
	for _, key := range slices.Sorted(maps.Keys(obj)) { // of two spellings the same one wins as in put
		switch sub := row.Sub(key); {
		case sub == nil || sub.Mutability == scim.ReadOnly:
		case strings.EqualFold(key, "value"):
			if !sent || key == sub.Name {
				id, sent = obj[key], true
			}
		case !doc.Empty(obj[key]) && obj[key] != "":
			more = true
		}
	}
	// null beside something else, such as a $ref, is a client that writes out
	// what it does not know
	if sent && (id == "" || id == nil && !more) {
		return nil
	}
	return v
}

// IsID reports whether sub is the id in an attribute that names one resource,
// such as manager.value. When it goes, so does what stands beside it.
func (o Options) IsID(row *scim.Attribute, sub string) bool {
	return o.namesOne(row) && strings.EqualFold(sub, "value")
}

func (o Options) namesOne(row *scim.Attribute) bool {
	return o.Quirks.Has(quirk.EmptyReference) && row != nil && !row.MultiValued && row.Sub("$ref") != nil
}

// MapReferences returns a request body in which every value that names a
// resource has gone through f. Which values do is in the schema: those of a
// complex attribute with a $ref, such as members and manager. The body is
// as the client wrote it, names in any case, and is not changed.
func MapReferences(body map[string]any, t *scim.ResourceType, f func(string) string) map[string]any {
	out := make(map[string]any, len(body))
	for key, v := range body {
		out[key] = v
		path, err := scim.ParsePath(key, scim.ParseOptions{Type: t, Target: true})
		if err != nil {
			continue
		}
		members, isObject := v.(map[string]any)
		if isObject && path.Name == "" && path.Schema == "" { // the core schema's URN: more of the same
			out[key] = MapReferences(members, t, f)
			continue
		}
		if isObject && path.Name == "" { // an extension
			inside := make(map[string]any, len(members))
			for name, e := range members {
				inside[name] = MapReference(t, path.Schema, name, "", e, f)
			}
			out[key] = inside
			continue
		}
		out[key] = MapReference(t, path.Schema, path.Name, path.Sub, v, f)
	}
	return out
}

// MapReference is MapReferences for the value of one attribute or
// sub-attribute
func MapReference(t *scim.ResourceType, urn, name, sub string, v any, f func(string) string) any {
	row, _, _ := t.Lookup(urn, name, sub)
	if row == nil || row.Sub("$ref") == nil || sub != "" && !strings.EqualFold(sub, "value") {
		return v
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case string: // the value itself, as Entra ID sends a manager
			return f(x)
		case []any:
			out := make([]any, len(x))
			for i, e := range x {
				out[i] = walk(e)
			}
			return out
		case map[string]any:
			out := make(map[string]any, len(x))
			for key, e := range x {
				out[key] = e
				if text, isText := e.(string); isText && strings.EqualFold(key, "value") {
					out[key] = f(text)
				}
			}
			return out
		}
		return v
	}
	return walk(v)
}

package schema

import (
	"maps"
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Named returns the value of an attribute, or of its sub-attribute sub, with
// null for an empty text where the attribute names one resource, as manager
// does (see [quirk.EmptyReference]). Every other value is returned as it is.
func (o Options) Named(row *scim.Attribute, sub string, v any) any {
	if row == nil || row.MultiValued || row.Sub("$ref") == nil || !o.Quirks.Has(quirk.EmptyReference) {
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
	for key, value := range obj {
		if value == "" && strings.EqualFold(key, "value") {
			obj = maps.Clone(obj)
			obj[key] = nil
			return obj
		}
	}
	return v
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

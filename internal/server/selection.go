package server

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// selection is which attributes a response holds: what the request says in
// attributes and excludedAttributes (RFC 7644 section 3.9), and what the
// "returned" column of the schema says (RFC 7643 section 7).
type selection struct {
	named  bool // the request says something
	only   tree // nil: everything
	except tree
	rows   []*scim.Attribute // common and core attributes, and each extension as if it were one
	plain  bool              // nothing to leave out
	store  scim.Projection   // the top-level attributes the store has to read for it
}

// tree holds attribute names in lower case, level by level. A name with a
// nil tree stands for the whole attribute.
type tree map[string]tree

func (t tree) add(names ...string) {
	name := strings.ToLower(names[0])
	child, has := t[name]
	switch {
	case has && child == nil: // the whole attribute is in already
	case len(names) == 1:
		t[name] = nil
	default:
		if !has {
			child = tree{}
			t[name] = child
		}
		child.add(names[1:]...)
	}
}

// selection reads attributes and excludedAttributes. Each entry is a path
// as in a filter: a name in any case, with a sub-attribute, or under a
// schema URN. An attribute that does not exist selects nothing.
func (s *Server) selection(k *service.Kind, q url.Values) (selection, error) {
	t := k.Type
	out := selection{rows: append(t.Common(), t.Schema.Attributes...)}
	for _, e := range t.Extensions {
		out.rows = append(out.rows, &scim.Attribute{Name: e.Schema.ID, Type: scim.Complex, SubAttributes: e.Schema.Attributes})
	}
	opts := s.Service.ParseOptions(k)
	opts.Target = true // naming a never-returned attribute is no error; there is nothing to return
	read := func(param string) (tree, error) {
		if q.Get(param) == "" {
			return nil, nil
		}
		names := strings.Split(q.Get(param), ",")
		if s.MaxPaths > 0 && len(names) > s.MaxPaths {
			return nil, scim.Errorf(scimerr.ErrTooLarge, "at most %d attribute paths", s.MaxPaths)
		}
		into := tree{} // not nil: a list that names nothing selects nothing
		for _, name := range names {
			if name = strings.TrimSpace(name); name == "" {
				continue
			}
			path, err := scim.ParsePath(name, opts)
			isURN := len(name) > 4 && strings.EqualFold(name[:4], "urn:") && !strings.ContainsAny(name, " \t\"[]")
			if isURN && (err != nil || path.Schema != "" && !path.Attr.Known) {
				into.add(name) // also an extension nobody registered, whose URN can look like a path
			}
			switch {
			case err != nil && isURN:
			case err != nil || path.Where != nil:
				return nil, scim.Errorf(scim.ErrInvalidPath, "%s: %q is not an attribute path", param, name)
			case path.Schema != "" && path.Name == "":
				into.add(path.Schema)
			case path.Schema != "" && path.Sub == "":
				into.add(path.Schema, path.Name)
			case path.Schema != "":
				into.add(path.Schema, path.Name, path.Sub)
			case path.Name == "": // the core schema's URN alone names no attribute
			case path.Sub == "":
				into.add(path.Name)
			default:
				into.add(path.Name, path.Sub)
			}
		}
		return into, nil
	}
	var err error
	if out.only, err = read("attributes"); err != nil {
		return out, err
	}
	if out.except, err = read("excludedAttributes"); err != nil {
		return out, err
	}
	if out.only != nil && out.except != nil {
		return out, scim.Errorf(scim.ErrInvalidValue, "attributes and excludedAttributes are mutually exclusive") // RFC 7644 section 3.9
	}
	out.named = out.only != nil || out.except != nil
	out.plain = !out.named && !anyReturned(out.rows, scim.ReturnedRequest)
	out.store = out.projection()
	return out, nil
}

func anyReturned(rows []*scim.Attribute, r scim.Returned) bool {
	for _, a := range rows {
		if a.Returned == r || anyReturned(a.SubAttributes, r) {
			return true
		}
	}
	return false
}

func rowOf(rows []*scim.Attribute, name string) *scim.Attribute {
	for _, a := range rows {
		if strings.EqualFold(a.Name, name) {
			return a
		}
	}
	return nil
}

// projection is the selection as a store sees it: top-level attributes
func (s selection) projection() scim.Projection {
	dropped := func(name string) bool {
		row := rowOf(s.rows, name)
		child, has := s.except[strings.ToLower(name)]
		return has && child == nil && (row == nil || row.Returned != scim.ReturnedAlways && !anyReturned(row.SubAttributes, scim.ReturnedAlways))
	}
	var names []string
	if s.only == nil {
		for name := range s.except {
			if dropped(name) {
				names = append(names, name)
			}
		}
		for _, a := range s.rows {
			if a.Returned == scim.ReturnedRequest {
				names = append(names, a.Name)
			}
		}
		if names == nil {
			return scim.Projection{}
		}
		return scim.Except(names...)
	}
	for name := range s.only {
		if !dropped(name) {
			names = append(names, name)
		}
	}
	for _, a := range s.rows {
		if a.Returned == scim.ReturnedAlways || anyReturned(a.SubAttributes, scim.ReturnedAlways) {
			names = append(names, a.Name) // id at least, so the list is never empty, which would mean everything
		}
	}
	return scim.Only(names...)
}

// apply returns the part of a resource that is selected. It copies what it
// changes and nothing else.
func (s selection) apply(d map[string]any) map[string]any {
	if s.plain {
		return d
	}
	return pick(s.rows, d, s.only, s.except)
}

func pick(rows []*scim.Attribute, m map[string]any, only, except tree) map[string]any {
	out := make(map[string]any, len(m))
	for key, v := range m {
		name := strings.ToLower(key)
		var row scim.Attribute
		if r := rowOf(rows, key); r != nil {
			row = *r
		}
		wanted, isWanted := only[name]
		dropped, isDropped := except[name]
		always := row.Returned == scim.ReturnedAlways
		switch {
		case always:
			wanted, isWanted = nil, true
			isDropped = isDropped && dropped != nil // a part of it can still be left out
		case only == nil:
			isWanted = row.Returned != scim.ReturnedRequest
		}
		if !isWanted || isDropped && dropped == nil {
			if !anyReturned(row.SubAttributes, scim.ReturnedAlways) {
				continue
			}
			wanted, dropped = tree{}, nil // only what is always returned inside it
		}
		if wanted == nil && dropped == nil && !anyReturned(row.SubAttributes, scim.ReturnedRequest) {
			out[key] = v
			continue
		}
		if v, ok := inside(row.SubAttributes, v, wanted, dropped); ok {
			out[key] = v
		}
	}
	return out
}

// inside applies the selection to the sub-attributes of a value: of an
// object, of each object of a list, of an extension that is still raw
func inside(rows []*scim.Attribute, v any, only, except tree) (any, bool) {
	if raw, isRaw := v.(json.RawMessage); isRaw {
		v, _ = doc.Decode(raw)
	}
	switch x := v.(type) {
	case map[string]any:
		m := pick(rows, x, only, except)
		return m, len(m) > 0
	case []any:
		var list []any
		for _, e := range x {
			if e, ok := inside(rows, e, only, except); ok {
				list = append(list, e)
			}
		}
		return list, len(list) > 0
	}
	return v, only == nil || len(only) > 0 // a plain value has no inside: all of it, when some was asked for
}

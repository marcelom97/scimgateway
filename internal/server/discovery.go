package server

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/marcelom97/scimgateway/v2/scim"
)

// The discovery documents are a rendering of the mount's frozen schema
// tables and of what its stores declared. v1 served 250 lines of literals
// that said the same for every plugin, whatever the plugin could do, and
// that disagreed with the engine (manager.displayName was read-only in
// /Schemas and writable by PATCH). Here the engine and /Schemas read the
// same rows.

func (s *Server) discover(w http.ResponseWriter, r *http.Request, m *Mount, endpoint, escapedID string) {
	id, _ := url.PathUnescape(escapedID)
	base := s.BaseURL + m.Path
	var all []any
	switch endpoint {
	case "ServiceProviderConfig":
		s.send(w, r, m, http.StatusOK, nil, s.serviceProviderConfig(m, base))
		return
	case "ResourceTypes":
		for _, t := range m.Types {
			all = append(all, resourceType(t, base))
		}
	case "Schemas":
		for _, t := range m.Types {
			all = append(all, schemaDoc(t.Schema, base))
			for _, e := range t.Extensions {
				all = append(all, schemaDoc(e.Schema, base))
			}
		}
	}
	if id == "" {
		// Discovery lists are not filtered or paged (RFC 7644 section 4). A
		// filter is ignored, as in v1; the RFC's 403 for it is a SHOULD that
		// no client in the fixtures needs.
		s.send(w, r, m, http.StatusOK, nil, map[string]any{
			"schemas": []string{listSchema}, "totalResults": len(all), "startIndex": 1, "itemsPerPage": len(all), "Resources": all,
		})
		return
	}
	for _, one := range all {
		if strings.EqualFold(one.(map[string]any)["id"].(string), id) {
			s.send(w, r, m, http.StatusOK, nil, one)
			return
		}
	}
	s.fail(w, r, m, scim.Errorf(scim.ErrNotFound, "no such %s", strings.TrimSuffix(endpoint, "s")))
}

func resourceType(t *scim.ResourceType, base string) map[string]any {
	extensions := make([]any, len(t.Extensions))
	for i, e := range t.Extensions {
		extensions[i] = map[string]any{"schema": e.Schema.ID, "required": e.Required}
	}
	return map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
		"id":      t.Name, "name": t.Name, "description": t.Description, "endpoint": t.Endpoint,
		"schema": t.Schema.ID, "schemaExtensions": extensions,
		"meta": map[string]any{"resourceType": "ResourceType", "location": base + "/ResourceTypes/" + t.Name},
	}
}

func schemaDoc(schema *scim.Schema, base string) map[string]any {
	return map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
		"id":      schema.ID, "name": schema.Name, "description": schema.Description,
		"attributes": attributes(schema.Attributes),
		"meta":       map[string]any{"resourceType": "Schema", "location": base + "/Schemas/" + schema.ID},
	}
}

func attributes(rows []*scim.Attribute) []any {
	out := make([]any, len(rows))
	for i, a := range rows {
		row := map[string]any{
			"name": a.Name, "type": a.Type.String(), "multiValued": a.MultiValued, "description": a.Description,
			"required": a.Required, "mutability": a.Mutability.String(), "returned": a.Returned.String(),
		}
		if a.Type != scim.Complex && a.Type != scim.Boolean {
			row["caseExact"], row["uniqueness"] = a.CaseExact, a.Uniqueness.String()
		}
		if len(a.CanonicalValues) > 0 {
			row["canonicalValues"] = a.CanonicalValues
		}
		if len(a.ReferenceTypes) > 0 {
			row["referenceTypes"] = a.ReferenceTypes
		}
		if len(a.SubAttributes) > 0 {
			row["subAttributes"] = attributes(a.SubAttributes)
		}
		out[i] = row
	}
	return out
}

// serviceProviderConfig says what this mount can do, from what its stores
// declared and from the limits. A feature is announced when every resource
// type of the mount has it.
func (s *Server) serviceProviderConfig(m *Mount, base string) map[string]any {
	sort, versions, maxResults := true, true, s.MaxPageSize
	for _, c := range m.Caps {
		sort, versions = sort && c.Sort, versions && !c.NoVersions
		if c.MaxCount > 0 {
			maxResults = min(maxResults, c.MaxCount)
		}
	}
	password := false
	for _, t := range m.Types {
		password = password || t.Schema.Attr("password") != nil
	}
	schemes := []any{}
	for i, scheme := range m.Auth.Schemes() {
		row := map[string]any{"type": scheme.Type, "name": scheme.Name, "description": scheme.Description, "primary": i == 0}
		if scheme.SpecURI != "" {
			row["specUri"] = scheme.SpecURI
		}
		if scheme.DocumentationURI != "" {
			row["documentationUri"] = scheme.DocumentationURI
		}
		schemes = append(schemes, row)
	}
	supported := func(yes bool) map[string]any { return map[string]any{"supported": yes} }
	return map[string]any{
		"schemas":               []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri":      "https://pkg.go.dev/github.com/marcelom97/scimgateway/v2",
		"patch":                 supported(true),
		"bulk":                  map[string]any{"supported": true, "maxOperations": s.MaxBulkOperations, "maxPayloadSize": s.MaxBulkBytes},
		"filter":                map[string]any{"supported": true, "maxResults": maxResults},
		"changePassword":        supported(password),
		"sort":                  supported(sort),
		"etag":                  supported(versions),
		"authenticationSchemes": schemes,
		"meta":                  map[string]any{"resourceType": "ServiceProviderConfig", "location": base + "/ServiceProviderConfig"},
	}
}

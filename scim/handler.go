package scim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const (
	SchemaListResponse = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaError        = "urn:ietf:params:scim:api:messages:2.0:Error"
	SchemaUser         = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup        = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaPatchOp      = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

// Handler handles HTTP requests and routing for SCIM endpoints
type Handler struct {
	baseURL    string
	maxResults int // page size limit; 0 means the default
}

// NewHandler creates a new SCIM handler
func NewHandler(baseURL string) *Handler {
	return &Handler{
		baseURL: baseURL,
	}
}

// WriteError writes a SCIM error response
func (h *Handler) WriteError(w http.ResponseWriter, status int, detail string, scimType string) {
	err := Error{
		Schemas:  []string{SchemaError},
		Status:   strconv.Itoa(status),
		Detail:   detail,
		ScimType: scimType,
	}
	body, _ := json.Marshal(err) // an Error always encodes
	writeBody(w, status, body)
}

// WriteJSON writes a successful JSON response. The data is encoded before the
// status is sent, so a value that cannot be encoded is a 500 error rather
// than the given status with a truncated body.
func (h *Handler) WriteJSON(w http.ResponseWriter, status int, data any) {
	body, err := json.Marshal(data)
	if err != nil {
		// The headers set for the resource do not describe an error
		w.Header().Del("ETag")
		w.Header().Del("Location")
		h.WriteError(w, http.StatusInternalServerError, "the response could not be encoded", "")
		return
	}
	writeBody(w, status, body)
}

// writeBody sends a SCIM JSON response. An error writing the body means the
// client went away after the status was sent, which cannot be reported.
func writeBody(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

// ParseQueryParams extracts SCIM query parameters from the request
// Returns an error if both attributes and excludedAttributes are specified (RFC 7644 Section 3.9)
func (h *Handler) ParseQueryParams(r *http.Request) (QueryParams, error) {
	params := QueryParams{
		StartIndex: 1,
		Count:      100,
		SortOrder:  "ascending",
	}

	query, err := readQuery(r)
	if err != nil {
		return params, err
	}

	if filter := query.Get("filter"); filter != "" {
		params.Filter = filter
	}

	// Parse attributes parameter
	hasAttributes := false
	if attrs := query.Get("attributes"); attrs != "" {
		params.Attributes = strings.Split(attrs, ",")
		for i := range params.Attributes {
			params.Attributes[i] = strings.TrimSpace(params.Attributes[i])
		}
		hasAttributes = true
	}

	// Parse excludedAttributes parameter
	hasExcluded := false
	if excludedAttr := query.Get("excludedAttributes"); excludedAttr != "" {
		params.ExcludedAttr = strings.Split(excludedAttr, ",")
		for i := range params.ExcludedAttr {
			params.ExcludedAttr[i] = strings.TrimSpace(params.ExcludedAttr[i])
		}
		hasExcluded = true
	}

	// RFC 7644 Section 3.9: attributes and excludedAttributes are mutually exclusive
	if hasAttributes && hasExcluded {
		return params, fmt.Errorf("attributes and excludedAttributes are mutually exclusive")
	}
	if err := checkAttributeNames(params); err != nil {
		return params, err
	}

	if startIndex := query.Get("startIndex"); startIndex != "" {
		if idx, err := strconv.Atoi(startIndex); err == nil && idx > 0 {
			params.StartIndex = idx
		}
	}

	if count := query.Get("count"); count != "" {
		if c, err := strconv.Atoi(count); err == nil && c > 0 {
			params.Count = c
		}
	}

	if sortBy := query.Get("sortBy"); sortBy != "" {
		params.SortBy = sortBy
	}

	if sortOrder := query.Get("sortOrder"); sortOrder != "" {
		params.SortOrder = strings.ToLower(sortOrder)
	}

	// Cap count at the advertised filter.maxResults
	normalizePaging(&params, h.maxResults)

	return params, nil
}

// GetResourceLocation returns the location URL for a resource
func (h *Handler) GetResourceLocation(pluginName, resourceType, id string) string {
	return fmt.Sprintf("%s/%s/%s/%s", h.baseURL, pluginName, resourceType, id)
}

// ExtractPluginAndID extracts plugin name and resource ID from the request path
// Expected format: /{plugin}/Users/{id} or /{plugin}/Groups/{id}
//
// Deprecated: the server routes requests itself and does not use it. It will
// be removed in v2.
func (h *Handler) ExtractPluginAndID(path string) (plugin, resourceType, id string, err error) {
	parts := strings.Split(strings.Trim(path, "/"), "/")

	if len(parts) < 2 {
		return "", "", "", fmt.Errorf("invalid path format")
	}

	plugin = parts[0]
	resourceType = parts[1]

	if len(parts) >= 3 {
		id = parts[2]
	}

	return plugin, resourceType, id, nil
}

package scim

import (
	"encoding/json"
	"net/http"
	"slices"
)

const (
	SchemaSearchRequest = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
)

// SearchRequest represents a SCIM search request
type SearchRequest struct {
	Schemas            []string `json:"schemas"`
	Attributes         []string `json:"attributes,omitempty"`
	ExcludedAttributes []string `json:"excludedAttributes,omitempty"`
	Filter             string   `json:"filter,omitempty"`
	SortBy             string   `json:"sortBy,omitempty"`
	SortOrder          string   `json:"sortOrder,omitempty"`
	StartIndex         int      `json:"startIndex,omitempty"`
	Count              int      `json:"count,omitempty"`
}

// handleSearch handles POST /.search
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request, plugin PluginGetter) {
	if r.Method != http.MethodPost {
		s.handler.WriteError(w, http.StatusMethodNotAllowed, "Method not allowed", "invalidMethod")
		return
	}

	body, ok := s.readBody(w, r)
	if !ok {
		return
	}

	var searchReq SearchRequest
	if err := json.Unmarshal(body, &searchReq); err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid JSON", "invalidSyntax")
		return
	}

	// Validate schemas
	validSchema := slices.Contains(searchReq.Schemas, SchemaSearchRequest)
	if !validSchema {
		s.handler.WriteError(w, http.StatusBadRequest, "Invalid schema", "invalidValue")
		return
	}

	// Convert to QueryParams
	params := QueryParams{
		Filter:       searchReq.Filter,
		Attributes:   searchReq.Attributes,
		ExcludedAttr: searchReq.ExcludedAttributes,
		StartIndex:   searchReq.StartIndex,
		Count:        searchReq.Count,
		SortBy:       searchReq.SortBy,
		SortOrder:    searchReq.SortOrder,
	}

	// Defaults and limits for startIndex and count, as for GET
	normalizePaging(&params)

	if scimErr := checkQueryAttributes(params); scimErr != nil {
		s.handler.WriteSCIMError(w, scimErr)
		return
	}

	pluginName := r.PathValue("plugin")

	// Search across both Users and Groups
	var allResources []any

	// Get users
	usersResp, err := plugin.GetUsers(r.Context(), params)
	if err != nil {
		s.logSearchError(r, err)
	} else {
		for _, user := range usersResp.Resources {
			allResources = append(allResources, s.prepareUser(user, pluginName))
		}
	}

	// Get groups
	groupsResp, err := plugin.GetGroups(r.Context(), params)
	if err != nil {
		s.logSearchError(r, err)
	} else {
		for _, group := range groupsResp.Resources {
			allResources = append(allResources, s.prepareGroup(group, pluginName))
		}
	}

	// Apply filtering, sorting, and pagination to combined results
	filtered, err := FilterByFilter(allResources, params.Filter)
	if err != nil {
		s.handler.WriteError(w, http.StatusBadRequest, err.Error(), "invalidFilter")
		return
	}

	sorted := SortResources(filtered, params.SortBy, params.SortOrder)
	paged, startIndex, itemsPerPage := ApplyPagination(sorted, params.StartIndex, params.Count)

	// Apply attribute selection
	selector := NewAttributeSelector(params.Attributes, params.ExcludedAttr)
	resources, err := selector.FilterResources(paged)
	if err != nil {
		s.handler.WriteError(w, http.StatusInternalServerError, "Failed to select attributes", "")
		return
	}

	response := &ListResponse[any]{
		Schemas:      []string{SchemaListResponse},
		TotalResults: len(filtered),
		StartIndex:   startIndex,
		ItemsPerPage: itemsPerPage,
		Resources:    resources,
	}

	s.handler.WriteJSON(w, http.StatusOK, response)
}

// logSearchError logs a plugin error that search leaves out of its results.
// A *SCIMError, such as an invalid filter, is the client's mistake and is not logged.
func (s *Server) logSearchError(r *http.Request, err error) {
	if _, ok := asSCIMError(err); !ok {
		s.logPluginError(r, err, http.StatusInternalServerError)
	}
}

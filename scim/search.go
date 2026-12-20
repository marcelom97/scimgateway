package scim

import (
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"strings"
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
	searchUsers, searchGroups := searchScope(r.URL.Path)

	// Each resource type is asked for its first startIndex-1+count matches,
	// sorted, so that the requested page can be cut from their combination
	fetch := params
	fetch.StartIndex = 1
	fetch.Count = params.Count
	if params.StartIndex-1 > math.MaxInt-params.Count {
		fetch.Count = math.MaxInt
	} else {
		fetch.Count += params.StartIndex - 1
	}
	fetch.Attributes, fetch.ExcludedAttr = nil, nil

	resources := []any{}
	total := 0

	if searchUsers {
		users, err := plugin.GetUsers(r.Context(), fetch)
		if err != nil {
			s.handlePluginError(w, r, err, http.StatusInternalServerError, "internalError")
			return
		}
		total += users.TotalResults
		for _, user := range users.Resources {
			resources = append(resources, s.versioned(s.prepareUser(user, pluginName)))
		}
	}

	if searchGroups {
		groups, err := plugin.GetGroups(r.Context(), fetch)
		if err != nil {
			s.handlePluginError(w, r, err, http.StatusInternalServerError, "internalError")
			return
		}
		total += groups.TotalResults
		for _, group := range groups.Resources {
			resources = append(resources, s.versioned(s.prepareGroup(group, pluginName)))
		}
	}

	if searchUsers && searchGroups && params.SortBy != "" {
		resources = SortResources(resources, params.SortBy, params.SortOrder)
	}
	page := pageBounds(resources, params.StartIndex, params.Count)

	// Apply attribute selection
	selector := NewAttributeSelector(params.Attributes, params.ExcludedAttr)
	selected, err := selector.FilterResources(page)
	if err != nil {
		s.handler.WriteError(w, http.StatusInternalServerError, "Failed to select attributes", "")
		return
	}
	if selected == nil {
		selected = []any{}
	}

	response := &ListResponse[any]{
		Schemas:      []string{SchemaListResponse},
		TotalResults: total,
		StartIndex:   params.StartIndex,
		ItemsPerPage: len(selected),
		Resources:    selected,
	}

	s.handler.WriteJSON(w, http.StatusOK, response)
}

// searchScope returns the resource types a search request covers: a search on
// /Users or /Groups is scoped to that type (RFC 7644 section 3.4.3)
func searchScope(path string) (users, groups bool) {
	switch {
	case strings.HasSuffix(path, "/Users/.search"):
		return true, false
	case strings.HasSuffix(path, "/Groups/.search"):
		return false, true
	default:
		return true, true
	}
}

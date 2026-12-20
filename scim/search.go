package scim

import (
	"encoding/json"
	"fmt"
	"math"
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

// searchScope is the resource types a search route covers
type searchScope struct {
	users, groups bool
}

// sortedSearchWindow bounds how far a search over users and groups sorted by
// an attribute can page: the page is cut from the first startIndex-1+count
// values of each type, merged
func (s *Server) sortedSearchWindow() int {
	if s.limits.MaxResults > math.MaxInt/10 {
		return math.MaxInt
	}
	return 10 * s.limits.MaxResults
}

// handleSearch handles POST /.search and the searches on /Users and /Groups
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request, plugin PluginGetter, scope searchScope) {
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
	normalizePaging(&params, s.limits.MaxResults)

	if scimErr := checkQueryAttributes(params); scimErr != nil {
		s.handler.WriteSCIMError(w, scimErr)
		return
	}

	pluginName := r.PathValue("plugin")

	// Attribute selection is applied to the page below, after versioning
	query := params
	query.Attributes, query.ExcludedAttr = nil, nil

	// count 0 asks for totalResults only (RFC 7644 section 3.4.2.4)
	countOnly := searchRequestsCountOnly(body)
	if countOnly {
		query.Count = 1
	}

	users := func(q QueryParams) (*ListResponse[*User], error) { return listUsers(r.Context(), plugin, q) }
	groups := func(q QueryParams) (*ListResponse[*Group], error) { return listGroups(r.Context(), plugin, q) }

	var page []any
	var total int
	var err error
	switch {
	case scope.users && !scope.groups:
		page, total, err = searchOne(users, query, func(u *User) any { return s.versioned(s.prepareUser(u, pluginName)) })
	case scope.groups && !scope.users:
		page, total, err = searchOne(groups, query, func(g *Group) any { return s.versioned(s.prepareGroup(g, pluginName)) })
	case params.SortBy == "":
		page, total, err = s.searchUsersThenGroups(users, groups, query, pluginName)
	default:
		page, total, err = s.searchSorted(users, groups, query, pluginName)
	}
	if err != nil {
		s.handlePluginError(w, r, err, http.StatusInternalServerError, "internalError")
		return
	}
	if countOnly {
		page = nil
	}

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

// searchOne searches one resource type, passing the page through
func searchOne[T any](list func(QueryParams) (*ListResponse[*T], error), query QueryParams, prepare func(*T) any) ([]any, int, error) {
	resp, err := list(query)
	if err != nil {
		return nil, 0, err
	}
	// Never more than the page size, also from a plugin that ignores it
	resources := resp.Resources
	if query.Count > 0 && len(resources) > query.Count {
		resources = resources[:query.Count]
	}
	page := make([]any, 0, len(resources))
	for _, resource := range resources {
		page = append(page, prepare(resource))
	}
	return page, resp.TotalResults, nil
}

// searchUsersThenGroups pages through users first and then groups, so each
// type is asked only for the part of the page it fills
func (s *Server) searchUsersThenGroups(users func(QueryParams) (*ListResponse[*User], error), groups func(QueryParams) (*ListResponse[*Group], error), query QueryParams, pluginName string) ([]any, int, error) {
	prepareUser := func(u *User) any { return s.versioned(s.prepareUser(u, pluginName)) }
	prepareGroup := func(g *Group) any { return s.versioned(s.prepareGroup(g, pluginName)) }

	page, userTotal, err := searchOne(users, query, prepareUser)
	if err != nil {
		return nil, 0, err
	}

	// Groups continue where users end. A plugin may return a short page of
	// users before the end; groups then wait for the next page, so that no
	// user is skipped. Groups are asked for at least one value, because a
	// count of zero means "all" to the adapter, and for their total.
	groupQuery := query
	groupQuery.StartIndex = max(1, query.StartIndex-userTotal)
	if query.StartIndex <= userTotal {
		groupQuery.StartIndex = 1
	}
	remaining := query.Count - len(page)
	if query.StartIndex-1+len(page) < userTotal {
		remaining = 0
	}
	groupQuery.Count = max(remaining, 1)

	groupPage, groupTotal, err := searchOne(groups, groupQuery, prepareGroup)
	if err != nil {
		return nil, 0, err
	}
	if remaining > 0 {
		page = append(page, groupPage[:min(remaining, len(groupPage))]...)
	}
	return page, userTotal + groupTotal, nil
}

// searchSorted searches users and groups sorted by one attribute. Each type is
// asked for its first startIndex-1+count values, sorted, and the page is cut
// from their combination, so the window is bounded.
func (s *Server) searchSorted(users func(QueryParams) (*ListResponse[*User], error), groups func(QueryParams) (*ListResponse[*Group], error), query QueryParams, pluginName string) ([]any, int, error) {
	if window := s.sortedSearchWindow(); query.StartIndex-1 > window-query.Count {
		return nil, 0, ErrTooMany(fmt.Sprintf("a search over users and groups sorted by an attribute can page through the first %d results; search /Users or /Groups instead", window))
	}
	fetch := query
	fetch.StartIndex = 1
	fetch.Count = query.StartIndex - 1 + query.Count

	userPage, userTotal, err := searchOne(users, fetch, func(u *User) any { return s.versioned(s.prepareUser(u, pluginName)) })
	if err != nil {
		return nil, 0, err
	}
	groupPage, groupTotal, err := searchOne(groups, fetch, func(g *Group) any { return s.versioned(s.prepareGroup(g, pluginName)) })
	if err != nil {
		return nil, 0, err
	}

	merged := SortResources(append(userPage, groupPage...), query.SortBy, query.SortOrder)
	return pageBounds(merged, query.StartIndex, query.Count), userTotal + groupTotal, nil
}

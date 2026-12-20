package scim

import (
	"encoding/json"
	"sort"
	"time"
)

// ApplyResourceFilter applies a SCIM filter expression to a slice of resources
// Returns filtered resources or an error if the filter is invalid
func ApplyResourceFilter[T any](resources []T, filter string) ([]T, error) {
	if filter == "" {
		return resources, nil
	}

	parser := NewFilterParser(filter)
	expr, err := parser.Parse()
	if err != nil {
		return nil, ErrInvalidFilter(err.Error())
	}

	if expr == nil {
		return resources, nil
	}

	result := make([]T, 0)
	for _, resource := range resources {
		if expr.Matches(resource) {
			result = append(result, resource)
		}
	}

	return result, nil
}

// ApplyResourcePagination applies SCIM pagination to a slice of resources
// Returns paginated slice, actual startIndex, and items per page
func ApplyResourcePagination[T any](resources []T, startIndex, count int) ([]T, int, int) {
	totalResults := len(resources)

	// Ensure startIndex is at least 1
	if startIndex < 1 {
		startIndex = 1
	}

	// If count is 0 or negative, return all results
	if count <= 0 {
		count = totalResults
	}

	paged := pageBounds(resources, startIndex, count)
	if paged == nil {
		paged = []T{} // encoded as "Resources": [] rather than null
	}
	return paged, startIndex, len(paged)
}

// pageBounds returns the page of resources that starts at the 1-based startIndex
// and holds at most count resources. It does not overflow for large values.
func pageBounds[T any](resources []T, startIndex, count int) []T {
	total := len(resources)
	start := min(startIndex-1, total)
	end := total
	if count < total-start {
		end = start + count
	}
	return resources[start:end]
}

// ApplyAttributeSelection applies SCIM attribute selection to resources
// Returns resources with only requested attributes (or excluding specified attributes)
func ApplyAttributeSelection[T any](resources []T, attributes, excludedAttr []string) ([]T, error) {
	// If no attribute selection specified, return as-is
	if len(attributes) == 0 && len(excludedAttr) == 0 {
		return resources, nil
	}

	selector := NewAttributeSelector(attributes, excludedAttr)
	result := make([]T, len(resources))

	for i, resource := range resources {
		filtered, err := selector.FilterResource(resource)
		if err != nil {
			return nil, err
		}

		// Convert back to original type via JSON marshal/unmarshal
		data, err := json.Marshal(filtered)
		if err != nil {
			return nil, err
		}

		var filteredResource T
		if err := json.Unmarshal(data, &filteredResource); err != nil {
			return nil, err
		}

		result[i] = filteredResource
	}

	return result, nil
}

// ProcessListQuery is a convenience function that applies all SCIM query operations
// (filtering, pagination, attribute selection) to a list of resources
func ProcessListQuery[T any](allResources []T, params QueryParams) (*ListResponse[T], error) {
	// Apply filter if provided
	filtered, err := ApplyResourceFilter(allResources, params.Filter)
	if err != nil {
		return nil, err
	}

	totalResults := len(filtered)

	// The default order first, so that resources with equal sort keys keep a
	// stable order between calls, also when the plugin's order changes
	sorted := SortResources(defaultOrder(filtered), params.SortBy, params.SortOrder)

	// Apply pagination
	paged, startIndex, itemsPerPage := ApplyResourcePagination(sorted, params.StartIndex, params.Count)

	// Apply attribute selection
	resources, err := ApplyAttributeSelection(paged, params.Attributes, params.ExcludedAttr)
	if err != nil {
		return nil, err
	}

	return &ListResponse[T]{
		Schemas:      []string{SchemaListResponse},
		TotalResults: totalResults,
		StartIndex:   startIndex,
		ItemsPerPage: itemsPerPage,
		Resources:    resources,
	}, nil
}

// defaultOrder sorts resources by meta.created and then id, so that a plugin
// that returns them in a different order on every call, as a map-backed plugin
// does, still pages without overlaps or gaps. Resources without meta.created
// come last.
func defaultOrder[T any](resources []T) []T {
	type key struct {
		created time.Time
		hasTime bool
		id      string
	}
	keys := make([]key, len(resources))
	for i, r := range resources {
		created, ok := asTime(getAttributeValue(r, "meta.created"))
		id, _ := getAttributeValue(r, "id").(string)
		keys[i] = key{created: created, hasTime: ok, id: id}
	}

	order := make([]int, len(resources))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := keys[order[i]], keys[order[j]]
		if a.hasTime != b.hasTime {
			return a.hasTime
		}
		if c := a.created.Compare(b.created); c != 0 {
			return c < 0
		}
		return a.id < b.id
	})

	sorted := make([]T, len(resources))
	for i, idx := range order {
		sorted[i] = resources[idx]
	}
	return sorted
}

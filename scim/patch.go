package scim

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// PatchProcessor processes SCIM PATCH operations
type PatchProcessor struct{}

// NewPatchProcessor creates a new patch processor
func NewPatchProcessor() *PatchProcessor {
	return &PatchProcessor{}
}

// ApplyPatch applies a PATCH operation to a resource
func (pp *PatchProcessor) ApplyPatch(resource any, patch *PatchOp) error {
	for _, op := range patch.Operations {
		if err := pp.applyOperation(resource, op); err != nil {
			return err
		}
	}
	return nil
}

// applyOperation applies a single patch operation
func (pp *PatchProcessor) applyOperation(resource any, op PatchOperation) error {
	switch strings.ToLower(op.Op) {
	case "add":
		return pp.applyAdd(resource, op)
	case "remove":
		return pp.applyRemove(resource, op)
	case "replace":
		return pp.applyReplace(resource, op)
	default:
		return ErrInvalidValue(fmt.Sprintf("invalid operation: %s", op.Op))
	}
}

// applyAdd applies an ADD operation
func (pp *PatchProcessor) applyAdd(resource any, op PatchOperation) error {
	if op.Path == "" {
		// Add attributes to resource root
		return pp.addToRoot(resource, op.Value)
	}

	path, err := parseWritablePath(op.Path)
	if err != nil {
		return err
	}
	return pp.addToPath(resource, path, op.Value)
}

// applyRemove applies a REMOVE operation
func (pp *PatchProcessor) applyRemove(resource any, op PatchOperation) error {
	if op.Path == "" {
		return ErrNoTarget("path is required for remove operation")
	}

	path, err := parseWritablePath(op.Path)
	if err != nil {
		return err
	}
	return pp.removeFromPath(resource, path)
}

// applyReplace applies a REPLACE operation
func (pp *PatchProcessor) applyReplace(resource any, op PatchOperation) error {
	if op.Path == "" {
		// Replace entire resource
		return pp.replaceRoot(resource, op.Value)
	}

	path, err := parseWritablePath(op.Path)
	if err != nil {
		return err
	}
	return pp.replaceAtPath(resource, path, op.Value)
}

// readOnlyAttributes are the attributes a client must not change (RFC 7643
// section 3.1). The service provider assigns them.
var readOnlyAttributes = []string{"id", "meta"}

func isReadOnlyAttribute(name string) bool {
	for _, attr := range readOnlyAttributes {
		if strings.EqualFold(name, attr) {
			return true
		}
	}
	return false
}

// coreAttributeName returns the top-level core attribute a PATCH path or
// attribute key refers to, in every spelling RFC 7644 section 3.10 allows: all
// facets of an attribute name are case-insensitive, and the name may be
// qualified with the core User or Group schema URN
func coreAttributeName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, urn := range []string{SchemaUser, SchemaGroup} {
		if rest, ok := strings.CutPrefix(n, strings.ToLower(urn)+":"); ok {
			n = rest
			break
		}
	}
	if i := strings.IndexAny(n, ".["); i >= 0 {
		n = n[:i]
	}
	return strings.TrimSpace(n)
}

// targetsReadOnlyAttribute reports whether a PATCH path or attribute key refers
// to id or meta, in any spelling
func targetsReadOnlyAttribute(name string) bool {
	return isReadOnlyAttribute(coreAttributeName(name))
}

// isCoreSchemaURN reports whether name is the core User or Group schema URN,
// which as a path or key holds core attributes
func isCoreSchemaURN(name string) bool {
	n := strings.TrimSpace(name)
	return strings.EqualFold(n, SchemaUser) || strings.EqualFold(n, SchemaGroup)
}

// parseWritablePath parses a PATCH path and rejects paths into read-only attributes
func parseWritablePath(pathStr string) (*Path, error) {
	if targetsReadOnlyAttribute(pathStr) {
		return nil, ErrMutability(fmt.Sprintf("attribute %s is read-only", coreAttributeName(pathStr)))
	}
	return parsePath(pathStr)
}

// checkPatchOperations applies the gateway's rules to a PATCH request before a
// plugin sees it, because a plugin may apply the operations without
// PatchProcessor: paths must be valid and must not target id or meta, and id
// and meta are removed from the value of an operation without a path.
//
// It recognises the spellings the gateway's own parsers understand. A plugin
// that parses paths itself must still refuse id and meta in its own grammar.
func checkPatchOperations(patch *PatchOp) *SCIMError {
	for i, op := range patch.Operations {
		if op.Path != "" {
			if _, err := parseWritablePath(op.Path); err != nil {
				if scimErr, ok := asSCIMError(err); ok && scimErr != nil {
					return scimErr
				}
				return ErrInvalidPath(err.Error())
			}
			// The core schema URN as a path holds core attributes
			if isCoreSchemaURN(op.Path) {
				patch.Operations[i].Value = withoutReadOnly(op.Value)
			}
			continue
		}

		patch.Operations[i].Value = withoutReadOnly(op.Value)
	}
	return nil
}

// withoutReadOnly returns a copy of a PATCH value without id and meta, in any
// spelling, also inside a value keyed by the core schema URN. The client's map
// is not modified.
func withoutReadOnly(value any) any {
	values, ok := value.(map[string]any)
	if !ok {
		return value
	}
	filtered := make(map[string]any, len(values))
	for key, v := range values {
		switch {
		case targetsReadOnlyAttribute(key):
		case isCoreSchemaURN(key):
			filtered[key] = withoutReadOnly(v)
		default:
			filtered[key] = v
		}
	}
	return filtered
}

// addToRoot adds attributes to the resource root
func (pp *PatchProcessor) addToRoot(resource any, value any) error {
	v := reflect.ValueOf(resource)
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}

	if v.Kind() != reflect.Struct {
		return fmt.Errorf("resource must be a struct")
	}

	// Convert value to map
	valueData, err := json.Marshal(value)
	if err != nil {
		return err
	}

	var valueMap map[string]any
	if err := json.Unmarshal(valueData, &valueMap); err != nil {
		return ErrInvalidValue("value must be an object of attributes when path is omitted")
	}

	// Set each attribute
	for key, val := range valueMap {
		// Read-only attributes are ignored rather than rejected: clients such as
		// Okta send the resource's id along with the attributes they change
		if targetsReadOnlyAttribute(key) {
			continue
		}

		field := findField(v, key)
		if !field.IsValid() || !field.CanSet() {
			continue
		}

		if err := pp.setValue(field, val); err != nil {
			return err
		}
	}

	return nil
}

// replaceRoot replaces the entire resource
func (pp *PatchProcessor) replaceRoot(resource any, value any) error {
	return pp.addToRoot(resource, value)
}

// addToPath adds value to a specific path
func (pp *PatchProcessor) addToPath(resource any, path *Path, value any) error {
	v := reflect.ValueOf(resource)
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}

	// Navigate to the target
	target := v
	var parentField reflect.Value // Track the field for map operations

	for i, segment := range path.Segments {
		if i == len(path.Segments)-1 {
			// Last segment - perform the add

			// Check if parent is a map (for extension attributes)
			if parentField.IsValid() && parentField.Kind() == reflect.Map {
				// Initialize map if nil
				if parentField.IsNil() {
					parentField.Set(reflect.MakeMap(parentField.Type()))
				}
				// Set value in map
				valueData, err := json.Marshal(value)
				if err != nil {
					return err
				}
				var val any
				if err := json.Unmarshal(valueData, &val); err != nil {
					return err
				}
				parentField.SetMapIndex(reflect.ValueOf(segment.Attribute), reflect.ValueOf(val))
				return nil
			}

			// Normal struct field access
			field := findField(target, segment.Attribute)
			if !field.IsValid() {
				return ErrNoTarget(fmt.Sprintf("attribute %s not found", segment.Attribute))
			}

			if segment.Filter != nil && !isMultiValued(field) {
				return errFilterOnSingleValued(segment.Attribute)
			}

			if field.Kind() == reflect.Slice || field.Kind() == reflect.Array {
				// Add to array
				return pp.addToArray(field, value, segment.Filter)
			}

			if !field.CanSet() {
				return ErrMutability(fmt.Sprintf("attribute %s is not mutable", segment.Attribute))
			}

			return pp.setValue(field, value)
		}

		// Paths inside an extension map can be one attribute deep. Resolving
		// the next segment on the resource itself let a path such as
		// <extension URN>:meta.created change the resource's own meta.
		if parentField.IsValid() && parentField.Kind() == reflect.Map {
			return ErrNoTarget(fmt.Sprintf("attribute %s not found", segment.Attribute))
		}

		// Navigate deeper
		field := findField(target, segment.Attribute)
		if !field.IsValid() {
			return ErrNoTarget(fmt.Sprintf("attribute %s not found", segment.Attribute))
		}

		if segment.Filter != nil && !isMultiValued(field) {
			return errFilterOnSingleValued(segment.Attribute)
		}

		// Handle intermediate segments with filters (e.g., emails[type eq "work"].value)
		if segment.Filter != nil && (field.Kind() == reflect.Slice || field.Kind() == reflect.Array) {
			// Find the first matching element in the array
			matchFound := false
			var matchedElem reflect.Value
			for j := 0; j < field.Len(); j++ {
				elem := field.Index(j)
				if segment.Filter.Matches(elem.Interface()) {
					matchedElem = elem
					matchFound = true
					break
				}
			}

			if !matchFound {
				// For ADD operations, create a new element with the filter criteria
				// and append it to the array
				elemType := field.Type().Elem()
				newElem, err := pp.createElementFromFilter(elemType, segment.Filter)
				if err != nil {
					return ErrNoTarget(fmt.Sprintf("failed to create element for filter in attribute %s: %v", segment.Attribute, err))
				}

				// Append the new element to the array
				field.Set(reflect.Append(field, newElem))

				// Navigate into the newly created element (last element in array)
				matchedElem = field.Index(field.Len() - 1)
			}

			// Navigate into the matching (or newly created) element
			if matchedElem.Kind() == reflect.Ptr {
				target = matchedElem.Elem()
			} else {
				target = matchedElem
			}
			parentField = reflect.Value{} // Clear parent field
		} else if field.Kind() == reflect.Map {
			// Next segment will access this map
			parentField = field
			// Don't update target for maps - we'll use parentField
		} else if field.Kind() == reflect.Ptr {
			if field.IsNil() {
				// Create new instance
				field.Set(reflect.New(field.Type().Elem()))
			}
			target = field.Elem()
			parentField = reflect.Value{} // Clear parent field
		} else {
			target = field
			parentField = reflect.Value{} // Clear parent field
		}
	}

	return nil
}

// createElementFromFilter creates a new array element with filter criteria applied
// For example, if filter is "type eq \"work\"", it creates an element with type="work"
func (pp *PatchProcessor) createElementFromFilter(elemType reflect.Type, filter *AttributeExpression) (reflect.Value, error) {
	// Create new element
	newElem := reflect.New(elemType).Elem()

	// If filter is a simple equality check (e.g., type eq "work"), set that attribute
	if filter != nil && filter.Operator == "eq" {
		// Find the field to set
		field := findField(newElem, filter.AttributePath)
		if field.IsValid() && field.CanSet() {
			// Set the value from the filter
			if err := pp.setValue(field, filter.Value); err == nil {
				return newElem, nil
			}
		}
	}

	return newElem, nil
}

// removeFromPath removes value from a specific path
func (pp *PatchProcessor) removeFromPath(resource any, path *Path) error {
	v := reflect.ValueOf(resource)
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}

	target := v
	var parentField reflect.Value // Track the field for map operations

	for i, segment := range path.Segments {
		if i == len(path.Segments)-1 {
			// Last segment - perform the remove

			// Check if parent is a map (for extension attributes)
			if parentField.IsValid() && parentField.Kind() == reflect.Map {
				// Delete key from map
				parentField.SetMapIndex(reflect.ValueOf(segment.Attribute), reflect.Value{})
				return nil
			}

			// Normal struct field access
			field := findField(target, segment.Attribute)
			if !field.IsValid() {
				return nil // Attribute doesn't exist, nothing to remove
			}

			// Without this check the filter was ignored and the attribute cleared
			if segment.Filter != nil && !isMultiValued(field) {
				return errFilterOnSingleValued(segment.Attribute)
			}

			if segment.Filter != nil {
				// Remove from filtered array
				if field.Kind() == reflect.Slice || field.Kind() == reflect.Array {
					return pp.removeFromArray(field, segment.Filter)
				}
			}

			if !field.CanSet() {
				return ErrMutability(fmt.Sprintf("attribute %s is not mutable", segment.Attribute))
			}

			// Set to zero value
			field.Set(reflect.Zero(field.Type()))
			return nil
		}

		// Paths inside an extension map can be one attribute deep, see addToPath
		if parentField.IsValid() && parentField.Kind() == reflect.Map {
			return nil // Attribute doesn't exist, nothing to remove
		}

		// Navigate deeper
		field := findField(target, segment.Attribute)
		if !field.IsValid() {
			return nil // Attribute doesn't exist, nothing to remove
		}

		if segment.Filter != nil && !isMultiValued(field) {
			return errFilterOnSingleValued(segment.Attribute)
		}

		// Handle intermediate segments with filters (e.g., emails[type eq "work"].value)
		if segment.Filter != nil && (field.Kind() == reflect.Slice || field.Kind() == reflect.Array) {
			// Find the first matching element in the array
			matchFound := false
			for j := 0; j < field.Len(); j++ {
				elem := field.Index(j)
				if segment.Filter.Matches(elem.Interface()) {
					// Navigate into the matching element
					if elem.Kind() == reflect.Ptr {
						target = elem.Elem()
					} else {
						target = elem
					}
					matchFound = true
					break
				}
			}
			if !matchFound {
				return nil // No matching element, nothing to remove
			}
			parentField = reflect.Value{} // Clear parent field
		} else if field.Kind() == reflect.Map {
			// Next segment will access this map
			parentField = field
			// Don't update target for maps - we'll use parentField
		} else if field.Kind() == reflect.Ptr {
			if field.IsNil() {
				return nil
			}
			target = field.Elem()
			parentField = reflect.Value{} // Clear parent field
		} else {
			target = field
			parentField = reflect.Value{} // Clear parent field
		}
	}

	return nil
}

// replaceAtPath replaces value at a specific path
func (pp *PatchProcessor) replaceAtPath(resource any, path *Path, value any) error {
	return pp.addToPath(resource, path, value)
}

// setValue sets a value to a reflect.Value
func (pp *PatchProcessor) setValue(field reflect.Value, value any) error {
	// Convert value to the field's type
	valueData, err := json.Marshal(value)
	if err != nil {
		return err
	}

	newValue := reflect.New(field.Type())
	if err := json.Unmarshal(valueData, newValue.Interface()); err != nil {
		return invalidValueError(err)
	}

	field.Set(newValue.Elem())
	return nil
}

// invalidValueError reports a value that does not fit the attribute as the
// client's mistake (400 invalidValue) rather than a server error
func invalidValueError(err error) error {
	return ErrInvalidValue(fmt.Sprintf("invalid value: %v", err))
}

func isMultiValued(field reflect.Value) bool {
	return field.Kind() == reflect.Slice || field.Kind() == reflect.Array
}

func errFilterOnSingleValued(attribute string) error {
	return ErrInvalidPath(fmt.Sprintf("attribute %s is not multi-valued and cannot take a filter", attribute))
}

// addToArray adds an element to an array
func (pp *PatchProcessor) addToArray(field reflect.Value, value any, filter *AttributeExpression) error {
	// Convert value to array element type
	elemType := field.Type().Elem()
	valueData, err := json.Marshal(value)
	if err != nil {
		return err
	}

	// Handle both single values and arrays
	var values []any
	if err := json.Unmarshal(valueData, &values); err != nil {
		// Single value
		newElem := reflect.New(elemType)
		if err := json.Unmarshal(valueData, newElem.Interface()); err != nil {
			return invalidValueError(err)
		}
		field.Set(reflect.Append(field, newElem.Elem()))
	} else {
		// Array of values. Convert them all before appending any, so that an
		// invalid element leaves the attribute unchanged.
		newElems := make([]reflect.Value, 0, len(values))
		for _, v := range values {
			vData, _ := json.Marshal(v)
			newElem := reflect.New(elemType)
			if err := json.Unmarshal(vData, newElem.Interface()); err != nil {
				return invalidValueError(err)
			}
			newElems = append(newElems, newElem.Elem())
		}
		field.Set(reflect.Append(field, newElems...))
	}

	return nil
}

// removeFromArray removes elements from an array based on a filter
func (pp *PatchProcessor) removeFromArray(field reflect.Value, filter *AttributeExpression) error {
	newArray := reflect.MakeSlice(field.Type(), 0, field.Len())

	for i := 0; i < field.Len(); i++ {
		elem := field.Index(i)
		if !filter.Matches(elem.Interface()) {
			newArray = reflect.Append(newArray, elem)
		}
	}

	field.Set(newArray)
	return nil
}

// Path represents a parsed SCIM path
type Path struct {
	Segments []PathSegment
}

// PathSegment represents a segment of a path
type PathSegment struct {
	Attribute string
	Filter    *AttributeExpression
}

// splitPath splits an attribute path on the dots that separate attributes. Dots
// inside a bracketed filter, such as the ones in an e-mail address, do not split.
func splitPath(pathStr string) ([]string, error) {
	var parts []string
	start := 0
	inBracket, inQuote := false, false

	for i := 0; i < len(pathStr); i++ {
		switch ch := pathStr[i]; {
		case inQuote:
			if ch == '\\' {
				i++ // skip the escaped character
			} else if ch == '"' {
				inQuote = false
			}
		case inBracket:
			switch ch {
			case '"':
				inQuote = true
			case '[':
				return nil, ErrInvalidPath(fmt.Sprintf("nested filter in path %q", pathStr))
			case ']':
				inBracket = false
			}
		case ch == '[':
			inBracket = true
		case ch == ']':
			return nil, ErrInvalidPath(fmt.Sprintf("unexpected ']' in path %q", pathStr))
		case ch == '.':
			parts = append(parts, pathStr[start:i])
			start = i + 1
		}
	}

	if inBracket || inQuote {
		return nil, ErrInvalidPath(fmt.Sprintf("unterminated filter in path %q", pathStr))
	}
	return append(parts, pathStr[start:]), nil
}

// parsePathSegment parses one attribute of a path, with its optional filter
func parsePathSegment(part, pathStr string) (PathSegment, error) {
	open := strings.IndexByte(part, '[')
	if open == -1 {
		if part == "" {
			return PathSegment{}, ErrInvalidPath(fmt.Sprintf("empty attribute name in path %q", pathStr))
		}
		return PathSegment{Attribute: part}, nil
	}

	// splitPath guarantees one bracket pair, so the part must end with it
	if open == 0 || !strings.HasSuffix(part, "]") {
		return PathSegment{}, ErrInvalidPath(fmt.Sprintf("invalid attribute in path %q", pathStr))
	}

	filterStr := strings.TrimSpace(part[open+1 : len(part)-1])
	if filterStr == "" {
		return PathSegment{}, ErrInvalidFilter(fmt.Sprintf("empty filter in path %q", pathStr))
	}

	filter, err := NewFilterParser(filterStr).Parse()
	if err != nil {
		return PathSegment{}, ErrInvalidFilter(fmt.Sprintf("invalid filter in path %q: %v", pathStr, err))
	}
	for {
		group, ok := filter.(*GroupExpression)
		if !ok {
			break
		}
		filter = group.Filter
	}

	// Path filters with and/or/not used to be dropped, which made a remove
	// clear every value. Until they are supported, refuse them.
	attrExpr, ok := filter.(*AttributeExpression)
	if !ok {
		return PathSegment{}, ErrInvalidFilter(fmt.Sprintf("path %q: only a single comparison is supported in a PATCH path filter", pathStr))
	}

	return PathSegment{Attribute: part[:open], Filter: attrExpr}, nil
}

// parsePath parses a SCIM path expression
func parsePath(pathStr string) (*Path, error) {
	path := &Path{
		Segments: []PathSegment{},
	}

	// Parse different path types:
	// - Simple: emails[type eq "work"].value
	// - Nested: name.givenName
	// - Filtered: addresses[type eq "work"]
	// - Schema URN: urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber

	var parts []string

	// Check if this is a schema URN path
	if strings.HasPrefix(pathStr, "urn:") {
		// Schema URN paths have format: <schema-urn>:<attribute-path>
		// Example: urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber
		// The schema URN ends at ":User" or ":Group", then comes the attribute path

		var schemaURN string
		var attrPath string

		if idx := strings.Index(pathStr, ":User:"); idx != -1 {
			schemaURN = pathStr[:idx+5] // Include ":User"
			attrPath = pathStr[idx+6:]  // Skip ":User:"
		} else if idx := strings.Index(pathStr, ":Group:"); idx != -1 {
			schemaURN = pathStr[:idx+6] // Include ":Group"
			attrPath = pathStr[idx+7:]  // Skip ":Group:"
		} else {
			// Fallback: just the URN without attribute
			schemaURN = pathStr
			attrPath = ""
		}

		// First segment is the schema URN (maps to extension field)
		parts = append(parts, schemaURN)

		// If there's an attribute path, split it on dots
		if attrPath != "" {
			dotParts, err := splitPath(attrPath)
			if err != nil {
				return nil, err
			}
			parts = append(parts, dotParts...)
		}
	} else {
		// Normal path - split on dots
		var err error
		if parts, err = splitPath(pathStr); err != nil {
			return nil, err
		}
	}

	// Process each part into path segments
	for _, part := range parts {
		segment, err := parsePathSegment(part, pathStr)
		if err != nil {
			return nil, err
		}
		path.Segments = append(path.Segments, segment)
	}

	return path, nil
}

package scim

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// schemaEnterpriseUser is the enterprise User extension (RFC 7643 section 4.3)
const schemaEnterpriseUser = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

// knownSchemas are the schema URNs a PATCH path can be qualified with
var knownSchemas = []string{SchemaUser, SchemaGroup, schemaEnterpriseUser}

// PatchProcessor processes SCIM PATCH operations
type PatchProcessor struct{}

// NewPatchProcessor creates a new patch processor
func NewPatchProcessor() *PatchProcessor {
	return &PatchProcessor{}
}

// ApplyPatch applies the operations of a PATCH request to a resource, which
// must be a pointer to a struct such as *User or *Group.
//
// The operations are applied to the resource's JSON representation, following
// RFC 7644 section 3.5.2, and the result is decoded back into the resource. If
// any operation fails, the resource is left unchanged. Exported fields that are
// not serialised to JSON (tag "-") are kept; unexported fields are reset.
func (pp *PatchProcessor) ApplyPatch(resource any, patch *PatchOp) error {
	target := reflect.ValueOf(resource)
	if target.Kind() != reflect.Pointer || target.IsNil() || target.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("resource must be a non-nil pointer to a struct, got %T", resource)
	}
	resourceType := target.Elem().Type()

	data, err := json.Marshal(resource)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}

	for _, op := range patch.Operations {
		if err := applyOperation(doc, resourceType, op); err != nil {
			return err
		}
	}

	// Microsoft Entra ID sends booleans as the strings "True" and "False"
	coerceBooleans(doc, resourceType)

	data, err = json.Marshal(doc)
	if err != nil {
		return err
	}
	patched := reflect.New(resourceType)
	if err := json.Unmarshal(data, patched.Interface()); err != nil {
		return invalidValueError(err)
	}
	keepUnserializedFields(patched.Elem(), target.Elem())
	target.Elem().Set(patched.Elem())
	return nil
}

// applyOperation applies one operation to the JSON document of a resource
func applyOperation(doc map[string]any, resourceType reflect.Type, op PatchOperation) error {
	name := strings.ToLower(op.Op)
	switch name {
	case "add", "replace", "remove":
	default:
		return ErrInvalidValue(fmt.Sprintf("invalid operation: %s", op.Op))
	}

	value, err := toJSONValue(op.Value)
	if err != nil {
		return err
	}

	if op.Path == "" {
		if name == "remove" {
			return ErrNoTarget("path is required for remove operation")
		}
		return applyWithoutPath(doc, resourceType, name, value)
	}

	path, err := parseWritablePath(op.Path)
	if err != nil {
		return err
	}
	if name == "remove" {
		return removeAtPath(doc, resourceType, path, op.Value != nil, value)
	}
	return setAtPath(doc, resourceType, name, path, value)
}

// applyWithoutPath applies an add or replace whose value is a set of attributes
func applyWithoutPath(doc map[string]any, resourceType reflect.Type, op string, value any) error {
	attrs, ok := value.(map[string]any)
	if !ok {
		return ErrInvalidValue("value must be an object of attributes when path is omitted")
	}

	keys := make([]string, 0, len(attrs))
	for key := range attrs {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	for _, key := range keys {
		v := attrs[key]
		switch {
		case targetsReadOnlyAttribute(key):
			// Ignored rather than rejected: clients such as Okta send the
			// resource's id along with the attributes they change
			continue

		case isCoreSchemaURN(key):
			if err := applyWithoutPath(doc, resourceType, op, v); err != nil {
				return err
			}

		case strings.ContainsAny(key, ".:["):
			// An attribute path used as a key, as Microsoft Entra ID sends
			// "name.givenName" or "<extension URN>:department"
			// Keys that do not parse or name unknown attributes are ignored,
			// as plain unknown keys are and as v1.1.1 did
			path, err := parsePatchPath(key)
			if err != nil || path.readOnly() || !pathExists(resourceType, path) {
				continue
			}
			if err := setAtPath(doc, resourceType, op, path, v); err != nil {
				return err
			}

		default:
			if _, _, ok := jsonField(resourceType, key); !ok {
				continue // unknown attributes are ignored, as before
			}
			if err := setAtPath(doc, resourceType, op, &patchPath{attr: key}, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// container returns the JSON object a path's attribute lives in, with the Go
// type that describes it. For an extension schema it is the extension's object,
// created if create is set.
func container(doc map[string]any, resourceType reflect.Type, path *patchPath, create bool) (map[string]any, reflect.Type, error) {
	if path.schema == "" || isCoreSchemaURN(path.schema) {
		return doc, resourceType, nil
	}

	fieldType, name, ok := jsonField(resourceType, path.schema)
	if !ok {
		return nil, nil, ErrNoTarget(fmt.Sprintf("schema %s is not supported", path.schema))
	}
	key := findKey(doc, path.schema, name)
	ext, ok := doc[key].(map[string]any)
	if !ok {
		if !create {
			return nil, nil, nil
		}
		ext = map[string]any{}
		doc[key] = ext
	}
	return ext, fieldType, nil
}

// setAtPath applies an add or replace at a path (RFC 7644 sections 3.5.2.1 and 3.5.2.3)
func setAtPath(doc map[string]any, resourceType reflect.Type, op string, path *patchPath, value any) error {
	// RFC 7643 section 2.5: assigning null unassigns, whatever the path
	// targets, so a replace with null is a remove of the same path
	targetsExtension := path.schema != "" && !isCoreSchemaURN(path.schema)
	if op == "replace" && value == nil && (path.attr != "" || targetsExtension) {
		return removeAtPath(doc, resourceType, path, false, nil)
	}

	obj, objType, err := container(doc, resourceType, path, true)
	if err != nil {
		return err
	}

	// A schema URN alone targets the extension object, or the resource itself
	if path.attr == "" {
		if path.schema == "" || isCoreSchemaURN(path.schema) {
			return applyWithoutPath(doc, resourceType, op, value)
		}
		attrs, ok := value.(map[string]any)
		if !ok {
			return ErrInvalidValue(fmt.Sprintf("value for %s must be an object", path.schema))
		}
		for key, v := range attrs {
			if err := setAtPath(doc, resourceType, op, &patchPath{schema: path.schema, attr: key}, v); err != nil {
				return err
			}
		}
		return nil
	}

	attrType, name, ok := jsonField(objType, path.attr)
	if !ok {
		return ErrNoTarget(fmt.Sprintf("attribute %s not found", path.attr))
	}
	key := findKey(obj, path.attr, name)
	multi := isMultiValuedType(attrType)
	if attrType == nil {
		// Inside an extension object any attribute is allowed; its shape
		// comes from the data
		_, multi = obj[key].([]any)
		if _, isList := value.([]any); isList && obj[key] == nil {
			multi = true
		}
	}

	if path.filter != nil {
		if !multi {
			return errFilterOnSingleValued(path.attr)
		}
		list, _ := obj[key].([]any)
		obj[key] = setInFilteredList(list, op, path, value, elementMatcher(path.filter, attrType))
		return nil
	}

	if path.sub != "" {
		return setSubAttribute(obj, key, attrType, multi, path, value)
	}

	switch existing := obj[key]; {
	case multi:
		values := asList(value)
		if op == "add" {
			list, _ := existing.([]any)
			obj[key] = appendMissing(list, values, identifiedByValue(path.attr))
		} else {
			obj[key] = values
		}
	default:
		// A complex attribute keeps the sub-attributes the value leaves out
		// (RFC 7644 section 3.5.2.3)
		current, isObj := existing.(map[string]any)
		update, isUpdate := value.(map[string]any)
		if isObj && isUpdate {
			for k, v := range update {
				current[findKey(current, k, k)] = v
			}
		} else {
			obj[key] = value
		}
	}
	return nil
}

// setInFilteredList applies an add or replace to the values a filter selects.
// When no value matches, a new one is added, built from the filter's equality
// comparisons, so that emails[type eq "work"].value can create the work e-mail.
func setInFilteredList(list []any, op string, path *patchPath, value any, matches func(any) bool) []any {
	matched := false
	for i, elem := range list {
		if !matches(elem) {
			continue
		}
		matched = true
		elemObj, _ := elem.(map[string]any)
		switch {
		case path.sub != "":
			if elemObj == nil {
				elemObj = map[string]any{}
			}
			elemObj[findKey(elemObj, path.sub, path.sub)] = value
			list[i] = elemObj
		case op == "add" && elemObj != nil:
			if update, ok := value.(map[string]any); ok {
				for k, v := range update {
					elemObj[findKey(elemObj, k, k)] = v
				}
				continue
			}
			list[i] = value
		default:
			list[i] = value
		}
	}
	if matched {
		return list
	}

	created := valuesFromFilter(path.filter)
	if path.sub != "" {
		created[path.sub] = value
	} else if update, ok := value.(map[string]any); ok {
		for k, v := range update {
			created[k] = v
		}
	} else {
		return append(list, value)
	}
	return append(list, created)
}

// setSubAttribute sets attr.sub. On a multi-valued attribute without a filter
// it sets the sub-attribute of every value.
func setSubAttribute(obj map[string]any, key string, attrType reflect.Type, multi bool, path *patchPath, value any) error {
	if multi {
		list, _ := obj[key].([]any)
		if len(list) == 0 {
			return ErrNoTarget(fmt.Sprintf("attribute %s has no values", path.attr))
		}
		for i, elem := range list {
			elemObj, ok := elem.(map[string]any)
			if !ok {
				return ErrInvalidPath(fmt.Sprintf("attribute %s has no sub-attributes", path.attr))
			}
			elemObj[findKey(elemObj, path.sub, path.sub)] = value
			list[i] = elemObj
		}
		return nil
	}

	if attrType != nil {
		if _, _, ok := jsonField(attrType, path.sub); !ok {
			return ErrNoTarget(fmt.Sprintf("attribute %s.%s not found", path.attr, path.sub))
		}
	}
	current, ok := obj[key].(map[string]any)
	if !ok {
		if obj[key] != nil {
			return ErrInvalidPath(fmt.Sprintf("attribute %s has no sub-attributes", path.attr))
		}
		current = map[string]any{}
		obj[key] = current
	}
	current[findKey(current, path.sub, path.sub)] = value
	return nil
}

// removeAtPath applies a remove (RFC 7644 section 3.5.2.2). withValue reports
// whether the operation carried a value: Microsoft Entra ID removes members by
// sending them as the value of a path without a filter.
func removeAtPath(doc map[string]any, resourceType reflect.Type, path *patchPath, withValue bool, value any) error {
	obj, objType, err := container(doc, resourceType, path, false)
	if err != nil || obj == nil {
		return err
	}

	if path.attr == "" {
		if path.schema != "" && !isCoreSchemaURN(path.schema) {
			delete(doc, findKey(doc, path.schema, path.schema))
			return nil
		}
		return ErrNoTarget("path is required for remove operation")
	}

	attrType, name, ok := jsonField(objType, path.attr)
	if !ok {
		return nil // unknown attribute: nothing to remove
	}
	key := findKey(obj, path.attr, name)
	multi := isMultiValuedType(attrType)
	if attrType == nil {
		_, multi = obj[key].([]any)
	}

	if path.filter != nil && !multi {
		return errFilterOnSingleValued(path.attr)
	}

	existing, present := obj[key]
	if !present {
		return nil
	}

	switch {
	case path.filter != nil:
		list, _ := existing.([]any)
		matches := elementMatcher(path.filter, attrType)
		kept := make([]any, 0, len(list))
		for _, elem := range list {
			if !matches(elem) {
				kept = append(kept, elem)
				continue
			}
			if path.sub != "" {
				if elemObj, ok := elem.(map[string]any); ok {
					delete(elemObj, findKey(elemObj, path.sub, path.sub))
				}
				kept = append(kept, elem)
			}
		}
		obj[key] = kept

	case path.sub != "":
		if list, ok := existing.([]any); ok {
			for _, elem := range list {
				if elemObj, ok := elem.(map[string]any); ok {
					delete(elemObj, findKey(elemObj, path.sub, path.sub))
				}
			}
		} else if current, ok := existing.(map[string]any); ok {
			delete(current, findKey(current, path.sub, path.sub))
		}

	case withValue && multi:
		list, _ := existing.([]any)
		obj[key] = removeValues(list, asList(value), identifiedByValue(path.attr))

	default:
		delete(obj, key)
	}
	return nil
}

// elementMatcher returns a function that evaluates a value filter against one
// value of a multi-valued attribute. Values are decoded into the attribute's Go
// type first, so that a filter also sees sub-attributes the JSON leaves out,
// such as primary eq false.
func elementMatcher(filter Filter, attrType reflect.Type) func(any) bool {
	for attrType != nil && attrType.Kind() == reflect.Pointer {
		attrType = attrType.Elem()
	}
	if attrType == nil || (attrType.Kind() != reflect.Slice && attrType.Kind() != reflect.Array) {
		return filter.Matches
	}
	elemType := attrType.Elem()
	return func(elem any) bool {
		data, err := json.Marshal(elem)
		if err != nil {
			return false
		}
		typed := reflect.New(elemType)
		if err := json.Unmarshal(data, typed.Interface()); err != nil {
			return filter.Matches(elem)
		}
		return filter.Matches(typed.Interface())
	}
}

// patchPath is a parsed PATCH path (RFC 7644 sections 3.5.2 and 3.10):
//
//	[schema URN ":"] attribute ["[" filter "]"] ["." sub-attribute]
type patchPath struct {
	schema string // the schema URN the path is qualified with, if any
	attr   string // the attribute; empty when the path is a schema URN alone
	filter Filter // the value filter, if any
	sub    string // the sub-attribute, if any
}

// parsePatchPath parses a PATCH path
func parsePatchPath(pathStr string) (*patchPath, error) {
	p := strings.TrimSpace(pathStr)
	if p == "" {
		return nil, ErrInvalidPath("empty path")
	}

	path := &patchPath{}
	rest := p
	if len(p) > 4 && strings.EqualFold(p[:4], "urn:") {
		head := p
		if i := strings.IndexByte(p, '['); i >= 0 {
			head = p[:i]
		}

		// A known schema URN, alone or followed by ":" and an attribute.
		// The URN itself contains dots ("2.0"), so it is matched as a whole.
		for _, urn := range knownSchemas {
			if asciiEqualFold(head, urn) && head == p {
				return &patchPath{schema: urn}, nil
			}
			if len(head) > len(urn) && asciiEqualFold(head[:len(urn)], urn) && head[len(urn)] == ':' {
				path.schema = urn
				rest = p[len(urn)+1:]
				break
			}
		}

		// Another schema: attribute names cannot contain ":", so the URN ends
		// at the last ":" before any filter
		if path.schema == "" {
			i := strings.LastIndexByte(head, ':')
			path.schema, rest = p[:i], p[i+1:]
		}
	}

	parts, err := splitPath(rest)
	if err != nil {
		return nil, err
	}
	if len(parts) > 2 {
		return nil, ErrInvalidPath(fmt.Sprintf("path %q is nested more than one sub-attribute deep", pathStr))
	}

	attr := parts[0]
	if open := strings.IndexByte(attr, '['); open >= 0 {
		// The filter's string values may contain brackets; input after the
		// filter is caught below, when the parser stops before the end
		if open == 0 || !strings.HasSuffix(attr, "]") {
			return nil, ErrInvalidPath(fmt.Sprintf("invalid attribute in path %q", pathStr))
		}
		filterStr := strings.TrimSpace(attr[open+1 : len(attr)-1])
		if filterStr == "" {
			return nil, ErrInvalidFilter(fmt.Sprintf("empty filter in path %q", pathStr))
		}
		parser := NewFilterParser(filterStr)
		filter, err := parser.Parse()
		if err != nil {
			return nil, ErrInvalidFilter(fmt.Sprintf("invalid filter in path %q: %v", pathStr, err))
		}
		// A filter followed by anything the parser did not read would be
		// applied without it, and select more values than the client meant
		if parser.skipWhitespace(); parser.pos < len(parser.input) {
			return nil, ErrInvalidFilter(fmt.Sprintf("unexpected input after the filter in path %q", pathStr))
		}
		path.filter = filter
		attr = attr[:open]
	}
	path.attr = attr
	if !isAttributeName(path.attr) {
		return nil, ErrInvalidPath(fmt.Sprintf("invalid attribute name in path %q", pathStr))
	}

	if len(parts) == 2 {
		path.sub = parts[1]
		if !isAttributeName(path.sub) {
			return nil, ErrInvalidPath(fmt.Sprintf("invalid sub-attribute in path %q", pathStr))
		}
	}
	if path.schema != "" && !schemaURNPattern.MatchString(path.schema) {
		return nil, ErrInvalidPath(fmt.Sprintf("invalid schema URN in path %q", pathStr))
	}
	return path, nil
}

// readOnly reports whether the path targets a read-only attribute of the
// resource itself (see readOnlyAttributes).
// It is decided on the parsed path, so every spelling the parser accepts is
// covered, not only the ones a string comparison anticipates.
func (p *patchPath) readOnly() bool {
	return (p.schema == "" || isCoreSchemaURN(p.schema)) && isReadOnlyAttribute(p.attr)
}

// pathExists reports whether the resource has the attribute a path names.
// Inside an extension object any attribute exists.
func pathExists(resourceType reflect.Type, p *patchPath) bool {
	t := resourceType
	if p.schema != "" && !isCoreSchemaURN(p.schema) {
		var ok bool
		if t, _, ok = jsonField(resourceType, p.schema); !ok {
			return false
		}
	}
	if p.attr == "" {
		return true
	}
	attrType, _, ok := jsonField(t, p.attr)
	if !ok || p.sub == "" || attrType == nil {
		return ok
	}
	_, _, ok = jsonField(attrType, p.sub)
	return ok
}

// attributeNamePattern is ATTRNAME of RFC 7644 section 3.10, plus "$ref"
var attributeNamePattern = regexp.MustCompile(`^(\$ref|[A-Za-z][A-Za-z0-9_-]*)$`)

// schemaURNPattern allows the ASCII characters of a schema URN, and no spaces
var schemaURNPattern = regexp.MustCompile(`^[A-Za-z0-9:._-]+$`)

func isAttributeName(name string) bool {
	return attributeNamePattern.MatchString(name)
}

// jsonField returns the type and JSON name of the field of t that holds the
// attribute name, matched case-insensitively. Inside a map, such as an
// extension object, every name is allowed and the type is nil.
func jsonField(t reflect.Type, name string) (reflect.Type, string, bool) {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() == reflect.Map || t.Kind() == reflect.Interface {
		return nil, name, true
	}
	if t.Kind() == reflect.Slice {
		return jsonField(t.Elem(), name)
	}
	if t.Kind() != reflect.Struct {
		return nil, "", false
	}

	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}
		jsonName := field.Name
		if tag := field.Tag.Get("json"); tag != "" {
			if tag == "-" {
				continue
			}
			if n := strings.Split(tag, ",")[0]; n != "" {
				jsonName = n
			}
		}
		if asciiEqualFold(jsonName, name) {
			return field.Type, jsonName, true
		}
	}
	return nil, "", false
}

func isMultiValuedType(t reflect.Type) bool {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array)
}

// findKey returns the key of obj that matches name case-insensitively, or
// fallback when there is none
func findKey(obj map[string]any, name, fallback string) string {
	if _, ok := obj[name]; ok {
		return name
	}
	for key := range obj {
		if asciiEqualFold(key, name) {
			return key
		}
	}
	return fallback
}

// toJSONValue converts a PATCH value to the types encoding/json produces
func toJSONValue(value any) (any, error) {
	if value == nil {
		return nil, nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil, invalidValueError(err)
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, invalidValueError(err)
	}
	return out, nil
}

func asList(value any) []any {
	if list, ok := value.([]any); ok {
		return list
	}
	if value == nil {
		return nil
	}
	return []any{value}
}

// identifiedByValue reports whether the values of a multi-valued attribute are
// identified by their "value" sub-attribute alone. A group member is the same
// member whatever its display name; other values are the same when equal.
func identifiedByValue(attr string) bool {
	return asciiEqualFold(attr, "members")
}

// valueKey returns a key that identifies a value of a multi-valued attribute,
// so that membership can be checked with a map instead of a scan
func valueKey(value any, byValue bool) string {
	if obj, ok := value.(map[string]any); ok && byValue {
		if v, ok := obj[findKey(obj, "value", "value")]; ok {
			return "v:" + canonicalJSON(v)
		}
	}
	return "j:" + canonicalJSON(value)
}

// canonicalJSON encodes a JSON value with sorted object keys
func canonicalJSON(value any) string {
	data, _ := json.Marshal(value)
	return string(data)
}

// appendMissing appends the values that list does not already contain
// (RFC 7644 section 3.5.2.1: adding a value that exists makes no change)
func appendMissing(list, values []any, byValue bool) []any {
	present := make(map[string]bool, len(list)+len(values))
	for _, existing := range list {
		present[valueKey(existing, byValue)] = true
	}
	for _, v := range values {
		if key := valueKey(v, byValue); !present[key] {
			present[key] = true
			list = append(list, v)
		}
	}
	return list
}

// removeValues removes the given values from list. A value that has only a
// "value" sub-attribute, as Microsoft Entra ID sends members to remove, matches
// by that sub-attribute.
func removeValues(list, remove []any, byValue bool) []any {
	keys := make(map[string]bool, len(remove))
	for _, r := range remove {
		matchByValue := byValue
		if obj, ok := r.(map[string]any); ok && len(obj) == 1 {
			matchByValue = true
		}
		keys[valueKey(r, matchByValue)] = true
	}

	kept := make([]any, 0, len(list))
	for _, elem := range list {
		if keys[valueKey(elem, true)] || keys[valueKey(elem, false)] {
			continue
		}
		kept = append(kept, elem)
	}
	return kept
}

// valuesFromFilter returns the attributes a filter's equality comparisons set,
// such as {"type": "work"} for type eq "work"
func valuesFromFilter(filter Filter) map[string]any {
	values := map[string]any{}
	var collect func(Filter)
	collect = func(f Filter) {
		switch e := f.(type) {
		case *AttributeExpression:
			if e.Operator == "eq" && !strings.ContainsAny(e.AttributePath, ".[") {
				values[e.AttributePath] = e.Value
			}
		case *LogicalExpression:
			if e.Operator == "and" {
				collect(e.Left)
				collect(e.Right)
			}
		case *GroupExpression:
			collect(e.Filter)
		}
	}
	collect(filter)
	return values
}

// coerceBooleans converts the strings "true" and "false", in any case, to
// booleans where the resource type has a boolean
func coerceBooleans(value any, t reflect.Type) {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil {
		return
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := value.(map[string]any)
		if !ok {
			return
		}
		for key, v := range obj {
			fieldType, _, ok := jsonField(t, key)
			if !ok || fieldType == nil {
				continue
			}
			ft := fieldType
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if s, isString := v.(string); isString && ft.Kind() == reflect.Bool {
				switch strings.ToLower(s) {
				case "true":
					obj[key] = true
				case "false":
					obj[key] = false
				}
				continue
			}
			coerceBooleans(v, fieldType)
		}
	case reflect.Slice, reflect.Array:
		if list, ok := value.([]any); ok {
			for _, elem := range list {
				coerceBooleans(elem, t.Elem())
			}
		}
	}
}

// keepUnserializedFields copies the exported fields that JSON does not carry
// from the original resource to the patched one
func keepUnserializedFields(patched, original reflect.Value) {
	t := original.Type()
	for i := 0; i < t.NumField(); i++ {
		if field := t.Field(i); field.IsExported() && field.Tag.Get("json") == "-" {
			patched.Field(i).Set(original.Field(i))
		}
	}
}

// readOnlyAttributes are the attributes a client must not change: id and
// meta, which the service provider assigns (RFC 7643 section 3.1), and a
// user's groups, which follow group membership (section 4.1.2)
var readOnlyAttributes = []string{"id", "meta", "groups"}

func isReadOnlyAttribute(name string) bool {
	for _, attr := range readOnlyAttributes {
		if asciiEqualFold(name, attr) {
			return true
		}
	}
	return false
}

// asciiEqualFold compares names case-insensitively in ASCII only. Attribute
// names and schema URNs are ASCII; Unicode folding would let "ſ" match "s".
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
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
// to a read-only attribute, in any spelling
func targetsReadOnlyAttribute(name string) bool {
	return isReadOnlyAttribute(coreAttributeName(name))
}

// isCoreSchemaURN reports whether name is the core User or Group schema URN,
// which as a path or key holds core attributes
func isCoreSchemaURN(name string) bool {
	n := strings.TrimSpace(name)
	return asciiEqualFold(n, SchemaUser) || asciiEqualFold(n, SchemaGroup)
}

// parseWritablePath parses a PATCH path and rejects paths into read-only attributes
func parseWritablePath(pathStr string) (*patchPath, error) {
	if targetsReadOnlyAttribute(pathStr) {
		return nil, ErrMutability(fmt.Sprintf("attribute %s is read-only", coreAttributeName(pathStr)))
	}
	path, err := parsePatchPath(pathStr)
	if err != nil {
		return nil, err
	}
	if path.readOnly() {
		return nil, ErrMutability(fmt.Sprintf("attribute %s is read-only", path.attr))
	}
	return path, nil
}

// checkPatchOperations applies the gateway's rules to a PATCH request before a
// plugin sees it, because a plugin may apply the operations without
// PatchProcessor: paths must be valid and must not target a read-only
// attribute (id, meta, groups), and those are removed from the value of an
// operation without a path.
//
// It recognises the spellings the gateway's own parsers understand. A plugin
// that parses paths itself must still refuse them in its own grammar.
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
				value, scimErr := withoutReadOnly(op.Value)
				if scimErr != nil {
					return scimErr
				}
				patch.Operations[i].Value = value
			}
			continue
		}

		value, scimErr := withoutReadOnly(op.Value)
		if scimErr != nil {
			return scimErr
		}
		patch.Operations[i].Value = value
	}
	return nil
}

// withoutReadOnly returns a copy of a PATCH value without read-only attributes, in any
// spelling, also inside a value keyed by the core schema URN. The client's map
// is not modified.
//
// A key shaped like a path is parsed, and its read-only status decided on the
// parsed path; a key that does not parse is dropped.
func withoutReadOnly(value any) (any, *SCIMError) {
	values, ok := value.(map[string]any)
	if !ok {
		return value, nil
	}
	filtered := make(map[string]any, len(values))
	for key, v := range values {
		switch {
		case targetsReadOnlyAttribute(key):
		case isCoreSchemaURN(key):
			inner, err := withoutReadOnly(v)
			if err != nil {
				return nil, err
			}
			filtered[key] = inner
		case strings.ContainsAny(key, ".:["):
			// A key that does not parse is dropped: PatchProcessor ignores it,
			// and a plugin must not see a spelling the gateway cannot judge
			path, err := parsePatchPath(key)
			if err == nil && !path.readOnly() {
				filtered[key] = v
			}
		default:
			filtered[key] = v
		}
	}
	return filtered, nil
}

// invalidValueError reports a value that does not fit the attribute as the
// client's mistake (400 invalidValue) rather than a server error
func invalidValueError(err error) error {
	return ErrInvalidValue(fmt.Sprintf("invalid value: %v", err))
}

func errFilterOnSingleValued(attribute string) error {
	return ErrInvalidPath(fmt.Sprintf("attribute %s is not multi-valued and cannot take a filter", attribute))
}

// Path represents a parsed SCIM path.
//
// Deprecated: PatchProcessor no longer uses Path; it is kept for compatibility.
type Path struct {
	Segments []PathSegment
}

// PathSegment represents a segment of a path.
//
// Deprecated: PatchProcessor no longer uses PathSegment; it is kept for compatibility.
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
			switch ch {
			case '\\':
				i++ // skip the escaped character
			case '"':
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

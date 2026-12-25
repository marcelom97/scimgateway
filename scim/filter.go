package scim

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// maxFilterLength bounds the size of a filter expression. A filter is
	// evaluated against every resource, and AND/OR chains are evaluated
	// recursively, so an unbounded filter costs unbounded CPU and stack.
	maxFilterLength = 64 * 1024

	// maxFilterNesting bounds how deeply parentheses can be nested.
	maxFilterNesting = 64

	// maxFilterComparisons bounds the comparisons in a filter, including those
	// inside value paths. Each one is evaluated against every resource.
	maxFilterComparisons = 100
)

// FilterParser parses SCIM filter expressions (RFC 7644 section 3.4.2.2)
type FilterParser struct {
	input       string
	pos         int
	depth       int // current parenthesis nesting
	comparisons int // comparisons parsed so far, including inside value paths
}

// Filter represents a parsed SCIM filter
type Filter interface {
	Matches(resource any) bool
}

// AttributeExpression represents an attribute comparison.
//
// AttributePath is the attribute as written in the filter: a name with an
// optional schema URN and sub-attribute, or a value path such as
// emails[type eq "work"] or emails[type eq "work"].value. A value path that
// stands alone in a filter is parsed with the operator "pr": it matches when any
// value satisfies the value filter.
type AttributeExpression struct {
	AttributePath string
	Operator      string
	Value         any
}

// LogicalExpression represents a logical operation (AND, OR, NOT)
type LogicalExpression struct {
	Operator string
	Left     Filter
	Right    Filter
}

// GroupExpression represents a grouped filter
type GroupExpression struct {
	Filter Filter
}

// NewFilterParser creates a new filter parser
func NewFilterParser(filter string) *FilterParser {
	return &FilterParser{
		input: strings.TrimSpace(filter),
		pos:   0,
	}
}

// Parse parses the filter expression. The whole input must be one filter.
func (p *FilterParser) Parse() (Filter, error) {
	if p.input == "" {
		return nil, nil
	}
	if len(p.input) > maxFilterLength {
		return nil, fmt.Errorf("filter is longer than %d bytes", maxFilterLength)
	}
	filter, err := p.parseLogicalOr()
	if err != nil {
		return nil, err
	}
	// Input after a complete filter used to be ignored, so the filter that
	// ran was not the one the client sent
	if p.skipWhitespace(); p.pos < len(p.input) {
		return nil, fmt.Errorf("unexpected input at position %d", p.pos)
	}
	return filter, nil
}

// parseLogicalOr parses OR expressions
func (p *FilterParser) parseLogicalOr() (Filter, error) {
	left, err := p.parseLogicalAnd()
	if err != nil {
		return nil, err
	}

	for {
		p.skipWhitespace()
		if !p.matchKeyword("or") {
			break
		}
		p.pos += 2
		p.skipWhitespace()

		right, err := p.parseLogicalAnd()
		if err != nil {
			return nil, err
		}

		left = &LogicalExpression{
			Operator: "or",
			Left:     left,
			Right:    right,
		}
	}

	return left, nil
}

// parseLogicalAnd parses AND expressions
func (p *FilterParser) parseLogicalAnd() (Filter, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}

	for {
		p.skipWhitespace()
		if !p.matchKeyword("and") {
			break
		}
		p.pos += 3
		p.skipWhitespace()

		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}

		left = &LogicalExpression{
			Operator: "and",
			Left:     left,
			Right:    right,
		}
	}

	return left, nil
}

// parseNot parses NOT expressions
func (p *FilterParser) parseNot() (Filter, error) {
	p.skipWhitespace()
	if p.matchKeyword("not") {
		p.pos += 3
		p.skipWhitespace()

		filter, err := p.parsePrimary()
		if err != nil {
			return nil, err
		}

		return &LogicalExpression{
			Operator: "not",
			Left:     filter,
		}, nil
	}

	return p.parsePrimary()
}

// parsePrimary parses primary expressions (attribute expressions or grouped expressions)
func (p *FilterParser) parsePrimary() (Filter, error) {
	p.skipWhitespace()

	// Check for grouped expression
	if p.peek() == '(' {
		p.depth++
		if p.depth > maxFilterNesting {
			return nil, fmt.Errorf("filter is nested more than %d levels deep", maxFilterNesting)
		}
		p.pos++
		filter, err := p.parseLogicalOr()
		if err != nil {
			return nil, err
		}
		p.depth--
		p.skipWhitespace()
		if p.peek() != ')' {
			return nil, fmt.Errorf("expected ')' at position %d", p.pos)
		}
		p.pos++
		return &GroupExpression{Filter: filter}, nil
	}

	// Parse attribute expression
	return p.parseAttributeExpression()
}

// parseAttributeExpression parses an attribute comparison, or a value path
// that stands alone
func (p *FilterParser) parseAttributeExpression() (Filter, error) {
	p.skipWhitespace()

	attrPath, inner, err := p.parseAttributePath()
	if err != nil {
		return nil, err
	}
	if attrPath == "" {
		return nil, fmt.Errorf("expected attribute path at position %d", p.pos)
	}
	p.comparisons += inner + 1
	if p.comparisons > maxFilterComparisons {
		return nil, fmt.Errorf("filter has more than %d comparisons", maxFilterComparisons)
	}

	p.skipWhitespace()

	op := p.parseOperator()
	if op == "" {
		// RFC 7644 section 3.4.2.2: a value path is itself a filter
		if strings.HasSuffix(attrPath, "]") && !p.atComparisonValue() {
			return &AttributeExpression{AttributePath: attrPath, Operator: "pr"}, nil
		}
		return nil, fmt.Errorf("expected operator at position %d", p.pos)
	}

	p.skipWhitespace()

	var value any
	// pr (present) operator doesn't need a value
	if op != "pr" {
		value, err = p.parseValue()
		if err != nil {
			return nil, err
		}
	}

	return &AttributeExpression{
		AttributePath: attrPath,
		Operator:      op,
		Value:         value,
	}, nil
}

// atComparisonValue reports whether the input continues with something that
// is not a logical keyword or the end of a group, which after a value path
// means a missing operator
func (p *FilterParser) atComparisonValue() bool {
	if p.pos >= len(p.input) {
		return false
	}
	if p.peek() == ')' || p.matchKeyword("and") || p.matchKeyword("or") {
		return false
	}
	return true
}

// isPathChar reports whether ch can appear in an attribute path outside a value
// filter: ATTRNAME characters, "$" of "$ref", and the ":" and "." of schema URNs
// and sub-attributes
func isPathChar(ch byte) bool {
	return 'a' <= ch && ch <= 'z' || 'A' <= ch && ch <= 'Z' || '0' <= ch && ch <= '9' ||
		ch == '_' || ch == '-' || ch == '$' || ch == ':' || ch == '.'
}

// parseAttributePath parses an attribute path: [schema URN ":"] attribute
// [. sub-attribute], or a value path attribute "[" filter "]" [. sub-attribute].
// It returns the path as written and the number of comparisons in its value
// filter. The input is scanned once, so the time is linear in its length.
func (p *FilterParser) parseAttributePath() (string, int, error) {
	start := p.pos
	for p.pos < len(p.input) && isPathChar(p.input[p.pos]) {
		p.pos++
	}
	if p.pos == start {
		return "", 0, nil
	}
	if err := validateAttributeName(p.input[start:p.pos]); err != nil {
		return "", 0, err
	}
	if p.peek() != '[' {
		return p.input[start:p.pos], 0, nil
	}

	// Value filter: up to the matching "]", skipping quoted strings, which
	// may hold any character, brackets included
	open := p.pos
	end, err := closingBracket(p.input, open)
	if err != nil {
		return "", 0, err
	}
	p.pos = end + 1

	// Optional sub-attribute after the value filter
	if p.peek() == '.' {
		p.pos++
		subStart := p.pos
		for p.pos < len(p.input) && isPathChar(p.input[p.pos]) && p.input[p.pos] != ':' && p.input[p.pos] != '.' {
			p.pos++
		}
		if p.pos == subStart {
			return "", 0, fmt.Errorf("expected sub-attribute at position %d", p.pos)
		}
	}

	path := p.input[start:p.pos]
	inner := strings.TrimSpace(p.input[open+1 : end])
	if inner == "" {
		return "", 0, fmt.Errorf("empty value filter in attribute path %q", path)
	}
	sub := NewFilterParser(inner)
	sub.depth = p.depth
	filter, err := sub.Parse()
	if err != nil {
		return "", 0, fmt.Errorf("invalid value filter in attribute path %q: %w", path, err)
	}
	if containsValuePath(filter) {
		return "", 0, fmt.Errorf("value filters cannot be nested in attribute path %q", path)
	}
	return path, sub.comparisons, nil
}

// closingBracket returns the index of the "]" that closes the "[" at open,
// skipping quoted strings. A nested "[" outside quotes is an error.
func closingBracket(input string, open int) (int, error) {
	for i := open + 1; i < len(input); i++ {
		switch input[i] {
		case '"':
			end, err := closingQuote(input, i)
			if err != nil {
				return 0, err
			}
			i = end
		case '[':
			return 0, fmt.Errorf("value filters cannot be nested, at position %d", i)
		case ']':
			return i, nil
		}
	}
	return 0, fmt.Errorf("unterminated value filter at position %d", open)
}

// closingQuote returns the index of the quote that ends the JSON string
// starting at open
func closingQuote(input string, open int) (int, error) {
	for i := open + 1; i < len(input); i++ {
		switch input[i] {
		case '\\':
			i++ // skip the escaped character
		case '"':
			return i, nil
		}
	}
	return 0, fmt.Errorf("unterminated string at position %d", open)
}

// escapeLoneBackslashes escapes each backslash of a quoted JSON string that
// does not start a valid JSON escape, so that it decodes as itself
func escapeLoneBackslashes(quoted string) string {
	var b strings.Builder
	for i := 0; i < len(quoted); i++ {
		if quoted[i] != '\\' {
			b.WriteByte(quoted[i])
			continue
		}
		next := byte(0)
		if i+1 < len(quoted)-1 { // the last byte is the closing quote
			next = quoted[i+1]
		}
		switch {
		case next != 0 && strings.IndexByte(`"\\/bfnrt`, next) >= 0:
			b.WriteString(quoted[i : i+2])
			i++
		case next == 'u' && i+6 < len(quoted) && isHex(quoted[i+2:i+6]):
			b.WriteString(quoted[i : i+6])
			i += 5
		default:
			b.WriteString(`\\`) // an escaped backslash
		}
	}
	return b.String()
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune("0123456789abcdefABCDEF", rune(s[i])) {
			return false
		}
	}
	return true
}

// validateAttributeName checks a name outside value filters: ATTRNAME
// sub-attributes separated by dots, optionally after a schema URN
func validateAttributeName(name string) error {
	if len(name) > maxAttributeName {
		return fmt.Errorf("attribute name is longer than %d bytes", maxAttributeName)
	}
	attrs := name
	if len(name) > 4 && asciiEqualFold(name[:4], "urn:") {
		i := strings.LastIndexByte(name, ':')
		if !schemaURNPattern.MatchString(name[:i]) {
			return fmt.Errorf("invalid schema URN in attribute %q", name)
		}
		attrs = name[i+1:]
	}
	for _, part := range strings.Split(attrs, ".") {
		if !isAttributeName(part) {
			return fmt.Errorf("invalid attribute name %q", name)
		}
	}
	return nil
}

func containsValuePath(filter Filter) bool {
	switch f := filter.(type) {
	case *AttributeExpression:
		return strings.Contains(f.AttributePath, "[")
	case *LogicalExpression:
		return containsValuePath(f.Left) || (f.Right != nil && containsValuePath(f.Right))
	case *GroupExpression:
		return containsValuePath(f.Filter)
	}
	return false
}

// parseOperator parses a comparison operator
func (p *FilterParser) parseOperator() string {
	p.skipWhitespace()
	operators := []string{"eq", "ne", "co", "sw", "ew", "pr", "gt", "ge", "lt", "le"}

	for _, op := range operators {
		if p.matchKeyword(op) {
			p.pos += len(op)
			return op
		}
	}

	return ""
}

// parseValue parses a comparison value: a JSON string, number, true, false or null
func (p *FilterParser) parseValue() (any, error) {
	p.skipWhitespace()

	if p.pos >= len(p.input) {
		return nil, fmt.Errorf("expected value at position %d", p.pos)
	}

	// String value, with JSON escapes such as \" decoded
	if p.peek() == '"' {
		end, err := closingQuote(p.input, p.pos)
		if err != nil {
			return nil, err
		}
		raw := p.input[p.pos : end+1]
		var value string
		if err := json.Unmarshal([]byte(raw), &value); err != nil {
			// Clients send Windows account names such as "DOMAIN\user"
			// unescaped, which v1.2.0 accepted: a backslash that starts no
			// JSON escape is kept as it is
			if err := json.Unmarshal([]byte(escapeLoneBackslashes(raw)), &value); err != nil {
				return nil, fmt.Errorf("invalid string at position %d", p.pos)
			}
		}
		p.pos = end + 1
		return value, nil
	}

	// Boolean or null
	if p.matchKeyword("true") {
		p.pos += 4
		return true, nil
	}
	if p.matchKeyword("false") {
		p.pos += 5
		return false, nil
	}
	if p.matchKeyword("null") {
		p.pos += 4
		return nil, nil
	}

	// Number
	start := p.pos
	for p.pos < len(p.input) && strings.IndexByte("0123456789+-.eE", p.input[p.pos]) >= 0 {
		p.pos++
	}
	if p.pos > start {
		numStr := p.input[start:p.pos]
		if n, err := strconv.ParseInt(numStr, 10, 64); err == nil {
			return n, nil
		}
		if f, err := strconv.ParseFloat(numStr, 64); err == nil {
			return f, nil
		}
		return nil, fmt.Errorf("invalid number %q at position %d", numStr, start)
	}

	return nil, fmt.Errorf("invalid value at position %d", p.pos)
}

// Matches checks if an attribute expression matches a resource. For a
// multi-valued attribute it matches when any value does (RFC 7644 section
// 3.4.2.2), and a complex value is compared by its "value" sub-attribute.
func (ae *AttributeExpression) Matches(resource any) bool {
	return ae.matches(resource, isIdentifierPath(ae.AttributePath))
}

// matches evaluates the expression; exact compares strings with case, as
// for identifiers
func (ae *AttributeExpression) matches(resource any, exact bool) bool {
	// pr, and eq or ne with null, ask whether the attribute has a value:
	// x eq null is not (x pr), and x ne null is x pr
	if ae.Operator == "pr" || (ae.Value == nil && (ae.Operator == "eq" || ae.Operator == "ne")) {
		values, ok := attributeValuesFor(resource, ae.AttributePath, true)
		present := ok && slices.ContainsFunc(values, isPresent)
		return present == (ae.Operator != "eq")
	}

	values, ok := attributeValues(resource, ae.AttributePath)
	if !ok {
		return false
	}

	compare := compareValues
	if exact {
		compare = compareValuesCaseExact
	}
	switch ae.Operator {
	case "ne":
		return !slices.ContainsFunc(values, func(v any) bool { return compare("eq", simpleValue(v), ae.Value) })
	}
	return slices.ContainsFunc(values, func(v any) bool { return compare(ae.Operator, simpleValue(v), ae.Value) })
}

// isIdentifierPath reports whether a filter path names an identifier: id,
// which is case-exact (RFC 7643 section 3.1), and the value or $ref of a
// member or group reference. RFC 7643 section 8.7.1 marks the latter
// caseExact false, but they hold ids, so they compare with case too. Other
// strings compare without case.
func isIdentifierPath(path string) bool {
	fp, ok := splitFilterPath(strings.TrimSpace(path))
	if !ok || fp.schema != "" || len(fp.attrs) == 0 || len(fp.attrs) > 2 {
		return false
	}
	first := strings.ToLower(fp.attrs[0])
	if len(fp.attrs) == 1 && fp.filter == "" && first == "id" {
		return true
	}
	if !referenceAttributes[first] {
		return false
	}
	// members, members.value, members[...] and members[...].value: a
	// reference compared without a sub-attribute is compared by its value
	sub := strings.ToLower(fp.sub)
	if len(fp.attrs) == 2 {
		if fp.filter != "" {
			return false
		}
		sub = strings.ToLower(fp.attrs[1])
	}
	return sub == "" || sub == "value" || sub == "$ref"
}

// referenceAttributes hold member and group references, whose value and $ref
// are identifiers
var referenceAttributes = map[string]bool{"members": true, "groups": true}

// matchesReference evaluates a value filter on one member or group reference:
// as Matches, but value and $ref compare with case
func matchesReference(f Filter, resource any) bool {
	switch x := f.(type) {
	case *AttributeExpression:
		p := strings.ToLower(strings.TrimSpace(x.AttributePath))
		return x.matches(resource, p == "value" || p == "$ref")
	case *LogicalExpression:
		switch x.Operator {
		case "and":
			return matchesReference(x.Left, resource) && matchesReference(x.Right, resource)
		case "or":
			return matchesReference(x.Left, resource) || matchesReference(x.Right, resource)
		case "not":
			return !matchesReference(x.Left, resource)
		}
		return false
	case *GroupExpression:
		return matchesReference(x.Filter, resource)
	}
	return f.Matches(resource)
}

// compareValuesCaseExact is compareValues with strings compared with case
func compareValuesCaseExact(op string, a, b any) bool {
	aStr, aIsStr := simpleValue(a).(string)
	bStr, bIsStr := simpleValue(b).(string)
	if !aIsStr || !bIsStr {
		return compareValues(op, a, b)
	}
	switch op {
	case "eq":
		return aStr == bStr
	case "co":
		return strings.Contains(aStr, bStr)
	case "sw":
		return strings.HasPrefix(aStr, bStr)
	case "ew":
		return strings.HasSuffix(aStr, bStr)
	case "gt":
		return aStr > bStr
	case "ge":
		return aStr >= bStr
	case "lt":
		return aStr < bStr
	case "le":
		return aStr <= bStr
	}
	return false
}

// Matches checks if a logical expression matches a resource
func (le *LogicalExpression) Matches(resource any) bool {
	switch le.Operator {
	case "and":
		return le.Left.Matches(resource) && le.Right.Matches(resource)
	case "or":
		return le.Left.Matches(resource) || le.Right.Matches(resource)
	case "not":
		return !le.Left.Matches(resource)
	}
	return false
}

// Matches checks if a group expression matches a resource
func (ge *GroupExpression) Matches(resource any) bool {
	return ge.Filter.Matches(resource)
}

// Helper functions

func (p *FilterParser) peek() byte {
	if p.pos >= len(p.input) {
		return 0
	}
	return p.input[p.pos]
}

func (p *FilterParser) skipWhitespace() {
	for p.pos < len(p.input) && (p.input[p.pos] == ' ' || p.input[p.pos] == '\t' || p.input[p.pos] == '\n') {
		p.pos++
	}
}

func (p *FilterParser) matchKeyword(keyword string) bool {
	if p.pos+len(keyword) > len(p.input) {
		return false
	}
	match := strings.EqualFold(p.input[p.pos:p.pos+len(keyword)], keyword)
	if !match {
		return false
	}
	// Check that keyword is not part of a larger word
	if p.pos+len(keyword) < len(p.input) {
		nextChar := p.input[p.pos+len(keyword)]
		if isPathChar(nextChar) || nextChar == '[' {
			return false
		}
	}
	return true
}

// filterPath is an attribute path split into its parts
type filterPath struct {
	schema string   // an extension schema URN, or empty for the core schema
	attrs  []string // the attribute and its sub-attributes before a value filter
	filter string   // the value filter, without brackets
	sub    string   // the sub-attribute after a value filter
}

// splitFilterPath splits an attribute path as the parser accepts it
func splitFilterPath(path string) (filterPath, bool) {
	var fp filterPath
	head := path
	if open := strings.IndexByte(path, '['); open >= 0 {
		end, err := closingBracket(path, open)
		if err != nil {
			return fp, false
		}
		head, fp.filter = path[:open], strings.TrimSpace(path[open+1:end])
		switch tail := path[end+1:]; {
		case tail == "":
		case len(tail) > 1 && tail[0] == '.':
			fp.sub = tail[1:]
		default:
			return fp, false
		}
		if fp.filter == "" {
			return fp, false
		}
	}

	if len(head) > 4 && asciiEqualFold(head[:4], "urn:") {
		i := strings.LastIndexByte(head, ':')
		if !isCoreSchemaURN(head[:i]) {
			fp.schema = head[:i]
		}
		head = head[i+1:]
	}
	fp.attrs = strings.Split(head, ".")
	for _, attr := range fp.attrs {
		if attr == "" {
			return fp, false
		}
	}
	return fp, true
}

// attributeValues returns the values a path selects in a resource. Values of
// multi-valued attributes are flattened, so a comparison applies to each.
func attributeValues(resource any, path string) ([]any, bool) {
	return attributeValuesFor(resource, path, false)
}

// attributeValuesFor is attributeValues; for presence it also leaves out
// the zero values of fields tagged omitempty, which the JSON form omits
func attributeValuesFor(resource any, path string, presence bool) ([]any, bool) {
	fp, ok := splitFilterPath(path)
	if !ok {
		return nil, false
	}

	values := []any{resource}
	if fp.schema != "" {
		values = step(values, fp.schema, presence)
	}
	for _, attr := range fp.attrs {
		values = step(values, attr, presence)
	}

	if fp.filter != "" {
		filter, err := NewFilterParser(fp.filter).Parse()
		if err != nil || filter == nil {
			return nil, false
		}
		match := filter.Matches
		if n := len(fp.attrs); fp.schema == "" && n > 0 && referenceAttributes[strings.ToLower(fp.attrs[n-1])] {
			match = func(v any) bool { return matchesReference(filter, v) }
		}
		matched := values[:0:0]
		for _, v := range values {
			if match(v) {
				matched = append(matched, v)
			}
		}
		values = matched
	}

	if fp.sub != "" {
		values = step(values, fp.sub, presence)
	}
	return values, true
}

// step returns the attribute name of each value: a struct field by its JSON
// name or a map key, both case-insensitive. Lists are flattened. For presence,
// the zero value of a field tagged omitempty is left out.
func step(values []any, name string, presence bool) []any {
	var out []any
	for _, v := range values {
		rv := reflect.ValueOf(v)
		for rv.IsValid() && (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface) {
			if rv.IsNil() {
				rv = reflect.Value{}
				break
			}
			rv = rv.Elem()
		}
		if !rv.IsValid() {
			continue
		}
		if generic, ok := marshalledForm(rv); ok {
			rv = generic
			if !rv.IsValid() {
				continue
			}
		}

		var field reflect.Value
		switch rv.Kind() {
		case reflect.Struct:
			var omitEmpty bool
			field, omitEmpty = structField(rv, name, 0)
			if presence && omitEmpty && field.IsValid() && isEmptyJSONValue(field) {
				continue
			}
		case reflect.Map:
			if rv.Type().Key().Kind() != reflect.String {
				continue
			}
			iter := rv.MapRange()
			for iter.Next() {
				if asciiEqualFold(iter.Key().String(), name) {
					field = iter.Value()
					break
				}
			}
		}
		out = appendFlattened(out, field)
	}
	return out
}

// maxEmbeddingDepth bounds the search through embedded structs, which a type
// that embeds a pointer to itself would make endless
const maxEmbeddingDepth = 16

// structField returns the field of a struct whose JSON name (or Go name) is
// name, and whether its tag has omitempty. As in encoding/json, the fields of
// an embedded struct without a JSON name are promoted, and the struct's own
// fields take precedence over them.
func structField(v reflect.Value, name string, depth int) (reflect.Value, bool) {
	if depth > maxEmbeddingDepth {
		return reflect.Value{}, false
	}
	t := v.Type()
	var embedded []int
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}
		jsonName, omitEmpty := "", false
		if tag := field.Tag.Get("json"); tag != "" {
			if tag == "-" {
				continue
			}
			options := strings.Split(tag, ",")
			jsonName, omitEmpty = options[0], slices.Contains(options[1:], "omitempty")
		}
		if field.Anonymous && jsonName == "" {
			embedded = append(embedded, i)
			continue
		}
		if jsonName == "" {
			jsonName = field.Name
		}
		if asciiEqualFold(jsonName, name) {
			return v.Field(i), omitEmpty
		}
	}

	for _, i := range embedded {
		fv := v.Field(i)
		if fv.Kind() == reflect.Pointer {
			if fv.IsNil() {
				continue
			}
			fv = fv.Elem()
		}
		if fv.Kind() == reflect.Struct {
			if found, omitEmpty := structField(fv, name, depth+1); found.IsValid() {
				return found, omitEmpty
			}
		}
	}
	return reflect.Value{}, false
}

// isEmptyJSONValue reports whether encoding/json leaves a value out of a field
// tagged omitempty
func isEmptyJSONValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Interface, reflect.Pointer:
		return v.IsZero()
	}
	return false
}

var (
	marshalerType = reflect.TypeFor[json.Marshaler]()
	timeType      = reflect.TypeFor[time.Time]()
	jsonFormTypes sync.Map // reflect.Type -> bool
)

// marshalledForm returns the JSON form of a value, decoded into maps, lists
// and plain values, when reflection cannot read its attributes: its type has
// its own MarshalJSON, so its fields need not be its attributes, or it embeds
// a struct of an unexported type, whose promoted fields reflection cannot
// read. time.Time is a value, not a container, and is left as is.
func marshalledForm(rv reflect.Value) (reflect.Value, bool) {
	if !rv.CanInterface() || !needsJSONForm(rv.Type()) {
		return rv, false
	}
	var data []byte
	var err error
	switch {
	case rv.Type().Implements(marshalerType):
		data, err = rv.Interface().(json.Marshaler).MarshalJSON()
	case rv.CanAddr() && reflect.PointerTo(rv.Type()).Implements(marshalerType):
		data, err = rv.Addr().Interface().(json.Marshaler).MarshalJSON()
	default:
		data, err = json.Marshal(rv.Interface())
	}
	if err != nil {
		return reflect.Value{}, true
	}
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		return reflect.Value{}, true
	}
	return reflect.ValueOf(generic), true
}

// needsJSONForm reports whether marshalledForm applies to a type
func needsJSONForm(t reflect.Type) bool {
	if cached, ok := jsonFormTypes.Load(t); ok {
		return cached.(bool)
	}
	needs := t != timeType && (t.Implements(marshalerType) ||
		reflect.PointerTo(t).Implements(marshalerType) ||
		embedsUnexportedStruct(t, map[reflect.Type]bool{}))
	jsonFormTypes.Store(t, needs)
	return needs
}

// embedsUnexportedStruct reports whether a struct type embeds, directly or
// through exported embedded structs, a struct of an unexported type
func embedsUnexportedStruct(t reflect.Type, seen map[reflect.Type]bool) bool {
	if t.Kind() != reflect.Struct || seen[t] {
		return false
	}
	seen[t] = true
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.Anonymous {
			continue
		}
		ft := field.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() != reflect.Struct {
			continue
		}
		if !field.IsExported() || embedsUnexportedStruct(ft, seen) {
			return true
		}
	}
	return false
}

// appendFlattened appends a value, or each element of a list. A pointer to a
// value that is not a list is kept, so that pr sees a value that is set but
// zero, such as an explicit active: false.
func appendFlattened(out []any, v reflect.Value) []any {
	for v.IsValid() && (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface) {
		if v.IsNil() {
			return out
		}
		if v.Kind() == reflect.Pointer && v.Elem().Kind() != reflect.Slice && v.Elem().Kind() != reflect.Array {
			if !v.CanInterface() {
				return out
			}
			return append(out, v.Interface())
		}
		v = v.Elem()
	}
	if !v.IsValid() || !v.CanInterface() {
		return out
	}
	if v.Kind() == reflect.Slice || v.Kind() == reflect.Array {
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return append(out, v.Interface()) // []byte is a value
		}
		for i := 0; i < v.Len(); i++ {
			out = appendFlattened(out, v.Index(i))
		}
		return out
	}
	return append(out, v.Interface())
}

// getAttributeValue returns the first value a path selects in a resource, as a
// plain value (see simpleValue), or nil
func getAttributeValue(resource any, path string) any {
	values, ok := attributeValues(resource, path)
	if !ok || len(values) == 0 {
		return nil
	}
	return simpleValue(values[0])
}

// simpleValue returns a value ready for comparison: a complex value becomes
// its "value" sub-attribute, and strings, booleans, numbers and times their
// plain Go types
func simpleValue(v any) any {
	rv := reflect.ValueOf(v)
	for rv.IsValid() && (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface) {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}
	if !rv.IsValid() {
		return nil
	}

	if t, ok := rv.Interface().(time.Time); ok {
		return t
	}
	// A value with its own MarshalJSON compares as its JSON form
	if generic, ok := marshalledForm(rv); ok {
		if !generic.IsValid() {
			return nil
		}
		return simpleValue(generic.Interface())
	}
	switch rv.Kind() {
	case reflect.Struct, reflect.Map:
		values := step([]any{rv.Interface()}, "value", false)
		if len(values) == 0 {
			return nil
		}
		return simpleValue(values[0])
	case reflect.String:
		return rv.String()
	case reflect.Bool:
		return rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return float64(rv.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return float64(rv.Uint())
	case reflect.Float32, reflect.Float64:
		return rv.Float()
	}
	return rv.Interface()
}

// isPresent reports whether a value counts for the pr operator (RFC 7644
// section 3.4.2.2): any value but null, an empty string, an empty list and an
// empty complex value. false and 0 are values.
func isPresent(v any) bool {
	rv := reflect.ValueOf(v)
	for rv.IsValid() && (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface) {
		if rv.IsNil() {
			return false
		}
		rv = rv.Elem()
	}
	if !rv.IsValid() {
		return false
	}
	switch rv.Kind() {
	case reflect.String, reflect.Slice, reflect.Map, reflect.Array:
		return rv.Len() > 0
	case reflect.Struct:
		return !rv.IsZero()
	}
	return true
}

// Comparison functions

// compareValues applies a comparison operator other than pr and ne
func compareValues(op string, a, b any) bool {
	switch op {
	case "eq":
		return compareEqual(a, b)
	case "co":
		return compareStrings(a, b, strings.Contains)
	case "sw":
		return compareStrings(a, b, strings.HasPrefix)
	case "ew":
		return compareStrings(a, b, strings.HasSuffix)
	case "gt":
		return compareOrder(a, b, func(c int) bool { return c > 0 })
	case "ge":
		return compareOrder(a, b, func(c int) bool { return c >= 0 })
	case "lt":
		return compareOrder(a, b, func(c int) bool { return c < 0 })
	case "le":
		return compareOrder(a, b, func(c int) bool { return c <= 0 })
	}
	return false
}

func compareEqual(a, b any) bool {
	a, b = simpleValue(a), simpleValue(b)
	if a == nil || b == nil {
		return a == nil && b == nil
	}

	// DateTime values compare chronologically
	if at, ok := a.(time.Time); ok {
		bt, ok := asTime(b)
		return ok && at.Equal(bt)
	}

	// String comparison - case-insensitive for practical compatibility
	// RFC 7644 Section 3.4.2.2 specifies case-sensitive values, but most
	// real-world SCIM implementations (including Microsoft) use case-insensitive
	// filtering for usernames and other string attributes for better UX
	aStr, aIsStr := a.(string)
	bStr, bIsStr := b.(string)
	if aIsStr && bIsStr {
		return strings.EqualFold(aStr, bStr)
	}

	// A boolean also equals its string form, as in primary eq "True"
	if aBool, ok := a.(bool); ok {
		if bIsStr {
			return strings.EqualFold(bStr, strconv.FormatBool(aBool))
		}
		bBool, ok := b.(bool)
		return ok && aBool == bBool
	}
	if bBool, ok := b.(bool); ok && aIsStr {
		return strings.EqualFold(aStr, strconv.FormatBool(bBool))
	}

	if aNum, bNum := toFloat64(a), toFloat64(b); aNum != nil && bNum != nil {
		return *aNum == *bNum
	}

	return reflect.DeepEqual(a, b)
}

// compareStrings applies a case-insensitive string test. A DateTime is tested
// in its RFC 3339 text form, as it appears in JSON.
func compareStrings(a, b any, test func(s, substr string) bool) bool {
	value := simpleValue(a)
	if t, isTime := value.(time.Time); isTime {
		value = t.Format(time.RFC3339Nano)
	}
	aStr, ok := value.(string)
	if !ok {
		return false
	}
	bStr, ok := simpleValue(b).(string)
	if !ok {
		return false
	}
	return test(strings.ToLower(aStr), strings.ToLower(bStr))
}

// compareOrder applies gt, ge, lt or le (RFC 7644 section 3.4.2.2): DateTime
// values compare chronologically, strings lexicographically and
// case-insensitively, and numbers numerically
func compareOrder(a, b any, want func(int) bool) bool {
	a, b = simpleValue(a), simpleValue(b)

	if at, ok := asTime(a); ok {
		if bt, ok := asTime(b); ok {
			return want(at.Compare(bt))
		}
	}

	aStr, aIsStr := a.(string)
	bStr, bIsStr := b.(string)
	if aIsStr && bIsStr {
		return want(strings.Compare(strings.ToLower(aStr), strings.ToLower(bStr)))
	}

	if aNum, bNum := toFloat64(a), toFloat64(b); aNum != nil && bNum != nil {
		switch {
		case *aNum < *bNum:
			return want(-1)
		case *aNum > *bNum:
			return want(1)
		}
		return want(0)
	}
	return false
}

// asTime returns a time.Time, or a string in RFC 3339 format as a time
func asTime(v any) (time.Time, bool) {
	switch val := v.(type) {
	case time.Time:
		return val, true
	case *time.Time:
		if val != nil {
			return *val, true
		}
	case string:
		if t, err := time.Parse(time.RFC3339Nano, val); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func toFloat64(v any) *float64 {
	var result float64
	switch val := v.(type) {
	case float64:
		result = val
	case float32:
		result = float64(val)
	case int:
		result = float64(val)
	case int32:
		result = float64(val)
	case int64:
		result = float64(val)
	default:
		return nil
	}
	return &result
}

package main

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/marcelom97/scimgateway/scim"
)

// QueryBuilder helps construct optimized PostgreSQL queries from SCIM QueryParams
// Uses ? placeholders for compatibility with sqlx.Rebind()
type QueryBuilder struct {
	table        string
	dataColumn   string
	params       []any
	attrMapping  map[string]string // Maps SCIM attribute to database column or JSONB path
	untranslated bool              // part of the filter could not be expressed in SQL
}

// Translated reports whether the whole filter of the last Build or BuildCount
// was expressed in SQL. When it was not, the query omits the filter, and the
// caller must filter in memory instead (see QueryUsers).
func (qb *QueryBuilder) Translated() bool {
	return !qb.untranslated
}

// NewQueryBuilder creates a new query builder for the specified table
func NewQueryBuilder(table string, dataColumn string, attrMapping map[string]string) *QueryBuilder {
	return &QueryBuilder{
		table:       table,
		dataColumn:  dataColumn,
		params:      make([]any, 0),
		attrMapping: attrMapping,
	}
}

// nextParam returns the next parameter placeholder
// Uses ? for compatibility with sqlx.Rebind()
func (qb *QueryBuilder) nextParam(value any) string {
	qb.params = append(qb.params, value)
	return "?"
}

// Build constructs the full SELECT query with WHERE, ORDER BY, LIMIT, and OFFSET clauses
func (qb *QueryBuilder) Build(params scim.QueryParams) (string, []any) {
	var query strings.Builder

	// Base SELECT
	fmt.Fprintf(&query, "SELECT id, %s, data, created_at, updated_at FROM %s",
		qb.getNameColumn(), qb.table)

	// WHERE clause from filter
	whereClause := qb.buildWhereClause(params.Filter)
	if whereClause != "" {
		query.WriteString(" WHERE ")
		query.WriteString(whereClause)
	}

	// ORDER BY clause
	orderClause := qb.buildOrderClause(params.SortBy, params.SortOrder)
	if orderClause != "" {
		query.WriteString(" ")
		query.WriteString(orderClause)
	}

	// LIMIT and OFFSET for pagination
	paginationClause := qb.buildPaginationClause(params.StartIndex, params.Count)
	if paginationClause != "" {
		query.WriteString(" ")
		query.WriteString(paginationClause)
	}

	return query.String(), qb.params
}

// BuildCount constructs a COUNT query for total results
func (qb *QueryBuilder) BuildCount(params scim.QueryParams) (string, []any) {
	var query strings.Builder

	fmt.Fprintf(&query, "SELECT COUNT(*) FROM %s", qb.table)

	// WHERE clause from filter
	whereClause := qb.buildWhereClause(params.Filter)
	if whereClause != "" {
		query.WriteString(" WHERE ")
		query.WriteString(whereClause)
	}

	return query.String(), qb.params
}

// getNameColumn returns the appropriate name column for the table
func (qb *QueryBuilder) getNameColumn() string {
	if qb.table == "users" {
		return "username"
	}
	return "display_name"
}

// buildWhereClause converts a SCIM filter string to PostgreSQL WHERE clause
func (qb *QueryBuilder) buildWhereClause(filter string) string {
	if filter == "" {
		return ""
	}

	parser := scim.NewFilterParser(filter)
	parsedFilter, err := parser.Parse()
	if err != nil {
		qb.untranslated = true
		return ""
	}

	if parsedFilter == nil {
		return ""
	}

	// A filter is translated whole or not at all: dropping one side of an
	// AND or OR would change which rows match
	start := len(qb.params)
	where := qb.filterToSQL(parsedFilter)
	if qb.untranslated {
		qb.params = qb.params[:start]
		return ""
	}
	return where
}

// filterToSQL converts a parsed SCIM filter to SQL WHERE clause
func (qb *QueryBuilder) filterToSQL(filter scim.Filter) string {
	switch f := filter.(type) {
	case *scim.AttributeExpression:
		return qb.attributeExpressionToSQL(f)
	case *scim.LogicalExpression:
		return qb.logicalExpressionToSQL(f)
	case *scim.GroupExpression:
		inner := qb.filterToSQL(f.Filter)
		if inner == "" {
			return ""
		}
		return "(" + inner + ")"
	}
	return ""
}

// attributeExpressionToSQL converts a single attribute expression to SQL, and
// records when it cannot
func (qb *QueryBuilder) attributeExpressionToSQL(expr *scim.AttributeExpression) string {
	clause := qb.attributeClause(expr)
	if clause == "" {
		qb.untranslated = true
	}
	return clause
}

func (qb *QueryBuilder) attributeClause(expr *scim.AttributeExpression) string {
	// Value paths such as emails[type eq "work"].value and schema-qualified
	// names have no JSONB path here
	if strings.ContainsAny(expr.AttributePath, "[]:") {
		qb.untranslated = true
		return ""
	}
	sqlPath := qb.getSQLPath(expr.AttributePath)
	if sqlPath == "" {
		qb.untranslated = true
		return ""
	}

	// The gateway does not count an empty complex value ("name": {}) as
	// present, but SQL IS NOT NULL does
	if expr.Operator == "pr" && isComplexAttribute(expr.AttributePath) {
		qb.untranslated = true
		return ""
	}

	// null is compared with what a resource lacks as well as with JSON null,
	// which SQL cannot tell apart
	if expr.Value == nil && expr.Operator != "pr" {
		qb.untranslated = true
		return ""
	}

	// Ordering comparisons and comparisons with numbers need a numeric cast,
	// which fails for every row whose value is not a number. They are left to
	// the in-memory filter.
	switch expr.Value.(type) {
	case int64, float64:
		qb.untranslated = true
		return ""
	}
	switch expr.Operator {
	case "gt", "ge", "lt", "le":
		qb.untranslated = true
		return ""
	}

	// id is case-exact (RFC 7643 section 3.1), as the gateway compares it
	if strings.EqualFold(strings.TrimSpace(expr.AttributePath), "id") {
		value, isString := expr.Value.(string)
		switch {
		case isString && expr.Operator == "eq":
			return fmt.Sprintf("%s = %s", sqlPath, qb.nextParam(value))
		case isString && expr.Operator == "ne":
			return fmt.Sprintf("NOT COALESCE(%s = %s, false)", sqlPath, qb.nextParam(value))
		default:
			qb.untranslated = true // other comparisons of id are left to the gateway
			return ""
		}
	}

	switch expr.Operator {
	case "eq":
		return qb.buildEqualityClause(sqlPath, expr.Value, true)
	case "ne":
		return qb.buildEqualityClause(sqlPath, expr.Value, false)
	case "co":
		return qb.buildContainsClause(sqlPath, expr.Value)
	case "sw":
		return qb.buildStartsWithClause(sqlPath, expr.Value)
	case "ew":
		return qb.buildEndsWithClause(sqlPath, expr.Value)
	case "pr":
		return qb.buildPresentClause(sqlPath)
	case "gt":
		return qb.buildComparisonClause(sqlPath, expr.Value, ">")
	case "ge":
		return qb.buildComparisonClause(sqlPath, expr.Value, ">=")
	case "lt":
		return qb.buildComparisonClause(sqlPath, expr.Value, "<")
	case "le":
		return qb.buildComparisonClause(sqlPath, expr.Value, "<=")
	}
	qb.untranslated = true
	return ""
}

// logicalExpressionToSQL converts a logical expression (AND, OR, NOT) to SQL
func (qb *QueryBuilder) logicalExpressionToSQL(expr *scim.LogicalExpression) string {
	switch expr.Operator {
	case "and":
		left := qb.filterToSQL(expr.Left)
		right := qb.filterToSQL(expr.Right)
		if left == "" || right == "" {
			return ""
		}
		return fmt.Sprintf("(%s AND %s)", left, right)
	case "or":
		left := qb.filterToSQL(expr.Left)
		right := qb.filterToSQL(expr.Right)
		if left == "" || right == "" {
			return ""
		}
		return fmt.Sprintf("(%s OR %s)", left, right)
	case "not":
		inner := qb.filterToSQL(expr.Left)
		if inner == "" {
			return ""
		}
		// A comparison with a missing value is NULL in SQL, but false for
		// the gateway's filter, so its negation matches
		return fmt.Sprintf("NOT COALESCE(%s, false)", inner)
	}
	return ""
}

// getSQLPath converts a SCIM attribute path to PostgreSQL JSONB path
func (qb *QueryBuilder) getSQLPath(attrPath string) string {
	// Normalize attribute path to lowercase for mapping
	normalized := strings.ToLower(attrPath)

	// Check if there's a direct column mapping
	if col, ok := qb.attrMapping[normalized]; ok {
		return col
	}

	// Handle nested paths (e.g., "name.givenName" -> data->'name'->>'givenName').
	// Each part comes from the client (sortBy, filter), so it is quoted as a SQL
	// string literal; writing it between quotes as is allowed SQL injection.
	parts, ok := canonicalPath(strings.Split(attrPath, "."))
	if !ok {
		return ""
	}
	var path strings.Builder
	path.WriteString(qb.dataColumn)
	for i, part := range parts {
		if i == len(parts)-1 {
			// Last part - extract as text
			fmt.Fprintf(&path, "->>%s", pq.QuoteLiteral(part))
		} else {
			// Intermediate part - keep as JSON
			fmt.Fprintf(&path, "->%s", pq.QuoteLiteral(part))
		}
	}
	return path.String()
}

// buildEqualityClause builds an equality (eq) or inequality (ne) clause
func (qb *QueryBuilder) buildEqualityClause(sqlPath string, value any, equal bool) string {
	if !equal {
		// ne matches when the attribute has no value equal to it, which
		// includes a missing attribute; <> with NULL matches nothing
		return fmt.Sprintf("NOT COALESCE(%s, false)", qb.buildEqualityClause(sqlPath, value, true))
	}
	op := "="

	switch v := value.(type) {
	case string:
		// Case-insensitive string comparison using LOWER()
		param := qb.nextParam(strings.ToLower(v))
		return fmt.Sprintf("LOWER(%s) %s %s", sqlPath, op, param)
	case bool:
		param := qb.nextParam(strconv.FormatBool(v))
		return fmt.Sprintf("%s %s %s", sqlPath, op, param)
	case int64, float64:
		param := qb.nextParam(fmt.Sprintf("%v", v))
		return fmt.Sprintf("(%s)::numeric %s %s", sqlPath, op, param)
	case nil:
		if equal {
			return fmt.Sprintf("%s IS NULL", sqlPath)
		}
		return fmt.Sprintf("%s IS NOT NULL", sqlPath)
	default:
		param := qb.nextParam(fmt.Sprintf("%v", v))
		return fmt.Sprintf("%s %s %s", sqlPath, op, param)
	}
}

// buildContainsClause builds a LIKE clause for "co" operator
func (qb *QueryBuilder) buildContainsClause(sqlPath string, value any) string {
	strVal, ok := value.(string)
	if !ok {
		return ""
	}
	// Escape special LIKE characters and wrap with wildcards
	escaped := escapeLikePattern(strVal)
	param := qb.nextParam("%" + strings.ToLower(escaped) + "%")
	return fmt.Sprintf("LOWER(%s) LIKE %s", sqlPath, param)
}

// buildStartsWithClause builds a LIKE clause for "sw" operator
func (qb *QueryBuilder) buildStartsWithClause(sqlPath string, value any) string {
	strVal, ok := value.(string)
	if !ok {
		return ""
	}
	escaped := escapeLikePattern(strVal)
	param := qb.nextParam(strings.ToLower(escaped) + "%")
	return fmt.Sprintf("LOWER(%s) LIKE %s", sqlPath, param)
}

// buildEndsWithClause builds a LIKE clause for "ew" operator
func (qb *QueryBuilder) buildEndsWithClause(sqlPath string, value any) string {
	strVal, ok := value.(string)
	if !ok {
		return ""
	}
	escaped := escapeLikePattern(strVal)
	param := qb.nextParam("%" + strings.ToLower(escaped))
	return fmt.Sprintf("LOWER(%s) LIKE %s", sqlPath, param)
}

// buildPresentClause builds an IS NOT NULL clause for "pr" operator
func (qb *QueryBuilder) buildPresentClause(sqlPath string) string {
	return fmt.Sprintf("(%s IS NOT NULL AND %s <> '')", sqlPath, sqlPath)
}

// buildComparisonClause builds a numeric comparison clause
func (qb *QueryBuilder) buildComparisonClause(sqlPath string, value any, op string) string {
	param := qb.nextParam(fmt.Sprintf("%v", value))
	return fmt.Sprintf("(%s)::numeric %s %s", sqlPath, op, param)
}

// buildOrderClause constructs the ORDER BY clause
func (qb *QueryBuilder) buildOrderClause(sortBy string, sortOrder string) string {
	if sortBy == "" {
		// Default ordering by created_at for consistent results
		return "ORDER BY created_at ASC, id ASC"
	}

	sqlPath := qb.getSQLPath(sortBy)
	if sqlPath == "" || !qb.isStringAttribute(sortBy) {
		// A multi-valued attribute, which sorts by its primary value, or one
		// that is not a string, whose JSON text would sort wrongly: the
		// in-memory query sorts it
		qb.untranslated = true
		return "ORDER BY created_at ASC, id ASC"
	}

	// As the gateway sorts (RFC 7644 section 3.4.2.3): without case, in code
	// point order, and a resource with no value last if ascending and first
	// if descending. Rows with equal keys are ordered too, so pages do not
	// overlap.
	direction := "ASC NULLS LAST"
	if strings.EqualFold(sortOrder, "descending") {
		direction = "DESC NULLS FIRST"
	}
	return fmt.Sprintf(`ORDER BY NULLIF(LOWER(%s), '') COLLATE "C" %s, created_at ASC, id ASC`, sqlPath, direction)
}

// buildPaginationClause constructs the LIMIT and OFFSET clause
func (qb *QueryBuilder) buildPaginationClause(startIndex int, count int) string {
	var parts []string

	// SCIM uses 1-based indexing
	if count > 0 {
		parts = append(parts, fmt.Sprintf("LIMIT %d", count))
	}

	// Convert 1-based startIndex to 0-based offset
	if startIndex > 1 {
		offset := startIndex - 1
		parts = append(parts, fmt.Sprintf("OFFSET %d", offset))
	}

	return strings.Join(parts, " ")
}

// escapeLikePattern escapes special characters in LIKE patterns
func escapeLikePattern(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "%", "\\%")
	s = strings.ReplaceAll(s, "_", "\\_")
	return s
}

// UserAttributeMapping defines how SCIM user attributes map to database columns/paths
var UserAttributeMapping = map[string]string{
	"id":       "id",
	"username": "username",
	"userName": "username", // Handle case variations
}

// GroupAttributeMapping defines how SCIM group attributes map to database columns/paths
var GroupAttributeMapping = map[string]string{
	"id":          "id",
	"displayname": "display_name",
	"displayName": "display_name", // Handle case variations
}

// attributeType is a SCIM attribute of the stored JSON: its JSON name and its
// Go type
type attributeType struct {
	name string
	typ  reflect.Type
}

// resourceTypes are the types whose JSON the data column holds
var resourceTypes = []reflect.Type{reflect.TypeOf(scim.User{}), reflect.TypeOf(scim.Group{})}

// canonicalPath spells each part of an attribute path as the JSON key of the
// stored resource: attribute names are case-insensitive in SCIM but JSON keys
// are not in PostgreSQL. It reports false for a multi-valued attribute,
// stored as a JSON array, which the gateway's filter compares value by value.
// Parts it does not know are kept as written.
func canonicalPath(parts []string) ([]string, bool) {
	out := make([]string, len(parts))
	var types []reflect.Type
	types = append(types, resourceTypes...)
	for i, part := range parts {
		attr, found := findAttribute(types, part)
		if !found {
			copy(out[i:], parts[i:])
			return out, true
		}
		if attr.typ.Kind() == reflect.Slice || attr.typ.Kind() == reflect.Array {
			return nil, false
		}
		out[i] = attr.name
		types = nil
		if attr.typ.Kind() == reflect.Struct {
			types = []reflect.Type{attr.typ}
		}
	}
	return out, true
}

// isStringAttribute reports whether a path names a string attribute: a mapped
// text column, or a string in the stored resource
func (qb *QueryBuilder) isStringAttribute(attrPath string) bool {
	if _, ok := qb.attrMapping[strings.ToLower(attrPath)]; ok {
		return true
	}
	types := resourceTypes
	var attr attributeType
	for _, part := range strings.Split(attrPath, ".") {
		found, ok := findAttribute(types, part)
		if !ok {
			return false
		}
		attr, types = found, []reflect.Type{found.typ}
	}
	return attr.typ != nil && attr.typ.Kind() == reflect.String
}

// isComplexAttribute reports whether a path names a complex attribute of the
// stored resource, such as name or meta
func isComplexAttribute(attrPath string) bool {
	types := resourceTypes
	var attr attributeType
	for _, part := range strings.Split(attrPath, ".") {
		found, ok := findAttribute(types, part)
		if !ok {
			return false
		}
		attr, types = found, []reflect.Type{found.typ}
	}
	return attr.typ != nil && attr.typ.Kind() == reflect.Struct && attr.typ != reflect.TypeFor[time.Time]()
}

// findAttribute looks a name up among the JSON fields of struct types
func findAttribute(types []reflect.Type, name string) (attributeType, bool) {
	for _, t := range types {
		if t.Kind() != reflect.Struct {
			continue // a simple attribute has no sub-attributes
		}
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			tag := strings.Split(field.Tag.Get("json"), ",")[0]
			if tag == "" || tag == "-" || !strings.EqualFold(tag, name) {
				continue
			}
			typ := field.Type
			for typ.Kind() == reflect.Pointer {
				typ = typ.Elem()
			}
			return attributeType{name: tag, typ: typ}, true
		}
	}
	return attributeType{}, false
}

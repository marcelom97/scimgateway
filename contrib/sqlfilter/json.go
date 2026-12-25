package sqlfilter

import (
	"strings"

	"github.com/marcelom97/scimgateway/v2/scim"
)

// JSON returns the table of a store that keeps each resource as one JSON
// document, what json.Marshal makes of a scim.User or scim.Group. column is
// where: "u.data", a jsonb column in PostgreSQL and a text column in
// SQLite, version 3.38 or later.
//
// The table has every attribute a client can write and a filter can name.
// It does not have what the store sets, id and meta.created and
// meta.lastModified, nor a user's groups. Add those that have a column.
//
// The documents must be spelled as the gateway writes them. What another
// program wrote, v1 of this library included, may name an attribute in
// another case or hold a number for a text, and is not found. Section 5 of
// the migration guide says how to write such rows anew.
//
// SQLite's JSON functions read 1000 levels of nesting, and one document they
// cannot read fails every statement that comes across it. The gateway takes
// deeper ones, so give the column CHECK (json_valid(data)) and answer the
// error with scim.ErrInvalidValue.
//
// The answers are exact, but no index helps to find them. Replace what is
// looked up often with a column of its own, above all userName. Delete or
// replace what the document does not hold, such as the members of a group
// that are rows: the table takes what is not in the document as absent.
func JSON(d Dialect, t *scim.ResourceType, column string) Table {
	table := Table{Dialect: d, Type: t, Columns: map[string]Column{}, Lists: map[string]List{}}
	if t == nil {
		return table // New says that it has no Type
	}
	attributes := func(prefix string, at []string, rows []*scim.Attribute) {
		for _, a := range rows {
			path := append(at[:len(at):len(at)], a.Name)
			switch {
			case a.Name == "schemas" || a.Mutability == scim.ReadOnly || a.Returned == scim.ReturnedNever:
			case a.MultiValued:
				list := List{From: d.elements(column, path) + " item", Columns: map[string]Column{}}
				if a.Type != scim.Complex {
					list.Columns["value"] = Column{SQL: d.element()}
				}
				d.parts(list.Columns, "", "item.value", nil, a)
				table.Lists[prefix+a.Name] = list
			case a.Type == scim.Complex:
				d.parts(table.Columns, prefix+a.Name+".", column, path, a)
			default:
				table.Columns[prefix+a.Name] = Column{SQL: d.member(column, path, a.Type)}
			}
		}
	}
	attributes("", nil, t.Common())
	attributes("", nil, t.Schema.Attributes)
	for _, e := range t.Extensions {
		attributes(e.Schema.ID+":", []string{e.Schema.ID}, e.Schema.Attributes)
	}
	return table
}

// parts adds the parts of a complex attribute that are plain values
func (d Dialect) parts(columns map[string]Column, prefix, column string, at []string, a *scim.Attribute) {
	for _, sub := range a.SubAttributes {
		if sub.Name != "$ref" && sub.Type != scim.Complex && !sub.MultiValued && sub.Returned != scim.ReturnedNever {
			columns[prefix+sub.Name] = Column{SQL: d.member(column, append(at[:len(at):len(at)], sub.Name), sub.Type)}
		}
	}
}

// member is the value at a path in a document
func (d Dialect) member(column string, path []string, t scim.AttrType) string {
	if d == SQLite {
		return column + " ->> " + jsonPath(path)
	}
	last := len(path) - 1
	sql := arrows(column, path[:last]) + "->>" + literal(path[last])
	if t == scim.Boolean {
		return "(" + sql + ")::boolean"
	}
	return sql
}

// elements is the FROM of a list in a document
func (d Dialect) elements(column string, path []string) string {
	if d == SQLite {
		return "json_each(" + column + ", " + jsonPath(path) + ")"
	}
	return "jsonb_array_elements(" + arrows(column, path) + ")"
}

// element is the value itself in a list of plain values
func (d Dialect) element() string {
	if d == SQLite {
		return "item.value"
	}
	return "item.value#>>'{}'"
}

func arrows(column string, path []string) string {
	for _, name := range path {
		column += "->" + literal(name)
	}
	return column
}

func jsonPath(path []string) string {
	return literal(`$."` + strings.Join(path, `"."`) + `"`)
}

func literal(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

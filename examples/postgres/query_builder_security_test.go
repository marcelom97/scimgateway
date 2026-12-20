package main

import (
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/scim"
)

// sortBy comes straight from the query string. It was placed between single
// quotes unescaped, so a quote ended the literal and the rest ran as SQL.
// Without bind parameters lib/pq sends the query as a simple query, which runs
// stacked statements: this one emptied the groups table.
func TestQueryBuilderSortByCannotInjectSQL(t *testing.T) {
	qb := NewQueryBuilder("users", "data", UserAttributeMapping)
	query, _ := qb.Build(scim.QueryParams{SortBy: "x' ASC; DELETE FROM groups; --"})

	want := `ORDER BY data->>'x'' ASC; DELETE FROM groups; --' ASC NULLS LAST`
	if !strings.Contains(query, want) {
		t.Errorf("sortBy was not quoted as one literal:\n got %s\nwant it to contain %s", query, want)
	}
}

func TestGetSQLPathQuotesEachSegment(t *testing.T) {
	qb := NewQueryBuilder("users", "data", UserAttributeMapping)

	cases := map[string]string{
		"displayName":           `data->>'displayName'`,
		"name.givenName":        `data->'name'->>'givenName'`,
		"a'b":                   `data->>'a''b'`,
		"name.x'y":              `data->'name'->>'x''y'`,
		`a\'; DROP TABLE users`: ` E'a\\''; DROP TABLE users'`,
	}
	for path, want := range cases {
		if got := qb.getSQLPath(path); !strings.HasSuffix(got, want) || !strings.HasPrefix(got, "data") {
			t.Errorf("getSQLPath(%q) = %s, want data%s", path, got, strings.TrimPrefix(want, "data"))
		}
	}
}

// Filters the builder cannot translate used to be dropped from the WHERE
// clause, or sent with bind parameters that no placeholder used (a 500 from
// PostgreSQL). Now the builder reports them, and QueryUsers filters in memory.
func TestQueryBuilderReportsUntranslatableFilters(t *testing.T) {
	untranslatable := []string{
		`emails[type eq "work"].value eq "a@example.com"`,
		`meta.lastModified gt "2011-05-13T04:42:34Z"`,
		`userName eq "a" and title co 5`,
		`userName eq "a" or emails[type eq "work"] pr`,
		`not (emails[type eq "work"] pr)`,
		`this is not a filter`,
		`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "a"`,
		`emails[type eq "work"]`,
		// A numeric cast fails with an error for any row whose value is not a
		// number, so numeric comparisons are filtered in memory
		`userName gt 5`,
		`title eq 5`,
		`meta.version gt 5`,
	}
	for _, filter := range untranslatable {
		qb := NewQueryBuilder("users", "data", UserAttributeMapping)
		query, args := qb.Build(scim.QueryParams{Filter: filter})
		if qb.Translated() {
			t.Errorf("%q: reported as translated: %s %v", filter, query, args)
		}
		if n := strings.Count(query, "?"); n != len(args) {
			t.Errorf("%q: %d placeholders but %d args: %s", filter, n, len(args), query)
		}
	}

	for _, filter := range []string{
		`userName eq "alice"`,
		`userName sw "a" and (displayName co "b" or not (title pr))`,
		`active eq true`,
		"",
	} {
		qb := NewQueryBuilder("users", "data", UserAttributeMapping)
		query, args := qb.Build(scim.QueryParams{Filter: filter})
		if !qb.Translated() {
			t.Errorf("%q: reported as untranslated: %s", filter, query)
		}
		if n := strings.Count(query, "?"); n != len(args) {
			t.Errorf("%q: %d placeholders but %d args: %s", filter, n, len(args), query)
		}
	}
}

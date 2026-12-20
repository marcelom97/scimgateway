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

// JSON keys are case-sensitive in PostgreSQL, but SCIM attribute names are
// not, so ExternalId found nothing. Multi-valued attributes are arrays, which
// SQL compared as text, so emails.value eq matched nothing.
func TestQueryBuilderCanonicalAndMultiValuedAttributes(t *testing.T) {
	qb := NewQueryBuilder("users", "data", UserAttributeMapping)
	query, _ := qb.Build(scim.QueryParams{Filter: `ExternalId eq "x" and Name.FamilyName eq "y"`})
	if !qb.Translated() || !strings.Contains(query, `'externalId'`) || !strings.Contains(query, `'name'->>'familyName'`) {
		t.Errorf("attributes not in their JSON case: %s", query)
	}

	for _, filter := range []string{
		`emails.value eq "a@example.com"`,
		`emails co "example.com"`,
		`addresses.locality eq "Berlin"`,
		`schemas eq "urn:ietf:params:scim:schemas:core:2.0:User"`,
	} {
		qb := NewQueryBuilder("users", "data", UserAttributeMapping)
		if qb.Build(scim.QueryParams{Filter: filter}); qb.Translated() {
			t.Errorf("%s: translated to SQL, want the in-memory filter", filter)
		}
	}

	groups := NewQueryBuilder("groups", "data", GroupAttributeMapping)
	if groups.Build(scim.QueryParams{Filter: `members.value eq "u1"`}); groups.Translated() {
		t.Error("members.value translated to SQL")
	}
}

// The in-memory filter treats a missing attribute as "no value": ne and not
// match it. SQL compared NULL and matched nothing.
func TestQueryBuilderMissingValuesMatchNeAndNot(t *testing.T) {
	qb := NewQueryBuilder("users", "data", UserAttributeMapping)
	query, _ := qb.Build(scim.QueryParams{Filter: `title ne "x" or not (nickName eq "y")`})
	if !strings.Contains(query, "NOT COALESCE(") || strings.Contains(query, "<>") {
		t.Errorf("ne/not do not match missing values: %s", query)
	}

	for _, filter := range []string{`title eq null`, `title ne null`} {
		qb := NewQueryBuilder("users", "data", UserAttributeMapping)
		if qb.Build(scim.QueryParams{Filter: filter}); qb.Translated() {
			t.Errorf("%s: translated to SQL", filter)
		}
	}
}

// Equal sort keys need a tie-breaker, or pages overlap
func TestQueryBuilderSortHasATieBreaker(t *testing.T) {
	qb := NewQueryBuilder("users", "data", UserAttributeMapping)
	query, _ := qb.Build(scim.QueryParams{SortBy: "title"})
	if !strings.HasSuffix(strings.TrimSpace(query), "NULLS LAST, created_at ASC, id ASC") {
		t.Errorf("no tie-breaker: %s", query)
	}
}

// RFC 7644 section 3.4.2.3 allows sorting by a multi-valued attribute. It has
// no SQL path here, so the in-memory query sorts by its first value; writing
// ORDER BY with an empty expression was a syntax error.
func TestQueryBuilderSortByMultiValuedFallsBack(t *testing.T) {
	for _, sortBy := range []string{"emails", "emails.value", "schemas", "addresses.locality", "members"} {
		qb := NewQueryBuilder("users", "data", UserAttributeMapping)
		query, _ := qb.Build(scim.QueryParams{SortBy: sortBy})
		if qb.Translated() {
			t.Errorf("sortBy=%s: translated to SQL: %s", sortBy, query)
		}
		if strings.Contains(query, "ORDER BY  ") || strings.Contains(query, "BY ASC") {
			t.Errorf("sortBy=%s: empty sort expression: %s", sortBy, query)
		}
	}
}

// The gateway does not count an empty complex value, such as "name": {}, as
// present; SQL IS NOT NULL does. pr on a complex attribute is left to the
// in-memory filter.
func TestQueryBuilderPresentOnComplexAttributeFallsBack(t *testing.T) {
	for _, filter := range []string{`name pr`, `Name pr`, `meta pr`} {
		qb := NewQueryBuilder("users", "data", UserAttributeMapping)
		if qb.Build(scim.QueryParams{Filter: filter}); qb.Translated() {
			t.Errorf("%s: translated to SQL", filter)
		}
	}
	qb := NewQueryBuilder("users", "data", UserAttributeMapping)
	if qb.Build(scim.QueryParams{Filter: `name.familyName pr`}); !qb.Translated() {
		t.Error("name.familyName pr: not translated")
	}
}

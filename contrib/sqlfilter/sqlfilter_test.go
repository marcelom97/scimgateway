package sqlfilter_test

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/marcelom97/scimgateway/contrib/sqlfilter"
	"github.com/marcelom97/scimgateway/v2/scim"
)

const department = scim.SchemaEnterpriseUser + ":department"

func users(t *testing.T, d sqlfilter.Dialect) *sqlfilter.Translator {
	t.Helper()
	out, err := sqlfilter.New(sqlfilter.Table{
		Dialect: d,
		Type:    scim.UserType(),
		Columns: map[string]sqlfilter.Column{
			"id":             {SQL: "u.id"},
			"USERNAME":       {SQL: "u.name", Folded: "u.folded"}, // names are SCIM's: without case
			"title":          {SQL: "u.title"},
			"active":         {SQL: "u.active"},
			"name.givenName": {SQL: "u.given"},
			"meta.created":   {SQL: "u.created", Time: sqlfilter.Microseconds},
			department:       {SQL: "u.dept"},
		},
		Lists: map[string]sqlfilter.List{
			"emails": {From: "emails e", On: "e.user_id = u.id", Columns: map[string]sqlfilter.Column{
				"value": {SQL: "e.value"}, "type": {SQL: "e.type"}, "primary": {SQL: "e.main"},
			}},
			"roles": {From: "json_each(u.roles) r", Columns: map[string]sqlfilter.Column{"value": {SQL: "r.v"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func parse(t *testing.T, text string) scim.Filter {
	t.Helper()
	f, err := scim.ParseFilter(text, scim.ParseOptions{Type: scim.UserType(), StringBooleans: true})
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return f
}

func TestWhere(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, c := range []struct {
		filter, postgres, sqlite string
		args                     []any // PostgreSQL's
		rest                     string
	}{
		{``, `1 = 1`, `1 = 1`, nil, ``},
		// Case: a folded column, lower for ASCII, neither for case-exact
		{`userName eq "BJensen"`, `u.folded = $1`, `u.folded COLLATE BINARY = ?`, []any{"bjensen"}, ``},
		{`userName eq "JÖRG"`, `u.folded = $1`, `u.folded COLLATE BINARY = ?`, []any{"jörg"}, ``},
		{`title eq "Boss"`, `lower(u.title) = $1`, `lower(u.title) COLLATE BINARY = ?`, []any{"boss"}, ``},
		{`title eq "Käse"`, `1 = 1`, `1 = 1`, nil, `title eq "Käse"`},
		{`id eq "Ab"`, `u.id = $1`, `u.id COLLATE BINARY = ?`, []any{"Ab"}, ``},
		// Characters with a meaning in LIKE
		{`title co "50%_\\"`, `lower(u.title) LIKE $1 ESCAPE '\'`, `instr(lower(u.title), ?) > 0`, []any{`%50\%\_\\%`}, ``},
		{`title sw "a"`, `lower(u.title) LIKE $1 ESCAPE '\'`, `substr(lower(u.title), 1, 1) = ?`, []any{`a%`}, ``},
		{`id ew "aé"`, `u.id LIKE $1 ESCAPE '\'`, `substr(u.id, -2) = ?`, []any{`%aé`}, ``},
		// Missing values: in SQL a comparison with NULL has no answer
		{`title ne "x"`, `NOT (COALESCE(lower(u.title) = $1, FALSE))`, `NOT (COALESCE(lower(u.title) COLLATE BINARY = ?, FALSE))`, []any{"x"}, ``},
		{`not (title eq "x")`, `NOT (COALESCE(lower(u.title) = $1, FALSE))`, `NOT (COALESCE(lower(u.title) COLLATE BINARY = ?, FALSE))`, []any{"x"}, ``},
		{`title pr`, `COALESCE(u.title <> '', FALSE)`, `COALESCE(u.title <> '', FALSE)`, nil, ``},
		{`title eq null`, `NOT (COALESCE(u.title <> '', FALSE))`, `NOT (COALESCE(u.title <> '', FALSE))`, nil, ``},
		{`title ne null`, `COALESCE(u.title <> '', FALSE)`, `COALESCE(u.title <> '', FALSE)`, nil, ``},
		{`title eq ""`, `1 = 0`, `1 = 0`, nil, ``},
		{`title co ""`, `u.title <> ''`, `u.title <> ''`, nil, ``},
		// Order
		{`title gt "b"`, `lower(u.title) COLLATE "C" > $1`, `lower(u.title) COLLATE BINARY > ?`, []any{"b"}, ``},
		{`title le "b"`, `(lower(u.title) <> '' AND lower(u.title) COLLATE "C" <= $1)`, `(lower(u.title) <> '' AND lower(u.title) COLLATE BINARY <= ?)`, []any{"b"}, ``},
		// Types
		{`active eq true`, `u.active = $1`, `u.active = ?`, []any{true}, ``},
		{`active eq "False"`, `u.active = $1`, `u.active = ?`, []any{false}, ``},
		{`active pr`, `u.active IS NOT NULL`, `u.active IS NOT NULL`, nil, ``},
		{`title eq 5`, `1 = 0`, `1 = 0`, nil, ``},
		{`title ne 5`, `NOT (1 = 0)`, `NOT (1 = 0)`, nil, ``},
		{`meta.created ge "2026-01-02T05:04:05+02:00"`, `u.created >= $1`, `u.created >= ?`, []any{created}, ``},
		{`meta.created gt "2026-01-02T03:04:05.0000001Z"`, `1 = 1`, `1 = 1`, nil, `meta.created gt "2026-01-02T03:04:05.0000001Z"`},
		{`meta.created gt "yesterday"`, `1 = 1`, `1 = 1`, nil, `meta.created gt "yesterday"`},
		{`meta.created sw "2026"`, `1 = 1`, `1 = 1`, nil, `meta.created sw "2026"`},
		// What the schema does not have is never stored
		{`bogus eq "x"`, `1 = 0`, `1 = 0`, nil, ``},
		{`bogus ne "x"`, `NOT (1 = 0)`, `NOT (1 = 0)`, nil, ``},
		// Extensions
		{department + ` eq "Eng"`, `lower(u.dept) = $1`, `lower(u.dept) COLLATE BINARY = ?`, []any{"eng"}, ``},
		{scim.SchemaEnterpriseUser + `:costCenter eq "1"`, `1 = 1`, `1 = 1`, nil, scim.SchemaEnterpriseUser + `:costCenter eq "1"`},
		// Lists
		{`emails co "@x"`, `EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND (lower(e.value) LIKE $1 ESCAPE '\'))`, `EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND (instr(lower(e.value), ?) > 0))`, []any{"%@x%"}, ``},
		{`emails.value ne "a"`, `NOT (EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND (lower(e.value) = $1)))`, `NOT (EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND (lower(e.value) COLLATE BINARY = ?)))`, []any{"a"}, ``},
		{`emails pr`, `EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND (1 = 1))`, `EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND (1 = 1))`, nil, ``},
		{`emails.primary eq false`, `EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND (COALESCE(e.main, FALSE) = $1))`, `EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND (COALESCE(e.main, FALSE) = ?))`, []any{false}, ``},
		{`emails[type eq "work" and not (value eq "a")]`, `EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND ((lower(e.type) = $1 AND NOT (COALESCE(lower(e.value) = $2, FALSE)))))`,
			`EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND ((lower(e.type) COLLATE BINARY = ? AND NOT (COALESCE(lower(e.value) COLLATE BINARY = ?, FALSE)))))`, []any{"work", "a"}, ``},
		{`emails[type eq "work"].value pr`, `EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND ((lower(e.type) = $1) AND (COALESCE(e.value <> '', FALSE))))`,
			`EXISTS (SELECT 1 FROM emails e WHERE e.user_id = u.id AND ((lower(e.type) COLLATE BINARY = ?) AND (COALESCE(e.value <> '', FALSE))))`, []any{"work"}, ``},
		{`roles eq "a"`, `EXISTS (SELECT 1 FROM json_each(u.roles) r WHERE lower(r.v) = $1)`, `EXISTS (SELECT 1 FROM json_each(u.roles) r WHERE lower(r.v) COLLATE BINARY = ?)`, []any{"a"}, ``},
		{`ims.value eq "a"`, `1 = 1`, `1 = 1`, nil, `ims.value eq "a"`},
		// Terms: what is joined by and can be taken apart, nothing else
		{`userName eq "a" and nickName eq "b" and id eq "c" and locale eq "d"`, `u.folded = $1 AND u.id = $2`, `u.folded COLLATE BINARY = ? AND u.id COLLATE BINARY = ?`, []any{"a", "c"}, `nickName eq "b" and locale eq "d"`},
		{`userName eq "a" or nickName eq "b"`, `1 = 1`, `1 = 1`, nil, `userName eq "a" or nickName eq "b"`},
		{`userName eq "a" or id eq "b" and active eq true`, `(u.folded = $1 OR (u.id = $2 AND u.active = $3))`, `(u.folded COLLATE BINARY = ? OR (u.id COLLATE BINARY = ? AND u.active = ?))`, []any{"a", "b", true}, ``},
		{`not (userName eq "a" and nickName eq "b")`, `1 = 1`, `1 = 1`, nil, `not (userName eq "a" and nickName eq "b")`},
		{`title eq "a\u0000"`, `1 = 1`, `1 = 1`, nil, `title eq "a\u0000"`},
	} {
		for d, want := range map[sqlfilter.Dialect]string{sqlfilter.PostgreSQL: c.postgres, sqlfilter.SQLite: c.sqlite} {
			got := users(t, d).Where(parse(t, c.filter))
			rest := ""
			if got.Rest != nil {
				rest = got.Rest.String()
			}
			if got.SQL != want || rest != c.rest {
				t.Errorf("%s\n got  %s\n want %s\n rest %q, want %q", c.filter, got.SQL, want, rest, c.rest)
			}
			if d == sqlfilter.PostgreSQL && fmt.Sprint(got.Args) != fmt.Sprint(c.args) {
				t.Errorf("%s: arguments %q, want %q", c.filter, got.Args, c.args)
			}
		}
	}
}

// The condition is a part of a statement that has arguments of its own
func TestArgumentsBefore(t *testing.T) {
	before := append(make([]any, 0, 8), "acme", 7)
	w := users(t, sqlfilter.PostgreSQL)
	one := w.Where(parse(t, `userName eq "a"`), before...)
	two := w.Where(parse(t, `id eq "b"`), before...)
	if one.SQL != "u.folded = $3" || !reflect.DeepEqual(one.Args, []any{"acme", 7, "a"}) || !reflect.DeepEqual(two.Args, []any{"acme", 7, "b"}) {
		t.Errorf("%q %v, %v", one.SQL, one.Args, two.Args)
	}
}

// Nothing a client sends is part of the statement
func TestNoRequestTextInTheStatement(t *testing.T) {
	const evil = `x'); DROP TABLE users; --`
	word := regexp.MustCompile(`^(EXISTS|SELECT|FROM|WHERE|AND|OR|NOT|COALESCE|FALSE|LIKE|ESCAPE|COLLATE|C|BINARY|NULLIF|IS|NULL|lower|instr|substr|[uer]\.[a-z_]+|emails|roles|json_each|e|r|[0-9]+|)$`)
	for _, d := range []sqlfilter.Dialect{sqlfilter.PostgreSQL, sqlfilter.SQLite} {
		for _, path := range []string{"userName", "title", "id", "active", "emails", "emails.value", "emails.type", "roles", "meta.created", department, "bogus", evil[:1] + "-y"} {
			for _, op := range []string{"eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le"} {
				f, err := scim.ParseFilter(path+" "+op+` "`+evil+`"`, scim.ParseOptions{Type: scim.UserType()})
				if err != nil {
					continue // a boolean
				}
				for _, f := range []scim.Filter{f, scim.Not{Term: f}, scim.Or{Left: f, Right: f}} {
					got := users(t, d).Where(f)
					for _, w := range regexp.MustCompile(`[^A-Za-z0-9_.]+`).Split(got.SQL, -1) {
						if !word.MatchString(w) {
							t.Fatalf("%s: %q in %s", f, w, got.SQL)
						}
					}
					if n := strings.Count(got.SQL, "$") + strings.Count(got.SQL, "?"); n != len(got.Args) {
						t.Errorf("%s: %d placeholders and %d arguments", f, n, len(got.Args))
					}
				}
			}
		}
	}
}

func TestOrderBy(t *testing.T) {
	for _, c := range []struct {
		by         string
		descending bool
		want       string
	}{
		{"userName", false, `NULLIF(u.folded, '') COLLATE "C" ASC NULLS LAST`},
		{"title", true, `NULLIF(lower(u.title), '') COLLATE "C" DESC NULLS FIRST`},
		{"id", false, `NULLIF(u.id, '') COLLATE "C" ASC NULLS LAST`},
		{"active", true, `u.active DESC NULLS FIRST`},
		{"meta.created", false, `u.created ASC NULLS LAST`},
		{"nickName", false, ``}, // no column
		{"emails", false, ``},   // sorts by its primary value
		{"bogus", false, ``},
	} {
		p, err := scim.ParsePath(c.by, scim.ParseOptions{Type: scim.UserType()})
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := users(t, sqlfilter.PostgreSQL).OrderBy(scim.Sort{By: p.AttrPath, Descending: c.descending}); got != c.want || ok != (c.want != "") {
			t.Errorf("%s: %q %v, want %q", c.by, got, ok, c.want)
		}
	}
}

func TestNewRefusesAWrongTable(t *testing.T) {
	column := map[string]sqlfilter.Column{"value": {SQL: "e.value"}}
	for name, table := range map[string]sqlfilter.Table{
		"no type":                    {},
		"no such dialect":            {Dialect: 9, Type: scim.UserType()},
		"no such attribute":          {Type: scim.UserType(), Columns: map[string]sqlfilter.Column{"user_name": {SQL: "x"}}},
		"never returned":             {Type: scim.UserType(), Columns: map[string]sqlfilter.Column{"password": {SQL: "x"}}},
		"no SQL":                     {Type: scim.UserType(), Columns: map[string]sqlfilter.Column{"title": {}}},
		"a whole complex attribute":  {Type: scim.UserType(), Columns: map[string]sqlfilter.Column{"name": {SQL: "x"}}},
		"a list as a column":         {Type: scim.UserType(), Columns: map[string]sqlfilter.Column{"emails.value": {SQL: "x"}}},
		"a value filter":             {Type: scim.UserType(), Columns: map[string]sqlfilter.Column{`emails[type eq "work"].value`: {SQL: "x"}}},
		"a list that is none":        {Type: scim.UserType(), Lists: map[string]sqlfilter.List{"title": {From: "x", Columns: column}}},
		"a list without From":        {Type: scim.UserType(), Lists: map[string]sqlfilter.List{"emails": {Columns: column}}},
		"a part a list has not":      {Type: scim.UserType(), Lists: map[string]sqlfilter.List{"emails": {From: "x", Columns: map[string]sqlfilter.Column{"city": {SQL: "x"}}}}},
		"a list that is not in User": {Type: scim.UserType(), Lists: map[string]sqlfilter.List{"members": {From: "x", Columns: column}}},
	} {
		if _, err := sqlfilter.New(table); err == nil {
			t.Errorf("%s: no error", name)
		} else {
			t.Log(err)
		}
	}
}

// A time a column cannot hold exactly is not rounded into a wrong answer
func TestTimes(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
	if _, ok := sqlfilter.Microseconds(at); ok {
		t.Error("nanoseconds in a timestamptz")
	}
	if _, ok := sqlfilter.Microseconds(at.Truncate(time.Microsecond)); !ok {
		t.Error("microseconds are exact")
	}
	if n, ok := sqlfilter.UnixNano(at); !ok || n != at.UnixNano() {
		t.Error("nanoseconds since 1970 are exact")
	}
	if _, ok := sqlfilter.UnixNano(time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC)); ok {
		t.Error("the year 3000 is not in 64 bits of nanoseconds")
	}
}

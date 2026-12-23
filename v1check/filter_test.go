package v1check

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The users every filter runs over: values with mixed case, with characters
// that need quoting, missing in some, and lists with and without a primary.
var filterUsers = []string{
	`{"userName":"alice","externalId":"Ext-A","displayName":"Alice Adams","title":"x\"y","active":true,"profileUrl":"https://example.com/Alice",
	  "name":{"givenName":"Alice","familyName":"Adams"},
	  "emails":[{"value":"alice@example.com","type":"work","primary":true},{"value":"alice@other.org","type":"home"}],
	  "phoneNumbers":[{"value":"+30 210 1","type":"work"}],
	  "` + enterprise + `":{"department":"Eng","employeeNumber":"701984","manager":{"value":"M1"}}}`,
	`{"userName":"Bob","active":false}`,
	`{"userName":"carol","externalId":"ext-a","displayName":"carol","title":"C\\D","locale":"el-GR",
	  "emails":[{"value":"team[eu]-42@example.com","type":"work"}],
	  "roles":[{"value":"Admin","display":"Boss"}],
	  "` + enterprise + `":{"department":"eng","costCenter":"7"}}`,
	`{"userName":"dave","displayName":"Dave and Bob","name":{"familyName":"O'Neil"},"nickName":"D",
	  "emails":[{"value":"DAVE@EXAMPLE.COM","type":"Work","primary":false,"display":"d"}],
	  "addresses":[{"country":"GR","locality":"Athens","type":"home","primary":true}]}`,
	`{"userName":"eve","displayName":"","title":"alice","timezone":"Europe/Athens"}`,
}

// filterCorpus holds the filters of v1's own tests (filter_test.go,
// filter_compat_test.go, filter_security_test.go, review_*_test.go and
// the PostgreSQL example) and, below, a grid of every operator over every
// kind of attribute.
func filterCorpus() []string {
	corpus := []string{
		`userName gt "alice"`, `userName lt "B"`, `userName le "Bob"`, `userName ge "bob"`,
		`meta.lastModified gt "2011-05-13T04:42:34Z"`, `meta.created le "2010-01-01T00:00:00Z"`, `meta.created gt "2999-01-01T00:00:00Z"`,
		`emails.value eq "alice@other.org"`, `emails.type eq "home"`, `emails co "example.com"`, `emails pr`, `not (emails pr)`,
		`emails[type eq "work" and value co "@example.com"]`, `emails[value eq "alice@other.org"].type eq "home"`,
		`emails[value eq "team[eu]-42@example.com"]`, `emails[primary eq false and type eq "home"]`,
		`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "alice"`, `urn:ietf:params:scim:schemas:core:2.0:User:name.givenName eq "alice"`,
		enterprise + `:department eq "Eng"`, enterprise + `:manager.value pr`, `title eq "x\"y"`, `title eq "C\D"`, `title eq "C\\D"`,
		`userName eq "a" garbage`, `userName eq "a")`, `userName eq "a" and`, `emails[type eq "work"] extra`, `emails[type eq "work"].value`,
		`emails[] pr`, `emails[type eq "work"`, `(userName eq "alice"`, `userName`, `userName eq`, `eq "alice"`, `userName xx "a"`, `userName eq alice`, `userName eq 'alice'`,
		`userName eq "alice" or userName eq "bob" and active eq true`, `(userName eq "alice" or userName eq "bob") and active eq true`,
		`not (userName eq "alice") and not (active eq false)`, `not userName eq "alice"`, `NOT (userName EQ "alice")`, `userName Eq "ALICE" OR userName eq "eve"`,
		`userName eq "alice"and active eq true`, `userName   eq   "alice"`, ` userName eq "alice" `, `userName eq"alice"`,
		`displayName co " and "`, `displayName eq "Dave and Bob"`, `name.familyName eq "O'Neil"`, `name pr`, `name.givenName pr`, `USERNAME eq "alice"`,
		`emails[type eq "work"].value co "example"`, `emails[type eq "work" and primary eq true].value sw "ALICE"`, `emails[not (type eq "work")]`,
		`emails[type eq "work" or type eq "home"]`, `emails.primary eq true`, `emails.primary eq "true"`, `emails.primary eq "True"`, `active eq "False"`, `active eq "maybe"`,
		`doesNotExist eq "x"`, `doesNotExist pr`, `not (doesNotExist pr)`, `doesNotExist ne "x"`, `doesNotExist eq null`, `name.bogus eq "x"`, `name.bogus ne "x"`, `emails.bogus pr`,
		`password eq "x"`, `password pr`, `userName.foo pr`, `userName.foo eq "x"`, `meta.resourceType ne "User"`, `schemas pr`, `id pr`, `groups pr`, `userName eq null`, `userName ne null`,
		`userName eq 5`, `active eq 1`, `userName eq true`, `name eq "x"`, `name ne "x"`, `name eq null`, `addresses eq "x"`, `addresses.country eq "gr"`, `roles eq "admin"`, `roles[display eq "boss"]`,
	}
	paths := []string{"userName", "displayName", "title", "active", "name", "name.givenName", "emails", "emails.value", "emails.type", "emails.primary", "emails.display",
		"phoneNumbers", "addresses", "addresses.locality", "roles.value", "externalId", "profileUrl", "nickName", enterprise + ":department", enterprise + ":employeeNumber",
		enterprise + ":manager", enterprise + ":manager.value", enterprise + ":costCenter"}
	values := []string{`"alice"`, `"eng"`, `"alice@example.com"`, `"work"`, `"Ext-A"`, `"701984"`, `""`, `true`, `false`, `null`, `7`}
	for _, path := range paths {
		corpus = append(corpus, path+" pr", "not ("+path+" pr)")
		for _, op := range []string{"eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le"} {
			for _, value := range values {
				corpus = append(corpus, path+" "+op+" "+value, "not ("+path+" "+op+" "+value+")")
			}
		}
	}
	return corpus
}

// answer is what a list with a filter returned: the users, or the status
// when it is not 200
type answer struct {
	status int
	users  map[string]bool
}

func (a answer) String() string {
	if a.status != 200 {
		return fmt.Sprint(a.status)
	}
	return fmt.Sprint(slices.Sorted(maps.Keys(a.users)))
}

// among returns the users of the answer that are in a set
func (a answer) among(set map[string]bool) map[string]bool {
	out := map[string]bool{}
	for name := range a.users {
		if set[name] {
			out[name] = true
		}
	}
	return out
}

var gridFilter = regexp.MustCompile(`^(not \()?(\S+) (\w\w) (.+?)\)?$`)

// filterRules are the only reasons for which v2 may answer a filter
// differently from v1.4.1. The migration guide lists them.
var filterRules = map[string]func(filter string, v1, v2 answer, valued map[string]bool) bool{
	// "not" without parentheses is not in the grammar (RFC 7644 figure 1)
	"not needs parentheses": func(f string, _, v2 answer, _ map[string]bool) bool {
		return strings.HasPrefix(f, "not ") && !strings.HasPrefix(f, "not (") && v2.status == 400
	},
	// v1 answered with nobody, or with everybody for ne: a mistake that
	// looks like a result. RFC 7644 table 9 calls it invalidFilter.
	"a boolean is not compared with text": func(f string, _, v2 answer, _ map[string]bool) bool {
		m := gridFilter.FindStringSubmatch(f)
		return m != nil && (m[2] == "active" || m[2] == "emails.primary") && strings.HasPrefix(m[4], `"`) && v2.status == 400
	},
	// RFC 7643 says caseExact for these, and v1 knew it only for id and
	// member references
	"case counts where the schema says so": func(f string, v1, v2 answer, _ map[string]bool) bool {
		m := gridFilter.FindStringSubmatch(f)
		return m != nil && v1.status == 200 && v2.status == 200 &&
			(m[2] == "externalId" || m[2] == "profileUrl" || m[2] == enterprise+":manager.value")
	},
	// v1 compared a core string that is not set as "", and one of an
	// extension not at all. So externalId eq "" found every user without
	// one: the wrong answer to an identity provider that looks a user up.
	// Now only "eq null", "ne" and "not" are true for what is not set.
	"what is not set equals nothing": func(f string, v1, v2 answer, valued map[string]bool) bool {
		m := gridFilter.FindStringSubmatch(f)
		if m == nil || v1.status != 200 || v2.status != 200 || !maps.Equal(v1.among(valued), v2.among(valued)) {
			return false
		}
		matchesUnset := (m[3] == "ne") != (m[1] != "") // ne is true, everything else false; not turns it round
		return len(v2.users)-len(v2.among(valued)) == map[bool]int{true: len(filterUsers) - len(valued)}[matchesUnset]
	},
}

// TestFiltersAsV1 sends every filter of the corpus to v1.4.1 and to v2,
// over the same users. A difference must follow from one of filterRules,
// and each rule must still explain one.
func TestFiltersAsV1(t *testing.T) {
	run := func(s *session) func(filter string) answer {
		for _, body := range filterUsers {
			if r := s.do("POST", "/Users", body); r.status != 201 {
				t.Fatalf("set-up: %d %s", r.status, r.raw)
			}
		}
		return func(f string) answer {
			r := s.do("GET", "/Users"+filter(f)+"&attributes=userName", "")
			out := answer{status: r.status, users: map[string]bool{}}
			for _, e := range resources(r) {
				out.users[fmt.Sprint(e.(map[string]any)["userName"])] = true
			}
			return out
		}
	}
	old, _ := v1Gateway(t)
	v1, v2 := run(&session{h: old}), run(&session{h: v2Gateway(t)})
	corpus, explained := filterCorpus(), map[string]int{}
next:
	for _, f := range corpus {
		a, b := v1(f), v2(f)
		if a.status == b.status && maps.Equal(a.users, b.users) {
			continue
		}
		var valued map[string]bool
		if m := gridFilter.FindStringSubmatch(f); m != nil {
			valued = v2(m[2] + " pr").users
		}
		for name, rule := range filterRules {
			if rule(f, a, b, valued) {
				explained[name]++
				continue next
			}
		}
		t.Errorf("%s: v1.4.1 %s, v2 %s, and no rule explains it", f, a, b)
	}
	for name := range filterRules {
		if explained[name] == 0 {
			t.Errorf("the rule %q explains nothing any more", name)
		}
	}
	t.Logf("%d filters; answered differently, by rule: %v", len(corpus), explained)
}

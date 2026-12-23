package patch_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// The PATCH tests of v1.4.1 (scim/patch_test.go, patch_semantics_test.go,
// patch_security_test.go, patch_groups_test.go), as one table: v1's engine
// is the specification of this one. Each case is a resource, the operations
// and the resource afterwards, all as JSON. Where v2 answers differently on
// purpose, the case says so. A primary that is false is written as no
// primary, as v1 did: RFC 7643 section 2.4 gives both the same meaning.

const (
	v1User = `{"id":"user-1","userName":"first.last@example.com","displayName":"First Last",
		"meta":{"resourceType":"User","created":"2026-01-02T03:04:05Z","lastModified":"2026-01-02T03:04:05Z"},
		"emails":[{"value":"first.last@example.com","type":"work","primary":true},{"value":"home@example.com","type":"home"}]}`
	v1Contacts = `{"id":"1","userName":"john.doe",
		"emails":[{"value":"john@work.com","type":"work","primary":true},{"value":"john@home.com","type":"home"}],
		"phoneNumbers":[{"value":"555-1234","type":"work","primary":true},{"value":"555-5678","type":"mobile"},{"value":"555-9999","type":"fax"}],
		"addresses":[{"formatted":"123 Main St","type":"work","primary":true},{"formatted":"456 Home St","type":"home"}],
		"roles":[{"value":"admin","type":"work","primary":true},{"value":"user","type":"app","primary":false}]}`
	v1Bare       = `{"id":"1","userName":"john.doe"}`
	v1Enterprise = `{"id":"1","userName":"john.doe","active":true,"` + enterprise + `":{"employeeNumber":"EMP001"}}`
	v1Group      = `{"id":"g1","displayName":"Admins","members":[{"value":"1"},{"value":"2"},{"value":"3"}]}`
)

// decodeDoc reads a resource as a store would hand it over: extensions raw
func decodeDoc(t *testing.T, text string) doc.Doc {
	t.Helper()
	v, err := doc.Decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	d := doc.Doc(v.(map[string]any))
	for key, e := range d {
		if strings.HasPrefix(key, "urn:") {
			raw, _ := json.Marshal(e)
			d[key] = json.RawMessage(raw)
		}
	}
	return d
}

func typeOf(resource string) *scim.ResourceType {
	if strings.Contains(resource, `"userName"`) {
		return scim.UserType()
	}
	return scim.GroupType()
}

func TestV1Semantics(t *testing.T) {
	for _, c := range []struct {
		name, resource, ops string
		want                string // the attributes to compare, as JSON; null means gone
	}{
		// patch_test.go
		{"replace active", v1User, `{"op":"replace","path":"active","value":false}`, `{"active":false}`},
		{"replace displayName", v1User, `{"op":"replace","path":"displayName","value":"Jane Doe"}`, `{"displayName":"Jane Doe"}`},
		{"replace without a path", v1User, `{"op":"replace","value":{"active":false,"displayName":"Test"}}`, `{"active":false,"displayName":"Test"}`},
		{"add to an absent list", v1Bare, `{"op":"add","path":"emails","value":[{"value":"john@example.com","type":"work","primary":true}]}`,
			`{"emails":[{"value":"john@example.com","type":"work","primary":true}]}`},
		{"remove displayName", v1User, `{"op":"remove","path":"displayName"}`, `{"displayName":null}`},
		{"remove by a value filter", v1Contacts, `{"op":"remove","path":"emails[type eq \"work\"]"}`, `{"emails":[{"value":"john@home.com","type":"home"}]}`},
		{"replace a sub-attribute under a filter", v1Contacts, `{"op":"replace","path":"emails[type eq \"work\"].value","value":"newemail@work.com"}`,
			`{"emails":[{"value":"newemail@work.com","type":"work","primary":true},{"value":"john@home.com","type":"home"}]}`},
		{"replace the primary flag under a filter", v1Contacts, `{"op":"replace","path":"emails[type eq \"work\"].primary","value":false}`,
			`{"emails":[{"value":"john@work.com","type":"work"},{"value":"john@home.com","type":"home"}]}`},
		{"replace a phone number under a filter", v1Contacts, `{"op":"replace","path":"phoneNumbers[type eq \"mobile\"].value","value":"999-9999"}`,
			`{"phoneNumbers":[{"value":"555-1234","type":"work","primary":true},{"value":"999-9999","type":"mobile"},{"value":"555-9999","type":"fax"}]}`},
		{"several replaces under filters", v1Contacts,
			`{"op":"replace","path":"emails[type eq \"work\"].value","value":"updated@work.com"},
			 {"op":"replace","path":"phoneNumbers[type eq \"work\"].value","value":"111-2222"},
			 {"op":"replace","path":"addresses[type eq \"home\"].formatted","value":"999 Updated St"}`,
			`{"emails":[{"value":"updated@work.com","type":"work","primary":true},{"value":"john@home.com","type":"home"}],
			  "phoneNumbers":[{"value":"111-2222","type":"work","primary":true},{"value":"555-5678","type":"mobile"},{"value":"555-9999","type":"fax"}],
			  "addresses":[{"formatted":"123 Main St","type":"work","primary":true},{"formatted":"999 Updated St","type":"home"}]}`},
		{"a filter that matches nothing creates the value", v1Contacts, `{"op":"replace","path":"emails[type eq \"business\"].value","value":"test@business.com"}`,
			`{"emails":[{"value":"john@work.com","type":"work","primary":true},{"value":"john@home.com","type":"home"},{"value":"test@business.com","type":"business"}]}`},
		{"replace an extension attribute", v1Enterprise, `{"op":"replace","path":"` + enterprise + `:employeeNumber","value":"EMP12345"}`,
			`{"` + enterprise + `":{"employeeNumber":"EMP12345"}}`},
		{"replace several extension attributes", v1Enterprise,
			`{"op":"replace","path":"` + enterprise + `:department","value":"Sales"},{"op":"replace","path":"` + enterprise + `:costCenter","value":"CC9999"}`,
			`{"` + enterprise + `":{"employeeNumber":"EMP001","department":"Sales","costCenter":"CC9999"}}`},
		{"remove the only extension attribute", v1Enterprise, `{"op":"remove","path":"` + enterprise + `:employeeNumber"}`, `{"` + enterprise + `":null}`},
		{"add under a filter builds one value", v1Bare,
			`{"op":"add","path":"emails[type eq \"work\"].value","value":"john@work.com"},
			 {"op":"add","path":"emails[type eq \"work\"].primary","value":true},
			 {"op":"add","path":"emails[type eq \"home\"].value","value":"john@home.com"}`,
			`{"emails":[{"type":"work","value":"john@work.com","primary":true},{"type":"home","value":"john@home.com"}]}`},
		{"add several sub-attributes under one filter", v1Bare,
			`{"op":"add","path":"addresses[type eq \"work\"].formatted","value":"123 Main St"},
			 {"op":"add","path":"addresses[type eq \"work\"].locality","value":"New York"},
			 {"op":"add","path":"addresses[type eq \"work\"].country","value":"USA"}`,
			`{"addresses":[{"type":"work","formatted":"123 Main St","locality":"New York","country":"USA"}]}`},
		{"a boolean as a string in a filter", v1Contacts,
			`{"op":"replace","path":"emails[primary eq \"True\"].value","value":"newemail@work.com"},
			 {"op":"replace","path":"roles[primary eq \"true\"].display","value":"Administrator"},
			 {"op":"replace","path":"roles[primary eq \"False\"].value","value":"guest"}`,
			`{"emails":[{"value":"newemail@work.com","type":"work","primary":true},{"value":"john@home.com","type":"home"}],
			  "roles":[{"value":"admin","type":"work","primary":true,"display":"Administrator"},{"value":"guest","type":"app"}]}`},

		// patch_semantics_test.go
		{"replace a list replaces every value", v1Group, `{"op":"replace","path":"members","value":[{"value":"9"}]}`, `{"members":[{"value":"9"}]}`},
		{"replace under a filter replaces what matches", v1User, `{"op":"replace","path":"emails[type eq \"work\"]","value":{"value":"new@example.com","type":"work"}}`,
			`{"emails":[{"value":"new@example.com","type":"work"},{"value":"home@example.com","type":"home"}]}`},
		{"a sub-attribute goes to every match", `{"id":"1","userName":"a","emails":[{"value":"a@x.com","type":"work"},{"value":"b@x.com","type":"home"},{"value":"c@x.com","type":"work"}]}`,
			`{"op":"replace","path":"emails[type eq \"work\"].display","value":"Work"}`,
			`{"emails":[{"value":"a@x.com","type":"work","display":"Work"},{"value":"b@x.com","type":"home"},{"value":"c@x.com","type":"work","display":"Work"}]}`},
		{"add without a path appends to a list", v1User, `{"op":"add","value":{"emails":[{"value":"babs@jensen.org","type":"home"}]}}`,
			`{"emails":[{"value":"first.last@example.com","type":"work","primary":true},{"value":"home@example.com","type":"home"},{"value":"babs@jensen.org","type":"home"}]}`},
		{"add a value that is there changes nothing", v1Group, `{"op":"add","path":"members","value":[{"value":"2"},{"value":"4"}]}`,
			`{"members":[{"value":"1"},{"value":"2"},{"value":"3"},{"value":"4"}]}`},
		{"a path filter with and", `{"id":"1","userName":"a","emails":[{"value":"a@x.com","type":"work","primary":true},{"value":"b@x.com","type":"home"},{"value":"c@x.com","type":"work"}]}`,
			`{"op":"remove","path":"emails[type eq \"work\" and primary eq true]"}`, `{"emails":[{"value":"b@x.com","type":"home"},{"value":"c@x.com","type":"work"}]}`},
		{"a path filter with or", v1Group, `{"op":"remove","path":"members[value eq \"1\" or value eq \"2\"]"}`, `{"members":[{"value":"3"}]}`},
		{"a path filter with not", v1Group, `{"op":"remove","path":"members[not (value eq \"2\")]"}`, `{"members":[{"value":"2"}]}`},
		{"remove with a value removes only that", v1Group, `{"op":"Remove","path":"members","value":[{"value":"2"}]}`, `{"members":[{"value":"1"},{"value":"3"}]}`},
		{"remove without a value removes all", v1Group, `{"op":"remove","path":"members"}`, `{"members":null}`},
		{"booleans as strings", v1User,
			`{"op":"Replace","path":"active","value":"False"},{"op":"replace","path":"emails[type eq \"home\"].primary","value":"True"}`,
			`{"active":false,"emails":[{"value":"first.last@example.com","type":"work"},{"value":"home@example.com","type":"home","primary":true}]}`},
		{"a boolean as a string without a path", v1User, `{"op":"replace","value":{"active":"True"}}`, `{"active":true}`},
		{"paths as keys of a value", v1User, `{"op":"replace","value":{"name.givenName":"Barbara","` + enterprise + `:department":"Sales"}}`,
			`{"name":{"givenName":"Barbara"},"` + enterprise + `":{"department":"Sales"}}`},
		{"a complex attribute of an extension", v1User, `{"op":"replace","path":"` + enterprise + `:manager.value","value":"boss-1"}`,
			`{"` + enterprise + `":{"manager":{"value":"boss-1"}}}`},
		{"names compare without case", v1User, `{"op":"replace","path":"DisplayName","value":"Case"},{"op":"replace","path":"` + scim.SchemaUser + `:NAME.givenname","value":"Given"}`,
			`{"displayName":"Case","name":{"givenName":"Given"}}`},

		// patch_security_test.go
		{"a dot inside a filter value", v1User, `{"op":"replace","path":"emails[value eq \"first.last@example.com\"].type","value":"other"}`,
			`{"emails":[{"value":"first.last@example.com","type":"other","primary":true},{"value":"home@example.com","type":"home"}]}`},
		{"read-only attributes in a value are ignored: add", v1User, `{"op":"add","value":{"id":"user-2","meta":null,"displayName":"New Name"}}`,
			`{"id":"user-1","displayName":"New Name","meta":{"resourceType":"User","created":"2026-01-02T03:04:05Z","lastModified":"2026-01-02T03:04:05Z"}}`},
		{"read-only attributes in a value are ignored: replace", v1User, `{"op":"replace","value":{"id":"user-2","meta":null,"displayName":"New Name"}}`,
			`{"id":"user-1","displayName":"New Name","meta":{"resourceType":"User","created":"2026-01-02T03:04:05Z","lastModified":"2026-01-02T03:04:05Z"}}`},

		// patch_groups_test.go
		{"groups in a value is ignored", `{"id":"1","userName":"alice","groups":[{"value":"g1"}]}`, `{"op":"replace","value":{"displayName":"Alice","groups":[]}}`,
			`{"displayName":"Alice","groups":[{"value":"g1"}]}`},
	} {
		next, err := apply(typeOf(c.resource), quirk.Tolerant, decodeDoc(t, c.resource), c.ops)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		data, _ := json.Marshal(next)
		var got, want map[string]any
		_ = json.Unmarshal(data, &got)
		if err := json.Unmarshal([]byte(c.want), &want); err != nil {
			t.Fatalf("%s: the wanted JSON: %v", c.name, err)
		}
		for key, w := range want {
			g, _ := json.Marshal(got[key])
			if wanted, _ := json.Marshal(w); string(g) != string(wanted) {
				t.Errorf("%s: %s is %s, want %s", c.name, key, g, wanted)
			}
		}
	}
}

// What v1 refused is refused with the same scimType, and changes nothing
func TestV1Refusals(t *testing.T) {
	const alice = `{"id":"1","userName":"alice","groups":[{"value":"g1"}]}`
	for _, c := range []struct {
		resource, op string
		want         error
	}{
		{v1User, `{"op":"remove","path":"emails[type eq \"work\""}`, scim.ErrInvalidPath},
		{v1User, `{"op":"remove","path":"emails[type eq \"work\"]]"}`, scim.ErrInvalidPath},
		{v1User, `{"op":"remove","path":"emails[type eq \"work\"]x"}`, scim.ErrInvalidPath},
		{v1User, `{"op":"remove","path":"[type eq \"work\"]"}`, scim.ErrInvalidPath},
		{v1User, `{"op":"remove","path":"emails..value"}`, scim.ErrInvalidPath},
		{v1User, `{"op":"remove","path":"emails[]"}`, scim.ErrInvalidFilter},
		{v1User, `{"op":"remove","path":"emails[type eq]"}`, scim.ErrInvalidFilter},
		{v1User, `{"op":"remove","path":"userName[value eq \"x\"]"}`, scim.ErrInvalidPath},
		{v1User, `{"op":"replace","path":"emails[type eq \"work\"","value":"x"}`, scim.ErrInvalidPath},
		{v1User, `{"op":"replace","path":"userName[value eq \"x\"]","value":"x"}`, scim.ErrInvalidPath},

		{v1User, `{"op":"replace","path":"id","value":"user-2"}`, scimerr.ErrMutability},
		{v1User, `{"op":"add","path":"id","value":"user-2"}`, scimerr.ErrMutability},
		{v1User, `{"op":"remove","path":"id"}`, scimerr.ErrMutability},
		{v1User, `{"op":"remove","path":"meta"}`, scimerr.ErrMutability},
		{v1User, `{"op":"replace","path":"meta","value":{}}`, scimerr.ErrMutability},
		{v1User, `{"op":"replace","path":"meta.lastModified","value":"2000-01-01T00:00:00Z"}`, scimerr.ErrMutability},
		{v1User, `{"op":"Replace","path":"ID","value":"user-2"}`, scimerr.ErrMutability},
		{v1Group, `{"op":"replace","path":"id","value":"x"}`, scimerr.ErrMutability},

		{alice, `{"op":"add","path":"groups","value":[{"value":"g2"}]}`, scimerr.ErrMutability},
		{alice, `{"op":"replace","path":"groups","value":[]}`, scimerr.ErrMutability},
		{alice, `{"op":"remove","path":"groups"}`, scimerr.ErrMutability},
		{alice, `{"op":"remove","path":"groups[value eq \"g1\"]"}`, scimerr.ErrMutability},
		{alice, `{"op":"replace","path":"` + scim.SchemaUser + `:groups","value":[]}`, scimerr.ErrMutability},

		{v1User, `{"op":"replace","path":"active","value":"nope"}`, scim.ErrInvalidValue},
		{v1User, `{"op":"replace","path":"name","value":"not-an-object"}`, scim.ErrInvalidValue},
		{v1User, `{"op":"add","path":"emails","value":42}`, scim.ErrInvalidValue},
		{v1User, `{"op":"replace","value":"not-an-object"}`, scim.ErrInvalidValue},
		{v1User, `{"op":"replace","value":{"active":"nope"}}`, scim.ErrInvalidValue},
	} {
		// An operation before it, to see that a failed PATCH leaves nothing
		cur := decodeDoc(t, c.resource)
		before, _ := json.Marshal(cur)
		next, err := apply(typeOf(c.resource), quirk.Tolerant, cur, `{"op":"replace","path":"externalId","value":"changed"},`+c.op)
		if !errors.Is(err, c.want) || next != nil {
			t.Errorf("%s: %v (%v), want %v", c.op, err, next, c.want)
		}
		if after, _ := json.Marshal(cur); string(after) != string(before) {
			t.Errorf("%s: the resource changed to %s", c.op, after)
		}
	}
}

// Paths into a value that has no such inside end in an answer, not a panic
func TestV1PathIntoAnotherShape(t *testing.T) {
	for _, op := range []string{"add", "replace", "remove"} {
		for _, path := range []string{"emails.value", "userName.foo", "name.givenName.x"} {
			_, err := apply(scim.UserType(), quirk.Tolerant, decodeDoc(t, v1User), `{"op":"`+op+`","path":"`+path+`","value":"x"}`)
			t.Logf("%s %s: %v", op, path, err)
		}
	}
}

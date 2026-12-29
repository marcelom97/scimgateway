package scimgateway_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// The seeds run with every go test. make fuzz looks further.

const fuzzUser = `{
	"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
	"userName": "alice@example.com", "externalId": "A1", "title": "Tour \"guide\"", "active": true, "password": "s3cret-pass",
	"name": {"givenName": "Alice", "familyName": "O'Neil"},
	"emails": [{"value": "alice@example.com", "type": "work", "primary": true}, {"value": "a@home.example", "type": "home"}],
	"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "Eng", "manager": {"value": "m-1", "$ref": "../Users/m-1"}},
	"phoneNumbers": [{"value": "1"}, {"value": "2", "primary": true}], "addresses": [{"locality": "Athens"}],
	"urn:example:params:scim:schemas:2.0:Badge": {"number": 7, "colours": ["red", "blue"], "doors": [{"n": "1"}, {"n": "2", "open": true}]}
}`

// A filter reads back from its own text, a negation is the opposite, and no
// filter can tell two users apart that differ in the password only.
func FuzzFilter(f *testing.F) {
	corpus, err := os.Open("contrib/sqlfilter/testdata/filters.txt")
	if err != nil {
		f.Fatal(err)
	}
	defer corpus.Close()
	for lines := bufio.NewScanner(corpus); lines.Scan(); {
		f.Add(lines.Text())
	}
	f.Add(`userName pr or (title pr or active pr)`)
	f.Add(`emails[type pr and (value pr and primary pr)] and (title pr and active pr)`)
	f.Add(`(userName pr or title pr) and active pr`)
	f.Add("title co \"\xd2\"")
	f.Add(`title eq 0e0`)
	f.Add(`d gt 1E-1105`)
	f.Add(`d gt 33e-309 or d gt 615125313e-316`)
	f.Add(`d gt 1.00000000000000000001 or emails[d lt -1e-400]`)
	f.Add(`not (d gt 4611686018427387904.5)`)
	f.Add(`password eq "s3cret-pass"`)
	f.Add(`not (urn:ietf:params:scim:schemas:core:2.0:User:PassWord sw "s")`)
	f.Add(`urn:example:params:scim:schemas:2.0:Badge:colours eq "red"`)
	f.Add(`urn:A000: pr`)
	f.Add(`urn:ietf:params:scim:schemas:core:2.0:User pr`)

	var user, other scim.User
	if err := json.Unmarshal([]byte(fuzzUser), &user); err != nil {
		f.Fatal(err)
	}
	other = user
	other.Password = "another"
	options := scim.ParseOptions{Type: scim.UserType(), StringBooleans: true}
	f.Fuzz(func(t *testing.T, text string) {
		filter, err := scim.ParseFilter(text, options)
		if err != nil || filter == nil {
			return
		}
		reads(filter, func(p scim.AttrPath) {
			if p.Attr.Returned == scim.ReturnedNever || p.SubAttr.Returned == scim.ReturnedNever {
				t.Fatalf("%q reads %s, which is never returned", text, p)
			}
		})
		canonical := filter.String()
		again, err := scim.ParseFilter(canonical, options)
		if err != nil {
			t.Fatalf("%q is written %q, which does not parse: %v", text, canonical, err)
		}
		if !reflect.DeepEqual(again, whole(filter)) {
			t.Fatalf("%q is written %q, which means something else: %q", text, canonical, again)
		}
		match := func(f scim.Filter, u *scim.User) bool {
			ok, err := inmem.Match(f, u)
			if err != nil {
				t.Fatalf("%q: %v", f, err)
			}
			return ok
		}
		got := match(filter, &user)
		if match(again, &user) != got {
			t.Errorf("%q and its text %q differ", text, canonical)
		}
		if match(scim.Not{Term: filter}, &user) == got {
			t.Errorf("%q and its negation are both %t", text, got)
		}
		if match(filter, &other) != got {
			t.Errorf("%q tells passwords apart", text)
		}
	})
}

// whole returns the filter as its text gives it back: a float64 that is a
// whole number is an int64 then, see scim.Filter
func whole(f scim.Filter) scim.Filter {
	switch x := f.(type) {
	case scim.And:
		return scim.And{Left: whole(x.Left), Right: whole(x.Right)}
	case scim.Or:
		return scim.Or{Left: whole(x.Left), Right: whole(x.Right)}
	case scim.Not:
		return scim.Not{Term: whole(x.Term)}
	case scim.Compare:
		if n, ok := x.Value.(float64); ok && n == math.Trunc(n) && -1<<63 <= n && n < 1<<63 {
			x.Value = int64(n)
		}
		return x
	case scim.ValuePath:
		x.Where = whole(x.Where)
		if x.Then != nil {
			x.Then = whole(x.Then)
		}
		return x
	}
	return f
}

// reads calls visit with every attribute a filter names
func reads(f scim.Filter, visit func(scim.AttrPath)) {
	switch f := f.(type) {
	case scim.And:
		reads(f.Left, visit)
		reads(f.Right, visit)
	case scim.Or:
		reads(f.Left, visit)
		reads(f.Right, visit)
	case scim.Not:
		reads(f.Term, visit)
	case scim.Compare:
		visit(f.Path)
	case scim.Present:
		visit(f.Path)
	case scim.ValuePath:
		visit(f.Path)
		reads(f.Where, visit)
		reads(f.Then, visit)
	}
}

// Whatever a PATCH holds: a refused one changes nothing, none changes id or
// meta, none makes the server fail, and what it leaves is a user that a PUT
// takes back as it is.
//
// kind chooses the operation, and whether one follows that is always refused.
func FuzzPatch(f *testing.F) {
	const add, replace, remove, noPath, refused = 0, 1, 2, 3, 4
	for _, seed := range []struct {
		kind        uint8
		path, value string
	}{
		{replace, `active`, `"False"`},
		{add, `emails[type eq "other"].value`, `"x@example.com"`},
		{add, `emails`, `[{"value":"x@example.com","primary":true}]`},
		{remove, `emails[type eq "work" or primary eq true]`, ``},
		{noPath, `urn:example:params:scim:schemas:2.0:Badge:number`, `8`},
		{noPath, `id`, `"x"`},
		{noPath, `meta`, `{"version":"9"}`},
		{noPath, `name.givenName`, `"Al"`},
		{replace, `urn:ietf:params:scim:schemas:core:2.0:User:ID`, `"x"`},
		{remove, `urn:example:params:scim:schemas:2.0:Badge`, ``},
		{add, `urn:example:params:scim:schemas:2.0:Badge:colours`, `["green"]`},
		{add + refused, `title`, `"x"`},
		{remove + refused, `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager`, ``},
		{remove, `userName`, ``},
		{replace, `password`, `"new"`},
		{replace, `emails`, `null`},
		{replace, `emails`, `[{"primary":true,"type":"","value":""}]`},
		{replace, `emails[type eq "work"]`, `{"type":"","value":""}`},
		{add, `emails[display eq ""].value`, `""`},
		{remove, `phoneNumbers[value eq "1"].value`, ``},
		{replace, `phoneNumbers.value`, `null`},
		{replace, `phoneNumbers`, `[{"value":"","bogus":"x"}]`},
		{remove, `addresses.locality`, ``},
		{replace, `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value`, `""`},
		{remove, `urn:example:params:scim:schemas:2.0:Badge:doors[n eq "1"].n`, ``},
	} {
		f.Add(seed.kind, seed.path, seed.value)
	}
	h, err := scimgateway.NewHandler(scimtest.NewMemoryBackend().Backend(), auth.None(), scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, kind uint8, path, value string) {
		operation := map[string]any{"op": []string{"add", "replace", "remove", "add"}[kind%4]}
		given := any(value) // text, unless it is JSON
		if json.Valid([]byte(value)) {
			given = json.RawMessage(value)
		}
		switch {
		case kind%4 == noPath:
			operation["value"] = map[string]any{path: given}
		case value == "":
			operation["path"] = path
		default:
			operation["path"], operation["value"] = path, given
		}
		operations := []any{operation}
		if kind&refused != 0 {
			operations = append(operations, map[string]any{"op": "remove", "path": "userName"})
		}
		body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": operations})
		if err != nil {
			return
		}

		created := call(h, "POST", "/Users", fuzzUser)
		if created.Code != 201 {
			t.Fatalf("POST: %d %s", created.Code, created.Body)
		}
		url := "/Users/" + created.body["id"].(string)
		defer call(h, "DELETE", url, "")

		patched := call(h, "PATCH", url, string(body))
		after := call(h, "GET", url, "")
		if patched.Code >= 500 || after.Code != 200 {
			t.Fatalf("PATCH answers %d %s, and then GET %d %s", patched.Code, patched.Body, after.Code, after.Body)
		}
		if kind&refused != 0 && patched.Code < 400 {
			t.Errorf("removing userName answers %d", patched.Code)
		}
		if patched.Code >= 400 && !reflect.DeepEqual(after.body, created.body) {
			t.Errorf("refused with %d, and changed\n%v\nto\n%v", patched.Code, created.body, after.body)
		}
		was, is := created.body["meta"].(map[string]any), after.body["meta"].(map[string]any)
		if after.body["id"] != created.body["id"] || is["resourceType"] != "User" || is["created"] != was["created"] || is["location"] != was["location"] {
			t.Errorf("id or meta changed: %v %v", after.body["id"], is)
		}
		if text := after.Body.String(); strings.Contains(text, "password") || strings.Contains(text, "s3cret-pass") {
			t.Errorf("a password in %s", text)
		}
		if again := call(h, "PUT", url, after.Body.String()); again.Code != 200 || again.Header().Get("ETag") != after.Header().Get("ETag") {
			t.Errorf("PUT of what GET returned: %d %s, ETag %s after %s", again.Code, again.Body, again.Header().Get("ETag"), after.Header().Get("ETag"))
		}
	})
}

// A user that encoding/json reads is written and read back the same, with
// everything the struct does not declare.
func FuzzUserJSON(f *testing.F) {
	f.Add([]byte(fuzzUser))
	stored, err := os.ReadFile("scim/testdata/v1stored/users.jsonl")
	if err != nil {
		f.Fatal(err)
	}
	for line := range strings.Lines(string(stored)) {
		f.Add([]byte(line))
	}
	f.Add([]byte(`{"userName":"a","meta":{"created":"2026-12-21T05:41:42+24:00"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var user, again scim.User
		if json.Unmarshal(data, &user) != nil {
			return
		}
		text, err := json.Marshal(user)
		if date := new(json.MarshalerError); errors.As(err, &date) && date.Type == reflect.TypeFor[*time.Time]() {
			return // Go reads a time zone of 24 hours, and does not write it. The gateway ignores the meta of a client
		}
		if err != nil {
			t.Fatalf("read from %q, and cannot be written: %v", data, err)
		}
		if err := json.Unmarshal(text, &again); err != nil {
			t.Fatalf("written as %s, and cannot be read: %v", text, err)
		}
		second, err := json.Marshal(again)
		if err != nil || string(second) != string(text) {
			t.Errorf("%s\nbecomes\n%s (%v)", text, second, err)
		}
	})
}

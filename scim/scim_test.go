package scim_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
)

func lines(t *testing.T, file string) []string {
	t.Helper()
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) != "" {
			out = append(out, scanner.Text())
		}
	}
	return out
}

func sameJSON(a, b []byte) bool {
	var x, y any
	da, db := json.NewDecoder(strings.NewReader(string(a))), json.NewDecoder(strings.NewReader(string(b)))
	da.UseNumber()
	db.UseNumber()
	if da.Decode(&x) != nil || db.Decode(&y) != nil {
		return false
	}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return string(ja) == string(jb)
}

// TestV1StoredDocumentsDecode is the stored-data constraint as a test.
//
// testdata/v1stored holds what the real v1.4.1 gateway left in its memory
// plugin, as json.Marshal(scim.User), after the 39 client fixtures and after
// requests with odd JSON types in the enterprise extension: a number for
// employeeNumber, a string, a number or a list for manager, a boolean for
// costCenter, an object for department. v1 accepted all of them. The module
// ../v1check regenerates the files from v1.4.1.
//
// Every document must decode into v2's types and encode back to the same
// JSON. In the first version of this design the enterprise extension was a
// typed struct under the same JSON tag, and nine of these documents failed
// with "cannot unmarshal string into Go struct field": a 500 for that user
// and for every list page that held it.
func TestV1StoredDocumentsDecode(t *testing.T) {
	users := lines(t, "testdata/v1stored/users.jsonl")
	odd := 0
	for _, line := range users {
		var u scim.User
		if err := json.Unmarshal([]byte(line), &u); err != nil {
			t.Errorf("a user v1.4.1 stored does not decode: %v\n%s", err, line)
			continue
		}
		back, err := json.Marshal(u)
		if err != nil || !sameJSON([]byte(line), back) {
			t.Errorf("a v1 document changed in a round trip (%v):\n v1 %s\n v2 %s", err, line, back)
		}
		if strings.HasPrefix(u.UserName, "odd") {
			odd++
		}
		// The typed view is lenient where v1's map was: a number or a
		// boolean reads as its text, a string manager as the manager's value.
		// What has no reading as text (an object, a list) is an error of the
		// view, never of the document.
		e, err := u.Enterprise()
		switch u.UserName {
		case "odd1":
			if err != nil || e.EmployeeNumber != "701984" {
				t.Errorf("employeeNumber 701984: %+v %v", e, err)
			}
		case "odd2", "odd9":
			if err != nil || e.Manager == nil || e.Manager.Value != "26118915-6090-4610-87e4-49d8ca9f808d" {
				t.Errorf("a string manager: %+v %v", e, err)
			}
		case "odd3":
			if err != nil || e.Manager.Value != "42" {
				t.Errorf("manager.value 42: %+v %v", e, err)
			}
		case "odd4":
			if err != nil || e.CostCenter != "true" {
				t.Errorf("costCenter true: %+v %v", e, err)
			}
		case "odd5", "odd7":
			if err == nil {
				t.Errorf("%s: an object or a list has no reading as text; the view must say so", u.UserName)
			}
		case "odd6":
			if err != nil || string(e.Extra["badgeColour"]) != `"red"` || e.Organization != "1.5" {
				t.Errorf("undeclared members: %+v %v", e, err)
			}
		}
	}
	if len(users) < 40 || odd != 9 {
		t.Errorf("the corpus holds %d users, %d of them with odd types; want at least 40 and 9", len(users), odd)
	}
	for _, line := range lines(t, "testdata/v1stored/groups.jsonl") {
		var g scim.Group
		if err := json.Unmarshal([]byte(line), &g); err != nil {
			t.Errorf("a group v1.4.1 stored does not decode: %v\n%s", err, line)
			continue
		}
		if back, _ := json.Marshal(g); !sameJSON([]byte(line), back) {
			t.Errorf("a v1 group changed in a round trip:\n v1 %s\n v2 %s", line, back)
		}
	}
}

const stored = `{"id":"42","externalId":"e-42","meta":{"resourceType":"User","created":"2026-01-02T03:04:05Z","version":"W/\"0a1b2c3d\""},
"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bjensen","preferredLanguage":"en",
"active":true,"emails":[{"value":"b@example.com","type":"work","primary":true}],
"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Sales","manager":{"value":"7"},"badgeColour":"red"},
"urn:ietf:params:scim:schemas:extension:CustomExtensionName:2.0:User":{"CustomAttribute":9007199254740993,"ratio":0.12345678901234567890123,"huge":1E400}}`

// Extension data has one home, the Extensions map, and survives a store
// that does nothing but json.Unmarshal and json.Marshal, byte for byte:
// numbers keep every digit, including those no Go number type can hold.
func TestExtensionsHaveOneHome(t *testing.T) {
	var u scim.User
	if err := json.Unmarshal([]byte(stored), &u); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(u)
	for _, exact := range []string{`"CustomAttribute":9007199254740993`, `"ratio":0.12345678901234567890123`, `"huge":1E400`, `"badgeColour":"red"`} {
		if !strings.Contains(string(out), exact) {
			t.Errorf("%s is not in the output: %s", exact, out)
		}
	}
	// The enterprise extension is in the same map as every other
	e, ok, err := scim.Extension[scim.EnterpriseUser](u.Extensions, scim.SchemaEnterpriseUser)
	if err != nil || !ok || e.Department != "Sales" || e.Manager.Value != "7" {
		t.Fatalf("%+v %v %v", e, ok, err)
	}
	if same, _ := u.Enterprise(); same == nil || same.Department != "Sales" {
		t.Error("User.Enterprise and scim.Extension disagree")
	}
	// Writing it replaces it: one member under the URN, whatever its spelling
	e.Department = "Support"
	if err := scim.SetExtension(&u.Extensions, strings.ToUpper(scim.SchemaEnterpriseUser), e); err != nil {
		t.Fatal(err)
	}
	out, _ = json.Marshal(u)
	if n := strings.Count(strings.ToLower(string(out)), strings.ToLower(scim.SchemaEnterpriseUser)); n != 1 {
		t.Errorf("the enterprise URN is written %d times: %s", n, out)
	}
	if !strings.Contains(string(out), `"badgeColour":"red"`) || !strings.Contains(string(out), `"department":"Support"`) {
		t.Errorf("the typed view lost a member it does not declare: %s", out)
	}
	// A key that is not a URN would collide with a member of the resource
	if err := scim.SetExtension(&u.Extensions, "userName", "x"); err == nil {
		t.Error("SetExtension took a key that is not a schema URN")
	}
	if err := scim.CheckEncoding(); err != nil {
		t.Error(err)
	}
}

// A plugin's own type that embeds scim.User keeps its own fields. With a
// MarshalJSON method on User, the promoted method would encode only the
// user and drop TenantID without an error, which is why v1 could not keep
// extensions. EnterpriseUser has an UnmarshalJSON, and that is safe: it is
// not a field of User, so nothing promotes it.
func TestEmbeddingKeepsTheOuterFields(t *testing.T) {
	type row struct {
		scim.User
		TenantID string `json:"tenantId"`
	}
	var r row
	if err := json.Unmarshal([]byte(strings.Replace(stored, `{"id"`, `{"tenantId":"acme","id"`, 1)), &r); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(r)
	if r.TenantID != "acme" || !strings.Contains(string(out), `"tenantId":"acme"`) || !strings.Contains(string(out), "CustomExtensionName") {
		t.Errorf("tenant %q; %s", r.TenantID, out)
	}
}

// The schema tables are the source of truth. This is the check that the
// structs agree with them: every JSON member of User and Group is a row of
// its table, and every row is a member. Extensions are not members: they
// live in the Extensions map.
func TestStructTagsMatchTheSchemaTables(t *testing.T) {
	check := func(v any, typ *scim.ResourceType) {
		members := map[string]bool{}
		rt := reflect.TypeOf(v)
		for i := range rt.NumField() {
			name, options, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
			if strings.Contains(options, "embed") {
				continue
			}
			members[name] = true
		}
		rows := map[string]bool{}
		for _, a := range append(typ.Common(), typ.Schema.Attributes...) {
			rows[a.Name] = true
		}
		for name := range members {
			if !rows[name] {
				t.Errorf("%s: member %q has no row in the schema table", rt.Name(), name)
			}
		}
		for name := range rows {
			if !members[name] {
				t.Errorf("%s: schema row %q has no member in the struct", rt.Name(), name)
			}
		}
	}
	check(scim.User{}, scim.UserType())
	check(scim.Group{}, scim.GroupType())
}

func TestFilters(t *testing.T) {
	user := scim.ParseOptions{Type: scim.UserType()}
	for text, canonical := range map[string]string{
		`userName Eq "bjensen"`: `userName eq "bjensen"`,
		`USERNAME eq "a" and (name.familyName co "b" or not (active eq true))`:            `userName eq "a" and (name.familyName co "b" or not (active eq true))`,
		`emails[type eq "work" and value ew "@example.com"].value sw "b"`:                 `emails[type eq "work" and value ew "@example.com"].value sw "b"`,
		`urn:ietf:params:scim:schemas:core:2.0:User:userName pr`:                          `userName pr`,
		`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value eq "7"`: `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value eq "7"`,
		`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User pr`:                   `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User pr`,
		`meta.lastModified ge "2026-01-01T00:00:00Z"`:                                     `meta.lastModified ge "2026-01-01T00:00:00Z"`,
		`notes eq "x"`: `notes eq "x"`, // not a keyword; unknown, so it matches nothing in tolerant mode
	} {
		f, err := scim.ParseFilter(text, user)
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		if f.String() != canonical {
			t.Errorf("%s\n prints as %s\n want      %s", text, f, canonical)
		}
		again, err := scim.ParseFilter(f.String(), user)
		if err != nil || again.String() != f.String() {
			t.Errorf("%s does not parse back to itself: %v", f, err)
		}
	}
	// Paths are bound: a translator reads type and case from a copy of the row
	f, _ := scim.ParseFilter(`id eq "A" and userName eq "A" and externalId eq "A"`, user)
	terms := scim.Conjuncts(f)
	if len(terms) != 3 || !terms[0].(scim.Compare).Path.Attr.CaseExact || terms[1].(scim.Compare).Path.Attr.CaseExact || !terms[2].(scim.Compare).Path.Attr.CaseExact {
		t.Error("id and externalId compare with case (RFC 7643 section 3.1), userName without; the bound rows must say so")
	}
	for _, text := range []string{
		`password eq "x"`, `PASSWORD pr`, `urn:ietf:params:scim:schemas:core:2.0:User:password sw "a"`, // never returned
		`userName eq`, `userName eq "a" junk`, `emails[type eq "work"`, `emails[addresses[type eq "x"]]`, `userName eq "unterminated`,
		`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User eq "x"`,
		`active eq "yes"`,
		strings.Repeat("(", 65) + `userName pr` + strings.Repeat(")", 65),
		strings.Repeat(`userName pr or `, 100) + `userName pr`,
	} {
		if _, err := scim.ParseFilter(text, user); !errors.Is(err, scim.ErrInvalidFilter) {
			t.Errorf("%.60s: got %v, want an invalid filter", text, err)
		}
	}
	if _, err := scim.ParseFilter(`notes eq "x"`, scim.ParseOptions{Type: scim.UserType(), Strict: true}); !errors.Is(err, scim.ErrInvalidFilter) {
		t.Errorf("strict mode accepted an unknown attribute: %v", err)
	}
}

// Behaviour the v1 CHANGELOG records and identity providers rely on.
func TestFilterValuesAsV1ReadThem(t *testing.T) {
	user := scim.ParseOptions{Type: scim.UserType(), StringBooleans: true}
	value := func(text string) any {
		t.Helper()
		f, err := scim.ParseFilter(text, user)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		return f.(scim.Compare).Value
	}
	// v1.3.0: a backslash that starts no escape is kept, so a Windows
	// account name written without doubling the backslash still matches
	for text, want := range map[string]string{
		`userName eq "DOMAIN\user"`:   `DOMAIN\user`,
		`userName eq "DOMAIN\\user"`:  `DOMAIN\user`,
		`title eq "\ud83d\ude00 a"`:   "\U0001F600 a", // two escapes for one character, as in JSON
		`title eq "\ud83d a"`:         "\uFFFD a",
		`title eq "\ud83d\u0041"`:     "\uFFFDA",
		`userName eq "a\"b"`:          `a"b`,
		`userName eq "tab\there"`:     "tab\there",
		`userName eq "caf\u00e9"`:     "café",
		`userName eq "50% \x off"`:    `50% \x off`,
		`userName eq "o'brien+1@x.y"`: `o'brien+1@x.y`,
	} {
		if got := value(text); got != want {
			t.Errorf("%s: value %q, want %q", text, got, want)
		}
	}
	if _, err := scim.ParseFilter(`userName eq "ends in a backslash\"`, user); !errors.Is(err, scim.ErrInvalidFilter) {
		t.Errorf("a value ending in one backslash is unterminated: %v", err)
	}
	// A boolean written as a string becomes a boolean at parse time, when
	// the quirk is on; with it off, it is an error. The evaluator tolerates
	// nothing by itself.
	if got := value(`active eq "False"`); got != false {
		t.Errorf(`active eq "False": value %v`, got)
	}
	if _, err := scim.ParseFilter(`active eq "False"`, scim.ParseOptions{Type: scim.UserType()}); !errors.Is(err, scim.ErrInvalidFilter) {
		t.Errorf("without the quirk: %v", err)
	}
}

// An extension that was never registered is addressed as a registered one
// is: its URN ends at the segment that names the resource type.
func TestUnregisteredExtensionPaths(t *testing.T) {
	user := scim.ParseOptions{Type: scim.UserType(), Target: true}
	const urn = "urn:ietf:params:scim:schemas:extension:CustomExtensionName:2.0:User"
	for path, want := range map[string][2]string{
		urn:                          {urn, ""},
		urn + ":CustomAttribute":     {urn, "CustomAttribute"},
		urn + ":address.city":        {urn, "address"},
		"urn:acme:hr:2.0:user:badge": {"urn:acme:hr:2.0:user", "badge"},
		"urn:acme:hr:2.0:USER":       {"urn:acme:hr:2.0:USER", ""},
		// an attribute that has the type's name, and a URN with the type's name in the middle
		"urn:acme:hr:2.0:User:user":                   {"urn:acme:hr:2.0:User", "user"},
		"urn:okta:onprem_app:1.0:user:custom:badge":   {"urn:okta:onprem_app:1.0:user:custom", "badge"},
		scim.SchemaEnterpriseUser + ":employeeNumber": {scim.SchemaEnterpriseUser, "employeeNumber"},
	} {
		p, err := scim.ParsePath(path, user)
		if err != nil || p.Schema != want[0] || p.Name != want[1] {
			t.Errorf("%s: schema %q, name %q (%v); want %q and %q", path, p.Schema, p.Name, err, want[0], want[1])
		}
	}
	if f, err := scim.ParseFilter("urn:acme:x:2.0:User pr", scim.ParseOptions{Type: scim.UserType()}); err != nil || f.(scim.Present).Path.Schema != "urn:acme:x:2.0:User" {
		t.Errorf("a pr filter on an unregistered extension: %v %v", f, err)
	}
}

func TestPaths(t *testing.T) {
	group := scim.ParseOptions{Type: scim.GroupType(), Target: true}
	p, err := scim.ParsePath(`members[value eq "0015000000Abcde"]`, group)
	if err != nil || p.Name != "members" || p.Where == nil || !p.Where.(scim.Compare).Path.SubAttr.CaseExact {
		t.Fatalf("%+v %v; a member's value compares with case", p, err)
	}
	user := scim.ParseOptions{Type: scim.UserType()}
	// the same path is a write target or a read, and only a write may name the password
	if _, err := scim.ParsePath("password", user); !errors.Is(err, scim.ErrInvalidPath) {
		t.Errorf("password as sortBy or attributes: %v, want an invalid path", err)
	}
	user.Target = true
	if p, err := scim.ParsePath("password", user); err != nil || p.Attr.Mutability != scim.WriteOnly {
		t.Errorf("password as a PATCH target: %v", err)
	}
	if p, err := scim.ParsePath(`emails[type eq "work"].value`, user); err != nil || p.Sub != "value" || p.String() != `emails[type eq "work"].value` {
		t.Errorf("%v %v", p, err)
	}
}

// Nothing a caller of this package can reach points into shared tables: a
// write through what one call returned changes nothing for the next.
func TestSchemaTablesAreNotShared(t *testing.T) {
	a := scim.UserType()
	a.Attr("id").Mutability = scim.ReadWrite
	a.Attr("userName").Required = false
	a.Remove("externalId")
	a.Schema.Attr("emails").Sub("value").CaseExact = true
	row, _, _ := a.Lookup("", "meta", "")
	row.Mutability = scim.ReadWrite
	scim.Common()[0].Mutability = scim.ReadWrite

	b := scim.UserType()
	if b.Attr("id").Mutability != scim.ReadOnly || !b.Attr("userName").Required || b.Attr("externalId") == nil ||
		b.Schema.Attr("emails").Sub("value").CaseExact || b.Attr("meta").Mutability != scim.ReadOnly {
		t.Error("a change to one copy of the User type reached another")
	}
	if g := scim.GroupType(); g.Attr("id").Mutability != scim.ReadOnly {
		t.Error("a change to the User type reached the Group type")
	}
	// A bound path carries values, not pointers
	f, _ := scim.ParseFilter(`id eq "x"`, scim.ParseOptions{Type: b})
	c := f.(scim.Compare)
	c.Path.Attr.Mutability, c.Path.Attr.CaseExact = scim.ReadWrite, false
	if again, _ := scim.ParseFilter(`id eq "x"`, scim.ParseOptions{Type: b}); !again.(scim.Compare).Path.Attr.CaseExact || b.Attr("id").Mutability != scim.ReadOnly {
		t.Error("a write through a bound path reached the table")
	}
	if a.Attr("externalId") != nil {
		t.Error("Remove did not remove externalId from the copy")
	}
}

// The kind of a *scim.Error decides, and its cause is not part of the
// chain: errors.Is cannot find ErrNotFound inside an error that says
// "unavailable".
func TestTheKindDecides(t *testing.T) {
	cause := fmt.Errorf("tenant config: %w", scim.ErrNotFound)
	err := error(scim.RetryAfter(scim.ErrUnavailable, 0, cause))
	if !errors.Is(err, scim.ErrUnavailable) || errors.Is(err, scim.ErrNotFound) {
		t.Error("an unavailable backend whose cause wraps ErrNotFound must not be ErrNotFound")
	}
	if !strings.Contains(err.Error(), "tenant config") {
		t.Error("the cause is still in the text, for the log")
	}
	wrapped := fmt.Errorf("lookup: %w", err)
	if !errors.Is(wrapped, scim.ErrUnavailable) || errors.Is(wrapped, scim.ErrNotFound) {
		t.Error("wrapping must not change the kind")
	}
}

func TestQueryNeeds(t *testing.T) {
	typ := scim.GroupType()
	f, _ := scim.ParseFilter(`members.value eq "x"`, scim.ParseOptions{Type: typ})
	q := scim.Query{Filter: f, Attributes: scim.Except("members")}
	if q.Attributes.Wants("members") || !q.Needs("members") || !q.Needs("displayName") {
		t.Error("the response does not want members; the filter needs them")
	}
	if (scim.Query{Attributes: scim.Except("members")}).Needs("members") {
		t.Error("nothing needs members here")
	}
}

// Reading the enterprise extension, changing it and storing it again loses
// nothing: not a member of the manager the struct does not declare either.
func TestEnterpriseRoundTripKeepsUnknownManagerMembers(t *testing.T) {
	var u scim.User
	const stored = `{"badge":7,"employeeNumber":"701984","manager":{"value":"m1","displayName":"Boss","type":"direct","since":{"year":2019}}}`
	if err := scim.SetExtension(&u.Extensions, scim.SchemaEnterpriseUser, json.RawMessage(stored)); err != nil {
		t.Fatal(err)
	}
	e, err := u.Enterprise()
	if err != nil {
		t.Fatal(err)
	}
	e.Department = "Sales"
	if again, _ := u.Enterprise(); again.Department != "" {
		t.Error("Enterprise returned something other than a copy")
	}
	if err := u.SetEnterprise(e); err != nil {
		t.Fatal(err)
	}
	var got, want any
	_ = json.Unmarshal(u.Extensions[scim.SchemaEnterpriseUser], &got)
	_ = json.Unmarshal([]byte(strings.Replace(stored, `"badge":7`, `"badge":7,"department":"Sales"`, 1)), &want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("after a round trip %v, want %v", got, want)
	}
}

// An empty string is no value, for every operator: a field of a Go struct
// and a column that is ” cannot tell it from one that was never set
func TestAnEmptyStringIsNoValue(t *testing.T) {
	u := &scim.User{UserName: "zoë", Extensions: map[string]json.RawMessage{
		scim.SchemaEnterpriseUser: json.RawMessage(`{"department":"","costCenter":"7"}`),
		"urn:example:x":           json.RawMessage(`{"plain":"","list":["","a"]}`),
	}}
	department, plain, list := scim.SchemaEnterpriseUser+":department", "urn:example:x:plain", "urn:example:x:list"
	for filter, want := range map[string]bool{
		department + ` pr`: false, department + ` eq null`: true, department + ` ne null`: false,
		department + ` eq ""`: false, department + ` ne ""`: true, department + ` ne "a"`: true,
		department + ` co ""`: false, department + ` sw ""`: false, department + ` ew ""`: false,
		department + ` lt "a"`: false, department + ` le "a"`: false, department + ` ge ""`: false,
		plain + ` eq ""`: false, plain + ` lt "a"`: false, plain + ` ne ""`: true,
		list + ` eq ""`: false, list + ` lt "a"`: false, list + ` eq "a"`: true, list + ` co ""`: true,
		`displayName eq ""`: false, `displayName lt "a"`: false,
	} {
		f, err := scim.ParseFilter(filter, scim.ParseOptions{Type: scim.UserType()})
		if err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
		if got, err := inmem.Match(f, u); err != nil || got != want {
			t.Errorf("%s: %v, want %v (%v)", filter, got, want, err)
		}
	}
}

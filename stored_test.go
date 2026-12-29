package scimgateway_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// These tests are about what reaches a store, whichever request it came in.

// A member is one member, however often a request names it, and its value can
// be the id of a resource: a store may put it into a URL.
func TestAGroupHoldsEachMemberOnce(t *testing.T) {
	for name, b := range map[string]scim.Backend{"members in the group": scimtest.NewMemoryBackend().Backend(), "a member store": sqlish.Open().For("acme")} {
		t.Run(name, func(t *testing.T) {
			gw := openGateway(t, b, scimgateway.Limits{})
			const twice = `{"displayName":"G","members":[{"value":"a"},{"value":"a","display":"A"},{"value":"b"}]}`
			created := call(gw, "POST", "/hr/Groups", twice)
			id, _ := created.body["id"].(string)
			if got := groupState(gw, id); created.Code != 201 || got != "G [a, b]" {
				t.Errorf("POST: %d, the group is %s", created.Code, got)
			}
			if r := call(gw, "PUT", "/hr/Groups/"+id, twice); r.Code != 200 || groupState(gw, id) != "G [a, b]" {
				t.Errorf("PUT: %d, the group is %s", r.Code, groupState(gw, id))
			}
			for _, member := range []string{`{"display":"x"}`, `{"value":""}`, `{"value":"../Users/1"}`, `{"value":"a/../../x"}`, `{"value":".."}`, `{"value":"a\u0000b"}`, `{"value":"a\nb"}`} {
				body := `{"displayName":"G","members":[{"value":"a"},` + member + `]}`
				for what, r := range map[string]reply{
					"POST":  call(gw, "POST", "/hr/Groups", body),
					"PUT":   call(gw, "PUT", "/hr/Groups/"+id, body),
					"PATCH": call(gw, "PATCH", "/hr/Groups/"+id, patchHead+`{"op":"add","path":"members","value":[`+member+`]}]}`),
				} {
					if r.Code != 400 || r.body["scimType"] != "invalidValue" {
						t.Errorf("%s with the member %s: %d %v", what, member, r.Code, r.body["detail"])
					}
				}
			}
			// A path with a filter makes a member, or changes one
			for _, op := range []string{
				`{"op":"replace","path":"members[value eq \"..\"].display","value":"dots"}`,
				`{"op":"add","path":"members[value eq \"b\\u0000c\"].display","value":"x"}`,
				`{"op":"replace","path":"members[value eq \"a\"]","value":{"display":"x"}}`,
				`{"op":"replace","path":"members[value eq \"a\"]","value":{"value":"../Users/1"}}`,
			} {
				if r := call(gw, "PATCH", "/hr/Groups/"+id, patchHead+op+`]}`); r.Code != 400 || r.body["scimType"] != "invalidValue" {
					t.Errorf("%s: %d %v", op, r.Code, r.body)
				}
			}
			if got := groupState(gw, id); got != "G [a, b]" {
				t.Errorf("the refused requests changed the group to %s", got)
			}
			// What one becomes can be there already
			r := call(gw, "PATCH", "/hr/Groups/"+id, patchHead+`{"op":"replace","path":"members[value eq \"a\"]","value":{"value":"b"}}]}`)
			if got := groupState(gw, id); r.Code >= 300 || got != "G [b]" {
				t.Errorf("a member that becomes another one: %d %v, the group is %s", r.Code, r.body, got)
			}
		})
	}
}

// RFC 7643 section 2.4: the primary value true appears no more than once. In
// a POST and a PUT the last one keeps it, as in a PATCH.
func TestOneValueIsPrimary(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	const two = `{"userName":"ann","emails":[{"value":"a@x","type":"work","primary":true},{"value":"b@x","type":"home","primary":true},{"value":"c@x","type":"other"}]}`
	primary := func(r reply) string {
		var out []string
		list, _ := r.body["emails"].([]any)
		for _, e := range list {
			if m := e.(map[string]any); m["primary"] == true {
				out = append(out, m["value"].(string))
			}
		}
		return fmt.Sprintf("%d of %d: %s", len(out), len(list), strings.Join(out, " "))
	}
	created := call(gw, "POST", "/hr/Users", two)
	if got := primary(created); got != "1 of 3: b@x" {
		t.Errorf("POST: primary %s", got)
	}
	if got := primary(call(gw, "PUT", "/hr/Users/"+created.body["id"].(string), two)); got != "1 of 3: b@x" {
		t.Errorf("PUT: primary %s", got)
	}
	// One that says nothing else is no value once another is primary
	r := call(gw, "POST", "/hr/Users", `{"userName":"bob","addresses":[{"primary":true},{"primary":true},{"type":"x","primary":true}]}`)
	if got := fmt.Sprint(r.body["addresses"]); got != "[map[primary:true type:x]]" {
		t.Errorf("addresses that are only primary: %s", got)
	}
}

// A request that says nothing new is no write, also when it says it with an
// empty string: an identity provider that repeats it would otherwise change
// the resource each time.
func TestAnEmptyTextIsNoChange(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	r := call(gw, "POST", "/hr/Users", `{"userName":"ann","emails":[{"value":"a@x","type":"work"},{"value":"b@x","type":"home"}]}`)
	at := "/hr/Users/" + r.body["id"].(string)
	for _, op := range []string{
		`{"op":"replace","path":"title","value":""}`,
		`{"op":"add","value":{"title":"","name":{"givenName":""}}}`,
		`{"op":"remove","path":"emails[type eq \"work\"].value"}`,
		`{"op":"replace","path":"emails[type eq \"home\"].display","value":""}`,
	} {
		call(gw, "PATCH", at, patchHead+op+`]}`) // the first may change something
		before := call(gw, "GET", at, "").Header().Get("ETag")
		if r := call(gw, "PATCH", at, patchHead+op+`]}`); r.Code != 200 || r.Header().Get("ETag") != before {
			t.Errorf("%s a second time: %d, ETag %s, before %s", op, r.Code, r.Header().Get("ETag"), before)
		}
	}
	const put = `{"userName":"ann","title":"","name":{"givenName":""},"emails":[{"value":"a@x","type":"work","display":""}]}`
	first := call(gw, "PUT", at, put)
	if second := call(gw, "PUT", at, put); second.Code != 200 || second.Header().Get("ETag") != first.Header().Get("ETag") {
		t.Errorf("the same PUT twice: %d, ETag %s, then %s", second.Code, first.Header().Get("ETag"), second.Header().Get("ETag"))
	}
}

// What cannot be changed cannot be changed in two requests either: the first
// leaves out the object that holds it, the second sends another.
func TestAnImmutablePartStays(t *testing.T) {
	typ := scim.UserType()
	hides(&scim.Attribute{Name: "badge", Type: scim.Complex, SubAttributes: []*scim.Attribute{
		{Name: "serial", Mutability: scim.Immutable}, {Name: "issued", Mutability: scim.ReadOnly}, {Name: "color"},
	}})(typ)
	const urn = "urn:acme:params:scim:schemas:extension:x:2.0:User"
	backend := scimtest.NewMemoryBackend(typ).Backend()
	gw := openGateway(t, backend, scimgateway.Limits{})
	user := func(badge string) string { return `{"userName":"ann","` + urn + `":{` + badge + `}}` }
	r := call(gw, "POST", "/hr/Users", user(`"badge":{"serial":"1","color":"red"}`))
	at := "/hr/Users/" + r.body["id"].(string)
	badge := func() string {
		x, _ := call(gw, "GET", at, "").body[urn].(map[string]any)
		return fmt.Sprint(x["badge"])
	}
	for what, send := range map[string]func() reply{
		"a PUT without the object":    func() reply { return call(gw, "PUT", at, user("")) },
		"a PUT without the extension": func() reply { return call(gw, "PUT", at, `{"userName":"ann"}`) },
		"a PATCH that removes it":     func() reply { return call(gw, "PATCH", at, patchHead+`{"op":"remove","path":"`+urn+`:badge"}]}`) },
	} {
		if r := send(); r.Code != 200 || badge() != "map[serial:1]" {
			t.Errorf("%s: %d, the badge is %s", what, r.Code, badge())
		}
		if r := call(gw, "PUT", at, user(`"badge":{"serial":"2"}`)); r.Code != 400 || r.body["scimType"] != "mutability" {
			t.Errorf("another serial after %s: %d, the badge is %s", what, r.Code, badge())
		}
		call(gw, "PUT", at, user(`"badge":{"serial":"1","color":"red"}`))
	}
}

// What a request does not touch stays as it is stored, also the read-only parts
// in a list that has two entries with one value, or entries without a value.
func TestAPatchLeavesOtherListsAlone(t *testing.T) {
	typ := scim.UserType()
	for _, sub := range typ.Attr("emails").SubAttributes {
		if sub.Name == "display" {
			sub.Mutability = scim.ReadOnly
		}
	}
	hides(&scim.Attribute{Name: "note"}, &scim.Attribute{Name: "devices", Type: scim.Complex, MultiValued: true, SubAttributes: []*scim.Attribute{
		{Name: "value"}, {Name: "label"}, {Name: "serial", Mutability: scim.ReadOnly},
	}})(typ)
	const urn = "urn:acme:params:scim:schemas:extension:x:2.0:User"
	backend := scimtest.NewMemoryBackend(typ).Backend()
	stored, err := backend.Users.Create(t.Context(), &scim.User{
		UserName:   "ann",
		Emails:     []scim.Email{{Value: "a@b.c", Type: "work", Display: "D1"}, {Value: "a@b.c", Type: "home", Display: "D2"}},
		Extensions: map[string]json.RawMessage{urn: json.RawMessage(`{"note":"n","devices":[{"value":"1","serial":"S1"},{"label":"L","serial":"S2"}]}`)},
	}, scim.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	gw := openGateway(t, backend, scimgateway.Limits{})
	for _, op := range []string{`{"op":"replace","path":"title","value":"x"}`, `{"op":"replace","path":"` + urn + `:note","value":"m"}`} {
		r := call(gw, "PATCH", "/hr/Users/"+stored.ID, patchHead+op+`]}`)
		after, err := backend.Users.Get(t.Context(), stored.ID, scim.GetOptions{})
		if err != nil || r.Code != 200 {
			t.Fatalf("%s: %d %s, %v", op, r.Code, r.Body, err)
		}
		if fmt.Sprint(after.Emails) != fmt.Sprint(stored.Emails) {
			t.Errorf("%s: the e-mail addresses are %v, and were %v", op, after.Emails, stored.Emails)
		}
		var x struct {
			Devices []map[string]string `json:"devices"`
		}
		if err := json.Unmarshal(after.Extensions[urn], &x); err != nil || fmt.Sprint(x.Devices) != "[map[serial:S1 value:1] map[label:L serial:S2]]" {
			t.Errorf("%s: the devices are %v (%v)", op, x.Devices, err)
		}
	}
	// Nor does a PUT that sends them back as they were, with what the client got
	// or without what it cannot write
	read := call(gw, "GET", "/hr/Users/"+stored.ID, "")
	if r := call(gw, "PUT", "/hr/Users/"+stored.ID, read.Body.String()); r.Code != 200 || r.Header().Get("ETag") != read.Header().Get("ETag") {
		t.Errorf("a PUT of what GET returned: %d, ETag %s after %s", r.Code, r.Header().Get("ETag"), read.Header().Get("ETag"))
	}
	r := call(gw, "PUT", "/hr/Users/"+stored.ID, `{"userName":"ann","title":"y","emails":[{"value":"a@b.c","type":"work"},{"value":"a@b.c","type":"home"}],"`+urn+`":{"devices":[{"value":"1"},{"label":"L"}]}}`)
	after, err := backend.Users.Get(t.Context(), stored.ID, scim.GetOptions{})
	if err != nil || r.Code != 200 || fmt.Sprint(after.Emails) != fmt.Sprint(stored.Emails) || !strings.Contains(string(after.Extensions[urn]), `"S1"`) || !strings.Contains(string(after.Extensions[urn]), `"S2"`) {
		t.Errorf("a PUT with the same lists: %d, stored %v and %s (%v)", r.Code, after.Emails, after.Extensions[urn], err)
	}
}

// A document that something else wrote may spell a name in its own way.
func TestAManagerInAnotherSpellingGoes(t *testing.T) {
	for op, want := range map[string]string{
		`{"op":"remove","path":"` + scim.SchemaEnterpriseUser + `:manager.value"}`:               `<nil>`,
		`{"op":"replace","path":"` + scim.SchemaEnterpriseUser + `:manager.value","value":""}`:   `<nil>`,
		`{"op":"replace","path":"` + scim.SchemaEnterpriseUser + `:manager.value","value":"m2"}`: `map[$ref:r1 Value:m2]`,
	} {
		backend := scimtest.NewMemoryBackend().Backend()
		stored, err := backend.Users.Create(t.Context(), &scim.User{UserName: "ann", Extensions: map[string]json.RawMessage{
			scim.SchemaEnterpriseUser: json.RawMessage(`{"manager":{"Value":"m1","$ref":"r1"}}`),
		}}, scim.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		r := call(openGateway(t, backend, scimgateway.Limits{}), "PATCH", "/hr/Users/"+stored.ID, patchHead+op+`]}`)
		after, err := backend.Users.Get(t.Context(), stored.ID, scim.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var x map[string]any
		_ = json.Unmarshal(after.Extensions[scim.SchemaEnterpriseUser], &x)
		if got := fmt.Sprint(x["manager"]); r.Code != 200 || got != want {
			t.Errorf("%s: %d, stored %s, want %s", op, r.Code, got, want)
		}
	}
}

// A reference in an extension of the backend's own, with a part beside the id
// that a client may write, and a list of such references.
func TestAReferenceWithMoreThanItsID(t *testing.T) {
	const urn = "urn:acme:params:scim:schemas:extension:x:2.0:User"
	parts := func() []*scim.Attribute {
		return []*scim.Attribute{{Name: "value"}, {Name: "$ref", Type: scim.Reference}, {Name: "displayName"}}
	}
	typ := scim.UserType()
	hides(&scim.Attribute{Name: "boss", Type: scim.Complex, SubAttributes: parts()},
		&scim.Attribute{Name: "owners", Type: scim.Complex, MultiValued: true, SubAttributes: parts()})(typ)
	gw := openGateway(t, scimtest.NewMemoryBackend(typ).Backend(), scimgateway.Limits{})
	for i, c := range []struct{ stored, op, want string }{
		{`"boss":{"displayName":"Jane"}`, `{"op":"remove","path":"` + urn + `:boss.value"}`, `map[boss:map[displayName:Jane]]`},
		{`"boss":{"displayName":"Jane"}`, `{"op":"replace","path":"` + urn + `:boss.value","value":""}`, `map[boss:map[displayName:Jane]]`},
		{`"boss":{"value":"1","displayName":"Jane"}`, `{"op":"remove","path":"` + urn + `:boss.value"}`, `<nil>`},
		{`"boss":{"value":"1"}`, `{"op":"replace","path":"` + urn + `:boss","value":{"value":null,"displayName":"Jane"}}`, `map[boss:map[displayName:Jane]]`},
		{`"boss":{"value":"1"}`, `{"op":"replace","path":"` + urn + `:boss","value":{"value":null,"displayName":""}}`, `<nil>`},
		{`"boss":{"value":"1","$ref":"r1"}`, `{"op":"replace","path":"` + urn + `:boss","value":{"value":null,"displayName":"Jane"}}`, `map[boss:map[displayName:Jane]]`},
		{`"boss":{"$ref":"r1"}`, `{"op":"add","path":"` + urn + `:boss","value":{"value":null,"displayName":"Jane"}}`, `map[boss:map[$ref:r1 displayName:Jane]]`},
		{`"owners":[{"value":"1"},{"value":"2"}]`, `{"op":"remove","path":"` + urn + `:owners[value eq \"1\"].value"}`, `map[owners:[map[value:2]]]`},
		{`"owners":[{"value":"1"}]`, `{"op":"remove","path":"` + urn + `:owners[value eq \"1\"].value"}`, `<nil>`},
	} {
		at := "/hr/Users/" + call(gw, "POST", "/hr/Users", fmt.Sprintf(`{"userName":"u%d","%s":{%s}}`, i, urn, c.stored)).body["id"].(string)
		r := call(gw, "PATCH", at, patchHead+c.op+`]}`)
		if got := fmt.Sprint(call(gw, "GET", at, "").body[urn]); r.Code != 200 || got != c.want {
			t.Errorf("%s, then %s: %d %s, want %s", c.stored, c.op, r.Code, got, c.want)
		}
	}
	// The same in an extension that nobody registered
	at := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"x","urn:x:y":{"doors":[{"n":"1"},{"n":"2"}]}}`).body["id"].(string)
	if r := call(gw, "PATCH", at, patchHead+`{"op":"remove","path":"urn:x:y:doors[n eq \"1\"].n"}]}`); r.Code != 200 || fmt.Sprint(r.body["urn:x:y"]) != "map[doors:[map[n:2]]]" {
		t.Errorf("an emptied entry nobody describes: %d %s", r.Code, r.Body)
	}
	// One spelling wins, whatever the order Go walks a map in: the schema's own,
	// and otherwise the first in the order of the text
	for i := range 40 {
		for manager, want := range map[string]string{
			`{"value":"m1","Value":""}`: "map[manager:map[value:m1]]", `{"VALUE":"m1","Value":""}`: "map[manager:map[value:m1]]", `{"value":"","Value":"m1"}`: "<nil>",
		} {
			r := call(gw, "POST", "/hr/Users", fmt.Sprintf(`{"userName":"m%d%d","%s":{"manager":%s}}`, i, len(want)+strings.Count(manager, "V"), scim.SchemaEnterpriseUser, manager))
			if got := fmt.Sprint(r.body[scim.SchemaEnterpriseUser]); r.Code != 201 || got != want {
				t.Fatalf("manager %s: %d %s, want %s", manager, r.Code, got, want)
			}
		}
	}
}

// A PATCH that takes all of an immutable attribute away is refused, whether it
// is a list or loses its last part. The answer was 200, and nothing happened.
func TestAPatchDoesNotRemoveWhatIsImmutable(t *testing.T) {
	typ := scim.UserType()
	typ.Attr("roles").Mutability = scim.Immutable
	typ.Attr("name").Mutability = scim.Immutable
	gw := openGateway(t, scimtest.NewMemoryBackend(typ).Backend(), scimgateway.Limits{})
	at := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"ann","roles":[{"value":"admin"}],"name":{"givenName":"Ann"}}`).body["id"].(string)
	bare := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"bob"}`).body["id"].(string)
	stored := func() string {
		got := call(gw, "GET", at, "").body
		return fmt.Sprint(got["roles"], got["name"])
	}
	before := stored()
	for op, want := range map[string]int{
		`{"op":"remove","path":"roles"}`:                              400,
		`{"op":"remove","path":"roles[value eq \"admin\"]"}`:          400,
		`{"op":"remove","path":"roles[value eq \"admin\"].value"}`:    400,
		`{"op":"remove","path":"roles","value":[{"value":"admin"}]}`:  400,
		`{"op":"replace","path":"roles","value":[]}`:                  400,
		`{"op":"replace","path":"roles","value":null}`:                400,
		`{"op":"replace","value":{"roles":[]}}`:                       400,
		`{"op":"remove","path":"name"}`:                               400,
		`{"op":"remove","path":"name.givenName"}`:                     400,
		`{"op":"replace","path":"roles","value":[{"value":"admin"}]}`: 200,
		`{"op":"remove","path":"roles[value eq \"nobody\"]"}`:         200,
		`{"op":"remove","path":"roles","value":[{"value":"nobody"}]}`: 200,
		`{"op":"replace","path":"name","value":{"givenName":"Ann"}}`:  200,
	} {
		r := call(gw, "PATCH", at, patchHead+op+`]}`)
		if r.Code != want || want == 400 && r.body["scimType"] != "mutability" || stored() != before {
			t.Errorf("%s: %d %v, want %d; stored %s", op, r.Code, r.body["scimType"], want, stored())
		}
		if want != 400 {
			continue // it could give bob a role
		}
		if r := call(gw, "PATCH", bare, patchHead+op+`]}`); r.Code != 200 {
			t.Errorf("%s where there is none: %d %s", op, r.Code, r.Body)
		}
	}
}

// A filter on what the gateway sets is answered, or refused. "Nobody" would
// be a wrong answer.
func TestFiltersOnWhatTheGatewaySets(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	ann := call(gw, "POST", "/hr/Users", `{"userName":"ann"}`).body["id"].(string)
	call(gw, "POST", "/hr/Users", `{"userName":"bob","emails":[{"value":"bob@x","type":"work"}]}`)
	call(gw, "POST", "/hr/Groups", `{"displayName":"G","members":[{"value":"`+ann+`"}]}`)
	call(gw, "POST", "/hr/Groups", `{"displayName":"Empty"}`)
	const base = "https://id.example.com/hr/Users/"
	for _, c := range []struct {
		path, filter string
		want         any // the total, or the scimType of a 400
	}{
		{"Users", `meta.location eq "` + base + ann + `"`, 1.0},
		{"Users", `meta.location ne "` + base + ann + `"`, 1.0},
		{"Users", `meta.location ne "x"`, 2.0},
		{"Users", `not (meta.location eq "` + base + ann + `")`, 1.0},
		{"Users", `meta.location pr`, 2.0},
		{"Users", `meta.location sw "` + base + `"`, "invalidFilter"},
		{"Users", `userName eq "ann" and meta.location co "/Users/"`, "invalidFilter"},
		{"Users", `userName eq "ann" or not (meta.location gt "a")`, "invalidFilter"},
		{"Users", `meta[location ew "x"]`, "invalidFilter"},
		{"Users", `meta.resourceType ne null`, 2.0},
		{"Users", `meta.resourceType eq null`, 0.0},
		{"Users", `meta.resourceType ne 5`, 2.0},
		{"Users", `meta.resourceType ne true`, 2.0},
		{"Users", `schemas ne 5`, 2.0},
		{"Users", `meta.resourceType gt "A"`, 2.0},
		{"Users", `meta.resourceType lt "A"`, 0.0},
		{"Users", `meta.resourceType ge "user"`, 2.0},
		{"Users", `meta.resourceType le "user"`, 2.0},
		{"Users", `emails.$ref pr`, 0.0}, // an address has no link
		{"Users", `emails[$ref pr]`, 0.0},
		{"Users", `emails.$ref eq "x"`, 0.0},
		{"Groups", `members.$ref pr`, 1.0},
		{"Groups", `members[$ref pr]`, 1.0},
		{"Groups", `not (members.$ref pr)`, 1.0},
		{"Groups", `members.$ref eq "` + base + ann + `"`, "invalidFilter"},
		{"Groups", `members[$ref co "x" or value eq "y"]`, "invalidFilter"},
	} {
		r := call(gw, "GET", "/hr/"+c.path+"?filter="+url.QueryEscape(c.filter), "")
		got := r.body["totalResults"]
		if r.Code != 200 {
			got = r.body["scimType"]
		}
		if got != c.want {
			t.Errorf("%s: %d %v, want %v", c.filter, r.Code, got, c.want)
		}
	}
}

// Microsoft's tutorial, "Example 5: PATCH /Users/{id}, update the manager",
// names the attribute without its extension and puts the value into a list.
func TestTheManagerOfTheEntraTutorial(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	at := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"ann"}`).body["id"].(string)
	manager := func(r reply) any {
		e, _ := r.body[scim.SchemaEnterpriseUser].(map[string]any)
		m, _ := e["manager"].(map[string]any)
		return m["value"]
	}
	for i, op := range []string{
		`{"op":"Add","path":"manager","value":[{"$ref":"http://example.com/scim/Users/m0","value":"m%d"}]}`,
		`{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager","value":[{"$ref":"x","value":"m%d"}]}`,
		`{"op":"Replace","path":"manager","value":"m%d"}`,
		`{"op":"Replace","path":"manager.value","value":"m%d"}`,
		`{"op":"Replace","value":{"manager":{"value":"m%d"}}}`,
		`{"op":"Replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:manager","value":"m%d"}`,
	} {
		if r := call(gw, "PATCH", at, patchHead+fmt.Sprintf(op, i)+`]}`); r.Code != 200 || manager(r) != fmt.Sprintf("m%d", i) {
			t.Errorf("%s: %d, the manager is %v %v", op, r.Code, manager(r), r.body["detail"])
		}
	}
	if r := call(gw, "PATCH", at, patchHead+`{"op":"Add","path":"manager","value":[{"value":"x"},{"value":"y"}]}]}`); r.Code != 400 {
		t.Errorf("two managers: %d", r.Code)
	}
	// Before the PATCH, Entra ID asks whether the user has the manager already
	call(gw, "PATCH", at, patchHead+`{"op":"Add","path":"manager","value":"m1"}]}`)
	for filter, want := range map[string]float64{
		`userName eq "ann" and manager eq "m1"`: 1, `userName eq "ann" and manager eq "m2"`: 0, `manager.value eq "m1"`: 1,
		`manager pr`: 1, `not (manager pr)`: 0, `userName eq "bob" or manager.value sw "m"`: 1, `nothing eq "m1"`: 0,
	} {
		if r := call(gw, "GET", "/hr/Users?filter="+url.QueryEscape(filter), ""); r.body["totalResults"] != want {
			t.Errorf("%s: %d %v, want %v", filter, r.Code, r.body["totalResults"], want)
		}
	}
	if r := call(gw, "PATCH", at, patchHead+`{"op":"Remove","path":"manager"}]}`); r.Code != 200 || manager(r) != nil {
		t.Errorf("remove: %d, the manager is %v", r.Code, manager(r))
	}
}

type withoutID struct{ scim.Store[scim.User] }

func (s withoutID) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	created, err := s.Store.Create(ctx, u, o)
	if err == nil {
		created.ID = ""
	}
	return created, err
}

// Without an id a client cannot find again what it made, and makes it again
func TestAStoreThatReturnsNoIDIsAnError(t *testing.T) {
	b := scimtest.NewMemoryBackend().Backend()
	b.Users = withoutID{b.Users}
	if r := call(openGateway(t, b, scimgateway.Limits{}), "POST", "/hr/Users", `{"userName":"ann"}`); r.Code != 500 {
		t.Errorf("POST: %d, Location %q", r.Code, r.Header().Get("Location"))
	}
}

// A name that two extensions have names neither: a guess could write to the
// wrong one
func TestANameOfTwoExtensionsNamesNone(t *testing.T) {
	typ := scim.UserType()
	hides(&scim.Attribute{Name: "department"}, &scim.Attribute{Name: "badge"})(typ)
	gw := openGateway(t, scimtest.NewMemoryBackend(typ).Backend(), scimgateway.Limits{})
	at := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"ann"}`).body["id"].(string)
	r := call(gw, "PATCH", at, patchHead+`{"op":"add","path":"department","value":"x"},{"op":"add","path":"badge","value":"7"}]}`)
	own, _ := r.body["urn:acme:params:scim:schemas:extension:x:2.0:User"].(map[string]any)
	if r.Code != 200 || fmt.Sprint(own) != "map[badge:7]" || r.body[scim.SchemaEnterpriseUser] != nil {
		t.Errorf("%d: the extension has %v, the enterprise extension %v; want badge alone", r.Code, own, r.body[scim.SchemaEnterpriseUser])
	}
}

// An extension is stored as it was sent. So an empty text is there, and can
// be taken away.
func TestAnEmptyTextInAnExtensionCanBeRemoved(t *testing.T) {
	const enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	for _, urn := range []string{enterprise, "urn:acme:hr:2.0:User"} {
		gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
		id := call(gw, "POST", "/hr/Users", `{"userName":"ann","`+urn+`":{"department":"Sales","costCenter":"1"}}`).body["id"].(string)
		for _, op := range []string{`{"op":"replace","path":"` + urn + `:department","value":""}`, `{"op":"remove","path":"` + urn + `:department"}`} {
			if r := call(gw, "PATCH", "/hr/Users/"+id, patchHead+op+`]}`); r.Code != 200 {
				t.Errorf("%s: %d %v", op, r.Code, r.body)
			}
		}
		if got := fmt.Sprint(call(gw, "GET", "/hr/Users/"+id, "").body[urn]); got != "map[costCenter:1]" {
			t.Errorf("%s is %s after the remove", urn, got)
		}
	}
}

// A PUT that does not say whether a user is active neither enables nor
// disables them. Only a client that takes the value away does that.
func TestAPutWithoutActiveKeepsIt(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	at := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"ann"}`).body["id"].(string)
	for _, c := range []struct {
		method, body string
		want         any
	}{
		{"PUT", `{"userName":"ann","title":"Engineer"}`, true},
		{"PATCH", patchHead + `{"op":"replace","path":"active","value":false}]}`, false},
		{"PUT", `{"userName":"ann"}`, false},
		{"PUT", `{"userName":"ann","Active":true}`, true},
		// The attributes may stand under the URN of the core schema
		{"PUT", `{"` + scim.SchemaUser + `":{"userName":"ann","active":false}}`, false},
		{"PUT", `{"` + scim.SchemaUser + `":{"userName":"ann"}}`, false},
		{"PUT", `{"userName":"ann","` + strings.ToUpper(scim.SchemaUser) + `":{"ACTIVE":true}}`, true},
		{"PUT", `{"userName":"ann","` + scim.SchemaUser + `":{"active":null}}`, nil},
		{"PUT", `{"userName":"ann","active":true}`, true},
		{"PUT", `{"userName":"ann","active":null}`, nil},
		{"PUT", `{"userName":"ann"}`, nil},
	} {
		r := call(gw, c.method, at, c.body)
		if got := call(gw, "GET", at, "").body["active"]; r.Code != 200 || got != c.want {
			t.Errorf("%s %s: %d, active is %v, want %v", c.method, c.body, r.Code, got, c.want)
		}
	}
}

type recordedChanges struct {
	scim.MemberStore
	changes *[]scim.MemberChange
}

func (w recordedChanges) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	*w.changes = append(*w.changes, c)
	return w.MemberStore.ChangeMembers(ctx, id, c)
}

// A store may put the value of a member or a manager into a URL. So none it
// is given can lead out of there, whether it is to be added or removed.
func TestWhatRefersToAResourceCanBeAnID(t *testing.T) {
	var changes []scim.MemberChange
	b := sqlish.Open().For("acme")
	b.Members = recordedChanges{b.Members, &changes}
	gw := openGateway(t, b, scimgateway.Limits{})
	group := "/hr/Groups/" + call(gw, "POST", "/hr/Groups", `{"displayName":"G","members":[{"value":"a"},{"value":"b"}]}`).body["id"].(string)
	for _, op := range []string{
		`{"op":"remove","path":"members[value eq \"../../Users/victim\"]"}`,
		`{"op":"remove","path":"members","value":[{"value":"../x"},{"value":"a"}]}`,
		`{"op":"remove","path":"members[value eq \"..\" or value eq \"b\"]"}`,
	} {
		if r := call(gw, "PATCH", group, patchHead+op+`]}`); r.Code >= 300 {
			t.Errorf("%s: %d %v", op, r.Code, r.body)
		}
	}
	for _, c := range changes {
		for _, value := range c.Remove {
			if strings.Contains(value, "..") {
				t.Errorf("the store is asked to remove %q", value)
			}
		}
	}
	if got := groupState(gw, group[len("/hr/Groups/"):]); got != "G []" {
		t.Errorf("a and b were removed, the group is %s", got)
	}

	gw = openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	const enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	user := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"ann"}`).body["id"].(string)
	for _, value := range []string{`"../../Users/victim"`, `"m\u0000"`, `{"value":".."}`} {
		body := `{"userName":"eve","` + enterprise + `":{"manager":` + value + `}}`
		for what, r := range map[string]reply{
			"POST":  call(gw, "POST", "/hr/Users", body),
			"PUT":   call(gw, "PUT", user, body),
			"PATCH": call(gw, "PATCH", user, patchHead+`{"op":"add","path":"`+enterprise+`:manager","value":`+value+`}]}`),
		} {
			if r.Code != 400 || r.body["scimType"] != "invalidValue" {
				t.Errorf("%s with the manager %s: %d %v", what, value, r.Code, r.body)
			}
		}
	}
}

// An operation through a filter that finds nothing creates a value only when
// there is something to say about it
func TestNoEmptyValueIsCreated(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	at := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"ann"}`).body["id"].(string)
	for _, c := range []struct{ op, path, value, want string }{
		{"replace", `addresses[type co \"zz\"].primary`, `false`, "null"},
		{"replace", `emails[type co \"zz\"].primary`, `false`, "null"},
		{"replace", `emails[type eq \"home\"].primary`, `false`, `[{"type":"home","value":""}]`},
	} {
		for range 2 {
			if got := call(gw, "PATCH", at, patchHead+`{"op":"`+c.op+`","path":"`+c.path+`","value":`+c.value+`}]}`); got.Code != 200 {
				t.Errorf("%s %s: %d %s", c.op, c.path, got.Code, got.Body)
			}
		}
		name, _, _ := strings.Cut(c.path, "[")
		if got, _ := json.Marshal(call(gw, "GET", at, "").body[name]); string(got) != c.want {
			t.Errorf("%s %s to %s: %s, want %s", c.op, c.path, c.value, got, c.want)
		}
	}
}

// A name that only one extension has means that attribute, in a comparison
// and in a value filter alike
func TestANameWithoutItsURNInAFilter(t *testing.T) {
	b := scimtest.NewMemoryBackend().Backend()
	b.UserType = scim.UserType()
	b.UserType.Extensions = append(b.UserType.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: "urn:acme:hr", Attributes: []*scim.Attribute{
		{Name: "badges", Type: scim.Complex, MultiValued: true, SubAttributes: []*scim.Attribute{{Name: "value"}, {Name: "level", Type: scim.Integer}}},
	}}})
	gw := openGateway(t, b, scimgateway.Limits{})
	if got := call(gw, "POST", "/hr/Users", `{"userName":"ann","urn:acme:hr":{"badges":[{"value":"door","level":12}]}}`); got.Code != 201 {
		t.Fatal(got.Code, got.Body)
	}
	for filter, want := range map[string]float64{
		`badges[level gt 10]`: 1, `badges[level gt 12]`: 0, `not (badges[level gt 12])`: 1, `badges.level gt 10`: 1, `badges[value eq "DOOR" and level le 12]`: 1, `urn:acme:hr:badges[level gt 10]`: 1,
	} {
		if got := call(gw, "GET", "/hr/Users?filter="+url.QueryEscape(filter), ""); got.body["totalResults"] != want {
			t.Errorf("%s: %d with %v results, want %v", filter, got.Code, got.body["totalResults"], want)
		}
	}
}

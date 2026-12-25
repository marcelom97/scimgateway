package scimgateway_test

import (
	"context"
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
			if got := groupState(gw, id); got != "G [a, b]" {
				t.Errorf("the refused requests changed the group to %s", got)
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

// A filter on what the gateway sets is answered, or refused. "Nobody" would
// be a wrong answer.
func TestFiltersOnWhatTheGatewaySets(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	ann := call(gw, "POST", "/hr/Users", `{"userName":"ann"}`).body["id"].(string)
	call(gw, "POST", "/hr/Users", `{"userName":"bob"}`)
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
		{"Users", `meta.resourceType gt "A"`, 2.0},
		{"Users", `meta.resourceType lt "A"`, 0.0},
		{"Users", `meta.resourceType ge "user"`, 2.0},
		{"Users", `meta.resourceType le "user"`, 2.0},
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
	} {
		if r := call(gw, "PATCH", at, patchHead+fmt.Sprintf(op, i)+`]}`); r.Code != 200 || manager(r) != fmt.Sprintf("m%d", i) {
			t.Errorf("%s: %d, the manager is %v %v", op, r.Code, manager(r), r.body["detail"])
		}
	}
	if r := call(gw, "PATCH", at, patchHead+`{"op":"Add","path":"manager","value":[{"value":"x"},{"value":"y"}]}]}`); r.Code != 400 {
		t.Errorf("two managers: %d", r.Code)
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

package scimgateway_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// groupState is a group's name and members, as a GET shows them
func groupState(h http.Handler, id string) string {
	r := call(h, "GET", "/hr/Groups/"+id, "")
	list, _ := r.body["members"].([]any)
	var members []string
	for _, e := range list {
		m := e.(map[string]any)
		s := fmt.Sprint(m["value"])
		for _, part := range []string{"display", "type"} {
			if v, ok := m[part]; ok {
				s += fmt.Sprintf(" %s=%v", part, v)
			}
		}
		members = append(members, s)
	}
	slices.Sort(members)
	return fmt.Sprintf("%v [%s]", r.body["displayName"], strings.Join(members, ", "))
}

// A PATCH does the same to a group whether its members are part of it, or
// belong to a member store that is only told what to add and remove.
func TestMemberPathsAgree(t *testing.T) {
	// The net change of removing a member and adding it again is to have it:
	// a member store keeps it as it is stored
	const again = `{"op":"remove","path":"members[value eq \"a\"]"},{"op":"add","path":"members","value":[{"value":"a","display":"new"}]}`
	for _, ops := range []string{
		`{"op":"add","path":"members","value":[{"Value":"d","DISPLAY":"D"}]}`,
		`{"op":"add","value":{"members":{"VALUE":"d"}}}`,
		`{"op":"replace","path":"members","value":[{"value":null}]}`,
		`{"op":"replace","path":"members","value":{"givenName":null}}`,
		`{"op":"replace","path":"members","value":{"givenName":"x"}}`,
		`{"op":"remove","path":"members","value":[{"Value":"a"},{"display":"B"}]}`,
		`{"op":"remove","path":"members","value":[]}`,
		`{"op":"remove","path":"members","value":null}`,
		`{"op":"remove","path":"members"}`,
		`{"op":"remove","path":"members","value":[{"value":"a"}]}`,
		`{"op":"remove","path":"members","value":[{"value":"A"}]}`,
		`{"op":"remove","path":"members","value":[{"display":"x"}]}`,
		`{"op":"remove","path":"members","value":{"value":"a"}}`,
		`{"op":"remove","path":"members","value":"a"}`,
		`{"op":"add","path":"members","value":[{"value":"d"}]},{"op":"remove","path":"members[value eq \"d\"]"}`,
		`{"op":"remove","path":"members[value eq \"a\"]"},{"op":"add","path":"members","value":[{"value":"a","display":"new"}]}`,
		`{"op":"add","path":"members","value":[{"value":"a","display":"new"}]}`,
		`{"op":"replace","path":"members","value":[{"value":"x"}]},{"op":"add","path":"members","value":[{"value":"y"}]},{"op":"remove","path":"members[value eq \"x\"]"}`,
		`{"op":"add","path":"members","value":[{"value":"d"}]},{"op":"replace","path":"members","value":[{"value":"x"}]}`,
		`{"op":"remove","path":"members[value eq \"a\" or value eq \"b\"]"}`,
		`{"op":"remove","path":"members[value eq \"a\"]"},{"op":"remove","path":"members[value eq \"x\" or value eq \"b\"]"}`,
		`{"op":"remove","path":"members","value":[{"value":"a"}]},{"op":"remove","path":"members","value":[{"value":"x"},{"value":"b"}]}`,
		`{"op":"remove","path":"members[value eq \"a\"]"},{"op":"remove","path":"members","value":[{"value":"b"}]}`,
		`{"op":"remove","path":"members[value eq \"a\"]"},{"op":"remove","path":"members","value":[]}`,
		`{"op":"remove","path":"members[value eq \"a\"]"},{"op":"remove","path":"members"}`,
		`{"op":"remove","path":"members[value eq \"a\" and value eq \"b\"]"}`,
		`{"op":"remove","path":"members[not (value eq \"a\")]"}`,
		`{"op":"remove","path":"members[value ne \"a\"]"}`,
		`{"op":"remove","path":"members[value sw \"a\"]"}`,
		`{"op":"remove","path":"members[display eq \"B\"]"}`,
		`{"op":"remove","path":"members[type eq \"User\"]"}`,
		`{"op":"replace","value":{"displayName":"renamed","members":[{"value":"z"}]}}`,
		`{"op":"add","value":{"displayName":"renamed","members":[{"value":"z"}]}}`,
		`{"op":"replace","value":{"members":null,"displayName":"renamed"}}`,
		`{"op":"replace","value":{"Members":[{"value":"z"}]}}`,
		`{"op":"add","path":"urn:ietf:params:scim:schemas:core:2.0:Group:members","value":[{"value":"z"}]}`,
		`{"op":"add","value":{"urn:ietf:params:scim:schemas:core:2.0:Group:members":[{"value":"z"}]}}`,
		`{"op":"add","value":{"urn:ietf:params:scim:schemas:core:2.0:Group":{"members":[{"value":"z"}]}}}`,
		`{"op":"add","path":" members ","value":[{"value":"z"}]}`,
		`{"op":"add","path":"MEMBERS","value":[{"value":"z"}]}`,
		`{"op":"replace","path":"members[value eq \"a\"].display","value":"Ann"}`,
		`{"op":"replace","path":"members[value eq \"a\"]","value":{"value":"q"}}`,
		`{"op":"add","path":"members[value eq \"q\"]","value":{"value":"q"}}`,
		`{"op":"add","path":"members[value eq \"q\"].display","value":"Q"}`,
		`{"op":"replace","path":"members.display","value":"all"}`,
		`{"op":"remove","path":"members.display"}`,
		`{"op":"remove","path":"members.value"}`,
		`{"op":"replace","path":"members","value":[]}`,
		`{"op":"replace","path":"members","value":null}`,
		`{"op":"replace","path":"members"}`,
		`{"op":"add","path":"members","value":[]}`,
		`{"op":"add","path":"members","value":[{"value":"d"},{"value":"d"},{"value":"D"}]}`,
		`{"op":"replace","path":"members","value":[{"value":"d"},{"value":"d"}]}`,
		`{"op":"add","path":"members","value":[{"value":""}]}`,
		`{"op":"add","path":"members","value":[{"display":"no value"}]}`,
		`{"op":"add","path":"members","value":["d"]}`,
		`{"op":"add","path":"members","value":"d"}`,
		`{"op":"add","path":"members","value":[{"value":"d","type":"Robot"}]}`,
		`{"op":"add","path":"members","value":[{"value":"d","$ref":"https://evil.example/x"}]}`,
		`{"op":"replace","path":"displayName","value":"renamed"},{"op":"remove","path":"members[value eq \"a\"]"}`,
		`{"op":"remove","path":"members[value eq \"a\"]"},{"op":"replace","path":"displayName","value":""}`,
		`{"op":"add","path":"members","value":[{"value":"d"}]},{"op":"remove","path":"displayName"}`,
		`{"op":"remove","path":"members[value eq \"a\"]"},{"op":"remove","path":"members[value eq \"a\"]"}`,
		`{"op":"remove","path":"members[value eq \"a\"]"},{"op":"add","path":"members","value":[{"value":"a"}]},{"op":"remove","path":"members[value eq \"a\"]"}`,
		`{"op":"remove","path":"members[value eq null]"}`,
		`{"op":"remove","path":"members[value eq 5]"}`,
		`{"op":"remove","path":"members[value eq \"a\"].value"}`,
		`{"op":"remove","path":"members[members.value eq \"a\"]"}`,
		`{"op":"remove","path":"members[VALUE eq \"a\"]"}`,
	} {
		var got [2]string
		for i, backend := range []scim.Backend{scimtest.NewMemoryBackend().Backend(), sqlish.Open().For("acme")} {
			gw := openGateway(t, backend, scimgateway.Limits{})
			id := call(gw, "POST", "/hr/Groups", `{"displayName":"g","members":[{"value":"a"},{"value":"b","display":"B"},{"value":"c"}]}`).body["id"].(string)
			r := call(gw, "PATCH", "/hr/Groups/"+id, patchHead+ops+`]}`)
			if got[i] = "done"; r.Code/100 != 2 {
				got[i] = fmt.Sprint(r.Code, " ", r.body["scimType"], " ", r.body["detail"])
			}
			got[i] += ": " + groupState(gw, id)
		}
		if one := `{"op":"add","value":{"members":{"VALUE":"d"}}}`; ops == one && !strings.HasPrefix(got[0], "done: g [a, b display=B, c, d") {
			t.Errorf("%s: %s", ops, got[0])
		}
		if (got[0] == got[1]) == (ops == again) {
			t.Errorf("%s\n\tas one resource:   %s\n\twith member store: %s", ops, got[0], got[1])
		}
	}
}

// noReplace is a group store beside a member store: the gateway has no use for
// its Replace
type noReplace struct {
	scim.Store[scim.Group]
	t *testing.T
}

func (s noReplace) Replace(ctx context.Context, id string, g *scim.Group, o scim.ReplaceOptions) (*scim.Group, error) {
	s.t.Errorf("Replace of a group that has a member store: %+v", g)
	return s.Store.Replace(ctx, id, g, o)
}

// told is a member store that notes what it is told
type told struct {
	scim.MemberStore
	changes *[]scim.MemberChange
}

func (s told) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	*s.changes = append(*s.changes, c)
	return s.MemberStore.ChangeMembers(ctx, id, c)
}

// A member store compares the version it is given with the one it holds. A
// write that began with a read carries the version of that read, and one that
// did not carries what the client named, if anything.
func TestAMemberStoreIsToldTheVersion(t *testing.T) {
	const add, remove = `{"op":"add","path":"members","value":[{"value":"x"}]}`, `{"op":"remove","path":"members[value eq \"a\"]"}`
	const rename, filtered = `{"op":"replace","path":"displayName","value":"new"}`, `{"op":"remove","path":"members[display eq \"B\"]"}`
	for _, c := range []struct {
		name, method, body, ifMatch string
		status                      int
		version                     string
	}{
		{"add a member", "PATCH", patchHead + add + `]}`, "", 204, ""},
		{"add a member, current version", "PATCH", patchHead + add + `]}`, `W/"1"`, 204, "1"},
		{"add a member, old version", "PATCH", patchHead + add + `]}`, `W/"0"`, 412, "0"},
		{"remove a member, old version", "PATCH", patchHead + remove + `]}`, `W/"0"`, 412, "0"},
		{"add a member and rename", "PATCH", patchHead + add + "," + rename + `]}`, "", 204, "1"},
		{"remove by a filter that needs the list", "PATCH", patchHead + filtered + `]}`, "", 204, "1"},
		{"rename", "PATCH", patchHead + rename + `]}`, "", 204, "1"},
		{"rename, old version", "PATCH", patchHead + rename + `]}`, `W/"0"`, 412, ""},
		{"PUT", "PUT", `{"displayName":"new","members":[{"value":"x"}]}`, "", 200, "1"},
	} {
		var changes []scim.MemberChange
		backend := sqlish.Open().For("acme")
		backend.Groups, backend.Members = noReplace{backend.Groups, t}, told{backend.Members, &changes}
		gw := openGateway(t, backend, scimgateway.Limits{})
		id := call(gw, "POST", "/hr/Groups", `{"displayName":"g","members":[{"value":"a"},{"value":"b","display":"B"}]}`).body["id"].(string)
		got := call(gw, c.method, "/hr/Groups/"+id, c.body, func(r *http.Request) {
			if c.ifMatch != "" {
				r.Header.Set("If-Match", c.ifMatch)
			}
		})
		if c.name == "rename, old version" { // found by the read that comes first
			if got.Code != 412 || len(changes) != 0 {
				t.Errorf("%s: %d, the store was told %+v", c.name, got.Code, changes)
			}
			continue
		}
		if c.name == "rename" && len(changes) == 1 {
			if m := changes[0]; m.ReplaceAll || len(m.Add)+len(m.Remove) != 0 || m.Attributes == nil || m.Attributes.DisplayName != "new" {
				t.Errorf("%s: the store was told %+v", c.name, m)
			}
		}
		if got.Code != c.status || len(changes) != 1 || changes[0].ExpectedVersion != c.version {
			t.Errorf("%s: %d, the store was told %+v; want %d and one change with version %q", c.name, got.Code, changes, c.status, c.version)
		}
	}
}

// A PATCH that changes nothing leaves the version, whatever way it takes to
// the store: a client that repeats a request keeps its ETag.
func TestAPatchOfAGroupThatChangesNothing(t *testing.T) {
	const same, absent = `{"op":"replace","path":"displayName","value":"g"}`, `{"op":"remove","path":"members[value eq \"zz\"]"}`
	for name, backend := range map[string]scim.Backend{"as one resource": scimtest.NewMemoryBackend().Backend(), "with a member store": sqlish.Open().For("acme")} {
		gw := openGateway(t, backend, scimgateway.Limits{})
		path := "/hr/Groups/" + call(gw, "POST", "/hr/Groups", `{"displayName":"g","members":[{"value":"a"},{"value":"b","display":"B"}]}`).body["id"].(string)
		before := call(gw, "GET", path, "").Header().Get("ETag")
		for what, ops := range map[string]string{
			"the same name":                                        same,
			"a member who is there":                                `{"op":"add","path":"members","value":[{"value":"a"}]}`,
			"without a member who is not there":                    absent,
			"without members a filter does not find":               `{"op":"remove","path":"members[display eq \"zz\"]"}`,
			"the same name, and without a member who is not there": same + "," + absent,
		} {
			got := call(gw, "PATCH", path, patchHead+ops+`]}`)
			if now := call(gw, "GET", path, "").Header().Get("ETag"); got.Code/100 != 2 || now != before || got.Header().Get("ETag") != before {
				t.Errorf("%s, %s: %d with ETag %s, then %s; want %s", name, what, got.Code, got.Header().Get("ETag"), now, before)
			}
		}
	}
}

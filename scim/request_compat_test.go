package scim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Code outside may convert a PatchOp to a type of its own with the same
// fields, so a patch release adds none, exported or not
var _ = struct {
	Schemas    []string         `json:"schemas"`
	Operations []PatchOperation `json:"Operations"`
}(PatchOp{})

// What identity providers send for large groups stays accepted: one operation
// for each member, and members with all their sub-attributes
func TestLargeMemberChangesStayAccepted(t *testing.T) {
	members := func(n int, ref bool) *Group {
		g := &Group{ID: "g", DisplayName: "G"}
		for i := range n {
			m := MemberRef{Value: fmt.Sprintf("00000000-0000-0000-0000-%012d", i), Display: fmt.Sprint("Member ", i)}
			if ref {
				m.Type, m.Ref = "User", "https://scim.example.com/tenants/7f3a/scim/v2/Users/"+m.Value
			}
			g.Members = append(g.Members, m)
		}
		return g
	}
	add := func(i int) map[string]any {
		return map[string]any{"op": "add", "path": "members", "value": []any{map[string]any{"value": fmt.Sprint("new-", i)}}}
	}
	remove := func(i int) map[string]any {
		return map[string]any{"op": "remove", "path": fmt.Sprintf(`members[value eq "gone-%d"]`, i)}
	}
	for _, c := range []struct {
		name       string
		operations int // also MaxBulkOperations
		group      *Group
		operation  func(int) map[string]any
	}{
		{"adds to 50000 members", 1000, members(50000, false), add},
		{"removals from 20000 members with $ref", 1000, members(20000, true), remove},
		{"3000 removals, with the limit raised", 3000, members(20000, false), remove},
	} {
		t.Run(c.name, func(t *testing.T) {
			mock := newMockPlugin()
			mock.groups["g"] = c.group
			srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
			srv.SetLimits(Limits{MaxBulkOperations: c.operations})
			ops := make([]map[string]any, c.operations)
			for i := range ops {
				ops[i] = c.operation(i)
			}
			body, _ := json.Marshal(map[string]any{"schemas": []string{SchemaPatchOp}, "Operations": ops})
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, httptest.NewRequest("PATCH", "/test/Groups/g", strings.NewReader(string(body))))
			if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
				t.Errorf("%d %.300s", w.Code, w.Body.String())
			}
		})
	}
}

// A bulk request may add members to one group, one with each operation
func TestBulkMemberChangesStayAccepted(t *testing.T) {
	mock := newMockPlugin()
	mock.groups["g"] = &Group{ID: "g", DisplayName: "G"}
	member := func(i int) MemberRef {
		return MemberRef{Value: fmt.Sprintf("00000000-0000-0000-0000-%012d", i), Display: fmt.Sprint("Member ", i)}
	}
	for i := range 2000 {
		mock.groups["g"].Members = append(mock.groups["g"].Members, member(i))
	}
	ops := make([]map[string]any, 1000)
	for i := range ops {
		ops[i] = map[string]any{"method": "PATCH", "path": "/Groups/g", "data": map[string]any{
			"schemas": []string{SchemaPatchOp}, "Operations": []any{map[string]any{"op": "add", "path": "members", "value": []any{member(10000 + i)}}},
		}}
	}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	body, _ := json.Marshal(map[string]any{"schemas": []string{SchemaBulkRequest}, "Operations": ops})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/Bulk", strings.NewReader(string(body))))
	if n := strings.Count(w.Body.String(), `"413"`); n > 0 || len(mock.groups["g"].Members) != 3000 {
		t.Errorf("%d of 1000 are refused, %d members", n, len(mock.groups["g"].Members))
	}
}

// One value for every member of a large group is no amplification
func TestAShortValueForEveryMemberStaysAccepted(t *testing.T) {
	op := map[string]any{"op": "replace", "path": "members.type", "value": "User"}
	if err := NewPatchProcessor().ApplyPatch(largeGroup(100000), patchOf(t, []map[string]any{op})); err != nil {
		t.Error(err)
	}
}

// Of these a browser always asks first, so the application's CORS rules have
// answered
func TestMethodsWithAPreflightAreLeftToCORS(t *testing.T) {
	mock := newMockPlugin()
	mock.users["1"] = &User{ID: "1", UserName: "a"}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	r := httptest.NewRequest("DELETE", "http://scim.example.com/test/Users/1", nil)
	r.Header.Set("Origin", "https://admin.example.com")
	r.Header.Set("Sec-Fetch-Site", "same-site")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Errorf("DELETE: %d %s", w.Code, w.Body.String())
	}
}

func TestApplyPatchChecksTheResourceFirst(t *testing.T) {
	if err := NewPatchProcessor().ApplyPatch(Group{}, nil); err == nil {
		t.Error("a resource that is no pointer is accepted")
	}
}

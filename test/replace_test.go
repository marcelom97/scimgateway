package test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/marcelom97/scimgateway/internal/testutil"
	"github.com/marcelom97/scimgateway/scim"
)

// strictPlugin rejects a userName that is taken, and records deletes
type strictPlugin struct {
	*testutil.MemoryPlugin
	mu      sync.Mutex
	deletes int
}

func (p *strictPlugin) ModifyUser(ctx context.Context, id string, patch *scim.PatchOp) error {
	for _, op := range patch.Operations {
		if strings.Contains(strings.ToLower(mustJSONString(op.Value)), `"username":"taken"`) {
			return scim.ErrUniqueness("userName taken already exists")
		}
	}
	return p.MemoryPlugin.ModifyUser(ctx, id, patch)
}

func (p *strictPlugin) DeleteUser(ctx context.Context, id string) error {
	p.mu.Lock()
	p.deletes++
	p.mu.Unlock()
	return p.MemoryPlugin.DeleteUser(ctx, id)
}

func (p *strictPlugin) DeleteGroup(ctx context.Context, id string) error {
	p.mu.Lock()
	p.deletes++
	p.mu.Unlock()
	return p.MemoryPlugin.DeleteGroup(ctx, id)
}

func mustJSONString(v any) string {
	return string(must(jsonMarshal(v)))
}

// PUT was a delete followed by a create: when the backend rejected the create,
// the user was gone, and every PUT reset meta.created
func TestPutNeverDeletesTheResource(t *testing.T) {
	p := &strictPlugin{MemoryPlugin: testutil.NewMemoryPlugin("sec")}
	h := newSecurityGateway(t, p, nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice", "title": "Engineer"})
	created := decodeBody(t, send(t, h, "GET", "/sec/Users/"+id, nil))["meta"].(map[string]any)["created"]

	rec := send(t, h, "PUT", "/sec/Users/"+id, map[string]any{"userName": "taken"})
	wantStatus(t, rec, http.StatusConflict)

	got := send(t, h, "GET", "/sec/Users/"+id, nil)
	wantStatus(t, got, http.StatusOK)
	if body := decodeBody(t, got); body["userName"] != "alice" || body["title"] != "Engineer" {
		t.Errorf("a rejected PUT changed the user: %v", body)
	}

	rec = send(t, h, "PUT", "/sec/Users/"+id, map[string]any{"userName": "alice2"})
	wantStatus(t, rec, http.StatusOK)
	body := decodeBody(t, rec)
	if body["id"] != id {
		t.Errorf("PUT changed the id to %v", body["id"])
	}
	if meta := body["meta"].(map[string]any); meta["created"] != created {
		t.Errorf("PUT changed meta.created from %v to %v", created, meta["created"])
	}

	if p.deletes != 0 {
		t.Errorf("PUT called DeleteUser %d times", p.deletes)
	}
}

// RFC 7644 section 3.5.1: PUT replaces the resource; attributes the client
// leaves out are cleared, including sub-attributes of complex attributes
func TestPutReplacesTheWholeResource(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{
		"userName": "alice",
		"title":    "Engineer",
		"name":     map[string]any{"givenName": "Alice", "familyName": "Smith"},
		"emails":   []any{map[string]any{"value": "a@example.com"}, map[string]any{"value": "b@example.com"}},
	})

	rec := send(t, h, "PUT", "/sec/Users/"+id, map[string]any{
		"schemas":  []string{scim.SchemaUser},
		"userName": "alice",
		"name":     map[string]any{"givenName": "Alicia"},
		"emails":   []any{map[string]any{"value": "c@example.com"}},
	})
	wantStatus(t, rec, http.StatusOK)

	body := decodeBody(t, send(t, h, "GET", "/sec/Users/"+id, nil))
	if _, ok := body["title"]; ok {
		t.Errorf("title was kept: %v", body["title"])
	}
	if name, _ := body["name"].(map[string]any); name["givenName"] != "Alicia" || name["familyName"] != nil {
		t.Errorf("name = %v, want only givenName Alicia", body["name"])
	}
	if emails, _ := body["emails"].([]any); len(emails) != 1 {
		t.Errorf("emails = %v, want only c@example.com", body["emails"])
	}
}

func TestPutGroupReplacesMembersWithoutDelete(t *testing.T) {
	p := &strictPlugin{MemoryPlugin: testutil.NewMemoryPlugin("sec")}
	h := newSecurityGateway(t, p, nil)
	rec := send(t, h, "POST", "/sec/Groups", map[string]any{"displayName": "Admins", "members": []any{
		map[string]any{"value": "1"}, map[string]any{"value": "2"},
	}})
	id := decodeBody(t, rec)["id"].(string)

	rec = send(t, h, "PUT", "/sec/Groups/"+id, map[string]any{"displayName": "Admins", "members": []any{map[string]any{"value": "3"}}})
	wantStatus(t, rec, http.StatusOK)
	if members, _ := decodeBody(t, rec)["members"].([]any); len(members) != 1 {
		t.Errorf("members = %v, want only 3", members)
	}
	if p.deletes != 0 {
		t.Errorf("PUT called DeleteGroup %d times", p.deletes)
	}
}

// replacingPlugin implements the optional scim.UserReplacer
type replacingPlugin struct {
	*testutil.MemoryPlugin
	mu       sync.Mutex
	replaced []string
	notImpl  bool
}

func (p *replacingPlugin) ReplaceUser(ctx context.Context, id string, user *scim.User) (*scim.User, error) {
	if p.notImpl {
		return nil, scim.ErrNotImplemented("ReplaceUser")
	}
	p.mu.Lock()
	p.replaced = append(p.replaced, id+":"+user.UserName)
	p.mu.Unlock()
	stored, err := p.MemoryPlugin.GetUser(ctx, id, nil)
	if err != nil {
		return nil, err
	}
	meta := stored.Meta
	*stored = *user
	stored.Meta = meta
	return stored, nil
}

func (p *replacingPlugin) ModifyUser(ctx context.Context, id string, patch *scim.PatchOp) error {
	p.mu.Lock()
	p.replaced = append(p.replaced, "modify")
	p.mu.Unlock()
	return p.MemoryPlugin.ModifyUser(ctx, id, patch)
}

func TestPutUsesThePluginsReplaceUser(t *testing.T) {
	p := &replacingPlugin{MemoryPlugin: testutil.NewMemoryPlugin("sec")}
	h := newSecurityGateway(t, p, nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice"})

	wantStatus(t, send(t, h, "PUT", "/sec/Users/"+id, map[string]any{"userName": "bob"}), http.StatusOK)
	if len(p.replaced) != 1 || p.replaced[0] != id+":bob" {
		t.Errorf("calls = %v, want one ReplaceUser for %s with userName bob", p.replaced, id)
	}

	// A plugin can decline with ErrNotImplemented, and the gateway falls back
	p.replaced, p.notImpl = nil, true
	wantStatus(t, send(t, h, "PUT", "/sec/Users/"+id, map[string]any{"userName": "carol"}), http.StatusOK)
	if len(p.replaced) != 1 || p.replaced[0] != "modify" {
		t.Errorf("calls = %v, want the ModifyUser fallback", p.replaced)
	}
	if got := decodeBody(t, send(t, h, "GET", "/sec/Users/"+id, nil))["userName"]; got != "carol" {
		t.Errorf("userName = %v, want carol", got)
	}
}

// Bulk PUT merged the data into the resource instead of replacing it
func TestBulkPutReplacesTheResource(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice", "title": "Engineer"})

	bulk := send(t, h, "POST", "/sec/Bulk", map[string]any{
		"schemas": []string{bulkSchema},
		"Operations": []any{map[string]any{
			"method": "PUT", "path": "/Users/" + id,
			"data": map[string]any{"userName": "alice", "displayName": "Alice"},
		}},
	})
	if ops, _ := decodeBody(t, bulk)["Operations"].([]any); len(ops) != 1 || ops[0].(map[string]any)["status"] != "200" {
		t.Fatalf("bulk PUT: %s", bulk.Body.String())
	}

	body := decodeBody(t, send(t, h, "GET", "/sec/Users/"+id, nil))
	if body["id"] != id || body["displayName"] != "Alice" {
		t.Errorf("bulk PUT result: %v", body)
	}
	if _, ok := body["title"]; ok {
		t.Errorf("bulk PUT kept title: %v", body["title"])
	}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// groups is read-only (RFC 7643 section 4.1.2): ReplaceUser must not get
// the groups a client sent
func TestPutDoesNotPassClientGroupsToReplaceUser(t *testing.T) {
	p := &replacingPlugin{MemoryPlugin: testutil.NewMemoryPlugin("sec")}
	h := newSecurityGateway(t, p, nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice"})

	wantStatus(t, send(t, h, "PUT", "/sec/Users/"+id, map[string]any{
		"userName": "alice",
		"groups":   []any{map[string]any{"value": "admins"}},
	}), http.StatusOK)

	stored, err := p.MemoryPlugin.GetUser(context.Background(), id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Groups) != 0 {
		t.Errorf("ReplaceUser stored the client's groups: %v", stored.Groups)
	}
}

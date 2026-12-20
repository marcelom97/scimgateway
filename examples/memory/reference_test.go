package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/marcelom97/scimgateway"
	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/plugin"
	"github.com/marcelom97/scimgateway/scim"
	"github.com/marcelom97/scimgateway/scimtest"
)

func memoryGateway(t *testing.T) http.Handler {
	t.Helper()
	gw := scimgateway.New(&config.Config{
		Gateway: config.GatewayConfig{BaseURL: "http://localhost"},
		Plugins: []config.PluginConfig{{Name: "m"}},
	})
	gw.RegisterPlugin(New("m"))
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	h, err := gw.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

// The plugin returned its stored structs, which a PATCH then changed in
// place while the server was still reading them: a data race under -race
func TestConcurrentReadsAndPatchesDoNotRace(t *testing.T) {
	h := memoryGateway(t)
	created := do(h, "POST", "/m/Users", `{"userName":"alice","emails":[{"value":"a@example.com"}]}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create: %d", created.Code)
	}
	location := created.Header().Get("Location")
	path := location[strings.Index(location, "/m/"):]

	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			do(h, "GET", path, "")
		}()
		go func() {
			defer wg.Done()
			do(h, "PATCH", path, fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"t%d"}]}`, i))
		}()
	}
	wg.Wait()
}

// The plugin returned plain errors, which the gateway reports as 404 only by
// falling back; the guide asks for scim.ErrNotFound
func TestMissingResourcesAreNotFound(t *testing.T) {
	p := New("m")
	ctx := context.Background()
	var scimErr *scim.SCIMError
	for name, err := range map[string]error{
		"GetUser":     second(p.GetUser(ctx, "x", nil)),
		"ModifyUser":  p.ModifyUser(ctx, "x", &scim.PatchOp{}),
		"DeleteUser":  p.DeleteUser(ctx, "x"),
		"GetGroup":    second(p.GetGroup(ctx, "x", nil)),
		"ModifyGroup": p.ModifyGroup(ctx, "x", &scim.PatchOp{}),
		"DeleteGroup": p.DeleteGroup(ctx, "x"),
	} {
		if !errors.As(err, &scimErr) || scimErr.Status != http.StatusNotFound {
			t.Errorf("%s: %v, want a 404 SCIMError", name, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// userName is unique without case (RFC 7643 section 4.1.1), on create and on
// a rename through PATCH or PUT
func TestUserNameIsUnique(t *testing.T) {
	h := memoryGateway(t)
	if w := do(h, "POST", "/m/Users", `{"userName":"Alice"}`); w.Code != http.StatusCreated {
		t.Fatalf("first create: %d", w.Code)
	}
	if w := do(h, "POST", "/m/Users", `{"userName":"alice"}`); w.Code != http.StatusConflict {
		t.Errorf("duplicate create: %d, want 409", w.Code)
	}
	bob := do(h, "POST", "/m/Users", `{"userName":"bob"}`)
	location := bob.Header().Get("Location")
	path := location[strings.Index(location, "/m/"):]
	if w := do(h, "PATCH", path, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"ALICE"}]}`); w.Code != http.StatusConflict {
		t.Errorf("rename by PATCH: %d, want 409", w.Code)
	}
	if w := do(h, "PUT", path, `{"userName":"alice"}`); w.Code != http.StatusConflict {
		t.Errorf("rename by PUT: %d, want 409", w.Code)
	}
	if w := do(h, "GET", path, ""); !strings.Contains(w.Body.String(), `"userName":"bob"`) {
		t.Errorf("a rejected rename changed the user: %s", w.Body.String())
	}
}

// A failed PATCH must not leave part of its change behind
func TestFailedPatchLeavesTheUserUnchanged(t *testing.T) {
	p := New("m")
	ctx := context.Background()
	user, err := p.CreateUser(ctx, &scim.User{UserName: "carol", Title: "before"})
	if err != nil {
		t.Fatal(err)
	}
	err = p.ModifyUser(ctx, user.ID, &scim.PatchOp{Operations: []scim.PatchOperation{
		{Op: "replace", Path: "title", Value: "after"},
		{Op: "replace", Path: "nosuch[", Value: "x"},
	}})
	if err == nil {
		t.Fatal("invalid PATCH accepted")
	}
	got, _ := p.GetUser(ctx, user.ID, nil)
	if got.Title != "before" {
		t.Errorf("title = %q after a failed PATCH", got.Title)
	}
}

// The plugin keeps the contract the gateway relies on, and passes the
// requests Entra ID, Okta and OneLogin send
func TestPluginContract(t *testing.T) {
	scimtest.TestPlugin(t, func(t *testing.T) plugin.Plugin { return New("memory") })
}

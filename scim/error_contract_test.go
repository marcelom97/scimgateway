package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// failingPlugin returns a plain error, as a backend outage would
type failingPlugin struct{ *mockPlugin }

var errBackendDown = errors.New("dial tcp 10.0.0.5:5432: connection refused")

func (p *failingPlugin) GetUser(ctx context.Context, id string, attributes []string) (*User, error) {
	return nil, errBackendDown
}

func (p *failingPlugin) GetUsers(ctx context.Context, params QueryParams) (*ListResponse[*User], error) {
	return nil, errBackendDown
}

func decodeError(t *testing.T, w *httptest.ResponseRecorder) Error {
	t.Helper()
	var e Error
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("body %q is not a SCIM error: %v", w.Body.String(), err)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/scim+json" {
		t.Errorf("Content-Type %q", ct)
	}
	return e
}

// A plain plugin error on a single resource is 404 by default, with a
// warning that says how to fix it; with StrictPluginErrors it is 500, which
// v2 will make the default
func TestPlainPluginErrorsAndStrictMode(t *testing.T) {
	for _, strict := range []bool{false, true} {
		var logs bytes.Buffer
		srv := NewServerWithLogger("http://localhost", &mockPluginManager{plugin: &failingPlugin{newMockPlugin()}}, slog.New(slog.NewTextHandler(&logs, nil)))
		srv.SetStrictPluginErrors(strict)

		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("GET", "/test/Users/1", nil))
		want := http.StatusNotFound
		if strict {
			want = http.StatusInternalServerError
		}
		if w.Code != want {
			t.Errorf("strict=%v: status %d, want %d", strict, w.Code, want)
		}
		if e := decodeError(t, w); strings.Contains(e.Detail, "10.0.0.5") {
			t.Errorf("strict=%v: backend error sent to the client: %q", strict, e.Detail)
		}
		if !strict && !strings.Contains(logs.String(), "StrictPluginErrors") {
			t.Errorf("the 404 fallback does not say how to fix it:\n%s", logs.String())
		}
	}
}

// RFC 7644 section 3.12 defines the scimType values; internalError and
// invalidMethod are not among them, and a 500 has none
func TestOnlyRFCScimTypes(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: &failingPlugin{newMockPlugin()}})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("GET", "/test/Users", nil))
	if e := decodeError(t, w); w.Code != http.StatusInternalServerError || e.ScimType != "" {
		t.Errorf("list failure: %d scimType %q, want 500 without scimType", w.Code, e.ScimType)
	}
	for _, path := range []string{"/test/.search", "/test/Bulk"} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if e := decodeError(t, w); w.Code != http.StatusMethodNotAllowed || e.ScimType != "" {
			t.Errorf("GET %s: %d scimType %q, want 405 without scimType", path, w.Code, e.ScimType)
		}
	}
}

// RFC 7644 section 3.5.2.2: remove without a path is 400 noTarget. The
// validator said so, but the server sent invalidValue
func TestRemoveWithoutPathIsNoTarget(t *testing.T) {
	mock := newMockPlugin()
	mock.users["1"] = &User{ID: "1", UserName: "a"}
	mock.groups["g"] = &Group{ID: "g", DisplayName: "G"}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	for _, path := range []string{"/test/Users/1", "/test/Groups/g"} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("PATCH", path, strings.NewReader(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove"}]}`)))
		if e := decodeError(t, w); w.Code != http.StatusBadRequest || e.ScimType != ScimTypeNoTarget {
			t.Errorf("%s: %d scimType %q, want 400 noTarget", path, w.Code, e.ScimType)
		}
	}
}

// Unmatched routes and wrong methods were answered by the router in plain
// text
func TestRoutingErrorsAreSCIMErrors(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/test/Nope", http.StatusNotFound},
		{"GET", "/", http.StatusNotFound},
		{"DELETE", "/test/Users", http.StatusMethodNotAllowed},
		{"POST", "/test/Users/1", http.StatusMethodNotAllowed},
	} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		e := decodeError(t, w)
		if w.Code != tc.status || e.Status != fmt.Sprint(tc.status) {
			t.Errorf("%s %s: %d %+v, want %d", tc.method, tc.path, w.Code, e, tc.status)
		}
		if tc.status == http.StatusMethodNotAllowed && w.Header().Get("Allow") == "" {
			t.Errorf("%s %s: 405 without Allow", tc.method, tc.path)
		}
	}
}

// errors.Is and the predicates recognise SCIM errors by status and scimType,
// also when wrapped
func TestErrorPredicates(t *testing.T) {
	notFound := fmt.Errorf("lookup: %w", ErrNotFound("User", "1"))
	if !IsNotFound(notFound) || IsUniqueness(notFound) {
		t.Error("IsNotFound/IsUniqueness on a wrapped ErrNotFound")
	}
	taken := ErrUniqueness("userName taken")
	if !IsUniqueness(taken) || IsNotFound(taken) {
		t.Error("IsUniqueness on ErrUniqueness")
	}
	if IsNotFound(errBackendDown) || IsNotFound(nil) {
		t.Error("IsNotFound on a plain error or nil")
	}
	if !errors.Is(notFound, ErrNotFound("Group", "other")) {
		t.Error("errors.Is does not match two not-found errors")
	}
	if errors.Is(notFound, ErrUniqueness("x")) {
		t.Error("errors.Is matches different errors")
	}
}

// A target without a scimType matches any error with its status, as
// IsNotFound does; one with a scimType matches only that scimType
func TestErrorsIsMatchesLikeThePredicates(t *testing.T) {
	notFoundWithType := NewSCIMError(http.StatusNotFound, "gone", ScimTypeNoTarget)
	if !errors.Is(notFoundWithType, ErrNotFound("", "")) || !IsNotFound(notFoundWithType) {
		t.Error("a 404 with a scimType does not match ErrNotFound")
	}
	if errors.Is(ErrInvalidValue("x"), ErrInvalidSyntax("y")) {
		t.Error("two 400 errors with different scimTypes match")
	}
	if !errors.Is(ErrInvalidValue("x"), NewSCIMError(http.StatusBadRequest, "", "")) {
		t.Error("a 400 does not match a 400 target without scimType")
	}
}

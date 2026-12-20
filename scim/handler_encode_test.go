package scim

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A response that cannot be encoded was sent as its status with a truncated
// body; the status was already written. It is now a 500 SCIM error.
func TestWriteJSONReportsEncodingFailure(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler("http://localhost").WriteJSON(rec, http.StatusOK, map[string]any{"bad": make(chan int)})
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status %d, want 500", rec.Code)
	}
	var body Error
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Status != "500" {
		t.Errorf("body %q is not a SCIM error: %v", rec.Body.String(), err)
	}
}

func TestWriteJSONWritesTheBody(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler("http://localhost").WriteJSON(rec, http.StatusCreated, map[string]string{"id": "1"})
	if rec.Code != http.StatusCreated || rec.Body.String() != "{\"id\":\"1\"}\n" {
		t.Errorf("got %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/scim+json" {
		t.Errorf("Content-Type %q", ct)
	}
}

// The 500 must not keep headers that described the response that failed
func TestEncodingFailureDropsResourceHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.Header().Set("ETag", `W/"x"`)
	rec.Header().Set("Location", "http://localhost/test/Users/1")
	NewHandler("http://localhost").WriteJSON(rec, http.StatusCreated, map[string]any{"bad": make(chan int)})
	if rec.Header().Get("ETag") != "" || rec.Header().Get("Location") != "" {
		t.Errorf("headers kept: %v", rec.Header())
	}
}

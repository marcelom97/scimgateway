package test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/internal/testutil"
	"github.com/marcelom97/scimgateway/scim"
)

func bulk(t *testing.T, h http.Handler, ops ...map[string]any) []map[string]any {
	t.Helper()
	list := make([]any, len(ops))
	for i, op := range ops {
		list[i] = op
	}
	rec := send(t, h, "POST", "/sec/Bulk", map[string]any{"schemas": []string{bulkSchema}, "Operations": list})
	wantStatus(t, rec, http.StatusOK)
	var results []map[string]any
	for _, r := range decodeBody(t, rec)["Operations"].([]any) {
		results = append(results, r.(map[string]any))
	}
	return results
}

// Every bulk failure was "400" with a bare detail; a uniqueness conflict must be
// 409 with a SCIM error body (RFC 7644 section 3.7.3)
func TestBulkErrorsKeepTheirStatusAndSCIMBody(t *testing.T) {
	p := failingPlugin{MemoryPlugin: testutil.NewMemoryPlugin("sec"), err: scim.ErrUniqueness("userName alice already exists")}
	h := newSecurityGateway(t, p, nil)

	results := bulk(t, h, map[string]any{"method": "POST", "path": "/Users", "bulkId": "a", "data": map[string]any{"userName": "alice"}})
	if results[0]["status"] != "409" {
		t.Errorf("status = %v, want 409", results[0]["status"])
	}
	response, _ := results[0]["response"].(map[string]any)
	if response["scimType"] != "uniqueness" || response["status"] != "409" || response["schemas"] == nil {
		t.Errorf("response = %v, want a SCIM error with scimType uniqueness", response)
	}
}

func TestBulkInvalidOperationsAreRejected(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)

	results := bulk(t, h,
		map[string]any{"method": "POST", "path": "/Widgets", "data": map[string]any{"name": "x"}},
		map[string]any{"method": "FETCH", "path": "/Users"},
		map[string]any{"method": "PUT", "path": "/Users", "data": map[string]any{"userName": "x"}},
		map[string]any{"method": "POST", "path": "/Users", "data": map[string]any{"displayName": "no userName"}},
		map[string]any{"method": "POST", "path": "/Groups", "data": map[string]any{"members": []any{}}},
	)
	for i, result := range results {
		if result["status"] != "400" {
			t.Errorf("operation %d: status %v, want 400; %v", i, result["status"], result["response"])
		}
	}
}

// Path substitution used strings.ReplaceAll over a map, so with bulkIds user1
// and user10, "bulkId:user10" could become "<id of user1>0"
func TestBulkIDReferencesMatchExactly(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)

	for round := range 20 {
		// userName is unique, so each round creates new users; the bulkIds
		// are the same in every round
		ops := []map[string]any{}
		for _, id := range []string{"user1", "user10"} {
			ops = append(ops, map[string]any{"method": "POST", "path": "/Users", "bulkId": id, "data": map[string]any{"userName": fmt.Sprintf("%s-%d", id, round)}})
		}
		ops = append(ops, map[string]any{"method": "PATCH", "path": "/Users/bulkId:user10", "data": map[string]any{
			"Operations": []any{map[string]any{"op": "replace", "path": "displayName", "value": "ten"}},
		}})

		results := bulk(t, h, ops...)
		if results[2]["status"] != "204" {
			t.Fatalf("PATCH by bulkId: status %v %v", results[2]["status"], results[2]["response"])
		}
		location := results[1]["location"].(string)
		got := decodeBody(t, send(t, h, "GET", strings.TrimPrefix(location, "http://localhost:8080"), nil))
		if got["displayName"] != "ten" {
			t.Fatalf("bulkId:user10 did not resolve to user10: %v", got)
		}
	}
}

// An unresolved bulkId was stored literally, as a member "bulkId:nope"
func TestBulkUnresolvedBulkIDFails(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)

	results := bulk(t, h, map[string]any{"method": "POST", "path": "/Groups", "bulkId": "g", "data": map[string]any{
		"displayName": "Admins", "members": []any{map[string]any{"value": "bulkId:nope"}},
	}})
	if results[0]["status"] != "409" {
		t.Errorf("status = %v, want 409; %v", results[0]["status"], results[0]["response"])
	}

	list := decodeBody(t, send(t, h, "GET", "/sec/Groups", nil))
	if list["totalResults"] != float64(0) {
		t.Errorf("a group was created with an unresolved member: %v", list)
	}
}

// RFC 7644 section 3.7: "version" in an operation is checked like If-Match
func TestBulkVersionIsChecked(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice"})
	etag := send(t, h, "GET", "/sec/Users/"+id, nil).Header().Get("ETag")

	patch := map[string]any{"Operations": []any{map[string]any{"op": "replace", "path": "displayName", "value": "x"}}}
	results := bulk(t, h,
		map[string]any{"method": "PATCH", "path": "/Users/" + id, "version": `W/"stale"`, "data": patch},
		map[string]any{"method": "DELETE", "path": "/Users/" + id, "version": `W/"stale"`},
	)
	for i, result := range results {
		if result["status"] != "412" {
			t.Errorf("operation %d with a stale version: status %v, want 412", i, result["status"])
		}
		// RFC 7644 section 3.7.3: location is required except for a failed POST
		if result["location"] != "http://localhost:8080/sec/Users/"+id {
			t.Errorf("operation %d: location %v", i, result["location"])
		}
	}

	results = bulk(t, h, map[string]any{"method": "PATCH", "path": "/Users/" + id, "version": etag, "data": patch})
	if results[0]["status"] != "204" {
		t.Errorf("PATCH with the current version: status %v %v", results[0]["status"], results[0]["response"])
	}
}

func TestBulkSuccessesHaveLocation(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice"})
	location := fmt.Sprintf("http://localhost:8080/sec/Users/%s", id)

	results := bulk(t, h,
		map[string]any{"method": "PUT", "path": "/Users/" + id, "data": map[string]any{"userName": "alice"}},
		map[string]any{"method": "PATCH", "path": "/Users/" + id, "data": map[string]any{
			"Operations": []any{map[string]any{"op": "replace", "path": "displayName", "value": "x"}},
		}},
		map[string]any{"method": "DELETE", "path": "/Users/" + id},
	)
	for i, result := range results {
		if result["location"] != location {
			t.Errorf("operation %d (%v): location %v, want %s", i, result["status"], result["location"], location)
		}
	}
}

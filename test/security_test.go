package test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/marcelom97/scimgateway"
	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/internal/testutil"
	"github.com/marcelom97/scimgateway/plugin"
	"github.com/marcelom97/scimgateway/scim"
)

const (
	searchSchema = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
	bulkSchema   = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
	secret       = "Sup3rSecret!"
)

func newSecurityGateway(t *testing.T, p plugin.Plugin, logger *slog.Logger) http.Handler {
	t.Helper()
	cfg := &config.Config{
		Gateway: config.GatewayConfig{BaseURL: "http://localhost:8080"},
		Plugins: []config.PluginConfig{{Name: p.Name()}},
	}
	gw := scimgateway.New(cfg)
	gw.SetLogger(logger)
	gw.RegisterPlugin(p)
	if err := gw.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	h, err := gw.Handler()
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}
	return h
}

// send serves one request. body is sent as is when it is a string, and as JSON otherwise.
func send(t *testing.T, h http.Handler, method, target string, body any, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	switch b := body.(type) {
	case nil:
		reader = bytes.NewReader(nil)
	case string:
		reader = bytes.NewReader([]byte(b))
	default:
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, target, reader)
	req.Header.Set("Content-Type", "application/scim+json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return m
}

func createUser(t *testing.T, h http.Handler, plugin string, user map[string]any) string {
	t.Helper()
	rec := send(t, h, "POST", "/"+plugin+"/Users", user)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", rec.Code, rec.Body.String())
	}
	return decodeBody(t, rec)["id"].(string)
}

func wantStatus(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status {
		t.Errorf("status = %d, want %d; body %s", rec.Code, status, rec.Body.String())
	}
}

// copyingPlugin returns copies of what it stores, as any database-backed plugin does
type copyingPlugin struct {
	*testutil.MemoryPlugin
}

func copyOf[T any](t T) T {
	var out T
	data, _ := json.Marshal(t)
	_ = json.Unmarshal(data, &out)
	return out
}

func (p copyingPlugin) GetUser(ctx context.Context, id string, attrs []string) (*scim.User, error) {
	user, err := p.MemoryPlugin.GetUser(ctx, id, attrs)
	if err != nil {
		return nil, err
	}
	return copyOf(user), nil
}

func (p copyingPlugin) CreateUser(ctx context.Context, user *scim.User) (*scim.User, error) {
	created, err := p.MemoryPlugin.CreateUser(ctx, user)
	if err != nil {
		return nil, err
	}
	return copyOf(created), nil
}

// failingPlugin returns errors that describe its backend
type failingPlugin struct {
	*testutil.MemoryPlugin
	err error
}

func (p failingPlugin) GetUsers(context.Context, scim.QueryParams) ([]*scim.User, error) {
	return nil, p.err
}

func (p failingPlugin) GetUser(context.Context, string, []string) (*scim.User, error) {
	return nil, p.err
}

func (p failingPlugin) CreateUser(context.Context, *scim.User) (*scim.User, error) {
	return nil, p.err
}

// The filters and path that used to end the process with a stack overflow
func TestMalformedFilterRequestsAreRejected(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice", "emails": []any{map[string]any{"value": "a@example.com"}}})

	wantStatus(t, send(t, h, "GET", "/sec/Users?filter=emails%5B%5D%20pr", nil), http.StatusBadRequest)
	wantStatus(t, send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}, "filter": "[a] pr"}), http.StatusBadRequest)
	wantStatus(t, send(t, h, "PATCH", "/sec/Users/"+id, map[string]any{
		"schemas":    []string{scim.SchemaPatchOp},
		"Operations": []any{map[string]any{"op": "remove", "path": "emails[x[\tpr]"}},
	}), http.StatusBadRequest)
}

// RFC 7643 section 4.1.1: a password "SHALL NOT be returnable by a service provider"
func TestPasswordIsNeverReturned(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)

	responses := map[string]*httptest.ResponseRecorder{}
	responses["POST"] = send(t, h, "POST", "/sec/Users", map[string]any{"userName": "alice", "password": secret})
	id := decodeBody(t, responses["POST"])["id"].(string)

	responses["GET"] = send(t, h, "GET", "/sec/Users/"+id, nil)
	responses["GET attributes"] = send(t, h, "GET", "/sec/Users/"+id+"?attributes=password,userName", nil)
	responses["list"] = send(t, h, "GET", "/sec/Users", nil)
	responses["list attributes"] = send(t, h, "GET", "/sec/Users?attributes=password", nil)
	responses["search"] = send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}})
	responses["PATCH"] = send(t, h, "PATCH", "/sec/Users/"+id, map[string]any{
		"schemas":    []string{scim.SchemaPatchOp},
		"Operations": []any{map[string]any{"op": "replace", "path": "displayName", "value": "Alice"}},
	})
	responses["PUT"] = send(t, h, "PUT", "/sec/Users/"+id, map[string]any{"userName": "alice", "password": secret})
	responses["bulk"] = send(t, h, "POST", "/sec/Bulk", map[string]any{
		"schemas": []string{bulkSchema},
		"Operations": []any{map[string]any{
			"method": "POST", "path": "/Users", "bulkId": "b1",
			"data": map[string]any{"userName": "bob", "password": secret},
		}},
	})

	for name, rec := range responses {
		if rec.Code >= 300 {
			t.Errorf("%s: status %d %s", name, rec.Code, rec.Body.String())
		}
		if body := rec.Body.String(); strings.Contains(body, secret) || strings.Contains(body, `"password"`) {
			t.Errorf("%s: response contains the password: %s", name, body)
		}
	}
}

// Filtering or sorting on the password would let a client recover it one
// character at a time, even though it is never returned
func TestPasswordCannotBeFilteredOrSorted(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	createUser(t, h, "sec", map[string]any{"userName": "alice", "password": secret})

	for _, query := range []string{
		"filter=password%20pr",
		"filter=password%20sw%20%22Sup%22",
		"filter=PASSWORD%20pr",
		"filter=userName%20eq%20%22x%22%20or%20password%20sw%20%22S%22",
		"filter=not%20(password%20pr)",
		"filter=urn:ietf:params:scim:schemas:core:2.0:User:password%20sw%20%22S%22",
		"filter=URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:USER:PASSWORD%20pr",
		"sortBy=password",
	} {
		wantStatus(t, send(t, h, "GET", "/sec/Users?"+query, nil), http.StatusBadRequest)
		wantStatus(t, send(t, h, "GET", "/sec/Groups?"+query, nil), http.StatusBadRequest)
	}

	wantStatus(t, send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}, "filter": `password sw "S"`}), http.StatusBadRequest)
	wantStatus(t, send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}, "sortBy": "password"}), http.StatusBadRequest)
}

// The ETag was a hash of the whole resource including the password, and every
// other attribute is returned, so a client could test password guesses offline
func TestETagDoesNotDependOnPassword(t *testing.T) {
	mem := testutil.NewMemoryPlugin("sec")
	h := newSecurityGateway(t, mem, nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice", "password": "first"})

	before := send(t, h, "GET", "/sec/Users/"+id, nil).Header().Get("ETag")

	stored, err := mem.GetUser(context.Background(), id, nil)
	if err != nil {
		t.Fatal(err)
	}
	stored.Password = "second"

	if after := send(t, h, "GET", "/sec/Users/"+id, nil).Header().Get("ETag"); after != before {
		t.Errorf("ETag changed with the password alone: %s -> %s", before, after)
	}
}

// RFC 7643 section 3.1: id is assigned by the service provider. A client-supplied
// id let a POST overwrite another resource in plugins that keep a given id.
func TestClientSuppliedIDIsIgnoredOnCreate(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	victim := createUser(t, h, "sec", map[string]any{"userName": "victim"})

	rec := send(t, h, "POST", "/sec/Users", map[string]any{"id": victim, "userName": "mallory"})
	wantStatus(t, rec, http.StatusCreated)
	if got := decodeBody(t, rec)["id"]; got == victim {
		t.Errorf("POST kept the client-supplied id %q", victim)
	}

	bulk := send(t, h, "POST", "/sec/Bulk", map[string]any{
		"schemas": []string{bulkSchema},
		"Operations": []any{map[string]any{
			"method": "POST", "path": "/Users", "bulkId": "b1",
			"data": map[string]any{"id": victim, "userName": "mallory2"},
		}},
	})
	wantStatus(t, bulk, http.StatusOK)

	got := decodeBody(t, send(t, h, "GET", "/sec/Users/"+victim, nil))
	if got["userName"] != "victim" {
		t.Errorf("victim was overwritten: %v", got)
	}

	group := send(t, h, "POST", "/sec/Groups", map[string]any{"displayName": "admins"})
	groupID := decodeBody(t, group)["id"].(string)
	rec = send(t, h, "POST", "/sec/Groups", map[string]any{"id": groupID, "displayName": "mallory"})
	wantStatus(t, rec, http.StatusCreated)
	if got := decodeBody(t, send(t, h, "GET", "/sec/Groups/"+groupID, nil)); got["displayName"] != "admins" {
		t.Errorf("group was overwritten: %v", got)
	}
}

func TestReadOnlyAttributesCannotBeChangedOverHTTP(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice"})

	rec := send(t, h, "PATCH", "/sec/Users/"+id, map[string]any{
		"schemas":    []string{scim.SchemaPatchOp},
		"Operations": []any{map[string]any{"op": "replace", "path": "id", "value": "other"}},
	})
	wantStatus(t, rec, http.StatusBadRequest)
	if got := decodeBody(t, rec)["scimType"]; got != "mutability" {
		t.Errorf("scimType = %v, want mutability", got)
	}

	// Bulk PUT sent the decoded user as a path-less replace, which wrote "id": ""
	bulk := send(t, h, "POST", "/sec/Bulk", map[string]any{
		"schemas": []string{bulkSchema},
		"Operations": []any{map[string]any{
			"method": "PUT", "path": "/Users/" + id,
			"data": map[string]any{"userName": "alice", "displayName": "Alice"},
		}},
	})
	wantStatus(t, bulk, http.StatusOK)

	got := send(t, h, "GET", "/sec/Users/"+id, nil)
	wantStatus(t, got, http.StatusOK)
	if body := decodeBody(t, got); body["id"] != id || body["meta"] == nil {
		t.Errorf("bulk PUT changed id or meta: %v", body)
	}
}

// Plugin errors that are not *scim.SCIMError can describe the backend
// (hosts, SQL, file paths). SECURITY.md promises they are not sent to clients.
func TestPluginErrorDetailsAreNotSentToClients(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	p := failingPlugin{
		MemoryPlugin: testutil.NewMemoryPlugin("sec"),
		err:          fmt.Errorf("pq: connection refused to db.internal:5432"),
	}
	h := newSecurityGateway(t, p, logger)

	requests := []struct {
		method, target string
		body           any
		status         int
	}{
		{"GET", "/sec/Users/123", nil, http.StatusNotFound},
		{"GET", "/sec/Users", nil, http.StatusInternalServerError},
		{"POST", "/sec/Users", map[string]any{"userName": "alice"}, http.StatusInternalServerError},
		{"DELETE", "/sec/Users/123", nil, http.StatusNotFound},
		{"PUT", "/sec/Users/123", map[string]any{"userName": "alice"}, http.StatusNotFound},
		{"PATCH", "/sec/Users/123", map[string]any{
			"schemas":    []string{scim.SchemaPatchOp},
			"Operations": []any{map[string]any{"op": "replace", "path": "displayName", "value": "x"}},
		}, http.StatusNotFound},
		{"POST", "/sec/Bulk", map[string]any{
			"schemas":    []string{bulkSchema},
			"Operations": []any{map[string]any{"method": "POST", "path": "/Users", "data": map[string]any{"userName": "bob"}}},
		}, http.StatusOK},
	}

	for _, req := range requests {
		rec := send(t, h, req.method, req.target, req.body)
		wantStatus(t, rec, req.status)
		if strings.Contains(rec.Body.String(), "db.internal") {
			t.Errorf("%s %s: response contains the backend error: %s", req.method, req.target, rec.Body.String())
		}
	}

	if !strings.Contains(logs.String(), "db.internal") {
		t.Errorf("backend error was not logged for the operator; logs:\n%s", logs.String())
	}
}

// A plugin that wraps a *scim.SCIMError used to get a 500
func TestWrappedSCIMErrorKeepsItsStatus(t *testing.T) {
	p := failingPlugin{
		MemoryPlugin: testutil.NewMemoryPlugin("sec"),
		err:          fmt.Errorf("create user: %w", scim.ErrUniqueness("userName is taken")),
	}
	h := newSecurityGateway(t, p, nil)

	rec := send(t, h, "POST", "/sec/Users", map[string]any{"userName": "alice"})
	wantStatus(t, rec, http.StatusConflict)
	if got := decodeBody(t, rec)["scimType"]; got != "uniqueness" {
		t.Errorf("scimType = %v, want uniqueness", got)
	}
}

func TestRequestSizeLimits(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)

	big := `{"userName":"alice","displayName":"` + strings.Repeat("x", 10<<20) + `"}`
	wantStatus(t, send(t, h, "POST", "/sec/Users", big), http.StatusRequestEntityTooLarge)

	// RFC 7644 section 3.7.4: exceeding maxPayloadSize or maxOperations is 413
	bigBulk := `{"schemas":["` + bulkSchema + `"],"Operations":[{"method":"POST","path":"/Users","data":{"userName":"` +
		strings.Repeat("x", 1<<20) + `"}}]}`
	wantStatus(t, send(t, h, "POST", "/sec/Bulk", bigBulk), http.StatusRequestEntityTooLarge)

	ops := make([]any, 1001)
	for i := range ops {
		ops[i] = map[string]any{"method": "DELETE", "path": fmt.Sprintf("/Users/%d", i)}
	}
	wantStatus(t, send(t, h, "POST", "/sec/Bulk", map[string]any{"schemas": []string{bulkSchema}, "Operations": ops}), http.StatusRequestEntityTooLarge)
	wantStatus(t, send(t, h, "POST", "/sec/Bulk", map[string]any{"schemas": []string{bulkSchema}, "Operations": ops[:1000]}), http.StatusOK)
}

func TestPaginationLimits(t *testing.T) {
	mem := testutil.NewMemoryPlugin("sec")
	for i := range 1001 {
		if _, err := mem.CreateUser(context.Background(), &scim.User{UserName: fmt.Sprintf("user%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	h := newSecurityGateway(t, mem, nil)

	// ServiceProviderConfig advertises filter.maxResults = 1000
	rec := send(t, h, "GET", "/sec/Users?count=5000", nil)
	wantStatus(t, rec, http.StatusOK)
	if got := decodeBody(t, rec)["itemsPerPage"]; got != float64(1000) {
		t.Errorf("itemsPerPage = %v, want 1000", got)
	}

	// These overflowed or went negative inside the pagination code and panicked
	wantStatus(t, send(t, h, "GET", "/sec/Users?startIndex=2&count=9223372036854775807", nil), http.StatusOK)
	wantStatus(t, send(t, h, "GET", "/sec/Users?startIndex=9223372036854775807", nil), http.StatusOK)
	wantStatus(t, send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}, "count": -1}), http.StatusOK)
	wantStatus(t, send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}, "startIndex": 2, "count": 9223372036854775807}), http.StatusOK)

	rec = send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}, "count": 5000})
	wantStatus(t, rec, http.StatusOK)
	if got := decodeBody(t, rec)["itemsPerPage"]; got != float64(1000) {
		t.Errorf("search itemsPerPage = %v, want 1000", got)
	}
}

// The server wrote meta.version and meta.location into the object the plugin
// returned, so concurrent requests for one user raced. Run with -race.
func TestConcurrentRequestsDoNotWriteToPluginObjects(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice"})

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				send(t, h, "GET", "/sec/Users/"+id, nil)
				send(t, h, "GET", "/sec/Users", nil)
			}
		})
	}
	wg.Wait()
}

// With a plugin that returns copies, meta.location was only ever set on the POST
// response, so the ETag from POST never matched again
func TestETagAndLocationAreStableAcrossRequests(t *testing.T) {
	h := newSecurityGateway(t, copyingPlugin{testutil.NewMemoryPlugin("sec")}, nil)

	created := send(t, h, "POST", "/sec/Users", map[string]any{"userName": "alice"})
	wantStatus(t, created, http.StatusCreated)
	id := decodeBody(t, created)["id"].(string)
	location := created.Header().Get("Location")

	got := send(t, h, "GET", "/sec/Users/"+id, nil)
	if etag := got.Header().Get("ETag"); etag != created.Header().Get("ETag") {
		t.Errorf("GET ETag %s differs from POST ETag %s for an unchanged user", etag, created.Header().Get("ETag"))
	}
	meta, _ := decodeBody(t, got)["meta"].(map[string]any)
	if meta["location"] != location {
		t.Errorf("GET meta.location = %v, want %v", meta["location"], location)
	}

	patch := send(t, h, "PATCH", "/sec/Users/"+id, map[string]any{
		"schemas":    []string{scim.SchemaPatchOp},
		"Operations": []any{map[string]any{"op": "replace", "path": "displayName", "value": "Alice"}},
	}, "If-Match", created.Header().Get("ETag"))
	wantStatus(t, patch, http.StatusOK)
}

// patchRecordingPlugin applies PATCH itself, as a plugin that maps operations to
// SQL or LDAP does, and records what it receives
type patchRecordingPlugin struct {
	*testutil.MemoryPlugin
	mu      sync.Mutex
	patches []scim.PatchOperation
}

func (p *patchRecordingPlugin) ModifyUser(ctx context.Context, id string, patch *scim.PatchOp) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.patches = append(p.patches, patch.Operations...)
	return nil
}

// The gateway, not only scim.PatchProcessor, must keep id and meta away from
// plugins: a plugin that applies operations itself would otherwise let a client
// replace the id
func TestGatewayRejectsReadOnlyPatchBeforePlugin(t *testing.T) {
	p := &patchRecordingPlugin{MemoryPlugin: testutil.NewMemoryPlugin("sec")}
	h := newSecurityGateway(t, p, nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice"})

	for _, op := range []map[string]any{
		{"op": "replace", "path": "id", "value": "someone-else"},
		{"op": "remove", "path": "meta"},
		{"op": "replace", "path": scim.SchemaUser + ":meta.created", "value": "1999-01-01T00:00:00Z"},
		{"op": "remove", "path": `emails[type eq "work"`},
	} {
		patch := map[string]any{"schemas": []string{scim.SchemaPatchOp}, "Operations": []any{op}}
		wantStatus(t, send(t, h, "PATCH", "/sec/Users/"+id, patch), http.StatusBadRequest)

		bulk := send(t, h, "POST", "/sec/Bulk", map[string]any{
			"schemas":    []string{bulkSchema},
			"Operations": []any{map[string]any{"method": "PATCH", "path": "/Users/" + id, "data": patch}},
		})
		ops, _ := decodeBody(t, bulk)["Operations"].([]any)
		if len(ops) != 1 || ops[0].(map[string]any)["status"] != "400" {
			t.Errorf("bulk PATCH %v: got %s, want operation status 400", op, bulk.Body.String())
		}
	}

	// Bulk PATCH skipped the validation a plain PATCH applies
	bulk := send(t, h, "POST", "/sec/Bulk", map[string]any{
		"schemas": []string{bulkSchema},
		"Operations": []any{map[string]any{"method": "PATCH", "path": "/Users/" + id, "data": map[string]any{
			"schemas": []string{scim.SchemaPatchOp}, "Operations": []any{map[string]any{"op": "move", "path": "x"}},
		}}},
	})
	if ops, _ := decodeBody(t, bulk)["Operations"].([]any); len(ops) != 1 || ops[0].(map[string]any)["status"] != "400" {
		t.Errorf("bulk PATCH with an invalid op: %s, want operation status 400", bulk.Body.String())
	}

	if len(p.patches) != 0 {
		t.Errorf("plugin received rejected operations: %+v", p.patches)
	}

	// Without a path, id and meta are removed from the value before the plugin sees it
	wantStatus(t, send(t, h, "PATCH", "/sec/Users/"+id, map[string]any{
		"schemas":    []string{scim.SchemaPatchOp},
		"Operations": []any{map[string]any{"op": "replace", "value": map[string]any{"id": "x", "Meta": nil, "displayName": "Alice"}}},
	}), http.StatusOK)
	if len(p.patches) != 1 {
		t.Fatalf("plugin received %d operations, want 1", len(p.patches))
	}
	value, _ := p.patches[0].Value.(map[string]any)
	if _, ok := value["id"]; ok {
		t.Errorf("plugin received id in a path-less value: %v", value)
	}
	if _, ok := value["Meta"]; ok {
		t.Errorf("plugin received meta in a path-less value: %v", value)
	}
	if value["displayName"] != "Alice" {
		t.Errorf("displayName was dropped: %v", value)
	}
}

// GET no longer returns the password, so a client that reads, edits and PUTs a
// user back would clear it, because PUT replaces the whole resource
func TestPutKeepsPasswordWhenOmitted(t *testing.T) {
	mem := testutil.NewMemoryPlugin("sec")
	h := newSecurityGateway(t, mem, nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice", "password": "first"})

	wantStatus(t, send(t, h, "PUT", "/sec/Users/"+id, map[string]any{"userName": "alice", "displayName": "Alice"}), http.StatusOK)
	if stored, _ := mem.GetUser(context.Background(), id, nil); stored == nil || stored.Password != "first" {
		t.Errorf("PUT without a password changed the stored password to %q", stored.Password)
	}

	wantStatus(t, send(t, h, "PUT", "/sec/Users/"+id, map[string]any{"userName": "alice", "password": "second"}), http.StatusOK)
	if stored, _ := mem.GetUser(context.Background(), id, nil); stored == nil || stored.Password != "second" {
		t.Errorf("PUT with a password stored %q, want %q", stored.Password, "second")
	}
}

// A chunked body has no Content-Length, so only reading enforces the limit
func TestChunkedBodyOverLimitIsRejected(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)

	body := `{"userName":"alice","displayName":"` + strings.Repeat("x", 10<<20) + `"}`
	req := httptest.NewRequest("POST", "/sec/Users", strings.NewReader(body))
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	wantStatus(t, rec, http.StatusRequestEntityTooLarge)
}

func TestSearchLogsPluginErrors(t *testing.T) {
	var logs bytes.Buffer
	p := failingPlugin{MemoryPlugin: testutil.NewMemoryPlugin("sec"), err: fmt.Errorf("ldap: connection refused to ldap.internal:636")}
	h := newSecurityGateway(t, p, slog.New(slog.NewTextHandler(&logs, nil)))

	rec := send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}})
	if strings.Contains(rec.Body.String(), "ldap.internal") {
		t.Errorf("search response contains the backend error: %s", rec.Body.String())
	}
	if !strings.Contains(logs.String(), "ldap.internal") {
		t.Errorf("search did not log the plugin error; logs:\n%s", logs.String())
	}
}

// RFC 7644's bulk example sends PATCH data without "schemas"; v1.1.0 accepted it
func TestBulkPatchWithoutSchemasIsAccepted(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice"})

	bulk := send(t, h, "POST", "/sec/Bulk", map[string]any{
		"schemas": []string{bulkSchema},
		"Operations": []any{map[string]any{"method": "PATCH", "path": "/Users/" + id, "data": map[string]any{
			"Operations": []any{map[string]any{"op": "replace", "path": "displayName", "value": "Alice"}},
		}}},
	})
	if ops, _ := decodeBody(t, bulk)["Operations"].([]any); len(ops) != 1 || ops[0].(map[string]any)["status"] != "204" {
		t.Errorf("bulk PATCH without schemas: %s, want operation status 204", bulk.Body.String())
	}
}

package scimgateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// logged returns a gateway and a function that returns the log records since
// its last call
func logged(t *testing.T, b scim.Backend, level slog.Level) (*scimgateway.Gateway, func() []map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com", Logger: slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level}))})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Mount("hr", b, auth.Bearer("a-long-enough-token")); err != nil {
		t.Fatal(err)
	}
	return gw, func() []map[string]any {
		var out []map[string]any
		for line := range strings.Lines(buf.String()) {
			var record map[string]any
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(line, "BodyReadTimeout") { // httptest.ResponseRecorder has no deadlines
				out = append(out, record)
			}
		}
		buf.Reset()
		return out
	}
}

// Every request is one record, at a level that says how it ended, as in v1
func TestEveryRequestIsLogged(t *testing.T) {
	gw, records := logged(t, scimtest.NewMemoryBackend().Backend(), slog.LevelInfo)
	token := bearer("a-long-enough-token")
	created := call(gw, "POST", "/hr/Users", `{"userName":"ann"}`, token)
	id, _ := created.body["id"].(string)
	records()
	for _, c := range []struct {
		method, path string
		status       float64
		level        string
	}{
		{"GET", "/hr/Users/" + id, 200, "INFO"}, {"GET", "/hr/ServiceProviderConfig", 200, "INFO"}, {"GET", "/hr/Users/nobody", 404, "WARN"}, {"GET", "/nothing/Users", 404, "WARN"},
		{"PUT", "/hr/Bulk", 405, "WARN"}, {"DELETE", "/hr/Users/" + id, 204, "INFO"},
	} {
		call(gw, c.method, c.path, "", token)
		got := records()
		if len(got) != 1 {
			t.Errorf("%s %s: %d records %v", c.method, c.path, len(got), got)
			continue
		}
		if r := got[0]; r["msg"] != "HTTP request" || r["method"] != c.method || r["path"] != c.path || r["status"] != c.status || r["level"] != c.level || r["duration_ms"] == nil || r["remote_addr"] == nil {
			t.Errorf("%s %s: %v", c.method, c.path, r)
		}
	}
}

// What a client filters by can be personal data: a query string is logged at
// debug level only, and what comes in a body never
func TestFilterValuesAreNotLogged(t *testing.T) {
	const secret = "ann@example.com"
	send := func(gw *scimgateway.Gateway) {
		token := bearer("a-long-enough-token")
		for _, attr := range []string{"userName", "displayName", "password", "active"} { // answered, and refused
			call(gw, "GET", "/hr/Users?filter="+attr+"+eq+%22"+secret+"%22", "", token)
			call(gw, "GET", "/hr/Users?filter="+attr+"+eq+%22"+secret+"%22", "") // without credentials
			call(gw, "GET", "/nothing/Users?filter="+attr+"+eq+%22"+secret+"%22", "")
			call(gw, "POST", "/hr/.search", searchHead+`"filter":"`+attr+` eq \"`+secret+`\""}`, token)
		}
		call(gw, "POST", "/hr/Users", `{"userName":"`+secret+`"}`, token)
		call(gw, "POST", "/hr/Users", `{"userName":"`+secret+`"}`, token) // 409
	}
	text := func(records []map[string]any) string { data, _ := json.Marshal(records); return string(data) }

	gw, records := logged(t, scimtest.NewMemoryBackend().Backend(), slog.LevelInfo)
	send(gw)
	if got := text(records()); strings.Contains(got, "ann") || strings.Contains(got, "a-long-enough-token") {
		t.Errorf("at info level: %s", got)
	}
	gw, records = logged(t, scimtest.NewMemoryBackend().Backend(), slog.LevelDebug)
	send(gw)
	queries := 0
	for _, r := range records() {
		if q, _ := r["query"].(string); strings.Contains(q, "ann") {
			queries++
			delete(r, "query")
		}
		if got := text([]map[string]any{r}); strings.Contains(got, "ann") {
			t.Errorf("at debug level, outside the query: %s", got)
		}
	}
	if queries != 9 { // those with password are not among them
		t.Errorf("at debug level %d queries, want 9", queries)
	}
}

// A query that names a value nobody can read is not logged at any level: a
// client that filters by a password has put one there. It does not matter
// that the request is refused, nor how the name is written.
func TestQueriesForSecretsAreNotLogged(t *testing.T) {
	b := scimtest.NewMemoryBackend().Backend()
	b.UserType = scim.UserType()
	b.UserType.Extensions = append(b.UserType.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: "urn:acme:door", Attributes: []*scim.Attribute{
		{Name: "lock", Type: scim.Complex, SubAttributes: []*scim.Attribute{{Name: "doorCode", Mutability: scim.WriteOnly, Returned: scim.ReturnedNever}, {Name: "side"}}},
		{Name: "apiKey", Type: scim.Complex, SubAttributes: []*scim.Attribute{{Name: "value", Mutability: scim.WriteOnly, Returned: scim.ReturnedNever}, {Name: "label"}}},
	}}}, scim.SchemaExtension{Schema: &scim.Schema{ID: "urn:acme:pin", Attributes: []*scim.Attribute{
		{Name: "value", Mutability: scim.WriteOnly, Returned: scim.ReturnedNever},
	}}})
	gw, records := logged(t, b, slog.LevelDebug)
	for query, secret := range map[string]bool{
		"filter=password+eq+%22s3cret%22": true, "filter=PASSWORD+eq+%22s3cret%22": true, "filter=pass%77ord+eq+%22s3cret%22": true,
		"filter=title+pr+and+urn:ietf:params:scim:schemas:core:2.0:User:password+eq+%22s3cret%22": true,
		"filter=urn:acme:door:lock.doorcode+eq+%22s3cret%22":                                      true,
		"filter=password+eq+%22s3cret%22&%zz":                                                     true, // cannot be decoded
		"filter=urn:acme:door:apikey+eq+%22s3cret%22":                                             true,
		"filter=urn:acme:door:apiKey%5Blabel+pr%5D+eq+%22s3cret%22":                               true,
		"filter=urn:acme:PIN+eq+%22s3cret%22":                                                     true,
		"filter=urn:acme:door:lock.side+eq+%22s3cret%22":                                          false,
	} {
		call(gw, "GET", "/hr/Users?"+query, "", bearer("a-long-enough-token"))
		call(gw, "GET", "/hr/Users?"+query, "")
		data, _ := json.Marshal(records())
		if strings.Contains(string(data), "s3cret") == secret {
			t.Errorf("%s: %s", query, data)
		}
	}
	call(gw, "GET", "/hr/Users?filter=title+eq+%22"+strings.Repeat("x", 20_000)+"%22", "")
	if data, _ := json.Marshal(records()); strings.Contains(string(data), "xxx") || !strings.Contains(string(data), "not logged: it has 20") {
		t.Errorf("a query of 20,000 bytes: %.300s", data)
	}
	call(gw, "GET", "/nothing/Users?filter=password+eq+%22s3cret%22", "")
	if data, _ := json.Marshal(records()); strings.Contains(string(data), "s3cret") {
		t.Errorf("without a mount: %s", data)
	}
}

type broken struct{ scim.Store[scim.User] }

func (broken) Create(ctx context.Context, u *scim.User, _ scim.CreateOptions) (*scim.User, error) {
	switch u.UserName {
	case "panics":
		panic("in the store")
	case "waits":
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return nil, errors.New("disk full")
}

// A failure says what failed and where, also inside a bulk request that is
// answered 200. A panic says which code.
func TestFailuresAreLoggedWithTheirPlace(t *testing.T) {
	b := scimtest.NewMemoryBackend().Backend()
	b.Users = broken{b.Users}
	gw, records := logged(t, b, slog.LevelInfo)
	token := bearer("a-long-enough-token")

	call(gw, "POST", "/hr/Users", `{"userName":"ann"}`, token)
	if got := records(); len(got) != 2 || got[0]["level"] != "ERROR" || got[0]["error"] != "disk full" || got[0]["path"] != "/hr/Users" || got[0]["method"] != "POST" || got[1]["level"] != "ERROR" || got[1]["status"] != 500.0 {
		t.Errorf("a failure: %v", got)
	}
	call(gw, "POST", "/hr/Bulk", bulkHead+`"Operations":[{"method":"POST","path":"/Groups","bulkId":"g","data":{"displayName":"ops"}},{"method":"POST","path":"/Users","bulkId":"u","data":{"userName":"ann"}}]}`, token)
	if got := records(); len(got) != 2 || got[0]["error"] != "disk full" || got[0]["path"] != "/hr/Bulk" || got[0]["operation"] != 1.0 || got[1]["status"] != 200.0 {
		t.Errorf("in bulk: %v", got)
	}
	if got := call(gw, "POST", "/hr/Users", `{"userName":"panics"}`, token); got.Code != 500 || strings.Contains(got.Body.String(), "in the store") {
		t.Errorf("a panic: %d %s", got.Code, got.Body)
	}
	got := records()
	if len(got) == 0 || got[0]["panic"] != "in the store" || !strings.Contains(fmt.Sprint(got[0]["stack"]), "broken.Create") {
		t.Errorf("a panic: %v", got)
	}
	// A client that leaves is no failure of the server
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(20*time.Millisecond, cancel)
	call(gw, "POST", "/hr/Users", `{"userName":"waits"}`, token, func(r *http.Request) { *r = *r.WithContext(ctx) })
	if got := records(); len(got) != 2 || got[0]["level"] != "INFO" || got[1]["level"] != "INFO" {
		t.Errorf("cancelled: %v", got)
	}
	call(gw, "GET", "/hr/Users", "", bearer("a-wrong-token-of-length"))
	if got := records(); len(got) != 2 || got[0]["msg"] != "request refused" || got[0]["path"] != "/hr/Users" || got[1]["status"] != 401.0 {
		t.Errorf("refused: %v", got)
	}
}

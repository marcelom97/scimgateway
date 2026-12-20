package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/marcelom97/scimgateway"
	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/plugin"
	"github.com/marcelom97/scimgateway/scimtest"
)

// These tests need a PostgreSQL database they may write to. Set
// SCIMGATEWAY_TEST_POSTGRES_DSN to run them, for example
// postgres://postgres@127.0.0.1:5432/scimtest?sslmode=disable
func postgresGateway(t *testing.T) http.Handler {
	t.Helper()
	dsn := os.Getenv("SCIMGATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SCIMGATEWAY_TEST_POSTGRES_DSN is not set")
	}

	plugin, err := NewPostgresPlugin("pg", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { plugin.Close() })
	if _, err := plugin.db.Exec("TRUNCATE users, groups"); err != nil {
		t.Fatal(err)
	}

	gw := scimgateway.New(&config.Config{
		Gateway: config.GatewayConfig{BaseURL: "http://localhost"},
		Plugins: []config.PluginConfig{{Name: "pg"}},
	})
	gw.RegisterPlugin(plugin)
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	h, err := gw.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func pgRequest(t *testing.T, h http.Handler, method, target string, body any) map[string]any {
	t.Helper()
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, bytes.NewReader(data)))
	if rec.Code >= 300 {
		t.Fatalf("%s %s: %d %s", method, target, rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

// GetUsers paged in SQL and the gateway paged the result again, so page 2 was
// empty and totalResults was the page size
func TestPostgresListPagesOnceWithTotal(t *testing.T) {
	h := postgresGateway(t)
	for i := range 25 {
		pgRequest(t, h, "POST", "/pg/Users", map[string]any{
			"userName": fmt.Sprintf("user%02d", i),
			"emails":   []any{map[string]any{"value": fmt.Sprintf("u%d@example.com", i), "type": "work"}},
		})
	}

	page2 := pgRequest(t, h, "GET", "/pg/Users?sortBy=userName&startIndex=11&count=10", nil)
	resources, _ := page2["Resources"].([]any)
	if page2["totalResults"] != float64(25) || len(resources) != 10 {
		t.Fatalf("totalResults=%v resources=%d, want 25 and 10", page2["totalResults"], len(resources))
	}
	if first := resources[0].(map[string]any)["userName"]; first != "user10" {
		t.Errorf("page 2 starts at %v, want user10", first)
	}

	filtered := pgRequest(t, h, "GET", "/pg/Users?filter="+url.QueryEscape(`userName sw "user1"`), nil)
	if filtered["totalResults"] != float64(10) {
		t.Errorf("userName sw user1: totalResults=%v, want 10", filtered["totalResults"])
	}

	// A value path cannot be expressed in SQL, so it is filtered in memory
	valuePath := pgRequest(t, h, "GET", "/pg/Users?count=5&filter="+url.QueryEscape(`userName sw "user0" and emails[type eq "work"] pr`), nil)
	if resources, _ := valuePath["Resources"].([]any); valuePath["totalResults"] != float64(10) || len(resources) != 5 {
		t.Errorf("value path filter: totalResults=%v resources=%d, want 10 and 5", valuePath["totalResults"], len(resources))
	}
}

// PUT is applied through ModifyUser, which did not check that the new
// userName was free, so two users could share one. userName is
// case-insensitive (RFC 7643 section 4.1.1), so ALICE is taken too.
func TestPostgresRenameKeepsUserNameUnique(t *testing.T) {
	h := postgresGateway(t)
	pgRequest(t, h, "POST", "/pg/Users", map[string]any{"userName": "alice"})
	bob := pgRequest(t, h, "POST", "/pg/Users", map[string]any{"userName": "bob"})["id"].(string)

	for _, req := range []struct {
		method string
		body   any
	}{
		{"PUT", map[string]any{"userName": "alice"}},
		{"PUT", map[string]any{"userName": "ALICE"}},
		{"PATCH", map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []any{map[string]any{"op": "replace", "path": "userName", "value": "alice"}},
		}},
	} {
		data, _ := json.Marshal(req.body)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(req.method, "/pg/Users/"+bob, bytes.NewReader(data)))
		if rec.Code != http.StatusConflict {
			t.Errorf("%s renaming bob to alice: %d %s, want 409", req.method, rec.Code, rec.Body.String())
		}
	}
}

// Creates that run at the same time both passed the uniqueness check before
// inserting, so a userName or displayName could be stored twice. A unique
// index decides, and the loser gets 409 uniqueness.
func TestPostgresConcurrentCreatesKeepNamesUnique(t *testing.T) {
	h := postgresGateway(t)
	for _, tc := range []struct{ path, body string }{
		{"/pg/Users", `{"userName":"Same.Name"}`},
		{"/pg/Groups", `{"displayName":"Same Group"}`},
	} {
		const n = 8
		codes := make(chan int, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				body := tc.body
				if i%2 == 1 {
					body = strings.ToLower(body) // userName is unique without case
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest("POST", tc.path, strings.NewReader(body)))
				codes <- rec.Code
			}()
		}
		close(start)
		wg.Wait()
		close(codes)
		created, conflicts := 0, 0
		for code := range codes {
			switch code {
			case http.StatusCreated:
				created++
			case http.StatusConflict:
				conflicts++
			default:
				t.Errorf("%s: unexpected status %d", tc.path, code)
			}
		}
		if created != 1 || conflicts != n-1 {
			t.Errorf("%s: %d created, %d conflicts; want 1 and %d", tc.path, created, conflicts, n-1)
		}
	}
}

// The plugin keeps the contract the gateway relies on, and passes the
// requests Entra ID, Okta and OneLogin send
func TestPostgresPluginContract(t *testing.T) {
	dsn := os.Getenv("SCIMGATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SCIMGATEWAY_TEST_POSTGRES_DSN is not set")
	}
	scimtest.TestPlugin(t, func(t *testing.T) plugin.Plugin {
		p, err := NewPostgresPlugin("pg", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		if _, err := p.db.Exec("TRUNCATE users, groups"); err != nil {
			t.Fatal(err)
		}
		return p
	})
}

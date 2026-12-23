package v1check

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	v1 "github.com/marcelom97/scimgateway"
	v1auth "github.com/marcelom97/scimgateway/auth"
	v1config "github.com/marcelom97/scimgateway/config"
	v1scim "github.com/marcelom97/scimgateway/scim"
	v1test "github.com/marcelom97/scimgateway/scimtest"
	v2scim "github.com/marcelom97/scimgateway/v2/scim"
)

const enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

// v1Gateway returns the v1.4.1 gateway over its memory plugin
func v1Gateway(t *testing.T) (http.Handler, *v1test.MemoryPlugin) {
	t.Helper()
	plugin := v1test.NewMemoryPlugin("hr")
	gw := v1.New(&v1config.Config{Gateway: v1config.GatewayConfig{BaseURL: "https://scim.example.com"}})
	if err := gw.RegisterPluginWithAuth(plugin, &v1auth.NoAuth{}); err != nil {
		t.Fatal(err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	return gw, plugin
}

// oddBodies are requests v1.4.1 accepts whose enterprise extension holds
// JSON types the RFC does not give those attributes. v1 kept the extension
// as a map and stored whatever it was sent.
var oddBodies = map[string]string{
	"employeeNumber as a number": `{"userName":"odd1","` + enterprise + `":{"employeeNumber":701984}}`,
	"manager as a string":        `{"userName":"odd2","` + enterprise + `":{"manager":"26118915-6090-4610-87e4-49d8ca9f808d"}}`,
	"manager.value as a number":  `{"userName":"odd3","` + enterprise + `":{"manager":{"value":42}}}`,
	"costCenter as a boolean":    `{"userName":"odd4","` + enterprise + `":{"costCenter":true}}`,
	"department as an object":    `{"userName":"odd5","` + enterprise + `":{"department":{"code":"R&D","floor":3}}}`,
	"an undeclared member":       `{"userName":"odd6","` + enterprise + `":{"badgeColour":"red","division":null,"organization":1.5}}`,
	"manager as a list":          `{"userName":"odd7","` + enterprise + `":{"manager":[{"value":"a"}]}}`,
	"everything at once":         `{"userName":"odd8","externalId":"E-8","active":false,"emails":[{"value":"o@example.com","primary":"true"}],"` + enterprise + `":{"employeeNumber":9007199254740993,"manager":{"value":"m","displayName":"Boss","$ref":"../Users/m"}}}`,
}

// TestStoredDocuments is the stored-data constraint as a test: every
// document v1.4.1 can leave in a plugin decodes into v2's types and encodes
// back to the same JSON.
func TestStoredDocuments(t *testing.T) {
	var mu sync.Mutex
	var plugins []*v1test.MemoryPlugin

	// 1. what the client fixtures leave behind
	v1test.RunClientFixtures(t, func(t *testing.T) http.Handler {
		gw, plugin := v1Gateway(t)
		mu.Lock()
		plugins = append(plugins, plugin)
		mu.Unlock()
		return gw
	}, v1test.ClientOptions{Prefix: "/hr"})

	// 2. odd types, by POST and by Entra's PATCH of a string-valued manager
	gw, plugin := v1Gateway(t)
	plugins = append(plugins, plugin)
	do := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	for name, body := range oddBodies {
		if status, res := do("POST", "/hr/Users", body); status != 201 {
			t.Logf("v1.4.1 refuses %q: %d %s", name, status, res)
		}
	}
	_, res := do("POST", "/hr/Users", `{"userName":"odd9"}`)
	var created struct{ ID string }
	_ = json.Unmarshal([]byte(res), &created)
	if status, res := do("PATCH", "/hr/Users/"+created.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"`+enterprise+`:manager","value":"26118915-6090-4610-87e4-49d8ca9f808d"}]}`); status != 200 {
		t.Fatalf("v1.4.1 PATCH of a string manager: %d %s", status, res)
	}

	// 3. dump what the plugins hold, as a v1 plugin persists it
	var users, groups []string
	for _, p := range plugins {
		us, _ := p.GetUsers(context.Background(), v1scim.QueryParams{})
		for _, u := range us {
			data, _ := json.Marshal(u)
			users = append(users, string(data))
		}
		gs, _ := p.GetGroups(context.Background(), v1scim.QueryParams{})
		for _, g := range gs {
			data, _ := json.Marshal(g)
			groups = append(groups, string(data))
		}
	}
	sort.Strings(users)
	sort.Strings(groups)
	t.Logf("v1.4.1 left %d users and %d groups", len(users), len(groups))

	// 4. v2 decodes every one, and writes the same JSON back
	for _, line := range users {
		var u v2scim.User
		if err := json.Unmarshal([]byte(line), &u); err != nil {
			t.Errorf("v2 cannot decode a user v1.4.1 stored: %v\n%s", err, line)
			continue
		}
		if _, err := u.Enterprise(); err != nil && !strings.Contains(line, `"department":{`) && !strings.Contains(line, `"manager":[`) {
			t.Errorf("the typed view of the enterprise extension: %v\n%s", err, line)
		}
		back, _ := json.Marshal(u)
		if !sameJSON(line, string(back)) {
			t.Errorf("a v1 document changed in a round trip through v2's User:\n v1 %s\n v2 %s", line, back)
		}
	}
	for _, line := range groups {
		var g v2scim.Group
		if err := json.Unmarshal([]byte(line), &g); err != nil {
			t.Errorf("v2 cannot decode a group v1.4.1 stored: %v\n%s", err, line)
			continue
		}
		back, _ := json.Marshal(g)
		if !sameJSON(line, string(back)) {
			t.Errorf("a v1 group changed in a round trip:\n v1 %s\n v2 %s", line, back)
		}
	}

	if os.Getenv("V1CHECK_WRITE") != "" {
		dir := filepath.Join("..", "scim", "testdata", "v1stored")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		write := func(name string, lines []string) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write("users.jsonl", users)
		write("groups.jsonl", groups)
		t.Logf("wrote the corpus to %s", dir)
	}
}

func sameJSON(a, b string) bool {
	var x, y any
	da, db := json.NewDecoder(strings.NewReader(a)), json.NewDecoder(strings.NewReader(b))
	da.UseNumber()
	db.UseNumber()
	if da.Decode(&x) != nil || db.Decode(&y) != nil {
		return false
	}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return string(ja) == string(jb)
}

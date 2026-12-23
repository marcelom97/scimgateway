package scimgateway_test

import (
	"encoding/json"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// Every URL that a handler for one backend writes is a URL it serves: it has
// no mount name in its paths, so none may be in meta.location, in Location,
// in $ref or in discovery.
func TestNewHandlerWritesItsOwnURLs(t *testing.T) {
	const base = "https://id.example.com/scim"
	h, err := scimgateway.NewHandler(scimtest.NewMemoryBackend().Backend(), auth.None(), scimgateway.Options{BaseURL: base})
	if err != nil {
		t.Fatal(err)
	}
	user := call(h, "POST", "/Users", `{"userName":"alice"}`)
	id, _ := user.body["id"].(string)
	if user.Code != 201 || user.Header().Get("Location") != base+"/Users/"+id {
		t.Errorf("POST: %d, Location %q, want %s/Users/%s", user.Code, user.Header().Get("Location"), base, id)
	}
	group := call(h, "POST", "/Groups", `{"displayName":"g","members":[{"value":"`+id+`"}]}`)
	groupID, _ := group.body["id"].(string)

	seen := map[string]int{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for key, inner := range x {
				if link, ok := inner.(string); ok && (key == "location" || key == "$ref") {
					rest, under := strings.CutPrefix(link, base)
					if !under {
						t.Errorf("%s: %s %q is not under the base URL", path, key, link)
						continue
					}
					seen[key]++
					if got := call(h, "GET", rest, ""); got.Code != 200 {
						t.Errorf("%s: %s %q answers %d", path, key, link, got.Code)
					}
				}
				walk(path, inner)
			}
		case []any:
			for _, e := range x {
				walk(path, e)
			}
		}
	}
	for _, path := range []string{"/Users", "/Users/" + id, "/Groups/" + groupID, "/ServiceProviderConfig", "/ResourceTypes", "/Schemas"} {
		got := call(h, "GET", path, "")
		var body any
		if err := json.Unmarshal(got.Body.Bytes(), &body); err != nil || got.Code != 200 {
			t.Fatalf("%s: %d %s", path, got.Code, got.Body)
		}
		walk(path, body)
	}
	if seen["location"] < 6 || seen["$ref"] < 1 {
		t.Errorf("checked too few links: %v", seen)
	}
}

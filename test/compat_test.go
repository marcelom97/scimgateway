package test

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/marcelom97/scimgateway/internal/testutil"
	"github.com/marcelom97/scimgateway/scim"
)

// RFC 7644 section 3.4.2.4: count=0 returns totalResults and no resources; a
// negative count counts as 0. count=0 returned the default page of 100.
func TestCountZeroReturnsOnlyTheTotal(t *testing.T) {
	mem := testutil.NewMemoryPlugin("sec")
	for i := range 3 {
		if _, err := mem.CreateUser(context.Background(), &scim.User{UserName: fmt.Sprintf("user%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	h := newSecurityGateway(t, mem, nil)

	check := func(name string, body map[string]any) {
		t.Helper()
		resources, _ := body["Resources"].([]any)
		if body["totalResults"] != float64(3) || len(resources) != 0 || body["itemsPerPage"] != float64(0) {
			t.Errorf("%s: totalResults=%v itemsPerPage=%v resources=%d, want 3, 0, 0",
				name, body["totalResults"], body["itemsPerPage"], len(resources))
		}
	}

	for _, query := range []string{"count=0", "count=-5"} {
		rec := send(t, h, "GET", "/sec/Users?"+query, nil)
		wantStatus(t, rec, http.StatusOK)
		check("GET "+query, decodeBody(t, rec))
	}

	rec := send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}, "count": 0})
	wantStatus(t, rec, http.StatusOK)
	check("search count 0", decodeBody(t, rec))

	// Without count, the default page applies
	rec = send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}})
	if resources, _ := decodeBody(t, rec)["Resources"].([]any); len(resources) != 3 {
		t.Errorf("search without count returned %d resources, want 3", len(resources))
	}
}

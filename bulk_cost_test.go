package scimgateway_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// countedReads counts how often a group is read
type countedReads struct {
	scim.Store[scim.Group]
	n *int
}

func (c countedReads) Get(ctx context.Context, id string, want scim.GetOptions) (*scim.Group, error) {
	*c.n++
	return c.Store.Get(ctx, id, want)
}

func costHandler(t *testing.T, b scim.Backend) func(method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	h, err := scimgateway.NewHandler(b, auth.None(), scimgateway.Options{BaseURL: "http://localhost"})
	if err != nil {
		t.Fatal(err)
	}
	return func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/scim+json")
		h.ServeHTTP(w, r)
		return w
	}
}

func createdID(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	at := w.Header().Get("Location")
	if w.Code != 201 || at == "" {
		t.Fatalf("%d %.300s", w.Code, w.Body.String())
	}
	return at[strings.LastIndex(at, "/")+1:]
}

const patchMessage = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[%s]}`

// Every operation of a bulk request reads and writes the whole resource, whatever
// it changes, and none of the other limits sees how large that is
func TestBulkOperationsOnALargeResourceCount(t *testing.T) {
	members := make([]string, 2000)
	for i := range members {
		members[i] = fmt.Sprintf(`{"value":"member-%06d","display":"%s"}`, i, strings.Repeat("x", 1500))
	}
	for name, op := range map[string]string{
		"PATCH":                `{"method":"PATCH","path":"/Groups/%s","data":` + fmt.Sprintf(patchMessage, `{"op":"replace","path":"displayName","value":"x%d"}`) + `}`,
		"PATCH, other version": `{"method":"PATCH","path":"/Groups/%s","version":"W/\"no-%d\"","data":` + fmt.Sprintf(patchMessage, `{"op":"replace","path":"displayName","value":"x"}`) + `}`,
		"PUT, other version":   `{"method":"PUT","path":"/Groups/%s","version":"W/\"no-%d\"","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"x"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			reads := 0
			send := costHandler(t, scim.Backend{Groups: countedReads{scimtest.NewMemoryBackend().Groups, &reads}})
			id := createdID(t, send("POST", "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"g","members":[`+strings.Join(members, ",")+`]}`))
			bulk := func(n int) string {
				ops := make([]string, n)
				for i := range ops {
					ops[i] = fmt.Sprintf(op, id, i)
				}
				reads = 0
				return send("POST", "/Bulk", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[`+strings.Join(ops, ",")+`]}`).Body.String()
			}
			if got := bulk(200); !strings.Contains(got, `"413"`) || reads > 160 {
				t.Errorf("200 operations read the group %d times: %.300s", reads, got)
			}
			if got := bulk(20); strings.Contains(got, `"413"`) {
				t.Errorf("20 operations: %.300s", got)
			}
		})
	}
}

// A name can be as long as a value, and is written as often
func TestALongNameInManyValuesCounts(t *testing.T) {
	const urn = "urn:example:params:list"
	send := costHandler(t, scimtest.NewMemoryBackend().Backend())
	id := createdID(t, send("POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","`+urn+`"],"userName":"a","`+urn+`":{"items":[`+strings.TrimSuffix(strings.Repeat(`{"a":1},`, 1000), ",")+`]}}`))
	w := send("PATCH", "/Users/"+id, fmt.Sprintf(patchMessage, `{"op":"add","path":"`+urn+`:items.`+strings.Repeat("n", 60<<10)+`","value":"x"}`))
	if w.Code != 413 {
		t.Errorf("a name of 60 KiB in 1000 values: %d, %d bytes", w.Code, w.Body.Len())
	}
}

// Looking for one long text in another can cost the product of their lengths
func TestALongTextInLongTextsCounts(t *testing.T) {
	send := costHandler(t, scimtest.NewMemoryBackend().Backend())
	member := `{"value":"%d","display":"` + strings.Repeat("a", 1<<20) + `"},`
	list := ""
	for i := range 8 {
		list += fmt.Sprintf(member, i)
	}
	id := createdID(t, send("POST", "/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"g","members":[`+strings.TrimSuffix(list, ",")+`]}`))
	op := `{"op":"remove","path":"members[display co \"` + strings.Repeat("a", 60<<10) + `b\"]"},`
	w := send("PATCH", "/Groups/"+id, fmt.Sprintf(patchMessage, strings.TrimSuffix(strings.Repeat(op, 40), ",")))
	if w.Code != 413 {
		t.Errorf("40 times 60 KiB in 8 MiB: %d", w.Code)
	}
}

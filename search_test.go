package scimgateway_test

import (
	"testing"

	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"

	scimgateway "github.com/marcelom97/scimgateway/v2"
)

// A search request is a message with a schema (RFC 7644 section 3.4.3). What
// it holds and cannot mean is refused: ignoring it would answer another
// question, such as every attribute for attributes that could not be read.
func TestSearchRequestsAreChecked(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	for _, u := range []string{"alice", "bob", "carol"} {
		call(gw, "POST", "/hr/Users", `{"userName":"`+u+`","title":"t"}`)
	}
	for body, want := range map[string]string{
		`{}`: "invalidSyntax", `{"count":1}`: "invalidSyntax", `{"schemas":[]}`: "invalidSyntax", `{"schemas":["urn:x"]}`: "invalidSyntax", `{"schemas":["` + scim.SchemaUser + `"]}`: "invalidSyntax",
		searchHead + `"count":"5"}`: "invalidValue", searchHead + `"count":1.5}`: "invalidValue", searchHead + `"count":true}`: "invalidValue", searchHead + `"count":99999999999999999999}`: "invalidValue",
		searchHead + `"startIndex":"x"}`: "invalidValue", searchHead + `"startIndex":[1]}`: "invalidValue", searchHead + `"filter":5}`: "invalidValue", searchHead + `"filter":["userName pr"]}`: "invalidValue",
		searchHead + `"sortBy":5}`: "invalidValue", searchHead + `"sortOrder":1}`: "invalidValue", searchHead + `"attributes":"userName"}`: "invalidValue", searchHead + `"attributes":[5]}`: "invalidValue",
		searchHead + `"excludedAttributes":["title",{"a":1}]}`: "invalidValue", searchHead + `"count":2.0}`: "invalidValue",
	} {
		if got := call(gw, "POST", "/hr/Users/.search", body); got.Code != 400 || got.body["scimType"] != want {
			t.Errorf("%s: %d %v, want 400 %s", body, got.Code, got.body["scimType"], want)
		}
	}
	// Names compare without case, null is absent, and a member of the
	// message that no one defined is ignored
	for body, want := range map[string][2]float64{ // itemsPerPage, totalResults
		searchHead + `"COUNT":2,"StartIndex":2,"sortby":"userName"}`:                                           {2, 3},
		searchHead + `"Filter":"userName eq \"bob\""}`:                                                         {1, 1},
		searchHead + `"count":null,"startIndex":null,"filter":null,"sortBy":null,"attributes":null,"bogus":1}`: {3, 3},
		searchHead + `"count":0}`: {0, 3},
		searchHead + `"count":2,"attributes":[],"excludedAttributes":{}}`:     {2, 3}, // what is empty is absent, as everywhere
		searchHead + `"count":1,"COUNT":3}`:                                   {1, 3}, // the defined spelling wins
		`{"SCHEMAS":["URN:ietf:params:scim:api:messages:2.0:searchrequest"]}`: {3, 3},
	} {
		if got := call(gw, "POST", "/hr/Users/.search", body); got.Code != 200 || got.body["itemsPerPage"] != want[0] || got.body["totalResults"] != want[1] {
			t.Errorf("%s: %d, %v of %v, want %v", body, got.Code, got.body["itemsPerPage"], got.body["totalResults"], want)
		}
	}
}

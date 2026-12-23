package v1check

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// bulkRules explain the differences. A difference that no rule explains
// fails, and so does a rule that explains nothing.
var bulkRules = map[string]func(request, v1, v2 string) bool{
	"a bulk PATCH answers as over HTTP, 200 with a version": func(request, v1, v2 string) bool {
		return strings.Contains(request, `"PATCH"`) && strings.ReplaceAll(v1, "PATCH 204 location;", "PATCH 200 version location;") == v2
	},
	"a message that is not one is invalidSyntax": func(_, v1, v2 string) bool {
		return strings.ReplaceAll(v1, "400 invalidValue", "400 invalidSyntax") == v2
	},
	"a value of the wrong type is invalidValue": func(_, v1, v2 string) bool {
		return strings.ReplaceAll(v1, "400 invalidSyntax", "400 invalidValue") == v2
	},
	// RFC 7644 table 9: invalidVers is about the version of the protocol
	"a stale version has no scimType": func(_, v1, v2 string) bool {
		return strings.ReplaceAll(v1, "412 invalidVers", "412 <nil>") == v2
	},
	// RFC 7644 section 3.7.3: every result but that of a failed POST
	"an unresolved member leaves the location": func(_, v1, v2 string) bool {
		return strings.ReplaceAll(v1, "PATCH 409 <nil>;", "PATCH 409 <nil> location;") == v2
	},
	"a cycle fails its operations, not the request": func(request, v1, v2 string) bool {
		return strings.Contains(request, "bulkId:g") && strings.HasPrefix(v1, "409") && strings.Count(v2, "POST 409") == 2
	},
}

// TestBulkAsV1 sends the same bulk requests to both versions and compares
// the status, scimType and shape of every result. bulkRules explain the
// differences, as elsewhere.
func TestBulkAsV1(t *testing.T) {
	const head = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],`
	patch := func(op string) string { return `"data":{"Operations":[` + op + `]}}` }
	requests := []string{
		`{}`, `{"Operations":[]}`, head + `"Operations":[]}`, head + `"Operations":null}`, head + `"failOnErrors":"1","Operations":[]}`,
	}
	one := func(op string) { requests = append(requests, head+`"Operations":[`+op+`]}`) }
	for _, op := range []string{
		`{"method":"POST","path":"/Users","bulkId":"a","data":{"userName":"u"}}`, `{"method":"post","path":"/Users","data":{"userName":"u"}}`, `{"method":"POST","path":"Users","data":{"userName":"u"}}`, `{"method":"POST","path":"/Users/","data":{"userName":"u"}}`,
		`{"method":"POST","path":"/users","data":{"userName":"u"}}`, `{"method":"POST","path":"/Users","data":{}}`, `{"method":"POST","path":"/Users"}`, `{"method":"POST","path":"/Users","data":{"userName":"corp\\JDOE"}}`, `{"method":"POST","path":"/Users","data":{"userName":5}}`,
		`{"method":"POST","path":"/Users","data":{"userName":"u","active":null}}`, `{"method":"POST","path":"/Users","data":{"userName":"u","password":"p"}}`, `{"method":"POST","path":"/Widgets","data":{}}`, `{"method":"GET","path":"/Users/{user}"}`, `{"method":"FETCH","path":"/Users/{user}"}`, `{"path":"/Users/{user}"}`,
		`{"method":"PUT","path":"/Users/{user}","data":{"userName":"new"}}`, `{"method":"PUT","path":"/Users/none","data":{"userName":"new"}}`, `{"method":"PUT","path":"/Users","data":{"userName":"new"}}`, `{"method":"PUT","path":"/Users/{user}","version":"{etag}","data":{"userName":"new"}}`, `{"method":"PUT","path":"/Users/{user}","version":"W/\"old\"","data":{"userName":"new"}}`,
		`{"method":"DELETE","path":"/Users/{user}"}`, `{"method":"DELETE","path":"/Users/none"}`, `{"method":"DELETE","path":"/Users"}`, `{"method":"DELETE","path":"/Users/{user}/x"}`, `{"method":"DELETE","path":"/Users/{user}","version":"W/\"old\""}`, `{"method":"DELETE","path":"/Groups/{group}"}`, `{"method":"DELETE","path":"/Users/bulkId:x"}`,
		`{"method":"PATCH","path":"/Users/{user}",` + patch(`{"op":"replace","path":"title","value":"t"}`), `{"method":"PATCH","path":"/Users/{user}",` + patch(`{"op":"replace","path":"id","value":"t"}`), `{"method":"PATCH","path":"/Users/{user}",` + patch(``), `{"method":"PATCH","path":"/Users/{user}"}`,
		`{"method":"PATCH","path":"/Users/none",` + patch(`{"op":"replace","path":"title","value":"t"}`), `{"method":"PATCH","path":"/Users/{user}","version":"W/\"old\"",` + patch(`{"op":"replace","path":"title","value":"t"}`), `{"method":"PATCH","path":"/Groups/{group}",` + patch(`{"op":"add","path":"members","value":[{"value":"bulkId:x"}]}`),
	} {
		one(op)
	}
	user := `{"method":"POST","path":"/Users","bulkId":"%s","data":{"userName":"%s"}}`
	a, b := fmt.Sprintf(user, "a", "a"), fmt.Sprintf(user, "b", "b")
	group := `{"method":"POST","path":"/Groups","bulkId":"g","data":{"displayName":"g","members":[{"value":"bulkId:a"},{"value":"bulkId:b"}]}}`
	for _, ops := range []string{a + "," + b + "," + group, group + "," + a + "," + b, a + "," + group, a + "," + a, group,
		a + `,{"method":"PATCH","path":"/Users/bulkId:a",` + patch(`{"op":"replace","path":"title","value":"t"}`) + `,{"method":"DELETE","path":"/Users/bulkId:a"},{"method":"DELETE","path":"/Users/bulkId:a"}`,
		`{"method":"POST","path":"/Groups","bulkId":"g","data":{"displayName":"g","members":[{"value":"bulkId:h"}]}},{"method":"POST","path":"/Groups","bulkId":"h","data":{"displayName":"h","members":[{"value":"bulkId:g"}]}}`} {
		one(ops)
	}
	for _, limit := range []int{-1, 1, 2, 3} {
		requests = append(requests, head+fmt.Sprintf(`"failOnErrors":%d,"Operations":[{"method":"DELETE","path":"/Users/x"},%s,{"method":"DELETE","path":"/Users/y"},%s]}`, limit, a, b))
	}

	explained := map[string]int{}
	for _, request := range requests {
		ask := func(s *session) string {
			got := s.do("POST", "/Bulk", strings.ReplaceAll(request, "{etag}", strings.ReplaceAll(s.etag, `"`, `\"`)))
			if got.status != 200 {
				return fmt.Sprint(got.status, " ", got.body["scimType"])
			}
			out := "200:"
			results, _ := got.body["Operations"].([]any)
			for _, e := range results {
				r := e.(map[string]any)
				method, _ := r["method"].(string)
				out += fmt.Sprint(" ", method, " ", r["status"])
				if response, isError := r["response"].(map[string]any); isError && response["status"] != nil {
					out += fmt.Sprint(" ", response["scimType"])
				} else if isError {
					delete(response, "id")
					delete(response, "meta")
					data, _ := json.Marshal(response["userName"])
					out += " " + string(data)
				}
				for _, member := range []string{"bulkId", "version", "location"} {
					if r[member] != nil {
						out += " " + member
					}
				}
				out += ";"
			}
			return out
		}
		old, _ := v1Gateway(t)
		x, y := ask(newSession(t, old)), ask(newSession(t, v2Gateway(t)))
		if x == y {
			continue
		}
		why := ""
		for name, rule := range bulkRules {
			if rule(request, x, y) {
				why = name
			}
		}
		if explained[why]++; why == "" {
			t.Errorf("%s\n v1.4.1 %s\n v2     %s", request, x, y)
		}
	}
	for name := range bulkRules {
		if explained[name] == 0 {
			t.Errorf("the rule %q explains nothing any more: remove it", name)
		}
	}
	t.Logf("%d requests; answered differently, by rule: %v", len(requests), explained)
}

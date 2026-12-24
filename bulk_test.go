package scimgateway_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

const bulkHead = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],`

// bulk sends the operations as one request and returns their results
func bulk(t *testing.T, h http.Handler, ops ...string) []map[string]any {
	t.Helper()
	got := call(h, "POST", "/hr/Bulk", bulkHead+`"Operations":[`+strings.Join(ops, ",")+`]}`)
	if schemas, _ := got.body["schemas"].([]any); got.Code != 200 || len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:api:messages:2.0:BulkResponse" {
		t.Fatalf("bulk: %d %s", got.Code, got.Body)
	}
	list, _ := got.body["Operations"].([]any)
	out := make([]map[string]any, len(list))
	for i, e := range list {
		out[i] = e.(map[string]any)
	}
	return out
}

func statuses(results []map[string]any) string {
	var out []string
	for _, r := range results {
		out = append(out, fmt.Sprint(r["status"]))
	}
	return strings.Join(out, " ")
}

var newID = regexp.MustCompile(`"id":"([^"{]+)"`)

// One lifecycle: an operation in a bulk request does what the same request
// does over HTTP. Two gateways get the same operations, one each way, and
// must answer the same and hold the same afterwards.
func TestBulkDoesWhatHTTPDoes(t *testing.T) {
	const patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[%s]}`
	type op struct{ method, path, version, data string }
	ops := []op{
		{"POST", "/Users", "", `{"userName":"bob","active":null,"password":"p","groups":[{"value":"x"}],"id":"mine"}`},
		{"POST", "/Users", "", `{"userName":"ALICE"}`},
		{"POST", "/Users", "", `{"displayName":"no name"}`},
		{"POST", "/Users", "", `{"userName":"c","active":"True","emails":[{"value":"c@x","primary":"true"}]}`},
		{"POST", "/Users", "", `[]`},
		{"POST", "/Users", "", `{"userName":5}`},
		{"POST", "/Groups", "", `{"displayName":"g","members":[{"value":"{user}"}]}`},
		{"POST", "/Groups", "", `{}`},
		{"PUT", "/Users/{user}", "", `{"userName":"alice","title":"t"}`},
		{"PUT", "/Users/{user}", `W/"1"`, `{"userName":"alice","title":"t2"}`},
		{"PUT", "/Users/{user}", `"stale"`, `{"userName":"alice"}`},
		{"PUT", "/Users/{user}", "*", `{"userName":"alice"}`},
		{"PUT", "/Users/nobody", "", `{"userName":"x"}`},
		{"PUT", "/Users/nobody", "*", `{"userName":"x"}`},
		{"PUT", "/Users/{user}", "", `{"title":"no name"}`},
		{"PATCH", "/Users/{user}", "", fmt.Sprintf(patch, `{"op":"Replace","path":"active","value":"False"}`)},
		{"PATCH", "/Users/{user}", "1", fmt.Sprintf(patch, `{"op":"add","path":"title","value":"t"}`)},
		{"PATCH", "/Users/{user}", `W/"7"`, fmt.Sprintf(patch, `{"op":"add","path":"title","value":"t"}`)},
		{"PATCH", "/Users/{user}", "", fmt.Sprintf(patch, `{"op":"replace","path":"id","value":"x"}`)},
		{"PATCH", "/Users/{user}", "", fmt.Sprintf(patch, `{"op":"replace","path":"emails[type eq","value":"x"}`)},
		{"PATCH", "/Users/{user}", "", fmt.Sprintf(patch, ``)},
		{"PATCH", "/Users/{user}", "", fmt.Sprintf(patch, strings.Repeat(`{"op":"add","path":"title","value":"t"},`, 6)+`{"op":"add","path":"title","value":"t"}`)},
		{"PATCH", "/Users/{user}", "", `{"schemas":["urn:x"],"Operations":[{"op":"add","path":"title","value":"t"}]}`},
		{"PATCH", "/Users/nobody", "", fmt.Sprintf(patch, `{"op":"add","path":"title","value":"t"}`)},
		{"PATCH", "/Groups/{group}", "", fmt.Sprintf(patch, `{"op":"add","path":"members","value":[{"value":"m1"},{"value":"m2"}]}`)},
		{"PATCH", "/Groups/{group}", "", fmt.Sprintf(patch, `{"op":"remove","path":"displayName"}`)},
		{"DELETE", "/Users/{user}", `W/"stale"`, ``},
		{"DELETE", "/Users/{user}", `W/"1"`, ``},
		{"DELETE", "/Users/nobody", "", ``},
		{"DELETE", "/Groups/{group}", "", ``},
	}
	for name, open := range map[string]func() scim.Backend{
		"memory":       func() scim.Backend { return scimtest.NewMemoryBackend().Backend() },
		"member store": func() scim.Backend { return sqlish.Open().For("acme") },
	} {
		for _, o := range ops {
			t.Run(name+"/"+o.method+" "+o.path+" "+o.version+" "+o.data, func(t *testing.T) {
				type outcome struct {
					Status, Version  any
					Response, Stored any
				}
				run := func(viaBulk bool) outcome {
					gw := openGateway(t, open(), scimgateway.Limits{MaxPatchOperations: 5})
					user := call(gw, "POST", "/hr/Users", `{"userName":"alice"}`).body["id"].(string)
					group := call(gw, "POST", "/hr/Groups", `{"displayName":"staff"}`).body["id"].(string)
					fill := strings.NewReplacer("{user}", user, "{group}", group).Replace
					// ids are random and times differ: the same in both answers
					plain := func(v any) any {
						data, _ := json.Marshal(v)
						text := instant.ReplaceAllString(strings.NewReplacer(user, "{user}", group, "{group}").Replace(string(data)), "{time}")
						for _, m := range newID.FindAllStringSubmatch(text, -1) {
							text = strings.ReplaceAll(text, m[1], "{new}")
						}
						var out any
						_ = json.Unmarshal([]byte(text), &out)
						return out
					}
					var out outcome
					if viaBulk {
						entry := map[string]any{"method": o.method, "path": fill(o.path)}
						if o.version != "" {
							entry["version"] = o.version
						}
						if o.data != "" {
							entry["data"] = json.RawMessage(fill(o.data))
						}
						data, _ := json.Marshal(entry)
						r := bulk(t, gw, string(data))[0]
						out = outcome{Status: r["status"], Version: r["version"], Response: r["response"]}
						if want := "https://id.example.com/hr" + fill(o.path); o.method != "POST" && r["location"] != want {
							t.Errorf("location %v, want %s", r["location"], want)
						}
					} else {
						r := call(gw, o.method, "/hr"+fill(o.path), fill(o.data), func(r *http.Request) {
							if o.version != "" {
								r.Header.Set("If-Match", o.version)
							}
						})
						out = outcome{Status: fmt.Sprint(r.Code), Response: r.body}
						if v := r.Header().Get("ETag"); v != "" {
							out.Version = v
						}
						if r.Code < 300 && o.method != "POST" {
							out.Response = nil // a bulk result holds the body of an error or of what was created
						}
					}
					// all of it together, so that an id is recognised wherever it stands
					all := plain([]any{out.Response, call(gw, "GET", "/hr/Users?sortBy=userName", "").body, call(gw, "GET", "/hr/Groups?sortBy=displayName", "").body}).([]any)
					out.Response, out.Stored = all[0], all[1:]
					return out
				}
				if overHTTP, inBulk := run(false), run(true); !reflect.DeepEqual(overHTTP, inBulk) {
					a, _ := json.Marshal(overHTTP)
					b, _ := json.Marshal(inBulk)
					t.Errorf("\n HTTP %s\n bulk %s", a, b)
				}
			})
		}
	}
}

// A bulkId stands for the id of a resource that an earlier operation of the
// request created (RFC 7644 section 3.7.2), where the schema says that a
// value names a resource. A store never sees one.
func TestBulkReferences(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	id := func(r map[string]any) string {
		location, _ := r["location"].(string)
		return location[strings.LastIndex(location, "/")+1:]
	}
	members := func(group string) string {
		var out []string
		list, _ := call(gw, "GET", "/hr/Groups/"+group, "").body["members"].([]any)
		for _, m := range list {
			out = append(out, m.(map[string]any)["value"].(string))
		}
		return strings.Join(out, " ")
	}
	got := bulk(t, gw,
		`{"method":"POST","path":"/Users","bulkId":"user1","data":{"userName":"one","displayName":"bulkId:user1","title":"bulkId:none"}}`,
		`{"method":"post","path":"/Users","bulkId":"user10","data":{"userName":"ten","`+scim.SchemaEnterpriseUser+`":{"manager":{"value":"bulkId:user1"}}}}`,
		`{"method":"POST","path":"/Groups","bulkId":"g","data":{"displayName":"g","members":[{"value":"bulkId:user1"},{"value":"bulkId:user10"}]}}`,
		`{"method":"PATCH","path":"/Users/bulkId:user10","data":{"Operations":[{"op":"replace","path":"title","value":"ten"},{"op":"replace","path":"displayName","value":"bulkId:user1"}]}}`,
		`{"method":"POST","path":"/Groups","bulkId":"h","data":{"displayName":"h"}}`,
		`{"method":"PATCH","path":"/Groups/bulkId:h","data":{"Operations":[{"op":"add","path":"members","value":[{"value":"bulkId:user10"}]}]}}`,
		`{"method":"PATCH","path":"/Groups/bulkId:h","data":{"Operations":[{"op":"add","value":{"members":[{"value":"bulkId:user1"}]}}]}}`,
		`{"method":"PATCH","path":"/Users/bulkId:user1","data":{"Operations":[{"op":"add","path":"`+scim.SchemaEnterpriseUser+`:manager","value":"bulkId:user10"}]}}`,
		`{"method":"PUT","path":"/Groups/bulkId:g","data":{"displayName":"g2","Members":[{"Value":"bulkId:user10"}]}}`,
	)
	if s := statuses(got); s != "201 201 201 200 201 200 200 200 200" {
		data, _ := json.MarshalIndent(got, "", " ")
		t.Fatalf("%s\n%s", s, data)
	}
	one, ten := id(got[0]), id(got[1])
	if got[0]["bulkId"] != "user1" || got[0]["method"] != "POST" || got[0]["response"].(map[string]any)["userName"] != "one" {
		t.Errorf("the result of a POST: %v", got[0])
	}
	if m := members(id(got[2])); m != ten {
		t.Errorf("group g holds %q, want ten only", m)
	}
	if m := members(id(got[4])); m != ten+" "+one {
		t.Errorf("group h holds %q, want ten and one", m)
	}
	first, tenth := call(gw, "GET", "/hr/Users/"+one, "").body, call(gw, "GET", "/hr/Users/"+ten, "").body
	manager := func(u map[string]any) any {
		return u[scim.SchemaEnterpriseUser].(map[string]any)["manager"].(map[string]any)["value"]
	}
	if manager(first) != ten || manager(tenth) != one {
		t.Errorf("managers %v and %v", manager(first), manager(tenth))
	}
	// text that is no reference is text
	if first["displayName"] != "bulkId:user1" || first["title"] != "bulkId:none" || tenth["displayName"] != "bulkId:user1" || tenth["title"] != "ten" {
		t.Errorf("a name was read as a reference: %v %v", first, tenth)
	}

	// What cannot be resolved is 409 for its operation, and stores nothing
	before := call(gw, "GET", "/hr/Groups", "").body["totalResults"]
	got = bulk(t, gw,
		`{"method":"POST","path":"/Groups","bulkId":"a","data":{"displayName":"a","members":[{"value":"bulkId:b"}]}}`,
		`{"method":"POST","path":"/Groups","bulkId":"b","data":{"displayName":"b","members":[{"value":"bulkId:a"}]}}`,
		`{"method":"POST","path":"/Groups","data":{"displayName":"c","members":[{"value":"bulkId:nope"}]}}`,
		`{"method":"DELETE","path":"/Users/bulkId:nope"}`,
		`{"method":"PATCH","path":"/Users/`+one+`","data":{"Operations":[{"op":"replace","path":"title","value":"x"},{"op":"replace","path":"`+scim.SchemaEnterpriseUser+`:manager.value","value":"bulkId:nope"}]}}`,
	)
	if after := call(gw, "GET", "/hr/Groups", "").body["totalResults"]; statuses(got) != "409 409 409 409 409" || after != before {
		t.Errorf("unresolved references: %s; %v groups, was %v", statuses(got), after, before)
	}
	for _, r := range got {
		response, _ := r["response"].(map[string]any)
		if response["status"] != "409" || response["schemas"] == nil || response["detail"] == nil {
			t.Errorf("an error is a SCIM error: %v", r)
		}
	}
	if title := call(gw, "GET", "/hr/Users/"+one, "").body["title"]; title != "bulkId:none" {
		t.Errorf("half of a PATCH was applied: title %v", title)
	}
}

func TestBulkRequestsAreChecked(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{MaxBulkOperations: 3, MaxBulkBytes: 2000})
	user := call(gw, "POST", "/hr/Users", `{"userName":"alice"}`).body["id"].(string)

	for body, want := range map[string]string{
		``: "400 invalidSyntax", `[]`: "400 invalidSyntax", `{}`: "400 invalidSyntax", `{"Operations":[]}`: "400 invalidSyntax", `{"schemas":["urn:x"],"Operations":[]}`: "400 invalidSyntax",
		bulkHead + `"Operations":{}}`: "400 invalidSyntax", bulkHead + `"failOnErrors":"1","Operations":[]}`: "400 invalidSyntax", bulkHead + `"Operations":[]} x`: "400 invalidSyntax",
		bulkHead + `"Operations":[{"method":"POST","path":"/Users","bulkId":"a"},{"method":"POST","path":"/Users","bulkId":"a"}]}`: "400 invalidValue",
		bulkHead + `"Operations":[{},{},{},{}]}`:                         "413 <nil>",
		bulkHead + `"Operations":["` + strings.Repeat("x", 2000) + `"]}`: "413 <nil>",
		bulkHead + `"Operations":[]}`:                                    "200 <nil>",
	} {
		got := call(gw, "POST", "/hr/Bulk", body)
		if s := fmt.Sprint(got.Code, " ", got.body["scimType"]); s != want {
			t.Errorf("%.120s: %s, want %s", body, s, want)
		}
	}
	if got := call(gw, "GET", "/hr/Bulk", ""); got.Code != 405 || got.Header().Get("Allow") != "POST" {
		t.Errorf("GET: %d, Allow %q", got.Code, got.Header().Get("Allow"))
	}

	// One bad operation is an error of that operation
	for op, want := range map[string]string{
		`{"method":"POST","path":"/Widgets","data":{}}`: "invalidPath", `{"method":"PUT","path":"/Users","data":{"userName":"x"}}`: "invalidPath", `{"method":"POST","path":"/Users/1","data":{"userName":"x"}}`: "invalidPath",
		`{"method":"DELETE","path":"/Users/1/2"}`: "invalidPath", `{"method":"DELETE","path":""}`: "invalidPath", `{"method":"DELETE","path":"/users/` + user + `"}`: "invalidPath", `{"method":"POST","path":"/Bulk","data":{}}`: "invalidPath",
		`{"method":"DELETE","path":"/Users/%zz"}`: "invalidPath", `{"method":"DELETE","path":"https://id.example.com/hr/Users/` + user + `"}`: "invalidPath", `{"method":"POST","path":"/.search","data":{}}`: "invalidPath",
		`{"method":"GET","path":"/Users/` + user + `"}`: "invalidValue", `{"path":"/Users/` + user + `"}`: "invalidValue", `{"method":"POST","path":"/Users"}`: "invalidSyntax", `{"method":"PATCH","path":"/Users/` + user + `"}`: "invalidSyntax",
	} {
		r := bulk(t, gw, op)[0]
		if response, _ := r["response"].(map[string]any); r["status"] != "400" || response["scimType"] != want {
			t.Errorf("%s: %v, want 400 %s", op, r, want)
		}
	}
	if got := call(gw, "GET", "/hr/Users/"+user, ""); got.Code != 200 {
		t.Errorf("alice after that: %d", got.Code)
	}

	// failOnErrors ends the request after that many errors
	fail := `{"method":"DELETE","path":"/Users/none"}`
	last := `{"method":"POST","path":"/Users","data":{"userName":"late"}}`
	for limit, want := range map[int]string{0: "404 404 201", 1: "404", 2: "404 404", 3: "404 404 201"} {
		got := call(gw, "POST", "/hr/Bulk", bulkHead+fmt.Sprintf(`"failOnErrors":%d,"Operations":[%s,%s,%s]}`, limit, fail, fail, last))
		var results []map[string]any
		for _, e := range got.body["Operations"].([]any) {
			results = append(results, e.(map[string]any))
		}
		if statuses(results) != want {
			t.Errorf("failOnErrors %d: %s, want %s", limit, statuses(results), want)
		}
		for _, u := range call(gw, "GET", `/hr/Users?filter=userName+eq+%22late%22`, "").body["Resources"].([]any) {
			call(gw, "DELETE", "/hr/Users/"+u.(map[string]any)["id"].(string), "")
		}
	}

	config := call(gw, "GET", "/hr/ServiceProviderConfig", "").body["bulk"].(map[string]any)
	if !maps.Equal(config, map[string]any{"supported": true, "maxOperations": 3.0, "maxPayloadSize": 2000.0}) {
		t.Errorf("ServiceProviderConfig says %v", config)
	}
}

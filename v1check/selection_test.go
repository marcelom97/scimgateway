package v1check

import (
	"encoding/json"
	"net/url"
	"reflect"
	"testing"
)

// TestAttributesAsV1 asks both versions for parts of the same user. They
// may differ in one thing only: where excludedAttributes takes the last
// sub-attribute out of an object, v1.4.1 left {} behind and v2 leaves the
// attribute out, as RFC 7643 section 2.5 has it for what holds no value.
func TestAttributesAsV1(t *testing.T) {
	names := []string{
		"userName", "USERNAME", "name", "name.givenName", "name.bogus", "emails", "emails.type", "Emails.Value", "emails.primary", "emails.display",
		"active", "id", "schemas", "meta", "meta.created", "password", "doesNotExist", "userName.foo", "roles", "groups", "externalId", "",
		"urn:ietf:params:scim:schemas:core:2.0:User:userName", "urn:ietf:params:scim:schemas:core:2.0:User:name.familyName",
		enterprise, enterprise + ":department", enterprise + ":manager", enterprise + ":manager.value", enterprise + ":bogus", "urn:nobody:has:this:2.0:User",
	}
	queries := []string{"", "attributes=+", "excludedAttributes=+"}
	for _, a := range names {
		queries = append(queries, "attributes="+url.QueryEscape(a), "excludedAttributes="+url.QueryEscape(a))
		for _, b := range names {
			queries = append(queries, "attributes="+url.QueryEscape(a+","+b), "excludedAttributes="+url.QueryEscape(a+", "+b),
				"attributes="+url.QueryEscape(a)+"&excludedAttributes="+url.QueryEscape(b))
		}
	}
	get := func(s *session) func(query string) map[string]any {
		created := s.do("POST", "/Users", filterUsers[0])
		return func(query string) map[string]any {
			r := s.do("GET", "/Users/"+created.body["id"].(string)+"?"+query, "")
			for _, member := range []string{"id", "meta", "schemas"} { // always there, and not the same in two gateways
				if r.body[member] == nil {
					return map[string]any{"status": r.status, "without": member}
				}
				delete(r.body, member)
			}
			return r.body
		}
	}
	old, _ := v1Gateway(t)
	v1, v2 := get(&session{h: old}), get(&session{h: v2Gateway(t)})
	emptied := 0
	for _, q := range queries {
		a, b := v1(q), v2(q)
		if reflect.DeepEqual(a, b) {
			continue
		}
		if dropEmpty(a); !reflect.DeepEqual(a, b) {
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			t.Errorf("%s\n v1.4.1 %s\n v2     %s", q, x, y)
		}
		emptied++
	}
	if emptied == 0 {
		t.Error("v1.4.1 no longer leaves an empty object: remove the rule")
	}
	t.Logf("%d selections, %d with an empty object in v1.4.1", len(queries), emptied)
}

// dropEmpty removes the members of m that are empty objects, at any depth
func dropEmpty(m map[string]any) {
	for key, v := range m {
		if inner, ok := v.(map[string]any); ok {
			if dropEmpty(inner); len(inner) == 0 {
				delete(m, key)
			}
		}
	}
}

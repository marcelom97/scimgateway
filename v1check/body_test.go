package v1check

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// outcome is a response without what differs between two gateways: id and meta
type outcome struct {
	status int
	body   map[string]any
}

func (a outcome) refused(scimType string) bool {
	return a.status == 400 && a.body["scimType"] == scimType
}
func (a outcome) ok() bool { return a.status < 300 }

func (a outcome) String() string {
	if !a.ok() {
		return fmt.Sprint(a.status, " ", a.body["scimType"])
	}
	data, _ := json.Marshal(a.body)
	return fmt.Sprint(a.status, " ", string(data))
}

// saysNothing reports whether v2 left out, of what v1 stored, the entries of
// lists that have no text and say at most that they are primary, and nothing
// else
func saysNothing(v1, v2 map[string]any) bool {
	kept := maps.Clone(v1)
	left := 0
	for name, v := range v1 {
		list, isList := v.([]any)
		if !isList {
			continue
		}
		some := slices.DeleteFunc(slices.Clone(list), func(e any) bool {
			entry, _ := e.(map[string]any)
			for sub, v := range entry {
				if sub != "primary" && v != "" {
					return false
				}
			}
			return entry != nil
		})
		left += len(list) - len(some)
		if kept[name] = some; len(some) == 0 {
			delete(kept, name)
		}
	}
	return left > 0 && reflect.DeepEqual(kept, v2)
}

// bodyRules explain the differences. A difference that no rule explains
// fails, and so does a rule that explains nothing.
var bodyRules = map[string]func(body string, v1, v2 outcome) bool{
	// RFC 7644 table 9: invalidSyntax is about the message, invalidValue
	// about a value of the wrong type
	"a value of the wrong type is invalidValue": func(_ string, v1, v2 outcome) bool {
		return v1.refused("invalidSyntax") && v2.refused("invalidValue")
	},
	"a message that is not one is invalidSyntax": func(_ string, v1, v2 outcome) bool {
		return v1.refused("invalidValue") && v2.refused("invalidSyntax")
	},
	// RFC 7644 sections 3.3 and 3.5.1: read-only attributes are ignored
	"a read-only attribute is ignored whatever it holds": func(body string, v1, v2 outcome) bool {
		return v1.refused("invalidSyntax") && v2.ok() && containsAny(body, `"id":`, `"meta":`, `"groups":`, `"schemas":`)
	},
	// RFC 7643 section 2.5: null, an empty array and no attribute are one state
	"an empty object, array or null is no value": func(body string, v1, v2 outcome) bool {
		if !v2.ok() || !containsAny(body, `{}`, `[]`, `[null]`, `"bogus"`) {
			return false
		}
		for key, v := range v2.body { // v2 may leave out what is empty, and may not change the rest
			if v1.ok() && !reflect.DeepEqual(v1.body[key], v) {
				return false
			}
		}
		return v1.ok() || v1.refused("invalidSyntax")
	},
	// What Okta sends for a phone number or an address that was cleared
	"an entry whose texts are all empty is none": func(_ string, v1, v2 outcome) bool {
		return v1.ok() && v2.ok() && saysNothing(v1.body, v2.body)
	},
	// What Entra ID and Okta may send for a manager that was cleared
	"a manager without an id is none": func(_ string, v1, v2 outcome) bool {
		sent, _ := v1.body[enterprise].(map[string]any)
		one, isObject := sent["manager"].(map[string]any)
		if !v1.ok() || !v2.ok() || sent["manager"] != "" && (!isObject || one["value"] != "") {
			return false
		}
		rest := maps.Clone(sent)
		delete(rest, "manager")
		want := outcome{v1.status, maps.Clone(v1.body)}
		want.body[enterprise] = rest
		return equalWithout("schemas", want, v2)
	},
	"a boolean may be text": func(body string, v1, v2 outcome) bool {
		return v1.refused("invalidSyntax") && v2.ok() && strings.Contains(body, `"active":"True"`)
	},
	"schemas says what the resource holds": func(_ string, v1, v2 outcome) bool {
		return v1.ok() && v2.ok() && equalWithout("schemas", v1, v2)
	},
	"a member has a $ref": func(_ string, v1, v2 outcome) bool {
		members, _ := v2.body["members"].([]any)
		for _, m := range members {
			delete(m.(map[string]any), "$ref")
		}
		return v1.ok() && v2.ok() && members != nil && equalWithout("", v1, v2)
	},
	// RFC 7643 section 2.4
	"of two primary values the last is primary": func(body string, v1, v2 outcome) bool {
		one, two := primaries(v1.body["emails"]), primaries(v2.body["emails"])
		return v1.ok() && v2.ok() && len(one) == 2 && slices.Equal(one[1:], two) && reflect.DeepEqual(without(v1.body, "primary"), without(v2.body, "primary"))
	},
	"a member is named once": func(body string, v1, v2 outcome) bool {
		one, _ := v1.body["members"].([]any)
		two, _ := v2.body["members"].([]any)
		return v1.ok() && v2.ok() && len(one) == 2 && len(two) == 1 && one[0].(map[string]any)["value"] == two[0].(map[string]any)["value"]
	},
	keepsActive: func(body string, v1, v2 outcome) bool { // says nothing about the rest: see TestBodiesAsV1
		return v1.ok() && v2.ok() && !strings.Contains(strings.ToLower(body), `"active"`) && v1.body["active"] == nil && v2.body["active"] == true
	},
	"a member needs a value": func(body string, v1, v2 outcome) bool {
		return v1.ok() && v2.refused("invalidValue") && containsAny(body, `"members":[{"value":""}]`, `"members":[{"display":"only"}]`)
	},
	// RFC 7644 section 3.5.2.2
	"removing a required attribute is mutability": func(_ string, v1, v2 outcome) bool {
		return v1.refused("invalidValue") && v2.refused("mutability")
	},
}

const keepsActive = "a PUT without active keeps it"

func containsAny(s string, parts ...string) bool {
	return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(s, p) })
}

func equalWithout(member string, a, b outcome) bool {
	x, y := maps.Clone(a.body), maps.Clone(b.body)
	delete(x, member)
	delete(y, member)
	return reflect.DeepEqual(x, y)
}

// TestBodiesAsV1 sends odd bodies to both versions: what is accepted, what
// is refused with which status and scimType, and what is stored of it.
func TestBodiesAsV1(t *testing.T) {
	const patchHead = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":`
	const searchHead = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]`
	user := func(members string) string { return `{"userName":"u",` + members + `}` }
	requests := [][3]string{}
	add := func(method, path string, bodies ...string) {
		for _, b := range bodies {
			requests = append(requests, [3]string{method, path, b})
		}
	}
	users := []string{
		``, ` `, `null`, `[]`, `"x"`, `5`, `{`, `{}`, `{"userName":"u"`, `{"userName":"u"} x`, `{"userName":"u"}{"userName":"v"}`, `{"userName":"u"}` + "\n", `{"userName":'u'}`,
		`{"userName":""}`, `{"userName":" "}`, `{"userName":null}`, `{"userName":5}`, `{"userName":["u"]}`, `{"userName":{"value":"u"}}`, `{"displayName":"no name"}`,
		`{"USERNAME":"u"}`, `{"username":"u","displayname":"d"}`, `{"userName":"a\u0000b"}`, `{"userName":"a\nb"}`, `{"userName":"a\u007fb"}`, `{"userName":"jo$e#EXT#@x"}`, `{"userName":"ünï"}`,
		user(`"id":"mine"`), user(`"id":5`), user(`"meta":{"resourceType":"X","version":"9","created":"never"}`), user(`"meta":5`), user(`"groups":[{"value":"admins"}]`), user(`"groups":"x"`),
		user(`"schemas":[]`), user(`"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]`), user(`"schemas":["urn:nobody:knows"]`), user(`"schemas":"x"`), user(`"schemas":null`),
		user(`"active":null`), user(`"active":"True"`), user(`"active":"maybe"`), user(`"active":1`), user(`"active":[true]`), user(`"title":null`), user(`"title":5`), user(`"title":true`), user(`"title":{}`), user(`"title":""`),
		user(`"name":null`), user(`"name":{}`), user(`"name":"x"`), user(`"name":[]`), user(`"name":{"givenName":5}`), user(`"name":{"bogus":"x"}`), user(`"name":{"GIVENNAME":"g"}`),
		user(`"emails":null`), user(`"emails":[]`), user(`"emails":{}`), user(`"emails":"a@x"`), user(`"emails":["a@x"]`), user(`"emails":[null]`), user(`"emails":[{}]`), user(`"emails":[{"value":5}]`), user(`"emails":[{"value":"a@x","primary":"true"}]`),
		user(`"emails":[{"value":"a","primary":true},{"value":"b","primary":true}]`), user(`"emails":{"value":"a@x"}`), user(`"emails":[{"value":"not an address"}]`), user(`"emails":[{"type":"work"}]`),
		user(`"phoneNumbers":[{"primary":true,"type":"","value":""}]`), user(`"addresses":[{"type":"work","locality":"Athens"},{"country":"","primary":true,"type":""}]`),
		user(`"password":""`), user(`"password":null`), user(`"password":5`), user(`"password":"p"`), user(`"bogus":{"a":[1]}`), user(`"profileUrl":"::not a url"`), user(`"externalId":5`), user(`"externalId":""`),
		user(`"` + enterprise + `":null`), user(`"` + enterprise + `":{}`), user(`"` + enterprise + `":"x"`), user(`"` + enterprise + `":[]`), user(`"` + enterprise + `":{"department":"d"}`), user(`"` + strings.ToUpper(enterprise) + `":{"department":"d"}`),
		user(`"` + enterprise + `":{"department":"d","manager":""}`), user(`"` + enterprise + `":{"department":"d","manager":{"value":""}}`), user(`"` + enterprise + `":{"department":"d","manager":{"value":"","$ref":""}}`),
	}
	add("POST", "/Users", users...)
	add("PUT", "/Users/{user}", users...)
	add("POST", "/Groups", `{}`, `{"displayName":""}`, `{"displayName":"g"}`, `{"displayName":"g","members":null}`, `{"displayName":"g","members":[]}`, `{"displayName":"g","members":["x"]}`, `{"displayName":"g","members":[{}]}`,
		`{"displayName":"g","members":[{"value":""}]}`, `{"displayName":"g","members":[{"value":"x"}]}`, `{"displayName":"g","members":[{"value":"x"},{"value":"x"}]}`, `{"displayName":"g","members":[{"value":5}]}`, `{"displayName":"g","members":{"value":"x"}}`, `{"displayName":"g","members":[{"display":"only"}]}`, `{"displayName":5}`)
	add("PATCH", "/Users/{user}", ``, `null`, `[]`, `{}`, `{"Operations":[]}`, `{"Operations":[{"op":"replace","path":"title","value":"t"}]}`, `{"schemas":[],"Operations":[{"op":"replace","path":"title","value":"t"}]}`,
		`{"schemas":["urn:x"],"Operations":[{"op":"replace","path":"title","value":"t"}]}`, patchHead+`[]}`, patchHead+`null}`, patchHead+`{}}`, patchHead+`[null]}`, patchHead+`[{}]}`, patchHead+`[{"op":""}]}`, patchHead+`[{"op":"move","path":"title"}]}`,
		patchHead+`[{"op":5,"path":"title"}]}`, patchHead+`[{"op":"REPLACE","path":"title","value":"t"}]}`, patchHead+`[{"op":"replace","path":5,"value":"t"}]}`, patchHead+`[{"op":"replace","path":"","value":{"title":"t"}}]}`, patchHead+`[{"op":"replace","path":null,"value":{"title":"t"}}]}`,
		patchHead+`[{"op":"replace","value":"t"}]}`, patchHead+`[{"op":"replace","value":null}]}`, patchHead+`[{"op":"replace"}]}`, patchHead+`[{"op":"add","path":"title"}]}`, patchHead+`[{"op":"replace","path":"title"}]}`, patchHead+`[{"op":"remove"}]}`, patchHead+`[{"op":"remove","path":""}]}`,
		patchHead+`[{"OP":"replace","PATH":"title","VALUE":"t"}]}`, patchHead+`[{"op":"replace","path":"title","value":"t"}]} x`, strings.Replace(patchHead, "Operations", "operations", 1)+`[{"op":"replace","path":"title","value":"t"}]}`,
		patchHead+`[{"op":"replace","path":"userName","value":""}]}`, patchHead+`[{"op":"replace","path":"userName","value":null}]}`, patchHead+`[{"op":"remove","path":"userName"}]}`, patchHead+`[{"op":"replace","path":"userName","value":"a\u0000b"}]}`)
	for _, l := range []string{``, `,"count":null`, `,"count":0`, `,"count":"5"`, `,"count":1.5`, `,"count":-1`, `,"count":true`, `,"startIndex":null`, `,"startIndex":"x"`, `,"startIndex":9223372036854775807`, `,"count":9223372036854775807,"startIndex":2`,
		`,"count":99999999999999999999`, `,"filter":null`, `,"filter":""`, `,"filter":5`, `,"filter":"userName eq"`, `,"sortBy":null`, `,"sortBy":5`, `,"sortOrder":"up"`, `,"attributes":null`, `,"attributes":[]`, `,"attributes":"userName"`, `,"attributes":["userName"]`, `,"attributes":[5]`, `,"bogus":1`} {
		add("POST", "/Users/.search", searchHead+l+`}`)
	}
	add("POST", "/Users/.search", ``, `null`, `[]`, `{}`, `{"schemas":[]}`, `{"schemas":["urn:x"]}`, `{"count":1}`)

	explained := map[string]int{}
	for _, r := range requests {
		ask := func(s *session) outcome {
			got := s.do(r[0], r[1], r[2])
			if got.body["totalResults"] != nil {
				got.body = map[string]any{"total": got.body["totalResults"], "items": got.body["itemsPerPage"]}
			}
			delete(got.body, "id")
			delete(got.body, "meta")
			return outcome{got.status, got.body}
		}
		old, _ := v1Gateway(t)
		a, b := ask(newSession(t, old)), ask(newSession(t, v2Gateway(t)))
		if a.String() == b.String() {
			continue
		}
		if r[0] == "PUT" && bodyRules[keepsActive](r[2], a, b) { // what else is different needs a name of its own
			explained[keepsActive]++
			delete(b.body, "active")
			if a.String() == b.String() {
				continue
			}
		}
		told, why := b.String(), ""
		for name, rule := range bodyRules {
			if rule(r[2], a, b) {
				why = name
				explained[name]++
			}
		}
		if why == "" {
			t.Errorf("%s %s %s\n v1.4.1 %s\n v2     %s", r[0], r[1], r[2], a, told)
		}
	}
	for name := range bodyRules {
		if explained[name] == 0 {
			t.Errorf("the rule %q explains nothing any more: remove it", name)
		}
	}
	t.Logf("%d requests; answered differently, by rule: %v", len(requests), explained)
}

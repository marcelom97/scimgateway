package v1check

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// change is one PATCH request with what both versions made of it: the
// status, and the resource afterwards
type change struct {
	op, path, value string
	before          map[string]any
	v1, v2          outcome
}

// under reports whether the path is an attribute or something in it
func (c change) under(name string) bool {
	return c.path == name || strings.HasPrefix(c.path, name+".") || strings.HasPrefix(c.path, name+"[") || strings.HasPrefix(c.path, name+":")
}

func (c change) bothOK() bool { return c.v1.ok() && c.v2.ok() }

// refusedNow: v1 answered 200 and v2 says what is wrong
func (c change) refusedNow() bool { return c.v1.ok() && c.v2.refused("invalidValue") }

// knownParts are the sub-attributes that the values below use and the
// schema has, by attribute
var knownParts = map[string][]string{
	"name": {"givenName"}, "emails": {"value", "type", "primary"}, "phoneNumbers": {"value", "type", "primary"},
	"addresses": {"type", "primary"}, "roles": {"value", "type", "primary"}, "members": {"value", "type"},
	enterprise + ":manager": {"value"}, enterprise: {},
}

// strange reports whether the value is an object, or a list of them, with
// no name that the schema has for the attribute
func (c change) strange() bool {
	if c.path == "" || c.op == "remove" { // a remove has no value
		return false
	}
	var v any
	_ = json.Unmarshal([]byte(c.value), &v)
	if list, ok := v.([]any); ok && len(list) == 1 {
		v = list[0]
	}
	obj, ok := v.(map[string]any)
	if !ok || len(obj) == 0 {
		return false
	}
	attribute := ""
	for name := range knownParts {
		if c.under(name) && len(name) > len(attribute) {
			attribute = name
		}
	}
	for name := range obj {
		if slices.Contains(knownParts[attribute], name) {
			return false
		}
	}
	return true
}

// patchRules explain the differences between v1.4.1 and v2. A difference
// that no rule explains fails, and so does a rule that explains nothing.
var patchRules = map[string]func(c change) bool{
	// RFC 7644 section 3.5.2
	"a new primary value takes the flag": func(c change) bool {
		if !c.bothOK() || !reflect.DeepEqual(without(c.v1.body, "primary"), without(c.v2.body, "primary")) {
			return false
		}
		for name := range c.v1.body {
			was, one, two := primaries(c.before[name]), primaries(c.v1.body[name]), primaries(c.v2.body[name])
			// v1 left the old flag beside the new one: v2 has the new one
			if !slices.Equal(one, two) && (len(two) != 1 || !slices.Contains(one, two[0]) || slices.Contains(was, two[0])) {
				return false
			}
		}
		return true
	},
	// One that a value filter turned into another that is there
	"a member is named once": func(c change) bool {
		one, _ := c.v1.body["members"].([]any)
		seen, once := map[any]bool{}, []any{}
		for _, m := range one {
			if value := m.(map[string]any)["value"]; !seen[value] {
				seen[value] = true
				once = append(once, m)
			}
		}
		return c.bothOK() && len(once) < len(one) && reflect.DeepEqual(once, c.v2.body["members"])
	},
	// RFC 7643 section 2.4: a list has a value and its type once. v1 added
	// it again
	"a value that is there is completed, not added again": func(c change) bool {
		if !c.bothOK() || c.op == "remove" {
			return false
		}
		again := false
		for name := range c.v1.body {
			one, two := c.v1.body[name], c.v2.body[name]
			if reflect.DeepEqual(one, two) {
				continue
			}
			values, twice := identities(one)
			got, stillTwice := identities(two)
			if !twice || stillTwice || !reflect.DeepEqual(values, got) || len(primaries(two)) > 1 {
				return false
			}
			again = true
		}
		return again
	},
	// v1 compared the whole object, and answered 200 when nothing was equal
	"a value to remove is known by its value and type": func(c change) bool {
		if c.op != "remove" || !c.bothOK() || !reflect.DeepEqual(c.before, c.v1.body) {
			return false
		}
		var named any
		_ = json.Unmarshal([]byte(c.value), &named)
		if _, isList := named.([]any); !isList {
			named = []any{named}
		}
		gone, _ := identities(named)
		left, _ := identities(c.before[c.path])
		for id := range gone {
			delete(left, id)
		}
		got, _ := identities(c.v2.body[c.path])
		rest, after := maps.Clone(c.before), maps.Clone(c.v2.body)
		delete(rest, c.path)
		delete(after, c.path)
		return reflect.DeepEqual(left, got) && reflect.DeepEqual(rest, after)
	},
	// RFC 7643 section 2.5
	"what holds nothing is no value": func(c change) bool {
		return c.bothOK() && !c.strange() && reflect.DeepEqual(pruned(c.v1.body), pruned(c.v2.body))
	},
	"an entry whose texts are all empty is none": func(c change) bool {
		return c.bothOK() && saysNothing(c.v1.body, c.v2.body)
	},
	// v1 stored an empty value in place of the one that was there
	"a name no schema describes changes nothing": func(c change) bool {
		return c.bothOK() && c.strange() && reflect.DeepEqual(c.before, c.v2.body)
	},
	"a part of a manager no schema describes is dropped": func(c change) bool {
		sent, _ := c.v1.body[enterprise].(map[string]any)
		got, _ := c.v2.body[enterprise].(map[string]any)
		one, _ := sent["manager"].(map[string]any)
		two, _ := got["manager"].(map[string]any)
		return c.bothOK() && len(one) > 1 && len(two) == 1 && one["value"] == two["value"]
	},
	"a manager given as text is its value": func(c change) bool {
		sent, _ := c.v1.body[enterprise].(map[string]any)
		got, _ := c.v2.body[enterprise].(map[string]any)
		two, _ := got["manager"].(map[string]any)
		text, isText := sent["manager"].(string)
		return c.bothOK() && isText && two["value"] == text
	},
	"a manager in a list of one is that manager": func(c change) bool {
		got, _ := c.v2.body[enterprise].(map[string]any)
		one, _ := got["manager"].(map[string]any)
		var sent []any
		_ = json.Unmarshal([]byte(c.value), &sent)
		if len(sent) != 1 || !c.v2.ok() || !c.under(enterprise+":manager") {
			return false
		}
		if obj, isObject := sent[0].(map[string]any); isObject {
			return obj["value"] == one["value"]
		}
		return sent[0] == one["value"]
	},
	"a number for an extension attribute is stored as text": func(c change) bool {
		return c.bothOK() && c.value == "5" && strings.HasPrefix(c.path, enterprise+":") && strings.ReplaceAll(c.v1.String(), `:5`, `:"5"`) == c.v2.String()
	},
	"a value of an extension is checked against the schema": func(c change) bool {
		return c.refusedNow() && c.op != "remove" && c.under(enterprise)
	},
	"primary is true or false": func(c change) bool {
		return c.refusedNow() && c.op != "remove" && strings.HasSuffix(c.path, ".primary")
	},
	"a password cannot be removed": func(c change) bool {
		return c.refusedNow() && c.path == "password" && (c.op == "remove" || c.value == "" || c.value == `""` || c.value == "null")
	},
	// v1 answered 200 and removed nothing
	"what to remove from a list is an object": func(c change) bool {
		return c.refusedNow() && c.op == "remove" && !strings.ContainsAny(c.path, ".[") && reflect.DeepEqual(c.before, c.v1.body)
	},
	"removing a required attribute is mutability": func(c change) bool {
		return c.v2.refused("mutability") && (c.path == "displayName" || c.path == "userName" || containsAny(c.value, `"displayName":null`, `"userName":null`))
	},
	"a wrong value is noticed before a missing target": func(c change) bool {
		return c.v1.refused("noTarget") && c.v2.refused("invalidValue")
	},
	"null takes away an extension, also in an add": func(c change) bool {
		return c.v1.refused("invalidValue") && c.v2.ok() && c.value == `{"`+enterprise+`":null}` && c.v2.body[enterprise] == nil
	},
	// v1 made a value of the filter alone, an e-mail address with a type and
	// no address, and a member without a value
	"nothing to put creates nothing": func(c change) bool {
		return c.bothOK() && (strings.Contains(c.path+c.value, " eq ") || c.path == "members") && (c.value == "{}" || strings.Contains(c.value, "null")) && reflect.DeepEqual(c.before, c.v2.body)
	},
}

// primaries are the positions of the values of a list that are primary
func primaries(list any) (at []int) {
	values, _ := list.([]any)
	for i, e := range values {
		if obj, _ := e.(map[string]any); obj["primary"] == true {
			at = append(at, i)
		}
	}
	return at
}

// identities are the values of a list by value and type, without case, and
// whether one is there twice
func identities(list any) (ids map[string]bool, twice bool) {
	values, _ := list.([]any)
	ids = map[string]bool{}
	for _, e := range values {
		obj, _ := e.(map[string]any)
		id := strings.ToLower(fmt.Sprint(obj["value"], " ", obj["type"]))
		twice = twice || ids[id]
		ids[id] = true
	}
	return ids, twice
}

// without returns a copy of a value with every member of that name removed
func without(v any, name string) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if k != name {
				out[k] = without(e, name)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = without(e, name)
		}
		return out
	}
	return v
}

// pruned returns a value without everything that holds nothing: "", {}, []
func pruned(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if p := pruned(e); p != nil {
				out[k] = p
			}
		}
		if len(out) > 0 {
			return out
		}
		return nil
	case []any:
		var out []any
		for _, e := range x {
			if p := pruned(e); p != nil {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
		return nil
	case string:
		if x == "" {
			return nil
		}
	}
	return v
}

// TestPatchAsV1 sends every combination of an op, a path and a value to
// both versions, each on a resource of its own, and compares the answer and
// the resource afterwards.
func TestPatchAsV1(t *testing.T) {
	values := []string{
		``, `null`, `"s"`, `""`, `true`, `"False"`, `5`, `{}`, `[]`, `["a"]`,
		`{"value":"n@x"}`, `{"value":"n@x","type":"work","primary":true}`, `{"value":"w@x","type":"other"}`, `{"givenName":"N"}`, `{"givenName":null}`, `{"type":null}`,
		`[{"value":"n@x","type":"other"}]`, `[{"value":"n@x","type":"other","primary":true}]`, `[{"value":"w@x"}]`,
		`{"value":"w@x","type":"work","display":"X"}`, `[{"value":"H@X","type":"Home","primary":true}]`, `[{"value":"n@x","type":"work"},{"value":"N@x","type":"WORK","display":"X"}]`,
	}
	type suite struct {
		endpoint       string
		seeds          []string
		paths, objects []string // with a path, and without
	}
	suites := []suite{{
		endpoint: "/Users",
		seeds: []string{
			`{"userName":"%s"}`,
			`{"userName":"%s","displayName":"D","title":"T","active":true,"name":{"givenName":"G","familyName":"F"},"emails":[{"value":"w@x","type":"work","primary":true},{"value":"h@x","type":"home"}],"phoneNumbers":[{"value":"1","type":"work"},{"value":"2","type":"mobile","primary":true}],"addresses":[{"type":"work","locality":"L","primary":true}],"roles":[{"value":"r1"}],"` + enterprise + `":{"employeeNumber":"7","department":"Dept","manager":{"value":"m1"}}}`,
		},
		paths: []string{
			"displayName", "title", "active", "userName", "externalId", "name", "name.givenName", "nickName", "password",
			"emails", `emails[type eq "work"]`, `emails[type eq "work"].value`, `emails[type eq "home"].primary`, `emails[type eq "other"].value`, `emails[type eq "other"]`,
			`emails[value eq "w@x"]`, `emails[primary eq true].value`, "emails.value", "emails.type", `emails[type eq "work" and primary eq true].display`,
			"phoneNumbers", `phoneNumbers[type eq "mobile"].value`, `phoneNumbers[type eq "work"].primary`, "addresses", `addresses[type eq "work"].locality`, `addresses[type eq "home"].locality`, `addresses[type eq "work"]`,
			"roles", `roles[value eq "r1"].display`, enterprise, enterprise + ":employeeNumber", enterprise + ":department", enterprise + ":manager", enterprise + ":manager.value",
		},
		objects: []string{
			`{"displayName":"P","name.givenName":"PG","active":"False"}`, `{"title":null}`, `{"title":null,"nickName":"New"}`, `{"title":""}`, `{"title":[]}`, `{"active":null}`, `{"userName":null}`,
			`{"emails":[]}`, `{"emails":null}`, `{"emails":[{"value":"n@x","type":"work"}]}`, `{"emails[type eq \"work\"].value":"n@x","displayName":"P"}`, `{"emails[type eq \"other\"].value":"n@x"}`, `{"emails[type eq \"other\"].value":null}`,
			`{"name":null}`, `{"name":{}}`, `{"name":{"givenName":null}}`, `{"name.givenName":null}`, `{"name":{"familyName":"X"},"name.givenName":"Y"}`,
			`{"` + enterprise + `:manager":null}`, `{"` + enterprise + `:department":null}`, `{"` + enterprise + `":{"department":null}}`, `{"` + enterprise + `":null}`, `{"` + enterprise + `":{"department":"X"}}`,
			`{"id":"x","meta":null,"groups":[],"displayName":"P"}`, `{"password":null}`, `{"password":"","displayName":"P"}`, `{"bogus":1}`, `{}`,
		},
	}, {
		endpoint: "/Groups",
		seeds:    []string{`{"displayName":"%s"}`, `{"displayName":"%s","members":[{"value":"a"},{"value":"w@x","display":"B"},{"value":"c"}]}`},
		paths:    []string{"members", `members[value eq "a"]`, `members[value eq "a" or value eq "c"]`, `members[value ne "a"]`, `members[display eq "B"]`, `members[value eq "a"].display`, "members.display", "externalId"},
		objects:  []string{`{"members":[]}`, `{"members":null}`, `{"members":[{"value":"z"}]}`, `{"members":[],"externalId":"E"}`, `{"displayName":null}`, `{"id":"x","externalId":"E"}`},
	}}

	old, _ := v1Gateway(t)
	gateways := []*session{{h: old}, {h: v2Gateway(t)}}
	clean := func(body map[string]any) map[string]any {
		for _, name := range []string{"id", "meta", "schemas"} {
			delete(body, name)
		}
		for _, list := range body { // v1 has no $ref, and writes a flag that is false
			values, _ := list.([]any)
			for _, e := range values {
				if obj, ok := e.(map[string]any); ok {
					delete(obj, "$ref")
					if obj["primary"] == false {
						delete(obj, "primary")
					}
				}
			}
		}
		return body
	}
	n := 0
	explained := map[string]int{}
	try := func(endpoint, seed, op, path, value string) {
		n++
		c := change{op: op, path: path, value: value}
		operation := map[string]any{"op": op}
		if path != "" {
			operation["path"] = path
		}
		if value != "" {
			operation["value"] = json.RawMessage(value)
		}
		one, _ := json.Marshal(operation)
		for i, s := range gateways {
			created := s.do("POST", endpoint, fmt.Sprintf(seed, fmt.Sprintf("u%d", n)))
			id, _ := created.body["id"].(string)
			if created.status != http.StatusCreated {
				t.Fatalf("seed: %d %s", created.status, created.raw)
			}
			before := clean(maps.Clone(created.body))
			answer := s.do("PATCH", endpoint+"/"+id, patchBody(string(one)))
			after := outcome{answer.status, clean(s.do("GET", endpoint+"/"+id, "").body)}
			if !after.ok() {
				if !reflect.DeepEqual(before, after.body) {
					t.Errorf("%s: refused with %d, and the resource changed", one, answer.status)
				}
				after.body = map[string]any{"scimType": answer.body["scimType"]}
			}
			if c.before = before; i == 0 {
				c.v1 = after
			} else {
				c.v2 = after
			}
		}
		if c.v1.String() == c.v2.String() {
			return
		}
		found := false
		for name, rule := range patchRules {
			if rule(c) {
				found = true
				explained[name]++
			}
		}
		if !found {
			t.Errorf("%s on %s\n v1.4.1 %s\n v2     %s", one, seed[:min(len(seed), 60)], c.v1, c.v2)
		}
	}
	for _, s := range suites {
		for _, seed := range s.seeds {
			for _, op := range []string{"add", "replace", "remove"} {
				for _, path := range s.paths {
					for _, value := range values {
						try(s.endpoint, seed, op, path, value)
					}
				}
				for _, value := range s.objects {
					try(s.endpoint, seed, op, "", value)
				}
			}
		}
	}
	for name := range patchRules {
		if explained[name] == 0 {
			t.Errorf("the rule %q explains nothing any more: remove it", name)
		}
	}
	t.Logf("%d requests; answered differently, by rule: %v", n, explained)
}

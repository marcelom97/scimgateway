package patch_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/eval"
	"github.com/marcelom97/scimgateway/v2/internal/patch"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/internal/schema"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/scim"
)

func body(ops string) []byte {
	return []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + ops + `]}`)
}

func apply(typ *scim.ResourceType, quirks quirk.Set, cur doc.Doc, ops string) (doc.Doc, error) {
	o := patch.Options{Type: typ, Quirks: quirks, MaxOperations: 1000, MaxValues: 10000}
	decoded, err := patch.Decode(body(ops), o)
	if err != nil {
		return nil, err
	}
	next, err := patch.Apply(cur, decoded, o)
	if err != nil {
		return nil, err
	}
	return next, schema.Validate(next, typ)
}

const enterprise = scim.SchemaEnterpriseUser

func user() doc.Doc {
	return doc.Doc{
		"id": "42", "userName": "bjensen", "active": true, "displayName": "Babs",
		"emails":   []any{map[string]any{"value": "b@work.example", "type": "work", "primary": true}},
		"meta":     map[string]any{"created": "2026-01-01T00:00:00Z", "version": "1"},
		enterprise: json.RawMessage(`{"department":"Sales"}`), // as it comes from a store: raw
	}
}

func group() doc.Doc {
	return doc.Doc{"id": "g1", "displayName": "Engineering", "members": []any{
		map[string]any{"value": "0015000000Abcde"}, map[string]any{"value": "0015000000aBcde"}, map[string]any{"value": "u3"},
	}}
}

func ext(d doc.Doc, urn string) map[string]any {
	m, _ := doc.Extension(d, urn)
	return m
}

// Requests that v1.4.0 answered wrongly and that concern PATCH
// and filters, as assertions. Each passes here because the rule is a column
// of the schema table read by one reader, not because of a fix at one call
// site.
func TestEngineProbes(t *testing.T) {
	userType, groupType := scim.UserType(), scim.GroupType()
	wantErr := func(name string, err, kind error) {
		t.Helper()
		if !errors.Is(err, kind) {
			t.Errorf("%s: got %v, want %v", name, err, kind)
		}
	}

	t.Run("E1 a second primary value takes the flag", func(t *testing.T) {
		next, err := apply(userType, quirk.Tolerant, user(), `{"op":"add","path":"emails","value":[{"value":"b@home.example","type":"home","primary":true}]}`)
		if err != nil {
			t.Fatal(err)
		}
		primaries := 0
		for _, e := range next["emails"].([]any) {
			if e.(map[string]any)["primary"] == true {
				primaries++
				if e.(map[string]any)["type"] != "home" {
					t.Error("the old value kept the flag")
				}
			}
		}
		if primaries != 1 {
			t.Errorf("%d primary e-mails", primaries)
		}
	})
	t.Run("E2 a required attribute cannot be removed, for any type", func(t *testing.T) {
		_, err := apply(groupType, quirk.Tolerant, group(), `{"op":"remove","path":"displayName"}`)
		wantErr("remove displayName", err, scimerr.ErrMutability)
		_, err = apply(groupType, quirk.Tolerant, group(), `{"op":"replace","path":"displayName","value":" "}`)
		wantErr("blank displayName", err, scim.ErrInvalidValue)
	})
	t.Run("E7 an unknown sub-attribute is one answer in every spelling", func(t *testing.T) {
		for _, path := range []string{`name.bogus`, `emails[type eq \"work\"].bogus`, `emails.bogus`} {
			_, err := apply(userType, quirk.Strict, user(), `{"op":"replace","path":"`+path+`","value":"x"}`)
			wantErr("strict, "+path, err, scim.ErrInvalidPath)
			next, err := apply(userType, quirk.Tolerant, user(), `{"op":"replace","path":"`+path+`","value":"x"}`)
			if err != nil || !doc.Equal(next["emails"], user()["emails"]) || next["name"] != nil {
				t.Errorf("tolerant, %s: nothing may happen; got %v, %v", path, next, err)
			}
		}
	})
	t.Run("E8 E19 what the schema makes read-only cannot be written", func(t *testing.T) {
		for _, path := range []string{"id", "meta.created", "groups", "schemas", "urn:ietf:params:scim:schemas:core:2.0:User:ID", enterprise + ":manager.displayName"} {
			_, err := apply(userType, quirk.Tolerant, user(), `{"op":"replace","path":"`+path+`","value":"x"}`)
			wantErr(path, err, scimerr.ErrMutability)
		}
	})
	t.Run("E9 a filter on an extension URN", func(t *testing.T) {
		f, err := scim.ParseFilter(enterprise+" pr", scim.ParseOptions{Type: userType})
		if err != nil || !eval.Match(f, user()) {
			t.Errorf("the user has the extension: %v", err)
		}
		without := user()
		delete(without, enterprise)
		if eval.Match(f, without) {
			t.Error("a user without the extension matched")
		}
	})
	t.Run("E10 a DateTime compares as an instant", func(t *testing.T) {
		f, _ := scim.ParseFilter(`meta.created eq "2026-01-01T01:00:00+01:00"`, scim.ParseOptions{Type: userType})
		if !eval.Match(f, user()) {
			t.Error("the same instant in another zone did not match")
		}
	})
	t.Run("E14 the operations of one PATCH are counted, and so are their values", func(t *testing.T) {
		ops := strings.TrimSuffix(strings.Repeat(`{"op":"add","path":"nickName","value":"x"},`, 1001), ",")
		_, err := apply(userType, quirk.Tolerant, user(), ops)
		wantErr("1001 operations", err, scimerr.ErrTooLarge)
		// one operation with 10,001 values costs as much as 10,001 operations
		members := strings.TrimSuffix(strings.Repeat(`{"value":"m"},`, 10001), ",")
		_, err = apply(groupType, quirk.Tolerant, group(), `{"op":"add","path":"members","value":[`+members+`]}`)
		wantErr("10,001 values", err, scimerr.ErrTooLarge)
	})
	t.Run("E15 E21 a boolean as a string: one rule for every boolean", func(t *testing.T) {
		next, err := apply(userType, quirk.Tolerant, user(),
			`{"op":"Replace","path":"active","value":"False"},
			 {"op":"add","path":"emails","value":[{"value":"x@example.com","primary":"true"}]},
			 {"op":"add","path":"addresses","value":[{"country":"GR","primary":"True"}]}`)
		if err != nil || next["active"] != false || next["addresses"].([]any)[0].(map[string]any)["primary"] != true {
			t.Errorf("%v %v", next, err)
		}
		_, err = apply(userType, quirk.Tolerant, user(), `{"op":"add","path":"emails","value":[{"value":"x@example.com","primary":"definitely"}]}`)
		wantErr("primary: definitely", err, scim.ErrInvalidValue)
		_, err = apply(userType, quirk.Strict, user(), `{"op":"replace","path":"active","value":"False"}`)
		wantErr("strict mode", err, scim.ErrInvalidValue)
	})
	t.Run("E18 a member's value compares with case, in both spellings", func(t *testing.T) {
		for _, op := range []string{
			`{"op":"remove","path":"members[value eq \"0015000000Abcde\"]"}`,
			`{"op":"Remove","path":"members","value":[{"value":"0015000000Abcde"}]}`,
		} {
			next, err := apply(groupType, quirk.Tolerant, group(), op)
			if err != nil {
				t.Fatal(err)
			}
			left := doc.ListToMembers(next["members"])
			if len(left) != 2 || left[0].Value != "0015000000aBcde" {
				t.Errorf("%s left %v; the member that differs only in case must stay", op, left)
			}
		}
	})
}

// What v1's CHANGELOG records about PATCH requests, kept: each of these
// changed in the first version of this design without being listed.
func TestPatchRequestsAsV1ReadThem(t *testing.T) {
	userType, groupType := scim.UserType(), scim.GroupType()
	o := patch.Options{Type: userType, Quirks: quirk.Tolerant, MaxOperations: 10}
	t.Run("add needs a value (v1.2.0)", func(t *testing.T) {
		next, err := apply(userType, quirk.Tolerant, user(), `{"op":"add","path":"displayName"}`)
		if !errors.Is(err, scim.ErrInvalidValue) || next != nil {
			t.Errorf("add without a value: %v; it must be refused, and must never remove the attribute", err)
		}
		if _, err := apply(userType, quirk.Tolerant, user(), `{"op":"add","path":"displayName","value":null}`); !errors.Is(err, scim.ErrInvalidValue) {
			t.Errorf("add with null: %v", err)
		}
	})
	t.Run("a PatchOp names its schema (v1.1.1)", func(t *testing.T) {
		if _, err := patch.Decode([]byte(`{"Operations":[{"op":"add","path":"nickName","value":"x"}]}`), o); !errors.Is(err, scimerr.ErrInvalidSyntax) {
			t.Errorf("no schemas: %v", err)
		}
		if _, err := patch.Decode([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:patchop"],"Operations":[{"op":"add","path":"nickName","value":"x"}]}`), o); err != nil {
			t.Errorf("the URN in another case: %v", err)
		}
	})
	t.Run("content after the JSON document is refused (v1.1.1)", func(t *testing.T) {
		if _, err := patch.Decode(append(body(`{"op":"add","path":"nickName","value":"x"}`), []byte(` {"more":1}`)...), o); !errors.Is(err, scimerr.ErrInvalidSyntax) {
			t.Errorf("%v", err)
		}
	})
	t.Run("a key of a path-less value that is no path is ignored (v1.2.0)", func(t *testing.T) {
		next, err := apply(userType, quirk.Tolerant, user(), `{"op":"replace","value":{"display name!":"x","9lives":"y","nickName":"Bee"}}`)
		if err != nil || next["nickName"] != "Bee" {
			t.Errorf("%v %v", next, err)
		}
	})
	t.Run("a string for manager is its value (v1, Entra ID)", func(t *testing.T) {
		next, err := apply(userType, quirk.Tolerant, user(), `{"op":"Add","path":"`+enterprise+`:manager","value":"26118915-6090"}`)
		if m, _ := ext(next, enterprise)["manager"].(map[string]any); err != nil || m["value"] != "26118915-6090" {
			t.Errorf("%v %v", next, err)
		}
		if _, err := apply(userType, quirk.Strict, user(), `{"op":"add","path":"`+enterprise+`:manager","value":"26118915-6090"}`); !errors.Is(err, scim.ErrInvalidValue) {
			t.Errorf("strict mode: %v", err)
		}
	})
	t.Run("a value of the wrong type is refused, never stored as nothing", func(t *testing.T) {
		for _, op := range []string{
			`{"op":"replace","path":"userName","value":123}`,
			`{"op":"replace","path":"userName","value":{"x":1}}`,
			`{"op":"replace","value":{"userName":["a"]}}`,
			`{"op":"add","path":"emails","value":"a@b.c"}`,
			`{"op":"replace","path":"name","value":"Barbara"}`,
		} {
			if next, err := apply(userType, quirk.Tolerant, user(), op); !errors.Is(err, scim.ErrInvalidValue) {
				t.Errorf("%s: got %v, %v", op, next, err)
			}
		}
	})
	t.Run("an immutable sub-attribute cannot be changed", func(t *testing.T) {
		_, err := apply(groupType, quirk.Tolerant, group(), `{"op":"replace","path":"members[value eq \"u3\"].value","value":"u4"}`)
		if !errors.Is(err, scimerr.ErrMutability) {
			t.Errorf("%v", err)
		}
		if _, err := apply(groupType, quirk.Tolerant, group(), `{"op":"replace","path":"members[value eq \"u3\"].display","value":"Three"}`); err != nil {
			t.Errorf("display is not immutable: %v", err)
		}
	})
	t.Run("a password is replaced, never removed", func(t *testing.T) {
		next, err := apply(userType, quirk.Tolerant, user(), `{"op":"replace","path":"password","value":"n3w"}`)
		if err != nil || next["password"] != "n3w" {
			t.Errorf("%v %v", next, err)
		}
		if _, err := apply(userType, quirk.Tolerant, user(), `{"op":"remove","path":"password"}`); !errors.Is(err, scim.ErrInvalidValue) {
			t.Errorf("remove password: %v; an empty password means keep, so removing one can only pretend", err)
		}
	})
}

// An extension nobody registered is addressed, stored, removed and
// filtered like one that is. In the first version of this design the three
// RFC-shaped operations below stored the data under a URN cut at the wrong
// colon, where nothing read it.
func TestUnregisteredExtensions(t *testing.T) {
	userType := scim.UserType()
	const urn = "urn:ietf:params:scim:schemas:extension:CustomExtensionName:2.0:User"
	for name, op := range map[string]string{
		"Entra: an attribute by its URN path":         `{"op":"add","path":"` + urn + `:CustomAttribute","value":"x"}`,
		"the whole extension as the path":             `{"op":"add","path":"` + urn + `","value":{"CustomAttribute":"x"}}`,
		"the whole extension in a path-less value":    `{"op":"add","value":{"` + urn + `":{"CustomAttribute":"x"}}}`,
		"the attribute as a key of a path-less value": `{"op":"replace","value":{"` + urn + `:CustomAttribute":"x"}}`,
	} {
		next, err := apply(userType, quirk.Tolerant, user(), op)
		if err != nil || ext(next, urn)["CustomAttribute"] != "x" {
			t.Errorf("%s: %v (%v); the data must be under %s", name, next, err, urn)
			continue
		}
		for key := range next {
			if strings.HasPrefix(key, "urn:") && key != urn && key != enterprise {
				t.Errorf("%s: data under the wrong key %q", name, key)
			}
		}
		// the same filter finds it, and the same path removes it
		f, _ := scim.ParseFilter(urn+" pr", scim.ParseOptions{Type: userType})
		g, _ := scim.ParseFilter(urn+`:CustomAttribute eq "X"`, scim.ParseOptions{Type: userType})
		if !eval.Match(f, next) || !eval.Match(g, next) || eval.Match(f, user()) {
			t.Errorf("%s: a filter on the extension does not see it", name)
		}
		gone, err := apply(userType, quirk.Tolerant, next, `{"op":"remove","path":"`+urn+`"}`)
		if _, still := gone[urn]; err != nil || still {
			t.Errorf("%s: remove by the URN left %v (%v)", name, gone[urn], err)
		}
		if schemas := fmt.Sprint(next["schemas"]); !strings.Contains(schemas, urn) || strings.Contains(fmt.Sprint(gone["schemas"]), urn) {
			t.Errorf("%s: schemas does not follow the data: %v then %v", name, next["schemas"], gone["schemas"])
		}
	}
	if _, err := apply(userType, quirk.Strict, user(), `{"op":"add","path":"`+urn+`:CustomAttribute","value":"x"}`); !errors.Is(err, scim.ErrInvalidPath) {
		t.Errorf("strict mode: %v", err)
	}
	// A backend with nowhere to keep such data says so; then nothing changes
	// and its store is not called
	closed := scim.UserType()
	closed.DropUnregistered = true
	next, err := apply(closed, quirk.Tolerant, user(), `{"op":"add","path":"`+urn+`:CustomAttribute","value":"x"}`)
	if err != nil || !doc.Equal(next, withSchemas(user(), closed)) {
		t.Errorf("DropUnregistered: %v %v", next, err)
	}
	// An extension the PATCH did not touch is still the bytes the store gave
	untouched, _ := apply(userType, quirk.Tolerant, user(), `{"op":"replace","path":"displayName","value":"B"}`)
	if raw, isRaw := untouched[enterprise].(json.RawMessage); !isRaw || string(raw) != `{"department":"Sales"}` {
		t.Errorf("an untouched extension was decoded or re-encoded: %T %v", untouched[enterprise], untouched[enterprise])
	}
}

func withSchemas(d doc.Doc, t *scim.ResourceType) doc.Doc {
	schema.SetSchemas(d, t)
	return d
}

// The shapes Entra ID and Okta send (research, section 1.4), each with the
// switch of the quirk table that lets it through.
func TestClientShapes(t *testing.T) {
	userType, groupType := scim.UserType(), scim.GroupType()
	t.Run("Entra: path-less replace with dotted and URN keys", func(t *testing.T) {
		ops := `{"op":"replace","value":{"displayName":"Bjfe","name.givenName":"Kkom","` + enterprise + `:employeeNumber":"Aklq"}}`
		next, err := apply(userType, quirk.Tolerant, user(), ops)
		if err != nil || next["displayName"] != "Bjfe" || next["name"].(map[string]any)["givenName"] != "Kkom" ||
			ext(next, enterprise)["employeeNumber"] != "Aklq" || ext(next, enterprise)["department"] != "Sales" {
			t.Errorf("%v %v", next, err)
		}
		if _, err := apply(userType, quirk.Strict, user(), ops); !errors.Is(err, scim.ErrInvalidPath) {
			t.Errorf("strict mode: %v", err)
		}
	})
	t.Run("Entra: replace through a filter that matches nothing creates the value", func(t *testing.T) {
		ops := `{"op":"replace","path":"emails[type eq \"home\"].value","value":"b@home.example"}`
		next, err := apply(userType, quirk.Tolerant, user(), ops)
		if err != nil || len(next["emails"].([]any)) != 2 || next["emails"].([]any)[1].(map[string]any)["type"] != "home" {
			t.Errorf("%v %v", next["emails"], err)
		}
		if _, err := apply(userType, quirk.Strict, user(), ops); !errors.Is(err, scimerr.ErrNoTarget) {
			t.Errorf("strict mode: %v", err)
		}
	})
	t.Run("Entra: manager set, changed and removed by URN path", func(t *testing.T) {
		urn := enterprise + ":manager"
		next, err := apply(userType, quirk.Tolerant, user(), `{"op":"Add","path":"`+urn+`","value":{"value":"7"}},{"op":"replace","path":"`+urn+`.value","value":"8"}`)
		if err != nil || ext(next, enterprise)["manager"].(map[string]any)["value"] != "8" {
			t.Errorf("%v %v", next, err)
		}
		next, err = apply(userType, quirk.Tolerant, next, `{"op":"remove","path":"`+urn+`"}`)
		if _, has := ext(next, enterprise)["manager"]; err != nil || has {
			t.Errorf("%v %v", next, err)
		}
	})
	t.Run("Entra: an empty text takes the manager away", func(t *testing.T) {
		urn := enterprise + ":manager"
		for _, op := range []string{
			`{"op":"Replace","path":"` + urn + `","value":""}`, // what Entra ID sends
			`{"op":"Add","path":"` + urn + `","value":""}`,
			`{"op":"replace","path":"` + urn + `","value":{"value":""}}`,
			`{"op":"replace","path":"` + urn + `","value":[{"value":""}]}`,
			`{"op":"replace","path":"` + urn + `.value","value":""}`,
			`{"op":"replace","value":{"` + urn + `":""}}`,
			`{"op":"replace","value":{"` + urn + `.value":""}}`,
			`{"op":"replace","value":{"` + enterprise + `":{"manager":""}}}`,
			`{"op":"replace","path":"` + enterprise + `","value":{"manager":{"value":""}}}`,
		} {
			cur := user()
			cur[enterprise] = map[string]any{"department": "Sales", "manager": map[string]any{"value": "m1"}}
			next, err := apply(userType, quirk.Tolerant, cur, op)
			if m, has := ext(next, enterprise)["manager"]; err != nil || has || ext(next, enterprise)["department"] != "Sales" {
				t.Errorf("%s: manager %v, %v", op, m, err)
			}
			delete(cur, enterprise)
			next, err = apply(userType, quirk.Tolerant, cur, op)
			if _, has := next[enterprise]; err != nil || has {
				t.Errorf("%s, with no manager before: %v %v", op, next[enterprise], err)
			}
		}
		if _, err := apply(userType, quirk.Strict, user(), `{"op":"replace","path":"`+urn+`","value":""}`); !errors.Is(err, scim.ErrInvalidValue) {
			t.Errorf("strict mode: %v", err)
		}
	})
	t.Run("an empty text is no value for one member of several", func(t *testing.T) {
		for _, value := range []string{`""`, `[{"value":"b"}]`} {
			group := doc.Doc{"displayName": "G", "members": []any{map[string]any{"value": "a"}}}
			next, err := apply(groupType, quirk.Tolerant, group, `{"op":"replace","path":"members[value eq \"a\"]","value":`+value+`}`)
			if !errors.Is(err, scim.ErrInvalidValue) {
				t.Errorf("%s: %v %v", value, next["members"], err)
			}
		}
	})
	t.Run("Okta: an entry whose texts are all empty is none", func(t *testing.T) {
		const blank = `{"primary":true,"type":"","value":""}`
		one := []any{map[string]any{"type": "work", "value": "1"}}
		for op, want := range map[string]any{
			`{"op":"replace","path":"phoneNumbers","value":[` + blank + `]}`:                             nil,
			`{"op":"replace","path":"phoneNumbers","value":` + blank + `}`:                               nil,
			`{"op":"replace","value":{"phoneNumbers":[` + blank + `]}}`:                                  nil,
			`{"op":"replace","path":"phoneNumbers","value":[` + blank + `,{"type":"work","value":"1"}]}`: one,
			`{"op":"add","path":"phoneNumbers","value":[` + blank + `]}`:                                 one,
			`{"op":"remove","path":"phoneNumbers","value":[` + blank + `]}`:                              one,
		} {
			cur := user()
			cur["phoneNumbers"] = []any{map[string]any{"type": "work", "value": "1"}}
			next, err := apply(userType, quirk.Tolerant, cur, op)
			if err != nil || !doc.Equal(next["phoneNumbers"], want) {
				t.Errorf("%s: %v %v, want %v", op, next["phoneNumbers"], err, want)
			}
		}
		next, err := apply(userType, quirk.Strict, user(), `{"op":"replace","path":"phoneNumbers","value":[`+blank+`]}`)
		if list, _ := next["phoneNumbers"].([]any); err != nil || len(list) != 1 {
			t.Errorf("strict mode: %v %v", next["phoneNumbers"], err)
		}
	})
	t.Run("an empty text for another attribute stays what it is", func(t *testing.T) {
		next, err := apply(userType, quirk.Tolerant, user(), `{"op":"replace","path":"title","value":""},{"op":"replace","path":"`+enterprise+`:department","value":""}`)
		if err != nil || next["title"] != "" || ext(next, enterprise)["department"] != "" {
			t.Errorf("%v %v", next, err)
		}
	})
	t.Run("Entra: a capitalised op", func(t *testing.T) {
		if _, err := apply(userType, quirk.Tolerant, user(), `{"op":"Replace","path":"nickName","value":"B"}`); err != nil {
			t.Error(err)
		}
		if _, err := apply(userType, quirk.Strict, user(), `{"op":"Replace","path":"nickName","value":"B"}`); !errors.Is(err, scimerr.ErrInvalidSyntax) {
			t.Errorf("strict mode: %v", err)
		}
	})
	t.Run("Okta: rename with the id in the value", func(t *testing.T) {
		next, err := apply(groupType, quirk.Tolerant, group(), `{"op":"replace","value":{"id":"g1","displayName":"Platform"}}`)
		if err != nil || next["displayName"] != "Platform" || next["id"] != "g1" {
			t.Errorf("%v %v", next, err)
		}
		if _, err := apply(groupType, quirk.Strict, group(), `{"op":"replace","value":{"id":"g1","displayName":"Platform"}}`); !errors.Is(err, scimerr.ErrMutability) {
			t.Errorf("strict mode: %v", err)
		}
	})
	t.Run("Okta: remove one member and add one, then replace all", func(t *testing.T) {
		next, err := apply(groupType, quirk.Tolerant, group(), `{"op":"remove","path":"members[value eq \"u3\"]"},{"op":"add","path":"members","value":[{"value":"u4","display":"n"}]}`)
		if got := doc.ListToMembers(next["members"]); err != nil || len(got) != 3 || got[2].Value != "u4" {
			t.Errorf("%v %v", got, err)
		}
		next, err = apply(groupType, quirk.Tolerant, next, `{"op":"replace","path":"members","value":[{"value":"u9"}]}`)
		if got := doc.ListToMembers(next["members"]); err != nil || len(got) != 1 || got[0].Value != "u9" {
			t.Errorf("%v %v", got, err)
		}
	})
	t.Run("a failed operation applies nothing, and the stored document is never written to", func(t *testing.T) {
		cur := user()
		before := cur.Clone()
		_, err := apply(userType, quirk.Tolerant, cur, `{"op":"replace","path":"displayName","value":"New"},{"op":"add","path":"emails","value":[{"value":"n@example.com","primary":true}]},{"op":"remove","path":"userName"}`)
		if err == nil || !doc.Equal(before, cur) {
			t.Errorf("error %v; the document the store returned was changed: %v", err, cur)
		}
		next, err := apply(userType, quirk.Tolerant, cur, `{"op":"add","path":"emails","value":[{"value":"n@example.com","primary":true}]},{"op":"replace","path":"`+enterprise+`:department","value":"Support"}`)
		if err != nil || !doc.Equal(before, cur) || len(next["emails"].([]any)) != 2 || ext(next, enterprise)["department"] != "Support" {
			t.Errorf("a successful PATCH changed the document it read: %v", err)
		}
	})
}

// SplitMembers is the function every v1 plugin with large groups wrote for
// itself (210 lines in one realistic plugin). Here it exists once.
func TestSplitMembers(t *testing.T) {
	o := patch.Options{Type: scim.GroupType(), Quirks: quirk.Tolerant}
	for _, c := range []struct {
		name, ops   string
		add, remove string
		all, simple bool
		rest        int
	}{
		{"Entra add", `{"op":"Add","path":"members","value":[{"$ref":null,"value":"a"}]}`, "a", "", false, true, 0},
		{"Entra remove, value list", `{"op":"Remove","path":"members","value":[{"value":"a"},{"value":"b"}]}`, "", "a,b", false, true, 0},
		{"Entra remove, filter", `{"op":"remove","path":"members[value eq \"a\"]"}`, "", "a", false, true, 0},
		{"Okta remove and add", `{"op":"remove","path":"members[value eq \"a\"]"},{"op":"add","path":"members","value":[{"value":"b","display":"B"}]}`, "b", "a", false, true, 0},
		{"Okta replace all", `{"op":"replace","path":"members","value":[{"value":"a"},{"value":"b"}]}`, "a,b", "", true, true, 0},
		{"remove all", `{"op":"remove","path":"members"}`, "", "", true, true, 0},
		{"members inside a value without a path", `{"op":"add","value":{"displayName":"X","members":[{"value":"a"}]}}`, "a", "", false, true, 1},
		{"remove then add the same member: it is added", `{"op":"remove","path":"members[value eq \"a\"]"},{"op":"add","path":"members","value":[{"value":"a"}]}`, "a", "", false, true, 0},
		{"add then remove the same member: it is removed", `{"op":"add","path":"members","value":[{"value":"a"}]},{"op":"remove","path":"members[value eq \"a\"]"}`, "", "a", false, true, 0},
		{"two members that differ only in case are two members", `{"op":"add","path":"members","value":[{"value":"0015000000Abcde"}]},{"op":"remove","path":"members[value eq \"0015000000aBcde\"]"}`, "0015000000Abcde", "0015000000aBcde", false, true, 0},
		{"a rename beside a member change", `{"op":"replace","path":"displayName","value":"X"},{"op":"add","path":"members","value":[{"value":"a"}]}`, "a", "", false, true, 1},
		{"an empty list names nobody to remove", `{"op":"remove","path":"members","value":[]}`, "", "", false, true, 0},
		{"no members inside a value", `{"op":"replace","value":{"displayName":"X","members":[]}}`, "", "", true, true, 1},
		{"replace all after an add", `{"op":"add","path":"members","value":[{"value":"d"}]},{"op":"replace","path":"members","value":[{"value":"x"}]}`, "x", "", true, true, 0},
		{"other than one member needs the list", `{"op":"remove","path":"members[value ne \"a\"]"}`, "", "", false, false, 0},
		{"a part of every member needs the list", `{"op":"replace","path":"members.display","value":"all"}`, "", "", false, false, 0},
		{"a part of one member in a value's key needs the list", `{"op":"replace","value":{"members[value eq \"a\"].display":"Ann"}}`, "", "", false, false, 0},
		{"members by display needs the list", `{"op":"remove","path":"members[display eq \"Bob\"]"}`, "", "", false, false, 0},
	} {
		ops, err := patch.Decode(body(c.ops), o)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		m := patch.SplitMembers(ops)
		var add []string
		for _, r := range m.Change.Add {
			add = append(add, r.Value)
		}
		got := fmt.Sprintf("add %s remove %s all %v simple %v rest %d", strings.Join(add, ","), strings.Join(m.Change.Remove, ","), m.Change.ReplaceAll, m.Simple, len(m.Rest))
		want := fmt.Sprintf("add %s remove %s all %v simple %v rest %d", c.add, c.remove, c.all, c.simple, c.rest)
		if err != nil || !m.Touched || got != want {
			t.Errorf("%s:\n got  %s\n want %s (%v)", c.name, got, want, err)
		}
	}
}

// Where v2 has a rule of its own
func TestValuesOfAList(t *testing.T) {
	const two = `{"id":"1","userName":"a","emails":[{"value":"w@x","type":"work"},{"value":"h@x","type":"home","primary":true}]}`
	const same = `{"id":"1","userName":"a","emails":[{"value":"a@x","type":"work"},{"value":"b@x","type":"work"},{"value":"c@x","type":"home","primary":true}]}`
	for _, c := range []struct{ name, resource, ops, want string }{
		// RFC 7644 section 3.5.2: a new primary takes the flag from the old one
		{"the flag set through a filter, on an earlier value", two, `{"op":"replace","path":"emails[type eq \"work\"].primary","value":true}`,
			`[{"value":"w@x","type":"work","primary":true},{"value":"h@x","type":"home"}]`},
		{"the flag in a value put through a filter", two, `{"op":"replace","path":"emails[type eq \"work\"]","value":{"value":"n@x","type":"work","primary":true}}`,
			`[{"value":"n@x","type":"work","primary":true},{"value":"h@x","type":"home"}]`},
		{"the flag merged through a filter", two, `{"op":"add","path":"emails[type eq \"work\"]","value":{"primary":true}}`,
			`[{"value":"w@x","type":"work","primary":true},{"value":"h@x","type":"home"}]`},
		{"the flag on a value that is added", two, `{"op":"add","path":"emails","value":[{"value":"o@x","type":"other","primary":true}]}`,
			`[{"value":"w@x","type":"work"},{"value":"h@x","type":"home"},{"value":"o@x","type":"other","primary":true}]`},
		{"the flag on a value that is there", two, `{"op":"add","path":"emails","value":[{"value":"w@x","type":"work","primary":true}]}`,
			`[{"value":"w@x","type":"work","primary":true},{"value":"h@x","type":"home"}]`},
		{"another change leaves the flag", two, `{"op":"replace","path":"emails[type eq \"work\"].display","value":"W"}`,
			`[{"value":"w@x","type":"work","display":"W"},{"value":"h@x","type":"home","primary":true}]`},
		{"one object put into two values: one keeps the flag", same, `{"op":"replace","path":"emails[type eq \"work\"]","value":{"value":"n@x","type":"work","primary":true}}`,
			`[{"value":"n@x","type":"work"},{"value":"n@x","type":"work","primary":true},{"value":"c@x","type":"home"}]`},
		{"add completes a value that is there", two, `{"op":"add","path":"emails","value":[{"value":"W@X","type":"Work","display":"W"}]}`,
			`[{"value":"w@x","type":"work","display":"W"},{"value":"h@x","type":"home","primary":true}]`},
	} {
		next, err := apply(scim.UserType(), quirk.Tolerant, decodeDoc(t, c.resource), c.ops)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		want, _ := doc.Decode([]byte(c.want))
		if got, _ := json.Marshal(next["emails"]); !doc.Equal(next["emails"], want) {
			t.Errorf("%s:\n got  %s\n want %s", c.name, got, c.want)
		}
	}
	// A member is one member whatever is said about it
	next, err := apply(scim.GroupType(), quirk.Tolerant, group(), `{"op":"add","path":"members","value":[{"value":"u3","type":"User","display":"new"}]}`)
	if err != nil || !doc.Equal(next["members"], group()["members"]) {
		t.Errorf("a member that is there: %v %v", next["members"], err)
	}
}

// An error names the operation as the client numbered it
func TestErrorsNameTheOperation(t *testing.T) {
	ops := `{"op":"replace","value":{"nickName":"a","title":"b"}},{"op":"add","path":"members","value":[{"display":"no value"}]}`
	o := patch.Options{Type: scim.GroupType(), Quirks: quirk.Tolerant}
	_, err := patch.Decode(body(ops), o)
	if err == nil || !strings.Contains(err.Error(), "operation 2:") {
		t.Errorf("Decode: %v", err)
	}
	_, err = apply(scim.UserType(), quirk.Tolerant, user(), `{"op":"replace","value":{"nickName":"a","title":"b"}},{"op":"replace","path":"active","value":"nope"}`)
	if err == nil || !strings.Contains(err.Error(), "operation 2:") {
		t.Errorf("Apply: %v", err)
	}
}

// The resource an operation is applied to stays as it was read: the write
// loop compares it with the result, and applies the operations again to a
// newer one. That holds for what is inside it too, and for the operations.
func TestApplyChangesNeitherTheResourceNorTheOperations(t *testing.T) {
	const custom = "urn:acme:custom:1.0:User"
	stored := func() doc.Doc {
		d := user()
		d["name"] = map[string]any{"givenName": "Barbara", "familyName": "Jensen"}
		d[enterprise] = map[string]any{"department": "Sales", "manager": map[string]any{"value": "m1"}}
		d[custom] = map[string]any{"badge": "red", "site": map[string]any{"floor": "1"}}
		return d
	}
	o := patch.Options{Type: scim.UserType(), Quirks: quirk.Tolerant}
	for _, ops := range []string{
		`{"op":"replace","path":"name.givenName","value":"B"}`,
		`{"op":"add","path":"name","value":{"middleName":"J"}}`,
		`{"op":"replace","path":"emails[type eq \"work\"].value","value":"n@x"}`,
		`{"op":"add","path":"emails[type eq \"work\"]","value":{"display":"Work"}}`,
		`{"op":"add","path":"emails","value":[{"value":"h@x","type":"home","primary":true}]}`,
		`{"op":"remove","path":"emails[type eq \"work\"].type"}`,
		`{"op":"replace","path":"` + enterprise + `:department","value":"IT"}`,
		`{"op":"replace","path":"` + enterprise + `:manager.value","value":"m2"}`,
		`{"op":"remove","path":"` + enterprise + `:department"}`,
		`{"op":"add","path":"` + enterprise + `","value":{"division":"D"}}`,
		`{"op":"replace","path":"` + custom + `:badge","value":"blue"}`,
		`{"op":"replace","path":"` + custom + `:site.floor","value":"2"}`,
		`{"op":"add","path":"` + custom + `","value":{"site":{"floor":"3"}}},{"op":"replace","path":"` + custom + `:site.floor","value":"4"}`,
		`{"op":"remove","path":"` + custom + `:badge"}`,
	} {
		decoded, err := patch.Decode(body(ops), o)
		if err != nil {
			t.Fatalf("%s: %v", ops, err)
		}
		cur := stored()
		first, err := patch.Apply(cur, decoded, o)
		if err != nil || !reflect.DeepEqual(cur, stored()) {
			t.Errorf("%s: %v; the stored resource is now %v", ops, err, cur)
		}
		before := first.Clone()
		if again, err := patch.Apply(stored(), decoded, o); err != nil || !doc.Equal(again, before) || !doc.Equal(first, before) {
			t.Errorf("%s: applied again: %v (%v), at first: %v", ops, again, err, before)
		}
	}
}

// Without the tolerance a remove has no value (RFC 7644 section 3.5.2.2):
// members is the whole list, also after a remove by value
func TestStrictRemoveIgnoresItsValue(t *testing.T) {
	for _, ops := range []string{
		`{"op":"remove","path":"members","value":[{"value":"u3"}]}`,
		`{"op":"remove","path":"members[value eq \"u3\"]"},{"op":"remove","path":"members","value":[{"value":"nobody"}]}`,
	} {
		if got, err := apply(scim.GroupType(), quirk.Strict, group(), ops); err != nil || got["members"] != nil {
			t.Errorf("%s: %v %v", ops, got["members"], err)
		}
	}
}

// A request may change one resource of any size, but not many large ones
func TestTheFirstReadIsFree(t *testing.T) {
	large := doc.Doc{"displayName": strings.Repeat("x", 1000)}
	w := &patch.Work{Reads: 1500}
	for n, want := range []error{nil, nil, scimerr.ErrTooLarge} {
		w.Read(large)
		if err := w.Spent(); !errors.Is(err, want) {
			t.Errorf("after read %d: %v, want %v", n+1, err, want)
		}
	}
}

// To compare without case costs time for every letter, above all for those that
// are not ASCII. Clients name members by value, which compares with case.
func TestComparisonsWithoutCaseCountTheirText(t *testing.T) {
	text := strings.Repeat("Ä", 32)
	var members []any
	for i := range 1000 {
		members = append(members, map[string]any{"value": fmt.Sprint("m", i), "display": text + "x"})
	}
	comparisons := func(one string) string {
		return `members[` + strings.TrimSuffix(strings.Repeat(one+" or ", 10), " or ") + `]`
	}
	for path, want := range map[string]error{
		comparisons(`value eq "` + text + `"`):    nil,
		comparisons(`value sw "` + text + `"`):    nil,
		comparisons(`display eq "` + text + `y"`): scimerr.ErrTooLarge,
		comparisons(`display co "y"`):             scimerr.ErrTooLarge,
		comparisons(`display gt "` + text + `y"`): scimerr.ErrTooLarge,
		comparisons(`not (display sw "y")`):       scimerr.ErrTooLarge,
	} {
		o := patch.Options{Type: scim.GroupType(), Quirks: quirk.Tolerant, Work: &patch.Work{Left: 30_000}}
		op, _ := json.Marshal(map[string]any{"op": "remove", "path": path})
		ops, err := patch.Decode(body(string(op)), o)
		if err != nil {
			t.Fatal(err)
		}
		_, err = patch.Apply(doc.Doc{"displayName": "g", "members": members}, ops, o)
		if !errors.Is(err, want) {
			t.Errorf("%.30s: %v, want %v", path, err, want)
		}
	}
}

// To read a resource costs time for each of its values, not only for its size
func TestSmallValuesOfAResourceCountAsReads(t *testing.T) {
	small := make([]any, 1000)
	for i := range small {
		small[i] = map[string]any{"a": json.Number("1")}
	}
	raw := json.RawMessage("[" + strings.TrimSuffix(strings.Repeat(`{"a":1},`, 1000), ",") + "]")
	for name, d := range map[string]doc.Doc{
		"values": {"urn:example": map[string]any{"items": small}}, "raw": {"urn:example": raw},
	} {
		w := &patch.Work{Reads: 60_000}
		for range 3 {
			w.Read(d)
		}
		if err := w.Spent(); !errors.Is(err, scimerr.ErrTooLarge) {
			t.Errorf("%s: 1000 objects can be read a third time: %v", name, err)
		}
	}
}

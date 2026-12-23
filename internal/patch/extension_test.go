package patch_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/eval"
	"github.com/marcelom97/scimgateway/v2/internal/patch"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// The URN of an extension nobody registered can look like anything. A POST
// keeps the data under the key it came with, so a PATCH has to find that
// key again in every shape it can take.
func TestUnregisteredExtensionURNs(t *testing.T) {
	userType := scim.UserType()
	for _, urn := range []string{
		"urn:ietf:params:scim:schemas:extension:CustomExt:2.0:User", // as RFC 7643 section 10 has them
		"urn:okta:onprem_app:1.0:user:custom",                       // the type's name is not the last segment
		"urn:acme:hr:1.0",                                           // no type name, and an end that is no name
		"urn:acme:hr",
	} {
		for name, c := range map[string]struct {
			stored string // the extension as a POST left it, or ""
			op     string
			want   string // the extension afterwards, or "" when it must be gone
		}{
			"an attribute by path":             {"", `{"op":"add","path":"URN:badge","value":"7"}`, `{"badge":"7"}`},
			"the extension by path":            {"", `{"op":"add","path":"URN","value":{"badge":"7"}}`, `{"badge":"7"}`},
			"the extension as a key":           {"", `{"op":"add","value":{"URN":{"badge":"7"}}}`, `{"badge":"7"}`},
			"an attribute as a key":            {"", `{"op":"replace","value":{"URN:badge":"7"}}`, `{"badge":"7"}`},
			"replace a stored attribute":       {`{"badge":"7","desk":"A"}`, `{"op":"replace","path":"URN:badge","value":"8"}`, `{"badge":"8","desk":"A"}`},
			"add to the stored extension":      {`{"badge":"7"}`, `{"op":"add","path":"URN","value":{"desk":"A"}}`, `{"badge":"7","desk":"A"}`},
			"a stored one as a key":            {`{"badge":"7"}`, `{"op":"add","value":{"URN":{"desk":"A"}}}`, `{"badge":"7","desk":"A"}`},
			"an object into a stored one":      {`{"badge":"7"}`, `{"op":"add","path":"URN:address","value":{"city":"Athens"}}`, `{"badge":"7","address":{"city":"Athens"}}`},
			"an object as a key, stored":       {`{"badge":"7"}`, `{"op":"add","value":{"URN:address":{"city":"Athens"}}}`, `{"badge":"7","address":{"city":"Athens"}}`},
			"remove a stored attribute":        {`{"badge":"7","desk":"A"}`, `{"op":"remove","path":"URN:badge"}`, `{"desk":"A"}`},
			"remove the stored extension":      {`{"badge":"7"}`, `{"op":"remove","path":"URN"}`, ""},
			"remove it when it is not there":   {"", `{"op":"remove","path":"URN"}`, ""},
			"replace the stored one with null": {`{"badge":"7"}`, `{"op":"replace","path":"URN","value":null}`, ""},
		} {
			cur := user()
			if c.stored != "" {
				cur[urn] = json.RawMessage(c.stored)
			}
			next, err := apply(userType, quirk.Tolerant, cur, strings.ReplaceAll(c.op, "URN", urn))
			if err != nil {
				t.Errorf("%s, %s: %v", urn, name, err)
				continue
			}
			data, _ := json.Marshal(next)
			var got map[string]json.RawMessage
			_ = json.Unmarshal(data, &got)
			for key := range got {
				if strings.HasPrefix(key, "urn:") && key != urn && key != enterprise {
					t.Errorf("%s, %s: data under the wrong key %s", urn, name, key)
				}
			}
			var have, want any
			_ = json.Unmarshal(got[urn], &have)
			_ = json.Unmarshal([]byte(c.want), &want)
			h, _ := json.Marshal(have)
			w, _ := json.Marshal(want)
			if string(h) != string(w) {
				t.Errorf("%s, %s: %s, want %s", urn, name, h, w)
			}
		}
	}
}

// RFC 7644 section 3.5.2 has "urn:...:User:address" as an attribute path,
// so under a URN that follows the convention an object is the value of a
// complex attribute, also when the resource has no such extension yet.
func TestAComplexAttributeOfAConventionalURN(t *testing.T) {
	const urn = "urn:acme:hr:2.0:User"
	next, err := apply(scim.UserType(), quirk.Tolerant, user(), `{"op":"add","path":"`+urn+`:address","value":{"city":"Athens"}}`)
	address, _ := ext(next, urn)["address"].(map[string]any)
	if err != nil || address["city"] != "Athens" {
		t.Errorf("%v (%v)", next, err)
	}
}

// A key of a path-less value that names nothing is ignored, as in v1.2.0;
// a scalar cannot be an extension
func TestAScalarIsNoExtension(t *testing.T) {
	next, err := apply(scim.UserType(), quirk.Tolerant, user(), `{"op":"add","value":{"urn:acme:hr:1.0":"x","displayName":"B"}}`)
	if _, has := next["urn:acme:hr:1.0"]; err != nil || has || next["displayName"] != "B" {
		t.Errorf("%v (%v)", next, err)
	}
	if _, err := apply(scim.UserType(), quirk.Tolerant, user(), `{"op":"add","path":"urn:acme:hr:1.0","value":"x"}`); err == nil {
		t.Error("a scalar at a path that cannot be an attribute was accepted")
	}
}

// A filter finds an unregistered extension by its URN where the URN can be
// read as an attribute path too
func TestFilterOnAnUnconventionalURN(t *testing.T) {
	const urn = "urn:okta:onprem_app:1.0:user:custom"
	d := user()
	d[urn] = json.RawMessage(`{"badge":"7"}`)
	for text, want := range map[string]bool{
		urn + " pr":            true,
		urn + `:badge eq "7"`:  true,
		urn + `:badge eq "8"`:  false,
		urn + "s pr":           false,
		"not (" + urn + " pr)": false,
		"urn:acme:hr:2.0 pr":   false,
	} {
		f, err := scim.ParseFilter(text, scim.ParseOptions{Type: scim.UserType()})
		if text == "urn:acme:hr:2.0 pr" { // no name can end in a digit's segment: refused, not wrong
			if err == nil {
				t.Errorf("%s parsed", text)
			}
			continue
		}
		if err != nil || eval.Match(f, d) != want {
			t.Errorf("%s: %v (%v), want %v", text, err == nil && eval.Match(f, d), err, want)
		}
	}
}

// Members named through the core schema's URN are members: with a member
// store they must reach it, or the change is lost behind a 200.
func TestSplitMembersSeesTheCoreURN(t *testing.T) {
	const core = scim.SchemaGroup
	o := patch.Options{Type: scim.GroupType(), Quirks: quirk.Tolerant, MaxOperations: 1000, MaxValues: 10000}
	for name, op := range map[string]string{
		"a path":                   `{"op":"add","path":"` + core + `:members","value":[{"value":"u1"}]}`,
		"a key":                    `{"op":"add","value":{"` + core + `:members":[{"value":"u1"}],"displayName":"B"}}`,
		"the core schema by path":  `{"op":"add","path":"` + core + `","value":{"members":[{"value":"u1"}],"displayName":"B"}}`,
		"the core schema as a key": `{"op":"add","value":{"` + core + `":{"members":[{"value":"u1"}],"displayName":"B"}}}`,
	} {
		ops, err := patch.Decode(body(op), o)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		m, err := patch.SplitMembers(ops)
		if err != nil || !m.Touched || !m.Simple || len(m.Change.Add) != 1 || m.Change.Add[0].Value != "u1" {
			t.Errorf("%s: %+v (%v), want one member added", name, m, err)
		}
		if name != "a path" {
			next, err := patch.Apply(group(), m.Rest, o)
			if err != nil || next["displayName"] != "B" {
				t.Errorf("%s: the rest: %v (%v)", name, next["displayName"], err)
			}
		}
	}
}

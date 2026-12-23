package doc_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// sample builds a value for a schema row: the smallest document that has
// every attribute and sub-attribute of the table
func sample(a *scim.Attribute) any {
	var v any
	switch a.Type {
	case scim.Boolean:
		v = true
	case scim.Integer:
		v = int64(7)
	case scim.Decimal:
		v = json.Number("1.5")
	case scim.DateTime:
		v = "2026-01-02T03:04:05Z"
	case scim.Complex:
		m := map[string]any{}
		for _, s := range a.SubAttributes {
			m[s.Name] = sample(s)
		}
		v = m
	default:
		v = "value of " + a.Name
	}
	if a.MultiValued {
		return []any{v}
	}
	return v
}

func sampleDoc(t *scim.ResourceType) doc.Doc {
	d := doc.Doc{}
	for _, a := range append(t.Common(), t.Schema.Attributes...) {
		d[a.Name] = sample(a)
	}
	for _, e := range t.Extensions {
		ext := map[string]any{}
		for _, a := range e.Schema.Attributes {
			ext[a.Name] = sample(a)
		}
		d[e.Schema.ID] = ext
	}
	// an extension no schema describes, with numbers no Go type holds
	d["urn:example:params:scim:schemas:extension:acme:2.0:Thing"] = json.RawMessage(`{"badge":9007199254740993,"ratio":0.12345678901234567890123,"huge":1E400,"tags":["a","b"]}`)
	return d
}

// The schema tables are the source of truth, and the codecs are written by
// hand. This test is what keeps them together: it builds a document with
// every attribute of the table, sends it through the typed struct and back,
// and fails when anything is lost or changed. Add an attribute to the table
// and forget the codec, and it fails.
//
// One attribute must be lost: the password. It goes from a document to a
// struct, on its way to a store, and never from a struct to a document.
func TestCodecsCoverTheirSchemaTables(t *testing.T) {
	check := func(name string, typ *scim.ResourceType, roundTrip func(doc.Doc) (doc.Doc, error), oneWay string) {
		t.Run(name, func(t *testing.T) {
			in := sampleDoc(typ)
			out, err := roundTrip(in)
			if err != nil {
				t.Fatal(err)
			}
			for key, want := range in {
				got, ok := out[key]
				switch {
				case key == oneWay:
					if ok {
						t.Errorf("%s came back from the struct; it must stop at the boundary", key)
					}
				case !ok:
					t.Errorf("%s is lost between the document and the struct", key)
				case !doc.Equal(want, got):
					t.Errorf("%s changed:\n in  %v\n out %v", key, want, got)
				}
			}
			for key := range out {
				if _, ok := in[key]; !ok {
					t.Errorf("the codec invented %s", key)
				}
			}
		})
	}
	check("User", scim.UserType(), func(d doc.Doc) (doc.Doc, error) {
		u, err := doc.Users.To(d)
		if err != nil {
			return nil, err
		}
		if u.Password == "" {
			t.Error("a password in the document did not reach the struct")
		}
		return doc.Users.From(u)
	}, "password")
	check("Group", scim.GroupType(), func(d doc.Doc) (doc.Doc, error) {
		g, err := doc.Groups.To(d)
		if err != nil {
			return nil, err
		}
		return doc.Groups.From(g)
	}, "")
}

// An extension the engine has no reason to open goes from the store to the
// engine and back byte for byte: digits, exponent and member order as they
// were. The first design decoded and re-encoded every extension on every
// PATCH, which turned 0.12345678901234567890123 into 0.12345678901234568 and
// dropped an extension holding 1E400 whole.
func TestUntouchedExtensionsAreNotReencoded(t *testing.T) {
	const raw = `{"z":1,"ratio":0.12345678901234567890123,"big":18446744073709551616,"one":1.0,"huge":1E400,"a":2}`
	u := &scim.User{UserName: "u", Extensions: map[string]json.RawMessage{"urn:acme:hr:2.0:User": json.RawMessage(raw)}}
	d, err := doc.Users.From(u)
	if err != nil {
		t.Fatal(err)
	}
	back, err := doc.Users.To(d)
	if err != nil || string(back.Extensions["urn:acme:hr:2.0:User"]) != raw {
		t.Fatalf("%s (%v)", back.Extensions["urn:acme:hr:2.0:User"], err)
	}
	// Opened, a number that is not an int64 stays the text it was
	ext, ok := doc.Extension(d, "urn:acme:hr:2.0:user")
	if !ok || ext["ratio"] != json.Number("0.12345678901234567890123") || ext["huge"] != json.Number("1E400") || ext["z"] != int64(1) {
		t.Fatalf("%v", ext)
	}
	ext["z"] = int64(2)
	back, err = doc.Users.To(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, exact := range []string{`"ratio":0.12345678901234567890123`, `"big":18446744073709551616`, `"huge":1E400`, `"z":2`} {
		if !strings.Contains(string(back.Extensions["urn:acme:hr:2.0:User"]), exact) {
			t.Errorf("after a change to another member, %s is not in %s", exact, back.Extensions["urn:acme:hr:2.0:User"])
		}
	}
	// What the store hands over as an extension must be a JSON object
	u.Extensions["urn:acme:hr:2.0:User"] = json.RawMessage(`[1,2`)
	if _, err := doc.Users.From(u); err == nil {
		t.Error("an extension that is not valid JSON was accepted from a store")
	}
}

// A value of the wrong shape never becomes an empty string on its way to a
// store. The request decoder refuses it first; this is the second line.
func TestToRefusesWrongShapes(t *testing.T) {
	for name, d := range map[string]doc.Doc{
		"userName as a number":   {"userName": int64(123)},
		"userName as an object":  {"userName": map[string]any{"x": "y"}},
		"emails as a string":     {"userName": "u", "emails": "a@b.c"},
		"an e-mail as a string":  {"userName": "u", "emails": []any{"a@b.c"}},
		"active as a string":     {"userName": "u", "active": "true"},
		"name as a string":       {"userName": "u", "name": "Barbara"},
		"primary as a string":    {"userName": "u", "emails": []any{map[string]any{"value": "a@b.c", "primary": "yes"}}},
		"an extension as a list": {"userName": "u", "urn:acme:hr:2.0:User": []any{"x"}},
	} {
		if u, err := doc.Users.To(d); !errors.Is(err, scim.ErrInvalidValue) {
			t.Errorf("%s: got %+v, %v; want an invalid value", name, u, err)
		}
	}
	if _, err := doc.Groups.To(doc.Doc{"displayName": true}); !errors.Is(err, scim.ErrInvalidValue) {
		t.Errorf("displayName as a boolean: %v", err)
	}
}

// The engine must never share memory with a value a store returned: a
// store that later writes to its own object under its own lock would
// otherwise race with the encoder, and a concurrent map write ends the
// process (fixed for v1 in v1.4.1 by copying; here there is nothing to copy
// because the codec builds the document from scratch).
func TestFromSharesNothingWithTheTypedValue(t *testing.T) {
	u, err := doc.Users.To(sampleDoc(scim.UserType()))
	if err != nil {
		t.Fatal(err)
	}
	d, err := doc.Users.From(u)
	if err != nil {
		t.Fatal(err)
	}
	before := d.Clone()
	u.Emails[0].Value = "changed"
	u.Name.GivenName = "changed"
	u.Schemas[0] = "changed"
	for key := range u.Extensions {
		u.Extensions[key][2] = 'X'
	}
	if !doc.Equal(before, d) {
		t.Error("a change to the typed value after From reached the document")
	}
}

// The password stops at the boundary whatever a store does: a store that
// returns its stored hash, as a v1 plugin that decodes json.Marshal(user)
// does, hands the engine a document without one.
func TestFromNeverEmitsAPassword(t *testing.T) {
	d, err := doc.Users.From(&scim.User{UserName: "u", Password: "$2a$10$storedBcryptHash"})
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := json.Marshal(d); strings.Contains(string(data), "storedBcryptHash") || d["password"] != nil {
		t.Errorf("the password is in the document: %s", data)
	}
}

func TestContentVersionIgnoresWhatIsNotContent(t *testing.T) {
	u, _ := doc.Users.To(sampleDoc(scim.UserType()))
	d, _ := doc.Users.From(u)
	v := doc.ContentVersion(d)
	changed := d.Clone()
	changed["meta"].(map[string]any)["version"] = "other"
	changed["meta"].(map[string]any)["location"] = "https://other.example.com/Users/1"
	if doc.ContentVersion(changed) != v {
		t.Error("the version depends on the stored version or the location")
	}
	changed["displayName"] = "other"
	if doc.ContentVersion(changed) == v {
		t.Error("the version does not depend on the content")
	}
	// It cannot depend on the password: there is none to hash
	u.Password = "another"
	if again, _ := doc.Users.From(u); doc.ContentVersion(again) != v {
		t.Error("the version depends on the password")
	}
}

func TestDecodeTakesOneValue(t *testing.T) {
	if _, err := doc.Decode([]byte(`{"userName":"a"} {"userName":"b"}`)); err == nil {
		t.Error("content after the JSON value was accepted; v1.1.1 made it a 400")
	}
	if _, err := doc.Decode([]byte(`{"userName":"a"}` + "\n ")); err != nil {
		t.Errorf("trailing white space: %v", err)
	}
}

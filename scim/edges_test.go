package scim_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/marcelom97/scimgateway/v2/scim"
)

// A store that skips an attribute the query sorts by, and then sorts in
// memory, answers in the wrong order
func TestNeedsSeesTheSort(t *testing.T) {
	typ := scim.UserType()
	path := func(text string) scim.AttrPath {
		p, err := scim.ParsePath(text, scim.ParseOptions{Type: typ})
		if err != nil {
			t.Fatal(err)
		}
		return p.AttrPath
	}
	q := scim.Query{Attributes: scim.Only("userName"), Sort: &scim.Sort{By: path(scim.SchemaEnterpriseUser + ":employeeNumber")}}
	if !q.Needs(scim.SchemaEnterpriseUser) || q.Needs("employeeNumber") || q.Needs("title") {
		t.Error("a sort by an attribute of an extension needs the extension, and nothing else")
	}
	q.Sort.By = path("title")
	if !q.Needs("title") || q.Needs(scim.SchemaEnterpriseUser) {
		t.Error("a sort by title needs title, and nothing else")
	}
}

// What a store builds by hand can be wrong. To print it must not panic: it is
// printed where something else is being reported.
func TestPrintingNeverPanics(t *testing.T) {
	for _, s := range []interface{ String() string }{
		scim.AttrType(99), scim.Mutability(99), scim.Returned(99), scim.Uniqueness(99), scim.Op(99),
		scim.Compare{Op: 99, Path: scim.AttrPath{Name: "a"}, Value: "b"},
	} {
		if s.String() == "" {
			t.Errorf("%T prints nothing", s)
		}
	}
	for _, err := range []*scim.Error{{Detail: "why"}, scim.Errorf(nil, "why"), {Err: errors.New("cause")}, {}} {
		if err.Error() == "" {
			t.Errorf("%#v prints nothing", err)
		}
		if errors.Is(err, scim.ErrNotFound) {
			t.Errorf("%#v is ErrNotFound", err)
		}
	}
}

func TestSetExtensionWithNothingRemovesIt(t *testing.T) {
	type badge struct{ Number int }
	for name, v := range map[string]any{"nil": nil, "a nil pointer": (*badge)(nil), "a nil map": map[string]any(nil), "null": json.RawMessage("null")} {
		m := map[string]json.RawMessage{"urn:acme:Badge": json.RawMessage(`{"number":1}`)}
		if err := scim.SetExtension(&m, "urn:acme:badge", v); err != nil || len(m) != 0 {
			t.Errorf("%s leaves %s (%v)", name, m, err)
		}
	}
	var m map[string]json.RawMessage
	if err := scim.SetExtension(&m, "urn:acme:badge", "text"); err == nil {
		t.Errorf("a text is stored as an extension, which is an object: %s", m)
	}
}

// A colon at the end announces a name that is not there. Taken for the URN
// alone, a client that puts an empty name together with a URN would remove
// the whole extension.
func TestAPathDoesNotEndInAColon(t *testing.T) {
	for _, path := range []string{"urn:A000:", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:", "urn:ietf:params:scim:schemas:core:2.0:User:", "urn:acme:hr:2.0:User:", "urn:acme:hr:1.0:"} {
		for name, o := range map[string]scim.ParseOptions{"typed": {Type: scim.UserType()}, "untyped": {}} {
			if f, err := scim.ParseFilter(path+" pr", o); err == nil {
				t.Errorf("%s: the filter %q is read as %q", name, path+" pr", f)
			}
			if p, err := scim.ParsePath(path, o); err == nil {
				t.Errorf("%s: the path %q is read as %+v", name, path, p)
			}
		}
	}
}

// The URN of the core schema alone names no attribute. An extension's does:
// "urn:...:enterprise:2.0:User pr" asks who has the extension.
func TestTheCoreSchemaIsNoAttribute(t *testing.T) {
	const core = "urn:ietf:params:scim:schemas:core:2.0:User"
	for _, text := range []string{core + " pr", core + ` eq "a"`, "not (" + core + " pr)"} {
		if f, err := scim.ParseFilter(text, scim.ParseOptions{Type: scim.UserType()}); err == nil {
			t.Errorf("%q is read as %q", text, f)
		}
	}
	if _, err := scim.ParsePath(core, scim.ParseOptions{Type: scim.UserType()}); err != nil {
		t.Errorf("a PATCH may name the core schema: %v", err)
	}
}

// A number that is rounded when it is read keeps the rounded value in the text
// of its filter
func TestTheTextOfAFilterKeepsItsNumber(t *testing.T) {
	for text, want := range map[string]string{
		"4611686018427387904.5":  "4611686018427387904",
		"-4611686018427387904.5": "-4611686018427387904",
		"1.00000000000000000001": "1",
		"1e-400":                 "0",
		"-1e-400":                "0",
		"0.5":                    "0.5",
		"9223372036854775807.5":  "9223372036854776000", // no int64: a float again, and the same one
		"1e300":                  "1e+300",
	} {
		f, err := scim.ParseFilter("d gt "+text, scim.ParseOptions{})
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if got := f.String(); got != "d gt "+want {
			t.Errorf("%s is written %q, want %q", text, got, "d gt "+want)
		}
	}
}

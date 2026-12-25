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

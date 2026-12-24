package scimgateway_test

import (
	"reflect"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// COMPATIBILITY.md lets a minor release add fields to a struct. A struct that
// == can compare may only ever get fields that == can compare too: a slice or
// a function in it would break whoever compares it, and gorelease refuses the
// release. So those that are meant to grow cannot be compared from the start,
// and the few that can are a decision.
func TestStructsThatGrowCannotBeCompared(t *testing.T) {
	for _, grows := range []any{
		scimgateway.Options{}, scimgateway.PerCaller{}, scim.Backend{}, scim.Shape{}, scim.TypeShape{}, scim.GetOptions{}, scim.ReplaceOptions{},
		scim.DeleteOptions{}, scim.Query{}, scim.Page[scim.User]{}, scim.MemberChange{}, scim.Attribute{}, scim.Schema{}, scim.ResourceType{},
		auth.Principal{}, auth.Refusal{}, scimtest.ClientOptions{},
	} {
		if typ := reflect.TypeOf(grows); typ.Comparable() {
			t.Errorf("%s can be compared, so no slice, map or function can be added to it in v2", typ)
		}
	}
	for _, compared := range []any{scim.Capabilities{}, scim.AttrInfo{}, scim.AttrPath{}, scim.MemberRef{}, scimgateway.Limits{}} {
		if typ := reflect.TypeOf(compared); !typ.Comparable() {
			t.Errorf("%s cannot be compared any more, which breaks whoever does", typ)
		}
	}
}

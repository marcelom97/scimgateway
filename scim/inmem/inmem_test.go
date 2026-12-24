package inmem_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"

	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
)

// people returns n users, and a function that hands them out one by one and
// counts how often it is asked
func people(n int) (all []*scim.User, next func() (*scim.User, error), asked *int) {
	for i := range n {
		all = append(all, &scim.User{ID: fmt.Sprintf("u%d", i), UserName: fmt.Sprintf("user%d", i), Title: []string{"Boss", "Clerk"}[i%2]})
	}
	asked = new(int)
	return all, func() (*scim.User, error) {
		*asked++
		if *asked > len(all) {
			return nil, io.EOF
		}
		return all[*asked-1], nil
	}, asked
}

func TestScanAnswersAsListDoes(t *testing.T) {
	filter, err := scim.ParseFilter(`title eq "boss"`, scim.ParseOptions{Type: scim.UserType()})
	if err != nil {
		t.Fatal(err)
	}
	by, err := scim.ParsePath("userName", scim.ParseOptions{Type: scim.UserType()})
	if err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]scim.Query{
		"everything":       {StartIndex: 1, Count: 100},
		"a filter":         {Filter: filter, StartIndex: 1, Count: 100},
		"a page of a sort": {Filter: filter, Sort: &scim.Sort{By: by.AttrPath, Descending: true}, StartIndex: 2, Count: 2},
		"the total alone":  {Filter: filter, StartIndex: 1},
		"beyond the end":   {StartIndex: 50, Count: 10},
	} {
		all, next, _ := people(9)
		want, err := inmem.List(all, q)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := inmem.Scan(next, q, 9); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: Scan gives %d of %d, %v; List gives %d of %d", name, len(got.Resources), got.Total, err, len(want.Resources), want.Total)
		}
	}
	if page, err := inmem.Scan(func() (*scim.Group, error) { return nil, io.EOF }, scim.Query{StartIndex: 1, Count: 10}, 5); err != nil || page.Total != 0 || len(page.Resources) != 0 {
		t.Errorf("a store with nothing in it: %+v, %v", page, err)
	}
}

// The limit is what keeps one request from reading a whole directory
func TestScanStopsAtItsLimit(t *testing.T) {
	q := scim.Query{StartIndex: 1, Count: 1}
	_, next, _ := people(5)
	if page, err := inmem.Scan(next, q, 5); err != nil || page.Total != 5 {
		t.Errorf("as many as the limit: total %d, %v", page.Total, err)
	}
	_, next, asked := people(1000)
	page, err := inmem.Scan(next, q, 5)
	if !errors.Is(err, scim.ErrTooMany) || page.Total != 0 || len(page.Resources) != 0 {
		t.Errorf("more than the limit: %+v, %v", page, err)
	}
	if *asked != 6 {
		t.Errorf("read %d resources with a limit of 5: one more shows that there are more", *asked)
	}
}

// What the store says is not the end of the list, and no short answer
func TestScanReturnsTheStoresError(t *testing.T) {
	gone := errors.New("connection reset")
	all, _, _ := people(3)
	n := 0
	page, err := inmem.Scan(func() (*scim.User, error) {
		if n++; n > 2 {
			return nil, gone
		}
		return all[n-1], nil
	}, scim.Query{StartIndex: 1, Count: 10}, 100)
	if !errors.Is(err, gone) || page.Total != 0 || len(page.Resources) != 0 {
		t.Errorf("%+v, %v", page, err)
	}
}

// A resource that cannot be read is an error, never one that does not match
func TestAResourceThatCannotBeRead(t *testing.T) {
	broken := &scim.User{ID: "1", UserName: "a", Extensions: map[string]json.RawMessage{scim.SchemaEnterpriseUser: json.RawMessage(`{"department":`)}}
	if page, err := inmem.List([]*scim.User{broken}, scim.Query{StartIndex: 1, Count: 10}); err == nil {
		t.Errorf("List: %+v", page)
	}
	filter, err := scim.ParseFilter(`userName pr`, scim.ParseOptions{Type: scim.UserType()})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := inmem.Match(filter, broken); err == nil || ok {
		t.Errorf("Match: %t, %v", ok, err)
	}
	if v := inmem.ContentVersion(broken); v != "" {
		t.Errorf("ContentVersion: %q", v)
	}
	if ok, err := inmem.Match(nil, broken); !ok || err != nil {
		t.Errorf("no filter: %t, %v", ok, err)
	}
}

func TestContentVersionOfAGroup(t *testing.T) {
	group := func(name, member, version string) string {
		return inmem.ContentVersion(&scim.Group{ID: "1", DisplayName: name, Members: []scim.MemberRef{{Value: member}}, Meta: &scim.Meta{Version: version, Location: "https://" + version}})
	}
	first := group("g", "m", "1")
	if first == "" || group("g", "m", "2") != first {
		t.Error("the version depends on what the gateway writes into meta")
	}
	if group("h", "m", "1") == first || group("g", "n", "1") == first {
		t.Error("the version stays when the name or a member changes")
	}
}

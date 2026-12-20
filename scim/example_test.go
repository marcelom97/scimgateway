package scim_test

import (
	"errors"
	"fmt"

	"github.com/marcelom97/scimgateway/scim"
)

// A plugin that keeps resources in memory can filter, sort and page them as
// the gateway would
func ExampleProcessListQuery() {
	users := []*scim.User{
		{ID: "1", UserName: "bob", Title: "Engineer"},
		{ID: "2", UserName: "alice", Title: "Engineer"},
		{ID: "3", UserName: "carol", Title: "Manager"},
	}
	page, err := scim.ProcessListQuery(users, scim.QueryParams{
		Filter:     `title eq "engineer"`,
		SortBy:     "userName",
		StartIndex: 1,
		Count:      10,
	})
	if err != nil {
		panic(err)
	}
	for _, u := range page.Resources {
		fmt.Println(u.UserName)
	}
	fmt.Println("total:", page.TotalResults)
	// Output:
	// alice
	// bob
	// total: 2
}

// Plugins report a missing resource with ErrNotFound, which the client gets
// as 404; IsNotFound recognises it, also when wrapped
func ExampleIsNotFound() {
	err := fmt.Errorf("lookup: %w", scim.ErrNotFound("User", "42"))
	fmt.Println(scim.IsNotFound(err), errors.Is(err, scim.ErrNotFound("", "")))
	// Output: true true
}

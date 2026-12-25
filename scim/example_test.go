package scim_test

import (
	"fmt"
	"log"
	"net/http/httptest"
	"strings"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// An extension of your own: describe it, register it with the user type, and
// read it from the user in your store. End the URN with the name of the
// resource type.
func ExampleUserType_extension() {
	const badgeURN = "urn:acme:params:scim:schemas:extension:badge:2.0:User"
	type badge struct {
		Number string `json:"number,omitempty"`
		Doors  []struct {
			Value string `json:"value,omitempty"`
		} `json:"doors,omitempty"`
	}

	users := scim.UserType()
	users.Extensions = append(users.Extensions, scim.SchemaExtension{Schema: &scim.Schema{
		ID: badgeURN, Name: "Badge", Description: "The badge that opens doors",
		Attributes: []*scim.Attribute{
			{Name: "number", CaseExact: true, Description: "Printed on the badge"},
			{Name: "doors", Type: scim.Complex, MultiValued: true, SubAttributes: []*scim.Attribute{{Name: "value"}}},
		},
	}})

	memory := scimtest.NewMemoryBackend(users)
	backend := memory.Backend() // yours: scim.Backend{Users: store, UserType: users}
	gateway, err := scimgateway.NewHandler(backend, auth.None(), scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		log.Fatal(err)
	}

	// What an identity provider sends
	request := httptest.NewRequest("POST", "/Users", strings.NewReader(`{
		"userName": "bjensen",
		"urn:acme:params:scim:schemas:extension:badge:2.0:User": {"number": "B-17", "doors": [{"value": "lab"}]}
	}`))
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	fmt.Println(response.Code)

	// What a store does with it, as in Create and Replace
	page, err := backend.Users.List(request.Context(), scim.Query{StartIndex: 1, Count: 1})
	if err != nil {
		log.Fatal(err)
	}
	user := page.Resources[0]
	b, ok, err := scim.Extension[badge](user.Extensions, badgeURN)
	fmt.Println(b.Number, b.Doors[0].Value, ok, err)

	// And on the way out
	b.Number = "B-18"
	fmt.Println(scim.SetExtension(&user.Extensions, badgeURN, b))
	// Output:
	// 201
	// B-17 lab true <nil>
	// <nil>
}

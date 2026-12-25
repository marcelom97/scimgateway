package scimgateway_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

type pointerAuth struct{}

func (*pointerAuth) Authenticate(*http.Request) (auth.Principal, error) {
	return auth.Principal{}, errors.New("called")
}
func (*pointerAuth) Schemes() []auth.Scheme { return nil }

// What can serve nobody, or only wrong links, is refused at startup. After a
// release it could not be: a program that started would no longer start.
func TestWhatCannotWorkIsRefusedAtStartup(t *testing.T) {
	backend := scimtest.NewMemoryBackend().Backend()
	for _, base := range []string{"https://id.example.com/scim?tenant=1", "https://id.example.com/#x", "https://id.example.com?", "ftp://id.example.com", "https://id.example.com/a b", "https://user:pass@id.example.com"} {
		if _, err := scimgateway.New(scimgateway.Options{BaseURL: base}); err == nil {
			t.Errorf("BaseURL %q is accepted", base)
		}
	}
	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com:8443/scim/v2/"})
	if err != nil {
		t.Fatal(err)
	}

	var none *pointerAuth
	good := auth.Bearer("a-long-enough-token")
	for name, a := range map[string]auth.Authenticator{
		"a nil pointer":                     none,
		"AnyOf with a nil pointer":          auth.AnyOf(none, good),
		"AnyOf with nil":                    auth.AnyOf(good, nil),
		"ForTenant around a nil pointer":    auth.ForTenant("acme", none),
		"AnyOf with ForTenant around a nil": auth.AnyOf(good, auth.ForTenant("acme", none)),
	} {
		if err := gw.Mount(strings.ReplaceAll(name, " ", "-"), backend, a); err == nil {
			t.Errorf("%s is mounted", name)
		}
	}

	// Without AllowNoTenant a caller needs a tenant, and these give none
	per := scimgateway.PerCaller{Shape: scim.ShapeOf(backend), Resolve: func(context.Context, auth.Principal) (scim.Backend, error) { return backend, nil }}
	for name, a := range map[string]auth.Authenticator{
		"Bearer": good, "Basic": auth.Basic("u", "p"), "None": auth.None(), "AnyOf": auth.AnyOf(good, auth.Basic("u", "p")),
		"Tokens without a tenant": auth.Tokens(auth.Token{Value: "a-long-enough-token", Principal: auth.Principal{Subject: "ann"}}),
	} {
		if err := gw.MountPerCaller("per-"+strings.ReplaceAll(name, " ", "-"), per, a); err == nil || !strings.Contains(err.Error(), "AllowNoTenant") {
			t.Errorf("%s with MountPerCaller: %v; every request would be 403", name, err)
		}
	}
	open := per
	open.AllowNoTenant = true
	if err := gw.MountPerCaller("open", open, good); err != nil {
		t.Errorf("with AllowNoTenant: %v", err)
	}
	for name, a := range map[string]auth.Authenticator{
		"tokens": auth.AnyOf(good, auth.Tokens(auth.Token{Value: "another-long-token", Principal: auth.Principal{Tenant: "acme"}})),
		"own":    auth.Func(nil, func(*http.Request) (auth.Principal, error) { return auth.Principal{Tenant: "acme"}, nil }),
	} {
		if err := gw.MountPerCaller(name, per, a); err != nil {
			t.Errorf("%s, which can name a tenant: %v", name, err)
		}
	}

	// What asks for a tenant is asked of a caller, and these have none
	for name, a := range map[string]auth.Authenticator{"nil": nil, "a nil pointer": none, "an empty secret": auth.Basic("", ""), "no tokens": auth.Tokens()} {
		if auth.NamesTenants(a) {
			t.Errorf("%s can name a tenant", name)
		}
	}

	// The contract has one rule for every store: a userName is unique
	twice := backend
	twice.UserType = scim.UserType()
	twice.UserType.Attr("userName").Uniqueness = scim.UniqueNone
	if err := gw.Mount("twice", twice, good); err == nil {
		t.Error("a user type whose userName is not unique is mounted")
	}

	// RFC 7643 section 2.3.8: a sub-attribute is not complex
	nested := scim.UserType()
	nested.Extensions = append(nested.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: "urn:acme:x", Attributes: []*scim.Attribute{
		{Name: "a", Type: scim.Complex, SubAttributes: []*scim.Attribute{{Name: "b", Type: scim.Complex, SubAttributes: []*scim.Attribute{{Name: "c"}}}}},
	}}})
	if err := gw.Mount("nested", scimtest.NewMemoryBackend(nested).Backend(), good); err == nil {
		t.Error("a complex attribute inside a complex one is mounted")
	}
}

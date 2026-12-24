package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// ForTenant checks the tenant a credential names and gives it none. Around
// credentials that name no such tenant it would answer every caller 403:
// that is a mistake in the program, and Mount says so.
func TestForTenantThatCanAdmitNobody(t *testing.T) {
	acme := Tokens(Token{Value: "token-a", Principal: Principal{Tenant: "acme"}}, Token{Value: "token-b", Principal: Principal{}})
	anyone := Func(nil, func(*http.Request) (Principal, error) { return Principal{}, nil }) // nobody knows whom it names
	for name, c := range map[string]struct {
		a  Authenticator
		ok bool
	}{
		"a token without a tenant":         {ForTenant("acme", Bearer("token-a")), false},
		"a name and a password":            {ForTenant("acme", Basic("user", "a-password")), false},
		"no authentication":                {ForTenant("acme", None()), false},
		"tokens of another tenant":         {ForTenant("globex", acme), false},
		"none of several":                  {ForTenant("globex", AnyOf(acme, Bearer("token-c"))), false},
		"a tenant within another":          {ForTenant("globex", ForTenant("acme", acme)), false},
		"one of several, in another AnyOf": {AnyOf(ForTenant("acme", acme), ForTenant("acme", Bearer("token-c"))), false},
		"a token of the tenant":            {ForTenant("acme", acme), true},
		"one of several":                   {ForTenant("acme", AnyOf(Bearer("token-c"), acme)), true},
		"a function":                       {ForTenant("acme", anyone), true},
	} {
		if err := Check(c.a); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ForTenant is what stands between one tenant's token and another tenant's
// URL
func TestForTenantAdmitsItsTenantAlone(t *testing.T) {
	shared := Tokens(
		Token{Value: "token-acme", Principal: Principal{Subject: "a", Tenant: "acme"}}, Token{Value: "token-globex", Principal: Principal{Subject: "g", Tenant: "globex"}},
		Token{Value: "token-case", Principal: Principal{Subject: "c", Tenant: "ACME"}}, Token{Value: "token-none", Principal: Principal{Subject: "n"}},
	)
	acme, globex := ForTenant("acme", shared), ForTenant("globex", shared)
	for _, c := range []struct {
		name    string
		a       Authenticator
		token   string
		subject string
		err     error
	}{
		{"its own", acme, "token-acme", "a", nil},
		{"another tenant's", acme, "token-globex", "", ErrForbidden},
		{"the name in another case", acme, "token-case", "", ErrForbidden},
		{"one that names no tenant", acme, "token-none", "", ErrForbidden},
		{"one nobody has", acme, "token-other", "", ErrUnauthenticated},
		{"none", acme, "", "", ErrUnauthenticated},
		{"either of two tenants", AnyOf(acme, globex), "token-globex", "g", nil},
		{"neither of two tenants", AnyOf(acme, globex), "token-none", "", ErrForbidden},
		{"within itself", ForTenant("acme", acme), "token-acme", "a", nil},
	} {
		r := httptest.NewRequest("GET", "/Users", nil)
		if c.token != "" {
			r.Header.Set("Authorization", "Bearer "+c.token)
		}
		p, err := c.a.Authenticate(r)
		if !errors.Is(err, c.err) || (err == nil) != (c.err == nil) {
			t.Errorf("%s: %v, want %v", c.name, err, c.err)
		}
		if p.Subject != c.subject || err != nil && !reflect.DeepEqual(p, Principal{}) {
			t.Errorf("%s: the caller is %+v", c.name, p)
		}
	}
	if got := acme.Schemes(); len(got) != 1 || got[0].Challenge == "" {
		t.Errorf("the challenge of what it is around: %+v", got)
	}
}

func TestFromContext(t *testing.T) {
	if p, ok := FromContext(context.Background()); ok || !reflect.DeepEqual(p, Principal{}) {
		t.Errorf("without a request: %+v, %t", p, ok)
	}
	want := Principal{Subject: "a", Tenant: "acme", Scheme: "bearer", Claims: map[string]any{"scope": "scim"}}
	if p, ok := FromContext(NewContext(context.Background(), want)); !ok || !reflect.DeepEqual(p, want) {
		t.Errorf("%+v, %t", p, ok)
	}
	if _, ok := FromContext(NewContext(context.Background(), Principal{})); !ok {
		t.Error("a caller whose credential names nobody is a caller")
	}
}

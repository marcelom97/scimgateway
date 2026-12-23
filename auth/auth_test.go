package auth

import (
	"net/http"
	"testing"
)

// ForTenant checks the tenant a credential names and gives it none. Around
// credentials that name no such tenant it would answer every caller 403:
// that is a mistake in the program, and Mount says so.
func TestForTenantThatCanAdmitNobody(t *testing.T) {
	acme := Tokens(map[string]Principal{"token-a": {Tenant: "acme"}, "token-b": {}})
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

// Package auth authenticates SCIM requests and tells the gateway who is
// calling.
//
// An [Authenticator] returns a [Principal]. The gateway refuses to mount a
// backend without one: serving without authentication has to be asked for
// with [None]. The principal carries the caller's tenant, which a per-caller
// mount uses to choose a backend bound to that tenant.
package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Principal is the authenticated caller of a request.
type Principal struct {
	// Subject names the caller: a user name, a client id, a token's name.
	// It is empty when the credential names no one, as a shared bearer
	// token does.
	Subject string
	// Tenant is the tenant the credential belongs to, or "" when it names
	// none.
	Tenant string
	// Scheme is how the caller authenticated: "basic", "bearer", "none",
	// or a custom name.
	Scheme string
	// Claims holds what else the authenticator learned. Read-only.
	Claims map[string]any
}

// Authenticator decides whether a request may proceed and who sent it.
//
// Both methods are required. v1 found the principal and the challenge
// through optional interfaces, and a wrapper that embedded the interface
// lost both without a compile error: every valid token was then answered
// 403, with a Basic challenge for a bearer authenticator. Here a wrapper
// either forwards both or does not compile.
type Authenticator interface {
	// Authenticate returns the caller. Any error refuses the request:
	//
	//   - 403 for ErrForbidden: the credentials are good, and not for this.
	//   - 503 for scim.ErrUnavailable and 429 for scim.ErrRateLimited: the
	//     credentials could not be checked, for example because the keys of
	//     the token's issuer cannot be fetched. With a 401 instead, the
	//     provider would take its credentials for wrong and stop.
	//   - 401 for every other error, such as scim.ErrNotFound from a store
	//     that was asked for the tenant, and for ErrUnauthenticated, also when
	//     it wraps ErrForbidden.
	//
	// A *scim.Error anywhere in the error decides by its own kind.
	//
	// The text of an error is logged and not sent; only the Detail of a
	// *scim.Error reaches the client, and only with 403, 429 and 503. To
	// tell the client more, return a [*Refusal].
	//
	// The request is as it arrived. An authenticator that needs the body,
	// for a signature over it, reads it with a limit of its own and sets
	// r.Body to what it read. A path that http.StripPrefix has shortened is
	// complete behind Options.BaseURL.
	Authenticate(r *http.Request) (Principal, error)
	// Schemes describes how to authenticate, for the WWW-Authenticate
	// challenge and for authenticationSchemes in ServiceProviderConfig. It
	// may return nil.
	Schemes() []Scheme
}

// Scheme is one entry of authenticationSchemes (RFC 7643 section 5).
type Scheme struct {
	_ [0]func() // not comparable, so that it may get fields of any kind

	Type        string // "httpbasic", "oauthbearertoken", "oauth2", ...
	Name        string
	Description string
	// Challenge is the WWW-Authenticate value, such as `Bearer realm="scim"`
	Challenge string
	// SpecURI and DocumentationURI are optional: where the scheme is
	// specified, and where your documentation describes how to use it
	SpecURI, DocumentationURI string
}

var (
	// ErrUnauthenticated: no or wrong credentials. 401, with the challenge
	// of the mount's authenticator.
	ErrUnauthenticated = scimerr.ErrUnauthenticated
	// ErrForbidden: the credentials are valid and not allowed here. 403. It
	// is scim.ErrForbidden: an authenticator, a resolver and a store say
	// "forbidden" with one value, and the gateway answers 403 wherever it
	// comes from.
	ErrForbidden = scim.ErrForbidden
)

// invalid is what a constructor returns when its arguments cannot make a
// working authenticator: an empty user name, password, token or tenant. It
// refuses every request, so it fails closed wherever it ends up, and Check
// reports why, so Mount refuses it before it serves anything.
//
// v1 refused empty credentials when the configuration was loaded. v2 has no
// configuration step, and auth.Basic(os.Getenv("U"), os.Getenv("P")) with
// the variables unset must not become a backend that accepts the empty
// user with the empty password.
type invalid struct{ reason error }

func (i invalid) Authenticate(*http.Request) (Principal, error) {
	return Principal{}, fmt.Errorf("%w: %w", ErrUnauthenticated, i.reason)
}
func (invalid) Schemes() []Scheme { return nil }

// Check reports why an authenticator cannot work: it is nil or holds a nil
// pointer, function or map, or a constructor of this package was given a secret that is empty
// or cannot match. Gateway.Mount calls it. An authenticator of another
// package is not looked into further; it is its own author's to validate.
func Check(a Authenticator) error {
	if a == nil {
		return errors.New("auth: no authenticator")
	}
	switch v := reflect.ValueOf(a); v.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		if v.IsNil() {
			return fmt.Errorf("auth: no authenticator: a nil %T", a)
		}
	}
	if bad, ok := a.(invalid); ok {
		return bad.reason
	}
	return nil
}

type principalKey struct{}

// NewContext returns ctx with the principal. The gateway calls it once per
// request, after Authenticate.
func NewContext(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// FromContext returns the caller of the request ctx belongs to. A store
// uses it for auditing. It is not how a store finds its tenant: a
// per-caller mount hands each caller a backend that is already bound to
// one, so a store that forgets to look cannot serve the wrong tenant.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// equal compares two secrets in constant time, without leaking their length
func equal(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

func cutScheme(r *http.Request, scheme string) (string, bool) {
	header := r.Header.Get("Authorization")
	if len(header) <= len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) || header[len(scheme)] != ' ' {
		return "", false
	}
	return strings.TrimSpace(header[len(scheme)+1:]), true
}

type basic struct{ username, password string }

// Basic accepts HTTP Basic credentials. The principal's subject is the
// user name. An empty user name or password makes an authenticator that
// refuses everything and that Mount rejects.
func Basic(username, password string) Authenticator {
	if username == "" || password == "" {
		return invalid{errors.New("auth: Basic needs a user name and a password that are not empty")}
	}
	return basic{username, password}
}

func (b basic) Authenticate(r *http.Request) (Principal, error) {
	user, pass, ok := r.BasicAuth()
	// both comparisons always run, so a wrong name costs what a wrong password does
	if nameOK, passOK := equal(user, b.username), equal(pass, b.password); !ok || !nameOK || !passOK {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{Subject: user, Scheme: "basic"}, nil
}

func (basic) Schemes() []Scheme {
	return []Scheme{{Type: "httpbasic", Name: "HTTP Basic", Description: "Authentication via HTTP Basic", Challenge: `Basic realm="scim"`}}
}

// bearer holds the SHA-256 of each token, never the token. A request's
// token is hashed once and looked up, so the cost does not grow with the
// number of tenants, and how long the lookup takes says nothing about a
// token: finding a digest that shares a prefix is no step towards the token.
type bearer struct {
	tokens map[[sha256.Size]byte]Principal
}

// Bearer accepts any of the given bearer tokens. Such a token names no
// one: the principal has no subject and no tenant. An empty token makes an
// authenticator that refuses everything and that Mount rejects.
func Bearer(token string, more ...string) Authenticator {
	var tokens []Token
	for _, t := range append([]string{token}, more...) {
		if !slices.ContainsFunc(tokens, func(known Token) bool { return known.Value == t }) { // all are one caller
			tokens = append(tokens, Token{Value: t})
		}
	}
	return Tokens(tokens...)
}

// Token is a bearer token and the caller it names
type Token struct {
	Value     string
	Principal Principal
}

// Tokens accepts bearer tokens that each name a caller. It is the smallest
// way to give each tenant its own credential. Two of them with one value,
// such as a placeholder that was never replaced, would let one tenant write
// to another's backend: like an empty token, that makes an authenticator that
// refuses everything and that Mount rejects. The Claims of a principal are
// shared by every request that presents its token: treat them as read-only.
func Tokens(tokens ...Token) Authenticator {
	if len(tokens) == 0 {
		return invalid{errors.New("auth: no bearer token")}
	}
	b := bearer{tokens: make(map[[sha256.Size]byte]Principal, len(tokens))}
	for _, token := range tokens {
		t, p := token.Value, token.Principal
		if strings.TrimSpace(t) == "" {
			return invalid{errors.New("auth: a bearer token is empty")}
		}
		if t != strings.TrimSpace(t) {
			return invalid{errors.New("auth: a bearer token starts or ends with white space, such as the line end of the file it was read from, and can never match")}
		}
		if p.Scheme == "" {
			p.Scheme = "bearer"
		}
		hash := sha256.Sum256([]byte(t))
		if other, taken := b.tokens[hash]; taken {
			return invalid{fmt.Errorf("auth: two callers have the same bearer token: %q of tenant %q, and %q of tenant %q", other.Subject, other.Tenant, p.Subject, p.Tenant)}
		}
		b.tokens[hash] = p
	}
	return b
}

func (b bearer) Authenticate(r *http.Request) (Principal, error) {
	given, ok := cutScheme(r, "Bearer")
	if !ok || given == "" {
		return Principal{}, ErrUnauthenticated
	}
	p, match := b.tokens[sha256.Sum256([]byte(given))]
	if !match {
		return Principal{}, &Refusal{Challenges: []string{`Bearer realm="scim", error="invalid_token"`}, Cause: errors.New("unknown token")} // RFC 6750 section 3.1
	}
	return p, nil
}

func (bearer) Schemes() []Scheme {
	return []Scheme{{Type: "oauthbearertoken", Name: "OAuth Bearer Token", Description: "Authentication via a bearer token", Challenge: `Bearer realm="scim"`}}
}

type anyOf []Authenticator

// AnyOf accepts a request that any of the authenticators accepts; the
// first that does names the caller. When none accepts, a 403 of one of them
// is the answer, or else a 503, or else a 429; and otherwise a 401 with the
// challenges of all. With no authenticator, or with one that Check rejects,
// AnyOf is itself rejected.
func AnyOf(a ...Authenticator) Authenticator {
	if len(a) == 0 {
		return invalid{errors.New("auth: AnyOf needs at least one authenticator")}
	}
	for _, one := range a {
		if err := Check(one); err != nil {
			return invalid{err}
		}
	}
	return anyOf(a)
}

func (a anyOf) Authenticate(r *http.Request) (Principal, error) {
	errs := make([]error, len(a))
	for i, one := range a {
		p, err := one.Authenticate(r)
		if err == nil {
			return p, nil
		}
		errs[i] = err
	}
	return Principal{}, refuse(a, errs)
}

func (a anyOf) Schemes() []Scheme {
	var out []Scheme
	for _, one := range a {
		out = append(out, one.Schemes()...)
	}
	return out
}

type none struct{}

// None accepts every request. Mounting with it is how a backend is served
// without authentication on purpose; there is no way to do so by omission.
// Whatever stands in for it must also check the Host of a request: a page
// that a browser on the same network opens can reach the gateway under a
// name of its own.
func None() Authenticator { return none{} }

func (none) Authenticate(*http.Request) (Principal, error) { return Principal{Scheme: "none"}, nil }
func (none) Schemes() []Scheme                             { return nil }

type forTenant struct {
	Authenticator
	tenant string
}

// ForTenant accepts what a accepts, and only for one tenant: a caller
// whose principal names another tenant, or none, gets 403. Use it when
// tenants have a mount each and share an authenticator, so that one
// tenant's token cannot be used under another tenant's URL. An empty tenant
// would admit every credential that names none, so it is rejected.
//
// It checks the tenant and does not give one: [Tokens] says which tenant a
// token belongs to. Around credentials that name no tenant, such as those
// of [Bearer] and [Basic], it could admit nobody, and is rejected.
func ForTenant(tenant string, a Authenticator) Authenticator {
	if tenant == "" {
		return invalid{errors.New("auth: ForTenant needs a tenant")}
	}
	if err := Check(a); err != nil {
		return invalid{err}
	}
	if !canName(a, tenant) {
		return invalid{fmt.Errorf("auth: ForTenant(%q) would refuse everyone: none of its credentials belongs to that tenant; Tokens gives a token its tenant", tenant)}
	}
	return forTenant{a, tenant}
}

// canName reports whether an authenticator may accept a caller of a tenant.
func canName(a Authenticator, tenant string) bool {
	return mayName(a, func(t string) bool { return t == tenant })
}

// NamesTenants reports whether an authenticator may accept a caller who
// belongs to a tenant. [Basic], [Bearer] and [None] never do, nor does one
// that [Check] refuses. Nothing is known of an authenticator of another
// package or one from [Func], so for those it is true.
// Gateway.MountPerCaller calls it, since it refuses every other caller.
func NamesTenants(a Authenticator) bool {
	return Check(a) == nil && mayName(a, func(t string) bool { return t != "" })
}

// mayName knows the authenticators of this package; any other may
func mayName(a Authenticator, wanted func(tenant string) bool) bool {
	switch x := a.(type) {
	case bearer:
		for _, p := range x.tokens {
			if wanted(p.Tenant) {
				return true
			}
		}
		return false
	case basic, none:
		return false
	case forTenant:
		return wanted(x.tenant)
	case anyOf:
		return slices.ContainsFunc(x, func(one Authenticator) bool { return mayName(one, wanted) })
	}
	return true
}

func (f forTenant) Authenticate(r *http.Request) (Principal, error) {
	p, err := f.Authenticator.Authenticate(r)
	if err != nil {
		return Principal{}, err
	}
	if p.Tenant != f.tenant {
		return Principal{}, ErrForbidden
	}
	return p, nil
}

// Func makes an Authenticator from a function and the schemes it stands
// for, for JWT validation and other checks of your own. Without a function
// it refuses everything, and Mount rejects it.
func Func(schemes []Scheme, authenticate func(r *http.Request) (Principal, error)) Authenticator {
	if authenticate == nil {
		return invalid{errors.New("auth: Func needs a function")}
	}
	return fn{schemes, authenticate}
}

type fn struct {
	schemes      []Scheme
	authenticate func(r *http.Request) (Principal, error)
}

func (f fn) Authenticate(r *http.Request) (Principal, error) { return f.authenticate(r) }
func (f fn) Schemes() []Scheme                               { return f.schemes }

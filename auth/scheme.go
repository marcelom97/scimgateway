package auth

import (
	"net/http"
	"slices"
)

// basicChallenge is also the fallback for authenticators that do not describe
// their scheme, because a 401 response must carry at least one challenge
// (RFC 9110 section 15.5.2).
const basicChallenge = `Basic realm="SCIM Gateway"`

// Scheme describes an authentication scheme to SCIM clients.
type Scheme struct {
	// Type is the SCIM scheme type (RFC 7643 section 5): "oauth", "oauth2",
	// "oauthbearertoken", "httpbasic" or "httpdigest".
	Type string

	// Name and Description are human-readable.
	Name        string
	Description string

	// SpecURI and DocumentationURI are optional links.
	SpecURI          string
	DocumentationURI string

	// Challenge is the WWW-Authenticate header value sent with a 401 response,
	// for example `Bearer realm="example"`.
	Challenge string
}

// SchemeProvider is an optional interface for an Authenticator. Implement it on
// a custom authenticator so that 401 responses and the ServiceProviderConfig
// endpoint tell clients how to authenticate.
type SchemeProvider interface {
	Schemes() []Scheme
}

// SchemesOf returns the schemes an authenticator describes, or nil if it does
// not implement SchemeProvider.
func SchemesOf(authenticator Authenticator) []Scheme {
	if provider, ok := authenticator.(SchemeProvider); ok {
		return provider.Schemes()
	}
	return nil
}

// Schemes implements SchemeProvider
func (ba *BasicAuthenticator) Schemes() []Scheme {
	return []Scheme{{
		Type:             "httpbasic",
		Name:             "HTTP Basic",
		Description:      "Authentication scheme using the HTTP Basic Standard",
		SpecURI:          "http://www.rfc-editor.org/info/rfc2617",
		DocumentationURI: "http://tools.ietf.org/html/rfc2617",
		Challenge:        basicChallenge,
	}}
}

// Schemes implements SchemeProvider
func (ba *BearerAuthenticator) Schemes() []Scheme {
	return []Scheme{{
		Type:        "oauthbearertoken",
		Name:        "OAuth Bearer Token",
		Description: "Authentication scheme using the OAuth Bearer Token Standard",
		SpecURI:     "http://www.rfc-editor.org/info/rfc6750",
		Challenge:   `Bearer realm="SCIM Gateway"`,
	}}
}

// Schemes implements SchemeProvider. It returns the schemes of all wrapped
// authenticators in order, listing identical schemes once.
func (ma *MultiAuthenticator) Schemes() []Scheme {
	var schemes []Scheme
	for _, authenticator := range ma.Authenticators {
		for _, scheme := range SchemesOf(authenticator) {
			if !slices.Contains(schemes, scheme) {
				schemes = append(schemes, scheme)
			}
		}
	}
	return schemes
}

// setChallenges sets the WWW-Authenticate header for a 401 response
func setChallenges(header http.Header, authenticator Authenticator) {
	header.Del("WWW-Authenticate")
	for _, scheme := range SchemesOf(authenticator) {
		if scheme.Challenge != "" {
			header.Add("WWW-Authenticate", scheme.Challenge)
		}
	}
	if header.Get("WWW-Authenticate") == "" {
		header.Set("WWW-Authenticate", basicChallenge)
	}
}

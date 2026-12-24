package auth

import (
	"errors"
	"net/http"
	"slices"

	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Refusal is an error that tells the client why it is refused. An
// authenticator needs it where the challenge of Schemes, which is the same
// for every request, does not say enough: that a token has expired and is
// not missing, which scope is missing, or which nonce to use.
//
//	return auth.Principal{}, &auth.Refusal{
//	    Challenges: []string{`Bearer realm="scim", error="invalid_token"`},
//	    Cause:      err,
//	}
//
// Challenges and Header reach a caller nobody has authenticated: put
// nothing in them that such a caller may not know.
type Refusal struct {
	// Kind is ErrForbidden for 403. Anything else, nil included, is 401.
	Kind error
	// Challenges are the values of WWW-Authenticate in this response. With
	// none, a 401 has the challenges of Schemes.
	Challenges []string
	// Header holds other headers of this response, such as DPoP-Nonce.
	Header http.Header
	// Cause is logged. It is never sent, never matched by errors.Is, and
	// does not decide the answer.
	Cause error
}

func (r *Refusal) Error() string {
	s := r.Unwrap().Error()
	if r.Cause != nil {
		s += ": " + r.Cause.Error()
	}
	return s
}

// Unwrap returns ErrForbidden or ErrUnauthenticated.
func (r *Refusal) Unwrap() error {
	if errors.Is(r.Kind, ErrForbidden) {
		return ErrForbidden
	}
	return ErrUnauthenticated
}

// refuse joins what several authenticators said about a request that none
// of them accepted. One that knows the caller and forbids the request has
// the last word. If none does, and one could not check, the credentials may
// be good: the answer is that one's error, and not 401.
func refuse(all []Authenticator, errs []error) error {
	for _, kind := range []error{ErrForbidden, scim.ErrUnavailable, scim.ErrRateLimited} {
		if i := slices.IndexFunc(errs, func(err error) bool { return scimerr.Is(err, kind) }); i >= 0 {
			return errs[i]
		}
	}
	joined := &Refusal{Header: http.Header{}, Cause: errors.Join(errs...)}
	for i, err := range errs {
		var one *Refusal
		if errors.As(err, &one) {
			for name, values := range one.Header {
				joined.Header[name] = append(joined.Header[name], values...)
			}
		}
		if one != nil && len(one.Challenges) > 0 {
			joined.Challenges = append(joined.Challenges, one.Challenges...)
			continue
		}
		for _, scheme := range all[i].Schemes() {
			if scheme.Challenge != "" {
				joined.Challenges = append(joined.Challenges, scheme.Challenge)
			}
		}
	}
	return joined
}

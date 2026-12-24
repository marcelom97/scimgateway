package main

import (
	"context"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/marcelom97/scimgateway/v2/scim"
)

const (
	keysRefresh = time.Hour        // so that a key the provider withdraws is not good for ever
	keysKept    = 24 * time.Hour   // how long keys stay good while the provider does not answer
	keysPause   = time.Minute      // between two fetches: anybody can invent a key id
	keysTimeout = 10 * time.Second // for one fetch
)

// KeySet holds the public keys that an identity provider publishes (a JWKS,
// RFC 7517). Providers change them at any time and without notice, so a key id
// that is not known is a reason to fetch them again.
type KeySet struct {
	URL    string
	Client *http.Client // nil for one with the defaults; redirects are never followed

	fetching sync.Mutex // whoever needs keys that are not here waits for the one who asks
	tried    time.Time
	err      error // of the last try

	mu      sync.Mutex // for these two, and never held during a fetch
	keys    map[string]any
	fetched time.Time // the last time it worked
}

// Key returns the key with an id. It returns scim.ErrUnavailable when nobody
// can say whether there is one, because the provider does not answer or was
// asked a moment ago.
func (s *KeySet) Key(ctx context.Context, kid string) (any, error) {
	if kid == "" {
		return nil, errors.New("the token names no key")
	}
	if key, age := s.cached(kid); key != nil && age <= keysRefresh {
		return key, nil
	}
	s.fetching.Lock()
	defer s.fetching.Unlock()
	key, age := s.cached(kid) // again: somebody may have fetched it by now
	asked := false
	if (key == nil || age > keysRefresh) && time.Since(s.tried) > keysPause {
		asked, s.tried = true, time.Now()
		var keys map[string]any
		if keys, s.err = s.fetch(ctx); s.err == nil {
			s.mu.Lock()
			s.keys, s.fetched = keys, s.tried
			s.mu.Unlock()
		}
		key, age = s.cached(kid)
	}
	switch {
	case key != nil && age <= keysKept:
		return key, nil
	case s.err != nil:
		return nil, fmt.Errorf("%w: %w", scim.ErrUnavailable, s.err)
	case !asked:
		return nil, fmt.Errorf("%w: no key %q, and the keys were fetched a moment ago", scim.ErrUnavailable, kid)
	}
	return nil, fmt.Errorf("the provider has no key %q that can be used", kid)
}

func (s *KeySet) cached(kid string) (key any, age time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys[kid], time.Since(s.fetched)
}

func (s *KeySet) fetch(ctx context.Context) (map[string]any, error) {
	// For all who wait, and not only for the request that came first
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keysTimeout)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return nil, err
	}
	var client http.Client
	if s.Client != nil {
		client = *s.Client
	}
	// A redirect could lead to plain HTTP, or to an address in your network
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(r)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", s.URL, res.Status)
	}
	var set struct{ Keys []jwk }
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("%s: %w", s.URL, err)
	}
	if set.Keys == nil {
		return nil, fmt.Errorf("%s has no list of keys", s.URL)
	}
	keys := map[string]any{} // may stay empty: then the provider withdrew what was here
	for _, k := range set.Keys {
		// A set may hold keys of other kinds, for others
		if key, err := k.public(); err == nil && k.Use != "enc" {
			keys[k.Kid] = key
		}
	}
	return keys, nil
}

type jwk struct {
	Kid, Kty, Use, Alg string
	N, E               string // RSA
	Pub                string // ML-DSA (RFC 9964 section 3)
}

func (k jwk) public() (any, error) {
	switch k.Kty {
	case "RSA":
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if err := errors.Join(errN, errE); err != nil {
			return nil, err
		}
		exponent := new(big.Int).SetBytes(e)
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n)}
		if bits := key.N.BitLen(); bits < 2048 || bits > 8192 || exponent.BitLen() > 31 {
			return nil, errors.New("an RSA key that is too weak, or takes too long to use")
		}
		key.E = int(exponent.Int64())
		return key, nil
	case "AKP":
		for _, size := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
			if k.Alg == size.String() {
				raw, err := base64.RawURLEncoding.DecodeString(k.Pub)
				if err != nil {
					return nil, err
				}
				return mldsa.NewPublicKey(size, raw)
			}
		}
	}
	return nil, fmt.Errorf("a key of the type %q for %q", k.Kty, k.Alg)
}

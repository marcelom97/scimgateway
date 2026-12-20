package auth

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestBasicAuthenticator(t *testing.T) {
	auth := NewBasicAuthenticator("admin", "secret")

	tests := []struct {
		name    string
		header  string
		wantErr bool
	}{
		{
			name:    "valid credentials",
			header:  "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret")),
			wantErr: false,
		},
		{
			name:    "invalid password",
			header:  "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:wrong")),
			wantErr: true,
		},
		{
			name:    "invalid username",
			header:  "Basic " + base64.StdEncoding.EncodeToString([]byte("user:secret")),
			wantErr: true,
		},
		{
			name:    "missing header",
			header:  "",
			wantErr: true,
		},
		{
			name:    "invalid format",
			header:  "Basic invalid",
			wantErr: true,
		},
		{
			name:    "wrong auth type",
			header:  "Bearer token123",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}

			err := auth.Authenticate(req)
			if (err != nil) != tt.wantErr {
				t.Errorf("Authenticate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestBearerAuthenticator(t *testing.T) {
	auth := NewBearerAuthenticator("my-secret-token")

	tests := []struct {
		name    string
		header  string
		wantErr bool
	}{
		{
			name:    "valid token",
			header:  "Bearer my-secret-token",
			wantErr: false,
		},
		{
			name:    "invalid token",
			header:  "Bearer wrong-token",
			wantErr: true,
		},
		{
			name:    "missing header",
			header:  "",
			wantErr: true,
		},
		{
			name:    "wrong auth type",
			header:  "Basic dGVzdDp0ZXN0",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}

			err := auth.Authenticate(req)
			if (err != nil) != tt.wantErr {
				t.Errorf("Authenticate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestMultiAuthenticator(t *testing.T) {
	basic := NewBasicAuthenticator("admin", "secret")
	bearer := NewBearerAuthenticator("my-token")
	multi := NewMultiAuthenticator(basic, bearer)

	tests := []struct {
		name    string
		header  string
		wantErr bool
	}{
		{
			name:    "valid basic",
			header:  "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret")),
			wantErr: false,
		},
		{
			name:    "valid bearer",
			header:  "Bearer my-token",
			wantErr: false,
		},
		{
			name:    "invalid both",
			header:  "Bearer wrong",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set("Authorization", tt.header)

			err := multi.Authenticate(req)
			if (err != nil) != tt.wantErr {
				t.Errorf("Authenticate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAuthMiddleware(t *testing.T) {
	auth := NewBasicAuthenticator("admin", "secret")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	middleware := Middleware(auth)(handler)

	tests := []struct {
		name       string
		header     string
		wantStatus int
	}{
		{
			name:       "authenticated",
			header:     "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret")),
			wantStatus: http.StatusOK,
		},
		{
			name:       "unauthorized",
			header:     "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:wrong")),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "missing auth",
			header:     "",
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}

			w := httptest.NewRecorder()
			middleware.ServeHTTP(w, req)

			if w.Code != tt.wantStatus {
				t.Errorf("Status = %d, want %d", w.Code, tt.wantStatus)
			}

			if tt.wantStatus == http.StatusUnauthorized {
				if w.Header().Get("WWW-Authenticate") == "" {
					t.Error("Missing WWW-Authenticate header")
				}
			}
		})
	}
}

func TestNoAuth(t *testing.T) {
	noAuth := &NoAuth{}
	req := httptest.NewRequest("GET", "/", nil)

	err := noAuth.Authenticate(req)
	if err != nil {
		t.Errorf("NoAuth should always succeed, got error: %v", err)
	}
}

// undescribedAuth is a custom authenticator that does not implement SchemeProvider
type undescribedAuth struct{}

func (undescribedAuth) Authenticate(r *http.Request) error { return errors.New("denied") }

func TestAuthMiddleware_Challenge(t *testing.T) {
	const (
		basic  = `Basic realm="SCIM Gateway"`
		bearer = `Bearer realm="SCIM Gateway"`
	)

	tests := []struct {
		name          string
		authenticator Authenticator
		want          []string
	}{
		{"basic", NewBasicAuthenticator("admin", "secret"), []string{basic}},
		{"bearer", NewBearerAuthenticator("token"), []string{bearer}},
		{
			"multi lists every scheme",
			NewMultiAuthenticator(NewBearerAuthenticator("token"), NewBasicAuthenticator("admin", "secret")),
			[]string{bearer, basic},
		},
		{
			"multi lists a repeated scheme once",
			NewMultiAuthenticator(NewBearerAuthenticator("old"), NewBearerAuthenticator("new")),
			[]string{bearer},
		},
		{"undescribed custom authenticator falls back to basic", undescribedAuth{}, []string{basic}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := Middleware(tt.authenticator)(http.NotFoundHandler())
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))

			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusUnauthorized)
			}
			if got := w.Header().Values("WWW-Authenticate"); !slices.Equal(got, tt.want) {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tt.want)
			}
		})
	}
}

// describedAuth is a custom authenticator that describes its scheme
type describedAuth struct {
	undescribedAuth
	scheme Scheme
}

func (d describedAuth) Schemes() []Scheme { return []Scheme{d.scheme} }

func TestAuthMiddleware_CustomChallenge(t *testing.T) {
	tests := []struct {
		name      string
		challenge string
		want      string
	}{
		{"uses the authenticator's challenge", `Bearer realm="jwt"`, `Bearer realm="jwt"`},
		{"never sends an empty challenge", "", `Basic realm="SCIM Gateway"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			custom := describedAuth{scheme: Scheme{Type: "oauthbearertoken", Challenge: tt.challenge}}
			w := httptest.NewRecorder()
			Middleware(custom)(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))

			if got := w.Header().Values("WWW-Authenticate"); !slices.Equal(got, []string{tt.want}) {
				t.Errorf("WWW-Authenticate = %q, want [%q]", got, tt.want)
			}
		})
	}
}

// An empty MultiAuthenticator accepted every request
func TestEmptyMultiAuthenticatorRejects(t *testing.T) {
	for name, multi := range map[string]*MultiAuthenticator{
		"constructor": NewMultiAuthenticator(),
		"literal":     {},
	} {
		if err := multi.Authenticate(httptest.NewRequest("GET", "/", nil)); err == nil {
			t.Errorf("%s: empty MultiAuthenticator accepted a request", name)
		}
	}
}

// RFC 7235 section 2.1: the authentication scheme is case-insensitive
func TestAuthSchemeIsCaseInsensitive(t *testing.T) {
	basic := NewBasicAuthenticator("admin", "secret")
	bearer := NewBearerAuthenticator("tok")

	for _, header := range []string{"basic", "BASIC", "Basic"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", header+" "+base64.StdEncoding.EncodeToString([]byte("admin:secret")))
		if err := basic.Authenticate(r); err != nil {
			t.Errorf("%q: %v", header, err)
		}
	}
	for _, header := range []string{"bearer", "BEARER", "Bearer"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", header+" tok")
		if err := bearer.Authenticate(r); err != nil {
			t.Errorf("%q: %v", header, err)
		}
	}
}

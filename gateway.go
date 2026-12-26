// Package scimgateway adds SCIM 2.0 endpoints (RFC 7643, RFC 7644) to a Go
// application.
//
// A [Gateway] is an http.Handler. Backends are mounted under a name, each
// with the authenticator that guards it:
//
//	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com/scim"})
//	if err != nil { ... }
//	err = gw.Mount("hr", scim.Backend{Users: users, Groups: groups}, auth.Bearer(token))
//	if err != nil { ... }
//	srv := &http.Server{Addr: ":8443", Handler: http.StripPrefix("/scim", gw), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
//
// That serves /hr/Users, /hr/Groups and the discovery endpoints. There is
// no configuration file, no Initialize step and no built-in server: the
// application owns its http.Server.
package scimgateway

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/internal/schema"
	"github.com/marcelom97/scimgateway/v2/internal/server"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Options configures a Gateway. They are read once, by New.
type Options struct {
	_ [0]func() // it may grow, so == cannot compare it

	// BaseURL is the public URL the gateway is reached at, without the
	// mount name: meta.location is BaseURL/<mount>/Users/<id>, and
	// BaseURL/Users/<id> for NewHandler. Required and absolute.
	BaseURL string
	// Logger receives one record per request, and one for each failure with
	// its cause. Nil discards them. The query string, whose filter values can
	// be personal data, is logged at debug level only, and what a request has
	// in its body never. The text of an error your backend returns is logged
	// when the answer is a 5xx, 401 or 403: keep such data out of it.
	Logger *slog.Logger
	// Limits bounds what one request can make the gateway do. Zero fields
	// keep their defaults.
	Limits Limits
}

// Limits bounds the work of one request. Every loop over something a
// client counts has a limit here.
type Limits struct {
	MaxBodyBytes         int64 // a request body other than bulk, and what the operations of a PATCH, or of a bulk request, write again into every further value that a path selects; default 10 MiB
	MaxBulkBytes         int64 // a bulk request body; default 1 MiB
	MaxBodyValues        int   // the JSON values of a body, bulk included; they cost more memory than bytes: up to 400 MiB for a body at both limits, which groups of 100,000 members need. Lower both if several clients can send at once and yours have no such groups. Default 500000
	MaxBulkOperations    int   // those that change a large resource are fewer: after the first, they read resources of at most 40 times MaxBodyBytes together, or 400 MiB if that is more, where each value counts 32 bytes more than its text. Default 1000
	MaxPatchOperations   int   // the operations of one PATCH, over HTTP and in bulk; default 1000
	MaxPatchValues       int   // the values all operations of one PATCH carry; default 10000
	MaxPatchComparisons  int   // how often the operations of one PATCH, or of one bulk request, may look at a stored value of a list; one of more than 96 bytes, such as one with a long text, counts again for every 8 more, and a comparison without case for every 16. Default 50 million
	MaxPageSize          int   // resources in one page; default 1000
	DefaultPageSize      int   // when the client names no count; default 100
	MaxFilterBytes       int   // of a filter, also one in the path of a PATCH; default 64 KiB
	MaxFilterDepth       int   // levels of parentheses, in a path too; default 64
	MaxFilterComparisons int   // of one filter, in a path too; default 100
	MaxAttributePaths    int   // entries of attributes and excludedAttributes; default 100
	// WriteContentionTimeout bounds how long a PATCH or PUT waits for its turn on a
	// resource and retries after losing to a writer in another process;
	// default 10 seconds. It does not limit a call to the store. When it
	// runs out the client gets 429 with Retry-After. One request keeps its
	// turn for at most half of this time while others wait; so give a store
	// whose read and write together take longer than that more time.
	WriteContentionTimeout time.Duration
	// BodyReadTimeout bounds the time a client may take to send a request
	// body; default 30 seconds. A body that takes longer is 408. A shorter
	// ReadTimeout of the http.Server stays in force. The limit is set through
	// http.ResponseController, so a middleware that wraps the
	// http.ResponseWriter needs an Unwrap method; without one the gateway
	// cannot enforce it, and logs that once.
	BodyReadTimeout time.Duration
}

func (l Limits) withDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	if l.MaxBodyBytes <= 0 {
		l.MaxBodyBytes = 10 << 20
	}
	if l.MaxBulkBytes <= 0 {
		l.MaxBulkBytes = 1 << 20
	}
	if l.WriteContentionTimeout <= 0 {
		l.WriteContentionTimeout = 10 * time.Second
	}
	if l.BodyReadTimeout <= 0 {
		l.BodyReadTimeout = 30 * time.Second
	}
	def(&l.MaxBodyValues, 500_000)
	def(&l.MaxBulkOperations, 1000)
	def(&l.MaxPatchOperations, 1000)
	def(&l.MaxPatchValues, 10000)
	def(&l.MaxPatchComparisons, 50_000_000)
	def(&l.MaxPageSize, 1000)
	def(&l.DefaultPageSize, 100)
	def(&l.MaxFilterBytes, 64<<10)
	def(&l.MaxFilterDepth, 64)
	def(&l.MaxFilterComparisons, 100)
	def(&l.MaxAttributePaths, 100)
	return l
}

// Gateway serves mounted backends. It is safe for concurrent use, and
// Mount may be called while it serves.
type Gateway struct {
	server *server.Server

	mu     sync.Mutex                               // serialises Mount
	mounts atomic.Pointer[map[string]*server.Mount] // copy-on-write; read without a lock
}

// Resolver returns the backend that serves one caller. It is called once
// per request, after authentication. A caller that has no backend gets
// scim.ErrForbidden.
type Resolver func(ctx context.Context, caller auth.Principal) (scim.Backend, error)

// PerCaller is a mount whose backend depends on who is calling.
type PerCaller struct {
	// Shape says what the backends look like: which resource types they
	// serve, how those are described and what their stores can do. The
	// discovery endpoints are public, so they are answered from the shape,
	// before any caller is known. It is data: no store is in it.
	// scim.ShapeOf(backend) gives the shape of a backend at hand.
	Shape scim.Shape
	// Resolve returns the backend for a caller. It must have the shape:
	// the same stores set, with the same capabilities, and no UserType or
	// GroupType of its own. A backend that differs answers 500.
	Resolve Resolver
	// AllowNoTenant lets a caller whose credential names no tenant reach
	// Resolve, for a resolver that goes by the subject or by claims.
	// Without it such a caller gets 403 before Resolve is called.
	AllowNoTenant bool
}

// New returns a gateway with no backends.
func New(o Options) (*Gateway, error) {
	base, err := url.Parse(o.BaseURL)
	if err != nil || base.Scheme != "https" && base.Scheme != "http" || base.Host == "" {
		return nil, fmt.Errorf("scimgateway: BaseURL must be an absolute http or https URL, got %q", o.BaseURL)
	}
	if base.User != nil || strings.ContainsAny(o.BaseURL, "?# ") {
		return nil, errors.New("scimgateway: BaseURL is what every location starts with: it cannot have credentials, a query, a fragment or a space")
	}
	// A build whose encoding/json does not know the embed option would
	// write extension data in the wrong place and lose it on decode.
	if err := scim.CheckEncoding(); err != nil {
		return nil, err
	}
	limits := o.Limits.withDefaults()
	logger := o.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	filter := scim.ParseOptions{MaxBytes: limits.MaxFilterBytes, MaxDepth: limits.MaxFilterDepth, MaxComparisons: limits.MaxFilterComparisons}
	g := &Gateway{server: &server.Server{
		Service: service.New(service.Options{
			WriteContentionTimeout: limits.WriteContentionTimeout, MaxPatchOperations: limits.MaxPatchOperations, MaxPatchValues: limits.MaxPatchValues, MaxPatchComparisons: limits.MaxPatchComparisons, MaxPatchBytes: limits.MaxBodyBytes, MaxFilter: filter,
			MaxPageSize: limits.MaxPageSize, DefaultPageSize: limits.DefaultPageSize, Logger: logger,
		}),
		BaseURL:           strings.TrimRight(o.BaseURL, "/"),
		Logger:            logger,
		MaxBodyBytes:      limits.MaxBodyBytes,
		MaxBulkBytes:      limits.MaxBulkBytes,
		MaxBodyValues:     limits.MaxBodyValues,
		MaxBulkOperations: limits.MaxBulkOperations,
		MaxPageSize:       limits.MaxPageSize,
		MaxFilter:         filter,
		MaxPaths:          limits.MaxAttributePaths,
		BodyReadTimeout:   limits.BodyReadTimeout,
	}}
	g.mounts.Store(&map[string]*server.Mount{})
	return g, nil
}

// Mount serves b under /<name>/, guarded by a.
//
// It fails, and serves nothing, when
//   - a is nil, or was built from an empty user name, password, token or
//     tenant: serving without authentication must be asked for with
//     auth.None();
//   - the name is empty, is taken, has a dot, or has a character that a URL
//     needs escaped;
//   - the backend has no store, a store field holds a nil pointer, or
//     Members is set without Groups;
//   - UserType or GroupType is not a narrowing of the built-in description:
//     it adds a core attribute the Go struct has no field for, changes a
//     type, loosens a mutability or a returned rule, or changes the rule
//     that a password is write-only and never returned.
//
// It logs a warning for a name with an underscore, which Okta does not
// accept in a base URL.
func (g *Gateway) Mount(name string, b scim.Backend, a auth.Authenticator) error {
	return g.mountFixed(name, "/"+name, b, a)
}

// mountFixed mounts one backend. path is what its URLs have after the base
// URL: the name, except for NewHandler, whose URLs have none.
func (g *Gateway) mountFixed(name, path string, b scim.Backend, a auth.Authenticator) error {
	if err := validateBackend(b); err != nil {
		return fmt.Errorf("scimgateway: mount %q: %w", name, err)
	}
	return g.mount(name, path, scim.ShapeOf(b), &b, PerCaller{}, a)
}

// MountPerCaller serves, under /<name>/, the backend that m.Resolve
// returns for each request's caller. It is how tenants share one URL: the
// backend a tenant's requests reach was built for that tenant and holds no
// other tenant's key, so a store method that forgets to check cannot cross
// tenants. It fails as Mount does, and when no credential of a belongs to a
// tenant, unless m.AllowNoTenant is set.
func (g *Gateway) MountPerCaller(name string, m PerCaller, a auth.Authenticator) error {
	if m.Resolve == nil {
		return errors.New("scimgateway: MountPerCaller needs a resolver")
	}
	if auth.Check(a) == nil && !m.AllowNoTenant && !auth.NamesTenants(a) {
		return fmt.Errorf("scimgateway: mount %q: none of its credentials belongs to a tenant, so every request would be refused; auth.Tokens gives a token its tenant, and PerCaller.AllowNoTenant lets the resolver go by something else", name)
	}
	return g.mount(name, "/"+name, m.Shape, nil, m, a)
}

func (g *Gateway) mount(name, path string, shape scim.Shape, fixed *scim.Backend, per PerCaller, a auth.Authenticator) error {
	if isNil(a) {
		return fmt.Errorf("scimgateway: mount %q: no authenticator; use auth.None() to serve without authentication", name)
	}
	if err := auth.Check(a); err != nil {
		return fmt.Errorf("scimgateway: mount %q: %w", name, err)
	}
	if name == "" || name != url.PathEscape(name) || strings.ContainsAny(name, "/.") {
		return fmt.Errorf("scimgateway: mount name %q must be one URL path segment without a dot and without characters that need escaping", name)
	}
	if err := validateShape(shape); err != nil {
		return fmt.Errorf("scimgateway: mount %q: %w", name, err)
	}
	types, caps := service.Types(shape) // the gateway's own frozen copies
	m := &server.Mount{Name: name, Path: path, Auth: a, Types: types, Caps: caps, Members: shape.Members, Resolve: per.Resolve, AllowNoTenant: per.AllowNoTenant}
	if fixed != nil {
		m.Kinds = service.Bind(*fixed, types, caps, name, "")
	}
	if strings.Contains(name, "_") {
		g.server.Logger.Warn("mount name has an underscore, which Okta does not accept in a base URL", "mount", name)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	current := *g.mounts.Load()
	if _, taken := current[name]; taken {
		return fmt.Errorf("scimgateway: mount name %q is taken", name)
	}
	next := make(map[string]*server.Mount, len(current)+1)
	for k, v := range current {
		next[k] = v
	}
	next[name] = m
	g.mounts.Store(&next)
	return nil
}

// isNil reports whether an interface holds nothing or a nil pointer. It
// runs at mount, never per request.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Interface, reflect.Slice, reflect.Chan:
		return rv.IsNil()
	}
	return false
}

func validateBackend(b scim.Backend) error {
	typedNil := func(field string, v any) error {
		if v != nil && isNil(v) {
			return fmt.Errorf("%s holds a nil pointer; leave the field unset to not serve it", field)
		}
		return nil
	}
	return errors.Join(typedNil("Users", b.Users), typedNil("Groups", b.Groups), typedNil("Members", b.Members))
}

func validateShape(s scim.Shape) error {
	if s.Users == nil && s.Groups == nil {
		return errors.New("the backend serves no resource type")
	}
	if s.Members && s.Groups == nil {
		return errors.New("the backend sets Members without Groups")
	}
	if s.Members && s.Groups.Type != nil && s.Groups.Type.Attr("members") == nil {
		return errors.New("the backend sets Members and its GroupType has no members attribute")
	}
	// A member store is told what to change and nobody reads the list, so no
	// rule about the list as a whole can be checked
	if s.Members && s.Groups.Type != nil {
		if members := s.Groups.Type.Attr("members"); members.Mutability != scim.ReadWrite || members.Required {
			return errors.New("the backend sets Members, so clients change the members of its groups: its GroupType cannot make them read-only, immutable or required")
		}
	}
	if s.Users != nil && s.Users.Type != nil {
		if err := narrowing(scim.UserType(), s.Users.Type); err != nil {
			return fmt.Errorf("UserType: %w", err)
		}
	}
	if s.Groups != nil && s.Groups.Type != nil {
		if err := narrowing(scim.GroupType(), s.Groups.Type); err != nil {
			return fmt.Errorf("GroupType: %w", err)
		}
	}
	return nil
}

// narrowing checks that a backend's description of a built-in type only
// narrows the built-in one. The codec of the type knows exactly the
// built-in attributes: one the table adds would be accepted from clients
// and dropped on its way to the store. And the rules that protect data are
// not a backend's to relax: read-only stays read-only, and what is never
// returned stays so, and what is required stays required. A backend may
// remove a row that is not required, make one read-only or immutable, make
// it required, and register extensions.
func narrowing(base, t *scim.ResourceType) error {
	if t.Schema == nil || t.Name != base.Name || t.Endpoint != base.Endpoint || !strings.EqualFold(t.Schema.ID, base.Schema.ID) {
		return fmt.Errorf("name, endpoint and schema id are fixed; start from scim.%sType()", base.Name)
	}
	if err := wellFormed(t.Schema.Attributes, ""); err != nil {
		return err
	}
	var rows func(path string, base, got []*scim.Attribute) error
	rows = func(path string, base, got []*scim.Attribute) error {
		for _, a := range got {
			var b *scim.Attribute
			for _, candidate := range base {
				if strings.EqualFold(candidate.Name, a.Name) {
					b = candidate
				}
			}
			switch {
			case b == nil:
				return fmt.Errorf("attribute %s%s is not part of scim.%s; put it in an extension schema", path, a.Name, t.Name)
			case a.Type != b.Type || a.MultiValued != b.MultiValued:
				return fmt.Errorf("attribute %s%s: the type cannot be changed", path, a.Name)
			case b.Mutability != scim.ReadWrite && a.Mutability != b.Mutability:
				return fmt.Errorf("attribute %s%s: mutability %s cannot be changed", path, a.Name, b.Mutability)
			case a.Mutability == scim.WriteOnly && b.Mutability != scim.WriteOnly:
				return fmt.Errorf("attribute %s%s cannot be made write-only", path, a.Name)
			case a.Returned != b.Returned && b.Returned != scim.ReturnedDefault:
				return fmt.Errorf("attribute %s%s: returned %s cannot be changed", path, a.Name, b.Returned)
			case a.Returned == scim.ReturnedNever && b.Returned != scim.ReturnedNever:
				return fmt.Errorf("attribute %s%s cannot be made never returned; remove it instead", path, a.Name)
			case a.CaseExact != b.CaseExact:
				return fmt.Errorf("attribute %s%s: caseExact cannot be changed", path, a.Name)
			case b.Uniqueness != scim.UniqueNone && a.Uniqueness == scim.UniqueNone:
				return fmt.Errorf("attribute %s%s is unique in every store", path, a.Name)
			case b.Required && !a.Required:
				return fmt.Errorf("attribute %s%s is required", path, a.Name)
			}
			if err := rows(path+a.Name+".", b.SubAttributes, a.SubAttributes); err != nil {
				return err
			}
		}
		for _, b := range base {
			if b.Required && !slices.ContainsFunc(got, func(a *scim.Attribute) bool { return strings.EqualFold(a.Name, b.Name) }) {
				return fmt.Errorf("attribute %s%s is required and cannot be removed", path, b.Name)
			}
		}
		return nil
	}
	if err := rows("", base.Schema.Attributes, t.Schema.Attributes); err != nil {
		return err
	}
	common := t.Common()
	if err := wellFormed(common, ""); err != nil {
		return err
	}
	if err := rows("", base.Common(), common); err != nil {
		return err
	}
	for _, fixed := range []string{"id", "schemas", "meta"} {
		found := false
		for _, a := range common {
			found = found || a.Name == fixed
		}
		if !found {
			return fmt.Errorf("attribute %s cannot be removed", fixed)
		}
	}
	seen := map[string]bool{strings.ToLower(t.Schema.ID): true}
	for _, e := range t.Extensions {
		if e.Schema == nil || len(e.Schema.ID) < 5 || !strings.EqualFold(e.Schema.ID[:4], "urn:") || seen[strings.ToLower(e.Schema.ID)] {
			return errors.New("an extension needs a schema with a URN of its own as its id")
		}
		seen[strings.ToLower(e.Schema.ID)] = true
		if err := wellFormed(e.Schema.Attributes, e.Schema.ID+":"); err != nil {
			return err
		}
		if err := hidden(e.Schema.Attributes, e.Schema.ID+":"); err != nil {
			return err
		}
	}
	return defaults(t)
}

// attributeName is ATTRNAME of RFC 7643 section 2.1, and "$ref"
var attributeName = regexp.MustCompile(`^(\$ref|[A-Za-z][A-Za-z0-9$_-]*)$`)

// wellFormed refuses a table that says nothing, or two things at once, about
// an attribute. Such a table would work for some requests and not for others:
// of two rows with one name the first wins, and a column out of its range
// fails /Schemas.
func wellFormed(rows []*scim.Attribute, path string) error {
	seen := map[string]bool{}
	for _, a := range rows {
		if a == nil {
			return fmt.Errorf("%s: an attribute is nil", cmp.Or(path, "the schema"))
		}
		name := strings.ToLower(a.Name)
		switch {
		case !attributeName.MatchString(a.Name):
			return fmt.Errorf("attribute %s%q: a name is a letter, then letters, digits, $, - and _", path, a.Name)
		case seen[name]:
			return fmt.Errorf("attribute %s%s is there twice; names are matched without case", path, a.Name)
		case a.Type > scim.Complex || a.Mutability > scim.WriteOnly || a.Returned > scim.ReturnedRequest || a.Uniqueness > scim.UniqueGlobal:
			return fmt.Errorf("attribute %s%s: a type, mutability, returned or uniqueness that does not exist", path, a.Name)
		case a.Type != scim.Complex && len(a.SubAttributes) > 0:
			return fmt.Errorf("attribute %s%s: only a complex attribute has sub-attributes", path, a.Name)
		case a.Type == scim.Complex && strings.HasSuffix(path, "."):
			return fmt.Errorf("attribute %s%s: a sub-attribute cannot be complex (RFC 7643, section 2.3.8)", path, a.Name)
		case a.Mutability == scim.WriteOnly && a.Type == scim.Complex:
			return fmt.Errorf("attribute %s%s: an object cannot be write-only; say so of its sub-attributes", path, a.Name)
		case a.Mutability == scim.WriteOnly && a.Returned != scim.ReturnedNever:
			return fmt.Errorf("attribute %s%s is write-only, so it must be never returned too: without that, clients read it", path, a.Name)
		}
		seen[name] = true
		if err := wellFormed(a.SubAttributes, path+a.Name+"."); err != nil {
			return err
		}
	}
	return nil
}

// hidden checks where a value that is never returned stands. The gateway does
// not see such a value, so when it writes a resource back it can only leave
// it out, which tells the store to keep it. That is clear for one plain
// value. In a list nothing says which object it belongs to, an add cannot
// append to a list nobody can read, and an object with one part set looks
// like an object with one part.
func hidden(rows []*scim.Attribute, path string) error {
	for _, a := range rows {
		switch never := hasNever(a.SubAttributes); {
		case a.Returned == scim.ReturnedNever && a.Type == scim.Complex:
			return fmt.Errorf("attribute %s%s: an object cannot be never returned; say so of its sub-attributes", path, a.Name)
		case a.MultiValued && (never || a.Returned == scim.ReturnedNever):
			return fmt.Errorf("attribute %s%s: a list, or a value in a list, cannot be never returned", path, a.Name)
		}
		if err := hidden(a.SubAttributes, path+a.Name+"."); err != nil {
			return err
		}
	}
	return nil
}

func hasNever(rows []*scim.Attribute) bool {
	return slices.ContainsFunc(rows, func(a *scim.Attribute) bool {
		return a.Returned == scim.ReturnedNever || hasNever(a.SubAttributes)
	})
}

// defaults checks the Default column: only an attribute of the core schema
// has one, and it is one plain value that the attribute may hold. A wrong one
// would otherwise refuse every POST that leaves the attribute out, and a list
// or an object would be shared by all resources that got it.
func defaults(t *scim.ResourceType) error {
	var none func(rows []*scim.Attribute) error
	none = func(rows []*scim.Attribute) error {
		for _, a := range rows {
			if a.Default != nil {
				return fmt.Errorf("attribute %s: only an attribute of the core schema may have a default", a.Name)
			}
			if err := none(a.SubAttributes); err != nil {
				return err
			}
		}
		return nil
	}
	for _, a := range t.Schema.Attributes {
		if a.Default != nil {
			if a.MultiValued || a.Type == scim.Complex {
				return fmt.Errorf("attribute %s: a default is one plain value, not a list or an object", a.Name)
			}
			if _, err := (schema.Options{Type: t, Quirks: quirk.Strict}).Value(a, a.Default, a.Name); err != nil {
				return fmt.Errorf("the default of attribute %s: %w", a.Name, err)
			}
		}
		if err := none(a.SubAttributes); err != nil {
			return err
		}
	}
	for _, e := range t.Extensions {
		if err := none(e.Schema.Attributes); err != nil {
			return err
		}
	}
	return nil
}

// ServeHTTP routes /<name>/... to the backend mounted under that name.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	m, ok := (*g.mounts.Load())[name]
	if !ok {
		g.server.NotFound(w, r) // in SCIM JSON, as every other error
		return
	}
	g.server.Serve(w, r, m, rest)
}

// NewHandler returns a handler that serves one backend at /Users, /Groups
// and so on, without a name in the path, for an application with a single
// backend. The authenticator is as required as it is for Mount.
func NewHandler(b scim.Backend, a auth.Authenticator, o Options) (http.Handler, error) {
	g, err := New(o)
	if err != nil {
		return nil, err
	}
	const name = "-" // for logs and errors; no URL holds it
	if err := g.mountFixed(name, "", b, a); err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.server.Serve(w, r, (*g.mounts.Load())[name], strings.TrimPrefix(r.URL.EscapedPath(), "/"))
	}), nil
}

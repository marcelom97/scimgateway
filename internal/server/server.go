// Package server is the HTTP side of the gateway: routes, body limits,
// authentication, preconditions, error rendering and ETag headers. It turns
// a request into one service call and a result or an error into a response.
// Nothing below it knows net/http.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"mime"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/internal/bulk"
	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Mount is one mounted backend. It is built once, by Gateway.Mount, and
// never changed.
type Mount struct {
	Name string
	// Path is what the mount's URLs have after the base URL: "/" and the
	// name, or nothing for the one mount of a handler that serves no other
	Path string
	// Auth is never nil: Gateway.Mount refuses a nil authenticator
	Auth auth.Authenticator
	// Types and Caps describe the resource types of the mount: the
	// gateway's frozen copies. The public discovery endpoints are rendered
	// from them alone, so they need no backend and no caller.
	Types []*scim.ResourceType
	Caps  []scim.Capabilities
	// Members: the backends of this mount have a member store
	Members bool
	// Kinds serve a fixed backend. Nil for a per-caller mount.
	Kinds []*service.Kind
	// Resolve, for a per-caller mount, returns the backend bound to the
	// caller. It is called once per request, after authentication.
	Resolve func(ctx context.Context, caller auth.Principal) (scim.Backend, error)
	// AllowNoTenant lets a caller whose credential names no tenant reach
	// the resolver. Without it such a caller is refused before it.
	AllowNoTenant bool
}

// Server serves mounts. Its fields are set once.
type Server struct {
	Service           *service.Service
	BaseURL           string // no trailing slash
	Logger            *slog.Logger
	MaxBodyBytes      int64
	MaxBulkBytes      int64
	MaxBodyValues     int // of any body
	MaxBulkOperations int
	MaxPageSize       int
	MaxFilter         scim.ParseOptions // the filter limits
	MaxPaths          int               // entries of attributes and excludedAttributes
	BodyReadTimeout   time.Duration

	hidden sync.Once // logs that a middleware hides the connection
}

const (
	errorSchema  = "urn:ietf:params:scim:api:messages:2.0:Error"
	listSchema   = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	bulkSchema   = "urn:ietf:params:scim:api:messages:2.0:BulkResponse"
	searchSchema = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
	contentType  = "application/scim+json"
)

var discovery = map[string]bool{"ServiceProviderConfig": true, "ResourceTypes": true, "Schemas": true}

// Serve answers one request to a mount. rest is the escaped path after the
// mount's name, without a leading slash.
func (s *Server) Serve(w http.ResponseWriter, r *http.Request, m *Mount, rest string) {
	rec := &recorder{ResponseWriter: w}
	w = rec
	defer s.logRequest(rec, r, m, time.Now())
	// A panic is a 500 for this request, never the end of the process
	defer func() {
		if p := recover(); p != nil {
			s.Logger.ErrorContext(r.Context(), "panic", "method", r.Method, "path", r.URL.Path, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			s.fail(w, r, m, errors.New("panic"))
		}
	}()
	s.limitBody(w, r)
	endpoint, escapedID, _ := strings.Cut(strings.TrimSuffix(rest, "/"), "/")
	read := r.Method == http.MethodGet || r.Method == http.MethodHead

	// Only GET and HEAD of a discovery document are public: the endpoint
	// itself, or one name under /Schemas and /ResourceTypes. Everything else,
	// a longer path under a discovery endpoint included, is behind the
	// mount's authenticator, and there is no mount without one.
	document := escapedID == "" || endpoint != "ServiceProviderConfig" && !strings.Contains(escapedID, "/")
	if discovery[endpoint] && read && document {
		s.discover(w, r, m, endpoint, escapedID)
		return
	}
	if fromAnotherSite(r) {
		s.fail(w, r, m, scim.Errorf(scim.ErrForbidden, "a page of another site cannot send this; if yours should, send it as application/scim+json"))
		return
	}
	caller, err := m.Auth.Authenticate(r)
	if err != nil {
		s.fail(w, r, m, refused(err))
		return
	}
	ctx := auth.NewContext(r.Context(), caller)

	kinds, err := s.kindsFor(ctx, m, caller)
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	if (endpoint == "Bulk" || endpoint == ".search") && escapedID == "" {
		switch {
		case r.Method != http.MethodPost:
			w.Header().Set("Allow", "POST")
			s.write(w, r, scimerr.Response{Status: http.StatusMethodNotAllowed, Detail: "Method not allowed"}, nil)
		case endpoint == "Bulk":
			s.bulk(ctx, w, r, m, kinds)
		default:
			s.search(ctx, w, r, m, kinds)
		}
		return
	}
	var k *service.Kind
	for _, candidate := range kinds {
		if candidate.Type.Endpoint == "/"+endpoint { // with case, as the routes of v1 are
			k = candidate
		}
	}
	if k == nil {
		if discovery[endpoint] && !read {
			w.Header().Set("Allow", "GET, HEAD")
			s.write(w, r, scimerr.Response{Status: http.StatusMethodNotAllowed, Detail: "Method not allowed"}, nil)
			return
		}
		if endpoint == "Me" { // RFC 7644 section 3.11: a provider without it answers 501
			s.fail(w, r, m, scim.Errorf(scim.ErrNotSupported, "/Me is not supported"))
			return
		}
		s.fail(w, r, m, scim.Errorf(scim.ErrNotFound, "no such endpoint"))
		return
	}
	id, err := service.ParseID(escapedID)
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	location := s.BaseURL + m.Path + k.Type.Endpoint + "/"
	pre := tags(r, "If-Match")
	query, err := readQuery(r, id == ".search")
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	want, err := s.selection(k, query)
	if err != nil {
		s.fail(w, r, m, err)
		return
	}

	switch {
	case id == "" && read:
		s.list(ctx, w, r, m, k, query, location, want)
	case id == ".search" && r.Method == http.MethodPost:
		body, err := s.body(w, r, nil)
		if err != nil {
			s.fail(w, r, m, err)
			return
		}
		q, err := searchQuery(body)
		if err == nil {
			want, err = s.selection(k, q)
		}
		if err != nil {
			s.fail(w, r, m, err)
			return
		}
		s.list(ctx, w, r, m, k, q, location, want)
	case id == "" && r.Method == http.MethodPost:
		body, err := s.body(w, r, k)
		if err != nil {
			s.fail(w, r, m, err)
			return
		}
		res, err := s.Service.Create(ctx, k, body)
		s.respond(w, r, m, k, res, err, http.StatusCreated, want, location)
	case id == "":
		w.Header().Set("Allow", "GET, HEAD, POST")
		s.write(w, r, scimerr.Response{Status: http.StatusMethodNotAllowed, Detail: "Method not allowed"}, nil)
	case read:
		res, err := s.Service.Get(ctx, k, id, want.store) // the store may skip what the response will not hold
		if err == nil && res.Version != "" && tags(r, "If-None-Match").Matches(res.Version) {
			w.Header().Set("ETag", etag(res.Version))
			w.WriteHeader(http.StatusNotModified) // decided before anything is encoded
			return
		}
		s.respond(w, r, m, k, res, err, http.StatusOK, want, location)
	case r.Method == http.MethodPut:
		body, err := s.body(w, r, k)
		if err != nil {
			s.fail(w, r, m, err)
			return
		}
		res, err := s.Service.Replace(ctx, k, id, body, pre)
		s.respond(w, r, m, k, res, err, http.StatusOK, want, location)
	case r.Method == http.MethodPatch:
		raw, err := s.raw(w, r, s.MaxBodyBytes)
		if err != nil {
			s.fail(w, r, m, err)
			return
		}
		ops, err := s.Service.DecodePatch(k, raw)
		if err != nil {
			s.fail(w, r, m, err)
			return
		}
		res, err := s.Service.Patch(ctx, k, id, ops, pre)
		if err == nil && res.Doc == nil && want.named {
			// RFC 7644 section 3.5.2: with attributes, a PATCH answers 200.
			// A group behind a member store is read once, with exactly the
			// projection the client asked for.
			res, err = s.Service.Get(ctx, k, id, want.store)
		}
		s.respond(w, r, m, k, res, err, http.StatusOK, want, location)
	case r.Method == http.MethodDelete:
		if err := s.Service.Delete(ctx, k, id, pre); err != nil {
			s.fail(w, r, m, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, PATCH, DELETE")
		s.write(w, r, scimerr.Response{Status: http.StatusMethodNotAllowed, Detail: "Method not allowed"}, nil)
	}
}

// kindsFor returns the kinds that serve this caller. For a per-caller
// mount the backend comes from the resolver and must have the shape that
// was declared at mount, since the discovery endpoints already told clients
// what that shape is. Its stores are joined to the mount's frozen types:
// nothing is cloned per request.
func (s *Server) kindsFor(ctx context.Context, m *Mount, caller auth.Principal) ([]*service.Kind, error) {
	if m.Resolve == nil {
		return m.Kinds, nil
	}
	if caller.Tenant == "" && !m.AllowNoTenant {
		return nil, scim.Errorf(scim.ErrForbidden, "this credential belongs to no tenant")
	}
	backend, err := m.Resolve(ctx, caller)
	if err != nil {
		return nil, err
	}
	shape := scim.ShapeOf(backend)
	check := func(name string, got *scim.TypeShape) error {
		for i, t := range m.Types {
			if t.Name != name {
				continue
			}
			if got == nil || !reflect.DeepEqual(got.Capabilities, m.Caps[i]) || got.Type != nil {
				return scimerr.Contract("mount %q: the resolved backend's %s store differs from the declared shape (a resolved backend sets no UserType or GroupType: the shape has them)", m.Name, name)
			}
			return nil
		}
		if got != nil {
			return scimerr.Contract("mount %q: the resolved backend serves %s, which the shape does not declare", m.Name, name)
		}
		return nil
	}
	if err := errors.Join(check("User", shape.Users), check("Group", shape.Groups)); err != nil {
		return nil, err
	}
	if shape.Members != m.Members {
		return nil, scimerr.Contract("mount %q: the resolved backend's member store differs from the declared shape", m.Name)
	}
	return service.Bind(backend, m.Types, m.Caps, m.Name, caller.Tenant), nil
}

// limitBody gives the client BodyReadTimeout from now to send the body. It
// is called for every request that has one, before the credentials are
// checked: net/http reads what is left of a body before it sends an answer,
// a 401 too, and would wait for it as long as the client likes.
func (s *Server) limitBody(w http.ResponseWriter, r *http.Request) {
	if r.Body == nil || r.Body == http.NoBody {
		return
	}
	limit := s.BodyReadTimeout
	if srv, ok := r.Context().Value(http.ServerContextKey).(*http.Server); ok && srv.ReadTimeout > 0 {
		limit = min(limit, srv.ReadTimeout) // a new deadline replaces the application's: never by a later one
	}
	if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(limit)); err != nil {
		s.hidden.Do(func() {
			s.Logger.WarnContext(r.Context(), "Limits.BodyReadTimeout is not enforced: a middleware wraps the http.ResponseWriter and has no Unwrap method. Add one, or set ReadTimeout on the http.Server", "error", err.Error())
		})
	}
}

// raw reads a body of at most limit bytes. The limit is enforced before the
// body is read, and again while it is read. net/http lifts the deadline of
// limitBody when the body ends, so it never cuts short what a store does.
func (s *Server) raw(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.ContentLength > limit {
		return nil, scim.Errorf(scimerr.ErrTooLarge, "the body may hold at most %d bytes", limit)
	}
	if rec, ok := w.(*recorder); ok {
		w = rec.ResponseWriter // MaxBytesReader tells net/http's own writer to close the connection
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, scim.Errorf(scimerr.ErrTooLarge, "the body may hold at most %d bytes", limit)
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, scimerr.ErrSlowBody
		}
		return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "the body could not be read")
	}
	if doc.Values(data) > s.MaxBodyValues {
		return nil, scim.Errorf(scimerr.ErrTooLarge, "the body may hold at most %d values", s.MaxBodyValues)
	}
	return data, nil
}

func (s *Server) body(w http.ResponseWriter, r *http.Request, k *service.Kind) (map[string]any, error) {
	data, err := s.raw(w, r, s.MaxBodyBytes)
	if err != nil {
		return nil, err
	}
	return service.DecodeBody(k, data)
}

// bulk answers POST /Bulk (RFC 7644 section 3.7). A result has the status,
// version and location the operation has over HTTP, and the body of an
// error or of the resource that was created.
func (s *Server) bulk(ctx context.Context, w http.ResponseWriter, r *http.Request, m *Mount, kinds []*service.Kind) {
	data, err := s.raw(w, r, s.MaxBulkBytes)
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	request, err := bulk.Decode(data, s.MaxBulkOperations)
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	results, err := bulk.Run(ctx, s.Service, kinds, request)
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	entries := make([]any, len(results))
	for i, res := range results {
		entry := map[string]any{"method": res.Operation.Method, "status": strconv.Itoa(res.Status)}
		if res.Operation.BulkID != "" {
			entry["bulkId"] = res.Operation.BulkID
		}
		location := ""
		if res.Kind != nil && res.ID != "" {
			location = s.BaseURL + m.Path + res.Kind.Type.Endpoint + "/" + url.PathEscape(res.ID)
			entry["location"] = location
		}
		switch {
		case res.Err != nil:
			answer := s.report(r, res.Err, "operation", i)
			entry["status"], entry["response"] = strconv.Itoa(answer.Status), errorBody(answer)
		case res.Status == http.StatusCreated:
			everything, err := s.selection(res.Kind, url.Values{})
			if err != nil {
				s.fail(w, r, m, err)
				return
			}
			entry["response"] = s.stamp(res.Outcome.Doc, m, res.Kind.Type, location, everything)
		}
		if res.Err == nil && res.Outcome.Version != "" {
			entry["version"] = etag(res.Outcome.Version)
		}
		entries[i] = entry
	}
	s.send(w, r, m, http.StatusOK, nil, map[string]any{"schemas": []string{bulkSchema}, "Operations": entries})
}

// readQuery reads the query of a URL, and drops nothing: a list without its
// filter is everybody. It refuses a pair that cannot be read, which
// r.URL.Query leaves out, a parameter that is there twice, and a filter in
// the URL of a search, which has it in the body. A ";" is a character like
// others. Names of attributes in two parameters are one list.
func readQuery(r *http.Request, search bool) (url.Values, error) {
	q, err := url.ParseQuery(strings.ReplaceAll(r.URL.RawQuery, ";", "%3B"))
	if err != nil {
		return nil, scim.Errorf(scim.ErrInvalidValue, "the query of the URL cannot be read: a %% in a value is written %%25")
	}
	for _, name := range []string{"filter", "sortBy", "sortOrder", "startIndex", "count"} {
		if len(q[name]) > 1 {
			return nil, scim.Errorf(scim.ErrInvalidValue, "%s is in the query more than once", name)
		}
	}
	if search && q.Has("filter") {
		return nil, scim.Errorf(scim.ErrInvalidValue, "a search has its filter in the body, not in the URL")
	}
	for _, name := range []string{"attributes", "excludedAttributes"} {
		if len(q[name]) > 1 {
			q.Set(name, strings.Join(q[name], ","))
		}
	}
	return q, nil
}

// searchQuery turns a SearchRequest message (RFC 7644 section 3.4.3) into
// the query parameters of a GET, so that both are one code path. A member of
// another type than the message defines is an error: to ignore it would be to
// answer another question.
func searchQuery(body map[string]any) (url.Values, error) {
	member := func(name string) any {
		if v, ok := body[name]; ok {
			return v
		}
		for _, key := range slices.Sorted(maps.Keys(body)) {
			if strings.EqualFold(key, name) {
				return body[key]
			}
		}
		return nil
	}
	schemas, _ := member("schemas").([]any)
	if !slices.ContainsFunc(schemas, func(v any) bool { urn, _ := v.(string); return strings.EqualFold(urn, searchSchema) }) {
		return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "the body is not a SearchRequest message")
	}
	q := url.Values{}
	for _, name := range []string{"filter", "sortBy", "sortOrder"} {
		switch x := member(name).(type) {
		case nil:
		case string:
			q.Set(name, x)
		default:
			return nil, scim.Errorf(scim.ErrInvalidValue, "%s must be a string", name)
		}
	}
	for _, name := range []string{"startIndex", "count"} {
		switch x := member(name).(type) {
		case nil:
		case int64:
			q.Set(name, strconv.FormatInt(x, 10))
		default:
			return nil, scim.Errorf(scim.ErrInvalidValue, "%s must be an integer", name)
		}
	}
	for _, name := range []string{"attributes", "excludedAttributes"} {
		v := member(name)
		list, isList := v.([]any)
		names := make([]string, len(list))
		for i, e := range list {
			text, isString := e.(string)
			isList = isList && isString
			names[i] = text
		}
		if v != nil && !isList {
			return nil, scim.Errorf(scim.ErrInvalidValue, "%s must be an array of strings", name)
		}
		q.Set(name, strings.Join(names, ","))
	}
	return q, nil
}

// search answers POST /.search at the root of a mount: one page over every
// resource type it serves, as if their lists followed one another. It does
// not sort: the pages of two stores cannot be merged by an attribute without
// reading both from their start.
func (s *Server) search(ctx context.Context, w http.ResponseWriter, r *http.Request, m *Mount, kinds []*service.Kind) {
	_, err := readQuery(r, true)
	var body map[string]any
	if err == nil {
		body, err = s.body(w, r, nil)
	}
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	q, err := searchQuery(body)
	if err == nil && q.Get("sortBy") != "" {
		err = scim.Errorf(scim.ErrInvalidValue, "a search over all resource types cannot be sorted; search one type, as in /Users/.search")
	}
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	// The request is read for every type before any store is asked
	reqs, wants := make([]service.ListRequest, len(kinds)), make([]selection, len(kinds))
	locations := make([]string, len(kinds))
	for i, k := range kinds {
		locations[i] = s.BaseURL + m.Path + k.Type.Endpoint + "/"
		if wants[i], err = s.selection(k, q); err == nil {
			reqs[i], err = s.listRequest(k, q, locations[i], wants[i])
		}
		if err != nil {
			s.fail(w, r, m, err)
			return
		}
	}
	page, err := s.Service.Search(ctx, kinds, reqs)
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	resources := []any{}
	for i, docs := range page.Docs {
		for _, d := range docs {
			resources = append(resources, s.stamp(d, m, kinds[i].Type, locations[i]+url.PathEscape(d.ID()), wants[i]))
		}
	}
	s.sendList(w, r, m, page.Total, page.StartIndex, resources)
}

func (s *Server) list(ctx context.Context, w http.ResponseWriter, r *http.Request, m *Mount, k *service.Kind, q url.Values, location string, want selection) {
	req, err := s.listRequest(k, q, location, want)
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	page, err := s.Service.List(ctx, k, req)
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	resources := make([]any, len(page.Docs))
	for i, d := range page.Docs {
		resources[i] = s.stamp(d, m, k.Type, location+url.PathEscape(d.ID()), want)
	}
	s.sendList(w, r, m, page.Total, page.StartIndex, resources)
}

func (s *Server) sendList(w http.ResponseWriter, r *http.Request, m *Mount, total, startIndex int, resources []any) {
	s.send(w, r, m, http.StatusOK, nil, map[string]any{
		"schemas": []string{listSchema}, "totalResults": total, "startIndex": startIndex,
		"itemsPerPage": len(resources), "Resources": resources,
	})
}

// listRequest reads the query parameters of a list, or of the search message
// that searchQuery turned into them.
func (s *Server) listRequest(k *service.Kind, q url.Values, location string, want selection) (service.ListRequest, error) {
	req := service.ListRequest{Attributes: want.store, Location: location}
	opts := s.Service.ParseOptions(k)
	opts.MaxBytes, opts.MaxDepth, opts.MaxComparisons = s.MaxFilter.MaxBytes, s.MaxFilter.MaxDepth, s.MaxFilter.MaxComparisons
	var err error
	if req.Filter, err = scim.ParseFilter(q.Get("filter"), opts); err != nil {
		return req, err
	}
	if by := q.Get("sortBy"); by != "" {
		path, err := scim.ParsePath(by, opts) // a read: a never-returned attribute is refused here
		if err != nil || path.Where != nil || path.Name == "" {
			return req, scim.Errorf(scim.ErrInvalidPath, "sortBy is not an attribute path")
		}
		req.Sort = &scim.Sort{By: path.AttrPath, Descending: strings.EqualFold(q.Get("sortOrder"), "descending")}
	}
	// startIndex below 1 is 1 and count below 0 is 0 (RFC 7644 section
	// 3.4.2.4). A value that is not a number is an error, not a default.
	number := func(name string) (int, bool, error) {
		text := q.Get(name)
		if text == "" {
			return 0, false, nil
		}
		n, err := strconv.Atoi(text)
		if err != nil {
			return 0, false, scim.Errorf(scim.ErrInvalidValue, "%s must be a number", name)
		}
		return n, true, nil
	}
	if req.StartIndex, _, err = number("startIndex"); err != nil {
		return req, err
	}
	req.Count, req.HasCount, err = number("count")
	return req, err
}

// tags reads a header with entity tags. Several lines are one list.
func tags(r *http.Request, name string) service.Precondition {
	return service.ParseIfMatch(strings.Join(r.Header.Values(name), ","))
}

func etag(version string) string { return `W/"` + version + `"` }

// respond writes the result of an operation on one resource
func (s *Server) respond(w http.ResponseWriter, r *http.Request, m *Mount, k *service.Kind, res service.Result, err error, status int, want selection, location string) {
	if err != nil {
		s.fail(w, r, m, err)
		return
	}
	headers := http.Header{}
	if res.Version != "" {
		headers.Set("ETag", etag(res.Version))
	}
	if res.Doc == nil { // a PATCH of a group through a member store
		for key, v := range headers {
			w.Header()[key] = v
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	self := location + url.PathEscape(res.Doc.ID())
	if status == http.StatusCreated {
		headers.Set("Location", self)
	}
	s.send(w, r, m, status, headers, s.stamp(res.Doc, m, k.Type, self, want))
}

// send encodes a body and only then writes anything. A response that
// cannot be encoded is a 500 without the resource's ETag and Location
// (v1.3.1 fixed that; here it cannot be otherwise).
func (s *Server) send(w http.ResponseWriter, r *http.Request, m *Mount, status int, headers http.Header, body any) {
	data, err := json.Marshal(body)
	if err != nil {
		s.fail(w, r, m, fmt.Errorf("encode the response: %w", err))
		return
	}
	for key, v := range headers {
		w.Header()[key] = v
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// stamp builds the representation of a resource: what the gateway sets
// (meta.resourceType, meta.location, every $ref, and meta.version as the
// ETag, which RFC 7643 section 3.1 says it is), and of the rest what the
// selection keeps. Nothing that is never returned can be in d: the boundary
// to the store removed it.
//
// A group without members has an empty list of them. To RFC 7643 section 2.5
// that is the same as none; Microsoft's SCIM Validator takes a group without
// the attribute for an invalid one. Every d that comes here was read with its
// members, or for a selection that leaves them out.
func (s *Server) stamp(d doc.Doc, m *Mount, t *scim.ResourceType, location string, want selection) map[string]any {
	out := make(map[string]any, len(d)+1)
	for key, v := range d {
		if row, _, known := t.Lookup("", key, ""); known && row.Type == scim.Complex {
			v = s.refs(m, row, v)
		}
		out[key] = v
	}
	meta := map[string]any{}
	if stored, ok := d["meta"].(map[string]any); ok {
		for k, v := range stored {
			meta[k] = v
		}
	}
	if version := d.Version(); version != "" {
		meta["version"] = etag(version)
	}
	meta["resourceType"] = t.Name
	meta["location"] = location
	out["meta"] = meta
	if out["members"] == nil && t.Schema.Attr("members") != nil {
		out["members"] = []any{}
	}
	return want.apply(out)
}

// refs fills $ref in the values of an attribute whose schema has a $ref
// sub-attribute: the members of a group, the groups of a user. The target's
// endpoint is the value's type when it names a resource type of the mount,
// and the row's first reference type otherwise.
func (s *Server) refs(m *Mount, row *scim.Attribute, v any) any {
	ref := row.Sub("$ref")
	list, isList := v.([]any)
	if ref == nil || !isList {
		return v
	}
	endpoint := func(kind string) string {
		for _, t := range m.Types {
			if strings.EqualFold(t.Name, kind) {
				return t.Endpoint
			}
		}
		return ""
	}
	out := make([]any, len(list))
	for i, e := range list {
		obj, ok := e.(map[string]any)
		out[i] = e
		value, _ := obj["value"].(string)
		if !ok || value == "" {
			continue
		}
		kind, _ := obj["type"].(string)
		target := endpoint(kind)
		for _, candidate := range ref.ReferenceTypes {
			if target == "" {
				target = endpoint(candidate)
			}
		}
		if target == "" {
			continue
		}
		stamped := make(map[string]any, len(obj)+1)
		for k, x := range obj {
			stamped[k] = x
		}
		stamped["$ref"] = s.BaseURL + m.Path + target + "/" + url.PathEscape(value)
		out[i] = stamped
	}
	return out
}

// NotFound answers a request to a path no mount serves.
func (s *Server) NotFound(w http.ResponseWriter, r *http.Request) {
	rec := &recorder{ResponseWriter: w}
	w = rec
	defer s.logRequest(rec, r, nil, time.Now())
	s.limitBody(w, r)
	s.fail(w, r, nil, scim.Errorf(scim.ErrNotFound, "no such endpoint"))
}

// fromAnotherSite reports a POST that a page of another site made a browser
// send without asking first: the browser adds the credentials it has for this
// one, such as those of Basic authentication or a client certificate. It asks
// first (CORS) for every other method that writes, and when the body is said to be JSON. Clients that are no browser
// send neither of the headers this goes by, and may say what they like about
// the body, as with v1.
func fromAnotherSite(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err == nil && (media == "application/json" || strings.HasSuffix(media, "+json")) {
		return false
	}
	return crossOrigin.Check(r) != nil
}

var crossOrigin = http.NewCrossOriginProtection()

// refused is the error to answer when an authenticator returned err. Nobody
// is authenticated yet: a *scim.Error of any other kind, such as "not found"
// from a lookup of the tenant, would tell the caller what exists.
func refused(err error) error {
	for _, kind := range scimerr.Refusals {
		if scimerr.Is(err, kind) {
			return err
		}
	}
	return &unauthenticated{err}
}

// unauthenticated is a 401 whatever the error it holds. A *auth.Refusal in it
// can still be found.
type unauthenticated struct{ error }

func (u *unauthenticated) Unwrap() []error {
	kind := &scim.Error{Kind: scimerr.ErrUnauthenticated} // comes first, so it decides
	return []error{kind, u.error}
}

// fail writes an error. One function decides the status for every
// endpoint; the text of an error the backend returned is logged and never
// sent. A request the client gave up on is not an error of the server.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, m *Mount, err error) {
	res := s.report(r, err)
	headers := http.Header{}
	var refusal *auth.Refusal // may be shared: nothing here writes into it
	refused := res.Status == http.StatusUnauthorized || res.Status == http.StatusForbidden
	if refused || res.Status == http.StatusTooManyRequests || res.Status == http.StatusServiceUnavailable {
		errors.As(err, &refusal)
	}
	if refusal != nil {
		for name, values := range refusal.Header {
			name = http.CanonicalHeaderKey(name)
			if !strings.HasPrefix(name, "Content-") && name != "Transfer-Encoding" {
				headers[name] = append(headers[name], values...)
			}
		}
	}
	if res.RetryAfter > 0 && headers.Get("Retry-After") == "" {
		headers.Set("Retry-After", strconv.Itoa(int(math.Ceil(res.RetryAfter.Seconds()))))
	}
	if m != nil && refused {
		var challenges []string
		if refusal != nil {
			challenges = slices.Clone(refusal.Challenges)
		}
		if len(challenges) == 0 && res.Status == http.StatusUnauthorized {
			for _, scheme := range m.Auth.Schemes() {
				challenges = append(challenges, scheme.Challenge)
			}
		}
		for i, challenge := range challenges {
			if challenge != "" && !slices.Contains(challenges[:i], challenge) {
				headers.Add("WWW-Authenticate", challenge)
			}
		}
	}
	s.write(w, r, res, headers)
}

// report decides the answer to an error and logs what the operator must
// know of it. more says where in the request it happened.
//
// The text of an error is logged for a failure and for a refused credential,
// and not for a request that is wrong: that text can quote what the client
// sent.
func (s *Server) report(r *http.Request, err error, more ...any) scimerr.Response {
	res := scimerr.Classify(err)
	attrs := append([]any{"method", r.Method, "path", r.URL.Path}, more...)
	switch {
	case scimerr.Internal(err):
		s.Logger.ErrorContext(r.Context(), "request failed", append(attrs, "status", res.Status, "error", err.Error())...)
	case errors.Is(err, context.Canceled):
		s.Logger.InfoContext(r.Context(), "request cancelled by the client", attrs...)
	case res.Status == http.StatusUnauthorized || res.Status == http.StatusForbidden:
		s.Logger.WarnContext(r.Context(), "request refused", append(attrs, "status", res.Status, "error", err.Error())...)
	}
	return res
}

// recorder notes the status of a response for the request log
type recorder struct {
	http.ResponseWriter
	status int
}

func (rec *recorder) WriteHeader(status int) {
	rec.status = status
	rec.ResponseWriter.WriteHeader(status)
}

// Unwrap is for http.ResponseController
func (rec *recorder) Unwrap() http.ResponseWriter { return rec.ResponseWriter }

const maxLoggedQuery = 16 << 10

// logRequest writes the one record every request gets. The query can hold
// personal data in filter values, such as userName eq "ann@example.com":
// only at debug level, and not when it asks for a password.
func (s *Server) logRequest(rec *recorder, r *http.Request, m *Mount, start time.Time) {
	level := slog.LevelInfo
	switch {
	case r.Context().Err() != nil: // the client left; the status reached no one
	case rec.status >= 500:
		level = slog.LevelError
	case rec.status >= 400:
		level = slog.LevelWarn
	}
	attrs := []any{"method", r.Method, "path", r.URL.Path, "status", rec.status, "duration_ms", time.Since(start).Milliseconds(), "remote_addr", r.RemoteAddr, "user_agent", r.UserAgent()}
	if r.URL.RawQuery != "" && s.Logger.Enabled(r.Context(), slog.LevelDebug) {
		query := r.URL.RawQuery
		if len(query) > maxLoggedQuery { // before anybody has looked at the credentials
			query = fmt.Sprintf("not logged: it has %d bytes", len(query))
		} else if m.asksForSecret(query) {
			query = "not logged: it names a value that is never returned"
		}
		attrs = append(attrs, "query", query)
	}
	s.Logger.Log(r.Context(), level, "HTTP request", attrs...)
}

// asksForSecret reports whether a query names a password, or another
// attribute of the mount that is never returned. Such a request is refused,
// and what it compares with is still the secret. It goes by the name alone,
// anywhere in the query, and so says yes too often rather than too rarely: a
// complex attribute, and an extension, stand for the hidden value inside.
// m is nil when nothing is mounted under the name.
func (m *Mount) asksForSecret(query string) bool {
	text, err := url.QueryUnescape(query)
	if err != nil { // no other part can be told from an escaped name
		return true
	}
	text = scim.Fold(text)
	if strings.Contains(text, "password") {
		return true
	}
	if m == nil {
		return false
	}
	var named func(rows []*scim.Attribute) bool
	named = func(rows []*scim.Attribute) bool {
		return slices.ContainsFunc(rows, func(a *scim.Attribute) bool {
			hides := a.Returned == scim.ReturnedNever || a.Sub("value") != nil && a.Sub("value").Returned == scim.ReturnedNever
			return hides && strings.Contains(text, scim.Fold(a.Name)) || named(a.SubAttributes)
		})
	}
	extension := func(s *scim.Schema) bool {
		value := slices.ContainsFunc(s.Attributes, func(a *scim.Attribute) bool {
			return strings.EqualFold(a.Name, "value") && a.Returned == scim.ReturnedNever
		})
		return value && strings.Contains(text, scim.Fold(s.ID)) || named(s.Attributes)
	}
	return slices.ContainsFunc(m.Types, func(t *scim.ResourceType) bool {
		return named(t.Schema.Attributes) || slices.ContainsFunc(t.Extensions, func(e scim.SchemaExtension) bool { return extension(e.Schema) })
	})
}

func errorBody(res scimerr.Response) map[string]any {
	body := map[string]any{"schemas": []string{errorSchema}, "status": strconv.Itoa(res.Status)}
	if res.Detail != "" {
		body["detail"] = res.Detail
	}
	if res.ScimType != "" {
		body["scimType"] = res.ScimType
	}
	return body
}

func (s *Server) write(w http.ResponseWriter, r *http.Request, res scimerr.Response, headers http.Header) {
	data, _ := json.Marshal(errorBody(res))
	for key, v := range headers {
		w.Header()[key] = v
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(res.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

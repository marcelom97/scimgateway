package scimtest

// This file is v1.4.1's scimtest/clients.go, unchanged but for the list of
// known failures and for the sequences it skips when an endpoint has no users
// or no groups: the fixtures and their runner carry over to v2 as they are,
// which is the point of them.

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// clientFixtures are request sequences that Microsoft Entra ID, Okta and
// OneLogin document or ship in their own test suites, and what Entra ID and
// Okta were seen to send. clients/INDEX.md describes the format and lists each
// fixture's source.
//
//go:embed clients
var clientFixtures embed.FS

// ClientOptions configures RunClientFixtures
type ClientOptions struct {
	// Prefix is the path before /Users and /Groups, such as "/myplugin"
	// for the gateway's /{mount}/Users
	Prefix string
	// Skip names fixtures not to run, such as "okta/group-get.json", with
	// the reason
	Skip map[string]string
}

// ClientFixtureNames lists the fixtures RunClientFixtures runs, by their
// path under clients/, such as "okta/group-get.json"
func ClientFixtureNames() []string {
	names, _ := fs.Glob(clientFixtures, "clients/*/*.json")
	for i, name := range names {
		names[i] = strings.TrimPrefix(name, "clients/")
	}
	sort.Strings(names)
	return names
}

// RunClientFixtures replays, as subtests, the request sequences that
// Microsoft Entra ID, Okta and OneLogin document for SCIM servers, and checks
// the statuses and attributes their sources expect. It needs an endpoint and
// not a backend, so it also tests the options, the schema and the middleware
// that you serve:
//
//	func TestClients(t *testing.T) {
//		scimtest.RunClientFixtures(t, func(t *testing.T) http.Handler {
//			h, err := scimgateway.NewHandler(NewStore().Backend(), auth.None(), scimgateway.Options{BaseURL: "https://scim.example.com"})
//			if err != nil {
//				t.Fatal(err)
//			}
//			return h
//		}, scimtest.ClientOptions{})
//	}
//
// newHandler is called for each fixture, and once before them, and must
// return a SCIM endpoint with no resources and no authentication. A fixture
// that needs users or groups is skipped when /ResourceTypes does not list
// them. One that needs an attribute your schema leaves out fails: name it in
// ClientOptions.Skip, with the reason. A minor release may add fixtures.
//
// Fixtures the gateway itself does not pass yet are reported with t.Log and
// do not fail the test; KnownClientFailures lists them with the reason.
func RunClientFixtures(t *testing.T, newHandler func(t *testing.T) http.Handler, opts ClientOptions) {
	t.Helper()
	names := ClientFixtureNames()
	if len(names) == 0 {
		t.Fatal("no client fixtures")
	}
	served := servedEndpoints(newHandler(t), opts.Prefix)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			if reason, ok := opts.Skip[name]; ok {
				t.Skip(reason)
			}
			if reason, ok := skippedClientFixtures[name]; ok {
				t.Skip(reason)
			}
			r := &fixtureRunner{t: t, h: newHandler(t), prefix: opts.Prefix, served: served}
			failures := r.run(name, map[string]string{})
			reason, known := knownClientFailures[name]
			switch {
			case known && len(failures) == 0:
				t.Logf("listed as a known failure (%s) but passes", reason)
			case known:
				t.Logf("known failure (%s):\n%s", reason, strings.Join(failures, "\n"))
			case len(failures) > 0:
				t.Errorf("%s\n%s", r.title, strings.Join(failures, "\n"))
			}
		})
	}
}

// servedEndpoints returns the endpoints that /ResourceTypes lists, such as
// "/Users". It is nil when there is no such list, or one that names neither
// users nor groups in that way: then all are tried, and nothing is skipped
// because of a spelling.
func servedEndpoints(h http.Handler, prefix string) map[string]bool {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, prefix+"/ResourceTypes", nil))
	var types struct {
		Resources []struct {
			Endpoint string `json:"endpoint"`
		}
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &types) != nil || len(types.Resources) == 0 {
		return nil
	}
	served := map[string]bool{}
	for _, t := range types.Resources {
		served["/"+strings.Trim(t.Endpoint, "/")] = true
	}
	if !served["/Users"] && !served["/Groups"] {
		return nil
	}
	return served
}

// need skips the fixture when the endpoint of a request is one of a resource
// type that is not served
func (r *fixtureRunner) need(path string) {
	r.t.Helper()
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if first == "Schemas" { // the documented answer has those of users and groups
		r.need("/Users")
		r.need("/Groups")
	}
	if endpoint := "/" + first; (endpoint == "/Users" || endpoint == "/Groups") && r.served != nil && !r.served[endpoint] {
		r.t.Skipf("needs %s, which /ResourceTypes does not list", endpoint)
	}
}

type clientFixture struct {
	Vendor        string            `json:"vendor"`
	Name          string            `json:"name"`
	Title         string            `json:"title"`
	SourceURL     string            `json:"source_url"`
	Preconditions []fixturePrecond  `json:"preconditions"`
	Steps         []fixtureStep     `json:"steps"`
	ClientMode    string            `json:"client_mode"`
	Notes         []string          `json:"notes"`
	Extra         map[string]any    `json:"-"`
	Captured      map[string]string `json:"-"`
}

type fixturePrecond struct {
	As          string `json:"as"`
	FromFixture string `json:"from_fixture"`
	Note        string `json:"note"`
}

type fixtureStep struct {
	Name    string            `json:"name"`
	Request fixtureRequest    `json:"request"`
	Expect  fixtureExpect     `json:"expect"`
	Capture map[string]string `json:"capture"`
}

type fixtureRequest struct {
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	Query    map[string]string `json:"query"`
	RawQuery string            `json:"raw_query"`
	Headers  map[string]string `json:"headers"`
	Body     any               `json:"body"`
	Auth     string            `json:"auth"`
}

type fixtureExpect struct {
	Status             int                `json:"status"`
	StatusAnyOf        []int              `json:"status_any_of"`
	Assertions         []fixtureAssertion `json:"assertions"`
	AssertionsAfterGet []fixtureAssertion `json:"assertions_after_get"`
}

type fixtureAssertion struct {
	Path  string `json:"path"`
	Op    string `json:"op"`
	Value any    `json:"value"`
}

// KnownClientFailures returns the fixtures the gateway does not pass yet,
// each with the reason. RunClientFixtures logs them instead of failing.
func KnownClientFailures() map[string]string {
	return maps.Clone(knownClientFailures)
}

// v1.4 listed two known failures. The first, the custom schema extension
// of Entra ID, passes in v2: extension data is kept.
var knownClientFailures = map[string]string{
	"onelogin/group-membership-patch-scim11.json": "SCIM 1.1 is not supported; the fixture is a sample of OneLogin's older dialect",
}

// skippedClientFixtures cannot be replayed from their requests alone
var skippedClientFixtures = map[string]string{}

// fixtureSeeds are the variables a fixture's source defines outside its
// requests, such as the Okta test suite's initial script
var fixtureSeeds = map[string]map[string]string{
	"onelogin/connection-check-and-user-lookup.json": {
		"userName": "onelogin.user@example.com",
	},
}

type fixtureRunner struct {
	t      *testing.T
	h      http.Handler
	prefix string
	served map[string]bool // see servedEndpoints
	title  string
}

// run replays a fixture and returns its failures; vars receives what the
// fixture captures, so that another fixture can use it as a precondition
func (r *fixtureRunner) run(name string, vars map[string]string) []string {
	data, err := fs.ReadFile(clientFixtures, path.Join("clients", name))
	if err != nil {
		return []string{err.Error()}
	}
	var fx clientFixture
	if err := json.Unmarshal(data, &fx); err != nil {
		return []string{fmt.Sprintf("%s: %v", name, err)}
	}
	if r.title == "" {
		r.title = fx.Title + " (" + fx.SourceURL + ")"
	}
	for k, v := range fixtureSeeds[name] {
		vars[k] = v
	}

	for _, step := range fx.Steps {
		r.need(step.Request.Path)
	}

	var failures []string
	for _, pre := range fx.Preconditions {
		if pre.FromFixture != "" {
			sub := map[string]string{}
			if f := r.run(pre.FromFixture, sub); len(f) > 0 {
				return append(failures, fmt.Sprintf("precondition %s failed: %s", pre.FromFixture, strings.Join(f, "; ")))
			}
			if pre.As != "" {
				vars[pre.As] = sub[pre.As]
			}
			continue
		}
		if pre.As != "" {
			vars[pre.As] = r.setUp(pre.As)
		}
	}
	r.setUpNotes(name, vars)

	for i, step := range fx.Steps {
		if step.Request.Auth != "" {
			continue // the gateway under test has no authentication
		}
		r.beforeStep(name, vars)
		failures = append(failures, r.step(fmt.Sprintf("step %d %q", i+1, step.Name), step, vars)...)
	}
	return failures
}

// setUp creates what a precondition without a fixture describes
func (r *fixtureRunner) setUp(as string) string {
	switch {
	case as == "attributePath":
		return "displayName"
	case strings.Contains(strings.ToLower(as), "group"):
		return r.create("/Groups", map[string]any{"displayName": "group " + as})
	default:
		return r.create("/Users", map[string]any{"userName": as + "@example.com", "displayName": "Display " + as})
	}
}

// setUpNotes creates what a fixture's preconditions describe only in words
func (r *fixtureRunner) setUpNotes(name string, vars map[string]string) {
	switch name {
	case "microsoft-entra/validation-template-pagination.json":
		for i := range 11 {
			r.create("/Users", map[string]any{"userName": fmt.Sprintf("page%02d@example.com", i)})
		}
	case "okta/user-create-conflict-409.json":
		if f := r.run("okta/user-lookup-then-create.json", map[string]string{}); len(f) > 0 {
			r.t.Fatalf("set-up okta/user-lookup-then-create.json: %s", strings.Join(f, "; "))
		}
	case "microsoft-entra/group-members-remove.json":
		vars["userId"] = r.create("/Users", map[string]any{"userName": "member@example.com"})
		vars["groupId"] = "" // beforeStep makes the group
	case "onelogin/group-membership-patch-scim11.json":
		vars["groupId"] = r.create("/Groups", map[string]any{"displayName": "onelogin group"})
	}
	if name == "okta/group-rename-patch.json" {
		// The precondition creates the group with the name the PATCH sets;
		// start from another, so that the PATCH has to work to pass. The
		// set-up uses only POST and DELETE, not the PATCH under test.
		r.do("DELETE", "/Groups/"+vars["groupId"], "", nil, nil)
		vars["groupId"] = r.create("/Groups", map[string]any{"displayName": "before the rename"})
	}
}

// beforeStep restores what a fixture's preconditions say holds before each
// step
func (r *fixtureRunner) beforeStep(name string, vars map[string]string) {
	if name == "microsoft-entra/group-members-remove.json" {
		// "the user is a member of the group before each step": a new group
		// with the member, made with POST and DELETE only, not with the
		// PATCH under test
		if vars["groupId"] != "" {
			r.do("DELETE", "/Groups/"+vars["groupId"], "", nil, nil)
		}
		vars["groupId"] = r.create("/Groups", map[string]any{
			"displayName": "members-remove",
			"members":     []any{map[string]any{"value": vars["userId"]}},
		})
	}
}

func (r *fixtureRunner) create(endpoint string, body map[string]any) string {
	r.need(endpoint)
	rec := r.do("POST", endpoint, "", body, nil)
	var created map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	id, _ := created["id"].(string)
	if rec.Code != http.StatusCreated || id == "" {
		r.t.Fatalf("set-up POST %s: %d %s", endpoint, rec.Code, rec.Body.String())
	}
	return id
}

func (r *fixtureRunner) step(label string, step fixtureStep, vars map[string]string) []string {
	req := step.Request
	query := substitute(req.RawQuery, vars)
	if query == "" && len(req.Query) > 0 {
		values := url.Values{}
		for k, v := range req.Query {
			values.Set(k, substitute(v, vars))
		}
		query = values.Encode()
	}
	rec := r.do(req.Method, substitute(req.Path, vars), query, substituteAny(req.Body, vars), req.Headers)

	var failures []string
	fail := func(format string, args ...any) {
		failures = append(failures, label+": "+fmt.Sprintf(format, args...))
	}

	want := step.Expect.StatusAnyOf
	if step.Expect.Status != 0 {
		want = append(want, step.Expect.Status)
	}
	if len(want) > 0 && !containsInt(want, rec.Code) {
		fail("%s %s: status %d, want %v: %s", req.Method, req.Path, rec.Code, want, truncate(rec.Body.String()))
		return failures
	}

	var body any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	for _, a := range step.Expect.Assertions {
		if msg := checkAssertion(body, a, vars); msg != "" {
			fail("%s", msg)
		}
	}
	// A deleted resource is gone (RFC 7644 section 3.6): its GET is 404
	if strings.EqualFold(req.Method, "DELETE") && rec.Code >= 200 && rec.Code < 300 {
		if get := r.do("GET", substitute(req.Path, vars), "", nil, nil); get.Code != http.StatusNotFound {
			fail("GET after DELETE %s: status %d, want 404", req.Path, get.Code)
		}
	}
	if len(step.Expect.AssertionsAfterGet) > 0 {
		get := r.do("GET", substitute(req.Path, vars), "", nil, nil)
		var after any
		_ = json.Unmarshal(get.Body.Bytes(), &after)
		for _, a := range step.Expect.AssertionsAfterGet {
			if msg := checkAssertion(after, a, vars); msg != "" {
				fail("after GET: %s", msg)
			}
		}
	}
	for name, path := range step.Capture {
		if v, ok := lookup(body, path); ok {
			vars[name] = fmt.Sprint(v)
		} else {
			fail("capture %s: %s not in the response", name, path)
		}
	}
	return failures
}

func (r *fixtureRunner) do(method, path, query string, body any, headers map[string]string) *httptest.ResponseRecorder {
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		data, _ := json.Marshal(body)
		reader = bytes.NewReader(data)
	}
	target := r.prefix + path
	if query != "" {
		target += "?" + query
	}
	req := httptest.NewRequest(method, target, reader)
	for k, v := range headers {
		if !strings.EqualFold(k, "Authorization") {
			req.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	return rec
}

var variablePattern = regexp.MustCompile(`\{\{(\w+)\}\}`)

func substitute(s string, vars map[string]string) string {
	return variablePattern.ReplaceAllStringFunc(s, func(m string) string {
		if v, ok := vars[m[2:len(m)-2]]; ok {
			return v
		}
		return m
	})
}

func substituteAny(v any, vars map[string]string) any {
	switch x := v.(type) {
	case string:
		return substitute(x, vars)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = substituteAny(e, vars)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[substitute(k, vars)] = substituteAny(e, vars)
		}
		return out
	}
	return v
}

// checkAssertion returns a failure message, or "" when the assertion holds
func checkAssertion(body any, a fixtureAssertion, vars map[string]string) string {
	path := substitute(a.Path, vars)
	want := substituteAny(a.Value, vars)
	got, found := lookup(body, path)
	describe := func() string {
		return fmt.Sprintf("%s %s %v: got %s", path, a.Op, want, truncate(jsonString(got, found)))
	}

	switch a.Op {
	case "equals":
		if !found || !jsonEqual(got, want) {
			return describe()
		}
	case "nonEmpty":
		if isEmpty(got, found) {
			return describe()
		}
	case "absent":
		if found && got != nil {
			return describe()
		}
	case "absentOrEmpty":
		if !isEmpty(got, found) {
			return describe()
		}
	case "isNumber":
		if _, ok := got.(float64); !ok {
			return describe()
		}
	case "length", "maxLength":
		list, ok := got.([]any)
		n, _ := want.(float64)
		if !ok || (a.Op == "length" && float64(len(list)) != n) || (a.Op == "maxLength" && float64(len(list)) > n) {
			return describe()
		}
	case "hasValue":
		list, _ := got.([]any)
		for _, e := range list {
			if jsonEqual(e, want) {
				return ""
			}
			if m, ok := e.(map[string]any); ok && jsonEqual(m["value"], want) {
				return ""
			}
		}
		return describe()
	case "contains":
		if list, ok := got.([]any); ok {
			for _, e := range list {
				if jsonEqual(e, want) {
					return ""
				}
			}
			return describe()
		}
		s, _ := got.(string)
		w, _ := want.(string)
		if !strings.Contains(s, w) {
			return describe()
		}
	case "isArrayWhenTotalResultsAtLeast1":
		total, _ := lookup(body, "totalResults")
		if n, _ := total.(float64); n >= 1 {
			if _, ok := got.([]any); !ok {
				return describe()
			}
		}
	default:
		return fmt.Sprintf("%s: unknown assertion operator %q", path, a.Op)
	}
	return ""
}

var filterSegment = regexp.MustCompile(`^(\w*)\[(\w+) eq "([^"]*)"\]$`)
var indexSegment = regexp.MustCompile(`^(\w*)\[(\d+)\]$`)

// lookup follows a path such as Resources[0].emails[type eq "work"].value or
// <extension URN>.attribute through a decoded JSON value
func lookup(v any, path string) (any, bool) {
	for path != "" {
		obj, isObj := v.(map[string]any)
		// An extension URN is one key, although it holds dots
		if isObj && strings.HasPrefix(path, "urn:") {
			matched := false
			for key, inner := range obj {
				if path == key || strings.HasPrefix(path, key+".") {
					v, path, matched = inner, strings.TrimPrefix(strings.TrimPrefix(path, key), "."), true
					break
				}
			}
			if !matched {
				return nil, false
			}
			continue
		}
		segment, rest := splitSegment(path)
		path = rest
		if m := filterSegment.FindStringSubmatch(segment); m != nil {
			if m[1] != "" {
				if !isObj {
					return nil, false
				}
				v = obj[m[1]]
			}
			list, _ := v.([]any)
			found := false
			for _, e := range list {
				if em, ok := e.(map[string]any); ok && fmt.Sprint(em[m[2]]) == m[3] {
					v, found = e, true
					break
				}
			}
			if !found {
				return nil, false
			}
			continue
		}
		if m := indexSegment.FindStringSubmatch(segment); m != nil {
			if m[1] != "" {
				if !isObj {
					return nil, false
				}
				v = obj[m[1]]
			}
			list, _ := v.([]any)
			i, err := strconv.Atoi(m[2])
			if err != nil || i >= len(list) {
				return nil, false
			}
			v = list[i]
			continue
		}
		if !isObj {
			return nil, false
		}
		next, ok := obj[segment]
		if !ok {
			return nil, false
		}
		v = next
	}
	return v, true
}

// splitSegment splits the first segment off a path, at a dot outside brackets
// and quotes
func splitSegment(path string) (string, string) {
	inBracket, inQuote := false, false
	for i := 0; i < len(path); i++ {
		switch c := path[i]; {
		case inQuote:
			if c == '"' {
				inQuote = false
			}
		case c == '"':
			inQuote = true
		case c == '[':
			inBracket = true
		case c == ']':
			inBracket = false
		case c == '.' && !inBracket:
			return path[:i], path[i+1:]
		}
	}
	return path, ""
}

func isEmpty(v any, found bool) bool {
	if !found || v == nil {
		return true
	}
	switch x := v.(type) {
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

func jsonEqual(a, b any) bool {
	na, _ := json.Marshal(a)
	nb, _ := json.Marshal(b)
	var x, y any
	_ = json.Unmarshal(na, &x)
	_ = json.Unmarshal(nb, &y)
	return reflect.DeepEqual(x, y)
}

func jsonString(v any, found bool) string {
	if !found {
		return "<absent>"
	}
	data, _ := json.Marshal(v)
	return string(data)
}

func containsInt(list []int, n int) bool {
	for _, v := range list {
		if v == n {
			return true
		}
	}
	return false
}

func truncate(s string) string {
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}

// Package scimtest is the test kit for backend authors.
//
// [TestBackend] checks a backend against the store contract and runs the
// gateway's own write path over it. [RunClientFixtures] replays the request
// sequences that Microsoft Entra ID, Okta and OneLogin document against the
// endpoint you serve. A backend wants both.
//
// TestBackend reads what to check from the [scim.Backend] itself: no group checks
// when Groups is nil, member-store checks when Members is set, and only the
// attributes the backend's UserType and GroupType hold, so a backend that
// narrowed its schema is not asked for what it said it does not store.
//
// The kit is checked the way it checks others: a set of deliberately broken
// backends (a store that compares the version and then writes in two steps,
// one that returns the password, one that drops extensions, ...) must each
// be caught by a named check, and a test fails when one is not.
package scimtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/patch"
	"github.com/marcelom97/scimgateway/v2/internal/schema"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
)

// Option adjusts what TestBackend expects.
type Option func(*config)

type config struct {
	settle     func()
	password   func(userID, password string) bool
	noPassword bool
	noFilters  bool // only in the kit's own tests
}

// Settle makes the kit call wait before every List that has to see an earlier
// write, for a backend that lists from an index or a replica that lags. Only
// List may lag: a Get that does not see a write that is done breaks the
// contract, and there is no option for it.
func Settle(wait func()) Option { return func(c *config) { c.settle = wait } }

// VerifyPassword gives the kit a way to try a user's password, as a
// sign-in would. A store never returns a password, so only this shows that
// one is kept: that a Replace without a password leaves the stored one in
// place, and that a Replace with one sets it. A store that gets it wrong
// locks out every user the identity provider updates.
//
// A backend whose user type has a password needs this option or
// [WithoutPasswordCheck]; without either the kit fails.
func VerifyPassword(check func(userID, password string) bool) Option {
	return func(c *config) { c.password = check }
}

// WithoutPasswordCheck says, on purpose, that the test has no way to try a
// password, as with a directory that is not reachable for a sign-in. A
// backend that does not store passwords removes the attribute from its
// UserType instead, and then needs neither option.
func WithoutPasswordCheck() Option { return func(c *config) { c.noPassword = true } }

// Finding is one way a backend breaks the contract. The texts are for people
// and can change in any release: a test that expects a finding looks for
// one, not for its name.
type Finding struct {
	Check  string // "User/replace compares the version"
	Detail string
}

func (f Finding) String() string { return f.Check + ": " + f.Detail }

// TestBackend fails t for every way the backend breaks the contract.
// newBackend returns an empty backend each time it is called.
//
// It is about the backend alone. What identity providers send to a gateway
// over it is the subject of [RunClientFixtures].
func TestBackend(t *testing.T, newBackend func(t *testing.T) scim.Backend, opts ...Option) {
	t.Helper()
	if err := scim.CheckEncoding(); err != nil {
		t.Fatal(err)
	}
	for _, f := range Check(func() scim.Backend { return newBackend(t) }, opts...) {
		t.Errorf("%s", f)
	}
}

func newConfig(opts []Option) *config {
	c := &config{settle: func() {}}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Check returns the findings of the store checks. It is what TestBackend
// reports, without a testing.T, so that a test can assert that a broken
// backend is caught.
func Check(newBackend func() scim.Backend, opts ...Option) []Finding {
	c := newConfig(opts)
	b := newBackend()
	if _, err := scimgateway.NewHandler(b, auth.None(), scimgateway.Options{BaseURL: "https://scim.example.com"}); err != nil {
		return []Finding{{"the gateway serves the backend", err.Error()}}
	}
	var out []Finding
	if b.Users != nil {
		s := userSubject(b)
		if out = append(out, checkStore(c, s)...); stale(out) {
			return out
		}
		out = append(out, checkReads(c, userSubject(newBackend()))...)
		out = append(out, checkCollision(c, userSubject(newBackend()))...)
		out = append(out, checkSort(c, userSubject(newBackend()))...)
		out = append(out, checkFilters(c, userSubject(newBackend()))...)
		out = append(out, checkState(c, userSubject(newBackend()))...)
		out = append(out, checkNever(c, userSubject(newBackend()), nil)...)
		out = append(out, checkUsers(c, newBackend())...)
	}
	if b.Groups != nil {
		if out = append(out, checkStore(c, groupSubject(b))...); stale(out) {
			return out
		}
		out = append(out, checkReads(c, groupSubject(newBackend()))...)
		out = append(out, checkCollision(c, groupSubject(newBackend()))...)
		out = append(out, checkSort(c, groupSubject(newBackend()))...)
		out = append(out, checkFilters(c, groupSubject(newBackend()))...)
		out = append(out, checkState(c, groupSubject(newBackend()))...)
		n := newBackend()
		var members func(context.Context, string, *scim.Group) error
		if n.Members != nil {
			members = func(ctx context.Context, id string, g *scim.Group) error {
				attributes := *g
				attributes.Members = nil
				_, err := n.Members.ChangeMembers(ctx, id, scim.MemberChange{Attributes: &attributes})
				return err
			}
		}
		out = append(out, checkNever(c, groupSubject(n), members)...)
		out = append(out, checkGroups(c, newBackend())...)
		out = append(out, checkWritePath(c, newBackend())...)
	}
	if b.Members != nil {
		out = append(out, checkMembers(c, newBackend())...)
	}
	if b.Users != nil && b.Groups != nil {
		out = append(out, checkIDs(newBackend())...)
		out = append(out, checkDeletedMember(c, newBackend())...)
	}
	return out
}

// seesWrites is the check of a Get right after a write, and staleGet says why
// it matters
const (
	seesWrites = "a Get sees every write that is done"
	staleGet   = "the gateway decides from a Get whether a PATCH changes anything, so a stale one makes it answer 200 to a change that it did not make: read from where you write"
)

// stale reports that a Get did not see a write. The other checks read what
// they wrote, so what they would say about such a store is noise.
func stale(found []Finding) bool {
	return slices.ContainsFunc(found, func(f Finding) bool { return strings.HasSuffix(f.Check, "/"+seesWrites) })
}

// checkIDs looks for an id that a user and a group have both, as two tables
// with a sequence each give out.
func checkIDs(b scim.Backend) []Finding {
	ctx := context.Background()
	users, groups := userSubject(b), groupSubject(b)
	taken := people(ctx, b, 3)
	for n := range 3 {
		g, err := b.Groups.Create(ctx, groups.make(n+1), scim.CreateOptions{})
		if err != nil || g == nil {
			return nil // checkStore has reported it
		}
		if slices.Contains(taken, g.ID) {
			return []Finding{{"Group/an id is not the id of a user as well", fmt.Sprintf("a %s and a %s both have the id %q: RFC 7643, section 3.1 wants it unique among all resources, a member of a group is known by it alone, and a search over both finds two. Give one of them a prefix, such as g-1", users.typ.Name, groups.typ.Name, g.ID)}}
		}
	}
	return nil
}

// checkDeletedMember deletes a user who is in a group. The store may take
// the user out of the group or leave the member as it is. When the group
// reads differently afterwards, its version must differ too: a client that
// asks with the old one is told that nothing changed.
func checkDeletedMember(c *config, b scim.Backend) []Finding {
	ctx := context.Background()
	users, groups := userSubject(b), groupSubject(b)
	if !writable(groups.typ, "members") {
		return nil
	}
	u, err := b.Users.Create(ctx, users.make(1), scim.CreateOptions{})
	if err != nil || u == nil {
		return nil // checkStore has reported it
	}
	g := groups.make(1)
	g.Members = []scim.MemberRef{{Value: u.ID, Type: "User"}}
	created, err := b.Groups.Create(ctx, g, scim.CreateOptions{})
	if err != nil || created == nil {
		return nil
	}
	before, err := b.Groups.Get(ctx, created.ID, scim.GetOptions{})
	if err != nil || before == nil {
		return nil
	}
	if err := b.Users.Delete(ctx, u.ID, scim.DeleteOptions{}); err != nil {
		return []Finding{{"User/a user who is in a group can be deleted", fmt.Sprintf("Delete returned %v: no client takes a user out of the groups first", err)}}
	}
	after, err := b.Groups.Get(ctx, created.ID, scim.GetOptions{})
	if err != nil || after == nil {
		return []Finding{{"Group/a group outlives its members", fmt.Sprintf("Get of a group whose only member was deleted returned %v", err)}}
	}
	if len(before.Members) != len(after.Members) && groups.version(before) == groups.version(after) {
		return []Finding{{"Group/a group that loses a deleted user has a new version", fmt.Sprintf("the group had %d members and has %d after its member was deleted, and still the version %q", len(before.Members), len(after.Members), groups.version(after))}}
	}
	return nil
}

// subject is one store and the few things the kit must know about its type.
// A store under test may return nothing where it should not, so what reads a
// resource takes nil.
type subject[T inmem.Resource] struct {
	name    string
	store   scim.Store[T]
	typ     *scim.ResourceType
	codec   doc.Codec[T]
	make    func(n int) *T // a new resource with what the type requires; different n, different values
	full    func(n int) doc.Doc
	head    func(*T) (id string, meta *scim.Meta)
	label   func(*T) string    // a value the kit changes and reads back
	relabel func(*T, string)   // sets it
	text    string             // the attribute behind label, for filters
	unique  string             // the attribute that must be unique, or ""
	filter  func(n int) string // a filter that matches exactly make(n)
	link    func(ctx context.Context, d doc.Doc, n int)
	clash   func(r *T, with *T)
}

func (s subject[T]) version(r *T) string {
	if _, meta := s.head(r); meta != nil {
		return meta.Version
	}
	return ""
}

// linked gives a new state the manager or the members that the backend
// holds: it may have a foreign key there. Different n, other people.
func (s subject[T]) linked(ctx context.Context, d doc.Doc, n int) doc.Doc {
	s.link(ctx, d, n)
	return d
}

// person is the id of a user that the backend holds, made for this, or an
// invented one when it has no users. Different n, different people.
func person(ctx context.Context, b scim.Backend, n int) string {
	if b.Users != nil {
		if u, err := b.Users.Create(ctx, userSubject(b).make(n), scim.CreateOptions{}); err == nil && u != nil && u.ID != "" {
			return u.ID
		}
	}
	return fmt.Sprintf("kit-m%d", n)
}

func people(ctx context.Context, b scim.Backend, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = person(ctx, b, i+1)
	}
	return out
}

// ids are the ids of resources, in order
func (s subject[T]) ids(list []*T) []string {
	out := make([]string, len(list))
	for i, r := range list {
		out[i], _ = s.head(r)
	}
	return out
}

// size is a page size the store may be asked for: the gateway never asks
// for more than Capabilities.MaxCount
func (s subject[T]) size(n int) int { return pageSize(s.store, n) }

func pageSize[T any](s scim.Store[T], n int) int {
	if most := s.Capabilities().MaxCount; most > 0 {
		return min(n, most)
	}
	return n
}

// read returns every resource the store lists, page by page, and the total
// it reports
func (s subject[T]) read(ctx context.Context) (list []*T, total int, err error) {
	for {
		page, err := s.store.List(ctx, scim.Query{StartIndex: len(list) + 1, Count: s.size(100)})
		list, total = append(list, page.Resources...), page.Total
		if err != nil || len(page.Resources) == 0 || len(list) >= total {
			return list, total, err
		}
	}
}

// full is a resource with a value for every attribute the type lets a
// client write, those of the registered extensions included, and an
// extension nobody registered unless the type drops such data. Different n,
// different values: a store may have a unique index on any of them.
func full(t *scim.ResourceType, n int) doc.Doc {
	d := doc.Doc{}
	for _, a := range append(t.Common(), t.Schema.Attributes...) {
		if v := sample(a, a.Name, n); v != nil && a.Name != "schemas" {
			d[a.Name] = v
		}
	}
	for _, e := range t.Extensions {
		inside := map[string]any{}
		for _, a := range e.Schema.Attributes {
			if v := sample(a, a.Name, n); v != nil {
				inside[a.Name] = v
			}
		}
		if len(inside) > 0 {
			d[e.Schema.ID] = inside
		}
	}
	if !t.DropUnregistered {
		d["urn:scimtest:params:scim:schemas:extension:kit:2.0:"+t.Name] = json.RawMessage(`{"badge":9007199254740993}`)
	}
	return d
}

// samples are values of a form a store may check. %d is the number of the
// resource.
var samples = map[string]string{
	"userName": "kit.full%d@example.com", "emails.value": "kit.full%d@example.com", "phoneNumbers.value": "+30 210 00000%02d",
	"password":   "Kit-Secret-%d-aB", // long, and of every kind, for a store with a password policy
	"profileUrl": "https://example.com/kit/%d", "photos.value": "https://example.com/kit/%d.jpg",
	"locale": "en-US", "preferredLanguage": "en", "timezone": "Europe/Athens", "addresses.country": "GR",
	// A certificate for the name "kit", made for this; its key was never kept
	"x509Certificates.value": "MIIBETCBxKADAgECAhQ83zPoaoH0XoeE1OcWEKGGxbSG9zAFBgMrZXAwDjEMMAoGA1UEAwwDa2l0MCAXDTI2MTIyMzE5NDgyNloYDzIxMjYxMTI5MTk0ODI2WjAOMQwwCgYDVQQDDANraXQwKjAFBgMrZXADIQAqWGe9EYl7bNY7KDerxtoRSekaUtFUbFnTyq1+cnARSqMyMDAwHQYDVR0OBBYEFFDd3fpEOIrXgh9nnlEYSt/ZHHqFMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EA9CLuO5fEMNshaoD/FIKlhIDNaSDidpShC7u6fEFNhPIeFSUmbMmhZbXkfiUuUrX7LTAX2FLF05Dyyx/bLu/tDA==",
}

func sample(a *scim.Attribute, path string, n int) any {
	var v any
	switch {
	case a.Mutability == scim.ReadOnly || a.Name == "$ref": // the gateway's
		return nil
	case a.Type == scim.Complex:
		object := map[string]any{}
		for _, s := range a.SubAttributes {
			if inside := sample(s, path+"."+s.Name, n); inside != nil {
				object[s.Name] = inside
			}
		}
		if len(object) == 0 {
			return nil
		}
		v = object
	case a.Type == scim.Boolean:
		v = path != "active"
	case a.Type == scim.Integer:
		v = int64(n)
	case a.Type == scim.Decimal:
		v = json.Number(fmt.Sprintf("%d.5", n))
	case a.Type == scim.DateTime:
		v = fmt.Sprintf("2024-01-02T03:04:%02dZ", n)
	case samples[path] != "":
		if v = samples[path]; strings.Contains(samples[path], "%") {
			v = fmt.Sprintf(samples[path], n)
		}
	case a.Type == scim.Binary:
		v = "a2l0"
	case len(a.CanonicalValues) > 0:
		v = a.CanonicalValues[0]
	case a.Type == scim.Reference:
		v = fmt.Sprintf("https://example.com/kit/%d", n)
	default:
		v = fmt.Sprintf("kit %s %d", path, n)
	}
	if a.MultiValued {
		return []any{v}
	}
	return v
}

// required reports whether the type requires an attribute, or an extension
// by its URN
func required(t *scim.ResourceType, key string) bool {
	if strings.HasPrefix(key, "urn:") {
		return slices.ContainsFunc(t.Extensions, func(e scim.SchemaExtension) bool { return e.Required && strings.EqualFold(e.Schema.ID, key) })
	}
	row, _, ok := t.Lookup("", key, "")
	return ok && row.Required
}

// optional reports whether a client may leave an attribute or extension
// out of a new state, so that a store no longer returns it
func optional(t *scim.ResourceType, key string) bool {
	if strings.HasPrefix(key, "urn:") {
		return !required(t, key)
	}
	row, _, ok := t.Lookup("", key, "")
	// A store may have a default for active, where no value means true
	return ok && !row.Required && row.Mutability == scim.ReadWrite && key != "active"
}

// minimal is full with only what the type requires
func minimal(t *scim.ResourceType, n int) doc.Doc {
	d := full(t, n)
	for key := range d {
		if !required(t, key) {
			delete(d, key)
		}
	}
	return d
}

// userLabels are the optional string attributes of a user the kit can
// write, in order of preference. It uses the first one the backend's type
// holds as read-write, so a backend that removed displayName is not asked
// for it.
var userLabels = []struct {
	name string
	get  func(*scim.User) *string
}{
	{"displayName", func(u *scim.User) *string { return &u.DisplayName }},
	{"nickName", func(u *scim.User) *string { return &u.NickName }},
	{"title", func(u *scim.User) *string { return &u.Title }},
	{"userType", func(u *scim.User) *string { return &u.UserType }},
	{"externalId", func(u *scim.User) *string { return &u.ExternalID }},
	{"userName", func(u *scim.User) *string { return &u.UserName }},
}

func writable(t *scim.ResourceType, name string) bool {
	row, _, ok := t.Lookup("", name, "")
	return ok && row.Mutability == scim.ReadWrite
}

func userSubject(b scim.Backend) subject[scim.User] {
	typ := b.UserType
	if typ == nil {
		typ = scim.UserType()
	}
	field := userLabels[len(userLabels)-1]
	for _, candidate := range userLabels {
		if writable(typ, candidate.name) {
			field = candidate
			break
		}
	}
	return subject[scim.User]{
		name: "User", store: b.Users, typ: typ, codec: doc.Users, text: field.name, unique: "userName",
		full: func(n int) doc.Doc { return full(typ, n) },
		make: func(n int) *scim.User {
			u, _ := doc.Users.To(minimal(typ, n))
			u.UserName = fmt.Sprintf("kit.user%d@example.com", n)
			if field.name != "userName" {
				*field.get(u) = fmt.Sprintf("Kit User %d", n)
			}
			return u
		},
		head: func(u *scim.User) (string, *scim.Meta) {
			if u == nil {
				return "", nil
			}
			return u.ID, u.Meta
		},
		label: func(u *scim.User) string {
			if u == nil {
				return ""
			}
			return *field.get(u)
		},
		relabel: func(u *scim.User, v string) { *field.get(u) = v },
		filter:  func(n int) string { return fmt.Sprintf(`userName eq "KIT.USER%d@example.com"`, n) }, // userName compares without case
		clash:   func(u, with *scim.User) { u.UserName = with.UserName },
		link: func(ctx context.Context, d doc.Doc, n int) {
			enterprise, _ := d[scim.SchemaEnterpriseUser].(map[string]any)
			if manager, ok := enterprise["manager"].(map[string]any); ok {
				manager["value"] = person(ctx, b, n)
			}
		},
	}
}

func groupSubject(b scim.Backend) subject[scim.Group] {
	typ := b.GroupType
	if typ == nil {
		typ = scim.GroupType()
	}
	known := map[int]string{}
	member := func(ctx context.Context, n int) map[string]any {
		if known[n] == "" {
			known[n] = person(ctx, b, n)
		}
		return map[string]any{"value": known[n]}
	}
	fullGroup := func(n int) doc.Doc {
		d := full(typ, n)
		if d["members"] != nil {
			d["members"] = []any{map[string]any{"value": fmt.Sprintf("kit-m%d", n)}, map[string]any{"value": fmt.Sprintf("kit-m%d", n+1)}}
		}
		return d
	}
	s := subject[scim.Group]{
		name: "Group", store: b.Groups, typ: typ, codec: doc.Groups, text: "displayName", full: fullGroup,
		make: func(n int) *scim.Group {
			g, _ := doc.Groups.To(minimal(typ, n))
			g.DisplayName = fmt.Sprintf("Kit Group %d", n)
			return g
		},
		head: func(g *scim.Group) (string, *scim.Meta) {
			if g == nil {
				return "", nil
			}
			return g.ID, g.Meta
		},
		label: func(g *scim.Group) string {
			if g == nil {
				return ""
			}
			return g.DisplayName
		},
		relabel: func(g *scim.Group, v string) { g.DisplayName = v },
		filter:  func(n int) string { return fmt.Sprintf(`displayName eq "Kit Group %d"`, n) },
		link: func(ctx context.Context, d doc.Doc, n int) {
			if d["members"] != nil { // two that follow each other share a member
				d["members"] = []any{member(ctx, n), member(ctx, n+1)}
			}
		},
	}
	if writable(typ, "externalId") {
		plain := s.make
		s.text = "externalId"
		s.make = func(n int) *scim.Group {
			g := plain(n)
			g.ExternalID = fmt.Sprintf("kit-%d", n)
			return g
		}
		s.label = func(g *scim.Group) string {
			if g == nil {
				return ""
			}
			return g.ExternalID
		}
		s.relabel = func(g *scim.Group, v string) { g.ExternalID = v }
	}
	return s
}

func checkStore[T inmem.Resource](c *config, s subject[T]) (out []Finding) {
	ctx := context.Background()
	fail := func(check, format string, args ...any) {
		out = append(out, Finding{s.name + "/" + check, fmt.Sprintf(format, args...)})
	}
	version := s.version

	// A missing resource is ErrNotFound, never a nil resource
	if r, err := s.store.Get(ctx, "kit-no-such-id", scim.GetOptions{}); !errors.Is(err, scim.ErrNotFound) {
		fail("a missing resource is ErrNotFound", "Get returned (%v, %v)", r != nil, err)
	}
	if err := s.store.Delete(ctx, "kit-no-such-id", scim.DeleteOptions{}); !errors.Is(err, scim.ErrNotFound) {
		fail("a missing resource is ErrNotFound", "Delete returned %v", err)
	}
	if _, err := s.store.Replace(ctx, "kit-no-such-id", s.make(0), scim.ReplaceOptions{}); !errors.Is(err, scim.ErrNotFound) {
		fail("a missing resource is ErrNotFound", "Replace returned %v", err)
	}

	// Create returns the resource as stored
	created, err := s.store.Create(ctx, s.make(1), scim.CreateOptions{})
	if err != nil || created == nil {
		fail("create", "Create returned (%v, %v)", created != nil, err)
		return out
	}
	id, meta := s.head(created)
	if id == "" || meta == nil || meta.Created == nil || meta.LastModified == nil || meta.Version == "" {
		if meta == nil {
			meta = &scim.Meta{}
		}
		var none []string
		for name, set := range map[string]bool{"id": id != "", "meta.created": meta.Created != nil, "meta.lastModified": meta.LastModified != nil, "meta.version": meta.Version != ""} {
			if !set {
				none = append(none, name)
			}
		}
		slices.Sort(none)
		fail("create sets id and meta", "what Create returned has no %s", strings.Join(none, ", no "))
		return out
	}
	if strings.ContainsAny(meta.Version, "\", ") {
		fail("a version can be an ETag", "meta.version %q holds a quote, a comma or a space; strip the W/ and the quotes of an upstream ETag", meta.Version)
	}
	if s.label(created) != s.label(s.make(1)) {
		fail("create returns what it stored", "%s is %q, want %q", s.text, s.label(created), s.label(s.make(1)))
	}

	// A store returns copies: changing what it returned changes nothing
	got, err := s.store.Get(ctx, id, scim.GetOptions{})
	if errors.Is(err, scim.ErrNotFound) {
		fail(seesWrites, "a Get right after Create returned %v; %s", err, staleGet)
		return out
	}
	if err != nil || got == nil {
		fail("get", "Get after Create: (%v, %v)", got != nil, err)
		return out
	}
	s.relabel(got, "changed by the caller")
	again, _ := s.store.Get(ctx, id, scim.GetOptions{})
	if again == nil || s.label(again) == "changed by the caller" {
		fail("a store returns copies", "a change to a returned resource reached the store")
	}

	// The version is stable between reads and does not depend on the projection
	if v := version(again); v != meta.Version {
		fail("the version is stable", "two reads of an unchanged resource: %q then %q", meta.Version, v)
	}
	if partial, err := s.store.Get(ctx, id, scim.GetOptions{Attributes: scim.Only("id")}); err != nil || version(partial) != meta.Version {
		fail("the version does not depend on the projection", "Get(Only id): version %q, want %q (%v)", version(partial), meta.Version, err)
	}

	// Replace compares the expected version. Two writers read the same
	// version; the second must lose, and its write must leave no trace.
	// Each call gets a value of its own: what a store is handed is its to
	// change.
	labelled := func(label string) *T {
		r := s.make(1)
		s.relabel(r, label)
		return r
	}
	replaced, err := s.store.Replace(ctx, id, labelled("kit first writer"), scim.ReplaceOptions{ExpectedVersion: meta.Version})
	if err != nil || replaced == nil {
		fail("replace", "Replace with the current version: %v", err)
		return out
	}
	if _, m := s.head(replaced); m == nil || m.Created == nil || !m.Created.Equal(*meta.Created) {
		fail("replace keeps meta.created", "created changed")
	}
	if version(replaced) == "" || version(replaced) == meta.Version {
		fail("a write changes the version", "version %q before, %q after", meta.Version, version(replaced))
	}
	if now, err := s.store.Get(ctx, id, scim.GetOptions{}); err != nil || now == nil {
		fail("get", "Get after Replace: (%v, %v)", now != nil, err)
		return out
	} else if s.label(now) != "kit first writer" {
		fail(seesWrites, "Replace returned version %q with %s %q; a Get right after it returned version %q with %q; %s", version(replaced), s.text, "kit first writer", version(now), s.label(now), staleGet)
		return out
	} else if version(now) != version(replaced) {
		fail("the version is stable", "Replace returned version %q; a Get right after it returned %q for the same state", version(replaced), version(now))
		return out
	}
	if _, err := s.store.Replace(ctx, id, labelled("kit second writer"), scim.ReplaceOptions{ExpectedVersion: meta.Version}); !errors.Is(err, scim.ErrVersionMismatch) {
		fail("replace compares the version", "a Replace with a stale version returned %v; a PATCH applied by the gateway would lose updates", err)
	}
	if now, _ := s.store.Get(ctx, id, scim.GetOptions{}); now == nil || s.label(now) != "kit first writer" || version(now) != version(replaced) {
		fail("a refused write has no effect", "after a Replace with a stale version the resource is %q at version %q, want %q at %q", s.label(now), version(now), "kit first writer", version(replaced))
	}
	if err := s.store.Delete(ctx, id, scim.DeleteOptions{ExpectedVersion: meta.Version}); !errors.Is(err, scim.ErrVersionMismatch) {
		fail("delete compares the version", "a Delete with a stale version returned %v", err)
	}
	for _, foreign := range foreignVersions {
		_, err := s.store.Replace(ctx, id, labelled("kit foreign writer"), scim.ReplaceOptions{ExpectedVersion: foreign})
		if !errors.Is(err, scim.ErrVersionMismatch) {
			fail("an expected version can be any text", "a Replace that expects version %q returned %v; a client can write any ETag into If-Match", foreign, err)
		}
		if err := s.store.Delete(ctx, id, scim.DeleteOptions{ExpectedVersion: foreign}); !errors.Is(err, scim.ErrVersionMismatch) {
			fail("an expected version can be any text", "a Delete that expects version %q returned %v; a client can write any ETag into If-Match", foreign, err)
		}
	}

	// Uniqueness, on create and on a rename
	if s.unique != "" {
		duplicate := s.make(1)
		s.clash(duplicate, labelled("kit first writer")) // the value the stored resource has now
		if _, err := s.store.Create(ctx, duplicate, scim.CreateOptions{}); !errors.Is(err, scim.ErrUniqueness) {
			fail(s.unique+" is unique", "a second Create returned %v", err)
		}
		other, err := s.store.Create(ctx, s.make(2), scim.CreateOptions{})
		if err != nil || other == nil {
			fail("create", "Create returned (%v, %v)", other != nil, err)
			return out
		}
		otherID, _ := s.head(other)
		s.clash(other, labelled("kit first writer"))
		// A store may refuse to change the value at all, for a reason of its own
		if _, err := s.store.Replace(ctx, otherID, other, scim.ReplaceOptions{}); writable(s.typ, s.unique) && (err == nil || scimerr.Classify(err).Status/100 != 4) {
			fail(s.unique+" is unique", "a Replace that takes another resource's value returned %v", err)
		}
		_ = s.store.Delete(ctx, otherID, scim.DeleteOptions{})
	}

	// Lists: exact pages, an exact total, an exact filter
	for n := 3; n <= 6; n++ {
		if _, err := s.store.Create(ctx, s.make(n), scim.CreateOptions{}); err != nil {
			fail("create", "Create %d: %v", n, err)
		}
	}
	c.settle()
	all, total, err := s.read(ctx)
	if err != nil || total != 5 || len(all) != 5 {
		fail("list returns every resource", "5 resources stored; List returned %d with total %d (%v)", len(all), total, err)
	}
	// Without an order of its own a query may come back in any order, and
	// often does not: ask a few times
	for range 5 {
		repeated, _, err := s.read(ctx)
		if err != nil || !slices.Equal(s.ids(repeated), s.ids(all)) {
			fail("the order is the same on every call", "two calls of List with one query returned %v and %v (%v); a client that reads page after page then misses resources", s.ids(all), s.ids(repeated), err)
			break
		}
	}
	seen, perPage := map[string]bool{}, s.size(2)
	for start := 1; start <= 5; start += perPage {
		page, err := s.store.List(ctx, scim.Query{StartIndex: start, Count: perPage})
		if err != nil || page.Total != 5 || len(page.Resources) != min(perPage, 6-start) {
			fail("list pages exactly", "startIndex %d count %d: %d resources, total %d (%v)", start, perPage, len(page.Resources), page.Total, err)
		}
		for _, r := range page.Resources {
			rid, _ := s.head(r)
			if seen[rid] {
				fail("pages do not overlap", "%s is on two pages", rid)
			}
			seen[rid] = true
		}
	}
	if len(seen) != 5 {
		fail("pages cover the list", "the pages of %d hold %d of 5 resources", perPage, len(seen))
	}
	if page, err := s.store.List(ctx, scim.Query{StartIndex: 1, Count: 0}); err != nil || page.Total != 5 || len(page.Resources) != 0 {
		fail("count 0 returns the total alone", "%d resources, total %d (%v)", len(page.Resources), page.Total, err)
	}
	// Every filter is answered exactly or refused, never with a superset.
	// The expected answer is the gateway's own engine over the full list.
	if len(all) == 5 {
		filters := []string{
			s.filter(4),
			s.text + ` eq "kit-no-such-value"`,
			s.text + ` co "5" or id eq "kit-no-such-id"`,
			`not (` + s.text + ` sw "Kit")`,
			`meta.created gt "2000-01-01T00:00:00Z"`,
		}
		for _, text := range filters {
			f, err := scim.ParseFilter(text, scim.ParseOptions{Type: s.typ})
			if err != nil {
				fail("list", "the kit's own filter %q: %v", text, err)
				continue
			}
			q := scim.Query{Filter: f, StartIndex: 1, Count: s.size(100)}
			want, _ := inmem.List(all, q)
			page, err := s.store.List(ctx, q)
			if errors.Is(err, scim.ErrInvalidFilter) {
				continue // refusing a filter is allowed
			}
			if err != nil || page.Total != want.Total || len(page.Resources) != len(want.Resources) {
				fail("a filter is answered exactly or refused", "%s: %d resources, total %d, want %d (%v)", text, len(page.Resources), page.Total, want.Total, err)
			}
		}
	}

	// Delete, of a resource that was just read: a cache may have it
	_, _ = s.store.Get(ctx, id, scim.GetOptions{})
	if err := s.store.Delete(ctx, id, scim.DeleteOptions{ExpectedVersion: version(replaced)}); err != nil {
		fail("delete", "Delete with the current version: %v", err)
	}
	if _, err := s.store.Get(ctx, id, scim.GetOptions{}); !errors.Is(err, scim.ErrNotFound) {
		fail("a deleted resource is gone", "Get returned %v", err)
	}
	return out
}

// checkSort checks the order of a store that declares Capabilities.Sort,
// in both directions and across pages. The expected order is the gateway's
// own engine over the full list. A store that declares Sort and returns its
// default order looks right to everyone but the client.
func checkSort[T inmem.Resource](c *config, s subject[T]) (out []Finding) {
	if !s.store.Capabilities().Sort {
		return nil
	}
	ctx := context.Background()
	fail := func(format string, args ...any) {
		out = append(out, Finding{s.name + "/a declared sort is honoured", fmt.Sprintf(format, args...)})
	}
	row, _, ok := s.typ.Lookup("", s.text, "")
	path, err := scim.ParsePath(s.text, scim.ParseOptions{Type: s.typ})
	if !ok || err != nil {
		fail("the kit's own sort by %s: %v", s.text, err)
		return out
	}
	// Created in an order that is neither direction. "b" and "C" change
	// places when case counts, and the last has no value.
	labels := []string{"kit b", "Kit C", "Kit A", ""}
	if row.Required {
		labels = labels[:3]
	}
	for i, label := range labels {
		r := s.make(i + 1)
		s.relabel(r, label)
		if _, err := s.store.Create(ctx, r, scim.CreateOptions{}); err != nil {
			return []Finding{{s.name + "/create", fmt.Sprintf("%s %q: %v", s.text, label, err)}}
		}
	}
	c.settle()
	const perPage = 2
	read := func(by *scim.Sort) (list []*T, err error) {
		for len(list) < len(labels) {
			page, err := s.store.List(ctx, scim.Query{Sort: by, StartIndex: len(list) + 1, Count: s.size(perPage)})
			if err != nil || len(page.Resources) == 0 {
				return list, err
			}
			list = append(list, page.Resources...)
		}
		return list, nil
	}
	all, err := read(nil)
	if err != nil || len(all) != len(labels) {
		return []Finding{{s.name + "/list returns every resource", fmt.Sprintf("%d resources stored, the pages hold %d (%v)", len(labels), len(all), err)}}
	}
	values := func(list []*T) []string {
		out := make([]string, len(list))
		for i, r := range list {
			out[i] = s.label(r)
		}
		return out
	}
	for _, descending := range []bool{false, true} {
		by := &scim.Sort{By: path.AttrPath, Descending: descending}
		want, _ := inmem.List(all, scim.Query{Sort: by, StartIndex: 1, Count: len(all)})
		got, err := read(by)
		if errors.Is(err, scim.ErrInvalidValue) {
			continue // refusing an attribute is allowed
		}
		if err != nil || !slices.Equal(s.ids(got), s.ids(want.Resources)) {
			fail("sortBy %s, descending %v: %q, want %q (%v); the bound path says CaseExact=%v, and a resource without a value comes last ascending and first descending", s.text, descending, values(got), values(want.Resources), err, row.CaseExact)
		}
	}
	return out
}

// lack is an attribute or extension that a read does not return as given
type lack struct{ kind, key, want string }

// inShort is a value as JSON, cut when it is long
func inShort(v any) string {
	if v == nil {
		return "nothing"
	}
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	if text := []rune(string(data)); len(text) > 200 {
		return string(text[:200]) + "..."
	}
	return string(data)
}

// missing compares what a read returned with what was given to the store.
// It names the attributes and extensions that are not the same.
func missing(want, have doc.Doc) (out []lack) {
	for key, v := range want {
		switch {
		case key == "id" || key == "meta" || key == "schemas":
		case key == "members": // a set: the store decides the order, and may know more of a member
			if !slices.Equal(memberIDs(v), memberIDs(have[key])) {
				out = append(out, lack{"attribute", key, inShort(v)})
			}
		case same(v, have[key]):
		case strings.HasPrefix(key, "urn:"):
			out = append(out, lack{"extension", key, inShort(v)})
		default:
			out = append(out, lack{"attribute", key, inShort(v)})
		}
	}
	slices.SortFunc(out, func(a, b lack) int { return strings.Compare(a.key, b.key) })
	return out
}

// same is doc.Equal, but for the text of a time: a store may keep the
// instant and return it in another zone or with other digits
func same(a, b any) bool {
	if raw, ok := a.(json.RawMessage); ok {
		a, _ = doc.Decode(raw)
	}
	if raw, ok := b.(json.RawMessage); ok {
		b, _ = doc.Decode(raw)
	}
	switch x := a.(type) {
	case string:
		y, isText := b.(string)
		at, err := time.Parse(time.RFC3339Nano, x)
		other, otherErr := time.Parse(time.RFC3339Nano, y)
		return isText && x == y || err == nil && otherErr == nil && at.Equal(other)
	case map[string]any:
		y, ok := b.(map[string]any)
		for key := range y {
			if _, has := x[key]; !has && !doc.Empty(y[key]) {
				return false
			}
		}
		for key, v := range x {
			if !doc.Empty(v) && !same(v, y[key]) {
				return false
			}
		}
		return ok
	case []any:
		y, _ := b.([]any)
		return slices.EqualFunc(x, y, same)
	}
	return doc.Equal(a, b)
}

func memberIDs(list any) []string {
	var out []string
	for _, m := range doc.ListToMembers(list) {
		out = append(out, m.Value)
	}
	slices.Sort(out)
	return out
}

// It comes with the first finding only: a backend that has just been started
// lacks many attributes
const advice = " (a store with columns needs one JSON column for Extensions; a type that does not keep such data says so with DropUnregistered or by removing the attribute)"

// foreignVersions are versions no store gave out: a word, the hash a client
// kept from v1, and a number that is too large for a database's integer
var foreignVersions = []string{"kit-foreign", "9f86d081884c7d65", "99999999999999999999"}

// checkState checks that what a store is given is what it stores. A read
// with an empty projection returns everything the store was given and the
// type holds, because the gateway writes back what it read: a store that
// drops an attribute loses it at the next PATCH. A Replace is a whole new
// state: what it leaves out is gone, as a PATCH that removes a title reaches
// the store as a user without one. And each part of it moves the version,
// or two clients that change that part both pass the version check.
func checkState[T inmem.Resource](c *config, s subject[T]) (out []Finding) {
	ctx := context.Background()
	fail := func(check, format string, args ...any) {
		out = append(out, Finding{s.name + "/" + check, fmt.Sprintf(format, args...)})
	}
	// What a store is handed is its to change, so what the kit expects comes
	// from a second copy
	state := func(d doc.Doc) *T { r, _ := s.codec.To(d.Clone()); return r }
	read := func(id string) (doc.Doc, string) {
		got, err := s.store.Get(ctx, id, scim.GetOptions{})
		if err != nil || got == nil {
			fail("get", "(%v, %v)", got != nil, err)
			return nil, ""
		}
		d, err := s.codec.From(got)
		if err != nil {
			fail("get", "the returned resource cannot be read: %v", err)
			return nil, ""
		}
		schema.StripNever(d, s.typ)
		return d, s.version(got)
	}
	hint := advice
	expect := func(check, how string, sent, have doc.Doc) {
		want, _ := s.codec.From(state(sent))
		schema.StripNever(want, s.typ)
		for _, what := range missing(want, have) {
			fail(check, "%s %s was given to %s as %s, and Get returns %s%s", what.kind, what.key, how, what.want, inShort(have[what.key]), hint)
			hint = ""
		}
	}

	everything := s.linked(ctx, s.full(1), 11)
	created, err := s.store.Create(ctx, state(everything), scim.CreateOptions{})
	if errors.Is(err, scim.ErrInvalidValue) {
		// The values of an extension the kit does not know are made up, and a
		// store may have rules for them
		for _, e := range s.typ.Extensions {
			if !e.Required && e.Schema.ID != scim.SchemaEnterpriseUser {
				delete(everything, e.Schema.ID)
			}
		}
		created, err = s.store.Create(ctx, state(everything), scim.CreateOptions{})
	}
	id, _ := s.head(created)
	if err != nil || id == "" {
		fail("create", "a resource with every attribute the type holds: %v", err)
		return out
	}
	have, _ := read(id)
	if have == nil {
		return out
	}
	expect("a full read returns what was stored", "Create", everything, have)

	// A second value of a list, such as another e-mail address, is stored or
	// refused. Nobody notices one that is dropped.
	two := twoValues(s.typ, s.linked(ctx, s.full(3), 13), s.full(4))
	if created, err := s.store.Create(ctx, state(two), scim.CreateOptions{}); err == nil {
		id, _ := s.head(created)
		if have, _ := read(id); have != nil {
			expect("a full read returns what was stored", "Create", two, have)
		}
	} else if !errors.Is(err, scim.ErrInvalidValue) {
		fail("create", "a resource with two values in its lists: %v; a store that has room for one returns ErrInvalidValue", err)
	}

	// The same for Replace, on a resource that has none of it yet
	now := s.linked(ctx, s.full(2), 12)
	small := now.Clone()
	for key := range small {
		if optional(s.typ, key) {
			delete(small, key)
		}
	}
	created, err = s.store.Create(ctx, state(small), scim.CreateOptions{})
	id, _ = s.head(created)
	if err != nil || id == "" {
		fail("create", "a resource with only what the type requires: %v", err)
		return out
	}
	for key := range now {
		if everything[key] == nil {
			delete(now, key)
		}
	}
	if _, err := s.store.Replace(ctx, id, state(now), scim.ReplaceOptions{}); err != nil {
		fail("replace", "%v", err)
		return out
	}
	have, before := read(id)
	if have == nil {
		return out
	}
	expect("a Replace stores the whole new state", "Replace", now, have)

	// And then the other way, one attribute after the other
	for _, key := range slices.Sorted(maps.Keys(now)) {
		if _, held := have[key]; !held || !optional(s.typ, key) {
			continue
		}
		delete(now, key)
		if _, err := s.store.Replace(ctx, id, state(now), scim.ReplaceOptions{}); err != nil {
			fail("replace", "without %s: %v", key, err)
			return out
		}
		after, version := read(id)
		if after == nil {
			return out
		}
		if _, still := after[key]; still {
			fail("a Replace stores the whole new state", "%s is still there after a Replace with a state that has none: Replace takes the whole new state, not a change", key)
		} else if version == before {
			fail("a write changes the version", "the version stayed %q when %s changed: two clients that change it both pass the version check, and one change is lost", version, key)
		}
		before = version
	}
	return out
}

// checkNever checks that a store keeps what it never gets back: an
// attribute of an extension that is never returned (see
// [scim.KeepNeverReturned]). The kit sees it only in a store that returns
// such a value, which the gateway then removes. A store that returns none
// has to test this itself. members, when not nil, writes the attributes of a
// resource through the member store, the other way they are replaced.
func checkNever[T inmem.Resource](c *config, s subject[T], members func(ctx context.Context, id string, next *T) error) []Finding {
	ctx := context.Background()
	hidden := func(id string) (secret, plain doc.Doc) {
		got, err := s.store.Get(ctx, id, scim.GetOptions{})
		if err != nil || got == nil {
			return nil, nil
		}
		all, _ := s.codec.From(got)
		plain = all.Clone()
		schema.StripNever(plain, s.typ)
		secret = doc.Doc{}
		for _, e := range s.typ.Extensions {
			with, _ := doc.Extension(all, e.Schema.ID)
			without, _ := doc.Extension(plain, e.Schema.ID)
			for name, v := range with {
				if !doc.Equal(v, without[name]) {
					secret[e.Schema.ID+":"+name] = v
				}
			}
		}
		return secret, plain
	}
	first, err := s.codec.To(s.linked(ctx, s.full(1), 11))
	if err != nil {
		return nil
	}
	created, err := s.store.Create(ctx, first, scim.CreateOptions{})
	id, _ := s.head(created)
	if err != nil || id == "" {
		return nil // checkState has reported it
	}
	stored, plain := hidden(id)
	if len(stored) == 0 {
		return nil
	}
	// What the gateway writes back lacks them; so does a PUT from a client
	// that does not know the extension
	bare := plain.Clone()
	for _, e := range s.typ.Extensions {
		if !e.Required { // the gateway refuses a PUT without it
			delete(bare, e.Schema.ID)
		}
	}
	type way struct {
		call, check string
		write       func(ctx context.Context, id string, next *T) error
	}
	ways := []way{{"a Replace", "a Replace keeps what is never returned", func(ctx context.Context, id string, next *T) error {
		_, err := s.store.Replace(ctx, id, next, scim.ReplaceOptions{})
		return err
	}}}
	if members != nil {
		ways = append(ways, way{"a ChangeMembers with Attributes", "a member change keeps what is never returned", members})
	}
	for _, w := range ways {
		for _, d := range []doc.Doc{plain, bare} {
			next, _ := s.codec.To(d)
			if err := w.write(ctx, id, next); err != nil {
				return []Finding{{s.name + "/" + w.check, w.call + " returned " + err.Error()}}
			}
			now, _ := hidden(id)
			for _, name := range slices.Sorted(maps.Keys(stored)) {
				if now[name] == nil {
					return []Finding{{s.name + "/" + w.check, name + " is gone after " + w.call + " that did not have it. The gateway never sees such a value, so an absent one means \"keep what is stored\", as with the password: see scim.KeepNeverReturned"}}
				}
			}
		}
	}
	return nil
}

// checkCollision checks that the comparison of the version and the write
// are one step. Several writers read one version and then call Replace at
// the same moment, each with that version: exactly one may succeed. A store
// that compares and then writes in two steps lets more than one through,
// and a sequential test cannot see it. It runs for every resource type, not
// only for groups.
func checkCollision[T inmem.Resource](c *config, s subject[T]) []Finding {
	ctx := context.Background()
	created, err := s.store.Create(ctx, s.make(1), scim.CreateOptions{})
	id, version := "", s.version(created)
	if id, _ = s.head(created); err != nil || id == "" || version == "" {
		return nil // checkStore has reported it
	}
	return collide(s.name, "Replace", version, func(label, version string) (string, error) {
		next := s.make(1)
		s.relabel(next, label)
		stored, err := s.store.Replace(ctx, id, next, scim.ReplaceOptions{ExpectedVersion: version})
		return s.version(stored), err
	})
}

// collide lets several writers write to one resource at once, each with a
// label of its own and all with the version they read. write returns the
// new version.
func collide(name, method, version string, write func(label, version string) (string, error)) []Finding {
	const writers, rounds = 8, 25
	for round := range rounds {
		var wg sync.WaitGroup
		start := make(chan struct{})
		won, versions := make([]bool, writers), make([]string, writers)
		for i := range writers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if stored, err := write(fmt.Sprintf("kit round %d writer %d", round, i), version); err == nil {
					won[i], versions[i] = true, stored
				}
			}()
		}
		close(start)
		wg.Wait()
		winners, next := 0, ""
		for i, yes := range won {
			if yes {
				winners, next = winners+1, versions[i]
			}
		}
		if winners != 1 {
			return []Finding{{name + "/the version check and the write are one step",
				fmt.Sprintf("%d writers called %s with the same expected version at once and %d succeeded, want exactly 1: the store compares and then writes, and a write can slip in between", writers, method, winners)}}
		}
		if version = next; version == "" {
			return nil // checkStore has reported it
		}
	}
	return nil
}

// checkReads checks reads that go wrong only beside another read or a write:
// what a cache by id keeps, what a page shows while somebody writes, and what
// a column does with a text that it has no room for.
func checkReads[T inmem.Resource](c *config, s subject[T]) (out []Finding) {
	ctx := context.Background()
	fail := func(check, format string, args ...any) {
		out = append(out, Finding{s.name + "/" + check, fmt.Sprintf(format, args...)})
	}
	state := s.linked(ctx, s.full(1), 1)
	for key := range state { // an extension can have rules the kit does not know
		if strings.HasPrefix(key, "urn:") && !required(s.typ, key) {
			delete(state, key)
		}
	}
	for n := 1; n <= 5; n++ {
		r := s.make(n)
		if n == 1 {
			r, _ = s.codec.To(state)
		}
		created, err := s.store.Create(ctx, r, scim.CreateOptions{})
		id, _ := s.head(created)
		if err != nil || id == "" {
			return nil // checkStore and checkState have reported it
		}
		if n > 1 {
			continue
		}
		short, _ := s.store.Get(ctx, id, scim.GetOptions{Attributes: scim.Only("id")})
		whole, err := s.store.Get(ctx, id, scim.GetOptions{})
		if err != nil || short == nil || whole == nil {
			return nil
		}
		// Create returns what is stored, and nothing was read before it
		had, _ := s.codec.From(created)
		has, _ := s.codec.From(whole)
		for _, what := range missing(had, has) {
			fail("a full read is whole after a shorter one", "a Get of the id alone, then a Get of everything: %s is not there any more. The gateway writes back what it reads, so the next PATCH would remove it: a cache by id must know what was asked for", what.key)
		}
	}

	// Pages, while somebody writes. The label stays where it is in an order
	// by label.
	c.settle()
	all, total, err := s.read(ctx) // and the users that the first refers to
	if err != nil || len(all) != total {
		return out
	}
	seen, perPage := map[string]bool{}, s.size(2)
	for start := 1; start <= total; start += perPage {
		page, err := s.store.List(ctx, scim.Query{StartIndex: start, Count: perPage})
		if err != nil || len(page.Resources) == 0 {
			return out // checkStore has reported it
		}
		for i, r := range page.Resources {
			id, _ := s.head(r)
			seen[id] = true
			now, err := s.store.Get(ctx, id, scim.GetOptions{})
			if err != nil || now == nil {
				return out
			}
			if version := s.version(r); version != s.version(now) {
				fail("a listed resource has its version", "List returned %q at version %q; Get returns version %q", id, version, s.version(now))
				return out
			}
			if start > 1 || i > 0 {
				continue
			}
			// One that was read, and one that was not: the first moves in an
			// order by the last change, the other when the newest is first
			last, _ := s.head(all[total-1])
			for _, id := range []string{id, last} {
				r, err := s.store.Get(ctx, id, scim.GetOptions{})
				if err != nil || r == nil {
					return out
				}
				s.relabel(r, s.label(r)+"x")
				if _, err := s.store.Replace(ctx, id, r, scim.ReplaceOptions{}); err != nil {
					return out
				}
			}
			c.settle()
		}
	}
	if len(seen) != total {
		fail("a write between two pages moves nothing", "while the first page was read, the first resource and the last were replaced; the pages then held %d of %d resources, so a client that reads all of them misses some: order by something that a write does not change, such as the id", len(seen), total)
	}

	// A long text
	long := s.make(6)
	s.relabel(long, "Kit "+strings.Repeat("long ", 60)+"end")
	want := s.label(long)
	created, err := s.store.Create(ctx, long, scim.CreateOptions{})
	if err != nil {
		if !errors.Is(err, scim.ErrInvalidValue) {
			fail("a long text is stored whole or refused", "%s with %d characters: %v; a store that has no room for it returns ErrInvalidValue", s.text, len(want), err)
		}
		return out
	}
	id, _ := s.head(created)
	if got, err := s.store.Get(ctx, id, scim.GetOptions{}); err == nil && s.label(got) != want {
		fail("a long text is stored whole or refused", "%s was given with %d characters and Get returns %d; the client was told that it is stored", s.text, len(want), len(s.label(got)))
	}
	return out
}

// checkUsers checks what only users have: a password that goes in and
// never comes out, and the data a store must not drop.
func checkUsers(c *config, b scim.Backend) (out []Finding) {
	ctx := context.Background()
	fail := func(check, format string, args ...any) {
		out = append(out, Finding{"User/" + check, fmt.Sprintf(format, args...)})
	}
	typ := b.UserType
	if typ == nil {
		typ = scim.UserType()
	}
	user := func() *scim.User { // without an extension: checkState has them
		d := full(typ, 1)
		for key := range d {
			if strings.HasPrefix(key, "urn:") && !required(typ, key) {
				delete(d, key)
			}
		}
		u, _ := doc.Users.To(d)
		return u
	}
	sent := user()
	created, err := b.Users.Create(ctx, user(), scim.CreateOptions{})
	if err != nil || created == nil {
		return nil // checkState has reported it
	}
	got, err := b.Users.Get(ctx, created.ID, scim.GetOptions{})
	if err != nil || got == nil {
		fail("get", "%v", err)
		return out
	}

	// Two users whose names differ only in case are one user to a filter,
	// and to an identity provider that looks one up
	if row := typ.Schema.Attr("userName"); row != nil {
		other, _ := doc.Users.To(minimal(typ, 2))
		other.UserName = strings.ToUpper(sent.UserName)
		if _, err := b.Users.Create(ctx, other, scim.CreateOptions{}); !errors.Is(err, scim.ErrUniqueness) {
			fail("userName is unique without case", "there is a user %q; a Create of %q returned %v, want ErrUniqueness", sent.UserName, other.UserName, err)
		}
	}

	// Passwords
	if row := typ.Schema.Attr("password"); row != nil && row.Mutability != scim.ReadOnly {
		c.settle()
		page, _ := b.Users.List(ctx, scim.Query{StartIndex: 1, Count: pageSize(b.Users, 10)})
		leaked := created.Password != "" || got.Password != ""
		for _, u := range page.Resources {
			leaked = leaked || u != nil && u.Password != ""
		}
		if leaked {
			fail("a store returns no password", "Create, Get or List returned the password; the gateway discards it, and a hash returned here is one that a careless caller could store again")
		}
		if c.password == nil && !c.noPassword {
			fail("a password can be tried", "the user type has a password and the kit has no way to try one, so it cannot see whether a Replace without a password wipes the stored one: pass VerifyPassword, remove the attribute from the UserType if the backend stores none, or say WithoutPasswordCheck")
		}
		if c.password != nil {
			if !c.password(created.ID, sent.Password) {
				fail("create stores the password", "the password given to Create does not verify")
			}
			keep := *got
			keep.Password = ""
			if _, err := b.Users.Replace(ctx, created.ID, &keep, scim.ReplaceOptions{}); err != nil {
				fail("replace", "%v", err)
			} else if !c.password(created.ID, sent.Password) {
				fail("a Replace without a password keeps the stored one", "after a Replace with an empty password the old password no longer verifies")
			}
			keep.Password = "Kit-New-Secret-7"
			if _, err := b.Users.Replace(ctx, created.ID, &keep, scim.ReplaceOptions{}); err != nil {
				fail("replace", "%v", err)
			} else if !c.password(created.ID, "Kit-New-Secret-7") {
				fail("a Replace with a password sets it", "the new password does not verify")
			}
		}
	}

	// A request that does not say whether a user is active
	if writable(typ, "active") {
		for _, active := range []bool{true, false} {
			said := *got
			said.Active = scim.Bool(active)
			if _, err := b.Users.Replace(ctx, created.ID, &said, scim.ReplaceOptions{}); err != nil {
				fail("replace", "%v", err)
			}
			silent := said
			silent.Active = nil
			if _, err := b.Users.Replace(ctx, created.ID, &silent, scim.ReplaceOptions{}); err != nil && !errors.Is(err, scim.ErrInvalidValue) {
				fail("replace", "without active: %v", err)
			}
			if now, err := b.Users.Get(ctx, created.ID, scim.GetOptions{}); err == nil && now != nil && now.Active != nil && *now.Active != active {
				does := map[bool]string{true: "disables", false: "enables"}[active]
				fail("a Replace without active "+does+" nobody", "active was %v; after a Replace with a nil Active it is %v. Nil is no value: neither true nor false", active, !active)
			}
		}
	}

	c.settle()
	// A lookup compares as the schema's row says, and the row travels with
	// the filter (Compare.Path.Attr.CaseExact): userName compares without
	// case, externalId with it. A store that looks a userName up with its
	// database's exact comparison answers "no such user", and the identity
	// provider creates a duplicate.
	for _, lookup := range []struct{ attr, value string }{
		{"externalId", sent.ExternalID}, {"externalId", strings.ToUpper(sent.ExternalID)},
		{"userName", sent.UserName}, {"userName", strings.ToUpper(sent.UserName)},
	} {
		if lookup.value == "" {
			continue
		}
		f, err := scim.ParseFilter(lookup.attr+` eq "`+lookup.value+`"`, scim.ParseOptions{Type: typ})
		if err != nil {
			fail("list", "the kit's own filter: %v", err)
			continue
		}
		q := scim.Query{Filter: f, StartIndex: 1, Count: pageSize(b.Users, 10)}
		want, _ := inmem.List([]*scim.User{got}, q)
		page, err := b.Users.List(ctx, q)
		if errors.Is(err, scim.ErrInvalidFilter) {
			continue // refusing a filter is allowed
		}
		if err != nil || page.Total != want.Total {
			fail("a lookup compares as the schema says", "%s: total %d, want %d (%v); the bound path says CaseExact=%v", f, page.Total, want.Total, err, f.(scim.Compare).Path.Attr.CaseExact)
		}
	}
	return out
}

// checkGroups checks what only groups have when membership is part of the
// group: members stored on create, and a list that filters on members while
// the response leaves them out.
func checkGroups(c *config, b scim.Backend) (out []Finding) {
	ctx := context.Background()
	fail := func(check, format string, args ...any) {
		out = append(out, Finding{"Group/" + check, fmt.Sprintf(format, args...)})
	}
	typ := b.GroupType
	if typ == nil {
		typ = scim.GroupType()
	}
	if !writable(typ, "members") {
		return out
	}
	group := groupSubject(b).make(1)
	ids := people(ctx, b, 2)
	group.Members = []scim.MemberRef{{Value: ids[0], Display: "One"}, {Value: ids[1]}}
	created, err := b.Groups.Create(ctx, group, scim.CreateOptions{})
	if err != nil || created == nil {
		fail("create", "a group with members: (%v, %v)", created != nil, err)
		return out
	}
	if got, err := b.Groups.Get(ctx, created.ID, scim.GetOptions{}); err != nil || got == nil || len(got.Members) != 2 {
		fail("create stores the members a group arrives with", "a group created with 2 members does not have them (%v)", err)
	}
	// The response does not want the members; the filter needs them
	quoted, _ := json.Marshal(ids[1])
	text := "members.value eq " + string(quoted)
	f, err := scim.ParseFilter(text, scim.ParseOptions{Type: typ})
	if err != nil {
		return out // the type cannot be filtered by members
	}
	c.settle()
	page, err := b.Groups.List(ctx, scim.Query{Filter: f, StartIndex: 1, Count: pageSize(b.Groups, 10), Attributes: scim.Except("members")})
	if !errors.Is(err, scim.ErrInvalidFilter) && (err != nil || page.Total != 1) {
		fail("a filter sees attributes the response leaves out", "%s with excludedAttributes=members matched %d groups, want 1 (%v): the store skipped the members and then filtered on them; ask Query.Needs", text, page.Total, err)
	}
	return out
}

// checkWritePath runs the gateway's PATCH over the backend, as two
// processes would: two services, so two queues, share the one store. Eight
// requests add one member each to the same group at the same time. Every
// request that reports success must find its member in the group.
func checkWritePath(c *config, b scim.Backend) (out []Finding) {
	ctx := context.Background()
	replicas := [2]*service.Service{service.New(service.Options{}), service.New(service.Options{})}
	kinds := [2]*service.Kind{}
	for i := range replicas {
		for _, kind := range service.Kinds(b, "kit") {
			if kind.Type.Name == "Group" {
				kinds[i] = kind
			}
		}
	}
	if row, _, ok := kinds[0].Type.Lookup("", "members", ""); !ok || row.Mutability != scim.ReadWrite {
		return nil
	}
	// By the store: the type may say that clients do not make groups, or do
	// not name them
	group, err := doc.Groups.To(writePathGroup(kinds[0].Type))
	if err != nil {
		return []Finding{{"Group/write path", "the kit's own group: " + err.Error()}}
	}
	created, err := b.Groups.Create(ctx, group, scim.CreateOptions{})
	if err != nil || created == nil {
		return []Finding{{"Group/write path", fmt.Sprintf("Create returned (%v, %v)", created != nil, err)}}
	}
	const writers = 8
	var wg sync.WaitGroup
	ids, errs := people(ctx, b, writers), make([]error, writers)
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc, k := replicas[i%2], kinds[i%2]
			id, _ := json.Marshal(ids[i])
			body := fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"value":%s}]}]}`, id)
			var ops []patch.Op
			if ops, errs[i] = svc.DecodePatch(k, []byte(body)); errs[i] == nil {
				_, errs[i] = svc.Patch(ctx, k, created.ID, ops, service.Precondition{})
			}
		}()
	}
	wg.Wait()
	final, err := replicas[0].Get(ctx, kinds[0], created.ID, scim.Projection{})
	if err != nil {
		return []Finding{{"Group/write path", "get: " + err.Error()}}
	}
	present := map[string]bool{}
	for _, m := range doc.ListToMembers(final.Doc["members"]) {
		present[m.Value] = true
	}
	for i, err := range errs {
		switch {
		case err != nil:
			out = append(out, Finding{"Group/concurrent PATCH succeeds", fmt.Sprintf("writer %d: %v", i, err)})
		case !present[ids[i]]:
			out = append(out, Finding{"Group/no update is lost", fmt.Sprintf("the PATCH that added the member %q answered success and the member is not in the group", ids[i])})
		}
	}
	return out
}

func writePathGroup(t *scim.ResourceType) map[string]any {
	d := minimal(t, 1)
	d["displayName"] = "Kit Write Path"
	delete(d, "members")
	return d
}

// checkMembers checks a member store.
func checkMembers(c *config, b scim.Backend) (out []Finding) {
	ctx := context.Background()
	fail := func(check, format string, args ...any) {
		out = append(out, Finding{"Members/" + check, fmt.Sprintf(format, args...)})
	}
	group := groupSubject(b).make
	g, err := b.Groups.Create(ctx, group(1), scim.CreateOptions{})
	other, err2 := b.Groups.Create(ctx, group(2), scim.CreateOptions{})
	if err != nil || err2 != nil || g == nil || other == nil || g.Meta == nil {
		fail("create", "%v %v", err, err2)
		return out
	}
	read := func() *scim.Group {
		got, err := b.Groups.Get(ctx, g.ID, scim.GetOptions{})
		if err != nil || got == nil || got.Meta == nil {
			fail("get", "a group with its meta: %v", err)
			return &scim.Group{Meta: &scim.Meta{}}
		}
		return got
	}
	change := func(check string, mc scim.MemberChange, want int) *scim.Group {
		after, err := b.Members.ChangeMembers(ctx, g.ID, mc)
		if err != nil || after == nil || after.Meta == nil || after.Meta.Version == "" {
			fail(check, "ChangeMembers returned (%v, %v); it must return the group with its version", after != nil, err)
			return read()
		}
		switch got := read(); {
		case len(got.Members) != want && got.Meta.Version != after.Meta.Version:
			fail(seesWrites, "%s: ChangeMembers returned version %q; a Get right after it returned version %q and %d members, want %d; %s", check, after.Meta.Version, got.Meta.Version, len(got.Members), want, staleGet)
		case len(got.Members) != want:
			fail(check, "the group has %d members, want %d", len(got.Members), want)
		case got.Meta.Version != after.Meta.Version:
			fail("the version is stable", "%s: ChangeMembers returned version %q; a Get right after it returned version %q", check, after.Meta.Version, got.Meta.Version)
		}
		return after
	}
	ids := people(ctx, b, 5)
	a, second := scim.MemberRef{Value: ids[0], Display: "A as first stored"}, scim.MemberRef{Value: ids[1]}
	v1 := change("add", scim.MemberChange{Add: []scim.MemberRef{a, second}}, 2)
	if v1.Meta.Version == g.Meta.Version {
		fail("a change of members changes the version", "version stayed %q", v1.Meta.Version)
	}

	// A change that changes nothing changes nothing: not the stored member,
	// and not the version, so a client that repeats a request keeps its ETag
	again := change("adding a member that is present changes nothing", scim.MemberChange{Add: []scim.MemberRef{{Value: ids[0], Display: "A again"}}}, 2)
	absent := change("removing a member that is absent changes nothing", scim.MemberChange{Remove: []string{"kit-zzz"}}, 2)
	if again.Meta.Version != v1.Meta.Version || absent.Meta.Version != v1.Meta.Version {
		fail("a member change that changes nothing leaves the version", "version %q, then %q after adding a present member and %q after removing an absent one", v1.Meta.Version, again.Meta.Version, absent.Meta.Version)
	}
	for _, m := range read().Members {
		if m.Value == ids[0] && m.Display != "" && m.Display != "A as first stored" { // a store need not keep it
			fail("adding a member that is present changes nothing", "the stored member's display became %q", m.Display)
		}
	}

	// Member values compare with case: two ids that differ only in case
	// are two members (two Salesforce ids can), and removing one leaves the
	// other. With a member store this comparison is the store's. One that
	// takes only members it knows refuses these two.
	cased := scim.MemberChange{Add: []scim.MemberRef{{Value: "0015000000Abcde"}, {Value: "0015000000aBcde"}}}
	if _, err := b.Members.ChangeMembers(ctx, other.ID, cased); b.Users == nil || !errors.Is(err, scim.ErrInvalidValue) {
		change("member values compare with case", cased, 4)
		change("member values compare with case", scim.MemberChange{Remove: []string{"0015000000Abcde"}}, 3)
		for _, m := range read().Members {
			if m.Value == "0015000000Abcde" {
				fail("member values compare with case", "the member that was removed is still there")
			}
		}
		change("remove", scim.MemberChange{Remove: []string{"0015000000aBcde"}}, 2)
	}
	change("remove", scim.MemberChange{Remove: []string{ids[0]}}, 1)
	v2 := change("replace all", scim.MemberChange{ReplaceAll: true, Add: []scim.MemberRef{a, second, {Value: ids[2]}}}, 3)

	if _, err := b.Members.ChangeMembers(ctx, g.ID, scim.MemberChange{Add: []scim.MemberRef{{Value: ids[3]}}, ExpectedVersion: v1.Meta.Version}); !errors.Is(err, scim.ErrVersionMismatch) {
		fail("the expected version is compared", "a stale version returned %v", err)
	} else if got := read(); len(got.Members) != 3 || got.Meta.Version != v2.Meta.Version {
		fail("a refused change has no effect", "after a change with a stale version the group has %d members at version %q", len(got.Members), got.Meta.Version)
	}
	for _, foreign := range foreignVersions {
		if _, err := b.Members.ChangeMembers(ctx, g.ID, scim.MemberChange{Add: []scim.MemberRef{{Value: ids[3]}}, ExpectedVersion: foreign}); !errors.Is(err, scim.ErrVersionMismatch) {
			fail("an expected version can be any text", "a change that expects version %q returned %v; a client can write any ETag into If-Match", foreign, err)
		}
	}
	if _, err := b.Members.ChangeMembers(ctx, "kit-no-such-group", scim.MemberChange{Add: []scim.MemberRef{a}}); !errors.Is(err, scim.ErrNotFound) {
		fail("a missing group is ErrNotFound", "got %v", err)
	}
	// Attributes and members change together or not at all. A backend with
	// unique group names must refuse this name, and then must not have
	// added the member either.
	count := 3
	named := func(name string) *scim.Group { r := group(1); r.DisplayName = name; return r }
	clash := scim.MemberChange{Attributes: named(other.DisplayName), Add: []scim.MemberRef{{Value: ids[4]}}}
	switch _, err := b.Members.ChangeMembers(ctx, g.ID, clash); {
	case err == nil:
		count = 4 // names are not unique here: the whole change was applied
	case !errors.Is(err, scim.ErrUniqueness):
		fail("attributes and members together", "got %v", err)
	}
	if got := read(); len(got.Members) != count {
		fail("attributes and members change in one atomic step", "the group has %d members, want %d", len(got.Members), count)
	}
	renamed := change("attributes and members together", scim.MemberChange{Attributes: named("Kit Members Renamed"), Remove: []string{ids[2]}}, count-1)
	if renamed.DisplayName != "Kit Members Renamed" {
		fail("attributes and members together", "displayName is %q", renamed.DisplayName)
	}
	count--

	// Attributes also come alone: that is how a PATCH of the name arrives. The
	// gateway reads the group for it, and does not ask for the members.
	withoutMembers := func() *scim.Group {
		got, err := b.Groups.Get(ctx, g.ID, scim.GetOptions{Attributes: scim.Except("members")})
		if err != nil || got == nil || got.Meta == nil {
			fail("get", "a group without its members: %v", err)
			return &scim.Group{Meta: &scim.Meta{}}
		}
		return got
	}
	withoutMembers() // what a cache would keep
	label := groupSubject(b).label
	attributes := func(text string) *scim.Group { r := group(1); groupSubject(b).relabel(r, text); return r }
	before := read()
	alone := change("attributes alone are written", scim.MemberChange{Attributes: attributes("Kit Members Alone"), ExpectedVersion: before.Meta.Version}, count)
	switch got := read(); {
	case label(got) != "Kit Members Alone":
		fail("attributes alone are written", "ChangeMembers with Attributes and no member left %q; a PATCH of an attribute arrives this way", label(got))
	case got.Meta.Version == before.Meta.Version:
		fail("attributes alone are written", "the version stayed %q", got.Meta.Version)
	}
	if got := withoutMembers(); label(got) != label(read()) || got.Meta.Version != alone.Meta.Version {
		fail(seesWrites, "ChangeMembers returned version %q; a Get without the members right after it returned version %q with %q; %s", alone.Meta.Version, got.Meta.Version, label(got), staleGet)
	}
	if _, err := b.Members.ChangeMembers(ctx, g.ID, scim.MemberChange{Attributes: attributes("Kit Members Stale"), ExpectedVersion: before.Meta.Version}); !errors.Is(err, scim.ErrVersionMismatch) {
		fail("the expected version is compared for attributes alone", "a stale version returned %v; two PATCH requests at once lose one", err)
	} else if got := label(read()); got == "Kit Members Stale" {
		fail("a refused change has no effect", "after a change with a stale version the group has %q", got)
	}

	// Several writers with one version
	out = append(out, collide("Members", "ChangeMembers", read().Meta.Version, func(label, version string) (string, error) {
		stored, err := b.Members.ChangeMembers(ctx, g.ID, scim.MemberChange{Attributes: attributes(label), ExpectedVersion: version})
		if err != nil || stored == nil || stored.Meta == nil {
			return "", err
		}
		return stored.Meta.Version, nil
	})...)

	// Attributes are a whole new state, not a change: what they lack is gone
	if optional(groupSubject(b).typ, "externalId") {
		with, without := group(1), group(1)
		with.ExternalID, without.ExternalID = "kit-members-external", ""
		change("attributes are the whole new state", scim.MemberChange{Attributes: with}, count)
		change("attributes are the whole new state", scim.MemberChange{Attributes: without}, count)
		if got := read(); got.ExternalID != "" {
			fail("attributes are the whole new state", "externalId is still %q after Attributes without one: a PUT that leaves it out would keep it", got.ExternalID)
		}
	}
	change("replace all with nobody", scim.MemberChange{ReplaceAll: true}, 0)
	return out
}

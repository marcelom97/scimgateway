// Package scimtest is the test kit for backend authors.
//
// [TestBackend] checks a backend against the store contract, runs the
// gateway's own write path over it, and replays the request sequences that
// Microsoft Entra ID, Okta and OneLogin document ([RunClientFixtures]).
//
// It reads what to check from the [scim.Backend] itself: no group checks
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
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/patch"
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
	fixtures   bool
}

// Settle makes the kit call wait after every write and before the read
// that follows, for a backend whose reads lag behind its writes. Such a
// backend is not broken; v1's kit could not be told about it.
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

// WithoutClientFixtures leaves the replay of the client fixtures out, for
// a backend that cannot serve them: one without groups, or one that
// narrowed its schema below what Entra ID and Okta send.
func WithoutClientFixtures() Option { return func(c *config) { c.fixtures = false } }

// Finding is one way a backend breaks the contract.
type Finding struct {
	Check  string // "User/replace compares the version"
	Detail string
}

func (f Finding) String() string { return f.Check + ": " + f.Detail }

// TestBackend fails t for every way the backend breaks the contract.
// newBackend returns an empty backend each time it is called.
func TestBackend(t *testing.T, newBackend func(t *testing.T) scim.Backend, opts ...Option) {
	t.Helper()
	if err := scim.CheckEncoding(); err != nil {
		t.Fatal(err)
	}
	c := newConfig(opts)
	for _, f := range Check(func() scim.Backend { return newBackend(t) }, opts...) {
		t.Errorf("%s", f)
	}
	b := newBackend(t)
	if !c.fixtures || b.Users == nil || b.Groups == nil || b.UserType != nil || b.GroupType != nil {
		t.Log("scimtest: the client fixtures were not replayed: they need users and groups with the built-in schemas")
		return
	}
	t.Run("clients", func(t *testing.T) {
		RunClientFixtures(t, func(t *testing.T) http.Handler {
			gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://scim.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			if err := gw.Mount("kit", newBackend(t), auth.None()); err != nil {
				t.Fatal(err)
			}
			return gw
		}, ClientOptions{Prefix: "/kit"})
	})
}

func newConfig(opts []Option) *config {
	c := &config{settle: func() {}, fixtures: true}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Check returns the findings of the store checks. It is what TestBackend
// runs before the fixtures, without a testing.T, so that a test can assert
// that a broken backend is caught.
func Check(newBackend func() scim.Backend, opts ...Option) []Finding {
	c := newConfig(opts)
	b := newBackend()
	var out []Finding
	if b.Users != nil {
		s := userSubject(b)
		out = append(out, checkStore(c, s)...)
		out = append(out, checkCollision(c, userSubject(newBackend()))...)
		out = append(out, checkSort(c, userSubject(newBackend()))...)
		out = append(out, checkUsers(c, newBackend())...)
	}
	if b.Groups != nil {
		out = append(out, checkStore(c, groupSubject(b))...)
		out = append(out, checkCollision(c, groupSubject(newBackend()))...)
		out = append(out, checkSort(c, groupSubject(newBackend()))...)
		out = append(out, checkGroups(c, newBackend())...)
		out = append(out, checkWritePath(c, newBackend())...)
	}
	if b.Members != nil {
		out = append(out, checkMembers(c, newBackend())...)
	}
	return out
}

// subject is one store and the few things the kit must know about its type
type subject[T inmem.Resource] struct {
	name    string
	store   scim.Store[T]
	typ     *scim.ResourceType
	make    func(n int) *T // a valid new resource; different n, different unique values
	head    func(*T) (id string, meta *scim.Meta)
	label   func(*T) string    // a value the kit changes and reads back
	relabel func(*T, string)   // sets it
	text    string             // the attribute behind label, for filters
	unique  string             // the attribute that must be unique, or ""
	filter  func(n int) string // a filter that matches exactly make(n)
	clash   func(r *T, with *T)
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
		name: "User", store: b.Users, typ: typ, text: field.name, unique: "userName",
		make: func(n int) *scim.User {
			u := &scim.User{UserName: fmt.Sprintf("kit.user%d@example.com", n)}
			if field.name != "userName" {
				*field.get(u) = fmt.Sprintf("Kit User %d", n)
			}
			return u
		},
		head:    func(u *scim.User) (string, *scim.Meta) { return u.ID, u.Meta },
		label:   func(u *scim.User) string { return *field.get(u) },
		relabel: func(u *scim.User, v string) { *field.get(u) = v },
		filter:  func(n int) string { return fmt.Sprintf(`userName eq "KIT.USER%d@example.com"`, n) }, // userName compares without case
		clash:   func(u, with *scim.User) { u.UserName = with.UserName },
	}
}

func groupSubject(b scim.Backend) subject[scim.Group] {
	typ := b.GroupType
	if typ == nil {
		typ = scim.GroupType()
	}
	s := subject[scim.Group]{
		name: "Group", store: b.Groups, typ: typ, text: "displayName",
		make:    func(n int) *scim.Group { return &scim.Group{DisplayName: fmt.Sprintf("Kit Group %d", n)} },
		head:    func(g *scim.Group) (string, *scim.Meta) { return g.ID, g.Meta },
		label:   func(g *scim.Group) string { return g.DisplayName },
		relabel: func(g *scim.Group, v string) { g.DisplayName = v },
		filter:  func(n int) string { return fmt.Sprintf(`displayName eq "Kit Group %d"`, n) },
	}
	if writable(typ, "externalId") {
		s.text = "externalId"
		s.make = func(n int) *scim.Group {
			return &scim.Group{DisplayName: fmt.Sprintf("Kit Group %d", n), ExternalID: fmt.Sprintf("kit-%d", n)}
		}
		s.label = func(g *scim.Group) string { return g.ExternalID }
		s.relabel = func(g *scim.Group, v string) { g.ExternalID = v }
	}
	return s
}

func checkStore[T inmem.Resource](c *config, s subject[T]) (out []Finding) {
	ctx := context.Background()
	fail := func(check, format string, args ...any) {
		out = append(out, Finding{s.name + "/" + check, fmt.Sprintf(format, args...)})
	}
	version := func(r *T) string {
		if r == nil {
			return ""
		}
		if _, m := s.head(r); m != nil {
			return m.Version
		}
		return ""
	}
	versions := !s.store.Capabilities().NoVersions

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
	created, err := s.store.Create(ctx, s.make(1))
	if err != nil || created == nil {
		fail("create", "Create returned (%v, %v)", created != nil, err)
		return out
	}
	c.settle()
	id, meta := s.head(created)
	if id == "" || meta == nil || meta.Created == nil || meta.LastModified == nil || versions && meta.Version == "" {
		fail("create sets id and meta", "id %q, meta %+v", id, meta)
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
	c.settle()
	if _, m := s.head(replaced); m == nil || m.Created == nil || !m.Created.Equal(*meta.Created) {
		fail("replace keeps meta.created", "created changed")
	}
	if versions {
		if version(replaced) == "" || version(replaced) == meta.Version {
			fail("a write changes the version", "version %q before, %q after", meta.Version, version(replaced))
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
	}

	// Uniqueness, on create and on a rename
	if s.unique != "" {
		duplicate := s.make(1)
		s.clash(duplicate, labelled("kit first writer")) // the value the stored resource has now
		if _, err := s.store.Create(ctx, duplicate); !errors.Is(err, scim.ErrUniqueness) {
			fail(s.unique+" is unique", "a second Create returned %v", err)
		}
		other, err := s.store.Create(ctx, s.make(2))
		if err == nil {
			otherID, _ := s.head(other)
			s.clash(other, labelled("kit first writer"))
			if _, err := s.store.Replace(ctx, otherID, other, scim.ReplaceOptions{}); !errors.Is(err, scim.ErrUniqueness) {
				fail(s.unique+" is unique", "a Replace that takes another resource's value returned %v", err)
			}
			_ = s.store.Delete(ctx, otherID, scim.DeleteOptions{})
		}
	}

	// Lists: exact pages, an exact total, an exact filter
	for n := 3; n <= 6; n++ {
		if _, err := s.store.Create(ctx, s.make(n)); err != nil {
			fail("create", "Create %d: %v", n, err)
		}
	}
	c.settle()
	limit := 100
	if maxCount := s.store.Capabilities().MaxCount; maxCount > 0 {
		limit = min(limit, maxCount)
	}
	all, err := s.store.List(ctx, scim.Query{StartIndex: 1, Count: limit})
	if err != nil || all.Total != 5 || len(all.Resources) != min(5, limit) {
		fail("list returns every resource", "5 resources stored; List returned %d with total %d (%v)", len(all.Resources), all.Total, err)
		return out
	}
	// Without an order of its own a query may come back in any order, and
	// often does not: ask a few times
	for range 5 {
		repeated, err := s.store.List(ctx, scim.Query{StartIndex: 1, Count: limit})
		if err != nil || !slices.Equal(s.ids(repeated.Resources), s.ids(all.Resources)) {
			fail("the order is the same on every call", "two calls of List with one query returned %v and %v (%v); a client that reads page after page then misses resources", s.ids(all.Resources), s.ids(repeated.Resources), err)
			break
		}
	}
	seen := map[string]bool{}
	for start := 1; start <= 5; start += 2 {
		page, err := s.store.List(ctx, scim.Query{StartIndex: start, Count: 2})
		if err != nil || page.Total != 5 || len(page.Resources) != min(2, 6-start) {
			fail("list pages exactly", "startIndex %d count 2: %d resources, total %d (%v)", start, len(page.Resources), page.Total, err)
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
		fail("pages cover the list", "three pages of two hold %d of 5 resources", len(seen))
	}
	if page, err := s.store.List(ctx, scim.Query{StartIndex: 1, Count: 0}); err != nil || page.Total != 5 || len(page.Resources) != 0 {
		fail("count 0 returns the total alone", "%d resources, total %d (%v)", len(page.Resources), page.Total, err)
	}
	// Every filter is answered exactly or refused, never with a superset.
	// The expected answer is the gateway's own engine over the full list.
	if len(all.Resources) == 5 {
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
			q := scim.Query{Filter: f, StartIndex: 1, Count: limit}
			want, _ := inmem.List(all.Resources, q)
			page, err := s.store.List(ctx, q)
			if errors.Is(err, scim.ErrInvalidFilter) {
				continue // refusing a filter is allowed
			}
			if err != nil || page.Total != want.Total || len(page.Resources) != len(want.Resources) {
				fail("a filter is answered exactly or refused", "%s: %d resources, total %d, want %d (%v)", text, len(page.Resources), page.Total, want.Total, err)
			}
		}
	}

	// Delete
	if err := s.store.Delete(ctx, id, scim.DeleteOptions{ExpectedVersion: version(replaced)}); err != nil {
		fail("delete", "Delete with the current version: %v", err)
	}
	c.settle()
	if _, err := s.store.Get(ctx, id, scim.GetOptions{}); !errors.Is(err, scim.ErrNotFound) {
		fail("a deleted resource is gone", "Get returned %v", err)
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
		if _, err := s.store.Create(ctx, r); err != nil {
			return []Finding{{s.name + "/create", fmt.Sprintf("%s %q: %v", s.text, label, err)}}
		}
	}
	c.settle()
	const perPage = 2
	read := func(by *scim.Sort) (list []*T, err error) {
		size := perPage
		if maxCount := s.store.Capabilities().MaxCount; maxCount > 0 {
			size = min(size, maxCount)
		}
		for len(list) < len(labels) {
			page, err := s.store.List(ctx, scim.Query{Sort: by, StartIndex: len(list) + 1, Count: size})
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

// missing compares what a read returned with what was given to the store.
// It names the attributes and extensions that are not the same.
func missing(want, have doc.Doc) (out []string) {
	for key, v := range want {
		switch {
		case key == "id" || key == "meta" || key == "schemas":
		case doc.Equal(v, have[key]):
		case strings.HasPrefix(key, "urn:"):
			out = append(out, "extension "+key)
		default:
			out = append(out, "attribute "+key)
		}
	}
	slices.Sort(out)
	return out
}

// checkCollision checks that the comparison of the version and the write
// are one step. Several writers read one version and then call Replace at
// the same moment, each with that version: exactly one may succeed. A store
// that compares and then writes in two steps lets more than one through,
// and a sequential test cannot see it. It runs for every resource type, not
// only for groups.
func checkCollision[T inmem.Resource](c *config, s subject[T]) []Finding {
	if s.store.Capabilities().NoVersions {
		return nil
	}
	ctx := context.Background()
	created, err := s.store.Create(ctx, s.make(1))
	if err != nil {
		return []Finding{{s.name + "/create", err.Error()}}
	}
	id, meta := s.head(created)
	version := meta.Version
	const writers, rounds = 8, 25
	for round := range rounds {
		c.settle()
		var wg sync.WaitGroup
		start := make(chan struct{})
		won := make([]string, writers)
		for i := range writers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				next := s.make(1)
				s.relabel(next, fmt.Sprintf("kit round %d writer %d", round, i))
				<-start
				if stored, err := s.store.Replace(ctx, id, next, scim.ReplaceOptions{ExpectedVersion: version}); err == nil {
					_, m := s.head(stored)
					won[i] = m.Version
				}
			}()
		}
		close(start)
		wg.Wait()
		winners, next := 0, ""
		for _, v := range won {
			if v != "" {
				winners, next = winners+1, v
			}
		}
		if winners != 1 {
			return []Finding{{s.name + "/the version check and the write are one step",
				fmt.Sprintf("%d writers called Replace with the same expected version at once and %d succeeded, want exactly 1: the store compares and then writes, and a write can slip in between", writers, winners)}}
		}
		version = next
	}
	return nil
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
	// What a store is handed is its to change, so what the kit expects comes
	// from a second copy
	sent := fullUser(typ)
	created, err := b.Users.Create(ctx, fullUser(typ))
	if err != nil || created == nil {
		fail("create", "a user with every attribute the type holds: %v", err)
		return out
	}
	c.settle()
	got, err := b.Users.Get(ctx, created.ID, scim.GetOptions{})
	if err != nil || got == nil {
		fail("get", "%v", err)
		return out
	}

	// Passwords
	if row := typ.Schema.Attr("password"); row != nil && row.Mutability != scim.ReadOnly {
		page, _ := b.Users.List(ctx, scim.Query{StartIndex: 1, Count: 10})
		leaked := created.Password != "" || got.Password != ""
		for _, u := range page.Resources {
			leaked = leaked || u.Password != ""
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
			keep.Password = "kit-new-secret"
			if _, err := b.Users.Replace(ctx, created.ID, &keep, scim.ReplaceOptions{}); err != nil {
				fail("replace", "%v", err)
			} else if !c.password(created.ID, "kit-new-secret") {
				fail("a Replace with a password sets it", "the new password does not verify")
			}
		}
	}

	// A read with an empty projection returns everything the store was
	// given and the type holds: the gateway writes back what it read, so a
	// store that drops an attribute on read loses it at the next PATCH.
	want, _ := doc.Users.From(sent)
	have, err := doc.Users.From(got)
	if err != nil {
		fail("get", "the returned user cannot be read: %v", err)
		return out
	}
	const advice = "(a store with columns needs one JSON column for scim.User.Extensions; a type that does not keep such data says so with DropUnregistered or by removing the attribute)"
	for _, what := range missing(want, have) {
		fail("a full read returns what was stored", "%s was given to Create and is not in what Get returns %s", what, advice)
	}

	// The same for Replace, on a user that has none of it yet; and then the
	// other way: what the new state leaves out is gone. A PATCH that removes
	// a title reaches the store as a user without one.
	optional := func(key string) bool {
		if strings.HasPrefix(key, "urn:") {
			return !slices.ContainsFunc(typ.Extensions, func(e scim.SchemaExtension) bool { return e.Required && strings.EqualFold(e.Schema.ID, key) })
		}
		row, _, ok := typ.Lookup("", key, "")
		// A store may have a default for active, where no value means true
		return ok && !row.Required && row.Mutability == scim.ReadWrite && key != "active"
	}
	state := func(full bool) *scim.User {
		d, _ := doc.Users.From(sent)
		d["userName"] = "kit.replaced@example.com"
		for key := range d {
			if !full && optional(key) {
				delete(d, key)
			}
		}
		u, _ := doc.Users.To(d)
		return u
	}
	if other, err := b.Users.Create(ctx, state(false)); err != nil {
		fail("create", "a user with only what the type requires: %v", err)
	} else {
		for _, full := range []bool{true, false} {
			if _, err := b.Users.Replace(ctx, other.ID, state(full), scim.ReplaceOptions{}); err != nil {
				fail("replace", "%v", err)
				break
			}
			c.settle()
			got, err := b.Users.Get(ctx, other.ID, scim.GetOptions{})
			if err != nil || got == nil {
				fail("get", "%v", err)
				break
			}
			have, _ := doc.Users.From(got)
			if full {
				want, _ := doc.Users.From(state(true))
				for _, what := range missing(want, have) {
					fail("a Replace stores the whole new state", "%s was given to Replace and is not in what Get returns %s", what, advice)
				}
				continue
			}
			for key := range have {
				if key != "groups" && optional(key) {
					fail("a Replace stores the whole new state", "%s is still there after a Replace with a user that has none: Replace takes the whole new state, not a change", key)
				}
			}
		}
	}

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
		q := scim.Query{Filter: f, StartIndex: 1, Count: 10}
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

// fullUser builds a user with a value for every attribute the type holds
// as read-write, the registered enterprise extension, and, unless the type
// drops such data, an extension nobody registered.
func fullUser(t *scim.ResourceType) *scim.User {
	u := &scim.User{UserName: "kit.full@example.com"}
	text := map[string]*string{
		"displayName": &u.DisplayName, "nickName": &u.NickName, "profileUrl": &u.ProfileURL, "title": &u.Title,
		"userType": &u.UserType, "preferredLanguage": &u.PreferredLanguage, "locale": &u.Locale, "timezone": &u.Timezone,
		"externalId": &u.ExternalID, "password": &u.Password,
	}
	for name, field := range text {
		if row, _, ok := t.Lookup("", name, ""); ok && row.Mutability != scim.ReadOnly {
			*field = "kit " + name
		}
	}
	if writable(t, "active") {
		u.Active = scim.Bool(false)
	}
	if writable(t, "name") {
		u.Name = &scim.Name{GivenName: "Kit", FamilyName: "Full"}
	}
	if writable(t, "emails") {
		u.Emails = []scim.Email{{Value: "kit.full@example.com", Type: "work", Primary: true}, {Value: "kit@home.example", Type: "home"}}
	}
	if writable(t, "phoneNumbers") {
		u.PhoneNumbers = []scim.PhoneNumber{{Value: "+30 210 0000000", Type: "work"}}
	}
	if writable(t, "addresses") {
		u.Addresses = []scim.Address{{Locality: "Athens", Country: "GR", Type: "work", Primary: true}}
	}
	if writable(t, "roles") {
		u.Roles = []scim.Role{{Value: "kit-role"}}
	}
	if t.SchemaFor(scim.SchemaEnterpriseUser) != nil {
		_ = u.SetEnterprise(&scim.EnterpriseUser{Department: "Kit", EmployeeNumber: "701984", Manager: &scim.Manager{Value: "kit-manager"}})
	}
	if !t.DropUnregistered {
		_ = scim.SetExtension(&u.Extensions, "urn:scimtest:params:scim:schemas:extension:kit:2.0:User", json.RawMessage(`{"badge":9007199254740993}`))
	}
	return u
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
	if !typ.DropUnregistered {
		const urn = "urn:scimtest:params:scim:schemas:extension:kit:2.0:Group"
		state := func(name, data string) *scim.Group {
			g := &scim.Group{DisplayName: name}
			_ = scim.SetExtension(&g.Extensions, urn, json.RawMessage(data))
			return g
		}
		compare := func(check, id string, sent *scim.Group) {
			c.settle()
			got, err := b.Groups.Get(ctx, id, scim.GetOptions{})
			if err != nil || got == nil {
				fail("get", "%v", err)
				return
			}
			want, _ := doc.Groups.From(sent)
			have, _ := doc.Groups.From(got)
			for _, what := range missing(want, have) {
				fail(check, "%s was given to the store and is not in what Get returns (a store with columns needs one JSON column for scim.Group.Extensions; a type that does not keep such data says so with DropUnregistered)", what)
			}
		}
		created, err := b.Groups.Create(ctx, state("Kit Extension", `{"cost":9007199254740993}`))
		if err != nil || created == nil {
			fail("create", "a group with an extension: %v", err)
			return out
		}
		compare("a full read returns what was stored", created.ID, state("Kit Extension", `{"cost":9007199254740993}`))
		if _, err := b.Groups.Replace(ctx, created.ID, state("Kit Extension Again", `{"cost":1}`), scim.ReplaceOptions{}); err != nil {
			fail("replace", "%v", err)
		} else {
			compare("a Replace stores the whole new state", created.ID, state("Kit Extension Again", `{"cost":1}`))
		}
	}
	if !writable(typ, "members") {
		return out
	}
	created, err := b.Groups.Create(ctx, &scim.Group{DisplayName: "Kit With Members", Members: []scim.MemberRef{{Value: "kit-m1", Display: "One"}, {Value: "kit-m2"}}})
	if err != nil {
		fail("create", "%v", err)
		return out
	}
	c.settle()
	if got, err := b.Groups.Get(ctx, created.ID, scim.GetOptions{}); err != nil || len(got.Members) != 2 {
		fail("create stores the members a group arrives with", "a group created with 2 members has %d (%v)", len(got.Members), err)
	}
	// The response does not want the members; the filter needs them
	f, _ := scim.ParseFilter(`members.value eq "kit-m2"`, scim.ParseOptions{Type: typ})
	page, err := b.Groups.List(ctx, scim.Query{Filter: f, StartIndex: 1, Count: 10, Attributes: scim.Except("members")})
	if !errors.Is(err, scim.ErrInvalidFilter) && (err != nil || page.Total != 1) {
		fail("a filter sees attributes the response leaves out", `members.value eq "kit-m2" with excludedAttributes=members matched %d groups, want 1 (%v): the store skipped the members and then filtered on them; ask Query.Needs`, page.Total, err)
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
	created, err := replicas[0].Create(ctx, kinds[0], map[string]any{"displayName": "Kit Write Path"})
	if err != nil {
		return []Finding{{"Group/write path", "create: " + err.Error()}}
	}
	c.settle()
	const writers = 8
	var wg sync.WaitGroup
	errs := make([]error, writers)
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc, k := replicas[i%2], kinds[i%2]
			body := fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"value":"kit-member-%d"}]}]}`, i)
			var ops []patch.Op
			if ops, errs[i] = svc.DecodePatch(k, []byte(body)); errs[i] == nil {
				_, errs[i] = svc.Patch(ctx, k, created.Doc.ID(), ops, service.Precondition{})
			}
		}()
	}
	wg.Wait()
	c.settle()
	final, err := replicas[0].Get(ctx, kinds[0], created.Doc.ID(), scim.Projection{})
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
		case !present[fmt.Sprintf("kit-member-%d", i)]:
			out = append(out, Finding{"Group/no update is lost", fmt.Sprintf("the PATCH that added kit-member-%d answered success and the member is not in the group", i)})
		}
	}
	return out
}

// checkMembers checks a member store.
func checkMembers(c *config, b scim.Backend) (out []Finding) {
	ctx := context.Background()
	fail := func(check, format string, args ...any) {
		out = append(out, Finding{"Members/" + check, fmt.Sprintf(format, args...)})
	}
	g, err := b.Groups.Create(ctx, &scim.Group{DisplayName: "Kit Members"})
	other, err2 := b.Groups.Create(ctx, &scim.Group{DisplayName: "Kit Members Other"})
	if err != nil || err2 != nil {
		fail("create", "%v %v", err, err2)
		return out
	}
	read := func() *scim.Group {
		c.settle()
		got, err := b.Groups.Get(ctx, g.ID, scim.GetOptions{})
		if err != nil {
			fail("get", "%v", err)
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
		if got := read(); len(got.Members) != want {
			fail(check, "the group has %d members, want %d", len(got.Members), want)
		}
		return after
	}
	a, second := scim.MemberRef{Value: "kit-a", Display: "A as first stored"}, scim.MemberRef{Value: "kit-b"}
	v1 := change("add", scim.MemberChange{Add: []scim.MemberRef{a, second}}, 2)
	if v1.Meta.Version == g.Meta.Version {
		fail("a change of members changes the version", "version stayed %q", v1.Meta.Version)
	}

	// A change that changes nothing changes nothing: not the stored member,
	// and not the version, so a client that repeats a request keeps its ETag
	again := change("adding a member that is present changes nothing", scim.MemberChange{Add: []scim.MemberRef{{Value: "kit-a", Display: "A again"}}}, 2)
	absent := change("removing a member that is absent changes nothing", scim.MemberChange{Remove: []string{"kit-zzz"}}, 2)
	if again.Meta.Version != v1.Meta.Version || absent.Meta.Version != v1.Meta.Version {
		fail("a member change that changes nothing leaves the version", "version %q, then %q after adding a present member and %q after removing an absent one", v1.Meta.Version, again.Meta.Version, absent.Meta.Version)
	}
	for _, m := range read().Members {
		if m.Value == "kit-a" && m.Display != "A as first stored" {
			fail("adding a member that is present changes nothing", "the stored member's display became %q", m.Display)
		}
	}

	// Member values compare with case: two ids that differ only in case
	// are two members (two Salesforce ids can), and removing one leaves the
	// other. With a member store this comparison is the store's.
	change("member values compare with case", scim.MemberChange{Add: []scim.MemberRef{{Value: "0015000000Abcde"}, {Value: "0015000000aBcde"}}}, 4)
	change("member values compare with case", scim.MemberChange{Remove: []string{"0015000000Abcde"}}, 3)
	for _, m := range read().Members {
		if m.Value == "0015000000Abcde" {
			fail("member values compare with case", "the member that was removed is still there")
		}
	}
	change("remove", scim.MemberChange{Remove: []string{"kit-a", "0015000000aBcde"}}, 1)
	v2 := change("replace all", scim.MemberChange{ReplaceAll: true, Add: []scim.MemberRef{a, second, {Value: "kit-c"}}}, 3)

	if _, err := b.Members.ChangeMembers(ctx, g.ID, scim.MemberChange{Add: []scim.MemberRef{{Value: "kit-d"}}, ExpectedVersion: v1.Meta.Version}); !errors.Is(err, scim.ErrVersionMismatch) {
		fail("the expected version is compared", "a stale version returned %v", err)
	} else if got := read(); len(got.Members) != 3 || got.Meta.Version != v2.Meta.Version {
		fail("a refused change has no effect", "after a change with a stale version the group has %d members at version %q", len(got.Members), got.Meta.Version)
	}
	if _, err := b.Members.ChangeMembers(ctx, "kit-no-such-group", scim.MemberChange{Add: []scim.MemberRef{a}}); !errors.Is(err, scim.ErrNotFound) {
		fail("a missing group is ErrNotFound", "got %v", err)
	}
	// Attributes and members change together or not at all. A backend with
	// unique group names must refuse this name, and then must not have
	// added the member either.
	count := 3
	clash := scim.MemberChange{Attributes: &scim.Group{DisplayName: other.DisplayName}, Add: []scim.MemberRef{{Value: "kit-e"}}}
	switch _, err := b.Members.ChangeMembers(ctx, g.ID, clash); {
	case err == nil:
		count = 4 // names are not unique here: the whole change was applied
	case !errors.Is(err, scim.ErrUniqueness):
		fail("attributes and members together", "got %v", err)
	}
	if got := read(); len(got.Members) != count {
		fail("attributes and members change in one atomic step", "the group has %d members, want %d", len(got.Members), count)
	}
	renamed := change("attributes and members together", scim.MemberChange{Attributes: &scim.Group{DisplayName: "Kit Members Renamed"}, Remove: []string{"kit-c"}}, count-1)
	if renamed.DisplayName != "Kit Members Renamed" {
		fail("attributes and members together", "displayName is %q", renamed.DisplayName)
	}
	// Replace on the group store leaves the membership alone
	if _, err := b.Groups.Replace(ctx, g.ID, &scim.Group{DisplayName: "Kit Members Again", Members: []scim.MemberRef{{Value: "kit-ignored"}}}, scim.ReplaceOptions{}); err != nil {
		fail("replace", "%v", err)
	} else if got := read(); len(got.Members) != count-1 {
		fail("Replace leaves the membership as it is", "after a Replace the group has %d members, want %d", len(got.Members), count-1)
	}
	return out
}

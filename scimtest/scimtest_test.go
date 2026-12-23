package scimtest_test

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/marcelom97/scimgateway/v2/examples/sqlish"
	"github.com/marcelom97/scimgateway/v2/internal/memstore"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// The mutants: backends that each break one obligation of the contract.
// The kit must catch every one, by the check that names the obligation.
// v1's kit let four of five such plugins pass; the first version of this
// kit let five of the ones below pass.

type users = scim.Store[scim.User]
type groups = scim.Store[scim.Group]

// ignoresVersion writes whatever the expected version is
type ignoresVersion struct{ users }

func (m ignoresVersion) Replace(ctx context.Context, id string, u *scim.User, _ scim.ReplaceOptions) (*scim.User, error) {
	return m.users.Replace(ctx, id, u, scim.ReplaceOptions{})
}
func (m ignoresVersion) Delete(ctx context.Context, id string, _ scim.DeleteOptions) error {
	return m.users.Delete(ctx, id, scim.DeleteOptions{})
}

// twoSteps compares the version and then writes, in two steps: correct
// when requests come one at a time, and wrong when two come together
type twoSteps[T inmem.Resource] struct {
	scim.Store[T]
	version func(*T) string
}

func (m twoSteps[T]) Replace(ctx context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	if o.ExpectedVersion != "" {
		cur, err := m.Get(ctx, id, scim.GetOptions{})
		if err != nil {
			return nil, err
		}
		if m.version(cur) != o.ExpectedVersion {
			return nil, scim.ErrVersionMismatch
		}
		// A real store waits for its database here, so others run. This one
		// never waits, and with one CPU nothing would come in between.
		runtime.Gosched()
	}
	return m.Store.Replace(ctx, id, r, scim.ReplaceOptions{})
}

// writesThenRefuses stores a stale write and then reports the mismatch
type writesThenRefuses struct{ users }

func (m writesThenRefuses) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	out, err := m.users.Replace(ctx, id, u, o)
	if err == scim.ErrVersionMismatch {
		_, _ = m.users.Replace(ctx, id, u, scim.ReplaceOptions{})
	}
	return out, err
}

// nilForMissing reports a missing resource as no resource and no error
type nilForMissing struct{ users }

func (m nilForMissing) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	u, err := m.users.Get(ctx, id, o)
	if err != nil {
		return nil, nil
	}
	return u, nil
}

// sharesPointers returns the same value to every caller
type sharesPointers struct {
	users
	mu    *sync.Mutex
	cache map[string]*scim.User
}

func (m sharesPointers) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.cache[id]; ok {
		return u, nil
	}
	u, err := m.users.Get(ctx, id, o)
	if err == nil {
		m.cache[id] = u
	}
	return u, err
}

// ignoresFilter returns everything for a filter it does not know
type ignoresFilter struct{ users }

func (m ignoresFilter) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	if q.Filter != nil && !strings.HasPrefix(q.Filter.String(), "userName eq") {
		q.Filter = nil
	}
	return m.users.List(ctx, q)
}

// pushesDownWithCase answers a lookup by userName from an index that
// compares with case, as WHERE user_name = $1 does
type pushesDownWithCase struct{ users }

func (m pushesDownWithCase) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	c, ok := q.Filter.(scim.Compare)
	value, isString := c.Value.(string)
	if !ok || !isString || c.Op != scim.OpEq || c.Path.Name != "userName" {
		return m.users.List(ctx, q)
	}
	all, err := m.users.List(ctx, scim.Query{StartIndex: 1, Count: 1000})
	if err != nil {
		return all, err
	}
	var narrowed []*scim.User
	for _, u := range all.Resources {
		if u.UserName == value {
			narrowed = append(narrowed, u)
		}
	}
	return inmem.List(narrowed, q)
}

// pushesDownWithoutCase answers a lookup by externalId from an index that
// ignores case, as WHERE lower(external_id) = lower($1) does
type pushesDownWithoutCase struct{ users }

func (m pushesDownWithoutCase) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	c, ok := q.Filter.(scim.Compare)
	value, isString := c.Value.(string)
	if !ok || !isString || c.Op != scim.OpEq || c.Path.Name != "externalId" {
		return m.users.List(ctx, q)
	}
	all, err := m.users.List(ctx, scim.Query{StartIndex: 1, Count: 1000})
	if err != nil {
		return all, err
	}
	var found []*scim.User
	for _, u := range all.Resources {
		if strings.EqualFold(u.ExternalID, value) {
			found = append(found, u)
		}
	}
	return scim.Page[scim.User]{Resources: found, Total: len(found)}, nil
}

// countsThePage reports the size of the page as the total
type countsThePage struct{ users }

func (m countsThePage) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	page, err := m.users.List(ctx, q)
	page.Total = len(page.Resources)
	return page, err
}

// ignoresPaging returns every match on every page
type ignoresPaging struct{ users }

func (m ignoresPaging) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	q.StartIndex, q.Count = 1, 1000
	return m.users.List(ctx, q)
}

// rewritesVersion changes the version of everything it returns
type rewritesVersion struct {
	users
	rewrite func(version string, o scim.GetOptions) string
}

func (m rewritesVersion) out(u *scim.User, err error, o scim.GetOptions) (*scim.User, error) {
	if u != nil && u.Meta != nil {
		u.Meta.Version = m.rewrite(u.Meta.Version, o)
	}
	return u, err
}
func (m rewritesVersion) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	u, err := m.users.Get(ctx, id, o)
	return m.out(u, err, o)
}
func (m rewritesVersion) Create(ctx context.Context, u *scim.User) (*scim.User, error) {
	created, err := m.users.Create(ctx, u)
	return m.out(created, err, scim.GetOptions{})
}

// dropsOnRead leaves stored data out of what it returns
type dropsOnRead struct {
	users
	drop func(*scim.User)
}

func (m dropsOnRead) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	u, err := m.users.Get(ctx, id, o)
	if u != nil {
		m.drop(u)
	}
	return u, err
}

func newUserTable(keep, hide bool, unique bool) *memstore.Table[scim.User] {
	cfg := memstore.Config[scim.User]{Head: func(u *scim.User) (*string, **scim.Meta) { return &u.ID, &u.Meta }}
	if unique {
		cfg.Unique = func(u *scim.User) string { return strings.ToLower(u.UserName) }
	}
	if keep {
		cfg.Keep = func(stored, next *scim.User) {
			if next.Password == "" {
				next.Password = stored.Password
			}
		}
	}
	if hide {
		cfg.Hide = func(u *scim.User) { u.Password = "" }
	}
	return memstore.NewTable(cfg)
}

// changesItsArgument has no column for extensions and says so by clearing
// them on the user it was handed. The argument is the store's to keep, so
// what the kit handed over cannot tell what was asked for.
type changesItsArgument struct{ users }

func (m changesItsArgument) Create(ctx context.Context, u *scim.User) (*scim.User, error) {
	u.Extensions = nil
	return m.users.Create(ctx, u)
}
func (m changesItsArgument) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	u.Extensions = nil
	return m.users.Replace(ctx, id, u, o)
}

// changesOnReplace alters what a Replace stores and leaves Create alone
type changesOnReplace struct {
	users
	change func(stored, next *scim.User)
}

func (m changesOnReplace) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	stored, err := m.Get(ctx, id, scim.GetOptions{})
	if err != nil {
		return nil, err
	}
	next := *u
	m.change(stored, &next)
	return m.users.Replace(ctx, id, &next, o)
}

// rewritesSort declares Sort and sorts by something else
type rewritesSort struct {
	users
	rewrite func(*scim.Sort) *scim.Sort
}

func (m rewritesSort) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	if q.Sort != nil {
		q.Sort = m.rewrite(q.Sort)
	}
	return m.users.List(ctx, q)
}

// putsMissingValuesFirst sorts as SQLite and MySQL do: a resource without
// the value comes first when ascending
type putsMissingValuesFirst struct{ users }

func (m putsMissingValuesFirst) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	page, err := m.users.List(ctx, q)
	if err == nil && q.Sort != nil {
		slices.SortStableFunc(page.Resources, func(a, b *scim.User) int {
			rank := func(u *scim.User) int {
				if (u.DisplayName == "") != q.Sort.Descending {
					return 0
				}
				return 1
			}
			return rank(a) - rank(b)
		})
	}
	return page, err
}

// hasNoOrder returns its resources in another order on every call, as a
// query without ORDER BY may
type hasNoOrder struct{ users }

func (m hasNoOrder) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	if q.Sort != nil {
		return m.users.List(ctx, q)
	}
	all, err := m.users.List(ctx, scim.Query{Filter: q.Filter, StartIndex: 1, Count: 1000})
	if err != nil {
		return all, err
	}
	rand.Shuffle(len(all.Resources), func(i, j int) { all.Resources[i], all.Resources[j] = all.Resources[j], all.Resources[i] })
	start := min(q.StartIndex-1, len(all.Resources))
	all.Resources = all.Resources[start:min(start+q.Count, len(all.Resources))]
	return all, nil
}

// ---- groups and members ----

// dropsGroupExtensions has a JSON column for users and none for groups
type dropsGroupExtensions struct{ groups }

func (m dropsGroupExtensions) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.Group, error) {
	g, err := m.groups.Get(ctx, id, o)
	if g != nil {
		g.Extensions = nil
	}
	return g, err
}

// forgetsMembersOnCreate stores a new group without the members it came with
type forgetsMembersOnCreate struct{ groups }

func (m forgetsMembersOnCreate) Create(ctx context.Context, g *scim.Group) (*scim.Group, error) {
	without := *g
	without.Members = nil
	return m.groups.Create(ctx, &without)
}

// filtersWithoutMembers skips the members the response does not want and
// then filters in memory, on a filter that needed them
type filtersWithoutMembers struct{ groups }

func (m filtersWithoutMembers) List(ctx context.Context, q scim.Query) (scim.Page[scim.Group], error) {
	all, err := m.groups.List(ctx, scim.Query{StartIndex: 1, Count: 1000})
	if err != nil {
		return all, err
	}
	if !q.Attributes.Wants("members") { // should be q.Needs
		for _, g := range all.Resources {
			g.Members = nil
		}
	}
	return inmem.List(all.Resources, q)
}

// brokenMembers is a member store that breaks one promise
type brokenMembers struct {
	scim.MemberStore
	groups groups
	how    string
}

func (m brokenMembers) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	cur, err := m.groups.Get(ctx, id, scim.GetOptions{})
	if err != nil {
		return m.MemberStore.ChangeMembers(ctx, id, c)
	}
	switch m.how {
	case "folds case": // the database's default collation compares member_id without case
		for _, member := range cur.Members {
			for _, value := range c.Remove {
				if strings.EqualFold(member.Value, value) && member.Value != value {
					c.Remove = append(c.Remove, member.Value)
				}
			}
		}
	case "always bumps": // UPDATE groups SET version = version + 1, whatever changed
		if c.Attributes == nil {
			c.Attributes = &scim.Group{DisplayName: cur.DisplayName, ExternalID: cur.ExternalID}
		}
	case "upserts": // ON CONFLICT DO UPDATE
		var again []string
		for _, add := range c.Add {
			for _, member := range cur.Members {
				if member.Value == add.Value {
					again = append(again, add.Value)
				}
			}
		}
		if len(again) > 0 {
			if _, err := m.MemberStore.ChangeMembers(ctx, id, scim.MemberChange{Remove: again}); err != nil {
				return nil, err
			}
		}
	}
	return m.MemberStore.ChangeMembers(ctx, id, c)
}

func userVersion(u *scim.User) string   { return u.Meta.Version }
func groupVersion(g *scim.Group) string { return g.Meta.Version }

func TestTheKitPassesTheReferenceBackends(t *testing.T) {
	b := scimtest.NewMemoryBackend()
	if findings := scimtest.Check(func() scim.Backend { b = scimtest.NewMemoryBackend(); return b.Backend() },
		scimtest.VerifyPassword(func(id, password string) bool { return b.CheckPassword(id, password) })); len(findings) != 0 {
		t.Errorf("the memory backend breaks the contract: %v", findings)
	}
	if findings := scimtest.Check(func() scim.Backend { return sqlish.Open().For("acme") }, scimtest.WithoutPasswordCheck()); len(findings) != 0 {
		t.Errorf("the SQL-shaped backend breaks the contract: %v", findings)
	}
}

func TestTheKitCatchesEveryMutant(t *testing.T) {
	usersOf := func(wrap func(users) users) func() scim.Backend {
		return func() scim.Backend { return scim.Backend{Users: wrap(scimtest.NewMemoryBackend().Users)} }
	}
	groupsOf := func(wrap func(groups) groups) func() scim.Backend {
		return func() scim.Backend {
			b := scimtest.NewMemoryBackend()
			return scim.Backend{Users: b.Users, Groups: wrap(b.Groups)}
		}
	}
	membersOf := func(how string) func() scim.Backend {
		return func() scim.Backend {
			b := sqlish.Open().For("acme")
			b.Members = brokenMembers{b.Members, b.Groups, how}
			return b
		}
	}
	var passwords *scimtest.MemoryBackend
	withPasswords := func(keep, hide bool) (func() scim.Backend, scimtest.Option) {
		return func() scim.Backend {
				passwords = scimtest.NewMemoryBackend()
				passwords.Users = newUserTable(keep, hide, true)
				return scim.Backend{Users: passwords.Users}
			}, scimtest.VerifyPassword(func(id, password string) bool {
				return passwords.CheckPassword(id, password)
			})
	}
	leaks, verifyLeaks := withPasswords(true, false)
	wipes, verifyWipes := withPasswords(false, true)

	mutants := []struct {
		name    string
		backend func() scim.Backend
		caught  string // the check that must report it
		opts    []scimtest.Option
	}{
		{"Replace ignores the expected version", usersOf(func(b users) users { return ignoresVersion{b} }), "User/replace compares the version", nil},
		{"Delete ignores the expected version", usersOf(func(b users) users { return ignoresVersion{b} }), "User/delete compares the version", nil},
		{"users: compares the version, then writes, in two steps", usersOf(func(b users) users { return twoSteps[scim.User]{b, userVersion} }), "User/the version check and the write are one step", nil},
		{"groups: compares the version, then writes, in two steps", groupsOf(func(b groups) groups { return twoSteps[scim.Group]{b, groupVersion} }), "Group/the version check and the write are one step", nil},
		{"stores a write it then refuses", usersOf(func(b users) users { return writesThenRefuses{b} }), "User/a refused write has no effect", nil},
		{"a missing resource is nil, nil", usersOf(func(b users) users { return nilForMissing{b} }), "User/a missing resource is ErrNotFound", nil},
		{"returns its stored pointers", usersOf(func(b users) users { return sharesPointers{b, &sync.Mutex{}, map[string]*scim.User{}} }), "User/a store returns copies", nil},
		{"ignores filters it does not know", usersOf(func(b users) users { return ignoresFilter{b} }), "User/a filter is answered exactly or refused", nil},
		{"looks a userName up with case", usersOf(func(b users) users { return pushesDownWithCase{b} }), "User/a lookup compares as the schema says", nil},
		{"looks an externalId up without case", usersOf(func(b users) users { return pushesDownWithoutCase{b} }), "User/a lookup compares as the schema says", nil},
		{"reports the page size as the total", usersOf(func(b users) users { return countsThePage{b} }), "User/list pages exactly", nil},
		{"ignores startIndex and count", usersOf(func(b users) users { return ignoresPaging{b} }), "User/list pages exactly", nil},
		{"sets no version", usersOf(func(b users) users {
			return rewritesVersion{b, func(string, scim.GetOptions) string { return "" }}
		}), "User/create sets id and meta", nil},
		{"passes an upstream ETag through with its quotes", usersOf(func(b users) users {
			return rewritesVersion{b, func(v string, _ scim.GetOptions) string { return `W/"` + v + `"` }}
		}), "User/a version can be an ETag", nil},
		{"the version depends on the projection", usersOf(func(b users) users {
			return rewritesVersion{b, func(v string, o scim.GetOptions) string {
				if !o.Attributes.All() {
					return v + "-partial"
				}
				return v
			}}
		}), "User/the version does not depend on the projection", nil},
		{"userName is not unique", func() scim.Backend { return scim.Backend{Users: newUserTable(true, true, false)} }, "User/userName is unique", nil},
		{"Get returns the password", leaks, "User/a store returns no password", []scimtest.Option{verifyLeaks}},
		{"Replace wipes the stored password", wipes, "User/a Replace without a password keeps the stored one", []scimtest.Option{verifyWipes}},
		{"drops extension data: a store with columns and no JSON column", usersOf(func(b users) users {
			return dropsOnRead{b, func(u *scim.User) { u.Extensions = map[string]json.RawMessage{} }}
		}), "User/a full read returns what was stored", nil},
		{"a full read leaves out a stored attribute", usersOf(func(b users) users {
			return dropsOnRead{b, func(u *scim.User) { u.Emails = nil }}
		}), "User/a full read returns what was stored", nil},
		{"drops extension data from the object it is handed", usersOf(func(b users) users { return changesItsArgument{b} }), "User/a full read returns what was stored", nil},
		{"Replace drops extension data", usersOf(func(b users) users {
			return changesOnReplace{b, func(_, next *scim.User) { next.Extensions = nil }}
		}), "User/a Replace stores the whole new state", nil},
		{"Replace keeps what the new state leaves out: COALESCE($2, title)", usersOf(func(b users) users {
			return changesOnReplace{b, func(stored, next *scim.User) {
				if next.Title == "" {
					next.Title = stored.Title
				}
			}}
		}), "User/a Replace stores the whole new state", nil},
		{"declares Sort and ignores it", usersOf(func(b users) users {
			return rewritesSort{b, func(*scim.Sort) *scim.Sort { return nil }}
		}), "User/a declared sort is honoured", nil},
		{"ignores the direction of a sort", usersOf(func(b users) users {
			return rewritesSort{b, func(s *scim.Sort) *scim.Sort { return &scim.Sort{By: s.By} }}
		}), "User/a declared sort is honoured", nil},
		{"sorts with case what compares without", usersOf(func(b users) users {
			return rewritesSort{b, func(s *scim.Sort) *scim.Sort {
				withCase := *s
				withCase.By.Attr.CaseExact = true
				return &withCase
			}}
		}), "User/a declared sort is honoured", nil},
		{"sorts a missing value to the wrong end", usersOf(func(b users) users { return putsMissingValuesFirst{b} }), "User/a declared sort is honoured", nil},
		{"returns another order on every call", usersOf(func(b users) users { return hasNoOrder{b} }), "User/the order is the same on every call", nil},
		{"keeps passwords and cannot show it", wipes, "User/a password can be tried", nil},
		{"groups: drops extension data", groupsOf(func(b groups) groups { return dropsGroupExtensions{b} }), "Group/a full read returns what was stored", nil},
		{"a new group loses the members it came with", groupsOf(func(b groups) groups { return forgetsMembersOnCreate{b} }), "Group/create stores the members a group arrives with", nil},
		{"skips the members and then filters on them", groupsOf(func(b groups) groups { return filtersWithoutMembers{b} }), "Group/a filter sees attributes the response leaves out", nil},
		{"member store: removes a member that differs only in case", membersOf("folds case"), "Members/member values compare with case", nil},
		{"member store: a change that changes nothing bumps the version", membersOf("always bumps"), "Members/a member change that changes nothing leaves the version", nil},
		{"member store: adding a present member rewrites it", membersOf("upserts"), "Members/adding a member that is present changes nothing", nil},
	}
	for _, m := range mutants {
		t.Run(m.name, func(t *testing.T) {
			findings := scimtest.Check(m.backend, m.opts...)
			for _, f := range findings {
				if f.Check == m.caught {
					return
				}
			}
			t.Errorf("the kit did not report %q; it reported %v", m.caught, findings)
		})
	}
	t.Logf("%d mutants, each caught by the check that names its obligation", len(mutants))
}

// A backend that is honest about what it does not store passes. The first
// version of this kit wrote displayName whatever the backend's type said,
// and so failed a correct proxy with two findings that were false.
func TestTheKitFollowsTheBackendsOwnSchema(t *testing.T) {
	narrow := func() scim.Backend {
		t := scim.UserType()
		for _, name := range []string{"displayName", "nickName", "title", "userType", "profileUrl", "preferredLanguage", "locale", "timezone",
			"password", "phoneNumbers", "ims", "photos", "addresses", "entitlements", "roles", "x509Certificates", "externalId"} {
			t.Remove(name)
		}
		t.Extensions = nil        // no enterprise extension
		t.DropUnregistered = true // and nowhere to keep any other
		return scim.Backend{Users: scimtest.NewMemoryBackend().Users, UserType: t}
	}
	if findings := scimtest.Check(narrow); len(findings) != 0 {
		t.Errorf("a users-only backend with a narrowed schema: %v", findings)
	}
}

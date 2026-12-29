package scimtest_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/marcelom97/scimgateway/v2/internal/memstore"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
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

// numericVersions does what WHERE version = $2::bigint does with a text that
// is no such number
type numericVersions struct{ users }

func readVersion(v string) error {
	if _, err := strconv.ParseInt(v, 10, 64); v != "" && err != nil {
		return errors.New("invalid input syntax for type bigint")
	}
	return nil
}

func (b numericVersions) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	if err := readVersion(o.ExpectedVersion); err != nil {
		return nil, err
	}
	return b.users.Replace(ctx, id, u, o)
}

func (b numericVersions) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	if err := readVersion(o.ExpectedVersion); err != nil {
		return err
	}
	return b.users.Delete(ctx, id, o)
}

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
		// A real store waits for its database here, and others run. To yield
		// the processor is not enough: at times nobody else is ready.
		time.Sleep(time.Millisecond)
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
func (m rewritesVersion) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	created, err := m.users.Create(ctx, u, o)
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
		cfg.Keep = func(stored, next *scim.User) error {
			if next.Password == "" {
				next.Password = stored.Password
			}
			return nil
		}
	}
	if hide {
		cfg.Hide = func(u *scim.User) { u.Password = "" }
	}
	return memstore.NewTable(cfg)
}

// cached keeps what a Get returned, by id, until a Replace
type cached[T inmem.Resource] struct {
	scim.Store[T]
	forgetsDelete bool
	cut           func(*T, scim.Projection) // what a projection leaves out

	mu   sync.Mutex
	rows map[string]T
}

func (c *cached[T]) Get(ctx context.Context, id string, o scim.GetOptions) (*T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.rows[id]; ok {
		return &r, nil
	}
	r, err := c.Store.Get(ctx, id, o)
	if err != nil {
		return nil, err
	}
	if c.cut != nil {
		c.cut(r, o.Attributes)
	}
	if c.rows == nil {
		c.rows = map[string]T{}
	}
	c.rows[id] = *r
	out := *r
	return &out, nil
}

func (c *cached[T]) Replace(ctx context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.rows, id)
	return c.Store.Replace(ctx, id, r, o)
}

func (c *cached[T]) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.forgetsDelete {
		delete(c.rows, id)
	}
	return c.Store.Delete(ctx, id, o)
}

// movesWhatIsWritten lists in the order of the last write, as PostgreSQL
// tends to when nothing tells it an order
type movesWhatIsWritten struct {
	users
	lastFirst bool
}

func (m movesWhatIsWritten) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	if q.Sort != nil {
		return m.users.List(ctx, q)
	}
	all, err := m.users.List(ctx, scim.Query{Filter: q.Filter, StartIndex: 1, Count: 1000})
	if err != nil {
		return all, err
	}
	slices.SortFunc(all.Resources, func(a, b *scim.User) int { return a.Meta.LastModified.Compare(*b.Meta.LastModified) })
	if m.lastFirst {
		slices.Reverse(all.Resources)
	}
	from := min(q.StartIndex-1, len(all.Resources))
	all.Resources = all.Resources[from:min(from+q.Count, len(all.Resources))]
	return all, nil
}

type listsWithoutVersion struct{ users }

func (l listsWithoutVersion) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	page, err := l.users.List(ctx, q)
	for _, u := range page.Resources {
		u.Meta.Version = ""
	}
	return page, err
}

// changesItsArgument has no column for extensions and says so by clearing
// them on the user it was handed. The argument is the store's to keep, so
// what the kit handed over cannot tell what was asked for.
type changesItsArgument struct{ users }

func (m changesItsArgument) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	u.Extensions = nil
	return m.users.Create(ctx, u, o)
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

func (m forgetsMembersOnCreate) Create(ctx context.Context, g *scim.Group, o scim.CreateOptions) (*scim.Group, error) {
	without := *g
	without.Members = nil
	return m.groups.Create(ctx, &without, o)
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

// keepsMembers is a group store beside a member store whose Replace writes the
// group's own columns and forgets the rows of its members
type keepsMembers struct{ groups }

func (g keepsMembers) Replace(ctx context.Context, id string, next *scim.Group, o scim.ReplaceOptions) (*scim.Group, error) {
	stored, err := g.Get(ctx, id, scim.GetOptions{})
	if err != nil {
		return nil, err
	}
	next.Members = stored.Members
	return g.groups.Replace(ctx, id, next, o)
}

// cachesNames answers a Get that needs no members from a cache nobody clears
type cachesNames struct {
	groups
	cache *sync.Map
}

func (g cachesNames) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.Group, error) {
	if o.Attributes.Wants("members") {
		return g.groups.Get(ctx, id, o)
	}
	if hit, ok := g.cache.Load(id); ok {
		r := *hit.(*scim.Group)
		return &r, nil
	}
	r, err := g.groups.Get(ctx, id, o)
	if err == nil {
		kept := *r
		g.cache.Store(id, &kept)
	}
	return r, err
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
	case "forgets attributes that come alone":
		if len(c.Add)+len(c.Remove) == 0 && !c.ReplaceAll {
			c.Attributes = nil
		}
	case "gives attributes that come alone a version and nothing else":
		if len(c.Add)+len(c.Remove) == 0 && !c.ReplaceAll && c.Attributes != nil {
			c.Attributes = &scim.Group{DisplayName: cur.DisplayName, ExternalID: cur.ExternalID}
		}
	case "does not compare for attributes that come alone":
		if len(c.Add)+len(c.Remove) == 0 && !c.ReplaceAll {
			c.ExpectedVersion = ""
		}
	case "compares in two steps":
		if c.ExpectedVersion != "" {
			if cur.Meta.Version != c.ExpectedVersion {
				return nil, scim.ErrVersionMismatch
			}
			time.Sleep(time.Millisecond) // see twoSteps
			c.ExpectedVersion = ""
		}
	case "merges attributes": // UPDATE groups SET external_id = COALESCE(NULLIF($3, ''), external_id)
		if c.Attributes != nil && c.Attributes.ExternalID == "" {
			c.Attributes.ExternalID = cur.ExternalID
		}
	case "takes an empty list for no list":
		if len(c.Add) == 0 {
			c.ReplaceAll = false
		}
	case "wants no members in the attributes":
		if c.Attributes != nil && c.Attributes.Members != nil {
			return nil, errors.New("Attributes.Members is empty, says the contract")
		}
	case "always bumps": // UPDATE groups SET version = version + 1, whatever changed
		if c.Attributes == nil {
			c.Attributes = &scim.Group{DisplayName: cur.DisplayName, ExternalID: cur.ExternalID}
		}
	case "numeric versions":
		if err := readVersion(c.ExpectedVersion); err != nil {
			return nil, err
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
		{"cannot read a version it did not give out", usersOf(func(b users) users { return numericVersions{b} }), "User/an expected version can be any text", nil},
		{"members: cannot read a version it did not give out", membersOf("numeric versions"), "Members/an expected version can be any text", nil},
		{"users: compares the version, then writes, in two steps", usersOf(func(b users) users { return twoSteps[scim.User]{b, userVersion} }), "User/the version check and the write are one step", nil},
		{"groups: compares the version, then writes, in two steps", groupsOf(func(b groups) groups { return twoSteps[scim.Group]{b, groupVersion} }), "Group/the version check and the write are one step", nil},
		{"keeps the first e-mail address and drops the others", usersOf(func(b users) users {
			return hooked{users: b, write: func(_ string, u *scim.User) error { u.Emails = u.Emails[:min(1, len(u.Emails))]; return nil }}
		}), "User/a full read returns what was stored", nil},
		{"stores a write it then refuses", usersOf(func(b users) users { return writesThenRefuses{b} }), "User/a refused write has no effect", nil},
		{"members: Replace of the group store leaves them alone", func() scim.Backend {
			b := sqlish.Open().For("acme")
			b.Groups = keepsMembers{b.Groups}
			return b
		}, "Group/a Replace stores the whole new state", nil},
		{"reads a user from a replica that lags", usersOf(func(b users) users { return &lags[scim.User]{Store: b} }), "User/a Get sees every write that is done", nil},
		{"reads a group from a replica that lags", groupsOf(func(b groups) groups { return &lags[scim.Group]{Store: b} }), "Group/a Get sees every write that is done", nil},
		{"reads a group from a cache that a change of members does not touch", func() scim.Backend {
			b := sqlish.Open().For("acme")
			b.Groups = &lags[scim.Group]{Store: b.Groups, members: true}
			return b
		}, "Members/a Get sees every write that is done", nil},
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
		{"numbers users and groups from 1, each", func() scim.Backend {
			b := scimtest.NewMemoryBackend().Backend()
			b.Users, b.Groups = &numbered[scim.User]{Store: b.Users, id: func(u *scim.User) *string { return &u.ID }, page: inmem.List[scim.User]}, &numbered[scim.Group]{Store: b.Groups, id: func(g *scim.Group) *string { return &g.ID }, page: inmem.List[scim.Group]}
			return b
		}, "Group/an id is not the id of a user as well", nil},
		{"groups: drops extension data", groupsOf(func(b groups) groups { return dropsGroupExtensions{b} }), "Group/a full read returns what was stored", nil},
		{"a new group loses the members it came with", groupsOf(func(b groups) groups { return forgetsMembersOnCreate{b} }), "Group/create stores the members a group arrives with", nil},
		{"skips the members and then filters on them", groupsOf(func(b groups) groups { return filtersWithoutMembers{b} }), "Group/a filter sees attributes the response leaves out", nil},
		{"member store: forgets attributes that come alone", membersOf("forgets attributes that come alone"), "Members/attributes alone are written", nil},
		{"member store: gives attributes that come alone a version and nothing else", membersOf("gives attributes that come alone a version and nothing else"), "Members/attributes alone are written", nil},
		{"member store: does not compare for attributes that come alone", membersOf("does not compare for attributes that come alone"), "Members/the expected version is compared for attributes alone", nil},
		{"member store: merges attributes", membersOf("merges attributes"), "Members/attributes are the whole new state", nil},
		{"member store: takes an empty list for no list", membersOf("takes an empty list for no list"), "Members/replace all with nobody", nil},
		{"member store: a group without its members comes from a cache", func() scim.Backend {
			b := sqlish.Open().For("acme")
			b.Groups = cachesNames{b.Groups, &sync.Map{}}
			return b
		}, "Members/a Get sees every write that is done", nil},
		{"active is a column that is NOT NULL DEFAULT 0", usersOf(func(b users) users {
			return changesOnReplace{b, func(_, next *scim.User) {
				if next.Active == nil {
					next.Active = scim.Bool(false)
				}
			}}
		}), "User/a Replace without active disables nobody", nil},
		{"active is a column that is NOT NULL DEFAULT 1", usersOf(func(b users) users {
			return changesOnReplace{b, func(_, next *scim.User) {
				if next.Active == nil {
					next.Active = scim.Bool(true)
				}
			}}
		}), "User/a Replace without active enables nobody", nil},
		{"the last change comes first", usersOf(func(b users) users { return movesWhatIsWritten{b, true} }), "User/a write between two pages moves nothing", nil},
		{"userName is unique as it is written", func() scim.Backend {
			return scim.Backend{Users: memstore.NewTable(memstore.Config[scim.User]{
				Head:   func(u *scim.User) (*string, **scim.Meta) { return &u.ID, &u.Meta },
				Unique: func(u *scim.User) string { return u.UserName },
				Hide:   func(u *scim.User) { u.Password = "" },
			})}
		}, "User/userName is unique without case", nil},
		{"a cache that Delete forgets", usersOf(func(b users) users { return &cached[scim.User]{Store: b, forgetsDelete: true} }), "User/a deleted resource is gone", nil},
		{"a cache by id that a projected read fills", usersOf(func(b users) users {
			return &cached[scim.User]{Store: b, cut: func(u *scim.User, p scim.Projection) {
				if !p.Wants("displayName") {
					u.DisplayName = ""
				}
			}}
		}), "User/a full read is whole after a shorter one", nil},
		{"groups: a cache by id that a projected read fills", groupsOf(func(b groups) groups {
			return &cached[scim.Group]{Store: b, cut: func(g *scim.Group, p scim.Projection) {
				if !p.Wants("members") {
					g.Members = nil
				}
			}}
		}), "Group/a full read is whole after a shorter one", nil},
		{"no ORDER BY: what is written moves to the end", usersOf(func(b users) users { return movesWhatIsWritten{b, false} }), "User/a write between two pages moves nothing", nil},
		{"displayName VARCHAR(64), and the database cuts", usersOf(func(b users) users {
			return hooked{users: b, write: func(_ string, u *scim.User) error {
				u.DisplayName = u.DisplayName[:min(64, len(u.DisplayName))]
				return nil
			}}
		}), "User/a long text is stored whole or refused", nil},
		{"List leaves out the version", usersOf(func(b users) users { return listsWithoutVersion{b} }), "User/a listed resource has its version", nil},
		{"member store: compares the version, then writes, in two steps", membersOf("compares in two steps"), "Members/the version check and the write are one step", nil},
		{"member store: removes a member that differs only in case", membersOf("folds case"), "Members/member values compare with case", nil},
		{"member store: a change that changes nothing bumps the version", membersOf("always bumps"), "Members/a member change that changes nothing leaves the version", nil},
		{"member store: adding a present member rewrites it", membersOf("upserts"), "Members/adding a member that is present changes nothing", nil},
	}
	for _, m := range mutants {
		t.Run(m.name, func(t *testing.T) {
			findings := scimtest.Check(m.backend, append(m.opts, scimtest.WithoutFilters())...)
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

// What a finding says is all that the author of a backend has to go by
func TestFindingsSayWhatIsWrong(t *testing.T) {
	out := func(change func(*scim.User)) func() scim.Backend {
		return func() scim.Backend {
			b := scimtest.NewMemoryBackend().Backend()
			b.Users, b.Groups = hooked{users: b.Users, out: change}, nil
			return b
		}
	}
	for _, c := range []struct {
		name, check string
		change      func(*scim.User)
		says        []string
	}{
		{"no version", "User/create sets id and meta", func(u *scim.User) { u.Meta.Version = "" }, []string{"has no meta.version"}},
		{"a role without its type", "User/a full read returns what was stored", func(u *scim.User) {
			for i := range u.Roles {
				u.Roles[i].Type = ""
			}
		}, []string{"attribute roles", `"type":"kit roles.type 1"`, `returns [{"display":"kit roles.display 1","primary":true,"value":"kit roles.value 1"}]`}},
	} {
		var details []string
		for _, f := range scimtest.Check(out(c.change)) {
			if f.Check == c.check {
				details = append(details, f.Detail)
			}
		}
		all := strings.Join(details, "\n")
		for _, want := range c.says {
			if !strings.Contains(all, want) {
				t.Errorf("%s: no finding says %q: %s", c.name, want, all)
			}
		}
	}
	// The hint about columns and types comes once, not with each attribute
	findings := scimtest.Check(out(func(u *scim.User) {
		*u = scim.User{ID: u.ID, Meta: u.Meta, UserName: u.UserName, DisplayName: u.DisplayName, Password: u.Password}
	}))
	hints := 0
	for _, f := range findings {
		hints += strings.Count(f.Detail, "DropUnregistered")
	}
	if hints != 1 || len(findings) < 10 {
		t.Errorf("%d findings, %d of them with the hint, want it once", len(findings), hints)
	}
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

// lags answers a Get with what the resource was before its last Replace, as a
// replica that is one write behind does. With members set it is up to date
// after a Replace, and not after a change of the members.
type lags[T inmem.Resource] struct {
	scim.Store[T]
	members bool

	mu     sync.Mutex
	before map[string]*T
}

func (l *lags[T]) Get(ctx context.Context, id string, o scim.GetOptions) (*T, error) {
	now, err := l.Store.Get(ctx, id, o)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if old := l.before[id]; old != nil {
		r := *old
		return &r, nil
	}
	if l.members { // from now on, this is what the cache has
		l.remember(id, now)
	}
	r := *now
	return &r, nil
}

func (l *lags[T]) remember(id string, r *T) {
	if l.before == nil {
		l.before = map[string]*T{}
	}
	l.before[id] = r
}

func (l *lags[T]) Replace(ctx context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	before, err := l.Store.Get(ctx, id, scim.GetOptions{})
	if err != nil {
		return nil, err
	}
	stored, err := l.Store.Replace(ctx, id, r, o)
	if err == nil {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.remember(id, before); l.members {
			delete(l.before, id)
		}
	}
	return stored, err
}

// index lists what the store held when it was last brought up to date, as a
// search index beside a database does
type index struct {
	users
	rows *[]*scim.User
}

func (i index) List(_ context.Context, q scim.Query) (scim.Page[scim.User], error) {
	return inmem.List(*i.rows, q)
}

// A List may lag, if the test says how long to wait. Settle is called before
// every List that has to see a write.
func TestAListMayLagBehind(t *testing.T) {
	var all []index
	backend := func() scim.Backend {
		i := index{scimtest.NewMemoryBackend().Users, &[]*scim.User{}}
		all = append(all, i)
		return scim.Backend{Users: i}
	}
	update := func() {
		for _, i := range all {
			page, err := i.users.List(context.Background(), scim.Query{StartIndex: 1, Count: 10_000})
			if err != nil {
				t.Fatal(err)
			}
			*i.rows = page.Resources
		}
	}
	withoutPasswords := func() scim.Backend {
		b := backend()
		b.UserType = scim.UserType()
		b.UserType.Remove("password")
		return b
	}
	for _, f := range append(scimtest.Check(backend, scimtest.WithoutPasswordCheck(), scimtest.Settle(update)), scimtest.Check(withoutPasswords, scimtest.Settle(update))...) {
		t.Error(f)
	}
	if len(scimtest.Check(backend, scimtest.WithoutPasswordCheck())) == 0 {
		t.Error("the kit does not notice a List that lags when it is not told")
	}
}

// hooked is a user store with a few things changed. A nil hook changes
// nothing.
type hooked struct {
	users
	caps  func(*scim.Capabilities)
	write func(id string, u *scim.User) error // before Create (id "") and Replace
	list  func(q scim.Query) error
	out   func(*scim.User) // everything returned
}

func (h hooked) Capabilities() scim.Capabilities {
	c := h.users.Capabilities()
	if h.caps != nil {
		h.caps(&c)
	}
	return c
}
func (h hooked) give(u *scim.User, err error) (*scim.User, error) {
	if u != nil && h.out != nil {
		h.out(u)
	}
	return u, err
}
func (h hooked) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	return h.give(h.users.Get(ctx, id, o))
}
func (h hooked) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	if h.write != nil {
		if err := h.write("", u); err != nil {
			return nil, err
		}
	}
	return h.give(h.users.Create(ctx, u, o))
}
func (h hooked) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	if _, err := h.users.Get(ctx, id, scim.GetOptions{}); err == nil && h.write != nil {
		if err := h.write(id, u); err != nil {
			return nil, err
		}
	}
	return h.give(h.users.Replace(ctx, id, u, o))
}
func (h hooked) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	if h.list != nil {
		if err := h.list(q); err != nil {
			return scim.Page[scim.User]{}, err
		}
	}
	page, err := h.users.List(ctx, q)
	for _, u := range page.Resources {
		_, _ = h.give(u, nil)
	}
	return page, err
}

// hashed is a store whose backend has no version, such as a file or an API
// without ETags: it computes one from the content and compares it under a lock
// of its own
type hashed[T inmem.Resource] struct {
	scim.Store[T]
	meta    func(*T) *scim.Meta
	latency time.Duration
	mu      *sync.Mutex
}

// read returns the whole resource, which a store may do whatever was asked
// for, with the version of its content
func (s hashed[T]) read(ctx context.Context, id string) (*T, error) {
	time.Sleep(s.latency)
	r, err := s.Store.Get(ctx, id, scim.GetOptions{})
	if err != nil {
		return nil, err
	}
	s.meta(r).Version = inmem.ContentVersion(r)
	return r, nil
}

// compared runs a write if the version is the expected one, or none is
func (s hashed[T]) compared(ctx context.Context, id, expected string, write func() error) (*T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch now, err := s.read(ctx, id); {
	case err != nil:
		return nil, err
	case expected != "" && s.meta(now).Version != expected:
		return nil, scim.ErrVersionMismatch
	}
	if err := write(); err != nil {
		return nil, err
	}
	r, err := s.read(ctx, id)
	if errors.Is(err, scim.ErrNotFound) { // it was a Delete
		return nil, nil
	}
	return r, err
}

func (s hashed[T]) Get(ctx context.Context, id string, _ scim.GetOptions) (*T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read(ctx, id)
}

func (s hashed[T]) Create(ctx context.Context, r *T, o scim.CreateOptions) (*T, error) {
	created, err := s.Store.Create(ctx, r, o)
	if err != nil {
		return nil, err
	}
	s.meta(created).Version = inmem.ContentVersion(created)
	return created, nil
}

func (s hashed[T]) Replace(ctx context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	return s.compared(ctx, id, o.ExpectedVersion, func() error {
		_, err := s.Store.Replace(ctx, id, r, scim.ReplaceOptions{})
		return err
	})
}

func (s hashed[T]) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	_, err := s.compared(ctx, id, o.ExpectedVersion, func() error { return s.Store.Delete(ctx, id, scim.DeleteOptions{}) })
	return err
}

func (s hashed[T]) List(ctx context.Context, q scim.Query) (scim.Page[T], error) {
	q.Attributes = scim.Projection{} // the version is that of the whole resource
	page, err := s.Store.List(ctx, q)
	for _, r := range page.Resources {
		s.meta(r).Version = inmem.ContentVersion(r)
	}
	return page, err
}

// numbered gives out the ids of a sequence of its own, as a table with a
// serial column does
type numbered[T any] struct {
	scim.Store[T]
	id   func(*T) *string
	page func([]*T, scim.Query) (scim.Page[T], error)

	mu  sync.Mutex
	ids []string // the store's own, in the order of creation
}

func (n *numbered[T]) inner(id string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if i, err := strconv.Atoi(id); err == nil && i >= 1 && i <= len(n.ids) {
		return n.ids[i-1]
	}
	return id
}

func (n *numbered[T]) outer(r *T, err error) (*T, error) {
	if r != nil {
		n.mu.Lock()
		defer n.mu.Unlock()
		*n.id(r) = strconv.Itoa(slices.Index(n.ids, *n.id(r)) + 1)
	}
	return r, err
}

func (n *numbered[T]) Create(ctx context.Context, r *T, o scim.CreateOptions) (*T, error) {
	created, err := n.Store.Create(ctx, r, o)
	if err == nil {
		n.mu.Lock()
		n.ids = append(n.ids, *n.id(created))
		n.mu.Unlock()
	}
	return n.outer(created, err)
}

func (n *numbered[T]) Get(ctx context.Context, id string, o scim.GetOptions) (*T, error) {
	return n.outer(n.Store.Get(ctx, n.inner(id), o))
}

func (n *numbered[T]) Replace(ctx context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	return n.outer(n.Store.Replace(ctx, n.inner(id), r, o))
}

func (n *numbered[T]) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	return n.Store.Delete(ctx, n.inner(id), o)
}

func (n *numbered[T]) List(ctx context.Context, q scim.Query) (scim.Page[T], error) {
	all, err := n.Store.List(ctx, scim.Query{StartIndex: 1, Count: 1000})
	if err != nil {
		return all, err
	}
	for _, r := range all.Resources {
		_, _ = n.outer(r, nil)
	}
	return n.page(all.Resources, q)
}

// allKnown is the foreign key of a table of members
func allKnown(ctx context.Context, members []scim.MemberRef, u users) error {
	for _, m := range members {
		if _, err := u.Get(ctx, m.Value, scim.GetOptions{}); err != nil {
			return scim.Errorf(scim.ErrInvalidValue, "no user has the id %q", m.Value)
		}
	}
	return nil
}

// knownMembers refuses a group with a member who is no user
type knownMembers struct {
	groups
	users users
}

func (g knownMembers) Create(ctx context.Context, r *scim.Group, o scim.CreateOptions) (*scim.Group, error) {
	if err := allKnown(ctx, r.Members, g.users); err != nil {
		return nil, err
	}
	return g.groups.Create(ctx, r, o)
}

func (g knownMembers) Replace(ctx context.Context, id string, r *scim.Group, o scim.ReplaceOptions) (*scim.Group, error) {
	if _, err := g.Get(ctx, id, scim.GetOptions{}); err != nil {
		return nil, err
	}
	if err := allKnown(ctx, r.Members, g.users); err != nil {
		return nil, err
	}
	return g.groups.Replace(ctx, id, r, o)
}

type knownMemberStore struct {
	scim.MemberStore
	users users
}

func (m knownMemberStore) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	err := allKnown(ctx, c.Add, m.users)
	if err != nil { // a missing group and a stale version are noticed first
		c.Add = nil
		if _, first := m.MemberStore.ChangeMembers(ctx, id, scim.MemberChange{ExpectedVersion: c.ExpectedVersion}); first != nil {
			return nil, first
		}
		return nil, err
	}
	return m.MemberStore.ChangeMembers(ctx, id, c)
}

// needsExternalID refuses a group without one, as its GroupType says
type needsExternalID struct{ scim.MemberStore }

func (m needsExternalID) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	if c.Attributes != nil && c.Attributes.ExternalID == "" {
		return nil, scim.Errorf(scim.ErrInvalidValue, "externalId is required")
	}
	return m.MemberStore.ChangeMembers(ctx, id, c)
}

// hashedMembers changes the members of a hashed store under its lock
type hashedMembers struct {
	scim.MemberStore
	groups hashed[scim.Group]
}

func (m hashedMembers) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	return m.groups.compared(ctx, id, c.ExpectedVersion, func() error {
		c.ExpectedVersion = ""
		_, err := m.MemberStore.ChangeMembers(ctx, id, c)
		return err
	})
}

// bareMembers returns no more of a member than its id
type bareMembers struct{ groups }

func (g bareMembers) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.Group, error) {
	got, err := g.groups.Get(ctx, id, o)
	if got != nil {
		for i, m := range got.Members {
			got.Members[i] = scim.MemberRef{Value: m.Value}
		}
	}
	return got, err
}

func userMeta(u *scim.User) *scim.Meta   { return u.Meta }
func groupMeta(g *scim.Group) *scim.Meta { return g.Meta }

// The kit accuses no backend that keeps the contract in a way of its own
func TestTheKitPassesCorrectBackends(t *testing.T) {
	usersOf := func(typ *scim.ResourceType, wrap func(users) users) func() scim.Backend {
		return func() scim.Backend {
			b := scimtest.NewMemoryBackend(typ).Backend()
			b.Users, b.Groups = wrap(b.Users), nil
			return b
		}
	}
	// a unique index on a value, beside the one on userName
	index := func(key func(*scim.User) string) func() scim.Backend {
		return usersOf(nil, func(b users) users {
			var mu sync.Mutex
			return hooked{users: b, write: func(id string, u *scim.User) error {
				mu.Lock()
				defer mu.Unlock()
				page, _ := b.List(context.Background(), scim.Query{StartIndex: 1, Count: 1000})
				for _, other := range page.Resources {
					if other.ID != id && key(u) != "" && key(other) == key(u) {
						return scim.Errorf(scim.ErrUniqueness, "%s is taken", key(u))
					}
				}
				return nil
			}}
		})
	}
	required := func(name string, has func(*scim.User) bool) func() scim.Backend {
		typ := scim.UserType()
		typ.Attr(name).Required = true
		return usersOf(typ, func(b users) users {
			return hooked{users: b, write: func(_ string, u *scim.User) error {
				if !has(u) {
					return scim.Errorf(scim.ErrInvalidValue, "%s is required", name)
				}
				return nil
			}}
		})
	}
	noRename := func(typ *scim.ResourceType) func() scim.Backend {
		return usersOf(typ, func(b users) users {
			return hooked{users: b, write: func(id string, u *scim.User) error {
				if cur, err := b.Get(context.Background(), id, scim.GetOptions{}); err == nil && !strings.EqualFold(cur.UserName, u.UserName) {
					return scim.Errorf(scim.ErrInvalidValue, "userName cannot change")
				}
				return nil
			}}
		})
	}
	immutable := scim.UserType()
	immutable.Attr("userName").Mutability = scim.Immutable

	backends := map[string]func() scim.Backend{
		"a password policy": usersOf(nil, func(b users) users {
			return hooked{users: b, write: func(_ string, u *scim.User) error {
				has := func(is func(rune) bool) bool { return strings.ContainsFunc(u.Password, is) }
				if u.Password != "" && (len(u.Password) < 12 || !has(unicode.IsUpper) || !has(unicode.IsLower) || !has(unicode.IsDigit) || !has(unicode.IsPunct) || has(unicode.IsSpace)) {
					return scim.Errorf(scim.ErrInvalidValue, "the password is too simple")
				}
				return nil
			}}
		}),
		"a column that cannot hold a long text": usersOf(nil, func(b users) users {
			return hooked{users: b, write: func(_ string, u *scim.User) error {
				if len(u.DisplayName) > 64 {
					return scim.Errorf(scim.ErrInvalidValue, "displayName is too long")
				}
				return nil
			}}
		}),
		"active is true or false, and stays when a PUT does not say": usersOf(nil, func(b users) users {
			return changesOnReplace{b, func(stored, next *scim.User) {
				if next.Active == nil {
					next.Active = stored.Active
				}
			}}
		}),
		"a unique index on the first e-mail address": index(func(u *scim.User) string {
			if len(u.Emails) == 0 {
				return ""
			}
			return strings.ToLower(u.Emails[0].Value)
		}),
		"a unique index on externalId":   index(func(u *scim.User) string { return u.ExternalID }),
		"emails is required":             required("emails", func(u *scim.User) bool { return len(u.Emails) > 0 }),
		"name is required":               required("name", func(u *scim.User) bool { return u.Name != nil }),
		"userName cannot change":         noRename(nil),
		"userName is immutable":          noRename(immutable),
		"values that are never returned": usersOf(typeWithSecret(), func(b users) users { return b }),
		"versions computed from users":   usersOf(nil, func(b users) users { return hashed[scim.User]{b, userMeta, 0, &sync.Mutex{}} }),
		"versions computed from groups, over a network": func() scim.Backend {
			return scim.Backend{Groups: hashed[scim.Group]{scimtest.NewMemoryBackend().Groups, groupMeta, time.Millisecond, &sync.Mutex{}}}
		},
		"versions computed from groups, with a member store": func() scim.Backend {
			b := sqlish.Open().For("acme")
			groups := hashed[scim.Group]{b.Groups, groupMeta, 0, &sync.Mutex{}}
			return scim.Backend{Groups: groups, Members: hashedMembers{b.Members, groups}}
		},
		"no sort, and a default for active": usersOf(nil, func(b users) users {
			return hooked{users: b, caps: func(c *scim.Capabilities) { c.Sort = false }, write: func(id string, u *scim.User) error {
				if u.Active == nil {
					u.Active = scim.Bool(true)
					if stored, err := b.Get(context.Background(), id, scim.GetOptions{}); err == nil {
						u.Active = stored.Active
					}
				}
				return nil
			}}
		}),
	}
	hr := func(required bool, attributes ...*scim.Attribute) *scim.ResourceType {
		typ := scim.UserType()
		typ.Extensions = append(typ.Extensions, scim.SchemaExtension{Required: required, Schema: &scim.Schema{ID: secretURN, Name: "HR", Attributes: attributes}})
		return typ
	}
	named := scim.GroupType()
	named.Attr("displayName").Mutability = scim.ReadOnly
	backends["groups are made elsewhere, and clients manage their members"] = func() scim.Backend {
		return scim.Backend{Groups: scimtest.NewMemoryBackend().Groups, GroupType: named}
	}
	linked := scim.GroupType()
	if row, _, ok := linked.Lookup("", "externalId", ""); ok {
		row.Required = true
	}
	backends["a member store that needs an externalId"] = func() scim.Backend {
		b := sqlish.Open().For("acme")
		return scim.Backend{Groups: b.Groups, Members: needsExternalID{b.Members}, GroupType: linked}
	}
	backends["manager is a foreign key"] = usersOf(nil, func(b users) users {
		return hooked{users: b, write: func(_ string, u *scim.User) error {
			e, _, _ := scim.Extension[scim.EnterpriseUser](u.Extensions, scim.SchemaEnterpriseUser)
			if e.Manager == nil || e.Manager.Value == "" {
				return nil
			}
			if _, err := b.Get(context.Background(), e.Manager.Value, scim.GetOptions{}); err != nil {
				return scim.Errorf(scim.ErrInvalidValue, "no such manager")
			}
			return nil
		}}
	})
	backends["members are a foreign key"] = func() scim.Backend {
		b := scimtest.NewMemoryBackend().Backend()
		b.Groups = knownMembers{b.Groups, b.Users}
		return b
	}
	backends["members are a foreign key, with a member store"] = func() scim.Backend {
		b := sqlish.Open().For("acme")
		b.Groups, b.Members = knownMembers{b.Groups, b.Users}, knownMemberStore{b.Members, b.Users}
		return b
	}
	backends["one e-mail address, and a second is refused"] = usersOf(nil, func(b users) users {
		return hooked{users: b, write: func(_ string, u *scim.User) error {
			if len(u.Emails) > 1 {
				return scim.Errorf(scim.ErrInvalidValue, "one e-mail address at most")
			}
			return nil
		}}
	})
	backends["certificates are parsed"] = usersOf(nil, func(b users) users {
		return hooked{users: b, write: func(_ string, u *scim.User) error {
			for _, c := range u.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(c.Value)
				if err == nil {
					_, err = x509.ParseCertificate(der)
				}
				if err != nil {
					return scim.Errorf(scim.ErrInvalidValue, "not a certificate: %v", err)
				}
			}
			return nil
		}}
	})
	backends["times are returned in another zone"] = usersOf(hr(false, &scim.Attribute{Name: "hired", Type: scim.DateTime}, &scim.Attribute{Name: "shift", Type: scim.Complex, MultiValued: true, SubAttributes: []*scim.Attribute{{Name: "from", Type: scim.DateTime}}}), func(b users) users {
		return hooked{users: b, out: func(u *scim.User) {
			if raw, ok := u.Extensions[secretURN]; ok {
				u.Extensions[secretURN] = regexp.MustCompile(`"([-0-9]+)T03:([0-9:]+)Z"`).ReplaceAll(raw, []byte(`"${1}T05:${2}+02:00"`))
			}
		}}
	})
	backends["a required extension with a value that is never returned"] = usersOf(hr(true, &scim.Attribute{Name: "hint", Type: scim.String}, &scim.Attribute{Name: "apiKey", Type: scim.String, Required: true, Returned: scim.ReturnedNever}), func(b users) users {
		return hooked{users: b, write: func(_ string, u *scim.User) error {
			if len(u.Extensions[secretURN]) == 0 {
				return scim.Errorf(scim.ErrInvalidValue, "the extension is required")
			}
			return nil
		}}
	})
	backends["member rows without a display name"] = func() scim.Backend {
		b := sqlish.Open().For("acme")
		b.Groups = bareMembers{b.Groups}
		return b
	}
	for _, most := range []int{1, 2, 3, 5, 8} {
		backends[fmt.Sprintf("pages of at most %d", most)] = usersOf(nil, func(b users) users {
			return hooked{users: b, caps: func(c *scim.Capabilities) { c.MaxCount = most }, list: func(q scim.Query) error {
				if q.Count > most {
					return fmt.Errorf("the kit asked for %d resources; Capabilities says at most %d", q.Count, most)
				}
				return nil
			}}
		})
	}
	for name, backend := range backends {
		t.Run(name, func(t *testing.T) {
			for _, f := range scimtest.Check(backend, scimtest.WithoutPasswordCheck()) {
				t.Errorf("%s", f)
			}
		})
	}
}

const secretURN = "urn:acme:params:scim:schemas:extension:secret:2.0:User"

func typeWithSecret() *scim.ResourceType {
	t := scim.UserType()
	t.Extensions = append(t.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: secretURN, Name: "Secret", Attributes: []*scim.Attribute{
		{Name: "hint", Type: scim.String}, {Name: "level", Type: scim.Integer},
		{Name: "apiKey", Type: scim.String, Mutability: scim.WriteOnly, Returned: scim.ReturnedNever},
	}}})
	return t
}

// versionsWithout computes the version of a user from a part of it
type versionsWithout struct {
	users
	mu    *sync.Mutex
	strip func(*scim.User)
}

func (m versionsWithout) stamp(u *scim.User, err error) (*scim.User, error) {
	if u != nil {
		part := *u
		part.Meta = &scim.Meta{Created: u.Meta.Created}
		m.strip(&part)
		u.Meta.Version = inmem.ContentVersion(&part)
	}
	return u, err
}
func (m versionsWithout) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	return m.stamp(m.users.Get(ctx, id, o))
}
func (m versionsWithout) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	return m.stamp(m.users.Create(ctx, u, o))
}
func (m versionsWithout) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	page, err := m.users.List(ctx, q)
	for _, u := range page.Resources {
		_, _ = m.stamp(u, nil)
	}
	return page, err
}
func (m versionsWithout) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, err := m.Get(ctx, id, scim.GetOptions{}); err == nil && o.ExpectedVersion != "" && cur.Meta.Version != o.ExpectedVersion {
		return nil, scim.ErrVersionMismatch
	}
	return m.stamp(m.users.Replace(ctx, id, u, scim.ReplaceOptions{}))
}
func (m versionsWithout) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	if cur, err := m.Get(ctx, id, scim.GetOptions{}); err == nil && o.ExpectedVersion != "" && cur.Meta.Version != o.ExpectedVersion {
		return scim.ErrVersionMismatch
	}
	return m.users.Delete(ctx, id, scim.DeleteOptions{})
}

// mergesOnReplace keeps what a new state leaves out
type mergesOnReplace struct {
	groups
	merge func(stored, next *scim.Group)
}

func (m mergesOnReplace) Replace(ctx context.Context, id string, g *scim.Group, o scim.ReplaceOptions) (*scim.Group, error) {
	if stored, err := m.Get(ctx, id, scim.GetOptions{}); err == nil {
		m.merge(stored, g)
	}
	return m.groups.Replace(ctx, id, g, o)
}

// The kit reports a broken store. It does not end with a panic.
func TestTheKitCatchesTheReviewsMutants(t *testing.T) {
	usersOf := func(wrap func(users) users) func() scim.Backend {
		return func() scim.Backend { return scim.Backend{Users: wrap(scimtest.NewMemoryBackend().Users)} }
	}
	groupsOf := func(merge func(stored, next *scim.Group)) func() scim.Backend {
		return func() scim.Backend {
			return scim.Backend{Groups: mergesOnReplace{scimtest.NewMemoryBackend().Groups, merge}}
		}
	}
	noMeta := func(u *scim.User) { u.Meta = nil }
	for _, m := range []struct {
		name    string
		backend func() scim.Backend
		caught  string
	}{
		{"the version leaves extension data out", usersOf(func(b users) users {
			return versionsWithout{b, &sync.Mutex{}, func(u *scim.User) { u.Extensions = nil }}
		}), "User/a write changes the version"},
		{"the version leaves the e-mail addresses out", usersOf(func(b users) users {
			return versionsWithout{b, &sync.Mutex{}, func(u *scim.User) { u.Emails = nil }}
		}), "User/a write changes the version"},
		{"Replace never removes a member", groupsOf(func(stored, next *scim.Group) { next.Members = append(next.Members, stored.Members...) }), "Group/a Replace stores the whole new state"},
		{"Replace keeps an externalId", groupsOf(func(stored, next *scim.Group) {
			if next.ExternalID == "" {
				next.ExternalID = stored.ExternalID
			}
		}), "Group/a Replace stores the whole new state"},
		{"nothing has meta", usersOf(func(b users) users { return hooked{users: b, out: noMeta} }), "User/create sets id and meta"},
		{"Replace returns no meta", usersOf(func(b users) users {
			return replaceReturns{b, func(u *scim.User) *scim.User { u.Meta = nil; return u }}
		}), "User/replace keeps meta.created"},
		{"Replace returns nothing", usersOf(func(b users) users { return replaceReturns{b, func(*scim.User) *scim.User { return nil }} }), "User/replace"},
		{"loses a value that is never returned", func() scim.Backend { // the table does not know the type
			return scim.Backend{Users: scimtest.NewMemoryBackend().Users, UserType: typeWithSecret()}
		}, "User/a Replace keeps what is never returned"},
	} {
		t.Run(m.name, func(t *testing.T) {
			var checks []string
			for _, f := range scimtest.Check(m.backend, scimtest.WithoutPasswordCheck(), scimtest.WithoutFilters()) {
				checks = append(checks, f.Check)
			}
			if !slices.Contains(checks, m.caught) {
				t.Errorf("not caught by %q; the findings: %q", m.caught, checks)
			}
		})
	}
}

type replaceReturns struct {
	users
	out func(*scim.User) *scim.User
}

func (m replaceReturns) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	stored, err := m.users.Replace(ctx, id, u, o)
	if err != nil {
		return nil, err
	}
	return m.out(stored), nil
}

// A backend the gateway would refuse has one finding, which says why. Its
// stores are not blamed for what no request can reach.
func TestTheKitReportsWhatCannotBeMounted(t *testing.T) {
	typ := scim.UserType()
	typ.Extensions = append(typ.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: secretURN, Name: "Secret", Attributes: []*scim.Attribute{
		{Name: "pins", Type: scim.String, MultiValued: true, Returned: scim.ReturnedNever},
	}}})
	for name, backend := range map[string]func() scim.Backend{
		"a schema":   func() scim.Backend { return scim.Backend{Users: scimtest.NewMemoryBackend().Users, UserType: typ} },
		"no backend": func() scim.Backend { return scim.Backend{} },
	} {
		got := scimtest.Check(backend, scimtest.WithoutPasswordCheck())
		if len(got) != 1 || got[0].Check != "the gateway serves the backend" {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// keepsHidden and hiddenMembers keep hidden values for a backend that keeps
// none by itself: the group store in Replace, the member store in what it
// does to the attributes
type keepsHidden struct {
	groups
	typ *scim.ResourceType
}

func (s keepsHidden) keep(ctx context.Context, id string, g *scim.Group) error {
	stored, err := s.Get(ctx, id, scim.GetOptions{})
	if err != nil {
		return err
	}
	return scim.KeepNeverReturned(s.typ, stored.Extensions, &g.Extensions)
}

func (s keepsHidden) Replace(ctx context.Context, id string, g *scim.Group, o scim.ReplaceOptions) (*scim.Group, error) {
	if err := s.keep(ctx, id, g); err != nil {
		return nil, err
	}
	return s.groups.Replace(ctx, id, g, o)
}

type hiddenMembers struct {
	scim.MemberStore
	groups keepsHidden
}

func (m hiddenMembers) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	if c.Attributes != nil {
		if err := m.groups.keep(ctx, id, c.Attributes); err != nil {
			return nil, err
		}
	}
	return m.MemberStore.ChangeMembers(ctx, id, c)
}

// A member store writes the attributes of a group as well. It has to keep
// what is never returned, as Replace does, and the kit looks at both.
func TestAMemberStoreKeepsWhatIsNeverReturned(t *testing.T) {
	typ := scim.GroupType()
	typ.Extensions = append(typ.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: "urn:acme:params:scim:schemas:extension:vault:2.0:Group", Name: "Vault", Attributes: []*scim.Attribute{
		{Name: "apiKey", Type: scim.String, Mutability: scim.WriteOnly, Returned: scim.ReturnedNever},
		{Name: "hint", Type: scim.String},
	}}})
	for _, keeps := range []bool{true, false} {
		findings := scimtest.Check(func() scim.Backend {
			b := sqlish.Open().For("acme")
			store := keepsHidden{b.Groups, typ}
			b.Users, b.Groups, b.GroupType = nil, store, typ
			if keeps {
				// The contract says that Attributes.Members is empty. The kit
				// keeps to it.
				b.Members = brokenMembers{hiddenMembers{b.Members, store}, store, "wants no members in the attributes"}
			}
			return b
		})
		caught := len(findings) == 1 && findings[0].Check == "Group/a member change keeps what is never returned"
		if keeps && len(findings) != 0 || !keeps && !caught {
			t.Errorf("a member store that keeps hidden values: %v; findings: %v", keeps, findings)
		}
	}
}

// rewrites answers a list with another filter than it was asked for: what a
// mistake in a translation to a query language amounts to
type rewrites struct {
	users
	node func(scim.Filter) scim.Filter
}

func (m rewrites) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	q.Filter = m.rewrite(q.Filter)
	return m.users.List(ctx, q)
}

func (m rewrites) rewrite(f scim.Filter) scim.Filter {
	switch x := f.(type) {
	case nil:
		return nil
	case scim.And:
		f = scim.And{Left: m.rewrite(x.Left), Right: m.rewrite(x.Right)}
	case scim.Or:
		f = scim.Or{Left: m.rewrite(x.Left), Right: m.rewrite(x.Right)}
	case scim.Not:
		f = scim.Not{Term: m.rewrite(x.Term)}
	}
	return m.node(f)
}

// pagesFirst cuts the page and filters what is on it
type pagesFirst struct{ users }

func (m pagesFirst) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	if q.Filter == nil {
		return m.users.List(ctx, q)
	}
	whole := q
	whole.StartIndex, whole.Count = 1, 1000
	all, err := m.users.List(ctx, whole)
	if err != nil {
		return all, err
	}
	filter := q.Filter
	q.Filter = nil
	page, err := m.users.List(ctx, q)
	left := page.Resources[:0]
	for _, u := range page.Resources {
		if ok, _ := inmem.Match(filter, u); ok {
			left = append(left, u)
		}
	}
	return scim.Page[scim.User]{Resources: left, Total: all.Total}, err
}

// The mistakes a store makes when it translates a filter. Each answers most
// filters as the gateway would.
func TestTheKitCatchesWrongFilters(t *testing.T) {
	compare := func(change func(scim.Compare) scim.Filter) func(scim.Filter) scim.Filter {
		return func(f scim.Filter) scim.Filter {
			if c, ok := f.(scim.Compare); ok {
				return change(c)
			}
			return f
		}
	}
	for name, node := range map[string]func(scim.Filter) scim.Filter{
		"ne does not match a missing value, as <> in SQL": compare(func(c scim.Compare) scim.Filter {
			if c.Op == scim.OpNe && c.Value != nil {
				return scim.And{Left: c, Right: scim.Present{Path: c.Path}}
			}
			return c
		}),
		"not does not match a missing value, as NOT in SQL": func(f scim.Filter) scim.Filter {
			if n, ok := f.(scim.Not); ok {
				if c, ok := n.Term.(scim.Compare); ok && c.Value != nil && c.Op != scim.OpNe {
					return scim.And{Left: n, Right: scim.Present{Path: c.Path}}
				}
			}
			return f
		},
		"% in a value is a wildcard": compare(func(c scim.Compare) scim.Filter {
			if text, _ := c.Value.(string); c.Op == scim.OpCo && strings.Contains(text, "%") {
				return scim.Present{Path: c.Path}
			}
			return c
		}),
		"the terms of a value path may match two values": func(f scim.Filter) scim.Filter {
			if v, ok := f.(scim.ValuePath); ok {
				if and, ok := v.Where.(scim.And); ok {
					return scim.And{Left: scim.ValuePath{Path: v.Path, Where: and.Left}, Right: scim.ValuePath{Path: v.Path, Where: and.Right}}
				}
			}
			return f
		},
		"ne on a list asks for any other value": compare(func(c scim.Compare) scim.Filter {
			if c.Op == scim.OpNe && c.Path.Attr.MultiValued && c.Path.Sub == "value" && c.Value != nil {
				return scim.ValuePath{Path: scim.AttrPath{Name: c.Path.Name, Attr: c.Path.Attr}, Where: c}
			}
			return c
		}),
		"id compares without case": compare(func(c scim.Compare) scim.Filter {
			c.Path.Attr.CaseExact = c.Path.Attr.CaseExact && c.Path.Name != "id"
			return c
		}),
		"title compares with case": compare(func(c scim.Compare) scim.Filter {
			c.Path.Attr.CaseExact = c.Path.Attr.CaseExact || c.Path.Name == "title"
			return c
		}),
		"a flag that is missing is not false": compare(func(c scim.Compare) scim.Filter {
			if c.Path.Sub == "primary" && c.Op == scim.OpEq && c.Value == false {
				return scim.Compare{Path: c.Path, Op: scim.OpEq, Value: "never"}
			}
			return c
		}),
		"ge is gt": compare(func(c scim.Compare) scim.Filter {
			if c.Op == scim.OpGe {
				c.Op = scim.OpGt
			}
			return c
		}),
		"or is and": func(f scim.Filter) scim.Filter {
			if or, ok := f.(scim.Or); ok {
				return scim.And(or)
			}
			return f
		},
		"an extension is not looked at": compare(func(c scim.Compare) scim.Filter {
			if c.Path.Schema != "" {
				return scim.Compare{Path: c.Path, Op: scim.OpEq, Value: "never"}
			}
			return c
		}),
	} {
		wrong := func(b users) users { return rewrites{b, node} }
		reports(t, name, wrong)
	}
	reports(t, "the page is cut before the filter", func(b users) users { return pagesFirst{b} })
	refuses := scimtest.Check(func() scim.Backend {
		return scim.Backend{Users: hooked{users: scimtest.NewMemoryBackend().Users, list: func(q scim.Query) error {
			if q.Filter != nil && !strings.HasPrefix(q.Filter.String(), "userName eq") {
				return scim.ErrInvalidFilter
			}
			return nil
		}}}
	}, scimtest.WithoutPasswordCheck())
	if len(refuses) != 0 {
		t.Errorf("a store that refuses what it cannot answer: %v", refuses)
	}
}

func reports(t *testing.T, name string, wrong func(users) users) {
	t.Helper()
	findings := scimtest.Check(func() scim.Backend { return scim.Backend{Users: wrong(scimtest.NewMemoryBackend().Users)} }, scimtest.WithoutPasswordCheck())
	for _, f := range findings {
		if f.Check == "User/every filter is answered exactly or refused" {
			t.Logf("%s: %s", name, f.Detail)
			return
		}
	}
	t.Errorf("%s: the kit did not notice; it reported %v", name, findings)
}

// stored answers filters from resources whose texts were changed: what a
// store does that keeps or compares them in another form
type stored struct {
	users
	text func(key, s string) string    // the text as the store has it
	node func(scim.Filter) scim.Filter // the filter as the store asks it

	changed sync.Map // the changed users by id and version: 2,200 filters look at each
}

func (m *stored) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	if q.Filter == nil {
		return m.users.List(ctx, q)
	}
	all, err := m.users.List(ctx, scim.Query{StartIndex: 1, Count: 1000})
	if err != nil {
		return all, err
	}
	byID, changed := map[string]*scim.User{}, make([]*scim.User, len(all.Resources))
	for i, u := range all.Resources {
		byID[u.ID] = u
		key := u.ID + " " + u.Meta.Version
		if known, ok := m.changed.Load(key); ok {
			changed[i] = known.(*scim.User)
			continue
		}
		var d map[string]any
		data, _ := json.Marshal(u)
		_ = json.Unmarshal(data, &d)
		data, _ = json.Marshal(m.walk("", d))
		changed[i] = &scim.User{}
		if err := json.Unmarshal(data, changed[i]); err != nil {
			return all, err
		}
		m.changed.Store(key, changed[i])
	}
	if m.node != nil {
		q.Filter = rewrites{node: m.node}.rewrite(q.Filter)
	}
	page, err := inmem.List(changed, q)
	for i, u := range page.Resources {
		page.Resources[i] = byID[u.ID]
	}
	return page, err
}

func (m *stored) walk(key string, v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, inside := range x {
			if k != "id" && k != "externalId" && k != "meta" && k != "schemas" {
				x[k] = m.walk(k, inside)
			}
		}
	case []any:
		for i := range x {
			x[i] = m.walk(key, x[i])
		}
	case string:
		return m.text(key, x)
	}
	return v
}

// What a store gets wrong only when the data has it: letters that are not
// ASCII, empty texts, and values of a list without all their parts
func TestTheKitHasTheDataForWrongFilters(t *testing.T) {
	plain := func(name string) bool {
		return slices.Contains([]string{"userName", "displayName", "nickName", "title", "userType"}, name)
	}
	lower := func(s string) string { // SQLite's lower, and COLLATE NOCASE
		return strings.Map(func(r rune) rune {
			if 'A' <= r && r <= 'Z' {
				return r + 'a' - 'A'
			}
			return r
		}, s)
	}
	for name, only := range map[string]func(string) bool{
		"case is folded for ASCII letters alone":         plain,
		"the same, for title alone":                      func(name string) bool { return name == "title" },
		"the same, for the parts of a list and the name": func(name string) bool { return name == "display" || name == "familyName" },
	} {
		reports(t, name, func(b users) users {
			return &stored{users: b, text: func(key, s string) string {
				if only(key) {
					return lower(s)
				}
				return s
			}, node: func(f scim.Filter) scim.Filter {
				if c, ok := f.(scim.Compare); ok {
					if text, ok := c.Value.(string); ok && (only(c.Path.Name) || only(c.Path.Sub)) {
						c.Path.Attr.CaseExact, c.Path.SubAttr.CaseExact, c.Value = true, true, lower(text)
					}
					return c
				}
				return f
			}}
		})
	}
	for name, only := range map[string]func(string) bool{
		"an empty text is a value":                 func(string) bool { return true },
		"an empty text in an extension is a value": func(key string) bool { return key == "department" },
	} {
		reports(t, name, func(b users) users {
			return &stored{users: b, text: func(key, s string) string {
				if s == "" && only(key) {
					return "\u0001"
				}
				return s
			}}
		})
	}
	inside := func(change func(scim.Filter) scim.Filter) func(scim.Filter) scim.Filter {
		return func(f scim.Filter) scim.Filter {
			if v, ok := f.(scim.ValuePath); ok {
				v.Where = rewrites{node: change}.rewrite(v.Where)
				return v
			}
			return f
		}
	}
	for name, node := range map[string]func(scim.Filter) scim.Filter{
		"in a value path, ne does not match a missing part": inside(func(f scim.Filter) scim.Filter {
			if c, ok := f.(scim.Compare); ok && c.Op == scim.OpNe && c.Value != nil {
				return scim.And{Left: c, Right: scim.Present{Path: c.Path}}
			}
			return f
		}),
		"in a value path, not does not match a missing part": inside(func(f scim.Filter) scim.Filter {
			if n, ok := f.(scim.Not); ok {
				if c, ok := n.Term.(scim.Compare); ok && c.Value != nil {
					return scim.And{Left: n, Right: scim.Present{Path: c.Path}}
				}
			}
			return f
		}),
	} {
		reports(t, name, func(b users) users { return rewrites{b, node} })
	}
}

type groupRewrites struct {
	groups
	node func(scim.Filter) scim.Filter
}

func (m groupRewrites) List(ctx context.Context, q scim.Query) (scim.Page[scim.Group], error) {
	if q.Filter != nil {
		q.Filter = rewrites{node: m.node}.rewrite(q.Filter)
	}
	return m.groups.List(ctx, q)
}

// A store that keeps members apart answers filters on them too
func TestTheKitCatchesWrongMemberFilters(t *testing.T) {
	members := func(change func(scim.Compare) scim.Filter) func(scim.Filter) scim.Filter {
		return func(f scim.Filter) scim.Filter {
			if c, ok := f.(scim.Compare); ok && c.Path.Name == "members" && c.Value != nil {
				return change(c)
			}
			return f
		}
	}
	for name, node := range map[string]func(scim.Filter) scim.Filter{
		"ne asks for any other member": members(func(c scim.Compare) scim.Filter {
			if c.Op == scim.OpNe {
				return scim.ValuePath{Path: scim.AttrPath{Name: c.Path.Name, Attr: c.Path.Attr}, Where: c}
			}
			return c
		}),
		"members compare without case": members(func(c scim.Compare) scim.Filter {
			c.Path.Attr.CaseExact, c.Path.SubAttr.CaseExact = false, false
			return c
		}),
		"co is eq": members(func(c scim.Compare) scim.Filter {
			if c.Op == scim.OpCo {
				c.Op = scim.OpEq
			}
			return c
		}),
	} {
		for kind, open := range map[string]func() scim.Backend{
			"members in the group": func() scim.Backend { return scimtest.NewMemoryBackend().Backend() },
			"members apart":        func() scim.Backend { return sqlish.Open().For("acme") },
		} {
			findings := scimtest.Check(func() scim.Backend {
				b := open()
				b.Groups = groupRewrites{b.Groups, node}
				return b
			}, scimtest.WithoutPasswordCheck())
			if !slices.ContainsFunc(findings, func(f scimtest.Finding) bool { return f.Check == "Group/every filter is answered exactly or refused" }) {
				t.Errorf("%s, %s: the kit did not notice; it reported %v", kind, name, findings)
			}
		}
	}
}

// refusesToDeleteMembers has a foreign key without ON DELETE
type refusesToDeleteMembers struct {
	users
	groups groups
}

func (m refusesToDeleteMembers) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	page, err := m.groups.List(ctx, scim.Query{StartIndex: 1, Count: 1000})
	if err != nil {
		return err
	}
	for _, g := range page.Resources {
		if slices.ContainsFunc(g.Members, func(r scim.MemberRef) bool { return r.Value == id }) {
			return errors.New("violates a foreign key constraint")
		}
	}
	return m.users.Delete(ctx, id, o)
}

func TestTheKitDeletesAUserWhoIsInAGroup(t *testing.T) {
	findings := scimtest.Check(func() scim.Backend {
		b := scimtest.NewMemoryBackend().Backend()
		b.Users = refusesToDeleteMembers{b.Users, b.Groups}
		return b
	}, scimtest.WithoutPasswordCheck())
	if !slices.ContainsFunc(findings, func(f scimtest.Finding) bool { return f.Check == "User/a user who is in a group can be deleted" }) {
		t.Errorf("the kit did not notice; it reported %v", findings)
	}
}

// ownOrder lists by id, from the last to the first, in short pages
type ownOrder struct {
	users
	most int
}

func (m ownOrder) Capabilities() scim.Capabilities {
	c := m.users.Capabilities()
	c.MaxCount, c.Sort = m.most, false
	return c
}

func (m ownOrder) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	all, err := m.users.List(ctx, scim.Query{Filter: q.Filter, StartIndex: 1, Count: 1000})
	if err != nil {
		return all, err
	}
	slices.SortFunc(all.Resources, func(a, b *scim.User) int { return strings.Compare(b.ID, a.ID) })
	from := min(max(q.StartIndex-1, 0), len(all.Resources))
	all.Resources = all.Resources[from:min(from+q.Count, len(all.Resources))]
	return all, nil
}

func TestTheKitTakesAnyOrder(t *testing.T) {
	for _, most := range []int{0, 1, 3} {
		findings := scimtest.Check(func() scim.Backend {
			return scim.Backend{Users: ownOrder{scimtest.NewMemoryBackend().Users, most}}
		}, scimtest.WithoutPasswordCheck())
		if len(findings) > 0 {
			t.Errorf("MaxCount %d: %v", most, findings)
		}
	}
}

// A store may have rules of its own, and then the kit asks with other data
func TestTheKitTakesAStoresOwnRules(t *testing.T) {
	ascii := func(texts ...string) bool {
		return !slices.ContainsFunc(texts, func(s string) bool {
			return strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII })
		})
	}
	for name, allows := range map[string]func(u *scim.User) bool{
		"an e-mail address has a type": func(u *scim.User) bool {
			return !slices.ContainsFunc(u.Emails, func(e scim.Email) bool { return e.Type == "" })
		},
		"a name is ASCII": func(u *scim.User) bool { return u.Name == nil || ascii(u.Name.GivenName, u.Name.FamilyName) },
	} {
		var turned atomic.Bool
		findings := scimtest.Check(func() scim.Backend {
			return scim.Backend{Users: hooked{users: scimtest.NewMemoryBackend().Users, write: func(_ string, u *scim.User) error {
				if !allows(u) {
					return scim.Errorf(scim.ErrInvalidValue, "%s", name)
				}
				if !ascii(u.Title) {
					turned.Store(true)
				}
				return nil
			}}}
		}, scimtest.WithoutPasswordCheck())
		if len(findings) > 0 {
			t.Errorf("%s: %v", name, findings)
		}
		if name == "an e-mail address has a type" && !turned.Load() {
			t.Errorf("%s: the kit stored no letter that is not ASCII", name)
		}
	}
}

// twoSpellings gives a version another spelling when it is read
type twoSpellings struct{ users }

func (u twoSpellings) Replace(ctx context.Context, id string, r *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	o.ExpectedVersion = strings.TrimLeft(o.ExpectedVersion, "0")
	stored, err := u.users.Replace(ctx, id, r, o)
	if stored != nil {
		stored.Meta.Version = "0" + stored.Meta.Version
	}
	return stored, err
}

// A Get that shows the write and gives its version another name is not stale,
// and what the kit says about it must not send anyone to look for a cache.
func TestAVersionWithTwoSpellingsIsNotAStaleRead(t *testing.T) {
	var found []string
	for _, f := range scimtest.Check(func() scim.Backend { return scim.Backend{Users: twoSpellings{scimtest.NewMemoryBackend().Users}} }, scimtest.WithoutPasswordCheck()) {
		found = append(found, f.Check)
	}
	if !slices.Contains(found, "User/the version is stable") || slices.Contains(found, "User/a Get sees every write that is done") {
		t.Errorf("%q", found)
	}
}

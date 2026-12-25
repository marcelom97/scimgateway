// Package sqlish is a backend for the library's own tests, shaped like a SQL
// store that several tenants share. The database is three in-memory tables, so
// the tests run without one; each method says in a comment which statement it
// stands for, and the tables count the rows each statement reads. For a store
// to copy from, see examples/postgres.
//
// It shows the four things a SQL backend needs from the contract:
//
//   - a version column that the UPDATE compares (Replace, Delete);
//   - a tenant that comes from the caller, through a backend bound to that
//     tenant, with no tenant code in any store method but the WHERE clause;
//   - filters pushed down as far as the store can, and the rest answered by
//     inmem.List;
//   - membership as rows, changed without reading the group (MemberStore).
//
// What the port removed against the v1 plugin: fourteen methods that looked
// the tenant up and forwarded the call, ModifyUser and ModifyGroup, the
// parser for member operations, GetUsers and GetGroups.
package sqlish

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
)

// Stats counts what the "database" did.
type Stats struct {
	Transactions      int
	UserRowsRead      int
	GroupRowsRead     int
	MemberRowsRead    int
	MemberRowsWritten int
}

type userRow struct {
	tenant, id string
	userName   string // UNIQUE (tenant_id, lower(user_name))
	externalID string
	version    int64
	created    time.Time
	updated    time.Time
	doc        []byte // json.Marshal(scim.User), as the v1 SQL examples store it
	password   string // a real store keeps a hash
}

type groupRow struct {
	tenant, id  string
	displayName string // not unique: Entra ID provisions groups that share a name
	externalID  string // UNIQUE (tenant_id, external_id) WHERE external_id <> ''
	version     int64
	created     time.Time
	updated     time.Time
	extensions  []byte // JSON column for scim.Group.Extensions
}

type memberRow struct {
	tenant, groupID, value string // PRIMARY KEY (tenant_id, group_id, member_id)
	display, kind          string
	seq                    int64
}

// Store is the shared database.
type Store struct {
	mu      sync.Mutex // one lock stands for transactions: each method is one
	users   map[string]*userRow
	groups  map[string]*groupRow
	members map[string]*memberRow
	seq     int64
	stats   Stats
}

// Open returns an empty store.
func Open() *Store {
	return &Store{users: map[string]*userRow{}, groups: map[string]*groupRow{}, members: map[string]*memberRow{}}
}

// Stats returns the counters and resets them.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.stats
	s.stats = Stats{}
	return out
}

// CheckPassword reports whether password is the one a user of the tenant
// has: what a sign-in would do, and what scimtest.VerifyPassword needs.
func (s *Store) CheckPassword(tenant, id, password string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.users[(&view{s, tenant}).key(id)]
	return ok && row.password == password
}

// For returns the backend of one tenant. It is a few pointers, so building
// one per request costs nothing.
func (s *Store) For(tenant string) scim.Backend {
	t := &view{s, tenant}
	return scim.Backend{Users: users{t}, Groups: groups{t}, Members: members{t}}
}

// Shape describes the backends For returns, for a per-caller mount: which
// stores they have and what those can do. It is data; no store is in it.
func (s *Store) Shape() scim.Shape { return scim.ShapeOf(s.For("")) }

// Resolve is the whole of this backend's tenancy: the tenant of the
// caller's credential chooses the backend. A caller without a tenant gets
// nothing. Mount it with
//
//	gw.MountPerCaller("scim", scimgateway.PerCaller{Shape: store.Shape(), Resolve: store.Resolve}, authenticator)
//
// The gateway has already refused a caller without a tenant.
func (s *Store) Resolve(_ context.Context, caller auth.Principal) (scim.Backend, error) {
	return s.For(caller.Tenant), nil
}

// view is the database as one tenant sees it
type view struct {
	*Store
	tenant string
}

func (v *view) key(id string) string { return v.tenant + "\x00" + id }

func newID() string {
	raw := make([]byte, 12)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

func meta(created, updated time.Time, version int64) *scim.Meta {
	return &scim.Meta{Created: &created, LastModified: &updated, Version: strconv.FormatInt(version, 10)}
}

// stale reports whether a write expected another version than the row has.
// In SQL it is the last term of the WHERE clause: AND version = $n.
func stale(expected string, version int64) bool {
	return expected != "" && expected != strconv.FormatInt(version, 10)
}

// lookup finds, among the terms of a filter that are joined by "and", the
// first equality on one of the named columns: the condition this store can
// give to an index. Everything else in the filter is left to inmem.List,
// which applies the whole filter to the rows that passed.
func lookup(f scim.Filter, columns ...string) (column string, c scim.Compare, ok bool) {
	for _, term := range scim.Conjuncts(f) {
		c, isCompare := term.(scim.Compare)
		if _, isString := c.Value.(string); !isCompare || !isString || c.Op != scim.OpEq || c.Path.Schema != "" || c.Path.Sub != "" {
			continue
		}
		for _, column := range columns {
			if c.Path.Name == column {
				return column, c, true
			}
		}
	}
	return "", scim.Compare{}, false
}

// equal compares a stored value with the value of a condition as the
// schema says: the bound path carries the row's caseExact, so this store
// does not keep a list of which attributes fold case. In SQL it chooses
// between col = $1 and lower(col) = lower($1).
func equal(c scim.Compare, stored string) bool {
	value := c.Value.(string)
	if c.Path.Attr.CaseExact {
		return stored == value
	}
	return strings.EqualFold(stored, value)
}

var listCapabilities = scim.Capabilities{Sort: true}

// ---- users ----

type users struct{ *view }

func (u users) Capabilities() scim.Capabilities { return listCapabilities }

func (u users) toUser(row *userRow, wantGroups bool) (*scim.User, error) {
	user := new(scim.User)
	if err := json.Unmarshal(row.doc, user); err != nil {
		return nil, err // not a contract error: the gateway answers 500 and logs it
	}
	user.ID, user.Meta = row.id, meta(row.created, row.updated, row.version)
	if wantGroups { // SELECT g.id, g.display_name FROM group_members m JOIN groups g ... WHERE m.member_id = $2
		for _, m := range u.members {
			u.stats.MemberRowsRead++
			if m.tenant == u.tenant && m.value == row.id {
				user.Groups = append(user.Groups, scim.GroupRef{Value: m.groupID, Display: u.groups[u.key(m.groupID)].displayName})
			}
		}
	}
	return user, nil
}

// Get is SELECT ... FROM users WHERE tenant_id = $1 AND id = $2
func (u users) Get(_ context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stats.Transactions++
	row, ok := u.users[u.key(id)]
	if !ok {
		return nil, scim.ErrNotFound
	}
	u.stats.UserRowsRead++
	return u.toUser(row, o.Attributes.Wants("groups"))
}

// List pushes an equality on an indexed column down, also when it is one
// term of several joined by "and", and leaves the rest of every query to
// inmem.List over the rows that passed. A store that must not scan
// returns scim.ErrInvalidFilter for the filters it cannot translate.
func (u users) List(_ context.Context, q scim.Query) (scim.Page[scim.User], error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stats.Transactions++
	var rows []*userRow
	column, c, pushed := lookup(q.Filter, "id", "userName", "externalId")
	switch {
	case pushed && column == "id": // WHERE tenant_id = $1 AND id = $2
		if row, ok := u.users[u.key(c.Value.(string))]; ok {
			rows = append(rows, row)
		}
	case pushed:
		// WHERE tenant_id = $1 AND lower(user_name) = lower($2): an index lookup
		for _, row := range u.users {
			stored := row.userName
			if column == "externalId" {
				stored = row.externalID
			}
			if row.tenant == u.tenant && equal(c, stored) {
				rows = append(rows, row)
			}
		}
	default: // WHERE tenant_id = $1
		for _, row := range u.users {
			if row.tenant == u.tenant {
				rows = append(rows, row)
			}
		}
	}
	u.stats.UserRowsRead += len(rows)
	all := make([]*scim.User, len(rows))
	for i, row := range rows {
		user, err := u.toUser(row, q.Needs("groups"))
		if err != nil {
			return scim.Page[scim.User]{}, err
		}
		all[i] = user
	}
	return inmem.List(all, q) // exact for whatever was not pushed down; cheap for what was
}

func (u users) taken(name, id string) bool {
	for _, row := range u.users {
		if row.tenant == u.tenant && row.id != id && strings.EqualFold(row.userName, name) {
			return true
		}
	}
	return false
}

// Create is INSERT INTO users ...; the unique index answers a duplicate
func (u users) Create(_ context.Context, user *scim.User, _ scim.CreateOptions) (*scim.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stats.Transactions++
	if u.taken(user.UserName, "") {
		return nil, scim.Errorf(scim.ErrUniqueness, "userName is already in use")
	}
	now := time.Now().UTC()
	row := &userRow{tenant: u.tenant, id: newID(), version: 1, created: now, updated: now}
	if err := u.fill(row, user); err != nil {
		return nil, err
	}
	u.users[u.key(row.id)] = row
	return u.toUser(row, false)
}

// fill writes the columns of a row from a user
func (u users) fill(row *userRow, user *scim.User) error {
	stored := *user
	stored.Meta, stored.Groups = nil, nil // meta is columns; groups is derived from member rows
	if stored.Password != "" {
		row.password = stored.Password
	}
	stored.Password = ""
	data, err := json.Marshal(&stored)
	if err != nil {
		return err
	}
	row.userName, row.externalID, row.doc = user.UserName, user.ExternalID, data
	return nil
}

// Replace is
//
//	UPDATE users SET ..., version = version + 1
//	WHERE tenant_id = $1 AND id = $2 AND version = $3
//
// with zero rows updated meaning the version moved or the row is gone.
func (u users) Replace(_ context.Context, id string, user *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stats.Transactions++
	row, ok := u.users[u.key(id)]
	switch {
	case !ok:
		return nil, scim.ErrNotFound
	case stale(o.ExpectedVersion, row.version):
		return nil, scim.ErrVersionMismatch
	case u.taken(user.UserName, id):
		return nil, scim.Errorf(scim.ErrUniqueness, "userName is already in use")
	}
	next := *row
	if err := u.fill(&next, user); err != nil {
		return nil, err
	}
	next.version, next.updated = row.version+1, time.Now().UTC()
	u.users[u.key(id)] = &next
	return u.toUser(&next, false)
}

// Delete is, in one transaction,
//
//	DELETE FROM users WHERE tenant_id = $1 AND id = $2 [AND version = $3]
//	DELETE FROM group_members WHERE tenant_id = $1 AND member_id = $2 RETURNING group_id
//	UPDATE groups SET version = version + 1 WHERE tenant_id = $1 AND id = ANY($3)
//
// A foreign key with ON DELETE CASCADE would remove the member rows too, and
// leave the groups with the version they had: a client that holds it would
// be told that nothing changed.
func (u users) Delete(_ context.Context, id string, o scim.DeleteOptions) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stats.Transactions++
	row, ok := u.users[u.key(id)]
	switch {
	case !ok:
		return scim.ErrNotFound
	case stale(o.ExpectedVersion, row.version):
		return scim.ErrVersionMismatch
	}
	delete(u.users, u.key(id))
	for key, m := range u.members {
		if m.tenant == u.tenant && m.value == id {
			delete(u.members, key)
			groups(u).write(u.groups[u.key(m.groupID)], nil)
		}
	}
	return nil
}

// ---- groups ----

type groups struct{ *view }

func (g groups) Capabilities() scim.Capabilities { return listCapabilities }

func (g groups) toGroup(row *groupRow, wantMembers bool) *scim.Group {
	group := &scim.Group{ID: row.id, ExternalID: row.externalID, DisplayName: row.displayName, Meta: meta(row.created, row.updated, row.version)}
	if len(row.extensions) > 0 {
		_ = json.Unmarshal(row.extensions, &group.Extensions)
	}
	if !wantMembers {
		return group
	}
	// SELECT member_id, display, type FROM group_members WHERE tenant_id = $1 AND group_id = $2 ORDER BY seq
	var rows []*memberRow
	for _, m := range g.members {
		if m.tenant == g.tenant && m.groupID == row.id {
			rows = append(rows, m)
		}
	}
	g.stats.MemberRowsRead += len(rows)
	sort.Slice(rows, func(i, j int) bool { return rows[i].seq < rows[j].seq })
	for _, m := range rows {
		group.Members = append(group.Members, scim.MemberRef{Value: m.value, Display: m.display, Type: m.kind})
	}
	return group
}

// Get reads the group row, and the member rows only when the caller needs
// them: GET /Groups/{id}?excludedAttributes=members, which is how Entra ID
// reads a group, reads one row.
func (g groups) Get(_ context.Context, id string, o scim.GetOptions) (*scim.Group, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stats.Transactions++
	row, ok := g.groups[g.key(id)]
	if !ok {
		return nil, scim.ErrNotFound
	}
	g.stats.GroupRowsRead++
	return g.toGroup(row, o.Attributes.Wants("members")), nil
}

func (g groups) List(_ context.Context, q scim.Query) (scim.Page[scim.Group], error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stats.Transactions++
	column, c, pushed := lookup(q.Filter, "id", "displayName")
	var all []*scim.Group
	for _, row := range g.groups {
		stored := row.displayName
		if column == "id" {
			stored = row.id
		}
		if row.tenant != g.tenant || pushed && !equal(c, stored) {
			continue
		}
		g.stats.GroupRowsRead++
		// q.Needs, not q.Attributes.Wants: a filter on members.value needs
		// the members even when the response excludes them
		all = append(all, g.toGroup(row, q.Needs("members")))
	}
	return inmem.List(all, q)
}

func (g groups) taken(externalID, id string) bool {
	for _, row := range g.groups {
		if row.tenant == g.tenant && row.id != id && externalID != "" && row.externalID == externalID {
			return true
		}
	}
	return false
}

// insertMembers is INSERT ... ON CONFLICT (tenant_id, group_id, member_id)
// DO NOTHING: a member that is present stays as it is stored. It returns
// the number of rows inserted. The key compares with case.
func (g groups) insertMembers(groupID string, list []scim.MemberRef) (inserted int) {
	for _, m := range list {
		key := g.key(groupID) + "\x00" + m.Value
		if _, exists := g.members[key]; exists {
			continue
		}
		g.seq++
		g.members[key] = &memberRow{tenant: g.tenant, groupID: groupID, value: m.Value, display: m.Display, kind: m.Type, seq: g.seq}
		g.stats.MemberRowsWritten++
		inserted++
	}
	return inserted
}

func (g groups) Create(_ context.Context, group *scim.Group, _ scim.CreateOptions) (*scim.Group, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stats.Transactions++
	if g.taken(group.ExternalID, "") {
		return nil, scim.Errorf(scim.ErrUniqueness, "externalId is already in use")
	}
	now := time.Now().UTC()
	row := &groupRow{tenant: g.tenant, id: newID(), version: 1, created: now, updated: now}
	g.fill(row, group)
	g.groups[g.key(row.id)] = row
	g.insertMembers(row.id, group.Members) // a group is created with the members it arrives with
	return g.toGroup(row, true), nil
}

func (g groups) fill(row *groupRow, group *scim.Group) {
	row.displayName, row.externalID, row.extensions = group.DisplayName, group.ExternalID, nil
	if len(group.Extensions) > 0 {
		row.extensions, _ = json.Marshal(group.Extensions)
	}
}

// Replace sets the group row and the member rows. The gateway sends every
// change of a stored group to ChangeMembers, which does the same.
func (g groups) Replace(_ context.Context, id string, group *scim.Group, o scim.ReplaceOptions) (*scim.Group, error) {
	return g.change(id, scim.MemberChange{ReplaceAll: true, Add: group.Members, Attributes: group, ExpectedVersion: o.ExpectedVersion}, true)
}

// check is the WHERE clause of the UPDATE of a group row: the row exists, has the expected version, and the new
// external id is free. It writes nothing, so a refusal has no effect.
func (g groups) check(id string, attributes *scim.Group, expected string) (*groupRow, error) {
	row, ok := g.groups[g.key(id)]
	switch {
	case !ok:
		return nil, scim.ErrNotFound
	case stale(expected, row.version):
		return nil, scim.ErrVersionMismatch
	case attributes != nil && g.taken(attributes.ExternalID, id):
		return nil, scim.Errorf(scim.ErrUniqueness, "externalId is already in use")
	}
	g.stats.GroupRowsRead++
	return row, nil
}

// write is the SET of that UPDATE: the new attributes, when there are any,
// and version = version + 1
func (g groups) write(row *groupRow, attributes *scim.Group) *groupRow {
	next := *row
	if attributes != nil {
		g.fill(&next, attributes)
	}
	next.version, next.updated = row.version+1, time.Now().UTC()
	g.groups[g.key(row.id)] = &next
	return &next
}

func (g groups) Delete(_ context.Context, id string, o scim.DeleteOptions) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stats.Transactions++
	row, ok := g.groups[g.key(id)]
	switch {
	case !ok:
		return scim.ErrNotFound
	case stale(o.ExpectedVersion, row.version):
		return scim.ErrVersionMismatch
	}
	delete(g.groups, g.key(id))
	g.deleteMembers(id, nil)
	return nil
}

// deleteMembers is DELETE FROM group_members WHERE tenant_id = $1 AND
// group_id = $2 [AND member_id = ANY($3)]. It returns the number of rows
// deleted. member_id compares with case, whatever the collation of the
// database's text columns: the column is declared COLLATE "C".
func (g groups) deleteMembers(groupID string, only []string) (deleted int) {
	if only != nil {
		for _, value := range only {
			key := g.key(groupID) + "\x00" + value
			if _, exists := g.members[key]; exists {
				delete(g.members, key)
				g.stats.MemberRowsWritten++
				deleted++
			}
		}
		return deleted
	}
	for key, m := range g.members {
		if m.tenant == g.tenant && m.groupID == groupID {
			delete(g.members, key)
			deleted++
		}
	}
	return deleted
}

// ---- members ----

type members struct{ *view }

// ChangeMembers is one transaction:
//
//	SELECT version FROM groups WHERE tenant_id = $1 AND id = $2 FOR UPDATE   -- gone, or stale: roll back
//	[DELETE FROM group_members WHERE tenant_id = $1 AND group_id = $2]
//	DELETE FROM group_members WHERE ... AND member_id = ANY($4)
//	INSERT INTO group_members ... ON CONFLICT DO NOTHING
//	UPDATE groups SET [display_name = ..., ] version = version + 1 ...      -- only if a row changed
//
// It reads one group row and no member row, whatever the size of the group.
// The name and the members change together or not at all. When nothing
// changed (the member was there already, or was not there to remove) the
// version stays, so the ETag does.
func (m members) ChangeMembers(_ context.Context, groupID string, c scim.MemberChange) (*scim.Group, error) {
	return groups(m).change(groupID, c, false)
}

func (g groups) change(groupID string, c scim.MemberChange, withMembers bool) (*scim.Group, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stats.Transactions++
	row, err := g.check(groupID, c.Attributes, c.ExpectedVersion) // fails before anything is written
	if err != nil {
		return nil, err
	}
	changed := 0
	if c.ReplaceAll {
		g.deleteMembers(groupID, nil)
		changed++ // the list was set, whatever it was
	}
	if len(c.Remove) > 0 {
		changed += g.deleteMembers(groupID, c.Remove)
	}
	changed += g.insertMembers(groupID, c.Add)
	if changed > 0 || c.Attributes != nil {
		row = g.write(row, c.Attributes)
	}
	return g.toGroup(row, withMembers), nil
}

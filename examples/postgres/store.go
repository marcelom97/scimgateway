package main

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lib/pq"

	"github.com/marcelom97/scimgateway/contrib/sqlfilter"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Store keeps the users and groups of many tenants in one PostgreSQL
// database. A user or a group is a JSON document in a row, beside what the
// database itself needs; the members of a group are rows of their own, so a
// change to a group of 100,000 touches the members it names and no other.
type Store struct {
	db     *sql.DB
	users  *kind[scim.User]
	groups *kind[scim.Group]
}

// name is scim.Fold of userName or displayName: lower follows the locale of
// the database, and "JÖRG" and "jörg" are one userName in every locale. With
// COLLATE "C" an index on it also serves "starts with" and sorting.
const createTables = `
CREATE TABLE IF NOT EXISTS users (
	tenant   text NOT NULL,
	id       text NOT NULL,
	name     text COLLATE "C" NOT NULL,
	password text NOT NULL DEFAULT '', -- a hash
	version  bigint NOT NULL DEFAULT 1,
	created  timestamptz NOT NULL DEFAULT now(),
	updated  timestamptz NOT NULL DEFAULT now(),
	data     jsonb NOT NULL,
	PRIMARY KEY (tenant, id),
	CONSTRAINT users_name_key UNIQUE (tenant, name)
);
CREATE INDEX IF NOT EXISTS users_by_age ON users (tenant, created, id);
CREATE INDEX IF NOT EXISTS users_by_external_id ON users (tenant, (data->>'externalId'));
CREATE TABLE IF NOT EXISTS groups (
	tenant   text NOT NULL,
	id       text NOT NULL,
	name     text COLLATE "C" NOT NULL, -- not unique: Entra ID provisions groups that share one
	version  bigint NOT NULL DEFAULT 1,
	created  timestamptz NOT NULL DEFAULT now(),
	updated  timestamptz NOT NULL DEFAULT now(),
	data     jsonb NOT NULL,
	PRIMARY KEY (tenant, id)
);
CREATE INDEX IF NOT EXISTS groups_by_name ON groups (tenant, name);
CREATE INDEX IF NOT EXISTS groups_by_age ON groups (tenant, created, id);
CREATE INDEX IF NOT EXISTS groups_by_external_id ON groups (tenant, (data->>'externalId'));
CREATE TABLE IF NOT EXISTS group_members (
	tenant    text NOT NULL,
	group_id  text NOT NULL,
	member_id text NOT NULL, -- a user or a group, and not always one this database knows
	display   text NOT NULL,
	type      text NOT NULL,
	position  bigint GENERATED ALWAYS AS IDENTITY,
	PRIMARY KEY (tenant, group_id, member_id),
	FOREIGN KEY (tenant, group_id) REFERENCES groups ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS members_by_id ON group_members (tenant, member_id);`

// Open connects to a database and creates the tables it lacks.
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.ExecContext(ctx, createTables); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return &Store{
		db: db,
		users: &kind[scim.User]{
			table: "users", filters: filters(scim.UserType(), "userName", "groups", sqlfilter.List{
				From: "group_members m JOIN groups g ON g.tenant = m.tenant AND g.id = m.group_id", On: "m.tenant = r.tenant AND m.member_id = r.id",
				Columns: map[string]sqlfilter.Column{"value": {SQL: "m.group_id"}, "display": {SQL: "g.data->>'displayName'", Folded: "g.name"}},
			}),
			head:   func(u *scim.User) (*string, **scim.Meta) { return &u.ID, &u.Meta },
			name:   func(u *scim.User) string { return u.UserName },
			taken:  "userName is already in use",
			secret: func(u *scim.User) *string { return &u.Password },
			strip:  func(u *scim.User) { u.Groups = nil },
			load:   loadGroups,
		},
		groups: &kind[scim.Group]{
			table: "groups", filters: filters(scim.GroupType(), "displayName", "members", sqlfilter.List{
				From: "group_members m", On: "m.tenant = r.tenant AND m.group_id = r.id",
				Columns: map[string]sqlfilter.Column{"value": {SQL: "m.member_id"}, "display": {SQL: "m.display"}, "type": {SQL: "m.type"}},
			}),
			head:   func(g *scim.Group) (*string, **scim.Meta) { return &g.ID, &g.Meta },
			name:   func(g *scim.Group) string { return g.DisplayName },
			secret: func(*scim.Group) *string { return new(string) },
			strip:  func(g *scim.Group) { g.Members = nil },
			load:   loadMembers,
		},
	}, nil
}

// Close closes the connections.
func (s *Store) Close() error { return s.db.Close() }

// filters says where the attributes are: in the document, in the columns
// beside it, and in the rows of group_members
func filters(typ *scim.ResourceType, name, list string, rows sqlfilter.List) *sqlfilter.Translator {
	t := sqlfilter.JSON(sqlfilter.PostgreSQL, typ, "r.data")
	t.Columns["id"] = sqlfilter.Column{SQL: "r.id"}
	t.Columns["meta.created"] = sqlfilter.Column{SQL: "r.created", Time: sqlfilter.Microseconds}
	t.Columns["meta.lastModified"] = sqlfilter.Column{SQL: "r.updated", Time: sqlfilter.Microseconds}
	t.Columns[name] = sqlfilter.Column{SQL: t.Columns[name].SQL, Folded: "r.name"}
	t.Lists[list] = rows
	out, err := sqlfilter.New(t)
	if err != nil {
		panic(err) // the table above is wrong, whatever the database holds
	}
	return out
}

// For returns the backend of one tenant. It is a few pointers: building one
// for each request costs nothing.
func (s *Store) For(tenant string) scim.Backend {
	g := groups{&table[scim.Group]{s.groups, s.db, tenant}}
	return scim.Backend{Users: users{&table[scim.User]{s.users, s.db, tenant}}, Groups: g, Members: g}
}

// Resolve is the whole of the tenancy: the tenant of the caller's
// credential chooses the backend, and every statement has it in its WHERE.
// The gateway has already refused a caller without a tenant.
func (s *Store) Resolve(_ context.Context, caller auth.Principal) (scim.Backend, error) {
	return s.For(caller.Tenant), nil
}

// CheckPassword reports whether a password is the user's: what a sign-in
// would do.
func (s *Store) CheckPassword(ctx context.Context, tenant, id, password string) bool {
	var stored string
	err := s.db.QueryRowContext(ctx, "SELECT password FROM users WHERE tenant = $1 AND id = $2", tenant, id).Scan(&stored)
	return err == nil && matches(stored, password)
}

// users is the scim.Store of users
type users struct{ *table[scim.User] }

// Delete also takes the user out of the groups. A group that loses a member
// reads differently, so it gets a new version, which a foreign key alone
// would not give it.
func (u users) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	return u.transaction(ctx, func(tx *sql.Tx) error {
		if err := u.remove(ctx, tx, id, o); err != nil {
			return err
		}
		// Groups are locked before their members, here and in ChangeMembers,
		// and in the order of their ids: two transactions cannot each hold
		// what the other waits for
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM groups WHERE tenant = $1 AND id IN
			(SELECT group_id FROM group_members WHERE tenant = $1 AND member_id = $2) ORDER BY id FOR UPDATE`, u.tenant, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `WITH gone AS (DELETE FROM group_members WHERE tenant = $1 AND member_id = $2 RETURNING group_id)
			UPDATE groups SET version = version + 1, updated = now() WHERE tenant = $1 AND id IN (SELECT group_id FROM gone)`, u.tenant, id)
		return err
	})
}

// loadGroups reads the groups that users are in, for a whole page at once
func loadGroups(ctx context.Context, db querier, tenant string, need func(string) bool, byID map[string]*scim.User, ids []string) error {
	if !need("groups") {
		return nil
	}
	return each(ctx, db, `SELECT m.member_id, g.id, g.data->>'displayName' FROM group_members m JOIN groups g ON g.tenant = m.tenant AND g.id = m.group_id
		WHERE m.tenant = $1 AND m.member_id = ANY($2) ORDER BY m.position`, []any{tenant, pq.Array(ids)}, func(row *sql.Rows) error {
		var user string
		var ref scim.GroupRef
		err := row.Scan(&user, &ref.Value, &ref.Display)
		if err == nil {
			byID[user].Groups = append(byID[user].Groups, ref)
		}
		return err
	})
}

// groups is the scim.Store of groups, and their member store
type groups struct{ *table[scim.Group] }

// Create stores a group with the members it arrives with
func (g groups) Create(ctx context.Context, group *scim.Group, _ scim.CreateOptions) (created *scim.Group, err error) {
	members := group.Members
	err = g.transaction(ctx, func(tx *sql.Tx) error {
		if created, err = g.insert(ctx, tx, group); err != nil {
			return err
		}
		if _, err = g.insertMembers(ctx, tx, created.ID, members); err != nil {
			return err
		}
		return g.load(ctx, tx, g.tenant, everything, map[string]*scim.Group{created.ID: created}, []string{created.ID})
	})
	return created, err
}

// Replace sets a group and all its members. The gateway does not call it: it
// sends every change of a stored group to ChangeMembers.
func (g groups) Replace(ctx context.Context, id string, group *scim.Group, o scim.ReplaceOptions) (*scim.Group, error) {
	replaced, err := g.ChangeMembers(ctx, id, scim.MemberChange{ReplaceAll: true, Add: group.Members, Attributes: group, ExpectedVersion: o.ExpectedVersion})
	if err != nil {
		return nil, err
	}
	return replaced, g.load(ctx, g.db, g.tenant, everything, map[string]*scim.Group{id: replaced}, []string{id})
}

// ChangeMembers reads the row of the group and no member. Requests that add
// different members wait for each other only for as long as this takes.
func (g groups) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (changed *scim.Group, err error) {
	err = g.transaction(ctx, func(tx *sql.Tx) error {
		if changed, err = g.get(ctx, tx, id, " FOR UPDATE"); err != nil {
			return err
		}
		if c.ExpectedVersion != "" && c.ExpectedVersion != changed.Meta.Version {
			return scim.ErrVersionMismatch
		}
		var rows int64
		if c.ReplaceAll {
			if _, err := tx.ExecContext(ctx, "DELETE FROM group_members WHERE tenant = $1 AND group_id = $2", g.tenant, id); err != nil {
				return err
			}
			rows++ // the list was set, whatever it was
		}
		if len(c.Remove) > 0 {
			done, err := tx.ExecContext(ctx, "DELETE FROM group_members WHERE tenant = $1 AND group_id = $2 AND member_id = ANY($3)", g.tenant, id, pq.Array(c.Remove))
			if err != nil {
				return g.refused(err)
			}
			n, _ := done.RowsAffected()
			rows += n
		}
		n, err := g.insertMembers(ctx, tx, id, c.Add)
		if err != nil || rows+n == 0 && c.Attributes == nil {
			return err // nothing changed: the version stays, and so does the ETag
		}
		changed, err = g.update(ctx, tx, id, c.Attributes, "")
		return err
	})
	return changed, err
}

// insertMembers adds the members that are not there yet, in one statement
func (g groups) insertMembers(ctx context.Context, tx *sql.Tx, id string, list []scim.MemberRef) (int64, error) {
	if len(list) == 0 {
		return 0, nil
	}
	values, displays, types := make([]string, len(list)), make([]string, len(list)), make([]string, len(list))
	for i, m := range list {
		values[i], displays[i], types[i] = m.Value, m.Display, m.Type
	}
	done, err := tx.ExecContext(ctx, `INSERT INTO group_members (tenant, group_id, member_id, display, type)
		SELECT $1, $2, m.id, m.display, m.type FROM unnest($3::text[], $4::text[], $5::text[]) WITH ORDINALITY AS m (id, display, type, n) ORDER BY m.n
		ON CONFLICT DO NOTHING`, g.tenant, id, pq.Array(values), pq.Array(displays), pq.Array(types))
	if err != nil {
		return 0, g.refused(err)
	}
	return done.RowsAffected()
}

// loadMembers reads the members of a page of groups at once, unless nobody
// needs them: Entra ID reads groups with excludedAttributes=members
func loadMembers(ctx context.Context, db querier, tenant string, need func(string) bool, byID map[string]*scim.Group, ids []string) error {
	if !need("members") {
		return nil
	}
	return each(ctx, db, "SELECT group_id, member_id, display, type FROM group_members WHERE tenant = $1 AND group_id = ANY($2) ORDER BY position",
		[]any{tenant, pq.Array(ids)}, func(row *sql.Rows) error {
			var group string
			var ref scim.MemberRef
			err := row.Scan(&group, &ref.Value, &ref.Display, &ref.Type)
			if err == nil {
				byID[group].Members = append(byID[group].Members, ref)
			}
			return err
		})
}

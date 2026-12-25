package main

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/marcelom97/scimgateway/contrib/sqlfilter"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Store keeps users and groups in one SQLite file. Each resource is one JSON
// document in a row, beside the columns the database itself needs: a version
// that writes compare, and the folded name that is looked up and, for users,
// unique. The members of a group are part of its document. That is good for
// groups of some thousand members; examples/postgres keeps them in rows.
type Store struct {
	db     *sql.DB
	users  *table[scim.User]
	groups *table[scim.Group]
}

// name is scim.Fold of userName or displayName. SQLite's own lower knows
// ASCII alone, and "JÖRG" and "jörg" are one userName. A document with more
// than 1000 levels is JSON to Go and not to SQLite.
const createTables = `
CREATE TABLE IF NOT EXISTS users (
	id      TEXT PRIMARY KEY,
	name    TEXT NOT NULL UNIQUE,
	version INTEGER NOT NULL,
	created INTEGER NOT NULL, -- nanoseconds since 1970
	updated INTEGER NOT NULL,
	data    TEXT NOT NULL CHECK (json_valid(data))
) STRICT;
CREATE TABLE IF NOT EXISTS groups (
	id      TEXT PRIMARY KEY,
	name    TEXT NOT NULL, -- not unique: Entra ID provisions groups that share one
	version INTEGER NOT NULL,
	created INTEGER NOT NULL,
	updated INTEGER NOT NULL,
	data    TEXT NOT NULL CHECK (json_valid(data))
) STRICT;
CREATE INDEX IF NOT EXISTS groups_by_name ON groups (name);`

// Open opens the database file, and creates it when there is none.
func Open(path string) (*Store, error) {
	// A transaction takes the write lock at its start, so what it reads stays
	// true until it writes. One that finds the lock taken waits.
	db, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(createTables); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	s := &Store{db: db}
	s.users = &table[scim.User]{
		db: db, name: "users", filters: filters(scim.UserType(), "userName"),
		head:   func(u *scim.User) (*string, **scim.Meta) { return &u.ID, &u.Meta },
		folded: func(u *scim.User) string { return scim.Fold(u.UserName) },
		taken:  "userName is already in use",
		prepare: func(next *scim.User) (err error) {
			if next.Password != "" {
				next.Password, err = hash(next.Password)
			}
			return err
		},
		keep: func(stored, next *scim.User) {
			if next.Password == "" {
				next.Password = stored.Password // the hash
			}
		},
		hide: func(u *scim.User) { u.Password = "" },
	}
	s.groups = &table[scim.Group]{
		db: db, name: "groups", filters: filters(scim.GroupType(), "displayName"),
		head:    func(g *scim.Group) (*string, **scim.Meta) { return &g.ID, &g.Meta },
		folded:  func(g *scim.Group) string { return scim.Fold(g.DisplayName) },
		prepare: func(*scim.Group) error { return nil },
		keep:    func(_, _ *scim.Group) {},
		hide:    func(*scim.Group) {},
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Backend is what a gateway mounts.
func (s *Store) Backend() scim.Backend { return scim.Backend{Users: s.users, Groups: s.groups} }

// CheckPassword reports whether a password is the user's: what a sign-in
// would do.
func (s *Store) CheckPassword(id, password string) bool {
	var data []byte
	var u scim.User
	if s.db.QueryRow("SELECT data FROM users WHERE id = ?", id).Scan(&data) != nil || json.Unmarshal(data, &u) != nil {
		return false
	}
	return matches(u.Password, password)
}

// filters says where the attributes are: in the document, and those that
// have a column of their own there
func filters(typ *scim.ResourceType, name string) *sqlfilter.Translator {
	t := sqlfilter.JSON(sqlfilter.SQLite, typ, "r.data")
	t.Columns["id"] = sqlfilter.Column{SQL: "r.id"}
	t.Columns["meta.created"] = sqlfilter.Column{SQL: "r.created", Time: sqlfilter.UnixNano}
	t.Columns["meta.lastModified"] = sqlfilter.Column{SQL: "r.updated", Time: sqlfilter.UnixNano}
	t.Columns[name] = sqlfilter.Column{SQL: t.Columns[name].SQL, Folded: "r.name"}
	out, err := sqlfilter.New(t)
	if err != nil {
		panic(err) // the table above is wrong, whatever the database holds
	}
	return out
}

// table is a scim.Store in one SQL table
type table[T inmem.Resource] struct {
	db      *sql.DB
	name    string
	filters *sqlfilter.Translator
	head    func(*T) (*string, **scim.Meta)
	folded  func(*T) string
	taken   string                // what to tell a client whose name is taken
	prepare func(next *T) error   // before a write takes the lock: what is slow
	keep    func(stored, next *T) // before a write: what next does not say and must not lose
	hide    func(*T)              // after a read: what is never returned
}

func (t *table[T]) Capabilities() scim.Capabilities { return scim.Capabilities{Sort: true} }

const columns = "r.id, r.version, r.created, r.updated, r.data"

// scan reads one row, with what must not be returned still in it
func (t *table[T]) scan(row interface{ Scan(...any) error }) (*T, error) {
	var id string
	var version, created, updated int64
	var data []byte
	if err := row.Scan(&id, &version, &created, &updated, &data); err != nil {
		return nil, err
	}
	r := new(T)
	if err := json.Unmarshal(data, r); err != nil {
		return nil, fmt.Errorf("%s %s: %w", t.name, id, err)
	}
	t.stamp(r, id, version, created, updated)
	return r, nil
}

// stamp sets what the store owns
func (t *table[T]) stamp(r *T, id string, version, created, updated int64) {
	at, changed := time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	rid, meta := t.head(r)
	*rid, *meta = id, &scim.Meta{Created: &at, LastModified: &changed, Version: strconv.FormatInt(version, 10)}
}

func (t *table[T]) Get(ctx context.Context, id string, _ scim.GetOptions) (*T, error) {
	r, err := t.scan(t.db.QueryRowContext(ctx, "SELECT "+columns+" FROM "+t.name+" r WHERE r.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, scim.ErrNotFound
	}
	if err != nil {
		return nil, err // any other error is the gateway's 500, with this in the log
	}
	t.hide(r)
	return r, nil
}

func (t *table[T]) List(ctx context.Context, q scim.Query) (page scim.Page[T], err error) {
	w := t.filters.Where(q.Filter)
	where, order, inSQL := " FROM "+t.name+" r WHERE "+w.SQL, "", w.Rest == nil
	if q.Sort != nil {
		by, ok := t.filters.OrderBy(*q.Sort)
		order, inSQL = by+", ", inSQL && ok
	}
	if !inSQL { // SQL narrowed the rows down; the gateway's own engine does the rest
		all, err := t.read(ctx, "SELECT "+columns+where+" ORDER BY r.created, r.id", w.Args)
		if err != nil {
			return page, err
		}
		return inmem.List(all, q)
	}
	if err = t.db.QueryRowContext(ctx, "SELECT count(*)"+where, w.Args...).Scan(&page.Total); err != nil || q.Count == 0 {
		return page, err
	}
	page.Resources, err = t.read(ctx, "SELECT "+columns+where+" ORDER BY "+order+"r.created, r.id LIMIT ? OFFSET ?", append(w.Args, q.Count, q.StartIndex-1))
	return page, err
}

func (t *table[T]) read(ctx context.Context, query string, args []any) (list []*T, err error) {
	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		r, err := t.scan(rows)
		if err != nil {
			return nil, err
		}
		t.hide(r)
		list = append(list, r)
	}
	return list, rows.Err()
}

func (t *table[T]) Create(ctx context.Context, r *T, _ scim.CreateOptions) (*T, error) {
	if err := t.prepare(r); err != nil {
		return nil, err
	}
	id, now := rand.Text(), time.Now().UnixNano()
	data, err := t.document(r)
	if err != nil {
		return nil, err
	}
	if _, err := t.db.ExecContext(ctx, "INSERT INTO "+t.name+" (id, name, version, created, updated, data) VALUES (?, ?, 1, ?, ?, ?)", id, t.folded(r), now, now, data); err != nil {
		return nil, t.refused(err)
	}
	t.stamp(r, id, 1, now, now)
	t.hide(r)
	return r, nil
}

// Replace reads and writes in one transaction, which holds the write lock:
// nothing can come between the comparison of the version and the update.
func (t *table[T]) Replace(ctx context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	if err := t.prepare(r); err != nil {
		return nil, err
	}
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }() // does nothing after Commit
	stored, err := t.scan(tx.QueryRowContext(ctx, "SELECT "+columns+" FROM "+t.name+" r WHERE r.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, scim.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_, meta := t.head(stored)
	version, created, now := (*meta).Version, (*meta).Created.UnixNano(), time.Now().UnixNano()
	if o.ExpectedVersion != "" && o.ExpectedVersion != version {
		return nil, scim.ErrVersionMismatch
	}
	t.keep(stored, r)
	data, err := t.document(r)
	if err != nil {
		return nil, err
	}
	var next int64
	if err := tx.QueryRowContext(ctx, "UPDATE "+t.name+" SET name = ?, version = version + 1, updated = ?, data = ? WHERE id = ? RETURNING version", t.folded(r), now, data, id).Scan(&next); err != nil {
		return nil, t.refused(err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	t.stamp(r, id, next, created, now)
	t.hide(r)
	return r, nil
}

func (t *table[T]) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	done, err := t.db.ExecContext(ctx, "DELETE FROM "+t.name+" WHERE id = ? AND (? = '' OR CAST(version AS TEXT) = ?)", id, o.ExpectedVersion, o.ExpectedVersion)
	if err != nil {
		return err
	}
	if n, err := done.RowsAffected(); err != nil || n > 0 {
		return err
	}
	if _, err := t.Get(ctx, id, scim.GetOptions{}); err != nil {
		return err // ErrNotFound
	}
	return scim.ErrVersionMismatch
}

// document is what the data column holds: the resource without what has a
// column of its own
func (t *table[T]) document(r *T) (string, error) {
	id, meta := t.head(r)
	*id, *meta = "", nil
	data, err := json.Marshal(r)
	return string(data), err
}

// refused turns what the database says about a value into the contract's
// words
func (t *table[T]) refused(err error) error {
	var e *sqlite.Error
	switch {
	case !errors.As(err, &e):
		return err
	case e.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE:
		return scim.Errorf(scim.ErrUniqueness, "%s", t.taken)
	case e.Code() == sqlite3.SQLITE_CONSTRAINT_CHECK:
		return scim.Errorf(scim.ErrInvalidValue, "the resource is nested too deeply")
	}
	return err
}

// passwordRounds is what OWASP recommends for PBKDF2 with SHA-256
var passwordRounds = 600_000

func hash(password string) (string, error) {
	salt := []byte(rand.Text())
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordRounds, sha256.Size)
	return fmt.Sprintf("%d$%s$%s", passwordRounds, salt, base64.RawStdEncoding.EncodeToString(key)), err
}

func matches(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 {
		return false
	}
	rounds, _ := strconv.Atoi(parts[0])
	want, _ := base64.RawStdEncoding.DecodeString(parts[2])
	key, err := pbkdf2.Key(sha256.New, password, []byte(parts[1]), max(rounds, 1), sha256.Size)
	return err == nil && subtle.ConstantTimeCompare(key, want) == 1
}

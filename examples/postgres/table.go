package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/marcelom97/scimgateway/contrib/sqlfilter"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
)

// kind is what the statements must know about users or groups
type kind[T inmem.Resource] struct {
	table   string
	filters *sqlfilter.Translator
	head    func(*T) (*string, **scim.Meta)
	name    func(*T) string  // userName or displayName
	taken   string           // what to tell a client whose name is taken
	secret  func(*T) *string // the password, which has a column and is never returned
	strip   func(*T)         // removes what is rows of another table
	// load reads those rows, for the attributes that are needed
	load func(ctx context.Context, db querier, tenant string, need func(string) bool, byID map[string]*T, ids []string) error
}

// table is a scim.Store: one kind of resource of one tenant
type table[T inmem.Resource] struct {
	*kind[T]
	db     *sql.DB
	tenant string
}

// querier is a database or a transaction
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (t *table[T]) Capabilities() scim.Capabilities { return scim.Capabilities{Sort: true} }

const columns = "r.id, r.version, r.created, r.updated, r.data"

func (t *table[T]) scan(row interface{ Scan(...any) error }) (*T, error) {
	var id string
	var version int64
	var created, updated time.Time
	var data []byte
	if err := row.Scan(&id, &version, &created, &updated, &data); err != nil {
		return nil, err
	}
	r := new(T)
	if err := json.Unmarshal(data, r); err != nil {
		return nil, fmt.Errorf("%s %s: %w", t.table, id, err)
	}
	created, updated = created.UTC(), updated.UTC()
	rid, meta := t.head(r)
	*rid, *meta = id, &scim.Meta{Created: &created, LastModified: &updated, Version: strconv.FormatInt(version, 10)}
	return r, nil
}

func everything(string) bool { return true }

func (t *table[T]) Get(ctx context.Context, id string, o scim.GetOptions) (*T, error) {
	r, err := t.get(ctx, t.db, id, "")
	if err != nil {
		return nil, err
	}
	return r, t.load(ctx, t.db, t.tenant, o.Attributes.Wants, map[string]*T{id: r}, []string{id})
}

// get reads one row, without what is in other tables
func (t *table[T]) get(ctx context.Context, db querier, id, lock string) (*T, error) {
	r, err := t.scan(db.QueryRowContext(ctx, "SELECT "+columns+" FROM "+t.table+" r WHERE r.tenant = $1 AND r.id = $2"+lock, t.tenant, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, scim.ErrNotFound
	}
	return r, err // any other error is the gateway's 500, with this in the log
}

func (t *table[T]) List(ctx context.Context, q scim.Query) (page scim.Page[T], err error) {
	w := t.filters.Where(q.Filter, t.tenant)
	where, order, inSQL := " FROM "+t.table+" r WHERE r.tenant = $1 AND "+w.SQL, "", w.Rest == nil
	if q.Sort != nil {
		by, ok := t.filters.OrderBy(*q.Sort)
		order, inSQL = by+", ", inSQL && ok
	}
	if !inSQL {
		// SQL narrowed the rows down; the gateway's own engine does the rest.
		// A store that must never read a whole tenant returns
		// scim.ErrInvalidFilter here
		all, err := t.read(ctx, q.Needs, "SELECT "+columns+where+" ORDER BY r.created, r.id", w.Args)
		if err != nil {
			return page, err
		}
		return inmem.List(all, q)
	}
	if err = t.db.QueryRowContext(ctx, "SELECT count(*)"+where, w.Args...).Scan(&page.Total); err != nil || q.Count == 0 {
		return page, err
	}
	n := len(w.Args)
	page.Resources, err = t.read(ctx, q.Attributes.Wants, fmt.Sprintf("SELECT %s%s ORDER BY %sr.created, r.id LIMIT $%d OFFSET $%d", columns, where, order, n+1, n+2),
		append(w.Args, q.Count, q.StartIndex-1))
	return page, err
}

func (t *table[T]) read(ctx context.Context, need func(string) bool, query string, args []any) (list []*T, err error) {
	byID, ids := map[string]*T{}, []string{}
	err = each(ctx, t.db, query, args, func(row *sql.Rows) error {
		r, err := t.scan(row)
		if err != nil {
			return err
		}
		id, _ := t.head(r)
		list, ids, byID[*id] = append(list, r), append(ids, *id), r
		return nil
	})
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list, t.load(ctx, t.db, t.tenant, need, byID, ids)
}

func (t *table[T]) Create(ctx context.Context, r *T, _ scim.CreateOptions) (*T, error) {
	return t.insert(ctx, t.db, r)
}

func (t *table[T]) insert(ctx context.Context, db querier, r *T) (*T, error) {
	names, values, err := t.row(r)
	if err != nil {
		return nil, err
	}
	names, args := append([]string{"tenant", "id"}, names...), append([]any{t.tenant, rand.Text()}, values...)
	marks := make([]string, len(args))
	for i := range args {
		marks[i] = fmt.Sprintf("$%d", i+1)
	}
	created, err := t.scan(db.QueryRowContext(ctx, "INSERT INTO "+t.table+" AS r ("+strings.Join(names, ", ")+") VALUES ("+strings.Join(marks, ", ")+") RETURNING "+columns, args...))
	return created, t.refused(err)
}

func (t *table[T]) Replace(ctx context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	updated, err := t.update(ctx, t.db, id, r, o.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	return updated, t.load(ctx, t.db, t.tenant, everything, map[string]*T{id: updated}, []string{id})
}

// update compares the version and writes in one statement. With no r it
// gives the row a new version alone.
func (t *table[T]) update(ctx context.Context, db querier, id string, r *T, expected string) (*T, error) {
	set, args := "", []any{t.tenant, id, expected}
	if r != nil {
		names, values, err := t.row(r)
		if err != nil {
			return nil, err
		}
		for i, name := range names {
			args = append(args, values[i])
			set += fmt.Sprintf(", %s = $%d", name, len(args))
		}
	}
	updated, err := t.scan(db.QueryRowContext(ctx, "UPDATE "+t.table+" AS r SET version = r.version + 1, updated = now()"+set+
		" WHERE r.tenant = $1 AND r.id = $2 AND ($3 = '' OR r.version::text = $3) RETURNING "+columns, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, t.missed(ctx, db, id)
	}
	return updated, t.refused(err)
}

func (t *table[T]) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	return t.remove(ctx, t.db, id, o)
}

func (t *table[T]) remove(ctx context.Context, db querier, id string, o scim.DeleteOptions) error {
	done, err := db.ExecContext(ctx, "DELETE FROM "+t.table+" WHERE tenant = $1 AND id = $2 AND ($3 = '' OR version::text = $3)", t.tenant, id, o.ExpectedVersion)
	if err != nil {
		return err
	}
	if n, err := done.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return t.missed(ctx, db, id)
}

// missed says why a write found no row
func (t *table[T]) missed(ctx context.Context, db querier, id string) error {
	if _, err := t.get(ctx, db, id, ""); err != nil {
		return err // ErrNotFound
	}
	return scim.ErrVersionMismatch
}

// row returns the columns a write sets. A password that is not given is not
// among them, so the stored one stays. An extension with a value that is
// never returned needs the same care: see scim.KeepNeverReturned.
func (t *table[T]) row(r *T) (names []string, values []any, err error) {
	names, values = []string{"name"}, []any{scim.Fold(t.name(r))}
	if password := t.secret(r); *password != "" {
		hashed, err := hash(*password)
		if err != nil {
			return nil, nil, err
		}
		names, values = append(names, "password"), append(values, hashed)
		*password = ""
	}
	id, meta := t.head(r)
	*id, *meta = "", nil
	t.strip(r)
	data, err := json.Marshal(r)
	return append(names, "data"), append(values, string(data)), err
}

// refused turns what the database says about a value into the contract's
// words
func (t *table[T]) refused(err error) error {
	var e *pq.Error
	switch {
	case !errors.As(err, &e):
		return err
	case e.Code == "23505" && t.taken != "": // unique_violation
		return scim.Errorf(scim.ErrUniqueness, "%s", t.taken)
	case e.Code.Class() == "22", // data_exception: a NUL in a text, a number beyond what jsonb holds
		e.Code == "54000": // program_limit_exceeded: a name longer than an index holds
		return scim.Errorf(scim.ErrInvalidValue, "a value cannot be stored")
	}
	return err
}

func (t *table[T]) transaction(ctx context.Context, do func(*sql.Tx) error) error {
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := do(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// each runs a query and calls do for every row
func each(ctx context.Context, db querier, query string, args []any, do func(*sql.Rows) error) error {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	for rows.Next() {
		if err := do(rows); err != nil {
			return errors.Join(err, rows.Close())
		}
	}
	return errors.Join(rows.Err(), rows.Close())
}

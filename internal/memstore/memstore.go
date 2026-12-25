// Package memstore is a store that keeps resources in a map: what
// scimtest.MemoryBackend is made of, and what tests build broken stores
// from. One generic table serves users and groups. It keeps whole
// resources and answers every query with inmem.List.
package memstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"sync"
	"time"

	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
)

// Table is a store of one resource type, held in a map.
type Table[T inmem.Resource] struct {
	mu   sync.RWMutex
	rows map[string]*T // the stored values; a caller only ever gets copies
	cfg  Config[T]
}

// Config tells a table the few things it must know about T.
type Config[T inmem.Resource] struct {
	// Head returns pointers to the id and the meta of a resource
	Head func(*T) (id *string, meta **scim.Meta)
	// Unique returns the value that must be unique among the resources,
	// or "" when the type has none
	Unique func(*T) string
	// Keep copies from the stored resource what a replacement must not
	// lose, such as a password the request did not send. May be nil.
	Keep func(stored, next *T) error
	// Hide removes what must not be returned, such as a password. May be nil.
	Hide func(*T)
}

// NewTable returns an empty table.
func NewTable[T inmem.Resource](cfg Config[T]) *Table[T] {
	return &Table[T]{rows: map[string]*T{}, cfg: cfg}
}

// clone copies a resource through its JSON form: slow, and obviously a
// copy. The contract asks for copies in both directions.
func clone[T inmem.Resource](v *T) *T {
	data, _ := json.Marshal(v)
	out := new(T)
	_ = json.Unmarshal(data, out)
	return out
}

func (t *Table[T]) out(stored *T) *T {
	c := clone(stored)
	if t.cfg.Hide != nil {
		t.cfg.Hide(c)
	}
	return c
}

func (t *Table[T]) version(v *T) string {
	_, meta := t.cfg.Head(v)
	if *meta == nil {
		return ""
	}
	return (*meta).Version
}

// taken reports whether another resource already has v's unique value
func (t *Table[T]) taken(v *T, id string) bool {
	if t.cfg.Unique == nil {
		return false
	}
	key := t.cfg.Unique(v)
	for otherID, other := range t.rows {
		if otherID != id && key != "" && t.cfg.Unique(other) == key {
			return true
		}
	}
	return false
}

// Get returns a copy of the resource. It ignores the projection, which is
// always allowed: the gateway cuts the response itself.
func (t *Table[T]) Get(_ context.Context, id string, _ scim.GetOptions) (*T, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	stored, ok := t.rows[id]
	if !ok {
		return nil, scim.ErrNotFound
	}
	return t.out(stored), nil
}

// List answers any query with the gateway's own engine. Only the page is
// copied.
func (t *Table[T]) List(_ context.Context, q scim.Query) (scim.Page[T], error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	all := make([]*T, 0, len(t.rows))
	for _, stored := range t.rows {
		all = append(all, stored)
	}
	page, err := inmem.List(all, q)
	if err != nil {
		return scim.Page[T]{}, err
	}
	for i, stored := range page.Resources {
		page.Resources[i] = t.out(stored)
	}
	return page, nil
}

// Create stores a copy of r under a new id.
func (t *Table[T]) Create(_ context.Context, r *T, _ scim.CreateOptions) (*T, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.taken(r, "") {
		return nil, scim.Errorf(scim.ErrUniqueness, "the name is already in use")
	}
	next := clone(r)
	id, meta := t.cfg.Head(next)
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	*id = hex.EncodeToString(raw)
	now := time.Now().UTC()
	*meta = &scim.Meta{Created: &now, LastModified: &now, Version: "1"}
	t.rows[*id] = next
	return t.out(next), nil
}

// Replace stores a copy of r in place of the resource with this id. The
// version is compared and the resource written under one lock: that is the
// whole of what makes the gateway's PATCH safe.
func (t *Table[T]) Replace(_ context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	stored, ok := t.rows[id]
	if !ok {
		return nil, scim.ErrNotFound
	}
	if o.ExpectedVersion != "" && o.ExpectedVersion != t.version(stored) {
		return nil, scim.ErrVersionMismatch
	}
	if t.taken(r, id) {
		return nil, scim.Errorf(scim.ErrUniqueness, "the name is already in use")
	}
	next := clone(r)
	nextID, meta := t.cfg.Head(next)
	_, storedMeta := t.cfg.Head(stored)
	n, _ := strconv.ParseUint((*storedMeta).Version, 10, 64)
	now := time.Now().UTC()
	*nextID = id
	*meta = &scim.Meta{Created: (*storedMeta).Created, LastModified: &now, Version: strconv.FormatUint(n+1, 10)}
	if t.cfg.Keep != nil {
		if err := t.cfg.Keep(stored, next); err != nil {
			return nil, err
		}
	}
	t.rows[id] = next
	return t.out(next), nil
}

// Delete removes the resource.
func (t *Table[T]) Delete(_ context.Context, id string, o scim.DeleteOptions) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	stored, ok := t.rows[id]
	if !ok {
		return scim.ErrNotFound
	}
	if o.ExpectedVersion != "" && o.ExpectedVersion != t.version(stored) {
		return scim.ErrVersionMismatch
	}
	delete(t.rows, id)
	return nil
}

// Capabilities: inmem.List sorts. The table has versions and no page limit
// of its own.
func (t *Table[T]) Capabilities() scim.Capabilities {
	return scim.Capabilities{Sort: true}
}

// Stored returns a copy of a resource as it is held, with what Hide would
// remove.
func (t *Table[T]) Stored(id string) (*T, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	stored, ok := t.rows[id]
	if !ok {
		return nil, false
	}
	return clone(stored), true
}

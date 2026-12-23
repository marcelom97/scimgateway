// Package service is the one lifecycle of a resource, written once for
// every resource type and used by both the HTTP handlers and the bulk
// processor. It knows nothing of net/http.
//
// A write is one pipeline: decode against the schema, drop what the client
// may not write, validate, read the current resource, compute the new state
// (a PATCH program or the PUT merge), check the result, call the store with
// the version that was read, and retry when that version is no longer the
// stored one. v1 had three copies of this, and they had diverged.
package service

import (
	"context"
	"reflect"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/schema"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Kind is one resource type of one mounted backend: its description, its
// store with the Go type erased, and, for groups, the member store. The
// service has no code that names User or Group.
type Kind struct {
	Type    *scim.ResourceType // the gateway's frozen copy
	Store   Store
	Members scim.MemberStore // nil unless the backend set Backend.Members
	Caps    scim.Capabilities
	// Scope names what the resources of this kind are unique within: the
	// mount and, for a per-caller mount, the caller's tenant. Two kinds with
	// one scope and one type share a queue per resource id; see ShareQueues.
	Scope string

	backend any // the store as the backend has it
}

// ShareQueues gives the kinds of a new mount the queues of those that are
// mounted already and have the same store, when it has no versions: there a
// queue is all that keeps two writes to one resource apart. Two stores never
// share one, or a slow call to one tenant's store would hold up another's.
// A store value that cannot be compared is taken for a store of its own.
func ShareQueues(kinds, mounted []*Kind) {
	for _, k := range kinds {
		for _, m := range mounted {
			if k.Caps.NoVersions && k.Type.Name == m.Type.Name && reflect.ValueOf(k.backend).Comparable() && reflect.ValueOf(m.backend).Comparable() && k.backend == m.backend {
				k.Scope = m.Scope
			}
		}
	}
}

// Store is a scim.Store[T] seen through its codec: it takes and returns
// documents.
type Store interface {
	Get(ctx context.Context, id string, want scim.Projection) (doc.Doc, error)
	List(ctx context.Context, q scim.Query) (Page, error)
	Create(ctx context.Context, d doc.Doc) (doc.Doc, error)
	Replace(ctx context.Context, id string, d doc.Doc, expected string) (doc.Doc, error)
	Delete(ctx context.Context, id, expected string) error
}

// Page is one page of documents.
type Page struct {
	Docs  []doc.Doc
	Total int
}

// Erase hides the type parameter of a store behind its codec, and is the
// boundary between a store and the engine. Everything a store returns
// passes through in(), which
//
//   - converts it at once, copying, so the engine holds no memory a store
//     may still write to;
//   - refuses a nil resource without an error, and a version that cannot be
//     an ETag: both are bugs of the store, answered 500, never 404;
//   - removes what is never returned (the User codec has already left the
//     password out; this covers what a schema table adds);
//   - derives schemas, which the gateway owns.
func Erase[T any](s scim.Store[T], c doc.Codec[T], t *scim.ResourceType, caps scim.Capabilities) Store {
	return erased[T]{s, c, t, caps}
}

type erased[T any] struct {
	s    scim.Store[T]
	c    doc.Codec[T]
	t    *scim.ResourceType
	caps scim.Capabilities
}

func (e erased[T]) in(v *T, err error) (doc.Doc, error) {
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, scimerr.Contract("the %s store returned no resource and no error", e.t.Name)
	}
	d, err := e.c.From(v)
	if err != nil {
		return nil, scimerr.Contract("the %s store returned a resource the gateway cannot read: %v", e.t.Name, err)
	}
	return boundary(d, e.t, e.caps)
}

// boundary is what every document that comes from a store passes through,
// whatever its Go type was
func boundary(d doc.Doc, t *scim.ResourceType, caps scim.Capabilities) (doc.Doc, error) {
	switch version := d.Version(); {
	case caps.NoVersions: // declared: whatever the store put there is not a version
		if meta, ok := d["meta"].(map[string]any); ok {
			delete(meta, "version")
		}
	case !validVersion(version):
		return nil, scimerr.Contract("the %s store returned meta.version %q: a version is visible ASCII without quotes, commas or spaces (an upstream ETag goes in without its W/ and quotes)", t.Name, version)
	}
	schema.StripNever(d, t)
	schema.SetSchemas(d, t)
	return d, nil
}

// Guard puts a store that already speaks documents behind the same
// boundary. The engine is generic: a resource type other than User and
// Group needs a schema table and a store, and no code here. v2.0 mounts
// only the two built-in types; Guard is how a test, and a later release,
// serves a third.
func Guard(s Store, t *scim.ResourceType, caps scim.Capabilities) Store { return guarded{s, t, caps} }

type guarded struct {
	s    Store
	t    *scim.ResourceType
	caps scim.Capabilities
}

func (g guarded) in(d doc.Doc, err error) (doc.Doc, error) {
	if err != nil {
		return nil, err
	}
	if d == nil {
		return nil, scimerr.Contract("the %s store returned no resource and no error", g.t.Name)
	}
	return boundary(d.Clone(), g.t, g.caps)
}

func (g guarded) Get(ctx context.Context, id string, want scim.Projection) (doc.Doc, error) {
	return g.in(g.s.Get(ctx, id, want))
}

func (g guarded) List(ctx context.Context, q scim.Query) (Page, error) {
	page, err := g.s.List(ctx, q)
	for i := range page.Docs {
		if err == nil {
			page.Docs[i], err = g.in(page.Docs[i], nil)
		}
	}
	return page, err
}

func (g guarded) Create(ctx context.Context, d doc.Doc) (doc.Doc, error) {
	return g.in(g.s.Create(ctx, d))
}

func (g guarded) Replace(ctx context.Context, id string, d doc.Doc, expected string) (doc.Doc, error) {
	return g.in(g.s.Replace(ctx, id, d, expected))
}

func (g guarded) Delete(ctx context.Context, id, expected string) error {
	return g.s.Delete(ctx, id, expected)
}

// validVersion reports whether a store's token can be written between the
// quotes of an ETag and read back from an If-Match list. Empty is valid
// here; whether a version is required is the write loop's question.
func validVersion(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c <= ' ' || c >= 0x7f || c == '"' || c == ',' {
			return false
		}
	}
	return true
}

func (e erased[T]) Get(ctx context.Context, id string, want scim.Projection) (doc.Doc, error) {
	return e.in(e.s.Get(ctx, id, scim.GetOptions{Attributes: want}))
}

func (e erased[T]) List(ctx context.Context, q scim.Query) (Page, error) {
	page, err := e.s.List(ctx, q)
	if err != nil {
		return Page{}, err
	}
	if len(page.Resources) > q.Count || page.Total < len(page.Resources) || page.Total < 0 {
		return Page{}, scimerr.Contract("the %s store returned %d resources and total %d for a page of %d", e.t.Name, len(page.Resources), page.Total, q.Count)
	}
	out := Page{Total: page.Total, Docs: make([]doc.Doc, len(page.Resources))}
	for i, v := range page.Resources {
		// A nil entry is a contract violation like a nil resource: it would
		// make the page shorter than its total says, and v1 hid it.
		if out.Docs[i], err = e.in(v, nil); err != nil {
			return Page{}, err
		}
	}
	return out, nil
}

func (e erased[T]) Create(ctx context.Context, d doc.Doc) (doc.Doc, error) {
	v, err := e.c.To(d)
	if err != nil {
		return nil, err
	}
	return e.in(e.s.Create(ctx, v))
}

func (e erased[T]) Replace(ctx context.Context, id string, d doc.Doc, expected string) (doc.Doc, error) {
	v, err := e.c.To(d)
	if err != nil {
		return nil, err
	}
	return e.in(e.s.Replace(ctx, id, v, scim.ReplaceOptions{ExpectedVersion: expected}))
}

func (e erased[T]) Delete(ctx context.Context, id, expected string) error {
	return e.s.Delete(ctx, id, scim.DeleteOptions{ExpectedVersion: expected})
}

// Types returns the frozen descriptions of the resource types a shape
// serves, in the order the gateway lists them. It clones; it runs at mount.
func Types(s scim.Shape) (types []*scim.ResourceType, caps []scim.Capabilities) {
	add := func(ts *scim.TypeShape, builtin func() *scim.ResourceType) {
		if ts == nil {
			return
		}
		t := builtin()
		if ts.Type != nil {
			t = ts.Type.Clone()
		}
		types, caps = append(types, t), append(caps, ts.Capabilities)
	}
	add(s.Users, scim.UserType)
	add(s.Groups, scim.GroupType)
	return types, caps
}

// Bind joins the stores of a backend to frozen types. It is the only place
// that knows which Go type each built-in resource type has, and it copies
// no schema: a per-caller mount calls it for every request.
//
// mount and tenant say whose resources these are, for the queues.
func Bind(b scim.Backend, types []*scim.ResourceType, caps []scim.Capabilities, mount, tenant string) []*Kind {
	var kinds []*Kind
	for i, t := range types {
		k := &Kind{Type: t, Caps: caps[i], Scope: mount + "\x00" + tenant}
		switch t.Name {
		case "User":
			k.Store, k.backend = Erase(b.Users, doc.Users, t, caps[i]), b.Users
		case "Group":
			k.Store, k.Members, k.backend = Erase(b.Groups, doc.Groups, t, caps[i]), b.Members, b.Groups
		}
		kinds = append(kinds, k)
	}
	return kinds
}

// Kinds builds the kinds of a fixed backend.
func Kinds(b scim.Backend, mount string) []*Kind {
	types, caps := Types(scim.ShapeOf(b))
	return Bind(b, types, caps, mount, "")
}

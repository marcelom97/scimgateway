package scim

import (
	"context"
	"strings"
)

// Store is the whole contract for one resource type. T is the resource as a
// value type ([User], [Group]); the methods take and return *T. All six
// methods are required, and nothing else is ever looked for on a store by a
// type assertion, so a wrapper that forgets a method does not compile and a
// wrapper that embeds a Store loses nothing.
//
// # Ownership
//
// A store returns values it no longer touches: a copy, never its own stored
// object. The gateway converts what it gets before the call's goroutine
// does anything else and keeps no reference to it. What the gateway passes
// in is the store's to keep.
//
// # Who sets what
//
// The store sets id, meta.created, meta.lastModified and meta.version.
// meta.lastModified is the time of the last write that changed something. An
// id belongs to one resource of the backend: a user and a group never have
// the same one (RFC 7643, section 3.1), so two tables that count from 1 need
// a prefix for one of them. The store may set a user's groups, which are
// read-only for clients; without them a client reads memberships from the
// groups. The gateway sets schemas, meta.resourceType, meta.location and
// the $ref of members and groups; that of a manager is the client's text. It
// has already removed what the client may not write and what the store's
// schema does not hold. A user whose Active is nil is neither active nor
// inactive; what a store does with that is at [User.Active].
//
// # Passwords
//
// A password travels from a request to the store and never back. A
// non-empty password in Create or Replace is new clear text; an empty one in
// Replace means "keep what is stored". Whatever a store returns in the
// password field is discarded by the gateway at once: it reaches no
// response, no filter, no comparison and no later Replace.
//
// The same holds for every other value that is never returned: an attribute
// of an extension whose row says [ReturnedNever]. The gateway removes it
// from what a store returns, so a Replace has it only when a request sets
// it. Absent means "keep what is stored", also when the whole extension is
// absent. [KeepNeverReturned] does that for a store that keeps an extension
// as one document. A [MemberStore] that is given Attributes does the same.
//
// "Keep" is all an absent value can say. So no request clears one. A PATCH
// whose path names it and that has no value for it is 400. Inside an object
// an empty one is ignored: a client that sends a whole resource has nothing
// else to put there. Removing the object or the extension around it removes
// what a client can see. And it is always
// one plain value, alone or in an object that is not in a list; a schema
// that says otherwise cannot be mounted.
//
// A filter cannot ask for such a value. It can ask for the extension that
// holds it: "urn:example:User pr" may find a user who has nothing else in
// that extension. The value itself stays unknown.
//
// # Versions
//
// Every resource a store returns carries [Meta.Version]. A backend that has
// none, such as a file, gets one from inmem.ContentVersion, computed from the
// whole resource and compared under a lock of the store.
//
//   - It changes whenever a full read of the resource would return something
//     else, and it is the same whatever attributes a read asked for.
//   - It need not cover a write that changes nothing a read returns, such as
//     a new password.
//   - It need not cover attributes the store derives from other resources: a
//     user's groups. A conditional GET of a user therefore does not notice a
//     change of its memberships. A store that wants it to changes the
//     user's version when they change.
//
// A write with an expected version succeeds only if the stored version
// equals it, and the comparison and the write are one atomic step: a WHERE
// clause, an If-Match header upstream, a check under the store's own lock.
// A write that fails with ErrVersionMismatch has changed nothing. That is
// what makes PATCH safe now that the gateway applies it.
//
// The expected version need not be one this store gave out: a client writes
// it into If-Match. It is printable ASCII, and if it is not the stored one
// that is a mismatch, not an error. So compare as text, as in WHERE
// version::text = $2, where a number would have to be parsed first.
//
// # Reads after writes
//
// Get sees every write that is done: once Create, Replace, Delete or
// ChangeMembers has returned, on any replica of the program, a Get returns
// that state or a later one. The gateway decides from a Get whether a PATCH
// or a PUT changes anything. From a stale one it can decide that a user is disabled
// already, write nothing and answer 200, and the user stays active. So Get
// reads from where the store writes, not from a cache or a read replica.
//
// Get returns one state: its version is never newer than the content beside
// it. A store that reads the version and the content in two steps reads the
// version first.
//
// List may lag behind, as an index or a read replica does. The gateway
// decides nothing from it; a client may see an old answer.
//
// # Concurrency
//
// Methods are called from many goroutines. The context is the request's and
// is the same for every call one request makes. Within one process and one
// mount the gateway runs the read-modify-write of one resource one request at
// a time, as long as a request takes no more than half of Limits.WriteContentionTimeout;
// the store's version check is what protects a slower one, and all of them
// across processes.
type Store[T any] interface {
	// Get returns the resource with this id as it is after every write that
	// is done, or ErrNotFound.
	//
	// An id, here and below, is what the client put into the URL. The
	// gateway passes on only what could be one: text without control
	// characters and without a part between slashes that is "." or "..". It
	// can hold a slash or a quote: escape it in a URL, and pass it to a
	// database as a parameter.
	//
	// o.Attributes says what the caller needs. A store may leave out the
	// rest, to skip what is costly to read, such as the members of a group.
	// With an empty projection it returns everything it stores: the gateway
	// writes back what it read. The gateway cuts the response to size
	// itself, so returning more is never wrong.
	Get(ctx context.Context, id string, o GetOptions) (*T, error)

	// List returns exactly one page of exactly the resources that match q.
	// The gateway never filters, sorts or cuts what List returns.
	//
	//   - The page is the resources at positions q.StartIndex to
	//     q.StartIndex+q.Count-1 of the matches, in an order that is total
	//     and the same for every page of the query. It is shorter than
	//     q.Count only when the matches run out.
	//   - Total is the number of all matches, on every page. q.Count 0 asks
	//     for the total alone.
	//   - A store that cannot evaluate q.Filter returns ErrInvalidFilter; it
	//     never returns a superset. A store that cannot sort by q.Sort.By
	//     returns ErrInvalidValue.
	//   - q.Attributes says what the response needs. What the filter and
	//     the sort need is the store's business: use q.Needs before skipping
	//     an attribute that is then filtered on in memory.
	//
	// inmem.List answers any query from a slice, and inmem.Match tests one
	// resource, with the gateway's own engine. A store that pushes part of
	// a filter down picks its conditions with [Conjuncts], narrows in its
	// backend, and hands the rows to inmem.List with the same query.
	List(ctx context.Context, q Query) (Page[T], error)

	// Create stores a new resource and returns it as stored, with its id,
	// meta.created, meta.lastModified and meta.version. A value that breaks
	// a uniqueness rule is ErrUniqueness, here and in Replace. One rule
	// every store has: no two users of a backend have the same userName,
	// compared without case (RFC 7643, section 4.1.1; see [Fold]). A
	// group is stored with the members it arrives with, member store or not.
	//
	// A value that the store does not take is ErrInvalidValue, here and in
	// every other write: a second e-mail address where there is room for
	// one, or a member or a manager that it does not know. A store never
	// leaves such a value out and reports success. What it never keeps is
	// not in its type: see [Backend].
	Create(ctx context.Context, r *T, o CreateOptions) (*T, error)

	// Replace stores r as the whole new state of the resource with this id
	// and returns it as stored. The gateway calls it for PUT and for PATCH,
	// after it applied the request to the resource it read; a store never
	// sees a PATCH operation. When there is no resource with this id, Replace
	// returns ErrNotFound and creates none: another request may have deleted
	// it since the gateway read it.
	//
	// When o.ExpectedVersion is not empty, Replace fails with
	// ErrVersionMismatch unless the stored version equals it, atomically
	// with the write and without any effect. It keeps meta.created, and
	// keeps the stored password, and every other value that is never
	// returned, when r has none. What only the store sets, id, meta and a
	// user's groups, r holds as Get returned it: it is not from the client,
	// and not to be stored.
	//
	// The members of a group are part of its state: a group without members
	// replaces one that has some. The gateway does not call Replace on a
	// group when the backend has a [MemberStore], which can do the work of
	// Replace: a [MemberChange] with ReplaceAll, r.Members and r.
	Replace(ctx context.Context, id string, r *T, o ReplaceOptions) (*T, error)

	// Delete removes the resource, or returns ErrNotFound. With an expected
	// version it behaves as Replace does. A store may remove references to
	// the resource, such as the memberships of a deleted user. A group that
	// loses a member this way changes its version, which a foreign key with
	// ON DELETE CASCADE does not do by itself.
	Delete(ctx context.Context, id string, o DeleteOptions) error

	// Capabilities says what the store can do. It is constant for the life
	// of the store. The gateway reads it when the backend is mounted,
	// publishes it in ServiceProviderConfig, and never sends a store a query
	// it did not declare.
	Capabilities() Capabilities
}

// grows is in the structs that may get fields of any kind in a minor
// release. It takes no space, and == does not compile with it: a struct that
// can be compared could never get a slice or a function.
type grows [0]func()

// GetOptions are the options of [Store.Get].
type GetOptions struct {
	Attributes Projection
}

// CreateOptions are the options of [Store.Create]. There are none yet: they
// are here because a method of an interface can never get another argument.
type CreateOptions struct {
	_ grows
}

// ReplaceOptions are the options of [Store.Replace].
type ReplaceOptions struct {
	_ grows

	// ExpectedVersion is the [Meta.Version] the stored resource must have.
	// The gateway sets it to the version of the resource it read, or to the
	// client's If-Match. Empty means no condition.
	ExpectedVersion string
}

// DeleteOptions are the options of [Store.Delete].
type DeleteOptions struct {
	_ grows

	ExpectedVersion string
}

// Capabilities describes a store. The zero value is the simplest store: it
// cannot sort and has no limit of its own.
type Capabilities struct {
	_ grows

	// Sort: List honours Query.Sort. Without it the gateway answers a
	// sortBy request with 400 and says so in ServiceProviderConfig; RFC
	// 7644 section 3.4.2.3 makes sorting optional, and neither Entra ID nor
	// Okta asks for it.
	Sort bool
	// MaxCount is the largest page List returns, when the backend has a
	// limit of its own that is below the gateway's. The gateway never asks
	// for more and publishes the smaller of the two. 0 means no limit.
	MaxCount int
}

// Query is a list request, validated and normalised by the gateway.
type Query struct {
	// Filter is nil when the client sent none. Its paths are bound to the
	// schema of the resource type. Conditions on what the gateway owns
	// (meta.resourceType, schemas) are already folded away.
	Filter Filter
	// Sort is nil for the store's default order. That must be total, and one
	// that a write does not change, such as by id: a client reads page after
	// page while others write. It is only set for a store that declared [Capabilities.Sort].
	Sort *Sort
	// StartIndex is 1-based and at least 1.
	StartIndex int
	// Count is the page size, already capped by the gateway's limit and by
	// [Capabilities.MaxCount]. 0 asks for the total alone.
	Count int
	// Attributes says which attributes the response needs; see Store.Get.
	Attributes Projection
}

// Needs reports whether the query needs a top-level attribute: because the
// response wants it, or because the filter or the sort names it. An
// extension is asked for by its URN. A store
// that skips costly attributes and then filters or sorts in memory asks
// Needs, not Attributes.Wants: a group read for
// excludedAttributes=members with the filter members.value eq "x" needs its
// members.
func (q Query) Needs(attr string) bool {
	if q.Attributes.Wants(attr) {
		return true
	}
	return q.Sort != nil && under(q.Sort.By, attr) || names(q.Filter, attr)
}

// under reports whether a path names a top-level attribute, a part of it, or
// something in the extension with this URN
func under(p AttrPath, attr string) bool {
	return p.Schema == "" && strings.EqualFold(p.Name, attr) || p.Schema != "" && strings.EqualFold(p.Schema, attr)
}

func names(f Filter, attr string) bool {
	switch x := f.(type) {
	case And:
		return names(x.Left, attr) || names(x.Right, attr)
	case Or:
		return names(x.Left, attr) || names(x.Right, attr)
	case Not:
		return names(x.Term, attr)
	case Compare:
		return under(x.Path, attr)
	case Present:
		return under(x.Path, attr)
	case ValuePath:
		return under(x.Path, attr)
	}
	return false
}

// Sort is the order of a list. Strings compare as the attribute's row says
// (By.Attr.CaseExact, or By.SubAttr.CaseExact under a sub-attribute), a
// multi-valued attribute by its primary value or else its first, and a
// resource without a value comes last ascending and first descending (RFC
// 7644 section 3.4.2.3). Ties are the store's to break, always in the same
// way.
type Sort struct {
	By         AttrPath
	Descending bool
}

// Page is one page of a list.
type Page[T any] struct {
	Resources []*T
	// Total is the number of all resources that match, on every page.
	Total int
}

// Projection says which attributes a caller needs. The zero value needs all
// of them. The gateway builds it from the request's attributes and
// excludedAttributes and from what the operation itself has to read.
type Projection struct {
	only, except []string // top-level attribute names, lower case
}

// Only returns a projection that needs just these top-level attributes. A
// store returns id and meta whatever a projection says.
func Only(attrs ...string) Projection { return Projection{only: lower(attrs)} }

// Except returns a projection that needs everything but these attributes.
func Except(attrs ...string) Projection { return Projection{except: lower(attrs)} }

// All reports whether everything is needed.
func (p Projection) All() bool { return len(p.only) == 0 && len(p.except) == 0 }

// Wants reports whether the top-level attribute is needed. An extension is
// asked for by its schema URN.
func (p Projection) Wants(attr string) bool {
	attr = strings.ToLower(attr)
	for _, a := range p.except {
		if a == attr {
			return false
		}
	}
	if len(p.only) == 0 {
		return true
	}
	for _, a := range p.only {
		if a == attr {
			return true
		}
	}
	return false
}

func lower(attrs []string) []string {
	out := make([]string, len(attrs))
	for i, a := range attrs {
		out[i] = strings.ToLower(strings.TrimSpace(a))
	}
	return out
}

// MemberStore changes a group without loading its members. A backend whose
// groups can be large sets [Backend.Members]; the gateway then sends every
// change to a stored group here, one of its name alone too, and none to the
// group store's Replace.
//
// It is a field of Backend, not an interface a store may also implement,
// so a wrapper around the group store cannot hide it.
type MemberStore interface {
	// ChangeMembers applies c to the group in one atomic step and returns
	// the group as stored afterwards. Members may be left out of the
	// result. A missing group is ErrNotFound.
	//
	// A change that changes nothing (every member to add is present, every
	// member to remove is absent, no attributes) leaves the version as it
	// is, as a PATCH that changes nothing does for every other resource.
	// ReplaceAll and Attributes may change it also when they set what is
	// stored already.
	ChangeMembers(ctx context.Context, groupID string, c MemberChange) (*Group, error)
}

// MemberChange is one atomic change to a group.
//
// The gateway has already folded the operations of a PATCH into it: Add and
// Remove never name the same member, and both are idempotent, so two
// requests that add different members need no version check and cannot
// lose one another's change.
type MemberChange struct {
	// Add lists members to add. A member that is present stays as it is
	// stored, display and type included: adding it changes nothing. A value
	// is text a client wrote that could be an id; see [Store.Get] for what
	// that can hold, and escape it in the same places. The same goes for
	// the values in Remove.
	Add []MemberRef
	// Remove lists the values of members to remove, compared exactly, with
	// case: "0015000000Abcde" does not remove "0015000000aBcde". Removing a
	// member that is absent changes nothing.
	Remove []string
	// ReplaceAll removes every member first; Add is then the whole new
	// list and Remove is empty. A PUT, and a PATCH that replaces or removes
	// the members attribute, arrive this way.
	ReplaceAll bool
	// Attributes, when not nil, also replaces every attribute of the group
	// but its members, as Replace would, in the same atomic step. It
	// keeps what Replace keeps: meta.created, and stored values that are
	// never returned and that Attributes does not have.
	// It is how a PUT, or a PATCH that changes a name and members together,
	// stays one write; a PATCH of the name alone comes with nothing to add
	// or remove. Its Members field is empty.
	Attributes *Group
	// ExpectedVersion is as in [ReplaceOptions].
	ExpectedVersion string
}

// Backend is what a gateway mounts under a name. Every optional ability is
// a field that is nil when absent: nothing is found by a type assertion, and
// a struct copy keeps what the copier does not know about.
//
// That is right for a wrapper that adds something, such as a log. One that
// must see every write wraps Members too: a group that is stored changes
// there and not through Replace. One that takes something away, such as every
// write, makes a new Backend from what it has wrapped: a copy would hand on
// the fields it does not wrap, Members among them, and writes would go there.
type Backend struct {
	_ grows

	// Users serves /Users. Nil: the backend has no users, and User is not
	// listed in /ResourceTypes.
	Users Store[User]
	// Groups serves /Groups. Nil: the backend has no groups; there are no
	// stubs to write.
	Groups Store[Group]
	// Members, when set, owns group membership; see [MemberStore]. It needs
	// Groups.
	Members MemberStore
	// UserType and GroupType replace the built-in descriptions of User and
	// Group. Start from [UserType] or [GroupType] to register an extension
	// schema, to tighten an attribute the backend owns, or to remove one it
	// does not store. Nil keeps the built-in description.
	UserType, GroupType *ResourceType
}

// Shape describes backends without being one: which resource types they
// serve, how those are described, and what their stores can do. A
// per-caller mount is given a Shape, because its discovery endpoints are
// public and must answer before any caller, and so any backend, is known.
type Shape struct {
	_ grows

	Users, Groups *TypeShape // nil: not served
	Members       bool       // the backends have a member store
}

// TypeShape is the part of a [Shape] for one resource type.
type TypeShape struct {
	_ grows

	Type         *ResourceType // nil: the built-in description
	Capabilities Capabilities
}

// ShapeOf returns the shape of a backend. Every backend a resolver returns
// must have the shape its mount declared.
func ShapeOf(b Backend) Shape {
	s := Shape{Members: b.Members != nil}
	if b.Users != nil {
		s.Users = &TypeShape{Type: b.UserType, Capabilities: b.Users.Capabilities()}
	}
	if b.Groups != nil {
		s.Groups = &TypeShape{Type: b.GroupType, Capabilities: b.Groups.Capabilities()}
	}
	return s
}

package service

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/patch"
	"github.com/marcelom97/scimgateway/v2/internal/quirk"
	"github.com/marcelom97/scimgateway/v2/internal/schema"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/scim"
)

// Service runs operations on kinds. Its settings are fixed by New: there
// are no setters. What changes while it serves is the set of resources that
// requests are queued for, which is empty when it is idle, and the list of
// unregistered extensions it has logged, which is bounded.
type Service struct {
	quirks                 quirk.Set
	writeContentionTimeout time.Duration
	maxPatchOperations     int
	maxPatchValues         int
	maxPatchComparisons    int
	maxPatchBytes          int64
	maxFilter              scim.ParseOptions
	maxPageSize            int
	defaultPageSize        int
	logger                 *slog.Logger
	queues                 queues
	noticed                noticed
}

// Options configures a Service. Zero fields take the defaults.
type Options struct {
	WriteContentionTimeout time.Duration     // default 10 s
	MaxPatchOperations     int               // default 1000
	MaxPatchValues         int               // default 10000
	MaxPatchComparisons    int               // default 50 million
	MaxPatchBytes          int64             // of text written into the values that paths select; default 10 MiB
	MaxFilter              scim.ParseOptions // the limits of a filter in the path of an operation
	MaxPageSize            int               // default 1000
	DefaultPageSize        int               // default 100
	Logger                 *slog.Logger
}

// New returns a service.
func New(o Options) *Service {
	def := func(v, d int) int {
		if v <= 0 {
			return d
		}
		return v
	}
	s := &Service{
		quirks: quirk.Tolerant, writeContentionTimeout: o.WriteContentionTimeout, logger: o.Logger,
		maxPatchOperations: def(o.MaxPatchOperations, 1000), maxPatchValues: def(o.MaxPatchValues, 10000),
		maxPatchComparisons: def(o.MaxPatchComparisons, 50_000_000), maxFilter: o.MaxFilter,
		maxPageSize: def(o.MaxPageSize, 1000), defaultPageSize: def(o.DefaultPageSize, 100), maxPatchBytes: o.MaxPatchBytes,
	}
	if s.maxPatchBytes <= 0 {
		s.maxPatchBytes = 10 << 20
	}
	if s.writeContentionTimeout <= 0 {
		s.writeContentionTimeout = 10 * time.Second
	}
	if s.logger == nil {
		s.logger = slog.New(slog.DiscardHandler)
	}
	// A read and a write of a slow store must fit into a turn, or requests
	// that would all succeed one after another refuse one another. And the
	// request behind a call that hangs needs time for a turn of its own.
	s.queues.limit = s.writeContentionTimeout / 2
	return s
}

// Precondition is what the client asked for with If-Match. The zero value
// is no precondition, which is what Entra ID and Okta send.
type Precondition struct {
	// Any is If-Match: *, which holds when the resource exists
	Any bool
	// Tags are the versions the client named, with W/ and quotes removed
	Tags []string
}

// ParseIfMatch reads an If-Match header, or the version of a bulk
// operation: a list of entity tags, each a quoted string with an optional
// W/ in front, or *. A comma inside the quotes belongs to the tag. Weak
// and strong tags compare alike: RFC 7644 shows If-Match with weak tags,
// which under RFC 9110's strong comparison would never match. A tag
// without quotes is accepted as it is, as v1's bulk accepted a bare version.
func ParseIfMatch(header string) Precondition {
	var p Precondition
	for rest := strings.TrimSpace(header); rest != ""; rest = strings.TrimLeft(rest, ", \t") {
		switch {
		case rest[0] == '*':
			p.Any, rest = true, rest[1:]
		case strings.HasPrefix(rest, `W/"`) || rest[0] == '"':
			rest = strings.TrimPrefix(rest, "W/")[1:]
			end := strings.IndexByte(rest, '"')
			if end < 0 {
				end = len(rest)
			}
			p.Tags = append(p.Tags, rest[:end])
			rest = strings.TrimPrefix(rest[end:], `"`)
		default:
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				end = len(rest)
			}
			p.Tags = append(p.Tags, strings.TrimSpace(rest[:end]))
			rest = rest[end:]
		}
	}
	return p
}

// pinned reports whether the client named versions. Only then is a lost
// race the client's to hear about.
func (p Precondition) pinned() bool { return len(p.Tags) > 0 && !p.Any }

// one returns the version the client named, when it is one and a store could
// have given it out. Any other needs a read: an empty version means "no
// condition" to a store, and text that is no version it may not accept.
func (p Precondition) one() (string, bool) {
	if p.pinned() && len(p.Tags) == 1 && p.Tags[0] != "" && validVersion(p.Tags[0]) {
		return p.Tags[0], true
	}
	return "", false
}

func (p Precondition) allows(version string) bool {
	if !p.pinned() {
		return true
	}
	for _, tag := range p.Tags {
		if tag == version && version != "" {
			return true
		}
	}
	return false
}

// Result is the outcome of an operation on one resource.
type Result struct {
	// Doc is the resource as stored. It is nil when a write returns no body
	// (a PATCH of a group through a member store), which is a 204.
	Doc     doc.Doc
	Version string
	// Changed is false for a PATCH that changed nothing: no write was made
	// and the version is the one that was read.
	Changed bool
	// Attempts is the number of read-modify-write rounds the write took
	Attempts int
}

func (s *Service) patchOptions(k *Kind) patch.Options {
	return patch.Options{Type: k.Type, Quirks: s.quirks, MaxOperations: s.maxPatchOperations, MaxValues: s.maxPatchValues, MaxFilter: s.maxFilter}
}

func (s *Service) schemaOptions(k *Kind) schema.Options {
	return schema.Options{Type: k.Type, Quirks: s.quirks}
}

// ParseOptions returns how filters and paths of a request for this kind
// are parsed: bound to its type, with the tolerances of the quirk table.
func (s *Service) ParseOptions(k *Kind) scim.ParseOptions {
	return scim.ParseOptions{
		Type:           k.Type,
		Strict:         !s.quirks.Has(quirk.UnknownAttribute),
		StringBooleans: s.quirks.Has(quirk.StringBoolean),
	}
}

// DecodePatch reads a PatchOp body for a kind.
func (s *Service) DecodePatch(k *Kind, body []byte) ([]patch.Op, error) {
	return patch.Decode(body, s.patchOptions(k))
}

// DecodeBulkPatch is DecodePatch for the data of a bulk operation, which
// need not have schemas.
func (s *Service) DecodeBulkPatch(k *Kind, data []byte) ([]patch.Op, error) {
	o := s.patchOptions(k)
	o.NoSchemas = true
	return patch.Decode(data, o)
}

// DecodeBody reads the JSON object of a POST or PUT of this type, or of a
// message when there is none. What it holds is checked against the schema by
// Create and Replace.
func DecodeBody(k *Kind, data []byte) (map[string]any, error) {
	core := ""
	if k != nil {
		core = k.Type.Schema.ID
	}
	m, err := doc.DecodeObject(data, core)
	if err != nil {
		return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "the body is not one JSON object")
	}
	return m, nil
}

// ParseID reads the id in a request's path, as it stands there, escaped. A
// client can put anything there. What no resource is called is no id: more
// than one path segment, a dot segment, also behind an escaped slash, a
// control character, bytes that are no text. No store is asked for those,
// since one that builds an upstream URL from an id is one forgotten escape
// away from another resource.
func ParseID(segment string) (string, error) {
	id, err := url.PathUnescape(segment)
	if err != nil || strings.Contains(segment, "/") || id != "" && !doc.IsID(id) {
		return "", scim.Errorf(scim.ErrNotFound, "no such resource")
	}
	return id, nil
}

// Get returns one resource.
func (s *Service) Get(ctx context.Context, k *Kind, id string, want scim.Projection) (Result, error) {
	d, err := k.Store.Get(ctx, id, want)
	if err != nil {
		return Result{}, err
	}
	return Result{Doc: d, Version: d.Version()}, nil
}

// Create stores a new resource from a request body.
func (s *Service) Create(ctx context.Context, k *Kind, body map[string]any) (Result, error) {
	d, err := schema.Normalize(body, s.schemaOptions(k))
	if err != nil {
		return Result{}, err
	}
	schema.Defaults(d, k.Type)
	if err := schema.Validate(d, k.Type); err != nil {
		return Result{}, err
	}
	stored, err := k.Store.Create(ctx, d)
	if err != nil {
		return Result{}, err
	}
	s.notice(ctx, k, d)
	return Result{Doc: stored, Version: stored.Version(), Changed: true, Attempts: 1}, nil
}

// Delete removes a resource. It does not read it first when the client
// named at most one version: the store compares it.
func (s *Service) Delete(ctx context.Context, k *Kind, id string, pre Precondition) error {
	expected, one := pre.one()
	switch {
	case pre.pinned() && !one: // find out which of them holds, then pin it
		cur, err := k.Store.Get(ctx, id, scim.Only("id"))
		if err != nil {
			return err
		}
		if expected = cur.Version(); !pre.allows(expected) {
			return scim.ErrVersionMismatch
		}
	}
	err := k.Store.Delete(ctx, id, expected)
	if pre.Any && scimerr.Is(err, scim.ErrNotFound) {
		return scim.ErrVersionMismatch // If-Match: * is false for a resource that is not there (RFC 9110 13.1.1)
	}
	return err
}

// ListRequest is a list query as the client sent it, parsed and bound.
type ListRequest struct {
	Filter     scim.Filter
	Sort       *scim.Sort
	StartIndex int  // as sent; below 1 means 1
	Count      int  // as sent; below 0 means 0
	HasCount   bool // false: the default page size
	Attributes scim.Projection
	// Location is the URL prefix of this kind's resources, for folding
	// filters on meta.location
	Location string
}

// ListResult is one page with what the response needs to say about it.
type ListResult struct {
	Docs       []doc.Doc
	Total      int
	StartIndex int
}

// List answers a list query. The store returns the exact page; the service
// only normalises the request, refuses what the store did not declare, and
// answers by itself the conditions on attributes the gateway owns.
func (s *Service) List(ctx context.Context, k *Kind, r ListRequest) (ListResult, error) {
	q := scim.Query{Filter: r.Filter, Sort: r.Sort, StartIndex: max(r.StartIndex, 1), Count: s.pageSize(r), Attributes: r.Attributes}
	if k.Caps.MaxCount > 0 {
		q.Count = min(q.Count, k.Caps.MaxCount)
	}
	if q.Sort != nil && !k.Caps.Sort {
		return ListResult{}, scim.Errorf(scim.ErrInvalidValue, "sorting is not supported for %s", k.Type.Name)
	}
	if q.Sort != nil && undescribed(q.Sort.By) {
		q.Sort = nil // every resource ties: the default order
	}
	out := ListResult{StartIndex: q.StartIndex}
	if s.quirks.Has(quirk.ExtensionWithoutURN) {
		var err error
		if q.Filter, err = qualify(q.Filter, s.ParseOptions(k)); err != nil {
			return ListResult{}, err
		}
	}
	if err := answerable(q.Filter, k.Type); err != nil {
		return ListResult{}, err
	}
	folded, always, never := foldOwned(q.Filter, k.Type, r.Location)
	switch {
	case never:
		return out, nil // no resource of this kind can match: the store is not asked
	case always:
		q.Filter = nil
	default:
		q.Filter = folded
	}
	page, err := k.Store.List(ctx, q)
	if err != nil {
		return ListResult{}, err
	}
	out.Docs, out.Total = page.Docs, page.Total
	return out, nil
}

func (s *Service) pageSize(r ListRequest) int {
	if !r.HasCount {
		return min(s.defaultPageSize, s.maxPageSize)
	}
	return min(max(r.Count, 0), s.maxPageSize)
}

// SearchResult is one page over several kinds: the resources of each, in
// the order of the kinds.
type SearchResult struct {
	Docs       [][]doc.Doc
	Total      int
	StartIndex int
}

// Search answers a query over several kinds. Their lists follow one another,
// and the page is cut from the whole. reqs holds the request for each kind;
// all have the same StartIndex and Count, which count over the whole.
//
// A store may return less than it was asked for before its end (MaxCount).
// The next kind then waits for the next page: otherwise a client that adds
// itemsPerPage to startIndex would skip what is left of this one.
func (s *Service) Search(ctx context.Context, kinds []*Kind, reqs []ListRequest) (SearchResult, error) {
	start, left := max(reqs[0].StartIndex, 1), s.pageSize(reqs[0])
	out := SearchResult{Docs: make([][]doc.Doc, len(kinds)), StartIndex: start}
	for i, k := range kinds {
		r := reqs[i]
		r.StartIndex, r.Count, r.HasCount = max(start-out.Total, 1), left, true // a count of 0 still asks for the total
		page, err := s.List(ctx, k, r)
		if err != nil {
			return SearchResult{}, err
		}
		out.Docs[i] = page.Docs
		out.Total += page.Total
		if left -= len(page.Docs); r.StartIndex-1+len(page.Docs) < page.Total {
			left = 0
		}
	}
	return out, nil
}

// Work is what one HTTP request may still make PATCH operations do. A bulk
// request can change a group of 2,000 members a thousand times.
func (s *Service) Work() *patch.Work {
	return &patch.Work{Left: s.maxPatchComparisons, Bytes: s.maxPatchBytes, Reads: 40 * max(s.maxPatchBytes, 10<<20)}
}

// Patch applies the operations of a PATCH request.
func (s *Service) Patch(ctx context.Context, k *Kind, id string, ops []patch.Op, pre Precondition) (Result, error) {
	return s.PatchWithin(ctx, s.Work(), k, id, ops, pre)
}

// PatchWithin is Patch for one of several that share their work, as those of
// a bulk request do.
func (s *Service) PatchWithin(ctx context.Context, work *patch.Work, k *Kind, id string, ops []patch.Op, pre Precondition) (Result, error) {
	o := s.patchOptions(k)
	o.Work = work
	defer work.Done()
	apply := func(ops []patch.Op) func(doc.Doc) (doc.Doc, error) {
		return func(cur doc.Doc) (doc.Doc, error) {
			next, err := patch.Apply(cur, ops, o)
			if err != nil {
				return nil, err
			}
			if err := settle(cur, next, k.Type); err != nil {
				return nil, err
			}
			return next, schema.ValidateChange(next, cur, k.Type)
		}
	}
	if k.Members == nil {
		return s.update(ctx, work, k, id, pre, scim.Projection{}, false, apply(ops), func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error) {
			return k.Store.Replace(ctx, id, next, expected)
		})
	}

	// The backend has a member store: membership never travels as a list.
	m := patch.SplitMembers(ops)
	withoutMembers := scim.Except("members")
	// No path below ever holds the member list, so none can answer with the
	// whole resource. A PATCH of such a group answers 204 with its ETag,
	// which RFC 7644 section 3.5.2 allows and Entra ID expects; when the
	// request names attributes, the handler reads them with one Get.
	noBody := func(res Result, err error) (Result, error) {
		res.Doc = nil
		return res, err
	}
	version, one := pre.one()
	switch {
	case !m.Touched:
		// Other attributes only: read without members, and change none.
		// The group store's Replace would take the group without its members
		// for a group that has none.
		return noBody(s.update(ctx, work, k, id, pre, withoutMembers, false, apply(m.Rest), s.changeMembers(k, id, scim.MemberChange{}, true)))

	case m.Simple && len(m.Rest) == 0 && (one || !pre.pinned()):
		// Members only, named by value: one call, no read, no queue. The
		// change is idempotent and commutes with other such changes, so it
		// needs no version of its own and there is nothing to retry.
		change := copied(m.Change)
		change.ExpectedVersion = version
		g, err := k.Members.ChangeMembers(ctx, id, change)
		if pre.Any && scimerr.Is(err, scim.ErrNotFound) {
			err = scim.ErrVersionMismatch
		}
		if err != nil {
			return Result{}, err
		}
		stored, err := s.memberResult(k, g)
		return noBody(Result{Doc: stored, Version: stored.Version(), Changed: true, Attempts: 1}, err)

	case m.Simple:
		// Members by value and other attributes: read without members,
		// then one atomic write of both. Whether the members change, only
		// the store knows; attributes that stay the same are left out, so
		// that a change of nothing is one to the store too.
		attributes, rest := false, apply(m.Rest)
		return noBody(s.update(ctx, work, k, id, pre, withoutMembers, true, func(cur doc.Doc) (doc.Doc, error) {
			next, err := rest(cur)
			attributes = err == nil && !doc.Unchanged(cur, next)
			return next, err
		}, func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error) {
			return s.changeMembers(k, id, m.Change, attributes)(ctx, next, expected)
		}))
	}
	// Members addressed in a way that needs the list, such as
	// members[display eq "x"]: read everything, apply in memory, and set
	// the whole list in one atomic write.
	return noBody(s.update(ctx, work, k, id, pre, scim.Projection{}, false, apply(ops), func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error) {
		members := doc.ListToMembers(next["members"])
		return s.changeMembers(k, id, scim.MemberChange{ReplaceAll: true, Add: members}, true)(ctx, next, expected)
	}))
}

// memberResult passes what a member store returned through the same
// boundary as what a group store returns
func (s *Service) memberResult(k *Kind, g *scim.Group) (doc.Doc, error) {
	if g == nil {
		return nil, scimerr.Contract("ChangeMembers returned no group and no error")
	}
	d, err := doc.Groups.From(g)
	if err != nil {
		return nil, scimerr.Contract("ChangeMembers returned a group the gateway cannot read: %v", err)
	}
	if d.Version() == "" || !validVersion(d.Version()) {
		return nil, scimerr.Contract("ChangeMembers returned meta.version %q", d.Version())
	}
	schema.StripNever(d, k.Type)
	schema.SetSchemas(d, k.Type)
	return d, nil
}

// copied is a change with lists of its own. A store may keep what it is
// given, and change it; the next round, and the response, need it unchanged.
func copied(c scim.MemberChange) scim.MemberChange {
	c.Add, c.Remove = slices.Clone(c.Add), slices.Clone(c.Remove)
	return c
}

// changeMembers returns the write step of a read-modify-write that ends in
// the member store
func (s *Service) changeMembers(k *Kind, id string, change scim.MemberChange, withAttributes bool) func(context.Context, doc.Doc, string) (doc.Doc, error) {
	return func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error) {
		c := copied(change)
		c.ExpectedVersion = expected
		if withAttributes {
			g, err := doc.Groups.To(next)
			if err != nil {
				return nil, err
			}
			g.Members = nil
			c.Attributes = g
		}
		stored, err := k.Members.ChangeMembers(ctx, id, c)
		if err != nil {
			return nil, err
		}
		return s.memberResult(k, stored)
	}
}

// Replace handles PUT: the stored resource and the request are merged by
// the mutability column, then written like a PATCH result.
func (s *Service) Replace(ctx context.Context, k *Kind, id string, body map[string]any, pre Precondition) (Result, error) {
	return s.ReplaceWithin(ctx, nil, k, id, body, pre)
}

// ReplaceWithin is Replace for one of several that share their work, as those
// of a bulk request do.
func (s *Service) ReplaceWithin(ctx context.Context, work *patch.Work, k *Kind, id string, body map[string]any, pre Precondition) (Result, error) {
	sent, err := schema.Normalize(body, s.schemaOptions(k))
	if err != nil {
		return Result{}, err
	}
	merge := func(cur doc.Doc) (doc.Doc, error) {
		next, err := mergeForPut(cur, sent, body, k.Type)
		if err != nil {
			return nil, err
		}
		return next, schema.ValidateChange(next, cur, k.Type)
	}
	if k.Members == nil {
		return s.update(ctx, work, k, id, pre, scim.Projection{}, false, merge, func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error) {
			return k.Store.Replace(ctx, id, next, expected)
		})
	}
	// One atomic call sets the attributes and the whole member list. The
	// response is what the store returned plus the members the request set:
	// a PUT answers with the resource, and nothing is read back for it.
	members := doc.ListToMembers(sent["members"])
	res, err := s.update(ctx, work, k, id, pre, scim.Except("members"), true, merge, s.changeMembers(k, id, scim.MemberChange{ReplaceAll: true, Add: members}, true))
	if err == nil && len(members) > 0 {
		res.Doc["members"] = doc.MembersToList(members)
	}
	return res, err
}

// update is the read-modify-write loop that every change to an existing
// resource goes through. PATCH and PUT differ only in change and write.
//
//  0. Wait for this resource's turn in this process (see queues). A turn is
//     one round, and has a time limit, so a call to the store that hangs
//     does not hold up the requests behind it.
//     The whole loop, the waits included, has Limits.WriteContentionTimeout to finish.
//  1. Read the resource. Its meta.version is the version of this round.
//  2. If the client named versions (If-Match) and none is this one: 412,
//     before any work.
//  3. Compute the new state on a copy. An error here writes nothing.
//  4. If nothing changed, answer with what was read: no write, same version.
//  5. Write with the version of step 1 as the expected version. The store
//     compares and writes in one step.
//  6. If the store reports a version mismatch, a writer outside this
//     process wrote between steps 1 and 5: another replica, or the
//     backend's own users.
//     - The client named a version: it no longer holds. 412.
//     - Otherwise the check guarded the gateway's own read-modify-write and
//     is not the client's to hear about: give up the turn, pause, and go
//     back to step 0. The pause is random, between nothing and the time the
//     lost round took, doubling with each round, so that replicas that
//     collide fall out of step whatever the store's latency is. When the
//     time is up: 429 with Retry-After.
//
// Without step 5's version, moving PATCH from the store into the gateway
// would lose updates: two requests that each add a member would both read
// the same list, and the second Replace would drop the first one's member.
// Without step 0, they would be safe and slow: every request of a burst
// would lose to one winner per round.
func (s *Service) update(
	ctx context.Context, work *patch.Work, k *Kind, id string, pre Precondition, want scim.Projection, always bool,
	change func(cur doc.Doc) (doc.Doc, error),
	write func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error),
) (Result, error) {
	// The time limit bounds waiting and retrying, not one call to the
	// store: a store that is slow is not "contended", and its calls keep
	// the request's own context.
	deadline := time.Now().Add(s.writeContentionTimeout)
	contended := func() error {
		s.logger.WarnContext(ctx, "write gave up", "resourceType", k.Type.Name, "id", id, "after", s.writeContentionTimeout)
		return scim.Errorf(scimerr.ErrContention, "%s %s is being changed by other requests", k.Type.Name, id)
	}
	round := func(attempt int) (Result, error) {
		waiting, stop := context.WithDeadline(ctx, deadline)
		release, err := s.queues.acquire(waiting, k.Scope+"\x00"+k.Type.Name+"\x00"+id)
		stop()
		if err != nil {
			if ctx.Err() == nil {
				return Result{}, contended()
			}
			return Result{}, err
		}
		defer release()

		if attempt == 1 { // a round that is tried again counts once
			if err := work.Spent(); err != nil {
				return Result{}, err
			}
		}
		cur, err := k.Store.Get(ctx, id, want)
		if pre.Any && scimerr.Is(err, scim.ErrNotFound) {
			return Result{}, scim.ErrVersionMismatch // If-Match: * is false for a resource that is not there
		}
		if err != nil {
			return Result{}, err
		}
		if attempt == 1 {
			work.Read(cur)
		}
		version := cur.Version()
		if version == "" {
			// No silent fallback: an unversioned write would be a lost
			// update waiting to happen
			return Result{}, scimerr.Contract("%s %s has no meta.version; a store sets one: a counter, or inmem.ContentVersion", k.Type.Name, id)
		}
		if !pre.allows(version) {
			return Result{}, scim.ErrVersionMismatch
		}
		next, err := change(cur)
		if err != nil {
			return Result{}, err
		}
		if !always && doc.Unchanged(cur, next) {
			return Result{Doc: cur, Version: version, Attempts: attempt}, nil
		}
		s.notice(ctx, k, next)
		stored, err := write(ctx, next, version)
		if scimerr.Is(err, scim.ErrVersionMismatch) && !pre.pinned() {
			return Result{}, errLostRound
		}
		if err != nil {
			return Result{}, err
		}
		return Result{Doc: stored, Version: stored.Version(), Changed: true, Attempts: attempt}, nil
	}

	for attempt := 1; ; attempt++ {
		started := time.Now()
		res, err := round(attempt)
		if !errors.Is(err, errLostRound) {
			return res, err
		}
		// Full jitter, scaled from what the lost round cost, doubling per
		// round and capped at a second.
		ceiling := min(time.Since(started)<<min(attempt-1, 10), time.Second)
		pause := time.Duration(rand.Int64N(int64(ceiling) + 1))
		if time.Now().Add(pause).After(deadline) {
			return Result{}, contended()
		}
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-time.After(pause):
		}
	}
}

// errLostRound: another process wrote between this round's read and its
// write, and the client named no version. It never leaves update.
var errLostRound = errors.New("the resource changed during the round")

// Matches reports whether an If-None-Match list holds the version.
func (p Precondition) Matches(version string) bool {
	if p.Any {
		return true
	}
	for _, tag := range p.Tags {
		if tag == version {
			return true
		}
	}
	return false
}

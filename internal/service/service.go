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
	"unicode"
	"unicode/utf8"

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
	maxPageSize            int
	defaultPageSize        int
	logger                 *slog.Logger
	queues                 queues
	noticed                noticed
}

// Options configures a Service. Zero fields take the defaults.
type Options struct {
	WriteContentionTimeout time.Duration // default 10 s
	MaxPatchOperations     int           // default 1000
	MaxPatchValues         int           // default 10000
	MaxPageSize            int           // default 1000
	DefaultPageSize        int           // default 100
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
		maxPageSize: def(o.MaxPageSize, 1000), defaultPageSize: def(o.DefaultPageSize, 100),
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

// unmet reports that a precondition cannot hold, whatever is stored: the
// client names a version, and the store has none.
func (p Precondition) unmet(k *Kind) bool { return k.Caps.NoVersions && p.pinned() }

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
	return patch.Options{Type: k.Type, Quirks: s.quirks, MaxOperations: s.maxPatchOperations, MaxValues: s.maxPatchValues}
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

// DecodeBody reads the JSON object of a POST or PUT. What it holds is
// checked against the schema by Create and Replace.
func DecodeBody(data []byte) (map[string]any, error) {
	v, err := doc.DecodeChange(data)
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil, scim.Errorf(scimerr.ErrInvalidSyntax, "the body is not one JSON object")
	}
	for key, v := range m {
		if m[key] = doc.Compact(v); doc.Empty(m[key]) {
			m[key] = nil // named, without a value
		}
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
	if err != nil || strings.Contains(segment, "/") || slices.ContainsFunc(strings.Split(id, "/"), isDots) || !utf8.ValidString(id) || strings.ContainsFunc(id, unicode.IsControl) {
		return "", scim.Errorf(scim.ErrNotFound, "no such resource")
	}
	return id, nil
}

func isDots(segment string) bool { return segment == "." || segment == ".." }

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
	case pre.unmet(k):
		return scim.ErrVersionMismatch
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

// Patch applies the operations of a PATCH request.
func (s *Service) Patch(ctx context.Context, k *Kind, id string, ops []patch.Op, pre Precondition) (Result, error) {
	if pre.unmet(k) {
		return Result{}, scim.ErrVersionMismatch
	}
	o := s.patchOptions(k)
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
	replace := func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error) {
		return k.Store.Replace(ctx, id, next, expected)
	}
	if k.Members == nil {
		return s.update(ctx, k, id, pre, scim.Projection{}, false, apply(ops), replace)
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
		// Other attributes only. Read the group without its members;
		// Replace leaves the membership as it is.
		return noBody(s.update(ctx, k, id, pre, withoutMembers, false, apply(m.Rest), replace))

	case m.Simple && len(m.Rest) == 0 && (one || !pre.pinned()):
		// Members only, named by value: one call, no read, no queue. The
		// change is idempotent and commutes with other such changes, so it
		// needs no version of its own and there is nothing to retry.
		change := m.Change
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
		// then one atomic write of both.
		return noBody(s.update(ctx, k, id, pre, withoutMembers, true, apply(m.Rest), s.changeMembers(k, id, m.Change, true)))
	}
	// Members addressed in a way that needs the list, such as
	// members[display eq "x"]: read everything, apply in memory, and set
	// the whole list in one atomic write.
	return noBody(s.update(ctx, k, id, pre, scim.Projection{}, true, apply(ops), func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error) {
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
	if !k.Caps.NoVersions && (d.Version() == "" || !validVersion(d.Version())) {
		return nil, scimerr.Contract("ChangeMembers returned meta.version %q", d.Version())
	}
	schema.StripNever(d, k.Type)
	schema.SetSchemas(d, k.Type)
	return d, nil
}

// changeMembers returns the write step of a read-modify-write that ends in
// the member store
func (s *Service) changeMembers(k *Kind, id string, change scim.MemberChange, withAttributes bool) func(context.Context, doc.Doc, string) (doc.Doc, error) {
	return func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error) {
		c := change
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
	if pre.unmet(k) {
		return Result{}, scim.ErrVersionMismatch
	}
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
		return s.update(ctx, k, id, pre, scim.Projection{}, false, merge, func(ctx context.Context, next doc.Doc, expected string) (doc.Doc, error) {
			return k.Store.Replace(ctx, id, next, expected)
		})
	}
	// One atomic call sets the attributes and the whole member list. The
	// response is what the store returned plus the members the request set:
	// a PUT answers with the resource, and nothing is read back for it.
	var members []scim.MemberRef
	named := map[string]bool{}
	for _, m := range doc.ListToMembers(sent["members"]) { // each once, as a store keeps them
		if !named[m.Value] {
			named[m.Value] = true
			members = append(members, m)
		}
	}
	res, err := s.update(ctx, k, id, pre, scim.Except("members"), true, merge, s.changeMembers(k, id, scim.MemberChange{ReplaceAll: true, Add: members}, true))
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
//     does not hold up the requests behind it; only without versions, when
//     nothing would refuse its late write, a turn lasts until it is done.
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
	ctx context.Context, k *Kind, id string, pre Precondition, want scim.Projection, always bool,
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
		release, err := s.queues.acquire(waiting, k.Scope+"\x00"+k.Type.Name+"\x00"+id, !k.Caps.NoVersions)
		stop()
		if err != nil {
			if ctx.Err() == nil {
				return Result{}, contended()
			}
			return Result{}, err
		}
		defer release()

		cur, err := k.Store.Get(ctx, id, want)
		if pre.Any && scimerr.Is(err, scim.ErrNotFound) {
			return Result{}, scim.ErrVersionMismatch // If-Match: * is false for a resource that is not there
		}
		if err != nil {
			return Result{}, err
		}
		version := cur.Version()
		if version == "" && !k.Caps.NoVersions {
			// No silent fallback: an unversioned write would be a lost
			// update waiting to happen. A store that has no version says so
			// with Capabilities.NoVersions and gets what that documents.
			return Result{}, scimerr.Contract("%s %s has no meta.version; a store sets one (a counter, or inmem.ContentVersion) or declares Capabilities.NoVersions", k.Type.Name, id)
		}
		if !pre.allows(version) {
			return Result{}, scim.ErrVersionMismatch
		}
		next, err := change(cur)
		if err != nil {
			return Result{}, err
		}
		if !always && doc.Equal(cur, next) {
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

package service_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// probe wraps a group store to steer and to count what the service does
type probe struct {
	scim.Store[scim.Group]

	latency time.Duration // what one call to the store costs, as a network would

	// barrier, when > 0, holds the first barrier calls of Get until all of
	// them have read, so that those writers start from the same version
	barrier int
	mu      sync.Mutex
	arrived int
	open    chan struct{}

	afterGet      func(ctx context.Context) // runs after every Get, outside the store's lock
	ignoreVersion bool                      // the mutant: Replace does not compare
	noVersions    bool                      // a store that has, and says it has, no version

	gets, replaces, mismatches atomic.Int64
}

func newProbe(s scim.Store[scim.Group]) *probe {
	return &probe{Store: s, open: make(chan struct{})}
}

func (p *probe) Capabilities() scim.Capabilities {
	c := p.Store.Capabilities()
	c.NoVersions = p.noVersions
	return c
}

func (p *probe) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.Group, error) {
	time.Sleep(p.latency)
	g, err := p.Store.Get(ctx, id, o)
	p.gets.Add(1)
	if p.barrier > 0 {
		p.mu.Lock()
		if p.arrived++; p.arrived == p.barrier {
			close(p.open)
		}
		p.mu.Unlock()
		select {
		case <-p.open:
		case <-time.After(5 * time.Second): // a writer went missing; let the test fail on its assertions
		}
	}
	if p.afterGet != nil {
		p.afterGet(ctx)
	}
	if g != nil && p.noVersions {
		g.Meta.Version = ""
	}
	return g, err
}

func (p *probe) Replace(ctx context.Context, id string, g *scim.Group, o scim.ReplaceOptions) (*scim.Group, error) {
	time.Sleep(p.latency)
	p.replaces.Add(1)
	if p.ignoreVersion {
		o.ExpectedVersion = ""
	}
	out, err := p.Store.Replace(ctx, id, g, o)
	if errors.Is(err, scim.ErrVersionMismatch) {
		p.mismatches.Add(1)
	}
	if out != nil && p.noVersions {
		out.Meta.Version = ""
	}
	return out, err
}

func groupKind(s scim.Store[scim.Group]) *service.Kind {
	return service.Kinds(scim.Backend{Groups: s}, "test")[0]
}

func addMember(i int) []byte {
	return fmt.Appendf(nil, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"$ref":null,"value":"user-%d"}]}]}`, i)
}

func newGroup(t *testing.T, svc *service.Service, k *service.Kind) string {
	t.Helper()
	created, err := svc.Create(context.Background(), k, map[string]any{"displayName": "Engineering"})
	if err != nil {
		t.Fatal(err)
	}
	return created.Doc.ID()
}

// patchAll sends one PATCH per writer at the same time, writer i through
// replica i modulo the number of replicas, and returns each result
func patchAll(svcs []*service.Service, kinds []*service.Kind, id string, writers int) ([]service.Result, []error) {
	results, errs := make([]service.Result, writers), make([]error, writers)
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc, k := svcs[i%len(svcs)], kinds[i%len(kinds)]
			ops, err := svc.DecodePatch(k, addMember(i))
			if err != nil {
				errs[i] = err
				return
			}
			results[i], errs[i] = svc.Patch(context.Background(), k, id, ops, service.Precondition{})
		}()
	}
	wg.Wait()
	return results, errs
}

func membersOf(t *testing.T, s scim.Store[scim.Group], id string) map[string]bool {
	t.Helper()
	g, err := s.Get(context.Background(), id, scim.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, m := range g.Members {
		out[m.Value] = true
	}
	return out
}

func succeeded(errs []error) (n int, first error) {
	for _, err := range errs {
		if err == nil {
			n++
		} else if first == nil {
			first = err
		}
	}
	return n, first
}

// replicas returns n services, each with its own queue, over one store: n
// processes of one deployment
func replicas(n int, p *probe) ([]*service.Service, []*service.Kind) {
	svcs, kinds := make([]*service.Service, n), make([]*service.Kind, n)
	for i := range n {
		svcs[i], kinds[i] = service.New(service.Options{}), groupKind(p)
	}
	return svcs, kinds
}

// TestWriteLoopIsLiveAtItsDefaults: concurrent PATCH requests on one group, the default settings, and a
// store that costs 2 ms per call, as a network does.
//
// Before the queue per resource, the write loop was safe and not live: the
// rounds stayed in step with the store's latency, one writer won each round,
// and with 8 retries 22 of 32 requests and 53 of 64 were refused, each after
// nine reads and nine writes (50 and 98 store calls per successful write).
//
// Now every request succeeds, with one read and one write each.
func TestWriteLoopIsLiveAtItsDefaults(t *testing.T) {
	for _, writers := range []int{9, 10, 16, 32, 64} {
		backend := scimtest.NewMemoryBackend()
		p := newProbe(backend.Groups)
		p.latency = 2 * time.Millisecond
		k := groupKind(p)
		svc := service.New(service.Options{}) // the defaults, all of them
		id := newGroup(t, svc, k)
		gets, replaces := p.gets.Load(), p.replaces.Load()

		start := time.Now()
		results, errs := patchAll([]*service.Service{svc}, []*service.Kind{k}, id, writers)
		elapsed := time.Since(start)

		ok, first := succeeded(errs)
		members := membersOf(t, backend.Groups, id)
		calls := p.gets.Load() - gets + p.replaces.Load() - replaces
		worst := 0
		for _, r := range results {
			worst = max(worst, r.Attempts)
		}
		if ok != writers || len(members) != writers {
			t.Errorf("%d writers: %d succeeded, %d members stored (first error: %v)", writers, ok, len(members), first)
		}
		if calls != int64(2*writers) || worst != 1 || p.mismatches.Load() != 0 {
			t.Errorf("%d writers: %d store calls, %d refused as stale, most attempts %d; want %d calls, none refused, 1 attempt", writers, calls, p.mismatches.Load(), worst, 2*writers)
		}
		t.Logf("%2d writers: %d succeeded, 0 answered 429, %.1f store calls per successful write, %v in all", writers, ok, float64(calls)/float64(ok), elapsed.Round(time.Millisecond))
	}
}

// TestASlowRequestIsNotStarved: one client sends small PATCH
// requests strictly one after another; one other request spends 5 ms
// between its read and its write, as a large group does. Without the queue
// the slow request lost every round to whichever small request was in
// flight and was refused after its retries, while the other client completed
// 49 writes. With the queue it waits its turn once and succeeds on its
// first attempt.
func TestASlowRequestIsNotStarved(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	p.latency = time.Millisecond
	type slowKey struct{}
	p.afterGet = func(ctx context.Context) {
		if ctx.Value(slowKey{}) != nil {
			time.Sleep(5 * time.Millisecond)
		}
	}
	k := groupKind(p)
	svc := service.New(service.Options{})
	id := newGroup(t, svc, k)

	stop := make(chan struct{})
	var fast atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the busy client
		defer wg.Done()
		for i := 1000; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			ops, _ := svc.DecodePatch(k, addMember(i))
			if _, err := svc.Patch(context.Background(), k, id, ops, service.Precondition{}); err != nil {
				t.Errorf("the busy client: %v", err)
				return
			}
			fast.Add(1)
		}
	}()
	for fast.Load() < 3 { // let it get going
		time.Sleep(time.Millisecond)
	}
	ops, _ := svc.DecodePatch(k, addMember(1))
	start := time.Now()
	res, err := svc.Patch(context.WithValue(context.Background(), slowKey{}, true), k, id, ops, service.Precondition{})
	took := time.Since(start)
	before := fast.Load()
	time.Sleep(20 * time.Millisecond)
	close(stop)
	wg.Wait()

	if err != nil || res.Attempts != 1 {
		t.Fatalf("the slow request: %d attempts, %v; want success at the first", res.Attempts, err)
	}
	if !membersOf(t, backend.Groups, id)["user-1"] {
		t.Error("the slow request's member is not there")
	}
	if fast.Load() <= before {
		t.Error("the busy client did not go on after the slow request")
	}
	t.Logf("the slow request took %v and one attempt; the busy client completed %d writes around it", took.Round(time.Millisecond), fast.Load())
}

// TestReplicasCollideAndLoseNothing is the proof the design rests on. Four
// replicas, each with its own queue, serve 32 requests that each add one
// member to the same group in a store that costs 1 ms per call. The barrier
// makes the first request of every replica read version 1 before any of
// them writes. No queue spans the replicas: only the store's version check
// stands between them. Every request succeeds and every member is there, at
// the default settings.
func TestReplicasCollideAndLoseNothing(t *testing.T) {
	const writers, n = 32, 4
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	p.latency, p.barrier = time.Millisecond, n
	svcs, kinds := replicas(n, p)
	id := newGroup(t, svcs[0], kinds[0])

	results, errs := patchAll(svcs, kinds, id, writers)

	ok, first := succeeded(errs)
	attempts, worst := 0, 0
	for _, r := range results {
		attempts, worst = attempts+r.Attempts, max(worst, r.Attempts)
	}
	members := membersOf(t, backend.Groups, id)
	for i := range writers {
		if errs[i] == nil && !members[fmt.Sprintf("user-%d", i)] {
			t.Errorf("writer %d answered success and its member is lost", i)
		}
	}
	if ok != writers || len(members) != writers {
		t.Errorf("%d of %d succeeded, %d members (first error: %v)", ok, writers, len(members), first)
	}
	if p.mismatches.Load() < n-1 {
		t.Errorf("the store refused %d stale writes, want at least %d: the replicas did not collide", p.mismatches.Load(), n-1)
	}
	final, _ := backend.Groups.Get(context.Background(), id, scim.GetOptions{})
	if final.Meta.Version != fmt.Sprint(writers+1) {
		t.Errorf("version %s after %d writes, want %d: a write was stored twice or not at all", final.Meta.Version, writers, writers+1)
	}
	t.Logf("%d replicas, %d writers: %d succeeded; the store refused %d stale writes; %.1f rounds per write, most by one writer %d; final version %s",
		n, writers, ok, p.mismatches.Load(), float64(attempts)/float64(writers), worst, final.Meta.Version)
}

// TestWithoutCompareAndSwapUpdatesAreLost shows what the version is for,
// and that the test above can fail. The same replicas and requests run
// against a store whose Replace ignores the expected version, which is
// every v1 plugin once PATCH moves into the gateway. Every request answers
// success, and members are missing.
func TestWithoutCompareAndSwapUpdatesAreLost(t *testing.T) {
	const writers, n = 32, 4
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	p.latency, p.barrier, p.ignoreVersion = time.Millisecond, n, true
	svcs, kinds := replicas(n, p)
	id := newGroup(t, svcs[0], kinds[0])

	_, errs := patchAll(svcs, kinds, id, writers)
	if ok, first := succeeded(errs); ok != writers {
		t.Fatalf("%d of %d succeeded: %v", ok, writers, first)
	}
	members := membersOf(t, backend.Groups, id)
	if lost := writers - len(members); lost < n-1 {
		t.Fatalf("%d members lost; the first write of each of %d replicas started from the same read, so at least %d must be", lost, n, n-1)
	}
	t.Logf("without the version check: %d requests answered success, %d of %d members are lost", writers, writers-len(members), writers)
}

// TestClientPreconditionIsNotRetried: when the client named a version with
// If-Match and another writer wins the race after the gateway's read, the
// answer is 412 and there is no second attempt. The client asked for that
// version; it is the client's to hear that it is gone.
func TestClientPreconditionIsNotRetried(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	k := groupKind(p)
	svc := service.New(service.Options{})
	ctx := context.Background()
	id := newGroup(t, svc, k)

	// stale from the start: refused before any work
	ops, _ := svc.DecodePatch(k, addMember(1))
	if _, err := svc.Patch(ctx, k, id, ops, service.ParseIfMatch(`W/"7"`)); !errors.Is(err, scim.ErrVersionMismatch) {
		t.Fatalf("a stale If-Match returned %v, want a version mismatch", err)
	}
	if p.replaces.Load() != 0 {
		t.Fatal("a stale If-Match reached Replace")
	}

	// current at the read, stale at the write: a writer outside this process
	var once sync.Once
	p.afterGet = func(context.Context) {
		once.Do(func() {
			if _, err := backend.Groups.Replace(ctx, id, &scim.Group{DisplayName: "Renamed meanwhile"}, scim.ReplaceOptions{}); err != nil {
				t.Error(err)
			}
		})
	}
	gets := p.gets.Load()
	_, err := svc.Patch(ctx, k, id, ops, service.ParseIfMatch(`W/"1"`))
	if !errors.Is(err, scim.ErrVersionMismatch) || scimerr.Classify(err).Status != 412 {
		t.Fatalf("got %v, want a version mismatch answered 412", err)
	}
	if p.gets.Load() != gets+1 {
		t.Errorf("%d reads; a precondition the client set must not be retried", p.gets.Load()-gets)
	}
	if membersOf(t, backend.Groups, id)["user-1"] {
		t.Error("the PATCH was applied although its precondition failed")
	}

	// If-Match: * names no version: it is retried like no precondition
	once = sync.Once{}
	res, err := svc.Patch(ctx, k, id, ops, service.ParseIfMatch("*"))
	if err != nil || res.Attempts != 2 {
		t.Errorf("If-Match: * after a lost race: attempts %d, error %v; want 2 attempts and success", res.Attempts, err)
	}
	// ... and is false for a resource that is not there (RFC 9110 section 13.1.1)
	if _, err := svc.Patch(ctx, k, "no-such-group", ops, service.ParseIfMatch("*")); !errors.Is(err, scim.ErrVersionMismatch) {
		t.Errorf("If-Match: * on a missing resource: %v, want 412", err)
	}
	if _, err := svc.Patch(ctx, k, "no-such-group", ops, service.Precondition{}); !errors.Is(err, scim.ErrNotFound) {
		t.Errorf("no precondition on a missing resource: %v, want 404", err)
	}
}

// TestRetriesAreBoundedByTime: a resource that another process changes
// under every read is given up when Limits.WriteTimeout runs out, with 429
// and Retry-After: the one "try again" a client is documented to honour.
// Never 412, never a 5xx, never a silent success.
func TestRetriesAreBoundedByTime(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	p.latency = time.Millisecond
	k := groupKind(p)
	svc := service.New(service.Options{WriteTimeout: 100 * time.Millisecond})
	ctx := context.Background()
	id := newGroup(t, svc, k)

	n := 0
	p.afterGet = func(context.Context) {
		n++
		if _, err := backend.Groups.Replace(ctx, id, &scim.Group{DisplayName: fmt.Sprint("Busy ", n)}, scim.ReplaceOptions{}); err != nil {
			t.Error(err)
		}
	}
	ops, _ := svc.DecodePatch(k, addMember(1))
	start := time.Now()
	_, err := svc.Patch(ctx, k, id, ops, service.Precondition{})
	took := time.Since(start)
	if !errors.Is(err, scimerr.ErrContention) {
		t.Fatalf("got %v, want contention", err)
	}
	res := scimerr.Classify(err)
	if res.Status != 429 || res.RetryAfter != time.Second {
		t.Errorf("status %d, Retry-After %v; want 429 and 1s", res.Status, res.RetryAfter)
	}
	if took > 2*time.Second || p.replaces.Load() < 2 {
		t.Errorf("gave up after %v and %d writes; want a few rounds within the time limit", took, p.replaces.Load())
	}
	p.afterGet = nil
	if membersOf(t, backend.Groups, id)["user-1"] {
		t.Error("the member is there although the request failed")
	}
	// A request that waits for its turn longer than the limit gets the same answer
	hold := make(chan struct{})
	p.afterGet = func(context.Context) { <-hold }
	first := make(chan error, 1)
	held := p.gets.Load()
	go func() {
		_, err := svc.Patch(ctx, k, id, ops, service.Precondition{})
		first <- err
	}()
	for p.gets.Load() == held { // until the first request has read and holds the queue
		time.Sleep(time.Millisecond)
	}
	if _, err := svc.Patch(ctx, k, id, ops, service.Precondition{}); !errors.Is(err, scimerr.ErrContention) {
		t.Errorf("a request that waited out its time limit: %v, want contention", err)
	}
	close(hold)
	if err := <-first; err != nil {
		t.Errorf("the request that held the queue: %v", err)
	}
}

// TestPatchThatChangesNothingDoesNotWrite: Entra ID and Okta repeat
// requests. A PATCH whose result equals what is stored makes no write and
// leaves the version, and so the ETag, as it is.
func TestPatchThatChangesNothingDoesNotWrite(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	k := groupKind(p)
	svc := service.New(service.Options{})
	ctx := context.Background()
	id := newGroup(t, svc, k)
	ops, _ := svc.DecodePatch(k, addMember(1))
	first, err := svc.Patch(ctx, k, id, ops, service.Precondition{})
	if err != nil || !first.Changed {
		t.Fatalf("first PATCH: changed %v, %v", first.Changed, err)
	}
	second, err := svc.Patch(ctx, k, id, ops, service.Precondition{})
	if err != nil || second.Changed || second.Version != first.Version || p.replaces.Load() != 1 {
		t.Errorf("second PATCH: changed %v, version %s (was %s), %d Replace calls, %v", second.Changed, second.Version, first.Version, p.replaces.Load(), err)
	}
}

// unversioned returns resources without meta.version and does not say so
type unversioned struct{ scim.Store[scim.Group] }

func (u unversioned) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.Group, error) {
	g, err := u.Store.Get(ctx, id, o)
	if g != nil {
		g.Meta.Version = ""
	}
	return g, err
}

// TestNoSilentFallbackWithoutVersion: a store that returns no version, and
// has not declared that, does not get an unprotected write. The request
// fails as a bug of the backend, with a message that names both ways out.
func TestNoSilentFallbackWithoutVersion(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	k := groupKind(unversioned{backend.Groups})
	svc := service.New(service.Options{})
	ctx := context.Background()
	id := newGroup(t, svc, k)
	ops, _ := svc.DecodePatch(k, addMember(1))
	_, err := svc.Patch(ctx, k, id, ops, service.Precondition{})
	if !errors.Is(err, scimerr.ErrContract) || scimerr.Classify(err).Status != 500 {
		t.Fatalf("got %v, want a contract violation answered 500", err)
	}
}

// TestNoVersionsIsAnExplicitChoice: a store that declares NoVersions is
// served: no version in any result, 412 for a client that names one, and,
// inside one process, no lost update either, because the queue runs one
// read-modify-write of a resource at a time. Across processes the last
// writer wins; the declaration and the mount's warning say so.
func TestNoVersionsIsAnExplicitChoice(t *testing.T) {
	const writers = 16
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	p.noVersions, p.ignoreVersion, p.latency = true, true, time.Millisecond
	k := groupKind(p)
	svc := service.New(service.Options{})
	id := newGroup(t, svc, k)

	results, errs := patchAll([]*service.Service{svc}, []*service.Kind{k}, id, writers)
	if ok, first := succeeded(errs); ok != writers || len(membersOf(t, backend.Groups, id)) != writers {
		t.Errorf("%d of %d succeeded, %d members (%v)", ok, writers, len(membersOf(t, backend.Groups, id)), first)
	}
	for _, r := range results {
		if r.Version != "" {
			t.Errorf("a result has version %q; a store without versions gets no ETag", r.Version)
		}
	}
	ops, _ := svc.DecodePatch(k, addMember(99))
	if _, err := svc.Patch(context.Background(), k, id, ops, service.ParseIfMatch(`W/"1"`)); !errors.Is(err, scim.ErrVersionMismatch) {
		t.Errorf("If-Match against a store without versions: %v, want 412", err)
	}
}

func TestIfMatchIsAListOfQuotedTags(t *testing.T) {
	for header, want := range map[string]service.Precondition{
		`W/"3"`:                 {Tags: []string{"3"}},
		`"3"`:                   {Tags: []string{"3"}},
		`W/"a,b", "c d" ,W/"e"`: {Tags: []string{"a,b", "c d", "e"}},
		`*`:                     {Any: true},
		`3`:                     {Tags: []string{"3"}}, // a bare version, as v1's bulk accepted
		``:                      {},
	} {
		got := service.ParseIfMatch(header)
		if got.Any != want.Any || fmt.Sprint(got.Tags) != fmt.Sprint(want.Tags) {
			t.Errorf("%q: %+v, want %+v", header, got, want)
		}
	}
}

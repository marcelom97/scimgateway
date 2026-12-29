package service_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/doc"
	"github.com/marcelom97/scimgateway/v2/internal/patch"
	"github.com/marcelom97/scimgateway/v2/internal/scimerr"
	"github.com/marcelom97/scimgateway/v2/internal/service"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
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

	gets, replaces, mismatches atomic.Int64
}

func newProbe(s scim.Store[scim.Group]) *probe {
	return &probe{Store: s, open: make(chan struct{})}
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
// under every read is given up when Limits.WriteContentionTimeout runs out, with 429
// and Retry-After: the one "try again" a client is documented to honour.
// Never 412, never a 5xx, never a silent success.
func TestRetriesAreBoundedByTime(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	p.latency = time.Millisecond
	k := groupKind(p)
	svc := service.New(service.Options{WriteContentionTimeout: 100 * time.Millisecond})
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

// hangs makes the Replace of one marked request block until open is closed,
// as a call on a dead connection does until something times it out
type hangs struct {
	scim.Store[scim.Group]
	open chan struct{}
}

type hangKey struct{}

func (h hangs) Replace(ctx context.Context, id string, g *scim.Group, o scim.ReplaceOptions) (*scim.Group, error) {
	if ctx.Value(hangKey{}) != nil {
		<-h.open
	}
	return h.Store.Replace(ctx, id, g, o)
}

// TestAStuckCallDoesNotBlockTheResource: one request's call to the store
// hangs. The queue is a courtesy, and the version check is what keeps
// updates, so the others wait for the end of its turn and go on. When a turn had no end, each of them waited out WriteContentionTimeout and was
// answered 429, although the store would have served them at once.
func TestAStuckCallDoesNotBlockTheResource(t *testing.T) {
	const healthy = 8
	backend := scimtest.NewMemoryBackend()
	store := hangs{backend.Groups, make(chan struct{})}
	k := groupKind(store)
	// A turn is 1.5 s. That leaves the stuck request as long to try again, more
	// than the longest pause before it does, a second
	svc := service.New(service.Options{WriteContentionTimeout: 3 * time.Second})
	id := newGroup(t, svc, k)

	stuck := make(chan error, 1)
	reading := make(chan struct{})
	go func() {
		ops, _ := svc.DecodePatch(k, addMember(1000))
		close(reading)
		_, err := svc.Patch(context.WithValue(context.Background(), hangKey{}, true), k, id, ops, service.Precondition{})
		stuck <- err
	}()
	<-reading
	time.Sleep(20 * time.Millisecond) // it is inside Replace now

	start := time.Now()
	_, errs := patchAll([]*service.Service{svc}, []*service.Kind{k}, id, healthy)
	took := time.Since(start)
	if ok, first := succeeded(errs); ok != healthy || took > 3*time.Second {
		t.Errorf("%d of %d healthy requests succeeded in %v (first error: %v); want all, after a wait of about 1.5 s", ok, healthy, took.Round(time.Millisecond), first)
	}

	// The stuck call returns, with the version it read long ago. It is
	// refused as stale, and the request reads again: nothing is lost.
	close(store.open)
	if err := <-stuck; err != nil {
		t.Errorf("the stuck request, after its call returned: %v", err)
	}
	if members := membersOf(t, backend.Groups, id); len(members) != healthy+1 {
		t.Errorf("%d members, want %d", len(members), healthy+1)
	}
	t.Logf("%d healthy requests behind a stuck one were served in %v", healthy, took.Round(time.Millisecond))
}

// TestALosingRequestDoesNotHoldUpItsReplica, at the default settings.
// Replica B serves one client that sends small requests one after another.
// Replica A serves one request that needs 5 ms between its read and its
// write, so it loses round after round. Ordinary requests for the same
// resource on replica A must not wait for it to give up: it leaves the
// queue before each pause.
func TestALosingRequestDoesNotHoldUpItsReplica(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	p.latency = time.Millisecond
	type slowKey struct{}
	p.afterGet = func(ctx context.Context) {
		if ctx.Value(slowKey{}) != nil {
			time.Sleep(5 * time.Millisecond)
		}
	}
	svcs, kinds := replicas(2, p)
	id := newGroup(t, svcs[0], kinds[0])

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // replica B's client
		defer wg.Done()
		for i := 1000; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			ops, _ := svcs[1].DecodePatch(kinds[1], addMember(i%100+1000))
			_, _ = svcs[1].Patch(context.Background(), kinds[1], id, ops, service.Precondition{})
			ops, _ = svcs[1].DecodePatch(kinds[1], fmt.Appendf(nil, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"externalId","value":"e-%d"}]}`, i))
			_, _ = svcs[1].Patch(context.Background(), kinds[1], id, ops, service.Precondition{})
		}
	}()
	time.Sleep(10 * time.Millisecond)
	slow := make(chan error, 1)
	go func() {
		ops, _ := svcs[0].DecodePatch(kinds[0], addMember(1))
		_, err := svcs[0].Patch(context.WithValue(context.Background(), slowKey{}, true), kinds[0], id, ops, service.Precondition{})
		slow <- err
	}()
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	_, errs := patchAll(svcs[:1], kinds[:1], id, 5)
	took := time.Since(start)
	close(stop)
	wg.Wait()
	if ok, first := succeeded(errs); ok != 5 || took > 3*time.Second {
		t.Errorf("%d of 5 ordinary requests succeeded in %v (first error: %v)", ok, took.Round(time.Millisecond), first)
	}
	if err := <-slow; err != nil {
		t.Errorf("the slow request, once replica B's client has stopped: %v", err)
	}
	t.Logf("5 ordinary requests beside a losing one were served in %v", took.Round(time.Millisecond))
}

// TestAWaitIsBoundedByTime: a request whose turn does not come within
// Limits.WriteContentionTimeout is answered 429 with Retry-After, without having
// called the store. Every read hangs here, so each turn runs to its limit,
// half of WriteContentionTimeout, and the end of a long line is out of time.
func TestAWaitIsBoundedByTime(t *testing.T) {
	const requests = 30
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	k := groupKind(p)
	svc := service.New(service.Options{WriteContentionTimeout: 200 * time.Millisecond})
	id := newGroup(t, svc, k)

	hold := make(chan struct{})
	p.afterGet = func(context.Context) { <-hold }
	errs := make(chan error, requests)
	start := time.Now()
	for i := range requests {
		go func() {
			ops, _ := svc.DecodePatch(k, addMember(i))
			_, err := svc.Patch(context.Background(), k, id, ops, service.Precondition{})
			errs <- err
		}()
	}
	// The line is longer than the time allows, so some must be refused
	// while every call to the store still hangs.
	err := <-errs
	took := time.Since(start)
	if res := scimerr.Classify(err); !errors.Is(err, scimerr.ErrContention) || res.Status != 429 || res.RetryAfter != time.Second {
		t.Errorf("the first answer: %v (status %d, Retry-After %v), want 429 and 1s", err, res.Status, res.RetryAfter)
	}
	if took < 150*time.Millisecond || took > 2*time.Second {
		t.Errorf("answered after %v, want about WriteContentionTimeout", took)
	}
	close(hold)
	for range requests - 1 {
		<-errs
	}
}

// TestASlowStoreKeepsItsTurns: a store that needs a good part of the time a
// request has still serves requests one after another. When a turn was a
// tenth of WriteContentionTimeout, each of these lost its turn while it was reading,
// wrote to a group that had changed, and began again.
func TestASlowStoreKeepsItsTurns(t *testing.T) {
	const writers = 4
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	p.afterGet = func(context.Context) { time.Sleep(120 * time.Millisecond) }
	k := groupKind(p)
	svc := service.New(service.Options{WriteContentionTimeout: time.Second})
	id := newGroup(t, svc, k)
	gets := p.gets.Load()
	_, errs := patchAll([]*service.Service{svc}, []*service.Kind{k}, id, writers)
	ok, first := succeeded(errs)
	if reads := p.gets.Load() - gets; ok != writers || reads != writers || p.mismatches.Load() != 0 {
		t.Errorf("%d of %d succeeded (%v) with %d reads, %d writes were refused as stale; want one read each and none refused", ok, writers, first, reads, p.mismatches.Load())
	}
}

// TestManyReplicasStayLive: more replicas than any deployment of a gateway
// is likely to have, all writing to one group at the default settings.
func TestManyReplicasStayLive(t *testing.T) {
	for _, c := range []struct{ replicas, writers int }{{8, 32}, {16, 64}, {32, 64}} {
		backend := scimtest.NewMemoryBackend()
		p := newProbe(backend.Groups)
		p.latency = 2 * time.Millisecond
		svcs, kinds := replicas(c.replicas, p)
		id := newGroup(t, svcs[0], kinds[0])

		start := time.Now()
		results, errs := patchAll(svcs, kinds, id, c.writers)
		took := time.Since(start)

		attempts, worst := 0, 0
		for _, r := range results {
			attempts, worst = attempts+r.Attempts, max(worst, r.Attempts)
		}
		ok, first := succeeded(errs)
		if members := membersOf(t, backend.Groups, id); ok != c.writers || len(members) != c.writers {
			t.Errorf("%d replicas: %d of %d succeeded, %d members (first error: %v)", c.replicas, ok, c.writers, len(members), first)
		}
		t.Logf("%2d replicas, %d writers: %.1f rounds per write, most by one writer %d, %v in all", c.replicas, c.writers, float64(attempts)/float64(c.writers), worst, took.Round(time.Millisecond))
	}
}

// What a PATCH does to a long list is limited. One that lost a race and is
// applied again has not asked for more.
func TestALostRaceDoesNotCountAsWork(t *testing.T) {
	backend := scimtest.NewMemoryBackend()
	p := newProbe(backend.Groups)
	k := groupKind(p)
	svc := service.New(service.Options{MaxPatchComparisons: 30})
	ctx := context.Background()
	members := make([]scim.MemberRef, 10)
	for i := range members {
		members[i].Value = fmt.Sprint("user-", i)
	}
	g, err := backend.Groups.Create(ctx, &scim.Group{DisplayName: "G", Members: members}, scim.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rounds := 0
	p.afterGet = func(context.Context) {
		if rounds++; rounds <= 3 {
			if _, err := backend.Groups.Replace(ctx, g.ID, &scim.Group{DisplayName: fmt.Sprint("Busy ", rounds), Members: members}, scim.ReplaceOptions{}); err != nil {
				t.Error(err)
			}
		}
	}
	ops := func(n int) []patch.Op {
		op := `{"op":"replace","path":"members[value eq \"user-1\"].display","value":"One"}`
		out, err := svc.DecodePatch(k, []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+strings.Repeat(op+",", n-1)+op+`]}`))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	work := svc.Work()
	if _, err := svc.PatchWithin(ctx, work, k, g.ID, ops(2), service.Precondition{}); err != nil || rounds != 4 {
		t.Errorf("2 operations, applied %d times: %v", rounds, err)
	}
	if work.Reads != svc.Work().Reads {
		t.Errorf("rounds that are tried again count as reads: %d are left of %d", work.Reads, svc.Work().Reads)
	}
	if work.Left != 10 {
		t.Errorf("%d left of 30 after 2 operations on 10 members, want 10", work.Left)
	}
	if _, err := svc.PatchWithin(ctx, work, k, g.ID, ops(2), service.Precondition{}); !errors.Is(err, scimerr.ErrTooLarge) {
		t.Errorf("2 more within the same request: %v", err)
	}
	if _, err := svc.Patch(ctx, k, g.ID, ops(3), service.Precondition{}); err != nil {
		t.Errorf("3 in a request of their own: %v", err)
	}
}

// keepsWhatItIsGiven changes the lists of a change, which are its own by
// contract, and loses the first race
type keepsWhatItIsGiven struct {
	scim.MemberStore
	seen []string
}

func (m *keepsWhatItIsGiven) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	m.seen = append(m.seen, fmt.Sprint(c.Add, c.Remove))
	first := len(m.seen) == 1
	var out *scim.Group
	err := error(scim.ErrVersionMismatch)
	if !first {
		out, err = m.MemberStore.ChangeMembers(ctx, id, c)
	}
	for i := range c.Add {
		c.Add[i].Value = "changed by the store"
	}
	for i := range c.Remove {
		c.Remove[i] = "changed by the store"
	}
	return out, err
}

func TestAMemberStoreMayKeepWhatItIsGiven(t *testing.T) {
	for name, send := range map[string]func(*service.Service, *service.Kind, string) (service.Result, error){
		"PATCH of members and a name": func(svc *service.Service, k *service.Kind, id string) (service.Result, error) {
			ops, err := svc.DecodePatch(k, []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":[{"value":"a"}]},{"op":"remove","path":"members[value eq \"b\"]"},{"op":"replace","path":"displayName","value":"New"}]}`))
			if err != nil {
				return service.Result{}, err
			}
			return svc.Patch(context.Background(), k, id, ops, service.Precondition{})
		},
		"PUT": func(svc *service.Service, k *service.Kind, id string) (service.Result, error) {
			return svc.Replace(context.Background(), k, id, map[string]any{"displayName": "New", "members": []any{map[string]any{"value": "a"}}}, service.Precondition{})
		},
	} {
		b := sqlish.Open().For("acme")
		store := &keepsWhatItIsGiven{MemberStore: b.Members}
		var k *service.Kind
		for _, kind := range service.Kinds(scim.Backend{Groups: b.Groups, Members: store}, "test") {
			k = kind
		}
		svc := service.New(service.Options{})
		id := newGroup(t, svc, k)
		res, err := send(svc, k, id)
		if err != nil || len(store.seen) != 2 || store.seen[0] != store.seen[1] {
			t.Errorf("%s: %v; the store was given %q", name, err, store.seen)
		}
		if members := membersOf(t, b.Groups, id); len(members) != 1 || !members["a"] {
			t.Errorf("%s: the group has %v", name, members)
		}
		if text := fmt.Sprint(res.Doc["members"]); strings.Contains(text, "changed") {
			t.Errorf("%s answers with %s", name, text)
		}
	}
}

// A bulk request may add members to one group, one with each operation
func TestABulkRequestMayChangeAGroupAThousandTimes(t *testing.T) {
	members := make([]any, 3000)
	for i := range members {
		members[i] = map[string]any{"value": fmt.Sprintf("00000000-0000-0000-0000-%012d", i), "display": fmt.Sprint("Member ", i)}
	}
	work := service.New(service.Options{}).Work()
	for n := range 1000 { // from 2,000 members to 3,000
		work.Read(doc.Doc{"displayName": "g", "members": members[:2000+n]})
	}
	if err := work.Spent(); err != nil {
		t.Error(err)
	}
}

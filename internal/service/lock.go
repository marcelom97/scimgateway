package service

import (
	"context"
	"slices"
	"sync"
	"time"
)

// queues gives each resource a queue of its own: the read-modify-write of
// one resource runs one request at a time inside this process, in the order
// the requests came.
//
// It is a courtesy, not the correctness mechanism. Correctness is the
// store's version check: it holds across replicas and against writers that
// do not go through the gateway, which no lock in one process can. What the
// queue removes is the waste. Without it, n requests for one resource all
// read, all write, one wins, and the others read again: against a store
// with real latency the rounds stay in step, so the work grows with n
// squared and the unlucky requests run out of time. With it, each request
// reads and writes once, and a retry happens only when another process got
// in between.
//
// Because it is a courtesy, a turn has a time limit. When a request holds
// its turn for longer than that, because its call to the store hangs, the
// next one in the queue goes ahead. The slow request is not interrupted: it
// goes on without its turn, and if the resource has changed by the time it
// writes, the store refuses the write and it reads again.
//
// A store without versions cannot refuse it (scim.Capabilities.NoVersions).
// There the queue is all there is, inside one process, so a turn has no
// time limit: a call that hangs holds up the writes of its one resource,
// and those that wait too long answer 429.
//
// The state is transient: an entry exists while some request holds a turn or
// waits for one.
type queues struct {
	limit time.Duration // how long a turn may last while others wait

	mu      sync.Mutex
	entries map[string]*queue
}

type queue struct {
	holder  *turn
	waiting []*turn // in arrival order
}

// turn is one request's place in a queue. ready is closed when it holds the
// queue.
type turn struct {
	ready   chan struct{}
	limited bool
	timer   *time.Timer // nil when not limited
}

// acquire waits for the resource's turn, or for the context to end. The
// caller calls release when it is done; more than once does no harm. A
// limited turn passes on when it lasts too long.
func (q *queues) acquire(ctx context.Context, key string, limited bool) (release func(), err error) {
	t := &turn{ready: make(chan struct{}), limited: limited}
	q.mu.Lock()
	if q.entries == nil {
		q.entries = map[string]*queue{}
	}
	e := q.entries[key]
	if e == nil {
		e = &queue{}
		q.entries[key] = e
		q.grant(key, e, t)
	} else {
		e.waiting = append(e.waiting, t)
	}
	q.mu.Unlock()

	release = func() { q.leave(key, e, t) }
	select {
	case <-t.ready:
		return release, nil
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}
}

// grant gives the turn to t and starts its time limit. q.mu is held.
func (q *queues) grant(key string, e *queue, t *turn) {
	e.holder = t
	if t.limited {
		t.timer = time.AfterFunc(q.limit, func() { q.leave(key, e, t) })
	}
	close(t.ready)
}

// leave takes t out of the queue, and passes the turn on if t holds it. It
// does nothing for a turn that has already ended, so a request that lost its
// turn to the time limit cannot end somebody else's.
func (q *queues) leave(key string, e *queue, t *turn) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if e.holder != t {
		if i := slices.Index(e.waiting, t); i >= 0 {
			e.waiting = slices.Delete(e.waiting, i, i+1)
		}
		return
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	if len(e.waiting) == 0 {
		e.holder = nil
		delete(q.entries, key)
		return
	}
	next := e.waiting[0]
	e.waiting = e.waiting[1:]
	q.grant(key, e, next)
}

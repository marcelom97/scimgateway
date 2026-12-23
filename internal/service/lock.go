package service

import (
	"context"
	"sync"
)

// keyed gives each resource a queue of its own: the read-modify-write of
// one resource runs one request at a time inside this process, and the
// requests that wait are served in the order they came.
//
// It is a liveness aid, not the correctness mechanism. Correctness is the
// store's version check: it holds across replicas and against writers that
// do not go through the gateway, which no lock in one process can. What the
// lock removes is the waste. Without it, n requests for one resource all
// read, all write, one wins, and the others read again: against a store
// with real latency the rounds stay in step, so the work grows with n
// squared and the unlucky requests run out of time. With it, each request
// reads and writes once, and a retry happens only when another process got
// in between.
//
// The state is transient: an entry exists while some request holds or
// waits for it, and is gone when the last one leaves.
type keyed struct {
	mu      sync.Mutex
	entries map[string]*entry
}

type entry struct {
	slot chan struct{} // capacity 1; senders queue in arrival order
	refs int
}

// acquire waits for the resource's turn, or for the context to end.
func (k *keyed) acquire(ctx context.Context, key string) (release func(), err error) {
	k.mu.Lock()
	if k.entries == nil {
		k.entries = map[string]*entry{}
	}
	e := k.entries[key]
	if e == nil {
		e = &entry{slot: make(chan struct{}, 1)}
		k.entries[key] = e
	}
	e.refs++
	k.mu.Unlock()

	leave := func() {
		k.mu.Lock()
		if e.refs--; e.refs == 0 {
			delete(k.entries, key)
		}
		k.mu.Unlock()
	}
	select {
	case e.slot <- struct{}{}:
		return func() { <-e.slot; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}

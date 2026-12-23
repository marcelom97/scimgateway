package service

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// waitFor polls until the queue of a key has n waiting requests
func waitFor(t *testing.T, q *queues, key string, n int) {
	t.Helper()
	for range 2000 {
		q.mu.Lock()
		e := q.entries[key]
		got := 0
		if e != nil {
			got = len(e.waiting)
		}
		q.mu.Unlock()
		if got == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("the queue never had %d waiting requests", n)
}

func TestQueueServesInArrivalOrder(t *testing.T) {
	q := &queues{limit: time.Minute}
	first, err := q.acquire(context.Background(), "a", true)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var order []int
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := q.acquire(context.Background(), "a", true)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
			release()
		}()
		waitFor(t, q, "a", i+1)
	}
	// another resource has a queue of its own
	other, err := q.acquire(context.Background(), "b", true)
	if err != nil {
		t.Fatal(err)
	}
	other()
	first()
	first() // twice does no harm
	wg.Wait()
	if !slices.IsSorted(order) || len(order) != 20 {
		t.Errorf("served in the order %v", order)
	}
	if len(q.entries) != 0 {
		t.Errorf("%d entries are left in an idle queue", len(q.entries))
	}
}

// A turn that lasts too long passes to the next request in line, one at a
// time, and the late release of the first one ends nobody else's turn.
func TestATurnHasATimeLimit(t *testing.T) {
	q := &queues{limit: 20 * time.Millisecond}
	stuck, _ := q.acquire(context.Background(), "a", true)

	second, err := q.acquire(context.Background(), "a", true)
	if err != nil {
		t.Fatal(err)
	}
	q.mu.Lock()
	holder := q.entries["a"].holder
	holder.timer.Stop() // keep the second turn for the rest of the test
	q.mu.Unlock()

	stuck() // late
	q.mu.Lock()
	if q.entries["a"] == nil || q.entries["a"].holder != holder {
		t.Error("the late release ended the turn of the request that came after")
	}
	q.mu.Unlock()
	second()
	if len(q.entries) != 0 {
		t.Errorf("%d entries are left", len(q.entries))
	}
}

func TestAWaitingRequestCanGiveUp(t *testing.T) {
	q := &queues{limit: time.Minute}
	release, _ := q.acquire(context.Background(), "a", true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := q.acquire(ctx, "a", true); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want the context's error", err)
	}
	waitFor(t, q, "a", 0) // it left the line
	release()
	if len(q.entries) != 0 {
		t.Errorf("%d entries are left", len(q.entries))
	}
}

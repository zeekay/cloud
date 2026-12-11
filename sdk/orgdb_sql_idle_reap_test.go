package cloud

import (
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/cloud/sdk/principal"
	"hanzo.ai/cloud/sdk/tenure"
	"hanzo.ai/namespace"
)

type countingCloser struct {
	closed atomic.Int32
}

func (c *countingCloser) Close() error {
	c.closed.Add(1)
	return nil
}

// TestSQLIdleReaperEvictsUntouchedFacadesBelowCap verifies that PostgreSQL
// OrgStore facades idle past idleAfter are reaped even when len(byNS) <= maxOpen,
// draining idle database/sql connectionOpener goroutines to zero while leaving
// recently touched facades open.
func TestSQLIdleReaperEvictsUntouchedFacadesBelowCap(t *testing.T) {
	store := &OrgStore[*countingCloser]{
		subsystem: "finance",
		sql:       true,
		byNS:      map[namespace.Namespace]*countingCloser{},
		durables:  map[namespace.Namespace]*tenure.Durable{},
		inflight:  map[namespace.Namespace]*openState[*countingCloser]{},
		used:      map[namespace.Namespace]time.Time{},
		maxOpen:   16,
		idleAfter: 30 * time.Millisecond,
		done:      make(chan struct{}),
	}
	t.Cleanup(func() {
		store.stopOnce.Do(func() { close(store.done) })
	})

	nsIdle := principal.MustOrgNamespace("idle-org", "")
	nsActive := principal.MustOrgNamespace("active-org", "")
	idleHandle := &countingCloser{}
	activeHandle := &countingCloser{}

	store.mu.Lock()
	store.byNS[nsIdle] = idleHandle
	store.used[nsIdle] = time.Now().Add(-time.Second)
	store.byNS[nsActive] = activeHandle
	store.used[nsActive] = time.Now().Add(time.Minute) // fresh handle must not be evicted
	store.startSQLIdleReaper()
	store.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if idleHandle.closed.Load() == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if got := idleHandle.closed.Load(); got != 1 {
		t.Fatalf("idle SQL facade closed = %d, want 1", got)
	}
	if got := activeHandle.closed.Load(); got != 0 {
		t.Fatalf("active SQL facade closed = %d, want 0", got)
	}
	if got := store.evictions.Load(); got != 1 {
		t.Fatalf("evictions = %d, want 1", got)
	}
}

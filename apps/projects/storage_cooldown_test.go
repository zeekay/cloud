package projects

import (
	"context"
	"iter"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/cloud/internal/sqltest"
	"hanzo.ai/cloud/sdk/object"
)

type countingStore struct {
	object.Store
	listCalls *atomic.Int32
}

func (c *countingStore) List(ctx context.Context, bucket string, o object.List) iter.Seq2[object.Info, error] {
	c.listCalls.Add(1)
	return c.Store.List(ctx, bucket, o)
}

func TestRefreshCooldownSkipsRepeatedS3Listings(t *testing.T) {
	sqltest.Engines(t, func(t *testing.T, _ sqltest.Open) {
		f := startFakeS3(t)
		var listCalls atomic.Int32
		cs := &countingStore{Store: f, listCalls: &listCalls}
		was := objects
		objects = func() object.Store { return cs }
		t.Cleanup(func() { objects = was })

		_ = mountSites(t, nil, "")
		f.seed(mounted.State.blob.bucket, "acme/site/index.html", "hi")

		now := time.Unix(1_700_000_000, 0)
		h := newHoldings(t.Context())
		h.now = func() time.Time { return now }
		mounted.State.held = h
		t.Cleanup(h.wait)

		// First refresh performs one List scan.
		refresh(mounted, "acme")
		h.wg.Wait()
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("first refresh List calls = %d, want 1", got)
		}

		// Subsequent refresh within cooldown skips S3 List.
		now = now.Add(2 * time.Minute)
		refresh(mounted, "acme")
		h.wg.Wait()
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("within cooldown List calls = %d, want 1", got)
		}

		// After cooldown elapses, refresh scans again.
		now = now.Add(minRefreshInterval)
		refresh(mounted, "acme")
		h.wg.Wait()
		if got := listCalls.Load(); got != 2 {
			t.Fatalf("after cooldown List calls = %d, want 2", got)
		}
	})
}

type failingListStore struct {
	object.Store
	listCalls *atomic.Int32
	fail      *atomic.Bool
}

func (f *failingListStore) List(ctx context.Context, bucket string, o object.List) iter.Seq2[object.Info, error] {
	f.listCalls.Add(1)
	if f.fail.Load() {
		return func(yield func(object.Info, error) bool) {
			yield(object.Info{}, context.DeadlineExceeded)
		}
	}
	return f.Store.List(ctx, bucket, o)
}

func TestRefreshFailureBackoffPreventsRetryStorm(t *testing.T) {
	sqltest.Engines(t, func(t *testing.T, _ sqltest.Open) {
		f := startFakeS3(t)
		var listCalls atomic.Int32
		var fail atomic.Bool
		fail.Store(true)
		fs := &failingListStore{Store: f, listCalls: &listCalls, fail: &fail}
		was := objects
		objects = func() object.Store { return fs }
		t.Cleanup(func() { objects = was })

		_ = mountSites(t, nil, "")
		now := time.Unix(1_700_000_000, 0)
		h := newHoldings(t.Context())
		h.now = func() time.Time { return now }
		mounted.State.held = h
		t.Cleanup(h.wait)

		// First attempt fails and sets exponential failure backoff (30s).
		refresh(mounted, "acme")
		h.wg.Wait()
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("first failing refresh List calls = %d, want 1", got)
		}

		// Immediate retry within backoff window is suppressed.
		now = now.Add(10 * time.Second)
		refresh(mounted, "acme")
		h.wg.Wait()
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("within failure backoff List calls = %d, want 1", got)
		}

		// After 30s backoff elapses and S3 recovers, refresh succeeds and clears streak.
		fail.Store(false)
		now = now.Add(refreshFailBase)
		refresh(mounted, "acme")
		h.wg.Wait()
		if got := listCalls.Load(); got != 2 {
			t.Fatalf("after failure backoff List calls = %d, want 2", got)
		}
	})
}

package datastore

import (
	"context"
	"sync/atomic"

	wh "hanzo.ai/cloud/internal/driver/warehouse"
)

// The warehouse is whatever the process linked: in the host the real pool, in a
// plugin child the host's, reached over the session. A process that linked neither
// has none, and every call says so (Ready is false), the same state as a warehouse
// that is not up.
var store atomic.Pointer[wh.Store]

// Use makes s this process's warehouse. A driver calls it once, from init.
func Use(s wh.Store) { store.Store(&s) }

// AllOrgs marks the reads under ctx as a SuperAdmin's read across every org of the
// tables the warehouse limits to one. The host decides it from the identity it verified
// for the request, records it, and refuses it for anyone else.
func AllOrgs(ctx context.Context) context.Context { return wh.WithAllOrgs(ctx) }

// ErrUnavailable is what a call returns when there is no warehouse to ask.
var ErrUnavailable = wh.ErrUnavailable

// ErrUnknown is what a write returns when its answer was lost: it may or may not have
// been applied, and it is never asked again here.
var ErrUnknown = wh.ErrUnknown

func open() wh.Store {
	if s := store.Load(); s != nil {
		return *s
	}
	return none{}
}

type none struct{}

func (none) Ready() bool                { return false }
func (none) Wait(context.Context) error { return wh.ErrUnavailable }
func (none) Exec(context.Context, string, ...any) error {
	return wh.ErrUnavailable
}
func (none) Query(context.Context, string, ...any) ([]map[string]any, error) {
	return nil, wh.ErrUnavailable
}
func (none) Rows(context.Context, string, ...any) (wh.Rows, error) {
	return nil, wh.ErrUnavailable
}
func (none) Batch(context.Context, string, [][]any) (int, error) { return 0, wh.ErrUnavailable }

// Connect is kept for the callers that start the connection at mount: the host's
// pool dials when it is linked, and a child's session is already open, so there is
// nothing left to start.
func Connect() {}

// Ready reports whether the warehouse is reachable. Read paths gate on it to
// return an honest gap rather than zeroes, and write paths to skip an insert
// that would be lost. It is assignable as a bare func() bool.
func Ready() bool { return open().Ready() }

// Query runs a read and materialises the result, decoding each column into its
// native scan type keyed by column name. Placeholders bind positionally from
// args and are never interpolated into the statement, so a tenant predicate
// holds whatever the tenant value contains.
func Query(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	return open().Query(ctx, query, args...)
}

// Rows runs a read and yields its rows as they arrive, so a result of any length
// is held one message at a time. Close it.
func Rows(ctx context.Context, query string, args ...any) (wh.Rows, error) {
	return open().Rows(ctx, query, args...)
}

// Exec runs a statement — engine DDL, or an insert — and returns once the
// warehouse confirmed it. Placeholders bind positionally from args.
func Exec(ctx context.Context, stmt string, args ...any) error {
	return open().Exec(ctx, stmt, args...)
}

// Batch inserts rows with one INSERT statement ("INSERT INTO t (a, b) VALUES (?, ?)")
// and returns how many the warehouse confirmed, together or not at all.
func Batch(ctx context.Context, stmt string, rows [][]any) (int, error) {
	return open().Batch(ctx, stmt, rows)
}

// Wait blocks until the warehouse is reachable, the context ends, or it can never
// be: then it returns ErrUnavailable, so a readiness probe fails fast on a
// misconfiguration instead of timing out.
func Wait(ctx context.Context) error { return open().Wait(ctx) }

// Store is the warehouse this process serves its children from.
func Store() wh.Store { return open() }

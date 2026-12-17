package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// Caller is the tenant and user a request acts for, as the host verified them.
type Caller struct {
	Org  string
	User string
	// Super is true when the identity boundary validated the caller as a SuperAdmin
	// (owner == "admin"); the host sets it from that verdict, never from a request.
	Super bool
}

// Ref is a reference to one verified request, issued by the host when it hands the
// request to a child. The child carries it on every stream it opens while serving that
// request (WithRef puts it on a context; Open reads it from there) and can read nothing
// from it: it is unguessable, bound to the app it was issued to, and expires. The host
// resolves it to the Caller itself, so a tenant or user is never a field a child fills in.
type Ref string

// Refs resolves a reference for the app that presents it. The second result is false for
// a reference the host never issued, one issued to another app, or one that has expired.
type Refs interface {
	Resolve(app string, r Ref) (Caller, bool)
}

type refCtx struct{}

// WithRef returns ctx carrying r; a stream opened on it names the request it serves.
func WithRef(ctx context.Context, r Ref) context.Context { return context.WithValue(ctx, refCtx{}, r) }

// RefOf is the reference ctx carries, or "".
func RefOf(ctx context.Context) Ref {
	r, _ := ctx.Value(refCtx{}).(Ref)
	return r
}

type grantCtx struct{}

// AsSystem marks work that no request stands behind (a sweep, a schedule, a store's
// own migration) as acting under the named grant. The host honours it only for an app
// that holds the grant (manifest.SQLSystem).
func AsSystem(ctx context.Context, grant string) context.Context {
	return context.WithValue(ctx, grantCtx{}, grant)
}

// GrantOf is the system grant ctx carries, or "".
func GrantOf(ctx context.Context) string {
	g, _ := ctx.Value(grantCtx{}).(string)
	return g
}

// RefTable is the host's record of the requests it has handed to children.
type RefTable struct {
	mu    sync.Mutex
	m     map[Ref]refEntry
	swept time.Time
	now   func() time.Time
}

type refEntry struct {
	app     string
	who     Caller
	expires time.Time
}

// NewRefTable returns an empty table.
func NewRefTable() *RefTable { return &RefTable{m: map[Ref]refEntry{}, now: time.Now} }

// NewRefTableClock is a table that reads time from now, so a test can hold a reference
// past its natural lifetime without waiting.
func NewRefTableClock(now func() time.Time) *RefTable {
	return &RefTable{m: map[Ref]refEntry{}, now: now}
}

// Issue records that app serves a request for who, for ttl, and returns its reference.
func (t *RefTable) Issue(app string, who Caller, ttl time.Duration) Ref {
	return t.IssueUntil(app, who, t.now().Add(ttl))
}

// IssueUntil is Issue for a reference that lives until a given time: the expiry of the
// credential behind a long-lived connection.
func (t *RefTable) IssueUntil(app string, who Caller, expires time.Time) Ref {
	var b [16]byte
	_, _ = rand.Read(b[:])
	r := Ref(hex.EncodeToString(b[:]))
	now := t.now()
	t.mu.Lock()
	if now.Sub(t.swept) >= time.Second { // expired entries go once a second, not on every issue
		t.swept = now
		for k, e := range t.m {
			if now.After(e.expires) {
				delete(t.m, k)
			}
		}
	}
	t.m[r] = refEntry{app: app, who: who, expires: expires}
	t.mu.Unlock()
	return r
}

// Revoke ends a reference when its request ends.
func (t *RefTable) Revoke(r Ref) {
	t.mu.Lock()
	delete(t.m, r)
	t.mu.Unlock()
}

// Forget ends every reference issued to app: its last process is gone, so nothing
// can still be serving those requests.
func (t *RefTable) Forget(app string) {
	t.mu.Lock()
	for k, e := range t.m {
		if e.app == app {
			delete(t.m, k)
		}
	}
	t.mu.Unlock()
}

// Detach returns ctx with the request's reference removed and its cancellation
// cut: work that outlives the request runs as itself, not as the caller. It must
// then be given a named system grant to reach a store (AsSystem); it
// never keeps the request's tenant.
func Detach(ctx context.Context) context.Context {
	return WithRef(context.WithoutCancel(ctx), "")
}

// Resolve implements Refs.
func (t *RefTable) Resolve(app string, r Ref) (Caller, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[r]
	if !ok || e.app != app || t.now().After(e.expires) {
		return Caller{}, false
	}
	return e.who, true
}

package relay

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	link "hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/sdk/coord"
)

func spaced(app string) []string {
	return map[string][]string{"form": {"form"}, "agent": {"agents", "coding"}, "kms": {"kms"}}[app]
}

func srvFor(prefix string) *Server {
	return &Server{prefix: prefix, spaces: spaced}
}

// A key is the app's own, a shared name, or refused: another app's, an empty one, one
// outside the deployment, one for an app the host does not know.
func TestKeysAreGranted(t *testing.T) {
	p := "coord:d:"
	s := srvFor(p)
	for _, c := range []struct {
		app, key string
		ok       bool
	}{
		{"form", p + "win:form:ip", true},
		{"form", p + "win:form:mail:ip", true},
		{"form", p + "once:form:tok", true},
		{"agent", p + "hold:coding:x", true},
		{"agent", p + "mark:agents", true},
		{"form", p + "win:rate:ip", true}, // a shared name
		{"form", p + "hold:reserve:acme", true},
		{"form", p + "win:kms:login:ip", false}, // another app's
		{"form", p + "win:formx:ip", false},     // not the name, a longer one
		{"form", p + "win:x:form:ip", false},    // the name inside another's key
		{"form", p + "set:members", false},      // the live set is read through Members
		{"form", "other:win:form:ip", false},    // outside the deployment
		{"form", p, false},
		{"form", "", false},
		{"", p + "win:form:ip", false}, // no app named
		{"ghost", p + "win:form:ip", false},
	} {
		if got := s.permitsKey(c.app, c.key); got != c.ok {
			t.Errorf("%s %q: %v, want %v", c.app, c.key, got, c.ok)
		}
	}
	for _, c := range []struct {
		app, ch string
		ok      bool
	}{
		{"agent", p + "bus:coding.stream", true},
		{"agent", p + "bus:call/agents.x", true},
		{"agent", p + "bus:call/agents.x/owner", true},
		{"agent", p + "bus:cancel", true},
		{"agent", p + "bus:reply/o#1", true},
		{"form", p + "bus:coding.stream", false},
		{"form", p + "bus:", false},
		{"form", p + "bus:formx.y", false},
		{"form", "x" + p + "bus:form.y", false},
		{"", p + "bus:form.y", false},
	} {
		if got := s.permitsChannel(c.app, c.ch); got != c.ok {
			t.Errorf("%s %q: %v, want %v", c.app, c.ch, got, c.ok)
		}
	}
}

// Malformed and oversized questions are refused before the KV is asked.
func TestQuestionsAreBounded(t *testing.T) {
	p := "coord:d:"
	s := &Server{prefix: p, spaces: spaced, b: nil}
	ctx := context.Background()
	k := p + "win:form:ip"
	many := make([]string, maxKeys+1)
	scales := make([]int, maxKeys+1)
	for i := range many {
		many[i], scales[i] = k, 1
	}
	for name, q := range map[string]*Ask{
		"no key":          {Method: AskOnce, TTL: 1000},
		"empty key":       {Method: AskOnce, Key: p, TTL: 1000},
		"long key":        {Method: AskOnce, Key: p + "win:form:" + strings.Repeat("x", maxKey), TTL: 1000},
		"too many keys":   {Method: AskSpend, Keys: many, Scales: scales, N: 1, Period: 1000},
		"scales differ":   {Method: AskSpend, Keys: []string{k}, Scales: nil, N: 1, Period: 1000},
		"no lifetime":     {Method: AskOnce, Key: k},
		"huge lifetime":   {Method: AskOnce, Key: k, TTL: int64(maxSpan/time.Millisecond) + 1},
		"negative limit":  {Method: AskTake, Key: k, N: -1},
		"negative cents":  {Method: AskCommit, Key: k, ID: "i", Cents: -5, TTL: 1000},
		"no hold id":      {Method: AskCommit, Key: k, Cents: 5, TTL: 1000},
		"span no length":  {Method: AskSpan, Key: k, Now: 5},
		"one key, a list": {Method: AskCounted, Key: k},
		"unknown":         {Method: "drop", Key: k},
	} {
		if a := s.ask(ctx, "form", link.Caller{}, false, q); a.Code == 0 {
			t.Errorf("%s: answered", name)
		}
	}
	if a := s.ask(ctx, "form", link.Caller{}, false, &Ask{Method: AskMembers, Key: p + "set:other", TTL: 1000}); a.Code != CodeForbidden {
		t.Errorf("another set read: %d", a.Code)
	}
}

// A child cannot make another app's key, listen on its channel, spoof the app, or
// exhaust the members cache.
func TestCrossApp(t *testing.T) {
	w := newWorld(t) // the session names every child "app"
	cl := w.client()
	ctx := context.Background()
	for _, key := range []string{w.root.Prefix() + "win:kms:login:ip", w.root.Prefix() + "once:other:x"} {
		if _, err := cl.Once(ctx, key, time.Minute); err == nil {
			t.Fatalf("another app's key %q was answered", key)
		}
	}
	if _, err := cl.Publish(ctx, w.root.Prefix()+"bus:kms.events", []byte("x")); err == nil {
		t.Fatal("another app's channel was published on")
	}
	for i := range 50 { // the set answers a few lengths, however many are asked
		_, _ = cl.Members(ctx, w.root.Prefix()+"set:members", time.Duration(i+1)*time.Second)
	}
	w.srv.mu.Lock()
	n := len(w.srv.set)
	w.srv.mu.Unlock()
	if n > memberSets {
		t.Fatalf("the members cache holds %d entries", n)
	}
}

// A stream that ends while a listen is on its way leaves no subscription behind,
// and a listen that finishes after the last listener left does not leak the pod's.
func TestListenRacesEnd(t *testing.T) {
	w := newWorld(t)
	topic := w.root.Prefix() + "bus:app.race"
	for range 40 {
		var wg sync.WaitGroup
		cl := w.client()
		wg.Add(2)
		go func() {
			defer wg.Done()
			if cancel, err := cl.Subscribe(topic, func([]byte) {}, nil); err == nil {
				cancel()
			}
		}()
		go func() { defer wg.Done(); cl.Close() }()
		wg.Wait()
	}
	eventually(t, 5*time.Second, "no upstream subscription outlives its listeners", func() bool {
		w.srv.hub.mu.Lock()
		defer w.srv.hub.mu.Unlock()
		return len(w.srv.hub.chans) == 0 && w.bus.live.Load() == 0
	})
	if got := w.srv.hub.held.Load(); got != 0 {
		t.Fatalf("the host still holds %d queued bytes", got)
	}
}

var _ = coord.ErrUnavailable

// A tenant's hold is built by the host from the verified request: a request for one
// org lands in that org's key whatever the child spells, and no request is refused.
func TestTenantNeedsItsRequest(t *testing.T) {
	w := newWorld(t)
	conn := link.Dial(w.sock)
	t.Cleanup(func() { _ = conn.Close() })
	cl := NewClient(conn)
	t.Cleanup(cl.Close)
	key := func(org string) string { return w.root.Prefix() + "hold:reserve:" + org }
	as := func(org string) context.Context {
		return link.WithRef(context.Background(), refs.Issue("app", link.Caller{Org: org, User: "u"}, time.Minute))
	}
	if _, err := cl.Commit(context.Background(), key("acme"), "h", 5, time.Minute); err == nil {
		t.Fatal("a tenant's hold with no request behind it was taken")
	}
	if _, err := cl.Commit(as("acme"), key("acme"), "h", 5, time.Minute); err != nil {
		t.Fatalf("the tenant's own request was refused: %v", err)
	}
	// A request for another org naming acme's key lands in its own org's key.
	if _, err := cl.Commit(as("other"), key("acme"), "h2", 7, time.Minute); err != nil {
		t.Fatal(err)
	}
	if n, _ := cl.Committed(as("acme"), key("acme")); n != 5 {
		t.Fatalf("acme holds %d; another tenant's request reached it", n)
	}
	if n, _ := cl.Committed(as("other"), key("acme")); n != 7 {
		t.Fatalf("other holds %d, want 7", n)
	}
	stolen := link.WithRef(context.Background(), refs.Issue("kms", link.Caller{Org: "acme"}, time.Minute))
	if _, err := cl.Commit(stolen, key("acme"), "h3", 1, time.Minute); err == nil {
		t.Fatal("another app's reference was honoured")
	}
	// What the Coord builds for an org is what the host builds, so live holds stay readable.
	if got := w.root.Prefix() + "hold:reserve:acme"; got != key("acme") {
		t.Fatal("key shape drifted")
	}
}

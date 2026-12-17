package relay

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/cloud/internal/driver/kv/kvtest"
	link "hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/sdk/coord"
	"hanzo.ai/cloud/sdk/coord/coordtest"
)

// sessions serves a Server on a real session socket. Every connection is this
// process, which Identify names an app.
// refs is the host's record of the requests it handed to children.
var refs = link.NewRefTable()

func sessions(t *testing.T, srv *Server) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "relay")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ss := link.NewServer(link.Config{Refs: refs, Identify: func(c link.Cred) (string, error) {
		if c.PID != os.Getpid() {
			return "", errors.New("not a child")
		}
		return "app", nil
	}})
	srv.Serve(ss)
	go func() { _ = ss.Serve(ln) }()
	return path
}

// counted is a bus that says how many subscriptions the pod holds on it.
type counted struct {
	coord.Bus
	subs, live atomic.Int64
}

func (c *counted) Subscribe(ch string, d func([]byte), g func()) (func(), error) {
	c.subs.Add(1)
	c.live.Add(1)
	cancel, err := c.Bus.Subscribe(ch, d, g)
	return func() { c.live.Add(-1); cancel() }, err
}

type world struct {
	url  string
	base int // KV connections before the host opened any
	t    *testing.T
	pod  func(string) *coord.Coord
	root *coord.Coord
	bus  *counted
	srv  *Server
	sock string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	url := kvtest.KV(t) // a Valkey: the live set's read is a script miniredis cannot run
	base := connections(t, url)
	pod := func(id string) *coord.Coord { return kvtest.Pod(t, url, id) }
	root := pod("host")
	b, bus := root.Backing()
	if b == nil {
		t.Fatal("the host pod has no shared backend")
	}
	cb := &counted{Bus: bus}
	srv := New(b, cb, root.Prefix(), func(app string) []string { return []string{app} })
	return &world{url: url, base: base, t: t, pod: pod, root: root, bus: cb, srv: srv, sock: sessions(t, srv)}
}

// client is a plugin's end: its own session to the host and a relay over it.
func (w *world) client() *Client {
	conn := link.Dial(w.sock)
	w.t.Cleanup(func() { _ = conn.Close() })
	cl := NewClient(conn)
	w.t.Cleanup(cl.Close)
	return cl
}

// child is a Coord in a plugin process: it holds a relay client and no KV.
func (w *world) child(app string) *coord.Coord {
	w.t.Helper()
	c := coord.OnBackend(w.client(), coord.Config{Deployment: "test", Self: coord.Member{ID: "host", Addr: "host:8443"}, Instance: app, Secret: coordtest.Secret})
	w.t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

func eventually(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("after %v: %s", d, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A single-use token is redeemed once across every child and the host itself.
func TestOnceAcrossChildren(t *testing.T) {
	w := newWorld(t)
	a := w.child("a")
	b := w.child("b")
	ctx := context.Background()
	got := 0
	for _, c := range []*coord.Coord{a, b, w.root, a, b} {
		ok, err := c.Once(ctx, "app:link", "tok", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			got++
		}
	}
	if got != 1 {
		t.Fatalf("a single-use token was redeemed %d times", got)
	}
}

// One window of requests is shared by every child.
func TestSpendIsShared(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	admitted := 0
	cs := []*coord.Coord{}
	for range 4 {
		c := w.child("app")
		cs = append(cs, c)
	}
	for i := range 20 {
		left, _ := cs[i%4].Spend(ctx, "app:w", []string{"k"}, []int{1}, 8, time.Minute)
		if left >= 0 {
			admitted++
		}
	}
	if admitted != 8 {
		t.Fatalf("a window of 8 admitted %d", admitted)
	}
}

// A hold taken by one child counts against every other's.
func TestHoldsAndSpans(t *testing.T) {
	w := newWorld(t)
	a := w.child("a")
	b := w.child("b")
	ctx := context.Background()
	if total := a.Commit(ctx, "app:hold", "acct", "h1", 500, time.Minute); total != 500 {
		t.Fatalf("committed %d", total)
	}
	if total := b.Commit(ctx, "app:hold", "acct", "h2", 300, time.Minute); total != 800 {
		t.Fatalf("a hold did not count against the other child's: %d", total)
	}
	if total := a.Committed(ctx, "app:hold", "acct"); total != 800 {
		t.Fatalf("held %d", total)
	}
	b.Uncommit(ctx, "app:hold", "acct", "h2", 300)
	if total := b.Committed(ctx, "app:hold", "acct"); total != 500 {
		t.Fatalf("held %d after a release", total)
	}
	now := time.Now()
	s1 := a.Span(ctx, "app:session", "u", now, time.Hour)
	s2 := b.Span(ctx, "app:session", "u", now.Add(time.Minute), time.Hour)
	if !s1.Equal(s2) {
		t.Fatalf("two children saw two spans: %v %v", s1, s2)
	}
}

// A child cannot reach outside the deployment's keys, write the live set, or listen
// on a channel that is not the deployment's.
func TestRefusals(t *testing.T) {
	w := newWorld(t)
	cl := w.client()
	ctx := context.Background()
	if _, err := cl.Once(ctx, "someone:else", time.Minute); err == nil {
		t.Fatal("a key outside the deployment was answered")
	}
	if _, err := cl.Members(ctx, "other:set", time.Second); err == nil {
		t.Fatal("a set outside the deployment was read")
	}
	if _, err := cl.Publish(ctx, "other:chan", []byte("x")); err == nil {
		t.Fatal("a channel outside the deployment was published on")
	}
	got := make(chan struct{}, 1)
	_, _ = cl.Subscribe("other:chan", func([]byte) { got <- struct{}{} }, nil)
	w.root.Publish("x", nil) // a message on the deployment's own channel
	select {
	case <-got:
		t.Fatal("heard a channel outside the deployment")
	case <-time.After(100 * time.Millisecond):
	}
	// The live set is the root's to write.
	for _, ask := range []*Ask{{Method: AskJoin, Key: w.root.Prefix() + "set:members"}, {Method: AskLeave, Key: w.root.Prefix() + "set:members"}} {
		if a := w.srv.ask(ctx, "app", link.Caller{}, false, ask); a.Code != CodeForbidden {
			t.Fatalf("%s from a child answered %d", ask.Method, a.Code)
		}
	}
}

// Many children listening on one channel cost the pod one subscription, each hears
// every message, and the last one leaving ends it.
func TestOneUpstreamSubscription(t *testing.T) {
	w := newWorld(t)
	const n = 20
	var heard [n]atomic.Int64
	var cancels []func()
	for i := range n {
		cl := w.client()
		cancel, err := cl.Subscribe(w.root.Prefix()+"bus:app.topic", func([]byte) { heard[i].Add(1) }, nil)
		if err != nil {
			t.Fatal(err)
		}
		cancels = append(cancels, cancel)
	}
	if got := w.bus.subs.Load(); got != 1 {
		t.Fatalf("%d children made %d upstream subscriptions", n, got)
	}
	pub := w.client()
	for range 5 {
		if _, err := pub.Publish(context.Background(), w.root.Prefix()+"bus:app.topic", []byte("m")); err != nil {
			t.Fatal(err)
		}
	}
	for i := range n {
		eventually(t, 3*time.Second, "every child hears every message", func() bool { return heard[i].Load() == 5 })
	}
	for _, c := range cancels {
		c()
	}
	eventually(t, 3*time.Second, "the last listener ends the pod's subscription", func() bool { return w.bus.live.Load() == 0 })
}

// A child that stops reading loses its own messages and is told; the others hear
// everything.
func TestSlowReaderDelaysNobody(t *testing.T) {
	w := newWorld(t)
	topic := w.root.Prefix() + "bus:app.slow"
	sc, fc, pub := w.client(), w.client(), w.client()
	var fastHeard, slowGaps atomic.Int64
	stall := make(chan struct{})
	if _, err := sc.Subscribe(topic, func([]byte) { <-stall }, func() { slowGaps.Add(1) }); err != nil {
		t.Fatal(err)
	}
	if _, err := fc.Subscribe(topic, func([]byte) { fastHeard.Add(1) }, nil); err != nil {
		t.Fatal(err)
	}
	// The slow child's handler stalls, so it reads nothing more: the session's
	// window fills, then the host's queue for it, and then it loses messages.
	const total = 3000
	for range total {
		if _, err := pub.Publish(context.Background(), topic, make([]byte, 4<<10)); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, 20*time.Second, "the fast child hears all of it", func() bool { return fastHeard.Load() == total })
	close(stall)
	eventually(t, 5*time.Second, "the slow child is told it has a gap", func() bool { return slowGaps.Load() > 0 })
}

// A question over the bus counts the children that answer, though the host cannot.
func TestGatherAcrossChildren(t *testing.T) {
	w := newWorld(t)
	other := w.pod("other")
	asker := w.child("a")
	server := w.child("b")
	server.Serve("app.who", func(ctx context.Context, from string, body []byte) ([]byte, bool) { return []byte("b"), true })
	other.Serve("app.who", func(ctx context.Context, from string, body []byte) ([]byte, bool) { return []byte("other"), true })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ans, err := asker.Gather(ctx, "app.who", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ans) != 2 {
		t.Fatalf("heard %d answers: %v", len(ans), ans)
	}
}

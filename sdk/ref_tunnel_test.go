package cloud

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"hanzo.ai/cloud/internal/session"
	"zap-proto.io/zip"
)

type tunnelRig struct {
	*refRig
	addr    string
	refs    chan session.Ref
	release chan struct{} // the child side ends its end of the connection
}

func newTunnelRig(t *testing.T, ctx context.Context, table *session.RefTable) *tunnelRig {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	r := &refRig{refs: table, key: key}
	r.owner, r.path = pickRoute(t)
	v := newIdentityValidator(testIssuer, jwksServer(t, &key.PublicKey).URL, 0)
	gate, issue := IssueRefs(ctx, v, r.refs)
	r.app = zip.New(zip.Config{DisableStartupMessage: true})
	r.app.Use(gate)
	r.app.Use(issue)
	rg := &tunnelRig{refRig: r, refs: make(chan session.Ref, 4), release: make(chan struct{})}
	r.app.Raw(http.MethodGet, r.path, func(c *zip.Ctx) error {
		rg.refs <- session.Ref(c.Header(HeaderRef))
		rc := c.Fiber().RequestCtx()
		rc.HijackSetNoResponse(true)
		rc.Hijack(func(conn net.Conn) {
			defer conn.Close()
			_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
			done := make(chan struct{})
			go func() { _, _ = bufio.NewReader(conn).Peek(1); close(done) }()
			select {
			case <-done:
			case <-rg.release:
			}
		})
		return nil
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rg.addr = ln.Addr().String()
	_ = ln.Close()
	go func() { _ = r.app.Listen("http://" + rg.addr) }()
	t.Cleanup(func() { _ = r.app.Shutdown() })
	return rg
}

func (g *tunnelRig) connect(t *testing.T, token string) (net.Conn, session.Ref) {
	t.Helper()
	var conn net.Conn
	var err error
	for range 100 {
		if conn, err = net.Dial("tcp", g.addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nAuthorization: Bearer %s\r\n\r\n", g.path, token)
	if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	select {
	case ref := <-g.refs:
		return conn, ref
	case <-time.After(5 * time.Second):
		t.Fatal("no reference reached the child")
	}
	return nil, ""
}

func (g *tunnelRig) live(ref session.Ref) bool {
	_, ok := g.refRig.refs.Resolve(g.owner, ref)
	return ok
}

func (g *tunnelRig) dies(ref session.Ref) bool {
	for range 80 {
		if !g.live(ref) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func pickRoute(t *testing.T) (string, string) {
	t.Helper()
	r := newRefRig(t)
	return r.owner, r.path
}

func TestAConnectionsReferenceLivesExactlyAsLongAsTheConnection(t *testing.T) {
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	table := session.NewRefTableClock(clock)
	g := newTunnelRig(t, context.Background(), table)
	tok := g.token(t, "acme", time.Now().Add(time.Hour))

	conn, ref := g.connect(t, tok)
	if !g.live(ref) {
		t.Fatal("no reference while the connection is open")
	}
	// Held past the two minutes an ordinary request's reference lasts.
	mu.Lock()
	now = now.Add(3 * time.Minute)
	mu.Unlock()
	time.Sleep(600 * time.Millisecond)
	if !g.live(ref) {
		t.Fatal("reference died with the connection still open")
	}
	_ = conn.Close() // the caller goes away
	if !g.dies(ref) {
		t.Fatal("reference outlived its connection closed by the caller")
	}

	conn, ref = g.connect(t, tok)
	defer conn.Close()
	close(g.release) // the child ends its side
	if !g.dies(ref) {
		t.Fatal("reference outlived its connection closed by the child")
	}
}

func TestAConnectionsReferenceEndsWithTheHostsDrain(t *testing.T) {
	ctx, drain := context.WithCancel(context.Background())
	g := newTunnelRig(t, ctx, session.NewRefTable())
	conn, ref := g.connect(t, g.token(t, "acme", time.Now().Add(time.Hour)))
	defer conn.Close()
	drain()
	if !g.dies(ref) {
		t.Fatal("reference survived the host's drain")
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection stayed open through the drain")
	}
}

func TestAReferenceEndsWhenItsTokenStopsValidatingOrExpires(t *testing.T) {
	table := session.NewRefTable()
	// Expiry: a reference issued until the token's expiry is gone after it.
	var mu sync.Mutex
	now := time.Now()
	clocked := session.NewRefTableClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	ref := clocked.IssueUntil("a", session.Caller{Org: "x"}, now.Add(time.Hour))
	mu.Lock()
	now = now.Add(61 * time.Minute)
	mu.Unlock()
	if _, ok := clocked.Resolve("a", ref); ok {
		t.Fatal("reference outlived its token's expiry")
	}

	// Revocation: a token that no longer validates ends the reference and closes the
	// connection at the next check.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	v := newIdentityValidator(testIssuer, jwksServer(t, &key.PublicKey).URL, 0)
	expired := signWith(t, key, tokenClaims("hanzo-console", "acme", "a@x.io", false, time.Now().Add(-10*time.Minute)))
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); accepted <- c }()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	r2 := table.Issue("a", session.Caller{Org: "x"}, time.Hour)
	go watch(context.Background(), server, v, expired, func() { table.Revoke(r2) }, time.NewTicker(10*time.Millisecond), 20*time.Millisecond)
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection stayed open on a token that does not validate")
	}
	if _, ok := table.Resolve("a", r2); ok {
		t.Fatal("reference survived its token's revocation")
	}
}

func TestAConnectionCarriesSuperOnlyForASuperAdminActingAsItself(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	table := session.NewRefTable()
	rig := newTunnelRig(t, ctx, table)
	for _, c := range []struct {
		owner string
		admin bool
		super bool
	}{{"admin", true, true}, {"acme", true, false}, {"acme", false, false}} {
		tok := rig.token(t, c.owner, time.Now().Add(time.Hour))
		if c.admin {
			tok = signWith(t, rig.key, tokenClaims("hanzo-console", c.owner, c.owner+"@x.io", true, time.Now().Add(time.Hour)))
		}
		conn, ref := rig.connect(t, tok)
		who, ok := table.Resolve(rig.owner, ref)
		if !ok || who.Super != c.super || who.Org != c.owner {
			t.Fatalf("owner %q admin %v: resolved %+v (ok %v), want Super %v", c.owner, c.admin, who, ok, c.super)
		}
		_ = conn.Close()
	}
}

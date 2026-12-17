package egress_test

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/cloud/internal/egress"
	"hanzo.ai/cloud/internal/session"
	wire "hanzo.ai/cloud/sdk/egress"
)

// hostSession is a real host session: a session.Server on a unix socket with the
// gate registered as the egress service, and the child's end dialled to it. The
// child is named by Identify, as the host's table of what it spawned would.
type hostSession struct {
	Open   wire.Open
	opened atomic.Int32
	gate   *egress.Gate
	child  string
	refs   *session.RefTable
}

// Transport is a child's transport for a request it is serving for org: the host
// issues the token, as it does when it forwards a request, and the transport
// presents it.
func (s *hostSession) Transport(org string) http.RoundTripper {
	return s.TransportAs(org, "u-"+org)
}

// TransportAs is Transport for a named user.
func (s *hostSession) TransportAs(org, user string) http.RoundTripper {
	return s.With(s.refs.Issue(s.child, session.Caller{Org: org, User: user}, time.Hour))
}

// With is a child's transport for a request it holds ref for.
func (s *hostSession) With(ref session.Ref) http.RoundTripper {
	return &bound{next: &wire.Transport{Open: s.Open}, ref: ref}
}

type bound struct {
	next http.RoundTripper
	ref  session.Ref
}

func (b *bound) RoundTrip(r *http.Request) (*http.Response, error) {
	return b.next.RoundTrip(r.WithContext(session.WithRef(r.Context(), b.ref)))
}

// Opened is the egress streams opened so far.
func (s *hostSession) Opened() int { return int(s.opened.Load()) }

func newSession(tb testing.TB, g *egress.Gate, child string) *hostSession {
	tb.Helper()
	dir, err := os.MkdirTemp("", "eg")
	if err != nil {
		tb.Fatal(err)
	}
	path := filepath.Join(dir, "session.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		tb.Fatal(err)
	}
	refs := session.NewRefTable()
	srv := session.NewServer(session.Config{Identify: func(session.Cred) (string, error) { return child, nil }, Refs: refs})
	egress.Register(srv, g)
	go srv.Serve(ln)
	conn := session.Dial(path)
	tb.Cleanup(func() { conn.Close(); ln.Close(); os.RemoveAll(dir) })
	open := wire.OpenSession(conn)
	s := &hostSession{gate: g, child: child, refs: refs}
	s.Open = func(ctx context.Context, first []byte) (wire.Stream, error) {
		s.opened.Add(1)
		return open(ctx, first)
	}
	return s
}

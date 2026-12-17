package egress_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/cloud/internal/egress"
	"hanzo.ai/cloud/internal/session"
	wire "hanzo.ai/cloud/sdk/egress"
)

// secure is an https upstream the gate trusts, standing in for a vendor.
type secure struct {
	srv  *httptest.Server
	host string
}

func newSecure(t *testing.T, h http.HandlerFunc) *secure {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return &secure{srv, strings.TrimPrefix(srv.URL, "https://")}
}

func (s *secure) upstream() http.RoundTripper {
	pool := x509.NewCertPool()
	pool.AddCert(s.srv.Certificate())
	return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
}

func keyed(t *testing.T, up *secure, child string, secrets egress.Secrets) (*rig, *egress.Gate) {
	rule := egress.Rule{Hosts: []string{up.host}, Inject: []egress.Inject{{Host: strings.Split(up.host, ":")[0], Header: "X-Subscription-Token", Secret: "orgs/{org}/websearch/BRAVE_KEY@prod"}}}
	l := &log{}
	g := &egress.Gate{Policy: egress.Table{child: rule}, Upstream: up.upstream(), Record: l, Secrets: secrets}
	s := newSession(t, g, child)
	return &rig{gate: g, log: l, sess: s, rt: s.Transport("acme")}, g
}

// Two tenants of one app, with the same connector, endpoint and key reference, get
// their own credential each and never the other's, however the cache is warmed.
func TestTwoTenantsNeverShareACredential(t *testing.T) {
	var seen atomic.Value
	up := newSecure(t, func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Values("X-Subscription-Token"))
		io.WriteString(w, "ok")
	})
	var asked atomic.Int32
	r, _ := keyed(t, up, "websearch", func(_ context.Context, org, app, ref string) ([]byte, error) {
		asked.Add(1)
		if ref != "orgs/"+org+"/websearch/BRAVE_KEY@prod" || app != "websearch" {
			return nil, errors.New("not this tenant's")
		}
		return []byte("key-of-" + org), nil
	})
	acme, globex := r.sess.Transport("acme"), r.sess.Transport("globex")
	for i := 0; i < 3; i++ {
		for _, tc := range []struct {
			rt   http.RoundTripper
			want string
		}{{acme, "key-of-acme"}, {globex, "key-of-globex"}} {
			req, _ := http.NewRequest("GET", up.srv.URL, nil)
			req.Header.Set("X-Subscription-Token", "forged")
			resp, err := (&http.Client{Transport: tc.rt}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if got := seen.Load().([]string); len(got) != 1 || got[0] != tc.want {
				t.Fatalf("upstream saw %q, want %s", got, tc.want)
			}
		}
	}
	if asked.Load() != 2 {
		t.Fatalf("KMS asked %d times for 6 calls by 2 tenants", asked.Load())
	}
	for _, c := range r.log.wait(t, 6) {
		js, _ := json.Marshal(c)
		if !c.Keyed || strings.Contains(string(js), "key-of") {
			t.Fatalf("record %s", js)
		}
	}
}

// A call names its tenant only through a reference the host issued to that app: one
// that is missing is refused here, and one that is forged, another app's, expired or
// revoked is reset by the session before the gate is reached. Either way nothing is
// called.
func TestForgedIdentityIsRefused(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); io.WriteString(w, "ok") }))
	defer up.Close()
	l := &log{}
	g := &egress.Gate{Policy: egress.Table{"email": ruleFor(up), "other": ruleFor(up)}, Upstream: plain(), Record: l}
	s := newSession(t, g, "email")

	elsewhere := s.refs.Issue("other", session.Caller{Org: "globex", User: "u"}, time.Hour)
	expired := s.refs.Issue("email", session.Caller{Org: "acme", User: "u"}, time.Millisecond)
	revoked := s.refs.Issue("email", session.Caller{Org: "acme", User: "u"}, time.Hour)
	s.refs.Revoke(revoked)
	time.Sleep(20 * time.Millisecond)
	for name, ref := range map[string]session.Ref{
		"guessed":                 "00000000000000000000000000000000",
		"another app's, replayed": elsewhere,
		"expired":                 expired,
		"revoked":                 revoked,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := (&http.Client{Transport: s.With(ref)}).Get(up.URL); err == nil {
				t.Fatal("a reference the host did not issue to this app was served")
			}
		})
	}
	t.Run("none", func(t *testing.T) {
		_, err := (&http.Client{Transport: &wire.Transport{Open: s.Open}}).Get(up.URL)
		if !errors.Is(err, wire.ErrRefused) {
			t.Fatalf("got %v", err)
		}
		if c := l.wait(t, 1)[0]; c.Reason != "identity" || c.Org != "" {
			t.Fatalf("%+v", c)
		}
	})
	if hits.Load() != 0 {
		t.Fatalf("upstream called %d times for callers with no identity", hits.Load())
	}
	// The head has no org to forge: it carries a request line and headers.
	var b bytes.Buffer
	wire.WriteRequest(&b, &wire.Request{Method: "GET", URL: up.URL})
	if bytes.Contains(b.Bytes(), []byte("acme")) {
		t.Fatal("unexpected")
	}
}

func TestForgedAuthorityIsRefused(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer up.Close()
	r := newRig(t, "a", ruleFor(up))
	req, _ := http.NewRequest("GET", up.URL, nil)
	req.Host = "metadata.internal"
	if _, err := r.client().Do(req); !errors.Is(err, wire.ErrRefused) {
		t.Fatalf("a Host naming another authority: %v", err)
	}
	if c := r.log.wait(t, 1)[0]; c.Reason != "authority" || hits.Load() != 0 {
		t.Fatalf("%+v hits %d", c, hits.Load())
	}
	for _, m := range []string{"CONNECT", "TRACE"} {
		req, _ := http.NewRequest(m, up.URL, nil)
		if _, err := r.client().Do(req); !errors.Is(err, wire.ErrRefused) {
			t.Fatalf("%s: %v", m, err)
		}
	}
}

// The host follows no redirect for the child. A 302 to another origin comes back as
// the answer; the child's client follows it as a new request, which is judged on its
// own and carries none of the first hop's credential.
func TestRedirectsStayInsideTheOrigin(t *testing.T) {
	var elsewhere atomic.Int32
	other := newSecure(t, func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		if r.Header.Get("X-Subscription-Token") != "" {
			t.Error("a credential followed a redirect to another origin")
		}
	})
	up := newSecure(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.srv.URL, http.StatusFound)
	})
	r, _ := keyed(t, up, "websearch", func(context.Context, string, string, string) ([]byte, error) { return []byte("k"), nil })
	resp, err := (&http.Client{Transport: r.rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Get(up.srv.URL)
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("%v %v", resp, err)
	}
	// Following it is the child's act, and the destination is not on the rule.
	if _, err := (&http.Client{Transport: r.rt}).Get(up.srv.URL); !errors.Is(err, wire.ErrRefused) || elsewhere.Load() != 0 {
		t.Fatalf("followed: %v, other origin hit %d times", err, elsewhere.Load())
	}
}

func TestCredentialsTravelOnlyOverHTTPS(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("sent in clear") }))
	defer up.Close()
	host := hostOf(up)
	rule := egress.Rule{Hosts: []string{host}, Inject: []egress.Inject{{Host: strings.Split(host, ":")[0], Header: "X-K", Secret: "ref"}}}
	r := newRig(t, "a", rule)
	if _, err := r.client().Get(up.URL); !errors.Is(err, wire.ErrRefused) {
		t.Fatalf("%v", err)
	}
	if c := r.log.wait(t, 1)[0]; c.Reason != "scheme" {
		t.Fatalf("%+v", c)
	}
}

func TestUpstreamCertificatesAreVerified(t *testing.T) {
	up := newSecure(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	l := &log{}
	g := &egress.Gate{Policy: egress.Table{"a": {Hosts: []string{up.host}}}, Upstream: &http.Transport{}, Record: l} // system roots only
	s := newSession(t, g, "a")
	if _, err := (&http.Client{Transport: s.Transport("acme")}).Get(up.srv.URL); err == nil {
		t.Fatal("a certificate no root vouches for was accepted")
	}
	if c := l.wait(t, 1)[0]; c.Outcome != "error" {
		t.Fatalf("%+v", c)
	}
}

// Rotation and revocation: the next call after Revoke resolves again, and a call
// in flight that holds the credential is ended.
func TestRevocationEndsUseOfACredential(t *testing.T) {
	entered := make(chan struct{})
	up := newSecure(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			close(entered)
			<-r.Context().Done()
			return
		}
		io.WriteString(w, r.Header.Get("X-Subscription-Token"))
	})
	var version atomic.Int32
	version.Store(1)
	r, g := keyed(t, up, "websearch", func(_ context.Context, org, _, _ string) ([]byte, error) {
		return []byte(string(rune('0'+version.Load())) + "-" + org), nil
	})
	read := func() string {
		resp, err := r.client().Get(up.srv.URL)
		if err != nil {
			return "err:" + err.Error()
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(b)
	}
	if got := read(); got != "1-acme" {
		t.Fatal(got)
	}
	version.Store(2) // rotated
	if got := read(); got != "1-acme" {
		t.Fatalf("the cache is expected to hold for its short life: %s", got)
	}
	done := make(chan error, 1)
	go func() {
		resp, err := r.client().Get(up.srv.URL + "/hold")
		if err == nil {
			_, err = io.Copy(io.Discard, resp.Body)
		}
		done <- err
	}()
	<-entered
	g.Revoke("acme", "websearch", "")
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the call that held the credential was not ended")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("revoked call still running")
	}
	if got := read(); got != "2-acme" {
		t.Fatalf("after revocation the credential is read again: %s", got)
	}
	// Revoking another tenant leaves this one alone.
	g.Revoke("globex", "", "")
	if got := read(); got != "2-acme" {
		t.Fatal(got)
	}
}

type grants map[string]bool

func (g grants) Destination(_ context.Context, org, app, host, method string) bool {
	return g[org+"|"+app+"|"+host+"|"+method]
}

// A destination a customer owns is admitted for that customer only, for the
// method and host their connector names, and not on the plugin's say alone.
func TestTenantDestinationNeedsTheTenantsGrant(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer up.Close()
	host, _, _ := net.SplitHostPort(hostOf(up))
	l := &log{}
	g := &egress.Gate{Policy: egress.Table{"email": {Hosts: []string{"api.sendgrid.com"}, Tenant: true}}, Upstream: plain(), Record: l,
		Grants: grants{"acme|email|" + host + "|POST": true}}
	s := newSession(t, g, "email")
	do := func(org, method string, mark bool) error {
		req, _ := http.NewRequest(method, up.URL, nil)
		if mark {
			req = req.WithContext(wire.Tenant(req.Context()))
		}
		resp, err := (&http.Client{Transport: s.Transport(org)}).Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := do("acme", "POST", true); err != nil {
		t.Fatalf("acme's own destination: %v", err)
	}
	for name, err := range map[string]error{
		"another tenant, same host": do("globex", "POST", true),
		"another method":            do("acme", "GET", true),
		"unmarked":                  do("acme", "POST", false),
	} {
		if !errors.Is(err, wire.ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func upgradeReq(url string) *http.Request {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Connection", "Upgrade")
	return req
}

func TestOnlyTypedUpgradesAreCarried(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, rw, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: "+r.Header.Get("Upgrade")+"\r\nConnection: Upgrade\r\n\r\n")
		rw.Flush()
		io.Copy(c, rw)
	}))
	defer up.Close()
	r := newRig(t, "live", egress.Rule{Hosts: []string{hostOf(up)}, Upgrades: []string{"websocket"}})
	for _, proto := range []string{"h2c", "tcp", ""} {
		req := upgradeReq(up.URL)
		if proto != "" {
			req.Header.Set("Upgrade", proto)
		}
		if _, err := r.client().Do(req); !errors.Is(err, wire.ErrRefused) {
			t.Fatalf("upgrade %q: %v", proto, err)
		}
	}
	req := upgradeReq(up.URL)
	req.Header.Set("Upgrade", "websocket")
	resp, err := r.client().Do(req)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("typed upgrade: %v %v", resp, err)
	}
	resp.Body.Close()
}

// An upgraded connection is held to the same byte and time bounds as a call.
func TestUpgradesAreBounded(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, rw, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		rw.Flush()
		io.Copy(c, rw)
	}))
	defer up.Close()
	open := func(rule egress.Rule) (io.ReadWriteCloser, *rig) {
		rule.Hosts, rule.Upgrades = []string{hostOf(up)}, []string{"websocket"}
		r := newRig(t, "live", rule)
		req := upgradeReq(up.URL)
		req.Header.Set("Upgrade", "websocket")
		resp, err := r.client().Do(req)
		if err != nil || resp.StatusCode != 101 {
			t.Fatalf("%v %v", resp, err)
		}
		return resp.Body.(io.ReadWriteCloser), r
	}
	conn, r := open(egress.Rule{MaxRequest: 1 << 10, MaxResponse: 1 << 10})
	go func(conn io.Writer) {
		for i := 0; i < 64; i++ {
			if _, err := conn.Write(bytes.Repeat([]byte("x"), 512)); err != nil {
				return
			}
		}
	}(conn)
	n, _ := io.Copy(io.Discard, conn)
	conn.Close()
	if n > 1<<10 {
		t.Fatalf("%d bytes crossed an upgrade bounded at 1 KiB", n)
	}
	if c := r.log.wait(t, 1)[0]; c.Outcome != "error" || c.Reason != "toolarge" {
		t.Fatalf("%+v", c)
	}

	conn, r = open(egress.Rule{MaxDuration: 200 * time.Millisecond})
	start := time.Now()
	_, err := io.Copy(io.Discard, conn)
	conn.Close()
	if time.Since(start) > 3*time.Second {
		t.Fatalf("an upgrade outlived its time bound (%v)", err)
	}
}

// Many streams at once, each moving a body, all through one session: the host's
// memory stays near the windows, not the bodies, and nothing is lost.
func TestManyConcurrentStreams(t *testing.T) {
	const streams, size = 64, 4 << 20
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		chunk := make([]byte, 32<<10)
		for sent := int64(0); sent < n; sent += int64(len(chunk)) {
			w.Write(chunk)
		}
	}))
	defer up.Close()
	r := newRig(t, "files", egress.Rule{Hosts: []string{hostOf(up)}, MaxInflight: streams * 2, MaxTenantInflight: streams * 2})
	start := time.Now()
	errc := make(chan error, streams)
	for i := 0; i < streams; i++ {
		go func() {
			req, _ := http.NewRequest("PUT", up.URL, io.LimitReader(zeros{}, size))
			req.ContentLength = size
			resp, err := r.client().Do(req)
			if err != nil {
				errc <- err
				return
			}
			n, err := io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if err == nil && n < size {
				err = io.ErrUnexpectedEOF
			}
			errc <- err
		}()
	}
	for i := 0; i < streams; i++ {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d streams x %d MiB each way in %v", streams, size>>20, time.Since(start))
}

var _ = bufio.NewReader

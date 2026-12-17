package egress_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/cloud/internal/egress"
	wire "hanzo.ai/cloud/sdk/egress"
)

// log keeps what the gate records.
type log struct {
	mu    sync.Mutex
	calls []egress.Call
}

func (l *log) Record(_ context.Context, c egress.Call) {
	l.mu.Lock()
	l.calls = append(l.calls, c)
	l.mu.Unlock()
}

func (l *log) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.calls)
}

func (l *log) wait(t *testing.T, n int) []egress.Call {
	t.Helper()
	for range 200 {
		l.mu.Lock()
		if len(l.calls) >= n {
			out := append([]egress.Call(nil), l.calls...)
			l.mu.Unlock()
			return out
		}
		l.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("want %d records, have %d", n, l.count())
	return nil
}

// plain is an upstream with no address rule, so a test can reach its own loopback
// server. Production uses egress.Upstream, which refuses it; see TestAddressRule.
func plain() http.RoundTripper { return &http.Transport{MaxIdleConnsPerHost: 32} }

type rig struct {
	gate *egress.Gate
	log  *log
	sess *hostSession
	rt   http.RoundTripper
}

func newRig(t testing.TB, child string, rule egress.Rule) *rig {
	t.Helper()
	return newRigOn(t, child, rule, plain())
}

// newRigOn is newRig over a given upstream pool.
func newRigOn(t testing.TB, child string, rule egress.Rule, up http.RoundTripper) *rig {
	t.Helper()
	l := &log{}
	g := &egress.Gate{Policy: egress.Table{child: rule}, Upstream: up, Record: l}
	s := newSession(t, g, child)
	return &rig{gate: g, log: l, sess: s, rt: s.Transport("acme")}
}

func (r *rig) client() *http.Client { return &http.Client{Transport: r.rt} }

func hostOf(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "http://") }

func ruleFor(s *httptest.Server) egress.Rule { return egress.Rule{Hosts: []string{hostOf(s)}} }

func TestRoundTrip(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Seen", r.Header.Get("X-Child")+"|"+r.URL.RawQuery)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "%s %s %s", r.Method, r.URL.Path, b)
	}))
	defer up.Close()
	r := newRig(t, "email", ruleFor(up))

	req, _ := http.NewRequest("POST", up.URL+"/send?token=sekret", strings.NewReader("hello"))
	req.Header.Set("X-Child", "a")
	resp, err := r.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 || string(b) != "POST /send hello" || resp.Header.Get("X-Seen") != "a|token=sekret" {
		t.Fatalf("got %d %q %v", resp.StatusCode, b, resp.Header)
	}
	c := r.log.wait(t, 1)[0]
	if c.Org != "acme" || c.User != "u-acme" {
		t.Fatalf("record is not attributed to the verified request: %+v", c)
	}
	if c.Child != "email" || c.Method != "POST" || c.Host != hostOf(up) || c.Status != 201 || c.Outcome != "ok" || c.In != 5 || c.Out != int64(len(b)) || c.Elapsed <= 0 {
		t.Fatalf("record %+v", c)
	}
	js, _ := json.Marshal(c)
	if strings.Contains(string(js), "sekret") || strings.Contains(string(js), "/send") || strings.Contains(string(js), "hello") {
		t.Fatalf("record leaks the request: %s", js)
	}
}

func TestRefusals(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer up.Close()
	r := newRig(t, "email", egress.Rule{Hosts: []string{hostOf(up)}, MaxInflight: 1})
	oth := &egress.Gate{Policy: egress.Table{}, Upstream: plain(), Record: &log{}} // no entry at all
	other := &rig{gate: oth, log: oth.Record.(*log), sess: newSession(t, oth, "stranger")}
	other.rt = other.sess.Transport("acme")

	cases := []struct {
		name, url, reason string
		rig               *rig
	}{
		{"host not on the list", "http://example.invalid/", "host", r},
		{"credentials in the URL", "http://user:pw@" + hostOf(up) + "/", "url", r},
		{"scheme", "ftp://" + hostOf(up) + "/", "url", r},
		{"no policy for the child", up.URL, "policy", other},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest("GET", tc.url, nil)
			_, err := tc.rig.rt.RoundTrip(req)
			if !errors.Is(err, wire.ErrRefused) {
				t.Fatalf("want refusal, got %v", err)
			}
			cs := tc.rig.log.wait(t, 1)
			if c := cs[len(cs)-1]; c.Outcome != "refused" || c.Reason != tc.reason {
				t.Fatalf("record %+v", c)
			}
		})
	}
}

func TestHostPatterns(t *testing.T) {
	r := egress.Rule{Hosts: []string{"api.stripe.com", "*.twilio.com", "plain.example:8080", "email.*.amazonaws.com"}}
	ok := map[string]bool{
		"https://api.stripe.com/v1":              true,
		"https://API.Stripe.com./v1":             true,
		"https://api.stripe.com:8443/v1":         false, // a bare name is 80 and 443 only
		"https://x.twilio.com/":                  true,
		"https://a.b.twilio.com/":                true,
		"https://twilio.com/":                    false, // the wildcard is subdomains only
		"https://eviltwilio.com/":                false,
		"https://api.stripe.com.evil.io/":        false,
		"http://plain.example:8080/":             true,
		"http://plain.example/":                  false,
		"https://email.us-east-1.amazonaws.com/": true, // one label for the star
		"https://email.a.b.amazonaws.com/":       false,
		"https://email.amazonaws.com/":           false,
	}
	for u, want := range ok {
		p, _ := parse(u)
		if got := r.Permits(p); got != want {
			t.Errorf("%s: got %v want %v", u, got, want)
		}
	}
}

func TestInflightIsBoundedPerChild(t *testing.T) {
	gate := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-gate; io.WriteString(w, "ok") }))
	defer up.Close()
	defer close(gate)
	r := newRig(t, "slow", egress.Rule{Hosts: []string{hostOf(up)}, MaxInflight: 2})
	for range 2 {
		go func() {
			if resp, err := r.client().Get(up.URL); err == nil {
				resp.Body.Close()
			}
		}()
	}
	for range 100 {
		if r.log.count() == 0 && r.sess.Opened() >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	_, err := r.client().Get(up.URL)
	if !errors.Is(err, wire.ErrRefused) || !strings.Contains(err.Error(), "in flight") {
		t.Fatalf("third call: %v", err)
	}
}

// A body is streamed, not held: 192 MiB each way moves while the heap stays small.
func TestBodiesAreStreamedNotBuffered(t *testing.T) {
	const size = 192 << 20
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		w.Header().Set("X-Got", fmt.Sprint(n))
		chunk := make([]byte, 64<<10)
		for sent := 0; sent < size; sent += len(chunk) {
			w.Write(chunk)
		}
	}))
	defer up.Close()
	r := newRig(t, "files", egress.Rule{Hosts: []string{hostOf(up)}, MaxRequest: 1 << 30, MaxResponse: 1 << 30, MaxDuration: time.Minute})
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)

	var peak atomic.Uint64
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > peak.Load() {
					peak.Store(m.HeapAlloc)
				}
			}
		}
	}()
	req, _ := http.NewRequest("PUT", up.URL, io.LimitReader(zeros{}, size))
	req.ContentLength = size
	resp, err := r.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	close(stop)
	if err != nil || n != size || resp.Header.Get("X-Got") != fmt.Sprint(size) {
		t.Fatalf("moved %d (%v), upstream saw %s", n, err, resp.Header.Get("X-Got"))
	}
	if grown := int64(peak.Load()) - int64(base.HeapAlloc); grown > 48<<20 {
		t.Fatalf("heap grew %d MiB moving %d MiB each way", grown>>20, size>>20)
	}
	c := r.log.wait(t, 1)[0]
	if c.In != size || c.Out != size {
		t.Fatalf("bytes in %d out %d", c.In, c.Out)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestServerSentEventsArriveAsProduced(t *testing.T) {
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		io.WriteString(w, "data: one\n\n")
		fl.Flush()
		<-release
		io.WriteString(w, "data: two\n\n")
	}))
	defer up.Close()
	r := newRig(t, "feed", ruleFor(up))
	resp, err := r.client().Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || line != "data: one\n" {
		t.Fatalf("first event %q %v", line, err)
	}
	close(release) // the first event was read while the upstream was still open
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "data: two") {
		t.Fatalf("rest %q", rest)
	}
}

func TestUpgradeCarriesBothDirections(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n")
		rw.Flush()
		io.Copy(c, rw) // echo until the client stops
	}))
	defer up.Close()
	r := newRig(t, "live", egress.Rule{Hosts: []string{hostOf(up)}, Upgrades: []string{"echo"}})
	req, _ := http.NewRequest("GET", up.URL, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "echo")
	resp, err := r.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		t.Fatal("a 101 body must be a ReadWriteCloser")
	}
	defer rwc.Close()
	for _, msg := range []string{"ping", "second message"} {
		io.WriteString(rwc, msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(rwc, got); err != nil || string(got) != msg {
			t.Fatalf("echo %q %v", got, err)
		}
	}
}

func TestCancelReachesTheUpstream(t *testing.T) {
	entered, left := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
		close(left)
	}))
	defer up.Close()
	r := newRig(t, "slow", ruleFor(up))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, "GET", up.URL, nil)
		_, err := r.client().Do(req)
		done <- err
	}()
	<-entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller got %v", err)
	}
	select {
	case <-left:
	case <-time.After(3 * time.Second):
		t.Fatal("the upstream call was not abandoned")
	}
	if c := r.log.wait(t, 1)[0]; c.Outcome != "canceled" {
		t.Fatalf("record %+v", c)
	}
}

func TestDeadlineTravelsAndHostBoundsIt(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer up.Close()

	r := newRig(t, "a", ruleFor(up))
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", up.URL, nil)
	start := time.Now()
	if _, err := r.client().Do(req); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("caller waited %v, err %v", time.Since(start), err)
	}

	cap := newRig(t, "b", egress.Rule{Hosts: []string{hostOf(up)}, MaxDuration: 150 * time.Millisecond})
	start = time.Now()
	resp, err := cap.client().Get(up.URL) // the caller set no deadline of its own
	if err == nil {
		_, err = io.Copy(io.Discard, resp.Body)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("host did not bound the call: %v", time.Since(start))
	}
	if c := cap.log.wait(t, 1)[0]; c.Outcome != "timeout" {
		t.Fatalf("record %+v (err %v)", c, err)
	}
}

func TestOversizeResponseIsAnErrorNotAShortAnswer(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(bytes.Repeat([]byte("x"), 10<<10))
	}))
	defer up.Close()
	r := newRig(t, "a", egress.Rule{Hosts: []string{hostOf(up)}, MaxResponse: 4 << 10})
	resp, err := r.client().Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	if err == nil || !strings.Contains(err.Error(), "too large") || len(b) > 4<<10 {
		t.Fatalf("read %d bytes, err %v", len(b), err)
	}
}

func TestUpstreamBreaksMidBodyIsAnError(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000000")
		w.Write([]byte("partial"))
		c, _, _ := w.(http.Hijacker).Hijack()
		c.Close()
	}))
	defer up.Close()
	r := newRig(t, "a", ruleFor(up))
	resp, err := r.client().Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(resp.Body)
	if err == nil || errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a body cut short read as complete: %v", err)
	}
}

// The production upstream refuses a private address at the connect, after the name
// has resolved, which is where rebinding is caught: "localhost" is on the allow
// list here and still cannot be reached.
func TestAddressRule(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer up.Close()
	_, port, _ := net.SplitHostPort(hostOf(up))
	l := &log{}
	g := &egress.Gate{Policy: egress.Table{"a": {Hosts: []string{"localhost:" + port, "127.0.0.1:" + port}}}, Record: l}
	s := newSession(t, g, "a")
	c := &http.Client{Transport: s.Transport("acme")}
	for _, u := range []string{"http://localhost:" + port, "http://127.0.0.1:" + port} {
		if resp, err := c.Get(u); err == nil {
			resp.Body.Close()
			t.Fatalf("%s was reached", u)
		}
	}
	for _, rec := range l.wait(t, 2) {
		if rec.Outcome != "refused" || rec.Reason != "address" {
			t.Fatalf("record %+v", rec)
		}
	}
}

// Calls from many streams share the pooled connections to a host.
func TestConnectionsAreReused(t *testing.T) {
	var conns atomic.Int32
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	up.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	up.Start()
	defer up.Close()
	r := newRig(t, "a", ruleFor(up))
	for range 50 {
		resp, err := r.client().Get(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if conns.Load() != 1 || r.sess.Opened() != 50 {
		t.Fatalf("%d upstream connections, %d session streams for 50 calls", conns.Load(), r.sess.Opened())
	}
	reused := 0
	for _, c := range r.log.wait(t, 50) {
		if c.Reused {
			reused++
		}
	}
	if reused != 49 {
		t.Fatalf("%d of 50 recorded as reused", reused)
	}
}

// One child that stops reading holds its own call and nobody else's.
func TestSlowReaderBlocksOnlyItself(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			chunk := make([]byte, 64<<10)
			for range 4096 {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			return
		}
		io.WriteString(w, "fast")
	}))
	defer up.Close()
	slow := newRig(t, "slow", ruleFor(up))
	resp, err := slow.client().Get(up.URL + "/big")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() // never read: the stream backs up

	fast := newRigOn(t, "fast", ruleFor(up), slow.gate.Upstream) // one shared pool, as in the host
	start := time.Now()
	for range 20 {
		r, err := fast.client().Get(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a stalled reader slowed another child: %v", d)
	}
}

func parse(u string) (*urlURL, error) { return urlParse(u) }

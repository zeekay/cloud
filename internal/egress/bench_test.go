package egress_test

import (
	"crypto/tls"
	"crypto/x509"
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
)

// The numbers a plugin pays for going through the host, against calling directly
// as every plugin does today. "Direct" is a child with a transport of its own, as a
// plugin is now; "egress" is the same child over the session to the host's one
// pooled transport. The upstream is a TLS server on loopback, so a new connection
// costs a real handshake. The session is the real one, over a unix socket.

type upstream struct {
	srv   *httptest.Server
	conns atomic.Int64
	cfg   *tls.Config
}

func newUpstream(b *testing.B) *upstream {
	u := &upstream{}
	big := make([]byte, 1<<20)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			for range 64 {
				w.Write(big)
			}
			return
		}
		io.WriteString(w, `{"ok":true,"payload":"0123456789012345678901234567890123456789012345678901234567890123"}`)
	})
	u.srv = httptest.NewUnstartedServer(h)
	u.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			u.conns.Add(1)
		}
	}
	u.srv.StartTLS()
	b.Cleanup(u.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(u.srv.Certificate())
	u.cfg = &tls.Config{RootCAs: pool}
	return u
}

func (u *upstream) transport() *http.Transport {
	return &http.Transport{TLSClientConfig: u.cfg, MaxIdleConnsPerHost: 32}
}

func (u *upstream) gate(b *testing.B) (*hostSession, *egress.Gate) {
	host := u.srv.Listener.Addr().String()
	g := &egress.Gate{Policy: egress.Table{"c": {Hosts: []string{host}, MaxInflight: 1024, MaxTenantInflight: 1024, MaxRequest: 1 << 30, MaxResponse: 1 << 30}}, Upstream: u.transport()}
	s := newSession(b, g, "c")
	return s, g
}

func get(b *testing.B, c *http.Client, url string) {
	resp, err := c.Get(url)
	if err != nil {
		b.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

// One small call on a warm connection: the added latency of the hop.
func BenchmarkWarmCall(b *testing.B) {
	u := newUpstream(b)
	b.Run("direct", func(b *testing.B) {
		c := &http.Client{Transport: u.transport()}
		get(b, c, u.srv.URL)
		b.ResetTimer()
		for range b.N {
			get(b, c, u.srv.URL)
		}
	})
	b.Run("egress", func(b *testing.B) {
		s, _ := u.gate(b)
		c := &http.Client{Transport: s.Transport("acme")}
		get(b, c, u.srv.URL)
		b.ResetTimer()
		for range b.N {
			get(b, c, u.srv.URL)
		}
	})
}

// The first call a child makes. Direct, it dials and handshakes; through the host
// the connection is already open, because another child, or this one earlier, made
// it. A plugin started on demand makes this call once per start.
func BenchmarkFirstCallOfAFreshChild(b *testing.B) {
	u := newUpstream(b)
	b.Run("direct", func(b *testing.B) {
		for range b.N {
			tr := u.transport()
			get(b, &http.Client{Transport: tr}, u.srv.URL)
			tr.CloseIdleConnections()
		}
	})
	b.Run("egress", func(b *testing.B) {
		s, _ := u.gate(b)
		get(b, &http.Client{Transport: s.Transport("acme")}, u.srv.URL) // the host's pool is warm
		b.ResetTimer()
		for range b.N {
			get(b, &http.Client{Transport: s.Transport("acme")}, u.srv.URL)
		}
	})
}

// Many children each making a few calls: how many connections the upstream sees.
func BenchmarkFleet(b *testing.B) {
	const children, calls = 40, 5
	run := func(b *testing.B, mk func() http.RoundTripper, u *upstream) {
		u.conns.Store(0)
		for range b.N {
			var wg sync.WaitGroup
			for range children {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c := &http.Client{Transport: mk()}
					for range calls {
						get(b, c, u.srv.URL)
					}
				}()
			}
			wg.Wait()
		}
		b.ReportMetric(float64(u.conns.Load())/float64(b.N), "upstream-conns/op")
	}
	b.Run("direct", func(b *testing.B) {
		u := newUpstream(b)
		run(b, func() http.RoundTripper { return u.transport() }, u)
	})
	b.Run("egress", func(b *testing.B) {
		u := newUpstream(b)
		s, _ := u.gate(b)
		run(b, func() http.RoundTripper { return s.Transport("acme") }, u)
	})
}

// 64 MiB down: what the hop costs a large body.
func BenchmarkDownload64MiB(b *testing.B) {
	u := newUpstream(b)
	b.Run("direct", func(b *testing.B) {
		c := &http.Client{Transport: u.transport()}
		b.SetBytes(64 << 20)
		for range b.N {
			get(b, c, u.srv.URL+"/big")
		}
	})
	b.Run("egress", func(b *testing.B) {
		s, _ := u.gate(b)
		c := &http.Client{Transport: s.Transport("acme")}
		b.SetBytes(64 << 20)
		for range b.N {
			get(b, c, u.srv.URL+"/big")
		}
	})
}

type stub struct{}

func (stub) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: 2, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
}

// The hop alone: an upstream that answers at once, so what is measured is the
// session stream, the head, the chunk frames and the goroutines, and nothing of
// the network.
func BenchmarkHop(b *testing.B) {
	g := &egress.Gate{Policy: egress.Table{"c": {Hosts: []string{"x.example"}}}, Upstream: stub{}}
	s := newSession(b, g, "c")
	c := &http.Client{Transport: s.Transport("acme")}
	b.ResetTimer()
	for range b.N {
		get(b, c, "http://x.example/")
	}
}

// 64 streams at once, 4 MiB each way, over one session: aggregate throughput and
// the heap the host and child hold while they move.
func BenchmarkConcurrentStreams(b *testing.B) {
	const streams, size = 64, 4 << 20
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		chunk := make([]byte, 32<<10)
		for sent := int64(0); sent < n; sent += int64(len(chunk)) {
			w.Write(chunk)
		}
	}))
	defer up.Close()
	g := &egress.Gate{Policy: egress.Table{"c": {Hosts: []string{strings.TrimPrefix(up.URL, "http://")}, MaxInflight: 1024, MaxTenantInflight: 1024}}, Upstream: &http.Transport{MaxIdleConnsPerHost: 64}}
	s := newSession(b, g, "c")
	c := &http.Client{Transport: s.Transport("acme")}
	runtime.GC() // what earlier benchmarks left is not this one's
	var peak atomic.Uint64
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak.Load() {
					peak.Store(m.HeapInuse)
				}
			}
		}
	}()
	b.SetBytes(2 * streams * size)
	for range b.N {
		var wg sync.WaitGroup
		for range streams {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req, _ := http.NewRequest("PUT", up.URL, io.LimitReader(zeros{}, size))
				req.ContentLength = size
				resp, err := c.Do(req)
				if err != nil {
					b.Error(err)
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}()
		}
		wg.Wait()
	}
	close(stop)
	b.ReportMetric(float64(peak.Load())/(1<<20), "peak-heap-MiB")
}

package webui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"zap-proto.io/zip"
)

type swappableReleaseFS struct {
	mu    sync.RWMutex
	rel   string
	files fstest.MapFS
	reads atomic.Int32
}

func (s *swappableReleaseFS) Release() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rel
}

func (s *swappableReleaseFS) Stale() bool { return false }

func (s *swappableReleaseFS) Open(name string) (fs.File, error) {
	s.reads.Add(1)
	s.mu.RLock()
	f := s.files
	s.mu.RUnlock()
	return f.Open(name)
}

func (s *swappableReleaseFS) swap(rel, html string) {
	s.mu.Lock()
	s.rel = rel
	s.files = fstest.MapFS{
		"index.html": {Data: []byte(html), ModTime: time.Now()},
	}
	s.mu.Unlock()
}

func TestRouterAllowCachesAndRefreshesOnNewRoute(t *testing.T) {
	app := zip.New(zip.Config{AppName: "t", DisableStartupMessage: true})
	ok := func(c *zip.Ctx) error { return c.JSON(200, map[string]string{"ok": "yes"}) }
	app.Raw(http.MethodPost, "/v1/alpha", ok)
	if err := Use(app, nil); err != nil {
		t.Fatalf("Use: %v", err)
	}
	allow := routerAllow(app)

	if got := allow("/v1/alpha"); len(got) != 1 || got[0] != http.MethodPost {
		t.Fatalf("allow(/v1/alpha) = %v, want [POST]", got)
	}
	if got := allow("/v1/beta"); len(got) != 0 {
		t.Fatalf("allow(/v1/beta) before mount = %v, want []", got)
	}

	// Registering a route after Mount changes HandlersCount() and refreshes cache immediately.
	app.Raw(http.MethodPut, "/v1/beta", ok)
	if got := allow("/v1/beta"); len(got) != 1 || got[0] != http.MethodPut {
		t.Fatalf("allow(/v1/beta) after mount = %v, want [PUT]", got)
	}
}

func TestBrandedShellCacheHitsAndInvalidatesOnReleaseSwap(t *testing.T) {
	app := zip.New(zip.Config{AppName: "t", DisableStartupMessage: true})
	rfs := &swappableReleaseFS{}
	rfs.swap("rel-1", "<!doctype html><html><head><title>Hanzo Cloud Console</title></head><body>v1</body></html>")

	h, err := Handler(rfs, app.MCP, nil)
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}
	readsAfterInit := rfs.reads.Load()

	// First request populates cache; subsequent requests hit cache with 0 fs reads.
	for i := range 5 {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = "console.lux.network"
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("req %d: status %d, want 200", i, w.Code)
		}
		if !strings.Contains(w.Body.String(), "v1") {
			t.Fatalf("req %d: expected v1 body, got %q", i, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "<title>Lux Cloud Console</title>") {
			t.Fatalf("req %d: expected Lux title, got %q", i, w.Body.String())
		}
	}
	if delta := rfs.reads.Load() - readsAfterInit; delta != 1 {
		t.Fatalf("fs reads for 5 identical shell requests = %d, want 1 (cached)", delta)
	}

	// Swapping the release invalidates immediately.
	rfs.swap("rel-2", "<!doctype html><html><head><title>Hanzo Cloud Console</title></head><body>v2</body></html>")
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "console.lux.network"
	h.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), "v2") {
		t.Fatalf("expected invalidated v2 body after release swap, got %q", w.Body.String())
	}
}

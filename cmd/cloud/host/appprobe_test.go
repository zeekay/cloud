package host

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/cloud/manifest"
	"hanzo.ai/cloud/sdk/kit"
	"zap-proto.io/zip"
)

// marked is a child executable that records each execution and exits non-zero,
// so a test can tell "a process was started" from "none was".
func marked(t *testing.T, name string) (mark string) {
	t.Helper()
	dir := t.TempDir()
	mark = filepath.Join(dir, "started")
	bin := filepath.Join(dir, "child")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho x >> '"+mark+"'\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUD_"+strings.ToUpper(name)+"_BIN", bin)
	return mark
}

func starts(mark string) int {
	b, _ := os.ReadFile(mark)
	return strings.Count(string(b), "x")
}

type probed struct {
	code  int
	state string
}

func probe(t *testing.T, app *zip.App, name string) probed {
	t.Helper()
	code, _, body := do(t, app, "/v1/platform/capabilities/"+name)
	var o appProbeOut
	if code != 404 {
		if err := json.Unmarshal([]byte(body), &o); err != nil {
			t.Fatalf("probe %s: %v (%s)", name, err, body)
		}
	}
	return probed{code, o.State}
}

// snapshot is everything about the plugin table a probe must leave alone.
func snapshot(app *zip.App) string {
	var b strings.Builder
	for _, s := range app.Plugins() {
		fmt.Fprintf(&b, "%s running=%v pid=%d err=%q disabled=%v reloads=%d restarts=%d\n",
			s.Name, s.Running, s.PID, s.Error, s.Disabled, s.Reloads, s.Restarts)
	}
	return b.String()
}

// TestProbesAreSideEffectFree: 1,000 concurrent probes across every state start
// nothing, dial nothing and change nothing; then one real request starts an app
// once and the next probe reflects it.
func TestProbesAreSideEffectFree(t *testing.T) {
	t.Setenv("ZIP_RUNTIME_DIR", kit.Sockets(t))
	t.Setenv(wakeChildEnv, "wake") // the child this binary becomes serves as "wake"
	t.Setenv("CLOUD_WAKE_BIN", os.Args[0])

	idleMark := marked(t, "idle")
	failedMark := marked(t, "failed")
	t.Setenv("CLOUD_MISSING_BIN", filepath.Join(t.TempDir(), "absent"))
	t.Setenv("CLOUD_RUN_BIN", os.Args[0])

	var dials atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			dials.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	t.Setenv("CLOUD_REMOTE_ADDR", srv.URL)

	app := zip.New(zip.Config{AppName: "cloud", DisableStartupMessage: true})
	for _, n := range []string{"wake", "idle", "failed", "missing", "remote", "run", "off"} {
		if err := mount(app, manifest.App{Name: n, Prefixes: []string{"/v1/" + n}}, false); err != nil {
			t.Fatalf("mount %s: %v", n, err)
		}
	}
	probeApp(app)
	t.Cleanup(func() { _ = app.Shutdown() })

	// Put four apps into the states a probe will find them in.
	do(t, app, "/v1/run/pid")    // running (this binary as a child)
	do(t, app, "/v1/failed/any") // its one start fails
	if err := app.Unload("off"); err != nil {
		t.Fatal(err)
	}
	want := map[string]probed{
		"wake": {200, "idle"}, "idle": {200, "idle"}, "run": {200, "running"},
		"failed": {503, "failed"}, "off": {503, "disabled"},
		"missing": {503, "missing"}, "remote": {503, "remote"},
	}
	for n, w := range want {
		if got := probe(t, app, n); got != w {
			t.Fatalf("probe %s = %+v, want %+v", n, got, w)
		}
	}
	before, dialsBefore, failedBefore := snapshot(app), dials.Load(), starts(failedMark)

	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	slices.Sort(names)
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		slowest time.Duration
		bad     []string
	)
	for i := range 1000 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := names[i%len(names)]
			t0 := time.Now()
			code, _, body := do(t, app, "/v1/platform/capabilities/"+n)
			d := time.Since(t0)
			mu.Lock()
			defer mu.Unlock()
			slowest = max(slowest, d)
			if code != want[n].code || !strings.Contains(body, `"state":"`+want[n].state+`"`) {
				bad = append(bad, fmt.Sprintf("%s: %d %s", n, code, body))
			}
		}()
	}
	wg.Wait()
	if len(bad) > 0 {
		t.Fatalf("%d of 1000 probes answered wrongly, first: %s", len(bad), bad[0])
	}
	if got := snapshot(app); got != before {
		t.Fatalf("probes changed the plugin table:\nbefore:\n%safter:\n%s", before, got)
	}
	if n := starts(idleMark); n != 0 {
		t.Fatalf("probes started the idle app %d times", n)
	}
	if n := starts(failedMark); n != failedBefore {
		t.Fatalf("probes retried the failed app %d times", n-failedBefore)
	}
	if n := dials.Load(); n != dialsBefore {
		t.Fatalf("probes dialled the remote app %d times", n-dialsBefore)
	}
	t.Logf("1000 concurrent probes, slowest %s", slowest)
	if slowest > 5*time.Second {
		t.Fatalf("slowest probe took %s", slowest)
	}

	// Real demand starts an app once, and the next probe reflects it.
	_, _, pid1 := do(t, app, "/v1/wake/pid")
	_, _, pid2 := do(t, app, "/v1/wake/pid")
	if pid1 == "" || pid1 != pid2 {
		t.Fatalf("two requests ran in pids %q and %q, want one child", pid1, pid2)
	}
	if got := probe(t, app, "wake"); got != (probed{200, "running"}) {
		t.Fatalf("probe after a real request = %+v, want running", got)
	}
	do(t, app, "/v1/idle/any")
	if n := starts(idleMark); n != 1 {
		t.Fatalf("one real request started the app %d times, want 1", n)
	}
	if got := probe(t, app, "idle"); got != (probed{503, "failed"}) {
		t.Fatalf("probe after its start failed = %+v, want failed", got)
	}
	if got := probe(t, app, "nope"); got.code != 404 {
		t.Fatalf("probe of an unknown app = %d, want 404", got.code)
	}
}

// TestAppProbeIsATypedOp: the route is in the registry every projection reads
// (OpenAPI, MCP, CLI, typed Call), not a raw handler.
func TestAppProbeIsATypedOp(t *testing.T) {
	app := zip.New(zip.Config{AppName: "cloud", DisableStartupMessage: true})
	probeApp(app)
	for _, c := range app.Commands() {
		if c.Method == "GET" && strings.HasPrefix(c.Path, "/v1/platform/capabilities/") {
			return
		}
	}
	t.Fatal("GET /v1/platform/capabilities/:app is not a registered op")
}

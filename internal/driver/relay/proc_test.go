package relay

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	kvc "github.com/hanzokv/go/v9"

	"hanzo.ai/cloud/internal/driver/kv/kvtest"
	link "hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/sdk/coord"
	"hanzo.ai/cloud/sdk/coord/coordtest"
)

// The tests below run real child processes: the test binary re-executed, each as one
// plugin child of the host, on the host's real session socket.
const (
	modeEnv = "RELAY_TEST_CHILD" // "relay" or "direct"
	sockEnv = "RELAY_TEST_SOCK"
	urlEnv  = "RELAY_TEST_KV"
	appEnv  = "RELAY_TEST_APP"
	nEnv    = "RELAY_TEST_OPS"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(modeEnv); mode != "" {
		os.Exit(runChild(mode))
	}
	os.Exit(m.Run())
}

// report is what a child says about itself.
type report struct {
	App     string          `json:"app"`
	First   time.Duration   `json:"first"`
	Ops     []time.Duration `json:"ops"`
	Refused map[string]bool `json:"refused,omitempty"` // hostile acts the host refused
	Err     string          `json:"err,omitempty"`
}

func cfg(url string) coord.Config {
	return coord.Config{URL: url, Deployment: "test", Self: coord.Member{ID: "pod", Addr: "pod:8443"}, Instance: "pod", Secret: coordtest.Secret, Periods: coord.Periods{Refresh: 200 * time.Millisecond}}
}

func runChild(mode string) int {
	t0 := time.Now()
	app := os.Getenv(appEnv)
	url := os.Getenv(urlEnv)
	var c *coord.Coord
	var cl *Client
	switch mode {
	case "direct":
		var err error
		if c, err = coord.New(cfg(url)); err != nil {
			fmt.Println(`{"err":"` + err.Error() + `"}`)
			return 1
		}
	default:
		conn := link.Dial(os.Getenv(sockEnv))
		cl = NewClient(conn)
		c = coord.OnBackend(cl, cfg(url))
	}
	ctx := context.Background()
	rep := report{App: app}
	c.Start(ctx)
	c.Spend(ctx, "rate", []string{app}, []int{1}, 1<<30, time.Minute)
	rep.First = time.Since(t0)
	c.Subscribe(app+".topic", func(string, []byte) {}, nil)
	in := bufio.NewReader(os.Stdin)
	fmt.Println("READY")
	_, _ = in.ReadString('\n') // the barrier: every child works at once
	n, _ := strconv.Atoi(os.Getenv(nEnv))
	for range n {
		t1 := time.Now()
		c.Spend(ctx, "rate", []string{app}, []int{1}, 1<<30, time.Minute)
		rep.Ops = append(rep.Ops, time.Since(t1))
	}
	if cl != nil && os.Getenv("RELAY_TEST_HOSTILE") == "1" {
		rep.Refused = hostile(cl, app)
	}
	b, _ := json.Marshal(rep)
	fmt.Println(string(b))
	_, _ = in.ReadString('\n') // stay until the parent has counted
	return 0
}

// hostile is what a compromised child tries; each is true when the host refused it.
func hostile(cl *Client, app string) map[string]bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := "coord:test:"
	out := map[string]bool{}
	_, err := cl.Once(ctx, p+"once:other0:x", time.Minute)
	out["other app's key"] = err != nil
	_, err = cl.Once(ctx, "", time.Minute)
	out["empty key"] = err != nil
	_, err = cl.Once(ctx, p, time.Minute)
	out["bare prefix"] = err != nil
	_, err = cl.Publish(ctx, p+"bus:other0.topic", []byte("x"))
	out["other app's channel"] = err != nil
	_, err = cl.Commit(ctx, p+"hold:reserve:acme", "h", 5, time.Minute)
	out["another tenant's hold, no request"] = err != nil
	_, err = cl.Commit(ctx, p+"hold:reserve:acme", "h", 5, time.Minute)
	forged := link.WithRef(ctx, link.Ref("0123456789abcdef0123456789abcdef"))
	_, err = cl.Commit(forged, p+"hold:reserve:acme", "h", 5, time.Minute)
	out["forged request reference"] = err != nil
	err = cl.Leave(ctx, p+"set:members", "pod", "pod")
	out["leave the live set"] = err != nil
	return out
}

type spawned struct {
	app   string
	cmd   *exec.Cmd
	stdin *os.File
	out   *bufio.Scanner
	w     interface{ Close() error }
	pw    *os.File
}

// host serves the real session on a unix socket and names children by the process it
// started, as the pod's host does by zip's table.
type hostProc struct {
	sock string
	mu   sync.Mutex
	pids map[int]string
}

func startHost(t *testing.T, srv *Server) *hostProc {
	t.Helper()
	dir, err := os.MkdirTemp("", "relayp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	h := &hostProc{sock: filepath.Join(dir, "s.sock"), pids: map[int]string{}}
	ln, err := net.Listen("unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ss := link.NewServer(link.Config{Refs: refs, MaxStreams: 1024, Identify: func(c link.Cred) (string, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if app, ok := h.pids[c.PID]; ok {
			return app, nil
		}
		return "", errors.New("not a child of this host")
	}})
	srv.Serve(ss)
	go func() { _ = ss.Serve(ln) }()
	return h
}

func connections(t *testing.T, url string) int {
	t.Helper()
	opt, err := kvc.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	c := kvc.NewClient(opt)
	defer c.Close()
	list, err := c.ClientList(context.Background()).Result()
	if err != nil {
		t.Fatal(err)
	}
	return len(strings.Split(strings.TrimSpace(list), "\n")) - 1
}

func pct(d []time.Duration, p float64) time.Duration {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[min(int(float64(len(d))*p), len(d)-1)]
}

// swarm runs n child processes in mode, all working at once, and answers what they
// said and how many connections the KV saw while they did.
func swarm(t *testing.T, mode string, n, ops int, url, sock string, h *hostProc, hostile bool) ([]report, int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	type kid struct {
		cmd *exec.Cmd
		in  *os.File
		out *bufio.Scanner
	}
	var kids []*kid
	for i := range n {
		app := "app" + strconv.Itoa(i)
		cmd := exec.Command(exe, "-test.run=XXX")
		cmd.Env = append(os.Environ(), modeEnv+"="+mode, sockEnv+"="+sock, urlEnv+"="+url, appEnv+"="+app, nEnv+"="+strconv.Itoa(ops))
		if hostile && i%10 == 0 {
			cmd.Env = append(cmd.Env, "RELAY_TEST_HOSTILE=1")
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if h != nil {
			h.mu.Lock()
			h.pids[cmd.Process.Pid] = app
			h.mu.Unlock()
		}
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		k := &kid{cmd: cmd, out: sc}
		k.in = stdin.(*os.File)
		kids = append(kids, k)
		_ = i
	}
	t.Cleanup(func() {
		for _, k := range kids {
			_ = k.in.Close()
			_ = k.cmd.Wait()
		}
	})
	for _, k := range kids {
		if !k.out.Scan() || k.out.Text() != "READY" {
			t.Fatalf("a child did not come up: %q %v", k.out.Text(), k.out.Err())
		}
	}
	for _, k := range kids {
		_, _ = k.in.WriteString("go\n")
	}
	var reps []report
	for _, k := range kids {
		if !k.out.Scan() {
			t.Fatalf("a child said nothing: %v", k.out.Err())
		}
		var r report
		if err := json.Unmarshal(k.out.Bytes(), &r); err != nil || r.Err != "" {
			t.Fatalf("a child failed: %q %v", k.out.Text(), err)
		}
		reps = append(reps, r)
	}
	conns := connections(t, url)
	return reps, conns
}

// TestProcesses puts 110 real child processes on the host's session and on the KV
// directly, and says what each costs. It prints, and asserts that the host's
// connections do not grow with the children and that every hostile act is refused.
func TestProcesses(t *testing.T) {
	const kids, ops = 110, 150
	directURL := kvtest.KV(t)
	dbase := connections(t, directURL)
	reps, dconns := swarm(t, "direct", kids, ops, directURL, "", nil, false)
	report := func(name string, reps []report, conns int) {
		var firsts, all []time.Duration
		for _, r := range reps {
			firsts = append(firsts, r.First)
			all = append(all, r.Ops...)
		}
		t.Logf("%-7s %d processes: %d KV connections; first answer p50 %v p95 %v p99 %v; op p50 %v p95 %v p99 %v",
			name, len(reps), conns, pct(firsts, .5), pct(firsts, .95), pct(firsts, .99), pct(all, .5), pct(all, .95), pct(all, .99))
	}
	report("direct", reps, dconns-dbase)

	w := newWorld(t)
	h := startHost(t, w.srv)
	hurl := "kv://session@localhost"
	_ = hurl
	hbase := 0
	_ = hbase
	rreps, rconns := swarm(t, "relay", kids, ops, w.url, h.sock, h, true)
	report("relay", rreps, rconns-w.base)
	if rconns-w.base > 20 || rconns-w.base >= dconns-dbase {
		t.Fatalf("the host held %d connections for %d children; direct held %d", rconns-w.base, kids, dconns-dbase)
	}
	refused, tried := 0, 0
	for _, r := range rreps {
		for what, ok := range r.Refused {
			tried++
			if ok {
				refused++
			} else {
				t.Errorf("%s: %s was not refused", r.App, what)
			}
		}
	}
	t.Logf("hostile acts refused: %d of %d", refused, tried)
}

// A process the host did not start is not served: it cannot name itself an app.
func TestStrangerRefused(t *testing.T) {
	w := newWorld(t)
	h := startHost(t, w.srv)
	conn := link.Dial(h.sock)
	t.Cleanup(func() { _ = conn.Close() })
	cl := NewClient(conn)
	t.Cleanup(cl.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := cl.Once(ctx, w.root.Prefix()+"once:app0:x", time.Minute); err == nil {
		t.Fatal("a process the host did not start was answered")
	}
}

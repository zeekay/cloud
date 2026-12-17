package egress_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"hanzo.ai/cloud/internal/egress"
	"hanzo.ai/cloud/internal/session"
	wire "hanzo.ai/cloud/sdk/egress"
)

// The memory and latency tests run the host, a child and an upstream as three
// processes: the test binary is the host, and re-executes itself as the other two.

func TestMain(m *testing.M) {
	switch os.Getenv("EGRESS_ROLE") {
	case "upstream":
		upstreamMain()
		return
	case "child":
		if os.Getenv("EGRESS_LAT") != "" {
			latencyMain()
			return
		}
		childMain()
		return
	}
	os.Exit(m.Run())
}

func upstreamMain() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Println(ln.Addr())
	chunk := make([]byte, 32<<10)
	http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
		for ; n > 0; n -= int64(len(chunk)) {
			if _, err := w.Write(chunk[:min(int64(len(chunk)), n)]); err != nil {
				return
			}
		}
	}))
}

// childMain runs `streams` calls at once, each sending and receiving `size` bytes,
// plus `slow` readers that take a little at a time until the others are done.
func childMain() {
	env := func(k string) int64 { n, _ := strconv.ParseInt(os.Getenv(k), 10, 64); return n }
	conn := session.Dial(os.Getenv("EGRESS_SOCK"))
	rt := &wire.Transport{Open: wire.OpenSession(conn)}
	ref := session.Ref(os.Getenv("EGRESS_REF"))
	url := fmt.Sprintf("http://%s/?n=%d", os.Getenv("EGRESS_UP"), env("EGRESS_SIZE"))
	size := env("EGRESS_SIZE")
	do := func() (*http.Response, error) {
		req, _ := http.NewRequestWithContext(session.WithRef(context.Background(), ref), "PUT", url, io.LimitReader(zeros{}, size))
		req.ContentLength = size
		return (&http.Client{Transport: rt}).Do(req)
	}
	for i := int64(0); i < env("EGRESS_SLOW"); i++ {
		go func() {
			resp, err := do()
			if err != nil {
				return
			}
			buf := make([]byte, 1<<10)
			for {
				if _, err := resp.Body.Read(buf); err != nil {
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
	}
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := int64(0); i < env("EGRESS_STREAMS"); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := do()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				bad.Add(1)
				return
			}
			n, err := io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if err != nil || n != size {
				fmt.Fprintln(os.Stderr, "short", n, err)
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		os.Exit(1)
	}
}

type procs struct {
	up    string
	sock  string
	g     *egress.Gate
	ref   session.Ref
	spawn func(extra ...string) *exec.Cmd
}

func startProcs(t testing.TB) *procs {
	t.Helper()
	exe, _ := os.Executable()
	up := exec.Command(exe, "-test.run=NONE")
	up.Env = append(os.Environ(), "EGRESS_ROLE=upstream")
	out, _ := up.StdoutPipe()
	if err := up.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Process.Kill(); up.Wait() })
	addr, _ := bufio.NewReader(out).ReadString('\n')
	addr = strings.TrimSpace(addr)

	dir, _ := os.MkdirTemp("", "eg")
	sock := filepath.Join(dir, "session.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	refs := session.NewRefTable()
	g := &egress.Gate{
		Policy:   egress.Table{"c": {Hosts: []string{addr}, MaxInflight: 4096, MaxTenantInflight: 4096, MaxRequest: 1 << 33, MaxResponse: 1 << 33, MaxDuration: time.Hour}},
		Upstream: &http.Transport{MaxIdleConnsPerHost: 128},
	}
	srv := session.NewServer(session.Config{Identify: func(session.Cred) (string, error) { return "c", nil }, Refs: refs})
	egress.Register(srv, g)
	srv.Handle("noop", func(ctx context.Context, _ session.Peer, open []byte, st *session.Stream) { st.Send(ctx, open) })
	go srv.Serve(ln)
	t.Cleanup(func() { ln.Close(); os.RemoveAll(dir) })
	p := &procs{up: addr, sock: sock, g: g, ref: refs.Issue("c", session.Caller{Org: "acme", User: "u"}, time.Hour)}
	p.spawn = func(extra ...string) *exec.Cmd {
		c := exec.Command(exe, "-test.run=NONE")
		c.Env = append(os.Environ(), "EGRESS_ROLE=child", "EGRESS_SOCK="+sock, "EGRESS_UP="+addr, "EGRESS_REF="+string(p.ref))
		c.Env = append(c.Env, extra...)
		c.Stderr = os.Stderr
		return c
	}
	return p
}

// peakHeap samples the host's heap while f runs, and writes a heap profile at the
// highest point to profDir when it is set. It reports the peak bytes in use.
func peakHeap(f func(), profDir, tag string) (peak uint64) {
	runtime.GC()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		var shot uint64
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak {
				peak = m.HeapInuse
			}
			if profDir != "" && m.HeapInuse > shot+shot/5+(1<<20) {
				shot = m.HeapInuse
				if fh, err := os.Create(filepath.Join(profDir, tag+".heap")); err == nil {
					pprof.Lookup("heap").WriteTo(fh, 0)
					fh.Close()
				}
			}
		}
	}()
	f()
	close(stop)
	<-done
	return peak
}

func rss() uint64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	if runtime.GOOS == "darwin" {
		return uint64(ru.Maxrss)
	}
	return uint64(ru.Maxrss) << 10
}

func runChild(t testing.TB, p *procs, streams, size, slow int) {
	t.Helper()
	c := p.spawn(fmt.Sprintf("EGRESS_STREAMS=%d", streams), fmt.Sprintf("EGRESS_SIZE=%d", size), fmt.Sprintf("EGRESS_SLOW=%d", slow))
	if err := c.Run(); err != nil {
		t.Fatalf("child: %v", err)
	}
}

// Host memory is set by the windows and the streams, not by how much the streams
// carry: ten times the body costs the host no more.
func TestHostMemoryDoesNotGrowWithBodySize(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns processes")
	}
	streams := 32
	if n, _ := strconv.Atoi(os.Getenv("EGRESS_MEM_STREAMS")); n > 0 {
		streams = n
	}
	sizes := []int{1 << 20, 4 << 20, 16 << 20}
	if os.Getenv("EGRESS_MEM_SIZES") != "" {
		sizes = nil
		for _, s := range strings.Split(os.Getenv("EGRESS_MEM_SIZES"), ",") {
			n, _ := strconv.Atoi(s)
			sizes = append(sizes, n<<20)
		}
	}
	prof := os.Getenv("EGRESS_PROF")
	peaks := map[int]uint64{}
	for _, slow := range []int{0, 8} {
		for _, size := range sizes {
			p := startProcs(t)
			peak := peakHeap(func() { runChild(t, p, streams, size, slow) }, prof, fmt.Sprintf("s%d-slow%d-%dMiB", streams, slow, size>>20))
			t.Logf("%d streams (+%d slow) x %d MiB each way: host peak heap %.1f MiB, host max RSS %.1f MiB", streams, slow, size>>20, float64(peak)/(1<<20), float64(rss())/(1<<20))
			if slow == 0 {
				peaks[size] = peak
			}
			// Windows both ways on every stream, plus the pools and the runtime.
			if limit := uint64(streams+slow) * 2 << 20; peak > limit+(64<<20) {
				t.Errorf("host peak %d MiB for %d streams: more than windows explain", peak>>20, streams+slow)
			}
		}
	}
	lo, hi := peaks[sizes[0]], peaks[sizes[len(sizes)-1]]
	if hi > lo*2+(32<<20) {
		t.Errorf("host peak grew from %d MiB to %d MiB as bodies grew %dx", lo>>20, hi>>20, sizes[len(sizes)-1]/sizes[0])
	}
}

// latencyMain times calls from a child process: EGRESS_LAT is noop (one session
// stream to a service that answers at once), egress (an HTTP call through the host)
// or direct (the same call straight to the upstream). It prints p50 p95 p99 in
// microseconds.
func latencyMain() {
	env := func(k string) int { n, _ := strconv.Atoi(os.Getenv(k)); return n }
	conn := session.Dial(os.Getenv("EGRESS_SOCK"))
	ref := session.Ref(os.Getenv("EGRESS_REF"))
	ctx := session.WithRef(context.Background(), ref)
	url := "http://" + os.Getenv("EGRESS_UP") + "/?n=0"
	var call func() error
	switch os.Getenv("EGRESS_LAT") {
	case "noop":
		call = func() error {
			st, err := conn.Open(ctx, "noop", []byte("x"))
			if err != nil {
				return err
			}
			_, err = st.Recv(ctx)
			st.Close()
			return err
		}
	case "egress", "direct":
		var rt http.RoundTripper = &wire.Transport{Open: wire.OpenSession(conn)}
		if os.Getenv("EGRESS_LAT") == "direct" {
			rt = &http.Transport{MaxIdleConnsPerHost: 128}
		}
		c := &http.Client{Transport: rt}
		call = func() error {
			req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
			resp, err := c.Do(req)
			if err != nil {
				return err
			}
			io.Copy(io.Discard, resp.Body)
			return resp.Body.Close()
		}
	}
	conc, n := env("EGRESS_CONC"), env("EGRESS_N")
	for range 200 { // warm: connections, pools
		if err := call(); err != nil {
			panic(err)
		}
	}
	var mu sync.Mutex
	var all []time.Duration
	var wg sync.WaitGroup
	for range conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mine := make([]time.Duration, 0, n/conc)
			for range n / conc {
				t := time.Now()
				if err := call(); err != nil {
					panic(err)
				}
				mine = append(mine, time.Since(t))
			}
			mu.Lock()
			all = append(all, mine...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	q := func(p float64) int64 { return all[int(float64(len(all)-1)*p)].Microseconds() }
	fmt.Printf("%d %d %d\n", q(0.50), q(0.95), q(0.99))
}

func TestLatency(t *testing.T) {
	if os.Getenv("EGRESS_LATENCY") == "" {
		t.Skip("set EGRESS_LATENCY=1")
	}
	exe, _ := os.Executable()
	p := startProcs(t)
	// A service the host answers at once: the cost of the session alone.
	// (registered on the server startProcs made through the gate's Register call)
	for _, conc := range []int{1, 64} {
		for _, kind := range []string{"noop", "direct", "egress"} {
			c := exec.Command(exe, "-test.run=NONE")
			c.Env = append(os.Environ(), "EGRESS_ROLE=child", "EGRESS_SOCK="+p.sock, "EGRESS_UP="+p.up, "EGRESS_REF="+string(p.ref),
				"EGRESS_LAT="+kind, fmt.Sprintf("EGRESS_CONC=%d", conc), "EGRESS_N=20000")
			out, err := c.Output()
			if err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			var a, b, d int
			fmt.Sscan(string(out), &a, &b, &d)
			t.Logf("%-6s x%-2d  p50 %5d us  p95 %5d us  p99 %5d us", kind, conc, a, b, d)
		}
	}
}

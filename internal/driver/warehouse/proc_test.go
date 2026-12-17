package warehouse_test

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
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	wh "hanzo.ai/cloud/internal/driver/warehouse"
	"hanzo.ai/cloud/internal/driver/warehouse/pool"
	link "hanzo.ai/cloud/internal/session"
)

// These tests run a real warehouse server and real child processes (the test binary
// re-executed), each a plugin child of a host that serves the real session socket.
const (
	childEnv = "WH_TEST_CHILD" // the scenario a child runs
	sockEnv  = "WH_TEST_SOCK"
	addrEnv  = "WH_TEST_ADDR"
	refEnv   = "WH_TEST_REF"
	argEnv   = "WH_TEST_ARG"
	nEnv     = "WH_TEST_N"
)

func TestMain(m *testing.M) {
	if sc := os.Getenv(childEnv); sc != "" {
		os.Exit(runChild(sc))
	}
	os.Exit(m.Run())
}

// result is what a child says about what it did.
type result struct {
	Err     string          `json:"err,omitempty"`
	Kind    string          `json:"kind,omitempty"` // forbidden, busy, unknown, unavailable, other
	N       int             `json:"n,omitempty"`
	Types   []string        `json:"types,omitempty"`
	Lat     []time.Duration `json:"lat,omitempty"`
	Took    time.Duration   `json:"took,omitempty"`
	Applied int             `json:"applied,omitempty"`
}

func kind(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, wh.ErrForbidden):
		return "forbidden"
	case errors.Is(err, wh.ErrBusy):
		return "busy"
	case errors.Is(err, wh.ErrUnknown):
		return "unknown"
	case errors.Is(err, wh.ErrUnavailable):
		return "unavailable"
	}
	return "other"
}

func runChild(sc string) int {
	var st wh.Store
	if sc == "direct" {
		st = pool.Open(pool.Config{Addr: os.Getenv(addrEnv), Database: "wt"})
	} else {
		st = wh.NewRemote(link.Dial(os.Getenv(sockEnv)))
	}
	ctx := context.Background()
	if r := os.Getenv(refEnv); r != "" {
		ctx = link.WithRef(ctx, link.Ref(r))
	}
	arg := os.Getenv(argEnv)
	n, _ := strconv.Atoi(os.Getenv(nEnv))
	in := bufio.NewReader(os.Stdin)
	fmt.Println("READY")
	_, _ = in.ReadString('\n')
	var r result
	t0 := time.Now()
	switch sc {
	case "direct", "ping":
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := st.Wait(cctx); err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
		}
		cancel()
		for range n {
			t1 := time.Now()
			if _, err := st.Query(ctx, "SELECT 1 AS one"); err != nil {
				r.Err, r.Kind = err.Error(), kind(err)
				break
			}
			r.Lat = append(r.Lat, time.Since(t1))
		}
	case "insert": // arg is the org column's value; n rows
		rows := make([][]any, n)
		for i := range rows {
			rows[i] = []any{arg, uint64(i), time.Unix(1700000000, 0).UTC(), []string{"a", "b"}}
		}
		got, err := st.Batch(ctx, "INSERT INTO wt.t (org, v, at, tags) VALUES (?, ?, ?, ?)", rows)
		r.N, r.Applied = got, got
		if err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
			var e *wh.Error
			if errors.As(err, &e) {
				r.Applied = e.Applied
			}
		}
	case "slowinsert": // an INSERT that takes about three seconds on the warehouse
		err := st.Exec(ctx, "INSERT INTO wt.t SELECT 'restart', number, now(), [] FROM numbers(60) WHERE sleepEachRow(0.05) = 0 SETTINGS max_block_size = 1, max_threads = 1")
		if err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
		}
	case "q": // arg is a read; N is its row count and Applied its first number
		rows, err := st.Query(ctx, arg)
		if err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
			break
		}
		r.N = len(rows)
		if len(rows) > 0 {
			for _, v := range rows[0] {
				if u, ok := v.(uint64); ok {
					r.Applied = int(u)
				}
			}
		}
	case "purge", "droppart": // the named deletions on wt.p; arg is a condition
		rm, _ := st.(*wh.Remote)
		var err error
		if sc == "purge" {
			err = rm.Purge(ctx, "wt.p", arg)
		} else {
			err = rm.DropPartition(ctx, "wt.p")
		}
		if err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
		}
	case "qall": // a read across every org
		rows, err := st.Query(wh.WithAllOrgs(ctx), arg)
		if err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
			break
		}
		r.N = len(rows)
		for _, v := range rows[0] {
			if u, ok := v.(uint64); ok {
				r.Applied = int(u)
			}
		}
	case "x": // arg is a statement
		if err := st.Exec(ctx, arg); err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
		}
	case "insertp": // n rows into the pilot table for org arg, as one batch
		rows := make([][]any, n)
		for i := range rows {
			rows[i] = []any{arg, uint64(i)}
		}
		got, err := st.Batch(ctx, "INSERT INTO wt.p (org, v) VALUES (?, ?)", rows)
		r.N = got
		if err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
		}
	case "count": // typed read of arg's rows
		rows, err := st.Query(ctx, "SELECT count() AS n, any(at) AS at, any(tags) AS tags FROM wt.t WHERE org = ?", arg)
		if err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
			break
		}
		r.N = int(rows[0]["n"].(uint64))
		_ = rows[0]["at"].(time.Time)
		_ = rows[0]["tags"].([]string)
		r.Types = []string{fmt.Sprintf("%T", rows[0]["n"])}
	case "slow": // a statement that runs about n tenths of a second
		_, err := st.Query(ctx, "SELECT sleepEachRow(0.1) FROM numbers(?)", uint64(n))
		if err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
		}
	case "burst": // n at once, under one request
		var wg sync.WaitGroup
		var mu sync.Mutex
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := st.Query(ctx, "SELECT sleepEachRow(0.1) FROM numbers(15)")
				mu.Lock()
				defer mu.Unlock()
				switch kind(err) {
				case "":
					r.N++
				case "busy":
					r.Applied++
				default:
					r.Err = err.Error()
				}
			}()
		}
		wg.Wait()
	case "cancel": // start a long read, cancel it after 300 ms
		cctx, cancel := context.WithCancel(ctx)
		time.AfterFunc(300*time.Millisecond, cancel)
		_, err := st.Query(cctx, "SELECT sleep(2.9) /*cancelme*/ FROM numbers(1000) SETTINGS max_block_size = 1, max_threads = 1")
		r.Took = time.Since(t0)
		r.Err, r.Kind = fmt.Sprint(err), kind(err)
	case "stream": // read n rows without keeping them; arg "slow" sleeps between
		rs, err := st.Rows(ctx, "SELECT number, toString(number) AS s FROM numbers(?)", uint64(n))
		if err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
			break
		}
		for rs.Next() {
			r.N++
			if arg == "slow" && r.N%1000 == 0 {
				time.Sleep(20 * time.Millisecond)
			}
		}
		if err := rs.Err(); err != nil {
			r.Err, r.Kind = err.Error(), kind(err)
		}
		_ = rs.Close()
	}
	if r.Took == 0 {
		r.Took = time.Since(t0)
	}
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
	_, _ = in.ReadString('\n')
	return 0
}

type kid struct {
	cmd *exec.Cmd
	in  *os.File
	out *bufio.Scanner
	app string
}

// rig is a warehouse server, a host serving the session, and the means to start children.
type rig struct {
	audited    []string
	auditFails bool
	t          *testing.T
	addr       string
	ch         *exec.Cmd
	dir        string
	sock       string
	st         *pool.Local // the admin
	pl         *pool.Local // the restricted user, scoped
	refs       *link.RefTable
	mu         sync.Mutex
	pids       map[int]string
	srv        *wh.Server
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func (r *rig) startServer() {
	t := r.t
	if r.addr == "" {
		r.addr = fmt.Sprintf("127.0.0.1:%d", freePort(t))
	}
	port := strings.Split(r.addr, ":")[1]
	d := filepath.Join(r.dir, "ch")
	for _, s := range []string{"data", "tmp", "uf"} {
		_ = os.MkdirAll(filepath.Join(d, s), 0o755)
	}
	cmd := exec.Command("clickhouse", "server", "--",
		"--path="+filepath.Join(d, "data")+"/", "--tmp_path="+filepath.Join(d, "tmp")+"/", "--user_files_path="+filepath.Join(d, "uf")+"/",
		"--tcp_port="+port, "--http_port="+strconv.Itoa(freePort(t)), "--interserver_http_port="+strconv.Itoa(freePort(t)),
		"--listen_host=127.0.0.1", "--custom_settings_prefixes=SQL_", "--logger.log="+filepath.Join(d, "log"), "--logger.errorlog="+filepath.Join(d, "err"), "--logger.console=0")
	cmd.Dir = d // the server writes its access and config state relative to here
	cmd.Env = append(os.Environ(), "CLICKHOUSE_WATCHDOG_ENABLE=0")
	if err := cmd.Start(); err != nil {
		t.Skipf("no warehouse server: %v", err)
	}
	r.ch = cmd
	// Wait until it answers on the native port, so the pool's first dial is the one.
	for range 1800 {
		if c, err := net.DialTimeout("tcp", r.addr, 200*time.Millisecond); err == nil {
			_ = c.Close()
			time.Sleep(300 * time.Millisecond)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (r *rig) stopServer() {
	if r.ch != nil && r.ch.Process != nil {
		_ = r.ch.Process.Kill()
		_, _ = r.ch.Process.Wait()
		r.ch = nil
	}
}

func newRig(t *testing.T, systems wh.Systems) *rig { return newRigWith(t, systems, false) }

// scopedTables are the tables the rig's server enforces: p can be deleted from by the
// named operations, pagg is reached by no background grant.
var scopedTables = []wh.Table{{DB: "wt", Name: "p", Mutate: true, PartitionOrg: true}, {DB: "wt", Name: "pagg"}}

// newRigWith is newRig, and with scoped the host's statements for children run as a
// restricted user with each statement's scope on it.
func newRigWith(t *testing.T, systems wh.Systems, scoped bool) *rig {
	t.Helper()
	if _, err := exec.LookPath("clickhouse"); err != nil {
		t.Skip("no clickhouse binary")
	}
	dir, err := os.MkdirTemp("", "whp")
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, dir: dir, refs: link.NewRefTable(), pids: map[int]string{}}
	t.Cleanup(func() { r.stopServer(); _ = os.RemoveAll(dir) })
	r.startServer()
	r.st = pool.Open(pool.Config{Addr: r.addr, Database: "wt"})
	t.Cleanup(func() { _ = r.st.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := r.st.Wait(ctx); err != nil {
		b, _ := os.ReadFile(filepath.Join(dir, "ch", "err"))
		t.Fatalf("the warehouse never came up: %v\n%.2000s", err, b)
	}
	r.sock = filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ss := link.NewServer(link.Config{Refs: r.refs, MaxStreams: 1024, Identify: func(c link.Cred) (string, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if app, ok := r.pids[c.PID]; ok {
			return app, nil
		}
		return "", errors.New("not a child of this host")
	}})
	var served wh.Store = r.st
	if scoped {
		for _, s := range []string{
			"CREATE USER IF NOT EXISTS pool IDENTIFIED BY 'pw'",
			"GRANT SELECT, INSERT, CREATE TABLE, CREATE VIEW, DROP VIEW, ALTER ADD COLUMN, ALTER DELETE ON wt.* TO pool",
			"GRANT TABLE ENGINE ON MergeTree TO pool",
		} {
			if err := r.st.Exec(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		r.pl = pool.Open(pool.Config{Addr: r.addr, Database: "wt", User: "pool", Password: "pw", AdminUser: "default", Tables: scopedTables})
		t.Cleanup(func() { _ = r.pl.Close() })
		if err := r.pl.Wait(ctx); err != nil {
			t.Fatal(err)
		}
		served = r.pl
	}
	r.srv = wh.New(served, systems).Audit(func(_ context.Context, app string, who link.Caller, sql string) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.auditFails {
			return errors.New("trail down")
		}
		r.audited = append(r.audited, app+" "+who.Org+" "+who.User+" "+sql)
		return nil
	}).Reach(func(string) []string { return []string{"wt.p"} })
	r.srv.Serve(ss)
	go func() { _ = ss.Serve(ln) }()
	if err := r.st.Exec(ctx, "CREATE TABLE IF NOT EXISTS wt.t (org String, v UInt64, at DateTime, tags Array(String)) ENGINE = MergeTree ORDER BY (org, v)"); err != nil {
		t.Fatal(err)
	}
	return r
}

// spawn starts a child as app, running scenario sc, with the request reference ref ("" for none).
func (r *rig) spawn(sc, app, ref, arg string, n int) *kid {
	exe, _ := os.Executable()
	cmd := exec.Command(exe, "-test.run=XXX")
	cmd.Env = append(os.Environ(), childEnv+"="+sc, sockEnv+"="+r.sock, addrEnv+"="+r.addr, refEnv+"="+ref, argEnv+"="+arg, nEnv+"="+strconv.Itoa(n))
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	r.mu.Lock()
	r.pids[cmd.Process.Pid] = app
	r.mu.Unlock()
	sc2 := bufio.NewScanner(stdout)
	sc2.Buffer(make([]byte, 1<<20), 1<<20)
	k := &kid{cmd: cmd, in: stdin.(*os.File), out: sc2, app: app}
	r.t.Cleanup(func() { _ = k.in.Close(); _ = k.cmd.Process.Kill(); _ = k.cmd.Wait() })
	if !k.out.Scan() || k.out.Text() != "READY" {
		r.t.Fatalf("child %s did not start: %q", sc, k.out.Text())
	}
	return k
}

func (k *kid) start() { _, _ = k.in.WriteString("go\n") }

func (k *kid) result(t *testing.T) result {
	t.Helper()
	var r result
	if !k.out.Scan() {
		t.Fatalf("a child said nothing: %v", k.out.Err())
	}
	if err := json.Unmarshal(k.out.Bytes(), &r); err != nil {
		t.Fatalf("bad child output %q: %v", k.out.Text(), err)
	}
	return r
}

func (r *rig) run(sc, app, ref, arg string, n int) result {
	k := r.spawn(sc, app, ref, arg, n)
	k.start()
	return k.result(r.t)
}

func (r *rig) ref(org string) string { return r.refFor("app", org) }

func (r *rig) refFor(app, org string) string {
	return string(r.refs.Issue(app, link.Caller{Org: org, User: "u"}, 5*time.Minute))
}

func holds(app string) []string {
	if app == "stranger" {
		return nil
	}
	return []string{wh.SystemGrant}
}

func TestTenantsAndIdentity(t *testing.T) {
	r := newRig(t, holds)
	a, b := r.ref("acme"), r.ref("other")
	if got := r.run("insert", "app", a, "acme", 1000); got.Err != "" || got.N != 1000 {
		t.Fatalf("acme insert: %+v", got)
	}
	if got := r.run("insert", "app", b, "other", 300); got.Err != "" || got.N != 300 {
		t.Fatalf("other insert: %+v", got)
	}
	// Typed values survive the session.
	if got := r.run("count", "app", a, "acme", 0); got.Err != "" || got.N != 1000 || got.Types[0] != "uint64" {
		t.Fatalf("acme count: %+v", got)
	}
	if got := r.run("count", "app", b, "other", 0); got.Err != "" || got.N != 300 {
		t.Fatalf("other count: %+v", got)
	}
	// A reference the host never issued, a reference issued to another app, and an app
	// that holds no grant with no request are all refused.
	if got := r.run("count", "app", "0123456789abcdef0123456789abcdef", "acme", 0); got.Err == "" {
		t.Fatalf("a forged reference was served: %+v", got)
	}
	foreign := string(r.refs.Issue("kms", link.Caller{Org: "acme"}, time.Minute))
	if got := r.run("count", "app", foreign, "acme", 0); got.Err == "" {
		t.Fatalf("another app's reference was served: %+v", got)
	}
	if got := r.run("count", "stranger", "", "acme", 0); got.Kind != "forbidden" {
		t.Fatalf("an app with no grant and no request was served: %+v", got)
	}
	if got := r.run("count", "app", "", "acme", 0); got.Err != "" {
		t.Fatalf("background work under the app's grant was refused: %+v", got)
	}
	// A process the host did not start is nobody.
	conn := link.Dial(r.sock)
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := wh.NewRemote(conn).Query(ctx, "SELECT 1"); err == nil {
		t.Fatal("a process the host did not start was served")
	}
}

// One org that fills its share is refused more; another org is not slowed by it.
func TestOrgShareIsBounded(t *testing.T) {
	r := newRig(t, holds)
	big := r.spawn("burst", "app", r.ref("acme"), "", 40)
	big.start()
	time.Sleep(400 * time.Millisecond)
	t0 := time.Now()
	other := r.run("ping", "app", r.ref("other"), "", 1)
	took := time.Since(t0)
	if other.Err != "" {
		t.Fatalf("another org was refused while acme was busy: %+v", other)
	}
	got := big.result(t)
	t.Logf("acme: %d served, %d refused busy; another org's call took %v", got.N, got.Applied, took)
	if got.Applied == 0 || got.Err != "" {
		t.Fatalf("40 at once under one org were all admitted or failed: %+v", got)
	}
}

// Cancelling a call ends the statement on the warehouse.
func TestCancelReachesTheServer(t *testing.T) {
	r := newRig(t, holds)
	k := r.spawn("cancel", "app", r.ref("acme"), "", 0)
	k.start()
	got := k.result(t)
	if got.Err == "" || got.Took > 5*time.Second {
		t.Fatalf("cancel did not return promptly: %+v", got)
	}
	ctx := context.Background()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rows, err := r.st.Query(ctx, "SELECT count() AS n FROM system.processes WHERE query LIKE '%cancelme%' AND query NOT LIKE '%system.processes%'")
		if err != nil {
			t.Fatal(err)
		}
		if rows[0]["n"].(uint64) == 0 {
			t.Logf("cancelled in the child after %v; no statement left on the warehouse", got.Took)
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the statement still runs on the warehouse after the child cancelled")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func peakHeap(during func()) uint64 {
	var peak uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak {
				peak = m.HeapAlloc
			}
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	during()
	close(stop)
	<-done
	return peak
}

// The host holds one message of a result however long it is: its heap does not grow
// with the rows, and a slow reader slows only itself.
func TestResultsStreamInFlatMemory(t *testing.T) {
	r := newRig(t, holds)
	run := func(n int) (uint64, result) {
		runtime.GC()
		var got result
		p := peakHeap(func() { got = r.run("stream", "app", r.ref("acme"), "", n) })
		return p, got
	}
	small, g1 := run(100_000)
	big, g2 := run(5_000_000)
	t.Logf("host heap peak: %d rows %.1f MiB; %d rows %.1f MiB", g1.N, float64(small)/(1<<20), g2.N, float64(big)/(1<<20))
	if g1.N != 100_000 || g2.N != 5_000_000 || g1.Err != "" || g2.Err != "" {
		t.Fatalf("results: %+v %+v", g1, g2)
	}
	if big > small+32<<20 {
		t.Fatalf("the host's heap grew with the result: %d -> %d", small, big)
	}
	// A reader that stops reading stops the read, and nobody else waits for it.
	slow := r.spawn("stream", "app", r.ref("acme"), "slow", 400_000)
	slow.start()
	time.Sleep(300 * time.Millisecond)
	t0 := time.Now()
	if got := r.run("ping", "app", r.ref("other"), "", 20); got.Err != "" {
		t.Fatalf("a quick caller failed beside a slow reader: %+v", got)
	}
	t.Logf("20 calls beside a slow reader took %v", time.Since(t0))
	_ = slow.result(t)
}

// A warehouse that dies mid-statement fails the statement; a write's outcome is then
// not known; and the host serves again once the warehouse is back.
func TestServerRestart(t *testing.T) {
	r := newRig(t, holds)
	q := r.spawn("stream", "app", r.ref("acme"), "slow", 3_000_000)
	q.start()
	time.Sleep(500 * time.Millisecond)
	ins := r.spawn("slowinsert", "app", r.ref("acme"), "", 0)
	ins.start()
	time.Sleep(700 * time.Millisecond)
	r.stopServer()
	qr := q.result(t)
	ir := ins.result(t)
	if qr.Err == "" {
		t.Fatalf("a read survived its server dying: %+v", qr)
	}
	t.Logf("read after the server died: %s", qr.Err)
	t.Logf("insert after the server died: kind=%s applied=%d", ir.Kind, ir.Applied)
	if ir.Err == "" {
		t.Fatalf("a write was confirmed by a dead server: %+v", ir)
	}
	if ir.Kind != "unknown" {
		t.Fatalf("a write cut off mid-statement must report that its outcome is not known: %+v", ir)
	}
	r.startServer()
	deadline := time.Now().Add(90 * time.Second)
	for {
		if got := r.run("count", "app", r.ref("acme"), "acme", 0); got.Err == "" {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("the host never served again: %+v", got)
		}
		time.Sleep(time.Second)
	}
}

func pct(d []time.Duration, p float64) time.Duration {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[min(int(float64(len(d))*p), len(d)-1)]
}

// connections is how many native connections the warehouse holds now.
func (r *rig) connections() int {
	rows, err := r.st.Query(context.Background(), "SELECT value FROM system.metrics WHERE metric = 'TCPConnection'")
	if err != nil || len(rows) == 0 {
		r.t.Fatalf("connections: %v", err)
	}
	return int(rows[0]["value"].(int64))
}

// TestProcesses compares 60 children each holding a connection of their own with 60
// children on the host's session.
func TestProcesses(t *testing.T) {
	const kids, ops = 60, 100
	r := newRig(t, holds)
	run := func(sc string) (int, []time.Duration, []time.Duration) {
		var ks []*kid
		for i := range kids {
			ks = append(ks, r.spawn(sc, "app"+strconv.Itoa(i), r.refFor("app"+strconv.Itoa(i), "org"+strconv.Itoa(i)), "", ops))
		}
		time.Sleep(300 * time.Millisecond)
		base := r.connections()
		for _, k := range ks {
			k.start()
		}
		var lat, first []time.Duration
		maxc := base
		for _, k := range ks {
			got := k.result(t)
			if got.Err != "" {
				t.Fatalf("%s: %+v", sc, got)
			}
			lat = append(lat, got.Lat[1:]...)
			first = append(first, got.Lat[0])
			if c := r.connections(); c > maxc {
				maxc = c
			}
		}
		for _, k := range ks {
			_ = k.in.Close()
			_ = k.cmd.Wait()
		}
		return maxc, first, lat
	}
	dc, df, dl := run("direct")
	hc, hf, hl := run("ping")
	t.Logf("direct: %d warehouse connections; first call p50 %v p99 %v; call p50 %v p95 %v p99 %v", dc, pct(df, .5), pct(df, .99), pct(dl, .5), pct(dl, .95), pct(dl, .99))
	t.Logf("host:   %d warehouse connections; first call p50 %v p99 %v; call p50 %v p95 %v p99 %v", hc, pct(hf, .5), pct(hf, .99), pct(hl, .5), pct(hl, .95), pct(hl, .99))
	if hc >= dc || hc > poolBound {
		t.Fatalf("the host held %d connections for %d children (direct %d)", hc, kids, dc)
	}
}

// poolBound is the most connections the host's pool may hold, plus its own probes.
const poolBound = 40

// TestHeapLevelsOff streams results of growing length and reports the host's heap peak
// for each: it must level off, not climb with the rows.
func TestHeapLevelsOff(t *testing.T) {
	if testing.Short() {
		t.Skip("streams 50M rows")
	}
	r := newRig(t, holds)
	r.srv.MaxResult = 1 << 40
	var peaks []uint64
	for _, n := range []int{100_000, 1_000_000, 5_000_000, 20_000_000, 50_000_000} {
		runtime.GC()
		var got result
		p := peakHeap(func() { got = r.run("stream", "app", r.ref("acme"), "", n) })
		t.Logf("%10d rows: host heap peak %6.1f MiB  (%v)", got.N, float64(p)/(1<<20), got.Took.Round(time.Millisecond))
		if got.N != n || got.Err != "" {
			t.Fatalf("%d rows: %+v", n, got)
		}
		peaks = append(peaks, p)
	}
	if peaks[len(peaks)-1] > peaks[2]+32<<20 {
		t.Fatalf("the heap kept climbing: %v", peaks)
	}
}

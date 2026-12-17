// Package egress is the host side of a plugin's outbound HTTP. A plugin writes
// each request onto one stream of its session ([hanzo.ai/cloud/sdk/egress]); the
// Gate here decides it, makes the call over pooled connections that outlive the
// request, and records it.
//
// # Who is asking
//
// Two facts, from two places, and neither is a field the child writes. WHICH CHILD
// is the session's: [Gate.Serve] is handed the app the host's own record of the
// process names. WHICH TENANT AND USER is the verified request that child is
// serving: the session resolves the reference the child opened the stream with
// (session.WithRef) to the caller the host issued it for, and a stream with no
// reference, an unknown one, or another app's is refused before it reaches here.
// A call with no caller is refused, so there is no call that is anonymous and none
// that names an org of its own choosing.
//
// # What decides a call
//
// The child's [Rule] names the hosts it may reach, and a host not on it is refused:
// there is no rule that admits every host. The one other way in is a destination a
// customer owns, which the host admits only when [Grants] confirms the tenant's own
// connector names that host and method. The address check follows: the upstream's
// dialer judges the IP the socket is about to connect to, after resolution, so a
// name that is allowed and answers with a private or metadata address is refused at
// the connect, which is what makes DNS rebinding fail. The call's authority is the
// URL's: a Host that disagrees is refused. The host follows no redirects; each hop
// is a new request from the child, judged afresh. CONNECT is refused, and an
// upgrade is admitted only for a protocol the rule lists, under the same byte, time
// and in-flight bounds as any call.
//
// # Credentials
//
// A rule may name a credential the host adds, resolved for the verified tenant and
// the app, used only over HTTPS, cached under tenant, app and reference together
// and dropped by [Gate.Revoke].
//
// # What it keeps
//
// Metrics and the audit chain through [Recorder]. See [Call] for what a record
// holds and, as to the point, what it never does.
package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hanzo.ai/outbound"

	"hanzo.ai/cloud/internal/session"
	wire "hanzo.ai/cloud/sdk/egress"
	"hanzo.ai/cloud/sdk/principal"
)

// Secrets resolves a credential for a tenant and an app by reference. The host's
// secret store answers it under that tenant's own authority, so one tenant's
// reference never reads another's.
type Secrets func(ctx context.Context, org, app, ref string) ([]byte, error)

// Grants answers whether a tenant's own configuration permits app to call method on
// host: the exact destination a customer connected, such as the mail endpoint they
// entered. The host backs it with the IAM grants that already govern the connector.
type Grants interface {
	Destination(ctx context.Context, org, app, host, method string) bool
}

// Gate serves the egress streams of every child.
type Gate struct {
	// Policy says what each child may do. Required.
	Policy Policy
	// Grants admits tenant-owned destinations. Nil admits none.
	Grants Grants
	// Upstream makes the calls. Nil means [Upstream], the pooled transport that
	// refuses non-public addresses. A test may substitute one.
	Upstream http.RoundTripper
	// Secrets resolves Rule.Inject. Nil refuses any call that needs one.
	Secrets Secrets
	// Record receives every finished call. Nil records nothing.
	Record Recorder
	// MaxInflight bounds calls in flight across every child (default 4096).
	MaxInflight int
	// CredentialTTL is how long a resolved credential is reused (default 15s); a
	// rotation or revocation is seen by the next call after it, or at once through
	// [Gate.Revoke].
	CredentialTTL time.Duration

	mu     sync.Mutex
	total  int
	child  map[string]int
	tenant map[string]int
	keys   map[credKey]cached
	active map[uint64]*keyed
	seq    uint64
}

type credKey struct{ org, app, ref string }

type cached struct {
	value   string
	expires time.Time
}

type keyed struct {
	credKey
	cancel context.CancelFunc
}

const (
	defaultTotal      = 4096
	defaultTenantRate = 16
	defaultCredTTL    = 15 * time.Second
	maxCredentials    = 1024
)

// Upstream is the transport the host calls out with: connections pooled per host
// and kept open between calls from every child, no proxy from the environment, no
// redirects, certificates verified, and a dialer that connects only to public
// addresses.
func Upstream() http.RoundTripper {
	t := outbound.Client(outbound.Options{}).Transport.(*http.Transport)
	t.MaxIdleConnsPerHost = 32
	t.MaxIdleConns = 512
	t.IdleConnTimeout = 90 * time.Second
	return t
}

// Serve answers the one request on st for child, then ends what it sends. It
// returns when the exchange is over. base ends when the child's stream is reset or
// its connection is gone, and the upstream call with it.
func (g *Gate) Serve(base context.Context, child string, who session.Caller, known bool, st wire.Stream) {
	defer st.CloseWrite()
	start := time.Now()
	call := Call{Child: child}
	br := bufio.NewReaderSize(st, 8<<10)
	h, err := wire.ReadRequest(br)
	if err != nil {
		call.Outcome, call.Reason, call.Elapsed = "malformed", "head", time.Since(start)
		g.record(call)
		return
	}
	call.Method = h.Method

	refuse := func(reason string, f string, a ...any) {
		call.Outcome, call.Reason, call.Elapsed = "refused", reason, time.Since(start)
		_ = wire.WriteResponse(st, &wire.Response{Flags: wire.FlagRefused, Message: fmt.Sprintf(f, a...)})
		g.record(call)
	}

	rule, ok := g.Policy.Rule(child)
	if !ok {
		refuse("policy", "no egress policy for %s", child)
		return
	}
	if !known || who.Org == "" {
		refuse("identity", "the call is not made for a request this child is serving")
		return
	}
	call.Org, call.User = who.Org, who.User
	if h.Method == http.MethodConnect || h.Method == http.MethodTrace || h.Method == "" {
		refuse("method", "method %s is not carried", h.Method)
		return
	}
	u, err := url.Parse(h.URL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" {
		refuse("url", "request address is not an http or https URL")
		return
	}
	if h.Host != "" && !strings.EqualFold(h.Host, u.Host) {
		refuse("authority", "the Host header names a different authority than the address")
		return
	}
	call.Host = strings.ToLower(u.Host)
	permitted := rule.Permits(u)
	if !permitted && rule.Tenant && h.Flags&wire.FlagTenant != 0 && g.Grants != nil &&
		g.Grants.Destination(base, who.Org, child, strings.ToLower(u.Hostname()), h.Method) {
		permitted, call.Tenant = true, true
	}
	if !permitted {
		refuse("host", "host %s is not permitted for %s", call.Host, child)
		return
	}
	upgrade := h.Flags&wire.FlagUpgrade != 0
	proto := ""
	if upgrade {
		for _, p := range h.Header {
			if http.CanonicalHeaderKey(p.Name) == "Upgrade" {
				proto = strings.ToLower(strings.TrimSpace(p.Value))
			}
		}
		if proto == "" || !rule.upgrades(proto) {
			refuse("upgrade", "upgrade to %q is not permitted", proto)
			return
		}
	}
	release, why := g.acquire(child, who.Org, rule)
	if why != "" {
		refuse("busy", "too many calls in flight (%s)", why)
		return
	}
	defer release()

	timeout := rule.duration()
	if h.Timeout > 0 {
		timeout = min(timeout, time.Duration(h.Timeout)*time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(base, timeout)
	defer cancel()

	secret, header := "", ""
	if in, ok := rule.injection(u); ok {
		if u.Scheme != "https" {
			refuse("scheme", "a credential is sent only over https")
			return
		}
		ref, err := expand(in.Secret, who.Org)
		if err != nil {
			refuse("credential", "credential reference is not valid for this tenant")
			return
		}
		if secret, err = g.credential(ctx, who.Org, child, ref); err != nil {
			refuse("credential", "credential for %s is unavailable", call.Host)
			return
		}
		secret, header, call.Keyed = in.Prefix+secret, in.Header, true
		defer g.track(credKey{who.Org, child, ref}, cancel)()
	}

	var reused atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused.Store(i.Reused) }})
	var in counter
	req, err := http.NewRequestWithContext(ctx, h.Method, u.String(), nil)
	if err != nil {
		refuse("url", "request is malformed")
		return
	}
	for _, p := range h.Header {
		switch http.CanonicalHeaderKey(p.Name) {
		case "Host", "Content-Length", "Transfer-Encoding", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer":
			continue
		case "Connection", "Upgrade":
			if !upgrade {
				continue
			}
		}
		if header != "" && strings.EqualFold(p.Name, header) {
			continue
		}
		req.Header.Add(p.Name, p.Value)
	}
	if header != "" {
		req.Header.Set(header, secret)
	}
	switch {
	case upgrade:
		req.Body, req.ContentLength = nil, 0
	case h.ContentLength == 0:
		req.Body, req.ContentLength = http.NoBody, 0
		go g.leave(br, wire.NewChunkReader(br), cancel, true)
	default:
		req.ContentLength = h.ContentLength
		body := in.wrap(&capped{r: wire.NewChunkReader(br), left: rule.request(), what: "request"})
		req.Body = &watched{Reader: body, after: func() { go g.leave(br, nil, cancel, false) }}
	}

	rt := g.Upstream
	if rt == nil {
		rt = defaultUpstream
	}
	resp, err := rt.RoundTrip(req)
	call.Reused = reused.Load()
	call.In = in.n.Load()
	if err != nil {
		call.Outcome, call.Reason = classify(ctx, err)
		call.Elapsed = time.Since(start)
		_ = wire.WriteResponse(st, &wire.Response{Flags: wire.FlagRefused, Message: "upstream: " + call.Reason})
		g.record(call)
		return
	}
	defer resp.Body.Close()
	call.Status = resp.StatusCode

	head := &wire.Response{Status: resp.StatusCode, ContentLength: resp.ContentLength}
	for name, vs := range resp.Header {
		for _, v := range vs {
			head.Header = append(head.Header, wire.Pair{Name: name, Value: v})
		}
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		rwc, ok := resp.Body.(io.ReadWriteCloser)
		if !upgrade || !ok || !strings.EqualFold(resp.Header.Get("Upgrade"), proto) {
			call.Outcome, call.Reason, call.Elapsed = "refused", "upgrade", time.Since(start)
			_ = wire.WriteResponse(st, &wire.Response{Flags: wire.FlagRefused, Message: "upstream switched to a protocol that was not asked for"})
			g.record(call)
			return
		}
		head.Flags |= wire.FlagUpgrade
		if err := wire.WriteResponse(st, head); err != nil {
			return
		}
		stop := time.AfterFunc(timeout, func() { _ = rwc.Close() })
		defer context.AfterFunc(ctx, func() { _ = rwc.Close() })()
		call.In, call.Out, err = g.pipe(br, st, rwc, rule.request(), rule.response())
		stop.Stop()
		call.Outcome, call.Elapsed = "ok", time.Since(start)
		if err != nil {
			call.Outcome, call.Reason = classify(ctx, err)
		}
		g.record(call)
		return
	}
	if err := wire.WriteResponse(st, head); err != nil {
		call.Outcome, call.Reason, call.Elapsed = "canceled", "caller", time.Since(start)
		g.record(call)
		return
	}
	var out counter
	sk := &sink{w: st}
	cw := wire.NewChunkWriter(sk)
	cw.Fill = resp.ContentLength >= wire.ChunkSize
	_, rerr := cw.ReadFrom(out.wrap(&capped{r: resp.Body, left: rule.response(), what: "response"}))
	call.Out = out.n.Load()
	call.Elapsed = time.Since(start)
	switch {
	case rerr == nil:
		call.Outcome = "ok"
	case sk.err != nil:
		call.Outcome, call.Reason = "canceled", "caller"
	default:
		call.Outcome, call.Reason = classify(ctx, rerr)
		rerr = errors.New(reasons[call.Reason])
	}
	if call.Outcome != "canceled" {
		_ = cw.End(rerr)
	}
	g.record(call)
}

func (g *Gate) record(c Call) {
	if g.Record != nil {
		g.Record.Record(context.Background(), c)
	}
}

// expand fills a credential reference with the verified org, refusing one that
// could reach outside its own path.
func expand(ref, org string) (string, error) {
	if !strings.Contains(ref, "{org}") {
		return ref, nil
	}
	if org == "" || principal.OrgHasUnsafeRune(org) || strings.ContainsAny(org, "/@.") {
		return "", errors.New("unsafe org")
	}
	return strings.ReplaceAll(ref, "{org}", org), nil
}

var defaultUpstream = Upstream()

// acquire takes the in-flight slots a call needs, at once or not at all: one of the
// host's, one of the child's and one of the child's tenant's. A refusal names which
// bound was reached.
func (g *Gate) acquire(child, org string, r Rule) (release func(), reached string) {
	tk := child + "\x00" + org
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.child == nil {
		g.child, g.tenant = map[string]int{}, map[string]int{}
	}
	switch {
	case g.total >= cmpOr(g.MaxInflight, defaultTotal):
		return nil, "host"
	case g.child[child] >= r.inflight():
		return nil, "app"
	case g.tenant[tk] >= r.tenantInflight():
		return nil, "tenant"
	}
	g.total++
	g.child[child]++
	g.tenant[tk]++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.total--
		if g.child[child]--; g.child[child] <= 0 {
			delete(g.child, child)
		}
		if g.tenant[tk]--; g.tenant[tk] <= 0 {
			delete(g.tenant, tk)
		}
	}, ""
}

func cmpOr(v, d int) int {
	if v > 0 {
		return v
	}
	return d
}

// credential resolves ref for org and app through Secrets, reusing the answer for
// CredentialTTL. The cache is keyed by all three, so a tenant never reads another's.
func (g *Gate) credential(ctx context.Context, org, app, ref string) (string, error) {
	k := credKey{org, app, ref}
	ttl := g.CredentialTTL
	if ttl <= 0 {
		ttl = defaultCredTTL
	}
	g.mu.Lock()
	if c, ok := g.keys[k]; ok && time.Now().Before(c.expires) {
		g.mu.Unlock()
		return c.value, nil
	}
	g.mu.Unlock()
	if g.Secrets == nil {
		return "", errors.New("no secret store")
	}
	b, err := g.Secrets(ctx, org, app, ref)
	if err != nil || len(b) == 0 {
		return "", errors.New("secret unavailable")
	}
	v := strings.TrimSpace(string(b))
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.keys == nil {
		g.keys = map[credKey]cached{}
	}
	if len(g.keys) >= maxCredentials {
		now := time.Now()
		for k, c := range g.keys {
			if now.After(c.expires) {
				delete(g.keys, k)
			}
		}
		for k := range g.keys {
			if len(g.keys) < maxCredentials {
				break
			}
			delete(g.keys, k)
		}
	}
	g.keys[k] = cached{v, time.Now().Add(ttl)}
	return v, nil
}

// track registers a call that holds a credential, so Revoke can end it.
func (g *Gate) track(k credKey, cancel context.CancelFunc) (done func()) {
	g.mu.Lock()
	if g.active == nil {
		g.active = map[uint64]*keyed{}
	}
	g.seq++
	id := g.seq
	g.active[id] = &keyed{k, cancel}
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		delete(g.active, id)
		g.mu.Unlock()
	}
}

// Revoke drops the credential (org, app, ref) from the cache and ends every call in
// flight that holds it, so a credential that was rotated or withdrawn is not used
// again, not even by a stream that is already open. An empty field matches all.
func (g *Gate) Revoke(org, app, ref string) {
	match := func(k credKey) bool {
		return (org == "" || k.org == org) && (app == "" || k.app == app) && (ref == "" || k.ref == ref)
	}
	var stop []context.CancelFunc
	g.mu.Lock()
	for k := range g.keys {
		if match(k) {
			delete(g.keys, k)
		}
	}
	for _, a := range g.active {
		if match(a.credKey) {
			stop = append(stop, a.cancel)
		}
	}
	g.mu.Unlock()
	for _, c := range stop {
		c()
	}
}

// leave waits for the child to go. The child keeps its side of the stream open
// until it has read the whole response, so the stream ending first means the
// caller has abandoned the call and the upstream work is wasted.
func (g *Gate) leave(br *bufio.Reader, drain io.Reader, cancel context.CancelFunc, first bool) {
	if first && drain != nil {
		_, _ = io.Copy(io.Discard, drain)
	}
	_, _ = io.Copy(io.Discard, br)
	cancel()
}

var errTooLarge = errors.New("egress: body too large")

// pipe joins the child's stream and an upgraded upstream connection, each way raw,
// until both are done, and returns the bytes that went up and down. Each direction
// is bounded like a body: past its limit the connection is closed.
func (g *Gate) pipe(br *bufio.Reader, st wire.Stream, up io.ReadWriteCloser, maxIn, maxOut int64) (in, out int64, err error) {
	type res struct {
		n   int64
		err error
	}
	done := make(chan res, 1)
	go func() {
		n, err := copyBounded(up, br, maxIn)
		_ = up.Close()
		done <- res{n, err}
	}()
	out, oerr := copyBounded(st, up, maxOut)
	_ = st.CloseWrite()
	_ = up.Close()
	r := <-done
	switch {
	case errors.Is(r.err, errTooLarge):
		oerr = r.err
	case errors.Is(oerr, errTooLarge):
	case oerr == nil:
		oerr = r.err
	default:
		// Either side closing its end is how a connection normally finishes.
		oerr = nil
	}
	return r.n, out, oerr
}

// copyBounded copies at most limit bytes and fails if the source has more.
func copyBounded(dst io.Writer, src io.Reader, limit int64) (int64, error) {
	n, err := io.Copy(dst, io.LimitReader(src, limit+1))
	if n > limit {
		return limit, errTooLarge
	}
	return n, err
}

// sink remembers whether a write failed, which is the caller having left: a read
// error from the upstream and a write error to the child come out of the same
// copy and mean different things.
type sink struct {
	w   io.Writer
	err error
}

func (s *sink) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if err != nil {
		s.err = err
	}
	return n, err
}

// classify names how a call failed from a closed set, so a record never holds the
// error text, which can carry an address or a URL.
func classify(ctx context.Context, err error) (outcome, reason string) {
	switch {
	case errors.Is(err, outbound.ErrRefused):
		return "refused", "address"
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "timeout", "deadline"
	case errors.Is(ctx.Err(), context.Canceled):
		return "canceled", "caller"
	case strings.Contains(err.Error(), "too large"):
		return "error", "toolarge"
	default:
		return "error", "upstream"
	}
}

// reasons is what a child is told of a failure, by class.
var reasons = map[string]string{
	"deadline": "deadline exceeded",
	"caller":   "canceled",
	"toolarge": "body too large",
	"upstream": "upstream failed",
}

// counter counts the bytes read through it.
type counter struct{ n atomic.Int64 }

type counting struct {
	r io.Reader
	c *counter
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.c.n.Add(int64(n))
	return n, err
}

func (c *counter) wrap(r io.Reader) *counting { return &counting{r: r, c: c} }

// capped fails a read past left bytes instead of truncating, so a body over its
// limit is an error and never a short answer that looks complete.
type capped struct {
	r    io.Reader
	left int64
	what string
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, fmt.Errorf("egress: %s body too large", c.what)
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	if int64(n) > c.left {
		n, c.left = int(c.left), -1
		return n, fmt.Errorf("egress: %s body too large", c.what)
	}
	c.left -= int64(n)
	return n, err
}

// watched is a request body that runs after once it ends.
type watched struct {
	io.Reader
	after func()
	once  sync.Once
}

func (w *watched) Close() error { return nil }

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.Reader.Read(p)
	if err != nil {
		w.once.Do(w.after)
	}
	return n, err
}

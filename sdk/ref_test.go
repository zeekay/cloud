package cloud

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/manifest"
	"zap-proto.io/zip"
)

// refRig is the host's reference middleware in front of a handler that stands for a
// child: it records the reference the request arrives with and resolves it the way the
// host's session would.
type refRig struct {
	app   *zip.App
	refs  *session.RefTable
	owner string
	path  string
	key   *rsa.PrivateKey
	mu    sync.Mutex
	seen  map[string]session.Ref // request id -> reference the child received
}

func newRefRig(t *testing.T) *refRig {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	v := newIdentityValidator(testIssuer, jwksServer(t, &key.PublicKey).URL, 0)
	r := &refRig{refs: session.NewRefTable(), key: key, seen: map[string]session.Ref{}}
	for _, a := range manifest.Apps {
		if len(a.Prefixes) > 0 && !strings.Contains(a.Prefixes[0], ":") {
			r.owner, r.path = a.Name, a.Prefixes[0]
			break
		}
	}
	if r.owner == "" || manifest.OwnerOf(r.path) != r.owner {
		t.Fatal("no routed app in the manifest")
	}
	gate, issue := IssueRefs(context.Background(), v, r.refs)
	r.app = zip.New(zip.Config{})
	r.app.Use(gate)
	r.app.Use(issue)
	r.app.Raw(http.MethodGet, r.path, func(c *zip.Ctx) error {
		r.mu.Lock()
		r.seen[c.Header("X-Probe")] = session.Ref(c.Header(HeaderRef))
		r.mu.Unlock()
		return c.JSON(http.StatusOK, "ok")
	})
	return r
}

func (r *refRig) token(t *testing.T, owner string, exp time.Time) string {
	t.Helper()
	return signWith(t, r.key, tokenClaims("hanzo-console", owner, owner+"@x.io", false, exp))
}

// do sends one request and returns the reference the child received.
func (r *refRig) do(t *testing.T, id, token string, mutate func(*http.Request)) session.Ref {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, r.path, nil)
	req.Header.Set("X-Probe", id)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if mutate != nil {
		mutate(req)
	}
	if _, err := r.app.Test(req, zip.TestConfig{Timeout: 30 * time.Second, FailOnTimeout: true}); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[id]
}

func TestAClientCannotSupplyItsOwnReference(t *testing.T) {
	r := newRefRig(t)
	forged := r.refs.Issue(r.owner, session.Caller{Org: "victim"}, time.Minute)
	setForged := func(q *http.Request) { q.Header.Set(HeaderRef, string(forged)) }
	if got := r.do(t, "anon", "", setForged); got != "" {
		t.Fatalf("anonymous request carried a reference %q", got)
	}
	tok := r.token(t, "acme", time.Now().Add(time.Hour))
	got := r.do(t, "authed", tok, setForged)
	if got == "" || got == forged {
		t.Fatalf("reference %q: the client's own survived or none was issued", got)
	}
}

func TestAReferenceNamesTheTokensOrgNotTheRequestsClaim(t *testing.T) {
	rig := newRefRig(t)
	var who session.Caller
	rig.app.Raw(http.MethodGet, rig.path+"/who", func(c *zip.Ctx) error {
		who, _ = rig.refs.Resolve(rig.owner, session.Ref(c.Header(HeaderRef)))
		return c.JSON(http.StatusOK, "ok")
	})
	req := httptest.NewRequest(http.MethodGet, rig.path+"/who", nil)
	req.Header.Set("Authorization", "Bearer "+rig.token(t, "acme", time.Now().Add(time.Hour)))
	req.Header.Set("X-Org-Id", "beta")
	if _, err := rig.app.Test(req, zip.TestConfig{Timeout: 30 * time.Second, FailOnTimeout: true}); err != nil {
		t.Fatal(err)
	}
	if who.Org != "acme" {
		t.Fatalf("reference resolved to org %q, want acme", who.Org)
	}
}

func TestAnExpiredOrForeignTokenGetsNoReference(t *testing.T) {
	r := newRefRig(t)
	if got := r.do(t, "old", r.token(t, "acme", time.Now().Add(-time.Hour)), nil); got != "" {
		t.Fatalf("expired token got reference %q", got)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	bad := signWith(t, other, tokenClaims("hanzo-console", "acme", "a@x.io", false, time.Now().Add(time.Hour)))
	if got := r.do(t, "foreign", bad, nil); got != "" {
		t.Fatalf("token signed by another key got reference %q", got)
	}
}

func TestAReferenceDiesWithItsRequestAndBelongsToItsApp(t *testing.T) {
	r := newRefRig(t)
	var inside bool
	var ref session.Ref
	r.app.Raw(http.MethodGet, r.path+"/live", func(c *zip.Ctx) error {
		ref = session.Ref(c.Header(HeaderRef))
		_, inside = r.refs.Resolve(r.owner, ref)
		if _, other := r.refs.Resolve(r.owner+"-other", ref); other {
			t.Error("a reference resolved for an app it was not issued to")
		}
		return c.JSON(http.StatusOK, "ok")
	})
	req := httptest.NewRequest(http.MethodGet, r.path+"/live", nil)
	req.Header.Set("Authorization", "Bearer "+r.token(t, "acme", time.Now().Add(time.Hour)))
	if _, err := r.app.Test(req, zip.TestConfig{Timeout: 30 * time.Second, FailOnTimeout: true}); err != nil {
		t.Fatal(err)
	}
	if !inside {
		t.Fatal("reference did not resolve during its request")
	}
	if _, ok := r.refs.Resolve(r.owner, ref); ok {
		t.Fatal("reference still resolves after its request ended")
	}
}

func TestTwoOrgsInterleavedEachKeepTheirOwn(t *testing.T) {
	r := newRefRig(t)
	var mu sync.Mutex
	bad := ""
	r.app.Raw(http.MethodGet, r.path+"/mix", func(c *zip.Ctx) error {
		who, ok := r.refs.Resolve(r.owner, session.Ref(c.Header(HeaderRef)))
		if want := c.Header("X-Probe"); !ok || who.Org != want {
			mu.Lock()
			bad = fmt.Sprintf("probe %s resolved to %q (%v)", want, who.Org, ok)
			mu.Unlock()
		}
		time.Sleep(time.Millisecond)
		return c.JSON(http.StatusOK, "ok")
	})
	toks := map[string]string{"acme": r.token(t, "acme", time.Now().Add(time.Hour)), "beta": r.token(t, "beta", time.Now().Add(time.Hour))}
	var wg sync.WaitGroup
	for i := range 60 {
		org := "acme"
		if i%2 == 1 {
			org = "beta"
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, r.path+"/mix", nil)
			req.Header.Set("Authorization", "Bearer "+toks[org])
			req.Header.Set("X-Probe", org)
			if _, err := r.app.Test(req, zip.TestConfig{Timeout: 30 * time.Second, FailOnTimeout: true}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if bad != "" {
		t.Fatal(bad)
	}
}

// BenchmarkReferenceIssue measures a credentialed request through the host chain with and
// without the reference middleware.
func BenchmarkReferenceIssue(b *testing.B) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	v := newIdentityValidator(testIssuer, jwksServer(&testing.T{}, &key.PublicKey).URL, 0)
	tok := signWith(&testing.T{}, key, tokenClaims("hanzo-console", "acme", "a@x.io", false, time.Now().Add(time.Hour)))
	var path string
	for _, a := range manifest.Apps {
		if len(a.Prefixes) > 0 && !strings.Contains(a.Prefixes[0], ":") {
			path = a.Prefixes[0]
			break
		}
	}
	run := func(b *testing.B, use func(*zip.App)) {
		app := zip.New(zip.Config{})
		use(app)
		app.Raw(http.MethodGet, path, func(c *zip.Ctx) error { return c.JSON(http.StatusOK, "ok") })
		b.ReportAllocs()
		for b.Loop() {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			if _, err := app.Test(req, zip.TestConfig{Timeout: 30 * time.Second}); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.Run("identity-only", func(b *testing.B) { run(b, func(a *zip.App) { a.Use(SanitizeIdentity(v)) }) })
	b.Run("identity+reference", func(b *testing.B) {
		gate, issue := IssueRefs(context.Background(), v, session.NewRefTable())
		run(b, func(a *zip.App) { a.Use(gate); a.Use(issue) })
	})
}

func TestAChildTakesTheReferenceOffTheHeaderOntoTheContext(t *testing.T) {
	t.Setenv("ZIP_ADDR", "unix:///x")
	app := zip.New(zip.Config{})
	app.Use(ReceiveRef())
	var got session.Ref
	var left string
	app.Raw(http.MethodGet, "/p", func(c *zip.Ctx) error {
		got = session.RefOf(c.Context())
		left = c.Header(HeaderRef)
		return c.JSON(http.StatusOK, "ok")
	})
	req := httptest.NewRequest(http.MethodGet, "/p", nil)
	req.Header.Set(HeaderRef, "abc")
	if _, err := app.Test(req, zip.TestConfig{Timeout: 30 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if got != "abc" || left != "" {
		t.Fatalf("context ref %q, header left %q", got, left)
	}
	if session.RefOf(session.Detach(session.WithRef(t.Context(), "abc"))) != "" {
		t.Fatal("a detached context kept the request's reference")
	}
}

func TestForgetEndsAnAppsReferences(t *testing.T) {
	tb := session.NewRefTable()
	a := tb.Issue("a", session.Caller{Org: "x"}, time.Minute)
	b := tb.Issue("b", session.Caller{Org: "x"}, time.Minute)
	tb.Forget("a")
	if _, ok := tb.Resolve("a", a); ok {
		t.Fatal("a's reference survived Forget")
	}
	if _, ok := tb.Resolve("b", b); !ok {
		t.Fatal("b's reference was forgotten")
	}
}
// callerOf sends one request for a person of the given owner and returns the Caller the
// host's reference table holds for it.
func (r *refRig) callerOf(t *testing.T, owner string, isAdmin bool, mutate func(*http.Request)) session.Caller {
	t.Helper()
	var who session.Caller
	r.app.Raw(http.MethodGet, r.path+"/super", func(c *zip.Ctx) error {
		who, _ = r.refs.Resolve(r.owner, session.Ref(c.Header(HeaderRef)))
		return c.JSON(http.StatusOK, "ok")
	})
	tok := signWith(t, r.key, tokenClaims("hanzo-console", owner, owner+"@x.io", isAdmin, time.Now().Add(time.Hour)))
	req := httptest.NewRequest(http.MethodGet, r.path+"/super", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if mutate != nil {
		mutate(req)
	}
	if _, err := r.app.Test(req, zip.TestConfig{Timeout: 30 * time.Second, FailOnTimeout: true}); err != nil {
		t.Fatal(err)
	}
	return who
}

func TestOnlyASuperAdminActingAsItselfGetsSuper(t *testing.T) {
	rig := newRefRig(t)
	if who := rig.callerOf(t, "admin", true, nil); who.Org != "admin" || !who.Super {
		t.Fatalf("a SuperAdmin acting as itself resolved to %+v, want org admin and Super", who)
	}
}

func TestAnOrgAdminIsNotSuper(t *testing.T) {
	rig := newRefRig(t)
	if who := rig.callerOf(t, "acme", true, nil); who.Org != "acme" || who.Super {
		t.Fatalf("an admin of org acme resolved to %+v, want org acme and not Super", who)
	}
}

func TestASuperAdminActingAsAnotherOrgIsThatOrgAndNotSuper(t *testing.T) {
	rig := newRefRig(t)
	who := rig.callerOf(t, "admin", true, func(r *http.Request) { r.Header.Set("X-Org-Id", "acme") })
	if who.Org != "acme" || who.Super {
		t.Fatalf("a SuperAdmin acting as acme resolved to %+v, want org acme and not Super", who)
	}
}

func TestAClientCannotStateItIsSuper(t *testing.T) {
	rig := newRefRig(t)
	who := rig.callerOf(t, "acme", false, func(r *http.Request) {
		r.Header.Set("X-User-IsAdmin", "true")
		r.Header.Set("X-User-Owner", "admin")
		r.Header.Set("X-Org-Id", "admin")
	})
	if who.Super || who.Org == "admin" {
		t.Fatalf("a member of acme that wrote the admin headers resolved to %+v", who)
	}
}

func TestAMachineTokenIsNeverSuper(t *testing.T) {
	rig := newRefRig(t)
	c := tokenClaims("hanzo-console", "admin", "svc@x.io", true, time.Now().Add(time.Hour))
	c.Type = "application"
	var who session.Caller
	rig.app.Raw(http.MethodGet, rig.path+"/machine", func(z *zip.Ctx) error {
		who, _ = rig.refs.Resolve(rig.owner, session.Ref(z.Header(HeaderRef)))
		return z.JSON(http.StatusOK, "ok")
	})
	req := httptest.NewRequest(http.MethodGet, rig.path+"/machine", nil)
	req.Header.Set("Authorization", "Bearer "+signWith(t, rig.key, c))
	if _, err := rig.app.Test(req, zip.TestConfig{Timeout: 30 * time.Second, FailOnTimeout: true}); err != nil {
		t.Fatal(err)
	}
	if who.Super {
		t.Fatalf("a machine token of the admin org resolved to %+v", who)
	}
}

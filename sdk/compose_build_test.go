package cloud_test

// THE GATE THAT WAS MISSING. Nothing in this repo called zip's [zip.App.Build]
// from a test, so "this program does not compose" was a fact only a production
// startup could discover — and for a subsystem whose surface no test drove, not
// even then. Three subsystems shipped a middleware client that could never run:
// auditlog and catalog declared middleware on a group whose subtree held no
// routes (their ops are declared on the App with the whole path, so the routes
// are siblings of that group, not children), and zen installed a Claim on "/v1"
// it had no grant for. The first two turned every test in their own packages
// into a panic out of app.Test; the third failed UseAll outright.
//
// Build is the whole check. zip refuses a program whose middleware wraps nothing
// (walk.go's inert-middleware rule), whose addresses collide, or whose MCP tools
// are claimed twice — and it refuses it BEFORE anything listens. Calling it here
// moves every one of those from a startup panic to a red test.
//
// BOTH ROUTERS, because a subsystem is mounted through two and they are not the
// same. Production goes through UseAll, which hands each Mount a *scope* bound
// to its declared prefixes; a scope rewrites a middleware-carrying Group into an
// app-wide, path-gated Use, so it can HIDE a client that a bare *zip.App refuses.
// A package's own tests usually mount on the bare app. A subsystem is correct
// only when it composes both ways, so both are asserted.

import (
	"net/http"
	"testing"

	"hanzo.ai/cloud/apps/auditlog"
	"hanzo.ai/cloud/apps/catalog"
	"hanzo.ai/cloud/apps/commerce"
	cloud "hanzo.ai/cloud/sdk"
	"zap-proto.io/zip"
)

// composed is every subsystem whose program this test builds the way the binary
// does: a Use plugin on its own definition, a Root plugin on the app.
var composed = []struct {
	name     string
	use      cloud.UseFunc
	root     func(*zip.App, cloud.Deps) error
	prefixes []string
}{
	{"audit", auditlog.Use, nil, nil},
	{"catalog", catalog.Use, nil, nil},
	// commerce was NOT here, and that is the whole reason a duplicate route
	// reached production. It declared GET /v1/commerce/org itself while the
	// embedded commerce module declares /org under the same prefix, and zip
	// refuses to compose two declarations of one address. Because this plugin
	// is LAZY, the panic did not land at boot: the binary served every other
	// route while /v1/commerce/* was dead, so every balance read answered 502
	// and a funded account rendered $0.00 with nothing anywhere saying why.
	// A subsystem that is not in this list is a subsystem whose program only
	// production checks.
	{"commerce", nil, commerce.Use, nil},
}

// TestSubsystemComposesThroughMountAll is the PRODUCTION path: UseAll hands
// the Mount a scope bound to its grant. A subsystem that installs middleware
// outside that grant fails here, at the mount, exactly as the binary would —
// which is what zen did, silently, for as long as its grant read the routing
// table instead of its own spec.
func TestSubsystemComposesThroughMountAll(t *testing.T) {
	t.Setenv("CLOUD_DATA_DIR", t.TempDir())
	for _, c := range composed {
		t.Run(c.name, func(t *testing.T) {
			app := newApp()
			err := cloud.UseAll(app,
				[]cloud.Plugin{{Name: c.name, Use: c.use, Root: c.root, Prefixes: c.prefixes}},
				&cloud.Config{Enable: []string{c.name}},
				cloud.Deps{})
			if err != nil {
				t.Fatalf("UseAll(%s): %v", c.name, err)
			}
			if err := app.Build(); err != nil {
				t.Fatalf("Build after mounting %s: %v", c.name, err)
			}
		})
	}
}

// TestSubsystemComposesOnABareApp is the path a package's OWN tests take, and
// the one a scope cannot paper over: a bare *zip.App applies zip's rules to the
// subsystem's program exactly as written. auditlog and catalog were both red
// here — every test in those packages panicked out of app.Test, because Test
// calls prepare, which builds.
func TestSubsystemComposesOnABareApp(t *testing.T) {
	t.Setenv("CLOUD_DATA_DIR", t.TempDir())
	for _, c := range composed {
		t.Run(c.name, func(t *testing.T) {
			app := newApp()
			mount := c.use
			if c.root != nil {
				mount = func(_ cloud.Router, deps cloud.Deps) error { return c.root(app, deps) }
			}
			if err := mount(app, cloud.Deps{}); err != nil {
				t.Fatalf("Use(%s): %v", c.name, err)
			}
			if err := app.Build(); err != nil {
				t.Fatalf("Build after mounting %s on a bare app: %v", c.name, err)
			}
		})
	}
}

// TestMiddlewareOverAnEmptySubtreeIsRefused pins the RULE the three fixes obey,
// against the framework rather than against our memory of it. Without this, a
// future zip that stopped refusing the shape would let the client rot back in and
// every test above would still be green — the subsystems would compose, and the
// middleware would once again never run.
//
// The shape is the exact one that shipped: a group carrying middleware at a
// prefix, and the route registered at that same path on the APP, so it is the
// group's SIBLING and not its child.
func TestMiddlewareOverAnEmptySubtreeIsRefused(t *testing.T) {
	app := newApp()
	app.Group("/v1/thing", func(c *zip.Ctx) error { return c.Continue() })
	app.Raw(http.MethodGet, "/v1/thing", pong)

	if err := app.Build(); err == nil {
		t.Fatal("Build accepted middleware over an empty subtree — the client this " +
			"file exists to catch would run nowhere and nothing would say so")
	}
}

// TestUseIsTheVerbThatComposesBothWays is the positive control for the fix the
// three subsystems took: Use says "wrap what this app serves" and needs no
// second copy of the subtree, so it is correct on a bare app (root middleware is
// live by construction) and correct through a scope (which gates it to the
// grant). The route keeps its exact path — the reason a group with an empty leaf
// was not the answer, since joining "/v1/thing" with "" yields "/v1/thing/" and
// that is what would ship in OpenAPI and the SDK.
func TestUseIsTheVerbThatComposesBothWays(t *testing.T) {
	app := newApp()
	ran := false
	app.Use(zip.H(func(c *zip.Ctx) error { ran = true; return c.Continue() }))
	app.Raw(http.MethodGet, "/v1/thing", pong)

	if err := app.Build(); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got := get(t, app, "/v1/thing"); got != 200 {
		t.Fatalf("GET /v1/thing = %d, want 200", got)
	}
	if !ran {
		t.Error("the middleware did not run — composing is not the same as running, " +
			"and this test asserts the second")
	}
	for _, r := range app.Declaration().Routes {
		if r.Pattern == "/v1/thing/" {
			t.Errorf("route pattern drifted to %q — the published path must stay /v1/thing", r.Pattern)
		}
	}
}

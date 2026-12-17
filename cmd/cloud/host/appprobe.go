package host

import (
	"context"
	"net/http"
	"os"
	"sync"

	"hanzo.ai/cloud/openapi"
	"hanzo.ai/cloud/sdk/readiness"
	"zap-proto.io/zip"
)

// appProbePath answers one app's state from the host's own plugin table.
const appProbePath = openapi.CapabilitiesPath + "/:app"

// The states an app can be reported in. Only running and idle are 200: they are
// the two ways an app can serve its next request. Every other state is 503, so a
// monitor that reads the status code cannot mistake an app that will not serve,
// or one this host cannot vouch for, for a healthy one.
const (
	stateRunning  = "running"  // a child is up
	stateIdle     = "idle"     // stopped, its executable is present: the next request starts it
	stateFailed   = "failed"   // the last start failed, or the app degraded itself
	stateDisabled = "disabled" // deliberately unloaded
	stateMissing  = "missing"  // no executable to start
	stateRemote   = "remote"   // served by an instance this host did not start and does not dial
)

// Reasons beyond openapi's closed vocabulary.
const (
	reasonMissing    = "missing"
	reasonUnverified = "unverified"
)

type appProbeIn struct {
	App string `path:"app"`
}

// appProbeOut is one app's state. Reason is a closed code, present only when the
// state is not a 200 one.
type appProbeOut struct {
	App    string `json:"app"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// StatusCode is 200 for the two states that can serve and 503 for the rest.
func (o *appProbeOut) StatusCode() int {
	if o.State == stateRunning || o.State == stateIdle {
		return http.StatusOK
	}
	return http.StatusServiceUnavailable
}

type launchKey struct {
	app  *zip.App
	name string
}

// launches records, per host and app, how mount resolved the child, so the probe
// reads it from memory rather than touching the disk or the lock file.
var launches sync.Map // launchKey -> string: stateIdle, stateMissing or stateRemote

// recordLaunch classifies p once, when the app is mounted. A child given by path
// must exist as a regular executable file; an embedded binary or a pinned
// release is present by construction; an address means another instance serves.
func recordLaunch(app *zip.App, p zip.Plugin) {
	state := stateIdle
	switch {
	case p.Addr != "":
		state = stateRemote
	case len(p.Bin) > 0 || p.URL != "":
	default:
		if fi, err := os.Stat(p.Path); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			state = stateMissing
		}
	}
	launches.Store(launchKey{app, p.Name}, state)
}

// probeApp mounts GET /v1/platform/capabilities/:app: the state of one app, read
// from the host's plugin table and the launch record. It never starts, retries,
// dials or changes anything, so a monitor can poll it at any rate; an app that
// failed recovers when a real request starts it again.
//
// It reports whether the app can be started or is running, which is not proof
// that it works end to end. Behaviour is checked by a separate, scheduled check.
func probeApp(app *zip.App) {
	app.Get(appProbePath, func(_ context.Context, in *appProbeIn) (*appProbeOut, error) {
		out := &appProbeOut{App: in.App}
		var st *zip.Status
		for _, s := range app.Plugins() {
			if s.Name == in.App {
				st = &s
				break
			}
		}
		if st == nil {
			return nil, zip.Errorf(http.StatusNotFound, "no such app")
		}
		launch, _ := launches.Load(launchKey{app, in.App})
		switch {
		case st.Disabled:
			out.State, out.Reason = stateDisabled, openapi.ReasonNotConfigured
		case readiness.Degradations()[in.App] != "":
			out.State, out.Reason = stateFailed, openapi.FailureReason(readiness.Degradations()[in.App])
		case st.Running:
			out.State = stateRunning
		case st.Error != "":
			out.State, out.Reason = stateFailed, openapi.FailureReason(st.Error)
		case st.Source == "remote" || launch == stateRemote:
			out.State, out.Reason = stateRemote, reasonUnverified
		case launch == stateMissing:
			out.State, out.Reason = stateMissing, reasonMissing
		default:
			out.State = stateIdle
		}
		return out, nil
	}, zip.WithStatus(http.StatusOK, http.StatusServiceUnavailable),
		zip.WithSummary("Report one app's state without starting it"))
}


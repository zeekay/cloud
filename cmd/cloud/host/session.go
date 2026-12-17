package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hanzo.ai/cloud/datastore"
	"hanzo.ai/cloud/internal/driver/postgres"
	"hanzo.ai/cloud/internal/driver/relay"
	"hanzo.ai/cloud/internal/driver/warehouse"
	hostpkg "hanzo.ai/cloud/internal/host"
	"hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/manifest"
	"hanzo.ai/cloud/sdk/audit"
	"hanzo.ai/cloud/sdk/coord"
	"zap-proto.io/zip"
)

// childStreams bounds the streams one child holds open on its session. A pooled
// database connection in a child is a stream, so this is its pool sizes summed, not a
// count of server connections (those are bounded by the app's share).
const childStreams = 1024

// childBoot is how long the host waits to recognise a connecting child: it connects to
// open its stores while it boots, and zip records it as running when it is ready.
const childBoot = 2 * time.Minute

// startSession serves the children's session: the one local connection each plugin
// child has to this host, and the services on it. A child is named by the process the
// kernel says is on the socket, matched to the process zip started for it, so it is
// never a claim the child makes. The listener closes with ctx.
func startSession(ctx context.Context, app *zip.App, refs *session.RefTable, co *coord.Coord) error {
	dir := strings.TrimSpace(os.Getenv("ZIP_RUNTIME_DIR"))
	if dir == "" {
		return errors.New("session: no runtime directory")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, session.SocketName)
	_ = os.Remove(path) // a socket file outlives the process that bound it
	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("session: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	srv := session.NewServer(session.Config{
		Refs: refs,
		Identify: func(c session.Cred) (string, error) {
			name, err := childOf(app, c)
			if err != nil {
				app.Logger().Warn("session: connection refused", "pid", c.PID, "err", err)
			}
			return name, err
		},
		// A child opens its stores while it boots, before zip records it as running.
		IdentifyWait: childBoot,
		MaxStreams:   childStreams,
	})
	postgres.Serve(srv, refs)
	warehouse.New(datastore.Store(), manifest.WarehouseSystem).Reach(manifest.WarehouseTables).Audit(auditAll).Serve(srv)
	if b, bus := co.Backing(); b != nil {
		relay.New(b, bus, co.Prefix(), manifest.KVSpaces).Serve(srv)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() { _ = srv.Serve(ln) }()
	return nil
}

// auditAll puts a SuperAdmin's read across every org on the audit trail. The statement
// is kept to what names the tables, not its arguments.
func auditAll(ctx context.Context, app string, who session.Caller, sql string) error {
	if len(sql) > 2000 {
		sql = sql[:2000]
	}
	return hostpkg.AuditAppend(ctx, audit.Record{
		Actor:    audit.Actor{Org: who.Org, Sub: who.User},
		Action:   "warehouse.read.all_orgs",
		Resource: audit.Resource{Type: "warehouse", ID: app},
		Auth:     audit.AuthContext{Method: "session", IsAdmin: who.Super},
		Outcome:  audit.Outcome{Result: "success", Status: 200},
		After:    audit.Redact([]byte(`{"sql":` + strconvQuote(sql) + `}`)),
	})
}

func strconvQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

// startSlack is how far a process's start may be from when zip records starting it: the
// two clocks are read a moment apart, and a process that reuses a dead child's id starts
// long after.
const startSlack = 5 * time.Second

// childOf is the app zip started as the process c. The id must match the one zip holds
// for a running child AND the process must have started when zip says it started that
// child, so a later process that was given a dead child's id is nobody.
func childOf(app *zip.App, c session.Cred) (string, error) {
	for _, s := range app.Plugins() {
		if !s.Running || s.PID != c.PID {
			continue
		}
		if d := c.Start.Sub(s.Since); d < -startSlack || d > startSlack {
			return "", fmt.Errorf("session: process %d did not start when %s was started", c.PID, s.Name)
		}
		return s.Name, nil
	}
	return "", fmt.Errorf("session: process %d is not a child of this host", c.PID)
}

package host

// The audit trail over the plane: how a process that does not hold it appends to
// it and reads it.
//
// ONE STORE. admin holds the deployment's one tamper-evident chain — the one
// GET /v1/admin/audit reads — and is its one writer. In OSS hanzoai/cloud where
// admin is not deployed, the audit plugin holds the trail instead and serves the
// same plane ops. Every other process builds an audit.Remote recorder over
// auditPeer, so a call site keeps its one shape, rec.Append(ctx, audit.Record),
// and the record lands in the chain the operator reads. A failed append is an
// error at that call site, which fails closed on it exactly as it did on a local
// write that failed (AU-5).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"hanzo.ai/cloud/client"
	adminpeer "hanzo.ai/cloud/client/admin"
	cloud "hanzo.ai/cloud/sdk"
	"hanzo.ai/cloud/sdk/audit"
	"hanzo.ai/cloud/sdk/plane"
	"zap-proto.io/zip"
)

// auditPeerTimeout bounds one call to the trail. Every audited write in a process
// that does not hold it waits on this, so it is short; a write whose record did
// not land in time is refused by its caller.
const auditPeerTimeout = 5 * time.Second

// auditPeer is the trail, as every process but the trail holder reaches it.
type auditPeer struct{}

// Plane call seams so unit tests can verify routing and fail-closed invariants
// without spawning child processes.
var (
	auditAppendPeer = func(ctx context.Context, app string, in *client.AuditRecord) (*client.AuditRecord, error) {
		if app == adminpeer.App {
			return adminpeer.AdminAuditAppend(ctx, in)
		}
		return plane.Call[client.AuditRecord, client.AuditRecord](ctx, app, client.AdminAuditAppend, in)
	}
	auditQueryPeer = func(ctx context.Context, app string, in *client.AuditQueryIn) (*client.AuditQueryOut, error) {
		if app == adminpeer.App {
			return adminpeer.AdminAuditQuery(ctx, in)
		}
		return plane.Call[client.AuditQueryIn, client.AuditQueryOut](ctx, app, client.AdminAuditQuery, in)
	}
)

// Append hands one record to the trail holder and answers it sealed. The call is
// DETACHED from the request: a client that hangs up must not take its own record
// out of the trail, and the request behind ctx is recycled once its handler
// returns.
//
// Routing: tries admin first (enterprise/production). Only on plane.ErrNoPeer
// (admin is genuinely not deployed in this fleet, i.e. OSS hanzoai/cloud) does it
// fall back to the OSS audit plugin; if neither admin nor audit is deployed and
// CLOUD_ENV is not mainnet/prod, local single-plugin dev runs degrade cleanly
// instead of 503ing every mutation. Any non-ErrNoPeer failure (outage, timeout,
// disk full) and any mainnet/prod deployment ALWAYS fails closed (AU-5).
func (auditPeer) Append(ctx context.Context, rec audit.Record) (audit.Record, error) {
	call, cancel := context.WithTimeout(zip.Detach(ctx), auditPeerTimeout)
	defer cancel()
	wire := adminpeer.PlaneRecord(rec)
	target := adminpeer.App
	out, err := auditAppendPeer(call, adminpeer.App, wire)
	if errors.Is(err, cloud.ErrNoPeer) {
		target = auditApp
		out, err = auditAppendPeer(call, auditApp, wire)
		if errors.Is(err, cloud.ErrNoPeer) && !isProdAuditEnv() {
			return rec, nil
		}
	}
	if err != nil {
		return audit.Record{}, fmt.Errorf("audit: %s did not take the record: %w", target, err)
	}
	return adminpeer.TrailRecord(out), nil
}

// AuditAppend records one entry on the trail from a process that does not hold it. It
// answers an error when the trail did not take the record, so a caller that must not
// act unrecorded can refuse.
func AuditAppend(ctx context.Context, rec audit.Record) error {
	_, err := auditPeer{}.Append(ctx, rec)
	return err
}

// Query reads the trail for ONE org. The org rides the CALLER, never the argument
// (client/peer.go): the request is dropped so the tenant this read states is the
// one the call carries, and the reader's own cancellation still stops it. A read
// that names no org is refused here — the fleet-wide read is admin's own.
func (auditPeer) Query(ctx context.Context, f audit.Filter) ([]audit.Record, int, error) {
	org := strings.TrimSpace(f.Org)
	if org == "" {
		return nil, 0, errors.New("audit: a read of the trail from outside " + adminpeer.App + " names its org")
	}
	call, cancel := context.WithTimeout(cloud.For(zip.Detach(ctx), org), auditPeerTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	wire := adminpeer.PlaneFilter(f)
	target := adminpeer.App
	out, err := auditQueryPeer(call, adminpeer.App, wire)
	if errors.Is(err, cloud.ErrNoPeer) {
		target = auditApp
		out, err = auditQueryPeer(call, auditApp, wire)
		if errors.Is(err, cloud.ErrNoPeer) && !isProdAuditEnv() {
			return nil, 0, nil
		}
	}
	if err != nil {
		return nil, 0, fmt.Errorf("audit: read from %s: %w", target, err)
	}
	rows := make([]audit.Record, 0, len(out.Records))
	for i := range out.Records {
		rows = append(rows, adminpeer.TrailRecord(&out.Records[i]))
	}
	return rows, out.Total, nil
}

// exposeAuditPlane publishes the internal audit trail ops on the OSS audit
// plugin's plane socket when admin is not deployed, so sibling plugins append
// into and query the one tamper-evident trail over the plane.
func exposeAuditPlane(r *zip.App, rec *audit.Recorder) {
	if r == nil || rec == nil {
		return
	}
	r.Post("/audit/append", func(ctx context.Context, in *client.AuditRecord) (*client.AuditRecord, error) {
		if in == nil {
			return nil, zip.ErrBadRequest("empty audit record")
		}
		sealed, err := rec.Append(ctx, adminpeer.TrailRecord(in))
		if err != nil {
			return nil, err
		}
		return adminpeer.PlaneRecord(sealed), nil
	}, zip.WithOperationID(client.AdminAuditAppend), zip.WithSummary("Append one record to the deployment's audit trail"))

	r.Post("/audit/query", func(ctx context.Context, in *client.AuditQueryIn) (*client.AuditQueryOut, error) {
		org := strings.TrimSpace(zip.CallerOf(ctx).Org)
		if org == "" {
			return nil, zip.ErrForbidden("audit query requires a caller org")
		}
		if in == nil {
			in = &client.AuditQueryIn{}
		}
		rows, total, err := rec.Query(ctx, adminpeer.TrailFilter(org, in))
		if err != nil {
			return nil, err
		}
		out := &client.AuditQueryOut{
			Records: make([]client.AuditRecord, 0, len(rows)),
			Total:   total,
		}
		for _, row := range rows {
			out.Records = append(out.Records, *adminpeer.PlaneRecord(row))
		}
		return out, nil
	}, zip.WithOperationID(client.AdminAuditQuery), zip.WithSummary("Read the audit trail for the caller's org"))
}

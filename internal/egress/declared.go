package egress

import (
	"context"

	"hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/manifest"
	wire "hanzo.ai/cloud/sdk/egress"
)

// Declared is the policy the manifest states: an app with a row gets its rule, and
// every other child gets none, so a process nobody has declared can reach nothing.
func Declared() Table {
	t := make(Table, len(manifest.Egress))
	for app, row := range manifest.Egress {
		r := Rule{Hosts: row.Hosts, MaxInflight: row.Inflight, Tenant: row.Tenant, Upgrades: row.Upgrades}
		for _, k := range row.Keys {
			r.Inject = append(r.Inject, Inject(k))
		}
		t[app] = r
	}
	return t
}

// Host is the gate a host runs: the manifest's policy, the pooled upstream, KMS for
// credentials, and records to metrics and the audit chain. secrets, grants and
// chain may be nil, which refuses a credentialed call, admits no tenant-owned
// destination and skips the audit. The host issues the children's request tokens
// by the session's request references.
func Host(secrets Secrets, grants Grants, chain Appender) *Gate {
	rec := Records{&Metrics{}}
	if chain != nil {
		rec = append(rec, Audit{Chain: chain, All: true})
	}
	return &Gate{Policy: Declared(), Grants: grants, Secrets: secrets, Record: rec}
}

// Register serves the egress service on the host's session. The child a call is
// made for is the one the session names from the kernel's record of the socket.
func Register(srv *session.Server, g *Gate) {
	srv.Handle(wire.Service, func(ctx context.Context, p session.Peer, open []byte, st *session.Stream) {
		who, known := st.Caller()
		g.Serve(ctx, p.App, who, known, wire.Adapt(st, open))
	})
}

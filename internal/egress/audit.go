package egress

import (
	"context"
	"net/http"

	"hanzo.ai/cloud/sdk/audit"
)

// Appender is what the host's audit chain offers; *audit.Recorder is one.
type Appender interface {
	Append(ctx context.Context, rec audit.Record) (audit.Record, error)
}

// Audit puts every call on the audit chain, attributed to the verified tenant and
// user and the child that made it: allowed, refused, malformed or canceled. All
// false keeps only what the host decided against and the credentials it spent.
type Audit struct {
	Chain Appender
	All   bool
}

// Record implements Recorder.
func (a Audit) Record(ctx context.Context, c Call) {
	if !a.All && c.Outcome == "ok" && !c.Keyed {
		return
	}
	res, status := "success", c.Status
	action := "egress.call"
	reason := ""
	switch c.Outcome {
	case "refused":
		res, status, action, reason = "deny", http.StatusForbidden, "egress.refuse", c.Reason
	case "malformed", "error", "timeout", "canceled":
		res, status, action, reason = "error", cmpStatus(c.Status), "egress."+c.Outcome, c.Reason
	}
	_, _ = a.Chain.Append(ctx, audit.Record{
		Actor:    audit.Actor{Org: c.Org, Sub: c.User, Agent: c.Child},
		Action:   action,
		Resource: audit.Resource{Type: "egress.host", ID: c.Host},
		Auth:     audit.AuthContext{Method: "none"},
		Outcome:  audit.Outcome{Result: res, Status: status, Reason: reason},
		Method:   c.Method,
	})
}

func cmpStatus(s int) int {
	if s != 0 {
		return s
	}
	return http.StatusBadGateway
}

package egress

import (
	"context"
	"time"
)

// Call is the record of one outbound call. It carries no credential, no URL path
// or query and no body: a path can hold a secret (a webhook address), a query
// usually does, and a body is the caller's data. What was called is the host and
// the method; how it went is the status, the bytes each way and the time.
type Call struct {
	Child   string
	Org     string // the verified tenant of the request the child was serving
	User    string // the verified user, when the request had one
	Method  string
	Host    string
	Status  int    // the upstream's, or 0 when no answer was had
	Outcome string // ok, refused, error, canceled, timeout
	Reason  string // why a call was refused or failed, from a closed set
	In      int64  // request body bytes sent upstream
	Out     int64  // response body bytes returned to the child
	Elapsed time.Duration
	Reused  bool // the upstream connection was already open
	Keyed   bool // the host added a credential
	Tenant  bool // the destination was one a tenant owns; metric labels must not use the host
}

// Recorder takes a finished call.
type Recorder interface {
	Record(ctx context.Context, c Call)
}

// Records fans a call out to several recorders.
type Records []Recorder

// Record implements Recorder.
func (rs Records) Record(ctx context.Context, c Call) {
	for _, r := range rs {
		r.Record(ctx, c)
	}
}

package relay

import (
	"context"

	link "hanzo.ai/cloud/internal/session"
)

// Opener opens a stream to one of the host's services; the open message is the
// service's first. *session.Conn is one.
type Opener interface {
	Open(ctx context.Context, service string, open []byte) (*link.Stream, error)
}

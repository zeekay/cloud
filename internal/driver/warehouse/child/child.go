// Package child links a plugin's warehouse to the host: its statements go over the
// process's session with the host, which holds the connections. A process that links
// the real pool (the host, internal/driver/pod) must not link this.
package child

import (
	"context"

	"hanzo.ai/cloud/datastore"
	wh "hanzo.ai/cloud/internal/driver/warehouse"
	link "hanzo.ai/cloud/internal/session"
)

// host opens streams on the process's one session, dialing it on first use.
type host struct{}

func (host) Open(ctx context.Context, service string, open []byte) (*link.Stream, error) {
	c, err := link.Host()
	if err != nil {
		return nil, err
	}
	return c.Open(ctx, service, open)
}

func init() { datastore.Use(wh.NewRemote(host{})) }

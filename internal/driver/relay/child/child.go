// Package child links a plugin's KV and bus to the host: a Coord in a plugin
// process asks its questions over the process's session with the host and holds
// no connection of its own. A process that links the real KV driver (the host,
// internal/driver/pod) must not link this.
package child

import (
	"sync"

	"hanzo.ai/cloud/internal/driver/relay"
	link "hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/sdk/coord"
)

var (
	once   sync.Once
	shared *relay.Client
	failed error
)

// host is this process's one relay client. The URL a Coord names is not read: it
// says only that the deployment shares a KV, and the host holds that connection.
func host() (*relay.Client, error) {
	once.Do(func() {
		conn, err := link.Host()
		if err != nil {
			failed = err
			return
		}
		shared = relay.NewClient(conn)
	})
	return shared, failed
}

func init() {
	coord.Register(coord.Driver{
		Backend: func(string, coord.Periods) (coord.Backend, error) {
			c, err := host()
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		Bus: func(string, string) (coord.Bus, error) {
			c, err := host()
			if err != nil {
				return nil, err
			}
			return c, nil
		},
	})
}

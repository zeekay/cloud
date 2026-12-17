// Package pod links what the pod's host holds: the real connections to the KV, the
// pubsub cluster, the ledger and the object store. The host serves them to its
// plugin children over the session (internal/driver/relay); a plugin links
// internal/driver instead and holds none of them.
package pod

import (
	"hanzo.ai/cloud/datastore"
	"hanzo.ai/cloud/internal/driver/pubsub"
	"hanzo.ai/cloud/internal/driver/warehouse/pool"
	"hanzo.ai/cloud/sdk/coord"

	_ "hanzo.ai/cloud/internal/driver/kv"
	_ "hanzo.ai/cloud/internal/driver/ledger"
	_ "hanzo.ai/cloud/internal/driver/postgres"
	_ "hanzo.ai/cloud/internal/driver/pubsub/stream"
	_ "hanzo.ai/cloud/internal/driver/s3"
)

// The bus rides on the pubsub cluster where CLOUD_PUBSUB_URL names one.
func init() {
	coord.Register(coord.Driver{Bus: pubsub.NewBus})
	datastore.Use(pool.Open(pool.Env()))
}

// Package driver links the production backends, and nothing else: it holds blank
// imports only. Every plugin binary and cmd/cloud imports it, so a process that
// serves has them and a process that does not (a tool, a test of the framework)
// does not carry them. The SDK names an interface for each and ships a local default;
// the driver registers into it.
//
// The KV and the bus a plugin uses are the host's, reached over the session
// (internal/driver/relay): a plugin holds no connection to either. The host links
// internal/driver/pod, the real ones, instead.
//
// The shared backends it links are: the KV that makes counts and the live set hold across pods, the
// pubsub cluster the bus rides on, and the ledger every debit and gate
// is weighed against (sdk/meter bills nothing until it is registered). sdk/coord answers alone, in
// memory, until a driver registers, and refuses KV_URL when none is linked. The stores
// live on their own SQLite in sdk/locus, which links no server: internal/driver/postgres is
// what makes a CLOUD_SQL_DSN mean something, and without it a binary told to use a
// server refuses to open a store (locus.ErrNoServer) and never quietly writes a file.
package driver

import (
	_ "hanzo.ai/cloud/internal/driver/ledger"
	_ "hanzo.ai/cloud/internal/driver/postgres"
	_ "hanzo.ai/cloud/internal/driver/pubsub"
	_ "hanzo.ai/cloud/internal/driver/pubsub/stream"
	_ "hanzo.ai/cloud/internal/driver/relay/child"
	_ "hanzo.ai/cloud/internal/driver/s3"
	_ "hanzo.ai/cloud/internal/driver/warehouse/child"
)

package websearch

// This package's tests run against the deployment's app table and the production
// ledger, the way every plugin binary does.
import (
	_ "hanzo.ai/cloud/internal/driver/pod"
	_ "hanzo.ai/cloud/internal/host"
)

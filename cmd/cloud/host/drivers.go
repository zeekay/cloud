package host

// The host's shared backends and runtime hooks. Linking internal/driver and
// internal/host natively equips the single /cloud binary with all storage,
// SQL/SQLCipher, KV, pubsub, S3, and embedded plugin runtime hooks.
import (
	_ "hanzo.ai/cloud/internal/driver/pod"
	_ "hanzo.ai/cloud/internal/host"
)

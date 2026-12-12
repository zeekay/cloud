package postgres

import "testing"

func TestPluginSubprocessIdleCap(t *testing.T) {
	t.Setenv("ZIP_ADDR", "")
	t.Setenv(MaxIdleEnv, "")
	if isPluginSubprocess() {
		t.Fatal("expected non-plugin process when ZIP_ADDR is empty")
	}
	if got := sharedMaxIdle(); got != defaultSharedMaxIdle {
		t.Fatalf("sharedMaxIdle() = %d, want %d", got, defaultSharedMaxIdle)
	}
	if got := bootstrapMaxIdle(); got != poolIdle {
		t.Fatalf("host bootstrapMaxIdle() = %d, want %d", got, poolIdle)
	}
	if got := sharedIdleTime(); got != sharedIdleFor {
		t.Fatalf("sharedIdleTime() = %v, want %v", got, sharedIdleFor)
	}

	// Host explicit CLOUD_SQL_MAX_IDLE=0 must propagate to both shared and bootstrap pools.
	t.Setenv(MaxIdleEnv, "0")
	if got := sharedMaxIdle(); got != 0 {
		t.Fatalf("host sharedMaxIdle() with CLOUD_SQL_MAX_IDLE=0 = %d, want 0", got)
	}
	if got := bootstrapMaxIdle(); got != 0 {
		t.Fatalf("host bootstrapMaxIdle() with CLOUD_SQL_MAX_IDLE=0 = %d, want 0", got)
	}

	// Plugin subprocess with inherited host CLOUD_SQL_MAX_IDLE=6:
	// - bootstrapMaxIdle() MUST be 0 (s.admin/s.locks never pin idle PG backends across 30+ plugins)
	// - sharedMaxIdle() caps at pluginSharedMaxIdle (1) with 10s idle eviction to avoid fork-per-query churn.
	t.Setenv(MaxIdleEnv, "6")
	t.Setenv("ZIP_ADDR", "/var/lib/cloud/run/plugin.sock")
	if !isPluginSubprocess() {
		t.Fatal("expected plugin subprocess when ZIP_ADDR is set")
	}
	if got := bootstrapMaxIdle(); got != pluginBootstrapMaxIdle {
		t.Fatalf("plugin bootstrapMaxIdle() = %d, want %d", got, pluginBootstrapMaxIdle)
	}
	if got := sharedMaxIdle(); got != pluginSharedMaxIdle {
		t.Fatalf("plugin sharedMaxIdle() = %d, want %d (must clamp inherited CLOUD_SQL_MAX_IDLE)", got, pluginSharedMaxIdle)
	}
	if got := sharedIdleTime(); got != pluginSharedIdleFor {
		t.Fatalf("plugin sharedIdleTime() = %v, want %v", got, pluginSharedIdleFor)
	}

	// Plugin explicit CLOUD_SQL_MAX_IDLE=0 must still be honored.
	t.Setenv(MaxIdleEnv, "0")
	if got := sharedMaxIdle(); got != 0 {
		t.Fatalf("plugin sharedMaxIdle() with CLOUD_SQL_MAX_IDLE=0 = %d, want 0", got)
	}
}

func TestSchemaConnIsValidAlwaysFalse(t *testing.T) {
	sc := &schemaConn{}
	if sc.IsValid() {
		t.Fatal("schemaConn.IsValid() must always return false so database/sql returns physical connections to server.shared immediately even if callers set MaxIdleConns > 0")
	}
}

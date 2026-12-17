package host

import (
	"context"
	"runtime/debug"
	"testing"
)

func TestTuneChildAppliesOnlyToPlugins(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(100))

	t.Setenv("ZIP_ADDR", "")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	tuneChild(ctx)
	if got := debug.SetGCPercent(100); got != 100 {
		t.Fatalf("the host process was retuned to %d", got)
	}

	t.Setenv("ZIP_ADDR", "/run/zip-x.sock")
	tuneChild(ctx)
	if got := debug.SetGCPercent(100); got != childGCPercent {
		t.Fatalf("a plugin runs at GOGC=%d, want %d", got, childGCPercent)
	}

	t.Setenv("CLOUD_CHILD_GOGC", "40")
	tuneChild(ctx)
	if got := debug.SetGCPercent(100); got != 40 {
		t.Fatalf("CLOUD_CHILD_GOGC=40 gave %d", got)
	}
}

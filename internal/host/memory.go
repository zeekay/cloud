package host

import (
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"zap-proto.io/zip"
)

// childGCPercent is the collector's headroom in a plugin process: the heap may
// grow this percent past its live size before the next cycle. A plugin holds
// 5-25MiB live, so a cycle is cheap; the default of 100 would let every one of
// them carry up to twice that as garbage, multiplied by every process in the pod.
const childGCPercent = 25

// childSettle is how often an idle plugin hands its free heap back to the OS.
const childSettle = 15 * time.Second

// childGrowth is the heap growth, in bytes, within one childSettle that counts as
// the process working. Below it the process is idle and releases memory.
const childGrowth = 1 << 20

// tuneChild applies the memory policy of a plugin process. A plugin is one of
// many in a pod and is told apart from the host by the socket address zip hands
// it, so the host binary itself keeps the deployment's settings.
//
// CLOUD_CHILD_GOGC overrides the headroom. Where the deployment pins a GOMEMLIMIT
// it still governs; this adds only the percent and the release of idle memory.
func tuneChild(ctx context.Context) {
	if os.Getenv(zip.AddrEnv) == "" {
		return
	}
	pct := childGCPercent
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("CLOUD_CHILD_GOGC"))); err == nil && v > 0 {
		pct = v
	}
	debug.SetGCPercent(pct)
	go settle(ctx)
}

// settle returns memory to the OS once the process has stopped growing: a plugin
// woken for one request keeps the garbage of its start and of that request until
// the runtime's own scavenger, which paces itself for throughput, gets to it.
func settle(ctx context.Context) {
	t := time.NewTicker(childSettle)
	defer t.Stop()
	var last uint64
	var m runtime.MemStats
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		runtime.ReadMemStats(&m)
		grew := m.TotalAlloc - last
		last = m.TotalAlloc
		if grew < childGrowth {
			debug.FreeOSMemory()
			runtime.ReadMemStats(&m)
			last = m.TotalAlloc
		}
	}
}

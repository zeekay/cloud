package cloud

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// PressureTier classifies storage utilization and growth urgency into the six
// adaptive pressure levels used across S3, Node, Cloud, Factory, and Hanzo OS.
// Warnings at TierWarning (95%) restrict disposable/new allocations without
// disrupting existing production reads and writes.
type PressureTier int32

const (
	TierNormal    PressureTier = iota // 0–85%: normal operation
	TierMonitor                       // 85–90%: background monitoring
	TierElevate                       // 90–95%: defer disposable builds/workloads
	TierWarning                       // 95–97%: warn, refuse new disposable workspaces & allocs
	TierCritical                      // 97–99%: throttle nonessential writes & replica allocs
	TierEmergency                     // 99%+ or reserve/TTE emergency breach
)

func (t PressureTier) String() string {
	switch t {
	case TierNormal:
		return "normal"
	case TierMonitor:
		return "monitor"
	case TierElevate:
		return "elevate"
	case TierWarning:
		return "warning"
	case TierCritical:
		return "critical"
	case TierEmergency:
		return "emergency"
	default:
		return fmt.Sprintf("tier(%d)", int32(t))
	}
}

// StoragePolicy defines adaptive percentage tiers, absolute reserve floors,
// EWMA time-to-exhaustion (TTE) escalation windows, and hysteresis margins.
type StoragePolicy struct {
	MonitorUsedPct        float64
	ElevateUsedPct        float64
	WarnUsedPct           float64
	CriticalUsedPct       float64
	EmergencyUsedPct      float64
	HysteresisPct         float64
	WarnReserveBytes      uint64
	EmergencyReserveBytes uint64
	WarnTTE               time.Duration
	CriticalTTE           time.Duration
	EmergencyTTE          time.Duration
}

// DefaultStoragePolicy returns the canonical adaptive storage pressure policy.
func DefaultStoragePolicy() StoragePolicy {
	return StoragePolicy{
		MonitorUsedPct:        85.0,
		ElevateUsedPct:        90.0,
		WarnUsedPct:           95.0,
		CriticalUsedPct:       97.0,
		EmergencyUsedPct:      99.0,
		HysteresisPct:         2.0,
		WarnReserveBytes:      50 << 30,
		EmergencyReserveBytes: 20 << 30,
		WarnTTE:               2 * time.Hour,
		CriticalTTE:           30 * time.Minute,
		EmergencyTTE:          15 * time.Minute,
	}
}

// GrowthTracker estimates smoothed disk consumption rate (bytes/sec).
type GrowthTracker struct {
	mu          sync.Mutex
	initialized bool
	lastFree    uint64
	lastTime    time.Time
	bytesPerSec float64
}

// Update records freeBytes at now and returns smoothed consumption rate in bytes/sec.
func (g *GrowthTracker) Update(freeBytes uint64, now time.Time) float64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.initialized {
		g.initialized = true
		g.lastFree = freeBytes
		g.lastTime = now
		return g.bytesPerSec
	}
	dt := now.Sub(g.lastTime).Seconds()
	if dt <= 0 {
		return g.bytesPerSec
	}
	const alpha = 0.35
	var sample float64
	if freeBytes < g.lastFree {
		sample = float64(g.lastFree-freeBytes) / dt
	}
	if g.bytesPerSec == 0 {
		g.bytesPerSec = sample
	} else {
		g.bytesPerSec = alpha*sample + (1-alpha)*g.bytesPerSec
		if g.bytesPerSec < 1 {
			g.bytesPerSec = 0
		}
	}
	g.lastFree = freeBytes
	g.lastTime = now
	return g.bytesPerSec
}

// PressureAssessment summarizes storage pressure and scheduling actions.
type PressureAssessment struct {
	Tier              PressureTier
	UsedPercent       float64
	FreePercent       float64
	FreeBytes         uint64
	TotalBytes        uint64
	GrowthBytesPerSec float64
	TTESeconds        float64
	DeferDisposable   bool // tier >= TierElevate (90%+)
	RefuseDisposable  bool // tier >= TierWarning (95%+)
	ThrottleWrites    bool // tier >= TierCritical (97%+)
	EmergencyProtect  bool // tier >= TierEmergency (99%+ or reserve/TTE breach)
	Reason            string
}

func (p StoragePolicy) reservesFor(totalBytes uint64) (warn, emerg uint64) {
	warn, emerg = p.WarnReserveBytes, p.EmergencyReserveBytes
	if totalBytes > 0 && totalBytes <= (256<<30) {
		if capW := totalBytes / 20; warn > capW {
			warn = capW
		}
		if capE := totalBytes / 100; emerg > capE {
			emerg = capE
		}
	}
	return warn, emerg
}

// Evaluate computes PressureAssessment from capacity, growth rate, and prevTier.
func (p StoragePolicy) Evaluate(freeBytes, totalBytes uint64, prevTier PressureTier, tracker *GrowthTracker, now time.Time) PressureAssessment {
	freePct := 100.0
	if totalBytes > 0 {
		freePct = (float64(freeBytes) / float64(totalBytes)) * 100.0
	}
	freePct = max(0.0, min(100.0, freePct))
	usedPct := 100.0 - freePct

	warnRes, emergRes := p.reservesFor(totalBytes)
	rate := 0.0
	if tracker != nil {
		rate = tracker.Update(freeBytes, now)
	}
	tteSecs := math.Inf(1)
	if rate > 0 {
		tteSecs = float64(freeBytes) / rate
	}

	raw := TierNormal
	switch {
	case usedPct >= p.EmergencyUsedPct || (emergRes > 0 && freeBytes < emergRes):
		raw = TierEmergency
	case usedPct >= p.CriticalUsedPct:
		raw = TierCritical
	case usedPct >= p.WarnUsedPct || (warnRes > 0 && freeBytes < warnRes):
		raw = TierWarning
	case usedPct >= p.ElevateUsedPct:
		raw = TierElevate
	case usedPct >= p.MonitorUsedPct:
		raw = TierMonitor
	}

	if rate > 0 && !math.IsInf(tteSecs, 1) {
		tte := time.Duration(tteSecs * float64(time.Second))
		switch {
		case p.EmergencyTTE > 0 && tte <= p.EmergencyTTE && raw < TierEmergency:
			raw = TierEmergency
		case p.CriticalTTE > 0 && tte <= p.CriticalTTE && raw < TierCritical:
			raw = TierCritical
		case p.WarnTTE > 0 && tte <= p.WarnTTE && raw < TierWarning:
			raw = TierWarning
		}
	}

	tier := raw
	if prevTier > raw {
		h := p.HysteresisPct
		emergRec := emergRes + emergRes/20
		warnRec := warnRes + warnRes/20
		t := prevTier
		for t > raw {
			var cleared bool
			switch t {
			case TierEmergency:
				cleared = usedPct < (p.EmergencyUsedPct-h) && (emergRes == 0 || freeBytes >= emergRec)
			case TierCritical:
				cleared = usedPct < (p.CriticalUsedPct - h)
			case TierWarning:
				cleared = usedPct < (p.WarnUsedPct-h) && (warnRes == 0 || freeBytes >= warnRec)
			case TierElevate:
				cleared = usedPct < (p.ElevateUsedPct - h)
			case TierMonitor:
				cleared = usedPct < (p.MonitorUsedPct - h)
			}
			if !cleared {
				break
			}
			t--
		}
		tier = t
	}

	return PressureAssessment{
		Tier:              tier,
		UsedPercent:       usedPct,
		FreePercent:       freePct,
		FreeBytes:         freeBytes,
		TotalBytes:        totalBytes,
		GrowthBytesPerSec: rate,
		TTESeconds:        tteSecs,
		DeferDisposable:   tier >= TierElevate,
		RefuseDisposable:  tier >= TierWarning,
		ThrottleWrites:    tier >= TierCritical,
		EmergencyProtect:  tier >= TierEmergency,
		Reason: fmt.Sprintf("tier=%s used=%.2f%% free=%dMiB",
			tier.String(), usedPct, freeBytes/(1024*1024)),
	}
}

var (
	pathPressureMu    sync.Mutex
	pathPressureState = map[string]struct {
		tier    PressureTier
		tracker *GrowthTracker
	}{}
)

// CheckStoragePressurePath samples filesystem capacity via statfs and evaluates
// DefaultStoragePolicy with per-path hysteresis and EWMA growth tracking.
func CheckStoragePressurePath(path string) (PressureAssessment, error) {
	target := path
	if target == "" {
		target = os.TempDir()
	}
	if _, err := os.Stat(target); err != nil {
		target = filepath.Dir(target)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err != nil {
		return PressureAssessment{}, err
	}
	total := st.Blocks * uint64(st.Bsize)
	free := st.Bavail * uint64(st.Bsize)

	pathPressureMu.Lock()
	defer pathPressureMu.Unlock()
	entry := pathPressureState[target]
	if entry.tracker == nil {
		entry.tracker = &GrowthTracker{}
	}
	assessment := DefaultStoragePolicy().Evaluate(free, total, entry.tier, entry.tracker, time.Now())
	entry.tier = assessment.Tier
	pathPressureState[target] = entry
	return assessment, nil
}

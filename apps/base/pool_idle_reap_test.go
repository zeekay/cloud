package base

import (
	"testing"
	"time"

	cloud "hanzo.ai/cloud/sdk"
	luxlog "github.com/luxfi/log"
)

func TestBasePoolPeriodicIdleSweeperDrainsWithoutTraffic(t *testing.T) {
	p := newPool(t.TempDir(), cloud.Deps{}, luxlog.New("test"))
	p.idleTTL = 40 * time.Millisecond
	t.Cleanup(func() { _ = p.closeAll() })

	_, rel, err := p.acquire("acme")
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	rel()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		n := len(p.m)
		p.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	p.mu.Lock()
	n := len(p.m)
	p.mu.Unlock()
	t.Fatalf("idle Base apps remaining = %d, want 0 after idleTTL elapsed", n)
}

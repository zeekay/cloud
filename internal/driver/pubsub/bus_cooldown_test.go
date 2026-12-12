package pubsub

import (
	"net"
	"testing"
	"time"
)

func TestConnDialFailCooldownPreventsStorm(t *testing.T) {
	// Pick a guaranteed closed local port by binding and immediately closing.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	t.Setenv("CLOUD_PUBSUB_URL", "nats://"+addr)
	origCooldown := dialFailCooldown
	dialFailCooldown = 500 * time.Millisecond
	t.Cleanup(func() {
		dialFailCooldown = origCooldown
		Disconnect()
	})
	Disconnect()

	// First call attempts TCP dial and records failure timestamp.
	if _, err := Conn(); err == nil {
		t.Fatal("expected Conn() to fail against closed port")
	}
	held.mu.Lock()
	firstFail := held.lastFail
	held.mu.Unlock()
	if firstFail.IsZero() {
		t.Fatal("expected lastFail to be recorded after failed dial")
	}

	// Second call within cooldown must return cached 503 without redialing.
	if _, err := Conn(); err == nil {
		t.Fatal("expected cached failure within cooldown")
	}
	held.mu.Lock()
	secondFail := held.lastFail
	held.mu.Unlock()
	if !secondFail.Equal(firstFail) {
		t.Fatalf("lastFail changed within cooldown: %v -> %v (unexpected redial)", firstFail, secondFail)
	}

	// Disconnect clears negative-dial cache immediately.
	Disconnect()
	held.mu.Lock()
	cleared := held.lastFail.IsZero() && held.lastErr == nil
	held.mu.Unlock()
	if !cleared {
		t.Fatal("expected Disconnect() to clear negative-dial cooldown state")
	}
}

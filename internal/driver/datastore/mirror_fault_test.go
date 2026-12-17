// Copyright 2025 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package datastore

import (
	"hanzo.ai/cloud/internal/driver/breaker"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/cloud/sdk/audit"
)

func TestMirrorFaultOutageBoundsFlushesLogsAndRecovers(t *testing.T) {
	var (
		clockMu sync.Mutex
		now     = time.Unix(1_790_000_000, 0)
	)
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	b := breaker.NewBreaker(breaker.BreakerConfig{
		BaseCooldown: 1 * time.Second,
		MaxCooldown:  10 * time.Second,
		JitterRatio:  0,
		LogInterval:  10 * time.Second,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})

	var (
		fail      atomic.Bool
		flushCalls atomic.Int64
		recovered atomic.Int64
	)
	fail.Store(true)

	m := newMirrorWithConfig(nil, "hanzo.audit_log", nil, func(_ context.Context, recs []audit.Record) error {
		flushCalls.Add(1)
		if fail.Load() {
			return errors.New("code: 202, message: Too many simultaneous queries. Maximum: 100")
		}
		recovered.Add(int64(len(recs)))
		return nil
	}, mirrorConfig{
		breaker:    b,
		flushEvery: 5 * time.Millisecond,
		batchMax:   8,
	})

	// Flood 500 audit records across multiple batches during a ClickHouse Code: 202 outage.
	for i := uint64(1); i <= 500; i++ {
		if err := m.Append(context.Background(), audit.Record{Seq: i, Time: time.Now()}); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}
	time.Sleep(100 * time.Millisecond)

	// Breaker tripped after the very first failing batch and short-circuited all subsequent batches.
	if calls := flushCalls.Load(); calls != 1 {
		t.Fatalf("expected exactly 1 failing ClickHouse flush before breaker opened, got %d", calls)
	}

	// Recover ClickHouse and advance past cooldown.
	fail.Store(false)
	advance(2 * time.Second)
	for i := uint64(501); i <= 520; i++ {
		_ = m.Append(context.Background(), audit.Record{Seq: i, Time: time.Now()})
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if rec := recovered.Load(); rec != 20 {
		t.Fatalf("expected all 20 post-recovery records landed, got %d", rec)
	}
}

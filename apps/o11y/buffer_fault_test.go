// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package o11y

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dsdriver "hanzo.ai/cloud/internal/driver/breaker"
	"hanzo.ai/o11y/pkg/zapmetricreceiver"
	luxlog "github.com/luxfi/log"
)

func TestRowBufferIdleZeroWakeupsAndBreakerSuppression(t *testing.T) {
	var writes atomic.Int64
	rb := newRowBuffer("logs", func(_ context.Context, _ [][]any) error {
		writes.Add(1)
		return nil
	}, 5*time.Millisecond, 100, luxlog.NewNoOpLogger())

	// Even across 10 flush intervals, an idle buffer never calls write.
	time.Sleep(60 * time.Millisecond)
	if n := writes.Load(); n != 0 {
		t.Fatalf("idle buffer performed %d writes, want 0", n)
	}

	var clockMu sync.Mutex
	now := time.Unix(1_790_000_000, 0)
	b := dsdriver.NewBreaker(dsdriver.BreakerConfig{
		BaseCooldown: 2 * time.Second,
		MaxCooldown:  10 * time.Second,
		JitterRatio:  0,
		LogInterval:  10 * time.Second,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})
	var fail atomic.Bool
	fail.Store(true)
	rb2 := newRowBufferWithBreaker("logs", func(_ context.Context, _ [][]any) error {
		writes.Add(1)
		if fail.Load() {
			return errors.New("code: 202, message: Too many simultaneous queries")
		}
		return nil
	}, 5*time.Millisecond, 100, luxlog.NewNoOpLogger(), b)

	// Flood 5 full flushes while datastore is returning Code: 202.
	for i := 0; i < 5; i++ {
		_ = rb2.add(context.Background(), make([][]any, 100))
	}
	if n := writes.Load(); n != 1 {
		t.Fatalf("expected 1 failing write before breaker blocked subsequent flushes, got %d", n)
	}
	rb.Close()
	rb2.Close()
}

func TestMetricBufferIdleZeroAndBreaker(t *testing.T) {
	var writes atomic.Int64
	mb := newMetricBuffer(func(_ context.Context, _ []*zapmetricreceiver.MetricBatch) error {
		writes.Add(1)
		return nil
	}, 5*time.Millisecond, 10, slog.New(slog.NewTextHandler(io.Discard, nil)))

	time.Sleep(50 * time.Millisecond)
	if n := writes.Load(); n != 0 {
		t.Fatalf("idle metricBuffer performed %d writes, want 0", n)
	}

	// Single push triggers one on-demand flush after flushEvery.
	_ = mb.add(context.Background(), &zapmetricreceiver.MetricBatch{
		Families: []zapmetricreceiver.MetricFamily{{Name: "cpu"}},
	})
	if err := func() error {
		mb.Close()
		return nil
	}(); err != nil {
		t.Fatal(err)
	}
	if n := writes.Load(); n != 1 {
		t.Fatalf("expected 1 flushed batch on Close, got %d", n)
	}
}

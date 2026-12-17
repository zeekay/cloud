// Package pool is the host's connection pool to the warehouse: the one place a
// warehouse client library is linked.
package pool

import wh "hanzo.ai/cloud/internal/driver/warehouse"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	ds "github.com/hanzo-ds/go"
	"github.com/hanzo-ds/go/lib/driver"
	"github.com/hanzo-ds/go/lib/proto"
	orm "hanzo.ai/orm/datastore"
)

// Config addresses one warehouse; Env reads it from DATASTORE_ADDR, DATASTORE_DB,
// DATASTORE_USER and DATASTORE_PASSWORD.
type Config = orm.Config

// Env is the process environment's warehouse.
func Env() Config { return orm.Env() }

const (
	dialTimeout      = 5 * time.Second
	pingTimeout      = 5 * time.Second
	provisionTimeout = 5 * time.Second
	retryMin         = 2 * time.Second
	retryMax         = 30 * time.Second
	// poolSize bounds the host's connections to the warehouse, whatever the children do.
	poolSize = 32
)

// Local is the host's connection pool to the warehouse. It dials in the background,
// creates the database once when it first connects, and the driver's pool redials on
// its own after that.
type Local struct {
	cfg Config
	log *slog.Logger

	mu     sync.RWMutex
	conn   driver.Conn
	closed bool
	ready  chan struct{}
	stop   chan struct{}
	off    bool
}

var _ wh.Store = (*Local)(nil)

// Open starts connecting and returns at once. An empty address, or a database that is
// not a bare identifier, leaves it never ready.
func Open(cfg Config) *Local {
	l := &Local{cfg: cfg, log: slog.Default(), ready: make(chan struct{}), stop: make(chan struct{})}
	if l.cfg.Database == "" {
		l.cfg.Database = "hanzo"
	}
	if l.cfg.User == "" {
		l.cfg.User = "default"
	}
	switch {
	case strings.TrimSpace(l.cfg.Addr) == "":
		l.off = true
	case !bare(l.cfg.Database):
		l.off = true
		l.log.Error("warehouse disabled: the database is not a bare identifier")
	default:
		go l.connect()
	}
	return l
}

func bare(s string) bool {
	for i, r := range s {
		switch {
		case r == '_', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return s != ""
}

func (l *Local) options(database string) *ds.Options {
	return &ds.Options{
		Addr:         []string{l.cfg.Addr},
		Auth:         ds.Auth{Database: database, Username: l.cfg.User, Password: l.cfg.Password},
		DialTimeout:  dialTimeout,
		MaxOpenConns: poolSize,
		MaxIdleConns: poolSize,
	}
}

// dial opens a connection to database and proves it answers.
func (l *Local) dial(database string) (driver.Conn, error) {
	c, err := ds.Open(l.options(database))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
	defer cancel()
	if err := c.Ping(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// connect dials until it succeeds. The database is created once, here, over a
// connection that does not name it (naming one that is absent fails the dial), and
// then the pool opens on it; the driver's pool redials on its own after that.
func (l *Local) connect() {
	delay := retryMin
	for {
		c, err := l.open()
		if err == nil {
			l.mu.Lock()
			if l.closed {
				l.mu.Unlock()
				_ = c.Close()
				return
			}
			l.conn = c
			l.mu.Unlock()
			close(l.ready)
			return
		}
		l.log.Warn("warehouse connect failed", "retry_in", delay, "err", err)
		select {
		case <-time.After(delay):
		case <-l.stop:
			return
		}
		if delay *= 2; delay > retryMax {
			delay = retryMax
		}
	}
}

func (l *Local) open() (driver.Conn, error) {
	boot, err := l.dial("")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), provisionTimeout)
	err = boot.Exec(ctx, "CREATE DATABASE IF NOT EXISTS "+l.cfg.Database)
	cancel()
	_ = boot.Close()
	if err != nil {
		// The user may not be allowed to create it, and it may already exist.
		l.log.Warn("warehouse: ensure database", "err", err)
	}
	return l.dial(l.cfg.Database)
}

func (l *Local) live() driver.Conn {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return nil
	}
	return l.conn
}

// Close ends connecting and closes the pool.
func (l *Local) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	close(l.stop)
	if c != nil {
		return c.Close()
	}
	return nil
}

func (l *Local) Ready() bool { return l.live() != nil }

func (l *Local) Wait(ctx context.Context) error {
	if l.off {
		return wh.ErrUnavailable
	}
	select {
	case <-l.ready:
		if l.Ready() {
			return nil
		}
		return wh.ErrUnavailable
	case <-l.stop:
		return wh.ErrUnavailable
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *Local) Exec(ctx context.Context, stmt string, args ...any) error {
	c := l.live()
	if c == nil {
		return wh.ErrUnavailable
	}
	return unsure(c.Exec(ctx, stmt, args...))
}

func (l *Local) Query(ctx context.Context, q string, args ...any) ([]map[string]any, error) {
	rs, err := l.Rows(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return wh.Collect(rs)
}

type localRows struct {
	rs    driver.Rows
	cols  []string
	types []reflect.Type
	cur   []any
	err   error
}

func (l *Local) Rows(ctx context.Context, q string, args ...any) (wh.Rows, error) {
	c := l.live()
	if c == nil {
		return nil, wh.ErrUnavailable
	}
	rs, err := c.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	r := &localRows{rs: rs, cols: rs.Columns()}
	for _, t := range rs.ColumnTypes() {
		r.types = append(r.types, t.ScanType())
	}
	return r, nil
}

func (r *localRows) Columns() []string { return r.cols }

func (r *localRows) Next() bool {
	if r.err != nil || !r.rs.Next() {
		return false
	}
	dest := make([]any, len(r.cols))
	for i := range dest {
		dest[i] = reflect.New(r.types[i]).Interface()
	}
	if err := r.rs.Scan(dest...); err != nil {
		r.err = fmt.Errorf("warehouse scan: %w", err)
		return false
	}
	for i := range dest {
		dest[i] = reflect.ValueOf(dest[i]).Elem().Interface()
	}
	r.cur = dest
	return true
}

func (r *localRows) Values() []any { return r.cur }

func (r *localRows) Err() error {
	if r.err != nil {
		return r.err
	}
	return r.rs.Err()
}

func (r *localRows) Close() error { return r.rs.Close() }

// valuesTail finds where an INSERT statement's VALUES list starts.
var valuesTail = regexp.MustCompile(`(?is)\s+VALUES\s*\(.*\)\s*;?\s*$`)

// Batch sends rows as one INSERT: the driver's batch, flushed once, so the warehouse
// confirms them together or none.
func (l *Local) Batch(ctx context.Context, stmt string, rows [][]any) (int, error) {
	c := l.live()
	if c == nil {
		return 0, wh.ErrUnavailable
	}
	loc := valuesTail.FindStringIndex(stmt)
	if loc == nil || !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(stmt)), "INSERT") {
		return 0, errors.New("warehouse: a batch is one INSERT INTO t (cols) VALUES (?, ...)")
	}
	b, err := c.PrepareBatch(ctx, stmt[:loc[0]])
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		if err := b.Append(row...); err != nil {
			_ = b.Abort()
			return 0, err
		}
	}
	if err := b.Send(); err != nil {
		return 0, unsure(err)
	}
	return len(rows), nil
}

// unsure marks a write's failure whose outcome is not known: the warehouse answered
// with its own error (it did not apply the statement), or something broke between
// the send and the answer (it may have).
func unsure(err error) error {
	if err == nil {
		return nil
	}
	var ex *proto.Exception
	if errors.As(err, &ex) {
		return err
	}
	return errors.Join(wh.ErrUnknown, err)
}

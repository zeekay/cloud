// Package pool is the host's connection pool to the warehouse: the one place a
// warehouse client library is linked.
package pool

import wh "hanzo.ai/cloud/internal/driver/warehouse"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	ds "github.com/hanzo-ds/go"
	"github.com/hanzo-ds/go/lib/driver"
	"github.com/hanzo-ds/go/lib/proto"
)

// Config addresses one warehouse.
type Config struct {
	Addr     string // host:port of the native port; empty disables the plane
	Database string // default "hanzo"; a bare identifier
	User     string // default "default"
	Password string
	// AdminUser and AdminPassword are the credential that creates the row policies and
	// constraints; the pool's own user holds no access management. Default: User.
	AdminUser     string
	AdminPassword string
	// Tables are the enrolled tables; nil is warehouse.Enrolled.
	Tables []wh.Table
}

// Env reads the warehouse from DATASTORE_ADDR, DATASTORE_DB, DATASTORE_USER and
// DATASTORE_PASSWORD, and the credential that creates policies from DATASTORE_ADMIN_USER
// and DATASTORE_ADMIN_PASSWORD. Every statement carries its scope as the server
// settings SQL_org and SQL_grant, so the server must allow the SQL_ prefix for custom
// settings (custom_settings_prefixes).
func Env() Config {
	get := func(k, def string) string {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
		return def
	}
	return Config{
		Addr: get("DATASTORE_ADDR", ""), Database: get("DATASTORE_DB", "hanzo"), User: get("DATASTORE_USER", "default"),
		Password:  os.Getenv("DATASTORE_PASSWORD"),
		AdminUser: get("DATASTORE_ADMIN_USER", ""), AdminPassword: os.Getenv("DATASTORE_ADMIN_PASSWORD"),
	}
}

// scoped is ctx with the statement's scope as settings, which the row policies and
// insert constraints of enrolled tables read. The host's own code (no scope on its
// context) reaches every table.
func (l *Local) scoped(ctx context.Context) context.Context {
	grant := ",*,"
	var org string
	if s, ok := wh.ScopeOf(ctx); ok {
		org, grant = s.Org, ","+strings.Join(s.Tables, ",")+","
		if s.All {
			grant = ",*,"
		}
	}
	return ds.Context(ctx, ds.WithSettings(ds.Settings{"SQL_org": ds.CustomSetting{Value: org}, "SQL_grant": ds.CustomSetting{Value: grant}}))
}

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

	emu    sync.Mutex // serializes enrolment
	admin  driver.Conn
	rolled bool            // Unenrol ran: nothing enrols again
	done   map[string]bool // qualified tables whose policy and constraint are in place
}

var _ wh.Store = (*Local)(nil)

// Open starts connecting and returns at once. An empty address, or a database that is
// not a bare identifier, leaves it never ready.
func Open(cfg Config) *Local {
	l := &Local{cfg: cfg, log: slog.Default(), ready: make(chan struct{}), stop: make(chan struct{}), done: map[string]bool{}}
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
			// Policies first, then traffic: the pool is not ready until the tables that
			// already exist are enrolled.
			if err := l.Enrol(context.Background(), l.Tables(), false); err != nil {
				l.log.Warn("warehouse: enrol", "err", err)
			}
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
	if l.admin != nil {
		_ = l.admin.Close()
	}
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
	return unsure(c.Exec(l.scoped(ctx), stmt, args...))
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
	rs, err := c.Query(l.scoped(ctx), q, args...)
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
	b, err := c.PrepareBatch(l.scoped(ctx), stmt[:loc[0]])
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

// Database is the pool's own database.
func (l *Local) Database() string { return l.cfg.Database }

// Tables is what the server enforces.
func (l *Local) Tables() []wh.Table {
	if l.cfg.Tables != nil {
		return l.cfg.Tables
	}
	return wh.Enrolled
}

var _ wh.Enroller = (*Local)(nil)

// The policy and the constraint share one expression: the row's org is the request's,
// or the app's background grant names this table (or the host itself is asking).
func (l *Local) expr(t wh.Table) string {
	q := t.Qualified(l.cfg.Database)
	return fmt.Sprintf("%s = getSetting('SQL_org') OR position(getSetting('SQL_grant'), ',%s,') > 0 OR position(getSetting('SQL_grant'), ',*,') > 0", t.Column(), q)
}

func (l *Local) adminConn() (driver.Conn, error) {
	if l.admin != nil {
		return l.admin, nil
	}
	user, pass := l.cfg.AdminUser, l.cfg.AdminPassword
	if user == "" {
		user, pass = l.cfg.User, l.cfg.Password
	}
	c, err := ds.Open(&ds.Options{
		Addr:        []string{l.cfg.Addr},
		Auth:        ds.Auth{Database: l.cfg.Database, Username: user, Password: pass},
		DialTimeout: dialTimeout, MaxOpenConns: 2, MaxIdleConns: 1,
	})
	if err != nil {
		return nil, err
	}
	l.admin = c
	return c, nil
}

// Enrol puts a row policy on each table of ts that exists and a constraint beside it,
// and is safe to run again: the policy is replaced, the constraint added if absent. A
// table that does not exist yet is left for after its CREATE, which calls this again.
// Existing rows are not checked by the constraint; the policy hides a row whose org
// is not a request's from every scoped read (it is not deleted).
func (l *Local) Enrol(ctx context.Context, ts []wh.Table, force bool) error {
	if len(ts) == 0 {
		return nil
	}
	l.emu.Lock()
	defer l.emu.Unlock()
	if l.rolled {
		return nil
	}
	c, err := l.adminConn()
	if err != nil {
		return err
	}
	for _, t := range ts {
		q := t.Qualified(l.cfg.Database)
		if l.done[q] && !force {
			continue
		}
		rows, err := c.Query(ctx, "EXISTS TABLE "+q)
		if err != nil {
			return err
		}
		exists := false
		for rows.Next() {
			var n uint8
			if err := rows.Scan(&n); err == nil {
				exists = n == 1
			}
		}
		_ = rows.Close()
		if !exists {
			continue
		}
		e := l.expr(t)
		for _, st := range []string{
			"CREATE ROW POLICY OR REPLACE tenant ON " + q + " USING " + e + " TO " + l.cfg.User,
			"ALTER TABLE " + q + " ADD CONSTRAINT IF NOT EXISTS own1 CHECK " + e,
		} {
			if err := c.Exec(ctx, st); err != nil {
				return fmt.Errorf("warehouse: enrol %s: %w", q, err)
			}
		}
		l.done[q] = true
	}
	return nil
}

// Unenrol is the rollback: it drops each table's policy and constraint and forgets
// that it was done, and nothing enrols again in this process. Rows are untouched.
func (l *Local) Unenrol(ctx context.Context) error {
	l.emu.Lock()
	defer l.emu.Unlock()
	l.rolled = true
	c, err := l.adminConn()
	if err != nil {
		return err
	}
	for _, t := range l.Tables() {
		q := t.Qualified(l.cfg.Database)
		for _, st := range []string{
			"DROP ROW POLICY IF EXISTS tenant ON " + q,
			"ALTER TABLE " + q + " DROP CONSTRAINT IF EXISTS own1",
		} {
			if err := c.Exec(ctx, st); err != nil && !strings.Contains(err.Error(), "UNKNOWN_TABLE") && !strings.Contains(err.Error(), "doesn't exist") && !strings.Contains(err.Error(), "does not exist") {
				return err
			}
		}
		delete(l.done, q)
	}
	return nil
}

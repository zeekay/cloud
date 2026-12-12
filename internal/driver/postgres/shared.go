package postgres

// shared.go — ONE bounded shared PostgreSQL connection pool per trust boundary
// (endpoint, role, isolation class, credentials), powered by hanzo.ai/orm/pool.
//
// Previously every (namespace, subsystem) store opened its own independent
// *sql.DB pool with MaxIdleConns=1 and ConnMaxIdleTime=5m, resulting in ~280
// separate pools and 200+ idle PostgreSQL backends per pod. Now:
//
//   1. Schema-aware stores (such as commerce via Shared / locus.UseShared) run
//      explicitly schema-qualified queries ("<schema>"."<table>") directly on
//      server.shared.DB() with zero per-tenant *sql.DB pools and zero
//      connection-level search_path mutations.
//
//   2. Legacy unqualified-SQL stores (locus.Open / server.pool) receive a
//      lightweight *sql.DB facade with MaxIdleConns(0) whose connector borrows
//      a physical connection from server.shared, sets SET search_path = "<schema>"
//      for the checkout, and resets SET search_path = '' (or discards the
//      backend on abort/cancel/timeout) on immediate return. Because
//      server.shared uses pgx.QueryExecModeExec (unnamed extended protocol, no
//      statement OID cache) and defaults search_path = '', cross-tenant plan
//      aliasing and search_path leakage are structurally impossible.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"hanzo.ai/namespace"
	ormpool "hanzo.ai/orm/pool"
)

const (
	// MaxIdleEnv overrides the maximum number of warm idle physical connections
	// retained by a shared PostgreSQL pool. Clamped to Budget().
	MaxIdleEnv = "CLOUD_SQL_MAX_IDLE"

	// defaultSharedMaxIdle keeps idle backends tightly bounded per pod (<=4)
	// while absorbing burst concurrency without TCP/TLS fork churn.
	defaultSharedMaxIdle = 4

	// pluginSharedMaxIdle keeps at most 1 warm physical backend inside an active
	// plugin child process so hot plugins reuse connections instead of forking a
	// new PostgreSQL backend per query, while pluginSharedIdleFor (10s) evicts
	// quiet plugins back to 0 idle connections promptly.
	pluginSharedMaxIdle = 1

	// pluginBootstrapMaxIdle sets MaxIdleConns=0 on plugin control/bootstrap
	// pools (s.admin, s.locks.db) so startup-only pools never pin idle PG
	// backends across 30+ spawned plugin subprocesses.
	pluginBootstrapMaxIdle = 0

	// sharedIdleFor evicts unused physical PG backends promptly in the host.
	sharedIdleFor = 90 * time.Second

	// pluginSharedIdleFor evicts idle PG backends within 10s in quiet plugin
	// children so only actively queried plugins hold a warm connection.
	pluginSharedIdleFor = 10 * time.Second

	// resetTimeout bounds session state cleanup before returning a physical
	// connection to the shared pool; exceeding it discards the backend.
	resetTimeout = 500 * time.Millisecond

	isolationShared = "shared"
)

var (
	sharedRegOnce sync.Once
	sharedReg     *ormpool.Registry

	sharedCfgsMu sync.Mutex
	sharedCfgs   = map[ormpool.Key]*pgx.ConnConfig{}
)

func isPluginSubprocess() bool {
	return strings.TrimSpace(os.Getenv("ZIP_ADDR")) != ""
}

func sharedIdleTime() time.Duration {
	if isPluginSubprocess() {
		return pluginSharedIdleFor
	}
	return sharedIdleFor
}

func parseMaxIdleEnv(fallback int) int {
	raw, ok := os.LookupEnv(MaxIdleEnv)
	if !ok {
		return fallback
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	if n < 0 {
		return 0
	}
	return n
}

func sharedMaxIdle() int {
	b := Budget()
	if isPluginSubprocess() {
		// Honor explicit CLOUD_SQL_MAX_IDLE=0, otherwise cap at pluginSharedMaxIdle
		// regardless of a larger host CLOUD_SQL_MAX_IDLE inherited via env.
		n := parseMaxIdleEnv(pluginSharedMaxIdle)
		if n <= 0 {
			return 0
		}
		return min(n, min(pluginSharedMaxIdle, b))
	}
	n := parseMaxIdleEnv(defaultSharedMaxIdle)
	if n > b {
		return b
	}
	return n
}

// bootstrapMaxIdle returns the idle connection cap for auxiliary bootstrap and
// lock pools (server.admin, server.locks.db). Plugin subprocesses hold 0 idle
// bootstrap connections; the host process respects min(poolIdle, sharedMaxIdle()).
func bootstrapMaxIdle() int {
	if isPluginSubprocess() {
		return pluginBootstrapMaxIdle
	}
	return min(poolIdle, sharedMaxIdle())
}

func poolRegistry() *ormpool.Registry {
	sharedRegOnce.Do(func() {
		maxOpen := Budget()
		maxIdle := sharedMaxIdle()
		if maxIdle == 0 {
			maxIdle = -1 // ormpool convention for explicit 0 idle
		}
		perTenant := max(poolMax, maxOpen/2)
		if perTenant > maxOpen {
			perTenant = maxOpen
		}
		reg, err := ormpool.NewRegistry(ormpool.Config{
			MaxOpenConns:      maxOpen,
			MaxIdleConns:      maxIdle,
			ConnMaxIdleTime:   sharedIdleTime(),
			ConnMaxLifetime:   poolLife,
			AcquireTimeout:    capWait,
			MaxWaiters:        max(maxOpen*8, 256),
			MaxConnsPerTenant: perTenant,
			IdlePoolTTL:       -1, // server entries own pool lifetime
			LeakThreshold:     60 * time.Second,
			Open: func(k ormpool.Key) (*sql.DB, error) {
				sharedCfgsMu.Lock()
				cfg := sharedCfgs[k]
				sharedCfgsMu.Unlock()
				if cfg == nil {
					return nil, fmt.Errorf("postgres: missing conn config for shared pool %s", k)
				}
				return sql.OpenDB(connector{inner: stdlib.GetConnector(*cfg), lim: limit()}), nil
			},
		})
		if err != nil {
			panic("postgres: init shared pool registry: " + err.Error())
		}
		sharedReg = reg
	})
	return sharedReg
}

// openSharedPool registers (if needed) and lazily returns the bounded
// ormpool.ManagedPool for (dsn, isolationClass).
func openSharedPool(dsn, isolationClass string, base *pgx.ConnConfig, execMode pgx.QueryExecMode) (*ormpool.ManagedPool, error) {
	key, err := ormpool.KeyFromDSN(dsn, isolationClass)
	if err != nil {
		return nil, err
	}
	cfg := base.Copy()
	// Fail-closed empty search_path: no bare unqualified table can ever resolve
	// unless explicitly schema-qualified or scoped by schemaConn.
	cfg.RuntimeParams["search_path"] = ""
	// Unnamed extended-protocol execution (or describe-exec) prevents pgx from
	// caching server-side prepared statements across different tenant schemas.
	cfg.DefaultQueryExecMode = execMode

	sharedCfgsMu.Lock()
	if _, exists := sharedCfgs[key]; !exists {
		sharedCfgs[key] = cfg
	}
	sharedCfgsMu.Unlock()

	return poolRegistry().Get(key)
}

// openTenantPool registers (if needed) and returns the single bounded
// ormpool.ManagedPool for an app's dedicated RLS database (tenants.go), obeying
// the process-wide connection budget limiter and reporting in SharedMetrics.
func openTenantPool(dsn, appName string) (*ormpool.ManagedPool, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("%s: parse store DSN: %w", appName, err)
	}
	if err := requireTLS(cfg); err != nil {
		return nil, err
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
	key, err := ormpool.KeyFromDSN(dsn, "tenant:"+appName)
	if err != nil {
		return nil, err
	}

	sharedCfgsMu.Lock()
	if _, exists := sharedCfgs[key]; !exists {
		sharedCfgs[key] = cfg
	}
	sharedCfgsMu.Unlock()

	mp, err := poolRegistry().Get(key)
	if err != nil {
		return nil, err
	}
	mp.DB().SetMaxOpenConns(min(16, Budget()))
	mp.DB().SetMaxIdleConns(min(1, sharedMaxIdle()))
	mp.DB().SetConnMaxIdleTime(sharedIdleTime())
	return mp, nil
}

// Shared ensures the store (ns, subsystem) exists on hanzo-sql and returns the
// host's single bounded shared *sql.DB pool together with the validated schema
// name. Callers MUST NOT close the returned *sql.DB.
func Shared(ns namespace.Namespace, subsystem string) (*sql.DB, string, error) {
	dsn := DSN()
	if dsn == "" {
		return nil, "", fmt.Errorf("postgres: %s is not set", Env)
	}
	schema, err := Schema(ns, subsystem)
	if err != nil {
		return nil, "", err
	}
	if err := ormpool.ValidateSchema(schema); err != nil {
		return nil, "", err
	}
	s, err := serverOf(dsn)
	if err != nil {
		return nil, "", err
	}
	if err := s.ensure(schema, ns, subsystem); err != nil {
		return nil, "", fmt.Errorf("make the schema for %s/%s: %w", ns, subsystem, err)
	}
	return s.shared.DB(), schema, nil
}

// SharedMetrics returns live pool utilization, saturation, and leak telemetry
// across all shared PostgreSQL pools in this process.
func SharedMetrics() ormpool.RegistryMetrics {
	return poolRegistry().Metrics()
}

// multiplexedPool returns a lightweight per-schema *sql.DB facade backed by
// mp (a single bounded shared pool). MaxIdleConns is 0 so this facade retains
// zero idle PG backends; every idle backend lives exclusively in mp up to
// MaxIdleConns (<=16).
func multiplexedPool(mp *ormpool.ManagedPool, schema string) *sql.DB {
	quoted, err := ormpool.QuoteSchema(schema)
	if err != nil {
		return sql.OpenDB(errConnector{err: err})
	}
	db := sql.OpenDB(&schemaConnector{
		shared:       mp,
		schema:       schema,
		quotedSchema: quoted,
	})
	db.SetMaxOpenConns(poolMax)
	db.SetMaxIdleConns(0)
	return db
}

type errConnector struct{ err error }

func (e errConnector) Connect(context.Context) (driver.Conn, error) { return nil, e.err }
func (e errConnector) Driver() driver.Driver                        { return stdlib.GetDefaultDriver() }

// schemaConnector checks out a physical connection from shared, pins its
// search_path to quotedSchema for the duration of the checkout, and resets or
// discards it on Close().
type schemaConnector struct {
	shared       *ormpool.ManagedPool
	schema       string
	quotedSchema string
}

func (c *schemaConnector) Connect(ctx context.Context) (driver.Conn, error) {
	lease, err := c.shared.Acquire(ctx, c.schema, c.schema)
	if err != nil {
		return nil, err
	}
	conn, err := c.shared.DB().Conn(ctx)
	if err != nil {
		lease.Release()
		return nil, err
	}

	var rawSlot *slotConn
	var pgxConn *pgx.Conn
	err = conn.Raw(func(driverConn any) error {
		sc, ok := driverConn.(*slotConn)
		if !ok {
			return fmt.Errorf("postgres: shared pool conn has unexpected type %T", driverConn)
		}
		rawSlot = sc
		pgxConn = sc.Conn.Conn()
		// Run directly on *pgx.Conn so sqltest's application SQL observer does
		// not see driver-internal search_path plumbing.
		if _, err := pgxConn.Exec(ctx, "SET search_path = "+c.quotedSchema); err != nil {
			_ = sc.Close()
			return err
		}
		return nil
	})
	if err != nil {
		_ = conn.Close()
		lease.Release()
		return nil, err
	}

	return &schemaConn{
		conn:         conn,
		slot:         rawSlot,
		pgx:          pgxConn,
		lease:        lease,
		schema:       c.schema,
		quotedSchema: c.quotedSchema,
	}, nil
}

func (c *schemaConnector) Driver() driver.Driver { return stdlib.GetDefaultDriver() }

// schemaConn wraps one checked-out physical *sql.Conn from server.shared scoped
// to a single tenant schema. Because the per-schema *sql.DB sets MaxIdleConns(0),
// database/sql calls Close() immediately after each statement or transaction,
// resetting search_path = '' and returning the physical connection to the shared
// bounded pool (or discarding the backend if dirty/aborted/canceled).
type schemaConn struct {
	conn         *sql.Conn
	slot         *slotConn
	pgx          *pgx.Conn
	lease        *ormpool.Lease
	schema       string
	quotedSchema string

	closeOnce sync.Once
	closed    atomic.Bool
	dirty     atomic.Bool
	inTx      atomic.Bool
	prepared  atomic.Bool
}

// PgxConn and Unwrap expose the underlying *pgx.Conn / driver.Conn so
// hanzo.ai/tasks's dedicated PG LISTEN/NOTIFY listener can extract ConnConfig
// through Seam's multiplexed schemaConn wrapper without unwrapping credentials.
func (c *schemaConn) PgxConn() *pgx.Conn { return c.pgx }
func (c *schemaConn) Unwrap() driver.Conn { return c.slot }

func (c *schemaConn) markDirtyIfBad(ctx context.Context, err error) {
	if err == nil {
		return
	}
	if ctx.Err() != nil || errors.Is(err, driver.ErrBadConn) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		c.dirty.Store(true)
	}
}

func (c *schemaConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *schemaConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	c.prepared.Store(true)
	st, err := c.slot.PrepareContext(ctx, query)
	c.markDirtyIfBad(ctx, err)
	return st, err
}

func (c *schemaConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	res, err := c.slot.ExecContext(ctx, query, args)
	c.markDirtyIfBad(ctx, err)
	return res, err
}

func (c *schemaConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	rows, err := c.slot.QueryContext(ctx, query, args)
	c.markDirtyIfBad(ctx, err)
	return rows, err
}

func (c *schemaConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *schemaConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.slot.BeginTx(ctx, opts)
	if err != nil {
		c.markDirtyIfBad(ctx, err)
		return nil, err
	}
	c.inTx.Store(true)
	return &schemaTx{tx: tx, sc: c}, nil
}

func (c *schemaConn) Ping(ctx context.Context) error {
	err := c.slot.Ping(ctx)
	c.markDirtyIfBad(ctx, err)
	return err
}

func (c *schemaConn) CheckNamedValue(nv *driver.NamedValue) error {
	return c.slot.CheckNamedValue(nv)
}

// IsValid always returns false so database/sql never caches a schemaConn in a
// per-schema facade's freeConn list—even when a downstream engine (such as
// hanzo.ai/base or hanzo.ai/commerce) calls SetMaxIdleConns(N > 0) on the
// facade. database/sql invokes IsValid exclusively in putConn; returning false
// causes putConn to call Close() immediately, resetting search_path = '' and
// returning the warm, clean physical *sql.Conn and ormpool.Lease to server.shared.
func (c *schemaConn) IsValid() bool {
	return false
}

func (c *schemaConn) ResetSession(ctx context.Context) error {
	if c.closed.Load() || c.dirty.Load() || c.inTx.Load() || c.pgx.IsClosed() || c.pgx.PgConn().TxStatus() != 'I' {
		return driver.ErrBadConn
	}
	return c.slot.ResetSession(ctx)
}

// Close resets session state (or discards a dirty/aborted physical connection)
// and returns the physical connection to server.shared without closing the
// underlying TCP connection when clean.
func (c *schemaConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		defer c.lease.Release()

		discard := c.dirty.Load() || c.inTx.Load() || c.pgx.IsClosed() || c.pgx.PgConn().TxStatus() != 'I'
		_ = c.conn.Raw(func(any) error {
			if discard {
				_ = c.slot.Close()
				return nil
			}
			rctx, cancel := context.WithTimeout(context.Background(), resetTimeout)
			defer cancel()
			resetSQL := "SET search_path = ''"
			if c.prepared.Load() {
				resetSQL = "DEALLOCATE ALL; SET search_path = ''"
			}
			if _, err := c.pgx.Exec(rctx, resetSQL); err != nil || c.pgx.PgConn().TxStatus() != 'I' {
				_ = c.slot.Close()
			}
			return nil
		})
		closeErr = c.conn.Close()
	})
	return closeErr
}

type schemaTx struct {
	tx driver.Tx
	sc *schemaConn
}

func (t *schemaTx) Commit() error {
	err := t.tx.Commit()
	t.sc.inTx.Store(false)
	if err != nil {
		t.sc.dirty.Store(true)
	}
	return err
}

func (t *schemaTx) Rollback() error {
	err := t.tx.Rollback()
	t.sc.inTx.Store(false)
	if err != nil {
		t.sc.dirty.Store(true)
	}
	return err
}

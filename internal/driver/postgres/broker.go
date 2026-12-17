package postgres

// broker.go — the host's "sql" service: what a child's statements run on.
//
// A child holds no connection to hanzo-sql. It opens a stream to this service on its
// session and the host runs its statements on the host's own pooled connections. Who
// is asking is the session's Peer, taken from the kernel's record of the socket and the
// host's table of what it spawned; nothing a child sends names an app.
//
// What a child may open is decided here, from that app:
//
//   - A store connection is granted for a schema only when the registry says the schema's
//     subsystem is one the app opens (manifest.SQLStores). A store is made, looked up,
//     leased and enumerated through typed ops that check the same rule, so no child holds
//     a raw connection that could name a schema.
//   - A lock connection runs only the advisory-lock functions.
//
// A connection is held from a statement to its end, or for a transaction, or for the
// stream when a statement changes session state (SET, LISTEN, PREPARE, a session lock).
// Every connection taken counts against the app's share of the replica's budget, so one
// child cannot hold the pool. A stream that ends any way but a close, with a statement
// running or a transaction open or the connection pinned, discards the connection: a
// dead child's rollback is the closing of its backend.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	link "hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/manifest"
	"hanzo.ai/namespace"
	ormpool "hanzo.ai/orm/pool"
)

// Service is the name the sql service has on a link.
const Service = "sql"

// batchBytes is where a batch of rows is sent: the reader sees rows as they arrive, and
// a large result is never held whole.
const batchBytes = 48 << 10

// Serve registers the sql service on the host's session server.
func Serve(srv *link.Server, r link.Refs) {
	refs = r
	srv.Handle(Service, handle)
}

// refs resolves the request references children present with their statements.
var refs link.Refs

var (
	slotsMu sync.Mutex
	slots   = map[string]chan struct{}{}

	granted sync.Map // app + "\x00" + schema -> struct{}
)

func slotsOf(app string) chan struct{} {
	slotsMu.Lock()
	defer slotsMu.Unlock()
	c := slots[app]
	if c == nil {
		c = make(chan struct{}, manifest.SQLShare(app))
		slots[app] = c
	}
	return c
}

func owns(app, subsystem string) bool {
	owner, ok := manifest.SQLStores[subsystem]
	return ok && (owner == app || manifest.SQLShared(subsystem))
}

func handle(ctx context.Context, p link.Peer, open []byte, st *link.Stream) {
	m, err := parseMsg(open)
	if err != nil {
		st.Reset(err.Error())
		return
	}
	if m.op == opConn {
		serveConn(ctx, p.App, m, st)
		return
	}
	reply := typed(ctx, p.App, m)
	_ = st.Send(ctx, reply.bytes())
}

// typed answers one registry request.
func typed(ctx context.Context, app string, m msg) msg {
	pair := func() (namespace.Namespace, string, string, error) {
		parts := strings.Split(m.text, "\x00")
		if len(parts) < 2 {
			return namespace.Namespace{}, "", "", errors.New("postgres: malformed request")
		}
		ns, err := namespace.Parse(parts[0])
		if err != nil {
			return ns, "", "", err
		}
		rest := ""
		if len(parts) > 2 {
			rest = parts[2]
		}
		return ns, parts[1], rest, nil
	}
	fail := func(err error) msg { return errMsg(err) }
	denied := func(sub string) msg {
		return errMsg(fmt.Errorf("postgres: %s does not open %s stores", app, sub))
	}
	switch m.op {
	case opEnsure:
		ns, sub, _, err := pair()
		if err != nil {
			return fail(err)
		}
		if !owns(app, sub) {
			return denied(sub)
		}
		schema, err := Schema(ns, sub)
		if err != nil {
			return fail(err)
		}
		s, err := serverOf(DSN())
		if err != nil {
			return fail(err)
		}
		if err := s.ensure(schema, ns, sub); err != nil {
			return fail(err)
		}
		granted.Store(app+"\x00"+schema, ns.String())
		return msg{op: opOK, text: schema}
	case opState:
		s, err := serverOf(DSN())
		if err != nil {
			return fail(err)
		}
		state, failed, err := s.state(ctx, m.text)
		if err != nil {
			return fail(err)
		}
		return msg{op: opOK, n: failed, text: state}
	case opExists:
		ns, sub, _, err := pair()
		if err != nil {
			return fail(err)
		}
		if !owns(app, sub) {
			return denied(sub)
		}
		ok, err := Exists(ns, sub)
		if err != nil {
			return fail(err)
		}
		if ok {
			return msg{op: opOK, n: 1}
		}
		return msg{op: opOK}
	case opStores:
		if !owns(app, m.text) {
			return denied(m.text)
		}
		out, err := Stores(m.text)
		if err != nil {
			return fail(err)
		}
		return msg{op: opNames, blob: appendStrings(nil, out)}
	case opSubsystems:
		ns, err := namespace.Parse(m.text)
		if err != nil {
			return fail(err)
		}
		out, err := Subsystems(ns)
		if err != nil {
			return fail(err)
		}
		return msg{op: opNames, blob: appendStrings(nil, out)}
	case opLease:
		ns, sub, holder, err := pair()
		if err != nil {
			return fail(err)
		}
		if !owns(app, sub) {
			return denied(sub)
		}
		held, retry, err := Lease(ns, sub, holder, time.Duration(m.n)*time.Second)
		if err != nil {
			return fail(err)
		}
		r := msg{op: opOK, text: retry.String()}
		if held {
			r.n = 1
		}
		return r
	case opUnlease:
		if err := unleaseFor(ctx, app, m.text); err != nil {
			return fail(err)
		}
		return msg{op: opOK}
	}
	return fail(fmt.Errorf("postgres: unknown request %d", m.op))
}

// unleaseFor gives up holder's leases on the stores app opens, and no others.
func unleaseFor(ctx context.Context, app, holder string) error {
	own := manifest.SQLOwned(app)
	if len(own) == 0 {
		return nil
	}
	s, err := serverOf(DSN())
	if err != nil {
		return err
	}
	args := []any{holder}
	marks := make([]string, len(own))
	for i, sub := range own {
		marks[i] = fmt.Sprintf("$%d", i+2)
		args = append(args, sub)
	}
	ctx, cancel := context.WithTimeout(ctx, unleaseWithin)
	defer cancel()
	_, err = s.admin.ExecContext(ctx, `DELETE FROM `+leases+` WHERE holder = $1 AND schema IN (SELECT schema FROM `+registry+` WHERE subsystem IN (`+strings.Join(marks, ",")+`))`, args...)
	if err == nil {
		return nil
	}
	return err
}

// authorize says whether app may hold connections on schema: it made the store, or the
// registry names a subsystem it opens.
func authorize(ctx context.Context, s *server, app, schema string) (string, error) {
	if ns, ok := granted.Load(app + "\x00" + schema); ok {
		return ns.(string), nil
	}
	var sub, ns string
	err := s.admin.QueryRowContext(ctx, `SELECT subsystem, namespace FROM `+registry+` WHERE schema = $1`, schema).Scan(&sub, &ns)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !owns(app, sub)) {
		return "", fmt.Errorf("postgres: %s has no store in schema %q", app, schema)
	}
	if err != nil {
		return "", err
	}
	granted.Store(app+"\x00"+schema, ns)
	return ns, nil
}

// permit says whether a statement may run on the store of namespace ns. The reference
// it carries is resolved by the host to the tenant and user it was issued for; the
// store must be that tenant's (or that user's). With no reference the statement must
// name a system grant the app holds, and an app the host requires a reference of is
// refused without either.
func permit(app, ns, ref string) error {
	if name, ok := strings.CutPrefix(ref, "system:"); ok {
		if manifest.SQLSystem(app, name) || !manifest.SQLRefRequired(app) {
			return nil
		}
		return fmt.Errorf("postgres: %s holds no system grant %q", app, name)
	}
	n, err := namespace.Parse(ns)
	if err != nil {
		return err
	}
	// A store in the platform namespace holds no tenant's rows (an engine's own state,
	// a platform-wide table), so no request stands behind it; the app must hold the
	// "platform" grant to use it.
	if n.Kind() == namespace.KindSystem && manifest.SQLSystem(app, "platform") {
		return nil
	}
	if ref == "" {
		if manifest.SQLRefRequired(app) {
			return fmt.Errorf("postgres: %s ran a statement with no verified request and no system grant", app)
		}
		return nil
	}
	var who link.Caller
	var ok bool
	if refs != nil {
		who, ok = refs.Resolve(app, link.Ref(ref))
	}
	if !ok {
		return errors.New("postgres: the statement's request reference is unknown, expired or another app's")
	}
	switch n.Kind() {
	case namespace.KindOrg:
		if n.ID() == who.Org {
			return nil
		}
	case namespace.KindUser:
		if n.ID() == who.User {
			return nil
		}
	}
	return fmt.Errorf("postgres: a request for %q cannot use the store of %s", who.Org, ns)
}

var (
	lockOnly = regexp.MustCompile(`(?is)^\s*select\s+pg_(try_)?advisory_(unlock|lock)(_shared|_all|_xact)?\s*\(`)
	// a statement after which the connection is not the pool's to hand to anyone else
	taints = regexp.MustCompile(`(?is)(^|;)\s*(set|reset|discard|listen|unlisten|prepare|deallocate|declare|do|call|load)\b|set_config|search_path|pg_advisory_lock|pg_try_advisory_lock|\btemp(orary)?\b|session_user|\bnotify\b`)
)

type querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

// lease is one stream's connection.
type lease struct {
	app    string
	s      *server
	kind   int64
	schema string
	ns     string // the namespace of the store, as the registry records it
	db     *sql.DB
	quoted string
	slot   chan struct{}
	pinned bool

	conn *sql.Conn
	tx   *sql.Tx
	held bool // the app's slot is taken
	bad  bool // the connection under conn must not be reused

	cur atomic.Pointer[running]
}

type running struct {
	seq    uint32
	cancel context.CancelFunc
}

func serveConn(ctx context.Context, app string, open msg, st *link.Stream) {
	l := &lease{app: app, kind: open.n, schema: open.text, slot: slotsOf(app), pinned: open.n == kindLock}
	setup := l.setup(ctx)

	reqs := make(chan msg)
	var endErr error
	go func() {
		defer close(reqs)
		for {
			b, err := st.Recv(ctx)
			if err != nil {
				endErr = err
				return
			}
			m, err := parseMsg(b)
			if err != nil {
				endErr = err
				return
			}
			if m.op == opCancel {
				if r := l.cur.Load(); r != nil && r.seq == m.seq {
					r.cancel()
				}
				continue
			}
			select {
			case reqs <- m:
			case <-ctx.Done():
				endErr = ctx.Err()
				return
			}
		}
	}()

	for m := range reqs {
		if setup != nil {
			_ = st.Send(ctx, errMsg(setup).bytes())
			continue
		}
		if !l.serve(ctx, m, st) {
			l.bad = true
			break
		}
	}
	// The stream ended. A clean close with nothing pending hands the connection back;
	// anything else discards it, which is also what rolls back a dead child's work.
	clean := endErr == io.EOF && l.tx == nil && !l.bad
	l.release(!clean)
}

func (l *lease) setup(ctx context.Context) error {
	if l.kind != kindStore && l.kind != kindLock {
		return errors.New("postgres: unknown connection kind")
	}
	s, err := serverOf(DSN())
	if err != nil {
		return err
	}
	if l.kind == kindLock {
		db, err := Locks()
		if err != nil {
			return err
		}
		l.db = db
		return nil
	}
	actx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	ns, err := authorize(actx, s, l.app, l.schema)
	if err != nil {
		return err
	}
	l.ns = ns
	quoted, err := ormpool.QuoteSchema(l.schema)
	if err != nil {
		return err
	}
	db, err := s.brokerPool()
	if err != nil {
		return err
	}
	l.s, l.db, l.quoted = s, db, quoted
	return nil
}

// brokerState is the pool the host runs its children's statements on: one pool, apart
// from the process's own stores, whose backends are only ever used by the broker.
type brokerState struct {
	once sync.Once
	db   *sql.DB
	err  error

	mu   sync.Mutex
	idle map[string][]warm // by quoted schema, newest last
	n    int
	tick *time.Timer
}

// warm is a backend the broker holds between statements, still bound to its schema.
type warm struct {
	c  *sql.Conn
	at time.Time
}

// warmFor is how long an unused backend stays bound before it goes back to the pool.
const warmFor = 2 * time.Second

// takeWarm returns a backend already bound to quoted, or nil.
func (s *server) takeWarm(quoted string) *sql.Conn {
	b := &s.broker
	b.mu.Lock()
	defer b.mu.Unlock()
	q := b.idle[quoted]
	if len(q) == 0 {
		return nil
	}
	w := q[len(q)-1]
	b.idle[quoted] = q[:len(q)-1]
	b.n--
	return w.c
}

// putWarm keeps a clean backend for the next statement on the same schema, within the
// number the broker keeps warm; any other goes back to the pool, whose next user binds
// it again.
func (s *server) putWarm(quoted string, c *sql.Conn) {
	b := &s.broker
	b.mu.Lock()
	if b.n >= brokerIdle() {
		b.mu.Unlock()
		_ = c.Close()
		return
	}
	if b.idle == nil {
		b.idle = map[string][]warm{}
	}
	b.idle[quoted] = append(b.idle[quoted], warm{c, time.Now()})
	b.n++
	if b.tick == nil {
		b.tick = time.AfterFunc(warmFor, s.sweepWarm)
	}
	b.mu.Unlock()
}

func (s *server) sweepWarm() {
	b := &s.broker
	var drop []*sql.Conn
	b.mu.Lock()
	b.tick = nil
	for k, q := range b.idle {
		keep := q[:0]
		for _, w := range q {
			if time.Since(w.at) >= warmFor {
				drop = append(drop, w.c)
				b.n--
			} else {
				keep = append(keep, w)
			}
		}
		if len(keep) == 0 {
			delete(b.idle, k)
		} else {
			b.idle[k] = keep
		}
	}
	if b.n > 0 {
		b.tick = time.AfterFunc(warmFor, s.sweepWarm)
	}
	b.mu.Unlock()
	for _, c := range drop {
		_ = c.Close()
	}
}

// brokerIdle is how many backends the broker keeps warm. Each is bound to the schema it
// last served, so a child that keeps asking pays no per-statement setup.
func brokerIdle() int { return max(1, brokerOpen()/2) }

// brokerOpen is the most backends the broker holds at once: half the process's budget,
// the rest being the host's own stores. Statements beyond it wait for one, which keeps a
// crowd of children from fanning out into more server processes than the server has
// cores to run.
func brokerOpen() int { return max(4, Budget()/2) }

// brokerPool is the broker's pool. Its backends start with an empty search_path (every
// pool here does), and the broker sets the schema a statement needs before it runs
// and records it on the backend; a backend whose last state is unknown is closed.
func (s *server) brokerPool() (*sql.DB, error) {
	s.broker.once.Do(func() {
		mp, err := openSharedPool(DSN(), "broker", s.cfg, pgx.QueryExecModeDescribeExec)
		if err != nil {
			s.broker.err = err
			return
		}
		db := mp.DB()
		db.SetMaxOpenConns(brokerOpen())
		db.SetMaxIdleConns(brokerIdle())
		db.SetConnMaxIdleTime(30 * time.Second)
		s.broker.db = db
	})
	return s.broker.db, s.broker.err
}

// bind makes c resolve every table to schema. It is free when c last served the same
// schema, which is the common case for a child that is busy.
func bind(ctx context.Context, c *sql.Conn, quoted string) error {
	return c.Raw(func(dc any) error {
		sc, ok := dc.(*slotConn)
		if !ok {
			return fmt.Errorf("postgres: broker backend has unexpected type %T", dc)
		}
		if sc.path == quoted {
			return nil
		}
		// Run on the pgx connection itself, so the harness's statement observer does not
		// see the broker's own plumbing.
		if _, err := sc.Conn.Conn().Exec(ctx, "SET search_path = "+quoted); err != nil {
			return err
		}
		sc.path = quoted
		return nil
	})
}

// take returns the connection a statement runs on, taking the app's share first.
func (l *lease) take(ctx context.Context) (*sql.Conn, error) {
	if l.conn != nil {
		return l.conn, nil
	}
	wait := time.NewTimer(capWait)
	defer wait.Stop()
	select {
	case l.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-wait.C:
		return nil, fmt.Errorf("postgres: %s holds all %d of its connections to hanzo-sql", l.app, cap(l.slot))
	}
	if l.kind == kindStore {
		if c := l.s.takeWarm(l.quoted); c != nil {
			l.conn, l.held = c, true
			return c, nil
		}
	}
	c, err := l.backend(ctx)
	if err != nil {
		<-l.slot
		return nil, err
	}
	if l.kind == kindStore {
		if err := bind(ctx, c, l.quoted); err != nil {
			l.conn, l.held = c, true
			l.release(true)
			return nil, err
		}
	}
	l.conn, l.held = c, true
	return c, nil
}

// backend takes a backend from the broker's pool. A free or new backend is taken with
// the request's own deadline: a dial is never cut short by anything shorter. Only when the
// pool is spent, so that the call can do nothing but wait, does it give up a warm
// backend (idle by definition) after a moment and try again.
func (l *lease) backend(ctx context.Context) (*sql.Conn, error) {
	if l.kind != kindStore {
		return l.db.Conn(ctx)
	}
	for {
		if st := l.db.Stats(); st.OpenConnections < brokerOpen() || st.Idle > 0 {
			return l.db.Conn(ctx)
		}
		tctx, cancel := context.WithTimeout(ctx, 3*time.Millisecond)
		c, err := l.db.Conn(tctx)
		waited := tctx.Err() != nil && ctx.Err() == nil
		cancel()
		if err == nil || !waited {
			return c, err
		}
		if !l.s.evictWarm() {
			return l.db.Conn(ctx)
		}
	}
}

// evictWarm returns the longest-idle warm backend to the pool.
func (s *server) evictWarm() bool {
	b := &s.broker
	b.mu.Lock()
	var oldK string
	oldAt := time.Time{}
	for k, q := range b.idle {
		if len(q) > 0 && (oldAt.IsZero() || q[0].at.Before(oldAt)) {
			oldK, oldAt = k, q[0].at
		}
	}
	if oldAt.IsZero() {
		b.mu.Unlock()
		return false
	}
	w := b.idle[oldK][0]
	b.idle[oldK] = b.idle[oldK][1:]
	if len(b.idle[oldK]) == 0 {
		delete(b.idle, oldK)
	}
	b.n--
	b.mu.Unlock()
	_ = w.c.Close()
	return true
}

// done gives the connection back unless a transaction or a pin holds it.
func (l *lease) done(bad bool) {
	if l.conn == nil || (l.tx != nil && !bad) || (l.pinned && !bad) {
		return
	}
	l.release(bad)
}

// release gives the connection and the share back; bad discards the backend.
func (l *lease) release(bad bool) {
	if l.conn == nil {
		return
	}
	c := l.conn
	if l.tx != nil {
		_ = l.tx.Rollback()
		l.tx = nil
	}
	if l.kind == kindStore && l.pinned {
		bad = true // a statement changed the session: no one else gets this backend
	}
	if !bad && l.kind == kindLock {
		uctx, cancel := context.WithTimeout(context.Background(), resetTimeout*4)
		_, err := c.ExecContext(uctx, `SELECT pg_advisory_unlock_all()`)
		cancel()
		bad = err != nil
	}
	if bad {
		_ = c.Raw(func(any) error { return driver.ErrBadConn })
	}
	if l.kind == kindStore && !bad && !l.pinned && l.s != nil {
		l.s.putWarm(l.quoted, c)
	} else {
		_ = c.Close()
	}
	l.conn = nil
	if l.held {
		l.held = false
		<-l.slot
	}
}

func (l *lease) querier(ctx context.Context) (querier, error) {
	c, err := l.take(ctx)
	if err != nil {
		return nil, err
	}
	if l.tx != nil {
		return l.tx, nil
	}
	return c, nil
}

// serve answers one request; false means the connection can serve no more.
func (l *lease) serve(ctx context.Context, m msg, st *link.Stream) bool {
	send := func(r msg) bool { return st.Send(ctx, r.bytes()) == nil }
	opctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l.cur.Store(&running{seq: m.seq, cancel: cancel})
	defer l.cur.Store(nil)

	if l.kind == kindStore && (m.op == opExec || m.op == opQuery || m.op == opBegin) {
		if err := permit(l.app, l.ns, m.ref); err != nil {
			return send(errMsg(err))
		}
	}
	switch m.op {
	case opExec, opQuery:
		if l.kind == kindLock && !lockOnly.MatchString(m.text) {
			return send(errMsg(errors.New("postgres: a lock connection runs only advisory-lock statements")))
		}
		if l.kind == kindStore && taints.MatchString(m.text) {
			l.pinned = true
		}
		args, err := readValues(m.blob)
		if err != nil {
			return send(errMsg(err))
		}
		anys := make([]any, len(args))
		for i, a := range args {
			anys[i] = a
		}
		q, err := l.querier(opctx)
		if err != nil {
			return send(errMsg(err))
		}
		if m.op == opExec {
			res, err := q.ExecContext(opctx, m.text, anys...)
			if err != nil {
				l.done(opctx.Err() != nil || isTransientConnErr(err))
				return send(errMsg(err))
			}
			n, _ := res.RowsAffected()
			l.done(false)
			return send(msg{op: opOK, n: n})
		}
		return l.query(opctx, ctx, q, m, anys, st)
	case opBegin:
		if l.kind != kindStore {
			return send(errMsg(errors.New("postgres: a lock connection has no transactions")))
		}
		c, err := l.take(ctx)
		if err != nil {
			return send(errMsg(err))
		}
		tx, err := c.BeginTx(ctx, &sql.TxOptions{Isolation: sql.IsolationLevel(m.n), ReadOnly: len(m.blob) > 0 && m.blob[0] == 1})
		if err != nil {
			l.done(true)
			return send(errMsg(err))
		}
		l.tx = tx
		return send(msg{op: opOK})
	case opCommit, opRollback:
		tx := l.tx
		if tx == nil {
			return send(errMsg(errors.New("postgres: no transaction")))
		}
		var err error
		if m.op == opCommit {
			err = tx.Commit()
		} else {
			err = tx.Rollback()
		}
		l.tx = nil
		l.done(err != nil)
		if err != nil {
			return send(errMsg(err))
		}
		return send(msg{op: opOK})
	}
	return send(errMsg(fmt.Errorf("postgres: unknown op %d", m.op)))
}

func (l *lease) query(opctx, ctx context.Context, q querier, m msg, args []any, st *link.Stream) bool {
	rows, err := q.QueryContext(opctx, m.text, args...)
	if err != nil {
		l.done(opctx.Err() != nil || isTransientConnErr(err))
		return st.Send(ctx, errMsg(err).bytes()) == nil
	}
	finish := func(r msg, bad bool) bool {
		_ = rows.Close()
		l.done(bad)
		return st.Send(ctx, r.bytes()) == nil
	}
	abandon := func() bool {
		_ = rows.Close()
		l.done(true)
		return false
	}
	cols, err := rows.Columns()
	if err != nil {
		return finish(errMsg(err), true)
	}
	names := append([]string(nil), cols...)
	if types, err := rows.ColumnTypes(); err == nil {
		for _, t := range types {
			names = append(names, t.DatabaseTypeName())
		}
	} else {
		names = append(names, make([]string, len(cols))...)
	}
	if st.Send(ctx, msg{op: opCols, blob: appendStrings(nil, names)}.bytes()) != nil {
		return abandon()
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	var batch []byte
	count := 0
	flush := func() bool {
		if count == 0 {
			return true
		}
		err := st.Send(ctx, msg{op: opRows, n: int64(count), blob: batch}.bytes())
		batch, count = nil, 0
		return err == nil
	}
	for rows.Next() {
		if opctx.Err() != nil {
			break
		}
		if err := rows.Scan(ptrs...); err != nil {
			return finish(errMsg(err), true)
		}
		batch = binaryAppendCount(batch, len(vals))
		for _, v := range vals {
			if batch, err = appendValue(batch, driver.Value(v)); err != nil {
				return finish(errMsg(err), true)
			}
		}
		count++
		if len(batch) >= batchBytes {
			if !flush() {
				return abandon()
			}
		}
	}
	if opctx.Err() != nil {
		return finish(errMsg(opctx.Err()), true)
	}
	if err := rows.Err(); err != nil {
		return finish(errMsg(err), true)
	}
	if !flush() {
		return abandon()
	}
	return finish(msg{op: opDone}, false)
}

// binaryAppendCount marks the start of a row: its width, so a reader can check it.
func binaryAppendCount(b []byte, n int) []byte {
	return append(b, byte(n>>8), byte(n))
}

package warehouse

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	link "hanzo.ai/cloud/internal/session"
)

// What one ask may cost the host.
const (
	maxSQL      = 1 << 20   // bytes of statement
	maxArgs     = 4096      // arguments of one statement
	maxBatch    = 20000     // rows of one batch
	maxResult   = 256 << 20 // bytes of one result sent
	rowsMsg     = 256 << 10 // bytes of rows in one message
	rowsPerMsg  = 1024
	defaultTime = time.Minute
	maxTime     = 5 * time.Minute

	hostSlots = 128 // statements at once on the whole host
	appSlots  = 32  // ... for one app
	orgSlots  = 16  // ... for one org (or one app's system work)
)

// Systems is the grants an app holds for statements no request stands behind: the
// host's own record, never anything the child sends.
type Systems func(app string) []string

// Server answers a child's statements from Store. Who asks is the session's peer (the
// app the host started) and the verified request's caller; a statement with neither a
// request nor a grant the app holds is refused.
type Server struct {
	st      Store
	systems Systems

	mu   sync.Mutex
	host int
	apps map[string]int
	orgs map[string]int
}

// New returns a server over st.
func New(st Store, systems Systems) *Server {
	return &Server{st: st, systems: systems, apps: map[string]int{}, orgs: map[string]int{}}
}

// Serve registers the service on srv.
func (s *Server) Serve(srv *link.Server) { srv.Handle(Service, s.handle) }

// take reserves one slot against the host, the app and the org; the returned function
// gives it back. It never waits: a host that is full says so.
func (s *Server) take(app, org string) (func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.host >= hostSlots || s.apps[app] >= appSlots || s.orgs[org] >= orgSlots {
		return nil, false
	}
	s.host++
	s.apps[app]++
	s.orgs[org]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.host--
		if s.apps[app]--; s.apps[app] == 0 {
			delete(s.apps, app)
		}
		if s.orgs[org]--; s.orgs[org] == 0 {
			delete(s.orgs, org)
		}
	}, true
}

func send(ctx context.Context, st *link.Stream, m *Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return st.Send(ctx, b)
}

func fail(ctx context.Context, st *link.Stream, code int, err error) {
	_ = send(ctx, st, &Msg{Kind: KindErr, Code: code, Err: err.Error()})
}

func (s *Server) handle(ctx context.Context, p link.Peer, open []byte, st *link.Stream) {
	var q Req
	if p.App == "" || json.Unmarshal(open, &q) != nil {
		fail(ctx, st, CodeBad, errors.New("not a request"))
		return
	}
	// The org the ask counts against is the verified request's. With no request the
	// ask must be under a grant the host recorded for this app.
	var org string
	if who, ok := st.Caller(); ok && who.Org != "" {
		org = who.Org
	} else if q.System != "" && slices.Contains(s.systems(p.App), q.System) {
		org = "system:" + p.App + ":" + q.System
	} else {
		fail(ctx, st, CodeForbidden, errors.New("a statement needs a verified request or a system grant the app holds"))
		return
	}
	release, ok := s.take(p.App, org)
	if !ok {
		fail(ctx, st, CodeBusy, errors.New("the host has no capacity for this app or org now"))
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	// The statement and its arguments are the stream's first message, and a batch's
	// rows the ones after it, each bounded before it is held.
	if q.Op != OpReady && q.Op != OpWait && q.SQL == "" {
		raw, err := st.Recv(ctx)
		var body Req
		if err != nil || json.Unmarshal(raw, &body) != nil {
			fail(ctx, st, CodeBad, errors.New("no statement"))
			return
		}
		q.SQL, q.Args, q.Rows, q.More = body.SQL, body.Args, body.Rows, body.More
		for q.More {
			raw, err := st.Recv(ctx)
			var more Req
			if err != nil || json.Unmarshal(raw, &more) != nil {
				fail(ctx, st, CodeBad, errors.New("a batch ended early"))
				return
			}
			if len(q.Rows)+len(more.Rows) > maxBatch {
				fail(ctx, st, CodeBad, errors.New("the batch is over the rows one statement may carry"))
				return
			}
			q.Rows, q.More = append(q.Rows, more.Rows...), more.More
		}
	}
	if len(q.SQL) > maxSQL || len(q.Args) > maxArgs || len(q.Rows) > maxBatch {
		fail(ctx, st, CodeBad, errors.New("the statement is over a bound"))
		return
	}
	switch q.Op {
	case OpReady:
		_ = send(ctx, st, &Msg{Kind: KindDone, Yes: s.st.Ready()})
	case OpWait:
		if err := s.st.Wait(ctx); err != nil {
			fail(ctx, st, CodeGone, err)
			return
		}
		_ = send(ctx, st, &Msg{Kind: KindDone, Yes: true})
	case OpExec:
		args, err := decodeAll(q.Args)
		if err != nil {
			fail(ctx, st, CodeBad, err)
			return
		}
		if err := s.st.Exec(ctx, q.SQL, args...); err != nil {
			fail(ctx, st, codeOf(err), err)
			return
		}
		_ = send(ctx, st, &Msg{Kind: KindDone, N: 1})
	case OpBatch:
		rows := make([][]any, len(q.Rows))
		for i, r := range q.Rows {
			var err error
			if rows[i], err = decodeAll(r); err != nil {
				fail(ctx, st, CodeBad, err)
				return
			}
		}
		n, err := s.st.Batch(ctx, q.SQL, rows)
		if err != nil {
			fail(ctx, st, codeOf(err), err)
			return
		}
		_ = send(ctx, st, &Msg{Kind: KindDone, N: n})
	case OpQuery:
		s.query(ctx, st, &q)
	default:
		fail(ctx, st, CodeBad, errors.New("unknown operation"))
	}
}

func codeOf(err error) int {
	if errors.Is(err, ErrUnavailable) {
		return CodeGone
	}
	if errors.Is(err, ErrUnknown) {
		return CodeUnknown
	}
	return CodeFailed
}

// query streams the result: one header, then rows in messages of bounded size. A
// message waits for the reader's credit, so the host holds one message of a result
// of any length, and a reader that stops stops the read.
func (s *Server) query(ctx context.Context, st *link.Stream, q *Req) {
	args, err := decodeAll(q.Args)
	if err != nil {
		fail(ctx, st, CodeBad, err)
		return
	}
	rs, err := s.st.Rows(ctx, q.SQL, args...)
	if err != nil {
		fail(ctx, st, codeOf(err), err)
		return
	}
	defer rs.Close()
	// The first message names the columns and their types and carries the first rows; a
	// result that ends within it is that one message, with Last set.
	head := &Msg{Kind: KindHead, Cols: rs.Columns()}
	var batch [][]Val
	size, total := 0, 0
	sent := false
	flush := func(last bool) bool {
		m := &Msg{Kind: KindRows, Rows: batch, Last: last}
		if !sent {
			m.Kind, m.Cols, m.Types = KindHead, head.Cols, head.Types
			sent = true
		}
		err := send(ctx, st, m)
		batch, size = batch[:0], 0
		return err == nil
	}
	for rs.Next() {
		vs := rs.Values()
		row := make([]Val, len(vs))
		before := size
		for i, v := range vs {
			if row[i], err = encode(v); err != nil {
				fail(ctx, st, CodeFailed, err)
				return
			}
			size += len(row[i].V) + 16
		}
		if !sent && head.Types == nil {
			for _, v := range row {
				head.Types = append(head.Types, v.T)
			}
		}
		for i := range row {
			row[i].T = "" // the header names each column's type once
		}
		batch = append(batch, row)
		total += size - before
		if total > maxResult {
			fail(ctx, st, CodeFailed, errors.New("the result is over the size one statement may return"))
			return
		}
		if size >= rowsMsg || len(batch) >= rowsPerMsg {
			if !flush(false) {
				return
			}
		}
	}
	if err := rs.Err(); err != nil {
		fail(ctx, st, codeOf(err), err)
		return
	}
	if !flush(true) {
		return
	}
}

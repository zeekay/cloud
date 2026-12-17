package warehouse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	link "hanzo.ai/cloud/internal/session"
)

// Opener opens a stream to one of the host's services; *session.Conn is one.
type Opener interface {
	Open(ctx context.Context, service string, open []byte) (*link.Stream, error)
}

// Remote is a child's warehouse: every statement is a stream to the host, on the
// session the child already has. There is no connection of the child's own, and
// nothing is retried.
type Remote struct{ conn Opener }

var _ Store = (*Remote)(nil)

// NewRemote returns the warehouse reached over conn.
func NewRemote(conn Opener) *Remote { return &Remote{conn: conn} }

func (r *Remote) open(ctx context.Context, q *Req) (*link.Stream, error) {
	// A statement with a request behind it names that request; one without (a schema
	// at startup, a refresh loop) runs under the app's background grant, which the
	// host serves only to an app it recorded as holding it.
	if link.RefOf(ctx) == "" {
		q.System = SystemGrant
	}
	q.All = AllOrgs(ctx)
	// A statement that fits one open frame goes in it, and costs no further message;
	// a larger one opens with only the operation and sends the rest as messages.
	whole, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	small := len(whole) <= openRoom
	head := whole
	if !small {
		if head, err = json.Marshal(&Req{Op: q.Op, System: q.System, All: q.All}); err != nil {
			return nil, err
		}
	}
	st, err := r.conn.Open(ctx, Service, head)
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	if small {
		return st, nil
	}
	// The statement, then the rows in messages of bounded size.
	body := &Req{SQL: q.SQL, Args: q.Args}
	rows := q.Rows
	for {
		n, size := 0, 0
		for n < len(rows) && size < rowsMsg {
			for _, v := range rows[n] {
				size += len(v.V) + len(v.T) + 16
			}
			n++
		}
		body.Rows, rows = rows[:n], rows[n:]
		body.More = len(rows) > 0
		b, err := json.Marshal(body)
		if err == nil {
			err = st.Send(ctx, b)
		}
		if err != nil {
			st.Reset("send failed")
			return nil, errors.Join(ErrUnavailable, err)
		}
		if !body.More {
			return st, nil
		}
		body = &Req{}
	}
}

// next reads the host's next message, turning a failure it reported into an error and
// a stream that broke into ErrUnknown.
func next(ctx context.Context, st *link.Stream) (*Msg, error) {
	raw, err := st.Recv(ctx)
	if err != nil {
		return nil, errors.Join(ErrUnknown, err)
	}
	var m Msg
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.Join(ErrUnknown, err)
	}
	if m.Kind == KindErr {
		return nil, &Error{Code: m.Code, Msg: m.Err, Applied: m.N}
	}
	return &m, nil
}

// one runs a statement that is answered once.
func (r *Remote) one(ctx context.Context, q *Req) (*Msg, error) {
	st, err := r.open(ctx, q)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	stop := st.Bind(ctx)
	defer stop()
	return next(ctx, st)
}

func (r *Remote) Ready() bool {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	m, err := r.one(ctx, &Req{Op: OpReady, System: SystemGrant})
	return err == nil && m.Yes
}

func (r *Remote) Wait(ctx context.Context) error {
	_, err := r.one(ctx, &Req{Op: OpWait, System: SystemGrant})
	return err
}

func (r *Remote) Exec(ctx context.Context, stmt string, args ...any) error {
	a, err := encodeAll(args)
	if err != nil {
		return err
	}
	_, err = r.one(ctx, &Req{Op: OpExec, SQL: stmt, Args: a})
	return err
}

func (r *Remote) Batch(ctx context.Context, stmt string, rows [][]any) (int, error) {
	enc := make([][]Val, len(rows))
	for i, row := range rows {
		var err error
		if enc[i], err = encodeAll(row); err != nil {
			return 0, err
		}
	}
	m, err := r.one(ctx, &Req{Op: OpBatch, SQL: stmt, Rows: enc})
	if err != nil {
		return 0, err
	}
	return m.N, nil
}

func (r *Remote) Query(ctx context.Context, q string, args ...any) ([]map[string]any, error) {
	rs, err := r.Rows(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return Collect(rs)
}

type remoteRows struct {
	ctx   context.Context
	st    *link.Stream
	stop  func() bool
	cols  []string
	types []reflect.Type
	buf   [][]Val
	cur   []any
	err   error
	done  bool
	once  sync.Once
}

func (r *Remote) Rows(ctx context.Context, q string, args ...any) (Rows, error) {
	a, err := encodeAll(args)
	if err != nil {
		return nil, err
	}
	st, err := r.open(ctx, &Req{Op: OpQuery, SQL: q, Args: a})
	if err != nil {
		return nil, err
	}
	rr := &remoteRows{ctx: ctx, st: st, stop: st.Bind(ctx)}
	m, err := next(ctx, st)
	if err != nil {
		rr.Close()
		return nil, err
	}
	if m.Kind != KindHead {
		rr.Close()
		return nil, errors.Join(ErrUnknown, errors.New("warehouse: no header"))
	}
	rr.buf, rr.done = m.Rows, m.Last
	rr.cols = m.Cols
	for _, t := range m.Types {
		ty, err := typeOf(t)
		if err != nil {
			rr.Close()
			return nil, err
		}
		rr.types = append(rr.types, ty)
	}
	return rr, nil
}

func (r *remoteRows) Columns() []string { return r.cols }

func (r *remoteRows) Next() bool {
	for len(r.buf) == 0 {
		if r.done || r.err != nil {
			return false
		}
		m, err := next(r.ctx, r.st)
		if err != nil {
			r.err = err
			return false
		}
		switch m.Kind {
		case KindRows:
			r.buf, r.done = m.Rows, m.Last
		default:
			r.err = errors.Join(ErrUnknown, fmt.Errorf("warehouse: unexpected %q", m.Kind))
			return false
		}
	}
	row := r.buf[0]
	r.buf = r.buf[1:]
	r.cur = make([]any, len(row))
	for i, v := range row {
		if i >= len(r.types) {
			r.err = errors.New("warehouse: a row wider than its header")
			return false
		}
		p := reflect.New(r.types[i])
		if err := json.Unmarshal(v.V, p.Interface()); err != nil {
			r.err = err
			return false
		}
		r.cur[i] = p.Elem().Interface()
	}
	return true
}

func (r *remoteRows) Values() []any { return r.cur }
func (r *remoteRows) Err() error    { return r.err }

// Close ends the read. One that is not at its end resets the stream, which ends the
// host's statement with it.
func (r *remoteRows) Close() error {
	r.once.Do(func() {
		r.stop()
		if !r.done {
			r.st.Reset("closed")
		} else {
			_ = r.st.Close()
		}
	})
	return nil
}

// callTimeout bounds a question that has no context of its own (Ready).
const callTimeout = 5 * time.Second

// openRoom is what of an open frame (32 KiB) the statement may take, leaving room for
// the frame's own fields.
const openRoom = 28 << 10

// Purge deletes from an enrolled table the rows of the verified request's org that
// match where (a condition with ? placeholders); the host adds the org itself.
func (r *Remote) Purge(ctx context.Context, table, where string, args ...any) error {
	a, err := encodeAll(args)
	if err != nil {
		return err
	}
	_, err = r.one(ctx, &Req{Op: OpPurge, Table: table, Where: where, Args: a})
	return err
}

// DropPartition drops the partition (org, rest...) of an enrolled table, the org being
// the verified request's.
func (r *Remote) DropPartition(ctx context.Context, table string, rest ...any) error {
	a, err := encodeAll(rest)
	if err != nil {
		return err
	}
	_, err = r.one(ctx, &Req{Op: OpDropPart, Table: table, Args: a})
	return err
}

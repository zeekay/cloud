package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	link "hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/sdk/coord"
)

// memberReuse is how long one read of the live set answers every child that asks
// for it. Each child reads the set every few seconds; one read in a quarter second
// serves them all and is well inside the set's skew.
const memberReuse = 250 * time.Millisecond

var (
	errTooMany = errors.New("relay: this stream listens on as many channels as it may")
	errClosed  = errors.New("relay: the stream has ended")
)

// Server answers a deployment's children from the host's one KV connection set.
type Server struct {
	b      coord.Backend
	vals   coord.Valued
	prefix string
	spaces Spaces
	hub    *hub
	host   chan struct{} // the host's open operations
	apps   sync.Map      // app -> chan struct{}: that app's open operations

	mu  sync.Mutex
	set map[string]*members
}

const (
	// hostInflight and appInflight bound the operations open at once, so a flood
	// from one app is refused its own excess and the host's goroutines stay bounded.
	hostInflight = 1024
	appInflight  = 64
	// memberSets bounds the live-set reads kept; only the live set itself and a
	// handful of presence lengths are ever asked for.
	memberSets = 8
)

type members struct {
	mu   sync.Mutex
	at   time.Time
	recs []coord.Record
}

// New answers for b and bus. prefix is the start of every key and channel the
// deployment's Coords use (coord.Coord.Prefix); a key or channel outside it is
// refused. A nil bus answers publishes and subscriptions with Unavailable.
func New(b coord.Backend, bus coord.Bus, prefix string, spaces Spaces) *Server {
	vals, _ := b.(coord.Valued)
	s := &Server{b: b, vals: vals, prefix: prefix, spaces: spaces, host: make(chan struct{}, hostInflight), set: map[string]*members{}}
	if bus != nil {
		s.hub = newHub(bus)
	}
	return s
}

// Serve registers the server's two services on the host's session server.
func (s *Server) Serve(srv *link.Server) {
	srv.Handle(ServiceKV, s.KV)
	srv.Handle(ServiceBus, s.Bus)
}

// slot takes an open-operation slot for app, or reports that the app or the host has
// none to give.
func (s *Server) slot(app string) (release func(), ok bool) {
	v, _ := s.apps.LoadOrStore(app, make(chan struct{}, appInflight))
	a := v.(chan struct{})
	select {
	case a <- struct{}{}:
	default:
		return nil, false
	}
	select {
	case s.host <- struct{}{}:
	default:
		<-a
		return nil, false
	}
	return func() { <-a; <-s.host }, true
}

func refuse(code int, err error) *Answer {
	return &Answer{Code: code, Err: err.Error()}
}

func fault(err error) *Answer {
	if errors.Is(err, coord.ErrUnavailable) {
		return refuse(CodeUnavailable, coord.ErrUnavailable)
	}
	return refuse(CodeFailed, err)
}

func ms(d time.Duration) int64 { return d.Milliseconds() }

func dur(n int64) time.Duration { return time.Duration(n) * time.Millisecond }

// KV answers one question.
func (s *Server) KV(ctx context.Context, p link.Peer, open []byte, st *link.Stream) {
	who, has := st.Caller()
	var in Ask
	var out *Answer
	switch release, ok := s.slot(p.App); {
	case p.App == "":
		out = refuse(CodeForbidden, errors.New("relay: no app is named for this process"))
	case !ok:
		out = refuse(CodeBusy, errors.New("relay: too many questions open"))
	default:
		defer release()
		if err := json.Unmarshal(open, &in); err != nil {
			out = refuse(CodeBad, errors.New("relay: unreadable question"))
		} else {
			out = s.ask(ctx, p.App, who, has, &in)
		}
	}
	b, _ := json.Marshal(out)
	_ = st.Send(ctx, b)
}

func bad(why string) *Answer { return refuse(CodeBad, errors.New("relay: "+why)) }

func denied() *Answer {
	return refuse(CodeForbidden, errors.New("relay: this app does not coordinate under that name"))
}

// ask validates one question, then runs it. Nothing reaches the KV unless the app
// the kernel named for the process owns every key and every length is in bounds.
func (s *Server) ask(ctx context.Context, app string, who link.Caller, has bool, in *Ask) *Answer {
	switch in.Method {
	case AskJoin, AskLeave:
		// The live set is the pod root's to write; a child reads it.
		return refuse(CodeForbidden, errors.New("relay: only the pod's root writes the live set"))
	case AskMembers:
		if !s.membersKey(in.Key) || !okTime(in.TTL) {
			return denied()
		}
		recs, err := s.members(ctx, in.Key, dur(in.TTL))
		if err != nil {
			return fault(err)
		}
		return &Answer{Records: recs}
	}
	if in.Method == AskPing {
		if s.vals == nil {
			return refuse(CodeUnavailable, coord.ErrNoValues)
		}
		if err := s.vals.Ping(ctx); err != nil {
			return fault(err)
		}
		return &Answer{}
	}
	if in.Tenant {
		// The tenant part of the key is the verified request's org, built here. The
		// child sends the name and what follows it, never the org.
		if !has || who.Org == "" || in.Key == "" || !strings.HasSuffix(in.Key, ":") {
			return refuse(CodeForbidden, errors.New("relay: a tenant's key is built from the verified request"))
		}
		in.Key += who.Org
	}
	keys := in.Keys
	if in.Key != "" {
		keys = append(append([]string(nil), keys...), in.Key)
	}
	if !okKeys(keys...) || len(in.ID) > maxID {
		return bad("keys are empty, too many or too long")
	}
	for _, k := range keys {
		if !s.permitsKey(app, k) {
			return denied()
		}
		if !s.tenantOK(k, who, has, in.Tenant) {
			return refuse(CodeForbidden, errors.New("relay: a tenant's key needs the verified request of that tenant"))
		}
	}
	single := in.Key != "" && len(in.Keys) == 0
	switch in.Method {
	case AskGet, AskSet, AskRenew, AskRelease:
		if !single || s.vals == nil || len(in.Val) > maxMsg || !strings.HasPrefix(in.Key, s.prefix+"val:") {
			return bad("a value is one key under val, and a value")
		}
		if in.Method != AskGet && in.Method != AskRelease && !okTime(in.TTL) {
			return bad("a value has a lifetime")
		}
		switch in.Method {
		case AskGet:
			v, ok, err := s.vals.Get(ctx, in.Key)
			if err != nil {
				return fault(err)
			}
			return &Answer{OK: ok, Val: v}
		case AskSet:
			if err := s.vals.Set(ctx, in.Key, in.Val, dur(in.TTL)); err != nil {
				return fault(err)
			}
			return &Answer{}
		case AskRenew:
			ok, err := s.vals.Renew(ctx, in.Key, in.Val, dur(in.TTL))
			if err != nil {
				return fault(err)
			}
			return &Answer{OK: ok}
		default:
			if err := s.vals.Release(ctx, in.Key, in.Val); err != nil {
				return fault(err)
			}
			return &Answer{}
		}
	case AskSpend:
		if single || len(in.Scales) != len(in.Keys) || in.N < 0 || in.N > maxWindow || !okTime(in.Period) {
			return bad("a spend is keys, a scale for each, a limit and a period")
		}
		left, at, err := s.b.Spend(ctx, in.Keys, in.Scales, in.N, dur(in.Period))
		if err != nil {
			return fault(err)
		}
		return &Answer{N: int64(left), At: at.UnixMilli()}
	case AskTake:
		if !single || in.N < 0 || in.N > maxWindow {
			return bad("a take is one key and a rate")
		}
		ok, err := s.b.Take(ctx, in.Key, in.N)
		if err != nil {
			return fault(err)
		}
		return &Answer{OK: ok}
	case AskOnce:
		if !single || !okTime(in.TTL) {
			return bad("a once is one key and a lifetime")
		}
		ok, err := s.b.Once(ctx, in.Key, dur(in.TTL))
		if err != nil {
			return fault(err)
		}
		return &Answer{OK: ok}
	case AskCommit:
		if !single || in.ID == "" || in.Cents < 0 || in.Cents > maxCents || !okTime(in.TTL) {
			return bad("a hold is one key, an id, an amount and a lifetime")
		}
		n, err := s.b.Commit(ctx, in.Key, in.ID, in.Cents, dur(in.TTL))
		if err != nil {
			return fault(err)
		}
		return &Answer{N: n}
	case AskUncommit:
		if !single || in.ID == "" || in.Cents < 0 || in.Cents > maxCents {
			return bad("a release is one key, an id and an amount")
		}
		if err := s.b.Uncommit(ctx, in.Key, in.ID, in.Cents); err != nil {
			return fault(err)
		}
		return &Answer{}
	case AskCommitted:
		if !single {
			return bad("holds are read under one key")
		}
		n, err := s.b.Committed(ctx, in.Key)
		if err != nil {
			return fault(err)
		}
		return &Answer{N: n}
	case AskQuota:
		if single || len(in.Limits) != len(in.Keys) || len(in.TTLs) != len(in.Keys) {
			return bad("a quota is keys with a limit and a lifetime each")
		}
		ttls := make([]time.Duration, len(in.TTLs))
		for i, t := range in.TTLs {
			if !okTime(t) || in.Limits[i] < 0 || in.Limits[i] > maxWindow {
				return bad("a quota limit or lifetime is out of bounds")
			}
			ttls[i] = dur(t)
		}
		counts, resets, ok, err := s.b.Quota(ctx, in.Keys, in.Limits, ttls)
		if err != nil {
			return fault(err)
		}
		out := &Answer{Ints: counts, OK: ok}
		for _, r := range resets {
			out.TTLs = append(out.TTLs, ms(r))
		}
		return out
	case AskCounted:
		if single {
			return bad("counts are read under keys")
		}
		counts, err := s.b.Counted(ctx, in.Keys)
		if err != nil {
			return fault(err)
		}
		return &Answer{Ints: counts}
	case AskUnquota:
		if single {
			return bad("a quota is given back under keys")
		}
		if err := s.b.Unquota(ctx, in.Keys); err != nil {
			return fault(err)
		}
		return &Answer{}
	case AskSpan:
		if !single || in.Length <= 0 || in.Length > int64(maxSpan/time.Second) || in.Now <= 0 {
			return bad("a span is one key, a start and a length")
		}
		start, err := s.b.Span(ctx, in.Key, in.Now, in.Length, in.Open)
		if err != nil {
			return fault(err)
		}
		return &Answer{N: start}
	}
	return bad(fmt.Sprintf("no such question %q", in.Method))
}

// members reads the live set once for every child that asks within memberReuse.
func (s *Server) members(ctx context.Context, set string, ttl time.Duration) ([]coord.Record, error) {
	id := set + "|" + ttl.String()
	s.mu.Lock()
	m := s.set[id]
	if m == nil {
		if len(s.set) >= memberSets {
			s.mu.Unlock()
			return s.b.Members(ctx, set, ttl) // not kept: the cache holds the few lengths the pod uses
		}
		m = &members{}
		s.set[id] = m
	}
	s.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.at.IsZero() && time.Since(m.at) < memberReuse {
		return m.recs, nil
	}
	recs, err := s.b.Members(ctx, set, ttl)
	if err != nil {
		return nil, err
	}
	m.at, m.recs = time.Now(), recs
	return recs, nil
}

// Bus serves one child's use of the bus until it closes the stream or ends.
//
// Commands are taken one at a time in the order the child sent them: a listen and its
// end are never reordered, and a stream that has ended refuses a listen that was
// still on its way. A publish is the one command that runs beside the others, and it
// is never repeated: the child hears one answer, or learns it did not get one.
func (s *Server) Bus(ctx context.Context, p link.Peer, _ []byte, st *link.Stream) {
	if s.hub == nil {
		_ = send(ctx, st, &Event{Kind: EventDone, Code: CodeUnavailable, Err: coord.ErrUnavailable.Error()})
		return
	}
	if p.App == "" {
		_ = send(ctx, st, &Event{Kind: EventDone, Code: CodeForbidden, Err: "relay: no app is named for this process"})
		return
	}
	sb := newSub()
	defer s.hub.drop(sb)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// One writer sends what the child is owed, so a child that reads slowly stalls
	// this goroutine and nothing else; what piles up behind it is bounded in sub and
	// in the host's total.
	out := make(chan Event, 16)
	go func() {
		defer cancel()
		for {
			var evs []Event
			select {
			case <-ctx.Done():
				return
			case ev := <-out:
				evs = append(evs, ev)
			case <-sb.wake:
				evs = s.hub.take(sb)
			}
			for _, ev := range evs {
				if send(ctx, st, &ev) != nil {
					return
				}
			}
		}
	}()
	reply := func(ev Event) {
		select {
		case out <- ev:
		case <-ctx.Done():
		}
	}
	refused := func(seq uint64, a *Answer) { reply(Event{Kind: EventDone, Seq: seq, Code: a.Code, Err: a.Err}) }
	for {
		raw, err := st.Recv(ctx)
		if err != nil {
			return
		}
		var c Command
		if json.Unmarshal(raw, &c) != nil || len(c.Channel) > maxKey || len(c.Msg) > maxMsg {
			reply(Event{Kind: EventDone, Code: CodeBad, Err: "relay: unreadable command"})
			continue
		}
		if !s.permitsChannel(p.App, c.Channel) {
			refused(c.Seq, denied())
			continue
		}
		switch c.Do {
		case DoPub:
			release, ok := s.slot(p.App)
			if !ok {
				refused(c.Seq, refuse(CodeBusy, errors.New("relay: too many operations open")))
				continue
			}
			go func() {
				defer release()
				n, err := s.hub.bus.Publish(ctx, c.Channel, c.Msg)
				ev := Event{Kind: EventDone, Seq: c.Seq, N: n}
				if err != nil {
					a := fault(err)
					ev.Code, ev.Err = a.Code, a.Err
				}
				reply(ev)
			}()
		case DoSub:
			ev := Event{Kind: EventDone, Seq: c.Seq}
			if err := s.hub.listen(sb, c.Channel); err != nil {
				a := fault(err)
				if errors.Is(err, errTooMany) {
					a = refuse(CodeBusy, err)
				}
				ev.Code, ev.Err = a.Code, a.Err
			}
			reply(ev)
		case DoUnsub:
			s.hub.unlisten(sb, c.Channel)
			reply(Event{Kind: EventDone, Seq: c.Seq})
		default:
			refused(c.Seq, bad("no such command"))
		}
	}
}

func send(ctx context.Context, st *link.Stream, ev *Event) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return st.Send(ctx, b)
}

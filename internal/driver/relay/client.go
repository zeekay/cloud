package relay

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	link "hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/sdk/coord"
)

// callTimeout bounds one question to the host, which itself bounds its question
// to the KV.
const callTimeout = time.Second

// ErrUnknown is the error of a question that was sent and whose answer was lost: a
// write it carried may or may not have been applied. Nothing here asks again.
var ErrUnknown = errors.New("relay: the answer was lost, so whether the question was applied is not known")

// Client is a plugin's Backend and Bus: every question goes to the host on the
// session the plugin holds with it, and no connection to the KV is made here.
type Client struct {
	via Opener

	mu      sync.Mutex
	bus     *busConn
	subs    map[string][]*listener
	closed  bool
	tending bool
}

type listener struct {
	deliver func([]byte)
	gap     func()
}

var (
	_ coord.Backend = (*Client)(nil)
	_ coord.Valued  = (*Client)(nil)
	_ coord.Bus     = (*Client)(nil)
)

// NewClient answers over the streams via opens.
func NewClient(via Opener) *Client {
	return &Client{via: via, subs: map[string][]*listener{}}
}

// answered turns a refusal into what the Backend promises: a KV that did not
// answer is coord.ErrUnavailable, as it is when the KV is asked directly.
func refusal(code int, msg string) error {
	if code == CodeUnavailable {
		return coord.ErrUnavailable
	}
	return errors.New(msg)
}

func (c *Client) ask(ctx context.Context, in *Ask) (*Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	b, _ := json.Marshal(in)
	st, err := c.via.Open(ctx, ServiceKV, b)
	if err != nil {
		return nil, errors.Join(coord.ErrUnavailable, err)
	}
	defer st.Close()
	raw, err := st.Recv(ctx)
	if err != nil {
		// The question went and the answer did not come back. Whether it was applied is
		// not known, so it is not asked again.
		return nil, errors.Join(coord.ErrUnavailable, ErrUnknown, err)
	}
	var a Answer
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, errors.Join(coord.ErrUnavailable, ErrUnknown, err)
	}
	if a.Code != 0 {
		return nil, refusal(a.Code, a.Err)
	}
	return &a, nil
}

func (c *Client) Join(context.Context, string, coord.Record, time.Duration, bool) (*coord.Record, error) {
	return nil, errors.New("relay: only the pod's root joins the live set")
}

func (c *Client) Leave(context.Context, string, string, string) error {
	return errors.New("relay: only the pod's root leaves the live set")
}

func (c *Client) Members(ctx context.Context, set string, ttl time.Duration) ([]coord.Record, error) {
	a, err := c.ask(ctx, &Ask{Method: AskMembers, Key: set, TTL: ms(ttl)})
	if err != nil {
		return nil, err
	}
	return a.Records, nil
}

func (c *Client) Spend(ctx context.Context, keys []string, scales []int, limit int, period time.Duration) (int, time.Time, error) {
	a, err := c.ask(ctx, &Ask{Method: AskSpend, Keys: keys, Scales: scales, N: limit, Period: ms(period)})
	if err != nil {
		return 0, time.Time{}, err
	}
	return int(a.N), time.UnixMilli(a.At), nil
}

func (c *Client) Take(ctx context.Context, key string, perMin int) (bool, error) {
	a, err := c.ask(ctx, &Ask{Method: AskTake, Key: key, N: perMin})
	if err != nil {
		return false, err
	}
	return a.OK, nil
}

func (c *Client) Once(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	a, err := c.ask(ctx, &Ask{Method: AskOnce, Key: key, TTL: ms(ttl)})
	if err != nil {
		return false, err
	}
	return a.OK, nil
}

func (c *Client) Commit(ctx context.Context, key, id string, cents int64, ttl time.Duration) (int64, error) {
	a, err := c.ask(ctx, tenantAsk(&Ask{Method: AskCommit, Key: key, ID: id, Cents: cents, TTL: ms(ttl)}))
	if err != nil {
		return 0, err
	}
	return a.N, nil
}

func (c *Client) Uncommit(ctx context.Context, key, id string, cents int64) error {
	_, err := c.ask(ctx, tenantAsk(&Ask{Method: AskUncommit, Key: key, ID: id, Cents: cents}))
	return err
}

func (c *Client) Committed(ctx context.Context, key string) (int64, error) {
	a, err := c.ask(ctx, tenantAsk(&Ask{Method: AskCommitted, Key: key}))
	if err != nil {
		return 0, err
	}
	return a.N, nil
}

func (c *Client) Quota(ctx context.Context, keys []string, limits []int, ttls []time.Duration) ([]int, []time.Duration, bool, error) {
	in := &Ask{Method: AskQuota, Keys: keys, Limits: limits}
	for _, t := range ttls {
		in.TTLs = append(in.TTLs, ms(t))
	}
	a, err := c.ask(ctx, in)
	if err != nil {
		return nil, nil, false, err
	}
	resets := make([]time.Duration, len(a.TTLs))
	for i, t := range a.TTLs {
		resets[i] = dur(t)
	}
	return a.Ints, resets, a.OK, nil
}

func (c *Client) Counted(ctx context.Context, keys []string) ([]int, error) {
	a, err := c.ask(ctx, &Ask{Method: AskCounted, Keys: keys})
	if err != nil {
		return nil, err
	}
	return a.Ints, nil
}

func (c *Client) Unquota(ctx context.Context, keys []string) error {
	_, err := c.ask(ctx, &Ask{Method: AskUnquota, Keys: keys})
	return err
}

func (c *Client) Span(ctx context.Context, key string, now, length int64, open bool) (int64, error) {
	a, err := c.ask(ctx, &Ask{Method: AskSpan, Key: key, Now: now, Length: length, Open: open})
	if err != nil {
		return 0, err
	}
	return a.N, nil
}

func (c *Client) Get(ctx context.Context, key string) ([]byte, bool, error) {
	a, err := c.ask(ctx, &Ask{Method: AskGet, Key: key})
	if err != nil {
		return nil, false, err
	}
	return a.Val, a.OK, nil
}

func (c *Client) Set(ctx context.Context, key string, val []byte, ttl time.Duration) error {
	_, err := c.ask(ctx, &Ask{Method: AskSet, Key: key, Val: val, TTL: ms(ttl)})
	return err
}

func (c *Client) Renew(ctx context.Context, key string, val []byte, ttl time.Duration) (bool, error) {
	a, err := c.ask(ctx, &Ask{Method: AskRenew, Key: key, Val: val, TTL: ms(ttl)})
	if err != nil {
		return false, err
	}
	return a.OK, nil
}

func (c *Client) Release(ctx context.Context, key string, val []byte) error {
	_, err := c.ask(ctx, &Ask{Method: AskRelease, Key: key, Val: val})
	return err
}

func (c *Client) Ping(ctx context.Context) error {
	_, err := c.ask(ctx, &Ask{Method: AskPing})
	return err
}

// Exact is false: the host knows how many pods received a message, not how many
// of the deployment's children, so a question asked over this bus learns who
// listens from the listeners (coord's ack).
func (c *Client) Exact() bool { return false }

// busConn is the child's one bus stream.
type busConn struct {
	st      *link.Stream
	sendMu  sync.Mutex
	mu      sync.Mutex
	seq     uint64
	pending map[uint64]chan Event
	dead    chan struct{}
}

func (b *busConn) say(ctx context.Context, cmd Command) (Event, error) {
	b.mu.Lock()
	b.seq++
	cmd.Seq = b.seq
	ch := make(chan Event, 1)
	b.pending[cmd.Seq] = ch
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.pending, cmd.Seq)
		b.mu.Unlock()
	}()
	raw, _ := json.Marshal(cmd)
	b.sendMu.Lock()
	err := b.st.Send(ctx, raw)
	b.sendMu.Unlock()
	if err != nil {
		return Event{}, err
	}
	select {
	case ev := <-ch:
		return ev, nil
	case <-b.dead:
		return Event{}, coord.ErrUnavailable
	case <-ctx.Done():
		return Event{}, ctx.Err()
	}
}

// conn is the bus stream, opened if there is none.
func (c *Client) conn(ctx context.Context) (*busConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, coord.ErrUnavailable
	}
	if b := c.bus; b != nil {
		select {
		case <-b.dead:
			c.bus = nil
		default:
			return b, nil
		}
	}
	st, err := c.via.Open(ctx, ServiceBus, nil)
	if err != nil {
		return nil, errors.Join(coord.ErrUnavailable, err)
	}
	b := &busConn{st: st, pending: map[uint64]chan Event{}, dead: make(chan struct{})}
	c.bus = b
	go c.read(b)
	return b, nil
}

// read carries what the host sends to the listeners until the stream ends.
func (c *Client) read(b *busConn) {
	defer func() {
		close(b.dead)
		_ = b.st.Close()
		c.mu.Lock()
		keep := !c.closed && len(c.subs) > 0 && !c.tending
		if keep {
			c.tending = true
		}
		c.mu.Unlock()
		if keep {
			go c.tend()
		}
	}()
	for {
		raw, err := b.st.Recv(context.Background())
		if err != nil {
			return
		}
		var ev Event
		if json.Unmarshal(raw, &ev) != nil {
			continue
		}
		switch ev.Kind {
		case EventDone:
			b.mu.Lock()
			ch := b.pending[ev.Seq]
			b.mu.Unlock()
			if ch != nil {
				ch <- ev
			}
		case EventMsg:
			for _, l := range c.listeners(ev.Channel) {
				l.deliver(ev.Msg)
			}
		case EventGap:
			c.tell(ev.Channel)
		}
	}
}

func (c *Client) listeners(channel string) []*listener {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*listener(nil), c.subs[channel]...)
}

func (c *Client) tell(channel string) {
	for _, l := range c.listeners(channel) {
		if l.gap != nil {
			l.gap()
		}
	}
}

// tend makes the bus stream again after it ended and listens again on every
// channel, telling each it has a gap: whatever was sent meanwhile is lost.
func (c *Client) tend() {
	pause := 100 * time.Millisecond
	for {
		c.mu.Lock()
		if c.closed || len(c.subs) == 0 {
			c.tending = false
			c.mu.Unlock()
			return
		}
		chans := make([]string, 0, len(c.subs))
		for ch := range c.subs {
			chans = append(chans, ch)
		}
		c.mu.Unlock()
		ok := true
		for _, ch := range chans {
			if err := c.listen(ch); err != nil {
				ok = false
				break
			}
		}
		if ok {
			c.mu.Lock()
			c.tending = false
			c.mu.Unlock()
			for _, ch := range chans {
				c.tell(ch)
			}
			return
		}
		time.Sleep(pause)
		pause = min(pause*2, 2*time.Second)
	}
}

func (c *Client) listen(channel string) error {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	b, err := c.conn(ctx)
	if err != nil {
		return err
	}
	ev, err := b.say(ctx, Command{Do: DoSub, Channel: channel})
	if err != nil {
		return errors.Join(coord.ErrUnavailable, err)
	}
	if ev.Code != 0 {
		return refusal(ev.Code, ev.Err)
	}
	return nil
}

// Publish sends msg on channel and answers how many connections the host's bus
// reports received it.
func (c *Client) Publish(ctx context.Context, channel string, msg []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	b, err := c.conn(ctx)
	if err != nil {
		return 0, err
	}
	ev, err := b.say(ctx, Command{Do: DoPub, Channel: channel, Msg: msg})
	if err != nil {
		return 0, errors.Join(coord.ErrUnavailable, ErrUnknown, err)
	}
	if ev.Code != 0 {
		return 0, refusal(ev.Code, ev.Err)
	}
	return ev.N, nil
}

// Subscribe listens on channel. It answers when the host has confirmed the
// deployment's subscription, so a message published after it returns is
// received. gap is called when messages may have been lost: the host dropped
// some this process was slow to collect, the host's own subscription was
// remade, or the stream to the host ended and was made again. A host that does
// not confirm in time leaves the subscription in place for when it does, and gap
// is called then.
func (c *Client) Subscribe(channel string, deliver func([]byte), gap func()) (func(), error) {
	l := &listener{deliver: deliver, gap: gap}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, coord.ErrUnavailable
	}
	first := len(c.subs[channel]) == 0
	c.subs[channel] = append(c.subs[channel], l)
	c.mu.Unlock()
	if first {
		if err := c.listen(channel); err != nil {
			c.mu.Lock()
			keep := !c.tending
			c.tending = true
			c.mu.Unlock()
			if keep {
				go c.tend()
			}
		}
	}
	return func() { c.leave(channel, l) }, nil
}

func (c *Client) leave(channel string, l *listener) {
	c.mu.Lock()
	ls := c.subs[channel]
	for i, x := range ls {
		if x == l {
			ls = append(ls[:i:i], ls[i+1:]...)
			break
		}
	}
	last := len(ls) == 0
	if last {
		delete(c.subs, channel)
	} else {
		c.subs[channel] = ls
	}
	b := c.bus
	c.mu.Unlock()
	if last && b != nil {
		ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
		_, _ = b.say(ctx, Command{Do: DoUnsub, Channel: channel})
		cancel()
	}
}

// Close ends the process's use of the bus.
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	b := c.bus
	c.bus = nil
	c.subs = map[string][]*listener{}
	c.mu.Unlock()
	if b != nil {
		_ = b.st.Close()
	}
}

// tenantAsk drops the org from a hold under a tenant name: the host puts back the one
// its verified request names, so a child cannot spell another tenant's key. The key
// the host builds is the key the Coord builds, so holds already live stay readable.
func tenantAsk(in *Ask) *Ask {
	i := strings.Index(in.Key, ":hold:")
	if i < 0 {
		return in
	}
	for _, n := range tenantNames {
		head := in.Key[:i+len(":hold:")] + n + ":"
		if strings.HasPrefix(in.Key, head) {
			in.Key, in.Tenant = head, true
		}
	}
	return in
}

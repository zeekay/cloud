package relay

import (
	"sync"
	"sync/atomic"

	"hanzo.ai/cloud/sdk/coord"
)

const (
	// queueMsgs and queueBytes bound what the host holds for one stream whose child
	// has not collected it. Past either, messages are dropped and the channel is
	// reported as a gap: a slow reader loses its own messages and delays nobody.
	queueMsgs  = 1024
	queueBytes = 8 << 20
	// maxChans bounds how many channels one stream may listen on, maxUpstream how
	// many the pod holds on the bus, and hostBytes what the host holds for every
	// stream together. Past hostBytes a message is dropped and the channel reported
	// as a gap, as it is past one stream's own bound.
	maxChans    = 256
	maxUpstream = 4096
	hostBytes   = 64 << 20
)

// hub fans one upstream subscription per channel out to the streams listening on
// it.
type hub struct {
	bus coord.Bus

	mu    sync.Mutex
	chans map[string]*upstream
	held  atomic.Int64 // bytes queued for every stream
}

// upstream is the pod's one subscription to a channel on the bus.
type upstream struct {
	ready  chan struct{} // closed when the bus has confirmed, or refused
	cancel func()
	err    error
	subs   map[*sub]struct{}
}

// sub is one child's bus stream: the channels it listens on and what is waiting
// to be sent to it.
type sub struct {
	mu     sync.Mutex
	closed bool // the stream ended: it listens on nothing more
	chans  map[string]struct{}
	q      []Event
	bytes  int
	gaps   map[string]struct{}
	wake   chan struct{} // buffered 1
}

func newHub(bus coord.Bus) *hub {
	return &hub{bus: bus, chans: map[string]*upstream{}}
}

func newSub() *sub {
	return &sub{chans: map[string]struct{}{}, gaps: map[string]struct{}{}, wake: make(chan struct{}, 1)}
}

func (s *sub) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// listen makes s a listener on channel and answers when the bus has confirmed the
// pod's subscription to it.
func (h *hub) listen(s *sub, channel string) error {
	h.mu.Lock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		h.mu.Unlock()
		return errClosed
	}
	if _, ok := s.chans[channel]; !ok && len(s.chans) >= maxChans {
		s.mu.Unlock()
		h.mu.Unlock()
		return errTooMany
	}
	u := h.chans[channel]
	if u == nil && len(h.chans) >= maxUpstream {
		s.mu.Unlock()
		h.mu.Unlock()
		return errTooMany
	}
	s.chans[channel] = struct{}{}
	s.mu.Unlock()
	first := u == nil
	if first {
		u = &upstream{ready: make(chan struct{}), subs: map[*sub]struct{}{}}
		h.chans[channel] = u
	}
	u.subs[s] = struct{}{}
	h.mu.Unlock()
	if first {
		cancel, err := h.bus.Subscribe(channel, func(m []byte) { h.deliver(channel, m) }, func() { h.lose(channel) })
		h.mu.Lock()
		u.cancel, u.err = cancel, err
		gone := h.chans[channel] != u // every listener left while the bus was confirming
		if err != nil && !gone {
			delete(h.chans, channel)
		}
		h.mu.Unlock()
		close(u.ready)
		if gone && cancel != nil {
			cancel()
		}
	}
	<-u.ready
	if u.err != nil {
		h.unlisten(s, channel)
		return u.err
	}
	return nil
}

// unlisten ends s's interest in channel; the last listener ends the pod's.
func (h *hub) unlisten(s *sub, channel string) {
	h.mu.Lock()
	s.mu.Lock()
	delete(s.chans, channel)
	s.mu.Unlock()
	var cancel func()
	if u := h.chans[channel]; u != nil {
		delete(u.subs, s)
		if len(u.subs) == 0 {
			delete(h.chans, channel)
			cancel = u.cancel
		}
	}
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// drop ends everything s listens on, and ends s: a listen still on its way finds it
// closed. What was queued for it is given back to the host's budget.
func (h *hub) drop(s *sub) {
	s.mu.Lock()
	s.closed = true
	h.held.Add(-int64(s.bytes))
	s.q, s.bytes = nil, 0
	chans := make([]string, 0, len(s.chans))
	for c := range s.chans {
		chans = append(chans, c)
	}
	s.mu.Unlock()
	for _, c := range chans {
		h.unlisten(s, c)
	}
}

func (h *hub) listeners(channel string) []*sub {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*sub
	if u := h.chans[channel]; u != nil {
		for s := range u.subs {
			out = append(out, s)
		}
	}
	return out
}

// deliver hands msg to every listener on channel without waiting on any of them.
func (h *hub) deliver(channel string, msg []byte) {
	for _, s := range h.listeners(channel) {
		s.mu.Lock()
		switch {
		case s.closed:
		case len(s.q) >= queueMsgs || s.bytes+len(msg) > queueBytes || h.held.Load()+int64(len(msg)) > hostBytes:
			s.gaps[channel] = struct{}{}
		default:
			s.q = append(s.q, Event{Kind: EventMsg, Channel: channel, Msg: msg})
			s.bytes += len(msg)
			h.held.Add(int64(len(msg)))
		}
		s.mu.Unlock()
		s.signal()
	}
}

// lose tells every listener on channel that messages may have been lost.
func (h *hub) lose(channel string) {
	for _, s := range h.listeners(channel) {
		s.mu.Lock()
		s.gaps[channel] = struct{}{}
		s.mu.Unlock()
		s.signal()
	}
}

// take removes what is waiting for s: gaps first, so a listener hears it may have
// missed some before it hears what it did not.
func (h *hub) take(s *sub) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	h.held.Add(-int64(s.bytes))
	out := make([]Event, 0, len(s.gaps)+len(s.q))
	for c := range s.gaps {
		out = append(out, Event{Kind: EventGap, Channel: c})
		delete(s.gaps, c)
	}
	out = append(out, s.q...)
	s.q, s.bytes = nil, 0
	return out
}

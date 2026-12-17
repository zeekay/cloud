package egress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Open opens one stream to the host's egress service. first is the request head,
// which the stream carries as its first bytes: a session sends it with the open
// message, so a request costs one write to start.
type Open func(ctx context.Context, first []byte) (Stream, error)

// Transport is the [http.RoundTripper] a plugin uses in place of a dialer: each
// request is one stream of the session, answered by the host.
type Transport struct {
	// Open is how a stream to the host is obtained.
	Open Open
}

// Install makes a [Transport] over open the transport of every [http.Client] in
// this process that does not name one, which is how a plugin's whole set of
// package-level clients reach the internet through the host without each being
// changed. There is no fallback: a request the host refuses fails. A client that
// sets its own Transport is not covered, and is what the repository's egress check
// exists to find.
func Install(open Open) { http.DefaultTransport = &Transport{Open: open} }

type tenantKey struct{}

// Tenant marks ctx as carrying a call whose address a customer supplied (a mail
// endpoint, a webhook target). A host rule that allows tenant targets then admits
// any public host for it; the private-address block stays in force. The mark is the
// plugin's own statement, so it is made at the one place a customer's address is
// used and nowhere else.
func Tenant(ctx context.Context) context.Context { return context.WithValue(ctx, tenantKey{}, true) }

var readers = sync.Pool{New: func() any { return bufio.NewReaderSize(nil, 8<<10) }}

// RoundTrip sends req through the host. It reads and writes both bodies a chunk at
// a time and never holds one whole.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	closeBody := func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}
	if req.URL == nil {
		closeBody()
		return nil, errors.New("egress: nil request URL")
	}
	head := &Request{
		Method:        req.Method,
		URL:           req.URL.String(),
		ContentLength: req.ContentLength,
		Header:        pairs(req.Header),
	}
	if req.Host != "" && req.Host != req.URL.Host {
		head.Host = req.Host
	}
	if dl, ok := ctx.Deadline(); ok {
		left := time.Until(dl)
		if left <= 0 {
			closeBody()
			return nil, context.DeadlineExceeded
		}
		head.Timeout = max(left.Milliseconds(), 1)
	}
	if ctx.Value(tenantKey{}) != nil {
		head.Flags |= FlagTenant
	}
	upgrade := strings.EqualFold(req.Header.Get("Connection"), "upgrade") || req.Header.Get("Upgrade") != ""
	if upgrade {
		head.Flags |= FlagUpgrade
	}
	hasBody := req.Body != nil && req.Body != http.NoBody && !upgrade
	if !hasBody {
		head.ContentLength = 0
		if upgrade {
			head.ContentLength = -1
		}
	}

	var first bytes.Buffer
	if err := WriteRequest(&first, head); err != nil {
		closeBody()
		return nil, err
	}
	st, err := t.Open(ctx, first.Bytes())
	if err != nil {
		closeBody()
		return nil, fmt.Errorf("egress: open session stream: %w", err)
	}
	// The stream is closed when the caller's context ends, whichever side of the
	// exchange is then waiting. The write side stays open until the response is
	// finished, because the host takes the stream ending first to mean the caller
	// has gone and abandons the call. stop is released when the body is done.
	stop := context.AfterFunc(ctx, func() { _ = st.Close() })
	fail := func(err error) (*http.Response, error) {
		stop()
		_ = st.Close()
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}

	switch {
	case upgrade:
		closeBody()
	case hasBody:
		go func() {
			defer closeBody()
			cw := NewChunkWriter(st)
			cw.Fill = req.ContentLength >= ChunkSize
			_, rerr := cw.ReadFrom(req.Body)
			_ = cw.End(rerr)
		}()
	default:
		closeBody()
		// A failed write here is not the end of the call: a host that refused it has
		// already answered and let go of the stream, and its reason is in the answer.
		_ = NewChunkWriter(st).End(nil)
	}

	br := readers.Get().(*bufio.Reader)
	br.Reset(st)
	release := func() {
		br.Reset(nil)
		readers.Put(br)
	}
	rh, err := ReadResponse(br)
	if err != nil {
		release()
		return fail(fmt.Errorf("egress: read head: %w", err))
	}
	if rh.Flags&FlagRefused != 0 {
		release()
		stop()
		_ = st.Close()
		return nil, fmt.Errorf("%w: %s", ErrRefused, rh.Message)
	}
	resp := &http.Response{
		Status:        fmt.Sprintf("%d %s", rh.Status, http.StatusText(rh.Status)),
		StatusCode:    rh.Status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header, len(rh.Header)),
		ContentLength: rh.ContentLength,
		Request:       req,
	}
	for _, p := range rh.Header {
		resp.Header.Add(p.Name, p.Value)
	}
	switch {
	case rh.Flags&FlagUpgrade != 0:
		// The stream is the connection now; whatever the reader buffered past the
		// head is the first bytes of it.
		resp.Body = &duplex{r: br, st: st, stop: stop, release: release}
	case req.Method == http.MethodHead || rh.Status == http.StatusNoContent || rh.Status == http.StatusNotModified:
		release()
		stop()
		_ = st.Close()
		resp.Body = http.NoBody
	default:
		resp.Body = &body{cr: NewChunkReader(br), st: st, stop: stop, release: release}
	}
	return resp, nil
}

func pairs(h http.Header) []Pair {
	out := make([]Pair, 0, len(h))
	for name, vs := range h {
		for _, v := range vs {
			out = append(out, Pair{name, v})
		}
	}
	return out
}

// body is a response body: chunks until the terminator, then the stream is let go.
type body struct {
	cr      *ChunkReader
	st      Stream
	stop    func() bool
	release func()
	once    sync.Once
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.cr.Read(p)
	if err != nil {
		b.finish()
	}
	return n, err
}

func (b *body) Close() error {
	b.finish()
	return nil
}

func (b *body) finish() {
	b.once.Do(func() {
		b.stop()
		_ = b.st.Close()
		b.release()
	})
}

// duplex is the body of an upgraded response: the raw stream, readable and
// writable, as net/http presents a 101.
type duplex struct {
	r       *bufio.Reader
	st      Stream
	stop    func() bool
	release func()
	once    sync.Once
}

func (d *duplex) Read(p []byte) (int, error)  { return d.r.Read(p) }
func (d *duplex) Write(p []byte) (int, error) { return d.st.Write(p) }

// CloseWrite half-closes the connection, as a TCP connection does.
func (d *duplex) CloseWrite() error { return d.st.CloseWrite() }

func (d *duplex) Close() error {
	d.once.Do(func() {
		d.stop()
		_ = d.st.Close()
		d.release()
	})
	return nil
}

var _ io.ReadWriteCloser = (*duplex)(nil)

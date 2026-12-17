package egress

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/manifest"
)

// OpenSession is an [Open] over the child's session connection.
func OpenSession(c *session.Conn) Open {
	return func(ctx context.Context, first []byte) (Stream, error) {
		st, err := c.Open(ctx, Service, first)
		if err != nil {
			return nil, err
		}
		return Adapt(st, nil), nil
	}
}

// InstallRuntime points this process's default transport at the host, when every
// app it serves has an egress policy and it is a child with a host to reach: the
// runtime directory names one and the host's session socket is there. A process
// with an app that has no policy yet is not gated and keeps its own transport, as
// does a standalone one. It reports whether it installed.
func InstallRuntime(apps ...string) bool {
	if len(apps) == 0 {
		return false
	}
	for _, a := range apps {
		if !manifest.Gated(a) {
			return false
		}
	}
	c, err := session.DialRuntime()
	if err != nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("ZIP_RUNTIME_DIR"), session.SocketName)); err != nil {
		return false
	}
	Install(OpenSession(c))
	return true
}

// Adapt presents a session stream as a byte [Stream]. first is what the stream's
// reads begin with: on the host, the open message, which carries the request head.
func Adapt(st *session.Stream, first []byte) Stream { return &byteStream{st: st, buf: first} }

type byteStream struct {
	st   *session.Stream
	mu   sync.Mutex
	buf  []byte
	eof  bool
	shut bool
}

func (b *byteStream) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.buf) == 0 {
		if b.eof {
			return 0, io.EOF
		}
		b.mu.Unlock()
		msg, err := b.st.Recv(context.Background())
		b.mu.Lock()
		if err != nil {
			if errors.Is(err, io.EOF) {
				b.eof = true
			}
			return 0, err
		}
		b.buf = msg
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}

// Write sends p as one message.
func (b *byteStream) Write(p []byte) (int, error) {
	if err := b.st.Send(context.Background(), p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// CloseWrite ends what this side sends and leaves reads open.
func (b *byteStream) CloseWrite() error {
	b.mu.Lock()
	b.shut = true
	b.mu.Unlock()
	return b.st.Close()
}

// Close ends the stream. When the far side has not finished, that is an abort: its
// reads fail at once, which is how a host learns the caller has gone.
func (b *byteStream) Close() error {
	b.mu.Lock()
	done := b.eof
	b.mu.Unlock()
	if done {
		return b.st.Close()
	}
	b.st.Reset("closed")
	return nil
}

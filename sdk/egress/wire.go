package egress

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Stream is one bidirectional byte stream of the child's session. CloseWrite
// signals the end of what this side sends and leaves the read side open; Close
// abandons the stream, and the far side sees its reads fail.
type Stream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// Service is the name the host registers egress under on the session.
const Service = "egress"

// Version is the revision of the head layout. A head that names another is
// refused, so two sides built apart fail loudly instead of misreading each other.
const Version = 1

// Head limits. A head is a request line and headers; one past the cap is an
// attack or a bug, never a request.
const (
	maxHead  = 1 << 16
	maxField = 1 << 15
	maxHeads = 512
	// ChunkSize is the largest body chunk written at once. It is the unit of
	// memory per direction per request. With its 4-byte length it fills exactly one
	// session frame (32 KiB); a larger chunk would cost a second, tiny frame.
	ChunkSize = 32<<10 - 4
	// maxChunk bounds a chunk read from the far side.
	maxChunk = 1 << 20
	maxMsg   = 1 << 10
)

// Flags of a head.
const (
	// FlagUpgrade on a request: no body frames follow, the stream turns raw if the
	// upstream agrees. On a response: the stream is raw both ways from here.
	FlagUpgrade byte = 1
	// FlagRefused on a response: the host did not make the call; Message says why.
	FlagRefused byte = 2
	// FlagTenant on a request: the address was chosen by a customer, not by the
	// plugin's code. A rule that allows tenant targets admits any public host for it.
	FlagTenant byte = 4
)

// ErrRefused is the host declining to make a call: the address is not permitted
// to this child, a limit is reached, or the policy has no entry for it.
var ErrRefused = errors.New("egress: refused")

// Request is the head of an outbound request: everything but the body.
type Request struct {
	Flags         byte
	Method        string
	URL           string
	Host          string // the Host header, when it differs from the URL's
	Timeout       int64  // milliseconds the caller will wait; 0 is no bound of its own
	ContentLength int64  // -1 when unknown
	Header        []Pair
}

// Response is the head of an answer.
type Response struct {
	Flags         byte
	Status        int
	ContentLength int64
	Message       string // set with FlagRefused
	Header        []Pair
}

// Pair is one header line. A repeated name is a repeated pair.
type Pair struct{ Name, Value string }

type enc struct{ b []byte }

func (e *enc) byte(v byte)      { e.b = append(e.b, v) }
func (e *enc) uvarint(v uint64) { e.b = binary.AppendUvarint(e.b, v) }
func (e *enc) varint(v int64)   { e.b = binary.AppendVarint(e.b, v) }
func (e *enc) str(s string)     { e.uvarint(uint64(len(s))); e.b = append(e.b, s...) }
func (e *enc) pairs(p []Pair) {
	e.uvarint(uint64(len(p)))
	for _, h := range p {
		e.str(h.Name)
		e.str(h.Value)
	}
}

type dec struct {
	b   []byte
	err error
}

func (d *dec) byte() byte {
	if d.err != nil || len(d.b) < 1 {
		d.err = errors.New("egress: short head")
		return 0
	}
	v := d.b[0]
	d.b = d.b[1:]
	return v
}

func (d *dec) uvarint() uint64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Uvarint(d.b)
	if n <= 0 {
		d.err = errors.New("egress: bad head")
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *dec) varint() int64 {
	if d.err != nil {
		return 0
	}
	v, n := binary.Varint(d.b)
	if n <= 0 {
		d.err = errors.New("egress: bad head")
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *dec) str() string {
	n := d.uvarint()
	if d.err != nil {
		return ""
	}
	if n > maxField || n > uint64(len(d.b)) {
		d.err = errors.New("egress: bad head field")
		return ""
	}
	s := string(d.b[:n])
	d.b = d.b[n:]
	return s
}

func (d *dec) pairs() []Pair {
	n := d.uvarint()
	if d.err != nil {
		return nil
	}
	if n > maxHeads {
		d.err = errors.New("egress: too many headers")
		return nil
	}
	p := make([]Pair, 0, n)
	for range n {
		name, value := d.str(), d.str()
		p = append(p, Pair{name, value})
	}
	return p
}

// WriteRequest writes the head of r to w as one frame.
func WriteRequest(w io.Writer, r *Request) error {
	var e enc
	e.byte(Version)
	e.byte(r.Flags)
	e.str(r.Method)
	e.str(r.URL)
	e.str(r.Host)
	e.varint(r.Timeout)
	e.varint(r.ContentLength)
	e.pairs(r.Header)
	return writeHead(w, e.b)
}

// ReadRequest reads one request head.
func ReadRequest(r *bufio.Reader) (*Request, error) {
	d, err := readHead(r)
	if err != nil {
		return nil, err
	}
	if v := d.byte(); d.err == nil && v != Version {
		return nil, fmt.Errorf("egress: head version %d, want %d", v, Version)
	}
	q := &Request{Flags: d.byte(), Method: d.str(), URL: d.str(), Host: d.str(), Timeout: d.varint(), ContentLength: d.varint()}
	q.Header = d.pairs()
	if d.err != nil {
		return nil, d.err
	}
	return q, nil
}

// WriteResponse writes the head of r to w as one frame.
func WriteResponse(w io.Writer, r *Response) error {
	var e enc
	e.byte(Version)
	e.byte(r.Flags)
	e.uvarint(uint64(r.Status))
	e.varint(r.ContentLength)
	e.str(r.Message)
	e.pairs(r.Header)
	return writeHead(w, e.b)
}

// ReadResponse reads one response head.
func ReadResponse(r *bufio.Reader) (*Response, error) {
	d, err := readHead(r)
	if err != nil {
		return nil, err
	}
	if v := d.byte(); d.err == nil && v != Version {
		return nil, fmt.Errorf("egress: head version %d, want %d", v, Version)
	}
	p := &Response{Flags: d.byte()}
	st := d.uvarint()
	if st > math.MaxUint16 {
		return nil, errors.New("egress: bad status")
	}
	p.Status = int(st)
	p.ContentLength = d.varint()
	p.Message = d.str()
	p.Header = d.pairs()
	if d.err != nil {
		return nil, d.err
	}
	return p, nil
}

func writeHead(w io.Writer, body []byte) error {
	if len(body) > maxHead {
		return fmt.Errorf("egress: head of %d bytes exceeds %d", len(body), maxHead)
	}
	frame := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(body)))
	_, err := w.Write(append(frame, body...))
	return err
}

func readHead(r *bufio.Reader) (*dec, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size == 0 || size > maxHead {
		return nil, fmt.Errorf("egress: head of %d bytes", size)
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	return &dec{b: b}, nil
}

// Chunks is the body framing: a 4-byte big-endian length then that many bytes,
// repeated; a zero length ends the body and is followed by a length-prefixed
// message, empty when the body finished and the failure when it did not.

// ChunkWriter frames what is written to it. Each Write is one chunk, split at
// ChunkSize, handed to the stream in one call.
type ChunkWriter struct {
	w   io.Writer
	buf []byte
	// Fill makes ReadFrom gather reads into whole chunks. It is for a body of known
	// length, which is data in bulk; a body of unknown length (events) is sent as
	// each read arrives, so nothing waits for a chunk to fill.
	Fill bool
}

// NewChunkWriter returns a writer that frames onto w.
func NewChunkWriter(w io.Writer) *ChunkWriter { return &ChunkWriter{w: w} }

// Write sends p as chunks and reports len(p) once all are accepted.
func (c *ChunkWriter) Write(p []byte) (int, error) {
	sent := 0
	for len(p) > 0 {
		n := min(len(p), ChunkSize)
		if c.buf == nil {
			c.buf = make([]byte, 4+ChunkSize)
		}
		binary.BigEndian.PutUint32(c.buf, uint32(n))
		copy(c.buf[4:], p[:n])
		if _, err := c.w.Write(c.buf[:4+n]); err != nil {
			return sent, err
		}
		sent += n
		p = p[n:]
	}
	return sent, nil
}

// ReadFrom frames what r produces, reading straight into the chunk buffer so a
// body passes through without a second copy. Each read is sent at once, so a
// source that trickles (events) is not held back to fill a chunk.
func (c *ChunkWriter) ReadFrom(r io.Reader) (int64, error) {
	if c.buf == nil {
		c.buf = make([]byte, 4+ChunkSize)
	}
	var total int64
	for {
		var n int
		var err error
		if c.Fill {
			for n < ChunkSize && err == nil {
				var k int
				k, err = r.Read(c.buf[4+n:])
				n += k
			}
		} else {
			n, err = r.Read(c.buf[4:])
		}
		if n > 0 {
			binary.BigEndian.PutUint32(c.buf, uint32(n))
			if _, werr := c.w.Write(c.buf[:4+n]); werr != nil {
				return total, werr
			}
			total += int64(n)
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// End writes the terminator. failure is the reason the body stopped early, or nil.
func (c *ChunkWriter) End(failure error) error {
	msg := ""
	if failure != nil {
		msg = failure.Error()
		if len(msg) > maxMsg {
			msg = msg[:maxMsg]
		}
	}
	b := make([]byte, 8+len(msg))
	binary.BigEndian.PutUint32(b[4:], uint32(len(msg)))
	copy(b[8:], msg)
	_, err := c.w.Write(b)
	return err
}

// ChunkReader reads a chunked body. It ends with io.EOF when the far side wrote
// the terminator with no failure, with that failure when it did, and with
// io.ErrUnexpectedEOF when the stream ended before any terminator.
type ChunkReader struct {
	r    *bufio.Reader
	left int
	done error
}

// NewChunkReader returns a reader over the chunk stream in r.
func NewChunkReader(r *bufio.Reader) *ChunkReader { return &ChunkReader{r: r} }

// Read implements io.Reader.
func (c *ChunkReader) Read(p []byte) (int, error) {
	if c.done != nil {
		return 0, c.done
	}
	if c.left == 0 {
		var h [4]byte
		if _, err := io.ReadFull(c.r, h[:]); err != nil {
			return 0, c.fail(err)
		}
		n := binary.BigEndian.Uint32(h[:])
		if n > maxChunk {
			return 0, c.fail(fmt.Errorf("egress: chunk of %d bytes", n))
		}
		if n == 0 {
			if _, err := io.ReadFull(c.r, h[:]); err != nil {
				return 0, c.fail(err)
			}
			m := binary.BigEndian.Uint32(h[:])
			if m > maxMsg {
				return 0, c.fail(fmt.Errorf("egress: message of %d bytes", m))
			}
			msg := make([]byte, m)
			if _, err := io.ReadFull(c.r, msg); err != nil {
				return 0, c.fail(err)
			}
			if m == 0 {
				c.done = io.EOF
			} else {
				c.done = errors.New(string(msg))
			}
			return 0, c.done
		}
		c.left = int(n)
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= n
	if err != nil && n == 0 {
		return 0, c.fail(err)
	}
	return n, nil
}

func (c *ChunkReader) fail(err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	c.done = err
	return err
}

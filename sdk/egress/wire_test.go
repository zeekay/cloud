package egress

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"
)

func TestHeadsRoundTrip(t *testing.T) {
	var b bytes.Buffer
	q := &Request{Flags: FlagUpgrade, Method: "POST", URL: "https://a.example/x?y=1", Host: "h", Timeout: 1500, ContentLength: -1,
		Header: []Pair{{"A", "1"}, {"A", "2"}, {"B", ""}}}
	if err := WriteRequest(&b, q); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRequest(bufio.NewReader(&b))
	if err != nil || !reflect.DeepEqual(got, q) {
		t.Fatalf("%+v %v", got, err)
	}
	p := &Response{Status: 207, ContentLength: 12, Message: "m", Header: []Pair{{"K", "v"}}}
	if err := WriteResponse(&b, p); err != nil {
		t.Fatal(err)
	}
	gp, err := ReadResponse(bufio.NewReader(&b))
	if err != nil || !reflect.DeepEqual(gp, p) {
		t.Fatalf("%+v %v", gp, err)
	}
}

func TestHeadRefusesWhatItDoesNotKnow(t *testing.T) {
	var b bytes.Buffer
	WriteRequest(&b, &Request{Method: "GET", URL: "http://x"})
	raw := b.Bytes()
	raw[4] = Version + 1
	if _, err := ReadRequest(bufio.NewReader(bytes.NewReader(raw))); err == nil {
		t.Fatal("a head of another version was read")
	}
	if _, err := ReadRequest(bufio.NewReader(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}))); err == nil {
		t.Fatal("an oversize head was read")
	}
	if _, err := ReadRequest(bufio.NewReader(bytes.NewReader(raw[:len(raw)-3]))); err == nil {
		t.Fatal("a truncated head was read")
	}
}

func TestChunksEndCleanOrWithTheFailure(t *testing.T) {
	data := bytes.Repeat([]byte("abc"), 40<<10) // several chunks
	var b bytes.Buffer
	cw := NewChunkWriter(&b)
	cw.Write(data)
	cw.End(nil)
	got, err := io.ReadAll(NewChunkReader(bufio.NewReader(&b)))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("clean: %d bytes, %v", len(got), err)
	}

	b.Reset()
	cw = NewChunkWriter(&b)
	cw.Write([]byte("part"))
	cw.End(errors.New("source broke"))
	got, err = io.ReadAll(NewChunkReader(bufio.NewReader(&b)))
	if string(got) != "part" || err == nil || err.Error() != "source broke" {
		t.Fatalf("failed: %q %v", got, err)
	}

	b.Reset()
	cw = NewChunkWriter(&b)
	cw.Write([]byte("cut off"))
	_, err = io.ReadAll(NewChunkReader(bufio.NewReader(&b))) // no terminator
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("no terminator read as %v", err)
	}
}

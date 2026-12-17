// Package warehouse is how plugin children reach the datastore (the ClickHouse-derived
// warehouse) without a connection of their own. The host holds the connections and
// runs each statement a child asks over the child's session; the child holds a Remote,
// and the host's own code holds a Local.
//
// A statement is one stream. A read streams its rows back in bounded messages, so the
// host holds one batch of a result however long it is, and a reader that stops
// reading stops the read. Cancelling the call resets the stream, and the host's
// statement ends with it. A write is answered once, after the warehouse confirmed it;
// an answer that never arrives is ErrUnknown, and nothing is asked twice.
package warehouse

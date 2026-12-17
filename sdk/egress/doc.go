// Package egress is how a plugin makes an outbound HTTP request without opening
// a connection of its own.
//
// A plugin process reaches the internet through its host. [Transport] is an
// [http.RoundTripper] that writes each request onto one stream of the child's
// session and reads the answer back from it; the host makes the call over
// long-lived pooled connections, under the policy of the child that asked, and
// records who called, how long it took, how many bytes moved and the status. The
// plugin links no dialer for it and holds no connection but the session.
//
// # What the session must give
//
// The session is the one local connection a child holds to its host, shared by
// every service on it. This package asks two things of it and nothing else: a way
// to open a [Stream] to the host's egress service, and on that stream an ordered
// byte pipe whose write side can be closed on its own ([Stream.CloseWrite]) while
// the read side stays open. Everything else - framing bodies, upgrades, errors -
// is here, so the session carries bytes and knows nothing of HTTP.
//
// # One stream per request
//
// A request is one stream, so the session's own flow control is the back-pressure
// and a slow reader holds its own stream and nothing else. Bodies in both
// directions are length-prefixed chunks read and written a chunk at a time, never
// held whole: a download or an upload costs one buffer, not the object. A chunk
// stream ends with an explicit terminator that carries the failure, if any, so a
// body cut short is told from one that finished, with no help from the session.
//
// # Streaming responses and upgrades
//
// A chunk is written the moment the host reads it, so server-sent events arrive as
// they are produced. A request that asks to upgrade (a websocket) switches both
// directions to raw bytes after the response head; the stream then is the
// connection, and a half-close on one side reaches the other.
//
// # Cancellation and deadlines
//
// The request's context closes the stream, which the host sees as the caller
// leaving and answers by abandoning the upstream call. The time left on the
// context's deadline travels in the request head, so the host bounds the call by
// what the caller was willing to wait, whatever the clocks say.
//
// What the host refuses reaches the caller as an error from RoundTrip, not as a
// synthetic HTTP status, so a refusal is never mistaken for an answer the
// upstream gave. Trailers are not carried.
package egress

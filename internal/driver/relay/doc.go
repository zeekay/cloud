// Package relay is how a plugin reaches the deployment's KV without holding a
// connection to it. The host owns the one connection set and the one upstream
// subscription per channel; a plugin asks it over ZAP on the host's local socket
// (plane.HostApp) and links no KV client.
//
// Serve is the host half and Backend the plugin half. Both speak the ops in
// wire.go, which carry exactly the questions sdk/coord asks of its Backend and
// Bus, so a Coord over a relay answers as it does over the KV itself.
//
// Who is asking is read from the socket: the kernel's peer credential names a
// process, and the host's own table of the children it spawned names the app.
// A caller that is not one of those children is refused, and what a caller says
// about itself is never read.
package relay

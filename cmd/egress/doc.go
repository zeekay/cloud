// Command egress enforces that a plugin opens no connection of its own.
//
//	go run ./cmd/egress            fail on any breach not in egress.allow, and on any entry that is no longer true
//	go run ./cmd/egress -inventory print every breach, counted by app and kind
//	go run ./cmd/egress -allow     print the findings in egress.allow's format
//	go run ./cmd/egress -ungated   print the apps with no policy in manifest/egress.go: not on the gate yet
//
// A plugin reaches the world through its host: outbound HTTP over the session's
// egress service (sdk/egress), data over the session's other services. So the
// code that ships in a plugin may not dial, listen, speak TLS, open a database or
// bus, or run a network tool of its own. Two checks hold that line.
//
// SOURCE. Every non-test file under apps/, plugin/, sdk/ and internal/driver (the
// connection layer every plugin links) is parsed. The things
// found, by kind: dial (net.Dial*, net.Dialer, tls.Dial), listen (net.Listen*,
// http.ListenAndServe*, http.Server), transport (an http.Transport of its own, the
// way around the session's), capture (a read of http.DefaultTransport, which a
// package-level variable evaluates before the session's transport is installed),
// tls, sql (sql.Open; the types of database/sql are not a connection), smtp, ws, driver and vendor (imports whose job is a connection), and
// exec (a process that may use the network, git among them). An http.Client that
// names no Transport is not a finding: it uses the session's.
//
// CLOSURE. `go list` gives each plugin's whole dependency set; a plugin whose
// binary links crypto/tls, a Postgres driver, NATS, Redis or AWS client is
// a link finding, however distant the importing package. That is the size of the
// binary and the reach of the process, and it is what the source check cannot see.
//
// egress.allow lists what exists today, one line per place: a directory and its
// kinds. The file only shrinks. A finding not in it fails the build, and so does a
// listed kind that is no longer found, so the ledger is always exactly the work
// left. sdk/egress is the session package and is exempt; nothing else is.
package main

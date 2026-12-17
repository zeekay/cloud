package session

import "sync"

var (
	hostOnce sync.Once
	hostConn *Conn
	hostErr  error
)

// Host is this process's one connection to the host that spawned it, dialled on first
// use. Every service a child uses rides on it.
func Host() (*Conn, error) {
	hostOnce.Do(func() { hostConn, hostErr = DialRuntime() })
	return hostConn, hostErr
}

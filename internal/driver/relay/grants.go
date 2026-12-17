package relay

import (
	"strings"
	"time"

	link "hanzo.ai/cloud/internal/session"
)

// Spaces names what an app may coordinate under: the host's own record of the app it
// started, never anything the child sends.
type Spaces func(app string) []string

// shared are the coordination names every app uses: the request windows the tier
// installs in each process and the spend reserve and allowance every debit weighs.
// They are named here, one by one, because a name nobody listed is refused.
//
// Only reserve is a tenant's own key, so only reserve is built by the host from the
// verified request (tenantNames). rate, rpm and allowance stay named grants and are not
// tenant-checked: their keys count a person, an API key or an org/user subject, and a
// person acts in orgs other than the one they belong to (a member of several orgs is
// counted once, in their home org's window, whichever org they act in), so a key built
// from the acting org would count a different thing and move what a limit or an
// allowance admits. Counting is therefore unchanged, and what the grant bounds is which
// app may touch the name, not whose count it is.
var shared = []string{"rate", "rpm", "reserve", "allowance"}

// systemSubjects are the bus subjects the Coord itself uses for questions and their
// answers; they carry the app's own subject inside (call/<subject>) or are sealed
// to the asker (reply/<owner>, cancel).
var systemSubjects = []string{"cancel", "reply/"}

// membersKey is the live set, which a child reads and never writes.
func (s *Server) membersKey(key string) bool { return key == s.prefix+"set:members" }

// permitsKey reports whether app may use the shared KV key: it is under a name the
// app owns or a shared name, in the shape the Coord builds it
// (<prefix><kind>:<name>:<key>, or <prefix>mark:<name>).
func (s *Server) permitsKey(app, key string) bool {
	if app == "" || !strings.HasPrefix(key, s.prefix) {
		return false
	}
	rest := key[len(s.prefix):]
	_, tail, ok := strings.Cut(rest, ":")
	if !ok || tail == "" {
		return false
	}
	// kinds with a second part (win:<name>, hold:<name>, quota:<name>) carry it before
	// the key; the name is whatever precedes the first colon of the tail that an
	// owned space matches.
	if kind, _, _ := strings.Cut(rest, ":"); kind == "set" {
		return false
	}
	return s.owned(app, tail, ":")
}

// owned reports whether name starts with a space the app owns, or a shared one,
// followed by sep.
func (s *Server) owned(app, name, sep string) bool {
	for _, ns := range append(s.spaces(app), shared...) {
		if ns != "" && (name == ns || strings.HasPrefix(name, ns+sep)) {
			return true
		}
	}
	return false
}

// permitsChannel reports whether app may publish or listen on the bus channel.
func (s *Server) permitsChannel(app, channel string) bool {
	root := s.prefix + "bus:"
	if app == "" || !strings.HasPrefix(channel, root) {
		return false
	}
	subject := channel[len(root):]
	if subject == "" {
		return false
	}
	for _, sys := range systemSubjects {
		if subject == sys || (strings.HasSuffix(sys, "/") && strings.HasPrefix(subject, sys)) {
			return true
		}
	}
	subject = strings.TrimPrefix(subject, "call/")
	for _, ns := range s.spaces(app) {
		if ns == "" {
			continue
		}
		for _, sep := range []string{".", ":", "/"} {
			if strings.HasPrefix(subject, ns+sep) {
				return true
			}
		}
	}
	return false
}

// Limits on what one question may carry, checked before the KV is touched.
const (
	maxKeys   = 64
	maxKey    = 512
	maxID     = 256
	maxMsg    = 1 << 20
	maxSpan   = 31 * 24 * time.Hour
	maxCents  = 1 << 50
	maxWindow = 1 << 31
)

func okKeys(keys ...string) bool {
	if len(keys) == 0 || len(keys) > maxKeys {
		return false
	}
	for _, k := range keys {
		if k == "" || len(k) > maxKey {
			return false
		}
	}
	return true
}

func okTime(ms int64) bool {
	d := dur(ms)
	return d > 0 && d <= maxSpan
}

// tenantNames are the coordination names whose key is a tenant's own: a hold on an
// org's spend is the org's. A key under one is used only on behalf of a request the
// host verified for that org, so the tenant is the one the host resolved from the
// stream's reference and never a segment the child wrote.
var tenantNames = []string{"reserve"}

func (s *Server) tenantOK(key string, who link.Caller, has, built bool) bool {
	_, tail, _ := strings.Cut(key[len(s.prefix):], ":")
	for _, n := range tenantNames {
		if org, ok := strings.CutPrefix(tail, n+":"); ok {
			return built && has && who.Org != "" && org == who.Org
		}
	}
	return true
}

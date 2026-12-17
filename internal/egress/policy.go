package egress

import (
	"net"
	"net/url"
	"strings"
	"time"
)

// Rule is what one child may do outbound. The zero Rule permits nothing.
type Rule struct {
	// Hosts are the hosts the child may reach: an exact name ("api.stripe.com"),
	// a subdomain wildcard ("*.stripe.com", which does not match the bare domain)
	// or a name with a "*" label ("email.*.amazonaws.com"). A name alone permits
	// ports 80 and 443; "name:port" permits that port. No entry admits every host.
	// Whatever matches, the address the socket connects to must still be public.
	Hosts []string
	// Tenant lets the child ask for a destination its tenant owns ([wire.Tenant]):
	// admitted only when the gate's Grants confirm that tenant connected that host,
	// and still subject to the address rule.
	Tenant bool
	// MaxInflight bounds the calls the child has in flight, and MaxTenantInflight
	// the calls it has for one tenant. A call past either is refused at once rather
	// than queued, so one child or one tenant cannot occupy the host.
	MaxInflight, MaxTenantInflight int
	// Upgrades are the protocols a call may upgrade to ("websocket"). None by
	// default: a raw upgrade is never carried.
	Upgrades []string
	// MaxRequest and MaxResponse bound the body bytes of one call in each
	// direction. Zero is the default.
	MaxRequest, MaxResponse int64
	// MaxDuration bounds one call end to end, whatever the caller asked for.
	MaxDuration time.Duration
	// Inject is the credentials the host adds so the child never holds them.
	Inject []Inject
}

// Inject names a credential the host sets on calls to Host: header Header gets
// Prefix followed by the secret at Secret. A header of that name the child set is
// replaced, so a child can neither read nor override the credential.
type Inject struct {
	Host, Header, Prefix, Secret string
}

// Policy answers what a child may do. It is asked per call, so a change takes
// effect on the next one.
type Policy interface {
	Rule(child string) (Rule, bool)
}

// Table is a Policy over a fixed map, keyed by child name.
type Table map[string]Rule

// Rule implements Policy.
func (t Table) Rule(child string) (Rule, bool) { r, ok := t[child]; return r, ok }

// Defaults for a Rule field left zero.
const (
	defaultInflight = 64
	defaultRequest  = 64 << 20
	defaultResponse = 256 << 20
	defaultDuration = 5 * time.Minute
)

func (r Rule) inflight() int {
	if r.MaxInflight > 0 {
		return r.MaxInflight
	}
	return defaultInflight
}

func (r Rule) request() int64 {
	if r.MaxRequest > 0 {
		return r.MaxRequest
	}
	return defaultRequest
}

func (r Rule) response() int64 {
	if r.MaxResponse > 0 {
		return r.MaxResponse
	}
	return defaultResponse
}

func (r Rule) duration() time.Duration {
	if r.MaxDuration > 0 {
		return r.MaxDuration
	}
	return defaultDuration
}

// Permits reports whether the rule admits a call to u.
func (r Rule) Permits(u *url.URL) bool {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	for _, h := range r.Hosts {
		h = strings.ToLower(h)
		name, want, hasPort := h, "", false
		if n, p, err := net.SplitHostPort(h); err == nil {
			name, want, hasPort = n, p, true
		}
		if !hasPort && port != "80" && port != "443" {
			continue
		}
		if hasPort && port != want {
			continue
		}
		if matches(name, host) {
			return true
		}
	}
	return false
}

// matches reports whether host fits pattern, label by label. A "*" label matches
// exactly one label ("email.*.amazonaws.com" is one region); a leading "*" matches
// one or more ("*.stripe.com" is every subdomain, and not stripe.com itself).
func matches(pattern, host string) bool {
	p, h := strings.Split(pattern, "."), strings.Split(host, ".")
	if p[0] == "*" {
		p = p[1:]
		if len(h) <= len(p) {
			return false
		}
		h = h[len(h)-len(p):]
	}
	if len(p) != len(h) {
		return false
	}
	for i := range p {
		if p[i] != "*" && p[i] != h[i] {
			return false
		}
	}
	return true
}

func (r Rule) injection(u *url.URL) (Inject, bool) {
	host := strings.ToLower(u.Hostname())
	for _, in := range r.Inject {
		if strings.EqualFold(in.Host, host) {
			return in, true
		}
	}
	return Inject{}, false
}

func (r Rule) tenantInflight() int {
	if r.MaxTenantInflight > 0 {
		return r.MaxTenantInflight
	}
	return defaultTenantRate
}

func (r Rule) upgrades(proto string) bool {
	for _, p := range r.Upgrades {
		if strings.EqualFold(p, proto) {
			return true
		}
	}
	return false
}

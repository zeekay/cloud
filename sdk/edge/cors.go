package edge

import (
	"encoding/json"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"hanzo.ai/cloud/sdk/brand"
	"hanzo.ai/cloud/sdk/env"
	"hanzo.ai/cloud/sdk/fqdn"
	"zap-proto.io/zip"
)

// CORSAllowMethods / CORSMaxAge / CORSExposeHeaders state the shared browser
// CORS contract used by both the light host router (cmd/cloud/host) and the
// per-subsystem EdgeCORS middleware (internal/host).
const (
	CORSAllowMethods = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
	CORSMaxAge       = "86400"

	CORSExposeHeaders = "X-Request-Id, X-Hanzo-Served, X-Routed-Model, Retry-After, WWW-Authenticate, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, PAYMENT-REQUIRED, PAYMENT-RESPONSE, " +
		"X-Hanzo-Usage, X-Hanzo-Usage-Class, X-Hanzo-Paid-By, X-Hanzo-Fallback, X-Hanzo-Usage-Reason, X-Hanzo-Usage-Resets, X-Hanzo-Topup-Url, X-Hanzo-Upgrade-Url, " +
		"x-ratelimit-limit-requests, x-ratelimit-remaining-requests, x-ratelimit-reset-requests"
)

// CORSClass is the verdict for an origin: refused, admitted to read anonymously,
// or admitted to read with the caller's credentials.
type CORSClass int

const (
	CORSRefused CORSClass = iota
	CORSAnonymous
	CORSCredentialed
)

// OriginMatcher decides whether a request Origin is on a declared allowlist.
type OriginMatcher struct {
	exact  map[string]struct{}
	hosts  map[string]struct{}
	suffix []string
}

// NewOriginMatcher compiles a declared allowlist. Returns nil when empty.
func NewOriginMatcher(origins []string) *OriginMatcher {
	if len(origins) == 0 {
		return nil
	}
	m := &OriginMatcher{exact: map[string]struct{}{}, hosts: map[string]struct{}{}}
	for _, o := range origins {
		o = strings.TrimSpace(o)
		if o == "" {
			continue
		}
		switch {
		case strings.HasPrefix(o, "*."):
			m.suffix = append(m.suffix, strings.ToLower(o[2:]))
		case strings.Contains(o, "://"):
			m.exact[o] = struct{}{}
		default:
			m.hosts[strings.ToLower(o)] = struct{}{}
		}
	}
	if len(m.exact) == 0 && len(m.hosts) == 0 && len(m.suffix) == 0 {
		return nil
	}
	return m
}

// Allowed reports whether origin matches this compiled allowlist.
func (m *OriginMatcher) Allowed(origin string) bool {
	if m == nil {
		return false
	}
	if _, ok := m.exact[origin]; ok {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Port() != "" {
		return false
	}
	if origin != u.Scheme+"://"+u.Host {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if _, ok := m.hosts[host]; ok {
		return true
	}
	for _, sfx := range m.suffix {
		if host == sfx || strings.HasSuffix(host, "."+sfx) {
			return true
		}
	}
	return false
}

// AdmitOrigin classifies origin against a declared allowlist, the brand
// registry, and local-dev loopback/domain rules.
func AdmitOrigin(declared *OriginMatcher, origin string) CORSClass {
	if declared != nil && declared.Allowed(origin) {
		return CORSCredentialed
	}
	if !WebOrigin(origin) {
		return CORSRefused
	}
	if host, ok := SecureHost(origin); ok && brand.Owned(host) {
		return CORSCredentialed
	}
	if DevLoopbackAllowed() && DevOrigin(origin) {
		return CORSCredentialed
	}
	return CORSAnonymous
}

// WebOrigin reports whether origin is a canonical http(s)://host[:port].
func WebOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return false
	}
	return origin == u.Scheme+"://"+u.Host
}

// SecureHost returns the canonical FQDN host for an https:// default-port origin.
func SecureHost(origin string) (string, bool) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", false
	}
	if origin != u.Scheme+"://"+u.Host || u.Port() != "" {
		return "", false
	}
	host := u.Hostname()
	if host != fqdn.Clean(host) || !fqdn.Valid(host) {
		return "", false
	}
	return host, true
}

// DevLoopbackAllowed reports whether local-dev origins are admitted with
// credentials. Unconditionally false on mainnet/prod.
func DevLoopbackAllowed() bool {
	if strings.TrimSpace(os.Getenv("IAM_DEV_HOST_RELATIVE")) != "1" &&
		strings.TrimSpace(os.Getenv("IAM_DEV_BOOTSTRAP")) != "1" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CLOUD_ENV"))) {
	case "mainnet", "prod", "production":
		return false
	}
	return true
}

// LoopbackOrigin reports whether origin is a canonical loopback browser origin.
func LoopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	if origin != u.Scheme+"://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return false
		}
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// DevLocalDomainOrigin reports whether origin is a canonical *.zt or *.hanzo.local
// browser origin.
func DevLocalDomainOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	if origin != u.Scheme+"://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return false
		}
	}
	host := u.Hostname()
	if host != fqdn.Clean(host) || !fqdn.Valid(host) {
		return false
	}
	return strings.HasSuffix(host, ".zt") || strings.HasSuffix(host, ".hanzo.local")
}

// DevOrigin reports whether origin is a canonical local-dev origin.
func DevOrigin(origin string) bool {
	return LoopbackOrigin(origin) || DevLocalDomainOrigin(origin)
}

// SignInHosts is the set of identity hosts allowed to drive session routes.
type SignInHosts map[string]bool

// NewSignInHosts compiles valid identity hostnames.
func NewSignInHosts(hosts []string) SignInHosts {
	s := SignInHosts{}
	for _, h := range hosts {
		if h = fqdn.Clean(h); fqdn.Valid(h) {
			s[h] = true
		}
	}
	return s
}

// Has reports whether origin is an identity origin (or local-dev origin when
// DevLoopbackAllowed is true).
func (s SignInHosts) Has(origin string) bool {
	if h, ok := SecureHost(origin); ok && s[h] {
		return true
	}
	return DevLoopbackAllowed() && DevOrigin(origin)
}

var sessionRoutes = []string{
	"/v1/iam/login",
	"/v1/iam/signin",
	"/v1/iam/signup",
	"/v1/iam/onboard",
	"/v1/iam/accounts",
	"/v1/iam/oauth/authorize",
	"/v1/iam/oauth/device",
	"/v1/iam/oauth/callback",
	"/v1/iam/oauth/federation/mfa",
	"/v1/iam/web3",
	"/v1/iam/webauthn",
}

var cookieRoutes = []string{
	"/v1/iam/account",
	"/v1/iam/whoami",
	"/v1/iam/consent",
	"/v1/iam/preferences",
	"/v1/iam/password",
	"/v1/iam/link",
	"/v1/iam/unlink",
	"/v1/iam/linked-accounts",
}

// SessionRoute reports whether p addresses one of the IAM session-minting routes.
func SessionRoute(p string) bool { return MatchRoutes(p, sessionRoutes) }

// CookieRoute reports whether p addresses an IAM route that prefers session cookies.
func CookieRoute(p string) bool { return MatchRoutes(p, cookieRoutes) }

func MatchRoutes(p string, routes []string) bool {
	for range 4 {
		u, err := url.PathUnescape(p)
		if err != nil || u == p {
			break
		}
		p = u
	}
	p = strings.ToLower(path.Clean("/" + p))
	for _, r := range routes {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

// CORSAllowHeaders echoes valid RFC 9110 header names from Access-Control-Request-Headers.
func CORSAllowHeaders(ask string) string {
	names := make([]string, 0, 8)
	for name := range strings.SplitSeq(ask, ",") {
		if name = strings.TrimSpace(name); headerToken(name) {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

func headerToken(s string) bool {
	const tchar = "!#$%&'*+-.^_`|~0123456789" +
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	return s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !strings.ContainsRune(tchar, r)
	}) < 0
}

// Preflight reports whether c is a CORS preflight (OPTIONS with
// Access-Control-Request-Method). Bare OPTIONS is RFC 9110 §9.3.7 and not one.
func Preflight(c *zip.Ctx) bool {
	return c.Method() == "OPTIONS" && c.Header("Access-Control-Request-Method") != ""
}

// CORSOriginsFromEnv reads CLOUD_CORS_ORIGINS as a comma-separated list.
func CORSOriginsFromEnv() []string {
	raw := strings.TrimSpace(env.Or("CLOUD_CORS_ORIGINS", ""))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// IdentityHostsFromEnv returns the registered brand identity hosts plus any
// hosts keyed in IAM_ISSUER_MAP.
func IdentityHostsFromEnv() []string {
	hosts := brand.IdentityHosts()
	if pinned := strings.TrimSpace(env.Or("IAM_ISSUER_MAP", "")); pinned != "" {
		var byHost map[string]string
		if json.Unmarshal([]byte(pinned), &byHost) == nil {
			for h := range byHost {
				hosts = append(hosts, h)
			}
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// HostCORS returns the light-host CORS middleware mounted BEFORE plugin mount
// dispatch in cmd/cloud/host.
//
// Why this runs at the host router in addition to each child's EdgeCORS:
// when a plugin is absent, unmounted, or fails to start, zip.Load answers
// 503 {"detail":"mount /v1/...: no instance running"} directly from the host
// before any child process (and its EdgeCORS) ever runs. Without HostCORS:
//   - Browser OPTIONS preflights to an unmounted/absent plugin get 503 with no
//     Access-Control-Allow-Origin, causing opaque browser CORS errors.
//   - Non-preflight 503/error responses from the host lack ACAO for admitted origins.
//
// For healthy mounted children, HostCORS never overwrites or duplicates CORS
// headers already written by the child (including wildcard routes like
// /v1/project/tags and live edge.Store overrides).
func HostCORS() zip.Handler {
	declared := NewOriginMatcher(CORSOriginsFromEnv())
	signsIn := NewSignInHosts(IdentityHostsFromEnv())

	return func(c *zip.Ctx) error {
		origin := c.Header("Origin")
		if origin == "" {
			return c.Next()
		}

		pathNow := c.Path()
		signsInHere := signsIn.Has(origin)
		class := AdmitOrigin(declared, origin)
		allowed := class != CORSRefused && (!SessionRoute(pathNow) || (signsInHere && class == CORSCredentialed))

		if Preflight(c) {
			// Short-circuit immediately when the verdict cannot become more
			// permissive downstream: refused origins, disallowed session routes,
			// or already-credentialed origins (first-party brands, declared
			// CLOUD_CORS_ORIGINS, and local dev origins).
			if !allowed || class == CORSCredentialed {
				c.Fiber().Vary("Origin")
				if allowed {
					writePreflightHeaders(c, origin, class, signsInHere, pathNow)
				}
				c.Status(204)
				return nil
			}
			// Anonymous origin: let a healthy child check live edge.Store first;
			// if no child answered with ACAO (e.g. unmounted/absent plugin 503),
			// answer the preflight cleanly as 204 with ACAO.
			err := c.Next()
			if len(c.Fiber().Response().Header.Peek("Access-Control-Allow-Origin")) > 0 {
				return err
			}
			c.Fiber().Response().ResetBody()
			c.Fiber().Vary("Origin")
			writePreflightHeaders(c, origin, class, signsInHere, pathNow)
			c.Status(204)
			return nil
		}

		err := c.Next()
		if len(c.Fiber().Response().Header.Peek("Access-Control-Allow-Origin")) > 0 {
			return err
		}
		c.Fiber().Vary("Origin")
		if allowed {
			c.SetHeader("Access-Control-Allow-Origin", origin)
			if class == CORSCredentialed && (signsInHere || !CookieRoute(pathNow)) {
				c.SetHeader("Access-Control-Allow-Credentials", "true")
			}
			c.SetHeader("Access-Control-Expose-Headers", CORSExposeHeaders)
		}
		return err
	}
}

func writePreflightHeaders(c *zip.Ctx, origin string, class CORSClass, signsInHere bool, reqPath string) {
	c.SetHeader("Access-Control-Allow-Origin", origin)
	if class == CORSCredentialed && (signsInHere || !CookieRoute(reqPath)) {
		c.SetHeader("Access-Control-Allow-Credentials", "true")
	}
	c.SetHeader("Access-Control-Expose-Headers", CORSExposeHeaders)
	c.Fiber().Vary("Access-Control-Request-Headers")
	c.SetHeader("Access-Control-Allow-Methods", CORSAllowMethods)
	c.SetHeader("Access-Control-Allow-Headers", CORSAllowHeaders(c.Header("Access-Control-Request-Headers")))
	c.SetHeader("Access-Control-Max-Age", CORSMaxAge)
}

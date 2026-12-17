package cloud

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"hanzo.ai/cloud/internal/session"
	"hanzo.ai/cloud/manifest"
	"hanzo.ai/cloud/sdk/plane"
	"hanzo.ai/cloud/sdk/principal"
	"zap-proto.io/zip"
)

// HeaderRef carries a request's session reference from the host to the child that
// serves it. Only the host sets it: it deletes any client copy first, issues the
// reference for a principal the identity boundary validated, and revokes it when the
// request ends. A child reads it, puts it on the request's context, and presents it on
// the streams it opens to the host; the host resolves it to the tenant and user.
const HeaderRef = "X-Cloud-Ref"

// refTTL bounds a reference whose request never reports its end (a hijacked
// connection); an ordinary request revokes its reference when it returns.
const refTTL = 2 * time.Minute

// IssueRefs returns the two host middlewares that give a child-bound request its
// reference, to be installed in this order. The first deletes any client-supplied
// reference and, for a request that names a child's route and carries a credential,
// runs the one identity boundary (SanitizeIdentity, with its key cache). The second
// issues the reference for the org and user that boundary attested, and revokes it when
// the response is done. An anonymous request, a public route, and a credential that
// validates to nobody get no reference.
func IssueRefs(ctx context.Context, v *Boundary, refs *session.RefTable) (zip.Component, zip.Component) {
	san := SanitizeIdentity(v)
	gate := func(c *zip.Ctx) error {
		c.Fiber().Request().Header.Del(HeaderRef)
		if manifest.OwnerOf(c.Path()) == "" || CallerToken(c) == "" {
			return c.Next()
		}
		c.Fiber().Locals(refGate{}, true)
		return san(c)
	}
	issue := func(c *zip.Ctx) error {
		if ok, _ := c.Fiber().Locals(refGate{}).(bool); !ok {
			return c.Next()
		}
		p, ok := principal.Minted(c)
		if !ok || p.Org == "" {
			return c.Next()
		}
		app := manifest.OwnerOf(c.Path())
		who := session.Caller{Org: p.Org, User: p.User, Super: superOf(c, p)}
		if upgrading(c) {
			return tunnel(ctx, c, v, refs, app, who)
		}
		ref := refs.Issue(app, who, refTTL)
		c.Fiber().Request().Header.Set(HeaderRef, string(ref))
		err := c.Next()
		resp := c.Fiber().Response()
		if resp.IsBodyStream() {
			// A streamed body is written after this handler returns; the reference
			// lives until the stream is closed.
			resp.SetBodyStream(&revokeOnClose{Reader: resp.BodyStream(), end: func() { refs.Revoke(ref) }}, resp.Header.ContentLength())
			return err
		}
		refs.Revoke(ref)
		return err
	}
	return zip.H(gate), zip.H(issue)
}

type refGate struct{}

// ReceiveRef is the child's half: it takes the reference the host attached, removes the
// header so nothing downstream forwards it, and puts it on the request's context. It
// runs ahead of the identity boundary. In a process that is not under the host there is
// no session to resolve one, so the header is only removed.
func ReceiveRef() zip.Component {
	return zip.H(func(c *zip.Ctx) error {
		h := &c.Fiber().Request().Header
		ref := string(h.Peek(HeaderRef))
		h.Del(HeaderRef)
		if ref != "" && plane.UnderRouter() {
			c.SetContext(session.WithRef(c.Context(), session.Ref(ref)))
		}
		return c.Next()
	})
}

// revokeOnClose ends a reference when the streamed response it served is closed.
type revokeOnClose struct {
	io.Reader
	end  func()
	once sync.Once
}

func (r *revokeOnClose) Close() error {
	var err error
	if c, ok := r.Reader.(io.Closer); ok {
		err = c.Close()
	}
	r.once.Do(r.end)
	return err
}

// AsSystem marks work that no request stands behind (a sweep, a schedule, a store's
// own migration) as running under the named system grant. The host honours it only for
// an app listed with that grant in manifest.SQLSystemGrants.
func AsSystem(ctx context.Context, grant string) context.Context {
	return session.AsSystem(ctx, grant)
}

// Detached is ctx for work that outlives the request it began in: no cancellation and
// no reference, so it never keeps the caller's tenant. It must name a grant (AsSystem)
// to reach a store of an app the host requires references of.
func Detached(ctx context.Context) context.Context { return session.Detach(ctx) }

// upgrading reports whether the request asks to stop being HTTP (a WebSocket).
func upgrading(c *zip.Ctx) bool {
	return c.Header("Upgrade") != "" && strings.Contains(strings.ToLower(c.Header("Connection")), "upgrade")
}

const (
	// tunnelCap bounds a reference whose credential names no expiry (an API key).
	tunnelCap = 24 * time.Hour
	// tunnelPoll is how often a connection's liveness is looked at.
	tunnelPoll = 250 * time.Millisecond
	// tunnelCheck is how often the credential behind a connection is validated again.
	tunnelCheck = 30 * time.Second
)

// tunnel serves an upgrade request. Its reference lives as long as the connection:
// until the credential expires, and no longer than the connection stays open, the host
// drains, the child's last process goes (RefTable.Forget), or the credential stops
// validating, which closes the connection.
func tunnel(ctx context.Context, c *zip.Ctx, v *Boundary, refs *session.RefTable, app string, who session.Caller) error {
	tok := CallerToken(c)
	until := time.Now().Add(tunnelCap)
	if exp, ok := tokenExpiry(tok); ok && exp.Before(until) {
		until = exp
	}
	ref := refs.IssueUntil(app, who, until)
	c.Fiber().Request().Header.Set(HeaderRef, string(ref))
	conn := c.Fiber().RequestCtx().Conn() // read now: the request is reused after the handler returns
	err := c.Next()
	if err != nil || !c.Fiber().RequestCtx().Hijacked() {
		refs.Revoke(ref)
		return err
	}
	go watch(ctx, conn, v, tok, func() { refs.Revoke(ref) }, time.NewTicker(tunnelPoll), tunnelCheck)
	return nil
}

// watch ends a reference when its connection does. It polls the connection (a closed
// one refuses a raw-control call, from whichever side closed it), validates the credential
// again every check, and on a credential that no longer validates revokes and closes the
// connection. It also ends with ctx, the host's drain.
func watch(ctx context.Context, conn net.Conn, v *Boundary, tok string, revoke func(), tick *time.Ticker, check time.Duration) {
	defer tick.Stop()
	defer revoke()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			revoke()
			_ = conn.Close()
			return
		case <-tick.C:
		}
		if closed(conn) {
			return
		}
		if time.Since(last) >= check {
			last = time.Now()
			if _, err := v.admitted(tok, ""); err != nil {
				revoke()
				_ = conn.Close()
				return
			}
		}
	}
}

// closed reports whether conn has been closed. A connection whose type cannot say is
// taken as open, and its reference then ends by the credential's expiry.
func closed(conn net.Conn) bool {
	for {
		sc, ok := conn.(syscall.Conn)
		if !ok {
			u, ok := conn.(interface{ NetConn() net.Conn })
			if !ok {
				return false
			}
			conn = u.NetConn()
			continue
		}
		raw, err := sc.SyscallConn()
		if err != nil {
			return true
		}
		return raw.Control(func(uintptr) {}) != nil
	}
}

// tokenExpiry is the exp a bearer names. The token was validated before this is asked,
// so its payload is read, not trusted.
func tokenExpiry(tok string) (time.Time, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var p struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(b, &p) != nil || p.Exp <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(p.Exp), 0), true
}

// superOf is whether the caller is a SuperAdmin acting as itself: the boundary's own
// verdict (IAM owner == "admin", the bit it writes after deleting any a client sent), for
// a person's token, with no operator behind it, and only while the request acts in the
// caller's home org. A SuperAdmin who selected another org, or acts as another person,
// carries no more than that org's member does. Nothing a child or a header says reaches it.
func superOf(c *zip.Ctx, p principal.Principal) bool {
	return principal.Super(c) && p.Kind == principal.Person && p.Org != "" &&
		p.Org == principal.Owner(c) && c.Header(zip.HeaderActedBy) == ""
}

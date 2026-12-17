package meter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"hanzo.ai/account"
	"hanzo.ai/cloud/sdk/brand"
	"hanzo.ai/cloud/sdk/geo"
)

// Identity headers minted by the Hanzo gateway (the trust boundary). A product
// behind the gateway reads the caller identity from these — it never trusts a
// client-supplied value (the gateway strips them on ingress). See
// commerce/CLAUDE.md "Gateway Trust Headers".
const (
	HeaderUserID  = "X-User-Id"
	HeaderOrgID   = "X-Org-Id"
	HeaderAccount = "X-Billing-Account-Id"
)

// PriceFunc computes the cost (in cents) to record for a completed request.
// It is called AFTER the wrapped handler runs, with the captured status code
// and the per-request context, so it can price by outcome (e.g. charge only on
// success) and by work done (bytes, rows, units recorded on the context by the
// handler). Return 0 to record nothing.
type PriceFunc func(r *http.Request, status int, in AuthInput) int64

// MiddlewareConfig configures Middleware.
type MiddlewareConfig struct {
	// Price computes the per-request cost in cents. Required — without it the
	// middleware would gate but never charge, which is not metering.
	Price PriceFunc

	// Provider labels the recorded usage (e.g. "search", "functions"). It is
	// stored on the commerce transaction so spend can be attributed per product.
	Provider string

	// Identify extracts the billing identity (IAM user + org) from a request.
	// Defaults to IdentityFromGatewayHeaders, which reads the gateway-minted
	// X-User-Id / X-Org-Id headers.
	Identify func(*http.Request) AuthInput

	// Skip lets a request bypass metering entirely (health checks, public
	// paths). Returning true means: no gate, no record. Optional.
	Skip func(*http.Request) bool

	// OnDenied renders the response when Authorize denies. Defaults to a JSON
	// 402 (insufficient balance) / 503 (balance unknown, fail-closed) — the
	// same status mapping the gateway uses.
	OnDenied func(w http.ResponseWriter, r *http.Request, err error)

	// OnRecordError is invoked (best-effort, async) if recording usage fails.
	// Optional — typically wired to the product's logger/metrics. The request
	// has already succeeded; recording failure must not affect the response.
	OnRecordError func(r *http.Request, u Usage, err error)
}

// Middleware returns net/http middleware that gates every request on the
// caller's commerce balance (fail-closed by default) and records usage after a
// successful response. It is the ONE way a non-LLM product opts into
// pay-for-everything: wrap the handler once and every request is metered.
//
// It is plain net/http middleware (func(http.Handler) http.Handler), so it
// composes with the standard library, gorilla/mux (.Use), chi, and anything
// that speaks http.Handler — no per-framework variants.
func (c *Client) Middleware(cfg MiddlewareConfig) func(http.Handler) http.Handler {
	identify := cfg.Identify
	if identify == nil {
		identify = IdentityFromGatewayHeaders
	}
	onDenied := cfg.OnDenied
	if onDenied == nil {
		onDenied = defaultOnDenied
	}
	price := cfg.Price
	if price == nil {
		// A nil Price would gate-without-charging. Refuse silently to charge
		// nothing rather than panic, but this is a misconfiguration: callers
		// MUST supply Price. We treat it as "record nothing".
		price = func(*http.Request, int, AuthInput) int64 { return 0 }
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg.Skip != nil && cfg.Skip(r) {
				next.ServeHTTP(w, r)
				return
			}

			in := identify(r)

			// Pre-request gate. When the client is not configured this always
			// allows (Authorize handles that), so a product can ship the wrap
			// before its billing is wired.
			if err := c.Authorize(r.Context(), in); err != nil {
				onDenied(w, r, err)
				return
			}

			// Run the handler, capturing the status code for outcome pricing.
			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(sw, r)

			// Post-request record. Decoupled from the response: priced by
			// outcome, recorded best-effort so billing never corrupts the
			// reply the user already received.
			cents := price(r, sw.status, in)
			if cents <= 0 || !c.Enabled() {
				return
			}
			u := Usage{
				User:        in.User,  // per-org debit key (matches the gate)
				Actor:       in.Actor, // org/sub, audit only
				Org:         in.Org,
				Currency:    in.Currency,
				AmountCents: cents,
				Provider:    cfg.Provider,
				// The caller's own correlation header, carried for attribution. It is
				// NOT the debit's idempotency key — Record mints that per act — because
				// a header the caller chooses is a caller who can choose to be billed
				// once for everything it sends.
				RequestID: r.Header.Get("X-Request-Id"),
				Status:    statusLabel(sw.status),
				ClientIP:  clientIP(r),
			}
			c.recordAsync(r, u, cfg.OnRecordError)
		})
	}
}

// recordAsync records usage without blocking the response. The detach uses a
// background context so a client disconnect can't cancel the debit.
func (c *Client) recordAsync(r *http.Request, u Usage, onErr func(*http.Request, Usage, error)) {
	go func() {
		if _, err := c.Record(context.Background(), u); err != nil && onErr != nil {
			onErr(r, u, err)
		}
	}()
}

// IdentityFromGatewayHeaders builds an AuthInput from the gateway-minted
// identity headers. User — the account this request pays from — is resolved by
// the ONE rule every layer that touches money shares (hanzoai/account.Payer), so
// this client cannot key a different account than the gate that authorizes the
// request or the ledger that records it. The full "{org}/{sub}" identity is
// recorded as Actor for the audit trail only; it never decides which balance is
// gated.
//
// When there is no org (anonymous / org-less token) User falls back to the bare
// sub so a per-user balance can still gate; without either, User is empty and
// the fail-closed gate denies (anonymous traffic must be bypassed via Skip).
func IdentityFromGatewayHeaders(r *http.Request) AuthInput {
	org := strings.TrimSpace(r.Header.Get(HeaderOrgID))
	sub := strings.TrimSpace(r.Header.Get(HeaderUserID))

	// Which ACCOUNT pays is resolved by the ONE rule every layer that touches money
	// shares (hanzoai/account.Payer), reading the gateway-minted billing_account
	// claim. This was `user := org` — the pool, always — on the premise that prepaid
	// billing is per-org. A person in the shared signup org holds their OWN account,
	// so that premise gated a balance nobody drained.
	user := account.Payer(account.Credential{
		Owner:   org,
		Name:    sub,
		Account: strings.TrimSpace(r.Header.Get(HeaderAccount)),
	}).Subject()
	if user == "" {
		user = sub // org-less fallback: no org names no account, but a sub can still gate
	}
	actor := sub
	if org != "" && sub != "" {
		actor = org + "/" + sub
	}
	return AuthInput{User: user, Actor: actor, Org: org}
}

func defaultOnDenied(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Set("Content-Type", "application/json")
	// A configured per-scope spend cap is a DISTINCT 402 from out-of-funds: the
	// balance is fine, the tenant's own policy ceiling is not. It must map to the
	// same spend_cap_exceeded 402 the zip-native edge gate (denyVerdict) emits, not
	// fall through to 503 — a standalone product on this net/http middleware surfaces
	// the identical, honest verdict.
	if errors.Is(err, ErrSpendCapExceeded) {
		w.WriteHeader(http.StatusPaymentRequired) // 402
		_ = json.NewEncoder(w).Encode(denial("Spend cap reached for this scope. Raise it", "spend_cap_exceeded", brand.ConsolePage(r.Host, "/billing/budgets")))
		return
	}
	if errors.Is(err, ErrInsufficientBalance) {
		w.WriteHeader(http.StatusPaymentRequired) // 402
		page := brand.AddCredit(r.Host)
		if page == "" {
			page = brand.ConsolePage(r.Host, "/billing/credits")
		}
		_ = json.NewEncoder(w).Encode(denial("Insufficient balance. Add credits", "insufficient_balance", page))
		return
	}
	if errors.Is(err, ErrSpendCapUnknown) {
		w.WriteHeader(http.StatusServiceUnavailable) // 503
		_, _ = w.Write([]byte(`{"error":{"message":"The spend cap on this account could not be checked, so the request was not run. Retry shortly.","type":"billing_error","code":"spend_cap_unavailable"}}`))
		return
	}
	// Balance unknown -> fail-closed -> 503 (commerce unreachable / not verifiable).
	w.WriteHeader(http.StatusServiceUnavailable) // 503
	_, _ = w.Write([]byte(`{"error":{"message":"Billing temporarily unavailable","type":"billing_error","code":"balance_unavailable"}}`))
}

// denial is a money refusal in the billing envelope, naming the page that clears it
// on the caller's own brand — in the sentence and as billingUrl, as the zip-native
// gates do (sdk/errmap.go) — or no page, for a brand with none.
func denial(sentence, code, page string) map[string]any {
	e := map[string]any{"message": sentence, "type": "billing_error", "code": code}
	if page != "" {
		e["message"] = sentence + " at " + page
		e["billingUrl"] = page
	}
	return map[string]any{"error": e}
}

func statusLabel(code int) string {
	if code >= 200 && code < 400 {
		return "success"
	}
	return "error"
}

// clientIP is cloud's one address rule, read off net/http. The body that stood here
// returned the LEFT-MOST X-Forwarded-For entry — the one value in the chain a caller
// writes for itself — straight into the billing and audit column.
func clientIP(r *http.Request) string { return geo.IPOf(r) }

// statusWriter captures the response status code for outcome-based pricing.
type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (s *statusWriter) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.wroteHeader = true // implicit 200
	}
	return s.ResponseWriter.Write(b)
}

// Flush propagates flushing if the underlying writer supports it (streaming).
func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

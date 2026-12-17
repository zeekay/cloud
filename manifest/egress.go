package manifest

// egress.go — what each plugin may reach on the internet, and the credentials the
// host holds for it.
//
// A plugin makes no outbound connection of its own: its HTTP calls go to the host
// over its session, and the host makes them (internal/egress). What the host
// permits is read from here, per app, so the list of who may call whom is one
// place and a change to it is a reviewed diff. An app with no row may call no one.
//
// Hosts are exact names, "*.domain" for the subdomains of a domain, or a name with
// a "*" label ("email.*.amazonaws.com"). A name alone means ports 80 and 443. Every
// call, whatever the row, is refused at the connect when the address is not a
// public one.

// EgressKey is a credential the host adds to calls to Host, read from the secret
// store at Secret, so the plugin never holds it. A header of that name the plugin
// sets is replaced.
type EgressKey struct {
	Host, Header, Prefix, Secret string
}

// EgressRule is one app's outbound allowance.
type EgressRule struct {
	Hosts []string
	// Tenant lets the app ask for a destination its tenant owns (egress.Tenant). The
	// host admits it only when the tenant's own connector names that host.
	Tenant bool
	// Upgrades are the protocols the app may upgrade to; none unless listed.
	Upgrades []string
	// Inflight bounds the app's concurrent calls; zero is the host's default.
	Inflight int
	Keys     []EgressKey
}

// Egress is the apps that have a policy, and so the apps that make their calls
// through the host. An app with no row is not gated: it keeps whatever connections
// it makes itself, and is listed by [Ungated] until its calls have been read and a
// row written here. There is no row that admits every host; a row that guessed too
// narrow would break the app, and one that guessed too wide would be no policy.
var Egress = map[string]EgressRule{
	// Email sends through the provider the org configured: SendGrid or SES. The
	// endpoint an org enters for its own provider is the one tenant destination,
	// admitted only when the org's connector names it.
	"email": {Hosts: []string{"api.sendgrid.com", "api.eu.sendgrid.com", "email.*.amazonaws.com", "sns.*.amazonaws.com"}, Tenant: true},
}

// Gated reports whether app makes its outbound calls through the host.
func Gated(app string) bool { _, ok := Egress[app]; return ok }

// Ungated names the apps with no policy: the work left before each is gated.
func Ungated() []string {
	var out []string
	for _, a := range Apps {
		if !Gated(a.Name) {
			out = append(out, a.Name)
		}
	}
	return out
}

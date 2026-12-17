package manifest

import (
	"os"
	"slices"
	"strings"
)

// warehouseTables is, for each package that runs warehouse statements with no request
// behind them (a schema at startup, a refresh loop, a sampler), the enforced tables
// that work reaches across orgs. One grant per app, each table named: an app not
// listed reaches none, and a table not enforced needs no grant.
var warehouseTables = map[string][]string{
	"analytics": {"analytics.serving_org_overview", "hanzo.compute_samples", "hanzo.compute_samples_hourly",
		"analytics.state_org_balances", "analytics.state_subscriptions", "analytics.state_invoices",
		"analytics.dim_orgs", "analytics.dim_users"},
	"commerce": {"hanzo.fleet_org_books", "hanzo.fleet_subscriptions", "hanzo.fleet_invoices",
		"analytics.serving_org_overview", "analytics.state_org_balances", "analytics.state_subscriptions",
		"analytics.state_invoices", "analytics.dim_orgs", "analytics.dim_users"},
	"compute":     {"hanzo.compute_samples", "hanzo.compute_samples_hourly"},
	"agents":      {"hanzo.compute_samples", "hanzo.compute_samples_hourly"},
	"destination": {"hanzo.ad_report"},
	"eval":        {"hanzo.eval_traces", "hanzo.eval_scores"},
	"o11y":        {"hanzo.eval_traces", "hanzo.eval_scores"},
	"link":        {"hanzo.account_usage", "hanzo.account_usage_daily"},
	"usage":       {"hanzo.account_usage", "hanzo.account_usage_daily"},
	"research": {"hanzo.research_experiment", "hanzo.research_attempt", "hanzo.research_artifact",
		"hanzo.research_run"},
}

// warehouseApps are the packages whose children read or write the warehouse (the
// datastore), directly or through hanzo.ai/cloud/datastore and samples. Their
// statements with no request behind them run under the one grant, "background", which
// passes only the tables warehouseTables names for the app.
var warehouseApps = []string{
	"analytics", "commerce", "dataset", "destination", "eval", "event", "guide",
	"label", "leaderboard", "link", "o11y", "provider", "reference", "research",
	"reward", "sbom", "usage", "agents", "compute",
}

// WarehouseSystem is the system grants the named app's child holds: the host's own
// record, never anything the child sends.
func WarehouseSystem(app string) []string {
	for _, a := range Apps {
		if a.Name == app && (slices.Contains(warehouseApps, a.Name) || slices.Contains(warehouseApps, a.Pkg)) {
			return []string{"background"}
		}
	}
	return nil
}

// WarehouseTables is the enforced tables the named app's background work reaches
// across orgs, qualified; the host's own record, never anything the child sends.
func WarehouseTables(app string) []string {
	for _, a := range Apps {
		if a.Name == app {
			if t, ok := warehouseTables[a.Pkg]; ok {
				return t
			}
			return warehouseTables[a.Name]
		}
	}
	return nil
}

// warehouseMarker stands for the warehouse's address in a child's environment.
const warehouseMarker = "session"

// warehouseEnv is what a child is started with in place of the warehouse's address
// and credential: it holds neither, and its statements go to the host over the
// session. Nothing when the deployment has no warehouse.
func (a App) warehouseEnv() []string {
	if strings.TrimSpace(os.Getenv("DATASTORE_ADDR")) == "" {
		return nil
	}
	return []string{"DATASTORE_ADDR=" + warehouseMarker, "DATASTORE_PASSWORD=", "DATASTORE_USER="}
}

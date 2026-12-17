package manifest

import (
	"os"
	"slices"
	"strings"
)

// warehouseApps are the packages whose children read or write the warehouse (the
// datastore), directly or through hanzo.ai/cloud/datastore and samples. Their
// statements with no request behind them (a schema at startup, a refresh loop) run
// under the one grant, "background".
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

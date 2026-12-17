package manifest

import (
	"os"
	"slices"
	"strings"
)

// kvSpaces are the coordination names an app owns beyond its own name and package
// directory: an app that composes others is the owner of theirs. The host's KV
// service grants a child the keys and channels under its own names and no others
// (internal/driver/relay).
var kvSpaces = map[string][]string{
	"agent":   {"agents", "coding"},
	"project": {"projects"},
}

// KVSpaces is every name the named app's child may coordinate under: the app's name,
// its package directory, and what it composes. Empty for an app the manifest does not
// know.
func KVSpaces(app string) []string {
	for _, a := range Apps {
		if a.Name == app {
			out := []string{a.Name}
			if a.Pkg != "" {
				out = append(out, a.Pkg)
			}
			return slices.Concat(out, kvSpaces[app])
		}
	}
	return nil
}

// kvMarker stands for the KV's address in a child's environment. A child holds no
// credential and dials nothing: its questions go to the host over the session, and
// the variable only says that the deployment shares a KV.
const kvMarker = "kv://session@localhost"

// kvEnv is what a child is started with in place of the KV's address, or nothing when
// the deployment shares no KV.
func (a App) kvEnv() []string {
	if strings.TrimSpace(os.Getenv("KV_URL")) == "" {
		return nil
	}
	return []string{"KV_URL=" + kvMarker}
}

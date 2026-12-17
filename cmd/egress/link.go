package main

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// linked are the packages a plugin binary must not contain, by the name the ledger
// gives the kind. A match is a dependency path equal to the entry, or under it
// when the entry ends in a slash.
var linked = []struct {
	kind Kind
	pkg  string
}{
	{"link-tls", "crypto/tls"},
	{"link-pg", "github.com/jackc/pgx/"},
	{"link-nats", "github.com/nats-io/"},
	{"link-redis", "github.com/redis/"},
	{"link-aws", "github.com/aws/"},
	{"link-smtp", "net/smtp"},
	{"link-ws", "github.com/gorilla/websocket"},
	{"link-kafka", "github.com/segmentio/kafka-go"},
}

type listed struct {
	ImportPath string
	Deps       []string
}

// closure reports, for each plugin command, which forbidden packages its binary
// links. dir is the module root.
func closure(root string) ([]Finding, error) {
	cmd := exec.Command("go", "list", "-json=ImportPath,Deps", "./plugin/...")
	cmd.Dir = root
	cmd.Env = append(cmd.Environ(), "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		var msg string
		if ee, ok := err.(*exec.ExitError); ok {
			msg = string(ee.Stderr)
		}
		return nil, fmt.Errorf("go list: %v %s", err, msg)
	}
	dec := json.NewDecoder(strings.NewReader(string(out)))
	var all []Finding
	for dec.More() {
		var p listed
		if err := dec.Decode(&p); err != nil {
			return nil, err
		}
		// Only a plugin's own command is a binary: plugin/<name>, not the shared
		// helpers beside them or the generators.
		rest := p.ImportPath[strings.Index(p.ImportPath, "/plugin/")+len("/plugin/"):]
		if strings.Contains(rest, "/") || strings.HasPrefix(rest, "gen-") {
			continue
		}
		have := map[string]bool{}
		for _, d := range p.Deps {
			have[d] = true
		}
		for _, l := range linked {
			for _, d := range p.Deps {
				if d == l.pkg || (strings.HasSuffix(l.pkg, "/") && strings.HasPrefix(d, l.pkg)) {
					all = append(all, Finding{Dir: "plugin/" + rest, Kind: l.kind, File: "plugin/" + rest, Detail: d})
					break
				}
			}
		}
	}
	return all, nil
}

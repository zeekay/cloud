package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Kind is what a finding is.
type Kind string

const (
	Dial      Kind = "dial"
	Listen    Kind = "listen"
	Transport Kind = "transport"
	Capture   Kind = "capture"
	TLS       Kind = "tls"
	SQL       Kind = "sql"
	SMTP      Kind = "smtp"
	WS        Kind = "ws"
	Driver    Kind = "driver"
	Vendor    Kind = "vendor"
	Exec      Kind = "exec"
)

// Finding is one breach: where, what, and a detail for the inventory.
type Finding struct {
	Dir    string
	Kind   Kind
	File   string
	Detail string
}

// importKinds maps an import path, by prefix, to the kind it is. Order matters:
// the first match wins.
var importKinds = []struct {
	prefix string
	kind   Kind
}{
	{"crypto/tls", TLS},
	{"net/smtp", SMTP},
	{"github.com/gorilla/websocket", WS},
	{"github.com/coder/websocket", WS},
	{"nhooyr.io/websocket", WS},
	{"golang.org/x/net/websocket", WS},
	{"github.com/jackc/pgx", Driver},
	{"github.com/lib/pq", Driver},
	{"github.com/nats-io/", Driver},
	{"github.com/redis/", Driver},
	{"github.com/go-redis/", Driver},
	{"github.com/valkey-io/", Driver},
	{"github.com/ClickHouse/", Driver},
	{"go.mongodb.org/", Driver},
	{"github.com/segmentio/kafka-go", Driver},
	{"github.com/twmb/franz-go", Driver},
	{"github.com/IBM/sarama", Driver},
	{"github.com/rabbitmq/", Driver},
	{"github.com/streadway/amqp", Driver},
	{"github.com/minio/", Driver},
	{"github.com/aws/", Driver},
	{"go-simpler.org/", Driver},
	{"gopkg.in/gomail", SMTP},
	{"github.com/wneessen/go-mail", SMTP},
	{"github.com/stripe/", Vendor},
	{"github.com/twilio/", Vendor},
	{"github.com/sendgrid/", Vendor},
	{"github.com/slack-go/", Vendor},
	{"github.com/google/go-github", Vendor},
	{"github.com/shurcooL/githubv4", Vendor},
	{"github.com/bradleyfalzon/ghinstallation", Vendor},
	{"github.com/openai/", Vendor},
	{"github.com/sashabaranov/go-openai", Vendor},
	{"github.com/anthropics/", Vendor},
	{"google.golang.org/api", Vendor},
	{"github.com/square/", Vendor},
	{"github.com/plaid/", Vendor},
}

// netCalls are the selectors of package net that open a connection or a listener.
var netCalls = map[string]Kind{
	"Dial": Dial, "DialTimeout": Dial, "DialTCP": Dial, "DialUDP": Dial, "DialUnix": Dial, "DialIP": Dial, "Dialer": Dial,
	"Listen": Listen, "ListenTCP": Listen, "ListenUDP": Listen, "ListenUnix": Listen, "ListenPacket": Listen, "ListenConfig": Listen, "ListenIP": Listen, "ListenMulticastUDP": Listen,
}

var httpCalls = map[string]Kind{
	"Transport":      Transport,
	"ListenAndServe": Listen, "ListenAndServeTLS": Listen, "Server": Listen,
	"DefaultTransport": Capture,
}

// scanFile reports what one source file does.
func scanFile(fset *token.FileSet, path string, src any) ([]Finding, error) {
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []Finding
	add := func(k Kind, detail string) {
		out = append(out, Finding{Kind: k, File: path, Detail: detail})
	}
	names := map[string]string{} // local name -> import path
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := filepath.Base(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		names[name] = p
		for _, k := range importKinds {
			if strings.HasPrefix(p, k.prefix) {
				add(k.kind, p)
				break
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			if !ok {
				return true
			}
			switch names[id.Name] {
			case "net":
				if k, ok := netCalls[x.Sel.Name]; ok {
					add(k, "net."+x.Sel.Name)
				}
			case "database/sql":
				if x.Sel.Name == "Open" || x.Sel.Name == "OpenDB" {
					add(SQL, "sql."+x.Sel.Name)
				}
			case "net/http":
				if k, ok := httpCalls[x.Sel.Name]; ok {
					add(k, "http."+x.Sel.Name)
				}
			}
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && names[id.Name] == "os/exec" && strings.HasPrefix(sel.Sel.Name, "Command") {
				add(Exec, "exec."+sel.Sel.Name+" "+program(sel.Sel.Name, x.Args))
			}
		}
		return true
	})
	return out, nil
}

// program is the command an exec call names, when it is a literal.
func program(fn string, args []ast.Expr) string {
	i := 0
	if fn == "CommandContext" {
		i = 1
	}
	if i < len(args) {
		if lit, ok := args[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			s, _ := strconv.Unquote(lit.Value)
			return s
		}
	}
	return "(dynamic)"
}

// exempt is the session package, the one place a connection is the point.
var exempt = []string{"sdk/egress"}

// dirOf is the unit a finding is charged to: an app, a plugin, or an sdk package.
func dirOf(rel string) string {
	parts := strings.Split(filepath.ToSlash(filepath.Dir(rel)), "/")
	switch parts[0] {
	case "apps", "plugin":
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
	}
	return strings.Join(parts, "/")
}

// scanTree scans every shipped Go file under apps, plugin, sdk and internal/driver
// of root. The last is the connection layer every plugin links by a blank import.
func scanTree(root string) ([]Finding, error) {
	fset := token.NewFileSet()
	var all []Finding
	for _, top := range []string{"apps", "plugin", "sdk", "internal/driver"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				n := d.Name()
				if n == "testdata" || n == "node_modules" || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "gen-") {
					return filepath.SkipDir
				}
				for _, e := range exempt {
					if rel == e {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fs, err := scanFile(fset, path, nil)
			if err != nil {
				return err
			}
			for _, f := range fs {
				f.Dir, f.File = dirOf(rel), rel
				all = append(all, f)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return all, nil
}

// kinds is the ledger form: directory to the set of kinds found there.
func kinds(fs []Finding) map[string]map[Kind]bool {
	m := map[string]map[Kind]bool{}
	for _, f := range fs {
		if m[f.Dir] == nil {
			m[f.Dir] = map[Kind]bool{}
		}
		m[f.Dir][f.Kind] = true
	}
	return m
}

func sorted[K ~string, V any](m map[K]V) []K {
	ks := make([]K, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	return ks
}

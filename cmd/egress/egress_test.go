package main

import (
	"go/token"
	"reflect"
	"testing"
)

func scan(t *testing.T, src string) []Finding {
	t.Helper()
	fs, err := scanFile(token.NewFileSet(), "x.go", src)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func kindsOf(fs []Finding) []Kind {
	var out []Kind
	for _, f := range fs {
		out = append(out, f.Kind)
	}
	return out
}

func TestScanFindsTheWaysAroundTheSession(t *testing.T) {
	src := `package x
import (
	"crypto/tls"
	"database/sql"
	"net"
	"net/http"
	"os/exec"
	"github.com/jackc/pgx/v5"
)
var _ = tls.Config{}
func f() {
	net.Dial("tcp", "a:1")
	_ = &net.Dialer{}
	net.Listen("tcp", ":0")
	_ = &http.Transport{}
	_ = http.DefaultTransport
	http.ListenAndServe(":1", nil)
	sql.Open("pgx", "")
	exec.CommandContext(nil, "git", "clone")
}`
	got := kindsOf(scan(t, src))
	want := map[Kind]int{TLS: 1, Driver: 1, Dial: 2, Listen: 2, Transport: 1, Capture: 1, SQL: 1, Exec: 1}
	have := map[Kind]int{}
	for _, k := range got {
		have[k]++
	}
	if !reflect.DeepEqual(have, want) {
		t.Fatalf("got %v want %v", have, want)
	}
}

func TestAnHTTPClientThatNamesNoTransportIsFine(t *testing.T) {
	src := `package x
import ("net/http"; "database/sql"; "time")
var c = &http.Client{Timeout: time.Second}
func f(db *sql.DB, r *http.Request) { http.Get("x"); c.Do(r); db.Query("") }`
	if fs := scan(t, src); len(fs) != 0 {
		t.Fatalf("%v", fs)
	}
}

func TestCompareFailsBothWays(t *testing.T) {
	found := map[string]map[Kind]bool{"apps/a": {Dial: true, TLS: true}}
	allowed := map[string]map[Kind]bool{"apps/a": {Dial: true}, "apps/gone": {Exec: true}}
	got := compare(found, allowed)
	if len(got) != 2 {
		t.Fatalf("want a new breach and a stale line, got %v", got)
	}
	if len(compare(found, found)) != 0 {
		t.Fatal("a ledger equal to the findings must pass")
	}
}

// The repository itself: nothing outside egress.allow, and nothing in it that is
// gone. This is the gate; CI runs the same check as `go run ./cmd/egress`.
func TestRepositoryMatchesLedger(t *testing.T) {
	fs, err := scanTree("../..")
	if err != nil {
		t.Fatal(err)
	}
	cl, err := closure("../..")
	if err != nil {
		t.Fatal(err)
	}
	want, err := readLedger("../../" + ledger)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range compare(kinds(append(fs, cl...)), want) {
		t.Error(p)
	}
}

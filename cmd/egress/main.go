package main

import (
	"bufio"
	"flag"
	"fmt"
	"hanzo.ai/cloud/manifest"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const ledger = "egress.allow"

func main() {
	root := flag.String("root", ".", "module root")
	inventory := flag.Bool("inventory", false, "print every finding counted by app and kind, and exit 0")
	allow := flag.Bool("allow", false, "print the findings in egress.allow's format and exit 0")
	ungated := flag.Bool("ungated", false, "print the apps with no egress policy, which are not on the gate, and exit 0")
	flag.Parse()
	if *ungated {
		for _, a := range manifest.Ungated() {
			fmt.Println(a)
		}
		return
	}

	fs, err := scanTree(*root)
	if err == nil {
		var cl []Finding
		if cl, err = closure(*root); err == nil {
			fs = append(fs, cl...)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "egress:", err)
		os.Exit(2)
	}
	switch {
	case *inventory:
		inv(os.Stdout, fs)
		return
	case *allow:
		ledgerText(os.Stdout, kinds(fs))
		return
	}
	want, err := readLedger(filepath.Join(*root, ledger))
	if err != nil {
		fmt.Fprintln(os.Stderr, "egress:", err)
		os.Exit(2)
	}
	if problems := compare(kinds(fs), want); len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "egress:", p)
		}
		os.Exit(1)
	}
}

// readLedger reads "<dir> <kind>..." lines; # starts a comment.
func readLedger(path string) (map[string]map[Kind]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]map[Kind]bool{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			return nil, fmt.Errorf("%s:%d: want \"<dir> <kind>...\"", path, n)
		}
		if m[parts[0]] == nil {
			m[parts[0]] = map[Kind]bool{}
		}
		for _, k := range parts[1:] {
			m[parts[0]][Kind(k)] = true
		}
	}
	return m, sc.Err()
}

// compare returns what differs between what is found and what the ledger allows,
// in both directions: a breach not listed is new, a listed one not found is a line
// to delete.
func compare(found, allowed map[string]map[Kind]bool) []string {
	var out []string
	for _, dir := range sorted(found) {
		for _, k := range sorted(found[dir]) {
			if !allowed[dir][k] {
				out = append(out, fmt.Sprintf("%s: %s is not allowed. A plugin makes no connection of its own: send HTTP through sdk/egress and data through its session. See cmd/egress/doc.go.", dir, k))
			}
		}
	}
	for _, dir := range sorted(allowed) {
		for _, k := range sorted(allowed[dir]) {
			if !found[dir][k] {
				out = append(out, fmt.Sprintf("%s: %s is no longer found; delete it from %s so the ledger stays the work left.", dir, k, ledger))
			}
		}
	}
	return out
}

func ledgerText(w *os.File, m map[string]map[Kind]bool) {
	for _, dir := range sorted(m) {
		ks := sorted(m[dir])
		parts := make([]string, len(ks))
		for i, k := range ks {
			parts[i] = string(k)
		}
		fmt.Fprintf(w, "%s %s\n", dir, strings.Join(parts, " "))
	}
}

// inv prints the findings counted by kind and by directory, then the exec lines.
func inv(w *os.File, fs []Finding) {
	byKind := map[Kind]map[string]int{}
	files := map[Kind]map[string]bool{}
	for _, f := range fs {
		if byKind[f.Kind] == nil {
			byKind[f.Kind], files[f.Kind] = map[string]int{}, map[string]bool{}
		}
		byKind[f.Kind][f.Dir]++
		files[f.Kind][f.File] = true
	}
	for _, k := range sorted(byKind) {
		total := 0
		for _, n := range byKind[k] {
			total += n
		}
		fmt.Fprintf(w, "%-12s %4d sites, %3d files, %3d dirs\n", k, total, len(files[k]), len(byKind[k]))
	}
	fmt.Fprintln(w)
	type row struct {
		dir string
		n   int
		ks  []string
	}
	per := map[string]*row{}
	for _, f := range fs {
		if strings.HasPrefix(string(f.Kind), "link-") {
			continue
		}
		r := per[f.Dir]
		if r == nil {
			r = &row{dir: f.Dir}
			per[f.Dir] = r
		}
		r.n++
	}
	for dir, ks := range kinds(fs) {
		if r := per[dir]; r != nil {
			for _, k := range sorted(ks) {
				if !strings.HasPrefix(string(k), "link-") {
					r.ks = append(r.ks, string(k))
				}
			}
		}
	}
	rows := make([]*row, 0, len(per))
	for _, r := range per {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].n != rows[j].n {
			return rows[i].n > rows[j].n
		}
		return rows[i].dir < rows[j].dir
	})
	for _, r := range rows {
		fmt.Fprintf(w, "%4d  %-28s %s\n", r.n, r.dir, strings.Join(r.ks, " "))
	}
	fmt.Fprintln(w)
	cmds := map[string]int{}
	for _, f := range fs {
		if f.Kind == Exec {
			cmds[strings.TrimPrefix(f.Detail, "exec.")]++
		}
	}
	for _, c := range sorted(cmds) {
		fmt.Fprintf(w, "%4d  %s\n", cmds[c], c)
	}
	linkTotals := map[Kind]int{}
	for _, f := range fs {
		if strings.HasPrefix(string(f.Kind), "link-") {
			linkTotals[f.Kind]++
		}
	}
	fmt.Fprintln(w)
	for _, k := range sorted(linkTotals) {
		fmt.Fprintf(w, "%-12s linked by %3d plugin binaries\n", k, linkTotals[k])
	}
}

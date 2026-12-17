package warehouse

import (
	"context"
	"strings"
)

// Table is a warehouse table whose rows the server limits to the verified org: a row
// policy hides other orgs' rows from the pool's user, and a constraint refuses an
// insert for another org. Both read the scope the host puts on each statement.
type Table struct {
	// DB is the table's database; empty is the pool's own.
	DB string
	// Name is the table's name.
	Name string
	// Col is the column that holds the org; empty is "org".
	Col string
	// Mutate says the table has a named host operation (Purge, DropPartition) for the
	// apps that delete from it. A policy does not govern a mutation, so a child's own
	// DELETE, UPDATE, DROP or TRUNCATE of an enrolled table is refused.
	Mutate bool
	// PartitionOrg says the table's partition key begins with the org.
	PartitionOrg bool
}

// Enrolled is every table the server enforces. Each is org-leading, written by a
// verified request or by a background job under a grant that names the table, and
// read inside one org.
var Enrolled = []Table{
	{Name: "compute_samples"},
	{Name: "account_usage"},
	{Name: "account_usage_daily"},
	{Name: "research_experiment"},
	{Name: "research_attempt"},
	{Name: "research_artifact"},
	{Name: "research_run"},
	{Name: "eval_traces"},
	{Name: "eval_scores"},
	{Name: "ad_report"},
	{Name: "fleet_org_books"},
	{Name: "fleet_subscriptions"},
	{Name: "fleet_invoices"},
	{DB: "analytics", Name: "serving_org_overview"},
	{DB: "analytics", Name: "state_org_balances"},
	{DB: "analytics", Name: "state_subscriptions"},
	{DB: "analytics", Name: "state_invoices"},
	{DB: "analytics", Name: "dim_orgs"},
	{DB: "analytics", Name: "dim_users"},
	{Name: "compute_samples_hourly"},
}

// Views are the materialized views that may be created over an enrolled table: each
// copies rows as they are inserted, outside any policy, so only the ones named here
// (whose target is itself enrolled or holds nothing a tenant reads) are allowed.
var Views = []string{"compute_samples_hourly_mv", "account_usage_daily_mv"}

// Enroller is a store that enforces Tables: the host's scoped pool.
type Enroller interface {
	// Database is the pool's own database.
	Database() string
	// Tables is what it enforces.
	Tables() []Table
	// Enrol makes sure every table in ts that exists has its policy and constraint, and
	// returns once it does. force repeats it for tables already done (after DDL).
	Enrol(ctx context.Context, ts []Table, force bool) error
}

// Qualified is the table's database-qualified name; db is the pool's own.
func (t Table) Qualified(db string) string {
	if t.DB != "" {
		return t.DB + "." + t.Name
	}
	return db + "." + t.Name
}

// Column is the table's org column.
func (t Table) Column() string {
	if t.Col != "" {
		return t.Col
	}
	return "org"
}

// mentions returns the identifiers a statement names, as database-qualified names (a
// bare name takes db), and the statement's words in upper case. Strings and comments
// are skipped; quoted identifiers count.
func mentions(sql, db string) (names []string, words map[string]bool) {
	words = map[string]bool{}
	type tok struct {
		s   string
		dot bool
	}
	var toks []tok
	i := 0
	for i < len(sql) {
		c := sql[i]
		switch {
		case c == '\'':
			i = skipQuoted(sql, i, '\'')
		case c == '"' || c == '`':
			j := skipQuoted(sql, i, c)
			toks = append(toks, tok{s: sql[i+1 : max(i+1, j-1)]})
			i = j
		case c == '-' && strings.HasPrefix(sql[i:], "--"):
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
		case c == '/' && strings.HasPrefix(sql[i:], "/*"):
			if j := strings.Index(sql[i+2:], "*/"); j >= 0 {
				i += j + 4
			} else {
				i = len(sql)
			}
		case isWord(c):
			j := i
			for j < len(sql) && (isWord(sql[j]) || sql[j] >= '0' && sql[j] <= '9') {
				j++
			}
			words[strings.ToUpper(sql[i:j])] = true
			toks = append(toks, tok{s: sql[i:j]})
			i = j
		case c == '.':
			toks = append(toks, tok{dot: true})
			i++
		default:
			toks = append(toks, tok{s: "\x00"}) // any other character ends a run
			i++
		}
	}
	for k, t := range toks {
		if t.dot || t.s == "\x00" {
			continue
		}
		if k+1 < len(toks) && toks[k+1].dot {
			continue // a database, not a table
		}
		if k >= 2 && toks[k-1].dot && toks[k-2].s != "" && toks[k-2].s != "\x00" {
			names = append(names, toks[k-2].s+"."+t.s)
		} else {
			names = append(names, db+"."+t.s)
		}
	}
	return names, words
}

// forbiddenAlter are the ALTER clauses that rewrite or remove rows or the table's own
// guards; adding a column is the one thing an app's own DDL needs.
var forbiddenAlter = []string{
	"DELETE", "UPDATE", "DROP", "MODIFY", "CLEAR", "MOVE", "REPLACE", "ATTACH", "DETACH",
	"FREEZE", "FETCH", "RENAME", "CONSTRAINT", "TTL", "SETTING", "MATERIALIZE", "APPLY",
}

// Classify says which enrolled tables a statement names, and refuses what a policy
// does not cover: a mutation of an enrolled table, a dictionary over one, or a
// materialized view over one that is not in Views. The database db is the pool's.
func Classify(sql, db string, enrolled []Table) ([]Table, error) {
	names, words := mentions(sql, db)
	have := map[string]bool{}
	for _, n := range names {
		have[strings.ToLower(n)] = true
	}
	var hit []Table
	for _, t := range enrolled {
		if have[strings.ToLower(t.Qualified(db))] {
			hit = append(hit, t)
		}
	}
	first := firstWord(sql)
	if first == "CREATE" && words["DICTIONARY"] {
		return nil, ErrScreened // its source names a table in a string, which is not read here
	}
	if len(hit) == 0 && !(first == "CREATE" && words["MATERIALIZED"] && words["VIEW"]) {
		return nil, nil
	}
	switch first {
	case "SELECT", "WITH", "INSERT", "EXISTS", "DESCRIBE", "DESC", "SHOW", "EXPLAIN", "OPTIMIZE":
		return hit, nil
	case "CREATE":
		switch {
		case words["MATERIALIZED"] && words["VIEW"]:
			if len(hit) == 0 {
				return nil, nil
			}
			for _, v := range Views {
				if have[strings.ToLower(db+"."+v)] {
					return hit, nil
				}
			}
			return nil, ErrScreened
		}
		return hit, nil
	case "ALTER":
		if !words["ADD"] {
			return nil, ErrScreened
		}
		for _, w := range forbiddenAlter {
			if words[w] {
				return nil, ErrScreened
			}
		}
		return hit, nil
	}
	return nil, ErrScreened // DELETE, DROP, TRUNCATE, RENAME, EXCHANGE, ...
}

func firstWord(sql string) string {
	i := 0
	for i < len(sql) {
		switch {
		case sql[i] == ' ' || sql[i] == '\n' || sql[i] == '\t' || sql[i] == '\r' || sql[i] == '(':
			i++
		case strings.HasPrefix(sql[i:], "--"):
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
		case strings.HasPrefix(sql[i:], "/*"):
			j := strings.Index(sql[i+2:], "*/")
			if j < 0 {
				return ""
			}
			i += j + 4
		default:
			j := i
			for j < len(sql) && (isWord(sql[j]) || sql[j] >= '0' && sql[j] <= '9') {
				j++
			}
			return strings.ToUpper(sql[i:j])
		}
	}
	return ""
}

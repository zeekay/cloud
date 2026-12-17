package warehouse

import (
	"context"
	"errors"
	"strings"
)

// Scope is whose rows a statement may touch, as the host decided it from the verified
// request and the grants it recorded, never from anything in the statement. The pool
// puts it on the statement as server settings (SQL_org, SQL_grant, the grant being the comma-fenced list of its tables), and the row policy
// and insert constraint on a table read them there.
type Scope struct {
	// Org is the verified request's org; its rows and no others.
	Org string
	// Tables are the tables a background grant reaches across orgs: one grant per app,
	// naming each table it needs, qualified. No request stands behind such work.
	Tables []string
	// All is a SuperAdmin's explicit read across every org's rows of the enforced
	// tables. The host sets it, only from a verified SuperAdmin, after it has recorded
	// the read.
	All bool
}

type scopeKey struct{}

// WithScope returns ctx carrying s.
func WithScope(ctx context.Context, s Scope) context.Context {
	return context.WithValue(ctx, scopeKey{}, s)
}

type allKey struct{}

// WithAllOrgs marks the reads under ctx as a SuperAdmin's read across every org. The
// host decides: a child that is not serving a verified SuperAdmin's request is refused.
func WithAllOrgs(ctx context.Context) context.Context {
	return context.WithValue(ctx, allKey{}, true)
}

// AllOrgs reports whether ctx asks for a read across every org.
func AllOrgs(ctx context.Context) bool { b, _ := ctx.Value(allKey{}).(bool); return b }

// ScopeOf is the scope ctx carries. A context with none is the host's own code.
func ScopeOf(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(scopeKey{}).(Scope)
	return s, ok
}

// ErrScreened is the refusal of a child's statement that could name its own scope.
var ErrScreened = errors.New("warehouse: the statement may not name or change a scope")

// starts are the statements a child may run: reads, writes and the table's own
// definition. Everything else (SET, GRANT, SYSTEM, KILL, USE, ATTACH, ...) is the
// host's.
var starts = map[string]bool{
	"SELECT": true, "WITH": true, "INSERT": true, "CREATE": true, "ALTER": true, "DROP": true,
	"TRUNCATE": true, "OPTIMIZE": true, "RENAME": true, "EXISTS": true, "DESCRIBE": true,
	"DESC": true, "SHOW": true, "EXPLAIN": true, "EXCHANGE": true,
}

// Screen refuses a statement that could set or override a scope. A setting any
// SELECT inside it names (even in a subquery or a view definition) would override the
// host's, so any word beginning SQL_ is refused, whether bare or quoted, and so is a
// second statement. Quoted strings and comments are data and are skipped.
func Screen(sql string) error {
	first := true
	i := 0
	for i < len(sql) {
		c := sql[i]
		switch {
		case c == '\'':
			i = skipQuoted(sql, i, '\'')
		case c == '"' || c == '`':
			j := skipQuoted(sql, i, c)
			if scoped(sql[i+1 : max(i+1, j-1)]) {
				return ErrScreened
			}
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
		case c == ';':
			if strings.TrimSpace(sql[i+1:]) != "" {
				return ErrScreened
			}
			i = len(sql)
		case isWord(c):
			j := i
			for j < len(sql) && (isWord(sql[j]) || sql[j] >= '0' && sql[j] <= '9') {
				j++
			}
			w := sql[i:j]
			if first {
				if !starts[strings.ToUpper(w)] {
					return ErrScreened
				}
				first = false
			}
			if scoped(w) {
				return ErrScreened
			}
			i = j
		default:
			i++
		}
	}
	return nil
}

func isWord(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func scoped(w string) bool { return len(w) >= 4 && strings.EqualFold(w[:4], "SQL_") }

// skipQuoted returns the index after the quote that closes the one at i; a doubled
// quote and a backslash escape continue it.
func skipQuoted(s string, i int, q byte) int {
	for j := i + 1; j < len(s); j++ {
		switch {
		case s[j] == '\\':
			j++
		case s[j] == q:
			if j+1 < len(s) && s[j+1] == q {
				j++
				continue
			}
			return j + 1
		}
	}
	return len(s)
}

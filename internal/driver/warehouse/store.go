package warehouse

import "context"

// Store is the warehouse as a caller sees it, in the host (Local) or in a child
// (Remote).
type Store interface {
	// Ready reports whether the warehouse is reachable now.
	Ready() bool
	// Wait blocks until it is, the context ends, or it can never be.
	Wait(ctx context.Context) error
	// Exec runs one statement and answers once the warehouse confirmed it.
	Exec(ctx context.Context, stmt string, args ...any) error
	// Query runs a read and returns every row, by column name.
	Query(ctx context.Context, query string, args ...any) ([]map[string]any, error)
	// Rows runs a read and yields its rows as they arrive; Close it.
	Rows(ctx context.Context, query string, args ...any) (Rows, error)
	// Batch inserts rows with one INSERT statement ("INSERT INTO t (a, b) VALUES (?, ?)")
	// and answers the number the warehouse confirmed.
	Batch(ctx context.Context, stmt string, rows [][]any) (int, error)
}

// Rows is a read's result, one row at a time.
type Rows interface {
	Columns() []string
	Next() bool
	// Values is the current row, one value per column, in the column's native type.
	Values() []any
	Err() error
	Close() error
}

// Collect reads rows to the end into maps by column name, and closes them.
func Collect(rs Rows) ([]map[string]any, error) {
	defer rs.Close()
	cols := rs.Columns()
	out := make([]map[string]any, 0, 16)
	for rs.Next() {
		vs := rs.Values()
		row := make(map[string]any, len(cols))
		for i, c := range cols {
			row[c] = vs[i]
		}
		out = append(out, row)
	}
	return out, rs.Err()
}

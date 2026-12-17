package eval

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	luxlog "github.com/luxfi/log"
	"hanzo.ai/cloud/datastore"
	wh "hanzo.ai/cloud/internal/driver/warehouse"
)

// capture is a warehouse that records the reads it is asked.
type capture struct {
	wh.Store
	mu  sync.Mutex
	sql []string
	arg [][]any
}

func (c *capture) Query(_ context.Context, q string, args ...any) ([]map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sql, c.arg = append(c.sql, q), append(c.arg, args)
	return nil, nil
}

// The span reads are scoped by the row's org column, the one the server enforces, and
// never by an attribute of the span.
func TestLatencyFiltersByTheOrgColumn(t *testing.T) {
	prev := datastore.Store()
	c := &capture{Store: prev}
	datastore.Use(c)
	t.Cleanup(func() { datastore.Use(prev) })
	tel := &dsTelemetry{db: "hanzo", log: luxlog.NewNoOpLogger()}
	f := MetricsFilter{Org: "acme", Since: time.Unix(1700000000, 0), Until: time.Unix(1700003600, 0)}
	tel.latency(context.Background(), f)
	if len(c.sql) != 2 {
		t.Fatalf("asked %d reads, want 2", len(c.sql))
	}
	for i, q := range c.sql {
		if strings.Contains(q, "org_id") || !strings.Contains(q, "AND org = ?") {
			t.Errorf("read %d does not filter by the org column: %s", i, q)
		}
		if got := c.arg[i][len(c.arg[i])-1]; got != "acme" {
			t.Errorf("read %d binds %v for the org", i, got)
		}
	}
	f.AllOrgs = true
	c.sql, c.arg = nil, nil
	tel.latency(context.Background(), f)
	for _, q := range c.sql {
		if strings.Contains(q, "org = ?") {
			t.Errorf("an all-orgs read still filters by org: %s", q)
		}
	}
}

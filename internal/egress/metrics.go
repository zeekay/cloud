package egress

import (
	"context"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Metrics records each call as counters and a duration histogram, in the naming of
// the host's other data-plane series. The host label is the host called, except
// for a child whose targets are tenant-supplied, where it is "tenant": the label
// set must stay bounded by policy, not by what callers type.
type Metrics struct {
	once     sync.Once
	calls    metric.Int64Counter
	in, out  metric.Int64Counter
	duration metric.Float64Histogram
	reused   metric.Int64Counter
}

func (m *Metrics) init() {
	m.once.Do(func() {
		meter := otel.Meter("hanzo.cloud.egress")
		m.calls, _ = meter.Int64Counter("hanzo_egress_requests_total",
			metric.WithDescription("Outbound HTTP calls a plugin made through the host."))
		m.in, _ = meter.Int64Counter("hanzo_egress_request_bytes_total",
			metric.WithDescription("Request body bytes the host sent upstream for a plugin."), metric.WithUnit("By"))
		m.out, _ = meter.Int64Counter("hanzo_egress_response_bytes_total",
			metric.WithDescription("Response body bytes the host returned to a plugin."), metric.WithUnit("By"))
		m.reused, _ = meter.Int64Counter("hanzo_egress_conn_reused_total",
			metric.WithDescription("Outbound calls that used an upstream connection already open."))
		m.duration, _ = meter.Float64Histogram("hanzo_egress_duration_seconds",
			metric.WithDescription("Time from a plugin's request to the end of its response."), metric.WithUnit("s"))
	})
}

// Record implements Recorder.
func (m *Metrics) Record(ctx context.Context, c Call) {
	m.init()
	host := c.Host
	if c.Tenant {
		host = "tenant"
	}
	attrs := metric.WithAttributes(
		attribute.String("child", c.Child),
		attribute.String("host", host),
		attribute.String("outcome", c.Outcome),
		attribute.Int("status_class", c.Status/100),
	)
	m.calls.Add(ctx, 1, attrs)
	m.in.Add(ctx, c.In, attrs)
	m.out.Add(ctx, c.Out, attrs)
	m.duration.Record(ctx, c.Elapsed.Seconds(), attrs)
	if c.Reused {
		m.reused.Add(ctx, 1, attrs)
	}
}

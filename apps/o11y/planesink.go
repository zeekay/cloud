// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// planesink.go — the WRITE half of cloud's own telemetry, ON THE EVENT PLANE.
//
// Spans and logs that reach this binary land in event.span / event.log, never in
// the retired o11y_* databases.
//
// THEY DO NOT SHARE AN ENVELOPE WITH event.fact, and this comment used to say
// they did — "the same 15-column envelope every other signal shares". Measured
// 2026-08-20: fact 41 columns, error 32, log 25, span 24, event 16, metric 8. No
// two agree and not one of them is 15.
//
// That matters because event.fact IS the canonical occurrence table and its
// signal enum already carries "log" and "span", so this looks like a migration
// waiting on a constant swap. It is not. event.log carries resource_fingerprint,
// the join key every log read narrows through (see planeLogResourceTable below),
// and event.fact has no such column — so a log written there is a log no service
// filter can find. Finishing the merge means a column on a 41-column table, the
// read plane, and a backfill; it does not mean editing the two lines under it.
//
// ONE shape for every signal's write path, and it is the shape metrics.go already
// proved: a ZAP
// receiver decodes the wire, a native writer appends a prepared batch over the
// branded datastore client. No embedded otelcol pipeline, no pdata bridge, no
// exporter fork — the previous path (ingest.go + zapingest.go + spanconv.go +
// tracesink.go) existed to feed the SigNoz-schema exporters, and with the plane
// as the store the entire translation layer is deleted rather than ported.
//
// Wire compatibility is exact: the same ZAP span wire on :4317 and log wire on
// :4318 the embedded collector bound (zapreceiver / zaplogreceiver — the same
// decoders it used), so no sender changes. The in-process trace sink keeps its
// contract too: host.RegisterTraceSink receives the live SDK batch and this
// file writes it as rows — one converter fewer than the pdata detour.
//
// Safety posture (this feeds a LIVE, SHARED telemetry store):
//   - Bound by CAPABILITY, not by a flag: ingest runs exactly when a datastore
//     DSN is configured, because the DSN is the thing it writes to (the same
//     posture ingest.go held since 2026-07-25's connection-refused lesson).
//   - Fail-soft: any construction error logs and returns nil — a bad telemetry
//     config can never take cloud down.
//   - The in-process trace sink stays OPT-IN (O11Y_TRACES_ZAP_INPROCESS), and
//     shutdown deregisters it before the sink closes.
//
// Row identity: every table is a ReplacingMergeTree keyed on (…, id), so ids
// are DERIVED — a span's id is its span_id; a log line's id is a hash of what
// it says and when. Idempotency is structural, exactly as in the analytics
// warehouse beside it. event.trace is the one exception and is not an identity
// table at all: it is an AggregatingMergeTree of per-batch PARTIALS, so a
// re-sent batch re-adds its span count (min/max absorb the repeat, sum cannot).
// That is the documented cost of the partial-summary design, and it is the same
// contract hanzoai/o11y's own datastoretraces writer states.

package o11y

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	ds "github.com/hanzo-ds/go"
	"hanzo.ai/o11y/pkg/types/llmobstypes"
	zaplogreceiver "hanzo.ai/o11y/pkg/zaplogreceiver"
	zapreceiver "hanzo.ai/o11y/pkg/zapreceiver"
	luxlog "github.com/luxfi/log"
	"zap-proto.io/zip"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	dsdriver "hanzo.ai/cloud/internal/driver/breaker"
	"hanzo.ai/cloud/internal/host"
	"hanzo.ai/cloud/sdk"
)

// The plane tables this sink appends to, and the exact column lists it states.
// Columns the wire has no value for (session_id, distinct_id, url, el, …) are
// omitted so the table's own defaults apply — the implsentry discipline.
const (
	planeSpanTable = "event.span"
	planeLogTable  = "event.log"

	// event.trace is the trace SUMMARY the read plane resolves a trace id
	// against, and it is fed BY THE SPAN WRITER, not by a materialized view.
	// Each write emits one PARTIAL row per trace in the batch — its own min
	// start, max end and span count — which the AggregatingMergeTree folds over
	// SimpleAggregateFunction(min/max/sum). hanzoai/o11y's own driver does
	// exactly this (pkg/datastoretraces/writer.go, traceSQLTmpl); this writer
	// implemented event.span without it, so the summary stayed empty while the
	// spans piled up.
	//
	// AN EMPTY SUMMARY IS NOT A MISSING FEATURE, IT IS A SILENT OUTAGE.
	// telemetrytraces.TraceTimeRangeFinder resolves every trace_id predicate
	// here first, and when the lookup returns no row the querier
	// SHORT-CIRCUITS THE TRACE QUERY TO EMPTY (pkg/querier/builder_query.go,
	// narrowWindowByTraceID) — a missing summary row means "no spans exist",
	// which is the one thing it did not mean. So the detail read, the
	// waterfall, the flamegraph and every funnel answered empty over a
	// complete span table.
	// This sink is the production span writer, so this sink owes the partial.
	planeTraceTable = "event.trace"

	// event.log_resource is the RESOURCE IDENTITY every log read narrows through,
	// and it is fed BY THE LOG WRITER for the same reason event.trace is fed by
	// the span writer: nothing else knows what a row's resource was.
	//
	// AN EMPTY RESOURCE TABLE IS NOT A MISSING INDEX, IT IS EVERY LOG QUERY
	// ANSWERING EMPTY. The read plane does not filter `service` on event.log at
	// all. It compiles a resource-context predicate into a CTE over THIS table and
	// leaves the main query with `resource_fingerprint GLOBAL IN (…)` and nothing
	// else — hanzoai/o11y's own golden pins that shape
	// (pkg/telemetrylogs/stmt_builder_test.go), and the visitor deliberately
	// STRIPS the resource key from the main WHERE once the CTE carries it
	// (pkg/querybuilder/where_clause_visitor.go). So a row whose fingerprint names
	// no resource row is unreachable by any filter a console panel can express.
	//
	// Measured before this: 65 rows in event.log_resource, all written 2026-08-01
	// to 08-02 by the o11y module's own writer, and none since this sink replaced
	// it; `resource_fingerprint` was empty on all 122M rows of a day. Every
	// per-product Logs view in the console was therefore empty for every product,
	// which read as "the service ships no logs" and was never that.
	planeLogResourceTable = "event.log_resource"

	// resourceBucket is the width event.log_resource is partitioned and read on:
	// the reader bounds its CTE by seen_at_ts_bucket_start, so a resource must be
	// re-stated in every bucket it is still logging in, not once when first seen.
	resourceBucket = 1800

	// The ZAP wire addresses, unchanged from the embedded collector: 4317 is
	// the canonical span wire every Hanzo service sends to, 4318 the log wire.
	// This sink binds ONLY these two sockets — cloud owns its own HTTP and
	// health listeners, so the :9090-class collision the old collector had to
	// be configured around cannot exist here.
	planeSpanListen = "0.0.0.0:4317"
	planeLogListen  = "0.0.0.0:4318"

	// The SAME wires, over a unix socket, for the senders that share this pod.
	//
	// About 110 plugin processes run beside this one and send their spans and
	// logs across loopback TCP, which costs a port, a connection the kernel
	// routes, and an ear on 0.0.0.0 that any pod in the cluster can also write
	// to. Over a socket the filesystem decides who may write — the discipline
	// the call plane already keeps in this very directory (0700 dir, 0600
	// socket, SO_PEERCRED).
	//
	// It is a SECOND ear, never a replacement. The otel agent on every node,
	// the gateway, and another cluster through the otlz endpoint all reach the TCP
	// addresses above from off-pod, where a socket cannot be shared; moving
	// 4317 onto a path would take the fleet's telemetry down.
	planeSpanSocketName = "o11y-spans.sock"
	planeLogSocketName  = "o11y-logs.sock"

	// platformOrg attributes a row that carries no tenant of its own: fleet
	// infra telemetry belongs to the platform. A span stamped hanzo.org (the
	// TracingMiddleware tenant) keeps its own org.
	platformOrg = "hanzo"
)

// ingested_at IS DELIBERATELY ABSENT FROM BOTH LISTS, and it is the one omission
// that is a rule rather than a default. The plane's DDL (hanzoai/o11y owns it)
// declares it `DateTime64(3) DEFAULT now64(3)` and then measures BOTH retention
// and layout from it — `TTL toDateTime(ingested_at) + toIntervalDay(30)` and
// `PARTITION BY toDate(ingested_at)` on event.span. A writer that binds it hands
// the wire control of when its own row expires: a batch stamped 30 days back is
// accepted, answers 200, and is TTL-eligible before the reply lands. So the
// server stamps it, always. apps/analytics states the same rule for the four
// warehouse writers and pins it with a test (TestRetentionIsNotARequestParameter);
// TestPlaneWritersNeverBindIngestedAt below is that pin for these two.
//
// It is ALSO event.span's ReplacingMergeTree version column, which is why leaving
// it to the DEFAULT is correct and not merely convenient: identity is
// (org, trace_id, time, id) and every one of those is a pure function of the
// span, so a re-sent span produces a NEW version of the SAME identity and the
// merge collapses it. The version has to be a clock, and the server's clock is
// the only one every writer shares.
var (
	planeSpanColumns = []string{"org", "time", "id", "name", "kind", "service",
		"trace_id", "span_id", "parent", "duration", "status", "attributes"}
	planeLogColumns = []string{"org", "time", "id", "name", "kind", "service",
		"severity_text", "severity_number", "body", "trace_id", "span_id", "attributes",
		"resource_fingerprint"}

	// The identity row the fingerprint above points at. seen_at_ts_bucket_start is
	// bound here and NOT left to a default, unlike ingested_at: it is not a clock,
	// it is which 30-minute window this resource was observed logging in, and the
	// reader matches on it.
	planeLogResourceColumns = []string{"org", "fingerprint", "labels", "seen_at_ts_bucket_start"}

	// event.trace's full column list — the table has FIVE columns and no
	// ingested_at, so the rule above has nothing to omit here. Its retention and
	// partitioning are measured from `end` (TTL toDateTime(end) + 30d,
	// PARTITION BY toYYYYMM(end)), which is intrinsic to the trace rather than a
	// clock the sender gets to choose: end is derived from the span rows already
	// written, so a summary cannot outlive or predate its own spans.
	planeTraceColumns = []string{"org", "trace_id", "start", "end", "num_spans"}
)

// The planeSpanColumns positions traceRowsOf reads. It folds ALREADY-BUILT span
// rows rather than re-deriving the summary from each input shape, so the four
// values below are read POSITIONALLY out of a []any — which is only safe while
// these constants and the column list agree. TestPlaneSpanColumnIndexesArePinned
// asserts exactly that, so a reordered column list goes red instead of silently
// summarizing a trace by its duration column.
const (
	planeSpanColOrg      = 0
	planeSpanColTime     = 1
	planeSpanColTraceID  = 6
	planeSpanColDuration = 9
)

// planeSink pins the ingest resources for the process life so shutdown can
// stop the listeners and flush the connection, mirroring metricsIngest.
type planeSink struct {
	sink    *datastoreSink
	spanRcv *zapreceiver.Receiver
	logRcv  *zaplogreceiver.Receiver

	// The same two wires over unix sockets, for the senders in this pod.
	spanSockRcv *zapreceiver.Receiver
	logSockRcv  *zaplogreceiver.Receiver

	// logs and spans coalesce rows so the store takes a few statements a second
	// instead of one per wire batch. See planebuffer.go for the arithmetic: this
	// path's ceiling is set by STATEMENTS, and one INSERT per batch put ~9 of
	// them resident at all times against an idle store.
	logs  *rowBuffer
	spans *rowBuffer

	// seen is which (org, fingerprint, bucket) identities have already been
	// stated, so a resource is written ONCE per 30-minute bucket instead of once
	// per batch. Without it this is one INSERT per batch into a seven-table
	// fan-out, which is the write amplification that has taken this datastore
	// down before ("Too many parts"); with it the rate is the number of distinct
	// resources per half hour, measured at ~150 for this fleet.
	mu   sync.Mutex
	seen map[string]struct{}
}

// rememberResource states a batch's resource identity at most once per bucket.
//
// Fail-soft and SAID, like every other branch of this sink: a resource that does
// not land makes its rows unreadable, which is exactly the failure this whole
// change exists to end, so it must never pass silently. The key is only marked
// once the write succeeded — a failed attempt is retried by the next batch rather
// than remembered as done.
func (ps *planeSink) rememberResource(ctx context.Context, log luxlog.Logger, rows [][]any) {
	pending := make([][]any, 0, len(rows))
	keys := make([]string, 0, len(rows))
	ps.mu.Lock()
	if ps.seen == nil {
		ps.seen = map[string]struct{}{}
	}
	for _, row := range rows {
		if len(row) != len(planeLogResourceColumns) {
			continue
		}
		key := fmt.Sprint(row[0], "\x00", row[1], "\x00", row[3])
		if _, done := ps.seen[key]; done {
			continue
		}
		pending = append(pending, row)
		keys = append(keys, key)
	}
	ps.mu.Unlock()
	if len(pending) == 0 {
		return
	}

	if err := ps.sink.Insert(ctx, planeLogResourceTable, planeLogResourceColumns, pending); err != nil {
		log.Warn("plane log resource identity not stated — rows in this batch are unreachable by a resource filter until it is",
			"table", planeLogResourceTable, "err", err)
		return
	}

	ps.mu.Lock()
	// Buckets roll every 30 minutes and the fleet has a bounded number of
	// resources, so this map is small. The clear is the floor under a pathological
	// sender inventing resources: it costs one repeated write per bucket, never
	// unbounded memory.
	if len(ps.seen) > 8192 {
		ps.seen = map[string]struct{}{}
	}
	for _, key := range keys {
		ps.seen[key] = struct{}{}
	}
	ps.mu.Unlock()
}

var embeddedPlaneSink *planeSink

// mountPlaneIngest starts the ZAP span+log receivers writing to the event
// plane, and registers the in-process trace sink when its flag is on. Called
// by mountO11y; order-independent (no Fiber route). Fail-soft at every branch.
func mountPlaneIngest(deps cloud.Deps) error {
	log := luxlog.Default().New("subsystem", "o11y-plane-ingest")

	dsn := embeddedDSN()
	if dsn == "" {
		log.Warn("plane ingest not started: no datastore DSN (needs O11Y_DATASTORE_DSN)")
		return nil
	}
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 5*time.Second)
	sink, err := newDatastoreSink(pingCtx, dsn)
	pingCancel()
	if err != nil {
		log.Warn("plane ingest init failed; spans/logs stay unwritten", "err", err)
		return nil // fail-soft
	}
	ps := &planeSink{sink: sink}

	// One second bounds staleness and the crash window; the row caps bound
	// memory. 10k log rows is ~10 MB against this pod's 11 Gi ceiling, and it is
	// reached only by a burst — the steady state is one flush of whatever the
	// fleet produced in the last second.
	ps.logs = newRowBufferWithBreaker("event.log", func(ctx context.Context, rows [][]any) error {
		return ps.sink.Insert(ctx, planeLogTable, planeLogColumns, rows)
	}, time.Second, 10000, log, dsdriver.DefaultBreaker())
	ps.spans = newRowBufferWithBreaker("event.span", func(ctx context.Context, rows [][]any) error {
		return ps.writeSpans(ctx, log, rows)
	}, time.Second, 10000, log, dsdriver.DefaultBreaker())

	spanRcv, err := zapreceiver.New(zapreceiver.Config{
		Listen: planeSpanListen,
		NodeID: "cloud-o11y-plane",
		OnBatch: func(ctx context.Context, b *zapreceiver.SpanBatch) error {
			return ps.insertSpans(ctx, log, spanRowsOf(b))
		},
	})
	if err != nil {
		log.Warn("plane span ingest failed to start", "listen", planeSpanListen, "err", err)
	} else {
		ps.spanRcv = spanRcv
	}

	logRcv, err := zaplogreceiver.New(zaplogreceiver.Config{
		Listen: planeLogListen,
		NodeID: "cloud-o11y-plane",
		OnBatch: func(ctx context.Context, b *zaplogreceiver.LogBatch) error {
			rows := logRowsOf(b)
			if len(rows) == 0 {
				return nil
			}
			// The IDENTITY first. A log row whose fingerprint names no resource
			// row is unreadable by any filter; a resource row nothing points at
			// yet is merely early. Ordering the pair this way means a crash
			// between the two never loses something a reader could have seen.
			ps.rememberResource(ctx, log, logResourceRowsOf(b, time.Now().UTC()))
			return ps.logs.add(ctx, rows)
		},
	})
	if err != nil {
		log.Warn("plane log ingest failed to start", "listen", planeLogListen, "err", err)
	} else {
		ps.logRcv = logRcv
	}

	// The in-pod ears. Both are best-effort: a pod with no writable run
	// directory keeps every TCP sender working, which is why a failure here is
	// a warning rather than a mount failure. Each takes its OWN NodeID, because
	// zap admits one connection per peer identity — two ears sharing a name
	// would have the second refuse the first's senders.
	if dir := runtimeDir(); dir != "" {
		spanSock := filepath.Join(dir, planeSpanSocketName)
		if rcv, err := zapreceiver.New(zapreceiver.Config{
			Listen: spanSock,
			NodeID: "cloud-o11y-plane-uds",
			OnBatch: func(ctx context.Context, b *zapreceiver.SpanBatch) error {
				return ps.insertSpans(ctx, log, spanRowsOf(b))
			},
		}); err != nil {
			log.Warn("plane span ingest (socket) failed to start", "listen", spanSock, "err", err)
		} else {
			ps.spanSockRcv = rcv
			log.Info("plane span ingest also on a socket", "listen", spanSock)
		}

		logSock := filepath.Join(dir, planeLogSocketName)
		if rcv, err := zaplogreceiver.New(zaplogreceiver.Config{
			Listen: logSock,
			NodeID: "cloud-o11y-plane-uds",
			OnBatch: func(ctx context.Context, b *zaplogreceiver.LogBatch) error {
				rows := logRowsOf(b)
				if len(rows) == 0 {
					return nil
				}
				ps.rememberResource(ctx, log, logResourceRowsOf(b, time.Now().UTC()))
				return ps.logs.add(ctx, rows)
			},
		}); err != nil {
			log.Warn("plane log ingest (socket) failed to start", "listen", logSock, "err", err)
		} else {
			ps.logSockRcv = rcv
			log.Info("plane log ingest also on a socket", "listen", logSock)
		}
	}

	// The in-process sink for cloud's OWN spans: the host hands the live SDK
	// batch over (cloud/telemetry.go), this writes it as rows. Same opt-in
	// flag, same fall-through-to-the-wire contract tracesink.go carried.
	if host.TraceInprocEnabled() {
		host.RegisterTraceSink(func(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
			return ps.insertSpans(ctx, log, sdkSpanRowsOf(spans))
		})
		log.Info("in-process trace sink live: cloud's own spans -> event.span (Cost-0, no socket)")
	}

	embeddedPlaneSink = ps
	// Project /v1/event gen_ai spans onto event.span — fail-soft (spansink.go). It
	// writes through insertSpans above, so it is installed only once the sink is set,
	// exactly as the Sentry error lens is installed once the runtime is (errorsink.go).
	installSpanSink(log)
	installPoAISink(ps.sink.conn, log)
	log.Info("plane ingest running", "spans", planeSpanListen, "logs", planeLogListen,
		"sink", planeSpanTable+" + "+planeLogTable)
	return nil
}

// shutdownPlaneIngest deregisters the trace sink (a late export falls back to
// the wire), stops the listeners, and closes the connection. Nil-safe.
func shutdownPlaneIngest(context.Context) error {
	host.RegisterTraceSink(nil)
	ps := embeddedPlaneSink
	if ps == nil {
		return nil
	}
	if ps.spanRcv != nil {
		ps.spanRcv.Stop()
	}
	if ps.spanSockRcv != nil {
		ps.spanSockRcv.Stop()
	}
	if ps.logSockRcv != nil {
		ps.logSockRcv.Stop()
	}
	if ps.logRcv != nil {
		ps.logRcv.Stop()
	}
	// Listeners first, buffers second, connection last. Closing a buffer flushes
	// it, and that final write needs the sink still open — this is the ordering
	// that makes a graceful shutdown lose nothing rather than lose the buffer.
	if ps.logs != nil {
		ps.logs.Close()
	}
	if ps.spans != nil {
		ps.spans.Close()
	}
	return ps.sink.Close()
}

// insertSpans is the ONE span write path — both producers (the ZAP wire receiver
// and the in-process SDK sink) hand it rows already shaped by planeSpanColumns,
// and it writes the facts and then the summary they imply. Neither caller may
// insert event.span directly: a span written without its event.trace partial is
// a span the trace list cannot find, and that is exactly the state this file was
// in while event.span held 172,789 distinct trace ids and event.trace held one.
//
// The partial write is NON-FATAL, matching pushOnce's discipline in metricspush.go:
// the spans are the facts and they are already durable, the summary is derived
// from them, and returning an error here would tell the receiver its batch failed
// after it had in fact landed — which on the wire path means the sender re-sends
// it, adding its span count to num_spans a second time (start/end are min/max
// and absorb the repeat; the count is a sum and does not). Failing soft costs a
// stale summary; failing hard corrupts it.
func (ps *planeSink) insertSpans(ctx context.Context, log luxlog.Logger, rows [][]any) error {
	if len(rows) == 0 {
		return nil
	}
	return ps.spans.add(ctx, rows)
}

// writeSpans is the statement half of insertSpans: the buffer hands it whatever
// accumulated and it writes the facts and then the summary they imply. Deriving
// the partials from the COALESCED rows is not merely equivalent to deriving them
// per batch, it is cheaper for the same answer: event.trace folds them over
// min/max/sum, so one partial per trace per flush sums to exactly what one
// partial per trace per batch summed to.
func (ps *planeSink) writeSpans(ctx context.Context, log luxlog.Logger, rows [][]any) error {
	if len(rows) == 0 {
		return nil
	}
	if err := ps.sink.Insert(ctx, planeSpanTable, planeSpanColumns, rows); err != nil {
		return err
	}
	partials := traceRowsOf(rows)
	if len(partials) == 0 {
		return nil
	}
	if err := ps.sink.Insert(ctx, planeTraceTable, planeTraceColumns, partials); err != nil {
		log.Warn("plane trace summary write failed; spans landed, trace list stays stale",
			"err", err, "spans", len(rows), "traces", len(partials))
	}
	return nil
}

// ── pure row builders (unit-tested without a store or a socket) ─────────────

// spanRowsOf renders one wire SpanBatch as event.span rows. One batch is one
// service; resource attributes fold into each row's attribute map (the plane
// carries no separate resource object — deployment.environment et al. ride
// beside the span's own attributes, as the existing rows already do).
func spanRowsOf(b *zapreceiver.SpanBatch) [][]any {
	if b == nil || len(b.Spans) == 0 {
		return nil
	}
	service := planeService(b.Resource, b.AppName)
	rows := make([][]any, 0, len(b.Spans))
	for _, s := range b.Spans {
		attrs := make(map[string]string, len(b.Resource)+len(s.Attributes)+2)
		maps.Copy(attrs, b.Resource)
		if b.Version != "" {
			attrs["service.version"] = b.Version
		}
		for k, v := range s.Attributes {
			attrs[k] = attrString(v)
		}
		if s.StatusMsg != "" {
			attrs["status.message"] = s.StatusMsg
		}
		var dur uint64
		if s.EndUnixNs > s.StartUnixNs {
			dur = uint64(s.EndUnixNs - s.StartUnixNs)
		}
		// Hoisted rather than called inside the literal: it MUTATES attrs, and the
		// row below carries attrs — Go does not fix the evaluation order of calls
		// within a composite literal, so an inline call would be a coin flip over
		// whether the attribute reached the store.
		org := planeTenant(attrs)
		rows = append(rows, []any{
			org,
			time.Unix(0, s.StartUnixNs).UTC(),
			s.SpanID,
			s.Name,
			planeSpanKind(s.Kind),
			service,
			s.TraceID,
			s.SpanID,
			s.ParentSpanID,
			dur,
			planeStatus(s.StatusCode),
			attrs,
		})
	}
	return rows
}

// planeResource is a batch's resource as the read plane needs it: the LABELS it
// matches on, and the FINGERPRINT that joins those labels to the rows.
//
// service.name is written INTO the labels rather than left to whatever the sender
// happened to put there, because the label is what the reader matches
// (simpleJSONExtractString(labels, 'service.name')) while `service` on the row is
// what it displays, and the two disagreeing is a row that renders under a name no
// filter can reach. planeService already decides what a service IS for every row
// on this plane, so this states the SAME answer in the second place the reader
// looks — one resolution, written twice, rather than two resolutions.
//
// The fingerprint is FNV-1a-64 of the canonical JSON, as a decimal string.
// encoding/json sorts map keys, so equal resources hash equal across batches and
// processes. It is an opaque JOIN KEY, not a checksum anyone verifies: the reader
// never recomputes it, it only follows it from a row to this table, so the whole
// requirement is that BOTH writes here derive it from the same bytes.
func planeResource(resource map[string]string, service string) (fingerprint, labels string) {
	attrs := make(map[string]string, len(resource)+1)
	maps.Copy(attrs, resource)
	if service != "" {
		attrs["service.name"] = service
	}
	b, err := json.Marshal(attrs)
	if err != nil {
		// A map[string]string cannot fail to marshal; if it somehow did, an empty
		// identity would silently unreach every row in the batch, so say so.
		return "", ""
	}
	h := fnv.New64a()
	_, _ = h.Write(b)
	return strconv.FormatUint(h.Sum64(), 10), string(b)
}

// logResourceRowsOf is the identity of a batch's resource, in the bucket it was
// observed in and under EVERY tenant whose rows point at it.
//
// One row per distinct org, not one per batch, because org is a per-RECORD fact
// here (planeOrg reads hanzo.org off the record) and one process serves many
// tenants: the ai binary answers for every org that calls it, so a single batch
// routinely carries several. The identity table is keyed (org, bucket,
// fingerprint), so an identity written under one tenant does not resolve for
// another — naming only the first record's org would leave every other tenant in
// the batch exactly as unreachable as writing nothing.
//
// The table is a ReplacingMergeTree on that key, so re-stating a resource every
// bucket collapses rather than accumulates.
func logResourceRowsOf(b *zaplogreceiver.LogBatch, at time.Time) [][]any {
	if b == nil || len(b.Records) == 0 {
		return nil
	}
	service := planeService(b.Resource, b.AppName)
	fp, labels := planeResource(b.Resource, service)
	if fp == "" {
		return nil
	}
	bucket := at.Unix() / resourceBucket * resourceBucket

	rows := make([][]any, 0, 1)
	seen := make(map[string]struct{}, 1)
	for _, r := range b.Records {
		attrs := make(map[string]string, len(b.Resource)+len(r.Attributes))
		maps.Copy(attrs, b.Resource)
		for k, v := range r.Attributes {
			attrs[k] = attrString(v)
		}
		org := planeOrg(attrs)
		if _, dup := seen[org]; dup {
			continue
		}
		seen[org] = struct{}{}
		rows = append(rows, []any{org, fp, labels, bucket})
	}
	return rows
}

// logRowsOf renders one wire LogBatch as event.log rows.
func logRowsOf(b *zaplogreceiver.LogBatch) [][]any {
	if b == nil || len(b.Records) == 0 {
		return nil
	}
	service := planeService(b.Resource, b.AppName)
	fingerprint, _ := planeResource(b.Resource, service)
	rows := make([][]any, 0, len(b.Records))
	for i, r := range b.Records {
		attrs := make(map[string]string, len(b.Resource)+len(r.Attributes))
		maps.Copy(attrs, b.Resource)
		for k, v := range r.Attributes {
			attrs[k] = attrString(v)
		}
		ns := r.TimeUnixNs
		if ns == 0 {
			ns = r.ObservedTimeUnixNs
		}
		ts := time.Unix(0, ns).UTC()
		if ns == 0 {
			ts = time.Now().UTC()
		}
		name := r.EventName
		if name == "" {
			name = "log"
		}
		rows = append(rows, []any{
			planeOrg(attrs),
			ts,
			logRowID(service, ns, i, r),
			name,
			"log",
			service,
			r.SeverityText,
			uint8(min(max(r.Severity, 0), 255)),
			r.Body,
			r.TraceID,
			r.SpanID,
			attrs,
			fingerprint,
		})
	}
	return rows
}

// sdkSpanRowsOf renders the host's live SDK batch as event.span rows — the
// in-process twin of spanRowsOf, one converter per input shape, one row shape.
func sdkSpanRowsOf(spans []sdktrace.ReadOnlySpan) [][]any {
	rows := make([][]any, 0, len(spans))
	for _, s := range spans {
		if s == nil {
			continue
		}
		attrs := map[string]string{}
		if res := s.Resource(); res != nil {
			for _, kv := range res.Attributes() {
				attrs[string(kv.Key)] = kv.Value.Emit()
			}
		}
		// The SAME resolver the wire path uses — an SDK resource that names no
		// service still carries its workload, and one function decides what a
		// service IS for every row on the plane.
		service := planeService(attrs, "")
		for _, kv := range s.Attributes() {
			attrs[string(kv.Key)] = kv.Value.Emit()
		}
		if msg := s.Status().Description; msg != "" {
			attrs["status.message"] = msg
		}
		sc := s.SpanContext()
		parent := ""
		if s.Parent().HasSpanID() {
			parent = s.Parent().SpanID().String()
		}
		var dur uint64
		if d := s.EndTime().Sub(s.StartTime()); d > 0 {
			dur = uint64(d.Nanoseconds())
		}
		status := "ok"
		if s.Status().Code.String() == "Error" {
			status = "error"
		}
		// Hoisted for the same reason as the wire path: planeTenant mutates attrs,
		// which this row carries.
		org := planeTenant(attrs)
		rows = append(rows, []any{
			org,
			s.StartTime().UTC(),
			sc.SpanID().String(),
			s.Name(),
			strings.ToLower(s.SpanKind().String()),
			service,
			sc.TraceID().String(),
			sc.SpanID().String(),
			parent,
			dur,
			status,
			attrs,
		})
	}
	return rows
}

// traceRowsOf folds event.span rows into event.trace PARTIALS — this batch's
// contribution to each trace's summary, which the AggregatingMergeTree merges
// with min(start) / max(end) / sum(num_spans) into the whole trace. A partial is
// not an approximation of the trace and must not try to be one: a trace's spans
// arrive in many batches from many processes, and the only honest statement any
// single writer can make is what IT carried.
//
// It takes the BUILT rows rather than the wire batch or the SDK spans on
// purpose. The two producers disagree about everything upstream of the row —
// one decodes a wire struct, the other reads an SDK interface — and agree
// exactly at planeSpanColumns. Folding there means the summary is derived from
// the same values that were inserted, by one function, so a span row and its
// partial cannot drift apart. It is also why the fold reads positionally: the
// row is already the shared shape, and the index constants are pinned by test.
//
// end is max(start + duration), NOT max(start): the trace ends when its LAST
// span ends, and the span that ends last is frequently not the one that starts
// last — a root server span starts first and outlives every child it awaits, so
// max(start) would truncate the waterfall to the last child's start and every
// trace would render as ending before its own root did.
func traceRowsOf(spanRows [][]any) [][]any {
	type partial struct {
		start, end time.Time
		numSpans   uint64
	}
	// Keyed by (org, trace_id) — event.trace's ORDER BY, and the reason org is
	// part of it here: one wire batch can carry spans of several tenants, since
	// planeOrg reads each span's own hanzo.org attribute.
	acc := make(map[[2]string]*partial, len(spanRows))
	order := make([][2]string, 0, len(spanRows))
	for _, row := range spanRows {
		if len(row) <= planeSpanColDuration {
			continue
		}
		traceID, _ := row[planeSpanColTraceID].(string)
		if traceID == "" {
			continue // a span with no trace summarizes nothing
		}
		start, ok := row[planeSpanColTime].(time.Time)
		if !ok {
			continue
		}
		org, _ := row[planeSpanColOrg].(string)
		// duration is unsigned nanoseconds, and both builders derive it from an
		// int64 delta, so it is bounded by MaxInt64 and the conversion is exact.
		dur, _ := row[planeSpanColDuration].(uint64)
		end := start.Add(time.Duration(dur))

		k := [2]string{org, traceID}
		p := acc[k]
		if p == nil {
			acc[k] = &partial{start: start, end: end, numSpans: 1}
			order = append(order, k)
			continue
		}
		if start.Before(p.start) {
			p.start = start
		}
		if end.After(p.end) {
			p.end = end
		}
		p.numSpans++
	}
	if len(order) == 0 {
		return nil
	}
	// First-appearance order, not map order: the rows a batch writes are then a
	// function of the batch alone, which is what makes the fold testable.
	rows := make([][]any, 0, len(order))
	for _, k := range order {
		p := acc[k]
		rows = append(rows, []any{k[0], k[1], p.start, p.end, p.numSpans})
	}
	return rows
}

// planeOrg is the row's tenant: the hanzo.org the TracingMiddleware stamped
// when the telemetry belongs to a tenant, else the platform's own.
func planeOrg(attrs map[string]string) string {
	if org := attrs["hanzo.org"]; org != "" {
		return org
	}
	return platformOrg
}

// planeTenant resolves the row's tenant AND stamps it onto the span's own
// attributes, so the column and the attribute are ONE fact rather than two
// spellings of it.
//
// Both are load-bearing and different consumers read them: the column scopes the
// row, while every llmobs view filters on the ATTRIBUTE
// (llmobstypes.GenAIHanzoOrgID, impllmobs/views.go). Writing only the column
// leaves a span whose tenant is perfectly well known invisible to the one org
// entitled to read it — and invisibly so, because the majority of gen_ai spans
// arrive through spansink, which stamps the attribute (spansink.go), so the
// views stay populated and are merely incomplete.
//
// Stamped unconditionally and last, for the reason spansink states in full: the
// key is the tenant boundary of every llmobs read, so it is never taken from the
// wire. A client-supplied value would let one org write rows another org reads.
//
// Safe for non-LLM telemetry: every llmobs view is gated on gen_ai.system, so an
// infrastructure span carrying this attribute is still not an llmobs row.
func planeTenant(attrs map[string]string) string {
	org := planeOrg(attrs)
	attrs[llmobstypes.GenAIHanzoOrgID] = org
	return org
}

// k8sWorkloadKeys is OTel's own service.name recommendation for a resource that
// declares none, in the spec's precedence order: the workload that OWNS the pod,
// most-stable name first. `k8s.pod.name` sits between job and container in the
// spec and is DELIBERATELY absent — it is per-replica (ingress-b7854888d-gb8xw),
// so it would make `service` unbounded on a LowCardinality column and would never
// match a workload-keyed read. Everything left here is stable across a rollout
// except k8s.replicaset.name, which only ever fires for a bare ReplicaSet because
// the Deployment above it wins whenever one exists.
var k8sWorkloadKeys = []string{
	"k8s.deployment.name",
	"k8s.replicaset.name",
	"k8s.statefulset.name",
	"k8s.daemonset.name",
	"k8s.cronjob.name",
	"k8s.job.name",
	"k8s.container.name",
}

// planeService resolves the service column — the WORKLOAD a row came from, which
// is what every reader keys on (apps/o11y/logs.go binds `service = ?` to the
// product's workload name, and the fleet board groups by it).
//
// The resource's own service.name wins, then the wire batch's app name, then the
// legacy `app` label the retired SigNoz exporter path resolved. Past that we
// DERIVE it from the Kubernetes resource, because the fleet's largest log
// producer states no service.name at all: the otel-agent's filelog receiver
// stamps k8s.* on every tailed container line and nothing else, so 91% of
// event.log arrived with an empty service — and the infra log lens, which filters
// on exactly that column, went dark for every product in the catalog. Deriving
// the workload is the one place that can fix it for spans and logs at once, and
// it is OTel's documented inference rather than a rule invented here.
func planeService(resource map[string]string, appName string) string {
	if s := resource["service.name"]; s != "" {
		return s
	}
	if appName != "" {
		return appName
	}
	if s := resource["app"]; s != "" {
		return s
	}
	for _, k := range k8sWorkloadKeys {
		if s := resource[k]; s != "" {
			return s
		}
	}
	return ""
}

// planeSpanKind normalizes the wire kind onto the plane's lowercase vocabulary
// (server/client/producer/consumer/internal), defaulting internal — OTel's own
// default for a span that states none.
func planeSpanKind(k string) string {
	switch k {
	case "server", "SPAN_KIND_SERVER":
		return "server"
	case "client", "SPAN_KIND_CLIENT":
		return "client"
	case "producer", "SPAN_KIND_PRODUCER":
		return "producer"
	case "consumer", "SPAN_KIND_CONSUMER":
		return "consumer"
	default:
		return "internal"
	}
}

// planeStatus maps a wire status code onto event.span's status column: error
// stays error, everything else (ok, unset) is ok — a span that completed
// without declaring failure succeeded.
func planeStatus(code string) string {
	switch code {
	case "error", "Error", "ERROR":
		return "error"
	default:
		return "ok"
	}
}

// logRowID derives a log row's ReplacingMergeTree identity from what the line
// says and when it says it, salted by its position in the batch so two equal
// lines in one batch stay two rows.
func logRowID(service string, ns int64, i int, r zaplogreceiver.LogRecord) string {
	h := sha256.New()
	h.Write([]byte(service))
	h.Write([]byte(strconv.FormatInt(ns, 10)))
	h.Write([]byte(strconv.Itoa(i)))
	h.Write([]byte(r.Body))
	h.Write([]byte(r.TraceID))
	h.Write([]byte(r.SpanID))
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// attrString renders a JSON-decoded attribute value for the Map(String,String)
// column. JSON has one number type, so a whole float renders as its integer
// form — http.response.status_code reads "502", never "502.0". Non-scalars
// (arrays, objects) keep their JSON form.
func attrString(v any) string {
	switch n := v.(type) {
	case nil:
		return ""
	case string:
		return n
	case bool:
		return strconv.FormatBool(n)
	case float64:
		return strconv.FormatFloat(n, 'f', -1, 64)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

// datastoreSink is this package's connection to the Hanzo Datastore, over the
// branded github.com/hanzo-ds/go client — a thin wrapper that is the whole of
// the client's use here. datastore-go brings the ONE ch-go transport line the
// o11y runtime already uses (MVS-unified), so it coexists in the single binary.
//
// It lives beside its ONE caller. The type was written for a second writer (an
// LLM-observability ingest path that inserted UNQUALIFIED `traces` /
// `observations` / `scores`); that writer is deleted, because the DSN it shared
// with this file carries no database, so those names resolved to `default` —
// tables no migration in this platform creates. Its concept is served twice
// over already: LLM observability is READ off gen_ai spans in event.span by the
// o11y runtime, and the eval product owns the grounded projections
// (hanzo.eval_traces / hanzo.eval_scores, apps/eval/telemetry.go) with DDL it
// creates itself.
type datastoreSink struct {
	conn ds.Conn
}

// newDatastoreSink opens (and pings) the native Datastore connection from the DSN.
func newDatastoreSink(ctx context.Context, dsn string) (*datastoreSink, error) {
	opt, err := ds.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse datastore dsn: %w", err)
	}
	conn, err := ds.Open(opt)
	if err != nil {
		return nil, fmt.Errorf("open datastore: %w", err)
	}
	if err := conn.Ping(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ping datastore: %w", err)
	}
	return &datastoreSink{conn: conn}, nil
}

// Insert writes rows to a table as ONE prepared native batch. table is stated
// FULLY QUALIFIED by every caller (event.span, event.log): the DSN names no
// database, so an unqualified name would silently address `default`.
func (s *datastoreSink) Insert(ctx context.Context, table string, columns []string, rows [][]any) error {
	query := "INSERT INTO " + table + " (" + strings.Join(columns, ", ") + ")"
	batch, err := s.conn.PrepareBatch(ctx, query)
	if err != nil {
		return fmt.Errorf("prepare batch: %w", err)
	}
	for _, row := range rows {
		if err := batch.Append(row...); err != nil {
			return fmt.Errorf("append row: %w", err)
		}
	}
	if err := batch.Send(); err != nil {
		return err
	}
	// Rows are counted HERE — the one choke point every plane row this process
	// writes passes through (event.span from the ZAP span receiver and from the
	// in-process trace sink, event.log from the log receiver) — and only AFTER
	// Send returns, so the count is rows that LANDED, not rows that were
	// offered. event.span going to zero here is the signal that was missing for
	// four and a half months.
	//
	// The table name IS the stream name for these two, which is what lets the
	// analytics bus drain (apps/event/warehouse.go) count onto the same
	// series: a row of a given signal counts once, whichever writer carried it.
	host.ObserveRows(table, len(rows))
	return nil
}

// Close releases the native connection.
func (s *datastoreSink) Close() error {
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

// runtimeDir is the directory this pod's sockets live in — the SAME one the
// call plane binds, so telemetry and calls share one answer to "where do our
// sockets go" instead of each keeping its own.
//
// Empty when there is nowhere to write, which is the case worth handling: a
// dev process with no run directory keeps every TCP ear and simply binds no
// socket, rather than failing to start over an optimisation.
func runtimeDir() string {
	sock := zip.SocketPath("o11y")
	if sock == "" {
		return ""
	}
	dir := filepath.Dir(sock)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	return dir
}

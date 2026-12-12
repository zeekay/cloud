package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"hanzo.ai/cloud/client"
	"hanzo.ai/cloud/sdk/principal"
	"zap-proto.io/zip"
)

func TestFlowApprovalSecurityAndCrashRecovery(t *testing.T) {
	t.Cleanup(func() { _ = Shutdown(context.Background()) })

	var (
		upstreamRuns atomic.Int32
		failNextRun  atomic.Bool
	)
	f := &fakeFlow{projects: map[string]string{}, flows: map[string]map[string]any{}}
	inner := f.handler()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/run/") {
			if failNextRun.Swap(false) {
				http.Error(w, `{"error":"injected upstream failure"}`, http.StatusBadGateway)
				return
			}
			upstreamRuns.Add(1)
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(upstream.Close)
	t.Setenv("FLOW_UPSTREAM", upstream.URL)
	t.Setenv("FLOW_API_KEY", "test-key")

	type recAppr struct {
		org, action, target, digest string
		used, revoked               bool
	}
	var apprMu sync.Mutex
	apprs := map[string]*recAppr{}
	origConsume := consumeFlowApproval
	consumeFlowApproval = func(_ context.Context, org string, in *client.ApprovalConsumeIn) (*client.ApprovalConsumeOut, error) {
		apprMu.Lock()
		defer apprMu.Unlock()
		a, ok := apprs[in.Approval]
		if !ok || a.org != org {
			return nil, zip.ErrForbidden("approval_unknown")
		}
		if a.revoked {
			return nil, zip.ErrForbidden("approval_revoked")
		}
		if a.used {
			return nil, zip.ErrConflict("approval_already_consumed")
		}
		if a.action != in.Operation || a.target != in.Target || a.digest != in.Digest {
			return nil, zip.ErrConflict("approval_binding_mismatch")
		}
		a.used = true
		return &client.ApprovalConsumeOut{ApprovalID: in.Approval, ReceiptID: "rcpt-" + in.Approval, Status: "consumed"}, nil
	}
	t.Cleanup(func() { consumeFlowApproval = origConsume })

	dataDir := t.TempDir()
	app := mountFlowApp(t, dataDir)

	// Provision reusable gated workflow template (gated_stages).
	tplBody, _ := json.Marshal(map[string]any{
		"name": "solar-template",
		"data": map[string]any{
			"nodes":        []any{},
			"edges":        []any{},
			"gated_stages": []string{"contract", "pto"},
		},
	})
	st, tplRaw := doFlowReq(t, app, http.MethodPost, "/v1/flow/workflows", "u-acme", "solar-acme", "", string(tplBody))
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("create template wf = %d %s", st, tplRaw)
	}
	var tpl struct{ ID string }
	_ = json.Unmarshal([]byte(tplRaw), &tpl)

	// Provision workflow with requires_approval: true (no gated_stages list).
	reqAllBody, _ := json.Marshal(map[string]any{
		"name": "always-gated",
		"data": map[string]any{
			"nodes":             []any{},
			"edges":             []any{},
			"requires_approval": true,
		},
	})
	st, reqAllRaw := doFlowReq(t, app, http.MethodPost, "/v1/flow/workflows", "u-acme", "solar-acme", "", string(reqAllBody))
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("create requires_approval wf = %d %s", st, reqAllRaw)
	}
	var reqAll struct{ ID string }
	_ = json.Unmarshal([]byte(reqAllRaw), &reqAll)

	// 1. Omitting stage on a workflow declaring gated_stages MUST fail closed (403).
	omitStage, _ := json.Marshal(map[string]any{
		"workflow":       tpl.ID,
		"opportunity_id": "opp-1",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "omit-stage", string(omitStage)); st != http.StatusForbidden {
		t.Fatalf("omit stage on gated workflow = %d %s, want 403", st, body)
	}

	// 2. Workflow declaring requires_approval: true without approval_id MUST fail closed (403).
	reqAllNoAppr, _ := json.Marshal(map[string]any{
		"workflow": reqAll.ID,
		"input":    "hello",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "reqall-noappr", string(reqAllNoAppr)); st != http.StatusForbidden {
		t.Fatalf("requires_approval workflow without approval = %d %s, want 403", st, body)
	}

	// 3. Approval bound to tweaks/version/target/action refuses tampering (409) and
	//    accepts canonical JSON key reordering of tweaks.
	tweaksA := json.RawMessage(`{"b":2,"a":1}`)
	tweaksB := json.RawMessage(`{"a":1,"b":2}`)
	tweaksTampered := json.RawMessage(`{"a":1,"b":999}`)
	dOpp1 := ComputeExecutionDigest(tpl.ID, json.RawMessage(tplRaw), "go", "", tweaksA, "pto", "opp-1", "", "solar.pto", "opportunities", "opp-1")
	dOpp1Reordered := ComputeExecutionDigest(tpl.ID, json.RawMessage(tplRaw), "go", "", tweaksB, "pto", "opp-1", "", "solar.pto", "opportunities", "opp-1")
	if dOpp1 != dOpp1Reordered {
		t.Fatalf("canonical tweaks digest mismatch: %s vs %s", dOpp1, dOpp1Reordered)
	}
	tOpp1 := "flows/" + tpl.ID + "/stages/pto/objects/opportunities/opp-1"
	apprMu.Lock()
	apprs["apr-revoked"] = &recAppr{org: "solar-acme", action: "solar.pto", target: tOpp1, digest: dOpp1, revoked: true}
	apprs["apr-opp1"] = &recAppr{org: "solar-acme", action: "solar.pto", target: tOpp1, digest: dOpp1}
	apprMu.Unlock()

	// Revoked approval -> 403, zero runs.
	revReq, _ := json.Marshal(map[string]any{
		"workflow": tpl.ID, "stage": "pto", "opportunity_id": "opp-1", "input": "go",
		"tweaks": json.RawMessage(tweaksB), "action": "solar.pto",
		"object": map[string]string{"type": "opportunities", "id": "opp-1"}, "approval_id": "apr-revoked",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "rev-1", string(revReq)); st != http.StatusForbidden {
		t.Fatalf("revoked approval = %d %s, want 403", st, body)
	}

	// Tampered tweaks -> 409, zero runs.
	tamperTweaks, _ := json.Marshal(map[string]any{
		"workflow": tpl.ID, "stage": "pto", "opportunity_id": "opp-1", "input": "go",
		"tweaks": json.RawMessage(tweaksTampered), "action": "solar.pto",
		"object": map[string]string{"type": "opportunities", "id": "opp-1"}, "approval_id": "apr-opp1",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "tamper-tw", string(tamperTweaks)); st != http.StatusConflict {
		t.Fatalf("tampered tweaks = %d %s, want 409", st, body)
	}

	// Mutated workflow version MUST invalidate existing approval (409), zero runs.
	f.mu.Lock()
	f.flows[tpl.ID]["version"] = "v2-mutated"
	f.mu.Unlock()
	mutatedReq, _ := json.Marshal(map[string]any{
		"workflow": tpl.ID, "stage": "pto", "opportunity_id": "opp-1", "input": "go",
		"tweaks": json.RawMessage(tweaksB), "action": "solar.pto",
		"object": map[string]string{"type": "opportunities", "id": "opp-1"}, "approval_id": "apr-opp1",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "ver-mismatch", string(mutatedReq)); st != http.StatusConflict {
		t.Fatalf("mutated workflow version = %d %s, want 409", st, body)
	}
	if upstreamRuns.Load() != 0 {
		t.Fatalf("upstream runs after all negative checks = %d, want 0", upstreamRuns.Load())
	}

	// Restore original record -> legitimate opp-1 PTO run succeeds with reordered tweaks!
	f.mu.Lock()
	delete(f.flows[tpl.ID], "version")
	f.mu.Unlock()
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "opp1-pto-ok", string(mutatedReq)); st != http.StatusOK {
		t.Fatalf("valid opp-1 PTO run = %d %s, want 200", st, body)
	}
	if upstreamRuns.Load() != 1 {
		t.Fatalf("upstream runs = %d, want 1", upstreamRuns.Load())
	}

	// 4. Reusable workflow template isolation: opp-2 MUST execute stage "pto"
	//    independently without colliding with opp-1, while duplicate opp-1 fails 409.
	dOpp2 := ComputeExecutionDigest(tpl.ID, json.RawMessage(tplRaw), "go", "", tweaksA, "pto", "opp-2", "", "solar.pto", "opportunities", "opp-2")
	tOpp2 := "flows/" + tpl.ID + "/stages/pto/objects/opportunities/opp-2"
	apprMu.Lock()
	apprs["apr-opp2"] = &recAppr{org: "solar-acme", action: "solar.pto", target: tOpp2, digest: dOpp2}
	apprMu.Unlock()
	opp2Req, _ := json.Marshal(map[string]any{
		"workflow": tpl.ID, "stage": "pto", "opportunity_id": "opp-2", "input": "go",
		"tweaks": json.RawMessage(tweaksA), "action": "solar.pto",
		"object": map[string]string{"type": "opportunities", "id": "opp-2"}, "approval_id": "apr-opp2",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "opp2-pto-ok", string(opp2Req)); st != http.StatusOK {
		t.Fatalf("reusable template opp-2 PTO run = %d %s, want 200", st, body)
	}
	if upstreamRuns.Load() != 2 {
		t.Fatalf("upstream runs = %d, want 2", upstreamRuns.Load())
	}

	// 5. Crash between CompleteStageRun and SettleIdempotency:
	//    Reset flow_idempotency back to in_flight for opp2-pto-ok; retrying with
	//    the same Idempotency-Key MUST recover the persisted response & receipt
	//    with ZERO duplicate upstream execution!
	mountedMu.Lock()
	stores := mountedStores
	mountedMu.Unlock()
	ns, err := principal.OrgNamespace("solar-acme", principal.DefaultProject)
	if err != nil {
		t.Fatalf("OrgNamespace: %v", err)
	}
	fs, err := stores.For(ns)
	if err != nil {
		t.Fatalf("stores.For: %v", err)
	}
	if _, err := fs.db.ExecContext(context.Background(),
		`UPDATE flow_idempotency SET state=$1, response_json='' WHERE org=$2 AND idem_key=$3`,
		idemStateInFlight, "solar-acme", "opp2-pto-ok"); err != nil {
		t.Fatalf("simulate crash before SettleIdempotency: %v", err)
	}
	st, recovered := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "opp2-pto-ok", string(opp2Req))
	if st != http.StatusOK || upstreamRuns.Load() != 2 {
		t.Fatalf("crash recovery retry = %d %s runs=%d (want 200, runs=2)", st, recovered, upstreamRuns.Load())
	}
	var recObj map[string]any
	_ = json.Unmarshal([]byte(recovered), &recObj)
	if recObj["approval_receipt_id"] != "rcpt-apr-opp2" {
		t.Fatalf("crash recovery lost approval_receipt_id: %s", recovered)
	}

	// 6. Failure AFTER approval consumption:
	//    Receipt is persisted on the failed flow_runs row and flow_idempotency
	//    remains in-flight/bound (never silently deleted for duplicate dispatch).
	dOpp3 := ComputeExecutionDigest(tpl.ID, json.RawMessage(tplRaw), "go", "", nil, "contract", "opp-3", "", "solar.contract", "opportunities", "opp-3")
	tOpp3 := "flows/" + tpl.ID + "/stages/contract/objects/opportunities/opp-3"
	apprMu.Lock()
	apprs["apr-opp3"] = &recAppr{org: "solar-acme", action: "solar.contract", target: tOpp3, digest: dOpp3}
	apprMu.Unlock()
	failNextRun.Store(true)
	opp3Req, _ := json.Marshal(map[string]any{
		"workflow": tpl.ID, "stage": "contract", "opportunity_id": "opp-3", "input": "go",
		"action": "solar.contract", "object": map[string]string{"type": "opportunities", "id": "opp-3"},
		"approval_id": "apr-opp3",
	})
	if st, _ := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "opp3-fail-after-consume", string(opp3Req)); st < 500 {
		t.Fatalf("injected upstream failure = %d, want 5xx", st)
	}
	runs, err := fs.ListRuns(context.Background(), "solar-acme", tpl.ID, "opp-3", "opp3-fail-after-consume", "contract")
	if err != nil || len(runs) != 1 || runs[0].Status != runStatusFailed || runs[0].ApprovalReceiptID != "rcpt-apr-opp3" {
		t.Fatalf("failed post-consume run ledger = %+v err=%v, want 1 failed row with rcpt-apr-opp3", runs, err)
	}
	// Retrying the same key after approval was spent must NOT re-execute (409).
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "opp3-fail-after-consume", string(opp3Req)); st != http.StatusConflict {
		t.Fatalf("retry after post-consume failure = %d %s, want 409", st, body)
	}
	if upstreamRuns.Load() != 2 {
		t.Fatalf("upstream runs after post-consume retry = %d, want 2", upstreamRuns.Load())
	}
}

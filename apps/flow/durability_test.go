package flow

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	luxlog "github.com/luxfi/log"
	"zap-proto.io/zip"

	"hanzo.ai/cloud/client"
	"hanzo.ai/cloud/sdk"
)

func doFlowReq(t *testing.T, app *zip.App, method, path, user, org, idemKey, body string) (int, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if user != "" {
		req.Header.Set("X-User-Id", user)
	}
	if org != "" {
		req.Header.Set("X-Org-Id", org)
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := app.Test(req, zip.TestConfig{Timeout: 30 * time.Second, FailOnTimeout: true})
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func mountFlowApp(t *testing.T, dataDir string) *zip.App {
	t.Helper()
	t.Setenv("CLOUD_DATA_DIR", dataDir)
	app := zip.New(zip.Config{Logger: luxlog.New("flowdur"), DisableStartupMessage: true})
	compose(app)
	if err := Use(app, cloud.Deps{}); err != nil {
		t.Fatalf("flow.Use: %v", err)
	}
	t.Cleanup(func() { _ = Shutdown(context.Background()) })
	return app
}

// TestFlowDurableIdempotencyStageUniquenessAndRestart proves the complete
// server-side durability contract required by Solar Lead-to-PTO:
//   - idempotent replay (same key + same payload -> original run, zero re-execution)
//   - mismatched payload under same key -> 409 Conflict
//   - one active/completed run per (org, workflow, stage) under concurrent & new keys -> 409
//   - exact-key reconciliation on GET /v1/flow/runs (never missing-key wildcard)
//   - server-declared gated_stages + atomic approval consumption
//   - tenant isolation (body org_id mismatch -> 403, foreign workflow -> 404)
//   - full persistence across process restart (Shutdown + fresh Use over same DataDir)
func TestFlowDurableIdempotencyStageUniquenessAndRestart(t *testing.T) {
	var upstreamRuns atomic.Int32
	f := &fakeFlow{projects: map[string]string{}, flows: map[string]map[string]any{}}
	inner := f.handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/run/") {
			upstreamRuns.Add(1)
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("FLOW_UPSTREAM", srv.URL)
	t.Setenv("FLOW_API_KEY", "svc-key-test")

	// Deterministic in-test server-authoritative approval ledger standing in for
	// apps/auto's peer plane (real cross-app plane test lives in internal/host).
	type mockAppr struct {
		org, action, target, digest string
		expired, consumed           bool
	}
	var apprMu sync.Mutex
	apprs := map[string]*mockAppr{}
	prevConsume := consumeFlowApproval
	consumeFlowApproval = func(_ context.Context, org string, in *client.ApprovalConsumeIn) (*client.ApprovalConsumeOut, error) {
		apprMu.Lock()
		defer apprMu.Unlock()
		a, ok := apprs[in.Approval]
		if !ok || a.org != org {
			return nil, zip.ErrForbidden("approval_unknown")
		}
		if a.expired {
			return nil, zip.ErrForbidden("approval_expired")
		}
		if a.action != in.Operation || a.target != in.Target {
			return nil, zip.ErrForbidden("approval_scope_mismatch")
		}
		if a.digest != in.Digest {
			return nil, zip.ErrConflict("approval_payload_hash_mismatch")
		}
		if a.consumed {
			return nil, zip.ErrConflict("approval_already_consumed")
		}
		a.consumed = true
		return &client.ApprovalConsumeOut{
			Status:        "consumed",
			ReceiptID:     "rcpt-" + in.Approval,
			ApprovalID:    in.Approval,
			OrgID:         org,
			Action:        in.Operation,
			PayloadHash:   in.Digest,
			Actor:         "owner@acme.test",
			ActorKind:     "person",
			ConsumedAt:    time.Now().UTC().Format(time.RFC3339),
			ConsumedByKey: in.ConsumerKey,
			Signature:     "sig-" + in.Approval,
		}, nil
	}
	t.Cleanup(func() { consumeFlowApproval = prevConsume })

	dataDir := t.TempDir()
	app := mountFlowApp(t, dataDir)

	// Create gated workflow for solar-acme and separate workflow for solar-beta.
	wfBody, _ := json.Marshal(map[string]any{
		"name": "solar-lead-to-pto",
		"data": map[string]any{
			"nodes":        []any{},
			"edges":        []any{},
			"gated_stages": []string{"customer_approval", "contract", "utility_approval", "pto"},
		},
	})
	st, createdAcme := doFlowReq(t, app, http.MethodPost, "/v1/flow/workflows", "u-acme", "solar-acme", "", string(wfBody))
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("create acme workflow = %d %s", st, createdAcme)
	}
	var wfAcme struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(createdAcme), &wfAcme)

	st, createdBeta := doFlowReq(t, app, http.MethodPost, "/v1/flow/workflows", "u-beta", "solar-beta", "", string(wfBody))
	if st != http.StatusOK && st != http.StatusCreated {
		t.Fatalf("create beta workflow = %d %s", st, createdBeta)
	}
	var wfBeta struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(createdBeta), &wfBeta)

	// 1. Ungated stage runs once, replays identically under same key, rejects
	//    different payload under same key (409), and rejects new/empty key for
	//    same stage (409).
	qualPayload, _ := json.Marshal(map[string]any{
		"workflow":             wfAcme.ID,
		"stage":                "qualification",
		"opportunity_id":       "opp-1",
		"idempotency_key":      "stage-qual-1",
		"flow_idempotency_key": "flow-qual-1",
	})
	st, firstQual := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-qual-1", string(qualPayload))
	if st != http.StatusOK || upstreamRuns.Load() != 1 {
		t.Fatalf("first qualification = %d %s runs=%d", st, firstQual, upstreamRuns.Load())
	}

	// Same key + same payload -> exact replay, zero new upstream execution.
	st, replayQual := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-qual-1", string(qualPayload))
	if st != http.StatusOK || replayQual != firstQual || upstreamRuns.Load() != 1 {
		t.Fatalf("replay qualification = %d %s (want %s) runs=%d", st, replayQual, firstQual, upstreamRuns.Load())
	}

	// Same key + different payload -> 409 Conflict.
	diffPayload, _ := json.Marshal(map[string]any{
		"workflow":       wfAcme.ID,
		"stage":          "qualification",
		"opportunity_id": "opp-1",
		"input":          "a different input",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-qual-1", string(diffPayload)); st != http.StatusConflict {
		t.Fatalf("mismatched idempotency payload = %d %s, want 409", st, body)
	}

	// Different key for same completed stage -> 409 Conflict (one run per stage).
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-qual-NEW", string(qualPayload)); st != http.StatusConflict {
		t.Fatalf("new key for completed stage = %d %s, want 409", st, body)
	}
	if upstreamRuns.Load() != 1 {
		t.Fatalf("upstream runs = %d, want 1", upstreamRuns.Load())
	}

	// 2. Server-side gated stage refuses missing approval (403) and frees stage.
	noApprPayload, _ := json.Marshal(map[string]any{
		"workflow":       wfAcme.ID,
		"stage":          "contract",
		"opportunity_id": "opp-1",
		"action":         "solar.lead_to_pto.contract",
		"object":         map[string]string{"type": "opportunities", "id": "opp-1"},
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-ctr-noappr", string(noApprPayload)); st != http.StatusForbidden {
		t.Fatalf("gated stage without approval = %d %s, want 403", st, body)
	}

	// A receipt is server data: one supplied by the caller consumes nothing and
	// releases nothing.
	forgedReceiptPayload, _ := json.Marshal(map[string]any{
		"workflow":            wfAcme.ID,
		"stage":               "contract",
		"opportunity_id":      "opp-1",
		"action":              "solar.lead_to_pto.contract",
		"object":              map[string]string{"type": "opportunities", "id": "opp-1"},
		"approval_receipt_id": "rcpt-forged",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-ctr-forged", string(forgedReceiptPayload)); st != http.StatusForbidden && st != http.StatusBadRequest {
		t.Fatalf("gated stage with caller-supplied receipt = %d %s, want 403/400", st, body)
	}
	if upstreamRuns.Load() != 1 {
		t.Fatalf("upstream runs after refused gated runs = %d, want 1", upstreamRuns.Load())
	}

	// The approval binds the server's digest of exactly what the contract stage
	// executes; the approver saw that and nothing else.
	ctrDigest := flowRunPayloadDigest(wfAcme.ID, json.RawMessage(createdAcme), &flowRun{
		Stage:         "contract",
		OpportunityID: "opp-1",
		Action:        "solar.lead_to_pto.contract",
		Object:        &flowObject{Type: "opportunities", ID: "opp-1"},
	})
	ctrTarget := "flows/" + wfAcme.ID + "/stages/contract/objects/opportunities/opp-1"
	apprMu.Lock()
	apprs["apr-expired"] = &mockAppr{org: "solar-acme", action: "solar.lead_to_pto.contract", target: ctrTarget, digest: ctrDigest, expired: true}
	apprs["apr-valid"] = &mockAppr{org: "solar-acme", action: "solar.lead_to_pto.contract", target: ctrTarget, digest: ctrDigest}
	apprs["apr-other-input"] = &mockAppr{org: "solar-acme", action: "solar.lead_to_pto.contract", target: ctrTarget,
		digest: flowRunPayloadDigest(wfAcme.ID, json.RawMessage(createdAcme), &flowRun{Stage: "contract", OpportunityID: "opp-1", Action: "solar.lead_to_pto.contract",
			Object: &flowObject{Type: "opportunities", ID: "opp-1"}, Input: "what the approver did not see"})}
	apprMu.Unlock()

	// An approval of different parameters does not release this run (409).
	otherInputPayload, _ := json.Marshal(map[string]any{
		"workflow":       wfAcme.ID,
		"stage":          "contract",
		"opportunity_id": "opp-1",
		"action":         "solar.lead_to_pto.contract",
		"object":         map[string]string{"type": "opportunities", "id": "opp-1"},
		"approval_id":    "apr-other-input",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-ctr-other", string(otherInputPayload)); st != http.StatusConflict {
		t.Fatalf("approval bound to other parameters = %d %s, want 409", st, body)
	}

	// Expired approval -> 403 and frees stage.

	expPayload, _ := json.Marshal(map[string]any{
		"workflow":       wfAcme.ID,
		"stage":          "contract",
		"opportunity_id": "opp-1",
		"action":         "solar.lead_to_pto.contract",
		"object":         map[string]string{"type": "opportunities", "id": "opp-1"},
		"approval_id":    "apr-expired",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-ctr-exp", string(expPayload)); st != http.StatusForbidden {
		t.Fatalf("expired approval = %d %s, want 403", st, body)
	}

	// Tenant B cannot steal Tenant A's approval or spoof org_id.
	betaStealPayload, _ := json.Marshal(map[string]any{
		"workflow":       wfBeta.ID,
		"stage":          "contract",
		"opportunity_id": "opp-1",
		"action":         "solar.lead_to_pto.contract",
		"object":         map[string]string{"type": "opportunities", "id": "opp-1"},
		"approval_id":    "apr-valid",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-beta", "solar-beta", "beta-steal", string(betaStealPayload)); st != http.StatusForbidden {
		t.Fatalf("cross-tenant approval theft = %d %s, want 403", st, body)
	}
	spoofOrgPayload, _ := json.Marshal(map[string]any{
		"workflow": wfBeta.ID,
		"org_id":   "solar-acme",
		"stage":    "qualification",
	})
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-beta", "solar-beta", "beta-spoof", string(spoofOrgPayload)); st != http.StatusForbidden {
		t.Fatalf("spoofed org_id = %d %s, want 403", st, body)
	}
	if st, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-beta", "solar-beta", "beta-foreign-wf", string(qualPayload)); st != http.StatusNotFound {
		t.Fatalf("cross-tenant workflow run = %d %s, want 404", st, body)
	}

	// 3. Concurrent 8x duplicate contract stage runs with valid approval -> exactly 1 wins!
	validCtrPayload, _ := json.Marshal(map[string]any{
		"workflow":             wfAcme.ID,
		"stage":                "contract",
		"opportunity_id":       "opp-1",
		"action":               "solar.lead_to_pto.contract",
		"object":               map[string]string{"type": "opportunities", "id": "opp-1"},
		"approval_id":          "apr-valid",
		"idempotency_key":      "stage-ctr-1",
		"flow_idempotency_key": "flow-ctr-1",
	})
	var wins, conflicts atomic.Int32
	var winBody atomic.Value
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			code, body := doFlowReq(t, app, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", fmt.Sprintf("ctr-race-%d", idx), string(validCtrPayload))
			switch code {
			case http.StatusOK:
				wins.Add(1)
				winBody.Store(body)
			case http.StatusConflict:
				conflicts.Add(1)
			default:
				t.Errorf("concurrent contract run %d = %d", idx, code)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 7 || upstreamRuns.Load() != 2 {
		t.Fatalf("concurrent stage race: wins=%d conflicts=%d upstreamRuns=%d (want 1, 7, 2)", wins.Load(), conflicts.Load(), upstreamRuns.Load())
	}
	// The run reports the receipt apps/auto minted, and only that.
	if body, _ := winBody.Load().(string); !strings.Contains(body, `"approval_receipt_id":"rcpt-apr-valid"`) {
		t.Fatalf("winning contract run lacks the server receipt: %s", body)
	}

	// 4. Simulate PROCESS RESTART over the same DataDir (all memory cleared!).
	if err := Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	restarted := mountFlowApp(t, dataDir)

	// Replay after restart returns exact stored response with zero upstream execution.
	st, afterRestart := doFlowReq(t, restarted, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-qual-1", string(qualPayload))
	if st != http.StatusOK || afterRestart != firstQual || upstreamRuns.Load() != 2 {
		t.Fatalf("replay after restart = %d %s runs=%d, want %s and 2", st, afterRestart, upstreamRuns.Load(), firstQual)
	}
	// Mismatched payload after restart still returns 409.
	if st, body := doFlowReq(t, restarted, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-qual-1", string(diffPayload)); st != http.StatusConflict {
		t.Fatalf("mismatched payload after restart = %d %s, want 409", st, body)
	}
	// New key for completed stage after restart still returns 409.
	if st, body := doFlowReq(t, restarted, http.MethodPost, "/v1/flow/runs", "u-acme", "solar-acme", "flow-ctr-after-restart", string(validCtrPayload)); st != http.StatusConflict {
		t.Fatalf("new key for completed stage after restart = %d %s, want 409", st, body)
	}

	// 5. GET /v1/flow/runs exact reconciliation query survives restart (never wildcard!).
	st, listBody := doFlowReq(t, restarted, http.MethodGet,
		"/v1/flow/runs?workflow="+wfAcme.ID+"&opportunity_id=opp-1&idempotency_key=flow-qual-1",
		"u-acme", "solar-acme", "", "")
	if st != http.StatusOK {
		t.Fatalf("GET /v1/flow/runs after restart = %d %s", st, listBody)
	}
	var listed struct {
		Runs []map[string]any `json:"runs"`
	}
	if err := json.Unmarshal([]byte(listBody), &listed); err != nil {
		t.Fatalf("decode runs list: %v (%s)", err, listBody)
	}
	if len(listed.Runs) != 1 || listed.Runs[0]["stage"] != "qualification" || listed.Runs[0]["org_id"] != "solar-acme" {
		t.Fatalf("exact idempotency lookup after restart = %+v, want 1 qualification run", listed.Runs)
	}
	// Non-matching idempotency_key must return empty (never wildcard!).
	st, missBody := doFlowReq(t, restarted, http.MethodGet,
		"/v1/flow/runs?workflow="+wfAcme.ID+"&opportunity_id=opp-1&idempotency_key=does-not-exist",
		"u-acme", "solar-acme", "", "")
	if st != http.StatusOK {
		t.Fatalf("GET missing key = %d %s", st, missBody)
	}
	listed.Runs = nil
	_ = json.Unmarshal([]byte(missBody), &listed)
	if len(listed.Runs) != 0 {
		t.Fatalf("non-existent idempotency_key matched %d runs (wildcard leak!)", len(listed.Runs))
	}
	// Cross-tenant GET /v1/flow/runs -> 404.
	if st, _ := doFlowReq(t, restarted, http.MethodGet, "/v1/flow/runs?workflow="+wfAcme.ID, "u-beta", "solar-beta", "", ""); st != http.StatusNotFound {
		t.Fatalf("cross-tenant GET /v1/flow/runs = %d, want 404", st)
	}
}

package flow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"hanzo.ai/cloud/client"
	autopeer "hanzo.ai/cloud/client/auto"
	"hanzo.ai/cloud/sdk"
	"hanzo.ai/cloud/sdk/mint"
	"hanzo.ai/cloud/sdk/once"
	"hanzo.ai/cloud/sdk/principal"
	"zap-proto.io/zip"
)

// defaultFlowApprovalAction is used when a caller supplies an approval without
// specifying a domain action string.
const defaultFlowApprovalAction = "flow.run"

// stageTarget builds the canonical approval target string for a workflow stage
// and optional object binding.
func stageTarget(workflowID, stage string, obj *flowObject, opportunityID string) string {
	stage = strings.TrimSpace(stage)
	base := "flows/" + workflowID
	if stage != "" {
		base += "/stages/" + stage
	} else {
		base += "/run"
	}
	if obj != nil && strings.TrimSpace(obj.Type) != "" && strings.TrimSpace(obj.ID) != "" {
		return base + "/objects/" + strings.TrimSpace(obj.Type) + "/" + strings.TrimSpace(obj.ID)
	}
	if opp := strings.TrimSpace(opportunityID); opp != "" {
		return base + "/objects/opportunities/" + opp
	}
	return base
}

type workflowApprovalPolicy struct {
	requiresApproval bool
	gatedStages      []string
	versionDigest    string
}

func (p workflowApprovalPolicy) stageIsGated(stage string) bool {
	stage = strings.TrimSpace(stage)
	if stage == "" {
		return false
	}
	for _, s := range p.gatedStages {
		if strings.TrimSpace(s) == stage {
			return true
		}
	}
	return false
}

// canonicalJSONValue parses raw JSON and re-encodes it with deterministic key
// ordering (Go's encoding/json sorts map keys). Invalid or empty JSON falls back
// to trimmed raw bytes.
func canonicalJSONValue(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return trimmed
	}
	b, err := json.Marshal(v)
	if err != nil {
		return trimmed
	}
	return b
}

// inspectWorkflowPolicy extracts the server-side approval policy and canonical
// version digest from the owned workflow record.
func inspectWorkflowPolicy(raw json.RawMessage) workflowApprovalPolicy {
	var pol workflowApprovalPolicy
	if len(bytes.TrimSpace(raw)) == 0 {
		return pol
	}
	var rec struct {
		Version   json.RawMessage `json:"version"`
		UpdatedAt json.RawMessage `json:"updated_at"`
		Data      json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &rec) != nil {
		return pol
	}
	dataBytes := bytes.TrimSpace(rec.Data)
	if len(dataBytes) > 0 && dataBytes[0] == '"' {
		var unquoted string
		if json.Unmarshal(dataBytes, &unquoted) == nil {
			dataBytes = bytes.TrimSpace([]byte(unquoted))
		}
	}
	if len(dataBytes) > 0 {
		var meta struct {
			RequiresApproval bool     `json:"requires_approval"`
			GatedStages      []string `json:"gated_stages"`
		}
		if json.Unmarshal(dataBytes, &meta) == nil {
			pol.requiresApproval = meta.RequiresApproval
			for _, s := range meta.GatedStages {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					pol.gatedStages = append(pol.gatedStages, trimmed)
				}
			}
		}
	}
	vb, _ := json.Marshal(struct {
		Version   json.RawMessage `json:"version,omitempty"`
		UpdatedAt json.RawMessage `json:"updated_at,omitempty"`
		Data      json.RawMessage `json:"data,omitempty"`
	}{
		Version:   canonicalJSONValue(rec.Version),
		UpdatedAt: canonicalJSONValue(rec.UpdatedAt),
		Data:      canonicalJSONValue(dataBytes),
	})
	sum := sha256.Sum256(vb)
	pol.versionDigest = hex.EncodeToString(sum[:])
	return pol
}

// stageRequiresApproval inspects the workflow's data document for a
// server-declared `requires_approval` flag or `gated_stages` list and reports
// whether stage requires an authoritative server approval.
func stageRequiresApproval(raw json.RawMessage, stage string) bool {
	pol := inspectWorkflowPolicy(raw)
	return pol.requiresApproval || pol.stageIsGated(stage)
}

// ComputeExecutionDigest computes the authoritative server execution digest
// bound to workflow identity, workflow version/definition, canonical tweaks,
// input, session, stage, effective action, canonical target, and object binding.
func ComputeExecutionDigest(
	workflowID string,
	workflowRaw json.RawMessage,
	input, session string,
	tweaks json.RawMessage,
	stage, opportunityID, personID, action, objType, objID string,
) string {
	var obj *flowObject
	if strings.TrimSpace(objType) != "" || strings.TrimSpace(objID) != "" {
		obj = &flowObject{Type: strings.TrimSpace(objType), ID: strings.TrimSpace(objID)}
	}
	return flowRunPayloadDigest(workflowID, workflowRaw, &flowRun{
		Input:         input,
		Session:       session,
		Tweaks:        tweaks,
		Stage:         stage,
		OpportunityID: opportunityID,
		PersonID:      personID,
		Action:        action,
		Object:        obj,
	})
}

// flowRunPayloadDigest is the sha256 of the canonical JSON of what a run executes:
// the workflow, its version/definition digest, and every parameter that shapes
// execution (input, session, canonical tweaks, stage, effective action, target,
// and business object). The server computes it; a caller never supplies a hash.
func flowRunPayloadDigest(workflowID string, workflowRaw json.RawMessage, in *flowRun) string {
	objType, objID := "", ""
	if in.Object != nil {
		objType = strings.TrimSpace(in.Object.Type)
		objID = strings.TrimSpace(in.Object.ID)
	}
	stage := strings.TrimSpace(in.Stage)
	oppID := strings.TrimSpace(in.OpportunityID)
	effAction := strings.TrimSpace(in.Action)
	if effAction == "" {
		effAction = defaultFlowApprovalAction
	}
	pol := inspectWorkflowPolicy(workflowRaw)
	b, _ := json.Marshal(struct {
		Workflow        string          `json:"workflow"`
		WorkflowVersion string          `json:"workflow_version,omitempty"`
		Input           string          `json:"input"`
		Session         string          `json:"session"`
		Tweaks          json.RawMessage `json:"tweaks,omitempty"`
		Stage           string          `json:"stage"`
		OpportunityID   string          `json:"opportunity_id"`
		PersonID        string          `json:"person_id"`
		Action          string          `json:"action"`
		Target          string          `json:"target"`
		ObjectType      string          `json:"object_type"`
		ObjectID        string          `json:"object_id"`
	}{
		Workflow:        workflowID,
		WorkflowVersion: pol.versionDigest,
		Input:           in.Input,
		Session:         strings.TrimSpace(in.Session),
		Tweaks:          canonicalJSONValue(in.Tweaks),
		Stage:           stage,
		OpportunityID:   oppID,
		PersonID:        strings.TrimSpace(in.PersonID),
		Action:          effAction,
		Target:          stageTarget(workflowID, stage, in.Object, oppID),
		ObjectType:      objType,
		ObjectID:        objID,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// consumeFlowApproval invokes apps/auto's atomic approval consumption over the
// peer plane. Package var only so unit tests in apps/flow can intercept or wire
// a local test plane without importing apps/auto.
var consumeFlowApproval = defaultConsumeFlowApproval

func defaultConsumeFlowApproval(ctx context.Context, org string, in *client.ApprovalConsumeIn) (*client.ApprovalConsumeOut, error) {
	return autopeer.AutoApprovalConsume(cloud.For(ctx, org), in)
}

func enrichRunResponse(raw json.RawMessage, runID, org, workflowID string, in *flowRun, approvalReceiptID string) json.RawMessage {
	obj := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
			return raw
		}
	}
	if _, hasID := obj["id"]; !hasID {
		obj["id"] = runID
	}
	if _, hasRunID := obj["run_id"]; !hasRunID {
		obj["run_id"] = runID
	}
	obj["org_id"] = org
	if _, hasWF := obj["workflow"]; !hasWF {
		obj["workflow"] = workflowID
	}
	if _, hasWFID := obj["workflow_id"]; !hasWFID {
		obj["workflow_id"] = workflowID
	}
	if _, hasStatus := obj["status"]; !hasStatus {
		obj["status"] = runStatusSucceeded
	}
	if s := strings.TrimSpace(in.Stage); s != "" {
		obj["stage"] = s
	}
	if opp := strings.TrimSpace(in.OpportunityID); opp != "" {
		obj["opportunity_id"] = opp
	}
	if k := strings.TrimSpace(in.IdempotencyKey); k != "" {
		obj["idempotency_key"] = k
	}
	if fk := strings.TrimSpace(in.FlowIdempotencyKey); fk != "" {
		obj["flow_idempotency_key"] = fk
	}
	if approvalReceiptID != "" {
		obj["approval_receipt_id"] = approvalReceiptID
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return encoded
}

func (o ops) runGatedOrDurable(ctx context.Context, in *flowRun) (*flowResult, error) {
	org, err := principal.Acting(ctx)
	if err != nil {
		return nil, err
	}
	// Tenant comes strictly from the validated principal; a conflicting body org_id
	// is refused fail-closed with 403.
	if bodyOrg := strings.TrimSpace(in.OrgID); bodyOrg != "" && bodyOrg != org {
		return nil, zip.ErrForbidden("org mismatch: tenant comes strictly from authenticated principal")
	}

	headerKey := flowIdempotencyHeader(ctx)
	idemKey, err := once.Clean("Idempotency-Key", headerKey)
	if err != nil {
		return nil, err
	}
	if idemKey == "" {
		idemKey, err = once.Clean("flow_idempotency_key", in.FlowIdempotencyKey)
		if err != nil {
			return nil, err
		}
	}
	if idemKey == "" {
		idemKey, err = once.Clean("idempotency_key", in.IdempotencyKey)
		if err != nil {
			return nil, err
		}
	}

	id, raw, err := o.owned(ctx, in.Workflow)
	if err != nil {
		return nil, err
	}

	stage := strings.TrimSpace(in.Stage)
	approvalID := strings.TrimSpace(in.ApprovalID)
	if approvalID == "" {
		approvalID = strings.TrimSpace(in.Approval)
	}
	// A receipt exists only once apps/auto has consumed the approval below; the
	// request carries none.
	approvalReceiptID := ""
	policy := inspectWorkflowPolicy(raw)
	if stage == "" && len(policy.gatedStages) > 0 {
		return nil, zip.ErrForbidden("approval_stage_required: workflow declares gated stages; stage cannot be omitted")
	}
	requiresApproval := policy.requiresApproval || policy.stageIsGated(stage)
	needsLedger := stage != "" || approvalID != "" || idemKey != "" || requiresApproval

	var st *flowStore
	if o.s.State.stores != nil {
		var serr error
		st, serr = o.storeForOrg(org)
		if serr != nil && needsLedger {
			return nil, zip.Errorf(http.StatusServiceUnavailable, "flow: durable ledger unavailable: %v", serr)
		}
	} else if needsLedger {
		return nil, zip.Errorf(http.StatusServiceUnavailable, "flow: durable ledger unavailable")
	}

	// 1. Idempotency claim BEFORE stage reservation or approval consumption.
	//    Replaying the same key + same payload returns the persisted response;
	//    same key + different payload fails closed with 409 Conflict.
	digest := flowRunPayloadDigest(id, raw, in)
	if st != nil && idemKey != "" {
		claim, cerr := st.ClaimIdempotency(ctx, org, idemKey, id, stage, digest)
		if cerr != nil {
			return nil, zip.Errorf(http.StatusServiceUnavailable, "flow: idempotency store unavailable: %v", cerr)
		}
		switch {
		case claim.conflictMismatch:
			return nil, zip.ErrConflict("idempotency_payload_mismatch: Idempotency-Key already used for a different flow run")
		case claim.replayed:
			return &flowResult{raw: json.RawMessage(claim.responseJSON)}, nil
		case claim.conflictInFlight:
			// Crash-recovery check: if the previous process completed the stage
			// run durably and crashed before calling SettleIdempotency, recover
			// and settle the persisted response without re-executing effects.
			if recID, recResp, ok, rerr := st.FindSettledRunByIdemKey(ctx, org, id, idemKey); rerr == nil && ok {
				_ = st.SettleIdempotency(ctx, org, idemKey, recID, recResp)
				return &flowResult{raw: json.RawMessage(recResp)}, nil
			}
			return nil, zip.ErrConflict("run_in_progress: a flow run with this Idempotency-Key is already executing")
		}
	}

	settled := false
	approvalSpent := false
	releaseIdem := func() {
		if !settled && !approvalSpent && st != nil && idemKey != "" {
			st.ReleaseIdempotency(ctx, org, idemKey)
		}
	}
	defer releaseIdem()

	// 2. Enforce one active/completed run per (org, workflow, opportunity/object, stage) atomically.
	runID := mint.ID("run")
	stageReserved := false
	objType, objID := "", ""
	if in.Object != nil {
		objType = strings.TrimSpace(in.Object.Type)
		objID = strings.TrimSpace(in.Object.ID)
	}
	if objType == "" && strings.TrimSpace(in.OpportunityID) != "" {
		objType = "opportunities"
		objID = strings.TrimSpace(in.OpportunityID)
	}
	stageKey := strings.TrimSpace(in.IdempotencyKey)
	flowKey := strings.TrimSpace(in.FlowIdempotencyKey)
	if flowKey == "" {
		flowKey = idemKey
	}
	if stageKey == "" {
		stageKey = idemKey
	}
	if st != nil && stage != "" {
		won, rerr := st.ReserveStageRun(ctx, durableFlowRun{
			ID:                 runID,
			Org:                org,
			WorkflowID:         id,
			Stage:              stage,
			OpportunityID:      strings.TrimSpace(in.OpportunityID),
			PersonID:           strings.TrimSpace(in.PersonID),
			Action:             strings.TrimSpace(in.Action),
			ObjectType:         objType,
			ObjectID:           objID,
			ApprovalID:         approvalID,
			ApprovalReceiptID:  approvalReceiptID,
			IdempotencyKey:     stageKey,
			FlowIdempotencyKey: flowKey,
			PayloadHash:        digest,
			Status:             runStatusRunning,
		})
		if rerr != nil {
			return nil, zip.Errorf(http.StatusServiceUnavailable, "flow: stage ledger unavailable: %v", rerr)
		}
		if !won {
			return nil, zip.ErrConflict("stage_already_run: stage already active or completed for this workflow")
		}
		stageReserved = true
	}
	releaseStage := func() {
		if stageReserved && st != nil {
			st.ReleaseStageRun(ctx, org, runID)
			stageReserved = false
		}
	}

	// 3. Gated-stage enforcement: a gated stage (or requires_approval workflow)
	//    runs only through an approval that apps/auto consumes here, as the
	//    IAM caller, bound to this run's server-computed ExecutionDigest.
	if requiresApproval && approvalID == "" {
		releaseStage()
		return nil, zip.ErrForbidden("approval_unknown: gated workflow stage requires a server-authoritative approval")
	}
	if approvalID != "" {
		if stage == "" && !policy.requiresApproval {
			releaseStage()
			return nil, zip.ErrBadRequest("stage is required when consuming an approval on a flow run")
		}
		action := strings.TrimSpace(in.Action)
		if action == "" {
			action = defaultFlowApprovalAction
		}
		user, _ := flowCaller(ctx)
		receipt, aerr := consumeFlowApproval(ctx, org, &client.ApprovalConsumeIn{
			Approval:       approvalID,
			Operation:      action,
			Target:         stageTarget(id, stage, in.Object, in.OpportunityID),
			Digest:         digest,
			WorkflowID:     id,
			OpportunityID:  strings.TrimSpace(in.OpportunityID),
			Stage:          stage,
			IdempotencyKey: idemKey,
			ConsumerKey:    stageKey,
			Principal:      user,
		})
		if aerr != nil {
			releaseStage()
			return nil, aerr
		}
		if receipt != nil {
			approvalReceiptID = receipt.ReceiptID
		}
		approvalSpent = true
		// Durably record the consumed approval receipt BEFORE dispatching
		// external effects so a crash mid-execution never loses the audit link.
		if st != nil && stageReserved && approvalReceiptID != "" {
			if perr := st.RecordApprovalConsumed(ctx, org, runID, approvalReceiptID); perr != nil {
				return nil, zip.Errorf(http.StatusInternalServerError, "flow: persist consumed approval receipt: %v", perr)
			}
		}
	}

	// 4. Execute workflow (unified Go DAG or legacy upstream).
	res, runErr := o.executeOwned(ctx, org, id, raw, in)
	if runErr != nil {
		// If approval was not yet spent, release uncommitted stage reservation.
		// If an approval WAS consumed, record failed status with its receipt so
		// the spent approval and failure remain auditable and cannot silently
		// release the idempotency row for duplicate dispatch.
		if !approvalSpent {
			releaseStage()
		} else if stageReserved && st != nil {
			_ = st.CompleteStageRun(ctx, org, runID, runStatusFailed, approvalReceiptID, "")
			stageReserved = false
		}
		return nil, runErr
	}

	// 5. Persist completed run and settle idempotency durably BEFORE answering.
	finalRaw := res.raw
	if needsLedger || strings.TrimSpace(in.OpportunityID) != "" {
		finalRaw = enrichRunResponse(res.raw, runID, org, id, in, approvalReceiptID)
	}
	// If unified DAG returned its own run_id, extract it for non-stage durable records.
	effectiveID := runID
	var probe struct {
		ID    string `json:"id"`
		RunID string `json:"run_id"`
	}
	if json.Unmarshal(finalRaw, &probe) == nil {
		if !stageReserved {
			if probe.RunID != "" {
				effectiveID = probe.RunID
			} else if probe.ID != "" {
				effectiveID = probe.ID
			}
		}
	}

	if st != nil {
		if stageReserved {
			if cerr := st.CompleteStageRun(ctx, org, runID, runStatusSucceeded, approvalReceiptID, string(finalRaw)); cerr != nil {
				return nil, zip.Errorf(http.StatusInternalServerError, "flow: persist stage run: %v", cerr)
			}
			stageReserved = false
		} else {
			_ = st.RecordCompletedRun(ctx, durableFlowRun{
				ID:                 effectiveID,
				Org:                org,
				WorkflowID:         id,
				Stage:              stage,
				OpportunityID:      strings.TrimSpace(in.OpportunityID),
				PersonID:           strings.TrimSpace(in.PersonID),
				Action:             strings.TrimSpace(in.Action),
				ObjectType:         objType,
				ObjectID:           objID,
				ApprovalID:         approvalID,
				ApprovalReceiptID:  approvalReceiptID,
				IdempotencyKey:     stageKey,
				FlowIdempotencyKey: flowKey,
				PayloadHash:        digest,
				Status:             runStatusCompleted,
				ResponseJSON:       string(finalRaw),
			})
		}
		if idemKey != "" {
			if serr := st.SettleIdempotency(ctx, org, idemKey, effectiveID, string(finalRaw)); serr != nil {
				return nil, zip.Errorf(http.StatusInternalServerError, "flow: persist idempotency: %v", serr)
			}
			settled = true
		}
	}
	return &flowResult{raw: finalRaw}, nil
}

package flow

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"hanzo.ai/cloud/sdk"
	"hanzo.ai/cloud/sdk/dialect"
	"hanzo.ai/cloud/sdk/principal"
)

const (
	flowStoreSubsystem = "flow"

	idemStateInFlight = "in_flight"
	idemStateSettled  = "settled"

	runStatusRunning   = "running"
	runStatusSucceeded = "succeeded"
	runStatusCompleted = "completed"
	runStatusFailed    = "failed"
)

// flowStore is one org's durable SQLite/PostgreSQL run & idempotency ledger.
// Every mutation commits durably before the HTTP handler answers so stage
// uniqueness, idempotency replay, and run traces survive process restarts and
// hard SIGKILLs.
type flowStore struct {
	db *sql.DB
}

func openFlowStore(db *sql.DB) (*flowStore, error) {
	s := &flowStore{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *flowStore) Close() error { return s.db.Close() }

func (s *flowStore) migrate() error {
	d := dialect.Of(s.db)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return d.Migrate(ctx, s.db, func(tx *sql.Tx) error {
		const ddl = `
CREATE TABLE IF NOT EXISTS flow_runs (
  id                   TEXT PRIMARY KEY,
  org                  TEXT NOT NULL,
  workflow_id          TEXT NOT NULL,
  stage                TEXT NOT NULL DEFAULT '',
  opportunity_id       TEXT NOT NULL DEFAULT '',
  person_id            TEXT NOT NULL DEFAULT '',
  action               TEXT NOT NULL DEFAULT '',
  object_type          TEXT NOT NULL DEFAULT '',
  object_id            TEXT NOT NULL DEFAULT '',
  approval_id          TEXT NOT NULL DEFAULT '',
  approval_receipt_id  TEXT NOT NULL DEFAULT '',
  idempotency_key      TEXT NOT NULL DEFAULT '',
  flow_idempotency_key TEXT NOT NULL DEFAULT '',
  payload_hash         TEXT NOT NULL DEFAULT '',
  status               TEXT NOT NULL,
  response_json        TEXT NOT NULL DEFAULT '',
  created_at           BIGINT NOT NULL,
  updated_at           BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_flow_runs_stage
  ON flow_runs(org, workflow_id, opportunity_id, object_type, object_id, stage)
  WHERE stage <> '' AND status IN ('running', 'succeeded', 'completed');
CREATE INDEX IF NOT EXISTS ix_flow_runs_org_wf
  ON flow_runs(org, workflow_id, created_at);
CREATE INDEX IF NOT EXISTS ix_flow_runs_org_idem
  ON flow_runs(org, workflow_id, idempotency_key);

CREATE TABLE IF NOT EXISTS flow_idempotency (
  org            TEXT NOT NULL,
  idem_key       TEXT NOT NULL,
  workflow_id    TEXT NOT NULL,
  stage          TEXT NOT NULL DEFAULT '',
  payload_digest TEXT NOT NULL,
  run_id         TEXT NOT NULL DEFAULT '',
  response_json  TEXT NOT NULL DEFAULT '',
  state          TEXT NOT NULL,
  created_at     BIGINT NOT NULL,
  updated_at     BIGINT NOT NULL,
  PRIMARY KEY (org, idem_key)
);
`
		if _, err := tx.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("flow migrate: %w", err)
		}
		// Upgrade legacy 3-column ux_flow_runs_stage(org, workflow_id, stage) in-place
		// so reusable workflow templates never collide across distinct opportunities/objects.
		var idxDef string
		if d.Postgres() {
			_ = tx.QueryRowContext(ctx, `SELECT COALESCE(indexdef, '') FROM pg_indexes WHERE indexname = 'ux_flow_runs_stage' AND schemaname = current_schema()`).Scan(&idxDef)
		} else {
			_ = tx.QueryRowContext(ctx, `SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' AND name = 'ux_flow_runs_stage'`).Scan(&idxDef)
		}
		if idxDef != "" && !strings.Contains(idxDef, "opportunity_id") {
			if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS ux_flow_runs_stage`); err != nil {
				return fmt.Errorf("flow migrate drop legacy stage index: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS ux_flow_runs_stage ON flow_runs(org, workflow_id, opportunity_id, object_type, object_id, stage) WHERE stage <> '' AND status IN ('running', 'succeeded', 'completed')`); err != nil {
				return fmt.Errorf("flow migrate recreate stage index: %w", err)
			}
		}
		return nil
	})
}

type durableFlowRun struct {
	ID                 string `json:"id"`
	Org                string `json:"org_id"`
	WorkflowID         string `json:"workflow_id"`
	Stage              string `json:"stage,omitempty"`
	OpportunityID      string `json:"opportunity_id,omitempty"`
	PersonID           string `json:"person_id,omitempty"`
	Action             string `json:"action,omitempty"`
	ObjectType         string `json:"object_type,omitempty"`
	ObjectID           string `json:"object_id,omitempty"`
	ApprovalID         string `json:"approval_id,omitempty"`
	ApprovalReceiptID  string `json:"approval_receipt_id,omitempty"`
	IdempotencyKey     string `json:"idempotency_key,omitempty"`
	FlowIdempotencyKey string `json:"flow_idempotency_key,omitempty"`
	PayloadHash        string `json:"payload_hash,omitempty"`
	Status             string `json:"status"`
	ResponseJSON       string `json:"-"`
	CreatedAt          int64  `json:"created_at"`
	UpdatedAt          int64  `json:"updated_at"`
}

type flowIdemClaim struct {
	fresh            bool
	replayed         bool
	conflictMismatch bool
	conflictInFlight bool
	responseJSON     string
}

// ClaimIdempotency atomically claims (org, idemKey) with exact payloadDigest.
// Empty idemKey is never stored or matched (no missing-key wildcard).
func (s *flowStore) ClaimIdempotency(ctx context.Context, org, idemKey, workflowID, stage, payloadDigest string) (flowIdemClaim, error) {
	if idemKey == "" {
		return flowIdemClaim{fresh: true}, nil
	}
	if err := dialect.Text(org, idemKey, workflowID, stage, payloadDigest); err != nil {
		return flowIdemClaim{}, fmt.Errorf("claim idempotency: %w", err)
	}
	now := time.Now().UnixMilli()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO flow_idempotency (org,idem_key,workflow_id,stage,payload_digest,run_id,response_json,state,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,'','', $6,$7,$8)
ON CONFLICT(org, idem_key) DO NOTHING`,
		org, idemKey, workflowID, stage, payloadDigest, idemStateInFlight, now, now)
	if err != nil {
		return flowIdemClaim{}, fmt.Errorf("claim idempotency: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return flowIdemClaim{fresh: true}, nil
	}
	var existingWF, existingStage, existingDigest, existingResp, existingState string
	err = s.db.QueryRowContext(ctx,
		`SELECT workflow_id,stage,payload_digest,response_json,state FROM flow_idempotency WHERE org=$1 AND idem_key=$2`,
		org, idemKey).Scan(&existingWF, &existingStage, &existingDigest, &existingResp, &existingState)
	if err != nil {
		return flowIdemClaim{}, fmt.Errorf("read idempotency: %w", err)
	}
	if existingWF != workflowID || existingStage != stage || existingDigest != payloadDigest {
		return flowIdemClaim{conflictMismatch: true}, nil
	}
	if existingState == idemStateSettled {
		return flowIdemClaim{replayed: true, responseJSON: existingResp}, nil
	}
	return flowIdemClaim{conflictInFlight: true}, nil
}

func (s *flowStore) SettleIdempotency(ctx context.Context, org, idemKey, runID, responseJSON string) error {
	if idemKey == "" {
		return nil
	}
	if err := dialect.Text(org, idemKey, runID, responseJSON); err != nil {
		return fmt.Errorf("settle idempotency: %w", err)
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE flow_idempotency SET run_id=$1, response_json=$2, state=$3, updated_at=$4 WHERE org=$5 AND idem_key=$6`,
		runID, responseJSON, idemStateSettled, time.Now().UnixMilli(), org, idemKey)
	return err
}

func (s *flowStore) ReleaseIdempotency(ctx context.Context, org, idemKey string) {
	if idemKey == "" {
		return
	}
	_, _ = s.db.ExecContext(ctx,
		`DELETE FROM flow_idempotency WHERE org=$1 AND idem_key=$2 AND state=$3`,
		org, idemKey, idemStateInFlight)
}

// ReserveStageRun atomically inserts a running stage row guarded by the unique
// partial index ux_flow_runs_stage(org, workflow_id, stage). Returns (false, nil)
// if an active or completed run already exists for that workflow stage.
func (s *flowStore) ReserveStageRun(ctx context.Context, rec durableFlowRun) (bool, error) {
	if err := dialect.Text(rec.ID, rec.Org, rec.WorkflowID, rec.Stage, rec.OpportunityID, rec.PersonID,
		rec.Action, rec.ObjectType, rec.ObjectID, rec.ApprovalID, rec.ApprovalReceiptID,
		rec.IdempotencyKey, rec.FlowIdempotencyKey, rec.PayloadHash, rec.Status, rec.ResponseJSON); err != nil {
		return false, fmt.Errorf("reserve stage run: %w", err)
	}
	now := time.Now().UnixMilli()
	if rec.CreatedAt == 0 {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO flow_runs (id,org,workflow_id,stage,opportunity_id,person_id,action,object_type,object_id,approval_id,approval_receipt_id,idempotency_key,flow_idempotency_key,payload_hash,status,response_json,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		rec.ID, rec.Org, rec.WorkflowID, rec.Stage, rec.OpportunityID, rec.PersonID,
		rec.Action, rec.ObjectType, rec.ObjectID, rec.ApprovalID, rec.ApprovalReceiptID,
		rec.IdempotencyKey, rec.FlowIdempotencyKey, rec.PayloadHash, rec.Status, rec.ResponseJSON,
		rec.CreatedAt, rec.UpdatedAt)
	if err != nil {
		if dialect.Unique(err) {
			return false, nil
		}
		return false, fmt.Errorf("reserve stage run: %w", err)
	}
	return true, nil
}

func (s *flowStore) CompleteStageRun(ctx context.Context, org, runID, status, approvalReceiptID, responseJSON string) error {
	if err := dialect.Text(org, runID, status, approvalReceiptID, responseJSON); err != nil {
		return fmt.Errorf("complete stage run: %w", err)
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE flow_runs SET status=$1, approval_receipt_id=$2, response_json=$3, updated_at=$4 WHERE org=$5 AND id=$6`,
		status, approvalReceiptID, responseJSON, time.Now().UnixMilli(), org, runID)
	return err
}

// RecordApprovalConsumed durably persists the minted apps/auto approval receipt
// on the running stage row BEFORE external workflow effects are dispatched.
func (s *flowStore) RecordApprovalConsumed(ctx context.Context, org, runID, approvalReceiptID string) error {
	if err := dialect.Text(org, runID, approvalReceiptID); err != nil {
		return fmt.Errorf("record approval consumed: %w", err)
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE flow_runs SET approval_receipt_id=$1, updated_at=$2 WHERE org=$3 AND id=$4`,
		approvalReceiptID, time.Now().UnixMilli(), org, runID)
	return err
}

// FindSettledRunByIdemKey looks up a completed/succeeded durable run matching
// (org, workflowID, idemKey) so crash recovery between CompleteStageRun and
// SettleIdempotency returns the exact persisted response without re-execution.
func (s *flowStore) FindSettledRunByIdemKey(ctx context.Context, org, workflowID, idemKey string) (string, string, bool, error) {
	if idemKey == "" {
		return "", "", false, nil
	}
	var runID, resp string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, response_json FROM flow_runs
WHERE org=$1 AND workflow_id=$2 AND (flow_idempotency_key=$3 OR idempotency_key=$3)
  AND status IN ($4, $5) AND response_json <> ''
ORDER BY created_at DESC LIMIT 1`,
		org, workflowID, idemKey, runStatusSucceeded, runStatusCompleted).Scan(&runID, &resp)
	if err == sql.ErrNoRows {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("find settled run: %w", err)
	}
	return runID, resp, true, nil
}

func (s *flowStore) ReleaseStageRun(ctx context.Context, org, runID string) {
	if runID == "" {
		return
	}
	_, _ = s.db.ExecContext(ctx,
		`DELETE FROM flow_runs WHERE org=$1 AND id=$2 AND status=$3`,
		org, runID, runStatusRunning)
}

func (s *flowStore) RecordCompletedRun(ctx context.Context, rec durableFlowRun) error {
	_, err := s.ReserveStageRun(ctx, rec)
	return err
}

// ListRuns reads durable flow run records scoped strictly to (org, workflowID)
// with exact-match optional filters. Empty filter values are omitted; non-empty
// idempotencyKey matches ONLY exact persisted idempotency_key or
// flow_idempotency_key (never matching empty-key rows).
func (s *flowStore) ListRuns(ctx context.Context, org, workflowID, opportunityID, idemKey, stage string) ([]durableFlowRun, error) {
	args := []any{org, workflowID}
	bind := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	q := `SELECT id,org,workflow_id,stage,opportunity_id,person_id,action,object_type,object_id,approval_id,approval_receipt_id,idempotency_key,flow_idempotency_key,payload_hash,status,response_json,created_at,updated_at
FROM flow_runs WHERE org=$1 AND workflow_id=$2`
	if opportunityID = strings.TrimSpace(opportunityID); opportunityID != "" {
		q += ` AND opportunity_id=` + bind(opportunityID)
	}
	if idemKey = strings.TrimSpace(idemKey); idemKey != "" {
		p := bind(idemKey)
		q += ` AND (idempotency_key=` + p + ` OR flow_idempotency_key=` + p + `)`
	}
	if stage = strings.TrimSpace(stage); stage != "" {
		q += ` AND stage=` + bind(stage)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list flow runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []durableFlowRun
	for rows.Next() {
		var r durableFlowRun
		if err := rows.Scan(&r.ID, &r.Org, &r.WorkflowID, &r.Stage, &r.OpportunityID, &r.PersonID,
			&r.Action, &r.ObjectType, &r.ObjectID, &r.ApprovalID, &r.ApprovalReceiptID,
			&r.IdempotencyKey, &r.FlowIdempotencyKey, &r.PayloadHash, &r.Status, &r.ResponseJSON,
			&r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan flow run: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *flowStore) DeleteWorkflowRuns(ctx context.Context, org, workflowID string) {
	_, _ = s.db.ExecContext(ctx, `DELETE FROM flow_runs WHERE org=$1 AND workflow_id=$2`, org, workflowID)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM flow_idempotency WHERE org=$1 AND workflow_id=$2`, org, workflowID)
}

func (r durableFlowRun) toMap() map[string]any {
	out := map[string]any{
		"id":          r.ID,
		"run_id":      r.ID,
		"org_id":      r.Org,
		"workflow_id": r.WorkflowID,
		"status":      r.Status,
	}
	if r.ResponseJSON != "" {
		var parsed map[string]any
		if json.Unmarshal([]byte(r.ResponseJSON), &parsed) == nil && parsed != nil {
			for k, v := range parsed {
				out[k] = v
			}
		}
	}
	// Authoritative server columns always win over anything echoed in response_json.
	out["id"] = r.ID
	out["run_id"] = r.ID
	out["org_id"] = r.Org
	out["workflow_id"] = r.WorkflowID
	out["status"] = r.Status
	if r.Stage != "" {
		out["stage"] = r.Stage
	}
	if r.OpportunityID != "" {
		out["opportunity_id"] = r.OpportunityID
	}
	if r.IdempotencyKey != "" {
		out["idempotency_key"] = r.IdempotencyKey
	}
	if r.FlowIdempotencyKey != "" {
		out["flow_idempotency_key"] = r.FlowIdempotencyKey
	}
	if r.ApprovalID != "" {
		out["approval_id"] = r.ApprovalID
	}
	if r.ApprovalReceiptID != "" {
		out["approval_receipt_id"] = r.ApprovalReceiptID
	}
	if r.PayloadHash != "" {
		out["payload_hash"] = r.PayloadHash
	}
	return out
}

var (
	mountedMu     sync.Mutex
	mountedStores *cloud.OrgStore[*flowStore]
)

// Shutdown closes all open per-org flow ledger stores. Idempotent.
func Shutdown(_ context.Context) error {
	mountedMu.Lock()
	stores := mountedStores
	mountedStores = nil
	mountedMu.Unlock()
	if stores == nil {
		return nil
	}
	return stores.CloseAll()
}

func (o ops) storeForOrg(org string) (*flowStore, error) {
	if o.s.State.stores == nil {
		return nil, errors.New("flow: durable store not configured")
	}
	ns, err := principal.OrgNamespace(org, principal.DefaultProject)
	if err != nil {
		return nil, err
	}
	return o.s.State.stores.For(ns)
}

// Copyright © 2026 Hanzo AI. MIT License.

package commerce

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"hanzo.ai/cloud/client"
	autopeer "hanzo.ai/cloud/client/auto"
	"hanzo.ai/cloud/sdk"
	commercestore "hanzo.ai/commerce/api/store"
	billingworkflows "hanzo.ai/commerce/billing/workflows"
	commerceorg "hanzo.ai/commerce/models/organization"
	tasksclient "hanzo.ai/tasks/pkg/sdk/client"
	tasksworker "hanzo.ai/tasks/pkg/sdk/worker"
	tasks "hanzo.ai/tasks/pkg/tasks"
	luxlog "github.com/luxfi/log"
	"zap-proto.io/zip"
)

const (
	checkoutReleaseOrg = "hanzo"
	checkoutReleaseNS  = "commerce"
)

// Package hooks for deterministic tests; production always runs the real peer
// plane, embedded Hanzo Tasks engine, and commerce checkout sweeper.
var (
	consumeAutoApproval = autopeer.AutoApprovalConsume
	waitEmbeddedTasks   = cloud.WaitEmbeddedTasks
	sweepCheckouts      = commercestore.SweepCheckouts
)

// autoApprover is the host wiring for commercestore.Approvals. Consumption is
// one authoritative, atomic claim of ONE human approval in Hanzo Auto
// (automations_approvals) over the internal peer plane, bound strictly to the
// tenant org (carried by the plane, never the payload), the scope
// ("customer.message"), the exact message digest, and the per-order-message key.
// Auto enforces the non-self human decider, single use (409 on replay) and expiry.
//
// Request raises nothing: an approval for this digest is a decision card a person
// opens in Inbox (its continuation metadata carries "digest"), as before. It
// returns the Key as the ref's ID and the digest it was asked about, which are
// exactly what Consume presents to Auto, so a retry after a crash consumes the same
// approval once.
//
// Fail-closed: any missing org/scope/digest/key, refusal (403/404/409/410),
// unsigned or mismatched receipt, or unavailable Auto plane is false, so zero
// unapproved customer mail is ever sent.
type autoApprover struct{}

func (autoApprover) Request(_ context.Context, org *commerceorg.Organization, r commercestore.ApprovalRequest) (commercestore.ApprovalRef, error) {
	if org == nil || strings.TrimSpace(org.Name) == "" || strings.TrimSpace(r.Key) == "" || strings.TrimSpace(r.Digest) == "" {
		return commercestore.ApprovalRef{}, errors.New("commerce: an approval request needs an org, a key and a digest")
	}
	return commercestore.ApprovalRef{ID: strings.TrimSpace(r.Key), Digest: strings.TrimSpace(r.Digest)}, nil
}

func (autoApprover) Consume(ctx context.Context, org *commerceorg.Organization, ref commercestore.ApprovalRef, scope string) (bool, error) {
	return consumeCustomerApproval(ctx, org, scope, ref.Digest, ref.ID)
}

func consumeCustomerApproval(ctx context.Context, org *commerceorg.Organization, action, digest, key string) (bool, error) {
	if org == nil {
		return false, nil
	}
	orgName := strings.TrimSpace(org.Name)
	action = strings.TrimSpace(action)
	digest = strings.TrimSpace(digest)
	key = strings.TrimSpace(key)
	if orgName == "" || action == "" || digest == "" || key == "" {
		return false, nil
	}
	receipt, err := consumeAutoApproval(cloud.For(ctx, orgName), &client.ApprovalConsumeIn{
		Operation:      action,
		Digest:         digest,
		IdempotencyKey: key,
		ConsumerKey:    key,
	})
	if err != nil {
		var he *zip.HTTPError
		if errors.As(err, &he) {
			switch he.Status {
			case http.StatusForbidden, http.StatusConflict, http.StatusNotFound, http.StatusGone:
				return false, nil
			}
		}
		return false, err
	}
	if receipt == nil || receipt.Status != "consumed" || receipt.OrgID != orgName || receipt.Action != action || strings.TrimSpace(receipt.Signature) == "" {
		return false, nil
	}
	return true, nil
}

// checkoutReleaseHost owns the durable Hanzo Tasks worker and cron schedule
// (`commerce:checkout:release`) that sweeps expired native checkout stock holds
// and dispatches human-approved customer order messages.
type checkoutReleaseHost struct {
	mu      sync.Mutex
	stopped bool
	cli     tasksclient.Client
	w       tasksworker.Worker
	lg      luxlog.Logger
}

func startCheckoutReleaseHost(ctx context.Context, lg luxlog.Logger) *checkoutReleaseHost {
	h := &checkoutReleaseHost{lg: lg}
	go h.boot(ctx)
	return h
}

func (h *checkoutReleaseHost) boot(ctx context.Context) {
	eng := waitEmbeddedTasks(ctx)
	if eng == nil || ctx.Err() != nil {
		return
	}
	if err := h.attach(ctx, eng); err != nil && h.lg != nil {
		h.lg.Error("commerce: checkout release worker did not start", "err", err)
	}
}

func (h *checkoutReleaseHost) attach(ctx context.Context, eng *tasks.Embedded) error {
	if err := ensureCheckoutReleaseNamespace(eng); err != nil {
		return fmt.Errorf("namespace %s: %w", checkoutReleaseNS, err)
	}
	cli, err := tasksclient.Dial(tasksclient.Options{
		Address:   eng.Address(),
		Namespace: checkoutReleaseNS,
		Identity:  "commerce",
	})
	if err != nil {
		return fmt.Errorf("dial tasks engine: %w", err)
	}
	w := tasksworker.New(cli, billingworkflows.TaskQueue, tasksworker.Options{
		Identity: "commerce",
		Logger:   h.lg,
	})
	billingworkflows.RegisterCheckoutRelease(w, func(actCtx context.Context) (int, error) {
		return sweepCheckouts(actCtx, time.Now().UTC())
	})
	if err := w.Start(); err != nil {
		cli.Close()
		return fmt.Errorf("start checkout release worker: %w", err)
	}
	if err := billingworkflows.ScheduleCheckoutRelease(ctx, cli); err != nil {
		w.Stop()
		cli.Close()
		return err
	}

	h.mu.Lock()
	if h.stopped || ctx.Err() != nil {
		h.mu.Unlock()
		w.Stop()
		cli.Close()
		return nil
	}
	h.cli = cli
	h.w = w
	h.mu.Unlock()
	if h.lg != nil {
		h.lg.Info("commerce: checkout release cron worker started",
			"namespace", checkoutReleaseNS,
			"task_queue", billingworkflows.TaskQueue,
			"workflow_id", billingworkflows.CheckoutReleaseID,
			"cron", billingworkflows.CheckoutReleaseCron,
		)
	}
	return nil
}

func (h *checkoutReleaseHost) stop() {
	h.mu.Lock()
	h.stopped = true
	w, cli := h.w, h.cli
	h.w, h.cli = nil, nil
	h.mu.Unlock()
	if w != nil {
		w.Stop()
	}
	if cli != nil {
		cli.Close()
	}
}

func ensureCheckoutReleaseNamespace(eng *tasks.Embedded) error {
	err := eng.View(tasks.Org(checkoutReleaseOrg)).RegisterNamespace(tasks.Namespace{
		NamespaceInfo: tasks.NamespaceInfo{Name: checkoutReleaseNS},
	})
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "exist") {
		return err
	}
	return nil
}

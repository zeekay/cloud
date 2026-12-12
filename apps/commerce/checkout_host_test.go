// Copyright © 2026 Hanzo AI. MIT License.

package commerce

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/cloud/client"
	"hanzo.ai/cloud/sdk"
	"hanzo.ai/cloud/sdk/kit"
	commercestore "hanzo.ai/commerce/api/store"
	billingworkflows "hanzo.ai/commerce/billing/workflows"
	commerceorg "hanzo.ai/commerce/models/organization"
	"hanzo.ai/commerce/payment/processor"
	"hanzo.ai/commerce/secrets"
	tasksclient "hanzo.ai/tasks/pkg/sdk/client"
	tasks "hanzo.ai/tasks/pkg/tasks"
	luxlog "github.com/luxfi/log"
	"zap-proto.io/zip"
)

type fakeSecretStore map[string]string

func (f fakeSecretStore) GetSecret(_ context.Context, ref string) ([]byte, error) {
	v, ok := f[ref]
	if !ok {
		return nil, secrets.ErrNotFound
	}
	return []byte(v), nil
}

func TestCheckoutHost_CrossTenantStripeIsolationThroughMountedCloud(t *testing.T) {
	_ = surfaceApp(t)

	prevSecrets := secrets.Get()
	t.Cleanup(func() { secrets.Set(prevSecrets) })

	// Platform-level Stripe accounts exist in the process; a tenant store with
	// no Stripe keys of its own must NEVER inherit or advertise them.
	restoreAccounts := processor.SetAccounts(processor.Stripe, []processor.Account{
		{ID: "test", Secrets: map[string]string{"secretKey": "sk_test_platform_only", "publishableKey": "pk_test_platform_only"}},
		{ID: "live", Secrets: map[string]string{"secretKey": "sk_live_platform_only", "publishableKey": "pk_live_platform_only"}},
	})
	t.Cleanup(restoreAccounts)

	// Another org (acme) has its own Stripe keys in KMS; carbon has none.
	secrets.Set(fakeSecretStore{
		"orgs/acme/stripe/STRIPE_TEST_ACCESS_TOKEN":    "sk_test_acme_only",
		"orgs/acme/stripe/STRIPE_TEST_PUBLISHABLE_KEY": "pk_test_acme_only",
	})

	for _, mode := range []string{"test", "live"} {
		carbon := &commerceorg.Organization{Name: "carbon", NativeCheckout: mode}
		if _, err := commercestore.PaymentsFor(context.Background(), carbon); !errors.Is(err, commercestore.ErrPaymentsNotConfigured) {
			t.Fatalf("mode=%s: PaymentsFor(carbon) = %v, want ErrPaymentsNotConfigured", mode, err)
		}
		provs, err := commercestore.StorefrontPaymentProviders(context.Background(), carbon)
		if err != nil {
			t.Fatalf("mode=%s: StorefrontPaymentProviders(carbon): %v", mode, err)
		}
		for _, p := range provs {
			if p.ID == "pp_stripe_stripe" {
				t.Fatalf("mode=%s: carbon advertised Stripe without owning Stripe keys: %+v", mode, provs)
			}
		}
	}

	// Verify acme (which DOES own its KMS test key) still resolves cleanly in test mode.
	acme := &commerceorg.Organization{Name: "acme", NativeCheckout: "test"}
	if _, err := commercestore.PaymentsFor(context.Background(), acme); err != nil {
		t.Fatalf("PaymentsFor(acme) failed despite owning KMS test key: %v", err)
	}
}

// approveMessage is what the store does for one queued message: ask, then consume,
// through the host's gate.
func approveMessage(org *commerceorg.Organization, digest, key string) (bool, error) {
	ap := commercestore.Approvals
	ref, err := ap.Request(context.Background(), org, commercestore.ApprovalRequest{Scope: "customer.message", Key: key, Digest: digest})
	if err != nil {
		return false, err
	}
	return ap.Consume(context.Background(), org, ref, "customer.message")
}

func TestCheckoutHost_ApproveMessageAuthoritativeConsume(t *testing.T) {
	prevApprove := commercestore.Approvals
	prevConsume := consumeAutoApproval
	commercestore.Approvals = autoApprover{}
	t.Cleanup(func() {
		commercestore.Approvals = prevApprove
		consumeAutoApproval = prevConsume
	})

	_ = surfaceApp(t)

	carbon := &commerceorg.Organization{Name: "carbon"}
	other := &commerceorg.Organization{Name: "other-org"}
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// 1. Fail-closed when Auto peer plane is unavailable.
	consumeAutoApproval = func(context.Context, *client.ApprovalConsumeIn) (*client.ApprovalConsumeOut, error) {
		return nil, errors.New("auto plane unavailable")
	}
	if ok, err := approveMessage(carbon, digest, "ord_1:confirmation"); ok || err == nil {
		t.Fatalf("unavailable plane = (%v, %v), want (false, err)", ok, err)
	}

	// 2. Authoritative single-use consume state (tenant-bound, digest-bound, replay-resistant).
	var (
		mu          sync.Mutex
		consumedBy  string
		consumeCall int
	)
	consumeAutoApproval = func(ctx context.Context, in *client.ApprovalConsumeIn) (*client.ApprovalConsumeOut, error) {
		mu.Lock()
		defer mu.Unlock()
		consumeCall++
		org, ok := cloud.Tenant(ctx)
		if !ok || org != "carbon" {
			return nil, zip.ErrForbidden("approval_unknown: cross-org refused")
		}
		if in.Operation != "customer.message" || in.Digest != digest {
			return nil, zip.ErrConflict("approval_payload_hash_mismatch")
		}
		if consumedBy != "" {
			if in.IdempotencyKey == consumedBy {
				return &client.ApprovalConsumeOut{
					Status: "consumed", ReceiptID: "rcpt_1", ApprovalID: "appr_1",
					OrgID: org, Action: in.Operation, PayloadHash: digest, Signature: "sig_1",
				}, nil
			}
			return nil, zip.ErrConflict("approval_already_consumed")
		}
		consumedBy = in.IdempotencyKey
		return &client.ApprovalConsumeOut{
			Status: "consumed", ReceiptID: "rcpt_1", ApprovalID: "appr_1",
			OrgID: org, Action: in.Operation, PayloadHash: digest, Signature: "sig_1",
		}, nil
	}

	// Cross-org denied -> withheld.
	if ok, err := approveMessage(other, digest, "ord_1:confirmation"); ok || err != nil {
		t.Fatalf("cross-org = (%v, %v), want (false, nil)", ok, err)
	}
	// Forged digest denied -> withheld.
	if ok, err := approveMessage(carbon, "forged", "ord_1:confirmation"); ok || err != nil {
		t.Fatalf("forged digest = (%v, %v), want (false, nil)", ok, err)
	}
	// Valid approval -> consumed once and allowed.
	if ok, err := approveMessage(carbon, digest, "ord_1:confirmation"); !ok || err != nil {
		t.Fatalf("valid approval = (%v, %v), want (true, nil)", ok, err)
	}
	// Exact same key crash-retry -> idempotent true.
	if ok, err := approveMessage(carbon, digest, "ord_1:confirmation"); !ok || err != nil {
		t.Fatalf("same-key retry = (%v, %v), want (true, nil)", ok, err)
	}
	// Replay under a different order key -> 409 Conflict -> withheld.
	if ok, err := approveMessage(carbon, digest, "ord_2:confirmation"); ok || err != nil {
		t.Fatalf("replay with different key = (%v, %v), want (false, nil)", ok, err)
	}
	// A self-approval or machine decider (403) and an expired approval (403) are
	// refused by Auto and withheld here.
	for _, msg := range []string{"self_or_machine_approval_forbidden: requester cannot approve own action", "approval_expired: approval has expired", "approval_not_approved: approval is still pending"} {
		consumeAutoApproval = func(context.Context, *client.ApprovalConsumeIn) (*client.ApprovalConsumeOut, error) {
			return nil, zip.ErrForbidden(msg)
		}
		if ok, err := approveMessage(carbon, digest, "ord_4:confirmation"); ok || err != nil {
			t.Fatalf("%s = (%v, %v), want (false, nil)", msg, ok, err)
		}
	}
	// Unsigned receipt -> fail-closed.
	consumeAutoApproval = func(ctx context.Context, in *client.ApprovalConsumeIn) (*client.ApprovalConsumeOut, error) {
		return &client.ApprovalConsumeOut{Status: "consumed", OrgID: "carbon", Action: in.Operation, Signature: ""}, nil
	}
	if ok, err := approveMessage(carbon, digest, "ord_3:confirmation"); ok || err != nil {
		t.Fatalf("unsigned receipt = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestCheckoutHost_RegisterAndScheduleCheckoutReleaseOnEmbeddedTasks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := kit.Sockets(t)
	addr := filepath.Join(dir, "tasks.sock")
	eng, err := tasks.Embed(ctx, tasks.EmbedConfig{
		Address:   addr,
		Namespace: checkoutReleaseNS,
		DataDir:   dir,
	})
	if err != nil {
		t.Fatalf("tasks.Embed: %v", err)
	}
	t.Cleanup(func() { _ = eng.Stop(context.Background()) })

	var swept atomic.Int32
	prevWait, prevSweep := waitEmbeddedTasks, sweepCheckouts
	waitEmbeddedTasks = func(context.Context) *tasks.Embedded { return eng }
	sweepCheckouts = func(context.Context, time.Time) (int, error) {
		swept.Add(1)
		return 1, nil
	}
	t.Cleanup(func() {
		waitEmbeddedTasks = prevWait
		sweepCheckouts = prevSweep
	})

	host := &checkoutReleaseHost{lg: luxlog.New("test")}
	if err := host.attach(ctx, eng); err != nil {
		t.Fatalf("checkoutReleaseHost.attach: %v", err)
	}
	t.Cleanup(host.stop)

	// Scheduling a second time on the same engine is idempotent (one recurring workflow).
	cli, err := tasksclient.Dial(tasksclient.Options{
		Address:   eng.Address(),
		Namespace: checkoutReleaseNS,
		Identity:  "commerce-test",
	})
	if err != nil {
		t.Fatalf("tasksclient.Dial: %v", err)
	}
	t.Cleanup(cli.Close)

	if err := billingworkflows.ScheduleCheckoutRelease(ctx, cli); err != nil {
		t.Fatalf("idempotent ScheduleCheckoutRelease: %v", err)
	}

	// Execute one immediate run of CheckoutReleaseWorkflow against the registered
	// host worker to prove RegisterCheckoutRelease wired both workflow & activity.
	run, err := cli.ExecuteWorkflow(ctx, tasksclient.StartWorkflowOptions{
		ID:        "commerce:checkout:release:verify-once",
		TaskQueue: billingworkflows.TaskQueue,
	}, billingworkflows.CheckoutReleaseWorkflow)
	if err != nil {
		t.Fatalf("ExecuteWorkflow(CheckoutReleaseWorkflow): %v", err)
	}
	if err := run.Get(ctx, nil); err != nil {
		t.Fatalf("CheckoutReleaseWorkflow failed: %v", err)
	}
	if swept.Load() < 1 {
		t.Fatalf("swept = %d, want >= 1", swept.Load())
	}
}

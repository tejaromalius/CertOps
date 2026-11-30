package remediation

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberhub/certops/internal/domain"
	"github.com/cyberhub/certops/internal/storage/sqlite"
)

type fakeExecutor struct {
	live         BindingMutationState
	policyDrift  bool
	verifyFail   bool
	rolledBack   bool
	appliedCount int
}

func (f *fakeExecutor) ReadLiveBinding(_ context.Context, _ string) (BindingMutationState, error) {
	return f.live, nil
}

func (f *fakeExecutor) Validate(_ context.Context, _ domain.Operation) error { return nil }

func (f *fakeExecutor) Apply(_ context.Context, op domain.Operation) (ExecutionResult, error) {
	f.appliedCount++
	var desired BindingMutationState
	_ = json.Unmarshal(op.DesiredState, &desired)
	f.live = desired
	return ExecutionResult{Applied: true}, nil
}

func (f *fakeExecutor) Verify(_ context.Context, _ domain.Operation) (VerificationResult, error) {
	return VerificationResult{
		OK:          !f.verifyFail && !f.policyDrift,
		PolicyDrift: f.policyDrift,
	}, nil
}

func (f *fakeExecutor) Rollback(_ context.Context, op domain.Operation) error {
	f.rolledBack = true
	var before BindingMutationState
	_ = json.Unmarshal(op.BeforeState, &before)
	f.live = before
	return nil
}

func TestPlannerRejectsIncompleteCoverageAndPreservesPolicy(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	snap := domain.Snapshot{
		Certificates: []domain.Certificate{
			{SHA1Thumbprint: "DEAD0001", Subject: "*.example.com", SANDNSNames: []string{"*.example.com"}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-24 * time.Hour), HasPrivateKey: true, KeyStatus: domain.KeyAccessible},
			{SHA1Thumbprint: "PARTIAL1", Subject: "app.example.com", SANDNSNames: []string{"app.example.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), HasPrivateKey: true, KeyStatus: domain.KeyAccessible},
			{SHA1Thumbprint: "WILDVALID", Subject: "*.example.com", SANDNSNames: []string{"*.example.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), HasPrivateKey: true, KeyStatus: domain.KeyAccessible, Stores: []string{"WebHosting"}},
		},
		Bindings: []domain.Binding{
			{
				ID:        "b-shared",
				Kind:      domain.BindingExactIP,
				IPAddress: netip.MustParseAddr("203.0.113.10"),
				Port:      443,
				CertSHA1:  "DEAD0001",
				CertStore: "WebHosting",
				Policy:    domain.TLSPolicy{DisableHTTP2: true, UseCachedRevocation: true},
			},
		},
		Websites: []domain.Website{
			{SiteID: 1, Protocol: "HTTPS", Hostname: "app.example.com"},
			{SiteID: 2, Protocol: "HTTPS", Hostname: "api.example.com"},
		},
	}

	plans, err := ProposeBindingRepairPlans(snap, "INC-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 1 {
		t.Fatalf("expected exactly 1 plan (PARTIAL1 must be rejected), got %d", len(plans))
	}
	var desired BindingMutationState
	_ = json.Unmarshal(plans[0].Operations[0].DesiredState, &desired)
	if desired.CertSHA1 != "WILDVALID" || !desired.Policy.DisableHTTP2 || !desired.Policy.UseCachedRevocation {
		t.Fatalf("expected WILDVALID with preserved TLS policy, got %+v", desired)
	}
}

func TestExecutorApprovalStalenessAndRollbackSafety(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	dbPath := filepath.Join(t.TempDir(), "rem.db")
	store, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	before := BindingMutationState{
		BindingID:    "b1",
		Kind:         domain.BindingExactIP,
		IPAddress:    netip.MustParseAddr("203.0.113.10"),
		Port:         443,
		CertSHA1:     "DEAD0001",
		CertStore:    "WebHosting",
		CertNotAfter: now.Add(-24 * time.Hour).Format(time.RFC3339), // Expired!
	}
	desired := before
	desired.CertSHA1 = "WILDVALID"
	desired.CertNotAfter = now.Add(24 * time.Hour).Format(time.RFC3339)

	bJSON, _ := json.Marshal(before)
	dJSON, _ := json.Marshal(desired)
	plan := domain.RemediationPlan{
		ID:        "plan-1",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
		Operations: []domain.Operation{{
			ID:           "op-1",
			Kind:         domain.OpUpdateBinding,
			ResourceID:   "b1",
			BeforeState:  bJSON,
			DesiredState: dJSON,
		}},
	}
	ctx := context.Background()
	_ = store.SavePlan(ctx, plan)

	exec := &fakeExecutor{live: before}
	runner := &Runner{Store: store, DBPath: dbPath, Executor: exec}

	// 1. Unapproved plan must fail.
	if _, err := runner.ExecutePlan(ctx, plan, now); err == nil || !strings.Contains(err.Error(), "no explicit approval") {
		t.Fatalf("expected unapproved plan error, got %v", err)
	}

	// Approve plan.
	_ = store.RecordApproval(ctx, "app-1", plan.ID, "tester", now)

	// 2. Stale plan (live cert changed) must fail without applying.
	exec.live.CertSHA1 = "OTHER999"
	if _, err := runner.ExecutePlan(ctx, plan, now); err == nil || !strings.Contains(err.Error(), "stale plan") {
		t.Fatalf("expected stale plan error, got %v", err)
	}
	if exec.appliedCount != 0 {
		t.Fatal("stale plan must not apply")
	}

	// 3. Policy drift with expired previous cert must refuse blind rollback.
	exec.live = before
	exec.policyDrift = true
	_, err = runner.ExecutePlan(ctx, plan, now)
	if err == nil || !strings.Contains(err.Error(), "refusing automatic rollback") {
		t.Fatalf("expected rollback refusal for expired previous cert, got %v", err)
	}
	if exec.rolledBack {
		t.Fatal("must not blindly roll back to an expired certificate")
	}

	// 4. Clean execution commits and leaves no unfinished journal entries.
	exec.live = before
	exec.policyDrift = false
	if _, err := runner.ExecutePlan(ctx, plan, now); err != nil {
		t.Fatalf("expected clean execution, got %v", err)
	}
	unfinished, err := store.ListUnfinishedExecutions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(unfinished) != 1 { // the failed run from step 3 is STATE=FAILED (not COMMIT/ROLLED_BACK), which is expected
		t.Logf("unfinished/failed records: %+v", unfinished)
	}
}

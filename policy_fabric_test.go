package rules

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/rules/pkg/storage"
)

const fabricTestSource = `
decision_table "authorize_transfer" {
  default deny
  row "default-deny" { when { request.amount >= 0 } then { outcome { decision deny } } }
}

policy_fabric "payments" {
  invariant "sanctions_block" {
    when { evidence.sanctions.match == true }
    require "action == deny"
    reason "sanctions match"
  }
  cell "transfer_guard" {
    scope { decision "authorize_transfer" route "payments_authorize" }
    evidence "account_velocity" { from "state.transfers_1h" reliability 0.9 freshness "5m" }
    evidence "device_trust" { from "context.device" reliability 0.7 freshness "1m" }
    evidence "sanctions" { from "context.sanctions" reliability 1 freshness "5m" }
    control "review_large_risky_transfer" {
      condition { evidence.account_velocity.value >= 10 && evidence.device_trust.trusted == false }
      require "action step_up"
      obligation "record_reason"
      reason "transfer_velocity_and_device_risk"
    }
    adaptation {
      mode "automatic"
      feedback "outcome.label"
      objective "minimize_fraud_loss"
      editable ["evidence_thresholds", "condition_structure", "control_priority"]
      preserve ["sanctions_block"]
      evaluate "shadow"
      promote "automatic"
      rollback_on ["invariant_violation", "error_budget_exceeded"]
    }
  }
}
`

func TestPolicyFabricParseAndEvaluate(t *testing.T) {
	program, err := compileSource(fabricTestSource, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	fabrics, diagnostics := PolicyFabrics(program)
	if hasErrorDiagnostics(diagnostics) {
		t.Fatalf("fabric diagnostics: %+v", diagnostics)
	}
	if len(fabrics) != 1 || len(fabrics[0].Cells) != 1 {
		t.Fatalf("unexpected fabrics: %+v", fabrics)
	}
	cell := fabrics[0].Cells[0]
	if cell.Decision != "authorize_transfer" || cell.Route != "payments_authorize" {
		t.Fatalf("scope not parsed: %+v", cell)
	}
	if len(cell.Evidence) != 3 || len(cell.Controls) != 1 || cell.Adaptation == nil {
		t.Fatalf("policy cell incomplete: %+v", cell)
	}
	ir := CompilePolicyIR(program)
	if len(ir.Fabrics) != 1 || len(ir.Dependencies) == 0 {
		t.Fatalf("fabric was not integrated into semantic IR: %+v", ir)
	}
	result, err := evalPolicyCell(fabrics[0], cell, map[string]any{
		"state":   map[string]any{"transfers_1h": 12.0},
		"context": map[string]any{"device": map[string]any{"trusted": false}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Action != "step_up" || !result.Matched {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestPolicyFabricPublishAndAudit(t *testing.T) {
	store := storage.NewMemoryStore()
	service := NewService(store, Config{})
	if _, err := service.PublishVersion(context.Background(), PublishRequest{Name: "fabric-test", Version: "1", Source: fabricTestSource}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(context.Background(), "fabric-test", "1", "development"); err != nil {
		t.Fatal(err)
	}
	result, err := service.EvaluatePolicyFabric(context.Background(), "fabric-test", "payments", PolicyFabricEvaluateRequest{Decision: "authorize_transfer", RouteID: "payments_authorize", Input: map[string]any{
		"state":   map[string]any{"transfers_1h": 12.0},
		"context": map[string]any{"device": map[string]any{"trusted": false}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Action != "step_up" || result.Audit.ID == "" {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestPolicyFabricOutcomeIdempotencyAndTenantIsolation(t *testing.T) {
	store := storage.NewMemoryStore()
	service := NewService(store, Config{})
	ctx := ContextWithTenant(context.Background(), "tenant-a")
	if _, err := service.Publish(ctx, PublishRequest{Name: "tenant-fabric", Version: "1", Source: fabricTestSource}); err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"state": map[string]any{"transfers_1h": 12.0}, "context": map[string]any{"device": map[string]any{"trusted": false}}}
	result, err := service.EvaluatePolicyFabric(ctx, "tenant-fabric", "payments", PolicyFabricEvaluateRequest{TenantID: "tenant-a", Decision: "authorize_transfer", RouteID: "payments_authorize", Input: input})
	if err != nil {
		t.Fatal(err)
	}
	feedback := PolicyOutcomeRequest{TenantID: "tenant-a", Definition: "tenant-fabric", Fabric: "payments", EvaluationID: result.Audit.ID, Input: input, Label: "fraud", ActualAction: "step_up"}
	if err := service.RecordPolicyOutcome(ctx, feedback); err != nil {
		t.Fatal(err)
	}
	if err := service.RecordPolicyOutcome(ctx, feedback); err != nil {
		t.Fatalf("idempotent retry failed: %v", err)
	}
	otherTenant, err := store.ListReportsQuery(ContextWithTenant(context.Background(), "tenant-b"), storage.ListOptions{Kind: policyOutcomeReportKind, Definition: "tenant-fabric"})
	if err != nil || len(otherTenant) != 0 {
		t.Fatalf("outcome crossed tenant boundary: records=%d err=%v", len(otherTenant), err)
	}
	feedback.Input = map[string]any{"changed": true}
	if err := service.RecordPolicyOutcome(ctx, feedback); err == nil {
		t.Fatal("conflicting retry for existing evaluation was accepted")
	}
}

func TestPolicyFabricLearnsFromOutcomesAndPromotes(t *testing.T) {
	service := NewService(storage.NewMemoryStore(), Config{})
	if _, err := service.PublishVersion(context.Background(), PublishRequest{Name: "adaptive-test", Version: "1", Source: fabricTestSource}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(context.Background(), "adaptive-test", "1", "development"); err != nil {
		t.Fatal(err)
	}
	for i, velocity := range []float64{8, 9} {
		result, err := service.EvaluatePolicyFabric(context.Background(), "adaptive-test", "payments", PolicyFabricEvaluateRequest{Decision: "authorize_transfer", RouteID: "payments_authorize", Input: map[string]any{
			"state":   map[string]any{"transfers_1h": velocity},
			"context": map[string]any{"device": map[string]any{"trusted": false}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.RecordPolicyOutcome(context.Background(), PolicyOutcomeRequest{Definition: "adaptive-test", Fabric: "payments", EvaluationID: result.Audit.ID, Input: map[string]any{
			"state":   map[string]any{"transfers_1h": velocity},
			"context": map[string]any{"device": map[string]any{"trusted": false}},
		}, Label: "fraud", ActualAction: "step_up", Cost: float64(i + 1)}); err != nil {
			t.Fatal(err)
		}
	}
	adapted, err := service.AdaptPolicyFabric(context.Background(), "adaptive-test", "payments", 2)
	if err != nil {
		t.Fatal(err)
	}
	if !adapted.Promoted || adapted.AfterLoss >= adapted.BeforeLoss {
		t.Fatalf("candidate was not beneficially promoted: %+v", adapted)
	}
	active, err := service.activeFabricRevision(context.Background(), "adaptive-test", "payments")
	if err != nil || active == nil || active.ID != adapted.Revision {
		t.Fatalf("active revision not persisted: %+v, %v", active, err)
	}
	rolledBack, err := service.RollbackPolicyFabric(context.Background(), "adaptive-test", "payments", "error_budget_exceeded")
	if err != nil {
		t.Fatal(err)
	}
	if !rolledBack.Rollback || !rolledBack.Promoted {
		t.Fatalf("rollback was not activated: %+v", rolledBack)
	}
}

func TestPolicyFabricAutomaticallySchedulesAdaptation(t *testing.T) {
	service := NewService(storage.NewMemoryStore(), Config{PolicyFabricMinExamples: 2})
	if _, err := service.Publish(context.Background(), PublishRequest{Name: "auto-adaptive-test", Version: "1", Source: fabricTestSource}); err != nil {
		t.Fatal(err)
	}
	for _, velocity := range []float64{8, 9} {
		input := map[string]any{"state": map[string]any{"transfers_1h": velocity}, "context": map[string]any{"device": map[string]any{"trusted": false}}}
		result, err := service.EvaluatePolicyFabric(context.Background(), "auto-adaptive-test", "payments", PolicyFabricEvaluateRequest{Decision: "authorize_transfer", RouteID: "payments_authorize", Input: input})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.RecordPolicyOutcome(context.Background(), PolicyOutcomeRequest{Definition: "auto-adaptive-test", Fabric: "payments", EvaluationID: result.Audit.ID, Input: input, Label: "fraud", ActualAction: "step_up"}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		active, err := service.activeFabricRevision(context.Background(), "auto-adaptive-test", "payments")
		if err != nil {
			t.Fatal(err)
		}
		if active != nil && active.Status == "promoted" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("outcome feedback did not produce an asynchronously promoted revision")
}

func TestPolicyFabricAutomaticallyRollsBackRegression(t *testing.T) {
	service := NewService(storage.NewMemoryStore(), Config{PolicyFabricMinExamples: 2})
	source := strings.Replace(fabricTestSource, "[\"evidence_thresholds\", \"condition_structure\", \"control_priority\"]", "[\"evidence_thresholds\"]", 1)
	if _, err := service.Publish(context.Background(), PublishRequest{Name: "auto-rollback-test", Version: "1", Source: source}); err != nil {
		t.Fatal(err)
	}
	recordOutcome := func(velocity float64, action string, cost float64) error {
		input := map[string]any{"state": map[string]any{"transfers_1h": velocity}, "context": map[string]any{"device": map[string]any{"trusted": false}}}
		result, err := service.EvaluatePolicyFabric(context.Background(), "auto-rollback-test", "payments", PolicyFabricEvaluateRequest{Decision: "authorize_transfer", RouteID: "payments_authorize", Input: input})
		if err != nil {
			return err
		}
		return service.RecordPolicyOutcome(context.Background(), PolicyOutcomeRequest{Definition: "auto-rollback-test", Fabric: "payments", EvaluationID: result.Audit.ID, Input: input, Label: "observed", ActualAction: action, Cost: cost})
	}
	if err := recordOutcome(8, "step_up", 1); err != nil {
		t.Fatal(err)
	}
	if err := recordOutcome(9, "step_up", 1); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		active, err := service.ActivePolicyFabricRevision(context.Background(), "auto-rollback-test", "payments")
		if err != nil {
			t.Fatal(err)
		}
		if active != nil && active.Status == "promoted" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	active, err := service.ActivePolicyFabricRevision(context.Background(), "auto-rollback-test", "payments")
	if err != nil || active == nil || active.Status != "promoted" {
		t.Fatalf("initial promotion missing: %+v err=%v", active, err)
	}
	if err := recordOutcome(9, "none", 10); err != nil {
		t.Fatal(err)
	}
	if err := recordOutcome(9, "none", 10); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		active, err = service.ActivePolicyFabricRevision(context.Background(), "auto-rollback-test", "payments")
		if err != nil {
			t.Fatal(err)
		}
		if active != nil && active.Status == "rollback" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("regressed revision was not rolled back: %+v", active)
}

func TestPolicyFabricRevisionSurvivesFileStoreRestart(t *testing.T) {
	root := t.TempDir()
	store, err := storage.NewFileStore(root)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(store, Config{})
	if _, err := service.Publish(context.Background(), PublishRequest{Name: "durable-adaptive-test", Version: "1", Source: fabricTestSource}); err != nil {
		t.Fatal(err)
	}
	for _, velocity := range []float64{8, 9} {
		input := map[string]any{"state": map[string]any{"transfers_1h": velocity}, "context": map[string]any{"device": map[string]any{"trusted": false}}}
		result, evalErr := service.EvaluatePolicyFabric(context.Background(), "durable-adaptive-test", "payments", PolicyFabricEvaluateRequest{Decision: "authorize_transfer", RouteID: "payments_authorize", Input: input})
		if evalErr != nil {
			t.Fatal(evalErr)
		}
		if recordErr := service.RecordPolicyOutcome(context.Background(), PolicyOutcomeRequest{Definition: "durable-adaptive-test", Fabric: "payments", EvaluationID: result.Audit.ID, Input: input, Label: "fraud", ActualAction: "step_up"}); recordErr != nil {
			t.Fatal(recordErr)
		}
	}
	if _, err := service.AdaptPolicyFabric(context.Background(), "durable-adaptive-test", "payments", 2); err != nil {
		t.Fatal(err)
	}
	reopened, err := storage.NewFileStore(root)
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewService(reopened, Config{})
	active, err := restarted.activeFabricRevision(context.Background(), "durable-adaptive-test", "payments")
	if err != nil || active == nil || active.Status != "promoted" || active.AuditID == "" {
		t.Fatalf("revision lineage was not durable: %+v, %v", active, err)
	}
	history, err := restarted.PolicyFabricHistory(context.Background(), "durable-adaptive-test", "payments", 100)
	if err != nil || len(history) < 4 {
		t.Fatalf("history was not durable: records=%d err=%v", len(history), err)
	}
}

func TestPolicyFabricComposesControlsAndEnforcesInvariant(t *testing.T) {
	fabric := PolicyFabric{ID: "composed", Invariants: []FabricInvariant{{ID: "hard_deny", When: "evidence.blocked.value == true", Require: "action == deny", Reason: "hard constraint"}}}
	cells := []PolicyCell{
		{ID: "risk", Controls: []PolicyControl{{ID: "step_up", Condition: "evidence.risk.value == true", Action: "step_up", Obligations: []string{"record_reason", "notify"}, Priority: 20}}},
		{ID: "review", Controls: []PolicyControl{{ID: "audit", Condition: "evidence.risk.value == true", Action: "review", Obligations: []string{"notify", "open_case"}, Priority: 10}}},
		{ID: "compliance", Evidence: []EvidenceSpec{{ID: "blocked", From: "context.blocked"}}},
	}
	// Both controls intentionally share evidence from another cell to test fabric-wide composition.
	cells[0].Evidence = []EvidenceSpec{{ID: "risk", From: "context.risky"}}
	cells[1].Evidence = []EvidenceSpec{{ID: "risk", From: "context.risky"}}
	result, err := evaluateFabricCells(fabric, cells, map[string]any{"context": map[string]any{"risky": true, "blocked": true}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if result.Action != "deny" || result.Control != "hard_deny" {
		t.Fatalf("invariant did not override controls: %+v", result)
	}
	if len(result.Obligations) != 3 || result.Obligations[0] != "record_reason" || result.Obligations[1] != "notify" || result.Obligations[2] != "open_case" {
		t.Fatalf("matched obligations were not composed: %+v", result.Obligations)
	}
}

func TestPolicyFabricValidationRejectsUnknownEvidence(t *testing.T) {
	source := strings.Replace(fabricTestSource, "evidence.device_trust.trusted", "evidence.unknown_device.trusted", 1)
	program, err := compileSource(source, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, diagnostics := PolicyFabrics(program)
	if !hasErrorDiagnostics(diagnostics) {
		t.Fatal("expected unknown evidence reference to fail validation")
	}
}

func TestPolicyFabricRejectsStaleEvidenceAtEvaluation(t *testing.T) {
	service := NewService(storage.NewMemoryStore(), Config{})
	if _, err := service.Publish(context.Background(), PublishRequest{Name: "stale-evidence-test", Version: "1", Source: fabricTestSource}); err != nil {
		t.Fatal(err)
	}
	input := map[string]any{
		"state":   map[string]any{"transfers_1h": 12.0},
		"context": map[string]any{"device": map[string]any{"value": map[string]any{"trusted": false}, "observed_at": time.Now().Add(-2 * time.Minute).UTC().Format(time.RFC3339Nano)}},
	}
	result, err := service.EvaluatePolicyFabric(context.Background(), "stale-evidence-test", "payments", PolicyFabricEvaluateRequest{Decision: "authorize_transfer", RouteID: "payments_authorize", Input: input})
	if err != nil {
		t.Fatal(err)
	}
	if result.Action != "" || len(result.Evidence) < 2 || result.Evidence[1].Fresh {
		t.Fatalf("stale evidence was accepted: %+v", result)
	}
}

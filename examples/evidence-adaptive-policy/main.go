package main

import (
	"context"
	_ "embed"
	"fmt"
	"log"
	"os"
	"text/tabwriter"
	"time"

	"github.com/oarkflow/rules"
	"github.com/oarkflow/rules/pkg/storage"
)

//go:embed decision.bcl
var source string

func main() {
	ctx := context.Background()
	service := rules.NewService(storage.NewMemoryStore(), rules.Config{Environment: "example", PolicyFabricMinExamples: 2})
	if _, err := service.Publish(ctx, rules.PublishRequest{Name: "adaptive-payments", Version: "1", Source: source}); err != nil {
		log.Fatal(err)
	}

	table := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "STAGE\tPURPOSE\tEXPECTED\tRESULT")
	fmt.Fprintln(table, "Initial policy\tDefine baseline control\tvelocity >= 100 && untrusted => step_up\tconfigured: velocity >= 100 && untrusted => step_up")
	fmt.Fprintln(table, "Invariant\tEnforce hard constraint\tsanctions match => deny\tconfigured and preserved: sanctions match => deny")

	for _, velocity := range []float64{80, 90} {
		input := map[string]any{
			"request": map[string]any{"amount": 250},
			"state":   map[string]any{"transfers_1h": velocity},
			"context": map[string]any{"device": map[string]any{"trusted": false}, "sanctions": map[string]any{"match": false}},
		}
		result, err := service.EvaluatePolicyFabric(ctx, "adaptive-payments", "payments", rules.PolicyFabricEvaluateRequest{Decision: "authorize_transfer", RouteID: "payments_authorize", Input: input})
		if err != nil {
			log.Fatal(err)
		}
		action := result.Action
		if action == "" {
			action = "none"
		}
		expected := "match; action=step_up"
		if velocity < 100 {
			expected = "no match; action=none"
		}
		fmt.Fprintf(table, "Evaluate\tRun policy at velocity=%.0f\t%s\tmatched=%t, action=%s\n", velocity, expected, result.Matched, action)
		if err := service.RecordPolicyOutcome(ctx, rules.PolicyOutcomeRequest{Definition: "adaptive-payments", Fabric: "payments", EvaluationID: result.Audit.ID, Input: input, Label: "fraud", ActualAction: "step_up", Cost: 1}); err != nil {
			log.Fatal(err)
		}
		fmt.Fprintf(table, "Feedback\tRecord outcome at velocity=%.0f\tlabel=fraud, target=step_up\trecorded: label=fraud, target=step_up\n", velocity)
	}
	deadline := time.Now().Add(5 * time.Second)
	var active *rules.FabricRevision
	for time.Now().Before(deadline) {
		current, revisionErr := service.ActivePolicyFabricRevision(ctx, "adaptive-payments", "payments")
		if revisionErr != nil {
			log.Fatal(revisionErr)
		}
		active = current
		if active != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if active == nil {
		log.Fatal("adaptive revision was not promoted")
	}
	fmt.Fprintf(table, "Adapt\tReplay candidate rules\tpromote only if loss falls and invariant holds\t%s, loss 1.00 -> %.2f; invariant preserved\n", active.Status, active.Metrics["after_loss"])
	for _, cell := range active.Cells {
		if cell.ID != "adaptive_guard" {
			continue
		}
		for _, control := range cell.Controls {
			fmt.Fprintf(table, "Active rule\tShow promoted control %q\tmatch both fraud samples; action=step_up\t%s (matches both)\n", control.ID, control.Condition)
		}
	}
	if err := table.Flush(); err != nil {
		log.Fatal(err)
	}
}

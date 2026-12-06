package rules

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/bcl"
	"github.com/oarkflow/rules/pkg/audit"
	"github.com/oarkflow/rules/pkg/storage"
)

const (
	policyFabricReportKind  = "policy_fabric"
	policyOutcomeReportKind = "policy_outcome"
	policyCandidateKind     = "policy_fabric_candidate"
	policyRevisionKind      = "policy_fabric_revision"
	policyAdaptJobKind      = "policy_fabric_adaptation_job"
)

var fabricFactRef = regexp.MustCompile(`\b(?:evidence|request|response|principal|route|tenant|resource|risk|state|context|session)(?:\.[A-Za-z_][A-Za-z0-9_]*)+`)
var fabricThreshold = regexp.MustCompile(`(evidence\.[A-Za-z_][A-Za-z0-9_.]*)\s*(>=|<=|>|<)\s*(-?[0-9]+(?:\.[0-9]+)?)`)

type PolicyFabric struct {
	ID         string            `json:"id"`
	Invariants []FabricInvariant `json:"invariants,omitempty"`
	Cells      []PolicyCell      `json:"cells,omitempty"`
	Span       bcl.Span          `json:"span,omitempty"`
}

type FabricInvariant struct {
	ID      string   `json:"id"`
	When    string   `json:"when,omitempty"`
	Require string   `json:"require,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Span    bcl.Span `json:"span,omitempty"`
}

type PolicyCell struct {
	ID         string          `json:"id"`
	Decision   string          `json:"decision,omitempty"`
	Route      string          `json:"route,omitempty"`
	Evidence   []EvidenceSpec  `json:"evidence,omitempty"`
	Controls   []PolicyControl `json:"controls,omitempty"`
	Adaptation *AdaptationSpec `json:"adaptation,omitempty"`
	Span       bcl.Span        `json:"span,omitempty"`
}

type EvidenceSpec struct {
	ID          string        `json:"id"`
	From        string        `json:"from"`
	Reliability float64       `json:"reliability,omitempty"`
	Freshness   time.Duration `json:"freshness,omitempty"`
	Span        bcl.Span      `json:"span,omitempty"`
}

type PolicyControl struct {
	ID          string   `json:"id"`
	Condition   string   `json:"condition,omitempty"`
	Action      string   `json:"action,omitempty"`
	Obligations []string `json:"obligations,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	Priority    int64    `json:"priority,omitempty"`
	Span        bcl.Span `json:"span,omitempty"`
}

type AdaptationSpec struct {
	Mode      string   `json:"mode,omitempty"`
	Feedback  string   `json:"feedback,omitempty"`
	Objective string   `json:"objective,omitempty"`
	Editable  []string `json:"editable,omitempty"`
	Preserve  []string `json:"preserve,omitempty"`
	Evaluate  string   `json:"evaluate,omitempty"`
	Promote   string   `json:"promote,omitempty"`
	Rollback  []string `json:"rollback_on,omitempty"`
}

type FabricEvidence struct {
	ID          string    `json:"id"`
	Source      string    `json:"source"`
	Value       any       `json:"value,omitempty"`
	Reliability float64   `json:"reliability,omitempty"`
	ObservedAt  time.Time `json:"observed_at,omitempty"`
	Fresh       bool      `json:"fresh"`
}

type PolicyFabricResult struct {
	Fabric      string           `json:"fabric"`
	Cell        string           `json:"cell"`
	Decision    string           `json:"decision,omitempty"`
	Action      string           `json:"action,omitempty"`
	Reason      string           `json:"reason,omitempty"`
	Control     string           `json:"control,omitempty"`
	Obligations []string         `json:"obligations,omitempty"`
	Evidence    []FabricEvidence `json:"evidence,omitempty"`
	Revision    string           `json:"revision,omitempty"`
	Matched     bool             `json:"matched"`
	Audit       audit.Envelope   `json:"audit,omitempty"`
}

type PolicyFabricEvaluateRequest struct {
	TenantID string         `json:"tenant_id,omitempty"`
	Decision string         `json:"decision,omitempty"`
	RouteID  string         `json:"route_id,omitempty"`
	Input    map[string]any `json:"input,omitempty"`
}

type PolicyOutcomeRequest struct {
	TenantID     string         `json:"tenant_id,omitempty"`
	Definition   string         `json:"definition"`
	Fabric       string         `json:"fabric"`
	EvaluationID string         `json:"evaluation_id"`
	Input        map[string]any `json:"input,omitempty"`
	Label        string         `json:"label"`
	ActualAction string         `json:"actual_action"`
	Cost         float64        `json:"cost,omitempty"`
}

type AdaptationResult struct {
	Definition   string         `json:"definition"`
	Fabric       string         `json:"fabric"`
	CandidateID  string         `json:"candidate_id,omitempty"`
	Revision     string         `json:"revision,omitempty"`
	Promoted     bool           `json:"promoted"`
	Rollback     bool           `json:"rollback,omitempty"`
	BeforeLoss   float64        `json:"before_loss,omitempty"`
	AfterLoss    float64        `json:"after_loss,omitempty"`
	ChangedCells []string       `json:"changed_cells,omitempty"`
	Audit        audit.Envelope `json:"audit,omitempty"`
}

type PolicyOutcomeRecord struct {
	ID           string         `json:"id"`
	TenantID     string         `json:"tenant_id,omitempty"`
	Definition   string         `json:"definition"`
	Environment  string         `json:"environment"`
	Fabric       string         `json:"fabric"`
	EvaluationID string         `json:"evaluation_id"`
	Input        map[string]any `json:"input,omitempty"`
	Label        string         `json:"label"`
	ActualAction string         `json:"actual_action"`
	Cost         float64        `json:"cost,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	AuditID      string         `json:"audit_id,omitempty"`
}

type FabricRevision struct {
	ID          string         `json:"id"`
	Definition  string         `json:"definition"`
	Environment string         `json:"environment"`
	Fabric      string         `json:"fabric"`
	Parent      string         `json:"parent,omitempty"`
	Cells       []PolicyCell   `json:"cells"`
	CandidateID string         `json:"candidate_id"`
	CreatedAt   time.Time      `json:"created_at"`
	Metrics     map[string]any `json:"metrics,omitempty"`
	Status      string         `json:"status,omitempty"`
	AuditID     string         `json:"audit_id,omitempty"`
}

type PolicyAdaptationJob struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id,omitempty"`
	Definition  string    `json:"definition"`
	Environment string    `json:"environment"`
	Fabric      string    `json:"fabric"`
	OutcomeID   string    `json:"outcome_id"`
	Status      string    `json:"status"`
	Error       string    `json:"error,omitempty"`
	Revision    string    `json:"revision,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// PolicyFabrics compiles the BCL-native policy_fabric blocks from a program.
func PolicyFabrics(program *bcl.DecisionProgram) ([]PolicyFabric, []bcl.Diagnostic) {
	if program == nil || program.Normalized == nil {
		return nil, nil
	}
	var blocks []map[string]any
	collectBlocks(program.Normalized.Blocks, "policy_fabric", &blocks)
	if len(blocks) == 0 {
		collectBlocks(program.Normalized.Body, "policy_fabric", &blocks)
	}
	if len(blocks) == 0 {
		return nil, nil
	}
	out := make([]PolicyFabric, 0, len(blocks))
	var diags []bcl.Diagnostic
	_, catalogActions, actionDiags := actionCatalogs(program)
	diags = append(diags, actionDiags...)
	seen := map[string]bool{}
	for _, block := range blocks {
		fabric := PolicyFabric{ID: strings.TrimSpace(stringAny(block["id"]))}
		if fabric.ID == "" {
			diags = append(diags, fabricError("policy_fabric is missing id"))
			continue
		}
		if seen[fabric.ID] {
			diags = append(diags, fabricError(fmt.Sprintf("duplicate policy_fabric %q", fabric.ID)))
			continue
		}
		seen[fabric.ID] = true
		for _, invBlock := range nestedChildBlocks(block["body"], "invariant") {
			body := bodyMap(invBlock["body"])
			inv := FabricInvariant{ID: stringAny(invBlock["id"]), When: workflowConditionExpression(body["when"]), Require: workflowExpression(body["require"]), Reason: stringAny(body["reason"])}
			fabric.Invariants = append(fabric.Invariants, inv)
		}
		for _, cellBlock := range nestedChildBlocks(block["body"], "cell") {
			cell := parsePolicyCell(cellBlock)
			fabric.Cells = append(fabric.Cells, cell)
		}
		if len(fabric.Cells) == 0 {
			diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q must declare at least one cell", fabric.ID)))
		}
		cellIDs := map[string]bool{}
		for _, cell := range fabric.Cells {
			if cell.ID == "" || cellIDs[cell.ID] {
				diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q has missing or duplicate cell id %q", fabric.ID, cell.ID)))
			}
			cellIDs[cell.ID] = true
			if cell.Decision != "" {
				if _, ok := program.Decisions[cell.Decision]; !ok {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q references unknown decision %q", fabric.ID, cell.ID, cell.Decision)))
				}
			}
			evidenceIDs := map[string]bool{}
			for _, evidence := range cell.Evidence {
				if evidence.ID == "" || evidence.From == "" || evidenceIDs[evidence.ID] {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q has invalid evidence %q", fabric.ID, cell.ID, evidence.ID)))
				}
				evidenceIDs[evidence.ID] = true
				if !knownFactRoot(evidence.From) {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q evidence %q references unsupported fact %q", fabric.ID, cell.ID, evidence.ID, evidence.From)))
				}
				if evidence.Reliability < 0 || evidence.Reliability > 1 {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q evidence %q reliability must be between 0 and 1", fabric.ID, cell.ID, evidence.ID)))
				}
			}
			controlIDs := map[string]bool{}
			for _, control := range cell.Controls {
				if control.ID == "" || controlIDs[control.ID] || control.Condition == "" || control.Action == "" {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q has invalid control %q", fabric.ID, cell.ID, control.ID)))
				}
				controlIDs[control.ID] = true
				if len(catalogActions) > 0 {
					if _, ok := catalogActions[control.Action]; !ok {
						diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q control %q emits undeclared action %q", fabric.ID, control.ID, control.Action)))
					}
				}
				for _, ref := range fabricFactRef.FindAllString(control.Condition, -1) {
					if strings.HasPrefix(ref, "evidence.") {
						name := strings.Split(strings.TrimPrefix(ref, "evidence."), ".")[0]
						if !evidenceIDs[name] {
							diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q control %q references undeclared evidence %q", fabric.ID, control.ID, name)))
						}
					} else if !knownFactRoot(ref) {
						diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q control %q references unsupported fact %q", fabric.ID, control.ID, ref)))
					}
				}
			}
			for i := range cell.Controls {
				for j := i + 1; j < len(cell.Controls); j++ {
					a, b := cell.Controls[i], cell.Controls[j]
					if strings.TrimSpace(a.Condition) == strings.TrimSpace(b.Condition) && a.Action != b.Action {
						diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q has conflicting controls %q and %q", fabric.ID, cell.ID, a.ID, b.ID)))
					}
				}
			}
			if cell.Adaptation != nil {
				a := cell.Adaptation
				if a.Mode != "automatic" || a.Feedback == "" || a.Objective == "" || len(a.Preserve) == 0 {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q adaptation requires mode automatic, feedback, objective, and preserve invariants", fabric.ID, cell.ID)))
				}
				if a.Objective != "minimize_fraud_loss" && a.Objective != "minimize_action_mismatch" {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q uses unsupported adaptation objective %q", fabric.ID, cell.ID, a.Objective)))
				}
				if a.Promote != "automatic" || a.Evaluate != "shadow" {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q adaptation requires shadow evaluation and automatic promotion", fabric.ID, cell.ID)))
				}
				for _, editable := range a.Editable {
					switch editable {
					case "evidence_thresholds", "condition_structure", "control_priority":
					default:
						diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q declares unsupported editable field %q", fabric.ID, cell.ID, editable)))
					}
				}
				for _, preserved := range a.Preserve {
					found := false
					for _, inv := range fabric.Invariants {
						if inv.ID == preserved {
							found = true
							break
						}
					}
					if !found {
						diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q cell %q preserves unknown invariant %q", fabric.ID, cell.ID, preserved)))
					}
				}
			}
		}
		allEvidence := map[string]bool{}
		for _, cell := range fabric.Cells {
			for _, evidence := range cell.Evidence {
				allEvidence[evidence.ID] = true
			}
		}
		invariantIDs := map[string]bool{}
		for _, inv := range fabric.Invariants {
			if inv.ID == "" || invariantIDs[inv.ID] || inv.When == "" || inv.Require == "" {
				diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q has invalid invariant %q", fabric.ID, inv.ID)))
			}
			for _, ref := range fabricFactRef.FindAllString(inv.When, -1) {
				if strings.HasPrefix(ref, "evidence.") {
					name := strings.Split(strings.TrimPrefix(ref, "evidence."), ".")[0]
					if !allEvidence[name] {
						diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q invariant %q references undeclared evidence %q", fabric.ID, inv.ID, name)))
					}
				} else if !knownFactRoot(ref) {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q invariant %q references unsupported fact %q", fabric.ID, inv.ID, ref)))
				}
			}
			if _, valid := requiredAction(inv.Require); !valid {
				diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q invariant %q must require an action equality", fabric.ID, inv.ID)))
			} else if action, _ := requiredAction(inv.Require); len(catalogActions) > 0 {
				if _, ok := catalogActions[action]; !ok {
					diags = append(diags, fabricError(fmt.Sprintf("policy_fabric %q invariant %q requires undeclared action %q", fabric.ID, inv.ID, action)))
				}
			}
			invariantIDs[inv.ID] = true
		}
		out = append(out, fabric)
	}
	return out, diags
}

func parsePolicyCell(block map[string]any) PolicyCell {
	body := bodyMap(block["body"])
	cell := PolicyCell{ID: strings.TrimSpace(stringAny(block["id"]))}
	if s, ok := body["scope"].(map[string]any); ok {
		cell.Decision = stringAny(s["decision"])
		cell.Route = stringAny(s["route"])
	}
	for _, evidenceBlock := range nestedChildBlocks(block["body"], "evidence") {
		eb := bodyMap(evidenceBlock["body"])
		reliability, _ := strconv.ParseFloat(stringAny(eb["reliability"]), 64)
		freshness, _ := time.ParseDuration(stringAny(eb["freshness"]))
		cell.Evidence = append(cell.Evidence, EvidenceSpec{ID: stringAny(evidenceBlock["id"]), From: stringAny(eb["from"]), Reliability: reliability, Freshness: freshness})
	}
	for _, controlBlock := range nestedChildBlocks(block["body"], "control") {
		cb := bodyMap(controlBlock["body"])
		action := ""
		if raw := stringAny(cb["require"]); raw != "" {
			action = strings.TrimSpace(strings.TrimPrefix(raw, "action "))
		}
		if action == "" {
			action = stringAny(cb["action"])
		}
		priority, _ := strconv.ParseInt(stringAny(cb["priority"]), 10, 64)
		cell.Controls = append(cell.Controls, PolicyControl{ID: stringAny(controlBlock["id"]), Condition: fabricConditionText(cb["condition"]), Action: strings.Trim(action, "\""), Obligations: stringListAny(cb["obligation"]), Reason: stringAny(cb["reason"]), Priority: priority})
	}
	if blocks := nestedChildBlocks(block["body"], "adaptation"); len(blocks) > 0 {
		ab := bodyMap(blocks[0]["body"])
		cell.Adaptation = &AdaptationSpec{Mode: stringAny(ab["mode"]), Feedback: stringAny(ab["feedback"]), Objective: stringAny(ab["objective"]), Editable: stringListAny(ab["editable"]), Preserve: stringListAny(ab["preserve"]), Evaluate: stringAny(ab["evaluate"]), Promote: stringAny(ab["promote"]), Rollback: stringListAny(ab["rollback_on"])}
	} else if raw, ok := body["adaptation"].(map[string]any); ok {
		cell.Adaptation = &AdaptationSpec{Mode: stringAny(raw["mode"]), Feedback: stringAny(raw["feedback"]), Objective: stringAny(raw["objective"]), Editable: stringListAny(raw["editable"]), Preserve: stringListAny(raw["preserve"]), Evaluate: stringAny(raw["evaluate"]), Promote: stringAny(raw["promote"]), Rollback: stringListAny(raw["rollback_on"])}
	}
	_ = body
	return cell
}

func nestedChildBlocks(body any, typ string) []map[string]any {
	var out []map[string]any
	fields := bodyMap(body)
	for _, item := range blockList(fields[typ]) {
		if stringAny(item["type"]) == typ {
			out = append(out, item)
		}
	}
	return out
}

func fabricConditionText(value any) string {
	if raw, ok := value.(string); ok {
		return strings.TrimSpace(raw)
	}
	if m, ok := value.(map[string]any); ok {
		for _, key := range []string{"$expr", "expr", "raw"} {
			if nested, exists := m[key]; exists {
				if raw := fabricConditionText(nested); raw != "" {
					return raw
				}
			}
		}
	}
	return workflowConditionExpression(value)
}

func knownFactRoot(ref string) bool {
	for _, root := range []string{"request", "response", "principal", "route", "tenant", "resource", "risk", "state", "context", "session"} {
		if strings.HasPrefix(ref, root+".") {
			return true
		}
	}
	return false
}

func fabricError(message string) bcl.Diagnostic {
	return bcl.Diagnostic{Severity: "error", Message: message}
}

func (s *Service) EvaluatePolicyFabric(ctx context.Context, definition, fabricID string, req PolicyFabricEvaluateRequest) (PolicyFabricResult, error) {
	ctx = s.requestContext(ctx, req.TenantID)
	start := s.now()
	input := cloneMap(req.Input)
	if input == nil {
		input = map[string]any{}
	}
	if req.Decision != "" {
		input["decision"] = req.Decision
	}
	if req.RouteID != "" {
		setPathValue(input, "route.id", req.RouteID)
	}
	record, err := s.store.GetActiveDefinition(ctx, definition, s.cfg.Environment)
	if err != nil {
		return PolicyFabricResult{}, err
	}
	fabrics, diags := PolicyFabrics(record.Program)
	if hasErrorDiagnostics(diags) {
		return PolicyFabricResult{}, fmt.Errorf("invalid policy fabric: %s", diags[0].Message)
	}
	var fabric *PolicyFabric
	for i := range fabrics {
		if fabrics[i].ID == fabricID {
			fabric = &fabrics[i]
			break
		}
	}
	if fabric == nil {
		return PolicyFabricResult{}, fmt.Errorf("unknown policy fabric %q", fabricID)
	}
	var matchedCells []PolicyCell
	for i := range fabric.Cells {
		candidate := &fabric.Cells[i]
		if candidate.Decision != "" && candidate.Decision != first(req.Decision, stringAny(input["decision"])) {
			continue
		}
		if candidate.Route != "" && candidate.Route != first(req.RouteID, stringAny(lookupAnyPath(input, "route.id"))) {
			continue
		}
		matchedCells = append(matchedCells, *candidate)
	}
	revision, err := s.activeFabricRevision(ctx, definition, fabric.ID)
	if err != nil {
		return PolicyFabricResult{Fabric: fabric.ID}, err
	}
	if revision != nil {
		for i := range matchedCells {
			for _, revised := range revision.Cells {
				if revised.ID == matchedCells[i].ID {
					matchedCells[i] = revised
					break
				}
			}
		}
	}
	result, err := evaluateFabricCells(*fabric, matchedCells, input, s.now())
	if err != nil {
		return result, err
	}
	if revision != nil {
		result.Revision = revision.ID
	}
	envelope, err := s.audit(ctx, "policy_fabric_evaluate", definition, record.Version, record.Environment, record.Digest, req, result, start, nil)
	if err != nil {
		return result, err
	}
	result.Audit = envelope
	return result, nil
}

func evaluateFabricCells(fabric PolicyFabric, cells []PolicyCell, input map[string]any, now time.Time) (PolicyFabricResult, error) {
	result := PolicyFabricResult{Fabric: fabric.ID}
	cells = append([]PolicyCell(nil), cells...)
	evidenceValues := make(map[string]any)
	type selectedControl struct {
		cell    string
		control PolicyControl
	}
	var controls []selectedControl
	sort.Slice(cells, func(i, j int) bool { return cells[i].ID < cells[j].ID })
	for _, cell := range cells {
		if result.Cell == "" {
			result.Cell, result.Decision = cell.ID, cell.Decision
		}
		for _, spec := range cell.Evidence {
			value, observed, found := resolveFabricFact(input, spec.From)
			fresh := found
			if !observed.IsZero() && spec.Freshness > 0 && now.Sub(observed) > spec.Freshness {
				fresh = false
			}
			if !fresh {
				value = nil
			}
			result.Evidence = append(result.Evidence, FabricEvidence{ID: spec.ID, Source: spec.From, Value: value, Reliability: spec.Reliability, ObservedAt: observed, Fresh: fresh})
			entry := any(map[string]any{"value": value, "reliability": spec.Reliability, "observed_at": observed, "fresh": fresh})
			if object, ok := value.(map[string]any); ok {
				entry = object
			}
			evidenceValues[spec.ID] = entry
		}
		for _, control := range cell.Controls {
			controls = append(controls, selectedControl{cell: cell.ID, control: control})
		}
	}
	vars := make(map[string]any, len(input)+1)
	for k, v := range input {
		vars[k] = v
	}
	vars["evidence"] = evidenceValues
	sort.SliceStable(controls, func(i, j int) bool {
		if controls[i].control.Priority != controls[j].control.Priority {
			return controls[i].control.Priority > controls[j].control.Priority
		}
		if controls[i].cell != controls[j].cell {
			return controls[i].cell < controls[j].cell
		}
		return controls[i].control.ID < controls[j].control.ID
	})
	for _, selected := range controls {
		ok, err := fabricCondition(selected.control.Condition, vars)
		if err != nil {
			return result, fmt.Errorf("fabric %q cell %q control %q: %w", fabric.ID, selected.cell, selected.control.ID, err)
		}
		if ok {
			result.Matched = true
			if result.Action == "" {
				result.Cell, result.Control, result.Action, result.Reason = selected.cell, selected.control.ID, selected.control.Action, selected.control.Reason
			}
			for _, obligation := range selected.control.Obligations {
				if !contains(result.Obligations, obligation) {
					result.Obligations = append(result.Obligations, obligation)
				}
			}
		}
	}
	for _, invariant := range fabric.Invariants {
		ok, err := fabricCondition(invariant.When, vars)
		if err != nil {
			return result, fmt.Errorf("fabric %q invariant %q: %w", fabric.ID, invariant.ID, err)
		}
		if ok {
			if required, valid := requiredAction(invariant.Require); valid && result.Action != required {
				result.Matched, result.Action, result.Control, result.Reason = true, required, invariant.ID, invariant.Reason
			}
		}
	}
	return result, nil
}

func fabricCondition(raw string, vars map[string]any) (bool, error) {
	if strings.TrimSpace(raw) == "" {
		return false, nil
	}
	v, err := bcl.Eval(raw, vars)
	if err != nil {
		return false, err
	}
	if ok, yes := v.(bool); yes {
		return ok, nil
	}
	return false, fmt.Errorf("condition did not return bool")
}

func requiredAction(raw string) (string, bool) {
	parts := strings.Fields(strings.TrimSpace(raw))
	if len(parts) == 3 && parts[0] == "action" && parts[1] == "==" {
		return strings.Trim(parts[2], "\"'"), true
	}
	return "", false
}

func resolveFabricFact(input map[string]any, path string) (any, time.Time, bool) {
	value := lookupAnyPath(input, path)
	if value == nil {
		return nil, time.Time{}, false
	}
	if m, ok := value.(map[string]any); ok {
		observed := time.Time{}
		if raw := stringAny(m["observed_at"]); raw != "" {
			observed, _ = time.Parse(time.RFC3339Nano, raw)
		}
		if v, exists := m["value"]; exists {
			return v, observed, true
		}
	}
	return value, time.Time{}, true
}

func (s *Service) activeFabricRevision(ctx context.Context, definition, fabric string) (*FabricRevision, error) {
	reports, err := s.store.ListReportsQuery(ctx, storage.ListOptions{Kind: policyRevisionKind, Definition: definition, Environment: s.cfg.Environment, Limit: 1000})
	if err != nil {
		return nil, err
	}
	var latest *FabricRevision
	for _, report := range reports {
		var revision FabricRevision
		if err := decodeReportPayload(report.Payload, &revision); err != nil {
			continue
		}
		if revision.Fabric != fabric || revision.Environment != s.cfg.Environment {
			continue
		}
		if latest == nil || revision.CreatedAt.After(latest.CreatedAt) {
			copy := revision
			latest = &copy
		}
	}
	return latest, nil
}

// ActivePolicyFabricRevision returns the latest automatically activated fabric revision.
func (s *Service) ActivePolicyFabricRevision(ctx context.Context, definition, fabric string) (*FabricRevision, error) {
	ctx = s.requestContext(ctx, "")
	return s.activeFabricRevision(ctx, definition, fabric)
}

// PolicyFabricHistory returns the durable candidate, outcome, and revision records for a fabric.
func (s *Service) PolicyFabricHistory(ctx context.Context, definition, fabric string, limit int) ([]storage.ReportRecord, error) {
	ctx = s.requestContext(ctx, "")
	if limit <= 0 {
		limit = 100
	}
	var out []storage.ReportRecord
	for _, kind := range []string{policyOutcomeReportKind, policyCandidateKind, policyRevisionKind, policyAdaptJobKind} {
		reports, err := s.store.ListReportsQuery(ctx, storage.ListOptions{Kind: kind, Definition: definition, Limit: limit})
		if err != nil {
			return nil, err
		}
		for _, report := range reports {
			if kind == policyOutcomeReportKind {
				var record PolicyOutcomeRecord
				if decodeReportPayload(report.Payload, &record) != nil || record.Fabric != fabric || record.Environment != s.cfg.Environment {
					continue
				}
			}
			if kind == policyAdaptJobKind {
				var record PolicyAdaptationJob
				if decodeReportPayload(report.Payload, &record) != nil || record.Fabric != fabric || record.Environment != s.cfg.Environment {
					continue
				}
			}
			if kind != policyOutcomeReportKind && kind != policyAdaptJobKind {
				var record FabricRevision
				if decodeReportPayload(report.Payload, &record) != nil || record.Fabric != fabric || record.Environment != s.cfg.Environment {
					continue
				}
			}
			out = append(out, report)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

// RollbackPolicyFabric restores the parent of the latest activated adaptive revision.
func (s *Service) RollbackPolicyFabric(ctx context.Context, definition, fabricID, reason string) (*AdaptationResult, error) {
	ctx = s.requestContext(ctx, "")
	start := s.now()
	base, err := s.store.GetActiveDefinition(ctx, definition, s.cfg.Environment)
	if err != nil {
		return nil, err
	}
	current, err := s.activeFabricRevision(ctx, definition, fabricID)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, fmt.Errorf("policy fabric %q has no adaptive revision to roll back", fabricID)
	}
	fabrics, diags := PolicyFabrics(base.Program)
	if hasErrorDiagnostics(diags) {
		return nil, fmt.Errorf("invalid policy fabric: %s", diags[0].Message)
	}
	var fabric *PolicyFabric
	for i := range fabrics {
		if fabrics[i].ID == fabricID {
			fabric = &fabrics[i]
			break
		}
	}
	if fabric == nil {
		return nil, fmt.Errorf("unknown policy fabric %q", fabricID)
	}
	allowed := false
	for _, cell := range fabric.Cells {
		if cell.Adaptation != nil && contains(cell.Adaptation.Rollback, reason) {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, fmt.Errorf("rollback reason %q is not declared by policy fabric %q", reason, fabricID)
	}
	var restored []PolicyCell
	if current.Parent != "" {
		reports, listErr := s.store.ListReportsQuery(ctx, storage.ListOptions{Kind: policyRevisionKind, Definition: definition, Limit: 1000})
		if listErr != nil {
			return nil, listErr
		}
		for _, report := range reports {
			var revision FabricRevision
			if decodeReportPayload(report.Payload, &revision) == nil && revision.ID == current.Parent && revision.Fabric == fabricID {
				restored = revision.Cells
				break
			}
		}
	}
	if len(restored) == 0 {
		for _, cell := range fabric.Cells {
			restored = append(restored, cell)
		}
	}
	id := newFabricID(definition, fabricID, []PolicyOutcomeRecord{{EvaluationID: current.ID + "|rollback|" + reason}})
	revision := FabricRevision{ID: id, Definition: definition, Environment: base.Environment, Fabric: fabricID, Parent: current.ID, Cells: restored, CandidateID: id, CreatedAt: s.now(), Metrics: map[string]any{"rollback": true, "reason": reason}, Status: "rollback"}
	result := &AdaptationResult{Definition: definition, Fabric: fabricID, CandidateID: id, Revision: id, Promoted: true, Rollback: true}
	envelope, err := s.audit(ctx, "policy_fabric_rollback", definition, base.Version, base.Environment, base.Digest, map[string]any{"reason": reason, "revision": current.ID}, result, start, nil)
	if err != nil {
		return nil, err
	}
	result.Audit = envelope
	revision.AuditID = envelope.ID
	if err := s.store.SaveReport(ctx, storage.ReportRecord{ID: id, Kind: policyRevisionKind, Definition: definition, CreatedAt: revision.CreatedAt, Payload: map[string]any{"record": revision}}); err != nil {
		return nil, err
	}
	return result, nil
}

func decodeReportPayload(payload map[string]any, dst any) error {
	data, err := json.Marshal(payload["record"])
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

func (s *Service) RecordPolicyOutcome(ctx context.Context, req PolicyOutcomeRequest) error {
	ctx = s.requestContext(ctx, req.TenantID)
	if req.Definition == "" || req.Fabric == "" || req.EvaluationID == "" || req.Label == "" || req.ActualAction == "" {
		return fmt.Errorf("definition, fabric, evaluation_id, label, and actual_action are required")
	}
	if math.IsNaN(req.Cost) || math.IsInf(req.Cost, 0) || req.Cost < 0 {
		return fmt.Errorf("outcome cost must be a finite non-negative number")
	}
	if _, err := s.store.GetAudit(ctx, req.EvaluationID); err != nil {
		return fmt.Errorf("outcome evaluation %q is not present in the audit log: %w", req.EvaluationID, err)
	}
	definition, err := s.store.GetActiveDefinition(ctx, req.Definition, s.cfg.Environment)
	if err != nil {
		return err
	}
	fabrics, diagnostics := PolicyFabrics(definition.Program)
	if hasErrorDiagnostics(diagnostics) {
		return fmt.Errorf("invalid policy fabric: %s", diagnostics[0].Message)
	}
	validFabric := false
	for _, fabric := range fabrics {
		if fabric.ID == req.Fabric {
			validFabric = true
			break
		}
	}
	if !validFabric {
		return fmt.Errorf("unknown policy fabric %q", req.Fabric)
	}
	existing, err := s.store.ListReportsQuery(ctx, storage.ListOptions{Kind: policyOutcomeReportKind, Definition: req.Definition, Limit: 10000})
	if err != nil {
		return err
	}
	for _, report := range existing {
		if report.ID != req.EvaluationID {
			continue
		}
		var old PolicyOutcomeRecord
		if err := decodeReportPayload(report.Payload, &old); err != nil {
			return err
		}
		if old.Fabric == req.Fabric && old.Label == req.Label && old.ActualAction == req.ActualAction && old.Cost == req.Cost && old.EvaluationID == req.EvaluationID && sameJSON(old.Input, req.Input) {
			return nil
		}
		return fmt.Errorf("evaluation %q already has a different recorded outcome", req.EvaluationID)
	}
	record := PolicyOutcomeRecord{ID: req.EvaluationID, TenantID: TenantFromContext(ctx), Definition: req.Definition, Environment: s.cfg.Environment, Fabric: req.Fabric, EvaluationID: req.EvaluationID, Input: req.Input, Label: req.Label, ActualAction: req.ActualAction, Cost: req.Cost, CreatedAt: s.now()}
	envelope, err := s.audit(ctx, "policy_fabric_outcome", req.Definition, definition.Version, definition.Environment, definition.Digest, req, map[string]any{"accepted": true, "fabric": req.Fabric}, record.CreatedAt, nil)
	if err != nil {
		return err
	}
	record.AuditID = envelope.ID
	if err := s.store.SaveReport(ctx, storage.ReportRecord{ID: record.ID, TenantID: record.TenantID, Kind: policyOutcomeReportKind, Definition: req.Definition, CreatedAt: record.CreatedAt, Payload: map[string]any{"record": record}}); err != nil {
		return err
	}
	s.queuePolicyFabricAdaptation(ctx, record)
	return nil
}

func sameJSON(left, right any) bool {
	a, errA := json.Marshal(left)
	b, errB := json.Marshal(right)
	return errA == nil && errB == nil && string(a) == string(b)
}

func (s *Service) queuePolicyFabricAdaptation(ctx context.Context, outcome PolicyOutcomeRecord) {
	reports, err := s.store.ListReportsQuery(ctx, storage.ListOptions{Kind: policyOutcomeReportKind, Definition: outcome.Definition, Limit: 10000})
	if err != nil {
		return
	}
	count := 0
	for _, report := range reports {
		var item PolicyOutcomeRecord
		if decodeReportPayload(report.Payload, &item) == nil && item.Fabric == outcome.Fabric && item.Environment == outcome.Environment {
			count++
		}
	}
	minimum := s.cfg.PolicyFabricMinExamples
	if count < minimum || count%minimum != 0 {
		return
	}
	go func() {
		workerCtx := storage.ContextWithTenant(context.Background(), outcome.TenantID)
		job := PolicyAdaptationJob{ID: "adapt-" + outcome.ID, TenantID: outcome.TenantID, Definition: outcome.Definition, Environment: outcome.Environment, Fabric: outcome.Fabric, OutcomeID: outcome.ID, CreatedAt: s.now()}
		result, adaptErr := s.AdaptPolicyFabric(workerCtx, outcome.Definition, outcome.Fabric, minimum)
		if adaptErr != nil {
			job.Status, job.Error = "failed", adaptErr.Error()
		} else if result.Rollback {
			job.Status, job.Revision = "rollback", result.Revision
		} else if result.Promoted {
			job.Status, job.Revision = "promoted", result.Revision
		} else {
			job.Status = "rejected"
		}
		_ = s.store.SaveReport(workerCtx, storage.ReportRecord{ID: job.ID, TenantID: job.TenantID, Kind: policyAdaptJobKind, Definition: job.Definition, CreatedAt: job.CreatedAt, Payload: map[string]any{"record": job}})
	}()
}

// AdaptPolicyFabric replays bounded structural candidates against recorded outcomes.
func (s *Service) AdaptPolicyFabric(ctx context.Context, definition, fabricID string, minExamples int) (*AdaptationResult, error) {
	ctx = s.requestContext(ctx, "")
	unlock, lockErr := s.lockStoredEntity(ctx, "policy-fabric-adapt|"+TenantFromContext(ctx)+"|"+s.cfg.Environment+"|"+definition+"|"+fabricID)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()
	start := s.now()
	base, err := s.store.GetActiveDefinition(ctx, definition, s.cfg.Environment)
	if err != nil {
		return nil, err
	}
	fabrics, diags := PolicyFabrics(base.Program)
	if hasErrorDiagnostics(diags) {
		return nil, fmt.Errorf("invalid policy fabric: %s", diags[0].Message)
	}
	var fabric *PolicyFabric
	for i := range fabrics {
		if fabrics[i].ID == fabricID {
			fabric = &fabrics[i]
			break
		}
	}
	if fabric == nil {
		return nil, fmt.Errorf("unknown policy fabric %q", fabricID)
	}
	var adaptive *PolicyCell
	for i := range fabric.Cells {
		if fabric.Cells[i].Adaptation != nil {
			adaptive = &fabric.Cells[i]
			break
		}
	}
	if adaptive == nil {
		return nil, fmt.Errorf("policy fabric %q has no adaptive cell", fabricID)
	}
	if minExamples < 2 {
		minExamples = 2
	}
	reports, err := s.store.ListReportsQuery(ctx, storage.ListOptions{Kind: policyOutcomeReportKind, Definition: definition, Environment: s.cfg.Environment, Limit: 10000})
	if err != nil {
		return nil, err
	}
	var outcomes []PolicyOutcomeRecord
	for _, report := range reports {
		var o PolicyOutcomeRecord
		if decodeReportPayload(report.Payload, &o) == nil && o.Fabric == fabricID && o.Environment == s.cfg.Environment {
			outcomes = append(outcomes, o)
		}
	}
	if len(outcomes) < minExamples {
		return nil, fmt.Errorf("policy fabric %q has %d outcomes; adaptation requires %d", fabricID, len(outcomes), minExamples)
	}
	current, err := s.activeFabricRevision(ctx, definition, fabricID)
	if err != nil {
		return nil, err
	}
	if current != nil && !metadataBool(current.Metrics, "rollback") {
		currentLoss, lossErr := fabricLoss(&PolicyFabric{ID: fabric.ID, Invariants: fabric.Invariants, Cells: current.Cells}, adaptive.ID, outcomes, adaptive.Adaptation.Objective)
		if lossErr != nil {
			return nil, lossErr
		}
		parentCells := fabric.Cells
		if current.Parent != "" {
			reports, listErr := s.store.ListReportsQuery(ctx, storage.ListOptions{Kind: policyRevisionKind, Definition: definition, Limit: 1000})
			if listErr != nil {
				return nil, listErr
			}
			for _, report := range reports {
				var parent FabricRevision
				if decodeReportPayload(report.Payload, &parent) == nil && parent.ID == current.Parent && parent.Fabric == fabricID {
					parentCells = parent.Cells
					break
				}
			}
		}
		parentLoss, lossErr := fabricLoss(&PolicyFabric{ID: fabric.ID, Invariants: fabric.Invariants, Cells: parentCells}, adaptive.ID, outcomes, adaptive.Adaptation.Objective)
		if lossErr != nil {
			return nil, lossErr
		}
		if currentLoss > parentLoss && contains(adaptive.Adaptation.Rollback, "error_budget_exceeded") {
			return s.RollbackPolicyFabric(ctx, definition, fabricID, "error_budget_exceeded")
		}
	}
	working := fabric
	parent := ""
	if current != nil {
		parent = current.ID
		working = &PolicyFabric{ID: fabric.ID, Invariants: fabric.Invariants, Cells: current.Cells}
	}
	before, err := fabricLoss(working, adaptive.ID, outcomes, adaptive.Adaptation.Objective)
	if err != nil {
		return nil, err
	}
	var candidate PolicyFabric
	bestLoss := before
	candidateGenerated := false
	for _, editable := range adaptive.Adaptation.Editable {
		variant := clonePolicyFabric(*working)
		changed, mutateErr := mutatePolicyFabric(&variant, adaptive.ID, outcomes, []string{editable})
		if mutateErr != nil {
			return nil, mutateErr
		}
		if !changed {
			continue
		}
		candidateGenerated = true
		for _, inv := range variant.Invariants {
			if inv.When == "" || inv.Require == "" {
				return nil, fmt.Errorf("candidate violates invariant %q", inv.ID)
			}
		}
		for _, cell := range variant.Cells {
			if cell.Adaptation == nil {
				continue
			}
			for _, preserved := range cell.Adaptation.Preserve {
				if !containsInvariant(variant.Invariants, preserved) {
					return nil, fmt.Errorf("candidate removes preserved invariant %q", preserved)
				}
			}
		}
		loss, lossErr := fabricLoss(&variant, adaptive.ID, outcomes, adaptive.Adaptation.Objective)
		if lossErr != nil {
			return nil, lossErr
		}
		if loss < bestLoss {
			bestLoss, candidate = loss, variant
		}
		if len(candidate.Cells) == 0 {
			candidate = variant
		}
	}
	if !candidateGenerated {
		return nil, fmt.Errorf("no supported structural candidate could be generated for policy fabric %q", fabricID)
	}
	after := bestLoss
	result := &AdaptationResult{Definition: definition, Fabric: fabricID, CandidateID: newFabricID(definition, fabricID, outcomes), BeforeLoss: before, AfterLoss: after, ChangedCells: []string{adaptive.ID}}
	if after >= before || before == 0 {
		envelope, auditErr := s.audit(ctx, "policy_fabric_candidate_rejected", definition, base.Version, base.Environment, base.Digest, outcomes[len(outcomes)-1], result, start, nil)
		if auditErr != nil {
			return nil, auditErr
		}
		result.Audit = envelope
		rejected := FabricRevision{ID: result.CandidateID, Definition: definition, Environment: base.Environment, Fabric: fabricID, Parent: parent, Cells: candidate.Cells, CandidateID: result.CandidateID, CreatedAt: start, Metrics: map[string]any{"before_loss": before, "after_loss": after, "examples": len(outcomes), "objective": adaptive.Adaptation.Objective}, Status: "rejected"}
		rejected.AuditID = envelope.ID
		if saveErr := s.store.SaveReport(ctx, storage.ReportRecord{ID: result.CandidateID, Kind: policyCandidateKind, Definition: definition, CreatedAt: start, Payload: map[string]any{"record": rejected}}); saveErr != nil {
			return nil, saveErr
		}
		return result, nil
	}
	revisionID := result.CandidateID + "-revision"
	revision := FabricRevision{ID: revisionID, Definition: definition, Environment: base.Environment, Fabric: fabricID, Parent: parent, Cells: candidate.Cells, CandidateID: result.CandidateID, CreatedAt: s.now(), Metrics: map[string]any{"before_loss": before, "after_loss": after, "examples": len(outcomes), "objective": adaptive.Adaptation.Objective}, Status: "promoted"}
	result.Promoted, result.Revision = true, revision.ID
	envelope, err := s.audit(ctx, "policy_fabric_candidate_approved", definition, base.Version, base.Environment, base.Digest, map[string]any{"candidate": result.CandidateID, "parent": parent}, result, start, nil)
	if err != nil {
		return nil, err
	}
	result.Audit = envelope
	revision.AuditID = envelope.ID
	if err := s.store.SaveReport(ctx, storage.ReportRecord{ID: result.CandidateID, Kind: policyCandidateKind, Definition: definition, CreatedAt: revision.CreatedAt, Payload: map[string]any{"record": revision}}); err != nil {
		return nil, err
	}
	if err := s.store.SaveReport(ctx, storage.ReportRecord{ID: revision.ID, Kind: policyRevisionKind, Definition: definition, CreatedAt: revision.CreatedAt, Payload: map[string]any{"record": revision}}); err != nil {
		return nil, err
	}
	return result, nil
}

func clonePolicyFabric(f PolicyFabric) PolicyFabric {
	data, _ := json.Marshal(f)
	var out PolicyFabric
	_ = json.Unmarshal(data, &out)
	return out
}

func mutatePolicyFabric(f *PolicyFabric, cellID string, outcomes []PolicyOutcomeRecord, editable []string) (bool, error) {
	cell := (*PolicyCell)(nil)
	for i := range f.Cells {
		if f.Cells[i].ID == cellID {
			cell = &f.Cells[i]
			break
		}
	}
	if cell == nil {
		return false, fmt.Errorf("adaptive cell %q is missing from candidate", cellID)
	}
	canThreshold, canPriority := contains(editable, "evidence_thresholds"), contains(editable, "control_priority")
	if canThreshold {
		for i := range cell.Controls {
			control := &cell.Controls[i]
			match := fabricThreshold.FindStringSubmatch(control.Condition)
			if len(match) != 4 {
				continue
			}
			current, _ := strconv.ParseFloat(match[3], 64)
			var points []float64
			evidenceID := strings.Split(strings.TrimPrefix(match[1], "evidence."), ".")[0]
			for _, outcome := range outcomes {
				for _, ev := range cell.Evidence {
					if ev.ID != evidenceID {
						continue
					}
					if value, _, ok := resolveFabricFact(outcome.Input, ev.From); ok {
						if n, ok := floatAny(value); ok {
							points = append(points, n)
						}
					}
				}
			}
			if len(points) == 0 {
				continue
			}
			sort.Float64s(points)
			threshold := points[len(points)/2]
			if threshold == current {
				continue
			}
			control.Condition = strings.Replace(control.Condition, match[3], strconv.FormatFloat(threshold, 'f', -1, 64), 1)
			return true, nil
		}
	}
	if contains(editable, "condition_structure") {
		for i := range cell.Controls {
			condition := cell.Controls[i].Condition
			for _, pair := range [][2]string{{">=", "<"}, {"<=", ">"}, {">", "<="}, {"<", ">="}} {
				if strings.Contains(condition, pair[0]) {
					cell.Controls[i].Condition = strings.Replace(condition, pair[0], pair[1], 1)
					return true, nil
				}
			}
		}
	}
	if canPriority && len(cell.Controls) > 1 {
		sort.SliceStable(cell.Controls, func(i, j int) bool { return cell.Controls[i].Priority < cell.Controls[j].Priority })
		cell.Controls[0].Priority++
		return true, nil
	}
	return false, nil
}

func fabricLoss(f *PolicyFabric, cellID string, outcomes []PolicyOutcomeRecord, objective string) (float64, error) {
	var total, count float64
	classLoss, classWeight := map[string]float64{}, map[string]float64{}
	for _, outcome := range outcomes {
		result, err := evaluateFabricCells(*f, f.Cells, outcome.Input, time.Now())
		if err != nil {
			return 0, err
		}
		weight := outcome.Cost
		if objective == "minimize_action_mismatch" || weight == 0 {
			weight = 1
		}
		if objective == "minimize_fraud_loss" {
			classWeight[outcome.Label] += weight
			if first(result.Action, "none") != outcome.ActualAction {
				classLoss[outcome.Label] += weight
			}
		} else {
			count++
			if first(result.Action, "none") != outcome.ActualAction {
				total++
			}
		}
	}
	if len(f.Cells) > 0 {
		found := false
		for _, cell := range f.Cells {
			if cell.ID == cellID {
				found = true
				break
			}
		}
		if !found {
			return 0, fmt.Errorf("adaptive cell %q is missing from policy fabric", cellID)
		}
	}
	if objective == "minimize_fraud_loss" {
		var macroLoss float64
		for label, weight := range classWeight {
			if weight > 0 {
				macroLoss += classLoss[label] / weight
			}
		}
		return macroLoss / float64(len(classWeight)), nil
	}
	return total / count, nil
}

func evalPolicyCell(f PolicyFabric, cell PolicyCell, input map[string]any) (PolicyFabricResult, error) {
	return evaluateFabricCells(f, []PolicyCell{cell}, input, time.Now())
}

func containsInvariant(invariants []FabricInvariant, id string) bool {
	for _, inv := range invariants {
		if inv.ID == id {
			return true
		}
	}
	return false
}
func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
func newFabricID(definition, fabric string, outcomes []PolicyOutcomeRecord) string {
	last := ""
	if len(outcomes) > 0 {
		last = outcomes[len(outcomes)-1].EvaluationID
	}
	sum := sha256.Sum256([]byte(definition + "\x00" + fabric + "\x00" + last + "\x00" + time.Now().UTC().Format(time.RFC3339Nano)))
	return hex.EncodeToString(sum[:8])
}

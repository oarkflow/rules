# Evidence Driven Adaptive Policy

This example shows how a policy fabric combines evidence, controls, invariants, and feedback:

1. `account_velocity`, `device_trust`, and `sanctions` are read from the request context as evidence.
2. The two controls only match when velocity is at least `100` and the device is untrusted. The invariant independently forces `deny` if sanctions match.
3. The sample evaluates velocities `80` and `90`. Neither control matches, so the evaluator emits no action.
4. The example records that both were fraud cases where the observed action should have been `step_up`.
5. Once two outcomes are available, the adaptation worker replays its allowed candidate edits against them, scores fraud loss, checks that the sanctions invariant remains, then promotes the best candidate only if it improves the score.

The runner prints each step, the before/after loss, and the promoted control condition so the policy change is visible. With this deliberately tiny dataset, the candidate search may choose a condition that fits these two observations very closely. It is a mechanics demonstration, not a recommendation to train production policies on two examples; use a larger, representative, carefully labeled outcome set and review candidate history before relying on an adaptation.

Run it from the repository root:

```sh
cd examples && go run ./evidence-adaptive-policy
```

The runner records audited outcomes and asks the offline adaptation worker to generate, replay, and promote a policy revision. Candidate revisions are stored as tenant-scoped reports with lineage. The hot-path evaluator only reads the active revision.

The HTTP API exposes evaluation, feedback, adaptation, history, and rollback under `/v1/definitions/{name}/fabrics/{fabric}/...`. The CLI also provides `fabric-evaluate`, `fabric-outcome`, `fabric-adapt`, `fabric-history`, and `fabric-rollback` commands.

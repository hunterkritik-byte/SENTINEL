# SENTINEL agent package

The Go orchestration core is in `internal/agent/`.

- `orchestrator.go`: deterministic task-to-specialist planning.
- `orchestrator_test.go`: scope and execution-disabled tests.

Specialist definitions and prompt contracts live in the top-level `agents/` directory. The AI gateway is a bounded analysis service, not an autonomous tool runner. Model output cannot authorize work, change scope, approve jobs, call arbitrary tools, or submit disclosures.

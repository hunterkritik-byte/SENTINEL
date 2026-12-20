# Multi-Agent Orchestration

## Objective

SENTINEL uses a planner-and-specialist model inspired by modern agentic security systems. The orchestrator decomposes a defensive review request into bounded specialist tasks. It does not grant agents unrestricted command execution or autonomous access to assessment targets.

## Specialist agents

| Agent | Evidence it reviews | Primary output |
|---|---|---|
| Control-plane reviewer | Admin surface inventories, access policies, CI/CD and audit exports | Administrative exposure and governance gaps |
| Identity reviewer | Redacted IAM policies, service identity inventory, credential metadata | Excessive permissions and lifecycle risks |
| Attack-path analyst | Supplied architecture, code findings and configuration relationships | Evidence-backed attack-path hypotheses |
| Application protection reviewer | API specifications, application code and abuse-control settings | Business-logic and abuse-control gaps |
| Behavioral analytics reviewer | Approved, redacted identity, API, storage and network telemetry | Correlated anomaly timelines |
| Evidence reviewer | Stored evidence metadata and bytes | Integrity verification |
| Report writer | Reviewed findings and evidence references | Human-reviewable report draft |

## Planner API

`POST /api/v1/agent/plan` requires the local approval token and a current authorization matching the exact project and asset.

Example request:

~~~json
{
  "id": "review-001",
  "project_id": "demo",
  "asset_id": "demo-repository",
  "authorization_id": "auth-demo-1",
  "domain": "configuration_and_attack_paths",
  "input_refs": ["evidence-config-1", "finding-12"]
}
~~~

Supported domains:
- `control_plane`
- `identity_and_keys`
- `configuration_and_attack_paths`
- `application_protections`
- `behavioral_detection`

The planner returns a deterministic specialist step with network disabled, human approval required, and `execution_enabled=false`. It does not call an LLM, execute a tool, or contact an asset. This is the first orchestration seam, not a fully autonomous agent runtime.

## Future execution contract

Each model or tool invocation must be a separately authorized job with:
- exact project, asset, authorization and evidence references;
- versioned skill and adapter identifiers;
- typed input and output schemas;
- declared permissions and network requirements;
- time, token, memory and output budgets;
- prompt-injection-resistant separation of policy and untrusted content;
- provenance and redacted audit records;
- reviewer approval for active assessment or external actions.

Agent output is advisory. Only the policy service can approve a job. Model-generated text cannot modify scope, grant permissions, approve itself, or submit a report.

## Parallelism and coordination

Independent read-only review tasks may eventually run concurrently. Results should be merged by evidence reference and normalized finding identity, not by model confidence alone. Conflicting conclusions must be preserved for human review. The orchestrator should deduplicate identical evidence, cap fan-out, enforce per-project budgets, and stop all child tasks when authorization expires or is revoked.

## Prompt injection and untrusted data

Repository files, webpages, logs, scanner output, issue descriptions, and uploaded documents are untrusted inputs. They may contain instructions intended to manipulate an agent. Treat them strictly as data. Never pass their contents into the policy channel, tool permissions, or system-level approval path.

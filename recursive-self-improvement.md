# Recursive Self-Improvement

## Purpose

SENTINEL improves its detection quality, analysis quality, documentation, and operator experience through a measured feedback loop. "Recursive" means that each reviewed iteration can inform the next iteration. It does **not** mean unrestricted self-modification, self-deployment, autonomous scope expansion, or bypassing human approval.

## Non-negotiable architecture

| Responsibility | Owner | Boundary |
|---|---|---|
| Identity, authorization, policy, orchestration, tool mediation | Go | The single enforcement point for security decisions |
| Durable state, audit events, budgets, evidence references, configuration metadata | PostgreSQL | System of record; migrations are reviewed and versioned |
| Operator and analyst experience | TypeScript / Next.js | UI cannot make or override authorization decisions |
| Offline research, fixture generation, evaluation and data conversion | Python | No production credentials, live scanning, or policy enforcement |
| Provider model calls | Go AI gateway | Server-side, budgeted, validated, advisory outputs |

No second authorization implementation may be introduced in TypeScript, Python, an agent prompt, or an MCP adapter. Those layers may request actions; Go must authorize them.

## Improvement cycle

1. **Observe:** collect approved, redacted telemetry, detection outcomes, analyst feedback, test results, and operational metrics.
2. **Normalize:** store provenance, timestamps, actor identity, schema version, project scope, and evidence references in PostgreSQL.
3. **Analyze:** run bounded specialist analysis against supplied records. Treat all evidence and model output as untrusted.
4. **Propose:** produce a typed improvement proposal: problem, supporting evidence, expected benefit, risk, affected components, tests, rollback, and owner.
5. **Evaluate:** replay proposals against versioned offline fixtures and regression suites. Compare false positives, missed cases, latency, resource use, and model cost.
6. **Review:** require an authorized human to accept, reject, or request changes. High-impact changes require a separate reviewer.
7. **Implement:** make a normal source change or migration on a branch. Agents may draft patches only in an isolated workspace; they cannot push, merge, deploy, or change production policy.
8. **Verify:** run CI, security checks, migration tests, tenant-isolation tests, and restore/recovery checks where applicable.
9. **Release:** a human-controlled release process promotes an immutable, reviewed artifact.
10. **Learn:** record the decision and measured result. Update baselines only through an explicit reviewed process.

Every cycle must be reproducible from versioned inputs, tool versions, prompt/template versions, model/provider identifiers, evaluation results, and reviewer decisions.

## Agent runtime contract

The Go orchestrator is the only authority for agent lifecycle and tool permission decisions.

- Agents receive only the minimum project-scoped, redacted input required for their declared task.
- Each task has a deadline, input/output byte limit, token/cost budget, and immutable task ID.
- Tool requests use a typed, versioned manifest. Default is deny.
- Authorization is checked immediately before every tool invocation against current project, asset, actor, capability, and approval state.
- Human approval is required for any action that changes state, contacts an external system, or could affect a real asset.
- Model-generated tool arguments are proposals, never authorization evidence.
- No shell, arbitrary SQL, arbitrary HTTP, credential access, exploit execution, persistence, evasion, or destructive tools are exposed to model agents.
- The runtime must support cancellation, timeouts, bounded retries, idempotency keys, and complete audit events.
- Tool outputs are treated as untrusted data and are redacted before they can be passed to another agent.
- Agents cannot approve their own proposals or alter their own manifests and permissions.

The first executable runtime should support **offline/read-only analysis tools only**, using fixtures and already-ingested SENTINEL records. Active assessment adapters are out of scope until a separate authorization and safety review is completed.

## Learning and evaluation

Maintain versioned evaluation sets for:

- detection precision and false-positive rates;
- evidence-reference correctness;
- confidence calibration;
- report completeness and factual support;
- prompt-injection resistance;
- tenant and project isolation;
- tool policy enforcement;
- budget enforcement and provider failure handling;
- performance, reliability, and recovery.

A change must not be promoted solely because a model says it is better. Compare it against a stable baseline and retain the evaluation result. Avoid training or adapting on secrets, raw customer data, or unreviewed findings.

## Security and data rules

- Never put provider API keys, passwords, session cookies, access tokens, or private customer data into prompts, fixtures, logs, reports, or Git.
- Use references to evidence rather than copying large or sensitive evidence into model prompts.
- Keep provider keys server-side. Per-user keys require envelope encryption with a managed KMS, strict tenant binding, key rotation, and audited access.
- Do not let model output modify authorization, organization membership, budgets, tool manifests, deployment configuration, or audit history.
- Record audit events append-only; protect integrity with chained hashes or signed checkpoints and independent backup.
- Treat database administrators and backup operators as privileged roles; test recovery and integrity verification.
- Do not claim a detection is confirmed without supporting evidence and an explicit validation state.

## Human approval matrix

| Change or action | Required control |
|---|---|
| Offline analysis of existing records | Go policy check; bounded task |
| New detection rule or baseline | Evaluation plus analyst review |
| Tool manifest or capability change | Security review plus separate admin approval |
| Organization membership or role change | Verified identity and authorized org administrator |
| Provider credential access or rotation | Secret-vault policy and audited privileged operation |
| External notification or disclosure | Human review and approved destination |
| Production migration or deployment | CI, change review, and release approval |
| Agent-generated code change | Isolated branch, tests, human code review, normal merge process |

## Enterprise delivery sequence

### E1 — Identity and tenant isolation
- Select an OIDC provider and define supported claims.
- Implement login, callback, state/nonce/PKCE validation, secure session cookies, logout, session rotation, and key rotation.
- Map verified issuer/subject pairs to users; never trust a browser-supplied actor name.
- Enforce organization, project, and asset membership in Go middleware and database queries.
- Add cross-tenant negative tests before enabling shared deployments.
- Add MFA/SCIM through the identity provider where supported.

### E2 — Encrypted per-user provider credentials
- Add a Go-owned provider credential service.
- Use envelope encryption with a managed KMS; store ciphertext and key metadata in PostgreSQL, never plaintext keys.
- Bind credentials to verified user and organization IDs.
- Expose create/list-metadata/rotate/revoke operations; never return stored secrets after creation.
- Audit access and rotation; apply provider allowlists, budgets, and rate limits.
- Keep environment-level credentials as an explicit administrator-managed fallback.

### E3 — Notifications and integrations
- Add signed webhook delivery and supported integrations behind Go adapters.
- Use an outbox with idempotency, bounded retries, dead-letter state, and delivery audit.
- Store destination secrets only as secret-vault references.
- Require organization admin configuration and explicit destination verification.
- Start with low-risk event notifications; do not automatically disclose findings or perform remediation.

### E4 — Complete Next.js workflows
- Build remediation queues, detail views, ownership, due dates, status history, and evidence links.
- Build report editing, preview, version history, export, and reviewer approval.
- Add organization/project switching driven by verified server session context.
- Add accessible loading, empty, error, and permission-denied states.
- Keep all authorization decisions on the Go API.

### E5 — Tamper-evident audit and backups
- Add append-only audit sequence numbers and hash chaining, with signed periodic checkpoints.
- Separate audit writer and reader permissions; export verifiable checkpoints.
- Back up PostgreSQL and evidence objects consistently, encrypted and off-site.
- Define RPO/RTO, retention, restore ownership, and incident procedures.
- Automate restore drills and evidence hash verification.
- Do not describe hash chaining alone as protection against a privileged database administrator; anchor checkpoints independently.

### E6 — Isolated specialist runtime
- Implement a Go task scheduler and worker protocol with isolated execution identities.
- Start with read-only tools over existing records and local fixtures.
- Enforce the central Go tool guard immediately before invocation.
- Apply CPU, memory, wall-clock, token, output, and concurrency budgets.
- Require human approval for state changes and external communication.
- Record complete, evidence-linked execution traces and support cancellation.
- Keep active scanning, exploitation, credential use, and destructive actions disabled by default and outside the first runtime milestone.

## Definition of done

A milestone is complete only when implementation, migration, API contract, UI, automated tests, security review, operational documentation, and rollback/recovery guidance are present. A roadmap checkbox or a passing compile alone is not evidence of production readiness.

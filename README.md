# SENTINEL
### Autonomous Security Research & Responsible Disclosure Platform

**Discover. Validate. Secure. Report.**

[![M8ven Verified](https://m8ven.ai/badge/mcp/hunterkritik-byte/sentinel?variant=verified)](https://m8ven.ai/mcp/hunterkritik-byte/sentinel?s=readme)

SENTINEL is an AI-assisted security research platform being developed for authorized enterprise security assessments. It aims to connect asset intelligence, code and configuration analysis, evidence management, safe validation, remediation guidance, and responsible disclosure in one auditable workflow.

> **Status: Early development / controlled local prototype.** The repository includes PostgreSQL-backed project, asset and finding APIs; a web dashboard; a policy-only agent endpoint; an approval-gated evidence upload flow; an isolated metadata worker for evidence integrity checks; a CLI; Windows scripts; CI; and release packaging. It is not a production-ready scanner or penetration-testing framework.


## SENTINEL at a glance

SENTINEL brings authorized security work into one traceable workflow. It is designed to help teams organize assets, review evidence, understand defensive telemetry, and prepare remediation and disclosure records without treating AI output as proof.

### Key capabilities in the current prototype

| Capability | What it helps with |
|---|---|
| Project and asset registry | Keep authorized projects and asset references organized |
| Findings and lifecycle records | Track potential, reproduced, and validated findings |
| Event timelines and detections | Correlate supplied telemetry with explainable rules and baselines |
| Evidence integrity | Record evidence metadata and verify SHA-256 integrity |
| AI-assisted evidence review | Produce bounded, structured advisory analysis through configured providers |
| Reports and disclosure drafts | Prepare reviewable records; external disclosure sending is not enabled |
| Audit and integrations | Inspect audit records and use the fixed-scope, read-only MCP interface |

These are prototype capabilities, not a claim that SENTINEL performs autonomous vulnerability discovery or production penetration testing.

### Short visual walkthrough

The intended controlled workflow is:

~~~mermaid
flowchart TD
    A[Create a project] --> B[Register an authorized asset]
    B --> C[Add supplied events or findings]
    C --> D[Review timeline and explainable detections]
    D --> E[Attach approved evidence]
    E --> F[Integrity check and AI-assisted review]
    F --> G[Human reviews severity and remediation]
    G --> H[Prepare report or disclosure draft]
    H --> I[Human approval before any external action]
~~~

### Practical use cases

- **Product security triage:** organize reported issues, evidence, and remediation notes for an owned application.
- **Defensive telemetry review:** inspect redacted events, compare them with configured baselines, and review explainable correlations.
- **Secure development reviews:** organize dependency, code-review, and configuration findings supplied by existing tools.
- **Responsible disclosure preparation:** create a structured report draft and route it for human review.
- **Security research administration:** maintain project scope references, evidence integrity metadata, and an auditable investigation timeline.

Use SENTINEL only for assets and environments where you have explicit authorization. The prototype does not independently verify the underlying authorization document or initiate scans.

### Install and run locally

**Requirements:** Git, Docker Engine, and Docker Compose. Go 1.23+ and Node.js 22+ are needed for component-level development.

~~~bash
git clone https://github.com/hunterkritik-byte/SENTINEL.git
cd SENTINEL
cp .env.example .env
~~~

Edit `.env` and set different strong random values for `POSTGRES_PASSWORD`, `SENTINEL_ADMIN_TOKEN`, `SENTINEL_ANALYST_TOKEN`, `SENTINEL_VIEWER_TOKEN`, and `SENTINEL_APPROVAL_TOKEN`. Then start the local stack:

~~~bash
docker compose up --build
~~~

Open the dashboards:
- Vite dashboard: `http://127.0.0.1:3000`
- Next.js dashboard: `http://127.0.0.1:3001`
- API health: `http://127.0.0.1:8080/healthz`

Stop the stack with `docker compose down`. Keep the prototype bound to local development; do not expose it publicly or use it for real enterprise assessments until the documented authentication, authorization, tenant-isolation, and operational gaps are closed.


## Contents
- [Vision](#vision)
- [Principles](#principles)
- [Current implementation](#current-implementation)
- [Architecture](#architecture)
- [Authorization and safety](#authorization-and-safety)
- [Quick start](#quick-start)
- [API reference](#api-reference)
- [Tool integrations](#tool-integrations)
- [AI strategy](#ai-strategy)
- [Multi-agent security intelligence](#multi-agent-security-intelligence)
- [Finding lifecycle](#finding-lifecycle)
- [Evidence and disclosure](#evidence-and-disclosure)
- [Roadmap](#roadmap)
- [Development](#development)
- [Threat model](#threat-model)
- [Technology stack](docs/STACK.md)
- [Contributing](CONTRIBUTING.md)
- [Tool governance](docs/TOOL_GOVERNANCE.md)
- [MCP server](mcp/README.md)
- [AI provider configuration](docs/AI_PROVIDERS.md)
- [Enterprise capabilities](docs/ENTERPRISE.md)
- [Specialist agents](agents/README.md)
- [Agent orchestration and safety model](docs/AGENT_ORCHESTRATION.md)
- [ARTEX-informed defensive monitoring](docs/ARTEX_DEFENDER_PLAYBOOK.md)
- [Recursive self-improvement](recursive-self-improvement.md)

## Vision

Security teams work across disconnected scanners, dashboards, spreadsheets, issue trackers, repositories, and disclosure channels. SENTINEL aims to provide a unified workflow where authorized assets and boundaries are explicit, analysis is repeatable, findings are evidence-backed, and every consequential action is auditable.

The long-term workflow is to inventory authorized assets; analyze source code, dependencies, cloud configuration, APIs, and application design; identify potential weaknesses; reproduce suspected issues in safe environments; record evidence; recommend remediation; prepare reports for responsible owners; and track acknowledgement, fixes, and retesting.

SENTINEL is intended for product security teams, application security engineers, enterprise security teams, and researchers operating under explicit authorization.

## Principles

1. **Authorization before assessment.** A public domain, repository, or reachable service is not proof of permission.
2. **Evidence before severity.** AI-generated explanations are not proof. Findings need supporting evidence and transparent validation state.
3. **Human control.** Humans approve active assessments, production-impacting checks, external communications, and disclosure submissions.
4. **Safe validation.** Prefer static analysis, local fixtures, owned test environments, and non-destructive checks. Never access customer data, establish persistence, evade monitoring, or disrupt services.
5. **Explainability.** Record what ran, against which authorized asset, with which tool version, configuration, and approval.
6. **Extensible integrations.** Tools use versioned adapters with declared capabilities, provenance, and health checks.
7. **Secure defaults.** Least privilege, bounded resources, secret isolation, explicit scope, and conservative defaults are core requirements.

## Current implementation

The current MVP foundation includes:
- Go HTTP API using the standard library and PostgreSQL via pgx.
- PostgreSQL event ingestion, behavioral baselines, explainable correlation findings, and event timelines.
- PL/pgSQL function for fail-closed exact project/asset authorization checks.
- Responsive React + TypeScript dashboard served through an unprivileged Nginx container.
- Next.js App Router dashboard starter in `apps/web/`, with overview, findings, detections, timeline, and provider-selectable AI evidence review.
- Provider-neutral Go AI interface supporting OpenAI, Anthropic Claude, Google, Groq, OpenRouter, and custom OpenAI-compatible endpoints.
- Server-side provider key configuration, strict structured output validation, request size limits, daily token budgets, optional USD budgets, and concurrent-safe PostgreSQL reservations.
- Report templates, persistent draft records, and a human-reviewed disclosure request state machine (no external sending).
- Deterministic duplicate-correlation suggestions, static offline fixtures, independent validation reviews, explicit confidence/severity rationales, and bounded hashed reproduction artifacts.
- Per-user AES-256-GCM encrypted AI provider-key storage with subject/provider binding; master key remains deployment-managed.
- Slack incoming-webhook and GitHub repository-dispatch outbox worker with idempotent delivery records and bounded retries.
- SHA-256 chained audit records with verification endpoint and guarded encrypted backup/restore scripts.
- Standalone Expo/React Native iOS and Android app workspace in `mobile/`, separate from the web dashboard in `apps/web/`, with device secure storage for development credentials.
- Enterprise schema foundations for organizations, membership roles, integrations, notification outbox, and remediation items.
- Remediation APIs, aggregate metrics, and admin-only bounded JSON audit export.
- Read-only TypeScript MCP server with a fixed API allowlist, origin restrictions, timeout, and response-size budget.
- Go tool policy evaluator with manifest/version, role, scope, authorization, capability, timeout, and output-budget checks.
- Separate `CONTRIBUTING.md`, tool manifest, tool governance documentation, and safe local web inventory fixtures.
- Health endpoint.
- PostgreSQL-backed project creation and listing.
- PostgreSQL-backed asset registration associated with a project and authorization reference.
- PostgreSQL-backed finding creation and listing.
- Embedded initial SQL migration (`migrations/001_init.sql`) applied at startup.
- Finding states: potential, reproduced, and validated.
- JSON request-size limits and rejection of unknown JSON fields.
- Basic response security headers.
- Minimal non-root container image.
- Docker Compose development configuration, Makefile, and environment example.

### Limitations

The API persists projects, assets, and findings in PostgreSQL. A separate worker now verifies approved evidence-integrity jobs. All API routes except health require database-backed bearer tokens with admin, analyst, or viewer roles. Protected approval and evidence operations also require a separate shared development approval token. Basic authenticated-request audit records are stored in PostgreSQL. The platform now includes a bounded multi-provider AI analysis gateway, structured-output validation, PostgreSQL token/cost accounting, report templates, disclosure review records, a Next.js dashboard starter, organization/membership schema foundations, remediation tracking, metrics, and bounded audit export. It still lacks production MFA/SCIM and complete tenant/project RBAC, managed KMS/HSM integration and vault rotation, provider configuration UI and production notification operations, externally anchored immutable audit retention, hosted managed backup scheduling/storage, and native mobile OIDC/release hardening. These are tracked as gated enterprise workstreams in [recursive-self-improvement.md](recursive-self-improvement.md).

It is suitable only for local development and controlled demonstration. Do not expose it to the public internet or use it for real enterprise assessments until authentication, authorization, tenant isolation, and operational safeguards exist.

## Technology stack

The architectural ownership rule is strict: Go is the only security-policy and tool-authorization authority; PostgreSQL is the system of record; TypeScript/Next.js is the experience layer; Python is restricted to offline analysis and supporting utilities. See [recursive-self-improvement.md](recursive-self-improvement.md) for the improvement loop and enterprise delivery gates.


- **Go:** API, CLI, workers, orchestration, and deterministic detection logic.
- **PostgreSQL:** durable relational storage, SQL migrations, and PL/pgSQL for future database-side invariants where justified.
- **TypeScript / JavaScript:** React web dashboard and the MCP server.
- **Shell / PowerShell:** local automation, developer scripts, and packaging.
- **Python:** offline analysis, fixture generation, data conversion, and supporting research utilities.

Use the language native to each component; avoid duplicating security policy across runtimes. All tools must pass the central governance requirements documented in `docs/TOOL_GOVERNANCE.md`.

## Architecture

~~~text
                    +--------------------------+
                    | Web Dashboard             |
                    | Projects / Findings       |
                    +------------+-------------+
                                 |
                    +------------v-------------+
                    | API Gateway               |
                    | Identity / RBAC           |
                    +------------+-------------+
                                 |
            +--------------------+--------------------+
            |                    |                    |
   +--------v-------+   +--------v-------+   +--------v-------+
   | Projects and   |   | Scope and      |   | Findings and   |
   | Assets         |   | Approvals      |   | Evidence       |
   +--------+-------+   +--------+-------+   +--------+-------+
            +--------------------+--------------------+
                                 |
                    +------------v-------------+
                    | Job Orchestrator          |
                    | Policy / Budgets          |
                    +------------+-------------+
                                 |
              +------------------+------------------+
              |                  |                  |
       +------v------+    +------v------+    +------v------+
       | Code Audit  |    | Dependency  |    | Config      |
       | Worker      |    | Worker      |    | Review      |
       +------+------+    +------+------+    +------+------+
                                 |
                    +------------v-------------+
                    | Evidence and Validation   |
                    | Human Review              |
                    +------------+-------------+
                                 |
                    +------------v-------------+
                    | Report and Disclosure     |
                    | Approval Required         |
                    +--------------------------+
~~~

The API and identity layer will authenticate users and apply project permissions. The project and asset service will store ownership and authorization relationships. A scope service will fail closed when permission is missing, expired, ambiguous, or revoked. The orchestrator will schedule approved work with concurrency and time budgets. Workers will run narrowly scoped analysis tasks. The evidence engine will preserve provenance and integrity metadata. The validation service will favor local fixtures and approved test environments. Reporting will prepare drafts for human approval.

## Authorization and safety

A future authorization record should include:
- Organization and accountable owner.
- Project and exact asset identifiers.
- Authorized testing methods and explicit exclusions.
- Start and expiration times.
- Rate, concurrency, and resource limits.
- Approved environments.
- Emergency stop contact and process.
- Approval provenance and revocation state.

Scope decisions must consider the asset, operation, environment, time window, and user or service identity. Redirects, DNS changes, shared hosting, third-party services, and newly discovered hosts must not silently expand scope.

The platform defaults to **no active testing** until a valid authorization record and approved assessment plan exist. It must not perform destructive actions, access real user information, attempt persistence, evade detection, or continue after an authorization boundary is reached.

## Quick start

### Requirements
- Go 1.23 or later.
- Node.js 22 and npm (web dashboard and MCP server development).
- Git.
- Docker Engine and Docker Compose.

### Run locally

~~~bash
git clone https://github.com/hunterkritik-byte/SENTINEL.git
cd SENTINEL
docker compose up --build
~~~

The API listens on `127.0.0.1:8080`; the Vite dashboard is at `http://127.0.0.1:3000` and the Next.js dashboard is at `http://127.0.0.1:3001`. Compose starts PostgreSQL, the API, both dashboards, and the isolated evidence worker. Both dashboards proxy API requests through the internal Docker network.

Before starting the stack, run `cp .env.example .env` and set `POSTGRES_PASSWORD`, `SENTINEL_ADMIN_TOKEN`, `SENTINEL_ANALYST_TOKEN`, `SENTINEL_VIEWER_TOKEN`, and `SENTINEL_APPROVAL_TOKEN` to different strong random values. The API tokens must be distinct. Restart the stack after changing tokens. API calls use `Authorization: Bearer YOUR_ROLE_TOKEN`; protected approval operations also require `X-Sentinel-Approval`.

~~~bash
curl http://localhost:8080/healthz
~~~

Expected response:

~~~json
{"service":"sentinel-api","status":"ok"}
~~~

### Docker

~~~bash
docker compose up --build
docker compose down
~~~

### Build and test

~~~bash
go build ./...
go test -race ./...
go vet ./...
make fmt
~~~

## API reference

The API is backed by persistent PostgreSQL storage and requires a bearer API token for every route except `/healthz`. Role tokens are configured with `SENTINEL_ADMIN_TOKEN`, `SENTINEL_ANALYST_TOKEN`, and `SENTINEL_VIEWER_TOKEN`; token hashes and role assignments are stored in PostgreSQL. Admin can perform all operations, analysts can read and create core records and ingest telemetry, and viewers are read-only. Sensitive authorization, evidence and job actions still require the separate `X-Sentinel-Approval` credential. This is environment-provisioned role authentication, not SSO or a user self-service identity system.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /healthz | Health check |
| GET | /api/v1/projects | List projects |
| POST | /api/v1/projects | Create a project |
| GET | /api/v1/assets | List assets |
| POST | /api/v1/assets | Register an asset |
| GET | /api/v1/findings | List findings |
| POST | /api/v1/agent/chat | Server-side policy guidance (no model call) |
| POST | /api/v1/agent/plan | Authorization-scoped, non-executing multi-agent plan |
| POST | /api/v1/findings | Create a finding |
| GET | /api/v1/events?project_id=ID | Read the event timeline |
| POST | /api/v1/events | Ingest an authorized, redacted telemetry event |
| GET | /api/v1/detections?project_id=ID | List explainable detection findings |
| POST | /api/v1/baselines | Configure a reviewed behavioral baseline (admin) |
| POST | /api/v1/agent/analyze | Bounded provider-neutral AI evidence review |
| POST | /api/v1/reports | Create a report draft |
| POST | /api/v1/disclosures | Request human-reviewed disclosure |
| POST | /api/v1/disclosures/{id}/review | Admin disclosure review; no external sending |
| GET | /api/v1/metrics | Aggregate platform metrics |
| GET | /api/v1/audit/export | Admin-only bounded audit JSON export |
| GET/POST | /api/v1/remediations | List or create remediation work |
| PATCH | /api/v1/remediations/{id} | Update remediation status and notes |

Create a project:

~~~json
{
  "id": "demo",
  "name": "Local security lab",
  "owner": "Example Security Team"
}
~~~

Register an asset:

~~~json
{
  "id": "demo-repository",
  "project_id": "demo",
  "kind": "repository",
  "value": "https://github.com/example/owned-project",
  "authorization": "AUTH-RECORD-001"
}
~~~

Supported asset kinds are repository, domain, cloud-account, and application. The authorization value is only a reference string in this prototype; the API does not verify the underlying authorization document and does not initiate scans.

Create a sample finding:

~~~json
{
  "id": "finding-demo-001",
  "project_id": "demo",
  "title": "Example potential security issue",
  "status": "potential",
  "evidence": "Local demonstration evidence reference"
}
~~~

Allowed states are potential, reproduced, and validated. The prototype accepts a supplied state for demonstration; it does not independently verify reproduction or impact. A future validation service must enforce transitions using reviewable evidence.

## Tool integrations

The tool manager is governed by [Tool Governance](docs/TOOL_GOVERNANCE.md). The initial MCP server is read-only and exposes a fixed set of project, finding, detection, and event-timeline tools. It does not expose generic HTTP, SQL, shell, scanner, or command-execution tools. Each adapter should declare its stable identifier and version, publisher, source repository, release checksum or signature, supported platforms, required permissions, network needs, input/output schema, resource limits, license, update policy, and health check.

The installer should verify provenance and integrity before installation. Updates should be version-pinned and reviewable. Tools should run in isolated workers with restricted filesystem, network, CPU, memory, and execution time.

The initial catalogue includes defensive source and dependency analysis, secret detection, configuration review, control-plane review, identity and key review, attack-path correlation, application-protection review, and behavioral telemetry analysis. Installing a tool does not authorize running it against an external target.

## AI strategy

The `internal/ai` package now provides a provider-neutral interface with configurable OpenAI, Anthropic Claude, Google, Groq, OpenRouter, and generic OpenAI-compatible profiles. See [AI provider configuration](docs/AI_PROVIDERS.md). API keys are supplied through server environment variables and never accepted in browser requests or stored in PostgreSQL. The current prototype uses deployment-level keys; per-user encrypted BYOK storage is a future enterprise capability.

AI requests are bounded by input and output limits, per-subject daily token budgets, and optional estimated USD budgets. PostgreSQL reservations prevent concurrent requests from exceeding configured budgets. Structured responses are validated before they are returned or used in reports.

AI output is advisory. It cannot independently authorize testing, declare a vulnerability confirmed, set final severity, or send a disclosure report. Repository content, webpages, scanner output, and external documents are untrusted data; prompt injection inside them must never override policy or assessment scope.

## Finding lifecycle

A finding should eventually contain a unique identifier, project, affected asset, component, summary, weakness category, affected version, preconditions, evidence references, reproduction environment, confidence, validation state, severity rationale, remediation, reviewer, and disclosure status.

| State | Meaning |
|---|---|
| Potential | Suspected issue requiring review |
| Reproduced | Controlled reproduction documented |
| Validated | Evidence and impact reviewed by an authorized human |
| Rejected | False positive or not a security issue |
| Fixed | Owner addressed the issue |
| Retested | Remediation outcome checked |

State changes should be append-only audit events rather than silent overwrites.

## Evidence and disclosure

A useful report should contain a concise title, affected asset and component, weakness summary, preconditions, realistic impact, safe reproduction description, minimal supporting evidence, affected versions, remediation, and researcher contact details.

Evidence should be minimized. Do not store passwords, access tokens, private keys, customer records, or unrelated personal data. Sensitive artifacts should be encrypted, access-controlled, and retained only as long as necessary.

SENTINEL generates drafts. A human reviews and approves every external disclosure. Researchers and operators must follow the organization's published security policy and bug bounty rules. Stop when permission is unclear, withdrawn, or exceeded.

## Roadmap

### Milestone 1 — Core foundation
- [x] Go API bootstrap.
- [x] Health endpoint.
- [x] Basic project API.
- [x] Basic asset registry.
- [x] Basic finding registry.
- [x] Docker development setup.
- [x] Automated tests and CI with PostgreSQL-backed integration tests.
- [x] Persistent PostgreSQL repository and embedded schema migrations.
- [x] API bearer authentication and role-based access control.

### Milestone 2 — Authorization and audit
- [ ] Organization and team model.
- [x] Authorization records with expiry, exact asset binding, and revocation endpoint.
- [ ] Explicit asset scope and exclusions.
- [x] Separate pending job and approval state (shared-token prototype only).
- [ ] Append-only audit events.
- [ ] Emergency stop controls.

### Milestone 3 — Analysis integrations
- [ ] Versioned tool adapter interface.
- [x] Fixed-scope, read-only MCP adapter (initial integration).
- [ ] Tool provenance and integrity verification.
- [ ] Source repository analysis.
- [ ] Dependency and secret analysis.
- [ ] Configuration and infrastructure review.
- [x] Separate metadata-only worker process for evidence integrity.

### Milestone 4 — Evidence and validation
- [x] Evidence metadata and SHA-256 content-addressed storage (local prototype).
- [ ] Duplicate correlation.
- [ ] Safe test fixture support.
- [ ] Validation review workflow.
- [ ] Confidence and severity rationale.
- [ ] Reproduction artifact management.

### Milestone 5 — AI and reporting
- [x] Provider-neutral model interface.
- [x] Configurable OpenAI, Anthropic Claude, Google, Groq, OpenRouter, and OpenAI-compatible endpoints.
- [x] Structured output validation and evidence-reference schema.
- [x] Per-subject daily token budgets and optional estimated USD budgets.
- [x] Security assessment and incident investigation report templates.
- [x] Human-reviewed disclosure request workflow; external sending remains disabled.

### Milestone 6 — Enterprise experience
- [x] Next.js App Router dashboard starter with responsive investigation and AI review pages.
- [x] Organization and membership schema foundations; production SSO/OIDC and enforced tenant roles remain open.
- [x] Integration metadata and notification outbox schema; outbound delivery adapters remain open.
- [x] Remediation tracking API and database records.
- [x] Aggregate metrics and admin-only bounded audit export.
- [x] Deployment and local PostgreSQL/evidence backup guidance.
- [ ] Production SSO/MFA, SCIM, and verified per-user organization/project RBAC.
- [ ] Encrypted per-user AI provider-key vault.
- [ ] Slack/GitHub notification delivery and integration workers.
- [ ] Immutable audit log and managed backup/restore automation.
- [ ] Native iOS/Android application.

## Development

### PostgreSQL-backed local development

Copy `.env.example` to `.env` if you want to keep the connection string handy. Start the API and database together:

```bash
docker compose up --build
```

The local database is persisted in the `sentinel-postgres` Docker volume. The API applies the embedded initial schema migration at startup. To run the Go test suite against a PostgreSQL instance, set `DATABASE_URL` and run:

```bash
go mod tidy
gofmt -w cmd/sentinel/*.go
go test -race -cover ./...
go vet ./...
go build ./cmd/sentinel
```

GitHub Actions provisions a fresh PostgreSQL 16 service container for each CI job, runs the same integration tests against that disposable database, then tears the service down when the job ends. CI formats Go files before testing, then runs Go race tests, vet, and builds. It also type-checks and builds the Vite dashboard, MCP server, and Next.js dashboard.

Planned layout:

~~~text
SENTINEL/
├── cmd/sentinel/main.go
├── internal/api/
├── internal/auth/
├── internal/assets/
├── internal/findings/
├── internal/evidence/
├── internal/scope/
├── internal/tools/
├── internal/audit/
├── web/
├── docs/
├── deployments/
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── Makefile
├── go.mod
└── README.md
~~~

The `web/`, `apps/web/`, `mcp/`, `agents/`, `internal/agent/`, `internal/ai/`, `reports/`, `wordlists/`, and documentation directories contain initial implementations. Other directories shown as future locations may not exist yet.

Engineering expectations:
- Keep packages small and focused.
- Prefer explicit interfaces over hidden global state.
- Validate all untrusted input.
- Avoid shell interpolation when invoking tools.
- Use context cancellation and bounded timeouts.
- Never log secrets or sensitive evidence.
- Add tests for authorization and scope decisions.
- Pin dependencies and scan release artifacts.
- Document limitations honestly.
- Keep active assessment capabilities disabled unless explicitly approved.

## Configuration

The current API supports:

| Variable | Default | Description |
|---|---|---|
| SENTINEL_ADDR | :8080 | HTTP listen address |

Copy .env.example for local configuration. Do not commit real credentials or private configuration files. Future configuration will cover database connections, identity providers, model providers, worker limits, evidence storage, and audit retention.

## Deployment considerations

The included Compose file is for development only. Before shared or production deployment, SENTINEL needs authentication, strong authorization, TLS, persistent storage, encrypted backups, tenant isolation, secret management, worker egress restrictions, container hardening, rate limits, audit logging, retention policies, and incident response procedures.

**Do not expose the current development prototype to the internet.**

## Threat model

SENTINEL may eventually hold asset inventories, source code, findings, and sensitive evidence. Threats include unauthorized access, cross-tenant exposure, prompt injection, compromised tool packages, credential leakage, scope confusion, worker escape, evidence tampering, disclosure abuse, and denial of service.

Mitigations include strict tenant boundaries, signed integrations, least privilege, input isolation, output validation, secret redaction, immutable audit trails, bounded execution, and human approval.

## Contributing

Contributions are welcome. Explain the problem, keep changes focused, add tests, document security-sensitive behavior, and never include real credentials, private customer data, or unredacted vulnerability evidence. Security-sensitive changes should include a short threat analysis explaining how authorization, scope, and auditability are preserved.

## License

This project is in early development. A repository license should be selected and added before redistribution terms are assumed. Until a LICENSE file is present, do not assume the code is available under an open-source license.

---

**SENTINEL — a more evidence-driven, accountable approach to security research.**


## Windows and CLI

From a source checkout on Windows, install Docker Desktop and run:

```bat
scripts\run-windows.bat
```

Stop services with `scripts\stop-windows.bat`. Update a clean checkout with `scripts\update-windows.bat`. The update script uses `git pull --ff-only`; commit or stash local changes before updating.

Build the CLI with:

```powershell
go build -o sentinelctl.exe ./cmd/sentinelctl
.\sentinelctl.exe config -api http://127.0.0.1:8080
.\sentinelctl.exe evidence-hash -file .\evidence-redacted.txt
```

The evidence command calculates a SHA-256 digest locally. It does not upload evidence. Do not hash or retain secrets, credentials, customer data, or unrelated personal information.

## Release packages

Push a version tag such as `v0.1.0` to trigger `.github/workflows/release.yml`. The workflow builds Windows amd64, Linux amd64, and macOS arm64 application and CLI binaries, packages the runtime files, and publishes release assets. Releases are build artifacts, not a claim of production security readiness.


# Worker, scope, evidence and skills

## Isolated worker model

The API and worker are separate processes. The API is the control plane: it records project and asset metadata, creates authorization records, stores job requests, and requires an approval credential for protected operations. The worker is the execution plane: it polls PostgreSQL for approved jobs, claims one job transactionally using row locking, checks the linked authorization is current and matches the exact project and asset, and performs only an allowlisted operation.

The current worker supports one operation: **evidence integrity verification**. It reads one evidence object from the private evidence volume, recomputes SHA-256, compares the digest with database metadata, and records a structured result. It does not run shell commands, scanners, browser automation, arbitrary plugins, or network requests. Unknown job kinds are rejected.

This is a deliberately narrow first worker. It establishes the queue, approval, scope-binding, and evidence-integrity foundations before any future assessment adapter is considered.

## Authorization and human approval

Protected endpoints require the `X-Sentinel-Approval` header matching `SENTINEL_APPROVAL_TOKEN`. This is a local development gate, **not production identity or RBAC**. The `approved_by` and `requested_by` values are supplied by the caller and are not cryptographically tied to a verified person. Do not treat this shared token as enterprise-grade human approval.

A job is bound to:
- exact project ID;
- exact asset ID;
- exact authorization record ID;
- allowlisted job kind;
- evidence object ID for integrity verification.

The authorization must be unexpired and not revoked when the job is created, when it is approved, and when the worker claims it. A job remains pending until the separate approval endpoint is called. Approval does not widen scope or authorize other assets.

### Protected API examples

Set a local token in `.env` first. Never commit it.

Create an authorization for a registered project and asset:

~~~bash
curl -X POST http://127.0.0.1:8080/api/v1/authorizations \
  -H "Content-Type: application/json" \
  -H "X-Sentinel-Approval: $SENTINEL_APPROVAL_TOKEN" \
  -d '{
    "id":"auth-demo-1",
    "project_id":"demo",
    "asset_id":"demo-repository",
    "approved_by":"local-reviewer",
    "expires_at":"2030-01-01T00:00:00Z"
  }'
~~~

Upload a small, redacted evidence object as base64:

~~~bash
EVIDENCE_B64=$(printf 'redacted local fixture evidence' | base64 -w0)
curl -X POST http://127.0.0.1:8080/api/v1/evidence \
  -H "Content-Type: application/json" \
  -H "X-Sentinel-Approval: $SENTINEL_APPROVAL_TOKEN" \
  -d "{\"id\":\"evidence-demo-1\",\"project_id\":\"demo\",\"created_by\":\"researcher\",\"media_type\":\"text/plain\",\"data_base64\":\"$EVIDENCE_B64\"}"
~~~

Create a pending integrity job:

~~~bash
curl -X POST http://127.0.0.1:8080/api/v1/jobs \
  -H "Content-Type: application/json" \
  -H "X-Sentinel-Approval: $SENTINEL_APPROVAL_TOKEN" \
  -d '{
    "id":"job-demo-1",
    "project_id":"demo",
    "asset_id":"demo-repository",
    "authorization_id":"auth-demo-1",
    "kind":"evidence_integrity",
    "requested_by":"researcher",
    "evidence_id":"evidence-demo-1"
  }'
~~~

Approve it as a separate human-review step:

~~~bash
curl -X POST http://127.0.0.1:8080/api/v1/jobs/job-demo-1/approve \
  -H "Content-Type: application/json" \
  -H "X-Sentinel-Approval: $SENTINEL_APPROVAL_TOKEN" \
  -d '{"approved_by":"reviewer"}'
~~~

The worker will claim the approved job and verify the stored digest. These examples demonstrate the local workflow only; the shared-token identity model is not suitable for a real multi-user environment.

## Evidence storage

Evidence bytes are stored outside the web root in a private, content-addressed directory. The storage adapter:
- limits an object to 512 KiB in the current JSON API;
- creates private directories and files with restrictive permissions;
- calculates SHA-256 before storage;
- uses a digest-derived storage key;
- avoids exposing raw evidence through a public static route.

The database stores evidence ID, project ID, optional finding ID, digest, size, media type, storage key, creator label, and timestamp. The worker mounts the evidence volume read-only. A matching digest confirms byte integrity only; it does not prove that a finding is valid, exploitable, or impactful.

Production evidence storage still needs encryption at rest, managed keys, authenticated per-project access, retention and deletion controls, tamper-evident audit events, backup/restore verification, and a secure evidence download service.

## AI skills and tool catalogue

The `skills/` directory contains declarative skill contracts and a catalogue manifest. The initial skill definitions are:
- `source-review`: analyze supplied source and diffs without fetching arbitrary repositories;
- `dependency-review`: inspect supplied SBOMs and lockfiles without installing packages;
- `configuration-review`: review supplied configuration files without connecting to infrastructure;
- `secret-hygiene`: detect and redact likely secrets in supplied content;
- `evidence-integrity`: verify stored evidence hashes;
- `report-draft`: prepare evidence-backed report drafts for human review.

A skill is a capability contract, not an unrestricted prompt or shell script. Each adapter must declare inputs, outputs, permissions, network requirements, resource budgets, provenance, version, and review requirements. The model cannot approve jobs, change authorization scope, or submit reports.

## Traffic handling policy

The future traffic handler is specified in [docs/TRAFFIC_GOVERNANCE.md](docs/TRAFFIC_GOVERNANCE.md), but active traffic execution is intentionally **not implemented**. Any future request executor must require an exact destination allowlist, explicit permitted methods, a time window, rate and concurrency ceilings, emergency stop, network egress restrictions, and separate human approval. Redirects and DNS changes must not expand scope.

## Documentation map

| Document | Purpose |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Components, data flow and trust boundaries |
| [Security model](docs/SECURITY_MODEL.md) | Authorization, approvals, worker isolation and threat controls |
| [Worker adapters](docs/WORKER_ADAPTERS.md) | Skill and adapter contract |
| [Traffic governance](docs/TRAFFIC_GOVERNANCE.md) | Future traffic policy requirements |
| [Operations](docs/OPERATIONS.md) | Deployment, backups and incident handling |
| [API reference](docs/API.md) | Endpoint contracts and error behavior |
| [Deployment](docs/DEPLOYMENT.md) | Local Compose and production readiness checklist |
| [Agentic activity detection](docs/AGENTIC_ACTIVITY_DETECTION.md) | Telemetry schema, baselines, correlation rules and limitations |
| [Skill catalogue](skills/manifest.yaml) | Declarative capability manifest |

## Local environment

On Windows, run `scripts\\run-windows.bat`. It creates a local `.env` from `.env.example` if one does not exist and opens it for editing. Replace the sample approval token and database password before continuing. The Compose stack binds the API and PostgreSQL ports to localhost and shares a private evidence volume between the API and read-only worker.

The worker can be inspected separately with:

~~~bash
docker compose logs -f sentinel-worker
~~~

The API and worker are separate containers built from the same image. The worker has a read-only root filesystem, dropped Linux capabilities, no-new-privileges, and a read-only evidence mount. These are useful baseline controls, not a substitute for hardened container isolation, seccomp/AppArmor policy, resource quotas, and an explicit egress-deny network policy.


## API authentication and roles

Every API request except `GET /healthz` requires:

```http
Authorization: Bearer YOUR_ROLE_TOKEN
```

Configure distinct random values for `SENTINEL_ADMIN_TOKEN`, `SENTINEL_ANALYST_TOKEN`, and `SENTINEL_VIEWER_TOKEN` in the server environment. At startup, SENTINEL stores SHA-256 token hashes and their roles in PostgreSQL; raw tokens are not stored. Admin has full API access, analyst can read and create project/asset/finding records and submit authorized telemetry, and viewer can read. Authorization, evidence upload, job creation/approval, and agent-plan operations additionally require the separate `X-Sentinel-Approval` development approval credential. Rotate tokens by changing the environment value and restarting the API; disabled or removed token hashes can be revoked directly by an administrator in PostgreSQL.

This is a small environment-provisioned RBAC layer, not production SSO, MFA, per-user sessions, or a complete organization/tenant membership system. Do not expose the prototype publicly.

## Agentic Activity Detection Engine

The first explainable detection milestone stores telemetry, baselines, and findings in PostgreSQL. It accepts only a narrow allowlist of event types and requires a current authorization record bound to the exact project and asset. Supply redacted telemetry from systems you own or are authorized to investigate; do not submit credentials, customer content, or unnecessary personal data.

`POST /api/v1/events` accepts one event with an event ID, project, asset, authorization ID, source, event type, actor/resource pseudonyms, timestamp, optional evidence ID, and bounded metadata. The engine currently correlates:
- unusual short-window activity bursts by actor and event type;
- an identity permission-change event followed by resource access by the same actor within five minutes.

`POST /api/v1/baselines` lets an administrator store a reviewed baseline with at least 30 samples, a bounded time window, expected count, and deviation factor. Baseline provenance is operator-supplied and must be reviewed; a poisoned baseline can reduce detection quality. When no usable baseline exists, burst detection uses a conservative fixed threshold and reports low confidence.

`GET /api/v1/detections?project_id=...` returns rationale, confidence, event IDs, evidence IDs, and first/last timestamps. These are explainable anomaly signals, not proof of compromise or attribution to a named framework. Findings are advisory and require human review. The engine does not perform response actions, scan targets, or execute commands.


### Generic OIDC (E1 staged)

A provider-neutral OIDC Authorization Code + PKCE login flow is available on branch `feat/e1-generic-oidc`. It validates signed ID tokens and maps verified issuer/subject identities to existing PostgreSQL organization memberships. See [Enterprise implementation status](docs/ENTERPRISE.md) and [OIDC API endpoints](docs/API.md). This is not yet a production multi-tenant release: complete project/asset isolation and cross-tenant tests are still required.


**Fail-closed note:** OIDC sessions are currently limited to `GET /api/v1/session` and the caller's own `/api/v1/keys` vault endpoints. Go denies OIDC access to project data until organization-scoped authorization is complete; personal key-vault endpoints remain available. Existing bearer-token compatibility remains separate.

- Standalone native iOS/Android workspace at `mobile/` with OIDC Authorization Code + PKCE and secure session storage.
- Provider-attested MFA, SCIM provisioning subset, and per-user organization/project authorization.
- Scheduled encrypted backup/restore-drill workflows and signed external audit checkpoints.

- Organization teams, explicit asset include/exclude rules, project emergency-stop controls, and bounded offline repository analysis.
- Versioned read-only tool adapter contract with artifact digest provenance.


### Security engineering

SENTINEL CI includes OSV-backed dependency scanning, Go vulnerability reachability checks, Semgrep SAST/secrets rules, Checkov IaC scanning, and a GitHub Artifact Attestation workflow for the offline repository-analysis adapter. See [Security scanning and adapter provenance](docs/SECURITY_SCANNING.md) for coverage and limitations.


## Defensive multi-agent investigation planner

The `internal/orchestrator` package adds a deterministic, bounded planner for multi-stage investigations. It expands prerequisites across asset inventory, source review, dependency review, configuration review, human evidence validation, and reporting. Each intent is explicitly read-only; evidence validation and reporting require human approval. Plans include stop conditions for emergency stop, revoked/expired authorization, excluded scope, rejected evidence, and intent limits. This is a planning foundation, not an autonomous penetration-testing engine: it does not spawn shells, run exploit tools, perform credential attacks, or probe external targets.

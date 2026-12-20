# API Reference

All routes except `GET /healthz` require a bearer API token. Roles are environment-provisioned admin, analyst, and viewer. The current role tokens are deployment-wide development credentials, not per-user SSO identities.

## AI and reporting

- `POST /api/v1/agent/analyze` — analyst/admin. Body: `{project_id, provider?, prompt, evidence?}`. Returns validated structured advisory analysis and token/cost usage.
- `POST /api/v1/reports` — analyst/admin. Creates a report draft using `security-assessment` or `incident-investigation` template.
- `POST /api/v1/disclosures` — analyst/admin. Creates a pending disclosure review request. Does not send anything.
- `POST /api/v1/disclosures/{id}/review` — admin plus the separate approval credential. Records approve/reject only; no external submission is performed.

## Enterprise

- `GET /api/v1/metrics` — authenticated aggregate counters.
- `GET /api/v1/audit/export?limit=1000` — admin-only JSON export, maximum 5,000 records.
- `GET /api/v1/remediations?project_id=...` — list remediation items.
- `POST /api/v1/remediations` — analyst/admin creates a remediation item.
- `PATCH /api/v1/remediations/{id}` — analyst/admin updates status and notes.

## Provider configuration

See [AI Providers](AI_PROVIDERS.md). Provider keys are configured on the server; they are never accepted in request bodies or browser storage.


## OIDC session endpoints (E1 staged implementation)

- `GET /auth/oidc/login` — starts provider discovery and Authorization Code + PKCE login; redirects to the configured issuer.
- `GET /auth/oidc/callback` — consumes one-time state, exchanges the code with PKCE, validates the signed ID token and nonce, requires a verified email claim, and requires an existing active organization membership.
- `POST /auth/logout` — revokes the server-side session and clears the HttpOnly cookie.

The session cookie is opaque, HttpOnly, SameSite=Lax, Secure by default, and only its SHA-256 digest is stored in PostgreSQL. The Go middleware resolves current organization membership and role on each request. Configure the four `SENTINEL_OIDC_*` variables in `.env.example`. Do not use an HTTP issuer or redirect URL outside local development. E1 remains incomplete until all project/asset reads and writes are tenant-scoped and cross-tenant tests pass.


OIDC sessions are intentionally restricted to `GET /api/v1/session` and their own `/api/v1/keys` vault endpoints until all project and asset handlers enforce organization scope. Go returns `403` for other OIDC-authenticated API paths during this stage; legacy bearer-token authorization remains a separate compatibility flow.

## Research quality and reproducibility endpoints

- POST /api/v1/findings/correlate with {"finding_id":"..."} computes deterministic title/evidence token-overlap suggestions within the same project. It never merges findings.
- POST /api/v1/correlations/{id}/review with {"decision":"confirmed_duplicate|not_duplicate|dismissed"} records an administrator decision.
- GET /api/v1/fixtures?project_id=... lists static fixtures; POST /api/v1/fixtures stores JSON, HTTP transcript, log sample, or text fixtures (maximum 64 KiB). Fixtures are offline data only; the API does not execute them or make network requests.
- POST /api/v1/validation-reviews creates an independent review request with evidence references. POST /api/v1/validation-reviews/{id}/review requires an administrator other than the requester.
- POST /api/v1/finding-assessments records confidence, severity, impact, prerequisites and evidence-backed rationales. Assessments are human-authored; no severity is automatically inferred.
- POST /api/v1/findings/{id}/artifacts stores bounded text/JSON/HTTP transcript/log/patch artifacts (maximum 512 KiB) with SHA-256. Executable and binary artifacts are not accepted. GET lists artifact metadata.

## Per-user AI provider key vault

- POST /api/v1/keys with {"provider":"openai","key":"..."} stores an authenticated encrypted key for the current verified OIDC identity. Legacy shared-role bearer tokens are rejected for vault endpoints.
- GET /api/v1/keys returns provider and last-four metadata only.
- DELETE /api/v1/keys/{provider} removes the current principal's key.
- Configure SENTINEL_VAULT_MASTER_KEY as base64-encoded 32-byte key material from a deployment secret manager. AES-256-GCM associated data binds ciphertext to both user subject and provider. Keys are never returned by the API. AI analysis uses a user's stored key when one exists, otherwise the existing server-level provider configuration.
- This first implementation uses a deployment-held master key, not a managed KMS. Production key rotation, KMS/HSM integration, and per-user project/org authorization remain required.

## Audit chain

- GET /api/v1/audit/verify checks the sequential SHA-256 chain and database head.
- Authenticated API requests append chained records in PostgreSQL. Ordinary UPDATE/DELETE operations are rejected by a database trigger. This is tamper-evident, not immutable against a PostgreSQL superuser or infrastructure administrator; production requires externally signed/checkpointed heads and off-host retention.

## Notification outbox

- POST /api/v1/notifications accepts organization_id, one of the supported event types (finding.created, finding.reviewed, validation.completed, remediation.updated, system.alert), and a JSON payload up to 8 KiB.
- The caller must be an active org_admin or security_analyst member of that organization.
- The API queues the event; it does not deliver synchronously. The sentinel-notifier worker dispatches only through enabled Slack or GitHub integrations and records retries. External Slack/GitHub delivery is at-least-once; consumers should deduplicate downstream events when possible.

## Identity and mobile endpoints

- `GET /auth/oidc/mobile/challenge`: issue one-time state/nonce for native OIDC.
- `POST /auth/oidc/mobile/session`: exchange a verified native ID token for an opaque SENTINEL session token.
- `GET /api/v1/session`: return authenticated subject, organization, role and MFA assurance state.
- `GET /api/v1/projects/{project}/members`, `POST .../members`, `DELETE .../members/{subject}`: manage per-user project membership (administrator roles only).
- `/scim/v2/Users` and `/scim/v2/Groups`: SCIM provisioning subset; uses a dedicated bearer token rather than API-role tokens.
- `GET /api/v1/audit/head`: administrator-only current audit chain head for external signed anchoring.

MFA is enforced from provider-signed `acr` or `amr` claims. SCIM must be configured with a dedicated high-entropy token. Project data access by OIDC sessions requires an active organization membership and project membership, unless the user is an organization administrator.

## Organization teams, asset scope and emergency controls

- `GET/POST /api/v1/organizations/{organization}/teams`: list or create organization teams (organization administrators).
- `GET/POST /api/v1/teams/{team}/members`, `DELETE /api/v1/teams/{team}/members/{subject}`: manage team membership. Team members must already be active organization members.
- `GET/POST /api/v1/teams/{team}/projects`, `DELETE /api/v1/teams/{team}/projects/{project}`: assign projects mapped to the same organization.
- `GET/POST /api/v1/projects/{project}/asset-scope`, `DELETE /api/v1/projects/{project}/asset-scope/{asset}`: define exact asset include/exclude rules. Repository analysis requires an explicit include rule.
- `GET/POST /api/v1/projects/{project}/emergency-stop`: read or change the project emergency-stop state. Activation requires a reason. While stopped, project mutations are rejected; the emergency-stop endpoint remains available to an administrator to resume.
- `POST /api/v1/repository-analysis`: bounded offline static analysis of an explicitly included repository asset. Accepts at most 256 supplied files and 1 MiB total content. Detects selected credential patterns, floating dependency declarations, TLS/CORS configuration issues and container user configuration. It does not clone repositories, execute code, contact external hosts, or return secret values.

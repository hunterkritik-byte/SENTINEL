# Enterprise experience and integration boundaries

## Implemented foundations

- Next.js App Router dashboard starter under `apps/web/`; the earlier Vite dashboard remains available for compatibility.
- PostgreSQL organization, membership, project-organization, remediation, integration metadata, and notification-outbox tables.
- Read-only metrics endpoint and bounded JSON audit export endpoint.
- Remediation item create, list, and status-update API.
- Human-reviewed disclosure request records. Review approval does not send email or submit to a vendor portal.
- Provider-neutral AI interface and configurable provider profiles; see `docs/AI_PROVIDERS.md`.

## Not yet production-complete

**SSO/OIDC (E1 implementation in progress):** Generic OIDC Authorization Code + PKCE login, discovery, state/nonce checks, ID-token signature/issuer/audience/expiry validation, verified-email requirement, issuer+subject identity mapping, PostgreSQL-backed opaque sessions, and Go-side role lookup are implemented on the `feat/e1-generic-oidc` branch. Configure `SENTINEL_OIDC_ISSUER`, `SENTINEL_OIDC_CLIENT_ID`, `SENTINEL_OIDC_CLIENT_SECRET`, and `SENTINEL_OIDC_REDIRECT_URL`. The callback requires an existing active organization membership; it never auto-provisions an administrator. **E1 is not complete:** project/asset data queries are not yet consistently constrained by the session's organization, and multi-organization selection, CSRF defenses for all cookie-authenticated mutations, MFA/SCIM, and end-to-end provider tests remain. Do not expose this branch as a shared multi-tenant deployment until those controls and cross-tenant negative tests land.

**Organization roles:** Membership schema supports org_admin, security_analyst, and viewer labels, but the current API RBAC still uses environment-provisioned global admin/analyst/viewer tokens. Project-level tenant isolation is not complete.

**Notifications and integrations:** The PostgreSQL outbox, Slack incoming-webhook adapter, GitHub repository-dispatch adapter, retry records, and per-user encrypted provider-key vault foundation are implemented on this branch. Delivery is at-least-once and integration configuration remains operator-provisioned. The vault uses a deployment-held AES-256-GCM master key, not managed KMS/HSM.

**Metrics and audit exports:** `GET /api/v1/metrics` returns aggregate counters. `GET /api/v1/audit/export?limit=1000` returns at most 5,000 audit rows as JSON and requires an admin token. Audit export is not immutable or tamper-evident.

**Remediation:** `/api/v1/remediations` supports create/list/status tracking. It does not automatically change external tickets or source repositories.

## Backup and recovery

For the local Compose deployment, PostgreSQL data is in the `sentinel-postgres` named volume and evidence files are in `sentinel-evidence`. Back up both consistently. A basic logical backup can be made with:

```sh
docker compose exec -T postgres pg_dump -U sentinel -d sentinel > sentinel-postgres.sql
docker run --rm -v sentinel-evidence:/evidence:ro -v "$PWD:/backup" alpine tar -czf /backup/sentinel-evidence.tar.gz -C /evidence .
```

Restore only into a stopped, isolated environment after verifying the backup. Restore the database first, then evidence files, and verify evidence SHA-256 values. Test restores regularly. These commands are local-development guidance, not a managed backup service; production requires encrypted off-site backups, retention controls, recovery-point/recovery-time objectives, and restore drills.


## Enterprise delivery workstreams

The target architecture has one security authority: Go. PostgreSQL is the system of record. Next.js is a client experience, not an authorization layer. The OIDC implementation is currently staged on `feat/e1-generic-oidc`; it is not yet production-ready tenant isolation. Python is for offline analysis and fixture/evaluation utilities only.

The remaining enterprise workstreams are sequenced and gated in [recursive-self-improvement.md](../recursive-self-improvement.md):

1. Enforced organization/project isolation across every API route, MFA, and SCIM.
2. Managed KMS/HSM-backed envelope encryption, key rotation, and revocation.
3. Integration administration, destination verification, delivery observability, and stronger idempotency guarantees.
4. Complete Next.js remediation and report workflows.
5. Externally signed audit checkpoints, off-site retention, and managed backup scheduling/restore drills.
6. Multi-step Go-managed specialist orchestration with a relational evidence graph, bounded fan-out, and fixture-backed evaluation.

These are target requirements, not claims that production implementations already exist. Do not deploy the prototype as a multi-tenant service until identity and tenant-isolation tests pass.

### OIDC organization membership bootstrap

OIDC login does not auto-create organization memberships. An administrator must first create the organization and explicitly bind the verified identity to it. After the user completes one successful identity login (which records the issuer/subject pair), an administrator can inspect the identity and provision membership using a controlled database-admin session:

```sql
SELECT id, issuer, subject, email, email_verified
FROM oidc_identities
ORDER BY last_login_at DESC;

-- Replace both values with reviewed identifiers from the rows above.
INSERT INTO organization_members(organization_id, subject, role, status)
VALUES ('org-id', 'oidc-identity-id', 'viewer', 'active');
```

Use only `org_admin`, `security_analyst`, or `viewer` membership roles. Membership changes are authoritative in PostgreSQL and are re-read by Go on each authenticated request. Do not grant membership based on an unverified email address.

## Additional platform work in progress

### Research quality workflow

The branch adds deterministic duplicate-correlation suggestions (human confirmation required), static safe fixture storage, independent validation review records, analyst-authored confidence/severity rationales, and bounded reproduction artifact storage with SHA-256. Fixtures are data-only and are not executed. Binary and executable reproduction artifacts are rejected. No finding is silently merged, promoted, or assigned a severity by a model.

### Per-user provider keys

A user/provider key is encrypted using AES-256-GCM with subject+provider associated data. The API exposes only provider and last-four metadata. Configure SENTINEL_VAULT_MASTER_KEY with a base64-encoded 32-byte secret from a deployment secret manager. This is an encrypted vault foundation, but not managed KMS/HSM integration. Rotation/re-encryption, access revocation across all providers, and tenant-scoped key authorization remain required. Never commit the master key.

### Slack and GitHub notifications

The sentinel-notifier process consumes the PostgreSQL outbox and records deduplicated delivery records with at-least-once external delivery semantics. Supported adapters are Slack incoming webhooks and GitHub repository dispatch. Integration metadata is provisioned in integration_configs; secret_reference must name an environment variable, not contain a secret. Slack webhook URLs are validated against hooks.slack.com; GitHub repository owner/name are validated before dispatch. Configure SENTINEL_SLACK_WEBHOOK and SENTINEL_GITHUB_TOKEN as deployment secrets. The notifier has outbound network access; the API and database remain on the internal backend network. Provider credentials and organization destinations must be configured by an administrator. Delivery is not enabled until a matching enabled integration row exists.

Example integration metadata (run only through a controlled database administrator session):

```sql
INSERT INTO integration_configs(id, organization_id, provider, display_name, enabled, secret_reference, settings)
VALUES
('slack-primary', 'org-id', 'slack_webhook', 'Security notifications', true, 'SENTINEL_SLACK_WEBHOOK', '{}'::jsonb),
('github-primary', 'org-id', 'github', 'GitHub repository dispatch', true, 'SENTINEL_GITHUB_TOKEN',
 '{"owner":"example-org","repo":"security-ops","event_type":"sentinel-alert"}'::jsonb);
```

The outbox must be populated by trusted Go workflows. The worker does not accept arbitrary callback URLs, shell commands, or user-supplied network destinations.

### Audit chain and backup utilities

Authenticated API requests append SHA-256 chained records. GET /api/v1/audit/verify validates the chain. Database triggers reject ordinary updates/deletes, but a database superuser can still alter the table or triggers; use external signed checkpoints and off-host immutable retention for production.

scripts/backup-encrypted.sh creates age-encrypted PostgreSQL and evidence archives plus an encrypted checksum manifest. scripts/verify-backup.sh verifies checksums and archive structure. scripts/restore-backup.sh restores only after an explicit confirmation string and requires a pre-created empty evidence directory. These utilities are building blocks, not a hosted managed-backup service: scheduling, remote object storage, retention, KMS-backed encryption, monitoring, and regular restore drills must be configured by the deployment operator.

### Native mobile starter

The standalone `mobile/` workspace contains an Expo/React Native iOS/Android starter with a project overview and device secure storage for a development bearer token. Native OIDC public-client flow, MFA, push notifications, app attestation, signing, and store release are not complete. Do not use production credentials in the starter.

## Still not production-complete

- OIDC session tenant scoping and per-project RBAC across every API handler.
- MFA enforcement and SCIM user/group provisioning.
- Managed KMS/HSM-backed provider-key encryption and key rotation.
- Provider administration UI, destination verification UI, and end-to-end delivery tests.
- Externally anchored audit checkpoints and managed off-site backup scheduling.
- Native mobile OIDC and release hardening.

## Identity and tenant authorization hardening

The branch now includes provider-attested MFA checks for web and native OIDC sessions. MFA is required by default; configure `SENTINEL_OIDC_MFA_ACR` to pin an exact assurance context, or leave it empty to accept an explicit provider AMR value of `mfa`, `otp`, `hwk`, or `swk`. A password-only `pwd` claim is not sufficient. The IdP must actually enforce MFA and issue the configured assurance claim; the application cannot create MFA assurance itself.

SCIM provisioning is available under `/scim/v2/Users` and `/scim/v2/Groups`, protected by a dedicated `SENTINEL_SCIM_BEARER_TOKEN`. Provisioned users are bound to the configured OIDC issuer and IdP subject; SCIM group membership maps to organization roles. The current SCIM implementation is a bounded provisioning subset (user create/active update and group create/full membership replacement), not yet a complete SCIM 2.0 implementation with filtering, pagination, all PATCH operations, discovery schemas, or bulk operations. SCIM should be tested against the intended identity provider before production certification.

Projects are explicitly mapped to organizations and have per-user `project_admin`, `security_analyst`, or `viewer` memberships. Organization administrators can access projects in their organization; other members need an active project membership. OIDC project lists, assets, findings, events, detections, fixtures, remediation records and artifact routes are scoped through the selected organization/project. Project membership administration is exposed under `/api/v1/projects/{project}/members`. Existing projects need an explicit `project_organizations` mapping and project membership bootstrap before OIDC users can access them. Multi-organization selection at login is not implemented; the current OIDC flow selects the first active organization membership.

Native mobile uses Authorization Code + PKCE with a public OIDC client. Configure `SENTINEL_OIDC_MOBILE_CLIENT_ID` and register the `sentinel://oauthredirect` callback at the identity provider. The API validates the ID token, one-time state/nonce, issuer, audience, signature, expiry, verified email and MFA assurance. The returned opaque SENTINEL session token is stored in iOS Keychain / Android Keystore via Expo SecureStore. Do not embed an OIDC client secret in the native app.

## External audit anchoring and automated recovery

The API exposes an administrator-only audit chain head at `GET /api/v1/audit/head`. The scheduled `.github/workflows/audit-anchor.yml` workflow signs the sequence/hash pair with an Ed25519 private key and uploads the signed checkpoint to S3 using short-lived AWS credentials. Configure the AWS role, region, bucket, API URL, admin token and signing key secrets/variables. The S3 bucket must have versioning and Object Lock default retention configured separately; without WORM retention, an account administrator could still replace stored objects.

The scheduled `.github/workflows/backup.yml` workflow runs on a dedicated `sentinel-backup` self-hosted runner with PostgreSQL network access and a read-only evidence mount. It creates age-encrypted PostgreSQL/evidence archives, verifies them, and uploads them to S3 with KMS server-side encryption. The manual `.github/workflows/restore-drill.yml` downloads a selected backup and restores only to the separately configured disposable restore database/evidence directory. Configure the runner label, AWS OIDC role, S3 bucket, age recipient/identity and database URLs before enabling these workflows. Bucket lifecycle and Object Lock retention must be configured outside GitHub Actions.

## Organization teams, scope and emergency stop

Organizations can own teams. Team membership is restricted to active organization members; teams can be assigned only to projects mapped to their organization. Team roles map to project-level permissions and are re-evaluated at request time. Organization administrators manage teams and project assignments.

Asset scope is explicit and bound to an exact registered asset. Each project/asset pair has one `include` or `exclude` decision. Repository analysis refuses to run without an explicit include rule. The current scope API does not support wildcard hostnames, CIDR ranges, nested repository path scopes or expiry windows; those are intentionally not inferred.

Project emergency stop requires an administrator and a reason. When active, mutating project requests return HTTP 423. The administrator can resume through the same emergency-stop endpoint. This is a control-plane stop for API-mediated mutations; operators must separately disable external integrations and any independently running worker processes during incident response.

## Versioned source analysis

A versioned, read-only adapter contract is available in `internal/tooladapter`. Registration requires interface version `v1`, a SHA-256 artifact digest, and an adapter that declares itself read-only and without network access. The initial offline repository analyzer is in `internal/repoaudit` and is exposed through `POST /api/v1/repository-analysis`. It analyzes only caller-supplied source snapshots for selected secret patterns, floating dependency declarations, TLS verification settings, wildcard CORS and container user configuration. Findings contain path/line and content digests, never raw credential values. This is a bounded initial ruleset, not a complete SAST, SCA, secret-scanning or IaC product; lockfile-aware dependency advisories and verified adapter artifact signing remain future work.


## SCA, SAST, IaC and adapter provenance

See [docs/SECURITY_SCANNING.md](SECURITY_SCANNING.md) for OSV-backed dependency advisory scanning, Go vulnerability reachability, Semgrep SAST/secrets checks, Checkov infrastructure scanning, and GitHub Artifact Attestation enforcement before adapter registration. npm lockfiles are currently generated in CI rather than committed, so reproducible dependency pinning remains an explicit follow-up.


## Defensive multi-agent investigation planner

The `internal/orchestrator` package adds a deterministic, bounded planner for multi-stage investigations. It expands prerequisites across asset inventory, source review, dependency review, configuration review, human evidence validation, and reporting. Each intent is explicitly read-only; evidence validation and reporting require human approval. Plans include stop conditions for emergency stop, revoked/expired authorization, excluded scope, rejected evidence, and intent limits. This is a planning foundation, not an autonomous penetration-testing engine: it does not spawn shells, run exploit tools, perform credential attacks, or probe external targets.

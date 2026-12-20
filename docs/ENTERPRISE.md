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

**Notifications and integrations:** Integration metadata and a notification outbox exist. No outbound delivery worker or provider credential vault is implemented. Do not put webhook secrets into settings JSON; use secret references from a future managed secret store.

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

The six workstreams are sequenced and gated in [recursive-self-improvement.md](../recursive-self-improvement.md):

1. Verified OIDC/SSO identity and enforced organization/project isolation.
2. Envelope-encrypted per-user AI provider credentials backed by a managed KMS.
3. Real notification adapters backed by the existing outbox, with destination verification and idempotent delivery.
4. Complete Next.js remediation and report workflows.
5. Tamper-evident audit checkpoints plus encrypted, tested database/evidence backups.
6. Isolated Go-managed specialist runtime, initially read-only and fixture-backed.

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

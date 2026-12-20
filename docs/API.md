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


OIDC sessions are intentionally restricted to `GET /api/v1/session` until all project and asset handlers enforce organization scope. Go returns `403` for other OIDC-authenticated API paths during this stage; legacy bearer-token authorization remains a separate compatibility flow.

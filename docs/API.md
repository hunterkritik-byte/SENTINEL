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

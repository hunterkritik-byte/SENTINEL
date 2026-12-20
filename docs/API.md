# API Reference

Base URL: `http://127.0.0.1:8080`. All API routes except `GET /healthz` require an API bearer token.

## Authentication and roles

Send `Authorization: Bearer YOUR_TOKEN`. Configure distinct `SENTINEL_ADMIN_TOKEN`, `SENTINEL_ANALYST_TOKEN`, and `SENTINEL_VIEWER_TOKEN` environment values. On startup, SENTINEL stores SHA-256 hashes in PostgreSQL and disables previously seeded environment tokens before enabling the configured values.

| Role | Permissions |
|---|---|
| admin | All API operations |
| analyst | Read APIs; create projects, assets and findings; ingest authorized telemetry |
| viewer | Read-only APIs |

Authorization creation, agent planning, job creation/approval, and evidence upload additionally require `X-Sentinel-Approval`. This second credential remains a local development approval gate, not verified reviewer identity or production separation of duties. Roles are global in this prototype; project-level tenant isolation and SSO are not implemented.

## Endpoints

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/healthz` | public | Database health |
| GET/POST | `/api/v1/projects` | viewer / analyst | List/create projects |
| GET/POST | `/api/v1/assets` | viewer / analyst | List/register assets |
| GET/POST | `/api/v1/findings` | viewer / analyst | List/create findings |
| POST | `/api/v1/agent/chat` | admin | Policy-only assistant |
| POST | `/api/v1/agent/plan` | admin + approval token | Build a non-executing agent plan |
| POST | `/api/v1/authorizations` | admin + approval token | Create exact project/asset authorization |
| POST | `/api/v1/authorizations/{id}/revoke` | admin + approval token | Revoke authorization |
| POST | `/api/v1/jobs` | admin + approval token | Create pending evidence-integrity job |
| POST | `/api/v1/jobs/{id}/approve` | admin + approval token | Approve pending job |
| POST | `/api/v1/evidence` | admin + approval token | Upload redacted evidence |
| GET | `/api/v1/events?project_id=ID` | viewer | Read the event timeline (up to 500 events) |
| POST | `/api/v1/events` | analyst | Ingest authorized telemetry |
| GET | `/api/v1/detections?project_id=ID` | viewer | List explainable findings |
| POST | `/api/v1/baselines` | admin | Configure a reviewed behavior baseline |

## Telemetry event

`POST /api/v1/events` requires a current authorization matching the exact project and asset. Allowed event types are documented in [Agentic Activity Detection](AGENTIC_ACTIVITY_DETECTION.md). Events are redacted inputs; metadata is treated as untrusted data. Optional evidence references must belong to the same project.

## Behavioral baseline

`POST /api/v1/baselines` requires at least 30 samples, a supported event type, a 1–86400 second window, a non-negative expected count, and a deviation factor between 1 and 100. Baseline provenance is operator-supplied and must be reviewed.

## Authorization object

`POST /api/v1/authorizations` accepts `id`, `project_id`, `asset_id`, `approved_by`, and future `expires_at`. The asset must belong to the specified project. Revocation prevents new jobs and causes pending or approved jobs tied to that authorization to expire.

## Job object

Only `evidence_integrity` is currently accepted. A job includes `id`, `project_id`, `asset_id`, `authorization_id`, `kind`, `requested_by`, and `evidence_id`. Creation sets status to pending. The separate approval endpoint changes it to approved. The worker rechecks authorization and evidence project binding before processing.

## Evidence upload

Evidence upload accepts base64 bytes and metadata. The current maximum is 512 KiB. Upload redacted, non-sensitive test artifacts only. The API returns the evidence ID, byte count, media type, and SHA-256 digest; it does not return raw evidence bytes.

## Error behavior

- 400: malformed JSON, missing fields, invalid event type, invalid baseline, or invalid evidence data.
- 401: missing or invalid API bearer token.
- 403: role denied, missing/invalid approval token, or scope mismatch.
- 404: missing project, asset, finding, or evidence reference.
- 409: duplicate ID or invalid job state transition.
- 500: unexpected server error.

## Security limitations

This is not a production identity system. It has no SSO, MFA, individual user lifecycle, project-level membership enforcement, tenant isolation, or cryptographic reviewer identity. The environment role tokens are hashed in PostgreSQL, but the raw token values are supplied through server environment configuration. The shared approval token is an additional development gate. Do not expose the prototype publicly.

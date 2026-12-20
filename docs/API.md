# API Reference

Base URL: `http://127.0.0.1:8080`. The current API is a local prototype. Project, asset, finding, and chat endpoints are not authenticated. Protected authorization, job, approval, and evidence endpoints require `X-Sentinel-Approval` matching `SENTINEL_APPROVAL_TOKEN`.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | Database health |
| GET/POST | `/api/v1/projects` | List/create projects |
| GET/POST | `/api/v1/assets` | List/register assets |
| GET/POST | `/api/v1/findings` | List/create findings |
| POST | `/api/v1/agent/chat` | Policy-only assistant |
| POST | `/api/v1/authorizations` | Create exact project/asset authorization |
| POST | `/api/v1/authorizations/{id}/revoke` | Revoke authorization |
| POST | `/api/v1/jobs` | Create pending evidence integrity job |
| POST | `/api/v1/jobs/{id}/approve` | Approve pending job |
| POST | `/api/v1/evidence` | Upload redacted evidence |

## Authorization object

`POST /api/v1/authorizations` accepts `id`, `project_id`, `asset_id`, `approved_by`, and future `expires_at`. The asset must belong to the specified project. Revocation prevents new jobs and causes pending or approved jobs tied to that authorization to expire.

## Job object

Only `evidence_integrity` is currently accepted. A job includes `id`, `project_id`, `asset_id`, `authorization_id`, `kind`, `requested_by`, and `evidence_id`. Creation sets status to pending. The separate approval endpoint changes it to approved. The worker rechecks authorization and evidence project binding before processing.

## Evidence upload

Evidence upload accepts base64 bytes and metadata. The current maximum is 512 KiB. Upload redacted, non-sensitive test artifacts only. The API returns the evidence ID, byte count, media type, and SHA-256 digest; it does not return raw evidence bytes.

## Error behavior

- 400: malformed JSON, missing fields, invalid job kind, invalid evidence data.
- 403: missing/invalid approval token or scope mismatch.
- 404: missing project, asset, or finding.
- 409: duplicate ID or invalid job state transition.
- 500: unexpected server error.

## Authentication limitation

The shared approval token is a development-only gate. It does not establish individual identity, roles, organization membership, or separation of duties. The caller-supplied `approved_by` field is an audit label only. Production use requires authenticated identities, project-level RBAC, reviewer roles, and an append-only audit trail.

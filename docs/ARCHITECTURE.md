# SENTINEL Architecture

## Current direction

SENTINEL is an authorization-first security research workspace. The API is the control plane; worker processes are a separate execution plane; PostgreSQL stores durable state; evidence bytes live in a private filesystem/object-storage adapter.

```text
Browser / CLI
    |
    v
HTTP API ---- Identity and RBAC (required before shared deployment)
    |
    +---- Projects / Assets / Findings
    |
    +---- Authorization and Approval Records
    |
    +---- Job API ---- PostgreSQL queue
    |                      |
    |                      v
    |                 Worker process
    |                      |
    |               Allowlisted adapters
    |                      |
    +---- Evidence API ---- Private evidence store
                               |
                               v
                         SHA-256 metadata
```

## Trust boundaries

1. Browser and CLI input is untrusted.
2. Repository files, model output, tool output, and documents are untrusted data, never policy.
3. API process owns authorization decisions and persists approval provenance.
4. Worker receives only a job identifier and rechecks authorization from the database before processing.
5. Evidence storage is private and is not mounted into the web root.
6. No worker adapter may silently widen scope or select a new target.

## Worker contract

A worker adapter must declare a stable name, version, accepted input schema, output schema, capabilities, maximum runtime, maximum memory, and whether network access is required. Default network access is disabled.

The first worker release supports only local evidence-integrity and metadata-review tasks. It does not launch scanners, run shell commands, browse targets, or send traffic to external systems.

Jobs must be tied to one project, one registered asset, and one unexpired, non-revoked authorization record. Human approval is mandatory and is recorded with the approving identity and timestamp. The worker repeats the scope check immediately before claiming work.

## Approval lifecycle

`pending -> approved -> running -> completed`

A reviewer may reject a pending job. Expired or revoked authorizations cause jobs to be marked expired or rejected. Approval is not transferable between assets, projects, job kinds, or authorization records.

## Evidence lifecycle

Evidence bytes are written to a private content-addressed store. Metadata records project, optional finding, SHA-256, byte count, media type, storage key, creator, and creation time. Evidence is immutable in the initial design; corrections create a new object. Secrets and personal/customer data must be redacted before upload.

## Production hardening still required

- Authentication, RBAC, tenant isolation and service identity.
- Database-backed append-only audit events.
- Encrypted object storage and key management.
- Quotas, retention and deletion workflows.
- Worker container isolation, seccomp, read-only mounts and cgroups.
- Signed adapter catalogue and supply-chain verification.
- Observability, incident response and backup/restore tests.

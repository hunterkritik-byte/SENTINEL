# Deployment Guide

## Local Compose

The development Compose stack runs PostgreSQL, the HTTP API, and a separate worker. The API port is published only on localhost. PostgreSQL and worker/API traffic use an internal Docker network. Evidence data is stored in a named volume; the worker mounts it read-only.

The API and worker containers use a non-root UID, read-only root filesystem, dropped Linux capabilities, no-new-privileges, and resource limits. These controls are a baseline for local development, not a certification of isolation.

## Required local configuration

Copy `.env.example` to `.env` and replace the sample values:
- `POSTGRES_PASSWORD`: unique local database password;
- `SENTINEL_APPROVAL_TOKEN`: long random local token.

Never commit `.env`. The token must not be placed in browser JavaScript, query strings, screenshots, logs, or shell history. For a real deployment, use a secret manager and per-user authentication rather than a shared token.

## Production architecture checklist

Before a shared deployment:
1. Add OIDC/SSO and strong session management.
2. Enforce organization, project, and asset RBAC on every route and database query.
3. Replace caller-supplied actor labels with verified identity claims.
4. Use a separate worker service account and narrowly scoped database grants.
5. Apply seccomp/AppArmor, cgroups, process limits, disk quotas, and deny-by-default egress.
6. Encrypt evidence at rest with managed keys and rotate keys safely.
7. Add immutable audit events for approvals, job claims, evidence access, and revocation.
8. Add backup/restore drills and evidence retention/deletion workflows.
9. Add metrics, structured redacted logs, alerting, and incident response procedures.
10. Pin and verify worker adapters and release artifacts.
11. Add migrations with checksums and transactional migration tracking.
12. Add security testing for tenant isolation, authorization bypass, race conditions, and worker failure recovery.

## Availability and recovery

The current worker marks a job running before processing. A production worker needs a lease/heartbeat and recovery policy for abandoned jobs after process crashes. Retry policy must distinguish transient storage failures from permanent integrity mismatches. Jobs must be idempotent, and a reviewer must be able to cancel pending work.

## Production readiness

Do not expose the current API to the public internet. The current shared-token gate is not production authentication, and the worker is only an evidence-integrity processor. No active traffic testing is implemented.

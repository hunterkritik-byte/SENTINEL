# Deployment Guide

## Local Compose

The development Compose stack runs PostgreSQL, the HTTP API, the original Vite dashboard, the Next.js App Router dashboard, and a separate worker. Ports are published only on localhost: API 8080, Vite dashboard 3000, Next.js dashboard 3001. Both web frontends proxy API requests over the internal Docker network. PostgreSQL and worker/API traffic use an internal Docker network. Evidence data is stored in a named volume; the worker mounts it read-only.

The API, worker, and web containers use read-only root filesystems, dropped Linux capabilities, no-new-privileges, and resource limits. The API and worker use non-root UIDs; the web containers use constrained runtimes. These controls are a baseline for local development, not a certification of isolation.

## Required local configuration

Copy `.env.example` to `.env` and replace sample values:
- `POSTGRES_PASSWORD`: unique local database password;
- `SENTINEL_APPROVAL_TOKEN`: long random local approval token;
- `SENTINEL_ADMIN_TOKEN`, `SENTINEL_ANALYST_TOKEN`, and `SENTINEL_VIEWER_TOKEN`: distinct long random API role tokens.

AI is optional. See [AI Providers](AI_PROVIDERS.md) for OpenAI, Anthropic Claude, Google, Groq, OpenRouter, and custom OpenAI-compatible profiles. Provider keys remain server-side. Never commit `.env`.

## Production architecture checklist

Before a shared deployment:
1. Add OIDC/SSO, verified identity claims, strong sessions, MFA, and account lifecycle.
2. Enforce organization, project, and asset RBAC on every route and database query.
3. Replace caller-supplied actor labels with verified identity claims.
4. Add a managed encrypted secret vault for per-user/provider API keys.
5. Use separate service accounts and narrowly scoped database grants.
6. Apply seccomp/AppArmor, cgroups, process limits, disk quotas, and deny-by-default egress.
7. Encrypt evidence at rest with managed keys and rotate keys safely.
8. Add immutable audit events for approvals, job claims, evidence access, and revocation.
9. Add notification delivery adapters with retries, signing, allowlisted destinations, and secret references.
10. Add encrypted off-site backups and recovery drills for PostgreSQL and evidence storage.
11. Add security testing for tenant isolation, authorization bypass, race conditions, and worker recovery.
12. Pin and verify worker adapters and release artifacts.

## Backup and recovery

PostgreSQL data is in the `sentinel-postgres` named volume and evidence files are in `sentinel-evidence`. Back up both consistently. A basic local logical backup:

```sh
docker compose exec -T postgres pg_dump -U sentinel -d sentinel > sentinel-postgres.sql
docker run --rm -v sentinel-evidence:/evidence:ro -v "$PWD:/backup" alpine tar -czf /backup/sentinel-evidence.tar.gz -C /evidence .
```

Restore only into a stopped, isolated environment after verifying the backup. Restore the database first, then evidence files, and verify evidence SHA-256 values. Test restores regularly. These commands are local-development guidance, not a managed backup service.

## Production readiness

Do not expose the current API to the public internet. Organization tables are groundwork only; OIDC/SSO, project-level tenant enforcement, per-user provider-key vault, external notification delivery, immutable audit logs, and managed backups are not implemented. No active traffic testing is implemented.

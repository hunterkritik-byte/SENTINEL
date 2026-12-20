# Operations Guide

## Local development

Start PostgreSQL and the API with Docker Compose. Evidence storage should be configured to a private writable directory outside the web root. Do not mount evidence directories into a static file server.

## Worker operations

Run the API and worker as separate identities and processes. The API creates jobs; a reviewer approves; the worker claims approved jobs and checks authorization again. Workers should have no outbound network route for the initial local-only adapters.

## Evidence backup

Back up database metadata and evidence objects as a coordinated set. Verify restore integrity by recomputing SHA-256 values. Restrict backups and logs because they may contain sensitive security findings.

## Incident response

Disable worker claims first, revoke affected authorization records, rotate exposed credentials, preserve relevant audit metadata, and review evidence access. Do not delete audit records during incident triage.

## Deployment warning

The current prototype does not yet include complete authentication, tenant isolation, encryption key management, or production-grade audit trails. Do not deploy it for multi-user or internet-facing use.

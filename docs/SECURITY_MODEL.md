# Security Model and Authorization Rules

## Fail-closed requirements

The platform must deny work if any required authorization detail is missing, expired, revoked, mismatched, or ambiguous. A project name or free-form authorization reference is not proof of permission.

An authorization record binds:
- one project;
- one registered asset;
- approving person or service identity;
- approval timestamp;
- expiration timestamp;
- revocation state.

A job binds to the exact project, asset, authorization record, and allowlisted job kind. It cannot be retargeted after approval.

## Human approval

Job creation is not approval. Approval must be a separate authenticated action by a reviewer with permission to approve that project. The system records who approved and when. Any change to asset, job kind, or authorization requires a new job and a new approval.

## Worker safety

Workers are separate processes with least privilege. They must:
- receive job IDs, not arbitrary command strings;
- use an allowlisted adapter registry;
- reject unknown job kinds and unknown input fields;
- enforce time, memory, disk, and output limits;
- default to no network;
- avoid shell execution and dynamic code loading;
- re-check authorization at claim time;
- stop on revocation, cancellation, timeout, or policy failure;
- emit structured, redacted audit results.

## Traffic handling

A traffic handler is not enabled by default. Before any future active assessment, the platform must require a separate authorization capability, exact destination allowlist, approved request profile, rate ceiling, time window, emergency stop, and human approval. Redirects and DNS resolution must not expand scope. This repository's initial worker does not make network requests.

## Evidence handling

Evidence should be minimal, redacted, encrypted at rest, access-controlled, integrity checked, and retained only as long as necessary. Never upload credentials, private keys, session cookies, customer records, or unrelated personal data. Hashes prove byte consistency, not the truth or impact of a finding.

## Threats

| Threat | Required control |
|---|---|
| Scope confusion | Exact project/asset/authorization binding |
| Stale approval | Expiry and revocation check at claim time |
| Prompt injection | Treat content as data; policy is server-owned |
| Malicious adapter | Signed catalogue and isolated execution |
| Evidence tampering | Content hash and immutable object key |
| Cross-project access | Authentication, RBAC and tenant filtering |
| Worker compromise | Separate identity, least privilege, resource limits |
| Unintended traffic | Network disabled by default |

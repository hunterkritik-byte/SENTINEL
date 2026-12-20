# ARTEX-informed defensive monitoring playbook

This playbook translates the supplied ARTEX threat description into defensive telemetry and response requirements for SENTINEL. It does not provide instructions for operating ARTEX or reproducing intrusions.

## Core analytic principle

Do not rely on one user-agent, source address, tool signature, or isolated request. The more durable signal is a correlated sequence: unusually dense request bursts, rapid retries or path variation, transitions between discovery and access events, and follow-on identity or host activity. Common automation can produce similar signals, so detections should generate reviewable leads rather than automatic attribution.

## Telemetry to collect

- Web and API gateway request logs: timestamp, source, authenticated principal, host, route, method, response class, user agent, request identifier, and rate-limit outcome.
- WAF events: rule identifier, action, matched category, and correlated request ID.
- Endpoint process telemetry: parent/child process relationship, signer/hash, command-line metadata subject to privacy controls, and network connection metadata.
- File integrity events for web roots and application deployment directories.
- Identity sign-in and audit events, including workload/service-principal activity.
- Cloud control-plane events for application credential changes, role assignments, secret-store access, and resource configuration changes.
- Database audit events for privileged schema changes and unusual bulk access.

Absence of an alert is not evidence of absence when the relevant logs were not enabled or retained.

## Behavioral detection families

### 1. Machine-speed web activity

Correlate request volume, distinct routes, repeated variations, response outcomes, and authenticated identity over short windows. Suppress known health checks and approved scanners by identity and change window, not only by IP. A default or suspicious user-agent is supporting context, not a standalone verdict.

### 2. Web process spawning and file changes

Review web/application server processes that unexpectedly launch command interpreters or download utilities. Correlate with new or modified executable/script content in web-accessible paths and deployment directories. Compare against approved release and maintenance activity.

### 3. Sensitive-file access

Alert on unusual process access to credential/configuration locations and correlate with process ancestry, user identity, host role, and subsequent outbound connections. Do not collect or expose secret contents in alert payloads; record metadata and preserve evidence under access control.

### 4. Identity and cloud control-plane changes

Correlate service-principal sign-ins across applications with failed and successful authentication, unexpected client properties, credential additions, permission grants, and privileged role changes. Prioritize changes made by identities that do not normally administer applications.

### 5. Lateral movement and containment signals

Correlate unusual remote-service authentication, privileged identity activity, and new access paths across hosts. Containment actions must follow the organization's incident-response approvals and documented automation policy.

## Triage workflow

1. Confirm telemetry coverage and time synchronization.
2. Group events by identity, host, application, and time window.
3. Establish baseline and approved automation/change context.
4. Build an evidence timeline with immutable event references and hashes.
5. Determine whether the behavior is benign automation, suspicious activity, or confirmed compromise.
6. Escalate high-confidence identity, secret-store, or privileged-role changes to the incident-response owner.
7. Preserve evidence, rotate or revoke affected credentials through approved procedures, and validate containment.
8. Record analyst rationale and remediation ownership; do not auto-attribute a campaign from generic tooling indicators.

## Mitigation themes

- Reduce internet-facing exposure and remove unused services.
- Enforce MFA, phishing-resistant authentication for administrators, and workload identity protections.
- Apply least privilege to users, service principals, and managed identities.
- Store secrets in managed secret systems; scan repositories and invalidate exposed credentials.
- Rate-limit and protect APIs with object-level authorization and WAF controls.
- Restrict outbound connections from internet-facing servers.
- Monitor web roots, privileged identity changes, cloud secret stores, and service-principal activity.
- Use endpoint protection and automated containment only with tested, organization-approved response policies.
- Maintain tested backups and incident-response restore procedures.

## SENTINEL implementation mapping

| Defensive capability | SENTINEL foundation | Remaining work |
|---|---|---|
| Event ingestion and correlation | PostgreSQL event records and behavioral analytics | Production connectors, schema normalization, coverage monitoring |
| Evidence graph | Project/asset/finding records and artifact hashes | Provenance edges, graph versioning and query APIs |
| Analyst review | Validation review and severity rationale | Review queues, assignment, SLA and escalation |
| Response workflow | Remediation records and notification outbox | Approved response integrations and operator controls |
| Audit | Hash-chained audit records | External signed checkpoints and immutable off-site retention |
| Agent loop | Policy-only chat and authorization-checked planning endpoint | Durable scheduler, leases, safe adapter registry and cancellation |

## Reference framework

Map observations to MITRE ATT&CK only when evidence supports the mapping. Relevant broad categories in the supplied source include reconnaissance, exploitation of public-facing applications, valid accounts, command and scripting interpreters, web shells, cloud credential access, account discovery, remote services, and data collection. Technique mapping is descriptive context, not proof of actor identity or intent.

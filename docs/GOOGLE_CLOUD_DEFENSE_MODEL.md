# Google Cloud Five-Layer Defensive Model

This document translates the supplied Google Cloud threat-intelligence material into a defensive product model for SENTINEL. It is not a playbook for reproducing attacker tradecraft.

## 1. Protect control planes

Review supplied inventories and configuration exports for publicly exposed or weakly protected administrative interfaces, CI/CD systems, source-control settings, cloud management APIs, backup consoles, identity administration, and deployment systems.

SENTINEL capabilities:
- Control-plane inventory and ownership tracking.
- Review of access restrictions and MFA policy evidence.
- CI/CD and repository permission review.
- Detection of missing administrative audit coverage.
- Recommendations for private access paths and privileged workstation controls.

## 2. Restrict identities and keys

Review workload identities with the same care as privileged human identities.

SENTINEL capabilities:
- Redacted secret and token hygiene review.
- Service-account ownership and lifecycle checks.
- IAM least-privilege analysis from supplied policy exports.
- Identification of long-lived credentials and broad trust relationships.
- Guidance for workload identity federation and short-lived credentials.
- Review of unusual identity events in supplied logs.

Never submit raw credentials to an LLM or test whether a discovered credential works.

## 3. Harden configurations and reduce attack paths

Correlate weaknesses across applications, cloud policies, source code, data stores, and network trust boundaries.

SENTINEL capabilities:
- Static configuration and infrastructure-as-code review.
- Source and dependency findings correlation.
- Trust-boundary graph construction from supplied evidence.
- Identification of unnecessary service-to-service permissions.
- Review of diagnostic leakage and excessive runtime privileges.
- Defensive path-breaking recommendations.

A graph edge must identify its source evidence and whether it is observed or inferred. A theoretical path is not a confirmed exploit.

## 4. Strengthen application protections

Review legitimate application functionality that could be abused when controls are missing.

SENTINEL capabilities:
- API authorization and object-level access review.
- Rate, recipient, transaction and workflow limit review.
- Review of account creation, messaging, export and administrative workflows.
- Abuse-case modelling and safe regression-test proposals.
- Review of audit events and abuse detection coverage.

SENTINEL does not exercise live business workflows or send messages.

## 5. Detect behavioral and volumetric change

Correlate supplied telemetry across identity, control plane, data plane, endpoint and network sources.

SENTINEL capabilities:
- Authentication source and identity-velocity baselines.
- Unusual management API burst detection.
- Storage access volume and data-transfer anomaly review.
- Correlation of permission changes with subsequent resource activity.
- Detection engineering suggestions and explainable timelines.

An anomaly is a lead for investigation, not proof of compromise. Preserve source event references and explain false-positive possibilities.

## Cross-layer correlation

The strongest defensive value comes from connecting evidence across layers. For example, a policy review may identify a workload identity with broad storage permissions; a separate telemetry review may show a sudden change in storage access volume. SENTINEL can correlate those observations into a prioritized investigation hypothesis without attempting to use the identity or access the storage.

## Product boundaries

All five specialist reviews operate on supplied or explicitly connected defensive evidence. Active testing, live credential validation, exploitation, lateral movement, persistence, bulk data retrieval, and external disclosure are not agent capabilities. Any future active assessment adapter must be separately reviewed, narrowly scoped, isolated, and human-approved.

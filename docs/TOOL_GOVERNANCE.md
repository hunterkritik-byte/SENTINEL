# Tool Governance and Execution Guard

## Goal

SENTINEL tool integrations must be constrained by a central policy layer. The model, MCP client, UI, or an adapter must never be able to grant itself permission.

## Required tool manifest

Every tool adapter must declare:

- stable tool ID and version;
- owner and source/provenance;
- capability class: `read_only`, `local_analysis`, or `active_assessment`;
- accepted input schema and maximum input size;
- target type and exact scope requirements;
- network and filesystem access requirements;
- timeout, concurrency, and output-size limits;
- whether it changes state or may affect availability;
- required approval and evidence policy.

Unknown or undeclared tools are denied by default.

## Guard decision

Before dispatch, the guard validates all of the following:

1. The tool ID and version are present in the trusted manifest.
2. The caller has the required RBAC role.
3. The project and asset exist and are bound to a current, unrevoked authorization.
4. The requested target exactly matches the authorized asset. Wildcards and scope expansion are rejected.
5. The tool capability is permitted in the current deployment mode.
6. The approval record is current and created by a human principal distinct from the requester for active work.
7. Rate, concurrency, timeout, and output limits are within policy.
8. The operation is auditable and has an evidence/provenance plan.

A missing, stale, ambiguous, or unavailable authorization causes a deny decision. The model cannot approve or retry around a denial.

## Current deployment mode

The current SENTINEL prototype is in `read_only/local_analysis` mode. Its MCP interface is read-only. No live pentest adapter, shell adapter, credential tester, exploit runner, or arbitrary HTTP proxy is enabled.

The existing policy-only traffic planner validates proposed plans but does not send traffic. Do not describe it as an active scanner.

## MCP boundary

The MCP server exposes only a fixed list of SENTINEL API read operations. It does not expose generic `fetch(url)`, shell, SQL, file-write, scanner, or tool-discovery endpoints. It talks only to the configured SENTINEL API origin and forwards a preconfigured bearer token. Tool arguments cannot override the API origin or authorization header.

## Audit and failure behavior

Record tool ID, version, caller, project, asset, authorization ID, decision, timestamp, and result reference. Never log bearer tokens or raw secrets. Fail closed if the policy service, database, audit sink, or authorization lookup is unavailable.

## Future active tools

Active assessment adapters require a separate design review, explicit written scope, safe test fixture coverage, resource budgets, human approval, kill switch, and an independent authorization check immediately before execution. They must not be introduced through MCP by simply adding an unrestricted command tool.

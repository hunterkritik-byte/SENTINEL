# Worker Adapters and AI Skills

## Design

AI skills are declarative, versioned descriptions of supported workflows. A skill is not an executable prompt with unrestricted tool access. Each skill declares inputs, outputs, capabilities, risk level, required authorization, and human-review requirements.

## Initial skill catalogue

| Skill ID | Purpose | Capability | Network |
|---|---|---|---|
| `source-review` | Explain source-code patterns and review diffs | Read-only repository content | No |
| `dependency-review` | Summarize dependency inventory and advisories | Read-only SBOM/lockfiles | No |
| `secret-hygiene` | Detect likely secret material in supplied files | Read-only local files; redacted output | No |
| `config-review` | Review supplied configuration for risky settings | Read-only files | No |
| `evidence-integrity` | Recompute SHA-256 and compare metadata | Evidence read | No |
| `report-draft` | Prepare a report from approved evidence | Read approved finding data | No |
| `scope-review` | Explain whether a proposed job matches an authorization record | Metadata only | No |

These are planned interfaces, not claims that every adapter is implemented. An AI model may summarize results, but cannot approve a job or change its scope.

## Adapter manifest

A future adapter manifest should include:

- ID and semantic version;
- publisher and source repository;
- signed release/checksum;
- supported OS and architecture;
- input/output JSON schemas;
- capabilities and permissions;
- network policy;
- CPU, memory, disk, and wall-clock budgets;
- data classification and retention;
- deterministic test fixtures;
- health check and deprecation policy.

## Prompt and data handling

System policy is server-owned. User input, repository content, issue descriptions, web pages, and scanner output are untrusted. They must be passed as quoted data, not concatenated into system instructions. Structured model output must be schema-validated. Model credentials remain server-side and are never returned to browsers.

## Human review

Human approval is required before active assessment, production-impacting actions, changing scope, or external disclosure. Model confidence is not authorization.

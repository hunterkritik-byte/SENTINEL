# Dependency, code, and infrastructure security analysis

SENTINEL includes a CI security-analysis workflow at `.github/workflows/security-analysis.yml`.

## Dependency SCA and advisory matching

- OSV-Scanner checks resolved dependency manifests/lockfiles against the OSV vulnerability database.
- `govulncheck` adds Go call-graph reachability analysis for known Go vulnerabilities.
- Go module checksums are resolved before the OSV scan.
- npm lockfiles are generated from the four package workspaces (`web/`, `apps/web/`, `mcp/`, and `mobile/`) during CI and scanned by OSV.

**Lockfile caveat:** npm lockfiles are currently generated during the workflow, not committed to the repository. This gives the scan a resolved dependency graph for that run, but does not yet guarantee identical dependency resolution across builds. Committing reviewed `package-lock.json` files and a Go `go.sum` is still required for fully reproducible dependency pinning. The scanner does not claim that an advisory is exploitable; use reachability, affected-version, and application-context review.

## SAST

Semgrep runs the `p/security-audit` and `p/secrets` rulesets over the repository. The workflow fails on findings. Rules are heuristic and may produce false positives or miss vulnerabilities; review each result and add project-specific rules as coverage evolves.

## IaC and container configuration

Checkov scans supported Dockerfile, Docker Compose, Kubernetes, Terraform, and CloudFormation files. Only frameworks present in the repository produce findings. Add other IaC frameworks explicitly when the project adopts them.

## Local execution

Install the scanner tools and run:

```sh
go mod download
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.0.2
osv-scanner scan source -r .
go install golang.org/x/vuln/cmd/govulncheck@v1.1.4
govulncheck ./...
python -m pip install semgrep==1.99.0 checkov
semgrep scan --config p/security-audit --config p/secrets --error .
checkov -d . --framework dockerfile,docker_compose,kubernetes,terraform,cloudformation
```

## Signed adapter build provenance

`.github/workflows/adapter-release.yml` builds the offline `sentinel-repo-audit` artifact for `adapter-v*` tags or manual dispatch and generates a GitHub Artifact Attestation. The attestation binds the artifact digest to GitHub Actions OIDC provenance.

Before registering an adapter in Go, deployment code must call `tooladapter.VerifyGitHubAttestation` with a deployment-controlled policy:

- `Repository`: exact trusted GitHub repository, such as `hunterkritik-byte/SENTINEL`.
- `SignerWorkflow`: exact workflow identity, such as `hunterkritik-byte/SENTINEL/.github/workflows/adapter-release.yml`.
- `SourceRef`: exact approved tag or branch ref.

The verifier invokes `gh attestation verify` with the exact certificate identity (`https://github.com/{repository}/{workflow}@{source-ref}`), GitHub OIDC issuer, and the no-self-hosted-runner policy. It only accepts `refs/tags/adapter-v*` from a workflow inside the configured repository. It requires the artifact to be a regular file and hashes the exact bytes after verification. The resulting `VerifiedProvenance` has private fields; `Registry.Register` rejects absent or digest-mismatched provenance. The deployment environment must provide an authenticated GitHub CLI with permission to verify attestations. Do not accept the policy values from the adapter package, user request, or untrusted repository metadata.

## Scope and limits

These controls add SCA, SAST, IaC scanning, and build provenance gates; they are not a certification of complete security coverage. Current checks do not replace manual review, dynamic application testing, threat modeling, lockfile review, SBOM retention, signed dependency verification, or environment-specific cloud policy validation. Adapter attestation verifies origin and build provenance, not that the adapter is safe; the read-only/no-network contract and code review remain required.


## Defensive multi-agent orchestration

`internal/orchestrator` creates bounded dependency-aware plans for inventory, source, dependency and configuration review, human evidence validation, and reporting. The plan package is deterministic and read-only. It does not run commands or network probes. Human approval is required before validation and reporting intents.

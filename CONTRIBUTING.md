# Contributing to SENTINEL

Thanks for helping improve SENTINEL. Contributions should improve defensive security, explainability, reliability, accessibility, and safe operation.

## Project stack

- Go: API, worker, CLI, policy and detection core.
- PostgreSQL: durable storage, SQL migrations, and PL/pgSQL functions where database-side logic is justified.
- TypeScript/JavaScript: web UI and MCP integration.
- POSIX shell and PowerShell: developer automation and packaging.
- Python: offline analysis, fixture generation, data conversion, and supporting research tools.

Prefer the language already used by the component. Avoid adding a new runtime without a clear reason.

## Before opening a change

1. Read [SECURITY.md](SECURITY.md), [docs/TOOL_GOVERNANCE.md](docs/TOOL_GOVERNANCE.md), and the relevant architecture documentation.
2. Open an issue or discussion for major architecture, database, API, or tool-adapter changes.
3. Keep changes focused and include tests.
4. Never commit secrets, customer data, production logs, or real credentials.
5. Use synthetic fixtures or data from systems you own or are explicitly authorized to investigate.

## Database changes

- Add ordered SQL migrations under `cmd/sentinel/migrations/`; the API embeds this directory.
- Keep migrations safe to apply on an empty test database.
- Prefer additive migrations. Do not rewrite a migration already used by an environment unless the change is explicitly a pre-release correction.
- Use parameterized queries. Never concatenate untrusted input into SQL.
- Use PL/pgSQL only when transactional database-side behavior materially improves correctness; document the function and test it against PostgreSQL 16.
- Test migrations and repository behavior against a disposable PostgreSQL database.

## Go changes

Run:

```sh
gofmt -w $(find . -name '*.go' -type f)
go test -race -cover ./...
go vet ./...
go build ./cmd/sentinel ./cmd/sentinelctl ./cmd/sentinel-worker
```

## Web and MCP changes

From `web/` or `mcp/`, run `npm ci`, `npm run check`, and `npm run build` when those scripts are present. Do not add browser-side storage of long-lived production secrets. The current UI is a local-development client and must not be represented as production SSO.

## Tool integration rules

- Every adapter declares its capabilities, target types, side effects, timeout, output limits, and required approval level.
- Default to read-only and local fixtures.
- A tool may not expand project scope, mint its own authorization, approve itself, or bypass RBAC.
- No arbitrary shell execution or arbitrary URL fetching from model-generated input.
- Active or potentially disruptive checks remain disabled unless an explicit, current authorization and human approval gate exists.
- Store provenance and evidence references; redact sensitive values.

## Pull requests

Include a concise purpose, design notes, security impact, test evidence, migration notes, and screenshots for UI changes. Mark unverified checks clearly; do not claim CI passed unless the workflow is green.

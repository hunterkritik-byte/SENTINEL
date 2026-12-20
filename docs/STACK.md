# SENTINEL Technology Stack

## Runtime ownership

| Layer | Language / technology | Responsibility |
|---|---|---|
| API, worker, CLI | Go | Core service, policy checks, queue processing, API contracts |
| Persistence | PostgreSQL, SQL, PL/pgSQL | Relational data, migrations, constraints, transactional invariants |
| Web | TypeScript, JavaScript, React, Vite, Next.js App Router | Responsive investigation dashboard and AI review UI |
| MCP | TypeScript, Node.js, MCP SDK | Fixed, read-only model integration |
| Automation | POSIX shell, PowerShell | Local startup, CI helpers, packaging |
| Research utilities | Python | Offline parsing, synthetic fixtures, data conversion and analysis |

## Database standards

PostgreSQL is the system of record. Schema changes are ordered SQL migrations under `cmd/sentinel/migrations/`, embedded by the Go API and applied at startup. Use parameterized SQL and explicit transactions for multi-step invariants.

PL/pgSQL is appropriate for database-local invariants, stored procedures, and carefully reviewed aggregation logic. Do not move application authorization policy into opaque triggers. Authorization decisions must remain explicit, testable, and auditable in the application layer.

## Web and application experience

The React dashboard is responsive and usable on desktop, tablet, and mobile browsers. It is currently a web application, not a native mobile binary. The Docker Compose stack serves it through Nginx on localhost port 3000 and proxies only the API paths to the internal API service.

## Python boundary

Python utilities should operate on local files, synthetic fixtures, or approved exports. They should not become an alternate path around the Go authorization guard or the MCP allowlist.

## Cross-language contracts

Use versioned JSON API schemas. Validate all inputs at the boundary. Keep policy semantics in one documented source of truth and add cross-language contract tests when a second runtime consumes the same policy.


## Architecture ownership rule

Go is the sole enforcement point for authentication decisions, authorization, scope, agent orchestration, and tool invocation. PostgreSQL owns durable state and schema migrations. Next.js/TypeScript renders operator workflows and calls the Go API; it must not duplicate RBAC. Python is restricted to offline analysis, evaluation, fixture generation, and data conversion. Any new component must follow this boundary or document an approved architecture change.

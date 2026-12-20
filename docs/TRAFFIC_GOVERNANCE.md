# Traffic Governance and Request Policy

## Current status

SENTINEL does not send assessment traffic. The worker currently supports only evidence-integrity verification. This document defines requirements for a future traffic handler; it is not an instruction to run active tests.

## Required authorization

A future request plan must be bound to an exact registered asset and a current authorization record. Approval must explicitly identify allowed methods, request limits, time window, environment, and emergency-stop contact. Wildcards, inferred subdomains, redirects to other hosts, and DNS changes must not widen scope.

## Request policy

A future policy evaluator must reject:
- destinations outside the exact approved host and port;
- redirects or cross-origin destinations not explicitly approved;
- methods or paths not named in the approved plan;
- requests after expiry or revocation;
- concurrency or rate above the approved ceiling;
- requests when the emergency stop is active;
- any plan that could access customer data or cause service disruption.

## Isolation

Traffic execution, if ever implemented, must run in a separate worker identity and network namespace with explicit egress allowlists, short timeouts, small response limits, no ambient credentials, and an auditable request budget. Default egress is denied.

## Human control

Job creation is not permission to send traffic. A reviewer must approve the exact request plan after checking scope and safety. The worker must re-check authorization immediately before execution. Operators must be able to stop queued and running work.

## Audit

Record approval identity, authorization ID, exact destination, method, request profile, start/end time, byte counts, result category, and stop reason. Do not store secrets or sensitive response bodies.

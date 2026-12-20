# Agentic Activity Detection Engine

## Purpose and boundaries

The engine correlates redacted telemetry supplied by an authorized operator. It is designed to help investigate unusual AI-assisted activity across application and identity logs. It does not scan external targets, execute commands, attribute activity to a named framework, or take response actions.

All events must be bound to a current authorization record for the exact project and asset. Ingest only events from systems you own or are explicitly authorized to investigate. Do not submit credentials, tokens, private keys, customer content, or unnecessary personal information.

## Ingestion

`POST /api/v1/events` requires an analyst or admin bearer token. The body contains:

```json
{
  "id": "event-0001",
  "project_id": "project-demo",
  "asset_id": "asset-demo",
  "authorization_id": "auth-demo",
  "source": "redacted-cloud-audit-export",
  "event_type": "agent.action",
  "actor_key": "pseudonymous-actor-17",
  "resource_key": "resource-group-a",
  "occurred_at": "2026-12-20T08:00:00Z",
  "evidence_id": "evidence-0001",
  "metadata": {"operation_class": "administrative"}
}
```

Allowed event types are `agent.action`, `agent.retry`, `api.request`, `api.error`, `auth.denied`, `identity.permission_changed`, `resource.access`, `operation.failed`, and `operation.completed`. Metadata is untrusted input and should be minimized and redacted before ingestion.

## Baselines

An administrator may submit a reviewed baseline using `POST /api/v1/baselines`. Baselines require at least 30 samples and store an expected event count, a time window, and a deviation factor. The current implementation accepts operator-supplied summary values; it does not independently calculate or validate the baseline from raw history. Record the source and review provenance outside the API before relying on it. Baseline poisoning can hide anomalies or create false positives.

## Correlation rules

### agentic.activity_burst

Groups events by project, asset, actor pseudonym, and event type. A burst is reported when at least ten events fall inside the configured window. If a baseline with at least 30 samples exists, the threshold is the greater of ten or expected count multiplied by the configured deviation factor. Otherwise, a fixed threshold is used and confidence is low.

### identity.change_then_access

Reports a permission-change event followed by a resource-access event from the same actor pseudonym on the same project and asset within five minutes. This is a temporal relationship, not proof that the permission change caused the access or that either event was malicious.

## Findings and evidence

`GET /api/v1/detections?project_id=...` returns the rule identifier, human-readable rationale, confidence, event IDs, linked evidence IDs, and first/last observed timestamps. Findings are persisted in PostgreSQL and deduplicated by deterministic rule/event identifiers. Reviewers should inspect source logs and evidence before deciding whether an alert is meaningful.

## Known limitations

- No learned or automatically refreshed behavioral model yet.
- Baseline summaries are operator-provided and need provenance review.
- Correlation rules are intentionally small and deterministic.
- No cross-project correlation or tenant isolation.
- No automatic containment, account changes, blocking, scanning, or external network activity.
- A finding is an anomaly signal, not a confirmed incident or framework attribution.

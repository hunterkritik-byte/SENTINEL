-- Explicit asset scope/exclusions and emergency stop state.
CREATE TABLE IF NOT EXISTS project_asset_scope_rules (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  decision TEXT NOT NULL CHECK(decision IN ('include','exclude')),
  rationale TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(project_id,asset_id),
  CHECK(length(trim(asset_id)) > 0)
);
CREATE INDEX IF NOT EXISTS project_asset_scope_project_decision_idx
  ON project_asset_scope_rules(project_id,decision,created_at DESC);

CREATE TABLE IF NOT EXISTS project_emergency_stops (
  project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  stopped BOOLEAN NOT NULL DEFAULT FALSE,
  reason TEXT NOT NULL DEFAULT '',
  changed_by TEXT NOT NULL,
  changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Preserve append-only semantics for both the hash chain and legacy audit event stream.
CREATE OR REPLACE FUNCTION sentinel_reject_legacy_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit events are append-only'; END $$;
DROP TRIGGER IF EXISTS audit_events_no_update_delete ON audit_events;
CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION sentinel_reject_legacy_audit_mutation();

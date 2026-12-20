-- Research quality, safe fixture, review, artifact, vault and audit-chain foundations.
CREATE TABLE IF NOT EXISTS finding_correlations (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source_finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  candidate_finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  similarity NUMERIC(5,4) NOT NULL CHECK(similarity >= 0 AND similarity <= 1),
  rationale TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'suggested' CHECK(status IN ('suggested','confirmed_duplicate','not_duplicate','dismissed')),
  reviewed_by TEXT,
  reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK(source_finding_id <> candidate_finding_id),
  UNIQUE(source_finding_id,candidate_finding_id)
);
CREATE INDEX IF NOT EXISTS finding_correlations_project_status_idx ON finding_correlations(project_id,status,created_at DESC);

CREATE TABLE IF NOT EXISTS safe_fixtures (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK(length(trim(name)) > 0),
  fixture_kind TEXT NOT NULL CHECK(fixture_kind IN ('json','http-transcript','log-sample','text')),
  content TEXT NOT NULL CHECK(length(content) <= 65536),
  sha256 TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS safe_fixtures_project_idx ON safe_fixtures(project_id,created_at DESC);

CREATE TABLE IF NOT EXISTS validation_reviews (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  requested_by TEXT NOT NULL,
  reviewer TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','needs_more_evidence')),
  rationale TEXT NOT NULL,
  evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS validation_reviews_finding_idx ON validation_reviews(finding_id,status,created_at DESC);

CREATE TABLE IF NOT EXISTS finding_assessments (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  confidence TEXT NOT NULL CHECK(confidence IN ('low','medium','high')),
  severity TEXT NOT NULL CHECK(severity IN ('informational','low','medium','high','critical')),
  confidence_rationale TEXT NOT NULL,
  severity_rationale TEXT NOT NULL,
  impact TEXT NOT NULL,
  prerequisites TEXT NOT NULL DEFAULT '',
  evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  assessed_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS finding_assessments_finding_idx ON finding_assessments(finding_id,created_at DESC);

CREATE TABLE IF NOT EXISTS reproduction_artifacts (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  artifact_kind TEXT NOT NULL CHECK(artifact_kind IN ('http-transcript','json','log','patch','text')),
  content_type TEXT NOT NULL,
  content TEXT NOT NULL CHECK(length(content) <= 524288),
  sha256 TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS reproduction_artifacts_finding_idx ON reproduction_artifacts(finding_id,created_at DESC);

CREATE TABLE IF NOT EXISTS user_provider_keys (
  subject TEXT NOT NULL,
  provider TEXT NOT NULL CHECK(provider IN ('openai','anthropic','google','groq','openrouter','custom')),
  key_ciphertext BYTEA NOT NULL,
  key_nonce BYTEA NOT NULL,
  key_version INTEGER NOT NULL DEFAULT 1,
  last_four TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(subject,provider)
);

CREATE TABLE IF NOT EXISTS audit_chain_heads (
  id SMALLINT PRIMARY KEY CHECK(id=1),
  sequence BIGINT NOT NULL,
  head_hash BYTEA NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO audit_chain_heads(id,sequence,head_hash) VALUES(1,0,decode(repeat('00',32),'hex')) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS immutable_audit_entries (
  sequence BIGINT PRIMARY KEY,
  subject TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL DEFAULT '',
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  previous_hash BYTEA NOT NULL,
  entry_hash BYTEA NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION sentinel_reject_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'immutable audit entries cannot be updated or deleted'; END $$;
DROP TRIGGER IF EXISTS immutable_audit_no_update ON immutable_audit_entries;
CREATE TRIGGER immutable_audit_no_update BEFORE UPDATE OR DELETE ON immutable_audit_entries FOR EACH ROW EXECUTE FUNCTION sentinel_reject_audit_mutation();

CREATE TABLE IF NOT EXISTS backup_runs (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK(status IN ('started','completed','failed','restore_verified')),
  database_object_ref TEXT,
  evidence_object_ref TEXT,
  checksum_manifest JSONB NOT NULL DEFAULT '{}'::jsonb,
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at TIMESTAMPTZ,
  verified_at TIMESTAMPTZ,
  error_code TEXT
);

CREATE TABLE IF NOT EXISTS notification_deliveries (
  id BIGSERIAL PRIMARY KEY,
  outbox_id BIGINT NOT NULL REFERENCES notification_outbox(id) ON DELETE CASCADE,
  integration_id TEXT NOT NULL REFERENCES integration_configs(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','delivered','failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_error_code TEXT,
  delivered_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(outbox_id,integration_id)
);
CREATE INDEX IF NOT EXISTS notification_deliveries_due_idx ON notification_deliveries(status,next_attempt_at);

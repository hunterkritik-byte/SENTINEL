CREATE TABLE IF NOT EXISTS authorizations (
 id TEXT PRIMARY KEY,
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
 approved_by TEXT NOT NULL CHECK (length(trim(approved_by)) > 0),
 approved_at TIMESTAMPTZ NOT NULL,
 expires_at TIMESTAMPTZ NOT NULL,
 revoked_at TIMESTAMPTZ,
 CHECK (expires_at > approved_at)
);
CREATE INDEX IF NOT EXISTS authorizations_asset_idx ON authorizations(project_id, asset_id, expires_at);

CREATE TABLE IF NOT EXISTS jobs (
 id TEXT PRIMARY KEY,
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
 authorization_id TEXT NOT NULL REFERENCES authorizations(id) ON DELETE RESTRICT,
 kind TEXT NOT NULL CHECK (kind IN ('evidence_integrity','metadata_review')),
 payload JSONB NOT NULL DEFAULT '{}'::jsonb,
 status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','running','completed','rejected','failed','expired')),
 requested_by TEXT NOT NULL,
 approved_by TEXT,
 approved_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 started_at TIMESTAMPTZ,
 finished_at TIMESTAMPTZ,
 result JSONB,
 error_code TEXT,
 CHECK ((status NOT IN ('approved','running','completed') OR (approved_by IS NOT NULL AND approved_at IS NOT NULL)))
);
CREATE INDEX IF NOT EXISTS jobs_claim_idx ON jobs(status, created_at);

CREATE TABLE IF NOT EXISTS evidence_objects (
 id TEXT PRIMARY KEY,
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
 sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
 size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0 AND size_bytes <= 10485760),
 media_type TEXT NOT NULL,
 storage_key TEXT NOT NULL UNIQUE,
 created_by TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS evidence_project_idx ON evidence_objects(project_id, created_at);

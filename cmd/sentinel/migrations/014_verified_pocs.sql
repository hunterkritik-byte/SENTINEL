CREATE TABLE IF NOT EXISTS verified_pocs (
 id TEXT PRIMARY KEY,
 finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 status TEXT NOT NULL CHECK (status IN ('fixture_reproduced','not_reproduced')),
 fixture_name TEXT NOT NULL CHECK (length(trim(fixture_name)) > 0),
 fixture_sha256 TEXT NOT NULL CHECK (length(fixture_sha256) = 64),
 report JSONB NOT NULL,
 created_by TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 UNIQUE (finding_id, fixture_sha256)
);
CREATE INDEX IF NOT EXISTS verified_pocs_finding_created_idx ON verified_pocs(finding_id, created_at DESC);

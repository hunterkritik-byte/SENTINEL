CREATE TABLE IF NOT EXISTS projects (
 id TEXT PRIMARY KEY,
 name TEXT NOT NULL CHECK (length(trim(name)) > 0),
 owner TEXT NOT NULL CHECK (length(trim(owner)) > 0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS assets (
 id TEXT PRIMARY KEY,
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK (kind IN ('repository','domain','cloud-account','application')),
 value TEXT NOT NULL CHECK (length(trim(value)) > 0),
 "authorization" TEXT NOT NULL CHECK (length(trim("authorization")) > 0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS assets_project_id_idx ON assets(project_id);
CREATE TABLE IF NOT EXISTS findings (
 id TEXT PRIMARY KEY,
 project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
 title TEXT NOT NULL CHECK (length(trim(title)) > 0),
 status TEXT NOT NULL CHECK (status IN ('potential','reproduced','validated')),
 evidence TEXT NOT NULL CHECK (length(trim(evidence)) > 0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS findings_project_id_idx ON findings(project_id);

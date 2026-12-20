-- Organization teams and explicit project assignments.
CREATE TABLE IF NOT EXISTS organization_teams (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK(length(trim(name))>0),
  slug TEXT NOT NULL CHECK(length(trim(slug))>0),
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(organization_id,slug),
  UNIQUE(id,organization_id)
);
CREATE TABLE IF NOT EXISTS team_members (
  team_id TEXT NOT NULL REFERENCES organization_teams(id) ON DELETE CASCADE,
  subject TEXT NOT NULL REFERENCES oidc_identities(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK(role IN ('team_admin','security_analyst','viewer')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(team_id,subject)
);
CREATE TABLE IF NOT EXISTS team_projects (
  team_id TEXT NOT NULL REFERENCES organization_teams(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(team_id,project_id)
);
CREATE INDEX IF NOT EXISTS team_members_subject_idx ON team_members(subject,status);
CREATE INDEX IF NOT EXISTS team_projects_project_idx ON team_projects(project_id,team_id);

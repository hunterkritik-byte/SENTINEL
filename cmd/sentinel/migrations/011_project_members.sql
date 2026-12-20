CREATE TABLE IF NOT EXISTS project_user_memberships (
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  subject TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('project_admin','security_analyst','viewer')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(project_id,subject)
);
CREATE INDEX IF NOT EXISTS project_user_memberships_subject_idx ON project_user_memberships(subject,status);

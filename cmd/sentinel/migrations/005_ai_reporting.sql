CREATE TABLE IF NOT EXISTS ai_usage (
  id BIGSERIAL PRIMARY KEY,
  subject TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  input_tokens INTEGER NOT NULL CHECK(input_tokens >= 0),
  output_tokens INTEGER NOT NULL CHECK(output_tokens >= 0),
  estimated_cost_usd NUMERIC(12,6) NOT NULL DEFAULT 0 CHECK(estimated_cost_usd >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ai_usage_subject_day_idx ON ai_usage(subject, created_at);

CREATE TABLE IF NOT EXISTS report_drafts (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  title TEXT NOT NULL CHECK(length(trim(title)) > 0),
  template TEXT NOT NULL CHECK(template IN ('security-assessment','incident-investigation')),
  body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','in_review','approved','rejected','disclosed')),
  created_by TEXT NOT NULL,
  reviewed_by TEXT,
  reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS report_drafts_project_status_idx ON report_drafts(project_id,status,created_at);

CREATE TABLE IF NOT EXISTS disclosure_reviews (
  id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL REFERENCES report_drafts(id) ON DELETE CASCADE,
  requested_by TEXT NOT NULL,
  recipient TEXT NOT NULL,
  channel TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','sent')),
  reviewer TEXT,
  reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK(length(trim(recipient)) > 0),
  CHECK(channel IN ('vendor_portal','email','private_program'))
);
CREATE INDEX IF NOT EXISTS disclosure_reviews_report_idx ON disclosure_reviews(report_id,status);

CREATE TABLE IF NOT EXISTS ai_budget_reservations (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  reserved_tokens INTEGER NOT NULL CHECK(reserved_tokens > 0),
  reserved_cost_usd NUMERIC(12,6) NOT NULL DEFAULT 0 CHECK(reserved_cost_usd >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ai_budget_reservations_subject_idx ON ai_budget_reservations(subject,created_at);

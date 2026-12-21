package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/hunterkritik-byte/SENTINEL/internal/worker"
)

func TestAuthorizationApprovalEvidenceWorkerFlow(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	// Role tokens are seeded by newStore, so configure them before opening the
	// store. Setting the environment after startup leaves the test token unknown
	// to the authentication middleware and causes an unrelated 401.
	t.Setenv("SENTINEL_ADMIN_TOKEN", "sentinel-test-admin-token")
	t.Setenv("SENTINEL_APPROVAL_TOKEN", "test-approval-secret")
	t.Setenv("SENTINEL_EVIDENCE_DIR", t.TempDir())

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store, err := newStore(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()

	suffix := fmt.Sprint(time.Now().UnixNano())
	project := "flow-project-" + suffix
	asset := "flow-asset-" + suffix
	authID := "flow-auth-" + suffix
	evidenceID := "flow-evidence-" + suffix
	jobID := "flow-job-" + suffix
	_, err = store.db.Exec(ctx, "INSERT INTO projects(id,name,owner) VALUES($1,$2,$3)", project, "flow test", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.db.Exec(ctx, "INSERT INTO assets(id,project_id,kind,value,\"authorization\") VALUES($1,$2,'application','local-fixture','test-scope')", asset, project)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.db.Exec(ctx, "INSERT INTO project_asset_scope_rules(id,project_id,asset_id,decision,created_by) VALUES($1,$2,$3,'include','test')", "scope-"+suffix, project, asset)
	if err != nil {
		t.Fatal(err)
	}

	h := newHandler(store)
	body := fmt.Sprintf(`{"id":%q,"project_id":%q,"asset_id":%q,"approved_by":"reviewer","expires_at":%q}`, authID, project, asset, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	if got := apiRequest(t, h, http.MethodPost, "/api/v1/authorizations", body).Code; got != http.StatusCreated {
		t.Fatalf("authorization create=%d", got)
	}
	evidenceBody := fmt.Sprintf(`{"id":%q,"project_id":%q,"created_by":"researcher","media_type":"text/plain","data_base64":%q}`, evidenceID, project, base64.StdEncoding.EncodeToString([]byte("redacted fixture evidence")))
	if got := apiRequest(t, h, http.MethodPost, "/api/v1/evidence", evidenceBody).Code; got != http.StatusCreated {
		t.Fatalf("evidence upload=%d", got)
	}
	jobBody := fmt.Sprintf(`{"id":%q,"project_id":%q,"asset_id":%q,"authorization_id":%q,"kind":"evidence_integrity","requested_by":"researcher","evidence_id":%q}`, jobID, project, asset, authID, evidenceID)
	if got := apiRequest(t, h, http.MethodPost, "/api/v1/jobs", jobBody).Code; got != http.StatusAccepted {
		t.Fatalf("job create=%d", got)
	}
	approveBody := `{"approved_by":"human-reviewer"}`
	if got := apiRequest(t, h, http.MethodPost, "/api/v1/jobs/"+jobID+"/approve", approveBody).Code; got != http.StatusOK {
		t.Fatalf("job approve=%d", got)
	}
	runner := worker.Runner{DB: store.db, EvidenceRoot: os.Getenv("SENTINEL_EVIDENCE_DIR")}
	if err = runner.ProcessOne(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	if err = store.db.QueryRow(ctx, "SELECT status FROM jobs WHERE id=$1", jobID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "completed" {
		t.Fatalf("job status=%q", status)
	}
}

func TestApprovalRoutesRequireAuthenticationBeforeApprovalToken(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, err := newStore(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	t.Setenv("SENTINEL_APPROVAL_TOKEN", "")
	if got := apiRequest(t, newHandler(store), http.MethodPost, "/api/v1/jobs", `{}`).Code; got != http.StatusUnauthorized {
		t.Fatalf("missing authentication status=%d", got)
	}
}

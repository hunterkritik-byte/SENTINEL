package auth

import "testing"

func TestRolePolicy(t *testing.T) {
	if !Allows(Admin,"DELETE","/api/v1/projects") { t.Fatal("admin should be allowed") }
	if !Allows(Viewer,"GET","/api/v1/projects") { t.Fatal("viewer should read") }
	if Allows(Viewer,"POST","/api/v1/projects") { t.Fatal("viewer must not write") }
	if !Allows(Analyst,"POST","/api/v1/events") { t.Fatal("analyst should ingest scoped telemetry") }
	if Allows(Analyst,"POST","/api/v1/jobs") { t.Fatal("analyst must not approve jobs") }
}
func TestHashToken(t *testing.T) {
	if HashToken("secret") == HashToken("different") || HashToken("secret") == "" { t.Fatal("token hashes must be deterministic and distinct") }
}

func TestAnalystCanUseAIAndRemediation(t *testing.T) {
	for _,p:=range []string{"/api/v1/agent/analyze","/api/v1/reports","/api/v1/disclosures","/api/v1/remediations","/api/v1/remediations/r-1"} {
		method:="POST";if p=="/api/v1/remediations/r-1"{method="PATCH"}
		if !Allows(Analyst,method,p){t.Fatalf("analyst denied %s %s",method,p)}
	}
}
func TestViewerCannotExportAudit(t *testing.T) {
	if Allows(Viewer,"GET","/api/v1/audit/export"){t.Fatal("viewer must not export audit data")}
}
func TestViewerCanReadMetrics(t *testing.T) {
	if !Allows(Viewer,"GET","/api/v1/metrics"){t.Fatal("viewer should read aggregate metrics")}
}

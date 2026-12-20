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

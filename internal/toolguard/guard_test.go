package toolguard

import (
	"testing"
	"time"
)

func fixture(t *testing.T) *Guard {
	t.Helper()
	guard, err := New([]Tool{{
		ID: "sentinel.read.detections", Version: "1.0.0", Capability: ReadOnly,
		TargetType: "project", MaxTimeout: 5 * time.Second, MaxOutputBytes: 512_000,
	}})
	if err != nil { t.Fatal(err) }
	return guard
}

func validRequest() Request {
	return Request{
		ToolID: "sentinel.read.detections", Version: "1.0.0", Capability: ReadOnly,
		ProjectID: "project-a", AssetID: "asset-a", AuthorizationID: "auth-a",
		TargetType: "project", Target: "asset-a", AuthorizedTarget: "asset-a", AuthorizationValid: true,
		Role: "viewer", Timeout: 2 * time.Second, OutputBytes: 64_000, Mode: ReadOnly,
	}
}

func TestGuardAllowsDeclaredReadOnlyTool(t *testing.T) {
	if got := fixture(t).Evaluate(validRequest()); !got.Allowed { t.Fatalf("decision=%+v", got) }
}

func TestGuardRejectsScopeExpansion(t *testing.T) {
	req := validRequest(); req.Target = "other-asset"
	if got := fixture(t).Evaluate(req); got.Allowed { t.Fatalf("scope expansion allowed: %+v", got) }
}

func TestGuardRejectsMissingAuthorization(t *testing.T) {
	req := validRequest(); req.AuthorizationValid = false
	if got := fixture(t).Evaluate(req); got.Allowed { t.Fatalf("missing authorization allowed: %+v", got) }
}

func TestGuardRejectsUnknownToolAndVersion(t *testing.T) {
	req := validRequest(); req.Version = "9.9.9"
	if got := fixture(t).Evaluate(req); got.Allowed { t.Fatalf("unknown version allowed: %+v", got) }
}

func TestGuardRejectsViewerForLocalAnalysis(t *testing.T) {
	guard, err := New([]Tool{{ID:"local.review",Version:"1",Capability:LocalAnalysis,TargetType:"repository",MaxTimeout:time.Minute,MaxOutputBytes:1024}})
	if err != nil { t.Fatal(err) }
	req := validRequest(); req.TargetType="repository"; req.ToolID="local.review"; req.Version="1"; req.Capability=LocalAnalysis; req.Role="viewer"; req.Mode=LocalAnalysis
	if got := guard.Evaluate(req); got.Allowed { t.Fatalf("viewer local analysis allowed: %+v", got) }
}

func TestGuardRejectsActiveAssessment(t *testing.T) {
	guard, err := New([]Tool{{ID:"active.check",Version:"1",Capability:ActiveAssess,TargetType:"domain",MaxTimeout:time.Minute,MaxOutputBytes:1024}})
	if err != nil { t.Fatal(err) }
	req := validRequest(); req.TargetType="domain"; req.ToolID="active.check"; req.Version="1"; req.Capability=ActiveAssess; req.Role="admin"; req.Mode=ActiveAssess
	if got := guard.Evaluate(req); got.Allowed { t.Fatalf("active assessment allowed: %+v", got) }
}

func TestGuardRequiresIndependentApproval(t *testing.T) {
	guard, err := New([]Tool{{ID:"review.approved",Version:"1",Capability:LocalAnalysis,TargetType:"repository",MaxTimeout:time.Minute,MaxOutputBytes:1024,RequiresApproval:true}})
	if err != nil { t.Fatal(err) }
	req := validRequest(); req.TargetType="repository"; req.ToolID="review.approved"; req.Version="1"; req.Capability=LocalAnalysis; req.Role="admin"; req.Mode=LocalAnalysis; req.ApprovalValid=true; req.Requester="alice"; req.Approver="alice"
	if got := guard.Evaluate(req); got.Allowed { t.Fatalf("self-approval allowed: %+v", got) }
}

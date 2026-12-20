package agent

import "testing"

func TestBuildPlanReturnsNetworkDisabledReviewStep(t *testing.T) {
	p, err := BuildPlan(Task{ID:"task-1",ProjectID:"project-1",AssetID:"asset-1",AuthorizationID:"auth-1",Domain:AttackPaths,InputRefs:[]string{"b","a"}})
	if err != nil { t.Fatal(err) }
	if p.ExecutionEnabled { t.Fatal("planner must never enable execution") }
	if len(p.Steps)!=1 || p.Steps[0].Network!="disabled" || !p.Steps[0].RequiresHumanApproval { t.Fatalf("unsafe plan: %#v",p) }
	if p.Steps[0].InputRefs[0]!="a" { t.Fatal("input references should be stable-sorted") }
}

func TestBuildPlanRejectsMissingScope(t *testing.T) {
	_, err := BuildPlan(Task{ID:"task-1",ProjectID:"project-1",Domain:Identity})
	if err == nil { t.Fatal("expected missing scope rejection") }
}

func TestBuildPlanRejectsUnknownDomain(t *testing.T) {
	_, err := BuildPlan(Task{ID:"task-1",ProjectID:"project-1",AssetID:"asset-1",AuthorizationID:"auth-1",Domain:"arbitrary"})
	if err == nil { t.Fatal("expected unknown domain rejection") }
}

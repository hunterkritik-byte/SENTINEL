package orchestrator

import "testing"

func TestBuildExpandsDependenciesAndKeepsReadOnly(t *testing.T) {
 p,err:=Build(Request{ProjectID:"project-1",Goals:[]Goal{GoalReport},StopAfter:6})
 if err!=nil { t.Fatal(err) }
 if len(p.Intents)!=6 { t.Fatalf("expected dependency-complete six-stage plan, got %d",len(p.Intents)) }
 for _,i:=range p.Intents { if !i.ReadOnly { t.Fatalf("intent %s is not read-only",i.ID) } }
 if p.Intents[0].Goal!=GoalInventory || p.Intents[len(p.Intents)-1].Goal!=GoalReport { t.Fatalf("unexpected order: %+v",p.Intents) }
}
func TestBuildRejectsUnknownAndUnboundedPlans(t *testing.T) {
 if _,err:=Build(Request{ProjectID:"p",Goals:[]Goal{"shell_access"}});err==nil { t.Fatal("expected unsupported goal rejection") }
 if _,err:=Build(Request{ProjectID:"p",Goals:[]Goal{GoalInventory},StopAfter:25});err==nil { t.Fatal("expected stop limit rejection") }
 if _,err:=Build(Request{Goals:[]Goal{GoalInventory}});err==nil { t.Fatal("expected project id rejection") }
}
func TestBuildRequiresHumanValidationBeforeReport(t *testing.T) {
 p,err:=Build(Request{ProjectID:"p",Goals:[]Goal{GoalReport}})
 if err!=nil { t.Fatal(err) }
 found:=false
 for _,i:=range p.Intents { if i.Goal==GoalEvidenceValidation { found=i.ApprovalRequired } }
 if !found { t.Fatal("report plan must require human validation") }
}

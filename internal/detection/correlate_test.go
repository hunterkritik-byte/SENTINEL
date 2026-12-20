package detection

import (
	"fmt"
	"testing"
	"time"
)

func TestBurstFindingIsExplainable(t *testing.T) {
	base:=time.Date(2026,12,20,10,0,0,0,time.UTC)
	events:=make([]Event,10)
	for i:=range events { events[i]=Event{ID:fmt.Sprintf("e%d",i),ProjectID:"p",AssetID:"a",Source:"fixture",Type:"agent.action",Actor:"agent-1",At:base.Add(time.Duration(i)*time.Second),EvidenceID:"ev-1"} }
	got:=Correlate(events,nil)
	if len(got)!=1 { t.Fatalf("findings=%d",len(got)) }
	if got[0].RuleID!="agentic.activity_burst" || len(got[0].EventIDs)!=10 || len(got[0].EvidenceIDs)!=1 { t.Fatalf("unexpected finding: %+v",got[0]) }
	if got[0].Rationale=="" { t.Fatal("rationale required") }
}
func TestIdentityChangeThenAccess(t *testing.T) {
	base:=time.Now().UTC()
	events:=[]Event{
		{ID:"e1",ProjectID:"p",AssetID:"a",Type:"identity.permission_changed",Actor:"user-1",At:base},
		{ID:"e2",ProjectID:"p",AssetID:"a",Type:"resource.access",Actor:"user-1",At:base.Add(time.Minute)},
	}
	got:=Correlate(events,nil)
	if len(got)!=1 || got[0].RuleID!="identity.change_then_access" { t.Fatalf("unexpected results: %+v",got) }
}

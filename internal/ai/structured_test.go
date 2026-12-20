package ai

import "testing"

func TestParseAnalysisAcceptsValidOutput(t *testing.T) {
	got,err:=ParseAnalysis(`{"summary":"Review complete","observations":[{"title":"Unusual event burst","explanation":"A short burst differs from the supplied baseline.","evidence_refs":["ev-1"],"confidence":"medium"}],"limitations":["Synthetic fixture only"]}`)
	if err!=nil { t.Fatal(err) }
	if len(got.Observations)!=1 || got.Observations[0].Confidence!="medium" { t.Fatalf("unexpected output: %#v",got) }
}
func TestParseAnalysisRejectsUnknownFields(t *testing.T) {
	if _,err:=ParseAnalysis(`{"summary":"x","observations":[],"limitations":[],"execute":"true"}`);err==nil { t.Fatal("expected unknown field rejection") }
}
func TestParseAnalysisRejectsInvalidConfidence(t *testing.T) {
	if _,err:=ParseAnalysis(`{"summary":"x","observations":[{"title":"x","explanation":"y","evidence_refs":[],"confidence":"certain"}],"limitations":[]}`);err==nil { t.Fatal("expected confidence rejection") }
}

package repoaudit

import "testing"

func TestAnalyzeReportsDependencyAndSecretSafeSignals(t *testing.T) {
	s:=Analyze([]File{
		{Path:"Dockerfile",Content:"FROM alpine:latest\nRUN adduser app"},
		{Path:"package.json",Content:`{"dependencies":{"sample":"*"}}`},
		{Path:"config.yaml",Content:"verify = false\nallow_origins: [\"*\"]"},
		{Path:"app.go",Content:`api_key = "this-is-a-fake-long-token-value"`},
	})
	if len(s.Findings)<3 { t.Fatalf("expected static findings, got %#v",s.Findings) }
	for _,f:=range s.Findings { if f.EvidenceDigest=="" {t.Fatal("missing evidence digest")} }
	if s.InputDigest=="" {t.Fatal("missing input digest")}
}
func TestAnalyzeSkipsTraversalPaths(t *testing.T) {
	s:=Analyze([]File{{Path:"../outside",Content:"api_key = \"sensitive-fake-token\""}})
	if len(s.Findings)!=0 {t.Fatalf("unexpected findings: %#v",s.Findings)}
}

package main

import (
	"strings"
	"testing"
	"time"
)

func TestGenerateVerifiedPoCConfirmsMatchingOfflineFixture(t *testing.T) {
	now := time.Date(2026, 12, 21, 1, 2, 3, 0, time.FixedZone("NPT", 5*60*60+45*60))
	poc, err := generateVerifiedPoC(ReproductionInput{
		FindingID: "finding-1", FixtureName: "response.json",
		Fixture: []byte(`{"error":"unsafe deserialization path"}`),
		ExpectedMarker: "unsafe deserialization path",
		ObservedMarker: "unsafe deserialization path",
		AnalysisSummary: "A controlled fixture contains the expected diagnostic marker.",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if poc.Status != "fixture_reproduced" {
		t.Fatalf("status = %q", poc.Status)
	}
	if !strings.Contains(poc.Report, "MATCHED") {
		t.Fatal("matched report missing")
	}
	if poc.FixtureSHA256 == "" || !strings.HasPrefix(poc.ID, "vpoc-") {
		t.Fatal("stable fixture identity missing")
	}
	if !poc.ReproducedAt.Equal(now.UTC()) {
		t.Fatal("timestamp must be UTC")
	}
}

func TestGenerateVerifiedPoCDoesNotConfirmMismatch(t *testing.T) {
	poc, err := generateVerifiedPoC(ReproductionInput{
		FindingID: "finding-2", FixtureName: "fixture.txt",
		Fixture: []byte("observed: safe"),
		ExpectedMarker: "vulnerable", ObservedMarker: "safe",
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if poc.Status != "not_reproduced" {
		t.Fatalf("status = %q", poc.Status)
	}
	if strings.Contains(poc.Report, "MATCHED") {
		t.Fatal("mismatched fixture must not claim a match")
	}
}

func TestGenerateVerifiedPoCRejectsMissingAndOversizedInput(t *testing.T) {
	_, err := generateVerifiedPoC(ReproductionInput{}, time.Now())
	if err == nil {
		t.Fatal("expected missing-input error")
	}
	_, err = generateVerifiedPoC(ReproductionInput{
		FindingID: "f", FixtureName: "large", Fixture: make([]byte, (1<<20)+1),
		ExpectedMarker: "x", ObservedMarker: "x",
	}, time.Now())
	if err == nil {
		t.Fatal("expected fixture-size error")
	}
}

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ReproductionInput is deliberately declarative: the verifier compares captured,
// offline fixture evidence and never executes submitted code or contacts a target.
type ReproductionInput struct {
	FindingID       string `json:"finding_id"`
	FixtureName     string `json:"fixture_name"`
	Fixture         []byte `json:"fixture"`
	ExpectedMarker  string `json:"expected_marker"`
	ObservedMarker  string `json:"observed_marker"`
	AnalysisSummary string `json:"analysis_summary"`
}

type VerifiedPoC struct {
	ID             string    `json:"id"`
	FindingID      string    `json:"finding_id"`
	Status         string    `json:"status"`
	Verification   string    `json:"verification"`
	FixtureName    string    `json:"fixture_name"`
	FixtureSHA256  string    `json:"fixture_sha256"`
	ExpectedMarker string    `json:"expected_marker"`
	ObservedMarker string    `json:"observed_marker"`
	ReproducedAt   time.Time `json:"reproduced_at"`
	Limitations    []string  `json:"limitations"`
	Report         string    `json:"report"`
}

// generateVerifiedPoC only confirms a reproduction when the supplied fixture
// contains the expected marker and the observed marker exactly matches it.
// The resulting artifact is evidence/report material, not an exploit.
func generateVerifiedPoC(in ReproductionInput, now time.Time) (VerifiedPoC, error) {
	in.FindingID = strings.TrimSpace(in.FindingID)
	in.FixtureName = strings.TrimSpace(in.FixtureName)
	in.ExpectedMarker = strings.TrimSpace(in.ExpectedMarker)
	in.ObservedMarker = strings.TrimSpace(in.ObservedMarker)
	in.AnalysisSummary = strings.TrimSpace(in.AnalysisSummary)
	if in.AnalysisSummary == "" {
		in.AnalysisSummary = "No additional analysis supplied."
	}
	if in.FindingID == "" || in.FixtureName == "" || len(in.Fixture) == 0 || in.ExpectedMarker == "" || in.ObservedMarker == "" {
		return VerifiedPoC{}, errors.New("finding_id, fixture_name, fixture, expected_marker and observed_marker are required")
	}
	if len(in.Fixture) > 1<<20 {
		return VerifiedPoC{}, errors.New("fixture exceeds 1 MiB limit")
	}
	sum := sha256.Sum256(in.Fixture)
	digest := hex.EncodeToString(sum[:])
	confirmed := in.ExpectedMarker == in.ObservedMarker && strings.Contains(string(in.Fixture), in.ExpectedMarker)
	status := "not_reproduced"
	verification := "The supplied offline fixture did not satisfy the exact reproduction checks."
	report := "## Reproduction result: NOT CONFIRMED\n\nThe fixture did not satisfy the required checks. Do not describe this finding as reproduced."
	if confirmed {
		status = "fixture_reproduced"
		verification = "Confirmed against the supplied offline fixture only: expected and observed markers match, and the marker is present in the fixture."
		report = fmt.Sprintf("## Offline fixture result: MATCHED\n\n- Finding: %s\n- Fixture: %s\n- Fixture SHA-256: %s\n- Expected marker: %q\n- Observed marker: %q\n\n### Reproduction method\nThe verifier checked the captured fixture offline. It did not execute untrusted code, send network requests, or modify a target.\n\n### Analysis\n%s\n\n### Scope\nThis confirms only the behavior represented by this fixture; it does not establish exploitability or impact on a live system.", in.FindingID, in.FixtureName, digest, in.ExpectedMarker, in.ObservedMarker, in.AnalysisSummary)
	}
	return VerifiedPoC{
		ID: "vpoc-" + digest[:16], FindingID: in.FindingID, Status: status,
		Verification: verification, FixtureName: in.FixtureName, FixtureSHA256: digest,
		ExpectedMarker: in.ExpectedMarker, ObservedMarker: in.ObservedMarker,
		ReproducedAt: now.UTC(),
		Limitations: []string{"Offline fixture verification only.", "No exploit payload or target interaction is generated.", "A reproduced fixture is not proof of live-system exploitability."},
		Report: report,
	}, nil
}

func marshalVerifiedPoC(poc VerifiedPoC) ([]byte, error) {
	return json.MarshalIndent(poc, "", "  ")
}

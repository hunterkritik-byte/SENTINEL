package main

import (
	"net/http"
	"time"
)

type projectPosture struct {
	ProjectID             string    `json:"project_id"`
	GeneratedAt           time.Time `json:"generated_at"`
	AssetCount            int       `json:"asset_count"`
	FindingCount          int       `json:"finding_count"`
	PotentialFindings     int       `json:"potential_findings"`
	ReproducedFindings    int       `json:"reproduced_findings"`
	ValidatedFindings     int       `json:"validated_findings"`
	VerifiedFixtureCount  int       `json:"verified_fixture_count"`
	EvidenceMaturityScore int       `json:"evidence_maturity_score"`
	Rating                string    `json:"rating"`
	Signals               []string  `json:"signals"`
	Limitations           []string  `json:"limitations"`
}

// projectPostureHandler reports an explainable evidence-maturity view. It is
// deliberately not a vulnerability-severity or security certification score.
func projectPostureHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		projectID := r.PathValue("project")
		var out projectPosture
		out.ProjectID = projectID
		out.GeneratedAt = time.Now().UTC()
		out.Signals = []string{}
		out.Limitations = []string{
			"Finding records do not currently contain severity or exploitability fields; this score measures evidence maturity only.",
			"Asset authorization references are recorded as supplied and are not independently verified by this report.",
		}
		err := s.db.QueryRow(r.Context(), `
			SELECT
				(SELECT count(*) FROM assets WHERE project_id=$1),
				(SELECT count(*) FROM findings WHERE project_id=$1),
				(SELECT count(*) FROM findings WHERE project_id=$1 AND status='potential'),
				(SELECT count(*) FROM findings WHERE project_id=$1 AND status='reproduced'),
				(SELECT count(*) FROM findings WHERE project_id=$1 AND status='validated'),
				(SELECT count(*) FROM verified_pocs WHERE project_id=$1 AND status='fixture_reproduced')
		`, projectID).Scan(&out.AssetCount, &out.FindingCount, &out.PotentialFindings,
			&out.ReproducedFindings, &out.ValidatedFindings, &out.VerifiedFixtureCount)
		if err != nil {
			serverError(w, err)
			return
		}
		if out.FindingCount == 0 {
			out.EvidenceMaturityScore = 100
			out.Rating = "no_findings_recorded"
			out.Signals = append(out.Signals, "No findings are currently recorded for this project.")
		} else {
			score := (out.ReproducedFindings*60 + out.ValidatedFindings*100) / out.FindingCount
			if score > 100 { score = 100 }
			out.EvidenceMaturityScore = score
			switch {
			case out.ValidatedFindings == out.FindingCount:
				out.Rating = "validated"
			case out.ReproducedFindings+out.ValidatedFindings > 0:
				out.Rating = "partially_verified"
			default:
				out.Rating = "needs_validation"
			}
			if out.PotentialFindings > 0 { out.Signals = append(out.Signals, "Potential findings remain unverified.") }
			if out.ReproducedFindings > 0 { out.Signals = append(out.Signals, "Some findings have reproduction evidence.") }
			if out.ValidatedFindings > 0 { out.Signals = append(out.Signals, "Some findings have completed validation.") }
		}
		if out.AssetCount == 0 {
			out.Signals = append(out.Signals, "No assets are registered for this project.")
		}
		if out.VerifiedFixtureCount > 0 {
			out.Signals = append(out.Signals, "Verified fixture evidence is available.")
		}
		write(w, http.StatusOK, out)
	}
}

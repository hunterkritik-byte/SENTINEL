package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

func verifiedPoCHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		findingID := clean(r.PathValue("id"))
		projectID := clean(r.URL.Query().Get("project_id"))
		if findingID == "" || projectID == "" {
			write(w, http.StatusBadRequest, map[string]string{"error":"finding id and project_id are required"})
			return
		}
		var actualProject string
		if err := s.db.QueryRow(r.Context(), "SELECT project_id FROM findings WHERE id=$1", findingID).Scan(&actualProject); err != nil {
			write(w, http.StatusNotFound, map[string]string{"error":"finding not found"})
			return
		}
		if actualProject != projectID {
			write(w, http.StatusForbidden, map[string]string{"error":"finding is outside the requested project"})
			return
		}
		if r.Method == http.MethodGet {
			rows, err := s.db.Query(r.Context(), "SELECT id,finding_id,status,fixture_name,fixture_sha256,report,created_by,created_at FROM verified_pocs WHERE finding_id=$1 ORDER BY created_at DESC LIMIT 100", findingID)
			if err != nil { serverError(w,err); return }
			defer rows.Close()
			type item struct { ID string `json:"id"`; FindingID string `json:"finding_id"`; Status string `json:"status"`; FixtureName string `json:"fixture_name"`; FixtureSHA256 string `json:"fixture_sha256"`; Report json.RawMessage `json:"report"`; CreatedBy string `json:"created_by"`; CreatedAt time.Time `json:"created_at"` }
			out := []item{}
			for rows.Next() { var v item; if err=rows.Scan(&v.ID,&v.FindingID,&v.Status,&v.FixtureName,&v.FixtureSHA256,&v.Report,&v.CreatedBy,&v.CreatedAt); err!=nil { serverError(w,err); return }; out=append(out,v) }
			if err=rows.Err(); err!=nil { serverError(w,err); return }
			write(w,http.StatusOK,out); return
		}
		var in struct {
			FixtureName string `json:"fixture_name"`
			Fixture string `json:"fixture"`
			ExpectedMarker string `json:"expected_marker"`
			ObservedMarker string `json:"observed_marker"`
			AnalysisSummary string `json:"analysis_summary"`
		}
		if !decode(w,r,&in) { return }
		poc, err := generateVerifiedPoC(ReproductionInput{FindingID:findingID,FixtureName:in.FixtureName,Fixture:[]byte(in.Fixture),ExpectedMarker:in.ExpectedMarker,ObservedMarker:in.ObservedMarker,AnalysisSummary:in.AnalysisSummary},time.Now())
		if err != nil { write(w,http.StatusBadRequest,map[string]string{"error":err.Error()}); return }
		poc.ID = "vpoc-" + hashText(findingID+"\x00"+poc.FixtureSHA256)[:24]
		poc.Report = strings.TrimSpace(poc.Report)
		raw, err := json.Marshal(poc)
		if err != nil { serverError(w,err); return }
		principal := principalFromContext(r.Context())
		_, err = s.db.Exec(r.Context(), "INSERT INTO verified_pocs(id,finding_id,project_id,status,fixture_name,fixture_sha256,report,created_by) VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8)",poc.ID,findingID,projectID,poc.Status,poc.FixtureName,poc.FixtureSHA256,string(raw),principal.Subject)
		if err != nil { if isUnique(err) { write(w,http.StatusConflict,map[string]string{"error":"this fixture has already been recorded for the finding"}); return }; serverError(w,err); return }
		write(w,http.StatusCreated,map[string]any{"poc":poc,"finding_status_unchanged":true,"notice":"Offline fixture reproduction is evidence for review, not proof of live-system exploitability. A human reviewer must validate the finding separately."})
	}
}

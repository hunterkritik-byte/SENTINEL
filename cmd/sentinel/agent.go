package main

import (
	"net/http"
	"strings"\n\n\t"github.com/hunterkritik-byte/SENTINEL/internal/agent"

	"github.com/hunterkritik-byte/SENTINEL/internal/llmpolicy"
)

func agentChatHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Question string `json:"question"`
		}
		if !decode(w, r, &in) {
			return
		}
		answer, err := llmpolicy.Answer(strings.TrimSpace(in.Question))
		if err != nil {
			write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		write(w, http.StatusOK, map[string]string{"answer": answer, "mode": "policy-only"})
	}
}

func agentPlanHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireApprovalToken(w, r) {\n\t\t\treturn\n\t\t}
		var in struct {
			ID string `json:"id"`
			ProjectID string `json:"project_id"`
			AssetID string `json:"asset_id"`
			AuthorizationID string `json:"authorization_id"`
			Domain agent.Domain `json:"domain"`
			InputRefs []string `json:"input_refs"`
		}
		if !decode(w, r, &in) {\n\t\t\treturn\n\t\t}
		in.ID, in.ProjectID, in.AssetID, in.AuthorizationID = clean(in.ID), clean(in.ProjectID), clean(in.AssetID), clean(in.AuthorizationID)
		if in.ID == "" || in.ProjectID == "" || in.AssetID == "" || in.AuthorizationID == "" {
			write(w, http.StatusBadRequest, map[string]string{"error": "task, project, asset and authorization identifiers are required"})
			return
		}
		var authorized bool
		err := s.db.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM authorizations WHERE id=$1 AND project_id=$2 AND asset_id=$3 AND revoked_at IS NULL AND expires_at>now())", in.AuthorizationID, in.ProjectID, in.AssetID).Scan(&authorized)
		if err != nil {\n\t\t\tserverError(w, err)\n\t\t\treturn\n\t\t}
		if !authorized {
			write(w, http.StatusForbidden, map[string]string{"error": "no current authorization matches the exact project and asset"})
			return
		}
		plan, err := agent.BuildPlan(agent.Task{ID: in.ID, ProjectID: in.ProjectID, AssetID: in.AssetID, AuthorizationID: in.AuthorizationID, Domain: in.Domain, InputRefs: in.InputRefs})
		if err != nil {
			write(w, http.StatusBadRequest, map[string]string{"error":err.Error()})
			return
		}
		write(w, http.StatusOK, plan)
	}
}

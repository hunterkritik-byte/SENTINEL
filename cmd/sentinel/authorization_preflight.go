package main

import (
	"net/http"
	"time"
)

type authorizationAssetCheck struct {
	AssetID         string     `json:"asset_id"`
	AssetKind       string     `json:"asset_kind"`
	AssetValue      string     `json:"asset_value"`
	ScopeDecision   string     `json:"scope_decision"`
	AuthorizationID string     `json:"authorization_id,omitempty"`
	ApprovedBy      string     `json:"approved_by,omitempty"`
	ApprovedAt      *time.Time `json:"approved_at,omitempty"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	Status          string     `json:"status"`
	Reason          string     `json:"reason"`
}

type authorizationPreflight struct {
	ProjectID   string                     `json:"project_id"`
	CheckedAt   time.Time                  `json:"checked_at"`
	Ready       bool                       `json:"ready"`
	Status      string                     `json:"status"`
	AssetCount  int                        `json:"asset_count"`
	Allowed     int                        `json:"allowed_assets"`
	Blocked     int                        `json:"blocked_assets"`
	Checks      []authorizationAssetCheck  `json:"checks"`
	Reasons     []string                   `json:"reasons"`
}

// authorizationPreflightHandler is a read-only gate preview. It does not
// authorize or launch work; job creation still rechecks scope and expiry.
func authorizationPreflightHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		projectID := clean(r.PathValue("project"))
		out := authorizationPreflight{
			ProjectID: projectID,
			CheckedAt: time.Now().UTC(),
			Ready: true,
			Status: "ready",
			Checks: []authorizationAssetCheck{},
			Reasons: []string{},
		}
		var stopped bool
		err := s.db.QueryRow(r.Context(), "SELECT COALESCE((SELECT stopped FROM project_emergency_stops WHERE project_id=$1),false)", projectID).Scan(&stopped)
		if err != nil { serverError(w, err); return }
		if stopped {
			out.Ready = false
			out.Reasons = append(out.Reasons, "Project emergency stop is active.")
		}
		rows, err := s.db.Query(r.Context(), `
			SELECT a.id,a.kind,a.value,COALESCE(sr.decision,'missing'),
			       au.id,au.approved_by,au.approved_at,au.expires_at,au.revoked_at
			FROM assets a
			LEFT JOIN project_asset_scope_rules sr ON sr.project_id=a.project_id AND sr.asset_id=a.id
			LEFT JOIN LATERAL (
				SELECT id,approved_by,approved_at,expires_at,revoked_at
				FROM authorizations
				WHERE project_id=a.project_id AND asset_id=a.id
				ORDER BY approved_at DESC,id DESC LIMIT 1
			) au ON true
			WHERE a.project_id=$1
			ORDER BY a.id
		`, projectID)
		if err != nil { serverError(w, err); return }
		defer rows.Close()
		for rows.Next() {
			var c authorizationAssetCheck
			var approvedAt, expiresAt, revokedAt *time.Time
			var authorizationID, approvedBy *string
			if err = rows.Scan(&c.AssetID,&c.AssetKind,&c.AssetValue,&c.ScopeDecision,
				&authorizationID,&approvedBy,&approvedAt,&expiresAt,&revokedAt); err != nil {
				serverError(w, err); return
			}
			c.ApprovedAt, c.ExpiresAt, c.RevokedAt = approvedAt, expiresAt, revokedAt
			if authorizationID != nil { c.AuthorizationID = *authorizationID }
			if approvedBy != nil { c.ApprovedBy = *approvedBy }
			switch {
			case c.ScopeDecision == "exclude":
				c.Status, c.Reason = "out_of_scope", "Asset is explicitly excluded by the project scope."
			case c.ScopeDecision != "include":
				c.Status, c.Reason = "scope_missing", "Asset has no explicit include scope rule."
			case authorizationID == nil:
				c.Status, c.Reason = "missing", "No authorization record exists for this asset."
			case revokedAt != nil:
				c.Status, c.Reason = "revoked", "The latest authorization has been revoked."
			case expiresAt == nil || !expiresAt.After(out.CheckedAt):
				c.Status, c.Reason = "expired", "The latest authorization is expired."
			default:
				c.Status, c.Reason = "valid", "Asset is included and has a current authorization."
			}
			if c.Status == "valid" { out.Allowed++ } else {
				out.Blocked++
				out.Ready = false
				out.Reasons = append(out.Reasons, c.AssetID+": "+c.Reason)
			}
			out.Checks = append(out.Checks, c)
		}
		if err = rows.Err(); err != nil { serverError(w, err); return }
		out.AssetCount = len(out.Checks)
		if out.AssetCount == 0 {
			out.Ready = false
			out.Reasons = append(out.Reasons, "Project has no registered assets to authorize.")
		}
		if !out.Ready { out.Status = "blocked" }
		write(w, http.StatusOK, out)
	}
}

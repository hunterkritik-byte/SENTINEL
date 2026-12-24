package main

import (
	"context"
	"bytes"
	"encoding/json"
	"io"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/hunterkritik-byte/SENTINEL/internal/auth"
)

type principalKey struct{}

func seedRoleTokens(ctx context.Context, s *Store) error {
	_, err := s.db.Exec(ctx, "UPDATE api_tokens SET enabled=false WHERE subject IN ('admin-environment-token','analyst-environment-token','viewer-environment-token')")
	if err != nil { return err }
	seen := map[string]bool{}
	for _, item := range []struct{ env, role string }{
		{"SENTINEL_ADMIN_TOKEN", "admin"},
		{"SENTINEL_ANALYST_TOKEN", "analyst"},
		{"SENTINEL_VIEWER_TOKEN", "viewer"},
	} {
		token := strings.TrimSpace(os.Getenv(item.env))
		if token == "" {
			continue
		}
		hash := auth.HashToken(token)
		if seen[hash] {
			return fmt.Errorf("role API tokens must be distinct; duplicate value configured for %s", item.env)
		}
		seen[hash] = true
		subject := item.role + "-environment-token"
		_, err = s.db.Exec(ctx, `INSERT INTO api_tokens(token_hash,subject,role,enabled) VALUES($1,$2,$3,true)
			ON CONFLICT(token_hash) DO UPDATE SET subject=EXCLUDED.subject,role=EXCLUDED.role,enabled=true`, hash, subject, item.role)
		if err != nil {
			return err
		}
	}
	return nil
}

func rbacMiddleware(s *Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/auth/oidc/login" || r.URL.Path == "/auth/oidc/callback" || r.URL.Path == "/auth/oidc/mobile/challenge" || r.URL.Path == "/auth/oidc/mobile/session" || r.URL.Path == "/auth/logout" || strings.HasPrefix(r.URL.Path, "/scim/v2/") {
			next.ServeHTTP(w, r)
			return
		}
		var p auth.Principal
		authenticated := false
		usingBearer := false
		usingOIDC := false
		raw := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(raw, "Bearer ") {
			usingBearer = true
			token := strings.TrimSpace(strings.TrimPrefix(raw, "Bearer "))
			if token != "" {
				err := s.db.QueryRow(r.Context(), "SELECT subject,role FROM api_tokens WHERE token_hash=$1 AND enabled=true", auth.HashToken(token)).Scan(&p.Subject, &p.Role)
				if err == nil { authenticated = true } else { p,authenticated=oidcBearerPrincipal(r.Context(),s,token);usingOIDC=authenticated }
			}
		} else {
			p, authenticated = oidcSessionPrincipal(r.Context(), s, r)
			usingOIDC = authenticated
		}
		if !authenticated {
			write(w, http.StatusUnauthorized, map[string]string{"error": "valid API token or OIDC session required"})
			return
		}
		if !usingBearer && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && !sameOriginRequest(r) {
			write(w, http.StatusForbidden, map[string]string{"error": "same-origin request required for cookie-authenticated mutations"})
			return
		}
		if usingBearer && !usingOIDC && (r.URL.Path == "/api/v1/keys" || strings.HasPrefix(r.URL.Path, "/api/v1/keys/")) {
			write(w, http.StatusForbidden, map[string]string{"error": "per-user key vault requires a verified OIDC identity"})
			return
		}
		if usingOIDC { scopedRole,ok:=authorizeOIDCProjectRequest(w,r,s,p);if !ok{return};p.Role=scopedRole }
		if r.Method!=http.MethodGet && r.Method!=http.MethodHead && !strings.HasSuffix(r.URL.Path,"/emergency-stop") {
			projectID,scopeErr:=requestProjectID(r,s)
			if scopeErr==nil && projectID!="" { stopped,stopErr:=emergencyStopped(r.Context(),s,projectID);if stopErr!=nil{serverError(w,stopErr);return};if stopped{write(w,http.StatusLocked,map[string]string{"error":"project emergency stop is active; mutations are disabled until an administrator resumes the project"});return} }
		}
		if !auth.Allows(p.Role, r.Method, r.URL.Path) {
			write(w, http.StatusForbidden, map[string]string{"error": "role is not permitted to perform this operation"})
			return
		}
		rec := &auditResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
		_, _ = s.db.Exec(r.Context(), "INSERT INTO audit_events(subject,action,resource_type,details) VALUES($1,$2,$3,$4::jsonb)", p.Subject, r.Method+" "+r.URL.Path, "api_request", fmt.Sprintf(`{"status":%d}`, rec.status))
	if err := appendImmutableAudit(r.Context(), s, p, r.Method+" "+r.URL.Path, "api_request", r.URL.Path, fmt.Sprintf(`{"status":%d}`, rec.status)); err != nil { log.Printf("audit chain append failed: %v", err) }
	})
}

type auditResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *auditResponseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func sameOriginRequest(r *http.Request) bool {
	raw := strings.TrimSpace(r.Header.Get("Origin"))
	if raw == "" { return false }
	origin, err := url.Parse(raw)
	if err != nil || origin.Host == "" || origin.Host != r.Host { return false }
	if origin.Scheme != "https" && !(origin.Scheme == "http" && (strings.HasPrefix(r.Host, "localhost:") || strings.HasPrefix(r.Host, "127.0.0.1:"))) { return false }
	return true
}

func authorizeOIDCProjectRequest(w http.ResponseWriter,r *http.Request,s *Store,p auth.Principal) (auth.Role,bool) {
	path:=r.URL.Path
	if path=="/api/v1/session" || path=="/api/v1/keys" || strings.HasPrefix(path,"/api/v1/keys/") { return p.Role,true }
	if strings.HasPrefix(path,"/api/v1/organizations/") || strings.HasPrefix(path,"/api/v1/teams/") {
		orgID:=p.OrganizationID
		if strings.HasPrefix(path,"/api/v1/organizations/") { orgID=strings.Split(strings.TrimPrefix(path,"/api/v1/organizations/"),"/")[0] } else {
			teamID:=strings.Split(strings.TrimPrefix(path,"/api/v1/teams/"),"/")[0]
			if err:=s.db.QueryRow(r.Context(),"SELECT organization_id FROM organization_teams WHERE id=$1",teamID).Scan(&orgID);err!=nil{write(w,http.StatusNotFound,map[string]string{"error":"team not found"});return "",false}
		}
		if orgID!=p.OrganizationID { write(w,http.StatusForbidden,map[string]string{"error":"resource is outside the active organization"});return "",false }
		var member bool
		if err:=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM organization_members WHERE organization_id=$1 AND subject=$2 AND role='org_admin' AND status='active')",orgID,p.Subject).Scan(&member);err!=nil{serverError(w,err);return "",false}
		if !member { write(w,http.StatusForbidden,map[string]string{"error":"organization administrator membership required"});return "",false }
		return auth.Admin,true
	}
	if path=="/api/v1/notifications" { return p.Role,p.OrganizationID!="" }
	if path=="/api/v1/projects" {
		if r.Method==http.MethodGet { return p.Role,true }
		if r.Method==http.MethodPost && p.Role==auth.Admin { return p.Role,true }
		write(w,http.StatusForbidden,map[string]string{"error":"only organization administrators can create projects"});return "",false
	}
	if path=="/api/v1/metrics" || strings.HasPrefix(path,"/api/v1/audit/") || path=="/api/v1/agent/chat" {
		write(w,http.StatusForbidden,map[string]string{"error":"endpoint is not available to organization-scoped sessions"});return "",false
	}
	projectID,err:=requestProjectID(r,s)
	if err!=nil || projectID=="" { write(w,http.StatusForbidden,map[string]string{"error":"project_id is required and must resolve to a project in this organization"});return "",false }
	var orgRole,projectRole string
	err=s.db.QueryRow(r.Context(),`SELECT m.role,COALESCE(pm.role,team_role.role,'') FROM project_organizations po
		JOIN organization_members m ON m.organization_id=po.organization_id
		LEFT JOIN project_user_memberships pm ON pm.project_id=po.project_id AND pm.subject=m.subject AND pm.status='active'
		LEFT JOIN LATERAL (SELECT CASE WHEN bool_or(tm.role='team_admin') THEN 'project_admin' WHEN bool_or(tm.role='security_analyst') THEN 'security_analyst' WHEN bool_or(tm.role='viewer') THEN 'viewer' ELSE '' END AS role FROM team_projects tp JOIN team_members tm ON tm.team_id=tp.team_id WHERE tp.project_id=po.project_id AND tm.subject=m.subject AND tm.status='active') team_role ON true
		WHERE po.project_id=$1 AND po.organization_id=$2 AND m.subject=$3 AND m.status='active'`,projectID,p.OrganizationID,p.Subject).Scan(&orgRole,&projectRole)
	if err!=nil { write(w,http.StatusForbidden,map[string]string{"error":"no active organization membership for this project"});return "",false }
	if orgRole=="org_admin" { return auth.Admin,true }
	switch projectRole {case "project_admin":return auth.Admin,true;case "security_analyst":return auth.Analyst,true;case "viewer":return auth.Viewer,true;default:write(w,http.StatusForbidden,map[string]string{"error":"active per-user project membership is required"});return "",false}
}

func requestProjectID(r *http.Request,s *Store)(string,error) {
	if v:=clean(r.URL.Query().Get("project_id"));v!="" { return v,nil }
	path:=r.URL.Path
	var resourceID,query string
	switch {
	case strings.HasPrefix(path,"/api/v1/projects/") && (strings.Contains(path,"/members") || strings.Contains(path,"/asset-scope") || strings.Contains(path,"/emergency-stop") || strings.HasSuffix(path,"/posture") || strings.HasSuffix(path,"/authorization-preflight")):
		resourceID=strings.TrimPrefix(path,"/api/v1/projects/");resourceID=strings.Split(resourceID,"/")[0];query="SELECT id FROM projects WHERE id=$1"
	case strings.HasPrefix(path,"/api/v1/findings/") && strings.HasSuffix(path,"/artifacts"):
		resourceID=strings.TrimSuffix(strings.TrimPrefix(path,"/api/v1/findings/"),"/artifacts");query="SELECT project_id FROM findings WHERE id=$1"
	case strings.HasPrefix(path,"/api/v1/artifacts/"):
		resourceID=strings.TrimPrefix(path,"/api/v1/artifacts/");query="SELECT project_id FROM reproduction_artifacts WHERE id=$1"
	case strings.HasPrefix(path,"/api/v1/correlations/"):
		resourceID=strings.TrimPrefix(path,"/api/v1/correlations/");resourceID=strings.TrimSuffix(resourceID,"/review");query="SELECT project_id FROM finding_correlations WHERE id=$1"
	case strings.HasPrefix(path,"/api/v1/validation-reviews/"):
		resourceID=strings.TrimPrefix(path,"/api/v1/validation-reviews/");resourceID=strings.TrimSuffix(resourceID,"/review");query="SELECT project_id FROM validation_reviews WHERE id=$1"
	case strings.HasPrefix(path,"/api/v1/remediations/"):
		resourceID=strings.TrimPrefix(path,"/api/v1/remediations/");query="SELECT project_id FROM remediation_items WHERE id=$1"
	case strings.HasPrefix(path,"/api/v1/fixtures/"):
		resourceID=strings.TrimPrefix(path,"/api/v1/fixtures/");query="SELECT project_id FROM safe_fixtures WHERE id=$1"
	case strings.HasPrefix(path,"/api/v1/jobs/"):
		resourceID=strings.TrimPrefix(path,"/api/v1/jobs/");resourceID=strings.TrimSuffix(resourceID,"/approve");query="SELECT project_id FROM jobs WHERE id=$1"
	case strings.HasPrefix(path,"/api/v1/authorizations/"):
		resourceID=strings.TrimPrefix(path,"/api/v1/authorizations/");resourceID=strings.TrimSuffix(resourceID,"/revoke");query="SELECT project_id FROM authorizations WHERE id=$1"
	case strings.HasPrefix(path,"/api/v1/disclosures/"):
		resourceID=strings.TrimPrefix(path,"/api/v1/disclosures/");resourceID=strings.TrimSuffix(resourceID,"/review");query="SELECT rd.project_id FROM disclosure_reviews dr JOIN report_drafts rd ON rd.id=dr.report_id WHERE dr.id=$1"
	}
	if query!="" && resourceID!="" { var id string;err:=s.db.QueryRow(r.Context(),query,resourceID).Scan(&id);return id,err }
	if r.Method==http.MethodGet || r.Method==http.MethodHead { return "",nil }
	body,err:=io.ReadAll(io.LimitReader(r.Body,1<<20));if err!=nil{return "",err};r.Body=io.NopCloser(bytes.NewReader(body))
	var fields map[string]json.RawMessage
	if json.Unmarshal(body,&fields)!=nil { return "",nil }
	for _,key:=range []string{"project_id"} { var value string;if raw:=fields[key];len(raw)>0 && json.Unmarshal(raw,&value)==nil && clean(value)!="" { return clean(value),nil } }
	if raw:=fields["finding_id"];len(raw)>0 { var id string;if json.Unmarshal(raw,&id)==nil && id!="" { var project string;err=s.db.QueryRow(r.Context(),"SELECT project_id FROM findings WHERE id=$1",id).Scan(&project);return project,err } }
	if raw:=fields["report_id"];len(raw)>0 { var id string;if json.Unmarshal(raw,&id)==nil && id!="" { var project string;err=s.db.QueryRow(r.Context(),"SELECT project_id FROM report_drafts WHERE id=$1",id).Scan(&project);return project,err } }
	return "",nil
}

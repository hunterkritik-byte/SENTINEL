package main

import (
	"net/http"
	"strings"
	"time"

	"github.com/hunterkritik-byte/SENTINEL/internal/auth"
)

func organizationTeamsHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		orgID:=clean(r.PathValue("organization"));p:=principalFromContext(r.Context())
		var isAdmin bool
		if err:=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM organization_members WHERE organization_id=$1 AND subject=$2 AND role='org_admin' AND status='active')",orgID,p.Subject).Scan(&isAdmin);err!=nil{serverError(w,err);return}
		if !isAdmin{write(w,http.StatusForbidden,map[string]string{"error":"active organization administrator membership required"});return}
		switch r.Method {
		case http.MethodGet:
			rows,err:=s.db.Query(r.Context(),"SELECT id,name,slug,created_by,created_at FROM organization_teams WHERE organization_id=$1 ORDER BY name,id",orgID);if err!=nil{serverError(w,err);return};defer rows.Close()
			out:=[]map[string]any{};for rows.Next(){var id,name,slug,by string;var at time.Time;if err=rows.Scan(&id,&name,&slug,&by,&at);err!=nil{serverError(w,err);return};out=append(out,map[string]any{"id":id,"name":name,"slug":slug,"created_by":by,"created_at":at})};if err=rows.Err();err!=nil{serverError(w,err);return};write(w,http.StatusOK,out)
		case http.MethodPost:
			var in struct{ID string `json:"id"`;Name string `json:"name"`;Slug string `json:"slug"`};if !decode(w,r,&in){return}
			in.ID=clean(in.ID);in.Name=strings.TrimSpace(in.Name);in.Slug=strings.ToLower(clean(in.Slug))
			if in.ID==""||in.Name==""||in.Slug==""{write(w,http.StatusBadRequest,map[string]string{"error":"id, name and slug are required"});return}
			_,err:=s.db.Exec(r.Context(),"INSERT INTO organization_teams(id,organization_id,name,slug,created_by) VALUES($1,$2,$3,$4,$5)",in.ID,orgID,in.Name,in.Slug,p.Subject)
			if isUnique(err){write(w,http.StatusConflict,map[string]string{"error":"team id or slug already exists"});return};if err!=nil{serverError(w,err);return};write(w,http.StatusCreated,map[string]any{"id":in.ID,"organization_id":orgID,"name":in.Name,"slug":in.Slug})
		default:write(w,http.StatusMethodNotAllowed,map[string]string{"error":"method not allowed"})
		}
	}
}

func teamMembershipHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		teamID:=clean(r.PathValue("team"));p:=principalFromContext(r.Context())
		var orgID string
		if err:=s.db.QueryRow(r.Context(),"SELECT organization_id FROM organization_teams WHERE id=$1",teamID).Scan(&orgID);err!=nil{write(w,http.StatusNotFound,map[string]string{"error":"team not found"});return}
		var admin bool
		if err:=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM organization_members WHERE organization_id=$1 AND subject=$2 AND role='org_admin' AND status='active')",orgID,p.Subject).Scan(&admin);err!=nil{serverError(w,err);return}
		if !admin{write(w,http.StatusForbidden,map[string]string{"error":"organization administrator required"});return}
		switch r.Method {
		case http.MethodGet:
			rows,err:=s.db.Query(r.Context(),"SELECT tm.subject,tm.role,tm.status,tm.created_at,tm.updated_at FROM team_members tm WHERE tm.team_id=$1 ORDER BY tm.subject",teamID);if err!=nil{serverError(w,err);return};defer rows.Close()
			out:=[]map[string]any{};for rows.Next(){var subject,role,status string;var created,updated time.Time;if err=rows.Scan(&subject,&role,&status,&created,&updated);err!=nil{serverError(w,err);return};out=append(out,map[string]any{"subject":subject,"role":role,"status":status,"created_at":created,"updated_at":updated})};if err=rows.Err();err!=nil{serverError(w,err);return};write(w,http.StatusOK,out)
		case http.MethodPost:
			var in struct{Subject string `json:"subject"`;Role string `json:"role"`};if !decode(w,r,&in){return};in.Subject=clean(in.Subject);in.Role=strings.TrimSpace(in.Role)
			if in.Subject==""||(in.Role!="team_admin"&&in.Role!="security_analyst"&&in.Role!="viewer"){write(w,http.StatusBadRequest,map[string]string{"error":"subject and valid team role are required"});return}
			var member bool;if err:=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM organization_members WHERE organization_id=$1 AND subject=$2 AND status='active')",orgID,in.Subject).Scan(&member);err!=nil{serverError(w,err);return};if !member{write(w,http.StatusConflict,map[string]string{"error":"team member must first be an active organization member"});return}
			_,err:=s.db.Exec(r.Context(),"INSERT INTO team_members(team_id,subject,role,status) VALUES($1,$2,$3,'active') ON CONFLICT(team_id,subject) DO UPDATE SET role=EXCLUDED.role,status='active',updated_at=now()",teamID,in.Subject,in.Role);if err!=nil{serverError(w,err);return};write(w,http.StatusOK,map[string]any{"team_id":teamID,"subject":in.Subject,"role":in.Role})
		case http.MethodDelete:
			subject:=clean(r.PathValue("subject"));tag,err:=s.db.Exec(r.Context(),"DELETE FROM team_members WHERE team_id=$1 AND subject=$2",teamID,subject);if err!=nil{serverError(w,err);return};if tag.RowsAffected()==0{write(w,http.StatusNotFound,map[string]string{"error":"team membership not found"});return};w.WriteHeader(http.StatusNoContent)
		default:write(w,http.StatusMethodNotAllowed,map[string]string{"error":"method not allowed"})
		}
	}
}

func teamProjectHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		teamID:=clean(r.PathValue("team"));p:=principalFromContext(r.Context())
		var orgID string;if err:=s.db.QueryRow(r.Context(),"SELECT organization_id FROM organization_teams WHERE id=$1",teamID).Scan(&orgID);err!=nil{write(w,http.StatusNotFound,map[string]string{"error":"team not found"});return}
		var admin bool;if err:=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM organization_members WHERE organization_id=$1 AND subject=$2 AND role='org_admin' AND status='active')",orgID,p.Subject).Scan(&admin);err!=nil{serverError(w,err);return};if !admin{write(w,http.StatusForbidden,map[string]string{"error":"organization administrator required"});return}
		switch r.Method {
		case http.MethodGet:
			rows,err:=s.db.Query(r.Context(),"SELECT tp.project_id,tp.created_by,tp.created_at FROM team_projects tp WHERE tp.team_id=$1 ORDER BY tp.project_id",teamID);if err!=nil{serverError(w,err);return};defer rows.Close();out:=[]map[string]any{};for rows.Next(){var id,by string;var at time.Time;if err=rows.Scan(&id,&by,&at);err!=nil{serverError(w,err);return};out=append(out,map[string]any{"project_id":id,"created_by":by,"created_at":at})};write(w,http.StatusOK,out)
		case http.MethodPost:
			var in struct{ProjectID string `json:"project_id"`};if !decode(w,r,&in){return};in.ProjectID=clean(in.ProjectID);if in.ProjectID==""{write(w,http.StatusBadRequest,map[string]string{"error":"project_id is required"});return}
			tag,err:=s.db.Exec(r.Context(),`INSERT INTO team_projects(team_id,project_id,created_by)
				SELECT $1,p.id,$3 FROM projects p JOIN project_organizations po ON po.project_id=p.id
				WHERE p.id=$2 AND po.organization_id=$4 ON CONFLICT(team_id,project_id) DO NOTHING`,teamID,in.ProjectID,p.Subject,orgID)
			if err!=nil{serverError(w,err);return};if tag.RowsAffected()==0{write(w,http.StatusConflict,map[string]string{"error":"project is not mapped to this organization or is already assigned"});return};write(w,http.StatusCreated,map[string]any{"team_id":teamID,"project_id":in.ProjectID})
		case http.MethodDelete:
			projectID:=clean(r.PathValue("project"));tag,err:=s.db.Exec(r.Context(),"DELETE FROM team_projects WHERE team_id=$1 AND project_id=$2",teamID,projectID);if err!=nil{serverError(w,err);return};if tag.RowsAffected()==0{write(w,http.StatusNotFound,map[string]string{"error":"team project assignment not found"});return};w.WriteHeader(http.StatusNoContent)
		default:write(w,http.StatusMethodNotAllowed,map[string]string{"error":"method not allowed"})
		}
	}
}

var _ = auth.Admin

package main

import (
	"net/http"
	"time"
)


func projectMemberHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		projectID:=clean(r.PathValue("project"))
		if projectID=="" { write(w,400,map[string]string{"error":"project identifier is required"});return }
		var orgID string
		if err:=s.db.QueryRow(r.Context(),"SELECT organization_id FROM project_organizations WHERE project_id=$1 ORDER BY organization_id LIMIT 1",projectID).Scan(&orgID);err!=nil{write(w,404,map[string]string{"error":"project organization mapping not found"});return}
		if r.Method==http.MethodGet {
			rows,err:=s.db.Query(r.Context(),"SELECT subject,role,status,created_at,updated_at FROM project_user_memberships WHERE project_id=$1 ORDER BY subject",projectID);if err!=nil{serverError(w,err);return};defer rows.Close()
			out:=[]map[string]any{};for rows.Next(){var subject,role,status string;var created,updated time.Time;if err=rows.Scan(&subject,&role,&status,&created,&updated);err!=nil{serverError(w,err);return};out=append(out,map[string]any{"subject":subject,"role":role,"status":status,"created_at":created,"updated_at":updated})};write(w,200,out);return
		}
		if r.Method==http.MethodPost {
			var in struct{Subject string `json:"subject"`;Role string `json:"role"`}
			if !decode(w,r,&in){return};in.Subject=clean(in.Subject);in.Role=clean(in.Role)
			if in.Subject==""||(in.Role!="project_admin"&&in.Role!="security_analyst"&&in.Role!="viewer"){write(w,400,map[string]string{"error":"subject and valid project role are required"});return}
			var member bool;if err:=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM organization_members WHERE organization_id=$1 AND subject=$2 AND status='active')",orgID,in.Subject).Scan(&member);err!=nil{serverError(w,err);return}
			if !member{write(w,403,map[string]string{"error":"user must have active membership in the project's organization"});return}
			_,err:=s.db.Exec(r.Context(),"INSERT INTO project_user_memberships(project_id,subject,role,status) VALUES($1,$2,$3,'active') ON CONFLICT(project_id,subject) DO UPDATE SET role=EXCLUDED.role,status='active',updated_at=now()",projectID,in.Subject,in.Role)
			if err!=nil{serverError(w,err);return};write(w,200,map[string]string{"project_id":projectID,"subject":in.Subject,"role":in.Role,"status":"active"});return
		}
		if r.Method==http.MethodDelete {
			subject:=clean(r.PathValue("subject"));tag,err:=s.db.Exec(r.Context(),"UPDATE project_user_memberships SET status='suspended',updated_at=now() WHERE project_id=$1 AND subject=$2 AND status='active'",projectID,subject)
			if err!=nil{serverError(w,err);return};if tag.RowsAffected()==0{write(w,404,map[string]string{"error":"active project membership not found"});return};write(w,200,map[string]string{"project_id":projectID,"subject":subject,"status":"suspended"});return
		}
		w.Header().Set("Allow","GET, POST, DELETE");write(w,405,map[string]string{"error":"method not allowed"})
	}
}

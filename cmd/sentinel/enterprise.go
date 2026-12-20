package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func metricsHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		var projects,assets,findings,events,detections,jobs int64
		queries:=[]struct{q string;dst *int64}{
			{"SELECT count(*) FROM projects",&projects},
			{"SELECT count(*) FROM assets",&assets},
			{"SELECT count(*) FROM findings",&findings},
			{"SELECT count(*) FROM security_events",&events},
			{"SELECT count(*) FROM detection_findings",&detections},
			{"SELECT count(*) FROM jobs",&jobs},
		}
		for _,item:=range queries { if err:=s.db.QueryRow(r.Context(),item.q).Scan(item.dst);err!=nil { write(w,503,map[string]string{"error":"metrics are not available for this schema version"});return } }
		write(w,200,map[string]int64{"projects":projects,"assets":assets,"findings":findings,"events":events,"detections":detections,"jobs":jobs})
	}
}

func auditExportHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		limit:=1000
		if raw:=r.URL.Query().Get("limit");raw!="" { n,err:=strconv.Atoi(raw);if err!=nil||n<1||n>5000 { write(w,400,map[string]string{"error":"limit must be between 1 and 5000"});return };limit=n }
		rows,err:=s.db.Query(r.Context(),"SELECT id,subject,action,resource_type,details,created_at FROM audit_events ORDER BY id DESC LIMIT $1",limit)
		if err!=nil{serverError(w,err);return};defer rows.Close()
		out:=make([]map[string]any,0,limit)
		for rows.Next(){var id int64;var subject,action,kind string;var details json.RawMessage;var at time.Time;if err=rows.Scan(&id,&subject,&action,&kind,&details,&at);err!=nil{serverError(w,err);return};out=append(out,map[string]any{"id":id,"subject":subject,"action":action,"resource_type":kind,"details":details,"created_at":at})}
		if err=rows.Err();err!=nil{serverError(w,err);return}
		w.Header().Set("Content-Disposition","attachment; filename=sentinel-audit-export.json")
		write(w,200,out)
	}
}

func remediationHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			project:=clean(r.URL.Query().Get("project_id"))
			rows,err:=s.db.Query(r.Context(),"SELECT id,project_id,COALESCE(finding_id,''),title,owner,status,COALESCE(due_at::text,''),notes,updated_by,created_at,updated_at FROM remediation_items WHERE ($1='' OR project_id=$1) ORDER BY updated_at DESC LIMIT 500",project)
			if err!=nil{serverError(w,err);return};defer rows.Close()
			type item struct{ID string `json:"id"`;ProjectID string `json:"project_id"`;FindingID string `json:"finding_id"`;Title string `json:"title"`;Owner string `json:"owner"`;Status string `json:"status"`;DueAt string `json:"due_at"`;Notes string `json:"notes"`;UpdatedBy string `json:"updated_by"`;CreatedAt time.Time `json:"created_at"`;UpdatedAt time.Time `json:"updated_at"`}
			out:=[]item{};for rows.Next(){var x item;if err=rows.Scan(&x.ID,&x.ProjectID,&x.FindingID,&x.Title,&x.Owner,&x.Status,&x.DueAt,&x.Notes,&x.UpdatedBy,&x.CreatedAt,&x.UpdatedAt);err!=nil{serverError(w,err);return};out=append(out,x)};if err=rows.Err();err!=nil{serverError(w,err);return};write(w,200,out)
		case http.MethodPost:
			var in struct{ID string `json:"id"`;ProjectID string `json:"project_id"`;FindingID string `json:"finding_id"`;Title string `json:"title"`;Owner string `json:"owner"`;DueAt *time.Time `json:"due_at"`;Notes string `json:"notes"`}
			if !decode(w,r,&in){return};in.ID,in.ProjectID,in.Title,in.Owner=clean(in.ID),clean(in.ProjectID),strings.TrimSpace(in.Title),clean(in.Owner)
			if in.ID==""||in.ProjectID==""||in.Title==""||in.Owner==""{write(w,400,map[string]string{"error":"id, project_id, title and owner are required"});return}
			p:=principalFromContext(r.Context());var finding any;if clean(in.FindingID)!=""{finding=clean(in.FindingID)}
			_,err:=s.db.Exec(r.Context(),"INSERT INTO remediation_items(id,project_id,finding_id,title,owner,due_at,notes,updated_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",in.ID,in.ProjectID,finding,in.Title,in.Owner,in.DueAt,in.Notes,p.Subject)
			if err!=nil{if isUnique(err){write(w,409,map[string]string{"error":"remediation ID already exists"});return};serverError(w,err);return}
			write(w,201,map[string]string{"id":in.ID,"status":"open"})
		case http.MethodPatch:
			id:=r.PathValue("id");var in struct{Status string `json:"status"`;Notes string `json:"notes"`}
			if !decode(w,r,&in){return};in.Status=clean(in.Status)
			if in.Status!="open"&&in.Status!="in_progress"&&in.Status!="blocked"&&in.Status!="completed"{write(w,400,map[string]string{"error":"unsupported remediation status"});return}
			p:=principalFromContext(r.Context());tag,err:=s.db.Exec(r.Context(),"UPDATE remediation_items SET status=$2,notes=$3,updated_by=$4,updated_at=now() WHERE id=$1",id,in.Status,in.Notes,p.Subject)
			if err!=nil{serverError(w,err);return};if tag.RowsAffected()==0{write(w,404,map[string]string{"error":"remediation item not found"});return};write(w,200,map[string]string{"id":id,"status":in.Status})
		default: write(w,405,map[string]string{"error":"method not allowed"})
		}
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"strings"

)

func notificationEnqueueHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		var in struct{OrganizationID string `json:"organization_id"`;EventType string `json:"event_type"`;Payload json.RawMessage `json:"payload"`}
		if !decode(w,r,&in){return}
		in.OrganizationID=clean(in.OrganizationID);in.EventType=strings.TrimSpace(in.EventType)
		switch in.EventType{case "finding.created","finding.reviewed","validation.completed","remediation.updated","system.alert":default:write(w,400,map[string]string{"error":"unsupported notification event type"});return}
		if in.OrganizationID==""||len(in.Payload)==0||len(in.Payload)>8192||!json.Valid(in.Payload){write(w,400,map[string]string{"error":"organization_id and valid JSON payload up to 8 KiB are required"});return}
		p:=principalFromContext(r.Context())
		if p.OrganizationID!="" && in.OrganizationID!=p.OrganizationID { write(w,http.StatusForbidden,map[string]string{"error":"notification organization must match the active OIDC organization"});return }
		var allowed bool
		if err:=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM organization_members WHERE organization_id=$1 AND subject=$2 AND status='active' AND role IN ('org_admin','security_analyst'))",in.OrganizationID,p.Subject).Scan(&allowed);err!=nil{serverError(w,err);return}
		if !allowed {write(w,403,map[string]string{"error":"active organization analyst membership required"});return}
		var id int64
		err:=s.db.QueryRow(r.Context(),"INSERT INTO notification_outbox(organization_id,event_type,payload) VALUES($1,$2,$3::jsonb) RETURNING id",in.OrganizationID,in.EventType,string(in.Payload)).Scan(&id)
		if err!=nil{serverError(w,err);return}
		write(w,202,map[string]any{"id":id,"status":"queued","notice":"Delivery occurs only through enabled organization integrations."})
	}
}


package main

import (
	"context"
	"net/http"
	"errors"

	"github.com/jackc/pgx/v5"
	"strings"
	"time"

	"github.com/hunterkritik-byte/SENTINEL/internal/auth"
)

func projectEmergencyStopHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		projectID:=clean(r.PathValue("project"))
		if projectID=="" { write(w,http.StatusBadRequest,map[string]string{"error":"project is required"});return }
		p:=principalFromContext(r.Context())
		if p.Role!=auth.Admin { write(w,http.StatusForbidden,map[string]string{"error":"organization or project administrator required"});return }
		switch r.Method {
		case http.MethodGet:
			var stopped bool;var reason,changedBy string;var changedAt time.Time
			err:=s.db.QueryRow(r.Context(),"SELECT stopped,reason,changed_by,changed_at FROM project_emergency_stops WHERE project_id=$1",projectID).Scan(&stopped,&reason,&changedBy,&changedAt)
			if err!=nil { if errors.Is(err,pgx.ErrNoRows){write(w,http.StatusOK,map[string]any{"project_id":projectID,"stopped":false});return};serverError(w,err);return }
			write(w,http.StatusOK,map[string]any{"project_id":projectID,"stopped":stopped,"reason":reason,"changed_by":changedBy,"changed_at":changedAt})
		case http.MethodPost:
			var in struct { Stopped bool `json:"stopped"`; Reason string `json:"reason"` }
			if !decode(w,r,&in){return}
			in.Reason=strings.TrimSpace(in.Reason)
			if in.Stopped&&in.Reason=="" { write(w,http.StatusBadRequest,map[string]string{"error":"a reason is required to activate the emergency stop"});return }
			_,err:=s.db.Exec(r.Context(),`INSERT INTO project_emergency_stops(project_id,stopped,reason,changed_by)
				VALUES($1,$2,$3,$4) ON CONFLICT(project_id) DO UPDATE SET stopped=EXCLUDED.stopped,reason=EXCLUDED.reason,changed_by=EXCLUDED.changed_by,changed_at=now()`,projectID,in.Stopped,in.Reason,p.Subject)
			if isForeignKey(err){write(w,http.StatusNotFound,map[string]string{"error":"project not found"});return};if err!=nil{serverError(w,err);return}
			write(w,http.StatusOK,map[string]any{"project_id":projectID,"stopped":in.Stopped})
		default: write(w,http.StatusMethodNotAllowed,map[string]string{"error":"method not allowed"})
		}
	}
}

func projectAssetScopeHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		projectID:=clean(r.PathValue("project"));p:=principalFromContext(r.Context())
		switch r.Method {
		case http.MethodGet:
			rows,err:=s.db.Query(r.Context(),"SELECT id,asset_id,decision,rationale,created_by,created_at FROM project_asset_scope_rules WHERE project_id=$1 ORDER BY created_at,asset_id",projectID)
			if err!=nil{serverError(w,err);return};defer rows.Close()
			out:=[]map[string]any{}
			for rows.Next(){var id,asset,decision,rationale,by string;var at time.Time;if err=rows.Scan(&id,&asset,&decision,&rationale,&by,&at);err!=nil{serverError(w,err);return};out=append(out,map[string]any{"id":id,"asset_id":asset,"decision":decision,"rationale":rationale,"created_by":by,"created_at":at})}
			if err=rows.Err();err!=nil{serverError(w,err);return};write(w,http.StatusOK,out)
		case http.MethodPost:
			if p.Role!=auth.Admin { write(w,http.StatusForbidden,map[string]string{"error":"project administrator required"});return }
			var in struct{ID string `json:"id"`;AssetID string `json:"asset_id"`;Decision string `json:"decision"`;Rationale string `json:"rationale"`}
			if !decode(w,r,&in){return};in.ID=clean(in.ID);in.AssetID=clean(in.AssetID);in.Decision=strings.ToLower(strings.TrimSpace(in.Decision));in.Rationale=strings.TrimSpace(in.Rationale)
			if in.ID==""||in.AssetID==""||(in.Decision!="include"&&in.Decision!="exclude"){write(w,http.StatusBadRequest,map[string]string{"error":"id, exact asset_id and include/exclude decision are required"});return}
			_,err:=s.db.Exec(r.Context(),`INSERT INTO project_asset_scope_rules(id,project_id,asset_id,decision,rationale,created_by)
				SELECT $1,$2,a.id,$4,$5,$6 FROM assets a WHERE a.id=$3 AND a.project_id=$2
				ON CONFLICT(project_id,asset_id) DO UPDATE SET decision=EXCLUDED.decision,rationale=EXCLUDED.rationale,created_by=EXCLUDED.created_by,created_at=now()`,in.ID,projectID,in.AssetID,in.Decision,in.Rationale,p.Subject)
			if err!=nil{serverError(w,err);return};var exists bool;if err=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM project_asset_scope_rules WHERE project_id=$1 AND asset_id=$2)",projectID,in.AssetID).Scan(&exists);err!=nil{serverError(w,err);return};if !exists{write(w,http.StatusNotFound,map[string]string{"error":"asset does not exist in this project"});return}
			write(w,http.StatusCreated,map[string]any{"project_id":projectID,"asset_id":in.AssetID,"decision":in.Decision})
		case http.MethodDelete:
			if p.Role!=auth.Admin { write(w,http.StatusForbidden,map[string]string{"error":"project administrator required"});return }
			assetID:=clean(r.PathValue("asset"));tag,err:=s.db.Exec(r.Context(),"DELETE FROM project_asset_scope_rules WHERE project_id=$1 AND asset_id=$2",projectID,assetID);if err!=nil{serverError(w,err);return};if tag.RowsAffected()==0{write(w,http.StatusNotFound,map[string]string{"error":"scope rule not found"});return};w.WriteHeader(http.StatusNoContent)
		default:write(w,http.StatusMethodNotAllowed,map[string]string{"error":"method not allowed"})
		}
	}
}

func emergencyStopped(ctx context.Context,s *Store,projectID string)(bool,error){
	if projectID=="" { return false,nil }
	var stopped bool
	err:=s.db.QueryRow(ctx,"SELECT stopped FROM project_emergency_stops WHERE project_id=$1",projectID).Scan(&stopped)
	if errors.Is(err,pgx.ErrNoRows){return false,nil}
	return stopped,err
}

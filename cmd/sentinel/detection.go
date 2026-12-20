package main

import (
	"encoding/json"
	"net/http"
\t"strconv"
	"strings"
	"time"

	"github.com/hunterkritik-byte/SENTINEL/internal/detection"
)

type telemetryInput struct {
	ID string `json:"id"`
	ProjectID string `json:"project_id"`
	AssetID string `json:"asset_id"`
	AuthorizationID string `json:"authorization_id"`
	Source string `json:"source"`
	Type string `json:"event_type"`
	Actor string `json:"actor_key"`
	Resource string `json:"resource_key"`
	OccurredAt time.Time `json:"occurred_at"`
	EvidenceID string `json:"evidence_id"`
	Metadata map[string]any `json:"metadata"`
}

var allowedEventTypes = map[string]bool{
	"agent.action":true,"agent.retry":true,"api.request":true,"api.error":true,
	"auth.denied":true,"identity.permission_changed":true,"resource.access":true,
	"operation.failed":true,"operation.completed":true,
}

func eventIngestHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		var in telemetryInput
		if !decode(w,r,&in) { return }
		in.ID,in.ProjectID,in.AssetID,in.AuthorizationID,in.Source,in.Type = clean(in.ID),clean(in.ProjectID),clean(in.AssetID),clean(in.AuthorizationID),clean(in.Source),clean(in.Type)
		if in.ID==""||in.ProjectID==""||in.AssetID==""||in.AuthorizationID==""||in.Source==""||!allowedEventTypes[in.Type]||in.OccurredAt.IsZero() {
			write(w,http.StatusBadRequest,map[string]string{"error":"event identifiers, source, allowed event_type and occurred_at are required"}); return
		}
		if len(in.Actor)>256||len(in.Resource)>512||len(in.Metadata)>32 { write(w,400,map[string]string{"error":"event fields exceed limits"}); return }
		var authorized bool
		err:=s.db.QueryRow(r.Context(),`SELECT EXISTS(SELECT 1 FROM authorizations WHERE id=$1 AND project_id=$2 AND asset_id=$3 AND revoked_at IS NULL AND expires_at>now())`,in.AuthorizationID,in.ProjectID,in.AssetID).Scan(&authorized)
		if err!=nil { serverError(w,err); return }
		if !authorized { write(w,403,map[string]string{"error":"current authorization must match exact project and asset"}); return }
		if in.EvidenceID!="" {
			var evidenceMatches bool
			err=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM evidence_objects WHERE id=$1 AND project_id=$2)",in.EvidenceID,in.ProjectID).Scan(&evidenceMatches)
			if err!=nil { serverError(w,err); return }
			if !evidenceMatches { write(w,404,map[string]string{"error":"evidence not found in project"}); return }
		}
		metadata,err:=json.Marshal(in.Metadata); if err!=nil { write(w,400,map[string]string{"error":"invalid metadata"}); return }
		_,err=s.db.Exec(r.Context(),`INSERT INTO security_events(id,project_id,asset_id,source,event_type,actor_key,resource_key,occurred_at,metadata,evidence_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,NULLIF($10,'')) ON CONFLICT DO NOTHING`,in.ID,in.ProjectID,in.AssetID,in.Source,in.Type,in.Actor,in.Resource,in.OccurredAt,metadata,in.EvidenceID)
		if err!=nil { if isForeignKey(err) { write(w,404,map[string]string{"error":"project, asset or evidence not found"}); return }; serverError(w,err); return }
		findings,err:=correlateProjectEvents(r,s,in.ProjectID,in.AssetID)
		if err!=nil { serverError(w,err); return }
		write(w,http.StatusAccepted,map[string]any{"event_id":in.ID,"status":"stored","generated_findings":findings,"notice":"Detections are advisory anomaly signals and require human review."})
	}
}

func correlateProjectEvents(r *http.Request,s *Store,projectID,assetID string)(int,error) {
	rows,err:=s.db.Query(r.Context(),`SELECT id,project_id,asset_id,source,event_type,actor_key,resource_key,occurred_at,COALESCE(evidence_id,'')
		FROM security_events WHERE project_id=$1 AND asset_id=$2 AND occurred_at>now()-interval '24 hours' ORDER BY occurred_at`,projectID,assetID)
	if err!=nil{return 0,err}; defer rows.Close()
	events:=[]detection.Event{}
	for rows.Next(){var e detection.Event;if err=rows.Scan(&e.ID,&e.ProjectID,&e.AssetID,&e.Source,&e.Type,&e.Actor,&e.Resource,&e.At,&e.EvidenceID);err!=nil{return 0,err};events=append(events,e)}
	if err=rows.Err();err!=nil{return 0,err}
	baselines:=map[string]detection.Baseline{}
	br,err:=s.db.Query(r.Context(),`SELECT event_type,sample_count,window_seconds,expected_count,deviation_factor FROM behavior_baselines WHERE project_id=$1 AND asset_id=$2`,projectID,assetID)
	if err!=nil{return 0,err}
	for br.Next(){var typ string;var b detection.Baseline;var seconds int;if err=br.Scan(&typ,&b.SampleCount,&seconds,&b.ExpectedCount,&b.DeviationFactor);err!=nil{br.Close();return 0,err};b.Window=time.Duration(seconds)*time.Second;baselines[projectID+"|"+assetID+"|"+typ]=b}
	br.Close()
	detected:=detection.Correlate(events,baselines);created:=0
	for _,d:=range detected {
		ids,_:=json.Marshal(d.EventIDs);evidence,_:=json.Marshal(d.EvidenceIDs)
		_,err=s.db.Exec(r.Context(),`INSERT INTO detection_findings(id,project_id,asset_id,rule_id,title,rationale,confidence,first_seen,last_seen,event_ids,evidence_ids)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb) ON CONFLICT(id) DO NOTHING`,
			d.ID,d.ProjectID,d.AssetID,d.RuleID,d.Title,d.Rationale,d.Confidence,d.FirstSeen,d.LastSeen,ids,evidence)
		if err!=nil{return created,err};created++
	}
	return created,nil
}

func detectionListHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		project:=strings.TrimSpace(r.URL.Query().Get("project_id"))
		if project=="" { write(w,400,map[string]string{"error":"project_id query parameter is required"});return }
		rows,err:=s.db.Query(r.Context(),`SELECT id,asset_id,rule_id,title,rationale,confidence,first_seen,last_seen,event_ids,evidence_ids,status
			FROM detection_findings WHERE project_id=$1 ORDER BY last_seen DESC LIMIT 200`,project)
		if err!=nil { serverError(w,err);return };defer rows.Close()
		out:=[]map[string]any{}
		for rows.Next(){var id,asset,rule,title,rationale,confidence,status string;var first,last time.Time;var eventIDs,evidenceIDs []byte
			if err=rows.Scan(&id,&asset,&rule,&title,&rationale,&confidence,&first,&last,&eventIDs,&evidenceIDs,&status);err!=nil{serverError(w,err);return}
			out=append(out,map[string]any{"id":id,"asset_id":asset,"rule_id":rule,"title":title,"rationale":rationale,"confidence":confidence,"first_seen":first,"last_seen":last,"event_ids":json.RawMessage(eventIDs),"evidence_ids":json.RawMessage(evidenceIDs),"status":status})
		}
		if err=rows.Err();err!=nil{serverError(w,err);return};write(w,200,out)
	}
}

func baselineHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		var in struct{ProjectID string `json:"project_id"`;AssetID string `json:"asset_id"`;EventType string `json:"event_type"`;SampleCount int `json:"sample_count"`;WindowSeconds int `json:"window_seconds"`;ExpectedCount float64 `json:"expected_count"`;DeviationFactor float64 `json:"deviation_factor"`}
		if !decode(w,r,&in){return}
		in.ProjectID,in.AssetID,in.EventType=clean(in.ProjectID),clean(in.AssetID),clean(in.EventType)
		if in.ProjectID==""||in.AssetID==""||!allowedEventTypes[in.EventType]||in.SampleCount<30||in.WindowSeconds<1||in.WindowSeconds>86400||in.ExpectedCount<0||in.DeviationFactor<1||in.DeviationFactor>100 {write(w,400,map[string]string{"error":"baseline requires a valid scope, supported event type, at least 30 samples, bounded window and deviation factor"});return}
		var assetMatches bool
		err:=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND project_id=$2)",in.AssetID,in.ProjectID).Scan(&assetMatches)
		if err!=nil { serverError(w,err);return }
		if !assetMatches { write(w,403,map[string]string{"error":"baseline asset must belong to the specified project"});return }
		_,err=s.db.Exec(r.Context(),`INSERT INTO behavior_baselines(project_id,asset_id,event_type,sample_count,window_seconds,expected_count,deviation_factor)
			VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(project_id,asset_id,event_type,window_seconds) DO UPDATE SET sample_count=EXCLUDED.sample_count,expected_count=EXCLUDED.expected_count,deviation_factor=EXCLUDED.deviation_factor,updated_at=now()`,in.ProjectID,in.AssetID,in.EventType,in.SampleCount,in.WindowSeconds,in.ExpectedCount,in.DeviationFactor)
		if err!=nil {if isForeignKey(err){write(w,404,map[string]string{"error":"project or asset not found"});return};serverError(w,err);return}
		write(w,201,map[string]string{"status":"baseline_saved","notice":"Baseline values are operator-supplied; verify their provenance before relying on detections."})
	}
}

func eventTimelineHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		project:=strings.TrimSpace(r.URL.Query().Get("project_id"))
		asset:=strings.TrimSpace(r.URL.Query().Get("asset_id"))
		if project=="" { write(w,400,map[string]string{"error":"project_id query parameter is required"});return }
		limit:=100
		if raw:=r.URL.Query().Get("limit");raw!="" {
			n,err:=strconv.Atoi(raw)
			if err!=nil||n<1||n>500 { write(w,400,map[string]string{"error":"limit must be between 1 and 500"});return }
			limit=n
		}
		rows,err:=s.db.Query(r.Context(),`SELECT id,asset_id,source,event_type,actor_key,resource_key,occurred_at,received_at,COALESCE(evidence_id,''),metadata
			FROM security_events WHERE project_id=$1 AND ($2='' OR asset_id=$2) ORDER BY occurred_at DESC,id DESC LIMIT $3`,project,asset,limit)
		if err!=nil { serverError(w,err);return };defer rows.Close()
		out:=[]map[string]any{}
		for rows.Next() {
			var id,assetID,source,eventType,actor,resource,evidenceID string
			var occurred,received time.Time
			var metadata []byte
			if err=rows.Scan(&id,&assetID,&source,&eventType,&actor,&resource,&occurred,&received,&evidenceID,&metadata);err!=nil { serverError(w,err);return }
			out=append(out,map[string]any{"id":id,"asset_id":assetID,"source":source,"event_type":eventType,"actor_key":actor,"resource_key":resource,"occurred_at":occurred,"received_at":received,"evidence_id":evidenceID,"metadata":json.RawMessage(metadata)})
		}
		if err=rows.Err();err!=nil { serverError(w,err);return }
		write(w,200,out)
	}
}

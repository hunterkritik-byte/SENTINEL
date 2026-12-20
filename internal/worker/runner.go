package worker

import (
 "context"
 "encoding/json"
 "errors"

 "github.com/jackc/pgx/v5"
 "github.com/jackc/pgx/v5/pgxpool"
 "github.com/hunterkritik-byte/SENTINEL/internal/evidence"
)

var ErrNoJob=errors.New("no approved job available")
type Runner struct { DB *pgxpool.Pool; EvidenceRoot string }
type Job struct { ID string; ProjectID string; AssetID string; AuthorizationID string; Kind string; Payload json.RawMessage }

func (r *Runner) Claim(ctx context.Context)(*Job,error){
 tx,err:=r.DB.Begin(ctx);if err!=nil{return nil,err};defer tx.Rollback(ctx)
 _,err=tx.Exec(ctx,"UPDATE jobs j SET status='expired',finished_at=now(),error_code='authorization_expired_or_revoked' FROM authorizations a WHERE a.id=j.authorization_id AND j.status IN ('pending','approved') AND (a.revoked_at IS NOT NULL OR a.expires_at<=now())")
 if err!=nil{return nil,err}
 var j Job
 err=tx.QueryRow(ctx,"SELECT j.id,j.project_id,j.asset_id,j.authorization_id,j.kind,j.payload FROM jobs j JOIN authorizations a ON a.id=j.authorization_id WHERE j.status='approved' AND a.revoked_at IS NULL AND a.expires_at>now() AND a.project_id=j.project_id AND a.asset_id=j.asset_id AND EXISTS(SELECT 1 FROM project_asset_scope_rules sr WHERE sr.project_id=j.project_id AND sr.asset_id=j.asset_id AND sr.decision='include') AND NOT EXISTS(SELECT 1 FROM project_emergency_stops es WHERE es.project_id=j.project_id AND es.stopped=true) ORDER BY j.created_at,j.id LIMIT 1 FOR UPDATE OF j SKIP LOCKED").Scan(&j.ID,&j.ProjectID,&j.AssetID,&j.AuthorizationID,&j.Kind,&j.Payload)
 if errors.Is(err,pgx.ErrNoRows){if commitErr:=tx.Commit(ctx);commitErr!=nil{return nil,commitErr};return nil,ErrNoJob};if err!=nil{return nil,err}
 if j.Kind!="evidence_integrity"{_,_=tx.Exec(ctx,"UPDATE jobs SET status='failed',finished_at=now(),error_code='unsupported_job_kind' WHERE id=$1",j.ID);if commitErr:=tx.Commit(ctx);commitErr!=nil{return nil,commitErr};return nil,errors.New("job kind is not enabled by this worker")}
 _,err=tx.Exec(ctx,"UPDATE jobs SET status='running',started_at=now() WHERE id=$1 AND status='approved'",j.ID);if err!=nil{return nil,err}
 if err=tx.Commit(ctx);err!=nil{return nil,err};return &j,nil
}

func (r *Runner) ProcessOne(ctx context.Context)error{
 j,err:=r.Claim(ctx);if err!=nil{return err}
 var payload struct{EvidenceID string `json:"evidence_id"`}
 if err=json.Unmarshal(j.Payload,&payload);err!=nil||payload.EvidenceID==""{_,_=r.DB.Exec(ctx,"UPDATE jobs SET status='failed',finished_at=now(),error_code='invalid_payload' WHERE id=$1",j.ID);return errors.New("job payload must include evidence_id")}
 var stillAuthorized bool
 err=r.DB.QueryRow(ctx,"SELECT EXISTS(SELECT 1 FROM authorizations WHERE id=$1 AND project_id=$2 AND asset_id=$3 AND revoked_at IS NULL AND expires_at>now()) AND EXISTS(SELECT 1 FROM project_asset_scope_rules sr WHERE sr.project_id=$2 AND sr.asset_id=$3 AND sr.decision='include') AND NOT EXISTS(SELECT 1 FROM project_emergency_stops es WHERE es.project_id=$2 AND es.stopped=true)",j.AuthorizationID,j.ProjectID,j.AssetID).Scan(&stillAuthorized)
 if err!=nil || !stillAuthorized { _,_=r.DB.Exec(ctx,"UPDATE jobs SET status='expired',finished_at=now(),error_code='authorization_expired_or_revoked' WHERE id=$1",j.ID); if err!=nil{return err};return errors.New("authorization expired or revoked before processing") }
 var key,expected string
 err=r.DB.QueryRow(ctx,"SELECT storage_key,sha256 FROM evidence_objects WHERE id=$1 AND project_id=$2",payload.EvidenceID,j.ProjectID).Scan(&key,&expected)
 if err!=nil{_,_=r.DB.Exec(ctx,"UPDATE jobs SET status='failed',finished_at=now(),error_code='evidence_not_found' WHERE id=$1",j.ID);return err}
 ok,err:=evidence.Verify(r.EvidenceRoot,key,expected)
 if err!=nil||!ok{_,_=r.DB.Exec(ctx,"UPDATE jobs SET status='failed',finished_at=now(),error_code='integrity_check_failed' WHERE id=$1",j.ID);if err!=nil{return err};return errors.New("evidence integrity mismatch")}
 result,_:=json.Marshal(map[string]any{"evidence_id":payload.EvidenceID,"sha256":expected,"integrity":"verified"})
 _,err=r.DB.Exec(ctx,"UPDATE jobs SET status='completed',finished_at=now(),result=$2::jsonb WHERE id=$1 AND status='running'",j.ID,string(result))
 return err
}

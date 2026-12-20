package worker

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrNoJob = errors.New("no approved job available")

type Runner struct { DB *pgxpool.Pool; PollInterval time.Duration }

type Job struct {
	ID string
	ProjectID string
	AssetID string
	AuthorizationID string
	Kind string
	Payload json.RawMessage
}

func (r *Runner) Claim(ctx context.Context) (*Job,error) {
	tx,err:=r.DB.Begin(ctx);if err!=nil{return nil,err};defer tx.Rollback(ctx)
	var j Job
	err=tx.QueryRow(ctx,`SELECT j.id,j.project_id,j.asset_id,j.authorization_id,j.kind,j.payload
		FROM jobs j JOIN authorizations a ON a.id=j.authorization_id
		WHERE j.status='approved' AND a.revoked_at IS NULL AND a.expires_at>now()
		AND a.project_id=j.project_id AND a.asset_id=j.asset_id
		ORDER BY j.created_at,j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1`).Scan(&j.ID,&j.ProjectID,&j.AssetID,&j.AuthorizationID,&j.Kind,&j.Payload)
	if errors.Is(err,pgx.ErrNoRows){return nil,ErrNoJob};if err!=nil{return nil,err}
	if j.Kind!="evidence_integrity" && j.Kind!="metadata_review" {return nil,errors.New("job kind is not allowlisted")}
	_,err=tx.Exec(ctx,"UPDATE jobs SET status='running',started_at=now() WHERE id=$1 AND status='approved'",j.ID);if err!=nil{return nil,err}
	if err=tx.Commit(ctx);err!=nil{return nil,err}
	return &j,nil
}

func (r *Runner) ProcessOne(ctx context.Context) error {
	j,err:=r.Claim(ctx);if err!=nil{return err}
	// Initial worker is deliberately metadata-only. No shell, scanner, URL fetch,
	// arbitrary plugin, or network operation is reachable from this dispatch.
	result:=map[string]any{"job_id":j.ID,"kind":j.Kind,"mode":"metadata-only","note":"Adapter execution is not enabled in this build."}
	raw,_:=json.Marshal(result)
	_,err=r.DB.Exec(ctx,"UPDATE jobs SET status='completed',finished_at=now(),result=$2::jsonb WHERE id=$1 AND status='running'",j.ID,string(raw))
	return err
}

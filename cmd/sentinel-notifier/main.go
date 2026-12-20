package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type delivery struct {
	ID int64
	OutboxID int64
	IntegrationID string
	Provider string
	SecretReference string
	EventType string
	Payload []byte
	Settings []byte
	Attempts int
}

var githubPart=regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

func main(){
	dsn:=os.Getenv("DATABASE_URL");if dsn==""{log.Fatal("DATABASE_URL is required")}
	cfg,err:=pgxpool.ParseConfig(dsn);if err!=nil{log.Fatal(err)}
	db,err:=pgxpool.NewWithConfig(context.Background(),cfg);if err!=nil{log.Fatal(err)};defer db.Close()
	client:=&http.Client{Timeout:8*time.Second}
	ticker:=time.NewTicker(2*time.Second);defer ticker.Stop()
	for {if err=runBatch(context.Background(),db,client);err!=nil{log.Printf("notification batch failed: %v",err)};<-ticker.C}
}

func runBatch(ctx context.Context,db *pgxpool.Pool,client *http.Client)error{
	_,err:=db.Exec(ctx,`INSERT INTO notification_deliveries(outbox_id,integration_id)
		SELECT o.id,i.id FROM notification_outbox o JOIN integration_configs i ON i.enabled=true
		AND (i.organization_id IS NULL OR i.organization_id=o.organization_id)
		WHERE o.status='pending' ON CONFLICT(outbox_id,integration_id) DO NOTHING`)
	if err!=nil{return err}
	for n:=0;n<20;n++{
		tx,err:=db.Begin(ctx);if err!=nil{return err}
		var d delivery
		err=tx.QueryRow(ctx,`SELECT d.id,d.outbox_id,d.integration_id,i.provider,i.secret_reference,o.event_type,o.payload,o.created_at::text,i.settings,d.attempts
			FROM notification_deliveries d JOIN integration_configs i ON i.id=d.integration_id
			JOIN notification_outbox o ON o.id=d.outbox_id
			WHERE d.status IN ('pending','failed') AND d.next_attempt_at<=now() AND d.attempts<8
			ORDER BY d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED`).Scan(&d.ID,&d.OutboxID,&d.IntegrationID,&d.Provider,&d.SecretReference,&d.EventType,&d.Payload,new(string),&d.Settings,&d.Attempts)
		if errors.Is(err,pgx.ErrNoRows){_ = tx.Rollback(ctx);break};if err!=nil{_ = tx.Rollback(ctx);return err}
		_,err=tx.Exec(ctx,"UPDATE notification_deliveries SET status='pending',attempts=attempts+1 WHERE id=$1",d.ID)
		if err!=nil{_ = tx.Rollback(ctx);return err}
		if err=tx.Commit(ctx);err!=nil{return err}
		sendErr:=deliver(ctx,client,d)
		if sendErr==nil{
			_,err=db.Exec(ctx,"UPDATE notification_deliveries SET status='delivered',delivered_at=now(),last_error_code=NULL WHERE id=$1",d.ID)
		}else{
			delay:=time.Duration(1<<min(d.Attempts,9))*time.Second
			if delay>15*time.Minute{delay=15*time.Minute}
			_,err=db.Exec(ctx,"UPDATE notification_deliveries SET status=CASE WHEN attempts>=8 THEN 'failed' ELSE 'pending' END,last_error_code=$2,next_attempt_at=now()+$3::interval WHERE id=$1",d.ID,errorCode(sendErr),fmt.Sprintf("%f seconds",delay.Seconds()))
		}
		if err!=nil{return err}
		_,err=db.Exec(ctx,`UPDATE notification_outbox o SET status=CASE
			WHEN EXISTS(SELECT 1 FROM notification_deliveries x WHERE x.outbox_id=o.id AND x.status='failed') THEN 'failed'
			WHEN EXISTS(SELECT 1 FROM notification_deliveries x WHERE x.outbox_id=o.id) AND NOT EXISTS(SELECT 1 FROM notification_deliveries x WHERE x.outbox_id=o.id AND x.status<>'delivered') THEN 'delivered'
			ELSE 'pending' END,
			delivered_at=CASE WHEN NOT EXISTS(SELECT 1 FROM notification_deliveries x WHERE x.outbox_id=o.id AND x.status<>'delivered') THEN now() ELSE delivered_at END
			WHERE o.id=$1`,d.OutboxID)
		if err!=nil{return err}
	}
	return nil
}

func deliver(ctx context.Context,client *http.Client,d delivery)error{
	if d.SecretReference==""{return errors.New("missing_secret_reference")}
	secret:=strings.TrimSpace(os.Getenv(d.SecretReference));if secret==""{return errors.New("missing_delivery_secret")}
	var target string;var body []byte;var headers map[string]string
	switch d.Provider{
	case "slack_webhook":
		u,err:=url.Parse(secret);if err!=nil||u.Scheme!="https"||u.Host!="hooks.slack.com"||!strings.HasPrefix(u.Path,"/services/"){return errors.New("invalid_slack_webhook")}
		target=secret
		var payload any;if err=json.Unmarshal(d.Payload,&payload);err!=nil{return errors.New("invalid_outbox_payload")}
		msg,_:=json.Marshal(map[string]any{"text":"SENTINEL event: "+d.EventType,"attachments":[]any{map[string]any{"text":string(d.Payload)}}})
		body=msg
	case "github":
		var settings struct{Owner string `json:"owner"`;Repo string `json:"repo"`;EventType string `json:"event_type"`}
		if err:=json.Unmarshal(d.Settings,&settings);err!=nil{return errors.New("invalid_github_settings")}
		if !githubPart.MatchString(settings.Owner)||!githubPart.MatchString(settings.Repo){return errors.New("invalid_github_repository")}
		event:=settings.EventType;if event==""{event="sentinel-"+strings.ReplaceAll(d.EventType," ","-")}
		if len(event)>100{return errors.New("invalid_github_event_type")}
		target="https://api.github.com/repos/"+settings.Owner+"/"+settings.Repo+"/dispatches"
		body,_=json.Marshal(map[string]any{"event_type":event,"client_payload":json.RawMessage(d.Payload)})
		headers=map[string]string{"Authorization":"Bearer "+secret,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"}
	default:return errors.New("unsupported_provider")
	}
	req,err:=http.NewRequestWithContext(ctx,http.MethodPost,target,bytes.NewReader(body));if err!=nil{return err}
	req.Header.Set("Content-Type","application/json");for k,v:=range headers{req.Header.Set(k,v)}
	resp,err:=client.Do(req);if err!=nil{return errors.New("delivery_transport_error")};defer resp.Body.Close()
	_,_=io.Copy(io.Discard,io.LimitReader(resp.Body,4096))
	if resp.StatusCode<200||resp.StatusCode>=300{return fmt.Errorf("provider_http_%d",resp.StatusCode)}
	return nil
}
func errorCode(err error)string{if err==nil{return ""};s:=err.Error();if len(s)>80{s=s[:80]};return s}

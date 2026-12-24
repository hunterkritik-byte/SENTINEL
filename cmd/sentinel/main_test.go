package main

import (
 "context"
 "encoding/json"
 "fmt"
 "net/http"
 "net/http/httptest"
 "os"
 "strings"
 "testing"
 "time"
)

func apiRequest(t *testing.T,h http.Handler,method,path,body string)*httptest.ResponseRecorder{
 t.Helper();req:=httptest.NewRequest(method,path,strings.NewReader(body));if token:=os.Getenv("SENTINEL_ADMIN_TOKEN");token!=""{req.Header.Set("Authorization","Bearer "+token)}
 if token:=os.Getenv("SENTINEL_APPROVAL_TOKEN");token!=""{req.Header.Set("X-Sentinel-Approval",token)};rec:=httptest.NewRecorder();h.ServeHTTP(rec,req);return rec
}
func TestAPIWithPostgres(t *testing.T){
 url:=os.Getenv("DATABASE_URL");if url==""{t.Skip("DATABASE_URL not set; GitHub Actions supplies disposable PostgreSQL")}
 oldToken:=os.Getenv("SENTINEL_ADMIN_TOKEN"); oldViewer:=os.Getenv("SENTINEL_VIEWER_TOKEN"); oldApproval:=os.Getenv("SENTINEL_APPROVAL_TOKEN"); _=os.Setenv("SENTINEL_ADMIN_TOKEN","sentinel-test-admin-token"); _=os.Setenv("SENTINEL_VIEWER_TOKEN","sentinel-test-viewer-token"); _=os.Setenv("SENTINEL_APPROVAL_TOKEN","sentinel-test-approval-token"); defer os.Setenv("SENTINEL_ADMIN_TOKEN",oldToken); defer os.Setenv("SENTINEL_VIEWER_TOKEN",oldViewer); defer os.Setenv("SENTINEL_APPROVAL_TOKEN",oldApproval)
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 store,err:=newStore(ctx,url);if err!=nil{t.Fatal(err)};defer store.db.Close()
 if _,err=store.db.Exec(ctx,"TRUNCATE detection_findings,security_events,behavior_baselines,audit_events,jobs,evidence_objects,authorizations,findings,assets,projects CASCADE");err!=nil{t.Fatal(err)}
 h:=newHandler(store)
 unauth:=httptest.NewRecorder(); h.ServeHTTP(unauth,httptest.NewRequest(http.MethodGet,"/api/v1/projects",nil)); if unauth.Code!=http.StatusUnauthorized { t.Fatalf("unauthenticated request=%d",unauth.Code) }
 viewerReq:=httptest.NewRequest(http.MethodPost,"/api/v1/projects",strings.NewReader(`{"id":"blocked","name":"Blocked","owner":"viewer"}`)); viewerReq.Header.Set("Authorization","Bearer sentinel-test-viewer-token"); viewerRec:=httptest.NewRecorder(); h.ServeHTTP(viewerRec,viewerReq); if viewerRec.Code!=http.StatusForbidden { t.Fatalf("viewer write=%d",viewerRec.Code) }
 rec:=apiRequest(t,h,http.MethodGet,"/healthz","");if rec.Code!=http.StatusOK{t.Fatalf("health=%d",rec.Code)}
 diag:=apiRequest(t,h,http.MethodGet,"/api/v1/system/diagnostics","")
 if diag.Code!=http.StatusOK{t.Fatalf("diagnostics=%d %s",diag.Code,diag.Body)}
 var health systemDiagnostics
 if err=json.Unmarshal(diag.Body.Bytes(),&health);err!=nil{t.Fatal(err)}
 if health.Status!="ok"||health.Database!="connected"||health.Service!="sentinel-api"||health.GoVersion==""{t.Fatalf("unexpected diagnostics: %+v",health)}
 if health.PoolTotal<1||health.UptimeSecs<0{t.Fatalf("invalid pool/uptime metrics: %+v",health)}

 rec=apiRequest(t,h,http.MethodPost,"/api/v1/projects",`{"id":"p1","name":"Research","owner":"team"}`);if rec.Code!=http.StatusCreated{t.Fatalf("project create=%d %s",rec.Code,rec.Body)}
 var p Project;if err=json.Unmarshal(rec.Body.Bytes(),&p);err!=nil{t.Fatal(err)};if p.ID!="p1"||p.CreatedAt.IsZero(){t.Fatalf("unexpected project: %+v",p)}
 if got:=apiRequest(t,h,http.MethodPost,"/api/v1/projects",`{"id":"p1","name":"Duplicate","owner":"team"}`).Code;got!=http.StatusConflict{t.Fatalf("duplicate project=%d",got)}
 rec=apiRequest(t,h,http.MethodPost,"/api/v1/assets",`{"id":"a1","project_id":"p1","kind":"domain","value":"example.test","authorization":"scope-1"}`);if rec.Code!=http.StatusCreated{t.Fatalf("asset create=%d %s",rec.Code,rec.Body)}
 if _,err=store.db.Exec(ctx,"INSERT INTO project_asset_scope_rules(id,project_id,asset_id,decision,created_by) VALUES('scope-test-a1','p1','a1','include','test')");err!=nil{t.Fatal(err)}
 authBody:=fmt.Sprintf(`{"id":"auth1","project_id":"p1","asset_id":"a1","approved_by":"test-reviewer","expires_at":%q}`,time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
 rec=apiRequest(t,h,http.MethodPost,"/api/v1/authorizations",authBody);if rec.Code!=http.StatusCreated{t.Fatalf("authorization create=%d %s",rec.Code,rec.Body)}
 eventTime:=time.Now().UTC().Format(time.RFC3339)
 for i:=0;i<10;i++ {
  eventBody:=fmt.Sprintf(`{"id":"event-%d","project_id":"p1","asset_id":"a1","authorization_id":"auth1","source":"test-fixture","event_type":"agent.action","actor_key":"agent-test","resource_key":"resource-a","occurred_at":%q,"metadata":{}}`,i,eventTime)
  rec=apiRequest(t,h,http.MethodPost,"/api/v1/events",eventBody);if rec.Code!=http.StatusAccepted{t.Fatalf("event ingest %d=%d %s",i,rec.Code,rec.Body)}
 }
 rec=apiRequest(t,h,http.MethodGet,"/api/v1/detections?project_id=p1","");if rec.Code!=http.StatusOK{t.Fatalf("detection list=%d %s",rec.Code,rec.Body)}
 var detections []map[string]any;if err=json.Unmarshal(rec.Body.Bytes(),&detections);err!=nil{t.Fatal(err)};if len(detections)==0{t.Fatal("expected burst detection")}

 rec=apiRequest(t,h,http.MethodPost,"/api/v1/findings",`{"id":"f1","project_id":"p1","title":"Potential issue","evidence":"local test"}`);if rec.Code!=http.StatusCreated{t.Fatalf("finding create=%d %s",rec.Code,rec.Body)}
 var f Finding;if err=json.Unmarshal(rec.Body.Bytes(),&f);err!=nil{t.Fatal(err)};if f.Status!="potential"{t.Fatalf("default status=%q",f.Status)}
 if got:=apiRequest(t,h,http.MethodGet,"/api/v1/projects","").Code;got!=http.StatusOK{t.Fatalf("project list=%d",got)}
 if got:=apiRequest(t,h,http.MethodPost,"/api/v1/projects",`{"id":"p2","name":"x","owner":"y","unknown":true}`).Code;got!=http.StatusBadRequest{t.Fatalf("unknown field=%d",got)}
 if got:=apiRequest(t,h,http.MethodPost,"/api/v1/findings",`{"id":"f2","project_id":"absent","title":"x","evidence":"x"}`).Code;got!=http.StatusNotFound{t.Fatalf("missing project FK=%d",got)}
}


func TestSecurityResponseHeadersAndRequestID(t *testing.T) {
 h:=withHeaders(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(http.StatusNoContent)}))
 req:=httptest.NewRequest(http.MethodGet,"/healthz",nil)
 rec:=httptest.NewRecorder();h.ServeHTTP(rec,req)
 for key,want:=range map[string]string{
  "X-Content-Type-Options":"nosniff",
  "X-Frame-Options":"DENY",
  "Referrer-Policy":"no-referrer",
  "Permissions-Policy":"camera=(), microphone=(), geolocation=()",
  "Cache-Control":"no-store",
 } { if got:=rec.Header().Get(key);got!=want {t.Errorf("%s=%q want %q",key,got,want)} }
 if got:=rec.Header().Get("X-Request-ID");len(got)!=32 {t.Errorf("generated request id length=%d, want 32",len(got))}
 req=httptest.NewRequest(http.MethodGet,"/healthz",nil);req.Header.Set("X-Request-ID","client-trace-123")
 rec=httptest.NewRecorder();h.ServeHTTP(rec,req)
 if got:=rec.Header().Get("X-Request-ID");got!="client-trace-123" {t.Errorf("request id=%q",got)}
 req=httptest.NewRequest(http.MethodGet,"/healthz",nil);req.Header.Set("X-Request-ID","bad\\r\\nid")
 rec=httptest.NewRecorder();h.ServeHTTP(rec,req)
 if got:=rec.Header().Get("X-Request-ID");got=="bad\\r\\nid" || got=="" {t.Errorf("unsafe request id was not replaced: %q",got)}
}

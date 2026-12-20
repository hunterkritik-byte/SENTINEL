package main

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "strings"
 "testing"
 "time"
)

func apiRequest(t *testing.T,h http.Handler,method,path,body string)*httptest.ResponseRecorder{
 t.Helper();req:=httptest.NewRequest(method,path,strings.NewReader(body));if token:=os.Getenv("SENTINEL_ADMIN_TOKEN");token!=""{req.Header.Set("Authorization","Bearer "+token)}\n if token:=os.Getenv("SENTINEL_APPROVAL_TOKEN");token!=""{req.Header.Set("X-Sentinel-Approval",token)};rec:=httptest.NewRecorder();h.ServeHTTP(rec,req);return rec
}
func TestAPIWithPostgres(t *testing.T){
 url:=os.Getenv("DATABASE_URL");if url==""{t.Skip("DATABASE_URL not set; GitHub Actions supplies disposable PostgreSQL")}
 oldToken:=os.Getenv("SENTINEL_ADMIN_TOKEN"); oldViewer:=os.Getenv("SENTINEL_VIEWER_TOKEN"); _=os.Setenv("SENTINEL_ADMIN_TOKEN","sentinel-test-admin-token"); _=os.Setenv("SENTINEL_VIEWER_TOKEN","sentinel-test-viewer-token"); defer os.Setenv("SENTINEL_ADMIN_TOKEN",oldToken); defer os.Setenv("SENTINEL_VIEWER_TOKEN",oldViewer)\n ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 store,err:=newStore(ctx,url);if err!=nil{t.Fatal(err)};defer store.db.Close()
 if _,err=store.db.Exec(ctx,"TRUNCATE detection_findings,security_events,behavior_baselines,audit_events,api_tokens,jobs,evidence_objects,authorizations,findings,assets,projects CASCADE");err!=nil{t.Fatal(err)}
 h:=newHandler(store)\n unauth:=httptest.NewRecorder(); h.ServeHTTP(unauth,httptest.NewRequest(http.MethodGet,"/api/v1/projects",nil)); if unauth.Code!=http.StatusUnauthorized { t.Fatalf("unauthenticated request=%d",unauth.Code) }\n viewerReq:=httptest.NewRequest(http.MethodPost,"/api/v1/projects",strings.NewReader(`{"id":"blocked","name":"Blocked","owner":"viewer"}`)); viewerReq.Header.Set("Authorization","Bearer sentinel-test-viewer-token"); viewerRec:=httptest.NewRecorder(); h.ServeHTTP(viewerRec,viewerReq); if viewerRec.Code!=http.StatusForbidden { t.Fatalf("viewer write=%d",viewerRec.Code) }
 rec:=apiRequest(t,h,http.MethodGet,"/healthz","");if rec.Code!=http.StatusOK{t.Fatalf("health=%d",rec.Code)}
 rec=apiRequest(t,h,http.MethodPost,"/api/v1/projects",`{"id":"p1","name":"Research","owner":"team"}`);if rec.Code!=http.StatusCreated{t.Fatalf("project create=%d %s",rec.Code,rec.Body)}
 var p Project;if err=json.Unmarshal(rec.Body.Bytes(),&p);err!=nil{t.Fatal(err)};if p.ID!="p1"||p.CreatedAt.IsZero(){t.Fatalf("unexpected project: %+v",p)}
 if got:=apiRequest(t,h,http.MethodPost,"/api/v1/projects",`{"id":"p1","name":"Duplicate","owner":"team"}`).Code;got!=http.StatusConflict{t.Fatalf("duplicate project=%d",got)}
 rec=apiRequest(t,h,http.MethodPost,"/api/v1/assets",`{"id":"a1","project_id":"p1","kind":"domain","value":"example.test","authorization":"scope-1"}`);if rec.Code!=http.StatusCreated{t.Fatalf("asset create=%d %s",rec.Code,rec.Body)}
 rec=apiRequest(t,h,http.MethodPost,"/api/v1/findings",`{"id":"f1","project_id":"p1","title":"Potential issue","evidence":"local test"}`);if rec.Code!=http.StatusCreated{t.Fatalf("finding create=%d %s",rec.Code,rec.Body)}
 var f Finding;if err=json.Unmarshal(rec.Body.Bytes(),&f);err!=nil{t.Fatal(err)};if f.Status!="potential"{t.Fatalf("default status=%q",f.Status)}
 if got:=apiRequest(t,h,http.MethodGet,"/api/v1/projects","").Code;got!=http.StatusOK{t.Fatalf("project list=%d",got)}
 if got:=apiRequest(t,h,http.MethodPost,"/api/v1/projects",`{"id":"p2","name":"x","owner":"y","unknown":true}`).Code;got!=http.StatusBadRequest{t.Fatalf("unknown field=%d",got)}
 if got:=apiRequest(t,h,http.MethodPost,"/api/v1/findings",`{"id":"f2","project_id":"absent","title":"x","evidence":"x"}`).Code;got!=http.StatusNotFound{t.Fatalf("missing project FK=%d",got)}
}

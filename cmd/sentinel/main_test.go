package main

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

func doRequest(t *testing.T,h http.Handler,method,path,body string)*httptest.ResponseRecorder{
 t.Helper(); req:=httptest.NewRequest(method,path,strings.NewReader(body)); rec:=httptest.NewRecorder(); h.ServeHTTP(rec,req); return rec
}
func TestHealthHeaders(t *testing.T){
 rec:=doRequest(t,newHandler(&Store{}),http.MethodGet,"/healthz","")
 if rec.Code!=http.StatusOK { t.Fatalf("status=%d",rec.Code) }
 if rec.Header().Get("X-Content-Type-Options")!="nosniff" || rec.Header().Get("Cache-Control")!="no-store" { t.Fatal("security headers missing") }
}
func TestProjectCreateListAndDuplicate(t *testing.T){
 h:=newHandler(&Store{}); body:=`{"id":"p1","name":"Research","owner":"team"}`
 rec:=doRequest(t,h,http.MethodPost,"/api/v1/projects",body); if rec.Code!=http.StatusCreated { t.Fatalf("create=%d %s",rec.Code,rec.Body) }
 var p Project; if err:=json.Unmarshal(rec.Body.Bytes(),&p); err!=nil { t.Fatal(err) }; if p.ID!="p1" || p.CreatedAt.IsZero(){t.Fatalf("unexpected project: %+v",p)}
 if got:=doRequest(t,h,http.MethodPost,"/api/v1/projects",body).Code; got!=http.StatusConflict { t.Fatalf("duplicate=%d",got) }
 if got:=doRequest(t,h,http.MethodGet,"/api/v1/projects","").Code; got!=http.StatusOK { t.Fatalf("list=%d",got) }
}
func TestAssetRequiresProjectAndAuthorization(t *testing.T){
 h:=newHandler(&Store{}); body:=`{"id":"a1","project_id":"missing","kind":"domain","value":"example.test","authorization":"scope-1"}`
 if got:=doRequest(t,h,http.MethodPost,"/api/v1/assets",body).Code; got!=http.StatusNotFound { t.Fatalf("missing project=%d",got) }
 _=doRequest(t,h,http.MethodPost,"/api/v1/projects",`{"id":"p1","name":"Research","owner":"team"}`)
 body=`{"id":"a1","project_id":"p1","kind":"domain","value":"example.test","authorization":""}`
 if got:=doRequest(t,h,http.MethodPost,"/api/v1/assets",body).Code; got!=http.StatusBadRequest { t.Fatalf("missing authorization=%d",got) }
 body=`{"id":"a1","project_id":"p1","kind":"domain","value":"example.test","authorization":"scope-1"}`
 if got:=doRequest(t,h,http.MethodPost,"/api/v1/assets",body).Code; got!=http.StatusCreated { t.Fatalf("valid asset=%d",got) }
}
func TestFindingValidation(t *testing.T){
 h:=newHandler(&Store{}); _=doRequest(t,h,http.MethodPost,"/api/v1/projects",`{"id":"p1","name":"Research","owner":"team"}`)
 body:=`{"id":"f1","project_id":"p1","title":"Potential issue","evidence":"local test"}`
 rec:=doRequest(t,h,http.MethodPost,"/api/v1/findings",body); if rec.Code!=http.StatusCreated { t.Fatalf("create=%d %s",rec.Code,rec.Body) }
 var f Finding; if err:=json.Unmarshal(rec.Body.Bytes(),&f); err!=nil { t.Fatal(err) }; if f.Status!="potential" { t.Fatalf("default status=%q",f.Status) }
 if got:=doRequest(t,h,http.MethodPost,"/api/v1/findings",`{"id":"f2","project_id":"p1","title":"Bad","evidence":"x","status":"unknown"}`).Code; got!=http.StatusBadRequest { t.Fatalf("invalid status=%d",got) }
}
func TestRejectsUnknownMalformedAndMultipleJSON(t *testing.T){
 h:=newHandler(&Store{})
 bodies:=[]string{`{"id":"p1","name":"x","owner":"y","extra":true}`,`{"id":`,`{"id":"p1","name":"x","owner":"y"} {"id":"p2"}`}
 for _,body:=range bodies { if got:=doRequest(t,h,http.MethodPost,"/api/v1/projects",body).Code; got!=http.StatusBadRequest { t.Errorf("body %q status=%d",body,got) } }
}

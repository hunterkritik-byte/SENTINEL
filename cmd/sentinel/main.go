package main

import (
 "context"
 "crypto/rand"
 "embed"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "log"
 "net/http"
 "os"
 "strings"
 "time"

 "github.com/jackc/pgx/v5/pgconn"
 "github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

type Project struct { ID string `json:"id"`; Name string `json:"name"`; Owner string `json:"owner"`; CreatedAt time.Time `json:"created_at"` }
type Asset struct { ID string `json:"id"`; ProjectID string `json:"project_id"`; Kind string `json:"kind"`; Value string `json:"value"`; Authorization string `json:"authorization"`; CreatedAt time.Time `json:"created_at"` }
type Finding struct { ID string `json:"id"`; ProjectID string `json:"project_id"`; Title string `json:"title"`; Status string `json:"status"`; Evidence string `json:"evidence"`; CreatedAt time.Time `json:"created_at"` }
type Store struct { db *pgxpool.Pool }

func newStore(ctx context.Context,url string)(*Store,error){
 cfg,err:=pgxpool.ParseConfig(url);if err!=nil{return nil,err};cfg.MaxConns=5
 db,err:=pgxpool.NewWithConfig(ctx,cfg);if err!=nil{return nil,err}
 if err=db.Ping(ctx);err!=nil{db.Close();return nil,err}
 entries,err:=migrationFiles.ReadDir("migrations");if err!=nil{db.Close();return nil,err}
 for _,entry:=range entries {
  if entry.IsDir() || !strings.HasSuffix(entry.Name(),".sql") { continue }
  migration,readErr:=migrationFiles.ReadFile("migrations/"+entry.Name());if readErr!=nil{db.Close();return nil,readErr}
  if _,execErr:=db.Exec(ctx,string(migration));execErr!=nil{db.Close();return nil,execErr}
 }
 store := &Store{db:db}
 if err := seedRoleTokens(ctx, store); err != nil { db.Close(); return nil, err }
 return store,nil
}
func main(){
 url:=os.Getenv("DATABASE_URL");if url==""{log.Fatal("DATABASE_URL is required")}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 store,err:=newStore(ctx,url);if err!=nil{log.Fatalf("database startup: %v",err)};defer store.db.Close()
 addr:=os.Getenv("SENTINEL_ADDR");if addr==""{addr=":8080"}
 srv:=&http.Server{Addr:addr,Handler:newHandler(store),ReadHeaderTimeout:5*time.Second,IdleTimeout:60*time.Second}
 log.Printf("SENTINEL API listening on %s",addr);log.Fatal(srv.ListenAndServe())
}
func newHandler(s *Store)http.Handler{
 mux:=http.NewServeMux()
 mux.HandleFunc("GET /auth/oidc/login", oidcLoginHandler(s))
 mux.HandleFunc("GET /auth/oidc/mobile/challenge", mobileOIDCChallengeHandler(s))
 mux.HandleFunc("POST /auth/oidc/mobile/session", mobileOIDCSessionHandler(s))
 mux.HandleFunc("GET /auth/oidc/callback", oidcCallbackHandler(s))
 mux.HandleFunc("POST /auth/logout", oidcLogoutHandler(s))
 mux.HandleFunc("/scim/v2/", scimHandler(s))
 mux.HandleFunc("GET /api/v1/system/diagnostics", systemDiagnosticsHandler(s))
 mux.HandleFunc("GET /healthz",func(w http.ResponseWriter,r *http.Request){if err:=s.db.Ping(r.Context());err!=nil{write(w,http.StatusServiceUnavailable,map[string]string{"status":"unavailable"});return};write(w,http.StatusOK,map[string]string{"status":"ok","service":"sentinel-api"})})
 mux.HandleFunc("GET /api/v1/session",func(w http.ResponseWriter,r *http.Request){ p:=principalFromContext(r.Context()); write(w,http.StatusOK,map[string]any{"subject":p.Subject,"role":string(p.Role),"organization_id":p.OrganizationID,"mfa_verified":p.MFAVerified}) })
 mux.HandleFunc("GET /api/v1/audit/head",auditHeadHandler(s))
 mux.HandleFunc("GET /api/v1/audit/verify",func(w http.ResponseWriter,r *http.Request){ ok,seq,err:=verifyImmutableAuditChain(r.Context(),s);if err!=nil{serverError(w,err);return};if !ok{write(w,http.StatusConflict,map[string]any{"valid":false,"verified_entries":seq});return};write(w,http.StatusOK,map[string]any{"valid":true,"verified_entries":seq}) })
 mux.HandleFunc("POST /api/v1/findings/correlate",correlateFindingsHandler(s))
 mux.HandleFunc("POST /api/v1/repository-analysis",repositoryAnalysisHandler(s))
 mux.HandleFunc("POST /api/v1/notifications",notificationEnqueueHandler(s))
 mux.HandleFunc("POST /api/v1/correlations/{id}/review",correlationReviewHandler(s))
 mux.HandleFunc("GET /api/v1/fixtures",safeFixtureHandler(s))
 mux.HandleFunc("POST /api/v1/fixtures",safeFixtureHandler(s))
 mux.HandleFunc("GET /api/v1/fixtures/{id}",safeFixtureGetHandler(s))
 mux.HandleFunc("POST /api/v1/validation-reviews",validationReviewHandler(s))
 mux.HandleFunc("POST /api/v1/validation-reviews/{id}/review",validationReviewHandler(s))
 mux.HandleFunc("POST /api/v1/finding-assessments",assessmentHandler(s))
 mux.HandleFunc("GET /api/v1/findings/{id}/artifacts",reproductionArtifactHandler(s))
	mux.HandleFunc("GET /api/v1/findings/{id}/verified-poc",verifiedPoCHandler(s))
	mux.HandleFunc("POST /api/v1/findings/{id}/verified-poc",verifiedPoCHandler(s))
 mux.HandleFunc("POST /api/v1/findings/{id}/artifacts",reproductionArtifactHandler(s))
 mux.HandleFunc("GET /api/v1/artifacts/{id}",reproductionArtifactGetHandler(s))
 mux.HandleFunc("GET /api/v1/keys",providerKeyHandler(s))
 mux.HandleFunc("POST /api/v1/keys",providerKeyHandler(s))
 mux.HandleFunc("DELETE /api/v1/keys/{provider}",providerKeyHandler(s))
 mux.HandleFunc("GET /api/v1/projects",func(w http.ResponseWriter,r *http.Request){
  p:=principalFromContext(r.Context()); rows,err:=s.db.Query(r.Context(),`SELECT p.id,p.name,p.owner,p.created_at FROM projects p WHERE ($1='' OR (EXISTS(SELECT 1 FROM project_organizations po WHERE po.project_id=p.id AND po.organization_id=$1) AND (EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id=$1 AND om.subject=$2 AND om.role='org_admin' AND om.status='active') OR EXISTS(SELECT 1 FROM project_user_memberships pm WHERE pm.project_id=p.id AND pm.subject=$2 AND pm.status='active') OR EXISTS(SELECT 1 FROM team_projects tp JOIN team_members tm ON tm.team_id=tp.team_id WHERE tp.project_id=p.id AND tm.subject=$2 AND tm.status='active')))) ORDER BY p.created_at,p.id`,p.OrganizationID,p.Subject);if err!=nil{serverError(w,err);return};defer rows.Close()
  out:=[]Project{};for rows.Next(){var p Project;if err=rows.Scan(&p.ID,&p.Name,&p.Owner,&p.CreatedAt);err!=nil{serverError(w,err);return};out=append(out,p)};if err=rows.Err();err!=nil{serverError(w,err);return};write(w,http.StatusOK,out)
 })
 mux.HandleFunc("GET /api/v1/organizations/{organization}/teams",organizationTeamsHandler(s))
 mux.HandleFunc("POST /api/v1/organizations/{organization}/teams",organizationTeamsHandler(s))
 mux.HandleFunc("GET /api/v1/teams/{team}/members",teamMembershipHandler(s))
 mux.HandleFunc("POST /api/v1/teams/{team}/members",teamMembershipHandler(s))
 mux.HandleFunc("DELETE /api/v1/teams/{team}/members/{subject}",teamMembershipHandler(s))
 mux.HandleFunc("GET /api/v1/teams/{team}/projects",teamProjectHandler(s))
 mux.HandleFunc("POST /api/v1/teams/{team}/projects",teamProjectHandler(s))
 mux.HandleFunc("DELETE /api/v1/teams/{team}/projects/{project}",teamProjectHandler(s))
 mux.HandleFunc("GET /api/v1/projects/{project}/members",projectMemberHandler(s))
 mux.HandleFunc("GET /api/v1/projects/{project}/emergency-stop",projectEmergencyStopHandler(s))
 mux.HandleFunc("POST /api/v1/projects/{project}/emergency-stop",projectEmergencyStopHandler(s))
 mux.HandleFunc("GET /api/v1/projects/{project}/asset-scope",projectAssetScopeHandler(s))
 mux.HandleFunc("POST /api/v1/projects/{project}/asset-scope",projectAssetScopeHandler(s))
 mux.HandleFunc("DELETE /api/v1/projects/{project}/asset-scope/{asset}",projectAssetScopeHandler(s))
 mux.HandleFunc("POST /api/v1/projects/{project}/members",projectMemberHandler(s))
 mux.HandleFunc("DELETE /api/v1/projects/{project}/members/{subject}",projectMemberHandler(s))
 mux.HandleFunc("POST /api/v1/projects",func(w http.ResponseWriter,r *http.Request){
  var in struct{ID string `json:"id"`;Name string `json:"name"`;Owner string `json:"owner"`};if !decode(w,r,&in){return}
  in.ID=clean(in.ID);in.Name=strings.TrimSpace(in.Name);in.Owner=strings.TrimSpace(in.Owner)
  if in.ID==""||in.Name==""||in.Owner==""{write(w,http.StatusBadRequest,map[string]string{"error":"id, name and owner are required"});return}
  var p Project;err:=s.db.QueryRow(r.Context(),"INSERT INTO projects(id,name,owner) VALUES($1,$2,$3) RETURNING id,name,owner,created_at",in.ID,in.Name,in.Owner).Scan(&p.ID,&p.Name,&p.Owner,&p.CreatedAt)
  if isUnique(err){write(w,http.StatusConflict,map[string]string{"error":"project id already exists"});return};if err!=nil{serverError(w,err);return}; principal:=principalFromContext(r.Context());if principal.OrganizationID!=""{if _,err=s.db.Exec(r.Context(),"INSERT INTO project_organizations(project_id,organization_id) VALUES($1,$2)",p.ID,principal.OrganizationID);err!=nil{_,_=s.db.Exec(r.Context(),"DELETE FROM projects WHERE id=$1",p.ID);serverError(w,err);return};if _,err=s.db.Exec(r.Context(),"INSERT INTO project_user_memberships(project_id,subject,role,status) VALUES($1,$2,'project_admin','active')",p.ID,principal.Subject);err!=nil{_,_=s.db.Exec(r.Context(),"DELETE FROM projects WHERE id=$1",p.ID);serverError(w,err);return}};write(w,http.StatusCreated,p)
 })
 mux.HandleFunc("GET /api/v1/projects/{project}/posture", projectPostureHandler(s))
 mux.HandleFunc("GET /api/v1/projects/{project}/authorization-preflight", authorizationPreflightHandler(s))
 mux.HandleFunc("GET /api/v1/projects/{project}/surface-graph", surfaceGraphHandler(s))
 mux.HandleFunc("GET /api/v1/assets",func(w http.ResponseWriter,r *http.Request){
  rows,err:=s.db.Query(r.Context(),"SELECT id,project_id,kind,value,\"authorization\",created_at FROM assets WHERE ($1='' OR project_id=$1) ORDER BY created_at,id",r.URL.Query().Get("project_id"));if err!=nil{serverError(w,err);return};defer rows.Close()
  out:=[]Asset{};for rows.Next(){var a Asset;if err=rows.Scan(&a.ID,&a.ProjectID,&a.Kind,&a.Value,&a.Authorization,&a.CreatedAt);err!=nil{serverError(w,err);return};out=append(out,a)};if err=rows.Err();err!=nil{serverError(w,err);return};write(w,http.StatusOK,out)
 })
 mux.HandleFunc("POST /api/v1/assets",func(w http.ResponseWriter,r *http.Request){
  var a Asset;if !decode(w,r,&a){return};a.ID=clean(a.ID);a.ProjectID=clean(a.ProjectID);a.Kind=strings.ToLower(strings.TrimSpace(a.Kind));a.Value=strings.TrimSpace(a.Value);a.Authorization=strings.TrimSpace(a.Authorization)
  if a.ID==""||a.ProjectID==""||a.Value==""||a.Authorization==""{write(w,http.StatusBadRequest,map[string]string{"error":"id, project_id, value and authorization reference are required"});return}
  if a.Kind!="repository"&&a.Kind!="domain"&&a.Kind!="cloud-account"&&a.Kind!="application"{write(w,http.StatusBadRequest,map[string]string{"error":"unsupported asset kind"});return}
  err:=s.db.QueryRow(r.Context(),"INSERT INTO assets(id,project_id,kind,value,\"authorization\") VALUES($1,$2,$3,$4,$5) RETURNING id,project_id,kind,value,\"authorization\",created_at",a.ID,a.ProjectID,a.Kind,a.Value,a.Authorization).Scan(&a.ID,&a.ProjectID,&a.Kind,&a.Value,&a.Authorization,&a.CreatedAt)
  if isForeignKey(err){write(w,http.StatusNotFound,map[string]string{"error":"project not found"});return};if isUnique(err){write(w,http.StatusConflict,map[string]string{"error":"asset id already exists"});return};if err!=nil{serverError(w,err);return};write(w,http.StatusCreated,a)
 })
 mux.HandleFunc("GET /api/v1/findings",func(w http.ResponseWriter,r *http.Request){
  rows,err:=s.db.Query(r.Context(),"SELECT id,project_id,title,status,evidence,created_at FROM findings WHERE ($1='' OR project_id=$1) ORDER BY created_at,id",r.URL.Query().Get("project_id"));if err!=nil{serverError(w,err);return};defer rows.Close()
  out:=[]Finding{};for rows.Next(){var f Finding;if err=rows.Scan(&f.ID,&f.ProjectID,&f.Title,&f.Status,&f.Evidence,&f.CreatedAt);err!=nil{serverError(w,err);return};out=append(out,f)};if err=rows.Err();err!=nil{serverError(w,err);return};write(w,http.StatusOK,out)
 })
 mux.HandleFunc("POST /api/v1/findings",func(w http.ResponseWriter,r *http.Request){
  var f Finding;if !decode(w,r,&f){return};f.ID=clean(f.ID);f.ProjectID=clean(f.ProjectID);f.Title=strings.TrimSpace(f.Title);f.Evidence=strings.TrimSpace(f.Evidence)
  if f.ID==""||f.ProjectID==""||f.Title==""||f.Evidence==""{write(w,http.StatusBadRequest,map[string]string{"error":"id, project_id, title and evidence are required"});return}
  if f.Status==""{f.Status="potential"};if f.Status!="potential"&&f.Status!="reproduced"&&f.Status!="validated"{write(w,http.StatusBadRequest,map[string]string{"error":"status must be potential, reproduced, or validated"});return}
  err:=s.db.QueryRow(r.Context(),"INSERT INTO findings(id,project_id,title,status,evidence) VALUES($1,$2,$3,$4,$5) RETURNING id,project_id,title,status,evidence,created_at",f.ID,f.ProjectID,f.Title,f.Status,f.Evidence).Scan(&f.ID,&f.ProjectID,&f.Title,&f.Status,&f.Evidence,&f.CreatedAt)
  if isForeignKey(err){write(w,http.StatusNotFound,map[string]string{"error":"project not found"});return};if isUnique(err){write(w,http.StatusConflict,map[string]string{"error":"finding id already exists"});return};if err!=nil{serverError(w,err);return};write(w,http.StatusCreated,f)
 })
 mux.HandleFunc("POST /api/v1/agent/chat", agentChatHandler())
 mux.HandleFunc("POST /api/v1/agent/analyze", aiAnalyzeHandler(s))
 mux.HandleFunc("POST /api/v1/reports", reportDraftHandler(s))
 mux.HandleFunc("POST /api/v1/disclosures", disclosureRequestHandler(s))
 mux.HandleFunc("POST /api/v1/disclosures/{id}/review", disclosureReviewHandler(s))
 mux.HandleFunc("GET /api/v1/metrics", metricsHandler(s))
 mux.HandleFunc("GET /api/v1/audit/export", auditExportHandler(s))
 mux.HandleFunc("GET /api/v1/remediations", remediationHandler(s))
 mux.HandleFunc("POST /api/v1/remediations", remediationHandler(s))
 mux.HandleFunc("PATCH /api/v1/remediations/{id}", remediationHandler(s))
 mux.HandleFunc("POST /api/v1/events", eventIngestHandler(s))
 mux.HandleFunc("GET /api/v1/events", eventTimelineHandler(s))
 mux.HandleFunc("POST /api/v1/baselines", baselineHandler(s))
 mux.HandleFunc("GET /api/v1/detections", detectionListHandler(s))
	mux.HandleFunc("POST /api/v1/agent/plan", agentPlanHandler(s))
 mux.HandleFunc("POST /api/v1/authorizations", authorizationHandler(s))
 mux.HandleFunc("POST /api/v1/authorizations/{id}/revoke", revokeAuthorizationHandler(s))
 mux.HandleFunc("POST /api/v1/jobs", jobHandler(s))
 mux.HandleFunc("POST /api/v1/jobs/{id}/approve", approveJobHandler(s))
 mux.HandleFunc("POST /api/v1/evidence", evidenceUploadHandler(s))
 mux.Handle("/", dashboardHandler())
 return withHeaders(rbacMiddleware(s, mux))
}
func isUnique(err error)bool{var e *pgconn.PgError;return errors.As(err,&e)&&e.Code=="23505"}
func isForeignKey(err error)bool{var e *pgconn.PgError;return errors.As(err,&e)&&e.Code=="23503"}
func serverError(w http.ResponseWriter,err error){log.Printf("request failed: %v",err);write(w,http.StatusInternalServerError,map[string]string{"error":"internal server error"})}
func clean(v string)string{return strings.TrimSpace(v)}
func decode(w http.ResponseWriter,r *http.Request,v any)bool{defer r.Body.Close();r.Body=http.MaxBytesReader(w,r.Body,1<<20);d:=json.NewDecoder(r.Body);d.DisallowUnknownFields();if err:=d.Decode(v);err!=nil{write(w,http.StatusBadRequest,map[string]string{"error":"invalid JSON: "+err.Error()});return false};var extra any;if err:=d.Decode(&extra);err!=io.EOF{write(w,http.StatusBadRequest,map[string]string{"error":"invalid JSON: request must contain one JSON value"});return false};return true}
func write(w http.ResponseWriter,status int,v any){w.Header().Set("Content-Type","application/json");w.WriteHeader(status);_=json.NewEncoder(w).Encode(v)}
func withHeaders(next http.Handler)http.Handler {
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
  requestID:=strings.TrimSpace(r.Header.Get("X-Request-ID"))
  if requestID=="" || len(requestID)>128 || strings.ContainsAny(requestID,"\\r\\n") {
   var raw [16]byte
   if _,err:=rand.Read(raw[:]);err!=nil { requestID="sentinel-request" } else { requestID=hex.EncodeToString(raw[:]) }
  }
  w.Header().Set("X-Request-ID",requestID)
  w.Header().Set("X-Content-Type-Options","nosniff")
  w.Header().Set("X-Frame-Options","DENY")
  w.Header().Set("Referrer-Policy","no-referrer")
  w.Header().Set("Permissions-Policy","camera=(), microphone=(), geolocation=()")
  w.Header().Set("Cache-Control","no-store")
  next.ServeHTTP(w,r)
 })
}

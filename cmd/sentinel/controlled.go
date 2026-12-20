package main

import (
 "crypto/subtle"
 "encoding/base64"
 "encoding/json"
 "net/http"
 "os"
 "strings"
 "time"

 "github.com/hunterkritik-byte/SENTINEL/internal/evidence"
)

func requireApprovalToken(w http.ResponseWriter,r *http.Request) bool {
 expected:=os.Getenv("SENTINEL_APPROVAL_TOKEN")
 got:=strings.TrimSpace(r.Header.Get("X-Sentinel-Approval"))
 if expected=="" || got=="" || subtle.ConstantTimeCompare([]byte(expected),[]byte(got))!=1 {
  write(w,http.StatusForbidden,map[string]string{"error":"approval credential missing or invalid; configure SENTINEL_APPROVAL_TOKEN"})
  return false
 }
 return true
}

func authorizationHandler(s *Store) http.HandlerFunc {
 return func(w http.ResponseWriter,r *http.Request) {
  if !requireApprovalToken(w,r){return}
  var in struct { ID string `json:"id"`; ProjectID string `json:"project_id"`; AssetID string `json:"asset_id"`; ApprovedBy string `json:"approved_by"`; ExpiresAt time.Time `json:"expires_at"` }
  if !decode(w,r,&in){return}
  in.ID=clean(in.ID);in.ProjectID=clean(in.ProjectID);in.AssetID=clean(in.AssetID);in.ApprovedBy=clean(in.ApprovedBy)
  if in.ID==""||in.ProjectID==""||in.AssetID==""||in.ApprovedBy==""||!in.ExpiresAt.After(time.Now().UTC()){write(w,400,map[string]string{"error":"required fields missing or expires_at is not in the future"});return}
  tag,err:=s.db.Exec(r.Context(),"INSERT INTO authorizations(id,project_id,asset_id,approved_by,approved_at,expires_at) SELECT $1,$2,$3,$4,now(),$5 WHERE EXISTS (SELECT 1 FROM assets a WHERE a.id=$3 AND a.project_id=$2) AND EXISTS (SELECT 1 FROM project_asset_scope_rules sr WHERE sr.project_id=$2 AND sr.asset_id=$3 AND sr.decision='include')",in.ID,in.ProjectID,in.AssetID,in.ApprovedBy,in.ExpiresAt)
  if err!=nil{if isUnique(err){write(w,409,map[string]string{"error":"authorization id already exists"});return};serverError(w,err);return}
  if tag.RowsAffected()==0{write(w,403,map[string]string{"error":"asset does not belong to the specified project"});return}
  write(w,201,map[string]string{"id":in.ID,"status":"active"})
 }
}

func jobHandler(s *Store) http.HandlerFunc {
 return func(w http.ResponseWriter,r *http.Request) {
  if !requireApprovalToken(w,r){return}
  var in struct { ID string `json:"id"`; ProjectID string `json:"project_id"`; AssetID string `json:"asset_id"`; AuthorizationID string `json:"authorization_id"`; Kind string `json:"kind"`; RequestedBy string `json:"requested_by"`; EvidenceID string `json:"evidence_id"` }
  if !decode(w,r,&in){return}
  in.ID=clean(in.ID);in.ProjectID=clean(in.ProjectID);in.AssetID=clean(in.AssetID);in.AuthorizationID=clean(in.AuthorizationID);in.RequestedBy=clean(in.RequestedBy)
  if in.ID==""||in.ProjectID==""||in.AssetID==""||in.AuthorizationID==""||in.RequestedBy==""||(in.Kind!="evidence_integrity"||clean(in.EvidenceID)==""){write(w,400,map[string]string{"error":"required fields missing or unsupported job kind"});return}
  tag,err:=s.db.Exec(r.Context(),"INSERT INTO jobs(id,project_id,asset_id,authorization_id,kind,requested_by,payload) SELECT $1,$2,$3,$4,$5,$6,$7::jsonb WHERE EXISTS (SELECT 1 FROM authorizations a WHERE a.id=$4 AND a.project_id=$2 AND a.asset_id=$3 AND a.revoked_at IS NULL AND a.expires_at>now()) AND EXISTS (SELECT 1 FROM evidence_objects e WHERE e.id=$8 AND e.project_id=$2) AND EXISTS (SELECT 1 FROM project_asset_scope_rules sr WHERE sr.project_id=$2 AND sr.asset_id=$3 AND sr.decision='include')",in.ID,in.ProjectID,in.AssetID,in.AuthorizationID,in.Kind,in.RequestedBy, mustJSON(map[string]string{"evidence_id":clean(in.EvidenceID)}),clean(in.EvidenceID))
  if err!=nil{if isUnique(err){write(w,409,map[string]string{"error":"job id already exists"});return};serverError(w,err);return}
  if tag.RowsAffected()==0{write(w,403,map[string]string{"error":"no current authorization matches exact project and asset"});return}
  write(w,202,map[string]string{"id":in.ID,"status":"pending","note":"A human reviewer must approve this job before a worker can claim it."})
 }
}

func approveJobHandler(s *Store) http.HandlerFunc {
 return func(w http.ResponseWriter,r *http.Request) {
  if !requireApprovalToken(w,r){return}
  var in struct { ApprovedBy string `json:"approved_by"` }
  if !decode(w,r,&in){return};in.ApprovedBy=clean(in.ApprovedBy)
  if in.ApprovedBy==""{write(w,400,map[string]string{"error":"approved_by is required"});return}
  id:=strings.TrimSuffix(strings.TrimPrefix(r.URL.Path,"/api/v1/jobs/"),"/approve")
  tag,err:=s.db.Exec(r.Context(),"UPDATE jobs j SET status='approved',approved_by=$2,approved_at=now() WHERE j.id=$1 AND j.status='pending' AND EXISTS (SELECT 1 FROM authorizations a WHERE a.id=j.authorization_id AND a.project_id=j.project_id AND a.asset_id=j.asset_id AND a.revoked_at IS NULL AND a.expires_at>now()) AND EXISTS (SELECT 1 FROM project_asset_scope_rules sr WHERE sr.project_id=j.project_id AND sr.asset_id=j.asset_id AND sr.decision='include')",id,in.ApprovedBy)
  if err!=nil{serverError(w,err);return};if tag.RowsAffected()==0{write(w,409,map[string]string{"error":"job not pending or authorization expired, revoked, or mismatched"});return}
  write(w,200,map[string]string{"id":id,"status":"approved","approved_by":in.ApprovedBy})
 }
}

func evidenceUploadHandler(s *Store) http.HandlerFunc {
 return func(w http.ResponseWriter,r *http.Request) {
  if !requireApprovalToken(w,r){return}
  var in struct { ID string `json:"id"`; ProjectID string `json:"project_id"`; FindingID string `json:"finding_id"`; CreatedBy string `json:"created_by"`; MediaType string `json:"media_type"`; Data string `json:"data_base64"` }
  if !decode(w,r,&in){return}
  if clean(in.ID)==""||clean(in.ProjectID)==""||clean(in.CreatedBy)==""||len(in.Data)>((evidence.MaxBytes*4/3)+16){write(w,400,map[string]string{"error":"required fields missing or encoded evidence too large"});return}
  data,err:=base64.StdEncoding.DecodeString(in.Data);if err!=nil{write(w,400,map[string]string{"error":"data_base64 must be valid base64"});return}
  root:=os.Getenv("SENTINEL_EVIDENCE_DIR");if root==""{root="./data/evidence"}
  st,err:=evidence.New(root);if err!=nil{serverError(w,err);return}
  obj,err:=st.Put(data);if err!=nil{write(w,400,map[string]string{"error":err.Error()});return}
  media:=clean(in.MediaType);if media==""{media="application/octet-stream"}
  var finding any;if clean(in.FindingID)!=""{finding=clean(in.FindingID)}
  if finding!=nil { var exists bool; if err=s.db.QueryRow(r.Context(),"SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND project_id=$2)",finding,clean(in.ProjectID)).Scan(&exists);err!=nil{serverError(w,err);return};if !exists{write(w,404,map[string]string{"error":"finding not found in project"});return} }
  _,err=s.db.Exec(r.Context(),"INSERT INTO evidence_objects(id,project_id,finding_id,sha256,size_bytes,media_type,storage_key,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",clean(in.ID),clean(in.ProjectID),finding,obj.SHA256,obj.Size,media,obj.StorageKey,clean(in.CreatedBy))
  if isForeignKey(err){write(w,404,map[string]string{"error":"project or finding not found"});return};if isUnique(err){write(w,409,map[string]string{"error":"evidence id or object already exists"});return};if err!=nil{serverError(w,err);return}
  write(w,201,map[string]any{"id":clean(in.ID),"sha256":obj.SHA256,"size_bytes":obj.Size,"media_type":media})
 }
}

func mustJSON(v any) string { b,err:=json.Marshal(v); if err!=nil { panic(err) }; return string(b) }

func revokeAuthorizationHandler(s *Store) http.HandlerFunc {
 return func(w http.ResponseWriter,r *http.Request) {
  if !requireApprovalToken(w,r){return}
  id:=r.PathValue("id")
  tag,err:=s.db.Exec(r.Context(),"UPDATE authorizations SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL",id)
  if err!=nil{serverError(w,err);return}
  if tag.RowsAffected()==0{write(w,http.StatusNotFound,map[string]string{"error":"authorization not found or already revoked"});return}
  _,_=s.db.Exec(r.Context(),"UPDATE jobs SET status='expired',finished_at=now(),error_code='authorization_revoked' WHERE authorization_id=$1 AND status IN ('pending','approved')",id)
  write(w,http.StatusOK,map[string]string{"id":id,"status":"revoked"})
 }
}

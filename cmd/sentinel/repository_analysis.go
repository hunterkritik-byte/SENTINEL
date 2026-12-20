package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/hunterkritik-byte/SENTINEL/internal/repoaudit"
)

func repositoryAnalysisHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		var in struct{ProjectID string `json:"project_id"`;AssetID string `json:"asset_id"`;Files []repoaudit.File `json:"files"`}
		if !decode(w,r,&in){return};in.ProjectID=clean(in.ProjectID);in.AssetID=clean(in.AssetID)
		if in.ProjectID==""||in.AssetID==""||len(in.Files)==0||len(in.Files)>256{write(w,http.StatusBadRequest,map[string]string{"error":"project_id, repository asset_id, and 1-256 files are required"});return}
		total:=0;for _,f:=range in.Files{total+=len(f.Path)+len(f.Content);if len(f.Path)>512{write(w,http.StatusBadRequest,map[string]string{"error":"file path too long"});return}}
		if total>1<<20{write(w,http.StatusRequestEntityTooLarge,map[string]string{"error":"repository analysis input exceeds 1 MiB"});return}
		var kind string
		if err:=s.db.QueryRow(r.Context(),"SELECT kind FROM assets WHERE id=$1 AND project_id=$2",in.AssetID,in.ProjectID).Scan(&kind);err!=nil{write(w,http.StatusNotFound,map[string]string{"error":"repository asset not found in project"});return}
		if kind!="repository"{write(w,http.StatusBadRequest,map[string]string{"error":"analysis asset must be a repository"});return}
		var decision string
		if err:=s.db.QueryRow(r.Context(),"SELECT decision FROM project_asset_scope_rules WHERE project_id=$1 AND asset_id=$2",in.ProjectID,in.AssetID).Scan(&decision);err!=nil||decision!="include"{write(w,http.StatusForbidden,map[string]string{"error":"repository must have an explicit include scope rule and no exclusion"});return}
		summary:=repoaudit.Analyze(in.Files)
		created:=0
		for _,f:=range summary.Findings{
			evidence,_:=json.Marshal(map[string]any{"source":"static-repository-analysis","asset_id":in.AssetID,"path":f.Path,"line":f.Line,"rule_id":f.RuleID,"confidence":f.Confidence,"evidence_sha256":f.EvidenceDigest,"rationale":f.Rationale,"input_sha256":summary.InputDigest})
			id:=clean("repo-"+summary.InputDigest[:12]+"-"+f.RuleID+"-"+f.EvidenceDigest[:16])
			title:=strings.TrimSpace(f.Title+" ("+f.Path+")")
			_,err:=s.db.Exec(r.Context(),"INSERT INTO findings(id,project_id,title,status,evidence) VALUES($1,$2,$3,'potential',$4) ON CONFLICT(id) DO NOTHING",id,in.ProjectID,title,string(evidence))
			if err!=nil{serverError(w,err);return};created++
		}
		write(w,http.StatusOK,map[string]any{"project_id":in.ProjectID,"asset_id":in.AssetID,"input_sha256":summary.InputDigest,"files_analyzed":summary.Files,"findings":summary.Findings,"findings_recorded":created,"execution":"static_offline_read_only"})
	}
}

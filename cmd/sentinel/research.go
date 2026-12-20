package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/hunterkritik-byte/SENTINEL/internal/vault"
)

func words(s string) map[string]bool {
	out:=map[string]bool{}
	for _,v:=range strings.Fields(strings.ToLower(s)){v=strings.Trim(v,".,:;!?()[]{}<>\"'");if len(v)>2{out[v]=true}}
	return out
}
func similarity(a,b string) float64 {
	x,y:=words(a),words(b);if len(x)==0||len(y)==0{return 0}
	intersection:=0;for k:=range x{if y[k]{intersection++}}
	union:=len(x)+len(y)-intersection;if union==0{return 0}
	return float64(intersection)/float64(union)
}
func hashText(s string) string {h:=sha256.Sum256([]byte(s));return hex.EncodeToString(h[:])}

func correlateFindingsHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		var in struct{FindingID string `json:"finding_id"`}
		if !decode(w,r,&in){return};in.FindingID=clean(in.FindingID)
		if in.FindingID==""{write(w,400,map[string]string{"error":"finding_id is required"});return}
		var project,title,evidence string
		if err:=s.db.QueryRow(r.Context(),"SELECT project_id,title,evidence FROM findings WHERE id=$1",in.FindingID).Scan(&project,&title,&evidence);err!=nil{write(w,404,map[string]string{"error":"finding not found"});return}
		rows,err:=s.db.Query(r.Context(),"SELECT id,title,evidence FROM findings WHERE project_id=$1 AND id<>$2 ORDER BY created_at DESC LIMIT 500",project,in.FindingID)
		if err!=nil{serverError(w,err);return};defer rows.Close()
		type suggestion struct{ID string `json:"id"`;Candidate string `json:"candidate_finding_id"`;Similarity float64 `json:"similarity"`;Rationale string `json:"rationale"`}
		out:=[]suggestion{}
		for rows.Next(){var id,t,e string;if err=rows.Scan(&id,&t,&e);err!=nil{serverError(w,err);return}
			score:=similarity(title+" "+evidence,t+" "+e)
			if score<0.25{continue}
			a,b:=in.FindingID,id;if a>b{a,b=b,a}
			cid:="corr-"+hashText(a+"\x00"+b)[:24]
			rationale:="Deterministic token overlap across finding title and evidence text. This is a review suggestion, not an automatic merge."
			_,err=s.db.Exec(r.Context(),`INSERT INTO finding_correlations(id,project_id,source_finding_id,candidate_finding_id,similarity,rationale) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(source_finding_id,candidate_finding_id) DO NOTHING`,cid,project,a,b,score,rationale)
			if err!=nil{serverError(w,err);return}
			out=append(out,suggestion{ID:cid,Candidate:id,Similarity:score,Rationale:rationale})
		}
		if err=rows.Err();err!=nil{serverError(w,err);return}
		sort.Slice(out,func(i,j int)bool{return out[i].Similarity>out[j].Similarity})
		write(w,200,map[string]any{"suggestions":out,"notice":"No findings were merged or deleted. A human reviewer must confirm each correlation."})
	}
}

func correlationReviewHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		p:=principalFromContext(r.Context());if p.Role!="admin"{write(w,403,map[string]string{"error":"administrator review required"});return}
		var in struct{Decision string `json:"decision"`}
		if !decode(w,r,&in){return};in.Decision=strings.TrimSpace(in.Decision)
		if in.Decision!="confirmed_duplicate"&&in.Decision!="not_duplicate"&&in.Decision!="dismissed"{write(w,400,map[string]string{"error":"invalid correlation decision"});return}
		tag,err:=s.db.Exec(r.Context(),"UPDATE finding_correlations SET status=$2,reviewed_by=$3,reviewed_at=now() WHERE id=$1 AND status='suggested'",r.PathValue("id"),in.Decision,p.Subject)
		if err!=nil{serverError(w,err);return};if tag.RowsAffected()==0{write(w,409,map[string]string{"error":"correlation not found or already reviewed"});return}
		write(w,200,map[string]string{"status":in.Decision})
	}
}

func safeFixtureHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		if r.Method=="GET"{
			project:=clean(r.URL.Query().Get("project_id"));if project==""{write(w,400,map[string]string{"error":"project_id is required"});return}
			rows,err:=s.db.Query(r.Context(),"SELECT id,name,fixture_kind,sha256,created_by,created_at FROM safe_fixtures WHERE project_id=$1 ORDER BY created_at DESC LIMIT 200",project);if err!=nil{serverError(w,err);return};defer rows.Close()
			type item struct{ID,Name,Kind,SHA256,CreatedBy string;CreatedAt time.Time}
			out:=[]item{};for rows.Next(){var v item;if err=rows.Scan(&v.ID,&v.Name,&v.Kind,&v.SHA256,&v.CreatedBy,&v.CreatedAt);err!=nil{serverError(w,err);return};out=append(out,v)}
			write(w,200,out);return
		}
		var in struct{ID string `json:"id"`;ProjectID string `json:"project_id"`;Name string `json:"name"`;Kind string `json:"kind"`;Content string `json:"content"`}
		if !decode(w,r,&in){return};in.ID,in.ProjectID,in.Name=clean(in.ID),clean(in.ProjectID),strings.TrimSpace(in.Name)
		if in.ID==""||in.ProjectID==""||in.Name==""||len(in.Content)>65536||(in.Kind!="json"&&in.Kind!="http-transcript"&&in.Kind!="log-sample"&&in.Kind!="text"){write(w,400,map[string]string{"error":"invalid fixture; content must be at most 64 KiB and use a supported static kind"});return}
		if in.Kind=="json"&&!json.Valid([]byte(in.Content)){write(w,400,map[string]string{"error":"JSON fixture content is invalid"});return}
		p:=principalFromContext(r.Context())
		_,err:=s.db.Exec(r.Context(),"INSERT INTO safe_fixtures(id,project_id,name,fixture_kind,content,sha256,created_by) VALUES($1,$2,$3,$4,$5,$6,$7)",in.ID,in.ProjectID,in.Name,in.Kind,in.Content,hashText(in.Content),p.Subject)
		if err!=nil{if isForeignKey(err){write(w,404,map[string]string{"error":"project not found"});return};if isUnique(err){write(w,409,map[string]string{"error":"fixture ID already exists"});return};serverError(w,err);return}
		write(w,201,map[string]string{"id":in.ID,"sha256":hashText(in.Content),"execution":"offline-only"})
	}
}

func validationReviewHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		p:=principalFromContext(r.Context())
		if r.Method=="POST"{
			var in struct{ID string `json:"id"`;FindingID string `json:"finding_id"`;Rationale string `json:"rationale"`;EvidenceRefs []string `json:"evidence_refs"`}
			if !decode(w,r,&in){return};in.ID,in.FindingID,in.Rationale=clean(in.ID),clean(in.FindingID),strings.TrimSpace(in.Rationale)
			if in.ID==""||in.FindingID==""||in.Rationale==""||len(in.EvidenceRefs)>100{write(w,400,map[string]string{"error":"id, finding_id, rationale and at most 100 evidence references are required"});return}
			raw,_:=json.Marshal(in.EvidenceRefs)
			var project string
			err:=s.db.QueryRow(r.Context(),"SELECT project_id FROM findings WHERE id=$1",in.FindingID).Scan(&project);if err!=nil{write(w,404,map[string]string{"error":"finding not found"});return}
			_,err=s.db.Exec(r.Context(),"INSERT INTO validation_reviews(id,finding_id,project_id,requested_by,rationale,evidence_refs) VALUES($1,$2,$3,$4,$5,$6::jsonb)",in.ID,in.FindingID,project,p.Subject,in.Rationale,string(raw))
			if err!=nil{if isUnique(err){write(w,409,map[string]string{"error":"review ID already exists"});return};serverError(w,err);return}
			write(w,202,map[string]string{"id":in.ID,"status":"pending"});return
		}
		if p.Role!="admin"{write(w,403,map[string]string{"error":"administrator review required"});return}
		var in struct{Decision string `json:"decision"`;Rationale string `json:"rationale"`}
		if !decode(w,r,&in){return}
		if in.Decision!="approved"&&in.Decision!="rejected"&&in.Decision!="needs_more_evidence"{write(w,400,map[string]string{"error":"invalid validation decision"});return}
		tag,err:=s.db.Exec(r.Context(),`UPDATE validation_reviews SET status=$2,reviewer=$3,reviewed_at=now() WHERE id=$1 AND status='pending' AND requested_by<>$3`,r.PathValue("id"),in.Decision,p.Subject)
		if err!=nil{serverError(w,err);return};if tag.RowsAffected()==0{write(w,409,map[string]string{"error":"review not pending or reviewer must be independent"});return}
		write(w,200,map[string]string{"status":in.Decision,"reviewer":p.Subject,"rationale":strings.TrimSpace(in.Rationale)})
	}
}

func assessmentHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		var in struct{ID string `json:"id"`;FindingID string `json:"finding_id"`;Confidence string `json:"confidence"`;Severity string `json:"severity"`;ConfidenceRationale string `json:"confidence_rationale"`;SeverityRationale string `json:"severity_rationale"`;Impact string `json:"impact"`;Prerequisites string `json:"prerequisites"`;EvidenceRefs []string `json:"evidence_refs"`}
		if !decode(w,r,&in){return}
		in.ID,in.FindingID=clean(in.ID),clean(in.FindingID)
		if in.ID==""||in.FindingID==""||(in.Confidence!="low"&&in.Confidence!="medium"&&in.Confidence!="high")||(in.Severity!="informational"&&in.Severity!="low"&&in.Severity!="medium"&&in.Severity!="high"&&in.Severity!="critical")||strings.TrimSpace(in.ConfidenceRationale)==""||strings.TrimSpace(in.SeverityRationale)==""||strings.TrimSpace(in.Impact)==""||len(in.EvidenceRefs)>100{write(w,400,map[string]string{"error":"invalid assessment or missing evidence-backed rationale"});return}
		raw,_:=json.Marshal(in.EvidenceRefs);p:=principalFromContext(r.Context())
		var project string;if err:=s.db.QueryRow(r.Context(),"SELECT project_id FROM findings WHERE id=$1",in.FindingID).Scan(&project);err!=nil{write(w,404,map[string]string{"error":"finding not found"});return}
		_,err:=s.db.Exec(r.Context(),"INSERT INTO finding_assessments(id,finding_id,project_id,confidence,severity,confidence_rationale,severity_rationale,impact,prerequisites,evidence_refs,assessed_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11)",in.ID,in.FindingID,project,in.Confidence,in.Severity,strings.TrimSpace(in.ConfidenceRationale),strings.TrimSpace(in.SeverityRationale),strings.TrimSpace(in.Impact),strings.TrimSpace(in.Prerequisites),string(raw),p.Subject)
		if err!=nil{if isUnique(err){write(w,409,map[string]string{"error":"assessment ID already exists"});return};serverError(w,err);return}
		write(w,201,map[string]string{"id":in.ID,"status":"recorded","notice":"Severity and confidence are analyst assessments, not automatically inferred facts."})
	}
}

func reproductionArtifactHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		if r.Method=="GET"{
			fid:=clean(r.PathValue("id"));rows,err:=s.db.Query(r.Context(),"SELECT id,artifact_kind,content_type,sha256,notes,created_by,created_at FROM reproduction_artifacts WHERE finding_id=$1 ORDER BY created_at DESC LIMIT 200",fid)
			if err!=nil{serverError(w,err);return};defer rows.Close()
			type item struct{ID,Kind,ContentType,SHA256,Notes,CreatedBy string;CreatedAt time.Time}
			out:=[]item{};for rows.Next(){var v item;if err=rows.Scan(&v.ID,&v.Kind,&v.ContentType,&v.SHA256,&v.Notes,&v.CreatedBy,&v.CreatedAt);err!=nil{serverError(w,err);return};out=append(out,v)}
			write(w,200,out);return
		}
		var in struct{ID string `json:"id"`;FindingID string `json:"finding_id"`;Kind string `json:"kind"`;ContentType string `json:"content_type"`;Content string `json:"content"`;Notes string `json:"notes"`}
		if !decode(w,r,&in){return};in.ID,in.FindingID=clean(in.ID),clean(in.FindingID)
		if in.ID==""||in.FindingID==""||len(in.Content)>524288||(in.Kind!="http-transcript"&&in.Kind!="json"&&in.Kind!="log"&&in.Kind!="patch"&&in.Kind!="text"){write(w,400,map[string]string{"error":"invalid reproduction artifact; executable or binary artifacts are not accepted"});return}
		if in.Kind=="json"&&!json.Valid([]byte(in.Content)){write(w,400,map[string]string{"error":"JSON artifact is invalid"});return}
		var project string;if err:=s.db.QueryRow(r.Context(),"SELECT project_id FROM findings WHERE id=$1",in.FindingID).Scan(&project);err!=nil{write(w,404,map[string]string{"error":"finding not found"});return}
		p:=principalFromContext(r.Context());sum:=hashText(in.Content)
		_,err:=s.db.Exec(r.Context(),"INSERT INTO reproduction_artifacts(id,finding_id,project_id,artifact_kind,content_type,content,sha256,notes,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",in.ID,in.FindingID,project,in.Kind,in.ContentType,in.Content,sum,strings.TrimSpace(in.Notes),p.Subject)
		if err!=nil{if isUnique(err){write(w,409,map[string]string{"error":"artifact ID already exists"});return};serverError(w,err);return}
		write(w,201,map[string]string{"id":in.ID,"sha256":sum})
	}
}

func providerKeyHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		p:=principalFromContext(r.Context());provider:=strings.ToLower(clean(r.PathValue("provider")))
		if provider==""{provider=strings.ToLower(clean(r.URL.Query().Get("provider")))}
		if r.Method=="GET"{
			rows,err:=s.db.Query(r.Context(),"SELECT provider,last_four,updated_at FROM user_provider_keys WHERE subject=$1 ORDER BY provider",p.Subject);if err!=nil{serverError(w,err);return};defer rows.Close()
			type item struct{Provider,LastFour string;UpdatedAt time.Time};out:=[]item{};for rows.Next(){var v item;if err=rows.Scan(&v.Provider,&v.LastFour,&v.UpdatedAt);err!=nil{serverError(w,err);return};out=append(out,v)}
			write(w,200,out);return
		}
		if r.Method=="DELETE"{
			if provider==""{write(w,400,map[string]string{"error":"provider is required"});return}
			_,err:=s.db.Exec(r.Context(),"DELETE FROM user_provider_keys WHERE subject=$1 AND provider=$2",p.Subject,provider);if err!=nil{serverError(w,err);return};w.WriteHeader(204);return
		}
		var in struct{Provider string `json:"provider"`;Key string `json:"key"`}
		if !decode(w,r,&in){return};in.Provider=strings.ToLower(clean(in.Provider))
		switch in.Provider{case "openai","anthropic","google","groq","openrouter","custom":default:write(w,400,map[string]string{"error":"unsupported provider"});return}
		if len(in.Key)<12||len(in.Key)>4096||strings.ContainsAny(in.Key,"\r\n"){write(w,400,map[string]string{"error":"provider key must be 12..4096 characters and contain no line breaks"});return}
		cipher,err:=vault.NewFromEnv();if err!=nil{write(w,503,map[string]string{"error":"encrypted key vault is not configured"});return}
		ct,nonce,err:=cipher.Encrypt(p.Subject,in.Provider,in.Key);if err!=nil{serverError(w,err);return}
		last:=in.Key;if len(last)>4{last=last[len(last)-4:]}
		_,err=s.db.Exec(r.Context(),`INSERT INTO user_provider_keys(subject,provider,key_ciphertext,key_nonce,last_four) VALUES($1,$2,$3,$4,$5)
			ON CONFLICT(subject,provider) DO UPDATE SET key_ciphertext=EXCLUDED.key_ciphertext,key_nonce=EXCLUDED.key_nonce,last_four=EXCLUDED.last_four,updated_at=now()`,p.Subject,in.Provider,ct,nonce,last)
		if err!=nil{serverError(w,err);return}
		write(w,201,map[string]string{"provider":in.Provider,"last_four":last,"status":"encrypted"})
	}
}

func safeFixtureGetHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		var out struct{ID string `json:"id"`;ProjectID string `json:"project_id"`;Name string `json:"name"`;Kind string `json:"kind"`;Content string `json:"content"`;SHA256 string `json:"sha256"`}
		err:=s.db.QueryRow(r.Context(),"SELECT id,project_id,name,fixture_kind,content,sha256 FROM safe_fixtures WHERE id=$1",r.PathValue("id")).Scan(&out.ID,&out.ProjectID,&out.Name,&out.Kind,&out.Content,&out.SHA256)
		if err!=nil{write(w,404,map[string]string{"error":"fixture not found"});return}
		write(w,200,out)
	}
}

func reproductionArtifactGetHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		var out struct{ID string `json:"id"`;FindingID string `json:"finding_id"`;ProjectID string `json:"project_id"`;Kind string `json:"kind"`;ContentType string `json:"content_type"`;Content string `json:"content"`;SHA256 string `json:"sha256"`;Notes string `json:"notes"`}
		err:=s.db.QueryRow(r.Context(),"SELECT id,finding_id,project_id,artifact_kind,content_type,content,sha256,notes FROM reproduction_artifacts WHERE id=$1",r.PathValue("id")).Scan(&out.ID,&out.FindingID,&out.ProjectID,&out.Kind,&out.ContentType,&out.Content,&out.SHA256,&out.Notes)
		if err!=nil{write(w,404,map[string]string{"error":"reproduction artifact not found"});return}
		write(w,200,out)
	}
}

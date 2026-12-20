package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Project struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Owner string `json:"owner"`
	CreatedAt time.Time `json:"created_at"`
}
type Asset struct {
	ID string `json:"id"`
	ProjectID string `json:"project_id"`
	Kind string `json:"kind"`
	Value string `json:"value"`
	Authorization string `json:"authorization"`
	CreatedAt time.Time `json:"created_at"`
}
type Finding struct {
	ID string `json:"id"`
	ProjectID string `json:"project_id"`
	Title string `json:"title"`
	Status string `json:"status"`
	Evidence string `json:"evidence"`
	CreatedAt time.Time `json:"created_at"`
}
type Store struct { mu sync.RWMutex; projects []Project; assets []Asset; findings []Finding }

func main() {
	s := &Store{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { write(w, 200, map[string]string{"status":"ok","service":"sentinel-api"}) })
	mux.HandleFunc("GET /api/v1/projects", func(w http.ResponseWriter, r *http.Request) { s.mu.RLock(); defer s.mu.RUnlock(); write(w, 200, s.projects) })
	mux.HandleFunc("POST /api/v1/projects", func(w http.ResponseWriter, r *http.Request) {
		var in struct { ID string `json:"id"`; Name string `json:"name"`; Owner string `json:"owner"` }
		if !decode(w,r,&in) { return }; in.ID = clean(in.ID); in.Name = strings.TrimSpace(in.Name); in.Owner = strings.TrimSpace(in.Owner)
		if in.ID=="" || in.Name=="" || in.Owner=="" { write(w,400,map[string]string{"error":"id, name and owner are required"}); return }
		p:=Project{in.ID,in.Name,in.Owner,time.Now().UTC()}; s.mu.Lock(); defer s.mu.Unlock()
		for _, old := range s.projects { if old.ID==p.ID { write(w,409,map[string]string{"error":"project id already exists"}); return } }
		s.projects=append(s.projects,p); write(w,201,p)
	})
	mux.HandleFunc("GET /api/v1/assets", func(w http.ResponseWriter,r *http.Request){ s.mu.RLock(); defer s.mu.RUnlock(); write(w,200,s.assets) })
	mux.HandleFunc("POST /api/v1/assets", func(w http.ResponseWriter,r *http.Request){
		var a Asset; if !decode(w,r,&a) { return }; a.ID=clean(a.ID); a.Kind=strings.ToLower(strings.TrimSpace(a.Kind)); a.Value=strings.TrimSpace(a.Value); a.ProjectID=clean(a.ProjectID); a.Authorization=strings.TrimSpace(a.Authorization)
		if a.ID=="" || a.ProjectID=="" || a.Value=="" || a.Authorization=="" { write(w,400,map[string]string{"error":"id, project_id, value and authorization reference are required"}); return }
		if a.Kind!="repository" && a.Kind!="domain" && a.Kind!="cloud-account" && a.Kind!="application" { write(w,400,map[string]string{"error":"unsupported asset kind"}); return }
		s.mu.Lock(); defer s.mu.Unlock(); exists:=false; for _,p:=range s.projects { if p.ID==a.ProjectID { exists=true } }; if !exists { write(w,404,map[string]string{"error":"project not found"}); return }
		for _,old:=range s.assets { if old.ID==a.ID { write(w,409,map[string]string{"error":"asset id already exists"}); return } }
		a.CreatedAt=time.Now().UTC(); s.assets=append(s.assets,a); write(w,201,a)
	})
	mux.HandleFunc("GET /api/v1/findings",func(w http.ResponseWriter,r *http.Request){ s.mu.RLock(); defer s.mu.RUnlock(); write(w,200,s.findings) })
	mux.HandleFunc("POST /api/v1/findings",func(w http.ResponseWriter,r *http.Request){
		var f Finding; if !decode(w,r,&f) { return }; f.ID=clean(f.ID); f.ProjectID=clean(f.ProjectID); f.Title=strings.TrimSpace(f.Title); f.Evidence=strings.TrimSpace(f.Evidence)
		if f.ID=="" || f.ProjectID=="" || f.Title=="" || f.Evidence=="" { write(w,400,map[string]string{"error":"id, project_id, title and evidence are required"}); return }
		if f.Status=="" { f.Status="potential" }; if f.Status!="potential" && f.Status!="reproduced" && f.Status!="validated" { write(w,400,map[string]string{"error":"status must be potential, reproduced, or validated"}); return }
		s.mu.Lock(); defer s.mu.Unlock(); exists:=false; for _,p:=range s.projects { if p.ID==f.ProjectID { exists=true } }; if !exists { write(w,404,map[string]string{"error":"project not found"}); return }
		for _,old:=range s.findings { if old.ID==f.ID { write(w,409,map[string]string{"error":"finding id already exists"}); return } }
		f.CreatedAt=time.Now().UTC(); s.findings=append(s.findings,f); write(w,201,f)
	})
	addr:=os.Getenv("SENTINEL_ADDR"); if addr=="" { addr=":8080" }
	log.Printf("SENTINEL API listening on %s",addr)
	log.Fatal(http.ListenAndServe(addr, withHeaders(mux)))
}
func clean(v string) string { return strings.TrimSpace(v) }
func decode(w http.ResponseWriter,r *http.Request,v any) bool { defer r.Body.Close(); r.Body=http.MaxBytesReader(w,r.Body,1<<20); d:=json.NewDecoder(r.Body); d.DisallowUnknownFields(); if err:=d.Decode(v); err!=nil { write(w,400,map[string]string{"error":"invalid JSON: "+err.Error()}); return false }; return true }
func write(w http.ResponseWriter,status int,v any){ w.Header().Set("Content-Type","application/json"); w.WriteHeader(status); _=json.NewEncoder(w).Encode(v) }
func withHeaders(next http.Handler) http.Handler { return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){ w.Header().Set("X-Content-Type-Options","nosniff"); w.Header().Set("Cache-Control","no-store"); next.ServeHTTP(w,r) }) }

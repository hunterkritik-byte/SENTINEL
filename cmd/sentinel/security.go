package main

import (
	"context"\n\t"fmt"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hunterkritik-byte/SENTINEL/internal/auth"
)

type principalKey struct{}

func seedRoleTokens(ctx context.Context, s *Store) error {
	seen := map[string]bool{}
	for _, item := range []struct{ env, role string }{
		{"SENTINEL_ADMIN_TOKEN","admin"},
		{"SENTINEL_ANALYST_TOKEN","analyst"},
		{"SENTINEL_VIEWER_TOKEN","viewer"},
	} {
		token:=strings.TrimSpace(os.Getenv(item.env))
		if token=="" { continue }
		hash := auth.HashToken(token)
		if seen[hash] { return fmt.Errorf("role API tokens must be distinct; duplicate value configured for %s", item.env) }
		seen[hash] = true
		subject:=item.role+"-environment-token"
		_,err:=s.db.Exec(ctx,`INSERT INTO api_tokens(token_hash,subject,role,enabled) VALUES($1,$2,$3,true)
			ON CONFLICT(token_hash) DO UPDATE SET subject=EXCLUDED.subject,role=EXCLUDED.role,enabled=true`,auth.HashToken(token),subject,item.role)
		if err!=nil{return err}
	}
	return nil
}

func rbacMiddleware(s *Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
		if r.URL.Path=="/healthz" { next.ServeHTTP(w,r); return }
		raw:=strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(raw,"Bearer ") { write(w,http.StatusUnauthorized,map[string]string{"error":"Bearer API token required"}); return }
		token:=strings.TrimSpace(strings.TrimPrefix(raw,"Bearer "))
		if token=="" { write(w,http.StatusUnauthorized,map[string]string{"error":"Bearer API token required"}); return }
		var p auth.Principal
		err:=s.db.QueryRow(r.Context(),"SELECT subject,role FROM api_tokens WHERE token_hash=$1 AND enabled=true",auth.HashToken(token)).Scan(&p.Subject,&p.Role)
		if err!=nil { write(w,http.StatusUnauthorized,map[string]string{"error":"invalid API token"}); return }
		if !auth.Allows(p.Role,r.Method,r.URL.Path) { write(w,http.StatusForbidden,map[string]string{"error":"role is not permitted to perform this operation"}); return }
		rec := &auditResponseWriter{ResponseWriter:w,status:http.StatusOK}\n\t\tnext.ServeHTTP(rec,r.WithContext(context.WithValue(r.Context(),principalKey{},p)))\n\t\t_, _ = s.db.Exec(r.Context(), "INSERT INTO audit_events(subject,action,resource_type,resource_id,details) VALUES($1,$2,$3,$4,$5::jsonb)", p.Subject, r.Method+" "+r.URL.Path, "api_request", "", fmt.Sprintf(`{"status":%d}`,rec.status))
	})
}

func auditRequest(s *Store, r *http.Request, action, resource string) {
	p,ok:=r.Context().Value(principalKey{}).(auth.Principal)
	if !ok { return }
	_,_=s.db.Exec(r.Context(),"INSERT INTO audit_events(subject,action,resource_type,resource_id) VALUES($1,$2,$3,$4)",p.Subject,action,resource,"")
}

func secureCompare(a,b string) bool {
	return len(a)==len(b)&&subtle.ConstantTimeCompare([]byte(a),[]byte(b))==1
}
\n type auditResponseWriter struct { http.ResponseWriter; status int }\n func (w *auditResponseWriter) WriteHeader(code int) { w.status=code; w.ResponseWriter.WriteHeader(code) }\n
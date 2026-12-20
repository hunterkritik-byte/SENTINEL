package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/hunterkritik-byte/SENTINEL/internal/auth"
)

type principalKey struct{}

func seedRoleTokens(ctx context.Context, s *Store) error {
	_, err := s.db.Exec(ctx, "UPDATE api_tokens SET enabled=false WHERE subject IN ('admin-environment-token','analyst-environment-token','viewer-environment-token')")
	if err != nil { return err }
	seen := map[string]bool{}
	for _, item := range []struct{ env, role string }{
		{"SENTINEL_ADMIN_TOKEN", "admin"},
		{"SENTINEL_ANALYST_TOKEN", "analyst"},
		{"SENTINEL_VIEWER_TOKEN", "viewer"},
	} {
		token := strings.TrimSpace(os.Getenv(item.env))
		if token == "" {
			continue
		}
		hash := auth.HashToken(token)
		if seen[hash] {
			return fmt.Errorf("role API tokens must be distinct; duplicate value configured for %s", item.env)
		}
		seen[hash] = true
		subject := item.role + "-environment-token"
		_, err = s.db.Exec(ctx, `INSERT INTO api_tokens(token_hash,subject,role,enabled) VALUES($1,$2,$3,true)
			ON CONFLICT(token_hash) DO UPDATE SET subject=EXCLUDED.subject,role=EXCLUDED.role,enabled=true`, hash, subject, item.role)
		if err != nil {
			return err
		}
	}
	return nil
}

func rbacMiddleware(s *Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/auth/oidc/login" || r.URL.Path == "/auth/oidc/callback" || r.URL.Path == "/auth/logout" || strings.HasPrefix(r.URL.Path, "/scim/v2/") {
			next.ServeHTTP(w, r)
			return
		}
		var p auth.Principal
		authenticated := false
		usingBearer := false
		usingOIDC := false
		raw := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(raw, "Bearer ") {
			usingBearer = true
			token := strings.TrimSpace(strings.TrimPrefix(raw, "Bearer "))
			if token != "" {
				err := s.db.QueryRow(r.Context(), "SELECT subject,role FROM api_tokens WHERE token_hash=$1 AND enabled=true", auth.HashToken(token)).Scan(&p.Subject, &p.Role)
				if err == nil { authenticated = true }
			}
		} else {
			p, authenticated = oidcSessionPrincipal(r.Context(), s, r)
			usingOIDC = authenticated
		}
		if !authenticated {
			write(w, http.StatusUnauthorized, map[string]string{"error": "valid API token or OIDC session required"})
			return
		}
		if !usingBearer && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && !sameOriginRequest(r) {
			write(w, http.StatusForbidden, map[string]string{"error": "same-origin request required for cookie-authenticated mutations"})
			return
		}
		if usingBearer && (r.URL.Path == "/api/v1/keys" || strings.HasPrefix(r.URL.Path, "/api/v1/keys/")) {
			write(w, http.StatusForbidden, map[string]string{"error": "per-user key vault requires a verified OIDC identity"})
			return
		}
		if usingOIDC && r.URL.Path != "/api/v1/session" && r.URL.Path != "/api/v1/keys" && !strings.HasPrefix(r.URL.Path, "/api/v1/keys/") {
			write(w, http.StatusForbidden, map[string]string{"error": "OIDC session access is limited until organization-scoped project and asset authorization is enabled"})
			return
		}
		if !auth.Allows(p.Role, r.Method, r.URL.Path) {
			write(w, http.StatusForbidden, map[string]string{"error": "role is not permitted to perform this operation"})
			return
		}
		rec := &auditResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
		_, _ = s.db.Exec(r.Context(), "INSERT INTO audit_events(subject,action,resource_type,details) VALUES($1,$2,$3,$4::jsonb)", p.Subject, r.Method+" "+r.URL.Path, "api_request", fmt.Sprintf(`{"status":%d}`, rec.status))
	if err := appendImmutableAudit(r.Context(), s, p, r.Method+" "+r.URL.Path, "api_request", r.URL.Path, fmt.Sprintf(`{"status":%d}`, rec.status)); err != nil { log.Printf("audit chain append failed: %v", err) }
	})
}

type auditResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *auditResponseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func sameOriginRequest(r *http.Request) bool {
	raw := strings.TrimSpace(r.Header.Get("Origin"))
	if raw == "" { return false }
	origin, err := url.Parse(raw)
	if err != nil || origin.Host == "" || origin.Host != r.Host { return false }
	if origin.Scheme != "https" && !(origin.Scheme == "http" && (strings.HasPrefix(r.Host, "localhost:") || strings.HasPrefix(r.Host, "127.0.0.1:"))) { return false }
	return true
}

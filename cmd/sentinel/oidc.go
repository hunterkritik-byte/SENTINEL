package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/hunterkritik-byte/SENTINEL/internal/auth"
	"golang.org/x/oauth2"
)

type oidcSettings struct {
	issuer, clientID, clientSecret, redirectURL string
	secureCookie bool
}

func readOIDCSettings() (oidcSettings, error) {
	s := oidcSettings{
		issuer: strings.TrimSpace(os.Getenv("SENTINEL_OIDC_ISSUER")),
		clientID: strings.TrimSpace(os.Getenv("SENTINEL_OIDC_CLIENT_ID")),
		clientSecret: os.Getenv("SENTINEL_OIDC_CLIENT_SECRET"),
		redirectURL: strings.TrimSpace(os.Getenv("SENTINEL_OIDC_REDIRECT_URL")),
		secureCookie: strings.ToLower(strings.TrimSpace(os.Getenv("SENTINEL_COOKIE_SECURE"))) != "false",
	}
	if s.issuer == "" || s.clientID == "" || s.clientSecret == "" || s.redirectURL == "" {
		return s, errors.New("OIDC is not fully configured")
	}
	if !validOIDCURL(s.issuer, s.secureCookie) || !validOIDCURL(s.redirectURL, s.secureCookie) {
		return s, errors.New("OIDC issuer and redirect URL must use HTTPS (localhost HTTP is allowed only with SENTINEL_COOKIE_SECURE=false)")
	}
	return s, nil
}

func randomURLToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil { return "", err }
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func tokenDigest(v string) string { sum := sha256.Sum256([]byte(v)); return hex.EncodeToString(sum[:]) }

func oidcLoginHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, err := readOIDCSettings()
		if err != nil { write(w, http.StatusServiceUnavailable, map[string]string{"error":"OIDC login is not configured"}); return }
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second); defer cancel()
		provider, err := oidc.NewProvider(ctx, settings.issuer)
		if err != nil { write(w, http.StatusBadGateway, map[string]string{"error":"OIDC discovery failed"}); return }
		state, err := randomURLToken(32); if err != nil { serverError(w,err); return }
		nonce, err := randomURLToken(32); if err != nil { serverError(w,err); return }
		verifier, err := randomURLToken(32); if err != nil { serverError(w,err); return }
		flow, err := randomURLToken(32); if err != nil { serverError(w,err); return }
		_, err = s.db.Exec(ctx, "DELETE FROM oidc_login_states WHERE expires_at<=now()")
		if err != nil { serverError(w,err); return }
		_, err = s.db.Exec(ctx, "INSERT INTO oidc_login_states(state_hash,nonce,pkce_verifier,browser_hash,expires_at) VALUES($1,$2,$3,$4,$5)", tokenDigest(state), nonce, verifier, tokenDigest(flow), time.Now().Add(10*time.Minute))
		if err != nil { serverError(w,err); return }
		http.SetCookie(w,&http.Cookie{Name:"sentinel_oidc_flow",Value:flow,Path:"/auth/oidc/callback",HttpOnly:true,Secure:settings.secureCookie,SameSite:http.SameSiteLaxMode,MaxAge:600,Expires:time.Now().Add(10*time.Minute)})
		cfg := oauth2.Config{ClientID:settings.clientID, ClientSecret:settings.clientSecret, Endpoint:provider.Endpoint(), RedirectURL:settings.redirectURL, Scopes:[]string{oidc.ScopeOpenID,"profile","email"}}
		http.Redirect(w,r,cfg.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce",nonce), oauth2.S256ChallengeOption(verifier)),http.StatusFound)
	}
}

func oidcCallbackHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("error") != "" { write(w,http.StatusUnauthorized,map[string]string{"error":"identity provider rejected login"}); return }
		state, code := r.URL.Query().Get("state"), r.URL.Query().Get("code")
		if state == "" || code == "" { write(w,http.StatusBadRequest,map[string]string{"error":"missing OIDC state or code"}); return }
		settings, err := readOIDCSettings(); if err != nil { write(w,503,map[string]string{"error":"OIDC login is not configured"}); return }
		ctx,cancel:=context.WithTimeout(r.Context(),12*time.Second); defer cancel()
		flowCookie, flowErr := r.Cookie("sentinel_oidc_flow")
		if flowErr != nil || flowCookie.Value == "" { write(w,http.StatusUnauthorized,map[string]string{"error":"OIDC browser flow cookie missing"}); return }
		settingsCookie, _ := readOIDCSettings()
		http.SetCookie(w,&http.Cookie{Name:"sentinel_oidc_flow",Value:"",Path:"/auth/oidc/callback",HttpOnly:true,Secure:settingsCookie.secureCookie,SameSite:http.SameSiteLaxMode,MaxAge:-1,Expires:time.Unix(0,0)})
		var nonce, verifier string
		err=s.db.QueryRow(ctx,"DELETE FROM oidc_login_states WHERE state_hash=$1 AND browser_hash=$2 AND expires_at>now() RETURNING nonce,pkce_verifier",tokenDigest(state),tokenDigest(flowCookie.Value)).Scan(&nonce,&verifier)
		if err!=nil { write(w,http.StatusUnauthorized,map[string]string{"error":"invalid, expired, or replayed OIDC state"}); return }
		provider,err:=oidc.NewProvider(ctx,settings.issuer);if err!=nil{write(w,502,map[string]string{"error":"OIDC discovery failed"});return}
		cfg:=oauth2.Config{ClientID:settings.clientID,ClientSecret:settings.clientSecret,Endpoint:provider.Endpoint(),RedirectURL:settings.redirectURL,Scopes:[]string{oidc.ScopeOpenID,"profile","email"}}
		oauthToken,err:=cfg.Exchange(ctx,code,oauth2.VerifierOption(verifier));if err!=nil{write(w,401,map[string]string{"error":"OIDC code exchange failed"});return}
		rawID,ok:=oauthToken.Extra("id_token").(string);if !ok||rawID==""{write(w,401,map[string]string{"error":"identity provider did not return an ID token"});return}
		verifierOIDC:=provider.Verifier(&oidc.Config{ClientID:settings.clientID})
		idToken,err:=verifierOIDC.Verify(ctx,rawID);if err!=nil{write(w,401,map[string]string{"error":"ID token verification failed"});return}
		if idToken.Nonce!=nonce { write(w,401,map[string]string{"error":"OIDC nonce mismatch"});return }
		var claims struct { Email string `json:"email"`; EmailVerified bool `json:"email_verified"`; ACR string `json:"acr"`; AMR []string `json:"amr"` }
		if err=idToken.Claims(&claims);err!=nil{write(w,401,map[string]string{"error":"invalid identity claims"});return}
		if !claims.EmailVerified || strings.TrimSpace(claims.Email)=="" { write(w,403,map[string]string{"error":"a verified email claim is required"});return }
		mfaVerified:=oidcMFAIsVerified(claims.ACR,claims.AMR)
		if oidcMFARequired() && !mfaVerified { write(w,403,map[string]string{"error":"identity provider did not assert the required MFA assurance; configure the OIDC MFA policy and provider"});return }
		identityID:=tokenDigest(idToken.Issuer+"\x00"+idToken.Subject)
		_,err=s.db.Exec(ctx,`INSERT INTO oidc_identities(id,issuer,subject,email,email_verified,last_login_at) VALUES($1,$2,$3,$4,true,now())
			ON CONFLICT(issuer,subject) DO UPDATE SET email=EXCLUDED.email,email_verified=true,last_login_at=now()`,identityID,idToken.Issuer,idToken.Subject,strings.ToLower(strings.TrimSpace(claims.Email)))
		if err!=nil{serverError(w,err);return}
		var orgID, role string
		err=s.db.QueryRow(ctx,`SELECT m.organization_id,m.role FROM organization_members m WHERE m.subject=$1 AND m.status='active' ORDER BY m.created_at,m.organization_id LIMIT 1`,identityID).Scan(&orgID,&role)
		if err!=nil{write(w,403,map[string]string{"error":"verified identity has no active SENTINEL organization membership; ask an organization administrator"});return}
		switch role {case "org_admin":role="admin";case "security_analyst":role="analyst";case "viewer":role="viewer";default:write(w,403,map[string]string{"error":"unsupported organization role"});return}
		session,err:=randomURLToken(32);if err!=nil{serverError(w,err);return}
		_,err=s.db.Exec(ctx,"INSERT INTO oidc_sessions(session_hash,identity_id,organization_id,expires_at,mfa_verified) VALUES($1,$2,$3,$4,$5)",tokenDigest(session),identityID,orgID,time.Now().Add(8*time.Hour),mfaVerified)
		if err!=nil{serverError(w,err);return}
		http.SetCookie(w,&http.Cookie{Name:"sentinel_session",Value:session,Path:"/",HttpOnly:true,Secure:settings.secureCookie,SameSite:http.SameSiteLaxMode,MaxAge:8*60*60,Expires:time.Now().Add(8*time.Hour)})
		http.Redirect(w,r,"/",http.StatusSeeOther)
	}
}

func oidcLogoutHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		if strings.HasPrefix(strings.TrimSpace(r.Header.Get("Authorization")),"Bearer ") { token:=strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"),"Bearer "));if token!=""{_,_=s.db.Exec(r.Context(),"DELETE FROM oidc_sessions WHERE session_hash=$1",tokenDigest(token))};w.WriteHeader(http.StatusNoContent);return }
		if !sameOriginRequest(r) { write(w,http.StatusForbidden,map[string]string{"error":"same-origin request required"}); return }
		if c,err:=r.Cookie("sentinel_session");err==nil&&c.Value!=""{_,_=s.db.Exec(r.Context(),"DELETE FROM oidc_sessions WHERE session_hash=$1",tokenDigest(c.Value))}
		secure:=true;if strings.EqualFold(os.Getenv("SENTINEL_COOKIE_SECURE"),"false"){secure=false}
		http.SetCookie(w,&http.Cookie{Name:"sentinel_session",Value:"",Path:"/",HttpOnly:true,Secure:secure,SameSite:http.SameSiteLaxMode,MaxAge:-1,Expires:time.Unix(0,0)})
		w.WriteHeader(http.StatusNoContent)
	}
}

func oidcSessionPrincipal(ctx context.Context,s *Store,r *http.Request)(auth.Principal,bool) {
	c,err:=r.Cookie("sentinel_session");if err!=nil||c.Value==""{return auth.Principal{},false}
	var p auth.Principal
	err=s.db.QueryRow(ctx,`SELECT i.id, CASE m.role WHEN 'org_admin' THEN 'admin' WHEN 'security_analyst' THEN 'analyst' ELSE 'viewer' END, ss.organization_id, ss.mfa_verified
		FROM oidc_sessions ss JOIN oidc_identities i ON i.id=ss.identity_id
		JOIN organization_members m ON m.organization_id=ss.organization_id AND m.subject=i.id
		WHERE ss.session_hash=$1 AND ss.expires_at>now() AND m.status='active' AND ($2=false OR ss.mfa_verified=true)`,tokenDigest(c.Value),oidcMFARequired()).Scan(&p.Subject,&p.Role,&p.OrganizationID,&p.MFAVerified)
	if err!=nil{return auth.Principal{},false}
	return p,true
}


func validOIDCURL(raw string, allowLocalHTTP bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" { return false }
	if u.Scheme == "https" { return true }
	if !allowLocalHTTP || u.Scheme != "http" { return false }
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func oidcMFARequired() bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_OIDC_REQUIRE_MFA")), "false")
}

func oidcMFAIsVerified(acr string, amr []string) bool {
	if expected := strings.TrimSpace(os.Getenv("SENTINEL_OIDC_MFA_ACR")); expected != "" {
		return acr == expected
	}
	for _, method := range amr {
		switch strings.ToLower(strings.TrimSpace(method)) {
		case "mfa", "otp", "hwk", "swk":
			return true
		}
	}
	return false
}

func mobileOIDCClientID() string {
	if v:=strings.TrimSpace(os.Getenv("SENTINEL_OIDC_MOBILE_CLIENT_ID"));v!="" { return v }
	return strings.TrimSpace(os.Getenv("SENTINEL_OIDC_CLIENT_ID"))
}

func mobileOIDCChallengeHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		settings,err:=readOIDCSettings();if err!=nil{write(w,503,map[string]string{"error":"OIDC is not configured"});return}
		state,err:=randomURLToken(32);if err!=nil{serverError(w,err);return}
		nonce,err:=randomURLToken(32);if err!=nil{serverError(w,err);return}
		_,err=s.db.Exec(r.Context(),"DELETE FROM oidc_login_states WHERE expires_at<=now()");if err!=nil{serverError(w,err);return}
		_,err=s.db.Exec(r.Context(),"INSERT INTO oidc_login_states(state_hash,nonce,pkce_verifier,browser_hash,expires_at) VALUES($1,$2,'',$3,$4)",tokenDigest(state),nonce,tokenDigest("mobile"),time.Now().Add(5*time.Minute))
		if err!=nil{serverError(w,err);return}
		write(w,200,map[string]string{"state":state,"nonce":nonce,"issuer":settings.issuer,"client_id":mobileOIDCClientID()})
	}
}

func mobileOIDCSessionHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		var in struct{State string `json:"state"`;IDToken string `json:"id_token"`}
		if !decode(w,r,&in){return}
		if in.State==""||in.IDToken==""||mobileOIDCClientID()==""{write(w,400,map[string]string{"error":"state, id_token and a native OIDC client ID are required"});return}
		settings,err:=readOIDCSettings();if err!=nil{write(w,503,map[string]string{"error":"OIDC is not configured"});return}
		ctx,cancel:=context.WithTimeout(r.Context(),10*time.Second);defer cancel()
		var nonce string
		err=s.db.QueryRow(ctx,"DELETE FROM oidc_login_states WHERE state_hash=$1 AND browser_hash=$2 AND expires_at>now() RETURNING nonce",tokenDigest(in.State),tokenDigest("mobile")).Scan(&nonce)
		if err!=nil{write(w,401,map[string]string{"error":"mobile OIDC challenge expired, invalid or already used"});return}
		provider,err:=oidc.NewProvider(ctx,settings.issuer);if err!=nil{write(w,502,map[string]string{"error":"OIDC discovery failed"});return}
		idToken,err:=provider.Verifier(&oidc.Config{ClientID:mobileOIDCClientID()}).Verify(ctx,in.IDToken)
		if err!=nil{write(w,401,map[string]string{"error":"mobile ID token verification failed"});return}
		if idToken.Nonce!=nonce{write(w,401,map[string]string{"error":"mobile OIDC nonce mismatch"});return}
		var claims struct{Email string `json:"email"`;EmailVerified bool `json:"email_verified"`;ACR string `json:"acr"`;AMR []string `json:"amr"`}
		if err=idToken.Claims(&claims);err!=nil||!claims.EmailVerified||strings.TrimSpace(claims.Email)==""{write(w,403,map[string]string{"error":"verified email claim required"});return}
		mfa:=oidcMFAIsVerified(claims.ACR,claims.AMR);if oidcMFARequired()&&!mfa{write(w,403,map[string]string{"error":"identity provider did not assert required MFA assurance"});return}
		identityID:=tokenDigest(idToken.Issuer+"\x00"+idToken.Subject)
		_,err=s.db.Exec(ctx,`INSERT INTO oidc_identities(id,issuer,subject,email,email_verified,last_login_at) VALUES($1,$2,$3,$4,true,now())
			ON CONFLICT(issuer,subject) DO UPDATE SET email=EXCLUDED.email,email_verified=true,last_login_at=now()`,identityID,idToken.Issuer,idToken.Subject,strings.ToLower(strings.TrimSpace(claims.Email)))
		if err!=nil{serverError(w,err);return}
		var orgID,role string
		err=s.db.QueryRow(ctx,"SELECT organization_id,role FROM organization_members WHERE subject=$1 AND status='active' ORDER BY created_at,organization_id LIMIT 1",identityID).Scan(&orgID,&role)
		if err!=nil{write(w,403,map[string]string{"error":"verified identity has no active organization membership"});return}
		switch role{case "org_admin":role="admin";case "security_analyst":role="analyst";case "viewer":role="viewer";default:write(w,403,map[string]string{"error":"unsupported organization role"});return}
		session,err:=randomURLToken(32);if err!=nil{serverError(w,err);return}
		_,err=s.db.Exec(ctx,"INSERT INTO oidc_sessions(session_hash,identity_id,organization_id,expires_at,mfa_verified) VALUES($1,$2,$3,$4,$5)",tokenDigest(session),identityID,orgID,time.Now().Add(8*time.Hour),mfa)
		if err!=nil{serverError(w,err);return}
		write(w,200,map[string]any{"session_token":session,"subject":identityID,"organization_id":orgID,"role":role,"mfa_verified":mfa,"expires_in":28800})
	}
}

func oidcBearerPrincipal(ctx context.Context,s *Store,token string)(auth.Principal,bool) {
	var p auth.Principal
	err:=s.db.QueryRow(ctx,`SELECT i.id,CASE m.role WHEN 'org_admin' THEN 'admin' WHEN 'security_analyst' THEN 'analyst' ELSE 'viewer' END,ss.organization_id,ss.mfa_verified
		FROM oidc_sessions ss JOIN oidc_identities i ON i.id=ss.identity_id
		JOIN organization_members m ON m.organization_id=ss.organization_id AND m.subject=i.id
		WHERE ss.session_hash=$1 AND ss.expires_at>now() AND m.status='active' AND ($2=false OR ss.mfa_verified=true)`,tokenDigest(token),oidcMFARequired()).Scan(&p.Subject,&p.Role,&p.OrganizationID,&p.MFAVerified)
	return p,err==nil
}

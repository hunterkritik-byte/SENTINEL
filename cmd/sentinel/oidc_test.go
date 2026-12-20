package main

import (
	"os"
	"testing"
	"net/http/httptest"
)

func TestReadOIDCSettingsRequiresHTTPSAndCompleteConfiguration(t *testing.T) {
	keys:=[]string{"SENTINEL_OIDC_ISSUER","SENTINEL_OIDC_CLIENT_ID","SENTINEL_OIDC_CLIENT_SECRET","SENTINEL_OIDC_REDIRECT_URL","SENTINEL_COOKIE_SECURE"}
	old:=map[string]string{}
	for _,k:=range keys { old[k]=os.Getenv(k); _=os.Unsetenv(k) }
	defer func(){for _,k:=range keys {if old[k]=="" {_=os.Unsetenv(k)} else {_=os.Setenv(k,old[k])}}}()
	if _,err:=readOIDCSettings();err==nil {t.Fatal("expected incomplete configuration to fail")}
	_ = os.Setenv("SENTINEL_OIDC_ISSUER","http://issuer.example")
	_ = os.Setenv("SENTINEL_OIDC_CLIENT_ID","client")
	_ = os.Setenv("SENTINEL_OIDC_CLIENT_SECRET","secret")
	_ = os.Setenv("SENTINEL_OIDC_REDIRECT_URL","https://sentinel.example/auth/oidc/callback")
	if _,err:=readOIDCSettings();err==nil {t.Fatal("expected non-HTTPS issuer to fail")}
	_ = os.Setenv("SENTINEL_OIDC_ISSUER","https://issuer.example")
	settings,err:=readOIDCSettings();if err!=nil {t.Fatal(err)}
	if !settings.secureCookie {t.Fatal("secure cookie must be enabled by default")}
}

func TestTokenDigestIsStableAndNonReversibleShape(t *testing.T) {
	a,b:=tokenDigest("session-value"),tokenDigest("session-value")
	if a!=b || len(a)!=64 {t.Fatalf("unexpected digest: %q",a)}
	if a== "session-value" {t.Fatal("session value must not be stored directly")}
}

func TestSameOriginRequest(t *testing.T) {
	req:=httptest.NewRequest("POST","https://sentinel.example/api/v1/projects",nil)
	req.Host="sentinel.example"
	req.Header.Set("Origin","https://sentinel.example")
	if !sameOriginRequest(req) { t.Fatal("expected same-origin request to pass") }
	req.Header.Set("Origin","https://attacker.example")
	if sameOriginRequest(req) { t.Fatal("cross-origin request must fail") }
	req.Header.Del("Origin")
	if sameOriginRequest(req) { t.Fatal("missing Origin must fail for cookie-authenticated mutation") }
}

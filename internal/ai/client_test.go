package ai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOpenAICompatibleClient(t *testing.T) {
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.URL.Path!="/v1/chat/completions"{t.Errorf("path=%s",r.URL.Path)}
		if r.Header.Get("Authorization")!="Bearer test-key"{t.Errorf("missing bearer key")}
		w.Header().Set("Content-Type","application/json")
		_,_=w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"ok\",\"observations\":[],\"limitations\":[]}"}}],"usage":{"prompt_tokens":12,"completion_tokens":8}}`))
	}))
	defer server.Close()
	client,err:=New(Config{Provider:"openai-compatible",Endpoint:server.URL+"/v1",APIKey:"test-key",Model:"test-model",MaxInputChars:1000,MaxOutputTokens:100,Timeout:time.Second})
	if err!=nil{t.Fatal(err)}
	got,err:=client.Generate(context.Background(),Request{System:"system",User:"user",MaxOutputTokens:20})
	if err!=nil{t.Fatal(err)}
	if got.InputTokens!=12||got.OutputTokens!=8||!strings.Contains(got.Text,"summary"){t.Fatalf("unexpected result: %#v",got)}
}
func TestAnthropicClient(t *testing.T) {
	server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.Header.Get("x-api-key")!="test-key"{t.Errorf("missing Anthropic key")}
		if r.Header.Get("anthropic-version")==""{t.Errorf("missing Anthropic version")}
		_,_=w.Write([]byte(`{"content":[{"type":"text","text":"{\"summary\":\"ok\",\"observations\":[],\"limitations\":[]}"}],"usage":{"input_tokens":9,"output_tokens":6}}`))
	}))
	defer server.Close()
	client,err:=New(Config{Provider:"anthropic",Endpoint:server.URL+"/v1/messages",APIKey:"test-key",Model:"test-model",Timeout:time.Second})
	if err!=nil{t.Fatal(err)}
	got,err:=client.Generate(context.Background(),Request{System:"system",User:"user"})
	if err!=nil{t.Fatal(err)}
	if got.InputTokens!=9||got.OutputTokens!=6{t.Fatalf("unexpected usage: %#v",got)}
}
func TestNewRejectsRemoteHTTP(t *testing.T) {
	_,err:=New(Config{Provider:"openai-compatible",Endpoint:"http://provider.example/v1",APIKey:"key",Model:"model"})
	if err==nil{t.Fatal("expected remote HTTP endpoint rejection")}
}
func TestGenerateRejectsOversizedInput(t *testing.T) {
	client,err:=New(Config{Provider:"openai-compatible",Endpoint:"http://127.0.0.1:1234/v1",APIKey:"key",Model:"model",MaxInputChars:10})
	if err!=nil{t.Fatal(err)}
	if _,err=client.Generate(context.Background(),Request{User:"this input is too long"});err==nil{t.Fatal("expected input budget rejection")}
}

func TestNewWithAPIKeyUsesPerUserSecret(t *testing.T) {
	t.Setenv("SENTINEL_OPENAI_BASE_URL","https://api.openai.com/v1")
	t.Setenv("SENTINEL_OPENAI_MODEL","gpt-test")
	client,err:=NewWithAPIKey("openai","per-user-secret")
	if err!=nil{t.Fatal(err)}
	if client.cfg.APIKey!="per-user-secret"{t.Fatal("per-user API key was not used")}
	if client.cfg.Model!="gpt-test"{t.Fatal("provider model configuration missing")}
}

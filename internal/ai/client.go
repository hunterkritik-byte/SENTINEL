// Package ai provides a provider-neutral, bounded text-generation interface.
// Provider credentials are supplied by server configuration or the authenticated encrypted per-user vault; plaintext keys are never stored in PostgreSQL.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
 "os"
 "strconv"
 "net/url"
	"strings"
	"time"
)

type Request struct {
	System string
	User string
	MaxOutputTokens int
}
type Result struct {
	Text string `json:"text"`
	InputTokens int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
	Provider string `json:"provider"`
	Model string `json:"model"`
}
type Client interface { Generate(context.Context, Request) (Result, error) }
type Config struct {
	ProviderName string
	Provider string
	Endpoint string
	APIKey string
	Model string
	MaxInputChars int
	MaxOutputTokens int
	Timeout time.Duration
}
type HTTPClient struct { cfg Config; client *http.Client }

func NewFromEnv(provider string) (*HTTPClient,error) {
 provider=strings.ToLower(strings.TrimSpace(provider))
 var endpoint,key,model string
 switch provider {
 case "openai": endpoint=os.Getenv("SENTINEL_OPENAI_BASE_URL");if endpoint==""{endpoint="https://api.openai.com/v1"};key=os.Getenv("SENTINEL_OPENAI_API_KEY");model=os.Getenv("SENTINEL_OPENAI_MODEL")
 case "anthropic": endpoint=os.Getenv("SENTINEL_ANTHROPIC_ENDPOINT");if endpoint==""{endpoint="https://api.anthropic.com/v1/messages"};key=os.Getenv("SENTINEL_ANTHROPIC_API_KEY");model=os.Getenv("SENTINEL_ANTHROPIC_MODEL")
 case "openai-compatible": endpoint=os.Getenv("SENTINEL_AI_ENDPOINT");key=os.Getenv("SENTINEL_AI_API_KEY");model=os.Getenv("SENTINEL_AI_MODEL")
 case "google": endpoint=os.Getenv("SENTINEL_GOOGLE_BASE_URL");if endpoint==""{endpoint="https://generativelanguage.googleapis.com/v1beta/openai"};key=os.Getenv("SENTINEL_GOOGLE_API_KEY");model=os.Getenv("SENTINEL_GOOGLE_MODEL")
 case "groq": endpoint=os.Getenv("SENTINEL_GROQ_BASE_URL");if endpoint==""{endpoint="https://api.groq.com/openai/v1"};key=os.Getenv("SENTINEL_GROQ_API_KEY");model=os.Getenv("SENTINEL_GROQ_MODEL")
 case "openrouter": endpoint=os.Getenv("SENTINEL_OPENROUTER_BASE_URL");if endpoint==""{endpoint="https://openrouter.ai/api/v1"};key=os.Getenv("SENTINEL_OPENROUTER_API_KEY");model=os.Getenv("SENTINEL_OPENROUTER_MODEL")
 default: return nil,errors.New("unsupported AI provider")
 }
 mode:=provider;if provider!="anthropic"{mode="openai-compatible"}
 return New(Config{ProviderName:provider,Provider:mode,Endpoint:endpoint,APIKey:key,Model:model,MaxInputChars:envNumber("SENTINEL_AI_MAX_INPUT_CHARS",12000),MaxOutputTokens:envNumber("SENTINEL_AI_MAX_OUTPUT_TOKENS",1200)})
}

func NewWithAPIKey(provider, apiKey string) (*HTTPClient,error) {
	provider=strings.ToLower(strings.TrimSpace(provider))
	var endpoint,model string
	mode:=provider
	switch provider {
	case "openai":
		endpoint=os.Getenv("SENTINEL_OPENAI_BASE_URL");if endpoint==""{endpoint="https://api.openai.com/v1"};model=os.Getenv("SENTINEL_OPENAI_MODEL");mode="openai-compatible"
	case "anthropic":
		endpoint=os.Getenv("SENTINEL_ANTHROPIC_ENDPOINT");if endpoint==""{endpoint="https://api.anthropic.com/v1/messages"};model=os.Getenv("SENTINEL_ANTHROPIC_MODEL")
	case "google":
		endpoint=os.Getenv("SENTINEL_GOOGLE_BASE_URL");if endpoint==""{endpoint="https://generativelanguage.googleapis.com/v1beta/openai"};model=os.Getenv("SENTINEL_GOOGLE_MODEL");mode="openai-compatible"
	case "groq":
		endpoint=os.Getenv("SENTINEL_GROQ_BASE_URL");if endpoint==""{endpoint="https://api.groq.com/openai/v1"};model=os.Getenv("SENTINEL_GROQ_MODEL");mode="openai-compatible"
	case "openrouter":
		endpoint=os.Getenv("SENTINEL_OPENROUTER_BASE_URL");if endpoint==""{endpoint="https://openrouter.ai/api/v1"};model=os.Getenv("SENTINEL_OPENROUTER_MODEL");mode="openai-compatible"
	case "custom":
		endpoint=os.Getenv("SENTINEL_AI_ENDPOINT");model=os.Getenv("SENTINEL_AI_MODEL");mode="openai-compatible"
	default:return nil,errors.New("unsupported AI provider")
	}
	return New(Config{ProviderName:provider,Provider:mode,Endpoint:endpoint,APIKey:apiKey,Model:model,MaxInputChars:envNumber("SENTINEL_AI_MAX_INPUT_CHARS",12000),MaxOutputTokens:envNumber("SENTINEL_AI_MAX_OUTPUT_TOKENS",1200)})
}

func envNumber(name string,fallback int) int { n,err:=strconv.Atoi(os.Getenv(name));if err!=nil||n<=0{return fallback};return n }

func New(cfg Config) (*HTTPClient, error) {
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	cfg.ProviderName = strings.ToLower(strings.TrimSpace(cfg.ProviderName))
	if cfg.ProviderName == "" { cfg.ProviderName = cfg.Provider }
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.Model = strings.TrimSpace(cfg.Model)
	if cfg.Provider != "openai-compatible" && cfg.Provider != "anthropic" { return nil, errors.New("AI provider must be openai-compatible or anthropic") }
	if cfg.Endpoint == "" || cfg.Model == "" || cfg.APIKey == "" { return nil, errors.New("AI endpoint, model, and API key must be configured") }
 parsed,parseErr:=url.Parse(cfg.Endpoint);if parseErr!=nil||parsed.Host==""||(parsed.Scheme!="https"&&parsed.Scheme!="http"){return nil,errors.New("AI endpoint must be an absolute HTTP(S) URL")}
 local:=parsed.Hostname()=="localhost"||parsed.Hostname()=="127.0.0.1"||parsed.Hostname()=="::1"
 if parsed.Scheme!="https"&&!local{return nil,errors.New("remote AI provider endpoints must use HTTPS")}
 if parsed.User!=nil||parsed.RawQuery!=""||parsed.Fragment!=""{return nil,errors.New("AI endpoint must not contain credentials, query parameters, or fragments")}
	if cfg.MaxInputChars <= 0 { cfg.MaxInputChars = 12000 }
	if cfg.MaxOutputTokens <= 0 { cfg.MaxOutputTokens = 1200 }
	if cfg.Timeout <= 0 || cfg.Timeout > 45*time.Second { cfg.Timeout = 30*time.Second }
	return &HTTPClient{cfg:cfg,client:&http.Client{Timeout:cfg.Timeout}},nil
}
func (c *HTTPClient) Generate(ctx context.Context, in Request) (Result,error) {
	if len(in.System)+len(in.User)>c.cfg.MaxInputChars { return Result{},errors.New("AI input exceeds configured character budget") }
	if strings.TrimSpace(in.User)=="" { return Result{},errors.New("AI input is empty") }
	max:=in.MaxOutputTokens
	if max<=0 || max>c.cfg.MaxOutputTokens { max=c.cfg.MaxOutputTokens }
	var body any
	var endpoint string
	if c.cfg.Provider=="anthropic" {
		endpoint=strings.TrimRight(c.cfg.Endpoint,"/")
		body=map[string]any{"model":c.cfg.Model,"max_tokens":max,"system":in.System,"messages":[]any{map[string]string{"role":"user","content":in.User}}}
	} else {
		endpoint=strings.TrimRight(c.cfg.Endpoint,"/")
		if !strings.HasSuffix(endpoint,"/chat/completions") { endpoint+="/chat/completions" }
		body=map[string]any{"model":c.cfg.Model,"max_tokens":max,"messages":[]any{map[string]string{"role":"system","content":in.System},map[string]string{"role":"user","content":in.User}}}
	}
	raw,err:=json.Marshal(body);if err!=nil{return Result{},err}
	req,err:=http.NewRequestWithContext(ctx,http.MethodPost,endpoint,bytes.NewReader(raw));if err!=nil{return Result{},err}
	req.Header.Set("Content-Type","application/json")
	if c.cfg.Provider=="anthropic" { req.Header.Set("x-api-key",c.cfg.APIKey);req.Header.Set("anthropic-version","2023-06-01") } else { req.Header.Set("Authorization","Bearer "+c.cfg.APIKey) }
	resp,err:=c.client.Do(req);if err!=nil{return Result{},fmt.Errorf("AI provider request failed: %w",err)};defer resp.Body.Close()
	data,err:=io.ReadAll(io.LimitReader(resp.Body,1<<20));if err!=nil{return Result{},err}
	if resp.StatusCode<200||resp.StatusCode>=300{return Result{},fmt.Errorf("AI provider returned HTTP %d",resp.StatusCode)}
	var out Result;out.Provider=c.cfg.ProviderName;out.Model=c.cfg.Model
	if c.cfg.Provider=="anthropic" {
		var v struct{Content []struct{Type string `json:"type"`;Text string `json:"text"`} `json:"content"`;Usage struct{Input int `json:"input_tokens"`;Output int `json:"output_tokens"`} `json:"usage"`}
		if err=json.Unmarshal(data,&v);err!=nil{return Result{},err};for _,p:=range v.Content{if p.Type=="text"{out.Text+=p.Text}};out.InputTokens=v.Usage.Input;out.OutputTokens=v.Usage.Output
	} else {
		var v struct{Choices []struct{Message struct{Content string `json:"content"`} `json:"message"`} `json:"choices"`;Usage struct{Input int `json:"prompt_tokens"`;Output int `json:"completion_tokens"`} `json:"usage"`}
		if err=json.Unmarshal(data,&v);err!=nil{return Result{},err};if len(v.Choices)==0{return Result{},errors.New("AI provider returned no choices")};out.Text=v.Choices[0].Message.Content;out.InputTokens=v.Usage.Input;out.OutputTokens=v.Usage.Output
	}
	if strings.TrimSpace(out.Text)=="" { return Result{},errors.New("AI provider returned empty content") }
	return out,nil
}

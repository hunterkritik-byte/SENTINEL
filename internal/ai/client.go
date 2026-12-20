// Package ai provides a provider-neutral, bounded text-generation interface.
// Provider credentials are supplied by the server environment and never stored in PostgreSQL.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	Provider string
	Endpoint string
	APIKey string
	Model string
	MaxInputChars int
	MaxOutputTokens int
	Timeout time.Duration
}
type HTTPClient struct { cfg Config; client *http.Client }

func New(cfg Config) (*HTTPClient, error) {
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.Model = strings.TrimSpace(cfg.Model)
	if cfg.Provider != "openai-compatible" && cfg.Provider != "anthropic" { return nil, errors.New("AI provider must be openai-compatible or anthropic") }
	if cfg.Endpoint == "" || cfg.Model == "" || cfg.APIKey == "" { return nil, errors.New("AI endpoint, model, and API key must be configured") }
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
	var out Result;out.Provider=c.cfg.Provider;out.Model=c.cfg.Model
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

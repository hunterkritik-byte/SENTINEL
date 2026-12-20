package traffic

import (
	"testing"
	"time"
)

func basePlan() Plan {
	return Plan{URL:"https://app.example.test/health",Method:"GET",AllowedHosts:[]string{"app.example.test"},Approved:true,ExpiresAt:time.Now().Add(time.Hour),MaxRequests:5,RequestsPerSecond:1}
}

func TestValidateAllowsNarrowApprovedPlan(t *testing.T) {
	if err:=Validate(basePlan(),time.Now());err!=nil{t.Fatal(err)}
}

func TestValidateFailsClosed(t *testing.T) {
	cases:=[]struct{name string;mutate func(*Plan)}{
		{"not approved",func(p *Plan){p.Approved=false}},
		{"expired",func(p *Plan){p.ExpiresAt=time.Now().Add(-time.Minute)}},
		{"host mismatch",func(p *Plan){p.URL="https://other.example.test/"}},
		{"wildcard scope",func(p *Plan){p.AllowedHosts=[]string{"*.example.test"}}},
		{"unsafe method",func(p *Plan){p.Method="POST"}},
		{"excessive budget",func(p *Plan){p.MaxRequests=11}},
		{"excessive rate",func(p *Plan){p.RequestsPerSecond=2}},
		{"embedded credentials",func(p *Plan){p.URL="https://user:pass@app.example.test/"}},
		{"unapproved port",func(p *Plan){p.URL="https://app.example.test:8443/"}},
	}
	for _,tc:=range cases{t.Run(tc.name,func(t *testing.T){p:=basePlan();tc.mutate(&p);if err:=Validate(p,time.Now());err==nil{t.Fatal("expected rejection")}})}
}

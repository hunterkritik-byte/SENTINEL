package traffic

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
)

type Plan struct {
	URL string
	Method string
	AllowedHosts []string
	Approved bool
	ExpiresAt time.Time
	MaxRequests int
	RequestsPerSecond int
}

// Validate checks a future request plan only. It never opens a socket or sends traffic.
func Validate(p Plan, now time.Time) error {
	if !p.Approved { return errors.New("human approval is required") }
	if !p.ExpiresAt.After(now) { return errors.New("approval window is expired") }
	if p.MaxRequests < 1 || p.MaxRequests > 10 { return errors.New("request budget must be between 1 and 10") }
	if p.RequestsPerSecond < 1 || p.RequestsPerSecond > 1 { return errors.New("rate must not exceed one request per second") }
	method:=strings.ToUpper(strings.TrimSpace(p.Method))
	if method!="GET" && method!="HEAD" { return errors.New("only GET and HEAD are eligible for this future passive request policy") }
	u,err:=url.Parse(p.URL)
	if err!=nil || u==nil || (u.Scheme!="https" && u.Scheme!="http") || u.Hostname()=="" || u.User!=nil { return errors.New("URL must be an HTTP(S) URL without embedded credentials") }
	host:=strings.ToLower(strings.TrimSuffix(u.Hostname(),"."))
	allowed:=false
	for _,candidate:=range p.AllowedHosts {
		candidate=strings.ToLower(strings.TrimSuffix(strings.TrimSpace(candidate),"."))
		if candidate!="" && !strings.Contains(candidate,"*") && candidate==host { allowed=true;break }
	}
	if !allowed { return errors.New("destination is not an exact approved host") }
	port:=u.Port()
	if port!="" && port!="80" && port!="443" { return errors.New("destination port is not permitted") }
	if ip:=net.ParseIP(host);ip!=nil && !allowed { return errors.New("IP destination is not explicitly approved") }
	return nil
}

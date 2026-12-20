package repoaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"sort"
	"strings"
)

type File struct { Path string `json:"path"`; Content string `json:"content"` }
type Finding struct { RuleID string `json:"rule_id"`; Title string `json:"title"`; Severity string `json:"severity"`; Confidence string `json:"confidence"`; Path string `json:"path"`; Line int `json:"line"`; EvidenceDigest string `json:"evidence_digest"`; Rationale string `json:"rationale"` }
type Summary struct { Files int `json:"files"`; Findings []Finding `json:"findings"`; InputDigest string `json:"input_digest"` }

var secretPatterns=[]struct{id,title,re string}{
	{"secret.private-key","Private key material","-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"},
	{"secret.cloud-key","Cloud access key pattern",`\bAKIA[0-9A-Z]{16}\b`},
	{"secret.token-assignment","Hard-coded token or password assignment",`(?i)(api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*["'][^"'\s]{12,}["']`},
}
var configPatterns=[]struct{id,title,severity string;re *regexp.Regexp}{
	{"config.tls-verification-disabled","TLS certificate verification disabled","high",regexp.MustCompile(`(?i)(InsecureSkipVerify\s*:\s*true|verify\s*=\s*false|rejectUnauthorized\s*:\s*false)`)},
	{"config.wildcard-cors","Wildcard CORS origin configured","medium",regexp.MustCompile(`(?i)(Access-Control-Allow-Origin\s*[:=]\s*\*|allow_origins\s*[:=]\s*\[?\s*["']\*["'])`)},
	{"config.docker-root","Container image does not declare a non-root user","low",regexp.MustCompile(`(?i)^FROM\s+`)},
}
func Analyze(files []File) Summary {
	sort.Slice(files,func(i,j int)bool{return files[i].Path<files[j].Path})
	h:=sha256.New();findings:=[]Finding{}
	for _,f:=range files {
		clean:=path.Clean(strings.TrimSpace(f.Path));if clean=="."||strings.HasPrefix(clean,"../")||strings.HasPrefix(clean,"/"){continue}
		h.Write([]byte(clean));h.Write([]byte{0});h.Write([]byte(f.Content));h.Write([]byte{0})
		lines:=strings.Split(f.Content,"\n")
		for n,line:=range lines {
			trim:=strings.TrimSpace(line);if trim==""{continue}
			for _,p:=range secretPatterns{if regexp.MustCompile(p.re).MatchString(line){sum:=sha256.Sum256([]byte(trim));findings=append(findings,Finding{RuleID:p.id,Title:p.title,Severity:"high",Confidence:"medium",Path:clean,Line:n+1,EvidenceDigest:hex.EncodeToString(sum[:]),Rationale:"Potential credential material detected. Raw content is intentionally not retained or returned."})}}
			for _,p:=range configPatterns{if p.id=="config.docker-root" {continue};if p.re.MatchString(line){sum:=sha256.Sum256([]byte(trim));findings=append(findings,Finding{RuleID:p.id,Title:p.title,Severity:p.severity,Confidence:"medium",Path:clean,Line:n+1,EvidenceDigest:hex.EncodeToString(sum[:]),Rationale:"Static configuration pattern requires human validation."})}}
		}
		base:=strings.ToLower(path.Base(clean))
		if base=="go.mod" || base=="package.json" || base=="requirements.txt" || base=="pyproject.toml" {
			for n,line:=range lines {
				lower:=strings.ToLower(strings.TrimSpace(line))
				if lower=="" || strings.HasPrefix(lower,"#") || strings.HasPrefix(lower,"//"){continue}
				if strings.Contains(lower,"@latest") || strings.Contains(lower,"*") || strings.Contains(lower,"git+") || strings.Contains(lower,">=") {
					sum:=sha256.Sum256([]byte(strings.TrimSpace(line)))
					findings=append(findings,Finding{RuleID:"dependency.version-range",Title:"Dependency uses a floating or non-reproducible version",Severity:"low",Confidence:"medium",Path:clean,Line:n+1,EvidenceDigest:hex.EncodeToString(sum[:]),Rationale:"Dependency declaration is not pinned to a reproducible release; review the package ecosystem and lockfile."})
				}
			}
		}
		if strings.EqualFold(path.Base(clean),"Dockerfile")&&!strings.Contains(strings.ToUpper(f.Content),"\nUSER "){sum:=sha256.Sum256([]byte(f.Content));findings=append(findings,Finding{RuleID:"config.docker-root",Title:"Container image may run as root",Severity:"low",Confidence:"low",Path:clean,Line:1,EvidenceDigest:hex.EncodeToString(sum[:]),Rationale:"No USER directive was found; base image defaults and runtime overrides require review."})}
	}
	sort.Slice(findings,func(i,j int)bool{if findings[i].Path==findings[j].Path{return findings[i].Line<findings[j].Line};return findings[i].Path<findings[j].Path})
	return Summary{Files:len(files),Findings:findings,InputDigest:hex.EncodeToString(h.Sum(nil))}
}

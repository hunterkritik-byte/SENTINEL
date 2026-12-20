package tooladapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"sort"
	"time"
)

const InterfaceVersion = "v1"

type Descriptor struct {
	Name string `json:"name"`
	Version string `json:"version"`
	Interface string `json:"interface"`
	ArtifactDigest string `json:"artifact_digest"`
	ReadOnly bool `json:"read_only"`
	NetworkAccess bool `json:"network_access"`
}

type Request struct {
	ProjectID string `json:"project_id"`
	AssetID string `json:"asset_id"`
	Scope []string `json:"scope"`
	Exclusions []string `json:"exclusions"`
	Input map[string]string `json:"input"`
}

type Finding struct {
	RuleID string `json:"rule_id"`
	Title string `json:"title"`
	Severity string `json:"severity"`
	Confidence string `json:"confidence"`
	EvidenceRef string `json:"evidence_ref"`
	Rationale string `json:"rationale"`
}

type Result struct {
	Adapter Descriptor `json:"adapter"`
	StartedAt time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
	InputDigest string `json:"input_digest"`
	Findings []Finding `json:"findings"`
}

type Adapter interface {
	Descriptor() Descriptor
	Analyze(context.Context, Request) (Result,error)
}

type Registry struct { adapters map[string]Adapter }

var namePattern=regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
var digestPattern=regexp.MustCompile(`^[a-f0-9]{64}$`)

func NewRegistry()*Registry{return &Registry{adapters:map[string]Adapter{}}}
func (r *Registry) Register(a Adapter, provenance VerifiedProvenance) error {
	if a==nil{return errors.New("adapter is required")}
	d:=a.Descriptor()
	if !namePattern.MatchString(d.Name)||strings.TrimSpace(d.Version)==""||d.Interface!=InterfaceVersion{return errors.New("adapter name, version, or interface version is invalid")}
	if !digestPattern.MatchString(d.ArtifactDigest){return errors.New("adapter artifact digest must be a SHA-256 hex digest")}
	if provenance.digest=="" || provenance.digest!=d.ArtifactDigest || provenance.repository=="" || provenance.workflow=="" || provenance.sourceRef=="" { return errors.New("verified GitHub build provenance matching the exact adapter artifact is required") }
	if !d.ReadOnly||d.NetworkAccess{return errors.New("only read-only adapters without network access may be registered")}
	if _,ok:=r.adapters[d.Name];ok{return errors.New("adapter already registered")}
	r.adapters[d.Name]=a
	return nil
}
func (r *Registry) Get(name string)(Adapter,bool){a,ok:=r.adapters[name];return a,ok}
func VerifyArtifact(d Descriptor, artifact []byte) error {
	sum:=sha256.Sum256(artifact)
	if hex.EncodeToString(sum[:])!=d.ArtifactDigest { return errors.New("adapter artifact digest mismatch") }
	return nil
}

func InputDigest(input map[string]string) string {
	h:=sha256.New()
	keys:=make([]string,0,len(input));for k:=range input{keys=append(keys,k)}
	sort.Strings(keys)
	for _,k:=range keys{h.Write([]byte(k));h.Write([]byte{0});h.Write([]byte(input[k]));h.Write([]byte{0})}
	return hex.EncodeToString(h.Sum(nil))
}

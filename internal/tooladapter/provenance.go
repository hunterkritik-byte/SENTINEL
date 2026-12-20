package tooladapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// AttestationPolicy is deployment-controlled trust configuration. Do not build
// it from fields supplied by an adapter or a repository being analyzed.
type AttestationPolicy struct {
	Repository string
	SignerWorkflow string
	SourceRef string
}

// VerifiedProvenance can only be populated by VerifyGitHubAttestation within
// this package. Its private fields prevent adapters from self-asserting trust.
type VerifiedProvenance struct {
	digest string
	repository string
	workflow string
	sourceRef string
}

func VerifyGitHubAttestation(ctx context.Context, artifactPath string, policy AttestationPolicy) (VerifiedProvenance, error) {
	if strings.TrimSpace(policy.Repository)=="" || strings.TrimSpace(policy.SignerWorkflow)=="" || strings.TrimSpace(policy.SourceRef)=="" {
		return VerifiedProvenance{}, errors.New("repository, signer workflow, and source ref are required")
	}
	if !strings.HasPrefix(policy.SignerWorkflow,policy.Repository+"/.github/workflows/") || strings.Contains(policy.SignerWorkflow,"..") { return VerifiedProvenance{},errors.New("signer workflow must be inside the configured repository") }
	if !strings.HasPrefix(policy.SourceRef,"refs/tags/adapter-v") { return VerifiedProvenance{},errors.New("adapter provenance must come from an approved adapter-v release tag") }
	cleanPath:=filepath.Clean(artifactPath)
	info,err:=os.Stat(cleanPath)
	if err!=nil{return VerifiedProvenance{},fmt.Errorf("stat adapter artifact: %w",err)}
	if !info.Mode().IsRegular(){return VerifiedProvenance{},errors.New("adapter artifact must be a regular file")}
	// gh verifies the Sigstore bundle, subject digest, GitHub OIDC identity,
	// repository, workflow identity, and source ref. No shell is involved.
	identity:="https://github.com/"+policy.SignerWorkflow+"@"+policy.SourceRef
	cmd:=exec.CommandContext(ctx,"gh","attestation","verify",cleanPath,
		"--repo",policy.Repository,
		"--cert-identity",identity,
		"--cert-oidc-issuer","https://token.actions.githubusercontent.com",
		"--deny-self-hosted-runners")
	output,err:=cmd.CombinedOutput()
	if err!=nil{return VerifiedProvenance{},fmt.Errorf("GitHub artifact attestation verification failed: %w: %s",err,strings.TrimSpace(string(output)))}
	f,err:=os.Open(cleanPath);if err!=nil{return VerifiedProvenance{},fmt.Errorf("open adapter artifact: %w",err)}
	defer f.Close()
	h:=sha256.New()
	if _,err:=io.Copy(h,f);err!=nil{return VerifiedProvenance{},fmt.Errorf("hash adapter artifact: %w",err)}
	return VerifiedProvenance{digest:hex.EncodeToString(h.Sum(nil)),repository:policy.Repository,workflow:policy.SignerWorkflow,sourceRef:policy.SourceRef},nil
}

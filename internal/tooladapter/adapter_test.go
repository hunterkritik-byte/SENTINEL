package tooladapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

type testAdapter struct{ d Descriptor }
func (a testAdapter) Descriptor()Descriptor{return a.d}
func (a testAdapter) Analyze(context.Context,Request)(Result,error){return Result{},nil}
func TestRegistryRequiresPinnedReadOnlyAdapter(t *testing.T){
	r:=NewRegistry()
	if err:=r.Register(testAdapter{Descriptor{Name:"repo-audit",Version:"1.0.0",Interface:InterfaceVersion,ArtifactDigest:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",ReadOnly:true}},VerifiedProvenance{digest:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",repository:"owner/repo",workflow:"owner/repo/.github/workflows/adapter-release.yml",sourceRef:"refs/tags/adapter-v1"});err!=nil{t.Fatal(err)}
	if _,ok:=r.Get("repo-audit");!ok{t.Fatal("adapter not registered")}
	if err:=r.Register(testAdapter{Descriptor{Name:"danger-tool",Version:"1",Interface:InterfaceVersion,ArtifactDigest:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",ReadOnly:false}},VerifiedProvenance{});err==nil{t.Fatal("expected non-read-only adapter rejection")}
	if err:=r.Register(testAdapter{Descriptor{Name:"unsigned-tool",Version:"1",Interface:InterfaceVersion,ArtifactDigest:"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",ReadOnly:true}},VerifiedProvenance{});err==nil{t.Fatal("expected unsigned adapter rejection")}
}
func TestArtifactDigestVerification(t *testing.T){
	artifact:=[]byte("trusted read-only adapter")
	d:=Descriptor{ArtifactDigest:InputDigest(map[string]string{"artifact":string(artifact)})}
	// Descriptor digests are SHA-256 of the exact artifact bytes.
	if err:=VerifyArtifact(d,artifact);err==nil { t.Fatal("expected a digest mismatch for non-SHA256 descriptor value") }
	sum:=sha256.Sum256(artifact);d.ArtifactDigest=hex.EncodeToString(sum[:])
	if err:=VerifyArtifact(d,artifact);err!=nil { t.Fatal(err) }
}

func TestInputDigestDeterministic(t *testing.T){
	a:=InputDigest(map[string]string{"b":"2","a":"1"});b:=InputDigest(map[string]string{"a":"1","b":"2"});if a!=b{t.Fatal("input digest must be deterministic")}
}

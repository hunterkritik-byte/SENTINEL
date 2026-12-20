package tooladapter

import (
	"context"
	"testing"
)

type testAdapter struct{ d Descriptor }
func (a testAdapter) Descriptor()Descriptor{return a.d}
func (a testAdapter) Analyze(context.Context,Request)(Result,error){return Result{},nil}
func TestRegistryRequiresPinnedReadOnlyAdapter(t *testing.T){
	r:=NewRegistry()
	if err:=r.Register(testAdapter{Descriptor{Name:"repo-audit",Version:"1.0.0",Interface:InterfaceVersion,ArtifactDigest:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",ReadOnly:true}});err!=nil{t.Fatal(err)}
	if _,ok:=r.Get("repo-audit");!ok{t.Fatal("adapter not registered")}
	if err:=r.Register(testAdapter{Descriptor{Name:"danger-tool",Version:"1",Interface:InterfaceVersion,ArtifactDigest:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",ReadOnly:false}});err==nil{t.Fatal("expected non-read-only adapter rejection")}
}
func TestInputDigestDeterministic(t *testing.T){
	a:=InputDigest(map[string]string{"b":"2","a":"1"});b:=InputDigest(map[string]string{"a":"1","b":"2"});if a!=b{t.Fatal("input digest must be deterministic")}
}

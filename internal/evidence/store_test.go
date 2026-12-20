package evidence

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPutContentAddressed(t *testing.T) {
	root:=filepath.Join(t.TempDir(),"private")
	s,err:=New(root);if err!=nil{t.Fatal(err)}
	data:=[]byte("redacted evidence")
	a,err:=s.Put(data);if err!=nil{t.Fatal(err)}
	b,err:=s.Put(data);if err!=nil{t.Fatal(err)}
	if a.SHA256!=b.SHA256 || a.StorageKey!=b.StorageKey {t.Fatal("same bytes must map to same object")}
	got,err:=os.ReadFile(filepath.Join(root,a.StorageKey));if err!=nil{t.Fatal(err)}
	if !bytes.Equal(got,data){t.Fatal("stored evidence differs")}
	info,err:=os.Stat(filepath.Join(root,a.StorageKey));if err!=nil{t.Fatal(err)}
	if info.Mode().Perm()!=0600 {t.Fatalf("evidence mode=%o",info.Mode().Perm())}
}

func TestPutRejectsOversize(t *testing.T) {
	s,err:=New(t.TempDir());if err!=nil{t.Fatal(err)}
	if _,err=s.Put(make([]byte,MaxBytes+1));err==nil{t.Fatal("expected size limit")}
}

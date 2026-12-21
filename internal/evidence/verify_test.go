package evidence

import (
	"path/filepath"
	"testing"
)

func TestVerifyAcceptsCanonicalStoreObject(t *testing.T) {
	root := t.TempDir()
	store, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	object, err := store.Put([]byte("controlled evidence fixture"))
	if err != nil {
		t.Fatal(err)
	}
	if object.StorageKey != filepath.Join(object.SHA256[:2], object.SHA256) {
		t.Fatalf("unexpected storage key %q", object.StorageKey)
	}
	ok, err := Verify(root, object.StorageKey, object.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("canonical evidence object did not verify")
	}
}

func TestVerifyRejectsNonCanonicalEvidenceKeys(t *testing.T) {
	root := t.TempDir()
	store, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	object, err := store.Put([]byte("controlled evidence fixture"))
	if err != nil {
		t.Fatal(err)
	}
	invalidKeys := []string{
		object.SHA256,
		filepath.Join("..", object.SHA256),
		filepath.Join(object.SHA256[:2], "..", object.SHA256),
		filepath.Join(object.SHA256[:2], object.SHA256+"-other"),
	}
	for _, key := range invalidKeys {
		if _, err := Verify(root, key, object.SHA256); err == nil {
			t.Errorf("Verify accepted non-canonical key %q", key)
		}
	}
}

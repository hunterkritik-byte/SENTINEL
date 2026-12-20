package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const MaxBytes = 512 << 10

type Object struct {
	SHA256 string
	Size int64
	StorageKey string
}

type Store struct { root string }

func New(root string) (*Store, error) {
	if strings.TrimSpace(root) == "" { return nil, errors.New("evidence root is required") }
	abs, err := filepath.Abs(root)
	if err != nil { return nil, err }
	if err = os.MkdirAll(abs, 0700); err != nil { return nil, err }
	if err = os.Chmod(abs, 0700); err != nil { return nil, err }
	return &Store{root: abs}, nil
}

func (s *Store) Put(data []byte) (Object, error) {
	if len(data) > MaxBytes { return Object{}, fmt.Errorf("evidence exceeds %d bytes", MaxBytes) }
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	key := filepath.Join(hash[:2], hash)
	target := filepath.Join(s.root, key)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil { return Object{}, err }
	if _, err := os.Stat(target); err == nil {
		return Object{SHA256: hash, Size: int64(len(data)), StorageKey: key}, nil
	} else if !os.IsNotExist(err) { return Object{}, err }
	tmp, err := os.CreateTemp(filepath.Dir(target), ".evidence-*")
	if err != nil { return Object{}, err }
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err = tmp.Chmod(0600); err == nil { _, err = tmp.Write(data) }
	if err == nil { err = tmp.Sync() }
	closeErr := tmp.Close()
	if err == nil { err = closeErr }
	if err != nil { return Object{}, err }
	if err = os.Rename(tmpName, target); err != nil && !os.IsExist(err) { return Object{}, err }
	return Object{SHA256: hash, Size: int64(len(data)), StorageKey: key}, nil
}

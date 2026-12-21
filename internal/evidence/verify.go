package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

func Verify(root, key, expected string) (bool, error) {
	if len(expected) != sha256.Size*2 {
		return false, errors.New("invalid evidence object digest")
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return false, errors.New("invalid evidence object digest")
	}
	// Store.Put uses a two-character shard directory. Accept exactly that
	// canonical relative key and reject traversal or alternate path forms.
	canonicalKey := filepath.Join(expected[:2], expected)
	if key != canonicalKey || !filepath.IsLocal(key) {
		return false, errors.New("invalid evidence object key")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return false, err
	}
	path := filepath.Join(abs, key)
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]) == expected, nil
}

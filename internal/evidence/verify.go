package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func Verify(root, key, expected string) (bool, error) {
	if len(expected)!=64 || strings.ContainsAny(key, "/\\") || key!=expected || len(key)<3 {
		return false, errors.New("invalid evidence object key")
	}
	abs,err:=filepath.Abs(root);if err!=nil{return false,err}
	path:=filepath.Join(abs,key[:2],key)
	data,err:=os.ReadFile(path);if err!=nil{return false,err}
	sum:=sha256.Sum256(data)
	return hex.EncodeToString(sum[:])==expected,nil
}

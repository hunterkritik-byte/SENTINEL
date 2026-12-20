package vault

import (
	"encoding/base64"
	"os"
	"testing"
)

func TestEncryptDecryptAndContextBinding(t *testing.T) {
	key:=make([]byte,32);for i:=range key{key[i]=byte(i+1)}
	_ = os.Setenv("SENTINEL_VAULT_MASTER_KEY",base64.StdEncoding.EncodeToString(key))
	c,err:=NewFromEnv();if err!=nil{t.Fatal(err)}
	ct,nonce,err:=c.Encrypt("user-1","openai","sk-example-secret");if err!=nil{t.Fatal(err)}
	got,err:=c.Decrypt("user-1","openai",ct,nonce);if err!=nil{t.Fatal(err)}
	if got!="sk-example-secret"{t.Fatal("decrypted value mismatch")}
	if _,err=c.Decrypt("user-2","openai",ct,nonce);err==nil{t.Fatal("ciphertext must not decrypt under another subject")}
	if _,err=c.Decrypt("user-1","anthropic",ct,nonce);err==nil{t.Fatal("ciphertext must not decrypt under another provider")}
}

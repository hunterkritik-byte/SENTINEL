package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

type Cipher struct { aead cipher.AEAD }

func NewFromEnv() (*Cipher,error) {
	raw:=strings.TrimSpace(os.Getenv("SENTINEL_VAULT_MASTER_KEY"))
	if raw=="" { return nil,errors.New("SENTINEL_VAULT_MASTER_KEY is not configured") }
	key,err:=base64.StdEncoding.DecodeString(raw)
	if err!=nil || len(key)!=32 { return nil,errors.New("SENTINEL_VAULT_MASTER_KEY must be base64-encoded 32-byte key material") }
	block,err:=aes.NewCipher(key);if err!=nil{return nil,err}
	aead,err:=cipher.NewGCM(block);if err!=nil{return nil,err}
	return &Cipher{aead:aead},nil
}

// Encrypt binds ciphertext to the owning subject and provider using AEAD associated data.
func (c *Cipher) Encrypt(subject,provider,secret string)([]byte,[]byte,error) {
	if c==nil||c.aead==nil{return nil,nil,errors.New("vault cipher is not initialized")}
	if strings.TrimSpace(subject)==""||strings.TrimSpace(provider)==""||secret=="" {return nil,nil,errors.New("subject, provider and secret are required")}
	nonce:=make([]byte,c.aead.NonceSize());if _,err:=io.ReadFull(rand.Reader,nonce);err!=nil{return nil,nil,err}
	ciphertext:=c.aead.Seal(nil,nonce,[]byte(secret),[]byte(subject+"\x00"+provider))
	return ciphertext,nonce,nil
}

func (c *Cipher) Decrypt(subject,provider string,ciphertext,nonce []byte)(string,error) {
	if c==nil||c.aead==nil{return "",errors.New("vault cipher is not initialized")}
	if len(nonce)!=c.aead.NonceSize(){return "",errors.New("invalid vault nonce")}
	plain,err:=c.aead.Open(nil,nonce,ciphertext,[]byte(subject+"\x00"+provider))
	if err!=nil{return "",fmt.Errorf("vault authentication failed: %w",err)}
	return string(plain),nil
}

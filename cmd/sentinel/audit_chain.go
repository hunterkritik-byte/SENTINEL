package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"

	"github.com/hunterkritik-byte/SENTINEL/internal/auth"
)

func appendImmutableAudit(ctx context.Context,s *Store,p auth.Principal,action,resourceType,resourceID string,payload string) error {
	tx,err:=s.db.Begin(ctx);if err!=nil{return err};defer tx.Rollback(ctx)
	var seq int64;var previous []byte
	if err=tx.QueryRow(ctx,"SELECT sequence,head_hash FROM audit_chain_heads WHERE id=1 FOR UPDATE").Scan(&seq,&previous);err!=nil{return err}
	seq++
	var canonicalPayload string
	if err=tx.QueryRow(ctx,"SELECT $1::jsonb::text",payload).Scan(&canonicalPayload);err!=nil{return err}
	canonical:=fmt.Sprintf("%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%x",seq,p.Subject,action,resourceType,resourceID,canonicalPayload,previous)
	sum:=sha256.Sum256([]byte(canonical))
	if _,err=tx.Exec(ctx,`INSERT INTO immutable_audit_entries(sequence,subject,action,resource_type,resource_id,payload,previous_hash,entry_hash)
		VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8)`,seq,p.Subject,action,resourceType,resourceID,payload,previous,sum[:]);err!=nil{return err}
	if _,err=tx.Exec(ctx,"UPDATE audit_chain_heads SET sequence=$1,head_hash=$2,updated_at=now() WHERE id=1",seq,sum[:]);err!=nil{return err}
	return tx.Commit(ctx)
}

func verifyImmutableAuditChain(ctx context.Context,s *Store) (bool,int64,error) {
	rows,err:=s.db.Query(ctx,"SELECT sequence,subject,action,resource_type,resource_id,payload::text,previous_hash,entry_hash FROM immutable_audit_entries ORDER BY sequence")
	if err!=nil{return false,0,err};defer rows.Close()
	var previous []byte;var expected int64=1
	for rows.Next(){
		var seq int64;var subject,action,kind,id,payload string;var prev,stored []byte
		if err=rows.Scan(&seq,&subject,&action,&kind,&id,&payload,&prev,&stored);err!=nil{return false,expected-1,err}
		if seq!=expected||hex.EncodeToString(prev)!=hex.EncodeToString(previous){return false,expected-1,nil}
		canonical:=fmt.Sprintf("%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%x",seq,subject,action,kind,id,payload,previous)
		sum:=sha256.Sum256([]byte(canonical));if hex.EncodeToString(sum[:])!=hex.EncodeToString(stored){return false,expected-1,nil}
		previous=stored;expected++
	}
	if err=rows.Err();err!=nil{return false,expected-1,err}
	var headSeq int64;var head []byte
	if err=s.db.QueryRow(ctx,"SELECT sequence,head_hash FROM audit_chain_heads WHERE id=1").Scan(&headSeq,&head);err!=nil{return false,expected-1,err}
	if headSeq!=expected-1||hex.EncodeToString(head)!=hex.EncodeToString(previous){return false,expected-1,nil}
	return true,headSeq,nil
}

func auditHeadHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request) {
		var sequence int64
		var head string
		if err:=s.db.QueryRow(r.Context(),"SELECT sequence,encode(head_hash,'hex') FROM audit_chain_heads WHERE id=1").Scan(&sequence,&head);err!=nil{serverError(w,err);return}
		write(w,http.StatusOK,map[string]any{"sequence":sequence,"head_hash":head,"algorithm":"sha256-chain"})
	}
}

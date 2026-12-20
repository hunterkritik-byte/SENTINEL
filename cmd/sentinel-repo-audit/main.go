package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/hunterkritik-byte/SENTINEL/internal/repoaudit"
)

const maxInput = 1 << 20

func main() {
	raw,err:=io.ReadAll(io.LimitReader(os.Stdin,maxInput+1))
	if err!=nil{fail(err)}
	if len(raw)>maxInput{fail(errors.New("input exceeds 1 MiB"))}
	var in struct{Files []repoaudit.File `json:"files"`}
	if err:=json.Unmarshal(raw,&in);err!=nil{fail(err)}
	if len(in.Files)==0||len(in.Files)>256{fail(errors.New("files must contain between 1 and 256 entries"))}
	out,err:=json.Marshal(repoaudit.Analyze(in.Files));if err!=nil{fail(err)}
	if _,err=os.Stdout.Write(append(out,'\n'));err!=nil{fail(err)}
}
func fail(err error){_,_=os.Stderr.WriteString(err.Error()+"\n");os.Exit(1)}

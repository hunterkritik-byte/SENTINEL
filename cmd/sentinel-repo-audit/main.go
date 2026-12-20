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
	dec:=json.NewDecoder(io.LimitReader(os.Stdin,maxInput+1))
	var in struct{Files []repoaudit.File `json:"files"`}
	if err:=dec.Decode(&in);err!=nil{fail(err)}
	if len(in.Files)==0||len(in.Files)>256{fail(errors.New("files must contain between 1 and 256 entries"))}
	out,err:=json.Marshal(repoaudit.Analyze(in.Files));if err!=nil{fail(err)}
	if _,err=os.Stdout.Write(append(out,'\n'));err!=nil{fail(err)}
}
func fail(err error){_,_=os.Stderr.WriteString(err.Error()+"\n");os.Exit(1)}

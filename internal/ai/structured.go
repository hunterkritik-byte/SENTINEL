package ai

import (
	"encoding/json"
 "io"
	"errors"
	"strings"
)

type Analysis struct {
	Summary string `json:"summary"`
	Observations []Observation `json:"observations"`
	Limitations []string `json:"limitations"`
}
type Observation struct {
	Title string `json:"title"`
	Explanation string `json:"explanation"`
	EvidenceRefs []string `json:"evidence_refs"`
	Confidence string `json:"confidence"`
}
func ParseAnalysis(raw string) (Analysis,error) {
	var a Analysis
	dec:=json.NewDecoder(strings.NewReader(raw));dec.DisallowUnknownFields()
	if err:=dec.Decode(&a);err!=nil{return Analysis{},err}
 var extra any;if err:=dec.Decode(&extra);err!=io.EOF{return Analysis{},errors.New("structured analysis must contain exactly one JSON value")}
 if len(a.Summary)>6000{return Analysis{},errors.New("summary is too long")}
 if strings.TrimSpace(a.Summary)==""||len(a.Observations)>30||len(a.Limitations)>20{return Analysis{},errors.New("structured analysis is outside the accepted schema")}
	for _,o:=range a.Observations {
		if len(o.Title)>240||len(o.Explanation)>4000||strings.TrimSpace(o.Title)==""||strings.TrimSpace(o.Explanation)==""||(o.Confidence!="low"&&o.Confidence!="medium"&&o.Confidence!="high"){return Analysis{},errors.New("observation is missing required fields or has invalid confidence")}
		if len(o.EvidenceRefs)>20{return Analysis{},errors.New("too many evidence references")}
	}
	return a,nil
}

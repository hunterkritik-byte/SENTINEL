// Package orchestrator provides a bounded, defensive investigation planner.
// It creates review intents only; it never executes shell commands, probes
// targets, authenticates to external systems, or performs exploitation.
package orchestrator

import (
	"errors"
	"sort"
	"strings"
)

const Version = "1"

type Goal string
const (
	GoalInventory Goal = "asset_inventory"
	GoalSourceReview Goal = "source_review"
	GoalDependencyReview Goal = "dependency_review"
	GoalConfigurationReview Goal = "configuration_review"
	GoalEvidenceValidation Goal = "evidence_validation"
	GoalReport Goal = "report"
)

type Intent struct {
	ID string `json:"id"`
	Goal Goal `json:"goal"`
	Worker string `json:"worker"`
	Requires []string `json:"requires"`
	ReadOnly bool `json:"read_only"`
	ApprovalRequired bool `json:"approval_required"`
}

type Plan struct {
	Version string `json:"version"`
	ProjectID string `json:"project_id"`
	StopAfter int `json:"stop_after"`
	Intents []Intent `json:"intents"`
	StopConditions []string `json:"stop_conditions"`
}

type Request struct {
	ProjectID string
	Goals []Goal
	StopAfter int
}

var definitions = map[Goal]Intent{
	GoalInventory: {ID:"inventory",Goal:GoalInventory,Worker:"asset-review",ReadOnly:true,ApprovalRequired:false},
	GoalSourceReview: {ID:"source-review",Goal:GoalSourceReview,Worker:"source-review",Requires:[]string{"inventory"},ReadOnly:true,ApprovalRequired:false},
	GoalDependencyReview: {ID:"dependency-review",Goal:GoalDependencyReview,Worker:"dependency-review",Requires:[]string{"inventory"},ReadOnly:true,ApprovalRequired:false},
	GoalConfigurationReview: {ID:"configuration-review",Goal:GoalConfigurationReview,Worker:"configuration-review",Requires:[]string{"inventory"},ReadOnly:true,ApprovalRequired:false},
	GoalEvidenceValidation: {ID:"evidence-validation",Goal:GoalEvidenceValidation,Worker:"validation-review",Requires:[]string{"source-review","dependency-review","configuration-review"},ReadOnly:true,ApprovalRequired:true},
	GoalReport: {ID:"report",Goal:GoalReport,Worker:"reporter",Requires:[]string{"evidence-validation"},ReadOnly:true,ApprovalRequired:true},
}

func Build(req Request) (Plan,error) {
	req.ProjectID=strings.TrimSpace(req.ProjectID)
	if req.ProjectID=="" { return Plan{},errors.New("project id is required") }
	if len(req.Goals)==0 || len(req.Goals)>6 { return Plan{},errors.New("select between 1 and 6 investigation goals") }
	if req.StopAfter==0 { req.StopAfter=12 }
	if req.StopAfter<1 || req.StopAfter>24 { return Plan{},errors.New("stop_after must be between 1 and 24") }
	selected:=map[Goal]bool{}
	for _,g:=range req.Goals { if _,ok:=definitions[g];!ok{return Plan{},errors.New("unsupported investigation goal")};selected[g]=true }
	// Required predecessor stages are explicit in the plan, so workers never
	// receive a task whose required review context is missing.
	changed:=true
	for changed { changed=false; for g:=range selected { for _,dep:=range definitions[g].Requires { found:=false;for known,d:=range definitions {if d.ID==dep&&selected[known]{found=true;break}};if !found { for known,d:=range definitions {if d.ID==dep {selected[known]=true;changed=true;break}} } } } }
	order:=[]Goal{GoalInventory,GoalSourceReview,GoalDependencyReview,GoalConfigurationReview,GoalEvidenceValidation,GoalReport}
	intents:=make([]Intent,0,len(selected))
	for _,g:=range order { if selected[g] { d:=definitions[g];d.Requires=append([]string(nil),d.Requires...);intents=append(intents,d) } }
	if len(intents)>req.StopAfter { return Plan{},errors.New("planned intent count exceeds stop_after limit") }
	return Plan{Version:Version,ProjectID:req.ProjectID,StopAfter:req.StopAfter,Intents:intents,StopConditions:[]string{"project emergency stop activated","authorization expired or revoked","asset excluded from project scope","human reviewer rejects evidence","intent limit reached"}},nil
}

func SupportedGoals() []Goal { out:=make([]Goal,0,len(definitions));for g:=range definitions{out=append(out,g)};sort.Slice(out,func(i,j int)bool{return out[i]<out[j]});return out }

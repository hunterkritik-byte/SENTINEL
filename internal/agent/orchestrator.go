package agent

import (
	"errors"
	"sort"
	"strings"
)

type Domain string

const (
	ControlPlane Domain = "control_plane"
	Identity Domain = "identity_and_keys"
	AttackPaths Domain = "configuration_and_attack_paths"
	Application Domain = "application_protections"
	Behavior Domain = "behavioral_detection"
)

type Task struct {
	ID string `json:"id"`
	ProjectID string `json:"project_id"`
	AssetID string `json:"asset_id"`
	AuthorizationID string `json:"authorization_id"`
	Domain Domain `json:"domain"`
	InputRefs []string `json:"input_refs"`
}

type AgentStep struct {
	Agent string `json:"agent"`
	Skill string `json:"skill"`
	Mode string `json:"mode"`
	Network string `json:"network"`
	RequiresHumanApproval bool `json:"requires_human_approval"`
	InputRefs []string `json:"input_refs"`
}

type Plan struct {
	TaskID string `json:"task_id"`
	ProjectID string `json:"project_id"`
	AssetID string `json:"asset_id"`
	AuthorizationID string `json:"authorization_id"`
	Steps []AgentStep `json:"steps"`
	ExecutionEnabled bool `json:"execution_enabled"`
	Notice string `json:"notice"`
}

// BuildPlan creates a deterministic, non-executing plan. It never invokes tools,
// models, shells, network clients, or assessment targets.
func BuildPlan(t Task) (Plan, error) {
	t.ID, t.ProjectID, t.AssetID, t.AuthorizationID = strings.TrimSpace(t.ID), strings.TrimSpace(t.ProjectID), strings.TrimSpace(t.AssetID), strings.TrimSpace(t.AuthorizationID)
	if t.ID == "" || t.ProjectID == "" || t.AssetID == "" || t.AuthorizationID == "" {
		return Plan{}, errors.New("task, project, asset and authorization identifiers are required")
	}
	steps := map[Domain]AgentStep{
		ControlPlane: {Agent:"control-plane-reviewer", Skill:"control-plane-review", Mode:"supplied-evidence-only", Network:"disabled", RequiresHumanApproval:true},
		Identity: {Agent:"identity-reviewer", Skill:"identity-key-review", Mode:"supplied-evidence-only", Network:"disabled", RequiresHumanApproval:true},
		AttackPaths: {Agent:"attack-path-analyst", Skill:"attack-path-analysis", Mode:"static-correlation-only", Network:"disabled", RequiresHumanApproval:true},
		Application: {Agent:"application-abuse-reviewer", Skill:"application-protection-review", Mode:"supplied-evidence-only", Network:"disabled", RequiresHumanApproval:true},
		Behavior: {Agent:"behavior-analytics-reviewer", Skill:"behavioral-anomaly-review", Mode:"supplied-telemetry-only", Network:"disabled", RequiresHumanApproval:true},
	}
	step, ok := steps[t.Domain]
	if !ok { return Plan{}, errors.New("unsupported agent domain") }
	refs := append([]string(nil), t.InputRefs...)
	sort.Strings(refs)
	step.InputRefs = refs
	return Plan{
		TaskID:t.ID, ProjectID:t.ProjectID, AssetID:t.AssetID, AuthorizationID:t.AuthorizationID,
		Steps:[]AgentStep{step}, ExecutionEnabled:false,
		Notice:"This is a review plan only. No tools, network requests, commands, active tests, or external actions are executed.",
	}, nil
}

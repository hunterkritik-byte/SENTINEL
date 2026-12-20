// Package toolguard evaluates whether a declared tool may be invoked.
// It deliberately makes policy decisions only; it never executes tools.
package toolguard

import (
	"fmt"
	"time"
)

type Capability string

const (
	ReadOnly       Capability = "read_only"
	LocalAnalysis  Capability = "local_analysis"
	ActiveAssess   Capability = "active_assessment"
)

type Tool struct {
	ID             string
	Version        string
	Capability     Capability
	TargetType     string
	MaxTimeout     time.Duration
	MaxOutputBytes int64
	RequiresApproval bool
}

type Request struct {
	ToolID             string
	Version            string
	Capability         Capability
	ProjectID          string
	AssetID            string
	AuthorizationID    string
	TargetType         string
	Target             string
	AuthorizedTarget   string
	AuthorizationValid bool
	Role               string
	ApprovalValid      bool
	Requester          string
	Approver           string
	Timeout            time.Duration
	OutputBytes        int64
	Mode               Capability
}

type Decision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

type Guard struct {
	tools map[string]Tool
}

func New(tools []Tool) (*Guard, error) {
	manifest := make(map[string]Tool, len(tools))
	for _, tool := range tools {
		if tool.ID == "" || tool.Version == "" || tool.TargetType == "" || tool.MaxTimeout <= 0 || tool.MaxOutputBytes <= 0 {
			return nil, fmt.Errorf("tool manifest entry is incomplete")
		}
		if _, exists := manifest[tool.ID]; exists {
			return nil, fmt.Errorf("duplicate tool ID %q", tool.ID)
		}
		manifest[tool.ID] = tool
	}
	return &Guard{tools: manifest}, nil
}

func (g *Guard) Evaluate(req Request) Decision {
	if g == nil {
		return Decision{Reason: "tool guard is unavailable"}
	}
	tool, ok := g.tools[req.ToolID]
	if !ok || tool.Version != req.Version {
		return Decision{Reason: "tool or version is not in the trusted manifest"}
	}
	if req.Capability != tool.Capability {
		return Decision{Reason: "requested capability does not match the trusted manifest"}
	}
	if req.ProjectID == "" || req.AssetID == "" || req.AuthorizationID == "" {
		return Decision{Reason: "project, asset, and authorization scope are required"}
	}
	if !req.AuthorizationValid {
		return Decision{Reason: "current authorization for the exact project and asset is missing"}
	}
	if req.TargetType != tool.TargetType {
		return Decision{Reason: "target type does not match the trusted manifest"}
	}
	if req.Target == "" || req.Target != req.AuthorizedTarget {
		return Decision{Reason: "target does not exactly match the authorized asset"}
	}
	if req.Timeout <= 0 || req.Timeout > tool.MaxTimeout {
		return Decision{Reason: "requested timeout exceeds tool policy"}
	}
	if req.OutputBytes <= 0 || req.OutputBytes > tool.MaxOutputBytes {
		return Decision{Reason: "requested output budget exceeds tool policy"}
	}
	if req.Role != "admin" && req.Role != "analyst" && !(req.Role == "viewer" && tool.Capability == ReadOnly) {
		return Decision{Reason: "role is not permitted for this tool"}
	}
	if tool.Capability == ActiveAssess {
		return Decision{Reason: "active assessment tools are disabled in this prototype"}
	}
	if tool.Capability == LocalAnalysis && req.Mode != LocalAnalysis {
		return Decision{Reason: "local analysis capability is disabled in the current deployment mode"}
	}
	if tool.Capability == ReadOnly && req.Mode != ReadOnly && req.Mode != LocalAnalysis {
		return Decision{Reason: "deployment mode does not permit read-only tools"}
	}
	if tool.RequiresApproval {
		if !req.ApprovalValid {
			return Decision{Reason: "human approval is required"}
		}
		if req.Requester == "" || req.Approver == "" || req.Requester == req.Approver {
			return Decision{Reason: "approval must be issued by a distinct human reviewer"}
		}
	}
	return Decision{Allowed: true, Reason: "tool is declared and within the current policy"}
}

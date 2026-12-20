package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

type Role string

const (
	Admin Role = "admin"
	Analyst Role = "analyst"
	Viewer Role = "viewer"
)

type Principal struct {
	Subject string
	Role Role
	OrganizationID string
	MFAVerified bool
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

func ParseRole(value string) (Role, error) {
	role := Role(strings.ToLower(strings.TrimSpace(value)))
	switch role {
	case Admin, Analyst, Viewer:
		return role, nil
	default:
		return "", errors.New("unsupported role")
	}
}

func Allows(role Role, method, path string) bool {
	if path == "/healthz" { return true }
	if strings.HasPrefix(path, "/api/v1/audit/") && role != Admin { return false }
	if role == Admin { return true }
	if method == "GET" || method == "HEAD" {
		return role == Analyst || role == Viewer
	}
	if role != Analyst { return false }
	return path == "/api/v1/projects" || path == "/api/v1/assets" || path == "/api/v1/findings" || path == "/api/v1/events" || path == "/api/v1/agent/analyze" || path == "/api/v1/reports" || path == "/api/v1/disclosures" || path == "/api/v1/remediations" || path == "/api/v1/findings/correlate" || path == "/api/v1/repository-analysis" || path == "/api/v1/fixtures" || path == "/api/v1/validation-reviews" || path == "/api/v1/finding-assessments" || path == "/api/v1/notifications" || path == "/api/v1/keys" || strings.HasPrefix(path, "/api/v1/remediations/") || strings.HasPrefix(path, "/api/v1/correlations/") || strings.HasPrefix(path, "/api/v1/validation-reviews/") || strings.HasPrefix(path, "/api/v1/findings/") || strings.HasPrefix(path, "/api/v1/keys/")
}

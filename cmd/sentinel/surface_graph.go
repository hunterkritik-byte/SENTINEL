package main

import (
	"net/http"
	"sort"
	"time"
)

type SurfaceNode struct {
	ID string `json:"id"`
	Kind string `json:"kind"`
	Label string `json:"label"`
	AssetID string `json:"asset_id,omitempty"`
	Authorization string `json:"authorization,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

type SurfaceEdge struct {
	ID string `json:"id"`
	Source string `json:"source"`
	Target string `json:"target"`
	Relation string `json:"relation"`
}

type SurfaceGraph struct {
	ProjectID string `json:"project_id"`
	Nodes []SurfaceNode `json:"nodes"`
	Edges []SurfaceEdge `json:"edges"`
	Counts map[string]int `json:"counts"`
	GeneratedAt time.Time `json:"generated_at"`
}

// buildSurfaceGraph only represents assets already registered in SENTINEL.
// It deliberately does not resolve, crawl, or contact asset values.
func buildSurfaceGraph(projectID, projectName string, assets []Asset, now time.Time) SurfaceGraph {
	nodes := []SurfaceNode{{ID: "project:" + projectID, Kind: "project", Label: projectName}}
	edges := make([]SurfaceEdge, 0, len(assets))
	counts := make(map[string]int)
	sorted := append([]Asset(nil), assets...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Kind == sorted[j].Kind { return sorted[i].ID < sorted[j].ID }
		return sorted[i].Kind < sorted[j].Kind
	})
	for _, asset := range sorted {
		nodes = append(nodes, SurfaceNode{ID: "asset:" + asset.ID, Kind: asset.Kind, Label: asset.Value, AssetID: asset.ID, Authorization: asset.Authorization, CreatedAt: asset.CreatedAt})
		edges = append(edges, SurfaceEdge{ID: "project-asset:" + asset.ID, Source: "project:" + projectID, Target: "asset:" + asset.ID, Relation: "contains"})
		counts[asset.Kind]++
	}
	return SurfaceGraph{ProjectID: projectID, Nodes: nodes, Edges: edges, Counts: counts, GeneratedAt: now.UTC()}
}

func surfaceGraphHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		projectID := clean(r.PathValue("project"))
		if projectID == "" { write(w, http.StatusBadRequest, map[string]string{"error":"project is required"}); return }
		var projectName string
		if err := s.db.QueryRow(r.Context(), "SELECT name FROM projects WHERE id=$1", projectID).Scan(&projectName); err != nil {
			write(w, http.StatusNotFound, map[string]string{"error":"project not found"}); return
		}
		rows, err := s.db.Query(r.Context(), "SELECT id,project_id,kind,value,\"authorization\",created_at FROM assets WHERE project_id=$1 ORDER BY kind,id", projectID)
		if err != nil { serverError(w, err); return }
		defer rows.Close()
		assets := make([]Asset, 0)
		for rows.Next() {
			var asset Asset
			if err = rows.Scan(&asset.ID,&asset.ProjectID,&asset.Kind,&asset.Value,&asset.Authorization,&asset.CreatedAt); err != nil { serverError(w,err); return }
			assets = append(assets,asset)
		}
		if err = rows.Err(); err != nil { serverError(w,err); return }
		write(w,http.StatusOK,buildSurfaceGraph(projectID,projectName,assets,time.Now()))
	}
}

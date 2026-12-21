package main

import (
	"testing"
	"time"
)

func TestBuildSurfaceGraphCreatesProjectAndAssetRelationships(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.FixedZone("NPT", 5*60*60+45*60))
	assets := []Asset{
		{ID:"web-2",ProjectID:"p1",Kind:"application",Value:"https://app.example.test",Authorization:"auth-2"},
		{ID:"domain-1",ProjectID:"p1",Kind:"domain",Value:"example.test",Authorization:"auth-1"},
	}
	graph := buildSurfaceGraph("p1","Example",assets,now)
	if graph.ProjectID != "p1" { t.Fatalf("project id = %q",graph.ProjectID) }
	if len(graph.Nodes) != 3 { t.Fatalf("nodes = %d, want 3",len(graph.Nodes)) }
	if len(graph.Edges) != 2 { t.Fatalf("edges = %d, want 2",len(graph.Edges)) }
	if graph.Nodes[0].ID != "project:p1" { t.Fatalf("root node = %q",graph.Nodes[0].ID) }
	if graph.Counts["domain"] != 1 || graph.Counts["application"] != 1 { t.Fatalf("unexpected counts: %#v",graph.Counts) }
	if graph.Edges[0].Source != "project:p1" { t.Fatalf("edge source = %q",graph.Edges[0].Source) }
	if graph.GeneratedAt.Location() != time.UTC { t.Fatalf("timestamp is not UTC: %v",graph.GeneratedAt) }
}

func TestBuildSurfaceGraphDoesNotMutateAssetOrder(t *testing.T) {
	assets := []Asset{{ID:"z",Kind:"domain"},{ID:"a",Kind:"domain"}}
	graph := buildSurfaceGraph("p","P",assets,time.Now())
	if assets[0].ID != "z" { t.Fatal("input assets were mutated") }
	if graph.Nodes[1].AssetID != "a" { t.Fatalf("nodes are not deterministically sorted: %#v",graph.Nodes) }
}

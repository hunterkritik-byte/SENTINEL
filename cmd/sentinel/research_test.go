package main

import "testing"

func TestSimilarityDeterministic(t *testing.T) {
	if got:=similarity("SQL injection in login endpoint","login endpoint SQL injection");got!=1 {t.Fatalf("expected identical token sets, got %v",got)}
	if got:=similarity("authentication bypass","database backup");got!=0 {t.Fatalf("expected no overlap, got %v",got)}
	if hashText("fixture")!=hashText("fixture"){t.Fatal("fixture hash must be deterministic")}
}

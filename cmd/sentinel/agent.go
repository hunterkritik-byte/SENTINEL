package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/hunterkritik-byte/SENTINEL/internal/llmpolicy"
)

func agentChatHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Question string `json:"question"`
		}
		if !decode(w, r, &in) {
			return
		}
		answer, err := llmpolicy.Answer(strings.TrimSpace(in.Question))
		if err != nil {
			write(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		write(w, http.StatusOK, map[string]string{"answer": answer, "mode": "policy-only"})
	}
}

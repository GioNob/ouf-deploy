package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Passa al lettore di MCP le risposte vere di Semantic raccolte da servizi/risposte.py.
// Le risposte sono passate dal trasporto pubblico di MCP, che vi aggiunge il solo passo successivo.
func TestBancoCandidate(t *testing.T) {
	for name, want := range map[string]string{"con-candidate": "CANDIDATES_READY", "senza-candidate": "NO_CANDIDATES"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("/risposte", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var owner struct {
				RequestID               string
				CompletedCandidateCount *int
				Candidates              []struct {
					MatchReasons json.RawMessage `json:"match_reasons"`
					Gaps         json.RawMessage `json:"gaps"`
				}
			}
			if err := json.Unmarshal(raw, &owner); err != nil {
				t.Fatal(err)
			}
			// Il lettore ignora i gaps illeggibili: qui devono essere elenchi.
			for n, c := range owner.Candidates {
				for field, value := range map[string]json.RawMessage{"match_reasons": c.MatchReasons, "gaps": c.Gaps} {
					var list []string
					if json.Unmarshal(value, &list) != nil || list == nil {
						t.Errorf("candidata %d: %s non è un elenco: %.120s", n, field, value)
					}
				}
			}
			col := BatchWorkColumn{RequestID: owner.RequestID, CompletedCount: owner.CompletedCandidateCount}
			got := batchCandidateResult(col, raw, time.Now())
			if got.State != "READY_FOR_DECISION" || got.Outcome.State != want || len(got.Candidates) != len(owner.Candidates) {
				t.Errorf("MCP non legge la risposta: stato %s, esito %s %s, candidate %d su %d",
					got.State, got.Outcome.State, got.Outcome.Reason, len(got.Candidates), len(owner.Candidates))
			}
		})
	}
}

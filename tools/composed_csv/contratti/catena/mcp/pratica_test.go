package analysis

import (
	"encoding/json"
	"os"
	"testing"
)

// Legge con il codice di MCP gli stati della pratica scritti dal codice di Onboarding, nell'ordine del percorso.
// Le diramazioni ripartono dallo stato indicato in "da".
func TestCatenaPratica(t *testing.T) {
	csvFixture(t) // accende le stesse opzioni della fixture
	var p catenaProposta
	var stati []struct {
		Nome, Vista, Da string
		Corpo           json.RawMessage
	}
	for path, target := range map[string]any{"proposta-aperta": &p, "pratica": &stati} {
		raw, err := os.ReadFile("/scambio/" + path + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(raw, target); err != nil {
			t.Fatal(err)
		}
	}
	start := BatchStart{ID: p.BatchID, CSV: &p.Binding, Profile: Profile{}}
	rev := p.Revision
	rev.State, rev.Delivery, rev.OwnerVersion = "VERIFYING", CSVReceived, 2
	visti := map[string]CSVRevision{"": rev}
	prima := ""
	for _, s := range stati {
		da := s.Da
		if da == "" {
			da = prima
		}
		t.Run(s.Nome, func(t *testing.T) {
			next, ok := visti[da]
			if !ok {
				t.Fatalf("non provato: manca lo stato %s", da)
			}
			var err error
			if s.Vista == "ROW_MODEL" {
				err = next.verified(start, s.Corpo)
			} else {
				err = next.review(p.Pin, s.Corpo)
			}
			if err != nil {
				t.Fatalf("MCP non accetta lo stato: %v: %.1500s", err, s.Corpo)
			}
			visti[s.Nome] = next
			t.Logf("stato in MCP: %s", next.State)
		})
		if s.Da == "" {
			prima = s.Nome
		}
	}
	out, _ := json.Marshal(map[string]any{"batchId": p.BatchID, "pin": p.Pin, "revisions": visti})
	if err := os.WriteFile("/scambio/stati-mcp.json", out, 0o666); err != nil {
		t.Fatal(err)
	}
}

package analysis

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/GioNob/ouf-mcp-server/internal/manifest"
)

// MCP ricostruisce da sé le basi scritte da Onboarding dopo la scelta delle colonne nella THS. Serve una pratica in revisione:
// stato e versioni li mette la prova.
func TestCatenaAccesso(t *testing.T) {
	csvFixture(t)
	t.Setenv(manifest.CSVLocalKeySetting, "true")
	var p catenaProposta
	var passi []struct {
		Nome, BasisHash string
		Revision        int64
		AccessRevision  json.RawMessage
		Basis           json.RawMessage
	}
	for path, target := range map[string]any{"proposta-locale": &p, "accesso": &passi} {
		raw, err := os.ReadFile("/scambio/" + path + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(raw, target); err != nil {
			t.Fatal(err)
		}
	}
	if len(passi) != 2 {
		t.Fatalf("non provato: %d scelte scritte da Onboarding, attese 2", len(passi))
	}
	rev := p.Revision
	rev.Delivery, rev.OwnerVersion = CSVReceived, 4
	for _, s := range passi {
		t.Run(s.Nome, func(t *testing.T) {
			rev.State = "IN_REVIEW"
			if err := rev.matchAccess(p.Pin, s.AccessRevision, s.Revision, rev.OwnerVersion+1, s.BasisHash); err != nil {
				t.Fatalf("MCP non accetta la scelta: %v", err)
			}
			rev.OwnerVersion++
			if rev.State != "VERIFYING" || rev.BasisHash != s.BasisHash {
				t.Fatalf("stato %s, impronta %s", rev.State, rev.BasisHash)
			}
			mia, err := rowHash(previewObject(rev.Basis))
			if err != nil {
				t.Fatal(err)
			}
			sua, err := rowHash(previewObject(s.Basis))
			if err != nil || mia != sua {
				t.Fatalf("basi diverse: MCP %s, Onboarding %s, %v", mia, sua, err)
			}
		})
	}
}

package nextstep

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/GioNob/ouf-mcp-server/internal/analysis"
	"github.com/GioNob/ouf-mcp-server/internal/manifest"
)

// Il passo successivo che MCP calcola dopo VISIBLE, controllato con lo schema pubblicato dello strumento.
func TestCatenaSeguito(t *testing.T) {
	t.Setenv(manifest.RowModelSetting, "true")
	t.Setenv(manifest.RowModelV2Setting, "true")
	var doc struct {
		BatchID   string
		Pin       analysis.CSVPin
		Revisions map[string]analysis.CSVRevision
	}
	raw, err := os.ReadFile("/scambio/stati-mcp.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rev, ok := doc.Revisions["VISIBLE"]
	if !ok {
		t.Fatal("non provato: MCP non è arrivato a VISIBLE")
	}
	m, err := manifest.Load()
	if err != nil {
		t.Fatal(err)
	}
	e := Engine{Valid: func(tool string, args Object) bool {
		c, ok := analysis.Find(m, tool)
		return ok && c.ToolEligible && resolve(t, c.InputSchema).Validate(asJSON(t, args)) == nil
	}}
	_, next := e.CSVNext(doc.BatchID, doc.Pin, rev, time.Now().Add(time.Hour))
	if next["tool"] != "urban.object.search" {
		t.Fatalf("passo inatteso: %v", next)
	}
	out, _ := json.Marshal(next["arguments"])
	if err = os.WriteFile("/scambio/selettore.json", out, 0o666); err != nil {
		t.Fatal(err)
	}
}

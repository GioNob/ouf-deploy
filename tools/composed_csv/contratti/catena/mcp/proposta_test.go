package analysis

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/GioNob/ouf-mcp-server/internal/manifest"
	"github.com/google/uuid"
)

type catenaProposta struct {
	Args     csvObject       `json:"args"`
	Hash     string          `json:"hash"`
	Pin      CSVPin          `json:"pin"`
	Source   json.RawMessage `json:"source"`
	Binding  CSVBinding      `json:"binding"`
	BatchID  string          `json:"batchId"`
	Revision CSVRevision     `json:"revision"`
}

// Costruisce la proposta con il codice di MCP e la fixture del modulo. "difetto" è ciò che MCP manda
// da solo; "aperta" porta etichette OPEN messe dalla prova, per raggiungere i passi successivi.
func TestCatenaProposta(t *testing.T) {
	for name, label := range map[string]string{"difetto": "", "aperta": "OPEN"} {
		d, items, reading := csvFixture(t)
		for n := range items {
			items[n].AccessLabel = label
		}
		// La seconda proprietà della fixture ha un prefisso fittizio che il mirror di prova di Semantic espande.
		items[1].Disposition.Publication.SemanticID = "urn:fixture:prisma:titolo"
		rev, err := BuildCSV(d, items, reading, nil)
		if err != nil {
			t.Fatal(err)
		}
		scriviProposta(t, name, d, rev)
	}
}

// La chiave della fixture perde la proprietà pubblicata: MCP stesso costruisce la lettura con la chiave solo locale,
// per una pratica con l'accesso per colonna, e poi la proposta.
func TestCatenaPropostaLocale(t *testing.T) {
	d, items, reading := csvFixture(t)
	t.Setenv(manifest.CSVLocalKeySetting, "true")
	d.Start.CSV.Pin.AccessPolicyRef = csvAccessPolicy
	items[0].Disposition = TableDisposition{Kind: "OPEN", ReasonCode: "NO_FIT_CANDIDATE"}
	items[0].Search.PublishedSearch = true
	items[1].Disposition.Publication.SemanticID = "urn:fixture:prisma:titolo"
	_, err := BuildCSV(d, items, reading, nil)
	var chiave *CSVKeyPropertyError
	if !errors.As(err, &chiave) {
		t.Fatalf("attesa la domanda sulla chiave: %v", err)
	}
	chiave.alternatives(d, items, reading, nil)
	if chiave.LocalPlan == nil {
		t.Fatal("MCP non offre la chiave locale")
	}
	rev, err := BuildCSV(d, items, *chiave.LocalPlan, nil)
	if err != nil {
		t.Fatal(err)
	}
	scriviProposta(t, "locale", d, rev)
}

func scriviProposta(t *testing.T, name string, d TableDraft, rev CSVRevision) {
	t.Helper()
	{
		rev.Started, rev.CommandKey = time.Now().UTC(), uuid.NewString()
		args := rev.proposal(d.Start)
		h, err := mutationHash("PROPOSE", args)
		if err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(catenaProposta{args, h, d.Start.CSV.Pin, d.Start.CSV.Source, *d.Start.CSV, d.Start.ID, rev})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile("/scambio/proposta-"+name+".json", out, 0o666); err != nil {
			t.Fatal(err)
		}
	}
}

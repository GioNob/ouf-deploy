package analysis

import (
	"encoding/json"
	"os"
	"testing"
	"time"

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

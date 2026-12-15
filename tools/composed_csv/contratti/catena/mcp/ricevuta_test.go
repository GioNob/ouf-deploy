package kernel

import (
	"encoding/json"
	"os"
	"testing"
)

// La ricevuta di lettura scritta dal codice di UDP, letta con il controllo di MCP.
func TestCatenaRicevuta(t *testing.T) {
	var selector struct{ PublicationRef string }
	raw, err := os.ReadFile("/scambio/selettore.json")
	if err == nil {
		err = json.Unmarshal(raw, &selector)
	}
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := os.ReadFile("/scambio/ricevuta.json")
	if err != nil {
		t.Fatal(err)
	}
	if !validCSVReceipt(receipt, selector.PublicationRef) {
		t.Fatalf("MCP non accetta la ricevuta: %s", receipt)
	}
}

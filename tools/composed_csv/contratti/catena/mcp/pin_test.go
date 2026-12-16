package analysis

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/GioNob/ouf-mcp-server/internal/orchestration"
)

// Legge con il codice di MCP apertura, pin e fonte scritti dal codice di Onboarding. Permessi e trasporto sono simulati.
func TestCatenaPin(t *testing.T) {
	csvFixture(t) // accende le stesse opzioni della fixture
	for _, stato := range []string{"spento", "acceso"} {
		t.Run("legge la pratica aperta da Onboarding, accesso per colonna "+stato, func(t *testing.T) {
			raw, err := os.ReadFile("/scambio/pin-" + stato + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var doc struct{ Apertura, Mcp, Source json.RawMessage }
			if err = json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			var atteso CSVPin
			if err = json.Unmarshal(doc.Mcp, &atteso); err != nil {
				t.Fatal(err)
			}
			aperta, ok := closedFields(doc.Apertura, "sourceId", "onboardingVersionId", "version", "state", "profileHash", "next")
			if !ok || !rowOwnerNext(aperta["next"]) {
				t.Fatalf("apertura non accettata: %.800s", doc.Apertura)
			}
			u := atteso.Unit
			p := Profile{AssetID: atteso.AssetID, ProfileID: u.ProfileID, Version: u.Version, UnitRef: u.UnitRef, SchemaHash: u.SchemaHash, ColumnCount: 3}
			actor := orchestration.Identity{PrincipalID: "holder", ServicePrincipalID: "client", ActorType: "HUMAN", TenantID: atteso.Tenant, Delegation: "proof", Scopes: []string{"ouf.managed-source.preview"}}
			bridge := &tableAdoptionBridge{decision: orchestration.AuthorizationDecision{Allowed: true, DecisionRef: "allowed"}}
			bridge.reply = orchestration.GatewayResponse{Body: doc.Mcp, Status: 200}
			c := Coordinator{Service: &orchestration.Service{Auth: bridge, Admission: bridge, Gateway: bridge, RequireDelegation: true, FingerprintKey: make([]byte, 32)}}
			pin, err := c.csvPin(t.Context(), actor, p, decisionEpoch(bridge.decision), "sum")
			if err != nil {
				t.Fatalf("pin non accettato: %v: %.1200s", err, doc.Mcp)
			}
			if pin.HasColumnAccess() != (stato == "acceso") {
				t.Fatalf("politica di accesso letta male: %q", pin.AccessPolicyRef)
			}
			b := CSVBinding{PracticeVersion: 1, Pin: pin, ModelID: "10000000-0000-4000-8000-000000000001", Source: doc.Source}
			if err = b.Validate(atteso.Tenant, p); err != nil {
				t.Fatalf("fonte non accettata: %v: %.1200s", err, doc.Source)
			}
		})
	}
}

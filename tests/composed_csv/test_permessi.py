"""Permessi iniziali dei servizi: gli stessi del sito, mai ricavati dalle rotte del Gateway."""
import sys
import unittest
from pathlib import Path

BANCO = str(Path(__file__).resolve().parents[2] / "tools/composed_csv")
sys.path.insert(0, BANCO)
try:
    import catalogo
finally:
    sys.path.remove(BANCO)


def voce(nome, titolare, attore="SERVICE"):
    return {"ownerRef": titolare, "descriptor": {"capabilityId": nome, "operation": "READ", "requiredScope": nome,
                                                 "allowedActors": [attore]}}


class Permessi(unittest.TestCase):
    def concessi(self, voci):
        documento = catalogo.bundle_iniziale(voci, "ente", {p: p for p in catalogo.PERSONE}, "ieri", "domani")
        return [g for g in documento["grants"] if g["servicePrincipalId"]]

    def test_solo_i_permessi_elencati(self):
        estranea = voce("ouf.altro.read", "gateway")
        self.assertEqual([(g["servicePrincipalId"], g["capabilityId"]) for g in self.concessi([estranea])],
                         [(servizio, capability) for servizio, capability, _ in catalogo.CONCESSI])

    def test_vincoli_senza_fonte(self):
        grant = {(g["servicePrincipalId"], g["capabilityId"]): g.get("constraints") for g in self.concessi([])}
        atteso = {"effect": "ALLOW", "resourceType": "ingestion-intake", "resourceAttributes": {"module": "UDP"}}
        for capability in ("datalake.write", "udp.candidate.write"):
            self.assertEqual(grant["ouf-ingestion", capability], atteso)
        self.assertFalse({capability for _, capability in grant} & catalogo.STABILI)
        self.assertFalse(any("resourceId" in v or "sourceRef" in v["resourceAttributes"] for v in grant.values() if v))

    def test_le_capability_note_solo_dalle_rotte_non_si_registrano(self):
        voci = [voce("solo.rotta", "gateway"), voce("di.modulo", "udp"), voce("umana", "gateway", "HUMAN"),
                *(voce(nome, "udp") for nome in catalogo.STABILI)]
        self.assertEqual([v["descriptor"]["capabilityId"] for v in catalogo.registrate(voci)], ["di.modulo", "umana"])


if __name__ == "__main__":
    unittest.main()

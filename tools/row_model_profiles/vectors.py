"""Decision 40. Only the independently pinned public examples and routes schema."""
import base64
import hashlib

from . import H, ROOT, load, require
from .channels import TEMPLATE, catalogue
from .exchange import candidate, preflight
from .selection import CONTRACTS, units_env

DIRECTORY = ROOT / "profiles/row-model"
PINS = {
    "withdrawals": "sha256:2d1b3d08e8be7723e24301f7aedde01ac3909989ce89cac43eef3be0cad9c38b",
    "lot-control": "sha256:edae37df0bc824bedebcb1478cc7983f3d3c16e5093015903e6abeee8178e9e1",
    "row-model-exchange": "sha256:48460bbf05efaa2f89b14a0f5e748b798601f51b0a5288d2c09c9e5dc99ffc65",
    "open-data": "sha256:45869aeb15c8f0a10316111693a0c29bc137b66d836653664f00ef9f2c9ecde3",
    "ths-api": "sha256:7fd05c34cdbbe375b432066819929259581ceee7ad6c3368e6691ddde58acbe6",
    "visibility": "sha256:8dab22411314e924ef3422b085ee0c389a59b624fcb8c688e6c6c087d240325a",
    "row-control-routes.schema": "sha256:9e40205fe1d7866648de25095b3ef195d41d91321e77e78aeaf0bd7f6962fa4e",
}
# Independent pins from 32, contracts/row-qualification/pins.json
UNITS_HASH = "sha256:72582ed8c8e44c943dfe689e9de75963e08672b21061c1e9df1e673226139a89"
EXCLUSION = dict(profileId="78076059-951e-5e0b-b731-c8dbc3e4cab1", profileVersion=1,
                 unitRef="table:0", schemaHash="sha256:5e2bf065e5dd83fa0935aa8110e2415bc4156b92decf8b3638f1536565e0918b")


def raw(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify(folder=DIRECTORY):
    data = {k: load(folder / (k + ".json")) for k in PINS}
    require({k: H(v) for k, v in data.items()} == PINS, "VECTOR_DRIFT")
    g, archive = data["row-model-exchange"], data["ths-api"]
    require(g["crossChecks"] == dict(withdrawals=PINS["withdrawals"], lotControl=PINS["lot-control"],
                                     thsApi=PINS["ths-api"], visibility=PINS["visibility"],
                                     openData=PINS["open-data"]), "CROSS_CHECKS")
    for source in (TEMPLATE, "source"):
        catalogue(source, folder)
    pins = g["preflight"]
    check = preflight(archive)
    model = check["evidence"]["model"]
    require(H(check["evidence"]) == pins["evidenceHash"] and H(model["source"]) == pins["profileHash"]
            and H(archive["publication"]) == pins["publicationHash"]
            and check["mapping"]["bundleHash"] == pins["bundleHash"], "PREFLIGHT")
    runtime = dict(bundle=archive["publication"])
    candidate(archive, runtime, pins["candidateHash"], g["clock"])
    install = g["installation"]
    check["evidence"]["attestations"] = install["attestations"]
    candidate(check, runtime, pins["candidateHash"], g["clock"])
    require(H(dict(install["fields"], candidate=check)) == install["bodyHash"]
            == install["ack"]["bodyHash"], "INSTALL_SHAPE")
    units = [dict(tenant=model["tenant"], unitProfileRef=ref, contracts=CONTRACTS)
             for ref in (model["source"]["unitProfileRef"], EXCLUSION)]
    require(g["selection"] == dict(unitsDocument=dict(units=units), unitsHash=UNITS_HASH), "ORDER_32")
    lot = data["lot-control"]
    lake = lot["raw"]
    outcome = lot["outcomeExchange"]
    require(raw(lot["csvUtf8"].encode()) == lot["asset"]["fileHash"] == lot["csvHeaders"]["X-OUF-File-Hash"]
            and [H(row) for row in lot["csvInclude"]] == lot["asset"]["rowHashes"]
            and raw(base64.b64decode(lake["request"]["contentBase64"], validate=True))
            == lake["request"]["contentHash"] == lake["verified"]["contentHash"]
            and H(lake["request"]) == lake["requestHash"] and lake["status"] == 201
            and H(lot["handoff"]["body"]) == lot["handoff"]["bodyHash"]
            and H(outcome["body"]) == outcome["bodyHash"]
            and H({k: v for k, v in outcome["body"].items() if k != "outcomeHash"}) == outcome["body"]["outcomeHash"]
            and all(a["outcomeHash"] == outcome["body"]["outcomeHash"] for a in outcome["acks"].values()), "LOT")
    w = data["withdrawals"]
    for row in w["withdrawals"] + w["decisions"]:
        require(H(row["body"]) == row["bodyHash"] == row["lookup"]["bodyHash"]
                and all(row["replay"][k] == dict(ack, duplicate=True)
                        and ack["bodyHash"] == row["bodyHash"] for k, ack in row["acks"].items()), "EVENT")
    grant = w["ingestionCheck"]["grant"]
    for answer, row in zip(w["ingestionCheck"]["answers"], w["decisions"][:2], strict=True):
        body = row["body"]
        require(answer["grantHash"] == H(grant) and answer["scope"] == grant["scope"]
                and answer["producer"] == body["producer"] and answer["sequence"] == body["sequence"]
                and answer["version"] == body["authorityVersion"], "GRANT")
    deny = w["ingestionCheck"]["denial"]
    answer, decision = deny["answer"], w["decisions"][3]["body"]
    require(H(grant["scope"]) == "sha256:" + w["ingestionCheck"]["scopeHash"]
            and H(deny["grant"]) == answer["grantHash"] and answer["allowed"] is False
            and answer["sequence"] == decision["sequence"] and answer["version"] == decision["authorityVersion"],
            "REVOKED_GRANT")
    return units_env(units, UNITS_HASH)

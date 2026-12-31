"""Exercise a real, temporary signing provider ONLY on the disposable D-213 bench."""
from contextlib import contextmanager
import json
from pathlib import Path
from uuid import UUID, uuid4

from tools.issuer_public_key import unbase64
from tools.site_profile import access, d213, foundation, renewal
from .readers import read
from .report import expect

PROVIDER = "org.keycloak.keys.KeyProvider"


def laboratory(src):
    site = src.site
    name = src.base.parent.name
    return (src.bench and src.base.name == "new" and name.startswith("ouf-lab-")
            and site["iamHost"] == "iam."+name+".test" and site["domain"] == "api."+name+".test"
            and site["tenant"] == site["realm"] == "lab" and site["access"]["iamKind"] == "keycloak-ouf"
            and site["access"]["storage"]["generation"] == name)


def observe(src, expected):
    # The unshared bench has no host timers. Invoke exactly their pinned jobs
    # without resetting a wait, and wait for every role to leave the old kid.
    foundation.refresh(src.out, quiet=True)
    for name in sorted(src.files):
        if not name.startswith("tokens-") or not name.endswith(".json"):
            continue
        row = src.document(name)
        for member, scope in row["files"].items():
            token = read(Path(row["directory"])/member, 65536).decode("ascii")
            if json.loads(unbase64(token.split(".")[0]))["kid"] != expected:
                raise TimeoutError
            src.token(row, member, scope)
    profile = src.document("tokens-onboarding.json")
    expect(profile["keeper"] == renewal.keeper_profile(src.site["access"]["storage"]),
           "destinazione della chiave diversa dalla distinta")
    # Replay only the contract's read-only, empty catalog request. Use the
    # installed token, Onboarding's mTLS identity and the actual Gateway.
    catalog = read(Path(profile["directory"])/"catalog", 65536).decode("ascii")
    gateway = src.listener(src.tls_table(), "gateway", "onboarding").named(src.site["access"]["exchangeHost"])
    props = read(src.base/"onboarding.properties")
    expect(d213.sha(props) == src.files["onboarding.properties"], "configurazione Onboarding cambiata")
    prefix = "ouf.onboarding.row-model.catalog-url="+access.origins(src.site)["exchange"]
    route, = [line[len(prefix):] for line in props.decode("ascii").splitlines() if line.startswith(prefix+"/")]
    response = gateway.call("POST", route,
                            {"Authorization": "Bearer "+catalog, "Content-Type": "application/json"},
                            b"")
    if response.status in (401, 403):
        raise TimeoutError
    expect(response.status == 200 and json.loads(response.body), f"lettura del catalogo CSV respinta, HTTP {response.status}")
    return read(Path(profile["keeper"]["publicKeyFile"]), 65536)


@contextmanager
def rotation(src, session, patience):
    expect(laboratory(src), "rotazione ammessa solo nel banco isolato")
    name = "ouf-collaudo-"+uuid4().hex

    def components():
        rows = session.admin("components", params={"type": PROVIDER, "name": name}).json()
        return [str(UUID(row["id"])) for row in rows if row["name"] == name
                and row["providerId"] == "rsa-generated" and row["providerType"] == PROVIDER]

    def signing():
        data = session.admin("keys").json()
        return data["active"]["RS256"], data["keys"]

    before, initial = signing()
    old = patience(observe, src, before)
    priority = 1+max(int(row["providerPriority"]) for row in initial)
    expect(not components(), "nome del fornitore di prova già presente")
    provider = dict(name=name, providerId="rsa-generated", providerType=PROVIDER,
                    config=dict(priority=[str(priority)], enabled=["true"], active=["true"],
                                algorithm=["RS256"], keySize=["2048"]))

    def overlap():
        current, rows = signing()
        ids = components()
        if current == before or len(ids) != 1:
            raise TimeoutError
        expect(any(row["kid"] == current and row["providerId"] == ids[0] for row in rows),
               "firma attiva estranea alla prova")
        jwks = session.send(session.issuer+"/protocol/openid-connect/certs").json()
        if not {current, before} <= {k["kid"] for k in jwks["keys"] if k.get("use") == "sig"}:
            raise TimeoutError
        return current

    def restore():
        ids = components()
        expect(len(ids) <= 1, "fornitore di prova ambiguo")
        if ids:
            session.admin("components/"+ids[0], "DELETE", accept=(404,))
        if components() or signing()[0] != before:
            raise TimeoutError

    try:
        # Never replay a POST with an unknown outcome. Reconcile by unique name.
        session.admin("components", "POST", json=provider, expected=(201,))
        current = patience(overlap)
        expect(patience(observe, src, current) != old, "chiave pubblica invariata")
        yield current
    finally:
        patience.renew()
        patience(restore)
        expect(patience(observe, src, before) == old, "ripristino chiave del banco non confermato")

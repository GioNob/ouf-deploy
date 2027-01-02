"""Architect's isolated lab. Generate with the Gateway CLI, then check live public contracts separately."""
import argparse
import hashlib
import http.client
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.module_release.contract import digest
from tools.row_model_profiles import load, require
from tools.site_profile import access, d213


def bundle(site, folder, checkout):
    from tools.site_profile import first_features
    a = site["access"]
    ci = a["gateway"]["ci"]
    checkout = checkout.resolve()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
    require(commit == ci["sourceCommit"], "Gateway commit")
    matrix = checkout / "contracts/ouf.codelist-exchange.v1/routes.json"
    pins = {"exchangeSha256": digest(load(matrix)),
            "storeSourceSha256": hashlib.sha256((checkout/"tools/operational_incidents.py").read_bytes().replace(b"\r\n", b"\n")).hexdigest()}
    data = access.open_data_settings(a["openData"])
    with tempfile.TemporaryDirectory() as work:
        out = Path(work)
        args = [sys.executable, "-B", "-m", "tools.gateway_release_bundle", "--output", str(out),
                "--workflow-path", ".github/workflows/"+ci["workflow"], "--run-id", str(ci["runId"]),
                *first_features.gateway_options(load(Path(__file__).with_name("prova-generale.json"))["gatewayOptions"], live=first_features.live_catalog(site)),
                "--open-data-prefix", data["path"], "--open-data-file-stem", data["fileStem"]]
        subprocess.run(args, cwd=checkout, check=True)
        urls = access.origins(site)
        from_gateway = subprocess.check_output([sys.executable, "-B", "-c",
            "import json,sys; from tools.release_family_public_mcp import oauth_profile_values; "
            "print(json.dumps(oauth_profile_values(json.loads(sys.argv[1]),{'requiredScope':'mcp.connect'},"
            "codelist_doubts=True,include_row_model=True,include_row_model_v2=True)))",
            json.dumps(dict(publicApiBaseUrl=urls["public"], issuerUrl=urls["issuer"]))], cwd=checkout)
        resources = load(out/"bundle.json")["resources"]
        from tools.site_profile import human, surfaces
        routes = {r["id"]: r["body"] for r in resources if r["kind"] == "routes"}
        from tools.privileged_executor.gateway_policy import route_inventory
        inventory, _ = route_inventory(first_features, live=first_features.live_catalog(site))
        require(routes.keys() == inventory.keys()
                and routes[human.REVIEW].get("uris", [routes[human.REVIEW].get("uri")]) == first_features.review_paths(), "Gateway route inventory")
        surfaces.check_review_routes(routes, {"$installation": "iam.thsClientId"})
        scopes = access.published(resources, source=True)
        original = json.loads(from_gateway)
        metadata = json.loads(original[access.META])
        advertised = metadata["scopes_supported"]
        endpoint, = [r["body"] for r in resources if r["id"] == "public-mcp-endpoint"]
        expected = access.oauth(urls["issuer"], urls["public"], scopes)
        message = json.loads(expected[access.META])
        message["scopes_supported"] = advertised
        require(endpoint["plugins"]["openid-connect"]["scope"] == " ".join(advertised)
                and metadata == message and original[access.CHALLENGE] == expected[access.CHALLENGE].replace(
                    'scope="'+" ".join(scopes)+'"', 'scope="'+" ".join(advertised)+'"'), "OAuth contract")
        with zipfile.ZipFile(out/"bundle.zip", "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for name in ("bundle.json", "manifest.json", "SHA256SUMS"):
                archive.writestr(zipfile.ZipInfo(name), (out/name).read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
        raw = (out/"bundle.zip").read_bytes()
        pins["zipSha256"] = hashlib.sha256(raw).hexdigest()
        access.check_version_routes(resources, {"$installation": "gateway.sourceApi.internalHost"})
        for path, content in ((folder/(pins["zipSha256"]+".zip"), raw),
                              (folder/(pins["exchangeSha256"]+".json"), matrix.read_bytes())):
            if not path.exists():
                with path.open("xb") as target:
                    target.write(content)
            require(path.read_bytes() == content, "Input collision")
        print(json.dumps(pins, sort_keys=True))


def empty_catalogue(raw):
    from xml.etree import ElementTree
    root = ElementTree.fromstring(raw)
    dcat = "http://www.w3.org/ns/dcat#"
    rdf = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
    types = {node.get(rdf+"resource") for node in root.iter(rdf+"type")}
    tags = {node.tag for node in root.iter()}
    require((dcat+"Catalog" in types or "{"+dcat+"}Catalog" in tags)
            and all(dcat+key not in types and "{"+dcat+"}"+key not in tags
                    for key in ("dataset", "Dataset", "Distribution")), "Catalogo iniziale assente o non vuoto")


def live(site, folder, *, successor=None, initial=False, edge=None):
    urls = access.origins(site)
    ca = folder / "ca.pem"
    require(d213.sha(ca.read_bytes()) == (successor or site["files"]["ca.pem"]), "CA digest")
    context = ssl.create_default_context(cafile=str(ca)) if edge is None else None

    def request(url, method="GET", statuses=(200,), body=None):
        parsed = urlsplit(url)
        stage = "ISSUER" if url.startswith(urls["issuer"]) else "PUBLIC"
        if edge is not None:
            response = edge.send(url, method, expected=statuses, json=body)
            require(response.status_code in statuses, f"{method} {stage} HTTP {response.status_code}")
            return response.content
        conn = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=10, context=context)
        try:
            headers = {"Content-Type":"application/json"} if body is not None else {}
            conn.request(method, parsed.path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            if response.status in (408, 425, 429) or response.status >= 500:
                raise TimeoutError(f"HTTP_{response.status}_{method}_{stage}")
            require(response.status in statuses, f"{method} {stage} HTTP {response.status}")
            return response.read(1048576)
        finally:
            conn.close()

    issuer, public = urls["issuer"], urls["public"]
    discovery = json.loads(request(issuer+"/.well-known/openid-configuration"))
    require(discovery["issuer"] == issuer and discovery["token_endpoint"] == issuer+"/protocol/openid-connect/token",
            "Keycloak issuer")
    if edge is not None:
        require(discovery["jwks_uri"] == issuer+"/protocol/openid-connect/certs", "Keycloak JWKS")
        json.loads(request(discovery["jwks_uri"]))
    actual = json.loads(request(public+"/.well-known/oauth-protected-resource"))
    require(actual == json.loads(access.oauth(issuer, public, site["access"]["humanScopes"])["gateway.publicMcpMetadataJson"]), "APISIX metadata")
    # The Gateway checks the message shape before the identity. An empty POST only proves the first check.
    request(public+"/mcp", "POST", (401,), dict(jsonrpc="2.0", id=1, method="initialize", params=dict(
        protocolVersion="2025-06-18", capabilities={}, clientInfo=dict(name="prova", version="1"))))
    request(public+site["access"]["openData"]["path"]+"/", "HEAD")
    if initial:
        empty_catalogue(request(public+site["access"]["openData"]["path"]+"/catalogo.rdf"))
        from tools.privileged_executor.gateway_policy import CSV_ROUTES
        for spec in CSV_ROUTES.values():
            request(public+spec.paths[0], "POST", (404,), {})
    print("Keycloak discovery, MCP metadata, denial and open data HEAD verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("site", type=Path)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--gateway", type=Path)
    modes.add_argument("--live", action="store_true")
    args = parser.parse_args()
    try:
        site = load(args.site)
        if args.live:
            live(site, args.site.parent)
        else:
            bundle(site, args.site.parent, args.gateway)
    except (OSError, http.client.HTTPException):
        sys.exit(75)

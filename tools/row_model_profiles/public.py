"""Check anonymous CSV downloads and the RDF/XML catalogue from a public HTTPS base."""
import argparse
from contextlib import contextmanager
import hashlib
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
import re
from xml.etree import ElementTree as ET

from tools.analysis_mandate_deploy.profile import origin
from . import digest, require

RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
DCAT = "{http://www.w3.org/ns/dcat#}"
DCT = "{http://purl.org/dc/terms/}"
FOAF = "{http://xmlns.com/foaf/0.1/}"


def catalogue(data, base, names, draft, removed, outside):
    """Read typed nodes and rdf:Description, including nested distributions."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise ValueError("CATALOG_XML") from None
    require(root.tag == RDF + "RDF", "CATALOG_RDF")
    graph = {}

    def node(element):
        subject = element.get(RDF + "about") or element.get(RDF + "nodeID") or id(element)
        props = graph.setdefault(subject, {})
        if element.tag != RDF + "Description":
            props.setdefault(RDF + "type", set()).add(element.tag[1:].replace("}", ""))
        for prop in element:
            require(len(prop) <= 1, "CATALOG_PROPERTY")
            target = (node(prop[0]) if len(prop) else
                      prop.get(RDF + "resource") or prop.get(RDF + "nodeID") or (prop.text or "").strip())
            if target:
                props.setdefault(prop.tag, set()).add(target)
        return subject

    for element in root:
        node(element)

    def one(subject, prop):
        values = graph.get(subject, {}).get(prop, set())
        require(len(values) == 1, "CATALOG_" + prop.split("}")[-1])
        return next(iter(values))

    def required(subject, *keys):
        for key in keys:
            require(graph.get(subject, {}).get(key), "CATALOG_" + key.split("}")[-1])

    def agent(subject):
        required(subject, FOAF + "name")
        one(subject, DCT + "identifier")

    catalogs = [s for s, props in graph.items()
                if "http://www.w3.org/ns/dcat#Catalog" in props.get(RDF + "type", ())]
    require(len(catalogs) == 1, "CATALOG_COUNT")
    catalog = catalogs[0]
    required(catalog, DCT + "title", DCT + "description", FOAF + "homepage", DCAT + "dataset")
    one(catalog, DCT + "modified")
    agent(one(catalog, DCT + "publisher"))
    datasets = graph[catalog][DCAT + "dataset"]
    require(f"{base}/{draft}#dataset" not in datasets and f"{base}/{removed}#dataset" in datasets,
            "CATALOG_STATE")
    require(all(f"{base}/{name}#dataset" not in datasets for name in outside), "CATALOG_EXCLUSION")
    active = set()
    for dataset in datasets:
        require("http://www.w3.org/ns/dcat#Dataset" in graph.get(dataset, {}).get(RDF + "type", ()),
                "CATALOG_DATASET")
        required(dataset, DCT + "title", DCT + "description", DCAT + "theme")
        for key in ("identifier", "modified", "accrualPeriodicity"):
            one(dataset, DCT + key)
        agent(one(dataset, DCT + "rightsHolder"))
        distributions = graph[dataset].get(DCAT + "distribution", set())
        if not distributions:
            continue
        page = one(dataset, DCAT + "landingPage")
        require(isinstance(page, str) and dataset == page + "#dataset", "CATALOG_PAGE")
        active.add(page)
        require(page + "#csv" in distributions, "CATALOG_CSV")
        for dist in distributions:
            required(dist, DCAT + "accessURL", DCT + "format")
            one(dist, DCT + "license")
        require(one(page + "#csv", DCAT + "downloadURL") == page + "/dati.csv", "CATALOG_LINK")
    require(active == {base + "/" + name for name in names}, "CATALOG_COVERAGE")


def shacl(data, path):
    try:
        from rdflib import Graph, URIRef
        from pyshacl import validate
        shapes = Graph().parse(data=path.read_bytes(), format="turtle")
        require(any(shapes.subjects(predicate=None, object=URIRef("http://www.w3.org/ns/shacl#NodeShape"))),
                "SHACL_EMPTY")
        graph = Graph().parse(data=data, format="xml")
        conforms, _, _ = validate(graph, shacl_graph=shapes, do_owl_imports=False)
    except Exception:
        raise ValueError("LOCAL_SHACL_REQUIRED") from None
    require(conforms, "SHACL_FAILED")


def check(base, pins, draft, removed, shapes=None, timeout=15, *, outside=None):
    outside = outside or {}
    require(pins.keys().isdisjoint(outside), "TABLES")
    files = pins | outside
    url = origin(base, "base", "")
    require(re.fullmatch(r"(/[A-Za-z0-9_-]+)+", url.path), "BASE_PATH")
    require(files and len({*files, draft, removed}) == len(files) + 2, "TABLES")
    for name in (*files, draft, removed):
        require(len(name) <= 80 and re.fullmatch("[a-z0-9]+(-[a-z0-9]+)*", name)
                and name not in ("catalogo", "ente", "ufficio"), "TABLE_NAME")
    for pin in files.values():
        digest(pin)

    @contextmanager
    def get(path, status, headers=None):
        connection = HTTPSConnection(url.netloc, timeout=timeout)
        try:
            connection.request("GET", url.path + "/" + path, headers=headers or {})
            with connection.getresponse() as response:
                require(response.status == status, "EXPECTED_HTTP_" + str(status))
                yield response
        finally:
            connection.close()

    with get("catalogo.rdf", 200) as response:
        data = response.read()
    catalogue(data, base, pins, draft, removed, outside)
    if shapes is not None:
        shacl(data, shapes)
    for name, pin in files.items():
        path = name + "/dati.csv"
        with get(path, 200) as response:
            tag = response.getheader("ETag")
            require(tag in (f'"{pin}"', f'"{pin[7:]}"'), "ETAG")
            hasher = hashlib.sha256()
            size = 0
            first = b""
            while chunk := response.read(65536):
                first = first or chunk[:1]
                size += len(chunk)
                hasher.update(chunk)
            require(size and "sha256:" + hasher.hexdigest() == pin, "FILE_HASH")
        with get(path, 206, {"Range": "bytes=0-0"}) as response:
            require(response.getheader("ETag") == tag
                    and response.getheader("Content-Range") == f"bytes 0-0/{size}"
                    and response.read(2) == first, "FILE_RANGE")
    for name, status in ((draft, 404), (removed, 410)):
        with get(name + "/dati.csv", status):
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--file", action="append", default=[], metavar="NAME=sha256:HEX")
    parser.add_argument("--outside-catalog", action="append", default=[], metavar="NAME=sha256:HEX")
    parser.add_argument("--draft", required=True)
    parser.add_argument("--removed", required=True)
    parser.add_argument("--shacl", type=Path, help="Local DCAT-AP Turtle shapes")
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()
    try:
        pins = dict(pair.split("=", 1) for pair in args.file)
        outside = dict(pair.split("=", 1) for pair in args.outside_catalog)
        require(len(pins) == len(args.file) and len(outside) == len(args.outside_catalog)
                and args.timeout > 0, "ARGUMENTS")
        check(args.base, pins, args.draft, args.removed, args.shacl, args.timeout, outside=outside)
    except (OSError, ValueError, HTTPException, OverflowError) as exc:
        reason = str(exc)
        raise SystemExit("HELD / " + (reason if re.fullmatch("[A-Za-z_0-9]+", reason)
                                     else "PUBLIC_CHECK")) from None
    print("PUBLIC OK / " + ("SHACL OK" if args.shacl else "SHACL NOT REQUESTED"))


if __name__ == "__main__":
    main()

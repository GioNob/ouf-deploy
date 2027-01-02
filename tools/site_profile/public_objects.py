"""D-245 §2. Verify a FILE preview and the anonymous edition without operational reads."""
import re

from tools.privileged_executor.gateway_policy import OBJECT, SLUG
from tools.row_model_profiles import digest, fields, require
from .authorization_step import http_result
from .generate import _json


def base_url(dataset):
    base, _, slug = dataset.rpartition("/")
    require(re.fullmatch(r"https://[a-zA-Z0-9.-]+/opendata", base) and re.fullmatch(SLUG, slug),
            "Origine o nome pubblico non valido")
    return base+"/"


def address(base, url):
    require(isinstance(url, str) and len(url) <= 2048 and url.startswith(base)
            and re.fullmatch(OBJECT, url[len(base):]), "Indirizzo pubblico non canonico")


def distribution(dataset, header, rows):
    base = base_url(dataset)
    require(isinstance(header, list) and header[:2] == ["id","object_url"]
            and all(isinstance(s, str) and s for s in header) and len(set(header)) == len(header),
            "Intestazione pubblica discordante")
    seen = set()
    slug = None
    for row in rows:
        require(len(row) == len(header) and all(isinstance(v, str) for v in row), "Celle pubbliche discordanti")
        key, url = row[:2]
        address(base, url)
        current, _, suffix = url[len(base):].partition("/oggetti/")
        require(key == suffix and key not in seen and slug in (None, current), "Identità pubblica discordante")
        seen.add(key)
        slug = current


def preview(dataset, page):
    fields(page, "contract draftHash header items partial nextCursor")
    require(page["contract"] == "ouf.open-data.v1" and page["partial"] is False
            and page["nextCursor"] is None and isinstance(page["items"], list) and len(page["items"]) <= 50,
            "Serve la pagina FILE completa")
    digest(page["draftHash"])
    rows = []
    for item in page["items"]:
        fields(item, "id values signals valueHash")
        digest(item["valueHash"])
        require(isinstance(item["values"], list) and isinstance(item["signals"], list), "Anteprima non valida")
        rows.append([item["id"], *item["values"]])
    distribution(dataset, page["header"], rows)
    return [page["header"], *rows]


def document(raw, dataset, header, row):
    require(len(raw) <= 3 << 20, "Oggetto pubblico oltre il limite")
    doc = _json(raw, "oggetto")
    fields(doc, "id url dataset fields links")
    require([doc["id"], doc["url"]] == row[:2] and doc["dataset"] == dataset and isinstance(doc["links"], list)
            and doc["fields"] == [dict(header=k, value=v) for k,v in zip(header[2:], row[2:])],
            "Oggetto diverso dal CSV pubblico")
    previous = None
    for link in doc["links"]:
        fields(link, "relation url")
        address(base_url(dataset), link["url"])
        pair = link["relation"], link["url"]
        require(isinstance(pair[0], str) and len(pair[0]) <= 256
                and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]*:[^\s\x00-\x1f\x7f-\x9f]+", pair[0])
                and (previous is None or previous < pair), "Collegamenti pubblici non validi")
        previous = pair


def check(client, dataset, header, row, *, withdrawn=False):
    distribution(dataset, header, [row])
    signature = []
    for method in ("GET", "HEAD"):
        client.http.cookies.clear()
        try:
            response = client.send(row[1], method, expected=(404,) if withdrawn else ())
        except ValueError as exc:
            if str(exc) != "TLS":
                raise
            raise TimeoutError from None
        h = response.headers
        http_result(response.status_code, h.get("Retry-After"))
        require(not any(k in h for k in ("ETag","Last-Modified","Content-Range","Set-Cookie","Location")),
                "Metadati inattesi per un oggetto pubblico")
        signature.append(tuple(h.get(k) for k in ("Content-Type","Content-Length","Content-Encoding",
                                                   "Cache-Control","Vary","WWW-Authenticate")))
        require(response.status_code == (404 if withdrawn else 200) and h.get("Cache-Control") == "no-store"
                and h.get("Access-Control-Allow-Origin") == "*" and h.get("X-Content-Type-Options") == "nosniff",
                "Stato o intestazioni dell'oggetto discordanti")
        if not withdrawn:
            require(h.get("Content-Type","").lower() == "application/json; charset=utf-8", "Formato oggetto")
        if method == "HEAD":
            require(not response.content, "HEAD con corpo")
        elif withdrawn:
            require(response.content == b"Pagina o file non trovato.", "Ritiro non uniforme")
        else:
            document(response.content, dataset, header, row)
    return signature


def sample_row(rows, column, value):
    require(column in rows[0], "Colonna campione assente")
    index = rows[0].index(column)
    found = [row for row in rows[1:] if row[index] == value]
    require(len(found) == 1, "Riga campione assente o ambigua")
    return found[0]


def changed(before, after, column, old, new):
    row = sample_row(after, column, new)
    require(old != new and row[:2] == sample_row(before, column, old)[:2], "Identità cambiata dopo REPLACE")
    return row

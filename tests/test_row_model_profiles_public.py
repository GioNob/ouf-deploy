"""Anonymous reader against a loopback-only synthetic HTTP origin."""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
import time
from contextlib import redirect_stdout
from io import StringIO
import unittest
from unittest.mock import patch

from tools.row_model_profiles import public
from tools.row_model_profiles.vectors import raw


ORIGIN = "https://catalog.invalid"
BASE = ORIGIN + "/public"
FILES = {"one": b"id\n1\n", "two": b"id\n2\n"}
PINS = {name: raw(data) for name, data in FILES.items()}


def catalog():
    rows = ""
    datasets = ""
    for name in (*FILES, "gone"):
        page = BASE + "/" + name
        rows += f'<dcat:dataset rdf:resource="{page}#dataset"/>'
        dist = "" if name == "gone" else f"""
          <dcat:distribution><dcat:Distribution rdf:about="{page}#csv">
            <dct:format rdf:resource="urn:csv"/><dct:license rdf:resource="urn:license"/>
            <dcat:accessURL rdf:resource="{page}"/>
            <dcat:downloadURL rdf:resource="{page}/dati.csv"/>
          </dcat:Distribution></dcat:distribution>"""
        datasets += f"""
        <dcat:Dataset rdf:about="{page}#dataset">
          <dct:title>{name}</dct:title><dct:description>Test</dct:description>
          <dct:identifier>{name}</dct:identifier><dct:modified>2026-01-01</dct:modified>
          <dct:rightsHolder rdf:resource="urn:publisher"/>
          <dct:accrualPeriodicity rdf:resource="urn:daily"/><dcat:theme rdf:resource="urn:test"/>
          <dcat:landingPage rdf:resource="{page}"/>{dist}
        </dcat:Dataset>"""
    return f"""<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
        xmlns:dcat="http://www.w3.org/ns/dcat#" xmlns:dct="http://purl.org/dc/terms/"
        xmlns:foaf="http://xmlns.com/foaf/0.1/">
      <dcat:Catalog rdf:about="{BASE}/">
        <dct:title>Test</dct:title><dct:description>Test</dct:description>
        <dct:modified>2026-01-01</dct:modified><dct:publisher rdf:resource="urn:publisher"/>
        <foaf:homepage rdf:resource="{BASE}/"/>{rows}
      </dcat:Catalog>
      <foaf:Agent rdf:about="urn:publisher">
        <foaf:name>Test</foaf:name><dct:identifier>test_a</dct:identifier>
      </foaf:Agent>{datasets}
    </rdf:RDF>""".encode()


class MockPublic(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        fault = self.server.fault
        name = self.path.split("/")[2]
        status, data, headers = 200, b"", {}
        if self.headers.get("Authorization") or self.headers.get("Cookie"):
            status = 403
        elif self.path == "/public/catalogo.rdf":
            data = catalog()
            if fault == "syntax":
                data = b"<html>"
            if fault == "ipa":
                data = data.replace(b"test_a", b"")
            if fault == "entity":
                data = b'<!DOCTYPE x [<!ENTITY a "Test">]>' + data.replace(b"<dct:title>Test", b"<dct:title>&a;")
            if fault == "deep":
                data = data.replace(b"</rdf:RDF>", b"<rdf:Description><dct:relation>" * 3000
                                    + b"</dct:relation></rdf:Description>" * 3000 + b"</rdf:RDF>")
            if fault == "encoding":
                data = b'<?xml version="1.0" encoding="none"?>' + data
            if fault == "link":
                data = data.replace(b"two/dati.csv", b"bad/dati.csv")
        elif self.path == "/public/draft/dati.csv":
            status = 200 if fault == "draft" else 404
        elif self.path == "/public/gone/dati.csv":
            status = 404 if fault == "gone" else 410
        elif name in (*FILES, "extra") and self.path == f"/public/{name}/dati.csv":
            data = FILES.get(name, b"id\n3\n")
            headers["ETag"] = '"' + raw(data) + '"'
            if name == "two" and fault == "etag":
                headers["ETag"] = '"bad"'
            if self.headers.get("Range") == "bytes=0-0":
                status = 200 if fault == "range" else 206
                headers["Content-Range"] = "bytes 0-0/" + str(len(data) + (fault == "size"))
                data = b"x" if fault == "byte" else data[:1]
            elif name == "two" and fault == "hash":
                data += b"x"
        else:
            status = 400
        if name == "one" and fault == "slow":
            # Never silent for long, never finished.
            self.wfile.write(b"HTTP/1.1 200 OK\r\nETag: " + headers["ETag"].encode() + b"\r\n\r\n")
            try:
                for _ in range(200):
                    self.wfile.write(b"x")
                    time.sleep(.05)
            except OSError:
                pass
            return
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Public(unittest.TestCase):
    def test_public_and_faults(self):
        with HTTPServer(("localhost", 0), MockPublic) as server:
            thread = Thread(target=server.serve_forever, args=(.02,))
            thread.start()
            try:
                def connection(host, timeout):
                    self.assertEqual(host, "catalog.invalid")
                    return HTTPConnection(*server.server_address, timeout=timeout)

                with patch.object(public, "HTTPSConnection", connection):
                    def run(pins=PINS):
                        public.check(BASE, pins, "draft", "gone")
                    server.fault = None
                    run()
                    args = ["check", "--base", BASE, "--draft", "draft", "--removed", "gone"]
                    for name, pin in PINS.items():
                        args.extend(["--file", f"{name}={pin}"])
                    args.extend(["--outside-catalog", "extra=" + raw(b"id\n3\n")])
                    with patch("sys.argv", args), redirect_stdout(StringIO()) as output:
                        public.main()
                    self.assertIn("PUBLIC OK", output.getvalue())
                    with patch("sys.argv", args + ["--shacl", "missing.ttl"]), self.assertRaisesRegex(
                            SystemExit, "LOCAL_SHACL_REQUIRED"):
                        public.main()
                    with self.assertRaises(ValueError):
                        run({"one": PINS["one"]})
                    for fault in ("hash", "etag", "range", "size", "byte", "draft", "gone",
                                  "syntax", "ipa", "link", "entity", "deep", "encoding"):
                        with self.subTest(fault=fault), self.assertRaises(ValueError):
                            server.fault = fault
                            run()
                    server.fault = None
                    with self.assertRaisesRegex(ValueError, "CATALOG_SIZE"):
                        public.check(BASE, PINS, "draft", "gone", catalog_bytes=1000)
                    server.fault = "slow"
                    start = time.monotonic()
                    with self.assertRaisesRegex(ValueError, "TIME_LIMIT"):
                        public.check(BASE, PINS, "draft", "gone", seconds=1)
                    self.assertLess(time.monotonic() - start, 8)
            finally:
                server.shutdown()
                thread.join()

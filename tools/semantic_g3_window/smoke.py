"""Bounded read-only application checks from the v5 window specification."""
import base64
import re
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
from uuid import uuid4

from tools.semantic_lease_kernel_migration import boot_dispatcher as B

from .driver import atomic, require


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Application:
    def __init__(self, window, profile, semantic, objects):
        self.window = window
        self.origin = urlsplit(profile["origin"])
        require(self.origin.scheme == "https" and self.origin.hostname and self.origin.username is None
                and self.origin.password is None and self.origin.path in ("", "/")
                and not self.origin.query and not self.origin.fragment, "SMOKE_HTTPS_ORIGIN")
        self.token = B.private(profile["credentialFile"]).decode("ascii").strip()
        require(re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", self.token),
                "SMOKE_HUMAN_SESSION")
        segment = self.token.split(".")[1]
        claims = B.document(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
        require(claims.get("iss") == profile["issuer"] and claims.get("sub") == profile["subject"]
                and claims.get("tenant_id") == profile["tenant"]
                and claims.get("ouf_actor_type") == "HUMAN" and claims["exp"] > time.time()
                and "mcp.connect" in claims["scope"].split(), "SMOKE_HUMAN_SESSION")
        self.expiry = claims["exp"]
        matches = [row for row in semantic["calls"] if row["tool"] == "semantic.get"]
        require(len(matches) == 1, "SMOKE_SEMANTIC_REFERENCE")
        self.semantic = matches[0]
        rows = objects["theaters"]
        types = {row["canonicalType"] for row in rows}
        self.ids = {row["urbanObjectId"] for row in rows}
        require(len(types) == 1 and 0 < len(self.ids) == len(rows) <= 20, "SMOKE_OBJECT_REFERENCE")
        self.object_type = next(iter(types))

    def pause(self):
        require(self.window.remaining() > 31, "SMOKE_WINDOW_TOO_SHORT")
        time.sleep(31)
        self.window.remaining()

    def call(self, opener, output, label, name, arguments):
        self.window.remaining()
        version, key = "2026-07-28", str(uuid4())
        params = {"name": name, "arguments": arguments, "_meta": {
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "ouf-g3-smoke", "version": "1"},
        }}
        payload = {"jsonrpc": "2.0", "id": key, "method": "tools/call", "params": params}
        atomic(output / (label + ".request.json"), payload)
        headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream", "Mcp-Protocol-Version": version,
                   "Mcp-Method": "tools/call", "Mcp-Name": name, "Idempotency-Key": key}
        request = Request(self.origin.geturl().rstrip("/") + "/mcp", B.canonical(payload), headers, method="POST")
        timeout = min(30.0, self.window.remaining(), self.expiry - time.time())
        require(timeout > 0, "SMOKE_HUMAN_SESSION_EXPIRED")
        try:
            try:
                reply = opener.open(request, timeout=timeout)
            except HTTPError as error:
                reply = error
            with reply:
                code, mime = reply.code, reply.headers.get("Content-Type", "")
                body = reply.read(8_000_001)
        except (URLError, TimeoutError, OSError):
            require(False, "SMOKE_TRANSPORT_OR_DEADLINE")
        require(self.token.encode() not in mime.encode() and self.token.encode() not in body,
                "SMOKE_CREDENTIAL_REFLECTION")
        atomic(output / (label + ".http.json"), {"status": code, "contentType": mime})
        require(len(body) <= 8_000_000, "SMOKE_RESPONSE_BOUND")
        B.write_once(output / (label + ".body"), body)
        self.window.remaining()
        require(code == 200, "SMOKE_HTTP_DENIED")
        if mime.startswith("text/event-stream"):
            events = [line[6:] for line in body.decode().splitlines() if line.startswith("data: ")]
            require(len(events) == 1, "SMOKE_MCP_EVENT")
            body = events[0].encode()
        response = B.document(body)
        require(response.get("jsonrpc") == "2.0" and response.get("id") == key
                and "error" not in response, "SMOKE_MCP_REPLY")
        result = response["result"]
        require(result.get("isError", False) is False, "SMOKE_MCP_TOOL_DENIED")
        if "structuredContent" in result:
            return result["structuredContent"]
        texts = [row["text"] for row in result["content"] if row["type"] == "text"]
        require(len(texts) == 1, "SMOKE_MCP_CONTENT")
        return B.document(texts[0].encode())

    def observe(self, output):
        require(self.window.remaining() > 62, "SMOKE_WINDOW_TOO_SHORT")
        opener = build_opener(HTTPSHandler(context=ssl.create_default_context()), NoRedirect())
        health = self.call(opener, output, "status", "ouf.system.status", {})
        require(health["module"] == "MCP" and health["status"] == "HEALTHY"
                and health["actionRequired"] is False and health["partial"] is False, "SMOKE_MCP_HEALTH")
        self.pause()
        found = self.call(opener, output, "semantic", self.semantic["tool"], self.semantic["arguments"])
        want = self.semantic["result"]
        fields = ("semantic_id", "revision_id", "publication_set_id", "content_hash", "status")
        rdf, expected_rdf = found["rdf_snapshot"], want["rdf_snapshot"]
        require(all(found[field] == want[field] for field in fields) and found["status"] == "ACTIVE"
                and rdf["partial"] is False and rdf["statement_count"] == expected_rdf["statement_count"]
                and len(rdf["statements"]) == rdf["statement_count"], "SMOKE_SEMANTIC_RESULT")
        self.pause()
        page = self.call(opener, output, "objects", "urban.object.search",
                         {"type": self.object_type, "pageSize": 20})
        require(page["partial"] is False and page["nextCursor"] is None, "SMOKE_OBJECT_PAGE")
        rows = [value for value in page.values() if isinstance(value, list) and value
                and all(isinstance(row, dict) and "urbanObjectId" in row for row in value)]
        require(len(rows) == 1 and len(rows[0]) == len(self.ids)
                and {row["urbanObjectId"] for row in rows[0]} == self.ids
                and all(row["canonicalType"] == self.object_type for row in rows[0]), "SMOKE_OBJECT_IDS")
        self.window.remaining()
        return {"mcp": "HEALTHY", "semanticRevision": found["revision_id"], "objectCount": len(self.ids)}


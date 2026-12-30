"""The declared routes, read once. Every request of the checks comes from here."""
import json
import re

from . import samples

HUMAN = re.compile(r"""~=\s*["']HUMAN["']""")
READS = ("GET", "HEAD")
VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE")


class Route:
    def __init__(self, key, body, site):
        from tools.privileged_executor.gateway_policy import REFUSAL, terminal_refusal
        self.id = key
        self.refusal = key == REFUSAL and terminal_refusal(body)
        self.methods = [] if self.refusal else body["methods"]
        self.uris = body.get("uris") or [body["uri"]]
        labels = body.get("labels", {})
        plugins = body.get("plugins", {})
        identity = plugins.get("openid-connect")
        self.nodes = body.get("upstream", {}).get("nodes", [])
        self.caller = labels.get("ouf-caller")
        self.service = self.caller not in (None, "human") or "ouf-mcp-workload" in labels
        self.capability = labels.get("ouf-capability")
        self.scopes = identity.get("required_scopes", []) if identity else None
        self.host = body.get("host")
        access = site["access"]
        self.private = self.host in (access["privateHost"], access["exchangeHost"])
        exposure = labels.get("ouf-exposure")
        if exposure not in ("internal", "public") or self.private and exposure == "public":
            raise ValueError("Gateway exposure")
        self.internal = exposure == "internal"
        code = "\n".join(f for p in plugins.values() if isinstance(p, dict) for f in p.get("functions", []))
        self.human = bool(identity and not self.internal and HUMAN.search(code))
        self.pattern = next((v[2] for v in body.get("vars", []) if v[:2] == ["uri", "~~"]), None)
        self.schema = plugins.get("request-validation", {}).get("body_schema")
        self.identified = bool(self.pattern or self.uris[0].endswith("*"))

    def path(self):
        """A well-formed address. Random identifiers cannot name an existing object."""
        if self.refusal:
            return self.uris[0][:-1] + str(samples.uuid4()) + "/oggetti/"
        if self.pattern:
            return samples.example(self.pattern)
        uri = self.uris[0]
        return uri[:-1]+str(samples.uuid4()) if uri.endswith("*") else uri

    def addresses(self):
        """The random address first, then the plain prefix that a page can answer."""
        return [p for p in dict.fromkeys([self.path(), *(u.rstrip("*") for u in self.uris if not self.pattern)]) if p]

    def covers(self, path):
        return any(path.startswith(u[:-1]) if u.endswith("*") else path == u for u in self.uris)

    def message(self, method):
        """Headers and body. None when no valid body can be built from the declared schema."""
        if method in READS:
            return {}, None
        value = samples.instance(self.schema) if self.schema else {}
        return None if value is None else ({"Content-Type": "application/json"}, json.dumps(value).encode())

    @property
    def harmless(self):
        """No effect even when accepted: a read, or a command on an object that does not exist."""
        return bool(set(self.methods) & set(READS)) or self.identified


def declared(bundle, site):
    return [Route(r["id"], r["body"], site) for r in sorted(bundle["resources"], key=lambda r: r["id"])
            if r["kind"] == "routes" and r["body"].get("status", 1) == 1]

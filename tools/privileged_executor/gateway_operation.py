"""Reviewed release and return. The shared entrypoint holds the host lock throughout."""
import copy
import errno
import socket
import json
import re
import secrets

from gateway_admin import AdminRequestError, check_upstreams, connect
from gateway_bundle import package
from gateway_policy import KINDS, MAX_CHANGE_PATHS, Stage, AVVIO, PUBLIC, INTERNAL, EXCHANGE, route_inventory, public_routes, version_routes_valid, object_routes_valid, reference_routes_valid
from module_release.contract import diagnostic
from module_release.messages import CATALOG, GATEWAY_CODES, ROUTE_DENIALS
from mandate import Held, canonical, digest, intent, need
from store import Journal, read, save

try:
    import first_features  # isolated A2 library
except ModuleNotFoundError:
    from tools.site_profile import first_features  # repository

ROUTES, TABLE_SELECTORS = route_inventory(first_features)


# Encrypted field used by the published bundle. Source: schema.encrypt_fields in
# https://github.com/apache/apisix/blob/3.18.0/apisix/plugins/openid-connect.lua
ENCRYPTED_PATHS = {("plugins", "openid-connect", "client_secret")}


def field_differences(live, desired, *, exact=False):
    """Report JSON paths only. Never render a value from either body."""
    differences = []

    def report(path, reason):
        name = ""
        for key in path:
            if isinstance(key, int):
                name += f"[{key}]"
            elif key and key.isascii() and all(c.isalnum() or c in "_-" for c in key):
                name += ("." if name else "") + key
            else:
                name += "[" + json.dumps(key) + "]"
        differences.append(f"{name or '$'}: {reason}")

    def compare(actual, expected, path, strict_keys):
        if not exact and path in ENCRYPTED_PATHS and isinstance(expected, str) and expected:
            if not isinstance(actual, str) or not actual:
                report(path, "changed")
        elif type(actual) is not type(expected):
            report(path, "missing" if actual is None and not path else "changed")
        elif isinstance(expected, dict):
            for key in sorted(expected):
                if key in actual:
                    compare(actual[key], expected[key], (*path, key), strict_keys)
                else:
                    report((*path, key), "missing")
            if strict_keys and actual.keys() - expected.keys():
                # An unrequested map key can itself contain response data.
                report(path, "unexpected field")
        elif isinstance(expected, list):
            for index in range(max(len(actual), len(expected))):
                child = (*path, index)
                if index >= len(actual):
                    report(child, "missing")
                elif index >= len(expected):
                    report(child, "unexpected")
                else:
                    compare(actual[index], expected[index], child, True)
        elif canonical(actual) != canonical(expected):
            report(path, "changed")

    compare(live, desired, (), exact)
    return differences


def conforms(live, desired, *, exact=False):
    return not field_differences(live, desired, exact=exact)


def route_selectors(body):
    def strings(field):
        values = body.get(field)
        return {value for value in values if isinstance(value, str)} if isinstance(values, list) else set()

    uris, methods, hosts = strings("uris"), strings("methods"), strings("hosts")
    for field, values in (("uri", uris), ("host", hosts)):
        value = body.get(field)
        if isinstance(value, str):
            values.add(value)
    return uris, methods, hosts


def selectors_overlap(left, right):
    uris, methods, hosts = left
    other_uris, other_methods, other_hosts = right
    return bool(uris & other_uris and (not methods or not other_methods or methods & other_methods)
                and (not hosts or not other_hosts or hosts & other_hosts))


def effective_selector(body):
    # Priority and status affect route precedence/activation, not which requests match.
    addresses = set(body.get("remote_addrs") or [])
    if body.get("remote_addr"):
        addresses.add(body["remote_addr"])
    uris, methods, hosts = route_selectors(body)
    return (uris, methods, {host.lower() for host in hosts}, addresses,
            canonical(body.get("vars") or []), body.get("filter_func") or "")


def check_retirement(entry, before, desired, governed):
    successor = entry["supersededBy"]
    if successor is None:
        match = entry["match"]
        # Null in the declaration requires absence, even a live null is different.
        expected = {key: value for key, value in match.items() if value is not None}
        actual = {key: before[key] for key in match if key in before}
        # A singular remote_addr is an additional selector outside the closed match.
        code = "GATEWAY_RETIRE_MISMATCH"
        if canonical(actual) == canonical(expected) and "remote_addr" not in before:
            selector = effective_selector(before)
            if all(selector != effective_selector(body) for body in governed):
                return
            code = "GATEWAY_RETIRE_SUPERSEDED"
        context = "retirement=" + entry["id"]
    else:
        if (selectors_overlap(route_selectors(before), route_selectors(desired[successor]))
                and "vars" in before and canonical(before["vars"]) == canonical(entry["vars"])):
            return
        code = "GATEWAY_RETIRE_MISMATCH"
        context = f"retirement={entry['id']}~{successor}"
    error = Held(code)
    error.public_context = context
    raise error


def chatbot_routes(projection, values, state, uninstalled=()):
    need(state in Stage.__members__, "GATEWAY_STAGE")
    stage = Stage[state]
    need(version_routes_valid(projection["resources"], values[INTERNAL], first_features.enabled("csvVersion")),
         "GATEWAY_CSV_VERSION")
    need(object_routes_valid(projection["resources"], values[PUBLIC], first_features.enabled("csvPublicLinks")),
         "GATEWAY_OPENING_INCOMPLETE")
    need(reference_routes_valid(projection["resources"], values[INTERNAL], values.get("iam.thsClientId"),
                                first_features.enabled("references")), "GATEWAY_OPENING_INCOMPLETE")
    domains = [values[key].lower() for key in (PUBLIC, INTERNAL, EXCHANGE)]
    need(len(set(domains)) == 3, "GATEWAY_DOMAIN_COLLISION")
    active = set()
    for item in projection["resources"]:
        if item["kind"] != "routes":
            continue
        body = item["body"]
        route = ROUTES.get(item["id"])
        code = "GATEWAY_UNKNOWN_ROUTE"
        need(route and not {"service_id", "upstream_id"}.intersection(body)
             and "hosts" not in body and ("host" in body) == bool(route.host)
             and body.get("host") == values.get(route.host)
             and body.get("methods", []) == route.methods.split()
             and ("uri" in body) != ("uris" in body)
             and body.get("uris", [body.get("uri")]) == list(route.paths)
             and type(body.get("status", 1)) is int and body.get("status", 1) in (0, 1), code)
        if item["id"] == "public-open-data":
            need(body.get("labels", {}).get("ouf-exposure") == "public", code)
        if item["id"] in TABLE_SELECTORS:
            need(body.get("labels", {}).get("ouf-exposure") == "internal"
                 and body.get("vars") == [["uri", "~~", TABLE_SELECTORS[item["id"]]]], code)
        if route.service:
            upstream = body.get("upstream")
            need(isinstance(upstream, dict), code)
            nodes = upstream.get("nodes")
            need(isinstance(nodes, list) and len(nodes) == 1 and isinstance(nodes[0], dict)
                 and nodes[0].get("host") == values["services.bindings." + route.service]
                 and nodes[0].get("port") == values["services.ports." + route.service], "GATEWAY_UPSTREAM_MISMATCH")
            if route.service in ("ouf-mcp-server", "mcp-operational-aggregate"):
                need(nodes[0]["port"] == 8080 and upstream.get("scheme") == "https"
                     and upstream.get("pass_host") == "rewrite" and upstream.get("upstream_host") == nodes[0]["host"],
                     "GATEWAY_UPSTREAM_MISMATCH")
        else:
            need("upstream" not in body, code)
        # Explicit status also makes read-back catch a disabled APISIX default.
        enabled = route.minimum is not None and stage >= route.minimum
        if route.service == "ouf-source-api-adapter" and nodes[0]["host"] == "non-configurato.invalid":
            enabled = False
        if stage == AVVIO and route.service in uninstalled:
            enabled = False
        body["status"] = int(enabled and body.get("status", 1))
        if body["status"]:
            active.add(item["id"])
    need({"authorization-ths-login", "authorization-ths-page", "authorization-ths-api",
          "trusted-human-authorization-get", "trusted-human-authorization-post",
          "trusted-human-authorization-put", "trusted-human-authorization-delete",
          "mcp-authorization-policy-bundle-read"} <= active, "GATEWAY_BOOTSTRAP_INCOMPLETE")
    if stage != AVVIO:
        if first_features.enabled("openData"):
            need("public-open-data" in active, "GATEWAY_OPENING_INCOMPLETE")
        need({"public-mcp-endpoint", "public-mcp-oauth-protected-resource", "mcp-permissions-propose",
              "mcp-semantic-discovery-request", "trusted-human-onboarding-review"} <= active,
             "GATEWAY_OPENING_INCOMPLETE")


def uninstalled_services(root):
    # Only the initial generation may lack these peers. Never infer installation
    # from DNS failure or downgrade an active route during an outage.
    missing = set()
    if not (root / "module-semantic.installed").is_file():
        missing.add("ouf-semantic-registry")
    if not (root / "module-udp.installed").is_file():
        missing.update(("ouf-udp-object-resolution", "udp-acquisition-reader"))
    if not (root / "module-ingestion.installed").is_file():
        missing.update(("ouf-ingestion-runtime", "ingestion-acquisition-reader"))
    return missing


WINDOW_DRIFT = "GATEWAY_WINDOW_DRIFT_SEPARATE_REVIEW_REQUIRED"


def durable(identity):
    """What a journal may keep of the Gateway: the container, never its current process.

    A power cut or an ordinary restart changes start time, PID and namespace, not the
    installation. Its content is compared in full against the journal at every step."""
    return dict(cid=identity["cid"])


def same_gateway(saved, identity):
    # Older journals also hold the process that was running at the time.
    return isinstance(saved, dict) and saved.get("cid") == identity["cid"]


def inventory(admin):
    return {kind: admin.list_resources(kind) for kind in KINDS}


def body_of(raw):
    if raw is not None:
        return {k: v for k, v in raw.items() if k not in ("id", "create_time", "update_time")}


def bodies(live):
    # Same representation as Admin.get. The raw LIST digest also binds timestamps.
    return {(kind, ident): body_of(body)
            for kind, entries in live.items() for ident, body in entries.items()}


def window_matches(kind, live, expected):
    # APISIX may materialize these two route defaults. Never accept extra
    # selectors, plugins or opaque values on the strength of a subset match.
    if kind == "routes" and isinstance(live, dict) and isinstance(expected, dict):
        expected = {**{k: v for k, v in (("priority", 0), ("status", 1)) if k in live}, **expected}
    return canonical(live) == canonical(expected)


def private_projection(resources):
    for row in resources:
        if row["kind"] == "routes":
            need(row["id"] in ROUTES and (ROUTES[row["id"]].minimum == AVVIO
                 or row["body"].get("status") == 0), "GATEWAY_WINDOW_OPENING")
    return digest(resources)


def window_snapshot(cfg, root, files):
    from pathlib import Path
    from store import bound

    def bundle(name):
        path = Path(cfg["d213"]["path"]).with_name(name)
        return json.loads(bound(dict(path=str(path), sha256=files[name])).read_bytes())

    previous = bundle("gateway-return.json")
    projected = bundle("gateway.json")
    profile = cfg["gateway"]
    chatbot_routes(projected, profile["values"], "AVVIO", uninstalled_services(root))
    allowed = {(r["kind"], r["id"]): r["body"] for r in previous["resources"]}
    scope = {(r["kind"], r["id"]) for r in projected["resources"] + projected.get("retired", [])}
    head = read(root / "gateway-head") if (root / "gateway-head").exists() else None
    need(not head or head["status"] == "APPLIED", WINDOW_DRIFT)
    with connect(profile) as (admin, identity):
        live = inventory(admin)
    for key, body in bodies(live).items():
        need(key in scope and key in allowed and window_matches(key[0], body, allowed[key]), "GATEWAY_WINDOW_FOREIGN_RESOURCE")
    return dict(profile=digest(profile), generation=durable(identity), parent=head, before=digest(live),
                predecessor=files["gateway-return.json"], projection=files["gateway.json"],
                avvio=private_projection(projected["resources"]), retired=digest(projected.get("retired", [])))


def private_gateway(root, cfg, head):
    need(head and head["status"] == "APPLIED", "GATEWAY_AVVIO_REQUIRED")
    parent = read(root / head["run"] / "gateway.snapshot")
    need(parent.get("projectionSha256") == cfg["d213Gateway"]["sha256"] and parent.get("stage") == "AVVIO" and "opening" not in parent
         and GatewayRelease.return_stamp(parent) == head["digest"]
         and read(root / head["run"] / "gateway.apply.result") == head, "GATEWAY_AVVIO_REQUIRED")
    return parent


def installed_semantic(root, cfg, head):
    from pathlib import Path
    from d213 import gateway_descendant, previous_steps, verify_retirement
    from module_release import install_operation as install, public_output
    window = read(root / "d213-active")
    need(window and (root / "module-semantic.installed").is_file(), "SEMANTIC_NOT_ACTIVE")
    parent = root / window["run"]
    proposal = read(parent / "plan")
    need(window["digest"] == digest(proposal) and read(parent / "approvals") == ["apply"],
         "PARENT_MANDATE_DRIFT")
    verify_retirement(parent, proposal)
    binding = read(parent / "gateway.binding")
    base = dict(cfg, modules={k:v for k,v in cfg["modules"].items() if k != "mcp"})
    need(digest(base) == binding["profile"], "PARENT_MANDATE_DRIFT")
    gateway_descendant(root, cfg, head, binding["head"])
    previous_steps(root, parent, "mcp", cfg)
    tip = read(root / "module-semantic.installed")
    run = root / tip["run"]
    plan = read(run / "plan")["plan"]
    profile = cfg["modules"]["semantic"]
    result = read(run / "apply.result")
    receipt = read(parent / "bootstrap.result")["bootstrapReceipts"]["semantic"]
    with public_output.scope(profile, key_path=cfg.get("fingerprintKeyFile")):
        public_output.use_plan(plan)
        need(plan["profileSha256"] == public_output.binding("profile", profile), "WORKER_PROOF_DRIFT")
        need(plan["module"] == "semantic" and plan["operation"] == "module-install"
             and plan["generation"]["destination"]["bootstrapReceiptSha256"] == digest(receipt)
             and result["readyHttp"] == 200 and result["imageId"] == profile["ci"]["imageId"],
             "WORKER_PROOF_DRIFT")
        from module_release.generation import confirm_available
        rt = install.engine(profile)
        def checked():
            live = rt.inspect(result["cid"])
            need(live["Id"] == result["cid"] and live["State"]["Running"], "WORKER_PROOF_DRIFT")
            if install.snapshot(live) != result["frameSha256"]:
                # The READY receipt describes the first process. A later one
                # needs both the platform witness and the original CREATE frame.
                stamp = digest(plan)
                journal = Path(profile["journal"]) / stamp
                need(tip["planSha256"] == result["planSha256"] == stamp
                     and result == read(journal / "receipt.json") and (journal / "gate-run.json").is_file(),
                     "WORKER_PROOF_DRIFT")
                original = read(journal / "gate-run.json")
                need(original["frameSha256"] == result["frameSha256"]
                     and install.restarted(journal, live, install.park_proof(live), original, rt, profile["container"]),
                     "WORKER_PROOF_DRIFT")
                defaults = rt.image_defaults(result["imageId"])
                request = install.approved_create(profile, journal, plan, defaults)
                install.verify_frame(profile, live, request, defaults, plan["preconditions"]["networks"], result["cid"])
            return live
        confirm_available(profile, rt, checked)
    return plan


def verified_catalogue(root, cfg, head):
    from queue_inventory import Queue
    private_gateway(root, cfg, head)
    need("mcp" in cfg["modules"], "MCP_WORKER_PROOF_PENDING")
    plan = installed_semantic(root, cfg, head)
    target = plan["generation"]["destination"]
    queue = Queue(dict(container=target["postgresCid"], database=target["database"],
                       role=target["role"], socket="/var/run/postgresql"), cfg["socket"], peer=True)
    mcp = copy.deepcopy(cfg["modules"]["mcp"])
    pin = cfg["d213Gateway"].get("catalogue")
    need(pin, "PARENT_MANDATE_DRIFT")
    entries = [e for e in mcp["install"]["env"] if e["name"] == "OUF_ANALYSIS_TABLE_CATALOG_HASH"]
    need(len(entries) == 1, "MCP_CATALOGUE_DRIFT")
    live = entries[0]["value"]
    entries[0]["value"] = pin["base"]
    need(digest(mcp) == pin["template"], "MCP_PROFILE_DRIFT")
    queue.catalogue(pin, live, target["databaseOid"])
    return plan, queue, pin


def opening_proof(root, cfg, head):
    from module_operation import installed_worker
    from semantic_database import active_frame
    plan, queue, pin = verified_catalogue(root, cfg, head)
    tip = read(root / "module-semantic.installed")
    pair = plan["generation"]
    frame = active_frame(queue, pair["destination"]["databaseOid"], quiescent=False)
    need(frame["digest"] == pin["frame"], "SEMANTIC_DISCOVERY_FRAME_DRIFT")
    mixed = any(b["target"] == "/live-catalog/live.properties"
                for b in cfg.get("modules", {}).get("semantic", {}).get("install", {}).get("binds", ()))
    return dict(semantic=tip, maintenance=installed_worker(root, cfg), profileSha256=digest(cfg),
                frame=frame, discoverySha256=queue.worker(pin, frame, **({"mixed": True} if mixed else {})))


def catalogue_pending(error):
    from module_release.generation import transient
    import subprocess
    return (transient(error) or isinstance(error, Held) and str(error) == "MCP_WORKER_PROOF_PENDING"
            or isinstance(error, subprocess.CalledProcessError) and error.returncode == 2
            and isinstance(error.cmd, list) and "psql" in error.cmd)


def unavailable(exc, window=False):
    return (window and isinstance(exc, InterruptedError) or isinstance(exc, (TimeoutError, ConnectionError))
            or isinstance(exc, socket.gaierror) and exc.errno == socket.EAI_AGAIN
            or isinstance(exc, OSError) and exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN)
            or isinstance(exc, AdminRequestError) and (exc.status in (408, 429) or 500 <= exc.status < 600)
            or isinstance(exc, Held) and str(exc) in ("MCP_WORKER_PROOF_PENDING", "GATEWAY_UPSTREAM_UNRESOLVED"))


class RowAttempt:
    """The first intent starts the journal. Its atomic receipt supersedes it
    and holds the latest attempt, including any outstanding reverse write.
    Only an open record admits two outcomes. A closed record pins one.
    """
    def __init__(self, directory, phase, snapshot, index, row, initial):
        self.claim = directory / f"gateway.{phase}.{index}.intent"
        self.receipt = self.claim.with_suffix(".receipt")
        self.key = dict(kind=row["kind"], id=row["id"], run=directory.name,
                        phase=phase, snapshot=snapshot, index=index)
        self.row = row
        self.old = "before" if phase == "apply" else "after"
        self.initial = initial
        self.record = self.current()

    @property
    def pending(self):
        return self.record is not None and "source" in self.record

    @property
    def source_side(self):
        return "before" if self.record["target"] == "after" else "after"

    def current(self):
        path = self.receipt if self.receipt.exists() else self.claim
        if not path.exists():
            return None
        record = read(path)
        need(isinstance(record, dict) and all(record.get(k) == v for k, v in self.key.items())
             and record.get("target") in ("before", "after") and record.get("attempt")
             and (("source" in record) != ("observed" in record))
             and re.fullmatch("[a-f0-9]{64}", str(record.get("source", record.get("observed")))), WINDOW_DRIFT)
        return record

    def resolve(self, body, stamp):
        record = self.record
        if record is None:
            side, expected = self.old, self.initial
        elif "observed" in record:
            side, expected = record["target"], record["observed"]
        elif stamp == record["source"]:
            side, expected = self.source_side, record["source"]
        else:
            side, expected = record["target"], None
        need((expected is None or expected == stamp)
             and window_matches(self.row["kind"], body, self.row[side]), WINDOW_DRIFT)
        return side

    def start(self, side, stamp):
        need(self.current() == self.record and not self.pending, WINDOW_DRIFT)
        source = self.record["target"] if self.record else self.old
        expected = self.record["observed"] if self.record else self.initial
        need(side != source and (expected is None or expected == stamp), WINDOW_DRIFT)
        record = dict(self.key, attempt=secrets.token_hex(16), target=side, source=stamp)
        if self.record:
            save(self.receipt, record, replace=True)
        else:
            save(self.claim, record)
        self.record = record

    def close(self, side, stamp):
        if self.pending:
            self.restore(side, stamp, self.record["attempt"])

    def restore(self, side, stamp, attempt):
        need(self.current() == self.record, WINDOW_DRIFT)
        self.record = dict(self.key, attempt=attempt, target=side, observed=stamp)
        save(self.receipt, self.record, replace=True)


def ingress_selection(rows, side, values, port):
    resources = [dict(kind="routes", id=r["id"], body=r[side]) for r in rows
                 if r["kind"] == "routes" and r[side] is not None]
    return public_routes(resources, values[PUBLIC], values[INTERNAL], port)


def publish_ingress(binding, routes, domain, *, allowed=None):
    """Update the standalone file under the same directory lock as certificate renewal."""
    import fcntl
    import os
    from pathlib import Path
    import stat
    import tempfile
    import yaml
    path = Path(binding["path"])
    need(path.is_absolute() and path.resolve() == path, "GATEWAY_INGRESS_PATH")
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o027, "GATEWAY_INGRESS_FILE")
        doc = yaml.safe_load(path.read_bytes())
        listener, = doc["ssls"]
        need(set(doc) == {"routes", "ssls"} and listener["id"] == "public"
             and listener["snis"] == [domain], "GATEWAY_INGRESS_LISTENER")
        if doc["routes"] == routes:
            return
        if allowed is not None:
            need(doc["routes"] in allowed, WINDOW_DRIFT)
        doc["routes"] = routes
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            tmp = Path(out.name)
            try:
                out.write((yaml.safe_dump(doc)+"#END\n").encode())
                out.flush()
                os.fchown(out.fileno(), info.st_uid, info.st_gid)
                os.fchmod(out.fileno(), stat.S_IMODE(info.st_mode))
                os.fsync(out.fileno())
                os.replace(tmp, path)
                os.fsync(directory)
            finally:
                tmp.unlink(missing_ok=True)
    finally:
        os.close(directory)


class GatewayRelease:
    def publisher(self, profile, req, token):
        return package(profile, req, token)

    def __init__(self, cfg, root, req):
        self.profile = cfg["gateway"]
        self.projection = cfg.get("d213Gateway")
        self.cfg = cfg
        self.semantic_profile = cfg.get("originalProfile", {})
        if "semantic" in cfg.get("modules", {}) and "d213Gateway" in cfg:
            self.semantic_profile = dict(containerName=cfg["modules"]["semantic"]["container"])
        self.req = req
        self.strict = bool(self.projection) or "windowRun" in req
        self.root = root
        self.path = Journal(root / req["run"]).path
        self.head = root / "gateway-head"
        self.error_location = None

    def diagnose(self, stage, row, paths, **metadata):
        path = self.path / ("gateway." + self.req["phase"] + ".diagnostics")
        entries = read(path) if path.exists() else []
        entries.append(dict(stage=stage, kind=row["kind"], id=row["id"], paths=paths, **metadata))
        save(path, entries, replace=True)

    def failure_context(self):
        """Name the first refused resource. Field paths and HTTP status only, never bodies."""
        path = self.path / ("gateway." + self.req["phase"] + ".diagnostics")
        if not path.exists():
            return ""
        first = read(path)[0]
        context = f"stage={first['stage']} resource={first['kind']}/{first['id']}"
        if "httpStatus" in first:
            context += f" http={first['httpStatus']}"
        fields = ",".join(re.sub(r"[^A-Za-z0-9_.$\[\]-]", "_", p.split(":")[0])[:80] for p in first["paths"][:4])
        return context + (" fields=" + fields if fields else "")

    def write_failure(self, code):
        error = Held(code)
        error.public_context = self.failure_context()
        return error

    def observe(self, stage, row, operation, *args):
        try:
            return operation(row, *args)
        except Exception as error:
            metadata = {"httpStatus": error.status} if isinstance(error, AdminRequestError) else {}
            self.diagnose(stage, row, ["$: unavailable"], **metadata)
            if isinstance(error, Held):
                raise
            if self.projection and unavailable(error, True):
                raise
            self.error_location = diagnostic("GATEWAY_ADMIN_REQUEST", error)
            raise Held("GATEWAY_ADMIN_REQUEST") from None

    def verify(self, stage, row, live, desired, code, *, exact=False):
        if self.strict and window_matches(row["kind"], live, desired):
            return
        paths = field_differences(live, desired, exact=exact or self.strict)
        if paths:
            self.diagnose(stage, row, paths)
            raise Held(code)

    def check_state(self, admin, rows, side, obsolete=()):
        for row in rows:
            stage = "check-" + side
            live = self.observe(stage, row, admin.get)
            code = "GATEWAY_LIVE_DRIFT"
            if side == "after" and row["kind"] == "routes" and row["id"] in obsolete:
                code = "GATEWAY_RECONCILIATION_REQUIRED"
            self.verify(stage, row, live, row[side], code, exact=side == "before")

    def plan_rows(self, admin, resources, retired, interrupted, changes=None):
        rows = []
        if interrupted is not None:
            need(len(interrupted) == len(resources) + len(retired), "GATEWAY_PENDING_PACKAGE_DRIFT")
        for index, resource in enumerate(resources):
            after = resource["body"]
            if interrupted is not None:
                previous = interrupted[index]  # Verified bundles have a unique, deterministic order.
                need((resource["kind"], resource["id"]) == (previous["kind"], previous["id"]),
                     "GATEWAY_PENDING_PACKAGE_DRIFT")
                # Older journals expanded just these route defaults before saving the desired body.
                legacy = {"priority": 0, "status": 1, **after} if resource["kind"] == "routes" else after
                if canonical(previous["after"]) not in (canonical(after), canonical(legacy)):
                    self.diagnose("pending-package", resource, field_differences(previous["after"], after, exact=True))
                    raise Held("GATEWAY_PENDING_PACKAGE_DRIFT")
                after = previous["after"]
            before = self.observe("plan-get", resource, admin.get)
            strict = self.strict
            diff = ([] if strict and window_matches(resource["kind"], before, after)
                    else field_differences(before, after, exact=strict))
            if interrupted is not None and diff and canonical(before) != canonical(previous["before"]):
                self.diagnose("pending-after", resource, diff)
                self.verify("pending-before", resource, before, previous["before"], "GATEWAY_PENDING_LIVE_DRIFT", exact=True)
            action = "unchanged" if not diff else "create" if before is None else "update"
            rows.append(dict(kind=resource["kind"], id=resource["id"], before=before, after=after, action=action))
            if changes is not None:
                change = dict(kind=resource["kind"], id=resource["id"], action=action)
                if action == "update":
                    # Diagnostics end with ": reason"; a quoted JSON key can itself contain ": ".
                    # In the APISIX map form each node key contains an installation address.
                    nodes_path = "nodes" if resource["kind"] == "upstreams" else "upstream.nodes"
                    upstream = after if resource["kind"] == "upstreams" else after.get("upstream", {})
                    paths = [entry.rsplit(": ", 1)[0] for entry in diff]
                    if isinstance(upstream, dict) and isinstance(upstream.get("nodes"), dict):
                        paths = list(dict.fromkeys(nodes_path if path.startswith((nodes_path + "[", nodes_path + "."))
                                                   else path for path in paths))
                    count = len(paths)
                    paths = paths[:MAX_CHANGE_PATHS]
                    if count > MAX_CHANGE_PATHS:
                        paths.append(f"… {count - MAX_CHANGE_PATHS} altri")
                    change["paths"] = paths
                changes.append(change)
        desired = {row["id"]: row["after"] for row in rows if row["kind"] == "routes"}
        governed = list(desired.values()) + [row["before"] for row in rows
                                             if row["kind"] == "routes" and row["before"] is not None]
        for index, entry in enumerate(retired, start=len(resources)):
            kind, ident, successor = entry["kind"], entry["id"], entry["supersededBy"]
            if interrupted is not None:
                previous = interrupted[index]
                need((kind, ident) == (previous["kind"], previous["id"]) and previous["after"] is None,
                     "GATEWAY_PENDING_PACKAGE_DRIFT")
            before = self.observe("plan-get", entry, admin.get)
            if before is not None:
                check_retirement(entry, before, desired, governed)
                if interrupted is not None:
                    self.verify("pending-before", entry, before, previous["before"],
                                "GATEWAY_PENDING_LIVE_DRIFT", exact=True)
            action = "absent" if before is None else "delete"
            rows.append(dict(kind=kind, id=ident, before=before, after=None, action=action))
            if changes is not None:
                change = dict(kind=kind, id=ident, action=action)
                if action == "delete":
                    if successor is None:
                        change["reason"] = entry["reason"]
                    else:
                        change["supersededBy"] = successor
                changes.append(change)
        return rows

    def check_route_conflicts(self, admin, rows):
        desired = {row["id"]: row["after"] for row in rows if row["kind"] == "routes" and row["after"] is not None}
        removals = {row["id"] for row in rows if row["action"] == "delete"}
        live = admin.list_routes()
        unmanaged = [(ident, route_selectors(live[ident])) for ident in sorted(live.keys() - desired.keys() - removals)]
        pairs = []
        count = 0
        for ident, body in desired.items():
            selectors = route_selectors(body)
            for live_id, live_selectors in unmanaged:
                if selectors_overlap(selectors, live_selectors):
                    count += 1
                    if len(pairs) < 10:
                        pairs.append(f"{ident}~{live_id}")
        if pairs:
            error = Held("GATEWAY_ROUTE_CONFLICT")
            error.public_context = f"conflicts={','.join(pairs)} remaining={count - len(pairs)}"
            raise error

    def current(self):
        head = read(self.head) if self.head.exists() else None
        if head is not None:
            need(isinstance(head, dict) and isinstance(head.get("run"), str) and
                 re.fullmatch(r"[1-9][0-9]{0,19}", head["run"]), "GATEWAY_RECONCILIATION_REQUIRED")
            need((head.get("status") == "APPLIED" and isinstance(head.get("digest"), str)
                  and re.fullmatch(r"[a-f0-9]{64}", head["digest"])) or
                 (head.get("status") == "PENDING" and head.get("phase") in ("apply", "return")),
                 "GATEWAY_RECONCILIATION_REQUIRED")
        return head

    def interrupted_snapshot(self, head, identity):
        need(re.fullmatch(r"[1-9][0-9]{0,19}", head["run"]), "GATEWAY_PENDING_JOURNAL")
        directory = self.root / head["run"]
        phase = head["phase"]
        need(phase in ("apply", "return"), "GATEWAY_PENDING_JOURNAL")
        try:
            request = read(directory / f"gateway.{phase}.review")["request"]
            if phase == "return":
                need(re.fullmatch(r"[1-9][0-9]{0,19}", request["releaseRun"]), "GATEWAY_PENDING_JOURNAL")
            source = directory if phase == "apply" else self.root / request["releaseRun"]
            snapshot = read(source / "gateway.snapshot")
            stamp = digest(snapshot) if phase == "apply" else self.return_stamp(snapshot)
            need(request["phase"] == phase and request["run"] == head["run"] and request["digest"] == stamp,
                 "GATEWAY_PENDING_JOURNAL")
            need(snapshot["profile"] == digest(self.profile) and same_gateway(snapshot["generation"], identity),
                 "GATEWAY_PENDING_TARGET_DRIFT")
            return snapshot
        except (FileNotFoundError, KeyError, TypeError, ValueError):
            raise Held("GATEWAY_PENDING_JOURNAL") from None

    def snapshot_chain(self, snapshot, identity):
        seen = set()
        chain = [snapshot]
        while snapshot["parent"] and snapshot["parent"]["status"] == "PENDING":
            head = snapshot["parent"]
            need(head["run"] not in seen, "GATEWAY_PENDING_JOURNAL")
            seen.add(head["run"])
            snapshot = self.interrupted_snapshot(head, identity)
            chain.append(snapshot)
        if len(chain) > 1:
            baseline = digest(snapshot)
            need(all(plan.get("returnBaseline") == baseline for plan in chain[:-1]), "GATEWAY_RETURN_DRIFT")
        return chain

    def execute(self, review, token):
        try:
            return self.execute_phase(review, token)
        except Exception as exc:
            phase = self.req["phase"]
            prefix = "gateway." + phase
            if self.projection and unavailable(exc, True):
                pending = self.path / (prefix + ".retry")
                claim = dict(status="RETRY", request=self.req, review=review)
                if pending.exists():
                    need(read(pending) == claim, "GATEWAY_RETRY_DRIFT")
                else:
                    save(pending, claim)
                return dict(status="RETRY", digest=self.req["digest"], reason="GATEWAY_UNAVAILABLE")
            if isinstance(exc, (Held, ValueError)) and str(exc) in ROUTE_DENIALS:
                reason = str(exc)
            elif isinstance(exc, Held) and (str(exc) in CATALOG or str(exc) in GATEWAY_CODES):
                reason = str(exc)
            else:
                reason = diagnostic("GATEWAY_EVIDENCE_UNPROVEN", exc)
            try:
                residual = self.residual()
            except Exception:
                residual = "journal-unobserved"
            row = {"status": "HELD", "owner": "gateway", "residual": residual, "reason": reason}
            if self.error_location:
                row["diagnostic"] = self.error_location
            error = Held(reason)
            error.public_context = "owner=gateway residual=" + residual
            if self.error_location:
                error.public_context += " " + self.error_location
            if isinstance(exc, Held) and getattr(exc, "public_context", None):
                error.public_context += " " + exc.public_context
            else:
                # A failed GET can precede transition(). Keep the original refusal
                # even if the optional diagnostic journal itself is unreadable.
                try:
                    detail = self.failure_context()
                except (OSError, ValueError, IndexError, KeyError, TypeError, Held):
                    detail = ""
                if detail:
                    error.public_context += " " + detail
            row["public_context"] = error.public_context
            save(self.path / (prefix + ".held"), row, replace=True)
            raise error from None

    def residual(self):
        head = self.current()
        if head is None:
            return "no-head"
        state = f"{head['status']}/run-{head['run']}"
        if head["status"] == "PENDING":
            directory = self.root / head["run"]
            intents = directory.glob(f"gateway.{head['phase']}.*.intent")
            last = max(intents, key=lambda f: int(f.name.split(".")[-2]), default=None)
            if last:
                row = read(last)
                receipt = last.with_suffix(".receipt")
                effect = "read-back" if receipt.exists() and "source" not in read(receipt) else "unconfirmed"
                state += f"/{row['kind']}/{row['id']}={effect}"
        return state

    def proof(self, parent):
        try:
            return opening_proof(self.root, self.cfg, parent)
        except Exception as error:
            if catalogue_pending(error):
                raise Held("MCP_WORKER_PROOF_PENDING") from None
            raise

    def check_window(self):
        from d213 import active
        parent = self.root / self.req["windowRun"]
        proposal = read(parent / "plan")
        active(self.root, parent, proposal)
        return proposal["gateway"]

    def check_window_state(self, admin, plan, *, recovering=False, directory=None, restored=False):
        raw = inventory(admin)
        need(len(plan.get("beforeRaw", ())) == len(plan["rows"]), WINDOW_DRIFT)
        live = bodies(raw)
        snapshot = digest(plan)
        stamps = []
        for index, row in enumerate(plan["rows"]):
            body = live.pop((row["kind"], row["id"]), None)
            stamp = digest(raw[row["kind"]].get(row["id"]))
            stamps.append(stamp)
            attempt = RowAttempt(directory or self.path, "apply", snapshot, index, row, plan["beforeRaw"][index])
            try:
                side = attempt.resolve(body, stamp)
            except Held:
                self.diagnose_raw(admin, row)
                raise
            if not recovering:
                target = "before" if restored or row["action"] in ("unchanged", "absent") else "after"
                need(side == target and not attempt.pending, WINDOW_DRIFT)
        need(not live, WINDOW_DRIFT)
        return stamps

    def finish_restoration(self, admin, plan, parent):
        if self.req["phase"] == "apply" and "beforeRaw" in plan:
            stamps = self.check_window_state(admin, plan, restored=True)
            if "returnBaseline" in plan:
                # Publish closed observations before switching the head. A crash
                # here leaves the child in RESTORED and publication is repeatable.
                prior = self.interrupted_snapshot(parent, plan["generation"])
                snapshot = digest(prior)
                for index, row in enumerate(prior["rows"]):
                    child = plan["rows"][index]
                    need((child["kind"], child["id"]) == (row["kind"], row["id"]), WINDOW_DRIFT)
                    attempt = RowAttempt(self.root / parent["run"], "apply", snapshot, index, row,
                                         prior["beforeRaw"][index])
                    record = attempt.record
                    if record and record["attempt"] == self.req["run"]:
                        attempt.resolve(child["before"], stamps[index])
                        continue
                    side = attempt.resolve(child["before"], plan["beforeRaw"][index])
                    if stamps[index] != plan["beforeRaw"][index] or attempt.pending:
                        attempt.restore(side, stamps[index], self.req["run"])
        save(self.head, parent, replace=True)

    def verify_recovery(self, admin, current, chain):
        from d213 import gateway_onboarding
        # The newest attempt owns the live receipts. Only the root owns the window.
        head, original = current, chain[-1]
        for plan in chain:
            directory = self.root / head["run"]
            request = read(directory / "gateway.apply.review")["request"]
            need(head["phase"] == "apply" and plan == read(directory / "gateway.plan")
                 and plan["stage"] == "AVVIO" and plan["projectionSha256"] == self.projection["sha256"]
                 and plan["scope"] == intent(request) and plan["ci"] == original["ci"]
                 and plan["onboarding"] == original["onboarding"], "GATEWAY_RESUME_PENDING_RUN")
            if plan is original:
                need("windowRun" in request, "GATEWAY_RESUME_PENDING_RUN")
                break
            need("windowRun" not in request and read(directory / "approvals") == ["apply"], WINDOW_DRIFT)
            head = plan["parent"]
        parent = self.root / request["windowRun"]
        proposal = read(parent / "plan")
        need(original["windowSnapshot"] == digest(proposal["gateway"])
             and read(self.root / "d213-active") == dict(run=parent.name, digest=digest(proposal))
             and original["onboarding"] == gateway_onboarding(self.root, self.cfg, recovery=True), WINDOW_DRIFT)
        return self.check_window_state(admin, chain[0], recovering=True, directory=self.root / current["run"])

    def opening_snapshot(self, review, *, reviewed=True):
        """Bind an interrupted opening to the approved plan, including its private parent."""
        from store import bound
        req = self.req
        plan = read(self.path / "gateway.snapshot")
        planned = dict(req, phase="plan", digest=intent(req))
        need(req["phase"] == "apply" and req.get("opening") == "chatbot"
             and read(self.path / "approvals") == ["apply"]
             and read(self.path / "gateway.plan.review")["request"] == planned
             and (not reviewed or read(self.path / "gateway.apply.review") == dict(request=req, review=review))
             and not any(self.path.glob("gateway.*.held"))
             and plan == read(self.path / "gateway.plan") and digest(plan) == req["digest"]
             and plan["scope"] == planned["digest"] and plan["stage"] == "APERTO"
             and plan["profile"] == digest(self.profile)
             and plan["projectionSha256"] == self.projection["sha256"]
             and plan.get("ingress") == self.projection.get("ingress"), "GATEWAY_RETRY_DRIFT")
        bound(self.projection)
        prior = private_gateway(self.root, self.cfg, plan["parent"])
        need(same_gateway(prior["generation"], plan["generation"]), "GATEWAY_GENERATION_CHANGED")
        return plan

    def close_ingress(self, plan):
        values = self.profile["values"]
        binding = plan["ingress"]
        before, after = (ingress_selection(plan["rows"], side, values, binding["port"])
                         for side in ("before", "after"))
        publish_ingress(binding, [], values[PUBLIC],
                        allowed=(before, after, [r for r in before if r in after]))

    def resume_transition(self, review, current):
        req = self.req
        phase = req["phase"]
        prefix = "gateway." + phase
        need(read(self.path / (prefix + ".review")) == dict(request=req, review=review), "GATEWAY_RETRY_DRIFT")
        pending = dict(status="PENDING", phase=phase, run=req["run"])
        plan = read(self.path / "gateway.snapshot") if phase == "apply" else {}
        opening = "opening" in req
        if opening or "windowRun" in req or "beforeRaw" in plan:
            need(plan == read(self.path / "gateway.plan") and digest(plan) == req["digest"]
                 and plan["profile"] == digest(self.profile) and plan["projectionSha256"] == self.projection["sha256"],
                 WINDOW_DRIFT)
            if "windowRun" in req:
                need(plan["windowSnapshot"] == digest(self.check_window()), WINDOW_DRIFT)
            if not opening and current == plan["parent"] and not any(self.path.glob("gateway.apply.*.intent")):
                with connect(self.profile) as (admin, identity):
                    need(same_gateway(plan["generation"], identity), WINDOW_DRIFT)
                    self.check_window_state(admin, plan, restored=True)
                save(self.head, pending, replace=True)
                current = pending
            elif current == dict(status="APPLIED", run=req["run"], digest=self.return_stamp(plan)):
                need(read(self.path / "gateway.apply.result") == current, WINDOW_DRIFT)
                with connect(self.profile) as (admin, identity):
                    need(same_gateway(plan["generation"], identity), WINDOW_DRIFT)
                    if opening:
                        need(plan["opening"] == self.proof(plan["parent"]), "WORKER_PROOF_DRIFT")
                        self.check_state(admin, plan["rows"], "after")
                    else:
                        self.check_window_state(admin, plan)
                return dict(status="APPLIED", digest=current["digest"])
        need(current == pending, "GATEWAY_RETRY_DRIFT")
        with connect(self.profile) as (admin, identity):
            plan = self.interrupted_snapshot(current, identity)
            need(plan.get("projectionSha256") == self.projection["sha256"], "GATEWAY_RETRY_DRIFT")
            forward = phase == "apply"
            if forward and "returnBaseline" in plan:
                self.verify_recovery(admin, current, self.snapshot_chain(plan, identity))
            elif forward and "windowRun" in req:
                self.check_window_state(admin, plan, recovering=True)
            applied = dict(status="APPLIED", digest=self.return_stamp(plan),
                           run=req["run"] if forward else req["releaseRun"])
            if forward:
                parent, successor = plan["parent"], applied
                if "opening" in req:
                    need(plan["opening"] == self.proof(parent), "WORKER_PROOF_DRIFT")
                self.check_route_conflicts(admin, plan["rows"])
            else:
                plan = self.snapshot_chain(plan, identity)[-1]
                parent, successor = applied, plan["parent"]
            failure = self.path / (prefix + ".failure")
            if failure.exists():
                need(read(failure) == {"status": "RESTORED"} and not (self.path / (prefix + ".result")).exists(),
                     "GATEWAY_RETRY_DRIFT")
                self.check_state(admin, plan["rows"], "before" if forward else "after")
                self.finish_restoration(admin, plan, parent)
                raise self.write_failure("GATEWAY_WRITE_FAILED_RESTORED")
            self.check_destinations(plan, identity, "after" if forward else "before")
            self.transition(admin, plan, review, parent, successor, resuming=True)
            return dict(status="APPLIED" if forward else "RETURNED", digest=applied["digest"])

    def execute_phase(self, review, token):
        req, phase = self.req, self.req["phase"]
        current = self.current()
        need("opening" not in req or self.projection, "D213_GATEWAY_REQUIRED")
        if self.projection:
            if "opening" in req and phase == "apply":
                # Until PENDING no effect is legal. Rebuild the complete approved
                # plan against the live parent, exactly as on the first apply.
                reviewed = (self.path / "gateway.apply.review").is_file()
                if reviewed or (self.path / "gateway.snapshot").is_file():
                    snapshot = self.opening_snapshot(review, reviewed=reviewed)
                    if reviewed and current != snapshot["parent"]:
                        return self.resume_transition(review, current)
                    need(current == snapshot["parent"], "GATEWAY_RETRY_DRIFT")
                need(not any(self.path.glob("gateway.apply.*.intent"))
                     and not any(self.path.glob("gateway.apply.*.receipt"))
                     and not any((self.path / ("gateway.apply." + k)).exists()
                                 for k in ("result", "failure", "held")), "GATEWAY_RETRY_DRIFT")
            elif phase != "plan" and (self.path / f"gateway.{phase}.review").is_file():
                return self.resume_transition(review, current)
            if current and current["status"] == "PENDING":
                need(current["phase"] == "apply" and phase in ("plan", "apply")
                     and "windowRun" not in req and "opening" not in req and current["run"] != req["run"],
                     "GATEWAY_RESUME_PENDING_RUN")
        if "releaseRun" in req:
            parent = self.root / req["releaseRun"]
            stamp = req["receipt"] if phase == "plan" else req["digest"]
            need(current == {"status": "APPLIED", "run": req["releaseRun"], "digest": stamp},
                 "GATEWAY_RETURN_RECEIPT")
            plan = read(parent / "gateway.snapshot")
            receipt = read(parent / "gateway.apply.result")
            need(receipt == current and self.return_stamp(plan) == stamp
                 and plan["profile"] == digest(self.profile), "GATEWAY_RETURN_DRIFT")
            original = self.snapshot_chain(plan, plan["generation"])[-1]
            if phase == "plan":
                save(self.path / "gateway.plan.review", dict(request=req, review=review))
                return dict(status="PLANNED", digest=stamp, returnChanges=self.return_changes(original))
            with connect(self.profile) as (admin, identity):
                need(same_gateway(plan["generation"], identity), "GATEWAY_GENERATION_CHANGED")
                if self.projection:
                    self.check_destinations(original, identity, "before")
                self.check_state(admin, original["rows"], "after", original.get("obsolete", ()))
                self.transition(admin, original, review, current, original["parent"])
            return {"status": "RETURNED", "digest": req["digest"]}

        repeatable = "windowRun" in req or "opening" in req
        if phase == "plan":
            nonce = (read(self.path / "gateway.plan")["nonce"]
                     if repeatable and (self.path / "gateway.plan").exists() else secrets.token_hex(32))
        else:
            approved = read(self.path / "gateway.plan.review")["request"]
            prepared = read(self.path / "gateway.plan")
            need(intent(req) == approved["digest"] == intent(approved)
                 and digest(prepared) == req["digest"], "GATEWAY_PLAN_DRIFT")
            nonce = prepared["nonce"]
        ci, verified = self.publisher(self.profile, req, token)
        if self.projection:
            from store import bound
            pin = self.projection
            need(ci["zipSha256"] == pin["zipSha256"] and digest(verified) == pin["sourceSha256"],
                 "GATEWAY_D213_ARTIFACT_DRIFT")
            projected = json.loads(bound(pin).read_bytes())
            original = verified["resources"]
            need(projected.get("retired") == verified.get("retired")
                 and [(r["kind"], r["id"]) for r in projected["resources"]] ==
                     sorted(((r["kind"], r["id"]) for r in original),
                            key=lambda row: (KINDS.index(row[0]), row[1])), "GATEWAY_D213_SCOPE")
            stage = "APERTO" if "opening" in req else "AVVIO"
            chatbot_routes(projected, self.profile["values"], stage, uninstalled_services(self.root))
            verified = projected
        with connect(self.profile) as (admin, identity):
            photo = None
            if "windowRun" in req:
                photo = self.check_window()
                need(stage == "AVVIO" and photo["profile"] == digest(self.profile)
                     and same_gateway(photo["generation"], identity) and photo["parent"] == current
                     and photo["projection"] == self.projection["sha256"]
                     and photo["avvio"] == private_projection(verified["resources"])
                     and photo["retired"] == digest(verified.get("retired", [])), WINDOW_DRIFT)
                live = inventory(admin)
                need(digest(live) == photo["before"], WINDOW_DRIFT)
            pending = current is not None and current["status"] == "PENDING"
            interrupted = self.interrupted_snapshot(current, identity) if pending else None
            if pending:
                chain = self.snapshot_chain(interrupted, identity)
                original = chain[-1]
                if self.projection:
                    prior_stamps = self.verify_recovery(admin, current, chain)
                need(original["ci"] == ci, "GATEWAY_PENDING_PACKAGE_DRIFT")
            changes = [] if phase == "plan" else None
            deferred = [] if self.projection else None
            external = check_upstreams(self.profile, self.semantic_profile, identity, verified["resources"],
                                       deferred=deferred)
            rows = self.plan_rows(admin, verified["resources"], verified.get("retired", []),
                                  original["rows"] if pending else None, changes)
            if photo:
                observed = {(r["kind"], r["id"]): r["before"] for r in rows if r["before"] is not None}
                expected = bodies(live)
                need(observed.keys() == expected.keys() and all(
                    canonical(body) == canonical(observed[key]) for key, body in expected.items())
                    and digest(inventory(admin)) == photo["before"], WINDOW_DRIFT)
            self.check_route_conflicts(admin, rows)
            plan = dict(scope=intent(req), profile=digest(self.profile), generation=durable(identity), ci=ci,
                        rows=rows, parent=current, nonce=nonce)
            if photo or pending and self.projection:
                raw = live if photo else inventory(admin)
                plan["beforeRaw"] = [digest(raw[r["kind"]].get(r["id"])) for r in rows]
                if pending:
                    need(prior_stamps == plan["beforeRaw"], WINDOW_DRIFT)
            if photo:
                plan["windowSnapshot"] = digest(photo)
            if self.projection:
                if "ingress" in self.projection:
                    plan["ingress"] = self.projection["ingress"]
                    for side in ("before", "after"):
                        ingress_selection(rows, side, self.profile["values"], plan["ingress"]["port"])
                prior = current
                if prior and not pending:
                    previous = read(self.root / prior["run"] / "gateway.snapshot")
                    need(prior["digest"] == self.return_stamp(previous)
                         and previous.get("stage") == "AVVIO" and "opening" not in previous
                         and same_gateway(previous["generation"], identity)
                         and previous.get("projectionSha256") == self.projection["sha256"], "GATEWAY_AVVIO_REQUIRED")
                    self.check_state(admin, previous["rows"], "after")
                elif stage != "AVVIO":
                    raise Held("GATEWAY_AVVIO_REQUIRED")
                plan.update(projectionSha256=self.projection["sha256"], stage=stage,
                            deferredUpstreams=sorted(deferred) if phase == "plan" else prepared["deferredUpstreams"])
                if "opening" in req:
                    plan["opening"] = self.proof(prior)
                elif pending:
                    plan["onboarding"] = original["onboarding"]
                elif (self.root / "d213-active").is_file() and read(self.root / "d213-active"):
                    from d213 import gateway_onboarding
                    plan["onboarding"] = gateway_onboarding(self.root, self.cfg)
            obsolete = [entry["id"] for entry in verified.get("retired", []) if entry["supersededBy"] is None]
            if obsolete:
                plan["obsolete"] = obsolete
            if pending:
                plan["returnBaseline"] = digest(original)
            stamp = digest(plan)
            if phase == "plan":
                for name, value in (("gateway.plan.review", dict(request=req, review=review)), ("gateway.plan", plan)):
                    if repeatable and (self.path / name).exists():
                        need(read(self.path / name) == value, WINDOW_DRIFT)
                    else:
                        save(self.path / name, value)
                counts = {k: sum(r["action"] == k for r in rows) for k in ("create", "update", "unchanged")}
                if "retired" in verified:
                    counts["delete"] = sum(row["action"] == "delete" for row in rows)
                for change in changes:
                    if (change["kind"], change["id"]) in external:
                        change["externalResolution"] = True
                result = {"status": "PLANNED", "digest": stamp, "counts": counts, "changes": changes}
                if self.projection:
                    result.update(stage=stage, deferredCount=len(deferred),
                                  logout=any(r["id"] == "authorization-ths-logout" and r["after"]
                                             and r["after"]["status"] == 1 for r in rows))
                if pending:
                    result["recoveringRun"] = current["run"]
                    result["returnChanges"] = self.return_changes(original)
                return result
            if stamp != req["digest"]:
                # The approved snapshot binds raw GET bodies, including opaque fields.
                for row, approved_row in zip(rows, prepared["rows"]):
                    if (row["kind"], row["id"]) == (approved_row["kind"], approved_row["id"]):
                        paths = field_differences(row["before"], approved_row["before"], exact=True)
                        if paths:
                            self.diagnose("approved-get", row, paths)
                raise Held("GATEWAY_PLAN_DRIFT")
            if ("beforeRaw" in plan or "opening" in req) and (self.path / "gateway.snapshot").exists():
                need(read(self.path / "gateway.snapshot") == plan, WINDOW_DRIFT)
            else:
                save(self.path / "gateway.snapshot", plan)
            head = {"status": "APPLIED", "digest": self.return_stamp(plan), "run": req["run"]}
            self.transition(admin, plan, review, current, head)
            return {"status": "APPLIED", "digest": head["digest"]}

    @staticmethod
    def return_stamp(plan):
        return digest({"phase": "return", "snapshot": digest(plan)})

    @staticmethod
    def writes(rows, forward):
        for index, row in enumerate(rows if forward else reversed(rows)):
            if row["action"] not in ("unchanged", "absent"):
                yield index, row

    @classmethod
    def return_changes(cls, plan):
        inverse = {"create": "delete", "update": "update", "delete": "create"}
        return [dict(kind=row["kind"], id=row["id"], action=inverse[row["action"]])
                for _, row in cls.writes(plan["rows"], False)]

    def check_destinations(self, plan, identity, side):
        resources = [dict(kind=r["kind"], id=r["id"], body=r[side]) for r in plan["rows"] if r[side] is not None]
        check_upstreams(self.profile, self.semantic_profile, identity, resources, deferred=[])

    def diagnose_raw(self, admin, row):
        # A fresh pair can distinguish an Admin representation difference
        # from a stale stamp. Never weaken the original denial on a probe error.
        try:
            listed = admin.list_resources(row["kind"]).get(row["id"])
            fetched = admin.get_raw(row)
            if digest(listed) != digest(fetched):
                paths = []
                if isinstance(listed, dict) and isinstance(fetched, dict):
                    for key in ("id", "create_time", "update_time"):
                        if (key in listed) != (key in fetched) or canonical(listed.get(key)) != canonical(fetched.get(key)):
                            paths.append(key + ": changed")
                if digest(body_of(listed)) != digest(body_of(fetched)):
                    paths.append("$: changed")
                self.diagnose("list-get", row, paths)
        except Exception:
            return

    def row_observation(self, admin, stage, row, raw):
        value = self.observe(stage, row, admin.get_raw if raw else admin.get)
        return (body_of(value) if raw else value), digest(value)

    def write_attempt(self, admin, stage, row, side, attempt, stamp):
        if attempt:
            attempt.start(side, stamp)
            record = attempt.record

            def guard():
                need(attempt.current() == record, "GATEWAY_RETRY_DRIFT")
                try:
                    need(self.current() == dict(status="PENDING", phase=self.req["phase"], run=self.req["run"]),
                         "GATEWAY_RETRY_DRIFT")
                    if "windowRun" in self.req:
                        self.check_window()
                    if ("opening" in self.req and self.req["phase"] == "apply" and stage == "write"
                            and row["kind"] == "routes" and row[side] and row[side].get("status", 1) == 1):
                        snapshot = read(self.path/"gateway.snapshot")
                        installed_semantic(self.root, self.cfg, snapshot["parent"])
                except Exception:
                    # The HTTP request has not left the process.
                    attempt.close(attempt.source_side, stamp)
                    raise

            admin.before_write = guard
        return self.observe(stage, row, admin.write, row[side])

    def transition(self, admin, plan, review, parent, successor, *, resuming=False):
        req, rows = self.req, plan["rows"]
        phase = req["phase"]
        prefix = "gateway." + phase
        if not resuming:
            path = self.path / (prefix + ".review")
            claim = dict(request=req, review=review)
            if "opening" in req and path.exists():
                need(read(path) == claim and self.current() == parent, "GATEWAY_RETRY_DRIFT")
            else:
                save(path, claim)
            save(self.head, {"status": "PENDING", "run": req["run"], "phase": phase}, replace=True)
        forward = phase == "apply"
        raw = forward and "beforeRaw" in plan
        snapshot = digest(plan)
        admin.before_write = None
        old, new = ("before", "after") if forward else ("after", "before")
        attempted = []

        def select(side):
            return ingress_selection(rows, side, self.profile["values"], plan["ingress"]["port"])

        def publish(selected):
            need(plan["ingress"] == self.projection["ingress"], WINDOW_DRIFT)
            publish_ingress(plan["ingress"], selected, self.profile["values"][PUBLIC])

        try:
            if "ingress" in plan:
                # Close removed selectors before changing their destination. Open additions last.
                target = select(new)
                publish([r for r in select(old) if r in target])
            for index, row in self.writes(rows, forward):
                exact = row["action"] == "delete"
                live, stamp = self.row_observation(admin, "pre-write-get", row, raw)
                claim = self.path / f"{prefix}.{index}.intent"
                entry = {"kind": row["kind"], "id": row["id"]}
                attempt = None
                if self.strict:
                    attempt = RowAttempt(self.path, phase, snapshot, index, row,
                                         plan["beforeRaw"][index] if raw else None)
                    try:
                        side = attempt.resolve(live, stamp)
                    except Held:
                        if raw:
                            self.diagnose_raw(admin, row)
                        raise
                    attempt.close(side, stamp)
                    if side == new:
                        attempted.append((attempt, row, live))
                        continue
                else:
                    save(claim, entry)
                    self.verify("pre-write-get", row, live, row[old], "GATEWAY_LIVE_DRIFT", exact=exact)
                attempted.append((attempt, row, row[new]))
                ack = self.write_attempt(admin, "write", row, new, attempt, stamp)
                attempted[-1] = (attempt, row, ack)
                self.verify("write-ack", row, ack, row[new], "GATEWAY_WRITE_READBACK")
                live, stamp = self.row_observation(admin, "write-get", row, raw)
                self.verify("write-get", row, live, row[new], "GATEWAY_WRITE_READBACK", exact=exact)
                if attempt:
                    attempt.close(new, stamp)
                else:
                    save(claim.with_suffix(".receipt"), entry)
            self.check_state(admin, rows, new)
            if forward and "beforeRaw" in plan:
                self.check_window_state(admin, plan)
            if "ingress" in plan:
                publish(target)
        except Exception as exc:
            if (self.projection and unavailable(exc, True)) or (isinstance(exc, Held) and str(exc) == WINDOW_DRIFT):
                raise
            if not isinstance(exc, Held):
                self.error_location = diagnostic("GATEWAY_EVIDENCE_UNPROVEN", exc)
            try:
                for attempt, row, ack in reversed(attempted):
                    exact = row["action"] == "delete"
                    live, stamp = self.row_observation(admin, "compensation-get", row, raw)
                    # GET and PUT may expose different defaults. Even if the old
                    # body is a subset of the new one, PUT it back to remove additions.
                    # A nonconforming ACK can identify only its exact observed body.
                    obsolete = exact and row["id"] in plan.get("obsolete", ())
                    if attempt:
                        side = attempt.resolve(live, stamp)
                        attempt.close(side, stamp)
                        if side == old:
                            continue
                    elif not conforms(live, row[new], exact=exact) and (obsolete or canonical(live) != canonical(ack)):
                        self.verify("compensation-drift", row, live, row[old], "GATEWAY_COMPENSATION_DRIFT", exact=exact)
                        continue
                    # A missing old body selects DELETE; GET must then prove absence.
                    self.write_attempt(admin, "compensation-write", row, old, attempt, stamp)
                    live, stamp = self.row_observation(admin, "compensation-readback", row, raw)
                    self.verify("compensation-readback", row, live, row[old], "GATEWAY_COMPENSATION_READBACK", exact=exact)
                    if attempt:
                        attempt.close(old, stamp)
                self.check_state(admin, rows, old)
                if "ingress" in plan:
                    publish(select(old))
                save(self.path / (prefix + ".failure"), {"status": "RESTORED"})
                self.finish_restoration(admin, plan, parent)
            except Exception as exc:
                if self.projection and unavailable(exc, True):
                    raise
                if not isinstance(exc, Held):
                    self.error_location = diagnostic("GATEWAY_EVIDENCE_UNPROVEN", exc)
                raise self.write_failure("GATEWAY_RECONCILIATION_REQUIRED") from None
            raise self.write_failure("GATEWAY_WRITE_FAILED_RESTORED") from None
        result = self.path / (prefix + ".result")
        outcome = successor if forward else {"status": "RETURNED"}
        if resuming and result.exists():
            need(read(result) == outcome, "GATEWAY_RETRY_DRIFT")
        else:
            save(result, outcome)
        if not forward and self.projection:
            from module_release.operation import confirm
            confirm(self.root/req["releaseRun"], "gateway.returned",
                    dict(run=req["run"], applied=parent, successor=successor))
        save(self.head, successor, replace=True)


def dispatch_gateway(cfg, state, req, review, token):
    if req["operation"] == "apisix-runtime-key":
        from apisix_runtime_key import RuntimeKey

        return RuntimeKey(cfg["gateway"], state, req).execute(review)
    return GatewayRelease(cfg, state, req).execute(review, token)

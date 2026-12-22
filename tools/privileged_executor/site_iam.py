"""Step 14. Locked, review-bound IAM bootstrap and read-only qualification."""
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
import re
import socket
import ssl
import subprocess
import time
from types import ModuleType, SimpleNamespace
from urllib.parse import urlsplit

if __name__ != "a2_site_iam":
    from . import site_pki as pki
    from tools.iam_conformance import suite, keycloak

networks, promotion, bootstrap = pki.networks, pki.promotion, pki.bootstrap
require, canonical, digest = pki.require, pki.canonical, pki.digest
matches = promotion.matches
OP = "site-iam"
REVIEW_CONTRACT = "ouf.site-iam-review.v1"
SCOPE = "IAM_SCOPE_DENIED"
DRIFT = "IAM_PLAN_DRIFT"
CUSTODY = "IAM_CUSTODY"
REVIEW = "IAM_REVIEW_REQUIRED"
RECONCILE = "IAM_RECONCILIATION_REQUIRED"
DB = "IAM_DATABASE_UNPROVEN"
SHA = "[0-9a-f]{64}"
FIELD = "$.iam"
ACTIONS = ("start", "create", "active", "revoked")


def desired(site, host, policy):
    iam, config = site["iam"], policy["bindings"]
    managed = iam["kind"] == "keycloak-ouf"
    fields = {"clients", "cases", "reader", "ids", "adminRef", "decisionEndpointId", "providerId"}
    if "realm" not in iam:
        fields.add("realm")
    if managed:
        fields.add("server")
    require(config.keys() == fields and config["providerId"] == iam["providerId"] and
            config["clients"].keys() == config["cases"].keys() == iam["clients"].keys(), SCOPE, FIELD)
    require(not site["features"]["t2"], "IAM_T2_REQUIRES_QUALIFICATION", "$.features.t2")
    issuer = urlsplit(iam["issuer"])
    require(issuer.scheme == "https" and issuer.hostname and issuer.username is None
            and not issuer.query and not issuer.fragment, "IAM_ISSUER", "$.iam.issuer")
    urls = [iam[field] for field in ("jwks", "introspection", "tokenEndpoint")]
    require(len(set(urls)) == 3 and all(url.startswith(iam["issuer"] + "/") and
            not urlsplit(url).fragment and not urlsplit(url).query for url in urls), "IAM_ENDPOINT", FIELD)
    decision = site["endpoints"][config["decisionEndpointId"]]
    require(decision["internalOrigin"].startswith("https://") and
            urlsplit(decision["internalOrigin"]).hostname == decision["tlsName"]
            and re.fullmatch(r"/[A-Za-z0-9_./-]+", decision["path"]), SCOPE)
    require(iam["caRef"] == decision["caRef"] == site["pki"]["caRef"], "IAM_CA", "$.iam.caRef")
    refs = [config["adminRef"]]
    clients = iam["clients"]
    require("secretRef" in clients[config["reader"]], CUSTODY)
    for key, client in clients.items():
        settings, case = config["clients"][key], config["cases"][key]
        require(settings.keys() == {"callbacks", "serviceAccount", "serviceRoles"} and isinstance(settings["callbacks"], list)
                and len(set(settings["callbacks"])) == len(settings["callbacks"]), SCOPE)
        if "secretRef" in client:
            refs.append(client["secretRef"])
        tenant = case["tenant"]
        claims = client["claims"]
        require(case.keys() == {"tenant", "denied", "users"} and len(case["users"]) == 2
                and tenant in site["tenants"] and {claims[k] for k in ("tenant_id", "tenant") if k in claims}
                == {tenant} and all(m["tenantIds"] == [tenant] for m in site["modules"].values()
                                    if m["enabled"] and m.get("clientId") == key), "IAM_TENANT", "$.tenants")
        require(isinstance(case["denied"], str) and case["denied"] and case["denied"] not in client["scopes"],
                SCOPE)
        for user in case["users"]:
            require(user.keys() == {"sub", "mandate", "tokenRef"} and
                    all(isinstance(value, str) and value for value in user.values()), SCOPE)
            refs.append(user["tokenRef"])
    require(len({case["tenant"] for case in config["cases"].values()}) >= 2, "IAM_TENANT", "$.tenants")
    require(len(set(refs)) == len(refs) and all(re.fullmatch(r"ref:[A-Za-z0-9_./-]+", r) for r in refs), CUSTODY)
    spec = {"iam": iam, "realm": keycloak.representation(site, config),
            "decision": decision["internalOrigin"] + decision["path"], "timeout": site["release"]["timeoutSeconds"],
            **{k: config[k] for k in ("cases", "reader", "adminRef")}}
    if managed:
        server = config["server"]
        require(server.keys() == {"endpointId", "databaseId", "unit", "binary", "binarySha256"}
                and re.fullmatch("[a-z][a-z0-9-]+[.]service", server["unit"])
                and re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)+kc[.]sh", server["binary"])
                and re.fullmatch(SHA, server["binarySha256"]), SCOPE)
        endpoint = site["endpoints"][server["endpointId"]]
        cert = site["pki"]["certificates"][server["endpointId"]]
        require(endpoint["hostId"] == cert["hostId"] == host and endpoint["caRef"] == iam["caRef"]
                and endpoint["tlsName"] == issuer.hostname in cert["sans"]
                and endpoint["internalOrigin"] == "https://" + issuer.netloc
                and endpoint["listenPort"] == (issuer.port or 443)
                and not ip_address(endpoint["listenAddress"]).is_unspecified
                and issuer.path == "/realms/" + iam["realm"], "IAM_TLS")
        require(networks.iam_bridge(site, server["endpointId"]), "IAM_TLS")
        remote = {m["hostId"] for m in site["modules"].values() if m["enabled"] and "clientId" in m} - {host}
        require(all(any(n["hostId"] == host and {"fromHostId": source, "endpointId": server["endpointId"],
                    "protocol": "https"} in n["flows"] for n in site["networks"].values())
                    for source in remote), "IAM_FLOW", "$.networks.*.flows")
        db_id = server["databaseId"]
        databases = site["storage"]["databases"]
        db = databases[db_id]
        peer = site["endpoints"][db["endpointId"]]
        roles = ("ownerRole", "migrationRole", "appRole")
        secrets = ("migrationSecretRef", "secretRef")
        require(all(m.get("databaseId") != db_id for m in site["modules"].values())
                and all(len({db[k] for k in group}) == len(group) for group in (roles, secrets))
                and all(db["name"] != row["name"] and
                        all({db[k] for k in group}.isdisjoint(row[k] for k in group) for group in (roles, secrets))
                        for key, row in databases.items() if key != db_id)
                and all(db[k] not in refs for k in secrets) and peer["caRef"] == iam["caRef"]
                and peer["internalOrigin"] == f"postgresql://{peer['tlsName']}:{peer['listenPort']}"
                and all(re.fullmatch("[a-z_][a-z0-9_]{0,62}", db[k]) for k in ("name", "schema", *roles))
                and (peer["hostId"] == host or any(
                    n["hostId"] == peer["hostId"] and {"fromHostId": host, "endpointId": db["endpointId"],
                    "protocol": "postgresql"} in n["flows"] for n in site["networks"].values())), DB)
        spec["server"] = {**server, "endpoint": endpoint, "database": db, "peer": peer}
    return spec


def private(journal, reference):
    path = journal / ("a2-iam-key-" + digest(reference))
    pki.metadata(path, 0o600)
    value = path.read_bytes().removesuffix(b"\n")
    require(re.fullmatch(rb"[!-~]+", value), CUSTODY)
    return value.decode("ascii")


def jdbc_source(server):
    return str(ip_address(server["endpoint"]["listenAddress"]))


def probe_jdbc(server, timeout):
    """Exercise the host TCP bind used by pgJDBC before systemd starts the unit."""
    peer = server["peer"]
    address, port = peer["listenAddress"], peer["listenPort"]
    try:
        answers = socket.getaddrinfo(peer["tlsName"], port, type=socket.SOCK_STREAM)
        require({row[4][0] for row in answers} == {address}, DB)
        with socket.create_connection((address, port), timeout, source_address=(jdbc_source(server), 0)):
            pass
    except OSError:
        raise bootstrap.Invalid(DB, FIELD) from None


def service_bytes(server, pair, credential, owner):
    """The custodian stages this exact unit. A2 starts only the reviewed binary."""
    ep, db, peer = server["endpoint"], server["database"], server["peer"]
    require(all(re.fullmatch(r"[/A-Za-z0-9_.-]+", str(path)) for path in (pair, credential))
            and all(n > 0 for n in owner) and re.fullmatch("[A-Za-z0-9.-]+", peer["tlsName"]), CUSTODY)
    url = f"jdbc:{peer['internalOrigin']}/{db['name']}?sslmode=verify-full&sslrootcert=%d/ca.pem"
    url += f"&localSocketAddress={jdbc_source(server)}"
    return ("\n".join([
        "[Service]", "Type=exec", f"User={owner[0]}", f"Group={owner[1]}", "Restart=no",
        "NoNewPrivileges=yes", "PrivateTmp=yes", "UMask=0077",
        *(f"LoadCredential={name}:{pair}/{name}" for name in ("ca.pem", "server.key", "server.pem")),
        f"LoadCredential=private.conf:{credential}",
        f"ExecStart={server['binary']} --config-file=%d/private.conf start --optimized --db=postgres "
        f"--db-url={url} --db-username={db['migrationRole']} --db-schema={db['schema']} "
        f"--hostname={ep['internalOrigin']} --http-enabled=false --http-host={ep['listenAddress']} "
        f"--https-port={ep['listenPort']} --https-certificate-file=%d/server.pem "
        "--https-certificate-key-file=%d/server.key", ""])).encode()


class Local:
    def __init__(self, journal, spec, grant, book):
        self.journal, self.spec, self.grant = journal, spec, grant
        ca = journal / "a2-pki-ca.pem"
        book.certs.initial_certificate(ca, grant["caSha256"])
        context = ssl.create_default_context(cafile=str(ca))
        context.hostname_checks_common_name = False
        self.provider = keycloak.Keycloak(spec, context, lambda ref: private(journal, ref))

    def control(self, *args):
        return subprocess.check_output(["/usr/bin/systemctl", *args, self.spec["server"]["unit"]],
                                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                       timeout=self.spec["timeout"], stdin=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL).decode("utf-8")

    def service(self):
        row = self.spec["server"]
        name, key = row["unit"], row["endpointId"]
        binary = Path(row["binary"])
        path = Path("/etc/systemd/system") / name
        for file in (path, binary):
            bootstrap.root_tree(file)
            require(file.is_file(), CUSTODY)
        pair = pki.folder(Path(self.grant["bindRoot"]) / "pki", "server", key)
        password = self.journal / ("a2-iam-db-" + digest(row["database"]["migrationSecretRef"]))
        pki.metadata(password, 0o600)
        require(re.fullmatch(rb"db-password=[A-Za-z0-9_~-]+\n?", password.read_bytes()), CUSTODY)
        expected = service_bytes(row, pair, password, self.grant["owners"][key])
        require(path.read_bytes() == expected and bootstrap.sha(binary.read_bytes()) == row["binarySha256"], CUSTODY)
        fields = ("Id", "LoadState", "ActiveState", "SubState", "FragmentPath", "DropInPaths",
                  "NeedDaemonReload", "InvocationID", "Job", "Result", "ExecMainStartTimestampMonotonic")
        raw = self.control("show", "--all", "--property=" + ",".join(fields))
        data = dict(line.split("=", 1) for line in raw.splitlines())
        running = data["ActiveState"] == "active"
        invocation = data["InvocationID"]
        require(data.keys() == set(fields) and data["Id"] == name and data["LoadState"] == "loaded"
                and data["FragmentPath"] == str(path) and data["NeedDaemonReload"] == "no"
                and not data["DropInPaths"] and not data["Job"] and data["Result"] == "success", RECONCILE)
        if not running:
            require(data["ActiveState"] == "inactive" and data["SubState"] == "dead"
                    and data["ExecMainStartTimestampMonotonic"] == "0" and not invocation, RECONCILE)
            return {}
        require(data["SubState"] == "running" and re.fullmatch("[0-9a-f]{32}", invocation), RECONCILE)
        return {"invocationId": invocation, "unitSha256": bootstrap.sha(expected)}

    def mutate(self, action, origin, guard):
        require("server" in self.spec and action in ("start", "create"), "IAM_READ_ONLY")
        if action == "start":
            require(not self.service(), DRIFT)
            probe_jdbc(self.spec["server"], self.spec["timeout"])
            guard()
            self.control("start")
        else:
            require(not self.provider.inventory(), DRIFT)
            self.provider.create(origin, guard)


def mandate(journal, operation, host):
    return promotion.record(journal / ("a2-mandate-" + digest({"operation": operation, "targetId": host})
                                       + ".json"), promotion.MANDATE)


def credential_bindings(journal, spec):
    """Pin the private objects used for provisioning without exporting secret bytes."""
    refs = sorted(c["secretRef"] for c in spec["iam"]["clients"].values() if "secretRef" in c)
    files = [journal / ("a2-iam-key-" + digest(ref)) for ref in refs]
    files.append(journal / ("a2-iam-db-" + digest(spec["server"]["database"]["migrationSecretRef"])))
    return digest([[pki.metadata(path, 0o600), bootstrap.sha(path.read_bytes())] for path in files])


def authority(journal, cfg, site, seed, installed, used):
    host = cfg["hostId"]
    kind = site["iam"]["kind"]
    managed = kind == "keycloak-ouf"
    operation = "iam-create" if managed else "iam-check"
    inputs = ("pki", "database") if managed else ("pki",)
    phases = ("plan", "apply") if managed else ("proof",)
    require(promotion.RESERVED[operation] == ("14", kind, inputs, phases), SCOPE)
    identity = promotion.identity(cfg, site, host)
    policy = mandate(journal, OP, host)
    spec = desired(site, host, policy)
    expected = {"contract": "ouf.a2-capability-mandate.v1", "decision": "APPROVED",
                **identity, "operation": OP, "targetId": host, "phase": phases[-1],
                "seedReceiptSha256": seed, "pkiReceiptSha256": installed,
                **{k: policy[k] for k in ("validFrom", "validUntil", "bindings")}}
    fact = None
    if managed:
        server = spec["server"]
        subject = {"kind": "database", "resourceId": server["databaseId"], "hostId": server["peer"]["hostId"]}
        fact = promotion.observation(journal, cfg, site, subject)
        promotion.verify_readback(journal, "database-check", subject, fact)
        if subject["hostId"] == host:
            # PKI has just replayed this producer against the live Engine.
            results = sorted(journal.glob("site-postgresql-*.result.json"))
            require(results, DB)
            producer = promotion.record(results[-1], DB)
            key = server["databaseId"]
            require(producer["status"] == "READY" and key in producer["readbacks"]
                    and digest(producer["readbacks"][key]) == fact["receiptSha256"]
                    and producer["resources"]["catalog"]["databases"][key]["instanceId"] == server["endpointId"], DB)
        expected["databaseProofSha256"] = digest(fact)
        used.add((fact["runId"], fact["runAttempt"], fact["jobId"]))
    matches(policy, expected, promotion.MANDATE)
    now = datetime.now(timezone.utc)
    if fact:
        promotion.current(fact, "observedAt", promotion.FACT, now)
    promotion.current(policy, "validFrom", promotion.MANDATE, now)
    pins = {**identity, "targetId": host, "operation": operation, "step": "14", "seedRef": cfg["seedRef"],
            "configSha256": digest(cfg), "mandateSha256": digest(policy), "desiredSha256": digest(spec),
            "iamSha256": digest(site["iam"]), "pkiReceiptSha256": installed,
            "prerequisitesSha256": digest([seed, installed, fact])}
    if managed:
        pins["credentialsSha256"] = credential_bindings(journal, spec)
    return pins, spec, policy


def foundation(inst, args, source, cfg, book):
    require(args.operation == OP and args.target_id == cfg["hostId"] and args.mode in ("plan", "apply"), SCOPE)
    prior = SimpleNamespace(**{**vars(args), "operation": pki.OP, "mode": "plan"})
    journal, cert_pins, grant, certificates, used = pki.authorize(inst, prior, source, cfg)
    material = pki.Material(inst, journal, certificates, grant, book)
    material.inputs("inspect")
    state = material.read()
    action, _, _, _, last = pki.history(inst.ROOT, journal, cert_pins, certificates, state, used, None)
    require(action in ("verify", "ready") and last and state["location"] == "installed", "IAM_TLS")
    site = promotion.record(journal / "a2-site.json", SCOPE)
    require(digest(site) == cfg["profileSha256"], DRIFT)
    pins, spec, policy = authority(journal, cfg, site, grant["seedReceiptSha256"], digest(last), used)
    runtime = Local(journal, spec, grant, book)

    def guard():
        matches(material.read(), state, DRIFT)
        matches(promotion.record(journal / "a2-site.json", SCOPE), site, DRIFT)
        matches(authority(journal, cfg, site, grant["seedReceiptSha256"], digest(last), set())[0], pins, DRIFT)
        matches(mandate(journal, pki.OP, cfg["hostId"]), grant, promotion.MANDATE)
        matches(mandate(journal, OP, cfg["hostId"]), policy, promotion.MANDATE)
        now = datetime.now(timezone.utc)
        for doc in (grant, policy):
            promotion.current(doc, "validFrom", promotion.MANDATE, now)

    return pins, spec, used, runtime, guard


def paths(root, journal, attempt):
    stem = f"site-iam-{attempt:08d}"
    return (journal / (stem + ".intent.json"), journal / (stem + ".result.json"),
            root.with_name(root.name + "-" + stem + ".closed.json"))


def reviewed(journal, plan, used):
    approval = promotion.record(journal / ("a2-review-" + plan["planSha256"] + ".json"), REVIEW)
    bootstrap.verify_review(approval, plan, REVIEW, contract=REVIEW_CONTRACT)
    require(used.isdisjoint(promotion.review_keys(approval)), REVIEW)
    return approval


def validate_realm(spec, row, origin):
    realm = spec["realm"]
    accounts = {user["serviceAccountClientId"]: user["id"] for user in realm["users"]}
    services = {c["id"]: accounts[c["clientId"]] for c in realm["clients"] if c["serviceAccountsEnabled"]}
    matches(row, {"id": realm["id"], "planSha256": origin, "configurationSha256": digest(realm),
                  "services": services}, DRIFT)


def validate_sample(spec, observed, phase):
    cases = spec["cases"]
    require(re.fullmatch(SHA, observed["evidenceSha256"]), DRIFT)
    matches(observed, {"contract": "ouf.iam-conformance.v1", "phase": phase, "clients": len(cases),
                       "subjects": len(cases) * 2, "tenants": len({c["tenant"] for c in cases.values()}),
                       "evidenceSha256": observed["evidenceSha256"]}, DRIFT)


def transition(spec, prior, observed, action, origin):
    """Only one new effect, no replacement of any previously sealed identity."""
    expected = dict(prior)
    if action == "start":
        unit = observed["service"]
        require(set(unit) == {"invocationId", "unitSha256"} and re.fullmatch(SHA, unit["unitSha256"])
                and re.fullmatch("[a-f0-9]{32}", unit["invocationId"]), DRIFT)
        expected["service"] = unit
    if action == "create" or (action == "active" and "server" not in spec):
        validate_realm(spec, observed["realm"], origin if "server" in spec else "external")
        expected["realm"] = observed["realm"]
    if action in ("active", "revoked"):
        validate_sample(spec, observed[action], action)
        expected[action] = observed[action]
        if action == "revoked":
            matches(observed[action], dict(prior["active"], phase="revoked"), DRIFT)
    matches(observed, expected, DRIFT)


def proposal(pins, spec, prior, before, action, attempt, previous, recovery):
    details = dict(recovery)
    if action in ("active", "revoked"):
        transition(spec, prior, before, action, None)
        effect = "PROOF"
    elif canonical(before) == canonical(prior):
        require(not recovery.get("confirmedSha256"), RECONCILE)
        effect = "ABSENT"
    else:
        require(recovery, RECONCILE)
        transition(spec, prior, before, action, recovery["resume_plan"])
        require(recovery.get("confirmedSha256", digest(before)) == digest(before), RECONCILE)
        effect = "CONFIRMED"
    doc = {"contract": "ouf.site-iam-plan.v1", **pins, "status": "PLANNED", "phase": "plan",
           "protectedPhase": "proof" if pins["operation"] == "iam-check" else "apply",
           "action": action, "effect": effect, "factsSha256": digest([pins, before]), "before": before, **details}
    return bootstrap.bind_attempt(doc, attempt, previous)


def receipt(intent, observed, finished, elapsed, uncertain):
    plan = intent["plan"]
    ready = plan["action"] == "revoked" and not uncertain
    status = "UNCERTAIN" if uncertain else "READY" if ready else "ISOLATED"
    facts = {k: v for k, v in plan.items() if k not in ("before", "protectedPhase")}
    result = {**facts, **{k: intent["review"][k] for k in ("reviewRef", "runId", "runAttempt", "jobId")},
              "contract": "ouf.install-receipt.v1", "phase": plan["protectedPhase"], "status": status,
              "startedAt": intent["startedAt"], "finishedAt": finished, "durationMs": elapsed,
              "intentSha256": digest(intent), "readbackSha256": digest(observed), "resources": observed,
              "artifacts": [], "migrations": [], "probes": []}
    if not uncertain:
        result["probes"] = [{"name": "iam-" + plan["action"], "status": "VERIFIED", "durationMs": elapsed}]
    if ready:
        result["suiteSha256"] = digest([plan["iamSha256"], observed["active"], observed["revoked"]])
    else:
        result["reasonCode"] = RECONCILE if uncertain else "IAM_PROOF_PENDING"
    return result


def history(root, journal, pins, spec, used):
    pending = set(journal.glob("site-iam-*")) | set(root.parent.glob(root.name + "-site-iam-*"))
    index = 0 if "server" in spec else 2
    previous, last, recovery, state, attempt = None, None, {}, {}, 1

    def take(path):
        require(path in pending, RECONCILE)
        pending.remove(path)
        return promotion.record(path, RECONCILE)

    while pending:
        require(index < len(ACTIONS), RECONCILE)
        action = ACTIONS[index]
        start, end, seal = paths(root, journal, attempt)
        intent = take(start)
        require(set(intent) == {"plan", "startedAt", "review"}, RECONCILE)
        before = intent["plan"]["before"]
        plan = proposal(pins, spec, state, before, action, attempt, previous, recovery)
        matches(intent["plan"], plan, RECONCILE)
        approval = reviewed(journal, plan, used)
        matches(intent["review"], approval, REVIEW)
        used.update(promotion.review_keys(approval))
        started = bootstrap.utc_timestamp(intent["startedAt"])
        result = take(end) if end in pending else None
        uncertain = result is None or result["status"] == "UNCERTAIN"
        observed = before
        if result is not None:
            matches(take(seal), bootstrap.closure(attempt, digest(result)), RECONCILE)
            elapsed, finish = result["durationMs"], result["finishedAt"]
            require(type(elapsed) is int and elapsed >= 0 and bootstrap.utc_timestamp(finish) >= started, RECONCILE)
            observed = result["resources"]
            if plan["effect"] != "ABSENT":
                matches(observed, before, DRIFT)
            if not uncertain or canonical(observed) != canonical(before):
                transition(spec, state, observed, action, plan.get("resume_plan", plan["planSha256"]))
            matches(result, receipt(intent, observed, finish, elapsed, uncertain), RECONCILE)
            previous = digest(result)
        if uncertain:
            recovery = {"resume_plan": plan.get("resume_plan", plan["planSha256"]),
                        "previousIntentSha256": digest(intent)}
            if plan["effect"] == "CONFIRMED" or canonical(observed) != canonical(before):
                recovery["confirmedSha256"] = digest(observed)
        else:
            state, last, recovery = observed, result, {}
            index += 1
        attempt += 1
    return index, state, attempt, previous, last, recovery


def observe(runtime, spec, prior, action):
    state = {}
    if "server" in spec:
        service = runtime.service()
        if service:
            state["service"] = service
        if action == "start":
            return state
        matches(service, prior["service"], DRIFT)
    realm = runtime.provider.inventory()
    if realm:
        state["realm"] = realm
    if action == "create":
        return state
    require(realm, DRIFT)
    if "realm" in prior:
        matches(realm, prior["realm"], DRIFT)
    active = prior.get("active")
    if active:
        state["active"] = active
    state[action] = suite.sample(runtime.provider, spec["iam"], spec["cases"], active=active)
    return state


def read_receipt(root, journal, site, cfg, policy, used):
    """15 calls this under the same lock, with the current seed and PKI evidence."""
    require(digest(site) == cfg["profileSha256"], DRIFT)
    pins, spec, _ = authority(journal, cfg, site, policy["seedReceiptSha256"], policy["pkiReceiptSha256"], used)
    index, _, _, previous, last, recovery = history(root, journal, pins, spec, used)
    require(index == len(ACTIONS) and not recovery and last["status"] == "READY"
            and previous == policy["iamReceiptSha256"], RECONCILE)
    return last


def execute(inst, args, source, cfg, book):
    journal = Path(cfg["paths"]["journal"])
    bootstrap.private_dir(journal, 0)
    pins, spec, used, runtime, recheck = foundation(inst, args, source, cfg, book)
    index, prior, attempt, previous, last, recovery = history(inst.ROOT, journal, pins, spec, used)
    require(args.resume_plan_sha256 == recovery.get("resume_plan") or
            (not recovery and last and args.resume_plan_sha256 == last.get("resume_plan")), RECONCILE)
    complete = index == len(ACTIONS)
    action = "revoked" if complete else ACTIONS[index]
    before = observe(runtime, spec, prior, action)
    recheck()
    retry = args.mode == "apply" and last and args.plan_sha256 == last["planSha256"] and not recovery
    if complete:
        matches(before, prior, DRIFT)
        require(args.mode == "plan" or retry, DRIFT)
        return {"status": "UNCHANGED", "planSha256": last["planSha256"],
                "previousReceiptSha256": previous, "readbackSha256": digest(before)}
    plan = proposal(pins, spec, prior, before, action, attempt, previous, recovery)
    if args.mode == "plan":
        return plan
    require(args.plan_sha256 == plan["planSha256"], DRIFT)
    review = reviewed(journal, plan, used)
    start, end, seal = paths(inst.ROOT, journal, attempt)
    started, tick = datetime.now(timezone.utc), time.monotonic_ns()
    intent = {"plan": plan, "review": review, "startedAt": started.isoformat()}
    recheck()
    bootstrap.append_record(inst, start, intent)

    def guard():
        matches(promotion.record(start, RECONCILE), intent, RECONCILE)
        matches(reviewed(journal, plan, used), review, REVIEW)
        recheck()

    observed = before
    try:
        origin = plan.get("resume_plan", plan["planSha256"])
        if plan["effect"] == "ABSENT":
            matches(observe(runtime, spec, prior, action), before, DRIFT)
            def before_write():
                if action == "create":
                    matches(runtime.service(), prior["service"], DRIFT)
                guard()

            runtime.mutate(action, origin, before_write)
        candidate = observe(runtime, spec, prior, action)
        transition(spec, prior, candidate, action, origin)
        if plan["effect"] != "ABSENT":
            matches(candidate, before, DRIFT)
        observed = candidate
        guard()
        uncertain = False
    except Exception:
        uncertain = True
    finished = datetime.now(timezone.utc)
    require(finished >= started, RECONCILE)
    result = receipt(intent, observed, finished.isoformat(), (time.monotonic_ns() - tick) // 1_000_000, uncertain)
    bootstrap.append_record(inst, end, result)
    bootstrap.root_tree(seal.parent)
    closed = bootstrap.closure(attempt, digest(result))
    pki.write_file(seal, canonical(closed))
    inst.sync_dir(seal.parent)
    matches(promotion.record(seal, RECONCILE), closed, RECONCILE)
    require(not uncertain, RECONCILE)
    return result


def load(blob):
    global suite, keycloak
    protocol = ModuleType("a2_iam_suite")
    adapter = ModuleType("a2_keycloak")
    adapter.suite = protocol
    for name, module in (("suite", protocol), ("keycloak", adapter)):
        path = "iam_conformance/" + name + ".py"
        exec(compile(blob(path), path, "exec"), vars(module))
    suite, keycloak = protocol, adapter


def run(inst, args, source, cfg):
    def blob(name):
        return subprocess.check_output(
            ["/usr/bin/git", "-C", str(inst.REPO), "cat-file", "blob", cfg["deployCommit"] + ":tools/" + name],
            env={"PATH": "/usr/bin:/bin", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"},
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        load(blob)
    except Exception:
        raise bootstrap.Invalid(SCOPE, FIELD) from None
    try:
        with networks.dependencies(inst, cfg), pki.renewal(
                inst.REPO / "tools/cert_autorenew", lambda name: blob("cert_autorenew/" + name)) as book:
            result = execute(inst, args, source, cfg, book)
    except bootstrap.Invalid:
        raise
    except suite.Denied as error:
        raise bootstrap.Invalid(str(error), FIELD) from None
    except Exception:
        raise bootstrap.Invalid(SCOPE, FIELD) from None
    print(canonical(result).decode())

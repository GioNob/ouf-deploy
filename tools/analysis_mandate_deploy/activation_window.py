"""Publish and retire the D-131 exception on the approved activation frame."""

import json
import os
from pathlib import Path
import re
import time

from . import approval, authority_absence as evidence, firewall, profile
from .authority_inventory import command, decode, digest, read, require, sha
from .pki import private_path
from .rollback_window import SQL, WRITER_IDENTITY


OPEN_GATES = {"listenerImageGoverned", "mcpToGatewayMtls", "gatewayToAuthorizationMtls",
              "authorizationBootAndLiveAcl", "networkDenials", "d080Return"}
CLOSED_GATES = {"authorizationBootAndLiveFence", "authorizationOptInDisabled", "persistentMcpDisabled",
                "drained", "batchClaimsDenied", "legacyClaimsDenied", "noInteractiveFallback"}
PHASES = ("schools", "second-csv")


def validate(spec, nodes):
    bindings = {"runner", "journal", "fragment", "bootRuleset", "effectiveProfile", "d080Receipt"}
    require(evidence.fields(spec, bindings | {"runnerSha256", "bindingsSha256", "writer", "closedProfileSha256",
                                              "closedNodes", "d080ReceiptSha256"}),
            "PUBLICATION_PLAN")
    require(all(evidence.posix(spec[key]) for key in bindings)
            and len({spec[key] for key in bindings}) == len(bindings)
            and all(evidence.pin(spec[key]) for key in
                    ("runnerSha256", "bindingsSha256", "closedProfileSha256", "d080ReceiptSha256")),
            "PUBLICATION_PLAN")
    closed = spec["closedNodes"]
    require(evidence.fields(closed, set(nodes)), "CLOSURE_TOPOLOGY")
    for name, node in closed.items():
        evidence.validate_node(node)
        active = nodes[name]
        retained = active.get("retainedPredecessors", {})
        require(all(node[key] == active[key] for key in ("machineSha256", "transport"))
                and evidence.service_roles(node) == evidence.service_roles(active)
                and retained.items() <= node.get("retainedPredecessors", {}).items()
                and all(node["containers"][name] == active["containers"][name] for name in retained.values()),
                "CLOSURE_TOPOLOGY")
    writer = spec["writer"]
    require(evidence.fields(writer, {"service", "systemIdentifier", "databaseOid"})
            and evidence.named(writer["service"])
            and all(isinstance(writer[key], str) and re.fullmatch(r"[1-9][0-9]{0,19}", writer[key])
                    for key in ("systemIdentifier", "databaseOid")), "PUBLICATION_WRITER")


class Window:
    def __init__(self, plan, args):
        require("publication" in plan, "PUBLICATION_PLAN_REQUIRED")
        self.plan, self.args = plan, args
        self.spec = plan["publication"]
        self.pin = approval.plan_pin(plan)
        raw = read(private_path(args.profile))
        require(sha(raw) == plan["profileSha256"], "PROFILE_DRIFT")
        self.document = decode(raw)
        self.journal = Path(self.spec["journal"])
        private_path(self.journal.parent, directory=True)
        self.state = None

    def current(self):
        evidence.unchanged(self.plan, self.args.plan, self.args.approval, self.args.profile)
        return approval.remaining(self.args.approval, self.args.plan, self.plan, evidence.OPERATION)

    def effective(self, enabled):
        path = private_path(self.spec["effectiveProfile"])
        require(path != private_path(self.args.profile), "EFFECTIVE_PROFILE_ALIAS")
        raw = read(path)
        expected = self.plan["profileSha256"] if enabled else self.spec["closedProfileSha256"]
        require(sha(raw) == expected, "EFFECTIVE_PROFILE_DRIFT")
        document = decode(raw)
        require(document == self.document | {"batchOptIn": enabled}
                and document["batchOptIn"] is enabled, "EFFECTIVE_PROFILE_DRIFT")
        return expected

    def frame(self, receipt_sha, rows):
        return digest({"planSha256": self.pin, "nodes": rows, "absenceSha256": receipt_sha,
                       "profileSha256": self.plan["profileSha256"], "bindingsSha256": self.spec["bindingsSha256"]})

    def record(self, **fields):
        self.state = {**(self.state or {}), "planSha256": self.pin, **fields}
        firewall.persist(self.journal, json.dumps(self.state, sort_keys=True).encode("ascii") + b"\n")

    def load(self):
        self.state = decode(read(private_path(self.journal)))
        require(self.state["planSha256"] == self.pin, "PUBLICATION_JOURNAL_DRIFT")

    def owner(self, phase, frame, timeout=30):
        runner = private_path(self.spec["runner"])
        require(sha(read(runner)) == self.spec["runnerSha256"], "PUBLICATION_RUNNER_DRIFT")
        request = {"phase": phase, "planSha256": self.pin, "frameSha256": frame}
        response = decode(command(str(runner), phase, str(self.args.plan),
                                  data=json.dumps(request).encode("ascii"), timeout=timeout,
                                  lock_fd=int(os.environ["D104_WINDOW_LOCK_FD"])))
        require(sha(read(runner)) == self.spec["runnerSha256"]
                and isinstance(response, dict) and all(response.get(k) == v for k, v in request.items()),
                "PUBLICATION_OBSERVATION_DRIFT")
        return {key: value for key, value in response.items() if key not in request}

    def writer(self, *, close=False):
        writer = self.spec["writer"]
        argv = ("psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1",
                "-v", f"system_identifier={writer['systemIdentifier']}",
                "-v", f"database_oid={writer['databaseOid']}",
                "--dbname", f"service={writer['service']}", "--file", "-")
        if close:
            identity = WRITER_IDENTITY.encode("ascii")
            readback = (SQL / "read-mcp-fence.sql").read_bytes()
            exists = (b"SELECT pg_catalog.to_regprocedure('ouf_mcp.d104_block_batch_write()') IS NOT NULL AND "
                      b"pg_catalog.to_regprocedure('ouf_mcp.d104_block_batch_legacy_task()') IS NOT NULL AS installed\n"
                      b"\\gset\n\\if :installed\n" + readback + b"\n\\else\nSELECT false;\n\\endif\n")
            observed = command(*argv, data=identity + exists, timeout=25).splitlines()
            if observed != [b"1", b"t"]:
                require(observed == [b"1", b"f"], "PUBLICATION_SQL_UNPROVEN")
                script = identity + (SQL / "fence-mcp.sql").read_bytes() + identity + readback
                require(command(*argv, data=script, timeout=25).splitlines() == [b"1", b"1", b"t"],
                        "PUBLICATION_SQL_UNPROVEN")
            return sha(readback)
        sql = (SQL / "read-new-analyses-gate.sql").read_bytes()
        require(command(*argv, data=sql, timeout=25).splitlines() == [b"t"], "PUBLICATION_SQL_UNPROVEN")
        return sha(sql)

    def gateway(self, operation, **kwargs):
        if "bindings" in self.state:
            bindings = self.state["bindings"]
            require(digest(bindings) == self.spec["bindingsSha256"], "PUBLICATION_BINDINGS_DRIFT")
            environ = {ref: bindings[key] for key, ref in self.document["references"].items()}
        else:
            # Journals written before bindings were recorded can still use the approved environment.
            environ = os.environ
        values, links = profile.resolve(self.document, environ)
        require(digest(values) == self.spec["bindingsSha256"], "PUBLICATION_BINDINGS_DRIFT")
        firewall.fence(operation, "gateway", values, links["gateway"],
                       Path(self.spec["fragment"]), Path(self.spec["bootRuleset"]), **kwargs)

    def begin(self):
        approval.approved_interval(self.args.approval, self.args.plan, self.plan, evidence.OPERATION)
        require(not self.journal.exists() and not self.journal.is_symlink(), "PUBLICATION_ALREADY_ATTEMPTED")
        self.values, _ = profile.resolve(self.document, os.environ)
        require(digest(self.values) == self.spec["bindingsSha256"], "PUBLICATION_BINDINGS_DRIFT")
        self.record(status="CHECKING", completed=[], bindings=self.values)

    def publish(self, receipt, rows, reread):
        require(self.document["batchOptIn"] is True, "BATCH_OPT_IN_NOT_ACTIVE")
        effective = self.effective(True)
        frame = self.frame(receipt["receiptSha256"], rows)
        d080_path = private_path(self.spec["d080Receipt"])
        d080 = sha(read(d080_path))
        require(d080 == self.spec["d080ReceiptSha256"], "D080_RECEIPT_DRIFT")
        timeout = min(30, self.current(), receipt["expiresAt"] - time.time())
        require(timeout > 0, "ABSENCE_EVIDENCE_EXPIRED")
        gates = self.owner("verify-open", frame, timeout=timeout)
        require(gates == {**dict.fromkeys(OPEN_GATES, True),
                          "activeProfileSha256": effective, "d080ReceiptSha256": d080, "batchOptIn": True}
                and all(gates[key] is True for key in OPEN_GATES | {"batchOptIn"}), "PUBLICATION_GATES_UNPROVEN")
        sql = self.writer()

        def authorize(active):
            final_rows = reread()
            require(final_rows == rows, "PUBLICATION_FRAME_DRIFT")
            evidence.verify(receipt, self.plan, final_rows, time.time())
            require(sha(read(d080_path)) == d080, "D080_RECEIPT_DRIFT")

            def fresh():
                self.effective(True)
                remaining = min(self.current(), receipt["expiresAt"] - time.time())
                require(remaining > 0, "ABSENCE_EVIDENCE_EXPIRED")
                return remaining

            fresh()
            proof = {"frameSha256": frame, "absenceSha256": receipt["receiptSha256"], "gates": gates,
                     "sqlSha256": sql, "fragmentSha256": sha(active), "checkedAt": int(time.time())}
            sealed = {**proof, "verificationSha256": digest(proof)}
            self.record(status="PUBLISHING", verification=sealed)

            def consume():
                state = decode(read(private_path(self.journal)))
                require(state == self.state and state["verification"] == sealed, "PUBLICATION_VERIFICATION_DRIFT")
                return fresh()

            consume()
            return consume

        self.gateway("open", authorize_open=authorize)
        self.record(status="OPEN")

    def missing_bindings(self):
        return sorted(key for key, ref in self.document["references"].items()
                      if key not in profile.signing.SIGNING_ENV and not os.environ.get(ref))

    def close(self, reason):
        verification = self.state.get("verification", {})
        frame = verification.get("frameSha256", self.pin)
        missing = self.missing_bindings()
        results = {}

        def recover(key, action):
            try:
                action()
            except evidence.ERRORS:
                results[key] = False
            else:
                results[key] = True

        # Closure remains authorized by the recorded attempt, even after the opening window expires.
        recover("closureJournal", lambda: self.record(status="CLOSING", reason=reason))
        recover("gatewayFence", lambda: self.gateway("close", guard=lambda: firewall.NFT_TIMEOUT))
        recover("siteOptInAndAuthorizationFence", lambda: require(self.owner("close", frame) == {},
                                                                  "CLOSURE_APPLY_UNPROVEN"))
        recover("sqlFence", lambda: self.writer(close=True))

        def read_closed():
            observed = self.owner("verify-closed", frame)
            effective = self.effective(False)
            require(evidence.fields(observed, CLOSED_GATES | {"batchOptIn", "offProfileSha256"})
                    and all(observed[key] is True for key in CLOSED_GATES) and observed["batchOptIn"] is False
                    and observed["offProfileSha256"] == effective, "CLOSURE_READBACK_UNPROVEN")
            results["offProfileSha256"] = observed["offProfileSha256"]
            rows = evidence.observations({**self.plan, "nodes": self.spec["closedNodes"]})
            evidence.check_live_mcp(rows, enabled=False)
            evidence.absence_rows(rows)

        recover("siteReadback", read_closed)
        recover("gatewayReadback", lambda: self.gateway("verify"))
        passed = all(value is not False for value in results.values())
        closure = {"checks": results, "checkedAt": int(time.time()), "reason": reason, "frameSha256": frame,
                   "planSha256": self.pin, "verificationSha256": verification.get("verificationSha256"),
                   "missingBindings": missing}
        self.record(status="CLOSED" if passed else "CLOSURE_HELD",
                    closure={**closure, "receiptSha256": digest(closure)})
        require(passed, "CLOSURE_UNPROVEN")

    def next_csv(self):
        if self.state["status"] != "CLOSED" and self.missing_bindings():
            self.close("BINDINGS_MISSING")
            return
        require(self.state["status"] == "OPEN" and len(self.state["completed"]) < len(PHASES),
                "D129_WINDOW_NOT_OPEN")
        phase = PHASES[len(self.state["completed"])]
        try:
            self.current()
            proof = self.state["verification"]
            frame = proof["frameSha256"]
            self.effective(True)
            rows = evidence.observations(self.plan)
            evidence.absence_rows(rows)
            require(self.frame(proof["absenceSha256"], rows) == frame, "PUBLICATION_FRAME_DRIFT")
            self.gateway("verify-open")
            timeout = self.current()
            self.record(status="CSV_RUNNING", phase=phase)
            result = self.owner(phase, frame, timeout=min(3600, timeout))
            require(evidence.fields(result, {"csvSha256", "analysisId", "mandates", "auditVerified", "csvToGraph"})
                    and evidence.pin(result["csvSha256"]) and evidence.pin(result["analysisId"])
                    and type(result["mandates"]) is int and result["mandates"] == 1
                    and result["auditVerified"] is True and result["csvToGraph"] is True
                    and all(result[key] != previous[key] for key in ("csvSha256", "analysisId")
                            for previous in self.state["completed"]), "D129_CSV_GATE_UNPROVEN")
            self.current()
            self.record(status="CSV_VERIFIED", completed=[*self.state["completed"], result])
            if phase == "second-csv":
                self.close("TWO_CSV_COMPLETE")
            else:
                self.record(status="OPEN")
        except BaseException:
            if self.state["status"] not in {"CLOSED", "CLOSURE_HELD", "CLOSING"}:
                self.close("GATE_FAILED")
            raise

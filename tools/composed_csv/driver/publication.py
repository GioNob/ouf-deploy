"""Verifiche dei passi 3–5. Nessuna chiamata a endpoint interni."""
from collections import Counter

from .common import digest, fingerprint, parse, require, sha, uuid

from .evidence import WHITESPACE, csv_rows


def oracle_check(raw, plan, oracle):
    require(oracle and oracle["fileHash"] == digest(raw), "oracolo assente o riferito ad altri byte")
    require(oracle["delimiter"] in (";", ",") and all(type(oracle[k]) is int for k in ("rows", "represented", "count"))
            and all(type(i) is int for i in oracle["excluded"])
            and 0 < oracle["count"] <= oracle["represented"] <= oracle["rows"], "oracolo non valido")
    header, rows = csv_rows(raw, oracle["delimiter"])
    require(header == [leaf["field"] for leaf in plan["leaves"]], "dialetto oracolo discordante")
    residual = [g for g in plan["groups"] if not g["when"]]
    require(len(residual) <= 1, "gruppi residuali ambigui")
    excluded, reasons = [], Counter()
    distributions = {leaf["field"]: Counter() for leaf in plan["leaves"] if leaf["action"] == "INCLUDE"}
    n = 0
    for n, row in enumerate(rows, 1):
        matches = [g for g in plan["groups"] if g["when"] and
                   all(row[c["field"]] in c["in"] for c in g["when"])] or residual
        require(len(matches) == 1, "riga senza gruppo univoco")
        group = matches[0]
        if group["action"] == "EXCLUDE":
            excluded.append(n)
            reasons[group["reason"]] += 1
        else:
            require(group["action"] == "INCLUDE", "azione del gruppo sconosciuta")
            for name, counts in distributions.items():
                value = row[name].strip(WHITESPACE)
                if value:
                    counts[fingerprint(value)] += 1
    require(n == oracle["rows"] and n - len(excluded) == oracle["represented"]
            and excluded == oracle["excluded"], "conteggi o indici esclusi discordanti dall’oracolo")
    return reasons, distributions


def check_measures(outcome, expected):
    measures = {m["field"]: m for m in outcome["measures"]}
    require(len(measures) == len(outcome["measures"]) and expected.keys() == measures.keys(),
            "misure del lotto incomplete o duplicate")
    for name, counts in expected.items():
        measure = measures[name]
        buckets = measure["distribution"]
        require(all(type(measure[k]) is int for k in ("observations", "missing", "distinct"))
                and measure["observations"] == counts.total()
                and measure["missing"] == outcome["represented"] - counts.total()
                and measure["distinct"] == len(buckets) == len(counts)
                and all(type(b["count"]) is int for b in buckets)
                and {b["bucketHash"]: b["count"] for b in buckets} == counts,
                "distribuzione del campo discordante dal CSV")


def check_outcome(outcome, args, oracle, expected, model):
    excluded, distributions = expected
    require(outcome["results"] == [], "risultati differiti incompatibili con COMPLETE CSV")
    require(type(outcome["duplicateRows"]) is int and outcome["duplicateRows"] == 0
            and type(outcome["handoffCount"]) is int and outcome["handoffCount"] >= outcome["represented"],
            "duplicati o handoff insufficienti per COMPLETE CSV")
    body = {k: v for k, v in outcome.items() if k != "outcomeHash"}
    require(outcome["status"] == "COMPLETE" and outcome["blocks"] == []
            and fingerprint(body) == outcome["outcomeHash"],
            "outcome incompleto o impronta discordante")
    lot = outcome["lot"]
    scope = lot["scope"]
    require(scope["tenant"] == model["tenant"] and lot["revision"] == model["revision"]
            and scope["sourceId"] == args["sourceId"] and scope["typeCode"] == args["canonicalType"]
            and scope["bundleRef"] == args["publicationRef"], "outcome di altra pubblicazione")
    check_measures(outcome, distributions)
    entries = outcome["excluded"]
    require(all(type(e["count"]) is int and e["count"] > 0
                for e in entries) and len(entries) == len(excluded)
            and {e["reason"]: e["count"] for e in entries} == excluded
            and all(type(outcome[k]) is int and outcome[k] == oracle[k] for k in ("rows", "represented")),
            "esclusioni o conteggi del lotto discordanti")
    return outcome_reference(lot, outcome["outcomeHash"])


def outcome_reference(lot, outcome_hash):
    require(type(lot["sequenceNo"]) is int and lot["sequenceNo"] > 0, "progressivo lotto non valido")
    return dict(lotId=uuid(lot["lotId"]), sequenceNo=lot["sequenceNo"],
                visibleHash=fingerprint(["visible", outcome_hash]))


class Publication:
    def __init__(self, report, oracle, outcome_file):
        self.report, self.oracle, self.outcome_file = report, oracle, outcome_file
        self.approved = self.installed = False
        self.selector = None
        self.executing = False

    def confirm(self, gateway, challenge, session, raw):
        card = session["card"]
        self.expected = oracle_check(raw, card["rowModel"]["plan"], self.oracle)
        self.model = card["rowModel"]
        self.report.passed("righe del piano")
        self.report.finish()
        self.report.start(3)
        reply = gateway.confirm(challenge, session)
        progress = card["progress"]
        require(reply.get("challengeId", challenge) == challenge and reply["state"] == "APPROVED"
                and reply["lockVersion"] == card["lockVersion"] + 1
                and all(reply[k] == progress[k] for k in ("onboardingVersionId", "sourceId", "basisHash",
                                                         "configurationHash", "receiptRef", "revision", "profileHash")),
                "conferma THS non riferita a R2")
        self.report.passed("approvazione")
        self.approved = True
        self.report.current["fingerprints"].update(configurationHash=reply["configurationHash"],
                                                   basisHash=reply["basisHash"])
        self.report.current["observed"].append("APPROVED")
        return reply

    def observe(self, obs):
        data = obs.get("data", obs)
        status = data.get("status", data.get("state"))
        if not self.approved:
            require(status not in ("APPROVED", "PUBLISHED", "INSTALLED", "AUTHORIZED", "RUNNING", "DELIVERED", "VISIBLE")
                    and not any(data.get(k) for k in ("grant", "publicationRef", "lotId", "ingestionRunId")),
                    "lotto senza approvazione THS")
            return
        if status == "INSTALLED" and not self.installed:
            self.installed = True
            self.report.passed("installazione", 3)
            self.report.steps[2]["observed"].append(status)
            if not self.executing:
                self.report.finish()
                self.execution()

    def execution(self):
        if not self.executing:
            self.executing = True
            self.report.start(4)
            self.report.current["expectedCounts"] = {k: self.oracle[k] for k in ("rows", "represented")}
            self.report.current["fingerprints"]["excludedOrdinals"] = fingerprint(self.oracle["excluded"])

    def search(self, args, identity):
        require(self.approved and identity and (args["sourceId"], args["practiceRef"]) == identity[:2]
                and args["publicationRef"] and args["canonicalType"], "ricerca senza conferma della pratica")
        self.execution()
        if self.selector is not None:
            require(all(self.selector[k] == args[k] for k in ("canonicalType", "publicationRef")),
                    "selettori UDP cambiati")
            return
        self.selector = args
        self.pinned = None
        self.report.passed("selettore della pubblicazione")
        if self.outcome_file is not None:
            self.report.current["checks"]["outcome fornito"] = "NON ESEGUITO"
            self.report.exchange("lot-outcome", "banco", "driver")
            outcome = parse(self.outcome_file.read_bytes())
            self.report.record(outcome, *outcome.get("anomalies", []))
            self.pinned = check_outcome(outcome, args, self.oracle, self.expected, self.model)
            self.report.current["fingerprints"]["outcomeHash"] = outcome["outcomeHash"]
            self.report.passed("outcome fornito")
        self.report.current["fingerprints"]["publication"] = fingerprint(args["publicationRef"])
        self.report.current["canonicalType"] = args["canonicalType"]
        self.report.finish()
        self.report.start(5)
        self.report.current.update(expectedCount=self.oracle["count"], outcomeCompared=False)
        if self.pinned:
            self.report.passed("esecuzione ed esclusioni effettive")

    def receipt(self, body, step):
        receipt = {k: v for k, v in body.items() if k != "next"}
        require(step["action"] == "DONE" and step.get("outcome") == "SUCCEEDED"
                and receipt["state"] == "VISIBLE" and receipt["publicationRef"] == self.selector["publicationRef"]
                and type(receipt["sequenceNo"]) is int and receipt["sequenceNo"] > 0
                and type(receipt["count"]) is int and receipt["count"] == self.oracle["count"] > 0,
                "lettura UDP non positiva, pubblicazione o conteggio discordante")
        current = self.report.current
        current["fingerprints"].update(publication=fingerprint(receipt["publicationRef"]),
                                       lot=fingerprint(uuid(receipt["lotId"])), visibleHash=sha(receipt["visibleHash"]))
        current["observed"].append(dict(state="VISIBLE", count=receipt["count"], sequenceNo=receipt["sequenceNo"]))
        self.report.passed("ricevuta UDP")
        if self.pinned:
            current["outcomeCompared"] = True
            require(all(receipt[k] == v for k, v in self.pinned.items()),
                    "lotto, progressivo o visibleHash discordante dall'outcome")
            self.report.passed("generazione")
        self.report.finish()
        self.report.passed("visibilità", 4)

        if not self.installed:
            # wt-110 LotServing.generation condiziona la ricevuta a INSTALLED
            # e PROMOTED sulla stessa pubblicazione e pratica.
            publication = self.report.steps[2]
            publication["observed"].append("Installazione comprovata dalla lettura UDP della generazione")
            publication["fingerprints"]["publication"] = current["fingerprints"]["publication"]
            self.report.passed("installazione", 3)

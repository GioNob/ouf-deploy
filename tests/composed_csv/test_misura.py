import json
import subprocess
import sys
import time
from pathlib import Path

from tools.composed_csv.driver.evidence import Report
from tools.composed_csv.driver.mcp import Gateway, READ


def test_partial(monkeypatch, tmp_path):
    clock = [0]
    def advance(seconds):
        clock[0] += seconds

    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(time, "sleep", advance)
    report = Report()
    token = tmp_path / "token"
    token.write_text("test")

    def transport(cfg, method, path, headers, body, timeout):
        advance(.125)
        return dict(jsonrpc="2.0", id=json.loads(body)["id"],
                    result=dict(structuredContent={"next": dict(action="POLL")}))

    gateway = Gateway(dict(limits=dict(seconds=30, timeout=5, requests=3), bearerFile=token, gateway="https://gateway.test"),
                      report, transport)
    gateway.tools.add(READ)
    gateway.call(READ, {"private": "secret"})
    report.sleep(2)
    report.finish()
    advance(.0006)
    report.start(2)
    with report.human():
        advance(3)
        report.exchange("review.access", "THS", "driver")
        with report.measure("thsHttpMs"):
            advance(.5)
        report.sleep(1)
    report.finish("ERROR", "stop")
    result = report.summary()
    first, second = result["phases"]
    assert sum(p["elapsedMs"] for p in result["phases"]) == result["totalMs"] == 6626
    assert first["calls"] == first["polls"] == 1
    assert first["callMs"] == 125 and first["machineWaitMs"] == 2000
    assert second["humanWaitMs"] == 3000 and second["machineWaitMs"] == 1000
    assert second["thsHttpMs"] == 500
    entry = report.steps[0]["exchanges"][-1]
    assert entry["phase"] == first["name"] and entry["action"] == "POLL"
    assert entry["operation"] == READ and entry["callMs"] == 125
    assert "secret" not in json.dumps(report.steps)


def test_compare(tmp_path, monkeypatch):
    clock = [0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    sessions = []
    for rows in (240, 1000):
        session = tmp_path / str(rows)
        session.mkdir()
        sessions.append(session)
        report = Report()
        for number in range(1, 6):
            if number > 1:
                report.start(number)
            clock[0] += rows / 1000
            report.finish()
        (session / "esito.json").write_text(json.dumps(dict(rows=rows, **report.summary())))
    script = Path(__file__).resolve().parents[2] / "tools/composed_csv/banco.py"
    out = subprocess.check_output([sys.executable, "-B", script, "--config", tmp_path / "missing",
                                   "misura", *sessions], text=True)
    totals = [line.split()[:3] for line in out.splitlines() if "Totale" in line]
    assert totals == [["240", "Totale", "1200"], ["1000", "Totale", "5000"]]
    assert out.count("UDP") == 2

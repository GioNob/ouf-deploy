"""Offline contract between the executor environment and the reviewed shell runbooks."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from string import Template
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools" / name) for name in
                ("privileged_executor", "semantic_provider_r3", "semantic_application_cutover")]
sys.path.insert(0, str(ROOT / "tools"))
import pipeline
import runbooks
import store

BOOKS = ROOT / "ops/vps"
PROFILE = {"C_R3_INPUTS": "/profile/inputs.json", "C_R3_INPUTS_SHA256": "a" * 64,
           "C_INSTALLATION_PROFILE": "/profile/install.json", "C_INSTALLATION_PROFILE_SHA256": "b" * 64}
STAMP = "c" * 64


def assignment(script, name):
    value, = re.findall(r"^\s*" + name + r"=(.+)$", script, re.M)
    return value.strip('"')


class RunbookPaths(unittest.TestCase):
    def test_quota_without_autostart(self):
        sources = {name: STAMP for name in ("tools/semantic_provider_routes/quota_migration.py",
                                            "tools/semantic_provider_r3/operate.py")}
        books = Mock()
        books.binding.return_value.read_bytes.return_value = "".join(
            f"  fetch {name} {stamp}\n" for name, stamp in sources.items()).encode()
        row = dict(status="QUOTA_PREFLIGHT_READY", inputsSha256=STAMP, pending=[], startSources=sources)
        with tempfile.TemporaryDirectory() as tmp, patch.object(runbooks, "quota_effect", return_value=row):
            root, unit = Path(tmp) / "etc/boot", Path(tmp) / "units/boot.service"
            root.parent.mkdir()
            unit.parent.mkdir()
            with patch.multiple(runbooks, AUTOSTART_ROOT=root, AUTOSTART_UNIT=unit):
                plan = runbooks.quota_preflight(books, 47)
                self.assertEqual(plan["autostart"], "ABSENT")
                books.quota_review = plan
                env = runbooks.quota_review(books, "issue", False)
                self.assertEqual(json.loads(env["OUF_R3_T2_QUOTA_REVIEW"]), dict(inputsSha256=STAMP, pending=[]))
                cut = SimpleNamespace(books=books, forward=True,
                                      cfg={"semanticT2Base": {"releases": {"46": {"quotaPair": {"origin": 46}}}}})
                with patch.object(pipeline, "drain_before_stop") as drain, patch.object(
                        runbooks, "quota_start_sources", side_effect=["ABSENT", "INSTALLED"]):
                    with self.assertRaisesRegex(runbooks.Held, "R3_QUOTA_PREFLIGHT_DRIFT"):
                        pipeline.pair_drain(cut, dict(sequence=47, quotaPreflight=plan), 46, None)
                    drain.assert_called_once()
                wants = unit.parent / "multi-user.target.wants"
                wants.mkdir()
                unit.touch()
                for target in (FileNotFoundError(), "/altrove/boot.service"):
                    with self.subTest(target=target), patch.object(runbooks, "autostart_link", side_effect=[target]):
                        with self.assertRaisesRegex(runbooks.Held, "R3_AUTOSTART_LINK_DRIFT") if isinstance(
                                target, str) else self.assertRaises(FileNotFoundError):
                            runbooks.autostart_absent(unit, root)
                for target in (str(unit), "../boot.service"):
                    with patch.object(runbooks, "autostart_link", return_value=target):
                        self.assertFalse(runbooks.autostart_absent(unit, root))
                unit.unlink()
                for residue in (unit, root, root.with_name("boot.retained-old"),
                                unit.with_suffix(".service.d"), unit.with_name(unit.name + "~"), wants / unit.name):
                    with self.subTest(residue=residue):
                        residue.touch()
                        with self.assertRaisesRegex(runbooks.Held, "INSTALL_R3_AUTOSTART"):
                            runbooks.quota_preflight(books, 47)
                        residue.unlink()
                if os.name == "posix":
                    for link in (root, unit, unit.with_name(unit.name + "~"), wants / unit.name):
                        with self.subTest(link=link):
                            link.symlink_to(root.parent / "missing")
                            with self.assertRaisesRegex(runbooks.Held, "INSTALL_R3_AUTOSTART"):
                                runbooks.quota_preflight(books, 47)
                            link.unlink()

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = dict(probe=PROFILE, queue={}, socket="fixture", installRoot=str(self.root),
                           originalProfile={"containerName": "fixture"})
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(runbooks, "save"))
        # Windows fixtures use ordinary regular files. Linux also exercises native open flags.
        for flag in ("O_NONBLOCK", "O_NOFOLLOW"):
            if not hasattr(os, flag):
                self.enterContext(patch.object(os, flag, 0, create=True))

    def test_v38_uses_the_v37_checks_and_signature(self):
        for op in ("issue", "upgrade"):
            with self.subTest(op=op):
                previous = (BOOKS / f"r3-{op}-v37.sh").read_text(encoding="utf-8")
                expected = re.sub(r"\bv37\b|\b37\b", lambda match: match[0][:-2] + "38", previous)
                expected = expected.replace("supersedes 36", "supersedes 37")
                # Keep the whole-file comparison, including the exact quota-only prologue.
                setup = "set -euo pipefail\numask 077\n\n"
                header, body = expected.split(setup, 1)
                controller_args = "issuer" if op == "issue" else "upgrade"
                quota_usage = (
                    f"# Quota D-107: come root dalla consegna verificata, bash r3-{op}-v38.sh "
                    f"quota --plan|--apply [argomenti {controller_args}].\n"
                )
                quota_dispatch = f'''\
if [[ ${{1:-}} == quota ]]; then
  [[ $EUID == 0 ]] || {{ echo 'quota: root richiesto' >&2; exit 2; }}
  quota_dir=$(cd -- "$(dirname -- "${{BASH_SOURCE[0]}}")" && pwd -P)
  shift
  exec /bin/bash "$quota_dir/r3-quota-transition.sh" {op} "$@"
fi

'''
                expected = header + quota_usage + setup + quota_dispatch + body
                current = (BOOKS / f"r3-{op}-v38.sh").read_bytes()
                self.assertEqual(current.replace(b"\r\n", b"\n"), expected.encode("utf-8"))

    def test_quota_sequences_do_not_use_t2_issuance_or_volatile_inputs(self):
        bound = {"path": "/fixture", "sha256": STAMP}
        self.config["semanticT2Base"] = {"books": {"delivery": "/t2", "site": bound, "python": bound},
                                         "d042": bound, "volatileSource": "/t2/volatile"}
        self.enterContext(patch.object(runbooks, "bound", return_value="/fixture"))
        self.enterContext(patch.object(runbooks.Books, "binding"))
        launch = self.enterContext(patch.object(runbooks.Books, "invoke"))
        t2_inputs = self.enterContext(patch.object(runbooks, "semantic_t2_probe_inputs", return_value=PROFILE))
        normal_inputs = self.enterContext(patch.object(runbooks, "issued_probe_inputs", return_value=PROFILE))
        cutover = pipeline.Cutover(self.config, self.root, {"direction": "return", "run": "101"})
        book = cutover.books
        book.probe_source = self.root / "issuance"
        for quota, version in ((False, 42), (True, 41), (True, 42), (True, 43), (True, 44)):
            with self.subTest(quota=quota, version=version):
                if quota:
                    self.config["r3QuotaBooks"] = {}
                    self.config.setdefault("runbooks", {})["start-43"] = {}
                t2 = not quota or version == 41
                auth = {"sequence": version, "decision": "OPERATE"}
                row = {"status": "PLAN_READY", "planSha256": STAMP, "lastObservation": {"authorization": auth},
                       "observation": {"r3": {"authorization": auth}}}
                launch.return_value = SimpleNamespace(stdout=json.dumps(row).encode(), returncode=0)
                book.call("start", version)
                self.assertEqual("OUF_R3_D042_RESULT" in launch.call_args.args[2], t2)
                t2_inputs.reset_mock()
                normal_inputs.reset_mock()
                book.call("probe", version)
                (t2_inputs if t2 else normal_inputs).assert_called_once_with(book.probe_source, str(self.root), version)
                (normal_inputs if t2 else t2_inputs).assert_not_called()
                if t2:
                    book.call("issue", version)
                    self.assertEqual(launch.call_args.args[2]["OUF_R3_T2_DELIVERY"], "/t2")
                elif version in (43, 44):
                    launch.reset_mock()
                    with self.assertRaisesRegex(runbooks.Held, "R3_QUOTA_OPERATOR_REQUIRED"):
                        cutover.bind_return(version)
                    with self.assertRaisesRegex(runbooks.Held, "R3_QUOTA_OPERATOR_REQUIRED"):
                        book.call("issue", version)
                    launch.assert_not_called()

    def test_preflight_retry_uses_fresh_c_probe_custody(self):
        lease = self.root / "lease.json"
        ready = {"state": "LEASE_READY", "leaseAuthorized": True, "epoch": 1}
        updating = {**ready, "state": "LEASE_UPDATING", "leaseAuthorized": False}
        self.config["leaseJournal"] = lease
        cutover = pipeline.Cutover(self.config, self.root, {"direction": "forward", "run": "101"})
        homes = []

        def call(books, op, version, *, deadline):
            self.assertEqual((op, version), ("probe", 27))
            homes.append(books.home)
            pointer = books.home / ".ouf-c-probe-v27-state"
            with pointer.open("x", encoding="ascii") as output:
                output.write("fixture")
            if len(homes) == 1:
                raise runbooks.Held("C_R3_PRECONDITIONS_UNSATISFIED")
            return {"planSha256": STAMP, "secretsRead": 0, "observation": {"semantic": {"containerId": "fixture"}}}

        with patch.object(runbooks, "read", side_effect=[ready, updating, {**ready, "epoch": 2}, ready]), \
                patch.object(runbooks.time, "sleep"), patch.object(runbooks.Books, "call", autospec=True, side_effect=call):
            self.assertEqual(cutover.probe_preflight(27, "fixture"), STAMP)
        self.assertEqual(homes[1].parent, homes[0])
        self.assertTrue(all((home / ".ouf-c-probe-v27-state").is_file() for home in homes))

    def test_preflight_retries_when_renewal_restores_identical_journal(self):
        lease = self.root / "lease.json"
        ready = {"state": "LEASE_READY", "leaseAuthorized": True, "epoch": 1}
        self.config["leaseJournal"] = lease
        observation = {"planSha256": STAMP}
        observe = Mock(side_effect=[runbooks.Held("G3_JOURNAL_DENIED"), observation])

        # C sees UPDATING, but G3 restores READY before A2 reads the journal again.
        with patch.object(runbooks, "read", side_effect=[ready.copy() for _ in range(4)]), \
                patch.object(runbooks.time, "sleep"):
            self.assertIs(runbooks.origin_preflight(self.config, observe), observation)
        self.assertEqual(observe.call_count, 2)

    def test_preflight_raises_last_native_renewal_error_at_deadline(self):
        ready = {"state": "LEASE_READY", "leaseAuthorized": True}
        self.config.update(leaseJournal=self.root / "lease.json", r3RenewalWaitSeconds=1)
        last_error = runbooks.Held("G3_JOURNAL_DENIED")
        now = 0.0

        def wait(seconds):
            nonlocal now
            now += seconds

        def observe(deadline):
            self.assertEqual(deadline, now + 180)
            self.assertLess(now, 1.0)
            if now == 0:
                raise runbooks.Held("C_R3_G3_PUBLICATION_CHANGED")
            raise last_error

        with patch.object(runbooks, "read", return_value=ready), \
                patch.object(runbooks.time, "monotonic", side_effect=lambda: now), \
                patch.object(runbooks.time, "sleep", side_effect=wait), \
                self.assertRaises(runbooks.Held) as held:
            runbooks.origin_preflight(self.config, observe)
        self.assertEqual(now, 1.0)
        self.assertIs(held.exception, last_error)

    def test_preflight_preserves_native_diagnosis_before_lease_readback(self):
        ready = {"state": "LEASE_READY", "leaseAuthorized": True}
        updating = {**ready, "state": "LEASE_UPDATING"}
        self.config["leaseJournal"] = self.root / "lease"
        cutover = pipeline.Cutover(self.config, self.root, {"direction": "forward", "run": "101"})
        denied = {"status": "HELD", "reason": "C_SEMANTIC_CONFIGURATION_DRIFT"}
        stale = {"status": "PLAN_READY", "planSha256": STAMP,
                 "observation": {"r3": {"authorization": {"sequence": 28}}}}
        with patch.object(runbooks.Books, "binding"), patch.object(runbooks, "issued_probe_inputs", return_value={}):
            for row, returncode, readback, reason in (
                    (denied, 1, updating, denied["reason"]),
                    (stale, 0, OSError("readback unavailable"), "R3_HEAD_DRIFT")):
                with self.subTest(reason=reason), \
                        patch.object(runbooks.Books, "invoke",
                                     return_value=SimpleNamespace(stdout=json.dumps(row).encode(),
                                                                  returncode=returncode)) as launch, \
                        patch.object(runbooks, "read", side_effect=[ready, readback]) as read, \
                        self.assertRaisesRegex(runbooks.Held, f"^{reason}$"):
                    cutover.probe_preflight(27, "fixture")
                read.assert_called_once_with(self.config["leaseJournal"])
                launch.assert_called_once()

    def test_bounded_native_observation_terminates_process_group(self):
        book = runbooks.Books(self.config, self.root)
        with patch.object(runbooks.time, "monotonic", return_value=10.5), \
                patch.object(runbooks.subprocess, "Popen") as launch, \
                patch.object(runbooks.os, "killpg", create=True) as kill, \
                patch.object(runbooks.signal, "SIGKILL", 9, create=True):
            process = launch.return_value.__enter__.return_value
            process.pid = 42
            process.communicate.side_effect = subprocess.TimeoutExpired("book", 1.5)
            with self.assertRaises(subprocess.TimeoutExpired):
                book.invoke(Path("book"), ["plan"], {}, None, deadline=12)
            self.assertTrue(launch.call_args.kwargs["start_new_session"])
            process.communicate.assert_called_once_with(timeout=1.5)
            kill.assert_called_once_with(42, 9)

    def test_native_stop_retry_binds_signed_head_candidates_and_bindings(self):
        ready = {"state": "LEASE_READY", "leaseAuthorized": True, "epoch": 1}
        obs = {"authorization": {"sequence": 30, "decision": "OPERATE", "sha256": "a" * 64},
               "candidates": {"adapter": {"cid": "fixture", "epoch": {"epoch": 1}, "image": "fixture"}},
               "supervisor": {"state": "ACTIVE", "activationsLastHour": 1, "reason": "RENEWAL_RETRY_PENDING"},
               "lease": ready}
        original = {"status": "PLAN_READY", "planSha256": "b" * 64, "observation": obs,
                    "lastObservation": obs, "bindings": {"wrapper_sha256": "c" * 64}}
        renewed = {**obs, "lease": {**ready, "epoch": 2},
                   "supervisor": {**obs["supervisor"], "reason": "RENEWED", "activationsLastHour": 0}}
        fresh = {**original, "planSha256": "d" * 64, "observation": renewed, "lastObservation": renewed}
        replacement_head = {**renewed, "authorization": {**obs["authorization"], "sha256": "e" * 64}}
        replacement_candidate = {**renewed, "candidates": {"adapter": {**obs["candidates"]["adapter"], "cid": "other"}}}
        collision = {"status": "HELD", "reason": "R3_HEAD_DRIFT", "action": "stop",
                     "doNotRerunApply": False, "dockerStopRequests": 0, "dockerStartRequests": 0,
                     "dockerUpdateRequests": 0, "dockerRestartRequests": 0}
        stopped = {**fresh, "status": runbooks.SUCCESS["stop"]}

        def result(row, returncode=0):
            return SimpleNamespace(stdout=json.dumps(row).encode(), returncode=returncode)

        self.config["leaseJournal"] = self.root / "lease"
        for revised, accepted in ((fresh, True),
                                  ({**fresh, "bindings": {"wrapper_sha256": "f" * 64}}, False),
                                  ({**fresh, "observation": replacement_head, "lastObservation": replacement_head}, False),
                                  ({**fresh, "observation": replacement_candidate,
                                    "lastObservation": replacement_candidate}, False)):
            with self.subTest(plan=revised), patch.object(runbooks, "read", return_value=renewed["lease"]):
                book = runbooks.Books(self.config, self.root)
                book.wait_renewal, book.binding = Mock(), Mock()
                book.invoke = Mock(side_effect=[result(collision, 1), result(revised), result(stopped)])
                record = Mock()
                if accepted:
                    self.assertEqual(runbooks.stop(book, 30, original, record), stopped)
                    record.assert_called_once_with(1, revised)
                    self.assertEqual(book.invoke.call_args.args[1], ["apply", fresh["planSha256"]])
                else:
                    with self.assertRaisesRegex(runbooks.Held, "^STOP_REQUIRES_NEW_REVIEW$"):
                        runbooks.stop(book, 30, original, record)
                    record.assert_not_called()
                    self.assertEqual(book.invoke.call_count, 2)

    def test_round_trip_state_and_work_paths(self):
        lease = self.root / "lease.json"
        lease.write_text('{"state":"LEASE_READY","leaseAuthorized":true}', encoding="ascii")
        self.config["leaseJournal"] = lease
        forward, rollback = [pipeline.Cutover(self.config, self.root, {"direction": direction, "run": run})
                             for direction, run in (("forward", "101"), ("return", "102"))]
        outputs = set()
        issued_indexes = {}
        self.enterContext(patch.object(runbooks, "issued_inputs_sha256", side_effect=issued_indexes.__getitem__))
        self.enterContext(patch.object(runbooks, "read", side_effect=lambda path: json.loads(path.read_bytes())))
        (self.root / "authorization").mkdir()
        binding = self.enterContext(patch.object(runbooks.Books, "binding"))
        launch = self.enterContext(patch.object(runbooks.subprocess, "run"))
        bounded = self.enterContext(patch.object(runbooks.subprocess, "Popen"))
        next_return = pipeline.Cutover(self.config, self.root, {"direction": "return", "release": "next", "run": "103"})
        return31 = pipeline.Cutover(self.config, self.root, {"direction": "return", "release": "next", "run": "104"})
        forward37 = pipeline.Cutover(self.config, self.root, {"direction": "forward", "release": "next", "run": "105"})
        return38 = pipeline.Cutover(self.config, self.root, {"direction": "return", "release": "next", "run": "106"})
        for book, op, version in [(forward, "probe", 27), (forward, "stop", 27), (forward, "issue", 28),
                                  (forward, "upgrade", 28), (forward, "start", 28), (forward, "probe", 28),
                                  (rollback, "stop", 28), (rollback, "issue", 29), (rollback, "upgrade", 29),
                                  (rollback, "start", 29), (rollback, "probe", 29),
                                  (next_return, "stop", 29), (next_return, "issue", 30), (next_return, "upgrade", 30),
                                  (next_return, "start", 30), (next_return, "probe", 30),
                                  (return31, "stop", 30), (return31, "issue", 31), (return31, "upgrade", 31),
                                  (return31, "start", 31), (return31, "probe", 31),
                                  (forward37, "stop", 36), (forward37, "issue", 37), (forward37, "upgrade", 37),
                                  (forward37, "start", 37), (forward37, "probe", 37),
                                  (return38, "stop", 37), (return38, "issue", 38), (return38, "upgrade", 38),
                                  (return38, "start", 38), (return38, "probe", 38)]:
            with self.subTest(op=op, version=version):
                name = {"probe": "c-probe", "stop": "r3-operate", "start": "r3-operate"}.get(op, f"r3-{op}-v{version}")
                binding.return_value = BOOKS / (name + ".sh")
                script = binding.return_value.read_text(encoding="utf-8")
                snapshots = assignment(script, "S")
                self.assertEqual(snapshots, "/etc/ouf/deploy-snapshots")
                auth = {"sequence": version, "decision": "OPERATE"}
                row = dict(planSha256=STAMP, lastObservation={"authorization": auth}, secretsRead=0,
                           observation={"semantic": {"containerId": "fixture"}, "r3": {"authorization": auth}})
                launch.return_value = SimpleNamespace(stdout=json.dumps(dict(row, status="PLAN_READY")).encode(),
                                                      returncode=0)
                preflight = (op, version) == ("probe", 27)
                if preflight:
                    process = bounded.return_value.__enter__.return_value
                    process.returncode = 0
                    process.communicate.return_value = (launch.return_value.stdout, None)
                    self.assertEqual(book.probe_preflight(version, "fixture"), STAMP)
                else:
                    book.books.call(op, version)
                binding.assert_called_with(op, version)
                env = (bounded if preflight else launch).call_args.kwargs["env"]
                home = Path(env["HOME"])
                self.assertEqual(home, book.path / "probe-preflight" if preflight else book.path)
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(home.stat().st_mode), 0o700)
                if op == "probe":
                    self.assertEqual(assignment(script, "STATE"), "${C_PROBE_STATE:-/root/.ouf-c-probe-state}")
                    self.assertIn('[[ ! -e $STATE && ! -L $STATE ]]', script)
                    self.assertIn('directory "$(dirname "$STATE")"', script)
                    self.assertIn("umask 077", script)
                    self.assertIn("(set -o noclobber; printf '%s\\n' \"$D\" > \"$STATE\")", script)
                    self.assertIn('read -r D < "$STATE"', script)
                    self.assertIn('mapfile -d \'\' -t args < "$D/arguments"', script)
                    state = Path(env["C_PROBE_STATE"])
                    source = "semantic-provider-c-source"
                    expected = dict(PROFILE)
                    if not preflight:
                        index = f"{snapshots}/semantic-provider-r3-source.{version:08d}/inputs.json"
                        expected.update(C_R3_INPUTS=index, C_R3_INPUTS_SHA256=issued_indexes[index])
                    self.assertEqual({key: env[key] for key in PROFILE}, expected)
                elif op in ("start", "stop"):
                    self.assertEqual(env["AZIONE"], op)
                    self.assertIn('ACTION=$(printf %s "${AZIONE:-}"', script)
                    state = Path(Template(assignment(script, "OPSTATE")).substitute(HOME=home, ACTION=op))
                    self.assertIn('read -r D OUT < "$OPSTATE"', script)
                    source = "semantic-provider-r3-operate-source"
                else:
                    state = Path(Template(assignment(script, "STATE")).substitute(HOME=home))
                    self.assertIn('read -r D ISSUED_AT < "$STATE"', script)
                    self.assertIn('--inputs "$D/inputs.json" --inputs-sha256 "$INPUTS_SHA"', script)
                    source = "semantic-provider-r3-source"
                    output, = re.findall(r'--output-directory "([^"]+)"', script)
                    output = Template(output).substitute(S=snapshots)
                    self.assertNotIn(output, outputs)
                    outputs.add(output)
                self.assertEqual(state.parent, home)
                if op == "upgrade":
                    self.assertTrue(state.is_file())  # consumes the issue plan's exact pointer
                else:
                    self.assertIn(f'mktemp -d "$S/{source}.XXXXXXXX"', script)
                    self.assertFalse(state.exists())
                    if op == "issue":
                        self.assertIn(f'test -e "$INSTALL/authorization/{version}.json"', script)
                        self.assertIn("printf '%s %s\\n' \"$D\" \"$ISSUED_AT\" > \"$STATE\"", script)
                        directory = f"{snapshots}/{source}.{version:08d}"
                        state.write_bytes(f"{directory} {version}\n".encode())
                        issued_indexes[directory + "/inputs.json"] = hashlib.sha256(directory.encode()).hexdigest()
                    else:
                        state.touch()
                if not preflight:
                    launch.return_value.stdout = json.dumps(dict(row, status=runbooks.SUCCESS[op], **auth,
                                                                 signaturesIssued=1)).encode()
                    book.books.call(op, version, STAMP)
                    self.assertEqual(launch.call_args.kwargs["env"], env)
                    if op == "issue":
                        (self.root / "authorization" / f"{version}.json").write_text(
                            json.dumps(dict(auth, issuedAt=version)), encoding="ascii")

    def test_probe_pairs_in_one_home(self):
        books = runbooks.Books(self.config, self.root)
        states = set()
        with patch.object(books, "binding"), patch.object(runbooks.subprocess, "run") as launch:
            for version in range(27, 32):
                row = dict(planSha256=STAMP, observation={"r3": {"authorization": {"sequence": version}}})
                launch.return_value = SimpleNamespace(stdout=json.dumps(dict(row, status="PLAN_READY")).encode(),
                                                      returncode=0)
                books.call("probe", version)
                state = Path(launch.call_args.kwargs["env"]["C_PROBE_STATE"])
                self.assertEqual(state.parent, self.root)
                self.assertNotIn(state, states)
                states.add(state)
                state.touch()
                launch.return_value.stdout = json.dumps(dict(row, status=runbooks.SUCCESS["probe"])).encode()
                books.call("probe", version, STAMP)
                self.assertEqual(Path(launch.call_args.kwargs["env"]["C_PROBE_STATE"]), state)

    def test_timestamp_outputs_recur_if_the_clock_repeats(self):
        for filename, op, clock, repeated in (
                ("c-probe.sh", "probe", "$(date -u +%Y%m%dT%H%M%SZ)", "20261120T100000Z"),
                ("r3-operate.sh", "stop", "$(date +%Y%m%dT%H%M%S)", "20261120T110000"),
                ("r3-operate.sh", "start", "$(date +%Y%m%dT%H%M%S)", "20261120T120000")):
            script = (BOOKS / filename).read_text(encoding="utf-8")
            self.assertIn('--output-directory "$OUT"', script)
            expr = assignment(script, "OUT")
            self.assertIn(clock, expr)
            output = Template(expr.replace(clock, repeated))
            snapshots = assignment(script, "S")
            first = output.substitute(S=snapshots, ACTION=op, HOME="/private/101")
            second = output.substitute(S=snapshots, ACTION=op, HOME="/private/102")
            self.assertEqual(first, second)

    def test_present_invalid_pointer_never_uses_profile(self):
        pointer = self.root / ".ouf-r3-v28-state"
        prefix = b"/etc/ouf/deploy-snapshots/semantic-provider-r3-source.12345678"
        with patch.object(runbooks, "read", return_value={"sequence": 28, "issuedAt": 42}):
            for raw in (b"", prefix + b" 42\n" + b"x" * 512, prefix + b"/../other 42", prefix + b" 41",
                        prefix + b" 123456789012345678901", prefix[:-1] + b"_ 42"):
                pointer.write_bytes(raw)
                with self.subTest(raw=raw[:80]), self.assertRaises(runbooks.Held):
                    runbooks.issued_probe_inputs(self.root, self.root, 28)

    @unittest.skipUnless(sys.platform == "linux", "Linux no-follow and FIFO semantics")
    def test_link_and_fifo_are_not_missing_pointers(self):
        pointer = self.root / ".ouf-r3-v28-state"
        pointer.symlink_to("missing")
        with self.assertRaises(OSError):
            runbooks.issued_probe_inputs(self.root, self.root, 28)
        pointer.unlink()
        os.mkfifo(pointer)
        with self.assertRaises(runbooks.Held):
            runbooks.issued_probe_inputs(self.root, self.root, 28)

    def test_hashes_only_complete_private_index(self):
        raw = b'{"files":{}}\n'
        info = SimpleNamespace(st_dev=1, st_ino=2, st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o600,
                               st_nlink=1, st_size=len(raw), st_mtime_ns=1, st_ctime_ns=1)
        path = self.root / "inputs.json"
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0)
        def metadata(p):
            return info if p == path else directory
        with patch.object(Path, "lstat", autospec=True, side_effect=metadata), patch.object(os, "open", return_value=3), \
             patch.object(os, "close"), patch.object(os, "fstat", return_value=info), \
             patch.object(os, "read", return_value=raw):
            self.assertEqual(runbooks.issued_inputs_sha256(path), hashlib.sha256(raw).hexdigest())
            for drift in (dict(st_mode=stat.S_IFREG | 0o644), dict(st_uid=1), dict(st_nlink=2),
                          dict(st_size=131073), dict(st_size=len(raw) + 1)):
                with patch.dict(info.__dict__, drift), self.assertRaises(runbooks.Held):
                    runbooks.issued_inputs_sha256(path)
            with patch.dict(directory.__dict__, st_mode=stat.S_IFDIR | 0o777), self.assertRaises(runbooks.Held):
                runbooks.issued_inputs_sha256(path)


class ExternalHeadAdoption(unittest.TestCase):
    def test_retired_return_preserves_a2_probe_and_presign_start_at_43(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: Path(path)))

        def bind(path, document):
            path.parent.mkdir(parents=True, exist_ok=True)
            store.save(path, document)
            return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

        site = bind(root / "old-site", {"custody": str(root / "old-custody")})
        work = root / "old-custody/semantic-t2-43"
        inputs = bind(work / "inputs.json", {"schema": "fixture"})
        metadata = bind(work / "metadata.json", {"issuedAt": 430, "siteSha256": site["sha256"],
                                                  "inputsSha256": inputs["sha256"]})
        d042 = bind(root / "d042", {})
        bind(root / "authorization/43.json", {"sequence": 43, "issuedAt": 430})
        lease = bind(root / "lease", {"state": "LEASE_READY", "leaseAuthorized": True})
        old = {"site": site, "d042": d042, "volatileSource": str(root / "old-source")}
        new = {"volatileSource": str(root / "new-source")}
        cfg = {"installRoot": str(root), "originalProfile": {"containerName": "fixture"},
               "queue": {}, "socket": "fixture", "leaseJournal": lease["path"],
               "probe": dict.fromkeys(("C_R3_INPUTS", "C_R3_INPUTS_SHA256", "C_INSTALLATION_PROFILE",
                                       "C_INSTALLATION_PROFILE_SHA256"), "fixture"),
               "semanticT2Base": {"releases": {"42": old, "43": new},
                                  "retiredReturn44": {"inputs": inputs, "metadata": metadata}}}
        archive = {"head": 43, "pointers": {"forward": {"run": "101"}, "forward-stage": {"run": "102"}}}
        bind(root / "completed-forward", {"run": "102", "archive": pipeline.digest(archive)})
        bind(root / "102/closed-forward", archive)
        bind(root / "102/plan", {"committedFrom": "103"})
        bind(root / "101/plan", {"head": 42})
        (root / "103").mkdir()
        (root / "104").mkdir()
        request = {"run": "104", "direction": "forward", "release": "next"}
        forward = pipeline.Cutover(cfg, root, request)
        cfg["runbooks"] = {"start-43": {}}
        with patch.object(pipeline.Cutover, "authorization_version", return_value=43):
            self.assertEqual(forward.source_probe(forward.books).probe_source, root / "103")
            self.assertIs(runbooks.semantic_t2_release(cfg, 43), old)
            self.assertIs(runbooks.semantic_t2_release(cfg, 44), new)
            self.assertIs(runbooks.semantic_t2_release(cfg, 45), new)

            cid = "a" * 64
            observation = {"authorization": {"sequence": 43, "decision": "OPERATE"}}

            def invoke(path, argv, env, approved, **kwargs):
                op = path.name.split("-")[0]
                if path == Path("probe-43"):
                    self.assertEqual((env["C_R3_INPUTS"], env["C_R3_INPUTS_SHA256"]),
                                     (inputs["path"], inputs["sha256"]))
                else:
                    self.assertEqual(path, Path("start-43"))
                    self.assertEqual(env["OUF_R3_D042_RESULT"], d042["path"])
                    self.assertEqual(env["OUF_R3_D042_SHA256"], d042["sha256"])
                    self.assertEqual(env["OUF_R3_VOLATILE_SOURCE"], old["volatileSource"])
                row = {"status": runbooks.SUCCESS[op] if approved else "PLAN_READY",
                       "planSha256": STAMP, "secretsRead": 0,
                       "lastObservation": observation,
                       "observation": {"r3": observation, "semantic": {"containerId": cid}}}
                return subprocess.CompletedProcess(argv, 0, json.dumps(row).encode())

            def hash_file(path):
                return hashlib.sha256(Path(path).read_bytes()).hexdigest()

            with (patch.object(runbooks.Books, "binding", side_effect=lambda op, n: Path(f"{op}-{n}")),
                  patch.object(runbooks.Books, "invoke", side_effect=invoke) as native,
                  patch.object(runbooks, "issued_inputs_sha256", side_effect=hash_file)):
                self.assertEqual(forward.probe_preflight(43, cid), STAMP)
                previous_return = pipeline.Cutover(cfg, root, {**request, "direction": "return"})
                with self.assertRaisesRegex(runbooks.Held, "SEMANTIC_T2_RETURN_RETIRED"):
                    _ = previous_return.source_head
                # The new forward stopped at 43 and its pre-sign return uses that same head.
                bind(root / "105/plan", {"head": 43})
                bind(root / "forward", {"run": "105"})
                recovery = pipeline.Cutover(cfg, root, {**request, "direction": "return"})
                self.assertEqual(recovery.source_head, 43)
                books = recovery.source_probe(recovery.books)
                start = books.call("start", 43)
                self.assertEqual(books.call("start", 43, start["planSha256"])["status"],
                                 "SEMANTIC_PROVIDER_R3_STARTED")
                probe = books.call("probe", 43)
                self.assertEqual(books.call("probe", 43, probe["planSha256"])["status"], "C_PROBE_PASSED")
                self.assertEqual(native.call_count, 5)

    def test_second_retirement_keeps_44_and_routes_45_46_to_the_new_release(self):
        old, retained, new = {"name": "79"}, {"name": "81"}, {"name": "85"}
        base = {"releases": {"42": old, "43": retained, "44": new}, "retiredReturn44": {}}
        cfg = {"semanticT2Base": base}
        with self.assertRaisesRegex(runbooks.Held, "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED"):
            runbooks.semantic_t2_release(cfg, 45)
        custody = Path("custody-81")
        work = custody / "semantic-t2-44"
        inputs = {"path": str(work / "inputs.json"), "sha256": STAMP}
        base["retiredReturn45"] = {"inputs": inputs, "metadata": {"path": str(work / "metadata.json")}}
        for version, release in ((43, old), (44, retained), (45, new), (46, new)):
            self.assertIs(runbooks.semantic_t2_release(cfg, version), release)
        with (patch.object(runbooks, "bound", return_value=work / "metadata.json"),
              patch.object(runbooks, "semantic_t2_probe_inputs",
                           return_value={"C_R3_INPUTS": inputs["path"], "C_R3_INPUTS_SHA256": STAMP})):
            runbooks.release_probe_inputs(cfg, custody, "root", 44, {})
            inputs["sha256"] = "0" * 64
            with self.assertRaisesRegex(runbooks.Held, "C_R3_ISSUANCE_UNPROVEN"):
                runbooks.release_probe_inputs(cfg, custody, "root", 44, {})
        controller = SimpleNamespace(req={"direction": "return"}, cfg=cfg)
        for head in (42, 43):
            with self.assertRaisesRegex(runbooks.Held, "SEMANTIC_T2_RETURN_RETIRED"):
                pipeline.reviewed_original(controller, {"head": head})
        plan = {"head": 44, "sequence": 45}
        self.assertIs(pipeline.reviewed_original(controller, plan), plan)

    def test_row_model_retirement_keeps_45_probe_and_reassigns_46(self):
        retained, new = {"name": "85"}, {"name": "row"}
        base = {"releases": {"44": retained, "45": new}, "retiredReturn46": {}}
        cfg = {"semanticT2Base": base}
        for n, owner in ((45, retained), (46, new), (47, new)):
            self.assertIs(runbooks.semantic_t2_release(cfg, n), owner)
        controller = SimpleNamespace(req={"direction": "return"}, cfg=cfg)
        with self.assertRaisesRegex(runbooks.Held, "SEMANTIC_T2_RETURN_RETIRED"):
            pipeline.reviewed_original(controller, {"head": 44})

    def test_row_model_activation_excludes_85_and_preserves_46_probe(self):
        first, second = {"name": "first"}, {"name": "second"}
        cfg = {"semanticT2Base": {"releases": {"45": first, "46": second}, "retiredReturn47": {}}}
        for n, owner in ((46, first), (47, second), (48, second), (49, None)):
            self.assertIs(runbooks.semantic_t2_release(cfg, n), owner)
        controller = SimpleNamespace(req={"direction": "return"}, cfg=cfg)
        with self.assertRaisesRegex(runbooks.Held, "RETURN_RETIRED"):
            pipeline.reviewed_original(controller, {"head": 45})
        self.assertEqual(pipeline.reviewed_original(controller, {"head": 46}), {"head": 46})

    def returned_release(self, *, mismatch=False):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: Path(path)))
        self.enterContext(patch.object(pipeline, "trusted", side_effect=lambda path, **_: Path(path)))
        chain = root / "authorization"
        chain.mkdir()
        for n in range(1, 47):
            (chain / f"{n}.json").write_bytes(f"{{\"sequence\":{n}}}".encode())
            (chain / f"{n}.signature.json").write_bytes(b"fixture signature")
        cid, replaced = "a" * 64, "b" * 64
        original = {"containerName": "fixture", "image": "sha256:" + "a" * 64}
        image = {"ci": {"imageId": original["image"]}, "migrations": ["V1__fixture.sql"]}
        successor = {"ci": {"imageId": "sha256:" + "b" * 64},
                     "predecessorMigrations": image["migrations"]}
        site = root / "site.json"
        site_image = "sha256:" + "f" * 64 if mismatch else successor["ci"]["imageId"]
        store.save(site, {"image": site_image})
        book = root / "book.sh"
        book.write_bytes(("C=" + "d" * 40 + "\n").encode())
        book_pin = {"path": str(book), "sha256": hashlib.sha256(book.read_bytes()).hexdigest(),
                    "sourceCommit": "d" * 40}
        site_pin = {"path": str(site), "sha256": hashlib.sha256(site.read_bytes()).hexdigest()}
        cfg = {"installRoot": str(root), "originalProfile": original, "leaseJournal": "fixture",
               "socket": "fixture", "queue": {}, "roleCids": [], "roleTables": [],
               "retainedName": "fixture-old", "failedName": "fixture-failed",
               "runbooks": {f"{op}-{n}": book_pin for n in range(46, 50) for op in runbooks.SUCCESS},
               "nextSuccessorImage": successor, "semanticT2Base": {"releases": {"46": {"site": site_pin}}}}
        for directory in (root / "45", root / "46"):
            directory.mkdir()
        forward = {"head": 44, "sequence": 45, "old": cid, "original": original,
                   "predecessorImage": image}
        returning = {"head": 45, "sequence": 46, "source": replaced, "old": cid}
        d = pipeline.digest
        forward_pointer, return_pointer = ({"run": str(n), "plan": d(plan)}
                                           for n, plan in ((45, forward), (46, returning)))
        forward_stage, return_stage = {"run": "45"}, {"run": "46"}
        result = {"worker": "on", "readiness": "UP", "ingress": "VERIFIED", "probe": "C_PROBE_PASSED"}
        archive = {"head": 45, "pointers": {"forward": forward_pointer, "forward-stage": forward_stage},
                   "result": d(result)}
        issue = {"planSha256": STAMP, "payload": {"sequence": 46},
                 "payloadSha256": hashlib.sha256((chain / "46.json").read_bytes()).hexdigest()}
        stage = {"parent": d(returning), "cid": cid, "profile": original, "issue": issue}
        for name, row in {"45/plan": forward, "45/create.receipt": {"result": replaced},
                          "45/result": result, "45/closed-forward": archive,
                          "46/plan": returning, "46/stage": stage, "46/result": result,
                          "46/sign.review": {"request": {"digest": STAMP}},
                          "46/issue.claim": {"parent": d(stage), "plan": STAMP},
                          "completed-forward": {"run": "45", "archive": d(archive)},
                          "return": return_pointer, "return-stage": return_stage}.items():
            store.save(root / name, row)
        request = {"run": "return-check", "direction": "return", "release": "next", "queue": "empty"}
        closure = pipeline.Cutover(cfg, root, request)
        closure.close_return()
        closure.close_return()
        controller = pipeline.Cutover(cfg, root, {**request, "run": "next", "direction": "forward"})
        auth = {"authorization": {"sequence": 46}, "candidates": {}, "tables": {}}
        controller.engine = Mock()
        controller.engine.inspect.side_effect = lambda name, *_: (
            {"Id": cid, "NetworkSettings": {"Networks": {}}} if name == "fixture" else None)
        controller.supervisor = Mock(return_value={"coordinator": {"journalPath": "fixture"},
                                                     "semanticIngress": {"profile": original,
                                                                         "commands": {"socket": "fixture"}}})
        controller.ready = controller.check_verified = controller.observe = Mock(return_value={})
        controller.probe_preflight = Mock(return_value="fixture")
        controller.queue = Mock()
        controller.queue.snapshot.return_value = []
        self.enterContext(patch.object(pipeline, "semantic_profile", side_effect=lambda value: value))
        self.enterContext(patch.object(pipeline, "prepare", return_value=({}, original)))
        self.enterContext(patch.object(pipeline, "profile_template", return_value={}))
        self.enterContext(patch.object(pipeline, "admit", return_value=successor))
        self.enterContext(patch.object(controller, "prepare_image", return_value=({}, original)))
        self.enterContext(patch.object(controller, "initial_r3_action", return_value=("stop", {})))
        self.enterContext(patch.object(controller.books, "call",
                                       return_value={"installRoot": str(root), "observation": auth}))
        return controller, image, site, issue

    def test_plan_rejects_the_selected_release_site_image_before_stop(self):
        controller, _, _, _ = self.returned_release(mismatch=True)
        with self.assertRaisesRegex(runbooks.Held, "SEMANTIC_T2_RELEASE_SITE_DRIFT"):
            controller.initial()
        controller.initial_r3_action.assert_not_called()
        pipeline.admit.assert_not_called()
        self.assertFalse((controller.root / "next" / "plan").exists())

    def test_signed_return_46_is_the_application_base_for_the_next_pair(self):
        controller, image, site, issue = self.returned_release()
        root, cfg = controller.root, controller.cfg
        chain = root / "authorization"
        self.assertEqual(controller.source_head, 46)
        self.assertEqual(controller.source_probe(controller.books).probe_source, root / "46")
        plan = controller.initial()
        self.assertEqual((plan["head"], plan["sequence"]), (46, 47))
        self.assertEqual(plan["predecessorImage"], image)

        payload = chain / "46.json"
        original_bytes = payload.read_bytes()
        payload.write_bytes(original_bytes + b"\n")
        with self.assertRaisesRegex(runbooks.Held, "SIGNED_PAYLOAD_DRIFT"):
            _ = controller.source_head
        payload.write_bytes(original_bytes)

        # A later external head must anchor to the signed return payload and peer.
        for path in (chain / "47.json", chain / "47.signature.json"):
            path.write_bytes(b"fixture external head")
        releases = cfg["semanticT2Base"]["releases"]
        releases["47"] = releases.pop("46")
        observed = {"origin": 47, "installRoot": str(root), "cid": plan["old"],
                    "peer": plan["original"], "steps": [{"sequence": 47}], "headSha256": STAMP}
        with patch.object(controller.books, "adopt", return_value=observed) as adopt:
            ready = controller.adopt_external_head(site)
        self.assertEqual(ready["status"], "ADOPTION_PLAN_READY")
        self.assertEqual(adopt.call_args.args[-1], issue["payloadSha256"])

    def test_explicit_adoption_selects_external_head_and_its_probe_inputs(self):
        for version in (42, 44):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                archive = {"head": 41, "pointers": {"forward-stage": {"run": "101"}}}
                (root / "101").mkdir()
                stage = {"cid": "1" * 64, "profile": {"containerName": "fixture"}}
                cfg = {"installRoot": str(root), "socket": "fixture", "queue": {},
                       "originalProfile": stage["profile"],
                       "semanticT2Base": {"releases": {str(version): {}}}}
                request = {"run": "adoption", "direction": "forward", "release": "next"}
                authority = Path(root / "proof.json")
                authority.write_bytes(b"{}")
                inputs = {"path": str(root / "inputs.json"), "sha256": STAMP}
                observed = {"origin": version, "installRoot": str(root), "cid": stage["cid"],
                            "peer": stage["profile"], "steps": list(range(42, version + 1)),
                            "headSha256": STAMP, "inputs": inputs}
                denial = "EXTERNAL_HEAD_ADOPTION_REQUIRED"
                with (patch.object(store, "sync_dir"),
                      patch.object(store, "trusted", side_effect=lambda path, **_: path),
                      patch.object(pipeline, "trusted", side_effect=lambda path, **_: path),
                      patch.object(pipeline.Cutover, "authorization_version",
                                   return_value=version)):
                    store.save(root / "101" / "stage", stage)
                    store.save(root / "101" / "plan", {})
                    controller = pipeline.Cutover(cfg, root, request)
                    with (patch.object(controller, "current_version", return_value=version),
                          patch.object(controller, "authority", return_value=STAMP),
                          patch.object(controller, "completed_forward", return_value=archive),
                          patch.object(controller, "bind_return"),
                          patch.object(controller, "approved_issue",
                                       return_value={"payloadSha256": STAMP}),
                          patch.object(controller.books, "adopt", return_value=observed)):
                        with self.assertRaisesRegex(runbooks.Held, denial):
                            _ = controller.source_head
                        plan = controller.adopt_external_head(authority)
                        self.assertFalse(controller.adoption_slot(version).exists())
                        with self.assertRaisesRegex(runbooks.Held, "APPROVED_ADOPTION_DRIFT"):
                            controller.adopt_external_head(authority, "0" * 64)
                        (root / "versions").mkdir()
                        occupied = root / "versions" / str(version + 2)
                        occupied.mkdir()
                        with self.assertRaisesRegex(runbooks.Held, "ADOPTION_RELEASE_SEQUENCE"):
                            controller.adopt_external_head(authority, plan["planSha256"])
                        occupied.rmdir()
                        receipt = controller.adopt_external_head(authority, plan["planSha256"])
                        self.assertEqual(receipt["status"], "EXTERNAL_HEAD_ADOPTED")
                        self.assertEqual(controller.source_head, version)
                        self.assertEqual(controller.source_probe(controller.books).probe_inputs,
                                         inputs)
                        again = controller.adopt_external_head(authority, plan["planSha256"])
                        self.assertEqual(again, receipt)

                        transaction = root / "failed-forward"
                        transaction.mkdir()
                        stop = {"planSha256": STAMP, "outputDirectory": str(root / "absent")}
                        failed = {"head": version, "stop": stop}
                        plan_hash = pipeline.digest(failed)
                        store.save(transaction / "plan", failed)
                        store.save(root / "forward", {"run": transaction.name, "plan": plan_hash})
                        store.save(root / "forward-stage", {"run": transaction.name})
                        with self.assertRaisesRegex(runbooks.Held, "ADOPTION_TRANSACTION_ACTIVE"):
                            controller.adopt_external_head(authority)
                        store.save(transaction / "stop.claim", stop)
                        reason = "RENEWAL_TIMEOUT"
                        store.save(transaction / "stop.failure", {"planSha256": pipeline.digest(stop), "reason": reason})
                        proof = pipeline.stop_no_effect_proof(transaction, failed, reason)
                        store.save(transaction / "stop-no-effect", proof)
                        revised = controller.adopt_external_head(authority)
                        self.assertEqual(revised["noEffectDispatch"],
                                         {"run": transaction.name, "receipt": pipeline.digest(proof)})
                        with self.assertRaisesRegex(runbooks.Held, "APPROVED_ADOPTION_DRIFT"):
                            controller.adopt_external_head(authority, plan["planSha256"])
                        controller.adopt_external_head(authority, revised["planSha256"])
                        self.assertTrue((transaction / "stop.claim").is_file())
                        self.assertTrue((root / "forward").is_file())

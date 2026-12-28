"""The Semantic pipeline treats a supervised gate as the gate it already knows."""
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import Mock, patch

import test_privileged_executor as executor
import test_semantic_discovery_drain_materials as drain_fixture
import gated_process_observation
from module_release import supervised_gate as gate

semantic, Held, drain = executor.semantic, executor.mandate.Held, drain_fixture.drain
OPTIONS = "JAVA_TOOL_OPTIONS=-XX:MaxRAM=1610612736 -XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"


def supervised_frame():
    old = executor.frame()
    old["Config"].update(Entrypoint=list(gate.ENTRY), Env=[*old["Config"]["Env"], OPTIONS])
    return old


def target(old):
    return dict(containerName="app", image=old["Image"], configurationSha256=semantic.semantic_configuration(old))


class Frame(unittest.TestCase):
    def test_the_successor_keeps_the_gate_and_starts_behind_it(self):
        old = supervised_frame()
        request, profile = semantic.prepare(old, target(old))
        self.assertEqual(request["Entrypoint"], gate.ENTRY)
        self.assertIn(OPTIONS, request["Env"])
        created = dict(old, Id="d" * 64, State=dict(Pid=0, Running=False), HostConfig=request["HostConfig"],
                       Config=dict(semantic.configuration(request), Hostname="d" * 12))
        engine = semantic.Engine("unused")
        engine.inspect = Mock(return_value=created)
        self.assertIs(engine.stopped_gate("d" * 64, "app", request, profile["image"]), created)

    def test_first_generation_projects_memory_and_gate_before_signing(self):
        from module_release import generation
        old = executor.frame()
        image = "sha256:" + "d"*64
        p = dict(ci=dict(imageId=image), generation=dict(bootstrapSha256="a"*64),
                 resilience=dict(restart=True, memory=dict(limitBytes=1536<<20, maxRamPercentage=75)))
        with patch.object(generation, "project", side_effect=lambda _, doc:doc):
            request, projected = semantic.prepare(old, target(old), image, {}, generation_profile=p)
        self.assertIn(OPTIONS, request["Env"])
        self.assertEqual(request["Entrypoint"], gate.ENTRY)
        self.assertEqual(request["HostConfig"]["Memory"], 1536<<20)
        self.assertEqual(request["HostConfig"]["MemorySwap"], 1536<<20)
        self.assertEqual(old["Config"]["Entrypoint"], semantic.ENTRY)
        plan = dict(request=request, template=semantic.profile_template(old), old=old["Id"],
                    target=projected, semanticGeneration={})
        self.assertEqual(semantic.allocated_profile(plan, "e"*64)["image"], image)

    def test_another_gate_is_still_refused(self):
        old = supervised_frame()
        old["Config"]["Entrypoint"][2] += " "
        with self.assertRaisesRegex(Held, "GATED_BASELINE"):
            semantic.prepare(old, target(old))


class Process(unittest.TestCase):
    command = executor.frame()["Config"]["Cmd"]

    def setUp(self):
        self.proc = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for pid in (42, 57):
            (self.proc / str(pid) / "ns").mkdir(parents=True)
        (self.proc / "42/task/42").mkdir(parents=True)
        (self.proc / "42/ns/net").touch()
        os.link(self.proc / "42/ns/net", self.proc / "57/ns/net")
        host = lambda *parts: self.proc if parts == ("/proc",) else Path(*parts)
        for module in (semantic, gated_process_observation):
            self.enterContext(patch.object(module, "Path", side_effect=host))
        self.enterContext(patch.object(os, "geteuid", return_value=0, create=True))
        self.enterContext(patch.object(signal, "SIGUSR1", 10, create=True))
        self.config = supervised_frame()["Config"]

    def observe(self, caught, children="", *, uid="10001"):
        for pid, argv, mask in ((42, gate.ENTRY + self.command, caught), (57, self.command, 0)):
            root = self.proc / str(pid)
            (root / "cmdline").write_bytes(gate.command_line(argv))
            (root / "stat").write_text(f"{pid} (name) S " + "0 " * 18 + f"{pid}00")
            user = uid if pid == 57 else "10001"
            (root / "status").write_text(f"Uid:\t{user} {user} {user} {user}\nNoNewPrivs:\t1\nSigCgt:\t{mask:016x}\n" + "".join(
                f"Cap{name}:\t0\n" for name in ("Inh", "Prm", "Eff", "Bnd", "Amb")))
        (self.proc / "42/task/42/children").write_text(children)
        return semantic.observe_process(self.config, 42)

    def test_every_state_has_the_generation_of_the_gate(self):
        for caught, children, kind in ((0, "", "UNPROVEN"), (gate.USR1 | gate.TERM, "", "GATE_WAITING"),
                                       (gate.TERM, "", "UNPROVEN"), (gate.TERM, "57", "APPLICATION_RUNNING")):
            with self.subTest(kind=kind, children=children):
                observed = self.observe(caught, children)
                self.assertEqual((observed["processKind"], observed["generation"]["pid"],
                                  observed["generation"]["startTicks"]), (kind, 42, 4200))

    def test_the_application_has_the_same_custody_checks(self):
        with self.assertRaisesRegex(ValueError, "GATED_PROCESS_NONROOT"):
            self.observe(gate.TERM, "57", uid="0")


class Materials(drain_fixture.DiscoveryMaterials):
    """Every existing check on the discovery materials, with a supervised container."""
    def setUp(self):
        super().setUp()
        self.config["Entrypoint"] = list(gate.ENTRY)
        self.before = self.materials(root=self.live)
        self.plan["rowModel"]["discoveryDrain"]["targetMaterialsSha256"] = self.before
        self.plan["discoveryCalculations"]["target"]["materialsSha256"] = self.before

    def test_the_calculator_reproduces_the_environment_of_the_shell(self):
        request = Mock(side_effect=InterruptedError)
        with patch.object(drain, "calculator_request", request), self.assertRaises(InterruptedError):
            drain.calculate("socket", self.image, self.args, self.config, self.mounts)
        self.assertIs(request.call_args.kwargs["gated"], True)


if __name__ == "__main__":
    unittest.main()

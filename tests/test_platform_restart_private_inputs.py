"""The governed restart reads the journal of a module whose configuration has private inputs."""
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]

import test_module_release as producer
from tools.platform_restart import identity
from tools.platform_restart.profile import Held


class PrivateInputTests(unittest.TestCase):
    def setUp(self):
        self.case = producer.ReleaseTest()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.enterContext(patch.object(identity, "custody"))
        self.policy = {}

    def release(self, private=True):
        if private:
            self.case.rt.docs[producer.OLD]["Config"]["Env"].append("SPRING_DATASOURCE_PASSWORD=fixture")
        call, request = self.case.governed_dispatch()
        for approvals, phase in enumerate(("plan", "apply", "migrate")):
            request["phase"] = phase
            result = call(approvals)
            request["digest"] = result["digest"]
        self.assertEqual(result["status"], "READY")

    def resolve(self, **changes):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(self.case.root, root / "state")
        profile = dict(self.case.p, journal=str(root / "state"))
        policy = dict(modules={profile["module"]: profile}, fingerprintKeyFile=self.case.p["fingerprintKeyFile"])
        (root / "profile.json").write_text(json.dumps({**policy, **changes}))
        def frame(cid):
            return {**copy.deepcopy(self.case.rt.docs[cid]), "Name": "/" + profile["container"]}
        docker = SimpleNamespace(cfg=dict(dockerSocket=profile["dockerSocket"]), release_launch=frame, release_frame=frame,
                                 image_defaults=lambda image: {})
        gate = dict(entrypoint=producer.ENTRY, identity=dict(source="module-release", module=profile["module"],
                                                             executorRoot=str(root), journalRoot=str(root / "state")))
        return identity.resolve(gate, profile["container"], dict(cid=producer.NEW), docker, {})

    def test_private_and_public_configurations(self):
        for private in (False, True):
            with self.subTest(private=private):
                if private:
                    self.setUp()
                self.release(private)
                self.assertEqual(self.resolve()["command"], self.case.p["gate"]["command"])

    def test_changed_private_input_is_still_refused(self):
        self.release()
        env = self.case.rt.docs[producer.OLD]["Config"]["Env"]
        env[-1] = "SPRING_DATASOURCE_PASSWORD=another"
        with self.assertRaisesRegex(Held, "MODULE_BASELINE_DRIFT"):
            self.resolve()

    def test_unavailable_key_is_a_stable_reason(self):
        self.release()
        with self.assertRaisesRegex(Held, "FINGERPRINT_KEY_UNAVAILABLE"):
            self.resolve(fingerprintKeyFile=str(self.case.root / "missing.key"))


if __name__ == "__main__":
    unittest.main()

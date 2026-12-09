"""Acceptance v5.1 issuance (task-29a): native root custody, real OpenSSL, real mandate ledger.

OUF_ACCEPTANCE_V51_NATIVE=1 refuses to skip without Linux root:root.
Disposable fixture keys only. No VPS, network or real installation inputs.
"""
import copy
from contextlib import nullcontext
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from tools.semantic_b1b2_authority import authority as A
from tools.semantic_b1_acceptance import acceptance as B
import test_semantic_provider_b1_acceptance_issuance as legacy

spec = importlib.util.spec_from_file_location("acceptance_v51_issuance", ROOT / "scripts/issue-semantic-provider-acceptance-v51.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
mspec = importlib.util.spec_from_file_location("mandates_for_acceptance_tests", ROOT / "tools/semantic_authority_mandates/mandates.py")
M = importlib.util.module_from_spec(mspec)
mspec.loader.exec_module(M)
NATIVE = os.environ.get("OUF_ACCEPTANCE_V51_NATIVE") == "1"
if NATIVE and (sys.platform != "linux" or os.geteuid() != 0 or os.getegid() != 0):
    raise RuntimeError("OUF_ACCEPTANCE_V51_NATIVE requires Linux root:root; refusing to skip")
OK = {"keyNotRevoked": True, "custodyIntact": True, "noOpenSecurityIncident": True}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@unittest.skipUnless(NATIVE, "set OUF_ACCEPTANCE_V51_NATIVE=1 under native Linux root")
class Native(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        self.temp = tempfile.TemporaryDirectory(prefix="ouf-acceptance-v51-test-", dir="/root")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.openssl = Path(shutil.which("openssl")).resolve(strict=True)
        version = subprocess.check_output([str(self.openssl), "version"]).decode().split()[1]
        key = self.root / "generated-test-key.pem"
        subprocess.run([str(self.openssl), "genpkey", "-algorithm", "Ed25519", "-out", str(key)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        public = subprocess.check_output([str(self.openssl), "pkey", "-in", str(key), "-pubout", "-outform", "DER"])
        self.f = legacy.Fixture(str(self.root), key.read_bytes(), public[len(A.DER_PREFIX):].hex(),
                                {"path": str(self.openssl), "sha256": sha(self.openssl.read_bytes()), "version": version})
        closure = []
        for name in sorted(m.CLOSURE):
            binding = self.f.put(self.f.delivery / name, (ROOT / name).read_bytes())
            closure.append(name + "=" + binding["sha256"])
        self.f.args.closure_file = closure
        self.f.args.generation = 3
        self.materialize()
        (self.root / "output").mkdir(mode=0o700)
        self.ledger = self.root / "mandates"
        self.ledger.mkdir(mode=0o700)
        self.f.args.mandate_root = str(self.ledger)
        self.args = self.f.args
        patcher = patch.object(m, "ROOT", Path(self.f.delivery))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.progress = {"phase": "PREFLIGHT", "outputCreated": False, "privateKeysRead": 0,
                         "signingAttempted": False, "signaturesIssued": 0, "writtenFiles": []}

    def materialize(self):
        for name, raw in self.f.files.items():
            path = Path(name)
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if path.exists():
                path.unlink()
            path.write_bytes(raw)
            path.chmod(0o600)

    def update_policy(self, change):
        policy = copy.deepcopy(self.f.policy)
        policy["keys"][0].update(change)
        self.f.update("trust_policy", policy)
        self.materialize()
        self.f.policy = policy

    def anchor(self):
        return {"path": self.args.trust_policy, "sha256": self.args.trust_policy_sha256}

    def generation(self, state="ACTIVE", not_before=None, preconditions=OK):
        nb = int(time.time()) - 10 if not_before is None else not_before
        return M.write_generation(str(self.ledger), self.anchor(), "fixture-installation", "fixture-entity",
                                  [{"keyRef": "installer-key", "notBefore": nb, "expiresAt": nb + 30 * 86400,
                                    "state": state}], preconditions, "renewal-job", "9" * 64)

    def plan(self):
        self.args.plan, self.args.apply, self.args.plan_sha256 = True, False, None
        return m.execute(self.args, self.progress)

    def apply(self):
        plan = self.plan()
        self.args.plan, self.args.apply, self.args.plan_sha256 = False, True, plan["planSha256"]
        return m.execute(self.args, self.progress)

    def denied(self, function):
        with self.assertRaises((A.AuthorityDenied, B.AcceptanceDenied)) as caught:
            function()
        return str(caught.exception)

    def test_plan_has_exact_v51_closure_generation_three_and_never_touches_the_key(self):
        Path(self.f.key).chmod(0)
        original = os.open
        opened = []
        def guard(path, *a, **kw):
            if str(path) == str(self.f.key):
                opened.append(path)
            return original(path, *a, **kw)
        with patch.object(os, "open", side_effect=guard):
            plan = self.plan()
            self.assertEqual(plan, self.plan())
        self.assertEqual(opened, [])
        self.assertEqual(plan["privateKeysRead"], 0)
        manifest = B.decode_manifest(plan["manifestRaw"].encode())
        self.assertEqual(set(manifest["softwareClosure"]["files"]), set(m.CLOSURE))
        self.assertEqual(manifest["generation"], 3)
        self.assertEqual(plan["mandate"]["generation"], 0)
        self.assertEqual(plan["ledger"]["generations"], 0)
        self.assertFalse((self.root / "output/issuance").exists())

    def test_generation_below_three_and_v5_closure_refused(self):
        self.args.generation = 2
        self.assertEqual(self.denied(self.plan), "ACCEPTANCE_GENERATION_REQUIRED")
        self.args.generation = 3
        self.args.closure_file = [n + "=" + "a" * 64 for n in sorted(legacy.m.CLOSURE)]
        self.assertEqual(self.denied(self.plan), "ACCEPTANCE_CLOSURE_SET_UNEXPECTED")

    def test_apply_signs_once_and_verifies_through_the_ledger(self):
        reads = []
        original = A.public_bytes
        def count(path, *a, **kw):
            if str(path) == str(self.f.key):
                reads.append(path)
            return original(path, *a, **kw)
        with patch.object(A, "public_bytes", side_effect=count):
            result = self.apply()
        self.assertEqual(result["status"], "SEMANTIC_PROVIDER_ACCEPTANCE_V51_ISSUED")
        self.assertEqual((result["privateKeysRead"], result["signaturesIssued"]), (1, 1))
        self.assertEqual(len(reads), 2)  # one key, hash checked before and after signing
        raw = Path(result["manifest"]["path"]).read_bytes()
        signature = Path(result["signature"]["path"]).read_bytes()
        authenticator = M.MandateAuthenticator(self.anchor(), str(self.ledger),
                                               {**m.cli_binding(self.args, "openssl"), "version": self.args.openssl_version})
        self.assertIs(authenticator.verify_b1b2_detached(raw, signature, "ARTIFACT_ACCEPTANCE", "fixture-issuer",
                                                         "fixture-installation", "fixture-entity"), True)
        for file in (self.root / "output/issuance").iterdir():
            self.assertEqual((file.stat().st_mode & 0o777, file.stat().st_nlink), (0o600, 1))

    def test_generation_six_issues_with_revised_recipes_and_same_rootfs(self):
        self.args.generation = 5
        g5 = B.decode_manifest(self.plan()["manifestRaw"].encode())
        recipes = copy.deepcopy(self.f.recipes)
        recipes["recipeRevision"] = 3
        recipes["routeSha256"] = sha(b"synthetic D-052 routes")
        southbound = recipes["roles"]["southbound"]["recipe"]
        for part in ("launch", "policy"):
            southbound[part] = self.f.put(self.root / "recipes-v3" / "southbound" / (part + ".json"),
                                         {"sources": [{"sha256": recipes["routeSha256"]}]})
        self.f.update("recipes_result", recipes)
        self.materialize()
        self.args.generation = 6
        self.args.output_name = "issuance-g6"
        plan = self.plan()
        self.assertEqual(plan["privateKeysRead"], 0)
        self.args.plan, self.args.apply, self.args.plan_sha256 = False, True, plan["planSha256"]
        result = m.execute(self.args, self.progress)
        raw = Path(result["manifest"]["path"]).read_bytes()
        g6 = B.decode_manifest(raw)
        self.assertEqual(g6["generation"], 6)
        for role in B.ROLES:
            self.assertEqual(g6["roles"][role]["rootfs"], g5["roles"][role]["rootfs"])
            self.assertEqual(g6["roles"][role]["recipe"], recipes["roles"][role]["recipe"])
        self.assertNotEqual(g6["roles"]["southbound"]["recipe"]["launch"],
                            g5["roles"]["southbound"]["recipe"]["launch"])
        signature = Path(result["signature"]["path"]).read_bytes()
        authenticator = M.MandateAuthenticator(self.anchor(), str(self.ledger),
                                               {**m.cli_binding(self.args, "openssl"), "version": self.args.openssl_version})
        self.assertTrue(authenticator.verify_b1b2_detached(raw, signature, "ARTIFACT_ACCEPTANCE", "fixture-issuer",
                                                          "fixture-installation", "fixture-entity"))

    def test_d107_issues_acceptance_from_staged_b1_and_fresh_d042_comparison(self):
        from test_prepare_semantic_provider_b1_rootfs_v3 import C as d042
        from test_semantic_provider_r3_v25 import fixture
        from tools.semantic_frame_compiler.quota_policy import D107_ROOT
        from tools.semantic_provider_r3 import compose
        from tools.semantic_provider_routes import custody as C, publication as P, quota_b1 as Q
        from tools.semantic_provider_routes import quota_migration as migration, quota_release as release, routes as R

        inputs, _, _ = fixture(sealed=True)
        policy = {}
        for row, role in zip(self.f.successors['containers'], B.ROLES):
            row['runtime'] = 'ouf-semantic-admitted-v2'
            recipe = {part: compose.document(inputs['files'][role + '/' + part])
                      for part in ('template', 'launch', 'context')}
            recipe['context']['containerId'] = self.f.cid[role]
            recipe['context']['rootfsPath'] = '/var/lib/docker/rootfs/overlayfs/' + self.f.cid[role]
            recipe['policy'] = policy[role] = compose.compile_policy(**recipe)
            self.f.recipes['roles'][role]['recipe'] = {
                part: self.f.put(self.root / 'recipes' / role / (part + '.json'), value)
                for part, value in recipe.items()}
        a2 = self.f.root / 'a2'
        self.f.put(a2 / 'successors.json', self.f.successors)
        receipt = A.decode(self.f.files[str(a2 / 'result.json')])
        receipt['manifest']['successors'] = self.f.successors
        receipt['manifest']['filesCreated'] = [self.f.bind(a2 / name)
                                               for name in ('successors.json', 'semantic-peer.json')]
        self.f.put(a2 / 'result.json', receipt)
        self.f.put(a2 / 'manifest.json', {k: receipt[k] for k in ('manifest', 'planSha256')})
        self.args.a2_successors_sha256 = self.f.bind(a2 / 'successors.json')['sha256']
        preparation = self.f.preparation
        preparation['files'] = {key: self.f.bind(a2 / name) for key, name in m.A_FILES.items()}
        self.f.rootfs['aSuccessors'] = preparation['files']['successors']
        self.f.update('rootfs_result', self.f.rootfs)
        self.f.update('recipes_result', self.f.recipes)
        self.materialize()
        old_result = self.apply()
        old = B.decode_manifest(Path(old_result['manifest']['path']).read_bytes())

        claim = self.root / 'quota'
        claim.mkdir(mode=0o700)
        for name in ('data', 'state'):
            (claim / name).mkdir(mode=0o700)
            (claim / name).chmod(0o755)
        C.write_once(claim / 'lock', b'')
        C.write_once(claim / 'candidate-apisix.yaml', b'candidate routes', P.SOURCE_META)
        window = claim / 'window.json'
        C.write_document(window, {'schema': 'ouf.semantic-provider-quota-window.v1',
                                  'opensAt': self.f.now - 60, 'closesAt': self.f.now + 3600})
        pins = SimpleNamespace(adapter_cid=self.f.cid['adapter'], southbound_cid=self.f.cid['southbound'],
                               window=str(window), window_sha256=sha(window.read_bytes()))
        previous = {key: compose.document(Path(item['path']).read_bytes())
                    for key, item in old['roles']['southbound']['recipe'].items()}
        routes, = [row for row in previous['policy']['sources'] if row['target'] == P.TARGET]
        staged = {'schema': migration.SCHEMA, 'predecessor': {'cids': self.f.cid, 'r3': {'version': 37}},
                  'window': P.binding(window, pins.window_sha256),
                  'predecessorAcceptanceSha256': old_result['manifest']['sha256'],
                  'predecessorRoutes': P.binding(routes['source'], routes['sha256']),
                  'candidateRoutes': P.binding(D107_ROOT + '/candidate-apisix.yaml', sha(b'candidate routes')),
                  'dataMount': migration.mount(D107_ROOT + '/data', migration.TARGET_DIR),
                  'stateMount': migration.mount(D107_ROOT + '/state', migration.STATE_TARGET) | {'readOnly': False}}
        C.write_document(claim / 'migration.json', {'status': 'QUOTA_MIGRATION_STAGED', 'plan': staged,
                                                   'planSha256': sha(R.canonical(staged))})
        pins.migration_sha256 = sha((claim / 'migration.json').read_bytes())
        successor = '9' * 64
        transaction = 'f' * 32
        context = previous['context'] | {'containerId': successor,
                                        'rootfsPath': '/var/lib/docker/rootfs/overlayfs/' + successor}
        template = copy.deepcopy(previous['template'])
        mounts = template['expectedOci']['mounts']
        next(row for row in mounts if row['destination'] == P.TARGET)['source'] = staged['candidateRoutes']['path']
        for bind in (staged['dataMount'], staged['stateMount']):
            mounts.append({'destination': bind['target'], 'source': bind['source'], 'type': 'bind',
                           'options': ['rbind', 'rprivate'] + (['rro'] if bind['readOnly'] else [])})
        for name, document in (('context', context), ('template', template)):
            C.write_document(claim / (name + '.json'), document)
        index = {'acceptance': old_result['manifest'],
                 **{k: P.binding(claim / (k + '.json'), sha((claim / (k + '.json')).read_bytes()))
                    for k in ('context', 'template')}}
        revised = Q.revise(previous, template, context, staged)
        frames = {}
        for role, cid, frame_policy in (('adapter', pins.adapter_cid, policy['adapter']),
                                        ('southbound', successor, revised['policy'])):
            frames[cid] = {'Id': cid, 'Name': '/' + role + '-quota', 'Image': self.f.image[role], 'RestartCount': 0,
                           'State': {'Status': 'created', 'Running': False, 'Pid': 0,
                                     'Paused': False, 'Restarting': False,
                                     'StartedAt': '0001-01-01T00:00:00Z'},
                           'Config': {'Labels': {Q.OWNER_LABEL: transaction}},
                           'HostConfig': {'Runtime': 'ouf-semantic-admitted-v2', 'RestartPolicy': {'Name': 'no'}},
                           'Mounts': [{'Source': row['source'], 'Destination': row['target'], 'Type': 'bind',
                                       'RW': not row['readOnly']} for row in frame_policy['manifest']['mounts']]}
        docker = SimpleNamespace(inspect=frames.__getitem__)

        def stage(action, index):
            path = claim / (action + '-inputs.json')
            C.write_document(path, index)
            pins.inputs, pins.inputs_sha256 = str(path), sha(path.read_bytes())
            pins.action = action + '-plan'
            pins.plan_sha256 = Q.execute(pins, docker=docker)['planSha256']
            pins.action = action + '-stage'
            return Q.execute(pins, docker=docker)

        with (patch.object(release, 'ROOT', claim),
              patch.object(migration, 'CANDIDATE_ROUTES', claim / 'candidate-apisix.yaml'),
              patch.object(migration, 'STATE_SOURCE', claim / 'state'),
              patch.object(migration.O, 'fenced', side_effect=lambda _: nullcontext()),
              patch.object(migration, 'predecessor_observation', return_value={'r3': {'version': 37}}),
              patch.object(migration, 'signed_policy', return_value=(None, previous['policy']))):
            a2_result = stage('a2', index)
            a2 = claim / 'a2'
            prep = {'root': str(a2), 'planSha256': a2_result['planSha256'],
                    'files': {k: P.binding(a2 / name, sha((a2 / name).read_bytes())) for k, name in m.A_FILES.items()}}
            roles = copy.deepcopy(self.f.rootfs['roles'])
            roles['southbound']['containerId'] = successor
            states = {row['containerId']: {'Status': 'created', 'Pid': 0, 'Running': False,
                                            'Paused': False, 'Restarting': False, 'Dead': False}
                      for row in roles.values()}
            for role, row in roles.items():
                seal = row['effectiveSeal']
                row['comparison'] = d042.corrected_comparison({
                    'role': role, 'rule': 'D-042', 'containerId': row['containerId'],
                    'imageId': row['imageId'], 'ancestors': [],
                    'effectiveSeal': seal, 'expectedSeal': seal, 'expectedUpperSeal': seal})
            rootfs_dir = claim / 'd042'
            rootfs_plan = {'output': str(rootfs_dir), 'roles': roles, 'aSuccessors': prep['files']['successors'],
                           'source': {'manifestSha256': 'a' * 64}, 'engine': {},
                           'previousResult': m.cli_binding(self.args, 'rootfs_result'),
                           'containerStatesSha256': sha(d042.canonical(states)),
                           'candidateSha256': {r: sha(d042.canonical(frames[row['containerId']]))
                                               for r, row in roles.items()}}
            rootfs_args = SimpleNamespace(plan_sha256=sha(d042.canonical(rootfs_plan)))
            for role, row in roles.items():
                setattr(rootfs_args, role + '_container_id', row['containerId'])
                setattr(rootfs_args, role + '_image_id', row['imageId'])
                for part in ('config_digest', 'archive', 'archive_sha256'):
                    setattr(rootfs_args, role + '_' + part, None)
            rootfs_docker = SimpleNamespace(states=lambda: states, selected=lambda spec: frames[spec['container_id']])
            with patch.object(d042, 'observe', return_value=rootfs_plan):
                result = d042.apply_plan(rootfs_args, rootfs_docker, rootfs_plan, {})
            comparison = result['roles']['adapter']['comparison']
            self.assertNotEqual(comparison, old['roles']['adapter']['rootfs']['comparison'])
            rootfs_path = rootfs_dir / 'result.json'
            recreation = a2 / 'candidate.json'
            index |= {'preparationA': prep, 'rootfs': P.binding(rootfs_path, sha(rootfs_path.read_bytes())),
                      'recreation': P.binding(recreation, sha(recreation.read_bytes()))}
            stage('b1', index)
            profile = copy.deepcopy(self.f.profile)
            profile['roles']['southbound']['containerName'] = 'southbound-quota'
            C.write_document(claim / 'profile.json', profile)
            recipes = claim / 'b1' / 'result.json'
            for field, path in (('installation_profile', claim / 'profile.json'), ('recreation_receipt', recreation),
                                ('rootfs_result', rootfs_path), ('recipes_result', recipes)):
                setattr(self.args, field, str(path))
                setattr(self.args, field + '_sha256', sha(path.read_bytes()))
            self.args.a2_root, self.args.a2_plan_sha256 = str(a2), prep['planSha256']
            self.args.a2_successors_sha256 = a2_result['successorsSha256']
            self.args.southbound_transaction = transaction
            self.args.window, self.args.window_sha256 = pins.window, pins.window_sha256
            self.args.generation, self.args.output_name = old['generation'] + 1, 'issuance-d107'
            self.progress['writtenFiles'] = []
            issued = self.apply()
            accepted = B.decode_manifest(Path(issued['manifest']['path']).read_bytes())
            self.assertEqual(issued['status'], 'SEMANTIC_PROVIDER_ACCEPTANCE_V51_ISSUED')
            self.assertEqual(accepted['roles']['adapter']['rootfs']['comparison'], comparison)
            self.assertEqual(accepted['roles']['southbound']['containerId'], successor)
            Q.accepted_candidate(accepted, pins.migration_sha256)

    def test_expired_generation_zero_renewed_by_the_ledger_still_signs(self):
        now = int(time.time())
        self.update_policy({"notBefore": now - 7200, "expiresAt": now - 3600})
        self.args.issued_at = now
        self.assertIn(self.denied(self.plan), ("EXACT_ACCEPTANCE_MANDATE_REQUIRED", "ACTIVE_MANDATE_REQUIRED"))
        self.generation(not_before=now - 60)
        self.args.issued_at = int(time.time())
        result = self.apply()
        self.assertEqual(result["status"], "SEMANTIC_PROVIDER_ACCEPTANCE_V51_ISSUED")

    def test_revocation_in_the_ledger_refuses_plan_and_sign(self):
        self.generation(state="REVOKED", not_before=int(time.time()) - 60,
                        preconditions={**OK, "keyNotRevoked": False})
        self.assertIn(self.denied(self.plan), ("EXACT_ACCEPTANCE_MANDATE_REQUIRED", "ACTIVE_MANDATE_REQUIRED"))
        self.assertFalse((self.root / "output/issuance").exists())

    def test_invalid_ledger_refuses_with_public_code(self):
        (self.ledger / (".tmp-1-" + "0" * 32)).write_bytes(b"partial")
        self.assertEqual(self.denied(self.plan), "MANDATE_TEMPORARY_ENTRY_PRESENT")

    def test_ledger_changed_between_plan_and_apply_changes_the_plan(self):
        plan = self.plan()
        self.generation(not_before=int(time.time()) - 60)
        self.args.plan, self.args.apply, self.args.plan_sha256 = False, True, plan["planSha256"]
        self.assertEqual(self.denied(lambda: m.execute(self.args, self.progress)), "PLAN_DIGEST_MISMATCH")
        self.assertFalse((self.root / "output/issuance").exists())

    def test_no_private_key_read_during_plan_audit(self):
        touched = []
        active = [True]
        self.addCleanup(active.__setitem__, 0, False)

        def audit(event, args):
            if not active[0] or event != "open" or not args:
                return
            if isinstance(args[0], (str, bytes, os.PathLike)) and os.fsdecode(args[0]) == str(self.f.key):
                touched.append(event)

        sys.addaudithook(audit)
        self.plan()
        self.assertEqual(touched, [])



class RunbookContract(unittest.TestCase):
    FILES = {"I": "scripts/issue-semantic-provider-acceptance-v51.py",
             "VI": "tools/semantic_acceptance_v51/issuance.py", "V0": "tools/semantic_acceptance_v51/__init__.py",
             "BA": "tools/semantic_b1_acceptance/acceptance.py", "B0": "tools/semantic_b1_acceptance/__init__.py",
             "AA": "tools/semantic_b1b2_authority/authority.py", "A0": "tools/semantic_b1b2_authority/__init__.py",
             "R51": "tools/semantic_runtime_v51/semantic_provider_docker_runtime_v51.py",
             "V51": "tools/semantic_runtime_v51/arming_verifier_v51.py",
             "MD": "tools/semantic_authority_mandates/mandates.py"}

    def test_pins_and_argument_cleaning(self):
        text = (ROOT / "ops/vps/acceptance-v51.sh").read_text()
        pins = dict(line.split("=", 1) for line in text.splitlines()
                    if line.split("=", 1)[0] in set(self.FILES) | {"C", "ISSUED_AT", "P"} and "=" in line)
        self.assertRegex(pins["C"], r"\A[0-9a-f]{40}\Z")
        for key in self.FILES:
            self.assertRegex(pins[key], r"\A[0-9a-f]{64}\Z", key)
        self.assertIn("--generation 3", text)
        self.assertIn("--mandate-root /var/lib/ouf-authority-mandates/b1b2", text)
        self.assertGreater(int(pins["ISSUED_AT"]), 1794672600)
        for key, path in self.FILES.items():
            raw = subprocess.check_output(["git", "cat-file", "blob", f"{pins['C']}:{path}"], cwd=ROOT)
            self.assertEqual(pins[key], sha(raw), path)
        result = subprocess.run(["bash", str(ROOT / "ops/vps/acceptance-v51.sh"), "apply", "x" + chr(13)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"ricevuti 1 caratteri", result.stderr)


if __name__ == "__main__":
    unittest.main()

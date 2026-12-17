"""The upgrade transaction under real systemd, interrupted at every change.

Real predecessor and successor workers (sealed capsules, private roots, TLS
IAM fixture, Ed25519), real temporary unit. Only its ExecStart is replaced, to
run the same code from source with the fixture's authority (transaction_runner).
Whatever the point of death, with no command given: one owner ends in service.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import unittest

import test_native_transport as fixture_transport  # first: it completes sys.path
import native_installation_fixture as fixture_installation
from tools.semantic_registry_operational_owner_v2 import core, installation, upgrade

ROOT = Path(__file__).resolve().parents[3]
RUNNER = Path(__file__).with_name('transaction_runner.py')
UNITS = Path('/etc/systemd/system')


def systemctl(*args, check=True):
    result = subprocess.run(['/usr/bin/systemctl', *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
    if check and result.returncode:
        raise AssertionError((args, result.stderr))
    return result.stdout.strip()


@unittest.skipUnless(os.environ.get('OUF_NATIVE_OPERATIONAL_OWNER') == '1', 'Explicit disposable native root scope required')
class Transaction(unittest.TestCase):
    def setUp(self):
        self.f = fixture_transport.NativeOwner(methodName='runTest')
        # One predecessor serves the whole matrix: hours, and a request per restart.
        self.f.mandate_seconds, self.f.attempts_per_hour = 6 * 3600, 360
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.prepare()

    def prepare(self):
        f = self.f
        old = fixture_installation.prepare(f, ROOT, real_unit=True)
        first = old['review']
        installation.install_files(first, old['authority'], old['attestor'])
        self.c1 = first['configuration']
        self.v1 = Path(self.c1['serviceUnitPath'])
        self.addCleanup(self.discard, self.v1)
        systemctl('daemon-reload')
        systemctl('enable', '--now', self.v1.name)
        path, sha = upgrade.installed_now(old['legacyFence'])
        pred = upgrade.predecessor(path, sha, str(old['legacyFence']))
        self.directory = f.root / 'upgrade-review'
        self.directory.mkdir(mode=0o700)
        spec = importlib.util.spec_from_file_location('upgrade_capsule_builder', ROOT / 'scripts/build-registry-operational-owner-v2-capsule.py')
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        builder.CASE_INPUTS = f.binding(f.root / 'captured-inputs.json')
        capsule = f.write(self.directory / 'capsule.py', builder.build('a' * 40)[0], 0o400)
        authority = {k: first[k] for k in ('executables', 'authorityProfile', 'stdlibHash', 'stdlibFileCount')}
        self.review = upgrade.compose(pred, self.c1['sourceManifest'], f.binding(capsule), authority, attempt=1,
                                      unit_parent=str(UNITS), mandate_ledger_root=str(f.mandate_root),
                                      authority_public={'fixture': True})
        self.path = f.write(self.directory / 'review.json', core.encoded(self.review))
        self.v2 = Path(self.review['serviceUnit']['path'])
        self.unit, _ = upgrade.transaction_unit(self.review, self.path)
        dropin = Path(str(self.unit) + '.d')
        dropin.mkdir(mode=0o755)
        self.addCleanup(shutil.rmtree, dropin, True)
        for unit in (self.v2, self.unit):
            self.addCleanup(self.discard, unit)
        self.settings = self.directory / 'settings.json'
        key = f.binding(f.signing_key)
        self.base = {'directory': str(self.directory), 'trust': str(f.trust), 'sourceManifest': self.c1['sourceManifest'],
                     'profile': {'keyBindings': {'installer': key, 'attestor': key},
                                 'keyRefs': {'installer': 'fixture-installer-key', 'attestor': 'fixture-attestor-key'}},
                     'inServiceSeconds': 3, 'dropin': str(dropin / 'fixture.conf')}
        (dropin / 'fixture.conf').write_text('[Service]\nExecStart=\nExecStart=' + ' '.join(self.command('upgrade-transaction')) + '\n')
        self.configure()
        self.until(lambda: self.ledger(self.c1)['publications'] >= 1, 45)
        self.act('upgrade-issue', 0)

    def discard(self, unit):
        systemctl('disable', '--now', unit.name, check=False)
        unit.unlink(missing_ok=True)
        systemctl('daemon-reload')
        systemctl('reset-failed', unit.name, check=False)

    def configure(self, **extra):
        self.settings.write_text(json.dumps(dict(self.base, **extra)))

    def command(self, action):
        return [str(Path(sys.executable).resolve()), '-I', '-B', '-S', str(RUNNER), str(self.settings), action, str(self.path),
                core.digest(self.review)]

    def act(self, action, code):
        result = subprocess.run(self.command(action), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=240)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result.stdout

    def until(self, condition, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                if condition():
                    return
            except (OSError, core.Denied):
                pass
            time.sleep(0.2)
        log = subprocess.run(['journalctl', '-u', self.unit.name, '-u', self.v1.name, '-u', self.v2.name, '-n', '40', '--no-pager'],
                             capture_output=True, text=True).stdout
        self.fail('deadline: ' + log)

    def ledger(self, c):
        return installation.read_object(Path(c['destinations']['ledgerRoot']) / 'state.json')

    def outcome(self):
        return upgrade.read_outcome(self.review, self.path)

    def reset(self):
        """Back to the approved, never used attempt over the same predecessor."""
        for unit in (self.unit, self.v2):
            self.discard(unit)
        c = self.review['configuration']
        root = Path(c['destinations']['installationRoot'])
        upgrade.switch(self.review, False)
        for path in (root, Path(c['destinations']['ledgerRoot']), self.directory / 'authority'):
            shutil.rmtree(path, True)
        for path in (root.parent / upgrade.claim_name(self.review), root.parent / upgrade.claim_name(self.review, 'issue-'),
                     root.parent / (upgrade.claim_name(self.review) + '.stop-v1.json'),
                     self.directory / 'outcome.json', self.directory / 'interrupted', self.directory / 'changes'):
            path.unlink(missing_ok=True)
        for path in self.directory.glob('*.tmp'):
            path.unlink()
        systemctl('enable', '--now', self.v1.name)
        self.act('upgrade-issue', 0)  # the approved window is shorter than the whole matrix

    def one_owner_serves(self):
        """The claim of every test, observed from outside the code under test."""
        outcome = self.outcome()
        new = outcome['status'] == 'V2_ACTIVE_PUBLISHED'
        self.assertEqual(outcome['complete'], new)
        c, unit, other = (self.review['configuration'], self.v2, self.v1) if new else (self.c1, self.v1, self.v2)
        if not new:
            self.assertIn(outcome['status'], ('PREDECESSOR_BACK_IN_SERVICE', 'REFUSED_NOTHING_CHANGED'))
        self.until(lambda: not self.unit.exists() and systemctl('show', self.unit.name, '--property=ActiveState', '--value') == 'inactive', 20)
        self.assertEqual(systemctl('is-enabled', unit.name), 'enabled')
        self.assertNotEqual(systemctl('is-enabled', other.name, check=False), 'enabled')
        self.until(lambda: systemctl('is-active', unit.name, check=False) == 'active'
                   and systemctl('is-active', other.name, check=False) != 'active', 30)
        # It really renews: corrupting the token makes the owner publish again.
        before = self.ledger(c)['publications']
        (self.f.output / 'token.jwt').unlink(missing_ok=True)
        self.until(lambda: self.ledger(c)['publications'] > before, 60)
        return outcome

    def test_upgrade_completes_and_the_temporary_unit_is_gone(self):
        out = json.loads(self.act('upgrade-install', 0))
        self.assertEqual((out['status'], out['reason'], out['runtimeEffectsMayBePartial']), ('V2_ACTIVE_PUBLISHED', 'PUBLISHED', False))
        self.one_owner_serves()
        # Asking again reports the same outcome and starts nothing.
        self.assertEqual(json.loads(self.act('upgrade-install', 0)), out)
        self.assertFalse(self.unit.exists())

    def test_lost_session_leaves_the_transaction_running(self):
        child = subprocess.Popen(self.command('upgrade-install'), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        self.until(lambda: upgrade.claimed(self.review), 30)
        os.killpg(child.pid, signal.SIGHUP)
        child.wait(10)
        self.until(self.outcome, 120)
        self.assertEqual(self.one_owner_serves()['status'], 'V2_ACTIVE_PUBLISHED')

    def test_iam_unreachable_brings_the_predecessor_back_and_is_not_a_success(self):
        self.f.reply = (503, {})
        out = json.loads(self.act('upgrade-install', 3))
        self.assertEqual((out['status'], out['reason'], out['complete']), ('PREDECESSOR_BACK_IN_SERVICE', 'V2_NOT_YET_PUBLISHED', False))
        self.f.reply = None
        self.one_owner_serves()

    def sealed(self, action, sha=None):
        result = subprocess.run([str(Path(sys.executable).resolve()), '-I', '-B', '-S', str(self.directory / 'capsule.py'), action,
                                 str(self.path), sha or core.digest(self.review)], stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=240)
        return result.returncode, json.loads(result.stdout)

    def test_sealed_capsule_restores_after_a_kill_and_its_exit_code_tells_the_truth(self):
        # A refusal before any effect says so.
        code, out = self.sealed('upgrade-install', '0' * 64)
        self.assertEqual((code, out['reasonCode'], out['runtimeEffectsMayBePartial']), (2, 'APPROVED_HASH_IS_NOT_THE_PREPARED_REVIEW', False))
        # Killed with the predecessor stopped; from here on the unit is the one
        # really installed, running the sealed capsule.
        self.configure(record=True, dieAtCommand='start ' + self.v2.name, sealedAfterDeath=True)
        self.act('upgrade-install', 3)
        code, out = self.sealed('upgrade-install')
        self.assertEqual((code, out['status'], out['complete'], out['reason'], out['runtimeEffectsMayBePartial']),
                         (3, 'PREDECESSOR_BACK_IN_SERVICE', False, 'UPGRADE_INTERRUPTED', False))
        self.one_owner_serves()

    def test_killed_before_every_change_one_owner_returns_by_itself(self):
        self.configure(record=True)
        self.act('upgrade-install', 0)
        self.until(lambda: not self.unit.exists(), 20)
        changes = (self.directory / 'changes').read_text().splitlines()
        self.assertGreater(len(changes), 25)
        step = int(os.environ.get('OUF_UPGRADE_EVERY', '1'))
        seen = {}
        for point in range(1, len(changes) + 1, step):
            with self.subTest(point=point, change=changes[point - 1]):
                self.reset()
                self.configure(dieBefore=point)
                subprocess.run(self.command('upgrade-install'), stdin=subprocess.DEVNULL, capture_output=True, timeout=240)
                self.assertTrue((self.directory / 'interrupted').exists())
                status = self.one_owner_serves()['status']
                seen[point] = status
                print(point, changes[point - 1], '->', status, flush=True)
        self.assertEqual(set(seen.values()), {'PREDECESSOR_BACK_IN_SERVICE', 'V2_ACTIVE_PUBLISHED'})


if __name__ == '__main__':
    unittest.main()

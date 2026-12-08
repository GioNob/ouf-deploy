"""Portable transaction tests and a Linux group-credential probe."""

import copy
import importlib.util
import os
from pathlib import Path, PurePosixPath
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/apply-gateway-operations-store-group-write-20261207.py'
SPEC = importlib.util.spec_from_file_location('gateway_store_group_write', SCRIPT)
app = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(app)


def entry(number, permissions, gid=57):
    return dict(device=3, inode=number, uid=0, gid=gid, mode=permissions)


class FakeHost(app.Host):
    def __init__(self, args):
        super().__init__(args)
        self.entries = dict(directory=entry(1, 0o750), sqlite=entry(2, 0o640),
                            wal=entry(3, 0o600), shm=entry(4, 0o640))
        original_settings = dict(StateDirectoryMode=0o750, UMask=0o027)
        self.units = {
            name: dict(uid=0, gid=57, settings=original_settings.copy(), active='inactive', clean=True,
                       loaded=False, sources=[[f'/fixture/{name}', entry(i, 0o644)]])
            for i, name in enumerate(args.units, 10)
        }
        self.parents = {name: entry(i, 0o755) for i, name in enumerate(args.units, 20)}
        self.installed = set()
        self.calls = []
        self.prevent_effective_override = False
        self.fail_reload = False

    def unit(self, name, directory):
        return copy.deepcopy(self.units[name])

    def store_state(self):
        return copy.deepcopy(self.entries)

    def drop_in_state(self, name, check_content):
        present = name in self.installed
        app.need(check_content or not present, 'MANAGED_DROP_IN_COLLISION')
        return self.parents[name], present

    def chmod_store(self, files, desired, returning):
        self.calls.append(('chmod', returning))
        for role, record in files.items():
            if record:
                self.entries[role]['mode'] = desired[role]

    def probe(self, account, gid, files):
        self.calls.append(('probe', account, gid))

    def set_drop_in(self, name, previous_parent, present):
        self.calls.append(('drop-in', name, present))
        if present:
            self.installed.add(name)
        else:
            self.installed.discard(name)

    def systemctl(self, *arguments):
        self.calls.append(arguments)
        if self.fail_reload:
            raise app.Held('SYSTEMCTL_FAILED')
        for name, config in self.units.items():
            config['loaded'] = name in self.installed
            config['settings'] = (app.TARGET_SETTINGS.copy() if config['loaded'] else
                                  dict(StateDirectoryMode=0o750, UMask=0o027))
            if config['loaded'] and self.prevent_effective_override:
                config['settings']['UMask'] = 0o027


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(action='plan', store=Path('/state/test/store.sqlite'), state_root=Path('/state'),
                                    unit_directory=Path('/units'), systemctl=Path('/systemctl'),
                                    units=sorted(app.DEFAULT_UNITS), store_gid=None, probe_user='group-member',
                                    plan_sha256=None, journal=Path('/private/journal'))
        self.host = FakeHost(self.args)
        self.journal = None
        for name, replacement in (
            ('account_record', lambda user, gid: dict(uid=201, primaryGid=202)),
            ('read_journal', lambda path: copy.deepcopy(self.journal)),
            ('save_journal', self.save_journal),
        ):
            patcher = patch.object(app, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def save_journal(self, args, plan, phase, initial=False):
        self.assertEqual(self.journal is None, initial)
        self.journal = dict(plan=copy.deepcopy(plan), phase=phase, planSha256=app.digest(plan))

    def action(self, mode):
        self.args.action = mode
        return app.run_action(self.args, self.host)

    def approve(self):
        plan = self.action('plan')
        self.args.plan_sha256 = plan['planSha256']
        return plan

    def test_plan_apply_verify_idempotence_and_exact_return(self):
        before = copy.deepcopy(self.host.entries)
        original_units = copy.deepcopy(self.host.units)
        plan = self.approve()
        self.assertEqual(plan['store']['directory'], dict(before='0750', after='2770'))
        self.assertEqual(plan['store']['wal'], dict(before='0600', after='0660'))
        self.assertEqual(plan['units'][self.args.units[0]]['UMask'], dict(before='0027', after='0007'))
        self.assertEqual(self.host.calls, [])
        self.assertIsNone(self.journal)
        self.assertEqual(self.action('apply')['status'], 'APPLIED')
        self.assertEqual({role: info['mode'] for role, info in self.host.entries.items()}, app.STORE_MODES)
        self.assertLess(self.host.calls.index(('daemon-reload',)), self.host.calls.index(('chmod', False)))
        self.host.calls.clear()
        self.assertEqual(self.action('verify')['status'], 'VERIFIED')
        self.assertEqual(self.action('apply')['status'], 'ALREADY_APPLIED')
        self.assertEqual([call[0] for call in self.host.calls], ['probe', 'probe'])
        self.assertEqual(self.action('return')['status'], 'RETURNED')
        self.assertEqual(self.host.entries, before)
        self.assertEqual(self.host.units, original_units)
        self.assertEqual(self.host.installed, set())
        self.host.calls.clear()
        self.assertEqual(self.action('return')['status'], 'ALREADY_RETURNED')
        self.assertEqual(self.host.calls, [])
        with self.assertRaisesRegex(app.Held, 'JOURNAL_PHASE'):
            self.action('apply')

    def test_stale_plan_and_active_owner_are_held_before_writes(self):
        self.approve()
        self.host.entries['sqlite']['inode'] += 1
        with self.assertRaisesRegex(app.Held, 'PLAN_SHA256_MISMATCH'):
            self.action('apply')
        self.approve()
        self.host.units[self.args.units[0]]['active'] = 'active'
        with self.assertRaisesRegex(app.Held, 'STORE_OWNER_UNIT_NOT_QUIESCED'):
            self.action('apply')
        self.assertIsNone(self.journal)
        self.assertEqual(self.host.calls, [])

    def test_ineffective_override_is_detected_before_chmod_and_can_return(self):
        self.approve()
        self.host.prevent_effective_override = True
        with self.assertRaisesRegex(app.Held, 'EFFECTIVE_UNIT_SETTINGS_MISMATCH'):
            self.action('apply')
        self.assertNotIn(('chmod', False), self.host.calls)
        self.assertEqual(self.journal['phase'], 'applying')
        self.assertEqual(self.action('return')['status'], 'RETURNED')
        self.assertEqual(self.host.entries['directory']['mode'], 0o750)

    def test_resume_after_reload_failure(self):
        self.approve()
        self.host.fail_reload = True
        with self.assertRaisesRegex(app.Held, 'SYSTEMCTL_FAILED'):
            self.action('apply')
        self.assertEqual(self.journal['phase'], 'applying')
        self.assertEqual(self.host.entries['sqlite']['mode'], 0o640)
        self.host.fail_reload = False
        self.assertEqual(self.action('apply')['status'], 'APPLIED')
        self.host.fail_reload = True
        with self.assertRaisesRegex(app.Held, 'SYSTEMCTL_FAILED'):
            self.action('return')
        self.assertEqual(self.journal['phase'], 'returning')
        self.host.fail_reload = False
        self.assertEqual(self.action('return')['status'], 'RETURNED')

    def test_verify_accepts_later_sidecars_but_return_requires_preimage(self):
        self.host.entries['wal'] = None
        self.host.entries['shm'] = None
        self.assertEqual(self.approve()['store']['shm'], 'ABSENT')
        self.action('apply')
        self.host.entries['wal'] = entry(9, 0o660)
        self.assertEqual(self.action('verify')['status'], 'VERIFIED')
        self.host.entries['wal']['mode'] = 0o640
        with self.assertRaisesRegex(app.Held, 'STORE_MODE_MISMATCH'):
            self.action('verify')
        with self.assertRaisesRegex(app.Held, 'STORE_ENTRY_PRESENCE_CHANGED'):
            self.action('return')
        self.host.entries['wal'] = None
        self.assertEqual(self.action('return')['status'], 'RETURNED')

    def test_return_holds_on_changed_unit_frame_and_probe_rejects_owner(self):
        self.approve()
        self.action('apply')
        self.host.units[self.args.units[0]]['sources'][0][1]['inode'] += 1
        with self.assertRaisesRegex(app.Held, 'UNIT_SOURCE_OR_OWNER_CHANGED'):
            self.action('return')
        with self.assertRaisesRegex(app.Held, 'PROBE_USER_OWNS_STORE_ENTRY'):
            app.check_probe_owner(dict(uid=0), self.host.entries)

    def test_custom_path_group_unit_and_defaults(self):
        with patch.object(app, 'Path', PurePosixPath):
            args = app.parse_args(['--plan', '--probe-user', 'group-member', '--journal', '/private/journal'])
            custom = app.parse_args(['--plan', '--probe-user', 'group-member', '--store', '/sample/state/team/db.sqlite',
                                     '--state-root', '/sample/state', '--store-gid', '57', '--unit', 'custom.service',
                                     '--unit-directory', '/sample/system', '--systemctl', '/sample/bin/systemctl',
                                     '--journal', '/private/journal'])
        self.assertEqual(args.units, sorted(app.DEFAULT_UNITS))
        self.assertIsNone(args.store_gid)
        self.assertEqual(custom.units, ['custom.service'])
        self.assertEqual(custom.store_gid, 57)
        self.assertEqual(custom.store, PurePosixPath('/sample/state/team/db.sqlite'))

    def test_systemctl_reads_permission_properties_and_rejects_multiple_state_directories(self):
        args = SimpleNamespace(store=PurePosixPath('/state/test/db.sqlite'), state_root=PurePosixPath('/state'),
                               unit_directory=PurePosixPath('/units'))
        host = app.Host(args)
        name = 'example.service'
        values = dict(Id=name, LoadState='loaded', ActiveState='inactive', NeedDaemonReload='no',
                      FragmentPath='/vendor/example.service', DropInPaths=str(host.drop_in(name)),
                      StateDirectory='test', StateDirectoryMode='2770', UMask='0007', User='root', Group='57',
                      DynamicUser='no', RootDirectory='', RootImage='')
        account = SimpleNamespace(pw_uid=0, pw_gid=0)
        with patch.dict(sys.modules, {'pwd': SimpleNamespace(getpwnam=lambda _: account), 'grp': SimpleNamespace()}):
            with patch.object(host, 'systemctl', side_effect=lambda *args: '\n'.join(f'{k}={v}' for k, v in values.items())) as ctl:
                with patch.object(app, 'Path', PurePosixPath), patch.object(app, 'file_metadata', return_value=entry(1, 0o644)):
                    result = host.unit(name, args.store.parent)
                    self.assertTrue(result['loaded'])
                    self.assertEqual(result['settings'], app.TARGET_SETTINGS)
                    self.assertEqual(result['sources'], [['/vendor/example.service', entry(1, 0o644)]])
                    self.assertTrue(ctl.call_args.args[2].startswith('--property='))
                    values['StateDirectory'] = 'test unrelated'
                    with self.assertRaisesRegex(app.Held, 'UNIT_STATE_DIRECTORY_MISMATCH'):
                        host.unit(name, args.store.parent)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Linux root group probe')
class NativeModeTests(unittest.TestCase):
    def test_real_group_probe_preserves_sqlite_and_sidecar_content(self):
        import pwd

        user = next((p for p in pwd.getpwall() if p.pw_uid > 0 and p.pw_gid > 0), None)
        if user is None:
            self.skipTest('requires a non-root account and group')
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            root.chmod(0o755)
            directory = root / 'state'
            directory.mkdir()
            os.chown(directory, 0, user.pw_gid)
            directory.chmod(0o750)
            args = SimpleNamespace(store=directory / 'db.sqlite', timeout=10)
            host = app.Host(args)
            with sqlite3.connect(args.store) as db:
                db.execute('PRAGMA journal_mode=WAL')
                db.execute('CREATE TABLE sample (value TEXT)')
                db.execute("INSERT INTO sample VALUES ('fixture')")
                db.commit()
                paths = [directory / name for name in host.files.values()]
                for path in paths:
                    os.chown(path, 0, user.pw_gid)
                    path.chmod(0o640)
                content = [path.read_bytes() for path in paths]
                old = host.store_state()
                account = app.account_record(user.pw_name, user.pw_gid)
                with self.assertRaisesRegex(app.Held, 'GROUP_WRITE_PROBE_FAILED'):
                    host.probe(account, user.pw_gid, old)
                host.chmod_store(old, app.STORE_MODES, returning=False)
                host.probe(account, user.pw_gid, host.store_state())
                self.assertEqual(set(directory.iterdir()), set(paths))
                self.assertEqual([path.read_bytes() for path in paths], content)
                host.chmod_store(host.store_state(), {role: record['mode'] for role, record in old.items()}, True)
                self.assertEqual(host.store_state(), old)
                self.assertEqual([path.read_bytes() for path in paths], content)
            db.close()


if __name__ == '__main__':
    unittest.main()

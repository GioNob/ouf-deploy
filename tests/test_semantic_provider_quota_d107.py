"""Offline D-107 publication and route custody. No operator entry points run."""

from contextlib import nullcontext
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.semantic_provider_routes import custody as C, publication as P, quota_migration as M
from tools.semantic_provider_routes import quota_release as Q, routes as R
from test_semantic_provider_routes_d052 import api_bytes


class QuotaRelease(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        (self.root / 'data').mkdir()
        (self.root / 'releases').mkdir()
        self.file = self.root / 'data' / Q.DATA
        self.initial = b'{ "timeWindowSeconds": 60, "count": 200 }\n'
        self.file.write_bytes(self.initial)
        self.profile = self.root / 'profile.json'
        (self.root / 'active.json').write_bytes(R.canonical({'status': 'QUOTA_ACTIVATED',
                                                             'initial': Q.describe(self.initial)}))
        (self.root / 'head.json').write_bytes(b'null\n')
        self.enterContext(patch.object(C, 'locked', return_value=nullcontext()))
        self.enterContext(patch.object(C, 'directory', side_effect=lambda path, **_: path.stat()))
        self.enterContext(patch.object(C, 'sync_dir'))
        self.enterContext(patch.object(C, 'read', side_effect=self.read))
        self.enterContext(patch.object(C, 'write_once', side_effect=self.write_once))

    @staticmethod
    def read(path, expected=None, *, metadata=None, limit=1048576):
        raw = Path(path).read_bytes()
        R.require(len(raw) <= limit and (expected is None or R.sha(raw) == expected), 'CUSTODY')
        return raw

    @staticmethod
    def write_once(path, raw, metadata=None):
        with path.open('xb') as stream:
            stream.write(raw)

    def declare(self, count, window):
        value = {'gateway': {'values': {Q.PREFIX + 'count': count, Q.PREFIX + 'timeWindowSeconds': window}}}
        raw = R.canonical(value)
        self.profile.write_bytes(raw)
        return R.sha(raw)

    def publish(self, release, count, window, expected, **options):
        return Q.execute('apply', root=self.root, release=release, profile_path=self.profile,
                         profile_sha=self.declare(count, window), expected=expected, **options)

    def test_two_publications_and_exact_snapshot_returns_with_same_r3(self):
        signature = self.root / 'r3.signature.json'
        signature.write_bytes(b'synthetic retained signature')
        sealed_routes = self.root / 'apisix.yaml'
        sealed_routes.write_bytes(b'candidate sealed routes')
        readbacks = []
        first = self.publish('one', 300, 65, R.sha(self.initial),
                             readback=lambda _, raw: readbacks.append(raw))
        self.assertEqual(readbacks, [self.initial, Q.encoded({'count': 300, 'timeWindowSeconds': 65})])
        second = self.publish('two', 310, 70, first['after']['sha256'])
        self.assertEqual(second['parent'], 'one')
        self.declare(1, 1)
        with self.assertRaisesRegex(R.Held, 'QUOTA_RETURN_HEAD_CHANGED'):
            Q.execute('return', root=self.root, release='stale', returned='one', expected=second['after']['sha256'])
        returned = Q.execute('return', root=self.root, release='three', returned='two', expected=second['after']['sha256'])
        self.assertEqual(returned['after'], first['after'])
        Q.execute('return', root=self.root, release='four', returned='three', expected=returned['after']['sha256'])
        self.assertEqual(self.file.read_bytes(), (self.root / 'releases' / 'two' / 'after').read_bytes())
        self.assertEqual((self.root / 'releases' / 'one' / 'before').read_bytes(), self.initial)
        self.assertEqual(signature.read_bytes(), b'synthetic retained signature')
        self.assertEqual(sealed_routes.read_bytes(), b'candidate sealed routes')

    def test_first_ordinary_return_uses_exact_bytes(self):
        first = self.publish('one', 310, 70, R.sha(self.initial))
        Q.execute('return', root=self.root, release='back', returned='one', expected=first['after']['sha256'])
        self.assertEqual(self.file.read_bytes(), self.initial)

    def test_invalid_profile_and_live_file_block_before_effect(self):
        for count, window in ((True, 60), (1, 0), (1001, 3600), (999, 3601), ('12', 20), (1.0, 4)):
            with self.subTest(count=count, window=window), self.assertRaisesRegex(R.Held, 'QUOTA_INVALID'):
                self.publish('bad', count, window, R.sha(self.initial))
        for raw in (b'{"count":1,"count":2,"timeWindowSeconds":60}', b'{"count":1.0,"timeWindowSeconds":60}',
                    b'{"count":2}', b'{"count":2,"timeWindowSeconds":null}', b' ' * 129):
            self.file.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(R.Held):
                Q.execute('read', root=self.root)
        self.assertEqual(list((self.root / 'releases').iterdir()), [])

    def test_reconcile_after_rename_and_uncertain_readback(self):
        def verify(_, raw):
            R.require(raw == self.initial, 'READBACK_INTERRUPTED')

        with self.assertRaisesRegex(R.Held, 'READBACK_INTERRUPTED'):
            self.publish('one', 1, 1, R.sha(self.initial), readback=verify)
        with self.assertRaisesRegex(R.Held, 'QUOTA_RECONCILIATION_REQUIRED'):
            Q.execute('read', root=self.root)
        result = Q.execute('reconcile', root=self.root, release='one')
        self.assertEqual(result['after']['quota'], {'count': 1, 'timeWindowSeconds': 1})
        self.assertEqual(result, Q.execute('reconcile', root=self.root, release='one'))

    def test_reconcile_before_rename(self):
        replace = os.replace

        def interrupt(src, dst):
            if dst == self.file:
                raise OSError('synthetic interruption')
            return replace(src, dst)

        with patch.object(Q.os, 'replace', side_effect=interrupt), self.assertRaises(OSError):
            self.publish('one', 1000, 3600, R.sha(self.initial))
        self.assertEqual(Q.execute('reconcile', root=self.root, release='one')['status'],
                         'QUOTA_UNCHANGED_AFTER_INTERRUPTION')
        self.assertEqual(Q.execute('read', root=self.root)['sha256'], R.sha(self.initial))


class Migration(unittest.TestCase):
    def test_exact_predecessor_candidate_predecessor(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'apisix.yaml'
            document = R.parse_routes(api_bytes())
            document['routes'][0]['plugins']['limit-count']['count'] = 37
            document['routes'][1]['plugins']['limit-count']['time_window'] = 83
            original = b' ' + R.canonical(document) + b'\n' + R.TRAILER
            path.write_bytes(original)
            reader = b'return function() local file = io.open(RATE_FILE, "r") end\n'
            state = M.STATE_TARGET
            candidate, old = M.route_delta(path.read_bytes(), reader, state)
            self.assertEqual([row['quota'] for row in old], [{'count': 37, 'timeWindowSeconds': 60},
                                                            {'count': 20, 'timeWindowSeconds': 83}])
            plan = {'stateDirectory': state, 'routes': old, 'readerSha256': R.sha(reader),
                    'predecessorRoutes': P.binding(P.SOURCE, R.sha(original)),
                    'candidateRoutes': P.binding(M.CANDIDATE_ROUTES, R.sha(candidate))}
            projection = M.candidate_projection(M.CANDIDATE_ROUTES, candidate, original, reader, plan)
            self.assertEqual(projection['sha256'], R.sha(candidate))
            self.assertNotIn(b'TEST_KEY', R.canonical(projection))
            self.assertNotIn(b'RECEIPT_KEY_ENV', R.canonical(projection))
            with self.assertRaises(R.Held):
                M.candidate_projection(M.CANDIDATE_ROUTES, candidate.replace(b'9443', b'9444'), original, reader, plan)
            with self.assertRaises(R.Held):
                R.project(path, candidate)
            # Reconstruct the old route document for comparison while retaining
            # the real fixture bytes independently across both selections.
            expected = R.parse_routes(candidate)
            for previous, current in zip(document['routes'], expected['routes']):
                current['plugins']['serverless-post-function']['functions'].pop()
                current['plugins']['limit-count'] = previous['plugins']['limit-count']
            self.assertEqual(expected, document)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(R.parse_routes(path.read_bytes()), document)

    def test_return_requires_signed_predecessor_and_exact_private_backup(self):
        original = api_bytes()
        digest = R.sha(original)
        routes = [{'id': 's', 'uri': '/search', 'method': 'POST', 'quota': {'count': 37, 'timeWindowSeconds': 91}}]
        cids = {'adapter': '1' * 64, 'southbound': '2' * 64}
        plan = {'schema': M.SCHEMA, 'predecessorRoutes': P.binding(P.SOURCE, digest), 'routes': routes,
                'predecessor': {'cids': cids},
                'predecessorAcceptanceSha256': 'a' * 64, 'predecessorFramePolicySha256': 'd' * 64}
        receipt = {'status': 'QUOTA_MIGRATION_STAGED', 'planSha256': R.sha(R.canonical(plan)), 'plan': plan}
        observed = {'r3': {'authorization': {'sha256': 'b' * 64}}}
        policy = {'sources': [M.mount(P.SOURCE, P.TARGET) | {'sha256': digest}]}
        auth = {'acceptanceSha256': 'a' * 64, 'roles': {'southbound': {'framePolicySha256': 'd' * 64}}}
        pins = SimpleNamespace(migration_sha256='c' * 64, acceptance_sha256='a' * 64, r3_head_sha256='b' * 64,
                               adapter_cid=cids['adapter'], southbound_cid=cids['southbound'])
        with (patch.object(M.O, 'fenced', return_value=nullcontext()),
              patch.object(C, 'locked', return_value=nullcontext()),
              patch.object(C, 'read', side_effect=[R.canonical(receipt), original]),
              patch.object(P, 'route_source', return_value=original),
              patch.object(M, 'predecessor_observation', return_value=observed),
              patch.object(M, 'signed_policy', return_value=(auth, policy))):
            result = M.verify_return(pins, docker=object())
        self.assertEqual(result['routes'], routes)
        self.assertEqual(result['predecessorRoutesSha256'], digest)

    def test_signed_route_binding_needs_full_digest(self):
        policy = {'sources': [M.mount(P.SOURCE, P.TARGET) | {'sha256': 'a' * 64}]}
        M.route_source(policy, P.SOURCE, 'a' * 64)
        with self.assertRaisesRegex(R.Held, 'QUOTA_SIGNED_ROUTES_UNPROVEN'):
            M.route_source(policy, P.SOURCE, 'b' * 64)

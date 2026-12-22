"""Semantic-only successors reuse signed cohort documents across R3 owners."""

from pathlib import Path, PurePosixPath
import runpy
import shutil
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_r3_semantic_t2_books as historical
import test_semantic_provider_r3_adapter_transition as d115
import test_semantic_provider_r3_v12 as v12


ROOT, T2 = historical.ROOT, historical.T2
AUTH = 'tools/semantic_provider_operation/authorization.py'


DRAIN = dict(maxSeconds=17, harnessSha256="7"*64, sourceMaterialsSha256="4"*64,
             targetMaterialsSha256="5"*64, sourceDigest="a"*64, targetDigest="a"*64,
             v33Sha256="3"*64, v33Checksum=33)
DRAIN_B = dict(DRAIN, sourceMaterialsSha256=DRAIN["targetMaterialsSha256"],
               targetMaterialsSha256="6"*64, targetDigest="b"*64)


STEP_A = {"forward": "forward-A", "return": "return-A-to-85"}
STEP_B = {"forward": "forward-B", "return": "return-B-to-A"}


class AnyOrigin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        historical.SemanticT2.setUpClass()
        cls.fixture = historical.SemanticT2()
        cls.C = cls.fixture.composer
        variant = runpy.run_path(str(ROOT / 'scripts/semantic_t2_book_sources.py'))['variant']
        sources = variant(d115.candidate_sources(), release=True)
        cls.adoption_upgrade = historical.load_controller(
            sources, 'tools/semantic_provider_r3/upgrade.py',
            'tools.semantic_provider_r3.release_upgrade')
        cls.adoption_upgrade.C = cls.C
        cls.release_issuer = historical.load_controller(
            sources, 'scripts/issue-semantic-provider-operation-authorization.py', 'release_issuer')
        cls.book = runpy.run_path(str(ROOT / 'scripts/semantic-t2-r3-book.py'))
        cls.pin = runpy.run_path(str(ROOT / 'scripts/pin-semantic-t2-a2.py'))

    def publications(self, *, quota_steps=False, authority=None):
        C = self.C
        origin, retained, _ = d115.fixture()
        if authority:
            trust, sign = authority
            retained = d115.change_input(retained, 'settings', lambda cfg: cfg.update(trust))
            retained = d115.change_input(retained, 'acceptance', lambda value: value.update(
                trustPolicy=trust['anchorBinding'], issuedAt=1400))
            acceptance = retained['files']['acceptance']
            retained = d115.change_input(retained, T2.D115.INPUT, lambda plan: plan.update(
                forwardAcceptanceSha256=C.sha(acceptance)))
            retained['files']['adapterAcceptanceSignature'] = sign(acceptance)
        base = d115.composed(retained, origin, 40)
        activated = self.fixture.inputs(41, base, retained)
        issued = self.fixture.head(base)['authorization']['issuedAt']
        head41 = self.fixture.issuer.compose_next(activated, self.fixture.head(base), issued)
        signed = self.fixture.head(head41)['authorization']
        yield head41, activated

        cid, image = '7' * 64, 'sha256:' + '7' * 64
        dat = {key: raw for key, raw in activated['files'].items() if key != T2.INPUT}
        adapter = d115.replace_adapter(dat, cid=cid, image=image, transaction='7' * 32, seal='9' * 64)
        if authority:
            acceptance = C.document(adapter['acceptance'])
            adapter['acceptance'] = C.ACCEPT.build_acceptance(**(acceptance | {'issuedAt': 1500}))
        adapter = d115.receipt_files(adapter, 6, signed['acceptanceSha256'])
        if authority:
            adapter['adapterAcceptanceSignature'] = sign(adapter['acceptance'])
        prior_signature = dat['adapterAcceptanceSignature']
        b1 = C.document(adapter['adapterB1'])
        b1['previousAcceptanceSignature'] = {'path': '/inputs/origin-signature.json',
                                             'sha256': C.sha(prior_signature)}
        adapter['adapterB1'] = C.canonical(b1)
        transport = C.document(head41['documents'][f'versions/41/{T2.SOUTHBOUND}'])
        window = C.document(dat[T2.D115.INPUT]) | {
            'origin': signed,
            'originSouthboundTransport': transport,
            'forwardAdapter': {'containerId': cid, 'imageId': image},
            'forwardAcceptanceSha256': C.sha(adapter['acceptance']),
        }
        inputs = {**activated, 'files': adapter | {T2.D115.INPUT: C.canonical(window)}}
        head42 = d115.composed(inputs, head41, 42)
        yield head42, inputs

        inputs = {**inputs, 'files': {key: adapter[key] for key in C.DATA_INPUTS_V25}}
        forward, returning, _, _, _ = d115.quota_fixture.Migration().quota_inputs(inputs, head42)
        head43 = C.compose(inputs | {'files': forward}, 43, sequence=43,
                           supersedes=C.sha(head42['authorization']))
        if quota_steps:
            yield head43, inputs | {'files': forward}
        head44 = C.compose(inputs | {'files': returning}, 44, sequence=44,
                           supersedes=C.sha(head43['authorization']))
        yield head44, inputs | {'files': returning}

    def adoption(self, count, *, broken=False, wrong_profile=False, wrong_peer=False,
                 runtime_drift=False, invalid_signature=None, authority=None,
                 live_journal=None, drift=None):
        C = self.C
        book = self.book
        rows = list(self.publications(quota_steps=True, authority=authority))[:count]
        if runtime_drift:
            inputs = d115.change_input(rows[1][1], 'settings',
                                       lambda cfg: cfg['runtimeBinding'].update(sha256='f' * 64))
            rows[1] = d115.composed(inputs, rows[0][0], 42), inputs
        if wrong_profile:
            previous, original = rows[0]
            files = {key: original['files'][key] for key in C.DATA_INPUTS_V25}
            inputs = {'files': files, 'sources': original['sources']}
            for step in range(1, count):
                number = C.document(previous['authorization'])['sequence'] + 1
                previous = C.compose(inputs, number, sequence=number,
                                     supersedes=C.sha(previous['authorization']))
                rows[step] = previous, inputs
        payloads = [C.document(row['authorization']) for row, _ in rows]
        if broken:
            payloads[1]['supersedes'] = 'f' * 64
        docs = {name: raw for row, _ in rows for name, raw in row['documents'].items()}
        settings = C.document(rows[-1][1]['files']['settings'])
        root = PurePosixPath(settings['installRoot'])
        archive, base = payloads[0], payloads[-1]
        for value in payloads:
            docs[f"authorization/{value['sequence']}.json"] = C.canonical(value)
        artifacts = {}
        steps = []
        for i, (_, inputs) in enumerate(rows[1:], 1):
            folder = root / f'adoption-inputs-{i}'
            index = {'schema': 'ouf.semantic-provider-r3-inputs.v1', 'files': {}, 'sources': {}}
            config = C.document(inputs['files']['settings'])
            owner = C.document(inputs['files']['coordinator'])
            artifacts[config['coordinatorBinding']['path']] = inputs['files']['coordinator']
            for kind in ('files', 'sources'):
                for key, data in inputs[kind].items():
                    path = str(folder / kind / key)
                    if kind == 'files' and key == 'coordinationJournal' and live_journal is not None:
                        path = owner['journalFile']
                    index[kind][key] = book['binding'](path, data)
                    artifacts[path] = data
            packed = C.canonical(index)
            path = str(folder / 'inputs.json')
            artifacts[path] = packed
            steps.append({'inputs': book['binding'](path, packed)})
        if live_journal is not None:
            path = owner['journalFile']
            artifacts[path] = C.canonical(C.document(artifacts[path]) | live_journal)
        if drift is not None:
            path = index['files'][drift]['path']
            artifacts[path] += b' '
        if not wrong_profile:
            old = rows[0][1]['files']
            b1 = C.document(rows[1][1]['files']['adapterB1'])
            artifacts[b1['previousAcceptance']['path']] = old['acceptance']
            artifacts[b1['previousAcceptanceSignature']['path']] = old['adapterAcceptanceSignature']
        if count > 2 and not wrong_profile:
            data = rows[2][1]['files']
            prior = rows[1][1]['files']
            accepted = C.document(data['acceptance'])
            previous = {'path': str(root / 'acceptance.json'), 'sha256': C.sha(prior['acceptance'])}
            creation = accepted['creation']
            first = {'schema': 'ouf.semantic-provider-b1-recipes.v1',
                     'status': 'SEMANTIC_PROVIDER_B1_RECIPES_PREPARED', 'recipeRevision': 5,
                     'preparationA': accepted['preparationA'], 'recreation': creation['recreation'],
                     'migrationSha256': C.sha(data[C.QUOTA_INPUT]), 'previousAcceptance': previous,
                     'roles': {role: dict(containerId=row['containerId'], recipe=row['recipe'],
                                          transaction=creation['roles'][role]['transactionRef'])
                               for role, row in accepted['roles'].items()}}
            docs['b1.json'] = C.canonical(first)
            steps[1]['quotaB1'] = {'path': str(root / 'b1.json'), 'sha256': C.sha(docs['b1.json'])}
            recipes = C.document(prior['acceptance'])['roles']['southbound']['recipe']
            artifacts.update({pin['path']: prior['southbound/' + part] for part, pin in recipes.items()})
            artifacts[previous['path']] = prior['acceptance']
        docs['inputs.json'] = C.canonical({'steps': steps})

        def raw(path):
            if str(path) in artifacts:
                return artifacts[str(path)]
            return docs[PurePosixPath(path).relative_to(root).as_posix()]

        def read(path, stamp):
            data = raw(path)
            C.require(C.sha(data) == stamp, 'R3_INPUT_HASH_DRIFT')
            return data

        reader = SimpleNamespace(read=read, bound=lambda pin: read(pin['path'], pin['sha256']),
                                 verify=Mock())
        native = SimpleNamespace(custody=lambda path, _: (raw(path), None))
        current = C.document(docs[f"versions/{base['sequence']}/{T2.SUPERVISOR}"])
        commands = current['semanticIngress']['commands']
        profile = current['semanticIngress']['profile']
        site = {'wrapper': root / 'wrapper', 'originalCid': '1' * 64,
                'baseInputs': steps[-1]['inputs'],
                'docker': {**commands['docker'], 'socket': 'unix://' + commands['socket']}}
        docs['wrapper'] = b'wrapper'
        args = SimpleNamespace(digest=root / 'inputs.json', sequence=base['sequence'] + 1,
                               adoption_sha256=C.sha(docs['inputs.json']),
                               archive_head=C.sha(C.canonical(archive)))
        cid = ('2' if wrong_peer else '1') * 64
        observed = {'containerId': cid}, {'Id': cid}
        mandates = book['adoption'].__globals__['M']
        verify_acceptance = T2.verify_acceptance_at_issuance
        if authority is None:
            mandates = Mock()
            verify_acceptance = Mock(side_effect=lambda verifier, raw, *_: not (
                invalid_signature is not None and raw == rows[invalid_signature][1]['files']['acceptance']))
        upgrade = self.adoption_upgrade
        with (patch.dict(book['adoption'].__globals__, C=C, U=upgrade, M=mandates),
              patch.object(T2, 'verify_acceptance_at_issuance', verify_acceptance),
              patch.object(book['I'].V, 'absolute', side_effect=PurePosixPath),
              patch.object(upgrade.I, 'Reader', return_value=reader),
              patch.object(book['I'], 'native_switch', return_value=native),
              patch.dict(book['adoption'].__globals__, require_head=Mock(), available=Mock()),
              patch.object(T2.S, 'semantic_observe', return_value=observed)):
            result = book['adoption'](args, site, reader, {'sources': {}}, base, settings)
        self.assertEqual(result['headSha256'], C.sha(C.canonical(base)))
        self.assertEqual(result['peer'], profile)
        return result

    def test_external_adapter_head_is_eligible_for_adoption(self):
        result = self.adoption(2)
        self.assertEqual(result['origin'], 42)
        self.assertEqual([step['profile'] for step in result['steps']], ['D-115'])

    def test_external_head_adopts_with_live_journal_changed_after_issuance(self):
        result = self.adoption(2, live_journal={'state': 'LEASE_READY', 'leaseAuthorized': True})
        self.assertEqual((result['status'], result['origin']), ('SEMANTIC_T2_ADOPTION_VERIFIED', 42))

    def test_external_head_denies_drift_in_immutable_inputs(self):
        with self.assertRaisesRegex(Exception, '^R3_INPUT_HASH_DRIFT$'):
            self.adoption(2, live_journal={'state': 'LEASE_READY', 'leaseAuthorized': True},
                          drift='settings')
        with self.assertRaisesRegex(Exception, '^R3_INPUT_HASH_DRIFT$'):
            self.adoption(2, drift='coordinationJournal')

    def test_external_head_validates_current_journal_binding_and_flags(self):
        for row, reason in (
            ({'transactionId': '0' * 64}, 'R3_COORDINATOR_BINDING_DRIFT'),
            ({'state': 'BLOCKED'}, 'R3_COORDINATOR_NOT_QUIESCED'),
            ({'state': 'LEASE_READY', 'leaseAuthorized': True, 'startAuthorized': True},
             'R3_COORDINATOR_NOT_QUIESCED'),
        ):
            with self.subTest(row=row), self.assertRaisesRegex(Exception, f'^{reason}$'):
                self.adoption(2, live_journal=row)

    def test_prepare_validates_site_custody_as_an_absolute_path(self):
        publications = self.publications()
        next(publications)
        head, inputs = next(publications)
        book = self.book
        composer = book['C']
        with TemporaryDirectory() as temp:
            root = Path(temp)
            install, custody = root / 'install', root / 'custody'
            custody.mkdir()
            base = head['authorization']
            settings = self.C.document(inputs['files']['settings']) | {'installRoot': install.as_posix()}
            site = dict.fromkeys(book['SITE_KEYS']) | {
                'schema': book['SITE'], 'custody': custody.as_posix(),
                'originalCid': '1' * 64, 'image': 'sha256:' + '2' * 64,
                'baseInputs': 'index', 'baseAuthorization': 'base',
            }
            index = {'schema': 'ouf.semantic-provider-r3-inputs.v1',
                     'files': dict.fromkeys(composer.DATA_INPUTS) | {'settings': 'settings'},
                     'sources': {composer.MANDATES: None, AUTH: None}}
            docs = {'index': composer.canonical(index), 'base': base,
                    'settings': composer.canonical(settings)}
            reader = Mock()
            reader.read.side_effect = [composer.canonical(site), base]
            reader.bound.side_effect = docs.__getitem__
            args = SimpleNamespace(site='site', site_sha256='a' * 64, sequence=42,
                                   operation='prepare', mode='plan')
            native = Mock()
            freeze = Mock()
            I = book['I']
            with (patch.object(I, 'Reader', return_value=reader),
                  patch.object(I, 'native_switch', return_value=native),
                  patch.object(I.V, 'private_directory') as private,
                  patch.dict(book['command'].__globals__, freeze_release=freeze)):
                self.assertIsNone(book['command'](args))
            private.assert_called_once_with(custody)
            native.directory.assert_any_call(root)
            freeze.assert_called_once()

    def test_external_quota_return_is_eligible_for_adoption(self):
        result = self.adoption(4)
        self.assertEqual(result['origin'], 44)
        self.assertEqual([step['profile'] for step in result['steps']], ['D-115', 'D-107', 'D-107'])

    def test_adoption_denies_a_broken_chain(self):
        with self.assertRaisesRegex(T2.A.OperationDenied, self.book['ADOPTION']):
            self.adoption(3, broken=True)

    def test_adoption_denies_an_unapproved_intermediate_profile(self):
        with self.assertRaisesRegex(T2.A.OperationDenied, 'R3_SEMANTIC_T2_ADOPTION_PROFILE'):
            self.adoption(3, wrong_profile=True)

    def test_adoption_denies_a_different_live_peer(self):
        with self.assertRaisesRegex(T2.A.OperationDenied, T2.PEER):
            self.adoption(2, wrong_peer=True)

    def test_adoption_denies_recomposed_42_with_a_different_shared_runtime(self):
        with self.assertRaisesRegex(T2.A.OperationDenied, T2.D115.PAIR):
            self.adoption(2, runtime_drift=True)

    def test_adoption_requires_a_verified_b1_acceptance_signature(self):
        for sequence in (41, 42):
            with self.subTest(sequence=sequence), self.assertRaisesRegex(
                    T2.A.OperationDenied, 'R3_ADAPTER_TRANSITION_ACCEPTANCE_UNPROVEN'):
                self.adoption(2, invalid_signature=sequence - 41)

    def adoption_authority(self, *, not_before=1000, expires_at=2000, revoked_at=None,
                           now=2500, revoke_during_verification=False):
        M = self.book['adoption'].__globals__['M']
        settings = self.C.document(d115.fixture()[1]['files']['settings'])
        scope = {name: settings[name] for name in ('issuerRef', 'installationRef', 'entityRef')}
        openssl = shutil.which('openssl')
        self.assertIsNotNone(openssl, 'OpenSSL is required for the signed adoption fixture')
        root = Path(self.enterContext(TemporaryDirectory()))
        ledger = root / 'ledger'
        ledger.mkdir()
        key, frame = root / 'fixture.pem', root / 'frame.bin'

        def native(*args):
            return subprocess.check_output([openssl, *args], cwd=root, timeout=5)

        native('genpkey', '-algorithm', 'Ed25519', '-out', str(key))
        public = native('pkey', '-in', str(key), '-pubout', '-outform', 'DER')
        role = 'ARTIFACT_ACCEPTANCE'
        mandate = {'keyRef': 'fixture-acceptance', 'notBefore': not_before, 'expiresAt': expires_at,
                   'state': 'ACTIVE'}
        anchor_raw = M.canonical({
            'schema': M.B1B2_ANCHOR_SCHEMA, 'installationRef': scope['installationRef'],
            'entityRef': scope['entityRef'], 'basePolicy': settings['anchorBinding'],
            'authorityProfile': settings['anchorBinding'],
            'keys': [mandate | {'issuerRef': scope['issuerRef'], 'roles': [role],
                                'publicKey': public[len(M.DER_PREFIX):].hex()}],
        })
        anchor = {'path': '/fixture/anchor.json', 'sha256': self.C.sha(anchor_raw)}
        (root / 'anchor.json').write_bytes(anchor_raw)
        if revoked_at is not None:
            revocation = M.canonical({
                'schema': M.LEDGER_SCHEMA, 'generation': 1, 'anchor': anchor,
                'installationRef': scope['installationRef'], 'entityRef': scope['entityRef'],
                'previousSha256': None, 'issuedAt': revoked_at, 'issuerRef': 'fixture-renewal',
                'preconditions': dict.fromkeys(M.PRECONDITION_FLAGS, True) |
                    {'evidenceSha256': 'e' * 64},
                'mandates': [mandate | {'state': 'REVOKED'}],
            })
            if revoke_during_verification:
                verify = M.MandateAuthenticator.verify

                def verify_then_revoke(verifier, *args):
                    verify(verifier, *args)
                    (ledger / '1.json').write_bytes(revocation)

                self.enterContext(patch.object(M.MandateAuthenticator, 'verify', verify_then_revoke))
            else:
                (ledger / '1.json').write_bytes(revocation)

        # Adapt POSIX ownership and paths for a portable fixture with real ledger bytes and Ed25519.
        self.enterContext(patch.object(M, 'absolute', side_effect=lambda path: root / Path(path).name))
        self.enterContext(patch.object(M, 'ancestors'))
        self.enterContext(patch.object(M, 'ledger_directory', side_effect=Path.stat))
        self.enterContext(patch.object(M, 'private_bytes', side_effect=lambda path, limit=65536:
                                      (root / path.name if path.name == 'anchor.json' else path).read_bytes()))
        self.enterContext(patch.object(M.MandateAuthenticator, 'executable', return_value=openssl))
        self.enterContext(patch.object(self.adoption_upgrade, 'time', SimpleNamespace(time=lambda: now)))

        def sign(raw):
            header = {'schema': M.SIGNATURE_SCHEMA, 'algorithm': 'Ed25519', **scope,
                      'keyRef': mandate['keyRef'], 'role': role, 'payloadHash': self.C.sha(raw)}
            frame.write_bytes(M.signing_bytes(raw, header))
            signature = native('pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(frame))
            return M.canonical(header | {'signature': signature.hex()})

        return ({'anchorBinding': anchor, 'mandateRoot': '/fixture/ledger',
                 'opensslBinding': {'path': '/fixture/openssl', 'sha256': 'a' * 64,
                                    'version': native('version').split()[1].decode('ascii')}}, sign)

    def test_adoption_accepts_a_mandate_that_expired_after_issuance(self):
        result = self.adoption(2, authority=self.adoption_authority())
        self.assertEqual(result['origin'], 42)

    def test_adoption_denies_a_mandate_not_yet_valid_at_prior_acceptance_issuance(self):
        authority = self.adoption_authority(not_before=1450, expires_at=3000)
        M = self.book['adoption'].__globals__['M']
        with self.assertRaisesRegex(M.MandateDenied, 'ACCEPTANCE_MANDATE_AT_ISSUANCE_REQUIRED'):
            self.adoption(2, authority=authority)

    def test_adoption_denies_a_mandate_revoked_before_issuance(self):
        authority = self.adoption_authority(revoked_at=1450)
        M = self.book['adoption'].__globals__['M']
        with self.assertRaisesRegex(M.MandateDenied, 'ACCEPTANCE_MANDATE_AT_ISSUANCE_REQUIRED'):
            self.adoption(2, authority=authority)

    def test_adoption_denies_a_key_revoked_after_issuance_as_r3_does(self):
        authority = self.adoption_authority(revoked_at=1550)
        M = self.book['adoption'].__globals__['M']
        with self.assertRaisesRegex(M.MandateDenied, 'ACCEPTANCE_KEY_REVOKED'):
            self.adoption(2, authority=authority)

    def test_adoption_denies_an_acceptance_issued_in_the_future(self):
        authority = self.adoption_authority(now=1499)
        M = self.book['adoption'].__globals__['M']
        with self.assertRaisesRegex(M.MandateDenied, 'ACCEPTANCE_ISSUED_IN_FUTURE'):
            self.adoption(2, authority=authority)

    def test_adoption_denies_a_ledger_change_during_verification(self):
        authority = self.adoption_authority(revoked_at=1550, revoke_during_verification=True)
        M = self.book['adoption'].__globals__['M']
        with self.assertRaisesRegex(M.MandateDenied, 'MANDATE_LEDGER_CHANGED_DURING_VERIFICATION'):
            self.adoption(2, authority=authority)

    def selected(self, publication, retained, forward=None):
        C = self.C
        signed = self.fixture.head(publication)['authorization']
        number = signed['sequence']
        prefix = f'versions/{number}/'
        supervisor = C.document(publication['documents'][prefix + T2.SUPERVISOR])
        original = supervisor['semanticIngress']['profile']
        successor = {**original, 'image': 'sha256:' + 'a' * 64, 'configurationSha256': 'b' * 64}
        settings = C.document(retained['files']['settings'])
        settings['tableNames'] = {r: row['tableName'] for r, row in signed['roles'].items()}
        settings['issuedAt'] = signed['issuedAt'] + (2 if forward else 1)
        snapshot = T2.publication(
            settings['installRoot'], signed,
            lambda name, _: publication['documents'][prefix + name], C.document)
        previous = self.fixture.head(forward)['authorization'] if forward else None
        selection = {'schema': T2.RELEASE, 'base': signed,
                     'sequence': number + (2 if forward else 1),
                     'originalProfile': original, 'originalCid': '1' * 64,
                     'selectedCid': ('1' if forward else '2') * 64,
                     'forwardProfile': successor if forward else None,
                     'forwardAuthorization': previous}
        data = {key: retained['files'][key] for key in C.DATA_INPUTS}
        data.update({T2.INPUT: C.canonical(selection), 'settings': C.canonical(settings),
                     'semanticProfile': C.canonical(original if forward else successor)})
        data.update({T2.SNAPSHOT + name: raw for name, raw in snapshot.items()})
        sources = {key: retained['sources'][key] for key in (C.MANDATES, AUTH)}
        return {'files': data, 'sources': sources}

    def issue(self, inputs, previous):
        issued = self.C.document(inputs['files']['settings'])['issuedAt']
        return self.fixture.issuer.compose_next(inputs, self.fixture.head(previous), issued)

    def emission_receipt(self, result, base, cid, chain, receipt, bundle):
        issuer = self.release_issuer
        stamp = self.C.sha(bundle)
        args = SimpleNamespace(supersede=True, inputs_sha256=stamp)
        head = self.fixture.head(result)
        plan = {'payload': head['authorization'], 'previousHead': self.fixture.head(base),
                T2.INPUT: {'containerId': cid}}
        settings = {key: {} for key in ('anchorBinding', 'mandateRoot', 'opensslBinding',
                                         'installationRef', 'entityRef', 'issuerRef')}
        observation = plan, result, Mock(), Mock(), Mock(), None, None, None, settings
        write = Mock()
        with (patch.dict(issuer.publish.__globals__, os=Mock(O_RDONLY=0, O_DIRECTORY=0, O_NOFOLLOW=0)),
              patch.object(issuer, 'directory', return_value=1),
              patch.object(issuer.AUTH, 'attributes', return_value=1),
              patch.object(issuer, 'authorization_head', return_value=plan['previousHead']),
              patch.object(issuer.A, 'head', return_value=head),
              patch.object(issuer, 'sign', return_value=b'fixture signature'),
              patch.object(issuer, 'write_once', write)):
            emitted = issuer.publish(args, {'writtenFiles': []}, None, observation,
                                     (receipt.parent, chain, 1, 1), 'c' * 64, None, 2)
        _, name, raw = write.call_args.args
        self.assertEqual(name, receipt.name)
        self.assertEqual(raw, self.C.canonical(emitted))
        return raw

    def test_round_trip_from_signed_t2_adapter_and_quota_publications(self):
        for origin, files in self.publications():
            base = self.fixture.head(origin)['authorization']
            n = base['sequence']
            with self.subTest(origin=n):
                inputs = self.selected(origin, files)
                self.assertTrue(self.C.input_set(**inputs))
                forward = self.issue(inputs, origin)
                back = self.issue(self.selected(origin, files, forward), forward)
                for number, result, previous in ((n + 1, forward, origin), (n + 2, back, forward)):
                    payload = self.fixture.head(result)['authorization']
                    T2.retained_authorization(base, payload)
                    self.assertEqual(payload['supersedes'], self.C.sha(previous['authorization']))
                    self.assertEqual(payload['roles']['adapter']['transportSha256'],
                                     base['roles']['adapter']['transportSha256'])
                    self.assertFalse(
                        any(name.startswith('registry/') for name in result['documents']))
                    if number == n + 1:
                        self.assertNotEqual(payload['roles']['southbound']['transportSha256'],
                                            base['roles']['southbound']['transportSha256'])
                self.assertEqual(origin['documents'][f'versions/{n}/{T2.SOUTHBOUND}'],
                                 back['documents'][f'versions/{n + 2}/{T2.SOUTHBOUND}'])

    def test_row_model_book_recomputes_target_before_stop(self):
        image = 'sha256:' + '3'*64
        env = ['KEEP=yes', 'OUF_SEM_ROW_MODEL_REMOTE_ENABLED=false',
               'SPRING_CONFIG_IMPORT=configtree:/fixture/db/',
               'JDK_JAVA_OPTIONS=@/fixture/trust/launch.args']
        root = Path(self.enterContext(TemporaryDirectory()))
        db, args = root / 'db', root / 'launch.args'
        db.mkdir()
        (db / 'spring.datasource.password').touch()
        args.write_bytes(b'-Djavax.net.ssl.trustStore=/fixture/store\n')
        old = dict(Id='a'*64, Image=image, Config=dict(Hostname='fixture', Env=env),
                   HostConfig={}, NetworkSettings={'Networks': {'backend': {
                       'Aliases': ['a'*12, 'service', '0123456789ab']}}}, Mounts=[], Path='gate', Args=[])
        old['Mounts'] = [dict(Type='bind', Source=str(db), Destination='/fixture/db', RW=False),
                         dict(Type='bind', Source=str(args), Destination='/fixture/trust/launch.args', RW=False)]
        new = 'sha256:' + '8'*64
        old['Config']['Image'] = image
        target = {**old, 'Image': new, 'Config': dict(Image=new, Hostname='fixture', Env=list(env))}
        target['NetworkSettings'] = {'Networks': {'backend': {'Aliases': ['service', '0123456789ab']}}}
        original = dict(image=image, configurationSha256=T2.S.semantic_configuration(old))
        on = dict(enabled=True, remoteEnabled=True, v2Enabled=True)
        model = dict(operation='rowModel', roles=STEP_A, discoveryDrain=DRAIN, origin=45, forward=46, **{'return': 47},
                     before=dict.fromkeys(on, False), after=dict.fromkeys(on, False), present=dict(on, enabled=False, v2Enabled=False),
                     sourceSha256=original['configurationSha256'], targetSha256=T2.S.semantic_configuration(target),
                     sourceImage=image, targetImage=new, sourceCiSha256='1'*64, sourceArchiveSha256='2'*64,
                     ciSha256='4'*64, archiveSha256='5'*64, qualificationSha256='6'*64)
        T2.check_row_frame(old, original, model)
        with patch.dict(old['Config'], Env=env[:-1]), self.assertRaisesRegex(T2.A.OperationDenied, T2.PEER):
            T2.check_row_frame(old, original, model)
        args.write_bytes(b'-Douf.semantic.row-model.v2-enabled=false')
        with self.assertRaisesRegex(T2.A.OperationDenied, 'SEMANTIC_ROW_MODEL_DRIFT'):
            T2.check_row_frame(old, original, model)
        args.write_bytes(b'-Djavax.net.ssl.trustStore=/fixture/store\n')
        allocated = dict(target, Id='b'*64)
        endpoint = allocated['NetworkSettings']['Networks']['backend']
        endpoint['Aliases'].append('b'*12)
        T2.check_row_target(allocated, model)
        for aliases in (['b'*12, 'service'], ['b'*12, 'service', 'a'*12], endpoint['Aliases'] + ['extra']):
            with patch.dict(endpoint, Aliases=aliases), self.assertRaises(T2.A.OperationDenied):
                T2.check_row_target(allocated, model)
        for drift in (dict(targetImage=image), dict(targetImage='tag:latest'),
                      dict(present=on), dict(targetSha256='7'*64), dict(after=dict(on, v2Enabled=False))):
            with self.assertRaises(T2.A.OperationDenied):
                T2.check_row_frame(old, original, {**model, **drift})
        with self.assertRaisesRegex(T2.A.OperationDenied, T2.PEER):
            T2.check_profile(original, dict(original, configurationSha256=model['targetSha256']), returning=False, model=model)

    def test_row_model_signed_pair(self):
        base, retained = list(self.publications())[-1]
        origin = self.issue(self.selected(base, retained), base)
        C = self.C
        projected = dict(Id="2"*64, Config=dict(Hostname="2"*12, Image="sha256:"+"7"*64),
                         HostConfig={}, Mounts=[], Path="gate", Args=[],
                         NetworkSettings={"Networks": {"backend": {"Aliases": ["service"]}}})
        endpoint = {"Aliases": ["service", "2"*12]}
        live = dict(projected, NetworkSettings={"Networks": {"backend": endpoint}})

        def select(forward=None, *, allocated=False):
            inputs = self.selected(origin, retained, forward)
            files = inputs["files"]
            selection = C.document(files[T2.INPUT])
            old = selection["originalProfile"]
            target = {**old, "image": projected["Config"]["Image"],
                      "configurationSha256": T2.S.semantic_configuration(projected)}
            on = dict(enabled=True, remoteEnabled=True, v2Enabled=True)
            model = dict(operation="rowModel", roles=STEP_A, discoveryDrain=DRAIN, origin=45, forward=46, **{"return": 47},
                         before=dict.fromkeys(on, False), after=dict.fromkeys(on, False), present=dict.fromkeys(on, False),
                         sourceSha256=old["configurationSha256"], targetSha256=target["configurationSha256"],
                         sourceImage=old["image"], targetImage=target["image"],
                         sourceCiSha256="1"*64, sourceArchiveSha256="2"*64,
                         ciSha256="4"*64, archiveSha256="5"*64, qualificationSha256="6"*64)
            selection.update(schema=T2.ROW_RELEASE, rowModel=model, siteSha256="8"*64,
                             role=STEP_A["return" if forward else "forward"],
                             direction="return" if forward else "forward", forwardProfile=target if forward else None)
            if allocated:
                target["configurationSha256"] = T2.S.semantic_configuration(live)
                selection["allocationSha256"] = T2.allocation_stamp(model, target)
            files[T2.INPUT] = C.canonical(selection)
            files["semanticProfile"] = C.canonical(old if forward else target)
            return inputs
        inputs = select()
        chosen = C.document(inputs["files"][T2.INPUT])
        site = dict(schema=self.book["ROW_SITE"], originalCid=chosen["originalCid"],
                    rowModel=chosen["rowModel"], image=chosen["rowModel"]["targetImage"])
        self.book["check_selection"](site, chosen["siteSha256"], chosen)
        with self.assertRaises(T2.A.OperationDenied):
            self.book["check_selection"](site, "9"*64, chosen)
        for edit in (dict(role=STEP_B["forward"]), dict(direction="return"), dict(selectedCid=chosen["originalCid"]), dict(sequence=48)):
            with self.assertRaises(T2.A.OperationDenied):
                T2.selection(C.canonical({**chosen, **edit}), C.document)
        with self.assertRaises(T2.A.OperationDenied):
            self.book["check_selection"](dict(site, image=chosen["originalProfile"]["image"]), chosen["siteSha256"], chosen)
        forward = self.issue(inputs, origin)
        back = self.issue(select(forward), forward)
        allocated_inputs = select(allocated=True)
        allocated = self.issue(allocated_inputs, origin)
        with patch.object(T2.S, "semantic_observe", return_value=({}, live)):
            T2.observe(allocated, allocated_inputs["files"][T2.INPUT], C.document)
            with patch.dict(endpoint, Aliases=["extra", "2"*12]), self.assertRaisesRegex(
                    T2.A.OperationDenied, T2.PEER):
                T2.observe(allocated, allocated_inputs["files"][T2.INPUT], C.document)
        returned = self.issue(select(allocated, allocated=True), allocated)
        self.assertEqual(returned["documents"]["versions/47/" + T2.SOUTHBOUND],
                         origin["documents"]["versions/45/" + T2.SOUTHBOUND])
        for prior, data in ((origin, select(allocated=True)), (allocated, select(allocated, allocated=True))):
            selected = C.document(data["files"][T2.INPUT])
            selected["allocationSha256"] = "0"*64
            data["files"][T2.INPUT] = C.canonical(selected)
            with self.assertRaises(T2.A.OperationDenied):
                self.issue(data, prior)
        for prior, data in ((origin, select()), (forward, select(forward))):
            files = data["files"]
            profile = C.document(files["semanticProfile"])
            files["semanticProfile"] = C.canonical(dict(profile, image="sha256:"+"9"*64))
            with self.assertRaises(T2.A.OperationDenied):
                self.issue(data, prior)
        self.assertEqual(origin["documents"]["versions/45/" + T2.SOUTHBOUND],
                         back["documents"]["versions/47/" + T2.SOUTHBOUND])
        for prior, data in ((origin, inputs), (forward, select(forward))):
            selected = C.document(data["files"][T2.INPUT])
            selected["rowModel"]["targetSha256"] = "9"*64
            data["files"][T2.INPUT] = C.canonical(selected)
            with self.assertRaises(T2.A.OperationDenied):
                self.issue(data, prior)

    def test_forward_b_directly_supersedes_a_and_returns_to_it(self):
        C = self.C
        base, retained = list(self.publications())[-1]
        origin = self.issue(self.selected(base, retained), base)
        first = self.selected(origin, retained)
        fields = first["files"]
        selection = C.document(fields[T2.INPUT])
        old = selection["originalProfile"]
        peer = dict(old, image="sha256:"+"7"*64, configurationSha256="3"*64)
        off = dict(enabled=False, remoteEnabled=False, v2Enabled=False)
        model = dict(operation="rowModel", roles=STEP_A, discoveryDrain=DRAIN, origin=45, forward=46, **{"return": 47},
                     before=off, after=off, present=off, sourceSha256=old["configurationSha256"],
                     targetSha256=peer["configurationSha256"], sourceImage=old["image"], targetImage=peer["image"],
                     sourceCiSha256="1"*64, sourceArchiveSha256="2"*64,
                     ciSha256="4"*64, archiveSha256="5"*64, qualificationSha256="6"*64)
        fields[T2.INPUT] = C.canonical(dict(selection, schema=T2.ROW_RELEASE, rowModel=model,
                                            direction="forward", role=STEP_A["forward"], siteSha256="8"*64))
        fields["semanticProfile"] = C.canonical(peer)
        issued = self.issue(first, origin)
        auth = C.document(issued["authorization"])
        root = C.document(fields["settings"])["installRoot"]
        docs = T2.publication(root, auth, lambda name, _: issued["documents"]["versions/46/"+name], C.document)
        active = dict(peer, configurationSha256="9"*64)
        second = dict(model, roles=STEP_B, discoveryDrain=dict(DRAIN_B), origin=46, forward=47, **{"return": 48}, sourceImage=peer["image"],
                      sourceSha256=peer["configurationSha256"], targetSha256=active["configurationSha256"],
                      sourceCiSha256=model["ciSha256"], sourceArchiveSha256=model["archiveSha256"],
                      after=dict.fromkeys(off, True), ontopia=dict(enabled=True, snapshotDirectory="/fixture", manifestSha256="a"*64),
                      additions=dict(env={}, mounts=[]), programs=dict(sourceCommit="d"*40, manifestSha256="e"*64, binding="SITE_RELEASE_SHA256"))
        from tools.privileged_executor.semantic_t2_install_books import program_stamp
        second["additions"]["env"]["SITE_RELEASE_SHA256"] = program_stamp(second, "2"*64)
        # D-146 wire format from the pre-change release. Also runs in shallow CI checkouts.
        from tools.privileged_executor.semantic_t2_install_books import row_stamp, canonical
        expected_binding = C.sha(C.canonical(dict(programs=second["programs"], originalCid="2"*64,
            sourceSha256=peer["configurationSha256"], after=second["after"], ontopia=second["ontopia"],
            env={}, mounts=[])))
        self.assertEqual(second["additions"]["env"]["SITE_RELEASE_SHA256"], expected_binding)
        for sequence, item, base, site_hash in ((46, model, C.document(origin["authorization"]), "8"*64),
                                                (47, second, auth, "9"*64), (48, second, auth, "9"*64)):
            with self.subTest(sequence=sequence):
                expected = dict(siteSha256=site_hash, originSha256=C.sha(C.canonical(base)), rowModel=item)
                if sequence != 46:
                    expected["preparedManifestSha256"] = second["programs"]["manifestSha256"]
                self.assertEqual(canonical(row_stamp(site_hash, base, item)), C.canonical(expected))
        # Even a resealed target hash cannot omit the commitment from the live ENV.
        frame = dict(Id="3"*64, Config=dict(Env=[], Image=peer["image"], Hostname="fixture"),
                     Mounts=[], HostConfig={}, NetworkSettings={"Networks": {}}, Path="gate", Args=[])
        with self.assertRaises(T2.A.OperationDenied):
            T2.check_row_target(frame, dict(second, targetSha256=T2.S.semantic_configuration(frame)))
        result = dict(worker="on", readiness="UP", ingress="VERIFIED", probe="C_PROBE_PASSED")
        intent = dict(run="12", direction="forward", attempt="1", release="next", queue="empty", commit="a"*40)
        plan = dict(head=45, sequence=46, old="1"*64, rowModel=model,
                    intent=C.sha(C.canonical(dict(intent, run="11"))))
        resumed = dict(plan, intent=C.sha(C.canonical(intent)), resume=dict(origin="11"))
        approved = C.sha(C.canonical(resumed))
        closure = dict(head=46, result=C.sha(C.canonical(result)), pointers={
            "forward": dict(run="11", plan=C.sha(C.canonical(plan))), "forward-stage": dict(run="12")})
        # Neither the role nor the permitted image delta depends on the sequence.
        for pair in (model, second):
            shifted = dict(pair, origin=60, forward=61, **{"return": 62})
            T2.row_commitment(shifted, C.require)
            for edit in (dict(forward=62), {"return": 63}, dict(roles=STEP_A if pair is second else STEP_B)):
                with self.assertRaises(T2.A.OperationDenied):
                    T2.row_commitment({**shifted, **edit}, C.require)
        site = dict(rowModel=second, originalCid="2"*64,
                    closedA=dict(path="state/12/closed-forward", sha256=C.sha(C.canonical(closure))))
        stamp = "7"*64
        stage = dict(parent=approved, cid=site["originalCid"], profile=peer, issue=dict(planSha256=stamp, payload=auth,
                     payloadSha256=C.sha(issued["authorization"])))
        review = dict(request=dict(intent, phase="sign", digest=stamp), review="b"*64)
        applied = dict(request=dict(intent, phase="apply", digest=approved), review="a"*64)
        claim = {"parent": C.sha(C.canonical(stage)), "plan": stamp}
        documents = {"state/12/result": result, "state/11/plan": plan, "state/12/plan": resumed,
                     "state/12/stage": stage, "state/12/sign.review": review, "state/12/issue.claim": claim,
                     "state/12/apply.review": applied}

        from tools.privileged_executor.semantic_t2_install_books import verify_activation_source

        documents["state/12/closed-forward"] = closure

        def verify():
            verify_activation_source(site, C.sha(C.canonical(auth)),
                                     lambda path: documents[path.as_posix()], C.require)

        verify()
        with (patch.dict(stage["issue"], payload={"sequence": 46}),
              patch.dict(claim, parent=C.sha(C.canonical(stage))), self.assertRaises(T2.A.OperationDenied)):
            verify()
        for record in (review, applied):
            for change in (dict(review=None), dict(review=123), dict(review="A"*64), dict(review="a"*63),
                           dict(review="0"*64), dict(extra=True), dict(request=None)):
                with self.subTest(change=change), patch.dict(record, change), self.assertRaises(T2.A.OperationDenied):
                    verify()
        for field in ("queue", "commit", "release"):
            # Re-seal the intent too, so checking its digest alone is insufficient.
            reduced = {k: v for k, v in intent.items() if k != field}
            with (patch.dict(resumed, intent=C.sha(C.canonical(reduced))),
                  patch.dict(stage, parent=C.sha(C.canonical(resumed))),
                  patch.dict(claim, parent=C.sha(C.canonical(stage))),
                  patch.dict(review, request=dict(reduced, phase="sign", digest=stamp)),
                  patch.dict(applied, request=dict(reduced, phase="apply", digest=stage["parent"])),
                  self.subTest(field=field), self.assertRaises(T2.A.OperationDenied)):
                verify()
        # Keep the issue digest valid. A different mandate must never authorize this stage.
        for edit in (dict(run="11"), dict(phase="apply"), dict(direction="return")):
            with self.subTest(edit=edit), patch.dict(review["request"], edit), self.assertRaises(T2.A.OperationDenied):
                verify()
        with (patch.dict(review["request"], queue="preserve"), patch.dict(applied["request"], queue="preserve"),
              self.assertRaises(T2.A.OperationDenied)):
            verify()
        with patch.dict(applied["request"], digest="0"*64), self.assertRaises(T2.A.OperationDenied):
            verify()
        with patch.dict(stage, parent="0"*64), patch.dict(claim, parent=C.sha(C.canonical(stage))), \
                self.assertRaises(T2.A.OperationDenied):
            verify()
        for obj, change in ((closure, dict(head=47)), (second, dict(ciSha256="9"*64)),
                            (claim, dict(parent="8"*64)), (review, dict(request={"digest": "9"*64})),
                            (site, dict(originalCid="3"*64))):
            with patch.dict(obj, change), self.assertRaises(T2.A.OperationDenied):
                verify()

        def select(forward=None):
            inputs = self.selected(issued, retained, forward)
            files = inputs["files"]
            choice = C.document(files[T2.INPUT])
            choice.update(schema=T2.ROW_RELEASE, rowModel=second, siteSha256="9"*64,
                          role=STEP_B["return" if forward else "forward"],
                          direction="return" if forward else "forward", originalCid="2"*64,
                          selectedCid=("2" if forward else "3")*64, forwardProfile=active if forward else None)
            files[T2.INPUT] = C.canonical(choice)
            files["semanticProfile"] = C.canonical(peer if forward else active)
            return inputs
        with self.assertRaises(T2.A.OperationDenied):
            self.issue(self.selected(issued, retained), issued)  # v2 cannot substitute an image for B
        forward = self.issue(select(), issued)
        for change in (dict(sourceCommit="f"*40), dict(manifestSha256="f"*64)):
            with patch.dict(second["programs"], change), self.assertRaises(T2.A.OperationDenied):
                self.issue(select(), issued)
        back = self.issue(select(forward), forward)
        for seq, previous, current in ((47, issued, forward), (48, forward, back)):
            payload = C.document(current["authorization"])
            self.assertEqual(payload["sequence"], seq)
            self.assertEqual(payload["supersedes"], C.sha(previous["authorization"]))
        self.assertEqual(back["documents"]["versions/48/"+T2.SOUTHBOUND], docs[T2.SOUTHBOUND])
        for edit in (dict(roles=STEP_A), dict(origin=47), dict(forward=48), dict(targetImage=old["image"]), dict(ontopia=None), dict(after=off),
                     dict(archiveSha256="2"*64), dict(sourceCiSha256="1"*64)):
            with patch.dict(second, edit), self.assertRaises(T2.A.OperationDenied):
                self.issue(select(), issued)
        bad = select(forward)
        bad["files"]["semanticProfile"] = C.canonical(old)
        with self.assertRaises(T2.A.OperationDenied):
            self.issue(bad, forward)

        # Sign a second, independent chain with explicit CI and SQL identities.
        from tools.privileged_executor.semantic_t2_install_books import digest
        source = dict(repository="GioNob/ouf-semantic-registry", workflow="module-ci.yml", pullRequest=99,
                      runId=31, runAttempt=1, artifactId=22, zipSha256="1"*64, sourceCommit="c"*40,
                      sourceTree="d"*40, imageName="ouf-semantic-registry", imageId=peer["image"],
                      manifestSchema="ouf.semantic-tested-image.v1")
        other = dict(source, imageId="sha256:"+"8"*64, pullRequest=107, runId=41, artifactId=52,
                     sourceCommit="1"*40, sourceTree="2"*40, zipSha256="3"*64)
        prefix = [dict(name="V33__fixture.sql", checksum=DRAIN["v33Checksum"], sha256=DRAIN["v33Sha256"])]
        inputs_a = dict(ci=source, sourceBranch="previous", testedCommit="6"*40,
                        archiveSha256="5"*64, harnessSha256=DRAIN["harnessSha256"], migrations=prefix)
        inputs_b = dict(inputs_a, ci=other, sourceBranch="later", testedCommit="7"*40, archiveSha256="9"*64,
                        migrations=prefix+[dict(name="V34__fixture.sql", checksum=123, sha256="d"*64)])
        second.update(imageChange=dict(source=inputs_a, target=inputs_b), targetImage=other["imageId"],
                      sourceCiSha256=digest(source), ciSha256=digest(other), archiveSha256="9"*64)
        active["image"] = other["imageId"]
        callback = "https://example.test/api/internal/v2/onboarding/row-model/"
        env = second["additions"]["env"]
        for suffix in ("CLIENT_ID", "TENANT", "ONBOARDING_CLIENT", "RELEASE_FILE", "CATALOG_FILE",
                       "CLIENT_SECRET_FILE", "CSV_KEY_FILE"):
            env["OUF_SEM_ROW_MODEL_" + suffix] = "/fixture/" + suffix
        env.update(OUF_SEM_ROW_MODEL_ATTEST_URI=callback+"attest",
                   OUF_SEM_ROW_MODEL_INVALIDATE_URI=callback+"catalog-changed",
                   OUF_SEM_ROW_MODEL_TOKEN_ENDPOINT="https://issuer.test/token")
        env["SITE_RELEASE_SHA256"] = program_stamp(second, "2"*64)
        changed = self.issue(select(), issued)
        restored = self.issue(select(changed), changed)
        self.assertEqual(restored["documents"]["versions/48/"+T2.SOUTHBOUND], docs[T2.SOUTHBOUND])
        self.assertEqual(C.document(restored["authorization"])["supersedes"], C.sha(changed["authorization"]))
        with patch.dict(inputs_b["migrations"][-1], checksum=456), self.assertRaises(T2.A.OperationDenied):
            self.issue(select(changed), changed)

    def test_non_peer_drift_and_unlinked_return_are_refused(self):
        _, (origin, files), _ = self.publications()
        inputs = self.selected(origin, files)
        transport = T2.SNAPSHOT + 'documents/adapter/transport.json'
        for key, update in (
            (transport, lambda d: d.update(tableName='other')),
            (T2.INPUT, lambda d: d['base']['roles']['adapter'].update(containerId='5' * 64)),
            ('settings', lambda d: d.update(installationRef='different')),
        ):
            with self.subTest(key=key), self.assertRaisesRegex(T2.A.OperationDenied, T2.DRIFT):
                self.issue(d115.change_input(inputs, key, update), origin)
        forward = self.issue(inputs, origin)
        bad = self.fixture.head(forward)['authorization'] | {'runtimeConfigurationSha256': 'd' * 64}
        unlinked = {**forward, 'authorization': self.C.canonical(bad)}
        with self.assertRaisesRegex(T2.A.OperationDenied, T2.DRIFT):
            self.issue(self.selected(origin, files, unlinked), unlinked)

    def test_return_requires_this_windows_emission_even_with_identical_payloads(self):
        C, book = self.C, self.book
        _, _, (origin, files) = self.publications()
        selected = self.selected(origin, files)
        other_cid = '3' * 64
        foreign = d115.change_input(selected, T2.INPUT, lambda row: row.update(selectedCid=other_cid))
        forward = self.issue(selected, origin)
        other = self.issue(foreign, origin)
        self.assertEqual(forward['authorization'], other['authorization'])
        base = self.fixture.head(origin)['authorization']
        peer = C.document(selected['files'][T2.INPUT])
        profile = C.document(selected['files']['semanticProfile'])
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            install = root / 'install'
            custody = root / 'custody'
            work = custody / 'semantic-t2-45'
            receipt = work / 'issue' / 'result.json'
            receipt.parent.mkdir(parents=True)
            index = {'files': {}}

            def bound(raw):
                path = work / f'{C.sha(raw)}.json'
                path.write_bytes(raw)
                return {'path': str(path), 'sha256': C.sha(raw)}

            for name in (T2.INPUT, 'semanticProfile', 'acceptance', 'coordinator'):
                index['files'][name] = bound(selected['files'][name])
            bundle = C.canonical(index)
            args = SimpleNamespace(sequence=46, operation='issue', site_sha256='e' * 64)
            site = {'originalCid': peer['originalCid'], 'wrapper': root / 'wrapper'}
            stamp = {'siteSha256': args.site_sha256, 'originSha256': C.sha(origin['authorization'])}
            chain = install / 'authorization'
            chain.mkdir(parents=True)
            metadata = C.canonical(stamp | {'inputsSha256': C.sha(bundle)})
            for path, raw in ((work / 'inputs.json', bundle),
                              (chain / '45.json', other['authorization']),
                              (site['wrapper'], b'wrapper'),
                              (custody / 'origin.json', C.canonical(stamp)),
                              (work / 'metadata.json', metadata)):
                path.write_bytes(raw)

            def read(path, digest):
                raw = Path(path).read_bytes()
                self.assertEqual(C.sha(raw), digest)
                return raw

            reader = SimpleNamespace(read=read, bound=lambda pin: read(pin['path'], pin['sha256']),
                                     verify=Mock())
            owner = C.document(selected['files']['coordinator'])
            native = SimpleNamespace(custody=lambda path, _: (
                b'{}' if path == owner['journalFile'] else Path(path).read_bytes(), None))
            found = {'Id': peer['originalCid'], 'Image': peer['originalProfile']['image']}
            g = book['freeze_release'].__globals__
            with (patch.dict(g, C=C, require_head=Mock(), available=Mock(),
                             release_commands=Mock(return_value=(peer['originalProfile'], {})),
                             stopped_peer=Mock(), inspect_peer=Mock(return_value=found),
                             observed_peer=Mock()),
                  patch.object(book['I'].V, 'absolute', side_effect=Path),
                  patch.object(book['I'], 'native_switch', return_value=native),
                  patch.object(book['I'], 'coordinator_state'), patch.object(book['I'], 'write_once'),
                  patch.object(T2, 'publication', return_value={}),
                  patch.object(T2.S, 'semantic_configuration',
                               return_value=peer['originalProfile']['configurationSha256'])):
                # The signed head and index digest both match. Only the emitted CID differs.
                receipt.write_bytes(self.emission_receipt(other, origin, other_cid, chain, receipt, bundle))
                with self.assertRaisesRegex(T2.A.OperationDenied, 'FORWARD_ISSUANCE_UNPROVEN'):
                    book['freeze_release'](args, site, custody, reader, index | {'sources': {}},
                                           base, {'installRoot': str(install)})
            receipt.write_bytes(self.emission_receipt(forward, origin, peer['selectedCid'],
                                                       chain, receipt, bundle))
            self.assertEqual(book['forward_emission'](native, reader, work, install, site,
                                                      args.site_sha256, base)[:2],
                             (peer['selectedCid'], profile))

    def test_upgrade_recompiles_the_same_bytes_as_issue(self):
        _, (origin, files), _ = self.publications()
        inputs = self.selected(origin, files)
        forward = self.issue(inputs, origin)
        upgrade = self.fixture.upgrade
        prior = origin
        fixture = v12.NativeBindingsAndUpgrade().observation_fixture
        for result, selection in ((forward, inputs),
                                  (self.issue(self.selected(origin, files, forward), forward),
                                   self.selected(origin, files, forward))):
            number = self.fixture.head(result)['sequence']
            with (patch.object(v12, 'U', upgrade),
                  fixture((selection, prior, result), version=number) as (args, *_),
                  patch.object(T2, 'observe', return_value={'containerId': '2' * 64}),
                  patch.object(T2.S, 'semantic_kernel')):
                args.adapter_transition = False
                plan, recomposed = upgrade.observe(args)
            self.assertEqual(recomposed, result)
            self.assertEqual(plan['versionAfter'], number)
            prior = result

    def test_wrong_live_peer_is_refused(self):
        publication, retained = next(self.publications())
        inputs = self.selected(publication, retained)
        drift = d115.change_input(inputs, 'semanticProfile',
                                  lambda profile: profile.update(network='different-network'))
        with self.assertRaisesRegex(T2.A.OperationDenied, T2.PEER):
            self.issue(drift, publication)

        observed_peer = self.book['observed_peer']
        wrong = {'containerId': '2' * 64}
        with patch.object(T2.S, 'semantic_observe', return_value=(wrong, {'Id': '2' * 64})):
            with self.assertRaisesRegex(T2.A.OperationDenied, T2.PEER):
                observed_peer({}, {}, '1' * 64)

    def test_both_sequences_must_be_vacant(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            for name in ('authorization', 'versions'):
                (root / name).mkdir()
            check = self.book['available']
            forward, returning = T2.release_pair(44)
            check(root, forward, returning)
            for path in (root / 'authorization' / f'{forward}.signature.json',
                         root / 'versions' / str(returning)):
                path.touch()
                with self.assertRaisesRegex(T2.A.OperationDenied, self.book['OCCUPIED']):
                    check(root, forward, returning)
                path.unlink()

    def test_exact_g3_boot_binding_is_held_before_signing(self):
        publication, _ = next(self.publications())
        head = self.fixture.head(publication)['authorization']
        lease = head['lease']
        head['lease'] = {**lease, 'generation': 3, 'projection': T2.A.LEASE_G3_PROJECTION,
                         'footprint': lease['leaseStructureHash']}
        with self.assertRaisesRegex(T2.A.OperationDenied, T2.BOOT_REBIND):
            T2.origin_pair(head)

    def test_pins_append_to_quota_profile_and_retain_installed_roles(self):
        tool = self.pin
        legacy = tool['ADAPTER_PROFILE_ROLES'] | tool['QUOTA_ROLES'].keys()
        commit, artifact = '1' * 40, '2' * 40
        installed = {role: {'artifactCommit': commit, 'sourceCommit': commit, 'sha256': '3' * 64,
                            'path': '/private/books/' + role} for role in legacy}
        base = dict.fromkeys(('authoritySha256', 'returnArchiveSha256', 'wrapper', 'upgradeReceipt',
                              'startReceipt', 'd042', 'volatileSource', 'books'), 'fixture')
        profile = {'runbooks': installed, 'semanticT2Base': base, 'commit': commit,
                   'r3QuotaBooks': {}, 'nextSuccessorImage': True, 'semanticDatabase': True}
        books = dict.fromkeys(tool['RELEASE_BOOKS'], 'fixture')
        template = (ROOT / 'ops/vps/r3-semantic-t2.sh.in').read_text(encoding='ascii')

        def fake_git(repo, action, flag, value):
            if flag == '-t':
                return b'commit\n'
            name = value.split('/')[-1]
            if name in ('r3-operate.sh', 'c-probe.sh'):
                return f'C={commit}\n'.encode()
            _, operation, version = name.removesuffix('.sh').split('-')
            return (template.replace('@SOURCE_COMMIT@', commit).replace('@OPERATION@', operation)
                    .replace('@SEQUENCE@', version.removeprefix('v'))).encode()

        pins = tool['pins']
        with patch.dict(pins.__globals__, git=fake_git):
            result = pins(ROOT, profile, dict.fromkeys(tool['release_roles'](44), artifact),
                          artifact, origin=44, release_books=books)
            for role in legacy:
                self.assertEqual(result['runbooks'][role],
                                 {k: v for k, v in installed[role].items() if k != 'path'})
            self.assertEqual(result['semanticT2Base']['releases'], {'44': books})
            self.assertEqual(result['r3QuotaBooks'], profile['r3QuotaBooks'])
            with self.assertRaisesRegex(tool['Held'], 'BOOK_OCCUPIED'):
                pins(ROOT, profile, dict.fromkeys(tool['release_roles'](42), artifact),
                     artifact, origin=42, release_books=books)

    def test_reviewed_delivery_renders_only_requested_pair_at_chain_limit(self):
        from contextlib import nullcontext
        review = self.pin['reviewed_delivery']
        generator = {'git_sources': lambda _: nullcontext(None)}
        def delivery(repo, revision, origin, generator, sources):
            return self.pin['release_roles'](origin), {}

        with patch.object(runpy, 'run_path', return_value=generator), \
                patch.dict(review.__globals__, release_delivery=delivery):
            wrappers, _ = review(ROOT, 'a'*40, 254)
            self.assertEqual(wrappers, self.pin['release_roles'](254))
            with self.assertRaises(self.pin['Held']):
                review(ROOT, 'a'*40, 255)

    def test_sealed_a_delivery_and_wrappers_are_byte_identical(self):
        import hashlib
        import re
        folder = ROOT / "ops/vps"
        # 46 keeps its own sealed delivery. 47 and 48 belong to the later pair (D-146).
        for origin, numbers, manifest in (
                (45, (46,), "eee55979d141fd6e35808d0f01de55158022b0f37ae3a9c0162ea4ee94cc19c5"),
                (46, (47, 48), "8e04f19e3452214f213b466afa4fd71b9a5ae679f034158908f9e930e7f04a11")):
            revision = re.search(rb"^C=([0-9a-f]{40})$", (folder / f"r3-issue-v{numbers[0]}.sh").read_bytes(), re.M)[1].decode()
            books, delivery = self.pin["reviewed_delivery"](ROOT, revision, origin)
            self.assertEqual(hashlib.sha256(delivery["SHA256SUMS"]).hexdigest(), manifest)
            for line in delivery["SHA256SUMS"].decode().splitlines():
                pin, path = line.split("  ")
                self.assertEqual(hashlib.sha256(delivery[path]).hexdigest(), pin)
            for n in numbers:
                for op in ("issue", "upgrade"):
                    name = f"r3-{op}-v{n}.sh"
                    self.assertEqual(books[name], (folder / name).read_bytes())

    def test_delivery_seals_new_books_at_the_two_selected_sequences(self):
        generator = runpy.run_path(str(ROOT / 'scripts/gen_r3_runbook_delivery.py'))
        revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT).decode().strip()
        names = ('scripts/semantic-t2-r3-book.py', 'tools/semantic_provider_r3/semantic_t2.py',
                 'tools/privileged_executor/semantic_t2_install_books.py', self.C.MANDATES)
        overrides = {name: (ROOT / name).read_bytes().replace(b'\r\n', b'\n')
                     for name in (*names, 'scripts/gen_r3_runbook_delivery.py',
                                  'scripts/semantic_t2_book_sources.py')}
        with generator['git_sources'](revision) as base:
            working = generator['OverlaySources'](base, overrides)
            installer = runpy.run_path(str(ROOT / 'scripts/install-ouf-a2.py'))
            for origin in (44, 45, 46):
                family = f't2-release-{origin}'
                books, delivery = self.pin['release_delivery'](ROOT, revision, origin, generator, working)
                digest = self.C.sha(delivery['SHA256SUMS']).encode()
                self.assertEqual(len(books), 4)
                for number in (origin + 1, origin + 2):
                    for operation in ('issue', 'upgrade'):
                        book = books[f'r3-{operation}-v{number}.sh']
                        installer['check_book_family'](book, operation, str(number), family, {family: digest})
                for name in names:
                    self.assertEqual(delivery[name], overrides[name])


"""Root-custodied forward staging and CAS for D-114."""
import os
from pathlib import Path
import time

from tools.semantic_provider_r3 import install_common as I
from . import boot_dispatcher as B
from . import boot_runner_v3
from . import g3_contract as G
from . import g3_journal as J
from . import migration as M
from . import transition_g3 as T
from .native import COMPILER, DIRECTIVES, Native, boot_command


class NativeG3(Native):
    def __init__(self, args):
        super().__init__(args)
        self.pointer_path = B.safe(self.manifest['pointer']['path'])
        self.fence = T.fence_path(self.pointer_path)
        self.options = B.document(B.private(args.g3_profile, args.g3_profile_sha256))
        B.need(self.options.keys() == {'cohortCgroups', 'tickSeconds', 'renewalMarginSeconds',
                                      'applyBudgetSeconds', 'reconcileObserver'}, T.DRIFT)
        G.verify_renewal_margin(self.options['renewalMarginSeconds'], self.options['tickSeconds'])
        budget = self.options['applyBudgetSeconds']
        B.need(type(budget) is int and 1 <= budget <= 30, T.DRIFT)
        observer = self.options['reconcileObserver']
        B.need(observer.keys() == {'path', 'sha256'}, T.DRIFT)
        B.executable(observer['path'], observer['sha256'])

    def delivered_sources(self):
        # Retain the former closure byte-for-byte. The g3 boot loader needs
        # the same two compiler module names inside its separate closure.
        sources = {'source/' + k: v for k, v in self.original_sources.items() if k != '__boot_guard__'}
        name = 'source/tools/materialize_southbound_kernel_v2.py'
        needle = b"(2, 'ORIGINAL_TUPLE')):"
        B.need(sources[name].count(needle) == 1, 'LEASE_KERNEL_COMPILER_SOURCE_DRIFT')
        sources[name] = sources[name].replace(needle, b"(2, 'ORIGINAL_TUPLE'), (3, 'ORIGINAL_TUPLE')):")
        folder = Path(__file__).parent
        for module in ('g3_contract', 'g3_journal'):
            sources['source/tools/' + module + '.py'] = (folder / (module + '.py')).read_bytes()
        sources['boot-runner-v3.py'] = (folder / 'boot_runner_v3.py').read_bytes()
        return sources

    def template(self, kernel):
        # g3 uses the same packet policy as g2. The generation affects the
        # owner and signed projection, while the actual rules use tableName.
        name = 'materialize_southbound_kernel_v2.py'
        B.need((COMPILER / name).read_bytes() == self.original_sources['tools/' + name],
               'LEASE_KERNEL_COMPILER_SOURCE_DRIFT')
        return super().template({**kernel, 'generation': 2})

    def bindings(self):
        profile = {'path': self.args.g3_profile, 'sha256': self.args.g3_profile_sha256}
        B.private(profile['path'], profile['sha256'])
        paths = self.paths()
        r3 = {k: v for k, v in paths['r3'].items() if k != 'wrapper_sha256'}
        return {'inputs': paths['inputs'], 'r3': r3, 'profile': profile, 'claim': str(self.work),
                'generation': str(self.generation), 'pointer': str(self.pointer_path),
                'sourceHashes': {k: B.sha(v) for k, v in self.delivered_sources().items()}}

    def pointer(self):
        return B.private(self.pointer_path).decode('ascii')

    def head(self):
        wrapper = I.native_switch().custody(self.args.wrapper, 0o755)[0]
        B.need(B.sha(wrapper) == self.args.wrapper_sha256, 'R3_WRAPPER_DRIFT')
        cfg, _ = self.runtime()
        op = cfg['operation']
        root = str(Path(self.args.install_root) / 'authorization')
        B.need(op['authorizationRoot'] == root, T.DRIFT)
        # The old runtime authenticates its own configuration while N is
        # active. The current reader also understands g3 successors of N.
        binding = op['mandatesModule']
        mandates = I.compiled(B.private(binding['path'], binding['sha256']), binding['path'],
                             'migration_g3_mandates', binding['sha256'])
        return I.A.head(mandates, op['anchorBinding'], op['mandateRoot'], cfg['opensslBinding'],
                        root, op['installationRef'], op['entityRef'], op['issuerRef'], time.time)

    def confirm_head(self, head):
        chain = Path(self.args.install_root) / 'authorization'
        payload = chain / f"{head['sequence']}.json"
        signature = chain / f"{head['sequence']}.signature.json"
        J.sync_verified(B, payload, B.private(payload, head['sha256']), T.DRIFT)
        J.sync_verified(B, signature, B.private(signature), T.DRIFT)
        B.need(self.head() == head, 'LEASE_KERNEL_R3_HEAD_CHANGED')

    def source(self):
        B.need(not os.path.lexists(self.generation) and not os.path.lexists(self.work / 'plan.json'),
               'LEASE_KERNEL_APPLY_ALREADY_CLAIMED')
        if os.path.lexists(self.work):
            J.private_directory(B, self.work)
            B.need(all(p.name.startswith('.lease-transition-') for p in self.work.iterdir()), T.DRIFT)
        T.require_open(self.pointer_path)
        self.verify_inputs()
        observation = self.observe()
        M.idle(observation)
        head = self.head()
        B.need(head['sha256'] == observation['authorization']['sha256'], T.DRIFT)
        pointer, receipt = B.sealed_receipt(self.pointer_path)
        expected = self.manifest['owner']['sha256']
        B.need(receipt['generation'] == 2 and receipt['configurationHash'] == expected
               and B.canonical(pointer) == self.bound(self.manifest['pointer'])
               and receipt['bootProfile'] == self.manifest['bootProfile']
               and pointer['observerFile'] == str(self.dispatcher)
               and pointer['observerHash'] == B.sha(Path(B.__file__).read_bytes()), T.DRIFT)
        unit_commands = {k: boot_command(self.bound(v), DIRECTIVES[k]) for k, v in self.manifest['units'].items()}
        B.need(set(unit_commands.values()) == {self.dispatch_command()}, T.DRIFT)
        loaded = self.loaded()
        self.verify_commands(loaded, unit_commands)
        B.need(loaded['guard']['ProtectSystem'] != 'strict'
               or any(self.generation.is_relative_to(Path(p.lstrip('-')))
                      for p in loaded['guard']['ReadWritePaths'].split() if p.lstrip('-').startswith('/')),
               'LEASE_KERNEL_BOOT_GENERATION_NOT_WRITABLE')
        self.verify_original_g2({'source': {'pointer': self.pointer()}})
        destination = M.generation_three(self.owner['kernel'])
        B.need(destination['tableName'] not in {row['tableName'] for row in observation['tables'].values()}
               and self.tables(destination) is None, 'LEASE_KERNEL_TARGET_TABLES_ALREADY_EXIST')
        cgroups = self.options['cohortCgroups']
        B.need(cgroups.keys() == observation['candidates'].keys()
               and all(Path(cgroups[role]).name in (row['cid'], 'docker-' + row['cid'] + '.scope')
                       for role, row in observation['candidates'].items()), 'G3_COHORT')
        J.cohort_empty(self.options, B)
        from .g3_install_profile import read_nft_profile

        return {'owner': self.owner, 'ownerSha256': expected, 'head': head,
                'pointer': self.pointer(), 'cids': sorted(row['cid'] for row in observation['candidates'].values()),
                'nftProfile': read_nft_profile(self.nft['path'], self.nft['sha256'])}

    def claimed(self, planned):
        try:
            existing = B.private(self.work / 'plan.json')
        except FileNotFoundError:
            return False
        B.need(existing == B.canonical(planned), T.DRIFT)
        J.sync_verified(B, self.work / 'plan.json', existing, T.DRIFT)
        if not os.path.lexists(self.fence) and not self.restored(planned):
            B.need(self.head() == planned['source']['head'] and self.pointer() == planned['source']['pointer'],
                   T.DRIFT)
            self.verify_original_g2(planned)
            self.write_fence(planned)
        return True

    def write_fence(self, planned):
        T.durable_file(self.fence, B.canonical(self.fence_value(planned)))

    def fence_value(self, planned):
        return {'schema': T.SCHEMA, 'claim': str(self.work), 'planSha256': planned['planSha256']}

    def claim(self, planned):
        J.make_directory(B, self.work)
        T.durable_file(self.work / 'plan.json', B.canonical(planned))
        self.write_fence(planned)

    def verify_fence(self, planned):
        J.sync_verified(B, self.fence, B.canonical(self.fence_value(planned)), T.DRIFT)

    def put(self, path, value):
        raw = B.canonical(value)
        T.durable_file(path, raw)
        return B.sha(raw)

    def verify_original_g2(self, planned):
        pointer, receipt = B.sealed_receipt(self.pointer_path)
        B.need(B.canonical(pointer).decode('ascii') == planned['source']['pointer']
               and receipt['generation'] == 2 and receipt['configurationHash'] == B.digest(self.owner), T.DRIFT)
        self.verify_closure(receipt)
        J.cohort_empty(self.options, B)
        row = B.document(B.private(self.owner['journalFile']))
        M.quiesced(self.owner, row)
        M.verify_tables(self.tables(self.owner['kernel']), self.owner['expectedStructureHash'])

    @staticmethod
    def verify_closure(receipt):
        root = B.safe(receipt['directory'])
        for name, expected in receipt['closure'].items():
            path = root / name
            B.need(path.is_relative_to(root) and '..' not in Path(name).parts, T.DRIFT)
            B.private(path, expected)

    def stage(self, planned):
        J.cohort_empty(self.options, B)
        J.make_directory(B, self.generation)
        for relative in ('source', 'source/tools', 'source/scripts', 'receipts', 'seals'):
            J.make_directory(B, self.generation / relative)
        sources = self.delivered_sources()
        for name, raw in sorted(sources.items()):
            T.durable_file(self.generation / name, raw)
        claim = self.work / 'nft-intent.json'
        kernel = planned['destination']
        pair = self.tables(kernel)
        if not os.path.lexists(claim):
            B.need(pair is None, 'LEASE_KERNEL_TARGET_TABLES_ALREADY_EXIST')
        self.put(claim, {'planSha256': planned['planSha256'], 'kernel': kernel})
        if pair is None:
            self.batch(self.compile(kernel))
            pair = self.tables(kernel)
        B.need(G.policy_footprint(pair, planned['source']['nftProfile']) == planned['footprint'], T.DRIFT)
        self.record_instance(pair)
        owner = {**self.owner, **self.options, 'kernel': kernel, 'generation': 3,
                 'predecessorTableName': self.owner['kernel']['tableName'],
                 'expectedStructureHash': planned['footprint'], 'nftProfile': planned['source']['nftProfile'],
                 'journalFile': str(self.generation / 'coordination-journal.json'),
                 'admissionFile': str(self.generation / 'admission.json'),
                 'receiptDirectory': str(self.generation / 'receipts'),
                 'sealDirectory': str(self.generation / 'seals'),
                 'authorizationDirectory': str(Path(self.args.install_root) / 'authorization'),
                 'operationLockFiles': [str(Path(self.args.install_root) / 'registry' / cid / 'operation.lock')
                                        for cid in planned['source']['cids']],
                 'sourceHashes': {k[7:]: B.sha(raw) for k, raw in sources.items() if k.startswith('source/')}}
        owner.pop('binding')
        owner['binding'] = {'transactionId': planned['planSha256'], 'configurationHash': B.digest(owner),
                            'leaseStructureHash': planned['footprint']}
        path = self.generation / 'coordinated-configuration.json'
        owner_hash = self.put(path, owner)
        stage = {'schema': T.SCHEMA, 'planSha256': planned['planSha256'], 'ownerSha256': owner_hash,
                 'owner': owner, 'ownerPath': str(path)}
        self.put(self.work / 'staged.json', stage)
        return stage

    def record_instance(self, pair):
        path = self.work / ('instance-' + J.current_boot_id() + '.json')
        expected = {'g2ProjectionSha256': B.digest(B.structure(pair))}
        self.put(path, expected)

    def staged(self, planned):
        path = self.work / 'staged.json'
        raw = B.private(path)
        J.sync_verified(B, path, raw, T.DRIFT)
        stage = B.document(raw)
        B.need(stage['planSha256'] == planned['planSha256']
               and stage['owner']['kernel'] == planned['destination']
               and stage['ownerPath'] == str(self.generation / 'coordinated-configuration.json')
               and B.private(stage['ownerPath'], stage['ownerSha256']) == B.canonical(stage['owner']), T.DRIFT)
        return stage

    def generation_receipt(self, planned, target, head):
        self.verify_fence(planned)
        path = self.generation / 'generation-receipt.json'
        if not os.path.lexists(path):
            owner, owner_hash = target['owner'], target['ownerSha256']
            J.cohort_empty(owner, B)
            pair = self.tables(owner['kernel'])
            if pair is None:
                self.batch(self.compile(owner['kernel']))
                pair = self.tables(owner['kernel'])
            B.need(G.policy_footprint(pair, owner['nftProfile']) == planned['footprint'], T.DRIFT)
            self.record_instance(pair)
            # The signed head is already fixed. Retain one complete initial
            # binding even if subsequent replay runs in a later boot.
            intent_path = self.work / 'initial-binding.json'
            try:
                intent = B.document(B.private(intent_path))
            except FileNotFoundError:
                boot_id = J.current_boot_id()
                seal = G.local_seal(head['sha256'], owner_hash, 3, boot_id, pair, owner['nftProfile'])
                intent = {'seal': seal, 'bootId': boot_id, 'head': head['sha256'], 'owner': owner_hash}
            self.put(intent_path, intent)
            B.need(intent['head'] == head['sha256'] and intent['owner'] == owner_hash, T.DRIFT)
            boot_id = intent['bootId']
            seal_path = Path(owner['sealDirectory']) / (boot_id + '.json')
            self.put(seal_path, intent['seal'])
            self.put(Path(owner['journalFile']), {'schema': G.JOURNAL, 'head': head['sha256'],
                'owner': owner_hash, 'generation': 3, 'bootId': boot_id,
                'state': 'QUIESCED', 'leaseAuthorized': False, 'startAuthorized': False})
            boot_config = {'head': head['sha256'], 'projection': G.PROJECTION,
                           'expectedFootprint': planned['footprint'], 'kernel': owner['kernel'],
                           'lockFile': owner['commonLockFile'], 'nftPath': owner['nftPath']}
            config_path = self.generation / 'boot-configuration.json'
            config_hash = self.put(config_path, boot_config)
            profile_path = self.generation / 'boot-profile.json'
            profile_hash = self.put(profile_path, {
                'coordinatedConfiguration': target['ownerPath'], 'coordinatedConfigurationHash': owner_hash,
                'bootConfiguration': str(config_path), 'bootConfigurationHash': config_hash})
            initial = str(seal_path.relative_to(self.generation))
            closure = {**planned['bindings']['sourceHashes'], initial: B.digest(intent['seal']),
                       'boot-profile.json': profile_hash, 'boot-configuration.json': config_hash,
                       'coordinated-configuration.json': owner_hash}
            self.put(path, {'schema': 'ouf.semantic-lease-kernel-generation.v1', 'directory': str(self.generation),
                'generation': 3, 'closure': closure, 'runner': 'boot-runner-v3.py', 'initialSeal': initial,
                'configurationHash': owner_hash, 'bootProfileHash': profile_hash,
                'bootProfile': {'path': str(profile_path), 'sha256': profile_hash},
                'predecessorTableName': owner['predecessorTableName'], 'migrationPlanSha256': planned['planSha256']})
        return self.candidate_pointer(planned)

    def candidate_pointer(self, planned):
        path = self.generation / 'generation-receipt.json'
        try:
            raw = B.private(path)
        except FileNotFoundError:
            return None
        return B.canonical({**B.document(planned['source']['pointer']), 'receiptFile': str(path),
                            'receiptHash': B.sha(raw)}).decode('ascii')

    def confirm_selection(self, planned, target, pointer, head):
        descriptor = B.document(pointer)
        path = self.generation / 'generation-receipt.json'
        B.need(pointer == self.candidate_pointer(planned), 'BOOT_POINTER_CHANGED')
        raw = B.private(path, descriptor['receiptHash'])
        J.sync_verified(B, path, raw, T.DRIFT)
        receipt = B.document(raw)
        B.need(receipt['migrationPlanSha256'] == planned['planSha256']
               and receipt['configurationHash'] == target['ownerSha256'], T.DRIFT)
        self.verify_closure(receipt)
        state = J.BootState(receipt, B)
        B.need(state.head == head['sha256'] and state.footprint == planned['footprint'], T.DRIFT)
        boot_runner_v3.run(receipt, B)

    def cas_pointer(self, old, new):
        B.cas(self.pointer_path, old.encode('ascii'), new.encode('ascii'))

    def confirm_pointer(self, pointer):
        J.sync_verified(B, self.pointer_path, pointer.encode('ascii'), 'BOOT_POINTER_CHANGED')

    def restored(self, planned):
        try:
            value = B.private(self.work / 'restore-receipt.json')
        except FileNotFoundError:
            return False
        B.need(value == B.canonical(self.restoration(planned)), T.DRIFT)
        J.sync_verified(B, self.work / 'restore-receipt.json', value, T.DRIFT)
        return True

    def restoration(self, planned):
        return {'schema': T.SCHEMA, 'planSha256': planned['planSha256'],
                'status': 'LEASE_KERNEL_G2_RESTORED'}

    def discard_staged_pair(self, planned):
        J.cohort_empty(self.options, B)
        kernel = planned['destination']
        pair = self.tables(kernel)
        if pair is not None:
            B.need(B.document(B.private(self.work / 'nft-intent.json')) ==
                   {'planSha256': planned['planSha256'], 'kernel': kernel}
                   and G.policy_footprint(pair, planned['source']['nftProfile']) == planned['footprint'], T.DRIFT)
            self.record_instance(pair)
            self.delete(kernel)
            B.need(self.tables(kernel) is None, T.DRIFT)

    def mark_restored(self, planned):
        self.put(self.work / 'restore-receipt.json', self.restoration(planned))

    def release_fence(self, planned):
        if os.path.lexists(self.fence):
            self.verify_fence(planned)
            self.fence.unlink()
        B.sync(self.fence.parent)

    def verify_upgrade(self, planned, target, head):
        observation = self.observe()
        M.idle(observation)
        B.need(observation['authorization']['sha256'] == head['sha256']
               and observation['configurationSha256'] == head['authorization']['runtimeConfigurationSha256'],
               'LEASE_KERNEL_R3_UPGRADE_REQUIRED')
        cfg, version = self.runtime()
        sup = B.document(self.bound(cfg['leaseQuiesce']['configuration']))['coordinator']
        B.need(version == head['sequence'] and sup['ownerConfiguration'] ==
               {'path': target['ownerPath'], 'sha256': target['ownerSha256']}
               and sup['bootPointer'] == str(self.pointer_path), 'LEASE_KERNEL_R3_UPGRADE_REQUIRED')

    def finalized(self, planned):
        path = self.work / 'finalize-receipt.json'
        try:
            raw = B.private(path)
        except FileNotFoundError:
            return False
        J.sync_verified(B, path, raw, T.DRIFT)
        B.need(B.document(raw)['planSha256'] == planned['planSha256']
               and self.tables(self.owner['kernel']) is None, T.DRIFT)
        return True

    def retire(self, planned):
        old = self.owner['kernel']
        self.put(self.work / 'finalize-intent.json', {'planSha256': planned['planSha256'], 'kernel': old})
        pair = self.tables(old)
        if pair is not None:
            # A reboot may have rebuilt the old pair while g2 was still
            # selected. Only the exact original seal permits removal here.
            M.verify_tables(pair, self.owner['expectedStructureHash'])
            self.delete(old)
            B.need(self.tables(old) is None, T.DRIFT)

    def mark_finalized(self, planned, head, pointer):
        self.put(self.work / 'finalize-receipt.json', {'schema': T.SCHEMA, 'planSha256': planned['planSha256'],
                 'head': head['sha256'], 'pointerSha256': B.sha(pointer.encode('ascii')),
                 'status': 'LEASE_KERNEL_G3_FINALIZED'})

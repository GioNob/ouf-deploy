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
        if args.return_directory:
            self.return_work = B.safe(args.return_directory)
            self.return_generation = B.safe(args.return_generation_directory)
            roots = (self.work, self.generation, self.return_work, self.return_generation)
            B.need(all(not a.is_relative_to(b) for i, a in enumerate(roots)
                       for j, b in enumerate(roots) if i != j)
                   and all(not p.is_relative_to(Path(args.install_root))
                           for p in (self.return_work, self.return_generation)), T.DRIFT)
            for path in (self.return_work, self.return_generation):
                B.ancestors(path)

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
        self.verify_boot_target(self.generation)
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
                'nftProfile': read_nft_profile(self.nft['path'], self.nft['sha256']),
                'bootId': J.current_boot_id()}

    def verify_boot_target(self, directory):
        commands = {key: boot_command(self.bound(binding), DIRECTIVES[key])
                    for key, binding in self.manifest['units'].items()}
        B.need(set(commands.values()) == {self.dispatch_command()}, T.DRIFT)
        loaded = self.loaded()
        self.verify_commands(loaded, commands)
        guard = loaded['guard']
        B.need(guard['ProtectSystem'] != 'strict'
               or any(directory.is_relative_to(Path(path.lstrip('-')))
                      for path in guard['ReadWritePaths'].split() if path.lstrip('-').startswith('/')),
               'LEASE_KERNEL_BOOT_GENERATION_NOT_WRITABLE')

    def claimed(self, planned):
        try:
            existing = B.private(self.work / 'plan.json')
        except FileNotFoundError:
            if not os.path.lexists(self.fence):
                return False
            self.verify_fence(planned)
            self.verify_claim_source(planned)
            self.claim(planned)
            return True
        B.need(existing == B.canonical(planned), T.DRIFT)
        J.sync_verified(B, self.work / 'plan.json', existing, T.DRIFT)
        if not os.path.lexists(self.fence) and not self.restored(planned):
            self.verify_claim_source(planned)
            self.write_fence(planned)
        return True

    def verify_claim_source(self, planned):
        source = planned['source']
        B.need(self.head() == source['head'] and self.pointer() == source['pointer'], T.DRIFT)
        self.verify_g2_idle(planned)
        self.verify_installed_stopped(source['head'], source['cids'])

    def write_fence(self, planned):
        if os.path.lexists(self.fence):
            self.verify_fence(planned)
        else:
            T.durable_file(self.fence, B.canonical(T.fence_record(planned)))

    def held_plan(self, schema):
        token = B.document(B.private(self.fence))
        plan = token.get('plan')
        B.need(plan is not None and plan['schema'] == schema and token == T.fence_record(plan), T.DRIFT)
        M.validate_plan(plan)
        return plan

    def claim(self, planned):
        self.write_fence(planned)
        T.durable_directory(self.work)
        T.durable_file(self.work / 'plan.json', B.canonical(planned))

    def verify_fence(self, planned):
        raw = B.private(self.fence)
        value = B.document(raw)
        B.need(T.matches_fence(value, planned) and B.canonical(value) == raw, T.DRIFT)
        J.sync_verified(B, self.fence, raw, T.DRIFT)

    def put(self, path, value):
        raw = B.canonical(value)
        T.durable_file(path, raw)
        return B.sha(raw)

    def verify_original_g2(self, planned):
        row = self.verify_g2_idle(planned)
        M.quiesced(self.owner, row)
        M.verify_tables(self.tables(self.owner['kernel']), self.owner['expectedStructureHash'])

    def verify_g2_idle(self, planned):
        pointer, receipt = B.sealed_receipt(self.pointer_path)
        B.need(B.canonical(pointer).decode('ascii') == planned['source']['pointer']
               and receipt['generation'] == 2 and receipt['configurationHash'] == B.digest(self.owner), T.DRIFT)
        self.verify_closure(receipt)
        J.cohort_empty(self.options, B)
        row = B.document(B.private(self.owner['journalFile']))
        B.need(row['state'] in ('QUIESCED', 'BLOCKED'), 'LEASE_KERNEL_JOURNAL_DRIFT')
        M.quiesced(self.owner, {**row, 'state': 'QUIESCED'})
        self.verify_g2_pair(self.tables(self.owner['kernel']))
        return row

    @staticmethod
    def verify_closure(receipt):
        root = B.safe(receipt['directory'])
        for name, expected in receipt['closure'].items():
            path = root / name
            B.need(path.is_relative_to(root) and '..' not in Path(name).parts, T.DRIFT)
            B.private(path, expected)

    def stage(self, planned):
        J.cohort_empty(self.options, B)
        T.durable_directory(self.generation)
        for relative in ('source', 'source/tools', 'source/scripts', 'receipts', 'seals'):
            T.durable_directory(self.generation / relative)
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
                 'sourceHashes': {k[7:]: B.sha(raw) for k, raw in sources.items() if k.startswith('source/')
                                  and k not in ('source/tools/g3_contract.py', 'source/tools/g3_journal.py')}}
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
            self.put(Path(owner['admissionFile']), {'schema': 'ouf.lease-kernel.admission.g3.v1',
                'head': head['sha256'], 'owner': owner_hash, 'generation': 3, 'bootId': boot_id,
                'validUntil': {f'provider_{i}': {} for i, _ in enumerate(owner['kernel']['providerFlows'])}})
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
            self.batch(self.delete(kernel))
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
            self.verify_g2_pair(pair)
            proof = self.work / ('retiring-g2-' + J.current_boot_id() + '.json')
            B.need(B.document(B.private(proof)) == {'structure': B.digest(B.structure(pair))}, T.DRIFT)
            self.batch(self.delete(old))
            B.need(self.tables(old) is None, T.DRIFT)

    def mark_finalized(self, planned, head, pointer):
        self.put(self.work / 'finalize-receipt.json', {'schema': T.SCHEMA, 'planSha256': planned['planSha256'],
                 'head': head['sha256'], 'pointerSha256': B.sha(pointer.encode('ascii')),
                 'status': 'LEASE_KERNEL_G3_FINALIZED'})

    def verify_g2_pair(self, pair):
        B.empty(pair)
        B.need(B.digest(B.stable(pair)) == self.boot['expectedFootprint'],
               'LEASE_KERNEL_STRUCTURE_DRIFT')

    def confirm_retiring_g2(self, planned):
        boot_id = J.current_boot_id()
        row = self.verify_g2_idle(planned)
        structure = self.return_structure()
        original = self.owner['expectedStructureHash']
        B.need(structure == original or
               (boot_id != planned['source']['bootId'] and row['state'] == 'BLOCKED'),
               'LEASE_KERNEL_STRUCTURE_DRIFT')
        self.put(self.work / ('retiring-g2-' + boot_id + '.json'), {'structure': structure})

    def return_structure(self):
        pair = self.tables(self.owner['kernel'])
        if pair is None:
            return None
        self.verify_g2_pair(pair)
        return B.digest(B.structure(pair))

    def return_bindings(self):
        guard = getattr(self.args, 'return_reboot_guard_sha256', None)
        return {'claim': str(self.return_work), 'generation': str(self.return_generation),
                **({'rebootGuardSha256': guard} if guard is not None else {})}

    def verify_return_entry_fence(self, forward, pending):
        token = B.document(B.private(self.fence))
        self.verify_fence(pending if pending is not None and T.matches_fence(token, pending) else forward)

    def return_available(self):
        B.need(not os.path.lexists(self.return_generation), 'LEASE_KERNEL_APPLY_ALREADY_CLAIMED')
        self.verify_boot_target(self.return_generation)
        if os.path.lexists(self.return_work):
            J.private_directory(B, self.return_work)
            B.need(all(p.name.startswith('.lease-transition-') for p in self.return_work.iterdir()),
                   'LEASE_KERNEL_APPLY_ALREADY_CLAIMED')

    def verify_return_history(self, forward, head, target):
        from tools.semantic_provider_operation import supersede_gate

        chain = Path(self.args.install_root) / 'authorization'
        history = supersede_gate.chain_bindings(chain, head)
        start = forward['source']['head']['sequence'] + 1
        for digest, payload in history.items():
            if payload['sequence'] == start:
                T.after_head(forward, {'sequence': start, 'sha256': digest,
                    'decision': payload['decision'], 'authorization': payload}, target)
            elif payload['sequence'] > start:
                B.need(payload['decision'] == 'OPERATE'
                       and I.A.lease_generation(payload['lease']) == 2, T.DRIFT)
        B.need(head['sequence'] >= start and T.role_bindings(head) ==
               T.role_bindings(forward['source']['head']), 'LEASE_KERNEL_REVERSE_SUCCESSOR_REQUIRED')

    def prior_return_pointer(self, forward):
        pointer, receipt = B.sealed_receipt(self.pointer_path)
        if receipt.get('reverseOf') == forward['planSha256'] and receipt['generation'] == 2:
            self.verify_closure(receipt)
            return B.canonical(pointer).decode('ascii')
        return None

    def verify_installed_stopped(self, head, cids, *, expected_epochs=None):
        from tools.semantic_provider_operation import supersede_gate
        from tools.semantic_provider_r3 import upgrade

        root = Path(self.args.install_root)
        active = supersede_gate.active_head(root, head, self.args.wrapper)
        cfg, runtime, _ = supersede_gate.installed(root, active, self.args.wrapper)
        runtime.verify_files(cfg)
        B.need(sorted(cfg['candidates']) == cids, T.DRIFT)
        stopped = upgrade.stopped_provider(runtime, cfg, self.args, expected_epochs=expected_epochs)
        entries = B.document(B.command(self.nft, ['-j', 'list', 'tables']))['nftables']
        names = {r['table']['name'] for r in entries if 'table' in r}
        B.need(not any(name in names for _, name in T.role_bindings(head).values()),
               'LEASE_KERNEL_EPOCH_TABLES_PRESENT')
        return active, stopped

    def reboot_return_evidence(self, forward, receipt, target, boot_id, signed_head, stopped):
        from tools.semantic_provider_r3 import upgrade

        guard = self.reboot_guard(forward, receipt, target, boot_id, signed_head)
        return {**guard, 'stoppedEpochs': {cid: upgrade.terminal_epoch(row['current'])
                                          for cid, row in stopped.items()}}

    def verify_reboot_return(self, forward, expected, baseline, stopped_epochs, *, upgraded=False):
        """Read the selected post-CAS guard under the D-050 locks."""
        T.approved(self, forward, forward['planSha256'])
        self.verify_inputs()
        source = forward['source']
        B.need((source['bootId'], source['head']['sha256']) == (baseline['bootId'], baseline['head'])
               and source['cids'] == sorted(row['cid'] for row in expected['roles'].values())
               and B.document(B.private(self.work / 'plan.json')) == forward, T.DRIFT)
        self.verify_fence(forward)
        target = self.staged(forward)
        head = self.head()
        T.after_head(forward, head, target)
        B.need(head['sha256'] == expected['head'], 'LEASE_KERNEL_R3_HEAD_CHANGED')
        ptr, receipt = B.sealed_receipt(self.pointer_path)
        current = self.pointer()
        B.need(current == self.candidate_pointer(forward)
               and B.sha(current.encode('ascii')) == expected['pointer']
               and ptr['receiptFile'] == str(self.generation / 'generation-receipt.json')
               and receipt['directory'] == str(self.generation)
               and receipt['generation'] == 3 and receipt['migrationPlanSha256'] == forward['planSha256']
               and receipt['configurationHash'] == target['ownerSha256'] == expected['owner']
               and target['owner']['commonLockFile'] == self.owner['commonLockFile']
               and all(receipt['closure'].get(name) == digest
                       for name, digest in forward['bindings']['sourceHashes'].items()), T.DRIFT)
        self.verify_closure(receipt)
        active, stopped = self.verify_installed_stopped(head, source['cids'], expected_epochs=stopped_epochs)
        B.need(active == (head if upgraded else source['head']), 'R3_WRAPPER_DRIFT')
        J.cohort_empty(target['owner'], B)
        return self.reboot_return_evidence(forward, receipt, target, expected['bootId'], head['sha256'], stopped)

    def reboot_guard(self, forward, receipt, target, boot_id, signed_head):
        state = J.BootState(receipt, B)
        B.need(state.boot_id == state.journal['bootId'] == boot_id != forward['source']['bootId']
               and state.journal['state'] == 'BLOCKED'
               and state.journal['leaseAuthorized'] is False and state.journal['startAuthorized'] is False
               and state.owner_hash == target['ownerSha256'] and state.head == signed_head
               and state.footprint == forward['footprint'], 'RETURN_REBOOT_GUARD_CHANGED')
        pair = state.tables()
        B.need(pair is not None, 'RETURN_REBOOT_G3_PAIR_MISSING')
        guard = state.guard(pair)
        prior = B.document(state.previous())
        B.need(prior['bootId'] == forward['source']['bootId'] and prior['state'] == 'QUIESCED'
               and G.classify_journal(prior, prior['bootId']) == G.QUIESCENT
               and B.private(state.owner['journalFile']) == state.raw, 'RETURN_REBOOT_GUARD_CHANGED')
        return {'bootId': boot_id, 'journalSha256': B.sha(state.raw), 'guardSha256': B.digest(guard)}

    def verify_return_quiescence(self, forward, target, head):
        active, stopped = self.verify_installed_stopped(head, forward['source']['cids'])
        J.cohort_empty(target['owner'], B)
        pair = self.tables(forward['destination'])
        _, selected = B.sealed_receipt(self.pointer_path)
        if selected['generation'] == 3:
            state = J.BootState(selected, B)
            B.need(G.classify_journal(state.journal, state.boot_id) == G.QUIESCENT
                   and state.journal['bootId'] == state.boot_id
                   and state.owner_hash == target['ownerSha256'] and pair is not None, T.DRIFT)
            guard = getattr(self.args, 'return_reboot_guard_sha256', None)
            if guard is not None:
                B.need(active == forward['source']['head'] and self.pointer() == self.candidate_pointer(forward)
                       and selected['migrationPlanSha256'] == forward['planSha256']
                       and selected['configurationHash'] == target['ownerSha256'], T.DRIFT)
                self.verify_closure(selected)
                if head['sequence'] == forward['source']['head']['sequence'] + 1:
                    observed = self.reboot_return_evidence(
                        forward, selected, target, state.boot_id, head['sha256'], stopped)
                    B.need(B.digest(observed) == guard, 'RETURN_REBOOT_GUARD_CHANGED')
                else:
                    # The inverse CAS must also be able to report a stale g2 seal
                    # after a second reset, using the now-current g3 guard.
                    B.need(state.journal['state'] == 'BLOCKED'
                           and state.head == head['authorization']['supersedes'], 'RETURN_REBOOT_GUARD_CHANGED')
                    state.guard(pair)
        if pair is not None:
            B.need(G.policy_footprint(pair, target['owner']['nftProfile']) == forward['footprint'], T.DRIFT)
            path = self.work / ('instance-' + J.current_boot_id() + '.json')
            if os.path.lexists(path):
                B.need(B.document(B.private(path)) ==
                       {'g2ProjectionSha256': B.digest(B.structure(pair))}, T.DRIFT)

    def return_claimed(self, plan):
        path = self.return_work / 'plan.json'
        try:
            raw = B.private(path)
        except FileNotFoundError:
            return False
        J.sync_verified(B, path, B.canonical(plan), T.DRIFT)
        return True

    def claim_return(self, plan):
        T.durable_directory(self.return_work)
        self.put(self.return_work / 'plan.json', plan)

    def ensure_return_fence(self, forward, plan):
        try:
            old = B.private(self.fence)
        except FileNotFoundError:
            self.write_fence(plan)
        else:
            token = B.document(old)
            if not T.matches_fence(token, plan):
                if not T.matches_fence(token, forward):
                    self.verify_previous_return(token, forward, plan)
                B.cas(self.fence, old, B.canonical(T.fence_record(plan)))
        self.verify_fence(plan)

    def verify_previous_return(self, token, forward, plan):
        B.need(token['schema'] == T.RETURN and token['forwardPlanSha256'] == forward['planSha256'], T.DRIFT)
        claim = B.safe(token['claim'])
        try:
            previous = B.document(B.private(claim / 'plan.json'))
        except FileNotFoundError:
            previous = token['plan']
        M.validate_plan(previous)
        B.need(previous['schema'] == T.RETURN and previous['forward'] == forward
               and T.matches_fence(token, previous), T.DRIFT)
        try:
            target = B.document(B.private(claim / 'staged.json'))
        except FileNotFoundError:
            target = None
        if target is not None:
            owner_path = Path(previous['bindings']['generation']) / 'coordinated-configuration.json'
            B.need(target['schema'] == T.RETURN and target['planSha256'] == previous['planSha256']
                   and target['ownerPath'] == str(owner_path)
                   and B.private(owner_path, target['ownerSha256']) == B.canonical(target['owner']), T.DRIFT)
        head = plan['previousHead']
        if head == previous['previousHead']:
            seal = previous['beforeStructure'] if target is None else target['owner']['expectedStructureHash']
            B.need(plan['beforeStructure'] != seal, T.DRIFT)
        else:
            B.need(target is not None, T.DRIFT)
            T.successor(previous, head, target)

    def stage_return(self, plan):
        forward = plan['forward']
        root = self.return_generation
        T.durable_directory(root)
        for relative in ('source', 'source/tools', 'source/scripts'):
            T.durable_directory(root / relative)
        old_pointer = B.document(forward['source']['pointer'])
        old = B.document(B.private(old_pointer['receiptFile'], old_pointer['receiptHash']))
        self.verify_closure(old)
        closure = dict(old['closure'])
        for name, digest in sorted(closure.items()):
            if name.startswith('source/') or name == old['runner']:
                T.durable_file(root / name, B.private(Path(old['directory']) / name, digest))
        structure = self.return_structure()
        intent = self.return_work / 'nft-intent.json'
        if plan['beforeStructure'] is not None or not os.path.lexists(intent):
            B.need(structure == plan['beforeStructure'], T.STALE_SEAL)
        self.put(intent, {'planSha256': plan['planSha256'], 'beforeStructure': plan['beforeStructure']})
        if structure is None:
            self.batch(self.compile(self.owner['kernel']))
            structure = self.return_structure()
        B.need(structure is not None, T.STALE_SEAL)
        self.put(self.return_work / 'g2-seal.json', {'structure': structure})
        journal = str(root / 'coordination-journal.json')
        owner = {**self.owner, 'journalFile': journal, 'expectedStructureHash': structure}
        owner.pop('binding')
        owner['binding'] = {'transactionId': plan['planSha256'], 'configurationHash': B.digest(owner),
                            'leaseStructureHash': structure}
        path = root / 'coordinated-configuration.json'
        owner_hash = self.put(path, owner)
        self.put(Path(journal), {'schema': 'ouf.semantic-lease-coordination.v1', **owner['binding'],
            'state': 'QUIESCED', 'leaseAuthorized': False, 'startAuthorized': False,
            'leaseAddresses': [[] for _ in owner['kernel']['providerFlows']]})
        boot_config = root / 'boot-configuration.json'
        boot_hash = self.put(boot_config, self.boot)
        profile = root / 'boot-profile.json'
        profile_hash = self.put(profile, {**self.profile, 'coordinatedConfiguration': str(path),
            'coordinatedConfigurationHash': owner_hash, 'bootConfiguration': str(boot_config),
            'bootConfigurationHash': boot_hash, 'bootGuardFile': str(root / old['runner'])})
        receipt_hash = self.put(root / 'generation-receipt.json', {**old, 'directory': str(root),
            'configurationHash': owner_hash, 'migrationPlanSha256': plan['planSha256'],
            'reverseOf': forward['planSha256'], 'bootProfileHash': profile_hash,
            'bootProfile': {'path': str(profile), 'sha256': profile_hash},
            'closure': {**closure, path.name: owner_hash, boot_config.name: boot_hash,
                        profile.name: profile_hash}})
        target = {'schema': T.RETURN, 'planSha256': plan['planSha256'], 'owner': owner,
                  'ownerPath': str(path), 'ownerSha256': owner_hash, 'receiptSha256': receipt_hash}
        self.put(self.return_work / 'staged.json', target)
        return target

    def staged_return(self, plan):
        path = self.return_work / 'staged.json'
        raw = B.private(path)
        J.sync_verified(B, path, raw, T.DRIFT)
        target = B.document(raw)
        B.need(target['schema'] == T.RETURN and target['planSha256'] == plan['planSha256']
               and target['ownerPath'] == str(self.return_generation / 'coordinated-configuration.json')
               and B.private(target['ownerPath'], target['ownerSha256']) == B.canonical(target['owner']), T.DRIFT)
        return target

    def return_pointer(self, plan):
        return B.canonical({**B.document(plan['expectedPointer']),
            'receiptFile': str(self.return_generation / 'generation-receipt.json'),
            'receiptHash': self.staged_return(plan)['receiptSha256']}).decode('ascii')

    def confirm_return_selection(self, plan, target, pointer):
        desc = B.document(pointer)
        B.need(self.return_structure() == target['owner']['expectedStructureHash'], T.STALE_SEAL)
        self.verify_boot_target(self.return_generation)
        path = Path(desc['receiptFile'])
        raw = B.private(path, target['receiptSha256'])
        J.sync_verified(B, path, raw, T.DRIFT)
        receipt = B.document(raw)
        B.need(receipt['generation'] == 2 and receipt['reverseOf'] == plan['forward']['planSha256']
               and receipt['configurationHash'] == target['ownerSha256']
               and receipt['migrationPlanSha256'] == plan['planSha256'], T.DRIFT)
        self.verify_closure(receipt)
        M.quiesced(target['owner'], B.document(B.private(target['owner']['journalFile'])))

    def return_result(self, plan, head, pointer):
        return {'schema': T.RETURN, 'planSha256': plan['planSha256'], 'head': head['sha256'],
                'pointerSha256': B.sha(pointer.encode('ascii')), 'status': 'LEASE_KERNEL_G2_RETURNED'}

    def return_finalized(self, plan, head, pointer):
        path = self.return_work / 'finalize-receipt.json'
        if not os.path.lexists(path):
            return False
        J.sync_verified(B, path, B.canonical(self.return_result(plan, head, pointer)), T.DRIFT)
        return True

    def mark_return_finalized(self, plan, head, pointer):
        self.put(self.return_work / 'finalize-receipt.json', self.return_result(plan, head, pointer))

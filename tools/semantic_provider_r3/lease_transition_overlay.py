"""Include a sealed lease transition implementation only in D-114 closures."""
from tools.semantic_provider_operation.authorization import require

from .lease_renewal_overlay_v18 import _editor

PACKAGE = '_ouf_r3_lease_transition'
BUNDLE = 'tools/semantic_provider_r3/lease_transition_bundle.py'
MODULES = {
    'boot_dispatcher': 'tools/semantic_lease_kernel_migration/boot_dispatcher.py',
    'g3_contract': 'tools/semantic_lease_kernel_migration/g3_contract.py',
    'g3_journal': 'tools/semantic_lease_kernel_migration/g3_journal.py',
    'lease_kernel_g3': 'tools/semantic_provider_r3/lease_kernel_g3.py',
    'nft_batch_g3': 'tools/semantic_provider_operation/nft_batch_g3.py',
    'lease_supervisor_g3': 'tools/semantic_provider_operation/lease_supervisor_g3.py',
    'lease_transition_runtime': 'tools/semantic_provider_r3/lease_transition_runtime.py',
}
INPUTS = frozenset(MODULES.values())


def sealed_loader(sources):
    imports = ('tools.semantic_lease_kernel_migration', 'tools.semantic_provider_operation',
               'tools.semantic_provider_r3')
    modules = {}
    for name, path in MODULES.items():
        raw = sources[path]
        for namespace in imports:
            raw = raw.replace(('from ' + namespace).encode(), ('from ' + PACKAGE).encode())
        modules[name] = raw
    return f'''
def load_lease_transition():
    import sys
    import types
    name = {PACKAGE!r}
    package = types.ModuleType(name)
    package.__path__ = []
    sys.modules[name] = package
    for member, raw in {modules!r}.items():
        module = types.ModuleType(name + "." + member)
        module.__package__ = name
        module.__file__ = __file__ + ":" + member
        setattr(package, member, module)
        sys.modules[module.__name__] = module
        exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return package.lease_transition_runtime
'''.encode('ascii')


def before_main(out, path, source):
    edit, _ = _editor(out, path)
    main = '\nif __name__ == "__main__":'
    if main.encode() in out[path]:
        edit(main, source + main)
    else:
        # The sealed supervisor is invoked as an imported module.
        out[path] += source.encode()
    require(len(out[path]) <= 131072, 'R3_LEASE_TRANSITION_SOURCE_TOO_LARGE')


def supervisor_boot_quiescence(edit):
    edit('            require(row["state"] == "QUIESCED" and row["leaseAuthorized"] is False',
         '            require(row["state"] in ("QUIESCED", "BLOCKED") and row["leaseAuthorized"] is False')


def sources_for_transition(emitted, source_map, transition, is_g3, bundle_hash):
    from . import compose as C

    out = dict(emitted)
    generation = 3 if is_g3 else 2
    def loader(read):
        return f'''
def load_lease_transition(source_root):
    path = Path(source_root) / {BUNDLE!r}
    expected = {bundle_hash!r}
    raw = {read}
    namespace = {{"__file__": str(path)}}
    exec(compile(raw, str(path), "exec"), namespace)
    return namespace["load_lease_transition"]()
'''
    sup = source_map[C.SUPERVISOR]
    edit, _ = _editor(out, sup)
    edit('"dnsProfile", "nftBinding"}', '"dnsProfile", "nftBinding", "bootPointer"}')
    edit('("journalPath", "commonLockPath")', '("journalPath", "commonLockPath", "bootPointer")')
    edit('        if h["authorization"]["lease"] != expected:',
         ('        expected.update(generation=3, projection=authorization.LEASE_G3_PROJECTION, '
          'footprint=self.structure)\n' if is_g3 else '')
         + '        if h["authorization"]["lease"] != expected:')
    edit('        if self.fixed is not None and snapshot != self.fixed:',
         f'        self.transition.scope(self, h, {generation})\n'
         '        if self.fixed is not None and snapshot != self.fixed:')
    edit('    def factory(guards):', '    guards.transition = transition_runtime\n\n    def factory(guards):')
    edit('    cfg = configuration.value\n    verified = configuration.custody()',
         '    cfg = configuration.value\n    verified = configuration.custody()\n'
         '    transition_runtime = load_lease_transition(cfg["sourceRoot"])')
    if is_g3:
        kernel = out[C.KERNEL_V2]
        old = b"(2, 'ORIGINAL_TUPLE')):"
        require(kernel.count(old) == 1, 'R3_LEASE_TRANSITION_COMPILER_DRIFT')
        out[C.KERNEL_V2] = kernel.replace(old, b"(2, 'ORIGINAL_TUPLE'), (3, 'ORIGINAL_TUPLE')):")
        edit('    coordinator = coordination.Coordinator(owner_object, owner["binding"], timed_lock(hold_lock), journal.read, journal.write)\n'
             '    coordinator.hold_until = timed_lock(hold_until)',
             '    coordinator = transition_runtime.Coordinator(c, owner_object, timed_lock(hold_lock), timed_lock(hold_until))\n'
             '    backend.verify_ownership = coordinator.verify_ownership')
        edit('        adapter = loaded["continuous_supervisor"].RenewingLeaseAdapter(coordinator, loaded["dns"],',
             '        adapter_class = transition_runtime.adapter_type(loaded["continuous_supervisor"].RenewingLeaseAdapter,\n'
             '            guards, loaded["bounded_recovery"].Permanent, loaded["bounded_recovery"].fingerprint)\n'
             '        adapter = adapter_class(coordinator, loaded["dns"],')
        supervisor_boot_quiescence(edit)
        continuous, _ = _editor(out, source_map['tools/semantic_lease_recovery/continuous_supervisor.py'])
        window = "            wait = min(self.heartbeat, schedule['waitSeconds'])"
        continuous(window, "            wait = min(self.heartbeat, schedule['waitSeconds'],\n"
                   "                       max(0, self.c.next_tick - self.r.now()[1]))")
    before_main(out, sup, loader('read_file(path, expected)'))

    driver = source_map['tools/semantic_provider_admission_v2/driver_v7.py']
    edit, _ = _editor(out, driver)
    target = transition['stage']
    owner = target['owner']
    binding = {'bootPointer': transition['pointer'], 'commonLockPath': owner['commonLockFile'],
               'journalPath': owner['journalFile'],
               'ownerConfiguration': {'path': target['ownerPath'], 'sha256': target['ownerSha256']}}
    if is_g3:
        _, section = _editor(out, driver)
        section('def coordinator(value, deadline=None):', 'def components(value):', '''def coordinator(value, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + value["budgetSeconds"]
    hold = lambda: wait_common_lock(Path(value["lockFile"]), deadline)
    return load_lease_transition(value["sourceRoot"]).driver_coordinator(value, LEASE_SELECTION, hold, deadline)


''')
    else:
        edit('    return Coordinator(LeaseOwner(value["kernel"], value["dns"], lease), value["coordinationBinding"],\n'
             '                       lambda: wait_common_lock(Path(value["lockFile"]), deadline), journal.read, journal.write)',
             '    legacy = Coordinator(LeaseOwner(value["kernel"], value["dns"], lease), value["coordinationBinding"],\n'
             '                         lambda: wait_common_lock(Path(value["lockFile"]), deadline), journal.read, journal.write)\n'
             '    return load_lease_transition(value["sourceRoot"]).checked_legacy_driver(legacy, LEASE_SELECTION)')
    before_main(out, driver, '\nLEASE_SELECTION = ' + repr(binding) + '\n' +
                loader('broker.read_binding({"path": str(path), "sha256": expected})'))
    return out

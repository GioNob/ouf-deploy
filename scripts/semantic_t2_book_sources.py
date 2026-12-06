"""Extend the sealed D-115 controller variant for the Semantic-only books."""


def replace(raw, old, new):
    old, new = old.encode(), new.encode()
    if raw.count(old) != 1:
        raise ValueError(f'Semantic T2 controller anchor drift: {old!r}')
    return raw.replace(old, new)


def variant(sources):
    result = dict(sources)
    compose = 'tools/semantic_provider_r3/compose.py'
    issuer = 'scripts/issue-semantic-provider-operation-authorization.py'
    upgrade = 'tools/semantic_provider_r3/upgrade.py'
    edits = {
        compose: (
            ('from . import adapter_transition as D115',
             'from . import adapter_transition as D115, semantic_t2 as T2'),
            ("    if 'leaseTransitionPlan' in files:\n", "    if T2.INPUT in files:\n"
             "        return T2.manifest(files, sources, input_set)\n    if 'leaseTransitionPlan' in files:\n"),
            ('def compose(inputs, version=1, *, sequence=None, supersedes=None):',
             'def compose(inputs, version=1, *, sequence=None, supersedes=None, _semantic_t2_base=None):'),
            ('    require("settings" in files,', '    if T2.INPUT in files:\n'
             '        return T2.compose(compose, inputs, version, sequence, supersedes, document)\n'
             '    require("settings" in files,'),
            ('    adapter_mode = D115.describe(data[D115.INPUT], sequence, supersedes) if adapter_change else None',
             '    adapter_mode = None\n'
             '    if adapter_change:\n'
             '        adapter_mode = D115.describe(data[D115.INPUT],\n'
             '            40 if _semantic_t2_base else sequence,\n'
             "            _semantic_t2_base['supersedes'] if _semantic_t2_base else supersedes)"),
            ('    if adapter_change:\n        D115.check_roles',
             '    if adapter_change and _semantic_t2_base is None:\n        D115.check_roles'),
        ),
        issuer: (
            ('from tools.semantic_provider_r3 import adapter_transition as D115',
             'from tools.semantic_provider_r3 import adapter_transition as D115, semantic_t2 as T2'),
            ('    adapter_change = D115.INPUT in files',
             '    semantic_change = T2.INPUT in files\n    adapter_change = D115.INPUT in files and not semantic_change'),
            ('and not transitioning and not adapter_change:',
             'and not transitioning and not adapter_change and not semantic_change:'),
            ('    if C.QUOTA_INPUT in files and not transitioning:\n',
             '    if semantic_change:\n        plan[T2.INPUT] = T2.observe(composed, files[T2.INPUT], C.document)\n'
             '    if C.QUOTA_INPUT in files and not transitioning and not semantic_change:\n'),
            ("    if D115.INPUT in inputs['files']:\n",
             "    if T2.INPUT in inputs['files']:\n        require(previous is not None, T2.DRIFT)\n"
             "        T2.check_head(inputs['files'][T2.INPUT], C.document, previous['authorization'],\n"
             "                      number, previous['sha256'])\n"
             "    elif D115.INPUT in inputs['files']:\n"),
            ('        locks.enter_context(publication_lock(chain.parent, plan["previousHead"], reader.bound(binding), binding))',
             '        try:\n'
             '            locks.enter_context(publication_lock(chain.parent, plan["previousHead"], reader.bound(binding), binding))\n'
             '        except BlockingIOError:\n'
             '            if T2.INPUT in plan:\n'
             "                raise A.OperationDenied('R3_SEMANTIC_T2_COMMON_LOCK_BUSY') from None\n"
             '            raise'),
            ("        if 'adapterTransition' in plan:\n            fresh, *_ = observe(args, clock)",
             "        if 'adapterTransition' in plan or T2.INPUT in plan:\n            fresh, *_ = observe(args, clock)"),
        ),
        upgrade: (
            ('from tools.semantic_provider_r3 import adapter_transition as D115',
             'from tools.semantic_provider_r3 import adapter_transition as D115, semantic_t2 as T2'),
            ('    adapter_change = D115.INPUT in files',
             '    semantic_change = T2.INPUT in files\n    adapter_change = D115.INPUT in files and not semantic_change'),
            ('    if C.QUOTA_INPUT in files and not adapter_change:',
             '    if C.QUOTA_INPUT in files and not adapter_change and not semantic_change:'),
            ('    composed = C.compose({"files": files, "sources": sources}, version=version,',
             '    if semantic_change:\n        T2.check_head(files[T2.INPUT], C.document, previous, version, sha(previous_raw))\n'
             '    composed = C.compose({"files": files, "sources": sources}, version=version,'),
            ("    if C.QUOTA_INPUT in files:\n        state['windowSha256']",
             "    if semantic_change:\n        state[T2.INPUT] = T2.observe(composed, files[T2.INPUT], C.document)\n"
             "    if C.QUOTA_INPUT in files and not semantic_change:\n        state['windowSha256']"),
        ),
    }
    for path, changes in edits.items():
        for old, new in changes:
            result[path] = replace(result[path], old, new)
    return result

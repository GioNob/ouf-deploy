"""Extend the sealed D-115 controller variant for the Semantic-only books."""


def replace(raw, old, new):
    old, new = old.encode(), new.encode()
    if raw.count(old) != 1:
        raise ValueError(f'Semantic T2 controller anchor drift: {old!r}')
    return raw.replace(old, new)


def variant(sources, *, release=False, combined=False):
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
    if combined:
        # A combined release runs both guards, including the detached B1
        # verification and the operation locks on outgoing and incoming CIDs.
        for path, condition in ((issuer, ' and not transitioning and not adapter_change'),
                                (issuer, ' and not transitioning'), (upgrade, ' and not adapter_change'),
                                (upgrade, '')):
            guard = '    if C.QUOTA_INPUT in files' + condition
            result[path] = replace(result[path], guard + ' and not semantic_change:', guard + ':')
        # The CAS already verifies the publication under the guard. Publish
        # its receipt before the independent smoke test and second lock.
        checks = (
            '    require(sha(S.custody(args.wrapper, 0o755)[0]) == proposal["wrapperProposed"]["sha256"], "R3_WRAPPER_READBACK_DRIFT")\n'
            '    I.command(args.wrapper, proposal["wrapperProposed"]["sha256"], ["--version"], "R3_WRAPPER_SMOKE_FAILED")\n'
            '    with I.guard(args, proposal["lock"]) as fd:\n'
            '        verify_locked(fd, "AFTER_RENAME")\n')
        result[upgrade] = replace(result[upgrade], checks,
            "    if T2.INPUT not in proposal or 'quotaOperationLocks' not in proposal:\n"
            + ''.join('    ' + line for line in checks.splitlines(keepends=True)))
        # Issue owns admission. Its exclusive output directory is the
        # irreversible claim. A signed pair keeps the binding, never the clock.
        forward = "T2.selection(files[T2.INPUT], C.document)['direction'] == 'forward'"
        for path, condition in ((issuer, 'not semantic_change or ' + forward),
                                (upgrade, 'not semantic_change')):
            result[path] = replace(result[path],
                'Q.check_staged_window(args, files[C.QUOTA_INPUT])',
                'Q.check_staged_window(args, files[C.QUOTA_INPUT], enforce_window=' + condition + ')')
        for path, obj, count in ((issuer, 'plan', 3), (upgrade, 'proposal', 2)):
            guard = f"if 'windowSha256' in {obj}:".encode()
            if result[path].count(guard) != count:
                raise ValueError('T2 window guard drift')
            # Keep the last check before the issuer claim.
            before, sep, after = result[path].partition(b'    os.mkdir(out, 0o700)' if path == issuer else b'def apply(')
            if not sep or after.count(guard) != 2:
                raise ValueError('T2 claim anchor drift')
            result[path] = before + sep + after.replace(guard, guard[:-1] + f' and T2.INPUT not in {obj}:'.encode())
        # A partial publication is allowed only while recomposing an existing
        # claim. Full publication and systemd checks still precede the CAS.
        for old, new in (
            ('def observe(args, *, published=False, unit_switched=False, switched=False):',
             'def observe(args, *, published=False, unit_switched=False, switched=False, recovering=False, empty_output=False):'),
            ('root, S, absent=not published)', 'root, S, absent=not (published or recovering or empty_output))'),
            ('            if published:\n                I.no_epochs(root, [incoming])\n            else:\n'
             "                require(not os.path.lexists(added), 'R3_D107_REGISTRY_ALREADY_EXISTS')",
             '            if published:\n                I.no_epochs(root, [incoming])\n            elif not recovering:\n'
             "                require(not os.path.lexists(added), 'R3_D107_REGISTRY_ALREADY_EXISTS')"),
            ('and rows.get("NeedDaemonReload") == "no"',
             'and (rows.get("NeedDaemonReload") == "no" or\n'
             '                recovering and unit_switched and not switched and rows.get("NeedDaemonReload") == "yes")'),
            ('    if not published:\n        require(not os.path.lexists(new_root)',
             '    if recovering:\n        require(semantic_change and receipt is not None, T2.DRIFT)\n'
             '    elif not published:\n        require(not os.path.lexists(new_root)'),
            ('def finish_upgrade(args, proposal, composed, report):',
             'def finish_upgrade(args, proposal, composed, report, *, evidence=None, publish=None):'),
            ('proposal["wrapperProposed"]["text"].encode("ascii"), output, args.lock,',
             'proposal["wrapperProposed"]["text"].encode("ascii"), evidence or output, args.lock,'),
            ('    I.write_once(output / receipt, canonical(report), report)',
             '    if publish is not None:\n        publish(report)\n    else:\n'
             '        I.write_once(output / receipt, canonical(report), report)'),
        ):
            result[upgrade] = replace(result[upgrade], old, new)
        result[issuer] = replace(result[issuer],
            "    if C.QUOTA_INPUT in files and not transitioning:\n        plan['windowSha256']",
            "    if C.QUOTA_INPUT in files and not transitioning and (not semantic_change or mode == 'forward'):\n"
            "        plan['windowSha256']")
        result[upgrade] = replace(result[upgrade],
            "    W.check(args)\n    selected =",
            "    if T2.INPUT not in files:\n"
            "        W.check(args)\n    selected =")
        result[upgrade] = replace(result[upgrade],
            "        state['windowSha256'] = args.window_sha256",
            "        if not semantic_change or mode == 'forward':\n"
            "            state['windowSha256'] = args.window_sha256")
    if release:
        # Share the pinned D-115 upgrade checks with historical adoption. Keep
        # live Docker and registry checks in the upgrade controller.
        raw = result[upgrade]
        raw = replace(raw, 'def read_inputs(args):', 'def read_inputs(args, *, load_files=None):')
        raw = replace(raw, '    files = {k: reader.bound(v) for k, v in index["files"].items()}',
                      '    files = (load_files(reader, index["files"]) if load_files is not None else\n'
                      '             {k: reader.bound(v) for k, v in index["files"].items()})')
        start = b"        selected = head['authorization']['roles']\n"
        end = b'        adapter_frames(args, files, change, mode, previous)\n'
        if raw.count(start) != 1 or raw.count(end) != 1:
            raise ValueError('D-115 upgrade verification anchor drift')
        block = (start + raw.split(start, 1)[1].split(end, 1)[0]).decode('ascii')
        checks = replace(block.encode(), 'D115.verify_forward_acceptance(verifier, settings, files)',
                         'verify_acceptance(verifier, settings, files)').decode('ascii')
        helper = ('def verify_adapter_publication(head, previous, old_cfg, cfg, '
                  'mode, mandates, settings, files, reader, *,\n'
                  '                               verify_acceptance=D115.verify_forward_acceptance):\n'
                  + '\n'.join(line[4:] for line in checks.splitlines()) + '\n'
                  "        b1 = C.document(files['adapterB1'])\n"
                  "        prior = reader.bound(b1['previousAcceptance'])\n"
                  "        require(sha(prior) == previous['acceptanceSha256'], D115.DRIFT)\n"
                  "        prior_signature = reader.bound(b1['previousAcceptanceSignature'])\n"
                  "        verify_acceptance(verifier, settings, {\n"
                  "            'acceptance': prior, 'adapterAcceptanceSignature': prior_signature,\n"
                  "        })\n"
                  '    return incoming, outgoing, south\n\n\n')
        raw = replace(raw, block,
            '        incoming, outgoing, south = verify_adapter_publication(\n'
            '            head, previous, old_cfg, cfg, mode, mandates, settings, files, reader)\n')
        result[upgrade] = replace(raw, 'def adapter_frames(', helper + 'def adapter_frames(')
        result[issuer] = replace(result[issuer],
            '        write_once(output_fd, "result.json", canonical(result))',
            '        if T2.INPUT in plan and T2.SNAPSHOT + T2.RUNTIME in composed["inputHashes"]:\n'
            '            result["semanticPeer"] = {"cid": plan[T2.INPUT]["containerId"],\n'
            '                                      "inputsSha256": args.inputs_sha256}\n'
            '        write_once(output_fd, "result.json", canonical(result))')
    return result

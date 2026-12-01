"""Derive the D-107 observer from the sealed v2 observer closure."""

import ast
import hashlib

from tools.semantic_frame_compiler.build_frame_observer_v2 import literal
from tools.semantic_frame_compiler.quota_policy import D107_DIRECTORY_BINDS
from tools.semantic_provider_operation.authorization import require


def build(raw):
    tree = ast.parse(raw)
    sources = literal(tree, 'SOURCES')
    hashes = literal(tree, 'SOURCE_HASHES')
    digest = lambda value: hashlib.sha256(value).hexdigest()
    require(all(digest(source.encode()) == hashes[name] for name, source in sources.items())
            and digest(literal(tree, 'SCHEMA_BYTES')) == hashes['semantic_oci_shape_schema.json'],
            'D107_OBSERVER_SOURCE_DRIFT')
    review = 'review_semantic_oci_policy'
    mount = 'observe_semantic_mount_view'
    creation = 'observe_semantic_creation_frame'

    def edit(name, before, after):
        require(sources[name].count(before) == 1, 'D107_OBSERVER_SOURCE_DRIFT')
        sources[name] = sources[name].replace(before, after)

    edit(review, '    for target,item in declared.items():\n',
         f'    directories={D107_DIRECTORY_BINDS!r}\n'
         '''    for target,item in declared.items():
        writable=directories.get(target)==(item['source'],False) and item['readOnly'] is False
''')
    edit(review, "require(item['readOnly'] is True and target in seen",
         "require(item['readOnly'] is (not writable) and target in seen")
    edit(review, "and bool(set(actual.get('options') or [])&{'ro','rro'})\n"
                 "            and not set(actual.get('options') or [])&{'rw','shared','rshared','slave','rslave'}",
         "and bool(set(actual.get('options') or [])&{'ro','rro'}) is (not writable)\n"
         "            and not set(actual.get('options') or [])&({'shared','rshared','slave','rslave'}\n"
         "                |(set() if writable else {'rw'}))")
    edit(mount, '        seen=set();reports=[]\n', f'        directories={D107_DIRECTORY_BINDS!r}\n'
         '        seen=set();reports=[];directory_reports=[]\n')
    edit(mount, "            require(set(binding)=={'source','target','readOnly'} and binding['readOnly'] is True\n",
         "            directory=directories.get(binding['target'])==(binding['source'],binding['readOnly'])\n"
         "            require(set(binding)=={'source','target','readOnly'} and (directory or binding['readOnly'] is True)\n")
    edit(mount, "source_fd(binding['source'],budget);opened.append", "source_fd(binding['source'],budget,directory=directory);opened.append")
    edit(mount, "require('ro' in mounted['options'] and 'rw' not in mounted['options'] and not mounted['optional'],",
         "require(('ro' in mounted['options']) is binding['readOnly']\n"
         "                and ('rw' in mounted['options']) is (not binding['readOnly']) and not mounted['optional']\n"
         "                and (not directory or not any(target.startswith(binding['target']+'/') for target in by_target)),")
    edit(mount, "            reports.append({'slot':index,", "            reports_list=directory_reports if directory else reports\n"
         "            reports_list.append({'slot':index,")
    edit(mount, "'effectiveReadOnly':True})", "'effectiveReadOnly':binding['readOnly']})")
    edit(mount, "'fileBindCount':len(reports),", "'fileBindCount':len(reports),\n"
         "            **({'directoryBindings':directory_reports} if directory_reports else {}),")
    edit(creation, '    seen=set()\n', f'    directories={D107_DIRECTORY_BINDS!r}\n'
         "    selected=[item for item in values if item.get('kind')=='directory']\n"
         "    require(not selected or (len(selected)==2 and {item['target']:(item['source'],item['readOnly'])\n"
         "        for item in selected}==directories),'D107_DIRECTORY_BINDS_REQUIRED')\n    seen=set()\n")
    edit(creation, "        require(type(item) is dict and set(item)==FIELDS,'EXACT_SOURCE_FRAME_INPUTS_REQUIRED')",
         '''        directory=item in selected
        fields=(FIELDS-{'sha256','maxBytes'})|{'kind'} if directory else FIELDS
        require(type(item) is dict and set(item)==fields,'EXACT_SOURCE_FRAME_INPUTS_REQUIRED')''')
    edit(creation, "item['target'] not in seen and item['readOnly'] is True",
         "item['target'] not in seen and (directory or item['readOnly'] is True)")
    edit(creation, "        require(all(type(item[k])", '''        if directory:
            require((item['uid'],item['gid'],item['mode'])==(0,0,0o755)
                and type(item['readOnly']) is bool,'D107_DIRECTORY_BINDS_REQUIRED')
            continue
        require(all(type(item[k])''')
    edit(creation, '    budget.check();fd=os.open', '''    budget.check()
    if item.get('kind')=='directory':
        info=os.fstat(held)
        require(stat.S_ISDIR(info.st_mode) and mounts.attributes(info)==before
            ==mounts.attributes(Path(item['source']).lstat())
            and (info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))==(item['uid'],item['gid'],item['mode']),
            'SOURCE_FRAME_CUSTODY_DRIFT')
        return 0
    fd=os.open''')
    edit(creation, "mounts.source_fd(item['source'],budget)", "mounts.source_fd(item['source'],budget,directory=item.get('kind')=='directory')")
    edit(creation, "for index,(item,size) in enumerate(zip(sources,sizes))]", "for index,(item,size) in enumerate(zip(sources,sizes)) if 'sha256' in item]")

    for name, source in sources.items():
        compile(source, name, 'exec')
        hashes[name] = digest(source.encode())
    lines = raw.decode().splitlines(keepends=True)
    values = {'SOURCES': sources, 'SOURCE_HASHES': hashes}
    for node in reversed(tree.body):
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id in values:
            name = node.targets[0].id
            lines[node.lineno-1:node.end_lineno] = [name + '=' + repr(values[name]) + '\n']
    return ''.join(lines).encode()

"""Confronto offline fra lettori e prima installazione."""
import json
import os
import shutil
from pathlib import Path
import re
import unittest
from unittest.mock import patch

import test_a5_evidence as fixtures
from tools.cert_autorenew.table import compile_rows
from tools.site_profile import access, authorization, control, csv_config, d213, ontopia, foundation, first_features

REPO = Path(__file__).resolve().parents[1]
SOURCES = dict(onboarding=1273, ingestion=1256, udp=1271, semantic=1270, mcp=1269, gateway=1254)


def yaml_values(text):
    stack = []
    for line in text.splitlines():
        match = re.match(r'^(\s*)([\w.-]+):(?:\s+(.*))?$', line.rstrip())
        if not match:
            continue
        indent, field, value = match.groups()
        while stack and stack[-1][0] >= len(indent):
            stack.pop()
        stack.append((len(indent), field))
        if value and not value.startswith('#'):
            yield '.'.join(k for _, k in stack), value.split(' #')[0].strip(' "\'')


def placeholders(text):
    # Le alternative annidate sono una sola lettura.
    expr = re.compile(r'\$\{([\w.-]+)(?::([^{}]*))?\}')
    while match := expr.search(text):
        key, default = match.groups()
        keys = [key]
        start, end = match.span()
        while parent := re.search(r'\$\{([\w.-]+):$', text[:start]):
            if text[end:end+1] != '}':
                break
            keys.insert(0, parent[1])
            start, end = parent.start(), end+1
        yield keys, default
        text = text[end:]


def kebab(field):
    return re.sub(r'(?<!^)([A-Z])', r'-\1', field).lower()


def bound_fields(text):
    # I record annidati si legano al nome del campo, non al nome del tipo.
    clean = re.sub(r'@DefaultValue(?:\([^()]*\))?', 'DEFAULT', text)
    clean = re.sub(r'@[\w.]+\([^()]*\)', '', clean)
    records = dict(re.findall(r'\brecord\s+(\w+)\s*\(([^()]*)\)', clean))

    def fields(prefix, record, parents):
        args = records[record]
        while re.search(r'<[^<>]*>', args):
            args = re.sub(r'<[^<>]*>', '', args)
        for arg in args.split(','):
            if not arg.strip() or 'DEFAULT' in arg:
                continue
            kind, field = arg.split()[-2:]
            name = prefix+'.'+kebab(field)
            if kind in records and kind not in parents:
                yield from fields(name, kind, parents | {kind})
            else:
                yield name

    for match in re.finditer(r'@ConfigurationProperties\(\s*(?:(?:prefix|value)\s*=\s*)?"([\w.-]+)"\s*\)', text):
        body = text[match.end():]
        header = re.search(r'\b(record|class)\s+(\w+)', body)
        if header[1] == "class":
            for field in re.findall(r'void\s+set(\w+)\(', body):
                yield match[1]+'.'+kebab(field)
        else:
            yield from fields(match[1], header[2], {header[2]})


def spring(root, written, sdk=None):
    resource = root/'resources/application.yml'
    if resource.exists():
        yml = dict(yaml_values(resource.read_text('utf8')))
    else:
        props = (root/'resources/application.properties').read_text('utf8')
        yml = dict(line.split('=', 1) for line in props.splitlines() if '=' in line)

    def supplied(key):
        if key.upper().replace('.', '_').replace('-', '_') in written:
            return True
        if key in written or any(k.startswith((key+'.', key+'[')) for k in written):
            return True
        value = yml.get(key, '')
        if not value.startswith('$'):
            return bool(value.strip())
        return any(default or written.intersection(keys) for keys, default in placeholders(value))

    # Le voci YAML senza consumatore non sono letture. Il datasource è di Spring.
    missing = {k for k in yml if k.startswith('spring.datasource.') and not supplied(k)}
    files = list((root/'java').rglob('*.java'))
    if sdk:
        files.extend((sdk/'src/main/java').rglob('*.java'))
    for file in files:
        text = file.read_text('utf8')
        for keys, default in placeholders(text):
            if not default and not any(map(supplied, keys)):
                missing.add(keys[0])
        fields = set(bound_fields(text))
        constants = dict(re.findall(r'\b(\w+)\s*=\s*"(ouf\.[\w.-]+)"(?=\s*[,;])', text))
        for name in re.findall(r'getProperty\(\s*(\w+)\s*,\s*""', text):
            if name in constants:
                fields.add(constants[name])
        for name, leaf in re.findall(r'getProperty\((\w+)\s*\+\s*"([\w.-]+)"\s*,\s*""', text):
            if name in constants:
                fields.add(constants[name]+leaf)
        fields.update(re.findall(r'(?<!System\.)get(?:Required)?Property\(\s*"([\w.-]+)"\s*(?:\)|,\s*(?:[\w.]+\.class,\s*)?(?:""|null|[\w.]+\.class\s*\)))', text))
        # CodelistGateway compone i percorsi a partire dall'operazione.
        if gateway := re.search(r'var prefix="([\w.-]+)"\+switch\(name\)', text):
            operations = set(re.findall(r'call\("(\w+)"', text))
            suffixes = dict(re.findall(r'case "(\w+)" -> "([\w-]+)"', text[text.index(gateway[0]):]))
            names = {suffixes.get(op, op.lower()) for op in operations}
            names.update('probe-'+op.lower() for op in operations)
            names.update(re.findall(r'(?:->|\?)"(\w+)"', text[gateway.end():text.index('var address=', gateway.end())]))
            for name in names:
                fields.add(gateway[1]+name+'-token-file')
                fields.add(gateway[1]+name+('-index-url' if name == 'semantic' else '-url'))
        for body in re.findall(r'@ConditionalOnProperty\(([^)]*)\)', text):
            prefix = re.search(r'prefix\s*=\s*"([\w.-]+)"', body)
            names = re.search(r'(?:name|value)\s*=\s*(\{[^}]*\}|"[^"]+")', body)
            if names:
                fields.update((prefix[1].rstrip('.')+'.' if prefix else '')+k
                              for k in re.findall(r'"([\w.-]+)"', names[1]))
        missing.update(k for k in fields if not supplied(k))
    return missing


def go_keys(text):
    constants = dict(re.findall(r'\b(\w+)\s*=\s*"([A-Z][A-Z_0-9]+)"', text))
    names = set(re.findall(r'(?:os\.(?:Getenv|LookupEnv)|configuredWorkload|positive(?:Int|Duration)Env|setting)\(\s*"(\w+)"', text))
    for arg in re.findall(r'os\.(?:Getenv|LookupEnv)\(\s*([\w.]+)\)', text):
        # Parametri dei wrapper sopra. Le altre espressioni devono risolversi.
        if arg in constants or arg not in ('name', 'setting'):
            names.add(constants[arg.split('.')[-1]])
    return names


def generated(x, role):
    site, ctx = x.site, x.ctx
    binds = []
    env = d213.application(site, role, site['modules'][role], x.stage, binds, ctx)
    db = site['modules'][role]
    database = d213.database_environment(role, site['postgres']['container'], db)
    if role == 'mcp':
        migration = dict(database=dict(urlEnv='MCP_DATABASE_URL'))
    else:
        prefix = 'OUF_'+d213.MODULES[role][1]+'_DB_'
        migration = dict(flyway=dict(urlEnv=prefix+'URL', userEnv=prefix+'USER',
                                     passwordEnv=prefix+'PASSWORD', passwordFiles=role in d213.generation.FILE_MODULES))
    profile = dict(module=role, install=dict(binds=binds), journal=site['root']+'/journal',
                   generation=dict(role=db['role'], environment=database), migration=migration)
    env.update(d213.generation.project_environment(profile, 'offline'))
    if role == 'mcp':
        return env
    props = dict(line.split('=', 1) for line in (x.stage/(role+'.properties')).read_text().splitlines())
    if role == 'semantic':
        pin = dict(method="GET", path="/api/internal/v2/onboarding/row-model/pin", to="O", **{"from":"S"})
        ctx = dict(ctx, exchange=dict(ctx["exchange"], PIN_CSV=pin))
        props.update(ontopia.properties(site, ctx, x.stage, dict(namespaces=['urn:test'], search=dict(kind='CLASS', intent='test', iri='urn:test'))))
    for bind in binds:
        path = Path(bind['target'])
        if 'configtree:'+path.parent.as_posix()+'/' in props.get('spring.config.import', ''):
            props[path.name] = True
    props.update(csv_config.flatten(json.loads(env['SPRING_APPLICATION_JSON'])))
    return props | env


class Settings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.x = fixtures.Readers()
        cls.x.setUp()
        cls.addClassCleanup(cls.x.doCleanups)
        site, ctx = cls.x.site, cls.x.ctx
        ctx['bootstrap'] = authorization.bootstrap_properties(ctx['urls']['issuer'], site['tenant'], cls.x.plan['roles'])
        ctx['tlsRows'] = compile_rows(site, ctx, access.inventory(site),
                                      dict(certFile=site["root"]+"/postgres-tls/server.crt"))
        cls.config = {role:generated(cls.x, role) for role in cls.x.site['modules']}

    def test_readers(self):
        self.assertEqual(list(placeholders(r"${a:${b:}} ${c:${d:PT8H}}")),
                         [(['a','b'], ''), (['c','d'], 'PT8H')])
        self.assertEqual(go_keys('const Flag = "OUF_NEW"\nos.Getenv(Flag)\nos.LookupEnv("OTHER")'),
                         {'OUF_NEW', 'OTHER'})
        self.assertEqual(set(bound_fields('@ConfigurationProperties(prefix="ouf.test") record C(N data) {} '
                                          'record N(String newKey) {}')), {'ouf.test.data.new-key'})

    def test_missing_and_removed(self):
        root = self.x.tmp/'synthetic'
        (root/'resources').mkdir(parents=True)
        (root/'java').mkdir()
        (root/'resources/application.yml').write_text('ouf:\n  sample: ${SAMPLE_ENV:}\n', encoding='utf8')
        reader = root/'java/Reader.java'
        reader.write_text('@Value("${ouf.sample:}") String sample;', encoding='utf8')
        self.assertEqual(spring(root, {'SAMPLE_ENV'}), set())
        self.assertEqual(spring(root, {'ouf.sample-other'}), {'ouf.sample'})
        reader.write_text('', encoding='utf8')
        self.assertEqual(spring(root, set()), set())

    def test_acquisition_peer(self):
        actual = self.config['onboarding']
        self.assertEqual(actual.get('ouf.onboarding.row-control.periodic-gateway-sha256'),
                         'sha256:'+self.x.site['access']['pins']['gateway'])

    def test_revocation_peer(self):
        self.assertEqual(self.config['onboarding'].get('ouf.authorization.row-control.revocation-gateway-sha256'),
                         'sha256:'+self.x.site['access']['pins']['gateway'])

    def test_live(self):
        stage = self.x.tmp/'live'
        stage.mkdir()
        shutil.copyfile(self.x.stage/'rotte.json', stage/'rotte.json')
        with patch.dict(self.x.site, liveCatalog='fixture'):
            for role, name in first_features.DISCOVERY_ENV.items():
                env = d213.application(self.x.site, role, self.x.site['modules'][role], stage, [], self.x.ctx)
                self.assertEqual(env.get(name), 'true')
                if role == 'mcp':
                    self.assertEqual(env[first_features.MEANING_ENV], 'true')
                if role == 'onboarding':
                    self.assertEqual(env[first_features.PROOF_ENV], self.x.ctx['urls']['private']+first_features.PROOF_PATH)

    def test_owner(self):
        for role in ('onboarding','ingestion'):
            with self.subTest(role=role):
                self.assertEqual(self.config[role].get('ouf.protected-log.tenant-id'), self.x.site['tenant'])
        self.assertEqual(self.config['semantic'].get('ouf.authorization.ths.public-origin'), self.x.ctx['urls']['public'])

    def test_source_time_zone(self):
        self.assertEqual(self.config['onboarding'].get('ouf.onboarding.source-time-zone'), 'Europe/Rome')
        self.assertEqual(csv_config.source_zone(dict(sourceTimeZone='Atlantic/Azores')), 'Atlantic/Azores')
        for wrong in ('', '../etc', 3, None):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                csv_config.source_zone(dict(sourceTimeZone=wrong))

    def read_register(self):
        rows = REPO/'docs/OUF_IMPOSTAZIONI_1356.md'
        self.exceptions = {role:set() for role in SOURCES}
        table = rows.read_text('utf8').split('## Registro dei vuoti\n')[1].split('\n## ')[0]
        for line in table.split('|---|---|---|---|---|')[1].splitlines():
            if not line.strip():
                continue
            roles, keys, status, reason, effect = [v.strip() for v in line.strip('|').split('|')]
            self.assertIn(status, ('MANCA', 'FACOLTATIVA', 'SPENTA'))
            self.assertRegex(reason, r'.+\.(java|go|lua|py):\d+')
            self.assertTrue(keys and effect)
            for key in keys.split():
                self.assertRegex(key, r'^`[\w.-]+`$')
                for role in roles.split():
                    self.assertNotIn(key[1:-1], self.exceptions[role])
                    self.exceptions[role].add(key[1:-1])

    def gateway_environment(self, root):
        entry = (root/'deploy/authority/entrypoint.py').read_text('utf8')
        lua = '\n'.join(f.read_text('utf8') for f in (root/'tools/lua').glob('*.lua'))
        keys = set(re.findall(r"""os\.(?:getenv|environ.get)\(\s*['"](\w+)['"]""", entry+lua))
        routes = json.loads((self.x.stage/'gateway.json').read_text('utf8'))['resources']
        for route in routes:
            for label, name in route['body'].get('labels', {}).items():
                if label.endswith('-key-env') and label in lua:
                    keys.add(name)

        # Solo i nomi restituiti dal generatore. Nessun accesso a chiavi o file reali.
        access_profile = self.x.site['access']
        stage = self.x.stage
        with patch.object(foundation, 'key'), patch.object(foundation, 'put'), \
                patch.object(Path, 'read_text', return_value='fixture'):
            written = foundation.gateway_env(stage, access_profile['storage'], stage, stage,
                                             stage/'environment', access_profile['control']['sources'])
        with patch.object(foundation, 'load', return_value=dict(uid=1, root='/test')):
            args = foundation.m8_args(self.x.site, 'test', stage)
        args += foundation.oidc_args(stage)
        return keys - set(written) - {arg.split('=')[0] for arg in args if '=' in arg}

    def test_sources(self):
        self.read_register()
        for role, number in SOURCES.items():
            with self.subTest(role=role):
                root = Path(os.getenv('OUF_'+role.upper()+'_SOURCE', REPO.parent/f'wt-{number}'))
                if not root.is_dir():
                    self.skipTest(str(root))
                sdk = (root if role == 'onboarding' else root/'vendor')/'authorization-sdk'
                if role == 'gateway':
                    missing = self.gateway_environment(root)
                    props = {arg[2:].split('=', 1)[0] for arg in control.args(self.x.site)
                             if arg.startswith('--') and '=' in arg and not arg.endswith('=')}
                    missing.update(spring(root/'operational-owner/src/main', props, sdk))
                    self.assertSetEqual(missing, self.exceptions[role])
                    continue
                written = {k for k, v in self.config[role].items() if str(v).strip()}
                if role == 'mcp':
                    missing = go_keys('\n'.join(f.read_text('utf8') for f in root.rglob('*.go')
                                              if 'vendor' not in f.parts and not f.name.endswith('_test.go'))) - written
                else:
                    missing = spring(root/'src/main', written, sdk)
                self.assertSetEqual(missing, self.exceptions[role])

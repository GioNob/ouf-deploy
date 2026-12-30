from pathlib import Path
import fnmatch
import re
import unittest

# La vecchia prova APISIX dipende dal contratto precedente delle rotte.
# Il banco nativo attuale esegue test_gateway_phase5_native con il contratto aggiornato.
STORICHE = {
    "tests/test_chatbot_cohort_gateway_phase5_native.py": "Sostituita da test_gateway_phase5_native.py",
}

# Qualificatori che avviano unittest al loro interno.
QUALIFICATORI = (
    "observe-seaweedfs-yaml33.py", "package-storage-g0.py",
    "qualify-storage-offline-plan-20261102.py", "run-storage-g0-db-qualification.py",
)


def commands(workflow):
    # Una matrice vale solo se lo stesso lavoro ne esegue le suite.
    for job in re.split(r"(?m)^  [\w-]+: *$", workflow):
        yield from job_commands(job)


def job_commands(workflow):
    for match in re.finditer(r"(?m)^( *)(?:- )?run: *(.*)$", workflow):
        prefix, run = match.groups()
        if run.startswith(("|", ">")):
            block = re.match(r"(?:\n(?: {"+str(len(prefix)+1)+r",}[^\n]*| *))+", workflow[match.end():])
            if block:
                run = block.group()
                if match[2].startswith(">"):
                    run = " ".join(run.splitlines())
        run = run.replace("\\\n", " ")
        run = "\n".join(line.partition("#")[0] for line in run.splitlines())
        if "matrix.suites" in workflow and "in $SUITES;" in run and re.search(
                r'unittest -v "\$(suite|1)"', run):
            matrix = workflow.partition("suites:")[2].partition("steps:")[0]
            yield from re.findall(r"(?m)^ +test_\w+$", matrix)
        # prova-generale passa dal banco Docker con le cinque directory SQL.
        if 'bash "$STEP" distinta' in run and "STEP: tests/integration/prova_step.sh" in workflow:
            if ("tests/integration/prova_generale.py" in Path("tests/integration/prova_step.sh").read_text(encoding="utf-8")
                    and "schema_proof(root, cfg)" in Path("tests/integration/prova_generale.py").read_text(encoding="utf-8")
                    and 'run(sys.executable, "-B", HERE/"test_postgres_generation.py"' in
                    Path("scripts/a5/artifacts.py").read_text(encoding="utf-8")):
                yield "integration/test_postgres_generation.py"
        if "xargs" in run and "unittest discover" in run:
            yield from re.findall(r"printf .*? (.*?)\|", run)
        if "loadTestsFromTestCase" in run:
            yield from re.findall(r"import (test_\w+) as m", run)
        for source, dest in re.findall(r"install -m 0600 tests/(test_\w+).py .*?/(test_\w+).py", run):
            if re.search(r"python3 .*?/" + dest + r"\.py", run):
                yield source
        for source, dest in re.findall(r"\('(test_\w+).py','(test_\w+).py'\)", run):
            if re.search(r"python3 .*?/" + dest + r"\.py", run):
                yield source
        for script in QUALIFICATORI:
            if "scripts/" + script in run:
                for line in (Path("scripts") / script).read_text(encoding="utf-8").splitlines():
                    if "unittest" in line or "for test, expected" in line:
                        yield line
        for loop in re.finditer(r'for (\w+) in (.*?); do(.*?)done', run, re.S):
            var, values, body = loop.groups()
            if "unittest" in body and "$"+var in body:
                yield values
        for line in run.splitlines():
            line = line.partition("#")[0]
            if re.search(r"\b(?:unittest|pytest)\b|python\S* .*test_", line):
                if "PYTHONPATH: tests/integration:" in workflow and " -m unittest test_" in line:
                    line = re.sub(r"\btest_\w+", lambda m: "integration/" + m[0]
                                  if Path("tests/integration", m[0]+".py").exists() else m[0], line)
                yield line


def targets(line):
    # Un glob applicato dalle suite interne a tools/ non copre tests/.
    start = re.search(r"""\bdiscover\b.*? -s ("[^"]+"|'[^']+'|\S+)""", line)
    if start:
        directory = start[1].strip("'\"").rstrip("/")
        if "tools" in directory.split("/") or not re.search(r"(?:^|/)tests(?:/integration)?$", directory):
            return
    for match in re.finditer(r"\b(integration/)?(test_[\w*]+)", line):
        pattern = match[2]
        if pattern == "test_*" and not start:
            continue
        if not pattern.endswith("*py"):
            pattern += ".py"
        integration = match[1] or (start and directory.endswith("/integration"))
        yield ("tests/integration/" if integration else "tests/") + pattern


class ProveInCI(unittest.TestCase):
    def test_copertura(self):
        files = {p.as_posix() for root in ("tests", "tests/integration")
                 for p in Path(root).glob("test_*.py")}
        covered = set()
        for path in Path(".github/workflows").glob("*.y*ml"):
            for command in commands(path.read_text(encoding="utf-8")):
                for pattern in targets(command):
                    covered.update(fnmatch.filter(files, pattern))
        self.assertFalse(set(STORICHE) - (files - covered), "Eccezione storica superata")
        missing = sorted(files - covered - STORICHE.keys())
        self.assertFalse(missing, "Prove senza esecuzione in CI\n" + "\n".join(missing))

    def test_un_filtro_di_percorso_non_esegue_una_prova(self):
        workflow = """on:
  pull_request:
    paths: ['tests/test_solo_filtro.py']
jobs:
  prova:
    steps:
      - run: |
          # python3 -m unittest test_commento
          python3 -m unittest discover -s /root/repo/tools/esempio/tests -p 'test_*.py'
          python3 -m unittest discover -s tools/esempio -p 'test_esterno*.py'
          python3 -m unittest discover -s tests -p 'test_attivo*.py'
"""
        self.assertEqual([p for cmd in commands(workflow) for p in targets(cmd)],
                         ["tests/test_attivo*.py"])

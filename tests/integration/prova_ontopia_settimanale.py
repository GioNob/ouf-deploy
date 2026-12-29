"""Prova isolata A -> B -> A -> B, senza porte pubblicate. Richiede immagini locali."""
import argparse
import contextlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import unittest
from unittest.mock import Mock, patch

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from tools.site_profile import d213, ontopia
from tools.site_profile.ontopia_refresh import selector_bytes
from tools.site_profile.ontopia_restart import TRANSITION

ROOT = PurePosixPath("/proof")
PACKAGE = "it.comune.trieste.ouf.semantic"
CP = "BOOT-INF/classes:BOOT-INF/lib/*:."
TENANT = "prova"
# The JAR owns Flyway, the Spring binding, discovery, publication, ACK state
# and both index formats. Drive the package-private workers synchronously as in
# OntopiaReleaseRuntimeTest. The only test recipient is the Onboarding port.
DRIVER = r"""
package it.comune.trieste.ouf.semantic.application;
import it.comune.trieste.ouf.semantic.SemanticRegistryApplication;
import it.comune.trieste.ouf.semantic.adapters.discovery.*;
import it.comune.trieste.ouf.semantic.ports.RowModelGateway;
import java.nio.file.*;
import java.time.Clock;
import java.util.List;
import org.springframework.boot.SpringApplication;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

public class WeeklyProbe {
  public static void main(String[] args) throws Exception {
    try (var ctx = SpringApplication.run(SemanticRegistryApplication.class)) {
      var storage = ctx.getBean(StartupDatabase.class);
      for (int i=0; i<120 && !storage.started(); i++) Thread.sleep(500);
      if (!storage.started()) throw new IllegalStateException("migrations");
      var service = ctx.getBean(DiscoveryService.class);
      var mirror = ctx.getBean(OntopiaMirrorProvider.class);
      var config = ctx.getBean(OntopiaMirrorProperties.class);
      if (!args[0].equals(config.manifestSha256()) || !args[1].equals(service.configurationDigest())
          || !mirror.containsIri(args[2])) throw new IllegalStateException("mirror");
      var db = ctx.getBean(JdbcTemplate.class);
      var tx = ctx.getBean(TransactionTemplate.class);
      var clock = Clock.systemUTC();
      var tenant = "prova";
      var outbox = new RowModelOutbox(db, tx, tenant, "e".repeat(64), clock, true);
      var pub = new OntopiaPublication(db, service, config, "D-180", true);
      var env = ctx.getEnvironment();
      var catalog = new RowModelCatalog(
          Path.of(env.getRequiredProperty("ouf.semantic.row-model.remote.release-file")),
          Path.of(env.getRequiredProperty("ouf.semantic.row-model.remote.catalog-file")),
          config, outbox, mirror, new RowModelCatalogAttempts(db,tx,tenant,clock),
          new LiveCatalog(db, tenant, pub));
      var status = ctx.getBean(OntopiaPublicationStatus.class);
      var worker = new CodelistV2Worker(db, tx, tenant,
          new RowModelNegotiation(true,List.of(),false,true,List.of(),false,true));
      var recipient = new RowModelGateway() {
        public void catalogChanged(byte[] body) {
          var notice = RowModelJson.read(body);
          if (!notice.hasNonNull("eventId") || !notice.hasNonNull("catalog")
              || !notice.hasNonNull("generation")) throw new AssertionError();
        }
        public byte[] csvEvidence(byte[] body) { throw new AssertionError(); }
        public byte[] attest(byte[] body) { throw new AssertionError(); }
      };
      for (int i=0; i<120; i++) {
        var release = catalog.poll();
        outbox.deliver(recipient, release.revision());
        var report = status.read();
        if ("PUBLISHED".equals(report.get("status")) && outbox.pending()==0
            && args[0].equals(report.get("manifestSha256")) && args[3].equals(report.get("commit"))
            && release.revision().equals(catalog.snapshot().revision())) {
          worker.advance(catalog.admittedForIndex());
          System.out.println("PROBE=PUBLISHED");
          return;
        }
        Thread.sleep(500);
      }
      throw new IllegalStateException("timeout");
    }
  }
}
"""


def docker(*args, data=None, timeout=180, env=None):
    command = ["docker", *map(str, args)]
    result = subprocess.run(command, input=data, capture_output=True, timeout=timeout, env=env)
    if result.returncode:
        # Never forward application logs, JDBC errors or the environment.
        raise RuntimeError("operazione Docker non riuscita nella fase corrente")
    return result.stdout.decode().strip()


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def sources(label):
    ttl = f"""@prefix x: <{ontopia.ONTO}Prova/> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix dct: <http://purl.org/dc/terms/> .
x: a owl:Ontology ; dct:publisher <https://example.invalid/ente> .
x:Strumento a owl:Class ; rdfs:label "Strumento"@it ; rdfs:isDefinedBy x: ;
 rdfs:comment "Strumento per la prova {label}."@it .
"""
    cv = f"""@prefix v: <{ontopia.CV}prova/> .
@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
v:elenco a skos:ConceptScheme ; skos:prefLabel "Elenco"@it ; skos:hasTopConcept v:uno .
v:uno a skos:Concept ; skos:notation "1" ; skos:prefLabel "Uno {label}"@it ;
 skos:inScheme v:elenco ; skos:topConceptOf v:elenco .
"""
    files = {"Ontologie/Prova/latest/prova.ttl": ttl, "VocabolariControllati/prova/latest/prova.ttl": cv,
             "LICENSE.md": "Prova locale\n"}
    # Only the disposable container sees this Git history. No host repository or remote.
    stream = b"commit refs/heads/prova\ncommitter Prova <x@example.invalid> 1700000000 +0000\ndata 5\nprova\n"
    for name, value in files.items():
        raw = value.encode()
        stream += f"M 100644 inline {name}\ndata {len(raw)}\n".encode()+raw+b"\n"
    return stream+b"\ndone\n"


SETUP = """
set -eu
jar xf /semantic.jar
javac -proc:none -parameters -cp 'BOOT-INF/classes:BOOT-INF/lib/*:.' -d driver WeeklyProbe.java
javac -proc:none -parameters -cp 'BOOT-INF/classes:BOOT-INF/lib/*:.' -d calc DiscoveryDigest.java
"""
BUILD = """
set -eu
git init -q -b prova source
git -C source fast-import --quiet
git -C source restore --source=HEAD --worktree -- .
java -Xmx1024m -XX:+UseSerialGC -XX:ActiveProcessorCount=2 -Dloader.main=it.comune.trieste.ouf.semantic.adapters.discovery.OntopiaSnapshotBuilder \
 -cp /semantic.jar org.springframework.boot.loader.launch.PropertiesLauncher source mirror
cp source/LICENSE.md mirror/LICENSE
"""


def prove(args, root, stack):
    db = "ouf-weekly-"+uuid.uuid4().hex
    # Fresh credentials exist only for this isolated container pair.
    value = os.urandom(32).hex()
    env = dict(os.environ, POSTGRES_PASSWORD=value, OUF_SEM_DB_PASSWORD=value)
    print("Preparazione PostgreSQL e classi del JAR", flush=True)
    cid = docker("run", "--pull=never", "-d", "--network=none", "--name", db,
                 "-e", "POSTGRES_PASSWORD", "-e", "POSTGRES_DB=prova", args.postgres, env=env)
    check(re.fullmatch("[a-f0-9]{64}", cid), "Identità PostgreSQL mancante")
    stack.callback(docker, "rm", "-fv", cid)
    docker("exec", cid, "sh", "-ec",
           "until pg_isready -q -h localhost -U postgres -d prova; do sleep 1; done", timeout=60)

    def sql(statement, *bindings):
        flags = [part for arg in bindings for part in ("-v", arg)]
        return docker("exec", "-i", cid, "psql", "-XwqAt", "-U", "postgres", "-d", "prova",
                      "-v", "ON_ERROR_STOP=1", *flags, data=statement.encode())

    def java(*command, data=None, database=False, cwd=ROOT, writable=False):
        net = "container:"+cid if database else "none"
        variables = ["-e", "OUF_SEM_DB_PASSWORD"] if database else []
        mount = str(root)+":"+str(ROOT)+(":rw" if writable else ":ro")
        return docker("run", "--rm", "-i", "--pull=never", "--network", net,
                      "--user", f"{os.getuid()}:{os.getgid()}", "-w", cwd,
                      "-v", mount, "-v", str(args.jar)+":/semantic.jar:ro",
                      *variables, "--entrypoint", command[0], args.java, *command[1:], data=data, env=env)

    (root/"WeeklyProbe.java").write_text(DRIVER, encoding="utf-8")
    shutil.copyfile(REPO/"tools/semantic_discovery_digest/DiscoveryDigest.java", root/"DiscoveryDigest.java")
    java("sh", "-ec", SETUP, writable=True)
    mirrors = []
    for label in ("A", "B"):
        print("Costruzione", label, flush=True)
        (root/label).mkdir()
        output = java("sh", "-ec", BUILD, cwd=ROOT/label, data=sources(label), writable=True)
        inv = ontopia.inventory(root/label/"mirror")
        pin = inv["manifestSha256"]
        check("manifestSha256="+pin in output.splitlines(), "Impronta del costruttore discordante")
        (root/label/"mirror").rename(root/pin)
        mirrors.append(inv)
    check(mirrors[0]["commit"] != mirrors[1]["commit"], "Commit coincidenti")
    initial = mirrors[0]["manifestSha256"]
    catalog, base = ontopia.base(TENANT, initial)
    (root/"catalog.json").write_text(json.dumps(catalog), encoding="ascii")
    (root/"pins-1.json").write_text(json.dumps(base), encoding="ascii")
    (root/"application.properties").write_bytes(d213.properties_bytes({
        "server.port": 0, "spring.config.import": "optional:file:/proof/current.properties",
        "spring.datasource.url": "jdbc:postgresql://localhost/prova",
        "spring.datasource.username": "postgres",
        "ouf.semantic.discovery-worker.enabled": "false",
        "ouf.semantic.providers.source-policy": "MIRROR_ONLY",
        "ouf.semantic.providers.ontopia-mirror.enabled": "true",
        "ouf.semantic.providers.ontopia-mirror.snapshot-directory": str(ROOT/initial),
        "ouf.semantic.providers.ontopia-mirror.manifest-sha256": initial,
        "ouf.semantic.ontopia-publication.enabled": "true",
        "ouf.semantic.ontopia-publication.policy-ref": "D-180",
        "ouf.semantic.column-meaning-enabled": "true",
        "ouf.semantic.row-model.live-catalog": "true",
        "ouf.semantic.row-model.remote.tenant": TENANT,
        "ouf.semantic.row-model.remote.release-file": "/proof/pins-1.json",
        "ouf.semantic.row-model.remote.catalog-file": "/proof/catalog.json",
        "ouf.semantic.row-model.codelist-v2-enabled": "true",
        "ouf.semantic.row-model.codelist-v3-enabled": "true",
    }))
    term = ontopia.ONTO+"Prova/Strumento"
    previous = history = None
    for g, mirror in enumerate(mirrors * 2):
        label = "ABAB"[g]
        print("Avvio", label, "generazione", g, flush=True)
        pin = mirror["manifestSha256"]
        if g:
            file = f"pins-{g+1}.json"
            (root/file).write_text(json.dumps(dict(base, epoch=g+1, mirrorManifestSha256=pin)), encoding="ascii")
            tmp = root/"pending.properties"
            tmp.write_bytes(selector_bytes(ROOT/pin, ROOT/file))
        extra = ["-Dspring.config.additional-location=file:/proof/pending.properties"] if g else []
        output = java("java", *ontopia.JVM, *extra, "-cp", "calc:"+CP, PACKAGE+".adapters.discovery.DiscoveryDigest")
        digest, = re.findall(r"^D144=([0-9a-f]{64})$", output, re.M)
        if g:
            check(previous != digest, "Frame invariato")
            for attempt in range(2):
                result = sql("begin;\n"+TRANSITION+"\ncommit;", "g="+str(g-1), "old="+previous,
                             "target="+digest, "decision="+digest)
                check(result.splitlines() == (["t"] if attempt else ["1", "1", "1", "t"]),
                      "Transizione D-141 o ripresa non confermata")
            tmp.replace(root/"current.properties")
        output = java("java", "-Xmx2g", "-cp", "driver:"+CP, PACKAGE+".application.WeeklyProbe",
                      pin, digest, term, mirror["commit"], database=True)
        previous = digest
        if history:
            check(sql(HISTORY, "first="+initial, "term="+term) == history, "Revisione storica cambiata")
        check("PROBE=PUBLISHED" in output.splitlines(), "Pubblicazione assente")
        check(sql(PROOF, "pin="+pin, "commit="+mirror["commit"], "g="+str(g),
                  "frame="+digest, "term="+term, "scheme="+ontopia.CV+"prova/elenco") == "t",
              "Frame, pubblicazione, ACK o indici non confermati")
        if not g:
            history = sql(HISTORY, "first="+initial, "term="+term)
            check(history, "Revisione iniziale mancante")
        print("Confermati frame, D-180, ACK locale e indici v2/v3", flush=True)


HISTORY = """
select v.revision_id, v.content_hash, v.definition_json->'adoptionProvenance'
from ouf_sem.ontopia_release r join ouf_sem.semantic_publication_member m using(publication_set_id)
join ouf_sem.artifact_revision v using(revision_id)
where r.manifest_sha256=:'first' and r.frame_generation=0 and m.semantic_id=:'term'
and v.definition_json ? 'adoptionProvenance';
"""
PROOF = """
with head as (select publication_set_id from ouf_sem.semantic_publication_set
 where status='PUBLISHED' order by publication_no desc limit 1),
live as (select * from ouf_sem.row_model_live_catalog where tenant_id='prova' order by epoch desc limit 1)
select count(distinct s.format_version)=2 from head
join ouf_sem.ontopia_release r using(publication_set_id)
join live l using(publication_set_id)
join ouf_sem.row_model_catalog_outbox o using(tenant_id,epoch,publication_set_id)
join ouf_sem.codelist_v2_run b using(tenant_id,publication_set_id)
join ouf_sem.codelist_v2_scheme s on s.run_id=b.id
cross join ouf_sem.discovery_frame f
where r.manifest_sha256=:'pin' and r.source_commit=:'commit' and r.frame_generation=:'g'
 and r.admission_rules='D-187/v1' and f.configuration_digest=:'frame' and f.generation=:'g'
 and f.state='ACTIVE' and not f.urgent and l.mirror_hash=r.manifest_sha256 and l.base_epoch=f.generation+1
 and o.state='ACKED' and b.is_current and b.state='DONE' and b.includes_v3 and b.serving
 and b.generation='sha256:'||o.generation and s.state='READY' and s.scheme=:'scheme'
 and s.format_version in (2,3) and exists(select from ouf_sem.codelist_v2_page where scheme_id=s.id)
 and exists(select from ouf_sem.semantic_publication_member m
 where m.publication_set_id=r.publication_set_id and m.semantic_id=:'term');
"""


class PowerCuts(unittest.TestCase):
    """Cold D-229 start with real files and controller, simulated SQL and processes."""

    def test_every_boundary(self):
        for point in ("download", "build", "deposit", "prepared"):
            with self.subTest(cut=point):
                self.cycle("PREPARED", point)
        for direction in ("SWITCH", "RETURN"):
            for cut in ("intent", "pins", "before", "commit", "selector", "stop", "start", "published",
                        "ack", "receipt"):
                with self.subTest(direction=direction, cut=cut):
                    self.cycle(direction, cut)

    def test_boot_falls_back_and_enables_guardian(self):
        self.cycle("SWITCH", "commit", fail=True)

    def test_database_wait_defers_then_resumes_same_boot(self):
        self.cycle("SWITCH", "commit", busy=True)

    def cycle(self, direction, cut, fail=False, busy=False):
        from test_first_recovery import Recovery
        from test_ontopia_refresh import Weekly, PowerLoss
        from tools.platform_restart import recovery, mirror
        from tools.site_profile import ontopia_refresh as refresh, renewal_state

        with contextlib.ExitStack() as stack:
            job = Weekly()
            host = Recovery()
            for fixture in (job, host):
                stack.callback(fixture.doCleanups)
                fixture.setUp()
            pg, name, last = host.names
            root, cfg = job.root, host.cfg
            cfg["generation"]["roles"] = dict(semantic=name, postgres=pg)
            live = root/"servizi/live"
            live.mkdir(parents=True)
            raw = ("spring.config.import=optional:file:"+str(root/"ontopia-updates/current.properties")+"\n").encode()
            (live/"semantic.properties").write_bytes(raw)
            batch = job.batch
            batch["ontopia"]["propertiesSha256"] = d213.sha(raw)
            batch.update(modules={"semantic":dict(container=name, journal="journal")},
                         instanceReceipt=dict(postgresCid=host.engine.rows[pg]["cid"], dockerSocket=cfg["dockerSocket"]))
            job.job = refresh.Update(root, batch)
            job.job.save(dict(job.state(), binding=job.job.binding))
            (live/"d213.json").write_text(json.dumps(batch))
            cfg["recovery"]["ontopia"] = dict(root=str(root), batchSha256=refresh.contract.digest(batch))
            host.engine.command = Mock(side_effect=recovery.Held("DOCKER_TIMEOUT"))
            frame = ["0"*64, 0]
            current = job.job.path.parent/"current.properties"
            hit = False

            def checkpoint(stage):
                nonlocal hit
                if not hit and stage == cut and job.state()["reason"] == direction:
                    hit = True
                    raise PowerLoss

            def activate(batch, old, target, g):
                if frame == [old, g]:
                    frame[:] = [target, g+1]
                self.assertEqual(frame, [target, g+1])
                checkpoint("commit")

            save = renewal_state.save_bytes
            def swap(path, data, **kw):
                previous = job.state()
                save(path, data, **kw)
                if path == current:
                    checkpoint("selector")
                elif path.name.startswith("pins-"):
                    checkpoint("pins")
                elif path == job.job.path:
                    if previous["reason"] == direction and job.state()["reason"] != direction and cut == "receipt":
                        raise PowerLoss
                    checkpoint("prepared" if job.state()["reason"] == "PREPARED" else
                               "before" if job.state().get("before") else "intent")

            build = job.build
            def prepare(*args):
                if cut == "download":
                    raise PowerLoss
                result = build(*args)
                if cut == "build":
                    raise PowerLoss
                if cut == "deposit":
                    def probe():
                        raise PowerLoss
                    return result[0], probe
                return result

            start = job.restart
            def restart(before):
                checkpoint("stop")
                start(before)
                checkpoint("start")
                if direction == "RETURN" and job.state()["reason"] == "SWITCH":
                    raise refresh.NotReady

            def confirm(*args):
                checkpoint("published")
                proof = job.confirm(*args)
                checkpoint("ack")
                return proof

            stack.enter_context(patch.object(mirror, "active_frame", side_effect=lambda batch, active:
                frame == [active["frame"], active["frameGeneration"]]))
            stack.enter_context(patch.object(mirror, "activate", activate))
            stack.enter_context(patch.object(refresh, "build", prepare))
            stack.enter_context(patch.object(refresh, "activate", activate))
            with patch.object(renewal_state, "save_bytes", swap), patch.object(job, "restart", restart), \
                    patch.object(refresh, "confirm", confirm), self.assertRaises(PowerLoss):
                job.tick()

            if fail:
                # The supervisor lives on after the first JVM fails. Exercise
                # real gate admission and the exact D-229 restart witness.
                identity = recovery.identity
                member = host.ctl.members[name]
                member.update(gate=dict(identity=dict(source="module-install", module="semantic")),
                              readiness=dict(timeoutSeconds=1, budgetSeconds=2))
                engine = host.engine
                engine.cfg = cfg
                process = engine.rows[name]
                launch = dict(command=["java"], imageId="sha256:"+"d"*64)
                def resolve(gate, owner, row, docker, context, *, locked, resume=None):
                    context.update(planSha256="a"*64)
                    identity.check_application(docker, row, launch, 0, "semantic", context, owned=resume)
                    return launch
                def command(action, *args, **kwargs):
                    if action != "kill":
                        raise recovery.Held("DOCKER_TIMEOUT")
                    self.assertEqual(args, ("--signal=USR1", process["cid"]))
                    engine.child = "restarting" if frame[1] == 1 else "application"
                engine.command = command
                engine.gate_state = lambda *args: ((process["startedAt"], 42), engine.child)
                engine.java_started = lambda *args: True
                stack.enter_context(patch.object(identity, "release_locks", return_value=contextlib.nullcontext()))
                stack.enter_context(patch.object(identity, "resolve", resolve))
                stack.enter_context(patch.object(identity, "read", side_effect=lambda path: json.loads(path.read_bytes())))
                stack.enter_context(patch("tools.platform_restart.controller.application_ready", return_value=True))

            change = host.engine.change
            observed = []
            def power(action, cid, deadline):
                change(action, cid, deadline)
                if cid == host.engine.rows[name]["cid"] and action == "start":
                    host.engine.child = "armed"
                    self.assertTrue(host.engine.rows[pg]["running"])
                    generation = frame[1]
                    if not generation:
                        self.assertFalse(current.exists())
                    else:
                        selected = current.read_text()
                        candidate = job.state()["candidate"]
                        inventory = candidate["inventory"] if candidate else job.state()["active"]
                        pin = (job.initial if generation == 2 else inventory)["manifestSha256"]
                        self.assertIn(pin, selected)
                        pins = f"pins-{generation+1}.json"
                        self.assertIn(pins, selected)
                        self.assertEqual(json.loads((current.parent/pins).read_bytes())["mirrorManifestSha256"], pin)
                    observed.append(generation)
            host.engine.change = power
            boot = str(uuid.uuid4())
            if busy:
                with patch.object(mirror, "active_frame", side_effect=subprocess.TimeoutExpired("psql", 1)):
                    first = host.ctl.run("boot", "start", boot_id=boot)
                self.assertTrue(first["deferred"])
                self.assertFalse(observed)
                self.assertFalse(host.engine.rows[last]["running"])
            result = host.ctl.run("boot", "start", boot_id=boot,
                                  on_boot_success=lambda: recovery.monitor(host.ctl, "start", boot))
            self.assertEqual(result["status"], "SUCCEEDED", result)
            old = direction == "PREPARED" or (direction == "SWITCH" and cut in ("intent","pins","before"))
            self.assertEqual(observed, [0] if old else [1, 2] if fail else [1 if direction == "SWITCH" else 2])
            self.assertTrue(host.engine.rows[last]["running"])
            self.assertTrue(json.loads((host.root/"guardian.json").read_bytes())["enabled"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres", required=True, help="Immagine PostgreSQL 17")
    parser.add_argument("--java", required=True, help="Immagine Linux JDK 21 con Git e sh")
    parser.add_argument("--jar", type=Path, required=True, help="JAR Spring Boot Semantic")
    args = parser.parse_args()
    args.jar = args.jar.resolve(strict=True)
    if not args.jar.is_file() or any(not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/@-]*", s)
                                     for s in (args.postgres, args.java)):
        parser.error("Verificare JAR e nomi delle immagini")
    try:
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            prove(args, Path(tmp).resolve(), stack)
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        print("Prova non superata.", str(error) if isinstance(error, RuntimeError) else "Tempo esaurito.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

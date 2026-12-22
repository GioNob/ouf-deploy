import hashlib
import tempfile
import threading
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock, patch

import sorgenti


class TestBuild(unittest.TestCase):
    @patch("sorgenti.subprocess.run")
    def test_contesti(self, run):
        casi = {
            "onboarding": ("source-onboarding-1.jar", "onboarding-jar", "application.jar"),
            "semantic": ("semantic-registry-1.jar", "packaged-app", "application.jar"),
            "ingestion": ("ingestion-runtime-1.jar", "application-package", "ingestion-runtime-1.jar"),
            "udp": ("udp-object-resolution-1.jar", "build", "build/target/udp-object-resolution-1.jar"),
        }
        for modulo, (nome, stadio, percorso) in casi.items():
            with self.subTest(modulo), tempfile.TemporaryDirectory() as tmp:
                banco = Mock(dati=Path(tmp), parametri={})
                src = banco.dati / "sorgenti" / modulo
                sdk = src / ("authorization-sdk" if modulo == "onboarding" else "vendor/authorization-sdk")
                sdk.mkdir(parents=True)
                (sdk / "pom.xml").write_bytes(b"pom")
                (sdk / "SOURCE_SHA256SUMS").write_text(hashlib.sha256(b"pom").hexdigest() + "  pom.xml")
                (src / "Dockerfile").write_text(f"COPY --from={stadio} /{percorso.replace('1.', '*.')} app.jar")
                (src.parent / f"{modulo}.base").write_text("abc")
                goals = []

                def simula(args, **kw):
                    if args[:2] == ["docker", "image"]:
                        return CompletedProcess(args, 1)
                    if args[:2] == ["docker", "build"]:
                        chiave, valore = args[args.index("--build-context") + 1].split("=", 1)
                        self.assertEqual(chiave, stadio)
                        self.assertEqual((Path(valore) / percorso).read_bytes(), b"jar")
                        self.assertIn("REVISION=abc", args)
                    else:
                        goals.append(args[-1])
                        self.assertEqual(kw["cwd"], sdk if args[-1] == "install" else src)
                        if args[-1] == "package":
                            (src / "target").mkdir()
                            (src / "target" / nome).write_bytes(b"jar")
                    return CompletedProcess(args, 0, b"")

                run.side_effect = simula
                with patch("sorgenti.copia", return_value="hash"):
                    sorgenti.costruisci(banco, [modulo])
                self.assertEqual(goals, ["install"] + (["test"] if modulo == "udp" else []) + ["package"])
                banco.segna_immagine.assert_called_once()

    @patch("sorgenti.time.sleep")
    @patch("sorgenti.subprocess.run")
    def test_riprese(self, run, sleep):
        opzioni = dict(mvn="mvn-prova", jdk="jdk21", tentativi=2)
        rete = CompletedProcess([], 1, b"Could not transfer artifact x (bad_record_mac)")
        compilazione = CompletedProcess([], 1, b"[WARNING] transfer failed for x\n[ERROR] COMPILATION ERROR")
        for risultati, chiamate in [([rete, CompletedProcess([], 0, b"")], 2), ([rete, rete], 2), ([compilazione], 1)]:
            run.reset_mock()
            sleep.reset_mock()
            run.side_effect = risultati
            with tempfile.TemporaryFile() as log:
                if risultati[-1].returncode:
                    with self.assertRaises(SystemExit):
                        sorgenti._maven(opzioni, Path("src"), ["package"], log)
                else:
                    sorgenti._maven(opzioni, Path("src"), ["package"], log)
            self.assertEqual(run.call_count, chiamate)
            self.assertEqual(sleep.call_count, chiamate - 1)
            self.assertEqual(run.call_args.args[0][0], "mvn-prova")
            self.assertEqual(run.call_args.kwargs["env"]["JAVA_HOME"], "jdk21")

    def test_una_costruzione_java_alla_volta(self):
        dentro, insieme = [], []

        def costruzione():
            with sorgenti._maven_esclusivo():
                dentro.append(1)
                insieme.append(len(dentro))
                threading.Event().wait(0.05)
                dentro.pop()

        with tempfile.TemporaryDirectory() as tmp, patch("sorgenti.tempfile.gettempdir", return_value=tmp), \
                patch("sorgenti.time.sleep", lambda _: threading.Event().wait(0.01)):
            fili = [threading.Thread(target=costruzione, daemon=True) for _ in range(3)]
            for filo in fili:
                filo.start()
            for filo in fili:
                filo.join(10)
        self.assertEqual(insieme, [1, 1, 1])

    def test_senza_stadio(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text("FROM scratch")
            for modulo in ("semantic", "gateway", "mcp"):
                self.assertEqual(sorgenti._contesto_jar(None, modulo, Path(tmp), None, None), [])

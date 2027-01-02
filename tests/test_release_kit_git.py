import base64
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools.release_kit import collect, gitproof, proof, replay, safety, store


CONTENT = b"CI=fixture\n"


def archive(data, name="renamed"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as out:
        out.writestr(name, data)
    return buffer.getvalue()


class GitProof(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "work"
        self.repo = self.root / "repo"
        self.repo.mkdir()

        def git(*args, data=b""):
            return subprocess.check_output(["git", "-C", self.repo, *args], input=data).strip().decode()

        git("init", "-q", "--object-format=sha1")
        blob = git("hash-object", "-w", "--stdin", data=CONTENT)
        link = git("hash-object", "-w", "--stdin", data=b"CI=link\n")
        pointer = (f"version https://git-lfs.github.com/spec/v1\noid sha256:{hashlib.sha256(CONTENT).hexdigest()}"
                   f"\nsize {len(CONTENT)}\n").encode()
        lfs = git("hash-object", "-w", "--stdin", data=pointer)
        sub = git("mktree", data=f"100755 blob {blob}\tfile\n120000 blob {link}\tlink\n".encode())
        tree = git("mktree", data=(f"040000 tree {sub}\tdir\n100644 blob {lfs}\tlfs\n"
                                   f"160000 commit {'a'*40}\tsub\n").encode())
        person = "Test <test@example.invalid> 1234567890 +0000"
        body = f"tree {tree}\nauthor {person}\ncommitter {person}\n\nfixture\n".encode()
        self.rev = git("hash-object", "-t", "commit", "-w", "--stdin", data=body)
        self.info = dict(full_name="GioNob/demo", private=False, visibility="public")
        self.remote = dict(sha=self.rev, tree=dict(sha=tree))
        self.plan = dict(lock=dict(runs=dict(demo=["demo", self.rev])))
        self.specs = {"demo": (self.rev, "demo")}
        self.payload = {"sources/demo/dir/file": CONTENT}

    def capture(self, entry, folder):
        collect.source_proof(entry, folder, self.repo)
        for name, data in self.payload.items():
            path = folder / "payload"
            path.write_bytes(data)
            entry.add(path, name)

    def record(self):
        with patch.object(gitproof, "github", side_effect=[self.info, self.remote]) as api:
            store.record(self.work, self.plan, self.specs, self.capture)
        return api

    def test_public_and_nested_offline_then_resealed_tree(self):
        self.payload["verification/demo/out.zip"] = archive(archive(CONTENT))
        api = self.record()
        self.assertEqual(api.call_args.args, ("GioNob/demo/git/commits/" + self.rev,))
        dest = self.root / "kit"
        with patch.object(gitproof, "github", side_effect=AssertionError):
            store.close(self.work, dest, self.specs, lambda m: None)
            manifest = store.read(dest, lambda m: None)
            row, = [r for r in manifest["files"] if r["name"] == "proofs/demo/git.json"]
            old = dest / store.location(row)
            doc = json.loads(old.read_bytes())
            entries = base64.b64decode(doc["entries"]).replace(b"120000", b"100644")
            doc["entries"] = base64.b64encode(entries).decode()
            old.unlink()
            data = store.encode(doc)
            row.update(sha256=hashlib.sha256(data).hexdigest(), size=len(data))
            (dest / store.location(row)).write_bytes(data)
            (dest / "manifest.json").write_bytes(store.encode(manifest))
            (dest / "SHA256SUMS").write_bytes(store.checksums(manifest))
            with self.assertRaisesRegex(store.Invalid, "ambiente_ci"):
                store.read(dest, lambda m: None)

    def test_changed_untracked_link_installation_and_nested(self):
        self.payload = {"sources/demo/dir/file": b"CI=fixturE\n",
                        "sources/demo/untracked": CONTENT,
                        "sources/demo/lfs": CONTENT,
                        "sources/demo/sub/file": CONTENT,
                        "sources/demo/dir/link": b"CI=link\n",
                        "installation/site.zip": archive(CONTENT),
                        "verification/demo/changed.zip": archive(archive(b"CI=fixture\r\n")),
                        "verification/demo/link.zip": archive(b"CI=link\n")}
        with self.assertRaises(store.Invalid) as error:
            self.record()
        for name in self.payload:
            self.assertIn(name, str(error.exception))

    def test_deploy_source_and_site_are_independent(self):
        self.info["full_name"] = "GioNob/ouf-deploy"
        self.specs = {"installation": (self.rev, "ouf-deploy")}
        self.plan = dict(deploy=self.rev, lock=dict(runs={}))
        self.payload = {"deploy-sources/dir/file": CONTENT, "installation/d213/file": CONTENT,
                        "installation/d213/archive.zip": archive(CONTENT)}
        with self.assertRaises(store.Invalid) as error:
            self.record()
        self.assertNotIn("deploy-sources", str(error.exception))
        self.assertIn("installation/d213/file", str(error.exception))
        self.assertIn("installation/d213/archive.zip", str(error.exception))

    def test_private(self):
        self.info.update(private=True, visibility="private")
        with self.assertRaisesRegex(store.Invalid, "ambiente_ci"):
            self.record()

    def test_server_source_requires_proved_path_and_exact_bytes(self):
        self.record()
        rows = json.loads((self.work / "demo.json").read_bytes())
        entry = store.Record(self.work, "installation", "b"*40, "ouf-deploy")
        for rel, data in [("dir/file", CONTENT), ("other", CONTENT), ("dir/file", CONTENT+b"x")]:
            f = self.root / "copy"
            f.write_bytes(data)
            entry.add(f, "server/sorgenti/demo/"+rel)
            copy = [entry.rows[-1]]
            if rel == "dir/file" and data == CONTENT:
                store.audit(self.work, copy, self.plan, context=rows+copy)
                with self.assertRaisesRegex(store.Invalid, "ambiente_ci"):
                    store.audit(self.work, copy, self.plan)
            else:
                with self.assertRaisesRegex(store.Invalid, "ambiente_ci"):
                    store.audit(self.work, copy, self.plan, context=rows+copy)

    def test_unknown_commit(self):
        self.remote = {}
        self.specs["demo"] = ("f"*40, "demo")
        self.plan["lock"]["runs"]["demo"][1] = "f"*40
        with self.assertRaisesRegex(store.Invalid, "ambiente_ci"):
            self.record()

    def test_wrong_github_tree(self):
        self.remote["tree"]["sha"] = "0"*40
        with self.assertRaisesRegex(store.Invalid, "Albero Git"):
            self.record()

    def deliveries(self):
        def tar(files):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w") as archive:
                for name in files:
                    info = tarfile.TarInfo(name)
                    info.size = len(CONTENT)
                    archive.addfile(info, io.BytesIO(CONTENT))
            return out.getvalue()

        def sha(data):
            return hashlib.sha256(data).hexdigest()

        image = tar(["etc/openssl.cnf"])
        sea = archive(tar(["usr/bin/weed"]), "runtime.docker.tar")
        mcp = archive(tar([f"src/{i}.go" for i in range(5)]), "sources.tar")
        evidence = archive(b"evidence")
        self.plan = dict(deploy=self.rev, lock=dict(runs=dict(mcp=["demo", self.rev]),
                         sha256=dict(mcp=sha(mcp), evidence=sha(evidence))),
                         seaweed=dict(producerCommit=self.rev, producerArtifact=dict(digest="sha256:" + sha(sea))))
        self.specs = replay.specs(self.plan)
        self.containers = []

        def capture(entry, folder):
            f = folder / "data"
            if entry.module == "images":
                receipts = {}
                for i in range(3):
                    name = f"images/base-{i}.tar"
                    self.containers.append(name)
                    f.write_bytes(image)
                    entry.add(f, name, origin="demo", pinned="demo@sha256:" + sha(b"manifest"), imageId="id")
                    receipts[name] = proof.binding(entry.rows[-1], sha(image))
                collect.evidence(entry, folder, "registry", store.encode(receipts))
                return
            collect.source_proof(entry, folder, self.repo)
            if entry.module == "installation":
                for name, (repo, rev, digest) in proof.deliveries(self.plan):
                    self.containers.append(name)
                    f.write_bytes({sha(data): data for data in (sea, mcp, evidence)}[digest])
                    entry.add(f, name, origin=repo, commit=rev)
            else:
                f.write_bytes(b"ok")
                entry.add(f, "verification/mcp/out")

        deploy = dict(self.info, full_name="GioNob/ouf-deploy")
        with patch.object(gitproof, "github", side_effect=[deploy, self.remote, self.info, self.remote]):
            store.record(self.work, self.plan, self.specs, capture)

    def test_nine_hits_skip_whole_public_containers_offline_and_reject_one_changed_byte(self):
        dest = self.root / "kit"
        with patch.object(safety, "findings", wraps=safety.findings) as inspect:
            self.deliveries()
            with patch.object(gitproof, "github", side_effect=AssertionError):
                store.close(self.work, dest, self.specs, lambda m: None)
                manifest = store.read(dest, lambda m: None)
            self.assertTrue(set(self.containers).isdisjoint(c.args[1] for c in inspect.call_args_list))
        # Positive control: the same inputs produce exactly nine findings without provenance.
        containers = [r for r in manifest["files"] if r["name"] in self.containers]
        with self.assertRaises(store.Invalid) as unproven:
            store.audit(dest, containers, self.plan)
        self.assertEqual(str(unproven.exception).count("regola=ambiente_ci"), 9)
        row = next(r for r in containers if r["name"] == "installation/seaweed.zip")
        data = bytearray((dest / store.location(row)).read_bytes())
        data[10] ^= 1
        row["sha256"] = hashlib.sha256(data).hexdigest()
        (dest / store.location(row)).write_bytes(data)
        with self.assertRaisesRegex(store.Invalid, "seaweed.zip regola=integrita"):
            store.audit(dest, manifest["files"], self.plan)

    def test_cli_wait_then_resume_with_repository_now_private(self):
        self.deliveries()
        (self.repo / "contracts").mkdir()
        (self.root / "ci.json").write_bytes(store.encode(dict(sources=dict(mcp=str(self.repo)))))
        script = collect.ROOT / "scripts/ouf-kit.py"
        with patch.object(collect, "plan", return_value=self.plan), patch.object(collect, "CI", self.root), \
                patch.object(collect, "git", return_value=""), patch.object(sys, "path", list(sys.path)), \
                patch.object(sys, "argv", [str(script), "registra", "--lavoro", str(self.work)]):
            with patch.object(gitproof, "github", side_effect=RuntimeError), self.assertRaises(SystemExit) as wait:
                runpy.run_path(str(script), run_name="__main__")
            self.assertEqual(wait.exception.code, 75)
            private = dict(self.info, private=True, visibility="private")
            deploy = dict(self.info, full_name="GioNob/ouf-deploy")
            with patch.object(gitproof, "github", side_effect=[deploy, private]), self.assertRaises(store.Invalid) as error:
                collect.register(self.work, replay.specs)
            self.assertIn("src/4.go", str(error.exception))
            self.assertNotIn("weed", str(error.exception))

    def test_wait_and_resume(self):
        with patch.object(gitproof.http.client, "HTTPSConnection") as conn, patch.object(gitproof.time, "sleep") as wait:
            conn.return_value.request.side_effect = TimeoutError
            with self.assertRaisesRegex(store.Wait, "riprendere"):
                store.record(self.work, self.plan, self.specs, self.capture)
            self.assertEqual(wait.call_count, 2)
        self.assertFalse((self.work / "demo.pending.json").exists())
        self.record()

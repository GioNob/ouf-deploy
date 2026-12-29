import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools.release_kit import collect, gitproof, store


CONTENT = b"CI=fixture\n"


def archive(data):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as out:
        out.writestr("renamed", data)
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

    def test_wait_and_resume(self):
        with patch.object(gitproof.http.client, "HTTPSConnection") as conn, patch.object(gitproof.time, "sleep") as wait:
            conn.return_value.request.side_effect = TimeoutError
            with self.assertRaisesRegex(store.Invalid, "riprendere"):
                store.record(self.work, self.plan, self.specs, self.capture)
            self.assertEqual(wait.call_count, 2)
        self.assertFalse((self.work / "demo.pending.json").exists())
        self.record()

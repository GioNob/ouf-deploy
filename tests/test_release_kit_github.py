import os
from email.utils import formatdate
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import MagicMock, PropertyMock, patch

from scripts.a5 import artifacts as ci, raccolta
from tools.release_kit import github_retry, gitproof, store


def response(status, data=None, **headers):
    r = MagicMock(status_code=status, status=status, headers=headers, links={})
    r.__enter__.return_value = r
    r.json.return_value = data
    r.text = str(data)
    r.read.return_value = r.text.encode()
    return r


class Github(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"deadline"
        self.enterContext(patch.dict(os.environ, OUF_GITHUB_DEADLINE=str(self.path)))
        os.environ.pop("OUF_COLLECTION_END", None)
        self.get = MagicMock()
        self.enterContext(patch.dict("sys.modules", requests=MagicMock(get=self.get, RequestException=OSError)))
        self.now = 1700000000.25
        self.enterContext(patch("time.time", side_effect=lambda: self.now))
        self.sleep = self.enterContext(patch("time.sleep", side_effect=self.advance))
        self.url = "https://api.github.com/repos/a/b"

    def advance(self, seconds):
        self.now += seconds

    def test_retry_after(self):
        for status in (429, 403, 503):
            for numeric in (True, False):
                deadline = self.now + 120 if numeric else int(self.now + 400)
                value = "120" if numeric else formatdate(deadline, usegmt=True)
                with self.subTest(status=status, value=value):
                    self.get.return_value = response(status, **{"Retry-After": value})
                    with self.assertRaises(TimeoutError):
                        ci.request(self.url)
                    self.assertTrue(self.path.exists())
                    self.advance(30)
                    def resumed(*args, **kwargs):
                        self.assertGreaterEqual(self.now, deadline)
                        return response(200, {})
                    self.get.side_effect = resumed
                    ci.request(self.url)
                    self.get.side_effect = None

    def test_truncated_403_requests(self):
        limited = response(403, **{"Retry-After": "120"})
        body = PropertyMock(side_effect=OSError)
        type(limited).text = body
        self.get.side_effect = [limited, response(200, {})]
        start = self.now
        with self.assertRaises(TimeoutError):
            ci.request(self.url)
        self.assertTrue(self.path.is_file())
        body.assert_not_called()
        ci.request(self.url)
        self.assertEqual(self.now, start + 120)

    def test_truncated_403_gitproof(self):
        limited = response(403, **{"Retry-After": "120"})
        limited.read.side_effect = OSError
        ok = response(200)
        ok.read.return_value = b'{"ok":true}'
        start = self.now
        with patch.object(gitproof.http.client, "HTTPSConnection") as conn:
            conn.return_value.getresponse.side_effect = [limited, ok]
            with self.assertRaises(RuntimeError):
                gitproof.github("a/b")
            self.assertTrue(self.path.is_file())
            limited.read.assert_not_called()
            self.assertTrue(gitproof.github("a/b")["ok"])
            self.assertEqual(self.now, start + 120)

    def test_fourth_request(self):
        start = self.now
        calls = []
        def fetch(*args, **kwargs):
            calls.append(self.now - start)
            if len(calls) <= 3:
                return response(429, **{"Retry-After": str(40 * len(calls))})
            return response(200, {})
        self.get.side_effect = fetch
        def attempt():
            try:
                ci.request(self.url)
            except TimeoutError:
                return 75
            return 0
        self.assertEqual(github_retry.resume(attempt, self.path, start + 300), 0)
        self.assertEqual(calls, [0, 40, 120, 240])

    def test_gather_resumes_with_fresh_stage(self):
        folder = self.path.parent/"kit"
        deadline = folder.parent/".kit.github.deadline"
        calls = []
        start = self.now
        def run(*args, **kwargs):
            calls.append(self.now - start)
            if len(calls) == 4:
                raise StopIteration
            deadline.write_text(str(self.now + 120), "ascii")
            return MagicMock(returncode=75)
        outputs = [b"", b"false", b"abc", b"", b"", b"abc HEAD", b"token"]
        with patch.object(raccolta.kit.tls, "options", return_value={"profilo": "interno"}), \
                patch.object(raccolta.subprocess, "check_output", side_effect=outputs*4), \
                patch.object(raccolta.subprocess, "run", side_effect=run), self.assertRaises(StopIteration):
            raccolta.gather({"runner": False}, folder)
        self.assertEqual(calls, [0, 120, 240, 360])
        self.assertFalse(list(folder.iterdir()))

    def test_runner_change(self):
        start = self.now
        def limited():
            github_retry.retry(429, {"Retry-After": "120"})
            return 75
        self.assertEqual(github_retry.resume(limited, self.path, start + 60), 75)
        restored = self.path.with_name("restored")
        restored.write_bytes(self.path.read_bytes())
        self.advance(10)
        stop = MagicMock(return_value=2)
        self.assertEqual(github_retry.resume(stop, restored, start + 300), 2)
        stop.assert_called_once_with()
        self.assertEqual(self.now, start + 120)

    def test_backoff_without_headers(self):
        start = self.now
        calls = []
        def attempt():
            calls.append(self.now - start)
            return 75 if len(calls) < 4 else 0
        self.assertEqual(github_retry.resume(attempt, self.path, start + 300), 0)
        self.assertEqual(calls, [0, 30, 150, 270])

    def test_kit_command_budget(self):
        end = int(self.now) + 600
        command = ["python3", "scripts/ouf-kit.py", "registra"]
        argv = [github_retry.__file__, str(end), str(self.path), *command]
        budgets = []
        def run(args, timeout):
            self.assertEqual(args, command)
            self.assertEqual(github_retry.state(), self.path)
            budgets.append(timeout)
            if len(budgets) == 1:
                github_retry.retry(429, {"Retry-After": "120"})
                return MagicMock(returncode=75)
            return MagicMock(returncode=0)
        os.environ.pop("OUF_GITHUB_DEADLINE")
        with patch("sys.argv", argv), patch("subprocess.run", side_effect=run), self.assertRaises(SystemExit) as exit:
            runpy.run_path(argv[0], run_name="__main__")
        self.assertEqual(exit.exception.code, 0)
        self.assertEqual(budgets, [599.75, 479.75])

    def test_workflow_resume(self):
        for name, file, scope in (("kit-versione", "github.deadline", "kit"),
                                  ("prova-macchina-completa", ".kit.github.deadline", "${{ matrix.percorso }}")):
            doc = (raccolta.kit.REPO/".github/workflows"/(name+".yml")).read_text("utf-8")
            with self.subTest(name=name):
                before, collection = doc.split("actions/cache/restore@")
                collection, after = collection.split("actions/cache/save@")
                save = after.split("      - ", 1)[0]
                self.assertIn("if: always()", save)
                prefix = "ouf-wait-"+scope+"-${{ github.run_id }}-"
                self.assertIn("restore-keys: "+prefix+"\n", collection)
                for step in (collection, save):
                    self.assertIn("path: ${{ runner.temp }}/"+file+"\n", step)
                    self.assertIn("key: "+prefix+"${{ github.run_attempt }}", step)
                self.assertNotIn("exit 75", collection)
                if scope == "kit":
                    self.assertIn("OUF_COLLECTION_END=", before)
                    self.assertEqual(collection.count("tools/release_kit/github_retry.py"), 2)
                    self.assertEqual(collection.count('"$OUF_COLLECTION_END" "$RUNNER_TEMP/github.deadline"'), 2)
                else:
                    self.assertIn("export OUF_COLLECTION_END=", collection)
                    self.assertIn('"$KIT" raccogli', collection)

    def test_ordinary_wait(self):
        for r in (response(403, **{"X-RateLimit-Remaining": "0"}),
                  response(403, {"message": "secondary rate limit"}),
                  response(503, **{"Retry-After": "invalid"}), response(429)):
            self.get.return_value = r
            with self.assertRaises(TimeoutError):
                ci.request(self.url)
            self.assertFalse(self.path.exists())

    def test_local_restart(self):
        folder = self.path.parent/"kit"
        (folder.parent/".kit.github.deadline").write_text(str(self.now + 80))
        with patch.object(raccolta.kit.tls, "options", return_value={"profilo": "interno"}), \
                patch.object(raccolta.subprocess, "check_output", side_effect=StopIteration), \
                self.assertRaises(StopIteration):
            raccolta.gather({}, folder)
        self.sleep.assert_called_once_with(80)
        self.assertFalse(list(folder.iterdir()))

    def test_permission(self):
        self.get.return_value = response(403, {"message": "Forbidden"})
        with patch("builtins.print") as log, self.assertRaises(SystemExit) as stop:
            ci.request(self.url)
        self.assertEqual(stop.exception.code, 2)
        self.assertEqual(self.get.call_count, 1)
        self.assertIn("permess", str(log.call_args_list))

    def test_gitproof(self):
        with patch.object(gitproof.http.client, "HTTPSConnection") as conn:
            conn.return_value.getresponse.return_value = response(429, **{"Retry-After": "120"})
            with self.assertRaises(RuntimeError):
                gitproof.github("a/b")
            self.assertTrue(self.path.exists())
            self.assertEqual(conn.return_value.request.call_count, 1)
            conn.return_value.getresponse.return_value = response(403)
            with self.assertRaisesRegex(store.Invalid, "permessi"):
                gitproof.github("a/b")
            self.sleep.assert_called_once_with(120)

    def test_lists(self):
        for path in ("/commits/abc/pulls", "/pulls?state=all&head=a:fix%2Fx&per_page=100", "/releases"):
            first = response(200, [{"id": 1}])
            first.links = {"next": {"url": "https://example.invalid/?page=2"}}
            self.get.side_effect = [first, response(200, [{"id": 2}])]
            if path == "/releases":
                items = ci.pages(self.url + path, public=True)
                self.assertEqual(self.get.call_args.kwargs["headers"], {})
            else:
                items = ci.repository_reader("a/b")(path)
            self.assertEqual(len(items), 2)
            url = self.get.call_args.args[0]
            self.assertTrue(url.startswith(self.url + path))
            self.assertTrue(url.endswith("&page=2"))
            self.assertEqual(url.count("per_page="), 1)

    def gateway(self):
        ci.hosted_bundle(dict(gateway=dict(ci=dict(repository="a/b", runId=7))))

    def pages(self, duplicate=False):
        target = dict(id=101, name="gateway-release-bundle-7")
        rows = [dict(id=i, name="other") for i in range(100)]
        if duplicate:
            rows[0]["name"] = target["name"]
        return [response(200, dict(total_count=101, artifacts=page)) for page in (rows, [target])]

    def test_page_101(self):
        self.get.side_effect = self.pages()
        with patch.object(ci.provenance, "select_artifact", side_effect=StopIteration) as select:
            with self.assertRaises(StopIteration):
                self.gateway()
            self.assertEqual(select.call_args.args[2], 101)

    def test_duplicate(self):
        self.get.side_effect = self.pages(True)
        with patch.object(ci.provenance, "select_artifact", side_effect=AssertionError), self.assertRaises(ValueError):
            self.gateway()

    def test_missing(self):
        for last in (response(503), response(200, dict(total_count=101, artifacts=[]))):
            self.get.side_effect = [self.pages()[0], last]
            with self.assertRaises(TimeoutError):
                self.gateway()

    def test_announced_page_missing(self):
        first = response(200, [{"id": 1}])
        first.links = {"next": {"url": self.url + "/releases?page=2"}}
        self.get.side_effect = [first, response(200, [])]
        with self.assertRaises(TimeoutError):
            ci.pages(self.url + "/releases", public=True)

    def test_publisher_second_page_wait(self):
        first, last = self.pages()
        last.json.return_value["artifacts"][0]["name"] = "demo-7"
        self.get.side_effect = [response(200, {"head_branch": "main"}),
                                response(200, [{"head": {"ref": "main"}, "number": 4}]),
                                first, response(429, **{"Retry-After": "100"})]
        cfg = {"sources": {"udp": "src"}}
        with patch.object(ci, "checkout"), patch.object(ci, "download", side_effect=StopIteration) as fetch:
            with self.assertRaises(TimeoutError):
                ci.publisher(cfg, "udp", "demo", "abc", 7, "demo")
            fetch.assert_not_called()
            self.get.side_effect = [response(200, {"head_branch": "main"}),
                                    response(200, [{"head": {"ref": "main"}, "number": 4}]),
                                    first, last]
            with self.assertRaises(StopIteration):
                ci.publisher(cfg, "udp", "demo", "abc", 7, "demo")
            self.sleep.assert_called_once_with(100)
            self.assertEqual(fetch.call_args.args[2]["id"], 101)

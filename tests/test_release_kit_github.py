import os
from email.utils import formatdate
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from scripts.a5 import artifacts as ci, raccolta
from tools.release_kit import gitproof, store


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

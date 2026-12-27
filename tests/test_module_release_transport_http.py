"""The transport talks to GitHub with the Python standard library only (no gh CLI on the VPS)."""
import io
import json
import os
import unittest
from unittest.mock import patch

import test_module_release  # noqa: F401  (sets sys.path like the other suites)
import mandate
from module_release import transport
from module_release.contract import Held


BRANCH_PULLS = "/pulls?state=all&head=o:release%2Fa%26b%2B%23&per_page=100"


class Response:
    def __init__(self, status, body=b"", location=None, link=None):
        self.status, self._body = status, io.BytesIO(body)
        self._headers = {"Location": location, "Link": link}

    def read1(self, n):
        return self._body.read1(n)

    def getheader(self, name):
        return self._headers.get(name)

    def read(self, n=-1):
        return self._body.read(n)


class Connections:
    def __init__(self, responses):
        self.responses, self.calls = list(responses), []

    def __call__(self, host, timeout):
        outer = self

        class Conn:
            def request(self, method, path, headers=None):
                outer.calls.append((host, method, path, dict(headers or {})))

            def getresponse(self):
                return outer.responses.pop(0)

            def close(self):
                pass
        return Conn()


class TransportHttp(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"GH_TOKEN": "ghs_test-token"}))

    def test_json_from_api(self):
        conns = Connections([Response(200, json.dumps({"id": 7}).encode())])
        with patch.object(transport.http.client, "HTTPSConnection", conns):
            self.assertEqual(transport.github("repos/o/r/actions/runs/7"), {"id": 7})
        host, method, path, headers = conns.calls[0]
        self.assertEqual((host, method, path), ("api.github.com", "GET", "/repos/o/r/actions/runs/7"))
        self.assertEqual(headers["Authorization"], "Bearer ghs_test-token")

    def test_zip_follows_one_https_redirect_without_bearer(self):
        conns = Connections([Response(302, location="https://blob.example.test/a.zip?sig=x"),
                             Response(200, b"PK" + b"x" * (3 << 20))])
        out = io.BytesIO()
        with patch.object(transport.http.client, "HTTPSConnection", conns):
            transport.github("repos/o/r/actions/artifacts/9/zip", out)
        self.assertEqual(len(out.getvalue()), 2 + (3 << 20))
        host, _, path, headers = conns.calls[1]
        self.assertEqual((host, path), ("blob.example.test", "/a.zip?sig=x"))
        self.assertNotIn("Authorization", headers)

    def test_download_deadline_even_when_data_keeps_arriving(self):
        conns = Connections([Response(302, location="https://blob.example.test/a.zip"),
                             Response(200, b"ab")])
        out = io.BytesIO()
        with patch.object(transport.http.client, "HTTPSConnection", conns), \
                patch.object(transport, "CHUNK", 1), \
                patch.object(transport.time, "monotonic", side_effect=[0, 1, 360]):
            with self.assertRaisesRegex(Held, "^TRANSPORT_DOWNLOAD$"):
                transport.github("repos/o/r/actions/artifacts/9/zip", out)
        self.assertEqual(out.getvalue(), b"a")

    def test_branch_pr_readers_accept_complete_results(self):
        conns = Connections([Response(200, b'[{"number":42}]'), Response(200, b'[{"number":42}]')])
        with patch.object(transport.http.client, "HTTPSConnection", conns):
            self.assertEqual(transport.github("repos/o/r" + BRANCH_PULLS), [{"number": 42}])
            self.assertEqual(mandate.github_reader("o/r", "test-token")(BRANCH_PULLS), [{"number": 42}])
        self.assertEqual([call[:3] for call in conns.calls],
                         [("api.github.com", "GET", "/repos/o/r" + BRANCH_PULLS)] * 2)

    def test_pr_readers_reject_incomplete_results(self):
        readers = ((lambda path: transport.github("repos/o/r" + path), Held, "TRANSPORT_GITHUB_API"),
                   (mandate.github_reader("o/r", "test-token"), mandate.Held, "GITHUB_READ_UNPROVEN"))
        for endpoint in (f"/commits/{'a' * 40}/pulls", BRANCH_PULLS):
            separator = "&" if "?" in endpoint else "?"
            link = f'<https://api.github.com/repos/o/r{endpoint}{separator}page=2>; rel="next"'
            for get, error, code in readers:
                conns = Connections([Response(200, b'[{"number":42}]', link=link)])
                with self.subTest(endpoint=endpoint, code=code), \
                        patch.object(transport.http.client, "HTTPSConnection", conns):
                    with self.assertRaisesRegex(error, f"^{code}$"):
                        get(endpoint)
                    self.assertEqual(len(conns.calls), 1)

    def test_transport_rejects_other_api_queries(self):
        for endpoint in (BRANCH_PULLS + "&page=2", BRANCH_PULLS.replace("state=all", "state=open"),
                         "/actions/runs/7?per_page=100"):
            with self.subTest(endpoint=endpoint), self.assertRaisesRegex(Held, "^TRANSPORT_API_PATH$"):
                transport.github("repos/o/r" + endpoint)

    def test_rejects_plain_http_redirect_bad_path_and_missing_token(self):
        conns = Connections([Response(302, location="http://blob.example.test/a.zip")])
        with patch.object(transport.http.client, "HTTPSConnection", conns):
            with self.assertRaises(Held):
                transport.github("repos/o/r/actions/artifacts/9/zip", io.BytesIO())
        with self.assertRaises(Held):
            transport.github("repos/o/r/../../x", None)
        with patch.dict(os.environ, {"GH_TOKEN": ""}):
            with self.assertRaises(Held):
                transport.github("repos/o/r/actions/runs/7")


if __name__ == "__main__":
    unittest.main()

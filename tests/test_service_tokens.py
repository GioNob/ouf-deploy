"""Offline CSV token producer tests. No network, host credentials or systemd."""
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs

from tools.service_tokens import service_tokens as st

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "profiles/row-model/csv-v2.example.json"
NOW = 1_800_000_000


def inputs():
    export = json.loads(EXAMPLE.read_bytes())
    site = dict(tokenEndpoint="https://iam.invalid/token", intervalSeconds=60, roles={})
    for role in export["credentials"]:
        site["roles"][role] = dict(gid=2001, secretFile="/private/" + role)
    return export, site


def jwt(client, requested, **changes):
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    data = dict(iss="https://<issuer>/realm", aud=["fixture-audience"], exp=NOW + 120, scope=requested, azp=client)
    data.update(changes)
    return part({"alg": "RS256"}) + "." + part(data) + ".Zml4dHVyZQ"


def response(status, data=b""):
    result = MagicMock(status=status)
    result.__enter__.return_value = result
    result.read.return_value = data
    return result


def success(token):
    return response(200, json.dumps({"access_token": token}).encode())


def capture(fn, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), patch.object(st.time, "time", return_value=NOW):
        code = fn(*args)
    return code, [json.loads(line) for line in out.getvalue().splitlines()]


class ConfigTest(unittest.TestCase):
    def test_isolated_cli_all_pairs(self):
        export, site = inputs()
        with tempfile.TemporaryDirectory() as tmp:
            params = Path(tmp) / "site.json"
            params.write_text(json.dumps(site), encoding="utf-8")
            cmd = [sys.executable, "-I", "-B", st.__file__, "configura",
                   "--export", EXAMPLE, "--sito", params]
            result = subprocess.run(cmd, check=True, capture_output=True, cwd=tmp)
        config = json.loads(result.stdout)
        self.assertEqual(set(config["roles"]), set(export["credentials"]))
        for role, account in export["credentials"].items():
            self.assertEqual({k: config[k] for k in ("issuer", "audience")},
                             {k: export["identities"][role][k] for k in ("issuer", "audience")})
            item = config["roles"][role]
            self.assertEqual(item["scopes"], [t["scope"] for t in account["tokens"]])
            self.assertEqual(item["client"], account["client"])
            module = "onboarding" if role == "authorization" else role
            mount, = [m for m in export["directories"][module] if m["target"] == account["csvDirectory"]]
            self.assertEqual(item["directory"], mount["source"])

    def test_refuse_mismatch(self):
        for problem in ("gid", "file", "endpoint", "mount", "extra", "issuer", "identity"):
            export, site = inputs()
            if problem == "gid":
                site["roles"]["udp"]["gid"] += 1
            if problem == "file":
                export["credentials"]["udp"]["tokens"][0]["file"] += ".tmp"
            if problem == "endpoint":
                site["tokenEndpoint"] = "http://iam.invalid/"
            if problem == "mount":
                export["directories"]["udp"][0]["mode"] = "rw"
            if problem == "extra":
                site["roles"]["udp"]["client_secret"] = "forbidden"
            if problem == "issuer":
                site["issuer"] = "https://altro.invalid"
            if problem == "identity":
                export["identities"]["udp"]["audience"] = "altra"
            with self.subTest(problem=problem), self.assertRaises(st.Failure):
                st.configure(export, site)


class TransportTest(unittest.TestCase):
    def setUp(self):
        self.config = st.configure(*inputs())
        self.https = self.enterContext(patch.object(st.http.client, "HTTPSConnection"))
        self.conn = self.https.return_value
        self.sleep = self.enterContext(patch.object(st.time, "sleep"))
        self.tls = object()

    def obtain(self, *replies):
        self.conn.getresponse.side_effect = replies
        return st.obtain(self.config["tokenEndpoint"], self.tls, "client", b"private", "read")

    def test_client_credentials_and_retry(self):
        token = jwt("client", "read")
        self.assertEqual(self.obtain(response(503), response(429), success(token)), token)
        self.assertEqual([c.args[0] for c in self.sleep.call_args_list], [1, 2])
        self.assertIs(self.https.call_args.kwargs["context"], self.tls)
        method, path, body, headers = self.conn.request.call_args.args
        self.assertEqual((method, path), ("POST", "/token"))
        self.assertEqual(parse_qs(body), {"grant_type": ["client_credentials"], "scope": ["read"]})
        self.assertEqual(base64.b64decode(headers["Authorization"].split()[1]), b"client:private")
        self.assertEqual(self.conn.close.call_count, 3)

    def test_bounded_network_retry(self):
        with self.assertRaisesRegex(st.Failure, "tentativi_esauriti"):
            self.obtain(TimeoutError(), ConnectionResetError(), response(500))
        self.assertEqual(self.https.call_count, 3)
        self.assertEqual(self.sleep.call_count, 2)

    @unittest.skipUnless(hasattr(st.signal, "setitimer"), "requires POSIX timers")
    def test_slow_response_cannot_hold_the_round(self):
        import time
        real = time.monotonic()
        wait = threading.Event().wait  # Not the patched sleep.

        def slow(*_):
            with contextlib.suppress(OSError):  # create_connection() then tries the next address.
                wait(30)
            wait(30)

        self.enterContext(patch.object(st, "request", side_effect=slow))
        limit = st.deadline
        self.enterContext(patch.object(st, "deadline", lambda: limit(0.05)))
        with self.assertRaisesRegex(st.Failure, "tentativi_esauriti"):
            self.obtain()
        self.assertLess(time.monotonic() - real, 5)
        self.assertEqual(st.signal.getitimer(st.signal.ITIMER_REAL)[0], 0)

    def test_permanent_failures_never_retried(self):
        for status in (301, 302, 307, 308, 400, 401, 403, 501, 505):
            self.https.reset_mock()
            with self.subTest(status=status), self.assertRaisesRegex(st.Failure, str(status)):
                self.obtain(response(status))
            self.https.assert_called_once()
        with self.assertRaisesRegex(st.Failure, "tls"):
            self.obtain(st.ssl.SSLCertVerificationError())
        self.sleep.assert_not_called()

    def test_response_limit(self):
        huge = response(200, b"x" * (st.LIMIT + 1))
        with self.assertRaisesRegex(st.Failure, "eccessiva"):
            self.obtain(huge)
        huge.read.assert_called_once_with(st.LIMIT + 1)
        self.sleep.assert_not_called()

    def renew(self, replies):
        self.conn.getresponse.side_effect = replies
        with (patch.object(st, "directory", side_effect=lambda path, gid: contextlib.nullcontext(path)),
              patch.object(st, "read_input", return_value=b"synthetic-only\n"),
              patch.object(st, "lock"), patch.object(st, "cleanup"),
              patch.object(st.os, "stat", side_effect=FileNotFoundError),
              patch.object(st, "publish") as publish):
            result = capture(st.run, self.config, self.tls)
        return *result, publish

    def test_multiple_roles(self):
        pairs = [(r, item, s) for r, item in self.config["roles"].items() for s in item["scopes"]]
        replies = [success(jwt(i["client"], s)) for _, i, s in pairs]
        code, reports, publish = self.renew(replies)
        self.assertEqual(code, 0)
        self.assertEqual([(r["ruolo"], r["scope"]) for r in reports], [(r, s) for r, _, s in pairs])
        self.assertEqual([c.args for c in publish.call_args_list],
                         [(st.absolute(i["directory"]), s, i["gid"], jwt(i["client"], s))
                          for _, i, s in pairs])

    def test_partial_failures_and_redaction(self):
        item = self.config["roles"]["udp"]
        self.config["roles"] = {"udp": item}
        a, b, c = item["scopes"]
        client = item["client"]
        for changes in ({"scope": a + " " + extra} for extra in ("openid", "profile", "email", a)):
            self.assert_failure(item, changes, "scope_errato")
        for value in (None, "", "x", False):
            self.assert_failure(item, {"source_id": value}, "source_id_presente")
        for changes, reason in (({"exp": NOW + 119}, "durata_breve"), ({"exp": NOW}, "scadenza_non_valida"),
                                ({"iss": "other"}, "issuer_errato"), ({"aud": "other"}, "audience_errata"),
                                ({"azp": "other"}, "client_errato"), ({"client_id": "other"}, "client_errato")):
            self.assert_failure(item, changes, reason)
        token = jwt(client, c)
        code, reports, publish = self.renew([response(401, token.encode()),
                                            ValueError("synthetic-only" + token), success(token)])
        self.assertEqual(code, 1)
        self.assertEqual(reports[0]["esito"], "http_401")
        self.assertNotIn("synthetic-only", str(reports))
        self.assertNotIn(token, str(reports))
        publish.assert_called_once()
        self.assertEqual(publish.call_args.args[1], c)

    def assert_failure(self, item, changes, reason):
        a, b, c = item["scopes"]
        client = item["client"]
        bad = jwt(client, a, **changes)
        code, reports, publish = self.renew([success(bad), success(jwt(client, b)), success(jwt(client, c))])
        self.assertEqual(code, 1)
        self.assertEqual(reports[0]["esito"], reason)
        self.assertEqual([call.args[1] for call in publish.call_args_list], [b, c])

    def test_client_id_and_duration(self):
        data = {"client_id": "client", "iss": self.config["issuer"], "aud": self.config["audience"], "exp": NOW + 100,
                "iat": NOW - 20, "scope": "read"}
        st.check_token(data, self.config, "client", "read", 100, False)
        data["iat"] += 1
        with self.assertRaisesRegex(st.Failure, "durata_breve"):
            st.check_token(data, self.config, "client", "read", 100, False)

    def test_check_offline(self):
        item = self.config["roles"]["udp"]
        self.config["roles"] = {"udp": item}
        a, b, _ = item["scopes"]
        values = [io.BytesIO(jwt(item["client"], a).encode()),
                  io.BytesIO(jwt(item["client"], a, exp=NOW - 3).encode()), FileNotFoundError()]
        with (patch.object(st, "directory", return_value=contextlib.nullcontext(1)),
              patch.object(st.os, "stat", return_value=os.stat_result((stat.S_IFREG,) + (0,) * 9)),
              patch.object(st, "reader", side_effect=values),
              patch.object(st, "cleanup") as cleanup, patch.object(st, "read_input") as secret,
              patch.object(st, "publish") as publish):
            code, reports = capture(st.run, self.config)
        self.assertEqual(code, 1)
        self.assertEqual([r["presente"] for r in reports], [True, True, False])
        self.assertEqual([r["secondiResidui"] for r in reports], [120, -3, None])
        self.assertEqual([r["scopeCorretto"] for r in reports], [True, False, None])
        for mock in (self.https, cleanup, secret, publish):
            mock.assert_not_called()


class PublicationTest(unittest.TestCase):
    def test_stop_before_replace(self):
        # Emulate only Linux descriptor-relative operations and ownership on Windows.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "read"
            target.write_bytes(b"old")
            token = jwt("client", "read")
            real_open, real_unlink = os.open, os.unlink

            def create(name, flags, mode, *, dir_fd):
                return real_open(root / name, flags, mode)

            def stop(name, dest, **kwargs):
                self.assertRegex(name, st.TEMP)
                self.assertEqual(dest, target.name)
                self.assertEqual((root / name).read_bytes(), token.encode())
                raise KeyboardInterrupt

            with (patch.object(os, "O_NOFOLLOW", 0, create=True),
                  patch.object(os, "open", side_effect=create),
                  patch.object(os, "fchown", create=True),
                  patch.object(os, "fchmod", create=True),
                  patch.object(os, "replace", side_effect=stop),
                  patch.object(os, "unlink", side_effect=lambda n, **kw: real_unlink(root / n)),
                  self.assertRaises(KeyboardInterrupt)):
                st.publish(1, target.name, 1, token)
            self.assertEqual(target.read_bytes(), b"old")
            self.assertEqual(list(root.iterdir()), [target])


@unittest.skipUnless(sys.platform == "linux", "Richiede Linux per dir_fd, UID/GID, O_NOFOLLOW e flock")
class LinuxTest(unittest.TestCase):
    def setUp(self):
        # Virtual / in a temporary directory, real descriptors, modes, links and locks.
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        uid, gid = os.geteuid(), os.getegid()
        self.enterContext(patch.object(st, "ROOT_UID", uid))
        self.folder = root / "tokens"
        self.folder.mkdir()
        self.folder.chmod(0o750)
        self.secret = root / "secret"
        self.secret.write_bytes(b"synthetic-only")
        self.secret.chmod(0o600)
        self.file = self.folder / "read"
        self.file.write_bytes(b"old")
        self.file.chmod(0o440)
        self.cfg = root / "config"
        config = st.configure(*inputs())
        config["roles"] = {"test": dict(directory="/tokens", gid=gid, client="client",
                                        secretFile="/secret", scopes=["read"])}
        self.cfg.write_text(json.dumps(config))
        self.cfg.chmod(0o600)
        real_open = os.open

        def local_open(path, *args, **kwargs):
            return real_open(root if path == "/" else path, *args, **kwargs)

        self.enterContext(patch.object(st.os, "open", side_effect=local_open))
        self.enterContext(patch.object(st.ssl, "create_default_context", return_value=object()))
        self.token = jwt("client", "read")
        self.obtain = self.enterContext(patch.object(st, "obtain", return_value=self.token))

    def renew(self):
        return capture(st.runtime, "/config", True)[0]

    def test_publish_and_verify(self):
        self.assertEqual(self.renew(), 0)
        info = self.file.stat()
        self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)),
                         (os.geteuid(), os.getegid(), 0o440))
        self.assertEqual(self.file.read_text(), self.token)
        self.secret.unlink()
        self.assertEqual(capture(st.runtime, "/config", False)[0], 0)
        self.obtain.assert_called_once()

    def test_lock(self):
        import fcntl
        with self.cfg.open() as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            with self.assertRaisesRegex(st.Failure, "lock_occupato"):
                self.renew()
        self.obtain.assert_not_called()

    def test_modes(self):
        self.folder.chmod(0o770)
        self.assertEqual(self.renew(), 1)
        self.folder.chmod(0o750)
        self.secret.chmod(0o640)
        self.assertEqual(self.renew(), 1)
        self.assertEqual(self.file.read_bytes(), b"old")
        self.obtain.assert_not_called()

    def test_wrong_owner_and_group(self):
        with patch.object(st, "ROOT_UID", os.geteuid() + 1):
            with self.assertRaisesRegex(st.Failure, "directory_non_sicura"):
                self.renew()
        config = json.loads(self.cfg.read_bytes())
        config["roles"]["test"]["gid"] += 1
        self.cfg.write_text(json.dumps(config))
        self.assertEqual(self.renew(), 1)
        self.assertEqual(self.file.read_bytes(), b"old")
        self.obtain.assert_not_called()

    def test_symlinks(self):
        real = self.secret.with_name("real")
        self.secret.rename(real)
        self.secret.symlink_to(real)
        self.assertEqual(self.renew(), 1)
        self.secret.unlink()
        real.rename(self.secret)
        self.file.unlink()
        self.file.symlink_to(self.secret)
        self.assertEqual(self.renew(), 1)
        self.assertTrue(self.file.is_symlink())
        self.file.unlink()
        self.folder.rename(real)
        self.folder.symlink_to(real, target_is_directory=True)
        self.assertEqual(self.renew(), 1)
        self.assertEqual(self.secret.read_bytes(), b"synthetic-only")
        self.obtain.assert_not_called()

    def test_stale_cleanup(self):
        stale = self.folder / (".ouf-csv-" + "a" * 32 + ".tmp")
        stale.write_bytes(b"partial")
        link = self.folder / (".ouf-csv-" + "b" * 32 + ".tmp")
        link.symlink_to(self.secret)
        other = self.folder / ".ouf-csv-other.tmp"
        other.touch()
        self.assertEqual(self.renew(), 0)
        self.assertFalse(stale.exists())
        self.assertTrue(link.is_symlink())
        self.assertTrue(other.exists())
        self.assertEqual(self.file.read_text(), self.token)

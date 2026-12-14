"""C7 offline. Synthetic input only, guest effects replaced before invocation."""
import base64
from contextlib import contextmanager, nullcontext
from functools import cache
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from site_profile_fixture import approved, c4_bytes, facts_by_host, sha, v1, v2, v3


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts/a5"
PAYLOAD = ("installer-seed.guest.py", "install-docker.sh")


@cache
def head():
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=SCRIPTS).strip().decode()


@cache
def blob(name):
    return subprocess.check_output(["git", "--no-replace-objects", "cat-file",
                                    "blob", f"{head()}:scripts/a5/{name}"], cwd=SCRIPTS,
                                   env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""})


def snapshot(folder):
    # Test the compiler against immutable payloads even during uncommitted guest edits.
    folder.mkdir(exist_ok=True)
    for name in PAYLOAD:
        (folder / name).write_bytes(blob(name))
    return folder


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


with patch.object(sys, "path", sys.path.copy()):
    seed = load("installer-seed")
    guest = load("installer-seed.guest")
    from tools.site_profile.projections import normalize


def key(byte):
    public = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + byte * 32
    return "ssh-ed25519 " + base64.b64encode(public).decode()


def fixture(root, host="core", profile=None, commit=None, versions=None):
    profile = profile or v2()
    profile["release"]["deployCommit"] = head() if commit is None else commit
    if "edge" in profile["hosts"]:
        profile["hosts"]["edge"]["capacity"] = dict(cpuMillis=6000, memoryBytes=12 << 30,
                                                     diskBytes=80 << 30)
    profile["release"]["versions"].update(
        {**dict.fromkeys(guest.PACKAGES, "1.2.3"), "python": "3.13.1",
         "docker": "1.2.3", "containerd": "4.5.6", **(versions or {})})
    manifest = approved(profile)
    facts = []
    for name, value in facts_by_host(profile).items():
        (root / name).with_suffix(".facts").write_bytes(c4_bytes(value))
        facts.append({"path": name + ".facts", "sha256": sha(value)})
    (root / "site").write_bytes(c4_bytes(profile))
    (root / "manifest").write_bytes(c4_bytes(manifest))
    image = root / "synthetic image"
    image.write_bytes(b"synthetic qcow")
    net = ipaddress.IPv4Network((int.from_bytes(bytes([192, 0, 2, 0]), "big"), 24))
    now = int(time.time())
    macs = {name: f"02:00:00:00:ab:{i:02x}" for i, name in enumerate(sorted(profile["hosts"]))}
    binding = dict(hostId=host, seedRef=profile["hosts"][host]["seedRef"], switchName="fixture",
                   runRoot=str(root), imagePath=str(image),
                   imageSha512=hashlib.sha512(image.read_bytes()).hexdigest(),
                   custodian="operator", custodianKey=key(b"a"), reviewKey=key(b"b"),
                   seedRoot="/opt/fixture-seed", sshPort=2222, cidr=str(net),
                   address=str(net[1 + sorted(profile["hosts"]).index(host)]),
                   macAddress=macs[host], timeSyncSeconds=90,
                   networkAuthorized=True, protected=True, environment="fixture",
                   environmentId=12, reviewerId=13, validFrom=now-60, validUntil=now+3600,
                   cloneUrl="https://git.invalid/fixture/deploy.git",
                   dockerUrl="https://archive.invalid/docker", dockerSha256="a"*64,
                   containerdUrl="https://archive.invalid/runtime", containerdSha256="b"*64)
    return dict(contract="ouf.a5-seed.v1", profile="site", profileSha256=sha(normalize(profile)),
                manifest="manifest", facts=facts, binding=binding,
                **({"macAddresses": macs} if len(macs) > 1 else {}))


def compile_one(root, ctx, host=None, scripts=None):
    path = root / "context"
    path.write_bytes(c4_bytes(ctx))
    with patch.object(seed, "HERE", scripts or snapshot(root / "payload")):
        return seed.compile_host(path, sha(ctx), host or ctx["binding"]["hostId"])


def contents(vm):
    data = base64.b64decode(vm["userData"])
    assert hashlib.sha256(data).hexdigest() == vm["userDataSha256"]
    cloud = json.loads(data.removeprefix(b"#cloud-config\n"))
    files = {Path(f["path"]).name: base64.b64decode(f["content"]) for f in cloud["write_files"]}
    return cloud, json.loads(files["seed.json"])


class Projection(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_debian_pins_preserved_and_metacharacters_denied(self):
        pins = dict(openssl="3.5.10-1~deb13u1", git="1:2.47.3-0+deb13u1")
        ctx = fixture(self.root, versions=pins)
        cfg = contents(compile_one(self.root, ctx))[1]
        for k, v in pins.items():
            self.assertEqual(cfg["pins"][k], v)
        for suffix in (" ", "/", "$", ";", "|", "&", chr(96), "\n", "_"):
            policy = json.loads((self.root / "site").read_bytes())
            policy["host"] = {"paths": {"bindRoots": []}}
            policy["release"]["versions"]["openssl"] += suffix
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                seed.validate(ctx["binding"], policy, cfg["initial"])

    def test_required_time_and_mac_bound_to_host_and_batch(self):
        ctx = fixture(self.root)
        b, macs = ctx["binding"], ctx["macAddresses"]
        vm = compile_one(self.root, ctx)
        cfg = contents(vm)[1]
        self.assertEqual(vm["macAddress"], cfg["macAddress"])
        self.assertEqual(cfg["macAddress"], b["macAddress"])
        self.assertNotIn(macs["edge"], json.dumps(cfg))
        self.assertEqual(cfg["timeSyncSeconds"], 90)
        for name in ("timeSyncSeconds", "macAddress"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                compile_one(self.root, dict(ctx, binding={k: v for k, v in b.items() if k != name}))
        for table in (None, {}, dict(macs, edge=b["macAddress"]), dict(macs, core="02:00:00:00:ab:ff")):
            bad = dict(ctx, macAddresses=table)
            if table is None:
                del bad["macAddresses"]
            with self.subTest(table=table), self.assertRaises(ValueError):
                compile_one(self.root, bad)
        single = fixture(self.root, profile=v1())
        for value in (0, True, 601, "30"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                compile_one(self.root, dict(single, binding=dict(single["binding"], timeSyncSeconds=value)))
        for mac in ("00:00:00:00:00:00", "03:00:00:00:ab:01", "02000000ab01",
                    "02:00:00:00:AB:01", "02:00:00:00:00", None):
            with self.subTest(mac=mac), self.assertRaises(ValueError):
                compile_one(self.root, dict(single, binding=dict(single["binding"], macAddress=mac)))

    def test_cli_reports_public_paths_only(self):
        ctx = fixture(self.root)
        path = self.root / "context"

        def rejected(context, code, field):
            path.write_bytes(c4_bytes(context))
            result = subprocess.run([sys.executable, "-I", "-B", seed.__file__, str(path),
                                     sha(context), "core"], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
            self.assertEqual(json.loads(result.stderr), dict(status="HELD", code=code, field=field))

        for key in ("address", "cidr", "macAddress", "timeSyncSeconds", "reviewKey"):
            rejected(dict(ctx, binding=dict(ctx["binding"], **{key: "SYNTHETIC_PRIVATE_INPUT"})),
                     "SEED_BINDING", "$.binding." + key)
        rejected(dict(ctx, binding=dict(ctx["binding"], SYNTHETIC_PRIVATE_INPUT=True)),
                 "SEED_BINDING", "$.binding")
        for key, path_end in (("openssl", "openssl"), ("privateLabel", "*")):
            profile = json.loads((self.root / "site").read_bytes())
            profile["release"]["versions"][key] = "3~$SYNTHETIC_PRIVATE_INPUT"
            (self.root / "site").write_bytes(c4_bytes(profile))
            rejected(ctx, "INVALID_FORMAT", "$.release.versions." + path_end)
            ctx = fixture(self.root)

    def test_v4_inline_credential_never_reaches_user_data(self):
        ctx = fixture(self.root)
        sentinel = "Bearer SYNTHETIC_SENTINEL"
        for field in ("environment", "switchName"):
            with self.subTest(field=field):
                bad = dict(ctx, binding=dict(ctx["binding"], **{field: sentinel}))
                try:
                    vm = compile_one(self.root, bad)
                except ValueError as exc:
                    self.assertNotIn(sentinel, str(exc))
                else:
                    self.assertFalse(sentinel in json.dumps(contents(vm)[1]), "credential in seed.json")
                    self.fail("credential accepted")

    def test_v4_github_credentials_rejected_before_projection(self):
        ctx = fixture(self.root)
        samples = ["gh" + kind + "_" + "Ab9" * 12 for kind in "psour"]
        samples.append("github_pat_" + "A" * 22 + "_" + "b" * 59)
        for index, value in enumerate(samples):
            with self.subTest(sample=index), self.assertRaisesRegex(ValueError, "^SEED_BINDING$"):
                compile_one(self.root, dict(ctx, binding=dict(ctx["binding"], environment=value)))
        for field in ("switchName", "dockerUrl"):
            binding = dict(ctx["binding"])
            binding[field] += "-" + samples[0]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "^SEED_BINDING$"):
                compile_one(self.root, dict(ctx, binding=binding))
        cfg = contents(compile_one(self.root, ctx))[1]["initial"]
        cfg["paths"]["runner"] += "-" + samples[1]
        with patch.object(seed, "initial_profile", return_value=cfg), patch.object(seed, "approved_scripts") as scripts:
            with self.assertRaisesRegex(ValueError, "^SEED_BINDING$"):
                compile_one(self.root, ctx)
            scripts.assert_not_called()

    def test_v5_both_payloads_pinned_and_hashed_in_signed_seed(self):
        ctx = fixture(self.root)
        scripts = snapshot(self.root / "payload")
        for name in PAYLOAD:
            with self.subTest(script=name):
                (scripts / name).write_bytes(blob(name) + b"\n# synthetic change\n")
                with self.assertRaises(ValueError):
                    compile_one(self.root, ctx, scripts=scripts)
            (scripts / name).write_bytes(blob(name).replace(b"\n", b"\r\n"))
        cloud, config = contents(compile_one(self.root, ctx, scripts=scripts))
        scripts_sent = {Path(f["path"]).name: base64.b64decode(f["content"])
                        for f in cloud["write_files"] if Path(f["path"]).name in PAYLOAD}
        self.assertEqual(scripts_sent, {name: blob(name) for name in PAYLOAD})
        self.assertEqual(config.get("scriptSha256"),
                         {name: hashlib.sha256(blob(name)).hexdigest() for name in PAYLOAD})

    def test_v5_missing_commit_never_falls_back_to_checkout(self):
        ctx = fixture(self.root, commit="b" * 40)
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            compile_one(self.root, ctx)

    def test_v2_v5_one_host_at_a_time_reproducible_without_credentials(self):
        result = []
        for host, other in (("core", "edge"), ("edge", "core")):
            ctx = fixture(self.root, host)
            vm = compile_one(self.root, ctx)
            result.append(vm)
            path = self.root / "site"
            path.write_text(json.dumps(dict(reversed(json.loads(path.read_bytes()).items()))),
                            encoding="utf-8")
            ctx["facts"].reverse()
            self.assertEqual(compile_one(self.root, ctx), vm)
            cloud, config = contents(vm)
            self.assertEqual(config["initial"]["hostId"], host)
            self.assertEqual(cloud["fqdn"], config["initial"]["dnsName"])
            self.assertEqual(cloud["runcmd"][0][-1], "boot")
            self.assertEqual(cloud["users"][0]["name"], ctx["binding"]["custodian"])
            self.assertNotIn("ssh_keys", cloud)
            for value in (other, "iam", "token", "password", "private_key", "registration"):
                self.assertNotIn(value, json.dumps(config).lower())
            with self.assertRaises(ValueError):
                compile_one(self.root, ctx, other)
        self.assertEqual([(v["cpuCount"], v["memoryGiB"], v["diskGiB"]) for v in result],
                         [(8, 8, 64), (6, 12, 80)])
        self.assertNotEqual(result[0]["userDataSha256"], result[1]["userDataSha256"])

    def test_v1_v3_all_topologies_and_iam_kinds(self):
        for profile in v3():
            for host in profile["hosts"]:
                vm = compile_one(self.root, fixture(self.root, host, profile))
                cfg = contents(vm)[1]["initial"]
                self.assertEqual(cfg["predecessor"], "ABSENT")
                self.assertEqual(cfg["paths"]["runner"], profile["hosts"][host]["paths"]["runner"])
                self.assertNotIn("modules", cfg)

    def test_v4_binding_and_pin_denials(self):
        ctx = fixture(self.root)
        for update in ({"protected": False}, {"networkAuthorized": 1}, {"validUntil": 1},
                       {"reviewKey": key(b"a")}, {"dockerSha256": ""}, {"custodian": "fixture"},
                       {"seedRoot": "/opt/../etc"}, {"sshPort": True}, {"address": "bad"},
                       {"cloneUrl": "https://synthetic@fixture.invalid/fixture/deploy"},
                       {"dockerUrl": "https://fixture.invalid/a?value=sentinel"},
                       {"registration": "sentinel"}):
            with self.subTest(field=next(iter(update))), self.assertRaises(ValueError):
                compile_one(self.root, {**ctx, "binding": {**ctx["binding"], **update}})
        with self.assertRaises(ValueError):
            seed.compile_host(self.root / "context", "a"*64, "core")
        for pin in (*guest.PACKAGES, "python", "containerd", "docker"):
            p = json.loads((self.root / "site").read_bytes())
            del p["release"]["versions"][pin]
            ctx["profileSha256"] = sha(normalize(p))
            (self.root / "site").write_bytes(c4_bytes(p))
            with self.assertRaises(seed.SeedError) as error:
                compile_one(self.root, ctx)
            self.assertEqual(error.exception.field, "$.release.versions." + pin)
            ctx = fixture(self.root)

    def test_duplicate_and_sentinel_redacted_by_cli(self):
        ctx = fixture(self.root)
        raw = b'{"binding":"SYNTHETIC_PRIVATE_INPUT",' + c4_bytes(ctx)[1:]
        path = self.root / "context"
        path.write_bytes(raw)
        run = subprocess.run([sys.executable, "-I", "-B", seed.__file__, str(path),
                              hashlib.sha256(raw).hexdigest(), "core"], capture_output=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(run.stdout)
        self.assertEqual(json.loads(run.stderr)["code"], "DUPLICATE_KEY")
        self.assertNotIn(b"SYNTHETIC", run.stderr)


LINK_DNS = b"Link 2 (uplink): 192.0.2.53\n"


def dns_rr(address, owner=b"\xc0\x0c", kind=1):
    data = ipaddress.IPv4Address(address).packed if kind == 1 else b"\x05alias\x07invalid\0"
    return owner + struct.pack("!HHIH", kind, 1, 60, len(data)) + data


def dns_reply(query, *answers, flags=0x8180):
    return (query[:2] + struct.pack("!5H", flags, 1, len(answers), 0, 0)
            + query[12:] + b"".join(answers))


# Wire fixture independent of the decoder. Offsets include the 12-byte header.
# node.invalid A, zone NS + SOA, dual-stack glue, opaque RR, PTR and OPT.
DNS_WIRE = bytes.fromhex("""
    abcd 8580 0001 0001 0002 0005
    046e6f6465 07696e76616c6964 00 0001 0001
    c00c 0001 0001 0000003c 0004 c0000201
    c011 0002 0001 0000003c 0005 026e73 c011
    c011 0006 0001 0000003c 001d c03a 04686f7374 c011
        00000001 00000e10 00000384 00093a80 0000012c
    c03a 0001 0001 0000003c 0004 c0000235
    c068 001c 0001 0000003c 0010 20010db8000000000000000000000053
    c011 0002 0001 0000003c 0003 017800
    c011 000c 0001 0000003c 0002 c03a
    00 0029 04d0 00000000 0006 000c00020000
""")

# PTR target at 175. Only completed suffixes, including the root and previous
# compression pointers, are legal, as is the NS name in RDATA at 160.
DNS_SUFFIXES = {12, 17, 25, 30, 46, 58, 61, 63, 75, 77, 82, 104, 120, 148, 160, 162, 163}


def dns_ptr_target(target):
    return DNS_WIRE[:175] + struct.pack("!H", 0xc000 | target) + DNS_WIRE[177:]


def dns_mutations():
    for stop in range(len(DNS_WIRE)):
        yield ("truncate", stop), DNS_WIRE[:stop]
    counts = (4, 6, 8, 10)
    rdlengths = (42, 56, 73, 114, 130, 158, 173, 186)
    for field in counts + rdlengths:
        value = struct.unpack_from("!H", DNS_WIRE, field)[0]
        for delta in (-1, 1):
            yield (field, delta), (DNS_WIRE[:field] + struct.pack("!H", value + delta)
                                   + DNS_WIRE[field + 2:])
    # Every record: a type outside the allowlist, or a class other than IN (OPT excepted).
    for rdlength in (40, 56, 73, 114, 130, 158, 173, 186):  # RDLENGTH of each RR
        kind = struct.unpack_from("!H", DNS_WIRE, rdlength - 8)[0]
        for other in (0, 13, 14, 15, 16, 99, 255):
            yield ("type", rdlength, other), (DNS_WIRE[:rdlength - 8] + struct.pack("!H", other)
                                              + DNS_WIRE[rdlength - 6:])
        if kind != 41:
            for cls in (0, 3, 255):
                yield ("class", rdlength, cls), (DNS_WIRE[:rdlength - 6] + struct.pack("!H", cls)
                                                 + DNS_WIRE[rdlength - 4:])
    for target in range(1 << 14):
        if target not in DNS_SUFFIXES:
            yield ("pointer", target), dns_ptr_target(target)


def dns_socket(test, reply):
    """Connected datagrams and length-prefixed streams, with fragmented TCP reads."""
    factory = test.enterContext(patch.object(socket, "socket"))
    connections = []

    def connect(family, kind):
        test.assertEqual(family, socket.AF_INET)
        sock = MagicMock()
        sock.__enter__.return_value = sock
        connections.append(sock)
        stream = kind == socket.SOCK_STREAM
        pending = bytearray()

        def send(data):
            if stream:
                test.assertEqual(int.from_bytes(data[:2], "big"), len(data) - 2)
                data = data[2:]
            response = reply(data, stream)
            if stream:
                pending.extend(struct.pack("!H", len(response)))
            pending.extend(response)

        def receive(size):
            count = min(3, size) if stream else size
            chunk = bytes(pending[:count])
            del pending[:count]
            return chunk

        sock.sendall.side_effect = send
        sock.recv.side_effect = receive
        return sock

    factory.side_effect = connect
    return connections


class DirectDNS(unittest.TestCase):
    def setUp(self):
        self.run = MagicMock(return_value=LINK_DNS)
        self.inventory = MagicMock(return_value=c4_bytes([
            dict(ifname="uplink", addr_info=[dict(local="192.0.2.1"), dict(local="2001:db8::1")]),
            dict(ifname="docker0", addr_info=[dict(local="198.51.100.1")]),
            dict(ifname="other", addr_info=[dict(local="fe80::1")])]))

        def commands(*args, timeout):
            if args[0] == "ip":
                self.assertEqual(args, ("ip", "-j", "addr", "show"))
                return self.inventory(timeout=timeout)
            return self.run(*args, timeout=timeout)

        self.enterContext(patch.object(guest, "run", side_effect=commands))
        self.file = self.enterContext(patch.object(Path, "read_text", autospec=True, side_effect=FileNotFoundError))
        self.enterContext(patch.object(socket, "getaddrinfo", side_effect=AssertionError))
        self.address = "192.0.2.1"
        self.good = dns_rr(self.address)
        self.reply = lambda query, tcp: dns_reply(query, self.good)
        self.connections = dns_socket(self, lambda query, tcp: self.reply(query, tcp))

    def check_dns(self):
        guest.check_dns("node.invalid", self.address, "uplink", 7)

    def test_compressed_wire_and_mutations_udp_and_tcp(self):
        # Pin the ID so even short prefixes are exact. Stub only the transport
        # for the 14-bit sweep. The socket tests also cover fragmented reads.
        def exchange(server, query, deadline, *, tcp=False):
            if use_tcp and not tcp:
                return dns_reply(query, flags=0x8380)
            return packet

        self.enterContext(patch.object(guest, "dns_exchange", exchange))
        self.enterContext(patch.object(guest, "dns_servers", lambda *_: [None]))
        self.enterContext(patch.object(guest.secrets, "token_bytes", lambda _: DNS_WIRE[:2]))
        for use_tcp in (False, True):
            for mutation, packet in dns_mutations():
                with self.subTest(tcp=use_tcp, mutation=mutation), \
                        self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                    self.check_dns()

    def test_all_previous_suffixes_over_datagrams_and_fragmented_tcp(self):
        def reply(q, tcp):
            if use_tcp and not tcp:
                return dns_reply(q, flags=0x8380)
            return q[:2] + dns_ptr_target(target)[2:]

        self.reply = reply
        for use_tcp in (False, True):
            for target in sorted(DNS_SUFFIXES):
                with self.subTest(tcp=use_tcp, target=target):
                    self.check_dns()

    def test_invalid_authority_names_udp_and_tcp(self):
        def reply(q, tcp):
            if use_tcp and not tcp:
                return dns_reply(q, flags=0x8380)
            rr = owner + struct.pack("!HHIH", kind, 1, 60, len(data)) + data
            return (q[:2] + struct.pack("!5H", 0x8180, 1, 1, 1, 0)
                    + q[12:] + self.good + rr)

        self.reply = reply
        ns = b"\xc0\x11"
        soa = ns * 2 + bytes(20)
        for use_tcp in (False, True):
            owner, kind, data = b"\xc0\x1a", 2, ns  # QTYPE starts at 26
            with self.subTest(tcp=use_tcp, owner=owner), \
                    self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                self.check_dns()
            owner = ns
            for kind in (2, 5, 12, 6):
                samples = [b"", b"\xc0", b"\xff\xff", b"\xc0\x1a", b"\x01x\xc0\x3a",
                           b"\x40" + b"x"*64 + b"\0", b"\x80", ns + b"\0"]
                if kind == 5:
                    samples.append(ns)  # Even a complete alias violates seed policy.
                elif kind == 6:
                    samples = [soa[:-1], soa + b"x", ns + b"\xc0\x1a" + bytes(20)]
                for data in samples:
                    with self.subTest(tcp=use_tcp, kind=kind, data=data), \
                            self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                        self.check_dns()

    def test_expanded_name_limit_and_compressed_suffixes(self):
        def reply(q, tcp):
            rr = b"\xc0\x11" + struct.pack("!HHIH", 2, 1, 60, len(data)) + data
            return q[:2] + struct.pack("!5H", 0x8180, 1, 1, 1, 0) + q[12:] + self.good + rr

        self.reply = reply
        for length in (53, 54):
            # 3 * 64 + (1 + length) + 9 bytes for invalid.
            data = (b"\x3f" + b"a"*63)*3 + bytes([length]) + b"b"*length + b"\xc0\x11"
            with self.subTest(length=length), (nullcontext() if length == 53 else
                                              self.assertRaisesRegex(guest.Held, "^SEED_DNS$")):
                self.check_dns()

    def test_question_must_itself_be_a_valid_name(self):
        for name in (b"\xc0\x0c", b"\x40" + b"x"*64 + b"\0", b"\x04node\0\0"):
            query = DNS_WIRE[:2] + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + name + b"\0\1\0\1"
            packet = dns_reply(query, dns_rr(self.address, b"\x04node\x07invalid\0"))
            with self.subTest(name=name), self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                guest.dns_answers(packet, query, [b"node", b"invalid"])
        with self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
            guest.check_dns(".".join(["a"*63]*4), self.address, "uplink", 7)
        self.run.assert_not_called()

    def test_numeric_server_and_direct_question_without_nss_or_resolved_query(self):
        self.check_dns()
        self.run.assert_called_once()
        self.assertEqual(self.run.call_args.args, ("resolvectl", "dns", "uplink"))
        self.file.assert_not_called()
        sock, = self.connections
        sock.connect.assert_called_once_with(("192.0.2.53", 53))
        question, = sock.sendall.call_args.args
        self.assertEqual(question[2:], struct.pack("!5H", 0x0100, 1, 0, 0, 0)
                         + b"\x04node\x07invalid\0\0\1\0\1")

    def test_exact_address_set_and_owner(self):
        for records in ((self.good, self.good), (dns_rr(self.address, b"\x04NODE\xc0\x11"),)):
            self.reply = lambda q, tcp: dns_reply(q, *records)
            self.check_dns()
        other = dns_rr("192.0.2.2")
        for records in ((), (other,), (self.good, other), (dns_rr(None, kind=5), self.good),
                        (dns_rr(self.address, b"\x05other\x07invalid\0"),)):
            self.reply = lambda q, tcp: dns_reply(q, *records)
            with self.subTest(records=records), self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                self.check_dns()

    def test_invalid_header_question_compression_and_lengths(self):
        for alter in (lambda q: dns_reply(q, self.good, flags=0x8183),
                      lambda q: dns_reply(q, self.good, flags=0x0100),
                      lambda q: dns_reply(bytes([q[0] ^ 1]) + q[1:], self.good),
                      lambda q: dns_reply(q.replace(b"node", b"else"), self.good),
                      lambda q: dns_reply(q[:-3] + b"\x1c\0\1", self.good),
                      lambda q: dns_reply(q, dns_rr(self.address, bytes([192, len(q)]))),
                      lambda q: dns_reply(q, dns_rr(self.address, b"\xff\xff")),
                      lambda q: dns_reply(q, self.good)[:-1],
                      lambda q: dns_reply(q, self.good) + b"x",
                      lambda q: b"\0"):
            self.reply = lambda q, tcp: alter(q)
            with self.subTest(line=alter.__code__.co_firstlineno), self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                self.check_dns()

    def test_truncated_udp_retries_same_question_over_tcp(self):
        self.reply = lambda q, tcp: dns_reply(q, self.good) if tcp else dns_reply(q, flags=0x8380)
        self.check_dns()
        udp, tcp = self.connections
        self.assertEqual(udp.connect.call_args, tcp.connect.call_args)
        self.assertEqual(udp.sendall.call_args.args[0], tcp.sendall.call_args.args[0][2:])
        self.reply = lambda q, tcp: dns_reply(q, flags=0x8380)
        with self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
            self.check_dns()

    def test_bad_udp_counts_cannot_be_hidden_by_tcp_retry(self):
        self.reply = lambda q, tcp: (dns_reply(q, self.good) if tcp else
                                     dns_reply(q, self.good, flags=0x8380)[:-1])
        with self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
            self.check_dns()
        self.assertEqual(len(self.connections), 1)

    def test_missing_servers(self):
        for raw in (b"", b"Link 2 (uplink):", b"Link 2 (uplink): invalid", FileNotFoundError()):
            self.run.side_effect = [raw]
            with self.subTest(raw=raw), self.assertRaisesRegex(guest.Held, "^SEED_DNS_UNAVAILABLE$"):
                self.check_dns()
        self.assertFalse(self.connections)

    def test_all_local_resolvers_rejected_before_socket(self):
        with patch.object(socket, "if_nametoindex", return_value=2, create=True):
            for ip in ("192.0.2.1", "::ffff:192.0.2.1", "198.51.100.1", "2001:db8::1",
                       "fe80::1%uplink", "127.0.0.53", "::1", "::ffff:127.0.0.1"):
                self.run.return_value = b"Link 2 (uplink): " + ip.encode()
                with self.subTest(ip=ip), self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                    self.check_dns()
        self.assertFalse(self.connections)

    def test_local_resolver_in_fallback(self):
        self.run.side_effect = FileNotFoundError
        self.file.side_effect = None
        self.file.return_value = "nameserver 198.51.100.1\n"
        with self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
            self.check_dns()
        self.assertFalse(self.connections)

    def test_inventory_failure_cannot_authorize_dns(self):
        for result in (FileNotFoundError(), b"invalid", b"[]", b"[{}]"):
            self.inventory.side_effect = [result]
            with self.subTest(result=result), self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                self.check_dns()
        self.assertFalse(self.connections)

    def test_fallback_only_numeric_nameservers(self):
        self.run.side_effect = subprocess.CalledProcessError(1, "resolvectl")
        self.file.side_effect = None
        self.file.return_value = "nameserver invalid\nsearch site.invalid\nnameserver 192.0.2.54 # uplink\n"
        self.check_dns()
        self.assertEqual(self.file.call_args.args[0], Path("/run/systemd/resolve/resolv.conf"))
        sock, = self.connections
        sock.connect.assert_called_once_with(("192.0.2.54", 53))

    def test_timeout_budget_and_failover(self):
        self.run.return_value = b"Link 2 (uplink): 192.0.2.53 192.0.2.54 192.0.2.53"

        def timeout(query, tcp):
            raise TimeoutError

        self.reply = timeout
        with self.assertRaisesRegex(guest.Held, "^SEED_DNS_UNAVAILABLE$"):
            self.check_dns()
        self.assertEqual(len(self.connections), 2)
        for sock in self.connections:
            self.assertTrue(0 < sock.settimeout.call_args.args[0] <= 7)
        self.reply = lambda q, tcp: timeout(q, tcp) if len(self.connections) == 3 else dns_reply(q, self.good)
        self.check_dns()
        self.connections[-1].connect.assert_called_once_with(("192.0.2.54", 53))

    def test_bad_reply_stops_before_next_server(self):
        self.run.return_value = b"Link 2 (uplink): 192.0.2.53 192.0.2.54"
        self.reply = lambda q, tcp: dns_reply(q, dns_rr("192.0.2.2"))
        with self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
            self.check_dns()
        self.assertEqual(len(self.connections), 1)

    def test_server_discovery_and_tcp_share_monotonic_deadline(self):
        now = 0

        def discovery(*args, timeout):
            nonlocal now
            self.assertEqual(timeout, 7)
            now += 2
            return LINK_DNS

        def answer(q, tcp):
            nonlocal now
            if tcp:
                raise TimeoutError
            now += 3
            return dns_reply(q, flags=0x8380)

        self.run.side_effect = discovery
        self.reply = answer
        with patch.object(guest.time, "monotonic", side_effect=lambda: now), \
                self.assertRaisesRegex(guest.Held, "^SEED_DNS_UNAVAILABLE$"):
            self.check_dns()
        udp, tcp = self.connections
        self.assertEqual(udp.settimeout.call_args_list[0].args, (5,))
        self.assertEqual(tcp.settimeout.call_args_list[0].args, (2,))

    def test_extended_dns_error_or_malformed_additional_record(self):
        for extra in (b"\0" + struct.pack("!HHIH", 41, 4096, 1 << 24, 0),
                      b"\0" + struct.pack("!HHIH", 1, 1, 60, 1) + b"x"):
            def reply(q, tcp):
                packet = dns_reply(q, self.good)
                return packet[:10] + b"\0\1" + packet[12:] + extra

            self.reply = reply
            with self.subTest(extra=extra), self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                self.check_dns()

    def test_sections_and_edns_udp_and_tcp(self):
        def rr(kind, data):
            owner = b"\0" if kind == 41 else b"\xc0\x0c"
            return owner + struct.pack("!HHIH", kind, 4096 if kind == 41 else 1, 0, len(data)) + data

        def reply(q, tcp):
            if use_tcp and not tcp:
                return dns_reply(q, flags=0x8380)
            return (q[:2] + struct.pack("!5H", 0x8180, 1, *counts)
                    + q[12:] + self.good + extra)

        self.reply = reply
        other = dns_rr("192.0.2.2", b"\x04NODE\xc0\x11")
        option = struct.pack("!HH", 12, 2) + b"\0\0"
        for use_tcp in (False, True):
            for counts in ((2, 0, 0), (1, 1, 0), (1, 0, 1)):
                for extra in (other, rr(1, b"x"*3), rr(1, b"x"*5), rr(28, b"x"),
                              rr(28, b"x"*17), b""):
                    with self.subTest(use_tcp=use_tcp, counts=counts, extra=extra), \
                            self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                        self.check_dns()
            counts = (1, 0, 1)
            for extra in (rr(41, option + b"x"), rr(41, option[:-1]), self.good + b"x"):
                with self.subTest(use_tcp=use_tcp, extra=extra), \
                        self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                    self.check_dns()
            counts = (1, 1, 3)
            extra = (self.good + dns_rr("192.0.2.2", b"\x05other\xc0\x11")
                     + rr(28, bytes(16)) + rr(41, option * 2))
            self.check_dns()
            counts, extra = (0, 0, 2), self.good
            with self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                self.check_dns()


class RuntimeInstaller(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bash"), "requires Bash and coreutils")
    def test_install_checks_extracted_bytes_and_sync_failures(self):
        # Exercise only the local post-extraction steps in a temporary tree.
        script = (SCRIPTS / "install-docker.sh").read_text(encoding="utf-8")
        tail = script.split('tar -xzf "$runtime"\n', 1)[1]
        for prefix in ("/usr/", "/etc/", "/run/"):
            tail = tail.replace(prefix, "." + prefix)
        harness = """
docker_version=docker-test
runtime_version=runtime-test
sync() {
    echo sync >>events
    if [ "$scenario" = bad-copy ]; then : >./usr/local/bin/containerd; fi
    if [ "$scenario" = sync-error ]; then return 1; fi
    if [ "$scenario" = link-error ] && [ -f enabled ]; then return 1; fi
}
systemctl() {
    echo "$1" >>events
    if [ "$1" = enable ]; then : >enabled; fi
}
docker() {
    case "$3" in *Components*) echo "$runtime_version";; *) echo "$docker_version";; esac
}
"""
        for scenario in ("ok", "bad-copy", "sync-error", "link-error"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                for directory in ("docker", "bin", "usr/bin", "usr/local/bin", "etc/systemd/system", "run"):
                    (root / directory).mkdir(parents=True)
                expected = b""
                for binary in guest.RUNTIME_BINARIES:
                    src = "docker" if binary.parent == Path("/usr/bin") else "bin"
                    raw = binary.name.encode()
                    (root / src / binary.name).write_bytes(raw)
                    expected += f"{guest.digest(raw)}  .{binary.as_posix()}\n".encode()
                run = subprocess.run([shutil.which("bash"), "--noprofile", "--norc", "-eu"], cwd=root,
                                     input=(harness + tail).encode(), capture_output=True,
                                     env={**os.environ, "scenario": scenario})
                ready = (root / "run/a5-docker-ready").exists()
                self.assertTrue((root / "events").is_file(), run)
                events = (root / "events").read_text().splitlines()
                if scenario == "ok":
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertTrue(ready)
                    self.assertEqual(events, ["sync", "daemon-reload", "enable", "sync", "start"])
                    self.assertEqual((root / "etc/a5-runtime.sha256").read_bytes(), expected)
                    self.assertEqual(run.stdout.splitlines()[-1], guest.digest(expected).encode())
                else:
                    self.assertNotEqual(run.returncode, 0)
                    self.assertFalse(ready)
                    self.assertNotIn("start", events)
                    if scenario == "bad-copy":
                        self.assertEqual(run.returncode, 65)


class Observations(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(guest, "ROOT", root))
        self.cfg = contents(compile_one(root, fixture(root, profile=v1())))[1]

    def test_clock_pidfd_network_and_dns(self):
        cfg = self.cfg
        os_stub = SimpleNamespace(pidfd_open=lambda pid: 7, getpid=lambda: 1,
                                  close=lambda fd: self.assertEqual(fd, 7),
                                  uname=lambda: SimpleNamespace(nodename=cfg["initial"]["dnsName"]))
        self.enterContext(patch.object(guest, "os", os_stub))
        self.enterContext(patch.object(guest, "sys", SimpleNamespace(platform="linux", version_info=(3, 13, 1))))
        self.enterContext(patch.object(socket, "getaddrinfo", side_effect=AssertionError))
        addr = c4_bytes([{"ifname": "uplink", "address": cfg["macAddress"],
                          "addr_info": [{"local": cfg["address"], "prefixlen": 24}]}])
        cmd = self.enterContext(patch.object(guest, "run"))
        self.enterContext(patch.object(Path, "read_text", side_effect=FileNotFoundError))
        self.enterContext(patch.object(socket, "socket", side_effect=AssertionError))
        for responses, code in (([b"yes", b"[]"], "NETWORK"),
                                ([b"yes", addr, addr, b""], "DNS_UNAVAILABLE"),
                                ([b"yes", addr, addr, FileNotFoundError()], "DNS_UNAVAILABLE"),
                                ([b"yes", addr, addr, subprocess.CalledProcessError(1, "resolvectl")], "DNS_UNAVAILABLE"),
                                ([b"yes", addr, addr, b"invalid"], "DNS_UNAVAILABLE")):
            cmd.side_effect = responses
            with self.assertRaisesRegex(guest.Held, "^SEED_" + code + "$"):
                guest.preflight(cfg)
        os_stub.pidfd_open = lambda pid: self.fail("unsupported Python accepted")
        guest.sys.version_info = (3, 12, 1)
        with self.assertRaisesRegex(guest.Held, "SEED_PYTHON"):
            guest.preflight(cfg)

    def test_only_pinned_uplink_and_docker_default_bridge_after_provisioning(self):
        cfg = self.cfg
        os_stub = SimpleNamespace(pidfd_open=lambda pid: 7, getpid=lambda: 1, close=lambda fd: None,
                                  uname=lambda: SimpleNamespace(nodename=cfg["initial"]["dnsName"]))
        self.enterContext(patch.object(guest, "os", os_stub))
        self.enterContext(patch.object(guest, "sys", SimpleNamespace(platform="linux", version_info=(3, 13, 1))))
        subnet, internal = ipaddress.IPv4Network(cfg["cidr"]).subnets()
        cfg["cidr"] = str(subnet)
        uplink = dict(ifname="uplink", address=cfg["macAddress"],
                      addr_info=[dict(local=cfg["address"], prefixlen=25)])
        other = dict(ifname="other", addr_info=[dict(local=str(subnet[2]), prefixlen=26)])
        bridge = dict(ifname="docker0", linkinfo=dict(info_kind="bridge"),
                      addr_info=[dict(local=str(internal[1]), prefixlen=25)])
        docker = dict(Name="bridge", Driver="bridge", Scope="local",
                      Options={"com.docker.network.bridge.name": "docker0",
                               "com.docker.network.bridge.default_bridge": "true"},
                      IPAM=dict(Config=[dict(Subnet=str(internal), Gateway=str(internal[1]))]))
        cmd = self.enterContext(patch.object(guest, "run"))
        link = c4_bytes([uplink])
        for extra in (other, bridge):
            cmd.side_effect = [b"yes", c4_bytes([uplink, extra]), link]
            with self.subTest(boot=extra["ifname"]), self.assertRaisesRegex(guest.Held, "SEED_NETWORK"):
                guest.preflight(cfg)
        good = dns_rr(cfg["address"])
        dns_socket(self, lambda query, tcp: dns_reply(query, *answers))
        local = [(0, 0, 0, 0, (ip, 0)) for ip in (cfg["address"], str(internal[1]))]
        with patch.object(socket, "getaddrinfo", return_value=local) as nss:
            for saved, network in ((None, [c4_bytes([uplink]), link]),
                                   ("uplink", [c4_bytes([bridge, uplink]), link, c4_bytes([docker])])):
                answers = [good]
                cmd.side_effect = [b"yes", *network, LINK_DNS, c4_bytes([uplink, bridge])]
                self.assertEqual(guest.preflight(cfg, saved), "uplink")
                self.assertEqual(cmd.call_args.args, ("ip", "-j", "addr", "show"))
                for answers in ([good, dns_rr(internal[1])], [dns_rr(subnet[2])]):
                    cmd.side_effect = [b"yes", *network, LINK_DNS, c4_bytes([uplink, bridge])]
                    with self.assertRaisesRegex(guest.Held, "^SEED_DNS$"):
                        guest.preflight(cfg, saved)
            nss.assert_not_called()
        for mac in (None, "02:00:00:00:ab:ff"):
            cmd.side_effect = [b"yes", link, c4_bytes([dict(uplink, address=mac)])]
            with self.assertRaisesRegex(guest.Held, "^SEED_MAC$"):
                guest.preflight(cfg)
        for invalid in (dict(docker, Driver="other"), dict(docker, Options={}),
                        dict(docker, IPAM={"Config": []})):
            cmd.side_effect = [b"yes", c4_bytes([bridge, uplink]), link, c4_bytes([invalid])]
            with self.assertRaisesRegex(guest.Held, "SEED_NETWORK"):
                guest.preflight(cfg, "uplink")
        for interfaces in ([uplink, other], [uplink, dict(other, addr_info=[dict(local=str(subnet[2]), prefixlen=25)])],
                           [dict(uplink, ifname="other")], [uplink, dict(bridge, linkinfo={})],
                           [uplink, dict(bridge, ifname="br-extra")],
                           [uplink, dict(bridge, addr_info=[dict(local=str(internal[2]), prefixlen=25)])],
                           [uplink, bridge, other], [dict(uplink, addr_info=uplink["addr_info"] + other["addr_info"])]):
            cmd.side_effect = [b"yes", c4_bytes(interfaces), link, c4_bytes([docker])]
            with self.subTest(names=[i["ifname"] for i in interfaces]), self.assertRaisesRegex(guest.Held, "SEED_NETWORK"):
                guest.preflight(cfg, "uplink")

    def test_pinned_packages_runtime_and_cloud_failure(self):
        pins = self.cfg["pins"]
        missing = None
        component = {"Name": "containerd", "Version": "v" + pins["containerd"]}

        def observe(binary, *args):
            if binary == "dpkg-query":
                return pins[args[-1]].encode()
            if binary == missing:
                raise FileNotFoundError
            if binary == "docker":
                return c4_bytes({"Client": {"Version": pins["docker"]},
                                 "Server": {"Version": pins["docker"], "Components": [component]}})
        with patch.object(guest, "run", side_effect=observe):
            guest.tools(self.cfg)
            for missing in ("git", "gh", "openssl", "sudo", "visudo", "nsenter", "docker"):
                with self.assertRaises(FileNotFoundError):
                    guest.tools(self.cfg)
            missing = None
            component["Version"] = "other"
            with self.assertRaisesRegex(guest.Held, "SEED_RUNTIME"):
                guest.tools(self.cfg)
        with patch.object(Path, "is_file", return_value=True), \
                patch.object(guest, "run", side_effect=subprocess.CalledProcessError(2, "cloud-init")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                guest.cloud_ready()
            self.assertEqual(run.call_args.args[:2], ("cloud-init", "status"))
        with patch.object(Path, "is_file", return_value=True), patch.object(guest, "run") as run:
            run.return_value = c4_bytes(dict(status="done", errors=["synthetic"]))
            with self.assertRaisesRegex(guest.Held, "SEED_CLOUD"):
                guest.cloud_ready()
            run.return_value = c4_bytes(dict(status="done", errors=[]))
            guest.cloud_ready()

    def test_clone_head_and_blob_checked_before_execution(self):
        clone = self.root / "clone"
        (clone / ".git").mkdir(parents=True)
        (clone / "scripts").mkdir()
        (clone / "scripts/install-ouf-a2.py").write_bytes(b"synthetic")
        cfg = self.cfg["initial"]
        cfg["paths"]["rootClone"] = str(clone)
        replies = [cfg["deployCommit"].encode(), self.cfg["cloneUrl"].encode(), b"synthetic", b""]
        with patch.object(guest, "trusted"), patch.object(guest, "read", return_value=cfg), \
                patch.object(guest, "run") as git:
            git.side_effect = replies
            guest.verify_clone(self.cfg)
            for index in range(len(replies)):
                altered = replies.copy()
                altered[index] = b"other"
                git.side_effect = altered
                with self.assertRaisesRegex(guest.Held, "SEED_CLONE"):
                    guest.verify_clone(self.cfg)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "local OpenSSH required")
    def test_public_synthetic_signature_and_tampered_message(self):
        # Public vector only. No signing material or GitHub call in the test.
        self.cfg["reviewKey"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINrDHryhWdKD+DQf2Q1/oc2Vv17Mq2V/eVJmLmflavvj"
        sig = b"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg2sMevKFZ0oP4NB/ZDX+hzZW/XsyrZX95
UmYuZ+Vq++MAAAAOb3VmLWEyLWluaXRpYWwAAAAAAAAABnNoYTUxMgAAAFMAAAALc3NoLWVkMjU1
MTkAAABAofkokizXYowB30JP/qSHV4v4B5GycFbes50D6e9Oz6F/SSqWikwCDpYRjTQEBjO0k/CE
eP2Bfw1MClTtQKuYDA==
-----END SSH SIGNATURE-----
"""
        planned = dict(plannedAt=1, phase="plan", planSha256="a"*64, hostId="core")
        proof = dict(planned, phase="apply", decision="approved", runAttempt=1, repository="fixture/deploy",
                     protected=True, environmentId=12, environment="fixture", reviewerId=13, runId=14,
                     jobId=15, approvedAt=2, expiresAt=4)
        envelope = dict(review=proof, signature=base64.b64encode(sig).decode())
        keygen = shutil.which("ssh-keygen")

        def verify(command, *args, data):
            self.assertEqual(command, "ssh-keygen")
            return subprocess.run([keygen, *args], input=data, capture_output=True, check=True)
        with patch.object(guest.time, "time", return_value=3), patch.object(guest, "run", verify):
            self.assertEqual(guest.review(self.cfg, planned, c4_bytes(envelope)), envelope)
            proof["jobId"] += 1
            with self.assertRaises(subprocess.CalledProcessError):
                guest.review(self.cfg, planned, c4_bytes(envelope))


class Guest(unittest.TestCase):
    def setUp(self):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.cfg = contents(compile_one(root, fixture(root, profile=v1())))[1]
        self.cfg["seedRoot"] = str(root)
        snapshot(root)
        self.journal = root / "journal"
        self.journal.mkdir()
        self.cfg["initial"]["paths"]["journal"] = str(self.journal)
        (root / "seed.json").write_bytes(c4_bytes(self.cfg))
        self.initial = self.cfg["initial"]
        details = {k: self.initial[k] for k in ("installationId", "revision", "hostId", "a2Ref",
                   "seedRef", "profileSha256", "manifestSha256", "factsSha256", "deployCommit", "runnerName")}
        modes = {"/opt/ouf-a2/lock": "0o600", "/opt/ouf-a2/profile.json": "0o600",
                 "/usr/local/sbin/ouf-a2": "0o755", "/etc/sudoers.d/ouf-a2": "0o440"}
        details.update(step="06", operation="a2-initial", phase="plan", status="PLANNED", attempt=1,
                       operations=["bootstrap-check"], configSha256=sha(self.initial),
                       preconditionsSha256="a"*64, root=dict(path="/opt/ouf-a2", action="create",
                           before=None, after=dict(uid=0, mode="0o700")),
                       files={path: dict(action="create", before=None, after=dict(mode=mode, sha256="a"*64))
                              for path, mode in modes.items()})
        self.plan = {**details, "planSha256": sha(details)}
        self.enterContext(patch.object(guest, "ROOT", root))
        self.enterContext(patch.object(guest, "locked", return_value=nullcontext()))
        self.enterContext(patch.object(guest, "generation", return_value="a"*32))
        self.enterContext(patch.object(guest, "trusted"))
        self.enterContext(patch.object(guest, "sync_directory"))
        self.syncs = self.enterContext(patch.object(guest.os, "sync", create=True))
        self.a2_root = Path(self.plan["root"]["path"])
        self.closure = root / "a2" / "a2-initial-00000001.closed.json"
        self.closure.parent.mkdir()

        def read_private(path):
            if path.parent == self.a2_root:
                path = self.closure.parent / path.name
            return guest.decode(path.read_bytes())

        self.private_dir = self.enterContext(patch.object(guest, "private_journal"))
        self.enterContext(patch.object(guest, "private_record", side_effect=read_private))
        self.real_preflight = guest.preflight
        for name in ("preflight", "check_network", "prepare", "tools", "verify_clone", "cloud_ready", "run"):
            setattr(self, name, self.enterContext(patch.object(guest, name)))
        self.preflight.return_value = "uplink"
        self.run.return_value = c4_bytes(dict(status="running", errors=[]))
        self.native = self.enterContext(patch.object(guest, "native", side_effect=self.invoke))
        self.manifest = root / "runtime.sha256"
        self.binaries = [root / name for name in ("docker", "containerd")]
        for path in self.binaries:
            path.write_bytes(path.name.encode())
        self.manifest.write_bytes(b"".join(
            f"{guest.digest(path.read_bytes())}  {path.as_posix()}\n".encode() for path in self.binaries))
        self.prepare.return_value = guest.digest(self.manifest.read_bytes())
        self.enterContext(patch.object(guest, "RUNTIME_MANIFEST", self.manifest, create=True))
        self.enterContext(patch.object(guest, "RUNTIME_BINARIES", self.binaries, create=True))

    def test_failed_install_keeps_only_reservation_and_never_replays(self):
        self.prepare.side_effect = subprocess.CalledProcessError(1, "install-docker")
        with self.assertRaises(subprocess.CalledProcessError):
            guest.execute("boot")
        self.assertFalse((self.root / "boot.json").exists())
        self.assertFalse((self.root / "plan.json").exists())
        with self.assertRaisesRegex(guest.Held, "^SEED_INCOMPLETE$"):
            guest.execute("boot")
        self.prepare.assert_called_once()

    def test_record_makes_earlier_effects_durable_first(self):
        # Banco 15/12 R1/R2: a forced reset left a valid plan over a zero-byte clone.
        order = []
        self.syncs.side_effect = lambda: order.append("sync")
        real = Path.open
        def opened(path, *args, **kwargs):
            order.append("open " + path.name)
            return real(path, *args, **kwargs)
        with patch.object(Path, "open", opened):
            guest.record("probe.json", {"a": 1})
        self.assertEqual(order[:2], ["sync", "open probe.json"])

    def test_execute_syncs_before_preflight(self):
        order = []
        self.syncs.side_effect = lambda: order.append("sync")
        with patch.object(guest, "locked", side_effect=lambda: order.append("lock") or nullcontext()), \
             patch.object(guest, "read", side_effect=guest.Held("STOP")):
            with self.assertRaises(guest.Held):
                guest.execute("status")
        self.assertEqual(order[:2], ["sync", "lock"])

    def test_damaged_binary_before_boot_record(self):
        self.binaries[0].write_bytes(b"")
        with self.assertRaisesRegex(guest.Held, "^SEED_RUNTIME_DIGEST$"):
            guest.execute("boot")
        self.assertFalse((self.root / "boot.json").exists())
        self.native.assert_not_called()

    def test_boot_cannot_adopt_changed_installer_pin(self):
        self.prepare.return_value = "0"*64
        with self.assertRaisesRegex(guest.Held, "^SEED_RUNTIME_DIGEST$"):
            guest.execute("boot")
        self.assertFalse((self.root / "boot.json").exists())

    def test_torn_boot_after_intent_is_uncertain(self):
        guest.execute("boot")
        guest.execute("apply", self.proof())
        (self.root / "boot.json").write_bytes(b"{")
        with self.assertRaisesRegex(guest.Held, "^SEED_UNCERTAIN$"):
            guest.execute("status")
        self.prepare.assert_called_once()

    def test_runtime_drift_before_review_and_after_consumption(self):
        guest.execute("boot")
        binary = self.binaries[1]
        original = binary.read_bytes()
        for consumed in (False, True):
            if consumed:
                guest.execute("apply", self.proof())
            binary.write_bytes(original[:2])
            self.preflight.reset_mock()
            for mode in ("boot", "status", "apply"):
                with self.subTest(consumed=consumed, mode=mode), \
                        self.assertRaisesRegex(guest.Held, "^SEED_RUNTIME_DIGEST$"):
                    guest.execute(mode)
            self.preflight.assert_not_called()
            self.prepare.assert_called_once()
            self.assertEqual(self.native.call_count, 1 + consumed)
            binary.write_bytes(original)

    def test_manifest_cannot_repin_modified_binary_or_drop_entry(self):
        guest.execute("boot")
        old = self.manifest.read_bytes()
        binary = self.binaries[0]
        pin = guest.digest(binary.read_bytes()).encode()
        binary.write_bytes(b"changed")
        for raw in (old.replace(pin, guest.digest(b"changed").encode()), old.split(b"\n", 1)[1], None):
            if raw is None:
                self.manifest.unlink()
            else:
                self.manifest.write_bytes(raw)
            with self.assertRaisesRegex(guest.Held, "^SEED_RUNTIME_DIGEST$"):
                guest.execute("status")

    def test_installer_guards_both_units_and_syncs_before_ready(self):
        script = (SCRIPTS / "install-docker.sh").read_text(encoding="utf-8")
        self.assertEqual(script.count("ExecCondition=/usr/bin/sha256sum"), 2)
        first_sync = script.index("sync -f")
        self.assertLess(script.index("cat >/etc/systemd/system/docker.service"), first_sync)
        self.assertLess(first_sync, script.index("systemctl enable"))
        self.assertLess(script.index("systemctl enable"), script.rindex("sync -f"))
        self.assertLess(script.rindex("sync -f"), script.index("systemctl start"))
        self.assertLess(script.index("systemctl start"), script.index("/run/a5-docker-ready"))

    def invoke(self, seed, mode, digest=None):
        if mode == "plan":
            return self.plan
        self.assertTrue((self.root / "intent.json").exists())
        self.assertEqual(digest, self.plan["planSha256"])
        receipt = guest.private_record(self.journal / f"a2-review-{digest}.json")
        self.assertEqual(receipt["contract"], "ouf.a2-initial-review.v1")
        self.assertEqual(receipt["planSha256"], digest)
        result = {k: v for k, v in self.plan.items() if k not in ("files", "root", "phase", "status")}
        stamp = "2000-01-01T00:00:00+00:00"
        intent = dict(plan=self.plan, review=receipt, startedAt=stamp)
        result.update(status="VERIFIED", phase="apply", readback="VERIFIED", startedAt=stamp,
                      finishedAt=stamp, durationMs=0, intentSha256=sha(intent),
                      runId=14, runAttempt=1, jobId=15, reviewRef=receipt["reviewRef"])
        (self.journal / "a2-initial-00000001.intent.json").write_bytes(c4_bytes(intent))
        (self.journal / "a2-initial-00000001.result.json").write_bytes(c4_bytes(result))
        self.write_closure(result)
        return result

    def write_closure(self, result):
        self.closure.write_bytes(c4_bytes(dict(attempt=1, receiptSha256=sha(result))))

    def proof(self, **changes):
        review = dict(guest.read("planned.json"), phase="apply", decision="approved", runAttempt=1,
                      repository=self.initial["runnerRepository"], protected=True, environment="fixture",
                      environmentId=12, reviewerId=13, runId=14, jobId=15, approvedAt=int(time.time()),
                      expiresAt=self.cfg["validUntil"])
        return c4_bytes(dict(review={**review, **changes}, signature="YWJj"))

    def test_v6_reboot_before_review_and_after_verified(self):
        self.assertEqual(guest.execute("boot"), {"status": "AWAITING_REVIEW"})
        first = guest.execute("status")
        self.assertEqual(first["uplink"], "uplink")
        self.assertEqual(first["seedSha256"], sha(self.cfg))
        self.assertEqual(first.get("scriptSha256"), self.cfg["scriptSha256"])
        self.preflight.assert_called_with(self.cfg, "uplink")
        guest.execute("boot")
        self.assertEqual(first, guest.execute("status"))
        self.prepare.assert_called_once()
        self.native.assert_called_once()
        self.assertEqual(guest.execute("apply", self.proof()), {"readback": "VERIFIED"})
        self.assertEqual(self.run.call_args.args[:3], ("ssh-keygen", "-Y", "verify"))
        intent = guest.read("intent.json")
        self.assertEqual(intent["previousReceiptSha256"], sha(first))
        self.assertEqual(guest.read("verified.json")["previousReceiptSha256"], sha(intent))
        with patch.object(guest.time, "time", return_value=self.cfg["validUntil"] + 1):
            for mode in ("boot", "apply"):
                with self.assertRaisesRegex(guest.Held, "SEED_CONSUMED"):
                    guest.execute(mode, self.proof())
        self.assertEqual(self.native.call_count, 2)

    def test_boot_refuses_failed_cloud_before_preflight_or_writes(self):
        for result in (c4_bytes(dict(status="error", errors=["synthetic"])),
                       subprocess.CalledProcessError(1, "cloud-init"),
                       c4_bytes(dict(status="done", errors=["synthetic"]))):
            self.run.side_effect = [result]
            with self.subTest(result=result), self.assertRaisesRegex(guest.Held, "^SEED_CLOUD$"):
                guest.execute("boot")
            self.assertEqual(self.run.call_args.args, ("cloud-init", "status", "--format", "json"))
            self.preflight.assert_not_called()
            self.assertFalse((self.root / "boot.json").exists())
            self.prepare.assert_not_called()
            self.native.assert_not_called()

    def test_boot_during_runcmd_and_clean_reboot(self):
        self.assertEqual(guest.execute("boot"), {"status": "AWAITING_REVIEW"})
        self.run.assert_called_once_with("cloud-init", "status", "--format", "json")
        self.run.return_value = c4_bytes(dict(status="done", errors=[]))
        self.assertEqual(guest.execute("boot"), {"status": "AWAITING_REVIEW"})
        self.prepare.assert_called_once()
        self.cloud_ready.assert_not_called()

    def test_ntp_timeout_then_cloud_error_blocks_manual_boot(self):
        self.preflight.side_effect = guest.Held("SEED_TIME")
        with self.assertRaisesRegex(guest.Held, "^SEED_TIME$"):
            guest.execute("boot")
        self.run.return_value = c4_bytes(dict(status="error", errors=["runcmd"]))
        with self.assertRaisesRegex(guest.Held, "^SEED_CLOUD$"):
            guest.execute("boot")
        self.preflight.assert_called_once()
        self.assertFalse((self.root / "boot.json").exists())
        self.prepare.assert_not_called()

    def test_ntp_budget_and_dns_in_boot_status_apply(self):
        self.cfg["timeSyncSeconds"] = 5
        (self.root / "seed.json").write_bytes(c4_bytes(self.cfg))
        self.preflight.side_effect = self.real_preflight
        self.check_network.return_value = "uplink"
        now = 0
        deadline = self.cfg["timeSyncSeconds"]
        sync_at = None

        def sleep(delay):
            nonlocal now
            now += delay
            self.assertLessEqual(now, deadline)

        def query(*args, timeout=None, data=b""):
            if args[0] == "cloud-init":
                return c4_bytes(dict(status="running", errors=[]))
            if args[0] == "timedatectl":
                self.assertGreater(timeout, 0)
                self.assertEqual(timeout, deadline - now)
                return b"yes" if sync_at is not None and now >= sync_at else b"no"
            if args[0] == "ssh-keygen":
                return b""
            if args[0] == "ip":
                return c4_bytes([dict(addr_info=[dict(local=self.cfg["address"])])])
            self.assertEqual(args, ("resolvectl", "dns", "uplink"))
            self.assertTrue(0 < timeout <= self.cfg["timeSyncSeconds"])
            return LINK_DNS

        self.run.side_effect = query
        sockets = dns_socket(self, lambda q, tcp: dns_reply(q, dns_rr(self.cfg["address"])))
        self.enterContext(patch.object(guest, "sys", SimpleNamespace(platform="linux", version_info=(3, 13, 1))))
        self.enterContext(patch.object(guest.os, "pidfd_open", return_value=7, create=True))
        self.enterContext(patch.object(guest.os, "close"))
        self.enterContext(patch.object(socket, "getaddrinfo", side_effect=AssertionError))
        self.enterContext(patch.object(guest.os, "uname", create=True,
                                       return_value=SimpleNamespace(nodename=self.initial["dnsName"])))
        self.enterContext(patch.object(guest.time, "monotonic", side_effect=lambda: now))
        self.enterContext(patch.object(guest.time, "sleep", side_effect=sleep))
        with self.assertRaisesRegex(guest.Held, "^SEED_TIME$"):
            self.real_preflight(self.cfg)
        self.assertEqual(now, 5)
        self.assertFalse((self.root / "boot.json").exists())
        self.prepare.assert_not_called()
        with self.assertRaisesRegex(guest.Held, "SEED_NOT_PLANNED"):
            guest.execute("apply", b"blind")
        deadline = now + self.cfg["timeSyncSeconds"]
        sync_at = now + 3
        self.assertEqual(guest.execute("boot"), {"status": "AWAITING_REVIEW"})
        self.assertEqual(now, sync_at)
        deadline = now + self.cfg["timeSyncSeconds"]
        self.assertEqual(guest.execute("status")["uplink"], "uplink")
        self.assertEqual(guest.execute("apply", self.proof()), {"readback": "VERIFIED"})
        self.prepare.assert_called_once()
        self.assertEqual(len(sockets), 3)
        self.assertEqual(sum(call.args[0] == "resolvectl" for call in self.run.call_args_list), 3)

    def test_v6_interrupted_plan_or_boot_never_reprepared(self):
        self.native.side_effect = InterruptedError
        with self.assertRaises(InterruptedError):
            guest.execute("boot")
        for mode in ("boot", "status", "apply"):
            with self.assertRaisesRegex(guest.Held, "^SEED_INCOMPLETE$"):
                guest.execute(mode)
        self.prepare.assert_called_once()
        self.native.assert_called_once()

    def test_journal_review_and_readback_for_attempt_bound_a2(self):
        guest.execute("boot")
        self.assertEqual(list(self.journal.iterdir()), [])
        raw = self.proof()
        guest.execute("apply", raw)
        result = guest.read("verified.json")["native"]
        receipt = guest.private_record(self.journal / f"a2-review-{self.plan['planSha256']}.json")
        self.assertEqual(receipt, dict(contract="ouf.a2-initial-review.v1", decision="APPROVED",
                         reviewRef="ref:review/" + hashlib.sha256(raw).hexdigest(),
                         hostId="core", deployCommit=self.plan["deployCommit"],
                         planSha256=self.plan["planSha256"], runId=14, runAttempt=1, jobId=15))
        with self.assertRaises(FileExistsError):
            guest.publish_review(self.initial, self.plan, json.loads(raw))
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.verify_result(self.initial, self.plan, receipt, dict(result, jobId=16))

    def test_legacy_or_incomplete_plan_cannot_reach_review(self):
        for missing in (("root", "attempt"), ("root",), ("attempt",)):
            body = {k: v for k, v in self.plan.items() if k not in (*missing, "planSha256")}
            with self.subTest(missing=missing), self.assertRaisesRegex(guest.Held, "SEED_PLAN"):
                guest.validate_plan(self.initial, dict(body, planSha256=sha(body)))

    def test_no_verified_without_native_result(self):
        guest.execute("boot")
        def partial(*args):
            result = self.invoke(*args)
            (self.journal / "a2-initial-00000001.result.json").unlink()
            return result
        self.native.side_effect = partial
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.execute("apply", self.proof())
        self.assertFalse((self.root / "verified.json").exists())

    def test_no_verified_without_native_closure(self):
        guest.execute("boot")
        def partial(*args):
            result = self.invoke(*args)
            self.closure.unlink()
            return result
        self.native.side_effect = partial
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.execute("apply", self.proof())
        self.assertFalse((self.root / "verified.json").exists())
        self.assertEqual(self.native.call_count, 2)

    def test_v6_native_closure_required_on_resume_without_replay(self):
        guest.execute("boot")
        guest.execute("apply", self.proof())
        original = self.closure.read_bytes()
        seal = json.loads(original)
        cases = {"truncated": b"{", "noncanonical": original + b"\n", "missing": None,
                 "boolean": c4_bytes(dict(seal, attempt=True)), "attempt": c4_bytes(dict(seal, attempt=2)),
                 "digest": c4_bytes(dict(seal, receiptSha256="0"*64)), "extra": c4_bytes(dict(seal, extra=1))}
        for case, raw in cases.items():
            if raw is None:
                self.closure.unlink()
            else:
                self.closure.write_bytes(raw)
            for mode in ("boot", "apply"):
                with self.subTest(mode=mode, case=case), self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
                    guest.execute(mode, self.proof())
        self.assertEqual(self.native.call_count, 2)

    def test_native_closure_requires_private_a2_directory(self):
        guest.execute("boot")
        def check_directory(path):
            if path == self.a2_root:
                raise guest.Held("SEED_OWNER")
        self.private_dir.side_effect = check_directory
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.execute("apply", self.proof())
        self.assertFalse((self.root / "verified.json").exists())

    def test_native_records_must_match_exactly(self):
        guest.execute("boot")
        guest.execute("apply", self.proof())
        result = guest.read("verified.json")["native"]
        source = self.journal / "a2-initial-00000001.intent.json"
        target = self.journal / "a2-initial-00000001.result.json"
        intent = guest.private_record(source)
        receipt = intent["review"]
        for change in (dict(jobId=16), dict(reviewRef="ref:review/other"), dict(durationMs=True),
                       dict(finishedAt=None), dict(finishedAt="invalid"), dict(status="UNCERTAIN")):
            altered = dict(result, **change)
            target.write_bytes(c4_bytes(altered))
            self.write_closure(altered)
            with self.subTest(field=next(iter(change))), self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
                guest.verify_result(self.initial, self.plan, receipt, altered)
        changed = dict(intent, review=dict(receipt, runAttempt=True))
        altered = dict(result, intentSha256=sha(changed))
        source.write_bytes(c4_bytes(changed))
        target.write_bytes(c4_bytes(altered))
        self.write_closure(altered)
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.verify_result(self.initial, self.plan, receipt, altered)

    def test_v6_torn_or_unlinked_final_record_is_uncertain_without_replay(self):
        guest.execute("boot")
        guest.execute("apply", self.proof())
        verified = guest.read("verified.json")
        for raw in (b"", b"{", c4_bytes({}), c4_bytes(dict(verified, previousReceiptSha256="a"*64)),
                    c4_bytes(dict(verified, native=dict(verified["native"], jobId=16)))):
            (self.root / "verified.json").write_bytes(raw)
            with self.subTest(length=len(raw)), self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
                guest.execute("boot")
        (self.root / "verified.json").write_bytes(c4_bytes(verified))
        (self.journal / "a2-initial-00000001.intent.json").write_bytes(b"")
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.execute("apply", self.proof())
        self.assertEqual(self.native.call_count, 2)

    def test_local_payload_drift_blocks_apply(self):
        guest.execute("boot")
        for name in PAYLOAD:
            (self.root / name).write_bytes(b"changed")
            with self.subTest(script=name), self.assertRaisesRegex(guest.Held, "SEED_SCRIPT"):
                guest.execute("apply", self.proof())
            (self.root / name).write_bytes(blob(name))
        self.native.assert_called_once()

    def test_v6_uncertain_apply_retains_intent(self):
        guest.execute("boot")
        self.native.side_effect = InterruptedError
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.execute("apply", self.proof())
        self.assertTrue((self.root / "intent.json").exists())
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.execute("boot")
        self.assertEqual(self.native.call_count, 2)
        self.assertFalse((self.root / "verified.json").exists())

    def test_v6_failed_native_process_is_immediately_uncertain(self):
        guest.execute("boot")
        self.native.side_effect = subprocess.CalledProcessError(1, "a2")
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.execute("apply", self.proof())
        for mode in ("boot", "apply"):
            with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
                guest.execute(mode, self.proof())
        self.assertEqual(self.native.call_count, 2)
        self.assertFalse((self.root / "verified.json").exists())

    def test_v6_review_publication_failure_is_immediately_uncertain(self):
        guest.execute("boot")
        with patch.object(guest, "publish_review", side_effect=FileExistsError):
            with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
                guest.execute("apply", self.proof())
        self.assertTrue((self.root / "intent.json").exists())
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.execute("boot")
        self.native.assert_called_once()

    def test_review_required_bound_to_instance_host_plan_and_job(self):
        guest.execute("boot")
        for update in ({"hostId": "edge"}, {"instanceId": "b"*32}, {"planSha256": "c"*64},
                       {"seedSha256": "a"*64}, {"scriptSha256": {}}, {"uplink": "other"},
                       {"deployCommit": "d"*40}, {"environmentId": 1}, {"protected": False},
                       {"reviewerId": 1}, {"decision": "comment"}, {"runAttempt": 2},
                       {"jobId": True}, {"expiresAt": 1}, {"extra": 1}):
            with self.subTest(field=next(iter(update))), self.assertRaises(guest.Held):
                guest.execute("apply", self.proof(**update))
        with self.assertRaises(guest.Held):
            guest.execute("apply")
        self.run.side_effect = subprocess.CalledProcessError(1, "ssh-keygen")
        with self.assertRaises(subprocess.CalledProcessError):
            guest.execute("apply", self.proof())
        self.assertFalse((self.root / "intent.json").exists())
        self.assertEqual(list(self.journal.iterdir()), [])
        self.native.assert_called_once()

    def test_cloud_failure_and_clone_drift_under_lock(self):
        guest.execute("boot")
        self.cloud_ready.side_effect = subprocess.CalledProcessError(2, "cloud-init")
        with self.assertRaises(subprocess.CalledProcessError):
            guest.execute("apply", self.proof())
        self.cloud_ready.side_effect = None

        @contextmanager
        def lock():
            self.verify_clone.side_effect = guest.Held("SEED_CLONE")
            yield
        with patch.object(guest, "locked", lock), self.assertRaisesRegex(guest.Held, "SEED_CLONE"):
            guest.execute("apply", self.proof())
        self.assertFalse((self.root / "intent.json").exists())
        self.native.assert_called_once()

    def test_tool_missing_and_plan_tampering(self):
        guest.execute("boot")
        self.tools.side_effect = FileNotFoundError
        with self.assertRaises(FileNotFoundError):
            guest.execute("apply", self.proof())
        self.tools.side_effect = None
        (self.root / "plan.json").write_bytes(c4_bytes(dict(self.plan, hostId="edge")))
        with self.assertRaisesRegex(guest.Held, "SEED_PLAN"):
            guest.execute("apply", self.proof())
        self.native.assert_called_once()

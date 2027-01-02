"""Keeps the PEM public key of the token issuer equal to the key that signs current tokens.

The program that renews tokens calls Keeper.step() after each renewal, or runs this file beside
itself. The key is chosen by the current token and written only if it verifies that token.

  CURRENT   the file holds the key of the current token; no request is made
  WAITING   token, issuer or directory not usable now: same file, new attempt after a growing delay
  REFUSED   the issuer answered with a key that does not verify the token: same file, same attempts

No state is final and none removes or damages the existing file. Standard library only.
"""
import argparse
import base64
import email.utils
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse

DEFAULTS = {"certsPath": "/protocol/openid-connect/certs", "caFile": None, "groupId": None, "fileMode": "0440",
            "checkSeconds": 5, "timeoutSeconds": 10, "firstDelaySeconds": 5, "maxDelaySeconds": 300,
            "maxResponseBytes": 1 << 20}
REQUIRED = {"issuer", "tokenFile", "publicKeyFile"}
MAX_MODULUS_BITS, MAX_EXPONENT_BITS = 16384, 64  # Larger values only cost time to whoever verifies.
# ASN.1 DigestInfo prefixes of RFC 8017, section 9.2.
DIGESTS = {"RS256": ("sha256", "3031300d060960864801650304020105000420"),
           "RS384": ("sha384", "3041300d060960864801650304020205000430"),
           "RS512": ("sha512", "3051300d060960864801650304020305000440")}


class Wait(Exception):
    """The next attempt may succeed without anybody's help."""
    def __init__(self, reason, *, state="WAITING", delay=0):
        super().__init__(reason)
        self.reason, self.state, self.delay = reason, state, delay


def configuration(value):
    if not isinstance(value, dict) or not REQUIRED <= set(value) <= REQUIRED | set(DEFAULTS):
        raise ValueError("ISSUER_KEY_CONFIGURATION_FIELDS")
    c = {**DEFAULTS, **value}
    url = urllib.parse.urlsplit(c["issuer"])
    if url.scheme != "https" or not url.hostname or url.username or url.query or url.fragment or c["issuer"].endswith("/"):
        raise ValueError("ISSUER_KEY_ISSUER")
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]+", c["certsPath"]) or not re.fullmatch(r"0[0-7]{3}", c["fileMode"]):
        raise ValueError("ISSUER_KEY_CONFIGURATION_VALUE")
    for name in ("checkSeconds", "timeoutSeconds", "firstDelaySeconds", "maxDelaySeconds", "maxResponseBytes"):
        if type(c[name]) is not int or c[name] < 1:
            raise ValueError("ISSUER_KEY_CONFIGURATION_VALUE")
    if c["groupId"] is not None and (type(c["groupId"]) is not int or c["groupId"] < 0):
        raise ValueError("ISSUER_KEY_CONFIGURATION_VALUE")
    return c


def unbase64(text):
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def der(tag, body):
    size = len(body)
    length = bytes([size]) if size < 128 else (
        lambda raw: bytes([0x80 | len(raw)]) + raw)(size.to_bytes((size.bit_length() + 7) // 8, "big"))
    return bytes([tag]) + length + body


def pem(n, e):
    """SubjectPublicKeyInfo of an RSA key, the form read by Java and OpenSSL."""
    def integer(value):
        return der(2, value.to_bytes(value.bit_length() // 8 + 1, "big"))
    algorithm = der(0x30, bytes.fromhex("06092a864886f70d0101010500"))
    raw = der(0x30, algorithm + der(3, b"\0" + der(0x30, integer(n) + integer(e))))
    text = base64.b64encode(raw).decode("ascii")
    return "".join(["-----BEGIN PUBLIC KEY-----\n", *(text[i:i + 64] + "\n" for i in range(0, len(text), 64)),
                    "-----END PUBLIC KEY-----\n"]).encode("ascii")


def verifies(token, algorithm, n, e):
    """RSASSA-PKCS1-v1_5, public operation: compare the whole expected block."""
    signed, _, signature = token.rpartition(".")
    signature, size = unbase64(signature), (n.bit_length() + 7) // 8
    if len(signature) != size:
        raise Wait("TOKEN_UNREADABLE")  # For example a file read while it was being written.
    name, prefix = DIGESTS[algorithm]
    info = bytes.fromhex(prefix) + hashlib.new(name, signed.encode("ascii")).digest()
    block = b"\0\1" + b"\xff" * (size - len(info) - 3) + b"\0" + info
    return pow(int.from_bytes(signature, "big"), e, n).to_bytes(size, "big") == block


def retry_after(value, now):
    """Seconds asked by the server; an unreadable value only means no request from it."""
    value = str(value or "").strip()
    try:
        if value.isascii() and value.isdecimal():
            seconds = int(value)
            return seconds if seconds < 253402300800 - now else 0
        return max(0, email.utils.parsedate_to_datetime(value).timestamp() - now)
    except (TypeError, ValueError, OverflowError, OSError):
        return 0


def fetch(url, context, seconds, limit):
    """One GET: status, Retry-After and at most limit + 1 bytes. No proxy, no redirect.

    The time covers each address tried while connecting, then the whole exchange."""
    parts = urllib.parse.urlsplit(url)
    connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=seconds, context=context)
    connection.connect()
    channel, expired = connection.sock, threading.Event()

    def expire():
        expired.set()
        try:
            channel.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # Already closed.
    # A timeout on the socket restarts at every byte received: this one does not.
    timer = threading.Timer(seconds, expire)
    timer.daemon = True
    timer.start()
    try:
        connection.request("GET", parts.path, headers={"Accept": "application/json", "Connection": "close"})
        with connection.getresponse() as response:
            result = response.status, response.getheader("Retry-After"), response.read(limit + 1)
        if expired.is_set():
            raise TimeoutError  # The body may be cut.
        return result
    finally:
        timer.cancel()
        connection.close()


class Keeper:
    def __init__(self, value, *, context=None, clock=time.monotonic):
        self.c, self.clock = configuration(value), clock
        self.context = context
        self.known = None  # (kid, algorithm, PEM) verified by this process.
        self.next, self.delay = None, self.c["firstDelaySeconds"]
        self.last = {"state": "WAITING", "reason": "NOT_CHECKED"}

    def step(self):
        """One transition. It returns the public status and never raises for a condition outside."""
        now = self.clock()
        if self.next is not None and now < self.next:
            return self.last
        try:
            try:
                self.refresh()
            except Wait:
                raise
            except Exception as error:  # No input can end the process that also renews the tokens.
                raise Wait("UNEXPECTED_" + type(error).__name__) from None
        except Wait as wait:
            pause = max(min(self.delay, self.c["maxDelaySeconds"]), wait.delay)
            self.next, self.delay = now + pause, min(self.delay * 2, self.c["maxDelaySeconds"])
            self.last = {"state": wait.state, "reason": wait.reason}
        else:
            self.next, self.delay = None, self.c["firstDelaySeconds"]
            self.last = {"state": "CURRENT", "reason": "KEY_OF_CURRENT_TOKEN"}
        return self.last

    def refresh(self):
        token, kid, algorithm = self.token()
        if self.known is None or self.known[:2] != (kid, algorithm):
            n, e = self.issuer_key(kid)
            if not verifies(token, algorithm, n, e):
                raise Wait("KEY_DOES_NOT_VERIFY_TOKEN", state="REFUSED")
            self.known = (kid, algorithm, pem(n, e))
        self.publish(self.known[2])

    def token(self):
        try:
            with open(self.c["tokenFile"], "rb") as stream:
                raw = stream.read(self.c["maxResponseBytes"] + 1)
            token = raw.decode("ascii").strip()
            head, _, signature = token.split(".")
            header = json.loads(unbase64(head))
            kid, algorithm = header["kid"], header["alg"]
            if (len(raw) > self.c["maxResponseBytes"] or not unbase64(signature) or not isinstance(kid, str)
                    or not kid or not isinstance(algorithm, str)):
                raise ValueError
        except OSError:
            raise Wait("TOKEN_FILE_UNAVAILABLE") from None
        except (ValueError, KeyError, TypeError, RecursionError):
            raise Wait("TOKEN_UNREADABLE") from None
        if algorithm not in DIGESTS:
            raise Wait("TOKEN_ALGORITHM_UNSUPPORTED", state="REFUSED")
        return token, kid, algorithm

    def verified_key(self, token):
        """For the D-213 publisher, verify each candidate before it reaches disk."""
        try:
            head, _, _ = token.split(".")
            header = json.loads(unbase64(head))
            kid = header["kid"]
            if header["alg"] != "RS256" or not isinstance(kid, str) or not kid:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise Wait("TOKEN_ALGORITHM_UNSUPPORTED", state="REFUSED") from None
        n, e = self.issuer_key(kid, "RS256")
        if not verifies(token, "RS256", n, e):
            raise Wait("KEY_DOES_NOT_VERIFY_TOKEN", state="REFUSED")
        return pem(n, e)

    def issuer_key(self, kid, algorithm=None):
        try:
            context = self.context or ssl.create_default_context(cafile=self.c["caFile"])
            status, pause, raw = fetch(self.c["issuer"] + self.c["certsPath"], context,
                                       self.c["timeoutSeconds"], self.c["maxResponseBytes"])
        except Exception:  # Network, TLS and HTTP framing: the previous key stays valid meanwhile.
            raise Wait("ISSUER_UNREACHABLE") from None
        if status != 200:
            raise Wait(f"ISSUER_HTTP_{status}", delay=retry_after(pause, time.time()))
        try:
            if len(raw) > self.c["maxResponseBytes"]:
                raise ValueError
            keys = [key for key in json.loads(raw)["keys"] if key.get("kid") == kid
                    and key.get("kty") == "RSA" and key.get("use", "sig") == "sig"
                    and (algorithm is None or key.get("alg", algorithm) == algorithm)
                    and "verify" in key.get("key_ops", ["verify"])]
            pairs = {tuple(int.from_bytes(unbase64(key[name]), "big") for name in ("n", "e")) for key in keys}
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise Wait("ISSUER_KEYS_UNREADABLE") from None
        if len(pairs) != 1:
            raise Wait("TOKEN_KEY_NOT_PUBLISHED" if not pairs else "TOKEN_KEY_AMBIGUOUS")
        n, e = pairs.pop()
        if (not 2048 <= n.bit_length() <= MAX_MODULUS_BITS or e < 3 or e.bit_length() > MAX_EXPONENT_BITS
                or not n & e & 1):
            raise Wait("ISSUER_KEY_UNSUPPORTED", state="REFUSED")
        return n, e

    def publish(self, raw, guard=lambda: None):
        path = Path(self.c["publicKeyFile"])
        temporary = None
        try:
            if path.is_file() and path.read_bytes() == raw:
                return
            fd, temporary = tempfile.mkstemp(prefix=".issuer-key-", dir=path.parent)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                if os.name == "posix":
                    if self.c["groupId"] is not None:
                        os.fchown(stream.fileno(), -1, self.c["groupId"])
                    os.fchmod(stream.fileno(), int(self.c["fileMode"], 8))
                os.fsync(stream.fileno())
            guard()
            os.replace(temporary, path)  # Readers see the old key or the new one, never a part.
            temporary = None
            if os.name == "posix":
                directory = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        except OSError:
            raise Wait("KEY_FILE_UNAVAILABLE") from None
        finally:
            if temporary:
                Path(temporary).unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Tiene aggiornata la chiave pubblica di chi emette i token.")
    parser.add_argument("--configuration", required=True, type=Path)
    parser.add_argument("--once", action="store_true", help="un solo controllo: esce con 0 se la chiave è aggiornata")
    options = parser.parse_args(argv)
    keeper = Keeper(json.loads(options.configuration.read_text(encoding="utf-8")))
    stop, shown = threading.Event(), None
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.set())
    while True:
        status = keeper.step()
        if status != shown:
            print(json.dumps(status, sort_keys=True), flush=True)
            shown = status
        if options.once:
            return 0 if status["state"] == "CURRENT" else 75
        if stop.wait(keeper.c["checkSeconds"]):
            return 0


if __name__ == "__main__":
    sys.exit(main())

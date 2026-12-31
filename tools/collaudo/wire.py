"""One request, one outcome. A refusal counts only beside the same request accepted for who is entitled."""
import http.client
import socket
import ssl
import subprocess
import time
from typing import NamedTuple

from tools.cert_autorenew import flow
from .report import BAD, OK, UNKNOWN, Drift

ADMITTED, REFUSED, UNCLEAR = "ammessa", "respinta", "non chiara"
WAITS = (TimeoutError, ConnectionError, subprocess.TimeoutExpired, flow.Pending)


class ResumeLater(TimeoutError):
    """Il servizio governa la ripresa. Ripetere la prova fuori da questo ciclo."""


class Patience:
    """Bounded retries. The budget returns after a success, so a stopped service is not awaited at every check."""
    def __init__(self, seconds=240, sleep=time.sleep):
        self.seconds = self.left = seconds
        self.sleep = sleep

    def renew(self):
        self.left = self.seconds

    def __call__(self, work, *args):
        pause = 1
        while True:
            started = time.monotonic()
            try:
                result = work(*args)
            except ResumeLater:
                raise
            except WAITS as exc:
                if getattr(exc, "retry_after", None) is not None:
                    raise
                self.left -= time.monotonic()-started+pause
                if self.left <= 0:
                    raise TimeoutError from None
                self.sleep(pause)
                pause = min(2*pause, 20)
            else:
                self.renew()
                return result


class Reply(NamedTuple):
    status: int
    headers: dict
    body: bytes


class Endpoint(NamedTuple):
    address: str
    port: int
    host: str
    ca: str | None
    pair: tuple = ()

    def context(self, build=ssl.create_default_context):
        context = build() if self.ca is None else build(cafile=str(self.ca))
        if self.pair:
            context.load_cert_chain(*map(str, self.pair))
        return context

    def named(self, host):
        """The same listener under another of its names. A real client gives TLS and Host one name, and the
        Gateway refuses two; `host` in a call is only for who lies about it."""
        return self._replace(host=host)

    def exchange(self, context, method, path, headers=None, body=None, host=None):
        with socket.create_connection((self.address, self.port), timeout=10) as raw:
            raw.settimeout(30)
            with context.wrap_socket(raw, server_hostname=self.host) as channel:
                conn = http.client.HTTPConnection(self.host, self.port)
                conn.sock = channel
                conn.request(method, path, body, {"Host": f"{host or self.host}:{self.port}",
                                                  "Connection": "close", **(headers or {})})
                with conn.getresponse() as response:
                    fields = {k.lower(): v for k, v in response.getheaders()}
                    if response.status >= 500 and fields.get("x-ouf-retryable") == "false":
                        raise Drift(f"errore definitivo del servizio, HTTP {response.status}")
                    if response.status >= 400 and "retry-after" in fields:
                        error = ResumeLater()
                        error.retry_after = fields["retry-after"]
                        raise error
                    if response.status >= 500 or response.status in (408, 425, 429):
                        raise TimeoutError
                    return Reply(response.status, fields, response.read(4 << 20))

    def call(self, method, path, headers=None, body=None, host=None):
        try:
            return self.exchange(self.context(), method, path, headers, body, host)
        except ssl.SSLCertVerificationError:
            raise Drift("certificato non valido, controllare catena e nome") from None
        except ResumeLater:
            raise
        except (OSError, http.client.HTTPException):
            raise TimeoutError from None

    def knock(self, path="/", method="GET", context=None):
        """Status, or None when the peer closes the TLS session. An unreachable port is a wait."""
        with_context = context or self.context()
        try:
            socket.create_connection((self.address, self.port), timeout=10).close()
        except OSError:
            raise TimeoutError from None
        try:
            return self.exchange(with_context, method, path).status
        except ssl.SSLCertVerificationError:
            raise Drift("certificato non valido, controllare catena e nome") from None
        except TimeoutError:
            raise
        except (ssl.SSLError, ConnectionError, http.client.HTTPException):
            return None
        except OSError:
            raise TimeoutError from None


def outsider(status):
    """Outcome for who has no right. A malformed or absent resource says nothing about authorization."""
    return UNCLEAR if status is None else REFUSED if status in (401, 403) else ADMITTED if status < 300 else UNCLEAR


def entitled(status):
    return UNCLEAR if status is None else REFUSED if status in (401, 403) else ADMITTED


def twin(report, area, point, negative, positive, *, accepted="richiesta accettata, doveva essere respinta",
         refused="richiesta legittima respinta, verificare grant e contratto"):
    if negative == ADMITTED:
        report.add(area, point, BAD, accepted)
    elif positive == REFUSED:
        report.add(area, point, BAD, refused)
    elif (negative, positive) == (REFUSED, ADMITTED):
        report.add(area, point, OK)
    else:
        report.add(area, point, UNKNOWN, "la richiesta non raggiunge il controllo, esito senza valore")


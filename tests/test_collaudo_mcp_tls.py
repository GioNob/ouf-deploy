"""No sockets. The same checks run against the installed MCP in prova_generale."""
from ipaddress import ip_address
from pathlib import Path
import ssl
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from tools.cert_autorenew import runtime, flow
from tools.collaudo import prove_network as net
from tools.collaudo.report import Report
from tools.collaudo.wire import Endpoint, Patience, Reply
from tools.site_health import site


class Transport(unittest.TestCase):
    def setUp(self):
        self.table = dict(rows=dict(mcp=dict(verify="m8")),
                          inventory=dict(docker=dict(mcp=dict(port=8444, gatewayPort=8080))))
        self.peer = Endpoint("192.0.2.1", 8444, "server.test", "ca", ("gateway", "key"))
        self.src = SimpleNamespace(listener=Mock(return_value=self.peer),
                                   pair=Mock(return_value=("semantic", "key")),
                                   site=dict(modules=dict(mcp=dict(port=8080))))

    def test_rotation(self):
        self.assertEqual(runtime.peers(self.table, "mcp"), ["mcp", "m8", "gateway"])
        probe = runtime.probe
        with patch.object(runtime, "probe", side_effect=["old", "new", "new", "new"]) as read:
            with self.assertRaises(flow.Pending):
                probe(self.table, "mcp")
            self.assertEqual(probe(self.table, "mcp"), "new")
            self.assertEqual([c.kwargs["client"] for c in read.call_args_list], ["m8", "gateway"]*2)

    def test_monitor_uses_gateway(self):
        module = dict(module="mcp", container="server.test", networks=dict(net=dict(ipv4=self.peer.address)),
                      readiness=dict(port=8081, functionsPath=None, path="/health/ready", acceptStatus=[204]))
        with patch.object(site.controller, "http_ready", return_value=True) as ready:
            site.probe(module, "net", "mcp", Path("/base"))
        request, = ready.call_args.args
        self.assertEqual((request["port"], request["tls"]["serverName"]), (8080, self.peer.host))
        self.assertEqual(ready.call_args.kwargs["client"][0], Path("/base/gateway/gateway.pem"))

    def test_refusals(self):
        for fault in ("none", "anonymous", "sibling", "clear", "old", "timeout", "tls"):
            def answer(endpoint, context, method, path):
                self.assertEqual((endpoint.port, path), (8080, "/health/ready"))
                if fault == "timeout":
                    raise TimeoutError
                if fault == "tls":
                    raise ssl.SSLError()
                if context.maximum_version == ssl.TLSVersion.TLSv1_2 and fault != "old":
                    error = ssl.SSLError()
                    error.reason = "TLSV1_ALERT_PROTOCOL_VERSION"
                    raise error
                if endpoint.pair != self.peer.pair and fault != ("sibling" if endpoint.pair else "anonymous"):
                    error = ssl.SSLError()
                    error.reason = "SSLV3_ALERT_BAD_CERTIFICATE" if endpoint.pair else "TLSV13_ALERT_CERTIFICATE_REQUIRED"
                    raise error
                return Reply(204, {}, b"")
            with self.subTest(fault=fault), patch.object(Endpoint, "exchange", answer), \
                    patch.object(Endpoint, "context", return_value=Mock()), \
                    patch.object(net.http.client, "HTTPConnection") as clear:
                reply = clear.return_value.getresponse.return_value
                reply.status = 204 if fault == "clear" else 400
                reply.read.return_value = b"Client sent an HTTP request to an HTTPS server.\n"
                report = Report("prova")
                net.mcp_transport(self.src, self.table, report, Patience(0))
                self.assertEqual(report.result()["codice"], 0 if fault == "none" else
                                 75 if fault in ("timeout", "tls") else 2)

    def test_renewal_waits(self):
        for status in (408, 425, 429, 500, 503, 599):
            with self.subTest(status=status), patch.object(runtime.socket, "create_connection"), \
                    patch.object(runtime.http.client, "HTTPResponse") as response:
                response.return_value.__enter__.return_value.status = status
                context = MagicMock()
                context.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = b"leaf"
                with self.assertRaises(flow.Pending):
                    runtime.exchange(context, ("192.0.2.1", 8080), self.peer.host, "mcp", "/health/ready")

    def test_local_only(self):
        for address, code in (("127.0.0.1", 0), ("0.0.0.0", 2), ("::", 2)):
            report = Report("prova")
            sockets = {("tcp", ip_address("0.0.0.0"), p) for p in (8080, 8444)}
            sockets.add(("tcp", ip_address(address), 8081))
            self.src.declared_ports = lambda: dict(host={}, services=dict(mcp={8080, 8444}))
            self.src.listeners = lambda role=None: sockets if role else set()
            net.ports(self.src, report, Patience(0))
            self.assertEqual(report.result()["codice"], code)

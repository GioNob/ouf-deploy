"""Contratti dei produttori, senza rete o processi esterni."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from scripts.a5 import ingresso, services
from tools.collaudo import checks, readers, report, wire
from tools.collaudo.prove_access import Access, refusal
from tools.site_profile import renewal_state as renewal


class Risposte(unittest.TestCase):
    def test_attese_mcp_non_sono_letture_concluse(self):
        # MCP 9dc4ee0c e 18b09258 internal/nextstep/waitref.go:658-674,946-975,
        # engine.go:68-80, internal/kernel/workflow.go:1048.
        for step in (dict(action="POLL", reasonCode="FILE_SELECTION_PENDING", tool="ouf.wait",
                          arguments=dict(waitRef="opaco"), pollAfterSeconds=5, terminalStates=["STAGED"]),
                     dict(action="BLOCKED", reasonCode="WAIT_BACKGROUND", actor="AGENT",
                          alternatives=[dict(action="CALL_TOOL", tool="ouf.wait", arguments=dict(waitRef="opaco"))])):
            body = dict(next=step)
            for result in (dict(structuredContent=body), dict(content=[dict(type="text", text=json.dumps(body))])):
                with self.subTest(step=step["action"], form=list(result)):
                    with self.assertRaises(TimeoutError):
                        refusal(result)
                    with self.assertRaises(TimeoutError):
                        self.chat(result)

    def chat(self, result, name="source.file.upload.status"):
        client = Mock()
        client.list_tools.return_value = [dict(name=name, annotations=dict(readOnlyHint=True))]
        client.rpc.return_value = 200, result
        return ingresso.read_chat(client, "token", name, dict(view="SUMMARY"))

    def test_risposta_mcp_della_stessa_richiesta(self):
        # MCP internal/kernel/kernel.go:206, handler JSON-RPC stateless.
        # Esempio del client di riferimento tests/integration/prova_percorso.py:596-631.
        access = object.__new__(Access)
        access.public = Mock()
        access.patience = wire.Patience()
        for change in ({}, dict(id="altro"), dict(jsonrpc="1.0"), dict(error=dict(code=-32602))):
            def reply(method, path, headers, raw):
                request = json.loads(raw)
                doc = dict(jsonrpc="2.0", id=request["id"], result=dict(tools=[]))
                doc.update(change)
                return wire.Reply(200, {"content-type": "application/json"}, json.dumps(doc).encode())
            access.public.call.side_effect = reply
            if change:
                with self.subTest(change=change), self.assertRaises(report.Drift):
                    access.list_tools("token")
            else:
                self.assertEqual(access.list_tools("token"), [])

    def test_pagina_in_verifica_con_edizione_precedente(self):
        # Onboarding e411be61 e b50c1a2e OpenDataDelivery.java:82-89, OpenData.java:64-88.
        page = dict(name="test", pending=False, publishing=True, verifying=True, stopping=False, result="",
                    history=[], state=dict(status="ACTIVE", bundleRef="b", published=dict(rows=1, notIncluded=0)))
        with patch.object(services, "private", return_value=page), patch("builtins.print"):
            with self.assertRaises(TimeoutError):
                ingresso.internet(Mock(), Mock(stato="pagina"))

    def test_stato_udp_e_anteprima_parziale(self):
        # UDP a7c2d48f OpenDataState.java:144-156,319-320 e OpenDataPreview.java:122-128,198-207.
        state = dict(status="ACTIVE", bundleRef="b", waiting=None,
                     published=dict(rows=1, notIncluded=0, url="https://api.example/data/test"))
        preview = dict(contract="ouf.open-data.v1", header=["id", "via"], items=[], draftHash="sha256:"+"a"*64,
                       partial=True, nextCursor="opaque")
        def verify(current):
            ingresso.verify_csv(current, preview, "b", state["published"]["url"], 1, 0, b"")
        with self.assertRaises(TimeoutError):
            verify(state)
        with self.assertRaisesRegex(services.Stop, "STOPPED"):
            verify(dict(state, status="STOPPED", published=None, waiting=dict(code="PERMISSION_REVOKED", rows=0)))
        with self.assertRaises(services.Stop):
            verify(dict(state, bundleRef="altra"))

    def test_diniego_non_diventa_attesa(self):
        # MCP internal/kernel/acquisition_denial.go:39-50, workflow.go:1006-1009.
        denied = dict(code="authorization denied", retryable=False, authorizationPhase="MCP_PRE_ADMISSION",
                      reasonCode="NO_APPLICABLE_GRANT", requiredCapability="codelist.doubt.count")
        self.assertEqual(refusal(dict(isError=True, structuredContent=denied)), (403, denied))

    def test_finestra_mcp_non_ripete_la_chiamata(self):
        # MCP internal/kernel/semantic_read_budget.go:17-24. Il termine è del server.
        error = dict(code="ADMISSION_WINDOW_BUDGET_EXHAUSTED", retryable=True, retryAfterSeconds=30,
                     windowEndsAt="2026-12-31T12:05:00.123Z", dimension="TOOL_CALLS")
        access = object.__new__(Access)
        access.public = Mock()
        access.patience = wire.Patience(seconds=4, sleep=Mock())
        def answer(method, path, headers, body):
            envelope = dict(jsonrpc="2.0", id=json.loads(body)["id"],
                            result=dict(isError=True, content=[dict(type="text", text=json.dumps(error))]))
            return wire.Reply(200, {}, json.dumps(envelope).encode())
        # Usa l'id della vera richiesta anche nella prima risposta.
        def once(*args):
            self.assertEqual(access.public.call.call_count, 1)
            return answer(*args)
        access.public.call.side_effect = once
        with self.assertRaises(TimeoutError):
            access.patience(access.invoke, "token", "semantic.search", {})

    def test_matrice_non_riparte_ad_ogni_permesso(self):
        # MCP internal/kernel/catalogue.go:114-138 e semantic_read_budget.go:17-24.
        # I secondi dichiarati si aspettano entro un tetto unico. Il secondo permesso non ricomincia da capo.
        for seconds, calls in ((20, 1), (100, 4)):
            with self.subTest(seconds=seconds):
                access = object.__new__(Access)
                access.src = Mock(site={})
                access.tools = None
                access.report = report.Report("prova")
                access.scopes = Mock(return_value={"read"})
                access.connector_token = Mock(return_value="token")
                pause = Mock()
                access.patience = wire.Patience(seconds=seconds, sleep=pause)
                access.list_tools = Mock(return_value=[dict(name="source.file.upload.status",
                    annotations=dict(readOnlyHint=True), inputSchema=dict(type="object"))])
                access.invoke = Mock(side_effect=lambda *args: refusal(dict(isError=True, structuredContent=dict(
                    retryable=True, code="ADMISSION_WINDOW_BUDGET_EXHAUSTED", retryAfterSeconds=30,
                    windowEndsAt="2026-12-31T12:05:00Z", dimension="TOOL_CALLS"))))
                with patch("tools.collaudo.prove_access.samples.instance", return_value={}):
                    for cap in ("a", "b"):
                        with self.assertRaises(TimeoutError):
                            list(access.tool(cap))
                self.assertEqual(access.invoke.call_count, calls)
                self.assertEqual([row.args[0] for row in pause.call_args_list], [30]*(calls-1))

    def test_limiti_dubbi(self):
        # MCP internal/kernel/codelist_doubts.go:87-112, source_api_conversation.go:200-207
        # e source_schema_notices.go:28-31. Il limite è sui byte UTF-8.
        item = dict(valueCount=1, rowCount=1, columnTitle="à"*256)
        summary = dict(notice=False, next=dict(action="DONE"), doubts=[item]*200,
                       columnsTruncated=True, valueCount=201, rowCount=201)
        def read(**changes):
            return self.chat(dict(structuredContent=dict(summary, **changes)), "source.values.doubts.read")
        self.assertEqual(read(), dict(valueCount=201, rowCount=201))
        for invalid in (dict(doubts=[item]*201), dict(valueCount=2**53), dict(columnsTruncated=1),
                        dict(doubts=[dict(item, sourceId=None)]), dict(doubts=[dict(item, columnTitle="à"*257)])):
            with self.subTest(invalid=list(invalid)), self.assertRaises(services.Stop):
                read(**invalid)

    def test_iam_esterno_non_passato_a_caddy(self):
        # scripts/a5/caddy.py:192-193,237-240 e tls_pubblico.py:130-133.
        src = object.__new__(readers.Installed)
        src.base = Path("sito")
        src.site = dict(access=dict(iamKind="existing-iam", certificates=dict(iam=dict(chain="ca.pem"))),
                        recovery=dict(caddy={}))
        peer = dict(host="iam.example", chain="ca.pem")
        cfg = dict(tls=dict(api="api.example", iam="", profilo="acme"), externalIam=peer, address="192.0.2.1")
        urls = dict(issuer="https://iam.example:8443/realms/ouf", public="https://api.example")
        with patch.object(readers.access, "origins", return_value=urls), patch.object(
                readers, "read", side_effect=lambda path: json.dumps(cfg).encode()):
            self.assertEqual(src.ingress("iam"), wire.Endpoint("iam.example", 8443, "iam.example", "ca.pem"))
            self.assertEqual(src.ingress("public"), wire.Endpoint("192.0.2.1", 443, "api.example", None))
            peer["chain"] = "altra.pem"
            with self.assertRaises(report.Drift):
                src.ingress("iam")

    def test_attesa_non_dimostra_diniego(self):
        # Semantic RowModelApi.java:338-341 (8fe39c4c), 342-345 (9bd3b15a).
        # Un 403 definitivo è scritto invece alle righe 331 e 335.
        endpoint = wire.Endpoint("192.0.2.1", 443, "owner.test", None)
        with patch.object(wire.socket, "create_connection"), patch.object(
                wire.http.client, "HTTPConnection") as conn, patch.object(wire.Endpoint, "context"):
            response = conn.return_value.getresponse.return_value.__enter__.return_value
            response.status = 403
            response.getheaders.return_value = [("Retry-After", "15")]
            with self.assertRaises(TimeoutError):
                endpoint.call("POST", "/api/internal/v1/semantic/row-model/catalog")
            response.getheaders.return_value = []
            self.assertEqual(endpoint.call("POST", "/api/internal/v1/semantic/row-model/catalog").status, 403)

    def test_ths_errore_definitivo_e_attesa(self):
        # Onboarding TableReviewOwner.java:62-77,124-129 e TableReviewThsApi.java:381-386.
        from tools.collaudo.people import Session
        session = object.__new__(Session)
        session.public, session.internal, session.iam = "https://api.test", "https://private.test", "https://iam.test"
        session.http = Mock()
        url = session.public+"/trusted-human/table-review/api/00000000-0000-4000-8000-000000000001"
        response = session.http.request.return_value
        response.status_code = 502
        response.headers = {"X-OUF-Retryable": "false"}
        response.json.return_value = dict(code="THS_TABLE_REVIEW_OWNER_INVALID", retryable=False)
        with self.assertRaisesRegex(report.Drift, "HTTP 502 THS_TABLE_REVIEW_OWNER_INVALID"):
            session.send(url, expected=(404,))
        response.status_code = 503
        response.headers = {"Retry-After": "5"}
        response.json.return_value = dict(code="THS_TABLE_REVIEW_OWNER_UNAVAILABLE", retryable=True)
        # La stessa sessione è usata entro Patience dal collaudo delle pagine.
        patience = wire.Patience(seconds=3, sleep=Mock())
        session.http.request.reset_mock()
        with self.assertRaises(TimeoutError) as error:
            patience(lambda: session.send(url, expected=(404,)))
        self.assertEqual(session.http.request.call_count, 1)
        self.assertEqual(error.exception.retry_after, "5")
        patience.sleep.assert_not_called()

    def test_lettura_admin_apisix(self):
        # tools/privileged_executor/gateway_admin.py:274-299 e gateway_operation.py:374-379.
        import sys
        from contextlib import nullcontext
        from tools.site_profile import foundation
        with patch.object(sys, "path", [str(Path("tools/privileged_executor").absolute()), *sys.path]):
            import gateway_admin, gateway_operation, gateway_policy
        src = object.__new__(readers.Installed)
        src.base = src.out = Path("sito")
        src.site = dict(dockerSocket="socket")
        src.files = {"gateway.json": "pin"}
        config = dict(d213Gateway=dict(sha256="pin"), gateway=dict(values={}, dockerSocket="socket"))
        admin = gateway_admin.Admin("localhost", 9180, "/apisix/admin", "", lambda: None)
        with patch.object(readers.runtime, "apisix_document", return_value=(None, dict(routes=[], ssls=[]), None)), \
                patch.object(foundation, "ingress_rows", return_value=[]), \
                patch.object(readers, "read", return_value=json.dumps(config).encode()), \
                patch.object(gateway_operation, "chatbot_routes"), patch.object(gateway_policy, "valid_profile"), \
                patch.object(gateway_admin, "connect", return_value=nullcontext((admin, {}))):
            for status, body, code in ((503, {}, 75), (403, {}, 2), (200, {"total": 1, "list": []}, 2)):
                with self.subTest(status=status), patch.object(admin, "_request", return_value=(status, json.dumps(body))):
                    result = report.Report("leggi")
                    with result.reading(2, "APISIX"):
                        src.routes(dict(resources=[]))
                    self.assertEqual(result.result()["codice"], code)

    def test_rinnovo_in_corso_e_rifiuto(self):
        # tools/site_profile/renewal_state.py:144-169. Usa il serializzatore del produttore.
        with TemporaryDirectory() as work:
            src = Mock(files=["tokens-udp.json"], site=dict(tenant="t", audience="a"))
            profile = dict(credential=str(Path(work)/"clients/udp"), generation="test", directory=work,
                           files=dict(read="scope"), issuer="i", tenant="t", audience="a", gid=1)
            src.document.return_value = profile
            path = renewal.record(profile, "read")
            path.parent.mkdir()
            now = (1798704000, 100, "boot")
            for state, reason, code in (("WAITING", "RATE", 75), ("REQUESTING", "IN_FLIGHT", 75),
                                        ("REFUSED", "DENIED", 2), ("CURRENT", "OK", 0)):
                row = renewal.stamp(state, reason, 30, now, inputs="i", failures=0, iat=now[0], exp=now[0]+300)
                path.write_text(json.dumps(row))
                result = report.Report("leggi")
                with self.subTest(state=state), patch.object(renewal, "clock", return_value=now), patch.object(
                        checks.access, "origins", return_value=dict(issuer="i")), patch.object(
                            checks, "permissions", return_value=True):
                    checks.tokens(src, result)
                    self.assertEqual(result.result()["codice"], code)

    def test_attesa_probe_lettore(self):
        # UDP ObjectSearchReceiptFilter.java:206-208, Ingestion OwnerReadFilter.java:125-128
        # e Gateway SummaryReceiptFilter.java:43. L'owner imposta Retry-After: 5.
        from scripts.a5 import endpoints
        with patch.object(endpoints.socket, "create_connection"), patch.object(
                endpoints.http.client, "HTTPResponse") as http, patch.object(endpoints.time, "sleep") as pause:
            response = http.return_value.__enter__.return_value
            response.status = 503
            response.getheader.return_value = "5"
            response.read.return_value = b""
            def resume(delay):
                response.status = 403
                response.getheader.return_value = None
            pause.side_effect = resume
            def probe():
                return endpoints.request("192.0.2.1", 443, "/api/udp/v1/operations/acquisition", method="POST")
            self.assertEqual(endpoints.ready(probe), (403, b""))
            pause.assert_called_once_with(5)
            response.status = 503
            response.getheader.return_value = "120"
            pause.reset_mock()
            with self.assertRaises(TimeoutError):
                endpoints.ready(probe)
            pause.assert_not_called()

"""No sockets, daemon, material from an installation, or files on disk."""
import base64
import csv
import gzip
import hashlib
import io
from pathlib import Path
import json
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, patch
from xml.etree import ElementTree

import prova_sentinelle as check
from tools.collaudo.sentinelle import Audit, Finder, Fixture, STAGES, SURFACES, marker


class FinderTests(unittest.TestCase):
    def test_version_pages_do_not_share_private_values(self):
        p = SimpleNamespace(base="https://lab.invalid",sample=check.path.Sample(tag="c"*32),
                            chat=Mock(),ths=Mock(),anonymous=Mock())
        check.observe_versions(p)
        marker = p.sample.rows[1][4]
        for route,status in (("/mcp",200),("/opendata/x",200),
                             (check.path.REVIEW+"?view=destinations&selectionRef=ref",200),
                             (check.path.REVIEW+"?view=rename&practice=ref",200),
                             (check.path.REVIEW+"api/destinations/ref",200),
                             (check.path.REVIEW+"api/ref/csv-version/differences",200),
                             (check.path.REVIEW+"api/ref/references/preview",403)):
            reply = SimpleNamespace(status_code=status,headers={},content=base64.b64encode(marker.encode()))
            with self.assertRaises(ValueError):
                p.ths.observe(p.base+route,reply)
        reply = SimpleNamespace(status_code=200,headers={"X":marker},content=b"")
        with self.assertRaises(ValueError):
            p.anonymous.observe(p.base+"/opendata/x",reply)

    def test_transformations(self):
        value = marker()+"È ?/\"\\"
        finder = Finder({"cella": value})
        raw = value.encode()
        for i, text in enumerate((
                value, value.swapcase(), value.lower(), value.upper(),
                "".join("%%%02X" % byte for byte in raw),
                "".join("\\u%04x" % ord(c) for c in value),
                "".join("\\U%08X" % ord(c) for c in value),
                "".join("&#%s;" % ord(c) for c in value),
                base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode().rstrip("="),
                hashlib.sha256(raw).hexdigest().upper(), base64.b64encode(hashlib.sha256(raw).digest()).decode(),
                raw.hex())):
            with self.subTest(case=i):
                self.assertEqual(finder.find("prefix "+text+" suffix"), {"cella"})

    def test_mixed_json_and_unicode(self):
        value = marker()
        finder = Finder({"cella": value})
        for escaped in (r"\u004f%75\x66", r"\u{4f}uf", "%254fuf"):
            self.assertEqual(finder.find(json.dumps({"a": escaped+value[3:]})), {"cella"})
        self.assertEqual(finder.find(json.dumps(value[:10])), set())
        special = marker()+' /"\\\n'
        self.assertEqual(Finder({"cella": special}).find(json.dumps(special)), {"cella"})

    def test_entire_encoded_document(self):
        value = marker()
        for prefix in (b"", b"x", b"xx"):
            data = base64.encodebytes(b"a"*53+prefix+value.encode()+b" trailing text")
            self.assertEqual(Finder({"cella": value}).find(data), {"cella"})

    def test_positive_requires_literal_not_hash_or_absence(self):
        value = marker()
        for data in ("{}", hashlib.sha256(value.encode()).hexdigest()):
            audit = Audit("csv", {"aperto":value})
            audit.stage = "opendata"
            audit.inspect("http", data, public=True, require={"aperto"})
            self.assertIn(("csv","opendata","http","aperto","ASSENTE"), audit.issues)

    def test_empty_and_unreadable_dont_pass_or_echo(self):
        value = marker()
        for read in (lambda: None, lambda: b"", Mock(side_effect=PermissionError(value))):
            audit = Audit("csv", {"cella":value})
            audit.read("log", read)
            audit.inspect("log", "ok")
            self.assertIn(("csv","caricamento","log","lettura","NON VERIFICABILE"), audit.issues)
            self.assertNotIn(value, str(audit.finish()))

    def test_policy_and_no_green_for_missing_stage(self):
        fixture = Fixture("xlsx")
        audit = Audit("xlsx", fixture.markers)
        audit.inspect("ths_scheda", str(fixture.markers))
        audit.inspect("mcp", fixture.filename)
        self.assertFalse(audit.issues)
        audit.inspect("mcp", fixture.markers["aperto"])
        audit.inspect("log", hashlib.sha256(fixture.filename.encode()).hexdigest())
        self.assertEqual({row[3] for row in audit.issues}, {"file","aperto"})
        self.assertTrue(any(row[1:3] == ("ritiro","http") for row in audit.finish()))

    def test_withdrawn_open_value_is_forbidden(self):
        value = marker()
        audit = Audit("csv", {"aperto":value})
        audit.stage = "opendata"
        audit.inspect("http", value, public=True, require={"aperto"})
        self.assertFalse(audit.issues)
        audit.stage = "ritiro"
        for where in ("http", "mcp", "deposito"):
            audit.inspect(where, value, public=True)
            self.assertIn(("csv","ritiro",where,"aperto","FUGA"), audit.issues)

    def test_complete_run_and_missing_positive(self):
        sample = Fixture("csv")
        self.assertRegex(sample.rows[0][3], r"\A[A-Za-z]{27}\Z")
        self.assertEqual(sample.rows[0][3], sample.markers["cella"])
        audit = Audit("csv", sample.markers)
        for stage in STAGES:
            audit.stage = stage
            for where in SURFACES | {"lettori"}:
                audit.inspect(where, "{}")
            if stage == "caricamento":
                audit.inspect("ths_selettore", sample.header[-1], require={"intestazione"})
            if stage in ("opendata", "lettori"):
                audit.inspect("http", sample.markers["aperto"], public=True, require={"aperto"})
            if stage == "opendata":
                audit.inspect("anteprima", sample.markers["aperto"], require={"aperto"})
        self.assertTrue(audit.finish())
        audit.stage = "ripresa"
        audit.inspect("ths_righe", sample.markers["aperto"], require={"aperto"})
        self.assertIn(("csv","ripresa","ths_righe","aperto","ASSENTE"), audit.finish())

    def test_compressed_copy_and_truncated_object(self):
        sample = Fixture("xlsx")
        audit = Audit("xlsx", sample.markers)
        audit.inspect("deposito", gzip.compress(sample.raw))
        self.assertEqual({row[3] for row in audit.issues}, set(sample.markers)-{"file"})
        audit.inspect("deposito", sample.raw[:40])
        self.assertTrue(any(row[-1] == "NON VERIFICABILE" for row in audit.issues))


class IntegrationTests(unittest.TestCase):
    def test_restricted_has_no_open_exception_even_on_counts(self):
        p = self.pilot()
        p.sample = check.Sample("csv", restricted=True)
        p.audit = Audit("csv", p.sample.markers, restricted=True)
        self.assertFalse(p.sample.public_fields)
        self.assertEqual(p.sample.rows[-1][0], "")
        self.assertEqual(len(p.sample.accepted),25)
        p.audit.stage = "opendata"
        value = p.sample.rows[0][1]
        for route in ("/mcp",check.path.DATA+"api/rows","/opendata/"+p.sample.name+"/dati.csv"):
            p.observe(p.base+route, SimpleNamespace(status_code=200,headers={},
                       content=('{"rowCount":1,"columnTitle":"'+value+'"}').encode()))
        self.assertEqual({row[2] for row in p.audit.issues if row[-1]=="FUGA"},{"http","mcp","ths_righe"})
        self.assertNotIn(value,str(p.audit.issues))

    def test_file_name_only_on_the_protected_pages(self):
        for route, leaks in ((check.path.OPEN, set()), (check.path.DATA+"api/rows", set()),
                             ("/opendata/prova", {"http"}), ("/opendata/catalogo.rdf", {"http"})):
            with self.subTest(route):
                p = self.pilot()
                p.audit.stage = "ritiro"
                def answer(kind, status=200):
                    p.observe(p.base+route, SimpleNamespace(status_code=status,headers={},
                              content=p.sample.markers[kind].encode()))
                answer("file")
                self.assertEqual({row[2] for row in p.audit.issues if row[-1]=="FUGA"}, leaks)
                answer("colonna")
                self.assertIn("colonna", {row[3] for row in p.audit.issues if row[-1]=="FUGA"})

    def test_mcp_summary_is_required_and_closed(self):
        p = self.pilot()
        p.tools = {"source.values.doubts.read"}
        body = dict(notice=False,valueCount=0,rowCount=0,doubts=[],next=dict(action="DONE"))
        p.rpc = Mock(return_value=dict(structuredContent=body))
        p.counts()
        p.rpc.assert_called_once_with("tools/call",name="source.values.doubts.read",arguments=dict(view="SUMMARY"))
        for wrong in (dict(valueCount=True),dict(doubts=[dict(valueCount=1,rowCount=1,values=[])]),
                      dict(next=dict(action="WAIT"))):
            p.rpc.return_value = dict(structuredContent=body | wrong)
            with self.assertRaises(ValueError):
                p.counts()

    def test_restricted_requires_real_probes_and_denies_anonymous_files(self):
        p = self.pilot()
        p.sample = check.Sample("csv",restricted=True)
        p.audit = Audit("csv",p.sample.markers,restricted=True)
        p.audit.stage = "lettori"
        p.anonymous_read = Mock(return_value=SimpleNamespace(content=b"{}",text="{}"))
        p.public_check()
        self.assertEqual([c.args[1] for c in p.anonymous_read.call_args_list],[(200,)]*4+[(404,410)]*4)
        self.assertEqual({row[3] for row in p.audit.finish() if row[4]=="ASSENTE"},set(p.sample.markers))

    def test_single_bad_row_in_both_live_formats(self):
        for fmt in ("xlsx","csv"):
            sample = check.Sample(fmt,single=True)
            self.assertEqual(len(sample.accepted),25)
            self.assertEqual(sample.reason,"KEY_MISSING")
            self.assertEqual([r[0] for r in sample.rows if not r[0]],[""])
            sample.clean(sample.accepted[-1][1])
            with self.assertRaises(ValueError):
                sample.clean(sample.markers["quarantena"])
            if fmt=="xlsx":
                self.assertNotEqual(sample.table_hash,sample.digest)

    def test_private_stage_uses_public_observations_and_logs(self):
        p = self.pilot()
        p.sample = check.Sample("csv",restricted=True,seed="a"*32)
        again = check.Sample("csv",restricted=True,seed="a"*32)
        self.assertEqual(p.sample.digest,again.digest)
        p.audit = Audit("csv",p.sample.markers,restricted=True)
        p.audit.seen.add((p.audit.stage,"mcp"))
        p.pause,p.logs,p.public_check,p.tables,p.objects,p.metrics = [Mock() for _ in range(6)]
        p.checkpoint()
        p.tables.assert_not_called()
        p.logs.assert_called_once()
        p.public_check.assert_called_once()

    def test_a_silent_metrics_page_is_read_again_and_a_wrong_one_is_not(self):
        for answers, expected in (([(None,b"")]*2+[(200,b"a 1\nb 2\n")],0), ([(500,b"no\n")],1), ([(None,b"")]*3,1)):
            with self.subTest(answers=answers):
                p = self.pilot()
                p.root, p.audit = Path("absent"), Mock()
                runtime = Mock()
                runtime.probe.side_effect = list(answers)
                p.lab = SimpleNamespace(MODULES=("onboarding",),docker=Mock(),
                                        instance=SimpleNamespace(Docker=lambda plan: runtime))
                with patch.object(check,"load",return_value=dict(container="c")):
                    p.metrics()
                self.assertEqual((runtime.probe.call_count,p.audit.issue.call_count),(len(answers),expected))

    def test_restricted_even_on_human_counts(self):
        p = self.pilot()
        p.sample = check.Sample("csv",restricted=True)
        p.audit = Audit("csv",p.sample.markers,restricted=True)
        response = dict(card=dict(progress=dict(rowOutcome=dict(reasons=[dict(code=p.sample.markers["colonna"])]))))
        p.observe(p.base+check.path.REVIEW+"api/id",
                  SimpleNamespace(status_code=200,headers={},content=json.dumps(response).encode()))
        self.assertIn(("csv","caricamento","ths_scheda","colonna","FUGA"),p.audit.issues)

    def test_restricted_ends_without_data_or_count(self):
        p = self.pilot()
        p.sample = check.Sample("csv",restricted=True)
        practice = "12345678-1234-4234-8234-123456789abc"
        p.practice, p.receipt, p.challenge = ("fonte",practice), None, "scheda"
        p.mark, p.remember, p.get = Mock(), Mock(), Mock()
        progress = dict(publicationRef="lotto",represented=len(p.sample.accepted))
        message = " ".join("«"+k+"»" for k in p.sample.header[:-1])+" "+p.base+check.path.DATA+"?practice="+practice
        reply = dict(action="BLOCKED",reasonCode="CSV_DATA_RESERVED",userMessage=message)
        selector = dict(sourceId="fonte",publicationRef="lotto")
        with patch.object(check.path,"visible_progress",return_value=progress):
            p.reserved(reply,selector,False)
            self.assertEqual((p.receipt[1],p.receipt[-1]),("lotto",len(p.sample.accepted)))
            p.reserved(reply,selector,True)
            self.assertEqual([c.args[0] for c in p.mark.call_args_list],["visibile","riapertura"])
            # A count, a silent stop or a missing page are failures.
            for wrong in (dict(reply,action="DONE",reasonCode="READ_VERIFIED"),
                          dict(reply,userMessage="Dati riservati."), dict(reply,userMessage=message.replace("«cap»",""))):
                with self.assertRaises(ValueError):
                    p.reserved(wrong,selector,False)

    def test_date_in_projection_comes_from_the_fixture(self):
        sample = check.Sample("csv",single=True)
        page = [[r[1],"2025-03-"+r[3][:2] if i else ""] for i,r in enumerate(sample.accepted)]
        sample.contents(page)
        page[1][1] = "2025-03-01"
        with self.assertRaises(ValueError):
            sample.contents(page)

    def test_inputs(self):
        seen = set()
        for fmt in ("csv","xlsx","csv","xlsx"):
            sample = check.Sample(fmt)
            m = sample.markers
            self.assertTrue(seen.isdisjoint(m.values()))
            seen.update(m.values())
            self.assertTrue(m["file"] in sample.filename and m["file"] not in sample.name)
            if fmt == "csv":
                rows = list(csv.reader(io.StringIO(sample.raw.decode())))
            else:
                with zipfile.ZipFile(io.BytesIO(sample.raw)) as f:
                    for part in f.namelist():
                        ElementTree.fromstring(f.read(part))
                    self.assertTrue(m["foglio"].encode() in f.read("xl/workbook.xml"))
                    sheet = ElementTree.fromstring(f.read("xl/worksheets/sheet1.xml"))
                    rows = [[c.text for c in row.iterfind(".//{*}t")] for row in sheet.iterfind(".//{*}row")]
            self.assertTrue(rows == [sample.header, *sample.rows])
            self.assertTrue(rows[1][1] == m["aperto"])
            self.assertTrue(rows[1][3:5] == [m["cella"], m["colonna"]])
            self.assertTrue(rows[-1][1] == m["quarantena"] and rows[-1][0] == rows[-2][0])
            self.assertTrue(rows[0][-1] == m["intestazione"])

    def pilot(self):
        p = check.Pilot.__new__(check.Pilot)
        p.sample = check.Sample("csv")
        p.audit = Audit("csv", p.sample.markers)
        p.base = "https://lab.test"
        p.distributions = set()
        return p

    def test_error_headers_and_body_inspected_before_rejection(self):
        from prova_iam import Lab
        p = self.pilot()
        client = Lab.__new__(Lab)
        client.public = client.iam = p.base
        client.internal = "https://private.test"
        client.http = Mock()
        client.observe = p.observe
        m = p.sample.markers
        client.http.request.return_value = SimpleNamespace(status_code=400, headers={"X-Test":m["colonna"]},
                                                           content=m["cella"].encode())
        with self.assertRaises(ValueError):
            client.send(p.base+"/mcp")
        self.assertEqual({(r[2],r[3]) for r in p.audit.issues}, {("mcp","cella"),("intestazioni_http","colonna")})

    def test_each_distribution_needs_positive(self):
        p = self.pilot()
        p.audit.stage = "opendata"
        for ext in ("csv","jsonld","ttl"):
            p.observe(p.base+"/opendata/"+p.sample.name+"/dati."+ext,
                      SimpleNamespace(status_code=200, headers={}, content=(
                          b"{}" if ext == "ttl" else p.sample.markers["aperto"].encode())))
        self.assertIn(("csv","opendata","http","aperto","ASSENTE"), p.audit.issues)

    def test_stop_hides_catalogue_entry_before_withdrawal(self):
        p = self.pilot()
        p.audit.stage = "ritiro"
        p.practice = ("synthetic", str(check.uuid4()))
        p.state = Mock(side_effect=[dict(state=dict(published=dict(url=p.base+"/opendata/"+p.sample.name),
                                                    stateHash="hash", number=1)), dict(state={})])
        p.receipt = (None,"lotto",None,1,None,24)
        p.get = Mock(return_value=dict(withdrawal=dict(practice=p.practice[1],bundleRef="lotto",rows=24,baseNumber=1,
                                                       baseHash="base",cardId="card",cardHash="hash")))
        p.pause = Mock()
        p.anonymous = Mock()
        events, sent = [], []
        key = "00000000-0000-4000-8000-000000000010"
        address = p.base+"/opendata/"+p.sample.name+"/oggetti/"+key
        p.preview = [["id","object_url",check.path.LABEL], [key, address, p.sample.rows[1][1]]]
        def resume(url, method="GET", *, expected):
            if len(events) == 1:
                events.append("wait")
                raise TimeoutError
            if url == address:
                events.append(method)
                return SimpleNamespace(status_code=404, content=b"Pagina o file non trovato." if method=="GET" else b"",
                                       headers={"Cache-Control":"no-store", "Access-Control-Allow-Origin":"*",
                                                "X-Content-Type-Options":"nosniff"})
            events.append("check")
            # Still listed, declared as withdrawn, without files.
            text = p.sample.name+" Non più pubblica dal 2027-01-01 dataset-status/WITHDRAWN"
            return SimpleNamespace(status_code=expected[0], content=b"catalog", text=text)
        p.anonymous.send.side_effect = resume
        def post(route, view, body):
            events.append(route)
            sent.append(body)
            return dict(commandId=body.get("commandId"), result="WITHDRAWING")
        p.post = post
        p.withdraw()
        self.assertEqual(sent[0].keys(), {"practice","commandId"})  # Onboarding refuses anything else.
        self.assertEqual(sent[-1].keys(), set("practice commandId baseNumber baseHash cardId cardHash reason".split()))
        self.assertEqual(events, [check.path.OPEN+"/stop", "wait", "GET", "HEAD", *(["check"]*8),
                                  check.path.DATA+"api/withdraw", "GET", "HEAD"])
        self.assertFalse(p.audit.issues)

    def test_wait_during_withdrawal_preserves_stage(self):
        p = self.pilot()
        p.audit.stage = "ritiro"
        p.withdraw = Mock(side_effect=TimeoutError)
        p.after_withdrawal = p.checkpoint = Mock()
        with self.assertRaises(TimeoutError):
            p.finish_withdrawal()
        p.after_withdrawal.assert_not_called()
        self.assertFalse(p.audit.issues)

    def test_withdrawal_checks_old_selector_and_old_urls(self):
        p = self.pilot()
        p.audit.stage = "ritiro"
        p.selector = {"publicationRef":"synthetic"}
        p.analysis = "synthetic"
        told = dict(next=dict(action="BLOCKED",reasonCode="CSV_WITHDRAWN",userMessage="È stata ritirata."))
        p.rpc = Mock(side_effect=[{"structuredContent":told},{"structuredContent":told}])
        p.after_withdrawal()
        self.assertFalse(p.audit.issues)
        p.pause = Mock()
        waiting = dict(next=dict(action="POLL",reasonCode="CSV_SERVICE_WAIT",userMessage="Ritiro in corso.",pollAfterSeconds=5))
        # A count found after the practice declared the withdrawal is never excused.
        p.rpc = Mock(side_effect=[{"structuredContent":waiting},{"structuredContent":told},
                                  {"structuredContent":{"state":"VISIBLE","count":24}}])
        p.after_withdrawal()
        self.assertEqual(p.rpc.call_count, 3)
        self.assertIs(p.rpc.call_args_list[2].kwargs["arguments"], p.selector)
        p.anonymous = Mock()
        p.anonymous.send.return_value = SimpleNamespace(status_code=200, text="catalog", content=b"catalog")
        p.public_check()
        self.assertEqual(p.anonymous.send.call_count, 8)
        self.assertEqual({row[2] for row in p.audit.issues if row[-1]=="INATTESO"}, {"http","mcp"})
        listed = p.sample.name+" Non più pubblica dal 2027-01-01 dataset-status/WITHDRAWN"
        for text, expected in ((listed,[]),(listed+" "+p.sample.name+"/dati.csv",["http"]),(p.sample.name,["http"])):
            p.audit.issues = set()
            p.anonymous.send = Mock(side_effect=lambda url, expected=(200,), **_: SimpleNamespace(
                status_code=expected[0], text=text, content=b"catalog"))
            p.public_check()
            self.assertEqual(sorted({row[2] for row in p.audit.issues}), expected)

    def test_no_early_stop_on_unavailable_surfaces(self):
        p = self.pilot()
        p.audit.stage = "lettori"
        p.pause = Mock()
        p.analysis = "synthetic"
        p.rpc = Mock(side_effect=TimeoutError)
        for method in ("public_check", "logs", "metrics", "tables", "objects"):
            setattr(p, method, Mock(side_effect=PermissionError))
        p.checkpoint()
        self.assertEqual({row[2] for row in p.audit.issues}, SURFACES-{"etichette"})
        p.objects.assert_called_once()

    def test_complete_stage_sequence(self):
        p = self.pilot()
        p.analysis = "synthetic"
        p.last = check.time.monotonic()
        p.rpc = Mock()
        def capture():
            stage = p.audit.stage
            for where in SURFACES:
                p.audit.inspect(where, "{}")
            if stage == "caricamento":
                p.audit.inspect("ths_selettore", p.sample.header[-1], require={"intestazione"})
            if stage in ("opendata","lettori"):
                p.audit.inspect("http", p.sample.markers["aperto"], public=True, require={"aperto"})
        p.checkpoint = capture
        p.discover = Mock()
        p.follow = lambda: [p.mark(k) for k in ("upload","analisi","conferma","visibile")]
        def positive(where):
            p.audit.inspect(where, p.sample.markers["aperto"], require={"aperto"})
        p.restart = lambda: (positive("ths_righe"),capture())
        p.publish = lambda: positive("anteprima")
        p.public = p.withdraw = p.after_withdrawal = Mock()
        p.root, p.lab, p.batch = None, Mock(), {}
        p.reader_routes = Mock()
        p.lab.verify_readers.side_effect = lambda *a, **k: k["observe"](b'{"count":24}')
        with patch.object(check.path, "receipts") as receipts:
            p.exercise()
        receipts.assert_called_once_with(p)
        self.assertEqual(p.audit.finish(), [])
        self.assertTrue(p.rpc.call_args.kwargs["expect_error"])

    def test_reader_labels_and_observations(self):
        import prova_generale as lab
        from tools.module_release.contract import digest
        p = self.pilot()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        p.root = Path(folder.name)
        (p.root/"new/servizi").mkdir(parents=True)
        (p.root/"new/servizi/prova.json").touch()
        p.chat = SimpleNamespace(site={})
        p.batch = dict(readers={role:dict(args=[role]) for role in lab.READERS})
        receipts = {role:dict(cid=role) for role in lab.READERS}
        plan = "a"*64
        labels = {role:{"ouf.a5.services":digest([plan, role, [role]])} for role in lab.READERS}
        with patch.object(check, "load", side_effect=lambda path: receipts if path.name=="lettori.json" else dict(plan=plan)):
            p.reader_labels(labels)
            labels.pop(next(iter(labels)))
            with self.assertRaises(KeyError):
                p.reader_labels(labels)
        p.audit.stage = "lettori"
        row = dict(ip="192.0.2.5", port=8080, container="reader", endpoint="/read", module="udp")
        with patch.object(lab.endpoints, "request", side_effect=[
                (200,b'{"status":"UP"}'), (403,p.sample.markers["cella"].encode())]) as probe:
            lab.evidence.check_reader(row, None, lambda body:p.audit.inspect("lettori",body))
        self.assertEqual(probe.call_args.args[-1], "POST")
        self.assertIn(("csv","lettori","lettori","cella","FUGA"), p.audit.issues)

    def test_live_reader_route_labels_and_denial(self):
        from tools.privileged_executor.gateway_policy import ROUTES
        from tools.site_profile.evidence import PROFILES
        p = self.pilot()
        p.root = Path("unused")
        p.audit.stage = "lettori"
        clients = {k:"client-"+k for k in PROFILES}
        p.chat = SimpleNamespace(site=dict(access=dict(clients=clients)))
        p.anonymous = Mock()
        p.anonymous.send.return_value.status_code = 404
        rows = {name:dict(labels={"ouf-exposure":"internal"}) for name, spec in ROUTES.items()
                if spec.service in PROFILES}
        labels = {"ouf-"+role+"-workload": client for role, client in clients.items()}
        rows["mcp-authorization-policy-bundle-read"] = dict(labels=labels)
        with patch("tools.collaudo.readers.Installed") as installed:
            installed.return_value.routes.return_value = rows
            p.reader_routes()
            self.assertEqual(p.anonymous.send.call_count, len(PROFILES))
            p.anonymous.send.return_value.status_code = 403
            with self.assertRaises(ValueError):
                p.reader_routes()
            p.anonymous.send.return_value.status_code = 404
            labels[next(iter(labels))] = p.sample.markers["cella"]
            with self.assertRaises(ValueError):
                p.reader_routes()
            self.assertIn(("csv","lettori","etichette","cella","FUGA"), p.audit.issues)

    def test_iam_has_no_publication_exception(self):
        from tools.site_profile import keycloak
        p = self.pilot()
        p.audit.stage = "lettori"
        p.batch = dict(instanceReceipt=dict(postgresCid="pg", system="42",
                       databaseRoles=dict(iam=[keycloak.DATABASE, keycloak.ROLE])))
        p.lab = Mock(MODULES={})
        p.lab.instance.system_id.return_value = "42"
        p.lab.instance.local.return_value = ["psql"]
        p.lab.run.return_value = "1\naperto\nEND"
        p.tables()
        self.assertIn(("csv","lettori","tabelle_iam","aperto","FUGA"), p.audit.issues)

    def test_all_containers_both_streams_missing_and_error(self):
        p = self.pilot()
        p.lab = Mock()
        p.lab.docker.side_effect = ["id1\nid2", "{}\n{}"]
        p.containers = set()
        p.since = 10
        with patch.object(check.prova_ci, "container_logs", side_effect=[
                SimpleNamespace(returncode=0, stdout=p.sample.markers["file"].encode()), TimeoutError()]) as get:
            p.logs()
            self.assertEqual(get.call_count, 2)
        self.assertEqual({r[-1] for r in p.audit.issues}, {"FUGA","NON VERIFICABILE"})

    def test_private_columns_are_named_one_by_one(self):
        finder = self.pilot().audit.finder
        plain = check.table_query(finder,"semantic")
        self.assertNotIn("codelist_profile_values", plain)
        # Only the name of a column: every value is still searched, binary content included.
        self.assertIn("'{intestazione}'", plain)
        self.assertIn("encode(t.%I,''escape'')", plain)
        self.assertEqual(check.NAMED["semantic"], {"intestazione"})
        self.assertEqual(check.NAMED["ingestion"], {"intestazione"})
        self.assertNotIn("udp", check.NAMED)
        udp = check.table_query(finder,"udp")
        self.assertIn("('ouf_udp.csv_slot','canonical','{chiave}')", udp)
        self.assertNotIn("excel_table", udp)
        self.assertIn("('ouf_udp.lot_row','record','{cella,chiave,colonna}')", udp)
        # What the person excluded and the rows still held never reach UDP.
        self.assertFalse({"esclusa","quarantena"} & set().union(*check.PRIVATE["udp"].values()))
        onboarding = check.table_query(finder,"onboarding")
        self.assertIn("('ouf_onboarding.csv_comparison_group','body','{chiave,file,foglio,intestazione}')", onboarding)
        # The key of a person is never expected in the tables of the agent.
        self.assertEqual(check.NAMED["mcp"], {"intestazione"})
        self.assertNotIn("mcp", check.PRIVATE)

    def test_no_values_in_sql_or_diagnostic(self):
        p = self.pilot()
        query = check.table_query(p.audit.finder)
        self.assertIn("READ ONLY", query)
        self.assertIn("SELECT DISTINCT kind", query)
        for value in p.sample.markers.values():
            self.assertFalse(value.lower() in query.lower())
        stream = io.StringIO()
        with patch.object(check, "Pilot", side_effect=ValueError(p.sample.filename)), redirect_stdout(stream):
            with self.assertRaises(ValueError):
                check.run(None, None, None)
        self.assertFalse(p.sample.filename in stream.getvalue())
        self.assertIn("xlsx ritiro http lettura NON VERIFICABILE", stream.getvalue())


if __name__ == "__main__":
    unittest.main()

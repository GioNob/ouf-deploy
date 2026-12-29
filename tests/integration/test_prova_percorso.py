"""Synthetic exchanges only. No sockets or database."""
import unittest
from unittest.mock import Mock, patch

import prova_percorso as pilot


class PathTest(unittest.TestCase):
    def test_new_file_and_conflicts(self):
        a, b = pilot.Sample(), pilot.Sample()
        self.assertNotEqual(a.raw, b.raw)
        self.assertEqual(a.rows[-1][0], a.rows[-2][0])
        self.assertNotEqual(a.rows[-1][1], a.rows[-2][1])
        for value in (a.rows[-1][1], a.rows[-2][1], a.rows[0][4], a.rows[0][5], pilot.INVALID):
            with self.assertRaises(ValueError):
                a.clean("catalog " + value)

    def test_note_must_come_from_chat(self):
        entry = dict(section="FIELD", target=pilot.OMIT, comment=pilot.NOTE)
        self.assertFalse(pilot.feedback(dict(reviewFeedback=[entry])))
        entry["note"] = pilot.NOTE
        self.assertTrue(pilot.feedback(dict(data=dict(status="CHANGES_REQUESTED", items=[entry]))))
        self.assertTrue(pilot.feedback(dict(reviewFeedback=[entry])))

    def test_resume_exact_arguments(self):
        args = dict(resumeArguments={"commandKey":"opaque"})
        step = dict(tool="ouf.wait", arguments=args, pollAfterSeconds=5)
        self.assertEqual(pilot.choose(step, None), step)
        self.assertIs(pilot.choose(step, None)["arguments"], args)
        with self.assertRaises(ValueError):
            pilot.choose(dict(alternatives=[step, step]), None)

    def pilot(self):
        p = pilot.Pilot.__new__(pilot.Pilot)
        p.sample = pilot.Sample()
        p.end = pilot.time.monotonic()+120
        p.mark = Mock()
        p.base = "https://lab.test"
        p.approved = True
        p.upload_started = False
        p.keys = {}
        p.analysis = "analysis"
        p.plan = p.saved = p.receipt = None
        p.practice = ("synthetic",str(pilot.uuid4()))
        p.tools = pilot.TOOLS
        return p

    def test_picker_confirms_only_the_previewed_header(self):
        for columns in (pilot.HEADER, pilot.HEADER[::-1]):
            p = self.pilot()
            ref, asset = str(pilot.uuid4()), str(pilot.uuid4())
            handoff = dict(decisionKind="CHOOSE_FILE", reviewUrl=p.base+pilot.PICKER+"?handoff="+ref)
            p.get = Mock(return_value=dict(csrfHeader="X-CSRF", csrfToken="synthetic"))
            p.ths = Mock()
            p.ths.send.side_effect = [
                Mock(status_code=200, **{"json.return_value":dict(columns=columns)}),
                Mock(status_code=201, **{"json.return_value":dict(status="STAGED", mediaType="text/csv", assetId=asset)})]
            if columns != pilot.HEADER:
                with self.assertRaises(ValueError):
                    p.human(handoff)
                self.assertEqual(p.ths.send.call_count, 1)
                continue
            p.human(handoff)
            preview, upload = p.ths.send.call_args_list
            self.assertEqual(preview.args[0], p.base+pilot.PICKER+"upload?preview=1&handoff="+ref)
            self.assertNotIn("X-Confirmed-CSV", preview.kwargs["headers"])
            self.assertEqual(upload.args[0], p.base+pilot.PICKER+"upload?handoff="+ref)
            self.assertEqual(upload.kwargs["headers"]["X-Confirmed-CSV"], p.sample.digest)
            self.assertEqual(upload.kwargs["headers"]["X-File-Name"], p.sample.name+".csv")
            self.assertNotIn("X-OUF-File-Name", upload.kwargs["headers"])
            self.assertEqual(preview.kwargs["data"], upload.kwargs["data"])
            self.assertEqual(p.asset, asset)

    def test_picker_confirms_selected_sheet_as_csv(self):
        from tools.collaudo.sentinelle import Fixture
        for ext, mime in (("xls", "application/vnd.ms-excel"),
                          ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")):
            for changed in (True, False):
                with self.subTest(ext=ext, changed=changed):
                    p = self.pilot()
                    p.sample = Fixture("xlsx")
                    # Transport only. The reader and its preview are doubles.
                    p.sample.mime = mime
                    p.sample.filename = "sample."+ext
                    ref, asset = str(pilot.uuid4()), str(pilot.uuid4())
                    p.get = Mock(return_value=dict(csrfHeader="X-CSRF", csrfToken="synthetic"))
                    p.ths = Mock()
                    sheets = [dict(index=0, name="other", selectable=True),
                              dict(index=1, name=p.sample.markers["foglio"], selectable=True)]
                    choice = dict(sheetIndex=0 if changed else 1, headerRow=1, fingerprint="sha256:"+"a"*64)
                    selected = dict(sheetIndex=1, headerRow=1, choice=choice, rejection=None,
                                    columns=[dict(name=k) for k in p.sample.header])
                    p.ths.send.side_effect = [
                        Mock(status_code=200, **{"json.return_value":dict(sheets=sheets, sheetIndex=-1)}),
                        Mock(status_code=200, **{"json.return_value":selected}),
                        Mock(status_code=201, **{"json.return_value":dict(status="STAGED", mediaType="text/csv", assetId=asset)})]
                    action = dict(decisionKind="CHOOSE_FILE", reviewUrl=p.base+pilot.PICKER+"?handoff="+ref)
                    if changed:
                        with self.assertRaises(ValueError):
                            p.human(action)
                        self.assertEqual(p.ths.send.call_count, 2)
                        continue
                    p.human(action)
                    first, preview, upload = p.ths.send.call_args_list
                    self.assertEqual(first.args[0], p.base+pilot.PICKER+"upload?preview=1&handoff="+ref)
                    self.assertEqual(preview.args[0], first.args[0]+"&sheet=1&header=1")
                    headers = upload.kwargs["headers"]
                    self.assertEqual(headers["X-Excel-Choice"], "1:1:"+choice["fingerprint"])
                    self.assertNotIn("X-Confirmed-CSV", headers)
                    self.assertEqual(headers["X-Content-SHA256"], p.sample.digest)
                    self.assertNotEqual(p.sample.table_digest, p.sample.digest)
                    self.assertEqual(p.asset, asset)

    def test_chat_must_not_offer_old_table_review(self):
        import json
        p = self.pilot()
        p.login, p.chat, p.auth = Mock(), Mock(), {}
        def reply(url, method, **kwargs):
            link = p.base+"/trusted-human/table-review/"
            return Mock(text=json.dumps(dict(id=kwargs["json"]["id"], result=dict(content=[dict(text=link)]))))
        p.chat.send.side_effect = reply
        with self.assertRaisesRegex(ValueError, "table-review"):
            p.rpc("tools/call", name=pilot.READ)

    def test_follow_wait_receipt_reopen(self):
        p = self.pilot()
        selector = dict(sourceId=p.practice[0], practiceRef=p.practice[1], publicationRef="bundle", canonicalType="address")
        wait = dict(action="POLL", tool=pilot.WAIT, arguments=dict(resumeArguments=selector), pollAfterSeconds=4)
        search = dict(action="CALL_TOOL", tool=pilot.SEARCH, arguments=selector)
        done = dict(action="DONE", outcome="SUCCEEDED")
        receipt = dict(state="VISIBLE", count=24, publicationRef="bundle", lotId=str(pilot.uuid4()),
                       sequenceNo=1, visibleHash="sha256:"+"a"*64)
        p.rpc = Mock(side_effect=[dict(structuredContent=body) for body in (
            dict(next=search), dict(next=wait), dict(next=search), dict(next=done,**receipt),
            dict(next=search), dict(next=done,**dict(receipt,sequenceNo=2)))])
        with patch.object(pilot.time, "sleep") as sleep:
            p.follow(reopen=True)
            sleep.assert_called_once_with(4)
            self.assertEqual(p.rpc.call_args_list[2].kwargs["arguments"], wait["arguments"])
            self.assertEqual(p.rpc.call_args_list[3].kwargs["arguments"], selector)
            with self.assertRaises(ValueError):
                p.follow(reopen=True)

    def test_review_preserves_choices_before_resubmission(self):
        cols = []
        for n, field in enumerate(pilot.HEADER):
            option = dict(optionId=str(n), openable=True, describesRecord=True, reader="DATE_DMY_V1",
                          vocabulary=pilot.ontopia.CITIES)
            cols.append(dict(title=field, ordinal=n, use="VALUE" if n else "KEY", options=[option]))
        card = dict(meaningReview=dict(columns=cols))
        selected = pilot.selections(card)
        self.assertEqual([c["open"] for c in selected], [False, True, True, True, False, False])
        self.assertEqual(selected[-1]["action"], "EXCLUDE")
        saved = [{k:v for k,v in c.items() if k != "ordinal"} for c in selected[:-1]]
        for col, choice in zip(cols,saved):
            col["choice"] = choice.copy()
        self.assertEqual(pilot.selections(card,saved),selected)
        cols[4]["choice"]["open"] = True
        with self.assertRaises(ValueError):
            pilot.selections(card,saved)

    def test_public_downloads_and_catalog_leak(self):
        import csv
        import io
        import json
        p = self.pilot()
        s = p.sample
        rows = [[r[1],r[2],r[3] if i else ""] for i,r in enumerate(s.rows[:-2])]
        p.preview = [pilot.PUBLIC, *rows]
        stream = io.StringIO(newline="")
        csv.writer(stream).writerows(p.preview)
        urls = []
        catalog = s.name+" "+ " ".join(s.name+"/dati."+ext for ext in ("csv","jsonld","ttl"))
        def get(url, headers):
            urls.append(url)
            data = {"csv":stream.getvalue(), "jsonld":json.dumps(rows if "dati." in url else [catalog]),
                    "ttl":json.dumps(rows) if "dati." in url else catalog, "rdf":"<r>"+catalog+"</r>"}
            return Mock(status_code=200, headers={"Content-Type":headers["Accept"]},
                        content=data.get(url.split(".")[-1],catalog+" "+pilot.DATE+" (1 cella non riconosciuta)").encode())
        p.anonymous = Mock()
        p.anonymous.send.side_effect = get
        p.public()
        self.assertEqual(len(set(urls)),8)
        self.assertTrue(all(u.startswith(p.base+"/opendata/") for u in urls))
        catalog += s.rows[4][4]
        with self.assertRaises(ValueError):
            p.public()

    def test_outcome_promotion_and_duplicate(self):
        # Onboarding a55c7f25 contracts/ouf.csv-version.v1: 01-new.json
        # outcome and receipt, then the same generation as base in 02-corrected.json.
        outcome = "sha256:15a6f8f0c2b0c21eb7ad7f8e74ef66e82f199c5310f2e45ac701ebb9f6654fb0"
        head = "sha256:537624e8ce88e05dccfab4d361e4e29dfd048792ccdac46fe63f9ecbd3c96669"
        visible = "sha256:5ce26a60fe6b54521c483ac5173ab5f79d32bc67637422d6d10f781f7faebb41"
        execution = dict(install=True, publish=True, outcome=outcome)
        receipt = ("source","bundle","lot",1,visible,24)
        row = dict(hash=head,seq=1,held=2,lot="lot",outcome=execution["outcome"],rows=26,
                   represented=24,excluded=[dict(reason="!KEY_REPEATED",count=2)])
        pilot.reconcile(receipt,execution,[row])
        with self.assertRaises(ValueError):
            pilot.reconcile(("source","bundle","lot",1,head,24), execution, [row])
        for bad in ([row,row],[dict(row,held=1)],[dict(row,outcome="other")],[dict(row,hash=visible)]):
            with self.assertRaises(ValueError):
                pilot.reconcile(receipt,execution,bad)
        with self.assertRaises(ValueError):
            pilot.reconcile(receipt,dict(execution,publish=False),[row])

    def test_retry_same_rpc_and_no_second_upload(self):
        import json
        p = self.pilot()
        p.login = Mock()
        p.chat, p.ths = Mock(), Mock()
        p.auth = {}
        def reply(url, method, **kwargs):
            return Mock(text=json.dumps(dict(id=kwargs["json"]["id"], result=dict(ok=True))))
        sent = []
        def flaky(*args, **kwargs):
            sent.append(kwargs["json"])
            if len(sent) == 1:
                raise TimeoutError
            return reply(*args, **kwargs)
        p.chat.send.side_effect = flaky
        p.ths.send.side_effect = TimeoutError
        with patch.object(pilot.time,"sleep"):
            self.assertTrue(p.rpc("tools/call",name=pilot.READ,arguments={"view":"ROW_MODEL"})["ok"])
            self.assertEqual(sent[0],sent[1])
            self.assertIsNone(p.post("/upload",dict(csrfHeader="X-CSRF",csrfToken="test"),p.sample.raw,True))
            self.assertEqual(p.ths.send.call_count,1)


    def test_local_publication_with_old_indices(self):
        pin = "a"*64
        delivery = dict(frame="frame",destinationSha256="callback",
                        policy=dict(manifestSha256=pin,commit="commit",namespaces=[pilot.ontopia.ONTO]))
        row = dict(frame=["frame",0,"ACTIVE",False],external=False,rejected=False,head="local",
                   live=dict(state="ACKED",publication_set_id="local",destination_hash="callback"),
                   release=[pin,"commit",0,"D-180","old",[pilot.ontopia.ONTO],"D-187/v1"])
        with self.assertRaisesRegex(ValueError,"Revisioni"):
            pilot.ontopia_check.reconcile(row,"tenant",delivery)
        # A person may publish before the installer is run again: the kept revisions are enough to go on.
        base = (dict(valueMaps=[]),dict(catalogHash="base"))
        with patch.object(pilot.ontopia_check,"base",return_value=base), \
                self.assertRaisesRegex(ValueError,"Catalogo vivo incoerente"):
            pilot.ontopia_check.reconcile(dict(row,preserved=True,maps=[],
                live=dict(row["live"],base_hash="other")),"tenant",dict(delivery,initialManifest=pin))

    def test_lost_confirmation_reads_the_card_first(self):
        p = self.pilot()
        p.ths = Mock()
        p.ths.send.side_effect = TimeoutError
        progress = dict(state="APPROVED", lockVersion=8)
        card = dict(challenge_id="same", configuration_hash="same", progress=progress)
        p.get = Mock(return_value=dict(card=card))
        result = p.post("/api/same/confirm",dict(card=card,csrfHeader="X-CSRF",csrfToken="test"),
                        dict(configurationHash="same",expectedVersion=7))
        self.assertEqual(result,progress)
        p.ths.send.assert_called_once()
        p.get.assert_called_once_with("/api/same")

    def test_choices_are_offered(self):
        def step(code,*args):
            return dict(reasonCode=code, alternatives=[dict(tool=pilot.DECIDE,arguments=a) for a in args])
        template = dict(commandKey="original",rowAction="PROPOSE")
        first = pilot.choose(step("CSV_PLAN_REQUIRED",template),None)["arguments"]
        self.assertEqual(first,dict(template,csvPlan=pilot.PLAN))
        self.assertEqual(pilot.choose(step("CSV_KEY_NOT_UNIQUE",template,dict(template,commandKey="other")),
                                      first["csvPlan"])["arguments"],first)
        resume = dict(rowAction="CONTINUE_REVIEW",commandKey="new")
        self.assertEqual(pilot.choose(step("CSV_REVIEW_COLUMNS",resume),pilot.PLAN)["arguments"],resume)
        with self.assertRaises(ValueError):
            pilot.choose(step("CSV_PLAN_REQUIRED",dict(template,csvPlan=dict(key=["other"]))),None)


    def test_two_cards_and_confirmation(self):
        from copy import deepcopy
        p = self.pilot()
        p.approved = p.noted = False
        p.asset = "asset"
        p.unit = dict(unitRef="table:0")
        p.batch = dict(ontopia=dict(catalogHash="catalog"))
        columns, leaves = [], []
        for n, field in enumerate(pilot.HEADER):
            option = dict(optionId=str(n), openable=True, describesRecord=True, reader="DATE_DMY_V1",
                          vocabulary=pilot.ontopia.CITIES)
            columns.append(dict(title=field, ordinal=n, use="VALUE" if n else "KEY", options=[option]))
            prop = ["","fullAddress","hasCity","startTime","postCode",""][n]
            target = dict(role="LOCAL_KEY" if not n else "PROPERTY",propertyIri=pilot.ontopia.ONTO+"CLV/"+prop)
            leaves.append(dict(field=field,target=target,action="EXCLUDE" if field==pilot.OMIT else "INCLUDE",
                               reader="DATE_DMY_V1",codelist=True,
                               dataAccessLabel="OPEN" if field in pilot.PUBLIC else "RESTRICTED"))
        source = dict(observed=dict(fileHash=p.sample.digest,rowCount=26),projection=dict(header=pilot.HEADER),
                      unitProfileRef=p.unit)
        model = dict(plan=dict(roots=dict(record=pilot.ADDRESS),leaves=leaves),source=source,
                     catalog=dict(hash="catalog"),result=dict(status="PASS"))
        refs = [str(pilot.uuid4()) for _ in range(3)]
        def view(n,version):
            ref = refs[n]
            outcome = dict(entered=24,held=2,reasons=[dict(code="KEY_REPEATED",count=2)])
            progress = dict(challengeId=ref,challengeExpired=False,lockVersion=version,state="IN_REVIEW",
                            configurationHash="hash",sourceId=p.practice[0],onboardingVersionId=p.practice[1],
                            basisHash="basis",profileHash="file",revision=2,receiptRef="ref",rowOutcome=outcome)
            return dict(csrfHeader="X-CSRF",csrfToken="test",card=dict(rowModel=model,progress=progress,
                        reviewSnapshot=dict(file=dict(assetId=p.asset)),source_id=p.practice[0],
                        onboarding_version_id=p.practice[1],meaningReview=dict(columns=deepcopy(columns),settled=n==2),
                        configuration_hash="hash",lockVersion=version,challenge_id=ref,status="CREATED",
                        termVerification="COMPLETE",termReviewFingerprint="sha256:"+"a"*64))
        first = view(0,1)
        choices = pilot.selections(first["card"])
        for c, selected in zip(columns,choices[:-1]):
            c["choice"] = {k:v for k,v in selected.items() if k != "ordinal"}
        partial, second = view(0,2),view(1,4)
        columns[-1]["choice"] = dict(action="EXCLUDE",open=False,checked=False)
        final = view(2,5)
        p.get = Mock(side_effect=[first,partial,second,final])
        p.post = Mock(side_effect=[dict(state="SAVED",version=2,confirmed=5),
                      dict(state="CHANGES_REQUESTED",onboardingVersionId=p.practice[1],lockVersion=3,
                           reviewFeedback=[dict(section="FIELD",target=pilot.OMIT,note=pilot.NOTE)]),
                      dict(state="IN_REVIEW",version=5,challengeId=refs[2],configurationHash="hash"),
                      dict(final["card"]["progress"],state="APPROVED",lockVersion=6)])
        p.review(refs[0])
        sent = p.post.call_args.args[2]["reviewFeedback"][0]
        self.assertFalse(p.approved)
        p.noted = pilot.feedback(dict(data=dict(status="CHANGES_REQUESTED",items=[dict(sent,note=sent["comment"])])))
        p.review(refs[1])
        self.assertTrue(p.approved)
        self.assertEqual(p.post.call_args.args[0],pilot.REVIEW+"api/"+refs[2]+"/confirm")

    def test_approval_is_bound_to_preview(self):
        p = self.pilot()
        p.receipt = ("synthetic","bundle","lot",1,"hash",24)
        form = dict(person=False,organization=False,themes={"REGI":"test"},frequencies={"IRREG":"test"},
                    offices={"data":"test"},columns=[
            dict(node="record",iri=f,field=f,open=True,personal=False,warning=False,location=True)
            for f in pilot.PUBLIC])
        state = dict(bundleRef="bundle", number=0,stateHash="hash")
        page = dict(state=state,form=form,draftVersion="v",visibilityHash="vh")
        draft = dict(rows=24,toDecide=0,draftHash="dh")
        live = dict(status="ACTIVE",published=dict(rows=24,url=p.base+"/opendata/"+p.sample.name))
        def get(path):
            if p.post.call_count == 0:
                return page
            if p.post.call_count == 1:
                return dict(page,input=p.post.call_args.args[2]["input"],cardHash="ch",
                            ready=True,state=dict(state,draft=draft))
            return dict(page,state=dict(state,**live))
        def post(path, view, request):
            if path.endswith("/preview"):
                return dict(header=["id",*pilot.PUBLIC,pilot.CITY+"_uri"],draftHash="dh",nextCursor=None,
                            items=[dict(id=str(n),values=[r[1],r[2],r[3] if n else "","urn:test"])
                                   for n,r in enumerate(p.sample.rows[:-2])])
            return dict(commandId=request["commandId"])
        p.get = Mock(side_effect=get)
        p.post = Mock(side_effect=post)
        p.publish()
        self.assertEqual(p.post.call_args.args[2]["cardHash"],"ch")
        self.assertEqual(p.post.call_args.args[2]["decision"],"APPROVE")
        self.assertEqual([c["header"] for c in p.post.call_args_list[0].args[2]["input"]["columns"]],pilot.PUBLIC)


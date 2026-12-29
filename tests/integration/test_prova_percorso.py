"""Synthetic exchanges only. No sockets or database."""
import unittest
from unittest.mock import Mock, patch

import prova_percorso as pilot


class PathTest(unittest.TestCase):
    def test_two_sheets_one_original_distinct_csv(self):
        import zipfile
        for fmt in ("xls", "xlsx"):
            a, b = pilot.sheets(fmt)
            self.assertEqual(a.raw, b.raw)
            self.assertEqual(a.raw, pilot.sheets(fmt)[0].raw)
            self.assertNotEqual(a.table_hash, b.table_hash)
            self.assertEqual([a.sheet, b.sheet], [(0, 1), (1, 3)])
            for sample in (a, b):
                self.assertEqual(sample.rows[-1][0], "")
                self.assertEqual(len(sample.accepted), len(sample.rows)-1)
                sample.contents(sample.accepted)
                with self.assertRaises(ValueError):
                    sample.clean(sample.rows[-1][1])
            if fmt == "xlsx":
                with zipfile.ZipFile(pilot.io.BytesIO(a.raw)) as f:
                    for i, sample in enumerate((a,b),1):
                        xml = pilot.ElementTree.fromstring(f.read(f"xl/worksheets/sheet{i}.xml"))
                        rows = [[c.text or "" for c in r.iterfind(".//{*}t")] for r in xml.iterfind(".//{*}row")]
                        self.assertEqual(rows[sample.sheet[1]-1:], [sample.header,*sample.rows])
            else:
                self.assertTrue(a.raw.startswith(bytes.fromhex("d0cf11e0a1b11ae1")))
                self.assertIn(b.rows[1][1].encode(), a.raw)
                # Read back with POI 5.4.1 and compared to both RFC4180 tables.
                self.assertEqual(a.digest, "sha256:c14aa48802c1ecb20c3ebbf06c4a32d1f52a0324818c0cde3fe2284cc86d841f")

    def test_sheet_confirmation_is_bound_to_preview(self):
        p = self.pilot()
        a, p.sample = pilot.sheets("xls")
        fingerprint = "sha256:"+"b"*64
        view = dict(sheets=[dict(index=i,name=s.sheet_name,selectable=True,hidden=False)
                            for i,s in enumerate((a,p.sample))],
                    sheetIndex=1, headerRow=3, columns=[dict(name=f) for f in pilot.HEADER],
                    choice=dict(sheetIndex=1, headerRow=3, fingerprint=fingerprint))
        for wrong in (dict(sheetIndex=0), dict(headerRow=2), dict(fingerprint="bad")):
            with self.assertRaises(ValueError):
                pilot.excel_choice(p.sample, dict(view,choice=view["choice"] | wrong))
        p.get = Mock(return_value=dict(csrfHeader="X-CSRF",csrfToken="test"))
        p.ths = Mock()
        p.ths.send.side_effect = [
            Mock(status_code=200, **{"json.return_value":view}),
            Mock(status_code=201, **{"json.return_value":dict(status="STAGED",mediaType="text/csv",assetId=str(pilot.uuid4()))})]
        p.human(dict(decisionKind="CHOOSE_FILE",reviewUrl=p.base+pilot.PICKER+"?handoff="+str(pilot.uuid4())))
        preview, upload = p.ths.send.call_args_list
        self.assertIn("&sheet=1&header=3",preview.args[0])
        self.assertEqual(upload.kwargs["headers"]["X-Excel-Choice"], "1:3:"+fingerprint)
        self.assertEqual(upload.kwargs["headers"]["X-Content-SHA256"],p.sample.digest)
        self.assertNotIn("X-Confirmed-CSV",upload.kwargs["headers"])

    def test_term_decision_and_wait_are_distinct(self):
        plan = dict(contract="ouf.csv.term-plan.v1",state="READY",version=9,canPublish=True,
                    canDecide=True,hash="a"*64,itemCount=5,completedCount=5)
        self.assertEqual(pilot.term_action(plan, False), ("/decision",dict(
            decision="APPROVED",expectedContentHash="a"*64,refresh=True)))
        for wrong in (dict(canPublish=False),dict(hash=""),dict(completedCount=4),
                      dict(reason="REVOKED"),dict(state="CANCELLED"),dict(targetStop="INCOMPATIBLE")):
            with self.assertRaises(ValueError):
                pilot.term_action(plan | wrong,False)
        with self.assertRaises(ValueError):
            pilot.term_action(plan,True)
        self.assertEqual(pilot.term_action(dict(plan,state="PUBLISHING"),True),("/advance",{}))
        self.assertEqual(pilot.term_action(dict(plan,state="REFRESHING",awaitingCsv=True),True),("get",{}))

    def test_proposal_uses_complete_values_in_source_order(self):
        sample = pilot.Sample(terms=True)
        values = [[s,13] for s in pilot.ENTRIES]
        col = dict(ordinal=6,distinct=2,values=values,empty=0)
        number, codes = pilot.proposals(sample,col)
        self.assertEqual(number["datatype"],pilot.INTEGER)
        self.assertEqual([e["label"] for e in codes["entries"]],list(pilot.ENTRIES))
        for wrong in (dict(ordinal=5),dict(distinct=3),dict(values=values[:1]),
                      dict(values=[["unexpected",13],values[1]])):
            with self.assertRaises(ValueError):
                pilot.proposals(sample,col | wrong)

    def test_group_resumes_from_server_and_reuse_only_reads(self):
        p = pilot.TermPilot.__new__(pilot.TermPilot)
        p.sample = pilot.Sample(terms=True)
        p.reuse = None
        ref, new = str(pilot.uuid4()),str(pilot.uuid4())
        empty = dict(contract=pilot.TERM_PLAN,state="EDITING",version=0,itemCount=0,
                     canPropose=True,canReview=True,canSearch=True,canPublish=True)
        values = dict(ordinal=6,distinct=2,empty=0,values=[[s,13] for s in pilot.ENTRIES])
        saved = dict(empty,version=1,planId=str(pilot.uuid4()),originalChallenge=ref,
                     columns=pilot.proposals(p.sample,values),itemCount=5)
        ready = dict(saved,version=7,state="READY",hash="b"*64,completedCount=5,canDecide=True)
        publishing = dict(ready,version=8,state="PUBLISHING",choice="APPROVED")
        refresh = dict(publishing,version=10,state="REFRESHING",published=True)
        done = dict(refresh,version=13,state="DONE",replacementChallengeId=new)
        del done["columns"]
        p.get = Mock(side_effect=[empty,dict(columns=[values]),publishing,done,empty])
        p.post = Mock(side_effect=[dict(empty,results=[]),dict(empty,results=[]),saved,
                      dict(saved,state="PREPARING",version=2),ready,publishing,refresh,
                      dict(refresh,version=12,awaitingCsv=True)])
        p.pause, p.mark = Mock(),Mock()
        p.card = Mock(side_effect=["fresh","replacement"])
        p.interrupt = Mock()
        original = dict(card=dict(meaningReview=dict(columns=[
            dict(title=f,options=[] if f in pilot.NEW else [dict(label=f)]) for f in p.sample.header])))
        self.assertEqual(p.terms(ref,original),(new,"replacement"))
        p.interrupt.assert_called_once_with()
        calls = [c.args for c in p.post.call_args_list]
        self.assertEqual([b["expectedVersion"] for _,_,b in calls],[0,0,0,1,2,7,8,10])
        self.assertEqual(len({b["requestId"] for _,_,b in calls}),len(calls))
        self.assertEqual([b["decision"] for url,_,b in calls if url.endswith("/decision")],["APPROVED"])
        self.assertEqual([v for _,v,_ in calls[6:]],["fresh","fresh"])
        p.reuse = {"already":"published"}
        p.post.reset_mock()
        self.assertEqual(p.terms(new,"second"),(new,"second"))
        p.post.assert_not_called()

    def test_restart_reopens_both_clients_and_requires_same_container(self):
        from pathlib import Path
        p = pilot.TermPilot.__new__(pilot.TermPilot)
        p.root, p.lab = Path("lab"), Mock()
        p.chat, p.ths = Mock(),Mock()
        p.discover = Mock()
        p.retry = lambda fn: fn()
        p.lab.docker.return_value = "first\nsecond"
        def doc(cid, started):
            return dict(Id=cid,Image="image",State=dict(Running=True,StartedAt=started),
                        Config=dict(Labels={"ouf.install.plan":"stamp"}))
        rt = p.lab.instance.Docker.return_value
        plan = dict(container="module",ci=dict(imageId="image"))
        rt.inspect.side_effect = [doc("first",1),doc("first",2),doc("second",3),doc("second",4)]
        with patch.object(pilot,"load",side_effect=[plan,dict(stamp="stamp")]*2), patch.object(pilot,"Lab") as lab:
            p.interrupt()
            self.assertEqual(lab.call_count,2)
            p.discover.assert_called_once_with()
            self.assertEqual([c.args for c in p.lab.health.call_args_list],
                             [(p.root/"created","onboarding"),(p.root/"live","mcp")])
            self.assertEqual([c.args[-1] for c in p.lab.docker.call_args_list if c.args[0]=="restart"],
                             ["first","second"])
        for bad in (doc("other",2),doc("first",1)):
            rt.inspect.side_effect = [doc("first",1),bad]
            with patch.object(pilot,"load",side_effect=[plan,dict(stamp="stamp")]),self.assertRaises(ValueError):
                pilot.restart_service(p,p.root,p.lab,"mcp",{"first"})

    def test_no_second_group_decision_after_timeout(self):
        p = self.pilot()
        p.ths = Mock()
        p.ths.send.side_effect = TimeoutError
        p.get = Mock(return_value=dict(state="PUBLISHING"))
        result = p.post("/term-plan/decision",dict(csrfHeader="X-CSRF",csrfToken="test"),{})
        self.assertEqual(result["state"],"PUBLISHING")
        p.ths.send.assert_called_once()
        p.get.assert_called_once_with("/term-plan")

    def test_existing_property_blocks_creation_before_saving(self):
        p = pilot.TermPilot.__new__(pilot.TermPilot)
        p.sample = pilot.Sample(terms=True)
        p.reuse = None
        p.get = Mock(return_value=dict(contract=pilot.TERM_PLAN,state="EDITING",version=0,itemCount=0,
                     canPropose=True,canReview=True,canSearch=True,canPublish=True))
        p.post = Mock()
        cols = [dict(title=f,options=[dict(label=f.replace("_"," "))]) for f in p.sample.header]
        with self.assertRaises(ValueError):
            p.terms("first",dict(card=dict(meaningReview=dict(columns=cols))))
        p.post.assert_not_called()

    def test_term_ack_must_match_exact_active_revisions(self):
        batch = dict(ontopia=dict(tenant="test",destinationSha256="dest",epoch=2,
                                   publicationSetId="initial",catalogHash="old"),receipts=dict(semantic={}))
        catalog = dict(publicationSetId="new",catalogHash="hash")
        terms = {f:dict(iri="urn:example:"+f,term=dict(revisionId=str(pilot.uuid4()))) for f in pilot.NEW}
        row = dict(catalog,state="ACKED",destination="dest",epoch=3,
                   active={v["iri"]:v["term"]["revisionId"] for v in terms.values()})
        with patch.object(pilot.ontopia_check,"query",return_value=row) as query:
            pilot.check_catalog(batch,catalog,terms)
            for wrong in (dict(epoch=2),dict(active={}),dict(state="BLOCKED"),dict(catalogHash="other")):
                query.return_value = row | wrong
                with self.assertRaises(ValueError):
                    pilot.check_catalog(batch,catalog,terms)

    def test_open_rule_preserves_both_verified_revisions(self):
        pub = str(pilot.uuid4())
        card = dict(rowModel=dict(catalog=dict(publicationSetId=pub)),verifiedTerms={})
        leaves = {}
        for field in pilot.NEW:
            iri = "urn:example:"+field
            term = dict(artifactType="PROPERTY",revisionId=str(pilot.uuid4()),semanticVersion="1.0.0",
                        publicationSetId=pub,labelIt=field.replace("_"," "))
            leaf = dict(target=dict(node="record",propertyIri=iri))
            if field == pilot.QUANTITY:
                term.update(datatype=pilot.INTEGER,unit=dict(label=pilot.UNIT))
            else:
                term.update(vocabularyRef="urn:example:list")
                leaf.update(codelist=dict(rule=dict(target=dict(schemeIri=term["vocabularyRef"]))))
            card["verifiedTerms"][iri] = term
            leaves[field] = leaf
        terms = pilot.verified_terms(card,leaves)
        from copy import deepcopy
        rule = dict(columns=list(deepcopy(terms).values()))
        pilot.check_rule(rule,terms)
        rule["columns"][0]["term"]["revisionId"] = str(pilot.uuid4())
        with self.assertRaises(ValueError):
            pilot.check_rule(rule,terms)
        card["verifiedTerms"][leaves[pilot.QUANTITY]["target"]["propertyIri"]]["unit"]["label"] = "ore"
        with self.assertRaises(ValueError):
            pilot.verified_terms(card,leaves)

    def test_reuse_matches_iri_not_first_or_same_label(self):
        sample = pilot.Sample(terms=True)
        columns, terms = [], {}
        for i,field in enumerate(sample.header):
            option = dict(optionId=str(i),label=field.replace("_"," "),describesRecord=True,openable=True,
                          vocabulary=pilot.ontopia.CITIES,reader="DATE_DMY_V1",propertyIri="urn:example:"+field)
            options = [option]
            if field in pilot.NEW:
                terms[field] = dict(iri=option["propertyIri"])
                options.insert(0,dict(option,propertyIri="urn:example:other",optionId="wrong"))
            columns.append(dict(title=field,ordinal=i,use="VALUE" if i else "KEY",options=options))
        card = dict(meaningReview=dict(columns=columns))
        picked = pilot.selections(card,None,sample.header,sample.public_fields,terms)
        self.assertEqual([c["optionId"] for c in picked[5:7]],["5","6"])
        columns[5]["options"].pop()
        with self.assertRaises(ValueError):
            pilot.selections(card,None,sample.header,sample.public_fields,terms)

    def test_single_held_row_for_csv(self):
        sample = pilot.Sample(single=True)
        self.assertEqual(sample.accepted,sample.rows[:-1])
        self.assertTrue(all(r[0] for r in sample.accepted))
        self.assertEqual(sample.rows[-1][0],"")
        sample.contents(sample.accepted)
        with self.assertRaises(ValueError):
            sample.contents(sample.rows)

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
        p.reuse = None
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
        single = dict(row,held=1,represented=25,excluded=[dict(reason="!KEY_MISSING",count=1)])
        pilot.reconcile((*receipt[:-1],25),execution,[single],1)
        with self.assertRaises(ValueError):
            pilot.reconcile((*receipt[:-1],25),execution,[dict(single,excluded=[])],1)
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
        p.catalog = p.batch["ontopia"]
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


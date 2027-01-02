"""Synthetic exchanges only. No sockets or database."""
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

import prova_percorso as pilot
from tools.site_profile import first_features


class PathTest(unittest.TestCase):
    def test_recoveries_use_separate_chats_and_require_anomalies(self):
        import contextlib, io
        first, original, new = Mock(), Mock(), Mock()
        first.get.return_value = dict(month="2027-01",items=[])
        first.follow.side_effect = lambda: print(pilot.INVALID)
        for reviewed in (False,True):
            first.continuation = reviewed
            out = io.StringIO()
            with patch.object(pilot,"RecoveryPilot",side_effect=[first,original,new]) as factory, \
                    patch.object(pilot,"receipts") as receipts, contextlib.redirect_stdout(out):
                if not reviewed:
                    with self.assertRaises(ValueError):
                        pilot.recuperi(None,None,None)
                    receipts.assert_not_called()
                    continue
                pilot.recuperi(None,None,None)
                sample = factory.call_args_list[0].kwargs["sample"]
                self.assertEqual((len(sample.accepted),sample.held,sample.accepted[0][3]),(25,1,pilot.INVALID))
                receipts.assert_called_once_with(first)
                first.get.assert_called_once_with(pilot.REVIEW+"recoveries/api/reminders")
                original.follow.assert_called_once_with(until_started=True)
                new.stop.assert_called_once_with(original)
            self.assertEqual(len(out.getvalue().splitlines()),3)
            for line in out.getvalue().splitlines():
                self.assertRegex(line,r"^Percorso [a-z]+ [0-9.]+ s$")

    def test_recovery_stops_only_selected_analysis_and_detects_restart(self):
        new = pilot.RecoveryPilot.__new__(pilot.RecoveryPilot)
        new.ths, new.pause = Mock(), Mock()
        original = Mock(analysis="mine",approved=False)
        command = dict(analysisId="mine",confirmUntil=123,commandKey="key")
        option = dict(action="WAIT_FOR_HUMAN",tool=pilot.DECIDE,arguments=command)
        confirm = dict(outcome="CONFIRM",confirmation=command,next=dict(alternatives=[option]))
        stopped = dict(analysisId="mine",next=dict(action="BLOCKED",reasonCode="MANDATE_REVOKED"))
        for restart in (False,True):
            original.call.side_effect = [stopped,dict(stopped,next=dict(action="POLL")) if restart else stopped]
            new.call = Mock(side_effect=[
                dict(outcome="MORE",items=[dict(analysisId="other")],nextAfterAnalysisId="other"),
                dict(outcome="LIST",items=[dict(analysisId="mine")]),confirm,
                dict(outcome="LIST",items=[dict(analysisId="mine")]),
                dict(outcome="REVOKED",next={}),
                *[dict(outcome="ALREADY_REVOKED"),dict(outcome="EMPTY")]*2])
            new.rpc = Mock()
            with patch.object(pilot,"Lab") as reader:
                if restart:
                    with self.assertRaises(ValueError):
                        new.stop(original)
                else:
                    new.stop(original)
                args = dict(command,stopConfirmed=True)
                new.rpc.assert_called_once_with("tools/call",reader=reader.return_value,name=pilot.DECIDE,arguments=args)
                self.assertEqual(new.call.call_args_list[2].args,(pilot.READ,dict(
                    view="MINE",analysisId="mine",afterAnalysisId="other")))
                self.assertEqual(new.call.call_args_list[4].args,(pilot.DECIDE,args))

    def test_stop_denial_cannot_be_a_success_or_an_authentication_error(self):
        import json
        p = self.pilot()
        p.scopes = []
        reader = Mock()
        reader.bearer.return_value = {}
        def request(*args, **kw):
            body = dict(outcome=outcome,next={})
            return Mock(status_code=200,text=json.dumps(dict(id=kw["json"]["id"],result=dict(structuredContent=body))))
        reader.send.side_effect = request
        for outcome in ("REVOKED","AUTH_REQUIRED","UNAVAILABLE"):
            def attempt():
                p.rpc("tools/call",reader=reader,name=pilot.DECIDE,arguments=dict(stopConfirmed=True))
            if outcome == "UNAVAILABLE":
                attempt()
            else:
                with self.assertRaises(ValueError):
                    attempt()

    def test_stop_interrupts_follow_before_first_decision(self):
        p = self.pilot()
        p.approved, p.upload_started, p.asset = False,True,"asset"
        p.next_step = dict(tool="source.analysis.plan",arguments=dict(
            assetId=p.asset,commandKey="key",unitProfileRef=dict(unitRef="table:0")))
        p.rpc = Mock(return_value=dict(structuredContent=dict(analysisId="new",next=dict(action="POLL"))))
        p.follow(until_started=True)
        self.assertEqual(p.analysis,"new")
        p.rpc.assert_called_once()

    def test_mine_rejects_unavailable_or_repeated_cursor(self):
        new = pilot.RecoveryPilot.__new__(pilot.RecoveryPilot)
        for reply in (dict(outcome="AUTH_REQUIRED"),dict(outcome="MORE",items=[dict(analysisId="other")],nextAfterAnalysisId="same")):
            new.call = Mock(return_value=reply)
            with self.assertRaises(ValueError):
                new.mine("mine")

    def test_material_key_keeps_only_the_verified_address(self):
        import prova_generale as lab
        sample = lab.reference_target(pilot.Sample(single=True).references(),"a"*32)
        key = dict(propertyIri=pilot.LABEL_PROPERTY, openable=True, describesRecord=False)
        columns = [dict(title=f,ordinal=i,use="VALUE" if i else "KEY",options=[
            dict(optionId=str(i),openable=True,reader="DATE_DMY_V1",vocabulary=pilot.ontopia.CITIES)])
            for i,f in enumerate(sample.header)]
        card = dict(meaningReview=dict(columns=columns))
        def choices():
            return pilot.selections(card,None,sample.header,sample.public_fields)
        columns[0]["options"] = [key]
        # A restricted key reaches no reader, so no link could ever be proposed towards it.
        self.assertEqual(choices()[0],dict(ordinal=0,action="KEEP",open=True,checked=False))
        for bad in ([],[key,key],[dict(key,propertyIri="urn:other")],[dict(key,openable=False)]):
            columns[0]["options"] = bad
            with self.assertRaises(ValueError):
                choices()

    def test_rejection_reports_only_argument_names(self):
        import contextlib, io, json
        p = self.pilot()
        p.login, p.chat, p.auth = Mock(),Mock(),{}
        rejection = dict(code="INVALID_TOOL_ARGUMENTS",next=dict(action="BLOCKED",userMessage="private"),
                         invalidArguments=dict(invalid=["csvPlan","private value"],missing=["commandKey"],
                                               unexpected=["unknownKey"],extra=["private"]))
        for result in (dict(structuredContent=rejection),dict(content=[dict(text=json.dumps(rejection))])):
            p.chat.send.side_effect = lambda *a,**kw: Mock(text=json.dumps(dict(id=kw["json"]["id"],result=result)))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                p.rpc("tools/call",name=pilot.DECIDE,arguments=dict(csvPlan={"secret":"private"},analysisId="private"))
            for word in (pilot.DECIDE,"analysisId","csvPlan","commandKey","unknownKey"):
                self.assertIn(word,out.getvalue())
            for word in ("secret","private","extra"):
                self.assertNotIn(word,out.getvalue())

    def test_destination_handoff_resumes_original_plan(self):
        import html, json
        p = self.pilot()
        ref = str(pilot.uuid4())
        plan = dict(commandKey="k",assetId=str(pilot.uuid4()),unitProfileRef=dict(unitRef="table:0"))
        # As MCP writes it: the link, then the line on whose turn it is.
        message = ("Scegli l’elenco nella pagina riservata. "+p.base+pilot.REVIEW+"?view=destinations&selectionRef="+ref
                   +"\nAdesso: rispondi qui a questa domanda sull’elenco")
        step = dict(reasonCode="DESTINATION_REQUIRED",action="WAIT_FOR_HUMAN",userMessage=message,
                    alternatives=[dict(tool="source.analysis.plan",arguments=plan)])
        context = html.escape(json.dumps(dict(csrfHeader="X-CSRF",csrfToken="private")))
        p.get = Mock(side_effect=['<meta name="csv-review" content="'+context+'">',
                                  dict(selectionRef=ref,version=1,items=[],nextOffset=None)])
        p.post = Mock(return_value=dict(selectionRef=ref,state="SELECTED",destination=dict(mode="NEW"),
                                        expiresAt="2099-01-01T00:00:00Z"))
        self.assertEqual(p.destination(step,plan)["arguments"],plan)
        self.assertEqual(p.post.call_args.args[2],dict(expectedVersion=1,mode="NEW",optionId=None,
                         commandKey=p.command_id("destination/"+ref)))
        with self.assertRaises(ValueError):
            p.destination(dict(step,userMessage="https://other.invalid/"+ref),plan)
        p.post.assert_called_once()

    def test_replace_pages_are_one_authorized_selection(self):
        p = self.pilot()
        old = p.predecessor = self.pilot()
        old.receipt = (old.practice[0],str(pilot.uuid4()),"lot",1,"hash",25)
        plan = dict(commandKey="k",assetId=str(pilot.uuid4()))
        ref, option = str(pilot.uuid4()),str(pilot.uuid4())
        step = dict(userMessage=p.base+pilot.REVIEW+"?view=destinations&selectionRef="+ref,
                    alternatives=[dict(tool="source.analysis.plan",arguments=plan)])
        p.csv_context = Mock(return_value={})
        row = dict(optionId=option,name=old.sample.filename,visibleRows=25,
                   visibleSince="2026-01-01T00:00:00Z",reasonCode=None)
        legacy = dict(row,optionId=str(pilot.uuid4()),reasonCode="CSV_BEFORE_VERSIONS",visibleRows=None,visibleSince=None)
        first = dict(selectionRef=ref,version=1,items=[legacy],nextOffset=1)
        last = dict(first,items=[row],nextOffset=None)
        p.post = Mock()
        for other in (dict(last,version=2),dict(last,selectionRef=str(pilot.uuid4())),
                      dict(last,items=[dict(row,optionId=legacy["optionId"])]),
                      dict(last,items=[dict(row,visibleRows=True)]),ValueError("revoked")):
            p.get = Mock(side_effect=[first,other])
            with self.assertRaises(ValueError):
                p.destination(step,plan)
            self.assertIsNone(p.selection)
        p.post.assert_not_called()
        p.get = Mock(side_effect=[first,last])
        selected = dict(mode="REPLACE",sourceId=old.receipt[0],basePracticeRef=old.practice[1],
                        basePublicationRef=old.receipt[1])
        reply = dict(selectionRef=ref,state="SELECTED",destination=selected,expiresAt="2099-01-01T00:00:00Z")
        p.post.side_effect = [TimeoutError(),reply]
        with self.assertRaises(TimeoutError):
            p.destination(step,plan)
        p.destination(step,plan)
        self.assertEqual(p.post.call_args_list[0],p.post.call_args_list[1])
        self.assertEqual(p.selection["optionId"],option)
        self.assertEqual(p.get.call_count,2)

    def test_version_conflict_does_not_restart_the_same_obsolete_decision(self):
        p = self.pilot()
        p.ths = Mock()
        p.ths.send.return_value.status_code = 409
        with self.assertRaises(ValueError):
            p.post(pilot.REVIEW+"api/id/csv-version/rename",dict(csrfHeader="X-CSRF",csrfToken="private"),{})
        self.assertIn(409,p.ths.send.call_args.kwargs["expected"])

    def test_differences_bound_to_the_same_revision(self):
        p = self.pilot()
        previous = self.pilot()
        previous.sample = pilot.Sample(single=True, tag="a"*32)
        previous.receipt = ("source","bundle","lot",1,"hash",25)
        p.predecessor,p.sample = previous,previous.sample.successor()
        h = p.sample.digest
        items = [dict(action="RECOGNIZED", ordinal=i,previousOrdinal=i,previousSequenceNo=1,
                      uncertain=False) for i in range(24)]
        items.append(dict(action="CEASED",ordinal=None,previousOrdinal=24,previousSequenceNo=1,uncertain=False))
        page = dict(revision=2,comparisonHash=h,offset=0,items=items,nextOffset=None)
        lookup = dict(practiceRef=p.practice[1],revision=2,comparisonHash=h,comparisonRef=str(pilot.uuid4()),
                      version=1,state="READY",expiresAt="2099-01-01T00:00:00Z",retryAt=None,renewable=False,code=None)
        version = dict(uncertain=0,counts=dict(recognized=24,represented=24,ceased=1,kept=0,new=0,returned=0))
        for change in ({},dict(revision=True),dict(offset=False),dict(items=items[:-1]),dict(nextOffset=0),
                       dict(comparisonHash="sha256:"+"f"*64),dict(extra=None),
                       dict(items=items[:-1]+[dict(items[-1],action="KEPT")])):
            p.post = Mock(side_effect=[lookup,page|change])
            if change:
                with self.assertRaises(ValueError):
                    p.differences({},2,version)
            else:
                p.differences({},2,version)

    def test_new_and_ceased_material_identity_at_same_ordinal(self):
        import prova_generale as lab
        p = self.pilot()
        old = p.predecessor = self.pilot()
        old.sample = lab.reference_target(pilot.Sample(single=True).references(),"b"*32)
        old.receipt = ("source","bundle","lot",1,"hash",25)
        p.sample = old.sample.successor()
        h = p.sample.digest
        lookup = dict(practiceRef=p.practice[1],revision=2,comparisonHash=h,comparisonRef=str(pilot.uuid4()),
                      version=1,state="READY",expiresAt="2099-01-01T00:00:00Z",retryAt=None,renewable=False,code=None)
        items = [dict(action="RECOGNIZED",ordinal=i,previousOrdinal=i,previousSequenceNo=1,uncertain=False)
                 for i in range(24) if i!=1]
        items += [dict(action="CEASED",ordinal=None,previousOrdinal=i,previousSequenceNo=1,uncertain=False)
                  for i in (1,24)]
        new = dict(action="NEW",ordinal=1,previousOrdinal=None,previousSequenceNo=None,uncertain=False)
        page = dict(revision=2,comparisonHash=h,offset=0,items=items,nextOffset=25)
        version = dict(uncertain=0,counts=dict(recognized=23,represented=24,ceased=2,kept=0,new=1,returned=0))
        for last in (new,dict(new,ordinal=2),dict(new,previousSequenceNo=1),items[0]):
            p.post = Mock(side_effect=[lookup,page,dict(page,offset=25,nextOffset=None,items=[last])])
            if last == new:
                p.differences({},2,version)
            else:
                with self.assertRaises(ValueError):
                    p.differences({},2,version)

    def test_rule_uses_bound_preview_only(self):
        from pathlib import Path
        from copy import deepcopy
        directory = Path(__file__).parent/"prova-campioni"
        doc = pilot.load(directory/"e-preview.json")
        b = doc["binding"]
        view = dict(doc,previewHash=pilot.ontopia.hash_json(doc),expectedVersion=8,expiresAt="2099-01-01T00:00:00Z")
        p = self.pilot()
        p.sample.rows[0][1] = doc["examples"][0]["values"][0]
        p.practice = b["sourceId"],b["practiceRef"]
        p.tenant = b["tenant"]
        p.validate_preview(view,b,8)
        for key,value in (("revision",True),("tenant","other"),("practiceRef",str(pilot.uuid4())),
                          ("ruleId",None),("configurationHash","x"),("extra",0)):
            changed = deepcopy(view)
            changed["binding"][key] = value
            with self.assertRaises(ValueError):
                p.validate_preview(changed,b,8)
        for change in (dict(examples=[]),dict(expectedVersion=7),dict(snapshotHash=p.sample.digest),
                       dict(previewHash=p.sample.digest),dict(expiresAt="2000-01-01T00:00:00Z")):
            with self.assertRaises(ValueError):
                p.validate_preview(view|change,b,8)

    def test_reserved_destination_offered_by_chat(self):
        labels = ["Crea un elenco distinto", "Aggiorna elenco 1, aggiornato il ...",
                  "Mostra gli elenchi nella pagina riservata"]
        options = [dict(tool="source.analysis.plan", userMessage=label,
                        arguments=dict(commandKey="k", csvChoice=str(i))) for i,label in enumerate(labels)]
        step = dict(reasonCode="DESTINATION_REQUIRED", alternatives=options)
        for replace in (False, True):
            self.assertEqual(pilot.choose(step, None, replace=replace), options[-1])

    def test_all_public_identities_and_uniform_denial(self):
        p = self.pilot()
        old = p.predecessor = self.pilot()
        old.sample = pilot.Sample(single=True, tag="a"*32)
        p.sample = old.sample.successor()
        base = p.base+"/opendata/"+old.sample.name+"/oggetti/"
        old.preview = [["id","object_url",pilot.LABEL]]
        for r in old.sample.accepted:
            key = str(pilot.uuid4())
            old.preview.append([key,base+key,r[1]])
        rows = [r[:] for r in old.preview[:-1]]
        rows[2][2] = p.sample.rows[1][1]
        p.continuity(rows)
        rows[3][:2],rows[4][:2] = rows[4][:2],rows[3][:2]
        with self.assertRaises(ValueError):
            p.continuity(rows)
        p.anonymous = Mock()
        p.exclusion = dict(id=old.preview[-2][0])
        with patch.object(pilot.public_objects,"check",side_effect=[1,1,1]) as check:
            p.unavailable()
            self.assertEqual(check.call_count,3)
            self.assertEqual(len({c.args[-1][1] for c in check.call_args_list}),3)
        with patch.object(pilot.public_objects,"check",side_effect=[1,1,2]), self.assertRaises(ValueError):
            p.unavailable()

    def test_finished_base_cannot_prove_a_port_restart(self):
        p = self.pilot()
        p.finished, p.receipt, p.practice = True, ("lot",), ("source","practice")
        p.resume = Mock()
        p.batch = {}
        p.observed = ["locale"]
        lab = Mock()
        with patch.object(pilot,"Pilot",return_value=p), patch.object(first_features,"enabled",return_value=False), \
                patch("prova_sentinelle.observe_versions"), patch.object(pilot,"application_receipt"):
            self.assertEqual(pilot.run(None,{},None,None,lab=lab)[0],p.receipt)
        lab.port_off.assert_not_called()
        p.mark.assert_not_called()
        self.assertEqual(p.observed,["locale"])

    def test_installed_links_run_both_versions_without_external_catalogue(self):
        from pathlib import Path
        p, lab = self.pilot(), Mock()
        p.receipt, p.practice, p.batch = ("lot",), ("source","practice"), {}
        p.resume, p.observed = Mock(), ["proposta","matrice","ricomposizione"]
        lab.companion.return_value.observed = ["senza_regole"]
        lab.recompose.return_value.observed = ["riuso_regola"]
        with patch.object(pilot,"Pilot",return_value=p), patch.object(first_features,"enabled",return_value=True), \
                patch.object(first_features,"live_catalog",return_value=True), \
                patch.object(first_features,"discovery_v2",return_value=True), \
                patch("prova_sentinelle.observe_versions"), patch("prova_sentinelle.version_logs"), \
                patch.object(pilot,"application_receipt"), patch.object(pilot,"exercise_public"), \
                patch.object(pilot,"external_review",return_value={"lessico"}) as review:
            for separate in (True,False):
                with patch.object(first_features,"live_catalog",return_value=not separate):
                    pilot.run(Path("."),{},None,None,lab=lab,links_only=separate)
                checks = lab.save.call_args.args[1]["checks"]
                self.assertTrue({"senza_regole","ricomposizione","riuso_regola","matrice"} <= set(checks))
                self.assertEqual("lessico" in checks,not separate)
                self.assertEqual(review.call_count,int(not separate))
        self.assertEqual(lab.installed_pair.call_count,2)
        self.assertEqual(lab.recompose.call_count,2)

    def test_installed_deadline_counts_lists_versions_and_review(self):
        with patch.object(first_features,"live_catalog",return_value=True), \
                patch.object(first_features,"discovery_v2",return_value=True):
            for flags,minutes in (([],12),(["csvVersion"],36),(["references"],32),
                                  (["references","csvVersion"],68)):
                with patch.object(first_features,"enabled",side_effect=flags.__contains__):
                    self.assertEqual(pilot.path_minutes({}),minutes)

    def test_wait_and_restart_must_belong_to_one_operation(self):
        import contextlib, io
        from prova_catalogo import search_proof
        with contextlib.redirect_stdout(io.StringIO()) as out:
            for item in ({},dict(operation="first"),dict(operation="first",restarted="other",decided=True),
                         dict(operation="first",restarted="first")):
                self.assertEqual(search_proof(dict(item,empty=False)),{"due_generiche"})
            self.assertIn("NON PROVATO",out.getvalue())
        self.assertEqual(search_proof(dict(operation="first",restarted="first",empty=True,decided=True)),
                         {"porta_spenta","riavvio_porta","senza_proprieta"})

    def test_discovery_checkpoint_round_trip(self):
        import tempfile, json
        from pathlib import Path
        import prova_catalogo as cat
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root/"owner").write_text(json.dumps("lab"))
            scenarios = pilot.load(Path(__file__).resolve().parents[1]/"fixtures/catalog-lab.json")
            def resume():
                p = self.pilot()
                p.batch = dict(test=True)
                p.sample = pilot.discovery_sample(root,scenarios)
                p.resume(root,"discovery")
                return p
            p = resume()
            ref = str(pilot.uuid4())
            since = 1798761600123456789
            def stamp_ns(value):
                with patch.object(cat.time,"time_ns",return_value=value):
                    return cat.timestamp()
            p.discovery = dict(ref=ref,version=8,revision=2,pin="pin",since=stamp_ns(since),searches=[],
                               plan=dict(originalChallenge=ref,planId="plan",hash="hash",itemCount=1))
            p.handoff = dict(reviewUrl="review")
            p.observed = ["profilo"]
            p.next_step = dict(tool=pilot.READ,arguments=dict(analysisId=p.analysis))
            records, requests = [], []
            for n, word in enumerate(("address","indirizzo"),6):
                stamp = stamp_ns(since+n)
                operation = str(pilot.uuid4())
                item = dict(ordinal=n,text=word.capitalize(),word=word,key="key",empty=n==7,
                            sent=stamp,confirmed=stamp,operation=operation,decided=True,
                            meaning=dict(commandKey="a",lexiconVersion="version"),
                            decision=dict(commandKey="b",action="DISMISS" if n==6 else "REQUEST_OFFER"))
                if n==6:
                    item.update(competing=dict(commandKey="c"),denied=True)
                else:
                    item["restarted"] = operation
                p.discovery["searches"].append(item)
                records.append(dict(word=word,term="p"+str(n),confirmed=item["confirmed"]))
                requests.extend([[stamp,'SELECT IF(CONTAINS(?searchLabel,"'+word+'"),1,0)'],
                                 [stamp,"CONSTRUCT <https://v.example/p"+str(n)+">"]])
            p.remember()
            restored = resume()
            self.assertEqual(restored.discovery,p.discovery)
            self.assertEqual(restored.practice,p.practice)
            self.assertEqual(restored.next_step,p.next_step)
            self.assertEqual(restored.handoff,p.handoff)
            self.assertEqual(restored.observed,p.observed)
            def traffic():
                (root/"catalog-requests").write_text("".join(json.dumps(r)+"\n" for r in requests))
                cat.traffic(root,restored.sample,records,restored.discovery["since"])
            traffic()
            requests[0][0] = str(since+5)
            with self.assertRaisesRegex(ValueError,"fuori lessico"):
                traffic()

    def test_rename_replay_keeps_one_body(self):
        p = self.pilot()
        p.predecessor = self.pilot()
        p.predecessor.sample = pilot.Sample(tag="c"*32)
        p.sample = p.predecessor.sample.successor()
        h = p.sample.digest
        card = dict(rowModel=dict(revision=1),configuration_hash=h,listVersion=dict(mode="REPLACE"))
        p.csv_context = Mock(return_value=dict(rename=dict(configurationHash=h,previous=pilot.HEADER,current=p.sample.header)))
        p.post = Mock(side_effect=[TimeoutError(),dict(decisionRef=str(pilot.uuid4()),revision=2)])
        with self.assertRaises(TimeoutError):
            p.rename(card)
        p.get = Mock()
        p.rename(None)
        self.assertEqual(p.post.call_args_list[0].args[2],p.post.call_args_list[1].args[2])
        self.assertEqual(p.renamed,2)
        self.assertEqual(p.rename_command["pairs"],[dict(fromOrdinal=5,toOrdinal=5)])

    def test_wait_before_reconciling_reference(self):
        import json
        p = self.pilot()
        p.ths, p.references, p.pause = Mock(),Mock(),Mock()
        command = dict(ruleId="r",revision=1,expectedVersion=2,commandKey="k")
        pending = dict(contract="ReferencePreparationV1",state="RECONCILING",ruleId="r",
                       optionId="o",reviewBatchId=None,reviewHash=None,expiresAt=None)
        p.ths.send.side_effect = [Mock(status_code=202,headers={"Retry-After":"45"},
                                       content=json.dumps(pending).encode()),Mock(status_code=200,content=b'{}')]
        def read(owner):
            owner.pause.assert_any_call(45)
            return dict(command,items=[dict(ruleId="r")])
        p.references.questions.side_effect = read
        p.post(pilot.REVIEW+"api/id/references/decide",dict(csrfHeader="X",csrfToken="v"),command)
        self.assertEqual(*p.ths.send.call_args_list)
        p.references.questions.assert_called_once_with(p)

    def test_version_response_duplicates_and_retry_after(self):
        p = self.pilot()
        p.ths = Mock()
        p.pause = Mock()
        view = dict(csrfHeader="X-CSRF",csrfToken="private")
        pending = Mock(status_code=202,headers={"Retry-After":"45"},content=b'{"code":"CSV_PAGE_PENDING"}')
        wrong = Mock(status_code=200,content=b'{"offset":0,"offset":1}')
        p.ths.send.side_effect = [pending,wrong]
        with self.assertRaises(ValueError):
            p.post(pilot.REVIEW+"api/id/csv-version/differences",view,dict(revision=1))
        p.pause.assert_any_call(45)
        self.assertEqual(*p.ths.send.call_args_list)

    def test_selection_bounds_and_expiry_at_the_exact_instant(self):
        for number in (False,0,-1,2**53,1.0,"1"):
            self.assertFalse(pilot.positive(number))
        self.assertTrue(pilot.positive(2**53-1))
        with patch.object(pilot.time,"time",return_value=0):
            self.assertFalse(pilot.fresh("1970-01-01T00:00:00Z"))
            self.assertTrue(pilot.fresh("1970-01-01T00:00:01Z"))

    def test_succession_fixture(self):
        original = pilot.Sample(single=True, tag="a"*32)
        second = original.successor()
        self.assertEqual(second.digest, original.successor().digest)
        self.assertNotEqual(second.digest, pilot.Sample(single=True,tag="b"*32).successor().digest)
        self.assertNotEqual(original.header[-1], second.header[-1])
        self.assertEqual(original.header, pilot.HEADER)
        self.assertEqual([r[0] for r in original.accepted[:-1]], [r[0] for r in second.accepted])
        self.assertNotEqual(original.rows[1][1],second.rows[1][1])
        self.assertEqual(second.held,0)

    def test_visible_lot_cannot_populate_catalogue_before_human_approval(self):
        from contextlib import nullcontext
        p = self.pilot()
        p.publish = Mock()
        p.discover, p.protected = Mock(), Mock()
        p.receipt = ("source", "lot")
        p.anonymous = Mock()
        p.anonymous.send.return_value.content = (
            b'<root xmlns:d="http://www.w3.org/ns/dcat#"><d:Catalog><d:dataset/></d:Catalog></root>')
        with patch.object(pilot,"receipts"), self.assertRaisesRegex(ValueError, "Catalogo"):
            pilot.exercise_public(dict(access=dict(openData=dict(path="/opendata"))), nullcontext, p, initial=True)
        p.protected.assert_called_once()
        p.publish.assert_not_called()

    def test_new_then_replace_bound_choice(self):
        options = [dict(tool="source.analysis.plan", userMessage=label,
                        arguments=dict(commandKey="k", csvChoice=str(i)))
                   for i, label in enumerate(("Aggiorna elenco 1, aggiornato il ...", "Crea un elenco distinto"))]
        step = dict(reasonCode="DESTINATION_REQUIRED", alternatives=options)
        self.assertEqual(pilot.choose(step, None), options[1])
        self.assertEqual(pilot.choose(step, None, replace=True), options[0])
        with self.assertRaises(ValueError):
            pilot.choose(dict(step, alternatives=options[1:]), None, replace=True)
        with self.assertRaises(ValueError):
            pilot.choose(dict(step, alternatives=options+options[:1]), None, replace=True)

    def test_version_choice_keeps_command_and_receipt_order(self):
        first = None
        for seq in (1, 2):
            p = self.pilot()
            p.asset = None
            p.predecessor = first
            args = dict(commandKey="k", assetId=str(pilot.uuid4()), unitProfileRef=dict(unitRef="table:0"))
            plan = dict(tool="source.analysis.plan", arguments=args, action="CALL_TOOL")
            labels = ("Crea un elenco distinto", "Aggiorna elenco 1, aggiornato il ...")
            choices = [dict(plan, arguments=dict(args, csvChoice=str(i)), userMessage=label)
                       for i, label in enumerate(labels[:seq])]
            question = dict(action="WAIT_FOR_HUMAN", reasonCode="DESTINATION_REQUIRED", alternatives=choices)
            selector = dict(sourceId=p.practice[0], practiceRef=p.practice[1], publicationRef=str(seq), canonicalType="A")
            search = dict(action="CALL_TOOL", tool=pilot.SEARCH, arguments=selector)
            done = dict(next=dict(action="DONE",outcome="SUCCEEDED"), state="VISIBLE", count=24, heldRows=2,
                        publicationRef=str(seq), lotId=str(pilot.uuid4()), sequenceNo=seq, visibleHash="sha256:"+str(seq)*64)
            p.rpc = Mock(side_effect=[dict(structuredContent=body)
                                      for body in (dict(next=plan), dict(next=question), dict(next=search), done)])
            p.follow()
            self.assertEqual(p.rpc.call_args_list[2].kwargs["arguments"], choices[seq-1]["arguments"])
            self.assertEqual(p.receipt[3],seq)
            first = p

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
                        cols = list(xml.iterfind(".//{*}row"))[sample.sheet[1]+1]
                        self.assertEqual(cols[1].find(".//{*}t").text, sample.rows[1][1])
                        self.assertEqual(cols[2].find("{*}v").text, "15146")
                        self.assertEqual(cols[3].find("{*}v").text, "45717")
                        self.assertEqual(cols[-1].find("{*}v").text, "0.125")
                        styles = f.read("xl/styles.xml").decode()
                        for mask in ("000000", "dd/mm/yyyy", "0.00%", "€"):
                            self.assertIn(mask, styles)
            else:
                self.assertTrue(a.raw.startswith(bytes.fromhex("d0cf11e0a1b11ae1")))
                self.assertIn(b.rows[1][1].encode(), a.raw)
                from struct import pack
                for value in (15146, 45717, 12.75, 0.125):
                    self.assertTrue(pack("<d", value) in a.raw)
                self.assertIn("€".encode("utf-16le"), a.raw)
            self.assertEqual(a.rows[1][2:4], ["015146","2025-03-01"])
            self.assertEqual([r[-1] for r in a.rows[:2]], ["12.75","0.125"])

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

    def test_the_same_conflict_does_not_use_up_the_whole_run(self):
        for refusal, error in (("HTTP 409 CSV_TERM_CONTEXT_CHANGED",ValueError),("HTTP 503",TimeoutError)):
            p, now = pilot.Pilot.__new__(pilot.Pilot), [0.0]
            def pause(delay):
                now[0] += delay
                if now[0] > 5000:
                    raise TimeoutError("fine")
            p.pause = pause
            with patch.object(pilot.time,"monotonic",lambda: now[0]), redirect_stdout(io.StringIO()):
                with self.assertRaises(error) as caught:
                    p.retry(Mock(side_effect=TimeoutError(refusal)))
            self.assertIn("409 CSV_TERM" if error is ValueError else "fine",str(caught.exception))

    def test_changed_term_plan_is_read_again_and_the_old_request_is_not_repeated(self):
        for refusal in ("HTTP 409 CSV_TERM_PLAN_CHANGED","HTTP 503","PRIVATE"):
            p = pilot.Pilot.__new__(pilot.Pilot)
            p.base, p.sample = "https://ouf.invalid", pilot.Sample(terms=True)
            p.ths = Mock(send=Mock(side_effect=TimeoutError(refusal)))
            p.get, p.pause = Mock(return_value=dict(version=7)), Mock()
            out = io.StringIO()
            with redirect_stdout(out):
                plan = p.post("/trusted-human/onboarding/api/x/term-plan/advance",
                              dict(csrfHeader="X",csrfToken="y"),dict(expectedVersion=6))
            self.assertEqual(plan,dict(version=7,reread=True))
            p.ths.send.assert_called_once()
            p.get.assert_called_once_with("/trusted-human/onboarding/api/x/term-plan")
            self.assertEqual(refusal in out.getvalue(),refusal != "PRIVATE")

    def test_term_decision_and_wait_are_distinct(self):
        plan = dict(contract="ouf.csv.term-plan.v1",state="READY",version=9,canPublish=True,
                    canDecide=True,hash="a"*64,itemCount=6,completedCount=6)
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
        busy = lambda instant: pilot.term_action(dict(plan,state="PUBLISHING",busyUntil=instant),True)[0]
        self.assertEqual([busy("2999-01-01T00:00:00Z"),busy("2020-01-01T00:00:00.123456789Z")],["get","/advance"])

    def test_proposal_uses_complete_values_in_source_order(self):
        sample = pilot.Sample(terms=True)
        values = [[s,13] for s in pilot.ENTRIES]
        col = dict(ordinal=7,distinct=2,values=values,empty=0)
        number, duration, codes = pilot.proposals(sample,col)
        self.assertEqual([number["unit"]["label"],duration["unit"]["label"]],["metri","ore"])
        self.assertEqual([number["ordinal"],duration["ordinal"]],[5,6])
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
        values = dict(ordinal=7,distinct=2,empty=0,values=[[s,13] for s in pilot.ENTRIES])
        saved = dict(empty,version=1,planId=str(pilot.uuid4()),originalChallenge=ref,
                     columns=pilot.proposals(p.sample,values),itemCount=6)
        ready = dict(saved,version=7,state="READY",hash="b"*64,completedCount=6,canDecide=True)
        publishing = dict(ready,version=8,state="PUBLISHING",choice="APPROVED")
        refresh = dict(publishing,version=10,state="REFRESHING",published=True)
        done = dict(refresh,version=13,state="DONE",replacementChallengeId=new)
        del done["columns"]
        p.get = Mock(side_effect=[empty,dict(columns=[values]),publishing,done,empty])
        none = dict(items=[],mayBeIncomplete=False)
        p.post = Mock(side_effect=[dict(empty,results=none),dict(empty,results=none),dict(empty,results=none),saved,
                      dict(saved,state="PREPARING",version=2),ready,publishing,refresh,
                      dict(refresh,version=12,awaitingCsv=True)])
        p.pause, p.mark = Mock(),Mock()
        p.form_token = Mock(return_value="fresh")
        p.card = Mock(return_value="replacement")
        p.interrupt = Mock()
        p.next_step = dict(tool=pilot.WAIT,arguments=dict(analysisId="a"))
        p.rpc = Mock(return_value=dict(structuredContent=dict(next=dict(tool=pilot.READ,arguments={},pollAfterSeconds=23))))
        original = dict(card=dict(meaningReview=dict(columns=[
            dict(title=f,options=[] if f in pilot.NEW else [dict(label=f)]) for f in p.sample.header])))
        self.assertEqual(p.terms(ref,original),(new,"replacement"))
        p.pause.assert_any_call(23)
        p.interrupt.assert_called_once_with()
        # With MCP on duty, the open chat keeps asking. The page alone would wait forever.
        p.rpc.assert_called_once_with("tools/call",name=pilot.WAIT,arguments=dict(analysisId="a"))
        p.keep_chat()
        p.rpc.assert_called_with("tools/call",name=pilot.READ,arguments={})
        p.rpc.return_value = dict(structuredContent=dict(next=dict(tool=pilot.DECIDE,arguments={})))
        p.keep_chat()
        self.assertIsNone(p.open_chat)
        # The new card of this same practice, never of another one.
        p.practice, p.analysis, p.unit = ("s","v"), "a", dict(unitRef="table:0")
        prepare = dict(tool="source.onboarding.review.prepare",arguments=dict(sourceId="s",
            onboardingVersionId="v",analysisId="a",unitProfileRef=p.unit,commandKey="k"))
        p.open_chat = prepare
        p.keep_chat()
        p.rpc.assert_called_with("tools/call",name=prepare["tool"],arguments=prepare["arguments"])
        p.open_chat = dict(prepare,arguments=dict(prepare["arguments"],analysisId="b"))
        with self.assertRaises(ValueError):
            p.keep_chat()
        calls = [c.args for c in p.post.call_args_list]
        self.assertEqual([b["expectedVersion"] for _,_,b in calls],[0,0,0,0,1,2,7,8,10])
        self.assertEqual(len({b["requestId"] for _,_,b in calls}),len(calls))
        self.assertEqual([b["decision"] for url,_,b in calls if url.endswith("/decision")],["APPROVED"])
        self.assertEqual([v for _,v,_ in calls[7:]],["fresh","fresh"])
        p.reuse = {"already":"published"}
        p.post.reset_mock()
        self.assertEqual(p.terms(new,"second"),(new,"second"))
        p.post.assert_not_called()

    def test_closed_card_still_gives_the_form_token(self):
        p = self.pilot()
        p.login, p.pause, p.ths = Mock(), Mock(), Mock()
        token = dict(csrfHeader="X-CSRF",csrfToken="new")
        busy = dict(token,code="THS_REVIEW_STALE_CARD",state="VERIFYING")
        for status, body in ((200,token),(412,busy),(412,dict(token,code="THS_REVIEW_STALE_CARD"))):
            p.ths.send.return_value = Mock(status_code=status,json=Mock(return_value=body))
            self.assertEqual(p.form_token("ref")["csrfToken"],"new")
        for status, body in ((412,dict(busy,state="STALE")),(412,dict(busy,closed=True)),(200,{})):
            p.ths.send.return_value = Mock(status_code=status,json=Mock(return_value=body))
            with self.assertRaises(ValueError):
                p.form_token("ref")

    def restart_fixture(self):
        import json
        import tempfile
        from pathlib import Path
        from tools.site_profile import recovery, window
        p = pilot.TermPilot.__new__(pilot.TermPilot)
        p.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        p.lab = Mock()
        p.chat, p.ths = Mock(),Mock()
        p.discover = Mock()
        p.retry = lambda fn: fn()
        p.lab.docker.return_value = "first\nsecond"
        p.remember = Mock()
        self.resume = self.enterContext(patch.object(recovery, "resume_modules"))
        self.proof = self.enterContext(patch.object(window,"install_receipt"))
        self.proof.side_effect = lambda batch,state,name: dict(status="READY",imageId="image",planSha256="stamp",
                                                               cid="second" if name=="mcp" else "first")
        for name,folder,cid in (("onboarding","created","first"), ("mcp","live","second")):
            plan = dict(module=name, container=name, ci=dict(imageId="image"), dockerSocket="local",
                        gate=dict(command=["app"]), resilience=dict(restart=True),
                        install=dict(binds=[dict(sha256="file")]))
            (p.root/folder).mkdir()
            (p.root/folder/(name+".json")).write_text(json.dumps(plan))
            (p.root/folder/"d213.json").write_text(json.dumps(dict(modules={name:plan})))
        self.rt = p.lab.instance.Docker.return_value
        return p

    @staticmethod
    def doc(cid, started):
        return dict(Id=cid, Image="image", State=dict(Running=True,StartedAt=started),
                    Config=dict(Labels={"ouf.install.plan":"stamp"}))

    def test_restart_reopens_both_clients_and_requires_same_container(self):
        p = self.restart_fixture()
        self.rt.inspect.side_effect = [self.doc("first","1"),self.doc("first","2"),self.doc("first","2"),
                                       self.doc("second","3"),self.doc("second","4"),self.doc("second","4")]
        def healthy(folder,name):
            self.assertEqual(self.resume.call_args.kwargs["roles"], {name})
        p.lab.health.side_effect = healthy
        with patch.object(pilot,"Lab") as lab:
            p.interrupt()
            self.assertEqual(lab.call_count,2)
            p.discover.assert_called_once_with()
            self.assertEqual([c.args for c in p.lab.health.call_args_list],
                             [(p.root/"created","onboarding"),(p.root/"live","mcp")])
            self.assertEqual([c.args[-1] for c in p.lab.docker.call_args_list if c.args[0]=="stop"],
                             ["first","second"])
        self.assertEqual(self.resume.call_count,2)

    def test_restart_waits_for_the_periodic_maintenance_and_gives_up_in_the_end(self):
        for busy, fails in ((2,False), (1000,True)):
            with self.subTest(busy=busy):
                p = self.restart_fixture()
                self.rt.inspect.side_effect = [self.doc("second","3"),self.doc("second","4"),self.doc("second","4")]
                self.resume.side_effect = [BlockingIOError()]*busy+[None]
                clock = [0.0]
                def sleep(seconds):
                    clock[0] += seconds
                with patch.object(pilot.time,"sleep",sleep), patch.object(pilot.time,"monotonic",lambda: clock[0]):
                    if fails:
                        with self.assertRaises(BlockingIOError):
                            pilot.restart_service(p,p.root,p.lab,"mcp",["first","second"])
                        self.assertLess(clock[0],130)
                    else:
                        pilot.restart_service(p,p.root,p.lab,"mcp",["first","second"])
                        self.assertEqual(self.resume.call_count,3)

    def test_udp_pause_reopens_gate_even_after_wait(self):
        import contextlib
        import json
        import prova_generale as lab
        p = self.restart_fixture()
        plan = dict(pilot.load(p.root/"created/onboarding.json"), module="udp", container="udp")
        (p.root/"created/udp.json").write_text(json.dumps(plan))
        (p.root/"created/d213.json").write_text(json.dumps(dict(modules={"udp":plan})))
        self.rt.inspect.side_effect = [self.doc("first","1"), self.doc("first","2")]
        with patch.object(lab.instance,"Docker",return_value=self.rt), patch.object(lab,"health") as health, \
                patch.object(lab,"reference_users",return_value=contextlib.nullcontext()), \
                patch.object(lab,"revoke_during_pause",return_value=contextlib.nullcontext()), \
                patch.object(lab,"docker",return_value="first"), patch.object(lab,"waiting_read",side_effect=TimeoutError), \
                self.assertRaises(TimeoutError):
            lab.pause_discovery(p.root,p)
        self.assertEqual(self.resume.call_args.kwargs["roles"], {"udp"})
        health.assert_called_once_with(p.root/"created","udp")

    def test_interrupted_restart_resumes_gate(self):
        p = self.restart_fixture()
        doc = self.doc("second","1")
        self.rt.inspect.return_value = doc
        def resume():
            pilot.restart_service(p,p.root,p.lab,"mcp",{"second"})
        def cut(*args, **kwargs):
            doc["State"]["Running"] = False
            raise TimeoutError
        p.lab.docker.side_effect = cut
        with self.assertRaises(TimeoutError):
            resume()
        def restore(*args,**kwargs):
            doc["State"].update(Running=True,StartedAt="2")
        self.resume.side_effect = restore
        p.lab.health.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            resume()
        p.lab.health.side_effect = None
        resume()
        p.lab.docker.assert_called_once()
        self.assertEqual(self.resume.call_count,2)
        for bad in (dict(doc, Id="other"),dict(doc, Image="other"),dict(doc,Config=dict(
                    Labels={"ouf.install.plan":"other"}))):
            self.rt.inspect.return_value = bad
            with self.assertRaises(ValueError):
                resume()
        self.rt.inspect.return_value = doc
        self.resume.side_effect = ValueError
        with self.assertRaises(ValueError):
            resume()
        self.proof.side_effect = None
        self.proof.return_value = None
        with self.assertRaises(ValueError):
            resume()
        p.lab.docker.assert_called_once()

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

    def test_anomalies_continue_once_on_confirmed_challenge(self):
        p = self.pilot()
        p.challenge = str(pilot.uuid4())
        receipt = str(pilot.uuid4())
        view = dict(card=dict(challenge_id=p.challenge, progress=dict(
            state="VISIBLE", sourceId=p.practice[0],practiceRef=p.practice[1],publicationRef="b",
            challengeStatus="CONFIRMED",anomalyReviewPending=True,revision=3,lockVersion=8,
            outcomeReceiptRef=receipt,represented=24,excluded=2,heldRows=2,rowCount=26,
            rowOutcome=dict(rows=26,held=2,entered=24,reasons=[dict(code="KEY_REPEATED",count=2)]))))
        p.get = Mock(return_value=view)
        reply = dict(practiceRef=p.practice[1],revision=3,outcomeReceiptRef=receipt,anomalyReviewPending=False)
        p.post = Mock(return_value=reply)
        action = dict(decisionKind="RECHECK",reviewUrl=p.base+pilot.REVIEW+"?challenge="+p.challenge)
        p.human(action)
        self.assertEqual(p.post.call_args.args[2],dict(expectedVersion=8,revision=3,outcomeReceiptRef=receipt))
        p.receipt = (p.practice[0],"b","lot",1,"hash",24)
        progress = view["card"]["progress"]
        progress.update(reply,terminal=True)
        pilot.receipts(p)
        for key in ("outcomeReceiptRef","revision","publicationRef","represented","heldRows","practiceRef"):
            old = progress[key]
            progress[key] = "changed"
            with self.assertRaises(ValueError):
                pilot.receipts(p)
            progress[key] = old

    def test_lost_continuation_does_not_repeat_the_acknowledgement(self):
        p = self.pilot()
        p.ths = Mock()
        p.ths.send.side_effect = [TimeoutError, AssertionError("Seconda conferma")]
        ref = str(pilot.uuid4())
        p.continuation = dict(practiceRef=p.practice[1],revision=3,outcomeReceiptRef=str(pilot.uuid4()),
                              anomalyReviewPending=False)
        p.get = Mock(return_value=dict(card=dict(challenge_id=ref,progress=p.continuation)))
        url = pilot.REVIEW+"api/"+ref
        result = p.post(url+"/continue-visible",dict(csrfHeader="X-CSRF",csrfToken="test"),{})
        self.assertEqual(result,p.continuation)
        p.get.assert_called_once_with(url)
        p.ths.send.assert_called_once()

    def test_lost_decision_is_actually_injected(self):
        p = self.pilot()
        p.sample = pilot.Sample(terms=True)
        p.ths = Mock()
        p.ths.send.return_value = Mock(status_code=200)
        p.get = Mock(return_value=dict(state="PUBLISHING"))
        p.post("/term-plan/decision",dict(csrfHeader="X-CSRF",csrfToken="test"),{})
        p.ths.send.return_value.json.assert_not_called()
        p.get.assert_called_once_with("/term-plan")
        p.ths.send.assert_called_once()

    def test_open_rule_preserves_both_verified_revisions(self):
        pub = str(pilot.uuid4())
        card = dict(rowModel=dict(catalog=dict(publicationSetId=pub)),verifiedTerms={})
        leaves = {}
        for field in pilot.NEW:
            iri = "urn:example:"+field
            term = dict(artifactType="PROPERTY",revisionId=str(pilot.uuid4()),semanticVersion="1.0.0",
                        publicationSetId=pub,labelIt=field.replace("_"," "))
            leaf = dict(target=dict(node="record",propertyIri=iri))
            if field != pilot.ENUM:
                term.update(datatype=pilot.INTEGER,unit=dict(label=pilot.UNITS[field]))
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
                          vocabulary=pilot.ontopia.CITIES,reader="DATE_DMY_V1",
                          propertyIri=pilot.LABEL_PROPERTY if field == pilot.LABEL else "urn:example:"+field)
            options = [option]
            if field in pilot.NEW:
                terms[field] = dict(iri=option["propertyIri"])
                options.insert(0,dict(option,propertyIri="urn:example:other",optionId="wrong"))
            columns.append(dict(title=field,ordinal=i,use="VALUE" if i else "KEY",options=options))
        card = dict(meaningReview=dict(columns=columns))
        picked = pilot.selections(card,None,sample.header,sample.public_fields,terms)
        self.assertEqual([c["optionId"] for c in picked[5:8]],["5","6","7"])
        columns[5]["options"].pop()
        with self.assertRaises(ValueError):
            pilot.selections(card,None,sample.header,sample.public_fields,terms)

    def test_reuse_unknown_oversized_and_corrected(self):
        bad = pilot.Sample(terms=True, faults=True)
        self.assertEqual(len(bad.rows[-2][0]), 1_000_001)
        self.assertEqual(bad.rows[-1][0], "")
        self.assertEqual(len(bad.accepted),24)
        good = bad.corrected()
        self.assertEqual(len(good.accepted),26)
        self.assertEqual([r[1] for r in good.rows],[r[1] for r in bad.rows])
        self.assertEqual(len({r[0] for r in good.rows if r[0]}),26)
        self.assertNotIn(pilot.UNKNOWN, str(good.rows))
        self.assertNotEqual(bad.digest,good.digest)
        self.assertEqual(sum(r[7]==pilot.UNKNOWN for r in bad.accepted),1)
        for sample in (bad, good):
            preview = [[pilot.LABEL,*pilot.NEW,pilot.ENUM+"_uri"]]
            for r in sample.accepted:
                code = r[7] if r[7] in pilot.ENTRIES else ""
                preview.append([r[1],r[5],r[6],code,"urn:"+code if code else ""])
            concepts = pilot.term_values(sample,preview)
            self.assertEqual(set(concepts),set(pilot.ENTRIES))
            for col in (1,2,3,4):
                value = preview[1][col]
                preview[1][col] = "wrong"
                with self.assertRaises(ValueError):
                    pilot.term_values(sample,preview)
                preview[1][col] = value
            preview[2][1:3] = preview[2][2:0:-1]
            with self.assertRaises(ValueError):
                pilot.term_values(sample,preview)

    def test_b134_stops_even_with_offered_retry(self):
        p = self.pilot()
        for code in ("EXECUTION_BLOCKED","CSV_RUN_HELD","CSV_INVALID"):
            for reason in ("Il contenuto non e valido. Verificare il file.", "INVALID", ""):
                step = dict(action="BLOCKED", reasonCode=code,userMessage=reason,
                            alternatives=[dict(tool=pilot.READ,arguments={})])
                p.rpc = Mock(side_effect=[dict(structuredContent=dict(next=step))])
                with self.assertRaisesRegex(ValueError,"contenuto" if "file" in reason else "motivo"):
                    p.follow()
                p.rpc.assert_called_once()

    def test_no_private_cell_in_chat_including_error(self):
        p = self.pilot()
        p.login, p.auth, p.chat = Mock(), {}, Mock()
        private = p.sample.rows[1][4]
        def leak(url, method, **kwargs):
            return Mock(text=pilot.json.dumps(dict(id=kwargs["json"]["id"],
                result=dict(isError=True,content=[dict(text=private)]))))
        p.chat.send.side_effect = leak
        with self.assertRaises(ValueError) as error:
            p.rpc("tools/call",name=pilot.READ,expect_error=True)
        self.assertNotIn(private,str(error.exception))

    def test_receipt_requires_held_count(self):
        for count in (None,1,True,3):
            p = self.pilot()
            selector = dict(sourceId=p.practice[0],practiceRef=p.practice[1],publicationRef="b",canonicalType="A")
            p.rpc = Mock(side_effect=[dict(structuredContent=dict(next=dict(action='CALL_TOOL',tool=pilot.SEARCH,arguments=selector))),
                dict(structuredContent=dict(next=dict(action="DONE",outcome="SUCCEEDED"),state="VISIBLE",
                    count=24,heldRows=count,publicationRef="b",lotId=str(pilot.uuid4()),sequenceNo=1,
                    visibleHash="sha256:"+"a"*64))])
            with self.assertRaises(ValueError):
                p.follow()

    def test_resume_after_picker_without_uploading_again(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            p = self.pilot()
            p.batch = {"id":"generation"}
            p.resume(Path(folder),"test")
            step = dict(tool=pilot.UPLOAD+".status",arguments=dict(handoffId=str(pilot.uuid4())))
            p.next_step = step
            p.upload_started = True
            p.asset = str(pilot.uuid4())
            p.remember()
            q = self.pilot()
            q.sample, q.batch = p.sample,p.batch
            q.resume(Path(folder),"test")
            self.assertEqual(q.asset,p.asset)
            q.rpc = Mock(side_effect=TimeoutError)
            with self.assertRaises(TimeoutError):
                q.follow()
            q.rpc.assert_called_once_with("tools/call",name=step["tool"],arguments=step["arguments"])
            q.batch = {"id":"other"}
            with self.assertRaises(ValueError):
                q.resume(Path(folder),"test")
            for f in Path(folder).iterdir():
                self.assertNotIn(p.sample.rows[1][4],f.read_text())

    def test_denied_reader_cannot_open_owner_values(self):
        p = self.pilot()
        p.challenge = str(pilot.uuid4())
        p.ths = Mock()
        reader = Mock()
        with patch.object(pilot,"Lab",return_value=reader):
            for code,content in ((403,b"denied"),(403,p.sample.rows[2][4].encode()),(200,b"unexpected")):
                reader.send.side_effect = [Mock(),Mock(status_code=code,content=content,headers={})]
                if code == 403 and content == b"denied":
                    p.denied_reader()
                else:
                    with self.assertRaises(ValueError):
                        p.denied_reader()
        self.assertEqual(reader.login.call_args.args[-1],"lettore")

    def test_denied_chat_cannot_read_analysis(self):
        p = self.pilot()
        p.ths,p.scopes = Mock(),[]
        reader = Mock()
        reader.bearer.return_value = {}
        def reply(url,method,**kwargs):
            payload = kwargs["json"]
            self.assertEqual(payload["params"]["arguments"]["analysisId"],p.analysis)
            return Mock(status_code=200,text=pilot.json.dumps(dict(id=payload["id"],
                        result=dict(isError=True,content=[dict(text=content)],structuredContent=seen))))
        reader.send.side_effect = reply
        with patch.object(pilot,"Lab",return_value=reader):
            content, seen = "denied", None
            p.denied_chat()
            refused = dict(analysisId=p.analysis,code="ANALYSIS_NOT_FOUND_OR_SCOPE_CHANGED",next={},retryable=False)
            seen = refused
            p.denied_chat()
            for other in (dict(analysisId="another"),dict(columns=[]),dict(code="ANALYSIS_RUNNING")):
                seen = refused | other
                with self.assertRaises(ValueError):
                    p.denied_chat()
            seen = refused
            content = p.sample.rows[2][4]
            with self.assertRaises(ValueError):
                p.denied_chat()
        self.assertEqual(reader.bearer.call_args.args[-1],"lettore")

    def test_catalog_fields(self):
        p = self.pilot()
        p.sample = pilot.Sample(terms=True,faults=True)
        terms = {k:dict(iri="urn:"+k) for k in pilot.NEW}
        rows = []
        for field in (pilot.DATE,*pilot.NEW):
            unit = pilot.UNITS.get(field,"")
            missing = " (1 cella non riconosciuta)" if not unit else ""
            rows.append(f'<tr><th scope="row">{field}</th><td>urn:{field}{missing}</td><td>{unit}</td></tr>')
        text = "".join(rows)
        pilot.check_fields(text,p.sample,terms)
        for changed in (text.replace("metri","ore"),text.replace("1 cella","2 celle"),text+rows[1]):
            with self.assertRaises(ValueError):
                pilot.check_fields(changed,p.sample,terms)


    def test_recover_open_approval_never_reposts(self):
        p = self.pilot()
        p.receipt = ("synthetic","bundle","lot",1,"hash",24)
        p.publication = dict(approvedHash="approved")
        state = dict(status="ACTIVE",bundleRef="bundle",published=dict(rows=24,notIncluded=2,
                     url=p.base+"/opendata/"+p.sample.name))
        p.get = Mock(return_value=dict(form={"present":True},state=state))
        p.post = Mock()
        p.publish()
        p.post.assert_not_called()
        state["published"]["notIncluded"] = 1
        with self.assertRaises(ValueError):
            p.publish()

    def test_replace_waits_for_new_page_without_repeating_approval(self):
        p = self.pilot()
        p.predecessor = self.pilot()
        p.predecessor.sample = p.sample
        p.receipt = ("synthetic","bundle","lot",2,"hash",24)
        p.publication = dict(approvedHash="approved")
        def page(name):
            state = dict(status="ACTIVE", bundleRef="bundle", published=dict(rows=24, notIncluded=2,
                         url=p.base+"/opendata/"+name))
            return dict(form={"present":True},state=state)
        old = page(p.sample.name)
        p.get = Mock(side_effect=[old, old, page(p.sample.name+"-bis")])
        p.pause = Mock()
        p.post = Mock()
        p.publish()
        p.post.assert_not_called()
        p.pause.assert_called_once()

    def test_rdf_units_and_numbers_are_bound_to_the_record(self):
        p = self.pilot()
        p.sample = pilot.Sample(terms=True)
        p.published_terms = {k:dict(iri="urn:"+k,term=dict(unit=dict(label=v))) for k,v in pilot.UNITS.items()}
        p.published_terms[pilot.ENUM] = dict(iri="urn:"+pilot.ENUM,term={})
        p.concepts = {k:"urn:"+k for k in pilot.ENTRIES}
        graph = [{"@id":"urn:"+k,pilot.COMMENT:[{"@value":"Unità di misura in "+v}]} for k,v in pilot.UNITS.items()]
        for r in p.sample.accepted:
            graph.append({"@id":"urn:"+r[1],pilot.ontopia.ONTO+"CLV/fullAddress":[{"@value":r[1]}],
                          "urn:"+pilot.ENUM:[{"@id":p.concepts[r[7]]}],
                          **{"urn:"+k:[{"@type":pilot.INTEGER,"@value":r[p.sample.header.index(k)]}]
                             for k in pilot.UNITS}})
        p.rdf(graph)
        graph[0][pilot.COMMENT],graph[1][pilot.COMMENT] = graph[1][pilot.COMMENT],graph[0][pilot.COMMENT]
        with self.assertRaises(ValueError):
            p.rdf(graph)
        # A unit already in the catalog is named by its own address.
        for node, (field, unit) in zip(graph, pilot.UNITS.items()):
            p.published_terms[field]["term"]["unit"]["iri"] = "urn:unit:"+unit
            del node[pilot.COMMENT]
            node[pilot.MEASURE] = [{"@id":"urn:unit:"+unit}]
            graph.append({"@id":"urn:unit:"+unit,pilot.RDFS_LABEL:[{"@value":unit}]})
        p.rdf(graph)
        graph[0][pilot.MEASURE],graph[1][pilot.MEASURE] = graph[1][pilot.MEASURE],graph[0][pilot.MEASURE]
        with self.assertRaises(ValueError):
            p.rdf(graph)

    def test_stop_diagnostic_is_fixed_and_actionable(self):
        import prova_generale as lab
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(lab.sys,"argv",["lab","estensioni"]):
            try:
                pilot.term_action(dict(state="READY",contract="not-a-contract",itemCount=0),False)
            except ValueError as exc:
                lab.position(exc)
        self.assertIn("term_action",out.getvalue())
        self.assertIn("Verificare",out.getvalue())
        self.assertNotIn("not-a-contract",out.getvalue())

    def test_chat_numbers_must_match_the_public_file(self):
        p = self.pilot()
        p.sample = pilot.Sample(terms=True,faults=True)
        text = "Con le tue autorizzazioni puoi leggere 24 oggetti; 2 righe sono in attesa di correzione."
        p.chat_counts(text)
        self.assertTrue(p.told_rows)
        # Without an opening, the same sentence starts the message.
        p.told_rows = False
        p.chat_counts("Puoi leggere 24 oggetti; 2 righe sono in attesa di correzione. Riservate: «cap».")
        self.assertTrue(p.told_rows)
        for before,after in (("24","25"),("2 righe","3 righe")):
            with self.assertRaises(ValueError):
                p.chat_counts(text.replace(before,after))
        for text in ("Righe del file: 24 caricate, 2 ferme. Valori dubbi al caricamento: 1.",
                     "Righe: 24 caricate, 2 ferme. 1 valore dubbio."):
            p.chat_counts(text)
            self.assertTrue(p.told_rows and p.told_pending)
            for before,after in (("24","25"),("2 ferme","1 ferma"),("1","2")):
                with self.assertRaises(ValueError):
                    p.chat_counts(text.replace(before,after))

    def test_terminal_generic_message_is_not_a_reason(self):
        p = self.pilot()
        step = dict(action="BLOCKED",reasonCode="CSV_INVALID",actor="OPERATOR",
                    userMessage="Controlla la pratica prima di proseguire.")
        for code in ("CSV_INVALID","EXECUTION_BLOCKED"):
            step.update(reasonCode=code)
            p.rpc = Mock(return_value=dict(structuredContent=dict(next=step)))
            with self.assertRaisesRegex(ValueError,"motivo leggibile"):
                p.follow()
            p.rpc.assert_called_once()

    def test_dropped_approval_recovers_from_the_bound_visible_lot(self):
        p = self.pilot()
        ref = str(pilot.uuid4())
        p.approved = False
        p.meaning = dict(ref=ref,command=dict(columns=[],complete=True),reply=dict(state="IN_REVIEW",
                         challengeId=ref,version=5),decision=dict(configurationHash="hash",expectedVersion=5),revision=3)
        p.post = Mock()
        p.get = Mock(return_value=dict(card=dict(challenge_id=ref,configuration_hash="hash",
                     progress=dict(state="VISIBLE",lockVersion=8,revision=3,sourceId=p.practice[0],
                                   onboardingVersionId=p.practice[1],challengeStatus="CONFIRMED"))))
        p.review(ref)
        self.assertTrue(p.approved)
        p.post.assert_not_called()

    def test_public_quarantine_correction_preserves_unrelated_records(self):
        sample = pilot.Sample(terms=True,faults=True)
        changed = sample.corrected()
        self.assertEqual([(i,j) for i,(before,after) in enumerate(zip(sample.rows,changed.rows))
                          for j,(a,b) in enumerate(zip(before,after)) if a!=b],[(0,7),(24,0),(25,0)])
        def card():
            return dict(challengeStatus="CONFIRMED",state="VISIBLE",sourceId=p.practice[0],practiceRef=p.practice[1],
                        rowCount=26,represented=24,excluded=2,heldRows=2,
                        rowOutcome=dict(rows=26,entered=24,held=2,reasons=[dict(code="KEY_MISSING",count=2)]),
                        pendingSummary=dict(codes=1,occurrences=1),loadOutcome=dict(pendingOrdinals=[7]))
        p = self.pilot()
        p.sample,p.challenge = sample,"current"
        body = dict(card=dict(challenge_id=p.challenge,progress=card()))
        pilot.visible_progress(p,body)
        body["card"]["progress"]["pendingSummary"]["occurrences"] = 0
        with self.assertRaises(ValueError):
            pilot.visible_progress(p,body)

    def test_attachment_128(self):
        p = self.pilot()
        p.rpc = Mock(return_value=dict(error=dict(code=-32602)))
        p.attachment()
        args = p.rpc.call_args.kwargs
        self.assertEqual(args["name"],pilot.UPLOAD)
        self.assertTrue(args["expect_error"])
        self.assertEqual(len(args["arguments"]["file"]["file_id"]),128)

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

    def test_a_spent_minute_does_not_reopen_the_card(self):
        body, human = dict(code="ADMISSION_WINDOW_BUDGET_EXHAUSTED"), dict(reviewUrl="https://a/1")
        self.assertTrue(pilot.same_handoff(pilot.WAIT,body,human,"https://a/1"))
        for case in ((pilot.READ,body,human,"https://a/1"),(pilot.WAIT,{},human,"https://a/1"),
                     (pilot.WAIT,body,human,"https://a/2"),(pilot.WAIT,body,human,None)):
            self.assertFalse(pilot.same_handoff(*case))

    def test_a_moved_draft_is_read_again(self):
        step = dict(action="CALL_TOOL",reasonCode="ANALYSIS_CURSOR_EXPIRED",tool=pilot.READ,
                    arguments=dict(analysisId="a",view="TABLE_DRAFT"))
        for name in (pilot.WAIT,pilot.READ):
            for view in ("TABLE_DRAFT","ROW_MODEL"):
                again = dict(step,arguments=dict(analysisId="a",view=view))
                self.assertTrue(pilot.reopened_draft(name,again,again))
        for name, change in ((pilot.DECIDE,{}),(pilot.WAIT,dict(reasonCode="ALTRO")),(pilot.WAIT,dict(tool=pilot.DECIDE)),
                             (pilot.WAIT,dict(arguments=dict(analysisId="a",view="SEARCH"))),
                             (pilot.WAIT,dict(arguments=dict(analysisId="a",view="TABLE_DRAFT",cursor="c")))):
            other = dict(step,**change)
            self.assertFalse(pilot.reopened_draft(name,other,other))

    def test_the_source_key_is_confirmed(self):
        # MCP cites the saved plan and offers the better column beside it, without its plan.
        code = "KEY_UNIQUENESS_OR_MINIMALITY"
        base = dict(analysisId="a",expectedRevision=71,rowAction="PROPOSE")
        reference = dict(grain="Piano conservato. Invia questo riferimento senza modificarlo.",key=["csvPlan"],
                         reason="Riprendi il piano confermato.")
        same = dict(action="CALL_TOOL",tool=pilot.DECIDE,reasonCode=code,
                    arguments=dict(base,commandKey="1",csvPlan=reference),
                    userMessage=pilot.SAME_KEY+" Le altre righe restano in quarantena.")
        better = dict(action="WAIT_FOR_HUMAN",tool=pilot.DECIDE,reasonCode=code,arguments=dict(base,commandKey="2"),
                      userMessage="Se la persona sceglie l'altra colonna, scrivi il piano con lei.")
        also = dict(better,action="CALL_TOOL",arguments=dict(base,commandKey="3",csvPlan=reference))
        step = dict(action="BLOCKED",reasonCode=code)
        for options in ([same,better],[better,same],[same,also]):
            self.assertIs(pilot.choose(dict(step,alternatives=options),pilot.PLAN),same)
        for options in ([better],[same,same],[dict(same,arguments=dict(base,csvPlan=dict(key=["altra"])))]):
            with self.assertRaises(ValueError):
                pilot.choose(dict(step,alternatives=options),pilot.PLAN)
        self.assertTrue(pilot.cited(same["arguments"]))
        self.assertFalse(pilot.cited(dict(csvPlan=pilot.PLAN)))
        self.assertFalse(pilot.cited(base))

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
        receipt = dict(state="VISIBLE", count=24, heldRows=2, publicationRef="bundle", lotId=str(pilot.uuid4()),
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
            option = dict(optionId=str(n), propertyIri=pilot.LABEL_PROPERTY, openable=True, describesRecord=True, reader="DATE_DMY_V1",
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

    @patch.dict(first_features.FEATURES, csvPublicLinks=(False, *first_features.FEATURES["csvPublicLinks"][1:]))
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
        column = "<li>"+pilot.DATE+" (1 cella non riconosciuta)</li>"
        def get(url, headers):
            urls.append(url)
            data = {"csv":stream.getvalue(), "jsonld":json.dumps(rows if "dati." in url else [catalog]),
                    "ttl":json.dumps(rows) if "dati." in url else catalog, "rdf":"<r>"+catalog+"</r>"}
            return Mock(status_code=200, headers={"Content-Type":headers["Accept"]},
                        content=data.get(url.split(".")[-1],catalog+" 24 righe, 2 righe non incluse "+column).encode())
        p.anonymous = Mock()
        p.anonymous.send.side_effect = get
        p.public()
        self.assertEqual(len(set(urls)),8)
        column = '<tr><th scope="row">'+pilot.DATE+"</th><td>Data (1 cella non riconosciuta)</td></tr>"
        p.public()
        for column in ("<li>altro (1 cella non riconosciuta)</li>","<li>"+pilot.DATE+"</li>"):
            with self.assertRaises(ValueError):
                p.public()
        self.assertTrue(all(u.startswith(p.base+"/opendata/") for u in urls))
        catalog += s.rows[4][4]
        with self.assertRaises(ValueError):
            p.public()

    def test_udp_hold_and_missing_link_are_not_the_same(self):
        s = pilot.Sample(single=True)
        summary = dict(heldRelations=1,status="PARTIAL",reasons=["KEY_MISSING"])
        rows = dict(rows=26,entered=25,held=1,relations=dict(total=25,held=1,
                    groups=[dict(code="NO_MATCH",count=1)]))
        pilot.check_quarantine(s,summary,rows,dict(count=24,heldRows=2),udp=1,links=1)
        for wrong in (dict(count=25,heldRows=1),dict(count=23,heldRows=3)):
            with self.assertRaises(ValueError):
                pilot.check_quarantine(s,summary,rows,wrong,udp=1,links=1)
        with self.assertRaises(ValueError):
            pilot.check_quarantine(s,dict(summary,heldRelations=0),rows,dict(count=24,heldRows=2),udp=1,links=1)

    def test_restart_after_confirmation_does_not_confirm_twice(self):
        p = pilot.TermPilot.__new__(pilot.TermPilot)
        p.sample = pilot.Sample(terms=True,faults=True)
        p.root,p.lab,p.ths = Mock(),Mock(),Mock()
        p.lab.docker.return_value = "service"
        p.approved = False
        with patch.object(pilot.Pilot,"human",side_effect=lambda _:setattr(p,"approved",True)) as decision, \
                patch.object(pilot,"restart_service") as restart, patch.object(pilot,"Lab"):
            p.human(dict(decisionKind="APPROVE_OR_REJECT"))
            decision.assert_called_once()
            restart.assert_called_once_with(p,p.root,p.lab,"onboarding",{"service"})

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
        from tools.site_profile import ontopia_check
        pin = "a"*64
        delivery = dict(frame="frame",destinationSha256="callback",
                        policy=dict(manifestSha256=pin,commit="commit",namespaces=[pilot.ontopia.ONTO]))
        row = dict(frame=["frame",0,"ACTIVE",False],external=False,rejected=False,head="local",
                   live=dict(state="ACKED",publication_set_id="local",destination_hash="callback"),
                   release=[pin,"commit",0,"D-180","old",[pilot.ontopia.ONTO],"D-187/v1"])
        with self.assertRaisesRegex(ValueError,"Revisioni"):
            ontopia_check.reconcile(row,"tenant",delivery)
        # A person may publish before the installer is run again: the kept revisions are enough to go on.
        base = (dict(valueMaps=[]),dict(catalogHash="base"))
        with patch.object(ontopia_check,"base",return_value=base), \
                self.assertRaisesRegex(ValueError,"Catalogo vivo incoerente"):
            ontopia_check.reconcile(dict(row,preserved=True,maps=[],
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
        p.unit = dict(profileId="p",profileVersion=1,unitRef="table:0",schemaHash="sha256:"+"a"*64)
        private = dict(p.unit,schemaHash="sha256:"+"b"*64)
        self.assertTrue(pilot.same_unit(private,p.unit))
        for change in (dict(profileId="q"),dict(profileVersion=2),dict(unitRef="table:1"),dict(schemaHash="b"),dict(extra=1)):
            self.assertFalse(pilot.same_unit(dict(private,**change),p.unit))
        p.batch = dict(ontopia=dict(catalogHash="catalog"))
        p.catalog = p.batch["ontopia"]
        columns, leaves = [], []
        for n, field in enumerate(pilot.HEADER):
            option = dict(optionId=str(n), propertyIri=pilot.LABEL_PROPERTY, openable=True, describesRecord=True, reader="DATE_DMY_V1",
                          vocabulary=pilot.ontopia.CITIES)
            columns.append(dict(title=field, ordinal=n, use="VALUE" if n else "KEY", options=[option]))
            prop = ["","fullAddress","hasCity","startTime","postCode",""][n]
            target = dict(role="LOCAL_KEY" if not n else "PROPERTY",propertyIri=pilot.ontopia.ONTO+"CLV/"+prop)
            leaves.append(dict(field=field,target=target,action="EXCLUDE" if field==pilot.OMIT else "INCLUDE",
                               reader="DATE_DMY_V1",codelist=True,
                               dataAccessLabel="OPEN" if field in pilot.PUBLIC else "RESTRICTED"))
        source = dict(observed=dict(fileHash=p.sample.digest,rowCount=26),projection=dict(header=pilot.HEADER),
                      unitProfileRef=private)
        model = dict(plan=dict(roots=dict(record=pilot.ADDRESS),leaves=leaves),source=source,
                     catalog=dict(hash="catalog"),result=dict(status="PASS"))
        refs = [str(pilot.uuid4()) for _ in range(3)]
        def view(n,version):
            ref = refs[n]
            outcome = dict(rows=26,entered=24,held=2,reasons=[dict(code="KEY_REPEATED",count=2)])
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
        final["card"]["listVersion"] = dict(mode="NEW", confirmReplacement=False)
        p.get = Mock(side_effect=[first,partial,second,final])
        p.post = Mock(side_effect=[dict(state="SAVED",version=2,confirmed=5),
                      dict(state="CHANGES_REQUESTED",onboardingVersionId=p.practice[1],lockVersion=3,
                           reviewFeedback=[dict(section="FIELD",target=pilot.OMIT,note=pilot.NOTE)]),
                      dict(state="IN_REVIEW",version=5,challengeId=refs[2],configurationHash="hash"),
                      dict(final["card"]["progress"],state="APPROVED",lockVersion=6)])
        p.review(refs[0])
        sent = p.post.call_args.args[2]["reviewFeedback"][0]
        self.assertFalse(p.approved)
        p.noted = pilot.feedback(dict(data=dict(status="CHANGES_REQUESTED",items=[dict(sent,note=sent["agentNote"])])))
        p.review(refs[1])
        self.assertTrue(p.approved)
        self.assertEqual(p.post.call_args.args[0],pilot.REVIEW+"api/"+refs[2]+"/confirm")

    def test_card_under_verification_is_read_again(self):
        p = self.pilot()
        p.login = Mock()
        ref, following = str(pilot.uuid4()), str(pilot.uuid4())
        def answer(status, **body):
            return Mock(status_code=status, json=lambda: body)
        stale = dict(code="THS_REVIEW_STALE_CARD")
        p.ths = Mock()
        for reply, expected in ((answer(200,card={}), (dict(card={}),None)),
                                (answer(412,state="VERIFYING",**stale), (None,None)), (answer(412,**stale), (None,None)),
                                (answer(412,replacementChallengeId=following,**stale), (None,following))):
            p.ths.send.return_value = reply
            self.assertEqual(p.reopen(ref), expected)
        for reply in (answer(409,code="CSV_KEY_CHANGE"), answer(412,closed=dict(reason="STALE"),**stale),
                      answer(412,state="STALE",message="x",**stale)):
            p.ths.send.return_value = reply
            with self.assertRaises(ValueError):
                p.reopen(ref)

    def test_excel_local_keys_do_not_trigger_udp_iban(self):
        from pathlib import Path
        import re

        # OpenDataSignals.iban accepts 15..34 characters for an unknown
        # country. Exercise a real checksum collision, not just the prefix.
        def detected(key):
            candidate = re.search(r"(?<![a-z0-9])[a-z]{2}[0-9]{2}[a-z0-9]{11,30}$", key)
            if not candidate:
                return False
            text = candidate[0]
            return int("".join(str(int(c,36)) for c in text[4:]+text[:4])) % 97 == 1

        with patch.object(pilot,"load",return_value="50"):
            sheets = [s for fmt in ("xlsx","xls")
                      for s in pilot.sheets(fmt,lambda kind: pilot.sample_tag(Path("."),kind))]
        self.assertEqual([[i for i in range(25) if detected("k"+s.name+str(i))] for s in sheets],
                         [[],[],[],[16]])
        for sample in sheets:
            keys = [row[0] for row in sample.accepted]
            self.assertEqual(len(set(keys)),25)
            self.assertFalse(any(map(detected,keys)))
            self.assertEqual(sample.rows[-1][0],"")

    def open_exchange(self, sample=None):
        p = self.pilot()
        p.sample = sample or pilot.sheets("xls")[1]
        count = len(p.sample.accepted)
        p.receipt = ("synthetic","bundle","lot",1,"hash",count)
        form = dict(person=False,organization=False,themes={"REGI":"test"},frequencies={"IRREG":"test"},
                    offices={"data":"test"},columns=[
            dict(node="record",iri=f,field=f,open=True,personal=False,warning=False,location=True)
            for f in pilot.PUBLIC])
        state = dict(bundleRef="bundle", number=0,stateHash="hash")
        page = dict(state=state,form=form,draftVersion="v",visibilityHash="vh")
        draft = dict(status="READY",signals=[],rows=count,notIncluded=p.sample.held,toDecide=0,draftHash="dh")
        card = dict(page,cardHash="ch",ready=True,state=dict(state,draft=draft))
        preview = dict(header=["id",*pilot.PUBLIC,pilot.CITY+"_uri"],draftHash="dh",nextCursor=None,
                       items=[dict(id=str(n),values=[r[1],r[2],r[3] if n else "","urn:test"])
                              for n,r in enumerate(p.sample.accepted)])
        live = dict(status="ACTIVE",published=dict(rows=count,notIncluded=p.sample.held,url=p.base+"/opendata/"+p.sample.name))
        def get(path):
            if p.post.call_count == 0:
                return page
            if p.post.call_count == 1:
                return {"input":p.post.call_args.args[2]["input"],**card}
            return dict(page,state=dict(state,**live))
        def post(path, view, request):
            if path.endswith("/preview"):
                return preview
            return dict(commandId=request["commandId"])
        p.get = Mock(side_effect=get)
        p.post = Mock(side_effect=post)
        p.pause = Mock(side_effect=AssertionError("Unexpected poll"))
        return p,page,card,preview,live

    def assert_open_failure(self,p,expected):
        from contextlib import redirect_stdout
        with redirect_stdout(pilot.io.StringIO()) as log, self.assertRaises(ValueError):
            p.publish()
        self.assertEqual(log.getvalue(),"Motivo Dati aperti "+expected+"\n")
        self.assertFalse(any(c.args[0].endswith("/decide") for c in p.post.call_args_list))

    def test_draft_rejects_each_mismatch_before_preview(self):
        for page_change,counts,expected in (
                (dict(ready=False),{},"ready"),
                (dict(input={"title":"secret.xls"}),{},"input"),
                ({},dict(rows=24),"rows=24/25"),
                ({},dict(notIncluded=2),"notIncluded=2/1"),
                ({},dict(toDecide=1),"toDecide=1/0"),
                ({},dict(rows=24,notIncluded=2,toDecide=1),"rows=24/25 notIncluded=2/1 toDecide=1/0"),
                (dict(ready=False),dict(rows=0,notIncluded=26,toDecide=25),
                 "ready rows=0/25 notIncluded=26/1 toDecide=25/0"),
                (dict(ready="secret"),dict(rows="secret",notIncluded=True,toDecide=False),
                 "ready rows=INVALID/25 notIncluded=INVALID/1 toDecide=INVALID/0")):
            with self.subTest(expected=expected):
                p,_,card,_,_ = self.open_exchange()
                card.update(page_change)
                card["state"]["draft"].update(counts)
                self.assert_open_failure(p,"draft "+expected)
                p.post.assert_called_once()

    def test_resumed_approval_rechecks_counts(self):
        p,_,card,_,_ = self.open_exchange()
        p.publication = dict(approvedHash="ch",input={"title":"private"})
        card["state"]["draft"]["toDecide"] = 1
        p.get.side_effect = [dict(card,input=p.publication["input"])]
        self.assert_open_failure(p,"draft toDecide=1/0")
        p.post.assert_not_called()

    def test_exclusion_waits_for_previous_card_only(self):
        from contextlib import redirect_stdout
        p,page,card,_,_ = self.open_exchange()
        # Capture the original answers without approving the first card.
        p.get.side_effect = [page,dict(card,result="REFUSED")]
        with self.assertRaisesRegex(ValueError,"Bozza rifiutata"):
            p.publish()
        old = dict(card,input=p.publication["input"])
        p.exclusion = dict(id="private",valueHash="private",publish=False)
        p.publication = dict(p.publication,input=dict(old["input"],rows=[p.exclusion]),
                             commandId=p.command_id("exclude"))
        wrong = dict(old,cardHash="new",state=dict(old["state"],draft=dict(
            old["state"]["draft"],rows=24,notIncluded=2)))
        p.get.side_effect = [old,old,wrong]
        p.pause = Mock()
        with redirect_stdout(pilot.io.StringIO()) as log, self.assertRaises(ValueError):
            p.publish()
        p.pause.assert_called_once_with(5)
        self.assertEqual(log.getvalue().splitlines()[-1],"Motivo Dati aperti draft input")
        self.assertEqual([c.args[0] for c in p.post.call_args_list],[pilot.OPEN+"/prepare"]*2)

    def test_publication_conditions_are_closed(self):
        p,page,_,_,_ = self.open_exchange()
        page["state"]["published"] = dict(url="private")
        page["cardHash"] = "private"
        page["form"].update(person=True,organization=True)
        self.assert_open_failure(p,"publication published cardHash person organization")
        p,page,_,_,_ = self.open_exchange()
        page["form"]["columns"][0].update(open=False,personal=True)
        self.assert_open_failure(p,"column open personal")
        p,page,_,_,_ = self.open_exchange()
        page["form"].update(themes={},frequencies={},offices={"one":"private","two":"private"})
        self.assert_open_failure(p,"catalog theme frequency offices=2/1")
        p,_,_,_,_ = self.open_exchange()
        p.publication = dict(input={"private":"secret"},draftVersion="private")
        self.assert_open_failure(p,"CSV_DRIFT input draftVersion")
        p,_,_,preview,_ = self.open_exchange()
        preview.update(nextCursor="private",draftHash="private")
        self.assert_open_failure(p,"preview nextCursor draftHash")
        p,_,_,preview,_ = self.open_exchange()
        preview["header"] = ["private.xls"]
        self.assert_open_failure(p,"header label date cityUri")
        p,_,_,_,live = self.open_exchange()
        live.update(status="private",published=dict(rows=24,notIncluded=2,url="private"))
        p.publication = dict(approvedHash="ch")
        p.get.side_effect = [dict(form={"present":True},state=dict(live,bundleRef="bundle"))]*2
        self.assert_open_failure(p,"live status rows=24/25 notIncluded=2/1 url")

    def test_open_waits_only_while_unsettled_and_refreshes_once(self):
        p,_,card,_,_ = self.open_exchange()
        p.pause = Mock()
        p.get.side_effect = [dict(card,**{flag:True}) for flag in ("pending","waiting","verifying","stopping")] + [card]
        self.assertIs(p.state(lambda page: page.get("cardHash")),card)
        self.assertEqual([c.args[0] for c in p.pause.call_args_list],[5]*4)
        self.assertEqual(["refresh=true" in c.args[0] for c in p.get.call_args_list],[True]+[False]*4)

    def test_open_wait_has_deadline_and_refusal_is_final(self):
        p,_,card,_,_ = self.open_exchange()
        del p.pause
        p.end = pilot.time.monotonic()
        p.get.side_effect = [dict(card,verifying=True),dict(card,result="REFUSED")]
        with self.assertRaises(TimeoutError):
            p.publish()
        with self.assertRaisesRegex(ValueError,"Bozza rifiutata"):
            p.publish()
        p.post.assert_not_called()

    @patch.dict(first_features.FEATURES, csvPublicLinks=(False, *first_features.FEATURES["csvPublicLinks"][1:]))
    def test_approval_is_bound_to_preview(self):
        for sample in (pilot.Sample(),pilot.sheets("xls")[1]):
            p,_,_,_,_ = self.open_exchange(sample)
            p.publish()
            self.assertEqual(p.post.call_args.args[2]["cardHash"],"ch")
            self.assertEqual(p.post.call_args.args[2]["decision"],"APPROVE")
            self.assertEqual([c["header"] for c in p.post.call_args_list[0].args[2]["input"]["columns"]],pilot.PUBLIC)


class OfferShape(unittest.TestCase):
    def test_only_closed_codes(self):
        step = dict(action="BLOCKED", reasonCode="TABLE_ROW_CLASS_REQUIRED", userMessage="PRIVATO", alternatives=[
            dict(tool="source.analysis.decide", userMessage="PRIVATO",
                 arguments=dict(analysisId="privato", rowClassChoice=dict(action="ABSTAIN", reason="PRIVATO"))),
            dict(tool="Nome Privato", arguments=dict(rowAction="parole private", csvPlan={}))])
        self.assertEqual(pilot.offer_shape("source.analysis.read", step),
                         ("source.analysis.read","BLOCKED","TABLE_ROW_CLASS_REQUIRED",
                          "source.analysis.decide:-:ABSTAIN:rowClassChoice","-:-:-:csvPlan"))

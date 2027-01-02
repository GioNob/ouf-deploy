"""Offline only. No engine, network, PKI or credentials."""
from pathlib import Path
import ast
import contextlib
import re
import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import prova_generale as lab

ONBOARDING = Path(os.environ.get("OUF_ONBOARDING_SOURCE", lab.REPO.parent/"wt-1273"))


class ExternalDiscovery(unittest.TestCase):
    fixtures = lab.REPO / "tests/fixtures/csv-discovery"

    def doc(self, name):
        return json.loads((self.fixtures / (name+".json")).read_bytes())

    def test_contract(self):
        import hashlib
        def digest(value):
            raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            return "sha256:"+hashlib.sha256(raw).hexdigest()
        for name, pin in self.doc("hashes").items():
            self.assertEqual(digest(self.doc(name)), pin)
        mcp = self.doc("d-delivery-v2")
        for key in ("delivery","recorded","unknown","reconcile","targets","noMatch"):
            self.assertEqual(mcp[key], self.doc("offers-v2")[key])
        if source := os.getenv("OUF_MCP_SOURCE"):
            from tools.site_profile import catalogues
            catalogues.check_mcp(Path(source))
            for name in ("d-external-v2","d-delivery-v2"):
                self.assertEqual(self.doc(name),json.loads(
                    (Path(source)/"internal/analysis/testdata"/(name+".json")).read_bytes()))
        metadata = self.doc("external-v2")["metadata"]
        authority = self.doc("authority")
        identity = {k:metadata[k] for k in ("operationId","classificationGeneration","evidenceHash")}
        identity.update(contract="MeaningAuthorityV1")
        self.assertEqual(authority["query"],dict(identity,tenantId=metadata["tenant"]))
        for state in ("CURRENT","REVOKED","STALE"):
            self.assertEqual(authority[state],dict(identity,state=state))
        self.assertEqual(metadata.pop("evidenceHash"),digest(metadata))
        proof = self.doc("owner-proof-tenant")
        for key, result in (("query","verified"), ("completeQuery","complete")):
            self.assertEqual(digest(proof[key]), proof[result]["requestHash"])
        self.assertEqual(proof["verified"]["assessment"], self.doc("offers-v2")["assessmentResponse"])
        self.assertEqual(proof["query"]["evidenceHash"], self.doc("external-v2")["metadata"]["evidenceHash"])
        for role, files in (("ONBOARDING", ("external-v2","offers-v2","owner-proof-tenant")),
                            ("SEMANTIC", ("owner-proof-tenant",))):
            if source := os.getenv("OUF_"+role+"_SOURCE"):
                for name in files:
                    self.assertEqual(self.doc(name), json.loads(
                        (Path(source)/"src/test/resources/discovery"/(name+".json")).read_bytes()))

    def test_switch_and_mismatch(self):
        f = lab.first_features
        flag = "--csv-external-discovery-v2"
        for enabled in (True, False):
            with patch.dict(f.FEATURES, discoveryV2=(enabled,*f.FEATURES["discoveryV2"][1:])):
                for site in ({}, {"liveCatalog":"configured"}):
                    active = enabled and bool(site)
                    flags = f.gateway_options([flag,flag],live=f.live_catalog(site))
                    self.assertEqual(flags.count(flag), int(active))
                    env = f.discovery_environment(site,"onboarding","https://private.test:8443")
                    self.assertEqual(env, dict(OUF_ONB_ROW_MODEL_DISCOVERY_V2_ENABLED="true",
                        OUF_ONB_ROW_MODEL_DISCOVERY_PROOF_URL="https://private.test:8443/api/internal/v2/semantic/csv-discovery/proof")
                        if active else {})
                    self.assertEqual(f.discovery_environment(site,"semantic",""),
                        {"OUF_SEM_CSV_EXTERNAL_DISCOVERY_V2_ENABLED":"true"} if active else {})
                    self.assertEqual(f.mcp_switches(site).get("OUF_CSV_EXTERNAL_DISCOVERY_V2_ENABLED",False),active)
                    for role in ("onboarding","semantic","mcp"):
                        with self.assertRaisesRegex(ValueError,role):
                            f.check_discovery_environment(site,role,{} if active else
                                {f.DISCOVERY_ENV[role]:"true"},"https://private.test:8443")

    def test_old_modules(self):
        from tools.site_profile import catalogues
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaisesRegex(ValueError,"MCP"):
                catalogues.check_mcp(Path(work))
        for role in ("onboarding","semantic"):
            with self.assertRaisesRegex(ValueError,role):
                catalogues.check_jar(role,Mock(namelist=lambda:[]))
        with self.assertRaisesRegex(ValueError,"Gateway"):
            lab.access.check_private_verification({},True)

    def test_real_gateway(self):
        if not os.getenv("OUF_GATEWAY_SOURCE"):
            self.skipTest("Richiede il produttore Gateway")
        from test_gateway_release import publisher_zip
        f = lab.first_features
        with patch.dict(f.FEATURES, discoveryV2=(False,*f.FEATURES["discoveryV2"][1:])):
            legacy, _ = publisher_zip.__wrapped__(True)
            lab.artifacts.gateway_inventory(legacy,live=True)
        with self.assertRaisesRegex(ValueError,"Gateway"):
            lab.artifacts.gateway_inventory(legacy,live=True)
        for active in (True,False):
            bundle, _ = publisher_zip(active)
            if not active:
                lab.artifacts.gateway_inventory(bundle,live=False)
            else:
                from tools.site_profile import human, surfaces
                public = lab.access.published(bundle["resources"],source=True)
                self.assertTrue(set(human.PROPOSALS.values()).isdisjoint(public))
                for op,scope in human.PROPOSALS.items():
                    route, = [r["body"] for r in bundle["resources"] if r["id"]=="semantic-human-proposal-"+op]
                    self.assertEqual(route["uri"],"/api/semantic/v1/proposal-commands/"+op)
                    self.assertEqual(route["labels"]["ouf-exposure"],"internal")
                    self.assertIn("ouf-ths-client-id",route["labels"])
                    self.assertEqual(route["plugins"]["openid-connect"]["required_scopes"],[scope])
                page, = [r["body"] for r in bundle["resources"] if r["id"]==human.REVIEW]
                path = "/trusted-human/onboarding/api/"+self.doc("offers-v2")["view"]["challengeId"]+"/discovery"
                # A partially upgraded publisher must be rejected even with all service routes.
                expected = (("GET",""),("POST","-meaning"),("POST","-decision"))
                missing = [s for verb,s in expected if not surfaces.covers(page,verb,path+s)]
                if missing:
                    with self.assertRaisesRegex(ValueError,"Gateway senza percorsi THS") as err:
                        lab.artifacts.gateway_inventory(bundle,live=True)
                    for suffix in missing:
                        self.assertIn("/discovery"+suffix,str(err.exception))
                else:
                    lab.artifacts.gateway_inventory(bundle,live=True)
                with self.assertRaisesRegex(ValueError,"Gateway"):
                    surfaces.discovery_page(dict(page,methods=["GET"]))
                for rid in ("row-model-meaning-current","row-model-discovery-proof","semantic-human-proposal-adopt"):
                    bad = dict(bundle, resources=[r for r in bundle["resources"] if r["id"]!=rid])
                    with self.assertRaisesRegex(ValueError,"Gateway"):
                        lab.artifacts.gateway_inventory(bad,live=True)

    def test_no_external_route(self):
        import prova_catalogo as cat
        route = dict(dst=cat.IP, type="blackhole", metric=32000)
        link = dict(dst=cat.NET,dev=cat.UPLINK,metric=20)
        cat.check_routes([route, link], [{"dev":cat.UPLINK}])
        for rows, selected in (([link],cat.UPLINK),([route,link],"eth0"),
                               ([route,link,dict(link,dev="eth0")],cat.UPLINK)):
            with self.assertRaises(ValueError):
                cat.check_routes(rows, [{"dev":selected}])
        with self.assertRaises(ValueError):
            cat.guard(Path("/tmp"),"test",[])
        from tools.ontopia_egress import fence
        with patch.object(fence.dns,"resolve_type",return_value=dict(addresses=["192.0.2.9"],ttls=[60])):
            self.assertFalse(fence.lookup(lab.catalog_parameters(),"one.example")[0])

        from tools.ontopia_egress import live
        config = live.read(lab.REPO/"ops/live-catalog.example.json")["fence"]
        params = lab.catalog_parameters()
        config.update({k:params[k] for k in ("resolver","uplink","catalogs")})
        with patch.object(fence.dns,"resolve_type",return_value=dict(addresses=[cat.IP],ttls=[30])):
            addresses,hosts,status = fence.destinations(config)
        self.assertEqual(list(addresses),[cat.IP])
        self.assertEqual(hosts,cat.IP+" one.example\n")
        self.assertEqual(status,{"one":"ok"})

    def test_decision_requires_page(self):
        import prova_catalogo as cat
        doc = self.doc("offers-v2")
        col = doc["view"]["columns"][0]
        visible = dict(label=col["label"], definition=col["definition"], provider=col["providerName"],
                       request=True,dismiss=True)
        cat.decision(doc["view"],visible,doc["decision"],doc["requested"])
        for bad in ({},dict(visible,request=False),dict(visible,label="")):
            with self.assertRaises(ValueError):
                cat.decision(doc["view"],bad,doc["decision"],doc["requested"])
        for key in ("offerId","ordinal","expectedDiscoveryVersion","challengeId"):
            with self.assertRaises(ValueError):
                cat.decision(doc["view"],visible,dict(doc["decision"],**{key:None}),doc["requested"])

    def test_search_uses_only_simple_words_from_the_card(self):
        import prova_catalogo as cat
        import prova_percorso as csv
        scenarios = lab.load(lab.REPO/"tests/fixtures/catalog-lab.json")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root/"owner").write_text(json.dumps("lab"))
            sample = csv.discovery_sample(root,scenarios)
        import prova_sentinelle
        prova_sentinelle.observe_versions(Mock(sample=sample))  # The journey watches these same cells.
        header = sample.header
        self.assertEqual(len(header),len(sample.rows[0]))
        rows = [dict(title=h,options=[]) for h in header]
        rows[1]["options"] = [dict(propertyIri=csv.LABEL_PROPERTY)]
        rows[6]["options"] = [dict(label=csv.GENERIC+"nome"),dict(label="Numero")]
        lex = dict(entries=dict(a=["Address"],b=["Indirizzo"],c=["due","parole"]),
                   columns=[dict(ordinal=6,lexiconEntryIds=["a"]),
                            dict(ordinal=7,lexiconEntryIds=["c","a","b"])])
        card = dict(meaningReview=dict(columns=rows),personalWarnings={header[-2]:True},discoveryLexicon=lex)
        def select():
            return cat.search_columns(header,card,scenarios)
        self.assertEqual([(i["ordinal"],i["word"],i["empty"]) for i in select()],
                         [(6,"address",False),(7,"indirizzo",True)])
        rows[7]["options"] = [dict(label=csv.GENERIC+"CAP")]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(select()[1]["empty"])
            self.assertIn("NON PROVATO",out.getvalue())
        rows[7]["options"].append(dict(label="Proposta specifica"))
        with self.assertRaises(ValueError):
            select()
        rows[7]["options"] = []
        for term in (["Address"],["lunometro"],["cap"],["verde"],["a","b"]):
            lex["entries"]["b"] = term
            with self.assertRaisesRegex(ValueError,"due parole semplici distinte"):
                select()
        lex["entries"]["b"] = ["Indirizzo"]
        card["personalWarnings"][header[7]] = True
        with self.assertRaises(ValueError):
            select()
        self.assertEqual(cat.intent_words('CONTAINS(?searchLabel,"Indirizzo") CONTAINS(?normalizedText, "address")'),
                         {"indirizzo"})

    def test_external_search_keeps_the_chat_asking(self):
        import prova_catalogo as cat
        pilot, page, target = Mock(), Mock(), Mock()
        pilot.keep_chat.side_effect = [0,12]
        target.is_visible.side_effect = [False,False,True]
        detail = Mock(return_value="consegne QUEUED=1")
        cat.shown(pilot,page,target,3,detail)
        self.assertEqual(pilot.keep_chat.call_count,2)
        self.assertEqual([c.args[0] for c in page.wait_for_timeout.call_args_list],[5000,12000])
        detail.assert_not_called()
        target.is_visible.side_effect = None
        target.is_visible.return_value = False
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(TimeoutError):
            cat.shown(pilot,page,target,3,detail,seconds=0)
        self.assertEqual(out.getvalue().strip(),"Motivo Ricerca esterna ferma, colonna 3 consegne QUEUED=1")
        lab = Mock()
        lab.lab_query.side_effect = ["QUEUED=1","STATUS stato RETRY_WAIT"]
        self.assertEqual(cat.progress_of("root",lab,"ref","a"*64,3),"consegne QUEUED=1 ricerca STATUS stato RETRY_WAIT")
        with self.assertRaises(ValueError):
            cat.progress_of("root",lab,"ref","a'",3)

    def test_exclusion_advances_only_on_the_matching_saved_card(self):
        import prova_catalogo as cat
        from uuid import uuid4
        ref = str(uuid4())
        p = Mock(discovery=dict(ref=ref,version=8,revision=2,pin="pin"))
        history = []
        p.remember.side_effect = lambda: history.append(p.discovery.copy())
        choice = dict(action="EXCLUDE",open=False,checked=False)
        command = dict(configurationHash="pin",expectedVersion=8,commandKey=str(uuid4()),
                       complete=False,columns=[dict(choice,ordinal=9)])
        card = dict(challenge_id=ref,configuration_hash="pin",rowModel=dict(revision=2),
                    lockVersion=9,meaningReview=dict(columns=[dict(ordinal=9,choice=choice)]))
        saved = dict(state="SAVED",version=9)
        with self.assertRaises(ValueError):
            cat.begin_exclusion(p,dict(command,expectedVersion=9),9)
        cat.begin_exclusion(p,command,9)
        self.assertEqual(history[0]["saving"],command)
        for bad in (dict(card,lockVersion=10),dict(card,configuration_hash="other"),
                    dict(card,rowModel=dict(revision=3)),dict(card,challenge_id="other"),
                    dict(card,meaningReview=dict(columns=[]))):
            with self.assertRaises(ValueError):
                cat.saved_exclusion(p,bad,saved)
        for bad in (dict(saved,version=10),dict(saved,state="VERIFYING")):
            with self.assertRaises(ValueError):
                cat.saved_exclusion(p,card,bad)
        self.assertEqual(len(history),1)
        cat.saved_exclusion(p,card,saved)
        self.assertEqual(history[-1],dict(ref=ref,version=9,revision=2,pin="pin"))
        with self.assertRaises(ValueError):
            cat.resume_card(p,dict(card,lockVersion=10),Mock())
        # Lost HTTP response, or a concurrent writer with the very same choice.
        p.discovery = history[0].copy()
        with self.assertRaises(ValueError):
            cat.resume_card(p,card,Mock(return_value="[]"))
        query = Mock(return_value=json.dumps([saved]))
        cat.resume_card(p,card,query)
        self.assertIn(command["commandKey"],query.call_args.args[0])
        self.assertIn(ref,query.call_args.args[0])
        self.assertEqual(history[-1],history[1])
        p.discovery = history[0].copy()
        cat.resume_card(p,dict(card,lockVersion=8,meaningReview=dict(columns=[])),Mock(return_value="[]"))
        self.assertNotIn("saving",p.discovery)
        self.assertEqual(p.discovery["version"],8)

    def test_discovery_recovers_committed_commands_and_approval(self):
        import prova_catalogo as cat
        doc = self.doc("offers-v2")
        view, cmd = doc["view"],doc["decision"]
        col, = view["columns"]
        visible = dict(label=col["label"],definition=col["definition"],provider=col["providerName"],
                       request=True,dismiss=True)
        item = dict(ordinal=cmd["ordinal"],key="word",sent="1700000000000000001",
                    meaning=dict(commandKey="key",lexiconVersion="version"),
                    decision=cmd)
        cat.decision_page(view,visible,cmd)
        query = Mock(side_effect=[json.dumps([["key","word","version"]]),json.dumps([[cmd,doc["requested"]]])])
        cat.reconcile_search(item,cmd["challengeId"],query)
        self.assertEqual(item["confirmed"],item["sent"])
        self.assertTrue(item["decided"])
        with self.assertRaises(ValueError):
            cat.reconcile_search(item,cmd["challengeId"],Mock(return_value="[]"))
        expected = dict(originalChallenge=cmd["challengeId"],hash="digest",planId="plan",itemCount=1)
        self.assertTrue(cat.approval_pending(dict(expected,state="READY",canPublish=True,canDecide=True),expected))
        for state in ("PUBLISHING","REFRESHING","DONE"):
            plan = dict(expected,state=state,choice="APPROVED")
            self.assertFalse(cat.approval_pending(plan,expected))
            with self.assertRaises(ValueError):
                cat.approval_pending(dict(plan,hash="other"),expected)

    def test_incremental_wait_and_decision(self):
        import prova_catalogo as cat
        doc = self.doc("offers-v2")
        view = doc["view"]
        offer, = view["columns"]
        ordinal = offer["ordinal"]
        self.assertNotIn("offerId",doc["cancel"])
        self.assertEqual(doc["dismiss"]["offerId"],offer["offerId"])
        feed = cat.Search()
        with self.assertRaises(ValueError):
            feed.visible(view,ordinal)
        feed.read(dict(view,discoveryVersion=9,columns=[dict(ordinal=ordinal,state="RETRY_WAIT")]))
        with self.assertRaises(ValueError):
            feed.read(dict(view,columns=[dict(ordinal=ordinal,state="PAUSED_EXHAUSTED")]))
        feed.read(view)
        following = dict(view,discoveryVersion=13,columns=[dict(ordinal=2,state="QUEUED")])
        feed.read(following)
        self.assertEqual(feed.visible(following,ordinal)["columns"],[offer])
        # A late or repeated answer changes nothing, as on the page.
        self.assertFalse(feed.read(view) or feed.read(following))
        self.assertEqual(feed.visible(following,ordinal)["columns"],[offer])
        feed.read(dict(view,discoveryVersion=14,columns=[dict(ordinal=ordinal,state="DISMISSED")]))
        with self.assertRaises(ValueError):
            feed.read(dict(view,discoveryVersion=15))

    def test_page_and_race_required(self):
        def qualify(items):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                try:
                    lab.qualify(items)
                except ValueError:
                    if items:
                        raise
            return {line.split()[1] for line in output.getvalue().splitlines() if line.startswith("D245 ")}
        all_checks = qualify(set())
        qualify(all_checks)
        for key in ("alternativa_visibile","decisione_esterna","due_finestre","offerta_verificata","recinto_catalogo"):
            with self.assertRaises(ValueError):
                qualify(all_checks-{key})

    def test_term_projection(self):
        import prova_catalogo as cat
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            row = dict(term="p9",word="sfera",label="Sfera lunare",definition="Sintetica")
            cat.restore(root,[dict(row,confirmed=10**18)])
            self.assertEqual(lab.load(root/"catalog-terms.json"),[row])

    def test_synthetic_publisher(self):
        import prova_catalogo as cat
        entry, = lab.catalog_parameters()["catalogs"]
        uri = entry["namespaces"][0]+"p1"
        media, body = cat.answer(entry, "CONSTRUCT <"+uri+"> WHERE <"+uri+">",
            dict(term="p1",label="Lunare",definition="Sintetica"),"https://v.example/C")
        self.assertEqual(media,"text/turtle")
        self.assertIn(b"<http://purl.org/dc/terms/publisher>",body)
        self.assertIn(b"DatatypeProperty",body)

    def test_traffic(self):
        import prova_catalogo as cat
        from types import SimpleNamespace
        sample = SimpleNamespace(filename="f.csv",header=["privata"],rows=[["segreto"]])
        records = [dict(word="alfa",term="p2",confirmed=3)]
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            def run(extra):
                rows = [(4,'SELECT IF(CONTAINS(?searchLabel,"alfa"),1,0)'),
                        (5,"CONSTRUCT <https://v.example/p2>"),*extra]
                (root/"catalog-requests").write_text("".join(json.dumps(r)+"\n" for r in rows))
                cat.traffic(root,sample,records,1)
            run([])
            for row in ((2,'SELECT "alfa"'),(4,'SELECT "alfa" "privata"'),
                        (4,'SELECT "alfa" "segreto"'),(5,'SELECT "ignota"'),
                        (5,'SELECT IF(CONTAINS(?searchLabel,"alfa"),1,0) + IF(CONTAINS(?searchLabel,"extra"),1,0)')):
                with self.assertRaises(ValueError):
                    run([row])


class FirstReference(unittest.TestCase):
    fixtures = lab.REPO / "tests/fixtures/reference-discovery"

    def doc(self, name):
        return json.loads((self.fixtures / (name+".json")).read_bytes())

    def test_contract(self):
        import hashlib
        hashes = self.doc("hashes")
        self.assertEqual(set(hashes), {f.stem for f in self.fixtures.glob("*.json")} - {"hashes"})
        for name, digest in hashes.items():
            raw = json.dumps(self.doc(name), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            self.assertEqual("sha256:"+hashlib.sha256(raw).hexdigest(), digest, name)
        self.assertEqual(self.doc("decision")["previewHash"], self.doc("ReferenceLocalPreviewResultV1")["previewHash"])
        self.assertEqual(self.doc("install")["binding"], self.doc("ReferenceBindingV1"))

    @unittest.skipUnless(ONBOARDING.is_dir() or os.getenv("OUF_ONBOARDING_SOURCE"),"Richiede le fixture della distinta")
    def test_onboarding_contract(self):
        src = ONBOARDING/"src/test/resources/contracts/reference-discovery"
        import hashlib
        self.assertEqual(self.doc("hashes"),json.loads((src/"hashes.json").read_bytes()))
        for name,expected in self.doc("hashes").items():
            doc = json.loads((src/(name+".json")).read_bytes())
            raw = json.dumps(doc,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
            self.assertEqual("sha256:"+hashlib.sha256(raw).hexdigest(),expected,name)

    def setUp(self):
        import prova_percorso
        self.clock = patch.object(prova_percorso.time,"time",return_value=1798643040)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.page = self.doc("ReferenceQuestionsV1")
        self.item = self.page["items"][0]
        self.option = self.item["options"][0]
        self.option["requiresPublication"] = True
        self.pr = self.page["practiceRef"]
        self.path = "/trusted-human/onboarding/api/"+self.pr+"/references"
        self.view = {"csrfHeader":"header", "csrfToken":"token"}
        self.pilot = Mock(practice=("source",self.pr), rule_command=None, rule_receipt=None, predecessor=None)
        self.pilot.get.return_value = self.page
        self.pilot.command_id.side_effect = lambda tag: self.doc("ReferencePrepareV1" if "prepare" in tag else "decision")["commandKey"]
        self.ready = self.doc("ReferencePreparationV1")
        self.preview = self.doc("ReferenceLocalPreviewResultV1")
        self.preview["publication"] = self.doc("publication")
        self.receipt = dict(ruleId=self.item["ruleId"], decisionRef=self.ready["reviewBatchId"], version=1, state="APPROVED")
        self.pilot.post.side_effect = [self.ready,self.preview,self.receipt]
        self.local = self.doc("ReferenceLocalPreviewV1")
        self.settings = {key:self.local[key] for key in ("profileId","separator","placeholders","visibility","precisionConfirmed")}
        self.examples = self.preview["examples"]

    def exercise(self, **kw):
        return lab.first_question(self.pilot,self.view,self.item["ordinal"],self.examples,self.settings,**kw)

    def test_both_orders_without_seed_and_reuse(self):
        empty = dict(self.page,items=[])
        for order in ("source","target"):
            with self.subTest(order=order):
                self.pilot.rule_command = self.pilot.rule_receipt = None
                self.pilot.post.reset_mock()
                self.pilot.post.side_effect = [self.ready,self.preview,self.receipt]
                target = Mock(practice=("target",self.ready["reviewBatchId"]))
                target.get.return_value = dict(empty,practiceRef=target.practice[1])
                self.pilot.get.side_effect = ([empty] if order == "source" else []) + [
                    dict(self.page,state="WAITING",items=[]),self.page,
                    dict(self.page,items=[dict(self.item,state="DELIVERED")])]
                for role in lab.reference_order(order):
                    if role == "target":
                        lab.no_questions(target)
                    elif order == "source":
                        lab.no_questions(self.pilot)
                target.get.assert_called_once_with(lab.reference_path(target))
                target.post.assert_not_called()
                self.pilot.post.assert_not_called()
                self.assertEqual(self.exercise(),self.receipt)
                for actual,suffix,expected in zip(self.pilot.post.call_args_list,("prepare","preview","decide"),
                                                 ("ReferencePrepareV1","ReferenceLocalPreviewV1","decision"),strict=True):
                    self.assertEqual(actual.args,(self.path+"/"+suffix,self.view,self.doc(expected)))
                self.pilot.post.reset_mock()
                lab.delivered(self.pilot,self.receipt)
                self.pilot.post.assert_not_called()

    def test_alternative_columns_are_ordered_and_independent(self):
        self.item.update(ordinals=[3,8])
        self.item["options"].insert(0,dict(self.option,optionId=self.pr,ordinals=[3,8]))
        self.assertEqual(self.exercise(),self.receipt)
        self.assertEqual(self.pilot.post.call_args_list[0].args[2]["optionId"],self.option["optionId"])
        self.assertEqual(lab.reference_ordinals([511,0,9]),[511,0,9])
        self.assertEqual(lab.reference_ordinals(list(range(16))),list(range(16)))

    def test_invalid_columns_and_human_only_never_auto_prepare(self):
        for bad in (None,[],[3,3],[True],[3.0],[-1],[512],list(range(17))):
            self.option["ordinals"] = bad
            with self.assertRaises(ValueError):
                self.exercise()
        self.option.pop("ordinals")
        with self.assertRaises(ValueError):
            self.exercise()
        self.option.update(ordinals=[3],label="Questa colonna rimanda a un altro elenco · Dato")
        with self.assertRaises(ValueError):
            self.exercise()
        self.pilot.post.assert_not_called()

    def test_missing_producer_ambiguous_stale_or_already_active(self):
        for page in [dict(self.page,items=[]),dict(self.page,nextCursor="more"),
                     dict(self.page,state="NEEDS_REVIEW"),dict(self.page,practiceRef=self.item["ruleId"]),
                     dict(self.page,items=[dict(self.item,options=[self.option,self.option])]),
                     dict(self.page,items=[dict(self.item,options=[dict(self.option,requiresPublication=False)])])]:
            self.pilot.get.return_value = page
            with self.assertRaises(ValueError):
                self.exercise()
            self.pilot.post.assert_not_called()

    def test_no_confirmation_of_wrong_preview_or_publication(self):
        for change in (dict(examples=[]),dict(publication=None),dict(revision=2),dict(optionId=self.pr),
                       dict(publication=dict(self.preview["publication"],reviewHash="0"*64))):
            self.pilot.post.reset_mock()
            self.pilot.post.side_effect = [self.ready,dict(self.preview,**change)]
            with self.assertRaises(ValueError):
                self.exercise()
            self.assertEqual(self.pilot.post.call_count,2)

    def test_samples_cannot_leave_local_preview(self):
        from prova_percorso import Sample
        self.pilot.sample = Sample(single=True)
        secret = self.pilot.sample.rows[1][4]
        self.option["label"] = secret
        with self.assertRaises(ValueError) as error:
            self.exercise()
        self.assertNotIn(secret,str(error.exception))
        self.pilot.post.assert_not_called()

    def test_choose_only_explicit_direction_and_refuse_changed_examples(self):
        self.item["options"].insert(0,dict(self.option,direction="INBOUND",optionId=self.pr))
        self.pilot.post.side_effect = [self.ready,dict(self.preview,examples=[dict(self.examples[0],values=[])])]
        with self.assertRaises(ValueError):
            self.exercise()
        self.assertEqual(self.pilot.post.call_args_list[0].args[2]["optionId"],self.option["optionId"])
        self.assertEqual(self.pilot.post.call_count,2)

    def test_wait_hours_and_revocation(self):
        self.pilot.get.side_effect = [dict(self.page,state="WAITING",items=[]),self.page]
        self.pilot.pause.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.exercise()
        self.pilot.post.assert_not_called()
        self.clock.stop()
        with patch("time.time",return_value=1798643040+3*3600):
            with self.assertRaises(ValueError):
                self.exercise()
        self.assertEqual(self.pilot.post.call_count,1)
        self.pilot.post.reset_mock()
        self.pilot.get.side_effect = ValueError("REFERENCE_AUTHORITY")
        with self.assertRaisesRegex(ValueError,"REFERENCE_AUTHORITY"):
            self.exercise()
        self.pilot.post.assert_not_called()

    def test_recover_after_lost_reply_without_new_preparation(self):
        self.pilot.post.side_effect = [self.ready,self.preview,TimeoutError()]
        with self.assertRaises(TimeoutError):
            self.exercise()
        self.pilot.post.reset_mock()
        self.pilot.get.return_value = dict(self.page,items=[dict(self.item,state="DELIVERED")])
        lab.delivered(self.pilot,self.doc("decision"))
        self.pilot.post.assert_not_called()
        self.option["label"] = "Riprendi la decisione"
        self.pilot.post.side_effect = [self.receipt]
        self.assertEqual(self.exercise(label=lab.RELATION_LABEL),self.receipt)
        self.pilot.post.assert_called_once_with(self.path+"/decide",self.view,self.doc("decision"))


class ReferenceInstallation(unittest.TestCase):
    @unittest.skipUnless(os.getenv("OUF_MCP_SOURCE"), "OUF_MCP_SOURCE")
    def test_pilot_arguments(self):
        import prova_percorso as csv
        import prova_sentinelle as sentinels
        source = csv.Sample(single=True).references()
        target = lab.reference_target(source,"b"*32)
        faults = csv.Sample(terms=True,faults=True)
        samples = [source,target,source.successor(),target.successor(),csv.Sample(),
                   csv.Sample(terms=True),faults,faults.corrected(),*csv.sheets("xls"),*csv.sheets("xlsx"),
                   *(sentinels.Sample(fmt,restricted=private,single=True)
                     for fmt,private in (("csv",False),("xlsx",False),("csv",True)))]
        calls = []
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # The runner is not root, and only root may give a file away.
            with patch.object(lab.os,"fchown",create=True):
                lab.save(root/"owner","offline")
            samples.append(csv.discovery_sample(root,lab.load(lab.REPO/"tests/fixtures/catalog-lab.json")))
            for sample in samples:
                identity = getattr(sample,"identity",None)
                base = dict(analysisId="a"*64,expectedRevision=1,commandKey=str(csv.uuid4()))
                review = dict(base,batchId=str(csv.uuid4()))
                def answer(reason, **args):
                    offer = dict(reasonCode=reason,tool=csv.DECIDE,arguments=args)
                    call = csv.choose(offer,None,identity=identity)
                    calls.append(call)
                    return call["arguments"]
                plan = answer("CSV_PLAN_REQUIRED",**base,rowAction="PROPOSE")["csvPlan"]
                calls.append(csv.choose(dict(reasonCode="CSV_PLAN_REQUIRED",tool=csv.DECIDE,
                                              arguments=dict(base,rowAction="PROPOSE")),plan,identity=identity))
                if identity:
                    alternatives = [dict(tool=csv.DECIDE,arguments=dict(review,decisions=changes))
                                    for changes in ([dict(ordinal=i,action="REFORMULATE") for i in (0,1)],
                                                    [dict(ordinal=0,action="REFORMULATE",intent="identificativo")])]
                    for reason in ("CSV_KEY_PROPERTY_REQUIRED","CSV_KEY_EXCLUDED"):
                        calls.append(csv.choose(dict(reasonCode=reason,alternatives=alternatives),
                                                plan,identity=identity))
                        self.assertEqual(calls[-1]["arguments"]["decisions"],
                                         [dict(ordinal=0,action="REFORMULATE",intent="indirizzo completo")])
                for choice in (dict(action="SELECT",classRef=csv.ADDRESS),dict(action="ABSTAIN")):
                    answer("TABLE_ROW_CLASS_REQUIRED",**review,rowClassChoice=choice)
                answer("CSV_OTHER_WORDS",**review,decisions=[
                    dict(ordinal=i,action="REFORMULATE",intent=f) for i,f in enumerate(sample.header)])
                answer("CSV_OTHER_WORDS",**base,rowAction="PROPOSE")
                answer("CSV_REVIEW_COLUMNS",**base,rowAction="CONTINUE_REVIEW")
                manual = dict(tool=csv.DECIDE,reasonCode="KEY_UNIQUENESS_OR_MINIMALITY",
                              userMessage="Solo se la persona conferma, aggiungi il csvPlan precedente invariato.",
                              arguments=dict(base,rowAction="PROPOSE"))
                calls.append(csv.choose(manual,plan,identity=identity))
                self.assertEqual(calls[-1]["arguments"],dict(manual["arguments"],csvPlan=plan))
                with self.assertRaises(ValueError):
                    csv.choose(manual,None,identity=identity)
                question = dict(reasonCode="CSV_PLAN_REQUIRED",alternatives=[
                    dict(tool=csv.DECIDE,userMessage=text,arguments=dict(base,rowAction="PROPOSE",commandKey=str(csv.uuid4())))
                    for text in (csv.CONFIRM_KEY,"Se la persona sceglie «data_inizio», aggiungi il csvPlan precedente con questa sola colonna come chiave.",
                                 "Se la persona dice che nessuna colonna è un codice della fonte, aggiungi il csvPlan precedente con rowNumbers true al posto di key, anche nei gruppi.")])
                calls.append(csv.choose(question,plan,identity=identity))
                self.assertEqual(calls[-1]["arguments"],dict(question["alternatives"][0]["arguments"],csvPlan=plan))
                ref = dict(grain="Piano conservato. Invia questo riferimento senza modificarlo.",
                           key=["csvPlan"],reason="Riprendi la proposta con le colonne aggiornate.")
                for offered in (plan,ref,dict(ref,reason="sha256:"+"b"*64)):
                    step = dict(tool=csv.DECIDE,userMessage=csv.SAME_KEY,
                                arguments=dict(base,rowAction="PROPOSE",csvPlan=offered))
                    calls.append(csv.choose(dict(step,reasonCode="KEY_UNIQUENESS_OR_MINIMALITY"),plan,identity=identity))
                    calls.append(csv.choose(dict(step,reasonCode="CSV_PLAN_REQUIRED"),plan,identity=identity))
                    self.assertEqual(calls[-1]["arguments"],step["arguments"])
                if not identity:
                    answer("CSV_PLAN_REQUIRED",**base,rowAction="PROPOSE_LOCAL",csvPlan=plan)
                    answer("CSV_PLAN_REQUIRED",**base,rowAction="PROPOSE_LOCAL")
            uid = str(csv.uuid4())
            calls.append(dict(tool=csv.UPLOAD,arguments={}))
            opening = dict(mode="BATCH_V1",assetId=uid,commandKey=uid,tableDiscoveryVersion=1,
                           unitProfileRef=dict(unitRef="table:0",profileId=uid,profileVersion=1,schemaHash="sha256:"+"a"*64))
            calls.append(dict(tool="source.analysis.plan",arguments=opening))
            options = [dict(tool="source.analysis.plan",arguments=dict(opening,csvChoice=str(i)*64),userMessage=label)
                       for i,label in enumerate(("Crea un elenco distinto","Aggiorna elenco sintetico"))]
            for replace in (True,False):
                calls.append(csv.choose(dict(reasonCode="DESTINATION_REQUIRED",alternatives=options),None,replace=replace))
            for view in ("ROW_MODEL","TABLE_DRAFT"):
                calls.append(dict(tool=csv.READ,arguments=dict(analysisId="a"*64,view=view)))
            from tools.site_profile.csv_config import term_settings
            site = {"access":{"csvTerms":term_settings("api.ouf-lab-prova.test",{})}}
            tools = {"semantic.propose","semantic.review.prepare","semantic.approval.request"}
            for proposal in lab.ordinary_relations(site):
                pilot = Mock(tools=tools,ordinary_reviews={})
                pilot.command_id.side_effect = lambda _:str(csv.uuid4())
                pilot.rpc.side_effect = [dict(structuredContent=dict(state=state,revisionId=uid,rowVersion=0,
                        currentValidationRunId=uid,currentChallenge=dict(challengeId=uid)))
                        for state in ("DRAFT","VALIDATED","UNDER_REVIEW")]
                pilot.get.side_effect = StopIteration
                with self.assertRaises(StopIteration):
                    lab.publish_relation(pilot,proposal)
                self.assertEqual({c.kwargs["name"] for c in pilot.rpc.call_args_list},tools)
                calls.extend(dict(tool=c.kwargs["name"],arguments=c.kwargs["arguments"]) for c in pilot.rpc.call_args_list)
            for args,_ in lab.searches([uid,csv.ADDRESS,str(csv.uuid4()),csv.ADDRESS,proposal["semanticId"]]):
                calls.append(dict(tool=lab.RELATED,arguments=args))
                calls.append(dict(tool=lab.RELATED,arguments=dict(args,limit=csv.REFERENCE_LIMIT,continuation="opaque")))
            source_dir = Path(os.environ["OUF_MCP_SOURCE"]).resolve()
            overlay = root/"overlay.json"
            name = "pilot_schema_test.go"
            with patch.object(lab.os,"fchown",create=True):
                lab.save(overlay,dict(Replace={str(source_dir/"internal/kernel"/name):str(Path(__file__).with_name(name).resolve())}))
                lab.save(root/"calls.json",calls)
            subprocess.run(["go","test","-mod=readonly","-overlay",str(overlay),"./internal/kernel",
                            "-count=1","-v","-run","^TestRehearsalArguments$"], cwd=source_dir,check=True,
                           env=dict(os.environ,OUF_PILOT_CALLS=str(root/"calls.json")),timeout=600)

    def test_both_replacements_and_restart_between_publications(self):
        import prova_percorso as csv
        for first in ("source","target"):
            source = Mock(observed=[],pair=["a","A","b","B","iri"])
            source.mark.side_effect = source.observed.append
            target = source.target
            a2,b2 = Mock(),Mock()
            plan = dict(rule=dict(relazione="iri"))
            def replace(root,site,old,*args,target=False):
                self.assertIs(old,source.target if target else source)
                return b2 if target else a2
            def groups(a,b,*args):
                return ["a","A","b2" if b is b2.sample else "b","B","iri"],[],[]
            with patch.dict(os.environ,OUF_REFERENCE_ORDER=first), \
                    patch.object(csv,"replace_list",side_effect=replace) as install, \
                    patch.object(lab,"delivered"),patch.object(lab,"active_index",return_value=(plan,[])) as read, \
                    patch.object(lab,"index_groups",side_effect=groups),patch.object(lab,"related_pair") as graph:
                self.assertIs(lab.recompose(None,None,source,None),a2)
                self.assertEqual([c.kwargs["target"] for c in install.call_args_list],
                                 [first=="target",first=="source"])
                self.assertEqual([c.args[1:3] for c in read.call_args_list],
                                 [(a2,target) if first=="source" else (source,b2),(a2,b2)])
                self.assertEqual([c.args[2] for c in graph.call_args_list],[False,True])
                self.assertEqual(set(source.observed),{"seconda_sorgente","seconda_destinazione","rottura","ricomposizione"})
                source.observed.remove("ricomposizione")
                read.reset_mock()
                lab.recompose(None,None,source,None)
                read.assert_called_once_with(None,a2,b2,source.rule_receipt)

    def test_actual_doubt_flow_and_scope_switch(self):
        import prova_percorso as csv
        from uuid import uuid4
        def identifier():
            return str(uuid4())
        source, left, right, rule = [identifier() for _ in range(4)]
        pairs = [[source,"A",x,"B","iri"] for x in (left,right)]
        pilot = Mock(sample=csv.Sample(single=True).references(),rule_receipt=dict(ruleId=rule,version=3))
        pilot.retry.side_effect = lambda operation: operation()
        pilot.rpc.return_value = dict(structuredContent=dict(hits=[]))
        group = dict(ruleId=rule,ruleVersion=3,original=[pilot.sample.rows[3][1]],ordinal=1,
                     reason="MULTIPLE",complete=True,rows=1,version=4,groupId=identifier(),groupHash=csv.digest(b"g"),
                     candidates=[dict(optionId=identifier(),label=x) for x in (left,right)])
        page = dict(contract="ReferenceDoubtsV1",listId=identifier(),page=1,groups=1,nextPage=None,items=[group])
        users = Mock()
        users.people.public = "https://lab.invalid"
        def post(url,method,*,headers,json,expected):
            self.assertEqual(json["choice"],"SELECT")
            self.assertEqual(json["optionId"],group["candidates"][0]["optionId"])
            reply = Mock(status_code=expected[0])
            reply.json.return_value = (dict(code="REFERENCE_AUTHORITY") if expected==(403,) else
                dict(commandKey=json["commandKey"],groupId=group["groupId"],version=5,decisionRef=identifier(),
                     state="DECIDED",affected=1))
            return reply
        users.people.send.side_effect = post
        response = Mock(headers={"X-CSRF-Header":"X-CSRF","X-CSRF-Token":"test"})
        response.json.return_value = page
        empty = Mock(status_code=200)
        empty.json.return_value = dict(page,groups=0,items=[])
        grant = Mock(return_value=contextlib.nullcontext())
        with patch.object(lab,"doubts_page",side_effect=[empty,response,empty,response,empty,empty,empty]), \
                patch.object(lab,"related_pair") as graph, contextlib.redirect_stdout(io.StringIO()) as out:
            lab.exercise_doubt(users,pilot,pairs,grant=None)
            self.assertEqual([c.args[0] for c in pilot.mark.call_args_list],
                             ["ambiguita","diniego_dubbio","dubbio_sospeso"])
            self.assertIn("IN_ATTESA_PERMESSO_GRUPPO_1336",out.getvalue())
            self.assertEqual(users.people.send.call_count,1)
            lab.exercise_doubt(users,pilot,pairs,grant=grant)
            grant.assert_called_once_with(users,group)
            graph.assert_called_with(pilot,pairs[0],True)
            pilot.mark.assert_called_with("dubbio")
            calls = users.people.send.call_args_list
            self.assertEqual([c.kwargs["expected"] for c in calls],[(403,),(403,),(200,)])
            self.assertNotEqual(calls[1].kwargs["json"]["commandKey"],calls[2].kwargs["json"]["commandKey"])
            with self.assertRaises(ValueError):
                lab.exercise_doubt(users,pilot,pairs,grant=None)

    def test_only_the_grant_may_be_pending(self):
        checks = set(("nuovo aggiorna rinomina differenze pubblicazione ripubblicazione indirizzo continuita "
                      "inesistente escluso ritirato locale porta_spenta riavvio_porta esterna attesa ripresa_catalogo "
                      "riapertura memoria memoria_porta ritiro sentinelle revoche catalogo_relazioni senza_regole "
                      "proposta anteprima_regola conferma_regola consegna riuso_regola attiva seconda_sorgente "
                      "seconda_destinazione ambiguita diniego_dubbio attesa_chiavi saturazione ripresa_graduale "
                      "andata ritorno rottura ricomposizione matrice pagine").split())
        if lab.first_features.discovery_v2(True):
            checks |= set(("alternativa_visibile decisione_esterna due_finestre adozione offerta_verificata pagina_attiva "
                           "generica senza_proprieta lessico recinto_catalogo personale riservata specifica").split())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            lab.qualify(checks|{"dubbio_sospeso"})
            self.assertIn(lab.DOUBT_PENDING,out.getvalue())
            self.assertNotIn("D245 dubbio THS OK",out.getvalue())
            lab.qualify(checks|{"dubbio"})
            if "senza_proprieta" in checks:
                lab.qualify(checks-{"senza_proprieta"}|{"due_generiche","dubbio"})
                with self.assertRaisesRegex(ValueError,"incompleta"):
                    lab.qualify(checks-{"senza_proprieta"}|{"dubbio"})
            with self.assertRaisesRegex(ValueError,"incompleta"):
                lab.qualify(checks-{"porta_spenta","riavvio_porta"}|{"dubbio"})
            for name in ("ambiguita","diniego_dubbio","pagine","attiva","seconda_sorgente","seconda_destinazione"):
                with self.assertRaises(ValueError):
                    lab.qualify(checks- {name} | {"dubbio_sospeso"})
            with self.assertRaises(ValueError):
                lab.qualify(checks)

    def test_application_inputs_and_plan_index(self):
        import prova_percorso as csv
        from uuid import uuid4
        a = csv.Sample(single=True).references()
        b = lab.reference_target(a,"b"*32)
        self.assertEqual(len(set(row[0] for row in b.accepted)),len(b.accepted))
        self.assertEqual(len(a.rows[2][1].split(csv.SEPARATOR)),csv.REFERENCE_LIMIT+1)
        self.assertEqual(sum(r[0].strip()==a.rows[3][1] for r in b.accepted),2)
        self.assertEqual(b.successor().identity,b.identity)
        self.assertEqual(b.successor().rows[1][0],a.successor().rows[1][1])
        self.assertNotEqual(b.successor().digest,b.digest)
        posts = []
        for offered, sample in ((False,a),(True,b)):
            for row in sample.accepted:
                obj = str(uuid4())
                for key in row[sample.header.index(csv.LABEL)].split(csv.SEPARATOR):
                    posts.append([offered,obj,csv.ADDRESS,csv.digest(json.dumps([key.strip()]).encode())])
        pair, pages, doubt = lab.index_groups(a,b,posts,"urn:test")
        self.assertEqual(len(pages),21)
        self.assertEqual(len(doubt),2)
        self.assertEqual(len(pair),5)
        for bad in (posts[:-2],posts+posts[:1],posts[1:]):
            with self.assertRaises(ValueError):
                lab.index_groups(a,b,bad,"urn:test")

    def test_cursor_walk_exact_destinations(self):
        from uuid import uuid4
        ids = [str(uuid4()) for _ in range(22)]
        rows = [dict(urbanObjectId=x,relationshipId=str(uuid4()),canonicalType="B") for x in ids[1:]]
        pairs = [[ids[0],"A",x,"B","urn:test"] for x in ids[1:]]
        start = dict(anchorObjectId=ids[0],anchorTypeCode="A",relationIri="urn:test",direction="OUTBOUND",
                     targetTypeCodes=["B"],limit=20,continuation="next")
        def reply(items, more=False):
            step = dict(action="CALL_TOOL",tool=lab.RELATED,arguments=start)
            return dict(structuredContent=dict(hits=items,truncated=more,partial=more,
                                                **(dict(nextCursor="next",next=step) if more else {})))
        pilot = Mock()
        pilot.rpc.side_effect = [reply(rows[:20],True),reply(rows[20:])]
        lab.paged_links(pilot,pairs)
        first,second = [c.kwargs["arguments"] for c in pilot.rpc.call_args_list]
        self.assertEqual(second,dict(first,continuation="next"))
        self.assertEqual(first["limit"],20)
        busy = dict(isError=True,structuredContent=dict(retryable=True,retryAfterSeconds=17,
                    next=dict(action="POLL",pollAfterSeconds=8,tool=lab.RELATED,arguments=second)))
        pilot.rpc.side_effect = [reply(rows[:20],True),busy,reply(rows[20:])]
        lab.paged_links(pilot,pairs)
        pilot.pause.assert_any_call(17)
        self.assertEqual(*pilot.rpc.call_args_list[-2:])
        busy["structuredContent"]["retryable"] = False
        pilot.rpc.side_effect = [reply(rows[:20],True),busy]
        with self.assertRaises(ValueError):
            lab.paged_links(pilot,pairs)
        for bad in [reply([]),reply(rows[:1]),reply([dict(rows[-1],relationshipId=rows[0]["relationshipId"])]),
                    reply([],True),dict(structuredContent=dict(hits=rows[20:],partial=True,truncated=False))]:
            pilot.rpc.side_effect = [reply(rows[:20],True),bad]
            with self.assertRaises(ValueError):
                lab.paged_links(pilot,pairs)

    def test_activation_precedes_exact_index_read(self):
        import prova_percorso as csv
        from uuid import uuid4
        rule,decision = str(uuid4()), str(uuid4())
        receipt = dict(ruleId=rule,version=7,decisionRef=decision)
        a,b = ("csv-"+str(uuid4()) for _ in range(2))
        source = Mock(practice=(a,),receipt=(a,None,None,2,csv.digest(b"a"),1),tenant="lab")
        target = Mock(practice=(b,),receipt=(b,None,None,1,csv.digest(b"b"),1))
        key = csv.digest(b"key")
        plan = dict(id=rule,version=7,keyId=key,rule=dict(attiva=True,decisionRef=decision,relazione="urn:test"),
                    binding=dict(sourceId=a,spec=dict(direction="OUTBOUND",visibility="RESTRICTED",target=dict(sourceId=b))))
        active = dict(status="ACTIVE",version=7,decision=decision,active=plan)
        pending = dict(active,status="PREPARING",active=dict(plan,version=6))
        with patch.object(lab,"lab_query",side_effect=[key,json.dumps(dict(active,version=6)),
                          json.dumps(pending),json.dumps(active),"",json.dumps(active),json.dumps([plan,[]])]) as query:
            self.assertEqual(lab.active_index(None,source,target,receipt),(plan,[]))
            self.assertEqual([call.args for call in source.pause.call_args_list],[(5,)]*3)
            self.assertIn("version=7",query.call_args_list[0].args[2])
            sql = query.call_args.args[2]
            self.assertIn(csv.digest(json.dumps(plan,sort_keys=True,separators=(",",":")).encode()),sql)
            # visibleHash is the readers' hash, never the key of the rows.
            for x in ["c.seq=2","c.seq=1","c.visible_hash=l.visible_hash","l.plan="]:
                self.assertIn(x,sql)
            for shown in (source.receipt[4],target.receipt[4]):
                self.assertNotIn(shown,sql)
        follow = dict(plan["binding"]["spec"],visibility="FOLLOW_COLUMNS")
        for bad in [dict(active,active=dict(plan,binding=dict(plan["binding"],spec=follow))),
                    dict(active,version=8),dict(active,status="NEEDS_REVIEW"),dict(active,decision=rule),
                    dict(active,active=dict(plan,version=6))]:
            with patch.object(lab,"lab_query",side_effect=[key,json.dumps(bad)]), self.assertRaises(ValueError):
                lab.active_index(None,source,target,receipt)

    def test_order_and_material_key(self):
        import prova_percorso as csv
        sample = csv.Sample(single=True).references()
        for order in ("source","target"):
            first,second = lab.reference_order(order)
            self.assertEqual((first,second),(order,"target" if order=="source" else "source"))
        target = lab.reference_target(sample,"a"*32)
        self.assertEqual(target.header[0],csv.LABEL)
        self.assertEqual({r[0] for r in target.accepted} & {r[1] for r in sample.accepted},
                         {sample.accepted[1][1],sample.accepted[3][1]})
        self.assertEqual(target.identity["key"],[csv.LABEL])
        self.assertNotIn("fields",target.identity)
        self.assertNotEqual(target.digest,sample.digest)
        self.assertEqual(sample.successor().accepted[0][1],sample.accepted[0][1])
        self.assertNotEqual(sample.successor().accepted[1][1],target.accepted[1][0])

    def test_companion_sentinels(self):
        from prova_percorso import Sample, PRIVATE
        from prova_sentinelle import observe_versions
        source = Sample(single=True).references()
        target = lab.reference_target(source,"b"*32)
        pilot = Mock(sample=target,base="https://lab.invalid")
        finder = observe_versions(pilot)
        self.assertTrue(finder.find(target.rows[1][target.header.index(PRIVATE)]))
        for value in (target.rows[1][0],target.rows[1][target.header.index(PRIVATE)]):
            response = Mock(status_code=200,headers={},content=value.encode())
            with self.assertRaises(ValueError):
                pilot.ths.observe(pilot.base+"/trusted-human/onboarding/api/ref/references",response)

    def test_access_revoked_while_waiting(self):
        users = Mock(plan={"roles":{"riferimenti":"reviewer"}},users={"reviewer":"person"})
        users.people.public = "https://lab.invalid"
        users.people.send.side_effect = [Mock(),Mock(status_code=200),Mock(),Mock(status_code=403)]
        with lab.revoke_during_pause(users) as revoke:
            users.people.revoke_role.assert_not_called()
            revoke()
        users.people.revoke_role.assert_called_once_with("person","reviewer")
        def page(groups):
            return Mock(status_code=200,**{"json.return_value":dict(contract="ReferenceDoubtsV1",groups=len(groups),
                                                                     items=groups,nextPage=None)})
        # UDP hides the groups with an empty page. A visible group means the role still counts.
        users.people.send.side_effect = [Mock(),page([]),Mock(),page([])]
        with lab.revoke_during_pause(users) as revoke:
            revoke()
        users.people.send.side_effect = [Mock(),page([]),Mock(),page([{"groupId":"g"}])]
        with self.assertRaises(ValueError):
            with lab.revoke_during_pause(users) as revoke:
                revoke()

    def test_bilateral_loss_recomposition_and_visibility(self):
        from uuid import uuid4
        a,b,edge = (str(uuid4()) for _ in range(3))
        pair = [a,"A",b,"B","urn:test:relation"]
        pilot = Mock()
        def result(target):
            hits = [] if target is None else [dict(relationshipId=edge,urbanObjectId=target)]
            return dict(structuredContent=dict(hits=hits,truncated=False,partial=False))
        pilot.rpc.side_effect = [result(b),result(a),result(None),result(None),result(b),result(a)]
        for expected in (True,False,True):
            lab.related_pair(pilot,pair,expected)
        self.assertEqual([c.kwargs["arguments"]["direction"] for c in pilot.rpc.call_args_list],
                         ["OUTBOUND","INBOUND"]*3)
        pilot.rpc.side_effect = [result(b),result(None)]
        with self.assertRaises(ValueError):
            lab.related_pair(pilot,pair,True)
        users = Mock(users={str(i):str(i) for i in range(9)},plan={"roles":{"titolare":"4"}})
        users.connector_token.side_effect = lambda role: role
        def replies(token, method, **params):
            if token == "4":
                return 200,result(b if params["arguments"]["direction"] == "OUTBOUND" else a)
            return denied
        users.rpc.side_effect = replies
        denied = (403,{})
        lab.reference_matrix(users,pair,edge)
        self.assertEqual(users.rpc.call_count,18)
        with self.assertRaises(ValueError):
            lab.reference_matrix(users,pair,str(uuid4()))
        for denied in ((200,dict(isError=True,structuredContent=dict(code="INVALID_TOOL_ARGUMENTS"))),
                       (200,result(b)), (200,dict(isError=True,structuredContent=dict(Status=409,Code="OWNER_REQUEST_FAILED")))):
            with self.assertRaises(ValueError):
                lab.reference_matrix(users,pair,edge)
        # A caller admitted by MCP can still have an invisible UDP anchor.
        denied = (200,dict(isError=True,structuredContent=dict(Status=404,Code="OWNER_REQUEST_FAILED")))
        lab.reference_matrix(users,pair,edge)
        users.rpc.side_effect = None
        users.rpc.return_value = (403,{})
        with self.assertRaises(ValueError):
            lab.reference_matrix(users,pair,edge)
        # Revocation must stop the new call at admission, even an empty success is insufficient.
        self.assertFalse(lab.related_denied(result(None)))
        self.assertFalse(lab.related_denied(result(b)))
        blocked = dict(authorizationPhase="MCP_PRE_ADMISSION")
        self.assertTrue(lab.related_denied(dict(structuredContent=blocked)))
        with self.assertRaises(ValueError):
            lab.related_denied(dict(structuredContent=dict(blocked,hits=[b])))

    def test_signed_wait_before_related_search(self):
        pilot = Mock()
        args = dict(limit=10)
        wait = dict(waitRef="opaque",resumeArguments=args)
        pause = dict(action="POLL",tool="ouf.wait",arguments=wait,pollAfterSeconds=31)
        resume = dict(action="CALL_TOOL",tool=lab.RELATED,arguments=args)
        first = dict(isError=True,structuredContent=dict(retryable=True,next=pause))
        done = dict(structuredContent=dict(hits=[]))
        pilot.rpc.side_effect = [first,dict(structuredContent=dict(next=resume)),done]
        self.assertEqual(lab.related_read(pilot,args),done)
        self.assertEqual([c.kwargs["name"] for c in pilot.rpc.call_args_list],[lab.RELATED,"ouf.wait",lab.RELATED])
        pilot.pause.assert_any_call(31)
        wait["resumeArguments"] = dict(limit=11)
        pilot.rpc.side_effect = [first]
        with self.assertRaises(ValueError):
            lab.related_read(pilot,args)

    def test_no_seed_no_incident_duplicates_or_budget_restart(self):
        with self.assertRaises(ValueError):
            lab.no_seed(lambda module,statement: "f")
        lab.no_seed(lambda module,statement: "t")
        old = dict(state="WAITING",attempts=8,incidents=0,remaining=420,active=0,due=700)
        threshold = dict(old,attempts=128,incidents=1)
        later = dict(threshold,attempts=129,remaining=0,due=1800)
        lab.recovery(old,dict(old,remaining=200,active=2))
        lab.recovery(old,threshold)
        lab.recovery(old,dict(old,remaining=0,incidents=1))
        lab.recovery(threshold,later)
        lab.recovery(later,dict(later,state="DONE",incidents=0,due=None))
        revoked = dict(old,state="BLOCKED",due=None)
        lab.recovery(old,revoked,revoked=True)
        for bad in (dict(old,attempts=0),dict(old,incidents=2),dict(old,active=3),
                    dict(old,attempts=128),dict(old,remaining=0),dict(later,incidents=0),
                    dict(threshold,due=None),dict(later,state="STOPPED"),dict(later,state="BLOCKED",due=None)):
            with self.assertRaises(ValueError):
                lab.recovery(old,bad)
        with self.assertRaises(ValueError):
            lab.recovery(revoked,old)
        with self.assertRaises(ValueError):
            lab.recovery(old,dict(old,state="DONE",due=None),revoked=True)

    def test_scheduler_lease_and_new_cycle_only_after_due(self):
        old = dict(state="WAITING",attempts=4,dependency="UDP",due=400,now=100,began=50,
                   remaining=84000,incidents=0,affected=2,active=0)
        running = dict(old,state="RUNNING",attempts=5,active=1,now=401)
        owner = Mock()
        later = dict(old,attempts=6,due=700,now=402)
        self.assertEqual(lab.udp_wait(owner,Mock(side_effect=[running,later]),old),later)
        owner.pause.assert_called_once()
        with self.assertRaises(ValueError):
            lab.udp_wait(owner,Mock(side_effect=[running,old]),old)
        reset = dict(old,state="DONE",attempts=1,began=401,now=402,remaining=86399,due=None)
        lab.udp_done(old,reset)
        for bad in (dict(reset,began=399),dict(reset,state="WAITING"),dict(reset,attempts=2),
                    dict(reset,began=50),dict(reset,now=398)):
            with self.assertRaises(ValueError):
                lab.udp_done(old,bad)

    def test_saturated_peer_and_gradual_resume(self):
        page = FirstReference().doc("ReferenceQuestionsV1")
        pilot = Mock(practice=("a",page["practiceRef"]))
        target = pilot.target
        target.practice = ("b",page["items"][0]["ruleId"])
        pilot.get.return_value = dict(page,state="WAITING",items=[])
        target.get.return_value = dict(page,state="WAITING",practiceRef=target.practice[1],items=[])
        slow = dict(state="WAITING",attempts=4,dependency="UDP",due=400,now=100,
                    remaining=84000,incidents=0,affected=2,active=0)
        fast = dict(slow,attempts=1,due=106)
        state = Mock(side_effect=[dict(slow,attempts=3,due=99),slow,fast,slow])
        with patch("prova_percorso.receipts") as independent:
            self.assertEqual(lab.saturation(pilot,state),(slow,fast))
            independent.assert_called_once_with(target)
        self.assertEqual(pilot.get.call_count,9)
        with patch("prova_percorso.receipts"):
            for due in (99,98):
                with self.assertRaises(ValueError):
                    lab.saturation(pilot,Mock(side_effect=[dict(slow,attempts=2,due=99),dict(slow,due=due)]))
            lab.saturation(pilot,Mock(side_effect=[dict(slow,attempts=2,due=99),slow,fast,slow]))
            retry = dict(fast,attempts=2,due=123,now=107)
            state = Mock(side_effect=[slow,fast,dict(slow,active=1,now=106),retry,dict(slow,now=108)])
            self.assertEqual(lab.saturation(pilot,state),(slow,retry))
        with patch("prova_percorso.receipts"), self.assertRaises(ValueError):
            lab.saturation(pilot,Mock(side_effect=[slow,fast,dict(slow,attempts=5)]))
        done = dict(fast,state="DONE",attempts=2,now=145,due=None)
        single = dict(slow,now=146,affected=1)
        last = dict(done,now=401,attempts=5)
        target.get.return_value["state"] = "READY"
        for wrong in (last,dict(single,attempts=5),dict(single,due=200),dict(single,affected=2)):
            with self.assertRaises(ValueError):
                lab.gradual_recovery(pilot,Mock(side_effect=[done,wrong]),slow,fast)
        pilot.get.side_effect = [pilot.get.return_value,page]
        lab.gradual_recovery(pilot,Mock(side_effect=[done,single,last]),slow,fast)
        pilot.pause.assert_called_with(254)
        pilot.post.assert_not_called()
        target.post.assert_not_called()

    def test_relation_proposals_use_the_installed_ths_scopes(self):
        from tools.site_profile import authorization, csv_config, human
        from uuid import uuid4
        import prova_percorso as csv
        terms = csv_config.term_settings("api.ouf-lab-prova.test", {})
        spec = next(lab.ordinary_relations({"access":{"csvTerms":terms}}))
        caps = list(human.PROPOSALS.values())
        scopes = authorization.tool_scopes(
            [dict(toolName=c[4:],requiredAuthorizationCapability=c) for c in caps],
            {c:dict(allowedActors=["HUMAN"],requiredScope=c) for c in caps})
        self.assertEqual(scopes,["mcp.connect"])
        roles = authorization.role_specs({"operatore":"operator"})
        self.assertTrue(set(caps) <= set(roles["titolare"][-1].split()))
        pilot = Mock(tools=set(), scopes=scopes, ordinary_reviews={}, base="https://api.ouf-lab-prova.test")
        pilot.chat.internal = "https://private.ouf-lab-prova.test:8443"
        pilot.chat.authorize.return_value = {"access_token":"synthetic"}
        pilot.retry.side_effect = lambda operation: operation()
        pilot.command_id.side_effect = lambda op: csv.Pilot.command_id(pilot,op)
        pilot.sample = csv.Sample(single=True)
        revision,run,challenge = [str(uuid4()) for _ in range(3)]
        draft = dict(revisionId=revision,rowVersion=0,state="DRAFT")
        valid = dict(draft,state="VALIDATED",currentValidationRunId=run)
        review = dict(draft,state="UNDER_REVIEW",currentChallenge=dict(challengeId=challenge))
        pilot.chat.send.side_effect = [Mock(status_code=200,json=Mock(return_value=x)) for x in (draft,valid,review)]
        pilot.get.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            lab.publish_relation(pilot,spec)
        pilot.rpc.assert_not_called()
        self.assertEqual(pilot.ordinary_reviews[spec["semanticId"]],dict(revision=revision,challenge=challenge))
        version = dict(revisionId=revision,expectedRowVersion=0)
        for call,op,body in zip(pilot.chat.send.call_args_list,("create","validate","review"),
                                (spec,version,dict(version,validationRunId=run)),strict=True):
            self.assertEqual(call.args,(pilot.chat.internal+"/api/semantic/v1/proposal-commands/"+op,"POST"))
            self.assertEqual(call.kwargs["json"],body)
            self.assertEqual(call.kwargs["headers"]["Idempotency-Key"],
                             pilot.command_id(human.PROPOSALS[op][4:]+"/"+spec["semanticId"]))
            self.assertEqual(call.kwargs["headers"]["Authorization"],"Bearer synthetic")
        for call in pilot.chat.authorize.call_args_list:
            self.assertEqual(set(call.args[0]),set(caps)-{human.PROPOSALS["read"]})
            self.assertEqual(call.args[1:],("titolare","ths",pilot.base+"/login/oauth2/code/ouf-ths"))
        pilot.post.assert_not_called()

    def test_relation_ths_refusal_reports_only_the_operation_and_codes(self):
        from tools.site_profile.csv_config import term_settings
        _,spec = lab.ordinary_relations({"access":{"csvTerms":term_settings("api.ouf-lab-prova.test",{})}})
        pilot = Mock(tools=set(),scopes=["mcp.connect"],ordinary_reviews={},base="https://api.ouf-lab-prova.test")
        pilot.chat.internal = "https://private.ouf-lab-prova.test:8443"
        pilot.chat.authorize.return_value = {"access_token":"synthetic"}
        pilot.retry.side_effect = lambda operation: operation()
        pilot.chat.send.return_value = Mock(status_code=403,json=Mock(return_value={
            "status":403,"code":"SEM_FORBIDDEN","detail":spec["semanticId"]}))
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(ValueError):
            lab.publish_relation(pilot,spec)
        self.assertIn("semantic.propose diretta state HTTP_403 code SEM_FORBIDDEN",out.getvalue())
        self.assertNotIn(spec["semanticId"],out.getvalue())
        self.assertNotIn("synthetic",out.getvalue())
        pilot.rpc.assert_not_called()

    def test_relation_waits_keep_the_key_and_print_only_codes(self):
        from uuid import uuid4
        from tools.site_profile.csv_config import term_settings
        terms = term_settings("api.ouf-lab-prova.test",{})
        for spec,side in zip(lab.ordinary_relations({"access":{"csvTerms":terms}}),("inversa","diretta")):
            pilot = Mock(tools={"semantic.propose"},ordinary_reviews={})
            pilot.command_id.return_value = str(uuid4())
            pilot.rpc.side_effect = [
                dict(isError=True,content=[dict(text=json.dumps(dict(
                    code="ADMISSION_WINDOW_BUDGET_EXHAUSTED",retryAfterSeconds=31)))]),
                dict(isError=True,structuredContent=dict(retryable=True,code="BUSY",retryAfterSeconds=12)),
                dict(structuredContent=dict(next=dict(action="POLL",pollAfterSeconds=8))),
                dict(isError=True,structuredContent=dict(state="BLOCKED",code="REQUEST_INVALID",
                     retryable=False,message=spec["semanticId"],next=dict(reasonCode="INVALID_SHAPE")))]
            with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(ValueError):
                lab.publish_relation(pilot,spec)
            self.assertEqual([c.args for c in pilot.pause.call_args_list],[(31,),(12,),(8,)])
            self.assertEqual(pilot.rpc.call_count,4)
            self.assertTrue(all(c == pilot.rpc.call_args_list[0] for c in pilot.rpc.call_args_list))
            pilot.command_id.assert_called_once()
            for value in (side,"semantic.propose","BLOCKED","REQUEST_INVALID","INVALID_SHAPE","false"):
                self.assertIn(value,out.getvalue())
            self.assertNotIn(spec["semanticId"],out.getvalue())
            pilot.post.assert_not_called()

    def test_relation_terminal_errors_never_echo_content(self):
        from tools.site_profile.csv_config import term_settings
        terms = term_settings("api.ouf-lab-prova.test",{})
        spec = next(lab.ordinary_relations({"access":{"csvTerms":terms}}))
        for result in (dict(isError=True,content=[dict(text="segreto privato")]),
                       dict(isError=True,structuredContent=dict(code="segreto",state="BAD segreto",
                            reasonCode=["segreto"],retryable="segreto",next="segreto")),
                       dict(isError=True,structuredContent=dict(code="ORCHESTRATION_BUDGET_EXHAUSTED",
                            retryable=False,reasonCode="R"*81))):
            pilot = Mock(tools={"semantic.propose"},ordinary_reviews={})
            pilot.rpc.side_effect = [result]
            with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(ValueError):
                lab.publish_relation(pilot,spec)
            self.assertIn("semantic.propose",out.getvalue())
            self.assertNotIn("segreto",out.getvalue())
            self.assertNotIn("R"*81,out.getvalue())
            pilot.pause.assert_not_called()

    def test_relation_validation_failure_is_not_an_approval(self):
        from uuid import uuid4
        from tools.site_profile.csv_config import term_settings
        spec = next(lab.ordinary_relations({"access":{"csvTerms":term_settings("api.ouf-lab-prova.test",{})}}))
        pilot = Mock(tools={"semantic.propose","semantic.review.prepare"},ordinary_reviews={})
        draft = dict(state="DRAFT",revisionId=str(uuid4()),rowVersion=0)
        failed = dict(draft,state="VALIDATION_FAILED",status="FAIL",currentValidationRunId=str(uuid4()),
                      issues=[dict(rule_id="VAL-002",message="segreto")])
        pilot.rpc.side_effect = [dict(structuredContent=doc) for doc in (draft,failed)]
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(ValueError):
            lab.publish_relation(pilot,spec)
        self.assertIn("semantic.review.prepare",out.getvalue())
        self.assertIn("VALIDATION_FAILED",out.getvalue())
        self.assertNotIn("segreto",out.getvalue())
        pilot.post.assert_not_called()

    def test_governed_pair_and_reconciliation(self):
        from uuid import uuid4
        from prova_percorso import ADDRESS
        terms = {"namespace":"https://lab.invalid/id/terms/","owner-ref":"owner","authority-ref":"authority"}
        inverse,relation = lab.ordinary_relations({"access":{"csvTerms":terms}})
        self.assertEqual(relation["definition"],dict(domainRefs=[ADDRESS],rangeRefs=[ADDRESS],
                                                       inverseRef=inverse["semanticId"]))
        tools = ["semantic.propose","semantic.review.prepare","semantic.approval.request"]
        pilot = Mock(ordinary_reviews={},tools=tools)
        pilot.command_id.side_effect = lambda _:str(uuid4())
        for spec in (inverse,relation):
            self.assertEqual(spec["artifactType"],"RELATIONSHIP")
            self.assertNotIn("contract",spec["definition"])
            revision,run,challenge,decision,publication = [str(uuid4()) for _ in range(5)]
            draft = dict(revisionId=revision,rowVersion=0,state="DRAFT")
            valid = dict(draft,state="VALIDATED",currentValidationRunId=run)
            review = dict(valid,state="UNDER_REVIEW",currentChallenge=dict(challengeId=challenge))
            pilot.rpc.side_effect = [dict(structuredContent=doc) for doc in (draft,valid,review)]
            card = dict(challenge_id=challenge,revision_id=revision,semantic_id=spec["semanticId"],
                        artifact_type="RELATIONSHIP",revision_no=1,label_json=spec["labels"],
                        definition_json=spec["definition"],target_content_hash="c"*64,owner_ref="owner",
                        authority_ref="authority",status="OPEN",revision_status="UNDER_REVIEW")
            approved = dict(card,decision="APPROVED",status="APPROVED",approvalDecisionId=decision)
            active = dict(approved,revision_status="ACTIVE",publicationSetId=publication)
            pilot.get.side_effect = [dict(card=x) for x in (card,approved,active,active)]
            pilot.post.side_effect = [TimeoutError(),TimeoutError()]
            lab.publish_relation(pilot,spec)
            lab.publish_relation(pilot,spec)
            self.assertEqual([c.kwargs["name"] for c in pilot.rpc.call_args_list],tools)
            self.assertEqual(pilot.rpc.call_args_list[-1].kwargs["arguments"]["validationRunId"],run)
            path = "/trusted-human/semantic/api/"+challenge
            self.assertEqual([(c.args[0],c.args[2]) for c in pilot.post.call_args_list],[
                (path+"/decision",dict(decision="APPROVED",expectedContentHash="c"*64)),
                (path+"/publish",dict(approvalDecisionId=decision,contentHash="c"*64))])
            pilot.reset_mock()
            for bad in (card,approved,dict(card,target_content_hash="d"*64),dict(card,definition_json={}),
                        dict(card,revision_id=str(uuid4())),dict(card,status="REJECTED",decision="REJECTED")):
                pilot.get.side_effect = [dict(card=bad)]
                with self.assertRaises(ValueError):
                    lab.publish_relation(pilot,spec)
                pilot.post.assert_not_called()

    def test_companion_waits_for_published_address_before_either_order(self):
        import prova_percorso as csv
        from tools.site_profile.csv_config import term_settings
        from uuid import uuid4
        site = {"access":{"csvTerms":term_settings("api.ouf-lab-prova.test",{})}}
        for order in ("source","target"):
            pilot = Mock(sample=csv.Sample(single=True).references(), batch={}, rule_command=None,
                         ordinary_reviews={},tenant="lab")
            def publish(owner, spec):
                self.assertEqual(query.call_count,6)
                self.assertEqual(spec["definition"]["domainRefs"],[csv.ADDRESS])
                owner.ordinary_reviews[spec["semanticId"]] = dict(revision=str(uuid4()))
            with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,OUF_REFERENCE_ORDER=order), \
                    patch.object(lab,"lab_query",side_effect=["t"]*4+["f","t"]) as query, \
                    patch.object(lab,"publish_relation",side_effect=publish) as proposals, \
                    patch.object(lab,"reference_catalog") as catalog, patch.object(csv,"Pilot") as target, \
                    patch.object(lab,"publish_target") as start, patch.object(lab,"save",side_effect=lambda p,d:p.write_text(json.dumps(d))):
                root = Path(tmp)
                (root/"seme.json").write_text(json.dumps("f"*32))
                target.return_value.sample = lab.reference_target(pilot.sample,csv.sample_tag(root,"destinazione"))
                result = lab.companion(root,site,pilot)
                self.assertIn(csv.ADDRESS,query.call_args.args[2])
                self.assertIn("PUBLISHED",query.call_args.args[2])
                self.assertIn("ACTIVE",query.call_args.args[2])
                pilot.pause.assert_called_once_with(5)
                self.assertEqual([c.args[1]["localName"] for c in proposals.call_args_list],
                                 ["indirizzoCitatoDa","citaIndirizzo"])
                catalog.assert_called_once_with(root,pilot,list(pilot.ordinary_reviews.values())[-1]["revision"])
                self.assertIs(result,target.return_value)
                result.resume.assert_called_once_with(root,"destinazione")
                self.assertEqual(start.called,order=="target")
                query.side_effect = [""]
                with self.assertRaises(ValueError):
                    lab.companion(root,site,pilot)
                self.assertEqual(proposals.call_count,2)

    def test_catalogue_waits_for_ack_on_current_revision(self):
        from uuid import uuid4
        import prova_percorso
        revision,publication = str(uuid4()),str(uuid4())
        pilot = Mock(tenant="comune",batch={"site":"lab"},catalog={"liveFiles":True})
        digest = "sha256:"+"b"*64
        with patch.object(lab,"lab_query",side_effect=["",json.dumps([publication,digest])]) as query, \
                patch.object(prova_percorso,"save_private") as save:
            lab.reference_catalog(Path("lab"),pilot,revision)
        self.assertIn(revision,query.call_args.args[2])
        self.assertIn("ACKED",query.call_args.args[2])
        self.assertIn(b"comune".hex(),query.call_args.args[2])
        pilot.pause.assert_called_once_with(5)
        self.assertEqual(pilot.catalog,dict(liveFiles=True,publicationSetId=publication,catalogHash=digest))
        save.assert_called_once()

    def test_delivery_matches_the_only_active_semantic_revision(self):
        binding = FirstReference().doc("ReferenceBindingV1")
        definition = [binding["spec"][k] for k in ("definitionId","definitionVersion","definitionHash")]
        with patch.object(lab,"lab_query",return_value=json.dumps([definition])) as query:
            lab.installed_definition(None,definition)
            self.assertEqual(query.call_args.args[1],"semantic")
            for revisions in ([],[definition,definition],[[definition[0],2,definition[2]]]):
                query.return_value = json.dumps(revisions)
                with self.assertRaises(ValueError):
                    lab.installed_definition(None,definition)

    def test_scoped_doubt_denial_and_decision(self):
        from uuid import uuid4
        group = dict(groupId=str(uuid4()),version=2,ruleId=str(uuid4()),groupHash="sha256:"+"a"*64,
                     reason="MULTIPLE", complete=True, rows=2,
                     candidates=[dict(optionId=str(uuid4())) for _ in range(2)])
        page = dict(listId=str(uuid4()),page=1,items=[group])
        command = lab.doubt_command(page,group["ruleId"])
        self.assertNotIn("original",command)
        self.assertEqual(command["expectedVersion"],2)
        self.assertEqual(command["groupHash"],group["groupHash"])
        receipt = dict(commandKey=command["commandKey"],groupId=group["groupId"],state="DECIDED",
                       version=3,affected=2,decisionRef=str(uuid4()))
        lab.doubt_result(command,group,403,{"code":"REFERENCE_AUTHORITY"},authorized=False)
        lab.doubt_result(command,group,200,receipt,authorized=True)
        for data in (dict(receipt,affected=3),dict(receipt,groupId=str(uuid4()))):
            with self.assertRaises(ValueError):
                lab.doubt_result(command,group,200,data,authorized=True)
        with self.assertRaises(ValueError):
            lab.doubt_result(command,group,200,receipt,authorized=False)
        with self.assertRaises(ValueError):
            lab.doubt_command(dict(page,items=[dict(group,reason="OPEN")]),group["ruleId"])

    def test_feature_composition(self):
        from tools.site_profile import first_features as f, endpoints
        for enabled in (False,True):
            with patch.dict(f.FEATURES,references=(enabled,*f.FEATURES["references"][1:])):
                self.assertEqual(enabled,"--references" in f.gateway_options())
                self.assertEqual(enabled,f.csv_decisions().get(f.REFERENCE_PRODUCER,False))
                self.assertEqual(enabled,f.csv_decisions().get(f.REFERENCE_INPUT,False))
                self.assertEqual(enabled,f.mcp_switches().get("OUF_ANALYSIS_REFERENCES_ENABLED",False))
                archive = io.BytesIO()
                with lab.zipfile.ZipFile(archive,"w"):
                    pass
                if enabled:
                    with self.assertRaisesRegex(ValueError,"produttore"):
                        endpoints.inventory("onboarding",archive.getvalue(),{})
                else:
                    endpoints.inventory("onboarding",archive.getvalue(),{})

    @unittest.skipUnless(ONBOARDING.is_dir(),"Richiede Onboarding della distinta")
    def test_permission_limits(self):
        import re
        from tools.site_profile import authorization as auth
        import sys
        with patch.object(sys,"path",[str(lab.REPO/"tests"),*sys.path]):
            import test_site_authorization as policy
        case = policy.Authorization()
        case.setUp()
        self.addCleanup(case.doCleanups)
        site,plan = case.site,case.plan
        from tools.site_profile.first_site import first_roles
        plan["roles"] = first_roles(dict(operatorRole="operatore",adminRole="custode"))
        auth.compile_policy(site,plan)
        src = ONBOARDING/"src/main/java"
        def source(name):
            path, = src.rglob(name+".java")
            return path.read_text(encoding="utf-8")
        self.assertIn("PermissionProposalApi.validateInstallation(arguments)",source("AuthorizationAdminApi"))
        def limit(name, expression):
            return int(re.search(expression,source(name)).group(1))
        def size(doc):
            return len(json.dumps(doc,ensure_ascii=False,separators=(",",":")).encode())
        proposal, = plan["proposals"]
        entries = proposal["arguments"]["entries"]
        for owner in ("PermissionProposalApi","PermissionProposalService"):
            self.assertLessEqual(len(entries),limit(owner,r"entries\.size\(\)>(\d+)"))
        self.assertLessEqual(size({"Arguments":proposal["arguments"]}),
                             limit("AuthorizationAdminBoundary",r"maximum=(\d+)\*1024\*1024")*1024**2)
        catalogue = entries[0]["roleCatalogue"]
        self.assertLessEqual(size(entries[0]),limit("PermissionProposalService",r"UTF_8\).length>(\d+)"))
        for e in entries[1:]:
            self.assertLessEqual(size(e),limit("PermissionProposalService",r"encode\(c\).length\(\)>(\d+)"))
        for key in ("roles","assignments"):
            self.assertLessEqual(len(catalogue[key]),limit("OufRoleCatalogue",key+r"\(\).size\(\)<=(\d+)"))
        self.assertLessEqual(sum(len(r["permissions"]) for r in catalogue["roles"]),
                             limit("OufRoleCatalogue",r"grants.size\(\)<=(\d+)"))
        for r in catalogue["roles"]:
            self.assertLessEqual(len(r["permissions"]),limit("OufRoleCatalogue",r"permissions\(\).size\(\)<=(\d+)"))
        self.assertNotIn("authority.override",{g["capabilityId"] for g in proposal["members"]})
        auth.check_installation(proposal["arguments"])
        with self.assertRaises(ValueError):
            auth.check_installation(dict(proposal["arguments"],entries=entries*4))

    @unittest.skipUnless(ONBOARDING.is_dir(),"Richiede bytecode Onboarding")
    def test_effective_producer(self):
        from tools.site_profile import endpoints
        src = ONBOARDING/"target/classes"
        if not src.is_dir() and not os.getenv("GITHUB_ACTIONS"):
            self.skipTest("Bytecode non compilato")
        classes = {}
        for name in endpoints.REFERENCE_CLASSES:
            files = list(src.rglob(name+".class"))
            self.assertEqual(len(files),1,name)
            classes[files[0].relative_to(src)] = files[0].read_bytes()
        for broken in (None,b"ReferenceKeysV1",b"REFERENCE_PREVIEW",b"ReferenceCandidatesV1",b"find",b"offer"):
            archive = io.BytesIO()
            with lab.zipfile.ZipFile(archive,"w") as jar:
                for file,data in classes.items():
                    if broken and file.stem == ("ReferenceReview" if broken in (b"find",b"offer") else "ReferenceDiscovery"):
                        self.assertIn(broken,data)
                        data = data.replace(broken,b"x"*len(broken))
                    jar.writestr("BOOT-INF/classes/"+file.as_posix(),data)
            if broken:
                with self.assertRaisesRegex(ValueError,"Riferimenti"):
                    endpoints.inventory("onboarding",archive.getvalue(),{})
            else:
                endpoints.inventory("onboarding",archive.getvalue(),{})


class FirstInstall(unittest.TestCase):
    def test_functional_profile_uses_live_bundle_only_when_enabled(self):
        from tools.site_profile import first_features
        self.assertTrue(lab.template(functional=True)["meaningVerification"])
        self.assertNotIn("meaningVerification",lab.template())
        import prova_ci
        for args, live in ((["--server"], True), (["--funzionale"], True), ([], False)):
            with patch.object(prova_ci.sys, "argv", ["prova_ci.py", "collect", *args]), \
                    patch.dict(os.environ, GH_TOKEN="t"), patch.object(prova_ci.artifacts, "fetch_publishers") as fetch:
                prova_ci.collect()
            self.assertEqual(fetch.call_args.args[0].get("meaningVerification", False), live)
        with patch.dict(first_features.FEATURES, external=(False,*first_features.FEATURES["external"][1:])):
            self.assertEqual(lab.template(functional=True),lab.template())

    def test_boot_reads_the_rehearsal_receipt(self):
        from tools.platform_restart import identity
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)/"lab"
            base = root/"new"
            base.mkdir(parents=True)
            pins = {"ca.pem":"a"*64, "truststore":"b"*64}
            (base/"machine.json").write_text(json.dumps(lab.machine_receipt(root, dict(files=pins))))
            binds = [dict(source=str(base/name), mode="ro", sha256=pin) for name, pin in pins.items()]
            profile = dict(module="mcp", generation={}, install=dict(binds=binds, bindRoots=[str(base)]))
            with patch.object(identity, "custody"), patch.object(identity, "TLS_STATE", Path(folder)):
                self.assertEqual(identity.installed_mounts(profile, "s", [], destination=True), (binds, []))

    def test_incomplete_profile_cannot_close_on_readiness(self):
        log = io.StringIO()
        with contextlib.redirect_stdout(log), self.assertRaises(ValueError):
            lab.qualify({"readiness","ritiro","riavvio_porta"})
        self.assertIn("D245 revoche A5 NON_VERIFICATO",log.getvalue())
        self.assertIn("D245 ripresa_catalogo MCP NON_VERIFICATO",log.getvalue())

    def test_catalog_checks_every_destination_before_and_after(self):
        from tools.ontopia_egress import private_bridge as net
        config = dict(fence=dict(catalogs=[dict(id="one"),dict(id="two")]))
        ok = dict(verified=True,destinations=dict(one=True,two=True))
        replies = [dict(ok,verified=False),dict(ok,destinations={}),dict(ok,destinations=dict(one=True)),
                   dict(ok,destinations=dict(one=True,two=1)),ok,TimeoutError(),
                   dict(ok,destinations=dict(one=True,two=False)),ok]
        with patch.object(lab,"catalog_command",side_effect=replies) as verify, patch.object(lab,"run"), \
                patch.object(lab.time,"sleep"), patch.object(net,"stop_port"), patch.object(net,"inspect",return_value=False):
            with lab.port_off(self,config) as resume:
                self.assertEqual(verify.call_count,5)
                resume()
            self.assertEqual(verify.call_count,len(replies))

    def test_catalog_fault_names_the_point(self):
        with patch.object(lab,"load",return_value=dict(sources=dict(gateway="/g"))), \
                patch.object(lab.subprocess,"run",return_value=Mock(stdout="Motivo Porta verify live.py 171 RuntimeError",stderr="")) as run, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            lab.catalog_fault(Path("/lab"))
            compile(run.call_args.args[0][-1],"sonda","exec")
            self.assertIn("live.py 171",out.getvalue())
            run.return_value = Mock(stdout="",stderr="Traceback\nImportError: PRIVATE /path")
            lab.catalog_fault(Path("/lab"))
            self.assertIn("Motivo Porta diagnosi ImportError",out.getvalue())
            self.assertNotIn("PRIVATE",out.getvalue())
            run.side_effect = subprocess.TimeoutExpired("x",1)
            lab.catalog_fault(Path("/lab"))
            self.assertIn("TimeoutExpired",out.getvalue())

    def test_catalog_timeout_explains_inactive_destination(self):
        config = dict(fence=dict(catalogs=[dict(id="one")]))
        with patch.object(lab,"catalog_command",return_value=dict(verified=True,destinations=dict(one=False))) as verify, \
                patch.object(lab.time,"monotonic",side_effect=[0,119,120,120]), patch.object(lab.time,"sleep"), \
                patch.object(lab,"run") as run, patch.object(lab,"catalog_fault") as fault, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            with self.assertRaisesRegex(TimeoutError,"destinazioni"):
                with lab.port_off(self,config):
                    self.fail("Porta non pronta")
            run.assert_not_called()
            fault.assert_called_once_with(self)
            self.assertEqual(verify.call_args.kwargs["timeout"],1)
            self.assertIn("120 secondi",out.getvalue())

    def test_catalog_interruption_recovers_after_csv_error(self):
        from tools.ontopia_egress import private_bridge as net
        with patch.object(lab,"catalog_command",return_value=dict(verified=True,destinations={"one":True})) as verify, \
                patch.object(lab,"run") as run, patch.object(net,"stop_port") as stop, \
                patch.object(net,"inspect",return_value=False), self.assertRaisesRegex(ValueError,"csv"):
            with lab.port_off(self,dict(fence=dict(catalogs=[dict(id="one")]))):
                raise ValueError("csv")
        stop.assert_called_once()
        self.assertEqual(run.call_args.args[1],"start")
        self.assertEqual(verify.call_count,2)

    def test_no_values_in_destination_failure(self):
        import prova_percorso
        out = io.StringIO()
        with patch.object(lab.sys, "argv", ["prova_generale.py","percorso"]), contextlib.redirect_stdout(out):
            try:
                prova_percorso.Pilot.destination(Mock(base="https://lab.invalid"),dict(userMessage="private"),{})
            except ValueError as exc:
                lab.position(exc)
        self.assertRegex(out.getvalue(),r"^Motivo Verificare percorso destination prova_percorso.py [0-9]+ CSV_REF\n$")
        self.assertNotIn("private",out.getvalue())

    def test_memory_requires_observations(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder/"memory.max").write_text("1048576")
            (folder/"memory.current").write_text("4100")
            (folder/"memory.peak").write_text("8200")
            self.assertEqual(lab.memory_read(folder,1048576),dict(assigned=1048576,current=4100,peak=8200))
            with self.assertRaises(ValueError):
                lab.memory_read(folder,2097152)


class SystemUnits(unittest.TestCase):
    def failure(self, state, sub, result, status, restarts=0, unit="ouf-csv732-collector.service"):
        from scripts.a5 import services
        def systemctl(args, **kw):
            if args[1] == "show":
                data = (f"ActiveState={state}\nSubState={sub}\nResult={result}\n"
                        f"ExecMainStatus={status}\nNRestarts={restarts}\nDescription=/root/privato")
                return subprocess.CompletedProcess(args, 0, data.encode(), b"")
            return subprocess.CompletedProcess(args, 1, b"", b"/root/privato")
        out = io.StringIO()
        with patch.object(subprocess, "run", systemctl), contextlib.redirect_stdout(out):
            try:
                services.enabled(unit)
            except Exception as exc:
                lab.position(exc)
                return exc, out.getvalue()
        self.fail("unit? non attiva accettata")

    def test_failure_after_timer_start_names_missing_source(self):
        from tools.site_profile import control
        import sqlite3
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root/"control-store").mkdir()
            db = sqlite3.connect(root/"control-store"/control.STORE)
            db.execute("CREATE TABLE gateway_operational_collector_state(source,last_observed_at)")
            db.execute("INSERT INTO gateway_operational_collector_state VALUES('APISIX','1970-01-01T00:00:00+00:00')")
            db.commit()
            db.close()
            with self.assertRaisesRegex(TimeoutError, "ETCD"):
                control.observed(root, 1)
            with self.assertRaisesRegex(TimeoutError, "APISIX"):
                control.observed(root, control.FRESH)

    def test_d213_keeps_public_code_only(self):
        exc = lab.d213.Invalid("INSTALL_PLAN_DRIFT", "/root/private")
        self.assertEqual(lab.diagnostics.reason(exc), "INSTALL_PLAN_DRIFT")

    def test_d213_never_exports_unclassified_output(self):
        def fail(*args, **kwargs):
            import sys
            print("controllo /root/privato", file=sys.stderr)
            return 2
        output = io.StringIO()
        cfg = dict(sources=dict(onboarding="a", mcp="b", gateway="c"))
        with patch.object(lab.d213, "main", fail), contextlib.redirect_stdout(output), self.assertRaises(lab.machine.Stop):
            import prova_a2 as bench
            host = bench.Host.__new__(bench.Host)
            host.work = host.draft = Path(".")
            host.created, host.live = Path("created"), Path("live")
            host.cfg = dict(cfg, site="site",policy="policy",a2Base="base")
            host.state = {"done":{}}
            host.compile(host.draft)
        self.assertNotIn("privato", output.getvalue())

    def test_tls_pending_preserves_explicit_stop_only(self):
        error = TimeoutError("TLS_INITIAL_PENDING")
        error.refused = "manager.py:39"
        for stderr in (b"", lab.diagnostics.stop("certificati", error, wait=True).encode()):
            result = subprocess.CompletedProcess([], 75, b"", stderr)
            with patch.object(subprocess, "run", return_value=result), patch.object(lab, "transaction", return_value={}):
                if not stderr:
                    self.assertEqual(lab.certificate_command(Path("."), "gateway"), {})
                    continue
                with self.assertRaisesRegex(TimeoutError, "TLS_INITIAL_PENDING") as caught:
                    lab.certificate_command(Path("."), "gateway")
                self.assertEqual(caught.exception.refused, "manager.py:39")

    def test_success_and_oneshot(self):
        for state, sub, probe in (("active", "waiting", False), ("inactive", "dead", True)):
            result = subprocess.CompletedProcess([], 0, (f"ActiveState={state}\nSubState={sub}\n"
                                                 "Result=success\nUnitFileState=enabled\n").encode())
            with patch.object(subprocess, "run", return_value=result):
                lab.services.unit_status("ouf-csv732-collector-etcd.service", probe=probe)
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, b"ActiveState=activating\nSubState=auto-restart\nNRestarts=5\nResult=exit-code\n")):
            with self.assertRaisesRegex(lab.machine.Stop, "ripetizione"):
                lab.services.enabled("ouf-csv732-collector.service")

    def test_a_refused_container_says_why(self):
        import macchina_guest, prova_macchina
        command = ("docker", "--host", "unix:///run/docker.sock", "create", "privato")
        for stderr, reason, wait in (
                ("invalid mount config for type \"bind\": bind source path does not exist: /srv/privato/truststore",
                 "Percorso da montare assente truststore", False),
                ("No such image: sha256:privato", "Immagine del contenitore assente nel motore Docker", False),
                ("Conflict. The container name \"/privato\" is already in use by container \"1\".",
                 "Nome del contenitore già occupato", False),
                ("unknown flag: --privato", "Opzione del contenitore rifiutata da Docker", False),
                ("", "Creazione del contenitore rifiutata da Docker", True),
                ("range of CPUs is from 0.01 to 2.00 for \"privato\" in /srv/privato",
                 "Creazione del contenitore rifiutata da Docker: range of CPUs is from . to . for . in .", True)):
            result = subprocess.CompletedProcess(command, 125, b"", ("Error response from daemon: "+stderr+"\n").encode())
            with patch.object(subprocess, "run", return_value=result), self.assertRaises(Exception) as caught:
                lab.services.run(*command, wait=True)
            error = caught.exception
            self.assertEqual(lab.diagnostics.transient(error), wait)
            stop = lab.diagnostics.stop("control", error, wait=wait)
            shown = prova_macchina.diagnosis(json.dumps(macchina_guest.diagnostics([stop])))
            self.assertIn(reason, stop)
            self.assertEqual(shown["motivo"], reason)
            self.assertNotIn("privato", stop+json.dumps(shown))

    def test_later_children_keep_their_own_location(self):
        for command, detail, point in (([lab.services.INSTALL], "INSTALL_PLAN_DRIFT", "install-ouf-a2.py:184"),
                                       ([lab.services.CERT], "TLS_BLOCKED", "manager.py:39")):
            error = ValueError(detail)
            error.refused = point
            if command[0] == lab.services.INSTALL:
                stdout = json.dumps(dict(reason=detail, path="/root/private")).encode()
                stderr = ("Punto "+point).encode()
            else:
                stdout = b"private"
                stderr = lab.diagnostics.stop("prepara", error).encode()
            result = subprocess.CompletedProcess(command, 2, stdout, stderr)
            out = io.StringIO()
            with patch.object(subprocess, "run", return_value=result), contextlib.redirect_stdout(out):
                try:
                    if command[0] == lab.services.INSTALL:
                        lab.services.run(*command)
                    else:
                        with patch.object(lab, "transaction", return_value={}):
                            lab.certificate_command(Path("."), "gateway")
                except Exception as exc:
                    lab.position(exc)
                self.assertIn("Motivo "+detail, out.getvalue())
                self.assertIn(point, out.getvalue())
                self.assertNotIn("private", out.getvalue())

    def test_restart_is_not_a_wait(self):
        import macchina_guest, prova_macchina
        for state, sub, count in (("activating", "auto-restart", 4), ("failed", "failed", 0)):
            error, output = self.failure(state, sub, "exit-code", 203, count)
            self.assertFalse(lab.diagnostics.transient(error))
            stop = lab.diagnostics.stop("control", error)
            shown = prova_macchina.diagnosis(json.dumps(macchina_guest.diagnostics([stop])))
            for message in (output, shown["motivo"]):
                for part in ("ouf-csv732-collector.service", state, sub, "Result=exit-code", "ExecMainStatus=203"):
                    self.assertIn(part, message)
                if count:
                    self.assertIn("ripetizione", message)
                self.assertNotIn("privato", message)

    def test_timer_start_and_untrusted_properties(self):
        error, output = self.failure("activating", "start", "success", 0, unit="ouf-csv732-collector-etcd.timer")
        self.assertTrue(lab.diagnostics.transient(error))
        self.assertIn("Motivo ", output)
        self.assertIn("sta partendo", output)
        self.assertIn("ouf-csv732-collector-etcd.timer", output)
        _, output = self.failure("failed", "/privato", "privato", "token", unit="/root/privato")
        self.assertNotIn("privato", output)


class PostgresProof(unittest.TestCase):
    def test_fresh_proof_admits_five_distinct_clients_and_covers_their_pools(self):
        import test_postgres_generation as pg
        profile = pg.instance_resources(executor=False, real_sql=True)
        roles = profile["databaseRoles"]
        self.assertEqual(set(roles), {*pg.JAVA, "mcp"})
        self.assertEqual(roles["mcp"], ["chat", "chat_writer"])
        profile.update(sourceCid=None, subnet="192.0.2.0/24",
                       databaseClients={m: f"192.0.2.{i}" for i, m in enumerate(roles, 5)})
        pg.pg_capacity.validate(profile)
        rules = pg.instance.hba_rules(profile)
        for module, (database, writer) in roles.items():
            ip = profile["databaseClients"][module]
            self.assertIn(f'hostssl "{database}" "{writer}" {ip}/32 scram-sha-256', rules.splitlines())
        for field, value, code in (("maxConnections", 30, "POSTGRES_CONNECTION_BUDGET"),
                                   ("sharedBuffersMiB", 96, "POSTGRES_MEMORY_BUDGET")):
            with self.assertRaisesRegex(pg.Held, code):
                pg.pg_capacity.validate(dict(profile, **{field: value}))

    def test_reviewed_mcp_inventories_include_042(self):
        import hashlib
        import test_postgres_generation as pg
        pins = pg.mcp_checksums()
        self.assertEqual(len(pins), 43)
        for count in (38, 39, 40, 42, 43):
            expected = hashlib.sha256(bytes.fromhex("".join(pins[:count]))).hexdigest()
            self.assertEqual(pg.bootstrap.MCP_INVENTORIES[count], expected)

    def test_inventory_matches_packaged_history_including_checksums(self):
        import test_postgres_generation as pg
        with tempfile.TemporaryDirectory() as folder:
            count, last = pg.JAVA["onboarding"][2:]
            for version in range(int(last) - count + 1, int(last) + 1):
                (Path(folder) / f"V{version}__example.sql").write_bytes(b"SELECT 1;")
            _, rows, _ = pg.java_sql("onboarding", [folder])
            self.assertEqual((len(rows), rows[-1]["version"]), (count, last))
            self.assertEqual(pg.java_sql("onboarding", [folder], rows)[1], rows)
            (Path(folder) / "V125__example.sql").write_bytes(b"SELECT 2;")
            with self.assertRaises(ValueError) as error:
                pg.java_sql("onboarding", [folder], rows)
            self.assertIn("onboarding V125", lab.prova_postgres.diagnostic("onboarding", error.exception))
            with self.assertRaises(ValueError):
                pg.java_sql("onboarding", [folder], rows[:-1])
            (Path(folder) / "V125__example.sql").write_bytes(b"SELECT 1;")
            version = str(int(last) + 1)
            (Path(folder) / f"V{version}__future.sql").write_bytes(b"SELECT 1;")
            future = rows + [dict(rows[-1], version=version, script=f"V{version}__future.sql")]
            with self.assertRaisesRegex(ValueError, "JAVA_INVENTORY_CHANGED"):
                pg.java_sql("onboarding", [folder], future)

    def test_equal_but_obsolete(self):
        import test_postgres_generation as pg
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder)/"V1__old.sql").write_bytes(b"SELECT 1;")
            old = [dict(version="1", script="V1__old.sql", type="SQL",
                        checksum=pg.flyway.flyway_checksum(b"SELECT 1;"), success=True)]
            with self.assertRaisesRegex(ValueError, "JAVA_INVENTORY_CHANGED"):
                pg.java_sql("onboarding", [folder], old)

    def check_failure(self, stderr, expected):
        result = subprocess.CompletedProcess([], 1, b"PRIVATE", stderr)
        output = io.StringIO()
        with patch.object(lab.subprocess, "run", return_value=result) as invoke, contextlib.redirect_stdout(output):
            with self.assertRaises(expected) as caught:
                lab.run(lab.sys.executable, "-B", lab.HERE/"test_postgres_generation.py",
                        "SeparatePostgres.test_real_migrations")
            lab.position(caught.exception)
        invoke.assert_called_once()
        self.assertNotIn("PRIVATE", output.getvalue() + str(caught.exception))
        return output.getvalue()

    def test_statement_error_stops_and_exports_only_location_and_code(self):
        exc = subprocess.CalledProcessError(3, ["PRIVATE"], stderr=(
            b"psql:<stdin>:17: ERROR:  23505: PRIVATE\nDETAIL: PRIVATE\n"
            b"psql: error: connection to PRIVATE failed: Connection refused\n"))
        exc.migration_version = "124"
        record = lab.prova_postgres.diagnostic("onboarding", exc)
        self.assertEqual(record, "PostgreSQL onboarding V124 SQL 17 CalledProcessError SQLSTATE 23505 STOP")
        output = self.check_failure(record.encode() + b"\nPRIVATE", ValueError)
        self.assertIn("Motivo " + record, output)

    def test_rejected_plan_keeps_its_reason_through_both_rehearsals(self):
        import test_postgres_generation as pg
        from scripts.a5 import raccolta
        for code in ("POSTGRES_CONNECTION_BUDGET", "POSTGRES_MEMORY_BUDGET", "DATABASE_ROLE_NOT_ADMITTED"):
            with self.assertRaises(lab.prova_postgres.Unexpected) as caught:
                pg.expect_status(dict(status="HELD", reason=code, detail="PRIVATE"), "PLANNED")
            for error in (caught.exception, lab.contract.Held(code)):
                record = lab.prova_postgres.diagnostic("postgres", error)
                self.assertIn(" "+code+" STOP", record)
                self.assertIn("Motivo "+record, self.check_failure(record.encode(), ValueError))
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    raccolta.report(lab.prova_postgres.failure(record.encode()))
                self.assertEqual(output.getvalue(), "Motivo "+record+"\n")

    def test_opaque_failures_always_have_a_safe_reason(self):
        from scripts.a5 import raccolta
        self.assertEqual(lab.prova_postgres.reason(ValueError("Immagine locale")), "Immagine locale")
        for exc in (ValueError("PRIVATE"), ValueError("Immagine locale PRIVATE"), KeyError("PRIVATE"), RuntimeError("PRIVATE"),
                    subprocess.CalledProcessError(1, ["PRIVATE"]), TimeoutError("PRIVATE"),
                    lab.prova_postgres.failure(b"PostgreSQL postgres Python 1 Held SQLSTATE - PRIVATE STOP")):
            for report in (lab.position, raccolta.report):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    report(exc)
                self.assertRegex(out.getvalue(), r"Motivo \S")
                self.assertNotIn("PRIVATE", out.getvalue())

    def test_maven_does_not_publish_build_output(self):
        for detail, expected in (("Connection", TimeoutError), ("failed", ValueError)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(expected) as caught:
                lab.artifacts.maven("ERROR PRIVATE "+detail)
            self.assertNotIn("PRIVATE", out.getvalue()+str(caught.exception))
        for detail, code in (("error: release version 21 not supported", "MAVEN_JDK_VERSION"),
                             ("There are test failures.", "MAVEN_TESTS_FAILED")):
            with self.assertRaisesRegex(ValueError, "^"+code+"$"):
                lab.artifacts.maven("[ERROR] PRIVATE "+detail)

    def test_mcp_transaction_locates_script_even_before_ledger_insert(self):
        scripts = ["SELECT 1;\n", "SELECT\n PRIVATE;\n"]
        prefix = ("BEGIN;\n" + scripts[0] + "\nINSERT INTO ledger DEFAULT VALUES;\n" + scripts[1]).encode()
        stderr = b"psql:<stdin>:6: ERROR:  42703: PRIVATE"
        for sql in (prefix, prefix + b"\nCOMMIT;"):
            self.assertEqual(lab.prova_postgres.mcp_version(stderr, sql, scripts), 2)
        self.assertIsNone(lab.prova_postgres.mcp_version(stderr.replace(b":6:", b":4:"), prefix, scripts))

    def test_failed_launch_does_not_retry_or_print_arguments(self):
        for error in (PermissionError("PRIVATE"), subprocess.TimeoutExpired(["PRIVATE"], 1200)):
            with patch.object(lab.subprocess, "run", side_effect=error), self.assertRaises(ValueError) as caught:
                lab.run(lab.sys.executable, "-B", lab.HERE/"test_postgres_generation.py")
            self.assertNotIn("PRIVATE", str(caught.exception))

    def test_wait_only_for_recognised_startup_and_connection_failures(self):
        for error in (b"psql: error: connection to PRIVATE failed: Connection refused",
                      b"psql: error: connection to PRIVATE failed: FATAL:  the database system is starting up",
                      b"psql:<stdin>:2: FATAL:  57P03: PRIVATE",
                      b"Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"):
            exc = subprocess.CalledProcessError(2, ["PRIVATE"], stderr=error)
            record = lab.prova_postgres.diagnostic("mcp", exc)
            self.assertIn("Motivo " + record, self.check_failure(record.encode(), TimeoutError))

    def test_unknown_and_malformed_fail_closed(self):
        for exc in (AssertionError("PRIVATE"), ValueError("PRIVATE"), PermissionError("PRIVATE"),
                    subprocess.CalledProcessError(1, ["PRIVATE"], stderr=b"FATAL:  28P01: PRIVATE")):
            record = lab.prova_postgres.diagnostic("mcp", exc)
            self.assertIn(type(exc).__name__, self.check_failure(record.encode(), ValueError))
        for raw in (b"PRIVATE", b"PostgreSQL PRIVATE SQL 2 ValueError SQLSTATE 08001 RETRY", b""):
            self.check_failure(raw, ValueError)


class Rehearsal(unittest.TestCase):
    def test_timer_without_r3(self):
        self.check_timer({"storage":"storage-ca"})

    def test_timer_waits_for_both_delegates_before_advancing_clock(self):
        self.check_timer({"storage":"storage-ca", "r3-provider":"r3-ca"})

    def check_timer(self, owners):
        from tools.cert_autorenew import authority, manager
        base = self.root/"new"
        base.mkdir()
        rows = {k:dict(adapter="authority", days=365, advance=120, overlapDays=91,
                       files=[dict(path=str(base/k))]) for k in ("ca", *owners.values())}
        for role, issuer in owners.items():
            adapter = role.split("-")[0]
            rows[issuer].update(adapter=adapter, authority=issuer, names=[])
            rows[role] = dict(adapter=adapter, authority=issuer, names=["fixture"], days=90, advance=30)
        table = dict(inventory=dict(generation=self.root.name, root=str(base), storageRoot=str(self.root/"storage"),
                                    caSha256="initial"), rows=rows)
        (base/"tls.json").write_text(json.dumps(table))
        for key in owners.values():
            (base/key).write_bytes(b"old")
        (self.root/"owner").write_text('"fixture"')
        states = dict(ca=dict(phase=authority.HOLD, old="initial", latest=1, until=2))
        for key in owners:
            states[key] = dict(phase=manager.DONE, force=False, renewCA=False)
        clock = self.root/"overlap-observed.json"
        def journal(root):
            return dict(items=states, settings=lab.load(base/"certificate-settings.json"))
        with patch.object(lab, "tls_journal", side_effect=journal), \
                patch.object(lab, "docker", return_value="fixture") as engine, patch.object(lab, "run") as timer, \
                patch.object(lab.services, "start_timer") as start:
            for key, issuer in owners.items():
                with self.assertRaises(TimeoutError):
                    lab.rotate_authority(self.root)
                self.assertFalse(clock.exists())
                states[key]["caPhase"] = "overlap"
                (base/issuer).write_bytes(b"new")
            with self.assertRaises(TimeoutError):
                lab.rotate_authority(self.root)
            self.assertTrue(clock.exists())
            self.assertEqual(set(lab.load(base/"certificate-settings.json")["rows"]), {"ca", *owners.values()})
            if "r3-provider" not in owners:
                engine.assert_not_called()
            start.assert_any_call("ouf-certificati.timer")
            # A failed delegate waits for its own retry, longer than the limit for a stalled renewal.
            states["storage"].update(phase=manager.WAIT, resume="switch", retry=lab.time.time()+900)
            for _ in range(lab.TLS_STALL+1):
                with self.assertRaises(TimeoutError):
                    lab.rotate_authority(self.root)
            states["storage"]["retry"] = lab.time.time()-1
            with self.assertRaisesRegex(ValueError, "TLS fermo"):
                for _ in range(lab.TLS_STALL):
                    with contextlib.suppress(TimeoutError):
                        lab.rotate_authority(self.root)
            states["storage"].update(phase=manager.DONE)
            (base/"ca.pem").write_bytes(b"new")
            states["ca"].update(phase=manager.DONE, result="RINNOVATO", new=lab.d213.sha(b"new"))
            for key in owners:
                states[key]["caPhase"] = "finished"
            lab.rotate_authority(self.root)
            timer.assert_called_with("systemctl", "stop", "ouf-certificati.timer")
            states["storage"]["caPhase"] = "overlap"
            with self.assertRaises(ValueError):
                lab.verified_delegates(self.root, table)

    def test_renewal_uses_workflow_budget_and_shutdown_stops_its_timer(self):
        script = (lab.HERE/"prova_step.sh").read_text()
        self.assertIn("$step != rinnova", script)
        (self.root/"authority-start.json").touch()
        with patch.object(lab, "stop_label"), patch.object(lab, "run") as run:
            lab.stop(self.root, "fixture")
        run.assert_any_call("systemctl", "stop", "ouf-certificati.timer")
        run.assert_any_call("systemctl", "stop", "ouf-certificati.service")

    def test_workflow_budgets_include_shutdown(self):
        import yaml
        doc = yaml.safe_load((lab.REPO/".github/workflows/prova-generale.yml").read_bytes())
        job = doc["jobs"]["laboratorio"]
        self.assertEqual(job["needs"], "contratti")
        self.assertTrue(any("artifacts.check_contracts(" in step.get("run", "")
                            for step in doc["jobs"]["contratti"]["steps"]))
        self.assertEqual(job["timeout-minutes"], 330)
        self.assertEqual(next(s["timeout-minutes"] for s in job["steps"] if s.get("name")=="percorso"),71)
        self.assertEqual(set(job["strategy"]["matrix"]["prova"]), {"tls", "funzionale", "estensioni"})
        for branch in ("tls", "funzionale", "estensioni"):
            steps = [s for s in job["steps"] if "matrix." not in s.get("if","") or
                     s["if"] == f"matrix.prova == '{branch}'"]
            names = [s.get("name") for s in steps]
            self.assertEqual("estensioni" in names, branch=="estensioni")
            self.assertEqual("rinnova" in names, branch=="tls")
            self.assertEqual("percorso" in names and "sentinelle" in names, branch=="funzionale")
            self.assertTrue({"controlla","spegni"} <= set(names))
            self.assertLessEqual(sum(s["timeout-minutes"] for s in steps), job["timeout-minutes"])

    def test_extensions_do_not_replay_uploads_or_decisions(self):
        script = (lab.HERE/"prova_step.sh").read_text()
        self.assertIn("$step == sentinelle || $step == estensioni",script)
        self.assertIn("^(funzionale|estensioni)$",script)
        self.assertIn("^(controlla|percorso|sentinelle|estensioni)$",script)

    def test_every_printed_line_survives_the_ci_filter(self):
        # GitHub keeps only the lines that prova_step.sh knows. A diagnosis with another start is lost in silence.
        script = (lab.HERE/"prova_step.sh").read_text(encoding="utf-8")
        allowed = re.search(r"grep --line-buffered -E '(.*)'$",script,re.M)[1]
        # Handled by awk, or the plain repetition of what the exit code already says.
        other = {"Misura","Fine","ouf-salute","Cambio","Ricevute","Attesa,"}
        lost = []
        for name in ("prova_generale","prova_percorso","prova_sentinelle","prova_catalogo"):
            for node in ast.walk(ast.parse((lab.HERE/(name+".py")).read_text(encoding="utf-8"))):
                if not (isinstance(node,ast.Call) and getattr(node.func,"id","") == "print" and node.args):
                    continue
                first = node.args[0].values[0] if isinstance(node.args[0],ast.JoinedStr) else node.args[0]
                if isinstance(first,ast.Constant) and isinstance(first.value,str) and first.value.split():
                    word = first.value.split()[0]
                    if word not in other and not re.search(r"(?:\||\()"+re.escape(word)+r"(?:[ |)]|$)",allowed):
                        lost.append((name,node.lineno,word))
        self.assertEqual(lost,[])

    def test_permessi_window_and_refresh(self):
        workflow = (lab.REPO/".github/workflows/prova-generale.yml").read_text()
        script = (lab.HERE/"prova_step.sh").read_text()
        self.assertIn("[[ $step == permessi || $step == rinnova ]] && limit=2700", script)
        for name in ("permessi", "rinnova"):
            minutes = int(workflow.split("name: "+name)[1].split("timeout-minutes:")[1].split()[0])
            self.assertGreaterEqual(minutes*60, 2700)
        import prova_a2 as bench
        host = bench.Host.__new__(bench.Host)
        host.state = dict(done={"moduli":"m8","catalogo":"catalog"},pending="apertura")
        phases = []
        host.reconcile = lambda step,expected: phases.append((step,expected)) or expected
        host.stage = lambda step: phases.append(step)
        host.resume_opening()
        self.assertEqual(phases,[("moduli","m8"),"apertura"])

    def test_missing_approved_producer_stops_before_refresh(self):
        lab.save(self.root/"d213.json", dict(access=dict(files={
            "tokens-authorization.json":"a"*64, "tokens-ingestion.json":"b"*64})))
        lab.save(self.root/"tokens-authorization.json", {})
        with patch.object(lab.foundation.renew, "main", return_value=0) as renew, self.assertRaises(ValueError):
            lab.refresh(self.root)
        renew.assert_not_called()

    def test_initial_observation_retries_without_a_supervisor(self):
        from tools.cert_autorenew import manager
        (self.root/"new").mkdir()
        rows = {r:dict(adapter="internal") for r in ("semantic", "postgres", "iam", *lab.READERS)}
        lab.save(self.root/"new/tls.json", dict(rows=rows, inventory=dict(iamPostgres=True)))
        state = dict(initial=True, phase=manager.WAIT, reason="MissingAck")
        with patch.object(lab, "transaction", return_value=state), \
                patch.object(lab, "certificate_command", return_value=state), \
                self.assertRaisesRegex(TimeoutError, "^TLS_INITIAL_PENDING$"):
            lab.rotate(self.root)

    def test_tls_diagnostic_even_between_attempts(self):
        for blocked in (True, False):
            tx = dict(reason="gateway.mcp." + ("GATE" if blocked else "STARTING"), blocked=blocked,
                      waiting={"mcp":dict(reason="gateway.PRIVATE.MOUNT")})
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                if blocked:
                    with self.assertRaisesRegex(ValueError, "TLS_BLOCKED"):
                        lab.tls_reason(tx)
                else:
                    lab.tls_reason(tx)
            self.assertIn(tx["reason"], output.getvalue())
            self.assertNotIn("PRIVATE", output.getvalue())

    def test_isolated_tls_program_uses_product_units(self):
        import prova_tls as mini
        from tools.cert_autorenew import table
        from tools.module_release import supervised_gate
        compile(mini.SERVER, "<stand-in>", "exec")
        (self.root/"ca.pem").write_bytes(b"fixture")
        generate = table.write_units
        def linux(staging, site, inv, rows):
            slash = lambda text: text.replace(str(staging), "/var/lib/tls968").replace("\\", "/")
            def projected(obj):
                if isinstance(obj, dict):
                    return {k:projected(v) for k,v in obj.items()}
                if isinstance(obj, list):
                    return list(map(projected, obj))
                return slash(obj) if isinstance(obj, str) else obj
            generate(staging, projected(site), projected(inv), projected(rows))
        with patch.object(table, "write_units", linux):
            data = mini.inventory(self.root, Path("/opt/test"), "tls968", "a"*64, "sha256:"+"b"*64)
        self.assertEqual(data["rows"]["gateway"]["verify"], "mcp")
        self.assertEqual(data["rows"]["mcp"]["verify"], "m8")
        # The Gateway enters by mTLS, the readiness probe stays on loopback.
        self.assertEqual(data["inventory"]["docker"]["mcp"]["command"], [*mini.command("mcp"), "8080", "8081"])
        self.assertIs(mini.supervised_gate.ENTRY, supervised_gate.ENTRY)
        request = mini.module_request(data["inventory"], "a"*64)
        self.assertEqual(request["Entrypoint"], supervised_gate.ENTRY)
        self.assertEqual(request["Cmd"], [*mini.command("mcp"), "8080", "8081"])
        mini.minima.compare("mcp", request["HostConfig"])
        self.assertTrue(all(m["ReadOnly"] for m in request["HostConfig"]["Mounts"]))
        self.assertEqual(request["User"], "10005:10005")
        unit = (self.root/"ouf-prova-tls@.service").read_text()
        for field in ("CAP_SYS_PTRACE", "CAP_SYS_ADMIN", "CAP_SETUID", "CAP_SETGID",
                      "CAP_DAC_OVERRIDE", "ProtectSystem=strict", "runtime.py", "verify %i"):
            self.assertIn(field, unit)
        self.assertNotIn("ProtectProc=invisible", unit)
        self.assertNotIn("PrivateNetwork=yes", unit)

    def test_isolated_tls_program_resumes_only_incomplete_attempts(self):
        import prova_tls as mini
        pending = dict(phase=mini.manager.WAIT, retry=13, reason="gateway.mcp.STARTING")
        completed = dict(phase=mini.manager.DONE)
        call = Mock(side_effect=[{"gateway":pending}, {"gateway":completed}])
        with patch.object(mini.time, "sleep") as sleep, patch.object(mini.time, "time", return_value=10):
            mini.drive(call, "rinnova", "--riga", "gateway")
        self.assertEqual(call.call_args_list, [unittest.mock.call("rinnova", "--riga", "gateway"),
                                               unittest.mock.call("controlla")])
        sleep.assert_called_once_with(3)
        pending["retry"] = 910
        with patch.object(mini.time, "time", return_value=10), self.assertRaises(ValueError):
            mini.drive(lambda *a:{"gateway":pending}, "controlla")


    def test_no_fabricated_rejection_for_postgres(self):
        source = Path(lab.__file__).read_text()
        self.assertNotIn("fail_once(root)", source)
        self.assertNotIn('"status":"rejected"', source)
        self.assertIn('"ritorna"', source)

    def test_lab_truststore_for_semantic_and_ingestion(self):
        expected = {"-Djavax.net.ssl.trustStore=/trust/cacerts",
                    "-Djavax.net.ssl.trustStoreType=PKCS12",
                    "-Djavax.net.ssl.trustStorePassword=changeit"}
        site = dict(root="/new", iamHost="iam.lab.test", iamPort=8443, realm="lab",
                    domain="lab.test", gatewayPort=443, audience="lab", tenant="lab",
                    files={"ca.pem":"a"*64, "truststore":"b"*64},
                    origin=dict(modules={"semantic":{"database":"old"}}, sourceCid="old", sourceSystem="old"))
        ctx = dict(urls={"public":"https://lab.test", "services":"https://services.lab.test"}, env={"ingestion":{}, "semantic":{}})
        with self.subTest("semantic"), patch("tools.site_profile.csv_config.properties", return_value={}):
            binds = []
            env = lab.d213.application(site, "semantic", {"port":8080}, self.root, binds, ctx)
            self.assertIn(dict(source="/new/truststore", target="/trust/cacerts", mode="ro", sha256="b"*64), binds)
            self.assertEqual(env["JDK_JAVA_OPTIONS"], "")
            self.assertEqual(set(env["_JAVA_OPTIONS"].split()), expected)
        with self.subTest("ingestion"), patch("tools.site_profile.csv_config.properties", return_value={}):
            binds = []
            env = lab.d213.application(site, "ingestion", {"port":8443}, self.root, binds, ctx)
            self.assertIn(dict(source="/new/truststore", target="/trust/cacerts", mode="ro", sha256="b"*64), binds)
            self.assertEqual(env["JDK_JAVA_OPTIONS"], "")
            self.assertEqual(set(env["_JAVA_OPTIONS"].split()), expected)

    def test_startup_failure_uses_last_trace_and_only_closed_identifiers(self):
        import prova_ci as ci
        stamp = "2026-01-02T03:04:05.000000000Z "
        trace = ("Error creating bean with name 'codelistStorageWorker': PRIVATE\n"
                 "Caused by: org.springframework.beans.factory.BeanCreationException: "
                 "Error creating bean with name 'mappingInstallation': /PRIVATE\n"
                 "Caused by: java.lang.IllegalArgumentException: ING_MAPPING_BUNDLE_INVALID")
        first = stamp + json.dumps(dict(stack_trace=trace))
        result = ci.safe_logs(first, "ingestion")
        self.assertEqual(result["startupFailure"], dict(bean="mappingInstallation",
            rootClass="java.lang.IllegalArgumentException", code="ING_MAPPING_BUNDLE_INVALID"))
        for kind, code in (("NoSuchFileException","MISSING"), ("AccessDeniedException","DENIED")):
            message = "ING_MAPPING_TOKEN_DIRECTORY_" + code
            last = trace.replace("ING_MAPPING_BUNDLE_INVALID", message) + f"\nCaused by: java.nio.file.{kind}: /PRIVATE"
            logs = ci.safe_logs("\n".join([first, stamp+json.dumps(dict(stack_trace=last)),
                "{}", "[]", "{", '{"stack_trace":123}', "CONFIGURATION_INVALID function=PRIVATE",
                "Error creating bean with name 'PRIVATE'", "Caused by: PRIVATE"]), "ingestion")
            self.assertEqual(logs["startupFailure"], dict(bean="mappingInstallation",
                rootClass="java.nio.file."+kind, code=message))
            self.assertNotIn("PRIVATE", str(logs))
            self.assertIn("mappingInstallation", logs["beans"])
            self.assertIn("java.nio.file."+kind, logs["causes"])

    def test_startup_failure_plain_and_json_for_all_roles(self):
        import prova_ci as ci
        trace = ("Error creating bean with name 'flywayInitializer'\n"
                 "\tat org.example.PRIVATE.start(PRIVATE.java:42)\n"
                 "Caused by: PRIVATE: ING_MAPPING_BUNDLE_INVALID /PRIVATE")
        for role in lab.MODULES:
            for raw in (json.dumps(dict(stack_trace=trace)), "\n".join(
                    "2026-01-02T03:04:05Z "+line for line in trace.splitlines())):
                logs = ci.safe_logs(raw, role)
                self.assertEqual(logs["startupFailure"], dict(bean="flywayInitializer",
                                 rootClass="UNKNOWN", code="UNKNOWN"))
                self.assertNotIn("PRIVATE", str(logs))
        self.assertIsNone(ci.safe_logs(trace.replace("flywayInitializer", "PRIVATE"))["startupFailure"])

    def test_mcp_startup_failure_never_exports_error_detail(self):
        import prova_ci as ci
        line = json.dumps(dict(level="ERROR", msg="batch mandate installation failed", error="PRIVATE"))
        logs = ci.safe_logs(line, "mcp")
        self.assertEqual(logs["startupFailure"], dict(bean="batchMandate", rootClass="UNKNOWN",
                                                     code="MCP_BATCH_MANDATE_INSTALLATION_FAILED"))
        self.assertNotIn("PRIVATE", str(logs))
        self.assertIsNone(ci.safe_logs(line, "gateway")["startupFailure"])
        fault = "\n".join(["2027/01/02 03:10:47 http: panic serving 10.89.0.9:4100: runtime error: index out of range [3]",
                           "\t/src/internal/analysis/csv_live.go:77 +0x1f PRIVATE"])
        self.assertEqual(ci.safe_logs(fault, "mcp")["panics"],
                         {"runtime error: index out of range ":1,"internal/analysis/csv_live.go:77":1})
        self.assertEqual(ci.safe_logs(fault.replace("panic serving","PRIVATE"), "mcp")["panics"], {})
        self.assertEqual(ci.safe_logs('10.0.0.1 - - [x] host "POST /mcp HTTP/1.1" 502 157 0.001 "PRIVATE"', "gateway")["access"],
                         {"/mcp 502":1})
        row = '10.0.0.1 - - [x] host "GET /api/internal/v2/files/5e0c-PRIVATE/PRIVATE?q=PRIVATE HTTP/1.1" 401 251 0.001 "PRIVATE"'
        self.assertEqual(ci.safe_logs("\n".join([row,row,row.replace(" 401 "," 200 ")]), "gateway")["access"],
                         {"/api/internal/v2/files/*/* 401":2})
        self.assertIsNone(ci.safe_logs(line.replace("failed", "failed PRIVATE"), "mcp")["startupFailure"])

    def test_every_catalogue_wait_has_a_published_name(self):
        # A rehearsal that says only "still waiting" costs an hour for each guess.
        import ast
        from scripts.a5.diagnostics import MESSAGES
        tree = ast.parse((lab.REPO/"tools/site_profile/ontopia_check.py").read_text(encoding="utf-8"))
        waits = {call.args[-1].value for call in ast.walk(tree) if isinstance(call, ast.Call)
                 and isinstance(call.func, ast.Name) and call.func.id in ("wait_for", "PendingRelease", "TimeoutError")
                 and call.args and isinstance(call.args[-1], ast.Constant)}
        self.assertIn("ACK Onboarding", waits)
        self.assertEqual(waits-MESSAGES, set())

    def test_truststore_diagnostic_never_exports_options(self):
        import prova_ci as ci
        prefix = "NOTE: Picked up JDK_JAVA_OPTIONS: "
        path = "-Djavax.net.ssl.trustStore=/trust/cacerts"
        logs = ci.safe_logs(prefix + path + " -Dprivate=synthetic")
        self.assertEqual(logs["labTruststore"], dict(path=True, pkcs12=False, password=False))
        self.assertNotIn("synthetic", str(logs))
        self.assertEqual(ci.safe_logs(prefix + lab.access.java_truststore("/trust/cacerts"))["labTruststore"],
                         dict(path=True, pkcs12=True, password=True))
        self.assertIsNone(ci.safe_logs("WARN")["labTruststore"])
        raw = ("FATAL:  too many connections for role \"PRIVATE\"\nFATAL:  PRIVATE\nFATAL:  password authentication failed for user PRIVATE\n"
               "WARN STARTUP_CHECK name=DATABASE state=WAITING cause=PSQLException\nSTARTUP_CHECK name=IAM state=READY")
        logs = ci.safe_logs(raw)
        self.assertEqual(logs["refusals"], dict(ROLE_LIMIT=1, OTHER=1, PASSWORD=1))
        self.assertEqual(logs["checks"], ["DATABASE WAITING PSQLException", "IAM READY"])
        self.assertNotIn("PRIVATE", json.dumps(logs))
        raw = ("WARN row-model notification waiting event=PRIVATE cause=HTTP_503 attempts=5 next=PRIVATE\n"
               "WARN OntoPiA publication not ready cause=ONTOPIA_PIN_CHANGED next=PRIVATE\n"
               "WARN OntoPiA publication not ready cause=PRIVATE.host.example next=PRIVATE\n"
               "WARN row-model catalog not ready cause=private next=PRIVATE")
        logs = ci.safe_logs(raw, "semantic")
        self.assertEqual(logs["retries"], {"row-model notification waiting HTTP_503":1,
                                           "OntoPiA publication not ready ONTOPIA_PIN_CHANGED":1})
        self.assertNotIn("PRIVATE", json.dumps(logs))
        raw = ('{"message":"CSV_RUN_RESPONSE phase=CHECKING stage=CHECKING service=Ingestion/UDP status=409 code=SOURCE_REQUEST_REJECTED"}\n'
               'WARN CSV_RUN_HELD phase=CHECKING reason=CSV_INCOMPATIBLE action=CHECK_REFUSAL\n'
               'WARN CSV_RUN_HELD phase=CHECKING reason=private.host.example\nWARN CSV_RUN_HELD source=PRIVATE')
        logs = ci.safe_logs(raw, "onboarding")
        self.assertEqual(logs["steps"], {
            "CSV_RUN_RESPONSE phase=CHECKING stage=CHECKING service=Ingestion/UDP status=409 code=SOURCE_REQUEST_REJECTED":1,
            "CSV_RUN_HELD phase=CHECKING reason=CSV_INCOMPATIBLE":1, "CSV_RUN_HELD phase=CHECKING":1})
        self.assertNotIn("private", json.dumps(logs).lower())
        raw = ('{"level":"WARN","msg":"CSV_PUBLISHED_LINK_LOST","cause":"READ_ADMISSION_WAIT"}\n'
               'WARN CSV_PUBLISHED_LINK_LOST cause=ANSWER_SHAPE\nWARN CSV_PUBLISHED_LINK_LOST cause=Private.Value\n'
               'WARN csv worker entry ended reason="authorization denied"')
        logs = ci.safe_logs(raw, "mcp")
        self.assertEqual(logs["warnings"], {"CSV_PUBLISHED_LINK_LOST READ_ADMISSION_WAIT":1,
                                            "CSV_PUBLISHED_LINK_LOST ANSWER_SHAPE":1,
                                            "csv worker entry ended authorization denied":1})
        self.assertNotIn("Private", json.dumps(logs))
        storage = prefix + lab.access.java_truststore("/storage/truststore.p12")
        self.assertTrue(ci.safe_logs(storage, "udp")["labTruststore"]["path"])
        self.assertFalse(ci.safe_logs(storage, "ingestion")["labTruststore"]["path"])
        vm = prefix + "\nPicked up _JAVA_OPTIONS: " + lab.access.java_truststore("/storage/truststore.p12")
        self.assertEqual(ci.safe_logs(vm, "udp")["labTruststore"], dict(path=True, pkcs12=True, password=True))

    def test_hosted(self):
        source = (lab.REPO/".github/workflows/prova-generale.yml").read_text()
        self.assertIn("runs-on: ubuntu-24.04", source)
        self.assertNotRegex(source, "self-hosted|secrets[.]|environment:")
        steps = [source.index("name: "+name+"\n") for name in lab.STEPS]
        self.assertEqual(steps, sorted(steps))
        self.assertEqual(lab.STEPS[-6:], ["rinnova", "controlla", "percorso", "sentinelle", "estensioni", "spegni"])
        self.assertNotIn("operations simulate",source)
        simulation = source.index('bash "$STEP" finestra')
        self.assertLess(steps[-2], simulation)
        self.assertLess(simulation, steps[-1])

    def test_a_wait_names_its_code_and_never_a_path(self):
        with self.assertRaises(TimeoutError) as caught:
            lab.expect(dict(status="RETRY", reason="READINESS_NOT_UP"), "READY")
        for exc, line in ((caught.exception, "Motivo READINESS_NOT_UP"),
                          (TimeoutError(110, "timed out", "/private/x"), "Motivo Tempo di attesa esaurito"),
                          (OSError("/private/x"), "Motivo Errore di accesso alle risorse locali")):
            with patch("builtins.print") as said:
                lab.position(exc)
            self.assertEqual(said.call_args.args, ("Motivo", line[7:]))

    def test_readiness_keeps_fixed_codes_only(self):
        raw = b'{"status":"OUT_OF_SERVICE","db":{"details":{"IAM":"WAITING","url":"https://private.example","n":"Rossi"}}}'
        runtime = Mock(**{"inspect.return_value":{}, "process.return_value":True, "probe.return_value":(503, raw)})
        (self.root/"udp.json").write_text(json.dumps(dict(container="new-udp", readiness=dict(path="/r", functionsPath=None))))
        with patch.object(lab.instance, "Docker", return_value=runtime):
            self.assertEqual(lab.readiness(self.root, self.root),
                [dict(module="udp", process=True, path=dict(http=503, codes=["IAM=WAITING", "status=OUT_OF_SERVICE"]))])

    def test_readiness_names_failed_component_only(self):
        raw = b'{"status":"DOWN","components":{"db":{"status":"DOWN","details":{"secret":"PRIVATE"}},"readinessState":{"status":"UP"},"privateName":{"status":"DOWN"}}}'
        runtime = Mock(**{"inspect.return_value":{}, "process.return_value":True, "probe.return_value":(503, raw)})
        (self.root/"udp.json").write_text(json.dumps(dict(container="new-udp", readiness=dict(path="/r"))))
        with patch.object(lab.instance, "Docker", return_value=runtime):
            row, = lab.readiness(self.root, self.root)
        self.assertEqual(row["path"]["notReady"], ["db"])
        self.assertNotIn("private", str(row).lower())
        for component in ("startup", "discoveryFrame", "ingestionReadiness", "readinessState"):
            part = dict(status="OUT_OF_SERVICE", details=dict(reason="PRIVATE"))
            raw = json.dumps(dict(components={component:part})).encode()
            self.assertEqual(lab.health_diagnostic(503, raw)["notReady"], [component])
        raw = b'{"components":{"ingestionReadiness":{"status":"DOWN","details":{"reason":"INGESTION_IAM_UNAVAILABLE"}}}}'
        self.assertEqual(lab.health_diagnostic(503, raw)["notReady"], ["IAM", "ingestionReadiness"])

    def test_process_diagnostic_and_exact_java_command(self):
        from tools.module_release import docker, supervised_gate as gate, operation
        parent, child = self.root/"42", self.root/"57"
        (parent/"task/42").mkdir(parents=True)
        child.mkdir()
        (parent/"status").write_text(f"SigCgt: {gate.TERM:x}\n")
        (parent/"task/42/children").write_text("57")
        command = ["java", "-jar", "/app/app.jar"]
        actual = ["/opt/java/openjdk/bin/java", *command[1:]]
        doc = dict(Id="test", State=dict(Pid=42, Running=True), Config=dict(Entrypoint=gate.ENTRY))
        p = dict(gate=dict(command=command), container="test", readiness=dict(path="/r", acceptStatus=[200], jsonStatus="UP"))
        rt = docker.Docker(p)
        (parent/"cmdline").write_bytes(gate.command_line(gate.ENTRY + command))
        (child/"cmdline").write_bytes(gate.command_line(actual))
        (self.root/"udp.json").write_text(json.dumps(p))
        with patch.object(lab.instance, "Docker", return_value=rt), patch.object(rt, "inspect", return_value=doc), \
                patch.object(rt, "probe", return_value=(200, b'{"status":"UP"}')) as probe, \
                patch.object(docker, "Path", return_value=parent), patch.object(lab, "Path", return_value=parent), \
                patch.object(docker.os, "readlink", return_value=actual[0]), patch.object(operation, "snapshot", return_value="same"):
            self.assertIsNone(operation.ready_status(rt, doc, p["readiness"]))
            probe.assert_not_called()
            row, = lab.readiness(self.root, self.root)
            self.assertEqual(row["processFailure"], "JAVA_LAUNCHER_PATH")
            self.assertEqual(row["processDifference"], dict(argument=0, category="PATH"))
            for args, index, category in (
                (["java", "-Dprivate=PRIVATE", "-Dmore=PRIVATE", *command[1:]], 1, "EXTRA_OPTION"),
                (["java", command[2]], 1, "MISSING_OPTION"),
                (["java", "-jar", "/PRIVATE"], 2, "PATH"),
                (["java", "-PRIVATE", command[2]], 1, "OPTION"),
                (["/bin/sh", "-c", "PRIVATE"], 0, "SHELL"),
                (command + ["PRIVATE"], 3, "EXTRA_ARGUMENT"),
            ):
                with self.subTest(category=category):
                    (child/"cmdline").write_bytes(gate.command_line(args))
                    row, = lab.readiness(self.root, self.root)
                    self.assertFalse(row["process"])
                    self.assertEqual(row["processFailure"], "CHILD_COMMAND")
                    self.assertEqual(row["processDifference"], dict(argument=index, category=category))
                    self.assertNotIn("PRIVATE", str(row))
            p["gate"]["command"] = actual
            (parent/"cmdline").write_bytes(gate.command_line(gate.ENTRY + actual))
            (self.root/"udp.json").write_text(json.dumps(p))
            options = lab.access.java_truststore("/storage/PRIVATE").split()
            (child/"cmdline").write_bytes(gate.command_line([actual[0], *options, *actual[1:]]))
            for _ in range(2):
                self.assertIsNone(operation.ready_status(rt, doc, p["readiness"]))
                row, = lab.readiness(self.root, self.root)
                self.assertEqual(row["processFailure"], "CHILD_COMMAND")
                self.assertEqual(row["processDifference"], dict(argument=1, category="EXTRA_OPTION",
                                                                 optionGroup="TRUSTSTORE"))
                self.assertNotIn("PRIVATE", str(row))
            (child/"cmdline").write_bytes(gate.command_line(actual))
            self.assertEqual(operation.ready_status(rt, doc, p["readiness"]), 200)
            with patch.object(docker.os, "readlink", return_value="/other/java"):
                self.assertIsNone(operation.ready_status(rt, doc, p["readiness"]))
            (child/"cmdline").write_bytes(gate.command_line(actual + ["extra"]))
            self.assertIsNone(operation.ready_status(rt, doc, p["readiness"]))

    def test_chatbot_diagnostic_uses_installed_live_profile(self):
        for folder in ("created", "live"):
            (self.root/folder).mkdir()
            (self.root/folder/"mcp.json").write_text(json.dumps(dict(container=folder, readiness={})))
        runtime = Mock(**{"process.return_value": True})
        with patch.object(lab.instance, "Docker", return_value=runtime):
            self.assertEqual(lab.readiness(self.root, self.root/"created"), [dict(module="mcp", process=True)])
        runtime.inspect.assert_called_once_with("live")

    def test_m8_direct_launch(self):
        site = dict(access=dict(m8Ip="192.0.2.41", m8Host="batch.lab.test"), recovery=dict(m8=256),
                    postgres=dict(network="moduli"))
        with patch.object(lab.foundation, "load", return_value=dict(uid=11234, root="/m8")):
            args = lab.foundation.m8_args(site, "image", self.root)
        self.assertEqual(args[-2:], ["image", "analysis-batch"])
        self.assertEqual(args[args.index("--network")+1], "moduli")
        self.assertNotIn("--entrypoint", args)

    def test_measurement_excludes_wait(self):
        with patch.object(lab.time, "monotonic_ns", side_effect=[0, 9000000]), patch("builtins.print") as out:
            with lab.phase(18) as waits:
                waits[0] = 3000000
        out.assert_called_once_with("Misura", 18, 6, 3, flush=True)

    def test_download_and_public_logs(self):
        import prova_ci as ci
        self.assertEqual(ci.http_exit(425), 75)
        self.assertEqual(ci.http_exit(429), 75)
        self.assertEqual(ci.http_exit(502), 75)
        self.assertEqual(ci.http_exit(410), 2)
        logs = ci.safe_logs("ERROR Bearer synthetic\npassword=synthetic\n")
        self.assertEqual(logs["counts"], {"ERROR": 1})
        self.assertNotIn("synthetic", str(logs))
        with self.assertRaises(ValueError):
            ci.pin("udp", "a"*64, "b"*64)

    def test_position_names_our_code_and_hides_values(self):
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for reason in ("CI_PROVENANCE_CHANGED", "valore "+"a1"*20):
                try:
                    lab.require(False, reason)
                except ValueError as exc:
                    lab.position(exc)
        self.assertRegex(out.getvalue(), r"Posizione test_prova_generale\.py \d+ ValueError")
        self.assertIn("Motivo CI_PROVENANCE_CHANGED", out.getvalue())
        self.assertRegex(out.getvalue(), r"Dati non validi in test_prova_generale\.py .*test_position_names\w+ +riga \d+")
        self.assertNotIn("a1a1", out.getvalue())

    def test_download_resume(self):
        import prova_ci as ci
        self.enterContext(patch.object(ci, "CI", self.root))
        sha = lab.d213.sha(b"qualified")
        artifact = dict(name="image-1", id=2, expires_at="2027-01-01T00:00:00Z",
                        expired=False, digest="sha256:"+sha)
        request = self.enterContext(patch.object(ci, "request"))
        request.side_effect = lambda url, path: path.write_bytes(b"partial")
        with self.assertRaises(ValueError):
            ci.download("owner/repo", 1, artifact, "udp", None)
        self.assertFalse((self.root/"udp.zip").exists())
        request.side_effect = lambda url, path: path.write_bytes(b"qualified")
        for _ in range(2):
            ci.download("owner/repo", 1, artifact, "udp", sha)
        self.assertEqual(request.call_count, 2)
        with self.assertRaises(SystemExit) as caught:
            ci.download("owner/repo", 1, dict(artifact, expired=True), "udp", sha)
        self.assertEqual(caught.exception.code, 2)

    def test_iam_can_read_group_mount(self):
        import prova_iam
        from tools.site_profile import keycloak
        site = dict(iamHost="iam.lab.test", iamPort=8443, root=str(self.root/"new"), realm="lab",
                    recovery=dict(iam=2048), postgres=dict(container="lab-pg", network="lab"),
                    access=dict(certificates=dict(iam=dict(uid=1000))))
        (self.root/"new/clients").mkdir(parents=True)
        lab.save(self.root/"d213.json", dict(instanceReceipt={}))
        def prepared(site, peer, work, ip, image, admin, doc):
            return keycloak.arguments(site, ip, image, work/"keycloak.conf", work/"realm.json")
        self.enterContext(patch.object(keycloak, "prepare", side_effect=prepared))
        service = lab.Laboratory.__new__(lab.Laboratory)
        service.h = Mock(created=self.root, c=dict(iamKind="keycloak-ouf"),
                         cfg=dict(iam=dict(admin="lab", callback=prova_iam.RETURN)))
        service.s, service.root, service.work = site, self.root/"new", self.root
        service.ips, service.images = dict(iam="192.0.2.13"), dict(keycloak="image")
        service.realm = Mock(return_value={})
        service.start = Mock(side_effect=TimeoutError)
        with self.assertRaises(TimeoutError):
            service.iam(None)
        args = service.start.call_args.args[1]
        self.assertEqual(args[args.index("--group-add")+1], "1000")
        self.assertIn("--db=postgres", args)
        self.assertIn("--cache=local", args)
        self.assertNotIn("--env-file", args)

    def setUp(self):
        self.enterContext(patch.object(lab.os, "fchown", create=True))
        self.enterContext(patch.object(lab.os, "chown", create=True))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_collected_bytes_required_even_for_new_commit(self):
        import zipfile
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w"):
            pass
        for spec in lab.READERS.values():
            with self.assertRaisesRegex(ValueError, spec.main):
                lab.artifacts.reader_inventory(spec.module, raw.getvalue())
        with self.assertRaisesRegex(ValueError, "ouf-exposure"):
            lab.artifacts.gateway_inventory(dict(resources=[dict(kind="routes", id="route", body={})]))

    def test_catalogue_before_human_approval(self):
        from site_access import empty_catalogue
        empty_catalogue(b'<root xmlns:d="http://www.w3.org/ns/dcat#"><d:Catalog/></root>')
        for tag in ("dataset", "Dataset", "Distribution"):
            with self.assertRaises(ValueError):
                empty_catalogue(f'<root xmlns:d="http://www.w3.org/ns/dcat#"><d:Catalog/><d:{tag}/></root>'.encode())
        with self.assertRaises(ValueError):
            empty_catalogue(b"<html/>")

    def test_bad_zip_never_published(self):
        source = self.root / "artifact"
        source.write_bytes(b"bad")
        dest = self.root / "zip"
        with self.assertRaises(ValueError):
            lab.copy_pin(source, dest, lab.d213.sha(b"expected"))
        self.assertFalse(dest.exists())

    def test_same_bytes_or_refuse(self):
        dest = self.root / "pin"
        lab.put(dest, b"a")
        lab.put(dest, b"a")
        with self.assertRaises(ValueError):
            lab.put(dest, b"b")
        self.assertEqual(dest.read_bytes(), b"a")

    def test_resume_same_approval(self):
        from scripts.a5 import local_a2, services
        import prova_a2 as bench
        host = bench.Host.__new__(bench.Host)
        host.plan, host.work = "a"*64, self.root
        host.state = {"pending":"moduli"}
        host.inputs = {"routes":None}
        host.local = True
        self.enterContext(patch.object(services,"A2",self.root))
        directory = self.root/"state"/local_a2.number(host.plan,"semantic")
        directory.mkdir(parents=True)
        record = dict(module="semantic")
        pin = lab.contract.digest(record)
        path = directory/"plan"
        lab.save(path,dict(plan=record,planSha256=pin,status="PLANNED"))
        vote = self.root/"rilascio-semantic.sha256"
        calls = []
        def dispatch(owner,batch,flow):
            calls.append(flow)
            if not vote.exists():
                print("Custode locale, esaminare",path.as_posix(),"e depositare",pin,"in",vote.as_posix())
            raise TimeoutError
        flow = dict(next=dict(step="semantic",workflow="module-install.yml"))
        with patch.object(local_a2,"advance",side_effect=dispatch), patch.object(services,"private",lab.load), \
                patch.object(bench,"cut") as cut, patch.object(bench.custode,"request",
                return_value=("rilascio-semantic",path,pin)) as request, \
                patch.object(lab.machine.seed,"sync_directory"):
            request.side_effect = [("rilascio-semantic",path,pin),None,None]
            for _ in range(2):
                with self.assertRaises(TimeoutError):
                    host.next_job({}, flow=flow)
            self.assertEqual(calls, [flow]*3)
            self.assertEqual(vote.read_text().strip(),pin)
            cut.assert_not_called()
            with self.assertRaises(ValueError):
                bench.custode.approve(host,("rilascio-semantic",path,"b"*64))

    def test_profiles_use_a5_compile_and_window(self):
        import prova_a2 as bench
        from scripts.a5 import services
        host = bench.Host.__new__(bench.Host)
        host.work = self.root
        host.plan = "a"*64
        host.draft, host.created, host.live = (self.root/k for k in ("draft","created","live"))
        host.cfg = dict(policy="policy",site="site",a2Base="base",semanticService="lab_semantic",
                        sources=dict(onboarding="o",mcp="m",gateway="g"))
        draft = dict(ontopia={"frame":"bound"})
        host.draft.mkdir()
        lab.save(host.draft/"d213.json",draft)
        host.state = dict(done=dict(distinta=lab.contract.digest(draft)))
        with patch.object(lab.d213,"main",return_value=75) as main:
            for folder in (host.created,host.live):
                with self.assertRaises(TimeoutError):
                    host.compile(folder)
                args = main.call_args.args[0]
                self.assertEqual(args[args.index("--database-state")+1],str(services.A2/"state"))
                self.assertEqual(args[args.index("--a2-base")+1],"base" if folder==host.created else str(host.created/"a2.json"))
                self.assertEqual(main.call_args.kwargs["baseline_frame"],draft["ontopia"])
                self.assertTrue(main.call_args.kwargs["bench"])

    def test_resume_rechecks_the_draft_before_using_it(self):
        import prova_a2 as bench
        host = bench.Host.__new__(bench.Host)
        host.draft = self.root/"draft"
        host.state = {"done":{"distinta":lab.contract.digest({"id":"original"})}}
        with patch.object(host,"compile",return_value={"id":"changed"}) as compile:
            with self.assertRaises(ValueError):
                host.verify_draft()
            compile.assert_called_once_with(host.draft)

    def test_human_bootstrap_waits_for_review_and_checks_closure(self):
        import prova_a2 as bench
        host = bench.Host.__new__(bench.Host)
        host.work, host.step, host.created = self.root,"permessi", self.root/"created"
        def synthetic(owner, initial):
            if not (host.work/"pubblica.review.json").exists():
                lab.save(host.work/"pubblica.review.json", {"installation":"one"})
                raise TimeoutError
            (host.work/"human-bootstrap.sha256").write_text("f"*64)
        with patch.object(bench.custode,"calculate",return_value="f"*64) as pin, \
                patch.object(bench.custode.machine,"checked_file",return_value=True), \
                patch.object(bench.custode,"humans",side_effect=synthetic) as vote, \
                patch.object(lab.services.Host,"authorization") as verify:
            host.authorization(False)
            host.authorization(False)
            pin.assert_called_with(host, "human-bootstrap",host.created/"authorization.json")
            self.assertEqual(vote.call_count,2)
            self.assertEqual(verify.call_count,2)

    def test_foreign_container_never_stopped(self):
        with patch.object(lab, "docker", return_value="") as docker:
            lab.stop_label("ouf.lab=abc")
        self.assertEqual(docker.call_count, 1)
        self.assertIn("label=ouf.lab=abc", docker.call_args.args)

    def test_wrong_lab(self):
        with self.assertRaises(ValueError):
            lab.lab_root("../bank")

    def test_compose(self):
        from unittest.mock import patch
        from tools.site_profile import postgres
        size = patch.object(postgres, "resources", return_value=(16384, 4))
        size.start()
        self.addCleanup(size.stop)
        import hashlib
        import json
        import shutil
        import sys
        import zipfile
        sys.path.insert(0, str(lab.HERE.parent))
        try:
            from test_site_access import synthetic
            from test_a5_consegna import publisher
            from test_site_generation import SQL_INVENTORY
        finally:
            sys.path.pop(0)
        from tools.site_profile import authorization, continuity, endpoints, evidence
        source = self.root/"input"
        source.mkdir()
        site = synthetic(source, certificates=True)
        root = self.root/"ouf-lab-abc"
        root.mkdir()
        data = site["access"]
        data["gateway"] = publisher(source, site)
        image = "sha256:"+"b"*64
        cfg = dict(modules={}, gateway=data["gateway"], sources=dict.fromkeys((*lab.MODULES,"gateway"),str(source)),
                   postgres=image, keycloak=image, apisix=image, control=image, controlHandlers=[], etcd=image, m8=image, snapshot=str(source),
                   applications=dict(onboarding="Onboarding",udp="Udp"))
        for name, row in {**site["modules"],"gateway":data["gateway"]}.items():
            ci = row["ci"]
            shutil.copyfile(source/(ci["zipSha256"]+".zip"), source/(name+".zip"))
            if name != "gateway":
                cfg["modules"][name] = dict(ci=ci,memoryMiB=lab.first_site.publisher_template()[0][name]["memoryMiB"])
        mcp = site["modules"]["mcp"]
        cfg["modules"]["mcp"]["evidenceSha256"] = mcp["evidenceSha256"]
        shutil.copyfile(source/(mcp["evidenceSha256"]+".zip"),source/"evidence.zip")
        matrix = source/"contracts/ouf.codelist-exchange.v1/routes.json"
        matrix.parent.mkdir(parents=True)
        shutil.copyfile(source/(data["exchangeSha256"]+".json"),matrix)
        lab.save(source/"policy.json",{})
        from tools.module_release import bootstrap
        self.enterContext(patch.object(bootstrap, "MCP_INVENTORIES", {42: SQL_INVENTORY}))
        commits = iter([cfg["modules"][k]["ci"]["sourceCommit"] for k in lab.MODULES]+
                       [data["gateway"]["ci"]["sourceCommit"]])
        self.enterContext(patch.object(lab,"run",side_effect=lambda *a,**kw: next(commits) if "rev-parse" in a else ""))
        (source/"csv_binding.go").write_text("const maxColumns = 1024")
        (source/"RowModelRemoteConfiguration.java").write_text("int maxColumns = 1024;")
        def inventory(module, content, mains, *, quarantine=False, live=False):
            # Synthetic migration jars have no Java bytecode. The bytecode parser is tested in test_a5_evidence.
            found = set()
            for p in evidence.PROFILES.values():
                if p.module == module:
                    mains[module] = "example."+p.main
                    found.add((p.role, "POST", p.endpoint))
            return found
        self.enterContext(patch.object(endpoints, "inventory", side_effect=inventory))
        with patch.object(lab, "typed_columns") as width:
            lab.collect(root,source,cfg)
            width.assert_called_once()
        inbox = root/"new/inbox"
        proof = mcp["schemaProofSha256"]+".json"
        shutil.copyfile(source/proof,inbox/proof)
        def certs(root, generated, uid):
            for name in site["files"]:
                shutil.copyfile(source/name,inbox/name)
            generated.update(files=site["files"])
            lab.certificate_inputs(generated, uid)
        def engine(*args):
            if args[0]=="image":
                return args[-1]
            if args[0]=="volume":
                return "abc"
            return image if args[0]=="inspect" else "999"
        self.enterContext(patch.object(lab,"network",side_effect=lambda name,*a:hashlib.sha256(name.encode()).hexdigest()))
        for name, value in dict(schema_proof=mcp["schemaProofSha256"]).items():
            self.enterContext(patch.object(lab,name,return_value=value))
        self.enterContext(patch.object(lab,"docker",side_effect=engine))
        self.enterContext(patch.object(lab.sea.g, "docker", return_value=""))
        self.enterContext(patch.object(lab,"certificates",side_effect=certs))
        self.enterContext(patch.object(lab.instance,"system_id",return_value="81"))
        self.enterContext(patch.object(lab.instance.Docker,"load"))
        self.enterContext(patch.object(lab.sea,"jdk_profile",side_effect=lambda image,*a:dict(image=image,java="/jdk/java",
             keytool="/jdk/keytool",cacerts="/jdk/cacerts",keytoolSha256="a"*64,cacertsSha256="b"*64,trustedEntries=10)))
        mirror=root/"mirror"
        mirror.mkdir()
        self.enterContext(patch.object(lab.ontopia,"stage",return_value=mirror))
        self.enterContext(patch.object(lab.os,"chown",create=True))
        generated = lab.prepare(root,cfg,"ouf.lab=abc")
        self.assertEqual(generated,lab.load(inbox/"sito.json"))
        a = generated["access"]
        self.assertTrue(a["openData"]["includeTerritorial"])
        example = lab.REPO/"profiles/row-model/open-data-settings.example.json"
        self.assertFalse(lab.load(example)["openData"]["includeTerritorial"])
        # Only the external module catalogues and the Go sources are absent.
        def permissions(site, *sources):
            clients = site["access"]["clients"]
            caps = {cap for _,cap,*_ in authorization.BASE + authorization.STABLE}
            caps.update(cap for _,_,cap in authorization.DRAFT + authorization.EXECUTION)
            return site, dict(bootstrap={}, issuer=lab.access.origins(site)["issuer"],
                              tenant=site["tenant"], clients=clients, iamKind="keycloak-ouf",
                              roles=site["authorization"]["roles"],
                              registrations=[dict(descriptor=dict(capabilityId=k, requiredScope=k))
                                             for k in sorted(caps)])
        self.enterContext(patch.object(authorization, "prepare", side_effect=permissions))
        self.enterContext(patch.object(authorization, "check_exchange"))
        self.enterContext(patch.object(continuity, "check"))
        self.assertEqual(lab.load(source/"control-endpoints.json"), dict(image=image, endpoints=[]))
        a["catalogHash"]=data["catalogHash"]
        self.assertNotIn("semanticR3", generated)
        out=root/"out"
        out.mkdir()
        # Model the absolute Linux destination independently of the temporary host directory.
        for path, target in ((root, "/var/lib/"+root.name), (lab.REPO, "/srv/deploy")):
            generated = json.loads(json.dumps(generated).replace(json.dumps(str(path))[1:-1],target)
                                   .replace("\\\\","/"))
        package_image = lab.contract.package
        def temurin(*args, **kwargs):
            result = package_image(*args, **kwargs)
            if "image_defaults" in kwargs:
                kwargs["image_defaults"].setdefault("Env", []).append("JAVA_HOME=/opt/java/openjdk")
            return result
        with patch.object(lab.contract, "package", side_effect=temurin):
            batch=lab.d213.build(generated,inbox,out,(source,source,source))
        for role in ("udp", "ingestion"):
            self.assertEqual(batch["modules"][role]["gate"]["command"],
                             ["/opt/java/openjdk/bin/java", "-jar", "/app/app.jar"])
        for role in ("semantic", "ingestion", "udp"):
            props = (out/(role+".properties")).read_text().splitlines()
            base = "spring.ssl.bundle.pem.ingresso."
            self.assertIn(base + f"keystore.certificate=file:/config/{role}.pem", props)
            self.assertIn(base + f"keystore.private-key=file:/config/{role}.key", props)
            self.assertIn(base + "reload-on-update=true", props)
        self.assertIn("ouf.udp.open-data.catalog-territorial=true", (out/"udp.properties").read_text())
        self.assertEqual("DRAFT",batch["status"])
        rows = lab.load(out/"tls.json")["rows"]
        self.assertEqual(rows["gateway"]["verify"], "mcp")
        self.assertEqual(rows["gateway"]["names"], [a["privateHost"], a["exchangeHost"]])
        docker = lab.load(out/"tls.json")["inventory"]["docker"]
        self.assertEqual(docker["gateway"], dict(name=root.name+"-gateway", port=8443, mount="/lab"))
        self.assertEqual(docker["mcp"]["command"], ["/usr/local/bin/ouf-mcp", "server"])
        self.assertEqual(docker["mcp"]["mount"], "/config")
        self.assertEqual(docker["mcp"]["journal"], batch["modules"]["mcp"]["journal"])
        self.assertEqual(rows["mcp"]["files"][0]["uid"], 10005)
        units = lab.tls_units(batch["access"]["files"], rows)
        self.assertIn("ouf-certificati-storage.service", units)
        self.assertIn("ouf-certificati.timer", units)
        self.assertFalse(any("r3" in unit or "tokens-" in unit for unit in units))
        self.assertEqual(lab.delegates(rows), {"storage":"storage-ca"})
        self.assertEqual(batch["modules"]["semantic"]["gate"]["command"], ["/opt/java/openjdk/bin/java", "-jar", "/app/application.jar"])
        self.assertEqual(set(batch["readers"]), set(evidence.PROFILES))
        self.assertTrue(lab.load(out/"tls.json")["inventory"]["iamPostgres"])
        hba = lab.instance.hba_rules(batch["instance"])
        self.assertIn('hostssl "ouf_iam" "ouf_keycloak"', hba)
        self.assertNotIn("hostssl all all", hba)
        addresses = set(lab.addresses(generated).values())
        self.assertNotIn(a["control"]["ip"], addresses)
        for role, reader in batch["readers"].items():
            self.assertNotIn(reader["ip"], addresses)
            self.assertEqual(rows[role]["adapter"], "internal")
            self.assertEqual(docker[role]["name"], reader["container"])
            module = reader["module"]
            line, = [line for line in hba.splitlines() if '"evidence_'+module+'"' in line]
            self.assertEqual(line, f'hostssl "new_{module}" "evidence_{module}" {reader["ip"]}/32 scram-sha-256')
            self.assertIn(lab.access.origins(generated)["services"]+"/internal/", (out/(role+".properties")).read_text())
        self.assertEqual(14, sum(row["adapter"] == "internal" for row in rows.values()))
        producers = lab.foundation.token_units(batch["access"]["files"])
        for role in lab.READERS:
            self.assertIn(f"ouf-{root.name}-tokens-{role}.timer", producers)
        lab.save(out/"d213.json", batch)
        self.check_publication(root, generated, cfg, out)

        for role, value in a["pins"].items():
            self.assertEqual(value, hashlib.sha256(rows[role]["uri"].encode("ascii")).hexdigest())
        self.assertEqual(5,len(batch["modules"]))
        renewal = generated["access"]["storage"]["renewal"]
        self.assertGreater(renewal["caThresholdDays"], renewal["leafDays"])

    def test_kill_caller_after_durable_pending(self):
        import shutil
        import sys
        from scripts.a5 import local_a2
        lib = self.root/"lib"
        lib.mkdir()
        for module in ("store","mandate"):
            shutil.copyfile(lab.REPO/"tools/privileged_executor"/(module+".py"),lib/(module+".py"))
        run = local_a2.number("a"*64,"apertura")
        folder = self.root/"state"/run
        folder.mkdir(parents=True)
        plan = dict(stage="APERTO")
        for name,value in (("gateway.plan",plan),("gateway.snapshot",plan),("approvals",["apply"])):
            lab.save(folder/name,value)
        (self.root/"rilascio-apertura.sha256").write_text(lab.contract.digest(plan))
        program = """
import os,sys
from pathlib import Path
from types import SimpleNamespace
root,repo = map(Path,sys.argv[1:])
sys.path[:0] = [str(root/"lib"),str(repo),str(repo/"tests/integration"),str(repo/"tools"),str(repo/"tools/privileged_executor")]
import prova_a2 as bench
import store
if os.name != "posix":
    store.sync_dir = lambda path: None
elif os.geteuid() != 0:
    os.fchown = lambda *args: None
bench.services.A2 = root
host = SimpleNamespace(work=root,plan="a"*64)
run = bench.local_a2.number(host.plan,"apertura")
head = root/"state/gateway-head"
with bench.observe(host,"apertura"):
    if not head.exists():
        store.save(head,dict(phase="apply",status="PENDING",run=run),replace=True)
        raise AssertionError("caller survived")
    assert bench.load(head) == dict(phase="apply",status="PENDING",run=run)
    store.save(head,dict(status="APPLIED",run=run),replace=True)
    bench.verify_cut(host,"apertura")
"""
        for expected in (76,0):
            result = subprocess.run([sys.executable,"-I","-B","-c",program,self.root,lab.REPO],
                                    timeout=30,capture_output=True)
            self.assertEqual(result.returncode,expected,result.stderr.decode())
            self.assertEqual(lab.load(folder/"approvals"),["apply"])

    def test_catalogue_does_not_recalculate_reference(self):
        draft = self.root/"draft"
        draft.mkdir()
        (draft/"semantic.properties").write_bytes(b"synthetic")
        lab.save(draft/"d213.json",dict(ontopia=dict(phase="BASE",frame="a"*64,
            propertiesSha256=lab.d213.sha(b"synthetic"))))
        with patch.object(lab.ontopia,"calculate",side_effect=AssertionError):
            lab.catalog_binding(self.root)
            (draft/"semantic.properties").write_bytes(b"different")
            with self.assertRaises(ValueError):
                lab.catalog_binding(self.root)

    def test_memory_uses_site_limits_when_possible(self):
        from tools.site_profile import minima, recovery
        modules = lab.first_site.publisher_template()[0]
        for live in (False,True):
            available = minima.minimum_mib(caddy=False,live=live)
            self.assertEqual(lab.memory_profile(modules,available,live), (modules,recovery.DEFAULTS))
            selected, limits = lab.memory_profile(modules,available-1,live)
            self.assertEqual(selected,modules)
            self.assertEqual(limits["reserveMiB"],minima.BENCH_RESERVE)
        selected, limits = lab.memory_profile(modules,14500,True)
        self.assertEqual(selected["ingestion"]["memoryMiB"],minima.BENCH["ingestion"])
        self.assertEqual(limits["iam"],recovery.DEFAULTS["iam"])

    def test_audit_uses_same_memory_contract_as_generation(self):
        from tools.site_profile import minima
        size = minima.BENCH["semantic"] << 20
        host = minima.protections.host("semantic",size)
        src = Mock(bench=True,batch=dict(recovery=dict(services=dict(semantic=dict(memoryBytes=size))),
                                      readers={},modules={},instance={}))
        src.service.return_value = json.dumps([host,"image",[],True])
        with patch.object(minima,"inventory"), patch.object(minima,"applications"):
            self.assertEqual(minima.installed(src),1)
            src.bench = False
            with self.assertRaises(ValueError):
                minima.installed(src)

    def test_synthetic_session_only_confirms_the_human_card(self):
        from prova_iam import Lab
        session = Lab.__new__(Lab)
        session.admin = session.send = Mock()
        for op in ("CLOSE_BOOTSTRAP_SESSION","REMOVE_TEMPORARY_SCOPE","REGISTER","CREATE_DRAFT","HUMAN_PUBLISH"):
            with self.assertRaises(ValueError):
                session.execute(dict(action=op),{})
        session.send.assert_not_called()

    def test_stops_only_receipted_processes_and_requires_new_start(self):
        import prova_a2 as bench
        from scripts.a5 import local_a2, services
        state = self.root/"state"
        state.mkdir()
        host = Mock(work=self.root,plan="a"*64,created=self.root,live=self.root)
        host.state = {"done":{"gateway":"b"*64}}
        lab.save(self.root/"d213.json",{})
        self.enterContext(patch.object(services,"A2",self.root))
        exit_ = self.enterContext(patch.object(os,"_exit",side_effect=SystemExit))
        proof = self.enterContext(patch.object(bench.window,"install_receipt"))
        native = self.enterContext(patch.object(bench.window,"native_ready"))
        for name in ("gateway","onboarding","semantic","udp","mcp"):
            role = "banche" if name=="gateway" else name
            run = local_a2.number(host.plan,role)
            folder = state/run
            folder.mkdir()
            plan = dict(module=role,gateway=dict(generation=dict(cid="b"*64)))
            pin = lab.contract.digest(plan)
            ready = dict(status="READY",cid="b"*64,planSha256=pin)
            lab.save(folder/"plan",plan if role=="banche" else dict(plan=plan))
            lab.save(folder/"approvals",[])
            lab.save(folder/"apply.result",ready)
            (host.work/("rilascio-"+role+".sha256")).write_text(pin)
            native.return_value = ready
            proof.return_value = None if role=="udp" else ready
            host.docker.reset_mock()
            host.docker.return_value = "true old"
            with self.assertRaises(SystemExit):
                bench.cut(host,name)
            self.assertEqual(host.docker.call_args.args,("stop","--time","40","b"*64))
            if role!="banche":
                lab.save(state/("module-"+role+".installed"),dict(run=run))
                proof.return_value = ready
            with self.assertRaises(ValueError):
                bench.verify_cut(host,name)
            host.docker.return_value = "true new"
            bench.verify_cut(host,name)
        self.assertEqual(exit_.call_count,5)
        self.assertEqual([c.args for c in host.health.call_args_list],[(0,),(2,)])
        native.assert_called_once()

    def test_exact_dispatch_interruptions(self):
        import prova_a2 as bench
        from scripts.a5 import local_a2, services
        state = self.root/"state"
        host = Mock(plan="a"*64)
        run = local_a2.number(host.plan,"apertura")
        with patch.object(services,"A2",self.root), patch.object(bench,"cut") as cut:
            def observe(event,path,value):
                frame = Mock(f_locals=dict(path=path,value=value))
                frame.f_code.co_name = "save"
                frame.f_code.co_filename = str(self.root/"lib/store.py")
                bench.interrupt(host,event,frame)
            pending = dict(phase="apply",run=run,status="PENDING")
            observe("call",state/"gateway-head",pending)
            observe("return",state/"gateway-head",dict(pending,run="1"))
            observe("return",state/"gateway-head",dict(pending,status="APPLIED"))
            observe("return",state/"module-udp.installed",{})
            cut.assert_not_called()
            observe("return",state/"gateway-head",pending)
            cut.assert_called_once_with(host,"apertura")
            observe("call",state/"module-udp.installed",dict(run=local_a2.number(host.plan,"udp")))
            cut.assert_called_with(host,"udp")

    def test_pending_requires_original_plan_and_single_approval(self):
        import prova_a2 as bench
        from scripts.a5 import local_a2, services
        host = Mock(plan="a"*64,work=self.root)
        run = local_a2.number(host.plan,"apertura")
        state = self.root/"state"
        folder = state/run
        folder.mkdir(parents=True)
        plan = dict(stage="APERTO")
        pin = lab.contract.digest(plan)
        lab.save(folder/"gateway.plan",plan)
        lab.save(folder/"gateway.snapshot",plan)
        lab.save(folder/"approvals",["apply"])
        lab.save(state/"gateway-head",dict(phase="apply",run=run,status="PENDING"))
        (self.root/"rilascio-apertura.sha256").write_text(pin)
        with patch.object(services,"A2",self.root), patch.object(os,"_exit",side_effect=SystemExit) as exit_:
            with self.assertRaises(SystemExit):
                bench.cut(host,"apertura")
            exit_.assert_called_once_with(76)
            (folder/"approvals").write_text("[]")
            with self.assertRaises(ValueError):
                bench.verify_cut(host,"apertura")
            (folder/"approvals").write_text('["apply"]')
            (folder/"gateway.plan").write_text("{}")
            with self.assertRaises(ValueError):
                bench.verify_cut(host,"apertura")

    def check_publication(self, root, site, cfg, out):
        import sys
        from tools.site_profile import keycloak
        with patch.object(lab.services,"run",return_value="a"*40):
            endpoint = lab.Laboratory(root, site, cfg, "ouf.lab=abc")
        self.assertEqual(endpoint.h.c["iamKind"], "keycloak-ouf")
        endpoint.h.created.mkdir()
        peer = dict(postgresCid="pg")
        lab.save(endpoint.h.created/"d213.json", dict(instanceReceipt=peer))
        with patch.object(endpoint, "realm", return_value={}), patch.object(endpoint, "start", return_value="iam"), \
                patch.object(lab.endpoints, "issuer_key", return_value=b"fixture"), \
                patch.object(keycloak, "prepare", return_value=[]), patch.object(keycloak, "verify") as verify:
            self.assertEqual(endpoint.iam(None), "iam")
            verify.assert_called_once_with(site, peer)

        # Check the contract on the generated bundle, without a second publisher.
        tools = lab.REPO/"tools"
        with patch.object(sys, "path", [str(tools/"privileged_executor"), str(tools), *sys.path]):
            from gateway_operation import chatbot_routes
        for stage in ("AVVIO","APERTO"):
            bundle = lab.load(out/"gateway.json")
            chatbot_routes(bundle, endpoint.h.a2["gateway"]["values"], stage)
            rows = bundle["resources"]
            # The live catalog is confirmed through these routes, between the two stages.
            self.assertEqual({r["body"]["status"] for r in rows if r["id"] in ("row-model-catalog","row-model-catalog-changed")},{1})
            public = {row["id"] for row in lab.foundation.ingress_rows(site,rows,stage=stage)}
            self.assertEqual("public-open-data" in public,stage=="APERTO")
            self.assertEqual("public-open-data-object-refusal" in public,stage=="APERTO")
            self.assertFalse(any(name.startswith("row-model-csv-version-") for name in public))
            self.assertFalse(public & {"row-model-destinations","row-model-destination-selection"})
            for role in lab.READERS:
                readers = [r["body"] for r in rows if r["body"].get("upstream",{}).get("nodes",[{}])[0].get("host")
                           == site["access"]["installationId"]+"-"+role]
                self.assertTrue(readers)
                for reader in readers:
                    self.assertEqual(reader["labels"]["ouf-exposure"],"internal")
                    self.assertEqual(reader["status"],int(stage=="APERTO"))

    @unittest.skipIf(lab.os.name == "nt", "Permessi Linux")
    def test_code_readable_by_issuer(self):
        from tools.cert_autorenew import adapters
        home = self.root/"home"
        program = Path("tools/cert_autorenew/issue.py")
        (home/program).parent.mkdir(parents=True)
        (home/program).write_text("pass")
        (home/program).chmod(0o600)
        home.chmod(0o700)
        self.assertTrue(adapters.closed_to_issuer(home/program))
        self.root.chmod(0o711)
        target = self.root/"code"
        lab.install_code(target, home)
        lab.install_code(target, home)
        # Ancestors of the test directory belong to the runner, never chmod them.
        for parent in (target, (target/program).parent, (target/program).parent.parent):
            self.assertTrue(parent.stat().st_mode & 0o001)
        self.assertTrue((target/program).stat().st_mode & 0o004)
        self.assertEqual(adapters.closed_to_issuer(target/program),
                         any(not p.stat().st_mode & 0o001 for p in self.root.parents))

    def test_journal_times(self):
        journal = self.root/"giornale.json"
        journal.write_text('{"last":1.5,"items":{"mcp":{"phase":"LIVE","started":1.25}}}')
        with patch.object(lab, "Path") as path:
            path.return_value.__truediv__.return_value.__truediv__.return_value = journal
            self.assertEqual("LIVE", lab.transaction(self.root, "mcp")["phase"])
            self.assertEqual({}, lab.transaction(self.root, "udp"))

    def test_reader_renewal_binds_both_trust_files(self):
        from tools.cert_autorenew import runtime
        for role in lab.READERS:
            app = dict(mount="/config")
            table = dict(inventory=dict(root=str(self.root), docker={role:app}, caSha256=lab.d213.sha(b"ca")),
                         rows={role:{}})
            with patch.object(runtime, "inspect", return_value=("cid", 12, None, {"/config":str(self.root/role)})), \
                    patch.object(runtime, "read", return_value=b"ca"), patch.object(runtime, "docker", return_value="[0,0,12]"), \
                    patch.object(runtime.ack, "epoch") as epoch:
                runtime.sample(table, role, trust_only=True)
            files = epoch.call_args.args[2]
            self.assertIn((self.root/"ca.pem", "/home/ouf/.postgresql/root.crt"), files)
            self.assertIn((self.root/"truststore", "/trust/cacerts"), files)

    def test_rotate_resume(self):
        from contextlib import nullcontext
        from tools.cert_autorenew import identity, manager, runtime
        (self.root/"new").mkdir()
        rows = {r:dict(adapter="internal", certificate=r) for r in ("mcp", "postgres", "iam", *lab.READERS)}
        lab.save(self.root/"new/tls.json", dict(rows=rows, inventory=dict(iamPostgres=True)))
        leaves = dict.fromkeys(rows, "first")
        states = {r:dict(phase=manager.DONE, initial=True, result="RINNOVATO") for r in rows}
        calls = []
        def change(root, role, *args, returning=False):
            calls.append(role)
            previous = leaves[role]
            self.assertEqual(returning, previous == "next")
            if role == "postgres" and calls.count(role) == 1:
                raise TimeoutError
            if not returning:
                leaves[role] = "next"
            else:
                leaves[role] = states[role]["old"]
            states[role] = dict(phase=manager.DONE, old="first", new="next",
                                result="RITORNO" if returning else "RINNOVATO")
            return states[role]
        self.enterContext(patch.object(lab, "transaction", side_effect=lambda root, role:states[role]))
        self.enterContext(patch.object(lab, "certificate_command", side_effect=change))
        self.enterContext(patch.object(lab, "measure", side_effect=lambda table, role, entry:nullcontext(entry.update(seconds=0.25))))
        self.enterContext(patch.object(identity, "fingerprint", side_effect=lambda path:leaves[path.name]))
        self.enterContext(patch.object(runtime, "ready", side_effect=lambda table, role, seconds:leaves[role]))
        with self.assertRaises(TimeoutError):
            lab.rotate(self.root)
        lab.rotate(self.root)
        lab.rotate(self.root)
        expected = sorted(rows)
        expected.insert(expected.index("postgres"), "postgres")
        self.assertEqual(calls, [*expected, "postgres"])
        self.assertEqual(leaves, dict(dict.fromkeys(rows, "next"), postgres="first"))
        self.assertTrue(all(entry["done"] for entry in json.loads((self.root/"rinnova.json").read_bytes()).values()))

    def test_gateway_values_are_derived(self):
        params = lab.gateway_defaults({"gateway.rateLimits.api.count","gateway.rateLimits.api.key",
            "gateway.semanticReadOwnerKeyEnv","gateway.rowModel.exchangeHost"})
        self.assertIsInstance(params["gateway.rateLimits.api.count"], int)
        self.assertEqual("READ_OWNER_KEY",params["gateway.semanticReadOwnerKeyEnv"])
        self.assertNotIn("gateway.rowModel.exchangeHost",params)

    def test_lab_iam_only_planned_scopes(self):
        from prova_iam import RETURN, step
        clients = dict(human="chatbot", identity="users", onboarding="onboarding", ths="ths")
        observed = {"client/chatbot/flow":"authorization_code"}
        site = dict(tenant="lab", realm="lab", access=dict(observation=dict(facts=observed)))
        scopes = dict(human=["mcp.connect"], onboarding=["ouf.x"], ths=["profile"])
        issuer = "https://iam.lab.test/realms/lab"
        delta = lab.access.plan.csv_additions("keycloak-ouf",issuer,dict(issuer=issuer,facts=observed),
            clients,{k:set(v) for k,v in scopes.items()},"api","lab","https://api.lab.test/return")
        lab.save(self.root/"iam-additions.json",delta)
        endpoint = dict(uri="/mcp", plugins={"openid-connect": dict(scope="mcp.connect")})
        lab.save(self.root/"gateway.json", dict(resources=[dict(kind="routes", id="public-mcp-endpoint", body=endpoint)]))
        plan = dict(tenant="lab", audience="api",clients=clients,roles=dict(amministratore="admin-lab"),
                    scopes=scopes,iamAfterAccess=dict(additions=[]))
        lab.save(self.root/"authorization.json",plan)
        result = lab.foundation.realm(site,self.root,lambda k:"synthetic", RETURN)
        rows = {r["clientId"]:r for r in result["clients"]}
        self.assertEqual(["mcp.connect"],rows["chatbot"]["optionalClientScopes"])
        self.assertEqual(["profile",step.BOOT],rows["ths"]["optionalClientScopes"])
        self.assertEqual(["ouf.x"],rows["onboarding"]["optionalClientScopes"])
        self.assertFalse(any(c["directAccessGrantsEnabled"] for c in rows.values()))
        self.assertEqual(["service-account-users"],[u["username"] for u in result["users"] if u.get("clientRoles")])
        self.assertFalse(rows["users"]["fullScopeAllowed"])
        self.assertEqual(result["clientScopeMappings"], {
            "realm-management":[dict(client="users", roles=["view-users"])]})
        mappers = [(name,m["config"]) for name,c in rows.items() for m in c.get("protocolMappers",[])
                   if m["protocolMapper"] == "oidc-usermodel-client-role-mapper"]
        (name, config), = mappers
        self.assertEqual((name, config["usermodel.clientRoleMapping.clientId"]), ("users", "realm-management"))
        self.assertEqual(config["claim.name"], "resource_access.realm-management.roles")
        self.assertEqual(config["access.token.claim"], "true")

    def test_retry_held_io_and_refuse_acl(self):
        with self.assertRaises(TimeoutError):
            lab.expect(dict(status="HELD",reason="ENGINE_REQUEST_FAILED"), "READY")
        with self.assertRaises(ValueError):
            lab.expect(dict(status="HELD",reason="BOOTSTRAP_ACL_CHANGED"), "READY")

    def test_disconnect_observer_on_interruption(self):
        from scripts.a5 import lettura
        batch = dict(instanceReceipt={}, receipts={})
        lab.save(self.root/"d213.json", batch)
        with patch.object(lettura, "service", return_value=contextlib.nullcontext()) as service:
            with self.assertRaises(TimeoutError), lab.reader(self.root,self.root,"semantic"):
                raise TimeoutError
            service.assert_called_once_with(self.root/"new", batch, "semantic", "lab_semantic")
        self.assertFalse((self.root/"semantic.conf").exists())

    def test_live_capacity_checks_every_role(self):
        from tools.module_release.pg_capacity import CONNECTIONS
        clients = {k:["db","role_"+k] for k in CONNECTIONS if not k.startswith("evidence_")}
        evidence = {k:"evidence_"+k for k in ("udp","ingestion")}
        peer = dict(databaseRoles=clients, evidenceRoles=evidence)
        limits = {clients[k][1] if k in clients else k:v for k,v in CONNECTIONS.items()}
        with patch.object(lab,"lab_query",return_value=json.dumps(limits)) as query:
            lab.connection_limits(self.root, peer)
            self.assertIn("rolconnlimit", query.call_args.args[-1])
            for role in limits:
                query.return_value = json.dumps(dict(limits, **{role:-1}))
                with self.assertRaises(ValueError):
                    lab.connection_limits(self.root, peer)

    def test_read_only_audit_propagates_exit(self):
        from tools.collaudo import report
        cases = ((0,None,report.OK,""),(2,ValueError,report.BAD,"rotta assente"),
                 (3,ValueError,report.UNKNOWN,report.INCOMPLETE),(75,TimeoutError,report.UNKNOWN,report.WAIT))
        with patch("tools.collaudo.main.run") as run:
            for code, error, status, why in cases:
                rows = report.Report("leggi")
                rows.compare(1,"ruoli",True,"")
                rows.limit(8,"accesso umano","non eseguito in sola lettura")
                rows.add(2,"rotta 7",status,why)
                run.return_value = rows.result()
                self.assertEqual(run.return_value["codice"],code)
                with contextlib.redirect_stdout(io.StringIO()) as out, \
                     self.assertRaises(error) if error else contextlib.nullcontext():
                    lab.collaudo(self.root)
                run.assert_called_with(self.root,"leggi",bench=True)
                # prova_step.sh publishes only these lines, so each fault must name its check and cause.
                told = [x for x in out.getvalue().splitlines() if x.startswith("Motivo collaudo")]
                self.assertEqual(told,["Motivo collaudo Rotte rotta 7 "+status+" "+why.replace(",", " ")] if error else [])

    def test_independent_lot_binds_practice_and_live_batch(self):
        from tools.collaudo.report import Report
        from prova_percorso import application_receipt
        src = Mock(batch={"site":"one"})
        practice = "12345678-1234-1234-1234-123456789abc"
        lot = ("source","pub","12345678-1234-1234-1234-123456789def",1,"sha256:"+"a"*64,2)
        receipt = application_receipt(src.batch, practice, lot)
        src.application.return_value = receipt
        report = Report("percorso")
        lab.verify_application(self.root, report, src, receipt)
        self.assertEqual(report.result()["codice"],0)
        src.application.assert_called_once_with(practice)
        report = Report("percorso")
        src.application.side_effect = [TimeoutError, receipt]
        with patch.object(lab.time,"sleep") as pause:
            lab.verify_application(self.root, report, src, receipt)
        pause.assert_called_once()
        self.assertEqual((report.result()["codice"],len(report.rows)),(0,1))
        src.application.side_effect = None
        # What the chat shows is never the key of the rows in UDP: a healthy site differs there.
        src.application.return_value = dict(receipt, visibleHash="sha256:"+"b"*64)
        lab.verify_application(self.root, report, src, receipt)
        self.assertEqual(report.result()["codice"],0)
        for field, other in dict(sequenceNo=2, lotId=practice, publicationRef="altra", distinta="c"*64).items():
            with self.subTest(field=field):
                report = Report("percorso")
                src.application.return_value = dict(receipt, **{field:other})
                lab.verify_application(self.root, report, src, receipt)
                self.assertEqual(report.result()["codice"],2)
        # A red must name its check and cause in the public log.
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(ValueError):
            lab.audit_result(report.result())
        self.assertIn("Motivo collaudo Percorso umano ricevuta applicativa",out.getvalue())

    def test_spegnimento(self):
        self.enterContext(patch.object(lab,"docker",side_effect=["a"*64,""]))
        lab.stop_label("ouf.lab=abc")
        self.assertEqual(lab.docker.call_args.args,("stop","--time","40","a"*64))

    def test_m8_senza_volume_anonimo(self):
        site = dict(postgres=dict(network="rete"), recovery=dict(m8=64), access=dict(m8Ip="192.0.2.9", m8Host="m8"))
        with patch.object(lab.foundation, "load", return_value=dict(uid=11234, root="/m8")):
            args = lab.foundation.m8_args(site, "sha256:"+"a"*64, Path("/out"))
        self.assertTrue(args[args.index("--tmpfs")+1].startswith("/tmp:"))
        self.assertLess(args.index("--tmpfs"), args.index("sha256:"+"a"*64))

    def test_accesso_mcp_con_messaggio_completo(self):
        issuer, public = "https://iam.lab.test/realms/lab", "https://api.lab.test"
        metadata = json.loads(lab.site_access.access.oauth(issuer, public, ["mcp.connect"])["gateway.publicMcpMetadataJson"])
        replies = [json.dumps(dict(issuer=issuer, token_endpoint=issuer+"/protocol/openid-connect/token")),
                   json.dumps(metadata), "", ""]
        for status in (400, 403, 401):
            client = Mock()
            client.getresponse.side_effect = [Mock(status=s, **{"read.return_value":r})
                                              for s, r in zip((200, 200, status, 200), replies)]
            with self.subTest(status=status), patch.object(lab.site_access.http.client, "HTTPSConnection", return_value=client), \
                    patch.object(lab.site_access.ssl, "create_default_context"), \
                    patch.object(lab.site_access.access, "origins", return_value=dict(issuer=issuer, public=public)):
                (self.root/"ca.pem").write_bytes(b"ca")
                site = dict(files={"ca.pem":lab.site_access.d213.sha(b"ca")}, access=dict(openData=dict(path="/dati"), humanScopes=["mcp.connect"]))
                outcome = contextlib.nullcontext() if status == 401 else self.assertRaisesRegex(ValueError, "HTTP "+str(status))
                with outcome, contextlib.redirect_stdout(io.StringIO()):
                    lab.site_access.live(site, self.root)
                sent = json.loads(client.request.call_args_list[2].args[2])
                self.assertEqual("initialize", sent["method"])

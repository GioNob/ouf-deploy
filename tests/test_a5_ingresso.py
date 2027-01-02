"""Solo doppi locali. Nessun dispositivo o servizio esterno."""
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from scripts.a5 import consegna, lettura, services
from tools.module_release.contract import digest


class Ingresso(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(os, "fchown", create=True))
        self.host = SimpleNamespace(work=self.work, plan="a"*64, root=self.work)
        self.plan = dict(tenant="ente",bundle=dict(grants=[]),proposals=[], roles={"amministratore": "custode", "lettore": "lettura"})
        self.person = dict(username="nuova", firstName="Nome", lastName="Cognome",
                           email="nuova@example.invalid", roles=["amministratore"])

    def test_lab_entry(self):
        from scripts.a5 import ingresso
        self.host.created = self.work
        self.host.local = True
        (self.work/"authorization.json").write_text(json.dumps(self.plan))
        with patch.object(ingresso, "prepare") as prepare, self.assertRaises(TimeoutError):
            services.Host.authorization(self.host, False)
        prepare.assert_called_once_with(self.host)
        names = consegna.local_hosts(dict(address="192.0.2.1/24", dnsName="n.test", domain="p.test",
            iamHost="i.test"), dict(access=dict(privateHost="a.test",exchangeHost="b.test",m8Host="c.test",
            m8Ip="192.0.2.2")), dict(addresses=dict(public="192.0.2.3",iam="192.0.2.4",gateway="192.0.2.5")))
        self.assertIn(b"192.0.2.3 p.test", names)
        self.assertIn(b"192.0.2.4 i.test", names)

    def test_external_http(self):
        from scripts.a5 import ingresso
        self.host.c = dict(iamKind="existing-iam", iamClients="/clients")
        self.host.site = dict(realm="r")
        session = Mock(issuer="https://iam.test/realms/r")
        session.admin.return_value.json.side_effect = [[dict(id=str(uuid4()),clientId="t")],[],[],[]]
        with patch.object(ingresso,"Identity",return_value=session) as identity, \
                patch.object(services,"run",side_effect=AssertionError):
            self.assertEqual(services.bootstrap_state(self.host,dict(issuer=session.issuer,clients={"ths":"t"})),
                             (False,True))
            identity.assert_called_once_with(self.host,"/clients/lettura.json")
            self.assertEqual(session.admin.call_count,4)

    def test_external_read_diagnostic(self):
        from scripts.a5 import ingresso
        self.host.c=dict(iamKind="existing-iam",iamClients="/clients")
        for failure in (FileNotFoundError("private"),TimeoutError("private")):
            with patch.object(ingresso,"Identity",side_effect=failure), patch("builtins.print") as output:
                with self.assertRaises(type(failure)):
                    services.bootstrap_state(self.host,{})
                self.assertIn("lettura.json",str(output.call_args_list))
                self.assertNotIn("private",str(output.call_args_list))

    def test_personal_receipt(self):
        from scripts.a5 import ingresso
        with patch.object(services.m,"private_directory"):
            person=ingresso.person_space(self.host,"persona",create=True)
        session=Mock(public="https://api.test",issuer="https://iam.test/realms/r",clients={"human":"human"})
        session.read.return_value="fixture"
        person.cfg=dict(iam={"callback":"https://chat.test/oauth"})
        scopes=["mcp.connect"]
        person.site=dict(access=dict(humanScopes=scopes))
        plan=dict(scopes=dict(human=scopes))
        session.send.return_value.json.return_value=json.loads(ingresso.access.oauth(
            session.issuer,session.public,scopes)[ingresso.access.META])
        args=SimpleNamespace(strumento="read",argomenti=None,porta=8080)
        uid=str(uuid4())
        ingresso.save(person.work/"identita.json",dict(id=uid))
        summary = dict(valueCount=2,rowCount=3)
        with patch.object(ingresso,"login",return_value="token") as login, \
                patch.object(ingresso,"read_chat",return_value=summary),patch("builtins.print") as output, \
                patch.object(services,"private",side_effect=lambda f:json.loads(Path(f).read_bytes())):
            ingresso.chat(person,plan,session,args)
        self.assertIs(login.call_args.args[0],person)
        receipt = json.loads((person.work/"chatbot.verificato.json").read_bytes())
        self.assertEqual(receipt["sub"],uid)
        self.assertEqual(receipt["summary"],summary)
        self.assertEqual(receipt["proof"],"OAuth/MCP")
        output.assert_any_call(json.dumps(summary,sort_keys=True))
        self.assertFalse((self.work/"chatbot.verificato.json").exists())

    def test_people(self):
        from scripts.a5 import ingresso
        with patch.object(services.m,"private_directory"):
            a,b = [ingresso.person_space(self.host,name,create=True) for name in ("uno","due")]
        self.assertEqual(len({a.work,b.work,self.host.work}),3)
        self.assertNotEqual(ingresso.password_unit(a),ingresso.password_unit(b))
        with self.assertRaises(services.Stop):
            ingresso.person_space(self.host,"../altro",create=True)

    def test_shared_role(self):
        from scripts.a5 import ingresso
        grants = [dict(capabilityId=k,constraints=dict(externalRoleRef=v))
                  for k,v in (("x","shared"),("y","shared"),("z","other"))]
        plan = dict(roles=dict(a="shared",b="shared",c="other"),bundle=dict(grants=grants[:1]),
                    proposals=[dict(members=grants[1:])])
        view = ingresso.effective_roles(plan,["a"])["shared"]
        self.assertEqual(view["roles"],["a","b"])
        self.assertEqual(view["grants"],grants[:2])

    def test_posta_iam(self):
        from scripts.a5 import ingresso
        from tools.site_health import monitor
        cfg = {"host":"relay.test","from":"accesso@example.test","port":"587","starttls":"true"}
        self.assertEqual(ingresso.iam_mail(cfg), cfg)
        for extra in (dict(port=""), dict(ssl="true"), dict(user="a"), dict(auth="true")):
            with self.assertRaisesRegex(ingresso.Check, "SMTP"):
                ingresso.iam_mail(dict(cfg, **extra))
        with patch.object(monitor, "password") as read:
            result = ingresso.iam_mail(dict(cfg, auth="true", user="a", passwordFile="/etc/ouf/posta"))
            self.assertNotIn("passwordFile", result)
            self.assertIs(result["password"], read.return_value)

    def test_mail_states(self):
        from scripts.a5 import ingresso
        session=Mock()
        marker=self.work/"invito.json"
        def send(path,*args,**kwargs):
            if not path:
                return Mock(json=lambda:dict(smtpServer={"host":"relay"}))
            self.assertEqual(json.loads(marker.read_bytes())["state"],"INTENT")
            return Mock(status_code=403 if session.admin.call_count==2 else 204)
        session.admin.side_effect=send
        args=(self.host,session,"users/id",dict(emailVerified=False),None)
        with self.assertRaises(TimeoutError):
            ingresso.invite(*args)
        refused=json.loads(marker.read_bytes())
        self.assertEqual(refused["state"],"REJECTED")
        with self.assertRaises(TimeoutError):
            ingresso.invite(*args,reissue=digest(refused))
        self.assertEqual(json.loads(marker.read_bytes())["state"],"ACCEPTED")
        with self.assertRaises(services.Stop):
            ingresso.invite(*args,reissue=digest(refused))

    def test_no_procedure(self):
        from scripts.a5 import ingresso
        self.host.waits=[]
        self.host.errors=[]
        self.host.c=dict(iamKind="keycloak-ouf")
        with patch.object(services.m,"private_directory"):
            self.assertEqual(ingresso.operate(self.host,SimpleNamespace(phase="verifica",utente=None)),4)

    def test_additional_external_without_mail(self):
        from scripts.a5 import ingresso
        self.host.c=dict(iamKind="existing-iam")
        self.host.waits=self.host.errors=[]
        uid=str(uuid4())
        ingresso.save(self.work/"identita.json",dict(id=uid,roles=["amministratore"]))
        self.enterContext(patch.object(services.m,"private_directory"))
        self.enterContext(patch.object(services,"private",side_effect=lambda f:json.loads(Path(f).read_bytes())))
        self.enterContext(patch.object(ingresso,"watch_password"))
        for username in ("seconda","terza"):
            person=dict(self.person,username=username,email=username+"@example.invalid",roles=["lettore"])
            file=self.work/(username+".json")
            ingresso.save(file,person)
            args=SimpleNamespace(phase="aggiungi",file=str(file),senza_posta=True,smtp=None,servizi="/config",
                                 iam_token="/session",conferma=None)
            folder=self.work/"persone"/username
            rows,roles,credentials=[],[],[]
            def admin(url,method="GET",json=None):
                if url=="users":
                    rows.append(dict(json,id=str(uuid4())))
                if url.startswith("users?"):
                    return Mock(json=lambda:rows)
                if url.endswith("/role-mappings/realm"):
                    if method=="POST":
                        roles.extend(json)
                    return Mock(json=lambda:roles)
                if url.startswith("roles/"):
                    return Mock(json=lambda:dict(name="lettura"))
                if url.endswith("/credentials"):
                    return Mock(json=lambda:credentials)
                if url.endswith("/reset-password"):
                    credentials.append(dict(type="password"))
                elif method=="PUT":
                    rows[0].update(json)
                return Mock(json=lambda:rows[0] if url else {})
            session=Mock()
            session.admin.side_effect=admin
            with self.assertRaises(TimeoutError):
                ingresso.first_person(self.host,session,self.plan,args)
            self.assertFalse(rows)
            args.conferma=digest(json.loads((folder/"persona.review.json").read_bytes()))
            with self.assertRaises(TimeoutError):
                ingresso.first_person(self.host,session,self.plan,args)
            self.assertTrue((folder/"password-iniziale").exists())
            rows[0]["requiredActions"]=[]
            with patch.object(ingresso,"Identity",return_value=session) as identity:
                self.assertEqual(ingresso.operate(self.host,SimpleNamespace(phase="verifica",utente=username)),0)
                identity.assert_called_once()
                self.assertEqual(identity.call_args.args[1],"/session")
            self.assertFalse((folder/"password-iniziale").exists())
            self.assertEqual(json.loads((folder/"identita.json").read_bytes())["roles"],["lettore"])
            self.assertEqual(roles,[dict(name="lettura")])
        ids={json.loads(f.read_bytes())["id"] for f in self.work.rglob("identita.json")}
        self.assertIn(uid,ids)
        self.assertEqual(len(ids),3)

    def test_interrupted_mail(self):
        from scripts.a5 import ingresso
        for email_only,name in ((True,"verifica-email"),(False,"invito")):
            marker=self.work/(name+".json")
            ingresso.save(marker,dict(path="users/id",state="INTENT",attempt=1))
            session=Mock()
            with self.assertRaises(TimeoutError):
                ingresso.invite(self.host,session,"users/id",dict(emailVerified=False),None,email_only=email_only)
            session.admin.assert_not_called()
            self.assertEqual(json.loads(marker.read_bytes())["state"],"UNCERTAIN")

    def test_unit_and_revocation(self):
        from scripts.a5 import ingresso
        with patch.object(services,"trusted",side_effect=Path),patch.object(services,"run") as run, \
                patch.object(ingresso.foundation,"put") as put:
            ingresso.watch_password(self.host,"/config")
            self.assertEqual(run.call_args.args[-1],"ouf-primo-accesso-"+self.host.plan[:16]+".service")
            self.assertIn(b"SuccessExitStatus=3 4",put.call_args.args[1])
        self.host.waits=self.host.errors=[]
        ingresso.save(self.work/"revoca.json",dict(installation=self.host.plan))
        with patch.object(services.m,"private_directory"):
            self.assertEqual(ingresso.operate(self.host,SimpleNamespace(phase="verifica",utente=None)),3)

    def test_internet(self):
        from scripts.a5 import ingresso
        preview = dict(header=["id","via"], items=[dict(id="1",values=["A,B"])],
                       nextCursor=None,draftHash="d")
        state = dict(status="ACTIVE",bundleRef="b",published=dict(rows=1,notIncluded=0,url="https://api.test/opendata/test"))
        args = (state,preview,"b","https://api.test/opendata/test",1,0)
        data = b'id,via\n1,"A,B"\n'
        ingresso.verify_csv(*args,data)
        for wrong in (data.replace(b"A",b"C"),data+data):
            with self.assertRaises(services.Stop):
                ingresso.verify_csv(*args,wrong)
        state["published"]["rows"] = 2
        with self.assertRaises(services.Stop):
            ingresso.verify_csv(*args,data)
        with self.assertRaises(TimeoutError):
            ingresso.verify_csv(dict(waiting=True),*args[1:],data)

    def test_external_table(self):
        from scripts.a5 import iam_esterno
        p = dict(generation="ente", zone="example.test",realm="ufficio",operatorRole="operatore",
                 adminRole="admin",tenant="t",callback="https://chat.test/oauth",
                 tls=dict(api="",iam="login.test"),iamKind="existing-iam",iamExternal={"omit":"private"})
        table = iam_esterno.expected(p)
        self.assertEqual(table["installationId"],"ente")
        self.assertEqual(table["issuer"],"https://login.test/realms/ufficio")
        self.assertEqual(table["gatewayOrigin"],"https://api.example.test")
        self.assertEqual(table["gatewayAudience"],"ouf-api")
        self.assertEqual(table["client.mcp"],"ouf-mcp-server")
        self.assertEqual(table["client.ths"],"ouf-authorization-ths")
        self.assertNotIn("private",str(table))

    def test_rotation(self):
        from tools.cert_autorenew import trust, authority, manager
        inv = dict(root=str(self.work),generation="ente",caSha256="initial")
        table = dict(inventory=inv,rows={})
        tx = dict(role="ca",binding=authority.binding(table),phase=manager.DONE,
                  result="RINNOVATO",old="initial",new="current",dual="both")
        log = dict(items=dict(ca=tx),caSha256="current")
        trust.transition(table,log,"current")
        for bad in ("initial","other"):
            with self.assertRaises(ValueError):
                trust.transition(table,log,bad)
        tx["phase"] = authority.HOLD
        log["caSha256"] = "both"
        trust.transition(table,log,"both")
        tx["binding"]="unrelated"
        with self.assertRaises(ValueError):
            trust.transition(table,log,"both")

    def test_summary(self):
        from scripts.a5 import ingresso
        client=Mock()
        name="source.values.doubts.read"
        client.list_tools.return_value=[dict(name=name,annotations=dict(readOnlyHint=True))]
        def read(body):
            client.rpc.return_value=(200,dict(content=[dict(type="text",text=json.dumps(body))]))
            return ingresso.read_chat(client,"token",name,dict(view="SUMMARY"))
        empty = dict(valueCount=0,rowCount=0,notice=False,doubts=[],next=dict(action="DONE"))
        self.assertEqual(read(empty),dict(code="DOUBTS_NONE",valueCount=0,rowCount=0))
        item = dict(valueCount=2,rowCount=3,columnTitle="private")
        self.assertEqual(read(dict(empty,**item,doubts=[item])),dict(valueCount=2,rowCount=3))
        with self.assertRaises(services.Stop):
            read(dict(empty,valueCount=True))
        with self.assertRaises(TimeoutError):
            read(dict(empty,next=dict(action="WAIT")))
        with self.assertRaises(services.Stop):
            read(dict(values=["private"]))
        with self.assertRaises(TimeoutError):
            read(dict(retryable=True))

    def test_browser_resume(self):
        from scripts.a5 import ingresso
        self.assertIn("5 minuti",ingresso.LOGIN_WAIT)
        self.assertIn("15 minuti",ingresso.LOGIN_WAIT)
        self.assertIn("senza rigenerare",ingresso.LOGIN_WAIT)

    def test_graph_reads_release_under_lock(self):
        from scripts.a5 import ingresso
        from contextlib import nullcontext
        refresh = services.ontopia_refresh
        batch = dict(ontopia={"tenant":"ente"})
        self.host.live = self.work
        self.host.cfg = dict(semanticService="service")
        self.host.local = True
        self.host.state = dict(done=dict(apertura=digest(batch)))
        args = SimpleNamespace(source="s",bundle="b")
        active = dict(frameGeneration=3,baseEpoch=4)
        row = dict(reason="SWITCH",active=active)
        with patch.object(services,"private",return_value=batch), patch.object(ingresso,"checked_file"), \
                patch.object(refresh,"Update") as job, patch.object(refresh.state,"locked",return_value=nullcontext()), \
                patch.object(refresh.mirror,"selected",return_value=True) as selected, \
                patch.object(lettura,"services",return_value=nullcontext()) as readers, \
                patch.object(ingresso.ontopia_check,"verify",return_value=3) as check:
            job.return_value.read.return_value=row
            with self.assertRaises(TimeoutError):
                ingresso.graph(self.host,args)
            readers.assert_not_called()
            row["reason"]="OK"
            ingresso.graph(self.host,args)
            selected.assert_called_once_with(self.work,batch,active,4)
            self.assertEqual(check.call_args.kwargs["active"],active)
            selected.return_value=False
            with self.assertRaises(services.Stop):
                ingresso.graph(self.host,args)
            check.assert_called_once()

    def test_graph(self):
        for module, expected in (("udp", {"lot_profile", "lot_installation"}),
                                 ("ingestion", {"codelist_target", "codelist_artifact"})):
            schema, tables = lettura.projection(module)
            self.assertEqual((schema, set(tables)), ("ouf_"+module, expected))
        peer = dict(container="database")
        batch = dict(instanceReceipt=peer)
        revoked = self.enterContext(patch.object(lettura, "revoke"))
        for name, value in (("address","address"), ("execute",None)):
            self.enterContext(patch.object(lettura, name, return_value=value))
        self.enterContext(patch.object(lettura.ontopia, "file_hash", return_value="pin"))
        self.enterContext(patch.object(lettura,"grants",side_effect=lambda b,m,p:(m,m,"grant")))
        self.enterContext(patch.dict(os.environ, PGSERVICEFILE="before"))
        names = {m:m for m in ("semantic","udp","ingestion")}
        with self.assertRaises(KeyboardInterrupt):
            with lettura.services(self.work, batch, names, scratch=self.work):
                path = Path(os.environ["PGSERVICEFILE"])
                cfg = path.read_text()
                for name in names:
                    self.assertIn("["+name+"]",cfg)
                self.assertEqual(cfg.count("sslmode=verify-full"),3)
                raise KeyboardInterrupt
        self.assertFalse(path.exists())
        self.assertEqual(os.environ["PGSERVICEFILE"], "before")
        for module in names:
            self.assertEqual(sum(c.args[1] == module for c in revoked.call_args_list),2)

    def test_no_vote_from_plan(self):
        from scripts.a5 import ingresso
        with self.assertRaises(TimeoutError):
            ingresso.vote(self.host, "persona", self.person, None)
        with self.assertRaises(services.Stop):
            ingresso.vote(self.host, "persona", self.person, "b"*64)
        view = json.loads((self.work/"persona.review.json").read_text())
        ingresso.vote(self.host,"persona",self.person,digest(view))
        ingresso.vote(self.host,"persona",self.person,None)
        with self.assertRaises((ValueError,services.Stop)):
            ingresso.vote(self.host,"persona",dict(self.person, roles=["lettore"]),digest(view))

    def test_person(self):
        from scripts.a5 import ingresso
        record = ingresso.user(self.plan,self.person)
        self.assertNotIn("credentials",record)
        self.assertIn("UPDATE_PASSWORD",record["requiredActions"])
        self.assertEqual(record["attributes"]["tenant_id"],["ente"])
        for change in (dict(roles=["realm-admin"]),dict(password="forbidden"),dict(roles=[])):
            with self.assertRaises(services.Stop):
                ingresso.user(self.plan,self.person | change)

    def test_iam_external(self):
        p = consegna.model()
        self.assertEqual(p["iamKind"], "keycloak-ouf")
        with self.assertRaises(services.Stop):
            consegna.validate(dict(p,iamKind="existing-iam"))

    def test_initial_path(self):
        from scripts.a5 import ingresso
        self.host.site = dict(domain="api.example.test",iamHost="iam.example.test",gatewayPort=443,iamPort=443,
                              realm="realm",access=dict(iamKind="keycloak-ouf"))
        self.host.cfg = dict(addresses=dict(public="public",iam="iam"))
        with patch.object(ingresso, "probe", return_value=False):
            with self.assertRaises(TimeoutError):
                ingresso.prepare(self.host)
        with patch.object(ingresso,"probe",return_value=True):
            ingresso.prepare(self.host)
            ingresso.prepare(self.host)
        self.assertTrue((self.work/"ingresso.json").exists())

    def test_publish_requires_pin(self):
        from scripts.a5 import ingresso
        action = dict(action="HUMAN_PUBLISH",body={},headers={"If-Match":'"0"'},path="/publish")
        send = Mock()
        with self.assertRaises(TimeoutError):
            ingresso.bootstrap(self.host,dict(bundle={"version":1}),action,None,send)
        send.assert_not_called()
        view = json.loads((self.work/"pubblica.review.json").read_text())
        ingresso.bootstrap(self.host,dict(bundle={"version":1}),action,digest(view),send)
        send.assert_called_once_with("/publish",{},action["headers"])

    def test_oauth_redirect_cleanup(self):
        from scripts.a5 import ingresso
        client = dict(id=str(uuid4()),clientId="test",redirectUris=["https://chat.test/oauth"],
                      publicClient=False, attributes={"pkce.code.challenge.method":"S256"},
                      standardFlowEnabled=True,enabled=True,directAccessGrantsEnabled=False)
        session = Mock(clients={"human":"test"})
        def admin(path,method="GET",**kwargs):
            if method == "PUT":
                client.update(kwargs["json"])
            return Mock(json=lambda:[client] if "?" in path else dict(client))
        session.admin.side_effect=admin
        with self.assertRaises(KeyboardInterrupt):
            with ingresso.callback(self.host,session,"human",client["redirectUris"][0],8089):
                self.assertEqual(len(client["redirectUris"]),2)
                raise KeyboardInterrupt
        self.assertEqual(client["redirectUris"],["https://chat.test/oauth"])

    def test_chat_proof(self):
        from scripts.a5 import ingresso
        client=Mock()
        client.list_tools.return_value=[dict(name="read",annotations=dict(readOnlyHint=True), inputSchema={})]
        client.rpc.return_value=(200,dict(content=[{"type":"text","text":"ok"}]))
        ingresso.read_chat(client,"token","read",{})
        client.rpc.assert_called_once_with("token","tools/call",name="read",arguments={})
        for result in ((403,{}),(200,dict(isError=True)),(200,{})):
            client.rpc.return_value=result
            with self.assertRaises(services.Stop):
                ingresso.read_chat(client,"token","read",{})

    def test_lost_create(self):
        from scripts.a5 import ingresso
        session=Mock()
        record=ingresso.user(self.plan,self.person)
        users=[]
        assignments=[]
        def admin(path,method="GET",**kw):
            if path=="users":
                users.append(dict(record,id=str(uuid4())))
                raise TimeoutError
            if path.startswith("users?"):
                value=users
            elif "role-mappings" in path:
                if method=="POST":
                    assignments.extend(kw["json"])
                value=assignments
            elif path.startswith("roles/"):
                value=dict(id="id",name="custode")
            else:
                value=users[0]
            return Mock(json=lambda:value)
        session.admin.side_effect=admin
        with self.assertRaises(TimeoutError):
            ingresso.enrol(self.host,session,self.plan,self.person)
        for _ in range(2):
            ingresso.enrol(self.host,session,self.plan,self.person)
        self.assertEqual(len(users),1)
        self.assertEqual(len(assignments),1)

    def test_installer_checks_before_approval(self):
        from scripts.a5 import ingresso
        self.host.created=self.work
        self.host.local=False
        (self.work/"authorization.json").write_text(json.dumps(self.plan))
        with patch.object(ingresso,"prepare",side_effect=TimeoutError) as prepare:
            with self.assertRaises(TimeoutError):
                services.Host.authorization(self.host,False)
            prepare.assert_called_once_with(self.host)

    def test_invite_no_replay(self):
        from scripts.a5 import ingresso
        session=Mock()
        def admin(path, *args, **kwargs):
            if path.endswith("email"):
                raise TimeoutError
            return Mock(json=lambda:dict(smtpServer={"host":"relay"}))
        session.admin.side_effect=admin
        for _ in range(2):
            with self.assertRaises(TimeoutError):
                ingresso.invite(self.host,session,"users/id",dict(emailVerified=False),None)
        self.assertEqual(len([c for c in session.admin.call_args_list if c.args[0].endswith("email")]),1)

    def test_no_implicit_password_or_external_reset(self):
        from scripts.a5 import ingresso
        args = SimpleNamespace(file="/persona.json",servizi="/servizi.json",senza_posta=False,smtp=None)
        self.host.c = dict(iamKind="keycloak-ouf")
        session = Mock()
        session.admin.return_value.json.return_value = {}
        with patch.object(services,"private",return_value=self.person):
            with self.assertRaises(ingresso.Check) as stop:
                ingresso.first_person(self.host,session,self.plan,args)
            self.assertEqual(ingresso.shlex.split("python3 "+str(stop.exception).split("python3 ")[1]),
                             ["python3","-I","-B",str(ingresso.HERE/"ingresso.py"),args.servizi,
                              "persona",args.file,"--senza-posta"])
            args.senza_posta = True
            session.admin.return_value.json.return_value = dict(smtpServer={"host":"relay"})
            with self.assertRaises(ingresso.Check):
                ingresso.first_person(self.host,session,self.plan,args)
            self.host.c["iamKind"] = "existing-iam"
            with self.assertRaises(ingresso.Check):
                ingresso.first_person(self.host,session,self.plan,args)
        self.assertFalse(any(self.work.iterdir()))

    def test_email_after_password_never_reenrols(self):
        from scripts.a5 import ingresso
        args = SimpleNamespace(file="/persona.json",servizi="/servizi.json",senza_posta=False,smtp=None,conferma=None)
        self.host.c = dict(iamKind="keycloak-ouf")
        uid = str(uuid4())
        path = "users/"+uid
        ingresso.save(self.work/"cambio.json",dict(path=path))
        actual = dict(ingresso.user(self.plan,self.person),requiredActions=[])
        session = Mock()
        def admin(url, *args, **kwargs):
            data = {path:actual,path+"/credentials":[dict(type="password")],"":{"smtpServer":{"host":"relay"}}}
            return Mock(status_code=204,json=lambda:data[url])
        session.admin.side_effect = admin
        with patch.object(services,"private",side_effect=lambda name:self.person if name==args.file else dict(id=uid)), \
                patch.object(ingresso,"vote"), patch.object(ingresso,"enrol") as enrol:
            for _ in range(2):
                with self.assertRaises(TimeoutError):
                    ingresso.first_person(self.host,session,self.plan,args)
            actual["emailVerified"] = True
            ingresso.first_person(self.host,session,self.plan,args)
            enrol.assert_not_called()
        writes = [c for c in session.admin.call_args_list if len(c.args)>1]
        self.assertEqual(len(writes),1)
        self.assertEqual(writes[0].kwargs["json"],["VERIFY_EMAIL"])

    def test_temporary_password_resume(self):
        from scripts.a5 import ingresso
        path = "users/"+str(uuid4())
        self.host.c = dict(iamKind="keycloak-ouf")
        actual = ingresso.user(self.plan,self.person)
        credentials = []
        secret = self.work/"password-iniziale"
        def admin(url, method="GET", json=None):
            if url == path and method == "PUT":
                actual.update(json)
            if url == path+"/reset-password":
                self.assertEqual(json["value"], secret.read_text().strip())
                self.assertTrue(json["temporary"])
                credentials.append(dict(type="password", id=str(uuid4())))
                raise TimeoutError
            return Mock(json=lambda: credentials if url.endswith("/credentials") else actual)
        session = Mock()
        session.admin.side_effect = admin
        with patch.object(ingresso, "watch_password") as watch, patch("builtins.print") as output:
            for _ in range(2):
                with self.assertRaises(TimeoutError):
                    ingresso.temporary(self.host,session,path,"/servizi.json")
            watch.assert_called()
            self.assertEqual(len(credentials),1)
            self.assertEqual(actual["requiredActions"], ["UPDATE_PASSWORD"])
            password = secret.read_text().strip()
            self.assertGreaterEqual(len(password),32)
            self.assertNotIn(password,str(output.call_args_list)+str(watch.call_args_list))
            for receipt in self.work.glob("*.json"):
                self.assertNotIn(password,receipt.read_text())
            if os.name == "posix":
                self.assertEqual(secret.stat().st_mode & 0o777,0o600)
                self.assertEqual(secret.stat().st_uid,os.geteuid())
            actual["requiredActions"] = []
            ingresso.verify_password(self.host,session,path)
            ingresso.temporary(self.host,session,path,"/servizi.json")
            self.assertFalse(secret.exists())
            self.assertFalse(actual["emailVerified"])
            self.assertEqual(len(credentials),1)

    def test_expiry_revokes_only_pending_password(self):
        from scripts.a5 import ingresso
        path = "users/"+str(uuid4())
        key = str(uuid4())
        session = Mock()
        credentials = [dict(type="password",id=key)]
        def admin(url, method="GET"):
            if url.endswith("/credentials"):
                return Mock(json=lambda:credentials)
            if method == "DELETE":
                credentials.clear()
                raise TimeoutError
            return Mock(json=lambda:dict(requiredActions=["UPDATE_PASSWORD"]))
        session.admin.side_effect = admin
        ingresso.save(self.work/"scadenza.json",dict(path=path,expires=1,installation=self.host.plan))
        secret = self.work/"password-iniziale"
        secret.write_text("expired")
        with self.assertRaises(TimeoutError):
            ingresso.verify_password(self.host,session,path)
        self.assertFalse(secret.exists())
        self.assertTrue((self.work/"scadenza.json").exists())
        self.assertFalse(ingresso.verify_password(self.host,session,path))
        self.assertFalse((self.work/"scadenza.json").exists())
        session.admin.assert_any_call(path+"/credentials/"+key,"DELETE")
        self.assertEqual(sum("DELETE" in c.args for c in session.admin.call_args_list),1)

    def test_operational_publication(self):
        import test_site_authorization as fixture
        from scripts.a5 import ingresso
        from contextlib import nullcontext
        case=fixture.Authorization()
        self.addCleanup(case.doCleanups)
        case.setUp()
        plan=case.plan
        plan["clients"]["ths"]="client"
        session=Mock()
        session.project.side_effect=lambda p:dict(case.iam)
        self.enterContext(patch.object(ingresso.services,"private",return_value=dict(roles=["amministratore"])))
        self.enterContext(patch.object(ingresso.lettura,"service",return_value=nullcontext()))
        self.enterContext(patch.object(ingresso.ontopia_check,"query",side_effect=lambda *a:case.db))
        self.enterContext(patch.object(ingresso,"login",return_value="access"))
        args=SimpleNamespace(conferma=None,porta=8080,sostituisce=None)
        events=[]
        def send(url,method,headers,json):
            self.assertTrue(url.startswith("https://interno.test/api/trusted-human/"),url)
            if url.endswith("/policies"):
                case.db["drafts"]=[dict(tenant=plan["tenant"],base="NONE",policy=json,id=str(uuid4()),revision=0)]
            elif url.endswith(":publish"):
                case.published()
                case.iam.update(bootstrap=True,bootstrapSessionClosed=False)
                raise TimeoutError
            else:
                self.fail(url)
            events.append(url)
        session.public,session.internal=plan["publicOrigin"],"https://interno.test"
        session.send.side_effect=send
        def retire(session,op,person):
            if op=="REMOVE_TEMPORARY_SCOPE":
                case.iam.update(bootstrap=False)
            else:
                case.iam.update(bootstrapSessionClosed=True)
        self.enterContext(patch.object(ingresso,"retire",side_effect=retire))
        db=dict(receipts={"onboarding":{}})
        now=self.enterContext(patch.object(ingresso.step.time,"time",return_value=100))
        def run(final=False):
            now.return_value+=60
            ingresso.authorize(self.host,db,plan,session,args,final)
        with self.assertRaises(TimeoutError):
            run()
        args.conferma=digest(json.loads((self.work/"pubblica.review.json").read_text()))
        with self.assertRaises(TimeoutError):
            run()
        run()
        self.assertEqual(session.send.call_count,2)
        self.assertTrue((self.work/"human-bootstrap.sha256").exists())
        (self.work/"bootstrap-session.verified").write_text(digest([self.host.plan,plan]))
        def request(action,*args):
            if action["path"].endswith("/active"):
                return dict(policy=case.db["active"],policyRef=plan["bundle"]["bundleId"]+":"+str(case.db["versions"]))
            if action["method"]=="POST":
                case.record(action)
                raise TimeoutError
            return case.status
        transport=self.enterContext(patch.object(ingresso.step,"administrative",side_effect=request))
        for _ in range(2):
            with self.assertRaises(TimeoutError):
                run(True)
        self.assertFalse((self.work/"human-active.sha256").exists())
        case.published(1)
        case.q.update(state="PUBLISHED",revision=1)
        case.status.update(state="PUBLISHED",revision=1,finalPolicyRef=plan["bundle"]["bundleId"]+":2")
        run(True)
        self.assertTrue((self.work/"human-active.sha256").exists())
        self.assertEqual(sum(c.args[0]["method"]=="POST" for c in transport.call_args_list),1)

    def test_graph_hba(self):
        from tools.module_release import instance
        for module in ("udp","ingestion"):
            db="new_"+module
            rules=instance.hba_rules(dict(databaseRoles={module:[db,"app_"+module]},subnet="192.0.2.0/24"))
            self.assertIn('"'+lettura.reader_name(module,{})+'"',rules)

    def test_chat_metadata_order(self):
        from scripts.a5 import ingresso
        session=Mock(public="https://api.example.test",issuer="https://iam.example.test",clients={"human":"human"})
        session.read.return_value="fixture"
        self.host.cfg=dict(iam={"callback":"https://chat.example.test/oauth"})
        scopes=["ouf.system.status","mcp.connect"]
        self.host.site=dict(access=dict(humanScopes=scopes))
        plan=dict(scopes=dict(human=sorted(scopes)))
        session.send.return_value.json.return_value=json.loads(ingresso.access.oauth(
            session.issuer,session.public,scopes)[ingresso.access.META])
        args=SimpleNamespace(strumento="read",argomenti=None,porta=8080)
        with patch.object(ingresso,"login",return_value="token"), patch.object(ingresso,"read_chat") as reader:
            ingresso.chat(self.host,plan,session,args)
            reader.assert_called_once()
            self.assertNotIn("fixture",(self.work/"chatbot.verificato.json").read_text())

    def test_redirect_must_target_realm_and_exact_callback(self):
        from scripts.a5 import ingresso
        from urllib.parse import urlencode
        params=dict(client_id="ths",redirect_uri="https://api.test/login/oauth2/code/ouf-ths",response_type="code")
        url="https://iam.test/realms/r/protocol/openid-connect/auth?"
        for location,ok in ((url+urlencode(params),True),
                            (url+urlencode(dict(params,client_id="another")),False),
                            (url+urlencode(dict(params,redirect_uri="https://other.test")),False),
                            (url.replace("iam.","foreign.")+urlencode(params),False)):
            self.assertEqual(ingresso.login_redirect(location,"https://iam.test/realms/r","https://api.test","ths"),ok)

    def test_preconfirmed_person_does_not_skip_review(self):
        from scripts.a5 import ingresso
        doc=dict(installation=self.host.plan,action="persona",request=self.person)
        with self.assertRaises(TimeoutError):
            ingresso.vote(self.host,"persona",self.person,digest(doc))
        self.assertFalse((self.work/"persona.decision.json").exists())

    def test_partial_graph_grant_is_retired(self):
        names={k:k for k in ("semantic","udp","ingestion")}
        with patch.object(lettura,"revoke") as revoke, patch.object(lettura,"address"), \
                patch.object(lettura.ontopia,"file_hash",return_value="pin"), \
                patch.object(lettura,"grants",return_value=("db","role","sql")), \
                patch.object(lettura,"execute",side_effect=[None,TimeoutError]):
            with self.assertRaises(TimeoutError):
                with lettura.services(self.work,dict(instanceReceipt=dict(container="db")),names,scratch=self.work):
                    self.fail("partial grant")
            self.assertEqual([c.args[1] for c in revoke.call_args_list],list(names)+list(reversed(names)))

    def test_reader_after_authority_change_uses_the_installed_table(self):
        """The final batch renders the TLS table again. Only the journal pins the installed one."""
        from scripts.a5 import machine
        from tools.cert_autorenew import trust
        pins = {"ca.pem":"a"*64, "truststore":"b"*64}
        for name in ("inbox","journal"):
            (self.work/name).mkdir()
        (self.work/"machine.json").write_bytes(machine.seed.canonical(dict(generation="test", files=pins)))
        (self.work/"giornale.json").write_text(json.dumps(dict(caSha256="c"*64)))
        batch = dict(instanceReceipt=dict(container="db"), access=dict(files={"tls.json":"final"}))
        with patch.object(lettura,"revoke"), patch.object(lettura,"address",side_effect=TimeoutError), \
                patch.object(lettura.ontopia,"file_hash",side_effect=["new","initial"]), \
                patch.object(machine,"checked_file",side_effect=lambda p,**_:pins.get(p.name) if "inbox" in p.parts else "new"), \
                patch.object(machine,"private_directory"), patch.object(machine,"tls_directory",return_value=self.work), \
                patch.object(machine.seed,"private_record",return_value=dict(done=dict(certificati="installed"))), \
                patch.object(trust,"verify_site") as verify:
            with self.assertRaises(TimeoutError):
                with lettura.service(self.work,batch,"semantic","catalog",scratch=self.work):
                    self.fail("reader opened")
        verify.assert_called_once_with(self.work,"test","installed",pins["ca.pem"],dict(caSha256="c"*64))

    def test_closes_sessions_in_every_format_of_the_issuer(self):
        from scripts.a5 import ingresso
        for ident in ("Pu4QSNkRinop2qRtAOiy97lz","8ba61cd9-bb5b-4e70-8cec-dee8c70ba439"):
            calls=[]
            def admin(path,method="GET",**_):
                calls.append((method,path))
                return Mock(json=lambda:[dict(id=ident,userId="person")])
            with patch.object(ingresso,"client_path",return_value="clients/x"):
                ingresso.retire(Mock(admin=admin),"CLOSE_BOOTSTRAP_SESSION",dict(id="person"))
                self.assertEqual(calls[-1],("DELETE","sessions/"+ident))
                with self.assertRaises(services.Stop):
                    ingresso.retire(Mock(admin=admin),"CLOSE_BOOTSTRAP_SESSION",dict(id="another"))
        for ident in ("../clients","",None):
            with self.subTest(ident), patch.object(ingresso,"client_path",return_value="clients/x"), \
                    self.assertRaises(services.Stop):
                ingresso.retire(Mock(admin=lambda *_:Mock(json=lambda:[dict(id=ident,userId="person")])),
                                "CLOSE_BOOTSTRAP_SESSION",dict(id="person"))

    def test_browser_pkce_without_socket(self):
        import base64
        import hashlib
        from contextlib import nullcontext
        from urllib.parse import parse_qs, urlsplit
        from scripts.a5 import ingresso
        session=Mock(public="https://api.test", issuer="https://iam.test/realms/r", clients={"ths":"client"})
        session.read.return_value="fixture"
        claims=dict(sub="person",azp="client",iss=session.issuer,scope="openid admin",exp=4102444800)
        state={}
        def issued():
            return "h."+base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")+".s"
        def send(url,method,data):
            if url.endswith("/token"):
                challenge=base64.urlsafe_b64encode(hashlib.sha256(data["code_verifier"].encode()).digest())
                self.assertEqual(challenge.decode().rstrip("="),state["code_challenge"][0])
                self.assertEqual(data["code"],"fixture")
                return Mock(json=lambda:dict(access_token=issued()))
            # Keycloak refuses the introspection of a token whose audience is another service.
            self.fail(url)
        session.send.side_effect=send
        def server(address,handler):
            def handle():
                req=Mock(path="/",headers={"Host":"localhost:8080"})
                handler.do_GET(req)
                url=req.send_header.call_args_list[0].args[1]
                state.update(parse_qs(urlsplit(url).query))
                self.assertEqual(state["code_challenge_method"],["S256"])
                req.path="/ritorno?state=other&code=wrong"
                handler.do_GET(req)
                req.send_error.assert_called_once_with(400)
                req.path="/ritorno?state="+state["state"][0]+"&code=fixture"
                handler.do_GET(req)
            return SimpleNamespace(handle_request=handle)
        self.enterContext(patch.object(ingresso.socket,"gethostbyname",return_value="127.0.0.1"))
        self.enterContext(patch.object(ingresso,"callback",return_value=nullcontext("http://localhost:8080/ritorno")))
        self.enterContext(patch.object(ingresso.services,"private",return_value=dict(id="person")))
        self.enterContext(patch.object(ingresso,"Listener",side_effect=lambda a,h:nullcontext(server(a,h))))
        self.assertEqual(ingresso.login(self.host,session,"ths",["admin"],8080),issued())
        for change in (dict(sub="other"),dict(azp="other"),dict(iss="other"),dict(scope="openid"),dict(scope="admin more"),
                       dict(exp=1),dict(exp=None)):
            with self.subTest(change), patch.dict(claims,change), self.assertRaises(ingresso.Check):
                ingresso.login(self.host,session,"ths",["admin"],8080)

    def test_external_materials(self):
        from scripts.a5 import machine
        kind="existing-iam"
        keys=[key for key in machine.material_groups(kind) if key.startswith("clients/")]
        for name in keys:
            (self.work/name.split("/")[1]).write_bytes(digest(name).encode())
        with patch.object(machine,"checked_file"):
            result=machine.materials(kind,clients=self.work)
            self.assertEqual(result["gateway-oidc"][0],digest("clients/gateway").encode())
            self.assertEqual(result["onboarding-private-value"][0],digest("clients/ths").encode())
            (self.work/"human").write_bytes(b"bad")
            with self.assertRaises(services.Stop):
                machine.materials(kind,clients=self.work)

    def test_external_rejects_secrets_in_facts(self):
        from scripts.a5 import iam_esterno
        p=consegna.model()
        e=dict(profile={},snapshot={},receipt={},chain="/private/ca",certificate="/private/leaf",
               clientDir="/private/clients",observation=dict(issuer="https://iam.test",facts={"client/test/secret":"private"}))
        with patch.object(iam_esterno.plan,"gate",return_value={"status":"VERIFIED"}):
            with self.assertRaises(services.Stop):
                iam_esterno.validate(dict(p,iamKind="existing-iam",iamExternal=e))

class DeliveryIAM(unittest.TestCase):
    def setUp(self):
        import test_a5_consegna
        test_a5_consegna.Delivery.setUp(self)

    def test_external_render(self):
        import test_iam_profile_t2 as iam
        from tools.iam_profile.profile import fields
        from tools.iam_profile.plan import receipt
        from scripts.a5 import tls_pubblico
        from tools.site_profile import authorization
        p = self.p
        p["tls"].update(profilo="acme",directory="https://ca.example/dir")
        self.data["images"]["caddy"]="sha256:"+"c"*64
        local = json.loads(consegna.render(p,self.folder,self.data)["ingressi/sito.json"])
        clients = local["access"]["clients"]
        profile, snap = iam.setup()
        profile.update(kind="existing-iam",installationId=p["generation"])
        profile["trust"].update(issuer="https://"+local["iamHost"]+"/realms/"+p["realm"],
                                gatewayOrigin="https://"+local["domain"],gatewayAudience=local["audience"])
        for role in ("mcp","ths"):
            profile["clients"][role].update(clientId=clients[role],audience=local["audience"])
        snap.update(kind=profile["kind"],installationId=p["generation"],managed=dict(fields(profile)),
                    controlProof=iam.measured(profile))
        snap["gatewayBindings"]["gatewayAudience"]=local["audience"]
        facts = {"client/"+name+"/flow":("authorization_code" if role in ("human","ths") else "client_credentials")
                 for role,name in clients.items()}
        facts.update({"role/"+r:True for r in local["authorization"]["roles"].values()})
        facts["client/"+clients["ths"]+"/optional/"+authorization.BOOT]=True
        facts["client/"+clients["human"]+"/pkce"]="S256"
        facts["client/"+clients["human"]+"/redirect/"+p["callback"]]=True
        ext = dict(profile=profile,snapshot=snap,receipt=receipt(profile,snap),clientDir="/private/clients",
                   chain="/private/ca",certificate="/private/leaf",
                   observation=dict(issuer=profile["trust"]["issuer"],facts=facts))
        p.update(iamKind="existing-iam",iamExternal=ext)
        consegna.validate(p)
        docs=consegna.render(p,self.folder,self.data)
        cfg=json.loads(docs["servizi.json"])
        self.assertEqual(cfg["images"]["keycloak"],"")
        self.assertEqual(cfg["addresses"]["iam"],"")
        self.assertNotIn(local["iamHost"].encode(),docs["ingressi/hosts"])
        self.assertNotIn(local["iamHost"].encode(),tls_pubblico.caddyfile(cfg["tls"],cfg["addresses"],p["realm"]))
        self.assertEqual(json.loads(docs["ingressi/iam-receipt.json"]),ext["receipt"])
        self.assertIn("caddy",services.steps(SimpleNamespace(c=json.loads(docs["macchina.json"]),cfg=cfg)))
        facts.pop("client/"+clients["human"]+"/pkce")
        with self.assertRaises(services.Stop):
            consegna.render(p,self.folder,self.data)
        snap["complete"]=False
        with self.assertRaises(services.Stop):
            consegna.validate(p)


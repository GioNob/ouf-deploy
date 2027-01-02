"""Catalogo effimero della prova generale. Nessuna risoluzione tramite il DNS pubblico."""
from contextlib import nullcontext
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from uuid import UUID
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from tools.ontopia_egress import fence
from tools.row_model_profiles import require, load, fields

# Only this /32 is routed. The host never owns the address (the relay crosses FORWARD).
IP = "93.184.216.119"
NET = IP+"/32"
UPLINK = "ouf-cat-lab"
PEER = "lab-peer"
DNS = "192.0.2.53"
HOST = "192.0.2.54"
CA = "/ca/rehearsal.pem"
run = fence.run


def guard(root, name, labels):
    require(re.fullmatch("[a-z][a-z0-9]{2,10}",name)
            and root == Path("/var/lib")/("ouf-lab-"+name) == root.resolve()
            and "ouf.rehearsal="+name in labels and os.geteuid()==0
            and root.stat().st_uid==0 and not root.stat().st_mode & 0o077
            and re.fullmatch("[a-f0-9]{32}",load(root/"owner")), "Serve un runner usa e getta dedicato")


def check_routes(rows, selected):
    require(len(rows)==2 and all(r.get("dst") in (NET,IP) for r in rows)
            and sum(r.get("type")=="blackhole" and r.get("metric")==32000 for r in rows)==1
            and sum(r.get("dev")==UPLINK and r.get("metric")==20 and "gateway" not in r for r in rows)==1
            and selected and all(r.get("dev")==UPLINK and "gateway" not in r for r in selected),
            "Catalogo raggiungibile fuori dal laboratorio")


def namespace(root, owner="owner"):
    return "ouf-"+load(root/owner)[:12]


def process(root):
    pid, inode = load(root/"catalog-ready")
    require(type(pid) is int and pid>1 and Path(f"/proc/{pid}/ns/net").stat().st_ino==inode
            and inode!=Path("/proc/self/ns/net").stat().st_ino
            and Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[-2]==os.fsencode(root),
            "Processo del laboratorio cambiato")
    return str(pid)


def check(root, config, *, owner="owner"):
    pid = process(root)
    ns = namespace(root, owner)
    def inside(*args):
        return json.loads(run("nsenter","-t",pid,"-n","ip","-j",*args))
    def ip(*args):
        return json.loads(run("ip","-j",*args))
    check_routes(ip("route","show","table","all","exact",NET),ip("route","get",IP))
    require(not inside("route","show","default")
            and {r["ifname"] for r in inside("link")} == {"lo",PEER,"vocab"}
            and inside("-d","link","show","vocab")[0]["linkinfo"]["info_kind"]=="dummy"
            and inside("addr","show","vocab")[0]["addr_info"][0]["local"]==IP
            and ip("route","get",DNS)[0]["dev"]==UPLINK, "Isolamento del catalogo")
    table = run("nft","-s","list","table","inet",ns.replace("-","_"))
    require(table==load(root/"catalog-fence.json"),"Recinto del laboratorio cambiato")
    addresses, _, status = fence.destinations(config)
    require(set(addresses)=={IP} and set(status.values())=={"ok"},"DNS laboratorio")


def prepare(root, name, labels, config):
    guard(root,name,labels)
    start(root, config)


def start(root, config, *, owner="owner", site=None):
    ns = namespace(root, owner)
    table = ns.replace("-","_")
    entry, = config["catalogs"]
    host = urlsplit(entry["baseUrl"]).hostname
    require(config["control"]=="local" and config["resolver"]==DNS and config["uplink"]==UPLINK
            and entry["ca"]==CA and host.endswith(".example"),"Destinazione sintetica")
    ca = Path("/etc/"+fence.UNIT+CA)
    record = root/"catalog-fence.json"
    restart = record.exists()
    if restart:
        try:
            check(root,config,owner=owner)
            return
        except FileNotFoundError:
            # Only the VM may replace a lost process. Both barriers must still match.
            if site is None or not (root/"catalog-ready").exists():
                raise
            pid, _ = load(root/"catalog-ready")
            require(not Path(f"/proc/{pid}").exists(), "Processo del catalogo ancora presente")
    require(not Path("/sys/class/net",UPLINK).exists() and not Path("/run/netns",ns).exists()
            and not run("ip","route","show","table","all","exact",DNS+"/32"),
            "Indirizzi o interfacce gia occupati")
    # Keep both barriers until the disposable VM is destroyed, even on failure.
    if restart:
        route, = json.loads(run("ip","-j","route","show","table","all","exact",NET))
        require(route.get("type")=="blackhole" and route.get("metric")==32000
                and run("nft","-s","list","table","inet",table)==load(record),"Recinto del laboratorio cambiato")
        (root/"catalog-ready").unlink()
    else:
        require(not run("ip","route","show","table","all","exact",NET), "Indirizzo del catalogo già occupato")
        run("ip","route","add","blackhole",NET,"metric","32000")
        run("nft","-f","-",data=f"""table inet {table} {{
 chain contain {{
  type filter hook postrouting priority 110; policy accept;
  ip daddr {{ {IP}, {DNS} }} oifname != "{UPLINK}" drop
  ip saddr {IP} oifname != "{fence.BRIDGE}" drop
 }}
}}""")
    run("ip","netns","add",ns)
    run("ip","link","add",UPLINK,"type","veth","peer","name",PEER,"netns",ns)
    run("ip","addr","add",HOST+"/30","dev",UPLINK)
    run("ip","link","set",UPLINK,"up")
    def inside(*args):
        run("ip","-n",ns,*args)
    inside("addr","add",DNS+"/30","dev",PEER)
    inside("link","set",PEER,"up")
    inside("link","add","vocab","type","dummy")
    inside("addr","add",NET,"dev","vocab")
    inside("link","set","vocab","up")
    # On a veth the peer answers ARP for its dummy. No gateway or default route.
    run("ip","route","add",NET,"dev",UPLINK,"metric","20")
    if site is None:
        ca.parent.parent.mkdir(mode=0o700)
        ca.parent.mkdir(mode=0o700)
        issue(root, ca, host)
    if not restart:
        record.write_text(json.dumps(run("nft","-s","list","table","inet",table)))
    # This process is confined to the point-to-point namespace and serves only the lab.
    if site is None:
        paths = str(Path(__file__).resolve().parents[2])
    else:
        code = Path(load(site)["access"]["codeRoot"])
        paths = os.pathsep.join(map(str, (code, code/"tests/integration")))
    child = subprocess.Popen([shutil.which("ip"),"netns","exec",ns,sys.executable,"-B",str(Path(__file__).resolve()),
                              *([str(site),owner] if site else []),str(root)],
        env={"PYTHONPATH":paths,"PATH":os.defpath},
        start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(50):
        require(child.poll() is None,"Catalogo sintetico non avviato")
        if (root/"catalog-ready").exists():
            break
        time.sleep(.1)
    check(root,config,owner=owner)
    # prova_step uses a private mount namespace per phase. Hold the netns by PID only.
    run("ip","netns","del",ns)


def issue(root, ca, host):
    require(not os.path.lexists(ca),"CA sintetica gia presente")
    run("openssl","req","-newkey","rsa:2048","-nodes","-x509","-days","3","-subj","/CN="+host,
        "-addext","subjectAltName=DNS:"+host,"-keyout",str(root/"catalog.key"),"-out",str(ca))
    ca.chmod(0o444)


def stop(root):
    if (root/"catalog-ready").exists():
        try:
            os.kill(int(process(root)),15)
        except (ProcessLookupError,FileNotFoundError):
            pass


def answer(entry, query, record, domain):
    uri = entry["namespaces"][0]+record["term"]
    label = record["label"]
    if query.startswith("CONSTRUCT"):
        require(query.count("<"+uri+">")==2,"Risorsa non prevista")
        body = f"""@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
<{uri}> a <http://www.w3.org/2002/07/owl#DatatypeProperty> ;
 rdfs:domain <{domain}> ; rdfs:range <http://www.w3.org/2001/XMLSchema#string> ;
 rdfs:label {json.dumps(label)}@it ; rdfs:comment {json.dumps(record['definition'])}@it ;
 <http://purl.org/dc/terms/publisher> <{entry['namespaces'][0]}publisher> .
"""
        return "text/turtle", body.encode()
    rows = []
    if "SELECT" in query and "?resource" in query and record["word"] in query.casefold():
        rows.append(dict(resource=dict(type="uri",value=uri),label={"type":"literal","xml:lang":"it","value":label}))
    return "application/sparql-results+json",json.dumps(dict(head=dict(vars=["resource","label"]),
                                                            results=dict(bindings=rows))).encode()


def timestamp():
    # The checkpoint reader rejects integers outside the exact JSON range.
    return str(time.time_ns())


def serve(root, site=None, owner="owner"):
    from tools.site_profile.catalogues import configuration
    from prova_percorso import ADDRESS
    require(os.path.samefile("/proc/self/ns/net","/run/netns/"+namespace(root,owner)), "Namespace del laboratorio")
    config = configuration(load(site or root/"new/inbox/sito.json"))
    entry, = config["fence"]["catalogs"]
    probe = config["semantic"][entry["id"]]["probe-term"]
    hostname = urlsplit(entry["baseUrl"]).hostname
    question = b"".join(bytes([len(s)])+s.encode() for s in hostname.split("."))+b"\0\0\1\0\1"

    class Resolver(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            if self.client_address[0]==HOST and data[4:6]==b"\0\1" and data[12:]==question:
                reply = data[:2]+struct.pack("!5H",0x8180,1,1,0,0)+question
                sock.sendto(reply+struct.pack("!HHHIH",0xc00c,1,1,30,4)+ipaddress.ip_address(IP).packed,
                            self.client_address)

    class Catalog(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length",0))
            require(0<length<=entry["maxRequestBytes"] and self.path==entry["queryPath"]
                    and self.headers["Host"]==hostname,"Richiesta al catalogo")
            query, = parse_qs(self.rfile.read(length).decode(),strict_parsing=True)["query"]
            # The journal is private to the disposable owner. Never copy queries to CI logs.
            with (root/"catalog-requests").open("a") as out:
                out.write(json.dumps([timestamp(),query])+"\n")
            records = load(root/"catalog-terms.json") if (root/"catalog-terms.json").exists() else []
            records.append(dict(term=probe,word=probe,label=probe.capitalize(),definition="Sonda sintetica"))
            words = intent_words(query)
            word = next((r for r in records if {r["word"]}==words or
                         "<"+entry["namespaces"][0]+r["term"]+">" in query),None)
            if not word:
                self.send_response(503)
                self.send_header("Retry-After","15")
                self.end_headers()
                return
            media, data = answer(entry,query,word,ADDRESS)
            self.send_response(200)
            self.send_header("Content-Type",media)
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    dns = socketserver.UDPServer((DNS,53),Resolver)
    server = ThreadingHTTPServer((IP,443),Catalog)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/etc/"+fence.UNIT+CA,root/"catalog.key")
    server.socket = tls.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=dns.serve_forever,daemon=True).start()
    (root/"catalog-ready").write_text(json.dumps([os.getpid(),Path("/proc/self/ns/net").stat().st_ino]))
    server.serve_forever()


def decision(view, visible, command, receipt):
    """Bind the on-screen text and enabled controls to the action and its owner receipt."""
    decision_page(view,visible,command)
    decision_receipt(command,receipt)


def decision_page(view,visible,command):
    fields(view,"contract challengeId revision practiceVersion discoveryVersion hasMore pollAfterSeconds columns")
    fields(command,"contract commandKey challengeId expectedVersion configurationHash expectedDiscoveryVersion ordinal offerId action")
    require(view["contract"]=="ouf.csv.discovery-view.v1" and not view["hasMore"]
            and command["challengeId"]==view["challengeId"]
            and command["expectedVersion"]==view["practiceVersion"]
            and command["expectedDiscoveryVersion"]==view["discoveryVersion"]
            and command["contract"]=="ouf.csv.discovery-decision.v1"
            and command["action"] in ("DISMISS","REQUEST_OFFER"),"Versione decisione THS")
    options = [c for c in view["columns"] if c["ordinal"]==command["ordinal"]]
    require(len(options)==1,"Colonna non visibile")
    col, = options
    fields(col,"ordinal state offerId label definition providerName requiresPublication actions")
    require(col["state"]=="CANDIDATE_AVAILABLE" and col["offerId"]==command["offerId"]
            and set(col["actions"])=={"REQUEST_OFFER","DISMISS"} and col["requiresPublication"] is True
            and visible==dict(label=col["label"],definition=col["definition"],provider=col["providerName"],
                              request=True,dismiss=True) and all(visible.values()), "Alternativa non provata nella pagina THS")


def decision_receipt(command,receipt):
    request = command["action"]=="REQUEST_OFFER"
    fields(receipt,"contract state ordinal practiceVersion selectionChanged"+(" requestId" if request else ""))
    require(receipt["contract"]==command["contract"]
            and receipt["state"]==("TERM_REVIEW_REQUIRED" if request else "DISMISSED")
            and receipt["ordinal"]==command["ordinal"] and receipt["practiceVersion"]==command["expectedVersion"]
            and receipt["selectionChanged"] is False, "Alternativa o decisione non provata nella pagina THS")


class Search:
    """Observe incremental THS snapshots. A candidate alone cannot prove recovery."""
    waiting = {"RETRY_WAIT","PARTIAL"}
    before = {"QUEUED","SEARCHING","WAIT_CLASSIFICATION","WAIT_HUMAN"}
    transitions = {
        "START": before | waiting,
        "WORKING": before | waiting,
        "WAIT": waiting | {"QUEUED","SEARCHING","CANDIDATE_AVAILABLE"},
        "OFFER": {"DISMISSED","TERM_REVIEW_REQUIRED"},
        "DONE": set(),
    }

    def __init__(self):
        self.position = -1
        self.columns = {}
        self.states = {}

    def read(self, view):
        # Two overlapping reads of the page may carry the same snapshot. The page ignores it, and so does this.
        if view["discoveryVersion"] <= self.position:
            return False
        for col in view["columns"]:
            ordinal, state = col["ordinal"], col["state"]
            previous = self.states.get(ordinal,"START")
            if state != self.columns.get(ordinal,{}).get("state"):
                print("Motivo Ricerca esterna, colonna", ordinal, state, flush=True)
            require(state in self.transitions[previous], "Transizione discovery inattesa")
            if state in self.before:
                stage = "WAIT" if previous=="WAIT" else "WORKING"
            elif state in self.waiting:
                stage = "WAIT"
            elif state=="CANDIDATE_AVAILABLE":
                stage = "OFFER"
            else:
                stage = "DONE"
            self.states[ordinal] = stage
            self.columns[ordinal] = col
        self.position = view["discoveryVersion"]
        return True

    def visible(self, view, ordinal):
        require(self.states.get(ordinal)=="OFFER" and self.position==view["discoveryVersion"],
                "Manca la ripresa nella scheda corrente")
        return dict(view,columns=[self.columns[ordinal]])


def intent_words(query):
    # A full-text synonym may be the other column's word. Only the intent selects the answer.
    terms = set(re.findall(r'CONTAINS\(\?search(?:Label|Description),"([^"]*)"',query))
    terms.update(re.findall(r'CONTAINS\(LCASE\(STR\((?:COALESCE\(\?label,\?resource\)|\?description)\)\),LCASE\("([^"]*)"',query))
    return {term.casefold() for term in terms}


def traffic(root, sample, records, since, probe=None):
    since = int(since)
    queries = [(int(stamp),query) for stamp,query in map(json.loads,(root/"catalog-requests").read_text().splitlines())
               if int(stamp)>=since]
    forbidden = [sample.filename,*sample.header,*(v for row in sample.rows for v in row if v)]
    seen, fetched = set(), set()
    for stamp,query in queries:
        allowed = [r for r in records if int(r["confirmed"])<=stamp]
        folded = query.casefold()
        require(not any(value.casefold() in folded for value in forbidden), "Dati della fonte verso il catalogo")
        if query.startswith("CONSTRUCT"):
            terms = set(re.findall(r"<https://[^>]+/([^/>]+)>",query.split(" FROM ")[0]))
            if probe and terms=={probe}:
                continue
            require(len(terms)==1 and terms <= {r["term"] for r in allowed if r["word"] in seen},
                    "Lettura RDF estranea")
            fetched.update(terms)
        else:
            words = intent_words(query)
            if probe and words=={probe}:
                continue
            require("SELECT" in query and len(words)==1 and words <= {r["word"] for r in allowed},
                    "Ricerca fuori lessico")
            seen.update(words)
    require(fetched=={r["term"] for r in records} and seen=={r["word"] for r in records},
            "Ricerca o descrizione RDF assente")


def restore(root, records):
    from prova_percorso import save_private
    # The server only gets vocabulary data. Nanosecond timing stays in the observer.
    save_private(root/"catalog-terms.json", [{k:r[k] for k in ("term","word","label","definition")}
                                             for r in records])


def search_columns(header,card,scenarios):
    from prova_percorso import GENERIC, LABEL_PROPERTY
    rows = card["meaningReview"]["columns"]
    lexicon = card.get("discoveryLexicon") or {}
    offered = {c["ordinal"]:c["lexiconEntryIds"] for c in lexicon.get("columns",[])}
    preferred, fallback, personal, reserved = map(header.index,scenarios["headings"])
    warnings = card["personalWarnings"]
    require([c["title"] for c in rows] == header
            and any(o["propertyIri"] == LABEL_PROPERTY for o in rows[1]["options"])
            and personal not in offered and warnings.get(header[personal]),
            "Campione privo delle condizioni locali richieste")
    groups = [[],[]]
    for i in dict.fromkeys([preferred,fallback,*range(len(rows))]):
        row = rows[i]
        if (i in (0,1,personal,reserved) or warnings.get(header[i])
                or (row.get("choice") or {}).get("open") is False):
            continue
        options = row["options"]
        if any(not o["label"].startswith(GENERIC) and o["label"].casefold() not in scenarios["generic"]
               for o in options):
            continue
        for key in offered.get(i,[]):
            terms = lexicon["entries"][key]
            if len(terms) != 1 or not re.fullmatch("[a-z]{2,32}",terms[0].casefold()):
                continue
            word = terms[0].casefold()
            if (word == scenarios["probe"] or word in (h.casefold() for h in header)
                    or word not in re.findall("[a-z]+",header[i].casefold())):
                continue
            groups[int(not options)].append(dict(ordinal=i,key=key,text=terms[0],word=word,empty=not options))
    for generic in groups[0]:
        for missing in groups[1]:
            if generic["word"] != missing["word"]:
                return [generic,missing]
    # MCP also probes the row class. A title with zero hits can still have generic options.
    for first in groups[0]:
        if first["ordinal"]!=preferred:
            continue
        for second in groups[0]:
            if second["ordinal"]==fallback and first["word"]!=second["word"]:
                print("Motivo Colonna senza proposte NON PROVATO. Entrambe hanno sole proposte generiche.",flush=True)
                return [first,second]
    reason = ("Catalogo installato senza due parole semplici distinte per Cerca. "
              "Servono una colonna con sole proposte generiche e una senza proprietà. "
              f"Alternative valide rispettivamente {len(groups[0])} e {len(groups[1])}.")
    print("Motivo",reason,flush=True)
    raise ValueError(reason)


def approval_pending(plan,expected):
    require(all(plan.get(k)==v for k,v in expected.items()), "Gruppo di adozione cambiato")
    if plan["state"] == "READY":
        require(not plan.get("choice") and plan["canPublish"] and plan["canDecide"],
                "Adozione non pronta")
        return True
    require(plan.get("choice")=="APPROVED" and plan["state"] in ("PUBLISHING","REFRESHING","DONE"),
            "Pubblicazione non decisa")
    return False


def reconcile_search(item,challenge,query):
    """Recover even if the process lost the HTTP response after the commit."""
    ordinal = item["ordinal"]
    require(type(ordinal) is int and ordinal>=0,"Colonna discovery non valida")
    if "meaning" in item:
        cmd = item["meaning"]
        saved = json.loads(query(f"""
            SELECT coalesce(json_agg(json_build_array(command_key,entry_id,lexicon_version)),'[]')
              FROM ouf_onboarding.csv_discovery_meaning_command
             WHERE challenge_id='{challenge}' AND ordinal={ordinal}
        """))
        if saved:
            require(saved == [[cmd["commandKey"],item["key"],cmd["lexiconVersion"]]],
                    "Conferma del lessico cambiata")
            item["confirmed"] = item["sent"]
        else:
            require("confirmed" not in item,"Conferma del lessico perduta")
    if "decision" in item:
        cmd = item["decision"]
        saved = json.loads(query(f"""
            SELECT coalesce(json_agg(json_build_array(request,receipt)),'[]')
              FROM ouf_onboarding.csv_discovery_offer
             WHERE challenge_id='{challenge}' AND ordinal={ordinal} AND request ? 'action'
        """))
        if saved:
            require(len(saved)==1 and saved[0][0]==cmd, "Decisione esterna cambiata")
            decision_receipt(cmd,saved[0][1])
            item["decided"] = True
        else:
            require(not item.get("decided"),"Decisione esterna perduta")


def check_card(progress, card, version):
    require(card["challenge_id"]==progress["ref"] and card["configuration_hash"]==progress["pin"]
            and card["rowModel"]["revision"]==progress["revision"] and card["lockVersion"]==version,
            "Scheda sostituita durante la ricerca")


def begin_exclusion(pilot, command, reserved):
    progress = pilot.discovery
    require(command["configurationHash"]==progress["pin"] and command["expectedVersion"]==progress["version"]
            and command["complete"] is False and "saving" not in progress
            and dict(ordinal=reserved,action="EXCLUDE",open=False,checked=False) in command["columns"],
            "Esclusione diversa da quella richiesta")
    progress["saving"] = command
    pilot.remember()


def saved_exclusion(pilot, card, receipt):
    progress = pilot.discovery
    command = progress["saving"]
    version = progress["version"]+1
    require(receipt["state"]=="SAVED" and receipt["version"]==version
            and command["expectedVersion"]==progress["version"] and command["configurationHash"]==progress["pin"],
            "Versione inattesa dopo il salvataggio")
    check_card(progress,card,version)
    choices = [dict(c["choice"],ordinal=c["ordinal"]) for c in card["meaningReview"]["columns"] if c.get("choice")]
    require(choices==command["columns"], "Scelte salvate diverse dalla scheda")
    progress["version"] = version
    del progress["saving"]
    pilot.remember()


def resume_card(pilot, card, query):
    progress = pilot.discovery
    if "saving" not in progress:
        check_card(progress,card,progress["version"])
        return
    # A concurrent EXCLUDE can look identical. Only our command key proves the lost reply.
    challenge = UUID(progress["ref"])
    key = UUID(progress["saving"]["commandKey"])
    saved = json.loads(query(f"""
        SELECT coalesce(json_agg(json_build_object('state',outcome,'version',version)),'[]')
          FROM ouf_onboarding.csv_meaning_command
         WHERE challenge_id='{challenge}' AND command_key='{key}'
    """))
    if saved:
        require(len(saved)==1,"Salvataggio non univoco")
        saved_exclusion(pilot,card,saved[0])
        return
    check_card(progress,card,progress["version"])
    del progress["saving"]
    pilot.remember()


def search_proof(second):
    proof = {"senza_proprieta" if second["empty"] else "due_generiche"}
    if second.get("decided") and second.get("operation") and second.get("restarted")==second["operation"]:
        proof.update({"porta_spenta","riavvio_porta"})
    else:
        print("Motivo Ricerca durante lo spegnimento della porta NON PROVATO",flush=True)
    return proof


def progress_of(root, lab, challenge, analysis, ordinal):
    """States and counters of the two owners. No word, address, identifier or value."""
    offer = f"""
        SELECT coalesce(string_agg(state||'='||n,','),'nessuna') FROM (
         SELECT state,count(*) n FROM ouf_onboarding.csv_discovery_offer
          WHERE challenge_id='{challenge}' AND ordinal={int(ordinal)} GROUP BY state ORDER BY state) s
    """
    require(re.fullmatch("[a-f0-9]{64}",analysis),"Analisi non valida")
    live = f"""
        SELECT concat_ws(' ',live->>'Stage','stato',live#>>'{{V2,State}}','chiamate',live->>'Attempts',
                         'attese',live->>'Failures','motivo',live->>'localOnlyReason')
          FROM (SELECT row_class#>'{{pipeline,Columns,{int(ordinal)},Live}}' live
                  FROM ouf_mcp.analysis_table_draft WHERE analysis_id='{analysis}') s
    """
    return "consegne "+lab.lab_query(root,"onboarding",offer)+" ricerca "+lab.lab_query(root,"mcp",live)


def shown(pilot, page, target, ordinal, detail, seconds=600):
    """The search acts for the person only while the chat asks. The page alone never moves it."""
    end = time.monotonic()+seconds
    while not target.is_visible():
        if time.monotonic() >= end:
            print("Motivo Ricerca esterna ferma, colonna", ordinal, detail(ordinal), flush=True)
            raise TimeoutError("La ricerca esterna non avanza")
        delay = pilot.keep_chat()
        pilot.pause(0)
        page.wait_for_timeout(1000*max(5,delay))  # Unlike sleep, it serves the routes of the page.


def renew_form(pilot, ref, headers, opened):
    """The journey signs in again every ten minutes. The open page then needs the key of the new session, as after a reload."""
    pilot.login()
    if pilot.renew == opened:
        return
    token = pilot.form_token(ref)
    name = token["csrfHeader"].lower()
    for key in [k for k in headers if k.lower()==name]:
        headers[key] = token["csrfToken"]


def tell_delivery(root, lab, analysis):
    """Explain a late proposal with states and codes only. It never fails the journey."""
    try:
        key = re.fullmatch("[0-9a-f]{64}",analysis)[0]
        rows = lab.lab_query(root,"mcp",f"""
            WITH h AS (SELECT revision, command_key::text k, checkpoint c FROM ouf_mcp.csv_row_revision
                        WHERE analysis_id='{key}' ORDER BY revision DESC LIMIT 1)
            SELECT concat_ws(' ', 'proposta', revision, c->>'State', 'invii', c->>'Dispatches', 'aperto', c->>'DispatchOpen',
                   'attesa', c->>'ServiceWait', 'rifiuti', c->>'Unexplained', 'guasti', c->>'ConsecutiveFailures',
                   'riprende', c->>'Due', 'rinvia', c->>'ResendAt', c->>'OwnerCause', c->>'Reasons', c#>>'{{Continuation,next,reasonCode}}') FROM h
            UNION ALL (SELECT concat_ws(' ', 'tentativo', a.state, a.dispatch_state, a.owner_status, a.owner_code, a.owner_due_reason, a.admitted_at)
              FROM h JOIN ouf_mcp.tool_attempt a ON a.idempotency_key=k OR a.idempotency_key LIKE '%:'||k
             ORDER BY a.admitted_at DESC LIMIT 4)
        """)
        for row in rows.splitlines():
            print("Motivo Invio", row[:300], flush=True)
        reads = lab.lab_query(root,"onboarding","""
            SELECT concat_ws(' ', 'lettura', binding_ref, resource_key, attempts, last_code, paused, retry_at, fence IS NOT NULL)
              FROM ouf_onboarding.api_fetch_recovery WHERE last_code IS NOT NULL OR fence IS NOT NULL
             ORDER BY retry_at DESC NULLS LAST LIMIT 6
        """)
        for row in reads.splitlines():
            print("Motivo Invio", row[:300], flush=True)
    except Exception as error:
        print("Motivo Invio non leggibile", type(error).__name__, flush=True)


def review(pilot, ref, card, scenarios, lab, since):
    """Drive the installed page. Every resource goes through the same verified Lab session."""
    # The rehearsal runs Python isolated: PYTHONPATH is ignored, so name the folder here.
    sys.path.append("/lab/browser")
    from playwright.sync_api import sync_playwright
    from prova_percorso import REVIEW
    from tools.site_profile.catalogues import configuration
    root = pilot.ths.root
    config = configuration(pilot.ths.site)
    cfg = config["fence"]
    owner = getattr(lab, "catalog_owner", "owner")
    check(root,cfg,owner=owner)
    lab.catalog_ready(root,config)
    challenge = str(UUID(ref))
    url = pilot.base+REVIEW+"api/"+challenge+"/discovery"
    meanings_url = url.removesuffix("discovery")+"meanings"
    plan_url = url.removesuffix("discovery")+"term-plan"
    plan_path = plan_url.removeprefix(pilot.base)
    personal, reserved = map(pilot.sample.header.index,scenarios["headings"][-2:])
    if not pilot.discovery:
        pilot.discovery = dict(ref=ref,since=str(since),pin=card["configuration_hash"],
                               searches=search_columns(pilot.sample.header,card,scenarios),
                               version=card["lockVersion"],revision=card["rowModel"]["revision"])
        pilot.remember()
    progress = pilot.discovery
    pin = progress["pin"]
    require(progress["ref"]==ref, "Altra revisione esterna")

    def query(sql):
        return lab.lab_query(root,"onboarding",sql)

    def detail(ordinal):
        return progress_of(root,lab,challenge,pilot.analysis,ordinal)

    if card is not None:
        resume_card(pilot,card,query)
    searches = progress["searches"]
    generic, adoption = [item["ordinal"] for item in searches]
    records, versions = [], {}
    feed = Search()
    for item in searches:
        reconcile_search(item,challenge,query)
        # The first poll returns the latest column, not its transition history.
        if item.get("operation"):
            feed.states[item["ordinal"]] = "OFFER" if item.get("decided") else "WAIT"

    def forward(route):
        nonlocal card
        req = route.request
        require(req.url.startswith(pilot.base+"/") and req.method in ("GET","POST"), "Origine THS laboratorio")
        headers = {k:v for k,v in req.headers.items() if k not in ("cookie","host","content-length","accept-encoding")}
        saving = req.frame.page == page and req.url==meanings_url and req.method=="POST"
        if saving:
            begin_exclusion(pilot,req.post_data_json,reserved)
        if req.frame.page == page and req.url in (url+"-meaning",url+"-decision") and req.method=="POST":
            cmd = req.post_data_json
            require(cmd["configurationHash"]==pin and cmd["challengeId"]==ref and cmd["ordinal"]==ordinal
                    and cmd["expectedVersion"]==progress["version"],
                    "Decisione su una scheda diversa")
            if req.url.endswith("-meaning"):
                require(cmd["action"]=="CONFIRM_MEANING" and cmd["lexiconEntryId"]==item["key"]
                        and cmd["lexiconVersion"]==card["discoveryLexicon"]["lexiconVersion"],
                        "Parola diversa dal pulsante")
                item.update(meaning=cmd,sent=timestamp())
            else:
                require(cmd["action"]==("DISMISS" if ordinal==generic else "REQUEST_OFFER"),
                        "Scelta diversa dal pulsante")
                decision_page(view_for_decision,visible,cmd)
                item["decision"] = cmd
            pilot.remember()
        if req.method=="POST":
            renew_form(pilot,ref,headers,opened)
        res = pilot.ths.send(req.url,req.method,headers=headers,data=req.post_data_buffer,expected=range(400,600))
        if res.status_code >= 400:
            try: code = re.fullmatch("[A-Z0-9_]{1,80}",str(res.json().get("code")))[0]
            except (ValueError,TypeError,AttributeError): code = "senza codice"
            print("Motivo Scheda",req.method,urlsplit(req.url).path.rsplit("/",1)[-1][-24:],res.status_code,code,flush=True)
        if saving and res.status_code==200:
            card = pilot.card(ref)["card"]
            saved_exclusion(pilot,card,res.json())
        if req.frame.page == page and req.url.startswith(url+"?after=") and res.status_code==200:
            view = res.json()
            require(view["challengeId"]==ref and view["practiceVersion"]==progress["version"]
                    and view["revision"]==progress["revision"], "Scheda sostituita durante la ricerca")
            if feed.read(view):
                versions[feed.position] = view
        route.fulfill(status=res.status_code,headers={k:v for k,v in res.headers.items()
            if k.lower() not in ("content-length","transfer-encoding","content-encoding","connection","set-cookie")},
            body=res.content)
        return res

    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    require(chrome,"Manca Chromium sul runner")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=chrome,headless=True)
        page = browser.new_page(service_workers="block")
        page.route("**/*",forward)
        page.set_default_timeout(120000)
        plan = pilot.get(plan_path) if progress.get("plan") else None
        pending = plan is None or approval_pending(plan,progress["plan"])
        opening = plan["replacementChallengeId"] if plan and plan["state"]=="DONE" else ref
        pilot.login()
        opened = pilot.renew
        page.goto(pilot.base+REVIEW+"?challenge="+str(UUID(opening)))
        def area(n, window=page):
            return window.locator('[aria-labelledby="column-'+str(n)+'"] .discovery-offer')
        def submit(button,suffix):
            with page.expect_response(lambda r:r.url==url+suffix and r.request.method=="POST") as pending:
                button.click()
            response = pending.value
            require(response.status==200,"Decisione discovery non registrata")
            command = response.request.post_data_json
            require(command["configurationHash"]==pin and command["challengeId"]==ref,
                    "Decisione su una scheda diversa")
            receipt = response.json()
            require(receipt["practiceVersion"]==progress["version"], "Versione diversa nella risposta discovery")
            return command,receipt

        # A deliberate exclusion differs from the compiler's empty provisional leaf.
        if not progress.get("plan"):
            choice = card["meaningReview"]["columns"][reserved].get("choice")
            if not choice:
                with page.expect_response(lambda r:r.url==meanings_url and r.request.method=="POST") as saved:
                    page.locator("#exclude-"+str(reserved)).check()
                require(saved.value.status==200 and saved.value.json()["state"]=="SAVED","Riservatezza non registrata")
            require(card["configuration_hash"]==pin and card["meaningReview"]["columns"][reserved]["choice"]["action"]=="EXCLUDE",
                    "Scelta riservata non conservata")
        for item in searches:
            ordinal, word = item["ordinal"],item["word"]
            box = area(ordinal)
            # Keep the first 503 independent. Only a fresh second confirmation proves a wait with the port down.
            interrupt = ordinal==adoption and "confirmed" not in item
            with lab.port_off(root,config) if interrupt else nullcontext() as resume:
                if "confirmed" not in item:
                    require(query(f"""
                        SELECT NOT EXISTS (SELECT FROM ouf_onboarding.csv_discovery_offer
                         WHERE challenge_id='{challenge}' AND ordinal={ordinal})
                    """)=="t","Ricerca già iniziata prima della conferma")
                    button = box.get_by_role("button",name="Cerca «"+item["text"]+"»",exact=True)
                    command, receipt = submit(button,"-meaning")
                    require(receipt["state"]=="RECORDED" and receipt["searchState"]=="QUEUED",
                            "Conferma del lessico non registrata")
                    item["confirmed"] = item["sent"]
                    pilot.remember()
                records.append(dict(word=word,term="p"+str(ordinal),confirmed=item["confirmed"],
                                    label=word.capitalize()+" lunare",definition="Misura sintetica "+str(ordinal)))
                if "operation" not in item:
                    shown(pilot,page,box.get_by_text(re.compile("temporaneamente indisponibile|Attendo gli altri cataloghi")),
                          ordinal,detail)
                    require(page.locator("#exclude-"+str(ordinal)).is_enabled(), "Pagina bloccata dal catalogo")
                operation = query(f"""
                    SELECT DISTINCT operation_id FROM ouf_onboarding.csv_discovery_offer
                     WHERE challenge_id='{challenge}' AND ordinal={ordinal} AND state IN ('RETRY_WAIT','PARTIAL')
                """)
                operation = str(UUID(operation))
                require(len({r["word"] for r in records})==len(records) and word.casefold()!=scenarios["probe"],
                        "Lessico del campione ambiguo")
                require(item.setdefault("operation",operation)==operation,"Operazione di ricerca cambiata")
                pilot.remember()  # WAIT must be durable before the provider may answer.
                if interrupt:
                    resume()
                    item["restarted"] = operation
                    pilot.remember()
            held = None
            if not item.get("decided"):
                restore(root,records)
                request = box.get_by_role("button",name="Chiedi questa proposta",exact=True)
                dismiss = box.get_by_role("button",name="Ignora",exact=True)
                shown(pilot,page,request,ordinal,detail)
                request.scroll_into_view_if_needed()
                require(box.locator("h5").is_visible() and box.locator("p").nth(0).is_visible()
                        and box.locator("p").nth(1).is_visible() and request.is_visible() and dismiss.is_visible()
                        and not box.locator("a,script,img").count(),"Proposta non leggibile")
                visible = dict(label=box.locator("h5").inner_text(),definition=box.locator("p").nth(0).inner_text(),
                               provider=box.locator("p").nth(1).inner_text().split(" · ")[0],
                               request=request.is_enabled(),dismiss=dismiss.is_enabled())
                require(visible["label"]==records[-1]["label"] and visible["definition"]==records[-1]["definition"],
                        "Testo estraneo al vocabolario sintetico")
                if ordinal==generic:
                    # The second window submits against the same snapshot. Hold its actual
                    # POST in flight until the first commit, without altering the command.
                    other = browser.new_page(service_workers="block")
                    delayed = []
                    def interleave(route):
                        if route.request.url==url+"-decision":
                            delayed.append(route)
                        else:
                            forward(route)
                    other.route("**/*",interleave)
                    other.goto(page.url)
                    with other.expect_request(url+"-decision"):
                        area(ordinal,other).get_by_role("button",name="Chiedi questa proposta",exact=True).click()
                    page.bring_to_front()
                view_for_decision = feed.visible(versions[feed.position],ordinal)
                if ordinal==generic:
                    held, = delayed
                    item["competing"] = held.request.post_data_json
                command, receipt = submit(dismiss if ordinal==generic else request,"-decision")
                require(command["ordinal"]==ordinal and command["action"]==("DISMISS" if ordinal==generic else "REQUEST_OFFER"),
                        "Scelta diversa dal pulsante")
                decision_receipt(command,receipt)
                item["decided"] = True
                pilot.remember()
            command = item["decision"]
            if ordinal==generic and not item.get("denied"):
                competing = item["competing"]
                require(competing["action"]=="REQUEST_OFFER" and competing["commandKey"]!=command["commandKey"]
                        and all(competing[key]==command[key] for key in ("offerId","ordinal","challengeId",
                                     "expectedDiscoveryVersion","configurationHash","expectedVersion")),
                        "Finestre non concorrenti")
                if held:
                    denied = forward(held)
                else:
                    # Only the held, losing window remains. Renew CSRF without
                    # changing its command key or the competing snapshot.
                    token = pilot.form_token(ref)
                    denied = pilot.ths.send(url+"-decision","POST",json=competing,expected=(409,),
                        headers={"Origin":pilot.base,token["csrfHeader"]:token["csrfToken"],"Accept":"application/json"})
                require(denied.status_code==409 and denied.json()["code"]=="DISCOVERY_CARD_STALE",
                        "Seconda decisione non respinta")
                item["denied"] = True
                pilot.remember()
                if held:
                    other.close()
            offer = str(UUID(command["offerId"]))
            require(query(f"""
                SELECT count(*) FILTER (WHERE state='CANDIDATE_AVAILABLE')=1
                   AND count(*) FILTER (WHERE request ? 'action')=1 AND bool_and(offer_id='{offer}')
                   AND bool_and(challenge_id='{challenge}' AND ordinal={ordinal})
                  FROM ouf_onboarding.csv_discovery_offer WHERE operation_id='{operation}'
            """)=="t","Consegna o decisione non unica")

        if pending:
            publish = page.get_by_role("button",name="Approva e pubblica tutti i significati",exact=True)
            publish.wait_for()
            plan = pilot.get(plan_path)
            require(plan["state"]=="READY" and plan["itemCount"]==1 and plan["canPublish"]
                    and plan["canDecide"] and plan["originalChallenge"]==ref, "Adozione non pronta")
            check_card(progress,pilot.card(ref)["card"],progress["version"])
            expected = progress.setdefault("plan",{k:plan[k] for k in ("originalChallenge","planId","hash","itemCount")})
            require(approval_pending(plan,expected),"Piano già deciso")
            pilot.remember()
            page.get_by_label("Dopo la pubblicazione, aggiorna le scelte per queste colonne.").check()
            with page.expect_response(lambda r:r.url==plan_url+"/decision") as approved:
                publish.click()
            result = approved.value.json()
            require(result["choice"]=="APPROVED" and result["hash"]==plan["hash"],"Pubblicazione non decisa")
        patience = time.time()+300
        while True:
            done = pilot.get(plan_path)
            require(not approval_pending(done,progress["plan"]),"Pubblicazione non decisa")
            if time.time() > patience:
                tell_delivery(root,lab,pilot.analysis)
                patience = time.time()+120
            if done["state"]=="DONE":
                break
            # The page moves the publication, the open chat sends the refreshed proposal.
            delay = pilot.keep_chat() if done.get("awaitingCsv") else 0
            pilot.pause(0)
            page.wait_for_timeout(1000*max(5,delay))  # Unlike sleep, it serves the routes of the page.
        page.locator("#meaning-"+str(adoption)+"-0").wait_for()
        require(done["published"] and done["replacementChallengeId"]!=ref,
                "Revisione pubblicata assente")
        new = pilot.card(done["replacementChallengeId"],new_catalog=True)["card"]
        column = new["meaningReview"]["columns"][adoption]
        iri = cfg["catalogs"][0]["namespaces"][0]+records[-1]["term"]
        require(sum(o["propertyIri"]==iri for o in column["options"])==1 and not column.get("choice")
                and new["termVerification"]=="COMPLETE" and new["meaningReview"]["columns"][reserved]["choice"]["action"]=="EXCLUDE",
                "Offerta pubblicata non verificata o scelta sovrascritta")
        browser.close()
    require(query(f"""
        SELECT NOT EXISTS (SELECT FROM ouf_onboarding.csv_discovery_offer
          WHERE challenge_id='{challenge}' AND ordinal IN (1,{personal},{reserved}))
    """)=="t","Attivita su una colonna locale")
    traffic(root,pilot.sample,records,progress["since"],scenarios["probe"])
    check(root,cfg,owner=owner)
    proof = {"esterna","attesa","due_finestre","ripresa_catalogo","alternativa_visibile","decisione_esterna","adozione",
             "offerta_verificata","pagina_attiva","generica","lessico","recinto_catalogo",
             "personale","riservata","specifica"}
    return proof | search_proof(searches[1])


if __name__=="__main__":
    serve(Path(sys.argv[-1]), *sys.argv[1:-1])

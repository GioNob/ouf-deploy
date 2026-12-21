"""Sequenza D-166. Evidenze locali, nessun riarmo delle code."""
import json
import re
import secrets
import subprocess
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import attese
import guasti
import osservazioni as sql

LETTURA = "ouf.semantic.row-model.read"
NOTIFICA = "ouf.onboarding.row-model.invalidate"
BASE = "/api/internal/v1/"
CATALOGO = BASE+"semantic/row-model/catalog"
AVVISO = "/api/internal/v2/onboarding/row-model/catalog-changed"
REVOCHE = BASE+"udp/row-model/authorization/decisions"


def verifica(ok, motivo):
    if not ok:
        raise ValueError(motivo)


def ora():
    return datetime.now(timezone.utc).isoformat()


class Prova:
    def __init__(self, b, api):
        self.b, self.api = b, api
        self.dati = {}

    def compose(self, *args, **kw):
        return self.api.compose(self.b, *args, capture_output=True, check=True, timeout=90, **kw).stdout

    def leggi(self, query, modulo="onboarding"):
        return guasti.leggi(self.b, self.api.compose, modulo, query)

    def servizio(self, nome, *args, corpo=None):
        esito = self.api.strumento(self.b, "/servizi/"+nome+".py", *args, capture_output=True,
                                    input=corpo, timeout=300, check=True)
        if nome != "prova":
            return json.loads(esito.stdout.splitlines()[-1])

    def log(self, servizio):
        return self.compose("logs","--no-log-prefix","--since",self.dati["inizio"],servizio)

    def esame(self, guasto=False):
        seme = self.dati["seme"] = secrets.randbelow(10**9)
        prima = {x["id"] for x in self.leggi(sql.ESECUZIONI)}
        self.dati["prima"] = sorted(prima)
        codice = self.api.esame(self.b, SimpleNamespace(seme=seme,righe=240,csv=["A"],
                                                        apri=0,dichiara=[],guasto=guasto))
        dopo = [x for x in self.leggi(sql.ESECUZIONI) if x["id"] not in prima]
        self.dati["pratiche"] = dopo
        verifica(codice == 0 and len(dopo)==1 and dopo[0]["fase"]=="VISIBLE" and dopo[0]["ricevuta"],
                 "esame A o unicita VISIBLE non comprovati")
        return dopo[0]

    @contextmanager
    def negato(self, capability):
        try:
            self.servizio("prova","revoca",capability)
            yield
        finally:
            self.servizio("prova","permessi",capability)

    def catalogo(self):
        def sonda():
            return self.servizio("caldo","sonda")
        self.dati["catalogo"] = sonda()
        verifica(self.dati["catalogo"]["catalogHash"],"catalogo iniziale assente")
        with self.negato(LETTURA):
            risposta = self.dati["ths2"] = guasti.attendi(sonda,lambda r:r["status"]!=200)
            verifica(risposta["status"]==403,"atteso 403 catalogo")
        guasti.attendi(sonda,lambda r:r["status"]==200 and r["catalogHash"])
        self.esame()
        epoca, = self.leggi(sql.EPOCA)
        self.dati["epocaPrima"] = epoca
        def processo():
            return self.compose("ps","-q","semantic","semantic-tls").splitlines()
        pid = processo()
        avvio = pid
        def partenze():
            return subprocess.check_output(["docker","inspect","--format","{{.State.StartedAt}}",*avvio],
                                           text=True,timeout=20).splitlines()
        self.dati["avvioSemantic"] = partenze()
        with self.negato(NOTIFICA):
            termine = self.dati["termine"] = self.servizio("caldo","pubblica")
            def coda():
                return [x for x in self.leggi(sql.OUTBOX,"semantic") if x["insieme"]==termine["insieme"]]
            pronto, = guasti.attendi(coda,lambda xs:xs and xs[0]["stato"]=="READY" and xs[0]["errore"])
            self.dati["ths7"] = pronto
        ack, = guasti.attendi(coda,lambda xs:xs and xs[0]["stato"]=="ACKED",1200)
        self.dati["ack"] = ack
        self.dati["epocaDopo"], = self.leggi(sql.EPOCA)
        verifica(ack["id"]==pronto["id"] and ack["hash"]==pronto["hash"] and self.dati["epocaDopo"]>epoca,
                 "evento o epoca discordante")
        guasti.attendi(lambda:self.servizio("caldo","cerca",termine["termine"]),lambda r:r["uri"]==termine["uri"])
        verifica(len(pid)==2 and processo()==pid and partenze()==self.dati["avvioSemantic"],"Semantic ricreato")
        log = self.log("gateway-privato")
        avviso = re.search(r"D166 avviso SOURCE_ADMISSION_DENIED "+re.escape(NOTIFICA)+r" ([A-Z_]+) retry=(\\d*)",log)
        if avviso:
            self.dati["avvisoTHS7"] = dict(capability=NOTIFICA,reason=avviso[1],retryAfter=avviso[2])
        for path in (CATALOGO,AVVISO):
            codici = re.findall(r'"POST '+re.escape(path)+r' [^"]+" (\d{3}) ',log)
            verifica("403" in codici and "503" not in codici,"diniego non provato "+path)
        verifica(risposta["code"]=="SOURCE_ADMISSION_DENIED" and risposta["capabilityId"]==LETTURA and
                 (risposta["reason"] or risposta["reasonCode"]), "motivo o capability THS 2 assenti")

    def indisponibile(self):
        ricevute = """select json_build_object('id',analysis_id,'numero',count(*))
            from ouf_mcp.analysis_table_receipt where receipt->>'phase'='DISCOVERY'
            and not receipt?'outcomes' group by analysis_id"""
        prima = {x["id"] for x in self.leggi(ricevute,"mcp")}
        self.esame(True)
        scelta, = [x for x in self.leggi(ricevute,"mcp") if x["id"] not in prima]
        verifica(scelta["numero"]==1,"scelta della classe non univoca")
        self.dati["sceltaUnica"] = scelta
        verifica(re.search(r' 503 ', self.log("gateway")+"\n"+self.log("gateway-privato")),
                 "503 Authorization non osservato")
        with attese.Via(self.b,"semantic"):
            r = self.dati["semantic"] = self.servizio("caldo","sonda")
            verifica(r["status"]==503 and r["code"]!="SOURCE_ADMISSION_DENIED","503 Semantic non prodotto")
        self.dati["ripresa"] = guasti.attendi(lambda:self.servizio("caldo","sonda"),lambda r:r["status"]==200 and r["catalogHash"])

    def riavvia(self,*servizi):
        self.compose("restart",*servizi)
        self.api.attendi(self.b,servizi,300)

    def revoca(self):
        pratica = self.esame()
        grant, = self.leggi(sql.letture(pratica["id"]))
        self.dati["lettura"] = grant
        with ExitStack() as stack:
            rete = stack.enter_context(attese.Via(self.b,"udp"))
            evento = self.dati["revoca"] = self.servizio("revoca",corpo=json.dumps(grant))
            leggi = lambda:self.leggi(sql.consegne(evento["evento"]))
            self.dati["interruzione"] = guasti.attendi(leggi, lambda xs:len(xs)==2 and
                all(x["stato"]=="ACK" if x["destinatario"]!="UDP" else x["stato"]!="ACK" and x["tentativi"] for x in xs))
            self.dati["tempo"] = stack.enter_context(guasti.avanti(self.b,self.api.compose,25))
            with guasti.guasto(self.b,REVOCHE,"perdi"):
                rete.rimetti()
                guasti.attendi(lambda:self.log("gateway-privato"),
                    lambda s:re.search("D166 risposta persa 2[0-9]{2} "+REVOCHE,s),1200)
            self.riavvia("onboarding","onboarding-tls")
            finale = self.dati["consegne"] = guasti.attendi(leggi,lambda xs:xs and all(x["stato"]=="ACK" for x in xs),1200)
            sql.verifica_consegne(finale)
            richieste = self.log("gateway-privato").split("D166 risposta persa ")[-1]
            esiti = re.findall(r'"POST '+REVOCHE+r'(/lookup)? [^"]+" (\d{3}) ',richieste)
            # La prima riga access dopo il filtro puo essere il 502 della risposta persa.
            if esiti and esiti[0]==("", "502"):
                esiti.pop(0)
            verifica(esiti and esiti[0][0]=="/lookup" and all(p for p,_ in esiti),
                     "reinvio prima della riconciliazione")
            self.dati["riconciliazione"] = esiti

    @contextmanager
    def driver(self, dati):
        comando, interno, sessione = self.api.prepara_giro(self.b, SimpleNamespace(
            csv=dati/"A.csv", umano=dati/"A.human.json", registro=dati/"A.jsonl",
            modello="registro", apri=0, dichiara=[]))
        self.dati["sessione"] = sessione.name
        nome = self.b.progetto+"-driver-"+uuid4().hex
        with subprocess.Popen(["docker","compose","--env-file",str(self.b.generati/"compose.env"),
                *guasti.file_compose(self.b),"--progress","quiet","run","--name",nome,
                *comando[1:],"--registry",interno+"registro.jsonl"]) as processo:
            try:
                yield processo
            finally:
                if processo.poll() is None:
                    try:
                        subprocess.run(["docker","stop","-t","5",nome],check=True,timeout=30,capture_output=True)
                    finally:
                        if processo.poll() is None:
                            processo.kill()

    def lotto(self, effetto, variante=None):
        scaduto = effetto=="SCADUTO"
        percorso = {"INSTALL":BASE+"udp/lot-control/ONBOARDING/install",
                    "PROMOTE":BASE+"onboarding/lot-runs/resolve PROMOTE"}.get(effetto,BASE+"onboarding/ingestion-decision")
        udp = effetto in ("INSTALL","PROMOTE")
        prima = {x["id"] for x in self.leggi(sql.ESECUZIONI)}
        seme = self.dati["seme"] = secrets.randbelow(10**9)
        dati = self.api.dati_sintetici(self.b,seme,240)
        self.dati["prima"] = sorted(prima)
        self.b.parametri["consenso"] = "breve" if scaduto else "null"
        def nuove():
            return [x for x in self.leggi(sql.ESECUZIONI) if x["id"] not in prima]
        def giornale():
            return self.compose("exec","-T","ingestion-tls","sh","-c",
                "find /stato/giornale /stato/autorita -type f -exec sha256sum {} +").splitlines()
        try:
            with ExitStack() as stack:
                comando = stack.enter_context(guasti.guasto(self.b, percorso, "503" if udp else "403"))
                lavoro = stack.enter_context(self.driver(dati))
                segno = "D166 rifiuto "+("503 " if udp else "403 ")+percorso.split()[0]
                guasti.attendi(lambda:self.log("gateway-privato"),lambda s:segno in s,900)
                iniziale, = nuove()
                self.dati["interruzione"] = iniziale
                verifica(iniziale["fase"]!="VISIBLE","effetto anticipato")
                if not udp:
                    self.dati["giornale"] = giornale()
                    verifica(self.dati["giornale"] and iniziale["grant"],"giornale o grant assente")
                self.dati["tempo"] = stack.enter_context(guasti.avanti(self.b,self.api.compose,30 if udp else 25))
                if not udp:
                    self.riavvia("ingestion-tls")
                    verifica(set(self.dati["giornale"]) & set(giornale()),"giornale non conservato")
                if not variante:
                    comando.write_text("")
                else:
                    url = BASE+"onboarding/lot-candidates/resolve" if udp else percorso

                    comando.write_text(variante+" "+url)
                    segno = "D166 controprova "+variante+" "+url
                    guasti.attendi(lambda:self.log("gateway-privato"),lambda s:segno in s,1200)
                    self.dati["rispostaSimulata"] = variante
                    # Controllare anche il successivo tentativo per le risposte temporaneamente invalide.
                    if variante in ("ABSENT","EXPIRED"):
                        guasti.attendi(lambda:self.log("gateway-privato"),lambda s:s.count(segno)>=2,1200)
                    else:
                        guasti.attendi(nuove,lambda xs:xs and (xs[0]["incidente"] or xs[0]["avviso"]),1200)
                    finale, = nuove()
                    self.dati["finale"] = finale
                    verifica(finale["fase"]!="VISIBLE" and finale["ricevuta"]==iniziale["ricevuta"],
                             "effetto dopo un diniego")
                    prove = [p for p in self.leggi(sql.PROVE,"udp") if p["source"]==finale["source"]]
                    verifica(not any(p["effetto"].startswith(effetto) for p in prove) if udp else not finale["ricevuta"],
                             "prova o ricevuta dopo il diniego")
                    self.dati["nessunEffetto"] = True
                    return
                finale, = guasti.attendi(nuove,lambda xs:xs and
                    (xs[0]["fase"]=="VISIBLE" or scaduto and xs[0]["consenso"] or xs[0]["incidente"]=="CONSENT_EXPIRED"),1800)
                self.dati["finale"] = finale
                verifica(finale["id"]==iniziale["id"],"pratica sostituita")
                if scaduto:
                    avviso = guasti.attendi(lambda:self.servizio("caldo","stato",finale["source"],finale["id"]),
                        lambda s:s["stato"]=="HELD" and s["codice"]=="CSV_CONSENT_EXPIRED")
                    verifica("amministratore" in avviso["messaggio"] and "THS" in avviso["messaggio"]
                             and not finale["ricevuta"] and finale["fase"]!="VISIBLE","avviso consenso assente")
                    self.dati["avvisoTHS"] = avviso
                else:
                    verifica(finale["fase"]=="VISIBLE" and finale["ricevuta"],"manca VISIBLE")
                    if udp:
                        prove = self.dati["prove"] = [p for p in self.leggi(sql.PROVE,"udp") if p["source"]==finale["source"]]
                        sql.verifica_prove(prove,effetto,finale["outcome"])
                        log = self.log("gateway-privato")
                        for prova in prove:
                            traccia = "D166 recheck "+prova["attestazione"]+" "+prova["effetto"]
                            if traccia in log:
                                self.dati["richiestaIntegrale"] = traccia
                                intervallo = log.split(traccia,1)[1].split("D166 approvato "+prova["prova"],1)
                                if len(intervallo)==2 and re.search(r'POST /api/internal/v1/ingestion/mapping-compatibility [^"]+" 200 ',intervallo[0]):
                                    self.dati["check"] = prova["prova"]
                    else:
                        verifica(finale["generazione"]>iniziale["generazione"] and finale["tecnica"]
                            and finale["attestazioni"]==["AUTHORIZATION","ONBOARDING"]
                            and all(finale[k] and iniziale[k]==finale[k] for k in ("grant","comando","scope","pub")),
                            "rinnovo non comprovato")
                if not scaduto:
                    verifica(lavoro.wait(timeout=900)==0 and self.api.righe(self.b,self.dati["sessione"])==0,
                             "oracolo CSV non verificato")
                    self.dati["oracolo"] = True
                    verifica(finale["consenso"] is None,"consenso atteso senza limite")
                    self.dati["consensoNullo"] = True
        finally:
            self.b.parametri.pop("consenso",None)

    def fornitore(self):
        stato = self.b.generati/"tempo/fornitore"
        def eventi():
            return [json.loads(x) for x in self.log("fornitore").splitlines() if x.startswith("{")]
        prima = {i["id"] for i in self.leggi(sql.DIPENDENZE,"semantic")}
        def incidenti():
            return [i for i in self.leggi(sql.DIPENDENZE,"semantic") if i["id"] not in prima]
        try:
            stato.write_text("ko")
            self.dati.update(self.servizio("caldo","scoperta"))
            aperto, = guasti.attendi(incidenti,lambda xs:xs and xs[0]["incidente"]=="OPEN")
            self.dati["aperto"] = aperto
            verifica(aperto["errore"]=="PROVIDER_HTTP_503","incidente estraneo alla prova")
            guasti.attendi(incidenti,lambda xs:xs and xs[0]["stato"] in ("BLOCKED","PAUSED_EXHAUSTED"))
            with guasti.avanti(self.b,self.api.compose,25) as tempi:
                self.dati["tempo"] = tempi
                guasti.attendi(eventi,lambda xs:any(x["sonda"] and x["status"]==503 for x in xs),1200)
                stato.write_text("ok")
                chiuso, = guasti.attendi(incidenti,lambda xs:xs and xs[0]["incidente"]=="RESOLVED",1800)
                self.dati["chiuso"] = chiuso
                verifica(chiuso["id"]==aperto["id"] and chiuso["stato"]=="HEALTHY" and chiuso["risolto"],
                         "incidente non risolto")
                self.dati["sonde"] = eventi()
                sql.verifica_sonde(self.dati["sonde"])
        finally:
            stato.write_text("ok")


SCENARI = {
    "0-sano": ("esame",),
    "1-catalogo": ("catalogo",),
    "2-indisponibilita": ("indisponibile",),
    "3-revoca": ("revoca",),
    "4-lotto": ("lotto","RINNOVO"),
    "5-consenso": ("lotto","SCADUTO"),
    "5-campo-assente": ("lotto","RINNOVO","ABSENT"),
    "5-veto": ("lotto","INSTALL","VETO"),
    "5-revoca": ("lotto","INSTALL","REVOKED"),
    "5-sostituzione": ("lotto","INSTALL","SUPERSEDED"),
    "5-impronta": ("lotto","INSTALL","CONTENT_CHANGED"),
    "6-install": ("lotto","INSTALL"),
    "6-promote": ("lotto","PROMOTE"),
    "6-install-scaduta": ("lotto","INSTALL","EXPIRED"),
    "6-install-veto": ("lotto","INSTALL","VETO"),
    "6-promote-scaduta": ("lotto","PROMOTE","EXPIRED"),
    "6-promote-veto": ("lotto","PROMOTE","VETO"),
    "7-fornitore": ("fornitore",),
}
RICHIESTE = {
    "0": ("pratiche",),
    "1": ("ths2","ths7","ack","termine","pratiche","avvisoTHS7"),
    "2": ("semantic","ripresa","pratiche","sceltaUnica"),
    "3": ("revoca","consegne","tempo","interruzione","riconciliazione"),
    "4": ("giornale","interruzione","tempo","finale","oracolo"),
    "5": ("tempo","interruzione","finale","avvisoTHS","consensoNullo"),
    "6": ("tempo","interruzione","finale","prove","richiestaIntegrale","check","oracolo"),
    "7": ("tempo","richiesta","sonde","aperto","chiuso"),
}


def salva(cartella, nome, dati):
    tmp = cartella/(nome+".tmp")
    tmp.write_text(json.dumps(dati,indent=2,ensure_ascii=False),encoding="utf8")
    tmp.replace(cartella/(nome+".json"))


def esegui(b, api):
    if not b.parametri.get("riprese") or b.progetto!="ouf-banco-d166":
        raise SystemExit("riprese richiede il profilo isolato d166/banco.json")
    provenienza = {p.name:p.read_text().strip() for p in (b.dati/"sorgenti").glob("*")
                   if p.suffix in (".base",".sha256") and p.is_file()}
    for p in (b.generati/"bundle/bundle.sha256",b.dati/"sorgenti/gateway.d166.json"):
        if p.is_file():
            provenienza[p.name] = json.loads(p.read_bytes()) if p.suffix==".json" else p.read_text().strip()
    if not (provenienza.get("bundle.sha256") and provenienza.get("gateway.d166.json")
            and all(provenienza.get(m+".base","").startswith(spec["rif"]) and provenienza.get(m+".sha256")
                    for m,spec in b.moduli.items())):
        raise SystemExit("D-166 non pronto: impronte o riferimenti mancanti o diversi. Eseguire costruisci e accendi.")
    try:
        stato = api.sonda(b, api.SONDE)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"D-166 non pronto: sonde non eseguibili ({exc}). Verificare accendi.") from exc
    guasti = [s for s in api.SONDE if stato.get(s) != "pronto"]
    if guasti:
        raise SystemExit("D-166 non pronto: verificare accendi e salute per " + ", ".join(guasti))
    cartella = b.dati/"riprese"/uuid4().hex
    cartella.mkdir(parents=True)
    print("Rapporti",cartella,flush=True)
    salva(cartella,"sorgenti",provenienza)
    esiti = {}
    for nome,(metodo,*args) in SCENARI.items():
        prova = Prova(b,api)
        d = prova.dati
        d.update(scenario=nome,inizio=ora(),esito="IN_CORSO")
        salva(cartella,nome,d)
        try:
            if nome=="5-consenso":
                rinnovo = json.loads((cartella/"4-lotto.json").read_bytes())
                d["consensoNullo"] = rinnovo.get("consensoNullo") and rinnovo["esito"]=="PASS"
            getattr(prova,metodo)(*args)
            d["esito"] = "PASS"
        except (Exception,SystemExit) as exc:
            d["esito"] = "FAIL"
            d["errore"] = type(exc).__name__
            if isinstance(exc,(ValueError,RuntimeError,TimeoutError)):
                d["motivo"] = str(exc)[:240]
        finally:
            d["fine"] = ora()
            richieste = (("interruzione","tempo","finale","rispostaSimulata","nessunEffetto")
                         if metodo=="lotto" and len(args)==2 else RICHIESTE[nome[0]])
            d["mancanti"] = [campo for campo in richieste if not d.get(campo)]
            if d["mancanti"] or d["esito"]=="IN_CORSO":
                d["esito"]="FAIL"
            esiti[nome] = d["esito"]
            salva(cartella,nome,d)
            salva(cartella,"riepilogo",esiti)
            print(nome,d["esito"],flush=True)
        if nome=="0-sano" and d["esito"]!="PASS":
            raise SystemExit("D-166: riferimento 0-sano fallito, riprese interrotte. Vedi " + str(cartella/"0-sano.json"))
    return int(any(v!="PASS" for v in esiti.values()))

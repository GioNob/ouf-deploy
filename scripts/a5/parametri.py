"""Modello e diagnostica senza riportare valori o chiavi fornite dall'utente."""
import ipaddress
import re
import sys
from urllib.parse import urlsplit

from scripts.a5 import machine, tls_pubblico as tls
from tools.module_release import contract, reprocessing
from tools.site_profile import access, authorization, csv_config, first_site, ontopia, postgres, schema

ORIGIN = {
    "ambiente":"responsabile installazione, laboratorio isolato o produzione",
    "runner":"gestore GitHub, true obbligatorio in produzione",
    "generation":"sistemista, nome nuovo per percorsi, reti e runner",
    "custode":"sistemista, nuovo account Linux di custodia, laboratorio per esecuzione locale",
    "runnerAccount":"sistemista, nuovo account Linux separato per il runner",
    "zone":"gestore DNS, dominio base",
    "dnsName":"hostname completo del server registrato nel DNS",
    "address":"piano di rete, IPv4 del server con prefisso",
    "subnet":"piano di rete, rete privata libera dei moduli /24 o più ampia",
    "storageSubnet":"piano di rete, rete privata libera del deposito /24 o più ampia",
    "etcdSubnet":"piano di rete, rete privata libera di etcd /24 o più ampia",
    "tenant":"identificativo logico concordato con IAM",
    "realm":"gestore IAM, nome del realm da creare",
    "admin":"gestore IAM, nome amministratore Keycloak",
    "adminRole":"responsabile permessi, ruolo amministratore delle autorizzazioni",
    "operatorRole":"responsabile permessi, ruolo operatore",
    "iamKind":"responsabile installazione, keycloak-ouf oppure existing-iam se il gestore delle identità esiste già",
    "iamExternal":"gestore IAM, {} con keycloak-ouf oppure i fatti prodotti dalla verifica del gestore esistente",
    "callback":"gestore chatbot, URI HTTPS esatto di ritorno OAuth",
    "publisher":"titolare del catalogo, denominazione editore",
    "ipaCode":"codice dell'ente nell'Indice PA",
    "owner":"titolare dati, identificativo del proprietario",
    "reviewOffice":"titolare dati, codice ufficio revisore",
    "officeEmail":"rubrica dell'ufficio revisore, email istituzionale",
    "officeName":"rubrica dell'ufficio revisore, denominazione",
    "catalogTitle":"editore, titolo pubblico del catalogo",
    "catalogDescription":"editore, descrizione pubblica del catalogo",
    "decisionRef":"responsabile dati, riferimento alla decisione sulla copia OntoPiA",
    "ontopia":"fonte degli aggiornamenti autorizzata dal responsabile dati",
    "ontopia.repository":"repository GitHub proprietario/progetto o @initial dalla versione",
    "ontopia.branch":"ramo approvato, HEAD per quello predefinito",
    "observer":"DBA, nome del ruolo temporaneo di lettura",
    "semanticService":"DBA, nome servizio libpq per Semantic",
    "postgres":"DBA, {} per calcolo automatico oppure vincoli interi in memoryMiB, sharedBuffersMiB e maxConnections",
    "rawRetentionDays":"responsabile conservazione, giorni di conservazione dei file, minimo 90",
    "mandateOwnerPath":"gestore THS, percorso personale locale dei mandati, vuoto per omettere il collegamento",
    "quarantineChannel":"gestore Onboarding, true solo con adattatore QuarantineChannel nel JAR, altrimenti false",
    "csvTerms":"curatore semantico, {} deriva gli URI dal dominio API oppure namespace, owner-ref, authority-ref",
    "nativeMode":"gestore sorgenti, disabled senza sorgenti native, configured altrimenti",
    "nativeSources":"gestore sorgenti, {} oppure registro per impronta con host e port",
    "reprocessing":"responsabile dati, solo con permesso separato aggiungere decisionRef e sha256 del permesso",
    "reprocessing.enabled":"responsabile dati, false per il primo percorso file",
    "windowHours":"responsabile fermo, durata intera positiva della finestra locale",
    "smtp":"{} disattiva gli avvisi. Indicare host, From, To, port, encryption (tls o starttls), eventuale substitute e insieme user e passwordFile assoluto",
    "backupNightly":"true solo con backupRecipient per programmare copia e controllo, false per copie su richiesta",
    "backupRecipient":"chiave pubblica del custode da age-keygen -y per le copie su richiesta",
    "tls":"gestore certificati, lasciare vuoti i campi non applicabili",
    "tls.profilo":"gestore certificati, acme o catena-fornita, interno solo per laboratorio",
    "tls.api":"DNS pubblico API, vuoto usa api.<zone>",
    "tls.iam":"DNS pubblico IAM, vuoto usa iam.<zone>",
    "tls.contatto":"email del responsabile ACME, facoltativa",
    "tls.directory":"URL HTTPS della directory ACME, vuoto per emittente standard in produzione",
    "tls.catena":"gestore TLS, percorso assoluto PEM sul server con catena-fornita",
    "tls.chiave":"gestore TLS, solo percorso assoluto della chiave sul server con catena-fornita",
    "deploy":"amministratore GitHub, comando github di consegna.py",
    "deploy.repository":"GitHub, proprietario/repository della distribuzione",
    "deploy.branch":"GitHub, ramo predefinito protetto",
    "deploy.repositoryId":"GitHub, id numerico del repository",
    "deploy.environmentId":"GitHub, id numerico dell'ambiente ouf-vps-privileged",
    "deploy.reviewerIds":"GitHub, lista degli id numerici dei revisori User autorizzati",
}


def template(defaults, env):
    for field in sorted(ORIGIN):
        print(field, "—", ORIGIN[field], file=sys.stderr)
    if env == "produzione":
        for key, value in defaults.items():
            if isinstance(value, str) and key not in ("nativeMode", "iamKind"):
                defaults[key] = ""
        defaults.update(ambiente=env, runner=True,
                        deploy=dict(repository="", branch="", repositoryId=0, environmentId=0, reviewerIds=[]))
        defaults["tls"]["profilo"] = "acme"
    return defaults


def errors(p, defaults):
    from scripts.a5 import iam_esterno
    from scripts.a5.ripristina import RECIPIENT
    bad = {}
    if not isinstance(p, dict):
        return ["parametri — fornire un oggetto JSON come da modello"]

    def fail(key, action=None):
        bad[key] = action or ORIGIN.get(key, ORIGIN["postgres"])

    def attempt(key, check):
        try:
            check()
        except (ValueError, KeyError, TypeError, AttributeError, machine.Stop, contract.Held):
            fail(key)

    def structure(values, fields, prefix=""):
        if values.keys() - fields.keys():
            fail(prefix.rstrip(".") or "parametri", "rimuovere i campi estranei al modello")
        for key in fields:
            if key not in values:
                fail(prefix+key)
    if "liveCatalog" in p:
        defaults = dict(defaults, liveCatalog={})
        if not isinstance(p["liveCatalog"], dict) or not p["liveCatalog"]:
            fail("liveCatalog", "fornire i parametri della porta o omettere il campo")
    structure(p, defaults)
    for key in ("tls", "ontopia", "deploy"):
        structure(p[key] if isinstance(p.get(key),dict) else {}, defaults[key], key+".")
    for key in defaults:
        if type(p.get(key)) is not type(defaults[key]):
            fail(key)
    value = lambda key: p.get(key) if isinstance(p.get(key),str) else ""
    if p.get("ambiente") not in ("laboratorio", "produzione"):
        fail("ambiente")
    if p.get("ambiente") != "laboratorio":
        if p.get("runner") is not True:
            fail("runner")
        if value("custode") == "laboratorio":
            fail("custode")
    elif not p.get("runner") and value("custode") != "laboratorio":
        fail("custode")
    if "windowHours" not in bad and p["windowHours"] <= 0:
        fail("windowHours")
    for key in ("admin","tenant","realm","adminRole","operatorRole","reviewOffice","owner","semanticService"):
        if not machine.matches(contract.NAME,value(key)):
            fail(key)
    if not {"adminRole","operatorRole"}.intersection(bad):
        try:
            authorization.validate_roles(first_site.first_roles(p), p["operatorRole"], True)
        except ValueError:
            for key in ("adminRole","operatorRole"):
                fail(key, "scegliere ruoli distinti, non riservati e diversi dai ruoli già assegnati")
    rules = schema.SCHEMA["$defs"]["open-data"]["properties"]
    office = rules["offices"]["additionalProperties"]["properties"]
    for key,rule in (("publisher",rules["publisher"]),("ipaCode",rules["ipaCode"]),("officeName",office["name"]),
                     ("officeEmail",office["email"]),("catalogTitle",rules["catalog"]["properties"]["title"]),
                     ("catalogDescription",rules["catalog"]["properties"]["description"])):
        attempt(key,lambda: schema._check(value(key),rule,key))
    for key in ("zone","dnsName","custode","runnerAccount","observer"):
        if not machine.matches(contract.NAME,value(key)):
            fail(key)
    if len(value("dnsName"))>64:
        fail("dnsName")
    for key, pattern in {"generation":"[a-z][a-z0-9-]{0,40}", "zone":tls.DNS, "dnsName":tls.DNS,
                         "decisionRef":r"[A-Za-z0-9:._/-]{1,200}", "observer":"[a-z_][a-z0-9_]{0,62}",
                         "semanticService":"[A-Za-z0-9_-]{1,63}", "callback":r"https://[A-Za-z0-9./:_-]+",
                         "officeEmail":r"[A-Za-z0-9_.+-]+@"+tls.DNS}.items():
        if not re.fullmatch(pattern, value(key)):
            fail(key)
    def callback():
        url = urlsplit(value("callback"))
        if not url.hostname or url.port == 0:
            fail("callback")
    attempt("callback", callback)
    if value("iamKind") not in ("keycloak-ouf", "existing-iam"):
        fail("iamKind")
    else:
        attempt("iamExternal", lambda: iam_esterno.validate(p))
    from tools.site_profile import evidence, keycloak
    reserved = {"postgres", *("app_"+name for name in first_site.MODULES),
                *(reader.database_user for reader in evidence.PROFILES.values())}
    if value("iamKind") == "keycloak-ouf":
        reserved.add(keycloak.ROLE)
    if value("observer") in reserved or value("observer").startswith("pg_"):
        fail("observer", "scegliere un ruolo di lettura distinto dai ruoli riservati e senza prefisso pg_")
    if p.get("smtp"):
        from tools.site_health import monitor
        try:
            monitor.validate_mail(p["smtp"])
        except ValueError as exc:
            fail("smtp", str(exc))
    if p.get("backupNightly") and not value("backupRecipient"):
        fail("backupNightly")
    if value("backupRecipient") and not re.fullmatch(RECIPIENT, value("backupRecipient")):
        fail("backupRecipient")
    for key in ("custode","runnerAccount"):
        if not re.fullmatch("[a-z_][a-z0-9_-]{0,30}",value(key)) or value(key) in ("root","nobody"):
            fail(key)
    if value("custode") == value("runnerAccount"):
        fail("runnerAccount")
    nets = {}
    for key in ("address","subnet","storageSubnet","etcdSubnet"):
        try:
            if key == "address":
                host = ipaddress.IPv4Interface(value(key))
                if str(host) != value(key) or host.ip.is_loopback or host.ip.is_multicast or host.ip.is_unspecified:
                    fail(key)
                net = host.network
            else:
                net = ipaddress.IPv4Network(value(key))
                if str(net) != value(key) or net.prefixlen > 24 or not any(
                        net.subnet_of(ipaddress.IPv4Network(space)) for space in machine.PRIVATE_NETWORKS):
                    fail(key)
            for other, previous in nets.items():
                if previous.overlaps(net):
                    fail(other, "separare la rete da "+key)
                    fail(key, "separare la rete da "+other)
            nets[key] = net
        except ValueError:
            fail(key)
    a = p["deploy"] if isinstance(p.get("deploy"),dict) else {}
    if not contract.valid_repository(a.get("repository")):
        fail("deploy.repository")
    if not machine.matches(r"[\w./-]+", a.get("branch")) or ".." in a.get("branch",""):
        fail("deploy.branch")
    def valid_id(i):
        return type(i) is int and i > (1 if p.get("runner") or p.get("ambiente") == "produzione" else 0)
    for key in ("repositoryId","environmentId"):
        if not valid_id(a.get(key)):
            fail("deploy."+key)
    ids = a.get("reviewerIds")
    if not (isinstance(ids,list) and 1 <= len(ids) <= 6 and all(map(valid_id,ids)) and len(ids)==len(set(ids))):
        fail("deploy.reviewerIds")
    source = p["ontopia"] if isinstance(p.get("ontopia"),dict) else {}
    for key in ("repository","branch"):
        if key == "repository" and source.get(key) == "@initial":
            continue
        baseline = dict(repository=defaults["deploy"]["repository"],branch="HEAD")
        attempt("ontopia."+key,lambda: ontopia.weekly(baseline | {key:source.get(key)}))
    t = p["tls"] if isinstance(p.get("tls"),dict) else {}
    base = dict(p, zone=value("zone") if "zone" not in bad else defaults["zone"])
    clean = tls.MODEL | {k:v for k,v in t.items() if k in tls.MODEL and isinstance(v,str)}
    for key in tls.MODEL:
        if not isinstance(t.get(key),str):
            fail("tls."+key)
    hosts = tls.names(dict(base,tls=clean))
    internal = {prefix+"."+base["zone"] for prefix in ("private","exchange","batch")}
    if value("dnsName") in internal:
        fail("dnsName")
    for key, host in zip(("api","iam"),hosts):
        if (not re.fullmatch(tls.DNS,host) or len(host)>253 or hosts.count(host)>1
                or host==value("dnsName") or host in internal):
            fail("tls."+key)
    profile = clean["profilo"] or ("interno" if p.get("ambiente")=="laboratorio" and
                                  all(h.endswith(tls.RESERVED) for h in hosts) else "acme")
    if profile not in ("interno","acme","catena-fornita") or profile=="interno" and p.get("ambiente")!="laboratorio":
        fail("tls.profilo")
    for key in ("chiave","catena"):
        if profile == "catena-fornita":
            if not tls.valid_path(clean[key]) or clean["chiave"]==clean["catena"]:
                fail("tls."+key)
        elif clean[key]:
            fail("tls."+key)
    if profile == "acme":
        attempt("tls.directory",lambda: tls.options(dict(base,tls=dict(tls.MODEL,profilo=profile,directory=clean["directory"]))))
        if clean["contatto"] and not re.fullmatch(r"[a-zA-Z0-9_.+-]+@"+tls.DNS,clean["contatto"]):
            fail("tls.contatto")
    else:
        for key in ("directory","contatto"):
            if clean[key]:
                fail("tls."+key)
    attempt("rawRetentionDays",lambda: csv_config.retention(p))
    attempt("mandateOwnerPath",lambda: csv_config.reminder_properties({"mandateOwnerPath":p.get("mandateOwnerPath")}))
    attempt("csvTerms",lambda: csv_config.term_settings(hosts[0],p.get("csvTerms")))
    attempt("nativeSources",lambda: access.native_sources(p.get("nativeSources")))
    if p.get("nativeMode") != ("configured" if p.get("nativeSources") else "disabled"):
        fail("nativeMode")
    attempt("reprocessing",lambda: reprocessing.options(dict(p,root=""),[]))
    pg = p.get("postgres")
    if isinstance(pg,dict):
        for key in ("memoryMiB","sharedBuffersMiB","maxConnections"):
            if key in pg:
                attempt("postgres."+key,lambda: postgres.preview({key:pg[key]}))
    attempt("postgres",lambda: postgres.preview(pg))
    return ["parametri — "+key+" — "+action for key,action in bad.items()]

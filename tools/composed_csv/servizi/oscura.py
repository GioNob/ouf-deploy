"""Toglie dalle risposte al chatbot ogni contenuto che può venire dalle celle del file.

Si decide dal posto che un dato occupa nella risposta, mai dal titolo della colonna né dal suo contenuto. Passano soltanto i
campi elencati qui, ciascuno nella sua forma; tutto il resto è tolto e dichiarato. Un campo nuovo di MCP resta quindi bloccato
finché qualcuno non lo esamina. I titoli delle colonne passano: in un file senza intestazioni sarebbero la prima riga di dati.

Il testo della risposta MCP viene ricostruito dalla stessa struttura filtrata: le due parti non possono divergere.
"""
import json
import re

TOLTO = "[valore oscurato dal banco]"
AVVISO = "avvisoBanco"
SPIEGAZIONE = ("I valori delle celle non sono disponibili in chat. Non chiederli: la persona li conosce dal suo file. "
               "Prosegui con titoli, tipi e conteggi.")


def _elenco(testo):
    return frozenset(testo.split())


# Contengono altri campi, esaminati uno per uno.
CONTENITORI = _elenco("""
    next arguments alternatives human observation columns items counts unitSummary rejection profileRef unitProfileRef rowClass
    rowClassChoice published disposition meaningOptions readParameters csv keys profileJob tableDraft data decisions errors preferred group
    keyEvidence publication propertyPublication vocabularyPublication valueMapPublication origin candidates
    assessments options budget calls limits unitProfile alternativeFailures evidence match proposal authority assessment terms
    target source changes tasks summary coverage units lots runs receipts validation binding""")
DOPPI = _elenco("publicationRef assessmentBinding dependencies")  # a volte un codice, a volte un oggetto
NUMERI = _elenco("""
    ordinal ordinals openOrdinals columnCount distinctCount distinct nullCount nulls recordCount rowCount rows count total pending
    completed offset nextOffset limit sizeBytes revision version expectedRevision expectedVersion profileVersion lockVersion
    remainingAttempts remaining attempts pollAfterSeconds retryAfterSeconds batches batchNumber missingTerms sequenceNo unitCount
    readyUnits rejectedUnits headerRow score observationVersion tableDiscoveryVersion keyPosition invalidCount candidateCount
    rowVersion row_version expectedRowVersion validated_row_version
    completedCount authorizationGeneration evaluatedPolicyVersion plannedCalls maxColumns pageSize matched unmatched ambiguous targetOrdinals intentOrdinals""")
ORDINALI = _elenco("ordinals openOrdinals targetOrdinals intentOrdinals")
VALORI = _elenco("distinctValues examples sampleValues")
CODICI = _elenco("""
    action actor code reasonCode reasonCodes contract tool status state phase mode view kind role dataType nativeType baseType
    artifactType artifact_type decisionKind workflowState terminalStates allowedActions allowedForms recordModel sourceKind unitKind
    historicalCoverage limitsProfile schema mediaType scope station verdict stage authorization origin_kind semantic_version
    semanticVersion errorCode rowAction delimiter encoding accessLabel dataAccessLabel section match_reason match_reasons
    gaps validationStatus operation outcome unitName workLabel owner_ref ownerRef contentType requiredCapability
    preferredLanguages requestedArtifactType cellText dateSystem authorizationPhase dependency_role dependency_type reasons""")
IDENTIFICATIVI = _elenco("""
    analysisId batchId assetId profileId jobId handoffId resultRef commandKey waitRef cursor nextCursor candidateCursor
    distinctValuesCursor schemaHash columnsHash catalogHash content_hash publication_checksum publication_set_id publicationSetId
    publicationId publicationRef revision_id revisionId artifact_id artifactId sourceId practiceRef onboardingVersionId
    parentVersionId requestId candidateId assessRef assessmentBinding assessmentDigest unitRef singleReadyUnitRef tableReviewId
    proposalKey proposalId modelId basisHash evidenceDigest idempotencyKey lotId visibleHash runId correlationId
    reviewBatchId mandateRef grantId visibilityDigest configurationHash receiptRef replanOf evidenceRefs dependencies
    observationVersion fileSha256 release bindingHash target_revision_id profileDigest
    validationRunId currentValidationRunId validation_run_id""")
INDIRIZZI = _elenco("""
    classRef class triedClasses recommendedRef termRef semanticId semantic_id canonical_uri canonicalUri propertyIri namespace
    authority_ref authorityRef subjectRef targetRef targetClassIri rowClassRef valueMapRef codelistRef canonicalType local_name
    localName type domain range predicate sourceRef
    datatype domainRefs rangeRefs path target_semantic_id""")
DATE = _elenco("""
    deadline expiresAt issuedAt waitUntil uploadedAt notBefore createdAt updatedAt startedAt completedAt observedAt
    nextAttemptAt published_at""")
LINK = _elenco("reviewUrl pickerUrl approvalPath")
# Frasi fisse di MCP e testi del catalogo pubblicato. Le frasi citano al più titoli, conteggi e termini del catalogo.
TESTI = _elenco("userMessage intentHint label labels definition description comment altLabel prefLabel")
TITOLI = _elenco("name field column columns originalName dependsOn key candidates declared")
# Parole del chatbot che tornano indietro: passano solo se le ha già inviate lui, oppure se ripetono un titolo.
ECO = _elenco("reason grain answer intent intents searchedIntents term csvPlan")

FRASI = {"Non ho trovato una proprietà adatta. I dati restano nel file.",
         "La proprietà non è disponibile e la colonna non serve al modello.",
         "Nessun termine pubblicato descrive la colonna.",
         "La colonna serve a distinguere le righe.",
         "Un’altra colonna ha la stessa proprietà. I dati restano nel file."}  # motivi fissi di MCP, da rinviare tali e quali
SCELTA = re.compile(r"[0-9a-f]{64}\Z")  # codice di un significato del catalogo, da rinviare tale e quale
CODICE = re.compile(r"[A-Za-z0-9_.:/;,|=()+\-· ]{1,400}\Z")
IDENTIFICATIVO = re.compile(r"[A-Za-z0-9_.:@+/=\-]{1,4096}\Z")
INDIRIZZO = re.compile(r"(?:https?://|urn:|[a-z][a-z0-9]*:)?[A-Za-z0-9_./#:%\-]{1,2048}\Z")
DATA = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?\Z")
LINGUA = re.compile(r"[a-z]{2,3}(-[A-Za-z]{2,4})?\Z")


class Oscuramento:
    def __init__(self, pubblica):
        self.pubblica = pubblica
        self.titoli, self.detti, self.tolti = set(), set(), 0
        self.ignoti = set()  # campi di MCP mai esaminati: l'esame li elenca, il chatbot non li vede

    # Ciò che il chatbot ha scritto non è un'informazione nuova quando gli torna indietro.
    def ascolta(self, valore):
        if isinstance(valore, dict):
            for chiave, figlio in valore.items():
                self.detti.add(chiave)
                self.ascolta(figlio)
        elif isinstance(valore, list):
            for figlio in valore:
                self.ascolta(figlio)
        else:
            self.detti.add(valore if isinstance(valore, str) else json.dumps(valore))

    def _impara(self, valore):
        """Un titolo vale solo dove MCP descrive una colonna, cioè accanto al suo tipo."""
        if isinstance(valore, dict):
            if isinstance(valore.get("name"), str) and isinstance(valore.get("dataType"), str):
                self.titoli.add(valore["name"])
            for chiave in CONTENITORI & valore.keys():
                self._impara(valore[chiave])
        elif isinstance(valore, list):
            for figlio in valore:
                self._impara(figlio)

    def _eco(self, valore):
        if isinstance(valore, dict):
            if any(c not in self.detti and c not in self.titoli and c not in NOTI for c in valore):
                return self._togli()
            return {c: self._eco(f) for c, f in valore.items()}
        if isinstance(valore, list):
            return [self._eco(f) for f in valore]
        if valore is None or isinstance(valore, bool):
            return valore
        testo = valore if isinstance(valore, str) else json.dumps(valore)
        dette = [p for p in re.split(r"[\W_]+", testo.lower()) if p]
        parole = {p for t in self.titoli for p in re.split(r"[\W_]+", t.lower())}
        noto = testo in self.detti or testo in self.titoli or testo in FRASI \
            or isinstance(valore, str) and dette and all(p in parole for p in dette)
        return valore if noto else self._togli()

    def _togli(self):
        self.tolti += 1
        return TOLTO

    def _foglia(self, chiave, valore):
        if valore is None or isinstance(valore, bool):
            return valore
        if isinstance(valore, (int, float)):
            return valore if chiave in NUMERI else self._togli()
        regola = (CODICI, CODICE), (IDENTIFICATIVI, IDENTIFICATIVO), (INDIRIZZI, INDIRIZZO), (DATE, DATA)
        if any(chiave in campi and forma.match(valore) for campi, forma in regola) \
                or chiave in TITOLI and valore in self.titoli \
                or chiave in TESTI and len(valore) <= 8000 \
                or chiave in LINK and valore.startswith((self.pubblica + "/trusted-human/", "/trusted-human/")) and " " not in valore:
            return valore
        return self._togli()

    def _visita(self, chiave, valore):
        if chiave in ECO:
            return self._eco(valore)
        if chiave in VALORI and valore:
            return self._togli() if not isinstance(valore, list) else [self._togli()]
        if isinstance(valore, list):
            if chiave not in ORDINALI and any(isinstance(f, (int, float, list)) and not isinstance(f, bool) and chiave in NUMERI for f in valore):
                return self._togli()  # un elenco di numeri è un conteggio solo quando elenca posizioni di colonna
            return [self._visita(chiave, figlio) for figlio in valore]
        if not isinstance(valore, dict):
            return self._foglia(chiave, valore)
        if chiave in TESTI:
            # Per lingua, oppure la scheda del catalogo: «definition» contiene il testo e la sua provenienza.
            return {l: self._visita(chiave if l == "text" or LINGUA.match(l) else l, f) for l, f in valore.items()
                    if l == "text" or LINGUA.match(l) or l in NOTI}
        if chiave not in CONTENITORI and chiave not in DOPPI:
            return self._togli()
        esito, ignoti = {}, 0
        for nome, figlio in valore.items():
            if nome == "reason" and chiave == "decisions" and "assessRef" in valore and SCELTA.match(str(figlio)):
                esito[nome] = figlio
            elif nome in NOTI:
                esito[nome] = self._visita(nome, figlio)
            else:  # anche il nome può venire dai dati, per esempio in un conteggio per valore
                ignoti += 1
                self.ignoti.add(f"{chiave}.{nome}")
        if ignoti:
            self.tolti += ignoti
            esito[AVVISO] = f"{ignoti} campi tolti: possono contenere valori del file."
        return esito

    def corpo(self, valore):
        if not isinstance(valore, dict):
            return {"code": "RISPOSTA_OSCURATA", AVVISO: SPIEGAZIONE}
        self._impara(valore)
        prima = self.tolti
        esito = self._visita("data", valore)
        if self.tolti > prima:
            esito[AVVISO] = SPIEGAZIONE
        return esito

    def risposta(self, risultato):
        """Risultato MCP per il chatbot: una sola struttura, ripetuta nel testo."""
        contenuto = risultato.get("structuredContent")
        if contenuto is None:
            parti = risultato.get("content") or []
            try:
                contenuto = json.loads(parti[0]["text"]) if len(parti) == 1 else None
            except (KeyError, TypeError, ValueError):
                contenuto = None
        contenuto = self.corpo(contenuto)
        return {"content": [{"type": "text", "text": json.dumps(contenuto, ensure_ascii=False)}], "structuredContent": contenuto,
                **({"isError": True} if risultato.get("isError") else {})}

    @staticmethod
    def errore(errore):
        codice = errore.get("code") if isinstance(errore, dict) else None
        return {"code": codice if isinstance(codice, int) else -32000, "message": "Richiesta rifiutata dall'ingresso MCP. Dettagli oscurati."}


NOTI = CONTENITORI | NUMERI | CODICI | IDENTIFICATIVI | INDIRIZZI | DATE | LINK | TESTI | TITOLI | ECO | VALORI | _elenco("""
    hasMore nullable truncated partial changed retryable legacyList distinctValuesComplete
    dependencies_partial semanticReviewRequired required fullUnique historyInDraft batchReady redacted geometry""")

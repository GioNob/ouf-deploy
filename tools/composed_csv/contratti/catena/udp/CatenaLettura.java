package it.comune.trieste.ouf.udp;

import static banco.Passo.*;
import static it.comune.trieste.ouf.udp.LotContract.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.context.*;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.util.ReflectionUtils;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Installazione, concessioni, lotto, promozione e lettura sul database vero di UDP, con i documenti degli altri moduli.
 * La prova rinnova le date scadute della fixture, archivia il RAW e dà per risolti i termini Semantic, che richiedono la rete.
 */
@SpringBootTest(classes={UdpApplication.class,LotRuntimeTest.Config.class})
public class CatenaLettura {
  @DynamicPropertySource static void properties(DynamicPropertyRegistry r) {
    LotRuntimeTest.properties(r);
    r.add("ouf.udp.lake.tenant-id",CatenaLettura::ente);
  }
  @Autowired org.springframework.beans.factory.config.AutowireCapableBeanFactory beans;
  @Autowired JdbcClient db;
  @Autowired TransactionTemplate tx;

  private static String caso;

  /** Le righe dei casi "italiano" e "tipi" come deve leggerle una persona, scritte a mano dal CSV. La geometria richiede un permesso suo. */
  private static final List<Map<String,String>> ITALIANO=List.of(
      attesa("sigla=I01","nascita=2026-01-15","scadenza=2025-12-31","apertura=2026-07-15T08:30:00Z","attivo=true","posti=1234",
          "importo=1234.5","estero=1234.5"),
      attesa("sigla=I02","nascita=2026-02-01","scadenza=2026-02-01","apertura=2026-01-15T09:30:00Z","attivo=false","posti=12",
          "importo=-0.5","estero=0.25"),
      attesa("sigla=I03"));
  private static final List<Map<String,String>> TIPI=List.of(
      attesa("sigla=M01","testo=Città","peso=12.5","costo=1234.5","numero=42","giorno=2026-01-15","istante=2026-01-15T09:30:00Z",
          "tono=urn:fixture:toni:blu","voce=X","lon=13.77","unito=Via Roma /  Città "),
      attesa("sigla=M02","testo=Ombra","peso=0.5","costo=-3.25","numero=-7","giorno=2025-12-31","istante=2025-12-31T23:59:59Z",
          "tono=urn:fixture:toni:rosso","voce=X","lon=13.8","unito=Riva / Ombra"),
      attesa("sigla=M03"));

  /** Due nodi senza chiave: sulla riga resta solo la sua identità, il resto sta sugli oggetti collegati. */
  private static final List<Map<String,String>> NODI=List.of(attesa("sigla=M01"),attesa("sigla=M02"),attesa("sigla=M03"));

  private static Map<String,String> attesa(String... valori) {
    var riga=new TreeMap<String,String>();
    for(String v:valori) riga.put("urn:fixture:prisma:"+v.substring(0,v.indexOf('=')),v.substring(v.indexOf('=')+1));
    return riga;
  }

  public static void main(String[] a) throws Exception {
    caso=a[0];
    if(!Files.exists(Path.of("/scambio/lotto-"+caso+".json"))) System.exit(0);
    prova("UDP avvia il proprio database e le proprie migrazioni",()->{
      var prova=new CatenaLettura();
      new TestContextManager(CatenaLettura.class).prepareTestInstance(prova);
      prova.percorso();
    });
    System.exit(0);
  }

  /** L'installazione di UDP serve un solo ente: quello del caso. */
  private static String ente() {
    try { return str(decode(Files.readAllBytes(Path.of("/scambio/caso-"+caso+".json"))).at("/check/mapping/scope"),"tenant"); }
    catch(java.io.IOException e) { throw new java.io.UncheckedIOException(e); }
  }

  private void percorso() throws Exception {
    var u=new LotRuntimeTest();
    beans.autowireBean(u);
    var v=decode(Files.readAllBytes(Path.of("/scambio/caso-"+caso+".json")));
    var head=new LotHead(db,tx,new RuntimeIntakeAuthorization(ente()));
    u.setup(head);
    // La prova del modulo parte con le funzioni nuove spente: qui si rimonta lo stesso impianto con il contratto del giro.
    u.contract=opzioni(LotContract.class,null,u.validator);
    u.gate=new LotCompatibility(u.authorization,u.contract,u.owner,db,tx);
    u.gate.head=head;
    u.control=new LotControl(u.authorization,u.contract,db,tx);
    u.control.udpReader="synthetic-u";
    u.control.ingestionReader="synthetic-i";
    u.control.afterSingletonsInstantiated();
    u.intake=new LotIntake(db,tx,u.nativeIntake,u.contract);
    u.intake.head=head;
    u.worker=new LotPromotion(db,tx,u.contract,u.owner,u.nativeIntake,u.materializer);
    u.worker.head=head;
    var d=decode(Files.readAllBytes(Path.of("/scambio/lotto-"+caso+".json")));
    var check=(ObjectNode)v.get("check");
    var mapping=check.get("mapping");
    var scope=mapping.get("scope");
    String tenant=str(scope,"tenant"),fonte=str(scope,"sourceId"),fra=Instant.now().plusSeconds(43200).toString();
    when(u.authorization.require(any(),anyString(),any(),nullable(String.class))).thenReturn(tenant);
    var profilo=profilo(check,mapping,u.contract);
    if(profilo==null) return;
    when(u.owner.lotCandidate(mapping,check.get("publication"))).thenReturn(profilo);
    when(u.owner.lotPublication(mapping)).thenReturn(profilo);

    // L'accesso per colonna vale solo per le pubblicazioni di cui Onboarding risponde come titolare.
    boolean titolare=v.has("attesi");
    if(titolare) titolare(u,head,v,mapping,profilo);
    var ricevuta=prova("UDP controlla il candidato e ne registra la ricevuta",()->{
      var r=u.gate.checkMapping(JSON.writeValueAsBytes(check),new MockHttpServletRequest());
      vero(r.getStatusCode().value()==200,"stato "+r.getStatusCode());
      return (ObjectNode)decode(JSON.writeValueAsBytes(r.getBody()));
    });
    if(ricevuta==null) return;
    prova("UDP accetta le concessioni di Onboarding e Authorization",()->{
      for(String chi:List.of("ONBOARDING","AUTHORIZATION")) {
        var evento=(ObjectNode)v.at("/"+chi+"/event").deepCopy();
        evento.put("effectiveAt",Instant.now().minusSeconds(60).toString()).put("freshUntil",fra);
        // La fixture porta la concessione del lettore Ingestion; qui serve quella gemella del lettore UDP.
        if(chi.equals("AUTHORIZATION")) evento.put("scope",JSON.valueToTree(
            List.of("MAPPING_READ",str(scope,"bundleRef"),u.control.udpReader)).toString());
        var r=u.deliver(chi.toLowerCase(Locale.ROOT),"decisions",evento);
        vero(r.getStatusCode().value()==200,chi+" "+r.getStatusCode()+" "+r.getBody());
      }
    });
    prova("UDP installa la pubblicazione di Onboarding",()->{
      var comando=(ObjectNode)v.get("install").deepCopy();
      var ricevute=((ObjectNode)comando.at("/candidate/evidence")).withArray("attestations");
      ((ObjectNode)ricevute.get(0)).put("expiresAt",fra);
      ricevute.set(1,ricevuta);
      var r=u.deliver("ONBOARDING","install",comando);
      vero(r.getStatusCode().value()==200,"stato "+r.getStatusCode()+" "+r.getBody());
      u.gate.installNext();
      vero(db.sql("select state from ouf_udp.lot_install_job where attestation_ref=cast(:a as uuid)").param("a",str(ricevuta,"attestationRef"))
          .query(String.class).single().equals("INSTALLED"),"installazione non conclusa");
    });
    var esito=(ObjectNode)d.get("esito").deepCopy();
    var messaggi=archivia(u,d,mapping,esito,tenant,fonte,titolare);
    Boolean promosso=prova("UDP riceve handoff ed esito e promuove il lotto",()->{
      var impronta=List.of(str(esito,"outcomeHash"));
      if(titolare) u.intake.ownerAccept(esito,false,null,null,impronta,()->{});
      else u.intake.outcome(esito,impronta);
      String file=str(check.get("asset"),"fileHash");
      for(int giro=0;giro<2;giro++) for(int i=0;i<messaggi.size();i++) {
        String chiave=str(d.at("/chiavi/"+i),"key");
        vero((titolare?u.intake.ownerAccept(messaggi.get(i),true,chiave,file,null,()->{}):u.intake.accept(messaggi.get(i),true,chiave,file))!=null,
            "handoff "+i+" rifiutato");
      }
      u.worker.tick();
      var stato=db.sql("select state||' '||coalesce(reason,'') from ouf_udp.lot_candidate").query(String.class).single();
      vero(stato.trim().equals("PROMOTED"),"lotto "+stato);
      return true;
    });
    if(promosso==null) return;
    var lettura=new LotServing(db);
    var persona=new ServingAuthorizationContext("HUMAN","persona",tenant,Set.of("urban.object.read","urban.object.search"),
        Set.of("OPEN"),"decisione","richiesta");
    prova("ogni oggetto pubblicato da UDP corrisponde a una riga intera del CSV",()->{
      var attese=new ArrayList<Map<String,String>>();
      if(v.has("letture")) for(var riga:v.get("letture")) attese.add(JSON.convertValue(riga,new com.fasterxml.jackson.core.type.TypeReference<TreeMap<String,String>>(){}));
      else if(!caso.equals("mcp")) attese.addAll(caso.equals("italiano")?ITALIANO:caso.equals("nodi")?NODI:TIPI);
      else for(var k:d.get("chiavi")) {
        var riga=new TreeMap<String,String>();
        for(var foglia:mapping.get("include")) {
          var cella=k.at("/raw/"+str(foglia,"field"));
          if(!cella.isNull() && !cella.isMissingNode()) riga.put(str(foglia.get("target"),"propertyIri"),cella.asText());
        }
        attese.add(riga);
      }
      for(var oggetto:lettura.search(str(mapping.get("roots"),"record"),null,100,str(scope,"bundleRef"),persona)) {
        var letta=new TreeMap<String,String>();
        // Se tutte le proprietà sono riservate l'oggetto non si vede: vale come riga senza valori leggibili.
        var vista=lettura.project(oggetto,"urban.object.read",persona);
        JsonNode corpo=JSON.valueToTree(vista==null?Map.of("properties",Map.of()):vista);
        // Di un concetto locale si legge solo l'impronta: basta che ci sia.
        corpo.get("properties").properties().forEach(p->letta.put(p.getKey(),
            p.getValue().has("localConcept")?"X":p.getValue().has("value")?p.getValue().get("value").asText():p.getValue().asText()));
        vero(attese.remove(letta),"oggetto senza riga: "+corpo.get("properties"));
      }
      vero(attese.isEmpty(),"righe non pubblicate: "+attese);
    });
    if(caso.equals("nodi")) collegati(lettura,str(mapping.get("roots"),"record"),str(scope,"bundleRef"),tenant,persona);
    var file=Path.of("/scambio/selettore.json");
    if(!caso.equals("mcp") || !Files.exists(file)) return;
    prova("UDP risponde alla lettura chiesta da MCP",()->{
      var selettore=decode(Files.readAllBytes(file));
      vero(Boolean.TRUE.equals(ReflectionTestUtils.invokeMethod(ServingApi.class,"csvSelector",selettore)),"forma rifiutata "+selettore);
      Files.writeString(Path.of("/scambio/ricevuta.json"),JSON.valueToTree(lettura.csvReceipt(selettore,persona)).toString());
    });
  }

  /** Che cosa si raggiunge partendo dalla riga: nessun oggetto unito per valori uguali, e relazioni visibili solo con il loro permesso. */
  private void collegati(LotServing lettura,String tipo,String pubblicazione,String tenant,ServingAuthorizationContext persona) {
    var conRelazioni=new ServingAuthorizationContext("HUMAN","persona",tenant,
        Set.of("urban.object.read","urban.object.search","urban.relationship.read"),Set.of("OPEN","RESTRICTED"),"decisione","richiesta");
    var righe=lettura.search(tipo,null,100,pubblicazione,persona);
    for(String classe:List.of("Punto","Ente")) prova("ogni riga ha il proprio "+classe+", anche con valori ripetuti",()->{
      var trovati=lettura.search("urn:fixture:prisma:"+classe,null,100,pubblicazione,persona);
      var corpi=new ArrayList<String>();
      for(var o:trovati) corpi.add(String.valueOf(lettura.project(o,"urban.object.read",persona).get("properties")));
      int attesi=classe.equals("Punto")?3:2;
      vero(trovati.size()==attesi,"trovati "+trovati.size()+" "+corpi);
    });
    prova("con il permesso sulle relazioni, dalla riga si raggiungono i suoi oggetti collegati",()->{
      for(var riga:righe) {
        var pagina=lettura.relationships(riga,false,null,10,conRelazioni);
        boolean senzaEnte=String.valueOf(lettura.project(riga,"urban.object.read",persona).get("properties")).contains("M03");
        vero(pagina.items().size()==(senzaEnte?1:2),"relazioni visibili: "+pagina.items().size());
      }
    });
    prova("con le sole colonne aperte il collegamento resta riservato (voce 102)",()->{
      for(var riga:righe) vero(lettura.relationships(riga,false,null,10,persona).items().isEmpty(),"collegamento visibile");
    });
  }

  /**
   * Il percorso in cui UDP chiede a Onboarding se candidato e giro sono ancora validi. Client e controlli sono quelli veri;
   * le due risposte, che passano dalla rete, le scrive la prova e sono sempre positive.
   */
  private void titolare(LotRuntimeTest u,LotHead head,JsonNode v,JsonNode mapping,PublishedRuntimeConfiguration.Profiles profilo) {
    var cliente=new CsvOwnerClient(u.owner);
    when(u.authorization.ownerBound(any())).thenReturn(true);
    when(u.owner.csvPublication(mapping)).thenReturn(profilo);
    when(u.owner.ownerRead(anyString(),any())).thenAnswer(c->{
      var risposta=c.<ObjectNode>getArgument(1).deepCopy().put("mode","CSV").put("validUntil",System.currentTimeMillis()+25000);
      if("lot-candidates".equals(c.getArgument(0))) risposta.put("contract","ouf.lot-candidate.v1").put("state","APPROVED");
      else {
        var richiesta=v.get("request");
        risposta.put("contract","ouf.lot-run.v1").put("state","ACTIVE").put("grantHash",hash(v.get("pair")))
            .put("bundleRef",str(mapping.get("scope"),"bundleRef"));
        risposta.set("publicationId",richiesta.get("publicationId"));
        risposta.set("lotId",richiesta.at("/lot/lotId"));
      }
      return JSON.writeValueAsBytes(risposta);
    });
    u.gate.ownerClient=cliente;
    u.intake.runs=new CsvRunAuthority(db,tx,head,cliente);
    u.worker.runs=u.intake.runs;
  }

  /**
   * Il profilo che UDP ricava dalla pubblicazione così com'è. La risposta di Semantic, che usa la rete, è costruita dalla prova:
   * conferma ogni riferimento elencato nella pubblicazione, e nessun altro.
   */
  private static PublishedRuntimeConfiguration.Profiles profilo(JsonNode check,JsonNode mapping,LotContract contratto) {
    return prova("UDP ricava il profilo dalla pubblicazione di Onboarding",()->{
      var pubblicazione=check.get("publication");
      var vocabolari=new HashMap<String,String>();
      for(var mappa:mapping.get("valueMaps")) for(var voce:mappa.at("/definition/entries"))
        vocabolari.put(str(voce,"concept"),str(mappa,"targetVocabulary").replaceFirst("@[^@]*$",""));
      var tipi=new PublishedValueTypes();
      for(var riferimento:pubblicazione.get("semanticReferenceBindings")) {
        var risposta=new HashMap<String,Object>(Map.of("artifact_type","PROPERTY","status","ACTIVE"));
        String vocabolario=vocabolari.get(str(riferimento,"semanticId"));
        if(riferimento.has("valueMapRef")) {
          risposta.put("artifact_type","VALUE_MAP");
          risposta.put("definition",LotIntake.map(riferimento.get("definition")));
          risposta.put("definitionSha256",str(riferimento,"definitionSha256"));
        } else if(vocabolario!=null) {
          risposta.put("artifact_type","CONCEPT");
          risposta.put("definition",Map.of("vocabularyRef",vocabolario));
        }
        tipi.bind(LotIntake.map(riferimento),risposta,o->hash(JSON.valueToTree(o)));
      }
      try(var semantic=mockConstruction(SemanticReferenceBatch.class,(m,c)->when(m.verify()).thenReturn(tipi))) {
        var lettore=new PublishedRuntimeConfiguration(JSON,"https://gateway.banco.test","unused",str(mapping.get("scope"),"tenant"),
            new ReferenceBatchSettings(262144,1000,2049,3145728,3,1,1));
        // Il contratto lo inietta Spring; le versioni senza chiave tecnica non hanno il campo.
        if(ReflectionUtils.findField(PublishedRuntimeConfiguration.class,"lotContract")!=null)
          ReflectionTestUtils.setField(lettore,"lotContract",contratto);
        var letto=lettore.lotCandidate(mapping,pubblicazione);
        var ignoti=new TreeSet<String>();
        for(var r:letto.materialization().properties()) if(r.canonicalType()==null) ignoti.add(r.datatype());
        vero(ignoti.isEmpty(),"tipi non riconosciuti: "+ignoti);
        return letto;
      }
    });
  }

  /** L'identificativo del RAW lo assegna il catalogo di UDP: gli handoff e l'esito si ricalcolano con quello vero. */
  private static List<ObjectNode> archivia(LotRuntimeTest u,JsonNode d,JsonNode mapping,ObjectNode esito,String tenant,String fonte,
                                           boolean titolare) {
    var messaggi=new ArrayList<ObjectNode>();
    var elenco=new TreeMap<String,JsonNode>();
    for(int i=0;i<d.get("handoffs").size();i++) {
      var m=(ObjectNode)d.get("handoffs").get(i).deepCopy();
      var payload=(ObjectNode)m.get("payload");
      byte[] raw=canonico(d.at("/chiavi/"+i+"/raw"));
      String tipo=str(m.get("item"),"typeCode");
      payload.put("rawObjectRef",titolare?deposito(u,m,raw,fonte,tipo)
          :"lake://"+u.lake.store(raw,tenant,fonte,tipo,"RAW","application/json","AUDIT","OPEN",OffsetDateTime.now().plusDays(365),
              str(payload,"lineageId")).id());
      ((ObjectNode)m.get("item")).put("payloadHash",hash(payload));
      elenco.put(str(m.get("item"),"handoffId"),m.get("item"));
      messaggi.add(m);
    }
    esito.put("handoffsHash",hash(elenco.values()));
    esito.put("outcomeHash",unsigned(esito,"outcomeHash"));
    return messaggi;
  }

  /** Come Ingestion: il RAW passa dall'ingresso di UDP, con la chiave della riga. L'etichetta riservata la deve mettere UDP. */
  private static String deposito(LotRuntimeTest u,ObjectNode m,byte[] raw,String fonte,String tipo) {
    var ingresso=new RuntimeLakeApi(u.authorization,u.lake,365,"AUDIT","OPEN");
    ingresso.runs=u.intake.runs;
    String oggetto=str(m.get("item"),"sourceObjectId"),chiave="raw:"+oggetto.substring(7);
    var richiesta=new MockHttpServletRequest();
    richiesta.addHeader("Idempotency-Key",chiave);
    return (String)ingresso.store(new RuntimeLakeApi.Write(str(m.get("lot"),"ingestionRunId"),fonte,tipo,oggetto,"RAW",
        Base64.getEncoder().encodeToString(raw),RuntimeLakeApi.hash(raw),chiave),richiesta).getBody().get("objectRef");
  }

  private static byte[] canonico(JsonNode riga) {
    try { return JSON.writeValueAsBytes(new TreeMap<>(LotIntake.map(riga))); }
    catch(com.fasterxml.jackson.core.JsonProcessingException e) { throw new IllegalArgumentException(e); }
  }
}

package it.comune.trieste.ouf.ingestion;

import static banco.Passo.*;
import static it.comune.trieste.ouf.ingestion.LotJson.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;

/** Documenti di Onboarding letti da Ingestion, poi lettura del CSV, handoff ed esito scritti da Ingestion. */
public class CatenaLotto {
  public static void main(String[] casi) throws Exception {
    for(String caso:casi) if(Files.exists(Path.of("/scambio/caso-"+caso+".json"))) lotto(caso);
  }

  private static void lotto(String caso) throws Exception {
    String q=" ["+caso+"]";
    var v=parse(Files.readAllBytes(Path.of("/scambio/caso-"+caso+".json")));
    var check=v.required("check");
    var ora=Instant.parse("2026-01-15T09:00:01Z"); // l'istante fisso della fixture
    var prova=(PeriodicPreflight)prova("Ingestion accetta il preflight"+q,()->{
      var p=PeriodicPreflight.parseWire(canonical(v.required("preflight")));
      vero(h(check).equals(str(p.body(),"candidateHash")),"impronta del candidato diversa");
      return p;
    });
    if(prova==null) return;
    var archivio=prova("Ingestion accetta l'archivio del candidato"+q,()->MappingAuthority.candidateArchive(check,prova.body()));
    var pubblicazione=check.required("publication");
    var vista=obj().put("sourceStatus","DISABLED").put("publicationId",new UUID(0,0).toString()).put("publicationSequence",1)
        .put("tenantId",str(prova.scope(),"tenant")).put("sourceId",str(prova.scope(),"sourceId"))
        .put("onboardingVersionId",str(check.required("mapping"),"onboardingVersionId")).put("checksum",str(pubblicazione,"checksum"));
    vista.set("bundle",pubblicazione);
    var attiva=(PublishedActivation)prova("Ingestion accetta la pubblicazione"+q,()->
        new PublicationGatewayClient(JSON,"https://gateway.banco.test","unused",str(prova.scope(),"tenant")).mappingPublication(vista));
    if(attiva==null || archivio==null) return;
    var esecuzione=prova("Ingestion ricava l'esecuzione"+q,()->PublishedExecutionMapper.map(attiva.execution()));
    var piano=prova("Ingestion costruisce il piano e lo confronta con la pubblicazione"+q,()->{
      MappingPlan p=opzioni(MappingPlan.class,null,check.required("mapping"),archivio,esecuzione);
      MappingInstallation.checkNative(JSON.valueToTree(attiva.execution().configuration().get("publishedBundle")),p);
      vero(p.csv==attiva.once(),"modo diverso");
      vero(CanonicalRecordPipeline.bundleRef(attiva.execution()).equals(str(prova.scope(),"bundleRef")),"riferimento diverso");
      vero("INTERNAL_MANAGED_CSV".equals(esecuzione.acquisitionMode()),"acquisizione "+esecuzione.acquisitionMode());
      vero(str(p.source.path("observed"),"fileHash").equals(esecuzione.configuration().get("expectedHash")),"file diverso");
      return p;
    });
    if(piano==null) return;
    var richiesta=v.required("request");
    var lotto=richiesta.required("lot");
    prova("Ingestion riconosce la richiesta e la concessione di Onboarding"+q,()->{
      var csv=CsvPublication.checked(prova,str(lotto,"partitionKey"),piano);
      vero(richiesta.equals(csv.request(PeriodicAssent.id(richiesta,"publicationId"),richiesta.required("base"),
          PeriodicAssent.id(lotto,"lotId"),PeriodicAssent.id(lotto,"ingestionRunId"))),"richiesta diversa");
      csv.validate(richiesta,v.required("pair"),ora);
    });
    byte[] csv=str(v,"csv").getBytes(StandardCharsets.UTF_8);
    var righe=prova("Ingestion legge dal CSV le stesse righe viste da Onboarding"+q,()->righe(csv,esecuzione,piano,lotto,check));
    if(righe==null) return;
    var handoff=arr();
    var chiavi=arr();
    prova("Ingestion scrive handoff ed esito"+q,()->{
      // Gli esempi comuni csv-130 fissano anche l'istante di acquisizione.
      var letto=v.has("attesi")?Instant.parse(v.at("/attesi/0/payload/acquiredAt").asText()):ora;
      for(var riga:righe) handoff(v.path("attesi"),(ObjectNode)riga,piano,lotto,prova.scope(),esecuzione.configuration(),letto,handoff,chiavi);
      var esito=LotQuality.measure(piano.bundle,lotto,righe,handoff,
          new LotQuality.Evidence("trace:1","measure:1","duplicate:1","raw:1","distinct:1"),obj());
      vero("COMPLETE".equals(str(esito,"status")),"esito "+esito.get("status")+" "+esito.get("blocks"));
      var out=obj();
      out.set("handoffs",handoff);
      out.set("chiavi",chiavi);
      out.set("esito",esito);
      Files.write(Path.of("/scambio/lotto-"+caso+".json"),canonical(out));
    });
    if(v.has("attesi")) prova("Ingestion scrive gli stessi handoff dell'esempio"+q,()->
        uguali(JSON.convertValue(v.get("attesi"),Object.class),JSON.convertValue(handoff,Object.class)));
  }

  private static ArrayNode righe(byte[] csv,ExecutionBundle esecuzione,MappingPlan piano,JsonNode lotto,JsonNode check) throws Exception {
    var righe=arr();
    var lettore=ManagedTabularAdapter.csvV2((ref,size,hash)->{
      ExecutionGatewayClient.verifyCsv(csv,Math.toIntExact(size),hash);
      return csv;
    });
    try(var cursore=lettore.open(esecuzione,new AdapterSpi.Checkpoint(Map.of("ordinal",0L)))) {
      for(var r=cursore.next();r.isPresent();r=cursore.next()) {
        var celle=obj();
        for(String campo:piano.fields.keySet()) {
          var valore=r.get().payload().get(campo);
          if("".equals(valore)) celle.putNull(campo);
          else celle.set(campo,JSON.valueToTree(valore));
        }
        int n=righe.size();
        var riga=new LotCells(piano,Map.of()).read(canonical(celle));
        riga.put("ordinal",n).put("page",0).put("offset",n).put("traceId",h(arr().add(lotto).add(n)));
        riga.putArray("items");
        vero(check.at("/asset/rowHashes/"+n).asText().equals(str(riga,"rawHash")),"riga "+n+" diversa");
        vero(!riga.has("block"),"riga "+n+" bloccata");
        righe.add(riga);
      }
    }
    vero(righe.size()==check.at("/asset/rowHashes").size(),"righe "+righe.size());
    return righe;
  }

  private static void handoff(JsonNode attesi,ObjectNode riga,MappingPlan piano,JsonNode lotto,JsonNode ambito,Map<String,Object> cfg,Instant ora,
                              ArrayNode handoff,ArrayNode chiavi) {
    var lavoro=riga.deepCopy();
    var pos=lavoro.putObject("position").put("acquiredAt",ora.toString());
    pos.set("unitProfileRef",piano.source.required("unitProfileRef"));
    var refs=pos.putObject("contractRefs").put("bundleRef",str(ambito,"bundleRef"));
    for(String k:List.of("sourceSchemaRef","authorityPolicyRef","adapterProfileRef","semanticPublicationSetRef"))
      refs.put(k,PublishedActivation.text(cfg,k));
    for(String k:List.of("mappingRefs","relationshipResolutionStrategyRefs"))
      if(cfg.containsKey(k)) refs.set(k,JSON.valueToTree(cfg.get(k)));
    pos.set("labels",etichette(piano,cfg));
    for(var contributo:riga.path("contributions")) {
      // L'archivio RAW è costruito dalla prova: qui conta solo la forma della sua ricevuta.
      var metadati=LotSource.metadata(lotto,lavoro,contributo,(tipo,id,raw,chiave)->obj()
          .put("objectRef",raw(attesi,handoff.size(),raw)).put("contentHash",digest(raw)).put("state","VERIFIED")
          .put("durable",true).put("typeCode",tipo));
      var evento=LotHandoff.build(piano,lotto,riga,contributo,metadati);
      riga.withArray("items").add(handoff.size());
      handoff.add(evento.message());
      chiavi.addObject().put("key",evento.idempotencyKey()).put("ordinal",riga.get("ordinal").asInt()).set("raw",riga.get("original"));
    }
  }

  /** L'identificativo del RAW lo assegna l'archivio: negli esempi comuni è fissato dall'esempio. */
  private static String raw(JsonNode attesi,int n,byte[] raw) {
    return attesi.has(n)?attesi.at("/"+n+"/payload/rawObjectRef").asText():"lake://"+UUID.nameUUIDFromBytes(raw);
  }

  /** Come MappingInput: con la chiave tecnica le etichette vengono dal piano, altrimenti dalla pubblicazione. */
  private static JsonNode etichette(MappingPlan piano,Map<String,Object> cfg) {
    try {
      if(MappingPlan.class.getDeclaredField("localKey").getBoolean(piano)) {
        var accesso=MappingPlan.class.getDeclaredField("access").get(piano);
        var etichette=accesso.getClass().getDeclaredMethod("labels");
        etichette.setAccessible(true);
        return (JsonNode)etichette.invoke(accesso);
      }
    } catch(NoSuchFieldException vecchia) {
      // Versione senza chiave tecnica.
    } catch(ReflectiveOperationException e) { throw new IllegalStateException(e); }
    return JSON.valueToTree(cfg.get("dataAccessLabels"));
  }
}

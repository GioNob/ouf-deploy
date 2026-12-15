package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;

/**
 * Gli esempi comuni csv-130: il compilatore deve riprodurre il candidato congelato, campo per campo.
 * Il caso consegnato agli altri moduli contiene il candidato dell'esempio, non quello appena compilato.
 */
public class CatenaCsv130 {
  public static void main(String[] vettori) throws Exception {
    for(String nome:vettori) {
      var v=parse(Files.readAllBytes(Path.of("/scambio/csv-130/"+nome+".json")));
      for(int r=1;r<=2;r++) revisione(nome+"-r"+r,v,(ObjectNode)v.get("revision"+r));
    }
  }

  private static void revisione(String caso,ObjectNode v,ObjectNode r) throws Exception {
    String q=" ["+caso+"]";
    byte[] csv=v.get("csv").asText().getBytes(StandardCharsets.UTF_8);
    var atteso=JSON.createObjectNode();
    atteso.set("publication",r.get("configuration"));
    for(String k:List.of("mapping","evidence","asset")) atteso.set(k,r.get(k));
    prova("l'impronta del candidato è quella dell'esempio"+q,()->
        vero(hash(atteso).equals(r.at("/hashes/candidateHash").asText()),hash(atteso)));
    prova("Onboarding accetta il modello dell'esempio"+q,()->{ opzioni(RowModel.class,"validate",r.at("/reviewInput/model"),r.at("/evidence/manifest")); });
    prova("Onboarding compila lo stesso candidato dell'esempio"+q,()->{
      var pubblicazione=r.get("configuration");
      var decisione=r.at("/evidence/nativeDecision");
      var approvazione=new RowCsvCompiler.Approval(uuid(pubblicazione,"createdFromOnboardingVersion"),uuid(decisione,"challengeId"),
          uuid(decisione,"decisionId"),pubblicazione.get("configurationHash").asText(),decisione.get("configRevision").asInt(),
          (ObjectNode)r.at("/reviewInput/model").deepCopy(),(ObjectNode)r.at("/evidence/manifest"),
          (ObjectNode)r.at("/reviewInput/configuration"),r.at("/mapping/generation").asText(),
          pubblicazione.at("/extractionProfile/runtime/stagingRef").asText(),Instant.parse(pubblicazione.get("effectiveFrom").asText()),
          pubblicazione.get("environment").asText(),r.at("/mapping/authorityPolicyRef").asText());
      ObjectNode ottenuto=opzioni(RowCsvCompiler.class,"compile",new PublishedBundleCompiler(new it.comune.trieste.ouf.onboarding.domain.CanonicalHash(JSON)),
          approvazione,csv);
      uguali(JSON.convertValue(atteso,Object.class),JSON.convertValue(ottenuto,Object.class));
    });
    prova("Onboarding prepara preflight e concessioni"+q,()->{
      var out=JSON.createObjectNode().put("csv",v.get("csv").asText());
      out.set("check",atteso);
      out.set("attesi",r.get("handoffs"));
      // Una persona senza altri permessi legge le sole proprietà aperte.
      var aperte=new HashSet<String>();
      for(var regola:r.at("/configuration/dataAccessPolicies"))
        if("OPEN".equals(regola.get("label").asText())) aperte.add(regola.get("target").asText());
      var letture=out.putArray("letture");
      for(var riga:v.at("/expected/payload")) letture.add(((ObjectNode)riga.deepCopy()).retain(aperte));
      Files.writeString(Path.of("/scambio/caso-"+caso+".json"),canonical(concedi(out,atteso,r)));
    });
  }

  private static ObjectNode concedi(ObjectNode out,ObjectNode check,JsonNode r) {
    var ora=Instant.parse("2026-01-15T09:00:00Z");
    var p=RowCsvGrant.preflight(check,new RowPeriodicGrant.Profile("client-o",hash(JSON.valueToTree("gateway")),
        RowCsvGrant.CONTENT,ora.plusSeconds(3600)),ora);
    var archivio=check.deepCopy();
    var prove=((ObjectNode)archivio.get("evidence")).putArray("attestations");
    for(String chi:List.of("INGESTION_RUNTIME","UDP")) {
      var voce=prove.addObject().put("consumer",chi).put("compatible",true)
          .put("attestationRef",chi.equals("UDP")?id(122):"ingestion:"+hash(check).substring(7))
          .put("expiresAt",ora.plusSeconds(3600).toString());
      for(String k:List.of("configurationHash","configRevision","bundleHash")) voce.set(k,check.get("mapping").get(k));
    }
    out.set("preflight",p);
    out.set("install",RowLotCommands.install(UUID.fromString(id(123)),archivio,check.get("asset")));
    var richiesta=out.putObject("request").put("publicationId",id(124));
    var lotto=(ObjectNode)r.at("/handoffs/0/lot").deepCopy();
    richiesta.set("lot",lotto);
    richiesta.put("commandHash",hash(RowPeriodicGrant.command(lotto)));
    var base=RowCsvGrant.headQuery(lotto).put("sequenceNo",0);
    for(String k:List.of("lotId","ingestionRunId","visibleHash","outcomeHash")) base.putNull(k);
    richiesta.set("base",base);
    var eventi=new ArrayList<RowPeriodicControl.Event>();
    var revisione=check.at("/mapping/configRevision").asInt();
    var rif=p.at("/scope/bundleRef").asText();
    for(String chi:List.of("ONBOARDING","AUTHORIZATION")) {
      boolean o=chi.equals("ONBOARDING");
      var evento=JSON.createObjectNode().put("eventId",id(o?124:127)).put("producer",chi)
          .put("version",check.at("/mapping/onboardingVersionId").asText()).put("operation",o?"PUBLISH":"MAPPING_READ")
          .put("scope",o?"PUBLISH:"+rif:canonical(JSON.createArrayNode().add("MAPPING_READ").add(rif).add("client-i")))
          .put("sequence",1).put("authorityVersion",revisione)
          .put("decisionRef",o?r.at("/evidence/nativeDecision/decisionId").asText():id(128)).put("allowed",true)
          .put("configRevision",revisione).put("withdrawalHead",0).put("effectiveAt",ora.toString())
          .put("freshUntil",ora.plusSeconds(3600).toString());
      for(String k:List.of("tenant","sourceId","bundleRef")) evento.set(k,p.get("scope").get(k));
      eventi.add(new RowPeriodicControl.Event(evento,true));
      out.putObject(chi).set("event",evento);
    }
    var ammessi=RowPeriodicControl.events(p,check.get("mapping"),"client-i",
        new RowPeriodicControl.History(0L,false,List.of(eventi.getFirst()),List.of(eventi.getLast())),ora);
    out.set("pair",RowCsvGrant.pair(p,richiesta,check,prove,ammessi,ora.plusSeconds(3600),ora));
    return out;
  }

  private static String id(int n) { return String.format("10000000-0000-4000-8000-%012d",n); }
  private static UUID uuid(JsonNode n,String k) { return UUID.fromString(n.get(k).asText()); }
}

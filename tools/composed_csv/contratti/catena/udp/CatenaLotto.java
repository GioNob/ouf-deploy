package it.comune.trieste.ouf.udp;

import static banco.Passo.*;
import static it.comune.trieste.ouf.udp.LotContract.*;

import com.fasterxml.jackson.databind.*;
import java.nio.file.*;
import java.util.*;

/** Candidato di Onboarding, handoff ed esito di Ingestion, letti dai controlli di UDP che non richiedono il database. */
public class CatenaLotto {
  public static void main(String[] casi) throws Exception {
    if(Files.exists(Path.of("/scambio/tipi.json"))) for(var tipo:decode(Files.readAllBytes(Path.of("/scambio/tipi.json"))).properties())
      prova("UDP riconosce il tipo scritto da Onboarding per "+tipo.getKey(),()->{
        String nome=tipo.getValue().asText();
        var regola=new UdpPorts.PropertyRule("urn:p","urn:p",nome,"OPEN",List.of("fonte"));
        vero(regola.canonicalType()!=null,"tipo non riconosciuto: "+nome);
        if(!tipo.getKey().startsWith("POINT")) LotValues.type(JSON.createObjectNode().put("reader",tipo.getKey()),regola,null);
        else vero("geometry".equals(regola.canonicalType().type()),"non è una geometria: "+nome);
      });
    for(String caso:casi) if(Files.exists(Path.of("/scambio/caso-"+caso+".json"))) lotto(caso);
  }

  private static void lotto(String caso) throws Exception {
    String q=" ["+caso+"]";
    var v=decode(Files.readAllBytes(Path.of("/scambio/caso-"+caso+".json")));
    var check=v.get("check");
    var mapping=check.get("mapping");
    LotContract contract=opzioni(LotContract.class,null,new FrozenContractValidator(new ObjectMapper()));
    prova("UDP accetta il candidato di Onboarding"+q,()->{
      vero(hash(check).equals(v.at("/preflight/candidateHash").asText()),"impronta del candidato diversa");
      LotCompatibility.verifyCandidate(check,contract);
      LotOccurrence.verifyProfile(check.at("/evidence/model/source"),10000);
      LotCompatibility.receipts(mapping,v.at("/install/candidate/evidence/attestations"),
          java.time.OffsetDateTime.parse("2026-01-15T09:00:01Z"));
      contract.binding(mapping,v.at("/request/lot"));
    });
    var file=Path.of("/scambio/lotto-"+caso+".json");
    if(!Files.exists(file)) return;
    var d=decode(Files.readAllBytes(file));
    var lot=v.at("/request/lot");
    prova("UDP accetta gli handoff e l'esito di Ingestion"+q,()->{
      var manifesto=new TreeMap<String,JsonNode>();
      for(int i=0;i<d.get("handoffs").size();i++) {
        var m=d.get("handoffs").get(i);
        var k=d.get("chiavi").get(i);
        contract.envelope(m,true);
        payload(mapping,m.get("payload"));
        vero(m.get("lot").equals(lot),"lotto diverso");
        var pos=LotOccurrence.verify(mapping,lot,m.get("payload"),k.get("raw"),null);
        vero(k.get("key").asText().equals("handoff:"+pos.key().substring(7)),"chiave diversa");
        String riga="/"+k.get("ordinal").asInt();
        vero(hash(k.get("raw")).equals(check.at("/asset/rowHashes"+riga).asText()),"riga "+riga+" diversa");
        vero(LotOccurrence.parse(m.get("payload")).group().equals(check.at("/asset/rowGroups"+riga).asText()),"gruppo diverso");
        manifesto.put(m.at("/item/handoffId").asText(),m.get("item"));
      }
      contract.envelope(d.get("esito"),false);
      report(mapping,d.get("esito"));
      vero(hash(manifesto.values()).equals(d.at("/esito/handoffsHash").asText()),"elenco degli handoff diverso");
    });
    // La testa che UDP pubblica dopo la promozione: la lettura dal database la prova CatenaLettura.
    var testa=JSON.createObjectNode();
    String esito=d.at("/esito/outcomeHash").asText();
    testa.set("scope",lot.get("scope"));
    for(String k:List.of("partitionKey","sequenceNo","lotId","ingestionRunId")) testa.set(k,lot.get(k));
    testa.put("outcomeHash",esito).put("visibleHash",hash(List.of("visible",esito)));
    Files.writeString(Path.of("/scambio/testa-"+caso+".json"),testa.toString());
  }
}

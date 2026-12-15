package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.*;

/** Esito scritto da Ingestion e testa pubblicata da UDP, letti da Onboarding. */
public class CatenaEsito {
  public static void main(String[] casi) throws Exception {
    for(String caso:casi) {
      var lotto=Path.of("/scambio/lotto-"+caso+".json");
      if(!Files.exists(lotto)) continue;
      var v=parse(Files.readAllBytes(Path.of("/scambio/caso-"+caso+".json")));
      var esito=(ObjectNode)parse(Files.readAllBytes(lotto)).required("esito");
      prova("Onboarding accetta l'esito di Ingestion ["+caso+"]",()->{
        RowSchema.OUTCOME.verify(esito);
        var senza=esito.deepCopy();
        senza.remove("outcomeHash");
        vero(hash(senza).equals(esito.get("outcomeHash").asText()),"impronta diversa");
        SourceApiService.checkRowMetadata(esito);
        LotOutcome.validate(esito,(ObjectNode)v.at("/check/mapping"));
      });
      var testa=Path.of("/scambio/testa-"+caso+".json");
      if(Files.exists(testa)) prova("Onboarding riconosce la promozione ["+caso+"]",()->
          vero(RowCsvGrant.promoted(esito,parse(Files.readAllBytes(testa))),"non promossa"));
    }
  }
}

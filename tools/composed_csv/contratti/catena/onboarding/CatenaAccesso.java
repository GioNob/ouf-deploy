package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;

import com.fasterxml.jackson.databind.node.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * La scelta delle colonne fatta nella THS: Onboarding legge il comando e scrive la nuova base, poi la persona richiude tutto.
 * MCP deve ricostruire da sé le stesse basi. La riga accessRevision, che in esercizio esce dal database, la compone la prova.
 */
public class CatenaAccesso {
  public static void main(String[] a) throws Exception {
    var file=Path.of("/scambio/proposta-locale.json");
    if(!Files.exists(file)) return;
    var origine=(ObjectNode)parse(Files.readAllBytes(file)).at("/args/basis");
    var foglie=RowModel.index(origine.at("/plan/leaves"),"field");
    var intestazione=origine.at("/source/projection/header");
    int scelta=-1;
    for(int i=0;i<intestazione.size() && scelta<0;i++) if(RowV2.openable((ObjectNode)foglie.get(intestazione.get(i).asText()))) scelta=i;
    final int aperta=scelta;
    var uscita=JSON.createArrayNode();
    var nuova=prova("Onboarding apre una colonna scelta nella THS",()->{
      vero(aperta>=0,"nessuna colonna apribile nella proposta");
      return passo(uscita,"una colonna aperta",origine,origine,List.of(aperta));
    });
    if(nuova!=null) prova("Onboarding richiude tutte le colonne",()->{ passo(uscita,"tutto richiuso",origine,nuova,List.of()); });
    prova("Onboarding rifiuta una colonna che non esiste",()->{
      try { RowCsvAccess.revise(origine,comando(origine,List.of(intestazione.size())),JSON.createObjectNode()); }
      catch(IllegalArgumentException atteso) { return; }
      throw new IllegalStateException("scelta accettata");
    });
    Files.writeString(Path.of("/scambio/accesso.json"),canonical(uscita));
  }

  private static ObjectNode passo(ArrayNode uscita,String nome,ObjectNode origine,ObjectNode base,List<Integer> aperte) {
    var nuova=RowCsvAccess.revise(base,comando(base,aperte),JSON.createObjectNode());
    vero(nuova!=base,"la scelta non ha cambiato niente");
    var accesso=JSON.createObjectNode().put("originRevision",origine.get("revision").intValue()).put("originBasisHash",hash(origine));
    accesso.set("openOrdinals",JSON.valueToTree(aperte));
    RowCsvAccess.checkRevision(origine,accesso,nuova);
    var voce=uscita.addObject().put("nome",nome).put("revision",nuova.get("revision").intValue()).put("basisHash",hash(nuova));
    voce.set("accessRevision",accesso);
    voce.set("basis",nuova);
    return nuova;
  }

  /** Passa dal lettore vero della richiesta della THS. */
  private static RowCsvAccess.Command comando(ObjectNode base,List<Integer> aperte) {
    var corpo=JSON.createObjectNode().put("configurationHash",hash(base)).put("expectedVersion",4).put("commandKey",UUID.randomUUID().toString());
    corpo.set("openOrdinals",JSON.valueToTree(aperte));
    return RowCsvAccess.parseCommand(canonical(corpo).getBytes(StandardCharsets.UTF_8),null);
  }
}

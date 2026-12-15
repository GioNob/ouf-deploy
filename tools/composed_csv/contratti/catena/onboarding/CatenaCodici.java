package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.*;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;

/**
 * Il candidato del caso "tipi" con un altro codice nella mappa di valori e tutte le impronte ricalcolate.
 * Serve a chiedere a Ingestion e UDP se rifiutano da soli i caratteri di controllo: il primo codice è ammesso e fa da confronto,
 * perché se passa quello le impronte sono giuste e gli altri possono cadere solo per il carattere.
 */
public class CatenaCodici {
  private static final List<String> CODICI=List.of("B b","B\tb","B\u0000b","B\u007fb","B\u0085b","B\n","B\r\n","B\u0085");

  public static void main(String[] a) throws Exception {
    var file=Path.of("/scambio/caso-tipi.json");
    if(!Files.exists(file)) return;
    var v=parse(Files.readAllBytes(file));
    var casi=JSON.createArrayNode();
    for(String codice:CODICI) {
      var check=riscrivi((ObjectNode)v.get("check"),codice);
      boolean ammesso=codice.equals(CODICI.getFirst());
      prova("Onboarding "+(ammesso?"accetta":"rifiuta")+" nel modello il codice "+JSON.writeValueAsString(codice),()->{
        String esito=null;
        try { RowModel.validate((ObjectNode)check.at("/evidence/model").deepCopy(),check.at("/evidence/manifest")); }
        catch(IllegalArgumentException rifiuto) { esito=rifiuto.getMessage(); }
        vero(ammesso==(esito==null),esito==null?"accettato":esito);
      });
      var ora=Instant.parse("2026-01-15T09:00:00Z");
      var caso=casi.addObject().put("codice",codice).put("ammesso",ammesso);
      caso.set("check",check);
      caso.set("preflight",RowCsvGrant.preflight(check,new RowPeriodicGrant.Profile("client-o",hash(JSON.valueToTree("gateway")),
          RowCsvGrant.CONTENT,ora.plusSeconds(3600)),ora));
    }
    Files.writeString(Path.of("/scambio/codici.json"),canonical(JSON.createObjectNode().set("casi",casi)));
  }

  private static ObjectNode riscrivi(ObjectNode originale,String codice) {
    var c=originale.deepCopy();
    for(var voce:c.findParents("concept")) if("B".equals(voce.path("code").asText())) ((ObjectNode)voce).put("code",codice);
    c=cambia(c,c.at("/mapping/valueMaps/0/definitionSha256"),hash(c.at("/mapping/valueMaps/0/definition")).substring(7));
    c=cambia(c,c.at("/evidence/model/catalog/hash"),hash(c.at("/evidence/manifest")));
    var vincolo=RowModel.binding(c.at("/evidence/model"));
    for(String k:List.of("planHash","basisHash")) c=cambia(c,c.at("/evidence/model/result/binding/"+k),vincolo.get(k).asText());
    Map<String,Object> pubblicazione=JSON.convertValue(c.get("publication"),new com.fasterxml.jackson.core.type.TypeReference<>(){});
    pubblicazione.remove("checksum");
    c=cambia(c,c.at("/publication/checksum"),new it.comune.trieste.ouf.onboarding.domain.CanonicalHash(JSON).of(pubblicazione));
    var mappa=((ObjectNode)c.get("mapping")).deepCopy();
    mappa.remove("bundleHash");
    return cambia(c,c.at("/mapping/bundleHash"),hash(mappa));
  }

  private static ObjectNode cambia(ObjectNode c,JsonNode prima,String dopo) {
    vero(prima.isTextual(),"impronta assente");
    return parse(canonical(c).replace(prima.asText(),dopo).getBytes(java.nio.charset.StandardCharsets.UTF_8));
  }
}

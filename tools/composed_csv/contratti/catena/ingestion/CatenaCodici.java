package it.comune.trieste.ouf.ingestion;

import static banco.Passo.*;
import static it.comune.trieste.ouf.ingestion.LotJson.*;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.file.*;

/** Il controllo di compatibilità di Ingestion sui codici di CatenaCodici di Onboarding. */
public class CatenaCodici {
  public static void main(String[] a) throws Exception {
    var file=Path.of("/scambio/codici.json");
    if(!Files.exists(file)) return;
    for(var caso:parse(Files.readAllBytes(file)).required("casi")) {
      boolean ammesso=caso.get("ammesso").booleanValue();
      prova("Ingestion "+(ammesso?"accetta":"rifiuta")+" nel controllo il codice "+caso.get("codice"),()->{
        JsonNode check=caso.required("check");
        var p=PeriodicPreflight.parseWire(canonical(caso.required("preflight")));
        String esito=null;
        try { opzioni(MappingPlan.class,null,check.required("mapping"),MappingAuthority.candidateArchive(check,p.body()),null); }
        catch(java.lang.reflect.InvocationTargetException e) { esito=String.valueOf(e.getCause()); }
        catch(IllegalArgumentException | SecurityException e) { esito=e.toString(); }
        if(esito!=null) System.out.println("  "+caso.get("codice")+" "+esito.replaceAll("\\s+"," "));
        vero(ammesso==(esito==null),esito==null?"accettato":esito);
      });
    }
  }
}

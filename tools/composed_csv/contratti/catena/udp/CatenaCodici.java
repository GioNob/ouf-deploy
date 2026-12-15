package it.comune.trieste.ouf.udp;

import static banco.Passo.*;
import static it.comune.trieste.ouf.udp.LotContract.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.*;

/** Il controllo del candidato di UDP, lo stesso di compatibilità e installazione, sui codici di CatenaCodici di Onboarding. */
public class CatenaCodici {
  public static void main(String[] a) throws Exception {
    var file=Path.of("/scambio/codici.json");
    if(!Files.exists(file)) return;
    LotContract contratto=opzioni(LotContract.class,null,new FrozenContractValidator(new ObjectMapper()));
    for(var caso:decode(Files.readAllBytes(file)).get("casi")) {
      boolean ammesso=caso.get("ammesso").booleanValue();
      prova("UDP "+(ammesso?"accetta":"rifiuta")+" nel candidato il codice "+caso.get("codice"),()->{
        String esito=null;
        try { LotCompatibility.verifyCandidate(caso.get("check"),contratto); }
        catch(RuntimeException e) { esito=e+" "+e.getStackTrace()[0]; }
        if(esito!=null) System.out.println("  "+caso.get("codice")+" "+esito.replaceAll("\\s+"," "));
        vero(ammesso==(esito==null),esito==null?"accettato":esito);
      });
    }
  }
}

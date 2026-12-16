package it.comune.trieste.ouf.semantic.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.semantic.application.RowModelJson.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import it.comune.trieste.ouf.semantic.ports.RowModelGateway;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.function.Supplier;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * La verifica vera di Semantic sulla richiesta scritta da Onboarding. Le domande a Onboarding diventano file: se la risposta
 * manca il giro si ferma, e il lancio successivo riparte da capo con una risposta in più. Le pagine sono di una riga, per
 * provarne più di una. Si simulano solo le tabelle di Semantic.
 */
public class CatenaBuste {
  private static final class Attesa extends RuntimeException {}

  public static void main(String[] a) throws Exception {
    String caso=a[0], nome="locale".equals(caso)?" (chiave locale)":"";
    var richiesta=Path.of("/scambio/busta-"+caso+"-richiesta.json");
    if(!Files.exists(richiesta)) return;
    var pin=read(Files.readAllBytes(Path.of("/scambio/pin-"+("locale".equals(caso)?"acceso":"spento")+".json"))).get("semantic");
    String tenant=pin.get("tenant").asText();
    var rilascio=CatenaVerifica.rilascio();
    var catalogo=mock(RowModelCatalog.class);
    when(catalogo.snapshot()).thenReturn(rilascio);
    var db=mock(JdbcTemplate.class);
    when(db.update(anyString(),any(Object[].class))).thenReturn(1);
    when(db.queryForList(contains("row_model_pin_locator"),eq(String.class),any(Object[].class))).thenReturn(List.of("presente"));
    var archivio=mock(RowModelCsvStore.class);
    when(archivio.admit(any(),any(),any(),any())).thenAnswer(c->new RowModelCsvStore.Progress(RowModelCsvStore.Phase.READING,
        new RowModelCsvStore.Claim("prova",c.getArgument(2),UUID.randomUUID(),1,Instant.now().plusSeconds(600),
            new RowModelCsvStore.Cursor(0,0,0)),null,null));
    when(archivio.attempt(any(),any())).thenAnswer(c->c.<Supplier<?>>getArgument(1).get());
    var domande=new int[1];
    var scritta=new String[1];
    var gateway=new RowModelGateway() {
      @Override public byte[] pin(UUID profilo,int versione) { return canonical(pin).getBytes(UTF_8); }
      @Override public byte[] csvEvidence(byte[] corpo) { return chiedi("la pagina "+(domande[0]+1)+" dei valori",corpo); }
      @Override public byte[] attest(byte[] corpo) { return chiedi("di registrare la verifica",corpo); }
      @Override public void catalogChanged(byte[] corpo) {}
      private byte[] chiedi(String cosa,byte[] corpo) {
        try {
          int n=domande[0]++;
          var risposta=Path.of("/scambio/busta-"+caso+"-"+n+"-risposta.json");
          if(Files.exists(risposta)) return Files.readAllBytes(risposta);
          Files.write(Path.of("/scambio/busta-"+caso+"-"+n+"-domanda.json"),corpo);
          scritta[0]=cosa;
          throw new Attesa();
        } catch(java.io.IOException e) { throw new IllegalStateException(e); }
      }
    };
    var pins=new RowModelPins(tenant,catalogo,gateway,db,Clock.systemUTC(),new RowModelLimits(10_000,512,2_000_000,1));
    var verifica=new RowModelRemote(catalogo,gateway,new RowModelNegotiation(true,List.of(),"locale".equals(caso)),
        new RowModelProofs(db),archivio,pins);
    try {
      var esito=verifica.assess(Files.readAllBytes(richiesta),tenant,fonte->{});
      prova("Semantic accetta la ricevuta di Onboarding"+nome,()->{
        vero("PASS".equals(esito.path("state").asText()),esito.toString());
        Files.writeString(Path.of("/scambio/busta-"+caso+"-esito.json"),canonical(esito));
      });
    } catch(Attesa passo) {
      prova("Semantic legge quanto ricevuto e chiede "+scritta[0]+nome,()->{});
    } catch(RuntimeException errore) {
      prova("Semantic verifica la richiesta di Onboarding"+nome,()->{ throw errore; });
    }
  }
}

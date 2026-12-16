package it.comune.trieste.ouf.semantic.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.semantic.application.RowModelJson.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import it.comune.trieste.ouf.semantic.ports.RowModelGateway;
import java.nio.file.*;
import java.time.Clock;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * "catalogo" scrive la risposta che Onboarding congela nel pin. "lettura" legge i pin scritti da Onboarding, con e senza
 * l'accesso per colonna, nei due punti in cui servono: la scelta della classe e la verifica. Del database si simula la scrittura.
 */
public class CatenaPin {
  public static void main(String[] a) throws Exception {
    var rilascio=CatenaVerifica.rilascio();
    if(a[0].equals("catalogo")) {
      prova("Semantic dichiara il catalogo corrente",()->{
        Files.writeString(Path.of("/scambio/catalogo.json"),JSON.writeValueAsString(rilascio.view()));
      });
      return;
    }
    var proposta=read(Files.readAllBytes(Path.of("/scambio/proposta-aperta.json")));
    for(String opzione:List.of("spento","acceso")) {
      var file=Path.of("/scambio/pin-"+opzione+".json");
      if(!Files.exists(file)) continue;
      String nome=" (accesso per colonna "+opzione+")";
      var documento=read(Files.readAllBytes(file)).get("semantic");
      var unita=documento.get("unitProfileRef");
      var profilo=UUID.fromString(unita.get("profileId").asText());
      var gateway=mock(RowModelGateway.class);
      when(gateway.pin(eq(profilo),eq(unita.get("profileVersion").asInt()),any(),anyBoolean()))
          .thenReturn(canonical(documento).getBytes(UTF_8));
      var catalogo=mock(RowModelCatalog.class);
      when(catalogo.snapshot()).thenReturn(rilascio);
      var db=mock(JdbcTemplate.class);
      when(db.update(anyString(),any(Object[].class))).thenReturn(1);
      var lettore=new RowModelPins(documento.get("tenant").asText(),catalogo,gateway,db,Clock.systemUTC());
      prova("Semantic legge il pin di Onboarding per cercare la classe"+nome,()->{
        lettore.discovery(documento.get("tenant").asText(),new TableDiscovery.Profile(profilo.toString(),
            unita.get("profileVersion").asInt(),unita.get("unitRef").asText(),unita.get("schemaHash").asText().substring(7),
            documento.get("profileHash").asText().substring(7)),rilascio.view().catalog().hash().substring(7));
      });
      prova("Semantic legge il pin di Onboarding per la verifica"+nome,()->{
        var comando=JSON.createObjectNode();
        comando.set("practiceRef",documento.get("practiceRef"));
        comando.set("basis",proposta.at("/args/basis"));
        lettore.model(comando,rilascio,fonte->{});
      });
    }
  }
}

package it.comune.trieste.ouf.semantic.api;

import static banco.Passo.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.*;
import it.comune.trieste.ouf.authorization.*;
import it.comune.trieste.ouf.authorization.AuthorizationPolicy.*;
import it.comune.trieste.ouf.semantic.application.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;

/**
 * Semantic legge su consultation/get, con i CSV v2 accesi, le ricevute firmate dal codice del Gateway. Il tipo di risposta deve
 * dipendere solo dallo scopo firmato: la prova non imposta nessun altro segno della rotta privata. Permessi, pin e archivio
 * sono della prova.
 */
public class CatenaRicevute {
  private static final String GET="ouf.semantic.consultation.read", ROTTA="/api/internal/v1/semantic/consultation/get";
  private static final ObjectMapper JSON=new ObjectMapper().findAndRegisterModules();

  public static void main(String[] a) throws Exception {
    var file=Path.of("/scambio/ricevute.json");
    if(!Files.exists(file)) return;
    var dati=JSON.readTree(Files.readString(file));
    var ricevute=dati.get("ricevute");
    if(ricevute.has("ordinaria")) for(boolean corrente:new boolean[]{true,false})
      prova("Semantic apre per intero il termine con la ricevuta ordinaria, insieme "+(corrente?"corrente":"precedente"),
          ()->vero(leggi(dati,ricevute.get("ordinaria"),corrente) instanceof Map<?,?>,"risposta riservata dei CSV a una consultazione ordinaria"));
    if(ricevute.has("riservata")) prova("Semantic dà la risposta riservata con la ricevuta dei CSV",
        ()->vero(leggi(dati,ricevute.get("riservata"),true) instanceof SemanticReadService.ExactPublication,"risposta ordinaria alla verifica dei CSV"));
    if(ricevute.has("ignota")) prova("Semantic rifiuta una ricevuta con uno scopo ignoto",()->{
      try { leggi(dati,ricevute.get("ignota"),true); }
      catch(SecurityException atteso) { return; }
      throw new IllegalStateException("ricevuta accettata");
    });
  }

  private static Object leggi(JsonNode dati,JsonNode ricevuta,boolean corrente) throws Exception {
    byte[] corpo=ricevuta.get("corpo").asText().getBytes(StandardCharsets.UTF_8);
    var argomenti=JSON.readTree(corpo).get("Arguments");
    var revisione=UUID.fromString(argomenti.get("revisionId").asText());
    var insieme=UUID.fromString(argomenti.get("publicationSetId").asText());
    String termine=argomenti.get("semanticId").asText(), tenant=dati.get("tenant").asText();
    var chiave=Files.writeString(Files.createTempFile("chiave",""),dati.get("chiave").asText());
    var deleghe=new SemanticReadDelegation(JSON,chiave.toString(),dati.get("emittente").asText(),dati.get("udienza").asText(),
        dati.get("workload").asText());
    var pin=mock(RowModelPins.class);
    when(pin.current(tenant)).thenReturn(new RowModelCatalog.View(
        new RowModelCatalog.Catalog("1",corrente?insieme:UUID.randomUUID(),"sha256:"+"0".repeat(64)),"generazione"));
    ReflectionTestUtils.setField(deleghe,"pins",pin);
    var letture=mock(SemanticReadService.class);
    when(letture.resolve(termine,revisione,insieme)).thenReturn(Map.of("semantic_id",termine,"definition","definizione"));
    when(letture.exact(any(),any(),any())).thenReturn(
        new SemanticReadService.ExactPublication(termine,"1.0.0",revisione,insieme,"PROPERTY","ACTIVE"));

    var motore=new LocalAuthorization(Clock.systemUTC(),Duration.ofHours(1));
    var ora=Instant.now();
    TestAuthorization.install(motore,new PolicyBundle("prova",1,ora,
        List.of(new CapabilityDescriptor(GET,"READ",GET,Set.of(PrincipalContext.ActorType.HUMAN))),
        List.of(new Grant("lettura",GET,tenant,dati.get("persona").asText(),null,null,ora.minusSeconds(60),ora.plusSeconds(600)))));
    var richiesta=new MockHttpServletRequest("POST",ROTTA);
    richiesta.addHeader("X-OUF-Semantic-Read-Receipt",ricevuta.get("prova").asText());
    richiesta.getServletContext().setAttribute(ServletAuthorization.RUNTIME,motore);
    return new SemanticConsultationApi(deleghe,letture,JSON).get(corpo,richiesta);
  }
}

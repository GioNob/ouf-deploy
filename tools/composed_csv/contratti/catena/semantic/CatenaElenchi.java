package it.comune.trieste.ouf.semantic.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.semantic.application.RowModelJson.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import it.comune.trieste.ouf.semantic.ports.RowModelGateway;
import java.nio.file.*;
import java.sql.ResultSet;
import java.time.Clock;
import java.util.*;
import org.springframework.jdbc.core.*;

/** Semantic verifica davvero i valori chiesti da Onboarding. Si simulano solo le sue tabelle e il trasporto del pin. */
public class CatenaElenchi {
  public static void main(String[] a) throws Exception {
    var richiesta=Path.of("/scambio/elenco-richiesta.json");
    if(!Files.exists(richiesta)) return;
    byte[] corpo=Files.readAllBytes(richiesta);
    var pin=(ObjectNode)read(Files.readAllBytes(Path.of("/scambio/elenco-pin.json")));
    prova("Semantic verifica i valori della colonna a elenco chiuso",()->{
      var esito=verifica(pin,corpo);
      vero(esito.path("candidate").isObject() && esito.path("unmatched").asInt(-1)==0,esito.toString());
      Files.writeString(Path.of("/scambio/elenco-risposta.json"),canonical(esito));
    });
    prova("Semantic rifiuta l'elenco senza classificazione nel pin (difetto 56)",()->{
      var vuoto=pin.deepCopy();
      vuoto.putArray("classifications");
      try { verifica(vuoto,corpo); } catch(SecurityException atteso) { return; }
      throw new IllegalStateException("elenco verificato senza classificazione");
    });
    prova("Semantic non propone una mappa che non copre tutti i valori",()->{
      var altro=(ObjectNode)read(corpo);
      ((ObjectNode)altro.at("/values/0")).put("code","A");
      var esito=verifica(pin,canonical(altro).getBytes(UTF_8));
      vero(esito.path("candidate").isNull() && esito.path("unmatched").asInt()==1,esito.toString());
    });
  }

  @SuppressWarnings("unchecked")
  private static ObjectNode verifica(JsonNode pin,byte[] corpo) throws Exception {
    var rilascio=CatenaVerifica.rilascio();
    var catalogo=mock(RowModelCatalog.class);
    when(catalogo.snapshot()).thenReturn(rilascio);
    var riga=mock(ResultSet.class);
    when(riga.getObject(1,UUID.class)).thenReturn(UUID.fromString(pin.at("/unitProfileRef/profileId").asText()));
    when(riga.getInt(2)).thenReturn(pin.at("/unitProfileRef/profileVersion").asInt());
    when(riga.getObject(3,UUID.class)).thenReturn(UUID.fromString(pin.get("practiceRef").asText()));
    var db=mock(JdbcTemplate.class);
    when(db.update(anyString(),any(Object[].class))).thenReturn(1);
    when(db.query(contains("row_model_pin_locator"),any(RowMapper.class),any(Object[].class)))
        .thenAnswer(c->List.of(c.<RowMapper<?>>getArgument(1).mapRow(riga,0)));
    when(db.queryForList(anyString(),eq(String.class),any(Object[].class))).thenReturn(List.of("8a52d0b6-6f0c-4d5e-9a51-0c6f2b1f7a10"));
    var gateway=new RowModelGateway() {
      @Override public byte[] pin(UUID profilo,int versione) { return canonical(pin).getBytes(UTF_8); }
      @Override public byte[] csvEvidence(byte[] corpo) { throw new UnsupportedOperationException(); }
      @Override public byte[] attest(byte[] corpo) { throw new UnsupportedOperationException(); }
      @Override public void catalogChanged(byte[] corpo) {}
    };
    var pins=new RowModelPins(pin.get("tenant").asText(),catalogo,gateway,db,Clock.systemUTC(),new RowModelLimits(10_000,512,2_000_000,1));
    return new RowModelRemote(catalogo,gateway,new RowModelNegotiation(true,List.of(),false),new RowModelProofs(db),
        mock(RowModelCsvStore.class),pins).codelist(corpo,pin.get("tenant").asText(),fonte->{});
  }
}

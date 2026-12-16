package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.*;

/**
 * Una colonna a elenco chiuso: Onboarding chiede a Semantic di verificarne i valori e controlla la risposta.
 * LIMITE (difetto 56): nel prodotto il pin di un CSV non porta mai la classificazione del vocabolario. Qui la aggiunge la prova,
 * insieme alla proprietà e ai valori B e R della colonna. La prova dice che i due moduli si capiscono, non che una persona ci arrivi.
 */
public class CatenaElenchi {
  private static final Path RICHIESTA=Path.of("/scambio/elenco-richiesta.json"), RISPOSTA=Path.of("/scambio/elenco-risposta.json");

  public static void main(String[] a) throws Exception {
    var bozza=Path.of("/scambio/bozza-aperta.json");
    var fermo=Path.of("/scambio/pin-spento.json");
    if(!Files.exists(bozza) || !Files.exists(fermo)) return;
    var v=parse(Files.readAllBytes(bozza));
    var base=(ObjectNode)v.get("basis");
    var colonne=(ObjectNode)v.get("columns");
    var vero=(ObjectNode)parse(Files.readAllBytes(fermo)).get("semantic");
    var rilascio=new RowSemantic.Release(vero.get("catalog"),vero.get("generation"));
    ObjectNode foglia=null;
    for(var l:base.at("/plan/leaves"))
      if(foglia==null && "INCLUDE".equals(l.path("action").asText()) && "PROPERTY".equals(l.at("/target/role").asText())
          && l.path("dependsOn").isEmpty()) foglia=(ObjectNode)l;
    var mappa=(ObjectNode)parse(Files.readAllBytes(Path.of("contracts/ouf.row-model.v2/catalogo.json"))).at("/valueMaps/0");
    String campo=foglia.get("field").asText();
    // La proprietà del vocabolario di esempio: Semantic rifiuta, giustamente, un elenco su una proprietà di testo.
    ((ObjectNode)foglia.get("target")).put("propertyIri","urn:fixture:prisma:tono").put("role","CONCEPT");
    var celle=colonne.putArray(campo);
    for(int i=0;i<3;i++) celle.add(i==1?"R":"B");
    var politica=JSON.createObjectNode().put("field",campo).put("rangeIri","urn:fixture:prisma:Tono").put("branch","urn:fixture:toni:toni")
        .put("level","base").put("edition","prisma-2").put("period","atemporal").put("evidenceRef",foglia.at("/evidenceRefs/0").asText())
        .put("catalogHash",vero.at("/catalog/hash").asText());
    politica.set("generation",vero.get("generation"));
    politica.set("propertyIri",foglia.at("/target/propertyIri"));
    politica.set("valueMapRef",mappa.get("valueMapRef"));
    politica.putArray("sentinels");
    var pin=vero.deepCopy();
    pin.putArray("classifications").add(politica);
    foglia.put("reader","VALUE_MAP_V2").set("valueMapRef",mappa.get("valueMapRef"));
    var scelta=foglia.putObject("codelist").put("criterion","NOTATION").put("period","atemporal");
    scelta.set("evidenceRef",politica.get("evidenceRef"));
    scelta.set("propertyIri",politica.get("propertyIri"));

    if(!Files.exists(RISPOSTA)) {
      prova("Con il pin vero di un CSV Onboarding rifiuta l'elenco (difetto 56)",()->{
        try { RowCodelist.verifyDraft(base,vero,rilascio,colonne,mock(RowSemantic.class),()->{}); }
        catch(RuntimeException atteso) {
          vero(atteso.getMessage().contains("vocabolario non è ancora verificato"),atteso.toString());
          return;
        }
        throw new IllegalStateException("elenco accettato senza classificazione");
      });
      prova("Onboarding chiede la verifica dei valori (pin preparato dalla prova)",()->{
        var semantica=mock(RowSemantic.class);
        when(semantica.codelistCsv(any(),any(),any())).thenAnswer(c->{
          Files.writeString(RICHIESTA,canonical(c.getArgument(1)));
          throw new IllegalStateException("consegnata");
        });
        try { RowCodelist.verifyDraft(base,pin,rilascio,colonne,semantica,()->{}); }
        catch(RuntimeException errore) { if(!Files.exists(RICHIESTA)) throw errore; }
        Files.writeString(Path.of("/scambio/elenco-pin.json"),canonical(pin));
      });
      return;
    }
    var risposta=(ObjectNode)parse(Files.readAllBytes(RISPOSTA));
    // La decisione copia la candidata di Semantic, come fa MCP quando la persona la accetta.
    foglia.set("codelist",risposta.at("/candidate/codelist"));
    ((ObjectNode)base.get("plan")).putArray("valueMaps").add(risposta.at("/candidate/valueMap"));
    prova("Onboarding accetta la verifica dei valori di Semantic",()->verifica(base,pin,rilascio,colonne,risposta));
    prova("Onboarding rifiuta una mappa diversa da quella scelta",()->{
      var altra=risposta.deepCopy();
      ((ObjectNode)altra.at("/candidate/valueMap/definition/entries/0")).put("concept","urn:fixture:toni:altro");
      try { verifica(base,pin,rilascio,colonne,altra); }
      catch(RuntimeException atteso) { return; }
      throw new IllegalStateException("mappa diversa accettata");
    });
  }

  private static void verifica(ObjectNode base,JsonNode pin,RowSemantic.Release rilascio,JsonNode colonne,ObjectNode risposta) {
    var semantica=mock(RowSemantic.class);
    when(semantica.codelistCsv(any(),any(),any())).thenAnswer(c->{
      vero(canonical(c.getArgument(1)).equals(Files.readString(RICHIESTA)),"la seconda richiesta è diversa dalla prima");
      return risposta;
    });
    RowCodelist.verifyDraft(base,pin,rilascio,colonne,semantica,()->{});
    verify(semantica).codelistCsv(any(),any(),any());
  }
}

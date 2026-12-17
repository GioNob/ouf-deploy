package it.comune.trieste.ouf.semantic.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.semantic.application.RowModelJson.*;
import static java.nio.charset.StandardCharsets.UTF_8;

import com.fasterxml.jackson.databind.node.ObjectNode;
import it.comune.trieste.ouf.semantic.adapters.discovery.*;
import java.nio.file.*;
import java.util.*;

/** Verifica vera di Semantic sulla bozza accettata da Onboarding. Catalogo e mirror sono quelli delle fixture del modulo. */
public class CatenaVerifica {
  public static void main(String[] a) throws Exception {
    if(a[0].equals("termini")) { termini(); return; }
    boolean locale=a[0].equals("locale"),nodi=a[0].equals("nodi");
    String nota=locale?" (chiave locale)":nodi?" (due nodi senza chiave)":"";
    var bozza=Path.of("/scambio/bozza-"+(locale||nodi?a[0]:"aperta")+".json");
    if(!Files.exists(bozza)) return;
    var rilascio=rilascio();
    var manifest=read(rilascio.manifest());
    var verifica=rilascio.evaluator();
    var v=read(Files.readAllBytes(bozza));
    var base=(ObjectNode)v.get("basis");
    prova("Semantic accetta la forma della proposta"+nota,()->{ if(locale) validate(base,true); else validate(base); });
    prova("Semantic verifica la proposta con esito PASS"+nota,()->{
      var profilo=new RowModelProfile(base,Map.of());
      var u=base.at("/source/unitProfileRef");
      var fonte=new RowModelNegotiation.Source(base.at("/source/sourceId").asText(),UUID.fromString(u.get("profileId").asText()),
          u.get("profileVersion").asInt(),u.get("unitRef").asText(),u.get("schemaHash").asText(),hash(base.get("source")),
          List.of("ouf.row-model.v2","ouf.mapping-bundle.v1","ouf.lot-outcome.v1"),List.of(),List.of(),List.of());
      var codici=new RowModelCodelist(rilascio,fonte,base.get("tenant").asText(),null);
      codici.attestations(profilo);
      var colonne=new LinkedHashMap<String,List<String>>();
      for(var e:v.get("columns").properties()) {
        var valori=new ArrayList<String>();
        e.getValue().forEach(c->valori.add(c.isNull()?null:c.asText()));
        colonne.put(e.getKey(),valori);
      }
      var esito=locale?RowModelCsv.assessLocal(base,rilascio,colonne,codici)
          :verifica.assess(canonical(base).getBytes(UTF_8),canonical(manifest).getBytes(UTF_8),colonne,codici);
      var modello=base.deepCopy();
      modello.set("result",JSON.valueToTree(esito.result()));
      if(locale) validate(modello,true); else validate(modello);
      var out=JSON.createObjectNode();
      out.set("model",modello);
      out.set("manifest",manifest);
      Files.writeString(Path.of("/scambio/verifica"+(locale||nodi?"-"+a[0]:"")+".json"),canonical(out));
      vero("PASS".equals(esito.result().status().toString()),esito.result().rules().stream()
          .filter(r->!"PASS".equals(r.status().toString())).toList().toString());
    });
  }

  static RowModelCatalog.Release rilascio() throws Exception {
    var radice=Path.of("contracts/ouf.row-model.v2");
    var manifest=read(Files.readAllBytes(radice.resolve("catalogo.json")));
    var generazione=read(Files.readAllBytes(radice.resolve("esempi/bundle-attesa.json"))).get("generation").asText();
    var pin=new RowModelCatalog.Catalog(manifest.get("version").asText(),
        UUID.fromString(manifest.get("publicationSetId").asText()),hash(manifest));
    var verifica=new RowModelAssessmentService(RowModelMirror.synthetic(manifest.get("turtle").asText(),generazione),pin.hash());
    return new RowModelCatalog.Release(null,new RowModelCatalog.View(pin,generazione),canonical(manifest).getBytes(UTF_8),verifica);
  }

  /** Risponde con il tipo vero della risposta. La presenza nella pubblicazione, che sta nel database, qui è data per buona. */
  private static void termini() throws Exception {
    var domanda=Path.of("/scambio/termini-richiesta.json");
    if(!Files.exists(domanda)) return;
    prova("Semantic risponde ai termini chiesti da Onboarding",()->{
      var r=read(Files.readAllBytes(domanda));
      var classi=new HashSet<String>();
      r.get("classi").forEach(c->classi.add(c.asText()));
      var out=(ObjectNode)JSON.createObjectNode();
      for(String k:List.of("catalog","generation")) out.set(k,r.at("/richiesta/"+k));
      var righe=out.putArray("terms");
      for(var iri:r.at("/richiesta/terms")) righe.add(JSON.valueToTree(new SemanticReadService.ReleaseTerm(iri.asText(),"1.0.0",
          UUID.nameUUIDFromBytes(iri.asText().getBytes(UTF_8)),UUID.fromString(r.at("/richiesta/catalog/publicationSetId").asText()),
          classi.contains(iri.asText())?"CLASS":"PROPERTY")));
      Files.writeString(Path.of("/scambio/termini.json"),canonical(out));
    });
  }
}

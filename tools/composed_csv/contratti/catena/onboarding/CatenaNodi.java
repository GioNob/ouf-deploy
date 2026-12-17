package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.*;
import java.util.*;

/**
 * Piano con due nodi senza chiave: ogni riga ha i propri oggetti collegati, anche quando i valori si ripetono fra le righe.
 * L'ultima riga non ha valori per il secondo nodo (difetto 101).
 * L'identità sta solo sulla riga. Il giudizio è quello vero di Semantic, con il suo catalogo sintetico (CatenaVerifica nodi).
 */
public class CatenaNodi {
  private static final String CSV="sigla;via;civico;ente;sede\nM01;Via Roma;1;Alfa;Nord\nM02;Via Roma;1;Beta;Sud\nM03;Riva;;;\n";
  /** Colonna, nodo e proprietà. */
  private static final List<List<String>> COLONNE=List.of(List.of("via","punto","nomePunto"),List.of("civico","punto","codicePunto"),
      List.of("ente","titolare","nomeEnte"),List.of("sede","titolare","codiceEnte"));
  private static final String TERMINE="urn:fixture:prisma:";

  public static void main(String[] a) throws Exception {
    var fixture=Path.of("contracts/row-qualification/csv-practice.json");
    byte[] csv=CSV.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    if(a[0].equals("bozza")) {
      prova("Onboarding accetta un piano con due nodi senza chiave",()->{
        var v=parse(Files.readAllBytes(fixture));
        var modello=modello(v,csv);
        var bozza=RowDraft.basis(modello);
        var out=JSON.createObjectNode();
        out.set("basis",bozza);
        out.set("columns",RowCsv.snapshot(modello,csv));
        Files.writeString(Path.of("/scambio/bozza-nodi.json"),canonical(out));
      });
      return;
    }
    if(!Files.exists(Path.of("/scambio/verifica-nodi.json"))) return;
    prova("Onboarding prepara il candidato [nodi]",()->{
      var v=parse(Files.readAllBytes(fixture));
      var verifica=parse(Files.readAllBytes(Path.of("/scambio/verifica-nodi.json")));
      modello(v,csv);
      var modello=(ObjectNode)verifica.get("model");
      RowModel.validate(modello,verifica.get("manifest"));
      RowCsv.keys(modello,RowCsv.snapshot(modello,csv));
      var pin=v.get("pin");
      var classi=Set.of(TERMINE+"Modulo",TERMINE+"Punto",TERMINE+"Ente",modello.at("/plan/roots/dataset").asText());
      var relazioni=Set.of(TERMINE+"presso",TERMINE+"gestitoDa");
      var risposta=JSON.createObjectNode();
      for(String k:List.of("catalog","generation")) risposta.set(k,pin.get(k));
      var termini=risposta.putArray("terms");
      for(var t:new RowCsvTerms(modello,pin).request().get("terms")) termini.addObject().put("semanticId",t.asText())
          .put("semanticVersion","1.0.0").put("revisionId",UUID.nameUUIDFromBytes(t.asText().getBytes()).toString())
          .put("publicationSetId",pin.at("/catalog/publicationSetId").asText())
          .put("artifactType",classi.contains(t.asText())?"CLASS":relazioni.contains(t.asText())?"RELATIONSHIP":"PROPERTY");
      v.put("csv",CSV);
      v.set("terms",risposta);
      ((ObjectNode)v.at("/rounds/1/callback")).setAll((ObjectNode)verifica);
      Files.writeString(fixture,canonical(v));
      var produci=RowCsvExecutionTest.class.getDeclaredMethod("produce",String.class);
      produci.setAccessible(true);
      CatenaCandidato.scrivi("nodi",(ObjectNode)produci.invoke(null,(Object)null),CSV);
    });
  }

  private static ObjectNode modello(com.fasterxml.jackson.databind.JsonNode v,byte[] csv) throws Exception {
    var modello=(ObjectNode)v.at("/rounds/1/callback/model");
    var piano=(ObjectNode)modello.get("plan");
    var pin=(ObjectNode)v.get("pin");
    var fonte=RowCsv.source(modello.at("/source/sourceId").asText(),pin.get("unitProfileRef"),
        modello.at("/source/schemaVersion").asText(),";",csv);
    modello.set("source",fonte);
    pin.put("profileHash",hash(fonte)).set("fileHash",fonte.at("/observed/fileHash"));
    piano.remove("change");
    var nodi=piano.putArray("nodes");
    nodo(nodi.addObject(),"punto","presso","Punto");
    nodo(nodi.addObject(),"titolare","gestitoDa","Ente");
    var foglie=piano.withArray("leaves");
    var base=(ObjectNode)foglie.get(1);
    while(foglie.size()>1) foglie.remove(1);
    for(var c:COLONNE) {
      var f=base.deepCopy().put("field",c.get(0)).put("reader","IDENTITY");
      ((ObjectNode)f.get("target")).put("node",c.get(1)).put("propertyIri",TERMINE+c.get(2)).put("role","PROPERTY");
      foglie.add(f);
    }
    return modello;
  }

  private static void nodo(ObjectNode n,String id,String relazione,String classe) {
    n.put("id",id).put("parent","record").put("portion","").put("reason","Relazione descritta nella scheda tecnica.")
        .putArray("path").addObject().put("propertyIri",TERMINE+relazione).put("direction","FORWARD")
        .put("classIri",TERMINE+classe).put("optionalKey",false).putArray("key");
    n.putArray("evidenceRefs").add("file");
  }
}

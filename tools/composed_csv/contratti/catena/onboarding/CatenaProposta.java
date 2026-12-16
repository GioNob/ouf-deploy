package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.*;
import java.util.*;

/** Proposta di MCP letta da Onboarding, poi la verifica di Semantic riletta da Onboarding. */
public class CatenaProposta {
  static final String CSV="sigla;lista;voce\nM01;A;X\nM02;B;X\n";

  public static void main(String[] a) throws Exception {
    if(a[0].equals("verifica")) { verifica(); return; }
    if(a[0].equals("locale")) { locale(); return; }
    for(String caso:List.of("difetto","aperta")) {
      var v=parse(Files.readAllBytes(Path.of("/scambio/proposta-"+caso+".json")));
      var args=v.get("args");
      String nome="aperta".equals(caso)?" (etichette OPEN messe dalla prova)":" (come la manda MCP)";
      prova("Onboarding calcola la stessa impronta della richiesta"+nome,()->
          vero(RowIntent.original("PROPOSE",args).digest().equals(v.get("hash").asText()),"impronte diverse"));
      prova("Onboarding accetta la proposta"+nome,()->{
        var bozza=RowDraft.first(UUID.fromString(args.get("analysisId").asText()),v.get("pin"),v.get("source"),args.get("basis"),null);
        var out=JSON.createObjectNode();
        out.set("basis",bozza);
        out.set("columns",RowCsv.snapshot(bozza,CSV.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        Files.writeString(Path.of("/scambio/bozza-"+caso+".json"),canonical(out));
      });
    }
  }

  /** Proposta con chiave solo locale e accesso per colonna, poi la verifica di Semantic se c'è già. */
  private static void locale() throws Exception {
    var v=parse(Files.readAllBytes(Path.of("/scambio/proposta-locale.json")));
    var args=v.get("args");
    byte[] csv=CSV.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    var verifica=Path.of("/scambio/verifica-locale.json");
    if(!Files.exists(verifica)) {
      prova("Onboarding calcola la stessa impronta della richiesta (chiave locale)",()->
          vero(RowIntent.original("PROPOSE",args).digest().equals(v.get("hash").asText()),"impronte diverse"));
      prova("Onboarding accetta la proposta con chiave locale scritta da MCP",()->{
        var bozza=RowDraft.first(UUID.fromString(args.get("analysisId").asText()),v.get("pin"),v.get("source"),args.get("basis"),null,true);
        var colonne=RowCsv.snapshot(bozza,csv);
        RowCsv.keys(bozza,colonne,true);
        var out=JSON.createObjectNode();
        out.set("basis",bozza);
        out.set("columns",colonne);
        Files.writeString(Path.of("/scambio/bozza-locale.json"),canonical(out));
      });
      return;
    }
    var c=parse(Files.readAllBytes(verifica));
    prova("Onboarding accetta la verifica di Semantic (chiave locale)",()->{
      RowModel.validate(c.get("model"),c.get("manifest"),true);
      vero(RowDraft.basis(c.get("model")).equals(v.at("/args/basis")),"la base è cambiata");
    });
    prova("Onboarding non chiede fra i termini la chiave locale",()->new RowCsvTerms(c.get("model"),v.get("pin"),true).request());
  }

  private static void verifica() throws Exception {
    if(!Files.exists(Path.of("/scambio/verifica.json"))) return;
    var c=parse(Files.readAllBytes(Path.of("/scambio/verifica.json")));
    var v=parse(Files.readAllBytes(Path.of("/scambio/proposta-aperta.json")));
    var modello=(ObjectNode)c.get("model");
    prova("Onboarding accetta la verifica di Semantic",()->{
      RowModel.validate(modello,c.get("manifest"));
      vero(RowDraft.basis(modello).equals(v.at("/args/basis")),"la base è cambiata");
      RowCsv.keys(modello,RowCsv.snapshot(modello,CSV.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    });
    var termini=prova("Onboarding ricava i termini per la scheda THS",()->new RowCsvTerms(modello,v.get("pin")).request());
    if(termini==null) return;
    var dataset=modello.at("/plan/roots/dataset");
    prova("la classe del dataset non è chiesta fra i termini pubblicati",()->{
      for(var t:termini.get("terms")) vero(!t.equals(dataset),"chiesta "+dataset+" (voce 40)");
    });
    var out=JSON.createObjectNode();
    out.set("richiesta",termini);
    out.putArray("classi").add(modello.at("/plan/roots/record")).add(dataset);
    Files.writeString(Path.of("/scambio/termini-richiesta.json"),canonical(out));
  }
}

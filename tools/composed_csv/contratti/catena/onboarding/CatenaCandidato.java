package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.*;
import java.util.*;

/**
 * Candidato, preflight, installazione e concessione scritti dal codice di Onboarding.
 * Il caso "mcp" mette la proposta vera nella copia di lavoro della fixture; gli altri cambiano solo le celle.
 */
public class CatenaCandidato {
  static final Map<String,String> CELLE=new LinkedHashMap<>();
  static {
    CELLE.put("semplice","Luce");
    CELLE.put("celle","Luce\nM03;\nM04;\"a;b \"\"c\"\"\"\n M05 ;  spazi \nM06;Città\n;\nM07;\" \"\nM08;\u00a0x\u00a0\nM09;\"due\nrighe\"");
    CELLE.put("fine-riga","Luce\r\nM10;A\r\n\r\nM11;B\r");
    CELLE.put("emoji","Luce \ud83d\ude00");
  }

  public static void main(String[] a) throws Exception {
    var produci=RowCsvExecutionTest.class.getDeclaredMethod("produce",String.class);
    produci.setAccessible(true);
    for(var caso:CELLE.entrySet()) prova("Onboarding prepara il candidato ["+caso.getKey()+"]",()->{
      var v=(ObjectNode)produci.invoke(null,caso.getValue());
      scrivi(caso.getKey(),v,"sigla;titolo\nM01;"+caso.getValue()+"\nM02;Ombra\n");
    });
    tipi();
    var fixture=Path.of("contracts/row-qualification/csv-practice.json");
    byte[] originale=Files.readAllBytes(fixture);
    // "nodo": la terza riga punta allo stesso oggetto collegato della prima, con gli stessi valori.
    for(var caso:Map.of("tipi",TUTTI,"nodo",TUTTI.replace(";P3;",";P1;alfa"),"italiano",ITALIANO).entrySet())
      prova("Onboarding prepara il candidato ["+caso.getKey()+"]",()->{
        Files.write(fixture,originale);
        Files.writeString(fixture,canonical(tutti(caso.getValue())));
        scrivi(caso.getKey(),(ObjectNode)produci.invoke(null,(Object)null),caso.getValue());
      });
    Files.write(fixture,originale);
    if(!Files.exists(Path.of("/scambio/termini.json"))) return;
    prova("Onboarding prepara il candidato dalla proposta di MCP [mcp]",()->{
      var v=parse(Files.readAllBytes(fixture));
      var proposta=parse(Files.readAllBytes(Path.of("/scambio/proposta-aperta.json")));
      var verifica=parse(Files.readAllBytes(Path.of("/scambio/verifica.json")));
      v.put("csv",CatenaProposta.CSV);
      v.set("pin",proposta.get("pin"));
      v.set("terms",parse(Files.readAllBytes(Path.of("/scambio/termini.json"))));
      ((ObjectNode)v.at("/rounds/1/callback")).setAll(verifica);
      ((ObjectNode)v.at("/rounds/1/proposal")).set("batchId",proposta.at("/args/batchId"));
      Files.writeString(fixture,canonical(v));
      scrivi("mcp",(ObjectNode)produci.invoke(null,(Object)null),CatenaProposta.CSV);
    });
  }

  /** Il nome che il compilatore dà al tipo di ogni lettore di celle ammesso dallo schema del modello di riga. */
  private static void tipi() throws Exception {
    var ammessi=new ArrayList<String>();
    for(var l:parse(Files.readAllBytes(Path.of("contracts/ouf.row-model.v2/ouf.row-model.v2.schema.json"))).at("/$defs/reader/enum")) ammessi.add(l.asText());
    var tipi=JSON.createObjectNode();
    for(String lettore:ammessi) if(!Set.of("GEOJSON_V1","WKT_V1").contains(lettore))
      prova("Onboarding compila il lettore "+lettore+", ammesso dallo schema",()->{ tipi.put(lettore,RowCsvCompiler.datatype(lettore)); });
    Files.writeString(Path.of("/scambio/tipi.json"),canonical(tipi));
  }

  private static final String TUTTI="sigla;testo;peso;costo;numero;giorno;istante;tono;lista;voce;lat;lon;unito;codice;nota\n"
      +"M01; Città ;12.50;1234,5;42;2026-01-15;2026-01-15T10:30:00+01:00;B;A;X;45.65;13.77;Via Roma;P1;alfa\n"
      +"M02;Ombra;0.5;-3,25;-7;2025-12-31;2025-12-31T23:59:59Z;R;B;X;45.60;13.80;Riva;P2;beta\n"
      +"M03;;;;;;;;;;;;;P3;\n";
  /** Forme italiane comuni, con BOM. Le due ore cadono una in ora legale e una in ora solare. */
  private static final String ITALIANO="\ufeffsigla;nascita;scadenza;apertura;attivo;posti;importo;estero\n"
      +"I01;15/01/2026;31-12-2025;2026-07-15 10:30:00;SI;1.234;1.234,50;1,234.50\n"
      +"I02;01/02/2026;01-02-2026;2026-01-15 10:30:00;no;12;-0,5;0.25\n"
      +"I03;;;;;;;\n";
  private static final Map<String,String> LETTORI=Map.ofEntries(Map.entry("testo","TEXT_NFC_TRIM_V1"),Map.entry("peso","DECIMAL_DOT_V1"),
      Map.entry("costo","DECIMAL_COMMA_V1"),Map.entry("numero","INTEGER_V1"),Map.entry("giorno","DATE_ISO_V1"),
      Map.entry("istante","DATETIME_ISO_OFFSET_V1"),Map.entry("lon","DECIMAL_DOT_V1"),Map.entry("tono","VALUE_MAP_V2"),
      Map.entry("nascita","DATE_DMY_V1"),Map.entry("scadenza","DATE_DMY_DASH_V1"),Map.entry("apertura","DATETIME_LOCAL_ROME_V1"),
      Map.entry("attivo","BOOLEAN_IT_V1"),Map.entry("posti","INTEGER_GROUP_DOT_V1"),Map.entry("importo","DECIMAL_GROUP_DOT_COMMA_V1"),
      Map.entry("estero","DECIMAL_GROUP_COMMA_DOT_V1"));

  /**
   * Un candidato con tutti i tipi che il compilatore sa scrivere, una lista, un concetto, una geometria e un nodo collegato.
   * Semantic non lo verifica: il giudizio PASS e le revisioni dei termini li mette la prova. M03 ha quasi tutte le celle vuote.
   */
  static ObjectNode tutti(String testo) throws Exception {
    var v=parse(Files.readAllBytes(Path.of("contracts/row-qualification/csv-practice.json")));
    byte[] csv=testo.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    var modello=(ObjectNode)v.at("/rounds/1/callback/model");
    var piano=(ObjectNode)modello.get("plan");
    var pin=(ObjectNode)v.get("pin");
    var fonte=RowCsv.source(modello.at("/source/sourceId").asText(),pin.get("unitProfileRef"),
        modello.at("/source/schemaVersion").asText(),";",csv);
    modello.set("source",fonte);
    pin.put("profileHash",hash(fonte)).set("fileHash",fonte.at("/observed/fileHash"));
    var colonne=List.of(testo.substring(0,testo.indexOf('\n')).replace("\ufeff","").split(";"));
    if(colonne.contains("lista")) modello.withArray("evidence").addObject().put("id","ambito").put("kind","ATTESTED").put("ref","synthetic:serie").put("detail","Ambito condiviso serie.");
    var mappa=(ObjectNode)v.at("/rounds/1/callback/manifest/valueMaps/0");
    if(colonne.contains("tono")) piano.putArray("valueMaps").add(mappa);
    if(colonne.contains("codice")) piano.putArray("nodes").addObject().put("id","punto").put("parent","record").put("portion","").put("reason","Relazione descritta nella scheda tecnica.")
        .putArray("path").addObject().put("propertyIri","urn:fixture:prisma:presso").put("classIri","urn:fixture:prisma:Punto")
        .put("optionalKey",false).put("direction","FORWARD").putArray("key").add("codice");
    if(colonne.contains("codice")) ((ObjectNode)piano.at("/nodes/0")).putArray("evidenceRefs").add("file");
    var foglie=piano.withArray("leaves");
    var base=(ObjectNode)foglie.get(1);
    while(foglie.size()>1) foglie.remove(1);
    for(String campo:colonne) if(!campo.equals("sigla")) {
      var f=base.deepCopy().put("field",campo).put("reader",LETTORI.getOrDefault(campo,"IDENTITY"));
      var bersaglio=((ObjectNode)f.get("target")).put("propertyIri","urn:fixture:prisma:"+campo);
      if(Set.of("codice","nota").contains(campo)) bersaglio.put("node","punto").put("role",campo.equals("codice")?"IDENTITY":"PROPERTY");
      switch(campo) {
        case "tono" -> {
          bersaglio.put("role","CONCEPT");
          f.set("valueMapRef",mappa.get("valueMapRef"));
          var codici=(ObjectNode)parse(Files.readAllBytes(Path.of("contracts/ouf.row-model.v2/esempi/attesa.json"))).at("/plan/leaves/1/codelist");
          codici.put("basis","DISTINCT").put("evidenceRef","file").putObject("rows").put("matched",2).put("unmatched",0).put("ambiguous",0);
          f.set("codelist",codici);
        }
        case "lista" -> {
          bersaglio.put("role","CONCEPT").put("propertyIri","http://purl.org/dc/terms/identifier");
          f.putObject("nativeList").put("kind","LIST").put("scope","serie");
          f.withArray("evidenceRefs").add("ambito");
        }
        case "voce" -> {
          bersaglio.put("role","CONCEPT");
          f.putObject("nativeList").put("kind","CONCEPT").put("listField","lista");
          f.putArray("dependsOn").add("lista");
        }
        case "lat" -> costruttore(f,"POINT_FROM_LAT_LON_V1","DECIMAL_DOT_V1","lat","lat","lon","lon");
        case "unito" -> {
          costruttore(f,"TEXT_JOIN_V1","IDENTITY","unito","part","testo","part");
          ((ObjectNode)f.at("/constructor/params")).put("separator"," / ");
        }
        default -> {}
      }
      foglie.add(f);
    }
    piano.remove("change");
    var campi=((ObjectNode)modello.at("/result/rules/0")).putArray("fields");
    foglie.forEach(f->campi.add(f.get("field").asText()));
    ((ObjectNode)modello.get("result")).set("binding",RowModel.binding(modello));
    var classi=Set.of("urn:fixture:prisma:Modulo","urn:fixture:prisma:Punto",piano.at("/roots/dataset").asText());
    var risposta=JSON.createObjectNode();
    for(String k:List.of("catalog","generation")) risposta.set(k,pin.get(k));
    var termini=risposta.putArray("terms");
    for(var t:new RowCsvTerms(modello,pin).request().get("terms")) termini.addObject().put("semanticId",t.asText()).put("semanticVersion","1.0.0")
        .put("revisionId",t.asText().equals("urn:fixture:toni:mappa")?mappa.get("revisionId").asText():UUID.nameUUIDFromBytes(t.asText().getBytes()).toString()).put("publicationSetId",pin.at("/catalog/publicationSetId").asText())
        .put("artifactType",classi.contains(t.asText())?"CLASS":t.asText().endsWith(":presso")?"RELATIONSHIP"
            :t.asText().equals("urn:fixture:toni:mappa")?"VALUE_MAP":t.asText().startsWith("urn:fixture:toni:")?"CONCEPT":"PROPERTY");
    v.set("terms",risposta);
    return v.put("csv",testo);
  }

  private static void costruttore(ObjectNode foglia,String id,String lettore,String... campi) {
    var c=foglia.putObject("constructor").put("constructorId",id);
    c.putObject("params");
    var ingressi=c.putArray("inputs");
    for(int i=0;i<campi.length;i+=2) ingressi.addObject().put("role",campi[i+1]).put("fieldName",campi[i]).put("reader",lettore);
    foglia.putArray("dependsOn").add(campi[2]);
  }

  private static void scrivi(String caso,ObjectNode v,String csv) throws Exception {
    Files.writeString(Path.of("/scambio/caso-"+caso+".json"),canonical(v.put("csv",csv)));
  }
}

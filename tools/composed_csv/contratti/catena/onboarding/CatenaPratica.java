package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.node.*;
import it.comune.trieste.ouf.authorization.*;
import it.comune.trieste.ouf.onboarding.authorization.AuthorizationPolicyRegistry;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.*;

/**
 * Stati della pratica scritti dalle letture vere di Onboarding (RowCsvPractice.row e read).
 * La prova fornisce le righe che starebbero nel database e dà per concessi i permessi.
 */
public class CatenaPratica {
  private static final List<String> FASI=List.of("APPROVED","PREFLIGHT","CHECKING","PUBLISHED","INSTALLING","INSTALLED",
      "EXECUTING","PROMOTING","VISIBLE");
  private static final String EMITTENTE="https://iam.banco.test", PERSONA="persona", MCP="client-mcp";
  private static Object testa;
  private static Map<String,Object> esecuzione;
  private static String note;

  private final JsonNodeSet dati;
  private final ArrayNode stati=JSON.createArrayNode();
  private RowCsvPractice pratica;
  private PrincipalContext persona;

  private record JsonNodeSet(ObjectNode proposta,ObjectNode verifica,ObjectNode caso,ObjectNode esito,ObjectNode testa) {}

  private CatenaPratica(JsonNodeSet dati) { this.dati=dati; }

  public static void main(String[] a) throws Exception {
    for(String f:List.of("verifica","caso-mcp","lotto-mcp","testa-mcp")) if(!Files.exists(Path.of("/scambio/"+f+".json"))) return;
    var p=new CatenaPratica(new JsonNodeSet(leggi("proposta-aperta"),leggi("verifica"),leggi("caso-mcp"),
        (ObjectNode)leggi("lotto-mcp").get("esito"),leggi("testa-mcp")));
    p.prepara();
    p.scrivi();
    Files.writeString(Path.of("/scambio/pratica.json"),canonical(p.stati));
  }

  private static ObjectNode leggi(String nome) throws Exception {
    return (ObjectNode)parse(Files.readAllBytes(Path.of("/scambio/"+nome+".json")));
  }

  private void prepara() {
    var pin=dati.proposta.get("pin");
    String tenant=pin.get("tenant").asText(), fonte=pin.get("sourceId").asText();
    persona=new PrincipalContext(PERSONA,tenant,PrincipalContext.ActorType.HUMAN,MCP,"prova",EMITTENTE,"ouf",Set.of("ouf.managed-source.onboarding.read"));
    var db=mock(JdbcClient.class);
    when(db.sql(anyString())).thenAnswer(c->domanda(c.getArgument(0)));
    var tx=mock(TransactionTemplate.class);
    when(tx.execute(any())).thenAnswer(c->c.<TransactionCallback<?>>getArgument(0).doInTransaction(mock(TransactionStatus.class)));
    var file=mock(ManagedFileService.class);
    when(file.boundSource(any(),anyString())).thenReturn(fonte);
    var permessi=mock(AuthorizationPolicyRegistry.class,RETURNS_DEEP_STUBS);
    when(permessi.authorizeActive(any(),any(),any(),any(),any()).allowed()).thenReturn(true);
    var semantica=mock(RowSemantic.class,RETURNS_DEEP_STUBS);
    when(semantica.catalog(any()).matches(any())).thenReturn(true);
    pratica=new RowCsvPractice(db,tx,file,mock(OnboardingService.class),semantica,mock(RowModelArchive.class),permessi,
        mock(SourceApiRecovery.class),null);
    var canale=mock(RowControlGateway.class);
    when(canale.csvProfile(any(),any())).thenReturn(new RowControlGateway.PreflightRoute(null,"canale"));
    var esegue=new RowCsvExecution(db,tx,Optional.of(canale),null,null,null,permessi,semantica,null);
    for(var campo:Map.of("execution",esegue,"mcp",MCP,"maxBytes",10485760,"maxRows",10000,"maxCells",2000000,
        "pageRows",512,"pageBytes",2097152,"schema","prova","policy","prova").entrySet())
      ReflectionTestUtils.setField(pratica,campo.getKey(),campo.getValue());
    for(var campo:Map.of("environment","prova","since","2026-01-01T00:00:00Z","ingestion",RowV2.CONTRACTS,"udp",RowV2.CONTRACTS,
        "origin","https://ths.banco.test").entrySet())
      ReflectionTestUtils.setField(pratica,campo.getKey(),campo.getValue());
  }

  @SuppressWarnings({"unchecked","rawtypes"})
  private static JdbcClient.StatementSpec domanda(String sql) {
    var s=mock(JdbcClient.StatementSpec.class);
    when(s.param(anyString(),any())).thenReturn(s);
    var righe=mock(JdbcClient.ResultQuerySpec.class);
    when(righe.listOfRows()).thenAnswer(c->List.of(esecuzione));
    when(s.query()).thenReturn(righe);
    var una=mock(JdbcClient.MappedQuerySpec.class);
    // La query di chiusura restituisce una riga senza causa di chiusura.
    if(sql.equals(RowCsvExecution.CLOSURE.formatted(":p")))
      when(una.optional()).thenReturn(Optional.of(Optional.empty()));
    else when(una.optional()).thenAnswer(c->Optional.of(testa));
    when(s.query(any(RowMapper.class))).thenReturn(una);
    var testo=mock(JdbcClient.MappedQuerySpec.class);
    when(testo.optional()).thenAnswer(c->Optional.ofNullable(note));
    when(testo.single()).thenAnswer(c->note);
    when(s.query(String.class)).thenReturn(testo);
    return s;
  }

  private void testa(int versione,String fase,String scheda,Instant scadenza,String correzione) throws Exception {
    var pin=(ObjectNode)dati.proposta.get("pin");
    var args=dati.proposta.get("args");
    boolean ricevuta=!fase.equals("VERIFYING");
    var tipo=Class.forName(RowCsvPractice.class.getName()+"$Head");
    var nuovo=tipo.getDeclaredConstructors()[0];
    nuovo.setAccessible(true);
    var valori=new ArrayList<Object>(Arrays.asList(UUID.fromString(pin.get("practiceRef").asText()),pin.get("tenant").asText(),EMITTENTE,PERSONA,
        UUID.fromString(pin.get("assetId").asText()),"object://managed-files/"+id(1),dati.proposta.get("source"),pin,versione,
        RowCsvPractice.Phase.valueOf(fase),1,args.get("batchId").asText(),UUID.fromString(args.get("analysisId").asText()),
        args.get("basis"),null,ricevuta?id(2):null,ricevuta?dati.verifica.get("model"):null,scheda==null?null:id(3),null,
        scheda,scadenza,scadenza!=null && scadenza.isBefore(Instant.now()),correzione));
    // Le versioni con l'accesso per colonna aggiungono in coda l'idoneità e gli avvisi: qui la pratica è di quelle senza.
    if(nuovo.getParameterCount()>=valori.size()+2) valori.addAll(Arrays.asList(false,null));
    testa=testaCsv(nuovo,valori.toArray());
  }

  private static UUID id(int n) { return UUID.nameUUIDFromBytes(("banco"+n).getBytes()); }

  private void riga(String fase) {
    esecuzione=new HashMap<>(Map.of("phase",fase,"started_at",java.sql.Timestamp.from(Instant.now()),"veto",false));
    var facts=(ObjectNode)dati.caso.get("preflight");
    int n=FASI.indexOf(fase);
    if(n>=1) esecuzione.put("facts",canonical(facts));
    if(n>=3) esecuzione.put("bundle_ref",facts.at("/scope/bundleRef").asText());
    if(n>=6) esecuzione.put("pair",canonical(dati.caso.get("pair")));
    if(n>=7) { esecuzione.put("artifact",canonical(dati.esito)); esecuzione.put("receipt_id",id(4)); }
    if(n>=8) esecuzione.put("visible_head",canonical(dati.testa));
  }

  private void aggiungi(String nome,String vista,String da) {
    prova("Onboarding scrive lo stato "+nome,()->{
      var pin=dati.proposta.get("pin");
      var args=dati.proposta.get("args");
      Object corpo;
      if(vista.equals("ROW_MODEL")) {
        var domanda=JSON.createObjectNode().put("view",vista).put("contract",RowV2.CONTRACTS.getFirst());
        domanda.set("batchId",args.get("batchId"));
        domanda.set("unitProfileRef",pin.get("unitProfileRef"));
        corpo=pratica.row(persona,new RowModelArchive.Scope(UUID.fromString(pin.get("practiceRef").asText()),
            UUID.fromString(args.get("analysisId").asText())),domanda);
      } else corpo=pratica.read(persona,pin.get("sourceId").asText(),UUID.fromString(pin.get("practiceRef").asText()));
      var stato=stati.addObject().put("nome",nome).put("vista",vista);
      if(da!=null) stato.put("da",da);
      stato.set("corpo",JSON.valueToTree(corpo));
    });
  }

  private void scrivi() throws Exception {
    var dopo=Instant.now().plusSeconds(600);
    testa(2,"VERIFYING",null,null,null);
    aggiungi("VERIFYING","ROW_MODEL",null);
    testa(3,"PASS",null,null,null);
    aggiungi("PASS (verifica)","ROW_MODEL",null);
    aggiungi("PASS","PRATICA",null);
    testa(4,"IN_REVIEW","CREATED",dopo,null);
    aggiungi("IN_REVIEW","PRATICA",null);
    testa(4,"IN_REVIEW","CREATED",Instant.now().minusSeconds(5),null);
    aggiungi("IN_REVIEW scaduta","PRATICA","IN_REVIEW");
    testa(5,"IN_REVIEW","CREATED",dopo,null);
    aggiungi("IN_REVIEW rinnovata","PRATICA","IN_REVIEW scaduta");
    testa(5,"REJECTED","REJECTED",dopo,null);
    aggiungi("REJECTED","PRATICA","IN_REVIEW");
    testa(5,"STALE","CREATED",dopo,null);
    aggiungi("STALE","PRATICA","IN_REVIEW");
    var campo=dati.verifica.at("/model/plan/leaves/1/field").asText();
    for(var nota:Map.of("FIELD",campo,"IDENTITY",dati.verifica.at("/model/plan/groups/0/id").asText(),"SEMANTIC","grain").entrySet()) {
      var elenco=JSON.createObjectNode();
      elenco.putArray("notes").addObject().put("section",nota.getKey()).put("target",nota.getValue()).put("comment","Da rivedere");
      note=canonical(elenco);
      testa(5,"CHANGES_REQUESTED","CHANGES_REQUESTED",dopo,null);
      aggiungi("CHANGES_REQUESTED "+nota.getKey(),"PRATICA","IN_REVIEW");
    }
    testa(5,"APPROVED","CONFIRMED",dopo,null);
    for(String fase:FASI) {
      riga(fase);
      aggiungi(fase,"PRATICA",null);
    }
    riga("EXECUTING");
    esecuzione.put("phase","BLOCKED");
    aggiungi("BLOCKED in esecuzione","PRATICA","EXECUTING");
  }
}

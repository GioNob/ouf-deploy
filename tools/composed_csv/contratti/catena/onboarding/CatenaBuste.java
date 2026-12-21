package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import it.comune.trieste.ouf.authorization.PrincipalContext;
import it.comune.trieste.ouf.onboarding.api.RowModelApi;
import it.comune.trieste.ouf.onboarding.application.RowModelArchive.Scope;
import it.comune.trieste.ouf.onboarding.authorization.AuthorizationPolicyRegistry;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.*;

/**
 * Le buste della verifica scritte e lette dalla pratica vera di Onboarding: richiesta, pagine di valori, attestazione, ricevuta.
 * Ogni lancio risponde alla sola domanda ancora aperta di Semantic. La riga della pratica sta in memoria al posto del database,
 * e la prova concede i permessi: la persistenza e l'autorizzazione si provano dal vivo.
 */
public class CatenaBuste {
  private static final String EMITTENTE="https://iam.banco.test", PERSONA="persona", VERIFICA="client-semantic";
  private static final int VERSIONE=2;
  private static final Map<String,Object> ricevuta=new HashMap<>();
  private static ObjectNode base, pin;
  private static String impronta;

  public static void main(String[] a) throws Exception {
    String caso=a[0], nome="locale".equals(caso)?" (chiave locale)":"";
    var bozza=Path.of("/scambio/bozza-"+caso+".json");
    var fermo=Path.of("/scambio/pin-"+("locale".equals(caso)?"acceso":"spento")+".json");
    if(!Files.exists(bozza) || !Files.exists(fermo)) return;
    base=(ObjectNode)parse(Files.readAllBytes(bozza)).get("basis");
    pin=(ObjectNode)parse(Files.readAllBytes(fermo)).get("semantic");
    impronta=hash(parse(Files.readAllBytes(bozza)).get("columns"));
    var semantica=mock(RowSemantic.class);
    when(semantica.catalog(any())).thenReturn(new RowSemantic.Release(pin.get("catalog"),pin.get("generation")));
    var pratica=pratica(semantica,caso.equals("locale"));
    var richiesta=file(caso,"richiesta");
    var lavoro=new SourceApiRecovery.Assessment(pin.get("tenant").asText(),id(pin,"practiceRef"),1,
        new SourceApiRecovery.Lease(UUID.randomUUID(),1,UUID.randomUUID(),System.nanoTime()+60_000_000_000L,null));
    if(!Files.exists(richiesta)) {
      prova("Onboarding scrive la richiesta di verifica"+nome,()->{
        when(semantica.assessCsv(any(),any(),any())).thenAnswer(c->{
          Files.writeString(richiesta,canonical(c.getArgument(1)));
          throw new IllegalStateException("consegnata");
        });
        try { assess(pratica,lavoro); } catch(IllegalStateException attesa) { }
        vero(Files.exists(richiesta),"nessuna richiesta a Semantic");
      });
      return;
    }
    var esito=file(caso,"esito");
    var registrata=file(caso,"registrata");
    if(Files.exists(esito) && Files.exists(registrata)) {
      prova("Onboarding accetta la risposta finale di Semantic"+nome,()->{
        when(semantica.assessCsv(any(),any(),any())).thenAnswer(c->{
          var r=parse(Files.readAllBytes(registrata));
          ricevuta.put("id",UUID.fromString(r.get("id").asText()));
          ricevuta.put("model",canonical(r.get("model")));
          return parse(Files.readAllBytes(esito));
        });
        vero("PASS".equals(assess(pratica,lavoro).get("state")),"stato diverso da PASS");
      });
      return;
    }
    for(int n=0;Files.exists(file(caso,n+"-domanda"));n++) {
      if(Files.exists(file(caso,n+"-risposta"))) continue;
      byte[] domanda=Files.readAllBytes(file(caso,n+"-domanda"));
      var risposta=file(caso,n+"-risposta");
      var args=api("request",domanda);
      if(args.has("model")) prova("Onboarding registra l'attestazione di Semantic"+nome,()->{
        campi(args,"practiceRef","analysisId","model","manifest","expectedVersion","generation");
        var evento=pratica.attest(()->servizio(RowModelService.ATTEST),new Scope(id(args,"practiceRef"),id(args,"analysisId")),
            args.get("expectedVersion").intValue(),args);
        Files.write(risposta,JSON.writeValueAsBytes(ReflectionTestUtils.invokeMethod(RowModelApi.class,"receipt",evento)));
        var r=JSON.createObjectNode().put("id",ricevuta.get("id").toString());
        r.set("model",parse(ricevuta.get("model").toString().getBytes(UTF_8)));
        Files.writeString(registrata,canonical(r));
      });
      else prova("Onboarding serve la pagina "+(n+1)+" dei valori"+nome,()->{
        campi(args,"practiceRef","analysisId","expectedVersion","profileHash","offset","limit");
        var pagina=pratica.evidence(()->servizio(RowCsvPractice.EVIDENCE),new Scope(id(args,"practiceRef"),id(args,"analysisId")),
            args.get("expectedVersion").intValue(),args.get("profileHash").textValue(),args.get("offset").intValue(),args.get("limit").intValue());
        Files.write(risposta,RowModelService.evidenceBytes(pagina));
      });
    }
  }

  private static Path file(String caso,String cosa) { return Path.of("/scambio/busta-"+caso+"-"+cosa+".json"); }
  private static UUID id(JsonNode n,String campo) { return UUID.fromString(n.get(campo).asText()); }

  private static JsonNode api(String metodo,byte[] corpo) { return ReflectionTestUtils.invokeMethod(RowModelService.class,metodo,corpo); }

  private static void campi(JsonNode args,String... nomi) {
    ReflectionTestUtils.invokeMethod(RowModelApi.class,"fields",args,nomi);
  }

  private static Map<String,Object> assess(RowCsvPractice pratica,SourceApiRecovery.Assessment lavoro) {
    return ReflectionTestUtils.invokeMethod(pratica,"assess",null,lavoro);
  }

  private static PrincipalContext servizio(String scope) {
    return new PrincipalContext(VERIFICA,pin.get("tenant").asText(),PrincipalContext.ActorType.SERVICE,VERIFICA,"prova",EMITTENTE,"ouf",Set.of(scope));
  }

  private static Object testa() throws Exception {
    var nuovo=Class.forName(RowCsvPractice.class.getName()+"$Head").getDeclaredConstructors()[0];
    nuovo.setAccessible(true);
    boolean fatta=ricevuta.containsKey("id");
    return testaCsv(nuovo,id(pin,"practiceRef"),pin.get("tenant").asText(),EMITTENTE,PERSONA,id(pin,"assetId"),
        "object://managed-files/prova",base.get("source"),pin,fatta?VERSIONE+1:VERSIONE,
        fatta?RowCsvPractice.Phase.PASS:RowCsvPractice.Phase.VERIFYING,1,"a".repeat(64),id(base,"analysisId"),base,impronta,
        ricevuta.get("id"),fatta?parse(ricevuta.get("model").toString().getBytes(UTF_8)):null,null,null,null,null,false,null,true,null);
  }

  @SuppressWarnings("unchecked")
  private static RowCsvPractice pratica(RowSemantic semantica,boolean locale) {
    var db=mock(JdbcClient.class);
    when(db.sql(anyString())).thenAnswer(c->domanda(c.getArgument(0)));
    var tx=mock(TransactionTemplate.class);
    when(tx.execute(any())).thenAnswer(c->c.<TransactionCallback<?>>getArgument(0).doInTransaction(mock(TransactionStatus.class)));
    var magazzino=mock(ManagedFileStagingStore.class);
    when(magazzino.get(any())).thenReturn(CatenaProposta.CSV.getBytes(UTF_8));
    var deposito=(ObjectProvider<ManagedFileStagingStore>)mock(ObjectProvider.class);
    when(deposito.getObject()).thenReturn(magazzino);
    var file=mock(ManagedFileService.class);
    when(file.boundSource(any(),anyString())).thenReturn(base.at("/source/sourceId").asText());
    var pratica=new RowCsvPractice(db,tx,file,mock(OnboardingService.class),semantica,mock(RowModelArchive.class),
        mock(AuthorizationPolicyRegistry.class),mock(SourceApiRecovery.class),deposito);
    var campi=new HashMap<String,Object>(Map.of("verifier",VERIFICA,"maxBytes",10485760,"maxRows",10000,"maxCells",2000000,
        "pageRows",512,"pageBytes",2097152,"schema","prova","policy","prova","environment","prova"));
    campi.putAll(Map.of("since","2026-01-01T00:00:00Z","ingestion",RowV2.CONTRACTS,"udp",RowV2.CONTRACTS,
        "localKey",locale,"columnAccess",locale));
    campi.forEach((nome,valore)->ReflectionTestUtils.setField(pratica,nome,valore));
    return pratica;
  }

  @SuppressWarnings({"unchecked","rawtypes"})
  private static JdbcClient.StatementSpec domanda(String sql) {
    var s=mock(JdbcClient.StatementSpec.class);
    var valori=new HashMap<String,Object>();
    when(s.param(anyString(),any())).thenAnswer(c->{ valori.put(c.getArgument(0),c.getArgument(1)); return s; });
    when(s.param(anyString(),any(),anyInt())).thenAnswer(c->{ valori.put(c.getArgument(0),c.getArgument(1)); return s; });
    when(s.update()).thenAnswer(c->{
      if(sql.contains("insert into ouf_onboarding.csv_receipt")) ricevuta.putAll(valori);
      return 1;
    });
    when(s.query(any(RowMapper.class))).thenAnswer(c->{
      var esito=mock(JdbcClient.MappedQuerySpec.class);
      Object trovata=testa();
      if(sql.contains("c.callback_hash=:h") || sql.contains("select p.practice_id,p.source_id,p.issuer,p.subject_id")) {
        var riga=mock(java.sql.ResultSet.class);
        if(sql.contains("c.callback_hash=:h")) {
          if(!valori.get("h").equals(ricevuta.get("h"))) trovata=null;
          when(riga.getObject(1,UUID.class)).thenReturn((UUID)ricevuta.get("id"));
          when(riga.getTimestamp(2)).thenReturn(java.sql.Timestamp.from(Instant.now()));
          when(riga.getString(3)).thenReturn("PASS");
        } else {
          when(riga.getObject(1,UUID.class)).thenReturn(id(pin,"practiceRef"));
          when(riga.getString(2)).thenReturn(base.at("/source/sourceId").asText());
          when(riga.getString(3)).thenReturn(EMITTENTE);
          when(riga.getString(4)).thenReturn(PERSONA);
        }
        if(trovata!=null) trovata=c.<RowMapper<?>>getArgument(0).mapRow(riga,0);
      }
      when(esito.optional()).thenReturn(Optional.ofNullable(trovata));
      return esito;
    });
    var vera=mock(JdbcClient.MappedQuerySpec.class);
    when(vera.single()).thenReturn(true);
    when(s.query(Boolean.class)).thenReturn(vera);
    var epoca=mock(JdbcClient.MappedQuerySpec.class);
    when(epoca.single()).thenReturn(1L);
    when(s.query(Long.class)).thenReturn(epoca);
    return s;
  }
}

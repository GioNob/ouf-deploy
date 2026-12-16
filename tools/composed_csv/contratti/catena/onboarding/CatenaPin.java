package it.comune.trieste.ouf.onboarding.application;

import static banco.Passo.*;
import static it.comune.trieste.ouf.onboarding.application.RowJson.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.node.ObjectNode;
import it.comune.trieste.ouf.authorization.*;
import it.comune.trieste.ouf.onboarding.authorization.AuthorizationPolicyRegistry;
import java.nio.file.*;
import java.util.*;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.*;

/**
 * Apertura, pin e documento della fonte scritti da Onboarding per MCP e Semantic, con l'accesso per colonna spento e acceso.
 * Il pin nasce da finishOpening sul catalogo dichiarato da Semantic. La prova fornisce la riga del database e concede i permessi.
 */
public class CatenaPin {
  private static final String EMITTENTE="https://iam.banco.test", PERSONA="persona", MCP="client-mcp", VERIFICA="client-semantic";
  private static Object testa;
  private static String scritto;

  public static void main(String[] a) throws Exception {
    var proposta=parse(Files.readAllBytes(Path.of("/scambio/proposta-aperta.json")));
    var atteso=proposta.get("pin");
    var fonte=prova("Onboarding descrive il CSV come la fonte usata da MCP",()->{
      var f=proposta.get("source");
      var scritta=RowCsv.source(f.get("sourceId").asText(),f.get("unitProfileRef"),f.get("schemaVersion").asText(),";",
          CatenaProposta.CSV.getBytes(UTF_8));
      uguali(JSON.convertValue(f,Object.class),JSON.convertValue(scritta,Object.class));
      return (ObjectNode)scritta;
    });
    if(fonte==null || !Files.exists(Path.of("/scambio/catalogo.json"))) return;
    var catalogo=parse(Files.readAllBytes(Path.of("/scambio/catalogo.json")));
    var rilascio=prova("Onboarding legge il catalogo dichiarato da Semantic",()->{
      vero(catalogo.size()==2 && catalogo.path("generation").isTextual(),"ROW_RELEASE");
      return new RowSemantic.Release(catalogo.get("catalog"),catalogo.get("generation"));
    });
    if(rilascio==null) return;

    String tenant=atteso.get("tenant").asText();
    String crea=(String)ReflectionTestUtils.getField(RowCsvPractice.class,"CREATE");
    String leggi=(String)ReflectionTestUtils.getField(RowCsvPractice.class,"PIN");
    var persona=new PrincipalContext(PERSONA,tenant,PrincipalContext.ActorType.HUMAN,MCP,"prova",EMITTENTE,"ouf",
        Set.of(crea,"ouf.managed-source.preview"));
    var pratica=pratica(atteso.get("sourceId").asText(),rilascio);
    var unita=SourceUnitProfiles.Reference.parse(fonte.get("unitProfileRef"));
    for(boolean acceso:List.of(false,true)) {
      String stato=acceso?"acceso":"spento";
      prova("Onboarding apre la pratica e ne scrive il pin (accesso per colonna "+stato+")",()->{
        var out=JSON.createObjectNode();
        scritto=null;
        testa=testa(atteso,fonte,null,acceso);
        out.set("apertura",JSON.valueToTree(ReflectionTestUtils.invokeMethod(pratica,"finishOpening",persona,testa)));
        vero(scritto!=null,"nessun pin scritto");
        testa=testa(atteso,fonte,parse(scritto.getBytes(UTF_8)),acceso);
        out.set("mcp",pratica.pin(servizio(MCP,tenant,leggi),()->persona,unita.profileId(),unita.profileVersion()));
        out.set("semantic",pratica.pin(servizio(VERIFICA,tenant,leggi),()->null,unita.profileId(),unita.profileVersion()));
        out.set("source",pratica.source(servizio(MCP,tenant,leggi),()->persona,unita.profileId(),unita.profileVersion()));
        Files.writeString(Path.of("/scambio/pin-"+stato+".json"),canonical(out));
      });
    }
  }

  private static PrincipalContext servizio(String client,String tenant,String scope) {
    return new PrincipalContext(client,tenant,PrincipalContext.ActorType.SERVICE,client,"prova",EMITTENTE,"ouf",Set.of(scope));
  }

  private static Object testa(com.fasterxml.jackson.databind.JsonNode pin,ObjectNode fonte,ObjectNode congelato,boolean acceso) throws Exception {
    var nuovo=Class.forName(RowCsvPractice.class.getName()+"$Head").getDeclaredConstructors()[0];
    nuovo.setAccessible(true);
    return nuovo.newInstance(UUID.fromString(pin.get("practiceRef").asText()),pin.get("tenant").asText(),EMITTENTE,PERSONA,
        UUID.fromString(pin.get("assetId").asText()),"object://managed-files/prova",fonte,congelato,1,RowCsvPractice.Phase.DRAFT,0,
        null,null,null,null,null,null,null,null,null,null,false,null,acceso,null);
  }

  private static RowCsvPractice pratica(String fonte,RowSemantic.Release rilascio) {
    var db=mock(JdbcClient.class);
    when(db.sql(anyString())).thenAnswer(c->domanda(c.getArgument(0)));
    var tx=mock(TransactionTemplate.class);
    when(tx.execute(any())).thenAnswer(c->c.<TransactionCallback<?>>getArgument(0).doInTransaction(mock(TransactionStatus.class)));
    var file=mock(ManagedFileService.class);
    when(file.boundSource(any(),anyString())).thenReturn(fonte);
    var permessi=mock(AuthorizationPolicyRegistry.class,RETURNS_DEEP_STUBS);
    when(permessi.authorizeActive(any(),any(),any(),any(),any()).allowed()).thenReturn(true);
    var semantica=mock(RowSemantic.class);
    when(semantica.catalog(any())).thenReturn(rilascio);
    var pratica=new RowCsvPractice(db,tx,file,mock(OnboardingService.class),semantica,mock(RowModelArchive.class),permessi,
        mock(SourceApiRecovery.class),null);
    var campi=new HashMap<String,Object>(Map.of("mcp",MCP,"verifier",VERIFICA,"maxBytes",10485760,"maxRows",10000,"maxCells",2000000,
        "pageRows",512,"pageBytes",2097152,"schema","prova","policy","prova","environment","prova"));
    campi.putAll(Map.of("since","2026-01-01T00:00:00Z","ingestion",RowV2.CONTRACTS,"udp",RowV2.CONTRACTS,
        "origin","https://ths.banco.test"));
    campi.forEach((nome,valore)->ReflectionTestUtils.setField(pratica,nome,valore));
    return pratica;
  }

  @SuppressWarnings("unchecked")
  private static <T> T campo(String nome) { return (T)ReflectionTestUtils.getField(testa,nome); }

  @SuppressWarnings({"unchecked","rawtypes"})
  private static JdbcClient.StatementSpec domanda(String sql) {
    var s=mock(JdbcClient.StatementSpec.class);
    when(s.param(anyString(),any())).thenAnswer(c->{
      if(sql.contains("insert into ouf_onboarding.csv_pin") && "k".equals(c.getArgument(0))) scritto=c.getArgument(1);
      return s;
    });
    var una=mock(JdbcClient.MappedQuerySpec.class);
    when(una.optional()).thenAnswer(c->Optional.of(testa));
    when(s.query(any(RowMapper.class))).thenAnswer(c->{
      if(!sql.contains("select p.practice_id,p.source_id,p.issuer,p.subject_id")) return una;
      // La selezione della pratica per profilo: la stessa riga, letta dal codice del modulo.
      var riga=mock(java.sql.ResultSet.class);
      when(riga.getObject(1,UUID.class)).thenReturn(campo("id"));
      when(riga.getString(2)).thenReturn(CatenaPin.<ObjectNode>campo("source").get("sourceId").asText());
      when(riga.getString(3)).thenReturn(EMITTENTE);
      when(riga.getString(4)).thenReturn(PERSONA);
      Object trovata=c.<RowMapper<?>>getArgument(0).mapRow(riga,0);
      var selezione=mock(JdbcClient.MappedQuerySpec.class);
      when(selezione.optional()).thenReturn(Optional.of(trovata));
      return selezione;
    });
    var numero=mock(JdbcClient.MappedQuerySpec.class);
    when(numero.single()).thenReturn(1L);
    when(s.query(Long.class)).thenReturn(numero);
    when(s.query(UUID.class)).thenReturn(mock(JdbcClient.MappedQuerySpec.class));
    return s;
  }
}

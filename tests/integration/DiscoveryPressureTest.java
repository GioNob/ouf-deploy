package it.comune.trieste.ouf.semantic.adapters.discovery;

import static it.comune.trieste.ouf.semantic.adapters.discovery.LiveCatalogFetchFixture.VALID;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import it.comune.trieste.ouf.semantic.DiscoveryInstallation;
import it.comune.trieste.ouf.semantic.application.DiscoveryJobService;
import it.comune.trieste.ouf.semantic.application.DiscoveryService;
import it.comune.trieste.ouf.semantic.application.MeaningAuthority;
import it.comune.trieste.ouf.semantic.application.ProviderCapacityProfile;
import it.comune.trieste.ouf.semantic.domain.SafeRdfParser;
import it.comune.trieste.ouf.semantic.ports.SemanticDiscoveryProvider;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.info.BuildProperties;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;

/** Only in the isolated Semantic checkout, using its verified, disposable database. */
@SpringBootTest(properties={"ouf.semantic.discovery-worker.enabled=false","ouf.semantic.providers.catalogs="})
class DiscoveryPressureTest extends DiscoveryInstallation {
  @Autowired TransactionTemplate publicationTx;
  @Autowired JdbcClient db;
  @Autowired ObjectMapper json;
  @Autowired SafeRdfParser parser;
  @Autowired BuildProperties release;
  @Autowired ProviderCapacityProfile capacity;

  private SemanticDiscoveryProvider.Context context() {
    var origin=new SemanticDiscoveryProvider.MeaningOrigin("MCP_ONBOARDING_METADATA_V2",UUID.randomUUID(),3,
        "CSV_D235_RESIDUAL_V1","sha256:"+"c".repeat(64),"tenant-a");
    return new SemanticDiscoveryProvider.Context(null,List.of(),null,List.of("latitudine"),List.of(),true,origin);
  }

  @Test void stalledProviderLeavesControlAvailableFor512PendingColumns() throws Exception {
    var actor="control-"+UUID.randomUUID();
    var catalog=new LiveCatalogFetchFixture(1,VALID);
    var started=new CountDownLatch(1);
    var releaseCall=new CountDownLatch(1);
    catalog.beforeFirstSearch(()->{
      started.countDown();
      try {
        if(!releaseCall.await(30,TimeUnit.SECONDS)) throw new AssertionError("control timed out");
      } catch(InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new AssertionError(e);
      }
      throw new BoundedGatewayClient.ProviderFailure(ProviderFailurePolicy.http(503,"900",Clock.systemUTC()));
    });
    List<SemanticDiscoveryProvider> providers=List.of(catalog.provider);
    var worker=new DiscoveryService(db,providers,parser,json,publicationTx,release,capacity);
    worker.meaningAuthority((scope,c)->MeaningAuthority.State.CURRENT);
    var jobs=new DiscoveryJobService(db,worker,providers,json);
    var columns=new java.util.ArrayList<UUID>();
    for(int i=0;i<512;i++) columns.add(worker.request("PROPERTY","latitudine",List.of("it"),actor,context()));
    assertThat(columns).doesNotHaveDuplicates();
    try(var pool=Executors.newVirtualThreadPerTaskExecutor()) {
      var pending=pool.submit(()->worker.executeOne());
      try {
        assertThat(started.await(15,TimeUnit.SECONDS)).isTrue();
        // Another worker contends for the same provider while control reads a different column.
        var contender=pool.submit(()->worker.executeOne());
        var control=pool.submit(()->jobs.status(columns.getLast(),actor));
        assertThat(control.get(5,TimeUnit.SECONDS)).containsKey("state");
        contender.get(10,TimeUnit.SECONDS);
        catalog.verifySearches(1);
      } finally {
        releaseCall.countDown();
      }
      assertThat(pending.get(15,TimeUnit.SECONDS)).isOne();
    }
    catalog.verifySearches(1);
    assertThat(db.sql("""
        select count(*)=512 and bool_or(recovery_state='RETRY_WAIT') from ouf_sem.discovery_request
        where created_by_subject=? and state='PENDING'
        """).param(actor).query(Boolean.class).single()).isTrue();
  }

  @Test void catalogReturnsAfterTwentySixHoursWithTheSameHistory() {
    var actor="pause-"+UUID.randomUUID();
    var catalog=new LiveCatalogFetchFixture(1,VALID);
    catalog.failFirstSearch(ProviderFailurePolicy.http(503,"93600",Clock.systemUTC()));
    catalog.describe(VALID,"<"+VALID+"> a <urn:property> .");
    List<SemanticDiscoveryProvider> providers=List.of(catalog.provider);
    var worker=new DiscoveryService(db,providers,parser,json,publicationTx,release,capacity);
    var jobs=new DiscoveryJobService(db,worker,providers,json);
    var context=context();
    worker.meaningAuthority((scope,c)->MeaningAuthority.State.CURRENT);
    var id=worker.request("PROPERTY","latitudine",List.of("it"),actor,context);
    assertThat(worker.executeOne()).isOne();
    assertThat(jobs.status(id,actor)).containsEntry("state","PENDING").containsEntry("recoveryState","RETRY_WAIT");
    var incident=db.sql("""
        select i.incident_id from ouf_sem.discovery_incident i join ouf_sem.discovery_dependency d using(incident_id)
         where i.scope_subject=? and i.state='OPEN' and greatest(d.next_attempt_at,d.retry_not_before)>now()+interval '25 hours'
        """).param(actor).query(UUID.class).single();
    assertThat(worker.executeOne()).isZero();
    catalog.verifySearches(1);
    // Advance only the clocks of the isolated fixture, preserving the journal and the identity.
    db.sql("""
        update ouf_sem.discovery_request set next_attempt_at=now(),attempt_count=128,
          budget_started_at=now()-interval '26 hours',budget_deadline=now()-interval '2 hours' where request_id=?
        """).param(id).update();
    db.sql("update ouf_sem.discovery_dependency set next_attempt_at=now(),retry_not_before=now() where scope_subject=?")
        .param(actor).update();
    // A wait beyond the daily window suspends the catalog. Its next probe counts from the last failure.
    db.sql("""
        update ouf_sem.discovery_incident set first_seen_at=first_seen_at-interval '26 hours',
          last_seen_at=last_seen_at-interval '26 hours' where incident_id=?
        """).param(incident).update();
    var resumed=new DiscoveryService(db,providers,parser,json,publicationTx,release,capacity);
    resumed.meaningAuthority((scope,c)->{
      assertThat(c.origin()).isEqualTo(context.origin());
      return MeaningAuthority.State.CURRENT;
    });
    assertThat(resumed.executeOne()).isOne();
    assertThat(jobs.status(id,actor)).containsEntry("state","SUCCEEDED");
    catalog.verifySearches(3); // The outage, one health probe, then the real search.
    catalog.verifyFetches(VALID,1);
    assertThat(db.sql("""
        select count(*)=1 and bool_and(incident_id=? and state='RESOLVED' and resolved_at is not null)
          from ouf_sem.discovery_incident where scope_subject=?
        """).param(incident).param(actor).query(Boolean.class).single()).isTrue();
    assertThat(db.sql("""
        select count(*)>=2 and bool_or(incident_id=? and outcome='TRANSIENT')
          from ouf_sem.discovery_attempt where request_id=?
        """).param(incident).param(id).query(Boolean.class).single()).isTrue();
  }

  @Test void oneIncidentForFiveThousandOperationsAndControlStillReads() {
    var actor="pressure-"+UUID.randomUUID();
    var catalog=new LiveCatalogFetchFixture(1,VALID);
    List<SemanticDiscoveryProvider> providers=List.of(catalog.provider);
    var worker=new DiscoveryService(db,providers,parser,json,publicationTx,release,capacity);
    var jobs=new DiscoveryJobService(db,worker,providers,json);
    worker.meaningAuthority((scope,c)->{throw new MeaningAuthority.Temporary(Duration.ofHours(26));});
    for(int i=1;i<=5000;i++){
      var id=worker.request("PROPERTY","latitudine",List.of("it"),actor,context());
      assertThat(worker.executeOne()).isOne();
      if(i==512 || i==5000)
        assertThat(jobs.status(id,actor)).containsEntry("state","PENDING").containsEntry("recoveryState","RETRY_WAIT");
    }
    catalog.verifySearches(0);
    assertThat(db.sql("""
        select count(*)=1 and sum(attempts)=5000 from ouf_sem.discovery_incident
         where scope_subject=? and provider_id='OWNER:MEANING' and state='OPEN'
        """).param(actor).query(Boolean.class).single()).isTrue();
    assertThat(db.sql("""
        select count(distinct request_id)=5000 from ouf_sem.discovery_request
         where created_by_subject=? and recovery_state='RETRY_WAIT'
           and last_error_code='MEANING_VERIFICATION_UNAVAILABLE' and next_attempt_at>now()+interval '24 hours'
        """).param(actor).query(Boolean.class).single()).isTrue();
  }
}

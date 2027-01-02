package it.comune.trieste.ouf.onboarding.application;

import static org.junit.jupiter.api.Assertions.*;

import it.comune.trieste.ouf.authorization.PrincipalContext;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/** Run only in the disposable Onboarding contract checkout with its PostgreSQL fixture. */
class ReferenceSaturationTest extends RowCsvPracticeFixture {
  private final String shared = UUID.randomUUID().toString();
  @Override String tenant() { return shared; }

  @AfterEach void restoreExecution() {
    ReflectionTestUtils.setField(csv,"execution",configured);
  }

  private ReferenceReview.Card practice(int rows) throws Exception {
    var p = new Practice(rows);
    p.propose();
    p.pages();
    p.attest();
    p.prepare();
    var actor = new PrincipalContext("author",shared,PrincipalContext.ActorType.HUMAN,null,
        "acr","issuer","audience",Set.of(ManagedOnboardingReviewService.READ,ManagedOnboardingReviewService.PREPARE),
        new PrincipalContext.IdentityClaims(Set.of(),"acr",Set.of(),Instant.now()));
    return csv.referenceCard(actor,p.scope.practiceRef(),false);
  }

  private ReferenceWork discover(ReferenceReview.Card card) {
    return new ReferenceWork(db,card,"DISCOVER");
  }

  @Test void unavailablePeerReleasesSlotsAndOnlyDueWorkResumes() throws Exception {
    var a = practice(6);
    var b = practice(7);
    var c = practice(8);
    assertEquals(3,Set.of(a.source(),b.source(),c.source()).size());
    var slow = discover(a);
    var fast = discover(b);
    slow.reserve();
    assertThrows(RowDelivery.Transient.class,new ReferenceWork(db,a,"PREPARE")::reserve);
    fast.reserve();
    assertThrows(RowDelivery.Transient.class,discover(c)::reserve);

    slow.dependency = fast.dependency = "UDP";
    assertTrue(slow.failed(new RowDelivery.Transient(3600,503)) >= 3600);
    var other = discover(c);
    other.reserve();
    other.done();
    long delay = fast.failed(new RowDelivery.Transient(5,503));
    assertTrue(delay >= 5 && delay < 3600);
    assertEquals(2,db.sql("""
        select affected_practices from ouf_onboarding.csv_reference_dependency_impact
        where tenant_id=? and dependency='UDP'
        """).param(shared).query(Integer.class).single());
    assertThrows(RowDelivery.Transient.class,discover(b)::reserve);
    Thread.sleep(delay*1000+100);
    var resumed = discover(b);
    resumed.reserve();
    resumed.done();
    assertThrows(RowDelivery.Transient.class,discover(a)::reserve);
    assertEquals(1,db.sql("""
        select count(*) from ouf_onboarding.csv_reference_work
        where practice_id=? and state='WAITING' and attempts=1 and fence is null and due>clock_timestamp()
        """).param(a.id()).query(Integer.class).single());
  }
}

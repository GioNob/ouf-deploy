import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import it.comune.trieste.ouf.authorization.AuthorizationPolicy;
import it.comune.trieste.ouf.authorization.AuthorizationPolicy.*;
import it.comune.trieste.ouf.authorization.PrincipalContext;
import it.comune.trieste.ouf.authorization.ResourceContext;
import java.io.File;
import java.time.Instant;
import java.util.*;

// Run only after authorization_step reports ALIGNED. No DB credentials or tokens.
class SiteAuthorization {
    public static void main(String[] args) throws Exception {
        var mapper = new ObjectMapper().findAndRegisterModules();
        var plan = mapper.readTree(new File(args[0]));
        var active = mapper.treeToValue(mapper.readTree(new File(args[1])).required("active"), PolicyBundle.class);
        if (active.version() != plan.required("confirmations").asInt()+1
                || !active.bundleId().equals(plan.at("/bundle/bundleId").asText()))
            throw new IllegalStateException("Expected final D-213 version");
        var expected = new ArrayList<Grant>();
        for (var grant : plan.at("/bundle/grants")) expected.add(mapper.treeToValue(grant, Grant.class));
        for (var step : plan.required("proposals"))
            for (var grant : step.required("members")) expected.add(mapper.treeToValue(grant, Grant.class));
        var tenant = plan.required("tenant").asText();
        int positive = 0, negative = 0;
        var now = Instant.now();
        for (boolean human : List.of(true, false)) {
            var principals = new HashSet<String>();
            for (var value : plan.required(human ? "roles" : "clients")) principals.add(value.asText());
            principals.add("unassigned");
            for (var id : principals) {
                for (var d : active.capabilities()) {
                    var p = new PrincipalContext("test", tenant, human ? PrincipalContext.ActorType.HUMAN
                            : PrincipalContext.ActorType.SERVICE, human ? null : id, "lab",
                            plan.required("issuer").asText(), plan.required("audience").asText(),
                            Set.of(d.requiredScope()), human ?
                            new PrincipalContext.IdentityClaims(Set.of(id), null, Set.of(), now) : null);
                    // Give even an unauthorized caller the requested scope. The policy must still deny.
                    var resources = new HashSet<ResourceContext>();
                    resources.add(new ResourceContext("capability", null, tenant, null, Map.of()));
                    resources.add(new ResourceContext("source", null, tenant, null,
                            Map.of("sourceMode","CSV","sourceState","WITHDRAWN")));
                    for (var g : expected) {
                        var c = g.constraints();
                        if (g.capabilityId().equals(d.capabilityId()) && c != null && c.resourceType() != null)
                            resources.add(new ResourceContext(c.resourceType(), "sample", tenant, null, c.resourceAttributes()));
                    }
                    for (var resource : resources) {
                        boolean allowed = expected.stream().anyMatch(g -> {
                            if (!g.capabilityId().equals(d.capabilityId())) return false;
                            var c = g.constraints();
                            if (human ? c == null || !id.equals(c.externalRoleRef()) : !id.equals(g.servicePrincipalId()))
                                return false;
                            return c == null || c.resourceType() == null || (resource.resourceType().equals(c.resourceType())
                                    && resource.attributes().entrySet().containsAll(c.resourceAttributes().entrySet()));
                        });
                        var actual = AuthorizationPolicy.evaluate(active,p,resource,d.capabilityId(),d.operation(),now);
                        if (actual.allowed() != allowed)
                            throw new AssertionError(d.capabilityId()+" "+actual.decisionCode());
                        if (allowed) positive++; else negative++;
                    }
                }
            }
        }
        if (positive == 0 || negative == 0) throw new AssertionError();
        System.out.println("ALLOW "+positive+" DENY "+negative);
    }
}

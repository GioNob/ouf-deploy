package it.comune.trieste.ouf.semantic.adapters.discovery;

import com.fasterxml.jackson.databind.ObjectMapper;
import it.comune.trieste.ouf.semantic.application.DiscoveryRecoveryPolicy;
import it.comune.trieste.ouf.semantic.application.DiscoveryService;
import it.comune.trieste.ouf.semantic.application.DiscoverySourcePolicy;
import it.comune.trieste.ouf.semantic.application.ProviderCapacityProfile;
import it.comune.trieste.ouf.semantic.ports.SemanticDiscoveryProvider;
import java.util.ArrayList;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.Banner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.context.annotation.ImportCandidates;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.info.BuildProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;

/** D-144. No component scan, application bootstrap, worker or data source. */
@Configuration(proxyBeanMethods = false)
@Import({SchemaGovProvider.class, OntopiaMirrorProvider.class, RateLimitOriginConfiguration.class})
@EnableConfigurationProperties({ProviderCapacityProfile.class, DiscoveryRecoveryPolicy.class})
public class DiscoveryDigest {
  @Bean
  String discoveryDigestValue(List<SemanticDiscoveryProvider> providers, ObjectMapper json,
      BuildProperties build, ProviderCapacityProfile capacity, DiscoveryRecoveryPolicy recovery,
      @Value("${ouf.semantic.providers.source-policy:MIRROR_THEN_NATIONAL}") DiscoverySourcePolicy policy,
      @Value("${ouf.semantic.discovery-worker.frame-id:}") String frameId) {
    if (providers.size() != 2) throw new IllegalStateException();
    for (var provider : providers) {
      if (provider instanceof OntopiaMirrorProvider mirror && mirror.enabled()
          && (mirror.checkpointIdentity() == null || mirror.checkpointIdentity().startsWith("missing:"))) {
        throw new IllegalStateException();
      }
    }
    // Deliberately NOT a Spring bean. SmartInitializingSingleton would write to the DB.
    return new DiscoveryService(null, providers, null, json, null, build, capacity, policy,
        recovery, frameId).configurationDigest();
  }

  public static void main(String[] args) throws Exception {
    // Select just the two Boot configurations from the packaged version's import index.
    var sources = new ArrayList<Class<?>>();
    sources.add(DiscoveryDigest.class);
    for (String name : ImportCandidates.load(AutoConfiguration.class, DiscoveryDigest.class.getClassLoader())) {
      if (name.endsWith(".Jackson2AutoConfiguration") || name.endsWith(".ProjectInfoAutoConfiguration")) {
        sources.add(Class.forName(name));
      }
    }
    if (sources.size() != 3) throw new IllegalStateException();
    var app = new SpringApplication(sources.toArray(Class<?>[]::new));
    app.setWebApplicationType(WebApplicationType.NONE);
    app.setBannerMode(Banner.Mode.OFF);
    try (var context = app.run()) {
      System.out.println("D144=" + context.getBean("discoveryDigestValue", String.class));
    }
  }
}

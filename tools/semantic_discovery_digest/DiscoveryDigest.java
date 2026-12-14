package it.comune.trieste.ouf.semantic.adapters.discovery;

import com.fasterxml.jackson.databind.ObjectMapper;
import it.comune.trieste.ouf.semantic.application.DiscoveryRecoveryPolicy;
import it.comune.trieste.ouf.semantic.application.DiscoveryService;
import it.comune.trieste.ouf.semantic.application.DiscoverySourcePolicy;
import it.comune.trieste.ouf.semantic.application.ProviderCapacityProfile;
import it.comune.trieste.ouf.semantic.ports.SemanticDiscoveryProvider;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.TreeSet;
import java.util.regex.Pattern;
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
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.EnumerablePropertySource;

/** D-144. No component scan, application bootstrap, worker or data source. */
@Configuration(proxyBeanMethods = false)
@Import({SchemaGovProvider.class, OntopiaMirrorProvider.class, RateLimitOriginConfiguration.class})
@EnableConfigurationProperties({ProviderCapacityProfile.class, DiscoveryRecoveryPolicy.class})
public class DiscoveryDigest {
  /** Boot selects and decodes the real config data, including profiles and config trees.
   * Never resolve a property through Environment here: that would hide the reference.
   * This entry point also works on the predecessor without loading #88's beans. */
  public static class Inputs {
    private static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]*(?=[:}])");

    private static void collect(String value, TreeSet<String> names) {
      for (int i = value.indexOf("${"); i >= 0; i = value.indexOf("${", i + 2)) {
        var match = NAME.matcher(value).region(i + 2, value.length());
        if (!match.lookingAt() || value.indexOf('}', match.end()) < 0
            || System.getProperties().containsKey(match.group()) || System.getenv(match.group()) == null) {
          throw new IllegalStateException();
        }
        names.add(match.group());
      }
    }

    static void validate(ConfigurableEnvironment environment) {
      var names = new TreeSet<String>();
      try {
        // Inspect every loaded source, including shadowed values, -D options and the
        // individual documents behind the non-enumerable configurationProperties facade.
        for (var source : environment.getPropertySources()) {
          if (source instanceof EnumerablePropertySource<?> properties) {
            for (String key : properties.getPropertyNames()) {
              collect(key, names);
              Object raw = properties.getProperty(key);
              if (raw != null) collect(raw.toString(), names);
            }
          }
        }
        var sha = MessageDigest.getInstance("SHA-256");
        for (String name : names) {
          // A2 checks exact membership against reviewed ENV, excluding Docker additions.
          System.out.println("D144-REF=" + HexFormat.of().formatHex(sha.digest(name.getBytes(StandardCharsets.UTF_8))));
        }
        System.out.println("D144-CLOSED");
      } catch (Exception denied) {
        System.out.println("D144-DENIED");
        throw new IllegalStateException();
      }
    }

    static void configure(SpringApplication app) {
      app.setWebApplicationType(WebApplicationType.NONE);
      app.setBannerMode(Banner.Mode.OFF);
      app.addInitializers(context -> validate(context.getEnvironment()));
    }

    public static void main(String[] args) {
      var app = new SpringApplication(Inputs.class);
      configure(app);
      try (var context = app.run()) {
        // Configuration only. No component scan, auto-configuration or service.
      }
    }
  }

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
    Inputs.configure(app);
    try (var context = app.run()) {
      System.out.println("D144=" + context.getBean("discoveryDigestValue", String.class));
    }
  }
}

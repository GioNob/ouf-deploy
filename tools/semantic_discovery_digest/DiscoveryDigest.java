package it.comune.trieste.ouf.semantic.adapters.discovery;

import com.fasterxml.jackson.databind.ObjectMapper;
import it.comune.trieste.ouf.semantic.application.DiscoveryRecoveryPolicy;
import it.comune.trieste.ouf.semantic.application.DiscoveryService;
import it.comune.trieste.ouf.semantic.application.DiscoverySourcePolicy;
import it.comune.trieste.ouf.semantic.application.ProviderCapacityProfile;
import it.comune.trieste.ouf.semantic.ports.SemanticDiscoveryProvider;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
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
import org.springframework.boot.origin.OriginLookup;
import org.springframework.boot.origin.TextResourceOrigin;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.EnumerablePropertySource;

/** D-144. No component scan, application bootstrap, worker or data source. */
@Configuration(proxyBeanMethods = false)
@Import(OntopiaMirrorProvider.class)
@EnableConfigurationProperties({ProviderCapacityProfile.class, DiscoveryRecoveryPolicy.class})
public class DiscoveryDigest {
  private static final String PACKAGE = DiscoveryDigest.class.getPackageName() + ".";
  private static final boolean REGISTRY = DiscoveryDigest.class.getResource("LiveCatalogRegistry.class") != null;

  /** Boot selects and decodes the real config data, including profiles and config trees.
   * Never resolve a property through Environment here: that would hide the reference.
   * This entry point also works on the predecessor without loading #88's beans. */
  public static class Inputs {
    private static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]*(?=[:}])");
    private static final List<String> RESERVED = List.of("java.", "jdk.", "sun.", "user.", "os.",
        "file.", "line.", "path.", "loader.", "spring.boot.loader.");

    // D-144, Vincolo del sito. A2 also compares these sets to the reviewed
    // post-USR1 ENV, mounted configtree and runtime-only launcher arguments.
    private final Set<String> supplied = new TreeSet<>(System.getenv().keySet());
    private final Set<String> configured = new TreeSet<>();
    private final Set<String> properties = new TreeSet<>();
    private final Set<String> names = new TreeSet<>();

    private void collect(String value) {
      if (value.contains("#{")) throw new IllegalStateException();
      for (int i = value.indexOf("${"); i >= 0; i = value.indexOf("${", i + 2)) {
        var match = NAME.matcher(value).region(i + 2, value.length());
        if (!match.lookingAt() || value.indexOf('}', match.end()) < 0) throw new IllegalStateException();
        String name = match.group();
        if (name.contains(".")) {
          if (!configured.contains(name) || properties.contains(name)
              || RESERVED.stream().anyMatch(name::startsWith)) throw new IllegalStateException();
        } else if (!supplied.contains(name) && properties.contains(name)) {
          throw new IllegalStateException();
        }
        names.add(name);
      }
    }

    private void inspect(ConfigurableEnvironment environment) throws Exception {
      var options = ManagementFactory.getRuntimeMXBean().getInputArguments();
      for (String option : options) {
        if (option.startsWith("-D")) properties.add(option.substring(2).split("=", 2)[0]);
      }
      String argfile = System.getenv("JDK_JAVA_OPTIONS");
      if (argfile != null && argfile.startsWith("@")
          && Files.readString(Path.of(argfile.substring(1)), StandardCharsets.ISO_8859_1).contains("#{")) {
        throw new IllegalStateException();
      }
      // Collect all active definitions before checking even the first reference.
      // System properties, ENV and synthetic sources cannot attest a dotted name.
      for (var source : environment.getPropertySources()) {
        if (source instanceof EnumerablePropertySource<?> entries) {
          for (String key : entries.getPropertyNames()) {
            if (key.contains(".") && OriginLookup.getOrigin(entries, key) instanceof TextResourceOrigin origin
                && origin.getResource() != null) {
              String file = origin.getResource().getFilename();
              if (file != null && (file.endsWith(".yml") || file.endsWith(".yaml") || file.endsWith(".properties"))) {
                configured.add(key);
              }
            }
          }
        }
      }
      String tree = System.getenv("SPRING_CONFIG_IMPORT");
      if (tree != null) {
        if (!tree.startsWith("configtree:")) throw new IllegalStateException();
        Path root = Path.of(tree.substring("configtree:".length()));
        try (var paths = Files.walk(root)) {
          var files = paths.filter(Files::isRegularFile).toList();
          for (Path file : files) {
            String key = root.relativize(file).toString().replace('/', '.');
            supplied.add(key);
            configured.add(key);
          }
          for (Path file : files) collect(new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
        }
      }
      supplied.forEach(this::collect);
      System.getenv().values().forEach(this::collect);
      options.forEach(this::collect);
      // Inspect every loaded source, including shadowed values, -D options and the
      // individual documents behind the non-enumerable configurationProperties facade.
      for (var source : environment.getPropertySources()) {
        if (source instanceof EnumerablePropertySource<?> properties) {
          for (String key : properties.getPropertyNames()) {
            collect(key);
            Object raw = properties.getProperty(key);
            if (raw != null) collect(raw.toString());
          }
        }
      }
      var sha = MessageDigest.getInstance("SHA-256");
      for (String name : names) {
        String tag = name.contains(".") ? "D144-CONFIG=" : supplied.contains(name) ? "D144-REF=" : "D144-DEFAULT=";
        System.out.println(tag + HexFormat.of().formatHex(sha.digest(name.getBytes(StandardCharsets.UTF_8))));
      }
    }

    static void validate(ConfigurableEnvironment environment) {
      try {
        new Inputs().inspect(environment);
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
      ConfigurableEnvironment environment, org.springframework.context.ApplicationContext context,
      @Value("${ouf.semantic.providers.source-policy:MIRROR_THEN_NATIONAL}") DiscoverySourcePolicy policy,
      @Value("${ouf.semantic.discovery-worker.frame-id:}") String frameId,
      @Value("${ouf.semantic.discovery-worker.v32-provider-id:}") String v32,
      @Value("${ouf.semantic.ontopia-publication.enabled:false}") boolean publish,
      @Value("${ouf.semantic.ontopia-publication.policy-ref:}") String publication) throws ReflectiveOperationException, java.io.IOException {
    boolean mixed = "MIRROR_THEN_LIVE".equals(policy.name());
    var packaged = providers;
    if (REGISTRY) {
      // Bind the packaged registry itself, including its validation and OAuth identity.
      var type = Class.forName(PACKAGE + "LiveCatalogRegistry$Settings");
      var settings = org.springframework.boot.context.properties.bind.Binder.get(environment)
          .bindOrCreate("ouf.semantic.providers", type);
      var catalogs = (List<?>) type.getMethod("catalogs").invoke(settings);
      if (providers.size() != 1 || (mixed ? catalogs.isEmpty()
          : !"MIRROR_ONLY".equals(policy.name()) || !catalogs.isEmpty())) throw new IllegalStateException();
      if (mixed) {
        var inventory = Class.forName(PACKAGE + "LiveCatalogRegistry$Inventory");
        var entries = (List<?>) inventory.getMethod("entries").invoke(context.getBean(inventory));
        if (entries.size() != catalogs.size()) throw new IllegalStateException();
        providers = new ArrayList<>(providers);
        var ids = new ArrayList<String>();
        for (int i = 0; i < entries.size(); i++) {
          var entry = (SemanticDiscoveryProvider) entries.get(i);
          var declared = catalogs.get(i);
          if (!entry.providerId().equals(declared.getClass().getMethod("id").invoke(declared))
              || !entry.enabled()) throw new IllegalStateException();
          providers.add(entry);
          ids.add(entry.providerId());
        }
        // This is the packaged binder in the isolated D-144 process, never a service health receipt.
        System.out.println("D213-BIND=" + json.writeValueAsString(java.util.Map.of(
            "policy", policy.name(), "state", "READY", "registered", ids)));
      }
    } else if (mixed || providers.size() != 2) throw new IllegalStateException();
    String probe = System.getProperty("d213.search");
    if (probe != null) {
      if (!publish || !"D-180".equals(publication) || (!mixed && !"MIRROR_ONLY".equals(policy.name()))
          || (!mixed && providers.stream().filter(SemanticDiscoveryProvider::enabled).count() != 1)) {
        throw new IllegalStateException();
      }
      var mirror = providers.stream().filter(p -> p instanceof OntopiaMirrorProvider && p.enabled())
          .findFirst().orElseThrow();
      var query = new SemanticDiscoveryProvider.Query(System.getProperty("d213.kind"), probe, List.of("it", "en"));
      for (int i = 0; i < 2; i++) {
        if (mirror.search(query).stream().noneMatch(c -> c.canonicalUri().equals(System.getProperty("d213.iri")))) {
          throw new IllegalStateException();
        }
      }
      if (System.getProperty("d213.required") != null) {
        var required = json.readValue(Path.of("required.json").toFile(), String[].class);
        var contains = OntopiaMirrorProvider.class.getMethod("containsIri", String.class);
        for (String iri : required) {
          if (!Boolean.TRUE.equals(contains.invoke(mirror, iri))) throw new IllegalStateException();
        }
      }
      System.out.println("D213-LOCAL");
    }
    for (var provider : providers) {
      if (provider instanceof OntopiaMirrorProvider mirror && mirror.enabled()
          && (mirror.checkpointIdentity() == null || mirror.checkpointIdentity().startsWith("missing:"))) {
        throw new IllegalStateException();
      }
    }
    // The service includes its meaning authority in the frame. Use its own constructor, so that
    // whatever it adds is also here. A constructor that takes more fails instead of giving another frame.
    if (publish && DiscoveryDigest.class.getResource("GatewayMeaningAuthority.class") != null) {
      var inventory = Class.forName(PACKAGE + "LiveCatalogRegistry$Inventory");
      return DiscoveryService.class.getConstructor(
          org.springframework.jdbc.core.simple.JdbcClient.class, List.class,
          it.comune.trieste.ouf.semantic.domain.SafeRdfParser.class, ObjectMapper.class,
          org.springframework.transaction.support.TransactionTemplate.class, BuildProperties.class,
          ProviderCapacityProfile.class, inventory, DiscoverySourcePolicy.class, DiscoveryRecoveryPolicy.class,
          String.class, String.class, boolean.class, String.class, Optional.class)
          .newInstance(null, packaged, null, json, null, build, capacity, context.getBean(inventory), policy, recovery,
              frameId, v32, true, publication, authority(environment, json)).configurationDigest();
    }
    // Deliberately NOT a Spring bean. SmartInitializingSingleton would write to the DB.
    // Keep compilation against the predecessor possible. Never fall back to its
    // publication-disabled constructor when the target requests D-180.
    if (publish) {
      return DiscoveryService.class.getConstructor(
          org.springframework.jdbc.core.simple.JdbcClient.class, List.class,
          it.comune.trieste.ouf.semantic.domain.SafeRdfParser.class, ObjectMapper.class,
          org.springframework.transaction.support.TransactionTemplate.class, BuildProperties.class,
          ProviderCapacityProfile.class, DiscoverySourcePolicy.class, DiscoveryRecoveryPolicy.class,
          String.class, boolean.class, String.class)
          .newInstance(null, providers, null, json, null, build, capacity, policy, recovery,
              frameId, true, publication).configurationDigest();
    }
    return new DiscoveryService(null, providers, null, json, null, build, capacity, policy,
        recovery, frameId).configurationDigest();
  }

  /** The same conditions as the service. The client only names its configuration: no request, no secret read. */
  private static Optional<?> authority(ConfigurableEnvironment environment, ObjectMapper json)
      throws ReflectiveOperationException {
    if (!"true".equalsIgnoreCase(environment.getProperty("ouf.semantic.csv-external-discovery-v2-enabled"))) return Optional.empty();
    Optional<Object> gateway = Optional.empty();
    if (List.of("ouf.semantic.row-model.enabled", "ouf.semantic.row-model.remote-enabled", "ouf.iam.enabled").stream()
        .allMatch(name -> "true".equalsIgnoreCase(environment.getProperty(name)))) {
      var remote = Class.forName("it.comune.trieste.ouf.semantic.application.RowModelRemoteProperties");
      var settings = org.springframework.boot.context.properties.bind.Binder.get(environment)
          .bindOrCreate("ouf.semantic.row-model.remote", remote);
      gateway = Optional.of(Class.forName(PACKAGE + "RowModelGatewayClient")
          .getConstructor(remote, ObjectMapper.class, boolean.class)
          .newInstance(settings, json, environment.getProperty("ouf.semantic.row-model.v2-enabled", Boolean.class, false)));
    }
    var owner = Class.forName(PACKAGE + "GatewayMeaningAuthority").getDeclaredConstructor(Optional.class);
    owner.setAccessible(true);
    return Optional.of(owner.newInstance(gateway));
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
    if (REGISTRY) {
      sources.add(Class.forName(PACKAGE + "LiveCatalogRegistry"));
    } else {
      sources.add(Class.forName(PACKAGE + "SchemaGovProvider"));
      sources.add(Class.forName(PACKAGE + "RateLimitOriginConfiguration"));
    }
    var app = new SpringApplication(sources.toArray(Class<?>[]::new));
    Inputs.configure(app);
    try (var context = app.run()) {
      System.out.println("D144=" + context.getBean("discoveryDigestValue", String.class));
    }
  }
}

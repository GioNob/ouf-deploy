package it.comune.trieste.ouf.semantic.application;

import static it.comune.trieste.ouf.semantic.application.RowModelJson.*;
import static java.nio.charset.StandardCharsets.UTF_8;

import it.comune.trieste.ouf.semantic.adapters.discovery.SwitchMirror;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.HexFormat;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;

// CI only. No test doubles and no SQL seeds. Compiled against the candidate image.
public final class SwitchWrites {
    private static final Path ROOT = Path.of("/switch");

    private static void prepare() throws Exception {
        var data = read(Files.readAllBytes(Path.of("/catalogo.json")));
        var mirror = ROOT.resolve("mirror");
        SwitchMirror.write(mirror, data.get("turtle").asText().getBytes(UTF_8));
        var pin = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(Files.readAllBytes(mirror.resolve("manifest.json"))));
        for (int epoch = 1; epoch <= 2; epoch++) {
            data.put("version", "release-" + epoch);
            Files.writeString(ROOT.resolve("catalog-" + epoch), canonical(data));
            Files.writeString(ROOT.resolve("release-" + epoch), JSON.createObjectNode()
                .put("epoch", epoch).put("catalogHash", hash(data)).put("mirrorManifestSha256", pin).toString());
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("prepare")) {
            prepare();
            return;
        }
        var ds = new DriverManagerDataSource(System.getenv("OUF_SEM_DB_URL"),
            System.getenv("OUF_SEM_DB_USER"), System.getenv("OUF_SEM_DB_PASSWORD"));
        var db = new JdbcTemplate(ds);
        var tx = new TransactionTemplate(new DataSourceTransactionManager(ds));
        var key = new SecretKeySpec(Files.readAllBytes(ROOT.resolve("csv.key")), "AES");
        var csv = new RowModelCsvStore(db, tx, key, Clock.systemUTC());
        var paused = csv.open("paused", "snapshot");
        csv.append(paused, paused.cursor(), 1, "synthetic-page".getBytes(UTF_8));
        csv.pause(paused, Duration.ofHours(5));
        csv.discard(csv.open("revoked", "snapshot"), "BLOCKED");
        var generation = db.queryForObject(
            "select generation from ouf_sem.row_model_catalog_outbox where epoch=1", String.class);
        new RowModelProofs(db).save("tenant-a", JSON.createObjectNode().put("generation", generation));
    }
}

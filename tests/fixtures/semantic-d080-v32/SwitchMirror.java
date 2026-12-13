package it.comune.trieste.ouf.semantic.adapters.discovery;

import java.nio.file.Path;
import java.util.Map;

// Use the actual snapshot builder from the admitted JAR, as in RowModelSwitchRuntimeTest.
public final class SwitchMirror {
    public static void write(Path directory, byte[] turtle) throws Exception {
        var build = OntopiaSnapshotBuilder.build(
            Map.of("Ontologie/Fixture/v1.0/model.ttl", OntopiaSnapshotBuilder.gitBlob(turtle)),
            ignored -> turtle, "a".repeat(40), "2026-12-12T00:00:00Z");
        OntopiaSnapshotBuilder.write(build, directory);
    }
}

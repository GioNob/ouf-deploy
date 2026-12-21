package it.comune.trieste.ouf.semantic.adapters.discovery;

import java.nio.file.Path;

/** Compile alongside the installed Semantic classes, on the same class path. */
public final class OntopiaWeeklyCheck {
  public static void main(String[] args) throws Exception {
    var verified = OntopiaSnapshot.read(Path.of(args[0]), args[1]);
    new OntopiaIndex(verified);
    System.out.println("verified=" + verified.manifest().commit() + ":" + verified.manifestSha256());
  }
}

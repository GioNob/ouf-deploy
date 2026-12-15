#!/bin/sh
# compila.sh <modulo> <impronta>: compila codice e prove del modulo nel volume delle prove di contratto.
# Se il modulo non è cambiato si ricompilano solo le prove. Delle prove del modulo si compilano solo le classi usate qui:
# una prova del modulo che non compila non ferma il confronto, e la sua CI la segnala comunque.
set -e
lavoro=/lavoro/$1
if [ "$(cat "$lavoro/.impronta" 2>/dev/null)" != "$2" ]; then
  rm -rf "$lavoro"
  cp -r /copia "$lavoro"
  cd "$lavoro"
  opzioni="-B -ntp -q -Dmaven.repo.local=/lavoro/m2"
  # Ogni modulo porta la propria copia della libreria di Authorization, con la stessa versione e contenuto diverso.
  for sdk in authorization-sdk vendor/authorization-sdk; do
    if [ -d "$sdk" ]; then (cd "$sdk" && mvn $opzioni -DskipTests clean install); fi
  done
  mvn $opzioni process-test-resources compile dependency:copy-dependencies -DincludeScope=test -DoutputDirectory=target/lib
  echo "$2" > .impronta
fi
cd "$lavoro"
rm -rf target/prove
mkdir target/prove
javac -nowarn -parameters -encoding UTF-8 -proc:none -d target/prove \
  -sourcepath src/test/java -implicit:class \
  -cp "target/test-classes:target/classes:target/lib/*" /prove/comune/*.java "/prove/$1"/*.java

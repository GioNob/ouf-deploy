#!/bin/sh
# esegui.sh <modulo> <classe> [argomenti]: una prova Java nella copia di lavoro del modulo.
cd "/lavoro/$1" || exit 1
classi=$PWD/target/prove:$PWD/target/test-classes:$PWD/target/classes:$PWD/target/lib/*
# Le fixture si leggono con percorsi relativi. Chi le adatta lavora su questa copia, che sparisce con il contenitore.
mkdir /tmp/prova
for cartella in contracts catalogue src; do if [ -d "$cartella" ]; then cp -r "$cartella" /tmp/prova/; fi; done
cd /tmp/prova
classe=$2
shift 2
exec java -XX:+EnableDynamicAgentLoading -Xshare:off -Dspring.main.banner-mode=off -Dlogging.level.root=ERROR \
  -cp "$classi" "it.comune.trieste.ouf.$classe" "$@"

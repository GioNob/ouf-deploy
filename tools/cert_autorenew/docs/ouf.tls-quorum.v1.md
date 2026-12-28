# Conferma della generazione TLS caricata · `ouf.tls-quorum.v1`

Prima di ritirare la vecchia CA, il gestore chiede **una sola fotografia di tutti
i ruoli in esecuzione**. Il supervisore locale risponde per il gruppo. Ogni
servizio Java o Go deve fornire al supervisore, per la sfida, l'autorità e il
ruolo richiesti, la propria voce di `loaded` ricavata dal contesto TLS attivo.
Il protocollo interno tra supervisore e servizio è libero.

## Come produrre la risposta

1. Pubblicare insieme il contesto TLS e le impronte del materiale che utilizza.
   In Java usare il DER di `X509Certificate.getEncoded()` e in Go
   `x509.Certificate.Raw`. Calcolare SHA-256 su **ogni certificato DER completo**,
   64 cifre esadecimali minuscole senza separatori. File appena scritti,
   hash del PEM, URI, readiness e handshake singoli non attestano il caricamento.
2. Restituire `leafSha256` del certificato attivo, `issuerSha256` della CA
   che lo ha firmato e `anchors` delle sole ancore caricate per questa autorità,
   ordinate lessicograficamente. Per chi usa solo la fiducia entrambi i primi
   campi sono `null`. Non ometterli. Il gestore non invia le impronte attese.
3. Legare ogni lettura alla sfida corrente. Il supervisore verifica che istanza
   del processo e generazione TLS di ciascun ruolo siano rimaste stabili durante
   la raccolta, per esempio rileggendo i rispettivi contatori dopo l'ultima
   risposta. Scartare l'intera raccolta se cambia uno dei due, manca un ruolo
   o lo stato è incerto. Nessun riuso di ack precedenti o di `stopped-fenced`.
   I contatori restano interni, senza campi supplementari sul filo.

| `authority` | Impronte richieste al ritiro |
|---|---|
| `ca` | Tutti i ruoli interni elencati in `roles`, ciascuno con il proprio certificato nuovo, CA nuova e ancore vecchia, nuova ed eventuali CA conservate. |
| `storage-ca` | `storage` usa il certificato nuovo e la sola CA nuova. `onboarding` e `udp` hanno solo fiducia nelle CA vecchia, nuova ed eventuali conservate. |
| `r3-ca` | `r3-provider` e `r3-southbound` usano ciascuno il proprio certificato nuovo e le due ancore vecchia e nuova. `semantic` ha solo fiducia e include anche eventuali CA conservate. |

## Scambio ed esempio riproducibile

Il gestore si collega a `/run/ouf-certificati/ack.sock` su Linux
(`AF_UNIX`, `SOCK_SEQPACKET`, peer UID 0). Un pacchetto JSON UTF-8 per direzione,
risposta entro il timeout di 3 s, massimo 65 536 byte. Copiare esattamente i
quattro campi della domanda, compresi la sfida fresca di 16 byte in esadecimale
minuscolo e l'ordine di `roles`. Aggiungere solo `status` e `loaded`. Se manca
una conferma, chiudere senza risposta positiva. Il gestore attende e riprova.

```json
{"schema":"ouf.tls-quorum.v1","challenge":"000102030405060708090a0b0c0d0e0f","authority":"storage-ca","roles":["onboarding","storage","udp"]}
```

```json
{
  "schema": "ouf.tls-quorum.v1",
  "challenge": "000102030405060708090a0b0c0d0e0f",
  "authority": "storage-ca",
  "roles": ["onboarding","storage","udp"],
  "status": "running",
  "loaded": {
    "onboarding": {
      "leafSha256": null, "issuerSha256": null,
      "anchors": ["1111111111111111111111111111111111111111111111111111111111111111","65b787888692a7a056521f5fe4487f8dd6e0c214d1fa60efd32db14aac60273c"]
    },
    "storage": {
      "leafSha256": "cf9f40bed7d2347094d980f084ee913d170da1619548e1755ca396b17c4bec4b",
      "issuerSha256": "65b787888692a7a056521f5fe4487f8dd6e0c214d1fa60efd32db14aac60273c",
      "anchors": ["65b787888692a7a056521f5fe4487f8dd6e0c214d1fa60efd32db14aac60273c"]
    },
    "udp": {
      "leafSha256": null, "issuerSha256": null,
      "anchors": ["1111111111111111111111111111111111111111111111111111111111111111","65b787888692a7a056521f5fe4487f8dd6e0c214d1fa60efd32db14aac60273c"]
    }
  }
}
```

## Vettori di prova

Per riprodurre le impronte dell'esempio usare i certificati pubblici
[`rinnovato.pem`](../../../tests/tls-identity/rinnovato.pem) e
[`ca.pem`](../../../tests/tls-identity/ca.pem). La vecchia impronta di 64 uno è
sintetica. I vettori provano codifica e confronto, senza validare nomi o date.

| Variante indipendente della risposta | Esito in `ack.quorum` |
|---|---|
| Esempio invariato | Accettata |
| Sfida precedente, ruolo assente, campo extra o stato `stopped-fenced` | `MissingAck` |
| `storage.leafSha256` sostituita con l'impronta di `primo.pem` oppure emittente vecchio | `MissingAck` |
| Ancore di `udp` invertite o prive della vecchia CA | `MissingAck` |
| Riavvio o ricarica durante la raccolta, anche con le stesse impronte | Il supervisore scarta la raccolta. Il gestore non può rilevarlo dal solo JSON. |

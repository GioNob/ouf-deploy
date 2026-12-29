# A5 · Il certificato per chi si collega da Internet

> Per il sito nuovo è superata solo la procedura di recupero separato di Caddy. La [ricostruzione fisica](INSTALLARE_OUF.md#ricostruzione) comprende i dati di Caddy. Conservare separatamente i file forniti dall'ente per il rinnovo.

## Che cosa compilare

Nella consegna unita, `zone` basta per ottenere i nomi `api.<zona>` e `iam.<zona>`.
Il primo serve API, chatbot e pagine THS. Il secondo serve per accedere.
Per usare nomi diversi, compilare `api` e `iam` con i nomi completi, senza
`https://`, porta o percorso. Il contatto è facoltativo. Esempio di laboratorio
con nomi riservati e un'autorità di prova locale.

```json
{
  "tls": {
    "profilo": "acme",
    "api": "servizi.ouf.test",
    "iam": "accesso.ouf.test",
    "contatto": "",
    "directory": "https://ca.ouf.test/dir",
    "catena": "",
    "chiave": ""
  }
}
```

| Profilo | Quando sceglierlo | Chi si occupa del rinnovo |
| --- | --- | --- |
| `acme` | Predefinito per i nomi pubblici. In produzione, con `directory` vuota Caddy usa la propria autorità ACME predefinita. Per cambiarla inserire l'indirizzo HTTPS della directory. | Caddy richiede, conserva e rinnova i certificati. |
| `catena-fornita` | L'ente dispone di un certificato valido per entrambi i nomi. Indicare in `catena` e `chiave` i percorsi assoluti sulla macchina. Lasciare vuoti contatto e directory. | L'ente fornisce i nuovi file. OUF avvisa delle scadenze e sostituisce la coppia appena è valida. |
| `interno` | Laboratorio senza Internet. Si attiva anche lasciando il profilo vuoto con entrambi i nomi riservati di laboratorio. | Il gestore interno di OUF. I dispositivi del laboratorio devono riconoscere la CA locale. |

Per le prove ACME scegliere sempre una directory di prova. In laboratorio è
obbligatoria una destinazione locale con suffisso riservato oppure un nome
di staging. L'autorità di prova deve essere riconosciuta dal client ACME.
Un certificato di prova può essere correttamente rifiutato dal normale browser.
Il collaudo pubblico conserva la verifica della fiducia di sistema.

## Prima installazione

1. L'impronta di registro di Caddy 2.11.4 è fissata in `scripts/a5/tls_pubblico.py`.
   Per usarne un'altra approvata, impostare `OUF_CADDY_DIGEST` (`sha256:` e 64 cifre
   esadecimali). La raccolta seleziona per impronta, verifica la versione,
   esporta `immagini/caddy.tar` e registra l'ID locale. Si verificano anche
   il manifesto della consegna e l'ID dell'immagine dopo il caricamento.
   Il laboratorio interno non richiede Caddy.
2. Far puntare entrambi i nomi all'IPv4 pubblico della macchina. Se c'è un
   router davanti, inoltrare le due porte. Evitare record IPv6 che portano
   altrove. Lasciare libere TCP 80 e 443 sulla macchina. La consegna genera
   `ingressi/firewall.json`. Docker applica le regole di pubblicazione e
   inoltro solo sull'indirizzo indicato. Chi gestisce un filtro esterno deve
   consentire le stesse porte. Per ACME servono anche DNS e HTTPS in uscita.
3. Per la catena dell'ente preparare sul server due file PEM di proprietà
   root. Il primo contiene il certificato e poi gli intermedi. Il secondo
   contiene la chiave senza passphrase, con permessi 0600. Niente collegamenti.
   Non inserire mai i file nel kit. Per rinnovare sostituire i file nei percorsi
   indicati. Il controllo ogni minuto verifica corrispondenza, scadenza, nomi
   e catena di fiducia. Pubblica una coppia completa con sostituzione atomica
   e ricarica Caddy. Se i file sono incompleti resta in servizio la coppia precedente.
4. Seguire [Installare OUF](INSTALLARE_OUF.md#installazione). Predisporre prima l'accesso amministrativo ai due nomi interni con la CA del sito. Caddy parte dopo la conferma dei permessi e l'apertura del chatbot. La decisione di
   apertura rimane separata. Il programma aggiunge in `/etc/hosts` i due
   indirizzi interni per i servizi locali. In caso di conflitto segnala il nome
   da riconciliare. Conservare queste voci anche se la macchina rigenera il file
   all'avvio. Gli altri nomi interni sono elencati in `ingressi/hosts`.

## Se il sito non risponde ancora

Leggere `/srv/<generazione>/journal/tls-pubblico.json` e il diario di
`ouf-tls-pubblico.service`. Il campo `phase` distingue **in attesa** e
**attivo**. Il campo `reason` indica cosa controllare. `ouf-certificati stato`
riporta anche `internet-api` e `internet-iam` con le soglie D-216.

* Se manca il DNS, Caddy attende prima di ordinare. Il controllo dei due nomi
  riparte dopo 1, 2, 4 minuti fino a un'ora. Su indirizzo pubblico confronta
  anche l'IPv4. I servizi locali proseguono. Non serve ripetere l'installazione.
* Se Internet manca, il firewall blocca la verifica o l'autorità rifiuta,
  Caddy gestisce i tentativi con attese crescenti. Controllare anche il nome
  dell'autorità e il contatto. Conservare i dati e non riavviare a ripetizione.
  Un certificato già valido continua a funzionare fino alla scadenza.
  Se un altro processo **occupa** una porta locale, risolvere il conflitto
  e riprendere la stessa installazione.
* HTTP rimanda a HTTPS. Dopo l'attivazione HSTS chiede al browser di usare
  HTTPS per un anno. Caddy scarta le intestazioni di inoltro esterne.
  APISIX accetta l'indirizzo del chiamante solo da Caddy, mantiene il filtro
  `ouf-exposure=public` e usa il Gateway privato con autenticazione reciproca.
  Per IAM si espongono il realm scelto, le risorse e i metadati. L'amministrazione
  resta interna.

Il guardiano avvia Caddy per ultimo e lo ferma per primo. La sonda sulla 80
controlla la disponibilità locale anche in attesa di emissione. Il controllo
periodico non riaccende i servizi spenti. Il collaudo usa l'indirizzo pubblicato,
i due nomi e la fiducia del sistema operativo. Per verificare anche la rete a
monte del server provare da una connessione esterna.

## Ripristino

Le istruzioni seguenti riguardano il vecchio archivio logico v2. Non eseguirle insieme a `ripristina.py`.

Conservare il [salvataggio cifrato v2](OUF_A5_CAPTURE_PROFILE_CHECKLIST.md)
della generazione. I dati persistenti di Caddy comprendono account ACME,
certificati e relative chiavi. Per riusare i certificati mantenere generazione,
nomi e directory ACME. Sulla nuova macchina, dopo la creazione della directory
`servizi` durante una pausa per approvazione e **prima della fase Caddy**,
usare il clone completo, il programma `age` e l'identità custodita per il ripristino.

```sh
cd "$CLONE/tools"
python3 -B -m capture.acme "$SALVATAGGIO" "$IDENTITA_AGE" "$GENERAZIONE"
```

Il comando verifica e decifra l'archivio, ricostruisce solo i dati della
generazione e rifiuta di sovrascrivere una directory esistente. Riprendere
l'installazione. Non svuotare il deposito per sollecitare un rinnovo.

## Prova isolata su Linux

Il workflow `prova-tls-pubblico.yml` parte da solo quando cambia l'installatore,
con le impronte fissate di Caddy 2.11.4, Pebble e Python Alpine. Dopo aver scaricato le immagini,
la prova usa due reti interne. Solo il client di prova riconosce la radice
di emissione di Pebble. Si verificano i due nomi, l'indirizzo visto da APISIX,
le intestazioni, le rotte chiuse, il reindirizzamento e HSTS.
La prova arresta l'autorità e interrompe Caddy per controllare che alla
ripartenza vengano usati gli stessi certificati. L'origine IAM è un servizio
HTTPS di prova. Il percorso API usa due APISIX reali.

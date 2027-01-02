# Task 1314 · La prova generale usa la finestra locale A5

31 dicembre 2026 · Base di lavoro `3c72f4457ccb`. Verifica offline su Windows. La prova sul runner Linux resta da eseguire.

## Percorso e verifiche

I riferimenti indicano il primo punto utile nella versione di questa modifica. G, B, P e T indicano rispettivamente `tests/integration/prova_generale.py`, `tests/integration/prova_a2.py`, `tests/integration/prova_percorso.py` e `tests/integration/test_prova_generale.py`. I nomi dei test nella tabella omettono il prefisso `test_`.

| Passo | Prima | Adesso | File e riga | Prova offline |
|---|---|---|---|---|
| Distinta | Il banco componeva le chiamate D-213 e ricalcolava il riferimento nella verifica del catalogo. | A5 compila DRAFT, CREATED e LIVE. Rilegge le impronte delle uscite e riusa il primo riferimento OntoPiA dopo il confronto degli input. | G:259, G:1868, B:64, `scripts/a5/services.py:741` | T:1422, T:1445, T:1708 |
| Esecutore | Chiamata diretta ad apply e approvazioni del banco. | A5 installa il profilo A2 nelle tre fasi. Il custode ricalcola il digest richiesto. `local_a2.advance` usa il mandato locale, il lock e il dispatcher installato. | G:590, G:617, B:20, B:70, `scripts/a5/local_a2.py:154` | T:1385, T:1422, `test_a5_services` |
| PostgreSQL | Chiamate dirette a istanza e bootstrap. Mancava il confronto degli otto limiti effettivi. | Il run banche governa apply e i cinque bootstrap. Il controllo interroga `pg_roles.rolconnlimit` con i nomi delle ricevute. | `scripts/a5/services.py:1049`, G:893, G:946 | T:2019, `test_prova_generale.PostgresProof` |
| Moduli | Il banco installava e conservava i propri riferimenti. | `ModuleInstall.execute` pubblica le ricevute, i puntatori e la prova di manutenzione MCP. La finestra decide il prossimo passo. | B:70, `scripts/a5/local_a2.py:249`, `tools/privileged_executor/module_operation.py:442` | T:1385, T:1797, `test_module_resume` |
| Gateway | Scritture e riletture dirette delle risorse e del filtro pubblico. | `GatewayRelease` esegue AVVIO e APERTO con archivio locale vincolato, piano, fotografia, conferme e giornale. | G:624, G:652, B:114, `scripts/a5/local_a2.py:210` | `test_gateway_opening`, `Phases.test_window_gateway`, `Phases.test_d213_bootstrap` |
| Letture temporanee | Il banco gestiva grant e revoca. | `lettura.service` gestisce credenziale, verifica TLS e revoca. Al rientro si riconciliano i due lettori. | G:684, G:1882, `scripts/a5/lettura.py:121` | T:1913, `test_a5_ingresso` |
| HUMAN | Ciclo di allineamento e operazioni IAM locali. | `ingresso.authorize` esegue il ciclo, inclusi ritiro dello scope e logout. Il custode crea le identità sintetiche e conferma la scheda THS legata a revisione e hash. A5 ricontrolla le ricevute. | B:80, `tests/integration/custode_macchina.py:161`, `tests/integration/prova_iam.py:33` | T:1455, T:1746, `tests/test_site_authorization.py:347` |
| Ripresa | Riavvii locali e controllo parziale del processo. | A5 ricostruisce i ruoli da ricevute e puntatori. Anche le interruzioni durante le prove funzionali passano per `recovery.resume_modules`. | B:114, G:1318, P:1625, `scripts/a5/services.py:1073` | `test_module_resume`, `tests/integration/test_prova_percorso.py:422,457` |
| Collaudo | Selezione manuale di alcuni controlli. | `main.run(root, "leggi", bench=True)` esegue il collaudo di lettura. Restano le sonde specifiche del runner e il trasporto MCP. | G:914, G:960, `tools/collaudo/readers.py:195,304` | T:2033, `test_collaudo.Audit`, `test_collaudo_prova.Readers` |
| Pratica e lotto | Verifica del risultato del percorso nello stesso client. | Ricevuta privata della prima pratica approvata con distinta, pubblicazione, lotto, sequenza e hash visibile. Il lettore indipendente confronta Onboarding, UDP e di nuovo Onboarding. | P:1885, G:919, G:1952, `tools/collaudo/readers.py:253` | T:2041, `test_collaudo.Audit` |
| Finestra | Simulazione da misure del log. | Si verificano le ricevute D-213 e le sei interruzioni a fine apertura e di nuovo nella corsia funzionale. La decisione Internet resta separata. | B:226, `.github/workflows/prova-generale.yml:268` | T:903, T:1820, `test_gateway_opening` |

## Interruzioni della sezione 3.2

In B:125–225 il banco osserva il salvataggio reale di A2 per i due punti interni al dispatcher. Registra le prove in una directory privata e termina il chiamante con `os._exit(76)`. In `tests/integration/prova_step.sh:16` il comando riparte sulla stessa directory, al massimo due volte in accendi e quattro in permessi. L'attesa ordinaria con codice 75 rimane separata.

| Punto | Ripresa richiesta |
|---|---|
| Fotografia Gateway nel piano banche | Fermare il CID fotografato e riavviarlo con A5 prima di AVVIO. |
| Onboarding READY | Riprendere il servizio con il medesimo CID prima di AVVIO. |
| Semantic READY | Riprendere il worker prima del piano MCP. |
| UDP READY | Fermare il processo prima della scrittura di `module-udp.installed`. Ripartire dalla ricevuta nativa e completare il puntatore. |
| MCP READY | Verificare salute, arresto e ritorno in servizio. Conservare la prova di manutenzione prima di APERTO. |
| APERTO PENDING | Uscire appena salvato il record. Attraversare di nuovo la fase moduli con apertura privata e concludere APPLIED nello stesso run, con un solo voto. |

T:1755 controlla CID e cambio di StartedAt su risposte simulate. T:1797 controlla i punti di arresto. T:1663 avvia due processi sulla stessa directory con il vero `store.save` e documenti sintetici. Il secondo processo simula la conferma APPLIED. La transazione completa, con processi dei servizi reali, richiede il runner.

## Valori e innesti

- PostgreSQL usa `pg_capacity.CONNECTIONS`. Onboarding, Semantic, UDP e Ingestion hanno 13 connessioni ciascuno, 10 di pool e 3 di migrazione. IAM, MCP e i due lettori di acquisizione ne hanno 10 ciascuno. Anche il bootstrap diretto del ramo di partenza poteva già applicare questi limiti. Mancava la verifica SQL a installazione avvenuta.
- I parametri APISIX provenivano già da `foundation.apisix()` tramite `endpoints.Services.apisix`. La divergenza era nella pubblicazione diretta. Si usano le due fasi del Gateway con i comandi e le variabili prodotti da A5 e D-213. Nessuna eccezione per un campo restituito cifrato.
- Il banco fissava riserva e IAM a 1.024 MiB e, con i cataloghi aggiuntivi, Semantic e Ingestion a 1.200 MiB. G:164 parte dai valori di sito di 2.048 MiB per ciascuna voce. Se la RAM rilevata è insufficiente riduce prima la riserva, poi IAM, infine solo nella variante con cataloghi i due moduli, entro i minimi esistenti di `minima.BENCH`. Restano il dimensionamento PostgreSQL, il controllo complessivo e il confronto con i byte richiesti.
- L'innesto nell'installatore è il parametro interno `bench=False` in `scripts/a5/services.py:741,788` inoltrato a D-213. Il sito mantiene il valore predefinito. In `tools/site_profile/minima.py:201` il collaudo usa lo stesso profilo per inventario e verifica effettiva. In `tools/collaudo/readers.py:195,304` sono rimosse due eccezioni del banco, il vecchio nome SQL e l'omissione della verifica delle rotte APERTO.
- Il runner dispone di una copia del checkout di proprietà root verificata contro `GITHUB_SHA` e dell'utente di sistema `ouf-lab-a2`. Rimangono sintetici gli ID di repository, ambiente e revisore (1), la custodia locale con finestra di tre ore, gli utenti, i nomi .test, le reti private e gli indirizzi. Il banco mantiene le unità in /run, gli adattamenti del timer e dell'orologio TLS e l'isolamento senza esposizione pubblica. `prova_ci.py` continua a raccogliere input e diagnostica. Il banco non esegue il boot dell'intera macchina, la verifica settimanale OntoPiA o il collaudo pubblico Caddy.

## Tempi del job laboratorio

Sono budget massimi per esecuzione della matrice, da misurare su GitHub. Nessun limite di fase è cambiato. Le interruzioni riutilizzano lo stesso bootstrap, le cinque installazioni e il riferimento OntoPiA. Le attese rientrano nel tempo della fase.

| Fase | Minuti disponibili |
|---|---:|
| Checkout e ambiente Linux | 2 + 20 |
| Raccogli, prepara, distinta | 25 + 20 + 10 |
| Accendi, comprese due riprese | 12 |
| Permessi, comprese quattro riprese | 45 |
| Controlla | 5 |
| Solo TLS, rinnova | 50 |
| Solo funzionale, percorso, sentinelle e finestra | 41 + 7 + 2 |
| Solo estensioni | 50 |
| Diagnostica, spegnimento, log e artefatti | 2 + 4 + 1 + 1 |

Il totale massimo per corsia è 197 minuti su 200. I job prerequisiti offline e contratti sono separati. Su GitHub occorre misurare soprattutto accendi, permessi e controlla, verificare i limiti SQL sotto carico, le risposte APISIX, i sei rientri A5 con Docker e systemd, la rotazione TLS e il lotto effettivo fino a UDP.

## Esito locale

La suite completa del 31 dicembre ha eseguito 422 test in 199,192 secondi. Sono passati 418 test, senza errori o fallimenti. Quattro test sono stati saltati, due per i permessi Linux/POSIX, uno per i tre checkout di sola lettura e uno per PostgreSQL riservato. Nessun accesso alla rete o a Docker.

La suite comprende `test_prova_generale`, `test_prova_percorso`, `test_prova_sentinelle`, `test_macchina_completa`, `test_a5_services`, `test_a5_ingresso`, `test_module_resume`, `test_gateway_opening`, le classi `test_collaudo.Audit`, `test_site_authorization.Authorization`, `test_a5_machine.Machine`, `test_collaudo_prova.Readers` e `Common` e cinque casi di `test_gateway_release.Phases` (D-213 apertura e chiusura, prove correnti, riavvio a CID costante, finestra e bootstrap).

Per le prove del publisher è stata usata una copia locale del Gateway alla revisione `c3d51177c302155c5d144b9533754a8241d06a95`. I primi due errori di importazione nel processo figlio sono stati risolti usando il percorso assoluto della dipendenza locale jsonschema. Passano anche `bash -n tests/integration/prova_step.sh` e `python -I -B tests/integration/prova_generale.py --modello`.

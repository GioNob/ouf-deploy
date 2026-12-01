# Task 69b-i · scadenza R3 dopo l’approvazione di `migrate`

`Cutover.check_window` verifica la finestra R3. Durante `migrate`, se la verifica fallisce, salva `migration-commit.held` nel journal del forward con `status=HELD`, il motivo e, per `governed-sql`, la prova database dello stage approvato. Conserva un eventuale record già presente. L’errore mostra l’avviso di verificare le migrazioni applicate e scegliere tra ripresa e ritorno in una nuova finestra R3. [Controllo condiviso](tools/privileged_executor/pipeline.py#L56)

| Punto dopo il consumo dell’approvazione | Chiamata |
| --- | --- |
| Ingresso nella fase `migrate`, una volta verificato il digest dello stage | [`Cutover.execute_phase`](tools/privileged_executor/pipeline.py#L1311) |
| Rilettura del candidato al cancello e dei suoi script | [`Cutover.staged_scripts`](tools/privileged_executor/pipeline.py#L1154) |
| Prima di avviare la transazione SQL per ogni migrazione pendente | [`semantic_database.apply`](tools/privileged_executor/semantic_database.py#L254) |
| Dopo l’esecuzione dello SQL, subito prima di inviare `COMMIT` | [`Database.guarded_commit`](tools/privileged_executor/semantic_database.py#L153) |

Il test parametrizzato fa scadere la finestra nei quattro punti e verifica record, motivo, avviso, storia Flyway e assenza della ricevuta `migrate.complete`. Il nuovo piano di ritorno D-080 respinge uno storico divergente e riporta il prefisso applicato quando la verifica riesce. Nel caso pre-`COMMIT` il prefisso include la migrazione precedente già confermata. [Test parametrizzato](tests/test_privileged_executor_database.py#L376)

Su Windows con Python 3.12.12 sono passati 101 test dell’esecutore, inclusi tutti e quattro i casi parametrizzati. I 6 test nativi per Linux o per un Engine isolato sono stati saltati.

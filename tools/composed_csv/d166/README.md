# Riprese CSV D-166

Comandi dalla directory tools/composed_csv, con le dipendenze del banco installate.

```powershell
python -B banco.py --config d166/banco.json contratti
python -B banco.py --config d166/banco.json costruisci
python -B banco.py --config d166/banco.json accendi
python -B banco.py riprese
```

Il progetto ouf-banco-d166 usa le porte 28443 e 28446 e la directory _corsie/banco-d166.
La prima accensione prepara il catalogo vivo prima delle misure. Il comando riprese esegue
anche il riferimento sano. I rapporti sono in riprese/<id>/ sotto la directory dei dati.
Il file sorgenti.json raccoglie riferimenti e impronte. Il riepilogo resta parziale se la prova viene interrotta.

L'overlay Compose generato in generati/d166.json monta un orologio compilato con gcc:14-bookworm.
Il byte ore cambia solo il tempo civile dei processi che usano la libreria. L'host resta invariato.
I processi Go statici, fra cui MCP, possono continuare a vedere il tempo host.
Verificare con Docker la coerenza di token, sessioni e scadenze. Il ritorno all'ora iniziale
non annulla transazioni o scadenze gia registrate. Usare solo dati sintetici.

La revoca dello scenario 3 usa il servizio IAM e un certificato dedicato.
Le controprove con rispostaSimulata degli scenari 5 e 6 modificano solo risposte nel Gateway
privato della prova. Misurano la reazione del destinatario. Non attestano un cambio reale di
policy o una sostituzione effettiva del grant. La perdita di risposta e simulata con un
502 senza corpo dopo il successo a monte. I comandi non correggono le tabelle delle pratiche.

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import banco
import configura
import frame


TARGET = "a" * 64
ACTIVE = "ACTIVE|8|" + TARGET


@pytest.fixture
def prova(monkeypatch):
    eventi = []
    risposte = ["7", "DRAINED|2026-12-19 10:00:00+01", "t", ACTIVE]

    def compose(_, *args, **kwargs):
        if "input" in kwargs:
            eventi.append(kwargs["input"])
            return SimpleNamespace(returncode=0, stdout=risposte.pop(0), stderr="")
        eventi.append(args[2] + " " + args[-1])
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(banco, "compose", compose)
    monkeypatch.setattr(configura, "tutto", Mock())
    monkeypatch.setattr(banco.sorgenti, "attuali", Mock())
    monkeypatch.setattr(banco, "attendi", lambda _, gruppo, t: eventi.append("pronto " + gruppo[0]))
    monkeypatch.setattr(frame, "digest", lambda *_: eventi.append("digest") or TARGET)
    monkeypatch.setattr(frame.time, "sleep", Mock())
    return SimpleNamespace(generati=banco.QUI / "generati-finti", eventi=eventi, risposte=risposte)


def test_sostituzione(prova):
    prova.risposte.insert(1, "DRAINING|ora")
    banco.sostituisci(prova, ["semantic"], 42)
    begin, prima, seconda, *servizi, attiva, verifica = prova.eventi
    assert begin.index("FOR UPDATE") < begin.index("begin_discovery_drain(g,42,") < begin.index("SET state='DRAINED'")
    assert begin.index("discovery_quiescent()") < begin.index("deadline>clock_timestamp()") < begin.index("COMMIT;")
    assert prima == seconda and "discovery_drain_status" in prima and "generation=7" in prima
    assert servizi == ["stop semantic-tls", "up semantic", "pronto semantic", "up semantic-tls", "pronto semantic-tls", "digest"]
    assert f"activate_discovery_frame(7,'{TARGET}'" in attiva
    assert "configuration_digest" in verifica


def test_ripara(prova):
    prova.risposte.insert(0, "")
    frame.cambia(prova, banco.compose, 30)
    ripresa, begin, stato, digest, attiva, verifica = prova.eventi
    assert "state='DRAINED'" in ripresa
    assert begin.index("FOR UPDATE") < begin.index("discovery_quiescent()") < begin.index("begin_discovery_drain")
    assert "quiete o termine persi" in begin
    assert digest == "digest" and "activate_discovery_frame" in attiva


def test_base_occupata():
    compose = Mock(return_value=SimpleNamespace(returncode=3, stderr="base non quieta"))
    with pytest.raises(SystemExit, match="base non quieta"):
        frame.cambia(None, compose, 30)
    compose.assert_called_once()


@pytest.mark.parametrize("indice,esito,errore", [(1, "DRAIN_FAILED|ora", "DRAIN_FAILED"),
    (2, "f", "attivazione rifiutata"), (3, "ACTIVE|8|" + "b"*64, "digest inattesi"), (3, "ACTIVE|7|" + TARGET, "inattesi")])
def test_errori(prova, indice, esito, errore):
    prova.risposte[indice] = esito
    with pytest.raises(SystemExit, match=errore):
        banco.sostituisci(prova, ["semantic"])
    if indice == 1:
        assert len(prova.eventi) == 2


def test_avvio_fallito(prova, monkeypatch):
    monkeypatch.setattr(banco, "attendi", Mock(side_effect=SystemExit("non pronto")))
    with pytest.raises(SystemExit, match="DRAINED 7.*non pronto"):
        banco.sostituisci(prova, ["semantic"])
    assert prova.eventi[-1] == "up semantic"


@pytest.mark.parametrize("linea", [b"D144=" + TARGET.encode(), b"D144=errore"])
def test_calcolatore(monkeypatch, linea):
    cid = "c" * 64
    compose = Mock(return_value=SimpleNamespace(stdout=cid))
    doc = b'[{"Image":"sha256:abc","Config":{"WorkingDir":"/app","Env":[]}}]'
    run = Mock(side_effect=[SimpleNamespace(stdout=x) for x in (doc, b"", b"", linea)])
    monkeypatch.setattr(frame.subprocess, "run", run)
    if linea.endswith(b"errore"):
        with pytest.raises(SystemExit, match="D144"):
            frame.digest(None, compose)
    else:
        assert frame.digest(None, compose) == TARGET
    args = run.call_args.args[0]
    assert "--network=none" in args and cid + ":ro" in args and "sha256:abc" in args


def test_ripresa_da_drained(prova):
    # Un tentativo precedente ha lasciato DRAINED: niente nuovo BEGIN, solo digest e attivazione.
    prova.risposte[:] = ["7", "t", ACTIVE]
    frame.cambia(prova, banco.compose, 30)
    ripresa, digest, attiva, verifica = prova.eventi
    assert "state='DRAINED'" in ripresa and digest == "digest"
    assert f"activate_discovery_frame(7,'{TARGET}'" in attiva

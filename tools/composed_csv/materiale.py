"""Materiale sintetico del banco: CA, certificati, chiavi di firma e password.

Nasce una volta sola in <dati>/materiale, fuori dal repository, e resta uguale
fra un'accensione e l'altra finché `spegni --tutto` non lo elimina.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import secrets
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from config import Banco

# Una coppia di chiavi per identità. I nomi sono quelli DNS del servizio nella rete del banco.
IDENTITA = {
    "iam": ["iam"],
    "gateway": ["api"],
    "gateway-privato": ["interno", "scambio"],
    "m8": ["m8"],
    "mcp": ["mcp"],
    "onboarding": ["onboarding"],
    "authorization": ["authorization"],
    "semantic": ["semantic"],
    "ingestion": ["ingestion"],
    "udp": ["udp"],
}
# Chiavi HMAC fra Gateway e titolari: 64 cifre esadecimali, una per dominio di firma.
CHIAVI = ("delega", "titolare-onboarding", "titolare-proposte", "titolare-scoperta", "titolare-lettura-semantic",
          "titolare-ingestion", "titolare-udp", "operativa-gateway", "operativa-ingestion", "avvio-analisi",
          "legame-analisi")
PASSWORD = ("pg-mcp", "pg-onboarding", "pg-semantic", "pg-ingestion", "pg-udp", "pg-iam", "iam-admin", "truststore")
CLIENT = ("ouf-mcp-server", "ouf-onboarding", "ouf-authorization", "ouf-semantic", "ouf-ingestion", "ouf-udp",
          "ouf-api-gateway", "ouf-chatbot", "ouf-authorization-ths", "ouf-identita")
UTENTI = ("titolare", "revisore", "admin", "lettore", "proponente")


def _pem(chiave) -> bytes:
    return chiave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())


def _nome(testo: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, testo)])


def _certificato(soggetto, emittente, pubblica, firma, giorni, estensioni) -> x509.Certificate:
    adesso = dt.datetime.now(dt.timezone.utc)
    costruttore = (x509.CertificateBuilder().subject_name(soggetto).issuer_name(emittente).public_key(pubblica)
                   .serial_number(x509.random_serial_number()).not_valid_before(adesso - dt.timedelta(hours=1))
                   .not_valid_after(adesso + dt.timedelta(days=giorni)))
    for estensione, critica in estensioni:
        costruttore = costruttore.add_extension(estensione, critica)
    return costruttore.sign(firma, hashes.SHA256())


def _pki(banco: Banco) -> None:
    cartella = banco.materiale / "tls"
    cartella.mkdir(parents=True)
    chiave_ca = rsa.generate_private_key(65537, 3072)
    ca = _certificato(_nome("CA del banco"), _nome("CA del banco"), chiave_ca.public_key(), chiave_ca, 90, [
        (x509.BasicConstraints(ca=True, path_length=0), True),
        (x509.KeyUsage(False, False, False, False, False, True, True, False, False), True),
        (x509.SubjectKeyIdentifier.from_public_key(chiave_ca.public_key()), False)])
    (cartella / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for identita, nomi in IDENTITA.items():
        chiave = rsa.generate_private_key(65537, 2048)
        foglia = _certificato(_nome(identita), ca.subject, chiave.public_key(), chiave_ca, 60, [
            (x509.BasicConstraints(ca=False, path_length=None), True),
            (x509.KeyUsage(True, False, True, False, False, False, False, False, False), True),
            (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), False),
            (x509.SubjectAlternativeName([*(x509.DNSName(banco.nome(n)) for n in nomi), x509.DNSName("localhost"),
                                          x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False),
            (x509.AuthorityKeyIdentifier.from_issuer_public_key(chiave_ca.public_key()), False)])
        (cartella / f"{identita}.pem").write_bytes(foglia.public_bytes(serialization.Encoding.PEM))
        (cartella / f"{identita}.key").write_bytes(_pem(chiave))
        cifra = serialization.BestAvailableEncryption(password(banco, "truststore").encode())
        (cartella / f"{identita}.p12").write_bytes(pkcs12.serialize_key_and_certificates(
            identita.encode(), chiave, foglia, [ca], cifra))
    (cartella / "fiducia.p12").write_bytes(pkcs12.serialize_java_truststore(
        [pkcs12.PKCS12Certificate(ca, b"ca-del-banco")],
        serialization.BestAvailableEncryption(password(banco, "truststore").encode())))


def _persone(banco: Banco) -> None:
    """Crea soggetto e password delle sole persone che mancano: un banco già acceso conserva le sue."""
    percorso = banco.materiale / "soggetti.json"
    noti = json.loads(percorso.read_text()) if percorso.exists() else {}
    for nome in UTENTI:
        if nome not in noti:
            noti[nome] = str(uuid.uuid4())
            (banco.materiale / "password" / f"utente-{nome}").write_text(secrets.token_urlsafe(24))
    percorso.write_text(json.dumps(noti))


def prepara(banco: Banco) -> None:
    if (banco.materiale / "completo").exists():
        return _persone(banco)
    for cartella in ("chiavi", "password", "client"):
        (banco.materiale / cartella).mkdir(parents=True, exist_ok=True)
    if banco.vocabolari:
        import base64
        (banco.materiale / "chiavi/identita-udp").write_bytes(base64.b64encode(secrets.token_bytes(32)))
    for nome in CHIAVI:
        (banco.materiale / "chiavi" / nome).write_text(secrets.token_hex(32))
    (banco.materiale / "chiavi" / "csv-semantic").write_bytes(secrets.token_bytes(32))
    (banco.materiale / "chiavi" / "cursori").write_text(secrets.token_hex(32))
    (banco.materiale / "chiavi" / "impronte-mcp").write_text(secrets.token_hex(32))
    for nome in PASSWORD:
        (banco.materiale / "password" / nome).write_text(secrets.token_urlsafe(24))
    for nome in CLIENT:
        (banco.materiale / "client" / nome).write_text(secrets.token_urlsafe(32))
    for nome, lunghezza in (("s3-accesso", 10), ("s3-segreto", 24)):
        (banco.materiale / "chiavi" / nome).write_text(secrets.token_hex(lunghezza))
    _persone(banco)
    _pki(banco)
    (banco.materiale / "completo").touch()


def leggi(banco: Banco, *parti: str) -> str:
    return banco.materiale.joinpath(*parti).read_text().strip()


def password(banco: Banco, nome: str) -> str:
    return leggi(banco, "password", nome)


def soggetti(banco: Banco) -> dict:
    return json.loads(leggi(banco, "soggetti.json"))


def impronta(banco: Banco, identita: str) -> str:
    """SHA-256 del certificato foglia in DER, come lo confrontano Gateway e titolari."""
    certificato = x509.load_pem_x509_certificate((banco.materiale / "tls" / f"{identita}.pem").read_bytes())
    return hashlib.sha256(certificato.public_bytes(serialization.Encoding.DER)).hexdigest()

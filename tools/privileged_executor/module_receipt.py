"""Detached Ed25519 signature over the owner's immutable READY receipt."""
from pathlib import Path
import subprocess

from module_release import history
from module_release.contract import require
from module_release.history import read_public
from store import bound, read, save_bytes, trusted


OPENSSL = "/usr/bin/openssl"
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def public_key(binding):
    require(binding, "MODULE_RECEIPT_SIGNER_REQUIRED")
    public = read_public(bound, binding["publicKey"])
    der = read_public(public.read_bytes)
    require(len(der) == len(ED25519_SPKI) + 32 and der.startswith(ED25519_SPKI), "MODULE_RECEIPT_PUBLIC_KEY")
    return public


def local_binding(binding, stamp=None):
    require(binding, "MODULE_RECEIPT_SIGNER_REQUIRED")
    return history.local_binding(binding, read, stamp)


def signing_key(binding):
    binding = local_binding(binding)
    public = public_key(binding)
    private = trusted(binding["privateKey"], private=True)
    res = subprocess.run([str(trusted(Path(OPENSSL))), "pkey", "-in", str(private), "-pubout", "-outform", "DER"],
                         stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=10)
    require(res.returncode == 0 and res.stdout == read_public(public.read_bytes), "MODULE_RECEIPT_KEY_MISMATCH")
    return private


def attest(binding, directory, *, issue=False):
    selected = local_binding(binding, directory.name)
    public = public_key(selected)
    receipt = trusted(directory / "receipt.json", private=True)
    sigfile = directory / "receipt.ed25519"
    if issue and not sigfile.exists():
        require(selected == local_binding(binding), "MODULE_RECEIPT_SIGNATURE_REQUIRED")
        private = signing_key(binding)
        res = subprocess.run([str(trusted(Path(OPENSSL))), "pkeyutl", "-rawin", "-in", str(receipt),
                              "-sign", "-inkey", str(private)], stdout=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        require(res.returncode == 0 and len(res.stdout) == 64, "MODULE_RECEIPT_SIGN_FAILED")
        save_bytes(sigfile, res.stdout)
    verify(public, receipt, sigfile)


def verify(public, receipt, sigfile):
    command = [str(trusted(Path(OPENSSL))), "pkeyutl", "-rawin", "-in", str(receipt)]
    options = dict(stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    require(sigfile.is_file() and trusted(sigfile, private=True).stat().st_size == 64, "MODULE_RECEIPT_SIGNATURE_REQUIRED")
    res = subprocess.run([*command, "-verify", "-pubin", "-keyform", "DER", "-inkey", str(public),
                          "-sigfile", str(sigfile)], stdout=subprocess.DEVNULL, **options)
    require(res.returncode == 0, "MODULE_RECEIPT_SIGNATURE_INVALID")

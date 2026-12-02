"""Ephemeral Ed25519 key generation shared by the VM scenarios."""
from observe import command
from tools.semantic_authority_mandates import mandates
from tools.semantic_lease_kernel_migration import boot_dispatcher as api


def generate_key(directory, openssl, *, name="key.pem"):
    key = directory / name
    command(openssl["path"], "genpkey", "-algorithm", "Ed25519", "-out", key)
    der = api.command(openssl, ["pkey", "-in", str(key), "-pubout", "-outform", "DER"])
    api.need(der.startswith(mandates.DER_PREFIX) and len(der) == len(mandates.DER_PREFIX) + 32, "VM_ED25519")
    return key, der[len(mandates.DER_PREFIX):]

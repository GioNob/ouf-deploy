"""Read-only OIDC conformance. The custodian revokes between the two samples."""
import base64
import hashlib
import json
import re
import time
from typing import Protocol


class Provider(Protocol):
    def discovery(self) -> dict: ...
    def keys(self) -> dict: ...
    def bearer(self, reference: str) -> str: ...
    def introspect(self, client: dict, token: str) -> dict: ...
    def permits(self, token: str, mandate: str, tenant: str, permission: str) -> bool: ...


class Denied(ValueError):
    pass


def check(ok, code):
    if not ok:
        raise Denied(code)


def decode(raw):
    def unique(pairs):
        check(len(dict(pairs)) == len(pairs), "IAM_DUPLICATE_KEY")
        return dict(pairs)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def unpack(segment):
    check(re.fullmatch(r"[a-zA-Z0-9_-]+", segment), "IAM_SIGNATURE")
    data = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    check(base64.urlsafe_b64encode(data).rstrip(b"=").decode() == segment, "IAM_SIGNATURE")
    return data


def signed(token, keys):
    """Only RS256 with one unambiguous issuer key. No header-selected URLs."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    try:
        head, body, signature = token.split(".")
        header = decode(unpack(head))
        kid = header["kid"]
        check(header.keys() <= {"kid", "typ", "alg"} and header["alg"] == "RS256"
              and isinstance(kid, str) and kid, "IAM_SIGNATURE")
        found = [k for k in keys["keys"] if k.get("kid") == kid]
        check(len(found) == 1, "IAM_JWKS")
        key = found[0]
        check(key["kty"] == "RSA" and key.get("alg", "RS256") == "RS256"
              and key.get("use", "sig") == "sig" and "verify" in key.get("key_ops", ["verify"]), "IAM_JWKS")
        n, e = (int.from_bytes(unpack(key[k]), "big") for k in ("n", "e"))
        check(2048 <= n.bit_length() <= 8192 and e == 65537, "IAM_JWKS")
        public = rsa.RSAPublicNumbers(e, n).public_key()
        public.verify(unpack(signature), (head + "." + body).encode(), padding.PKCS1v15(), hashes.SHA256())
        return decode(unpack(body)), digest([kid, key["n"], key["e"]])
    except Denied:
        raise
    except Exception:
        raise Denied("IAM_SIGNATURE") from None


def claims(doc, iam, client, subject, tenant, now):
    check(doc.get("iss") == iam["issuer"], "IAM_ISSUER")
    check(doc.get("aud") in (client["audience"], [client["audience"]]), "IAM_AUDIENCE")
    check(type(doc.get("exp")) is int and doc["exp"] > now and
          all(type(doc[k]) is int and doc[k] <= now for k in ("nbf", "iat") if k in doc), "IAM_EXPIRY")
    check(doc.get("sub") == subject and doc.get("azp", doc.get("client_id")) == client["clientId"]
          and doc.get("client_id", client["clientId"]) == client["clientId"], "IAM_SUBJECT")
    fields = {"tenant", "tenant_id"}
    check(fields.intersection(doc) and all(doc[k] == tenant for k in fields.intersection(doc)), "IAM_TENANT")
    for key, value in client["claims"].items():
        if key != "aud":
            check(doc.get(key) == value, "IAM_CLAIM")
    check(isinstance(doc.get("scope"), str) and sorted(doc["scope"].split()) == sorted(client["scopes"]),
          "IAM_SCOPE")


def sample(provider: Provider, iam, cases, *, active=None, clock=time.time):
    """Repeat with exactly the same signed evidence before natural expiry."""
    metadata = provider.discovery()
    for name, field, error in (("issuer", "issuer", "IAM_ISSUER"), ("jwks_uri", "jwks", "IAM_JWKS"),
                               ("introspection_endpoint", "introspection", "IAM_INTROSPECTION"),
                               ("token_endpoint", "tokenEndpoint", "IAM_TOKEN_ENDPOINT")):
        check(metadata.get(name) == iam[field], error)
    check(cases.keys() == iam["clients"].keys(), "IAM_CASES")
    tenants = {case["tenant"] for case in cases.values()}
    check(len(tenants) >= 2, "IAM_TENANT")
    keys = provider.keys()
    evidence, tokens, mandates = [], set(), set()
    for key, case in sorted(cases.items()):
        client, users, tenant = iam["clients"][key], case["users"], case["tenant"]
        check(len(users) == 2 and users[0]["sub"] != users[1]["sub"]
              and case["denied"] not in client["scopes"], "IAM_CASES")
        for index, user in enumerate(users):
            token = provider.bearer(user["tokenRef"])
            mandate = user["mandate"]
            check(token not in tokens and mandate not in mandates, "IAM_CASES")
            tokens.add(token)
            mandates.add(mandate)
            jwt, signing = signed(token, keys)
            claims(jwt, iam, client, user["sub"], tenant, clock())
            live = provider.introspect(client, token)
            revoked = active is not None and index == 0
            check(live.get("active") is (not revoked), "IAM_REVOCATION" if revoked else "IAM_INTROSPECTION")
            if not revoked:
                claims(live, iam, client, user["sub"], tenant, clock())
                check(jwt["exp"] == live["exp"], "IAM_EXPIRY")
            for permission in client["scopes"]:
                check(provider.permits(token, mandate, tenant, permission) is (not revoked), "IAM_PERMISSION")
                check(provider.permits(token, users[1-index]["mandate"], tenant, permission) is False,
                      "IAM_MANDATE_SWAP")
                for other in sorted(tenants - {tenant}):
                    check(provider.permits(token, mandate, other, permission) is False, "IAM_TENANT_SWAP")
                    peer = next(c for c in cases.values() if c["tenant"] == other)
                    foreign = peer["users"][1-index]["mandate"]
                    check(provider.permits(token, foreign, other, permission) is False, "IAM_MANDATE_SWAP")
            check(provider.permits(token, mandate, tenant, case["denied"]) is False, "IAM_EXCESS")
            evidence.append((key, index, signing, digest(token), jwt["exp"]))
    check(all(row[-1] > clock() for row in evidence), "IAM_EXPIRY")
    facts = {"contract": "ouf.iam-conformance.v1", "clients": len(cases), "tenants": len(tenants),
             "subjects": len(tokens), "evidenceSha256": digest([metadata["issuer"], cases, evidence])}
    if active is not None:
        check(active == dict(facts, phase="active"), "IAM_TOKEN_DRIFT")
    return dict(facts, phase="active" if active is None else "revoked")

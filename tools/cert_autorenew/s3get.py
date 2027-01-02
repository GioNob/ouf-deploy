import hashlib
import hmac
import http.client
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import quote

ALGORITHM = "AWS4-HMAC-SHA256"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
MAX_BODY = 32 * 1024 * 1024


def authorization(access, secret, region, path, headers, method="GET"):
    names = sorted(headers)
    signed_headers = ";".join(names)
    canonical_headers = "".join(f"{name}:{' '.join(headers[name].split())}\n" for name in names)
    canonical = "\n".join((method, path, "", canonical_headers, signed_headers,
                           headers["x-amz-content-sha256"]))
    stamp = headers["x-amz-date"]
    scope = f"{stamp[:8]}/{region}/s3/aws4_request"
    message = "\n".join((ALGORITHM, stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()))
    key = ("AWS4" + secret).encode()
    for part in scope.split("/"):
        key = hmac.digest(key, part.encode(), "sha256")
    signature = hmac.digest(key, message.encode(), "sha256").hex()
    return (f"{ALGORITHM} Credential={access}/{scope},"
            f"SignedHeaders={signed_headers},Signature={signature}")


class BodyTooLarge(Exception):
    pass


def body_sha256(response):
    digest = hashlib.sha256()
    size = 0
    if response.length is not None and response.length > MAX_BODY:
        raise BodyTooLarge
    while chunk := response.read(64 * 1024):
        size += len(chunk)
        if size > MAX_BODY:
            raise BodyTooLarge
        digest.update(chunk)
    if response.length not in (0, None):
        raise http.client.IncompleteRead(b"", response.length)
    return digest.hexdigest()


def get(ip, port, host, ca, leaf, region, bucket, key, access, secret):
    result = {"http": "000", "bodySha256": None, "reason": None}
    establishing = True
    try:
        context = ssl.create_default_context(cafile=ca)
        with socket.create_connection((ip, port), timeout=6) as raw:
            with context.wrap_socket(raw, server_hostname=host) as peer:
                establishing = False
                actual = hashlib.sha256(peer.getpeercert(binary_form=True)).hexdigest()
                if not hmac.compare_digest(actual, leaf):
                    result["reason"] = "TLS_LEAF_FINGERPRINT"
                    return result
                path = "/" + quote(bucket, safe="") + "/" + quote(key, safe="/")
                headers = {
                    "host": f"{host}:{port}",
                    "x-amz-content-sha256": EMPTY_SHA256,
                    "x-amz-date": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
                }
                headers["authorization"] = authorization(access, secret, region, path, headers)
                connection = http.client.HTTPConnection(host, port)
                connection.sock = peer  # Use the same TLS session that passed the leaf check.
                connection.request("GET", path, headers=headers)
                with connection.getresponse() as response:
                    result["http"] = f"{response.status:03d}"
                    if response.status == 200:
                        result["bodySha256"] = body_sha256(response)
    except ssl.SSLCertVerificationError:
        result["reason"] = "TLS_CERT_VERIFICATION"
    except ssl.SSLError:
        result["reason"] = "TLS_FAILED"
    except TimeoutError:
        result["reason"] = "TLS_HANDSHAKE_TIMEOUT" if establishing else "S3_GET_TIMEOUT"
    except ConnectionRefusedError:
        result["reason"] = "TLS_CONNECTION_REFUSED" if establishing else "S3_TRANSPORT_FAILED"
    except BodyTooLarge:
        result["reason"] = "S3_BODY_TOO_LARGE"
    except http.client.IncompleteRead:
        result["reason"] = "S3_BODY_INCOMPLETE"
    except (OSError, http.client.HTTPException):
        result["reason"] = "S3_TRANSPORT_FAILED"
    return result


def main():
    try:
        ip, port, host, ca, leaf, region, bucket, key = sys.argv[1:]
        access, secret = json.load(sys.stdin)
        result = get(ip, int(port), host, ca, leaf, region, bucket, key, access, secret)
    except Exception:
        # Exception messages may contain request inputs. The parent receives fixed fields only.
        result = {"http": "000", "bodySha256": None, "reason": "S3_GET_INTERNAL"}
    print(json.dumps(result))


if __name__ == "__main__":
    main()

"""GitHub observation at capture time, Git object verification at every audit."""
import base64
import hashlib
import http.client
import json
import re
import subprocess
import time


def github(resource):
    # Connected capture only. The offline verifier does not ship the HTTP client.
    from . import github_retry
    from .store import Invalid

    for delay in (0, 2, 8):
        if delay:
            time.sleep(delay)
        github_retry.wait()
        conn = http.client.HTTPSConnection("api.github.com", timeout=20)
        try:
            conn.request("GET", "/repos/" + resource, headers={"User-Agent": "ouf-release-kit"})
            with conn.getresponse() as response:
                if response.status in (404, 409, 422):
                    return {}
                message = response.read(4096).decode(errors="replace") if response.status == 403 else ""
                if github_retry.retry(response.status, response.headers, message):
                    raise RuntimeError("GitHub non disponibile")
                if response.status == 403:
                    raise Invalid("GitHub 403, verificare i permessi di lettura")
                if response.status == 200:
                    value = json.loads(response.read())
                    if isinstance(value, dict) and value:
                        return value
        except Invalid:
            raise
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            conn.close()
    raise RuntimeError("GitHub non disponibile")


def public(repo):
    full = "GioNob/" + repo
    info = github(full)
    if info.get("full_name") == full and info.get("private") is False and info.get("visibility") == "public":
        return info


def capture(root, repo, commit):
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", repo) or not re.fullmatch("[0-9a-f]{40}", commit):
        return
    full = "GioNob/" + repo
    info = public(repo)
    if not info:
        return
    remote = github(full + "/git/commits/" + commit)
    tree = remote.get("tree", {}).get("sha")
    if remote.get("sha") != commit or not tree:
        return

    def raw(*args):
        data = subprocess.check_output(["git", "--no-replace-objects", "-c", "safe.directory=" + str(root),
                                        "-C", root, *args])
        return base64.b64encode(data).decode()

    return dict(repository=full, visibility=info["visibility"], private=info["private"],
                commit=commit, tree=tree, body=raw("cat-file", "commit", commit),
                entries=raw("ls-tree", "-r", "-t", "-l", "-z", commit))


def object_id(kind, data):
    return hashlib.sha1(kind + b" " + str(len(data)).encode() + b"\0" + data).hexdigest()


def verify(doc, repo, commit):
    """Rebuild the binary trees in Git order. Every directory must have a parent."""
    if (doc.get("repository") != "GioNob/" + repo or doc.get("visibility") != "public"
            or doc.get("private") is not False or doc.get("commit") != commit):
        return {}
    try:
        body = base64.b64decode(doc["body"], validate=True)
        root = doc["tree"].encode("ascii")
        if object_id(b"commit", body) != commit or body.partition(b"\n")[0] != b"tree " + root:
            return {}
        trees = {b"": bytearray()}
        expected = {b"": root}
        blobs = {}
        entries = base64.b64decode(doc["entries"], validate=True).split(b"\0")
        if entries.pop():
            return {}
        for entry in entries:
            header, name = entry.split(b"\t", 1)
            mode, kind, oid, size = header.split()
            parent, _, base = name.rpartition(b"/")
            if not base or name.startswith(b"/") or not re.fullmatch(b"[0-9a-f]{40}", oid):
                return {}
            trees[parent].extend(mode.lstrip(b"0") + b" " + base + b"\0" + bytes.fromhex(oid.decode()))
            if (mode, kind) == (b"040000", b"tree"):
                trees[name] = bytearray()
                expected[name] = oid
            elif mode in (b"100644", b"100755") and kind == b"blob":
                # Size is only a lookup hint. It grants no exemption.
                blobs[name] = (int(size), oid.decode())
            elif (mode, kind) not in ((b"120000", b"blob"), (b"160000", b"commit")):
                return {}
        if all(object_id(b"tree", data).encode() == expected[name] for name, data in trees.items()):
            return blobs
    except (KeyError, ValueError, TypeError, AttributeError):
        pass
    return {}


def blob_id(stream, size):
    h = hashlib.sha1(b"blob " + str(size).encode() + b"\0")
    while chunk := stream.read(1024 * 1024):
        h.update(chunk)
    return h.hexdigest()

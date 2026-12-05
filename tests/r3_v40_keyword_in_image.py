"""Run the pinned Gateway fixture using the adapter modules in /app."""

import contextlib
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import zlib


def main():
    app = Path("/app")
    proof = Path("/proof")
    expected = json.loads((proof / "runtime-sources.json").read_bytes())
    if os.getuid() != 10006 or os.getgid() != 10006 or Path.cwd() != app:
        raise RuntimeError("The test must run as the packaged adapter user in /app")
    sample = b"OUF runtime compression proof" * 4096
    if (zlib.ZLIB_RUNTIME_VERSION != expected["zlibRuntimeVersion"]
            or zlib.decompress(zlib.compress(sample)) != sample
            or gzip.decompress(gzip.compress(sample)) != sample):
        raise RuntimeError("The packaged zlib remediation failed its runtime check")
    sys.path[:0] = [str(app), "/test-dependencies"]
    for name, digest in expected["modules"].items():
        path = app / name
        info = path.lstat()
        if ((info.st_mode, info.st_uid, info.st_gid) != (stat.S_IFREG | 0o444, 0, 0)
                or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
            raise RuntimeError(f"Image source drift: {name}")
    from tools import semantic_provider_boundary, semantic_provider_relay
    for module in (semantic_provider_boundary, semantic_provider_relay):
        if not Path(module.__file__).resolve().is_relative_to(app / "tools"):
            raise RuntimeError(f"Module loaded outside the adapter: {module.__name__}")

    import pytest
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    junit = Path("/tmp/keyword-junit.xml")
    with contextlib.redirect_stdout(sys.stderr):
        status = pytest.main([
            "-q", "-p", "no:cacheprovider", "--import-mode=importlib",
            "-o", "junit_logging=no", f"--junitxml={junit}",
            str(proof / "test_semantic_provider_boundary.py"),
        ])
    if status == 0:
        sys.stdout.buffer.write(junit.read_bytes())
    return status


if __name__ == "__main__":
    raise SystemExit(main())

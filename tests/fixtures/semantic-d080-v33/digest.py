"""Hosted D-080 adapter. Invoke the installed A2 code against disposable fixture inputs."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile

import semantic_discovery_drain as drain
from semantic_t2_install_books import row_environment


CASES = (
    ("${SITE_FRAME} ${spring.application.name} ${OUF_SEM_DB_PASSWORD} "
     "${OUF_SEM_ROW_MODEL_CSV_KEY_FILE:} ${SITE_FRAME:${OTHER_FRAME:fallback}}", True),
    ("${SITE_FRAME:${loader.path:siteA}}", False),
    ("${D144_OPTION:default}", False),
    ("#{systemProperties['loader.path'] ?: 'siteA'}", False),
)


def compare_inputs(socket, image, jar, config, mounts):
    # Give the very same values to Python and to Boot via the active profile.
    # Only the disposable calculator sees the substitute file.
    _, names, properties = drain.check_inputs(config, drain.released_environment(config["Env"]), mounts)
    with tempfile.NamedTemporaryFile(dir=jar.parent) as profile:
        Path(profile.name).chmod(0o644)
        trial = [dict(m, Source=profile.name) if m["Destination"] == "/app/application-prod.properties"
                 else m for m in mounts]
        drain.need(trial != mounts, drain.CALCULATOR)
        for value, expected in CASES:
            profile.seek(0)
            profile.truncate()
            profile.write(("d144.check=" + value + "\n").encode())
            profile.flush()
            for check in (lambda: drain.check_placeholders(value, names, properties),
                          lambda: drain.calculate(socket, image, jar, config, trial, inputs_only=True)):
                try:
                    check()
                except drain.Held as error:
                    drain.need(not expected and str(error) == drain.MATERIALS, drain.CALCULATOR)
                else:
                    drain.need(expected, drain.CALCULATOR)


class Query:
    def psql(self, sql, *, observe, deadline):
        print(sql)


if __name__ == "__main__":
    if sys.argv[1] == "sql":
        drain.status(Query(), sys.argv[2], None)
    else:
        _, endpoint, name, image, jar, *source = sys.argv
        drain.need(endpoint.startswith("unix:///"), drain.CALCULATOR)
        socket = endpoint.removeprefix("unix://")
        engine = drain.Docker({"dockerSocket": socket})
        doc = engine.inspect(name)
        drain.need(doc["Image"] == image, drain.CALCULATOR)
        path = Path(jar)
        pin = hashlib.sha256(path.read_bytes()).hexdigest()
        config, mounts = doc["Config"], doc["Mounts"]
        origin, mirror = doc, None
        if len(source) == 2:
            base, manifest = source
            origin = engine.inspect(base)
            drain.need(origin["Image"] == image, drain.CALCULATOR)
            mirror = dict(snapshotDirectory="/switch/mirror", manifestSha256=manifest)
        expected, _ = row_environment(origin["Config"]["Env"], drain.need, origin=origin, mirror=mirror)
        drain.need(config["Env"] == expected and not any(e.startswith("OUF_SEM_DB_PASSWORD=") for e in expected),
                   drain.MATERIALS)
        sha = drain.materials(config, mounts, image, pin)
        if mirror is None:
            old, = source
            drain.calculate(socket, old, path, dict(config, Image=old), mounts, inputs_only=True)
            compare_inputs(socket, image, path, config, mounts)
        local = drain.calculate(socket, image, path, config, mounts)
        drain.need(drain.materials(config, mounts, image, pin) == sha, drain.MATERIALS)
        print(json.dumps(dict(cid=doc["Id"], image=image, harnessSha256=pin,
                              materialsSha256=sha, localConfigurationDigest=local)))

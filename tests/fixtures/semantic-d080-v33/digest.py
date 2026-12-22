"""Hosted D-080 adapter. Invoke the installed A2 code against disposable fixture inputs."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from urllib.parse import quote

import semantic_discovery_drain as drain
from semantic_t2_install_books import row_environment


RESERVED_KEYS = ("java.d144", "jdk.d144", "sun.d144", "user.d144", "os.d144", "file.d144",
                 "line.d144", "path.d144", "loader.d144", "spring.boot.loader.d144")
PROFILE_KEYS = {"d144.active", "d144.option", *RESERVED_KEYS}
CASES = (
    ("${SITE_FRAME} ${spring.application.name} ${d144.active} ${OUF_SEM_DB_PASSWORD} "
     "${OUF_SEM_ROW_MODEL_CSV_KEY_FILE:} ${SITE_FRAME:${OTHER_FRAME:fallback}}", True),
    ("${SITE_FRAME:${d144.absent:default}}", False),
    ("${d144.option}", False),
    *(("${" + key + ":default}", False) for key in RESERVED_KEYS),
    ("${SITE_FRAME:${loader.path:siteA}}", False),
    ("${D144_OPTION:default}", False),
    ("#{systemProperties['loader.path'] ?: 'siteA'}", False),
)


def compare_inputs(socket, image, jar, config, mounts):
    # Give the very same values to Python and to Boot via the active profile.
    # Only the disposable calculator sees the substitute file.
    _, names, properties = drain.check_inputs(config, drain.released_environment(config["Env"]), mounts)
    # Python's test oracle. Boot must find the first key in the original image itself.
    names.update({"spring.application.name", *PROFILE_KEYS})
    definitions = "".join(key + "=fixture\n" for key in sorted(PROFILE_KEYS))
    with tempfile.NamedTemporaryFile(dir=jar.parent) as profile:
        Path(profile.name).chmod(0o644)
        trial = [dict(m, Source=profile.name) if m["Destination"] == "/app/application-prod.properties"
                 else m for m in mounts]
        drain.need(trial != mounts, drain.CALCULATOR)
        for value, expected in CASES:
            profile.seek(0)
            profile.truncate()
            profile.write(("d144.check=" + value + "\n" + definitions).encode())
            profile.flush()
            for check in (lambda: drain.check_placeholders(value, names, properties),
                          lambda: drain.calculate(socket, image, jar, config, trial, inputs_only=True)):
                try:
                    check()
                except drain.Held as error:
                    drain.need(not expected and str(error) == drain.MATERIALS, drain.CALCULATOR)
                else:
                    drain.need(expected, drain.CALCULATOR)


def control_frame(engine, name, image, source):
    drain.need(len(source) in (1, 2), drain.CALCULATOR)
    mirror = None
    if len(source) == 2:
        base, manifest = source
        mirror = dict(enabled=True, snapshotDirectory="/switch/mirror", manifestSha256=manifest)
    else:
        base = name
    origin = engine.inspect(base)
    drain.need(origin["Image"] == image and origin["State"]["Status"] == "created", drain.CALCULATOR)
    env = origin["Config"]["Env"]
    expected, _ = row_environment(env, drain.need, origin=origin, mirror=mirror)
    switches = {"OUF_ONTOPIA_MIRROR_ENABLED", "OUF_SEM_ROW_MODEL_ENABLED",
                "OUF_SEM_ROW_MODEL_REMOTE_ENABLED", "OUF_SEM_ROW_MODEL_V2_ENABLED"}
    drain.need(all(key + "=false" in env for key in switches), drain.MATERIALS)
    drain.need(not any(e.startswith("OUF_SEM_DB_PASSWORD=") for e in expected), drain.MATERIALS)
    doc = origin
    if mirror:
        # Two independent 'docker create -e ...' calls can send different ENV orders.
        # Keep the CLI origin's order and check the four changes independently of A2.
        changes = {key + "=false": key + "=true" for key in switches}
        enabled = [changes.get(e, e) for e in env]
        drain.need(enabled == expected, drain.MATERIALS)
        host = origin["HostConfig"]
        request = dict(Image=image, Env=enabled, HostConfig=dict(Binds=host["Binds"], NetworkMode=host["NetworkMode"]))
        created = engine.api("POST", "/containers/create?name=" + quote(name, safe=""), request)
        doc = engine.inspect(name)
        drain.need(not created.get("Warnings") and doc["Id"] == created["Id"] and doc["Image"] == image
                   and doc["State"]["Status"] == "created", drain.CALCULATOR)
    drain.need(doc["Config"]["Env"] == expected, drain.MATERIALS)
    return doc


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
        doc = control_frame(engine, name, image, source)
        path = Path(jar)
        pin = hashlib.sha256(path.read_bytes()).hexdigest()
        config, mounts = doc["Config"], doc["Mounts"]
        sha = drain.materials(config, mounts, image, pin)
        if len(source) == 1:
            old, = source
            drain.calculate(socket, old, path, dict(config, Image=old), mounts, inputs_only=True)
            compare_inputs(socket, image, path, config, mounts)
        local = drain.calculate(socket, image, path, config, mounts)
        drain.need(drain.materials(config, mounts, image, pin) == sha, drain.MATERIALS)
        print(json.dumps(dict(cid=doc["Id"], image=image, harnessSha256=pin,
                              materialsSha256=sha, localConfigurationDigest=local)))

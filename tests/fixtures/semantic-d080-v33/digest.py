"""Hosted D-080 adapter. Invoke the installed A2 code against disposable fixture inputs."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from urllib.parse import quote

import semantic_discovery_drain as drain
from semantic_t2_install_books import ROW_FIELDS, row_environment, row_mounts, row_profile, row_target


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


def projection(origin, site, image):
    flags = row_profile({"semantic": site}, drain.need, projection=True)
    return row_target(origin, image, flags, site["ontopia"], site["additions"], drain.need)[0]


def fixture_profile(origin, image, pin, switch, classes, endpoint, manifest):
    # The disposable site supplies paths and values. Compute the per-bind pins
    # once on the projected worker and reuse this exact declaration for both CIDs.
    callback = endpoint + "/api/internal/v2/onboarding/row-model"
    env = dict(OUF_SEM_ROW_MODEL_TENANT="tenant-a", OUF_SEM_ROW_MODEL_ONBOARDING_CLIENT="onboarding-fixture",
               OUF_SEM_ROW_MODEL_RELEASE_FILE="/switch/release", OUF_SEM_ROW_MODEL_CATALOG_FILE="/switch/catalog",
               OUF_SEM_ROW_MODEL_ATTEST_URI=callback + "/attest", OUF_SEM_ROW_MODEL_INVALIDATE_URI=callback + "/catalog-changed",
               OUF_SEM_ROW_MODEL_TOKEN_ENDPOINT=endpoint + "/token", OUF_SEM_ROW_MODEL_CLIENT_ID="semantic-ci",
               OUF_SEM_ROW_MODEL_CLIENT_SECRET_FILE="/fixture/provider", OUF_SEM_ROW_MODEL_CSV_KEY_FILE="/switch/csv.key",
               OUF_SEMANTIC_ROWMODEL_SOURCES_0_UNITREF="table:0", JDK_JAVA_OPTIONS="@/switch/client.args")
    if image != origin["Image"]:
        del env["OUF_SEMANTIC_ROWMODEL_SOURCES_0_UNITREF"]
    mounts = [dict(source=src, target=dest, readOnly=True) for src, dest in
              ((switch, "/switch"), (classes, "/migration"))]
    site = dict(rowModel=dict.fromkeys(ROW_FIELDS, True),
                ontopia=dict(enabled=True, snapshotDirectory="/switch/mirror", manifestSha256=manifest),
                additions=dict(env=env, mounts=mounts))
    # No container is created during the calculation of the declaration.
    _, bindings = row_mounts(origin, site["additions"], drain.need)
    projected, _ = row_environment(origin["Config"]["Env"], drain.need, origin=dict(origin, Mounts=bindings), flags=site["rowModel"],
                                   mirror=site["ontopia"], additions=dict(env=env, mounts=[]))
    config = dict(origin["Config"], Image=image, Env=projected)
    inputs = drain.material_frame(config, bindings, image, pin, pending=set())
    for item in mounts:
        item["sha256"] = inputs["contents"][item["target"]]
    return site


def control_frame(engine, name, image, source, pin=None):
    drain.need(len(source) in (1, 2), drain.CALCULATOR)
    base, site = source if len(source) == 2 else (name, None)
    origin = engine.inspect(base)
    drain.need((site is not None or origin["Image"] == image) and origin["State"]["Status"] == "created",
               drain.CALCULATOR)
    env = origin["Config"]["Env"]
    switches = {"OUF_ONTOPIA_MIRROR_ENABLED", "OUF_SEM_ROW_MODEL_ENABLED",
                "OUF_SEM_ROW_MODEL_REMOTE_ENABLED", "OUF_SEM_ROW_MODEL_V2_ENABLED"}
    drain.need(all(key + "=false" in env for key in switches), drain.MATERIALS)
    drain.need(not any(e.startswith("OUF_SEM_DB_PASSWORD=") for e in env), drain.MATERIALS)
    if site is None:
        row_environment(env, drain.need, origin=origin)
        return origin
    expected = projection(origin, site, image)
    config, mounts = expected["Config"], expected["Mounts"]
    inputs = drain.material_frame(config, mounts, image, pin, pending=set())
    drain.check_added_materials(site, inputs)
    host = expected["HostConfig"]
    request = dict(Image=image, Env=config["Env"], HostConfig=dict(Binds=host["Binds"], NetworkMode=host["NetworkMode"]))
    created = engine.api("POST", "/containers/create?name=" + quote(name, safe=""), request)
    doc = engine.inspect(name)
    drain.need(not created.get("Warnings") and doc["Id"] == created["Id"] and doc["Image"] == image
               and doc["State"]["Status"] == "created", drain.CALCULATOR)
    drain.need(doc["Config"]["Env"] == config["Env"] and doc["HostConfig"]["Binds"] == host["Binds"]
               and sorted(doc["Mounts"], key=lambda m: m["Destination"]) == inputs["frame"]["Mounts"], drain.MATERIALS)
    drain.materials(doc["Config"], doc["Mounts"], image, pin, expected=drain.digest(inputs))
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
        path = Path(jar)
        pin = hashlib.sha256(path.read_bytes()).hexdigest()
        proof = {}
        if len(source) > 1:
            control, base, candidate, *values = source
            origin = engine.inspect(base)
            drain.need(engine.inspect(control)["Image"] == origin["Image"], drain.CALCULATOR)
            site = fixture_profile(origin, image, pin, *values)
            worker = control_frame(engine, candidate, image, [base, site], pin)
            proof["projection"] = dict(profileSha256=drain.digest(site), sourceCid=origin["Id"], targetCid=worker["Id"],
                targetMaterialsSha256=drain.materials(worker["Config"], worker["Mounts"], image, pin))
            source = [control, site]
        doc = control_frame(engine, name, image, source, pin)
        config, mounts = doc["Config"], doc["Mounts"]
        sha = drain.materials(config, mounts, image, pin)
        if len(source) == 1:
            old, = source
            drain.calculate(socket, old, path, dict(config, Image=old), mounts, inputs_only=True)
            compare_inputs(socket, image, path, config, mounts)
        local = drain.calculate(socket, image, path, config, mounts)
        drain.need(drain.materials(config, mounts, image, pin) == sha, drain.MATERIALS)
        print(json.dumps(dict(cid=doc["Id"], image=image, harnessSha256=pin,
                              materialsSha256=sha, localConfigurationDigest=local, **proof)))

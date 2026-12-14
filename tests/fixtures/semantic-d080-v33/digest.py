"""Hosted D-080 adapter. Invoke the installed A2 code against disposable fixture inputs."""
import hashlib
import json
from pathlib import Path
import sys

import semantic_discovery_drain as drain


class Query:
    def psql(self, sql, *, observe, deadline):
        print(sql)


if __name__ == "__main__":
    if sys.argv[1] == "sql":
        drain.status(Query(), sys.argv[2], None)
    else:
        _, endpoint, name, image, jar = sys.argv
        drain.need(endpoint.startswith("unix:///"), drain.CALCULATOR)
        socket = endpoint.removeprefix("unix://")
        doc = drain.Docker({"dockerSocket": socket}).inspect(name)
        drain.need(doc["Image"] == image, drain.CALCULATOR)
        path = Path(jar)
        pin = hashlib.sha256(path.read_bytes()).hexdigest()
        config, mounts = doc["Config"], doc["Mounts"]
        sha = drain.materials(config, mounts, image, pin)
        local = drain.calculate(socket, image, path, config, mounts)
        drain.need(drain.materials(config, mounts, image, pin) == sha, drain.MATERIALS)
        print(json.dumps(dict(cid=doc["Id"], image=image, harnessSha256=pin,
                              materialsSha256=sha, localConfigurationDigest=local)))

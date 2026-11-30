"""Serve the D-107 quota plugins on a synthetic southbound APISIX."""

from http.client import HTTPConnection
import time

from d107_qualification_profile import PROFILE
from tools.semantic_provider_routes import custody as C, quota_migration as M, routes as R


def apisix_config(port, plugins, *, bind=None):
    listener = port if bind is None else [{"ip": bind, "port": port}]
    return R.canonical({
        "apisix": {"node_listen": listener, "enable_admin": False, "enable_control": False,
                   "ssl": {"enable": False}},
        "nginx_config": {"user": PROFILE["apisixWorker"], "worker_processes": 1},
        "deployment": {"role": "data_plane", "role_data_plane": {"config_provider": "yaml"}},
        "plugins": plugins,
    })


def runtime_mounts(root, raw, upstream, *, candidate):
    routes = R.parse_routes(raw)["routes"]
    for route in routes:
        # The mounted original is retained separately for byte comparison.
        # Use the exact rate plugin with a synthetic upstream and no IAM.
        source = route["plugins"]
        plugins = {"proxy-rewrite": {"uri": "/ready"}}
        if candidate:
            quota = source["serverless-post-function"]
            plugins["serverless-post-function"] = {"phase": quota["phase"], "functions": quota["functions"][-1:]}
        else:
            plugins["limit-count"] = source["limit-count"]
        route["plugins"] = plugins
        route["upstream"] = {"type": "roundrobin", "scheme": "http",
                             "nodes": {f"{upstream}:{PROFILE['semanticPort']}": 1}}
    root.mkdir(mode=0o700)
    config, data = root / "config.yaml", root / "apisix.yaml"
    C.write_once(config, apisix_config(PROFILE["apisixPort"], sorted(plugins)), (0, 0, 0o444))
    C.write_once(data, R.canonical({"routes": routes}) + b"\n" + R.TRAILER, (0, 0, 0o444))
    return [M.mount(path, "/usr/local/apisix/conf/" + path.name) for path in (config, data)]


def request(host, port, method, path):
    connection = HTTPConnection(host, port, timeout=3)
    try:
        connection.request(method, path, body=b"SELECT * WHERE { ?s ?p ?o }" if method == "POST" else None)
        response = connection.getresponse()
        body = response.read()
        headers = {name.lower(): value for name, value in response.getheaders()}
        return response.status, body, headers
    finally:
        connection.close()


def await_probe(host, port, method, path):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            reply = request(host, port, method, path)
            if reply[0] == 200:
                return reply
        except OSError:
            pass
        time.sleep(0.2)
    raise AssertionError(f"southbound {method} did not reach the fixture Semantic provider")

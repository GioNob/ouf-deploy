"""Fixture edges for governed start and HTTPS smoke in the disposable guest."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import runpy
import ssl
import sys
from threading import Thread
from unittest.mock import patch


OPERATE = "operate-semantic-provider-r3.py"
DRIVER_BUDGET_SECONDS = 100
# The Engine replies and the subsequent readback each have their own deadline.
START_TIMEOUT_SECONDS = 35


def operate(script, args):
    from tools.semantic_provider_r3 import operate as r3, semantic_identity_v25 as identity
    from tools.semantic_lease_kernel_migration import boot_dispatcher as api

    def restore_plan(args, live):
        r3.VR.idle(live)
        raw = api.private(args.volatile_rootfs_result, args.volatile_rootfs_result_sha256)
        fixture = api.document(raw)
        api.need(all(row["cid"] == fixture["roles"][role]["containerId"]
                     for role, row in live["candidates"].items()), "VM_VOLATILE_CIDS")
        # The busybox image has neither the APISIX upper changes nor its evidence.
        return {"fixture": "busybox", "inputSha256": api.sha(raw)}

    def restore(args, before, plan, report, observe):
        api.need(restore_plan(args, before) == plan == restore_plan(args, observe()),
                 "VM_VOLATILE_STALE")

    api.need(args[args.index("--action") + 1] == "start", "VM_START_ACTION")
    sys.argv = [script, *args, "--timeout-seconds", str(START_TIMEOUT_SECONDS)]
    # Plain runc does not publish an epoch or lease. Keep native readback.
    with patch.object(r3.VR, "plan", restore_plan), patch.object(r3.VR, "apply", restore), \
            patch.object(identity, "semantic_observe", return_value=({"fixture": "semantic-peer"}, None)):
        runpy.run_path(script, run_name="__main__")


def driver(script, args):
    from tools.semantic_g3_window import cli
    from tools.semantic_g3_window.controllers import Commands

    run_bound = Commands.run_bound
    window = cli.Window
    reason = cli.reason

    def bounded_window(value, *, budget_seconds=None):
        budget = DRIVER_BUDGET_SECONDS if budget_seconds is None else min(DRIVER_BUDGET_SECONDS, budget_seconds)
        return window(value, budget_seconds=budget)

    def invoke(commands, ref, argv, **kwargs):
        if len(argv) > 3 and argv[:2] == ["-I", "-B"] and Path(argv[2]).name == OPERATE and "--action" in argv \
                and argv[argv.index("--action") + 1] == "start":
            argv = [*argv[:2], __file__, "operate", *argv[2:]]
        return run_bound(commands, ref, argv, **kwargs)

    def diagnose(error):
        if args[-2:] == ["plan", "preflight"] and isinstance(error, FileNotFoundError) and error.filename:
            print(f"VM_PREFLIGHT_MISSING_FILE {error.filename!r}", file=sys.stderr, flush=True)
        return reason(error)

    sys.argv = [script, *args]
    with patch.object(cli, "Window", bounded_window), patch.object(Commands, "run_bound", invoke), \
            patch.object(cli, "reason", diagnose):
        runpy.run_path(script, run_name="__main__")


@contextmanager
def smoke_endpoint(server, cert, key, credential, semantic, objects, check_live):
    from tools.semantic_lease_kernel_migration import boot_dispatcher as api

    calls = []

    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                api.need(self.path == "/mcp" and self.headers["Authorization"] == "Bearer " + credential,
                         "VM_SMOKE_REQUEST")
                check_live()
                size = int(self.headers["Content-Length"])
                api.need(0 < size <= 16384, "VM_SMOKE_REQUEST_SIZE")
                row = api.document(self.rfile.read(size))
                name = row["params"]["name"]
                params, result = {
                    "ouf.system.status": ({}, {"module": "MCP", "status": "HEALTHY",
                                              "partial": False, "actionRequired": False}),
                    "semantic.get": (semantic["arguments"], semantic["result"]),
                    "urban.object.search": ({"type": objects[0]["canonicalType"], "pageSize": 20},
                                            {"partial": False, "nextCursor": None, "items": objects}),
                }[name]
                api.need(row["method"] == "tools/call" and row["params"]["arguments"] == params,
                         "VM_SMOKE_ARGUMENTS")
                body = api.canonical({"jsonrpc": "2.0", "id": row["id"],
                                      "result": {"structuredContent": result}})
            except Exception:
                self.send_error(503)
                return
            calls.append(name)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(server, Fixture) as http:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        http.socket = context.wrap_socket(http.socket, server_side=True)
        worker = Thread(target=http.serve_forever, daemon=True)
        worker.start()
        try:
            yield calls
        finally:
            http.shutdown()
            worker.join()


if __name__ == "__main__":
    os.umask(0o077)
    mode, script, *args = sys.argv[1:]
    sys.path.insert(0, str(Path(script).parents[1]))
    {"operate": operate, "driver": driver}[mode](script, args)

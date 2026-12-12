"""D-131 inventory and routing denials, with native readers driven by fixtures."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools.analysis_mandate_deploy import activation_window, profile
from tools.analysis_mandate_deploy import authority_absence as evidence
from tools.analysis_mandate_deploy import authority_inventory as inventory
from tools.analysis_mandate_deploy import authority_routes as routing
from tools.analysis_mandate_deploy.startup_references import Startup


def docker_row(name, role):
    return {
        "Id": ("a" if name == "listener" else "b") * 64,
        "Name": "/" + name,
        "Path": "python",
        "Args": ["/app/entrypoint.py", role],
        "Image": "sha256:" + "c" * 64,
        "Config": {"Image": "gateway-authority-image", "Env": []},
        "State": {"Running": False, "Status": "exited"},
    }


def descriptor(row, role):
    return {"role": role, "imageId": row["Image"],
            "commandSha256": inventory.digest([row["Path"], *row["Args"]])}


def m8_row(index, name, *, image="ouf-mcp-server:fixture", env=(), parked=False):
    row = docker_row(name, "service")
    row.update(Id=f"{index:064x}", Mounts=[], RestartCount=0)
    row["Config"] = {"Image": image, "Env": list(env)}
    row["State"] = {"Running": not parked, "Restarting": False, "Status": "exited" if parked else "running",
                    "Pid": 0 if parked else 123, "StartedAt": "before", "FinishedAt": "after" if parked else ""}
    row["HostConfig"] = {"RestartPolicy": {"Name": "no" if parked else "unless-stopped"}}
    row["NetworkSettings"] = {"Networks": {} if parked else {"fixture-net": {}}}
    return row


class RetainedPredecessorTests(unittest.TestCase):
    def setUp(self):
        self.off = ["OUF_ANALYSIS_RUN_ENABLED=false"]
        self.batch = dict.fromkeys(profile.mcp({}, enabled=False), "fixture")
        self.on = self.off + [f"{key}={value}" for key, value in self.batch.items()]
        self.before_flag = m8_row(1, "mcp-retained-11e", parked=True)
        self.after_flag = m8_row(2, "mcp", env=self.off)
        self.before_opt_in = m8_row(2, "mcp-retained-15", env=self.off, parked=True)
        self.active = m8_row(3, "mcp", env=self.on)
        self.before_inverse = m8_row(3, "mcp-retained-19b", env=self.on, parked=True)
        self.closed = m8_row(4, "mcp", env=self.off)
        self.onboarding = m8_row(5, "onboarding", image="onboarding:fixture")
        self.onboarding_parked = m8_row(5, "onboarding-retained-19b", image="onboarding:fixture", parked=True)
        self.onboarding_closed = m8_row(6, "onboarding", image="onboarding:fixture")
        self.listener = m8_row(7, "listener", image="listener:fixture")
        self.listener["Args"][-1] = "analysis-batch"
        self.proxy = m8_row(8, "proxy", image="apisix:fixture")

    def node(self, rows, retained):
        return {
            "machineSha256": inventory.sha(b"fixture-machine"), "transport": None,
            "containers": {row["Name"][1:]: descriptor(row, inventory.role_for(row)) for row in rows},
            "retainedPredecessors": {row["Id"]: row["Name"][1:] for row in retained},
            "apisix": {"proxy": {"mode": "standalone", "configPath": "/usr/local/apisix/conf/config.yaml",
                                 "routesPath": "/usr/local/apisix/conf/apisix.yaml", "routingSha256": "a" * 64,
                                 "localRoutes": [], "externalTargets": {}}},
            "a2Profiles": ["/fixture/a2.json"], "startupPaths": [], "startupSha256": "b" * 64,
            "bundlePaths": ["/fixture/bundle"], "bundleSha256": inventory.digest([]),
        }

    def test_batch_env_checks_pass_after_11e_15_and_the_inverses(self):
        retained_off = [self.before_flag]
        retained_active = [*retained_off, self.before_opt_in]
        retained_closed = [*retained_active, self.before_inverse, self.onboarding_parked]
        self.assertEqual(len(self.batch), 9)

        def frame(service, onboarding, retained):
            rows = [service, onboarding, self.listener, self.proxy, *retained]
            return rows, self.node(rows, retained)

        precheck = frame(self.after_flag, self.onboarding, retained_off)
        active = frame(self.active, self.onboarding, retained_active)
        closed = frame(self.closed, self.onboarding_closed, retained_closed)
        plan = {"contract": evidence.PLAN, "profileSha256": "c" * 64, "lockFile": "/fixture/lock",
                "nodes": {"lab": active[1]}}
        publication = {key: f"/fixture/{key}" for key in
                       ("runner", "journal", "fragment", "bootRuleset", "effectiveProfile", "d080Receipt")}
        publication.update(dict.fromkeys(
            ("runnerSha256", "bindingsSha256", "closedProfileSha256", "d080ReceiptSha256"), "d" * 64))
        plan["publication"] = {**publication, "closedNodes": {"lab": closed[1]},
                               "writer": {"service": "fixture-writer", "systemIdentifier": "1", "databaseOid": "2"}}
        evidence.validate_plan(plan)
        for label, (rows, node), service, enabled in (
            ("11e", precheck, self.after_flag, False), ("15", active, self.active, True),
            ("19b", closed, self.closed, False),
        ):
            with self.subTest(frame=label), patch.object(sys, "platform", "linux"), \
                    patch.object(inventory.os, "geteuid", create=True, return_value=0), \
                    patch.object(inventory, "command", return_value=b"inactive"), \
                    patch.object(inventory, "read", return_value=b"fixture-machine"), \
                    patch.object(inventory, "container_inspects", return_value=rows), \
                    patch.object(inventory, "startup_inventory", return_value=("b" * 64, False)) as startup, \
                    patch.object(inventory, "live_processes", return_value=False), \
                    patch.object(inventory, "persistent_files", return_value=[]), \
                    patch.object(routing, "routing_inventory", return_value={"proxy": "a" * 64}):
                observed = evidence.observations({"nodes": {"lab": node}})
                evidence.check_live_mcp(observed, self.batch, enabled=enabled)
                self.assertEqual(observed["lab"]["mcp"].keys(), {service["Id"]})
                self.assertEqual(observed["lab"]["dockerSha256"], inventory.docker_generation(rows))
                self.assertEqual(startup.call_args.args[1], {row["Name"][1:]: row for row in rows})

        for change in ("undeclared", "role", "node", "prior-cid"):
            with self.subTest(change=change):
                candidate = deepcopy(closed[1])
                if change == "undeclared":
                    del candidate["retainedPredecessors"][self.onboarding_parked["Id"]]
                elif change == "role":
                    candidate["containers"]["onboarding"]["role"] = "mcp"
                elif change == "node":
                    candidate["machineSha256"] = "f" * 64
                else:
                    name = candidate["retainedPredecessors"].pop(self.before_flag["Id"])
                    candidate["retainedPredecessors"]["f" * 64] = name
                with self.assertRaisesRegex(inventory.Denied, "CLOSURE_TOPOLOGY"):
                    activation_window.validate({**plan["publication"], "closedNodes": {"lab": candidate}}, plan["nodes"])

    def test_custody_is_held_for_wrong_id_or_nonparked_state(self):
        retained = self.before_opt_in
        rows = [self.active, self.proxy, retained]
        node = self.node(rows, [retained])
        for change, reason in (
            ({"State": {"Status": "running", "Running": True}}, "RETAINED_PREDECESSOR_NOT_PARKED"),
            ({"State": {"Restarting": True}}, "RETAINED_PREDECESSOR_NOT_PARKED"),
            ({"State": {"Pid": 123}}, "RETAINED_PREDECESSOR_NOT_PARKED"),
            ({"NetworkSettings": {"Networks": {"fixture-net": {}}}}, "RETAINED_PREDECESSOR_NOT_PARKED"),
            ({"HostConfig": {"RestartPolicy": {"Name": "always"}}}, "RETAINED_PREDECESSOR_NOT_PARKED"),
            ({"Id": "f" * 64}, "RETAINED_PREDECESSOR_ID"),
            ({"Name": "/unexpected-custody"}, "CONTAINER_COVERAGE"),
            ({"Path": "unexpected-command"}, "CONTAINER_ROLE_OR_COMMAND"),
            ({"Image": "sha256:" + "f" * 64}, "CONTAINER_ROLE_OR_COMMAND"),
        ):
            with self.subTest(change=change):
                observed = retained | change
                if "State" in change:
                    observed["State"] = retained["State"] | change["State"]
                with self.assertRaisesRegex(inventory.Denied, reason):
                    inventory.inspect_inventory(node, [*rows[:-1], observed])
        del node["retainedPredecessors"]
        with self.assertRaisesRegex(inventory.Denied, "MCP_NOT_RUNNING"):
            inventory.inspect_inventory(node, rows)

    def test_retained_declaration_requires_full_cid_unique_name_and_eligible_role(self):
        rows = [self.before_flag, self.proxy]
        node = self.node(rows, [self.before_flag])
        for bad in ({"1": "mcp-retained-11e"}, {"1" * 64: "missing"}, {"1" * 64: "proxy"},
                    {"1" * 64: "mcp-retained-11e", "2" * 64: "mcp-retained-11e"}):
            with self.subTest(bad=bad), self.assertRaisesRegex(inventory.Denied, "RETAINED_PREDECESSORS"):
                evidence.validate_node({**node, "retainedPredecessors": bad})


class InventoryTests(unittest.TestCase):
    def test_docker_lists_and_inspects_every_container_including_stopped(self):
        listener = docker_row("listener", "analysis-batch")
        authority = docker_row("inactive", "authority")
        all_ids = "\n".join((listener["Id"], authority["Id"])).encode("ascii")
        with patch.object(inventory, "command", side_effect=[all_ids, json.dumps([listener, authority]).encode(),
                                                            all_ids]) as native:
            self.assertEqual(inventory.container_inspects(), [listener, authority])
        self.assertIn("--all", native.call_args_list[0].args)
        self.assertIn(authority["Id"], native.call_args_list[1].args)
        self.assertEqual(inventory.role_for(listener), "analysis-batch")
        self.assertEqual(inventory.role_for(authority), "authority")
        with self.assertRaisesRegex(inventory.Denied, "CONTAINER_COVERAGE"):
            inventory.inspect_inventory({"containers": {"listener": descriptor(listener, "analysis-batch")}},
                                        [listener, authority])

    def test_mcp_image_without_dispatch_flag_cannot_be_classified_as_another_service(self):
        row = docker_row("replica", "other")
        row["Config"]["Image"] = "ouf-mcp-server:fixture"
        node = {"containers": {"replica": descriptor(row, "other")}}
        with self.assertRaisesRegex(inventory.Denied, "CONTAINER_ROLE_OR_COMMAND"):
            inventory.inspect_inventory(node, [row])
        node["containers"]["replica"]["role"] = "mcp"
        with self.assertRaisesRegex(inventory.Denied, "MCP_RUN_NOT_DISABLED"):
            inventory.inspect_inventory(node, [row])

    def test_stopped_authority_requires_actual_config_and_is_present_even_if_disabled(self):
        row = docker_row("inactive", "authority")
        row["Config"]["Env"] = ["OUF_ANALYSIS_CONFIG=/runtime/authority.json"]
        node = {"containers": {"inactive": descriptor(row, "authority")}}
        config = b'{"dispatchEnabled":false}'
        with patch.object(inventory, "mounted", return_value=config) as mounted:
            _, _, authorities = inventory.inspect_inventory(node, [row])
        mounted.assert_called_once_with(row, "/runtime/authority.json", readonly=True, since_start=True)
        self.assertEqual(authorities, {row["Id"]: inventory.sha(config)})
        with self.assertRaisesRegex(inventory.Denied, "D091_PRESENT_OR_RESTARTABLE"):
            evidence.absence_rows({"lab": {"startupAuthority": False, "authority": authorities}})

    def test_inactive_systemd_unit_follows_wrapper_and_environment_file(self):
        service = "private-restart.service"
        with tempfile.TemporaryDirectory() as root:
            launcher, env, config = (Path(root) / name for name in ("launch.sh", "runtime.env", "settings"))
            launcher.write_text("#!/bin/sh\ntrue\n", encoding="utf-8")
            env.write_text(f"OUF_ANALYSIS_CONFIG={config.as_posix()}\n", encoding="utf-8")
            config.write_text('{"dispatchEnabled":false}', encoding="utf-8")

            def systemctl(*args, **kwargs):
                if "list-unit-files" in args:
                    return (service + " disabled disabled\n").encode()
                if "list-units" in args:
                    return b""
                self.assertEqual(args[-1], service)
                return (f"Id={service}\nLoadState=loaded\nNeedDaemonReload=no\n"
                        f"ExecStart={{ argv[]=sh {launcher.as_posix()} ; ignore_errors=no ; pid=0 }}\n"
                        f"EnvironmentFiles={env.as_posix()} (ignore_errors=no)\n").encode()

            with patch.object(inventory, "command", side_effect=systemctl), \
                    patch.object(inventory, "persistent_files", return_value=[]):
                _, restartable = inventory.startup_inventory({"startupPaths": [], "a2Profiles": []})
                self.assertTrue(restartable)
                launcher.unlink()
                with self.assertRaisesRegex(inventory.Denied, "STARTUP_REFERENCE_UNRESOLVED"):
                    inventory.startup_inventory({"startupPaths": [], "a2Profiles": []})

    def test_walks_a2_module_references_and_binds_an_indirect_profile_by_digest(self):
        with tempfile.TemporaryDirectory() as root:
            owner, module, config = (Path(root) / name for name in ("owner.json", "module.json", "settings"))
            owner.write_text('{"modules":{"listener":"module.json"}}', encoding="utf-8")
            module.write_text(json.dumps({"schema": "ouf.module-release.v1", "install": {
                "env": [{"name": "OUF_ANALYSIS_BATCH_PROFILE", "value": "/inside/settings"}],
                "binds": [{"source": "settings", "target": "/inside/settings"}]}}), encoding="utf-8")
            config.write_text('{"runtime":true}', encoding="utf-8")
            node = {"startupPaths": [], "a2Profiles": [owner.as_posix()]}
            with patch.object(inventory, "systemd", return_value=[]), \
                    patch.object(inventory, "persistent_files", return_value=[]):
                pin, detected = inventory.startup_inventory(node)
                self.assertFalse(detected)
                config.write_text('{"dispatchEnabled":false}', encoding="utf-8")
                new_pin, detected = inventory.startup_inventory(node)
                self.assertTrue(detected)
                self.assertNotEqual(new_pin, pin)
                module.unlink()
                with self.assertRaisesRegex(inventory.Denied, "STARTUP_REFERENCE_UNRESOLVED"):
                    inventory.startup_inventory(node)


    @unittest.skipUnless(importlib.util.find_spec("yaml"), "requires PyYAML")
    def test_compose_environment_requires_its_platform_profile_to_resolve(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            for declaration in ("{OUF_PLATFORM_PROFILE: missing.json}", "[OUF_PLATFORM_PROFILE=missing.json]",
                                "[OUF_PLATFORM_PROFILE]", "{OUF_PLATFORM_PROFILE: null}"):
                with self.subTest(declaration=declaration):
                    raw = (f"services:\n  listener:\n    working_dir: /{base.name}\n"
                           f"    environment: {declaration}\n").encode()
                    with self.assertRaisesRegex(inventory.Denied, "STARTUP_REFERENCE_UNRESOLVED"):
                        Startup({}, set()).compose(raw, base)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "requires PyYAML")
    def test_compose_resolves_platform_profile_through_service_binds(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            config = base / "settings"
            config.mkdir()
            profile = config / "platform.json"
            profile.write_bytes(b'{"schema":"ouf.module-release.v1"}')
            for environment, volumes in (
                ({"OUF_PLATFORM_PROFILE": "/config/platform.json"},
                 ["./settings/platform.json:/config/platform.json:ro"]),
                (["OUF_PLATFORM_PROFILE=platform.json"], ["./settings:/config:ro"]),
                ({"OUF_PLATFORM_PROFILE": "./platform.json"},
                 ["./shadowed:/config:ro", {"type": "bind", "source": "./settings/platform.json",
                                            "target": "/config/platform.json", "read_only": True}]),
            ):
                with self.subTest(environment=environment, volumes=volumes):
                    raw = json.dumps({"services": {"listener": {
                        "working_dir": "/config", "environment": environment, "volumes": volumes,
                    }}}).encode()
                    startup = Startup({}, set())
                    startup.compose(raw, base)
                    self.assertEqual(startup.files, {str(profile.resolve()): inventory.sha(profile.read_bytes())})

    def test_runtime_changes_are_held_before_any_observation_is_returned(self):
        row = docker_row("listener", "analysis-batch")
        node = {"machineSha256": inventory.sha(b"machine"), "startupSha256": "a" * 64,
                "bundleSha256": "b" * 64, "bundlePaths": [], "apisix": {}}
        with patch.object(sys, "platform", "linux"), patch.object(inventory.os, "geteuid", create=True, return_value=0), \
                patch.object(inventory, "read", return_value=b"machine"), \
                patch.object(inventory, "command", return_value=b"inactive"), \
                patch.object(inventory, "container_inspects", return_value=[row]), \
                patch.object(inventory, "inspect_inventory", return_value=({}, {}, {})), \
                patch.object(inventory, "startup_inventory", return_value=("a" * 64, False)), \
                patch.object(inventory, "live_processes", return_value=False), \
                patch.object(routing, "routing_inventory", return_value={}), \
                patch.object(inventory, "docker_generation", side_effect=["1", "2"]):
            with self.assertRaisesRegex(inventory.Denied, "DOCKER_DRIFT"):
                inventory.collect_node(node)


class RoutingTests(unittest.TestCase):
    def collections(self):
        return {key: [] for key in routing.COLLECTIONS}

    def test_service_and_upstream_reference_is_resolved_and_dns_is_checked(self):
        routes = self.collections()
        routes["routes"].append({"id": "public", "service_id": "service"})
        routes["services"].append({"id": "service", "upstream_id": "upstream"})
        routes["upstreams"].append({"id": "upstream", "nodes": {"listener.internal:443": 1}})
        available = {"listener.internal": {("listener", "address-fixture")}}
        with patch.object(routing, "verify_dns") as dns:
            self.assertRegex(routing.resolve_routes(routes, available, {"localRoutes": [], "externalTargets": {}}, {}),
                             r"^[0-9a-f]{64}$")
        dns.assert_called_once_with({}, "listener.internal", {"address-fixture"})

    def test_dangling_route_unknown_target_and_dynamic_upstream_deny(self):
        routes = self.collections()
        spec = {"localRoutes": [], "externalTargets": {}}
        for route, reason in (
            ({"id": "public", "service_id": "missing"}, "APISIX_MISSING_SERVICE"),
            ({"id": "public", "upstream_id": "missing"}, "APISIX_MISSING_UPSTREAM"),
            ({"id": "public", "upstream": {"nodes": {"unknown.internal:443": 1}}}, "APISIX_UNRESOLVED_UPSTREAM"),
            ({"id": "public", "upstream": {"discovery_type": "dns"}}, "APISIX_DYNAMIC_UPSTREAM"),
            ({"id": "public"}, "APISIX_ROUTE_UNRESOLVED"),
        ):
            with self.subTest(reason=reason):
                routes["routes"] = [route]
                with self.assertRaisesRegex(inventory.Denied, reason):
                    routing.resolve_routes(routes, {}, spec, {})

    def test_inherited_traffic_split_resolves_destinations_and_never_counts_as_local(self):
        routes = self.collections()
        routes["routes"].append({"id": "public", "service_id": "service", "plugin_config_id": "plugins"})
        routes["services"].append({"id": "service"})
        plugin = {"traffic-split": {"rules": [{"weighted_upstreams": [{"upstream_id": "split", "weight": 1}]}]}}
        routes["plugin_configs"].append({"id": "plugins", "plugins": plugin})
        routes["upstreams"].append({"id": "split", "nodes": {"listener.internal:443": 1}})
        available = {"listener.internal": {("listener", "address-fixture")}}
        spec = {"localRoutes": [], "externalTargets": {}}
        with patch.object(routing, "verify_dns") as dns:
            routing.resolve_routes(routes, available, spec, {})
            dns.assert_called_once()
            with self.assertRaisesRegex(inventory.Denied, "APISIX_ROUTE_UNRESOLVED"):
                routing.resolve_routes(routes, available, spec | {"localRoutes": ["routes/public"]}, {})
            routes["upstreams"].clear()
            with self.assertRaisesRegex(inventory.Denied, "APISIX_MISSING_UPSTREAM"):
                routing.resolve_routes(routes, available, spec, {})

    def test_unknown_plugin_cannot_make_a_route_appear_local(self):
        routes = self.collections()
        routes["routes"].append({"id": "local"})
        spec = {"localRoutes": ["routes/local"], "externalTargets": {}}
        for collection in ("routes", "global_rules", "consumers"):
            with self.subTest(collection=collection):
                row = {"id": "rule", "username": "rule", "plugins": {"serverless-pre-function": {}}}
                routes[collection].append(row)
                with self.assertRaisesRegex(inventory.Denied, "APISIX_FORWARDING_UNRESOLVED"):
                    routing.resolve_routes(routes, {}, spec, {})
                routes[collection].pop()

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "requires PyYAML")
    def test_yaml_failure_is_held_without_echoing_configuration(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO

        with patch.object(sys, "platform", "linux"), \
                patch.object(inventory.os, "geteuid", create=True, return_value=0), \
                patch.object(evidence, "private_path", side_effect=Path), \
                patch.object(evidence, "read", return_value=b"{}"), patch.object(evidence, "validate_node"), \
                patch.object(evidence, "collect_node", side_effect=lambda *a, **k:
                             routing.yaml_document(b"private-secret: [unclosed")), \
                redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            self.assertEqual(evidence.main(["--review-node", "fixture"]), 2)
        self.assertEqual(json.loads(out.getvalue()), {"status": "HELD", "reason": "APISIX_YAML_INVALID"})
        self.assertEqual(err.getvalue(), "")

    def test_unreachable_admin_or_truncated_routes_are_denied(self):
        proxy = {"State": {"Running": True, "Pid": 1}}
        spec = {"adminKeyFile": "/private/key", "adminPort": 9180}
        payload = {name: json.dumps({"list": [], "total": int(name == "routes")}) for name in routing.COLLECTIONS}
        with patch.object(routing, "private_path", side_effect=Path), \
                patch.object(routing, "read", return_value=b"fixture"), \
                patch.object(routing, "command", return_value=json.dumps(payload).encode()) as command:
            with self.assertRaisesRegex(inventory.Denied, "APISIX_INCOMPLETE_LIST"):
                routing.admin_collections(spec, proxy)
            command.side_effect = subprocess.TimeoutExpired("private", 1)
            with self.assertRaises(subprocess.TimeoutExpired):
                routing.admin_collections(spec, proxy)


if __name__ == "__main__":
    unittest.main()

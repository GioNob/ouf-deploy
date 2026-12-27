"""Explicit Linux lab. Retains both stores and containers, including on failure."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.storage import generation as g


def fixture(base, name, ip, image, jdk, previous):
    modules = dict(onboarding=11001, udp=11002, ingestion=11003, semantic=11004, mcp=11005)
    spaces = {k: {"name": k, "target": target} for k, target in
              dict(journal="/stato/giornale", authority="/stato/autorita",
                   index="/stato/indice", exports="/tmp").items()}
    for module in modules:
        for kind in ("tokens", "config"):
            spaces[module + "." + kind] = {"name": module + "-" + kind, "target": "/" + kind}
    clients = {}
    for role in g.ROLES:
        files = ([("OUF_ONBOARDING_STAGING_ACCESS_KEY_FILE", "access-key"),
                  ("OUF_ONBOARDING_STAGING_SECRET_KEY_FILE", "secret-key")] if role == "onboarding"
                 else [("AWS_SHARED_CREDENTIALS_FILE", "credentials")])
        clients[role] = dict(jdk, name=name + "-" + role, uid=modules[role], destination="/storage",
                             bucket=name + "-" + role, knownKey="health/" + name + "/" + role,
                             credentialFormat="split" if role == "onboarding" else "aws-ini",
                             credentialFiles=[dict(env=k, file=v) for k, v in files],
                             truststore="truststore.p12", application="StorageClient")
    server = dict(name=name, image=image, uid=10001, destination="/config", tlsDir="tls")
    renewal = dict(schema="ouf.seaweedfs.cert-renewal.site.v1", host=name + ".test", port=9002,
                   network=base.name, region="us-east-1", server=server, clients=clients,
                   caCommonName=name + " CA", leafDays=2, leafThresholdDays=1, caDays=365, caThresholdDays=60)
    return dict(generation=name, root=str(base / name), previous=previous, modules=modules, spaces=spaces, renewSeconds=3600,
                renewal=renewal, ip=ip, advertiseIp="127.0.0.1", bindIp="0.0.0.0", dataDir="volume",
                configDir="weed-config", dataTarget="/data", tmpTarget="/tmp", memoryBytes=1 << 30,
                tmpBytes=64 << 20, pids=256, cpus=2, timeout=10, volumeMB=32, maxVolumes=128,
                volume=18082, master=19332, filer=18882, clientDirs={r: r + "-s3" for r in g.ROLES},
                identities={r: name + "-" + r for r in (*g.ROLES, "bootstrap")},
                prefixes=dict(onboarding="managed-files/", udp=""), writeProbe="write-test", deniedProbe="denied")


def inventory(cfg):
    data = cfg["renewal"]
    return dict(names=[data["server"]["name"], *(r["name"] for r in data["clients"].values())],
                generation=cfg["generation"], paths=[cfg["root"]], hosts=[data["host"]], ips=[cfg["ip"]],
                buckets=[row["bucket"] for row in data["clients"].values()],
                identities=list(cfg["identities"].values()))


def ready(cfg):
    for _ in range(90):
        result = g.run(cfg)
        if result["status"] == "READY":
            iam = json.loads((g.site.SERVER["source"] / "s3.json").read_bytes())
            for entry, row in zip(iam["identities"], g.site.CLIENTS, strict=True):
                key = cfg["prefixes"][row["label"]] + cfg["writeProbe"]
                reply = g.request(cfg, g.credentials(entry), "GET", row["bucket"], key)
                g.check(reply == (200, g.probe(cfg["generation"], row["label"])), "WRITE_NOT_RETAINED")
            return result["cid"]
        g.check(result["status"] == "RETRY", result["reason"])
        time.sleep(2)
    raise RuntimeError(result["reason"])


def jdk_profile(image, home, base):
    row = dict(image=image, java=home + "/bin/java", keytool=home + "/bin/keytool",
               cacerts=home + "/lib/security/cacerts", label="lab")
    for field in ("keytool", "cacerts"):
        row[field + "Sha256"] = g.docker("run", "--pull=never", "--rm", "--network=none",
                                         "--entrypoint", "sha256sum", image, row[field]).split()[0]
    work = base / "jdk"
    work.mkdir()
    raw = g.stores.keytool(row, work, "-list", "-rfc", "-keystore", row["cacerts"],
                           "-storetype", "PKCS12", "-storepass", g.stores.PASSWORD)
    row["trustedEntries"] = len(g.stores.listed(raw))
    del row["label"]
    return row


def start_clients(base, cfg):
    classes = base / "classes"
    classes.mkdir()
    source = classes / "StorageClient.java"
    source.write_text('class StorageClient { public static void main(String[] args) throws Exception {'
                      'System.out.println("Started StorageClient"); Thread.sleep(Long.MAX_VALUE); }}')
    subprocess.run(["javac", "--release", "8", str(source)], check=True)
    classes.chmod(0o755)
    (classes / "StorageClient.class").chmod(0o444)
    ids = []
    for row in g.site.CLIENTS:
        env = []
        for key, file in row["credentialFiles"]:
            env.extend(["--env", key + "=" + row["destination"] + "/" + file])
        opts = ("-Djavax.net.ssl.trustStore=" + row["trust"] +
                " -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=changeit")
        ids.append(g.docker("run", "-d", "--pull=never", "--name", row["name"], "--network", base.name,
                            "--user", "{uid}:{uid}".format(**row), "--read-only", "--tmpfs", "/tmp:mode=1777",
                            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--env", "JAVA_TOOL_OPTIONS=" + opts,
                            *env, "--mount", f"type=bind,src={classes},dst=/classes,readonly",
                            "--mount", f"type=bind,src={row['source']},dst={row['destination']},readonly",
                            "--entrypoint", row["java"], row["image"], "-cp", "/classes", "StorageClient"))
    return ids


def rotate(root):
    # The real two-day leaf is due under a normal 30/10 policy. No clock or TLS override.
    profile = json.loads((root / "site.json").read_bytes())
    profile.update(leafDays=30, leafThresholdDays=10)
    path = root / "lab-renew.json"
    g.publish(path, g.encode(profile))
    import main as job
    job.STATE = root / "state"
    sys.argv = ["renew", "--config", str(path)]
    g.check(job.main() == 0, "RENEWAL_FAILED")
    status = json.loads((job.STATE / "status.json").read_bytes())
    g.check(status["status"] == "RINNOVATO" and
            status["observedBefore"]["leafSha256"] != status["served"]["leafSha256"], "LEAF_UNCHANGED")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True, help="Local qualified SeaweedFS image")
    parser.add_argument("--jdk", required=True, help="Local JDK with sha256sum and regular cacerts")
    parser.add_argument("--java-home", default="/opt/java/openjdk")
    parser.add_argument("--parent", type=Path, default=Path("/var/lib"))
    args = parser.parse_args()
    os.umask(0o077)
    g.check(os.geteuid() == 0, "ROOT_REQUIRED")
    g.site.secure_directory(args.parent)
    base = args.parent / ("storage-" + uuid.uuid4().hex[:12])
    base.mkdir()
    print("Retained lab", base, flush=True)
    image, java = (g.docker("image", "inspect", "--format", "{{.Id}}", ref) for ref in (args.image, args.jdk))
    jdk = jdk_profile(java, args.java_home, base)
    g.docker("network", "create", "--internal", base.name)
    subnet = g.docker("network", "inspect", "--format", "{{(index .IPAM.Config 0).Subnet}}", base.name)
    # Fixed addresses need an explicitly configured subnet, as on a real site.
    g.docker("network", "rm", base.name)
    g.docker("network", "create", "--internal", "--subnet", subnet, base.name)
    network = ipaddress.ip_network(subnet)
    previous = dict(paths=[str(base / "unused")], hosts=["unused"], names=["unused"], ips=["192.0.2.1"],
                    buckets=["unused"], identities=["unused"], generation="unused")
    old = fixture(base, base.name + "-a", str(network[10]), image, jdk, previous)
    new = fixture(base, base.name + "-b", str(network[11]), image, jdk, inventory(old))
    for cfg in (old, new):
        g.publish(base / (cfg["generation"] + ".json"), g.encode(cfg))
    first = ready(old)
    old_ca = g.site.TARGETS["ca.pem"][0].read_bytes()
    old_iam = json.loads((g.site.SERVER["source"] / "s3.json").read_bytes())
    second = ready(new)
    g.check(first != second and old_ca != g.site.TARGETS["ca.pem"][0].read_bytes(), "SHARED_SERVER")
    for entry, row in zip(old_iam["identities"], g.site.CLIENTS, strict=True):
        g.check(g.request(new, g.credentials(entry), "GET", row["bucket"], row["knownKey"])[0] == 403,
                "OLD_IDENTITY_ACCEPTED")
    g.docker("stop", first)
    g.docker("restart", second)
    g.check(ready(new) == second, "NEW_CID_CHANGED")
    new_iam = json.loads((g.site.SERVER["source"] / "s3.json").read_bytes())
    clients = start_clients(base, new)
    for _ in range(30):
        if all(g.docker("top", cid, "-o", "pid,comm").split()[-1] == "java" for cid in clients):
            break
        time.sleep(1)
    rotate(Path(new["root"]))
    g.check(ready(new) == second, "NEW_STATE_LOST")
    g.docker("stop", *clients, second)
    g.check(ready(old) == first and old_ca == g.site.TARGETS["ca.pem"][0].read_bytes(), "RETURN_FAILED")
    for entry, row in zip(new_iam["identities"], g.site.CLIENTS, strict=True):
        g.check(g.request(old, g.credentials(entry), "GET", row["bucket"], row["knownKey"])[0] == 403,
                "NEW_IDENTITY_ACCEPTED")
    print("PASS isolated stores, permissions, restart, JSSE rotation and return", base)


if __name__ == "__main__":
    main()

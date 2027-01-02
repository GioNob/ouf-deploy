"""Servizi locali della generazione D-213. La pubblicazione delle rotte spetta ad A2."""
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import time
from urllib.parse import urlsplit

from scripts.a5.machine import require
from tools.analysis_mandate_deploy import clock
from tools.cert_autorenew import runtime
from tools.module_release.contract import digest, matches
from tools.row_model_profiles import load
from tools.site_profile import access, authorization_step, foundation as base
from tools.platform_restart import profile


READY_SECONDS = 60


def ready(action, *, retry=(TimeoutError,)):
    """Wait here for a service just started. Leaving the step costs its whole replay."""
    deadline = time.monotonic() + READY_SECONDS
    while True:
        try:
            return action()
        except retry as exc:
            after = getattr(exc, "retry_after", None)
            pause = 1 if after is None else authorization_step.delay(after, time.time())
            if time.monotonic() + pause > deadline:
                raise
            time.sleep(pause)


def request(address, port, path, context=None, hostname=None, method="GET"):
    try:
        with socket.create_connection((address, port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) if context else raw as channel:
                host = hostname or address
                media = "Content-Type: application/json\r\n" if method == "POST" else ""
                channel.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\n{media}Content-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii"))
                with http.client.HTTPResponse(channel) as response:
                    response.begin()
                    authorization_step.http_result(response.status, response.getheader("Retry-After"))
                    return response.status, response.read(1 << 20)
    except (ssl.SSLCertVerificationError, TimeoutError):
        raise
    except (OSError, http.client.HTTPException):
        raise TimeoutError from None


def issuer_key(site, ip):
    issuer = access.origins(site)["issuer"]
    context = ssl.create_default_context(cafile=site["access"]["certificates"]["iam"]["chain"])
    def get(url):
        code, data = request(ip, site["iamPort"], urlsplit(url).path, context, site["iamHost"])
        if code != 200:
            raise TimeoutError
        return json.loads(data)
    discovery = get(issuer+"/.well-known/openid-configuration")
    keys = issuer+"/protocol/openid-connect/certs"
    require(discovery["issuer"] == issuer and discovery["jwks_uri"] == keys, "Verificare issuer e JWKS IAM")
    # Discovery pins the endpoint. The signed catalog grant selects the key,
    # including at bootstrap, under the same lock as subsequent renewals.
    return keys


def ingress(host, role, ip, port):
    # The A5 bridges are internal. Publish only the selected TLS socket on the uplink.
    from scripts.a5.services import UNITS, install_units, enabled
    address = ipaddress.ip_interface(host.c["address"]).ip
    unit = "ouf-"+host.c["generation"]+"-"+role
    install_units({
        UNITS/(unit+".socket"): ("[Unit]\nDescription=Ingresso TLS OUF\n"
            f"[Socket]\nFreeBind=yes\nListenStream={address}:{port}\n[Install]\nWantedBy=sockets.target\n").encode(),
        UNITS/(unit+".service"): (f"[Unit]\nAfter=docker.service\n[Service]\nDynamicUser=yes\n"
            f"NoNewPrivileges=yes\nExecStart=/usr/lib/systemd/systemd-socket-proxyd {ip}:{port}\n").encode()})
    enabled(unit+".socket")


def service_label(plan, role, args):
    return digest([plan, role, args])


class Services:
    def __init__(self, host):
        self.h = host
        self.docker = host.docker
        self.s = host.site
        self.a = self.s["access"]
        self.ips = host.cfg["addresses"]
        self.images = host.cfg["images"]
        self.net = host.c["network"]
        self.gen = host.c["generation"]
        self.store = self.s["recovery"]["etcd"]
        self.root, self.work = host.root, host.work

    def expose(self, role, ip, port):
        ingress(self.h, role, ip, port)

    def start(self, role, args, image, expected):
        memory = int(args[args.index("--memory")+1])
        name = self.store["name"] if role == "etcd" else self.gen+"-"+role
        label = "ouf.a5.services="+service_label(self.h.plan, role, args)
        cid = base.container(self.docker, label, name, args, start=False, expected=expected, role=role)
        network = args[args.index("--network")+1]
        address = args[args.index("--ip")+1]
        aliases = {args[i+1] for i,v in enumerate(args) if v == "--network-alias"}
        fields = ["Id","Name","Image","HostConfig.RestartPolicy.Name","HostConfig",
                  "NetworkSettings.Networks","State.Running","HostConfig.PortBindings"]
        fmt = "["+",".join("{{json ."+k+"}}" for k in fields)+"]"
        def inspect(attach=True):
            ident, actual, source, policy, host, nets, running, ports = json.loads(
                self.docker("inspect","--type","container","-f",fmt,cid))
            base.protections.verify(role, memory, host)
            require((ident, actual, source, policy) == (cid, "/"+name, image, "no")
                    and not ports, "Controllare identità e limiti di "+role)
            if role in ("gateway", "public"):
                mounts = json.loads(self.docker("inspect", "-f", "{{json .Mounts}}", cid))
                base.verify_apisix(self.root/role, image, mounts)
                base.verify_meaning_mount(self.s, role, mounts)
                if role == "gateway":
                    profile.wait_mount(role, str(self.work/"oidc-waits"), mounts)
            wanted = {network, self.store["network"]} if role == "gateway" else {network}
            if attach and role == "gateway" and set(nets) == {network} and not running:
                self.docker("network","connect",self.store["network"],cid)
                return inspect(False)
            require(nets.keys() == wanted and all(not running or nets[k]["NetworkID"] == self.h.machine_done["reti"][k]
                    for k in wanted), "Reti diverse per "+role)
            peer = nets[network]
            require(peer["IPAMConfig"]["IPv4Address"] == address and aliases <= set(peer["Aliases"] or [])
                    and (not running or peer["IPAddress"] == address), "Indirizzo o alias cambiato per "+role)
            return running
        if not inspect():
            code = self.docker("inspect","--type","container","-f","{{.State.Status}} {{.State.ExitCode}}",cid)
            if matches("exited [1-9][0-9]*", code):
                print("Servizio",role,"spento con codice",code.split()[1]+". Lo riaccendo. Motivo in: docker logs",name,flush=True)
            self.docker("start",cid)
            if not inspect():
                raise TimeoutError
        return cid

    def data(self, role, uid):
        path = self.work/(role+"-data")
        path.mkdir(mode=0o700, exist_ok=True)
        require(not path.is_symlink() and path.is_dir() and path.stat().st_uid in (0,uid),
                "Controllare il volume persistente "+role)
        os.chown(path,uid,uid)
        return path

    def realm(self, callback):
        clients = self.root/"clients"
        return base.realm(self.s, self.h.draft, lambda k:(clients/k).read_text(), callback, sample_users=False)

    def iam(self, expected):
        ip, opt = self.ips["iam"], self.h.cfg["iam"]
        if self.h.c["iamKind"] == "existing-iam":
            from scripts.a5.services import private
            proof = digest(private(opt["receipt"]))
            ip = self.s["iamHost"]
        else:
            from tools.site_profile import keycloak
            batch = load(self.h.created/"d213.json")
            peer = batch["instanceReceipt"]
            doc = self.realm(opt["callback"])
            args = keycloak.prepare(self.s, peer, self.work, ip, self.images["keycloak"], opt["admin"], doc)
            if "tls" in self.h.cfg:
                args += ["--proxy-headers=xforwarded", "--proxy-trusted-addresses="+self.ips["caddy"]]
            port = self.s["iamPort"]
            proof = self.start("iam",args,self.images["keycloak"],expected)
            if "tls" not in self.h.cfg:
                self.expose("iam",ip,port)
        ready(lambda: issuer_key(self.s, ip))
        if self.h.c["iamKind"] == "keycloak-ouf":
            keycloak.verify(self.s, peer)
        return proof

    def etcd(self, expected):
        store, ip = self.store, self.ips["etcd"]
        image = self.images["etcd"]
        url = f"http://{ip}:{store['port']}"
        peer = "http://127.0.0.1:2380"
        args = ["--network",store["network"],"--ip",ip,*base.protections.cli("etcd", store["memoryMiB"] << 20),
                "--user","10001:10001","--mount",f"type=bind,src={self.data('etcd',10001)},dst=/data",
                "--env","ETCDCTL_ENDPOINTS="+url,"--entrypoint","/usr/local/bin/etcd",image,
                "--name="+store["name"], "--listen-peer-urls="+peer, "--initial-advertise-peer-urls="+peer,
                "--initial-cluster="+store["name"]+"="+peer, "--initial-cluster-state=new",
                "--data-dir=/data","--listen-client-urls="+url,"--advertise-client-urls="+url]
        cid = self.start("etcd",args,image,expected)
        code, body = request(ip,store["port"],"/health")
        if code != 200 or str(json.loads(body)["health"]).lower() != "true":
            raise TimeoutError
        return cid

    def apisix(self, private, expected):
        import yaml
        a, host = self.a, self.h
        role = "gateway" if private else "public"
        folder = self.root/role
        ip, image = self.ips[role], self.images["apisix"]
        uid = a["certificates"][role]["uid"]
        names = [a["privateHost"],a["exchangeHost"]] if private else [self.s["domain"]]
        args = ["--network", self.net,"--ip",ip,*base.protections.cli(role, self.s["recovery"][role] << 20),
                *(arg for name in names for arg in ("--network-alias",name)), *base.mount(folder,"/lab"),
                "--group-add",str(uid)]
        if private:
            base.wait_directory(self.work/"oidc-waits", profile.WAIT_DIRS[role][1])
            args += base.oidc_args(self.work) + base.meaning_mount(self.s)
            env = self.work/"gateway.env"
            source = Path(load(host.draft/"m8-init.json")["root"])/"config"
            keys = base.gateway_env(self.root,a["storage"],source,self.work,env, a["control"]["sources"])
            admin = host.a2["gateway"]
            secret = base.key(Path(admin["keyFile"]))
            base.put(self.work/"admin.env",b"OUF_ADMIN="+secret+b"\n")
            args += ["--env-file",str(env),"--env-file",str(self.work/"admin.env")]
            rows = [r["body"] for r in load(host.draft/"gateway.json")["resources"] if r["kind"] == "routes"]
            config, cert = base.apisix(self.s,role,folder,names,rows,keys,ingress=self.ips["public"])
            config["apisix"]["enable_admin"] = True
            config["deployment"] = dict(role="traditional",role_traditional=dict(config_provider="etcd"),
                etcd=dict(host=[f"http://{self.ips['etcd']}:{self.store['port']}"]),
                admin=dict(admin_listen=dict(ip=admin["host"],port=admin["port"]),allow_admin=[admin["host"]+"/32"],
                           admin_key=[dict(name="ouf",key="${{OUF_ADMIN}}",role="admin")]))
            rows = []  # AVVIO and opening belong exclusively to A2.
        else:
            args += [*base.mount(self.root/"gateway","/upstream"),"--env","APISIX_STAND_ALONE=true"]
            rows = base.ingress_rows(self.s, load(host.draft/"gateway.json")["resources"])
            config, cert = base.apisix(self.s,role,folder,names,rows,[],a["privateHost"],self.ips.get("caddy"))
        base.put(folder/"config.yaml",yaml.safe_dump(config).encode(),uid)
        path = folder/"apisix.yaml"
        if not private and expected:
            # A2 may already have published AVVIO or APERTO when A5 resumes.
            _, installed, listener = runtime.apisix_document(path, role)
            require(listener == cert and set(installed) == {"routes", "ssls"}
                    and installed["routes"] == [r for r in rows if r in installed["routes"]],
                    "Filtro pubblico estraneo alla generazione")
        else:
            # The first publication belongs to A2. Start closed, including on an interrupted create.
            base.put(path, (yaml.safe_dump(dict(routes=[], ssls=[cert]))+"#END\n").encode(), uid)
        args += [*base.apisix_mounts(folder, image), "--entrypoint","/bin/sh",image,"-ec",
                 base.APISIX_START if private else base.PUBLIC_START]
        cid = self.start(role,args,image,expected)
        ctx = ssl.create_default_context(cafile=folder/"ca.pem")
        if private:
            table = load(self.root/"tls.json")
            require(runtime.inspect(table, "gateway")[0] == cid, "Identità Gateway cambiata")
            def publish():
                try:
                    runtime.publish_listener(table)
                except (ConnectionError, http.client.RemoteDisconnected, runtime.flow.Pending):
                    raise TimeoutError from None
            ready(publish)
            ctx.load_cert_chain(folder/"gateway.pem",folder/"gateway.key")
        port = a["privatePort"] if private else self.s["gatewayPort"]
        # The etcd watch also reloads the listener after a restart. Keep TLS verification on every attempt.
        def reached():
            request(ip,port,"/",ctx,names[0])
        ready(reached, retry=(TimeoutError, ssl.SSLCertVerificationError))
        if not private and "tls" not in host.cfg:
            self.expose(role,ip,port)
        return cid

    def control(self, expected):
        from scripts.a5.services import UNITS, ProbeFailed, enabled, install_units, unit_status
        from tools.site_profile import control
        c = self.a["control"]
        done = self.h.state["done"]
        units = control.units(self.s, done["gateway"], done["etcd"])
        install_units({UNITS/name:body for name,body in units.items()})
        collectors = sorted(name for name in units if not name.endswith("-etcd.service"))
        for name in collectors:
            enabled(name)
        # The timer can still report a failed run from before etcd became ready.
        probe_unit = next(name for name in units if name.endswith("-etcd.service"))
        failed_at = None

        def collected():
            nonlocal failed_at
            try:
                unit_status(probe_unit, probe=True)
            except ProbeFailed:
                if failed_at is None:
                    failed_at = time.time()
                raise
            control.observed(self.root, time.time(), etcd_since=failed_at)

        ready(collected, retry=(TimeoutError, ProbeFailed))
        cid = self.start("control", control.args(self.s), c["image"], expected and expected["cid"])
        ctx = ssl.create_default_context(cafile=self.root/"ca.pem")
        ctx.load_cert_chain(self.root/"gateway/gateway.pem", self.root/"gateway/gateway.key")
        def probe(path, method="GET"):
            return request(c["ip"], c["port"], path, ctx, c["container"], method)
        def healthy():
            status, body = probe("/actuator/health/readiness")
            if status != 200 or json.loads(body)["status"] != "UP":
                raise TimeoutError
        ready(healthy)
        for op in ("summary", "incidents"):
            require(probe("/api/internal/v1/gateway/operations/"+op, "POST")[0] == 403,
                    "Richiesta senza ricevuta non rifiutata")
        return dict(cid=cid, collectors=collectors, image=c["image"])

    def postgres(self, cid):
        name = self.s["postgres"]["container"]
        current = self.docker("inspect","--type","container","-f","{{.Id}}",name)
        require(cid == current, "Istanza PostgreSQL diversa dalla ricevuta")
        base.protections.inspect(self.docker, "postgres", self.s["postgres"]["memoryMiB"] << 20, cid)
        if self.docker("inspect","-f","{{.State.Running}}",cid) != "true":
            self.docker("start",cid)
        if self.docker("inspect","-f","{{.State.Health.Status}}",cid) != "healthy":
            raise TimeoutError

    def m8(self, expected, *, operational=False):
        """M8 declares itself ready only once it reaches MCP, which is installed after it.

        Until then its own listener and certificates are the whole proof."""
        clock.require_ready()
        cid = self.start("m8",base.m8_args(self.s,self.images["m8"],self.h.created),self.images["m8"],expected)
        folder = self.root/("m8-"+self.gen)/"config"
        ctx = ssl.create_default_context(cafile=folder/"ca.pem")
        storage = self.a["storage"]
        peer = Path(storage["root"])/storage["spaces"]["mcp.config"]["name"]
        ctx.load_cert_chain(peer/"mcp.pem", peer/"mcp.key")
        path = "/health/ready" if operational else "/health/live"
        def answered():
            clock.require_ready()
            if request(self.a["m8Ip"],self.a["m8Port"],path,ctx,self.a["m8Host"])[0] != 204:
                raise TimeoutError
        if operational:
            answered()
        else:
            ready(answered)
        return cid

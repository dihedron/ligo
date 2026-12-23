"""The identity scenario (ligo-test-environment.md, "identity"): the nested VMs
ligo1 (and ligo2 with ha) where ligo runs; per realm (prod.lab, test.lab) a
SPIRE server, attesting the ligo hosts through the inner LXD with
lxd-spiffe's lxd_iid plugins, one agent on each ligo host, and an OpenBao
server; Vault with its scenario; the LDAP directory.

-p part=install makes and starts all of it; lab.sh then initializes and
unseals the secrets servers, whose unseal key and root token a course does
not keep (.specs/ligo-lab-courses.md §1); -p part=configure configures them
with the root token."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//http", "http")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("@op//service", "service")
load("@op//user", "user")
load("@op//pkg", "pkg")
load("//courses/settings.star", "CA", "LDAP_BASE", "cloud_init_done", "container", "ct_host", "inner", "inner_gateway",
     "inner_ip", "lab_params", "outer", "user_data", "vm_host")

PARAMS = lab_params(
    part = param.string(default = "install"),
    hosts = param.string(default = "ligo1"),  # the ligo hosts, space separated
    vault = param.bool(default = False),
    spire_version = param.string(default = "1.15.5"),
    lxd_spiffe_version = param.string(default = "0.4.2"),
    openbao_version = param.string(default = "2.7.1"),
    vault_version = param.string(default = "2.2.1"),
    spire_memory = param.string(default = "512MiB"),
    bao_memory = param.string(default = "512MiB"),
    ldap_memory = param.string(default = "256MiB"),
    ligo1_cpus = param.string(default = "2"),
    ligo1_memory = param.string(default = "2GiB"),
    ligo1_disk = param.string(default = "20GiB"),
    ligo2_cpus = param.string(default = "2"),
    ligo2_memory = param.string(default = "2GiB"),
    ligo2_disk = param.string(default = "20GiB"),
)

REALMS = ["prod", "test"]
SPIRE = "/opt/spire"
SOCKET = "-socketPath /run/spire/server/api.sock"

def main(ctx):
    p = ctx.params
    lp = outer(p)
    vm = vm_host(lp, p)
    il = inner(p)
    servers = ["bao-" + r for r in REALMS] + (["vault-prod"] if p.vault else [])
    if p.part == "configure":
        join([spawn(configure, p, ct_host(il, p, vm, s), s) for s in servers])
        return
    if p.part != "install":
        fail("part = %r: install or configure" % p.part)
    hosts = p.hosts.split(" ")
    join([spawn(ligo_vm, p, il, vm, h) for h in hosts] +
         [spawn(spire_server, p, il, vm, r, hosts) for r in REALMS] +
         [spawn(secrets_server, p, il, vm, s) for s in servers] +
         [spawn(ldap, p, il, vm)])
    for h in hosts:
        lh = ct_host(il, p, vm, h)
        uid = cmd.query(lh, script = "id -u ligo").out.stdout.strip()
        uuid = json.decode(lxd.info(il, kind = "instance", name = h).out.json)["config"]["volatile.uuid"]
        for r in REALMS:
            sh = ct_host(il, p, vm, "spire-" + r)
            spire_agent(p, lh, sh, r)
            cmd.ensure(sh, src = "templates/spire-entries.sh", args = [r, h, uuid, uid], _become = True)

def pw(name):
    return secret("file:.state/passwords/" + name)

def published_sha(url, file):
    """The SHA-256 of file in a release's checksums file at url."""
    for line in http.get(url = url).out.body.split("\n"):
        f = line.split()
        if len(f) == 2 and f[1].lstrip("*") == file:
            return f[0]
    fail("%s: no SHA-256 for %s" % (url, file))

def render(src, **data):
    return template.render(local.read(src = src).out.content, **data)

def unit(h, name, **data):
    return file.content(h, path = "/etc/systemd/system/%s.service" % name, mode = "0644", _become = True,
                        data = render("templates/unit.service", **data))

def spire_unpack(p, h, name, creates):
    """A SPIRE release tarball (spire or spire-extras), checked against its
    published SHA-256, unpacked into /opt/spire."""
    base = "https://github.com/spiffe/spire/releases/download/v%s" % p.spire_version
    tarball = "%s-%s-linux-amd64-musl.tar.gz" % (name, p.spire_version)
    sha = published_sha("%s/%s-%s-linux-amd64-musl_sha256sum.txt" % (base, name, p.spire_version), tarball)
    archive = "/var/cache/ligo-lab/" + tarball
    file.directory(h, path = "/var/cache/ligo-lab", mode = "0755", _become = True)
    file.download(h, url = base + "/" + tarball, sha256 = sha, dest = archive, mode = "0644", _become = True)
    file.directory(h, path = SPIRE, mode = "0755", _become = True)
    file.unpack(h, host_src = archive, dest = SPIRE, strip = 1, creates = SPIRE + "/bin/" + creates, _become = True)

def plugin_deb(p, h, name):
    """An lxd-spiffe plugin, its .deb verified by lab.sh (signed checksums),
    installed; its SHA-256, which SPIRE pins."""
    deb = "/var/cache/ligo-lab/%s.deb" % name
    file.directory(h, path = "/var/cache/ligo-lab", mode = "0755", _become = True)
    file.copy(h, src = ".state/stage/%s.deb" % name, dest = deb, mode = "0644", _become = True)
    cmd.ensure(h, src = "templates/deb.sh", args = [name, p.lxd_spiffe_version, deb], _become = True)
    return cmd.query(h, script = "sha256sum /usr/bin/" + name).out.stdout.split(" ")[0]

def ligo_vm(p, il, vm, name):
    """A nested VM where ligo runs: the user ligo, SPIRE Agent and the agent
    plugin (its agents are configured after the servers)."""
    size = {"cpus": getattr(p, name + "_cpus"), "memory": getattr(p, name + "_memory"), "disk": getattr(p, name + "_disk")}
    lxd.instance(il, name = name, type = "virtual-machine", image = p.image, state = "running", wait_agent = True,
        config = {"limits.cpu": size["cpus"], "limits.memory": size["memory"], "boot.autostart": "true", "cloud-init.user-data": user_data(p)},
        devices = {
            "root": {"type": "disk", "path": "/", "pool": "default", "size": size["disk"]},
            "eth0": {"type": "nic", "network": "inner", "name": "eth0", "ipv4.address": inner_ip(p, name)},
        })
    cloud_init_done(il, name)
    h = ct_host(il, p, vm, name)
    user.user(h, name = "ligo", shell = "/bin/bash", create_home = True, _become = True)
    pkg.package(h, name = "jq", update_cache = True, _become = True)
    spire_unpack(p, h, "spire", "spire-agent")
    plugin_deb(p, h, "lxd-agent-plugin")

def spire_identity(p, il, realm, hosts):
    """The realm's SPIRE server identity on the inner LXD: group spire-REALM
    with can_view and can_view_instances on project default, and can_view and
    can_access_files on each ligo host (file_pull)."""
    group = "spire-" + realm
    perms = [{"entity_type": "project", "url": "/1.0/projects/default", "entitlement": e} for e in ["can_view", "can_view_instances"]]
    for h in hosts:
        perms += [{"entity_type": "instance", "url": "/1.0/instances/%s?project=default" % h, "entitlement": e} for e in ["can_view", "can_access_files"]]
    lxd.object(il, path = "auth/groups", name = group, body = json.encode({"permissions": perms}))
    lxd.object(il, path = "auth/identities/tls", name = group, body = json.encode({"groups": [group]}),
               create_body = json.encode({"certificate": local.read(src = ".state/pki/spire-%s-lxd.crt" % realm).out.content}))

def spire_server(p, il, vm, realm, hosts):
    """The realm's SPIRE Server and OIDC discovery provider."""
    name = "spire-" + realm
    container(il, p, name, p.spire_memory)
    h = ct_host(il, p, vm, name)
    user.user(h, name = "spire", system = True, home = "/var/lib/spire", shell = "/usr/sbin/nologin", create_home = False, _become = True)
    spire_unpack(p, h, "spire", "spire-server")
    spire_unpack(p, h, "spire-extras", "oidc-discovery-provider")
    checksum = plugin_deb(p, h, "lxd-server-plugin")
    for d in ["/etc/spire", "/etc/spire/lxd", "/etc/spire/oidc"]:
        file.directory(h, path = d, owner = "root", group = "spire", mode = "0750", _become = True)
    file.directory(h, path = "/var/lib/spire", owner = "spire", group = "spire", mode = "0750", _become = True)
    file.directory(h, path = "/var/lib/spire/server", mode = "0750", _become = "spire")
    spire_identity(p, il, realm, hosts)
    fingerprint = json.decode(lxd.query(il, path = "/1.0").out.json)["environment"]["certificate_fingerprint"]
    changed = [
        file.copy(h, src = ".state/pki/spire-%s-lxd.crt" % realm, dest = "/etc/spire/lxd/client.crt", mode = "0444", _become = True).changed,
        file.copy(h, src = ".state/pki/spire-%s-lxd.key" % realm, dest = "/etc/spire/lxd/client.key", owner = "spire", mode = "0400", _become = True).changed,
        file.copy(h, src = ".state/pki/%s.crt" % name, dest = "/etc/spire/oidc/server.crt", mode = "0444", _become = True).changed,
        file.copy(h, src = ".state/pki/%s.key" % name, dest = "/etc/spire/oidc/server.key", owner = "spire", mode = "0400", _become = True).changed,
        file.content(h, path = "/etc/spire/server.conf", group = "spire", mode = "0640", _become = True,
                     data = render("templates/spire-server.conf", realm = realm, checksum = checksum, gateway = inner_gateway(p), fingerprint = fingerprint)).changed,
        unit(h, "spire-server", description = "SPIRE Server %s.lab" % realm, user = "spire", after = "",
             exec = SPIRE + "/bin/spire-server run -config /etc/spire/server.conf", runtime = "spire/server").changed,
    ]
    oidc = [
        file.content(h, path = "/etc/spire/oidc.conf", group = "spire", mode = "0640", _become = True,
                     data = render("templates/spire-oidc.conf", realm = realm, address = inner_ip(p, name))).changed,
        unit(h, "spire-oidc", description = "SPIRE OIDC discovery provider %s.lab" % realm, user = "spire", after = "spire-server.service",
             exec = SPIRE + "/bin/oidc-discovery-provider -config /etc/spire/oidc.conf", runtime = "").changed,
    ]
    service.service(h, name = "spire-server", state = "started", enabled = True, daemon_reload = True, _become = True)
    if any(changed):
        service.restart(h, name = "spire-server", _become = True)
    retry(lambda: cmd.query(h, script = "%s/bin/spire-server healthcheck %s" % (SPIRE, SOCKET), _become = True), attempts = 60, delay = "2s")
    service.service(h, name = "spire-oidc", state = "started", enabled = True, daemon_reload = True, _become = True)
    if any(changed + oidc):
        service.restart(h, name = "spire-oidc", _become = True)

def spire_agent(p, lh, sh, realm):
    """The realm's SPIRE Agent on a ligo host, as root (file_pull, lxd-spiffe
    FR-A7), with the realm's trust bundle."""
    bundle = cmd.query(sh, script = "%s/bin/spire-server bundle show -format pem %s" % (SPIRE, SOCKET), _become = True).out.stdout
    checksum = cmd.query(lh, script = "sha256sum /usr/bin/lxd-agent-plugin").out.stdout.split(" ")[0]
    for d in ["/etc/spire", "/etc/spire/" + realm, "/var/lib/spire", "/var/lib/spire/agent-" + realm]:
        file.directory(lh, path = d, mode = "0755", _become = True)
    changed = [
        file.content(lh, path = "/etc/spire/%s/bundle.pem" % realm, mode = "0644", _become = True, data = bundle).changed,
        file.content(lh, path = "/etc/spire/%s/agent.conf" % realm, mode = "0644", _become = True,
                     data = render("templates/spire-agent.conf", realm = realm, checksum = checksum)).changed,
        unit(lh, "spire-agent-" + realm, description = "SPIRE Agent %s.lab" % realm, user = "root", after = "lxd-agent.service",
             exec = "%s/bin/spire-agent run -config /etc/spire/%s/agent.conf" % (SPIRE, realm), runtime = "").changed,
    ]
    service.service(lh, name = "spire-agent-" + realm, state = "started", enabled = True, daemon_reload = True, _become = True)
    if any(changed):
        service.restart(lh, name = "spire-agent-" + realm, _become = True)

def secrets_server(p, il, vm, name):
    """An OpenBao (bao-REALM) or Vault (vault-prod) server over TLS with the
    lab CA, Raft storage on one node, running; lab.sh initializes and unseals it."""
    container(il, p, name, p.bao_memory)
    h = ct_host(il, p, vm, name)
    file.directory(h, path = "/var/cache/ligo-lab", mode = "0755", _become = True)
    if name.startswith("vault"):
        kind, account, home, unit_name, ca = "vault", "vault", "/opt/vault", "vault", "/etc/vault/lab-ca.crt"
        base = "https://releases.hashicorp.com/vault/" + p.vault_version
        zipped = "vault_%s_linux_amd64.zip" % p.vault_version
        sha = published_sha("%s/vault_%s_SHA256SUMS" % (base, p.vault_version), zipped)
        file.download(h, url = base + "/" + zipped, sha256 = sha, dest = "/var/cache/ligo-lab/" + zipped, mode = "0644", _become = True)
        bin = "/opt/vault-" + p.vault_version
        file.directory(h, path = bin, mode = "0755", _become = True)
        file.unpack(h, host_src = "/var/cache/ligo-lab/" + zipped, dest = bin, creates = bin + "/vault", _become = True)
        file.link(h, path = "/usr/local/bin/vault", target = bin + "/vault", _become = True)
        user.user(h, name = "vault", system = True, create_home = False, shell = "/usr/sbin/nologin", _become = True)
        file.directory(h, path = "/etc/vault", mode = "0755", _become = True)
        file.directory(h, path = home, mode = "0755", _become = True)
        for d in [home + "/data", home + "/tls"]:
            file.directory(h, path = d, owner = "vault", group = "vault", mode = "0700", _become = True)
        config = "/etc/vault/vault.hcl"
        service_changed = unit(h, "vault", description = "HashiCorp Vault", user = "vault", after = "",
                               exec = "/usr/local/bin/vault server -config=" + config, runtime = "").changed
    else:
        kind, account, home, unit_name, ca = "bao", "openbao", "/opt/openbao", "openbao", "/etc/openbao/lab-ca.crt"
        base = "https://github.com/openbao/openbao/releases/download/v" + p.openbao_version
        deb = "openbao_%s_linux_amd64.deb" % p.openbao_version
        sha = published_sha(base + "/checksums.txt", deb)
        file.download(h, url = base + "/" + deb, sha256 = sha, dest = "/var/cache/ligo-lab/" + deb, mode = "0644", _become = True)
        cmd.ensure(h, src = "templates/deb.sh", args = ["openbao", p.openbao_version, "/var/cache/ligo-lab/" + deb], _become = True)
        config = "/etc/openbao/openbao.hcl"
        service_changed = False
        for line in ["BAO_ADDR=https://127.0.0.1:8200", "BAO_CACERT=" + ca]:
            file.line(h, path = "/etc/openbao/openbao.env", line = line, match = "^" + line.split("=")[0] + "=", _become = "openbao")
    become = account if kind == "bao" else True
    changed = [
        service_changed,
        file.content(h, path = config, mode = "0640", group = account, _become = become,
                     data = render("templates/secrets-server.hcl", name = name, home = home)).changed,
        file.copy(h, src = ".state/pki/%s.crt" % name, dest = home + "/tls/tls.crt", mode = "0644", _become = account).changed,
        file.copy(h, src = ".state/pki/%s.key" % name, dest = home + "/tls/tls.key", mode = "0600", _become = account).changed,
        file.copy(h, src = CA, dest = ca, mode = "0644", _become = become).changed,
    ]
    service.service(h, name = unit_name, state = "started", enabled = True, daemon_reload = True, _become = True)
    if any(changed):
        service.restart(h, name = unit_name, _become = True)
    retry(lambda: cmd.query(h, src = "templates/secrets-answers.sh", args = [kind, ca]), attempts = 60, delay = "1s")

def configure(p, h, name):
    """Transit, KV, the JWT auth trusting the realm's SPIRE and, in prod, the
    sealer's policy and role, with the root token lab.sh keeps."""
    realm = name.split("-")[1]
    kind, ca = ("vault", "/etc/vault/lab-ca.crt") if name.startswith("vault") else ("bao", "/etc/openbao/lab-ca.crt")
    file.copy(h, src = "templates/ligo-sealer.hcl", dest = "/root/ligo-sealer.hcl", mode = "0600", _become = True)
    cmd.ensure(h, src = "templates/secrets-configure.sh", args = [kind, name, realm, ca, "/root/ligo-sealer.hcl"], _become = True,
               secret_env = {"TOKEN": pw(name + "-root")})

def ldap(p, il, vm):
    """slapd with the lab's TLS certificate, ldaps and ldapi only, its access
    rules and the seed, passwords stored hashed."""
    container(il, p, "ldap", p.ldap_memory)
    h = ct_host(il, p, vm, "ldap")
    cmd.ensure(h, src = "templates/slapd.sh", secret_env = {"ADMIN": pw("ldap-admin")}, _become = True)
    file.directory(h, path = "/etc/ldap/tls", group = "openldap", mode = "0750", _become = True)
    file.copy(h, src = ".state/pki/ldap.crt", dest = "/etc/ldap/tls/server.crt", mode = "0644", _become = True)
    file.copy(h, src = ".state/pki/ldap.key", dest = "/etc/ldap/tls/server.key", group = "openldap", mode = "0640", _become = True)
    file.copy(h, src = CA, dest = "/etc/ldap/lab-ca.crt", mode = "0644", _become = True)
    file.copy(h, src = "templates/ldap-access.ldif", dest = "/etc/ldap/ligo-lab-access.ldif", mode = "0644", _become = True)
    cmd.ensure(h, src = "templates/ldap-config.sh", args = [LDAP_BASE, "/etc/ldap/ligo-lab-access.ldif"], _become = True)
    seed = local.read(src = "ldap/seed.ldif").out.content
    file.copy(h, src = "ldap/seed.ldif", dest = "/etc/ldap/ligo-lab-seed.ldif", mode = "0600", _become = True)
    names = sorted({part.split("}}")[0]: True for part in seed.split("{{PASSWORD:")[1:]}.keys())
    cmd.ensure(h, src = "templates/ldap-seed.sh", args = ["/etc/ldap/ligo-lab-seed.ldif"], _become = True,
               secret_env = {"PW_" + n.replace("-", "_"): pw("ldap-" + n) for n in names})

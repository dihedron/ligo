"""Builds the lab, or completes a partial one (.specs/ligo-lab-courses.md §3):
the host's LXD objects and the lab VM, the inner LXD, PostgreSQL, then the
selected scenarios."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("//courses/settings.star", "OWNER", "cloud_init_done", "ct_host", "inner", "inner_gateway", "lab_params", "outer",
     "vm_host", "vm_ip")
load("//courses/pg.star", "pg_up")

PARAMS = lab_params(scenarios = param.string(default = "storage"))

def main(ctx):
    p = ctx.params
    lp = host_lxd(p)
    vm = vm_host(lp, p)
    il = inner_lxd(p, lp, vm)
    pg_up(p, il, vm)

def host_lxd(p):
    """The storage pool, network and project of the host's LXD, and the lab VM."""
    lx = lxd.connect(owner = OWNER)
    pool = {"name": p.pool, "driver": p.pool_driver}
    if p.storage:
        pool["source"] = p.storage
    if p.pool_driver != "dir" and not p.storage:  # a loop file; a source has its own size
        pool["config"] = {"size": p.pool_size}
    lxd.storage_pool(lx, **pool)
    # IPv6 too: the snap store can be reachable only over IPv6 (2026-11-11)
    lxd.network(lx, name = p.network, config = {
        "ipv4.address": p.subnet + ".1/24",
        "ipv4.nat": "true",
        "ipv6.address": "auto",
        "ipv6.nat": "true",
        "dns.domain": "ligo.lab",
    })
    lxd.project(lx, name = p.project, features = {"images": False, "profiles": True})
    lp = outer(p)
    key = local.read(src = ".state/id_ed25519.pub").out.content.strip()
    lxd.instance(lp, name = "lxd", type = "virtual-machine", image = p.image, state = "running", wait_agent = True,
        config = {
            "limits.cpu": p.cpus,
            "limits.memory": p.memory,
            "cloud-init.user-data": template.render(local.read(src = "templates/vm-user-data.yaml").out.content,
                                                    key = key, channel = p.inner_channel),
        },
        devices = {
            "root": {"type": "disk", "path": "/", "pool": p.pool, "size": p.disk},
            "eth0": {"type": "nic", "network": p.network, "name": "eth0", "ipv4.address": vm_ip(p)},
        })
    cloud_init_done(lp, "lxd")
    return lp

def inner_lxd(p, lp, vm):
    """The inner LXD's bootstrap, the one imperative step: the preseed and the
    trust of the client certificate; then its server certificate, pinned. It
    listens on every address of the VM: the courses reach it on the lab
    address, the SPIRE servers on the bridge inner."""
    file.directory(vm, path = "/etc/ligo-lab", mode = "0755", _become = True)
    file.content(vm, path = "/etc/ligo-lab/preseed.yaml", mode = "0644", _become = True,
                 data = template.render(local.read(src = "templates/preseed.yaml").out.content,
                                        pool_size = p.inner_pool_size, gateway = inner_gateway(p)))
    file.copy(vm, src = ".state/inner-client.crt", dest = "/etc/ligo-lab/inner-client.crt", mode = "0644", _become = True)
    cmd.ensure(vm, src = "templates/inner.sh", _become = True,
               args = ["/etc/ligo-lab/preseed.yaml", "/etc/ligo-lab/inner-client.crt", ":8443"])
    crt = lxd.file_get(lp, instance = "lxd", path = "/var/snap/lxd/common/lxd/server.crt").out.content
    local.write(dest = ".state/inner-server.crt", content = crt, mode = "0600", overwrite = True)
    return inner(p)

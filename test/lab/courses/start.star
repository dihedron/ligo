"""Starts the lab: the VM with the settings' size, running, then every inner
instance, cloud-init done. lab.sh then waits for the servers (PostgreSQL,
the SPIRE agents, the secrets backend, the directory)."""

load("@op//lxd", "lxd")
load("//courses/settings.star", "cloud_init_done", "inner", "inner_types", "lab_params", "outer")

PARAMS = lab_params()

def main(ctx):
    p = ctx.params
    lp = outer(p)
    if not json.decode(lxd.info(lp, kind = "instance", name = "lxd").out.json).get("status") == "Running":
        # the size applies to a stopped VM
        lxd.instance(lp, name = "lxd", type = "virtual-machine", config = {"limits.cpu": p.cpus, "limits.memory": p.memory})
    lxd.instance(lp, name = "lxd", type = "virtual-machine", state = "running", wait_agent = True)
    cloud_init_done(lp, "lxd")
    il = inner(p)
    join([spawn(start, il, n, t) for n, t in inner_types(il).items()])

def start(il, name, type):
    lxd.instance(il, name = name, type = type, state = "running", wait_agent = type == "virtual-machine")
    cloud_init_done(il, name)

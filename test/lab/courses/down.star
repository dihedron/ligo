"""Destroys the lab: the VM, the project, the network and the pool. The
confirmation is a parameter, the name of the project (-p destroy=ligo-lab);
the owner key keeps the plugin from removing what the lab did not make."""

load("@op//lxd", "lxd")
load("//courses/settings.star", "OWNER", "lab_params", "outer")

PARAMS = lab_params(destroy = param.string())

def main(ctx):
    p = ctx.params
    if p.destroy != p.project:
        fail("destroy = %r: give the name of the project, %r, to destroy the lab" % (p.destroy, p.project))
    lxd.instance(outer(p), name = "lxd", type = "virtual-machine", state = "absent")
    lx = lxd.connect(owner = OWNER)
    lxd.project(lx, name = p.project, state = "absent")
    lxd.network(lx, name = p.network, state = "absent")
    lxd.storage_pool(lx, name = p.pool, state = "absent")

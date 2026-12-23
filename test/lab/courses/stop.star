"""Stops the lab cleanly: the inner instances, then the lab VM."""

load("@op//lxd", "lxd")
load("//courses/settings.star", "inner", "inner_types", "lab_params", "outer", "running")

PARAMS = lab_params()

def main(ctx):
    p = ctx.params
    lp = outer(p)
    if not running(lp, "lxd"):
        return
    il = inner(p)
    join([spawn(lambda n, t: lxd.instance(il, name = n, type = t, state = "stopped"), n, t) for n, t in inner_types(il).items()])
    lxd.instance(lp, name = "lxd", type = "virtual-machine", state = "stopped")

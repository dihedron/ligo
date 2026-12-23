"""Returns the lab to its baseline: each inner instance with a baseline
snapshot restored to it, stopped; the others removed. lab.sh then starts
the lab."""

load("@op//lxd", "lxd")
load("//courses/settings.star", "SNAPSHOT", "cloud_init_done", "inner", "inner_types", "lab_params", "outer")

PARAMS = lab_params()

def main(ctx):
    p = ctx.params
    lp = outer(p)
    lxd.instance(lp, name = "lxd", type = "virtual-machine", state = "running", wait_agent = True)
    cloud_init_done(lp, "lxd")
    il = inner(p)
    types = inner_types(il)
    kept = [n for n in types if lxd.query(il, path = "/1.0/instances/%s/snapshots/%s" % (n, SNAPSHOT)).out.exists]
    if not kept:
        fail("no inner instance has the snapshot %s: run lab.sh snapshot" % SNAPSHOT)
    join([spawn(restore, il, n, t, n in kept) for n, t in types.items()])

def restore(il, name, type, kept):
    if not kept:
        lxd.instance(il, name = name, type = type, state = "absent")
        return
    lxd.instance(il, name = name, type = type, state = "stopped")
    lxd.restore(il, instance = name, snapshot = SNAPSHOT)

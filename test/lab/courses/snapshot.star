"""Saves the lab's baseline: a snapshot of each inner instance, stopped, so
that the snapshot is clean. lab.sh checks first that the database is empty,
and starts the lab after.

The inner instances are snapshotted, not the lab VM: in a dir pool of the
host, a snapshot and a restore of the VM copy its whole disk; the inner pool
is btrfs, where they are instant (.specs/ligo-lab-courses.md §2)."""

load("@op//lxd", "lxd")
load("//courses/settings.star", "SNAPSHOT", "cloud_init_done", "inner", "inner_types", "lab_params", "outer")

PARAMS = lab_params()

def main(ctx):
    p = ctx.params
    lp = outer(p)
    lxd.instance(lp, name = "lxd", type = "virtual-machine", state = "running", wait_agent = True)
    cloud_init_done(lp, "lxd")
    # a baseline of the VM, from before, takes the size of its disk
    lxd.snapshot(lp, instance = "lxd", name = SNAPSHOT, state = "absent")
    il = inner(p)
    join([spawn(baseline, il, n, t) for n, t in inner_types(il).items()])

def baseline(il, name, type):
    lxd.instance(il, name = name, type = type, state = "stopped")
    lxd.snapshot(il, instance = name, name = SNAPSHOT, state = "absent")
    lxd.snapshot(il, instance = name, name = SNAPSHOT)

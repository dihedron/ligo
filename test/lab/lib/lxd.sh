# shellcheck shell=bash
# The lab's LXD objects: storage pool, network, project and its profile.
# Every object carries user.ligo-lab=yes, so that the lab never takes over or
# removes what it did not create.

# vm_exists NAME / vm_running NAME
vm_exists() { lxd info "$1" >/dev/null 2>&1; }
vm_running() { [[ "$(lxd list "$1" -c s -f csv 2>/dev/null)" == RUNNING ]]; }

# cloud_init_wait NAME EXEC...: waits for cloud-init, running it through EXEC,
# and says why it failed. Exit 137 is the OOM killer: the status command itself
# needs about 30 MiB, while the instance boots within its limits.memory.
cloud_init_wait() {
	local name="$1" out rc=0
	shift
	out="$("$@" cloud-init status --wait 2>&1)" || rc=$?
	((rc == 0)) || die "$name: cloud-init status --wait exited $rc: $(sed 's/^\.*//' <<<"$out") (lab.sh logs $name)"
}

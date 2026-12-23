# shellcheck shell=bash
# The lab VM, "lxd", and the LXD that runs inside it: every server of the lab
# is an instance of that inner LXD (.specs/ligo-test-environment.md,
# "Architecture").

# inner ARGS: lxc on the inner LXD.
inner() { lxd exec lxd -- lxc "$@"; }

# inner_exec NAME ARGS: runs ARGS in an inner instance, as root.
inner_exec() {
	local name="$1"
	shift
	lxd exec lxd -- lxc exec "$name" -- "$@"
}

# inner_push FILE NAME PATH MODE: copies a file of the lab host into an inner
# instance, owned by root.
inner_push() {
	local tmp="/root/push.$$"
	lxd file push "$1" "lxd$tmp" --mode 0600 >/dev/null
	inner file push "$tmp" "$2$3" --uid 0 --gid 0 --mode "$4" >/dev/null
	lxd exec lxd -- rm -f "$tmp"
}

# inner_start NAME: starts an inner instance unless it is running; instances
# have boot.autostart, so one may start by itself meanwhile.
inner_start() {
	inner_running "$1" && return
	inner start "$1" >/dev/null 2>&1 || inner_running "$1" || die "cannot start $1"
}

# inner_exists NAME / inner_running NAME
inner_exists() { inner info "$1" >/dev/null 2>&1; }
inner_running() { [[ "$(inner list "$1" -c s -f csv 2>/dev/null)" == RUNNING ]]; }

# inner_wait NAME: waits until an inner instance answers and cloud-init is
# done.
inner_wait() {
	local i
	for i in $(seq 1 120); do
		inner_exec "$1" true >/dev/null 2>&1 && break
		sleep 2
	done
	cloud_init_wait "$1" inner_exec "$1"
}

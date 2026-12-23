# check: the node alias of a ligo host in a realm, and ligo's entry under it
# for the user ligo (lab deviation: unix:uid only): the core identity on
# prod, the bundle-access identity on test. $1: the realm, $2: the host, $3:
# its LXD UUID, $4: the uid of ligo.
spire() { /opt/spire/bin/spire-server "$@" -socketPath /run/spire/server/api.sock; }

workload() { if [ "$1" = prod ]; then echo ns/sys/sa/ligo; else echo ns/sys/sa/ligo-bundles; fi; }

node_ok() { spire entry show -spiffeID "spiffe://$1.lab/node/$2" 2>/dev/null | grep -q "lxd_iid:uuid:$3"; }

workload_ok() {
	out=$(spire entry show -parentID "spiffe://$1.lab/node/$2" -spiffeID "spiffe://$1.lab/$(workload "$1")" 2>/dev/null) || true
	printf '%s\n' "$out" | grep -q "unix:uid:$3"
}

check() {
	node_ok "$1" "$2" "$3" && workload_ok "$1" "$2" "$4"
}

apply() {
	node_ok "$1" "$2" "$3" ||
		spire entry create -node -spiffeID "spiffe://$1.lab/node/$2" -selector lxd_iid:server:inner -selector "lxd_iid:uuid:$3" >/dev/null
	workload_ok "$1" "$2" "$4" ||
		spire entry create -parentID "spiffe://$1.lab/node/$2" -spiffeID "spiffe://$1.lab/$(workload "$1")" -selector "unix:uid:$4" >/dev/null
}

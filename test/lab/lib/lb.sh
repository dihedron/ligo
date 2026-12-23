# shellcheck shell=bash
# The lb scenario: HAProxy in front of ligo1 and ligo2, TCP passthrough, so
# that client SVIDs reach ligo and clients verify ligo's own SVID
# (.specs/ligo-test-environment.md, "The load balancer lb").

# LB_PORT: the lab VM's port that publishes lb's :9443 (the web UI).
LB_PORT=9445

# lb_check: both replicas are UP behind both listeners, and each has taken
# connections on :9443, where every CLI call is a connection of its own
# (after the e2e through lb).
lb_check() {
	local stat proxy server total status
	stat="$(inner_exec lb sh -c 'echo "show stat" | socat stdio /run/haproxy/admin.sock')" || die "lb: cannot read its stats"
	# show stat is CSV: pxname,svname,...,stot (8th),...,status (18th)
	while read -r proxy server total status; do
		[[ "$status" == UP ]] || die "lb: $server behind $proxy is $status"
		[[ "$proxy" != ligo-9443 ]] || ((total > 0)) || die "lb: $server took no connection behind $proxy"
		info "lb: $server behind $proxy is UP, $total connections"
	done < <(awk -F, '$1 ~ /^ligo-/ && $2 ~ /^ligo[12]$/ {print $1, $2, $8, $18}' <<<"$stat")
}

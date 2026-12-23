# shellcheck shell=bash
# The identity scenario's SPIRE: one server per trust domain (prod.lab,
# test.lab), each with its OIDC discovery provider, and each ligo host (ligo1,
# and ligo2 with ha) with one agent per trust domain, attested by
# lxd-spiffe's lxd_iid plugins through the inner LXD
# (.specs/ligo-test-environment.md, "SPIRE").

REALMS=(prod test)
SPIRE_PREFIX=/opt/spire
SPIRE_PORT=8081
OIDC_PORT=8008

# spire REALM ARGS: spire-server on a realm's server.
spire() {
	local realm="$1"
	shift
	inner_exec "spire-$realm" "$SPIRE_PREFIX/bin/spire-server" "$@" -socketPath /run/spire/server/api.sock
}

# unit DESCRIPTION USER EXEC [AFTER [RUNTIME-DIRECTORY]]: a systemd unit
# file; the runtime directory under /run is recreated on every start.
unit() {
	cat <<UNIT
[Unit]
Description=$1 (ligo lab)
After=network-online.target ${4:-}
Wants=network-online.target

[Service]
User=$2
ExecStart=$3
${5:+RuntimeDirectory=$5
RuntimeDirectoryPreserve=yes
}Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
}

# spire_check HOST: as the user ligo on HOST, fetches an X.509-SVID and a
# JWT-SVID from each agent (step 2's done criterion).
spire_check() {
	local host="$1" realm uid out="" i
	uid="$(env_get ".$host.ligo_uid")"
	for realm in "${REALMS[@]}"; do
		for i in $(seq 1 60); do
			out="$(lxd exec lxd -- lxc exec "$host" --user "$uid" -- "$SPIRE_PREFIX/bin/spire-agent" api fetch x509 -socketPath "/run/spire/$realm/agent.sock" 2>/dev/null)" && break
			sleep 2
		done
		grep -q "SPIFFE ID:" <<<"$out" || die "$host: no X.509-SVID from the $realm agent (lab.sh logs $host spire-agent-$realm)"
		info "$host, user ligo: X.509-SVID $(awk '/SPIFFE ID:/ {print $3; exit}' <<<"$out")"
		lxd exec lxd -- lxc exec "$host" --user "$uid" -- "$SPIRE_PREFIX/bin/spire-agent" api fetch jwt -audience lab-check \
			-socketPath "/run/spire/$realm/agent.sock" 2>/dev/null | grep "token(" >/dev/null || die "$host: no JWT-SVID from the $realm agent"
		info "$host, user ligo: JWT-SVID from the $realm agent"
	done
}

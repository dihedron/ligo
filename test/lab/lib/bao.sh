# shellcheck shell=bash
# The identity scenario's OpenBao: one server per realm, over TLS with the lab
# CA, Raft storage on one node, initialized and unsealed by the lab, and
# configured as ligo's operations would (.specs/ligo-test-environment.md,
# "OpenBao"). The unseal key and the root token stay in the state directory.
# The scenario vault adds HashiCorp Vault, set up the same way.

BAO_PORT=8200

# The backend the lab uses, recorded by lab.sh secrets: openbao, or vault
# (scenario vault). Only its servers run: anything still pointing at the other
# fails (.specs/ligo-test-environment.md, "HashiCorp Vault").
secrets_backend() { env_get '.secrets // "openbao"'; }

# secrets_host: the selected backend's server of realm prod.
secrets_host() { if [[ "$(secrets_backend)" == vault ]]; then echo vault-prod; else echo bao-prod; fi; }

# secrets_audience: its JWT audience; secrets_addr: its address.
secrets_audience() { echo "https://$(secrets_host).ligo.lab"; }
secrets_addr() { echo "$(secrets_audience):$BAO_PORT"; }

# server_ca SERVER: where SERVER keeps the lab CA.
server_ca() { case "$1" in vault-*) echo /etc/vault/lab-ca.crt ;; *) echo /etc/openbao/lab-ca.crt ;; esac; }

# bao_state SERVER: the file with the server's unseal key and root token.
bao_state() { echo "$LAB_STATE_DIR/$1.json"; }

# server_cli SERVER ARGS: the server's CLI, as the root token once it has one
# (lab administration only).
server_cli() {
	local server="$1"
	shift
	case "$server" in
	vault-*)
		inner_exec "$server" env VAULT_ADDR="https://127.0.0.1:$BAO_PORT" VAULT_CACERT="$(server_ca "$server")" \
			sh -c 'VAULT_TOKEN="$(cat /root/.bao-root-token 2>/dev/null)" exec vault "$@"' vault "$@"
		;;
	*)
		inner_exec "$server" env BAO_ADDR="https://127.0.0.1:$BAO_PORT" BAO_CACERT="$(server_ca "$server")" \
			sh -c 'BAO_TOKEN="$(cat /root/.bao-root-token 2>/dev/null)" exec bao "$@"' bao "$@"
		;;
	esac
}

# bao REALM ARGS: the bao CLI on the realm's OpenBao.
bao() {
	local realm="$1"
	shift
	server_cli "bao-$realm" "$@"
}

# secrets_cli ARGS: the CLI on the selected backend's server of realm prod.
secrets_cli() { server_cli "$(secrets_host)" "$@"; }

# bao_status SERVER: "status" as JSON (exit status 2 means sealed).
bao_status() { server_cli "$1" status -format=json 2>/dev/null || true; }

# bao_wait SERVER: waits until the server answers (sealed or not).
bao_wait() {
	local i
	for i in $(seq 1 60); do
		bao_status "$1" | jq -e 'has("initialized")' >/dev/null 2>&1 && return
		sleep 1
	done
	die "$1 does not answer (lab.sh logs $1 <unit>)"
}

# bao_init SERVER: initializes the server once, with one unseal key, and keeps
# the key and the root token in the state directory (and the token in the
# container, for server_cli).
bao_init() {
	local server="$1" state
	state="$(bao_state "$server")"
	if [[ "$(bao_status "$server" | jq -r .initialized)" != true ]]; then
		(
			umask 077
			server_cli "$server" operator init -key-shares=1 -key-threshold=1 -format=json >"$state"
		) || die "$server: cannot initialize"
		info "$server: initialized (unseal key and root token in $state)"
	fi
	[[ -s "$state" ]] || die "$server is initialized but $state is missing: lab.sh down, then up"
	local tmp
	tmp="$(mktemp)"
	jq -r .root_token "$state" >"$tmp"
	inner_push "$tmp" "$server" /root/.bao-root-token 0600
	rm -f "${tmp:?}"
}

# bao_unseal SERVER: unseals the server when it is sealed (after every start),
# and waits until it serves: on Raft it needs a moment to become leader.
bao_unseal() {
	local server="$1"
	if [[ "$(bao_status "$server" | jq -r .sealed)" != false ]]; then
		server_cli "$server" operator unseal "$(jq -r '.unseal_keys_b64[0]' "$(bao_state "$server")")" >/dev/null ||
			die "$server: cannot unseal"
	fi
	local i
	for i in $(seq 1 30); do
		server_cli "$server" secrets list >/dev/null 2>&1 && return
		sleep 1
	done
	die "$server: still sealed, or without a leader"
}

# bao_check: as the user ligo on each ligo host, logs in to the selected
# backend's server of realm prod with a JWT-SVID and wraps a key with Transit
# (step 3's done criterion).
bao_check() {
	local host uid server
	server="$(secrets_host)"
	for host in $(ligo_hosts); do
		uid="$(env_get ".$host.ligo_uid")"
		inner_exec "$host" mkdir -p /etc/ligo-lab
		inner_push "$LAB_STATE_DIR/pki/ca.crt" "$host" /etc/ligo-lab/ca.crt 0644
		lxd exec lxd -- lxc exec "$host" --user "$uid" --env "S=$server.ligo.lab" -- sh -ec '
			jwt="$(/opt/spire/bin/spire-agent api fetch jwt -audience "https://$S" -socketPath /run/spire/prod/agent.sock -output json | jq -r ".[0].svids[0].svid")"
			token="$(curl -fsS --cacert /etc/ligo-lab/ca.crt -X POST "https://$S:8200/v1/auth/jwt-spiffe/login" \
				-d "{\"role\":\"ligo-sealer\",\"jwt\":\"$jwt\"}" | jq -r .auth.client_token)"
			curl -fsS --cacert /etc/ligo-lab/ca.crt -H "X-Vault-Token: $token" -X POST \
				"https://$S:8200/v1/transit/encrypt/ligo-interstage" -d "{\"plaintext\":\"bGFiLWNoZWNr\"}" |
				jq -e ".data.ciphertext | startswith(\"vault:v\")" >/dev/null
			curl -fsS --cacert /etc/ligo-lab/ca.crt -H "X-Vault-Token: $token" -X POST \
				"https://$S:8200/v1/transit/sign/ligo-audit" -d "{\"input\":\"bGFiLWNoZWNr\"}" |
				jq -e ".data.signature | startswith(\"vault:v\")" >/dev/null
			curl -fsS --cacert /etc/ligo-lab/ca.crt -H "X-Vault-Token: $token" "https://$S:8200/v1/transit/keys/ligo-audit" |
				jq -e ".data.type == \"ed25519\"" >/dev/null
			! curl -fsS --cacert /etc/ligo-lab/ca.crt -H "X-Vault-Token: $token" "https://$S:8200/v1/kv/data/x" >/dev/null 2>&1
		' || die "$host: the JWT-SVID login to $server, or Transit, does not work"
		info "$host, user ligo: logged in to $server with its JWT-SVID, encrypted with transit/ligo-interstage, signed with transit/ligo-audit, denied elsewhere"
	done
}

# secrets_apply: only the selected backend's servers run, unsealed.
secrets_apply() {
	local server keep=(bao-prod bao-test) stop=(vault-prod)
	if [[ "$(secrets_backend)" == vault ]]; then
		keep=(vault-prod) stop=(bao-prod bao-test)
	fi
	for server in "${keep[@]}"; do
		inner_exists "$server" || continue
		inner_start "$server"
		bao_wait "$server"
		bao_unseal "$server"
	done
	for server in "${stop[@]}"; do
		if inner_exists "$server" && inner_running "$server"; then
			inner stop "$server"
		fi
	done
}

# cmd_secrets [openbao|vault]: prints the backend, or selects one; ligo then
# needs lab.sh serve install, and a database without the other's sealed data
# (lab.sh reset first).
cmd_secrets() {
	case "${1:-}" in
	"") secrets_backend && return ;;
	openbao) ;;
	vault) inner_exists vault-prod || die "no Vault: lab.sh up --scenario vault" ;;
	*) die "secrets: openbao or vault" ;;
	esac
	env_set .secrets "$(jq -n --arg b "$1" '$b')"
	secrets_apply
	bao_check
	info "the backend is $1: run lab.sh serve install"
}

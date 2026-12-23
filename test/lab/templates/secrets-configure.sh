# check: an OpenBao or Vault server of the lab is configured as ligo's
# operations would: Transit with the key ligo-interstage, KV v2 at kv, the
# JWT auth jwt-spiffe trusting the realm's SPIRE and, in prod, the key
# ligo-audit, the policy ligo-sealer and its role (ADR-07). The root token
# comes in TOKEN. $1: bao or vault, $2: the server, $3: the realm, $4: the
# lab CA, $5: the policy's file.
cli() {
	if [ "$1" = vault ]; then
		shift
		VAULT_ADDR=https://127.0.0.1:8200 VAULT_CACERT=$CA VAULT_TOKEN=$TOKEN vault "$@"
	else
		shift
		BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=$CA BAO_TOKEN=$TOKEN bao "$@"
	fi
}

oidc() { echo "https://spire-$1.ligo.lab:8008"; }

check() {
	CA=$4
	cli "$1" secrets list -format=json | grep -q '"transit/"' &&
		cli "$1" secrets list -format=json | grep -q '"kv/"' &&
		cli "$1" auth list -format=json | grep -q '"jwt-spiffe/"' &&
		cli "$1" read transit/keys/ligo-interstage >/dev/null 2>&1 &&
		cli "$1" read -field=oidc_discovery_url auth/jwt-spiffe/config 2>/dev/null | grep -qx "$(oidc "$3")" || return 1
	[ "$3" = prod ] || return 0
	cli "$1" read transit/keys/ligo-audit >/dev/null 2>&1 &&
		[ "$(cli "$1" policy read ligo-sealer 2>/dev/null)" = "$(cat "$5")" ] &&
		cli "$1" read -field=bound_subject auth/jwt-spiffe/role/ligo-sealer 2>/dev/null | grep -qx spiffe://prod.lab/ns/sys/sa/ligo
}

apply() {
	CA=$4
	cli "$1" secrets list -format=json | grep -q '"transit/"' || cli "$1" secrets enable transit >/dev/null
	cli "$1" read transit/keys/ligo-interstage >/dev/null 2>&1 || cli "$1" write -f transit/keys/ligo-interstage >/dev/null
	cli "$1" secrets list -format=json | grep -q '"kv/"' || cli "$1" secrets enable -path=kv kv-v2 >/dev/null
	cli "$1" auth list -format=json | grep -q '"jwt-spiffe/"' || cli "$1" auth enable -path=jwt-spiffe jwt >/dev/null
	cli "$1" write auth/jwt-spiffe/config oidc_discovery_url="$(oidc "$3")" oidc_discovery_ca_pem="@$CA" >/dev/null
	[ "$3" = prod ] || return 0
	# the ed25519 key that signs audit checkpoints (§4.3)
	cli "$1" read transit/keys/ligo-audit >/dev/null 2>&1 || cli "$1" write transit/keys/ligo-audit type=ed25519 >/dev/null
	cli "$1" policy write ligo-sealer "$5" >/dev/null
	cli "$1" write auth/jwt-spiffe/role/ligo-sealer role_type=jwt user_claim=sub \
		bound_subject=spiffe://prod.lab/ns/sys/sa/ligo bound_audiences="https://$2.ligo.lab" \
		token_policies=ligo-sealer token_ttl=15m token_max_ttl=1h >/dev/null
}

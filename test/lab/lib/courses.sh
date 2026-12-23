# shellcheck shell=bash
# The lab's courses (.specs/ligo-lab-courses.md): what they need that a
# course cannot make (random values, keys, files outside the project), and
# how lab.sh runs them.

# courses_state makes what the courses read from the state directory: the
# SSH key and the client certificate of the inner LXD, once; pki_up makes the
# CA, the certificates and the passwords.
courses_state() {
	local dir="$LAB_STATE_DIR"
	mkdir -p "$dir/passwords" && chmod 0700 "$dir"
	# LXD makes a pool in a directory that exists and is empty
	[[ -z "$LAB_STORAGE_SOURCE" || "$LAB_STORAGE_DRIVER" != dir ]] || lxc storage show "$LAB_STORAGE_POOL" >/dev/null 2>&1 || mkdir -p "$LAB_STORAGE_SOURCE"
	[[ -f "$dir/id_ed25519" ]] || ssh-keygen -q -t ed25519 -N '' -C ligo-lab -f "$dir/id_ed25519"
	: >"$dir/known_hosts"
	if [[ ! -f "$dir/inner-client.crt" ]]; then
		openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 3650 \
			-keyout "$dir/inner-client.key" -out "$dir/inner-client.crt" -subj "/CN=ligo-lab courses" 2>/dev/null
		chmod 0600 "$dir/inner-client.key"
	fi
	[[ -f "$dir/passwords/target-admin" ]] || (umask 077 && openssl rand -hex 16 >"$dir/passwords/target-admin")
}

# lab_course COURSE [ARGS]: one of the lab's courses, with the settings of
# lab.env, by LAB_SIDEREAL.
lab_course() {
	local course="$1"
	shift
	(cd "$LAB_DIR" && "$LAB_SIDEREAL" course apply -o human "courses/$course" \
		-p project="$LAB_PROJECT" -p network="$LAB_NETWORK" -p subnet="$(prefix24 "$LAB_SUBNET")" \
		-p inner_subnet="$(prefix24 "$LAB_INNER_SUBNET")" \
		-p pool="$LAB_STORAGE_POOL" -p pool_driver="$LAB_STORAGE_DRIVER" -p pool_size="$LAB_STORAGE_SIZE" \
		-p storage="$LAB_STORAGE_SOURCE" -p image="$LAB_IMAGE" \
		-p cpus="$LAB_LXD_CPUS" -p memory="$LAB_LXD_MEMORY" -p disk="$LAB_LXD_DISK" -p lxd_host="$LAB_LXD_HOST" \
		-p inner_channel="$LAB_INNER_LXD_CHANNEL" -p inner_pool_size="$LAB_INNER_POOL_SIZE" \
		-p pg_memory="$LAB_PG_MEMORY" -p pg_host="$LAB_PG_HOST" \
		"$@") || die "course $course failed"
}

# identity_course PART: courses/identity.star with the identity scenario's
# settings, on the ligo hosts of the selected scenarios.
identity_course() {
	local vault=false
	if selected vault || inner_exists vault-prod; then vault=true; fi
	lab_course identity.star -p part="$1" -p hosts="$(ligo_hosts | xargs)" -p vault="$vault" \
		-p spire_version="$LAB_SPIRE_VERSION" -p lxd_spiffe_version="$LAB_LXD_SPIFFE_VERSION" \
		-p openbao_version="$LAB_OPENBAO_VERSION" -p vault_version="$LAB_VAULT_VERSION" \
		-p spire_memory="$LAB_SPIRE_MEMORY" -p bao_memory="$LAB_BAO_MEMORY" -p ldap_memory="$LAB_LDAP_MEMORY" \
		-p ligo1_cpus="$LAB_LIGO1_CPUS" -p ligo1_memory="$LAB_LIGO1_MEMORY" -p ligo1_disk="$LAB_LIGO1_DISK" \
		-p ligo2_cpus="$LAB_LIGO2_CPUS" -p ligo2_memory="$LAB_LIGO2_MEMORY" -p ligo2_disk="$LAB_LIGO2_DISK"
}

# identity_up: the identity scenario (courses/identity.star): what the
# course reads made first (certificates, passwords, the verified lxd-spiffe
# packages), then the course; the secrets servers initialized and unsealed
# here, as their unseal key and root token stay out of courses; then their
# configuration, and the checks.
identity_up() {
	section "Identity: SPIRE (prod.lab, test.lab), OpenBao, LDAP, the ligo hosts"
	local host realm server name servers=(bao-prod bao-test)
	if selected vault || inner_exists vault-prod; then servers+=(vault-prod); fi
	if [[ " $(ligo_hosts | xargs) " == *" ligo2 "* ]] && ! inner_exists ligo2 &&
		(($(size_mib "$(lxd config get lxd limits.memory)") < 8192)); then
		die "ligo2 needs the VM lxd at 8GiB or more, it has $(lxd config get lxd limits.memory): lab.sh stop; set LAB_LXD_MEMORY; lab.sh start"
	fi
	for realm in "${REALMS[@]}"; do
		pki_client "spire-$realm-lxd"
		pki_issue "spire-$realm" "DNS:spire-$realm.ligo.lab,IP:$(inner_ip "spire-$realm")"
	done
	for server in "${servers[@]}"; do
		pki_issue "$server" "DNS:$server.ligo.lab,IP:$(inner_ip "$server"),IP:127.0.0.1"
	done
	pki_issue ldap "DNS:ldap.ligo.lab,IP:$(inner_ip ldap),IP:127.0.0.1"
	ldap_password admin >/dev/null
	for name in $(grep -o '{{PASSWORD:[a-z-]*}}' "$LAB_DIR/ldap/seed.ldif" | sort -u | sed 's/{{PASSWORD:\(.*\)}}/\1/'); do
		ldap_password "$name" >/dev/null
	done
	mkdir -p "$LAB_STATE_DIR/stage"
	for name in lxd-server-plugin lxd-agent-plugin; do
		cp "$(lxd_spiffe_package "$name")" "$LAB_STATE_DIR/stage/$name.deb"
	done
	identity_course install
	for server in "${servers[@]}"; do
		bao_init "$server"
		bao_unseal "$server"
		(
			umask 077
			jq -r '.unseal_keys_b64[0]' "$(bao_state "$server")" >"$LAB_STATE_DIR/passwords/$server-unseal"
			jq -r .root_token "$(bao_state "$server")" >"$LAB_STATE_DIR/passwords/$server-root"
		)
	done
	identity_course configure
	for host in $(ligo_hosts); do
		env_set ".$host" "$(jq -n --arg uuid "$(inner config get "$host" volatile.uuid)" --argjson uid "$(inner_exec "$host" id -u ligo)" \
			--arg ip "$(inner_ip "$host")" '{uuid: $uuid, ligo_uid: $uid, address: $ip}')"
		spire_check "$host"
	done
	env_set .spire "$(jq -n --arg v "$LAB_SPIRE_VERSION" --arg l "$LAB_LXD_SPIFFE_VERSION" '{version: $v, lxd_spiffe: $l}')"
	env_set .openbao "$(jq -n --arg v "$LAB_OPENBAO_VERSION" '{version: $v}')"
	if inner_exists vault-prod; then env_set .vault "$(jq -n --arg v "$LAB_VAULT_VERSION" '{version: $v}')"; fi
	secrets_apply
	bao_check
	ldap_check
	env_set .ldap "$(jq -n --arg url "$LDAP_URL" --arg base "$LDAP_BASE" '{url: $url, base: $base}')"
}

# scenarios_up: the scenarios lb, otel and webhook (courses/scenarios.star):
# their certificates, the webhook secrets and receiver made here first, the
# course, then their addresses recorded.
scenarios_up() {
	local chosen=() name
	selected lb && chosen+=(lb)
	selected otel && chosen+=(otel)
	selected webhook && chosen+=(webhook)
	((${#chosen[@]})) || return 0
	section "Scenarios: ${chosen[*]}"
	if selected otel; then
		pki_issue otel "DNS:otel.ligo.lab,IP:$(inner_ip otel)"
	fi
	if selected webhook; then
		pki_issue hooks "DNS:hooks.ligo.lab,IP:$(inner_ip hooks)"
		for name in "${HOOKS_NAMES[@]}"; do hooks_secret "$name" >/dev/null; done
		(cd "$REPO_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$LAB_STATE_DIR/webhook-receiver" ./test/lab/webhook-receiver) ||
			die "cannot build the webhook receiver"
	fi
	lab_course scenarios.star -p scenarios="${chosen[*]}" -p lb_memory="$LAB_LB_MEMORY" -p otel_memory="$LAB_OTEL_MEMORY" \
		-p otel_version="$LAB_OTEL_VERSION" -p otel_sha256="$LAB_OTEL_SHA256" -p hooks_memory="$LAB_HOOKS_MEMORY"
	if selected lb; then
		env_set .lb "$(jq -n --arg ip "$(inner_ip lb)" --arg published "$(lxd_ip):$LB_PORT" '{address: $ip, published: $published}')"
		info "lb balances :8443 and :9443 over ligo1 and ligo2; the web UI through it is at https://$(lxd_ip):$LB_PORT/ui/login"
	fi
	if selected otel; then
		env_set .otel "$(jq -n --arg ip "$(inner_ip otel)" --arg version "$LAB_OTEL_VERSION" '{address: $ip, version: $version}')"
		info "otel: collector $LAB_OTEL_VERSION takes OTLP/gRPC with TLS on otel.ligo.lab:$OTEL_PORT"
	fi
	if selected webhook; then
		env_set .hooks "$(jq -n --arg ip "$(inner_ip hooks)" '{address: $ip}')"
		info "hooks: the receiver takes webhooks with TLS on hooks.ligo.lab:$HOOKS_PORT"
	fi
}

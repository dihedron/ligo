# shellcheck shell=bash
# The identity scenario's LDAP directory: OpenLDAP over ldaps only, seeded
# from ldap/seed.ldif (.specs/ligo-test-environment.md, "LDAP"). Passwords
# are random, kept in the state directory, and stored hashed.

LDAP_BASE="dc=ligo,dc=lab"
LDAP_URL="ldaps://ldap.ligo.lab:636"

# ldap_password NAME: the password of a directory account, created once.
ldap_password() {
	local file="$LAB_STATE_DIR/passwords/ldap-$1"
	[[ -f "$file" ]] || (umask 077 && openssl rand -hex 16 >"$file")
	cat "$file"
}

# ldap_admin_conf ARGS: ldapmodify/ldapadd as root over ldapi (SASL EXTERNAL),
# for the directory's configuration and seed.
ldap_admin() { inner_exec ldap "$@" -Q -Y EXTERNAL -H ldapi:///; }

# ldapsearch_as ACCOUNT ARGS: ldapsearch over ldaps as an account of
# ou=services (the bind password from the state directory).
ldapsearch_as() {
	local account="$1"
	shift
	inner_exec ldap env LDAPTLS_CACERT=/etc/ldap/lab-ca.crt ldapsearch -LLL -H "$LDAP_URL" \
		-D "cn=$account,ou=services,$LDAP_BASE" -w "$(ldap_password "$account")" "$@"
}

# ldap_seed adds the entries of seed.ldif that are missing, with fresh
# password hashes.
ldap_seed() {
	local tmp name hash out
	tmp="$(mktemp)"
	cp "$LAB_DIR/ldap/seed.ldif" "$tmp"
	for name in $(grep -o '{{PASSWORD:[a-z-]*}}' "$tmp" | sort -u | sed 's/{{PASSWORD:\(.*\)}}/\1/'); do
		hash="$(inner_exec ldap slappasswd -h '{SSHA}' -s "$(ldap_password "$name")")"
		sed -i "s#{{PASSWORD:$name}}#$hash#" "$tmp"
	done
	inner_push "$tmp" ldap /root/seed.ldif 0600
	rm -f "${tmp:?}"
	out="$(inner_exec ldap sh -c "ldapadd -c -Q -Y EXTERNAL -H ldapi:/// -f /root/seed.ldif 2>&1; rm -f /root/seed.ldif")" || true
	if grep '^ldap_add:' <<<"$out" | grep -v 'Already exists' >&2; then
		die "ldap: cannot load the seed"
	fi
	info "ldap: seeded from ldap/seed.ldif"
}

# ldap_check: ligo-admin-auth binds over ldaps and finds marco and his
# groups; anonymous reads find nothing (step 4's done criterion).
ldap_check() {
	local i
	for i in $(seq 1 30); do
		ldapsearch_as ligo-admin-auth -b "$LDAP_BASE" -s base dn >/dev/null 2>&1 && break
		sleep 1
	done
	ldapsearch_as ligo-admin-auth -b "ou=users,$LDAP_BASE" "(uid=marco)" dn | grep "^dn: uid=marco," >/dev/null ||
		die "ldap: ligo-admin-auth cannot find uid=marco over ldaps"
	local groups
	groups="$(ldapsearch_as ligo-admin-auth -b "ou=groups,$LDAP_BASE" "(member=uid=marco,ou=users,$LDAP_BASE)" cn | awk '/^cn:/ {print $2}' | sort | tr '\n' ' ')"
	[[ "$groups" == "infosec-approvers ledger-leads " ]] || die "ldap: marco's groups are \"$groups\""
	inner_exec ldap env LDAPTLS_CACERT=/etc/ldap/lab-ca.crt ldapwhoami -H "$LDAP_URL" -x \
		-D "uid=marco,ou=users,$LDAP_BASE" -w "$(ldap_password marco)" >/dev/null ||
		die "ldap: marco cannot bind with his password"
	if inner_exec ldap env LDAPTLS_CACERT=/etc/ldap/lab-ca.crt ldapwhoami -H "$LDAP_URL" -x \
		-D "uid=marco,ou=users,$LDAP_BASE" -w wrong >/dev/null 2>&1; then
		die "ldap: a wrong password binds"
	fi
	if inner_exec ldap env LDAPTLS_CACERT=/etc/ldap/lab-ca.crt ldapsearch -LLL -x -H "$LDAP_URL" -b "ou=users,$LDAP_BASE" "(uid=marco)" dn 2>/dev/null | grep '^dn:' >/dev/null; then
		die "ldap: anonymous search finds people"
	fi
	if inner_exec ldap ldapsearch -LLL -x -H ldap://127.0.0.1 -b "$LDAP_BASE" -s base 2>/dev/null; then
		die "ldap: plain ldap:// answers"
	fi
	info "ldap: ligo-admin-auth binds over ldaps and finds marco in: $groups; marco binds with his password, a wrong one fails; anonymous search and plain ldap:// refused"
}

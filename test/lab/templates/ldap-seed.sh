# check: the seed's entries are in the directory, from this seed (it is loaded
# again when it changes: entries already there are kept). The passwords come
# in the environment as PW_<name>, - written _; the directory stores their
# hashes. $1: the seed, with {{PASSWORD:name}} placeholders.
check() {
	[ "$(cat /etc/ldap/seed.sha256 2>/dev/null)" = "$(sha256sum <"$1")" ]
}

apply() {
	tmp=$(mktemp)
	trap 'rm -f "$tmp"' EXIT
	cp "$1" "$tmp"
	for name in $(grep -o '{{PASSWORD:[a-z-]*}}' "$1" | sort -u | sed 's/{{PASSWORD:\(.*\)}}/\1/'); do
		var=PW_$(printf %s "$name" | tr - _)
		hash=$(slappasswd -h '{SSHA}' -s "$(printenv "$var")")
		sed -i "s#{{PASSWORD:$name}}#$hash#" "$tmp"
	done
	out=$(ldapadd -c -Q -Y EXTERNAL -H ldapi:/// -f "$tmp" 2>&1) || true
	if printf '%s\n' "$out" | grep '^ldap_add:' | grep -v 'Already exists' >&2; then
		return 1
	fi
	sha256sum <"$1" >/etc/ldap/seed.sha256
}

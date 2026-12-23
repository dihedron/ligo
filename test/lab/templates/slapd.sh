# check: slapd is installed. Its database's admin password, in ADMIN, is
# never used (the lab administers slapd over ldapi as root); both debconf
# answers must match, or slapd asks forever. debconf has no operation in
# sidereal's core: a debian plugin will.
check() {
	command -v slapd >/dev/null
}

apply() {
	debconf-set-selections <<EOD
slapd slapd/no_configuration boolean false
slapd slapd/domain string ligo.lab
slapd shared/organization string ligo lab
slapd slapd/password1 password $ADMIN
slapd slapd/password2 password $ADMIN
EOD
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq </dev/null
	apt-get install -y -qq slapd ldap-utils </dev/null >/dev/null
}

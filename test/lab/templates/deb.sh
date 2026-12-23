# check: the package $1 is installed at upstream version $2 (its epoch and
# Debian revision aside, as in 1:0.4.2-1). $3: its .deb.
check() {
	v=$(dpkg-query -W -f '${Version}' "$1" 2>/dev/null) || return 1
	v=${v#*:}
	[ "${v%-*}" = "$2" ]
}

apply() {
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$3" </dev/null >/dev/null
}

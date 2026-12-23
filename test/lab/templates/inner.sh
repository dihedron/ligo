# check: the inner LXD is initialized, listens on HTTPS at $3 and trusts the
# courses' client certificate. $1: the preseed, $2: the certificate, $3: the
# listener's address and port.
check() {
	[ "$(lxc config get core.https_address 2>/dev/null)" = "$3" ] || return 1
	fp=$(openssl x509 -in "$2" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr 'A-F' 'a-f')
	lxc config trust list -f csv | grep -q "$(printf %.12s "$fp")"
}

apply() {
	lxc storage show default >/dev/null 2>&1 || lxd init --preseed <"$1"
	lxc config set core.https_address "$3"
	fp=$(openssl x509 -in "$2" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr 'A-F' 'a-f')
	lxc config trust list -f csv | grep -q "$(printf %.12s "$fp")" || lxc config trust add "$2"
}

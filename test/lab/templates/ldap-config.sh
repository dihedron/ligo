# check: slapd serves ldaps and ldapi only, with the lab's certificate and
# TLS 1.2 or later, and the lab's access rules: root in the container (ldapi,
# SASL EXTERNAL) manages the data, for the seed; passwords are only compared
# (bind); ou=ligo-accounts is written by the identity provider alone; nothing
# is readable anonymously. $1: the base. $2: the file of the rules.
cfg() { ldapsearch -Q -LLL -Y EXTERNAL -H ldapi:/// -b "$1" -s base "$2" 2>/dev/null | tr -d '\n '; }

check() {
	grep -q '^SLAPD_SERVICES="ldapi:/// ldaps:///"' /etc/default/slapd &&
		cfg cn=config olcTLSCertificateFile | grep -q /etc/ldap/tls/server.crt &&
		cfg cn=config olcTLSProtocolMin | grep -q 'olcTLSProtocolMin:3.3' &&
		[ "$(cfg 'olcDatabase={1}mdb,cn=config' olcAccess)" = "$(sed -n 's/^olcAccess: /olcAccess:/p' "$2" | sed "s/@BASE@/$1/g" | tr -d '\n ' | sed 's/^/dn:olcDatabase={1}mdb,cn=config/')" ]
}

apply() {
	ldapmodify -Q -Y EXTERNAL -H ldapi:/// >/dev/null <<'LDIF'
dn: cn=config
changetype: modify
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: /etc/ldap/lab-ca.crt
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: /etc/ldap/tls/server.crt
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/ldap/tls/server.key
-
replace: olcTLSProtocolMin
olcTLSProtocolMin: 3.3
LDIF
	sed "s/@BASE@/$1/g" "$2" | ldapmodify -Q -Y EXTERNAL -H ldapi:/// >/dev/null
	sed -i 's#^SLAPD_SERVICES=.*#SLAPD_SERVICES="ldapi:/// ldaps:///"#' /etc/default/slapd
	systemctl restart slapd
}

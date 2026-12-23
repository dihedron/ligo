# check: the target database ledger of ligo-plugin-postgres is as target.sql
# makes it (idempotent: it runs again whenever the file changes), and its
# admin logs in with the password in ADMIN. $1: target.sql, $2: the server's
# address.
check() {
	[ "$(cat /etc/ligo-lab/target.sql.sha256 2>/dev/null)" = "$(sha256sum <"$1")" ] &&
		PGPASSWORD="$ADMIN" psql -X -tAc 'select 1' "host=$2 dbname=ledger user=lab_target_admin sslmode=require" >/dev/null 2>&1
}

apply() {
	sudo -u postgres psql -X -q -v admin_password="$ADMIN" -f "$1" >/dev/null
	sha256sum <"$1" >/etc/ligo-lab/target.sql.sha256
}

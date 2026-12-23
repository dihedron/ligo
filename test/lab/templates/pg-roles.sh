# check: the database ligo and its roles exist (sql/roles.sql, run once). The
# passwords come in the environment: MIGRATOR, APP, READER, DBOS. $1: roles.sql.
check() {
	[ "$(sudo -u postgres psql -X -tAc "select 1 from pg_database where datname = 'ligo'")" = 1 ]
}

apply() {
	sudo -u postgres psql -X -q -v migrator_password="$MIGRATOR" -v app_password="$APP" \
		-v reader_password="$READER" -v dbos_password="$DBOS" -f "$1"
}

# shellcheck shell=bash
# The baseline, snapshots of the inner instances (courses/snapshot.star), and
# stopping and starting the lab. Snapshots are disk only, taken with the
# instances stopped: memory snapshots of VMs that run VMs are not reliable.

SNAPSHOT=baseline

# inner_names: the inner instances, sorted, space separated.
inner_names() { inner list -c n -f csv 2>/dev/null | sort | tr '\n' ' ' | sed 's/ $//'; }

# has_snapshot: true when the lab has its baseline: snapshots of the inner
# instances (courses/snapshot.star).
has_snapshot() { vm_running lxd && inner query "/1.0/instances/pg/snapshots/$SNAPSHOT" >/dev/null 2>&1; }

lab_snapshot() {
	section "Snapshot"
	local names tables
	# the baseline's database is empty: a reset must not bring back an old migration 001
	tables="$(pg_psql migrator -tAc "select count(*) from pg_tables where schemaname in ('public', 'dbos')")" ||
		die "pg: cannot count the tables of the ligo database"
	[ "$tables" = 0 ] || die "the ligo database has $tables tables: recreate it empty before the snapshot"
	names="$(inner_names)"
	lab_course snapshot.star
	jq --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '.snapshot_at = $at' "$LAB_STATE_DIR/env.json" >"$LAB_STATE_DIR/env.json.new" &&
		mv "$LAB_STATE_DIR/env.json.new" "$LAB_STATE_DIR/env.json"
	env_set .snapshot_instances "$(jq -n --arg s "$names" '$s')"
	info "baseline: snapshots of $names"
	lab_start
}

lab_reset() {
	section "Reset"
	lab_course reset.star
	info "inner instances restored to $SNAPSHOT"
	lab_start
}

# lab_stop stops the inner instances, then the lab VM, cleanly.
lab_stop() {
	lab_course stop.star
	info "lab stopped"
}

# lab_start boots the lab VM, starts the inner instances and waits until
# every server answers.
lab_start() {
	lab_course start.star
	pg_wait_ready
	local host
	for host in ligo1 ligo2; do
		if inner_exists "$host"; then
			spire_check "$host"
		fi
	done
	secrets_apply
	if inner_exists ldap; then
		ldap_check
	fi
}

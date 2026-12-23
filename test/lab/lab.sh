#!/usr/bin/env bash
# The ligo lab: LXD virtual machines for the integration and acceptance
# tests. See .specs/ligo-test-environment.md and "lab.sh help".
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$LAB_DIR/../.." && pwd)"

# shellcheck source=lib/common.sh
source "$LAB_DIR/lib/common.sh"
# shellcheck source=lib/preflight.sh
source "$LAB_DIR/lib/preflight.sh"
# shellcheck source=lib/lxd.sh
source "$LAB_DIR/lib/lxd.sh"
# shellcheck source=lib/pki.sh
source "$LAB_DIR/lib/pki.sh"
# shellcheck source=lib/courses.sh
source "$LAB_DIR/lib/courses.sh"
# shellcheck source=lib/inner.sh
source "$LAB_DIR/lib/inner.sh"
# shellcheck source=lib/fetch.sh
source "$LAB_DIR/lib/fetch.sh"
# shellcheck source=lib/spire.sh
source "$LAB_DIR/lib/spire.sh"
# shellcheck source=lib/bao.sh
source "$LAB_DIR/lib/bao.sh"
# shellcheck source=lib/ldap.sh
source "$LAB_DIR/lib/ldap.sh"
# shellcheck source=lib/deploy.sh
source "$LAB_DIR/lib/deploy.sh"
# shellcheck source=lib/echo.sh
source "$LAB_DIR/lib/echo.sh"
# shellcheck source=lib/python.sh
source "$LAB_DIR/lib/python.sh"
# shellcheck source=lib/java.sh
source "$LAB_DIR/lib/java.sh"
# shellcheck source=lib/iac.sh
source "$LAB_DIR/lib/iac.sh"
# shellcheck source=lib/pg.sh
source "$LAB_DIR/lib/pg.sh"
# shellcheck source=lib/snapshot.sh
source "$LAB_DIR/lib/snapshot.sh"
# shellcheck source=lib/serve.sh
source "$LAB_DIR/lib/serve.sh"
# shellcheck source=lib/instances.sh
source "$LAB_DIR/lib/instances.sh"
# shellcheck source=lib/managed.sh
source "$LAB_DIR/lib/managed.sh"
# shellcheck source=lib/campaign.sh
source "$LAB_DIR/lib/campaign.sh"
# shellcheck source=lib/attestation.sh
source "$LAB_DIR/lib/attestation.sh"
# shellcheck source=lib/lb.sh
source "$LAB_DIR/lib/lb.sh"
# shellcheck source=lib/otel.sh
source "$LAB_DIR/lib/otel.sh"
# shellcheck source=lib/hooks.sh
source "$LAB_DIR/lib/hooks.sh"
# shellcheck source=lib/audit.sh
source "$LAB_DIR/lib/audit.sh"
# shellcheck source=lib/release.sh
source "$LAB_DIR/lib/release.sh"
# shellcheck source=lib/soak.sh
source "$LAB_DIR/lib/soak.sh"
# shellcheck source=lib/soak-faults.sh
source "$LAB_DIR/lib/soak-faults.sh"

usage() {
	cat <<USAGE
usage: lab.sh <command> [options]

commands:
  preflight                 check that this machine can run the lab
  up [--scenario S]         build the lab (or complete a partial one); S is
                            storage, identity, ha (adds ligo2), lb (adds
                            HAProxy in front of both), otel (adds an OTLP
                            collector), vault (adds HashiCorp Vault), webhook
                            (adds a webhook receiver) or all
  down                      destroy the lab: VMs, network, project, storage
                            pool and state, after confirmation
  status                    show the lab's VMs and what was recorded
  env                       print the integration tests' environment, as
                            export lines: eval "\$(test/lab/lab.sh env)"
  env --on HOST             the environment of the tests on a ligo host
                            (ligo1, ligo2), one VAR=value per line
  deploy                    build the lab-tagged tests and the plugins and copy
                            them to every ligo host
  test --on HOST [-run REGEX]
                            deploy, then run them on HOST as the user ligo
  test [-run REGEX] [pkg...]
                            run "go test -tags integration" (default ./...)
                            with that environment
  serve [--on HOST|all] install|start|stop|reload|status|logs|test
                            ligo serve on every ligo host (default all; one
                            database, ligo_serve), and its e2e with reload,
                            stop and start; test always runs on all;
                            test-ha (with ligo2) the HA e2e, which stops and
                            kills replicas; test-otel (with otel) the traces;
                            test-webhook (with webhook and ligo2) the webhooks,
                            which stops the receiver and the replicas
                            test-adminclient runs pkg/adminclient against ligo and
                            restarts ligo1 under a wait;
                            test-managed the lock of resources managed by
                            automation (.specs/ligo-managed-resources.md): owner,
                            refusals, containment, hold, release, race, audit;
                            test-faults stops the secrets backend and PostgreSQL
                            under bindings being applied; test-audit exports the
                            audit log, verifies the file offline and prunes it
                            through a backdated checkpoint; test-accounts (with
                            ligo2 and webhook) resets the lab, installs ligo with
                            charter.accounts and runs the accounts' e2e; reset
                            and install again before any other suite;
                            test-accounts-chaos likewise: 300 accounts, races under
                            killed replicas, PostgreSQL and the directory stopped;
                            test-campaign (pre-release campaign) the lifecycle of
                            releases, binding expiry, break-glass limits, the rate
                            limit and the CLI's hold lift; test-attestation the
                            lxd_iid agents' IDs, an agent restarted and stopped
  echo install|status|logs|smoke
                            the echo target on ligo1 (.specs/ligo-echo-target.md)
  echo client USER TARGET [args]
                            echo-client on ligo1 as USER (echo-bound, echo-unbound)
  iac install|status         Terraform and OpenTofu on ligo1 (versions pinned in lab.env)
  iac campaign [NAME...]    the pre-release campaign scenarios (Approval, Hold, Lock, Restart, AgentRestart, Crash, Replica, Burst) with each tool;
                            people's actions are done by a responder on the host
  iac test [-run REGEX]     the provider's tests (tag lab, TF_ACC=1) on ligo1, with each tool;
                            the provider is at LIGO_PROVIDER_DIR (default ../terraform-provider-ligo)
  cli USER ARGS             the ligo CLI on ligo1 as USER (ligo-ops, ligo-approver);
                            stdin passes through, for manifests
  spire <prod|test> [args]  spire-server on that realm's server
  secrets [openbao|vault]   print the secrets backend, or select it and stop the
                            other's servers; then lab.sh reset and serve install
  bao <prod|test> [args]    the bao CLI on that realm's OpenBao, as root token
  vault [args]              the vault CLI on vault-prod, as root token
  ldapsearch [args]         ldapsearch over ldaps as ligo-admin-auth
  psql [--as ROLE | --superuser] [args]
                            psql in the pg container as ligo_ROLE (migrator, app,
                            reader, dbos; default migrator) over TLS, or as
                            postgres over the Unix socket
  soak run                  the soak (.specs/ligo-soak.md): resets the lab, installs
                            ligo for accounts, runs the generator for SOAK_DURATION
                            (default 15m) with SOAK_SEED, SOAK_ACCOUNTS (20, a
                            workload each), SOAK_FAULTS (none, single or all),
                            SOAK_RACE (1: ligo built with -race) and
                            SOAK_MAX_CONNS, and keeps the evidence (a clean
                            tree only, or SOAK_DEV=1 for a trial outside it)
  soak fault NAME...|all     each fault (or A+B pair) against the lab as soak run
                            left it, with its recovery measured
  soak prove                 each mutant of test/lab/soak/mutants on a worktree, run
                            as soak run, must trip its invariant, and the build as
                            committed none (.specs/ligo-soak.md §8)
  release-run               destroy the lab, build a new one and run every suite
                            on OpenBao and on Vault, keeping the evidence in
                            test/lab/.evidence (a clean tree only)
  snapshot                  save the VMs as the lab's baseline
  reset                     return the VMs to the baseline (an empty
                            database), and wait until it answers
  stop / start              stop the VMs cleanly / start them as they were
  ssh <name> [command]      a root shell, or a command, in the lab VM (lxd)
                            or an inner instance (pg, ...)
  logs <name> [unit]        its cloud-init log, or a unit's journal
  help                      this text

settings: lab.env, overridden by lab.local.env and the environment
USAGE
}

# require_lab fails unless "up" has built the lab.
require_lab() {
	if [[ ! -f "$LAB_STATE_DIR/env.json" ]] || ! vm_exists lxd; then
		die "the lab is not built: run lab.sh up"
	fi
}

cmd_up() {
	local scenario=""
	while (($#)); do
		case "$1" in
		--scenario) scenario="$2" && shift 2 ;;
		*) die "up: unknown option $1" ;;
		esac
	done
	select_scenarios "$scenario"
	preflight
	pki_up
	courses_state
	section "Courses: LXD, the lab VM, PostgreSQL"
	lab_course up.star -p scenarios="${LAB_SELECTED[*]}"
	inner_images # the scenarios still built in shell (lb, otel, hooks)
	pg_wait_ready
	pg_record
	if selected identity; then
		identity_up
	fi
	if selected lb; then
		lb_up
	fi
	if selected otel; then
		otel_up
	fi
	if selected webhook; then
		hooks_up
	fi
	# a new snapshot when there is none, or when up added inner instances
	if ! has_snapshot || [[ "$(env_get '.snapshot_instances // ""')" != "$(inner_names)" ]]; then
		lab_snapshot
	fi
	section "Done"
	info "the lab is up: eval \"\$(test/lab/lab.sh env)\", or lab.sh test"
}

cmd_down() {
	confirm "Destroy the ligo lab (VMs, snapshots, network, project, pool, state)?" || die "cancelled"
	lab_course down.star -p destroy="$LAB_PROJECT"
	rm -rf "$LAB_STATE_DIR"
	info "state directory removed"
}

cmd_status() {
	section "VM ($LAB_PROJECT)"
	lxd list -c nsN4 -f compact 2>/dev/null || info "no project $LAB_PROJECT"
	if vm_running lxd; then
		section "Inner instances"
		inner list -c ntsN4 -f compact
	fi
	section "Recorded (env.json)"
	if [[ -f "$LAB_STATE_DIR/env.json" ]]; then jq . "$LAB_STATE_DIR/env.json"; else info "nothing recorded"; fi
}

cmd_env() {
	require_lab
	if [[ "${1:-}" == --on ]]; then
		ligo_host "${2:-}"
		env_ligo
		return
	fi
	local role upper
	for role in migrator app reader dbos; do
		upper="$(tr '[:lower:]' '[:upper:]' <<<"$role")"
		printf 'export LIGO_TEST_PG_%s_DSN=%q\n' "$upper" "$(pg_dsn "$role")"
	done
	printf 'export LIGO_TEST_TARGET_ADMIN_DSN=%q\n' "postgres://lab_target_admin:$(password target-admin)@$(lxd_ip):5432/ledger?sslmode=verify-full&sslrootcert=$LAB_STATE_DIR/pki/ca.crt"
}

cmd_test() {
	require_lab
	if [[ "${1:-}" == --on ]]; then
		ligo_host "${2:-}"
		local host="$2"
		shift 2
		test_on "$host" "$@"
		return
	fi
	local args=() pkgs=()
	while (($#)); do
		case "$1" in
		-run) args+=(-run "$2") && shift 2 ;;
		*) pkgs+=("$1") && shift ;;
		esac
	done
	((${#pkgs[@]})) || pkgs=(./...)
	eval "$(cmd_env)"
	cd "$REPO_DIR"
	# -p 1: the packages share one database, and the singletons act on all of it
	go test -count=1 -p 1 -tags integration "${args[@]}" "${pkgs[@]}"
}

cmd_psql() {
	require_lab
	case "${1:-}" in
	--superuser) shift && pg_superuser "$@" ;;
	--as) local role="$2" && shift 2 && pg_psql "$role" "$@" ;;
	*) pg_psql migrator "$@" ;;
	esac
}

# on NAME ARGS: runs ARGS in the lab VM ("lxd") or in an inner instance.
on() {
	local name="$1"
	shift
	if [[ "$name" == lxd ]]; then lxd exec lxd -- "$@"; else inner_exec "$name" "$@"; fi
}

cmd_ssh() {
	local name="${1:?ssh: lxd or an inner instance?}"
	shift
	if (($#)); then
		on "$name" "$@"
	elif [[ "$name" == lxd ]]; then
		lxd exec lxd -- bash -l
	else
		lxd exec lxd -t -- lxc exec "$name" -- bash -l
	fi
}

cmd_logs() {
	local name="${1:?logs: lxd or an inner instance?}"
	if (($# > 1)); then on "$name" journalctl --no-pager -u "$2"; else on "$name" cat /var/log/cloud-init-output.log; fi
}

main() {
	local command="${1:-help}"
	(($#)) && shift
	load_settings
	ensure_lxd_access "$command" "$@"
	case "$command" in
	preflight) preflight ;;
	up) cmd_up "$@" ;;
	down) cmd_down ;;
	status) cmd_status ;;
	env) cmd_env "$@" ;;
	deploy) cmd_deploy ;;
	test) cmd_test "$@" ;;
	serve) cmd_serve "$@" ;;
	echo) cmd_echo "$@" ;;
	iac) cmd_iac "$@" ;;
	cli) require_lab && [[ $# -ge 1 ]] && cli "$@" ;;
	psql) cmd_psql "$@" ;;
	spire) require_lab && spire "$@" ;;
	secrets) require_lab && cmd_secrets "$@" ;;
	bao) require_lab && bao "$@" ;;
	vault) require_lab && server_cli vault-prod "$@" ;;
	ldapsearch) require_lab && ldapsearch_as ligo-admin-auth "$@" ;;
	release-run) cmd_release_run ;;
	soak) cmd_soak "$@" ;;
	snapshot) require_lab && lab_snapshot ;;
	reset) require_lab && lab_reset ;;
	stop) require_lab && lab_stop ;;
	start) require_lab && lab_start ;;
	ssh) cmd_ssh "$@" ;;
	logs) cmd_logs "$@" ;;
	help | -h | --help) usage ;;
	*) usage >&2 && exit 2 ;;
	esac
}

main "$@"

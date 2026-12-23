# shellcheck shell=bash
# The otel scenario: an OTLP collector in its own container, so that traces
# survive a replica being killed. It takes OTLP/gRPC over TLS from the lab CA
# and writes the spans to a file the e2e reads
# (.specs/ligo-test-environment.md, "The OTLP collector otel").

OTEL_PORT=4317
OTEL_TRACES=/var/lib/otelcol/traces.jsonl

# serve_test_otel: traces end to end (10.1b, §10.1): a request with a sampled
# traceparent through one replica, its approval through the other, a binding
# applied, a second one that fails at the target; then the collector's file,
# read by the test on ligo1.
serve_test_otel() {
	inner_exists otel || die "serve test-otel needs the collector: lab.sh up --scenario otel"
	inner_exec ligo1 grep -q otlp_endpoint /etc/ligo/server.yaml || die "ligo has no collector configured: lab.sh serve install"
	deploy_tests
	section "Traces of ligo serve"
	local other rc=0
	other="$(ligo_hosts | tail -1)"
	E2E_SUFFIX="$(openssl rand -hex 4)"
	E2E_TRACE="$(openssl rand -hex 16)"
	serve_admins
	serve_e2e '^TestServeE2EApply$' ligo1 "$other" || die "TestServeE2EApply failed"
	# EnsureTarget's GRANT fails while the role has another name
	pg_superuser -d "$SERVE_DB" -c 'ALTER ROLE "LEDGER_RO_ROLE" RENAME TO "LEDGER_RO_ROLE_AWAY"' >/dev/null
	serve_e2e '^TestServeTraceFailed$' ligo1 "$other" || rc=$?
	pg_superuser -d "$SERVE_DB" -c 'ALTER ROLE "LEDGER_RO_ROLE_AWAY" RENAME TO "LEDGER_RO_ROLE"' >/dev/null
	((rc == 0)) || die "TestServeTraceFailed failed"
	sleep 10 # the SDK exports every 5s, the collector's file flushes every 1s
	inner_exec otel cat "$OTEL_TRACES" | inner_exec ligo1 sh -c "cat >'$LIGO1_E2E/traces.jsonl' && chmod 0644 '$LIGO1_E2E/traces.jsonl'"
	serve_e2e '^TestServeTraceFile$' ligo1 "$other" || die "TestServeTraceFile failed"
	info "traces reach the collector over TLS from $(ligo_hosts | xargs), in the caller's trace, without secrets or error text"
}

"""The scenarios lb, otel and webhook, each in its own inner container
(.specs/ligo-test-environment.md): HAProxy in front of the ligo hosts, an
OTLP collector, and the webhook receiver. lab.sh issues their certificates,
makes the webhook secrets and builds the receiver first, and records their
addresses after."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//pkg", "pkg")
load("@op//service", "service")
load("@op//user", "user")
load("//courses/settings.star", "container", "ct_host", "inner", "inner_ip", "lab_params", "outer", "publish", "pw", "render",
     "unit", "vm_host")

PARAMS = lab_params(
    scenarios = param.string(default = ""),  # lb, otel, webhook: space separated
    lb_memory = param.string(default = "256MiB"),
    otel_memory = param.string(default = "512MiB"),
    otel_version = param.string(default = "0.163.2"),
    otel_sha256 = param.string(default = ""),
    hooks_memory = param.string(default = "256MiB"),
)

LB_PORT = 9445  # the lab VM's port that publishes lb's web UI (:9443)
OTEL_PORT = 4317
OTEL_TRACES = "/var/lib/otelcol/traces.jsonl"
HOOKS = ["oncall", "dba", "elsewhere"]

def main(ctx):
    p = ctx.params
    vm = vm_host(outer(p), p)
    il = inner(p)
    parts = {"lb": lb, "otel": otel, "webhook": hooks}
    chosen = [s for s in p.scenarios.split(" ") if s]
    for s in chosen:
        if s not in parts:
            fail("scenario %r: lb, otel or webhook" % s)
    join([spawn(parts[s], p, il, vm) for s in chosen])

def running(h, name, changed):
    """A service enabled and started, restarted when its files changed, and
    active."""
    service.service(h, name = name, state = "started", enabled = True, daemon_reload = True, _become = True)
    if any(changed):
        service.restart(h, name = name, _become = True)
    retry(lambda: cmd.query(h, script = "systemctl is-active --quiet " + name), attempts = 10, delay = "1s")

def lb(p, il, vm):
    """HAProxy, TCP passthrough on :8443 and :9443 over the ligo hosts, so
    that client SVIDs reach ligo; its :9443 published on the lab VM."""
    container(il, p, "lb", p.lb_memory, devices = {"admin-ui": publish(p, "lb", LB_PORT, 9443)})
    h = ct_host(il, p, vm, "lb")
    pkg.package(h, name = "haproxy", _become = True)
    pkg.package(h, name = "socat", _become = True)
    servers = [{"name": n, "address": inner_ip(p, n)} for n in ["ligo1", "ligo2"]]
    changed = file.content(h, path = "/etc/haproxy/haproxy.cfg", mode = "0644", _become = True,
                           data = render("templates/haproxy.cfg", ports = [8443, 9443], servers = servers)).changed
    cmd.query(h, script = "haproxy -c -q -f /etc/haproxy/haproxy.cfg")
    running(h, "haproxy", [changed])

def otel(p, il, vm):
    """The OpenTelemetry Collector, pinned by its SHA-256, as the user
    otelcol: OTLP/gRPC over TLS in, spans to a file the e2e reads."""
    container(il, p, "otel", p.otel_memory)
    h = ct_host(il, p, vm, "otel")
    tarball = "otelcol-contrib_%s_linux_amd64.tar.gz" % p.otel_version
    url = "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v%s/%s" % (p.otel_version, tarball)
    bin = "/opt/otelcol-" + p.otel_version
    file.directory(h, path = "/var/cache/ligo-lab", mode = "0755", _become = True)
    file.download(h, url = url, sha256 = p.otel_sha256, dest = "/var/cache/ligo-lab/" + tarball, mode = "0644", _become = True)
    file.directory(h, path = bin, mode = "0755", _become = True)
    file.unpack(h, host_src = "/var/cache/ligo-lab/" + tarball, dest = bin, creates = bin + "/otelcol-contrib", _become = True)
    user.user(h, name = "otelcol", system = True, create_home = False, shell = "/usr/sbin/nologin", _become = True)
    file.directory(h, path = "/etc/otelcol", owner = "root", group = "otelcol", mode = "0750", _become = True)
    changed = [
        file.copy(h, src = ".state/pki/otel.crt", dest = "/etc/otelcol/otel.crt", mode = "0644", _become = True).changed,
        file.copy(h, src = ".state/pki/otel.key", dest = "/etc/otelcol/otel.key", group = "otelcol", mode = "0640", _become = True).changed,
        file.content(h, path = "/etc/otelcol/config.yaml", group = "otelcol", mode = "0640", _become = True,
                     data = render("templates/otelcol.yaml", port = OTEL_PORT, traces = OTEL_TRACES)).changed,
        unit(h, "otelcol", description = "OpenTelemetry Collector", user = "otelcol", state = "otelcol",
             exec = bin + "/otelcol-contrib --config=/etc/otelcol/config.yaml").changed,
    ]
    running(h, "otelcol", changed)

def hooks(p, il, vm):
    """The webhook receiver lab.sh built, which checks the signatures of
    ligo's notifications with the secrets lab.sh made, as the user hooks."""
    container(il, p, "hooks", p.hooks_memory)
    h = ct_host(il, p, vm, "hooks")
    user.user(h, name = "hooks", system = True, create_home = False, shell = "/usr/sbin/nologin", _become = True)
    file.directory(h, path = "/etc/webhook-receiver", owner = "root", group = "hooks", mode = "0750", _become = True)
    secrets = {n: pw("hook-" + n) for n in HOOKS}
    changed = [
        file.copy(h, src = ".state/webhook-receiver", dest = "/usr/local/bin/webhook-receiver", mode = "0755", _become = True).changed,
        file.copy(h, src = ".state/pki/hooks.crt", dest = "/etc/webhook-receiver/hooks.crt", mode = "0644", _become = True).changed,
        file.copy(h, src = ".state/pki/hooks.key", dest = "/etc/webhook-receiver/hooks.key", group = "hooks", mode = "0640", _become = True).changed,
        file.content(h, path = "/etc/webhook-receiver/env", group = "hooks", mode = "0640", _become = True,
                     secret_data = render("templates/hooks.env", **secrets)).changed,
        unit(h, "webhook-receiver", description = "The lab's webhook receiver", user = "hooks", state = "webhook-receiver",
             envfile = "/etc/webhook-receiver/env",
             exec = "/usr/local/bin/webhook-receiver -listen :8443 -cert /etc/webhook-receiver/hooks.crt " +
                    "-key /etc/webhook-receiver/hooks.key -log /var/lib/webhook-receiver/events.jsonl").changed,
    ]
    running(h, "webhook-receiver", changed)

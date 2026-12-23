"""PostgreSQL of the storage scenario (ligo-test-environment.md, "storage"):
Ubuntu's PostgreSQL in the container pg, TLS only with the lab CA, the
roles and database of §4.1, the target database of ligo-plugin-postgres,
published on the lab VM's address."""

load("@op//cmd", "cmd")
load("@op//file", "file")
load("@op//local", "local")
load("@op//lxd", "lxd")
load("@op//pkg", "pkg")
load("@op//service", "service")
load("//courses/settings.star", "CA", "LDAP_BASE", "container", "ct_host", "inner_ip", "publish")

def pw(name):
    return secret("file:.state/passwords/" + name)

def pg_up(p, il, vm):
    container(il, p, "pg", p.pg_memory, devices = {"postgres": publish(p, "pg", 5432, 5432)})
    h = ct_host(il, p, vm, "pg")
    pkg.package(h, name = "postgresql", update_cache = True, _become = True)
    pkg.package(h, name = "ldap-utils", _become = True)
    conf = "/etc/postgresql/%s/main" % p.pg_major
    # /etc/postgresql belongs to postgres: written as postgres
    file.directory(h, path = "/etc/postgresql/ligo-lab", mode = "0755", _become = "postgres")
    file.directory(h, path = "/etc/ligo-lab", mode = "0755", _become = True)
    certs = [
        file.copy(h, src = ".state/pki/pg.crt", dest = "/etc/postgresql/ligo-lab/server.crt", mode = "0644", _become = "postgres"),
        file.copy(h, src = ".state/pki/pg.key", dest = "/etc/postgresql/ligo-lab/server.key", mode = "0600", _become = "postgres"),
    ]
    file.copy(h, src = CA, dest = "/etc/ligo-lab/ca.crt", mode = "0644", _become = True)
    nets = {"inner": p.inner_subnet + ".0/24", "lab": p.subnet + ".0/24"}
    changed = [c.changed for c in certs] + [
        file.content(h, path = conf + "/conf.d/ligo-lab.conf", mode = "0644", _become = "postgres",
                     data = template.render(local.read(src = "templates/pg-ligo-lab.conf").out.content, address = inner_ip(p, "pg"))).changed,
        file.content(h, path = conf + "/pg_hba.conf", mode = "0640", _become = "postgres",
                     data = template.render(local.read(src = "templates/pg_hba.conf").out.content, base = LDAP_BASE, **nets)).changed,
    ]
    # libldap reads the directory's CA from ldap.conf (pg_hba's ldap lines)
    file.line(h, path = "/etc/ldap/ldap.conf", line = "TLS_CACERT /etc/ligo-lab/ca.crt", match = "^TLS_CACERT", _become = True)
    unit = "postgresql@%s-main" % p.pg_major
    service.service(h, name = unit, state = "started", enabled = True, _become = True)
    if any(changed):
        service.restart(h, name = unit, _become = True)
    file.copy(h, src = "sql/roles.sql", dest = "/etc/ligo-lab/roles.sql", mode = "0644", _become = True)
    file.copy(h, src = "sql/target.sql", dest = "/etc/ligo-lab/target.sql", mode = "0644", _become = True)
    retry(lambda: cmd.query(h, script = "sudo -u postgres psql -X -tAc 'select 1'", _become = True), attempts = 30, delay = "1s")
    cmd.ensure(h, src = "templates/pg-roles.sh", args = ["/etc/ligo-lab/roles.sql"], _become = True, secret_env = {
        "MIGRATOR": pw("migrator"), "APP": pw("app"), "READER": pw("reader"), "DBOS": pw("dbos"),
    })
    cmd.ensure(h, src = "templates/pg-target.sh", args = ["/etc/ligo-lab/target.sql", inner_ip(p, "pg")], _become = True,
               secret_env = {"ADMIN": pw("target-admin")})

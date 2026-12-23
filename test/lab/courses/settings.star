"""The settings of the lab's courses, as lab.env has them (lab.sh passes them
as parameters), and what the courses share: the addresses, the endpoints and
the hosts (.specs/ligo-lab-courses.md)."""

load("@op//file", "file")
load("@op//local", "local")
load("@op//lxd", "lxd")

OWNER = "user.ligo-lab"
SNAPSHOT = "baseline"
CA = ".state/pki/ca.crt"
LDAP_BASE = "dc=ligo,dc=lab"

def lab_params(**more):
    """The parameters of the lab's courses: lab.sh passes those of lab.env."""
    return params(
        project = param.string(default = "ligo-lab"),
        network = param.string(default = "ligo-lab"),
        subnet = param.string(default = "10.252.0"),  # the first three parts of LAB_SUBNET
        inner_subnet = param.string(default = "10.253.0"),  # of LAB_INNER_SUBNET
        pool = param.string(default = "ligo-lab"),
        pool_driver = param.string(default = "dir"),
        pool_size = param.string(default = "80GiB"),
        storage = param.string(default = ""),  # the pool's directory; empty: where LXD keeps its own
        image = param.string(default = "ubuntu:24.04"),
        cpus = param.string(default = "4"),
        memory = param.string(default = "8GiB"),
        disk = param.string(default = "60GiB"),
        lxd_host = param.int(default = 20),
        inner_channel = param.string(default = "5.21/stable"),
        inner_pool_size = param.string(default = "45GiB"),
        pg_memory = param.string(default = "1GiB"),
        pg_host = param.int(default = 10),
        pg_major = param.string(default = "16"),
        **more
    )

# The inner instances' host parts in the inner subnet.
HOSTS = {"spire-prod": 20, "spire-test": 21, "bao-prod": 30, "bao-test": 31, "vault-prod": 32, "ldap": 40,
         "ligo1": 50, "ligo2": 51, "lb": 60, "otel": 70, "hooks": 71}

def vm_ip(p):
    return "%s.%d" % (p.subnet, p.lxd_host)

def inner_gateway(p):
    return p.inner_subnet + ".1"

def inner_ip(p, name):
    return "%s.%d" % (p.inner_subnet, p.pg_host if name == "pg" else HOSTS[name])

def outer(p):
    """The host's LXD, in the lab's project."""
    return lxd.connect(project = p.project, owner = OWNER)

def inner(p):
    """The LXD of the lab VM, over HTTPS: the client certificate lab.sh made,
    the server certificate up.star read. No owner: all of it is the lab's."""
    return lxd.connect(url = "https://%s:8443" % vm_ip(p),
                       client_cert = secret("file:.state/inner-client.crt"),
                       client_key = secret("file:.state/inner-client.key"),
                       server_cert = secret("file:.state/inner-server.crt"))

def pw(name):
    """A password lab.sh made."""
    return secret("file:.state/passwords/" + name)

def render(src, **data):
    return template.render(local.read(src = src).out.content, **data)

def unit(h, name, **data):
    """A systemd unit from templates/unit.service; state and envfile are
    optional."""
    d = {"state": "", "envfile": "", "runtime": "", "after": ""}
    d.update(data)
    return file.content(h, path = "/etc/systemd/system/%s.service" % name, mode = "0644", _become = True,
                        data = render("templates/unit.service", **d))

def user_data(p):
    key = local.read(src = ".state/id_ed25519.pub").out.content.strip()
    return template.render(local.read(src = "templates/ct-user-data.yaml").out.content, key = key)

def container(il, p, name, memory, devices = {}):
    """An inner container at its address, with the user deploy, running,
    cloud-init done."""
    devs = {"eth0": {"type": "nic", "network": "inner", "name": "eth0", "ipv4.address": inner_ip(p, name)}}
    devs.update(devices)
    lxd.instance(il, name = name, image = p.image, state = "running",
        config = {"limits.memory": memory, "boot.autostart": "true", "cloud-init.user-data": user_data(p)},
        devices = devs)
    cloud_init_done(il, name)

def publish(p, name, port, target):
    """A proxy device: an instance's port on the lab VM's lab address; nat mode
    keeps the client's address."""
    return {"type": "proxy", "nat": "true", "listen": "tcp:%s:%d" % (vm_ip(p), port), "connect": "tcp:%s:%d" % (inner_ip(p, name), target)}

def host_key(lx, name):
    return lxd.file_get(lx, instance = name, path = "/etc/ssh/ssh_host_ed25519_key.pub").out.content

def vm_host(lp, p):
    """The lab VM, by SSH, as deploy."""
    return host("lxd", address = vm_ip(p), user = "deploy", become = "sudo", host_key = host_key(lp, "lxd"))

def ct_host(il, p, vm, name):
    """An inner instance, by SSH through the lab VM, as deploy."""
    return host(name, address = inner_ip(p, name), user = "deploy", become = "sudo",
                host_key = host_key(il, name), jump = vm)

def cloud_init_done(lx, name):
    """Waits for cloud-init in an instance; 2 is done, with warnings."""
    r = lxd.exec_query(lx, instance = name, argv = ["cloud-init", "status", "--wait"]).out
    if r.rc not in (0, 2):
        fail("%s: cloud-init status --wait exited %d: %s (lab.sh logs %s)" % (name, r.rc, r.stdout.strip(), name))

def running(lx, name):
    return json.decode(lxd.info(lx, kind = "instance", name = name).out.json).get("status") == "Running"

def inner_types(il):
    """The inner instances, each with its type: lxd.instance refuses another."""
    return {i["name"]: i["type"] for i in json.decode(lxd.query(il, path = "/1.0/instances?recursion=1").out.json)}

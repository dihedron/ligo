# ligo: the lab built by sidereal courses

**Status:** proposed 2026-12-23, for review. Requirements: `ligo-test-environment.md` (the lab, its scenarios and `lab.sh`), AGENTS.md rules 10, 14 and 15. References: veho's lab, which made the same move first (veho `.specs/veho-lab-courses.md`, `test/lab/courses/`); the LXD plugin (sidereal `.specs/sidereal-lxd-plugin.md`); the sidereal engine (sidereal `.specs/sidereal-core-engine.md`).

## 1. Purpose and scope

Today `lab.sh` builds the lab with `lxc` commands, and with shell that runs in the instances through `lxc exec`. This spec moves the build into sidereal courses. A course says what the lab is, applies only the differences and shows them as diffs. A second `up` changes nothing.

The lab has three layers, and the courses cover all three:

1. **The host's LXD:** the storage pool, the network, the project and the VM `lxd`. Courses use the LXD plugin on the local socket.
2. **The inner LXD, in the VM:** the bridge `inner`, the containers, the nested VMs `ligo1` and `ligo2`, their proxy devices, and the inner LXD's identities for the SPIRE servers. Courses use the LXD plugin over HTTPS, with a client certificate the VM's LXD trusts and its pinned server certificate.
3. **The servers, in the instances:** PostgreSQL, the SPIRE servers and agents, OpenBao and Vault, OpenLDAP, HAProxy, the OTLP collector and the webhook receiver. Courses log in over SSH as `deploy`, through the VM as a jump host, and use sidereal's operations.

The lab is also a test of sidereal. Where a step needs something sidereal or the plugin lacks, sidereal or the plugin gets it, rather than a workaround in the course.

**Stays in shell, unchanged:** `lab.sh` as the interface (the same commands with the same results), and every action on a lab that exists: `serve` and its suites, `deploy`, `test`, `echo`, `iac`, `campaign`, `soak`, the instances and accounts suites, `env`, `status`, `logs`, `secrets` (the choice of the backend). They drive ligo, often to break it on purpose; a course would add nothing to them.

**Stays in shell, for a reason:**

- Courses see no randomness (sidereal spec §3): the PKI, the passwords, the SSH key and the client certificates of the inner LXD (the courses' and the SPIRE servers') are made by `lab.sh` into `.state`, as today. Courses read them as `secret("file:...")`.
- sidereal writes no secret to the controller's disk (sidereal spec §6, `local.write`). OpenBao's and Vault's initialization prints the unseal key and the root token, so `bao operator init` stays in `lab.sh`, which keeps them in `.state/<server>.json` as today. The courses read the unseal key and the root token from files `lab.sh` derives from it (`.state/passwords/<server>-unseal`, `-root`), as secrets.
- Downloads checked against a signature (lxd-spiffe's checksums, signed with a pinned key) stay in `fetch.sh`: the course copies the verified file with `file.copy`.

## 2. Decisions

| Decision | Choice | Why |
| --- | --- | --- |
| Tool | sidereal 0.3.0 or later and its LXD plugin 0.1.4 or later, pinned by hash in `test/lab/sidereal.lock` | The versions veho's rebuild brought: a jump through a runtime host, secret templates, `cmd.ensure` environments, `http` with a private CA; 0.1.3 and 0.1.4 keep the inner LXD's TLS identities and auth groups (§7) |
| Where the courses live | `test/lab/` is the project (`sidereal.yaml`, `sidereal.lock`); courses in `test/lab/courses/`, the static text they render in `test/lab/templates/` | As veho's; `.state` is a project directory |
| Settings | `lab.sh` passes those of `lab.env` as parameters; `courses/settings.star` declares them with the same defaults | `lab.env` and `lab.local.env` stay the only place to change the lab |
| Tag of the outer layer | `owner = "user.ligo-lab"` on the local endpoint | The same key as today |
| Tag of the inner layer | None | The inner LXD belongs to the lab VM |
| The inner LXD's listener | `core.https_address = ":8443"`: on the bridge `inner`, where the SPIRE servers reach it as today, and on the VM's lab address, where the courses reach it from the host. Nothing of the lab is published on the VM's `:8443` | One listener for both clients |
| The inner pool | `btrfs`, in a loop file inside the VM (`LAB_INNER_POOL_SIZE`, default 45GiB) | `ligo1` and `ligo2` are VMs of 20 GiB: in a `dir` pool their snapshots copy the whole disk, and two of them do not fit the VM's 60 GiB twice. Inside the VM LXD runs as root, so a loop file is allowed |
| Baseline | A snapshot `baseline` of each inner instance, taken stopped, instead of a snapshot of the lab VM. `reset` restores those that have one and removes the others | In a `dir` pool on the host, a snapshot of the VM copies its 60 GiB disk, and a restore copies it again: the pool moves to `/data`, which cannot hold it twice. Inner snapshots on btrfs are instant |
| Pool on the host | `LAB_STORAGE_SOURCE` names the pool's directory; on this host a dataset of the ZFS pool of `/data` (`LAB_STORAGE_DRIVER=zfs`, `data/ligo-lab`), through `lab.local.env`; `size` goes only to a pool in a loop file | The host's root file system is nearly full |
| SSH to the instances | Each instance's cloud-init adds the user `deploy` with the lab key and sudo; host keys are read through LXD (`lxd.file_get`); the VM `lxd` is a runtime `host()` and the jump of the others | No `known_hosts` to trust on first use |
| Downloads | SPIRE and OpenBao: `file.download` on the instance, the SHA-256 from the release's checksums through `http.get`. Vault and the collector: likewise or pinned. lxd-spiffe's packages: verified by `fetch.sh`, then `file.copy` | The same verification as today |
| Secrets in files | Rendered configuration with passwords: `file.content(secret_data = template.render(...))`; the LDAP seed's password hashes made in the container by `slappasswd`, with the passwords in `secret_env` | No password in events |
| The inner LXD's identities | The groups `spire-prod` and `spire-test` and their TLS identities through `lxd.object` (`auth/groups`, `auth/identities/tls`), their permissions in the group's body | The plugin's generic operation covers them; an operation of their own if it does not |

## 3. The courses

| Course | Does | Replaces |
| --- | --- | --- |
| `up.star` | Layer 1: pool, network, project, the VM with its cloud-init. Layer 2: the inner LXD's bootstrap (preseed with the btrfs pool and the bridge `inner`, trust, listener). Layer 3: `pg`, with its proxy device; with the identity scenario `identity.star`; then the other selected scenarios | `lxd_up`, `lxd_vm_up`, `pg_up` and the scenarios' `*_up` |
| `identity.star` | `ligo1` (and `ligo2` with ha), the SPIRE servers with their LXD identities, the agents and entries, OpenBao (and Vault with its scenario) installed and configured, OpenLDAP with its seed | `identity_spire_up`, `identity_bao_up`, `vault_up`, `ldap_up` |
| `scenarios.star` | `lb`, `otel`, `hooks`, each by a parameter | `lb_up`, `otel_up`, `hooks_up` |
| `snapshot.star` | Each inner instance stopped and its snapshot `baseline` replaced; a baseline of the VM from before removed | The LXD part of `lab_snapshot` |
| `reset.star` | Each inner instance with a baseline stopped and restored; the others removed | `lab_reset` |
| `start.star` | The VM running, the inner instances running, the waits (PostgreSQL ready, the SPIRE agents' SVIDs, the backend unsealed, LDAP answering) | `lab_start`, `secrets_apply` |
| `stop.star` | The inner instances, then the VM, stopped cleanly | `lab_stop` |
| `down.star` | The VM, the project with its profile devices, the network and the pool absent; only with `-p destroy=` the project's name | `cmd_down`, `lxd_down` |

`lab.sh` keeps its commands. `up` runs the preflight, the PKI and the passwords, then `up.star` up to the OpenBao servers' start, then `bao operator init` for a server that is not initialized, then the rest; then `record` and the snapshot as today.

## 4. Requirements

- **R1.** `lab.sh up --scenario all` on a host without the lab builds a lab whose integration tests (`lab.sh test`) and `serve test` pass.
- **R2.** A second `lab.sh up` reports no change in the courses.
- **R3.** An object of the host's LXD with the same name and without `user.ligo-lab=yes` stops `up` with the plugin's refusal, and is not changed.
- **R4.** `down` without `-p destroy=` the project's name removes nothing; with it, only tagged objects of the host's LXD.
- **R5.** The preflight fails with a clear message when `sidereal` is missing or older than 0.3.0, or when the plugin does not answer.
- **R6.** No password, key, unseal key or token appears in a course's output, its events or the logbook.
- **R7.** `snapshot`, `reset`, `start` and `stop` keep their checks and their waits; a reset returns the inner instances, not the lab VM's disk.
- **R8.** The lab moves off the root file system: its pool is in `LAB_STORAGE_SOURCE`.

## 5. Threat model

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| A course removes something of the host's that is not the lab's | The outer endpoint changes and deletes only objects tagged `user.ligo-lab=yes`; `down.star` needs `-p destroy=` the project's name, passed only after the prompt | A tag is a config key anyone with access to LXD can set |
| The inner LXD's listener is reached by someone else | It is on the inner bridge and the lab subnet, both host-local; it trusts the courses' certificate and the two SPIRE servers' (restricted groups); the plugin pins its server certificate | Anyone with this host's account can read `.state` |
| The unseal key or the root token leaks | Made by `bao operator init` in `lab.sh`, kept in `.state` (mode 0600); courses read them as secrets; never in a command line (`secret_env`) | As today: the lab's OpenBao is a test server |
| A password leaks in a configuration or the LDAP seed | Secret templates written with `secret_data`; the seed's hashes made in the container from passwords passed in `secret_env` | A secret passed as a plain string is not redacted: review checks every `secret(...)` |
| A download is replaced | Checksums from the release over HTTPS, lxd-spiffe's signed with a pinned key (in `fetch.sh`), checked by `file.download` before the file moves into place | The same trust in GitHub's TLS as today |
| SSH accepts a host it should not | Host keys come from the instances through LXD's API | The LXD API is the root of trust, as `lxc exec` is today |

## 6. Steps

1. This spec.
2. Stage 1: `up.star` for layers 1 and 2 and `pg`, `snapshot`, `reset`, `start`, `stop`, `down`; the lab rebuilt on `/data`; the storage scenario's integration tests pass; a second `up` changes nothing.
3. Stage 2: `identity.star`; `lab.sh test` and `serve test` pass.
4. Stage 3: `scenarios.star`; the suites of `ha`, `lb`, `otel` and `webhook` pass.
5. The shell the courses replaced is removed; `ligo-test-environment.md` points to this spec.

## 7. What the rebuild changed in sidereal

Gaps found in the stages, with their PRs:

| Gap | Fix |
|---|---|
| An identity of the inner LXD takes its certificate as `certificate` on creation and gives it back as `tls_certificate`, so `lxd.object` saw a change on every run | `create_body` on `lxd.object`: fields sent only at creation, never compared (plugin PR #17, 0.1.3) |
| LXD's PATCH of an auth group adds permissions instead of setting them, and 5.21 drops those the group has: the second run left SPIRE's group with none, and attestation failed with `instance_not_found` | `lxd.object` changes with PUT, the object read with the fields of `body` put in; lists compared in any order, since LXD sorts a group's permissions (plugin PR #19, 0.1.4) |
| A course that builds one runtime host twice holds two connections, both with the run's lease; the second release failed with "mv: cannot stat '/tmp/.sidereal-lease'" | `lease_release` takes a lease already gone as released (sidereal PR #44, 0.3.1) |

Not gaps: `lxd.instance` refuses an instance of another type than the one given, so the lifecycle courses pass each inner instance's type, read from LXD; the lxd-spiffe plugin refuses a SPIRE key readable by its group (SEC-08), so the keys are `0400`; no operation answers debconf, so `slapd.sh` preseeds it.

Known: a second `up` with the vault scenario starts `vault-prod` again (one change), because `secrets_apply` stops the backend not in use; the course starts it so that lab.sh can unseal and configure it. `file.unpack` of a zip needs `unzip` on the target, by design (spec §10 of sidereal: anything beyond the required tools is feature-tested), so the course installs it on `vault-prod`.

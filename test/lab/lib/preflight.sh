# shellcheck shell=bash
# The preflight: checks that this machine can run the lab
# (.specs/ligo-test-environment.md, "Preflight").

# size_mib SIZE: a size such as 2GiB or 512MiB, in MiB.
size_mib() {
	case "$1" in
	*GiB) printf '%d' $((${1%GiB} * 1024)) ;;
	*MiB) printf '%d' "${1%MiB}" ;;
	*) die "size \"$1\" must end with GiB or MiB" ;;
	esac
}

preflight() {
	section "Preflight"
	preflight_host
	preflight_lxd
	preflight_resources
	preflight_software
	preflight_network
	if ((CHECK_FAILS > 0)); then
		die "preflight: $CHECK_FAILS check(s) failed"
	fi
	info "preflight passed ($CHECK_WARNS warning(s))"
}

preflight_host() {
	if [[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]]; then
		ok "Linux on x86-64"
	else
		fail "the lab needs Linux on x86-64, not $(uname -s) on $(uname -m)"
	fi
	if [[ -r /dev/kvm && -w /dev/kvm ]]; then
		ok "/dev/kvm usable"
	else
		fail "/dev/kvm missing or not usable: enable virtualization, and join the kvm group"
	fi
	local nested
	nested="$(cat /sys/module/kvm_amd/parameters/nested /sys/module/kvm_intel/parameters/nested 2>/dev/null | head -1 || true)"
	if [[ "$nested" == 1 || "$nested" == Y ]]; then
		ok "KVM nesting enabled (the lab's VMs run inside the lab VM)"
	else
		fail "KVM nesting is off: enable it (options kvm_amd nested=1, or kvm_intel nested=1) and reload the module"
	fi
}

preflight_lxd() {
	if ! command -v lxc >/dev/null; then
		fail "lxc not found: install LXD (sudo snap install lxd --channel=5.21/stable)"
		return
	fi
	if ! lxd_reachable; then
		fail "cannot reach the LXD daemon: sudo usermod -aG lxd $(id -un), then log in again"
		return
	fi
	local version
	version="$(lxc query /1.0 | jq -r .environment.server_version)"
	if [[ "$(printf '%s\n5.21\n' "$version" | sort -V | head -1)" == 5.21 ]]; then
		ok "LXD $version"
	else
		fail "LXD $version: the lab needs 5.21 or later"
	fi
	case "$LAB_STORAGE_DRIVER" in
	dir | btrfs) ok "storage driver $LAB_STORAGE_DRIVER" ;;
	zfs)
		if [[ -e /sys/module/zfs ]] || modinfo zfs >/dev/null 2>&1; then
			ok "storage driver zfs (kernel module available)"
		else
			fail "storage driver zfs: the host kernel has no zfs module (install zfsutils-linux, or use dir or btrfs)"
		fi
		;;
	*) fail "LAB_STORAGE_DRIVER must be dir, zfs or btrfs, not \"$LAB_STORAGE_DRIVER\"" ;;
	esac
	local pool
	if pool="$(lxc query "/1.0/storage-pools/$LAB_STORAGE_POOL" 2>/dev/null)"; then
		if [[ "$(jq -r '.config["user.ligo-lab"] // ""' <<<"$pool")" == yes ]]; then
			ok "storage pool $LAB_STORAGE_POOL is the lab's"
			[[ "$(jq -r .driver <<<"$pool")" == "$LAB_STORAGE_DRIVER" ]] ||
				warn "storage pool $LAB_STORAGE_POOL uses $(jq -r .driver <<<"$pool"), not $LAB_STORAGE_DRIVER: \"down\" then \"up\" to change it"
		else
			fail "storage pool $LAB_STORAGE_POOL exists and is not the lab's: set LAB_STORAGE_POOL"
		fi
	else
		ok "storage pool $LAB_STORAGE_POOL will be created"
	fi
}

preflight_resources() {
	local cpus mem_avail_mib need_mib disk_mib need_disk_mib
	cpus="$(nproc)"
	if ((LAB_LXD_CPUS <= cpus)); then
		ok "$LAB_LXD_CPUS vCPU(s) of $cpus"
	else
		warn "$LAB_LXD_CPUS vCPUs on a host with $cpus"
	fi
	mem_avail_mib=$(($(awk '/MemAvailable/ {print $2}' /proc/meminfo) / 1024))
	need_mib=$(($(size_mib "$LAB_LXD_MEMORY") + 2048))
	if lxd_reachable && vm_running lxd; then
		need_mib=2048
	fi
	if ((need_mib <= mem_avail_mib)); then
		ok "memory: ${need_mib} MiB needed, ${mem_avail_mib} MiB available"
	else
		fail "memory: ${need_mib} MiB needed, ${mem_avail_mib} MiB available"
	fi
	# where the pool goes: LAB_STORAGE_SOURCE's directory, or LXD's own
	# (a zfs pool on a dataset of the host's ZFS pool: that pool's free space)
	local where=/var/snap/lxd/common/lxd
	if [[ "$LAB_STORAGE_DRIVER" == zfs && -n "$LAB_STORAGE_SOURCE" && "$LAB_STORAGE_SOURCE" != /* ]]; then
		where="ZFS pool ${LAB_STORAGE_SOURCE%%/*}"
		disk_mib=$(($(zfs list -Hpo avail "${LAB_STORAGE_SOURCE%%/*}" 2>/dev/null || echo 0) / 1048576))
	else
		[[ -z "$LAB_STORAGE_SOURCE" ]] || where="$(dirname "$LAB_STORAGE_SOURCE")"
		disk_mib=$(($(df -Pk "$where" 2>/dev/null | awk 'NR==2 {print $4}') / 1024))
	fi
	if [[ "$LAB_STORAGE_DRIVER" == dir || -n "$LAB_STORAGE_SOURCE" ]]; then
		# the VM's disk once: the baseline is in the inner pool (.specs/ligo-lab-courses.md §2); a pool on a source has no size of its own
		need_disk_mib=$(size_mib "$LAB_LXD_DISK")
	else
		need_disk_mib=$(size_mib "$LAB_STORAGE_SIZE")
		((need_disk_mib > $(size_mib "$LAB_LXD_DISK"))) ||
			fail "LAB_STORAGE_SIZE ($LAB_STORAGE_SIZE) must exceed the lab VM's disk (LAB_LXD_DISK, $LAB_LXD_DISK), with room for its snapshot"
	fi
	# a built lab has its disk already: only room to grow
	if vm_exists lxd; then
		need_disk_mib=2048
	fi
	if ((need_disk_mib <= disk_mib)); then
		ok "disk: ${need_disk_mib} MiB needed, ${disk_mib} MiB free under $where"
	else
		fail "disk: ${need_disk_mib} MiB needed, ${disk_mib} MiB free under $where"
	fi
}

preflight_software() {
	local tool
	for tool in openssl jq go ssh-keygen; do
		if command -v "$tool" >/dev/null; then
			ok "$tool"
		else
			fail "$tool not found: install it"
		fi
	done
	preflight_sidereal
	command -v go >/dev/null || return
	local want have
	want="$(awk '/^go / {print $2}' "$REPO_DIR/go.mod")"
	have="$(go env GOVERSION)"
	have="${have#go}"
	if [[ "$(printf '%s\n%s\n' "$want" "$have" | sort -V | head -1)" == "$want" ]]; then
		ok "Go $have (go.mod: $want)"
	else
		fail "Go $have is older than go.mod's $want"
	fi
}

preflight_network() {
	[[ "$LAB_SUBNET" =~ ^([0-9]+\.){3}0/24$ ]] || fail "LAB_SUBNET must be a /24 such as 10.252.0.0/24, not $LAB_SUBNET"
	[[ "$LAB_INNER_SUBNET" =~ ^([0-9]+\.){3}0/24$ && "$LAB_INNER_SUBNET" != "$LAB_SUBNET" ]] ||
		fail "LAB_INNER_SUBNET must be a /24 other than LAB_SUBNET, not $LAB_INNER_SUBNET"
	local net
	if net="$(lxc query "/1.0/networks/$LAB_NETWORK" 2>/dev/null)" && [[ "$(jq -r .managed <<<"$net")" == true ]]; then
		if [[ "$(jq -r '.config["user.ligo-lab"] // ""' <<<"$net")" == yes ]]; then
			ok "network $LAB_NETWORK is the lab's"
		else
			fail "network $LAB_NETWORK exists and is not the lab's: set LAB_NETWORK"
		fi
		return
	elif [[ -n "$net" ]]; then
		fail "network $LAB_NETWORK exists on the host: set LAB_NETWORK"
		return
	fi
	if ip -4 route | awk '{print $1}' | grep -x "$LAB_SUBNET" >/dev/null; then
		fail "$LAB_SUBNET is already routed on this host: set LAB_SUBNET"
	else
		ok "subnet $LAB_SUBNET is free"
	fi
}

# preflight_sidereal: the courses need sidereal 0.3.0 or later and its LXD
# plugin (.specs/ligo-lab-courses.md R5); a development build (0.0.0) passes
# with a warning.
preflight_sidereal() {
	local have
	if ! have="$("$LAB_SIDEREAL" version 2>/dev/null | awk 'NF {print $2; exit}')"; then
		fail "sidereal not found ($LAB_SIDEREAL): install it, https://github.com/dihedron/sidereal"
		return
	fi
	have="${have#v}"
	if [[ "$have" == 0.0.0 ]]; then
		warn "sidereal: a development build"
	elif [[ "$(printf '%s\n0.3.0\n' "$have" | sort -V | head -1)" == 0.3.0 ]]; then
		ok "sidereal $have"
	else
		fail "sidereal $have: the lab needs 0.3.0 or later"
	fi
	if (cd "$LAB_DIR" && "$LAB_SIDEREAL" plugin list 2>/dev/null | grep -q '^lxd'); then
		ok "sidereal's LXD plugin"
	else
		fail "sidereal's LXD plugin does not answer: (cd test/lab && sidereal plugin install)"
	fi
}

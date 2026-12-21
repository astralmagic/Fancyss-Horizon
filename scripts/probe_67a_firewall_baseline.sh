#!/bin/sh
# 67-A: Read-only firewall capability probe & opt-in reload latency benchmark for HND / HND v8 routers.
# Default mode is strictly read-only. Pass --run-bench [ROUNDS] to time reload entrypoints.

set -u

RUN_BENCH="0"
ROUNDS="5"

while [ "$#" -gt 0 ]; do
	case "$1" in
	--run-bench)
		RUN_BENCH="1"
		if [ "$#" -ge 2 ]; then
			case "$2" in
			''|*[!0-9]*) ;;
			*)
				ROUNDS="$2"
				shift
				;;
			esac
		fi
		;;
	-h|--help)
		cat <<-'EOF'
		Usage: probe_67a_firewall_baseline.sh [--run-bench [ROUNDS]]
		  Default: read-only probe of model, kernel, iptables/restore flags, modules, locks, and rule scale.
		  --run-bench [ROUNDS]: run N timed rounds (default 5) of NAT/ACL/DNS/restart entrypoints and report median/P95.
		EOF
		exit 0
		;;
	*)
		echo "Unknown option: $1" >&2
		exit 2
		;;
	esac
	shift
done

probe_now_ms() {
	if [ -r /proc/uptime ]; then
		awk '{printf "%.0f\n", $1 * 1000}' /proc/uptime 2>/dev/null && return 0
	fi
	printf '%s000\n' "$(date +%s 2>/dev/null || echo 0)"
}

probe_cmd_ver() {
	local cmd="$1"
	if command -v "${cmd}" >/dev/null 2>&1; then
		"${cmd}" --version 2>&1 | head -n1
	else
		echo "missing"
	fi
}

probe_flag_support() {
	local cmd="$1"
	local flag="$2"
	if ! command -v "${cmd}" >/dev/null 2>&1; then
		echo "missing"
		return 0
	fi
	if "${cmd}" --help 2>&1 | grep -Fq -- "${flag}"; then
		echo "yes"
	else
		echo "no"
	fi
}

echo "=== 67-A Router Firewall & Restore Capability Probe ==="
echo "timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)"
echo "arch=$(uname -m 2>/dev/null || echo unknown)"
echo "kernel=$(uname -r 2>/dev/null || echo unknown)"
if command -v nvram >/dev/null 2>&1; then
	echo "model=$(nvram get productid 2>/dev/null || nvram get odmpid 2>/dev/null || echo unknown)"
	echo "firmware=$(nvram get buildno 2>/dev/null || echo unknown)_$(nvram get extendno 2>/dev/null || echo unknown)"
else
	echo "model=non-merlin-host"
	echo "firmware=unknown"
fi

if [ -r /koolshare/ss/version ]; then
	echo "fancyss_version=$(cat /koolshare/ss/version 2>/dev/null)"
fi

echo "iptables=$(probe_cmd_ver iptables)"
echo "ip6tables=$(probe_cmd_ver ip6tables)"
echo "iptables_restore=$(probe_cmd_ver iptables-restore)"
echo "ip6tables_restore=$(probe_cmd_ver ip6tables-restore)"
echo "iptables_restore_noflush=$(probe_flag_support iptables-restore --noflush)"
echo "iptables_restore_wait=$(probe_flag_support iptables-restore --wait)"
echo "ip6tables_restore_noflush=$(probe_flag_support ip6tables-restore --noflush)"
echo "ip6tables_restore_wait=$(probe_flag_support ip6tables-restore --wait)"
echo "ipset=$(probe_cmd_ver ipset)"
echo "flock=$(command -v flock >/dev/null 2>&1 && echo yes || echo no)"
echo "cksum=$(command -v cksum >/dev/null 2>&1 && echo yes || echo no)"
echo "md5sum=$(command -v md5sum >/dev/null 2>&1 && echo yes || echo no)"
echo "mktemp=$(command -v mktemp >/dev/null 2>&1 && echo yes || echo no)"

if [ -r /proc/net/ip_tables_matches ]; then
	echo "v4_matches=$(tr '\n' ' ' < /proc/net/ip_tables_matches 2>/dev/null)"
fi
if [ -r /proc/net/ip_tables_targets ]; then
	echo "v4_targets=$(tr '\n' ' ' < /proc/net/ip_tables_targets 2>/dev/null)"
fi
if [ -r /proc/net/ip6_tables_matches ]; then
	echo "v6_matches=$(tr '\n' ' ' < /proc/net/ip6_tables_matches 2>/dev/null)"
fi
if [ -r /proc/net/ip6_tables_targets ]; then
	echo "v6_targets=$(tr '\n' ' ' < /proc/net/ip6_tables_targets 2>/dev/null)"
fi

if command -v dbus >/dev/null 2>&1; then
	echo "ss_basic_mode=$(dbus get ss_basic_mode 2>/dev/null || echo unset)"
	echo "ss_basic_proxy_ipv6=$(dbus get ss_basic_proxy_ipv6 2>/dev/null || echo unset)"
	echo "ss_basic_node_ipv4_only=$(dbus get ss_basic_node_ipv4_only 2>/dev/null || echo unset)"
	echo "ss_basic_fw_batch_restore=$(dbus get ss_basic_fw_batch_restore 2>/dev/null || echo unset)"
	echo "acl_count=$(dbus list ss_acl_mode_ 2>/dev/null | wc -l | tr -d ' ')"
	echo "node_count=$(dbus list fss_node_ 2>/dev/null | grep -Ec '^fss_node_[0-9]+=' || echo 0)"
fi

if [ "${RUN_BENCH}" != "1" ]; then
	echo "bench_mode=skipped (pass --run-bench [ROUNDS] to measure live reload timings)"
	exit 0
fi

if [ ! -f /koolshare/ss/ssconfig.sh ]; then
	echo "ERROR: /koolshare/ss/ssconfig.sh not found; cannot run live benchmark." >&2
	exit 1
fi

run_bench_case() {
	local label="$1"
	shift
	local i=1
	local fails=0
	local samples=""
	local t0="" t1="" dt=""
	while [ "${i}" -le "${ROUNDS}" ]; do
		t0="$(probe_now_ms)"
		if "$@" >/dev/null 2>&1; then
			t1="$(probe_now_ms)"
			dt=$((t1 - t0))
			samples="${samples}${samples:+ }${dt}"
		else
			fails=$((fails + 1))
		fi
		i=$((i + 1))
	done
	if [ -z "${samples}" ]; then
		echo "bench_${label}: rounds=${ROUNDS} fails=${fails} median_ms=NA p95_ms=NA raw="
		return 0
	fi
	printf '%s\n' ${samples} | sort -n | awk -v lbl="${label}" -v r="${ROUNDS}" -v f="${fails}" -v raw="${samples}" '
		{ a[NR] = $1 }
		END {
			mid = int((NR + 1) / 2)
			p95 = int((NR * 95 + 99) / 100)
			if (p95 < 1) p95 = 1
			if (p95 > NR) p95 = NR
			printf "bench_%s: rounds=%s fails=%s median_ms=%s p95_ms=%s raw=[%s]\n", lbl, r, f, a[mid], a[p95], raw
		}
	'
}

echo "=== 67-A Live Reload Benchmark (rounds=${ROUNDS}) ==="
run_bench_case "nat_reload" sh /koolshare/ss/ssconfig.sh start_nat
run_bench_case "acl_reload" sh /koolshare/ss/ssconfig.sh reload_scopes iptables
run_bench_case "dns_reload" sh /koolshare/ss/ssconfig.sh reload_scopes dns
run_bench_case "full_restart" sh /koolshare/ss/ssconfig.sh restart

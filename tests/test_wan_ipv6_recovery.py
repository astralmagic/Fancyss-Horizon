"""Regression tests for M3 PR 66-C: WAN IPv6 delayed readiness protection & recovery."""
from __future__ import annotations

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from test_partial_reload import ROOT, SSCONFIG_PATH, extract_shell_function


BASE_SH = ROOT / "fancyss/scripts/ss_base.sh"
STATUS_RESET_SH = ROOT / "fancyss/scripts/ss_status_reset.sh"
PROC_STATUS_SH = ROOT / "fancyss/scripts/ss_proc_status.sh"


def extract_ssconfig(*names: str) -> str:
    return "\n".join(extract_shell_function(SSCONFIG_PATH, name) for name in names)


def run_sh(script: str, *, cwd: Path, env: dict[str, str] | None = None, timeout: int = 15) -> subprocess.CompletedProcess:
    busybox = os.environ.get("FSS_TEST_BUSYBOX")
    shell = [busybox, "ash"] if busybox else ["/bin/sh"]
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    script_file = cwd / f"_test_{os.getpid()}_{time.time_ns()}.sh"
    script_file.write_text(script, encoding="utf-8")
    try:
        return subprocess.run(
            [*shell, str(script_file)],
            cwd=cwd,
            env=full_env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    finally:
        script_file.unlink(missing_ok=True)


CORE_IPV6_FUNCS = extract_ssconfig(
    "ipv6_probe_wan_iface",
    "check_wan_ipv6_ready",
    "check_internet6",
    "check_internet6_pre",
    "ipv6_proxy_enabled",
    "get_ipv6_proxy_outbound_mode",
    "get_ipv6_proxy_priority_mode",
    "ipv6_proxy_core_is_xray",
    "ipv6_proxy_runtime_mode",
    "ipv6_proxy_uses_tproxy",
    "ipv6_proxy_uses_dedicated_port",
    "ipv6_proxy_uses_reject_fw",
    "ipv6_proxy_uses_direct_bypass",
    "ipv6_proxy_allows_proxy_aaaa",
    "ipv6_proxy_supported",
    "disable_ipv6_proxy_runtime",
    "fallback_ipv6_precheck",
    "fallback_ipv6_transient_wait",
    "ipv6_runtime_config_version",
    "write_ipv6_runtime_state",
    "publish_ipv6_runtime_state",
    "record_running_status",
    "read_ipv6_runtime_state",
    "clear_ipv6_runtime_state",
    "stop_ipv6_delayed_recovery",
    "schedule_ipv6_delayed_recovery",
    "check_ipv6_proxy_prerequisites",
    "sync_dns_ipv6_policy",
    "fallback_ipv6_proxy_to_ipv4",
    "restore_firewall_ipv6_mode",
    "recover_ipv6",
    "reload_waiting_ipv6_firewall",
    "apply_ss_by_nat",
    "firewall_profile",
    "firewall_profile_matches",
) + "\n" + extract_shell_function(BASE_SH.with_name("ss_node_common.sh"), "fss_get_node_config_ts")


class TestIPv6FailureClassification(unittest.TestCase):
    def _run_precheck(
        self,
        *,
        v6_svc: str = "dhcp6",
        v6_routes: str = "",
        ip_addr: str = "",
        ping_ok: str = "",
        curl_ok_url: str = "",
        curl_code: str = "000",
        curl_rc: str = "28",
        ss_type: str = "4",
        ss_mode: str = "2",
        outbound: str = "follow",
        priority: str = "override",
        v6_node: str = "",
        has_rule_policy: str = "0",
        redirect_so: bool = True,
        fail_table: str = "",
        extra_nvram: str = "",
    ) -> tuple[int, dict[str, str], list[str], str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            so_path = root / "libip6t_REDIRECT.so"
            if redirect_so:
                so_path.write_text("stub", encoding="utf-8")
            dbus_log = root / "dbus.log"
            dbus_log.touch()
            pings_log = root / "pings.log"
            pings_log.touch()
            script = (
                CORE_IPV6_FUNCS
                + f"""
echo_date() {{ printf '%s\\n' "$*"; }}
dbus() {{
    if [ "$1" = "set" ]; then
        printf '%s\\n' "$2" >> "{dbus_log}"
    fi
}}
set_default() {{
    eval "_cur=\\$$1"
    if [ -z "$_cur" ]; then
        eval "$1=\\$2"
        dbus set "$1=$2"
    fi
}}
nvram() {{
    case "$2" in
        ipv6_service) printf '%s\\n' "{v6_svc}" ;;
        wan0_ifname) echo eth0 ;;
        {extra_nvram}
    esac
}}
ip() {{
    if [ "$1" = "-6" ] && [ "$2" = "route" ]; then
        cat <<'EOF_R6'
{v6_routes}
EOF_R6
    elif [ "$1" = "addr" ]; then
        cat <<'EOF_ADDR'
{ip_addr}
EOF_ADDR
    fi
}}
ip6tables() {{
    case "$*" in
        "-t nat -L PREROUTING") [ "{fail_table}" != "nat" ] ;;
        "-t mangle -L PREROUTING") [ "{fail_table}" != "mangle" ] ;;
        "-t filter -L FORWARD") [ "{fail_table}" != "filter" ] ;;
        *) return 0 ;;
    esac
}}
ping() {{
    printf '%s\\n' "$5" >> "{pings_log}"
    [ -n "{ping_ok}" ] && [ "$5" = "{ping_ok}" ] || return 1
    echo 'round-trip min/avg/max = 12.3/12.3/12.3 ms'
}}
run() {{
    shift
    last=""
    for arg do last="$arg"; done
    if [ -n "{curl_ok_url}" ] && [ "$last" = "{curl_ok_url}" ]; then
        printf '%s' "{curl_code}"
        return 0
    fi
    printf '000'
    return {curl_rc}
}}
ipv6_proxy_has_rule_policy() {{ [ "{has_rule_policy}" = "1" ]; }}
ipv6_proxy_resolve_node_id() {{ printf '%s\\n' "{v6_node}"; [ -n "{v6_node}" ]; }}
ss_basic_enable=1
ss_basic_mode="{ss_mode}"
ss_basic_type="{ss_type}"
ssconf_basic_node=1
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound="{outbound}"
ss_basic_proxy_ipv6_priority="{priority}"
ss_basic_proxy_ipv6_node="{v6_node}"
ss_basic_dns_plan=1
ss_basic_chng_ipv6_drop_proxy=0
FSS_IP6T_REDIRECT_SO="{so_path}"
rc=0
check_ipv6_proxy_prerequisites || rc=$?
if [ "$rc" = "0" ]; then
    sync_dns_ipv6_policy
fi
printf 'RES_RC=%s\\n' "$rc"
printf 'RES_RT=%s\\n' "$(ipv6_proxy_runtime_mode)"
printf 'RES_WAIT=%s\\n' "${{FSS_IPV6_WAIT_STATE:-}}"
printf 'RES_REASON=%s\\n' "${{FSS_IPV6_WAIT_REASON:-}}"
printf 'RES_WANT=%s\\n' "${{FSS_IPV6_WANT_MODE:-}}"
printf 'RES_PROXY_V6=%s\\n' "$ss_basic_proxy_ipv6"
printf 'RES_DROP_PROXY=%s\\n' "$ss_basic_chng_ipv6_drop_proxy"
"""
            )
            res = run_sh(script, cwd=root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            parsed = {}
            for line in res.stdout.splitlines():
                if line.startswith("RES_") and "=" in line:
                    k, v = line.split("=", 1)
                    parsed[k] = v
            dbus_writes = dbus_log.read_text(encoding="utf-8").splitlines()
            pings = pings_log.read_text(encoding="utf-8").splitlines()
            return int(parsed["RES_RC"]), parsed, dbus_writes, "\n".join(pings)

    def test_ipv4_first_boot_enters_transient_wait_without_mutating_dbus(self):
        rc, res, dbus_writes, pings = self._run_precheck(
            v6_routes="",
            ip_addr="2: eth0: <UP>\n    inet 192.0.2.10/24 scope global eth0\n    inet6 fe80::1/64 scope link\n",
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "reject_fw")
        self.assertEqual(res["RES_WAIT"], "waiting")
        self.assertEqual(res["RES_REASON"], "wan_not_ready")
        self.assertEqual(res["RES_WANT"], "tproxy")
        self.assertEqual(res["RES_PROXY_V6"], "1")
        # In-memory AAAA drop is enabled while waiting, but dbus is never modified.
        self.assertEqual(res["RES_DROP_PROXY"], "1")
        self.assertEqual(dbus_writes, [])
        self.assertEqual(pings, "")

    def test_lan_only_global_ipv6_without_wan_default_route_waits(self):
        rc, res, dbus_writes, _ = self._run_precheck(
            v6_routes="",
            ip_addr=(
                "2: eth0: <UP>\n    inet6 fe80::1/64 scope link\n"
                "5: br0: <UP>\n    inet6 240e:3b0:1234::1/64 scope global\n"
            ),
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "reject_fw")
        self.assertEqual(res["RES_WAIT"], "waiting")
        self.assertEqual(res["RES_REASON"], "wan_not_ready")
        self.assertEqual(dbus_writes, [])

    def test_ula_only_with_default_route_waits(self):
        rc, res, dbus_writes, _ = self._run_precheck(
            v6_routes="default via fe80::1 dev ppp0 metric 1024",
            ip_addr="5: br0: <UP>\n    inet6 fd12:3456:789a::1/64 scope global\n",
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_WAIT"], "waiting")
        self.assertEqual(res["RES_REASON"], "wan_not_ready")
        self.assertEqual(dbus_writes, [])

    def test_dhcpv6_pd_ready_and_icmp_blocked_http_and_https_fallback(self):
        pd_addr = (
            "3: ppp0: <UP>\n    inet6 fe80::2/64 scope link\n"
            "5: br0: <UP>\n    inet6 240e:3b0:1234::1/64 scope global\n"
        )
        pd_route = "default via fe80::1 dev ppp0 proto ra metric 1024"

        # 1. ICMP blocked -> HTTP 204 succeeds
        rc, res, dbus_writes, pings = self._run_precheck(
            v6_routes=pd_route,
            ip_addr=pd_addr,
            ping_ok="",
            curl_ok_url="http://connectivitycheck.platform.hicloud.com/generate_204",
            curl_code="204",
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "tproxy")
        self.assertEqual(res["RES_WAIT"], "ready")
        self.assertEqual(dbus_writes, [])
        # Verify fixed DNSPod IPv6 address (no typo space)
        self.assertIn("2402:4e00::", pings.splitlines())
        self.assertNotIn("2402:4e00:: 2", pings.splitlines())

        # 2. ICMP blocked + HTTP 204 fails -> literal IPv6 HTTPS succeeds
        rc, res, dbus_writes, _ = self._run_precheck(
            v6_routes=pd_route,
            ip_addr=pd_addr,
            ping_ok="",
            curl_ok_url="https://[2400:3200::1]/",
            curl_code="404",
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "tproxy")
        self.assertEqual(res["RES_WAIT"], "ready")
        self.assertEqual(dbus_writes, [])

        # 3. ICMP + HTTP + HTTPS all fail -> transient probe_failed (never disables dbus)
        rc, res, dbus_writes, _ = self._run_precheck(
            v6_routes=pd_route,
            ip_addr=pd_addr,
            ping_ok="",
            curl_ok_url="",
        )
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "reject_fw")
        self.assertEqual(res["RES_WAIT"], "waiting")
        self.assertEqual(res["RES_REASON"], "probe_failed")
        self.assertEqual(res["RES_WANT"], "tproxy")
        self.assertEqual(res["RES_PROXY_V6"], "1")
        self.assertEqual(dbus_writes, [])

    def test_permanent_firmware_unsupported_still_disables_plain_follow_only(self):
        # 1. ipv6_service=disabled on plain follow -> permanent disable
        rc, res, dbus_writes, _ = self._run_precheck(v6_svc="disabled", outbound="follow")
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "off")
        self.assertEqual(res["RES_WAIT"], "ready")
        self.assertIn("ss_basic_proxy_ipv6=0", dbus_writes)

        # 2. missing libip6t_REDIRECT.so on plain follow -> permanent disable
        rc, res, dbus_writes, _ = self._run_precheck(redirect_so=False, outbound="follow")
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "off")
        self.assertEqual(res["RES_WAIT"], "ready")
        self.assertIn("ss_basic_proxy_ipv6=0", dbus_writes)

        # 3. missing ip6tables filter table during transient wait -> abort (no leak)
        rc, res, dbus_writes, _ = self._run_precheck(fail_table="filter", outbound="node", v6_node="2")
        self.assertNotEqual(rc, 0)
        self.assertEqual(res["RES_PROXY_V6"], "1")
        self.assertEqual(dbus_writes, [])

    def test_outbound_and_shunt_priority_modes_during_wan_wait(self):
        # Explicit direct in single-node mode is never blocked and does not wait
        rc, res, dbus_writes, _ = self._run_precheck(outbound="direct", ss_mode="2", v6_routes="")
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "direct_bypass")
        self.assertEqual(res["RES_WAIT"], "ready")
        self.assertEqual(dbus_writes, [])

        # Explicit reject in single-node mode stays reject_fw and does not wait
        rc, res, dbus_writes, _ = self._run_precheck(outbound="reject", ss_mode="2", v6_routes="")
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "reject_fw")
        self.assertEqual(res["RES_WAIT"], "ready")

        # Dedicated node (distinct from main) waits with want=tproxy_v6
        rc, res, dbus_writes, _ = self._run_precheck(outbound="node", v6_node="2", ss_mode="2", v6_routes="")
        self.assertEqual(rc, 0)
        self.assertEqual(res["RES_RT"], "reject_fw")
        self.assertEqual(res["RES_WAIT"], "waiting")
        self.assertEqual(res["RES_WANT"], "tproxy_v6")
        self.assertEqual(dbus_writes, [])

        # Shunt mode 7 with per-rule IPv6 (follow/node/reject/direct x override/fallback)
        for outbound in ("follow", "node", "reject", "direct"):
            for priority in ("override", "fallback"):
                with self.subTest(outbound=outbound, priority=priority):
                    rc, res, dbus_writes, _ = self._run_precheck(
                        ss_mode="7",
                        outbound=outbound,
                        priority=priority,
                        v6_node="2" if outbound == "node" else "",
                        has_rule_policy="1",
                        v6_routes="",
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(res["RES_RT"], "reject_fw")
                    self.assertEqual(res["RES_WAIT"], "waiting")
                    self.assertEqual(res["RES_REASON"], "wan_not_ready")
                    self.assertEqual(res["RES_WANT"], "tproxy_v6")
                    self.assertEqual(dbus_writes, [])

    def test_rule_install_failure_preserves_dbus_and_installs_reject_protection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dbus_log = root / "dbus.log"
            dbus_log.touch()
            script = (
                CORE_IPV6_FUNCS
                + f"""
echo_date() {{ :; }}
dbus() {{ [ "$1" = "set" ] && printf '%s\\n' "$2" >> "{dbus_log}"; }}
flush_ip6tables() {{ echo flushed; }}
_start_ipv6_reject_iptables() {{ echo reject_installed; [ "$REJECT_FAIL" != "1" ]; }}
stop_dns_process() {{ echo dns_stopped; }}
start_dns_x() {{ echo dns_started; }}
ss_basic_enable=1
ss_basic_mode=2
ssconf_basic_node=1
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound=follow
ss_basic_chng_ipv6_drop_proxy=0
FSS_IPV6_RUNTIME_STATE_FILE="{root}/state"
REJECT_FAIL=0
fallback_ipv6_proxy_to_ipv4
write_ipv6_runtime_state
printf 'RT=%s|WAIT=%s|REASON=%s|WANT=%s|MEM_V6=%s|MEM_DROP=%s\\n' \\
    "$(ipv6_proxy_runtime_mode)" "$FSS_IPV6_WAIT_STATE" "$FSS_IPV6_WAIT_REASON" \\
    "$FSS_IPV6_WANT_MODE" "$ss_basic_proxy_ipv6" "$ss_basic_chng_ipv6_drop_proxy"
"""
            )
            res = run_sh(script, cwd=root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("reject_installed", res.stdout)
            self.assertIn("RT=reject_fw|WAIT=waiting|REASON=rule_install_failed|WANT=tproxy|MEM_V6=0|MEM_DROP=1", res.stdout)
            self.assertEqual(dbus_log.read_text(encoding="utf-8").splitlines(), [])
            state_txt = (root / "state").read_text(encoding="utf-8")
            self.assertIn("RUNTIME_MODE=reject_fw", state_txt)
            self.assertIn("WAIT_STATE=waiting", state_txt)
            self.assertIn("WAIT_REASON=rule_install_failed", state_txt)
            # Persisted CONFIG_VER must still encode cfg_ipv6=1 so recovery matches dbus!
            self.assertIn("CONFIG_VER=1|2|1|1|follow||override||", state_txt)

            # When reject protection itself cannot be installed, fallback must fail (no leak).
            fail_script = (
                CORE_IPV6_FUNCS
                + """
echo_date() { :; }
flush_ip6tables() { :; }
_start_ipv6_reject_iptables() { return 1; }
stop_dns_process() { exit 99; }
start_dns_x() { exit 99; }
ss_basic_proxy_ipv6=1
fallback_ipv6_proxy_to_ipv4
"""
            )
            res_fail = run_sh(fail_script, cwd=root)
            self.assertNotEqual(res_fail.returncode, 0)


class TestUnifiedStateAndConsumers(unittest.TestCase):
    def test_follow_waiting_state_restored_across_firewall_status_and_dns_reload(self):
        status_flag_fn = extract_shell_function(BASE_SH, "fss_status_proxy_ipv6_flag")
        reset_flag_fn = extract_shell_function(STATUS_RESET_SH, "status_proxy_ipv6_flag")
        proc_desc_fn = extract_shell_function(PROC_STATUS_SH, "GET_IPV6_PROXY_DESC")
        reload_dns_fn = extract_shell_function(SSCONFIG_PATH, "reload_dns_only")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_file = root / "fss_ipv6_runtime.state"
            fw_profile = root / "fw_profile"
            dbus_log = root / "dbus.log"
            dbus_log.touch()
            script = (
                CORE_IPV6_FUNCS
                + "\n"
                + status_flag_fn
                + "\n"
                + reset_flag_fn
                + "\n"
                + proc_desc_fn
                + "\n"
                + f"""
echo_date() {{ :; }}
dbus() {{
    case "$1:$2" in
        set:*) printf '%s\\n' "$2" >> "{dbus_log}" ;;
        get:ss_basic_proxy_ipv6) echo 1 ;;
        get:ss_basic_proxy_ipv6_outbound) echo follow ;;
        get:ss_basic_mode) echo 2 ;;
        get:ss_basic_proxy_ipv6_priority) echo override ;;
    esac
}}
ipv6_rule_policy_requires_restart() {{ return 1; }}
ipv6_proxy_has_rule_policy() {{ return 1; }}
iptables() {{ return 0; }}
ss_basic_enable=1
ss_basic_mode=2
ss_basic_type=4
mangle=0
ssconf_basic_node=1
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound=follow
ss_basic_proxy_ipv6_priority=override
FSS_IPV6_RUNTIME_STATE_FILE="{state_file}"
FIREWALL_PROFILE="{fw_profile}"

# Write waiting state for plain follow
FSS_IPV6_RUNTIME_MODE=reject_fw
FSS_IPV6_WAIT_STATE=waiting
FSS_IPV6_WAIT_REASON=wan_not_ready
FSS_IPV6_WANT_MODE=tproxy
write_ipv6_runtime_state
firewall_profile > "$FIREWALL_PROFILE"

# Clear in-memory vars and verify restore_firewall_ipv6_mode restores plain follow waiting protection
unset FSS_IPV6_RUNTIME_MODE FSS_IPV6_WAIT_STATE FSS_IPV6_WAIT_REASON FSS_IPV6_WANT_MODE
restore_firewall_ipv6_mode
printf 'RESTORED=%s|%s|%s\\n' "$FSS_IPV6_RUNTIME_MODE" "$FSS_IPV6_WAIT_STATE" "$FSS_IPV6_WAIT_REASON"
printf 'PROFILE=%s\\n' "$(cat "$FIREWALL_PROFILE")"
if firewall_profile_matches; then
    echo "MATCHES=1"
else
    echo "MATCHES=0"
fi
printf 'FLAG_BASE=%s\\n' "$(fss_status_proxy_ipv6_flag)"
printf 'FLAG_RESET=%s\\n' "$(status_proxy_ipv6_flag)"
printf 'DESC_WAIT=%s\\n' "$(GET_IPV6_PROXY_DESC)"

# Transition to ready tproxy and verify status consumers flip to 1
FSS_IPV6_RUNTIME_MODE=tproxy
FSS_IPV6_WAIT_STATE=ready
FSS_IPV6_WAIT_REASON=""
FSS_IPV6_WANT_MODE=tproxy
write_ipv6_runtime_state
printf 'FLAG_READY_BASE=%s\\n' "$(fss_status_proxy_ipv6_flag)"
printf 'FLAG_READY_RESET=%s\\n' "$(status_proxy_ipv6_flag)"
printf 'DESC_READY=%s\\n' "$(GET_IPV6_PROXY_DESC)"
"""
            )
            res = run_sh(script, cwd=root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("RESTORED=reject_fw|waiting|wan_not_ready", res.stdout)
            self.assertIn("PROFILE=2:xray:0:reject_fw", res.stdout)
            self.assertIn("MATCHES=0", res.stdout)
            self.assertIn("FLAG_BASE=0", res.stdout)
            self.assertIn("FLAG_RESET=0", res.stdout)
            self.assertIn("等待WAN IPv6恢复：wan_not_ready", res.stdout)
            self.assertIn("FLAG_READY_BASE=1", res.stdout)
            self.assertIn("FLAG_READY_RESET=1", res.stdout)
            self.assertNotIn("DESC_READY=开启（跟随当前主节点 / 分流规则）【等待", res.stdout)

            # Verify reload_dns_only reads the waiting state and does not persist chng drop flag
            (root / "chnlist.txt").write_text("cn\n", encoding="utf-8")
            (root / "gfwlist.txt").write_text("google.com\n", encoding="utf-8")
            dns_script = (
                CORE_IPV6_FUNCS
                + "\n"
                + reload_dns_fn.replace("/tmp/", str(root) + "/")
                + f"""
echo_date() {{ :; }}
dbus() {{ [ "$1" = "set" ] && printf '%s\\n' "$2" >> "{dbus_log}"; }}
set_default() {{
    eval "_cur=\\$$1"
    [ -n "$_cur" ] || eval "$1=\\$2"
}}
ipv6_rule_policy_requires_restart() {{ return 1; }}
fss_socks5_open_bin() {{ echo xray; }}
fss_base_load_current_node_env() {{ return 0; }}
refresh_runtime_context() {{ :; }}
init_protocol_config_paths() {{ :; }}
fss_require_base_dns() {{ return 0; }}
init_current_node_server_state() {{ :; }}
check_internet6_pre() {{ INTERNET6=1; return 0; }}
dns_udp_relay_targets_match_runtime() {{ return 0; }}
dns_domain_lists_match_runtime() {{ return 0; }}
stop_dns_process() {{ :; }}
create_dnsmasq_conf() {{ return 0; }}
restart_dnsmasq() {{ return 0; }}
start_dns_x() {{
    printf 'DNS_RT=%s|WAIT=%s|DROP=%s\\n' "$FSS_IPV6_RUNTIME_MODE" "$FSS_IPV6_WAIT_STATE" "$ss_basic_chng_ipv6_drop_proxy"
    return 0
}}
ss_basic_enable=1
ss_basic_status=1
ss_basic_mode=2
ssconf_basic_node=1
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound=follow
ss_basic_proxy_ipv6_priority=override
ss_basic_dns_plan=1
ss_basic_chng_ipv6_drop_proxy=0
FSS_IPV6_RUNTIME_STATE_FILE="{state_file}"
FSS_IPV6_RUNTIME_MODE=reject_fw
FSS_IPV6_WAIT_STATE=waiting
FSS_IPV6_WAIT_REASON=wan_not_ready
FSS_IPV6_WANT_MODE=tproxy
write_ipv6_runtime_state
unset FSS_IPV6_RUNTIME_MODE FSS_IPV6_WAIT_STATE FSS_IPV6_WAIT_REASON FSS_IPV6_WANT_MODE
reload_dns_only
"""
            )
            res_dns = run_sh(dns_script, cwd=root)
            self.assertEqual(res_dns.returncode, 0, res_dns.stdout + res_dns.stderr)
            self.assertIn("DNS_RT=reject_fw|WAIT=waiting|DROP=1", res_dns.stdout)
            self.assertEqual(dbus_log.read_text(encoding="utf-8").splitlines(), [])


    def test_shunt_wait_protects_explicit_ipv6_before_bypasses_and_during_reload(self):
        shunt = BASE_SH.with_name("ss_node_shunt.sh")
        code = CORE_IPV6_FUNCS + "\n" + extract_ssconfig(
            "prepare_shunt_ipv6_ingress", "commit_shunt_ipv6_ingress", "prepare_shunt_ipv6_dns_filter",
            "install_fail_closed_guard_family", "get_action_chain6_block", "_start_ipv6_reject_iptables",
            "verify_proxy_ingress_rules",
        ) + "\n" + "\n".join(extract_shell_function(shunt, name) for name in (
            "fss_shunt_emit_ipv6_ingress_cidrs", "fss_shunt_write_ipv6_dns_policy", "fss_shunt_rule_ipv6_tag",
            "fss_shunt_inherited_ipv6_tag", "fss_shunt_target_is_special", "fss_shunt_target_is_direct",
            "fss_shunt_target_is_reject", "fss_shunt_target_outbound_tag",
        ))
        script = code + r"""
set -e
ss_basic_enable=1 ss_basic_mode=7 ss_basic_proxy_ipv6=1 ssconf_basic_node=12
FSS_SHUNT_DIRECT_TARGET=DIRECT FSS_SHUNT_REJECT_TARGET=REJECT
FSS_SHUNT_RUNTIME_DIR=$PWD FSS_SHUNT_RUNTIME_OUTBOUND_DIR=$PWD
FSS_SHUNT_RUNTIME_ACTIVE_FILE=$PWD/active FSS_SHUNT_RUNTIME_IPV6_FILE=$PWD/ipv6
FSS_SHUNT_DNS_IPV6_FILE=$PWD/policy FSS_IPV6_RUNTIME_STATE_FILE=$PWD/state
echo 'blocked|REJECT' > ipv6
echo 'exit|9' >> ipv6
echo '{}' > 9_outbounds.json
for rule in blocked exit direct; do
    echo "$rule|DIRECT|$PWD/$rule.domains" >> active
    echo "domain:$rule.example" > "$rule.domains"
done
echo '2001:250:2000::/48' > blocked.ips
echo '2001:250:2001::/48' > exit.ips
echo '2001:250:2002::/48' > direct.ips
dbus() { :; }
echo_date() { :; }
fss_require_shunt_lib() { :; }
fss_shunt_ipv6_override_proxy_rules() { return 1; }
ipv6_proxy_has_rule_policy() { return 0; }
run() { [ "$1" = fss-dns-filter ]; }
get_avail_ports() { echo 4567; }
ipset() {
    case "$*" in
        'save fss_shunt_dns6') echo "add fss_shunt_dns6 2001:250:2000::9 timeout 45" ;;
        '-R -!') cat > restore ;;
        '-R') cat > commit ;;
        'list fss_shunt_dns_net6') [ -z "$MISSING" ] ;;
        *) : ;;
    esac
}
ip6tables() {
    echo "$*" >> guard
    case "$*" in
        *"-C SHADOWSOCKS6_BLOCK_SHU "*fss_shunt_dns_net6*) [ -z "$FAIL_CHECK" ] ;;
        *"-L FSS_FC_"*) return 1 ;;
        *) return 0 ;;
    esac
}
iptables() { :; }
install_fail_closed_guard_chain_hook() { :; }
fail_closed_guard_has_mode() { return 1; }
resolve_ipv6_default_acl() { IPV6_ACL_RULES=""; IPV6_ACL_DEFAULT_MODE=7; }
get_mode_name() { :; }
ensure_chain6() { :; }
append_if_not_exists6() { echo "$*"; }
fallback_ipv6_transient_wait probe_failed tproxy_v6
prepare_shunt_ipv6_ingress
[ "$FSS_SHUNT_IPV6_INGRESS_ACTIVE" = 1 ]
commit_shunt_ipv6_ingress
fss_shunt_write_ipv6_dns_policy "$FSS_SHUNT_DNS_IPV6_FILE"
prepare_shunt_ipv6_dns_filter
[ "$FSS_SHUNT_DNS_FILTER_ACTIVE" = 1 ]
write_ipv6_runtime_state
unset FSS_SHUNT_IPV6_INGRESS_ACTIVE FSS_IPV6_WAIT_STATE FSS_IPV6_RUNTIME_MODE
restore_firewall_ipv6_mode
[ "$FSS_SHUNT_IPV6_INGRESS_ACTIVE" = 1 ]
install_fail_closed_guard_family ip6tables FSS_FC_GUARD6 6
for ss_basic_shunt_ingress_mode in 2 5; do
    _start_ipv6_reject_iptables > "rules.$ss_basic_shunt_ingress_mode"
done
verify_proxy_ingress_rules
install_fail_closed_guard() { :; }
flush_iptables() { :; }
load_iptables() { :; }
remove_fail_closed_guard() { touch released; }
FAIL_CHECK=1
if reload_waiting_ipv6_firewall; then exit 3; fi
[ ! -f released ]
MISSING=1
if restore_firewall_ipv6_mode; then exit 4; fi
FSS_IPV6_RUNTIME_MODE=tproxy_v6 FSS_IPV6_WAIT_STATE=ready
fss_shunt_write_ipv6_dns_policy "$PWD/recovered"
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = run_sh(script, cwd=root)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            restore = (root / "restore").read_text()
            for subnet in ("2001:250:2000::/48", "2001:250:2001::/48"):
                self.assertIn("add fss_shunt_rule6_tmp " + subnet, restore)
            self.assertNotIn("2001:250:2002::/48", restore)
            self.assertIn("add fss_shunt_dns_net6 2001:250:2000::9 timeout 45", restore)
            self.assertIn("swap fss_shunt_rule6_tmp fss_shunt_rule6", (root / "commit").read_text())
            self.assertEqual((root / "policy").read_text().splitlines(), [
                "reject\tdomain:blocked.example", "reject\tdomain:exit.example", "pass\tdomain:direct.example"])
            self.assertIn("force\tdomain:exit.example", (root / "recovered").read_text())
            guard = (root / "guard").read_text()
            for name in ("fss_shunt_rule6", "fss_shunt_dns_net6"):
                self.assertLess(guard.index(f"{name} dst -j DROP"), guard.index("chnroute6 dst -j RETURN"))
            for mode in (2, 5):
                rules = [line for line in (root / f"rules.{mode}").read_text().splitlines()
                         if "-A SHADOWSOCKS6_BLOCK_SHU " in line]
                for idx, name in enumerate(("fss_shunt_rule6", "fss_shunt_dns_net6")):
                    self.assertIn(f"{name} dst -j SHADOWSOCKS6_BLOCK_ACT", rules[idx])
                self.assertTrue(any("white_static6 dst -j RETURN" in line for line in rules[2:]))


class TestIPv6RuntimeTransitions(unittest.TestCase):
    """Exercise real entry points in separate processes against the same runtime state."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "state"
        (self.root / "current").write_text("24\n")
        (self.root / "ts").write_text("100\n")
        common = BASE_SH.with_name("ss_node_common.sh")
        shunt = BASE_SH.with_name("ss_node_shunt.sh")
        self.code = "\n".join([
            CORE_IPV6_FUNCS, extract_ssconfig(
                "load_iptables", "start_ipv6_proxy_rules", "reload_iptables_only",
                "ipv6_proxy_resolve_node_id", "preflight_ipv6_runtime_state", "failover_switch",
            ).replace("/tmp/fancyss_shunt_hot_reload/need_dns_reload", "./need_dns_reload"),
            extract_shell_function(BASE_SH, "fss_status_proxy_ipv6_flag"),
            extract_shell_function(STATUS_RESET_SH, "status_proxy_ipv6_flag"),
            extract_shell_function(PROC_STATUS_SH, "GET_IPV6_PROXY_DESC"),
            extract_shell_function(common, "fss_next_ts_ms"),
            extract_shell_function(shunt, "fss_shunt_resolve_ipv6_node_id"),
        ]) + r"""
FSS_IPV6_RUNTIME_STATE_FILE=$PWD/state
FSS_IPV6_RECOVER_PID_FILE=$PWD/recover.pid
FIREWALL_PROFILE=$PWD/profile
FSS_IP6T_REDIRECT_SO=$PWD/current
ss_basic_enable=1 ss_basic_status=1 ss_basic_type=4 ss_basic_udpoff=1
ss_basic_mode=$MODE ss_basic_proxy_ipv6=1 ss_basic_proxy_ipv6_outbound=$OUTBOUND
ss_basic_proxy_ipv6_node=$NODE ss_basic_proxy_ipv6_node_identity=$IDENTITY
ss_basic_shunt_rule_ts=$(cat ts)
dbus() {
    case "$1:$2" in
        get:ss_basic_enable|get:ss_basic_status|get:ss_basic_proxy_ipv6) echo 1 ;;
        get:ss_basic_mode) echo "$MODE" ;;
        get:ss_basic_proxy_ipv6_outbound) echo "$OUTBOUND" ;;
        get:ss_basic_proxy_ipv6_node) echo "$NODE" ;;
        get:ss_basic_proxy_ipv6_node_identity) [ -z "$FAIL_IDENTITY" ] || return 1; echo "$IDENTITY" ;;
        get:fss_node_config_ts) echo 555 ;;
        get:ss_basic_shunt_rule_ts) cat ts ;;
        set:ss_basic_shunt_rule_ts=*) [ -z "$FAIL_TS" ] && echo "${2#*=}" > ts ;;
    esac
}
fss_now_ts_ms() { echo 101; }
fss_get_current_node_id() { cat current; }
fss_set_current_node_id() { echo "$1" > current; }
fss_node_id_exists() { :; }
fss_require_shunt_lib() { :; }
fss_shunt_target_is_proxy_node() { :; }
fss_shunt_get_effective_default_spec() { echo "$1"; }
fss_shunt_store_default_node() { :; }
fss_get_node_identity_by_id() { echo "id_$1"; }
fss_find_node_id_by_identity() {
    case "$1" in id_89|id_90) echo "${1#id_}" ;; *) return 1 ;; esac
}
fss_base_load_current_node_env() { ssconf_basic_node="${FSS_FAILOVER_TARGET_NODE:-$(cat current)}"; }
check_status() { :; }
echo_date() { :; }
set_default() { :; }
ipset() { :; }
iptables() { echo "nat rule"; }
ip6tables() { :; }
nvram() { echo dhcp6; }
fss_socks5_open_bin() { echo xray; }
refresh_runtime_context() { :; }
init_protocol_config_paths() { :; }
add_wan_bypass_ips_to_ignlist() { :; }
ipv6_rule_policy_requires_restart() { return 1; }
ipv6_proxy_has_rule_policy() { return 1; }
flush_iptables() { :; }
flush_ip6tables() { :; }
_start_iptables() { start_ipv6_proxy_rules; }
_start_ipv6_iptables() { return 1; }
_start_ipv6_reject_iptables() { echo reject >> events; }
stop_dns_process() { :; }
start_dns_x() { :; }
schedule_ipv6_delayed_recovery() {
    echo "$FSS_IPV6_RUNTIME_GENERATION" > generation
    echo "$FSS_IPV6_RUNTIME_CONFIG_VER" > version
    echo schedule >> events
}
check_wan_ipv6_ready() { INTERNET6=$WAN; [ "$WAN" = 1 ]; }
check_internet6() { INTERNET6=1; }
apply_ss() {
    echo "apply:$ssconf_basic_node" >> events
    check_ipv6_proxy_prerequisites || return 1
    publish_ipv6_runtime_state
}
case "$STEP" in
    seed)
        fss_base_load_current_node_env
        check_ipv6_proxy_prerequisites || exit 10
        write_ipv6_runtime_state ;;
    failover) failover_switch switch_next 24 34 ;;
    recover) recover_ipv6 "$(cat generation)" "$(cat version)" ;;
    restore) fss_base_load_current_node_env && restore_firewall_ipv6_mode ;;
    status) fss_status_proxy_ipv6_flag; status_proxy_ipv6_flag; GET_IPV6_PROXY_DESC ;;
    *)
        if [ "$FAIL_WRITE" = 1 ]; then mv() { return 1; }; fi
        "$STEP" || exit 11
        fss_status_proxy_ipv6_flag ;;
esac
"""

    def step(self, name, rc=0, **overrides):
        env = dict(STEP=name, MODE="2", OUTBOUND="follow", NODE="", IDENTITY="", WAN="1")
        env.update(overrides)
        result = run_sh(self.code, cwd=self.root, env=env)
        self.assertEqual(result.returncode, rc, result.stdout + result.stderr)
        return result.stdout.strip()

    def service(self, action, rc, *, fault="", wan="1", running="1", mode="7"):
        # Use the real dispatcher and service lifecycle in fresh shells. Log the
        # selected default on each simulated proxy start, independently of DBus.
        source = SSCONFIG_PATH.read_text()
        dispatch = source[source.index("case $ACTION in\nstart)"):]
        script = "\n".join([
            self.code.split('case "$STEP" in')[0],
            extract_ssconfig("apply_ss"),
            extract_shell_function(BASE_SH, "close_in_five"),
            extract_shell_function(BASE_SH, "fss_base_load_current_node_env"),
            extract_shell_function(BASE_SH.with_name("ss_node_common.sh"), "fss_resolve_current_node_id"),
            *(extract_shell_function(BASE_SH.with_name("ss_node_shunt.sh"), name)
              for name in ("fss_shunt_get_current_node_id", "fss_shunt_resolve_default_node_id",
                           "fss_shunt_get_default_node_id")),
        ]).replace("/koolshare/scripts/ss_shunt_hot_reload.sh", "./hot")
        script += r"""
FSS_GLOBAL_BASIC_MODE=$MODE
ss_basic_shunt_hot_reload=0
ss_failover_enable=0
FSS_SHUNT_DNS_READY_FILE=$PWD/dns.ready
mkdir -p upload
LOG_FILE=$PWD/upload/log
[ -f status ] || echo "$RUNNING" > status
ss_basic_status=$(cat status)
dbus() {
    case "$1:$2" in
        get:ss_basic_status) cat status ;;
        get:ss_basic_mode) echo "$MODE" ;;
        get:ss_basic_enable|get:ss_basic_proxy_ipv6) echo 1 ;;
        get:ss_basic_proxy_ipv6_outbound) echo follow ;;
        get:fss_node_current) cat current ;;
        set:ss_basic_shunt_rule_ts=*) [ "$FAULT" != selection ] || return 1; echo "${2#*=}" >ts ;;
        get:ss_basic_shunt_rule_ts) cat ts ;;
        get:fss_node_config_ts) echo 555 ;;
        set:ss_basic_status=1)
            echo status >> events
            case "$FAULT" in
                dbus) return 1 ;;
                lost) return 0 ;;
                once) if [ ! -f once ]; then : >once; return 1; fi ;;
            esac
            echo 1 >status ;;
    esac
}
fss_set_current_node_id() {
    [ "$FAULT:$1" != selection:24 ] || return 1
    [ "$FAULT" = silent ] || echo "$1" >current
}
set_lock() { echo lock >>events; }
unset_lock() { echo unlock >>events; }
start_ws() { :; }
fss_detect_storage_schema() { echo 2; }
fss_export_current_node_env() { ss_basic_type=4; }
fss_base_apply_node_derived_env() { :; }
fss_get_failover_node_id() { :; }
shunt_hot_restart_eligible() { return 1; }
should_bootstrap_dns_before_proxy() { return 1; }
ss_pre_stop() { :; }
stop_status() { echo stop >>events; }
kill_process() { echo stopped >live; }
kill_proxy_only() { kill_process; }
remove_ss_trigger_job() { :; }
remove_ss_reboot_job() { :; }
kill_cron_job() { :; }
resolv_server_ip() { :; }
add_current_server_ip_to_ignlist() { :; }
load_module() { :; }
creat_ipset() { :; }
create_dnsmasq_conf() { :; }
add_white_black() { :; }
creat_vless_json() { echo "$ssconf_basic_node" >config; }
creat_shunt_json() { fss_shunt_get_default_node_id >config; }
prepare_shunt_ipv6_ingress() { :; }
prepare_system() {
    [ "$FAULT:$ssconf_basic_node" != rollback:24 ] || return 1
    check_ipv6_proxy_prerequisites
}
start_xray() { cat config >live; echo "start:$(cat live)" >>events; }
restart_dnsmasq() { :; }
start_dns_x() { if [ "$MODE" = 7 ]; then FSS_SHUNT_DNS_FILTER_ACTIVE=1; fi; }
get_proxy_server_ip() { :; }
install_fail_closed_guard() { : >guard; echo guard >>events; }
reconcile_fail_closed_ipsets() { :; }
load_iptables() { firewall_profile >profile; }
verify_proxy_ingress_rules() { :; }
remove_fail_closed_guard() { rm -f guard; }
auto_start() { :; }
write_cron_job() { echo cron >>events; }
set_ss_reboot_job() { :; }
write_numbers() { :; }
finish_start() { echo success >>events; }
ss_post_start() { echo post >>events; }
check_status() { echo monitor >>events; }
disable_ss() { echo disabled >>events; }
sleep() { :; }
mv() {
    case "$FAULT" in
        early) return 1 ;;
        log)
            if [ "$3" = "$FSS_IPV6_RUNTIME_STATE_FILE" ] && [ -d upload ]; then
                command mv upload moved
                return 1
            fi ;;
        persistent|rollback)
            if [ -f outage ] || [ "$3" = "$FSS_IPV6_RUNTIME_STATE_FILE" ]; then
                : >outage; return 1
            fi ;;
    esac
    command mv "$@"
}
touch() { [ "$FAULT" != dns ] || return 1; command touch "$@"; }
case "$ACTION" in
    failover_switch) set -- failover_switch switch_next 24 34 ;;
    recover_ipv6) set -- recover_ipv6 "$(cat generation)" "$(cat version)" ;;
esac
"""
        script += dispatch
        result = run_sh(script, cwd=self.root, env=dict(
            ACTION=action, MODE=mode, OUTBOUND="follow", FAULT=fault, RUNNING=running, WAN=wan))
        log = self.root / "upload" / "log"
        self.assertEqual(result.returncode, rc, result.stdout + result.stderr +
                         (log.read_text() if log.exists() else ""))
        return (self.root / "events").read_text().splitlines()

    def test_early_preflight_failure_leaves_the_original_service_intact(self):
        (self.root / "live").write_text("24\n")
        (self.root / "dns.ready").touch()
        events = self.service("failover_switch", 1, fault="early")
        self.assertEqual(events, ["lock", "unlock"])
        self.assertTrue((self.root / "dns.ready").exists())
        self.assertEqual((self.root / "live").read_text(), "24\n")

    def test_dispatcher_commits_only_a_verified_selection(self):
        events = self.service("failover_switch", 2, fault="silent")
        self.assertEqual((self.root / "current").read_text(), "24\n")
        self.assertEqual((self.root / "live").read_text(), "24\n")
        self.assertEqual(events.count("monitor"), 1)
        self.service("failover_switch", 0)
        self.assertEqual((self.root / "current").read_text(), "34\n")
        self.assertEqual((self.root / "live").read_text(), "34\n")

    def test_unconfirmed_dbus_rollback_blocks_the_candidate(self):
        events = self.service("failover_switch", 3, fault="selection")
        self.assertTrue((self.root / "guard").exists())
        self.assertFalse((self.root / "dns.ready").exists())
        self.assertEqual((self.root / "live").read_text(), "stopped\n")
        self.assertEqual(events[-1], "unlock")

    def test_failover_rolls_back_under_lock_even_during_state_outage(self):
        events = self.service("failover_switch", 2, fault="persistent")
        self.assertEqual([e for e in events if e.startswith("start:")], ["start:34", "start:24"])
        self.assertEqual((self.root / "live").read_text(), (self.root / "current").read_text())
        self.assertEqual(events.count("unlock"), 1)
        self.assertEqual(events[-1], "unlock")
        self.assertIn("monitor", events)
        self.assertNotIn("post", events)
        self.assertFalse((self.root / "guard").exists())
        self.assertFalse((self.root / "dns.ready").exists())

    def test_log_directory_loss_cannot_skip_rollback(self):
        events = self.service("failover_switch", 2, fault="log")
        self.assertEqual((self.root / "live").read_text(), "24\n")
        self.assertEqual(events[-1], "unlock")

    def test_single_node_failover_uses_the_same_guarded_rollback(self):
        events = self.service("failover_switch", 2, fault="persistent", mode="2")
        self.assertEqual([e for e in events if e.startswith("start:")], ["start:34", "start:24"])
        self.assertIn("monitor", events)
        self.assertFalse((self.root / "guard").exists())

    def test_rollback_failure_stops_candidate_and_keeps_guard(self):
        events = self.service("failover_switch", 2, fault="rollback")
        self.assertIn("start:34", events)
        self.assertEqual((self.root / "live").read_text().strip(), "stopped")
        self.assertTrue((self.root / "guard").exists())
        self.assertFalse((self.root / "dns.ready").exists())
        self.assertEqual(events[-1], "unlock")

    def test_dns_ready_failure_preserves_supervision_on_start_and_restart(self):
        for running in ("0", "1"):
            with self.subTest(running=running):
                (self.root / "status").write_text(running)
                (self.root / "events").write_text("")
                events = self.service("restart", 1, fault="dns")
                self.assertIn("WAIT_STATE=waiting", self.state.read_text())
                self.assertIn("WAIT_REASON=dns_not_ready", self.state.read_text())
                self.assertEqual(events.count("schedule"), 1)
                self.assertIn("0\n0\n分流 IPv6 DNS 未就绪", self.step("status", MODE="7"))
                self.assertFalse((self.root / "dns.ready").exists())
                self.assertEqual((self.root / "status").read_text().strip(), "1")
                self.assertTrue({"monitor", "cron"} <= set(events))
                self.assertFalse({"disabled", "success", "post"} & set(events))
                self.service("recover_ipv6", 0)
                self.assertIn("WAIT_STATE=ready", self.state.read_text())
                self.assertTrue((self.root / "dns.ready").exists())

    def test_manual_restart_after_failed_status_commit_is_guarded(self):
        events = self.service("restart", 1, running="0", fault="dbus")
        self.assertNotIn("post", events)
        self.assertFalse((self.root / "dns.ready").exists())
        self.assertTrue((self.root / "state.status_pending").exists())
        events = self.service("restart", 0)
        self.assertIn("guard", events)
        self.assertFalse((self.root / "state.status_pending").exists())

    def test_status_write_retry_precedes_callbacks_and_watcher(self):
        events = self.service("restart", 0, running="0", fault="once", wan="0")
        self.assertEqual(events.count("status"), 2)
        self.assertLess(events.index("status"), events.index("schedule"))
        self.assertLess(events.index("schedule"), events.index("post"))
        self.service("recover_ipv6", 0)
        self.assertIn("WAIT_STATE=ready", self.state.read_text())

    def test_lost_status_write_preserves_waiter_and_guarded_retry(self):
        for fault in ("dbus", "lost"):
            with self.subTest(fault=fault):
                (self.root / "status").write_text("0")
                (self.root / "events").write_text("")
                events = self.service("restart", 1, fault=fault, wan="0")
                self.assertNotIn("post", events)
                self.assertIn("monitor", events)
                self.assertIn("schedule", events)
                self.service("recover_ipv6", 1, fault=fault)
                self.assertIn("WAIT_STATE=waiting", self.state.read_text())
                events = self.service("recover_ipv6", 0)
                self.assertIn("guard", events)
                self.assertIn("WAIT_STATE=ready", self.state.read_text())
                self.assertEqual((self.root / "status").read_text().strip(), "1")

    def test_ready_reload_fallback_publishes_and_schedules_once(self):
        for entry in ("apply_ss_by_nat", "reload_iptables_only"):
            with self.subTest(entry=entry):
                (self.root / "events").write_text("")
                self.step("seed")
                self.assertEqual(self.step(entry), "0")
                state = dict(line.split("=", 1) for line in self.state.read_text().splitlines())
                self.assertEqual(state["WAIT_STATE"], "waiting")
                self.assertEqual(state["RUNTIME_MODE"], "reject_fw")
                self.assertEqual(state["WAIT_REASON"], "rule_install_failed")
                self.assertEqual(state["GENERATION"], (self.root / "generation").read_text().strip())
                self.step("recover")
                self.step("recover")
                self.assertIn("WAIT_STATE=ready", self.state.read_text())
                self.assertEqual((self.root / "events").read_text().splitlines(),
                                 ["reject", "schedule", "apply:24"])

    def test_failed_state_replace_aborts_reload_without_scheduling(self):
        for entry in ("apply_ss_by_nat", "reload_iptables_only"):
            self.step("seed")
            self.step(entry, rc=11, FAIL_WRITE="1")
            self.assertFalse(self.state.exists())
            self.assertFalse(list(self.root.glob("state.tmp.*")))
            self.assertFalse((self.root / "generation").exists())
            self.step("restore", rc=1)
            self.assertIn("0\n0\nIPv6 防火墙拦截中", self.step("status"))

    def test_shunt_failover_schedules_against_committed_timestamp(self):
        self.step("seed", MODE="7", WAN="0")
        self.step("failover", MODE="7", WAN="0")
        self.assertEqual((self.root / "ts").read_text().strip(), "101")
        self.assertIn("CONFIG_VER=1|7|34|1|follow||override|101|555", self.state.read_text())
        self.step("recover", MODE="7")
        self.assertIn("WAIT_STATE=ready", self.state.read_text())
        self.assertEqual((self.root / "events").read_text().splitlines(),
                         ["apply:34", "schedule", "apply:34"])

    def test_failed_failover_timestamp_commit_rolls_back_and_cancels_candidate(self):
        self.step("seed", MODE="7", WAN="0")
        self.step("failover", rc=2, MODE="7", WAN="0", FAIL_TS="1")
        self.assertEqual((self.root / "current").read_text().strip(), "24")
        self.assertEqual((self.root / "ts").read_text().strip(), "100")
        self.step("recover", rc=2, MODE="7")

    def test_late_publication_failure_preserves_only_the_same_live_waiter(self):
        self.step("seed", WAN="0")
        before = self.state.read_text()
        script = self.code.split('case "$STEP" in')[0] + r"""
fss_base_load_current_node_env
read_ipv6_runtime_state || exit 10
FSS_IPV6_RETRY_GENERATION=${GEN:-$FSS_IPV6_STATE_GENERATION}
FSS_IPV6_RETRY_CONFIG_VER=${VER:-$FSS_IPV6_STATE_CONFIG_VER}
check_ipv6_proxy_prerequisites || exit 11
mv() { return 1; }
publish_ipv6_runtime_state
"""
        for overrides in ({}, dict(WAN="1"), dict(GEN="old"), dict(VER="changed"),
                          dict(FSS_IPV6_IN_RECOVER_WATCHER="0")):
            with self.subTest(overrides=overrides):
                self.state.write_text(before)
                env = dict(MODE="2", WAN="0", OUTBOUND="follow", FSS_IPV6_IN_RECOVER_WATCHER="1")
                env.update(overrides)
                result = run_sh(script, cwd=self.root, env=env)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                if overrides:
                    self.assertFalse(self.state.exists())
                else:
                    self.assertEqual(self.state.read_text(), before)
                self.assertFalse((self.root / "events").exists())

    def test_waiting_hot_restart_replaces_watcher_and_recovers_once(self):
        self.step("seed", MODE="7")
        self.step("apply_ss_by_nat", MODE="7")
        old = (self.root / "generation").read_text()
        (self.root / "ts").write_text("101\n")
        hot = BASE_SH.with_name("ss_shunt_hot_reload.sh")
        (self.root / "hot").write_text("\n".join(extract_shell_function(hot, name) for name in (
            "hot_ipv6_recovery_pending", "hot_reload_apply", "hot_reload_revert", "hot_switch_default_node",
        )) + r"""
hot_log() { :; }
hot_ensure_state_dir() { echo unsafe >> events; }
hot_require_ready() { echo unsafe >> events; return 1; }
hot_reload_revert && exit 77
hot_switch_default_node 34 && exit 78
hot_reload_apply
""")
        (self.root / "hot").chmod(0o755)
        dispatch = extract_shell_function(BASE_SH.with_name("ss_config.sh"), "reload_fancyss_scopes")
        dispatch = dispatch.replace("/koolshare/scripts/ss_shunt_hot_reload.sh", "./hot")
        code = self.code.split('case "$STEP" in')[0] + "\n" + dispatch + r"""
export FSS_IPV6_RUNTIME_STATE_FILE FIREWALL_PROFILE
dbus() { case "$2" in ss_basic_shunt_hot_reload) echo 1 ;; fss_node_config_ts) echo 555 ;; esac; }
start_fancyss() { fss_base_load_current_node_env && apply_ss; }
reload_fancyss_scopes reload_shunt_hot
"""
        result = run_sh(code, cwd=self.root, env=dict(MODE="7", WAN="0", OUTBOUND="follow"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(old, (self.root / "generation").read_text())
        self.assertIn("|101|555", (self.root / "version").read_text())
        self.assertIn("WAIT_STATE=waiting", self.state.read_text())
        self.step("recover", MODE="7")
        self.step("recover", MODE="7")
        self.assertIn("WAIT_STATE=ready", self.state.read_text())
        self.assertEqual((self.root / "events").read_text().splitlines(),
                         ["reject", "schedule", "apply:24", "schedule", "apply:24"])

    def test_identity_read_error_retries_without_rebuilding_from_raw_id(self):
        for mode in ("2", "7"):
            with self.subTest(mode=mode):
                env = dict(MODE=mode, OUTBOUND="node", NODE="89", IDENTITY="id_89")
                self.step("seed", WAN="0", **env)
                before = self.state.read_text()
                state = dict(line.split("=", 1) for line in before.splitlines())
                (self.root / "generation").write_text(state["GENERATION"])
                (self.root / "version").write_text(state["CONFIG_VER"])
                changed = dict(env, IDENTITY="id_90")
                self.step("recover", rc=1, FAIL_IDENTITY="1", **changed)
                self.step("restore", rc=1, FAIL_IDENTITY="1", **dict(env, IDENTITY=""))
                self.step("recover", rc=2, **changed)
                self.assertEqual(self.state.read_text(), before)
                self.assertFalse((self.root / "events").exists())

    def test_missing_identity_cannot_match_an_old_numeric_id(self):
        for mode in ("2", "7"):
            with self.subTest(mode=mode):
                (self.root / "events").write_text("")
                env = dict(MODE=mode, OUTBOUND="node", NODE="89", IDENTITY="id_89")
                self.step("seed", WAN="0", **env)
                before = self.state.read_text()
                state = dict(line.split("=", 1) for line in before.splitlines())
                (self.root / "generation").write_text(state["GENERATION"])
                (self.root / "version").write_text(state["CONFIG_VER"])
                missing = dict(env, IDENTITY="unresolvable")
                self.step("restore", rc=1, **missing)
                self.step("recover", rc=2, **missing)
                self.assertEqual(self.state.read_text(), before)
                self.assertEqual((self.root / "events").read_text(), "")
                self.step("recover", **env)
                self.assertIn("RUNTIME_MODE=tproxy_v6", self.state.read_text())

    def test_resolved_node_id_is_stable_across_restart_restore_and_retry(self):
        for mode in ("2", "7"):
            env = dict(MODE=mode, OUTBOUND="node", NODE="78", IDENTITY="id_89")
            self.step("seed", WAN="0", **env)
            self.assertIn("|node|89|", self.state.read_text())
            self.step("restore", **env)
            for field, value in (("generation", "GENERATION"), ("version", "CONFIG_VER")):
                state = dict(line.split("=", 1) for line in self.state.read_text().splitlines())
                (self.root / field).write_text(state[value])
            self.step("recover", rc=2, **dict(env, IDENTITY="id_90"))
            self.step("recover", rc=2, **dict(env, IDENTITY=""))
            self.step("recover", **env)
            self.assertIn("WAIT_STATE=ready", self.state.read_text())
            self.assertIn("RUNTIME_MODE=tproxy_v6", self.state.read_text())


class TestLoggedStart(unittest.TestCase):
    def test_logged_action_does_not_hold_a_pipe_or_mask_an_early_exit(self):
        script = BASE_SH.with_name("ss_run_logged.sh").read_text() + """
background() { sleep 5 </dev/null >/dev/null 2>&1 & }
abort_action() { exit 6; }
fss_run_logged primary secondary background || exit 90
rc=0
fss_run_logged primary secondary abort_action || rc=$?
[ "$rc" = 6 ] || exit 91
echo done
"""
        with tempfile.TemporaryDirectory() as tmp:
            result = run_sh(script, cwd=Path(tmp), timeout=3)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "done")

    def test_wan_nat_and_web_propagate_failure_and_keep_the_log_marker(self):
        helper = BASE_SH.with_name("ss_run_logged.sh").read_text()
        config = BASE_SH.with_name("ss_config.sh").read_text()
        web = config[config.index("begin_node_receipt()"):]
        backend = SSCONFIG_PATH.read_text()
        backend = backend[backend.index("case $ACTION in\nstart)"):]
        common = helper + r"""
LOG_FILE=$PWD/ss_log.txt
ss_basic_enable=1
set_lock() { :; }
unset_lock() { echo unlocked; }
pre_start() { :; }
logger() { :; }
http_response() { :; }
start_ws() { :; }
fss_socks5_open_bin() { echo xray; }
apply_ss() { echo "action:$1"; echo diagnostic >&2; return "$RESULT"; }
apply_ss_by_nat() { apply_ss nat; }
start_fancyss() { apply_ss start; }
reload_fancyss_scopes() { apply_ss "$1"; }
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for args, script, action in (
                ("ACTION=start", backend, ""),
                ("ACTION=start_nat", backend, "nat"),
                ("set -- start", web, "start"),
                ("set -- 1234 reload_iptables", web, "reload_iptables"),
                ("set -- 1234 reload_node", web, "reload_node"),
                ("set -- reload_node 5678", web, "reload_node"),
            ):
                for rc in (0, 7):
                    with self.subTest(args=args, rc=rc):
                        (root / "ss_log.txt").write_text("")
                        result = run_sh(common + args + "\n" + script.replace("/tmp/upload/", "./"),
                                        cwd=root, env={"RESULT": str(rc)})
                        self.assertEqual(result.returncode, rc, result.stdout + result.stderr)
                        self.assertEqual(result.stdout.count("unlocked"), 1)
                        log = (root / "ss_log.txt").read_text().splitlines()
                        expected = ["action:" + action, "diagnostic"]
                        if action == "reload_node":
                            token = "http-1234" if "1234" in args else "ws-5678"
                            expected.insert(0, f"[node-request] {token} begin")
                            expected.append(f"[node-request] {token} end {rc}")
                            self.assertNotIn("[node-request]", result.stdout)
                        self.assertEqual(log, expected + ["XU6J03M6"])


class TestDelayedRecoveryWorkflow(unittest.TestCase):
    def test_schema2_retries_keep_generation_across_processes_but_cancel_stale_work(self):
        code = CORE_IPV6_FUNCS + "\n" + extract_shell_function(BASE_SH, "fss_base_load_current_node_env")
        script = code + r"""
FSS_IPV6_RUNTIME_STATE_FILE=$PWD/state
ss_basic_enable=1 ss_basic_status=1 ss_basic_mode=7 FSS_GLOBAL_BASIC_MODE=7
ss_basic_proxy_ipv6=1 ss_basic_proxy_ipv6_outbound=follow
dbus() {
    case "$2" in
        fss_node_config_ts) echo "$VERSION" ;;
        ss_basic_enable|ss_basic_status|ss_basic_proxy_ipv6) echo 1 ;;
        ss_basic_mode) echo 7 ;;
        ss_basic_proxy_ipv6_outbound) echo follow ;;
    esac
}
fss_require_shunt_lib() { :; }
fss_get_current_node_id() { echo 42; }
fss_shunt_resolve_default_node_id() { FSS_SHUNT_DEFAULT_NODE_ID_PICK=12; }
fss_export_current_node_env() { [ "$1" = 12 ]; }
fss_base_apply_node_derived_env() { :; }
fss_detect_storage_schema() { echo 2; }
fss_get_failover_node_id() { :; }
nvram() { echo dhcp6; }
echo_date() { echo "$*"; }
check_wan_ipv6_ready() { echo probe >> calls; return 0; }
check_internet6() { return 0; }
apply_ss() {
    echo apply >> calls
    if [ "$STEP" = flap ]; then
        FSS_IPV6_WAIT_STATE=waiting FSS_IPV6_RUNTIME_MODE=reject_fw
    else
        FSS_IPV6_WAIT_STATE=ready FSS_IPV6_RUNTIME_MODE=tproxy_v6
    fi
    write_ipv6_runtime_state
}
if [ "$STEP" = seed ]; then
    fss_base_load_current_node_env || exit 8
    FSS_IPV6_WAIT_STATE=waiting FSS_IPV6_RUNTIME_MODE=reject_fw
    write_ipv6_runtime_state
else
    recover_ipv6 "$GEN" "$VER"
fi
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {"VERSION": "1733012334567"}

            def step(name, expected, **args):
                result = run_sh(script, cwd=root, env=dict(env, STEP=name, **args))
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                return dict(line.split("=", 1) for line in (root / "state").read_text().splitlines())

            seed = step("seed", 0)
            self.assertEqual(seed["CONFIG_VER"], "1|7|12|1|follow||override||1733012334567")
            env.update(GEN=seed["GENERATION"], VER=seed["CONFIG_VER"])
            step("changed", 2, VERSION="1733012334568")
            step("stale", 2, GEN="old")
            self.assertFalse((root / "calls").exists())
            retry = step("flap", 3)
            self.assertEqual(retry["GENERATION"], seed["GENERATION"])
            self.assertEqual(retry["WAIT_STATE"], "waiting")
            ready = step("stable", 0)
            self.assertNotEqual(ready["GENERATION"], seed["GENERATION"])
            self.assertEqual(ready["WAIT_STATE"], "ready")
            step("duplicate", 0)
            self.assertEqual((root / "calls").read_text().splitlines(), ["probe", "apply"] * 2)

    def test_fresh_nat_and_acl_processes_load_node_before_comparing_version(self):
        code = CORE_IPV6_FUNCS + "\n" + extract_ssconfig("reload_iptables_only")
        script = code + r"""
FSS_IPV6_RUNTIME_STATE_FILE=$PWD/state
ss_basic_enable=1 ss_basic_status=1 ss_basic_mode=2 ss_basic_proxy_ipv6=1
ss_basic_udpoff=1 ss_basic_type=4
dbus() { [ "$2" != fss_node_config_ts ] || echo 17234; }
echo_date() { :; }
set_default() { :; }
ipset() { return 0; }
fss_socks5_open_bin() { echo xray; }
fss_base_load_current_node_env() { ssconf_basic_node="$NODE"; echo NODE; }
ipv6_rule_policy_requires_restart() { return 1; }
refresh_runtime_context() { :; }
init_protocol_config_paths() { :; }
add_wan_bypass_ips_to_ignlist() { :; }
flush_iptables() { echo FLUSH; }
load_iptables() { echo "LOAD:$FSS_IPV6_RUNTIME_MODE"; }
apply_ss() { echo FULL; }
if [ "$ENTRY" = seed ]; then
    ssconf_basic_node=12 FSS_IPV6_RUNTIME_MODE=tproxy FSS_IPV6_WAIT_STATE=ready
    write_ipv6_runtime_state
else
    unset ssconf_basic_node
    "$ENTRY"
fi
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(run_sh(script, cwd=root, env={"ENTRY": "seed"}).returncode, 0)
            for entry in ("apply_ss_by_nat", "reload_iptables_only"):
                res = run_sh(script, cwd=root, env={"ENTRY": entry, "NODE": "12"})
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.splitlines(), ["NODE", "FLUSH", "LOAD:tproxy"])
                changed = run_sh(script, cwd=root, env={"ENTRY": entry, "NODE": "13"})
                self.assertNotIn("FLUSH", changed.stdout)
                if entry == "apply_ss_by_nat":
                    self.assertIn("FULL", changed.stdout)
                else:
                    self.assertNotEqual(changed.returncode, 0)

    def test_wan1_usb_switch_recovers_once_and_deduplicates_repeat_notifications(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_file = root / "state"
            apply_count = root / "apply.count"
            apply_count.write_text("0\n", encoding="utf-8")
            wan_ready_flag = root / "wan_ready"
            script = (
                CORE_IPV6_FUNCS
                + f"""
echo_date() {{ printf '%s\\n' "$*"; }}
dbus() {{
    case "$1:$2" in
        get:ss_basic_enable) echo 1 ;;
        get:ss_basic_status) echo 1 ;;
        get:ss_basic_mode) echo 2 ;;
        get:ss_basic_proxy_ipv6) echo 1 ;;
        get:ss_basic_proxy_ipv6_outbound) echo follow ;;
        get:ss_basic_proxy_ipv6_priority) echo override ;;
        get:ssconf_basic_node) echo 1 ;;
        *) : ;;
    esac
}}
nvram() {{
    case "$2" in
        ipv6_service) echo dhcp6 ;;
        wan0_ifname) echo eth0 ;;
        wan1_ifname) echo eth2 ;;
        usb_modem_act_dev) echo usb0 ;;
    esac
}}
ip() {{
    if [ "$1" = "-6" ] && [ "$2" = "route" ]; then
        if [ -f "{wan_ready_flag}" ]; then
            echo "default via fe80::2 dev usb0 metric 1024"
        fi
    elif [ "$1" = "addr" ]; then
        if [ -f "{wan_ready_flag}" ]; then
            printf '33: usb0: <UP>\\n    inet6 2409:8a00:1234::10/64 scope global dynamic\\n'
        else
            printf '2: eth0: <UP>\\n    inet 192.0.2.10/24 scope global eth0\\n'
        fi
    fi
}}
ping() {{
    [ -f "{wan_ready_flag}" ] || return 1
    echo 'round-trip min/avg/max = 8.5/8.5/8.5 ms'
}}
ipv6_rule_policy_requires_restart() {{ return 1; }}
fss_base_load_current_node_env() {{ return 0; }}
refresh_runtime_context() {{ :; }}
init_protocol_config_paths() {{ :; }}
add_wan_bypass_ips_to_ignlist() {{ :; }}
install_fail_closed_guard() {{ echo NAT_GUARD; }}
verify_proxy_ingress_rules() {{ echo NAT_VERIFY; }}
remove_fail_closed_guard() {{ echo NAT_RELEASE; }}
flush_iptables() {{ echo "NAT_FLUSH"; }}
load_iptables() {{ echo "NAT_LOAD:$FSS_IPV6_RUNTIME_MODE:$FSS_IPV6_WAIT_STATE"; return 0; }}
apply_ss() {{
    c=$(cat "{apply_count}")
    c=$((c + 1))
    echo "$c" > "{apply_count}"
    FSS_IPV6_RUNTIME_MODE=tproxy
    FSS_IPV6_WAIT_STATE=ready
    FSS_IPV6_WAIT_REASON=""
    FSS_IPV6_WANT_MODE=tproxy
    write_ipv6_runtime_state
    return 0
}}

ss_basic_enable=1
ss_basic_status=1
ss_basic_mode=2
ss_basic_type=4
ssconf_basic_node=1
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound=follow
ss_basic_proxy_ipv6_priority=override
FSS_IPV6_RUNTIME_STATE_FILE="{state_file}"
FSS_IPV6_RECOVER_PID_FILE="{root}/recover.pid"

# Seed initial waiting state (IPv4-only on wan0)
FSS_IPV6_RUNTIME_MODE=reject_fw
FSS_IPV6_WAIT_STATE=waiting
FSS_IPV6_WAIT_REASON=wan_not_ready
FSS_IPV6_WANT_MODE=tproxy
write_ipv6_runtime_state
GEN="$FSS_IPV6_RUNTIME_GENERATION"
VER="$(ipv6_runtime_config_version)"

# 1. Early retry before WAN1/USB comes up -> rc=3, no apply_ss
rc1=0; recover_ipv6 "$GEN" "$VER" || rc1=$?
printf 'RC_EARLY=%s\\n' "$rc1"

# 2. Early nat-start while still waiting -> keeps reject_fw, no apply_ss
apply_ss_by_nat

# 3. USB modem brings up IPv6 -> first recovery rebuilds once
touch "{wan_ready_flag}"
rc2=0; recover_ipv6 "$GEN" "$VER" || rc2=$?
printf 'RC_RECOVER=%s\\n' "$rc2"

# 4. Duplicate notifications (second recover_ipv6 + nat-start) -> zero extra rebuilds!
rc3=0; recover_ipv6 "$GEN" "$VER" || rc3=$?
printf 'RC_DUP=%s\\n' "$rc3"
apply_ss_by_nat
printf 'APPLY_COUNT=%s\\n' "$(cat "{apply_count}")"
"""
            )
            res = run_sh(script, cwd=root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("RC_EARLY=3", res.stdout)
            self.assertIn("NAT_GUARD\nNAT_FLUSH\nNAT_LOAD:reject_fw:waiting\nNAT_VERIFY\nNAT_RELEASE", res.stdout)
            self.assertIn("RC_RECOVER=0", res.stdout)
            self.assertIn("RC_DUP=0", res.stdout)
            self.assertIn("NAT_LOAD:tproxy:ready", res.stdout)
            self.assertIn("APPLY_COUNT=1", res.stdout)

    def test_manual_disable_config_change_and_recovery_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_file = root / "state"
            base_harness = (
                CORE_IPV6_FUNCS
                + f"""
echo_date() {{ printf '%s\\n' "$*"; }}
nvram() {{ [ "$2" = "ipv6_service" ] && echo dhcp6; }}
ip() {{
    if [ "$1" = "-6" ] && [ "$2" = "route" ]; then
        echo "default via fe80::1 dev ppp0"
    elif [ "$1" = "addr" ]; then
        printf '3: ppp0: <UP>\\n    inet6 240e::10/64 scope global\\n'
    fi
}}
ping() {{ echo 'round-trip min/avg/max = 5.0/5.0/5.0 ms'; }}
fss_base_load_current_node_env() {{ ssconf_basic_node="$(dbus get ssconf_basic_node)"; }}
ss_basic_enable=1
ss_basic_status=1
ss_basic_mode=2
ssconf_basic_node=1
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound=follow
ss_basic_proxy_ipv6_priority=override
FSS_IPV6_RUNTIME_STATE_FILE="{state_file}"
"""
            )

            # Case 1: Manual disable while waiting cancels task (rc=2) and clears state
            s1 = (
                base_harness
                + """
dbus() {
    case "$1:$2" in
        get:ss_basic_enable) echo 0 ;;
        get:ss_basic_status) echo 0 ;;
        *) : ;;
    esac
}
apply_ss() { echo "UNEXPECTED_APPLY"; return 99; }
FSS_IPV6_RUNTIME_MODE=reject_fw; FSS_IPV6_WAIT_STATE=waiting; FSS_IPV6_WAIT_REASON=wan_not_ready
write_ipv6_runtime_state
rc=0; recover_ipv6 "$FSS_IPV6_RUNTIME_GENERATION" "$(ipv6_runtime_config_version)" || rc=$?
printf 'RC=%s|EXISTS=%s\\n' "$rc" "$([ -e "$FSS_IPV6_RUNTIME_STATE_FILE" ] && echo 1 || echo 0)"
"""
            )
            r1 = run_sh(s1, cwd=root)
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            self.assertIn("RC=2|EXISTS=0", r1.stdout)
            self.assertNotIn("UNEXPECTED_APPLY", r1.stdout)

            # Case 2: Node changed while waiting -> stale task cancelled (rc=2)
            s2 = (
                base_harness
                + """
dbus() {
    case "$1:$2" in
        get:ss_basic_enable) echo 1 ;;
        get:ss_basic_status) echo 1 ;;
        get:ss_basic_mode) echo 2 ;;
        get:ss_basic_proxy_ipv6) echo 1 ;;
        get:ss_basic_proxy_ipv6_outbound) echo follow ;;
        get:ss_basic_proxy_ipv6_priority) echo override ;;
        get:ssconf_basic_node) echo 99 ;;
        *) : ;;
    esac
}
apply_ss() { echo "UNEXPECTED_APPLY"; return 99; }
FSS_IPV6_RUNTIME_MODE=reject_fw; FSS_IPV6_WAIT_STATE=waiting; FSS_IPV6_WAIT_REASON=wan_not_ready
write_ipv6_runtime_state
rc=0; recover_ipv6 "$FSS_IPV6_RUNTIME_GENERATION" "$(ipv6_runtime_config_version)" || rc=$?
printf 'RC=%s\\n' "$rc"
"""
            )
            r2 = run_sh(s2, cwd=root)
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            self.assertIn("RC=2", r2.stdout)
            self.assertNotIn("UNEXPECTED_APPLY", r2.stdout)

            # Case 3: Recovery apply_ss fails -> returns 1, state stays waiting (never marked ready)
            s3 = (
                base_harness
                + """
dbus() {
    case "$1:$2" in
        get:ss_basic_enable) echo 1 ;;
        get:ss_basic_status) echo 1 ;;
        get:ss_basic_mode) echo 2 ;;
        get:ss_basic_proxy_ipv6) echo 1 ;;
        get:ss_basic_proxy_ipv6_outbound) echo follow ;;
        get:ss_basic_proxy_ipv6_priority) echo override ;;
        get:ssconf_basic_node) echo 1 ;;
        *) : ;;
    esac
}
apply_ss() { return 1; }
FSS_IPV6_RUNTIME_MODE=reject_fw; FSS_IPV6_WAIT_STATE=waiting; FSS_IPV6_WAIT_REASON=wan_not_ready
write_ipv6_runtime_state
rc=0; recover_ipv6 "$FSS_IPV6_RUNTIME_GENERATION" "$(ipv6_runtime_config_version)" || rc=$?
read_ipv6_runtime_state
printf 'RC=%s|STATE=%s|MODE=%s\\n' "$rc" "$FSS_IPV6_STATE_WAIT_STATE" "$FSS_IPV6_STATE_RUNTIME_MODE"
"""
            )
            r3 = run_sh(s3, cwd=root)
            self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
            self.assertIn("RC=1|STATE=waiting|MODE=reject_fw", r3.stdout)

    def test_bounded_scheduler_retries_stops_on_success_and_does_not_hang_pipe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pid_file = root / "recover.pid"
            calls_file = root / "calls.log"
            mock_cmd = root / "mock_ssconfig.sh"
            mock_cmd.write_text(
                f"""#!/bin/sh
n=$(wc -l < "{calls_file}" 2>/dev/null || echo 0)
n=$((n + 1))
printf '%s %s %s\\n' "$1" "$2" "$3" >> "{calls_file}"
if [ "$n" -lt 2 ]; then
    exit 3
fi
exit 0
""",
                encoding="utf-8",
            )
            mock_cmd.chmod(0o755)
            script = (
                CORE_IPV6_FUNCS
                + f"""
ss_basic_enable=1
ss_basic_mode=2
ssconf_basic_node=1
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound=follow
ss_basic_proxy_ipv6_priority=override
FSS_IPV6_WAIT_STATE=waiting
FSS_IPV6_RUNTIME_GENERATION="12345.99"
FSS_IPV6_RECOVER_PID_FILE="{pid_file}"
FSS_IPV6_RECOVER_DELAYS="0 0 0 0"
FSS_IPV6_RECOVER_CMD="{mock_cmd}"
schedule_ipv6_delayed_recovery
echo "PIPE_DONE"
"""
            )
            # Pipe through cat to verify background watcher closed stdout/stderr cleanly!
            res = run_sh(f"({script}) | cat", cwd=root, timeout=5)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("PIPE_DONE", res.stdout)
            # Wait briefly for fast bounded loop (delays="0 0 0 0") to finish
            for _ in range(30):
                if calls_file.exists() and len(calls_file.read_text().splitlines()) >= 2 and not pid_file.exists():
                    break
                time.sleep(0.05)
            lines = calls_file.read_text(encoding="utf-8").splitlines()
            # Must stop after rc=0 on 2nd attempt (never run 3rd or 4th)
            self.assertEqual(len(lines), 2, lines)
            self.assertTrue(lines[0].startswith("recover_ipv6 12345.99 "))
            self.assertFalse(pid_file.exists())

    def test_stop_delayed_recovery_cancels_sleeping_watcher_immediately(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pid_file = root / "recover.pid"
            mock_cmd = root / "mock_ssconfig.sh"
            mock_cmd.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            mock_cmd.chmod(0o755)
            script = (
                CORE_IPV6_FUNCS
                + f"""
ss_basic_enable=1
ss_basic_mode=2
ssconf_basic_node=1
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound=follow
ss_basic_proxy_ipv6_priority=override
FSS_IPV6_WAIT_STATE=waiting
FSS_IPV6_RUNTIME_GENERATION="999.1"
FSS_IPV6_RECOVER_PID_FILE="{pid_file}"
FSS_IPV6_RECOVER_DELAYS="30"
FSS_IPV6_RECOVER_CMD="{mock_cmd}"
schedule_ipv6_delayed_recovery
pid="$(cat "{pid_file}")"
printf 'STARTED_PID=%s\\n' "$pid"
stop_ipv6_delayed_recovery
sleep 0.1
if kill -0 "$pid" 2>/dev/null; then
    echo "ALIVE=1"
else
    echo "ALIVE=0"
fi
printf 'PIDFILE_EXISTS=%s\\n' "$([ -e "{pid_file}" ] && echo 1 || echo 0)"
"""
            )
            res = run_sh(script, cwd=root, timeout=5)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("ALIVE=0", res.stdout)
            self.assertIn("PIDFILE_EXISTS=0", res.stdout)


if __name__ == "__main__":
    unittest.main()

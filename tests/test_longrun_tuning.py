"""Regression tests for M3 PR #40-B: long-run Xray tuning, GOMEMLIMIT, DNS stale TTL, dynamic ipset timeout, and WAN IP refresh."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_partial_reload import ROOT, SSCONFIG_PATH, extract_shell_function


SHUNT_SH = ROOT / "fancyss/scripts/ss_node_shunt.sh"


def run_sh_file(script: str, cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    f = cwd / "_run.sh"
    f.write_text(script, encoding="utf-8")
    return subprocess.run(["sh", str(f)], cwd=cwd, env=merged, capture_output=True, text=True, timeout=15)


class TestLongRunTuning(unittest.TestCase):
    def test_xray_policy_levels_and_tcp_keepalive_tuning(self):
        fn = extract_shell_function(SSCONFIG_PATH, "fss_xray_apply_longrun_tuning")
        sample = {
            "policy": {"system": {"statsOutboundUplink": True}},
            "outbounds": [
                {"tag": "proxy-vless", "protocol": "vless", "streamSettings": {"network": "ws", "sockopt": {"tcpFastOpen": True}}},
                {"tag": "proxy-custom", "protocol": "trojan", "streamSettings": {"network": "tcp", "sockopt": {"tcpKeepAliveIdle": 90}}},
                {"tag": "proxy-idle-disabled", "protocol": "trojan", "streamSettings": {"network": "tcp", "sockopt": {"tcpKeepAliveIdle": -1, "tcpFastOpen": True}}},
                {"tag": "proxy-interval-disabled", "protocol": "vless", "streamSettings": {"network": "tcp", "sockopt": {"tcpKeepAliveInterval": -1}}},
                {"tag": "proxy-hy2", "protocol": "hysteria", "streamSettings": {"network": "hysteria"}},
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "xray.json"
            cfg.write_text(json.dumps(sample), encoding="utf-8")
            res = run_sh_file(f'run() {{ "$@"; }}\n{fn}\nfss_xray_apply_longrun_tuning "{cfg}"\n', root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            out = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertEqual(out["policy"]["system"], {"statsOutboundUplink": True})
            self.assertEqual(
                out["policy"]["levels"]["0"],
                {"handshake": 4, "connIdle": 120, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 128},
            )
            by_tag = {ob["tag"]: ob for ob in out["outbounds"]}
            self.assertEqual(
                by_tag["proxy-vless"]["streamSettings"]["sockopt"],
                {"tcpKeepAliveIdle": 60, "tcpKeepAliveInterval": 15, "tcpFastOpen": True},
            )
            # Explicit user value is preserved while missing interval gets default
            self.assertEqual(
                by_tag["proxy-custom"]["streamSettings"]["sockopt"],
                {"tcpKeepAliveIdle": 90, "tcpKeepAliveInterval": 15},
            )
            # A negative value disables KeepAlive in Xray. Adding a positive
            # companion default would make the pair mixed-sign and fail dialing.
            self.assertEqual(
                by_tag["proxy-idle-disabled"]["streamSettings"]["sockopt"],
                {"tcpKeepAliveIdle": -1, "tcpFastOpen": True},
            )
            self.assertEqual(
                by_tag["proxy-interval-disabled"]["streamSettings"]["sockopt"],
                {"tcpKeepAliveInterval": -1},
            )
            # UDP/QUIC hysteria, freedom, and blackhole are untouched
            self.assertNotIn("sockopt", by_tag["proxy-hy2"]["streamSettings"])
            self.assertNotIn("streamSettings", by_tag["direct"])
            self.assertNotIn("streamSettings", by_tag["block"])

        # Shunt template itself includes policy.levels.0
        shunt_text = SHUNT_SH.read_text(encoding="utf-8")
        self.assertIn('"connIdle": 120', shunt_text)
        self.assertIn('"bufferSize": 128', shunt_text)

    def test_gomemlimit_memory_tiers_and_override(self):
        fn = extract_shell_function(SSCONFIG_PATH, "fss_xray_gomemlimit")
        cases = [
            ("MemTotal:        262144 kB\n", "", "64MiB"),
            ("MemTotal:        524288 kB\n", "", "128MiB"),
            ("MemTotal:       1048576 kB\n", "", "256MiB"),
            ("MemTotal:       2097152 kB\n", "", "384MiB"),
            ("corrupt\n", "", "128MiB"),
            ("MemTotal:        524288 kB\n", "192MiB", "192MiB"),
            ("MemTotal:        524288 kB\n", "bad;rm", "128MiB"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for mem_content, override, expected in cases:
                with self.subTest(expected=expected, override=override):
                    mi = root / "meminfo"
                    mi.write_text(mem_content, encoding="utf-8")
                    res = run_sh_file(
                        f'FSS_PROC_MEMINFO="{mi}"\nss_basic_xray_gomemlimit="{override}"\n{fn}\nfss_xray_gomemlimit\n',
                        root,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertEqual(res.stdout.strip(), expected)

    def test_dns_stale_cache_ttls_tightened(self):
        text = SSCONFIG_PATH.read_text(encoding="utf-8")
        self.assertIn("serve-expired-ttl 3600", text)
        self.assertNotIn("serve-expired-ttl 259200", text)
        self.assertIn("cache-stale 3600", text)
        self.assertNotIn("cache-stale 86400", text)

    def test_dynamic_ipset_timeout_and_fail_closed_upgrade_safety(self):
        fn = extract_shell_function(SSCONFIG_PATH, "creat_ipset")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            c4, c6 = root / "chn4.txt", root / "chn6.txt"
            c4.write_text("1.0.1.0/24\n", encoding="utf-8")
            c6.write_text("2400::/32\n", encoding="utf-8")
            fn_local = fn.replace("/koolshare/ss/rules/chnroute.txt", str(c4)).replace(
                "/koolshare/ss/rules/chnroute6.txt", str(c6)
            )
            # 1. Cold start: pure dynamic sets get timeout 86400; static/white/black sets do NOT
            s_cold = f"""
echo_date() {{ :; }}
FSS_FAIL_CLOSED_RESTART=0
ss_basic_mode=2
ipset() {{
    if [ "$1" = "-R" ]; then cat; return 0; fi
    return 1
}}
{fn_local}
creat_ipset
"""
            r_cold = run_sh_file(s_cold, root)
            self.assertEqual(r_cold.returncode, 0, r_cold.stderr)
            for dyn in ("chnlist", "gfwlist", "router"):
                self.assertIn(f"create {dyn} nethash timeout 86400 -exist", r_cold.stdout)
                self.assertIn(f"create {dyn}6 nethash family inet6 timeout 86400 -exist", r_cold.stdout)
            for non_dyn in ("ignlist", "white_list", "white_static", "black_list", "black_static"):
                self.assertIn(f"create {non_dyn} nethash -exist", r_cold.stdout)
                self.assertNotIn(f"create {non_dyn} nethash timeout", r_cold.stdout)

            # 2. Fail-Closed restart over legacy pre-timeout set: keeps existing set without breaking ipset -R or flushing
            s_fc = f"""
echo_date() {{ :; }}
FSS_FAIL_CLOSED_RESTART=1
ss_basic_mode=2
ipset() {{
    if [ "$1" = "list" ]; then
        printf 'Name: %s\\nType: hash:net\\nHeader: family inet hashsize 1024 maxelem 65536\\n' "$3"
        return 0
    fi
    if [ "$1" = "-R" ]; then cat; return 0; fi
    echo "UNEXPECTED_DESTROY:$*"
    return 1
}}
{fn_local}
creat_ipset
"""
            r_fc = run_sh_file(s_fc, root)
            self.assertEqual(r_fc.returncode, 0, r_fc.stderr)
            self.assertNotIn("UNEXPECTED_DESTROY", r_fc.stdout)
            self.assertIn("create chnlist nethash -exist", r_fc.stdout)
            self.assertNotIn("flush chnlist", r_fc.stdout)

    def test_router_static_dns_entries_use_permanent_timeout_and_legacy_fallback(self):
        fn = extract_shell_function(SSCONFIG_PATH, "fss_add_router_static_dns_ips")
        expected_ips = [
            "8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9", "9.9.9.10", "9.9.9.11",
            "149.112.112.112", "149.112.112.11", "149.112.112.10",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for header, expect_timeout in (
                ("Header: family inet hashsize 1024 maxelem 65536 timeout 86400", True),
                ("Header: family inet hashsize 1024 maxelem 65536", False),
            ):
                with self.subTest(header=header):
                    calls = root / ("calls-timeout.log" if expect_timeout else "calls-legacy.log")
                    script = f"""
ipset() {{
    if [ "$1" = "list" ]; then
        printf 'Name: router\\nType: hash:net\\n%s\\n' {header!r}
        return 0
    fi
    printf '%s\\n' "$*" >> "{calls}"
}}
{fn}
fss_add_router_static_dns_ips
"""
                    res = run_sh_file(script, root)
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    actual = calls.read_text(encoding="utf-8").splitlines()
                    self.assertEqual(len(actual), len(expected_ips))
                    for ip, call in zip(expected_ips, actual):
                        suffix = " timeout 0" if expect_timeout else ""
                        self.assertEqual(call, f"-! add router {ip}{suffix}")

    def test_apply_ss_decides_process_reuse_before_dns_bootstrap(self):
        apply_ss = extract_shell_function(SSCONFIG_PATH, "apply_ss")
        logic_fns = "\n".join(extract_shell_function(SSCONFIG_PATH, name) for name in (
            "shunt_configs_equivalent", "shunt_hot_restart_eligible",
            "write_ipv6_runtime_state", "read_ipv6_runtime_state",
        ))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "xray.json"
            cfg.write_text('{"outbounds":[{"tag":"proxy","protocol":"shadowsocks"}]}\n', encoding="utf-8")
            apply_ss = apply_ss.replace("/koolshare/ss/xray.json", str(cfg))
            logic_fns = logic_fns.replace("/koolshare/ss/xray.json", str(cfg))
            logic_fns = logic_fns.replace("/koolshare/scripts/ss_shunt_hot_reload.sh", "/bin/sh")
            template = """
set -eu
__LOGIC__
__APPLY_SS__
CONFIG_PATH="__CFG__"
LOG_FILE="__LOG__"
ss_basic_status=1
ss_basic_mode=7
ss_basic_type=4
ss_basic_shunt_hot_reload=1
ss_basic_proxy_ipv6=0
ss_basic_server_ip=203.0.113.10
WAN_IPADDR=203.0.113.25
FSS_SHUNT_DNS_READY_FILE="__ROOT__/dns.ready"
FSS_IPV6_RUNTIME_STATE_FILE="__ROOT__/ipv6.state"
FSS_LAST_WAN_IP_FILE="__ROOT__/last_wan_ip"
echo_date() { printf 'MSG:%s\\n' "$*" >> "$LOG_FILE"; }
log_event() { printf '%s\\n' "$*" >> "$LOG_FILE"; }
close_in_five() { log_event CLOSE_IN_FIVE; exit 99; }
fss_base_load_current_node_env() { return 0; }
refresh_runtime_context() { return 0; }
preflight_ipv6_runtime_state() { return 0; }
pidof() { [ "$1" = xray ]; }
ipv6_rule_policy_requires_restart() { return 1; }
ipv6_proxy_runtime_mode() { echo off; }
ipv6_runtime_config_version() { echo unchanged; }
ss_pre_stop() { log_event ss_pre_stop; }
stop_status() { log_event stop_status; }
kill_process() { log_event kill_process; }
remove_ss_trigger_job() { :; }
remove_ss_reboot_job() { :; }
kill_cron_job() { :; }
prepare_system() { return 0; }
resolv_server_ip() { return 0; }
add_current_server_ip_to_ignlist() { return 0; }
load_module() { :; }
creat_ipset() { :; }
create_dnsmasq_conf() { :; }
add_white_black() { return 0; }
creat_shunt_json() { if [ "$CHANGED" = 1 ]; then echo '{"outbounds":[]}' > "$CONFIG_PATH"; fi; }
prepare_shunt_ipv6_ingress() { return 0; }
add_wan_bypass_ips_to_ignlist() { :; }
should_bootstrap_dns_before_proxy() { [ "$BOOTSTRAP" = 1 ]; }
refresh_current_node_server_ip_runtime() { return 0; }
restart_dnsmasq() { :; }
start_dns_x() { log_event start_dns_x; }
start_xray() { log_event start_xray; }
get_proxy_server_ip() { :; }
install_fail_closed_guard() { log_event install_guard; return 0; }
reconcile_fail_closed_ipsets() { log_event reconcile_ipsets; return 0; }
flush_iptables() { log_event flush_iptables; }
load_iptables() { log_event load_iptables; return 0; }
verify_proxy_ingress_rules() { log_event verify_ingress; return 0; }
remove_fail_closed_guard() { log_event remove_guard; return 0; }
record_running_status() { return 0; }
publish_ipv6_runtime_state() { return 0; }
clear_ipv6_runtime_state() { :; }
auto_start() { :; }
write_cron_job() { :; }
set_ss_reboot_job() { :; }
write_numbers() { :; }
finish_start() { :; }
ss_post_start() { :; }
check_status() { :; }
ss_basic_node_ipv4_only=__PREVIOUS__
write_ipv6_runtime_state
ss_basic_node_ipv4_only=__CURRENT__
__CALL__
"""
            for call, bootstrap, changed, previous, current, expected_reuse in (
                ("apply_ss", 0, 0, 0, 0, True),
                ("apply_ss", 1, 0, 1, 1, True),
                ("apply_ss", 1, 0, 0, 1, False),
                ("apply_ss", 0, 0, 1, 0, False),
                ('apply_ss "" 1', 0, 0, 0, 0, False),
                ('apply_ss "" 1', 1, 0, 0, 0, False),
                ("apply_ss", 1, 1, 0, 0, False),
            ):
                with self.subTest(call=call, bootstrap=bootstrap, changed=changed, ipv4_only=(previous, current)):
                    log = root / ("reuse.log" if expected_reuse else "forced.log")
                    log.unlink(missing_ok=True)
                    script = (
                        template.replace("__LOGIC__", logic_fns)
                        .replace("__APPLY_SS__", apply_ss)
                        .replace("__CFG__", str(cfg))
                        .replace("__LOG__", str(log))
                        .replace("__ROOT__", str(root))
                        .replace("__PREVIOUS__", str(previous))
                        .replace("__CURRENT__", str(current))
                        .replace("__CALL__", f"BOOTSTRAP={bootstrap} CHANGED={changed} {call}")
                    )
                    res = run_sh_file(script, root)
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    events = log.read_text(encoding="utf-8")
                    self.assertEqual(events.splitlines().count("start_dns_x"), 1, events)
                    if expected_reuse:
                        self.assertIn("检测到 xray 配置未变化", events)
                        self.assertNotIn("kill_process", events)
                        self.assertNotIn("start_xray", events)
                    else:
                        self.assertNotIn("检测到 xray 配置未变化", events)
                        self.assertIn("kill_process", events)
                        self.assertIn("start_xray", events)
                        self.assertEqual(events.splitlines().count("kill_process"), 1, events)
                        self.assertLess(events.index("kill_process"), events.index("start_xray"))
                        self.assertLess(events.index("kill_process"), events.index("start_dns_x"))
                        self.assertEqual(events.index("start_dns_x") < events.index("start_xray"), bool(bootstrap))

    def test_apply_ss_by_nat_restarts_only_when_wan_ip_changes(self):
        fn = extract_shell_function(SSCONFIG_PATH, "apply_ss_by_nat")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wan_file = root / "last_wan_ip"
            wan_file.write_text("198.51.100.10\n", encoding="utf-8")
            base = f"""
echo_date() {{ printf '%s\\n' "$*"; }}
fss_base_load_current_node_env() {{ return 0; }}
restore_firewall_ipv6_mode() {{ return 0; }}
init_protocol_config_paths() {{ :; }}
add_wan_bypass_ips_to_ignlist() {{ :; }}
flush_iptables() {{ echo "FAST_FLUSH"; }}
load_iptables() {{ echo "FAST_LOAD"; return 0; }}
apply_ss() {{ printf 'FULL_APPLY_CALLED:args=%s\\n' "$*"; return 0; }}
ss_basic_mode=2; ss_basic_type=4; ss_basic_ss_obfs=0
FSS_LAST_WAN_IP_FILE="{wan_file}"
{fn}
"""
            # Same WAN IP -> fast NAT path (no full restart)
            r_same = run_sh_file(base + 'refresh_runtime_context() { WAN_IPADDR="198.51.100.10"; }\napply_ss_by_nat\n', root)
            self.assertEqual(r_same.returncode, 0, r_same.stdout + r_same.stderr)
            self.assertIn("FAST_LOAD", r_same.stdout)
            self.assertNotIn("FULL_APPLY_CALLED", r_same.stdout)

            # IPv6 recovery and stale state both used to return before checking IPv4.
            for extra in (
                "",
                "restore_firewall_ipv6_mode() { return 1; }",
                """
read_ipv6_runtime_state() { FSS_IPV6_STATE_WAIT_STATE=waiting; }
dbus() { echo 1; }
check_wan_ipv6_ready() { return 0; }
check_internet6() { return 0; }
""",
            ):
                with self.subTest(extra=extra):
                    r_chg = run_sh_file(
                        base + extra + '\nrefresh_runtime_context() { WAN_IPADDR="203.0.113.25"; }\napply_ss_by_nat\n', root
                    )
                    self.assertEqual(r_chg.returncode, 0, r_chg.stdout + r_chg.stderr)
                    self.assertIn("FULL_APPLY_CALLED:args= 1", r_chg.stdout)
                    self.assertNotIn("FAST_LOAD", r_chg.stdout)
                    self.assertEqual(wan_file.read_text().strip(), "198.51.100.10")


if __name__ == "__main__":
    unittest.main()

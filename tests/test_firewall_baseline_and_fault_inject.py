from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import firewall_matrix_sim as sim
from test_acl_three_match_modes import ACL_THREE_MODE_FIXTURES

ROOT = Path(__file__).resolve().parents[1]
SS_BASE_PATH = ROOT / "fancyss/scripts/ss_base.sh"
SSCONFIG_PATH = ROOT / "fancyss/ss/ssconfig.sh"
SS_CONFIG_SH_PATH = ROOT / "fancyss/scripts/ss_config.sh"
PROBE_SCRIPT_PATH = ROOT / "scripts/probe_67a_firewall_baseline.sh"


def extract_shell_functions(path: Path, names: list[str]) -> str:
    text = path.read_text(encoding="utf-8")
    out: list[str] = []
    for name in names:
        m = re.search(rf"^{re.escape(name)}\s*\(\)\s*\{{", text, re.MULTILINE)
        if not m:
            raise AssertionError(f"Function {name} not found in {path}")
        start = m.start()
        depth = 0
        pos = m.end() - 1
        while pos < len(text):
            ch = text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    out.append(text[start : pos + 1])
                    break
            pos += 1
        else:
            raise AssertionError(f"Unclosed function {name} in {path}")
    return "\n\n".join(out)


BASE_FNS = [
    "get_runtime_proxy_mode",
    "resolve_acl_default_mode",
    "normalize_acl_default_mode_raw",
    "is_legacy_acl_default_follow_profile",
    "resolve_acl_default_udp_raw",
    "resolve_acl_default_ports_raw",
    "resolve_acl_ports",
    "cleanup_acl_rule",
    "normalize_acl_match_mode",
    "get_acl_match_mode_raw",
    "get_acl_host_ip",
    "acl_is_cidr_rule",
    "is_valid_acl_mac",
    "normalize_acl_mac",
    "get_arp_mac_by_ip",
    "resolve_acl_mac",
    "is_valid_acl_source",
    "get_acl_ip_mark",
    "resolve_acl_rule_spec",
    "is_acl_rule_complete",
    "get_acl_rule_indexes",
]

SSCONFIG_FW_FNS = [
    "get_shunt_ingress_mode",
    "get_tproxy_port6",
    "ipv6_proxy_enabled",
    "get_ipv6_proxy_outbound_mode",
    "get_ipv6_proxy_priority_mode",
    "ipv6_proxy_core_is_xray",
    "ipv6_proxy_has_rule_policy",
    "ipv6_proxy_runtime_mode",
    "ipv6_proxy_uses_tproxy",
    "ipv6_proxy_uses_dedicated_port",
    "ipv6_proxy_uses_reject_fw",
    "ipv6_proxy_uses_direct_bypass",
    "ipv6_proxy_allows_proxy_aaaa",
    "ensure_chain_with_cmd",
    "ensure_chain",
    "ensure_chain6",
    "append_if_not_exists_with_cmd",
    "append_if_not_exists",
    "append_if_not_exists6",
    "insert_if_not_exists",
    "factor",
    "get_jump_mode",
    "get_action_chain",
    "get_action_chain6",
    "get_action_chain6_block",
    "get_mode_name",
    "get_acl_source_rule4",
    "get_acl_source_rule6",
    "append_acl_desc_list",
    "resolve_ipv6_default_acl",
    "apply_acl_udp_rule",
    "apply_acl_quic_filter_rule",
    "apply_acl_udp_rule6",
    "apply_acl_quic_filter_rule6",
    "apply_quic_block",
    "get_webrtc_block_ports_mode",
    "get_webrtc_block_action",
    "apply_webrtc_block4",
    "install_webrtc_proxy6",
    "apply_webrtc_block6",
    "lan_access_control",
    "cleanup_dns_hijack_bridge",
    "dns_hijack_control",
    "flush_iptables_restore_append",
    "flush_iptables_legacy_table",
    "flush_iptables",
    "remove_anytls_merlinbox_compat_one",
    "remove_anytls_merlinbox_compat",
    "prepare_anytls_merlinbox_compat",
    "prepare_anytls_merlinbox_compat6",
    "init_shunt_chain_v4",
    "init_shunt_chain_v6",
    "start_ipv6_proxy_rules",
    "_start_ipv6_reject_iptables",
    "_start_ipv6_iptables",
    "_start_iptables",
    "fail_closed_guard_has_mode",
    "install_fail_closed_guard_chain_hook",
    "install_fail_closed_guard_family",
    "remove_fail_closed_guard_chain_hook",
    "remove_fail_closed_guard_family",
    "install_fail_closed_guard",
    "remove_fail_closed_guard",
    "verify_proxy_ingress_rules",
]


def build_firewall_sim_harness(
    tmpdir: Path,
    dbus_kv: dict[str, str],
    extra_env: dict[str, str] | None = None,
    seed_third_party: bool = True,
) -> tuple[str, Path, dict[str, str]]:
    bin_dir = tmpdir / "bin"
    state_file = tmpdir / "net_state.json"
    db_file = tmpdir / "dbus.kv"
    echo_log = tmpdir / "echo.log"

    st = sim.empty_net_state()
    sim.seed_default_ipsets(st)
    if seed_third_party:
        sim.seed_third_party_chains(st)
    sim.install_net_shims(bin_dir, state_file, st)

    db_file.write_text(
        "\n".join(f"{k}={v}" for k, v in dbus_kv.items()) + ("\n" if dbus_kv else ""),
        encoding="utf-8",
    )

    base_code = extract_shell_functions(SS_BASE_PATH, BASE_FNS)
    ss_code = extract_shell_functions(SSCONFIG_PATH, SSCONFIG_FW_FNS)
    var_exports = "\n".join(f"{k}='{v}'" for k, v in dbus_kv.items())

    script_prefix = f"""#!/bin/sh
DB_FILE="{db_file}"
ECHO_LOG="{echo_log}"
FSS_BASE_READONLY_ACL="0"
FSS_BASE_SKIP_DBUS_EXPORT="0"
ip_prefix_hex="0xc0a83200/0xffffff00"
lan_ipaddr="192.168.50.1"
mangle="${{mangle:-1}}"
ss_basic_mode="${{ss_basic_mode:-2}}"
ss_basic_type="${{ss_basic_type:-4}}"
ss_basic_dns_hijack="${{ss_basic_dns_hijack:-1}}"
ss_basic_proxy_ipv6="${{ss_basic_proxy_ipv6:-0}}"
ss_basic_proxy_ipv6_outbound="${{ss_basic_proxy_ipv6_outbound:-follow}}"
ss_basic_proxy_ipv6_priority="${{ss_basic_proxy_ipv6_priority:-override}}"
ss_basic_block_webrtc="${{ss_basic_block_webrtc:-0}}"
ss_basic_block_webrtc_action="${{ss_basic_block_webrtc_action:-reject}}"
ss_basic_block_webrtc_ports="${{ss_basic_block_webrtc_ports:-common}}"
ss_basic_block_webrtc_ipv6="${{ss_basic_block_webrtc_ipv6:-1}}"
ss_basic_udpoff="${{ss_basic_udpoff:-0}}"
ss_basic_udpall="${{ss_basic_udpall:-0}}"
ss_basic_udpgpt="${{ss_basic_udpgpt:-1}}"
ss_acl_default_mode="${{ss_acl_default_mode:-follow}}"
ss_acl_default_mode_format="${{ss_acl_default_mode_format:-2}}"
ss_acl_default_udp="${{ss_acl_default_udp:-0}}"
ss_acl_default_quic="${{ss_acl_default_quic:-1}}"
ss_acl_default_ports="${{ss_acl_default_ports:-all}}"
ss_basic_shunt_ingress="${{ss_basic_shunt_ingress:-2}}"
FSS_IPV6_RUNTIME_MODE="${{FSS_IPV6_RUNTIME_MODE:-disabled}}"
FSS_IPV6_WAIT_STATE="${{FSS_IPV6_WAIT_STATE:-none}}"
FSS_SHUNT_IPV6_INGRESS_ACTIVE="${{FSS_SHUNT_IPV6_INGRESS_ACTIVE:-0}}"
FSS_SHUNT_IPV6_INGRESS_SET="fss_shunt_rule6"
FSS_SHUNT_IPV6_DNS_NET_SET="fss_shunt_dns_net6"
FSS_FC_GUARD_CHAIN="FSS_FC_GUARD"
FSS_FC_GUARD_TMP_CHAIN="FSS_FC_GUARD_TMP"
FSS_FC_GUARD_OUT_CHAIN="FSS_FC_GUARD_OUT"
FSS_FC_GUARD_OUT_TMP_CHAIN="FSS_FC_GUARD_OUT_TMP"
FSS_FC_GUARD6_CHAIN="FSS_FC_GUARD6"
FSS_FC_GUARD6_TMP_CHAIN="FSS_FC_GUARD6_TMP"
FSS_FC_GUARD6_OUT_CHAIN="FSS_FC_GUARD6_OUT"
FSS_FC_GUARD6_OUT_TMP_CHAIN="FSS_FC_GUARD6_OUT_TMP"
VLAN_INDEXS="0"

{var_exports}

dbus() {{
    cmd="$1"; shift
    case "$cmd" in
    list)
        grep -E "^${{1}}" "${{DB_FILE}}" 2>/dev/null || true
        ;;
    get)
        awk -F= -v k="$1" '$1 == k {{sub(/^[^=]*=/, ""); print; exit}}' "${{DB_FILE}}" 2>/dev/null
        ;;
    set)
        kv="$1"; key="${{kv%%=*}}"
        grep -v "^${{key}}=" "${{DB_FILE}}" > "${{DB_FILE}}.tmp" 2>/dev/null || true
        printf '%s\\n' "$kv" >> "${{DB_FILE}}.tmp"
        mv "${{DB_FILE}}.tmp" "${{DB_FILE}}"
        ;;
    remove)
        key="$1"
        grep -v "^${{key}}=" "${{DB_FILE}}" > "${{DB_FILE}}.tmp" 2>/dev/null || true
        mv "${{DB_FILE}}.tmp" "${{DB_FILE}}"
        ;;
    esac
}}
echo_date() {{ printf '%s\\n' "$*" >> "${{ECHO_LOG}}"; }}
run_bg() {{ "$@"; }}
load_tproxy() {{ return 0; }}
proxy_core_supports_udp() {{ return 0; }}
acl_proxy_supports_udp() {{ return 0; }}
get_acl_udp_flag() {{
    if [ -n "$1" ]; then
        eval "v=\\${{ss_acl_udp_${{1}}:-0}}"
        echo "$v"
    else
        echo "${{ss_acl_default_udp:-0}}"
    fi
}}
get_acl_quic_flag() {{
    if [ -n "$1" ]; then
        eval "v=\\${{ss_acl_quic_${{1}}:-1}}"
        echo "$v"
    else
        echo "${{ss_acl_default_quic:-1}}"
    fi
}}
ifconfig() {{
    if [ "$#" -eq 0 ]; then
        printf 'br0       Link encap:Ethernet\\n'
    elif [ "$1" = "br0" ]; then
        printf '          inet addr:192.168.50.1  Bcast:192.168.50.255  Mask:255.255.255.0\\n'
    fi
    return 0
}}
nvram() {{ echo "192.168.50.1"; }}
arp() {{ :; }}
get_lan_ipaddr() {{ echo "192.168.50.1"; }}
get_lan_ipv6_addr() {{ echo "2001:db8::1"; }}
get_bridge_ipaddr() {{ echo "192.168.50.1"; }}
get_bridge_ipv6_addr() {{ echo "2001:db8::1"; }}
get_dns_hijack_bridges() {{ echo "0"; }}
ip6tables_available() {{ return 0; }}

{base_code}

{ss_code}
"""
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    env["FSS_SIM_STATE"] = str(state_file)
    if extra_env:
        env.update(extra_env)
    return script_prefix, state_file, env


class FirewallBaselineAndFaultInjectTests(unittest.TestCase):
    def test_baseline_matrix_compilation_verdicts_and_third_party_preservation(self):
        """67-A: Verify full mode/IPv6/ACL/WebRTC/DNS-hijack matrix & 3rd-party chain preservation."""
        scenarios = [
            {
                "name": "mode1_gfw_v4_only_webrtc_reject",
                "dbus": {
                    "ss_basic_mode": "1",
                    "ss_basic_proxy_ipv6": "0",
                    "FSS_IPV6_RUNTIME_MODE": "disabled",
                    "ss_basic_block_webrtc": "1",
                    "ss_basic_block_webrtc_action": "reject",
                    "ss_basic_dns_hijack": "1",
                },
                "expect": {
                    "v4_ignlist_tcp": "DIRECT",
                    "v4_gfw_tcp": "REDIRECT:3333",
                    "v4_chn_tcp": "DIRECT",
                    "v4_black_tcp": "REDIRECT:3333",
                    "v4_white_tcp": "DIRECT",
                    "v4_gfw_quic": "REJECT",
                    "v4_dns_hijack": "DNAT:192.168.50.1:53",
                    "v4_webrtc_stun": "REJECT",
                    "v4_output_router": "REDIRECT:3333",
                },
            },
            {
                "name": "mode2_chn_dualstack_follow_acl3modes",
                "dbus": {
                    "ss_basic_mode": "2",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "tproxy",
                    "ss_basic_proxy_ipv6_outbound": "follow",
                    "ss_basic_block_webrtc": "1",
                    "ss_basic_block_webrtc_action": "reject",
                    "ss_basic_dns_hijack": "1",
                    **ACL_THREE_MODE_FIXTURES["same_mac_two_ips_split"]["dbus"],
                    "ss_acl_match_3": "mac",
                    "ss_acl_ip_3": "",
                    "ss_acl_mac_3": "aa:bb:cc:dd:ee:99",
                    "ss_acl_mode_3": "0",
                    "ss_acl_port_3": "all",
                    "ss_acl_name_3": "MacDirect",
                },
                "expect": {
                    "v4_ignlist_tcp": "DIRECT",
                    "v4_gfw_tcp": "REDIRECT:3333",
                    "v4_chn_tcp": "DIRECT",
                    "v4_acl_ip_direct": "DIRECT",
                    "v4_acl_ip_proxy": "REDIRECT:3333",
                    "v4_acl_mac_direct": "DIRECT",
                    "v6_gfw_tcp": "REDIRECT:3333",
                    "v6_ignlist_tcp": "DIRECT",
                    "v6_acl_mac_direct": "DIRECT",
                    "v6_webrtc_stun": "REJECT",
                    "v6_dns_hijack": "DNAT:[2001:db8::1]:53",
                },
            },
            {
                "name": "mode3_game_dualstack_node_port3334_udp_on",
                "dbus": {
                    "ss_basic_mode": "3",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "tproxy_v6",
                    "ss_basic_proxy_ipv6_outbound": "node",
                    "ss_acl_default_udp": "1",
                    "ss_acl_default_quic": "1",
                    "ss_basic_dns_hijack": "1",
                },
                "expect": {
                    "v4_gfw_tcp": "REDIRECT:3333",
                    "v4_gfw_quic": "REJECT",
                    "v4_dns_hijack": "DNAT:192.168.50.1:53",
                    "v6_gfw_tcp": "REDIRECT:3334",
                    "v6_ignlist_tcp": "DIRECT",
                },
            },
            {
                "name": "mode5_global_ipv6_reject_fw",
                "dbus": {
                    "ss_basic_mode": "5",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "reject_fw",
                    "ss_basic_dns_hijack": "0",
                },
                "expect": {
                    "v4_ignlist_tcp": "DIRECT",
                    "v4_chn_tcp": "REDIRECT:3333",
                    "v4_gfw_tcp": "REDIRECT:3333",
                    "v4_white_tcp": "DIRECT",
                    "v6_gfw_tcp": "REJECT",
                    "v6_ignlist_tcp": "DIRECT",
                },
            },
            {
                "name": "mode7_shunt_per_rule_ipv6_ingress_waiting",
                "dbus": {
                    "ss_basic_mode": "7",
                    "ss_basic_shunt_ingress": "2",
                    "ss_basic_proxy_ipv6": "1",
                    "FSS_IPV6_RUNTIME_MODE": "reject_fw",
                    "FSS_IPV6_WAIT_STATE": "waiting",
                    "FSS_SHUNT_IPV6_INGRESS_ACTIVE": "1",
                    "ss_basic_dns_hijack": "1",
                },
                "expect": {
                    "v4_gfw_tcp": "REDIRECT:3333",
                    "v4_chn_tcp": "DIRECT",
                    "v6_shunt_rule": "REJECT",
                    "v6_ignlist_tcp": "DIRECT",
                },
            },
        ]

        timings_ms: list[float] = []
        for sc in scenarios:
            with self.subTest(scenario=sc["name"]):
                with tempfile.TemporaryDirectory(prefix="fss_67a_mat_") as td:
                    tmp = Path(td)
                    prefix, state_file, env = build_firewall_sim_harness(tmp, sc["dbus"])
                    t0 = time.monotonic()
                    res = subprocess.run(
                        ["bash", "-c", prefix + "\n_start_iptables\n"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    timings_ms.append((time.monotonic() - t0) * 1000.0)
                    self.assertEqual(res.returncode, 0, f"{sc['name']}: {res.stderr}")

                    st = json.loads(state_file.read_text(encoding="utf-8"))
                    # Verify 3rd-party/firmware chains preserved & KOOLPROXY stays before SHADOWSOCKS
                    v4_pre = st["v4"]["nat"]["PREROUTING"]
                    self.assertIn("-p tcp -j KOOLPROXY", v4_pre)
                    self.assertIn("-d 203.0.113.1/32 -j VSERVER", v4_pre)
                    self.assertLess(
                        v4_pre.index("-p tcp -j KOOLPROXY"),
                        v4_pre.index("-p tcp -j SHADOWSOCKS"),
                        f"{sc['name']}: SHADOWSOCKS must be inserted right after KOOLPROXY",
                    )
                    self.assertIn("-j SECURITY", st["v4"]["filter"]["FORWARD"])
                    self.assertIn("-j MERLINKBOX_PROXY", st["v4"]["mangle"]["PREROUTING"])

                    # Evaluate packet verdicts against compiled rules
                    probes = {p["name"]: p for p in sim.STANDARD_TRAFFIC_PROBES}
                    for probe_name, expected_verdict in sc["expect"].items():
                        got = sim.eval_packet(st, probes[probe_name])
                        self.assertEqual(
                            got["verdict"],
                            expected_verdict,
                            f"{sc['name']} probe={probe_name} got={got}",
                        )

                    # Flush must clean plugin chains while preserving 3rd-party chains
                    res_flush = subprocess.run(
                        ["bash", "-c", prefix + "\nflush_iptables\n"],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(res_flush.returncode, 0, res_flush.stderr)
                    st_after = json.loads(state_file.read_text(encoding="utf-8"))
                    self.assertNotIn("SHADOWSOCKS", st_after["v4"]["nat"])
                    self.assertIn("KOOLPROXY", st_after["v4"]["nat"])
                    self.assertIn("VSERVER", st_after["v4"]["nat"])
                    self.assertIn("-p tcp -j KOOLPROXY", st_after["v4"]["nat"]["PREROUTING"])
                    self.assertIn("-j SECURITY", st_after["v4"]["filter"]["FORWARD"])

        self.assertEqual(len(timings_ms), len(scenarios))

    def test_fault_injection_by_family_table_ipset_and_route(self):
        """67-A: Verify targeted fault injection across v4/v6, nat/mangle/filter, ipset, and ip route."""
        # 1) Inject IPv4 mangle failure -> _start_iptables returns non-zero & Guard protects traffic
        with tempfile.TemporaryDirectory(prefix="fss_67a_flt1_") as td:
            tmp = Path(td)
            dbus_kv = {
                "ss_basic_mode": "2",
                "ss_basic_proxy_ipv6": "1",
                "FSS_IPV6_RUNTIME_MODE": "tproxy_v6",
            }
            prefix, state_file, env = build_firewall_sim_harness(tmp, dbus_kv)
            # Install guard first (no fault)
            r_guard = subprocess.run(
                ["bash", "-c", prefix + "\ninstall_fail_closed_guard\n"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_guard.returncode, 0, r_guard.stderr)

            # Now inject v4 mangle -N fault during flush + _start_iptables
            env_fault = dict(env)
            env_fault["FSS_INJECT_FAIL_FAMILY"] = "v4"
            env_fault["FSS_INJECT_FAIL_TABLE"] = "mangle"
            env_fault["FSS_INJECT_FAIL_OP"] = "-N"
            r_fail = subprocess.run(
                ["bash", "-c", prefix + "\nflush_iptables\n_start_iptables\n"],
                env=env_fault,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(r_fail.returncode, 0, "Injected v4/mangle/-N fault must fail _start_iptables")
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertTrue(any("v4:mangle:-N" in h for h in st["fault_hits"]))
            # Guard chains MUST survive flush_iptables and keep blocking foreign traffic while allowing ignlist
            self.assertIn("FSS_FC_GUARD", st["v4"]["filter"])
            self.assertIn("FSS_FC_GUARD6", st["v6"]["filter"])
            probes = {p["name"]: p for p in sim.STANDARD_TRAFFIC_PROBES}
            self.assertEqual(sim.eval_packet(st, probes["v4_gfw_tcp"])["verdict"], "REJECT")
            self.assertEqual(sim.eval_packet(st, probes["v4_ignlist_tcp"])["verdict"], "DIRECT")
            self.assertEqual(sim.eval_packet(st, probes["v6_gfw_tcp"])["verdict"], "REJECT")
            self.assertEqual(sim.eval_packet(st, probes["v6_ignlist_tcp"])["verdict"], "DIRECT")

        # 2) Inject IPv6 policy route failure (ip -6 route add)
        with tempfile.TemporaryDirectory(prefix="fss_67a_flt2_") as td:
            tmp = Path(td)
            dbus_kv = {
                "ss_basic_mode": "2",
                "ss_basic_proxy_ipv6": "1",
                "FSS_IPV6_RUNTIME_MODE": "tproxy_v6",
            }
            prefix, state_file, env = build_firewall_sim_harness(
                tmp,
                dbus_kv,
                extra_env={
                    "FSS_INJECT_FAIL_FAMILY": "ip_v6",
                    "FSS_INJECT_FAIL_TABLE": "route",
                    "FSS_INJECT_FAIL_OP": "add",
                },
            )
            r_fail = subprocess.run(
                ["bash", "-c", prefix + "\n_start_iptables\n"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(r_fail.returncode, 0, "Injected ip -6 route add fault must propagate failure")
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertTrue(any("ip_v6:route:add" in h for h in st["fault_hits"]))

        # 3) Inject ipset swap failure
        with tempfile.TemporaryDirectory(prefix="fss_67a_flt3_") as td:
            tmp = Path(td)
            prefix, state_file, env = build_firewall_sim_harness(
                tmp,
                {"ss_basic_mode": "2"},
                extra_env={
                    "FSS_INJECT_FAIL_FAMILY": "ipset",
                    "FSS_INJECT_FAIL_OP": "swap",
                },
            )
            r_swap = subprocess.run(
                ["bash", "-c", prefix + "\nipset create ignlist_tmp hash:net\nipset swap ignlist_tmp ignlist\n"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(r_swap.returncode, 0)
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertTrue(any("ipset:" in h and ":swap" in h for h in st["fault_hits"]))

        # 4) Verify Nth fault injection counter persists across separate read-only invocations (e.g. 2nd iptables -S)
        with tempfile.TemporaryDirectory(prefix="fss_67a_nth_") as td:
            tmp = Path(td)
            _, state_file, env = build_firewall_sim_harness(
                tmp,
                {"ss_basic_mode": "2"},
                extra_env={
                    "FSS_INJECT_FAIL_FAMILY": "v4",
                    "FSS_INJECT_FAIL_TABLE": "nat",
                    "FSS_INJECT_FAIL_OP": "-S",
                    "FSS_INJECT_FAIL_NTH": "2",
                },
            )
            r1 = subprocess.run(["iptables", "-t", "nat", "-S"], env=env, capture_output=True, text=True, timeout=15)
            r2 = subprocess.run(["iptables", "-t", "nat", "-S"], env=env, capture_output=True, text=True, timeout=15)
            r3 = subprocess.run(["iptables", "-t", "nat", "-S"], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(r1.returncode, 0, "1st read-only call should succeed when NTH=2")
            self.assertNotEqual(r2.returncode, 0, "2nd read-only call must trigger NTH=2 fault")
            self.assertEqual(r3.returncode, 0, "3rd read-only call should succeed after NTH=2")
            st = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(st["cmd_counts"].get("v4:nat:-S"), 3)
            self.assertEqual(st["fault_hits"], ["iptables:v4:nat:-S#2"])

        # 5) Verify eval_packet separates TPROXY rule hit from table 310 route delivery
        st_route = sim.empty_net_state()
        sim.seed_default_ipsets(st_route)
        st_route["v4"]["mangle"]["PREROUTING"] = ["-p udp -j TPROXY --on-port 3333 --tproxy-mark 0x07"]
        probe_udp = {
            "name": "v4_udp_tproxy",
            "family": "v4",
            "proto": "udp",
            "src_ip": "192.168.50.50",
            "src_mac": "aa:bb:cc:dd:ee:50",
            "dst_ip": "142.250.190.14",
            "dst_port": 443,
            "in_iface": "br0",
            "hook": "PREROUTING",
        }
        got_missing = sim.eval_packet(st_route, probe_udp)
        self.assertEqual(got_missing["verdict"], "MISSING_ROUTE:TPROXY:3333")
        self.assertEqual(got_missing["rule_hit"], "TPROXY:3333")
        self.assertFalse(got_missing["route_ok"])
        # Anti-cases: fwmark 0x70 and table 3100 must NOT satisfy fwmark 0x7 / table 310
        st_route["ip_rules_v4"] = ["fwmark 0x70 lookup 310"]
        st_route["ip_routes_v4"] = ["local 0.0.0.0/0 dev lo table 310"]
        self.assertFalse(sim.eval_packet(st_route, probe_udp)["route_ok"])
        st_route["ip_rules_v4"] = ["fwmark 0x7 lookup 3100"]
        st_route["ip_routes_v4"] = ["local 0.0.0.0/0 dev lo table 3100"]
        self.assertFalse(sim.eval_packet(st_route, probe_udp)["route_ok"])
        # Valid exact rule + route passes
        st_route["ip_rules_v4"] = ["fwmark 0x7 lookup 310"]
        st_route["ip_routes_v4"] = ["local 0.0.0.0/0 dev lo table 310"]
        got_ok = sim.eval_packet(st_route, probe_udp)
        self.assertEqual(got_ok["verdict"], "TPROXY:3333")
        self.assertTrue(got_ok["route_ok"])

    def test_outer_dispatcher_fallback_and_lock_release_on_reload_failure(self):
        """67-A: Verify ss_config.sh lock contention, reload_fancyss_scopes fallback, and lock release."""
        fn_code = extract_shell_functions(SS_CONFIG_SH_PATH, ["set_lock", "unset_lock", "reload_fancyss_scopes"])
        # macOS bash 3.2 drops flock state on FDs >= 10 across exec; keep unmodified FD 1000 on Linux CI.
        if os.uname().sysname == "Darwin":
            fn_code = fn_code.replace("1000", "9")
        with tempfile.TemporaryDirectory(prefix="fss_67a_disp_") as td:
            tmp = Path(td)
            calls_log = tmp / "calls.log"
            lock_file = tmp / "fancyss.lock"
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            if shutil.which("flock") is None:
                # Portable fcntl-based flock shim on hosts without util-linux flock (e.g. macOS)
                flock_shim = bin_dir / "flock"
                flock_shim.write_text(
                    """#!/usr/bin/env python3
import fcntl, os, sys
args = sys.argv[1:]
nonblock = "-n" in args
unlock = "-u" in args
fds = [int(a) for a in args if a.isdigit()]
if not fds:
    sys.exit(2)
fd = fds[-1]
try:
    if unlock:
        fcntl.flock(fd, fcntl.LOCK_UN)
    else:
        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblock else 0)
        fcntl.flock(fd, flags)
except BlockingIOError:
    sys.exit(1)
sys.exit(0)
""",
                    encoding="utf-8",
                )
                flock_shim.chmod(0o755)

            # Helper child script simulating a second concurrent ss_config.sh invocation
            contender = tmp / "contender.sh"
            contender.write_text(
                f"""#!/bin/bash
set -u
export PATH="{bin_dir}:$PATH"
LOCK_FILE="{lock_file}"
ACTION="2"
CALLS_LOG="{calls_log}"
http_response() {{ printf 'LOCK_BUSY:%s\\n' "$1" >> "${{CALLS_LOG}}"; }}
{fn_code}
set_lock
printf 'ACQUIRED:%s\\n' "$1" >> "${{CALLS_LOG}}"
unset_lock
""",
                encoding="utf-8",
            )
            contender.chmod(0o755)

            script = f"""#!/bin/bash
set -u
export PATH="{bin_dir}:$PATH"
LOCK_FILE="{lock_file}"
ACTION="1"
CALLS_LOG="{calls_log}"
http_response() {{ printf 'LOCK_BUSY:%s\\n' "$1" >> "${{CALLS_LOG}}"; }}
start_fancyss() {{ printf 'FALLBACK_START\\n' >> "${{CALLS_LOG}}"; return 0; }}
sh() {{
    printf 'SH %s\\n' "$*" >> "${{CALLS_LOG}}"
    return 1
}}
{fn_code}

# 1) Acquire real lock via set_lock
set_lock
[ -f "${{LOCK_FILE}}" ] || exit 10

# 2) Verify a separate concurrent process CANNOT acquire the lock while held
if bash "{contender}" while_held; then
    echo "concurrent lock unexpectedly succeeded" >&2
    exit 11
fi

# 3) Run reload_fancyss_scopes (fails -> falls back to start_fancyss), then release via unset_lock
# Lock file inode must stay in place so concurrent openers never lock a split inode.
reload_fancyss_scopes "reload_iptables"
unset_lock
[ -f "${{LOCK_FILE}}" ] || exit 12

# 4) Verify a separate subsequent process CAN re-acquire and release the lock cleanly
bash "{contender}" after_release || exit 13
[ -f "${{LOCK_FILE}}" ] || exit 14
"""
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)
            logged = calls_log.read_text(encoding="utf-8")
            self.assertIn("LOCK_BUSY:2", logged)
            self.assertNotIn("ACQUIRED:while_held", logged)
            self.assertIn("reload_scopes iptables", logged)
            self.assertIn("FALLBACK_START", logged)
            self.assertIn("ACQUIRED:after_release", logged)

    def test_probe_script_syntax_and_readonly_execution(self):
        """67-A: Verify scripts/probe_67a_firewall_baseline.sh syntax & read-only probe output."""
        res_syn = subprocess.run(["sh", "-n", str(PROBE_SCRIPT_PATH)], capture_output=True, text=True)
        self.assertEqual(res_syn.returncode, 0, res_syn.stderr)
        self.assertNotIn("command -v", PROBE_SCRIPT_PATH.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory(prefix="fss_67a_probe_") as td:
            tmp = Path(td)
            bin_dir = tmp / "bin"
            state_file = tmp / "st.json"
            sim.install_net_shims(bin_dir, state_file)
            dbus_shim = bin_dir / "dbus"
            dbus_shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            dbus_shim.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["FSS_SIM_STATE"] = str(state_file)
            res = subprocess.run(["sh", str(PROBE_SCRIPT_PATH)], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("=== 67-A Router Firewall & Restore Capability Probe ===", res.stdout)
            self.assertIn("iptables_restore_noflush=yes", res.stdout)
            self.assertIn("ip6tables_restore_noflush=yes", res.stdout)
            self.assertIn("node_count=0\n", res.stdout)
            self.assertNotIn("node_count=0\n0\n", res.stdout)
            self.assertIn("bench_mode=skipped", res.stdout)


if __name__ == "__main__":
    unittest.main()

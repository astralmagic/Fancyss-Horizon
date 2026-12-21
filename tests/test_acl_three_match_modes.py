from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SS_BASE_PATH = ROOT / "fancyss/scripts/ss_base.sh"
SSCONFIG_PATH = ROOT / "fancyss/ss/ssconfig.sh"
ASP_PATH = ROOT / "fancyss/webs/Module_shadowsocks.asp"
MENU_JS_PATH = ROOT / "fancyss/res/ss-menu.js"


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


def run_sh_script(script: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as tf:
        tf.write(script)
        script_path = tf.name
    try:
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)
        return subprocess.run(["sh", script_path], capture_output=True, text=True, env=merged_env, timeout=30)
    finally:
        try:
            os.unlink(script_path)
        except OSError:
            pass


BASE_ACL_FNS = [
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

SSCONFIG_ACL_FNS = [
    "get_acl_source_rule4",
    "get_acl_source_rule6",
    "append_acl_desc_list",
    "resolve_ipv6_default_acl",
    "apply_acl_udp_rule",
    "apply_acl_quic_filter_rule",
    "apply_acl_udp_rule6",
    "apply_acl_quic_filter_rule6",
    "apply_quic_block",
    "lan_access_control",
    "dns_hijack_control",
]


def build_common_harness(dbus_initial: dict[str, str], arp_map: dict[str, str] | None = None, readonly: bool = False) -> tuple[str, Path]:
    tmpdir = Path(tempfile.mkdtemp(prefix="fss_acl68a_"))
    db_file = tmpdir / "dbus.kv"
    db_log = tmpdir / "dbus.log"
    ipt_log = tmpdir / "iptables.log"
    ip6t_log = tmpdir / "ip6tables.log"
    echo_log = tmpdir / "echo.log"
    arp_log = tmpdir / "arp.log"

    db_lines = [f"{k}={v}" for k, v in dbus_initial.items()]
    db_file.write_text("\n".join(db_lines) + ("\n" if db_lines else ""), encoding="utf-8")

    arp_lines = [f"? ({ip}) at {mac} [ether] on br0" for ip, mac in (arp_map or {}).items()]
    arp_file = tmpdir / "arp.txt"
    arp_file.write_text("\n".join(arp_lines) + ("\n" if arp_lines else ""), encoding="utf-8")

    base_code = extract_shell_functions(SS_BASE_PATH, BASE_ACL_FNS)
    ssconfig_code = extract_shell_functions(SSCONFIG_PATH, SSCONFIG_ACL_FNS)

    env_exports = "\n".join(f"{k}='{v}'" for k, v in dbus_initial.items())
    harness = f"""#!/bin/sh
set -u
TMPDIR_TEST="{tmpdir}"
DB_FILE="{db_file}"
DB_LOG="{db_log}"
IPT_LOG="{ipt_log}"
IP6T_LOG="{ip6t_log}"
ECHO_LOG="{echo_log}"
ARP_LOG="{arp_log}"
ARP_FILE="{arp_file}"
FSS_BASE_READONLY_ACL="{1 if readonly else 0}"
FSS_BASE_SKIP_DBUS_EXPORT="0"
ss_basic_dns_hijack="${{ss_basic_dns_hijack:-1}}"
ss_basic_mode="${{ss_basic_mode:-2}}"
ss_acl_default_mode="${{ss_acl_default_mode:-follow}}"
ss_acl_default_mode_format="${{ss_acl_default_mode_format:-2}}"
ss_acl_default_udp="${{ss_acl_default_udp:-0}}"
ss_acl_default_quic="${{ss_acl_default_quic:-1}}"
ss_acl_default_ports="${{ss_acl_default_ports:-22,80,443}}"
mangle="1"

{env_exports}

dbus() {{
    cmd="$1"
    shift
    case "$cmd" in
    list)
        prefix="$1"
        grep -E "^${{prefix}}" "${{DB_FILE}}" 2>/dev/null || true
        ;;
    get)
        key="$1"
        awk -F= -v k="$key" '$1 == k {{sub(/^[^=]*=/, ""); print; exit}}' "${{DB_FILE}}" 2>/dev/null
        ;;
    set)
        kv="$1"
        key="${{kv%%=*}}"
        printf 'SET %s\\n' "$kv" >> "${{DB_LOG}}"
        grep -v "^${{key}}=" "${{DB_FILE}}" > "${{DB_FILE}}.tmp" 2>/dev/null || true
        printf '%s\\n' "$kv" >> "${{DB_FILE}}.tmp"
        mv "${{DB_FILE}}.tmp" "${{DB_FILE}}"
        ;;
    remove)
        key="$1"
        printf 'REMOVE %s\\n' "$key" >> "${{DB_LOG}}"
        grep -v "^${{key}}=" "${{DB_FILE}}" > "${{DB_FILE}}.tmp" 2>/dev/null || true
        mv "${{DB_FILE}}.tmp" "${{DB_FILE}}"
        ;;
    esac
}}

arp() {{
    printf 'ARP %s\\n' "$*" >> "${{ARP_LOG}}"
    cat "${{ARP_FILE}}"
}}
ifconfig() {{
    if [ "${{#}}" -eq 0 ]; then
        printf 'br0       Link encap:Ethernet\\n'
    elif [ "$1" = "br0" ]; then
        printf '          inet addr:192.168.50.1  Bcast:192.168.50.255  Mask:255.255.255.0\\n'
    fi
    return 0
}}
ip() {{
    if [ "$1" = "-6" ] && [ "$2" = "addr" ]; then
        printf '    inet6 2001:db8::1/64 scope global\\n'
        return 0
    fi
    return 1
}}
echo_date() {{
    printf '%s\\n' "$*" >> "${{ECHO_LOG}}"
}}
get_runtime_proxy_mode() {{ echo "${{ss_basic_mode:-2}}"; }}
get_mode_name() {{ echo "mode_$1"; }}
get_jump_mode() {{ [ "$1" = "0" ] && echo "j" || echo "j"; }}
get_action_chain() {{ [ "$1" = "0" ] && echo "RETURN" || echo "SHADOWSOCKS_CHN"; }}
get_action_chain6() {{ [ "$1" = "0" ] && echo "RETURN" || echo "SHADOWSOCKS6_CHN"; }}
factor() {{
    if [ -z "$1" ] || [ -z "$2" ]; then echo ""; else echo "$2 $1"; fi
}}
acl_proxy_supports_udp() {{ return 0; }}
get_acl_udp_flag() {{ echo "1"; }}
get_acl_quic_flag() {{ echo "1"; }}
iptables() {{
    case " $* " in
    *" -C "*) return 1 ;;
    esac
    printf 'iptables %s\\n' "$*" >> "${{IPT_LOG}}"
    return 0
}}
ip6tables() {{
    case " $* " in
    *" -C "*) return 1 ;;
    esac
    printf 'ip6tables %s\\n' "$*" >> "${{IP6T_LOG}}"
    return 0
}}
append_if_not_exists() {{
    tbl="$1"; shift
    printf 'iptables -t %s %s\\n' "$tbl" "$*" >> "${{IPT_LOG}}"
    return 0
}}
append_if_not_exists6() {{
    tbl="$1"; shift
    printf 'ip6tables -t %s %s\\n' "$tbl" "$*" >> "${{IP6T_LOG}}"
    return 0
}}
ensure_chain() {{ return 0; }}
ensure_chain6() {{ return 0; }}
get_dns_hijack_bridges() {{ echo "0"; }}
get_lan_ipaddr() {{ echo "192.168.50.1"; }}
get_lan_ipv6_addr() {{ echo "fd00::1"; }}
get_bridge_ipaddr() {{ echo "192.168.50.1"; }}
get_bridge_ipv6_addr() {{ echo "fd00::1"; }}
cleanup_dns_hijack_bridge() {{ return 0; }}
nvram() {{ echo "192.168.50.1"; }}

{base_code}

{ssconfig_code}
"""
    return harness, tmpdir


# Reusable IPv4/IPv6 fixture matrix for downstream 67-A/B equivalence tests.
ACL_THREE_MODE_FIXTURES = {
    "mac_only_empty_ip": {
        "dbus": {
            "ss_acl_match_1": "mac",
            "ss_acl_ip_1": "",
            "ss_acl_mac_1": "AA:BB:CC:DD:EE:01",
            "ss_acl_mode_1": "0",
            "ss_acl_port_1": "all",
            "ss_acl_name_1": "MacOnlyDevice",
        },
        "expected_rule4": "-m mac --mac-source aa:bb:cc:dd:ee:01",
        "expected_rule6": "-m mac --mac-source aa:bb:cc:dd:ee:01",
        "expected_ext": False,
    },
    "same_mac_two_ips_split": {
        "dbus": {
            "ss_acl_match_1": "ip",
            "ss_acl_ip_1": "192.168.50.10",
            "ss_acl_mac_1": "",
            "ss_acl_mode_1": "0",
            "ss_acl_port_1": "all",
            "ss_acl_match_2": "ip",
            "ss_acl_ip_2": "192.168.50.11",
            "ss_acl_mac_2": "",
            "ss_acl_mode_2": "2",
            "ss_acl_port_2": "80,443",
        },
        "expected_rule4_list": ["-s 192.168.50.10", "-s 192.168.50.11"],
        "expected_ipv6_rules": "",
    },
    "ip_mac_combo": {
        "dbus": {
            "ss_acl_match_1": "ip_mac",
            "ss_acl_ip_1": "192.168.50.20",
            "ss_acl_mac_1": "AA:BB:CC:DD:EE:02",
            "ss_acl_mode_1": "2",
            "ss_acl_port_1": "80,443",
        },
        "expected_rule4": "-s 192.168.50.20 -m mac --mac-source aa:bb:cc:dd:ee:02",
        "expected_rule6": "",
        "expected_ext": False,
    },
}


class AclThreeMatchModesTests(unittest.TestCase):
    def test_shell_syntax_valid(self):
        for rel in ("fancyss/scripts/ss_base.sh", "fancyss/ss/ssconfig.sh"):
            res = subprocess.run(["sh", "-n", str(ROOT / rel)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{rel}: {res.stderr}")

    def test_mac_only_with_empty_ip_not_cleaned_and_skips_ext(self):
        fixture = ACL_THREE_MODE_FIXTURES["mac_only_empty_ip"]
        harness, tmpdir = build_common_harness(fixture["dbus"])
        try:
            script = harness + """
idx="$(get_acl_rule_indexes)"
printf 'IDX=%s\\n' "$idx"
r4="$(get_acl_source_rule4 1)"
r6="$(get_acl_source_rule6 1)"
printf 'R4=%s\\n' "$r4"
printf 'R6=%s\\n' "$r6"
lan_access_control
apply_quic_block
resolve_ipv6_default_acl
printf 'V6_RULES=%s\\n' "$IPV6_ACL_RULES"
"""
            res = run_sh_script(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("IDX=1\n", res.stdout)
            self.assertIn(f"R4={fixture['expected_rule4']}\n", res.stdout)
            self.assertIn(f"R6={fixture['expected_rule6']}\n", res.stdout)
            self.assertIn("V6_RULES= 1\n", res.stdout)

            # Must NOT delete the MAC-only rule from dbus
            db_log = (tmpdir / "dbus.log").read_text(encoding="utf-8") if (tmpdir / "dbus.log").exists() else ""
            self.assertNotIn("REMOVE ss_acl_mac_1", db_log)
            self.assertNotIn("REMOVE ss_acl_mode_1", db_log)
            self.assertIn("SET ss_acl_mac_1=aa:bb:cc:dd:ee:01", db_log)

            # SHADOWSOCKS nat & mangle & filter use MAC; SHADOWSOCKS_EXT is skipped
            ipt = (tmpdir / "iptables.log").read_text(encoding="utf-8")
            self.assertIn("iptables -t nat -A SHADOWSOCKS -m mac --mac-source aa:bb:cc:dd:ee:01 -p tcp", ipt)
            self.assertIn("iptables -t mangle -A SHADOWSOCKS -m mac --mac-source aa:bb:cc:dd:ee:01 -p udp", ipt)
            self.assertNotIn("SHADOWSOCKS_EXT", ipt)
            echo_log = (tmpdir / "echo.log").read_text(encoding="utf-8")
            self.assertIn("SHADOWSOCKS_EXT", echo_log)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_same_mac_two_ips_explicit_ip_mode_never_backfills_mac_or_matches_ipv6(self):
        fixture = ACL_THREE_MODE_FIXTURES["same_mac_two_ips_split"]
        arp_map = {
            "192.168.50.10": "aa:bb:cc:dd:ee:01",
            "192.168.50.11": "aa:bb:cc:dd:ee:01",
        }
        harness, tmpdir = build_common_harness(fixture["dbus"], arp_map=arp_map)
        try:
            script = harness + """
idx="$(get_acl_rule_indexes)"
printf 'IDX=%s\\n' "$idx"
printf 'R4_1=%s\\n' "$(get_acl_source_rule4 1)"
printf 'R4_2=%s\\n' "$(get_acl_source_rule4 2)"
r6_1="$(get_acl_source_rule6 1 || true)"
r6_2="$(get_acl_source_rule6 2 || true)"
printf 'R6_1=%s\\n' "$r6_1"
printf 'R6_2=%s\\n' "$r6_2"
lan_access_control
resolve_ipv6_default_acl
printf 'V6_RULES=%s\\n' "$IPV6_ACL_RULES"
printf 'V6_SKIP_IP=%s\\n' "$IPV6_ACL_SKIP_IP_MODE"
"""
            res = run_sh_script(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("IDX=1 2\n", res.stdout)
            self.assertIn("R4_1=-s 192.168.50.10\n", res.stdout)
            self.assertIn("R4_2=-s 192.168.50.11\n", res.stdout)
            self.assertIn("R6_1=\n", res.stdout)
            self.assertIn("R6_2=\n", res.stdout)
            self.assertIn("V6_RULES=\n", res.stdout)
            self.assertIn("192.168.50.10", res.stdout)
            self.assertIn("192.168.50.11", res.stdout)

            # Explicit IP mode must NEVER call ARP or write ss_acl_mac_*
            self.assertFalse((tmpdir / "arp.log").exists(), "ARP must not be queried in explicit ip mode")
            db_log = (tmpdir / "dbus.log").read_text(encoding="utf-8") if (tmpdir / "dbus.log").exists() else ""
            self.assertNotIn("SET ss_acl_mac_1", db_log)
            self.assertNotIn("SET ss_acl_mac_2", db_log)

            # Both IPs have independent rules & SHADOWSOCKS_EXT marks
            ipt = (tmpdir / "iptables.log").read_text(encoding="utf-8")
            self.assertIn("iptables -t nat -A SHADOWSOCKS -s 192.168.50.10 -p tcp -j RETURN", ipt)
            self.assertIn("iptables -t nat -A SHADOWSOCKS -s 192.168.50.11 -p tcp -m multiport --dport 80,443 -j SHADOWSOCKS_CHN", ipt)
            self.assertIn("SHADOWSOCKS_EXT", ipt)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_ip_mac_combo_enforces_both_in_ipv4_and_never_degrades_in_ipv6_or_ext(self):
        fixture = ACL_THREE_MODE_FIXTURES["ip_mac_combo"]
        harness, tmpdir = build_common_harness(fixture["dbus"])
        try:
            script = harness + """
idx="$(get_acl_rule_indexes)"
printf 'IDX=%s\\n' "$idx"
printf 'R4=%s\\n' "$(get_acl_source_rule4 1)"
printf 'R6=%s\\n' "$(get_acl_source_rule6 1 || true)"
lan_access_control
apply_quic_block
resolve_ipv6_default_acl
printf 'V6_RULES=%s\\n' "$IPV6_ACL_RULES"
printf 'V6_SKIP_IP_MAC=%s\\n' "$IPV6_ACL_SKIP_IP_MAC"
"""
            res = run_sh_script(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("IDX=1\n", res.stdout)
            self.assertIn(f"R4={fixture['expected_rule4']}\n", res.stdout)
            self.assertIn("R6=\n", res.stdout)
            self.assertIn("V6_RULES=\n", res.stdout)
            self.assertIn("V6_SKIP_IP_MAC=192.168.50.20+aa:bb:cc:dd:ee:02\n", res.stdout)

            ipt = (tmpdir / "iptables.log").read_text(encoding="utf-8")
            self.assertIn("-s 192.168.50.20 -m mac --mac-source aa:bb:cc:dd:ee:02 -p tcp", ipt)
            self.assertIn("-s 192.168.50.20 -m mac --mac-source aa:bb:cc:dd:ee:02 -p udp --dport 443", ipt)
            self.assertNotIn("SHADOWSOCKS_EXT", ipt)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_invalid_rules_preserved_and_never_compiled_to_match_all(self):
        dbus_data = {
            # Rule 1: invalid match mode
            "ss_acl_match_1": "bogus",
            "ss_acl_ip_1": "192.168.50.30",
            "ss_acl_mac_1": "aa:bb:cc:dd:ee:03",
            "ss_acl_mode_1": "0",
            "ss_acl_port_1": "all",
            # Rule 2: ip_mac with CIDR (forbidden)
            "ss_acl_match_2": "ip_mac",
            "ss_acl_ip_2": "192.168.50.0/24",
            "ss_acl_mac_2": "aa:bb:cc:dd:ee:04",
            "ss_acl_mode_2": "2",
            "ss_acl_port_2": "80,443",
            # Rule 3: mac mode with missing MAC
            "ss_acl_match_3": "mac",
            "ss_acl_ip_3": "",
            "ss_acl_mac_3": "",
            "ss_acl_mode_3": "2",
            "ss_acl_port_3": "80,443",
            # Rule 4: ip_mac with missing MAC
            "ss_acl_match_4": "ip_mac",
            "ss_acl_ip_4": "192.168.50.40",
            "ss_acl_mac_4": "",
            "ss_acl_mode_4": "2",
            "ss_acl_port_4": "80,443",
        }
        harness, tmpdir = build_common_harness(dbus_data, arp_map={"192.168.50.40": "aa:bb:cc:dd:ee:99"})
        try:
            script = harness + """
idx="$(get_acl_rule_indexes)"
printf 'IDX=[%s]\\n' "$idx"
for i in 1 2 3 4; do
    if get_acl_source_rule4 "$i" >/dev/null 2>&1; then
        printf 'BAD_PASS=%s\\n' "$i"
    fi
done
lan_access_control
"""
            res = run_sh_script(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("IDX=[]\n", res.stdout)
            self.assertNotIn("BAD_PASS=", res.stdout)
            # None of the 4 rules should have been deleted from dbus
            db_log = (tmpdir / "dbus.log").read_text(encoding="utf-8") if (tmpdir / "dbus.log").exists() else ""
            for i in (1, 2, 3, 4):
                self.assertNotIn(f"REMOVE ss_acl_mode_{i}", db_log)
            # No iptables rules matching all clients emitted
            self.assertFalse((tmpdir / "iptables.log").exists())
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_readonly_mode_never_mutates_dbus(self):
        dbus_data = {
            "ss_acl_match_1": "mac",
            "ss_acl_ip_1": "",
            "ss_acl_mac_1": "AA:BB:CC:DD:EE:10",
            "ss_acl_mode_1": "2",
            "ss_acl_port_1": "80,443",
            "ss_acl_ip_2": "192.168.50.55",
            "ss_acl_mac_2": "",
            "ss_acl_mode_2": "0",
            "ss_acl_port_2": "all",
        }
        harness, tmpdir = build_common_harness(dbus_data, arp_map={"192.168.50.55": "aa:bb:cc:dd:ee:55"}, readonly=True)
        try:
            script = harness + """
idx="$(get_acl_rule_indexes)"
printf 'IDX=%s\\n' "$idx"
printf 'R4_1=%s\\n' "$(get_acl_source_rule4 1)"
printf 'R4_2=%s\\n' "$(get_acl_source_rule4 2)"
"""
            res = run_sh_script(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("IDX=1 2\n", res.stdout)
            self.assertIn("R4_1=-m mac --mac-source aa:bb:cc:dd:ee:10\n", res.stdout)
            self.assertIn("R4_2=-m mac --mac-source aa:bb:cc:dd:ee:55\n", res.stdout)
            self.assertFalse((tmpdir / "dbus.log").exists(), "Read-only query must never write or remove dbus keys")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_legacy_and_overlapping_cidr_order_and_dns_hijack_parity(self):
        dbus_data = {
            # Rule 1: explicit ip_mac direct
            "ss_acl_match_1": "ip_mac",
            "ss_acl_ip_1": "192.168.50.10",
            "ss_acl_mac_1": "aa:bb:cc:dd:ee:01",
            "ss_acl_mode_1": "0",
            "ss_acl_port_1": "all",
            # Rule 2: overlapping CIDR proxy (ip mode)
            "ss_acl_match_2": "ip",
            "ss_acl_ip_2": "192.168.50.0/24",
            "ss_acl_mac_2": "",
            "ss_acl_mode_2": "2",
            "ss_acl_port_2": "80,443",
            # Rule 3: legacy rule without ss_acl_match_3
            "ss_acl_ip_3": "192.168.50.88",
            "ss_acl_mac_3": "aa:bb:cc:dd:ee:88",
            "ss_acl_mode_3": "2",
            "ss_acl_port_3": "80,443",
        }
        harness, tmpdir = build_common_harness(dbus_data)
        try:
            script = harness + """
lan_access_control
dns_hijack_control 4 1
dns_hijack_control 6 1
"""
            res = run_sh_script(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            ipt = (tmpdir / "iptables.log").read_text(encoding="utf-8")
            dns4_lines = [l for l in ipt.splitlines() if "-A SHADOWSOCKS_DNS_0" in l]
            self.assertGreaterEqual(len(dns4_lines), 3)
            self.assertIn("-s 192.168.50.10 -m mac --mac-source aa:bb:cc:dd:ee:01 -p udp -j RETURN", dns4_lines[0])
            self.assertIn("-s 192.168.50.0/24 -p udp -j DNAT", dns4_lines[1])
            self.assertIn("-m mac --mac-source aa:bb:cc:dd:ee:88 -p udp -j DNAT", dns4_lines[2])

            ip6t = (tmpdir / "ip6tables.log").read_text(encoding="utf-8")
            dns6_lines = [l for l in ip6t.splitlines() if "-A SHADOWSOCKS6_DNS_0" in l]
            # Only Rule 3 (legacy MAC) should appear in IPv6 DNS hijack; ip_mac and ip must be skipped
            self.assertFalse(any("ee:01" in l for l in dns6_lines))
            self.assertTrue(any("ee:88" in l for l in dns6_lines))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_frontend_partial_reload_and_validation_and_hints(self):
        asp = ASP_PATH.read_text(encoding="utf-8")
        menu_js = MENU_JS_PATH.read_text(encoding="utf-8")
        self.assertIn("/^ss_acl_(name|mode|port|udp|quic|ip|mac|match)_\\d+$/", asp)
        self.assertIn('var params = ["ip", "mac", "name", "port", "mode", "udp", "quic", "match"];', asp)
        self.assertIn("function validate_acl_row_source(", asp)
        self.assertIn("itemNum == 159", menu_js)

        if shutil.which("node"):
            # Execute the real frontend JS validation and partial-reload routing functions in Node.js
            fn_validate_start = asp.index("function is_valid_acl_mac_str(")
            fn_validate_end = asp.index("function addTr()")
            validate_js = asp[fn_validate_start:fn_validate_end]

            js_test = f"""
var $ = {{ trim: function(s) {{ return String(s || "").trim(); }} }};
{validate_js}
function assert(cond, msg) {{ if (!cond) {{ console.error("FAIL:", msg); process.exit(1); }} }}
assert(validate_acl_row_source("mac", "", "AA:BB:CC:DD:EE:01", "r1").ok === true, "mac empty ip ok");
assert(validate_acl_row_source("mac", "", "", "r2").ok === false, "mac missing mac rejected");
assert(validate_acl_row_source("ip", "192.168.50.0/24", "", "r3").ok === true, "ip cidr ok");
var ipCleared = validate_acl_row_source("ip", "192.168.50.10", "aa:bb:cc:dd:ee:01", "r3b");
assert(ipCleared.ok === true && ipCleared.mac === "", "ip mode must clear stale mac");
assert(validate_acl_row_source("ip_mac", "192.168.50.10", "aa:bb:cc:dd:ee:01", "r4").ok === true, "ip_mac ok");
assert(validate_acl_row_source("ip_mac", "192.168.50.0/24", "aa:bb:cc:dd:ee:01", "r5").ok === false, "ip_mac cidr rejected");
assert(validate_acl_row_source("ip_mac", "192.168.50.10", "", "r6").ok === false, "ip_mac missing mac rejected");
assert(validate_acl_row_source("bogus", "192.168.50.10", "aa:bb:cc:dd:ee:01", "r7").ok === false, "bogus rejected");
assert(validate_acl_row_source("", "192.168.50.10", "", "r8").ok === true, "legacy ok");

// Verify match-only change matches aclRowRegex for reload_iptables_only
var aclRowRegex = /^ss_acl_(name|mode|port|udp|quic|ip|mac|match)_\\d+$/;
assert(aclRowRegex.test("ss_acl_match_1") === true, "ss_acl_match_1 triggers iptables partial reload");
console.log("JS_OK");
"""
            res = subprocess.run(["node", "-e", js_test], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("JS_OK", res.stdout)

    def test_premerge_review_regressions(self):
        # 1) Malformed MAC in explicit mac mode must NOT be silently overwritten by ARP
        # 2) Invalid ACL rule must emit skip warning during lan_access_control
        # 3) apply_quic_block must preserve per-rule ACL_SPEC_DESC (not subshell-stale)
        dbus_data = {
            "ss_acl_match_1": "mac",
            "ss_acl_ip_1": "192.168.50.30",
            "ss_acl_mac_1": "zz:bb:cc:dd:ee:01",
            "ss_acl_mode_1": "2",
            "ss_acl_port_1": "80,443",
            "ss_acl_match_2": "mac",
            "ss_acl_ip_2": "",
            "ss_acl_mac_2": "AA:BB:CC:DD:EE:02",
            "ss_acl_mode_2": "2",
            "ss_acl_port_2": "all",
            "ss_acl_match_3": "ip",
            "ss_acl_ip_3": "192.168.50.33",
            "ss_acl_mac_3": "",
            "ss_acl_mode_3": "2",
            "ss_acl_port_3": "80,443",
        }
        arp_map = {"192.168.50.30": "11:22:33:44:55:66"}
        harness, tmpdir = build_common_harness(dbus_data, arp_map=arp_map)
        try:
            script = harness + """
lan_access_control
apply_quic_block
"""
            res = run_sh_script(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse((tmpdir / "arp.log").exists(), "malformed MAC must not trigger ARP backfill")
            db_log = (tmpdir / "dbus.log").read_text(encoding="utf-8") if (tmpdir / "dbus.log").exists() else ""
            self.assertNotIn("SET ss_acl_mac_1", db_log)
            echo_out = (tmpdir / "echo.log").read_text(encoding="utf-8")
            self.assertIn("跳过无效ACL规则 #1", echo_out)
            self.assertIn("UDP 443过滤规则：【MAC:aa:bb:cc:dd:ee:02】", echo_out)
            self.assertIn("UDP 443过滤规则：【192.168.50.33】", echo_out)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

        asp = ASP_PATH.read_text(encoding="utf-8")
        self.assertIn("var aclClearRegex = /^ss_acl_(?:ip|mac|match|name)_(\\d+)$/;", asp)
        self.assertIn("无效的匹配方式", asp)


if __name__ == "__main__":
    unittest.main()

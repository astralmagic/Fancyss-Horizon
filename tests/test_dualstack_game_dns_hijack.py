#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SSCONFIG = ROOT / "fancyss/ss/ssconfig.sh"


def extract_shell_fn(rel_path: str, *names: str) -> str:
    lines = (ROOT / rel_path).read_text(encoding="utf-8").splitlines(keepends=True)
    out = []
    for name in names:
        start_idx = None
        pat = re.compile(rf"^{re.escape(name)}\s*\(\)\s*\{{")
        for idx, ln in enumerate(lines):
            if pat.match(ln):
                start_idx = idx
                break
        if start_idx is None:
            raise AssertionError(f"Function {name} not found in {rel_path}")
        end_idx = None
        for idx in range(start_idx + 1, len(lines)):
            if lines[idx].rstrip("\r\n") == "}":
                end_idx = idx
                break
        if end_idx is None:
            raise AssertionError(f"Closing brace for {name} not found in {rel_path}")
        out.append("".join(lines[start_idx : end_idx + 1]))
    return "\n\n".join(out) + "\n"


IPTABLES_SHIM = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

family = os.path.basename(sys.argv[0])
state_path = Path(os.environ["MOCK_IPTABLES_STATE"])
fail_match = os.environ.get("MOCK_IPTABLES_FAIL_MATCH", "")

state = json.loads(state_path.read_text(encoding="utf-8"))
fam = state.setdefault(family, {})

args = sys.argv[1:]
full_cmd = family + " " + " ".join(args)
if fail_match and fail_match in full_cmd:
    sys.exit(1)

table = "filter"
if len(args) >= 2 and args[0] == "-t":
    table = args[1]
    args = args[2:]

tbl = fam.setdefault(table, {"PREROUTING": [], "FORWARD": [], "OUTPUT": []})
if not args:
    sys.exit(1)

op = args[0]
if op == "-N":
    chain = args[1]
    if chain in tbl:
        sys.exit(1)
    tbl[chain] = []
elif op == "-L":
    chain = args[1] if len(args) > 1 else ""
    if chain and chain not in tbl:
        sys.exit(1)
elif op == "-F":
    chain = args[1]
    if chain not in tbl:
        sys.exit(1)
    tbl[chain] = []
elif op == "-X":
    chain = args[1]
    if chain not in tbl:
        sys.exit(1)
    del tbl[chain]
elif op == "-C":
    chain = args[1]
    rule = " ".join(args[2:])
    if chain not in tbl or rule not in tbl[chain]:
        sys.exit(1)
elif op == "-A":
    chain = args[1]
    rule = " ".join(args[2:])
    if chain not in tbl:
        sys.exit(1)
    tbl[chain].append(rule)
elif op == "-I":
    chain = args[1]
    if chain not in tbl:
        sys.exit(1)
    if len(args) > 2 and args[2].isdigit():
        pos = max(0, int(args[2]) - 1)
        rule = " ".join(args[3:])
    else:
        pos = 0
        rule = " ".join(args[2:])
    tbl[chain].insert(pos, rule)
elif op == "-D":
    chain = args[1]
    rule = " ".join(args[2:])
    if chain not in tbl or rule not in tbl[chain]:
        sys.exit(1)
    tbl[chain].remove(rule)
elif op == "-S":
    for ch, rules in tbl.items():
        print(f"-N {ch}")
        for r in rules:
            print(f"-A {ch} {r}")
else:
    sys.exit(0)

state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
sys.exit(0)
"""


class DualStackGameAndDnsHijackTests(unittest.TestCase):
    def _make_mock_env(self, tmp: str, initial_state: dict | None = None):
        tmp_p = Path(tmp)
        bin_dir = tmp_p / "bin"
        bin_dir.mkdir(exist_ok=True)
        state_path = tmp_p / "ipt_state.json"
        state_path.write_text(json.dumps(initial_state or {}), encoding="utf-8")

        for name in ("iptables", "ip6tables"):
            p = bin_dir / name
            p.write_text(IPTABLES_SHIM, encoding="utf-8")
            p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        # Mock ifconfig for br0 (main) and br1 (guest)
        (bin_dir / "ifconfig").write_text(
            """#!/bin/sh
if [ "$1" = "br0" ]; then
    echo "br0       Link encap:Ethernet"
    echo "          inet addr:192.168.50.1  Bcast:192.168.50.255  Mask:255.255.255.0"
elif [ "$1" = "br1" ]; then
    echo "br1       Link encap:Ethernet"
    echo "          inet addr:192.168.101.1  Bcast:192.168.101.255  Mask:255.255.255.0"
else
    echo "br0       Link encap:Ethernet"
    echo "br1       Link encap:Ethernet"
fi
""",
            encoding="utf-8",
        )
        (bin_dir / "ifconfig").chmod(0o755)

        # Mock ip -6: br0 has global IPv6, br1 has no global IPv6 unless MOCK_BR1_V6 is set
        (bin_dir / "ip").write_text(
            """#!/bin/sh
if [ "$1" = "-6" ] && [ "$2" = "addr" ]; then
    case "$*" in
        *"dev br0"*)
            echo "    inet6 2001:db8:50::1/64 scope global dynamic"
            ;;
        *"dev br1"*)
            if [ -n "${MOCK_BR1_V6:-}" ]; then
                echo "    inet6 ${MOCK_BR1_V6}/64 scope global dynamic"
            fi
            ;;
    esac
fi
exit 0
""",
            encoding="utf-8",
        )
        (bin_dir / "ip").chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["MOCK_IPTABLES_STATE"] = str(state_path)
        return state_path, env

    def test_game_mode_filter_chains_v4_and_v6_reject_overseas_and_preserve_direct_sets(self):
        text = SSCONFIG.read_text(encoding="utf-8")
        # Extract IPv4 filter SHADOWSOCKS_GAM block
        m4 = re.search(r"ensure_chain filter SHADOWSOCKS_GAM \|\| return 1(.*?)ensure_chain filter SHADOWSOCKS_GLO", text, re.S)
        self.assertIsNotNone(m4)
        blk4 = m4.group(1)
        expected_v4 = [
            "black_static dst -j REJECT --reject-with icmp-port-unreachable",
            "black_list dst -j REJECT --reject-with icmp-port-unreachable",
            "chnlist dst -j RETURN",
            "chnroute dst -j RETURN",
            "white_static dst -j RETURN",
            "white_list dst -j RETURN",
            "-A SHADOWSOCKS_GAM -p udp -j REJECT --reject-with icmp-port-unreachable",
        ]
        positions = [blk4.find(item) for item in expected_v4]
        self.assertTrue(all(p >= 0 for p in positions), f"Missing v4 GAM rules: {expected_v4}\n{blk4}")
        self.assertEqual(positions, sorted(positions), "v4 GAM filter rule ordering wrong")

        # Extract IPv6 filter SHADOWSOCKS6_GAM block
        m6 = re.search(r"ensure_chain6 filter SHADOWSOCKS6_GAM \|\| return 1(.*?)ensure_chain6 filter SHADOWSOCKS6_GLO", text, re.S)
        self.assertIsNotNone(m6)
        blk6 = m6.group(1)
        expected_v6 = [
            "black_static6 dst -j REJECT --reject-with icmp6-port-unreachable",
            "black_list6 dst -j REJECT --reject-with icmp6-port-unreachable",
            "chnlist6 dst -j RETURN",
            "chnroute6 dst -j RETURN",
            "white_static6 dst -j RETURN",
            "white_list6 dst -j RETURN",
            "-A SHADOWSOCKS6_GAM -p udp -j REJECT --reject-with icmp6-port-unreachable",
        ]
        pos6 = [blk6.find(item) for item in expected_v6]
        self.assertTrue(all(p >= 0 for p in pos6), f"Missing v6 GAM rules: {expected_v6}\n{blk6}")
        self.assertEqual(pos6, sorted(pos6), "v6 GAM filter rule ordering wrong")

    def test_game_mode_quic_block_vs_udp_proxy_allow(self):
        fns = extract_shell_fn(
            "fancyss/ss/ssconfig.sh",
            "get_jump_mode",
            "get_action_chain",
            "get_mode_name",
            "factor",
            "append_if_not_exists_with_cmd",
            "append_if_not_exists",
            "apply_acl_udp_rule",
            "apply_acl_quic_filter_rule",
        )
        with tempfile.TemporaryDirectory() as tmp:
            state_path, env = self._make_mock_env(
                tmp,
                initial_state={
                    "iptables": {
                        "mangle": {"SHADOWSOCKS": []},
                        "filter": {"SHADOWSOCKS": []},
                    }
                },
            )
            # Case 1: QUIC block ON (quic_flag=1) + UDP supported -> mangle returns 443, filter jumps to SHADOWSOCKS_GAM
            script = (
                """
echo_date() { :; }
acl_proxy_supports_udp() { return 0; }
"""
                + fns
                + """
apply_acl_udp_rule "host1" "-s 192.168.50.10" "" "3" "1" "1"
apply_acl_quic_filter_rule "host1" "-s 192.168.50.10" "3" "1"
apply_acl_udp_rule "host2" "-s 192.168.50.20" "" "3" "1" "0"
apply_acl_quic_filter_rule "host2" "-s 192.168.50.20" "3" "0"
"""
            )
            res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            st = json.loads(state_path.read_text(encoding="utf-8"))
            mangle_rules = st["iptables"]["mangle"]["SHADOWSOCKS"]
            filter_rules = st["iptables"]["filter"]["SHADOWSOCKS"]
            # host1: returns 443 from mangle and filters via SHADOWSOCKS_GAM
            self.assertIn("-s 192.168.50.10 -p udp --dport 443 -j RETURN", mangle_rules)
            self.assertIn("-s 192.168.50.10 -p udp --dport 443 -g SHADOWSOCKS_GAM", filter_rules)
            # host2: does NOT return 443 in mangle (goes to SHADOWSOCKS_GAM TPROXY) and filter returns 443
            self.assertNotIn("-s 192.168.50.20 -p udp --dport 443 -j RETURN", mangle_rules)
            self.assertIn("-s 192.168.50.20 -p udp -g SHADOWSOCKS_GAM", mangle_rules)
            self.assertIn("-s 192.168.50.20 -p udp --dport 443 -j RETURN", filter_rules)

    def test_dns_hijack_v4_and_v6_bypass_tproxy_only_when_dnat_active_and_preserve_acl_exemptions(self):
        fns = extract_shell_fn(
            "fancyss/ss/ssconfig.sh",
            "ensure_chain_with_cmd",
            "ensure_chain",
            "ensure_chain6",
            "cleanup_dns_hijack_bridge",
            "dns_hijack_control",
        )
        with tempfile.TemporaryDirectory() as tmp:
            state_path, env = self._make_mock_env(
                tmp,
                initial_state={
                    "iptables": {
                        "nat": {"PREROUTING": ["-p tcp -j SHADOWSOCKS"]},
                        "mangle": {
                            "SHADOWSOCKS": [
                                "-p udp -m set --match-set ignlist dst -j RETURN",
                                "-p udp -j SHADOWSOCKS_CHN",
                            ],
                            "OUTPUT": ["-p udp -m set --match-set router dst --dport 53 -j MARK --set-mark 0x7"],
                        },
                    },
                    "ip6tables": {
                        "nat": {"PREROUTING": ["-p tcp -j SHADOWSOCKS6"]},
                        "mangle": {
                            "SHADOWSOCKS6": [
                                "-p udp -m set --match-set ignlist6 dst -j RETURN",
                                "-p udp -j SHADOWSOCKS6_CHN",
                            ],
                        },
                    },
                },
            )
            script = (
                """
echo_date() { :; }
get_acl_rule_indexes() { echo "1 2"; }
acl_is_cidr_rule() { return 1; }
get_acl_source_rule4() { eval "echo -s \\$ss_acl_ip_$1"; }
get_acl_source_rule6() { [ "$1" = "1" ] && echo "-m mac --mac-source AA:BB:CC:DD:EE:01"; }
ss_acl_ip_1="192.168.50.99"
ss_acl_mode_1="0"
ss_acl_ip_2="192.168.50.88"
ss_acl_mode_2="2"
ss_basic_dns_hijack="1"
mangle="1"
VLAN_INDEXS="0 1"
dns_hijack_control 4 2 || exit 10
dns_hijack_control 6 1 || exit 20
"""
            )
            res = subprocess.run(["bash", "-c", fns + script], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            st = json.loads(state_path.read_text(encoding="utf-8"))

            # IPv4: both br0 (main) and br1 (guest) get DNAT, ACL exemption before DNAT, and mangle RETURN before TPROXY
            v4_nat = st["iptables"]["nat"]
            self.assertEqual(
                v4_nat["SHADOWSOCKS_DNS_0"],
                ["-s 192.168.50.99 -p udp -j RETURN", "-s 192.168.50.88 -p udp -j DNAT --to 192.168.50.1:53",
                 "-p udp -j DNAT --to 192.168.50.1:53"],
            )
            self.assertEqual(
                v4_nat["SHADOWSOCKS_DNS_1"],
                ["-s 192.168.50.99 -p udp -j RETURN", "-s 192.168.50.88 -p udp -j DNAT --to 192.168.101.1:53",
                 "-p udp -j DNAT --to 192.168.101.1:53"],
            )
            v4_mangle = st["iptables"]["mangle"]["SHADOWSOCKS"]
            idx_tproxy = v4_mangle.index("-p udp -j SHADOWSOCKS_CHN")
            idx_br0 = v4_mangle.index("-i br0 -p udp -m udp --dport 53 -j RETURN")
            idx_br1 = v4_mangle.index("-i br1 -p udp -m udp --dport 53 -j RETURN")
            self.assertLess(idx_br0, idx_tproxy)
            self.assertLess(idx_br1, idx_tproxy)
            # Router OUTPUT rule preserved untouched
            self.assertEqual(
                st["iptables"]["mangle"]["OUTPUT"],
                ["-p udp -m set --match-set router dst --dport 53 -j MARK --set-mark 0x7"],
            )

            # IPv6: br0 has global IPv6 -> full hijack + mangle bypass; br1 has NO global IPv6 -> skipped completely!
            v6_nat = st["ip6tables"]["nat"]
            self.assertEqual(
                v6_nat["SHADOWSOCKS6_DNS_0"],
                ["-m mac --mac-source AA:BB:CC:DD:EE:01 -p udp -j RETURN", "-p udp -j DNAT --to-destination [2001:db8:50::1]:53"],
            )
            self.assertNotIn("SHADOWSOCKS6_DNS_1", v6_nat)
            v6_mangle = st["ip6tables"]["mangle"]["SHADOWSOCKS6"]
            self.assertIn("-i br0 -p udp -m udp --dport 53 -j RETURN", v6_mangle)
            self.assertNotIn("-i br1 -p udp -m udp --dport 53 -j RETURN", v6_mangle)
            self.assertLess(
                v6_mangle.index("-i br0 -p udp -m udp --dport 53 -j RETURN"),
                v6_mangle.index("-p udp -j SHADOWSOCKS6_CHN"),
            )

    def test_overlapping_acl_first_match_survives_reload_and_failed_rebuild(self):
        fns = extract_shell_fn(
            "fancyss/ss/ssconfig.sh", "ensure_chain_with_cmd", "ensure_chain", "ensure_chain6",
            "cleanup_dns_hijack_bridge", "dns_hijack_control", "get_acl_source_rule4",
            "get_acl_source_rule6", "factor",
        ) + extract_shell_fn("fancyss/scripts/ss_base.sh", "acl_is_cidr_rule")
        fixture = """
echo_date() { :; }
get_acl_rule_indexes() { echo "$ORDER"; }
resolve_acl_mac() { echo "aa:bb:cc:dd:ee:01"; }
ss_acl_ip_1=192.168.50.10
ss_acl_mode_1=3
ss_acl_ip_2=192.168.50.0/24
ss_acl_mode_2=0
ss_basic_dns_hijack=1
mangle=1
VLAN_INDEXS=0
dns_hijack_control 4 1 || exit 1
dns_hijack_control 6 1
"""
        with tempfile.TemporaryDirectory() as tmp:
            state, env = self._make_mock_env(tmp, initial_state={
                "iptables": {"mangle": {"SHADOWSOCKS": []}},
                "ip6tables": {"mangle": {"SHADOWSOCKS6": []}},
            })
            proxy = "-m mac --mac-source aa:bb:cc:dd:ee:01 -p udp -j DNAT --to 192.168.50.1:53"
            direct = "-s 192.168.50.0/24 -p udp -j RETURN"
            for order, expected in (("1 2", [proxy, direct]), ("2 1", [direct, proxy])):
                env["ORDER"] = order
                subprocess.run(["bash", "-c", fns + fixture], env=env, check=True)
                tables = json.loads(state.read_text())
                self.assertEqual(tables["iptables"]["nat"]["SHADOWSOCKS_DNS_0"],
                                 expected + ["-p udp -j DNAT --to 192.168.50.1:53"])
                self.assertEqual(len(tables["iptables"]["nat"]["PREROUTING"]), 1)
                self.assertEqual(len(tables["iptables"]["mangle"]["SHADOWSOCKS"]), 1)
                v6 = tables["ip6tables"]["nat"]["SHADOWSOCKS6_DNS_0"]
                self.assertEqual(len(v6), 2)
                self.assertIn("--mac-source aa:bb:cc:dd:ee:01 -p udp -j DNAT", v6[0])
            env["MOCK_IPTABLES_FAIL_MATCH"] = "-A SHADOWSOCKS_DNS_0 " + proxy
            result = subprocess.run(["bash", "-c", fns + fixture], env=env)
            self.assertNotEqual(result.returncode, 0)
            v4 = json.loads(state.read_text())["iptables"]
            self.assertEqual(v4["mangle"]["SHADOWSOCKS"], [])
            self.assertEqual(v4["nat"]["PREROUTING"], [])
            self.assertNotIn("SHADOWSOCKS_DNS_0", v4["nat"])

    def test_dns_hijack_failure_cleans_partial_rules_and_leaves_no_orphan_mangle_bypass(self):
        fns = extract_shell_fn(
            "fancyss/ss/ssconfig.sh",
            "ensure_chain_with_cmd",
            "ensure_chain",
            "ensure_chain6",
            "cleanup_dns_hijack_bridge",
            "dns_hijack_control",
        )
        for fail_step in ("-j DNAT --to 192.168.101.1:53", "-I PREROUTING 3 -i br1", "-I SHADOWSOCKS 1 -i br1"):
            with self.subTest(fail_step=fail_step):
                with tempfile.TemporaryDirectory() as tmp:
                    state_path, env = self._make_mock_env(
                        tmp,
                        initial_state={
                            "iptables": {
                                "nat": {"PREROUTING": ["-p tcp -j SHADOWSOCKS"]},
                                "mangle": {"SHADOWSOCKS": ["-p udp -j SHADOWSOCKS_CHN"]},
                            }
                        },
                    )
                    env["MOCK_IPTABLES_FAIL_MATCH"] = fail_step
                    script = (
                        """
echo_date() { :; }
get_acl_rule_indexes() { echo ""; }
ss_basic_dns_hijack="1"
mangle="1"
VLAN_INDEXS="0 1"
dns_hijack_control 4 2
"""
                    )
                    res = subprocess.run(["bash", "-c", fns + script], env=env, capture_output=True, text=True)
                    self.assertNotEqual(res.returncode, 0)
                    st = json.loads(state_path.read_text(encoding="utf-8"))
                    # br1 must NOT leave chain, PREROUTING hook, or orphan mangle bypass!
                    self.assertNotIn("SHADOWSOCKS_DNS_1", st["iptables"]["nat"])
                    self.assertFalse(
                        any("br1" in r for r in st["iptables"]["nat"]["PREROUTING"]),
                        f"Orphan br1 PREROUTING rule left: {st['iptables']['nat']['PREROUTING']}",
                    )
                    self.assertFalse(
                        any("br1" in r for r in st["iptables"]["mangle"]["SHADOWSOCKS"]),
                        f"Orphan br1 mangle bypass left: {st['iptables']['mangle']['SHADOWSOCKS']}",
                    )

    def test_dns_hijack_disabled_adds_no_dns_or_mangle_rules(self):
        fns = extract_shell_fn(
            "fancyss/ss/ssconfig.sh",
            "ensure_chain_with_cmd",
            "ensure_chain",
            "ensure_chain6",
            "cleanup_dns_hijack_bridge",
            "dns_hijack_control",
        )
        with tempfile.TemporaryDirectory() as tmp:
            state_path, env = self._make_mock_env(
                tmp,
                initial_state={
                    "iptables": {
                        "nat": {"PREROUTING": ["-p tcp -j SHADOWSOCKS"]},
                        "mangle": {"SHADOWSOCKS": ["-p udp -j SHADOWSOCKS_CHN"]},
                    }
                },
            )
            script = """
echo_date() { :; }
ss_basic_dns_hijack="0"
mangle="1"
VLAN_INDEXS="0 1"
dns_hijack_control 4 2
"""
            res = subprocess.run(["bash", "-c", fns + script], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            st = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(st["iptables"]["mangle"]["SHADOWSOCKS"], ["-p udp -j SHADOWSOCKS_CHN"])
            self.assertNotIn("SHADOWSOCKS_DNS_0", st["iptables"]["nat"])


if __name__ == "__main__":
    unittest.main()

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
apply_ss() {{ echo "FULL_APPLY_CALLED"; return 0; }}
ss_basic_mode=2; ss_basic_type=4; ss_basic_ss_obfs=0
FSS_LAST_WAN_IP_FILE="{wan_file}"
{fn}
"""
            # Same WAN IP -> fast NAT path (no full restart)
            r_same = run_sh_file(base + 'refresh_runtime_context() { WAN_IPADDR="198.51.100.10"; }\napply_ss_by_nat\n', root)
            self.assertEqual(r_same.returncode, 0, r_same.stdout + r_same.stderr)
            self.assertIn("FAST_LOAD", r_same.stdout)
            self.assertNotIn("FULL_APPLY_CALLED", r_same.stdout)

            # Changed WAN IP (PPPoE redial) -> triggers Fail-Closed apply_ss rebuild
            r_chg = run_sh_file(base + 'refresh_runtime_context() { WAN_IPADDR="203.0.113.25"; }\napply_ss_by_nat\n', root)
            self.assertEqual(r_chg.returncode, 0, r_chg.stdout + r_chg.stderr)
            self.assertIn("FULL_APPLY_CALLED", r_chg.stdout)
            self.assertNotIn("FAST_LOAD", r_chg.stdout)


if __name__ == "__main__":
    unittest.main()

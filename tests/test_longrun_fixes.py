#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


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


class LongRunPhaseATests(unittest.TestCase):
    def test_creat_xray_ss_json_nests_sockopt_inside_stream_settings(self):
        fns = extract_shell_fn(
            "fancyss/ss/ssconfig.sh",
            "json_escape_str",
            "get_xray_ss_http_obfs_tcp_settings",
            "creat_xray_ss_json",
        )
        for obfs_val in ("", "http"):
            with self.subTest(ss_obfs=obfs_val):
                with tempfile.TemporaryDirectory() as tmp:
                    out_json = Path(tmp) / "xray.json"
                    script = (
                        """
echo_date() { :; }
run() { "$@"; }
close_in_five() { exit 99; }
can_reuse_wan_xray_config() { return 1; }
gen_xray_dns_inbound() { :; }
get_function_switch() { [ "$1" = "1" ] && echo true || echo false; }
apply_xray_chain_proxy_to_config() { return 0; }
append_xray_ipv6_tproxy_inbound() { return 0; }
"""
                        + fns
                        + f"""
WEB_ACTION=1
SS_CONFIG_TEMP="{tmp}/xray_tmp.json"
SS_CONFIG_FILE="{out_json}"
ssconf_basic_node="1"
ss_basic_server="ss.example.com"
ss_basic_port="8388"
ss_basic_password="secret"
ss_basic_method="aes-256-gcm"
ss_basic_tfo="1"
ss_basic_ss_obfs="{obfs_val}"
ss_basic_ss_obfs_host="cdn.example.com"
ss_basic_ss_uot="0"
LINUX_VER="41"
creat_xray_ss_json
"""
                    )
                    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    cfg = json.loads(out_json.read_text(encoding="utf-8"))
                    ob = cfg["outbounds"][0]
                    self.assertNotIn("sockopt", ob)
                    sockopt = ob["streamSettings"]["sockopt"]
                    self.assertTrue(sockopt["tcpFastOpen"])
                    self.assertFalse(sockopt["tcpMptcp"])
                    self.assertEqual(sockopt["tcpcongestion"], "bbr")

    def test_dns_reload_paths_set_ulimit(self):
        for fn_name in ("refresh_node_direct_dns", "reload_dns_only", "reload_dns_process"):
            body = extract_shell_fn("fancyss/ss/ssconfig.sh", fn_name)
            self.assertIn("ulimit -n 16384", body, f"{fn_name} missing ulimit -n 16384")

    def test_chinadns_ng_2026_12_18_checksums_and_synced_bins(self):
        chng_dir = ROOT / "binaries/chinadns-ng"
        if not (chng_dir / "SHA256SUMS").exists():
            self.skipTest("binaries/chinadns-ng not present in sparse checkout")
        self.assertEqual((chng_dir / "latest.txt").read_text(encoding="utf-8").strip(), "2026.12.18")
        for line in (chng_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            expected, rel = line.split()
            name = rel.split("/")[-1]
            p = chng_dir / name
            self.assertTrue(p.exists(), f"Missing {p}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"SHA256 mismatch for {name}")
        for src_name, arch in (
            ("chinadns-ng+wolfssl@aarch64-linux-musl@generic+v8a@fast+lto.upx", "hnd_v8"),
            ("chinadns-ng+wolfssl@arm-linux-musleabi@generic+v7a@fast+lto.upx", "hnd"),
        ):
            dst = ROOT / f"fancyss/bin-{arch}/chinadns-ng"
            if dst.exists():
                self.assertEqual(dst.read_bytes(), (chng_dir / src_name).read_bytes(), f"Stale {dst}")


if __name__ == "__main__":
    unittest.main()

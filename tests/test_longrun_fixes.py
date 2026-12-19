#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import re
import shutil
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
        verify = "set -euo pipefail\nCURR_PATH=$PWD\n" + extract_shell_fn(
            "build.sh", "verify_chinadns_ng_binaries"
        ) + "\nverify_chinadns_ng_binaries || exit 1\n"
        subprocess.run(["bash", "-c", verify], cwd=ROOT, check=True)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            assets = root / "binaries/chinadns-ng"
            shutil.copytree(chng_dir, assets)
            (root / "fancyss").symlink_to(ROOT / "fancyss", target_is_directory=True)
            manifest = assets / "SHA256SUMS"
            lines = manifest.read_text().splitlines()
            self.assertEqual(len(lines), 7)
            for bad in ([], lines[1:], lines[:-1] + [lines[0]], ["invalid"] + lines[1:],
                        ["0" * 64 + line[64:] for line in lines]):
                manifest.write_text("\n".join(bad) + "\n")
                self.assertNotEqual(subprocess.run(["bash", "-c", verify], cwd=root,
                                    capture_output=True).returncode, 0)
            manifest.write_text("\n".join(lines))  # No final LF.
            subprocess.run(["bash", "-c", verify], cwd=root, check=True)
            (assets / lines[0].split()[-1].split("/")[-1]).write_bytes(b"bad")
            self.assertNotEqual(subprocess.run(["bash", "-c", verify], cwd=root,
                                capture_output=True).returncode, 0)

    def test_chinadns_generated_upstreams_and_groups_agree(self):
        src = "fancyss/ss/ssconfig.sh"
        functions = extract_shell_fn(src, "get_dns_selected_net", "get_dns_effective_net",
                                     "get_dns", "parse_dns_addr_port", "format_dns_endpoint",
                                     "get_proxy_type", "proxy_core_supports_udp", "chng_upstream")
        generate = extract_shell_fn(src, "start_chinadns_ng").split("prepare_chng_hosts /tmp/etc")[0]
        with tempfile.TemporaryDirectory() as tmp:
            script = functions + generate.replace("/tmp/", tmp + "/") + """
}
set_default(){ if [ -z "${!1}" ]; then printf -v "$1" '%s' "$2"; fi; }
echo_date(){ :; }
nvram(){ :; }
ipset(){ :; }
dbus(){ :; }
__valid_ip46(){ return 0; }
ss_basic_type=5
INTERNET6=0
ss_basic_chng_trust_dns_2_chk=0
ss_basic_chng_trust_dns_3_chk=0
ss_basic_chng_china_dns_2_chk=0
ss_basic_chng_china_dns_3_chk=0
ss_basic_chng_china_net_1_typ=tcp
ss_basic_chng_china_tcp_1_opt=99
ss_basic_chng_china_tcp_1_usr="$1"
start_chinadns_ng
"""
            subprocess.run(["bash", "-c", script, "_", "223.5.5.5:5353"], check=True)
            lines = [line.strip() for line in (Path(tmp) / "chinadns_ng.conf").read_text().splitlines()]
            for key, upstream in (("trust-dns", "udp://127.0.0.1#1055?count=0?life=0"),
                                  ("china-dns", "tcp://223.5.5.5#5353")):
                self.assertIn(f"{key} {upstream}", lines)
                self.assertIn(f"group-upstream {upstream}", lines)
            check = functions + '\nget_dns(){ printf "%s" "$VALUE"; }\nVALUE=$1\nchng_upstream china 1'
            for value in ("tls://dns.alidns.com@223.5.5.5", "tcp://[2001:db8::1]#5353"):
                self.assertEqual(subprocess.check_output(["sh", "-c", check, "_", value], text=True), value)
            for value in ("tcp://1.1.1.1#65536", "tcp://1.1.1.1#0", "tcp://1.1.1.1#53#54",
                          "tcp://1.1.1.1#53\nextra", "tls://bad value", "tcp://1.1.1.1,other"):
                self.assertNotEqual(subprocess.run(["sh", "-c", check, "_", value]).returncode, 0)


if __name__ == "__main__":
    unittest.main()

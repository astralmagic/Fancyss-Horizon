from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SSCONFIG_PATH = ROOT / "fancyss/ss/ssconfig.sh"
HOT_RELOAD_PATH = ROOT / "fancyss/scripts/ss_shunt_hot_reload.sh"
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


class NodeIpv4OnlyTests(unittest.TestCase):
    def test_shell_syntax_valid(self):
        for rel in ("fancyss/ss/ssconfig.sh", "fancyss/scripts/ss_shunt_hot_reload.sh"):
            res = subprocess.run(["sh", "-n", str(ROOT / rel)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{rel}: {res.stderr}")

    def test_smartdns_ipv6_policy_suppresses_only_node_domains_and_airport_nodes(self):
        fns = extract_shell_functions(SSCONFIG_PATH, ["node_domain_ipv4_only_enabled", "smartdns_append_ipv6_policy"])
        with tempfile.TemporaryDirectory(prefix="fss_node4_") as td:
            tmp = Path(td)
            node_file = tmp / "ss_node_domains.txt"
            node_file.write_text("node1.example.com\n", encoding="utf-8")
            ap_node_file = tmp / "ap_node.txt"
            ap_node_file.write_text("ap-node.example.com\n", encoding="utf-8")
            ap_dns_file = tmp / "ap_dns.txt"
            ap_dns_file.write_text("doh.airport.example\n", encoding="utf-8")

            # Patch /tmp/ss_node_domains.txt reference in extracted fn to our temp path
            fns_patched = fns.replace("/tmp/ss_node_domains.txt", str(node_file))

            for ipv6_proxy in ("0", "1"):
                for mode in ("1", "2", "5"):
                    for flag in ("0", "1"):
                        out_conf = tmp / f"sd_{ipv6_proxy}_{mode}_{flag}.conf"
                        out_conf.write_text("domain-set -name shunt_proxy -file /tmp/s\ndomain-set -name chnlist_noipset -file /tmp/c\n", encoding="utf-8")
                        script = f"""#!/bin/sh
ss_basic_node_ipv4_only="{flag}"
ipv6_proxy_allows_proxy_aaaa() {{ [ "{ipv6_proxy}" = "1" ]; }}
smartdns_airport_group_name() {{ echo "airport_grp_$1"; }}
smartdns_airport_dns_group_name() {{ echo "airport_dns_$1"; }}
fss_airport_special_runtime_domain_file() {{ echo "{ap_node_file}"; }}
fss_airport_special_runtime_dns_file() {{ echo "{ap_dns_file}"; }}
fss_airport_special_iter_active_tsv() {{ printf 'ap1\\037AirportOne\\037smartdns\\n'; }}
{fns_patched}
smartdns_append_ipv6_policy "{out_conf}" "{mode}"
"""
                        res = run_sh_script(script)
                        self.assertEqual(res.returncode, 0, res.stderr)
                        conf = out_conf.read_text(encoding="utf-8")
                        # DNS upstream group MUST always remain -6 and appear AFTER node_direct & airport_grp
                        self.assertIn("address /domain-set:airport_dns_ap1/-6", conf)
                        idx_dns = conf.rfind("address /domain-set:airport_dns_ap1/-6")
                        if flag == "1":
                            self.assertIn("address /domain-set:node_direct/#6", conf)
                            self.assertIn("address /domain-set:airport_grp_ap1/#6", conf)
                            self.assertNotIn("address /domain-set:node_direct/-6", conf)
                            self.assertNotIn("address /domain-set:airport_grp_ap1/-6", conf)
                            self.assertLess(conf.rfind("address /domain-set:node_direct/#6"), idx_dns)
                            self.assertLess(conf.rfind("address /domain-set:airport_grp_ap1/#6"), idx_dns)
                        else:
                            self.assertIn("address /domain-set:node_direct/-6", conf)
                            self.assertIn("address /domain-set:airport_grp_ap1/-6", conf)
                            self.assertLess(conf.rfind("address /domain-set:node_direct/-6"), idx_dns)
                            self.assertLess(conf.rfind("address /domain-set:airport_grp_ap1/-6"), idx_dns)
                        # Ordinary LAN/direct/proxy domains remain untouched
                        if ipv6_proxy == "1":
                            self.assertIn("force-AAAA-SOA no", conf)
                            self.assertNotIn("address /domain-set:gfwlist/#6", conf)
                        elif mode == "2":
                            self.assertIn("address /domain-set:chnlist/-6", conf)
                            self.assertIn("address /domain-set:white_list/-6", conf)

    def test_chinadns_ng_config_adds_tag_node_to_no_ipv6_and_ipv4_only_ipset(self):
        text = SSCONFIG_PATH.read_text(encoding="utf-8")
        self.assertIn('chng_node_ipset="ignlist"', text)
        self.assertIn('chng_no_ipv6_tags="${chng_no_ipv6_tags:+${chng_no_ipv6_tags},}tag:node"', text)

        # Simulate the exact ChinaDNS-NG no-ipv6 decision block across drop combinations
        m = re.search(r'local chng_no_ipv6_tags=""[\s\S]*?no-ipv6 \$\{chng_no_ipv6_tags\}[\s\S]*?fi', text)
        self.assertIsNotNone(m)
        block = m.group(0)
        with tempfile.TemporaryDirectory(prefix="fss_chng4_") as td:
            tmp = Path(td)
            node_file = tmp / "nodes.txt"
            node_file.write_text("node1.example.com\n", encoding="utf-8")
            conf_file = tmp / "chinadns_ng.conf"
            block_patched = block.replace("/tmp/ss_node_domains.txt", str(node_file)).replace("/tmp/chinadns_ng.conf", str(conf_file))

            cases = [
                ("0", "0", "1", "no-ipv6 tag:node"),
                ("0", "1", "1", "no-ipv6 tag:gfw,tag:router,tag:black,tag:none@ip:non_china,tag:node"),
                ("1", "0", "1", "no-ipv6 tag:chn,tag:white,tag:none@ip:china,tag:node"),
                ("1", "1", "1", "no-ipv6 tag:chn,tag:white,tag:gfw,tag:router,tag:black,tag:none@ip:china,tag:none@ip:non_china,tag:node"),
                ("0", "0", "0", ""),
                ("0", "1", "0", "no-ipv6 tag:gfw,tag:router,tag:black,tag:none@ip:non_china"),
            ]
            for drop_d, drop_p, flag, expected in cases:
                conf_file.write_text("", encoding="utf-8")
                script = f"""#!/bin/sh
chng_drop_direc="{drop_d}"
chng_drop_proxy="{drop_p}"
ss_basic_node_ipv4_only="{flag}"
node_domain_ipv4_only_enabled() {{ [ "${{ss_basic_node_ipv4_only:-0}}" = "1" ]; }}
_run_chng_no_ipv6() {{
{block_patched}
}}
_run_chng_no_ipv6
"""
                res = run_sh_script(script)
                self.assertEqual(res.returncode, 0, res.stderr)
                content = conf_file.read_text(encoding="utf-8")
                if expected:
                    self.assertIn(expected, content, f"case {(drop_d, drop_p, flag)}: {content}")
                else:
                    self.assertNotIn("no-ipv6", content)

    def test_runtime_bootstrap_rejects_stale_ipv6_cache_and_fails_explicitly_on_pure_aaaa(self):
        fns = extract_shell_functions(SSCONFIG_PATH, ["node_domain_ipv4_only_enabled", "refresh_current_node_server_ip_runtime"])
        with tempfile.TemporaryDirectory(prefix="fss_boot4_") as td:
            tmp = Path(td)
            dns_log = tmp / "dns.log"
            rec_log = tmp / "rec.log"
            echo_log = tmp / "echo.log"

            # Case 1: dual-stack node with stale IPv6 cache -> must discard IPv6 cache, query -4, record IPv4
            script_dual = f"""#!/bin/sh
ss_basic_node_ipv4_only="1"
ss_basic_server_orig="dual.node.example"
CURRENT_NODE_SERVER_RESOLVED_HOST="dual.node.example"
CURRENT_NODE_SERVER_RESOLVED_IP="2001:db8::1"
is_domain() {{ echo "$1"; }}
__valid_ip46() {{
    case "$1" in
    *:*) return 1 ;;
    *.*.*.*) return 0 ;;
    *) return 2 ;;
    esac
}}
echo_date() {{ printf '%s\\n' "$*" >> "{echo_log}"; }}
record_current_node_server_ip() {{ printf '%s\\n' "$1" >> "{rec_log}"; return 0; }}
run() {{
    printf '%s\\n' "$*" >> "{dns_log}"
    case "$*" in
    *" -4 "*) echo "203.0.113.10" ;;
    *) echo "2001:db8::1" ;;
    esac
}}
{fns}
refresh_current_node_server_ip_runtime
"""
            res = run_sh_script(script_dual)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("dnsclient -4 -p 53", dns_log.read_text(encoding="utf-8"))
            self.assertEqual(rec_log.read_text(encoding="utf-8").strip(), "203.0.113.10")
            self.assertIn("丢弃旧 IPv6 解析缓存", echo_log.read_text(encoding="utf-8"))

            # Case 2: pure-AAAA node -> must fail explicitly (rc != 0), NOT record IPv6
            dns_log.write_text("", encoding="utf-8")
            rec_log.write_text("", encoding="utf-8")
            echo_log.write_text("", encoding="utf-8")
            script_aaaa = f"""#!/bin/sh
ss_basic_node_ipv4_only="1"
ss_basic_server_orig="v6only.node.example"
CURRENT_NODE_SERVER_RESOLVED_HOST=""
CURRENT_NODE_SERVER_RESOLVED_IP=""
is_domain() {{ echo "$1"; }}
__valid_ip46() {{
    case "$1" in
    *:*) return 1 ;;
    *.*.*.*) return 0 ;;
    *) return 2 ;;
    esac
}}
echo_date() {{ printf '%s\\n' "$*" >> "{echo_log}"; }}
record_current_node_server_ip() {{ printf '%s\\n' "$1" >> "{rec_log}"; return 0; }}
run() {{
    printf '%s\\n' "$*" >> "{dns_log}"
    # Pure AAAA returns nothing for -4
    case "$*" in
    *" -4 "*) echo "" ;;
    *) echo "2001:db8::9" ;;
    esac
}}
{fns}
refresh_current_node_server_ip_runtime
"""
            res2 = run_sh_script(script_aaaa)
            self.assertNotEqual(res2.returncode, 0, "pure-AAAA node must fail when node_ipv4_only=1")
            self.assertEqual(rec_log.read_text(encoding="utf-8").strip(), "")
            self.assertIn("未获取到 IPv4(A) 记录", echo_log.read_text(encoding="utf-8"))

            # Case 3: switch off -> restores -46 behavior and accepts IPv6
            dns_log.write_text("", encoding="utf-8")
            rec_log.write_text("", encoding="utf-8")
            script_off = script_aaaa.replace('ss_basic_node_ipv4_only="1"', 'ss_basic_node_ipv4_only="0"')
            res3 = run_sh_script(script_off)
            self.assertEqual(res3.returncode, 0, res3.stderr)
            self.assertIn("dnsclient -46 -p 53", dns_log.read_text(encoding="utf-8"))
            self.assertEqual(rec_log.read_text(encoding="utf-8").strip(), "2001:db8::9")

    def test_chain_bypass_and_shunt_hot_reload_respect_node_ipv4_only(self):
        fns_chain = extract_shell_functions(SSCONFIG_PATH, ["node_domain_ipv4_only_enabled", "record_chain_bypass_host_or_ip"])
        fns_hot = extract_shell_functions(HOT_RELOAD_PATH, ["hot_bypass_new_outbound_server"])
        with tempfile.TemporaryDirectory(prefix="fss_chain4_") as td:
            tmp = Path(td)
            dns_log = tmp / "chain_dns.log"
            ipset_log = tmp / "ipset.log"
            # Fake executable dnsclient path check via patched function
            fns_chain_p = fns_chain.replace("/koolshare/bin/dnsclient", "/bin/sh")
            script = f"""#!/bin/sh
ss_basic_node_ipv4_only="1"
FSS_CHAIN_EXTRA_BYPASS_IPS=""
ipset() {{ printf 'ipset %s\\n' "$*" >> "{ipset_log}"; return 0; }}
run() {{
    printf '%s\\n' "$*" >> "{dns_log}"
    case "$*" in
    *" -4 "*) echo "198.51.100.7" ;;
    *) echo "2001:db8::7" ;;
    esac
}}
nslookup() {{ return 1; }}
{fns_chain_p}
record_chain_bypass_host_or_ip "relay.node.example"
record_chain_bypass_host_or_ip "2001:db8::55"
"""
            res = run_sh_script(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("dnsclient -4 -p 53", dns_log.read_text(encoding="utf-8"))
            ipset_out = ipset_log.read_text(encoding="utf-8")
            self.assertIn("ipset -! add ignlist 198.51.100.7", ipset_out)
            # Explicit IPv6 literal node address must NOT be rewritten
            self.assertIn("ipset -! add ignlist6 2001:db8::55", ipset_out)

            # Test shunt hot-reload outbound bypass with pure-AAAA domain warns & marks DNS reload
            outbound = tmp / "out.json"
            outbound.write_text('{"settings":{"servers":[{"address":"v6only.hot.example"}]}}', encoding="utf-8")
            hot_log = tmp / "hot.log"
            reload_flag = tmp / "need_reload"
            fns_hot_p = fns_hot.replace("/koolshare/bin/dnsclient", "/bin/sh")
            script_hot = f"""#!/bin/sh
ss_basic_node_ipv4_only="1"
HOT_WHITE_LIST_FILE="{tmp}/white.txt"
HOT_NODE_DOMAINS_FILE="{tmp}/nodes.txt"
hot_log() {{ printf '%s\\n' "$*" >> "{hot_log}"; }}
hot_mark_need_dns_reload() {{ printf '%s\\n' "$1" >> "{reload_flag}"; }}
ipset() {{ return 0; }}
nslookup() {{ return 1; }}
run() {{
    case "$1" in
    jq) shift; jq "$@" ;;
    *) echo "" ;;
    esac
}}
{fns_hot_p}
hot_bypass_new_outbound_server "{outbound}"
"""
            res_hot = run_sh_script(script_hot)
            self.assertEqual(res_hot.returncode, 0, res_hot.stderr)
            self.assertIn("v6only.hot.example", (tmp / "nodes.txt").read_text(encoding="utf-8"))
            self.assertIn("new_outbound_domain:v6only.hot.example", reload_flag.read_text(encoding="utf-8"))
            self.assertIn("拒绝回退 IPv6", hot_log.read_text(encoding="utf-8"))

            # Test shunt hot-reload when domain already exists in white.txt + multi-A CDN pre-bypass
            white_pre = tmp / "white_pre.txt"
            white_pre.write_text("cdn.hot.example\n", encoding="utf-8")
            nodes_pre = tmp / "nodes_pre.txt"
            nodes_pre.write_text("", encoding="utf-8")
            outbound_cdn = tmp / "out_cdn.json"
            outbound_cdn.write_text('{"settings":{"servers":[{"address":"cdn.hot.example"}]}}', encoding="utf-8")
            reload_cdn = tmp / "need_reload_cdn"
            ipset_cdn = tmp / "ipset_cdn.log"
            script_cdn = f"""#!/bin/sh
ss_basic_node_ipv4_only="1"
HOT_WHITE_LIST_FILE="{white_pre}"
HOT_NODE_DOMAINS_FILE="{nodes_pre}"
hot_log() {{ :; }}
hot_mark_need_dns_reload() {{ printf '%s\\n' "$1" >> "{reload_cdn}"; }}
ipset() {{ printf 'ipset %s\\n' "$*" >> "{ipset_cdn}"; return 0; }}
nslookup() {{
    printf 'Address 1: 198.51.100.11\\nAddress 2: 198.51.100.12\\nAddress 3: 2001:db8::99\\n'
}}
run() {{
    case "$1" in
    jq) shift; jq "$@" ;;
    *) echo "198.51.100.11" ;;
    esac
}}
{fns_hot_p}
hot_bypass_new_outbound_server "{outbound_cdn}"
"""
            res_cdn = run_sh_script(script_cdn)
            self.assertEqual(res_cdn.returncode, 0, res_cdn.stderr)
            self.assertIn("new_outbound_domain:cdn.hot.example", reload_cdn.read_text(encoding="utf-8"))
            ipset_cdn_out = ipset_cdn.read_text(encoding="utf-8")
            self.assertIn("ipset -! add ignlist 198.51.100.11", ipset_cdn_out)
            self.assertIn("ipset -! add ignlist 198.51.100.12", ipset_cdn_out)
            self.assertNotIn("2001:db8::99", ipset_cdn_out)

    def test_webui_default_off_full_reload_scope_and_hint_160(self):
        asp = ASP_PATH.read_text(encoding="utf-8")
        menu = MENU_JS_PATH.read_text(encoding="utf-8")
        ssconfig = SSCONFIG_PATH.read_text(encoding="utf-8")
        ssconf = (ROOT / "fancyss/scripts/ss_conf.sh").read_text(encoding="utf-8")
        self.assertIn('set_default "ss_basic_node_ipv4_only" "0"', ssconfig)
        self.assertIn('node_ipset_spec="#4:ignlist,#6:-"', ssconfig)
        self.assertIn("dbus set ss_basic_node_ipv4_only=0", ssconf)
        self.assertIn('"ss_basic_node_ipv4_only"', asp)
        self.assertIn('"ss_basic_node_ipv4_only": "full"', asp)
        self.assertIn("id:'ss_basic_node_ipv4_only', hint:'160', type:'checkbox', value:false", asp)
        self.assertIn("itemNum == 160", menu)


if __name__ == "__main__":
    unittest.main()

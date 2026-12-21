from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SS_BASE_PATH = ROOT / "fancyss/scripts/ss_base.sh"
SSCONFIG_PATH = ROOT / "fancyss/ss/ssconfig.sh"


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


FP_CORE_FNS = [
    "fss_fp_dir",
    "fss_fp_hash_stdin",
    "fss_fp_file_sig",
    "fss_fp_read",
    "fss_fp_matches",
    "fss_fp_publish",
    "fss_fp_clear",
    "fss_fp_clear_all",
    "fss_fp_dnsmasq_main_sig",
    "fss_fp_dnsmasq_hosts_sig",
    "fss_fp_dnsmasq_runtime_ok",
    "fss_fp_chnroute_sig",
    "fss_fp_chnroute_members_sig",
    "fss_fp_chnroute_runtime_ok",
    "fss_fp_clear_xray",
    "fss_fp_proc_identity",
    "fss_fp_xray_input_sig",
    "fss_fp_xray_ports_ok",
    "fss_fp_xray_runtime_ok",
    "fss_fp_airport_dns_sig",
    "fss_fp_airport_dns_runtime_ok",
]


def make_exec(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class ComponentFingerprintReuseTests(unittest.TestCase):
    def test_default_off_gates_and_syntax_and_disable_clear(self):
        """67-C: All 4 reuse gates default to 0, ssconfig.sh passes sh -n, and disable_ss clears fingerprints."""
        syn = subprocess.run(["sh", "-n", str(SSCONFIG_PATH)], capture_output=True, text=True, timeout=15)
        self.assertEqual(syn.returncode, 0, syn.stderr)

        src = SSCONFIG_PATH.read_text(encoding="utf-8")
        for flag in (
            "ss_basic_fp_reuse_dnsmasq",
            "ss_basic_fp_reuse_chnroute",
            "ss_basic_fp_reuse_xray",
            "ss_basic_fp_reuse_airport_dns",
        ):
            self.assertIn(f'set_default "{flag}" "0"', src)
        self.assertIn("type fss_fp_clear_all >/dev/null 2>&1 && fss_fp_clear_all", src)

        fn_code = extract_shell_functions(SSCONFIG_PATH, FP_CORE_FNS)
        with tempfile.TemporaryDirectory(prefix="fss_67c_clear_") as td:
            fp_dir = Path(td) / "fp"
            script = f"""
export FSS_FP_DIR="{fp_dir}"
{fn_code}
fss_fp_publish dnsmasq_main "sig1" || exit 1
fss_fp_publish chnroute "sig2" || exit 2
[ -f "{fp_dir}/dnsmasq_main.fp" ] || exit 3
[ "$(fss_fp_read dnsmasq_main)" = "sig1" ] || exit 4
fss_fp_matches "" "" && exit 5
fss_fp_matches "sig1" "" && exit 6
fss_fp_matches "sig1" "sig1" || exit 7
fss_fp_clear_all
[ ! -d "{fp_dir}" ] || exit 8
"""
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_dnsmasq_reuse_sighup_invalidation_and_live_drift(self):
        """67-C Component 1: dnsmasq hit, hosts-only SIGHUP, SIGHUP failure fallback, main invalidation, live drift."""
        fn_code = extract_shell_functions(SSCONFIG_PATH, FP_CORE_FNS + ["restart_dnsmasq"])
        with tempfile.TemporaryDirectory(prefix="fss_67c_dm_") as td:
            tmp = Path(td)
            fp_dir = tmp / "fp"
            etc_conf = tmp / "dnsmasq.conf"
            postconf_src = tmp / "dnsmasq.postconf.src"
            custom_conf = tmp / "custom.conf"
            conf_add = tmp / "dnsmasq.conf.add"
            conf_dir = tmp / "dnsmasq.d"
            conf_dir.mkdir()
            postconf_link = tmp / "dnsmasq.postconf"
            sdn_link = tmp / "dnsmasq-sdn.postconf"
            custom_link = conf_dir / "custom.conf"
            resolv_conf = tmp / "resolv.conf"
            hosts_file = tmp / "hosts"
            hosts_dm = tmp / "hosts.dnsmasq"
            events = tmp / "events.log"
            echo_log = tmp / "echo.log"

            etc_conf.write_text("server=127.0.0.1#7913\ncache-size=0\n", encoding="utf-8")
            postconf_src.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            custom_conf.write_text("address=/a.test/1.2.3.4\n", encoding="utf-8")
            postconf_link.symlink_to(postconf_src)
            custom_link.symlink_to(custom_conf)
            resolv_conf.write_text("nameserver 127.0.0.1\n", encoding="utf-8")
            hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            hosts_dm.write_text("192.168.50.10 nas.lan\n", encoding="utf-8")

            script = f"""
export FSS_FP_DIR="{fp_dir}"
export FSS_ETC_DNSMASQ_CONF="{etc_conf}"
export FSS_DNSMASQ_POSTCONF_SRC="{postconf_src}"
export FSS_DNSMASQ_CUSTOM_CONF="{custom_conf}"
export FSS_DNSMASQ_CONF_ADD="{conf_add}"
export FSS_DNSMASQ_CONF_DIR="{conf_dir}"
export FSS_DNSMASQ_POSTCONF_LINK="{postconf_link}"
export FSS_DNSMASQ_SDN_POSTCONF_LINK="{sdn_link}"
export FSS_DNSMASQ_CUSTOM_LINK="{custom_link}"
export FSS_ETC_RESOLV_CONF="{resolv_conf}"
export FSS_ETC_HOSTS="{hosts_file}"
export FSS_ETC_HOSTS_DNSMASQ="{hosts_dm}"
EVENTS="{events}"
ECHO_LOG="{echo_log}"
DM_ALIVE="1"
DM_PORT53="1"
DM_HUP_OK="1"
ss_basic_dns_serverx="0"
ss_basic_dns_plan="1"
ss_basic_fp_reuse_dnsmasq="1"

echo_date() {{ printf '%s\\n' "$*" >> "${{ECHO_LOG}}"; }}
nvram() {{ echo "1"; }}
pidof() {{ [ "$1" = "dnsmasq" ] && [ "${{DM_ALIVE}}" = "1" ] && echo "1234"; }}
detect_running_status() {{ printf 'DETECT:%s\\n' "$1" >> "${{EVENTS}}"; return 0; }}
detect_running_status3() {{
    [ "$1" = "dnsmasq" ] && [ "$2" = "53" ] && [ "${{DM_ALIVE}}" = "1" ] && [ "${{DM_PORT53}}" = "1" ]
}}
service() {{
    printf 'SERVICE:%s\\n' "$*" >> "${{EVENTS}}"
    DM_ALIVE="1"
    DM_PORT53="1"
}}
killall() {{
    printf 'KILLALL:%s\\n' "$*" >> "${{EVENTS}}"
    [ "${{DM_HUP_OK}}" = "1" ]
}}

{fn_code}

# 1) Cold start -> full restart + publish
printf '=== STEP1 ===\\n' >> "${{EVENTS}}"
restart_dnsmasq

# 2) Identical -> skip
printf '=== STEP2 ===\\n' >> "${{EVENTS}}"
restart_dnsmasq

# 3) Hosts-only change -> SIGHUP only (no service restart)
printf '=== STEP3 ===\\n' >> "${{EVENTS}}"
printf '192.168.50.11 tv.lan\\n' >> "${{FSS_ETC_HOSTS_DNSMASQ}}"
restart_dnsmasq

# 4) Identical after SIGHUP -> skip
printf '=== STEP4 ===\\n' >> "${{EVENTS}}"
restart_dnsmasq

# 5) Hosts change + SIGHUP failure -> fallback to full restart
printf '=== STEP5 ===\\n' >> "${{EVENTS}}"
DM_HUP_OK="0"
printf '192.168.50.12 pc.lan\\n' >> "${{FSS_ETC_HOSTS_DNSMASQ}}"
restart_dnsmasq
DM_HUP_OK="1"

# 6) Main config change (custom.conf) -> full restart
printf '=== STEP6 ===\\n' >> "${{EVENTS}}"
printf 'address=/b.test/5.6.7.8\\n' >> "${{FSS_DNSMASQ_CUSTOM_CONF}}"
restart_dnsmasq

# 7) Extra file in dnsmasq.d -> full restart
printf '=== STEP7 ===\\n' >> "${{EVENTS}}"
printf 'server=/corp.lan/10.0.0.1\\n' > "{conf_dir}/extra.conf"
restart_dnsmasq

# 8) Live drift: dnsmasq alive but port 53 missing in dns_serverx=0 -> full restart
printf '=== STEP8 ===\\n' >> "${{EVENTS}}"
DM_PORT53="0"
restart_dnsmasq

# 9) dns_serverx=1 (port=0 mode): port 53 not required -> first switch restarts, second hits without port 53
printf '=== STEP9 ===\\n' >> "${{EVENTS}}"
ss_basic_dns_serverx="1"
DM_PORT53="0"
restart_dnsmasq
printf '=== STEP10 ===\\n' >> "${{EVENTS}}"
DM_PORT53="0"
restart_dnsmasq

# 11) Flag disabled -> always restarts even when unchanged
printf '=== STEP11 ===\\n' >> "${{EVENTS}}"
ss_basic_fp_reuse_dnsmasq="0"
restart_dnsmasq
"""
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20)
            self.assertEqual(res.returncode, 0, res.stderr)
            ev = events.read_text(encoding="utf-8")

            def section(n: int) -> str:
                m = re.search(rf"=== STEP{n} ===\n(.*?)(?==== STEP|\Z)", ev, re.S)
                self.assertIsNotNone(m, f"Missing STEP{n} in:\n{ev}")
                return m.group(1)

            self.assertIn("SERVICE:restart_dnsmasq", section(1))
            self.assertEqual(section(2).strip(), "", f"STEP2 should skip restart: {section(2)}")
            self.assertIn("KILLALL:-HUP dnsmasq", section(3))
            self.assertNotIn("SERVICE:restart_dnsmasq", section(3))
            self.assertEqual(section(4).strip(), "", f"STEP4 should skip restart: {section(4)}")
            self.assertIn("KILLALL:-HUP dnsmasq", section(5))
            self.assertIn("SERVICE:restart_dnsmasq", section(5))
            self.assertIn("SERVICE:restart_dnsmasq", section(6))
            self.assertIn("SERVICE:restart_dnsmasq", section(7))
            self.assertIn("SERVICE:restart_dnsmasq", section(8))
            self.assertIn("SERVICE:restart_dnsmasq", section(9))
            self.assertEqual(section(10).strip(), "", f"STEP10 port=0 hit should skip: {section(10)}")
            self.assertIn("SERVICE:restart_dnsmasq", section(11))

    def test_chnroute_reuse_independent_v4_v6_and_live_drift(self):
        """67-C Component 2: chnroute/chnroute6 reuse, independent v4/v6 invalidation, rules.json.js & live drift."""
        fn_code = extract_shell_functions(SSCONFIG_PATH, FP_CORE_FNS + ["creat_ipset"])
        with tempfile.TemporaryDirectory(prefix="fss_67c_chn_") as td:
            tmp = Path(td)
            fp_dir = tmp / "fp"
            chn4 = tmp / "chnroute.txt"
            chn6 = tmp / "chnroute6.txt"
            rules_json = tmp / "rules.json.js"
            state_dir = tmp / "ipset_state"
            state_dir.mkdir()
            restore_log = tmp / "ipset_restore.log"
            echo_log = tmp / "echo.log"

            chn4.write_text("1.0.1.0/24\n1.0.2.0/23\n", encoding="utf-8")
            chn6.write_text("2400:3200::/32\n240e::/20\n", encoding="utf-8")
            rules_json.write_text('{"chnroute":{"date":"2026-12-21"}}', encoding="utf-8")

            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            make_exec(
                bin_dir / "ipset",
                f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

STATE = Path("{state_dir}") / "sets.json"
RLOG = Path("{restore_log}")
sets = json.loads(STATE.read_text()) if STATE.exists() else {{}}

def save():
    STATE.write_text(json.dumps(sets))

args = sys.argv[1:]
if args[:1] == ["save"] and len(args) >= 2:
    name = args[1]
    if name not in sets:
        sys.exit(1)
    s = sets[name]
    print(f"create {{name}} {{s['type']}} family {{s['family']}}")
    for e in s["entries"]:
        print(f"add {{name}} {{e}}")
    sys.exit(0)
if args[:2] == ["list", "-t"] and len(args) >= 3:
    name = args[2]
    if name not in sets:
        sys.exit(1)
    s = sets[name]
    print(f"Name: {{name}}")
    print(f"Type: {{s['type']}}")
    print("Revision: 6")
    print(f"Header: family {{s['family']}} hashsize 1024 maxelem 65536")
    print(f"Number of entries: {{len(s['entries'])}}")
    sys.exit(0)
if args[:1] == ["list"] and len(args) >= 2:
    name = args[1]
    if name not in sets:
        sys.exit(1)
    s = sets[name]
    print(f"Name: {{name}}")
    print(f"Type: {{s['type']}}")
    print(f"Header: family {{s['family']}} hashsize 1024 maxelem 65536")
    print(f"Number of entries: {{len(s['entries'])}}")
    print("Members:")
    for e in s["entries"]:
        print(e)
    sys.exit(0)
if args[:1] == ["destroy"] and len(args) >= 2:
    sets.pop(args[1], None)
    save()
    sys.exit(0)
if args[:1] == ["-R"]:
    data = sys.stdin.read()
    with RLOG.open("a") as f:
        f.write("=== RESTORE ===\\n" + data)
    for raw in data.splitlines():
        toks = raw.strip().split()
        if not toks or toks[0] == "COMMIT":
            continue
        cmd = toks[0]
        if cmd == "create":
            name = toks[1]
            fam = "inet6" if "inet6" in toks else "inet"
            if name not in sets:
                sets[name] = {{"type": "hash:net", "family": fam, "entries": []}}
        elif cmd == "flush":
            if toks[1] in sets:
                sets[toks[1]]["entries"] = []
        elif cmd == "add":
            if toks[1] in sets and toks[2] not in sets[toks[1]]["entries"]:
                sets[toks[1]]["entries"].append(toks[2])
        elif cmd == "swap":
            a, b = toks[1], toks[2]
            sets[a], sets[b] = sets[b], sets[a]
        elif cmd == "destroy":
            sets.pop(toks[1], None)
    save()
    sys.exit(0)
sys.exit(0)
""",
            )

            script = f"""
export PATH="{bin_dir}:$PATH"
export FSS_FP_DIR="{fp_dir}"
export FSS_CHNROUTE4_FILE="{chn4}"
export FSS_CHNROUTE6_FILE="{chn6}"
export FSS_RULES_JSON_FILE="{rules_json}"
ECHO_LOG="{echo_log}"
FSS_FAIL_CLOSED_RESTART="1"
ss_basic_mode="2"
ss_basic_fp_reuse_chnroute="1"
echo_date() {{ printf '%s\\n' "$*" >> "${{ECHO_LOG}}"; }}

{fn_code}

# 1) Cold build -> loads both chnroute and chnroute6
creat_ipset || exit 1

# 2) Identical -> skips BOTH chnroute and chnroute6
creat_ipset || exit 2

# 3) Change chnroute4 only -> rebuilds chnroute, skips chnroute6
printf '223.5.5.0/24\\n' >> "{chn4}"
creat_ipset || exit 3

# 4) Live drift: flush chnroute (entries=0) without touching file -> rebuilds chnroute only
python3 -c 'import json; from pathlib import Path; p=Path("{state_dir}/sets.json"); d=json.loads(p.read_text()); d["chnroute"]["entries"]=[]; p.write_text(json.dumps(d))'
creat_ipset || exit 4

# 5) Live content drift WITH IDENTICAL ENTRY COUNT (P1-C4): swap 1.0.1.0/24 -> 203.0.113.0/24
python3 -c 'import json; from pathlib import Path; p=Path("{state_dir}/sets.json"); d=json.loads(p.read_text()); d["chnroute"]["entries"][0]="203.0.113.0/24"; p.write_text(json.dumps(d))'
creat_ipset || exit 5

# 6) Missing proof (delete chnroute_members.fp) -> MUST rebuild even though count & set match
rm -f "{fp_dir}/chnroute_members.fp"
creat_ipset || exit 6

# 7) Change rules.json.js -> invalidates both chnroute and chnroute6
printf '{{"chnroute":{{"date":"2026-12-22"}}}}' > "{rules_json}"
creat_ipset || exit 7

# 8) Strict family check: inet must NEVER match inet6
fss_fp_chnroute_runtime_ok chnroute6 inet "$(fss_fp_read chnroute6_entries)" "$(fss_fp_read chnroute6_members)" && exit 8
exit 0
"""
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20)
            self.assertEqual(res.returncode, 0, res.stderr)

            blocks = [b for b in restore_log.read_text(encoding="utf-8").split("=== RESTORE ===\n") if b.strip()]
            self.assertEqual(len(blocks), 7, f"Expected 7 restore calls, got {len(blocks)}")
            # Round 1: both built
            self.assertIn("add chnroute_tmp 1.0.1.0/24", blocks[0])
            self.assertIn("add chnroute6_tmp 2400:3200::/32", blocks[0])
            # Round 2: both skipped!
            self.assertNotIn("chnroute_tmp", blocks[1])
            self.assertNotIn("chnroute6_tmp", blocks[1])
            # Round 3: v4 rebuilt, v6 skipped!
            self.assertIn("add chnroute_tmp 223.5.5.0/24", blocks[2])
            self.assertNotIn("chnroute6_tmp", blocks[2])
            # Round 4: live drift on chnroute -> v4 rebuilt, v6 skipped!
            self.assertIn("add chnroute_tmp 223.5.5.0/24", blocks[3])
            self.assertNotIn("chnroute6_tmp", blocks[3])
            # Round 5: same-count member replacement -> v4 rebuilt, v6 skipped!
            self.assertIn("add chnroute_tmp 1.0.1.0/24", blocks[4])
            self.assertNotIn("chnroute6_tmp", blocks[4])
            # Round 6: missing chnroute_members proof -> v4 rebuilt, v6 skipped!
            self.assertIn("add chnroute_tmp 1.0.1.0/24", blocks[5])
            self.assertNotIn("chnroute6_tmp", blocks[5])
            # Round 7: rules.json.js changed -> both rebuilt!
            self.assertIn("add chnroute_tmp", blocks[6])
            self.assertIn("add chnroute6_tmp", blocks[6])

    def test_xray_reuse_invalidation_live_drift_defer_kill_and_zero_secret_leak(self):
        """67-C Component 3: Xray signature sensitivity, live port/obfs checks, deferred kill, zero credential leak."""
        fn_code = extract_shell_functions(SSCONFIG_PATH, FP_CORE_FNS + ["start_xray"])
        secret = "SECRET_UUID_DO_NOT_LEAK_9f8e7d6c"
        with tempfile.TemporaryDirectory(prefix="fss_67c_xr_") as td:
            tmp = Path(td)
            fp_dir = tmp / "fp"
            xray_json = tmp / "xray.json"
            obfs_sh = tmp / "start-obfs.sh"
            echo_log = tmp / "echo.log"
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            fake_xray = make_exec(bin_dir / "xray", "#!/bin/sh\necho 'Xray 25.1.1 (Xray, Penetrates Everything.)'\n")

            xray_json.write_text(
                f'{{"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"users":[{{"id":"{secret}"}}]}}]}}}}]}}\n',
                encoding="utf-8",
            )

            script = f"""
export FSS_FP_DIR="{fp_dir}"
export XRAY_RUNTIME_CONF="{xray_json}"
export XRAY_BIN="{fake_xray}"
export FSS_OBFS_START_SCRIPT="{obfs_sh}"
ECHO_LOG="{echo_log}"
ss_basic_mode="2"
ss_basic_type="4"
ssconf_basic_node="3"
ss_basic_tfo="0"
ss_basic_node_ipv4_only="0"
ss_basic_proxy_ipv6="1"
FSS_IPV6_RUNTIME_MODE="tproxy_v6"
ss_basic_proxy_ipv6_outbound="follow"
ss_basic_proxy_ipv6_priority="override"
ss_basic_block_webrtc="1"
ss_basic_block_webrtc_action="reject"
WAN_IPADDR="203.0.113.9"
ss_basic_fp_reuse_xray="1"
ss_basic_vless_uuid="{secret}"
ss_basic_password="{secret}"

XRAY_ALIVE="1"
PORT_23456="1"
PORT_3333="1"
PORT_3334="1"
OBFS_ALIVE="0"
RELAY_SPEC="1055:8.8.8.8:53"
MEMLIM="96MiB"

echo_date() {{ printf '%s\\n' "$*" >> "${{ECHO_LOG}}"; }}
pidof() {{
    [ "$1" = "xray" ] && [ "${{XRAY_ALIVE}}" = "1" ] && echo "2222"
    [ "$1" = "obfs-local" ] && [ "${{OBFS_ALIVE}}" = "1" ] && echo "3333"
}}
iter_dns_udp_relay_targets() {{ printf '%s\\n' "${{RELAY_SPEC}}"; }}
fss_xray_gomemlimit() {{ printf '%s\\n' "${{MEMLIM}}"; }}
ipv6_proxy_uses_dedicated_port() {{ [ "${{FSS_IPV6_RUNTIME_MODE}}" = "tproxy_v6" ]; }}
detect_running_status3() {{
    [ "$1" = "xray" ] || return 1
    case "$2" in
    23456) [ "${{PORT_23456}}" = "1" ] ;;
    3333) [ "${{PORT_3333}}" = "1" ] ;;
    3334) [ "${{PORT_3334}}" = "1" ] ;;
    *) return 1 ;;
    esac
}}

{fn_code}

# Publish baseline (including process identity bound to PID 2222)
sig0="$(fss_fp_xray_input_sig "${{XRAY_RUNTIME_CONF}}")" || exit 10
jsig0="$(fss_fp_file_sig "${{XRAY_RUNTIME_CONF}}")" || exit 11
proc0="$(fss_fp_proc_identity 2222)" || exit 11
fss_fp_publish xray "${{sig0}}" || exit 12
fss_fp_publish xray_json "${{jsig0}}" || exit 13
fss_fp_publish xray_proc_id "${{proc0}}" || exit 13

# 1) Runtime ok passes when all 3 ports listening
fss_fp_xray_runtime_ok "${{XRAY_RUNTIME_CONF}}" || exit 14

# 2) Dedicated IPv6 port 3334 dies -> runtime_ok MUST fail
PORT_3334="0"
fss_fp_xray_runtime_ok "${{XRAY_RUNTIME_CONF}}" && exit 15
PORT_3334="1"

# 3) Single-input invalidation checks (each must yield a different signature)
ss_basic_node_ipv4_only="1"
sig_v4="$(fss_fp_xray_input_sig "${{XRAY_RUNTIME_CONF}}")"
[ "${{sig_v4}}" != "${{sig0}}" ] || exit 16
ss_basic_node_ipv4_only="0"

WAN_IPADDR="203.0.113.10"
sig_wan="$(fss_fp_xray_input_sig "${{XRAY_RUNTIME_CONF}}")"
[ "${{sig_wan}}" != "${{sig0}}" ] || exit 17
WAN_IPADDR="203.0.113.9"

RELAY_SPEC="1055:1.1.1.1:53"
sig_rel="$(fss_fp_xray_input_sig "${{XRAY_RUNTIME_CONF}}")"
[ "${{sig_rel}}" != "${{sig0}}" ] || exit 18
RELAY_SPEC="1055:8.8.8.8:53"

# 4) SS + TLS obfs requires obfs-local alive
ss_basic_type="0"
ss_basic_ss_obfs="tls"
fss_fp_xray_runtime_ok "${{XRAY_RUNTIME_CONF}}" && exit 19
OBFS_ALIVE="1"
fss_fp_xray_runtime_ok "${{XRAY_RUNTIME_CONF}}" || exit 20

# 5) Out-of-band xray.json edit fails runtime_ok against published xray_json
printf '{{"outbounds":[{{"protocol":"freedom"}}]}}\\n' > "${{XRAY_RUNTIME_CONF}}"
fss_fp_xray_runtime_ok "${{XRAY_RUNTIME_CONF}}" && exit 21
exit 0
"""
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20)
            self.assertEqual(res.returncode, 0, f"rc={res.returncode} stderr={res.stderr}")

            # Verify zero credential leaks in stdout, stderr, echo.log, and all .fp files
            self.assertNotIn(secret, res.stdout)
            self.assertNotIn(secret, res.stderr)
            if echo_log.exists():
                self.assertNotIn(secret, echo_log.read_text(encoding="utf-8"))
            for fp_file in fp_dir.glob("*.fp"):
                self.assertNotIn(secret, fp_file.read_text(encoding="utf-8"))

    def test_airport_dns_reuse_invalidation_dual_proto_drift_and_defer_stop(self):
        """67-C Component 4: airport/runtime DNS reuse, arbitrary upstream invalidation, UDP drift, and deferred stop."""
        fn_code = extract_shell_functions(SSCONFIG_PATH, FP_CORE_FNS + ["start_dns_x"])
        with tempfile.TemporaryDirectory(prefix="fss_67c_dns_") as td:
            tmp = Path(td)
            fp_dir = tmp / "fp"
            smrt_conf = tmp / "smartdns_fancyss.conf"
            chng_conf = tmp / "chinadns_ng.conf"
            node_doms = tmp / "ss_node_domains.txt"
            noipset = tmp / "smartdns_chnlist_noipset.txt"
            ap_dom = tmp / "ap1.domains"
            ap_dns = tmp / "ap1.dns"
            events = tmp / "events.log"
            echo_log = tmp / "echo.log"

            node_doms.write_text("node1.example.com\n", encoding="utf-8")
            noipset.write_text("dl.google.com\n", encoding="utf-8")
            ap_dom.write_text("ap.example.com\n", encoding="utf-8")
            ap_dns.write_text("223.5.5.5\n", encoding="utf-8")

            script = f"""
export FSS_FP_DIR="{fp_dir}"
export FSS_SMARTDNS_CONF_FILE="{smrt_conf}"
export FSS_CHNG_CONF_FILE="{chng_conf}"
export FSS_NODE_DOMAINS_FILE="{node_doms}"
export FSS_SMARTDNS_NOIPSET_FILE="{noipset}"
export FSS_ETC_HOSTS="{tmp}/hosts"
export FSS_ETC_HOSTS_DNSMASQ="{tmp}/hosts.dm"
export FSS_TMP_CHNLIST_FILE="{tmp}/chnlist.txt"
export FSS_TMP_GFWLIST_FILE="{tmp}/gfwlist.txt"
export FSS_TMP_WHITELIST_FILE="{tmp}/white_list.txt"
export FSS_TMP_BLACKLIST_FILE="{tmp}/black_list.txt"
export FSS_SHUNT_DNS_IPV6_FILE="{tmp}/shunt_v6.rules"
EVENTS="{events}"
ECHO_LOG="{echo_log}"

ss_basic_mode="2"
ss_basic_type="4"
ss_basic_dns_plan="2"
ss_basic_dns_serverx="0"
ss_basic_smrt="2"
ss_basic_smrt_china_dns_1="223.5.5.5"
ss_basic_smrt_china_dns_3="119.29.29.29"
ss_basic_node_ipv4_only="0"
ss_basic_fp_reuse_airport_dns="1"
FSS_IPV6_RUNTIME_MODE="tproxy"
FSS_SHUNT_DNS_FILTER_ACTIVE="1"
FSS_SHUNT_DNS_UPSTREAM_PORT="7914"
AIRPORT_DNS_CURRENT_MATCHED="1"
AIRPORT_DNS_AIRPORT_IDENTITY="ap1"
AIRPORT_DNS_PREFERRED_PLAN="smartdns"
DNS_BOTH_OK="1"
FILTER_ALIVE="1"
FILTER_PORT_OK="1"
AP_CONF_SIG="v1"
ss_basic_block_resov="0"

echo_date() {{ printf '%s\\n' "$*" >> "${{ECHO_LOG}}"; }}
set_default() {{ eval "[ -n \\"\\${{$1:-}}\\" ] || $1=\\"$2\\""; }}
get_runtime_proxy_mode() {{ echo "${{ss_basic_mode}}"; }}
prepare_shunt_ipv6_dns_filter() {{ return 0; }}
fss_require_base_dns() {{ return 0; }}
proxy_core_supports_udp_dns_relay() {{ return 0; }}
proxy_core_supports_udp() {{ return 0; }}
fss_airport_special_iter_active_tsv() {{ printf 'ap1\\037AirportOne\\037smartdns\\n'; }}
fss_airport_special_conf_signature() {{ printf '%s\\n' "${{AP_CONF_SIG}}"; }}
fss_airport_special_runtime_domain_file() {{ printf '%s\\n' "{ap_dom}"; }}
fss_airport_special_runtime_dns_file() {{ printf '%s\\n' "{ap_dns}"; }}
pidof() {{ [ "$1" = "fss-dns-filter" ] && [ "${{FILTER_ALIVE}}" = "1" ] && echo "5555"; }}
detect_running_status3() {{
    if [ "$1" = "fss-dns-filter" ]; then
        [ "$2" = "7913" ] && [ "$5" = "both" ] && [ "${{FILTER_ALIVE}}" = "1" ] && [ "${{FILTER_PORT_OK}}" = "1" ]
        return $?
    fi
    [ "$1" = "smartdns" ] && [ "$2" = "7914" ] && [ "$5" = "both" ] && [ "${{DNS_BOTH_OK}}" = "1" ]
}}
stop_dns_process() {{ printf 'STOP_DNS\\n' >> "${{EVENTS}}"; }}
start_smartdns() {{
    printf 'START_SMARTDNS:%s\\n' "$1" >> "${{EVENTS}}"
    printf 'bind 127.0.0.1:7914\\nchina3=%s\\n' "${{ss_basic_smrt_china_dns_3}}" > "${{FSS_SMARTDNS_CONF_FILE}}"
    DNS_BOTH_OK="1"
}}
start_shunt_ipv6_dns_filter() {{
    printf 'START_FILTER\\n' >> "${{EVENTS}}"
    FILTER_ALIVE="1"
    FILTER_PORT_OK="1"
}}

{fn_code}

# 1) Cold start -> builds smartdns + filter + publishes (including upstream port 7914)
printf '=== STEP1 ===\\n' >> "${{EVENTS}}"
start_dns_x || exit 1

# 2) Ephemeral FSS_SHUNT_DNS_UPSTREAM_PORT changed by prepare_shunt_ipv6_dns_filter (7914 -> 8914)
#    MUST STILL hit reuse against published port 7914 and restore FSS_SHUNT_DNS_UPSTREAM_PORT=7914!
printf '=== STEP2 ===\\n' >> "${{EVENTS}}"
FSS_SHUNT_DNS_UPSTREAM_PORT="8914"
start_dns_x || exit 2
[ "${{FSS_SHUNT_DNS_UPSTREAM_PORT}}" = "7914" ] || exit 22

# 3) Change arbitrary SmartDNS upstream (ss_basic_smrt_china_dns_3) -> invalidates & rebuilds
printf '=== STEP3 ===\\n' >> "${{EVENTS}}"
ss_basic_smrt_china_dns_3="114.114.114.114"
start_dns_x || exit 3

# 4) Change airport special conf signature -> invalidates & rebuilds
printf '=== STEP4 ===\\n' >> "${{EVENTS}}"
AP_CONF_SIG="v2"
start_dns_x || exit 4

# 5) Live drift: dual-proto check fails (UDP dead) -> rebuilds
printf '=== STEP5 ===\\n' >> "${{EVENTS}}"
DNS_BOTH_OK="0"
start_dns_x || exit 5

# 6) Live drift: fss-dns-filter PID alive but front port 7913 dead -> rebuilds
printf '=== STEP6 ===\\n' >> "${{EVENTS}}"
FILTER_PORT_OK="0"
start_dns_x || exit 6

# 7) Reuse OFF + FSS_FP_DEFER_DNS_KILL=1 (when only Xray reuse is ON) -> MUST still stop old DNS before start!
printf '=== STEP7 ===\\n' >> "${{EVENTS}}"
ss_basic_fp_reuse_airport_dns="0"
FSS_FP_DEFER_DNS_KILL="1"
start_dns_x || exit 7

# 8) ss_basic_block_resov change invalidates airport_dns signature
printf '=== STEP8 ===\\n' >> "${{EVENTS}}"
ss_basic_fp_reuse_airport_dns="1"
FSS_FP_DEFER_DNS_KILL="0"
start_dns_x || exit 8
ss_basic_block_resov="1"
start_dns_x || exit 9
"""
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=20)
            self.assertEqual(res.returncode, 0, res.stderr)
            ev = events.read_text(encoding="utf-8")

            def section(n: int) -> str:
                m = re.search(rf"=== STEP{n} ===\n(.*?)(?==== STEP|\Z)", ev, re.S)
                self.assertIsNotNone(m, f"Missing STEP{n} in:\n{ev}")
                return m.group(1)

            self.assertIn("START_SMARTDNS:2", section(1))
            self.assertEqual(section(2).strip(), "", f"STEP2 should skip DNS restart: {section(2)}")
            self.assertIn("STOP_DNS", section(3))
            self.assertIn("START_SMARTDNS:2", section(3))
            self.assertIn("START_SMARTDNS:2", section(4))
            self.assertIn("START_SMARTDNS:2", section(5))
            self.assertIn("START_SMARTDNS:2", section(6))
            self.assertIn("STOP_DNS", section(7))
            self.assertIn("START_SMARTDNS:2", section(7))
            # STEP7 ran with reuse=0 (clearing stale fp), so STEP8 call 1 rebuilds & publishes, then call 2 after ss_basic_block_resov=1 invalidates & rebuilds
            self.assertEqual(section(8).count("START_SMARTDNS:2"), 2, section(8))

    def test_missing_hash_and_mktemp_degrades_safely_never_false_hits(self):
        """67-C: Missing cksum/md5sum must never treat empty signatures as a hit; missing mktemp falls back cleanly."""
        fn_code = extract_shell_functions(SSCONFIG_PATH, FP_CORE_FNS)
        with tempfile.TemporaryDirectory(prefix="fss_67c_deg_") as td:
            tmp = Path(td)
            fp_dir = tmp / "fp"
            empty_bin = tmp / "empty_bin"
            empty_bin.mkdir()
            # Symlink only essentials excluding cksum, md5sum, mktemp
            for tool in ("mkdir", "mv", "rm", "awk", "grep", "cat", "sort", "tr", "wc", "head"):
                for d in ("/bin", "/usr/bin"):
                    cand = Path(d) / tool
                    if cand.exists():
                        (empty_bin / tool).symlink_to(cand)
                        break

            script = f"""
export PATH="{empty_bin}"
export FSS_FP_DIR="{fp_dir}"
{fn_code}

# Without cksum/md5sum/fss_content_signature, hashing must fail non-zero and return empty
sig="$(printf 'hello\\n' | fss_fp_hash_stdin)" && exit 10
[ -z "${{sig}}" ] || exit 11

# Empty signatures must NEVER match
fss_fp_matches "" "" && exit 12

# Without mktemp, fss_fp_publish still succeeds atomically via fallback dir
fss_fp_publish test_key "manual_sig_123" || exit 13
[ "$(fss_fp_read test_key)" = "manual_sig_123" ] || exit 14
exit 0
"""
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, f"rc={res.returncode} stderr={res.stderr}")

    def test_apply_ss_deferred_kill_and_force_restart_override(self):
        """67-C: Verify apply_ss deferred-kill coordination across Xray/DNS flags and force_xray_process_restart."""
        fn_code = extract_shell_functions(SSCONFIG_PATH, FP_CORE_FNS + ["apply_ss", "start_dns_x"])
        with tempfile.TemporaryDirectory(prefix="fss_67c_apply_") as td:
            tmp = Path(td)
            fp_dir = tmp / "fp"
            xray_json = tmp / "xray.json"
            smrt_conf = tmp / "smartdns_fancyss.conf"
            chng_conf = tmp / "chinadns_ng.conf"
            events = tmp / "events.log"
            echo_log = tmp / "echo.log"
            xray_json.write_text('{"outbounds":[{"protocol":"freedom"}]}\n', encoding="utf-8")
            smrt_conf.write_text("bind [::]:7913\n", encoding="utf-8")

            base_script = f"""
export FSS_FP_DIR="{fp_dir}"
export XRAY_RUNTIME_CONF="{xray_json}"
export FSS_SMARTDNS_CONF_FILE="{smrt_conf}"
export FSS_CHNG_CONF_FILE="{chng_conf}"
export FSS_NODE_DOMAINS_FILE="{tmp}/nd"
export FSS_SMARTDNS_NOIPSET_FILE="{tmp}/noip"
export FSS_ETC_HOSTS="{tmp}/hosts"
export FSS_ETC_HOSTS_DNSMASQ="{tmp}/hosts_dm"
export FSS_TMP_CHNLIST_FILE="{tmp}/chn"
export FSS_TMP_GFWLIST_FILE="{tmp}/gfw"
export FSS_TMP_WHITELIST_FILE="{tmp}/wl"
export FSS_TMP_BLACKLIST_FILE="{tmp}/bl"
export FSS_SHUNT_DNS_IPV6_FILE="{tmp}/v6.rules"
export FSS_SHUNT_DNS_READY_FILE="{tmp}/shunt_dns_ready"
export FSS_IPV6_RUNTIME_STATE_FILE="{tmp}/ipv6_state"
export FIREWALL_PROFILE="{tmp}/fw_profile"
EVENTS="{events}"
ECHO_LOG="{echo_log}"

ss_basic_status="1"
ss_basic_mode="2"
ss_basic_type="4"
ssconf_basic_node="1"
ss_basic_dns_plan="2"
ss_basic_dns_serverx="0"
ss_basic_smrt="2"
ss_basic_proxy_ipv6="0"
FSS_IPV6_RUNTIME_MODE="disabled"
FSS_SHUNT_DNS_FILTER_ACTIVE="0"
WAN_IPADDR="203.0.113.1"

echo_date() {{ printf '%s\\n' "$*" >> "${{ECHO_LOG}}"; }}
set_default() {{ eval "[ -n \\"\\${{$1:-}}\\" ] || $1=\\"$2\\""; }}
get_runtime_proxy_mode() {{ echo "${{ss_basic_mode}}"; }}
detect_ipv6_runtime_mode() {{ return 0; }}
fss_base_load_current_node_env() {{ return 0; }}
refresh_runtime_context() {{ return 0; }}
init_protocol_config_paths() {{ return 0; }}
init_current_node_server_state() {{ return 0; }}
preflight_ipv6_runtime_state() {{ return 0; }}
stop_ipv6_delayed_recovery() {{ return 0; }}
shunt_hot_restart_eligible() {{ return 1; }}
ss_pre_stop() {{ return 0; }}
stop_status() {{ return 0; }}
remove_ss_trigger_job() {{ return 0; }}
remove_ss_reboot_job() {{ return 0; }}
kill_cron_job() {{ return 0; }}
prepare_system() {{ return 0; }}
resolv_server_ip() {{ return 0; }}
add_current_server_ip_to_ignlist() {{ return 0; }}
load_module() {{ return 0; }}
creat_ipset() {{ return 0; }}
create_dnsmasq_conf() {{ return 0; }}
add_white_black() {{ return 0; }}
creat_vless_json() {{ return 0; }}
should_bootstrap_dns_before_proxy() {{ return 1; }}
restart_dnsmasq() {{ printf 'RESTART_DNSMASQ\\n' >> "${{EVENTS}}"; }}
prepare_shunt_ipv6_dns_filter() {{ return 0; }}
fss_require_base_dns() {{ return 0; }}
proxy_core_supports_udp_dns_relay() {{ return 0; }}
proxy_core_supports_udp() {{ return 0; }}
start_smartdns() {{ printf 'START_SMARTDNS\\n' >> "${{EVENTS}}"; printf 'bind [::]:7913\\n' > "${{FSS_SMARTDNS_CONF_FILE}}"; }}
start_shunt_ipv6_dns_filter() {{ return 0; }}
kill_process() {{ printf 'KILL_PROCESS\\n' >> "${{EVENTS}}"; }}
kill_proxy_only() {{ printf 'KILL_PROXY_ONLY\\n' >> "${{EVENTS}}"; }}
stop_dns_process() {{ printf 'STOP_DNS_PROCESS\\n' >> "${{EVENTS}}"; }}
start_xray() {{ printf 'START_XRAY\\n' >> "${{EVENTS}}"; }}
get_proxy_server_ip() {{ return 0; }}
install_fail_closed_guard() {{ return 0; }}
reconcile_fail_closed_ipsets() {{ return 0; }}
flush_iptables() {{ return 0; }}
load_iptables() {{ return 0; }}
verify_proxy_ingress_rules() {{ return 0; }}
remove_fail_closed_guard() {{ return 0; }}
record_running_status() {{ return 0; }}
publish_ipv6_runtime_state() {{ return 0; }}
write_cron_job() {{ return 0; }}
start_status() {{ return 0; }}
ss_post_start() {{ return 0; }}
pidof() {{ echo "9999"; }}
detect_running_status3() {{ return 0; }}
dbus() {{ :; }}
{fn_code}

# Seed valid Xray + airport_dns fingerprints (bound to live PID 9999)
fss_fp_publish xray "$(fss_fp_xray_input_sig "${{XRAY_RUNTIME_CONF}}")"
fss_fp_publish xray_json "$(fss_fp_file_sig "${{XRAY_RUNTIME_CONF}}")"
fss_fp_publish xray_proc_id "$(fss_fp_proc_identity 9999)"
fss_fp_publish airport_dns "$(fss_fp_airport_dns_sig 2)"
fss_fp_publish airport_dns_conf "$(fss_fp_file_sig "${{FSS_SMARTDNS_CONF_FILE}}")"

# Case 1: Only Xray reuse ON -> skip kill_process & start_xray, MUST still call stop_dns_process before start_smartdns
printf '=== CASE1 ===\\n' >> "${{EVENTS}}"
ss_basic_fp_reuse_xray="1"
ss_basic_fp_reuse_airport_dns="0"
apply_ss "" "" ""

# Case 2: Only airport_dns reuse ON -> re-seed valid DNS fp (since Case 1 ran with DNS reuse OFF & cleared it);
# skip kill_process & start_smartdns, MUST call kill_proxy_only ONCE before start_xray
printf '=== CASE2 ===\\n' >> "${{EVENTS}}"
fss_fp_publish airport_dns "$(fss_fp_airport_dns_sig 2)"
fss_fp_publish airport_dns_conf "$(fss_fp_file_sig "${{FSS_SMARTDNS_CONF_FILE}}")"
ss_basic_fp_reuse_xray="0"
ss_basic_fp_reuse_airport_dns="1"
apply_ss "" "" ""

# Case 3: force_xray_process_restart=1 -> disables deferred kill & forces kill_process + start_xray
printf '=== CASE3 ===\\n' >> "${{EVENTS}}"
ss_basic_fp_reuse_xray="1"
ss_basic_fp_reuse_airport_dns="1"
apply_ss "" "1"
"""
            res = subprocess.run(["bash", "-c", base_script], capture_output=True, text=True, timeout=20)
            self.assertEqual(res.returncode, 0, res.stderr)
            ev = events.read_text(encoding="utf-8")

            def section(n: int) -> str:
                m = re.search(rf"=== CASE{n} ===\n(.*?)(?==== CASE|\Z)", ev, re.S)
                self.assertIsNotNone(m, f"Missing CASE{n} in:\n{ev}")
                return m.group(1)

            c1 = section(1)
            self.assertNotIn("KILL_PROCESS", c1)
            self.assertNotIn("START_XRAY", c1)
            self.assertIn("STOP_DNS_PROCESS", c1)
            self.assertIn("START_SMARTDNS", c1)

            c2 = section(2)
            self.assertNotIn("KILL_PROCESS", c2)
            self.assertEqual(c2.count("KILL_PROXY_ONLY"), 1, c2)
            self.assertIn("START_XRAY", c2)
            self.assertNotIn("START_SMARTDNS", c2)

            c3 = section(3)
            self.assertIn("KILL_PROCESS", c3)
            self.assertIn("START_XRAY", c3)

    def test_kill_used_port_preserves_reusable_xray_and_dns_and_ss_tls_obfs_avoids_defer_kill(self):
        """67-C round-2 P1: kill_used_port respects skip flags (still kills rogue); SS+TLS obfs avoids deferred kill."""
        kill_used_code = extract_shell_functions(SS_BASE_PATH, ["kill_used_port"])
        apply_code = extract_shell_functions(SSCONFIG_PATH, FP_CORE_FNS + ["apply_ss"])
        with tempfile.TemporaryDirectory(prefix="fss_67c_kup_") as td:
            tmp = Path(td)
            proc_root = tmp / "proc"
            for pid, comm in (("101", "xray"), ("102", "smartdns"), ("103", "fss-dns-filter"), ("104", "rogue_bin")):
                d = proc_root / pid
                d.mkdir(parents=True)
                (d / "comm").write_text(comm + "\n", encoding="utf-8")
            killed = tmp / "killed.log"
            script1 = f"""
export FSS_PROC_ROOT="{proc_root}"
KILLED="{killed}"
SMARTDNS_RELAY_PORT_BASE="1055"
SMARTDNS_RELAY_PORT_MAX="1055"
FSS_SKIP_XRAY_PORT_CLEANUP="1"
FSS_SKIP_DNS_PORT_CLEANUP="1"
echo_date() {{ :; }}
netstat() {{
    printf 'tcp 0 0 0.0.0.0:3333 0.0.0.0:* LISTEN 101/xray\\n'
    printf 'udp 0 0 :::7913 :::* 102/smartdns\\n'
    printf 'tcp 0 0 :::7913 :::* LISTEN 103/fss-dns-filter\\n'
    printf 'tcp 0 0 0.0.0.0:23456 0.0.0.0:* LISTEN 104/rogue_bin\\n'
}}
fss_port_owner_pids() {{
    case "$1" in
    3333) echo "101" ;;
    7913) echo "102 103" ;;
    23456) echo "104" ;;
    esac
}}
kill() {{ printf 'KILL:%s\\n' "$*" >> "${{KILLED}}"; }}
{kill_used_code}
kill_used_port
"""
            r1 = subprocess.run(["bash", "-c", script1], capture_output=True, text=True, timeout=15)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            klog = killed.read_text(encoding="utf-8")
            self.assertNotIn("101", klog, "xray must be preserved when FSS_SKIP_XRAY_PORT_CLEANUP=1")
            self.assertNotIn("102", klog, "smartdns must be preserved when FSS_SKIP_DNS_PORT_CLEANUP=1")
            self.assertNotIn("103", klog, "fss-dns-filter must be preserved when FSS_SKIP_DNS_PORT_CLEANUP=1")
            self.assertIn("KILL:-9 104", klog, "rogue process on conflicting port must still be killed")

            # Verify SS+TLS obfs does NOT defer kill (so kill_proxy_only never kills obfs-local spawned by creat_xray_ss_json)
            events = tmp / "obfs_events.log"
            script2 = f"""
export FSS_FP_DIR="{tmp}/fp"
export XRAY_RUNTIME_CONF="{tmp}/xray.json"
export FSS_SHUNT_DNS_READY_FILE="{tmp}/dns_ready"
export FSS_IPV6_RUNTIME_STATE_FILE="{tmp}/v6_state"
export FIREWALL_PROFILE="{tmp}/fw_prof"
EVENTS="{events}"
ss_basic_status="1"
ss_basic_mode="2"
ss_basic_type="0"
ss_basic_ss_obfs="tls"
ss_basic_fp_reuse_xray="1"
ss_basic_fp_reuse_airport_dns="1"
echo_date() {{ :; }}
fss_base_load_current_node_env() {{ return 0; }}
refresh_runtime_context() {{ return 0; }}
preflight_ipv6_runtime_state() {{ return 0; }}
stop_ipv6_delayed_recovery() {{ return 0; }}
shunt_hot_restart_eligible() {{ return 1; }}
ss_pre_stop() {{ return 0; }}
stop_status() {{ return 0; }}
remove_ss_trigger_job() {{ return 0; }}
remove_ss_reboot_job() {{ return 0; }}
kill_cron_job() {{ return 0; }}
prepare_system() {{ printf 'PREP:X=%s:D=%s\\n' "${{FSS_SKIP_XRAY_PORT_CLEANUP:-0}}" "${{FSS_SKIP_DNS_PORT_CLEANUP:-0}}" >> "${{EVENTS}}"; }}
resolv_server_ip() {{ return 0; }}
add_current_server_ip_to_ignlist() {{ return 0; }}
load_module() {{ return 0; }}
creat_ipset() {{ return 0; }}
create_dnsmasq_conf() {{ return 0; }}
add_white_black() {{ return 0; }}
creat_xray_ss_json() {{ printf 'CREAT_SS_OBFS\\n' >> "${{EVENTS}}"; }}
should_bootstrap_dns_before_proxy() {{ return 1; }}
restart_dnsmasq() {{ return 0; }}
start_dns_x() {{ return 0; }}
kill_process() {{ printf 'KILL_PROCESS\\n' >> "${{EVENTS}}"; }}
kill_proxy_only() {{ printf 'KILL_PROXY_ONLY\\n' >> "${{EVENTS}}"; }}
start_xray() {{ printf 'START_XRAY\\n' >> "${{EVENTS}}"; }}
get_proxy_server_ip() {{ return 0; }}
install_fail_closed_guard() {{ return 0; }}
reconcile_fail_closed_ipsets() {{ return 0; }}
flush_iptables() {{ return 0; }}
load_iptables() {{ return 0; }}
verify_proxy_ingress_rules() {{ return 0; }}
remove_fail_closed_guard() {{ return 0; }}
record_running_status() {{ return 0; }}
publish_ipv6_runtime_state() {{ return 0; }}
write_cron_job() {{ return 0; }}
start_status() {{ return 0; }}
ss_post_start() {{ return 0; }}
dbus() {{ :; }}
{apply_code}
apply_ss "" ""
"""
            r2 = subprocess.run(["bash", "-c", script2], capture_output=True, text=True, timeout=15)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            ev2 = events.read_text(encoding="utf-8").splitlines()
            self.assertIn("KILL_PROCESS", ev2)
            self.assertNotIn("KILL_PROXY_ONLY", ev2)
            self.assertLess(ev2.index("KILL_PROCESS"), ev2.index("CREAT_SS_OBFS"))
            self.assertIn("PREP:X=0:D=0", ev2)

    def test_p1_p2_dnsmasq_failure_ipset_propagation_xray_aba_pid_swap_and_internet6(self):
        """67-C review P1/P2: dnsmasq failure return, creat_ipset propagation, Xray A->B(off)->A(on) & PID swap, INTERNET6 AAAA flip."""
        fn_code = extract_shell_functions(
            SSCONFIG_PATH,
            FP_CORE_FNS + ["restart_dnsmasq", "start_xray", "start_dns_x", "apply_ss"],
        )
        with tempfile.TemporaryDirectory(prefix="fss_67c_rev_") as td:
            tmp = Path(td)
            fp_dir = tmp / "fp"

            # 1) P1-C1: restart_dnsmasq MUST propagate detect_running_status failure for BOTH reuse=0 and reuse=1
            for flag in ("0", "1"):
                with self.subTest(dnsmasq_reuse=flag):
                    script_dm = f"""
export FSS_FP_DIR="{fp_dir}_dm_{flag}"
export FSS_ETC_RESOLV_CONF="{tmp}/resolv_{flag}"
printf 'nameserver 127.0.0.1\\n' > "{tmp}/resolv_{flag}"
ss_basic_fp_reuse_dnsmasq="{flag}"
echo_date() {{ :; }}
nvram() {{ echo 1; }}
service() {{ :; }}
detect_running_status() {{ return 1; }}
{fn_code}
restart_dnsmasq
"""
                    r = subprocess.run(["bash", "-c", script_dm], capture_output=True, text=True, timeout=15)
                    self.assertNotEqual(r.returncode, 0, f"restart_dnsmasq must return non-zero on failure (flag={flag})")

            # 2) P1-C2: apply_ss MUST fail non-zero and NOT record_running_status when creat_ipset returns 1
            for flag in ("0", "1"):
                with self.subTest(ipset_reuse=flag):
                    pub_mark = tmp / f"pub_{flag}"
                    script_ip = f"""
export FSS_FP_DIR="{fp_dir}_ip_{flag}"
export FSS_SHUNT_DNS_READY_FILE="{tmp}/dns_r_{flag}"
export FSS_IPV6_RUNTIME_STATE_FILE="{tmp}/v6_s_{flag}"
ss_basic_status="1"
ss_basic_mode="2"
ss_basic_type="4"
ss_basic_fp_reuse_chnroute="{flag}"
echo_date() {{ :; }}
fss_base_load_current_node_env() {{ return 0; }}
refresh_runtime_context() {{ return 0; }}
preflight_ipv6_runtime_state() {{ return 0; }}
stop_ipv6_delayed_recovery() {{ return 0; }}
shunt_hot_restart_eligible() {{ return 1; }}
ss_pre_stop() {{ return 0; }}
stop_status() {{ return 0; }}
kill_process() {{ return 0; }}
remove_ss_trigger_job() {{ return 0; }}
remove_ss_reboot_job() {{ return 0; }}
kill_cron_job() {{ return 0; }}
prepare_system() {{ return 0; }}
resolv_server_ip() {{ return 0; }}
add_current_server_ip_to_ignlist() {{ return 0; }}
load_module() {{ return 0; }}
creat_ipset() {{ return 1; }}
record_running_status() {{ touch "{pub_mark}"; return 0; }}
{fn_code}
apply_ss "" ""
"""
                    r = subprocess.run(["bash", "-c", script_ip], capture_output=True, text=True, timeout=15)
                    self.assertNotEqual(r.returncode, 0, f"apply_ss must fail when creat_ipset fails (flag={flag})")
                    self.assertFalse(pub_mark.exists(), f"apply_ss must not publish running status on creat_ipset failure (flag={flag})")

            # 3) P1-C3: Xray A (reuse=1) -> B (reuse=0) -> A (reuse=1) MUST restart Xray to A; PID swap MUST restart
            xray_json = tmp / "xray.json"
            running_cfg = tmp / "running_cfg.txt"
            start_cnt = tmp / "starts.log"
            pid_file = tmp / "xray.pid"
            proc_root = tmp / "proc"
            proc_root.mkdir()
            script_aba = f"""
export FSS_FP_DIR="{fp_dir}_aba"
export XRAY_RUNTIME_CONF="{xray_json}"
export FSS_PROC_ROOT="{proc_root}"
export FSS_SHUNT_DNS_READY_FILE="{tmp}/aba_ready"
export FSS_IPV6_RUNTIME_STATE_FILE="{tmp}/aba_v6"
export FIREWALL_PROFILE="{tmp}/aba_fw"
ss_basic_status="1"
ss_basic_mode="2"
ss_basic_type="4"
ss_basic_proxy_ipv6="0"
FSS_IPV6_RUNTIME_MODE="disabled"
NEXT_PID="1000"
echo_date() {{ :; }}
fss_base_load_current_node_env() {{ return 0; }}
refresh_runtime_context() {{ return 0; }}
preflight_ipv6_runtime_state() {{ return 0; }}
stop_ipv6_delayed_recovery() {{ return 0; }}
shunt_hot_restart_eligible() {{ return 1; }}
ss_pre_stop() {{ return 0; }}
stop_status() {{ return 0; }}
kill_process() {{ rm -f "{pid_file}"; fss_fp_clear_xray; }}
kill_proxy_only() {{ rm -f "{pid_file}"; fss_fp_clear_xray; }}
remove_ss_trigger_job() {{ return 0; }}
remove_ss_reboot_job() {{ return 0; }}
kill_cron_job() {{ return 0; }}
prepare_system() {{ return 0; }}
resolv_server_ip() {{ return 0; }}
add_current_server_ip_to_ignlist() {{ return 0; }}
load_module() {{ return 0; }}
creat_ipset() {{ return 0; }}
create_dnsmasq_conf() {{ return 0; }}
add_white_black() {{ return 0; }}
creat_vless_json() {{ printf '{{"node":"%s"}}\\n' "${{ssconf_basic_node}}" > "${{XRAY_RUNTIME_CONF}}"; }}
should_bootstrap_dns_before_proxy() {{ return 1; }}
restart_dnsmasq() {{ return 0; }}
start_dns_x() {{ return 0; }}
get_proxy_server_ip() {{ return 0; }}
install_fail_closed_guard() {{ return 0; }}
reconcile_fail_closed_ipsets() {{ return 0; }}
flush_iptables() {{ return 0; }}
load_iptables() {{ return 0; }}
verify_proxy_ingress_rules() {{ return 0; }}
remove_fail_closed_guard() {{ return 0; }}
record_running_status() {{ return 0; }}
publish_ipv6_runtime_state() {{ return 0; }}
write_cron_job() {{ return 0; }}
start_status() {{ return 0; }}
ss_post_start() {{ return 0; }}
fss_xray_gomemlimit() {{ echo "96MiB"; }}
get_runtime_proxy_mode() {{ echo "2"; }}
dbus() {{ :; }}
pidof() {{ [ "$1" = "xray" ] && [ -s "{pid_file}" ] && cat "{pid_file}"; }}
detect_running_status3() {{ [ -s "{pid_file}" ]; }}
run_bg() {{
    NEXT_PID=$((NEXT_PID + 1))
    printf '%s\\n' "${{NEXT_PID}}" > "{pid_file}"
    mkdir -p "{proc_root}/${{NEXT_PID}}"
    printf '%s (xray) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %s 0 0\\n' "${{NEXT_PID}}" "${{NEXT_PID}}" > "{proc_root}/${{NEXT_PID}}/stat"
    printf 'xray -c %s' "${{XRAY_RUNTIME_CONF}}" > "{proc_root}/${{NEXT_PID}}/cmdline"
    cp -f "${{XRAY_RUNTIME_CONF}}" "{running_cfg}"
    printf 'START:%s:%s\\n' "${{NEXT_PID}}" "$(cat "${{XRAY_RUNTIME_CONF}}")" >> "{start_cnt}"
}}
{fn_code}

# Round 1: Node A with reuse ON -> starts Xray with node A
ssconf_basic_node="nodeA"
ss_basic_fp_reuse_xray="1"
apply_ss "" "" || exit 10

# Round 2: Node B with reuse OFF -> starts Xray with node B and invalidates old fingerprint
ssconf_basic_node="nodeB"
ss_basic_fp_reuse_xray="0"
apply_ss "" "" || exit 11
grep -Fq '"node":"nodeB"' "{running_cfg}" || exit 12

# Round 3: Back to Node A with reuse ON -> MUST NOT reuse node B process; MUST restart to node A!
ssconf_basic_node="nodeA"
ss_basic_fp_reuse_xray="1"
apply_ss "" "" || exit 13
grep -Fq '"node":"nodeA"' "{running_cfg}" || exit 14

# Round 4: Identical Node A with same PID -> hits reuse (no new start)
apply_ss "" "" || exit 15

# Round 5: External process replaces Xray on same port with new PID 7777 -> MUST detect PID drift & restart!
printf '7777\\n' > "{pid_file}"
mkdir -p "{proc_root}/7777"
printf '7777 (xray) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 7777 0 0\\n' > "{proc_root}/7777/stat"
apply_ss "" "" || exit 16
"""
            r_aba = subprocess.run(["bash", "-c", script_aba], capture_output=True, text=True, timeout=20)
            self.assertEqual(r_aba.returncode, 0, f"rc={r_aba.returncode} stderr={r_aba.stderr}")
            starts = start_cnt.read_text(encoding="utf-8").splitlines()
            # Rounds 1, 2, 3, 5 must start (4 total); Round 4 reused!
            self.assertEqual(len(starts), 4, f"Expected 4 Xray starts (R1,R2,R3,R5), got:\n{starts}")
            self.assertIn('"node":"nodeA"', starts[0])
            self.assertIn('"node":"nodeB"', starts[1])
            self.assertIn('"node":"nodeA"', starts[2])
            self.assertIn('"node":"nodeA"', starts[3])

            # 4) P2-C5: INTERNET6 0 <-> 1 flip changes airport_dns signature even when proxy_ipv6=0 & mode=off
            script_v6 = f"""
export FSS_FP_DIR="{fp_dir}_v6"
export FSS_NODE_DOMAINS_FILE="{tmp}/nd_v6"
export FSS_SMARTDNS_NOIPSET_FILE="{tmp}/noip_v6"
export FSS_ETC_HOSTS="{tmp}/h_v6"
export FSS_ETC_HOSTS_DNSMASQ="{tmp}/hd_v6"
export FSS_TMP_CHNLIST_FILE="{tmp}/chn_v6"
export FSS_TMP_GFWLIST_FILE="{tmp}/gfw_v6"
export FSS_TMP_WHITELIST_FILE="{tmp}/wl_v6"
export FSS_TMP_BLACKLIST_FILE="{tmp}/bl_v6"
export FSS_SHUNT_DNS_IPV6_FILE="{tmp}/sv6"
export FSS_DNS_RULES_DIR="{tmp}"
export FSS_SHUNT_RUNTIME_PROXY_DOMAINS_FILE="{tmp}/sp_v6"
ss_basic_proxy_ipv6="0"
FSS_IPV6_RUNTIME_MODE="off"
{fn_code}
INTERNET6="0"
s0="$(fss_fp_airport_dns_sig 1)" || exit 20
INTERNET6="1"
s1="$(fss_fp_airport_dns_sig 1)" || exit 21
INTERNET6="0"
s2="$(fss_fp_airport_dns_sig 1)" || exit 22
[ -n "${{s0}}" ] && [ -n "${{s1}}" ] || exit 23
[ "${{s0}}" != "${{s1}}" ] || exit 24
[ "${{s0}}" = "${{s2}}" ] || exit 25
"""
            r_v6 = subprocess.run(["bash", "-c", script_v6], capture_output=True, text=True, timeout=15)
            self.assertEqual(r_v6.returncode, 0, f"rc={r_v6.returncode} stderr={r_v6.stderr}")

    def test_round3_review_regressions_ipset_stage_dnsmasq_svc_shunt_port_and_blocklist(self):
        """67-C Round-3: staged ipset input check, dnsmasq service/listener errors, mode-7 shunt port check, block_list.txt sig."""
        fn_code = extract_shell_functions(
            SSCONFIG_PATH,
            FP_CORE_FNS + ["creat_ipset", "restart_dnsmasq", "shunt_hot_restart_eligible", "shunt_configs_equivalent", "apply_ss"],
        )
        with tempfile.TemporaryDirectory(prefix="fss_67c_r3_") as td:
            tmp = Path(td)

            # 1) P1-3: creat_ipset stages input before ipset -R; partial sed failure or missing file MUST fail & preserve live set
            ipset_script = f"""
export FSS_FP_DIR="{tmp}/fp_ipset"
export FSS_RULES_JSON_FILE="{tmp}/rules.json.js"
export FSS_CHNROUTE4_FILE="{tmp}/chn4.txt"
export FSS_CHNROUTE6_FILE="{tmp}/chn6.txt"
printf '{{}}\\n' > "${{FSS_RULES_JSON_FILE}}"
printf '1.0.1.0/24\\n114.0.0.0/8\\n' > "${{FSS_CHNROUTE4_FILE}}"
printf '2400:3200::/32\\n' > "${{FSS_CHNROUTE6_FILE}}"
IPSET_CALLS=0
SETS_DIR="{tmp}/sets"
mkdir -p "${{SETS_DIR}}"
echo_date() {{ :; }}
ipset() {{
    if [ "$1" = "-R" ]; then
        IPSET_CALLS=$((IPSET_CALLS + 1))
        local line="" cur=""
        while IFS= read -r line; do
            case "${{line}}" in
            create\\ chnroute_tmp*) : > "${{SETS_DIR}}/chnroute_tmp" ;;
            create\\ chnroute6_tmp*) : > "${{SETS_DIR}}/chnroute6_tmp" ;;
            flush\\ chnroute_tmp) : > "${{SETS_DIR}}/chnroute_tmp" ;;
            flush\\ chnroute6_tmp) : > "${{SETS_DIR}}/chnroute6_tmp" ;;
            add\\ chnroute_tmp\\ *) printf '%s\\n' "${{line#add chnroute_tmp }}" >> "${{SETS_DIR}}/chnroute_tmp" ;;
            add\\ chnroute6_tmp\\ *) printf '%s\\n' "${{line#add chnroute6_tmp }}" >> "${{SETS_DIR}}/chnroute6_tmp" ;;
            swap\\ chnroute\\ chnroute_tmp) mv -f "${{SETS_DIR}}/chnroute_tmp" "${{SETS_DIR}}/chnroute" ;;
            swap\\ chnroute6\\ chnroute6_tmp) mv -f "${{SETS_DIR}}/chnroute6_tmp" "${{SETS_DIR}}/chnroute6" ;;
            esac
        done
        return 0
    fi
    if [ "$1" = "list" ] && [ "$2" = "-t" ]; then
        local s="$3" fam="inet"
        [ "$s" = "chnroute6" ] && fam="inet6"
        [ -f "${{SETS_DIR}}/$s" ] || return 1
        local n="$(wc -l < "${{SETS_DIR}}/$s" | tr -d ' ')"
        printf 'Name: %s\\nType: hash:net\\nHeader: family %s\\nNumber of entries: %s\\n' "$s" "$fam" "$n"
        return 0
    fi
    if [ "$1" = "save" ]; then
        local s="$2"
        [ -f "${{SETS_DIR}}/$s" ] || return 1
        awk -v s="$s" '{{print "add", s, $0}}' "${{SETS_DIR}}/$s"
        return 0
    fi
    return 0
}}
{fn_code}
ss_basic_mode=2
ss_basic_fp_reuse_chnroute=1
creat_ipset || exit 10
[ "$(wc -l < "${{SETS_DIR}}/chnroute" | tr -d ' ')" = "2" ] || exit 11

# Modify chn4 and inject partial sed failure -> MUST return 1, keep 2 entries intact, and NOT publish new fingerprint
printf '223.5.5.0/24\\n' >> "${{FSS_CHNROUTE4_FILE}}"
sed() {{
    if [ "$3" = "${{FSS_CHNROUTE4_FILE}}" ]; then
        head -n 1 "$3" | /usr/bin/sed "$1" "$2"
        return 1
    fi
    /usr/bin/sed "$@"
}}
creat_ipset && exit 12
unset -f sed
[ "$(wc -l < "${{SETS_DIR}}/chnroute" | tr -d ' ')" = "2" ] || exit 13
[ -z "$(fss_fp_read chnroute 2>/dev/null)" ] || exit 14

# Retry with healthy sed -> MUST rebuild all 3 entries and publish
creat_ipset || exit 15
[ "$(wc -l < "${{SETS_DIR}}/chnroute" | tr -d ' ')" = "3" ] || exit 16

# Missing input with reuse=0 -> MUST fail and preserve existing 3 entries (no empty swap)
FSS_CHNROUTE4_FILE="{tmp}/absent.txt"
ss_basic_fp_reuse_chnroute=0
creat_ipset && exit 17
[ "$(wc -l < "${{SETS_DIR}}/chnroute" | tr -d ' ')" = "3" ] || exit 18
"""
            r1 = subprocess.run(["bash", "-c", ipset_script], capture_output=True, text=True, timeout=20)
            self.assertEqual(r1.returncode, 0, f"ipset stage test failed rc={r1.returncode} stderr={r1.stderr}")

            # 2) P1-4: restart_dnsmasq MUST fail & clear fp on service failure OR dead UDP 53 listener
            dm_script = f"""
export FSS_FP_DIR="{tmp}/fp_dm"
export FSS_ETC_RESOLV_CONF="{tmp}/resolv.conf"
export FSS_DNSMASQ_POSTCONF_LINK="{tmp}/dnsmasq.postconf"
export FSS_DNSMASQ_CONF_DIR="{tmp}/dnsmasq.d"
export FSS_DNSMASQ_CUSTOM_CONF="{tmp}/custom.conf"
export FSS_ETC_HOSTS="{tmp}/hosts"
export FSS_ETC_HOSTS_DNSMASQ="{tmp}/hosts.dm"
mkdir -p "${{FSS_DNSMASQ_CONF_DIR}}"
printf 'nameserver 127.0.0.1\\n' > "${{FSS_ETC_RESOLV_CONF}}"
printf '#!/bin/sh\\n' > "${{FSS_DNSMASQ_POSTCONF_LINK}}"
printf 'address=/a.test/1.2.3.4\\n' > "${{FSS_DNSMASQ_CUSTOM_CONF}}"
: > "${{FSS_ETC_HOSTS}}"
: > "${{FSS_ETC_HOSTS_DNSMASQ}}"
ss_basic_fp_reuse_dnsmasq=1
ss_basic_dns_serverx=0
DM_PORT53=1
FAIL_SVC=0
FSS_DNSMASQ_WAIT_TRIES=3
usleep() {{ :; }}
echo_date() {{ :; }}
nvram() {{ echo 1; }}
pidof() {{ [ "$1" = "dnsmasq" ] && echo 1234; }}
detect_running_status() {{ return 0; }}
detect_running_status3() {{ [ "$1" = "dnsmasq" ] && [ "$2" = "53" ] && [ "${{DM_PORT53}}" = "1" ]; }}
service() {{
    [ "${{FAIL_SVC}}" = "1" ] && return 1
    cp "${{FSS_DNSMASQ_CUSTOM_CONF}}" "${{FSS_DNSMASQ_CUSTOM_CONF}}.live"
}}
{fn_code}
# Phase A: healthy -> succeeds & publishes
restart_dnsmasq || exit 20
[ -n "$(fss_fp_read dnsmasq_main)" ] || exit 21
# Phase B: config changes & service fails -> MUST fail & clear fp (NOT publish new sig!)
FAIL_SVC=1
printf 'address=/b.test/5.6.7.8\\n' > "${{FSS_DNSMASQ_CUSTOM_CONF}}"
restart_dnsmasq && exit 22
[ -z "$(fss_fp_read dnsmasq_main 2>/dev/null)" ] || exit 23
grep -Fq 'a.test' "${{FSS_DNSMASQ_CUSTOM_CONF}}.live" || exit 24
# Phase C: retry healthy -> rebuilds & syncs live
FAIL_SVC=0
restart_dnsmasq || exit 25
grep -Fq 'b.test' "${{FSS_DNSMASQ_CUSTOM_CONF}}.live" || exit 26
# Phase D: UDP 53 listener dead after restart -> MUST fail & clear fp
DM_PORT53=0
restart_dnsmasq && exit 27
[ -z "$(fss_fp_read dnsmasq_main 2>/dev/null)" ] || exit 28
# Phase E: Async rc restart race (first 2 checks empty pidof, 3rd check ready + updated conf) -> MUST succeed & hash post-ready conf!
DM_PORT53=1
DM_TICKS_FILE="{tmp}/dm_race_ticks"
printf '0\\n' > "${{DM_TICKS_FILE}}"
export FSS_DNSMASQ_MAIN_CONF="{tmp}/dnsmasq.conf"
printf 'old-conf\\n' > "${{FSS_DNSMASQ_MAIN_CONF}}"
pidof() {{
    [ "$1" = "dnsmasq" ] || return 1
    local _t="$(cat "${{DM_TICKS_FILE}}" 2>/dev/null || echo 0)"
    _t=$((_t + 1))
    printf '%s\\n' "${{_t}}" > "${{DM_TICKS_FILE}}"
    if [ "${{_t}}" -le 2 ]; then
        return 1
    fi
    printf 'new-conf-after-rc\\n' > "${{FSS_DNSMASQ_MAIN_CONF}}"
    echo 1235
}}
FSS_DNSMASQ_WAIT_TRIES=5
restart_dnsmasq || exit 29
[ "$(fss_fp_read dnsmasq_main)" = "$(fss_fp_dnsmasq_main_sig)" ] || exit 30
grep -Fq 'new-conf-after-rc' "${{FSS_DNSMASQ_MAIN_CONF}}" || exit 31
"""
            r2 = subprocess.run(["bash", "-c", dm_script], capture_output=True, text=True, timeout=20)
            self.assertEqual(r2.returncode, 0, f"dnsmasq fail test failed rc={r2.returncode} stderr={r2.stderr}")

            # 3) P1-5: Mode 7 shunt_hot_reload=1 with dead port 3333 MUST fall back & actually call start_xray
            shunt_fn = extract_shell_functions(
                SSCONFIG_PATH,
                FP_CORE_FNS + ["shunt_hot_restart_eligible", "shunt_configs_equivalent", "apply_ss"],
            ).replace("/koolshare/ss/xray.json", "${XRAY_RUNTIME_CONF}").replace(
                "/koolshare/scripts/ss_shunt_hot_reload.sh", "${FSS_HOT_SH}"
            ).replace("/tmp/fss_shunt_prev_xray.json.", "${FSS_FP_DIR}/prev_xray.")
            shunt_script = f"""
export FSS_FP_DIR="{tmp}/fp_shunt"
export XRAY_RUNTIME_CONF="{tmp}/xray.json"
export FSS_HOT_SH="{tmp}/hot.sh"
export FSS_PROC_ROOT="{tmp}/proc"
export FSS_IPV6_RUNTIME_STATE_FILE="{tmp}/v6state"
export FSS_SHUNT_DNS_READY_FILE="{tmp}/dnsready"
export FSS_LAST_WAN_IP_FILE="{tmp}/wanip"
mkdir -p "${{FSS_FP_DIR}}" "${{FSS_PROC_ROOT}}/9999"
printf '{{"inbounds":[]}}\\n' > "${{XRAY_RUNTIME_CONF}}"
printf '#!/bin/sh\\nexit 0\\n' > "${{FSS_HOT_SH}}"
chmod 700 "${{FSS_HOT_SH}}"
printf '9999 (xray) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 11111 0 0\\n' > "${{FSS_PROC_ROOT}}/9999/stat"
printf 'xray run -c conf' > "${{FSS_PROC_ROOT}}/9999/cmdline"
EVENTS="{tmp}/shunt_events.log"
ss_basic_mode=7
ss_basic_status=1
ss_basic_shunt_hot_reload=1
ss_basic_fp_reuse_xray=1
ss_basic_fp_reuse_airport_dns=0
ss_basic_proxy_ipv6=0
ssconf_basic_node=1
XRAY_3333_OK=0
echo_date() {{ :; }}
dbus() {{ :; }}
pidof() {{ [ "$1" = "xray" ] && echo 9999; }}
detect_running_status3() {{ [ "$2" != "3333" ] || [ "${{XRAY_3333_OK}}" = "1" ]; }}
fss_base_load_current_node_env() {{ :; }}
refresh_runtime_context() {{ :; }}
preflight_ipv6_runtime_state() {{ return 0; }}
ipv6_rule_policy_requires_restart() {{ return 1; }}
read_ipv6_runtime_state() {{ FSS_IPV6_STATE_NODE_IPV4_ONLY=0; }}
ss_pre_stop() {{ :; }}
stop_status() {{ :; }}
kill_process() {{ printf 'KILL_PROCESS\\n' >> "${{EVENTS}}"; }}
kill_proxy_only() {{ printf 'KILL_PROXY\\n' >> "${{EVENTS}}"; }}
remove_ss_trigger_job() {{ :; }}
remove_ss_reboot_job() {{ :; }}
kill_cron_job() {{ :; }}
prepare_system() {{ :; }}
resolv_server_ip() {{ :; }}
add_current_server_ip_to_ignlist() {{ :; }}
load_module() {{ :; }}
creat_ipset() {{ :; }}
create_dnsmasq_conf() {{ :; }}
add_white_black() {{ :; }}
creat_shunt_json() {{ :; }}
prepare_shunt_ipv6_ingress() {{ return 0; }}
should_bootstrap_dns_before_proxy() {{ return 1; }}
restart_dnsmasq() {{ :; }}
start_dns_x() {{ :; }}
start_xray() {{ printf 'START_XRAY\\n' >> "${{EVENTS}}"; XRAY_3333_OK=1; }}
get_proxy_server_ip() {{ :; }}
install_fail_closed_guard() {{ return 0; }}
reconcile_fail_closed_ipsets() {{ return 0; }}
flush_iptables() {{ :; }}
load_iptables() {{ return 0; }}
verify_proxy_ingress_rules() {{ return 0; }}
remove_fail_closed_guard() {{ return 0; }}
record_running_status() {{ return 0; }}
publish_ipv6_runtime_state() {{ return 0; }}
auto_start() {{ :; }}
write_cron_job() {{ :; }}
set_ss_reboot_job() {{ :; }}
write_numbers() {{ :; }}
finish_start() {{ :; }}
ss_post_start() {{ :; }}
check_status() {{ :; }}
close_in_five() {{ exit 1; }}
{shunt_fn}
fss_fp_publish xray "$(fss_fp_xray_input_sig "${{XRAY_RUNTIME_CONF}}")"
fss_fp_publish xray_json "$(fss_fp_file_sig "${{XRAY_RUNTIME_CONF}}")"
fss_fp_publish xray_proc_id "$(fss_fp_proc_identity 9999)"
apply_ss || exit 30
grep -Fxq 'START_XRAY' "${{EVENTS}}" || exit 31
"""
            r3 = subprocess.run(["bash", "-c", shunt_script], capture_output=True, text=True, timeout=20)
            self.assertEqual(r3.returncode, 0, f"shunt port check test failed rc={r3.returncode} stderr={r3.stderr}")

            # 4) P2-10: block_list.txt change invalidates fss_fp_airport_dns_sig
            blk_script = f"""
export FSS_FP_DIR="{tmp}/fp_blk"
export FSS_NODE_DOMAINS_FILE="{tmp}/nd_blk"
export FSS_SMARTDNS_NOIPSET_FILE="{tmp}/noip_blk"
export FSS_ETC_HOSTS="{tmp}/h_blk"
export FSS_ETC_HOSTS_DNSMASQ="{tmp}/hd_blk"
export FSS_TMP_CHNLIST_FILE="{tmp}/chn_blk"
export FSS_TMP_GFWLIST_FILE="{tmp}/gfw_blk"
export FSS_TMP_WHITELIST_FILE="{tmp}/wl_blk"
export FSS_TMP_BLACKLIST_FILE="{tmp}/bl_blk"
export FSS_SHUNT_DNS_IPV6_FILE="{tmp}/sv6_blk"
export FSS_DNS_RULES_DIR="{tmp}"
export FSS_SHUNT_RUNTIME_PROXY_DOMAINS_FILE="{tmp}/sp_blk"
export FSS_TMP_BLOCKLIST_FILE="{tmp}/block_list.txt"
export FSS_TMP_WHITELIST_IP_FILE="{tmp}/whitelist_ip.txt"
ss_basic_block_resov=1
{fn_code}
printf 'a.test\\n' > "${{FSS_TMP_BLOCKLIST_FILE}}"
s1="$(fss_fp_airport_dns_sig 1)" || exit 40
printf 'b.test\\n' > "${{FSS_TMP_BLOCKLIST_FILE}}"
s2="$(fss_fp_airport_dns_sig 1)" || exit 41
[ -n "${{s1}}" ] && [ -n "${{s2}}" ] && [ "${{s1}}" != "${{s2}}" ] || exit 42
"""
            r4 = subprocess.run(["bash", "-c", blk_script], capture_output=True, text=True, timeout=15)
            self.assertEqual(r4.returncode, 0, f"block_list sig test failed rc={r4.returncode} stderr={r4.stderr}")

            # 5) P2-1 (final audit): Mode 6 (回国模式) MUST still verify Xray port 3333 listener
            m6_script = f"""
ss_basic_mode=6
ss_basic_type=4
pidof() {{ [ "$1" = "xray" ] && echo 9999; }}
detect_running_status3() {{ [ "$2" != "3333" ]; }}
{fn_code}
fss_fp_xray_ports_ok && exit 50
exit 0
"""
            r5 = subprocess.run(["bash", "-c", m6_script], capture_output=True, text=True, timeout=15)
            self.assertEqual(r5.returncode, 0, f"mode 6 port 3333 check failed rc={r5.returncode} stderr={r5.stderr}")


if __name__ == "__main__":
    unittest.main()

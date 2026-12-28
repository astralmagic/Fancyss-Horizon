import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_partial_reload import eval_js_router, extract_shell_function


ROOT = Path(__file__).resolve().parent.parent
SSCONFIG_PATH = ROOT / "fancyss/ss/ssconfig.sh"
SS_BASE_PATH = ROOT / "fancyss/scripts/ss_base.sh"
HOT_SWITCH_PATH = ROOT / "fancyss/scripts/ss_xray_hot_switch.sh"


def extract_fns(path: Path, *names: str) -> str:
    return "\n\n".join(extract_shell_function(path, name) for name in names)


def run_sh(script: str, env: dict | None = None, shell: str = "sh") -> subprocess.CompletedProcess:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    preamble = 'assert_fail() { if "$@"; then echo "UNEXPECTED_PASS: $*" >&2; exit 1; fi; }\n'
    return subprocess.run(
        [shell, "-e"],
        input=preamble + script,
        text=True,
        capture_output=True,
        env=merged,
        timeout=60,
    )


def write_fake_xray_stack(bin_dir: Path, state_file: Path, log_file: Path):
    """Create stateful fake `xray` and `xapi-tool` binaries that simulate Xray's
    HandlerService + RoutingService in-memory tables persisted in `state_file`."""
    fake_xray = bin_dir / "xray"
    fake_xray.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

state_path = Path({str(state_file)!r})
log_path = Path({str(log_file)!r})

def log(msg):
    with log_path.open("a", encoding="utf-8") as f:
        f.write(msg + "\\n")

args = sys.argv[1:]
if len(args) >= 2 and args[0] == "api" and args[1] == "ado":
    cfg_path = Path(args[-1])
    payload = json.loads(cfg_path.read_text(encoding="utf-8"))
    obs = payload.get("outbounds", [])
    tags = [o.get("tag", "") for o in obs]
    log("XRAY_ADO:" + ",".join(tags))
    fail_tag = os.environ.get("FAKE_ADO_FAIL_TAG", "")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    existing = {{o.get("tag"): o for o in state.get("outbounds", [])}}
    for ob in obs:
        tag = ob.get("tag", "")
        if fail_tag and tag == fail_tag:
            log("XRAY_ADO_FAIL:" + fail_tag)
            state_path.write_text(json.dumps(state), encoding="utf-8")
            sys.exit(1)
        if tag in existing:
            log("XRAY_ADO_CONFLICT:" + tag)
            state_path.write_text(json.dumps(state), encoding="utf-8")
            sys.exit(1)
        state["outbounds"].append(ob)
        existing[tag] = ob
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)

if len(args) >= 2 and args[0] == "api" and args[1] == "adrules":
    cfg_path = Path(args[-1])
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    rules = [
        {{"rule_tag": r.get("ruleTag", ""), "tag": r.get("outboundTag", "")}}
        for r in cfg.get("routing", {{}}).get("rules", [])
    ]
    log("XRAY_ADRULES:" + ",".join(f"{{r['rule_tag']}}->{{r['tag']}}" for r in rules))
    fail_once = os.environ.get("FAKE_ADRULES_FAIL_ONCE_FILE", "")
    if fail_once and Path(fail_once).exists():
        Path(fail_once).unlink()
        log("XRAY_ADRULES_FAIL_ONCE")
        sys.exit(1)
    if os.environ.get("FAKE_ADRULES_FAIL") == "1":
        log("XRAY_ADRULES_FAIL")
        sys.exit(1)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    live_tags = {{o.get("tag") for o in state.get("outbounds", [])}}
    for r in rules:
        if r["tag"] not in live_tags:
            log("XRAY_ADRULES_MISSING_OUTBOUND:" + r["tag"])
            sys.exit(1)
    state["rules"] = rules
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)

sys.exit(1)
""",
        encoding="utf-8",
    )
    fake_xray.chmod(0o755)

    fake_xapi = bin_dir / "xapi-tool"
    fake_xapi.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

state_path = Path({str(state_file)!r})
log_path = Path({str(log_file)!r})

def log(msg):
    with log_path.open("a", encoding="utf-8") as f:
        f.write(msg + "\\n")

def get_arg(argv, flag):
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv):
            return argv[i + 1]
    return ""

args = sys.argv[1:]
if not args:
    sys.exit(1)

cmd = args[0]
if cmd == "routing-list-rule":
    state = json.loads(state_path.read_text(encoding="utf-8"))
    mismatch_once = os.environ.get("FAKE_READBACK_MISMATCH_ONCE_FILE", "")
    if mismatch_once and Path(mismatch_once).exists():
        if log_path.exists():
            txt = log_path.read_text(encoding="utf-8")
            if "XAPI_RM_RULE:" in txt or "XRAY_ADRULES:" in txt:
                Path(mismatch_once).unlink()
                print(json.dumps({{"rules": [{{"rule_tag": "drifted", "tag": "bad"}}]}}))
                sys.exit(0)
    print(json.dumps({{"rules": state.get("rules", [])}}))
    sys.exit(0)

if cmd == "routing-add-rule":
    rule_tag = get_arg(args, "--rule-tag")
    target_tag = get_arg(args, "--target-tag")
    network = get_arg(args, "--network")
    log(f"XAPI_ADD_RULE:{{rule_tag}}->{{target_tag}}:{{network}}")
    if not rule_tag or not target_tag or network != "tcp,udp":
        sys.exit(1)
    fail_once = os.environ.get("FAKE_XAPI_ADD_RULE_FAIL_ONCE_FILE", "")
    if fail_once and Path(fail_once).exists():
        Path(fail_once).unlink()
        log("XAPI_ADD_RULE_FAIL_ONCE")
        sys.exit(1)
    silent_once = os.environ.get("FAKE_XAPI_ADD_RULE_SILENT_NOOP_ONCE_FILE", "")
    if silent_once and Path(silent_once).exists():
        Path(silent_once).unlink()
        log("XAPI_ADD_RULE_SILENT_NOOP")
        print('{{"ok":1}}')
        sys.exit(0)
    if os.environ.get("FAKE_XAPI_ADD_RULE_FAIL_PREFIX") and rule_tag.startswith(os.environ["FAKE_XAPI_ADD_RULE_FAIL_PREFIX"]):
        log("XAPI_ADD_RULE_FAIL_PREFIX:" + rule_tag)
        sys.exit(1)
    if os.environ.get("FAKE_XAPI_ADD_RULE_SILENT_NOOP_PREFIX") and rule_tag.startswith(os.environ["FAKE_XAPI_ADD_RULE_SILENT_NOOP_PREFIX"]):
        log("XAPI_ADD_RULE_SILENT_NOOP_PREFIX:" + rule_tag)
        print('{{"ok":1}}')
        sys.exit(0)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    live_tags = {{o.get("tag") for o in state.get("outbounds", [])}}
    if target_tag not in live_tags:
        log("XAPI_ADD_RULE_MISSING_OUTBOUND:" + target_tag)
        sys.exit(1)
    if any(r.get("rule_tag") == rule_tag for r in state.get("rules", [])):
        log("XAPI_ADD_RULE_DUP:" + rule_tag)
        print('{{"ok":1}}')
        sys.exit(0)
    state.setdefault("rules", []).append({{"rule_tag": rule_tag, "tag": target_tag}})
    state_path.write_text(json.dumps(state), encoding="utf-8")
    print('{{"ok":1}}')
    sys.exit(0)

if cmd == "routing-remove-rule":
    rule_tag = get_arg(args, "--rule-tag")
    log("XAPI_RM_RULE:" + rule_tag)
    if not rule_tag:
        sys.exit(1)
    fail_once = os.environ.get("FAKE_XAPI_RM_RULE_FAIL_ONCE_FILE", "")
    if fail_once and Path(fail_once).exists():
        Path(fail_once).unlink()
        log("XAPI_RM_RULE_FAIL_ONCE")
        sys.exit(1)
    silent_once = os.environ.get("FAKE_XAPI_RM_RULE_SILENT_NOOP_ONCE_FILE", "")
    if silent_once and Path(silent_once).exists():
        Path(silent_once).unlink()
        log("XAPI_RM_RULE_SILENT_NOOP")
        print('{{"ok":1}}')
        sys.exit(0)
    if os.environ.get("FAKE_XAPI_RM_RULE_FAIL_PREFIX") and rule_tag.startswith(os.environ["FAKE_XAPI_RM_RULE_FAIL_PREFIX"]):
        log("XAPI_RM_RULE_FAIL_PREFIX:" + rule_tag)
        sys.exit(1)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["rules"] = [r for r in state.get("rules", []) if r.get("rule_tag") != rule_tag]
    state_path.write_text(json.dumps(state), encoding="utf-8")
    print('{{"ok":1}}')
    sys.exit(0)

if cmd == "handler-remove-outbound":
    tag = get_arg(args, "--tag")
    log("XAPI_RM:" + tag)
    if os.environ.get("FAKE_RM_FAIL_TAG") == tag:
        log("XAPI_RM_FAIL:" + tag)
        sys.exit(1)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    before = len(state.get("outbounds", []))
    state["outbounds"] = [o for o in state.get("outbounds", []) if o.get("tag") != tag]
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0 if len(state["outbounds"]) < before else 1)

sys.exit(1)
""",
        encoding="utf-8",
    )
    fake_xapi.chmod(0o755)
    return fake_xray, fake_xapi


def make_outbound(protocol: str, address: str, port: int, tag: str = "proxy", extra: dict | None = None) -> dict:
    if protocol == "vless":
        ob = {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": address, "port": port, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "sockopt": {"tcpFastOpen": False}},
        }
    elif protocol == "trojan":
        ob = {
            "tag": tag,
            "protocol": "trojan",
            "settings": {"servers": [{"address": address, "port": port, "password": "secret"}]},
            "streamSettings": {"network": "tcp", "security": "tls", "sockopt": {"tcpFastOpen": True}},
        }
    elif protocol == "hysteria":
        ob = {
            "tag": tag,
            "protocol": "hysteria",
            "settings": {"version": 2, "address": address, "port": port},
            "streamSettings": {"network": "hysteria", "hysteriaSettings": {"version": 2, "auth": "pw"}, "security": "tls"},
        }
    elif protocol == "shadowsocks":
        ob = {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": address, "port": port, "method": "aes-256-gcm", "password": "pw"}]},
            "streamSettings": {"network": "raw", "sockopt": {"tcpFastOpen": True}},
        }
    else:
        ob = {
            "tag": tag,
            "protocol": "vmess",
            "settings": {"vnext": [{"address": address, "port": port, "users": [{"id": "22222222-2222-2222-2222-222222222222"}]}]},
            "streamSettings": {"network": "ws", "sockopt": {"tcpFastOpen": False}},
        }
    if extra:
        ob.update(extra)
    return ob


def make_initial_runtime_conf(primary_tag: str, primary_ob: dict, with_ipv6_exit: bool = False, extra_outbounds: list | None = None) -> dict:
    inbounds = [
        {"tag": "dns_udp_1055", "listen": "127.0.0.1", "port": 1055, "protocol": "dokodemo-door", "settings": {"address": "8.8.8.8", "port": 53, "network": "udp"}},
        {"tag": "socks-in", "listen": "127.0.0.1", "port": 23456, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}},
        {"tag": "tproxy-in", "listen": "0.0.0.0", "port": 3333, "protocol": "dokodemo-door", "settings": {"network": "tcp,udp", "followRedirect": True}},
    ]
    outbounds = [dict(primary_ob, tag=primary_tag)]
    if extra_outbounds:
        outbounds.extend(extra_outbounds)
    rules = [{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}]
    if with_ipv6_exit:
        inbounds.append(
            {"tag": "tproxy-in-v6", "listen": "0.0.0.0", "port": 3334, "protocol": "dokodemo-door", "settings": {"network": "tcp,udp", "followRedirect": True}}
        )
        rules.append(
            {"type": "field", "ruleTag": "fss_in_ipv6_exit", "inboundTag": ["tproxy-in-v6"], "network": "tcp,udp", "outboundTag": "fss_ipv6_out"}
        )
    inbounds.append(
        {"tag": "api-in", "listen": "127.0.0.1", "port": 10085, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}
    )
    outbounds.append({"tag": "api", "protocol": "freedom", "settings": {}})
    rules.append({"type": "field", "ruleTag": "fss_default", "network": "tcp,udp", "outboundTag": primary_tag})
    return {
        "api": {"tag": "api", "services": ["HandlerService", "RoutingService"]},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def init_fake_xray_state(state_file: Path, conf: dict):
    state_file.write_text(
        json.dumps(
            {
                "outbounds": conf["outbounds"],
                "rules": [
                    {"rule_tag": r.get("ruleTag", ""), "tag": r.get("outboundTag", "")}
                    for r in conf["routing"]["rules"]
                ],
            }
        ),
        encoding="utf-8",
    )


class XrayNodeHotSwitchSkeletonTests(unittest.TestCase):
    def test_all_five_protocols_receive_standard_api_skeleton_and_preserve_dns_ipv6_chain(self):
        fns = extract_fns(
            SSCONFIG_PATH,
            "json_escape_str",
            "get_xray_ss_http_obfs_tcp_settings",
            "ss_shell_quote_sq",
            "fss_node_is_custom_json_ineligible",
            "fss_xray_attach_hot_switch_skeleton",
            "fss_xray_apply_longrun_tuning",
            "creat_xray_ss_json",
            "creat_vmess_json",
            "creat_vless_json",
            "creat_trojan_json",
            "creat_hy2_json",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = f"""
{fns}
__get_type_abbr_name() {{ echo test; }}
echo_date() {{ :; }}
run() {{ "$@"; }}
close_in_five() {{ echo "CLOSE_IN_FIVE" >&2; exit 99; }}
can_reuse_wan_xray_config() {{ return 1; }}
warn_xray_allow_insecure_removed() {{ :; }}
validate_hy2_speed_settings() {{ :; }}
fss_hy2_normalize_port_spec() {{ printf '%s\\n' "$1"; }}
get_hy2_port() {{ printf '%s\\n' "$1"; }}
append_hy2_finalmask() {{ :; }}
test_xray_conf() {{ _test_ret="ok"; return 0; }}
get_function_switch() {{ [ "${{1:-}}" = "1" ] && echo true || echo false; }}
get_value_empty() {{ printf '"%s"' "${{1:-}}"; }}
get_value_null() {{ [ -n "${{1:-}}" ] && printf '"%s"' "$1" || printf 'null'; }}
__valid_ip() {{ return 0; }}
__valid_ip_silent() {{ return 0; }}
get_rand_port() {{ echo 18388; }}
write_ss_obfs_start_script() {{ :; }}
start_ss_obfs_helper() {{ :; }}
gen_xray_dns_inbound() {{
    cat >> "$1" <<'EOF'
        {{
            "tag": "dns_udp_1055",
            "listen": "127.0.0.1",
            "port": 1055,
            "protocol": "dokodemo-door",
            "settings": {{"address": "8.8.8.8", "port": 53, "network": "udp", "timeout": 0, "followRedirect": false}}
        }},
EOF
}}
apply_xray_chain_proxy_to_config() {{
    if [ "${{TEST_CHAIN:-0}}" = "1" ]; then
        jq '.outbounds[0].streamSettings.sockopt.dialerProxy = "proxy99" | .outbounds += [{{"tag":"proxy99","protocol":"trojan","settings":{{"servers":[{{"address":"198.51.100.99","port":443,"password":"p"}}]}},"streamSettings":{{"network":"tcp"}}}}]' "$1" > "$1.tmp" && mv "$1.tmp" "$1"
    fi
    return 0
}}
append_xray_ipv6_tproxy_inbound() {{
    if [ "${{TEST_IPV6_EXIT:-0}}" = "1" ]; then
        jq '.inbounds += [{{"tag":"tproxy-in-v6","listen":"0.0.0.0","port":3334,"protocol":"dokodemo-door","settings":{{"network":"tcp,udp","followRedirect":true}}}}] | .outbounds += [{{"tag":"fss_ipv6_out","protocol":"vless","settings":{{"vnext":[{{"address":"2001:db8::9","port":443}}]}}}}] | .routing = (.routing // {{}}) | .routing.domainStrategy = "AsIs" | .routing.rules = [{{"type":"field","ruleTag":"fss_in_ipv6_exit","inboundTag":["tproxy-in-v6"],"network":"tcp,udp","outboundTag":"fss_ipv6_out"}}] + (.routing.rules // [])' "$1" > "$1.tmp" && mv "$1.tmp" "$1"
    fi
    return 0
}}

WEB_ACTION=1
LINUX_VER=41
ss_basic_mode=2
ss_basic_xray_node_hot_switch=1
ss_basic_tfo=0
ss_basic_server="203.0.113.10"
ss_basic_port="443"

# 1. SS (plain, node 11) with chain + IPv6 exit + dns_udp_1055
ss_basic_type=0
ssconf_basic_node=11
ss_basic_password="sspw"
ss_basic_method="aes-256-gcm"
ss_basic_ss_obfs=""
ss_basic_ss_obfs_host=""
TEST_CHAIN=1
TEST_IPV6_EXIT=1
SS_CONFIG_TEMP="{root}/ss.tmp.json"
SS_CONFIG_FILE="{root}/ss.json"
creat_xray_ss_json

# 2. VMess (node 12)
TEST_CHAIN=0
TEST_IPV6_EXIT=0
ss_basic_type=3
ssconf_basic_node=12
VCORE_NAME="Xray"
ss_basic_v2ray_use_json=0
ss_basic_v2ray_uuid="11111111-1111-1111-1111-111111111111"
ss_basic_v2ray_alterid=0
ss_basic_v2ray_security="auto"
ss_basic_v2ray_network="tcp"
ss_basic_v2ray_headtype_tcp="none"
ss_basic_v2ray_headtype_kcp="none"
ss_basic_v2ray_network_path=""
ss_basic_v2ray_network_host=""
ss_basic_v2ray_network_security="none"
ss_basic_v2ray_network_tlshost=""
ss_basic_v2ray_pcs=""
ss_basic_v2ray_vcn=""
ss_basic_v2ray_mux_enable=0
ss_basic_v2ray_mux_concurrency=8
VMESS_CONFIG_TEMP="{root}/vmess.tmp.json"
VMESS_CONFIG_FILE="{root}/vmess.json"
creat_vmess_json

# 3. VLESS (node 13)
ss_basic_type=4
ssconf_basic_node=13
ss_basic_xray_use_json=0
ss_basic_xray_uuid="11111111-1111-1111-1111-111111111111"
ss_basic_xray_prot="vless"
ss_basic_xray_encryption="none"
ss_basic_xray_flow=""
ss_basic_xray_network="tcp"
ss_basic_xray_headtype_tcp="none"
ss_basic_xray_headtype_kcp="none"
ss_basic_xray_kcp_seed=""
ss_basic_xray_network_host=""
ss_basic_xray_network_path=""
ss_basic_xray_network_security="none"
ss_basic_xray_network_tlshost=""
ss_basic_xray_pcs=""
ss_basic_xray_vcn=""
ss_basic_xray_fingerprint=""
ss_basic_xray_grpc_mode=""
ss_basic_xray_xhttp_mode=""
ss_basic_xray_xhttp_extra=""
ss_basic_xray_reality_pbk=""
ss_basic_xray_reality_sid=""
ss_basic_xray_reality_spx=""
VLESS_CONFIG_TEMP="{root}/vless.tmp.json"
VLESS_CONFIG_FILE="{root}/vless.json"
creat_vless_json

# 4. Trojan (node 14)
ss_basic_type=5
ssconf_basic_node=14
ss_basic_trojan_uuid="trojanpw"
ss_basic_trojan_sni="trojan.example.com"
ss_basic_trojan_pcs=""
ss_basic_trojan_vcn=""
ss_basic_trojan_tfo=1
ss_basic_trojan_ws_enable=0
ss_basic_trojan_ws_path=""
ss_basic_trojan_ws_host=""
TROJAN_CONFIG_TEMP="{root}/trojan.tmp.json"
TROJAN_CONFIG_FILE="{root}/trojan.json"
creat_trojan_json

# 5. Hysteria2 (node 15)
ss_basic_type=8
ssconf_basic_node=15
ss_basic_hy2_server="hy2.example.com"
ss_basic_hy2_port="443"
ss_basic_hy2_pass="hy2pw"
ss_basic_hy2_sni="hy2.example.com"
ss_basic_hy2_pcs=""
ss_basic_hy2_vcn=""
ss_basic_hy2_tfo=0
ss_basic_hy2_ai=0
HY2_CONFIG_TEMP="{root}/hy2.tmp.json"
HY2_CONFIG_FILE="{root}/hy2.json"
creat_hy2_json

# 6. Opt-out (ss_basic_xray_node_hot_switch=0) must NOT inject api-in or routing
ss_basic_xray_node_hot_switch=0
ss_basic_type=5
ssconf_basic_node=16
TROJAN_CONFIG_TEMP="{root}/trojan_off.tmp.json"
TROJAN_CONFIG_FILE="{root}/trojan_off.json"
creat_trojan_json

# 7. SS TLS obfs (helper) must NOT inject api-in even when switch=1
ss_basic_xray_node_hot_switch=1
ss_basic_type=0
ssconf_basic_node=17
ss_basic_ss_obfs="tls"
ss_basic_ss_obfs_host="tls.example.com"
SS_CONFIG_TEMP="{root}/ss_tls.tmp.json"
SS_CONFIG_FILE="{root}/ss_tls.json"
creat_xray_ss_json
"""
            res = run_sh(script, shell="bash")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            for name, node_id in [("ss", 11), ("vmess", 12), ("vless", 13), ("trojan", 14), ("hy2", 15)]:
                cfg = json.loads((root / f"{name}.json").read_text(encoding="utf-8"))
                self.assertEqual(cfg["api"], {"tag": "api", "services": ["HandlerService", "RoutingService"]}, name)
                self.assertNotIn("StatsService", cfg["api"]["services"], name)
                in_tags = {ib.get("tag"): ib for ib in cfg["inbounds"]}
                self.assertIn("socks-in", in_tags, name)
                self.assertIn("tproxy-in", in_tags, name)
                self.assertIn("dns_udp_1055", in_tags, name)
                self.assertIn("api-in", in_tags, name)
                self.assertEqual(in_tags["api-in"]["listen"], "127.0.0.1", name)
                self.assertEqual(in_tags["api-in"]["port"], 10085, name)
                out_tags = [ob.get("tag") for ob in cfg["outbounds"]]
                self.assertEqual(out_tags[0], f"proxy{node_id}", name)
                self.assertEqual(out_tags[-1], "api", name)
                rules = cfg["routing"]["rules"]
                self.assertEqual(rules[0], {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}, name)
                self.assertEqual(rules[-1]["ruleTag"], "fss_default", name)
                self.assertEqual(rules[-1]["outboundTag"], f"proxy{node_id}", name)

            # SS config had chain hop + dedicated IPv6 exit -> verify order & preservation
            ss_cfg = json.loads((root / "ss.json").read_text(encoding="utf-8"))
            ss_out_tags = [ob["tag"] for ob in ss_cfg["outbounds"]]
            self.assertIn("proxy99", ss_out_tags)
            self.assertIn("fss_ipv6_out", ss_out_tags)
            self.assertEqual(ss_cfg["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"], "proxy99")
            self.assertEqual([r.get("ruleTag", "api") for r in ss_cfg["routing"]["rules"]], ["api", "fss_in_ipv6_exit", "fss_default"])

            # Opt-out must leave trojan_off without api/api-in/routing
            off_cfg = json.loads((root / "trojan_off.json").read_text(encoding="utf-8"))
            self.assertNotIn("api", off_cfg)
            self.assertNotIn("routing", off_cfg)

            # SS TLS obfs must stay without api-in and keep fss_ss_native_udp
            tls_cfg = json.loads((root / "ss_tls.json").read_text(encoding="utf-8"))
            self.assertNotIn("api", tls_cfg)
            self.assertEqual([r["ruleTag"] for r in tls_cfg["routing"]["rules"]], ["fss_ss_native_udp"])

    def test_custom_json_ineligible_wan_reuse_ports_and_kill_used_port(self):
        fns = extract_fns(
            SSCONFIG_PATH,
            "fss_node_is_custom_json_ineligible",
            "fss_xray_attach_hot_switch_skeleton",
            "can_reuse_wan_xray_config",
            "fss_fp_xray_ports_ok",
        ) + "\n\n" + extract_fns(SS_BASE_PATH, "kill_used_port")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plain_cfg = root / "plain.json"
            plain_cfg.write_text(
                json.dumps({
                    "inbounds": [
                        {"port": 23456, "listen": "127.0.0.1", "protocol": "socks"},
                        {"port": 3333, "listen": "0.0.0.0", "protocol": "dokodemo-door"},
                    ],
                    "outbounds": [make_outbound("vless", "203.0.113.1", 443)],
                }),
                encoding="utf-8",
            )
            api_cfg = root / "api.json"
            api_cfg.write_text(
                json.dumps(make_initial_runtime_conf("proxy5", make_outbound("vless", "203.0.113.1", 443, "proxy5"))),
                encoding="utf-8",
            )
            multi_cfg = root / "multi.json"
            multi_cfg.write_text(
                json.dumps({
                    "inbounds": [
                        {"port": 23456, "listen": "127.0.0.1", "protocol": "socks"},
                        {"port": 3333, "listen": "0.0.0.0", "protocol": "dokodemo-door"},
                    ],
                    "outbounds": [
                        make_outbound("vless", "203.0.113.1", 443, "user_a"),
                        make_outbound("trojan", "203.0.113.2", 443, "user_b"),
                    ],
                }),
                encoding="utf-8",
            )
            killed_log = root / "killed.log"
            script = f"""
{fns}
run() {{ "$@"; }}
echo_date() {{ :; }}
SMARTDNS_RELAY_PORT_BASE=1055
SMARTDNS_RELAY_PORT_MAX=1055

# 1. Custom JSON allowlist: routing/policy/corrupt JSON is ineligible; clean single-outbound JSON is eligible
fss_get_node_field_plain() {{
    case "$1:$2" in
    50:type) echo 4 ;;
    50:xray_use_json) echo 1 ;;
    50:xray_json) printf '{{"routing":{{"rules":[]}},"outbounds":[{{"protocol":"vless"}}]}}' ;;
    51:type) echo 4 ;;
    51:xray_use_json) echo 0 ;;
    52:type) echo 4 ;;
    52:xray_use_json) echo 1 ;;
    52:xray_json) printf '{{not valid json' ;;
    53:type) echo 4 ;;
    53:xray_use_json) echo 1 ;;
    53:xray_json) printf '{{"policy":{{}},"outbounds":[{{"protocol":"vless"}}]}}' ;;
    54:type) echo 4 ;;
    54:xray_use_json) echo 1 ;;
    54:xray_json) printf '{{"outbounds":[{{"protocol":"vless"}}]}}' ;;
    esac
}}
ss_basic_mode=2
ss_basic_type=4
ss_basic_xray_node_hot_switch=1
fss_node_is_custom_json_ineligible 50
assert_fail fss_node_is_custom_json_ineligible 51
fss_node_is_custom_json_ineligible 52
fss_node_is_custom_json_ineligible 53
assert_fail fss_node_is_custom_json_ineligible 54

cp "{plain_cfg}" "{root}/c50.json"
fss_xray_attach_hot_switch_skeleton "{root}/c50.json" 50
assert_fail grep -q '"api-in"' "{root}/c50.json"

cp "{plain_cfg}" "{root}/c52.json"
fss_xray_attach_hot_switch_skeleton "{root}/c52.json" 52
assert_fail grep -q '"api-in"' "{root}/c52.json"

# Multi-outbound structural guard also skips even without DBus custom flag
cp "{multi_cfg}" "{root}/multi_out.json"
fss_xray_attach_hot_switch_skeleton "{root}/multi_out.json" 51
assert_fail grep -q '"api-in"' "{root}/multi_out.json"

# 2. can_reuse_wan_xray_config enforces skeleton parity with ss_basic_xray_node_hot_switch (and unset defaults to 0)
WAN_ACTION=1
unset ss_basic_xray_node_hot_switch
cp "{plain_cfg}" "{root}/c_default_off.json"
fss_xray_attach_hot_switch_skeleton "{root}/c_default_off.json" 51
assert_fail grep -q '"api-in"' "{root}/c_default_off.json"
can_reuse_wan_xray_config "{plain_cfg}" 5
assert_fail can_reuse_wan_xray_config "{api_cfg}" 5
ss_basic_xray_node_hot_switch=1
assert_fail can_reuse_wan_xray_config "{plain_cfg}" 5
can_reuse_wan_xray_config "{api_cfg}" 5
ss_basic_xray_node_hot_switch=0
can_reuse_wan_xray_config "{plain_cfg}" 5
assert_fail can_reuse_wan_xray_config "{api_cfg}" 5

# 3. fss_fp_xray_ports_ok checks port 10085 ONLY when api-in inbound is configured (not remote server port 10085)
pidof() {{ [ "$1" = "xray" ] && echo 4321; }}
PORT_10085=0
detect_running_status3() {{
    case "$2" in
    23456|3333) return 0 ;;
    10085) [ "${{PORT_10085}}" = "1" ] ;;
    *) return 1 ;;
    esac
}}
cat > "{root}/remote_10085.json" <<'EOF'
{{"inbounds":[{{"port":23456,"protocol":"socks"}},{{"port":3333,"protocol":"dokodemo-door"}}],"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"address":"203.0.113.1","port":10085}}]}}}}]}}
EOF
XRAY_RUNTIME_CONF="{root}/remote_10085.json"
fss_fp_xray_ports_ok

XRAY_RUNTIME_CONF="{api_cfg}"
assert_fail fss_fp_xray_ports_ok
PORT_10085=1
fss_fp_xray_ports_ok

# 4. kill_used_port includes 10085: preserves unrelated processes, preserves xray when FSS_SKIP_XRAY_PORT_CLEANUP=1
FSS_PROC_ROOT="{root}/proc"
mkdir -p "${{FSS_PROC_ROOT}}/777" "${{FSS_PROC_ROOT}}/888"
printf 'rogue\\n' > "${{FSS_PROC_ROOT}}/777/comm"
printf 'xray\\n' > "${{FSS_PROC_ROOT}}/888/comm"
netstat() {{ printf 'tcp 0 0 127.0.0.1:10085 0.0.0.0:* LISTEN 777/rogue\\n'; }}
fss_port_owner_pids() {{ [ "$1" = "10085" ] && printf '777\\n888\\n'; }}
kill() {{ printf '%s\\n' "$*" >> "{killed_log}"; }}
ss_basic_mode=2
ss_basic_xray_node_hot_switch=0
FSS_SKIP_XRAY_PORT_CLEANUP=0
kill_used_port
test ! -s "{killed_log}"
ss_basic_xray_node_hot_switch=1
FSS_SKIP_XRAY_PORT_CLEANUP=1
kill_used_port
test ! -s "{killed_log}"
FSS_SKIP_XRAY_PORT_CLEANUP=0
kill_used_port
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            killed = killed_log.read_text(encoding="utf-8").splitlines()
            self.assertNotIn("-9 777", killed)
            self.assertIn("-9 888", killed)


class XrayNodeHotSwitchTransactionTests(unittest.TestCase):
    def _run_hot_switch_harness(self, root: Path, initial_conf: dict, nodes: dict, hops_map: dict, calls_sh: str, extra_env: dict | None = None):
        bin_dir = root / "bin"
        bin_dir.mkdir(exist_ok=True)
        out_dir = root / "outbounds"
        out_dir.mkdir(exist_ok=True)
        state_dir = root / "hot_state"
        state_dir.mkdir(exist_ok=True)
        xray_state = root / "xray_state.json"
        xray_log = root / "xray_api.log"
        ipset_log = root / "ipset.log"
        xray_conf = root / "xray.json"
        node_domains = root / "ss_node_domains.txt"
        white_list = root / "white_list.txt"
        node_domains.write_text("known.example.com\n", encoding="utf-8")
        # Deliberately omit known.example.com from white_list.txt to assert zero white_list dependency/pollution
        white_list.write_text("user-white.example.com\n", encoding="utf-8")
        xray_conf.write_text(json.dumps(initial_conf), encoding="utf-8")
        init_fake_xray_state(xray_state, initial_conf)
        fake_xray, fake_xapi = write_fake_xray_stack(bin_dir, xray_state, xray_log)
        fake_dnsclient = bin_dir / "dnsclient"
        fake_dnsclient.write_text(
            """#!/bin/sh
flag="$1"
case "$flag" in
-4) printf '198.51.100.70\\n' ;;
-46) printf '198.51.100.70\\n2001:db8::70\\n' ;;
esac
""",
            encoding="utf-8",
        )
        fake_dnsclient.chmod(0o755)

        nodes_json_file = root / "nodes.json"
        nodes_json_file.write_text(json.dumps(nodes), encoding="utf-8")
        hops_json_file = root / "hops.json"
        hops_json_file.write_text(json.dumps(hops_map), encoding="utf-8")

        harness = f"""
export FSS_XRAY_HOT_SWITCH_SKIP_SOURCE=1
export FSS_XRAY_HOT_SWITCH_LIB_ONLY=1
export XRAY_API_SERVER="127.0.0.1:10085"
export XAPI_TOOL_BIN="{fake_xapi}"
export XRAY_BIN="{fake_xray}"
export XRAY_RUNTIME_CONF="{xray_conf}"
export HOT_SWITCH_STATE_DIR="{state_dir}"
export HOT_NEED_DNS_RELOAD_FILE="{state_dir}/need_dns_reload"
export HOT_NODE_DOMAINS_FILE="{node_domains}"
export FSS_DNSCLIENT_BIN="{fake_dnsclient}"
export FSS_SHUNT_RUNTIME_OUTBOUND_DIR="{out_dir}"
export FSS_SHUNT_RUNTIME_ARTIFACT_DIR="{root}/artifacts"
export FSS_WEBTEST_CACHE_DIR="{root}/webtest_cache"
export FSS_WEBTEST_CACHE_NODE_DIR="{root}/webtest_cache/nodes"
ss_basic_mode=2
ss_basic_node_ipv4_only="${{ss_basic_node_ipv4_only:-0}}"
LINUX_VER="${{LINUX_VER:-41}}"

run() {{ "$@"; }}
echo_date() {{ printf '%s\\n' "$*"; }}
pidof() {{ [ "$1" = "xray" ] && echo 5555; }}
fss_port_listened_by_bins() {{ [ "$2" = "xray" ]; }}
ipset() {{
    if [ "$1" = "list" ] && [ "$2" = "-n" ] && [ "$3" = "ignlist6" ]; then
        [ "${{HAS_IGNLIST6:-1}}" = "1" ] && return 0 || return 1
    fi
    printf '%s\\n' "$*" >> "{ipset_log}"
    return "${{IPSET_FAIL_RC:-0}}"
}}
nslookup() {{ :; }}
dbus() {{ :; }}

fss_get_node_field_plain() {{
    jq -r --arg id "$1" --arg k "$2" '.[$id][$k] // empty' "{nodes_json_file}"
}}
fss_node_has_custom_multi_outbounds() {{
    jq -e --arg id "$1" '.[$id].multi_outbounds == true' "{nodes_json_file}" >/dev/null 2>&1
}}
fss_chain_resolve_node_hops() {{
    jq -r --arg id "$1" '(.[$id] // [$id])[]' "{hops_json_file}"
}}
fss_shunt_try_prepare_webtest_outbounds() {{
    local specs="$1" id=""
    while IFS= read -r id; do
        [ -n "$id" ] || continue
        if jq -e --arg id "$id" '.[$id] | has("raw_outbound_text")' "{nodes_json_file}" >/dev/null 2>&1; then
            jq -j --arg id "$id" '.[$id].raw_outbound_text' "{nodes_json_file}" > "{out_dir}/${{id}}_outbounds.json" || return 1
        else
            jq -e --arg id "$id" '.[$id].outbound' "{nodes_json_file}" > "{out_dir}/${{id}}_outbounds.json" || return 1
        fi
        if jq -e --arg id "$id" '.[$id].has_helper == true' "{nodes_json_file}" >/dev/null 2>&1; then
            mkdir -p "{root}/artifacts/meta"
            printf 'has_start=1\\n' > "{root}/artifacts/meta/${{id}}.meta"
        fi
    done < "$specs"
    return 0
}}

. "{HOT_SWITCH_PATH}"
{calls_sh}
"""
        res = run_sh(harness, env=extra_env)
        return {
            "res": res,
            "xray_conf": xray_conf,
            "xray_state": xray_state,
            "xray_log": xray_log,
            "ipset_log": ipset_log,
            "node_domains": node_domains,
            "white_list": white_list,
            "dns_flag": state_dir / "need_dns_reload",
        }

    def test_single_hop_round_trip_bounds_external_json_work(self):
        # Count jq launches at the shell/process boundary, not wall time on a
        # shared runner. The 3.6.11 build needed 16 per one-hop switch.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nodes = {
                n: {"type": "4", "outbound": make_outbound("vless", "203.0.113." + n, 443, "proxy" + n)}
                for n in ("44", "49")
            }
            initial = make_initial_runtime_conf("proxy44", nodes["44"]["outbound"])
            result = self._run_hot_switch_harness(root, initial, nodes, {}, f"""
run() {{
    if [ "$1" = jq ]; then echo jq >> "{root}/count-$switch_id"; fi
    "$@"
}}
for switch_id in 49 44; do
    hot_switch_single_node "$switch_id"
    cp "$XRAY_RUNTIME_CONF" "{root}/after-$switch_id"
done
""")
            self.assertEqual(result["res"].returncode, 0, result["res"].stderr)
            for node in ("49", "44"):
                actual = json.loads((root / ("after-" + node)).read_text())
                self.assertEqual(actual["routing"]["rules"][-1]["outboundTag"], "proxy" + node)
                self.assertEqual([o["tag"] for o in actual["outbounds"]], ["proxy" + node, "api"])
                self.assertLessEqual(len((root / ("count-" + node)).read_text().splitlines()), 10)

    def test_cross_protocol_same_node_edit_chained_and_unlisted_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ob1 = make_outbound("vless", "203.0.113.1", 443, "proxy1")
            v6_ob = make_outbound("vless", "2001:db8::9", 443, "fss_ipv6_out")
            v6_ob["streamSettings"]["sockopt"]["dialerProxy"] = "proxy90"
            v6_hop = make_outbound("trojan", "198.51.100.90", 443, "proxy90")
            initial = make_initial_runtime_conf("proxy1", ob1, with_ipv6_exit=True, extra_outbounds=[v6_ob, v6_hop])

            ob2_trojan = make_outbound("trojan", "known.example.com", 443, "proxy2")
            ob3_hy2 = make_outbound("hysteria", "new-hy2.example.com", 8443, "proxy3")
            ob4_ss_neg_ka = make_outbound("shadowsocks", "203.0.113.4", 8388, "proxy4")
            ob4_ss_neg_ka["streamSettings"]["sockopt"]["tcpKeepAliveIdle"] = -1
            ob20_hop = make_outbound("trojan", "198.51.100.20", 443, "proxy20")
            ob10_exit = make_outbound("vless", "203.0.113.10", 443, "proxy10")

            nodes = {
                "2": {"type": "5", "outbound": ob2_trojan},
                "3": {"type": "8", "outbound": ob3_hy2},
                "4": {"type": "0", "ss_obfs": "", "outbound": ob4_ss_neg_ka},
                "10": {"type": "4", "outbound": ob10_exit},
                "20": {"type": "5", "outbound": ob20_hop},
            }
            hops = {"10": ["10", "20"]}

            calls = f"""
# 1. VLESS (#1) -> Trojan (#2, listed in ss_node_domains.txt but NOT white_list.txt) succeeds directly with rc=0
hot_switch_single_node 2
[ ! -f "${{HOT_NEED_DNS_RELOAD_FILE}}" ]

# 2. Trojan (#2) -> Hysteria2 (#3, unlisted domain) returns rc=2 BEFORE any ado/adrules/domain-file mutation
rc=0
hot_switch_single_node 3 || rc=$?
[ "$rc" = "2" ]
grep -Fxq "new-hy2.example.com" "${{HOT_NEED_DNS_RELOAD_FILE}}"
assert_fail grep -Fxq "new-hy2.example.com" "${{HOT_NODE_DOMAINS_FILE}}"

# Simulate caller (reload_node_only) updating ss_node_domains.txt & refreshing DNS, then re-invoking stage
cat "${{HOT_NEED_DNS_RELOAD_FILE}}" >> "${{HOT_NODE_DOMAINS_FILE}}"
hot_switch_single_node 3
[ ! -f "${{HOT_NEED_DNS_RELOAD_FILE}}" ]

# 3. Hysteria2 (#3) -> SS (#4, with explicit negative tcpKeepAliveIdle=-1)
hot_switch_single_node 4

# 4. Seed stale runtime_artifacts cache & stale has_start=1 meta for #4, edit #4 in-place (8388 -> 9388)
mkdir -p "{root}/artifacts/nodes" "{root}/artifacts/meta"
printf 'config_ts=old\\n' > "{root}/artifacts/cache.meta"
printf '{{"stale":true}}\\n' > "{root}/artifacts/nodes/4_outbounds.json"
printf 'has_start=1\\n' > "{root}/artifacts/meta/4.meta"
jq '.["4"].outbound.settings.servers[0].port = 9388' "{root}/nodes.json" > "{root}/nodes.tmp" && mv "{root}/nodes.tmp" "{root}/nodes.json"
hot_switch_single_node 4
[ ! -f "{root}/artifacts/cache.meta" ]
[ ! -f "{root}/artifacts/nodes/4_outbounds.json" ]

# 5. Switch to chained node #10 -> #20
hot_switch_single_node 10
"""
            ctx = self._run_hot_switch_harness(root, initial, nodes, hops, calls)
            self.assertEqual(ctx["res"].returncode, 0, ctx["res"].stdout + ctx["res"].stderr)

            final_conf = json.loads(ctx["xray_conf"].read_text(encoding="utf-8"))
            final_state = json.loads(ctx["xray_state"].read_text(encoding="utf-8"))
            log_lines = ctx["xray_log"].read_text(encoding="utf-8").splitlines()
            ipset_lines = ctx["ipset_log"].read_text(encoding="utf-8").splitlines()

            # white_list.txt and white_static* must NEVER be touched in non-Mode-7
            self.assertEqual(ctx["white_list"].read_text(encoding="utf-8"), "user-white.example.com\n")
            self.assertFalse(any("white_static" in l for l in ipset_lines), ipset_lines)

            # Dual-stack bypass for known.example.com (#2) + IP bypass for SS (#4), chain hop (#20), and exit (#10)
            self.assertIn("-! add ignlist 198.51.100.70", ipset_lines)
            self.assertIn("-! add ignlist6 2001:db8::70", ipset_lines)
            self.assertIn("-! add ignlist 203.0.113.4", ipset_lines)
            self.assertIn("-! add ignlist 198.51.100.20", ipset_lines)
            self.assertIn("-! add ignlist 203.0.113.10", ipset_lines)

            # Generation tag was used for same-node #4 edit and old proxy4 was GC'd
            gen_ados = [l for l in log_lines if l.startswith("XRAY_ADO:proxy4_g")]
            self.assertEqual(len(gen_ados), 1, log_lines)
            self.assertIn("XAPI_RM:proxy4", log_lines)

            # P2-A: Chained node #10 -> #20 injected in a SINGLE batched dialer-first ado call
            self.assertIn("XRAY_ADO:proxy20,proxy10", log_lines)
            self.assertNotIn("XRAY_ADO:proxy20", log_lines)
            self.assertNotIn("XRAY_ADO:proxy10", log_lines)
            # P2-A: Normal hot switches NEVER invoke xray api adrules
            self.assertFalse(any(l.startswith("XRAY_ADRULES:") for l in log_lines), log_lines)
            self.assertTrue(any(l.startswith("XAPI_ADD_RULE:fss_default__g") for l in log_lines), log_lines)
            self.assertTrue(any(l.startswith("XAPI_RM_RULE:fss_default") for l in log_lines), log_lines)

            # Final state & disk have ZERO orphaned proxy* outbounds and protect fss_ipv6_out + proxy90
            disk_tags = sorted(o["tag"] for o in final_conf["outbounds"])
            live_tags = sorted(o["tag"] for o in final_state["outbounds"])
            self.assertEqual(disk_tags, ["api", "fss_ipv6_out", "proxy10", "proxy20", "proxy90"])
            self.assertEqual(live_tags, ["api", "fss_ipv6_out", "proxy10", "proxy20", "proxy90"])
            # M2: primary proxy MUST stay at outbounds[0] and api (freedom) MUST stay last
            self.assertEqual(final_conf["outbounds"][0]["tag"], "proxy10")
            self.assertEqual(final_conf["outbounds"][-1]["tag"], "api")

            # Verify longrun tuning applied to newly added TCP outbounds
            p10 = next(o for o in final_conf["outbounds"] if o["tag"] == "proxy10")
            self.assertEqual(p10["streamSettings"]["sockopt"]["dialerProxy"], "proxy20")
            self.assertEqual(p10["streamSettings"]["sockopt"]["tcpKeepAliveIdle"], 60)
            self.assertEqual(p10["streamSettings"]["sockopt"]["tcpKeepAliveInterval"], 15)

            # Verify routing rules order preserved (api-in, fss_in_ipv6_exit, generation-tagged fss_default__g*)
            rule_tags = [r.get("ruleTag", "api") for r in final_conf["routing"]["rules"]]
            self.assertEqual(rule_tags[:2], ["api", "fss_in_ipv6_exit"])
            self.assertRegex(rule_tags[2], r"^fss_default__g\d+(_\d+)?$")
            self.assertEqual(len(rule_tags), 3)
            self.assertEqual(final_conf["routing"]["rules"][-1]["outboundTag"], "proxy10")

    def test_kernel26_tfo_negative_keepalive_ss2022_ignlist6_guard_ipset_fail_closed_gc_and_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ob1 = make_outbound("vless", "203.0.113.1", 443, "proxy1")
            initial = make_initial_runtime_conf("proxy1", ob1)
            ob2 = make_outbound("shadowsocks", "203.0.113.2", 8388, "proxy2")
            ob2["settings"]["servers"][0]["method"] = "2022-blake3-aes-128-gcm"
            # Base64-wrapped "srvkey:usrkey" (c3J2a2V5OnVzcmtleQ==)
            ob2["settings"]["servers"][0]["password"] = "c3J2a2V5OnVzcmtleQ=="
            ob2["streamSettings"]["sockopt"]["tcpKeepAliveIdle"] = -1
            ob3 = make_outbound("trojan", "198.51.100.3", 443, "proxy3")
            ob5_v6 = make_outbound("vless", "2001:db8::55", 443, "proxy5")
            nodes = {
                "2": {"type": "0", "ss_obfs": "", "outbound": ob2},
                "3": {"type": "5", "outbound": ob3},
                "5": {"type": "4", "outbound": ob5_v6},
            }

            # 1. LINUX_VER=26 strips tcpFastOpen, preserves negative tcpKeepAliveIdle, AND decodes wrapped SS-2022 password
            c1 = root / "k26"
            c1.mkdir()
            ctx1 = self._run_hot_switch_harness(
                c1, initial, nodes, {}, "hot_switch_single_node 2", extra_env={"LINUX_VER": "26"}
            )
            self.assertEqual(ctx1["res"].returncode, 0, ctx1["res"].stdout + ctx1["res"].stderr)
            conf1 = json.loads(ctx1["xray_conf"].read_text(encoding="utf-8"))
            p2 = next(o for o in conf1["outbounds"] if o["tag"] == "proxy2")
            self.assertNotIn("tcpFastOpen", p2["streamSettings"]["sockopt"])
            self.assertEqual(p2["streamSettings"]["sockopt"]["tcpKeepAliveIdle"], -1)
            self.assertNotIn("tcpKeepAliveInterval", p2["streamSettings"]["sockopt"])
            self.assertEqual(p2["settings"]["servers"][0]["password"], "srvkey:usrkey")

            # 2. Pure IPv6 server succeeds cleanly when ignlist6 does NOT exist (IPv6 proxy disabled)
            c_v6 = root / "no_ignlist6"
            c_v6.mkdir()
            ctx_v6 = self._run_hot_switch_harness(
                c_v6, initial, nodes, {}, "hot_switch_single_node 5", extra_env={"HAS_IGNLIST6": "0"}
            )
            self.assertEqual(ctx_v6["res"].returncode, 0, ctx_v6["res"].stdout + ctx_v6["res"].stderr)
            self.assertFalse(ctx_v6["ipset_log"].exists())

            # 3. ipset failure aborts Fail-Closed BEFORE any xray api ado call
            c2 = root / "ipset_fail"
            c2.mkdir()
            ctx2 = self._run_hot_switch_harness(
                c2, initial, nodes, {}, "hot_switch_single_node 3", extra_env={"IPSET_FAIL_RC": "1"}
            )
            self.assertNotEqual(ctx2["res"].returncode, 0)
            self.assertFalse(ctx2["xray_log"].exists())

            # 4. Partial GC handler-remove-outbound failure keeps unremoved tag in xray.json (disk == live consistency)
            c3 = root / "gc_fail"
            c3.mkdir()
            ctx3 = self._run_hot_switch_harness(
                c3, initial, nodes, {}, "hot_switch_single_node 3", extra_env={"FAKE_RM_FAIL_TAG": "proxy1"}
            )
            self.assertEqual(ctx3["res"].returncode, 0, ctx3["res"].stdout + ctx3["res"].stderr)
            conf3 = json.loads(ctx3["xray_conf"].read_text(encoding="utf-8"))
            state3 = json.loads(ctx3["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(
                sorted(o["tag"] for o in conf3["outbounds"]),
                sorted(o["tag"] for o in state3["outbounds"]),
            )
            self.assertIn("proxy1", [o["tag"] for o in conf3["outbounds"]])
            self.assertEqual(conf3["routing"]["rules"][-1]["outboundTag"], "proxy3")

            # 5. CLI flock contention fails fast & unsupported subcommand ("switch") is rejected
            lock_file = root / "hot_switch.lock"
            cli_res = run_sh(
                f"""
exec 8>"{lock_file}"
flock -x 8
FSS_XRAY_HOT_SWITCH_SKIP_SOURCE=1 HOT_SWITCH_LOCK_FILE="{lock_file}" sh "{HOT_SWITCH_PATH}" stage 3
""",
            )
            self.assertNotEqual(cli_res.returncode, 0)
            self.assertIn("已有单节点热切任务在执行", cli_res.stdout + cli_res.stderr)

            bad_cmd = run_sh(
                f'FSS_XRAY_HOT_SWITCH_SKIP_SOURCE=1 HOT_SWITCH_LOCK_FILE="{root}/bad.lock" sh "{HOT_SWITCH_PATH}" switch 3'
            )
            self.assertNotEqual(bad_cmd.returncode, 0)
            self.assertIn("Usage:", bad_cmd.stdout + bad_cmd.stderr)

    def test_fault_injection_rollbacks_and_ineligible_nodes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ob1 = make_outbound("vless", "203.0.113.1", 443, "proxy1")
            initial = make_initial_runtime_conf("proxy1", ob1)
            ob10 = make_outbound("vless", "203.0.113.10", 443, "proxy10")
            ob20 = make_outbound("trojan", "198.51.100.20", 443, "proxy20")

            nodes = {
                "10": {"type": "4", "outbound": ob10},
                "20": {"type": "5", "outbound": ob20},
                "30": {"type": "4", "multi_outbounds": True, "outbound": ob10},
                "31": {"type": "0", "ss_obfs": "tls", "outbound": ob10},
                "32": {"type": "1", "outbound": ob10},  # SSR non-Xray
                "33": {"type": "4", "xray_use_json": "1", "xray_json": '{"dns":{},"outbounds":[{"protocol":"vless"}]}', "outbound": ob10},
            }
            hops = {"10": ["10", "20"]}

            # Case 1: Batched AddOutbound fails mid-batch on 2nd hop (proxy10) -> proxy20 was live & must be cleaned up
            ctx1 = self._run_hot_switch_harness(
                root / "c1" if not (root / "c1").mkdir() else root / "c1",
                initial,
                nodes,
                hops,
                "hot_switch_single_node 10",
                extra_env={"FAKE_ADO_FAIL_TAG": "proxy10"},
            )
            self.assertNotEqual(ctx1["res"].returncode, 0)
            log1 = ctx1["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertIn("XRAY_ADO:proxy20,proxy10", log1)
            self.assertIn("XAPI_RM:proxy20", log1)
            self.assertFalse(any(l.startswith("XRAY_ADRULES:") for l in log1), log1)
            s1 = json.loads(ctx1["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(sorted(o["tag"] for o in s1["outbounds"]), ["api", "proxy1"])
            c1_disk = json.loads(ctx1["xray_conf"].read_text(encoding="utf-8"))
            self.assertEqual(c1_disk["routing"]["rules"][-1]["outboundTag"], "proxy1")

            # Case 2: xapi-tool routing-remove-rule fails once -> fast zero-gap rollback removes staged rule, 0 adrules calls
            c2_dir = root / "c2"
            c2_dir.mkdir()
            fail_once = c2_dir / "rm_rule_fail_once"
            fail_once.write_text("1", encoding="utf-8")
            ctx2 = self._run_hot_switch_harness(
                c2_dir,
                initial,
                nodes,
                hops,
                "hot_switch_single_node 10",
                extra_env={"FAKE_XAPI_RM_RULE_FAIL_ONCE_FILE": str(fail_once)},
            )
            self.assertNotEqual(ctx2["res"].returncode, 0)
            log2 = ctx2["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertIn("XAPI_RM_RULE_FAIL_ONCE", log2)
            self.assertFalse(any(l.startswith("XRAY_ADRULES:") for l in log2), log2)
            self.assertIn("XAPI_RM:proxy10", log2)
            self.assertIn("XAPI_RM:proxy20", log2)
            s2 = json.loads(ctx2["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(sorted(o["tag"] for o in s2["outbounds"]), ["api", "proxy1"])
            self.assertEqual(s2["rules"], [{"rule_tag": "", "tag": "api"}, {"rule_tag": "fss_default", "tag": "proxy1"}])
            c2_disk = json.loads(ctx2["xray_conf"].read_text(encoding="utf-8"))
            self.assertEqual(c2_disk["routing"]["rules"][-1]["outboundTag"], "proxy1")

            # Case 3: Post-switch readback mismatch -> fast zero-gap rollback re-adds old rule BEFORE removing new rule (0 adrules)
            c3_dir = root / "c3"
            c3_dir.mkdir()
            rb_mismatch = c3_dir / "rb_mismatch"
            rb_mismatch.write_text("1", encoding="utf-8")
            ctx3 = self._run_hot_switch_harness(
                c3_dir,
                initial,
                nodes,
                hops,
                "hot_switch_single_node 10",
                extra_env={"FAKE_READBACK_MISMATCH_ONCE_FILE": str(rb_mismatch)},
            )
            self.assertNotEqual(ctx3["res"].returncode, 0)
            log3 = ctx3["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertFalse(any(l.startswith("XRAY_ADRULES:") for l in log3), log3)
            readd_idx = next(i for i, l in enumerate(log3) if l == "XAPI_ADD_RULE:fss_default->proxy1:tcp,udp")
            rm_new_idx = next(i for i, l in enumerate(log3) if l.startswith("XAPI_RM_RULE:fss_default__g"))
            self.assertLess(readd_idx, rm_new_idx, log3)
            s3 = json.loads(ctx3["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(sorted(o["tag"] for o in s3["outbounds"]), ["api", "proxy1"])
            self.assertEqual(s3["rules"], [{"rule_tag": "", "tag": "api"}, {"rule_tag": "fss_default", "tag": "proxy1"}])

            # Case 4: Live routing drift detected at preflight -> aborts before any ADO or disk write
            c4_dir = root / "c4"
            c4_dir.mkdir()
            ctx4 = self._run_hot_switch_harness(
                c4_dir,
                initial,
                nodes,
                hops,
                f"""
jq '.rules = [{{"rule_tag":"drifted","tag":"proxy999"}}]' "{c4_dir}/xray_state.json" > "{c4_dir}/s.tmp" && mv "{c4_dir}/s.tmp" "{c4_dir}/xray_state.json"
hot_switch_single_node 10
""",
            )
            self.assertNotEqual(ctx4["res"].returncode, 0)
            self.assertFalse(ctx4["xray_log"].exists())

            # Case 5: Ineligible targets (custom multi-outbound, SS TLS obfs, SSR, custom JSON with dns) degrade cleanly
            c5_dir = root / "c5"
            c5_dir.mkdir()
            ctx5 = self._run_hot_switch_harness(
                c5_dir,
                initial,
                nodes,
                hops,
                """
assert_fail hot_switch_single_node 30
assert_fail hot_switch_single_node 31
assert_fail hot_switch_single_node 32
assert_fail hot_switch_single_node 33
""",
            )
            self.assertEqual(ctx5["res"].returncode, 0, ctx5["res"].stdout + ctx5["res"].stderr)
            self.assertFalse(ctx5["xray_log"].exists())

    def test_twenty_consecutive_switches_gc_prevents_bloat_and_protects_ipv6_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ob1 = make_outbound("vless", "203.0.113.1", 443, "proxy1")
            v6_ob = make_outbound("vless", "2001:db8::9", 443, "fss_ipv6_out")
            v6_ob["streamSettings"]["sockopt"]["dialerProxy"] = "proxy90"
            v6_hop1 = make_outbound("trojan", "198.51.100.90", 443, "proxy90")
            v6_hop1["streamSettings"]["sockopt"]["dialerProxy"] = "proxy91"
            v6_hop2 = make_outbound("shadowsocks", "198.51.100.91", 8388, "proxy91")
            initial = make_initial_runtime_conf(
                "proxy1", ob1, with_ipv6_exit=True, extra_outbounds=[v6_ob, v6_hop1, v6_hop2]
            )

            protocols = ["vless", "trojan", "hysteria", "shadowsocks", "vmess"]
            type_map = {"vless": "4", "trojan": "5", "hysteria": "8", "shadowsocks": "0", "vmess": "3"}
            nodes = {}
            hops = {}
            for i in range(2, 23):
                proto = protocols[i % len(protocols)]
                nodes[str(i)] = {
                    "type": type_map[proto],
                    "ss_obfs": "",
                    "outbound": make_outbound(proto, f"203.0.113.{i}", 440 + i, f"proxy{i}"),
                }
            # Make node 22 chained through node 21
            hops["22"] = ["22", "21"]

            switch_cmds = "\n".join(f"hot_switch_single_node {i}" for i in range(2, 23))
            ctx = self._run_hot_switch_harness(root, initial, nodes, hops, switch_cmds)
            self.assertEqual(ctx["res"].returncode, 0, ctx["res"].stdout + ctx["res"].stderr)

            log_lines = ctx["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertFalse(any(l.startswith("XRAY_ADRULES:") for l in log_lines), log_lines)

            final_conf = json.loads(ctx["xray_conf"].read_text(encoding="utf-8"))
            final_state = json.loads(ctx["xray_state"].read_text(encoding="utf-8"))
            expected_tags = ["api", "fss_ipv6_out", "proxy21", "proxy22", "proxy90", "proxy91"]
            self.assertEqual(sorted(o["tag"] for o in final_conf["outbounds"]), expected_tags)
            self.assertEqual(sorted(o["tag"] for o in final_state["outbounds"]), expected_tags)
            # M2: primary proxy MUST remain outbounds[0] and api last even after 20+ GC cycles
            self.assertEqual(final_conf["outbounds"][0]["tag"], "proxy22")
            self.assertEqual(final_conf["outbounds"][-1]["tag"], "api")
            rule_tags = [r.get("ruleTag", "api") for r in final_conf["routing"]["rules"]]
            self.assertEqual(rule_tags[:2], ["api", "fss_in_ipv6_exit"])
            self.assertRegex(rule_tags[2], r"^fss_default__g\d+(_\d+)?$")
            self.assertEqual(len(rule_tags), 3)
            self.assertEqual(final_conf["routing"]["rules"][-1]["outboundTag"], "proxy22")

            # L2: Real consecutive single-node switches (NO manual JSON mutation!) generate a post-GC
            # config with fss_default__g* and proxy4_g* to test unmodified WAN reuse & skeleton rebuild
            single_dir = root / "real_single_switches"
            single_dir.mkdir()
            single_initial = make_initial_runtime_conf("proxy1", make_outbound("vless", "203.0.113.1", 443, "proxy1"))
            single_nodes = {
                "2": {"type": "5", "ss_obfs": "", "outbound": make_outbound("trojan", "203.0.113.2", 443, "proxy2")},
                "3": {"type": "8", "ss_obfs": "", "outbound": make_outbound("hysteria", "203.0.113.3", 8443, "proxy3")},
                "4": {"type": "4", "ss_obfs": "", "outbound": make_outbound("vless", "203.0.113.4", 443, "proxy4")},
            }
            single_cmds = f"""
hot_switch_single_node 2
hot_switch_single_node 3
hot_switch_single_node 4
jq '.["4"].outbound.settings.vnext[0].port = 9443' "{single_dir}/nodes.json" > "{single_dir}/nodes.tmp" && mv "{single_dir}/nodes.tmp" "{single_dir}/nodes.json"
hot_switch_single_node 4
"""
            ctx_single = self._run_hot_switch_harness(single_dir, single_initial, single_nodes, {}, single_cmds)
            self.assertEqual(ctx_single["res"].returncode, 0, ctx_single["res"].stdout + ctx_single["res"].stderr)
            before_single = json.loads(ctx_single["xray_conf"].read_text(encoding="utf-8"))
            self.assertRegex(before_single["outbounds"][0]["tag"], r"^proxy4_g\d+(_\d+)?$")
            self.assertEqual(before_single["outbounds"][-1]["tag"], "api")
            self.assertEqual(len(before_single["outbounds"]), 2)
            self.assertRegex(before_single["routing"]["rules"][-1]["ruleTag"], r"^fss_default__g\d+(_\d+)?$")
            self.assertEqual(
                before_single["routing"]["rules"][-1]["outboundTag"],
                before_single["outbounds"][0]["tag"],
            )

            reuse_fn = extract_fns(
                SSCONFIG_PATH,
                "fss_node_is_custom_json_ineligible",
                "can_reuse_wan_xray_config",
                "fss_xray_attach_hot_switch_skeleton",
            )
            reuse_res = run_sh(
                f"""
run() {{ "$@"; }}
fss_get_node_field_plain() {{ echo ""; }}
{reuse_fn}
WAN_ACTION=1
ss_basic_mode=2
ss_basic_type=4
ss_basic_xray_node_hot_switch=1

# 1. Real chained post-20-switch config MUST still be rejected by can_reuse_wan_xray_config
ssconf_basic_node=22
assert_fail can_reuse_wan_xray_config "{ctx['xray_conf']}" 22

# 2. Real unmodified post-consecutive-switch single-node config MUST be accepted by WAN reuse
ssconf_basic_node=4
can_reuse_wan_xray_config "{ctx_single['xray_conf']}" 4

# 3. With hot switch disabled, WAN reuse MUST reject the api-in config
ss_basic_xray_node_hot_switch=0
assert_fail can_reuse_wan_xray_config "{ctx_single['xray_conf']}" 4
ss_basic_xray_node_hot_switch=1

# 4. Skeleton rebuild MUST genuinely transform both the real single-node and real chained post-GC configs
fss_xray_attach_hot_switch_skeleton "{ctx_single['xray_conf']}" 4
ssconf_basic_node=22
fss_xray_attach_hot_switch_skeleton "{ctx['xray_conf']}" 22
"""
            )
            self.assertEqual(reuse_res.returncode, 0, reuse_res.stdout + reuse_res.stderr)

            rebuilt_single = json.loads(ctx_single["xray_conf"].read_text(encoding="utf-8"))
            self.assertNotEqual(before_single["routing"]["rules"][-1]["ruleTag"], "fss_default")
            self.assertEqual(rebuilt_single["routing"]["rules"][-1]["ruleTag"], "fss_default")
            self.assertNotEqual(before_single["outbounds"][0]["tag"], "proxy4")
            self.assertEqual(rebuilt_single["outbounds"][0]["tag"], "proxy4")
            self.assertEqual(rebuilt_single["routing"]["rules"][-1]["outboundTag"], "proxy4")
            self.assertEqual(rebuilt_single["outbounds"][-1]["tag"], "api")

            rebuilt_chained = json.loads(ctx["xray_conf"].read_text(encoding="utf-8"))
            self.assertNotEqual(final_conf["routing"]["rules"][-1]["ruleTag"], "fss_default")
            self.assertEqual(rebuilt_chained["routing"]["rules"][-1]["ruleTag"], "fss_default")
            self.assertEqual(rebuilt_chained["outbounds"][0]["tag"], "proxy22")
            self.assertEqual(rebuilt_chained["outbounds"][-1]["tag"], "api")
            self.assertEqual(sorted(o["tag"] for o in rebuilt_chained["outbounds"]), expected_tags)
            self.assertEqual(
                [r.get("ruleTag", "api") for r in rebuilt_chained["routing"]["rules"]],
                ["api", "fss_in_ipv6_exit", "fss_default"],
            )

    def test_p2a_xapi_routing_silent_noop_adrules_fallback_and_noop_shortcut(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ob1 = make_outbound("vless", "203.0.113.1", 443, "proxy1")
            ob1["streamSettings"]["sockopt"]["tcpKeepAliveIdle"] = 60
            ob1["streamSettings"]["sockopt"]["tcpKeepAliveInterval"] = 15
            initial = make_initial_runtime_conf("proxy1", ob1)
            ob10 = make_outbound("vless", "203.0.113.10", 443, "proxy10")
            ob20 = make_outbound("trojan", "198.51.100.20", 443, "proxy20")
            nodes = {
                "1": {"type": "4", "outbound": ob1},
                "10": {"type": "4", "outbound": ob10},
                "20": {"type": "5", "outbound": ob20},
            }
            hops = {"10": ["10", "20"]}

            # 1. No-op shortcut: re-applying identical active node skips ado & routing writes while refreshing ignlist bypass
            c_noop = root / "noop"
            c_noop.mkdir()
            ctx_noop = self._run_hot_switch_harness(c_noop, initial, nodes, {}, "hot_switch_single_node 1")
            self.assertEqual(ctx_noop["res"].returncode, 0, ctx_noop["res"].stdout + ctx_noop["res"].stderr)
            self.assertFalse(ctx_noop["xray_log"].exists())
            self.assertIn("-! add ignlist 203.0.113.1", ctx_noop["ipset_log"].read_text(encoding="utf-8").splitlines())

            # 2. H1 regression: routing-add-rule silent no-op (rc=0 without mutating Xray) MUST NOT delete old_default_tag
            c_add_noop = root / "add_noop"
            c_add_noop.mkdir()
            add_noop_flag = c_add_noop / "add_noop"
            add_noop_flag.write_text("1", encoding="utf-8")
            ctx_add = self._run_hot_switch_harness(
                c_add_noop,
                initial,
                nodes,
                hops,
                "hot_switch_single_node 10",
                extra_env={"FAKE_XAPI_ADD_RULE_SILENT_NOOP_ONCE_FILE": str(add_noop_flag)},
            )
            self.assertNotEqual(ctx_add["res"].returncode, 0)
            log_add = ctx_add["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertIn("XAPI_ADD_RULE_SILENT_NOOP", log_add)
            self.assertNotIn("XAPI_RM_RULE:fss_default", log_add)
            self.assertFalse(any(l.startswith("XRAY_ADRULES:") for l in log_add), log_add)
            self.assertIn("XAPI_RM:proxy10", log_add)
            self.assertIn("XAPI_RM:proxy20", log_add)
            s_add = json.loads(ctx_add["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(sorted(o["tag"] for o in s_add["outbounds"]), ["api", "proxy1"])
            self.assertEqual(s_add["rules"], [{"rule_tag": "", "tag": "api"}, {"rule_tag": "fss_default", "tag": "proxy1"}])

            # 3. routing-remove-rule silent no-op (rc=0 leaving both old & new rules) -> readback catches & xapi removes new rule
            c_rm_noop = root / "rm_noop"
            c_rm_noop.mkdir()
            rm_noop_flag = c_rm_noop / "rm_noop"
            rm_noop_flag.write_text("1", encoding="utf-8")
            ctx_rm = self._run_hot_switch_harness(
                c_rm_noop,
                initial,
                nodes,
                hops,
                "hot_switch_single_node 10",
                extra_env={"FAKE_XAPI_RM_RULE_SILENT_NOOP_ONCE_FILE": str(rm_noop_flag)},
            )
            self.assertNotEqual(ctx_rm["res"].returncode, 0)
            log_rm = ctx_rm["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertIn("XAPI_RM_RULE_SILENT_NOOP", log_rm)
            self.assertFalse(any(l.startswith("XRAY_ADRULES:") for l in log_rm), log_rm)
            self.assertTrue(any(l.startswith("XAPI_RM_RULE:fss_default__g") for l in log_rm), log_rm)
            s_rm = json.loads(ctx_rm["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(sorted(o["tag"] for o in s_rm["outbounds"]), ["api", "proxy1"])
            self.assertEqual(s_rm["rules"], [{"rule_tag": "", "tag": "api"}, {"rule_tag": "fss_default", "tag": "proxy1"}])

            # 4. xapi-tool rollback itself fails -> escalates to xray api adrules ultimate fallback and cleans outbounds
            c_fb = root / "adrules_fallback"
            c_fb.mkdir()
            fb_rm_fail = c_fb / "rm_fail"
            fb_rm_fail.write_text("1", encoding="utf-8")
            ctx_fb = self._run_hot_switch_harness(
                c_fb,
                initial,
                nodes,
                hops,
                "hot_switch_single_node 10",
                extra_env={
                    "FAKE_XAPI_RM_RULE_FAIL_ONCE_FILE": str(fb_rm_fail),
                    "FAKE_XAPI_RM_RULE_FAIL_PREFIX": "fss_default__g",
                },
            )
            self.assertNotEqual(ctx_fb["res"].returncode, 0)
            log_fb = ctx_fb["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertTrue(any(l.startswith("XRAY_ADRULES:") for l in log_fb), log_fb)
            self.assertIn("XAPI_RM:proxy10", log_fb)
            self.assertIn("XAPI_RM:proxy20", log_fb)
            s_fb = json.loads(ctx_fb["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(sorted(o["tag"] for o in s_fb["outbounds"]), ["api", "proxy1"])
            self.assertEqual(s_fb["rules"], [{"rule_tag": "", "tag": "api"}, {"rule_tag": "fss_default", "tag": "proxy1"}])

            # 5. Double rollback failure (both xapi-tool rollback remove and adrules fail) -> Fail-Closed keeps live outbounds intact
            c_dbl = root / "double_rollback_fail"
            c_dbl.mkdir()
            dbl_rb = c_dbl / "rb_mismatch"
            dbl_rb.write_text("1", encoding="utf-8")
            ctx_dbl = self._run_hot_switch_harness(
                c_dbl,
                initial,
                nodes,
                hops,
                "hot_switch_single_node 10",
                extra_env={
                    "FAKE_READBACK_MISMATCH_ONCE_FILE": str(dbl_rb),
                    "FAKE_XAPI_RM_RULE_FAIL_PREFIX": "fss_default__g",
                    "FAKE_ADRULES_FAIL": "1",
                },
            )
            self.assertNotEqual(ctx_dbl["res"].returncode, 0)
            log_dbl = ctx_dbl["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertIn("XRAY_ADRULES_FAIL", log_dbl)
            self.assertNotIn("XAPI_RM:proxy10", log_dbl)
            self.assertNotIn("XAPI_RM:proxy20", log_dbl)

            # 6. H2 regression: rollback routing-add-rule silent no-op + adrules fail MUST NOT delete new_default_tag
            c_h2 = root / "h2_rollback_add_noop"
            c_h2.mkdir()
            h2_initial = json.loads(json.dumps(initial))
            h2_initial["routing"]["rules"][-1]["ruleTag"] = "fss_default__g100"
            h2_rb = c_h2 / "rb_mismatch"
            h2_rb.write_text("1", encoding="utf-8")
            ctx_h2 = self._run_hot_switch_harness(
                c_h2,
                h2_initial,
                nodes,
                hops,
                "hot_switch_single_node 10",
                extra_env={
                    "FAKE_READBACK_MISMATCH_ONCE_FILE": str(h2_rb),
                    "FAKE_XAPI_ADD_RULE_SILENT_NOOP_PREFIX": "fss_default__g100",
                    "FAKE_ADRULES_FAIL": "1",
                },
            )
            self.assertNotEqual(ctx_h2["res"].returncode, 0)
            log_h2 = ctx_h2["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertIn("XAPI_ADD_RULE_SILENT_NOOP_PREFIX:fss_default__g100", log_h2)
            # Only the forward removal of fss_default__g100 happened; the staged rule MUST remain live (0 gap!)
            rm_rules_h2 = [l for l in log_h2 if l.startswith("XAPI_RM_RULE:")]
            self.assertEqual(rm_rules_h2, ["XAPI_RM_RULE:fss_default__g100"], log_h2)
            s_h2 = json.loads(ctx_h2["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(len(s_h2["rules"]), 2)
            self.assertEqual(s_h2["rules"][-1]["tag"], "proxy10")
            self.assertNotIn("XAPI_RM:proxy10", log_h2)

            # 7. M1 & Low #3 regressions: malformed outbound fails closed; degenerate/misordered skeletons rejected
            bad_ob = root / "bad_ob.json"
            bad_ob.write_text('{"protocol":"vless","settings":"bad"}\n', encoding="utf-8")
            good_ob = root / "good_ob.json"
            good_ob.write_text(json.dumps(ob10), encoding="utf-8")
            degen_skel = root / "degen_skel.json"
            degen_cfg = json.loads(json.dumps(initial))
            degen_cfg["routing"]["rules"] = [
                {"type": "field", "inboundTag": ["api-in"], "ruleTag": "fss_default", "outboundTag": "api"}
            ]
            degen_skel.write_text(json.dumps(degen_cfg), encoding="utf-8")
            misord_skel = root / "misord_skel.json"
            misord_cfg = json.loads(json.dumps(initial))
            misord_cfg["routing"]["rules"] = list(reversed(misord_cfg["routing"]["rules"]))
            misord_skel.write_text(json.dumps(misord_cfg), encoding="utf-8")

            m1_res = run_sh(
                f"""
run() {{ "$@"; }}
FSS_XRAY_HOT_SWITCH_SKIP_SOURCE=1 FSS_XRAY_HOT_SWITCH_LIB_ONLY=1 . "{HOT_SWITCH_PATH}"
assert_fail hot_switch_normalize_outbound_file "{bad_ob}" "{root}/out_bad.json" "" "{root}/addr_bad.txt"
assert_fail hot_switch_normalize_outbound_file "{good_ob}" "{root}/out_good.json" "" "{root}/no_such_dir/addr.txt"
assert_fail hot_switch_config_skeleton_ok "{degen_skel}"
assert_fail hot_switch_config_skeleton_ok "{misord_skel}"
"""
            )
            self.assertEqual(m1_res.returncode, 0, m1_res.stdout + m1_res.stderr)

    def test_p2a_review_regressions_h1_m2_and_three_hop_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ob1 = make_outbound("vless", "203.0.113.1", 443, "proxy1")
            initial = make_initial_runtime_conf("proxy1", ob1)

            # 1. H1 end-to-end: 2-hop chain proxy4 -> proxy5 where front hop #5 is a 1-byte newline "\n"
            # MUST abort before any ado/route/GC mutation, keeping proxy1 intact on disk and in live state.
            h1_dir = root / "h1_blank_hop"
            h1_dir.mkdir()
            h1_nodes = {
                "4": {"type": "4", "outbound": make_outbound("vless", "203.0.113.4", 443, "proxy4")},
                "5": {"type": "5", "raw_outbound_text": "\n"},
            }
            ctx_h1 = self._run_hot_switch_harness(
                h1_dir, initial, h1_nodes, {"4": ["4", "5"]}, "hot_switch_single_node 4"
            )
            self.assertNotEqual(ctx_h1["res"].returncode, 0)
            self.assertFalse(ctx_h1["xray_log"].exists())
            s_h1 = json.loads(ctx_h1["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(sorted(o["tag"] for o in s_h1["outbounds"]), ["api", "proxy1"])
            self.assertEqual(
                s_h1["rules"],
                [{"rule_tag": "", "tag": "api"}, {"rule_tag": "fss_default", "tag": "proxy1"}],
            )
            disk_h1 = json.loads(ctx_h1["xray_conf"].read_text(encoding="utf-8"))
            self.assertEqual(disk_h1, initial)

            # 2. H1 unit checks: normalize, slurp, and pre-ado batch integrity validation
            u_dir = root / "h1_units"
            u_dir.mkdir()
            prev_conf = u_dir / "prev.json"
            prev_conf.write_text(json.dumps(initial), encoding="utf-8")
            blank_ob = u_dir / "blank.json"
            blank_ob.write_text("\n", encoding="utf-8")
            multi_ob = u_dir / "multi.json"
            multi_ob.write_text(
                json.dumps(make_outbound("vless", "203.0.113.4", 443, "proxy4"))
                + "\n"
                + json.dumps(make_outbound("trojan", "203.0.113.5", 443, "proxy5"))
                + "\n",
                encoding="utf-8",
            )
            arr_ob = u_dir / "arr.json"
            arr_ob.write_text("[]\n", encoding="utf-8")
            noproto_ob = u_dir / "noproto.json"
            noproto_ob.write_text('{"tag":"proxy4","settings":{}}\n', encoding="utf-8")
            p5_ob = make_outbound("trojan", "198.51.100.5", 443, "proxy5")
            p4_ob = make_outbound("vless", "203.0.113.4", 443, "proxy4")
            p4_ob["streamSettings"]["sockopt"]["dialerProxy"] = "proxy5"
            p5_file = u_dir / "p5.json"
            p4_file = u_dir / "p4.json"
            p5_file.write_text(json.dumps(p5_ob), encoding="utf-8")
            p4_file.write_text(json.dumps(p4_ob), encoding="utf-8")

            plan_blank = u_dir / "plan_blank.tsv"
            plan_blank.write_text(f"1|proxy5|{blank_ob}|198.51.100.5\n2|proxy4|{p4_file}|203.0.113.4\n", encoding="utf-8")
            plan_wrong_order = u_dir / "plan_wrong_order.tsv"
            plan_wrong_order.write_text(f"1|proxy4|{p5_file}|198.51.100.5\n2|proxy5|{p4_file}|203.0.113.4\n", encoding="utf-8")
            plan_ok = u_dir / "plan_ok.tsv"
            plan_ok.write_text(f"1|proxy5|{p5_file}|198.51.100.5\n2|proxy4|{p4_file}|203.0.113.4\n", encoding="utf-8")

            batch_dangling = u_dir / "batch_dangling.json"
            batch_dangling.write_text(json.dumps([p4_ob]), encoding="utf-8")
            batch_reversed = u_dir / "batch_reversed.json"
            batch_reversed.write_text(json.dumps([p4_ob, p5_ob]), encoding="utf-8")
            batch_dup = u_dir / "batch_dup.json"
            batch_dup.write_text(json.dumps([p5_ob, p5_ob]), encoding="utf-8")
            batch_ok = u_dir / "batch_ok.json"
            batch_ok.write_text(json.dumps([p5_ob, p4_ob]), encoding="utf-8")

            h1_unit_res = run_sh(
                f"""
run() {{ "$@"; }}
FSS_XRAY_HOT_SWITCH_SKIP_SOURCE=1 FSS_XRAY_HOT_SWITCH_LIB_ONLY=1 . "{HOT_SWITCH_PATH}"
assert_fail hot_switch_normalize_outbound_file "{blank_ob}" "{u_dir}/n1.json" "" "{u_dir}/a1.txt"
assert_fail hot_switch_normalize_outbound_file "{multi_ob}" "{u_dir}/n2.json" "" "{u_dir}/a2.txt"
assert_fail hot_switch_normalize_outbound_file "{arr_ob}" "{u_dir}/n3.json" "" "{u_dir}/a3.txt"
assert_fail hot_switch_normalize_outbound_file "{noproto_ob}" "{u_dir}/n4.json" "" "{u_dir}/a4.txt"
assert_fail hot_switch_slurp_planned_outbounds "{plan_blank}" "{u_dir}/s_blank.json"
assert_fail hot_switch_slurp_planned_outbounds "{plan_wrong_order}" "{u_dir}/s_order.json"
hot_switch_slurp_planned_outbounds "{plan_ok}" "{u_dir}/s_ok.json"
assert_fail hot_switch_validate_planned_batch "{prev_conf}" "{batch_dangling}" "proxy4"
assert_fail hot_switch_validate_planned_batch "{prev_conf}" "{batch_reversed}" "proxy4"
assert_fail hot_switch_validate_planned_batch "{prev_conf}" "{batch_dup}" "proxy5"
assert_fail hot_switch_validate_planned_batch "{prev_conf}" "{batch_ok}" "proxy_missing"
hot_switch_validate_planned_batch "{prev_conf}" "{batch_ok}" "proxy4"
"""
            )
            self.assertEqual(h1_unit_res.returncode, 0, h1_unit_res.stdout + h1_unit_res.stderr)

            # 3. M2a: Single node edited in-place (proxy4 -> proxy4_g<ts>) then re-submitted identically
            # MUST hit zero-write no-op shortcut: 0 ado, 0 routing writes, 0 GC removals, ignlist refreshed.
            m2a_dir = root / "m2_single"
            m2a_dir.mkdir()
            m2a_nodes = {
                "4": {"type": "0", "ss_obfs": "", "outbound": make_outbound("shadowsocks", "203.0.113.4", 8388, "proxy4")},
            }
            m2a_calls = f"""
hot_switch_single_node 4
jq '.["4"].outbound.settings.servers[0].port = 9388' "{m2a_dir}/nodes.json" > "{m2a_dir}/nodes.tmp" && mv "{m2a_dir}/nodes.tmp" "{m2a_dir}/nodes.json"
hot_switch_single_node 4
cp -f "{m2a_dir}/xray.json" "{m2a_dir}/before_resubmit.json"
: > "{m2a_dir}/xray_api.log"
: > "{m2a_dir}/ipset.log"
hot_switch_single_node 4
"""
            ctx_m2a = self._run_hot_switch_harness(m2a_dir, initial, m2a_nodes, {}, m2a_calls)
            self.assertEqual(ctx_m2a["res"].returncode, 0, ctx_m2a["res"].stdout + ctx_m2a["res"].stderr)
            self.assertEqual(ctx_m2a["xray_log"].read_text(encoding="utf-8").strip(), "")
            self.assertIn("-! add ignlist 203.0.113.4", ctx_m2a["ipset_log"].read_text(encoding="utf-8").splitlines())
            before_m2a = json.loads((m2a_dir / "before_resubmit.json").read_text(encoding="utf-8"))
            after_m2a = json.loads(ctx_m2a["xray_conf"].read_text(encoding="utf-8"))
            self.assertRegex(before_m2a["outbounds"][0]["tag"], r"^proxy4_g\d+(_\d+)?$")
            self.assertEqual(after_m2a, before_m2a)

            # 4. M2b: 2-hop chain edited in-place (proxy10_g<ts> -> proxy20_g<ts>) then re-submitted identically
            # MUST hit zero-write no-op shortcut: 0 ado, 0 routing writes, ignlist refreshed for both hops.
            m2b_dir = root / "m2_chain"
            m2b_dir.mkdir()
            m2b_nodes = {
                "10": {"type": "4", "outbound": make_outbound("vless", "203.0.113.10", 443, "proxy10")},
                "20": {"type": "5", "outbound": make_outbound("trojan", "198.51.100.20", 443, "proxy20")},
            }
            m2b_calls = f"""
hot_switch_single_node 10
jq '.["10"].outbound.settings.vnext[0].port = 8443 | .["20"].outbound.settings.servers[0].port = 9443' "{m2b_dir}/nodes.json" > "{m2b_dir}/nodes.tmp" && mv "{m2b_dir}/nodes.tmp" "{m2b_dir}/nodes.json"
hot_switch_single_node 10
cp -f "{m2b_dir}/xray.json" "{m2b_dir}/before_resubmit.json"
: > "{m2b_dir}/xray_api.log"
: > "{m2b_dir}/ipset.log"
hot_switch_single_node 10
"""
            ctx_m2b = self._run_hot_switch_harness(m2b_dir, initial, m2b_nodes, {"10": ["10", "20"]}, m2b_calls)
            self.assertEqual(ctx_m2b["res"].returncode, 0, ctx_m2b["res"].stdout + ctx_m2b["res"].stderr)
            self.assertEqual(ctx_m2b["xray_log"].read_text(encoding="utf-8").strip(), "")
            ipset_m2b = ctx_m2b["ipset_log"].read_text(encoding="utf-8").splitlines()
            self.assertIn("-! add ignlist 198.51.100.20", ipset_m2b)
            self.assertIn("-! add ignlist 203.0.113.10", ipset_m2b)
            before_m2b = json.loads((m2b_dir / "before_resubmit.json").read_text(encoding="utf-8"))
            after_m2b = json.loads(ctx_m2b["xray_conf"].read_text(encoding="utf-8"))
            self.assertRegex(before_m2b["outbounds"][0]["tag"], r"^proxy10_g\d+(_\d+)?$")
            self.assertRegex(
                before_m2b["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"],
                r"^proxy20_g\d+(_\d+)?$",
            )
            self.assertEqual(after_m2b, before_m2b)

            # 5. L2: 3-hop chain (#30 -> #20 -> #10) injected in a SINGLE dialer-first batch ado call
            h3_dir = root / "three_hop_batch"
            h3_dir.mkdir()
            h3_nodes = {
                "10": {"type": "0", "ss_obfs": "", "outbound": make_outbound("shadowsocks", "198.51.100.10", 8388, "proxy10")},
                "20": {"type": "5", "outbound": make_outbound("trojan", "198.51.100.20", 443, "proxy20")},
                "30": {"type": "4", "outbound": make_outbound("vless", "203.0.113.30", 443, "proxy30")},
            }
            ctx_h3 = self._run_hot_switch_harness(
                h3_dir, initial, h3_nodes, {"30": ["30", "20", "10"]}, "hot_switch_single_node 30"
            )
            self.assertEqual(ctx_h3["res"].returncode, 0, ctx_h3["res"].stdout + ctx_h3["res"].stderr)
            log_h3 = ctx_h3["xray_log"].read_text(encoding="utf-8").splitlines()
            ado_h3 = [l for l in log_h3 if l.startswith("XRAY_ADO:")]
            self.assertEqual(ado_h3, ["XRAY_ADO:proxy10,proxy20,proxy30"], log_h3)
            self.assertFalse(any(l.startswith("XRAY_ADRULES:") for l in log_h3), log_h3)
            self.assertIn("XAPI_RM:proxy1", log_h3)
            ipset_h3 = ctx_h3["ipset_log"].read_text(encoding="utf-8").splitlines()
            self.assertIn("-! add ignlist 198.51.100.10", ipset_h3)
            self.assertIn("-! add ignlist 198.51.100.20", ipset_h3)
            self.assertIn("-! add ignlist 203.0.113.30", ipset_h3)

            conf_h3 = json.loads(ctx_h3["xray_conf"].read_text(encoding="utf-8"))
            state_h3 = json.loads(ctx_h3["xray_state"].read_text(encoding="utf-8"))
            self.assertEqual(sorted(o["tag"] for o in conf_h3["outbounds"]), ["api", "proxy10", "proxy20", "proxy30"])
            self.assertEqual(sorted(o["tag"] for o in state_h3["outbounds"]), ["api", "proxy10", "proxy20", "proxy30"])
            self.assertEqual(conf_h3["outbounds"][0]["tag"], "proxy30")
            self.assertEqual(conf_h3["outbounds"][-1]["tag"], "api")
            obs_by_tag = {o["tag"]: o for o in conf_h3["outbounds"]}
            self.assertEqual(obs_by_tag["proxy30"]["streamSettings"]["sockopt"]["dialerProxy"], "proxy20")
            self.assertEqual(obs_by_tag["proxy20"]["streamSettings"]["sockopt"]["dialerProxy"], "proxy10")
            self.assertNotIn("dialerProxy", obs_by_tag["proxy10"]["streamSettings"]["sockopt"])
            self.assertRegex(conf_h3["routing"]["rules"][-1]["ruleTag"], r"^fss_default__g\d+(_\d+)?$")
            self.assertEqual(conf_h3["routing"]["rules"][-1]["outboundTag"], "proxy30")

    def test_p2a_round2_regressions_h2_gc_desync_and_m4_tag_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nodes_456 = {
                str(i): {"type": "4", "outbound": make_outbound("vless", f"203.0.113.{i}", 443, f"proxy{i}")}
                for i in (4, 5, 6)
            }

            # 1. H2a (control) & H2b (GC pruned.json mv failure): exact pr166_repro.py coverage
            for inject, subname in ((False, "h2_control"), (True, "h2_gc_mv_fail")):
                cdir = root / subname
                cdir.mkdir()
                initial = make_initial_runtime_conf("proxy4", make_outbound("vless", "203.0.113.4", 8443, "proxy4"))
                fault = (
                    """
mv() {
    case "$2" in
        */pruned.json) echo INJECTED_GC_WRITE_FAILURE > "$HOT_SWITCH_STATE_DIR/fault"; return 1 ;;
    esac
    command mv "$@"
}
"""
                    if inject
                    else ""
                )
                commands = (
                    "hot_switch_single_node 4 || exit 91\n"
                    + fault
                    + "hot_switch_single_node 5 || exit 92\n"
                    + "unset -f mv\n"
                    + "hot_switch_single_node 6\n"
                )
                ctx = self._run_hot_switch_harness(cdir, initial, nodes_456, {"6": ["6", "4"]}, commands)
                state = json.loads(ctx["xray_state"].read_text(encoding="utf-8"))
                live = {ob["tag"]: ob for ob in state["outbounds"]}
                target = state["rules"][-1]["tag"]
                details = ctx["res"].stdout + ctx["res"].stderr + (
                    ctx["xray_log"].read_text(encoding="utf-8") if ctx["xray_log"].exists() else ""
                )
                if inject:
                    self.assertTrue((cdir / "hot_state/fault").exists(), details)
                    self.assertEqual(ctx["res"].returncode, 92, details)
                    self.assertEqual(target, "proxy5", details)
                    self.assertIn("proxy5", live, details)
                    self.assertTrue((cdir / "hot_state/desync").exists(), details)
                else:
                    self.assertEqual(ctx["res"].returncode, 0, details)
                    self.assertEqual(target, "proxy6", details)
                    self.assertIn("proxy6", live, details)
                    dialer = live["proxy6"]["streamSettings"]["sockopt"]["dialerProxy"]
                    self.assertIn(dialer, sorted(live), details)
                    self.assertEqual(live[dialer]["settings"]["vnext"][0]["port"], 443, details)

            # 2. H2 desync persistence & auto-clear: subsequent hot switch on SAME Xray PID is blocked;
            # restarting Xray (new PID) clears desync sentinel automatically.
            d_dir = root / "h2_desync_block_and_clear"
            d_dir.mkdir()
            d_initial = make_initial_runtime_conf("proxy4", make_outbound("vless", "203.0.113.4", 8443, "proxy4"))
            d_commands = f"""
hot_switch_single_node 4
mv() {{
    case "$2" in
        */pruned.json) return 1 ;;
    esac
    command mv "$@"
}}
assert_fail hot_switch_single_node 5
unset -f mv
[ -f "${{HOT_SWITCH_DESYNC_FILE}}" ]
: > "{d_dir}/xray_api.log"
# Same Xray PID (5555) MUST stay blocked by desync sentinel with 0 API writes
assert_fail hot_switch_single_node 6
[ ! -s "{d_dir}/xray_api.log" ]
[ -f "${{HOT_SWITCH_DESYNC_FILE}}" ]
# Concurrent webtest xray (multiple PIDs: 7777 5555) MUST fail closed and MUST NOT clear desync sentinel
pidof() {{ [ "$1" = "xray" ] && echo "7777 5555"; }}
assert_fail hot_switch_single_node 6
[ ! -s "{d_dir}/xray_api.log" ]
[ -f "${{HOT_SWITCH_DESYNC_FILE}}" ]
# Simulate fresh Xray restart (new single PID 6666 + clean synced config) -> sentinel auto-clears
pidof() {{ [ "$1" = "xray" ] && echo 6666; }}
jq '.outbounds = (.outbounds | map(select(.tag == "proxy5" or .tag == "api")))' "{d_dir}/xray.json" > "{d_dir}/clean.json" && mv "{d_dir}/clean.json" "{d_dir}/xray.json"
hot_switch_single_node 6
[ ! -f "${{HOT_SWITCH_DESYNC_FILE}}" ]
"""
            ctx_d = self._run_hot_switch_harness(d_dir, d_initial, nodes_456, {"6": ["6", "4"]}, d_commands)
            self.assertEqual(ctx_d["res"].returncode, 0, ctx_d["res"].stdout + ctx_d["res"].stderr)
            d_log = ctx_d["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertEqual([l for l in d_log if l.startswith("XRAY_ADO:")], ["XRAY_ADO:proxy4,proxy6"], d_log)
            d_state = json.loads(ctx_d["xray_state"].read_text(encoding="utf-8"))
            d_live = {ob["tag"]: ob for ob in d_state["outbounds"]}
            self.assertEqual(d_state["rules"][-1]["tag"], "proxy6")
            self.assertEqual(d_live["proxy6"]["streamSettings"]["sockopt"]["dialerProxy"], "proxy4")
            self.assertIn("proxy4", d_live)

            # 3. H2 Layer-1 standalone (L3): generate a REAL normalized generation outbound (including
            # tcpKeepAliveIdle=60 / tcpKeepAliveInterval=15), leave it on disk via GC mv failure,
            # remove the desync marker, and verify ONLY $live_reachable prevents reusing the dead tag.
            u_dir = root / "h2_unreachable_residual"
            u_dir.mkdir()
            u_initial = make_initial_runtime_conf("proxy4", make_outbound("vless", "203.0.113.4", 8443, "proxy4"))
            u_commands = """
hot_switch_single_node 4
mv() {
    case "$2" in
        */pruned.json) return 1 ;;
    esac
    command mv "$@"
}
assert_fail hot_switch_single_node 5
unset -f mv
[ -s "$HOT_SWITCH_DESYNC_FILE" ]
mv "$HOT_SWITCH_DESYNC_FILE" "$HOT_SWITCH_STATE_DIR/saved-marker"
hot_switch_single_node 6
"""
            ctx_u = self._run_hot_switch_harness(u_dir, u_initial, nodes_456, {"6": ["6", "4"]}, u_commands)
            self.assertEqual(ctx_u["res"].returncode, 0, ctx_u["res"].stdout + ctx_u["res"].stderr)
            u_log = ctx_u["xray_log"].read_text(encoding="utf-8").splitlines()
            self.assertIn("XRAY_ADO:proxy4,proxy6", u_log)
            u_state = json.loads(ctx_u["xray_state"].read_text(encoding="utf-8"))
            u_live = {ob["tag"]: ob for ob in u_state["outbounds"]}
            self.assertEqual(u_state["rules"][-1]["tag"], "proxy6")
            self.assertEqual(u_live["proxy6"]["streamSettings"]["sockopt"]["dialerProxy"], "proxy4")
            self.assertIn("proxy4", u_live)
            self.assertEqual(u_live["proxy4"]["settings"]["vnext"][0]["port"], 443)

            # 4. M4a (collision control) & M4b (jq -e exit-2 probe error): exact pr166_repro.py coverage
            for inject, subname in ((False, "m4_control"), (True, "m4_jq_probe_err")):
                mdir = root / subname
                mdir.mkdir()
                tag = "proxy4_g1700000000"
                v6 = make_outbound("vless", "2001:db8::9", 443, "fss_ipv6_out")
                v6["streamSettings"]["sockopt"]["dialerProxy"] = "proxy4"
                m_initial = make_initial_runtime_conf(
                    tag,
                    make_outbound("vless", "203.0.113.4", 9443, tag),
                    with_ipv6_exit=True,
                    extra_outbounds=[v6, make_outbound("vless", "203.0.113.4", 8443, "proxy4")],
                )
                m_initial["routing"]["rules"][-1]["ruleTag"] = "fss_default__g1700000000"
                fault = (
                    """
run() {
    if [ "$1" = jq ] && [ "$2" = -e ] && [ "$4" = tag ] &&
       [ "$5" = proxy4_g1700000000 ]; then
        echo INJECTED_JQ_ERROR >> "$HOT_SWITCH_STATE_DIR/fault"
        return 2
    fi
    "$@"
}
"""
                    if inject
                    else ""
                )
                commands = "date() { echo 1700000000; }\n" + fault + "\nhot_switch_single_node 4\n"
                ctx = self._run_hot_switch_harness(mdir, m_initial, nodes_456, {}, commands)
                state = json.loads(ctx["xray_state"].read_text(encoding="utf-8"))
                live = {ob["tag"]: ob for ob in state["outbounds"]}
                target = state["rules"][-1]["tag"]
                details = ctx["res"].stdout + ctx["res"].stderr + (
                    ctx["xray_log"].read_text(encoding="utf-8") if ctx["xray_log"].exists() else ""
                )
                self.assertIn("proxy4", live, details)
                self.assertIn(target, sorted(live), details)
                if inject:
                    self.assertTrue((mdir / "hot_state/fault").exists(), details)
                    self.assertNotEqual(ctx["res"].returncode, 0, details)
                    self.assertFalse(ctx["xray_log"].exists(), details)
                    self.assertEqual(target, tag, details)
                    self.assertEqual(live[tag]["settings"]["vnext"][0]["port"], 9443, details)
                    self.assertEqual(live["proxy4"]["settings"]["vnext"][0]["port"], 8443, details)
                else:
                    self.assertEqual(ctx["res"].returncode, 0, details)
                    self.assertEqual(target, "proxy4_g1700000000_1", details)
                    self.assertEqual(live[target]["settings"]["vnext"][0]["port"], 443, details)
                    self.assertEqual(live["proxy4"]["settings"]["vnext"][0]["port"], 8443, details)

            # 5. M4 Layer-2 unit check: hot_switch_validate_planned_batch MUST reject overlap with previous.json
            ov_dir = root / "m4_overlap_unit"
            ov_dir.mkdir()
            prev_conf = ov_dir / "prev.json"
            prev_ob = make_outbound("vless", "203.0.113.1", 443, "proxy1")
            prev_conf.write_text(json.dumps(make_initial_runtime_conf("proxy1", prev_ob)), encoding="utf-8")
            overlap_batch = ov_dir / "overlap.json"
            overlap_batch.write_text(json.dumps([make_outbound("vless", "203.0.113.1", 9443, "proxy1")]), encoding="utf-8")
            ov_res = run_sh(
                f"""
run() {{ "$@"; }}
FSS_XRAY_HOT_SWITCH_SKIP_SOURCE=1 FSS_XRAY_HOT_SWITCH_LIB_ONLY=1 . "{HOT_SWITCH_PATH}"
assert_fail hot_switch_validate_planned_batch "{prev_conf}" "{overlap_batch}" "proxy1"
"""
            )
            self.assertEqual(ov_res.returncode, 0, ov_res.stdout + ov_res.stderr)

    def test_p2a_round3_regressions_m5_ambiguous_desync_and_m6_gc_enospc(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            initial = make_initial_runtime_conf("proxy4", make_outbound("vless", "203.0.113.4", 8443, "proxy4"))
            nodes_456 = {
                str(i): {"type": "4", "outbound": make_outbound("vless", f"203.0.113.{i}", 443, f"proxy{i}")}
                for i in (4, 5, 6)
            }

            # 1. M5: Identifiable single PID & ambiguous multi-PID at GC failure time
            # - Ambiguous ("9100001 9100002") records all candidate PIDs
            # - Reducing multi-PID to either original PID ("9100001" or "9100002") MUST stay blocked
            # - Genuine restart to new unambiguous PID ("9100003") clears marker and recovers hot switch
            for pids_at_gc, subname in (("9100001", "m5_identifiable"), ("9100001 9100002", "m5_ambiguous")):
                cdir = root / subname
                cdir.mkdir()
                extra_same_pid_checks = ""
                if " " in pids_at_gc:
                    extra_same_pid_checks = """
# Shrinking 2 PIDs -> 1 surviving original PID MUST stay blocked and MUST NOT clear marker
pidof() { echo 9100001; }
assert_fail hot_switch_single_node 6
[ -s "$HOT_SWITCH_DESYNC_FILE" ]
pidof() { echo 9100002; }
assert_fail hot_switch_single_node 6
[ -s "$HOT_SWITCH_DESYNC_FILE" ]
"""
                commands = f"""
pidof() {{ echo "{pids_at_gc}"; }}
mv() {{
    case "$2" in
        */pruned.json) return 1 ;;
    esac
    command mv "$@"
}}
assert_fail hot_switch_single_node 5
unset -f mv
[ -s "$HOT_SWITCH_DESYNC_FILE" ]
assert_fail hot_switch_single_node 6
{extra_same_pid_checks}
pidof() {{ echo 9100003; }}
jq '.outbounds |= map(select(.tag=="api" or .tag=="proxy5"))' "$XRAY_RUNTIME_CONF" > "$HOT_SWITCH_STATE_DIR/clean"
mv "$HOT_SWITCH_STATE_DIR/clean" "$XRAY_RUNTIME_CONF"
hot_switch_single_node 6
[ ! -f "$HOT_SWITCH_DESYNC_FILE" ]
"""
                ctx = self._run_hot_switch_harness(cdir, initial, nodes_456, {"6": ["6", "4"]}, commands)
                self.assertEqual(ctx["res"].returncode, 0, ctx["res"].stdout + ctx["res"].stderr)
                self.assertFalse((cdir / "hot_state/desync").exists())
                state = json.loads(ctx["xray_state"].read_text(encoding="utf-8"))
                live = {ob["tag"]: ob for ob in state["outbounds"]}
                self.assertEqual(state["rules"][-1]["tag"], "proxy6")
                dialer = live["proxy6"]["streamSettings"]["sockopt"]["dialerProxy"]
                self.assertIn(dialer, live)
                self.assertEqual(live[dialer]["settings"]["vnext"][0]["port"], 443)

            # 2. M6a: gc_removed.txt pointed at /dev/full under set +e (exact pr166_round3_checks.py repro)
            # In-memory GC tracking is immune to record-file ENOSPC and keeps live & disk completely synced.
            m6a_dir = root / "m6_record_enospc"
            m6a_dir.mkdir()
            m6a_cmds = """
set +e
run() {
    if [ "$1" = "$XAPI_TOOL_BIN" ] && [ "$2" = handler-remove-outbound ]; then
        ln -sf /dev/full "$work/gc_removed.txt" || return 1
        echo injected > "$HOT_SWITCH_STATE_DIR/fault"
    fi
    "$@"
}
hot_switch_single_node 5
echo "switch_rc=$?"
"""
            ctx_m6a = self._run_hot_switch_harness(m6a_dir, initial, nodes_456, {"6": ["6", "4"]}, m6a_cmds)
            self.assertEqual(ctx_m6a["res"].returncode, 0, ctx_m6a["res"].stdout + ctx_m6a["res"].stderr)
            self.assertTrue((m6a_dir / "hot_state/fault").exists())
            live_m6a = json.loads(ctx_m6a["xray_state"].read_text(encoding="utf-8"))
            disk_m6a = json.loads(ctx_m6a["xray_conf"].read_text(encoding="utf-8"))
            live_tags_m6a = [o["tag"] for o in live_m6a["outbounds"]]
            disk_tags_m6a = [o["tag"] for o in disk_m6a["outbounds"]]
            self.assertEqual(live_m6a["rules"][-1]["tag"], "proxy5")
            self.assertIn("proxy5", live_tags_m6a)
            self.assertNotIn("proxy4", live_tags_m6a)
            self.assertNotIn("proxy4", disk_tags_m6a)
            self.assertIn("switch_rc=0", ctx_m6a["res"].stdout)
            self.assertFalse((m6a_dir / "hot_state/desync").exists())

            # 3. M6b: Final pruned.json writeback gets ENOSPC (/dev/full) under set +e
            # MUST keep live proxy5 active, mark desync, and return rc=1 to trigger safe upper-layer reload.
            m6b_dir = root / "m6_pruned_enospc"
            m6b_dir.mkdir()
            m6b_cmds = """
set +e
run() {
    if [ "$1" = "$XAPI_TOOL_BIN" ] && [ "$2" = handler-remove-outbound ]; then
        ln -sf /dev/full "$work/pruned.json" || return 1
        echo injected > "$HOT_SWITCH_STATE_DIR/fault"
    fi
    "$@"
}
hot_switch_single_node 5
echo "switch_rc=$?"
"""
            ctx_m6b = self._run_hot_switch_harness(m6b_dir, initial, nodes_456, {"6": ["6", "4"]}, m6b_cmds)
            self.assertEqual(ctx_m6b["res"].returncode, 0, ctx_m6b["res"].stdout + ctx_m6b["res"].stderr)
            self.assertTrue((m6b_dir / "hot_state/fault").exists())
            live_m6b = json.loads(ctx_m6b["xray_state"].read_text(encoding="utf-8"))
            disk_m6b = json.loads(ctx_m6b["xray_conf"].read_text(encoding="utf-8"))
            self.assertEqual(live_m6b["rules"][-1]["tag"], "proxy5")
            self.assertIn("proxy5", [o["tag"] for o in live_m6b["outbounds"]])
            self.assertNotIn("proxy4", [o["tag"] for o in live_m6b["outbounds"]])
            self.assertIn("proxy4", [o["tag"] for o in disk_m6b["outbounds"]])
            self.assertTrue((m6b_dir / "hot_state/desync").exists())
            self.assertIn("switch_rc=1", ctx_m6b["res"].stdout)


class ReloadNodeOnlyP1IntegrationTests(unittest.TestCase):
    def test_reload_node_only_non_mode7_hot_switch_tfo_fp_dns_and_fallback(self):
        fn = extract_fns(SSCONFIG_PATH, "reload_node_only")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            events = root / "events.log"
            tfo_file = root / "tcp_fastopen"
            tfo_file.write_text("1\n", encoding="utf-8")
            dns_flag = root / "need_dns_reload"
            node_domains = root / "ss_node_domains.txt"
            node_domains.write_text("existing.example.com\n", encoding="utf-8")
            xray_conf = root / "xray.json"
            xray_conf.write_text('{"hot":"v2"}\n', encoding="utf-8")
            hot_script = root / "ss_xray_hot_switch.sh"
            hot_script.write_text(
                f"""#!/bin/sh
echo "HOT_SINGLE:$*" >> '{events}'
if [ "${{REQUIRE_DOMAIN_PRE_DNS:-0}}" = "1" ]; then
    if ! grep -Fxq "new.example.com" "${{HOT_NODE_DOMAINS_FILE}}" 2>/dev/null; then
        printf 'new.example.com\\nhop.example.com\\n' > "${{HOT_NEED_DNS_RELOAD_FILE}}"
        exit 2
    fi
fi
exit "${{HOT_SINGLE_RC:-0}}"
""",
                encoding="utf-8",
            )
            hot_script.chmod(0o755)

            base = f"""
FSS_XRAY_HOT_SWITCH_SCRIPT='{hot_script}'
HOT_SINGLE_NEED_DNS_RELOAD_FILE='{dns_flag}'
FSS_NODE_DIRECT_RUNTIME_FILE='{node_domains}'
FSS_TCP_FASTOPEN_FILE='{tfo_file}'
FSS_IPV6_RUNTIME_STATE_FILE='{root}/ipv6.state'
XRAY_RUNTIME_CONF='{xray_conf}'
LINUX_VER=41
ss_basic_status=1
ss_basic_mode=2
ss_basic_type=5
ss_basic_trojan_tfo=1
ss_basic_fp_reuse_xray=1
ss_basic_server="new.example.com"
ssconf_basic_node=18
echo_date() {{ :; }}
iptables() {{ [ "$2" = nat ]; }}
fss_base_load_current_node_env() {{ return 0; }}
refresh_runtime_context() {{ :; }}
init_protocol_config_paths() {{ :; }}
validate_chain_proxy_preflight() {{ return 0; }}
preflight_ipv6_runtime_state() {{ return 0; }}
firewall_profile_matches() {{ return 0; }}
runtime_node_profile_matches() {{ return 0; }}
reload_dns_process() {{ echo "DNS_RELOAD" >> '{events}'; return "${{DNS_RC:-0}}"; }}
reload_proxy_only() {{ echo "LIGHT_PROXY" >> '{events}'; return 0; }}
pidof() {{ [ "$1" = "xray" ] && echo 4321; }}
fss_fp_xray_input_sig() {{ echo "sig_hot_18"; }}
fss_fp_file_sig() {{ echo "jsig_hot_18"; }}
fss_fp_proc_identity() {{ echo "proc_$1"; }}
fss_fp_publish() {{ echo "FP_PUB:$1=$2" >> '{events}'; }}
fss_fp_clear_xray() {{ echo "FP_CLEAR" >> '{events}'; }}
get_proxy_server_ip() {{ echo "GET_PROXY_IP" >> '{events}'; }}
write_numbers() {{ echo "WRITE_NUMBERS" >> '{events}'; }}
fss_record_node_name_snapshot() {{ echo "NAME_SNAP" >> '{events}'; }}
dbus() {{ echo "DBUS:$*" >> '{events}'; }}
{fn}
"""
            # Case 1: Exit-2 unlisted domains -> updates ss_node_domains.txt & runs DNS_RELOAD BEFORE 2nd stage switch
            events.write_text("", encoding="utf-8")
            node_domains.write_text("existing.example.com\n", encoding="utf-8")
            res1 = run_sh(base + "\nss_basic_xray_node_hot_switch=1\nREQUIRE_DOMAIN_PRE_DNS=1 reload_node_only\n")
            self.assertEqual(res1.returncode, 0, res1.stderr)
            ev1 = events.read_text(encoding="utf-8").splitlines()
            self.assertEqual(ev1[:3], ["HOT_SINGLE:stage 18", "DNS_RELOAD", "HOT_SINGLE:stage 18"])
            self.assertIn("FP_PUB:xray=sig_hot_18", ev1)
            self.assertIn("FP_PUB:xray_json=jsig_hot_18", ev1)
            self.assertIn("FP_PUB:xray_proc_id=proc_4321", ev1)
            self.assertIn("DBUS:set ss_heart_beat=1", ev1)
            self.assertNotIn("LIGHT_PROXY", ev1)
            self.assertEqual(tfo_file.read_text(encoding="utf-8").strip(), "3")
            self.assertFalse(dns_flag.exists())
            dom_lines = node_domains.read_text(encoding="utf-8").splitlines()
            self.assertIn("new.example.com", dom_lines)
            self.assertIn("hop.example.com", dom_lines)

            # Case 2: Pre-switch DNS_RELOAD failure restores ss_node_domains.txt (zero pollution) and falls back to light
            events.write_text("", encoding="utf-8")
            node_domains.write_text("existing.example.com\n", encoding="utf-8")
            res_dns_fail = run_sh(
                base + "\nss_basic_xray_node_hot_switch=1\nREQUIRE_DOMAIN_PRE_DNS=1 DNS_RC=1 reload_node_only\n"
            )
            self.assertEqual(res_dns_fail.returncode, 0, res_dns_fail.stderr)
            ev_df = events.read_text(encoding="utf-8").splitlines()
            self.assertEqual(ev_df[:3], ["HOT_SINGLE:stage 18", "DNS_RELOAD", "LIGHT_PROXY"])
            self.assertEqual(node_domains.read_text(encoding="utf-8"), "existing.example.com\n")
            self.assertFalse(dns_flag.exists())

            # Case 3: Switch disabled (default 0) -> skips hot_single, goes straight to Tier 2 light
            events.write_text("", encoding="utf-8")
            res2 = run_sh(base + "\nss_basic_xray_node_hot_switch=0\nreload_node_only\n")
            self.assertEqual(res2.returncode, 0, res2.stderr)
            ev2 = events.read_text(encoding="utf-8").splitlines()
            self.assertNotIn("HOT_SINGLE:stage 18", ev2)
            self.assertIn("LIGHT_PROXY", ev2)

            # Case 4: Switch enabled but hot_single returns rc=1 -> smoothly degrades to Tier 2 light
            events.write_text("", encoding="utf-8")
            res3 = run_sh(base + "\nss_basic_xray_node_hot_switch=1\nHOT_SINGLE_RC=1 reload_node_only\n")
            self.assertEqual(res3.returncode, 0, res3.stderr)
            ev3 = events.read_text(encoding="utf-8").splitlines()
            self.assertIn("HOT_SINGLE:stage 18", ev3)
            self.assertIn("LIGHT_PROXY", ev3)
            self.assertNotIn("FP_CLEAR", ev3)

            # Case 4b (H2/M5): hot_single returns rc=1 with desync sentinel -> clears Xray reuse fp
            # before light fallback AND clears desync sentinel (even "unknown") once reload_proxy_only succeeds
            desync_flag = root / "desync"
            desync_flag.write_text("unknown\n", encoding="utf-8")
            events.write_text("", encoding="utf-8")
            res3_desync = run_sh(
                base + f"\nHOT_SINGLE_DESYNC_FILE='{desync_flag}'\nss_basic_xray_node_hot_switch=1\nHOT_SINGLE_RC=1 reload_node_only\n"
            )
            self.assertEqual(res3_desync.returncode, 0, res3_desync.stderr)
            ev3_d = events.read_text(encoding="utf-8").splitlines()
            self.assertEqual(ev3_d[:3], ["HOT_SINGLE:stage 18", "FP_CLEAR", "LIGHT_PROXY"])
            self.assertFalse(desync_flag.exists())

            # Case 5 (Gap 2): Residual IPv6 FSS_FC_GUARD6 blocks reload_node_only before touching anything
            events.write_text("", encoding="utf-8")
            res_g6 = run_sh(
                base + "\nss_basic_xray_node_hot_switch=1\nip6tables() { [ \"$4\" = FSS_FC_GUARD6 ]; }\nreload_node_only\n"
            )
            self.assertNotEqual(res_g6.returncode, 0)
            self.assertEqual(events.read_text(encoding="utf-8").strip(), "")

            # Case 6 (Gap 1): Dedicated IPv6 node exit allows hot_single ONLY (never falls through to Tier 2 light)
            events.write_text("", encoding="utf-8")
            res_v6_ok = run_sh(
                base
                + "\nss_basic_xray_node_hot_switch=1\nss_basic_proxy_ipv6=1\nss_basic_proxy_ipv6_outbound=node\n"
                + 'firewall_profile_matches() { echo "FW_CHECK:$1" >> \'' + str(events) + "'; [ \"$1\" = 1 ]; }\n"
                + "reload_node_only\n"
            )
            self.assertEqual(res_v6_ok.returncode, 0, res_v6_ok.stderr)
            ev_v6_ok = events.read_text(encoding="utf-8").splitlines()
            self.assertIn("FW_CHECK:1", ev_v6_ok)
            self.assertIn("HOT_SINGLE:stage 18", ev_v6_ok)
            self.assertNotIn("LIGHT_PROXY", ev_v6_ok)

            events.write_text("", encoding="utf-8")
            res_v6_miss = run_sh(
                base
                + "\nss_basic_xray_node_hot_switch=1\nss_basic_proxy_ipv6=1\nss_basic_proxy_ipv6_outbound=node\n"
                + 'firewall_profile_matches() { echo "FW_CHECK:$1" >> \'' + str(events) + "'; [ \"$1\" = 1 ]; }\n"
                + "HOT_SINGLE_RC=1 reload_node_only\n"
            )
            self.assertNotEqual(res_v6_miss.returncode, 0)
            ev_v6_miss = events.read_text(encoding="utf-8").splitlines()
            self.assertIn("HOT_SINGLE:stage 18", ev_v6_miss)
            self.assertNotIn("LIGHT_PROXY", ev_v6_miss)

    def test_firewall_profile_matches_dedicated_ipv6_node_exit_and_guard6(self):
        fns = extract_fns(
            SSCONFIG_PATH,
            "ipv6_proxy_enabled",
            "get_ipv6_proxy_outbound_mode",
            "ipv6_proxy_core_is_xray",
            "ipv6_proxy_runtime_mode",
            "firewall_profile",
            "firewall_profile_matches",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fp_file = root / "fw_profile"
            fp_file.write_text("2:xray:0:tproxy_v6\n", encoding="utf-8")
            script = f"""
{fns}
FIREWALL_PROFILE="{fp_file}"
mangle=0
ss_basic_mode=2
ss_basic_type=4
ss_basic_proxy_ipv6=1
ss_basic_proxy_ipv6_outbound=node
ssconf_basic_node=18
ipv6_proxy_has_rule_policy() {{ return 1; }}
ipv6_rule_policy_requires_restart() {{ return 1; }}
ipv6_proxy_resolve_node_id() {{ echo "${{V6_EXIT_NODE:-9}}"; }}
iptables() {{ [ "$2" = nat ]; }}
ip6tables() {{ [ "${{HAS_GUARD6:-0}}" = "1" ] && [ "$4" = FSS_FC_GUARD6 ]; }}

# Default call (allow_ipv6_node_hot=0) MUST reject outbound=node (protects Tier 2 light)
ss_basic_xray_node_hot_switch=1
assert_fail firewall_profile_matches

# Hot switch disabled -> still rejects even with arg 1
ss_basic_xray_node_hot_switch=0
assert_fail firewall_profile_matches 1

# Non-Mode-7 + hot switch enabled + active/target both tproxy_v6 (primary 18 != ipv6 exit 9) -> ALLOW
ss_basic_xray_node_hot_switch=1
firewall_profile_matches 1

# Switching primary to match IPv6 exit node (18 == 18 -> target becomes tproxy != active tproxy_v6) -> REJECT
V6_EXIT_NODE=18
assert_fail firewall_profile_matches 1

# Residual FSS_FC_GUARD6 -> REJECT even when profiles match
V6_EXIT_NODE=9
HAS_GUARD6=1
assert_fail firewall_profile_matches 1

# Mode 7 -> REJECT even with arg 1
HAS_GUARD6=0
ss_basic_mode=7
assert_fail firewall_profile_matches 1
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_frontend_in_place_current_node_edit_routes_to_reload_node_non_mode7_only(self):
        # Schema 2 in-place edit of current node #5 in Mode 2 -> reload_node
        res_s2 = eval_js_router(
            {
                "fss_node_5": "eyJwb3J0IjoiOTQ0MyJ9",
                "fss_node_config_ts": "1700000001",
                "fss_node_catalog_ts": "1700000001",
            },
            dom={"ss_basic_mode": {"value": "2"}, "ssconf_basic_node": {"value": "5"}},
            db_ss={"ss_basic_mode": "2", "ssconf_basic_node": "5"},
        )
        self.assertEqual(res_s2["action"], "reload_node")

        # Schema 1 in-place edit of current node #5 in Mode 2 -> reload_node
        res_s1 = eval_js_router(
            {"ssconf_basic_port_5": "9443", "ssconf_basic_trojan_sni_5": "new.example.com"},
            dom={"ss_basic_mode": {"value": "2"}, "ssconf_basic_node": {"value": "5"}},
            db_ss={"ss_basic_mode": "2", "ssconf_basic_node": "5"},
        )
        self.assertEqual(res_s1["action"], "reload_node")

        # Switch node 5 -> 6 AND edit node 6 in Mode 2 -> reload_node
        res_sw_edit = eval_js_router(
            {
                "fss_node_current": "6",
                "fss_node_current_identity": "v1:n6",
                "fss_node_6": "eyJwb3J0IjoiOTQ0MyJ9",
                "fss_node_config_ts": "1700000002",
            },
            dom={"ss_basic_mode": {"value": "2"}, "ssconf_basic_node": {"value": "6"}},
            db_ss={"ss_basic_mode": "2", "ssconf_basic_node": "5"},
        )
        self.assertEqual(res_sw_edit["action"], "reload_node")

        # Editing a NON-current node (#9 while active is #5) -> start
        res_other_s2 = eval_js_router(
            {"fss_node_9": "eyJwb3J0IjoiOTQ0MyJ9", "fss_node_config_ts": "1700000003"},
            dom={"ss_basic_mode": {"value": "2"}, "ssconf_basic_node": {"value": "5"}},
            db_ss={"ss_basic_mode": "2", "ssconf_basic_node": "5"},
        )
        self.assertEqual(res_other_s2["action"], "start")

        res_other_s1 = eval_js_router(
            {"ssconf_basic_port_9": "9443"},
            dom={"ss_basic_mode": {"value": "2"}, "ssconf_basic_node": {"value": "5"}},
            db_ss={"ss_basic_mode": "2", "ssconf_basic_node": "5"},
        )
        self.assertEqual(res_other_s1["action"], "start")

        # Mode 7 in-place edit MUST remain full restart ("start")
        res_m7 = eval_js_router(
            {"fss_node_5": "eyJwb3J0IjoiOTQ0MyJ9", "fss_node_config_ts": "1700000004"},
            dom={"ss_basic_mode": {"value": "7"}, "ssconf_basic_node": {"value": "5"}},
            db_ss={"ss_basic_mode": "7", "ssconf_basic_node": "5"},
        )
        self.assertEqual(res_m7["action"], "start")

        # Bare metadata timestamp without matching fss_node_<cur> -> start
        res_ts_only = eval_js_router(
            {"fss_node_config_ts": "1700000005"},
            dom={"ss_basic_mode": {"value": "2"}, "ssconf_basic_node": {"value": "5"}},
            db_ss={"ss_basic_mode": "2", "ssconf_basic_node": "5"},
        )
        self.assertEqual(res_ts_only["action"], "start")

        # In-place edit combined with global ss_basic_tfo or mode change -> start
        res_tfo = eval_js_router(
            {"fss_node_5": "eyJwb3J0IjoiOTQ0MyJ9", "fss_node_config_ts": "1700000006", "ss_basic_tfo": "1"},
            dom={"ss_basic_mode": {"value": "2"}, "ssconf_basic_node": {"value": "5"}},
            db_ss={"ss_basic_mode": "2", "ssconf_basic_node": "5"},
        )
        self.assertEqual(res_tfo["action"], "start")

    def test_p2a_frontend_fast_action_log_delay(self):
        asp_path = ROOT / "fancyss/webs/Module_shadowsocks.asp"
        text = asp_path.read_text(encoding="utf-8-sig")
        start = text.index("var realtimeLogStartTimer = null;")
        end = text.index("function get_subscription_log_layero()", start)
        snippet = text[start:end]
        node_script = (
            """
const events = [];
let nextTimerId = 1;
const timers = new Map();
global.setTimeout = (fn, ms) => {
    const id = nextTimerId++;
    timers.set(id, { fn, ms });
    events.push("SET_TIMER:" + id + ":" + ms);
    return id;
};
global.clearTimeout = (id) => {
    timers.delete(id);
    events.push("CLEAR_TIMER:" + id);
};
let logEl = { value: "stale" };
global.E = () => logEl;
global.showSSLoadingBar = () => events.push("SHOW_BAR");
global.attach_schema2_postsave_marker = () => {};
global.refreshpage = () => events.push("REFRESH");
global.get_realtime_log = () => events.push("START_LOG");
let lastAjax = null;
global.$ = { ajax: (opts) => { lastAjax = opts; } };
"""
            + snippet
            + """
const profiles = {
    reload_node: get_backend_action_profile("ss_config.sh", undefined, "reload_node"),
    reload_combo: get_backend_action_profile("ss_config.sh", undefined, "reload_node-status"),
    shunt_hot: get_backend_action_profile("ss_config.sh", undefined, "start_shunt_hot"),
    save_only: get_backend_action_profile("ss_config.sh", undefined, "save_only"),
    full_start: get_backend_action_profile("ss_config.sh", undefined, "start"),
    stop_action: get_backend_action_profile("ss_config.sh", undefined, "stop"),
    legacy_two_arg: get_backend_action_profile("ss_config.sh"),
    conf_backup: get_backend_action_profile("ss_conf.sh"),
    update_action: get_backend_action_profile("ss_update.sh"),
    flag_silent: get_backend_action_profile("ss_config.sh", "1", "reload_node"),
    should_rt: should_use_realtime_log("ss_config.sh", undefined, "reload_node"),
};

// Scenario A1: ss_config.sh reload_node early http_response ack cancels 1500ms fallback and starts log immediately
events.length = 0;
timers.clear();
push_data("ss_config.sh", "reload_node", { fss_node_current: "5" });
lastAjax.beforeSend();
const reqA1 = JSON.parse(lastAjax.data);
const beforeAckA1 = events.slice();
lastAjax.success({ result: reqA1.id });
const afterAckA1 = events.slice();

// Scenario A2: ss_config.sh save_only early ack also cancels 1500ms fallback and starts log immediately
events.length = 0;
timers.clear();
push_data("ss_config.sh", "save_only", { fss_node_current: "5" });
lastAjax.beforeSend();
const reqA2 = JSON.parse(lastAjax.data);
lastAjax.success({ result: reqA2.id });
const afterAckA2 = events.slice();

// Scenario B: reload_node with delayed/missing ACK -> 1500ms fallback fires first; late ACK must NOT double-start
events.length = 0;
timers.clear();
push_data("ss_config.sh", "reload_node", { fss_node_current: "6" });
lastAjax.beforeSend();
const reqB = JSON.parse(lastAjax.data);
const [tidB, entryB] = [...timers.entries()][0];
timers.delete(tidB);
entryB.fn();
const afterFallbackB = events.slice();
lastAjax.success({ result: reqB.id });
const afterLateAckB = events.slice();

// Scenario C1: ss_config.sh start keeps 1500ms timer even when ACK arrives early
events.length = 0;
timers.clear();
push_data("ss_config.sh", "start", { ss_basic_mode: "2" });
lastAjax.beforeSend();
const reqC1 = JSON.parse(lastAjax.data);
lastAjax.success({ result: reqC1.id });
const startAckEvents = events.slice();
const startTimersRemaining = [...timers.values()].map(t => t.ms);

// Scenario C2: ss_config.sh stop keeps 1500ms timer even when ACK arrives early
events.length = 0;
timers.clear();
push_data("ss_config.sh", "stop", { ss_basic_enable: "0" });
lastAjax.beforeSend();
const reqC2 = JSON.parse(lastAjax.data);
lastAjax.success({ result: reqC2.id });
const stopAckEvents = events.slice();
const stopTimersRemaining = [...timers.values()].map(t => t.ms);

// Scenario D: ss_conf.sh keeps 1800ms timer and does NOT early-start on success
events.length = 0;
timers.clear();
push_data("ss_conf.sh", "4", "");
lastAjax.beforeSend();
const reqD = JSON.parse(lastAjax.data);
lastAjax.success({ result: reqD.id });
const confAckEvents = events.slice();

// Scenario E (M1 regression): A starts reload_node, B starts ss_conf.sh (1800ms), then A's late ACK arrives.
// A's late ACK MUST NOT cancel B's 1800ms timer or call get_realtime_log(); B's timer fires later and starts log once.
events.length = 0;
timers.clear();
push_data("ss_config.sh", "reload_node", { fss_node_current: "7" });
const ajaxE_A = lastAjax;
ajaxE_A.beforeSend();
const reqE_A = JSON.parse(ajaxE_A.data);
push_data("ss_conf.sh", "4", "");
const ajaxE_B = lastAjax;
ajaxE_B.beforeSend();
const reqE_B = JSON.parse(ajaxE_B.data);
const timerBId = [...timers.keys()][0];
// Late ACK from A arrives while B's 1800ms timer is pending
ajaxE_A.success({ result: reqE_A.id });
const afterLateAckA_Events = events.slice();
const timerBStillPendingAfterA = timers.has(timerBId);
// ACK from B arrives (ss_conf.sh does not early-start)
ajaxE_B.success({ result: reqE_B.id });
const timerBStillPendingAfterB = timers.has(timerBId);
// Finally B's 1800ms timer fires
const entryE_B = timers.get(timerBId);
timers.delete(timerBId);
entryE_B.fn();
const finalE_Events = events.slice();

// Scenario F (M1 extra): Two interleaved reload_node requests -> A's late ACK must NOT hijack B's timer; B's ACK does.
events.length = 0;
timers.clear();
push_data("ss_config.sh", "reload_node", { fss_node_current: "8" });
const ajaxF_A = lastAjax;
ajaxF_A.beforeSend();
const reqF_A = JSON.parse(ajaxF_A.data);
push_data("ss_config.sh", "reload_node", { fss_node_current: "9" });
const ajaxF_B = lastAjax;
ajaxF_B.beforeSend();
const reqF_B = JSON.parse(ajaxF_B.data);
const timerFBId = [...timers.keys()][0];
ajaxF_A.success({ result: reqF_A.id });
const fAfterA = { events: events.slice(), pending: timers.has(timerFBId) };
ajaxF_B.success({ result: reqF_B.id });
const fAfterB = { events: events.slice(), pending: timers.has(timerFBId) };

process.stdout.write(JSON.stringify({
    profiles,
    beforeAckA1,
    afterAckA1,
    afterAckA2,
    afterFallbackB,
    afterLateAckB,
    startAckEvents,
    startTimersRemaining,
    stopAckEvents,
    stopTimersRemaining,
    confAckEvents,
    afterLateAckA_Events,
    timerBStillPendingAfterA,
    timerBStillPendingAfterB,
    finalE_Events,
    fAfterA,
    fAfterB,
}));
"""
        )
        res = subprocess.run(["node", "-e", node_script], text=True, capture_output=True, check=True, timeout=15)
        out = json.loads(res.stdout)
        p = out["profiles"]
        self.assertEqual(p["reload_node"], {"logMode": "realtime", "logDelay": 1500, "startLogOnAck": True})
        self.assertEqual(p["reload_combo"], {"logMode": "realtime", "logDelay": 1500, "startLogOnAck": True})
        self.assertEqual(p["shunt_hot"], {"logMode": "realtime", "logDelay": 1500, "startLogOnAck": True})
        self.assertEqual(p["save_only"], {"logMode": "realtime", "logDelay": 1500, "startLogOnAck": True})
        self.assertEqual(p["full_start"], {"logMode": "realtime", "logDelay": 1500, "startLogOnAck": False})
        self.assertEqual(p["stop_action"], {"logMode": "realtime", "logDelay": 1500, "startLogOnAck": False})
        self.assertEqual(p["legacy_two_arg"], {"logMode": "realtime", "logDelay": 1500, "startLogOnAck": False})
        self.assertEqual(p["conf_backup"], {"logMode": "realtime", "logDelay": 1800, "startLogOnAck": False})
        self.assertEqual(p["update_action"], {"logMode": "realtime", "logDelay": 1800, "startLogOnAck": False})
        self.assertEqual(p["flag_silent"], {"logMode": "none", "logDelay": 1500, "startLogOnAck": False})
        self.assertTrue(p["should_rt"])

        # Scenario A1 & A2: reload_node and save_only start polling immediately on matching ACK
        self.assertTrue(any(e.endswith(":1500") for e in out["beforeAckA1"]), out["beforeAckA1"])
        self.assertNotIn("START_LOG", out["beforeAckA1"])
        self.assertEqual(out["afterAckA1"].count("START_LOG"), 1, out["afterAckA1"])
        self.assertTrue(any(e.startswith("CLEAR_TIMER:") for e in out["afterAckA1"]), out["afterAckA1"])
        self.assertEqual(out["afterAckA2"].count("START_LOG"), 1, out["afterAckA2"])
        self.assertTrue(any(e.startswith("CLEAR_TIMER:") for e in out["afterAckA2"]), out["afterAckA2"])

        # Scenario B: missing/delayed ACK falls back safely at 1500ms, and late ACK does not double-start
        self.assertEqual(out["afterFallbackB"].count("START_LOG"), 1, out["afterFallbackB"])
        self.assertEqual(out["afterLateAckB"].count("START_LOG"), 1, out["afterLateAckB"])

        # Scenario C1 & C2: start and stop keep 1500ms timer intact on early ACK
        self.assertNotIn("START_LOG", out["startAckEvents"])
        self.assertEqual(out["startTimersRemaining"], [1500])
        self.assertNotIn("START_LOG", out["stopAckEvents"])
        self.assertEqual(out["stopTimersRemaining"], [1500])

        # Scenario D: ss_conf.sh keeps 1800ms delay and does not early-start on ack
        self.assertTrue(any(e.endswith(":1800") for e in out["confAckEvents"]), out["confAckEvents"])
        self.assertNotIn("START_LOG", out["confAckEvents"])

        # Scenario E (M1): late ACK from reload_node MUST NOT cancel ss_conf.sh's 1800ms timer or start log early
        self.assertNotIn("START_LOG", out["afterLateAckA_Events"])
        self.assertTrue(out["timerBStillPendingAfterA"])
        self.assertTrue(out["timerBStillPendingAfterB"])
        self.assertEqual(out["finalE_Events"].count("START_LOG"), 1, out["finalE_Events"])

        # Scenario F (M1): late ACK from older reload_node must not clear newer reload_node's timer
        self.assertNotIn("START_LOG", out["fAfterA"]["events"])
        self.assertTrue(out["fAfterA"]["pending"])
        self.assertEqual(out["fAfterB"]["events"].count("START_LOG"), 1, out["fAfterB"]["events"])
        self.assertFalse(out["fAfterB"]["pending"])


if __name__ == "__main__":
    unittest.main()

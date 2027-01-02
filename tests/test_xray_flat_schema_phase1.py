"""Phase 1 regression tests for Xray flat outbound schema, legacy custom JSON compat, and OTA isolation."""
import base64
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SSCONFIG_SH = ROOT / "fancyss/ss/ssconfig.sh"
WEBTEST_GEN_SH = ROOT / "fancyss/scripts/ss_webtest_gen.sh"
WEBTEST_SH = ROOT / "fancyss/scripts/ss_webtest.sh"
NODE_COMMON_SH = ROOT / "fancyss/scripts/ss_node_common.sh"
HOT_SWITCH_SH = ROOT / "fancyss/scripts/ss_xray_hot_switch.sh"
ASP_FILE = ROOT / "fancyss/webs/Module_shadowsocks.asp"
XRAY_AARCH64 = ROOT / "fancyss/bin-hnd_v8/xray"


def extract_sh_function(path: Path, name: str) -> str:
    text = path.read_text(encoding="utf-8")
    for header in (f"{name}() {{", f"{name}(){{"):
        idx = text.find(f"\n{header}")
        if idx != -1:
            start = idx + 1
            break
        if text.startswith(header):
            start = 0
            break
    else:
        raise AssertionError(f"Function {name} not found in {path}")

    lines = text[start:].splitlines(keepends=True)
    out = []
    depth = 0
    started = False
    for line in lines:
        out.append(line)
        stripped = line.strip()
        if not started and "{" in stripped:
            started = True
        if started:
            depth += line.count("{") - line.count("}")
            if depth == 0 and stripped == "}":
                break
    return "".join(out)


def run_sh(script: str) -> subprocess.CompletedProcess:
    shell = ["busybox", "sh"] if shutil.which("busybox") else ["sh"]
    return subprocess.run(shell + ["-c", script], capture_output=True, text=True, timeout=30)


def xray_test_config(cfg_path: Path) -> None:
    if shutil.which("qemu-aarch64") and XRAY_AARCH64.exists():
        res = subprocess.run(
            ["qemu-aarch64", str(XRAY_AARCH64), "run", "-test", "-c", str(cfg_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            raise AssertionError(f"Bundled Xray rejected {cfg_path.name}:\n{res.stdout}\n{res.stderr}")
    next_xray = os.environ.get("FSS_TEST_XRAY_NEXT", "")
    if next_xray and Path(next_xray).exists():
        res = subprocess.run(
            [next_xray, "run", "-test", "-c", str(cfg_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            raise AssertionError(f"Next Xray ({next_xray}) rejected {cfg_path.name}:\n{res.stdout}\n{res.stderr}")


class XrayFlatSchemaPhase1Tests(unittest.TestCase):
    def test_ssconfig_generators_emit_flat_outbounds_and_pass_xray_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fns = "\n".join([
                extract_sh_function(SSCONFIG_SH, "json_escape_str"),
                extract_sh_function(SSCONFIG_SH, "get_value_null"),
                extract_sh_function(SSCONFIG_SH, "get_value_empty"),
                extract_sh_function(SSCONFIG_SH, "get_function_switch"),
                extract_sh_function(SSCONFIG_SH, "get_xray_ws_settings"),
                extract_sh_function(NODE_COMMON_SH, "fss_xray_alpn_json"),
                extract_sh_function(SSCONFIG_SH, "creat_vmess_json"),
                extract_sh_function(SSCONFIG_SH, "creat_vless_json"),
                extract_sh_function(SSCONFIG_SH, "creat_trojan_json"),
            ])
            script = f"""set -e
{fns}
run() {{ "$@"; }}
xray() {{ return 0; }}
test_xray_conf() {{ return 0; }}
echo_date() {{ printf '%s\\n' "$*"; }}
close_in_five() {{ exit 99; }}
__valid_ip() {{ return 1; }}
__get_type_abbr_name() {{ echo xray; }}
gen_xray_dns_inbound() {{ :; }}
warn_xray_allow_insecure_removed() {{ :; }}
apply_xray_chain_proxy_to_config() {{ return 0; }}
append_xray_ipv6_tproxy_inbound() {{ return 0; }}
fss_xray_apply_longrun_tuning() {{ return 0; }}
fss_set_current_node_field_plain() {{ return 0; }}
WEB_ACTION="1"
LINUX_VER="41"
VCORE_NAME="Xray"
ssconf_basic_node="1"
ss_basic_tfo="0"

# 1. VMess without mux
ss_basic_v2ray_use_json="0"
ss_basic_server="vmess.example.com"
ss_basic_server_orig="vmess.example.com"
ss_basic_port="443"
ss_basic_v2ray_uuid="11111111-1111-1111-1111-111111111111"
ss_basic_v2ray_alterid="0"
ss_basic_v2ray_security="auto"
ss_basic_v2ray_network="tcp"
ss_basic_v2ray_headtype_tcp="none"
ss_basic_v2ray_network_security="tls"
ss_basic_v2ray_network_security_ai="0"
ss_basic_v2ray_network_security_alpn_h2="0"
ss_basic_v2ray_network_security_alpn_http="0"
ss_basic_v2ray_network_security_sni="vmess.example.com"
ss_basic_v2ray_network_host=""
ss_basic_v2ray_network_path=""
ss_basic_v2ray_grpc_authority=""
ss_basic_v2ray_grpc_mode=""
ss_basic_v2ray_mux_enable="0"
ss_basic_v2ray_mux_concurrency="-1"
VMESS_CONFIG_TEMP="{tmp}/vmess_nomux.tmp"
VMESS_CONFIG_FILE="{tmp}/vmess_nomux.json"
creat_vmess_json

# 2. VMess with mux enabled (preserved during Phase 1 on v26.11.9)
ss_basic_v2ray_mux_enable="1"
ss_basic_v2ray_mux_concurrency="8"
VMESS_CONFIG_TEMP="{tmp}/vmess_mux.tmp"
VMESS_CONFIG_FILE="{tmp}/vmess_mux.json"
creat_vmess_json

# 3. Xray VLESS + TLS + Vision
ss_basic_xray_use_json="0"
ss_basic_xray_prot="vless"
ss_basic_server="vless.example.com"
ss_basic_server_orig="vless.example.com"
ss_basic_port="443"
ss_basic_xray_uuid="22222222-2222-2222-2222-222222222222"
ss_basic_xray_encryption="none"
ss_basic_xray_flow="xtls-rprx-vision"
ss_basic_xray_network="tcp"
ss_basic_xray_headtype_tcp="none"
ss_basic_xray_network_security="tls"
ss_basic_xray_network_security_ai="0"
ss_basic_xray_network_security_alpn_h2="0"
ss_basic_xray_network_security_alpn_h3="0"
ss_basic_xray_network_security_alpn_http="0"
ss_basic_xray_network_security_sni="vless.example.com"
ss_basic_xray_pcs=""
ss_basic_xray_vcn=""
ss_basic_xray_fingerprint="chrome"
ss_basic_xray_network_host=""
ss_basic_xray_network_path=""
ss_basic_xray_grpc_authority=""
ss_basic_xray_grpc_mode=""
ss_basic_xray_xhttp_mode="auto"
VLESS_CONFIG_TEMP="{tmp}/vless.tmp"
VLESS_CONFIG_FILE="{tmp}/vless.json"
creat_vless_json

# 4. Trojan
ss_basic_server="trojan.example.com"
ss_basic_server_orig="trojan.example.com"
ss_basic_port="443"
ss_basic_trojan_uuid='pass"word\\1'
ss_basic_trojan_sni="trojan.example.com"
ss_basic_trojan_pcs=""
ss_basic_trojan_vcn=""
ss_basic_trojan_ai="0"
ss_basic_trojan_tfo="0"
ss_basic_trojan_plugin=""
ss_basic_trojan_obfs=""
TROJAN_CONFIG_TEMP="{tmp}/trojan.tmp"
TROJAN_CONFIG_FILE="{tmp}/trojan.json"
creat_trojan_json
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            vmess_nomux = json.loads((tmp / "vmess_nomux.json").read_text(encoding="utf-8"))
            ob = vmess_nomux["outbounds"][0]
            self.assertNotIn("vnext", ob["settings"])
            self.assertEqual(ob["settings"]["address"], "vmess.example.com")
            self.assertEqual(ob["settings"]["port"], 443)
            self.assertEqual(ob["settings"]["id"], "11111111-1111-1111-1111-111111111111")
            self.assertNotIn("mux", ob)

            vmess_mux = json.loads((tmp / "vmess_mux.json").read_text(encoding="utf-8"))
            self.assertEqual(vmess_mux["outbounds"][0]["mux"], {"enabled": True, "concurrency": 8})

            vless = json.loads((tmp / "vless.json").read_text(encoding="utf-8"))
            ob = vless["outbounds"][0]
            self.assertNotIn("vnext", ob["settings"])
            self.assertEqual(ob["settings"]["address"], "vless.example.com")
            self.assertEqual(ob["settings"]["port"], 443)
            self.assertEqual(ob["settings"]["id"], "22222222-2222-2222-2222-222222222222")
            self.assertEqual(ob["settings"]["encryption"], "none")
            self.assertEqual(ob["settings"]["flow"], "xtls-rprx-vision")
            self.assertNotIn("mux", ob)

            trojan = json.loads((tmp / "trojan.json").read_text(encoding="utf-8"))
            ob = trojan["outbounds"][0]
            self.assertNotIn("servers", ob["settings"])
            self.assertEqual(ob["settings"]["address"], "trojan.example.com")
            self.assertEqual(ob["settings"]["port"], 443)
            self.assertEqual(ob["settings"]["password"], 'pass"word\\1')

            for fname in ("vmess_nomux.json", "vmess_mux.json", "vless.json", "trojan.json"):
                xray_test_config(tmp / fname)

    def test_custom_json_auto_flattening_and_address_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            outbounds_file = tmp / "obs.json"
            outbounds_file.write_text(json.dumps([
                {
                    "tag": "landing",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "landing.example.com",
                            "port": 443,
                            "users": [{
                                "id": "33333333-3333-3333-3333-333333333333",
                                "encryption": "none",
                                "flow": "xtls-rprx-vision",
                            }],
                        }],
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "sockopt": {"dialerProxy": "front"},
                    },
                },
                {
                    "tag": "front",
                    "protocol": "socks",
                    "settings": {
                        "servers": [{
                            "address": "front.example.com",
                            "port": 1080,
                            "users": [{"user": "alice", "pass": "secret"}],
                        }],
                    },
                },
            ]), encoding="utf-8")

            multi_file = tmp / "multi.json"
            multi_file.write_text(json.dumps([
                {
                    "tag": "bad",
                    "protocol": "trojan",
                    "settings": {
                        "servers": [
                            {"address": "a.example", "port": 443, "password": "p1"},
                            {"address": "b.example", "port": 443, "password": "p2"},
                        ],
                    },
                },
            ]), encoding="utf-8")

            fns = "\n".join([
                extract_sh_function(SSCONFIG_SH, "extract_xray_like_server_field_from_json_text"),
                extract_sh_function(SSCONFIG_SH, "rewrite_xray_like_outbound_server"),
                extract_sh_function(SSCONFIG_SH, "normalize_custom_xray_outbounds_file"),
                extract_sh_function(NODE_COMMON_SH, "fss_xray_json_extract_namespaced_outbounds"),
            ])
            script = f"""set -eu
{fns}
run() {{ "$@"; }}
echo_date() {{ printf '%s\\n' "$*"; }}
fss_pick_jq_bin() {{ command -v jq; }}

normalize_custom_xray_outbounds_file "{outbounds_file}"
normalize_custom_xray_outbounds_file "{multi_file}"

flat_cfg='{{"outbounds":[{{"protocol":"vless","settings":{{"address":"flat.example","port":8443,"id":"33333333-3333-3333-3333-333333333333","encryption":"none"}}}}]}}'
printf 'FLAT_HOST=%s\\n' "$(extract_xray_like_server_field_from_json_text "$flat_cfg" host)"
printf 'FLAT_PORT=%s\\n' "$(extract_xray_like_server_field_from_json_text "$flat_cfg" port)"

printf '%s\\n' "$flat_cfg" > "{tmp}/rewrite.json"
rewrite_xray_like_outbound_server "{tmp}/rewrite.json" "203.0.113.42"

printf '%s\\n' '{{"outbounds":[{{"protocol":"trojan","settings":{{"servers":[{{"address":"old.example","port":443,"password":"pw"}}]}}}},{{"tag":"hop","protocol":"shadowsocks","settings":{{"servers":[{{"address":"hop.example","port":8388,"method":"aes-256-gcm","password":"k"}}]}}}}]}}' > "{tmp}/custom.json"
fss_xray_json_extract_namespaced_outbounds "{tmp}/custom.json" "proxy7" "{tmp}/main_ob.json" "{tmp}/extra_ob.json" "" ""
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("已自动转换为扁平化 settings 格式", res.stdout)
            self.assertIn("包含多条目 settings.vnext / settings.servers", res.stdout)
            self.assertIn("FLAT_HOST=flat.example", res.stdout)
            self.assertIn("FLAT_PORT=8443", res.stdout)

            norm = json.loads(outbounds_file.read_text(encoding="utf-8"))
            self.assertNotIn("vnext", norm[0]["settings"])
            self.assertEqual(norm[0]["settings"]["address"], "landing.example.com")
            self.assertEqual(norm[0]["settings"]["flow"], "xtls-rprx-vision")
            self.assertNotIn("servers", norm[1]["settings"])
            self.assertEqual(norm[1]["settings"]["address"], "front.example.com")
            self.assertEqual(norm[1]["settings"]["user"], "alice")
            self.assertEqual(norm[1]["settings"]["pass"], "secret")

            # Multi-entry legacy array must remain untouched for explicit warning/error
            multi = json.loads(multi_file.read_text(encoding="utf-8"))
            self.assertEqual(len(multi[0]["settings"]["servers"]), 2)

            rewritten = json.loads((tmp / "rewrite.json").read_text(encoding="utf-8"))
            self.assertEqual(rewritten["outbounds"][0]["settings"]["address"], "203.0.113.42")

            main_ob = json.loads((tmp / "main_ob.json").read_text(encoding="utf-8"))
            extra_ob = json.loads((tmp / "extra_ob.json").read_text(encoding="utf-8"))
            self.assertNotIn("servers", main_ob["settings"])
            self.assertEqual(main_ob["settings"]["address"], "old.example")
            self.assertNotIn("servers", extra_ob[0]["settings"])
            self.assertEqual(extra_ob[0]["settings"]["address"], "hop.example")

            wrapped_cfg = tmp / "custom_xray.json"
            wrapped_cfg.write_text(json.dumps({
                "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks"}],
                "outbounds": norm,
            }), encoding="utf-8")
            xray_test_config(wrapped_cfg)

    def test_hot_switch_decodes_ss2022_password_for_flat_outbound(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            src = tmp / "src.json"
            dst = tmp / "dst.json"
            addr_out = tmp / "addr.txt"
            src.write_text(json.dumps({
                "tag": "proxy2",
                "protocol": "shadowsocks",
                "settings": {
                    "address": "203.0.113.2",
                    "port": 8388,
                    "method": "2022-blake3-aes-128-gcm",
                    "password": base64.b64encode(b"srvkey:usrkey").decode("ascii"),
                },
                "streamSettings": {"network": "raw"},
            }), encoding="utf-8")
            fn = extract_sh_function(HOT_SWITCH_SH, "hot_switch_normalize_outbound_file")
            script = f"""set -eu
{fn}
run() {{ "$@"; }}
LINUX_VER="41"
hot_switch_normalize_outbound_file "{src}" "{dst}" "proxy2" "{addr_out}"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            out = json.loads(dst.read_text(encoding="utf-8"))
            self.assertNotIn("servers", out["settings"])
            self.assertEqual(out["settings"]["password"], "srvkey:usrkey")
            self.assertEqual(addr_out.read_text(encoding="utf-8").strip(), "203.0.113.2")

    def test_ui_custom_json_parser_supports_flat_and_legacy_outbounds(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node is required to exercise Module_shadowsocks.asp JS")
        asp = ASP_FILE.read_text(encoding="utf-8")
        start = asp.index('if(db_ss[p + "_v2ray_use_json_" + idx] ==  "1"){')
        end = asp.index('//生成一个节点的所有信息到对应对象', start)
        snippet = asp[start:end]
        js = f"""
function isArray(v) {{ return Array.isArray(v); }}
const Base64 = {{ decode: (s) => Buffer.from(s, 'base64').toString('utf8') }};
function parse(db_ss, idx) {{
  var p = 'ssconf_basic';
  var obj = {{}};
  {snippet}
  return obj;
}}
const b64 = (o) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64');
const flatVless = parse({{
  ssconf_basic_xray_use_json_1: '1',
  ssconf_basic_xray_json_1: b64({{ outbounds: [{{ protocol: 'vless', settings: {{ address: 'flat-vless.example', port: 443 }} }}] }}),
}}, '1');
const flatSs = parse({{
  ssconf_basic_xray_use_json_2: '1',
  ssconf_basic_xray_json_2: b64({{ outbounds: [{{ protocol: 'shadowsocks', settings: {{ address: 'flat-ss.example', port: 8388 }} }}] }}),
}}, '2');
const legacyVmess = parse({{
  ssconf_basic_v2ray_use_json_3: '1',
  ssconf_basic_v2ray_json_3: b64({{ outbounds: [{{ protocol: 'vmess', settings: {{ vnext: [{{ address: 'legacy-vmess.example', port: 443 }}] }} }}] }}),
}}, '3');
console.log(JSON.stringify({{ flatVless, flatSs, legacyVmess }}));
"""
        res = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["flatVless"], {"server": "flat-vless.example", "protoc": "vless"})
        self.assertEqual(data["flatSs"], {"server": "flat-ss.example", "protoc": "ss"})
        self.assertEqual(data["legacyVmess"], {"server": "legacy-vmess.example", "protoc": "vmess"})

        s2_start = asp.index('var jsonField = "";')
        s2_end = asp.index('return obj;\n}', s2_start)
        s2_snippet = asp[s2_start:s2_end]
        s2_js = f"""
function isArray(v) {{ return Array.isArray(v); }}
const Base64 = {{ decode: (s) => Buffer.from(s, 'base64').toString('utf8') }};
function parseSchema2(obj) {{
  {s2_snippet}
  return obj;
}}
const b64 = (o) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64');
const flatVless = parseSchema2({{
  xray_use_json: '1',
  xray_json: b64({{ outbounds: [{{ protocol: 'vless', settings: {{ address: 's2-flat-vless.example', port: 443 }} }}] }}),
}});
const flatSs = parseSchema2({{
  xray_use_json: '1',
  xray_json: b64({{ outbounds: [{{ protocol: 'shadowsocks', settings: {{ address: 's2-flat-ss.example', port: 8388 }} }}] }}),
}});
const legacyVmess = parseSchema2({{
  v2ray_use_json: '1',
  v2ray_json: b64({{ outbounds: [{{ protocol: 'vmess', settings: {{ vnext: [{{ address: 's2-legacy-vmess.example', port: 443 }}] }} }}] }}),
}});
const emptyServers = parseSchema2({{
  xray_use_json: '1',
  xray_json: b64({{ outbounds: [{{ protocol: 'trojan', settings: {{ servers: [] }} }}] }}),
}});
const wgArrayAddr = parseSchema2({{
  xray_use_json: '1',
  xray_json: b64({{ outbounds: [{{ protocol: 'wireguard', settings: {{ address: ['10.0.0.2/32', 'fd00::2/128'], peers: [{{ endpoint: 'wg.example:51820' }}] }} }}] }}),
}});
console.log(JSON.stringify({{ flatVless, flatSs, legacyVmess, emptyServers, wgArrayAddr }}));
"""
        s2_res = subprocess.run(["node", "-e", s2_js], capture_output=True, text=True, timeout=10)
        self.assertEqual(s2_res.returncode, 0, s2_res.stdout + s2_res.stderr)
        s2_data = json.loads(s2_res.stdout)
        self.assertEqual((s2_data["flatVless"]["server"], s2_data["flatVless"]["protoc"]), ("s2-flat-vless.example", "vless"))
        self.assertEqual((s2_data["flatSs"]["server"], s2_data["flatSs"]["protoc"]), ("s2-flat-ss.example", "ss"))
        self.assertEqual((s2_data["legacyVmess"]["server"], s2_data["legacyVmess"]["protoc"]), ("s2-legacy-vmess.example", "vmess"))
        self.assertEqual((s2_data["emptyServers"]["server"], s2_data["emptyServers"]["protoc"]), ("", "trojan"))
        self.assertEqual((s2_data["wgArrayAddr"]["server"], s2_data["wgArrayAddr"]["protoc"]), ("", "wireguard"))

        editor_path = ROOT / "fancyss/res/fss4-node-editor.js"
        if editor_path.exists():
            editor_js = f"""
const fs = require('fs');
const vm = require('vm');
const ctx = {{ window: {{}}, console }};
ctx.self = ctx.window;
ctx.globalThis = ctx.window;
vm.runInNewContext(fs.readFileSync({str(editor_path)!r}, 'utf8'), ctx);
const api = ctx.window.Fss4NodeEditor;
const flatXhttp = JSON.stringify({{
  outbounds: [{{
    protocol: 'vless',
    settings: {{ address: 'flat-xhttp.example', port: 443, id: '11111111-1111-1111-1111-111111111111', encryption: 'none' }},
    streamSettings: {{ network: 'xhttp', security: 'tls', tlsSettings: {{}}, xhttpSettings: {{ path: '/x', mode: 'auto' }} }}
  }}]
}});
const res = api.inspectXhttpChannels({{ type: '4', xray_use_json: '1' }}, flatXhttp);
console.log(JSON.stringify({{ isXhttp: res.isXhttp, sni: res.main && res.main.sni }}));
"""
            ed_res = subprocess.run(["node", "-e", editor_js], capture_output=True, text=True, timeout=10)
            self.assertEqual(ed_res.returncode, 0, ed_res.stdout + ed_res.stderr)
            ed_data = json.loads(ed_res.stdout)
            self.assertTrue(ed_data["isXhttp"])
            self.assertEqual(ed_data["sni"], "flat-xhttp.example")

    def test_webtest_gen_all_protocols_emit_flat_outbounds_and_pass_xray_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fns = "\n".join([
                extract_sh_function(WEBTEST_GEN_SH, "wt_json_escape_str"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_value_null"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_value_empty"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_shell_quote"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_anytls_hostport"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_xray_ws_settings"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_strip_null_keys"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_wrap_user_outbound_json"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_gen_vmess_outbound"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_gen_vless_outbound"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_gen_trojan_outbound"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_gen_anytls_outbound"),
                extract_sh_function(NODE_COMMON_SH, "fss_xray_alpn_json"),
            ])
            script = f"""set -e
{fns}
run() {{ "$@"; }}
echo_date() {{ printf '%s\\n' "$*"; }}
__valid_ip() {{ return 1; }}
get_function_switch() {{ [ "${{1:-}}" = "1" ] && echo true || echo false; }}
wt_warn_xray_allow_insecure() {{ :; }}
wt_get_server_addr() {{ printf '%s' "$1"; }}
wt_get_out_file_path() {{ printf '%s' "${{WT_OUT_FILE}}"; }}
wt_get_start_file_path() {{ printf '%s' "${{WT_START_FILE}}"; }}
wt_get_stop_file_path() {{ printf '%s' "${{WT_STOP_FILE}}"; }}
wt_get_reserved_port() {{ echo 18443; }}
wt_apply_chain_dialer_to_outbound() {{ return 0; }}
LINUX_VER="41"
ss_basic_tfo="0"
WT_PRESET_START_PORT=""

wt_node_get_plain() {{
    case "$1" in
        server) printf '%s' "${{WT_SERVER}}" ;;
        port) printf '%s' "${{WT_PORT}}" ;;
        v2ray_use_json|xray_use_json) printf '0' ;;
        v2ray_uuid) printf '11111111-1111-1111-1111-111111111111' ;;
        v2ray_security) printf 'auto' ;;
        v2ray_network) printf 'tcp' ;;
        v2ray_headtype_tcp) printf 'none' ;;
        v2ray_network_security) printf 'tls' ;;
        v2ray_network_security_sni) printf 'vmess.example.com' ;;
        v2ray_mux_enable) printf '%s' "${{WT_MUX:-0}}" ;;
        v2ray_mux_concurrency) printf '8' ;;
        xray_prot) printf '%s' "${{WT_XRAY_PROT:-vless}}" ;;
        xray_uuid) printf '22222222-2222-2222-2222-222222222222' ;;
        xray_encryption) printf 'none' ;;
        xray_flow) printf 'xtls-rprx-vision' ;;
        xray_network) printf 'tcp' ;;
        xray_network_security) printf 'tls' ;;
        xray_network_security_sni) printf 'vless.example.com' ;;
        xray_fingerprint) printf 'chrome' ;;
        trojan_uuid) printf 'tr"pass\\\\1' ;;
        trojan_sni) printf 'trojan.example.com' ;;
        trojan_tfo) printf '0' ;;
        anytls_server) printf 'anytls.example.com' ;;
        anytls_port) printf '443' ;;
        anytls_pass) printf 'any-secret' ;;
        anytls_sni) printf 'anytls.example.com' ;;
        anytls_ai) printf '0' ;;
        *) printf '' ;;
    esac
}}

WT_SERVER="vmess.example.com" WT_PORT="443" WT_MUX="0" WT_OUT_FILE="{tmp}/wt_vmess_nomux.json" wt_gen_vmess_outbound 1 m
WT_SERVER="vmess.example.com" WT_PORT="443" WT_MUX="1" WT_OUT_FILE="{tmp}/wt_vmess_mux.json" wt_gen_vmess_outbound 2 m
WT_SERVER="vless.example.com" WT_PORT="443" WT_XRAY_PROT="vless" WT_OUT_FILE="{tmp}/wt_vless.json" wt_gen_vless_outbound 3 m
WT_SERVER="trojan.example.com" WT_PORT="443" WT_OUT_FILE="{tmp}/wt_trojan.json" wt_gen_trojan_outbound 4 m
WT_OUT_FILE="{tmp}/wt_anytls_outbounds.json" WT_START_FILE="{tmp}/wt_anytls_start.sh" WT_STOP_FILE="{tmp}/wt_anytls_stop.sh" wt_gen_anytls_outbound 5 m

# Exercise wt_wrap_user_outbound_json fallback (without fss_xray_json_extract_namespaced_outbounds)
printf '%s\\n' '{{"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"address":"old.example","port":443,"users":[{{"id":"44444444-4444-4444-4444-444444444444","encryption":"none"}}]}}]}},"streamSettings":{{"network":"tcp","security":"tls"}}}}]}}' > "{tmp}/legacy_user.json"
wt_wrap_user_outbound_json "{tmp}/legacy_user.json" "203.0.113.9" "{tmp}/wt_wrapped.json" "proxy6"
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            files = (
                "wt_vmess_nomux.json",
                "wt_vmess_mux.json",
                "wt_vless.json",
                "wt_trojan.json",
                "wt_anytls_outbounds.json",
                "wt_wrapped.json",
            )
            for fname in files:
                ob = json.loads((tmp / fname).read_text(encoding="utf-8"))
                self.assertNotIn("vnext", ob["settings"], fname)
                self.assertNotIn("servers", ob["settings"], fname)
                if fname != "wt_vmess_mux.json":
                    self.assertNotIn("mux", ob, fname)
                else:
                    self.assertEqual(ob["mux"], {"enabled": True, "concurrency": 8})
                wrapped = tmp / f"test_{fname}"
                wrapped.write_text(json.dumps({
                    "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks"}],
                    "outbounds": [ob],
                }), encoding="utf-8")
                xray_test_config(wrapped)

            wrapped_ob = json.loads((tmp / "wt_wrapped.json").read_text(encoding="utf-8"))
            self.assertEqual(wrapped_ob["settings"]["address"], "203.0.113.9")
            self.assertEqual(wrapped_ob["settings"]["id"], "44444444-4444-4444-4444-444444444444")


if __name__ == "__main__":
    unittest.main()

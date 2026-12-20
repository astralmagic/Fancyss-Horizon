from __future__ import annotations

import base64
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMON_SH = ROOT / "fancyss/scripts/ss_node_common.sh"
SUBSCRIBE_SH = ROOT / "fancyss/scripts/ss_node_subscribe.sh"
SSCONFIG_SH = ROOT / "fancyss/ss/ssconfig.sh"
WEBTEST_GEN_SH = ROOT / "fancyss/scripts/ss_webtest_gen.sh"
WEBTEST_SH = ROOT / "fancyss/scripts/ss_webtest.sh"
ASP_FILE = ROOT / "fancyss/webs/Module_shadowsocks.asp"
SUB_TOOL = Path(os.environ.get("FSS_TEST_SUB_TOOL", ROOT / "binaries/sub-tool/sub-tool-v0.1.24-linux-x86_64"))
NODE_TOOL = Path(os.environ.get("FSS_TEST_NODE_TOOL", ROOT / "binaries/node-tool/node-tool-v0.1.18-linux-x86_64"))
XRAY_AARCH64 = ROOT / "fancyss/bin-hnd_v8/xray"


def run_shell_script(script_body: str) -> subprocess.CompletedProcess[str]:
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as tf:
        tf.write(script_body)
        script_path = tf.name
    try:
        return subprocess.run(["bash", script_path], capture_output=True, text=True)
    finally:
        os.unlink(script_path)


def extract_sh_function(path: Path, name: str) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(rf"^{re.escape(name)}\s*\(\)\s*\{{", text, re.M)
    if not m:
        raise AssertionError(f"Function {name} not found in {path}")
    start = m.start()
    lines = text[start:].splitlines(True)
    out = []
    depth = 0
    started = False
    for line in lines:
        out.append(line)
        stripped = line.strip()
        if not stripped.startswith("#"):
            depth += line.count("{") - line.count("}")
            if "{" in line:
                started = True
        if started and depth == 0:
            break
    return "".join(out)


def extract_js_function(source: str, name: str) -> str:
    m = re.search(rf"^function\s+{re.escape(name)}\s*\(", source, re.M)
    if not m:
        raise AssertionError(f"JS function {name} not found")
    start = m.start()
    brace_start = source.index("{", m.end())
    depth = 0
    in_str = None
    escaped = False
    for idx in range(brace_start, len(source)):
        ch = source[idx]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ("'", '"'):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[start : idx + 1]
    raise AssertionError(f"Unclosed JS function {name}")


class TestHy2PortHoppingObfs(unittest.TestCase):
    def test_shell_hy2_port_normalization_and_validation(self) -> None:
        fn_norm = extract_sh_function(COMMON_SH, "fss_hy2_normalize_port_spec")
        fn_first = extract_sh_function(COMMON_SH, "fss_hy2_first_port")
        fn_opt = extract_sh_function(COMMON_SH, "fss_hy2_parse_hop_interval_opt")
        fn_sec = extract_sh_function(COMMON_SH, "fss_hy2_hop_seconds")
        script = f"""set -eu
{fn_norm}
{fn_first}
{fn_opt}
{fn_sec}
test "$(fss_hy2_normalize_port_spec '443')" = "443"
test "$(fss_hy2_normalize_port_spec '58888:59388')" = "58888-59388"
test "$(fss_hy2_normalize_port_spec '58888/59388')" = "58888,59388"
test "$(fss_hy2_normalize_port_spec '443/58888:59388')" = "443,58888-59388"
test "$(fss_hy2_normalize_port_spec ' 557 , 560-569 ')" = "557,560-569"
test "$(fss_hy2_first_port '58888:59388')" = "58888"
test "$(fss_hy2_first_port '443/58888:59388')" = "443"
test "$(fss_hy2_hop_seconds '7s')" = "7"
test "$(fss_hy2_hop_seconds '15')" = "15"
test "$(fss_hy2_hop_seconds '4')" = "30"
test "$(fss_hy2_hop_seconds '')" = "30"
test "$(fss_hy2_hop_seconds 'abc')" = "30"
for bad in '59388:58888' '59388-58888' '0-443' '443-70000' '100-200-300' 'abc' '' '443,' '443/'; do
    if fss_hy2_normalize_port_spec "$bad" >/dev/null 2>&1; then
        echo "UNEXPECTED_OK:$bad"
        exit 1
    fi
done
echo OK
"""
        proc = run_shell_script(script)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_shell_subscribe_hy2_uri_parsing(self) -> None:
        fns = "\n".join([
            extract_sh_function(COMMON_SH, "fss_hy2_normalize_port_spec"),
            extract_sh_function(COMMON_SH, "fss_hy2_parse_hop_interval_opt"),
            extract_sh_function(SUBSCRIBE_SH, "sub_uri_percent_decode"),
            extract_sh_function(SUBSCRIBE_SH, "sub_uri_query_value"),
            extract_sh_function(SUBSCRIBE_SH, "sub_uri_query_bool"),
            extract_sh_function(SUBSCRIBE_SH, "add_hy2_node"),
        ])
        script = f"""set -u
{fns}
echo_date() {{ :; }}
sub_log_node_success() {{ :; }}
filter_nodes() {{ return 0; }}
dbus() {{ echo ""; }}
json_init() {{ JOUT=""; }}
json_add_string() {{ JOUT="${{JOUT}}$1=$2\n"; }}
json_write_object() {{ :; }}
DIR="/tmp"
SUB_MODE="2"
SUB_AI="0"
HY2_UP_SPEED=""
HY2_DL_SPEED=""
HY2_TFO_SWITCH=""
HY2_CG_OPT="bbr"
DOMAIN_NAME="sub.test"
SUB_SOURCE_TAG="tag1"

run_case() {{
    JOUT=""
    if add_hy2_node "$1" "2" >/dev/null 2>&1; then
        printf 'OK|%s|%s|%s|%s|%s\n' "${{hy2_server}}" "${{hy2_port}}" "${{hy2_hop_interval}}" "${{hy2_obfs}}" "${{hy2_obfs_pass}}"
    else
        printf 'ERR\n'
    fi
}}

run_case 'auth%3Apw@hk.example.com:58888:59388/?obfs=salamander&obfs-password=obfs%20pw&hopInterval=12s#n1'
run_case 'auth@hk.example.com:443/?mport=443/58888:59388&hop-interval=15#n2'
run_case 'auth@[2001:db8::1]:58888:59388/#v6'
run_case 'auth@hk.example.com:59388:58888/#bad-rev'
run_case 'auth@hk.example.com:0-443/#bad-zero'
run_case 'auth@hk.example.com:443/?mport=443-70000#bad-oor'
"""
        proc = run_shell_script(script)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        lines = proc.stdout.strip().splitlines()
        self.assertEqual(lines, [
            "OK|hk.example.com|58888-59388|12|1|obfs pw",
            "OK|hk.example.com|443,58888-59388|15|0|",
            "OK|2001:db8::1|58888-59388||0|",
            "ERR",
            "ERR",
            "ERR",
        ])

    def test_ssconfig_and_webtest_gen_hy2_finalmask_order_and_port(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            ss_fns = "\n".join([
                extract_sh_function(COMMON_SH, "fss_hy2_normalize_port_spec"),
                extract_sh_function(COMMON_SH, "fss_hy2_first_port"),
                extract_sh_function(COMMON_SH, "fss_hy2_parse_hop_interval_opt"),
                extract_sh_function(COMMON_SH, "fss_hy2_hop_seconds"),
                extract_sh_function(SSCONFIG_SH, "json_escape_str"),
                extract_sh_function(SSCONFIG_SH, "get_value_empty"),
                extract_sh_function(SSCONFIG_SH, "get_value_speed"),
                extract_sh_function(SSCONFIG_SH, "get_value_congestion"),
                extract_sh_function(SSCONFIG_SH, "get_hy2_port"),
                extract_sh_function(SSCONFIG_SH, "get_hy2_udphop_port"),
                extract_sh_function(SSCONFIG_SH, "get_hy2_quic_params"),
                extract_sh_function(SSCONFIG_SH, "append_hy2_finalmask"),
                extract_sh_function(SSCONFIG_SH, "validate_hy2_speed_settings"),
                extract_sh_function(SSCONFIG_SH, "creat_hy2_json"),
            ])
            wt_fns = "\n".join([
                extract_sh_function(WEBTEST_GEN_SH, "wt_json_escape_str"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_value_empty"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_value_speed"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_value_congestion"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_hy2_port"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_hy2_udphop_port"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_hy2_quic_params"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_append_hy2_finalmask"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_gen_hy2_outbound"),
            ])
            script = f"""set -u
{ss_fns}
{wt_fns}
echo_date() {{ :; }}
run() {{ "$@"; }}
close_in_five() {{ echo "CLOSED_IN_FIVE"; exit 99; }}
__valid_ip_silent() {{ return 1; }}
__valid_ip() {{ return 1; }}
number_test() {{ echo 0; }}
get_function_switch() {{ [ "${{1:-}}" = "1" ] && echo true || echo false; }}
apply_xray_chain_proxy_to_config() {{ return 0; }}
append_xray_ipv6_tproxy_inbound() {{ return 0; }}
wt_warn_xray_allow_insecure() {{ :; }}
wt_get_server_addr() {{ printf '%s' "$1"; }}
wt_get_out_file_path() {{ printf '%s' "${{WT_GEN_OUT_FILE}}"; }}
wt_apply_chain_dialer_to_outbound() {{ return 0; }}
LINUX_VER="41"
WEB_ACTION="1"
ssconf_basic_node="1"
ss_basic_mode="2"
ss_basic_tnd="0"
ss_basic_mcore="0"
ss_basic_server="hy2.example.com"
ss_basic_hy2_server="hy2.example.com"
ss_basic_hy2_port="58888:59388"
ss_basic_hy2_hop_interval="12"
ss_basic_hy2_pass="auth-secret"
ss_basic_hy2_sni="hy2.example.com"
ss_basic_hy2_obfs="1"
ss_basic_hy2_obfs_pass='p"w\\1'
ss_basic_hy2_up=""
ss_basic_hy2_dl=""
ss_basic_hy2_cg=""
ss_basic_hy2_pcs=""
ss_basic_hy2_vcn=""
ss_basic_hy2_ai="0"
ss_basic_hy2_tfo="0"
HY2_CONFIG_TEMP="{tmp}/hy2_tmp.json"
HY2_CONFIG_FILE="{tmp}/hy2_ssconfig.json"
creat_hy2_json

wt_node_get_plain() {{
    case "$1" in
        hy2_server) printf '%s' "hy2.example.com" ;;
        hy2_port) printf '%s' "${{WT_PORT}}" ;;
        hy2_hop_interval) printf '%s' "${{WT_HOP}}" ;;
        hy2_pass) printf '%s' "auth-secret" ;;
        hy2_obfs) printf '%s' "${{WT_OBFS}}" ;;
        hy2_obfs_pass) printf '%s' "${{WT_OBFS_PASS}}" ;;
        hy2_sni) printf '%s' "hy2.example.com" ;;
        *) printf '' ;;
    esac
}}

WT_PORT="58888:59388" WT_HOP="12" WT_OBFS="1" WT_OBFS_PASS='p"w\\1' WT_GEN_OUT_FILE="{tmp}/wt_case_a.json" wt_gen_hy2_outbound 1 m
WT_PORT="58888/59388" WT_HOP="" WT_OBFS="0" WT_OBFS_PASS="" WT_GEN_OUT_FILE="{tmp}/wt_case_b.json" wt_gen_hy2_outbound 2 m
WT_PORT="443" WT_HOP="" WT_OBFS="1" WT_OBFS_PASS="only-obfs" WT_GEN_OUT_FILE="{tmp}/wt_case_c.json" wt_gen_hy2_outbound 3 m

if WT_PORT="59388:58888" WT_HOP="" WT_OBFS="0" WT_OBFS_PASS="" WT_GEN_OUT_FILE="{tmp}/wt_bad.json" wt_gen_hy2_outbound 4 m; then
    echo "WT_BAD_SHOULD_FAIL"
    exit 1
fi
(
    ss_basic_hy2_port="59388:58888"
    HY2_CONFIG_TEMP="{tmp}/hy2_bad_tmp.json"
    HY2_CONFIG_FILE="{tmp}/hy2_bad.json"
    creat_hy2_json
)
rc=$?
test "$rc" -eq 99
echo "ALL_OK"
"""
            proc = run_shell_script(script)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("ALL_OK", proc.stdout)

            ss_cfg = json.loads((tmp / "hy2_ssconfig.json").read_text(encoding="utf-8"))
            ss_out = ss_cfg["outbounds"][0]
            wt_a = json.loads((tmp / "wt_case_a.json").read_text(encoding="utf-8"))
            for out in (ss_out, wt_a):
                self.assertEqual(out["settings"]["port"], 58888)
                fm = out["streamSettings"]["finalmask"]
                self.assertEqual([m["type"] for m in fm["udp"]], ["salamander", "udphop"])
                self.assertEqual(fm["udp"][0]["settings"]["password"], 'p"w\\1')
                self.assertEqual(fm["udp"][1]["settings"], {
                    "mode": "intervalLocal,intervalRemote",
                    "remotePorts": "58888-59388",
                    "interval": 12,
                })
                self.assertNotIn("udpHop", fm.get("quicParams", {}))

            wt_b = json.loads((tmp / "wt_case_b.json").read_text(encoding="utf-8"))
            self.assertEqual(wt_b["settings"]["port"], 58888)
            self.assertEqual(wt_b["streamSettings"]["finalmask"]["udp"], [{
                "type": "udphop",
                "settings": {
                    "mode": "intervalLocal,intervalRemote",
                    "remotePorts": "58888,59388",
                    "interval": 30,
                },
            }])

            wt_c = json.loads((tmp / "wt_case_c.json").read_text(encoding="utf-8"))
            self.assertEqual(wt_c["settings"]["port"], 443)
            self.assertEqual(wt_c["streamSettings"]["finalmask"]["udp"], [{
                "type": "salamander",
                "settings": {"password": "only-obfs"},
            }])

            # If qemu-aarch64 and bundled Xray v26.11.9 exist (Linux CI), prove real Xray accepts our config
            # and rejects udphop-before-salamander!
            if shutil.which("qemu-aarch64") and XRAY_AARCH64.exists():
                res = subprocess.run(
                    ["qemu-aarch64", str(XRAY_AARCH64), "run", "-test", "-c", str(tmp / "hy2_ssconfig.json")],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"Xray rejected generated config:\n{res.stdout}\n{res.stderr}")

                broken = json.loads((tmp / "hy2_ssconfig.json").read_text(encoding="utf-8"))
                broken["outbounds"][0]["streamSettings"]["finalmask"]["udp"].reverse()
                broken_path = tmp / "hy2_broken_order.json"
                broken_path.write_text(json.dumps(broken), encoding="utf-8")
                bad_res = subprocess.run(
                    ["qemu-aarch64", str(XRAY_AARCH64), "run", "-test", "-c", str(broken_path)],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(bad_res.returncode, 0, "Expected Xray to reject udphop before salamander")

    def test_frontend_hy2_port_validation_and_share_link(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node is not installed")
        asp = ASP_FILE.read_text(encoding="utf-8")
        js = "\n".join([
            extract_js_function(asp, "is_truthy_share_value"),
            extract_js_function(asp, "format_share_remote_host"),
            extract_js_function(asp, "append_share_query_param"),
            extract_js_function(asp, "normalize_hy2_port_spec"),
            extract_js_function(asp, "build_hy2_standard_link"),
            """
const assert = require('assert');
assert.strictEqual(normalize_hy2_port_spec('58888:59388'), '58888-59388');
assert.strictEqual(normalize_hy2_port_spec('58888/59388'), '58888,59388');
assert.strictEqual(normalize_hy2_port_spec('443/58888:59388'), '443,58888-59388');
assert.strictEqual(normalize_hy2_port_spec('59388:58888'), '');
assert.strictEqual(normalize_hy2_port_spec('0-443'), '');
assert.strictEqual(normalize_hy2_port_spec('443-70000'), '');
assert.strictEqual(normalize_hy2_port_spec('100-200-300'), '');

const link = build_hy2_standard_link({
  hy2_server: 'hk.example.com',
  hy2_port: '58888:59388',
  hy2_hop_interval: '12',
  hy2_pass: 'p:w',
  hy2_obfs: '1',
  hy2_obfs_pass: 'obfs1',
  name: 'HY2 Hop',
});
assert.strictEqual(link, 'hysteria2://p%3Aw@hk.example.com:58888/?mport=58888-59388&hop-interval=12&obfs=salamander&obfs-password=obfs1#HY2%20Hop');
console.log('JS_OK');
""",
        ])
        proc = subprocess.run(["node", "-e", js], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip(), "JS_OK")

    def test_cache_revs_bumped_consistently(self) -> None:
        sub_text = SUBSCRIBE_SH.read_text(encoding="utf-8")
        m_sub = re.search(r'^SUB_PARSED_CACHE_META_SCHEMA="(\d+)"', sub_text, re.M)
        self.assertIsNotNone(m_sub)
        self.assertGreaterEqual(int(m_sub.group(1)), 9)

        wt_text = WEBTEST_SH.read_text(encoding="utf-8")
        m_wt = re.search(r'^WT_WEBTEST_CACHE_GEN_REV="([^"]+)"', wt_text, re.M)
        self.assertIsNotNone(m_wt)
        self.assertNotEqual(m_wt.group(1), "20261217_1")

    def test_native_sub_tool_and_node_tool_hy2_parity(self) -> None:
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            self.skipTest("Native Linux x86_64 binaries only run on Linux x86_64")
        if not SUB_TOOL.exists() or not NODE_TOOL.exists():
            self.skipTest("Native sub-tool v0.1.24 / node-tool v0.1.18 binaries not yet synced")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            uri_file = tmp / "sub.txt"
            uri_file.write_text(
                "\n".join([
                    "hy2://auth@hk.example.com:58888:59388/?obfs=salamander&obfs-password=obfs1&hopInterval=12s#hop-colon",
                    "hy2://auth@hk.example.com:443/?mport=58888/59388#hop-slash",
                    "hy2://auth@[2001:db8::1]:58888:59388/#hop-v6",
                    "hy2://auth@hk.example.com:59388:58888/#bad-rev",
                    "hy2://auth@hk.example.com:0-443/#bad-zero",
                ]) + "\n",
                encoding="utf-8",
            )
            out_jsonl = tmp / "parsed.jsonl"
            res = subprocess.run(
                [str(SUB_TOOL), "parse-uri-lines", "--input", str(uri_file), "--output", str(out_jsonl), "--format", "fancyss", "--mode", "2"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            nodes = [json.loads(line) for line in out_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(nodes), 3, nodes)
            self.assertEqual(nodes[0]["hy2_port"], "58888-59388")
            self.assertEqual(nodes[0]["hy2_hop_interval"], "12")
            self.assertEqual(nodes[1]["hy2_port"], "58888,59388")
            self.assertEqual(nodes[2]["hy2_server"], "2001:db8::1")
            self.assertEqual(nodes[2]["hy2_port"], "58888-59388")

            # Verify node-tool runtime-artifact native HY2 outbound matches Xray v26.11.9 contract
            node_payload = base64.b64encode(json.dumps({
                "_id": "1",
                "_rev": 1,
                "type": "8",
                "mode": "2",
                "name": "hop-colon",
                "hy2_server": "1.2.3.4",
                "hy2_port": "58888:59388",
                "hy2_hop_interval": "12",
                "hy2_pass": "auth-pw",
                "hy2_obfs": "1",
                "hy2_obfs_pass": "obfs1",
                "hy2_sni": "hk.example.com",
            }).encode("utf-8")).decode("ascii")
            store = {
                "fss_node_storage_schema": "2",
                "fss_node_order": "1",
                "fss_node_next_id": "2",
                "fss_node_current": "1",
                "fss_node_1": node_payload,
            }
            sock_path = f"/tmp/fss-hy2-{uuid.uuid4().hex}.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen()

            def _serve() -> None:
                magic = b"magicv1 "
                while True:
                    try:
                        conn, _ = srv.accept()
                    except OSError:
                        return
                    try:
                        while True:
                            hdr = b""
                            while len(hdr) < 16:
                                chunk = conn.recv(16 - len(hdr))
                                if not chunk:
                                    raise EOFError
                                hdr += chunk
                            size = int(hdr[8:15])
                            body = b""
                            while len(body) < size:
                                chunk = conn.recv(size - len(body))
                                if not chunk:
                                    raise EOFError
                                body += chunk
                            parts = body.decode().rstrip("\n").split(" ", 2)
                            cmd = parts[0]
                            key = parts[1] if len(parts) > 1 else ""
                            if cmd == "get":
                                resp = f"get {key} {store.get(key, 'none')}\n".encode()
                                conn.sendall(magic + f"{len(resp):07d} ".encode() + resp)
                            elif cmd == "list":
                                for k in sorted(k for k in store if k.startswith(key)):
                                    line = f"list {k} {store[k]}\n".encode()
                                    conn.sendall(magic + f"{len(line):07d} ".encode() + line)
                                end = b"__end__\n"
                                conn.sendall(magic + f"{len(end):07d} ".encode() + end)
                            else:
                                resp = f"{cmd} {key}\n".encode()
                                conn.sendall(magic + f"{len(resp):07d} ".encode() + resp)
                    except (EOFError, OSError):
                        pass
                    finally:
                        conn.close()

            th = threading.Thread(target=_serve, daemon=True)
            th.start()
            try:
                out_dir = tmp / "rt_out"
                nt_res = subprocess.run(
                    [
                        str(NODE_TOOL),
                        "runtime-artifact",
                        "--profile", "webtest",
                        "--output-dir", str(out_dir),
                        "--socket", sock_path,
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(nt_res.returncode, 0, nt_res.stdout + nt_res.stderr)
                out_file = out_dir / "nodes/1_outbounds.json"
                self.assertTrue(out_file.exists(), list(out_dir.rglob("*")))
                out = json.loads(out_file.read_text(encoding="utf-8"))
                self.assertEqual(out["settings"]["port"], 58888)
                fm = out["streamSettings"]["finalmask"]
                self.assertEqual([m["type"] for m in fm["udp"]], ["salamander", "udphop"])
                self.assertEqual(fm["udp"][1]["settings"]["remotePorts"], "58888-59388")
                self.assertEqual(fm["udp"][1]["settings"]["interval"], 12)
                self.assertNotIn("udpHop", fm.get("quicParams", {}))
                if shutil.which("qemu-aarch64") and XRAY_AARCH64.exists():
                    wrapped = tmp / "nt_xray_test.json"
                    wrapped.write_text(json.dumps({
                        "inbounds": [{"port": 10808, "listen": "127.0.0.1", "protocol": "socks"}],
                        "outbounds": [out],
                    }), encoding="utf-8")
                    xres = subprocess.run(
                        ["qemu-aarch64", str(XRAY_AARCH64), "run", "-test", "-c", str(wrapped)],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(xres.returncode, 0, f"Xray rejected node-tool HY2 outbound:\n{xres.stdout}\n{xres.stderr}")
            finally:
                srv.close()
                Path(sock_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

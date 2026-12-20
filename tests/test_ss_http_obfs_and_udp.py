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
SSCONFIG_SH = ROOT / "fancyss/ss/ssconfig.sh"
WEBTEST_GEN_SH = ROOT / "fancyss/scripts/ss_webtest_gen.sh"
WEBTEST_SH = ROOT / "fancyss/scripts/ss_webtest.sh"
NODE_TOOL = Path(os.environ.get("FSS_TEST_NODE_TOOL", ROOT / "binaries/node-tool/node-tool-v0.1.19-linux-x86_64"))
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
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    pat = re.compile(rf"^{re.escape(name)}\s*\(\)\s*\{{")
    start_idx = None
    for idx, ln in enumerate(lines):
        if pat.match(ln):
            start_idx = idx
            break
    if start_idx is None:
        raise AssertionError(f"Function {name} not found in {path}")
    for idx in range(start_idx + 1, len(lines)):
        if lines[idx].rstrip("\r\n") == "}":
            return "".join(lines[start_idx : idx + 1])
    raise AssertionError(f"Closing brace for {name} not found in {path}")


def assert_simple_obfs_http_headers(tc: unittest.TestCase, tcp_settings: dict, expected_host: str) -> None:
    header = tcp_settings["header"]
    tc.assertEqual(header["type"], "http")
    req = header["request"]
    tc.assertEqual(req["version"], "1.1")
    tc.assertEqual(req["method"], "GET")
    tc.assertEqual(req["path"], ["/"])
    headers = req["headers"]
    tc.assertEqual(headers["Connection"], ["Upgrade"])
    tc.assertEqual(headers["Upgrade"], ["websocket"])
    tc.assertEqual(headers["Host"], [expected_host] if expected_host else [])


class TestSsHttpObfsAndUdp(unittest.TestCase):
    def test_ssconfig_ss_http_tls_and_plain_udp_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fns = "\n".join([
                extract_sh_function(SSCONFIG_SH, "json_escape_str"),
                extract_sh_function(SSCONFIG_SH, "get_xray_ss_http_obfs_tcp_settings"),
                extract_sh_function(SSCONFIG_SH, "ss_shell_quote_sq"),
                extract_sh_function(SSCONFIG_SH, "creat_xray_ss_json"),
            ])
            script = f"""set -eu
{fns}
echo_date() {{ :; }}
run() {{ "$@"; }}
close_in_five() {{ echo "CLOSE_IN_FIVE"; exit 99; }}
can_reuse_wan_xray_config() {{ return 1; }}
gen_xray_dns_inbound() {{ :; }}
get_function_switch() {{ [ "${{1:-}}" = "1" ] && echo true || echo false; }}
get_rand_port() {{ echo 18388; }}
write_ss_obfs_start_script() {{ :; }}
start_ss_obfs_helper() {{ :; }}
apply_xray_chain_proxy_to_config() {{
    if [ "${{TEST_CHAIN:-0}}" = "1" ]; then
        jq '.outbounds[0].streamSettings.sockopt.dialerProxy = "dialer_hop_1" | .outbounds += [{{"tag":"dialer_hop_1","protocol":"freedom"}}]' "$1" > "$1.tmp" && mv "$1.tmp" "$1"
    fi
    return 0
}}
append_xray_ipv6_tproxy_inbound() {{ return 0; }}
WEB_ACTION="1"
LINUX_VER="41"
ssconf_basic_node="1"
ss_basic_server="ss.example.com"
ss_basic_port="8388"
ss_basic_password='p"w\\2022'
ss_basic_method="aes-256-gcm"
ss_basic_tfo="1"

ss_basic_ss_obfs="http"
ss_basic_ss_obfs_host="cdn.example.com"
TEST_CHAIN="0"
SS_CONFIG_TEMP="{tmp}/http_tmp.json"
SS_CONFIG_FILE="{tmp}/http.json"
creat_xray_ss_json

TEST_CHAIN="1"
SS_CONFIG_TEMP="{tmp}/http_chain_tmp.json"
SS_CONFIG_FILE="{tmp}/http_chain.json"
creat_xray_ss_json

TEST_CHAIN="0"
ss_basic_tfo="0"
ss_basic_ss_obfs="tls"
ss_basic_ss_obfs_host="tls.example.com"
SS_CONFIG_TEMP="{tmp}/tls_tmp.json"
SS_CONFIG_FILE="{tmp}/tls.json"
creat_xray_ss_json

ss_basic_tfo="1"
ss_basic_ss_obfs=""
ss_basic_ss_obfs_host=""
SS_CONFIG_TEMP="{tmp}/plain_tmp.json"
SS_CONFIG_FILE="{tmp}/plain.json"
creat_xray_ss_json
"""
            proc = run_shell_script(script)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            http_cfg = json.loads((tmp / "http.json").read_text(encoding="utf-8"))
            http_ob = http_cfg["outbounds"][0]
            self.assertNotIn("sockopt", http_ob)
            self.assertEqual(http_ob["settings"]["servers"][0]["password"], 'p"w\\2022')
            self.assertTrue(http_ob["settings"]["servers"][0]["uot"])
            self.assertEqual(http_ob["streamSettings"]["network"], "tcp")
            self.assertTrue(http_ob["streamSettings"]["sockopt"]["tcpFastOpen"])
            assert_simple_obfs_http_headers(self, http_ob["streamSettings"]["tcpSettings"], "cdn.example.com")

            chain_cfg = json.loads((tmp / "http_chain.json").read_text(encoding="utf-8"))
            chain_ob = chain_cfg["outbounds"][0]
            self.assertEqual(chain_ob["streamSettings"]["sockopt"]["dialerProxy"], "dialer_hop_1")
            assert_simple_obfs_http_headers(self, chain_ob["streamSettings"]["tcpSettings"], "cdn.example.com")

            tls_cfg = json.loads((tmp / "tls.json").read_text(encoding="utf-8"))
            tls_ob = tls_cfg["outbounds"][0]
            self.assertNotIn("sockopt", tls_ob)
            self.assertEqual(tls_ob["settings"]["servers"][0]["address"], "127.0.0.1")
            self.assertEqual(tls_ob["settings"]["servers"][0]["port"], 18388)
            self.assertTrue(tls_ob["settings"]["servers"][0]["uot"])
            self.assertEqual(tls_ob["streamSettings"]["network"], "raw")
            self.assertNotIn("tcpSettings", tls_ob["streamSettings"])

            plain_cfg = json.loads((tmp / "plain.json").read_text(encoding="utf-8"))
            plain_ob = plain_cfg["outbounds"][0]
            self.assertNotIn("sockopt", plain_ob)
            self.assertFalse(plain_ob["settings"]["servers"][0]["uot"])
            self.assertEqual(plain_ob["streamSettings"]["network"], "raw")
            self.assertNotIn("tcpSettings", plain_ob["streamSettings"])
            self.assertEqual(plain_ob["streamSettings"]["sockopt"]["tcpcongestion"], "bbr")

            if shutil.which("qemu-aarch64") and XRAY_AARCH64.exists():
                for name in ("http.json", "http_chain.json", "tls.json", "plain.json"):
                    res = subprocess.run(
                        ["qemu-aarch64", str(XRAY_AARCH64), "run", "-test", "-c", str(tmp / name)],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(res.returncode, 0, f"Xray rejected {name}:\n{res.stdout}\n{res.stderr}")

    def test_webtest_gen_ss_http_tls_and_plain_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fns = "\n".join([
                extract_sh_function(WEBTEST_GEN_SH, "wt_json_escape_str"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_get_xray_ss_http_obfs_tcp_settings"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_shell_quote"),
                extract_sh_function(WEBTEST_GEN_SH, "wt_gen_ss_outbound"),
            ])
            script = f"""set -eu
{fns}
get_function_switch() {{ [ "${{1:-}}" = "1" ] && echo true || echo false; }}
wt_get_server_addr() {{ printf '%s' "$1"; }}
wt_get_out_file_path() {{ printf '%s' "${{WT_GEN_OUT_FILE}}"; }}
wt_get_start_file_path() {{ printf '%s' "${{WT_GEN_START_FILE}}"; }}
wt_get_stop_file_path() {{ printf '%s' "${{WT_GEN_STOP_FILE}}"; }}
wt_get_reserved_port() {{ echo 19388; }}
wt_apply_chain_dialer_to_outbound() {{ return 0; }}
LINUX_VER="41"
ss_basic_tfo="0"
WT_PRESET_START_PORT=""

wt_node_get_plain() {{
    case "$1" in
        server) printf '%s' "ss.example.com" ;;
        port) printf '%s' "8388" ;;
        password) printf '%s' 'p"w\\2022' ;;
        method) printf '%s' "aes-256-gcm" ;;
        ss_obfs) printf '%s' "${{WT_OBFS}}" ;;
        ss_obfs_host) printf '%s' "${{WT_OBFS_HOST}}" ;;
        *) printf '' ;;
    esac
}}

WT_OBFS="http" WT_OBFS_HOST="cdn.example.com" WT_GEN_OUT_FILE="{tmp}/wt_http.json" WT_GEN_START_FILE="{tmp}/s1.sh" WT_GEN_STOP_FILE="{tmp}/k1.sh" wt_gen_ss_outbound 1 m
WT_OBFS="tls" WT_OBFS_HOST="tls.example.com" WT_GEN_OUT_FILE="{tmp}/wt_tls.json" WT_GEN_START_FILE="{tmp}/s2.sh" WT_GEN_STOP_FILE="{tmp}/k2.sh" wt_gen_ss_outbound 2 m
WT_OBFS="" WT_OBFS_HOST="" WT_GEN_OUT_FILE="{tmp}/wt_plain.json" WT_GEN_START_FILE="{tmp}/s3.sh" WT_GEN_STOP_FILE="{tmp}/k3.sh" wt_gen_ss_outbound 3 m
"""
            proc = run_shell_script(script)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            http_ob = json.loads((tmp / "wt_http.json").read_text(encoding="utf-8"))
            self.assertNotIn("sockopt", http_ob)
            self.assertEqual(http_ob["streamSettings"]["sockopt"]["tcpcongestion"], "bbr")
            self.assertTrue(http_ob["settings"]["servers"][0]["uot"])
            self.assertEqual(http_ob["streamSettings"]["network"], "tcp")
            assert_simple_obfs_http_headers(self, http_ob["streamSettings"]["tcpSettings"], "cdn.example.com")

            tls_ob = json.loads((tmp / "wt_tls.json").read_text(encoding="utf-8"))
            self.assertNotIn("sockopt", tls_ob)
            self.assertEqual(tls_ob["streamSettings"]["sockopt"]["tcpcongestion"], "bbr")
            self.assertTrue(tls_ob["settings"]["servers"][0]["uot"])
            self.assertEqual(tls_ob["streamSettings"]["network"], "raw")
            self.assertTrue((tmp / "s2.sh").exists())
            self.assertTrue((tmp / "k2.sh").exists())

            plain_ob = json.loads((tmp / "wt_plain.json").read_text(encoding="utf-8"))
            self.assertNotIn("sockopt", plain_ob)
            self.assertEqual(plain_ob["streamSettings"]["sockopt"]["tcpcongestion"], "bbr")
            self.assertFalse(plain_ob["settings"]["servers"][0]["uot"])
            self.assertEqual(plain_ob["streamSettings"]["network"], "raw")

    def test_webtest_cache_rev_bumped(self) -> None:
        wt_text = WEBTEST_SH.read_text(encoding="utf-8")
        m = re.search(r'^WT_WEBTEST_CACHE_GEN_REV="([^"]+)"', wt_text, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "20261220_ss_http_upgrade")

    def test_native_node_tool_ss_http_obfs_and_sockopt_parity(self) -> None:
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            self.skipTest("Native Linux x86_64 node-tool only runs on Linux x86_64")
        if not NODE_TOOL.exists():
            self.skipTest("Native node-tool v0.1.19 binary not yet synced")

        def b64(obj: dict) -> str:
            return base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")

        store = {
            "fss_data_schema": "2",
            "fss_node_order": "1,2",
            "fss_node_next_id": "3",
            "fss_node_current": "1",
            "fss_node_1": b64({
                "_id": "1",
                "_rev": 1,
                "type": "0",
                "mode": "2",
                "name": "ss-http",
                "server": "1.2.3.4",
                "port": "8388",
                "method": "aes-256-gcm",
                "password": 'p"w\\2022',
                "ss_obfs": "http",
                "ss_obfs_host": "cdn.example.com",
            }),
            "fss_node_2": b64({
                "_id": "2",
                "_rev": 1,
                "type": "0",
                "mode": "2",
                "name": "ss-plain",
                "server": "1.2.3.5",
                "port": "8389",
                "method": "aes-256-gcm",
                "password": "plain-password",
                "ss_obfs": "0",
            }),
        }
        sock_path = f"/tmp/fss-ss-{uuid.uuid4().hex}.sock"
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
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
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

                ob1 = json.loads((out_dir / "nodes/1_outbounds.json").read_text(encoding="utf-8"))
                self.assertNotIn("sockopt", ob1)
                self.assertIn("sockopt", ob1["streamSettings"])
                self.assertEqual(ob1["settings"]["servers"][0]["password"], 'p"w\\2022')
                self.assertTrue(ob1["settings"]["servers"][0]["uot"])
                assert_simple_obfs_http_headers(self, ob1["streamSettings"]["tcpSettings"], "cdn.example.com")

                ob2 = json.loads((out_dir / "nodes/2_outbounds.json").read_text(encoding="utf-8"))
                self.assertNotIn("sockopt", ob2)
                self.assertIn("sockopt", ob2["streamSettings"])
                self.assertFalse(ob2["settings"]["servers"][0]["uot"])
                self.assertEqual(ob2["streamSettings"]["network"], "raw")

                if shutil.which("qemu-aarch64") and XRAY_AARCH64.exists():
                    for idx, ob in ((1, ob1), (2, ob2)):
                        wrapped = tmp / f"nt_ss_{idx}.json"
                        wrapped.write_text(json.dumps({
                            "inbounds": [{"port": 10808, "listen": "127.0.0.1", "protocol": "socks"}],
                            "outbounds": [ob],
                        }), encoding="utf-8")
                        xres = subprocess.run(
                            ["qemu-aarch64", str(XRAY_AARCH64), "run", "-test", "-c", str(wrapped)],
                            capture_output=True,
                            text=True,
                        )
                        self.assertEqual(xres.returncode, 0, f"Xray rejected node-tool SS outbound {idx}:\n{xres.stdout}\n{xres.stderr}")
        finally:
            srv.close()
            Path(sock_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import base64
import contextlib
import json
import os
import platform
import re
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SSCONFIG_SH = ROOT / "fancyss/ss/ssconfig.sh"
WEBTEST_GEN_SH = ROOT / "fancyss/scripts/ss_webtest_gen.sh"
WEBTEST_SH = ROOT / "fancyss/scripts/ss_webtest.sh"
NODE_TOOL = Path(os.environ.get("FSS_TEST_NODE_TOOL", ROOT / "binaries/node-tool/node-tool-v0.1.20-linux-x86_64"))
XRAY_AARCH64 = ROOT / "fancyss/bin-hnd_v8/xray"


class _Process:
    def __init__(self, cmd: list[str], log_path: Path, cwd: Path | None = None):
        self.cmd = cmd
        self.log_path = log_path
        self.cwd = cwd
        self.proc: subprocess.Popen[bytes] | None = None
        self.handle = None

    def __enter__(self):
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = self.log_path.open("wb")
        self.proc = subprocess.Popen(self.cmd, cwd=self.cwd, stdout=self.handle, stderr=subprocess.STDOUT)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        if self.handle is not None:
            self.handle.close()

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def log(self) -> str:
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""


class _EchoTcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _EchoTcpHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


@contextlib.contextmanager
def _echo_server():
    tcp = _EchoTcpServer(("127.0.0.1", 0), _EchoTcpHandler)
    port = tcp.server_address[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", port))
    udp.settimeout(0.2)
    stopped = threading.Event()

    def serve_udp() -> None:
        while not stopped.is_set():
            try:
                data, peer = udp.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            udp.sendto(data, peer)

    tcp_thread = threading.Thread(target=tcp.serve_forever, daemon=True)
    udp_thread = threading.Thread(target=serve_udp, daemon=True)
    tcp_thread.start()
    udp_thread.start()
    try:
        yield port
    finally:
        stopped.set()
        tcp.shutdown()
        tcp.server_close()
        tcp_thread.join(timeout=3)
        udp.close()
        udp_thread.join(timeout=3)


def _free_bidirectional_port() -> int:
    for _ in range(100):
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.bind(("127.0.0.1", 0))
        port = tcp.getsockname()[1]
        tcp.close()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind(("127.0.0.1", port))
            return port
        except OSError:
            continue
        finally:
            udp.close()
    raise RuntimeError("could not reserve a TCP+UDP loopback port")


def _wait_tcp_port(port: int, proc: _Process | None = None, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and not proc.running:
            raise AssertionError(f"process exited early:\n{proc.log()}")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.2)
        try:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        finally:
            sock.close()
        time.sleep(0.05)
    detail = proc.log() if proc is not None else ""
    raise AssertionError(f"timed out waiting for 127.0.0.1:{port}\n{detail}")


def _http_obfs_tcp_settings(host: str) -> dict:
    return {
        "header": {
            "type": "http",
            "request": {
                "version": "1.1",
                "method": "GET",
                "path": ["/"],
                "headers": {
                    "Host": [host],
                    "User-Agent": ["Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/55.0.2883.75 Safari/537.36"],
                    "Accept-Encoding": ["gzip, deflate"],
                    "Connection": ["Upgrade"],
                    "Upgrade": ["websocket"],
                    "Pragma": ["no-cache"],
                },
            },
        }
    }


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
            # Xray v26.11.9 does not parse Shadowsocks "uot"; do not emit a
            # misleading field or claim UDP-over-TCP support.
            self.assertNotIn("uot", http_ob["settings"]["servers"][0])
            self.assertEqual(http_ob["streamSettings"]["network"], "tcp")
            self.assertEqual(len(http_cfg["outbounds"]), 1)
            self.assertNotIn("routing", http_cfg)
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
            self.assertNotIn("uot", tls_ob["settings"]["servers"][0])
            self.assertEqual(tls_ob["streamSettings"]["network"], "raw")
            self.assertNotIn("tcpSettings", tls_ob["streamSettings"])
            # UDP cannot traverse the local TCP-only obfs helper. It must use
            # native Shadowsocks UDP directly to the server port instead.
            self.assertEqual(len(tls_cfg["outbounds"]), 2)
            tls_udp = tls_cfg["outbounds"][1]
            self.assertEqual(tls_udp["tag"], "proxy-udp")
            self.assertEqual(tls_udp["protocol"], "shadowsocks")
            self.assertEqual(tls_udp["settings"]["servers"][0]["address"], "ss.example.com")
            self.assertEqual(tls_udp["settings"]["servers"][0]["port"], 8388)
            self.assertEqual(tls_udp["settings"]["servers"][0]["password"], 'p"w\\2022')
            self.assertEqual(tls_udp["settings"]["servers"][0]["method"], "aes-256-gcm")
            self.assertNotIn("uot", tls_udp["settings"]["servers"][0])
            self.assertEqual(tls_udp["streamSettings"]["network"], "raw")
            udp_rules = [
                rule for rule in tls_cfg["routing"]["rules"]
                if rule.get("outboundTag") == "proxy-udp"
            ]
            self.assertTrue(any(rule.get("network") == "udp" for rule in udp_rules), udp_rules)

            plain_cfg = json.loads((tmp / "plain.json").read_text(encoding="utf-8"))
            plain_ob = plain_cfg["outbounds"][0]
            self.assertNotIn("sockopt", plain_ob)
            self.assertNotIn("uot", plain_ob["settings"]["servers"][0])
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
            self.assertNotIn("uot", http_ob["settings"]["servers"][0])
            self.assertEqual(http_ob["streamSettings"]["network"], "tcp")
            assert_simple_obfs_http_headers(self, http_ob["streamSettings"]["tcpSettings"], "cdn.example.com")

            tls_ob = json.loads((tmp / "wt_tls.json").read_text(encoding="utf-8"))
            self.assertNotIn("sockopt", tls_ob)
            self.assertEqual(tls_ob["streamSettings"]["sockopt"]["tcpcongestion"], "bbr")
            self.assertNotIn("uot", tls_ob["settings"]["servers"][0])
            self.assertEqual(tls_ob["streamSettings"]["network"], "raw")
            self.assertTrue((tmp / "s2.sh").exists())
            self.assertTrue((tmp / "k2.sh").exists())

            plain_ob = json.loads((tmp / "wt_plain.json").read_text(encoding="utf-8"))
            self.assertNotIn("sockopt", plain_ob)
            self.assertEqual(plain_ob["streamSettings"]["sockopt"]["tcpcongestion"], "bbr")
            self.assertNotIn("uot", plain_ob["settings"]["servers"][0])
            self.assertEqual(plain_ob["streamSettings"]["network"], "raw")

            if shutil.which("qemu-aarch64") and XRAY_AARCH64.exists():
                for name, ob in (("wt_http", http_ob), ("wt_tls", tls_ob), ("wt_plain", plain_ob)):
                    wrapped = tmp / f"{name}_xray.json"
                    wrapped.write_text(json.dumps({
                        "inbounds": [{"port": 10808, "listen": "127.0.0.1", "protocol": "socks"}],
                        "outbounds": [ob],
                    }), encoding="utf-8")
                    xres = subprocess.run(
                        ["qemu-aarch64", str(XRAY_AARCH64), "run", "-test", "-c", str(wrapped)],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(xres.returncode, 0, f"Xray rejected {name}:\n{xres.stdout}\n{xres.stderr}")

    def test_webtest_cache_rev_bumped(self) -> None:
        wt_text = WEBTEST_SH.read_text(encoding="utf-8")
        m = re.search(r'^WT_WEBTEST_CACHE_GEN_REV="([^"]+)"', wt_text, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "20261220_ss_http_upgrade")

    def test_native_node_tool_ss_http_obfs_and_sockopt_parity(self) -> None:
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            self.skipTest("Native Linux x86_64 node-tool only runs on Linux x86_64")
        if not NODE_TOOL.exists():
            self.skipTest("Native node-tool v0.1.20 binary not yet synced")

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
            ver_res = subprocess.run([str(NODE_TOOL), "version"], capture_output=True, text=True)
            self.assertEqual(ver_res.returncode, 0, ver_res.stdout + ver_res.stderr)
            self.assertIn("0.1.20", ver_res.stdout)

            nt_res = subprocess.run(
                [
                    str(NODE_TOOL),
                    "node2json",
                    "--format", "jsonl",
                    "--socket", sock_path,
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(nt_res.returncode, 0, nt_res.stdout + nt_res.stderr)
            exported = [json.loads(line) for line in nt_res.stdout.splitlines() if line.strip()]
            self.assertEqual(len(exported), 2)
            self.assertEqual(exported[0]["ss_obfs"], "http")
            self.assertEqual(exported[0]["ss_obfs_host"], "cdn.example.com")
            self.assertEqual(exported[0]["password"], 'p"w\\2022')
            self.assertEqual(exported[1]["ss_obfs"], "0")

            runtime_tmp = tempfile.TemporaryDirectory()
            try:
                runtime_dir = Path(runtime_tmp.name)
                rr_res = subprocess.run(
                    [
                        str(NODE_TOOL),
                        "runtime-artifact",
                        "--profile", "webtest",
                        "--output-dir", str(runtime_dir),
                        "--socket", sock_path,
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rr_res.returncode, 0, rr_res.stdout + rr_res.stderr)
                http_out = json.loads((runtime_dir / "nodes/1_outbounds.json").read_text(encoding="utf-8"))
                plain_out = json.loads((runtime_dir / "nodes/2_outbounds.json").read_text(encoding="utf-8"))
                for outbound, password in (
                    (http_out, 'p"w\\2022'),
                    (plain_out, "plain-password"),
                ):
                    server = outbound["settings"]["servers"][0]
                    self.assertEqual(server["password"], password)
                    self.assertNotIn("uot", server)
                    self.assertIn("sockopt", outbound["streamSettings"])
                    self.assertNotIn("sockopt", outbound)
                assert_simple_obfs_http_headers(
                    self, http_out["streamSettings"]["tcpSettings"], "cdn.example.com"
                )
            finally:
                runtime_tmp.cleanup()
        finally:
            srv.close()
            Path(sock_path).unlink(missing_ok=True)

    def test_real_simple_obfs_servers_and_shadowsocks_udp_policy(self):
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            self.skipTest("Linux x86_64 with qemu-user and simple-obfs is required")
        qemu = shutil.which("qemu-aarch64")
        obfs_server = shutil.which("obfs-server")
        obfs_local = shutil.which("obfs-local")
        if not qemu or not obfs_server or not obfs_local or not XRAY_AARCH64.exists():
            self.skipTest("qemu-aarch64, bundled Xray, and simple-obfs binaries are required")

        method = "aes-256-gcm"
        password = 'p"w\\2022'

        def run_case(root: Path, mode: str, expect_udp: bool) -> None:
            label = f"{mode}-udp-{'on' if expect_udp else 'off'}"
            case = root / label
            case.mkdir()
            backend_port = _free_bidirectional_port()
            public_port = _free_bidirectional_port()
            client_port = _free_bidirectional_port()
            obfs_local_port = _free_bidirectional_port() if mode == "tls" else 0

            with _echo_server() as echo_port:
                if mode == "plain":
                    inbounds = [{
                        "listen": "127.0.0.1",
                        "port": public_port,
                        "protocol": "shadowsocks",
                        "settings": {"method": method, "password": password, "network": "tcp,udp"},
                    }]
                else:
                    # Keep TCP on the obfs backend and, when enabled, native
                    # Shadowsocks UDP on the public port. This models a real
                    # SIP003 deployment where the plugin fronts TCP and the
                    # Shadowsocks server still owns UDP on the public port.
                    inbounds = [{
                        "listen": "127.0.0.1",
                        "port": backend_port,
                        "protocol": "shadowsocks",
                        "settings": {"method": method, "password": password, "network": "tcp"},
                    }]
                    if expect_udp:
                        inbounds.append({
                            "listen": "127.0.0.1",
                            "port": public_port,
                            "protocol": "shadowsocks",
                            "settings": {"method": method, "password": password, "network": "udp"},
                        })
                server_cfg = case / "xray-server.json"
                server_cfg.write_text(json.dumps({
                    "log": {"loglevel": "warning"},
                    "inbounds": inbounds,
                    "outbounds": [{
                        "protocol": "freedom",
                        # Xray 26 blocks private/reserved targets by default
                        # for Shadowsocks-originated server traffic. This is a
                        # loopback-only test lab, so explicitly allow only the
                        # local echo target.
                        "settings": {
                            "finalRules": [{
                                "action": "allow",
                                "network": "tcp,udp",
                                "ip": ["127.0.0.1/32"],
                            }],
                        },
                    }],
                }), encoding="utf-8")

                with _Process([qemu, str(XRAY_AARCH64), "run", "-c", str(server_cfg)], case / "server.log") as server_proc:
                    _wait_tcp_port(backend_port if mode != "plain" else public_port, server_proc)
                    with contextlib.ExitStack() as stack:
                        if mode != "plain":
                            obfs_proc = stack.enter_context(_Process(
                                [
                                    obfs_server,
                                    "-s", "127.0.0.1",
                                    "-p", str(public_port),
                                    "-r", f"127.0.0.1:{backend_port}",
                                    "--obfs", mode,
                                ],
                                case / "obfs-server.log",
                            ))
                            _wait_tcp_port(public_port, obfs_proc)
                        if mode == "tls":
                            local_proc = stack.enter_context(_Process(
                                [
                                    obfs_local,
                                    "-s", "127.0.0.1",
                                    "-p", str(public_port),
                                    "-l", str(obfs_local_port),
                                    "--obfs", "tls",
                                    "--obfs-host", "tls.example.com",
                                ],
                                case / "obfs-local.log",
                            ))
                            _wait_tcp_port(obfs_local_port, local_proc)

                        if mode == "plain":
                            primary = {
                                "tag": "proxy",
                                "protocol": "shadowsocks",
                                "settings": {"servers": [{
                                    "address": "127.0.0.1",
                                    "port": public_port,
                                    "password": password,
                                    "method": method,
                                }]},
                                "streamSettings": {"network": "raw"},
                            }
                            outbounds = [primary]
                            routing = None
                        elif mode == "http":
                            primary = {
                                "tag": "proxy",
                                "protocol": "shadowsocks",
                                "settings": {"servers": [{
                                    "address": "127.0.0.1",
                                    "port": public_port,
                                    "password": password,
                                    "method": method,
                                }]},
                                "streamSettings": {
                                    "network": "tcp",
                                    "tcpSettings": _http_obfs_tcp_settings("cdn.example.com"),
                                },
                            }
                            outbounds = [primary]
                            routing = None
                        else:
                            primary = {
                                "tag": "proxy",
                                "protocol": "shadowsocks",
                                "settings": {"servers": [{
                                    "address": "127.0.0.1",
                                    "port": obfs_local_port,
                                    "password": password,
                                    "method": method,
                                }]},
                                "streamSettings": {"network": "raw"},
                            }
                            udp_out = {
                                "tag": "proxy-udp",
                                "protocol": "shadowsocks",
                                "settings": {"servers": [{
                                    "address": "127.0.0.1",
                                    "port": public_port,
                                    "password": password,
                                    "method": method,
                                }]},
                                "streamSettings": {"network": "raw"},
                            }
                            outbounds = [primary, udp_out]
                            routing = {
                                "domainStrategy": "AsIs",
                                "rules": [{
                                    "type": "field",
                                    "network": "udp",
                                    "outboundTag": "proxy-udp",
                                }],
                            }
                        for outbound in outbounds:
                            self.assertNotIn("uot", outbound["settings"]["servers"][0])

                        client_cfg = case / "xray-client.json"
                        client_doc = {
                            "log": {"loglevel": "warning"},
                            "inbounds": [{
                                "listen": "127.0.0.1",
                                "port": client_port,
                                "protocol": "dokodemo-door",
                                "settings": {
                                    "address": "127.0.0.1",
                                    "port": echo_port,
                                    "network": "tcp,udp",
                                },
                            }],
                            "outbounds": outbounds,
                        }
                        if routing is not None:
                            client_doc["routing"] = routing
                        client_cfg.write_text(json.dumps(client_doc), encoding="utf-8")
                        client_proc = stack.enter_context(_Process(
                            [qemu, str(XRAY_AARCH64), "run", "-c", str(client_cfg)],
                            case / "client.log",
                        ))
                        _wait_tcp_port(client_port, client_proc)

                        try:
                            tcp_payload = f"tcp-{label}".encode()
                            with socket.create_connection(("127.0.0.1", client_port), timeout=4) as conn:
                                conn.settimeout(4)
                                conn.sendall(tcp_payload)
                                self.assertEqual(conn.recv(len(tcp_payload)), tcp_payload)

                            udp_payload = f"udp-{label}".encode()
                            udp_client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            try:
                                udp_client.settimeout(4 if expect_udp else 1.2)
                                udp_client.sendto(udp_payload, ("127.0.0.1", client_port))
                                if expect_udp:
                                    data, _ = udp_client.recvfrom(65535)
                                    self.assertEqual(data, udp_payload)
                                else:
                                    try:
                                        data, _ = udp_client.recvfrom(65535)
                                    except (ConnectionRefusedError, socket.timeout):
                                        pass
                                    else:
                                        self.fail(f"disabled server UDP unexpectedly answered: {data!r}")
                            finally:
                                udp_client.close()
                        except Exception as exc:
                            self.fail(
                                f"{label} failed: {exc}\n"
                                f"--- client log ---\n{client_proc.log()}\n"
                                f"--- server log ---\n{server_proc.log()}"
                            )

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            for mode in ("plain", "http", "tls"):
                with self.subTest(mode=mode):
                    run_case(root, mode, True)
            with self.subTest(mode="tls", server_udp="disabled"):
                run_case(root, "tls", False)


if __name__ == "__main__":
    unittest.main()

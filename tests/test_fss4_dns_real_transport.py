#!/usr/bin/env python3
"""Wave 2A (#82 / #107) real-shell & WS/HTTP harness tests for ss_fss4_bridge.sh and fancyss/ss/websocket."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BRIDGE_SH = ROOT / "fancyss/scripts/ss_fss4_bridge.sh"
COMMON_SH = ROOT / "fancyss/scripts/ss_fss4_common.sh"
WEBSOCKET_SH = ROOT / "fancyss/ss/websocket"

FRAME_BEGIN = "__FSS4_RPC_BEGIN__"
FRAME_END = "__FSS4_RPC_END__"
T0 = 1790000000

BB_APPLETS = (
    "sha256sum", "awk", "mktemp", "cat", "chmod", "rm", "mkdir", "cp", "mv",
    "ln", "rmdir", "stat", "sync", "sleep", "head", "tail", "wc", "grep",
    "sort", "cut", "tr", "date", "sed", "dd", "df", "base64", "ps", "which",
    "flock",
)


def decode_urlsafe_b64_json(b64: str) -> dict:
    assert "\n" not in b64 and "\r" not in b64
    assert "+" not in b64 and "/" not in b64 and "=" not in b64, f"expected URL-safe unpadded base64, got: {b64[:40]!r}"
    pad = "=" * ((4 - len(b64) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))


def tree_bytes(base: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if not base.exists():
        return out
    for p in sorted(base.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out[p.relative_to(base).as_posix()] = p.read_bytes()
    return out


def extract_framed_json(stdout: str) -> dict:
    for line in stdout.replace("\r", "").splitlines():
        if FRAME_BEGIN in line and FRAME_END in line:
            b = line.index(FRAME_BEGIN) + len(FRAME_BEGIN)
            e = line.rindex(FRAME_END)
            return json.loads(line[b:e])
    raise AssertionError(f"No RPC frame found in output: {stdout!r}")


def bridge_directory(name: str, factory=tempfile.TemporaryDirectory):
    """The firmware bootstrap removes any PATH entry containing opt or mmc."""
    parent = tempfile.gettempdir()
    if any(part in parent for part in ("opt", "mmc", " ", ":")):
        parent = "/tmp"
    for _ in range(8):
        td = factory(prefix=f"fss4_real_{name}_", dir=parent)
        if not any(part in td.name for part in ("opt", "mmc", " ", ":")):
            return td
        td.cleanup()
    raise RuntimeError("Cannot allocate a sandbox visible to the WebSocket PATH filter")


class BridgeDirectoryTests(unittest.TestCase):
    def test_filtered_random_names_are_discarded_before_setup(self):
        from unittest.mock import Mock
        discarded = [Mock(), Mock()]
        discarded[0].name = "/tmp/fss4_real_a_3opt47xy"
        discarded[1].name = "/tmp/fss4_real_b_vmmc264y"
        accepted = Mock()
        accepted.name = "/tmp/fss4_real_a_27456100"
        self.assertIs(bridge_directory("a", Mock(side_effect=discarded + [accepted])), accepted)
        for item in discarded:
            item.cleanup.assert_called_once_with()
        accepted.cleanup.assert_not_called()


class BridgeSandbox:
    def __init__(self, root: Path, jq_bin: str, sha_bin: str, flock_bin: str, busybox: str, use_applets: bool) -> None:
        self.dir = root
        self.txn = root / "txn-v1"
        self.lock_dir = root / "lock"
        self.legacy_lock_dir = root / "legacy-lock"
        self.upload = root / "upload"
        self.scratch = root / "scratch"
        self.bin = root / "bin"
        self.ws_log = root / "ws_logs" / "remote_access_record.txt"
        self.dbus_state = root / "dbus_state.json"
        self.dbus_log = root / "dbus_calls.log"
        self.reload_log = root / "reload_calls.log"
        self.dns_state = root / "dns_runtime_daemon.json"
        self.http_resp_file = root / "http_response.out"
        self.jq_argv_log = root / "jq_argv.log"
        self.forbidden_log = root / "forbidden.log"
        self.bg_pid_file = root / "bg_sleeper.pid"
        self.busybox = busybox
        self.use_applets = use_applets

        for d in (self.lock_dir, self.legacy_lock_dir, self.upload, self.scratch, self.bin, self.ws_log.parent):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)

        self.write_dbus({
            "ss_basic_dns_plan": "1",
            "ss_basic_enable": "1",
            "ss_basic_status": "1",
            "ss_basic_dns_serverx": "0",
        })
        self.write_dns_daemon("1", 7913, udp_ok=True, tcp_ok=True, query_ok=True)
        self.dbus_log.write_text("", encoding="utf-8")
        self.reload_log.write_text("", encoding="utf-8")
        self.jq_argv_log.write_text("", encoding="utf-8")
        self.forbidden_log.write_text("", encoding="utf-8")

        # Real jq wrapper that records every argv invocation to verify sessionToken never enters argv.
        self.jq_wrap = self.bin / "jq"
        self.jq_wrap.write_text(
            f'#!/bin/sh\nprintf \'%s\\n\' "$*" >> "{self.jq_argv_log}"\n'
            'if [ "$FSS4_TEST_DROP_FO_RECEIPT" = 1 ]; then\n'
            '    case "$*" in *"failoverResponse"*"fo_req.json"*) exit 1 ;; esac\n'
            'fi\n'
            f'exec "{jq_bin}" "$@"\n',
            encoding="utf-8",
        )
        self.jq_wrap.chmod(0o755)

        # Mock router dbus binary backed by self.dbus_state + self.dbus_log.
        self.dbus_bin = self.bin / "dbus"
        self.dbus_bin.write_text(
            f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
state_p = Path({str(self.dbus_state)!r})
log_p = Path({str(self.dbus_log)!r})
with log_p.open("a", encoding="utf-8") as lf:
    lf.write(" ".join(sys.argv[1:]) + "\\n")
if os.environ.get("FSS4_TEST_FAIL_DBUS_SET") == "1" and len(sys.argv) >= 2 and sys.argv[1] == "set":
    sys.exit(1)
st = json.loads(state_p.read_text(encoding="utf-8")) if state_p.exists() else {{}}
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "get" and len(sys.argv) >= 3:
    val = st.get(sys.argv[2], "")
    if os.environ.get("FSS4_TEST_BAD_GET") == sys.argv[2]:
        print(val)  # Even apparently valid stdout cannot override a failed read.
        sys.exit(2)
    corrupt_k = os.environ.get("FSS4_TEST_CORRUPT_READBACK_KEY", "")
    corrupt_when = os.environ.get("FSS4_TEST_CORRUPT_READBACK_WHEN", "")
    if corrupt_k and sys.argv[2] == corrupt_k and (not corrupt_when or val == corrupt_when):
        print("__CORRUPT_READBACK__")
    else:
        print(val)
elif cmd == "set" and len(sys.argv) >= 3:
    fail_keys = [x for x in os.environ.get("FSS4_TEST_FAIL_DBUS_SET_KEY", "").split(",") if x]
    for arg in sys.argv[2:]:
        if "=" in arg:
            k, v = arg.split("=", 1)
            if k in fail_keys:
                sys.exit(1)
            st[k] = v
    state_p.write_text(json.dumps(st), encoding="utf-8")
    if os.environ.get("FSS4_TEST_LATE_ERROR") == k:
        sys.exit(1)
elif cmd == "remove" and len(sys.argv) >= 3:
    fail_rem = [x for x in os.environ.get("FSS4_TEST_FAIL_DBUS_REMOVE_KEY", "").split(",") if x]
    for k in sys.argv[2:]:
        if k in fail_rem:
            sys.exit(1)
        st.pop(k, None)
    state_p.write_text(json.dumps(st), encoding="utf-8")
elif cmd == "list":
    pref = sys.argv[2] if len(sys.argv) >= 3 else ""
    if os.environ.get("FSS4_TEST_BAD_LIST") == pref:
        sys.exit(1)
    for k, v in sorted(st.items()):
        if not pref or k.startswith(pref):
            print(f"{{k}}={{v}}")
else:
    sys.exit(1)
""",
            encoding="utf-8",
        )
        self.dbus_bin.chmod(0o755)

        # Mock ssconfig.sh handling reload_dns_process (POSIX sh wrapper around Python helper).
        self.ssconfig_py = self.dir / "ssconfig_impl.py"
        self.ssconfig_py.write_text(
            f"""import json, os, subprocess, sys
from pathlib import Path
reload_log = Path({str(self.reload_log)!r})
dbus_p = Path({str(self.dbus_state)!r})
dns_p = Path({str(self.dns_state)!r})
bg_pid_p = Path({str(self.bg_pid_file)!r})
if len(sys.argv) < 2 or sys.argv[1] != "reload_dns_process":
    sys.exit(2)
st = json.loads(dbus_p.read_text(encoding="utf-8"))
plan = st.get("ss_basic_dns_plan", "1")
port = 53 if st.get("ss_basic_dns_serverx") == "1" else 7913
with reload_log.open("a", encoding="utf-8") as lf:
    lf.write(f"reload_dns_process plan={{plan}} port={{port}}\\n")
if os.environ.get("FSS4_TEST_SPAWN_BG_SLEEPER") == "1":
    # Background child inherits open fds unless caller closed fd 9!
    p = subprocess.Popen(["sleep", "3"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=False)
    bg_pid_p.write_text(str(p.pid), encoding="utf-8")
fail_plans = [x for x in os.environ.get("FSS4_TEST_FAIL_RELOAD_PLANS", "").split(",") if x]
block_rs_plans = [x for x in os.environ.get("FSS4_TEST_BLOCK_REAL_STATE_ON_PLAN", "").split(",") if x]
if plan in block_rs_plans:
    txn_dir = os.environ.get("FSS4_TXN_DIR", "")
    if txn_dir:
        rs_p = Path(txn_dir) / "real-state.json"
        if rs_p.is_file():
            rs_p.unlink()
        rs_p.mkdir(parents=True, exist_ok=True)
        (rs_p / "block").write_text("x", encoding="utf-8")
if plan in fail_plans:
    print(f"simulated reload failure for plan {{plan}}")
    sys.exit(1)
udp_fail = [x for x in os.environ.get("FSS4_TEST_FAIL_UDP_PLANS", "").split(",") if x]
tcp_fail = [x for x in os.environ.get("FSS4_TEST_FAIL_TCP_PLANS", "").split(",") if x]
qry_fail = [x for x in os.environ.get("FSS4_TEST_FAIL_QUERY_PLANS", "").split(",") if x]
airport_smartdns = os.environ.get("FSS4_TEST_AIRPORT_SMARTDNS") == "1" and plan == "1"
daemon_name = "smartdns" if (plan == "2" or airport_smartdns) else "chinadns-ng"
dns_p.write_text(json.dumps({{
    "plan": plan,
    "daemon": daemon_name,
    "port": port,
    "udp_ok": plan not in udp_fail,
    "tcp_ok": plan not in tcp_fail,
    "query_ok": plan not in qry_fail,
}}), encoding="utf-8")
if airport_smartdns:
    print("机场专用规则激活，临时切换为smartdns")
print(f"reloaded dns plan={{plan}} port={{port}}")
""",
            encoding="utf-8",
        )
        self.ssconfig_sh = self.dir / "ssconfig.sh"
        self.ssconfig_sh.write_text(
            f'#!/bin/sh\nexec python3 "{self.ssconfig_py}" "$@"\n',
            encoding="utf-8",
        )
        self.ssconfig_sh.chmod(0o755)

        # Mock pidof
        pidof_bin = self.bin / "pidof"
        pidof_bin.write_text(
            f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
dns_p = Path({str(self.dns_state)!r})
target = sys.argv[1] if len(sys.argv) > 1 else ""
if target == "websocketd":
    sys.exit(0 if os.environ.get("FSS4_TEST_PIDOF_WS", "1") == "1" else 1)
st = json.loads(dns_p.read_text(encoding="utf-8"))
if st.get("daemon") == target and st.get("udp_ok", True):
    print("4321")
    sys.exit(0)
sys.exit(1)
""",
            encoding="utf-8",
        )
        pidof_bin.chmod(0o755)

        # Mock netstat
        netstat_bin = self.bin / "netstat"
        netstat_bin.write_text(
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
dns_p = Path({str(self.dns_state)!r})
st = json.loads(dns_p.read_text(encoding="utf-8"))
port = st.get("port", 7913)
args = " ".join(sys.argv[1:])
print("Active Internet connections (only servers)")
print("Proto Recv-Q Send-Q Local Address           Foreign Address         State")
if "u" in args and st.get("udp_ok", True):
    print(f"udp        0      0 127.0.0.1:{{port}}          0.0.0.0:*")
if "t" in args and st.get("tcp_ok", True):
    print(f"tcp        0      0 127.0.0.1:{{port}}          0.0.0.0:*               LISTEN")
""",
            encoding="utf-8",
        )
        netstat_bin.chmod(0o755)

        # Mock dnsclient
        self.dnsclient_bin = self.bin / "dnsclient"
        self.dnsclient_bin.write_text(
            f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
dns_p = Path({str(self.dns_state)!r})
st = json.loads(dns_p.read_text(encoding="utf-8"))
port = str(st.get("port", 7913))
if "-p" in sys.argv:
    idx = sys.argv.index("-p")
    if idx + 1 >= len(sys.argv) or sys.argv[idx + 1] != port:
        sys.exit(1)
if not st.get("query_ok", True):
    bogus = os.environ.get("FSS4_TEST_QUERY_BOGUS_LOOPBACK", "")
    if bogus:
        print("127.0.0.2" if bogus == "1" else bogus)
        sys.exit(int(os.environ.get("FSS4_TEST_QUERY_EXIT", "0")))
    sys.exit(1)
print("110.242.68.66")
""",
            encoding="utf-8",
        )
        self.dnsclient_bin.chmod(0o755)

        # Mock dig (used when dnsclient is removed; avoids leaking host /usr/bin/dig on Ubuntu CI runners)
        self.dig_bin = self.bin / "dig"
        self.dig_bin.write_text(
            f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
dns_p = Path({str(self.dns_state)!r})
st = json.loads(dns_p.read_text(encoding="utf-8"))
port = str(st.get("port", 7913))
if "-p" in sys.argv:
    idx = sys.argv.index("-p")
    if idx + 1 >= len(sys.argv) or sys.argv[idx + 1] != port:
        sys.exit(1)
if not st.get("query_ok", True):
    bogus = os.environ.get("FSS4_TEST_QUERY_BOGUS_LOOPBACK", "")
    if bogus:
        print("127.0.0.2" if bogus == "1" else bogus)
        sys.exit(int(os.environ.get("FSS4_TEST_QUERY_EXIT", "0")))
    sys.exit(1)
print("110.242.68.66")
""",
            encoding="utf-8",
        )
        self.dig_bin.chmod(0o755)

        # Mock nslookup (used when both dnsclient and dig are absent)
        self.nslookup_bin = self.bin / "nslookup"
        nslookup_bin = self.nslookup_bin
        nslookup_bin.write_text(
            f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path
dns_p = Path({str(self.dns_state)!r})
st = json.loads(dns_p.read_text(encoding="utf-8"))
if not st.get("query_ok", True):
    print("Server:    127.0.0.1")
    print("Address 1: 127.0.0.1 localhost")
    print("Name:      www.baidu.com")
    print("Address 1: 127.0.0.2")
    sys.exit(0)
print("Server:    127.0.0.1")
print("Address 1: 127.0.0.1 localhost")
print("")
print("Name:      www.baidu.com")
print("Address 1: 110.242.68.66")
""",
            encoding="utf-8",
        )
        nslookup_bin.chmod(0o755)

        # Mock http_response for Koolshare httpdb web mode (captures ACTION, ID, and payload).
        http_resp_bin = self.bin / "http_response"
        http_resp_bin.write_text(
            f"""#!/bin/sh
printf '%s\\n%s\\n%s\\n' "${{ACTION:-}}" "${{ID:-}}" "$1" > "{self.http_resp_file}"
""",
            encoding="utf-8",
        )
        http_resp_bin.chmod(0o755)

        # Mock ip for fancyss/ss/websocket is_lan_remote_addr.
        ip_bin = self.bin / "ip"
        ip_bin.write_text(
            "#!/bin/sh\necho '2: br0: <BROADCAST,UP>'\necho '    inet 192.168.50.1/24 brd 192.168.50.255 scope global br0'\n",
            encoding="utf-8",
        )
        ip_bin.chmod(0o755)

        # Forbidden spy for dummy_script.sh.
        dummy_bin = self.bin / "dummy_script.sh"
        dummy_bin.write_text(
            f'#!/bin/sh\necho "dummy_script.sh $*" >> "{self.forbidden_log}"\nexit 99\n',
            encoding="utf-8",
        )
        dummy_bin.chmod(0o755)

        path_parts = [str(self.bin)]
        if use_applets and busybox:
            self.applet_dir = root / "applets"
            self.applet_dir.mkdir(mode=0o700)
            listed = set(subprocess.run([busybox, "--list"], capture_output=True, text=True, check=True).stdout.split())
            for ap in BB_APPLETS:
                if ap in listed:
                    (self.applet_dir / ap).symlink_to(busybox)
            # Also expose sh -> busybox ash so websocket's `sh "${_fss4_bridge}"` runs BusyBox ash!
            (self.applet_dir / "sh").symlink_to(busybox)
            path_parts.append(str(self.applet_dir))
        path_parts.append(os.environ.get("PATH", "/usr/bin:/bin"))

        self.env = {
            "PATH": ":".join(path_parts),
            "LC_ALL": "C",
            "TMPDIR": str(self.scratch),
            "KSROOT": str(root / "fake_koolshare"),
            "FSS4_SKIP_BASE_SH": "1",
            "FSS4_COMMON_SH": str(COMMON_SH),
            "FSS4_BRIDGE_SCRIPT": str(BRIDGE_SH),
            "FSS4_TXN_DIR": str(self.txn),
            "FSS4_WRITER_LOCK": str(self.lock_dir / "fss4.writer"),
            "FSS4_LEGACY_LOCK_DIR": str(self.legacy_lock_dir),
            "FSS4_PUBLIC_UPLOAD": str(self.upload),
            "UPLOAD_DIR": str(self.upload),
            "FSS4_SSCONFIG_SH": str(self.ssconfig_sh),
            "FSS4_WS_LOGFILE": str(self.ws_log),
            "FSS4_JQ_BIN": str(self.jq_wrap),
            "FSS4_SHA256SUM_BIN": sha_bin,
            "FSS4_FLOCK_BIN": flock_bin,
            "FSS4_BOOT_ID": "BOOT-TEST-1",
            "FSS4_WAN_EPOCH": "4",
            "FSS4_NOW_EPOCH": str(T0),
            "FSS4_WS_AVAILABLE": "1",
            "FSS4_TEST_MODE": "1",
        }

    def hide_host_command(self, name: str) -> None:
        """Remove any host copy of `name` (e.g. /usr/bin/dig on Ubuntu CI) from sandbox PATH."""
        filtered_dirs: list[str] = []
        for idx, part in enumerate(self.env["PATH"].split(":")):
            if not part or not os.path.isdir(part):
                continue
            cand = Path(part) / name
            if part == str(self.bin):
                if cand.exists() or cand.is_symlink():
                    cand.unlink()
                filtered_dirs.append(part)
                continue
            if not (cand.exists() or cand.is_symlink()):
                filtered_dirs.append(part)
                continue
            shadow = self.bin.parent / f"path_no_{name}_{idx}"
            shadow.mkdir(mode=0o700, exist_ok=True)
            for entry in os.scandir(part):
                if entry.name == name:
                    continue
                dst = shadow / entry.name
                if not (dst.exists() or dst.is_symlink()):
                    try:
                        dst.symlink_to(entry.path)
                    except OSError:
                        pass
            filtered_dirs.append(str(shadow))
        self.env["PATH"] = ":".join(filtered_dirs)

    def shell_prefix(self) -> list[str]:
        if self.busybox:
            return [self.busybox, "ash"]
        return ["sh"]

    def write_dbus(self, data: dict[str, str]) -> None:
        self.dbus_state.write_text(json.dumps(data), encoding="utf-8")

    def read_dbus(self) -> dict[str, str]:
        return json.loads(self.dbus_state.read_text(encoding="utf-8"))

    def write_dns_daemon(self, plan: str, port: int, udp_ok: bool = True, tcp_ok: bool = True, query_ok: bool = True) -> None:
        self.dns_state.write_text(json.dumps({
            "plan": plan,
            "daemon": "chinadns-ng" if plan == "1" else "smartdns",
            "port": port,
            "udp_ok": udp_ok,
            "tcp_ok": tcp_ok,
            "query_ok": query_ok,
        }), encoding="utf-8")

    def run_bridge(self, args: list[str], stdin_text: str = "", extra_env: dict[str, str] | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
        env = dict(self.env)
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
        return subprocess.run(
            self.shell_prefix() + [str(BRIDGE_SH)] + args,
            input=stdin_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )

    def http_probe(self, http_id: str = "123456", extra_env: dict[str, str] | None = None) -> tuple[str, dict]:
        self.http_resp_file.unlink(missing_ok=True)
        r = self.run_bridge([http_id, "probe"], extra_env=extra_env)
        if r.returncode != 0:
            raise AssertionError(f"http probe rc={r.returncode} stderr={r.stderr!r} stdout={r.stdout!r}")
        raw_lines = self.http_resp_file.read_text(encoding="utf-8").splitlines()
        action_id = raw_lines[0]
        id_val = raw_lines[1]
        b64 = raw_lines[2]
        assert action_id == id_val, f"ACTION ({action_id!r}) and ID ({id_val!r}) must both be exported"
        return action_id, decode_urlsafe_b64_json(b64)

    def http_query(self, rid: str, http_id: str = "987654", extra_env: dict[str, str] | None = None) -> tuple[str, dict]:
        self.http_resp_file.unlink(missing_ok=True)
        r = self.run_bridge([http_id, "query", rid], extra_env=extra_env)
        if r.returncode != 0:
            raise AssertionError(f"http query rc={r.returncode} stderr={r.stderr!r} stdout={r.stdout!r}")
        raw_lines = self.http_resp_file.read_text(encoding="utf-8").splitlines()
        action_id = raw_lines[0]
        id_val = raw_lines[1]
        b64 = raw_lines[2]
        assert action_id == id_val, f"ACTION ({action_id!r}) and ID ({id_val!r}) must both be exported"
        return action_id, decode_urlsafe_b64_json(b64)

    def ws_call(self, lines: list[str], remote_addr: str = "192.168.50.10", extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = dict(self.env)
        env["REMOTE_ADDR"] = remote_addr
        env["REMOTE_PORT"] = "54321"
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
        stdin_text = "\n".join(lines) + "\n"
        return subprocess.run(
            self.shell_prefix() + [str(WEBSOCKET_SH)],
            input=stdin_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )

    def ws_rpc(self, method: str, token: str, envelope: dict, extra_env: dict[str, str] | None = None) -> dict:
        frame = json.dumps({"sessionToken": token, "envelope": envelope}, separators=(",", ":"))
        r = self.ws_call([f"fss4_rpc {method}", frame], extra_env=extra_env)
        if r.returncode != 0:
            raise AssertionError(f"ws_rpc {method} failed rc={r.returncode} stderr={r.stderr!r} stdout={r.stdout!r}")
        return extract_framed_json(r.stdout)

    def dbus_set_calls(self) -> list[str]:
        return [l for l in self.dbus_log.read_text(encoding="utf-8").splitlines() if l.startswith("set ")]

    def reload_calls(self) -> list[str]:
        return [l for l in self.reload_log.read_text(encoding="utf-8").splitlines() if l.strip()]

    def cleanup_bg_sleeper(self) -> None:
        if self.bg_pid_file.exists():
            try:
                pid = int(self.bg_pid_file.read_text(encoding="utf-8").strip())
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass


def make_preview_env(probe_data: dict, op: str, changes: list[dict], scope: list[str] | None = None, input_handle=None) -> dict:
    return {
        "v": 1,
        "method": "change.preview",
        "kind": "request",
        "data": {
            "baseRevision": probe_data["savedRevision"],
            "epoch": dict(probe_data["epoch"]),
            "op": op,
            "scope": scope if scope is not None else ["dns.plan"],
            "changes": changes,
            "inputHandle": input_handle,
            "grantId": None,
        },
    }


def make_confirm_env(plan: dict, request_id: str) -> dict:
    return {
        "v": 1,
        "method": "change.confirm",
        "kind": "request",
        "data": {
            "planId": plan["planId"],
            "requestId": request_id,
            "inputDigest": plan["inputDigest"],
        },
    }


def make_query_env(request_id: str) -> dict:
    return {
        "v": 1,
        "method": "change.query",
        "kind": "request",
        "data": {"requestId": request_id},
    }


def make_reconcile_env(request_id: str, reason: str = "operator_reconcile") -> dict:
    return {
        "v": 1,
        "method": "change.reconcile",
        "kind": "request",
        "data": {"requestId": request_id, "reason": reason},
    }


def make_failover_save_env(request_id: str, schema: int, fields: dict, backup_uid=None) -> dict:
    return {
        "v": 1,
        "method": "failover.save",
        "kind": "request",
        "data": {
            "requestId": request_id,
            "schema": schema,
            "backupUid": backup_uid,
            "fields": fields,
        },
    }


def encode_s2_node(doc: dict) -> str:
    return base64.b64encode(json.dumps(doc, separators=(",", ":")).encode("utf-8")).decode("ascii")


class Fss4DnsRealTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("requires Linux/POSIX with flock")
        cls.jq_bin = shutil.which(os.environ.get("FSS4_JQ_BIN", "jq") or "jq") or ""
        cls.sha_bin = os.environ.get("FSS4_SHA256SUM_BIN") or shutil.which("sha256sum") or ""
        cls.flock_bin = os.environ.get("FSS4_FLOCK_BIN") or shutil.which("flock") or ""
        if not (cls.jq_bin and cls.sha_bin and cls.flock_bin):
            raise unittest.SkipTest("jq, sha256sum, and flock required")
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        if cls.busybox and not Path(cls.busybox).exists():
            raise unittest.SkipTest(f"busybox missing: {cls.busybox}")
        cls.use_applets = os.environ.get("FSS4_BUSYBOX_APPLETS") == "1"
        if cls.use_applets and not cls.busybox:
            raise unittest.SkipTest("applet mode requires FSS_TEST_BUSYBOX")

    def make_sandbox(self, name: str) -> BridgeSandbox:
        td = bridge_directory(name)
        self.addCleanup(td.cleanup)
        sb = BridgeSandbox(Path(td.name), self.jq_bin, self.sha_bin, self.flock_bin, self.busybox, self.use_applets)
        self.addCleanup(sb.cleanup_bg_sleeper)
        return sb

    def assert_no_token_leaks(self, sb: BridgeSandbox, token: str) -> None:
        self.assertNotIn(token, sb.jq_argv_log.read_text(encoding="utf-8"), "raw sessionToken leaked into jq argv")
        self.assertNotIn(token, sb.dbus_log.read_text(encoding="utf-8"), "raw sessionToken leaked into dbus")
        self.assertNotIn(token, sb.reload_log.read_text(encoding="utf-8"), "raw sessionToken leaked into reload")
        if sb.ws_log.exists():
            self.assertNotIn(token, sb.ws_log.read_text(encoding="utf-8"), "raw sessionToken leaked into ws log")
        for rel, data in tree_bytes(sb.txn).items():
            self.assertNotIn(token.encode("utf-8"), data, f"raw sessionToken leaked on disk: {rel}")
        self.assertEqual(list(sb.upload.iterdir()), [], "public upload dir must stay untouched")
        self.assertEqual(sb.forbidden_log.read_text(encoding="utf-8"), "", "dummy_script.sh must never be called")

    def test_17_websocket_path_retains_lan_fixture(self) -> None:
        sb = self.make_sandbox("lan_path")
        line = next(line for line in WEBSOCKET_SH.read_text(encoding="utf-8").splitlines()
                    if line.startswith("NEW_PATH="))
        env = dict(sb.env)
        filtered = ["/tmp/fss4_real_a_3opt47xy/bin", "/tmp/fss4_real_b_vmmc264y/bin"]
        env["PATH"] = ":".join(filtered + [env["PATH"]])
        result = subprocess.run(sb.shell_prefix() + ["-c", line + '\nexport PATH="$NEW_PATH"\nprintf "%s\\n" "$PATH"\ncommand -v ip'],
                                capture_output=True, text=True, timeout=10, check=True, env=env)
        path, resolved = result.stdout.splitlines()
        for bad in filtered:
            self.assertNotIn(bad, path.split(":"))
        self.assertEqual(resolved, str(sb.bin / "ip"))

    def test_01_static_and_syntax_invariants(self) -> None:
        bridge_txt = BRIDGE_SH.read_text(encoding="utf-8")
        ws_txt = WEBSOCKET_SH.read_text(encoding="utf-8")
        self.assertNotIn("command -v ", bridge_txt)
        self.assertNotIn("dummy_script.sh", bridge_txt)
        for mock in ("ss_fss4_txn.sh", "ss_fss4_change.sh", "ss_fss4_exec.sh", "ss_fss4_dns.sh", "ss_fss4_shunt.sh"):
            self.assertNotIn(mock, bridge_txt, f"bridge must not depend on mock {mock}")
        self.assertNotIn("\r\n", bridge_txt)
        self.assertNotIn("\r\n", ws_txt)
        for p in (BRIDGE_SH, WEBSOCKET_SH):
            for sh_cmd in (["sh", "-n", str(p)], ["dash", "-n", str(p)]):
                r = subprocess.run(sh_cmd, capture_output=True, text=True, timeout=15)
                self.assertEqual(r.returncode, 0, f"{sh_cmd} failed: {r.stderr}")
            if self.busybox:
                r = subprocess.run([self.busybox, "ash", "-n", str(p)], capture_output=True, text=True, timeout=15)
                self.assertEqual(r.returncode, 0, f"busybox ash -n {p} failed: {r.stderr}")

    def test_02_http_probe_token_minting_and_capabilities(self) -> None:
        sb = self.make_sandbox("probe")
        aid, p1 = sb.http_probe("445566")
        self.assertEqual(aid, "445566")
        self.assertEqual(p1["v"], 1)
        self.assertEqual(p1["method"], "transport.probe")
        self.assertEqual(p1["kind"], "response")
        d1 = p1["data"]
        self.assertEqual(d1["transport"], "ws")
        self.assertEqual(d1["fallbackQueryTransport"], "http")
        self.assertTrue(d1["wsAvailable"])
        self.assertTrue(d1["durabilityOk"])
        self.assertFalse(d1["legacyLockBusy"])
        self.assertEqual(d1["capabilities"], {
            "authenticated": True, "sameOrigin": True, "opaqueHandle": True,
            "queryableResponse": True, "prewriteIsolated": True,
        })
        self.assertEqual(d1["allowedScopes"], ["dns.plan"])
        self.assertEqual(d1["realWriteScope"], "dns.plan")
        self.assertEqual(d1["field"], "ss_basic_dns_plan")
        self.assertEqual(d1["dnsBefore"], "1")
        self.assertEqual(d1["savedRevision"], 0)
        self.assertIsNone(d1["loadedRevision"], "fresh router must not fabricate loadedRevision")
        self.assertIsNone(d1["loadedDns"], "fresh router must not fabricate loadedDns")
        self.assertFalse(d1["externalDrift"])
        self.assertTrue(d1["serviceEnabled"])
        tok1 = d1["sessionToken"]
        self.assertRegex(tok1, r"^S[0-9a-f]{64}$")
        tok1_hash = hashlib.sha256(tok1.encode("utf-8")).hexdigest()
        sess_file = sb.txn / "sessions" / f"{tok1_hash}.json"
        self.assertTrue(sess_file.is_file())
        self.assertEqual(stat.S_IMODE(sess_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(sb.txn.stat().st_mode), 0o700)
        self.assertEqual(sb.dbus_set_calls(), [], "probe must not write DBus")
        self.assert_no_token_leaks(sb, tok1)

        # Second probe produces distinct random token and prunes expired old token.
        _, p2 = sb.http_probe("445567", extra_env={"FSS4_NOW_EPOCH": str(T0 + 305)})
        tok2 = p2["data"]["sessionToken"]
        self.assertNotEqual(tok1, tok2)
        self.assertFalse(sess_file.exists(), "expired session must be pruned on probe")
        self.assert_no_token_leaks(sb, tok2)

        # wsAvailable=0 -> opaqueHandle=false, QUERY_CAPABILITIES stay true!
        _, p_nows = sb.http_probe("445568", extra_env={"FSS4_WS_AVAILABLE": "0"})
        dnw = p_nows["data"]
        self.assertEqual(dnw["transport"], "http")
        self.assertFalse(dnw["wsAvailable"])
        self.assertEqual(dnw["capabilities"], {
            "authenticated": True, "sameOrigin": True, "opaqueHandle": False,
            "queryableResponse": True, "prewriteIsolated": True,
        })

        # Non-destructive legacy lock probe: missing lock file stays missing; locked legacy file disables opaqueHandle!
        leg_file = sb.legacy_lock_dir / "fancyss.lock"
        self.assertFalse(leg_file.exists())
        leg_file.write_text("", encoding="utf-8")
        holder = subprocess.Popen(
            ["sh", "-c", f'exec 8>"{leg_file}"; "{self.flock_bin}" -x 8; echo READY; sleep 5'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        try:
            self.assertEqual(holder.stdout.readline().strip(), "READY")
            _, p_leg = sb.http_probe("445569")
            self.assertTrue(p_leg["data"]["legacyLockBusy"])
            self.assertFalse(p_leg["data"]["capabilities"]["opaqueHandle"])
            self.assertTrue(p_leg["data"]["capabilities"]["queryableResponse"])
        finally:
            try:
                os.killpg(holder.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            holder.wait(timeout=5)
            holder.stdout.close()
            holder.stderr.close()

    def test_03_probe_durability_failures_fail_closed(self) -> None:
        sb = self.make_sandbox("durability")
        strict_fault_keys = {"code", "path", "retry", "writes", "requestId", "expected", "observed"}
        # 1) Public upload dir rejected (strict 7-key Fault data, zero extra keys!)
        _, e1 = sb.http_probe("101", extra_env={"FSS4_TXN_DIR": str(sb.upload / "txn")})
        self.assertEqual(e1["kind"], "error")
        self.assertEqual(set(e1["data"].keys()), strict_fault_keys)
        self.assertEqual(e1["data"]["code"], "DURABILITY_UNAVAILABLE")
        self.assertEqual(e1["data"]["writes"], 0)
        self.assertFalse((sb.upload / "txn").exists())

        # 2) /tmp/upload rejected
        _, e2 = sb.http_probe("102", extra_env={"FSS4_TXN_DIR": "/tmp/upload/fss4-bad"})
        self.assertEqual(e2["kind"], "error")
        self.assertEqual(set(e2["data"].keys()), strict_fault_keys)
        self.assertEqual(e2["data"]["code"], "DURABILITY_UNAVAILABLE")

        # 3) Symlinked txn dir rejected
        real_t = sb.dir / "real_t"
        real_t.mkdir(mode=0o700)
        sym_t = sb.dir / "sym_t"
        sym_t.symlink_to(real_t)
        _, e3 = sb.http_probe("103", extra_env={"FSS4_TXN_DIR": str(sym_t)})
        self.assertEqual(e3["kind"], "error")
        self.assertEqual(e3["data"]["code"], "DURABILITY_UNAVAILABLE")

        # 4) Existing 0755 txn dir rejected and NOT chmodded
        bad_mode = sb.dir / "bad_mode"
        bad_mode.mkdir(mode=0o755)
        bad_mode.chmod(0o755)
        _, e4 = sb.http_probe("104", extra_env={"FSS4_TXN_DIR": str(bad_mode)})
        self.assertEqual(e4["kind"], "error")
        self.assertEqual(e4["data"]["code"], "DURABILITY_UNAVAILABLE")
        self.assertEqual(stat.S_IMODE(bad_mode.stat().st_mode), 0o755)

        # 5) Low disk space rejected
        _, e5 = sb.http_probe("105", extra_env={"FSS4_FREE_BYTES": "1024"})
        self.assertEqual(e5["kind"], "error")
        self.assertEqual(e5["data"]["code"], "DURABILITY_UNAVAILABLE")
        self.assertEqual(e5["data"]["path"], "space")

        # 6) Missing flock rejected
        _, e6 = sb.http_probe("106", extra_env={"FSS4_FLOCK_BIN": "/nonexistent/flock"})
        self.assertEqual(e6["kind"], "error")
        self.assertEqual(e6["data"]["code"], "DURABILITY_UNAVAILABLE")
        self.assertEqual(e6["data"]["path"], "flock")

        # 7) Failing sync shim rejected
        fail_sync = sb.bin / "sync"
        fail_sync.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fail_sync.chmod(0o755)
        _, e7 = sb.http_probe("107")
        self.assertEqual(e7["kind"], "error")
        self.assertEqual(e7["data"]["code"], "DURABILITY_UNAVAILABLE")

    def test_04_websocket_lan_rpc_auth_and_non_lan_redaction(self) -> None:
        sb = self.make_sandbox("ws_auth")
        _, pr = sb.http_probe("201")
        tok = pr["data"]["sessionToken"]
        prev_req = make_preview_env(pr["data"], "save", [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])

        # Non-LAN attempt MUST be rejected AND log redacted (zero sessionToken in remote_access_record.txt).
        r_nonlan = sb.ws_call(
            ["fss4_rpc change.preview", json.dumps({"sessionToken": tok, "envelope": prev_req})],
            remote_addr="203.0.113.99",
        )
        self.assertNotEqual(r_nonlan.returncode, 0)
        self.assertIn("拒绝非局域网来源访问", r_nonlan.stdout)
        log_text = sb.ws_log.read_text(encoding="utf-8")
        self.assertIn("fss4_rpc [redacted]", log_text)
        self.assertNotIn(tok, log_text)

        # Disallowed fss4_rpc method rejected without leaking token
        r_bad_m = sb.ws_call([f"fss4_rpc evil.exec {tok}"], remote_addr="192.168.50.10")
        self.assertNotEqual(r_bad_m.returncode, 0)
        self.assertNotIn(tok, r_bad_m.stdout)

        # Oversized payload (> 65536 bytes) rejected cleanly
        huge_payload = '{"sessionToken":"' + tok + '","pad":"' + ("x" * 70000) + '"}'
        r_huge = sb.ws_call(["fss4_rpc change.preview", huge_payload], remote_addr="192.168.50.10")
        huge_env = extract_framed_json(r_huge.stdout)
        self.assertEqual(huge_env["kind"], "error")
        self.assertEqual(huge_env["data"]["code"], "INVALID_REQUEST")
        self.assertEqual(huge_env["data"]["writes"], 0)

        # Invalid / expired / wrong-bootId / wrong-operator sessionToken -> UNAUTHORIZED (writes: 0)
        bad_tok = "S" + ("0" * 64)
        for label, use_tok, env_ov in [
            ("wrong_token", bad_tok, None),
            ("malformed_token", "not-a-token", None),
            ("expired_token", tok, {"FSS4_NOW_EPOCH": str(T0 + 300)}),
            ("wrong_boot", tok, {"FSS4_BOOT_ID": "BOOT-OTHER"}),
            ("wrong_op", tok, {"FSS4_OPERATOR_ID": "other-user"}),
        ]:
            with self.subTest(label=label):
                out = sb.ws_rpc("change.preview", use_tok, prev_req, extra_env=env_ov)
                self.assertEqual(out["kind"], "error")
                self.assertEqual(out["data"]["code"], "UNAUTHORIZED")
                self.assertEqual(out["data"]["writes"], 0)
                self.assertEqual(out["data"]["retry"], "preview")

        # Valid LAN WS RPC succeeds and keeps raw token out of argv, disk, and logs.
        ok = sb.ws_rpc("change.preview", tok, prev_req)
        self.assertEqual(ok["kind"], "response")
        self.assertTrue(ok["data"]["planId"].startswith("P"))
        self.assertEqual(ok["data"]["effects"], [])
        self.assertEqual(sb.dbus_set_calls(), [])
        self.assert_no_token_leaks(sb, tok)

    def test_05_strict_scope_and_validation_whitelist(self) -> None:
        sb = self.make_sandbox("scope")
        _, pr = sb.http_probe("301")
        tok = pr["data"]["sessionToken"]
        pd = pr["data"]

        for scope in (["roles.plan"], ["shunt.apply"], ["backup.restore"], ["update.package"], ["dns.plan", "roles.plan"]):
            req = make_preview_env(pd, "save", [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}], scope=scope)
            res = sb.ws_rpc("change.preview", tok, req)
            self.assertEqual(res["kind"], "error", scope)
            self.assertEqual(res["data"]["code"], "SCOPE_DENIED", scope)
            self.assertEqual(res["data"]["writes"], 0)

        for field in ("ssconf_basic_node", "ss_basic_mode", "ss_basic_proxy_ipv6"):
            req = make_preview_env(pd, "save", [{"field": field, "before": "1", "after": "2"}])
            res = sb.ws_rpc("change.preview", tok, req)
            self.assertEqual(res["kind"], "error", field)
            self.assertEqual(res["data"]["code"], "SCOPE_DENIED", field)
            self.assertEqual(res["data"]["writes"], 0)

        # ss_basic_node_ipv4_only and alias node.ipv4Only (under dns.plan or node.ipv4Only scope) -> REPLAN (writes: 0)
        for v4_scope, v4_field in (
            (["dns.plan"], "ss_basic_node_ipv4_only"),
            (["dns.plan"], "node.ipv4Only"),
            (["node.ipv4Only"], "ss_basic_node_ipv4_only"),
            (["node.ipv4Only"], "node.ipv4Only"),
        ):
            v4_req = make_preview_env(pd, "apply", [{"field": v4_field, "before": "0", "after": "1"}], scope=v4_scope)
            v4_res = sb.ws_rpc("change.preview", tok, v4_req)
            self.assertEqual(v4_res["kind"], "error", (v4_scope, v4_field))
            self.assertEqual(v4_res["data"]["code"], "REPLAN", (v4_scope, v4_field))
            self.assertEqual(v4_res["data"]["retry"], "preview")
            self.assertEqual(v4_res["data"]["writes"], 0)

        # Non-null inputHandle rejected
        ih_req = make_preview_env(pd, "save", [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}], input_handle="H123")
        ih_res = sb.ws_rpc("change.preview", tok, ih_req)
        self.assertEqual(ih_res["kind"], "error")
        self.assertEqual(ih_res["data"]["code"], "INVALID_REQUEST")
        self.assertEqual(ih_res["data"]["path"], "inputHandle")

        # Duplicate JSON key rejected via --stream
        dup_frame = '{"sessionToken":"' + tok + '","envelope":{"v":1,"v":1,"method":"change.preview","kind":"request","data":{}}}'
        r_dup = sb.ws_call(["fss4_rpc change.preview", dup_frame])
        dup_res = extract_framed_json(r_dup.stdout)
        self.assertEqual(dup_res["kind"], "error")
        self.assertEqual(dup_res["data"]["code"], "INVALID_REQUEST")
        self.assertEqual(dup_res["data"]["writes"], 0)

        # Invalid after value "3"
        bad_after = make_preview_env(pd, "save", [{"field": "ss_basic_dns_plan", "before": "1", "after": "3"}])
        ba_res = sb.ws_rpc("change.preview", tok, bad_after)
        self.assertEqual(ba_res["kind"], "error")
        self.assertEqual(ba_res["data"]["code"], "INVALID_INPUT")

        self.assertEqual(sb.dbus_set_calls(), [])
        self.assert_no_token_leaks(sb, tok)

    def test_06_real_save_only_already_saved_apply_ports_nslookup_and_service_stopped(self) -> None:
        sb = self.make_sandbox("save_apply")
        _, pr = sb.http_probe("401")
        tok = pr["data"]["sessionToken"]

        # 1) op: "save" -> writes ONLY ss_basic_dns_plan=2, zero reload, savedRevision 0->1, loadedRevision stays None.
        pv_save = sb.ws_rpc("change.preview", tok, make_preview_env(pr["data"], "save", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))
        self.assertEqual(pv_save["kind"], "response")
        cf_save = sb.ws_rpc("change.confirm", tok, make_confirm_env(pv_save["data"], "U_REAL_SAVE_1"))
        self.assertEqual(cf_save["kind"], "response", cf_save)
        r_save = cf_save["data"]
        self.assertEqual(r_save["state"], "saved_only")
        self.assertEqual(r_save["savedRevision"], 1)
        self.assertIsNone(r_save["loadedRevision"])
        self.assertEqual(r_save["runEpoch"], 0)
        self.assertEqual(r_save["nextAction"], "apply")
        self.assertEqual(r_save["components"], {"dns": "pending", "udp": "skipped", "tcp": "skipped", "query": "skipped"})
        self.assertEqual(sb.dbus_set_calls(), ["set ss_basic_dns_plan=2"])
        self.assertEqual(sb.reload_calls(), [], "save must NEVER reload DNS")

        # 2) op: "apply" with changes: [] (already-saved apply when loadedDns is None) -> ZERO dbus set, savedRevision stays 1,
        #    runs ssconfig.sh reload_dns_process (closing fd 9 so bg sleeper doesn't lock!), verifies 3 stages -> loaded!
        _, pr2 = sb.http_probe("402")
        self.assertEqual(pr2["data"]["savedRevision"], 1)
        self.assertIsNone(pr2["data"]["loadedRevision"])
        self.assertEqual(pr2["data"]["dnsBefore"], "2")
        self.assertIsNone(pr2["data"]["loadedDns"])
        tok2 = pr2["data"]["sessionToken"]

        pv_apply_saved = sb.ws_rpc("change.preview", tok2, make_preview_env(pr2["data"], "apply", []))
        self.assertEqual(pv_apply_saved["kind"], "response", pv_apply_saved)
        self.assertEqual(pv_apply_saved["data"]["changes"], [])
        self.assertEqual(pv_apply_saved["data"]["effects"], ["reload_dns", "verify_udp_tcp", "verify_query"])

        cf_apply = sb.ws_rpc(
            "change.confirm", tok2, make_confirm_env(pv_apply_saved["data"], "U_REAL_APPLY_2"),
            extra_env={"FSS4_TEST_SPAWN_BG_SLEEPER": "1"},
        )
        self.assertEqual(cf_apply["kind"], "response", cf_apply)
        r_apply = cf_apply["data"]
        self.assertEqual(r_apply["state"], "loaded")
        self.assertEqual(r_apply["savedRevision"], 1)
        self.assertEqual(r_apply["loadedRevision"], 1)
        self.assertEqual(r_apply["runEpoch"], 1)
        self.assertEqual(r_apply["nextAction"], "none")
        self.assertEqual(r_apply["components"], {"dns": "verified", "udp": "verified", "tcp": "verified", "query": "verified"})
        self.assertEqual(sb.dbus_set_calls(), ["set ss_basic_dns_plan=2"], "already-saved apply must not rewrite DBus")
        self.assertEqual(sb.reload_calls(), ["reload_dns_process plan=2 port=7913"])

        rt = json.loads((sb.txn / "dns-runtime.json").read_text(encoding="utf-8"))
        self.assertEqual(rt["source"], "real_dns_executor")
        self.assertEqual(rt["dnsPlan"], "2")
        self.assertEqual(rt["daemon"], "smartdns")
        self.assertEqual(rt["listenPort"], 7913)
        self.assertTrue(rt["udpVerified"] and rt["tcpVerified"] and rt["queryVerified"])
        self.assertEqual(rt["lastRequestId"], "U_REAL_APPLY_2")
        self.assertEqual(stat.S_IMODE((sb.txn / "dns-runtime.json").stat().st_mode), 0o600)

        # #103 uses the authenticated frame only, never HTTP params or dig argv.
        _, live = sb.http_probe("4031")
        tool = sb.dir / "koolshare/bin/dig"
        tool.parent.mkdir(parents=True, exist_ok=True)
        tool.write_text("""#!/bin/sh
read -r query
[ "$query" = "sample.invalid. AAAA" ] || exit 1
case "$*" in *sample.invalid*) exit 1 ;; esac
echo ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 5'
echo 'sample.invalid. 120 IN AAAA 2001:db8::12'
echo ';; Query time: 7 msec'
""")
        tool.chmod(0o700)
        args = dict(requestId="D123", domain="sample.invalid", type="AAAA", epoch=live["data"]["epoch"])
        def custom(**kwargs):
            req = dict(v=1, method="dns.sample", kind="request", data={**args, **kwargs})
            return sb.ws_rpc("dns.sample", live["data"]["sessionToken"], req,
                             extra_env={"FSS4_TEST_ROOT": str(sb.dir)})
        answer = custom()
        self.assertEqual(answer["kind"], "response", answer)
        self.assertEqual(answer["data"]["result"], "ok")
        self.assertEqual(answer["data"]["requestId"], "D123")
        self.assertNotIn("sample.invalid", json.dumps(answer))
        self.assertNotIn("2001:db8", json.dumps(answer))
        for bad in ({"domain":"sample.invalid\\n+trace"}, {"domain":"-bad.invalid"}, {"type":"TXT"},
                    {"epoch":pr2["data"]["epoch"]}, {"other":True}):
            self.assertEqual(custom(**bad)["kind"], "error")
        self.assertNotIn("sample.invalid", sb.jq_argv_log.read_text())
        self.assertEqual(sb.dbus_set_calls(), ["set ss_basic_dns_plan=2"])
        self.assertEqual(sb.reload_calls(), ["reload_dns_process plan=2 port=7913"])

        # 3) Port 53 (ss_basic_dns_serverx=1) + dig & nslookup fallbacks (no dnsclient) + immediate second confirm
        #    proves background sleeper did NOT inherit fd 9 writer lock!
        st = sb.read_dbus()
        st["ss_basic_dns_serverx"] = "1"
        sb.write_dbus(st)
        sb.dnsclient_bin.unlink()
        sb.hide_host_command("dig")
        _, pr3 = sb.http_probe("403")
        tok3 = pr3["data"]["sessionToken"]
        pv3 = sb.ws_rpc("change.preview", tok3, make_preview_env(pr3["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "2", "after": "1"},
        ]))
        cf3 = sb.ws_rpc("change.confirm", tok3, make_confirm_env(pv3["data"], "U_REAL_APPLY_P53"))
        self.assertEqual(cf3["kind"], "response", cf3)
        self.assertEqual(cf3["data"]["state"], "loaded")
        self.assertEqual(cf3["data"]["savedRevision"], 2)
        self.assertEqual(cf3["data"]["loadedRevision"], 2)
        self.assertEqual(cf3["data"]["runEpoch"], 2)
        rt3 = json.loads((sb.txn / "dns-runtime.json").read_text(encoding="utf-8"))
        self.assertEqual(rt3["daemon"], "chinadns-ng")
        self.assertEqual(rt3["listenPort"], 53)

        # 4) Service disabled (ss_basic_enable=0) -> apply saves DBus but returns saved_only + SERVICE_STOPPED!
        st = sb.read_dbus()
        st["ss_basic_enable"] = "0"
        sb.write_dbus(st)
        _, pr4 = sb.http_probe("404")
        tok4 = pr4["data"]["sessionToken"]
        self.assertFalse(pr4["data"]["serviceEnabled"])
        pv4 = sb.ws_rpc("change.preview", tok4, make_preview_env(pr4["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))
        reloads_before = len(sb.reload_calls())
        cf4 = sb.ws_rpc("change.confirm", tok4, make_confirm_env(pv4["data"], "U_SERVICE_STOPPED"))
        self.assertEqual(cf4["kind"], "response", cf4)
        self.assertEqual(cf4["data"]["state"], "saved_only")
        self.assertEqual(cf4["data"]["savedRevision"], 3)
        self.assertEqual(cf4["data"]["loadedRevision"], 2)
        self.assertEqual(cf4["data"]["failure"], {"code": "SERVICE_STOPPED", "path": "service"})
        self.assertEqual(len(sb.reload_calls()), reloads_before, "service stopped must not reload")
        self.assert_no_token_leaks(sb, tok4)

    def test_07_apply_failures_reverse_compensation_and_fail_closed_guard(self) -> None:
        cases = [
            ("reload_fail", {"FSS4_TEST_FAIL_RELOAD_PLANS": "2"}, "DNS_RELOAD_FAILED", "reload"),
            ("udp_fail", {"FSS4_TEST_FAIL_UDP_PLANS": "2"}, "DNS_UDP_FAILED", "udp"),
            ("tcp_fail", {"FSS4_TEST_FAIL_TCP_PLANS": "2"}, "DNS_TCP_FAILED", "tcp"),
            ("query_fail", {"FSS4_TEST_FAIL_QUERY_PLANS": "2", "FSS4_TEST_QUERY_BOGUS_LOOPBACK": "1"}, "DNS_QUERY_FAILED", "query"),
        ]
        for label, answer, status in (
            ("timestamp", "12:34:56", "0"),
            ("diagnostic", "failed querying 192.0.2.1", "0"),
            ("client_failed", "192.0.2.1", "1"),
            ("nslookup_index", "127.0.0.2", "0"),
        ):
            cases.append((label, {"FSS4_TEST_FAIL_QUERY_PLANS": "2", "FSS4_TEST_QUERY_BOGUS_LOOPBACK": answer,
                                  "FSS4_TEST_QUERY_EXIT": status}, "DNS_QUERY_FAILED", "query"))
        for label, f_env, exp_code, exp_path in cases:
            with self.subTest(case=label):
                sb = self.make_sandbox(f"rb_{label}")
                if label == "nslookup_index":
                    sb.dnsclient_bin.unlink()
                    sb.hide_host_command("dig")
                # Establish verified loaded baseline for plan "1" first (fresh router starts with loadedDns=None).
                _, pr0 = sb.http_probe("500")
                tok0 = pr0["data"]["sessionToken"]
                pv0 = sb.ws_rpc("change.preview", tok0, make_preview_env(pr0["data"], "apply", []))
                cf0 = sb.ws_rpc("change.confirm", tok0, make_confirm_env(pv0["data"], f"U_BASE_{label}"))
                self.assertEqual(cf0["data"]["state"], "loaded", cf0)
                self.assertEqual(cf0["data"]["loadedRevision"], 0)
                self.assertEqual(cf0["data"]["runEpoch"], 1)

                _, pr = sb.http_probe("501")
                tok = pr["data"]["sessionToken"]
                pv = sb.ws_rpc("change.preview", tok, make_preview_env(pr["data"], "apply", [
                    {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
                ]))
                cf = sb.ws_rpc("change.confirm", tok, make_confirm_env(pv["data"], f"U_RB_{label}"), extra_env=f_env)
                self.assertEqual(cf["kind"], "response", cf)
                rec = cf["data"]
                self.assertEqual(rec["state"], "old_running", rec)
                self.assertEqual(rec["loadedRevision"], 0)
                self.assertEqual(rec["runEpoch"], 1)
                self.assertEqual(rec["rollback"], "restored")
                self.assertEqual(rec["guardState"], "unchanged")
                self.assertEqual(rec["nextAction"], "preview")
                self.assertEqual(rec["failure"], {"code": exp_code, "path": exp_path})
                self.assertEqual(sb.read_dbus()["ss_basic_dns_plan"], "1", "DBus must be rolled back to old plan")
                self.assertFalse((sb.txn / "guard.json").exists())
                # Verify rollback DBus write is tracked in task businessWrites (1 forward + 1 rollback = 2).
                rid_h = hashlib.sha256(f"U_RB_{label}".encode("utf-8")).hexdigest()
                task_doc = json.loads((sb.txn / "tasks" / f"{rid_h}.json").read_text(encoding="utf-8"))
                self.assertEqual(task_doc["businessWrites"], 2)

        # Compensation failure (both plan 2 AND rollback plan 1 fail!) -> guard.json active + protected + blocks writes!
        sb_g = self.make_sandbox("guard_failclosed")
        _, prg0 = sb_g.http_probe("508")
        tokg0 = prg0["data"]["sessionToken"]
        pvg0 = sb_g.ws_rpc("change.preview", tokg0, make_preview_env(prg0["data"], "apply", []))
        self.assertEqual(sb_g.ws_rpc("change.confirm", tokg0, make_confirm_env(pvg0["data"], "U_GUARD_BASE"))["data"]["state"], "loaded")

        _, prg = sb_g.http_probe("509")
        tokg = prg["data"]["sessionToken"]
        pvg = sb_g.ws_rpc("change.preview", tokg, make_preview_env(prg["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))
        cfg = sb_g.ws_rpc(
            "change.confirm", tokg, make_confirm_env(pvg["data"], "U_GUARD_FAIL"),
            extra_env={"FSS4_TEST_FAIL_UDP_PLANS": "1,2"},
        )
        self.assertEqual(cfg["kind"], "response", cfg)
        rg = cfg["data"]
        self.assertEqual(rg["state"], "protected")
        self.assertIsNone(rg["loadedRevision"])
        self.assertEqual(rg["guardState"], "active")
        self.assertEqual(rg["rollback"], "failed")
        self.assertEqual(rg["nextAction"], "reconcile")
        self.assertEqual(rg["failure"], {"code": "DNS_UDP_FAILED", "path": "udp"})
        guard_file = sb_g.txn / "guard.json"
        self.assertTrue(guard_file.is_file())
        self.assertEqual(stat.S_IMODE(guard_file.stat().st_mode), 0o600)

        # Subsequent conflicting write is blocked by guard.json with CONFLICT (path: "guard", retry: "reconcile", writes: 0).
        _, prg2 = sb_g.http_probe("510")
        self.assertEqual(prg2["data"]["guardState"], "active")
        self.assertIsNone(prg2["data"]["loadedRevision"])
        tokg2 = prg2["data"]["sessionToken"]
        pvg2 = sb_g.ws_rpc("change.preview", tokg2, make_preview_env(prg2["data"], "save", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))
        self.assertEqual(pvg2["kind"], "response", pvg2)
        dbus_before = list(sb_g.dbus_set_calls())
        blocked = sb_g.ws_rpc("change.confirm", tokg2, make_confirm_env(pvg2["data"], "U_BLOCKED_BY_GUARD"))
        self.assertEqual(blocked["kind"], "error")
        self.assertEqual(blocked["data"]["code"], "CONFLICT")
        self.assertEqual(blocked["data"]["path"], "guard")
        self.assertEqual(blocked["data"]["retry"], "reconcile")
        self.assertEqual(blocked["data"]["writes"], 0)
        self.assertEqual(sb_g.dbus_set_calls(), dbus_before)

    def test_08_dedup_id_reused_plan_used_ttl_conflicts_legacy_and_concurrent_busy(self) -> None:
        sb = self.make_sandbox("lock_dedup")
        _, pr = sb.http_probe("601")
        tok = pr["data"]["sessionToken"]
        pv = sb.ws_rpc("change.preview", tok, make_preview_env(pr["data"], "save", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))
        plan1 = pv["data"]
        cf1 = sb.ws_rpc("change.confirm", tok, make_confirm_env(plan1, "U_DEDUP_1"))
        self.assertEqual(cf1["data"]["state"], "saved_only")
        dbus_after_1 = list(sb.dbus_set_calls())

        # 1) Same requestId + same planId/digest AFTER plan TTL expires -> idempotent original Receipt, zero re-exec!
        _, pr_later = sb.http_probe("602", extra_env={"FSS4_NOW_EPOCH": str(T0 + 500)})
        tok_later = pr_later["data"]["sessionToken"]
        replay = sb.ws_rpc(
            "change.confirm", tok_later, make_confirm_env(plan1, "U_DEDUP_1"),
            extra_env={"FSS4_NOW_EPOCH": str(T0 + 500)},
        )
        self.assertEqual(replay["kind"], "response")
        self.assertEqual(replay["data"], cf1["data"])
        self.assertEqual(sb.dbus_set_calls(), dbus_after_1)

        # 2) Same requestId + different planId -> ID_REUSED (writes: 0)
        pv2 = sb.ws_rpc("change.preview", tok_later, make_preview_env(pr_later["data"], "save", [
            {"field": "ss_basic_dns_plan", "before": "2", "after": "1"},
        ]), extra_env={"FSS4_NOW_EPOCH": str(T0 + 500)})
        plan2 = pv2["data"]
        reused = sb.ws_rpc(
            "change.confirm", tok_later, make_confirm_env(plan2, "U_DEDUP_1"),
            extra_env={"FSS4_NOW_EPOCH": str(T0 + 500)},
        )
        self.assertEqual(reused["kind"], "error")
        self.assertEqual(reused["data"]["code"], "ID_REUSED")
        self.assertEqual(reused["data"]["writes"], 0)

        # 3) Same planId + different requestId -> PLAN_USED (writes: 0)
        plan_used = sb.ws_rpc(
            "change.confirm", tok_later, make_confirm_env(plan1, "U_OTHER_RID"),
            extra_env={"FSS4_NOW_EPOCH": str(T0 + 500)},
        )
        self.assertEqual(plan_used["kind"], "error")
        self.assertEqual(plan_used["data"]["code"], "PLAN_USED")
        self.assertEqual(plan_used["data"]["writes"], 0)

        # 4) External concurrent DBus mutation between preview & confirm -> CONFLICT (writes: 0)
        st = sb.read_dbus()
        st["ss_basic_dns_plan"] = "1"
        sb.write_dbus(st)
        ext_conf = sb.ws_rpc(
            "change.confirm", tok_later, make_confirm_env(plan2, "U_EXT_MUT"),
            extra_env={"FSS4_NOW_EPOCH": str(T0 + 510)},
        )
        self.assertEqual(ext_conf["kind"], "error")
        self.assertEqual(ext_conf["data"]["code"], "CONFLICT")
        self.assertEqual(ext_conf["data"]["path"], "changes.0.before")
        self.assertEqual(ext_conf["data"]["writes"], 0)

        # 5) Expired plan (>= 300s) -> EXPIRED (writes: 0); untrusted clock -> UNAUTHORIZED (WS)
        _, pr_exp = sb.http_probe("603", extra_env={"FSS4_NOW_EPOCH": str(T0 + 900)})
        tok_exp = pr_exp["data"]["sessionToken"]
        exp_res = sb.ws_rpc(
            "change.confirm", tok_exp, make_confirm_env(plan2, "U_EXP_1"),
            extra_env={"FSS4_NOW_EPOCH": str(T0 + 900)},
        )
        self.assertEqual(exp_res["kind"], "error")
        self.assertEqual(exp_res["data"]["code"], "EXPIRED")
        self.assertEqual(exp_res["data"]["writes"], 0)

        untrusted_ws = sb.ws_rpc(
            "change.confirm", tok_exp, make_confirm_env(plan2, "U_UNTRUSTED_CLK"),
            extra_env={"FSS4_CLOCK_TRUSTED": "0"},
        )
        self.assertEqual(untrusted_ws["kind"], "error")
        self.assertEqual(untrusted_ws["data"]["code"], "UNAUTHORIZED")
        self.assertEqual(untrusted_ws["data"]["writes"], 0)

        # 6) bootId mismatch between preview & confirm -> CONFLICT (path: "bootId", writes: 0)
        _, pr_b = sb.http_probe("604", extra_env={"FSS4_NOW_EPOCH": str(T0 + 920)})
        tok_b = pr_b["data"]["sessionToken"]
        pv_b = sb.ws_rpc("change.preview", tok_b, make_preview_env(pr_b["data"], "save", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]), extra_env={"FSS4_NOW_EPOCH": str(T0 + 920)})
        _, pr_b2 = sb.http_probe("605", extra_env={"FSS4_BOOT_ID": "BOOT-NEW-2", "FSS4_NOW_EPOCH": str(T0 + 921)})
        tok_b2 = pr_b2["data"]["sessionToken"]
        boot_conf = sb.ws_rpc(
            "change.confirm", tok_b2, make_confirm_env(pv_b["data"], "U_BOOT_MISMATCH"),
            extra_env={"FSS4_BOOT_ID": "BOOT-NEW-2", "FSS4_NOW_EPOCH": str(T0 + 921)},
        )
        self.assertEqual(boot_conf["kind"], "error")
        self.assertEqual(boot_conf["data"]["code"], "CONFLICT")
        self.assertEqual(boot_conf["data"]["path"], "bootId")
        self.assertEqual(boot_conf["data"]["writes"], 0)

        # Re-mint token on BOOT-TEST-1 (since BOOT-NEW-2 probe pruned BOOT-TEST-1 sessions).
        _, pr_b3 = sb.http_probe("606", extra_env={"FSS4_NOW_EPOCH": str(T0 + 922)})
        tok_b = pr_b3["data"]["sessionToken"]

        # 7) Legacy lock held -> BUSY (path: "legacy_lock", writes: 0)
        kool_lock = sb.legacy_lock_dir / "koolss.lock"
        kool_lock.write_text("", encoding="utf-8")
        leg_h = subprocess.Popen(
            ["sh", "-c", f'exec 8>"{kool_lock}"; "{self.flock_bin}" -x 8; echo READY; sleep 5'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        try:
            self.assertEqual(leg_h.stdout.readline().strip(), "READY")
            leg_busy = sb.ws_rpc(
                "change.confirm", tok_b, make_confirm_env(pv_b["data"], "U_LEGACY_BUSY"),
                extra_env={"FSS4_NOW_EPOCH": str(T0 + 923)},
            )
            self.assertEqual(leg_busy["kind"], "error")
            self.assertEqual(leg_busy["data"]["code"], "BUSY")
            self.assertEqual(leg_busy["data"]["path"], "legacy_lock")
            self.assertEqual(leg_busy["data"]["writes"], 0)
        finally:
            try:
                os.killpg(leg_h.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            leg_h.wait(timeout=5)
            leg_h.stdout.close()
            leg_h.stderr.close()

        # 8) Concurrent writer lock held -> second confirm returns BUSY with active requestId in observed!
        hold_tok = sb.dir / "hold.tok"
        env_h = dict(sb.env, FSS4_NOW_EPOCH=str(T0 + 925), FSS4_HOLD_TOKEN=str(hold_tok), FSS4_HOLD_STAGE="accepted")
        frame_h = json.dumps({"sessionToken": tok_b, "envelope": make_confirm_env(pv_b["data"], "U_ACTIVE_HOLDER")})
        proc_h = subprocess.Popen(
            sb.shell_prefix() + [str(BRIDGE_SH), "rpc", "change.confirm"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_h,
        )
        try:
            proc_h.stdin.write(frame_h + "\n")
            proc_h.stdin.close()
            proc_h.stdin = None
            deadline = time.time() + 15
            while not Path(str(hold_tok) + ".ready").exists():
                if proc_h.poll() is not None:
                    self.fail(f"holder exited early: {proc_h.stdout.read()!r} {proc_h.stderr.read()!r}")
                if time.time() > deadline:
                    self.fail("timeout waiting for holder lock")
                time.sleep(0.05)

            busy2 = sb.ws_rpc(
                "change.confirm", tok_b, make_confirm_env(pv_b["data"], "U_CONCURRENT_2"),
                extra_env={"FSS4_NOW_EPOCH": str(T0 + 926)},
            )
            self.assertEqual(busy2["kind"], "error")
            self.assertEqual(busy2["data"]["code"], "BUSY")
            self.assertEqual(busy2["data"]["observed"], "U_ACTIVE_HOLDER")
            self.assertEqual(busy2["data"]["writes"], 0)
            self.assertTrue((sb.lock_dir / "fss4.writer").is_file(), "writer lock file must be retained")
        finally:
            hold_tok.write_text("go\n", encoding="utf-8")
            out_h, _ = proc_h.communicate(timeout=15)
            if proc_h.stdout:
                proc_h.stdout.close()
            if proc_h.stderr:
                proc_h.stderr.close()
            self.assertEqual(extract_framed_json(out_h)["data"]["state"], "saved_only")

    def test_09_readonly_query_tamper_reboot_crash_and_compaction(self) -> None:
        sb = self.make_sandbox("query_ro")
        _, pr = sb.http_probe("701")
        tok = pr["data"]["sessionToken"]
        pv = sb.ws_rpc("change.preview", tok, make_preview_env(pr["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))
        cf = sb.ws_rpc("change.confirm", tok, make_confirm_env(pv["data"], "U_LOADED_Q1"))
        self.assertEqual(cf["data"]["state"], "loaded")

        # 1) Read-only HTTP /_api/ query & WS query produce zero filesystem / DBus mutations!
        tree_before = tree_bytes(sb.txn)
        dbus_before = sb.dbus_log.read_text(encoding="utf-8")
        aid, hq = sb.http_query("U_LOADED_Q1", "777888")
        self.assertEqual(aid, "777888")
        self.assertEqual(hq["kind"], "response")
        self.assertEqual(hq["data"]["state"], "loaded")
        self.assertEqual(hq["data"]["loadedRevision"], 1)
        wq = sb.ws_rpc("change.query", tok, make_query_env("U_LOADED_Q1"))
        self.assertEqual(wq["data"], hq["data"])
        self.assertEqual(tree_bytes(sb.txn), tree_before, "change.query must not mutate any txn file")
        self.assertEqual(sb.dbus_set_calls(), ["set ss_basic_dns_plan=2"])

        # Invalid requestId over HTTP query rejected cleanly
        _, hq_bad = sb.http_query("../etc/passwd", "777889")
        self.assertEqual(hq_bad["kind"], "error")
        self.assertEqual(hq_bad["data"]["code"], "INVALID_REQUEST")

        # 2) Reboot (bootId changed) -> query returns unknown + reconcile (loadedRevision: null) without modifying disk!
        _, hq_reboot = sb.http_query("U_LOADED_Q1", "777890", extra_env={"FSS4_BOOT_ID": "BOOT-AFTER-REBOOT"})
        self.assertEqual(hq_reboot["kind"], "response")
        self.assertEqual(hq_reboot["data"]["state"], "unknown")
        self.assertIsNone(hq_reboot["data"]["loadedRevision"])
        self.assertEqual(hq_reboot["data"]["nextAction"], "reconcile")
        self.assertEqual(tree_bytes(sb.txn), tree_before, "reboot query must remain strictly read-only")

        # 3) Missing / tampered dns-runtime.json -> query returns unknown + reconcile without modifying disk!
        rt_path = sb.txn / "dns-runtime.json"
        rt_backup = rt_path.read_bytes()
        rt_path.unlink()
        tree_missing = tree_bytes(sb.txn)
        _, hq_missing = sb.http_query("U_LOADED_Q1", "777891")
        self.assertEqual(hq_missing["data"]["state"], "unknown")
        self.assertIsNone(hq_missing["data"]["loadedRevision"])
        self.assertEqual(hq_missing["data"]["nextAction"], "reconcile")
        self.assertEqual(tree_bytes(sb.txn), tree_missing)
        rt_path.write_bytes(rt_backup)
        rt_path.chmod(0o600)

        # 4) Crash mid-accepted (SIGKILL before runStarted) -> query returns failed (ABORTED_BEFORE_WRITE)!
        _, pr2 = sb.http_probe("702", extra_env={"FSS4_NOW_EPOCH": str(T0 + 10)})
        tok2 = pr2["data"]["sessionToken"]
        pv2 = sb.ws_rpc("change.preview", tok2, make_preview_env(pr2["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "2", "after": "1"},
        ]), extra_env={"FSS4_NOW_EPOCH": str(T0 + 10)})
        ht_acc = sb.dir / "hold_acc.tok"
        p_acc = subprocess.Popen(
            sb.shell_prefix() + [str(BRIDGE_SH), "rpc", "change.confirm"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=dict(sb.env, FSS4_NOW_EPOCH=str(T0 + 11), FSS4_HOLD_TOKEN=str(ht_acc), FSS4_HOLD_STAGE="accepted"),
            start_new_session=True,
        )
        p_acc.stdin.write(json.dumps({"sessionToken": tok2, "envelope": make_confirm_env(pv2["data"], "U_CRASH_ACC")}) + "\n")
        p_acc.stdin.close()
        deadline = time.time() + 15
        while not Path(str(ht_acc) + ".ready").exists():
            if time.time() > deadline:
                os.killpg(p_acc.pid, signal.SIGKILL)
                self.fail("timeout waiting for accepted hold")
            time.sleep(0.05)
        os.killpg(p_acc.pid, signal.SIGKILL)
        p_acc.wait(timeout=10)
        p_acc.stdout.close()
        p_acc.stderr.close()

        _, hq_acc = sb.http_query("U_CRASH_ACC", "777892")
        self.assertEqual(hq_acc["data"]["state"], "failed")
        self.assertEqual(hq_acc["data"]["failure"]["code"], "ABORTED_BEFORE_WRITE")

        # 5) Crash mid-loading (SIGKILL) -> query returns unknown + reconcile AND blocks subsequent writes!
        ht_load = sb.dir / "hold_load.tok"
        p_load = subprocess.Popen(
            sb.shell_prefix() + [str(BRIDGE_SH), "rpc", "change.confirm"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=dict(sb.env, FSS4_NOW_EPOCH=str(T0 + 12), FSS4_HOLD_TOKEN=str(ht_load), FSS4_HOLD_STAGE="loading"),
            start_new_session=True,
        )
        p_load.stdin.write(json.dumps({"sessionToken": tok2, "envelope": make_confirm_env(pv2["data"], "U_CRASH_LOAD")}) + "\n")
        p_load.stdin.close()
        deadline = time.time() + 15
        while not Path(str(ht_load) + ".ready").exists():
            if time.time() > deadline:
                os.killpg(p_load.pid, signal.SIGKILL)
                self.fail("timeout waiting for loading hold")
            time.sleep(0.05)
        os.killpg(p_load.pid, signal.SIGKILL)
        p_load.wait(timeout=10)
        p_load.stdout.close()
        p_load.stderr.close()

        _, hq_load = sb.http_query("U_CRASH_LOAD", "777893")
        self.assertEqual(hq_load["data"]["state"], "unknown")
        self.assertIsNone(hq_load["data"]["loadedRevision"])
        self.assertEqual(hq_load["data"]["nextAction"], "reconcile")

        # 6) Compaction test (FSS4_TXN_MAX_COMPLETED=2): keeps 2 newest completed + latest recovery point!
        sb_c = self.make_sandbox("compact")
        cur_plan = "1"
        for i in range(4):
            nxt = "2" if cur_plan == "1" else "1"
            ep_now = str(T0 + i * 5)
            _, prc = sb_c.http_probe(f"80{i}", extra_env={"FSS4_NOW_EPOCH": ep_now})
            tokc = prc["data"]["sessionToken"]
            pvc = sb_c.ws_rpc("change.preview", tokc, make_preview_env(prc["data"], "save", [
                {"field": "ss_basic_dns_plan", "before": cur_plan, "after": nxt},
            ]), extra_env={"FSS4_NOW_EPOCH": ep_now})
            cfc = sb_c.ws_rpc("change.confirm", tokc, make_confirm_env(pvc["data"], f"U_COMP_{i}"), extra_env={
                "FSS4_NOW_EPOCH": ep_now, "FSS4_TXN_MAX_COMPLETED": "2",
            })
            self.assertEqual(cfc["data"]["state"], "saved_only")
            cur_plan = nxt
        tombstones = 0
        full_tasks = 0
        for tf in (sb_c.txn / "tasks").glob("*.json"):
            doc = json.loads(tf.read_text(encoding="utf-8"))
            if doc.get("tombstone"):
                tombstones += 1
            else:
                full_tasks += 1
        self.assertEqual(tombstones, 2)
        self.assertEqual(full_tasks, 2)
        self.assertTrue((sb_c.txn / "recovery" / "latest.json").is_file())

    def test_10_ws_wildcard_denial_and_bridge_ws_env_guard(self) -> None:
        sb = self.make_sandbox("ws_deny")
        # Attempting to execute ss_fss4_bridge.sh probe/query or any ss_fss4_*.sh via WS wildcard MUST fail
        # and mint ZERO session files!
        for cmd in (
            "ss_fss4_bridge.sh probe",
            ". ss_fss4_bridge.sh probe",
            "ss_fss4_bridge.sh query U1",
            "ss_fss4_bridge.sh 123 probe",
            "ss_fss4_change.sh",
        ):
            with self.subTest(cmd=cmd):
                r = sb.ws_call([cmd], remote_addr="192.168.50.10")
                self.assertNotEqual(r.returncode, 0, f"WS must reject {cmd!r}: stdout={r.stdout!r}")
                self.assertIn("fss4_rpc [redacted]", r.stdout)
                sess_dir = sb.txn / "sessions"
                if sess_dir.exists():
                    self.assertEqual(list(sess_dir.iterdir()), [], f"zero session files allowed for {cmd!r}")

        # Direct bridge probe/query invocations carrying WS env vars (or REMOTE_ADDR without ACTION) -> UNAUTHORIZED!
        for args, ws_env in (
            (["probe"], {"HTTP_UPGRADE": "websocket"}),
            (["probe"], {"HTTP_SEC_WEBSOCKET_KEY": "dGhlIHNhbXBsZSBub25jZQ=="}),
            (["probe"], {"REMOTE_ADDR": "192.168.50.10", "ACTION": None}),
            (["query", "U1"], {"HTTP_UPGRADE": "websocket"}),
            (["query", "U1"], {"REMOTE_ADDR": "192.168.50.10", "ACTION": None}),
            (["123", "probe"], {"HTTP_UPGRADE": "websocket"}),
        ):
            with self.subTest(args=args, ws_env=ws_env):
                r = sb.run_bridge(args, extra_env=ws_env)
                out = json.loads(r.stdout.strip())
                self.assertEqual(out["kind"], "error")
                self.assertEqual(out["data"]["code"], "UNAUTHORIZED")
                self.assertEqual(out["data"]["path"], "transport")
                self.assertEqual(out["data"]["writes"], 0)
        self.assertFalse((sb.txn / "sessions").exists(), "rejected probes must mint zero sessions")

    def test_11_ws_origin_empty_remote_and_unicode_token_redaction(self) -> None:
        sb = self.make_sandbox("ws_origin")
        _, pr = sb.http_probe("901")
        tok = pr["data"]["sessionToken"]
        prev_req = make_preview_env(pr["data"], "save", [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])
        frame = json.dumps({"sessionToken": tok, "envelope": prev_req}, separators=(",", ":"))

        # Cross-origin HTTP_ORIGIN rejected before invoking bridge!
        r_cross = sb.ws_call(
            ["fss4_rpc change.preview", frame],
            remote_addr="192.168.50.10",
            extra_env={"HTTP_ORIGIN": "http://evil.example", "HTTP_HOST": "192.168.50.1:80"},
        )
        self.assertNotEqual(r_cross.returncode, 0)
        cross_env = extract_framed_json(r_cross.stdout)
        self.assertEqual(cross_env["kind"], "error")
        self.assertEqual(cross_env["data"]["code"], "UNAUTHORIZED")
        self.assertEqual(cross_env["data"]["path"], "origin")
        self.assertEqual(cross_env["data"]["writes"], 0)

        # Same-origin matching br0 IP and HTTP_HOST allowed!
        r_ok1 = sb.ws_call(
            ["fss4_rpc change.preview", frame],
            remote_addr="192.168.50.10",
            extra_env={"HTTP_ORIGIN": "http://192.168.50.1"},
        )
        self.assertEqual(r_ok1.returncode, 0)
        self.assertEqual(extract_framed_json(r_ok1.stdout)["kind"], "response")

        r_ok2 = sb.ws_call(
            ["fss4_rpc change.preview", frame],
            remote_addr="192.168.50.10",
            extra_env={"HTTP_ORIGIN": "https://router.asus.com:8443", "HTTP_HOST": "router.asus.com:8443"},
        )
        self.assertEqual(r_ok2.returncode, 0)
        self.assertEqual(extract_framed_json(r_ok2.stdout)["kind"], "response")

        # Empty REMOTE_ADDR rejected Fail-Closed when FSS4_TEST_MODE=0!
        r_empty = sb.ws_call(
            ["echo ws_ok"],
            remote_addr="",
            extra_env={"FSS4_TEST_MODE": "0"},
        )
        self.assertNotEqual(r_empty.returncode, 0)
        self.assertIn("拒绝非局域网来源访问", r_empty.stdout)

        # Non-LAN log redacts unicode-escaped \u0073essionToken and raw S<64hex> tokens!
        r_esc = sb.ws_call(
            ['{"\\u0073essionToken":"' + tok + '"}'],
            remote_addr="198.51.100.7",
        )
        self.assertNotEqual(r_esc.returncode, 0)
        log_txt = sb.ws_log.read_text(encoding="utf-8")
        self.assertIn("fss4_rpc [redacted]", log_txt)
        self.assertNotIn(tok, log_txt)
        self.assertNotIn("\\u0073essionToken", log_txt)

    def test_12_ax86u_symlink_prefix_compat_and_inner_symlink_rejection(self) -> None:
        sb = self.make_sandbox("ax86u_sym")
        real_ks = sb.dir / "jffs" / ".koolshare"
        (real_ks / "configs" / "fancyss").mkdir(parents=True, mode=0o700)
        real_var = sb.dir / "tmp_real" / "var"
        (real_var / "lock").mkdir(parents=True, mode=0o700)

        sym_ks = sb.dir / "koolshare"
        sym_ks.symlink_to(real_ks)
        sym_var = sb.dir / "var"
        sym_var.symlink_to(real_var)

        sym_env = {
            "KSROOT": str(sym_ks),
            "FSS4_VAR_PREFIX": str(sym_var),
            "FSS4_TXN_DIR": str(sym_ks / "configs" / "fancyss" / "txn-v1"),
            "FSS4_WRITER_LOCK": str(sym_var / "lock" / "fss4.writer"),
            "FSS4_LEGACY_LOCK_DIR": str(sym_var / "lock"),
        }
        # Probe, preview, confirm, query all succeed transparently across AX86U /koolshare and /var mount symlinks!
        _, pr = sb.http_probe("911", extra_env=sym_env)
        self.assertEqual(pr["kind"], "response", pr)
        tok = pr["data"]["sessionToken"]
        pv = sb.ws_rpc("change.preview", tok, make_preview_env(pr["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]), extra_env=sym_env)
        self.assertEqual(pv["kind"], "response", pv)
        cf = sb.ws_rpc("change.confirm", tok, make_confirm_env(pv["data"], "U_AX86U_SYM_1"), extra_env=sym_env)
        self.assertEqual(cf["kind"], "response", cf)
        self.assertEqual(cf["data"]["state"], "loaded")
        self.assertTrue((real_ks / "configs" / "fancyss" / "txn-v1" / "dns-runtime.json").is_file())
        self.assertTrue((real_var / "lock" / "fss4.writer").is_file())

        _, hq = sb.http_query("U_AX86U_SYM_1", "912", extra_env=sym_env)
        self.assertEqual(hq["kind"], "response", hq)
        self.assertEqual(hq["data"]["state"], "loaded")

        # Symlink INSIDE managed subtree (txn-v1 itself symlinked) MUST still be rejected!
        inner_target = sb.dir / "evil_target"
        inner_target.mkdir(mode=0o700)
        inner_sym = real_ks / "configs" / "fancyss" / "txn-evil"
        inner_sym.symlink_to(inner_target)
        _, e_inner = sb.http_probe("913", extra_env={
            **sym_env,
            "FSS4_TXN_DIR": str(sym_ks / "configs" / "fancyss" / "txn-evil"),
        })
        self.assertEqual(e_inner["kind"], "error")
        self.assertEqual(e_inner["data"]["code"], "DURABILITY_UNAVAILABLE")

        # Symlinked lock file inside /var/lock MUST still be rejected!
        bad_lock_target = sb.dir / "bad_lock_target"
        bad_lock_target.write_text("", encoding="utf-8")
        bad_lock_sym = real_var / "lock" / "evil.writer"
        bad_lock_sym.symlink_to(bad_lock_target)
        pv2 = sb.ws_rpc("change.preview", tok, make_preview_env(
            sb.http_probe("914", extra_env=sym_env)[1]["data"],
            "save",
            [{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}],
        ), extra_env=sym_env)
        cf_bad_lock = sb.ws_rpc(
            "change.confirm", tok, make_confirm_env(pv2["data"], "U_BAD_LOCK_SYM"),
            extra_env={**sym_env, "FSS4_WRITER_LOCK": str(sym_var / "lock" / "evil.writer")},
        )
        self.assertEqual(cf_bad_lock["kind"], "error")
        self.assertEqual(cf_bad_lock["data"]["code"], "DURABILITY_UNAVAILABLE")

        # Mount symlink pointing to public upload dir MUST be rejected!
        sym_upload = sb.dir / "ks_upload_sym"
        sym_upload.symlink_to(sb.upload)
        _, e_up = sb.http_probe("915", extra_env={
            "KSROOT": str(sym_upload),
            "FSS4_TXN_DIR": str(sym_upload / "txn-v1"),
        })
        self.assertEqual(e_up["kind"], "error")
        self.assertEqual(e_up["data"]["code"], "DURABILITY_UNAVAILABLE")

    def test_13_test_mode_zero_ignores_all_test_overrides(self) -> None:
        sb = self.make_sandbox("prod_gate")
        spy_marker = sb.dir / "spy_verify_ran"
        spy_verify = sb.dir / "spy_verify.sh"
        spy_verify.write_text(f'#!/bin/sh\necho ran > "{spy_marker}"\nexit 0\n', encoding="utf-8")
        spy_verify.chmod(0o755)

        prod_env = {
            "FSS4_TEST_MODE": "0",
            "FSS4_TEST_PIDOF_WS": "0",
            "FSS4_NOW_EPOCH": "100",
            "FSS4_WS_AVAILABLE": "1",
            "FSS4_UNMANAGED_WRITER": "1",
            "FSS4_BOOT_ID": "FAKE-BOOT-IGNORED",
            "FSS4_WAN_EPOCH": "999",
            "FSS4_RUN_EPOCH": "888",
            "FSS4_FREE_BYTES": "1",
            "FSS4_DNS_VERIFY_CMD": str(spy_verify),
        }
        _, pr = sb.http_probe("921", extra_env=prod_env)
        self.assertEqual(pr["kind"], "response", pr)
        d = pr["data"]
        self.assertNotEqual(d["bootId"], "FAKE-BOOT-IGNORED")
        self.assertEqual(d["wanEpoch"], 0)
        self.assertEqual(d["runEpoch"], 0)
        self.assertFalse(d["legacyLockBusy"], "FSS4_UNMANAGED_WRITER must be ignored when FSS4_TEST_MODE=0")
        self.assertFalse(d["wsAvailable"], "FSS4_WS_AVAILABLE must be ignored when FSS4_TEST_MODE=0")
        sess_files = list((sb.txn / "sessions").glob("*.json"))
        self.assertEqual(len(sess_files), 1)
        sess_doc = json.loads(sess_files[0].read_text(encoding="utf-8"))
        self.assertGreater(sess_doc["createdAtEpoch"], 1700000000, "FSS4_NOW_EPOCH must be ignored when FSS4_TEST_MODE=0")

        # Directly verify fss4_br_verify_dns_3stage ignores FSS4_DNS_VERIFY_CMD when FSS4_TEST_MODE=0,
        # AND ignores symlinked FSS4_DNS_VERIFY_CMD even when FSS4_TEST_MODE=1!
        env_v0 = dict(sb.env, FSS4_TEST_MODE="0", FSS4_DNS_VERIFY_CMD=str(spy_verify))
        subprocess.run(
            sb.shell_prefix() + ["-c", f'. "{BRIDGE_SH}"; fss4_br_verify_dns_3stage 2 >/dev/null 2>&1 || true'],
            env=env_v0, capture_output=True, text=True, timeout=15,
        )
        self.assertFalse(spy_marker.exists(), "FSS4_DNS_VERIFY_CMD must never run when FSS4_TEST_MODE=0")

        sym_verify = sb.dir / "sym_verify.sh"
        sym_verify.symlink_to(spy_verify)
        env_vsym = dict(sb.env, FSS4_TEST_MODE="1", FSS4_DNS_VERIFY_CMD=str(sym_verify))
        subprocess.run(
            sb.shell_prefix() + ["-c", f'. "{BRIDGE_SH}"; fss4_br_verify_dns_3stage 2 >/dev/null 2>&1 || true'],
            env=env_vsym, capture_output=True, text=True, timeout=15,
        )
        self.assertFalse(spy_marker.exists(), "symlinked FSS4_DNS_VERIFY_CMD must be rejected")

        # websocket ignores FSS4_BRIDGE_SCRIPT when FSS4_TEST_MODE=0!
        ws_spy_marker = sb.dir / "ws_spy_ran"
        ws_spy = sb.dir / "ws_spy.sh"
        ws_spy.write_text(f'#!/bin/sh\necho ran > "{ws_spy_marker}"\n', encoding="utf-8")
        ws_spy.chmod(0o755)
        r_ws = sb.ws_call(
            ["fss4_rpc change.query", '{"sessionToken":"' + ("S" + "0" * 64) + '","envelope":{"v":1,"method":"change.query","kind":"request","data":{"requestId":"R1"}}}'],
            extra_env={"FSS4_TEST_MODE": "0", "FSS4_BRIDGE_SCRIPT": str(ws_spy)},
        )
        self.assertFalse(ws_spy_marker.exists(), "websocket must ignore FSS4_BRIDGE_SCRIPT when FSS4_TEST_MODE=0")
        self.assertEqual(extract_framed_json(r_ws.stdout)["data"]["code"], "TRANSPORT_UNAVAILABLE")

    def test_14_shared_lock_probe_and_node_subscribe_lock(self) -> None:
        self.assertIn("flock", BB_APPLETS)
        sb = self.make_sandbox("shared_lock")
        sub_lock = sb.legacy_lock_dir / "node_subscribe.lock"
        sub_lock.write_text("", encoding="utf-8")
        _, pr0 = sb.http_probe("931")
        tok0 = pr0["data"]["sessionToken"]
        pv0 = sb.ws_rpc("change.preview", tok0, make_preview_env(pr0["data"], "save", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))

        # Exclusive lock on node_subscribe.lock -> legacyLockBusy=true + confirm returns BUSY (legacy_lock)!
        ex_h = subprocess.Popen(
            ["sh", "-c", f'exec 8>"{sub_lock}"; "{self.flock_bin}" -x 8; echo READY; sleep 5'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        try:
            self.assertEqual(ex_h.stdout.readline().strip(), "READY")
            _, pr_sub = sb.http_probe("932")
            self.assertTrue(pr_sub["data"]["legacyLockBusy"])
            self.assertFalse(pr_sub["data"]["capabilities"]["opaqueHandle"])
            cf_busy = sb.ws_rpc("change.confirm", tok0, make_confirm_env(pv0["data"], "U_SUB_LOCK_BUSY"))
            self.assertEqual(cf_busy["kind"], "error")
            self.assertEqual(cf_busy["data"]["code"], "BUSY")
            self.assertEqual(cf_busy["data"]["path"], "legacy_lock")
            self.assertEqual(cf_busy["data"]["writes"], 0)
        finally:
            try:
                os.killpg(ex_h.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            ex_h.wait(timeout=5)
            ex_h.stdout.close()
            ex_h.stderr.close()

        # Shared lock on fancyss.lock MUST NOT conflict with read-only shared probe (flock -s -n)!
        fan_lock = sb.legacy_lock_dir / "fancyss.lock"
        fan_lock.write_text("", encoding="utf-8")
        sh_h = subprocess.Popen(
            ["sh", "-c", f'exec 8<"{fan_lock}"; "{self.flock_bin}" -s 8; echo READY; sleep 5'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        try:
            self.assertEqual(sh_h.stdout.readline().strip(), "READY")
            _, pr_sh = sb.http_probe("933")
            self.assertFalse(pr_sh["data"]["legacyLockBusy"], "shared flock -s -n must not conflict with shared reader")
            self.assertTrue(pr_sh["data"]["capabilities"]["opaqueHandle"])
        finally:
            try:
                os.killpg(sh_h.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            sh_h.wait(timeout=5)
            sh_h.stdout.close()
            sh_h.stderr.close()

    def test_15_fresh_router_service_status_external_drift_airport_and_epoch(self) -> None:
        sb = self.make_sandbox("fresh_drift")
        # 1) Fresh router starts with loadedRevision=None, loadedDns=None, and allows changes:[] apply!
        _, pr = sb.http_probe("941")
        self.assertIsNone(pr["data"]["loadedRevision"])
        self.assertIsNone(pr["data"]["loadedDns"])
        self.assertFalse(pr["data"]["externalDrift"])
        tok = pr["data"]["sessionToken"]

        # Airport-special SmartDNS override on plan "1" -> verifies smartdns daemon!
        pv_air = sb.ws_rpc("change.preview", tok, make_preview_env(pr["data"], "apply", []))
        self.assertEqual(pv_air["kind"], "response", pv_air)
        cf_air = sb.ws_rpc(
            "change.confirm", tok, make_confirm_env(pv_air["data"], "U_FRESH_APPLY_AIR"),
            extra_env={"FSS4_TEST_AIRPORT_SMARTDNS": "1"},
        )
        self.assertEqual(cf_air["kind"], "response", cf_air)
        self.assertEqual(cf_air["data"]["state"], "loaded")
        self.assertEqual(cf_air["data"]["loadedRevision"], 0)
        rt_air = json.loads((sb.txn / "dns-runtime.json").read_text(encoding="utf-8"))
        self.assertEqual(rt_air["daemon"], "smartdns")

        # 2) External legacy 3.6.10 DBus drift after loaded -> externalDrift=True, loadedRevision=None (never lies!)
        st = sb.read_dbus()
        st["ss_basic_dns_plan"] = "2"
        sb.write_dbus(st)
        _, pr_drift = sb.http_probe("942")
        self.assertTrue(pr_drift["data"]["externalDrift"])
        self.assertEqual(pr_drift["data"]["dnsBefore"], "2")
        self.assertEqual(pr_drift["data"]["loadedDns"], "1")
        self.assertIsNone(pr_drift["data"]["loadedRevision"])

        # 3) ss_basic_enable=1 + ss_basic_status=0 -> serviceEnabled=False + SERVICE_STOPPED on apply!
        st["ss_basic_status"] = "0"
        sb.write_dbus(st)
        _, pr_st0 = sb.http_probe("943")
        self.assertFalse(pr_st0["data"]["serviceEnabled"])
        tok_st0 = pr_st0["data"]["sessionToken"]
        pv_st0 = sb.ws_rpc("change.preview", tok_st0, make_preview_env(pr_st0["data"], "apply", []))
        cf_st0 = sb.ws_rpc("change.confirm", tok_st0, make_confirm_env(pv_st0["data"], "U_STATUS_ZERO"))
        self.assertEqual(cf_st0["kind"], "response", cf_st0)
        self.assertEqual(cf_st0["data"]["state"], "saved_only")
        self.assertEqual(cf_st0["data"]["failure"], {"code": "SERVICE_STOPPED", "path": "service"})

        # 4) Full 7-field in-lock epoch re-verification: capabilityDigest mutation -> CONFLICT (path: "epoch")!
        st["ss_basic_status"] = "1"
        sb.write_dbus(st)
        _, pr_ep = sb.http_probe("944")
        tok_ep = pr_ep["data"]["sessionToken"]
        pv_ep = sb.ws_rpc("change.preview", tok_ep, make_preview_env(pr_ep["data"], "save", [
            {"field": "ss_basic_dns_plan", "before": "2", "after": "1"},
        ]))
        rs_file = sb.txn / "real-state.json"
        rs_doc = json.loads(rs_file.read_text(encoding="utf-8"))
        rs_doc["capabilityDigest"] = "dns.plan-v2-mutated"
        rs_file.write_text(json.dumps(rs_doc), encoding="utf-8")
        cf_ep = sb.ws_rpc("change.confirm", tok_ep, make_confirm_env(pv_ep["data"], "U_CAP_DRIFT"))
        self.assertEqual(cf_ep["kind"], "error")
        self.assertEqual(cf_ep["data"]["code"], "CONFLICT")
        self.assertEqual(cf_ep["data"]["path"], "epoch")
        self.assertEqual(cf_ep["data"]["writes"], 0)

    def test_18_probe_and_original_query_reject_unpaired_dns_evidence(self) -> None:
        sb = self.make_sandbox("paired_readback")
        _, probe = sb.http_probe()
        token = probe["data"]["sessionToken"]
        plan = sb.ws_rpc("change.preview", token, make_preview_env(probe["data"], "apply", []))
        applied = sb.ws_rpc("change.confirm", token, make_confirm_env(plan["data"], "U_INITIAL"))
        self.assertEqual(applied["data"]["state"], "loaded")
        runtime = sb.txn / "dns-runtime.json"
        state = sb.txn / "real-state.json"
        old_rt, old_st = runtime.read_bytes(), state.read_bytes()
        _, original = sb.http_probe()
        self.assertEqual(original["data"]["loadedRevision"], 0)
        change = [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]
        save = sb.ws_rpc("change.preview", token, make_preview_env(original["data"], "save", change))
        for label, updates in (("wan", {}), ("udp", {"udpVerified": False}), ("tcp", {"tcpVerified": False}),
                               ("query", {"query": "failed"}), ("request", {"lastRequestId": "other"}),
                               ("revision", {"savedRevision": 1}), ("generation", {"runEpoch": 2}),
                               ("missing_runtime", {}), ("missing_state", {})):
            with self.subTest(label=label):
                extra = {"FSS4_WAN_EPOCH": "5"} if label == "wan" else {}
                runtime.write_text(json.dumps(dict(json.loads(old_rt), **updates)))
                if label == "missing_runtime":
                    runtime.unlink()
                if label == "missing_state":
                    state.unlink()
                _, observed = sb.http_probe(extra_env=extra)
                for key in ("loadedRevision", "loadedDns", "runtimeEvidence"):
                    self.assertIsNone(observed["data"][key], key)
                self.assertIsNone(observed["data"]["epoch"]["loadedRevision"])
                before = tree_bytes(sb.txn)
                _, query = sb.http_query("U_INITIAL", extra_env=extra)
                self.assertEqual(query["data"]["state"], "unknown")
                self.assertEqual(tree_bytes(sb.txn), before)
                if label == "tcp":
                    denied = sb.ws_rpc("change.confirm", token, make_confirm_env(save["data"], "U_STALE"))
                    self.assertEqual(denied["data"]["code"], "CONFLICT")
                    self.assertEqual(denied["data"]["writes"], 0)
                state.write_bytes(old_st)
                state.chmod(0o600)
        self.assertEqual(sb.dbus_set_calls(), [])
        self.assertEqual(len(sb.reload_calls()), 1)
        runtime.write_bytes(old_rt)
        runtime.chmod(0o600)
        # Save-only advances the state request ID, never the runtime generation.
        _, current = sb.http_probe()
        plan = sb.ws_rpc("change.preview", token, make_preview_env(current["data"], "save", change))
        saved = sb.ws_rpc("change.confirm", token, make_confirm_env(plan["data"], "U_SAVE"))
        self.assertEqual(saved["data"]["state"], "saved_only")
        _, current = sb.http_probe()
        d = current["data"]
        self.assertEqual((d["savedRevision"], d["loadedRevision"], d["loadedDns"]), (1, 0, "1"))
        self.assertEqual(d["runtimeEvidence"]["lastRequestId"], "U_INITIAL")
        self.assertEqual(sb.dbus_set_calls(), ["set ss_basic_dns_plan=2"])
        self.assertEqual(len(sb.reload_calls()), 1)
        self.assert_no_token_leaks(sb, token)

    def test_16_tombstoned_loaded_contradiction_and_rollback_state_failure(self) -> None:
        # 1) Tombstoned loaded replay after reboot/tamper MUST return unknown + reconcile (not stale cached loaded)!
        sb = self.make_sandbox("tomb_contradict")
        _, pr1 = sb.http_probe("951", extra_env={"FSS4_NOW_EPOCH": str(T0)})
        tok1 = pr1["data"]["sessionToken"]
        pv1 = sb.ws_rpc("change.preview", tok1, make_preview_env(pr1["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]), extra_env={"FSS4_NOW_EPOCH": str(T0)})
        cf1 = sb.ws_rpc("change.confirm", tok1, make_confirm_env(pv1["data"], "U_TOMB_1"), extra_env={
            "FSS4_NOW_EPOCH": str(T0), "FSS4_TXN_MAX_COMPLETED": "1",
        })
        self.assertEqual(cf1["data"]["state"], "loaded")

        # Second completed task compacts U_TOMB_1 into a tombstone (keeping targetDns).
        _, pr2 = sb.http_probe("952", extra_env={"FSS4_NOW_EPOCH": str(T0 + 5)})
        tok2 = pr2["data"]["sessionToken"]
        pv2 = sb.ws_rpc("change.preview", tok2, make_preview_env(pr2["data"], "save", [
            {"field": "ss_basic_dns_plan", "before": "2", "after": "1"},
        ]), extra_env={"FSS4_NOW_EPOCH": str(T0 + 5)})
        cf2 = sb.ws_rpc("change.confirm", tok2, make_confirm_env(pv2["data"], "U_TOMB_2"), extra_env={
            "FSS4_NOW_EPOCH": str(T0 + 5), "FSS4_TXN_MAX_COMPLETED": "1",
        })
        self.assertEqual(cf2["data"]["state"], "saved_only")
        t1_path = sb.txn / "tasks" / (hashlib.sha256(b"U_TOMB_1").hexdigest() + ".json")
        t1_doc = json.loads(t1_path.read_text(encoding="utf-8"))
        self.assertTrue(t1_doc["tombstone"])
        self.assertEqual(t1_doc["targetDns"], "2")

        # Same boot + consistent superseder -> idempotent replay returns original loaded receipt.
        rep_ok = sb.ws_rpc("change.confirm", tok2, make_confirm_env(pv1["data"], "U_TOMB_1"), extra_env={
            "FSS4_NOW_EPOCH": str(T0 + 6),
        })
        self.assertEqual(rep_ok["data"]["state"], "loaded")

        # After reboot -> tombstoned loaded replay MUST return unknown + reconcile (RUNTIME_PROOF_MISMATCH)!
        _, pr_reb = sb.http_probe("953", extra_env={"FSS4_BOOT_ID": "BOOT-REBOOT-TOMB", "FSS4_NOW_EPOCH": str(T0 + 10)})
        tok_reb = pr_reb["data"]["sessionToken"]
        rep_reb = sb.ws_rpc("change.confirm", tok_reb, make_confirm_env(pv1["data"], "U_TOMB_1"), extra_env={
            "FSS4_BOOT_ID": "BOOT-REBOOT-TOMB", "FSS4_NOW_EPOCH": str(T0 + 10),
        })
        self.assertEqual(rep_reb["kind"], "response", rep_reb)
        self.assertEqual(rep_reb["data"]["state"], "unknown")
        self.assertIsNone(rep_reb["data"]["loadedRevision"])
        self.assertEqual(rep_reb["data"]["nextAction"], "reconcile")
        self.assertEqual(rep_reb["data"]["failure"]["code"], "RUNTIME_PROOF_MISMATCH")

        # 2) Rollback real-state.json persistence failure MUST fail closed to unknown + reconcile (never silent old_running)!
        sb_rs = self.make_sandbox("rb_state_fail")
        _, prb0 = sb_rs.http_probe("961")
        tokb0 = prb0["data"]["sessionToken"]
        pvb0 = sb_rs.ws_rpc("change.preview", tokb0, make_preview_env(prb0["data"], "apply", []))
        self.assertEqual(sb_rs.ws_rpc("change.confirm", tokb0, make_confirm_env(pvb0["data"], "U_RS_BASE"))["data"]["state"], "loaded")

        _, prb1 = sb_rs.http_probe("962")
        tokb1 = prb1["data"]["sessionToken"]
        pvb1 = sb_rs.ws_rpc("change.preview", tokb1, make_preview_env(prb1["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))
        cfb1 = sb_rs.ws_rpc(
            "change.confirm", tokb1, make_confirm_env(pvb1["data"], "U_RS_FAIL"),
            extra_env={"FSS4_TEST_FAIL_RELOAD_PLANS": "2", "FSS4_TEST_BLOCK_REAL_STATE_ON_PLAN": "2"},
        )
        self.assertEqual(cfb1["kind"], "response", cfb1)
        self.assertEqual(cfb1["data"]["state"], "unknown", cfb1)
        self.assertIsNone(cfb1["data"]["loadedRevision"])
        self.assertEqual(cfb1["data"]["guardState"], "unknown")
        self.assertEqual(cfb1["data"]["nextAction"], "reconcile")
        self.assertEqual(cfb1["data"]["failure"]["code"], "STATE_WRITE_FAILED")

    def _trigger_active_guard(self, sb: BridgeSandbox, rid_base: str = "U_GBASE", rid_fail: str = "U_GFAIL") -> str:
        _, pr0 = sb.http_probe("970")
        tok0 = pr0["data"]["sessionToken"]
        pv0 = sb.ws_rpc("change.preview", tok0, make_preview_env(pr0["data"], "apply", []))
        cf0 = sb.ws_rpc("change.confirm", tok0, make_confirm_env(pv0["data"], rid_base))
        self.assertEqual(cf0["data"]["state"], "loaded", cf0)

        _, pr1 = sb.http_probe("971")
        tok1 = pr1["data"]["sessionToken"]
        pv1 = sb.ws_rpc("change.preview", tok1, make_preview_env(pr1["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))
        cf1 = sb.ws_rpc(
            "change.confirm", tok1, make_confirm_env(pv1["data"], rid_fail),
            extra_env={"FSS4_TEST_FAIL_UDP_PLANS": "1,2"},
        )
        self.assertEqual(cf1["data"]["state"], "protected", cf1)
        self.assertTrue((sb.txn / "guard.json").is_file())
        return tok1

    def test_19_change_reconcile_healthy_failclosed_stopped_and_busy(self) -> None:
        # 1) Live broken DNS -> FAILS CLOSED: guard.json + blocking task remain untouched!
        sb = self.make_sandbox("reconcile_live")
        tok = self._trigger_active_guard(sb, "U_REC_BASE", "U_REC_GUARD")
        guard_before = (sb.txn / "guard.json").read_bytes()
        task_h = hashlib.sha256(b"U_REC_GUARD").hexdigest()
        task_path = sb.txn / "tasks" / f"{task_h}.json"
        task_before = task_path.read_bytes()

        # DNS daemon on plan "1" is currently broken (udp_ok=False) after failed rollback.
        for label, dns_kwargs, exp_path, exp_obs in [
            ("udp_broken", {"udp_ok": False, "tcp_ok": True, "query_ok": True}, "udp", "DNS_UDP_FAILED"),
            ("tcp_broken", {"udp_ok": True, "tcp_ok": False, "query_ok": True}, "tcp", "DNS_TCP_FAILED"),
            ("query_broken", {"udp_ok": True, "tcp_ok": True, "query_ok": False}, "query", "DNS_QUERY_FAILED"),
        ]:
            with self.subTest(label=label):
                sb.write_dns_daemon("1", 7913, **dns_kwargs)
                bad_rec = sb.ws_rpc("change.reconcile", tok, make_reconcile_env(f"U_REC_FAIL_{label}", "manual_check"))
                self.assertEqual(bad_rec["kind"], "error", bad_rec)
                self.assertEqual(bad_rec["data"]["code"], "RECONCILE_VERIFICATION_FAILED")
                self.assertEqual(bad_rec["data"]["path"], exp_path)
                self.assertEqual(bad_rec["data"]["retry"], "repair")
                self.assertEqual(bad_rec["data"]["observed"], exp_obs)
                self.assertEqual(bad_rec["data"]["writes"], 0)
                self.assertEqual((sb.txn / "guard.json").read_bytes(), guard_before, "guard.json must remain intact on failed verify")
                self.assertEqual(task_path.read_bytes(), task_before, "blocking task must remain untouched on failed verify")

        # 2) Legacy lock busy -> BUSY (writes: 0), guard.json untouched!
        sb.write_dns_daemon("1", 7913, udp_ok=True, tcp_ok=True, query_ok=True)
        leg_lock = sb.legacy_lock_dir / "fancyss.lock"
        leg_lock.write_text("", encoding="utf-8")
        leg_h = subprocess.Popen(
            ["sh", "-c", f'exec 8>"{leg_lock}"; "{self.flock_bin}" -x 8; echo READY; sleep 5'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        try:
            self.assertEqual(leg_h.stdout.readline().strip(), "READY")
            busy_rec = sb.ws_rpc("change.reconcile", tok, make_reconcile_env("U_REC_BUSY", "operator_reconcile"))
            self.assertEqual(busy_rec["kind"], "error", busy_rec)
            self.assertEqual(busy_rec["data"]["code"], "BUSY")
            self.assertEqual(busy_rec["data"]["path"], "legacy_lock")
            self.assertEqual(busy_rec["data"]["writes"], 0)
            self.assertTrue((sb.txn / "guard.json").is_file())
        finally:
            try:
                os.killpg(leg_h.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            leg_h.wait(timeout=5)
            leg_h.stdout.close()
            leg_h.stderr.close()

        # 3) Envelope validation (duplicate key, extra key, invalid reason) -> writes: 0
        dup_frame = '{"sessionToken":"' + tok + '","envelope":{"v":1,"method":"change.reconcile","kind":"request","data":{"requestId":"U_DUP","requestId":"U_DUP","reason":"ok"}}}'
        r_dup = sb.ws_call(["fss4_rpc change.reconcile", dup_frame])
        self.assertEqual(extract_framed_json(r_dup.stdout)["data"]["code"], "INVALID_REQUEST")
        bad_reason = sb.ws_rpc("change.reconcile", tok, make_reconcile_env("U_BAD_RSN", "$(evil)"))
        self.assertEqual(bad_reason["kind"], "error")
        self.assertEqual(bad_reason["data"]["code"], "INVALID_INPUT")
        self.assertEqual(bad_reason["data"]["writes"], 0)

        # 4) Live healthy DNS -> clears guard.json, archives blocking task (keeps history!), restores loadedRevision & runEpoch!
        dbus_before = list(sb.dbus_set_calls())
        ok_rec = sb.ws_rpc("change.reconcile", tok, make_reconcile_env("U_REC_OK_1", "operator_reconcile"))
        self.assertEqual(ok_rec["kind"], "response", ok_rec)
        rd = ok_rec["data"]
        self.assertEqual(rd["requestId"], "U_REC_OK_1")
        self.assertTrue(rd["reconciled"])
        self.assertEqual(rd["guardState"], "unchanged")
        self.assertEqual(rd["savedRevision"], 2)
        self.assertEqual(rd["loadedRevision"], 2)
        self.assertEqual(rd["runEpoch"], 2)
        self.assertEqual(rd["bootId"], "BOOT-TEST-1")
        self.assertEqual(rd["wanEpoch"], 4)
        self.assertEqual(rd["dnsPlan"], "1")
        self.assertTrue(rd["serviceEnabled"])
        self.assertEqual(rd["clearedTasks"], ["U_REC_GUARD"])
        self.assertEqual(rd["writes"], 0)
        self.assertFalse((sb.txn / "guard.json").exists())
        self.assertFalse((sb.txn / "inflight.json").exists())
        self.assertEqual(sb.dbus_set_calls(), dbus_before, "reconcile must not mutate DBus")

        # Historical task preserved and marked reconciled; query still returns honest historical protected receipt!
        archived = json.loads(task_path.read_text(encoding="utf-8"))
        self.assertTrue(archived["terminal"])
        self.assertEqual(archived["stage"], "reconciled")
        self.assertEqual(archived["reconciledBy"], "U_REC_OK_1")
        self.assertEqual(archived["receipt"]["state"], "protected")
        _, q_hist = sb.http_query("U_REC_GUARD", "972")
        self.assertEqual(q_hist["kind"], "response")
        self.assertEqual(q_hist["data"]["state"], "protected")

        # dns-runtime.json & real-state.json verified and probe now reports loadedRevision == savedRevision!
        rt = json.loads((sb.txn / "dns-runtime.json").read_text(encoding="utf-8"))
        self.assertEqual(rt["source"], "real_dns_executor")
        self.assertEqual(rt["lastRequestId"], "U_REC_OK_1")
        self.assertEqual(rt["loadedRevision"], 2)
        self.assertEqual(rt["runEpoch"], 2)
        _, pr_after = sb.http_probe("973")
        self.assertEqual(pr_after["data"]["guardState"], "unchanged")
        self.assertEqual(pr_after["data"]["savedRevision"], 2)
        self.assertEqual(pr_after["data"]["loadedRevision"], 2)
        self.assertEqual(pr_after["data"]["loadedDns"], "1")

        # Subsequent real DNS change.confirm is unblocked and succeeds!
        tok_after = pr_after["data"]["sessionToken"]
        pv_next = sb.ws_rpc("change.preview", tok_after, make_preview_env(pr_after["data"], "apply", [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ]))
        cf_next = sb.ws_rpc("change.confirm", tok_after, make_confirm_env(pv_next["data"], "U_AFTER_REC"))
        self.assertEqual(cf_next["kind"], "response", cf_next)
        self.assertEqual(cf_next["data"]["state"], "loaded")
        self.assertEqual(cf_next["data"]["savedRevision"], 3)
        self.assertEqual(cf_next["data"]["loadedRevision"], 3)
        self.assert_no_token_leaks(sb, tok_after)

        # 5) Stopped service -> clears guard.json, removes stale dns-runtime.json, keeps loadedRevision: null!
        sb_stop = self.make_sandbox("reconcile_stopped")
        tok_s = self._trigger_active_guard(sb_stop, "U_STOP_BASE", "U_STOP_GUARD")
        self.assertTrue((sb_stop.txn / "dns-runtime.json").is_file())
        st = sb_stop.read_dbus()
        st["ss_basic_enable"] = "0"
        sb_stop.write_dbus(st)
        sb_stop.write_dns_daemon("1", 7913, udp_ok=False, tcp_ok=False, query_ok=False)

        rec_stop = sb_stop.ws_rpc("change.reconcile", tok_s, make_reconcile_env("U_REC_STOP_1", "service_stopped"))
        self.assertEqual(rec_stop["kind"], "response", rec_stop)
        sd = rec_stop["data"]
        self.assertTrue(sd["reconciled"])
        self.assertEqual(sd["guardState"], "unchanged")
        self.assertIsNone(sd["loadedRevision"], "stopped service must never fabricate loadedRevision")
        self.assertFalse(sd["serviceEnabled"])
        self.assertEqual(sd["clearedTasks"], ["U_STOP_GUARD"])
        self.assertEqual(sd["writes"], 0)
        self.assertFalse((sb_stop.txn / "guard.json").exists())
        self.assertFalse((sb_stop.txn / "dns-runtime.json").exists(), "stale dns-runtime.json must be removed when stopped")
        rs_stop = json.loads((sb_stop.txn / "real-state.json").read_text(encoding="utf-8"))
        self.assertIsNone(rs_stop["loadedRevision"])
        self.assertIsNone(rs_stop["loadedDns"])
        self.assertEqual(rs_stop["lastObservedDns"], "1")
        _, pr_stop = sb_stop.http_probe("974")
        self.assertEqual(pr_stop["data"]["guardState"], "unchanged")
        self.assertIsNone(pr_stop["data"]["loadedRevision"])
        self.assertIsNone(pr_stop["data"]["runtimeEvidence"])
        self.assert_no_token_leaks(sb_stop, tok_s)

        # 6) Corrupt / symlink task file -> change.reconcile MUST FAIL CLOSED (STORAGE_READ_ERROR, writes: 0)
        #    BEFORE modifying guard.json, dns-runtime.json, real-state.json, or any task file!
        for c_label in ("corrupt_json", "non_object_json", "dangling_symlink"):
            with self.subTest(corrupt_task=c_label):
                sb_c = self.make_sandbox(f"reconcile_{c_label}")
                tok_c = self._trigger_active_guard(sb_c, f"U_CB_{c_label}", f"U_CF_{c_label}")
                sb_c.write_dns_daemon("1", 7913, udp_ok=True, tcp_ok=True, query_ok=True)
                bad_tf = sb_c.txn / "tasks" / "zz_corrupt.json"
                if c_label == "corrupt_json":
                    bad_tf.write_text("{not valid json", encoding="utf-8")
                    bad_tf.chmod(0o600)
                elif c_label == "non_object_json":
                    bad_tf.write_text("[1,2,3]\n", encoding="utf-8")
                    bad_tf.chmod(0o600)
                else:
                    bad_tf.symlink_to(sb_c.dir / "nonexistent_target.json")
                guard_snap = (sb_c.txn / "guard.json").read_bytes()
                rs_snap = (sb_c.txn / "real-state.json").read_bytes()
                rt_snap = (sb_c.txn / "dns-runtime.json").read_bytes()
                blk_h = hashlib.sha256(f"U_CF_{c_label}".encode("utf-8")).hexdigest()
                blk_snap = (sb_c.txn / "tasks" / f"{blk_h}.json").read_bytes()

                res_c = sb_c.ws_rpc("change.reconcile", tok_c, make_reconcile_env(f"U_REC_CORRUPT_{c_label}", "operator_reconcile"))
                self.assertEqual(res_c["kind"], "error", res_c)
                self.assertEqual(res_c["data"]["code"], "STORAGE_READ_ERROR")
                self.assertEqual(res_c["data"]["path"], "tasks")
                self.assertEqual(res_c["data"]["writes"], 0)
                self.assertEqual((sb_c.txn / "guard.json").read_bytes(), guard_snap, "guard.json untouched")
                self.assertEqual((sb_c.txn / "real-state.json").read_bytes(), rs_snap, "real-state.json untouched")
                self.assertEqual((sb_c.txn / "dns-runtime.json").read_bytes(), rt_snap, "dns-runtime.json untouched")
                self.assertEqual((sb_c.txn / "tasks" / f"{blk_h}.json").read_bytes(), blk_snap, "blocking task untouched")

    def test_20_failover_save_schema2_schema1_validation_d4_guard_busy_and_compensation(self) -> None:
        sb = self.make_sandbox("failover_s2")
        node_secret = "WG-SuperSecretKey-99887766=="
        wg_v4_custom = json.dumps({"outbounds": [{"protocol": "wireguard", "settings": {"secretKey": node_secret, "address": ["10.7.0.2/32"]}}]})
        wg_dual_custom = json.dumps({"outbounds": [{"protocol": "wireguard", "settings": {"secretKey": node_secret, "address": ["10.7.0.2/32", "fd00::2/128"]}}]})
        masque_warp_v4_custom = json.dumps({"outbound": {"protocol": "masque", "streamSettings": {"masqueSettings": {"warp": {"privateKey": node_secret, "address": ["172.16.0.2/32"]}}}}})
        sb.write_dbus({
            "ss_basic_dns_plan": "1",
            "ss_basic_enable": "1",
            "ss_basic_status": "1",
            "ss_basic_dns_serverx": "0",
            "fss_data_schema": "2",
            "fss_node_current": "1",
            "fss_node_1": encode_s2_node({"type": "4", "name": "SysNode", "_identity": "id-sys-1", "password": "SysSecretPassword11"}),
            "fss_node_2": encode_s2_node({"type": "4", "name": "BackupNode", "_source": "subscribe", "_identity": "id-node-2", "password": node_secret}),
            "fss_node_3": encode_s2_node({"type": "7", "name": "LiteBlockedHy2"}),
            "fss_node_4": encode_s2_node({"type": "10", "l3_proto": "wireguard", "wg_local_addr": "10.0.0.2/32", "wg_secret_key": node_secret}),
            "fss_node_5": encode_s2_node({"_identity": "u-node-5", "type": "10", "l3_proto": "wireguard", "wg_local_addr": "10.0.0.2/32,fd00::2/128", "wg_secret_key": node_secret}),
            "fss_node_6": encode_s2_node({"type": "10", "l3_proto": "masque", "masque_mode": "warp", "masque_local_addr": "172.16.0.2/32"}),
            "fss_node_7": encode_s2_node({"type": "10", "l3_proto": "masque", "masque_mode": "standard", "masque_ip_stack": "v4only"}),
            "fss_node_8": encode_s2_node({"_identity": "u-node-8", "type": "10", "l3_proto": "masque", "masque_mode": "standard", "masque_ip_stack": "dual"}),
            "fss_node_9": encode_s2_node({"type": "4", "name": "CustomXrayWgV4", "xray_use_json": "1", "xray_json": base64.b64encode(wg_v4_custom.encode("utf-8")).decode("ascii")}),
            "fss_node_10": encode_s2_node({"_identity": "u-node-10", "type": "4", "name": "CustomXrayWgDual", "xray_use_json": "1", "xray_json": base64.b64encode(wg_dual_custom.encode("utf-8")).decode("ascii")}),
            "fss_node_11": encode_s2_node({"type": "3", "name": "CustomV2MasqueWarpV4", "v2ray_use_json": "1", "v2ray_json": base64.b64encode(masque_warp_v4_custom.encode("utf-8")).decode("ascii")}),
            "fss_failover_node_identity": "legacy-stale-id",
            "ss_failover_enable": "0",
            "ss_basic_interval": "2",
            "ss_basic_proxy_ipv6": "1",
            "ss_basic_proxy_ipv6_outbound": "follow",
        })
        _, pr = sb.http_probe("980")
        tok = pr["data"]["sessionToken"]

        # 1) Schema 2 atomic write (exact ASP values: s3_2=500, s4_1=0, ss_basic_interval=1..5)
        #    + dbus remove on empty fss_failover_node_identity + durable recovery point + change.query receipt!
        s2_fields = {
            "ss_failover_enable": "1",
            "ss_failover_c1": "1",
            "ss_failover_c2": "0",
            "ss_failover_c3": "1",
            "ss_failover_s1": "5",
            "ss_failover_s2_1": "10",
            "ss_failover_s2_2": "60",
            "ss_failover_s3_1": "15",
            "ss_failover_s3_2": "500",
            "ss_failover_s4_1": "0",
            "ss_failover_s4_2": "3",
            "ss_failover_s5": "2000",
            "ss_basic_interval": "5",
            "fss_node_failover_backup": "2",
            "fss_node_failover_identity": "sub:id-node-2",
            "fss_failover_node_identity": "",
        }
        before_save = sb.read_dbus()
        for idx, key in enumerate(("fss_node_current", "ss_basic_proxy_ipv6",
                                   "ss_basic_proxy_ipv6_outbound", "ss_basic_pkg_type", "fss_node_2")):
            flag = "FSS4_TEST_BAD_GET" if key == "fss_node_2" else "FSS4_TEST_BAD_LIST"
            denied = sb.ws_rpc("failover.save", tok, make_failover_save_env(
                f"U_FO_READ_{idx}", 2, s2_fields, backup_uid="sub:id-node-2"), extra_env={flag: key})
            self.assertEqual(denied["data"]["code"], "STORAGE_READ_ERROR", (key, denied))
            self.assertEqual(denied["data"]["writes"], 0)
        sb.write_dbus(dict(before_save, fss_node_current=""))
        denied = sb.ws_rpc("failover.save", tok, make_failover_save_env(
            "U_FO_NO_CURRENT", 2, s2_fields, backup_uid="sub:id-node-2"))
        self.assertEqual(denied["data"]["code"], "INVALID_BACKUP", denied)
        sb.write_dbus(before_save)
        self.assertEqual(sb.dbus_set_calls(), [])
        # Unified mode monitors the unmatched destination, not fss_node_current.
        for reason, target, identity in (("self", "2", "id-node-2"), ("direct", "DIRECT", ""), ("reused", "1", "stale"), ("front", "1", "id-sys-1")):
            sb.write_dbus({**before_save, "ss_basic_mode": "7", "ss_basic_shunt_unified": "1",
                           "ss_basic_shunt_default_node": target, "ss_basic_shunt_default_node_identity": identity,
                           "ss_basic_shunt_default_dialer_node": "2" if reason == "front" else "",
                           "ss_basic_shunt_default_dialer_node_identity": "id-node-2" if reason == "front" else "",
                           "fss_node_1": encode_s2_node({"type": "4", "_id": 1, "_schema": 2, "_identity": "id-sys-1"}),
                           "fss_node_order": "1,2"})
            denied = sb.ws_rpc("failover.save", tok, make_failover_save_env(
                "U_FO_UNIFIED_" + reason, 2, s2_fields, backup_uid="sub:id-node-2"))
            self.assertEqual(denied["data"]["code"], "INVALID_BACKUP", denied)
            self.assertEqual(sb.dbus_set_calls(), [])
        sb.write_dbus(before_save)
        r_s2 = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_S2_1", 2, s2_fields, backup_uid="sub:id-node-2"))
        self.assertEqual(r_s2["kind"], "response", r_s2)
        d_s2 = r_s2["data"]
        self.assertEqual(d_s2["requestId"], "U_FO_S2_1")
        self.assertEqual(d_s2["schema"], 2)
        self.assertEqual(d_s2["backupUid"], "sub:id-node-2")
        self.assertTrue(d_s2["readbackVerified"])
        self.assertEqual(d_s2["writes"], len(s2_fields))
        self.assertEqual(d_s2["appliedKeys"], sorted(s2_fields.keys()))
        cur_db = sb.read_dbus()
        for k, v in s2_fields.items():
            if v == "":
                self.assertNotIn(k, cur_db, f"empty write for {k} must use dbus remove")
            else:
                self.assertEqual(cur_db[k], v, f"DBus key {k} mismatch")
        self.assertEqual(sb.reload_calls(), [], "failover.save must never trigger DNS/proxy reload")
        self.assertNotIn(node_secret, sb.jq_argv_log.read_text(encoding="utf-8"), "node secret must never enter jq argv")
        self.assertNotIn(node_secret, json.dumps(r_s2), "node secret must never appear in receipt")

        # Durable 0600 failover recovery file exists and contains prior existence/values (zero secrets).
        rid1_h = hashlib.sha256(b"U_FO_S2_1").hexdigest()
        fo_rec_p = sb.txn / "recovery" / f"failover-{rid1_h}.json"
        self.assertTrue(fo_rec_p.is_file())
        self.assertEqual(stat.S_IMODE(fo_rec_p.stat().st_mode), 0o600)
        fo_rec_doc = json.loads(fo_rec_p.read_text(encoding="utf-8"))
        self.assertTrue(fo_rec_doc["verified"])
        self.assertEqual(fo_rec_doc["requestId"], "U_FO_S2_1")
        self.assertNotIn(node_secret, fo_rec_p.read_text(encoding="utf-8"))

        # Persisted failover task receipt is queryable via HTTP /_api/ change.query AND idempotent replay works!
        _, q_fo = sb.http_query("U_FO_S2_1", "981")
        self.assertEqual(q_fo["kind"], "response", q_fo)
        self.assertEqual(q_fo["data"]["state"], "saved_only")
        self.assertEqual(q_fo["data"]["components"], {"failover": "verified"})
        dbus_log_before_replay = sb.dbus_log.read_text(encoding="utf-8")
        r_s2_replay = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_S2_1", 2, s2_fields, backup_uid="sub:id-node-2"))
        self.assertEqual(r_s2_replay, r_s2)
        self.assertEqual(sb.dbus_log.read_text(encoding="utf-8"), dbus_log_before_replay, "idempotent replay must do zero DBus writes")
        # Different payload with same requestId -> ID_REUSED!
        r_s2_reused = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_S2_1", 2, {"ss_failover_enable": "0"}))
        self.assertEqual(r_s2_reused["kind"], "error")
        self.assertEqual(r_s2_reused["data"]["code"], "ID_REUSED")
        self.assertEqual(r_s2_reused["data"]["writes"], 0)

        # Identity-without-locator bypass rejected on Schema 2 -> INVALID_INPUT (writes: 0)
        r_s2_orphan = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_S2_ORPHAN_ID", 2, {"fss_node_failover_identity": "forged-id"}, backup_uid="forged-id"))
        self.assertEqual(r_s2_orphan["kind"], "error", r_s2_orphan)
        self.assertEqual(r_s2_orphan["data"]["code"], "INVALID_INPUT")
        self.assertEqual(r_s2_orphan["data"]["writes"], 0)
        # 2) Disallowed keys + Schema 2 cross-schema key isolation -> SCOPE_DENIED (writes: 0)
        dbus_before = dict(sb.read_dbus())
        for bad_k in ("ss_basic_dns_plan", "ssconf_basic_node", "fss_node_current", "ss_basic_password", "ss_failover_s4_3", "ss_failover_node_identity"):
            res_badk = sb.ws_rpc("failover.save", tok, make_failover_save_env(f"U_FO_BADK_{bad_k}", 2, {bad_k: "1"}))
            self.assertEqual(res_badk["kind"], "error", bad_k)
            self.assertEqual(res_badk["data"]["code"], "SCOPE_DENIED", bad_k)
            self.assertEqual(res_badk["data"]["writes"], 0)
        # Non-empty legacy mirror fss_failover_node_identity under Schema 2 -> INVALID_INPUT (writes: 0)
        res_nonempty_legacy = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_LEG_S2", 2, {"fss_failover_node_identity": "some-id"}))
        self.assertEqual(res_nonempty_legacy["kind"], "error")
        self.assertEqual(res_nonempty_legacy["data"]["code"], "INVALID_INPUT")
        self.assertEqual(res_nonempty_legacy["data"]["writes"], 0)
        # Live DBus schema mismatch (request schema=1 on live schema=2 router) -> CONFLICT (path: "schema", writes: 0)
        res_sc_mis = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_SC_MIS", 1, {"ss_failover_enable": "1"}))
        self.assertEqual(res_sc_mis["kind"], "error")
        self.assertEqual(res_sc_mis["data"]["code"], "CONFLICT")
        self.assertEqual(res_sc_mis["data"]["path"], "schema")
        self.assertEqual(res_sc_mis["data"]["writes"], 0)
        self.assertEqual(sb.read_dbus(), dbus_before)

        # 3) Exact ASP value validation + backupUid consistency + duplicate keys -> INVALID_INPUT / INVALID_REQUEST (writes: 0)
        bad_val_cases = [
            ("empty_fields", {}, None),
            ("bad_enable", {"ss_failover_enable": "2"}, None),
            ("bad_s1_zero", {"ss_failover_s1": "0"}, None),
            ("bad_s1_high", {"ss_failover_s1": "61"}, None),
            ("bad_s2_2_high", {"ss_failover_s2_2": "61"}, None),
            ("bad_s3_2_low", {"ss_failover_s3_2": "99"}, None),
            ("bad_s3_2_high", {"ss_failover_s3_2": "10001"}, None),
            ("bad_s4_1_three", {"ss_failover_s4_1": "3"}, None),
            ("bad_s5", {"ss_failover_s5": "5000"}, None),
            ("bad_interval_6", {"ss_basic_interval": "6"}, None),
            ("bad_interval_30", {"ss_basic_interval": "30"}, None),
            ("bad_backup_loc", {"fss_node_failover_backup": "0"}, "u-0"),
            ("bad_identity", {"fss_node_failover_identity": "../evil"}, None),
            ("clear_bk_with_uid", {"fss_node_failover_backup": ""}, "u-stale"),
            ("clear_bk_with_nonempty_id", {"fss_node_failover_backup": "", "fss_node_failover_identity": "u-stale"}, None),
            ("set_bk_without_uid", {"fss_node_failover_backup": "2"}, None),
            ("set_bk_mismatched_field_id", {"fss_node_failover_backup": "2", "fss_node_failover_identity": "u-other"}, "sub:id-node-2"),
        ]
        for label, fdict, buid in bad_val_cases:
            with self.subTest(bad_val=label):
                res_bv = sb.ws_rpc("failover.save", tok, make_failover_save_env(f"U_FO_BV_{label}", 2, fdict, backup_uid=buid))
                self.assertEqual(res_bv["kind"], "error", res_bv)
                self.assertEqual(res_bv["data"]["code"], "INVALID_INPUT")
                self.assertEqual(res_bv["data"]["writes"], 0)
        dup_fo = '{"sessionToken":"' + tok + '","envelope":{"v":1,"method":"failover.save","kind":"request","data":{"requestId":"U_FO_DUP","schema":2,"backupUid":null,"fields":{"ss_failover_enable":"1","ss_failover_enable":"0"}}}}'
        r_dup_fo = sb.ws_call(["fss4_rpc failover.save", dup_fo])
        self.assertEqual(extract_framed_json(r_dup_fo.stdout)["data"]["code"], "INVALID_REQUEST")

        # 3b) Stored node _identity mismatch -> IDENTITY_MISMATCH (writes: 0)!
        r_id_mis = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_ID_MIS", 2, {
            "fss_node_failover_backup": "2",
            "fss_node_failover_identity": "wrong-identity",
        }, backup_uid="wrong-identity"))
        self.assertEqual(r_id_mis["kind"], "error", r_id_mis)
        self.assertEqual(r_id_mis["data"]["code"], "IDENTITY_MISMATCH")
        self.assertEqual(r_id_mis["data"]["path"], "backupUid")
        self.assertEqual(r_id_mis["data"]["writes"], 0)

        # A matching suffix from another subscription is not a matching UID.
        for loc, uid in (("2", "other:id-node-2"), ("2", "id-node-2"), ("12", "local:loc12")):
            current = sb.read_dbus()
            current["fss_node_12"] = encode_s2_node({"type": "4", "name": "NoIdentity"})
            sb.write_dbus(current)
            result = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_SRC_" + uid, 2, {
                "fss_node_failover_backup": loc, "fss_node_failover_identity": uid,
            }, backup_uid=uid))
            self.assertEqual(result["data"]["code"], "IDENTITY_MISMATCH", result)
            self.assertEqual(sb.read_dbus(), current)
        sb.write_dbus(dbus_before)
        for loc, uid in (("2", "sub:id-node-2"), ("", None)):
            partial = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_PART_" + loc, 2,
                                {"fss_node_failover_backup": loc}, backup_uid=uid))
            self.assertEqual(partial["data"]["code"], "INVALID_INPUT", partial)
            self.assertEqual(sb.read_dbus(), dbus_before)

        # 4) Self-backup & missing node -> INVALID_BACKUP (writes: 0)
        r_self = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_SELF", 2, {"fss_node_failover_backup": "1"}, backup_uid="id-sys-1"))
        self.assertEqual(r_self["kind"], "error")
        self.assertEqual(r_self["data"]["code"], "INVALID_BACKUP")
        self.assertEqual(r_self["data"]["path"], "backup")
        self.assertEqual(r_self["data"]["writes"], 0)

        r_miss = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_MISS", 2, {"fss_node_failover_backup": "99"}, backup_uid="u-node-99"))
        self.assertEqual(r_miss["kind"], "error")
        self.assertEqual(r_miss["data"]["code"], "INVALID_BACKUP")
        self.assertEqual(r_miss["data"]["writes"], 0)

        # 5) Lite incompatible node type (type=7 under FSS4_EDITION=lite) -> INCOMPATIBLE (writes: 0)
        r_lite = sb.ws_rpc(
            "failover.save", tok,
            make_failover_save_env("U_FO_LITE", 2, {"fss_node_failover_backup": "3"}, backup_uid="u-node-3"),
            extra_env={"FSS4_EDITION": "lite"},
        )
        self.assertEqual(r_lite["kind"], "error", r_lite)
        self.assertEqual(r_lite["data"]["code"], "INCOMPATIBLE")
        self.assertEqual(r_lite["data"]["writes"], 0)

        # 6) D4 IPv4-only L3 (type=10 native AND type=3/4 custom JSON!) under proxy_ipv6=1 + follow -> L3_NO_V6_LOCAL_ADDR!
        for loc, label in (
            ("4", "wg_v4only"),
            ("6", "masque_warp_v4only"),
            ("7", "masque_std_v4only"),
            ("9", "type4_custom_wg_v4only"),
            ("11", "type3_custom_masque_warp_v4only"),
        ):
            with self.subTest(d4=label):
                r_d4 = sb.ws_rpc("failover.save", tok, make_failover_save_env(f"U_FO_D4_{label}", 2, {
                    "fss_node_failover_backup": loc,
                    "fss_node_failover_identity": f"u-node-{loc}",
                }, backup_uid=f"u-node-{loc}"))
                self.assertEqual(r_d4["kind"], "error", r_d4)
                self.assertEqual(r_d4["data"]["code"], "L3_NO_V6_LOCAL_ADDR")
                self.assertEqual(r_d4["data"]["writes"], 0)
        # Dual-stack WireGuard (loc=5), MASQUE standard dual (loc=8), and type=4 custom dual WG (loc=10) succeed!
        for loc in ("5", "8", "10"):
            r_ok_l3 = sb.ws_rpc("failover.save", tok, make_failover_save_env(f"U_FO_L3OK_{loc}", 2, {
                "fss_node_failover_backup": loc,
                "fss_node_failover_identity": f"u-node-{loc}",
            }, backup_uid=f"u-node-{loc}"))
            self.assertEqual(r_ok_l3["kind"], "response", r_ok_l3)
            self.assertEqual(r_ok_l3["data"]["writes"], 2)
        self.assertNotIn(node_secret, sb.jq_argv_log.read_text(encoding="utf-8"), "custom JSON secret must never enter jq argv")

        # 7) Reverse compensation restores BOTH prior values AND unsets previously unset keys via `dbus remove`!
        st_comp = sb.read_dbus()
        st_comp.pop("ss_failover_s1", None)
        sb.write_dbus(st_comp)
        pre_comp = dict(sb.read_dbus())
        self.assertNotIn("ss_failover_s1", pre_comp)
        comp_fields = {
            "fss_node_failover_backup": "2",
            "fss_node_failover_identity": "sub:id-node-2",
            "ss_basic_interval": "3",
            "ss_failover_enable": "0",
            "ss_failover_s1": "12",
        }
        r_wfail = sb.ws_rpc(
            "failover.save", tok,
            make_failover_save_env("U_FO_WFAIL", 2, comp_fields, backup_uid="sub:id-node-2"),
            extra_env={"FSS4_TEST_FAIL_DBUS_SET_KEY": "ss_failover_s1"},
        )
        self.assertEqual(r_wfail["kind"], "error", r_wfail)
        self.assertEqual(r_wfail["data"]["code"], "DBUS_WRITE_FAILED")
        self.assertEqual(r_wfail["data"]["observed"], "compensated")
        self.assertEqual(r_wfail["data"]["writes"], 0)
        self.assertEqual(sb.read_dbus(), pre_comp, "all prior DBus keys must be compensated back on write failure")

        # Readback mismatch when writing previously unset ss_failover_s1 -> reverse compensation calls `dbus remove ss_failover_s1`!
        r_rbfail = sb.ws_rpc(
            "failover.save", tok,
            make_failover_save_env("U_FO_RBFAIL", 2, {
                "ss_basic_interval": "4",
                "ss_failover_s1": "12",
            }),
            extra_env={"FSS4_TEST_CORRUPT_READBACK_KEY": "ss_basic_interval", "FSS4_TEST_CORRUPT_READBACK_WHEN": "4"},
        )
        self.assertEqual(r_rbfail["kind"], "error", r_rbfail)
        self.assertEqual(r_rbfail["data"]["code"], "READBACK_MISMATCH")
        self.assertEqual(r_rbfail["data"]["observed"], "compensated")
        self.assertEqual(r_rbfail["data"]["writes"], 0)
        self.assertNotIn("ss_failover_s1", sb.read_dbus(), "previously unset key must be removed via dbus remove on rollback")
        self.assertEqual(sb.read_dbus(), pre_comp)

        # 8) Legacy busy -> BUSY (writes: 0)
        leg_lock = sb.legacy_lock_dir / "koolss.lock"
        leg_lock.write_text("", encoding="utf-8")
        leg_h = subprocess.Popen(
            ["sh", "-c", f'exec 8>"{leg_lock}"; "{self.flock_bin}" -x 8; echo READY; sleep 5'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
        try:
            self.assertEqual(leg_h.stdout.readline().strip(), "READY")
            r_busy = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_BUSY", 2, {"ss_failover_enable": "0"}))
            self.assertEqual(r_busy["kind"], "error", r_busy)
            self.assertEqual(r_busy["data"]["code"], "BUSY")
            self.assertEqual(r_busy["data"]["path"], "legacy_lock")
            self.assertEqual(r_busy["data"]["writes"], 0)
        finally:
            try:
                os.killpg(leg_h.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            leg_h.wait(timeout=5)
            leg_h.stdout.close()
            leg_h.stderr.close()

        # 9) Blocker bypass prevented (reusing blocking task's requestId STILL yields CONFLICT!)
        blk_rid = "U_BLK_NO_BYPASS"
        blk_h = hashlib.sha256(blk_rid.encode("utf-8")).hexdigest()
        blk_task = sb.txn / "tasks" / f"{blk_h}.json"
        blk_task.write_text(json.dumps({
            "schema": 1, "requestId": blk_rid, "operatorId": "router-admin", "stage": "loading",
            "terminal": False, "runStarted": True, "receipt": {"state": "loading"},
        }), encoding="utf-8")
        blk_task.chmod(0o600)
        r_nobypass = sb.ws_rpc("failover.save", tok, make_failover_save_env(blk_rid, 2, {"ss_failover_enable": "0"}))
        self.assertEqual(r_nobypass["kind"], "error", r_nobypass)
        self.assertEqual(r_nobypass["data"]["code"], "CONFLICT")
        self.assertEqual(r_nobypass["data"]["path"], "guard")
        self.assertEqual(r_nobypass["data"]["retry"], "reconcile")
        self.assertEqual(r_nobypass["data"]["writes"], 0)
        blk_task.unlink()

        # 10) Compensation failure -> engages Fail-Closed guard.json + protected receipt + blocks further writes!
        st_cf = sb.read_dbus()
        st_cf.pop("ss_basic_interval", None)
        sb.write_dbus(st_cf)
        r_comp_fail = sb.ws_rpc(
            "failover.save", tok,
            make_failover_save_env("U_FO_COMP_FAIL", 2, {
                "ss_basic_interval": "1",
                "ss_failover_enable": "0",
            }),
            extra_env={
                "FSS4_TEST_FAIL_DBUS_SET_KEY": "ss_failover_enable",
                "FSS4_TEST_FAIL_DBUS_REMOVE_KEY": "ss_basic_interval",
            },
        )
        self.assertEqual(r_comp_fail["kind"], "error", r_comp_fail)
        self.assertEqual(r_comp_fail["data"]["code"], "DBUS_WRITE_FAILED")
        self.assertEqual(r_comp_fail["data"]["retry"], "reconcile")
        self.assertIsNone(r_comp_fail["data"]["writes"])
        self.assertEqual(r_comp_fail["data"]["observed"], "compensation_failed")
        self.assertTrue((sb.txn / "guard.json").is_file(), "compensation failure must engage guard.json")
        guard_doc = json.loads((sb.txn / "guard.json").read_text(encoding="utf-8"))
        self.assertEqual(guard_doc["state"], "active")
        self.assertEqual(guard_doc["reason"], "FAILOVER_COMPENSATION_FAILED")
        _, q_cf = sb.http_query("U_FO_COMP_FAIL", "982")
        self.assertEqual(q_cf["data"]["state"], "protected")

        # Further writes blocked by guard.json with CONFLICT!
        r_guard = sb.ws_rpc("failover.save", tok, make_failover_save_env("U_FO_GUARD", 2, {"ss_failover_enable": "0"}))
        self.assertEqual(r_guard["kind"], "error", r_guard)
        self.assertEqual(r_guard["data"]["code"], "CONFLICT")
        self.assertEqual(r_guard["data"]["path"], "guard")
        self.assertEqual(r_guard["data"]["retry"], "reconcile")
        self.assertEqual(r_guard["data"]["writes"], 0)
        # DNS can be healthy while failover compensation is still incomplete.
        snapshot = tree_bytes(sb.txn / "tasks")
        locked = sb.ws_rpc("change.reconcile", tok, make_reconcile_env("U_FO_KEEP_GUARD", "manual_check"))
        self.assertEqual(locked["kind"], "error", locked)
        self.assertEqual(locked["data"]["observed"], "restore_required")
        self.assertEqual(tree_bytes(sb.txn / "tasks"), snapshot)
        self.assertEqual(json.loads((sb.txn / "guard.json").read_text()), guard_doc)
        self.assert_no_token_leaks(sb, tok)

        # 11) Schema 1 atomic write + cross-schema SCOPE_DENIED + identity check + type=4 custom JSON D4!
        sb1 = self.make_sandbox("failover_s1")
        sb1.write_dbus({
            "ss_basic_dns_plan": "1",
            "ss_basic_enable": "1",
            "ss_basic_status": "1",
            "ss_basic_dns_serverx": "0",
            "ssconf_basic_node": "1",
            "ssconf_basic_type_1": "4",
            "ssconf_basic_name_1": "S1-Sys",
            "ssconf_basic_type_2": "4",
            "ssconf_basic_name_2": "S1-Backup",
            "ssconf_basic__identity_2": "s1-id-2",
            "ssconf_basic_type_5": "4",
            "ssconf_basic_name_5": "S1-Backup-FallbackIdent",
            "ssconf_basic_identity_5": "s1-fb-5",
            "ssconf_basic_type_3": "10",
            "ssconf_basic_name_3": "S1-WG-v4",
            "ssconf_basic_l3_proto_3": "wireguard",
            "ssconf_basic_wg_local_addr_3": "10.0.0.2/32",
            "ssconf_basic_type_4": "4",
            "ssconf_basic_name_4": "S1-CustomXray-WG-v4",
            "ssconf_basic_xray_use_json_4": "1",
            "ssconf_basic_xray_json_4": base64.b64encode(wg_v4_custom.encode("utf-8")).decode("ascii"),
            "ss_basic_proxy_ipv6": "1",
            "ss_basic_proxy_ipv6_outbound": "follow",
            "ss_failover_node_identity": "old-s1-ident",
        })
        _, pr1 = sb1.http_probe("985")
        tok1 = pr1["data"]["sessionToken"]
        # Cross-schema key under Schema 1 -> SCOPE_DENIED!
        r_s1_cross = sb1.ws_rpc("failover.save", tok1, make_failover_save_env("U_FO_S1_CROSS", 1, {"fss_node_failover_backup": "2"}, backup_uid="s1-id-2"))
        self.assertEqual(r_s1_cross["kind"], "error")
        self.assertEqual(r_s1_cross["data"]["code"], "SCOPE_DENIED")
        self.assertEqual(r_s1_cross["data"]["writes"], 0)
        # Non-empty legacy ss_failover_node_identity under Schema 1 -> INVALID_INPUT!
        r_s1_leg = sb1.ws_rpc("failover.save", tok1, make_failover_save_env("U_FO_S1_LEG", 1, {"ss_failover_node_identity": "bad"}))
        self.assertEqual(r_s1_leg["kind"], "error")
        self.assertEqual(r_s1_leg["data"]["code"], "INVALID_INPUT")
        # Identity mismatch under Schema 1 (canonical __identity_ and fallback _identity_) -> IDENTITY_MISMATCH!
        r_s1_idmis = sb1.ws_rpc("failover.save", tok1, make_failover_save_env("U_FO_S1_IDMIS", 1, {
            "ss_failover_s4_3": "2",
            "fss_failover_node_identity": "wrong-s1-id",
        }, backup_uid="wrong-s1-id"))
        self.assertEqual(r_s1_idmis["kind"], "error")
        self.assertEqual(r_s1_idmis["data"]["code"], "IDENTITY_MISMATCH")
        r_s1_idmis_fb = sb1.ws_rpc("failover.save", tok1, make_failover_save_env("U_FO_S1_IDMIS_FB", 1, {
            "ss_failover_s4_3": "5",
            "fss_failover_node_identity": "wrong-fb-id",
        }, backup_uid="wrong-fb-id"))
        self.assertEqual(r_s1_idmis_fb["kind"], "error")
        self.assertEqual(r_s1_idmis_fb["data"]["code"], "IDENTITY_MISMATCH")
        # Identity-without-locator bypass rejected on Schema 1 -> INVALID_INPUT (writes: 0)
        for loc, uid in (("2", "other:s1-id-2"), ("6", "local:loc6")):
            no_id = sb1.read_dbus()
            no_id["ssconf_basic_type_6"] = "4"
            sb1.write_dbus(no_id)
            rejected = sb1.ws_rpc("failover.save", tok1, make_failover_save_env("U_S1_SRC_" + loc, 1, {
                "ss_failover_s4_3": loc, "fss_failover_node_identity": uid,
            }, backup_uid=uid))
            self.assertEqual(rejected["data"]["code"], "IDENTITY_MISMATCH", rejected)
            self.assertEqual(sb1.read_dbus(), no_id)

        r_s1_orphan = sb1.ws_rpc("failover.save", tok1, make_failover_save_env("U_FO_S1_ORPHAN_ID", 1, {"fss_failover_node_identity": "forged-s1"}))
        self.assertEqual(r_s1_orphan["kind"], "error")
        self.assertEqual(r_s1_orphan["data"]["code"], "INVALID_INPUT")
        self.assertEqual(r_s1_orphan["data"]["writes"], 0)

        for idx, key in enumerate(("ssconf_basic_node", "ssconf_basic__identity_2", "ssconf_basic_xray_use_json_2")):
            denied = sb1.ws_rpc("failover.save", tok1, make_failover_save_env(f"U_FO_S1_READ_{idx}", 1, {
                "ss_failover_s4_3": "2", "fss_failover_node_identity": "s1-id-2",
            }, backup_uid="s1-id-2"), extra_env={"FSS4_TEST_BAD_LIST": key})
            self.assertEqual(denied["data"]["code"], "STORAGE_READ_ERROR", (key, denied))
            self.assertEqual(denied["data"]["writes"], 0)

        r_s1_ok = sb1.ws_rpc("failover.save", tok1, make_failover_save_env("U_FO_S1_OK", 1, {
            "ss_failover_enable": "1",
            "ss_failover_s4_3": "2",
            "fss_failover_node_identity": "s1-id-2",
            "ss_failover_node_identity": "",
        }, backup_uid="s1-id-2"))
        self.assertEqual(r_s1_ok["kind"], "response", r_s1_ok)
        self.assertEqual(r_s1_ok["data"]["schema"], 1)
        self.assertEqual(r_s1_ok["data"]["writes"], 4)
        self.assertTrue(r_s1_ok["data"]["readbackVerified"])
        db1 = sb1.read_dbus()
        self.assertEqual(db1["ss_failover_s4_3"], "2")
        self.assertEqual(db1["fss_failover_node_identity"], "s1-id-2")
        self.assertNotIn("ss_failover_node_identity", db1, "empty legacy key must be removed via dbus remove")

        for loc, label in (("3", "s1_native_wg_v4"), ("4", "s1_custom_xray_wg_v4")):
            with self.subTest(s1_d4=label):
                r_s1_d4 = sb1.ws_rpc("failover.save", tok1, make_failover_save_env(f"U_FO_S1_D4_{loc}", 1, {
                    "ss_failover_s4_3": loc,
                    "fss_failover_node_identity": f"u-s1-{loc}",
                }, backup_uid=f"u-s1-{loc}"))
                self.assertEqual(r_s1_d4["kind"], "error", r_s1_d4)
                self.assertEqual(r_s1_d4["data"]["code"], "L3_NO_V6_LOCAL_ADDR")
                self.assertEqual(r_s1_d4["data"]["writes"], 0)
        self.assertNotIn(node_secret, sb1.jq_argv_log.read_text(encoding="utf-8"))
        self.assert_no_token_leaks(sb1, tok1)

    def test_21_failover_durable_intent_and_verified_repair(self) -> None:
        sb = self.make_sandbox("fo_durability")
        _, probe = sb.http_probe("991")
        tok = probe["data"]["sessionToken"]
        before = sb.read_dbus()
        fields = {"ss_basic_interval": "3", "ss_failover_enable": "1"}

        def save(rid, **env):
            return sb.ws_rpc("failover.save", tok, make_failover_save_env(rid, 1, fields), extra_env=env)

        # A failed list is not an absent setting. Unknown schema is not Schema 1.
        bad = save("U_FO_LIST", FSS4_TEST_BAD_LIST="ss_failover_enable")
        self.assertEqual(bad["data"]["code"], "STORAGE_READ_ERROR", bad)
        sb.write_dbus(dict(before, fss_data_schema="3"))
        self.assertEqual(save("U_FO_SCHEMA")["data"]["code"], "CONFLICT")
        sb.write_dbus(before)
        self.assertEqual(sb.dbus_set_calls(), [])

        # A DBus client can return failure after making the change.
        failed = save("U_FO_LATE", FSS4_TEST_LATE_ERROR="ss_failover_enable")
        self.assertEqual(failed["data"]["observed"], "compensated", failed)
        self.assertEqual(sb.read_dbus(), before)

        # Drop only the final receipt, after both writes. The durable intent must
        # survive, remain queryable and prevent a duplicate write or DNS unlock.
        rid = "U_FO_LOST"
        key = hashlib.sha256(rid.encode()).hexdigest()
        saved = save(rid, FSS4_TEST_DROP_FO_RECEIPT="1")
        self.assertEqual(saved["kind"], "error", saved)
        self.assertEqual(saved["data"]["code"], "DURABILITY_UNAVAILABLE")
        self.assertIsNone(saved["data"]["writes"])
        self.assertEqual(sb.read_dbus(), dict(before, **fields))
        task = sb.txn / "tasks" / f"{key}.json"
        intent = json.loads(task.read_text())
        self.assertFalse(intent["terminal"])
        self.assertEqual(intent["stage"], "writing")
        _, query = sb.http_query(rid, "992")
        self.assertEqual(query["data"]["state"], "unknown", query)
        calls = sb.dbus_set_calls()
        self.assertEqual(save(rid)["data"]["code"], "CONFLICT")
        self.assertEqual(save("U_FO_OTHER")["data"]["code"], "CONFLICT")

        def reconcile(req):
            return sb.ws_rpc("change.reconcile", tok, make_reconcile_env(req, "manual_check"))

        self.assertEqual(reconcile("U_FO_ACTIVE")["data"]["observed"], "restore_required")
        sb.write_dbus(dict(before, ss_basic_interval=""))
        self.assertEqual(reconcile("U_FO_EMPTY")["data"]["observed"], "restore_required")
        sb.write_dbus(before)
        image = sb.txn / "recovery" / f"failover-{key}.json"
        original = image.read_bytes()
        image.write_bytes(original + b" ")
        self.assertEqual(reconcile("U_FO_BAD_IMG")["data"]["observed"], "restore_required")
        image.write_bytes(original)
        self.assertEqual(json.loads(task.read_text()), intent)
        done = reconcile("U_FO_REPAIRED")
        self.assertEqual(done["kind"], "response", done)
        self.assertEqual(json.loads(task.read_text())["stage"], "reconciled")
        self.assertEqual(sb.dbus_set_calls(), calls)
        self.assertEqual(sb.reload_calls(), [])
        self.assert_no_token_leaks(sb, tok)


if __name__ == "__main__":
    unittest.main()

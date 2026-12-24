#!/usr/bin/env python3
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TXN_SH = ROOT / "fancyss/scripts/ss_fss4_txn.sh"
EXEC_SH = ROOT / "fancyss/scripts/ss_fss4_exec.sh"
BACKUP_SH = ROOT / "fancyss/scripts/ss_fss4_backup.sh"
CHANGE_SH = ROOT / "fancyss/scripts/ss_fss4_change.sh"

EPOCH_R12 = {
    "bootId": "B1", "wanEpoch": 4, "runEpoch": 7, "savedRevision": 12, "loadedRevision": 12,
    "resourceDigest": "rules1", "capabilityDigest": "cap1",
}
FAULT_KEYS = ["code", "path", "retry", "writes", "requestId", "expected", "observed"]
RECEIPT_KEYS = [
    "requestId", "state", "savedRevision", "loadedRevision", "bootId", "wanEpoch", "runEpoch",
    "components", "guardState", "rollback", "nextAction", "failure",
]
COMPONENT_STATES = {"pending", "unchanged", "verified", "restored", "failed", "unknown", "skipped"}
PLAN_KEYS = [
    "baseRevision", "epoch", "op", "scope", "changes", "planId", "inputDigest",
    "effects", "untouched", "snapshotId", "expiresAt", "ttlSec",
]
STAGE_OUT_KEYS = ["inputHandle", "fileDigest", "format", "byteCount", "expiresAt"]
PREFLIGHT_OUT_KEYS = [
    "inputHandle", "fileDigest", "format", "byteCount", "pkgType", "state", "allowed", "summary",
    "issues", "losses", "quarantinedNodeIds", "filteredKeys", "defaultsApplied", "businessWrites",
]

PW_MARKER = "NodePlainPassword-Marker-7721"
UUID_MARKER = "UuidSecret-Marker-8842"
URL_MARKER = "https://sub.invalid/secret-path-9917"
GRANT_MARKER = "GrantSecretToken-Marker-5512"
OPT_KEYS = [
    "ss_basic_fw_batch_restore", "ss_basic_fp_reuse_dnsmasq", "ss_basic_fp_reuse_chnroute",
    "ss_basic_fp_reuse_xray", "ss_basic_fp_reuse_airport_dns",
]
T0 = 1790000000

APPLET_NAMES = (
    "sha256sum", "awk", "mktemp", "cat", "chmod", "rm", "mkdir", "cp", "mv",
    "stat", "sync", "flock", "sleep", "head", "df",
)
SPY_NAMES = (
    "dbus", "dummy_script.sh", "service", "rc_service", "systemctl", "iptables", "ip6tables",
    "nft", "logger", "ssconfig.sh", "crontab", "cru", "node-tool", "sub-tool", "xray",
)


def compact(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def shq(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def node_doc(nid: int, typ: str = "4", **extra) -> dict:
    d = {
        "_id": str(nid), "type": str(typ), "name": f"node{nid}",
        "server": f"n{nid}.example.invalid", "port": "443",
        "password": f"{PW_MARKER}-{nid}", "_identity": f"u{nid}", "_source": "local",
    }
    if typ == "4":
        d["xray_uuid"] = f"{UUID_MARKER}-{nid}"
    d.update(extra)
    return d


def make_kv(schema: int = 2) -> dict[str, str]:
    kv = {
        "ss_basic_mode": "7", "ss_basic_dns_plan": "1", "ss_basic_password": PW_MARKER,
        "ss_basic_subscription_url": URL_MARKER, "ss_basic_version_local": "3.6.10",
        "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_dialer_node": "",
        "ss_basic_proxy_ipv6_node": "2", "ss_basic_block_webrtc": "1",
        "ss_basic_block_webrtc_action": "proxy", "ss_basic_block_webrtc_node": "",
        "ss_basic_block_webrtc_ipv6": "0",
    }
    nodes = {2: node_doc(2, "4"), 8: node_doc(8, "3"), 41: node_doc(41, "8")}
    if schema == 2:
        kv.update({"fss_data_schema": "2", "fss_node_order": "2,8,41", "fss_node_current": "2",
                   "fss_node_failover_backup": "8", "fss_node_next_id": "42"})
        for nid, nd in nodes.items():
            kv[f"fss_node_{nid}"] = compact(nd)
    else:
        kv.update({"ssconf_basic_node": "2", "ss_failover_s4_3": "8"})
        for nid, nd in nodes.items():
            for k, v in nd.items():
                kv[f"ssconf_basic_{k}_{nid}"] = str(v)
    return kv


def make_store(schema: int = 2, saved_rev: int = 12, loaded_rev: int | None = 12,
               dns: str = "1", loaded_dns: str = "1", run_epoch: int = 7, **overrides) -> dict:
    ep = dict(EPOCH_R12, savedRevision=saved_rev, loadedRevision=loaded_rev, runEpoch=run_epoch)
    st = {
        "schema": schema, "snapshotId": "R12", "savedRevision": saved_rev, "loadedRevision": loaded_rev,
        "epoch": ep, "kv": make_kv(schema), "loadedKv": {"ss_basic_dns_plan": loaded_dns},
    }
    st.update(overrides)
    return st


def make_native_backup(order=("41", "2", "8"), **overrides) -> dict:
    b = {
        "format": "fancyss-backup", "schema_version": 2, "created_at": "2026-12-23T00:00:00Z",
        "plugin_version": "3.6.10", "storage_schema": "2",
        "global": {
            "ss_basic_mode": "7", "ss_basic_dns_plan": "2", "ss_basic_shunt_default_node": "41",
            "ss_basic_shunt_default_dialer_node": "", "ss_basic_proxy_ipv6_node": "8",
            "ss_basic_block_webrtc": "1", "ss_basic_block_webrtc_action": "proxy",
            "ss_basic_block_webrtc_node": "41", "ss_basic_block_webrtc_ipv6": "0",
            "ss_basic_subscription_url": URL_MARKER,
        },
        "acl": {"ss_acl_match_1": "", "ss_acl_match_2": "192.0.2.0/24", "ss_acl_default_mode": "2"},
        "nodes": [
            node_doc(41, "8", hy2_pass=f"{PW_MARKER}-hy2"),
            node_doc(2, "4"),
            node_doc(8, "3", v2ray_uuid=UUID_MARKER),
        ],
        "node_order": list(order), "node_current": "41", "node_failover_backup": "8", "node_next_id": "42",
    }
    b.update(overrides)
    return b


def make_legacy_bytes(line_order=(41, 2, 8), extra_lines=(), omit=()) -> bytes:
    lines = ["#!/bin/sh", "source /koolshare/scripts/base.sh", "# legacy compatible export"]
    globals_map = {
        "ss_basic_mode": "7", "ss_basic_dns_plan": "2", "ss_basic_shunt_default_node": "41",
        "ss_basic_shunt_default_dialer_node": "NONE", "ss_basic_proxy_ipv6_node": "2",
        "ss_basic_block_webrtc": "1", "ss_basic_block_webrtc_action": "proxy", "ss_basic_block_webrtc_node": "",
        "ss_basic_block_webrtc_ipv6": "0", "ssconf_basic_node": "2", "ss_failover_s4_3": "8",
        "ss_acl_default_port": "443,8443",
    }
    for k, v in globals_map.items():
        if k not in omit:
            lines.append(f"dbus set {k}={shq(v)}")
    for nid in line_order:
        for field, val in (("name", f"legacy{nid}"), ("type", "4"), ("server", f"l{nid}.example.invalid"),
                           ("password", f"{PW_MARKER}-L{nid}"), ("_identity", f"u{nid}")):
            key = f"ssconf_basic_{field}_{nid}"
            if key not in omit:
                lines.append(f"dbus set {key}={shq(val)}")
    lines.extend(extra_lines)
    return ("\n".join(lines) + "\n").encode("utf-8")


def stage_req(upload_id: str, byte_count: int, fmt: str = "json", **extra) -> dict:
    d = {"uploadId": upload_id, "format": fmt, "byteCount": byte_count}
    d.update(extra)
    return {"v": 1, "method": "input.stage", "kind": "request", "data": d}


def preflight_req(handle: str, method: str = "input.preflight") -> dict:
    return {"v": 1, "method": method, "kind": "request", "data": {"inputHandle": handle}}


def query_req(rid: str) -> dict:
    return {"v": 1, "method": "change.query", "kind": "request", "data": {"requestId": rid}}


def confirm_req(plan: dict, rid: str, digest: str | None = None) -> dict:
    return {"v": 1, "method": "change.confirm", "kind": "request",
            "data": {"planId": plan["planId"], "requestId": rid, "inputDigest": digest or plan["inputDigest"]}}


def restore_preview_data(base_rev: int, epoch: dict, handle: str | None, grant: str | None = GRANT_MARKER, **kw) -> dict:
    d = {"baseRevision": base_rev, "epoch": copy.deepcopy(epoch), "op": "apply", "scope": ["backup.restore"],
         "changes": [], "inputHandle": handle, "grantId": grant}
    d.update(kw)
    return d


def clear_preview_data(base_rev: int, epoch: dict, grant: str | None = GRANT_MARKER, mode: str | None = None, **kw) -> dict:
    changes = [] if mode is None else [{"field": "backup.clearMode", "before": "none", "after": mode}]
    d = {"baseRevision": base_rev, "epoch": copy.deepcopy(epoch), "op": "apply", "scope": ["backup.clear"],
         "changes": changes, "inputHandle": None, "grantId": grant}
    d.update(kw)
    return d


def preview_envelope(data: dict) -> dict:
    return {"v": 1, "method": "change.preview", "kind": "request", "data": data}


def tree_snapshot(base: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if not base.exists():
        return out
    for p in sorted(base.rglob("*")):
        rel = p.relative_to(base).as_posix()
        if p.is_symlink():
            out[rel + "@"] = os.readlink(p).encode()
        elif p.is_file():
            out[rel] = p.read_bytes()
        elif p.is_dir():
            out[rel + "/"] = b""
    return out


def atomic_json_write(path: Path, doc: dict) -> None:
    tmp = path.parent / f".atomic-{os.getpid()}-{time.time_ns()}.json"
    tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    tmp.chmod(0o600)
    os.replace(tmp, path)


class Scenario:
    def __init__(self, outer: Path, jq_bin: str, sha_bin: str, busybox: str,
                 schema: int = 2, store_doc: dict | None = None, use_applets: bool = False):
        self.dir = outer
        self.dir.mkdir(parents=True, exist_ok=True)
        self.store = self.dir / "restricted-store.json"
        self.store.write_text(json.dumps(store_doc or make_store(schema), ensure_ascii=False), encoding="utf-8")
        self.store.chmod(0o600)
        self.txn = self.dir / "restricted" / "txn-v1"
        self.lock = self.dir / "run-lock" / "fss4.writer"
        self.lock.parent.mkdir(mode=0o700)
        self.operator_file = self.dir / "operator.json"
        self.operator_file.write_text(json.dumps({"operatorId": "op-alpha"}), encoding="utf-8")
        self.operator_file.chmod(0o600)
        self.scratch = self.dir / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.upload = self.dir / "public_upload"
        self.upload.mkdir()
        (self.upload / "sentinel.txt").write_text("UPLOAD_SENTINEL\n", encoding="utf-8")

        self.spies_log = self.dir / "spies.log"
        self.spies_log.write_bytes(b"")
        self.jq_trace = self.dir / "jq.argv"
        self.jq_trace.write_bytes(b"")
        self.sha_trace = self.dir / "sha.argv"
        self.sha_trace.write_bytes(b"")

        self.bin_dir = self.dir / "bin_spy"
        self.bin_dir.mkdir()
        for spy in SPY_NAMES:
            p = self.bin_dir / spy
            p.write_text(f'#!/bin/sh\nprintf "%s $*\\n" "{spy}" >> "{self.spies_log.as_posix()}"\nexit 0\n', encoding="utf-8")
            p.chmod(0o755)

        self.real_tools = {n: shutil.which(n) or f"/usr/bin/{n}" for n in ("mv", "sync", "chmod", "rm", "cp", "stat")}
        self.applet_bin = self.dir / "bin_applet"
        self.busybox = busybox
        applet_set: set[str] = set()
        if use_applets:
            if not busybox:
                raise RuntimeError("applets mode needs busybox")
            self.applet_bin.mkdir()
            listed = subprocess.run([busybox, "--list"], capture_output=True, text=True, check=True).stdout.split()
            applet_set = set(listed)
            for name in APPLET_NAMES:
                if name in applet_set:
                    (self.applet_bin / name).symlink_to(busybox)

        sha_target = (self.applet_bin / "sha256sum") if (use_applets and "sha256sum" in applet_set) else sha_bin
        sha_wrap = self.dir / "sha_wrap.sh"
        sha_wrap.write_text(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done >> " + f'"{self.sha_trace.as_posix()}"\n'
            'printf "%s\\0" "--END--" >> ' + f'"{self.sha_trace.as_posix()}"\n' +
            f'exec "{sha_target}" "$@"\n', encoding="utf-8")
        sha_wrap.chmod(0o755)

        jq_wrap = self.dir / "jq_wrap.sh"
        jq_wrap.write_text(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done >> " + f'"{self.jq_trace.as_posix()}"\n'
            'printf "%s\\0" "--END--" >> ' + f'"{self.jq_trace.as_posix()}"\n' +
            f'exec "{jq_bin}" "$@"\n', encoding="utf-8")
        jq_wrap.chmod(0o755)

        path_entries = [self.bin_dir.as_posix()]
        if use_applets:
            path_entries.append(self.applet_bin.as_posix())
        path_entries.append(os.environ.get("PATH", "/usr/bin:/bin"))
        self.env = {
            "PATH": ":".join(path_entries), "LC_ALL": "C", "TMPDIR": self.scratch.as_posix(),
            "FSS4_JQ_BIN": jq_wrap.as_posix(), "FSS4_SHA256SUM_BIN": sha_wrap.as_posix(),
            "FSS4_MOCK_STORE_FILE": self.store.as_posix(), "FSS4_TXN_DIR": self.txn.as_posix(),
            "FSS4_LOCK_FILE": self.lock.as_posix(), "FSS4_OPERATOR_FILE": self.operator_file.as_posix(),
            "FSS4_UPLOAD_DIR": self.upload.as_posix(), "FSS4_PREVIEW_NOW_EPOCH": str(T0),
            "FSS4_CHANGE_SH": CHANGE_SH.as_posix(), "FSS4_TEST_MODE": "1",
            "FSS4_LEGACY_LOCK_FILES": "",
        }
        self.jq_bin = jq_bin
        self.sha_bin = sha_bin
        self.use_applets = use_applets
        self.shim_dir = self.dir / "shim_bin"
        self.shim_dir.mkdir()
        self.busybox_path = busybox

    def shell_prefix(self, shell: str = "default") -> list[str]:
        bb = self.busybox_path
        if shell == "busybox" or (shell == "default" and bb):
            if bb:
                return [bb, "ash"]
        return ["sh"]

    def add_mv_shim(self, target_substring: str) -> None:
        shim = self.shim_dir / "mv"
        shim.write_text(
            "#!/bin/sh\nlast=''\nfor a in \"$@\"; do last=\"$a\"; done\n"
            f'case "$last" in *"{target_substring}") exit 1 ;; esac\n'
            f'exec "{self.real_tools["mv"]}" "$@"\n', encoding="utf-8")
        shim.chmod(0o755)
        entries = self.env["PATH"].split(":")
        self.env["PATH"] = self.shim_dir.as_posix() + ":" + ":".join(e for e in entries if e != self.shim_dir.as_posix())

    def call(self, method: str, req=None, *, raw: str | None = None, script: Path | None = None,
             extra_env: dict | None = None, unset_env: tuple[str, ...] = (), shell: str = "default",
             sourced: bool = False, cli_args: list[str] | None = None, timeout: int = 90,
             check_spies: bool = True) -> dict:
        env = dict(self.env)
        for k in unset_env:
            env.pop(k, None)
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = str(v)
        sc = script or TXN_SH
        prefix = self.shell_prefix(shell)
        if cli_args is not None:
            cmd = prefix + [str(sc)] + cli_args
            payload = (raw if raw is not None else (json.dumps(req) if req is not None else "")).encode("utf-8")
        elif sourced:
            if method in ("input.stage", "input.preflight", "backup.preflight"):
                body = f'. "$1"; fss4_exec_handle "{method}"'
            else:
                fn = {"change.preview": "fss4_txn_preview", "change.confirm": "fss4_txn_confirm", "change.query": "fss4_txn_query"}[method]
                body = f'. "$1"; {fn}'
            cmd = prefix + ["-c", body, "sh", str(sc)]
            payload = (raw if raw is not None else json.dumps(req)).encode("utf-8")
        else:
            cmd = prefix + [str(sc), method]
            payload = (raw if raw is not None else (json.dumps(req) if req is not None else "")).encode("utf-8")
        proc = subprocess.run(cmd, input=payload, capture_output=True, env=env, timeout=timeout)
        if check_spies:
            assert self.spies_log.read_bytes() == b"", f"forbidden real command called: {self.spies_log.read_bytes()!r}"
        out = None
        if proc.stdout.strip():
            try:
                out = json.loads(proc.stdout.decode("utf-8"))
            except Exception:
                out = None
        return {"rc": proc.returncode, "raw": proc.stdout.decode("utf-8", errors="replace"), "stderr": proc.stderr, "out": out}

    def stage_bytes(self, name: str, content: bytes, fmt: str = "json", extra_data: dict | None = None,
                    **call_kw) -> dict:
        (self.upload / name).write_bytes(content)
        d = {"format": fmt, "uploadId": name, "byteCount": len(content)}
        if extra_data:
            d.update(extra_data)
        return self.call("input.stage", stage_req(name, len(content), fmt, **(extra_data or {})), **call_kw)

    def preview(self, data: dict, **kw) -> dict:
        r = self.call("change.preview", preview_envelope(data), **kw)
        return r

    def confirm(self, plan: dict, rid: str, **kw) -> dict:
        return self.call("change.confirm", confirm_req(plan, rid), **kw)

    def query(self, rid: str, **kw) -> dict:
        return self.call("change.query", query_req(rid), **kw)

    def read_store(self) -> dict:
        return json.loads(self.store.read_text(encoding="utf-8"))

    def write_store(self, doc: dict) -> None:
        atomic_json_write(self.store, doc)

    def base_epoch(self) -> tuple[int, dict]:
        st = self.read_store()
        return st["savedRevision"], st["epoch"]

    def task_files(self) -> list[Path]:
        d = self.txn / "tasks"
        return sorted(d.glob("*.json")) if d.exists() else []

    def task_by_rid(self, rid: str) -> dict | None:
        rh = hashlib.sha256(rid.encode()).hexdigest()
        f = self.txn / "tasks" / f"{rh}.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None

    def executor_runs(self) -> int:
        f = self.txn / "executor.json"
        return json.loads(f.read_text(encoding="utf-8"))["runs"] if f.exists() else 0

    def assert_modes_clean(self, tc: unittest.TestCase) -> None:
        if self.txn.exists():
            for root_dir, dirs, files in os.walk(self.txn, followlinks=False):
                rp = Path(root_dir)
                tc.assertFalse(rp.is_symlink())
                tc.assertEqual(stat.S_IMODE(rp.stat().st_mode), 0o700, f"dir mode {rp}")
                for dn in dirs:
                    dp = rp / dn
                    tc.assertFalse(dp.is_symlink())
                    tc.assertEqual(stat.S_IMODE(dp.stat().st_mode), 0o700)
                for fn in files:
                    fp = rp / fn
                    tc.assertFalse(fp.is_symlink(), f"symlink {fp}")
                    tc.assertFalse(fn.startswith(".tmp."), f"temp leftover {fp}")
                    tc.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600, f"file mode {fp}")
        tc.assertEqual(list(self.scratch.iterdir()), [], f"scratch not clean: {list(self.scratch.iterdir())}")


class Fss4BackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("requires Linux/POSIX with flock")
        cls.jq_bin = shutil.which(os.environ.get("FSS4_JQ_BIN", "jq") or "jq") or ""
        if not cls.jq_bin or not Path(cls.jq_bin).exists():
            raise unittest.SkipTest("jq is required")
        cls.sha_bin = os.environ.get("FSS4_SHA256SUM_BIN") or shutil.which("sha256sum") or ""
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        if cls.busybox and not Path(cls.busybox).exists():
            raise unittest.SkipTest(f"busybox not found: {cls.busybox}")
        cls.use_applets = os.environ.get("FSS4_BUSYBOX_APPLETS") == "1"
        if cls.use_applets and not cls.busybox:
            raise unittest.SkipTest("applet mode requires FSS_TEST_BUSYBOX")
        if shutil.which("flock") is None:
            raise unittest.SkipTest("flock required")

    def setUp(self) -> None:
        self._tmps: list[tempfile.TemporaryDirectory] = []

    def tearDown(self) -> None:
        for t in self._tmps:
            t.cleanup()

    def make_sandbox(self, name: str = "s", **kw) -> Scenario:
        if "use_applets" not in kw:
            kw["use_applets"] = self.use_applets
        td = tempfile.TemporaryDirectory(prefix=f"fss4_bak_{name}_")
        self._tmps.append(td)
        bb = kw.pop("busybox", self.busybox)
        return Scenario(Path(td.name), self.jq_bin, self.sha_bin, bb, **kw)

    def assert_fault(self, out: dict, code: str, method: str, path_prefix: str | None = None, writes=0) -> dict:
        self.assertEqual(out.get("v"), 1)
        self.assertEqual(out.get("method"), method)
        self.assertEqual(out.get("kind"), "error", json.dumps(out, ensure_ascii=False))
        d = out["data"]
        self.assertEqual(sorted(d.keys()), sorted(FAULT_KEYS))
        self.assertEqual(d["code"], code, json.dumps(d, ensure_ascii=False))
        self.assertEqual(d["writes"], writes)
        self.assertIsInstance(d["path"], str) and self.assertTrue(d["path"])
        if path_prefix is not None:
            self.assertTrue(d["path"].startswith(path_prefix), f"path {d['path']} !~ {path_prefix}")
        return d

    def assert_receipt(self, out: dict, method: str, state: str | None = None,
                       saved: int | None = None, loaded=...) -> dict:
        self.assertEqual(out.get("v"), 1)
        self.assertEqual(out.get("method"), method)
        self.assertEqual(out.get("kind"), "response", json.dumps(out, ensure_ascii=False))
        r = out["data"]
        self.assertEqual(sorted(r.keys()), sorted(RECEIPT_KEYS))
        self.assertIn(r["state"], ("accepted", "saved", "loading", "loaded", "saved_only", "old_running", "failed", "protected", "unknown"))
        if state is not None:
            self.assertEqual(r["state"], state, json.dumps(r, ensure_ascii=False))
        if saved is not None:
            self.assertEqual(r["savedRevision"], saved)
        if loaded is not ...:
            self.assertEqual(r["loadedRevision"], loaded)
        self.assertTrue(r["components"] and all(v in COMPONENT_STATES for v in r["components"].values()))
        self.assertIn(r["guardState"], ("unchanged", "active", "restored", "unknown"))
        if r["state"] == "loaded":
            self.assertIsNotNone(r["loadedRevision"])
            self.assertEqual(r["loadedRevision"], r["savedRevision"])
        return r

    def stage_ok(self, sc: Scenario, name: str, content: bytes, fmt: str = "auto", extra_env: dict | None = None) -> str:
        r = sc.stage_bytes(name, content, fmt, extra_env=extra_env)
        self.assertEqual(r["rc"], 0, r["stderr"])
        self.assertEqual(r["stderr"], b"", r["stderr"])
        out = r["out"]
        self.assertEqual(out["kind"], "response", json.dumps(out, ensure_ascii=False))
        self.assertEqual(sorted(out["data"].keys()), sorted(STAGE_OUT_KEYS))
        return out["data"]["inputHandle"]

    def start_hold_and_kill(self, sc: Scenario, plan: dict, rid: str, hold_stage: str):
        token = sc.dir / f"hold_{rid}_{time.time_ns()}.token"
        env = dict(sc.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE=hold_stage, FSS4_TEST_MODE="1")
        cmd = sc.shell_prefix("sh") + [str(TXN_SH), "change.confirm"]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, start_new_session=True)
        proc.stdin.write(json.dumps(confirm_req(plan, rid)).encode())
        proc.stdin.close()
        proc.stdin = None
        deadline = time.time() + 20
        while not Path(str(token) + ".ready").exists():
            if proc.poll() is not None:
                out = proc.stdout.read()
                err = proc.stderr.read()
                self.fail(f"holder exited early rc={proc.returncode} out={out!r} err={err!r}")
            if time.time() > deadline:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                self.fail("hold stage timeout")
            time.sleep(0.05)
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10)
        proc.stdout.close()
        proc.stderr.close()
        time.sleep(0.05)

    # ---- Tests ----

    def test_01_unregistered_scope_denied_and_registration_rules(self) -> None:
        sc = self.make_sandbox("unreg")
        br, ep = sc.base_epoch()
        for bad_scope in (["unknown.scope"], ["backup.restore", "backup.clear"], [], ["backup.restore", "x"]):
            r = sc.preview(restore_preview_data(br, ep, "Fdummy1", scope=bad_scope))
            self.assert_fault(r["out"], "SCOPE_DENIED", "change.preview")
            self.assertEqual(sc.store.read_bytes(), sc.store.read_bytes())
        self.assertFalse(sc.txn.exists(), "failed preview must not create txn dir")
        self.assert_fault(sc.call("change.confirm", {"v": 1, "method": "change.confirm", "kind": "request",
                                                     "data": {"planId": "Pmissing", "requestId": "U1", "inputDigest": "d"}})["out"],
                          "REPLAN", "change.confirm")

        dummy_plugin = sc.dir / "plugin.sh"
        dummy_plugin.write_text("#!/bin/sh\n", encoding="utf-8")
        # Refuse dns.plan override via registration API and standalone CLI register.
        for scope, script_path in (("dns.plan", dummy_plugin.as_posix()), ("demo.x", "relative.sh")):
            r = subprocess.run(["bash", "-c", '. "$1"; fss4_exec_register "$2" "$3" p_exec', "sh", str(EXEC_SH), scope, script_path],
                               env=sc.env, capture_output=True)
            self.assertNotEqual(r.returncode, 0)
        cli_ok = subprocess.run(["sh", str(EXEC_SH), "register", "demo.x", str(dummy_plugin), "p_exec"],
                               env=sc.env, capture_output=True, text=True)
        self.assertEqual(cli_ok.returncode, 0, cli_ok.stderr)
        self.assertEqual(json.loads(cli_ok.stdout), {"ok": True})
        reg_dir = sc.txn / "executors"
        self.assertEqual(stat.S_IMODE(reg_dir.stat().st_mode), 0o700)
        for f in reg_dir.iterdir():
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        # Unregistered confirm with tampered plan scope -> SCOPE_DENIED, zero store write.
        tamper_sc = self.make_sandbox("tamper_scope")
        content = json.dumps(make_native_backup()).encode()
        ih = self.stage_ok(tamper_sc, "b.json", content)
        p = tamper_sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]
        self.assertEqual(p["kind"], "response", json.dumps(p))
        plan_id = p["data"]["planId"]
        prec_path = tamper_sc.txn / "plans" / f"{plan_id}.json"
        prec = json.loads(prec_path.read_text())
        prec["plan"]["scope"] = ["evil.unregistered"]
        prec_path.write_text(json.dumps(prec))
        before = tamper_sc.store.read_bytes()
        out = tamper_sc.confirm(p["data"], "U_TAMP_SCOPE")["out"]
        self.assert_fault(out, "SCOPE_DENIED", "change.confirm", "scope.0")
        self.assertEqual(tamper_sc.store.read_bytes(), before)
        self.assertEqual(tamper_sc.executor_runs(), 0)

    def test_02_custom_plugin_end_to_end_and_precheck_hook(self) -> None:
        sc = self.make_sandbox("custom_plug")
        mod = sc.dir / "demo_plugin.sh"
        mod.write_text(r'''#!/bin/sh
demo_preview() {
	local req_file="$1" jq_bin="${FSS4_TXN_JQ:-${FSS4_JQ_BIN:-jq}}"
	"$jq_bin" -cn --slurpfile r "$req_file" '
		($r[0].data) as $d |
		{ v:1, method:"change.preview", kind:"response",
		  data:{
		    baseRevision:$d.baseRevision, epoch:$d.epoch, op:$d.op, scope:$d.scope,
		    changes:[{field:"shunt.tableDigest", before:"0", after:"1"}],
		    effects:["compile_tables"], untouched:["dns"], snapshotId:"R12",
		    planId:("P" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), inputDigest:("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
		    expiresAt:"2026-12-23T00:05:00Z", ttlSec:300 } }'
}
demo_precheck() {
	local plan="$1" rec="$2" w="$3" fo="$5"
	if [ -n "${FSS4_TEST_PRECHECK_DENY:-}" ] && [ "${FSS4_TEST_MODE:-0}" = "1" ]; then
		jq -cn '{code:"PRECHECK_DENY", path:"scope.0", retry:"repair", writes:0, requestId:null, expected:null, observed:null}' > "$fo"
		return 1
	fi
	return 0
}
demo_exec() {
	local plan="$1" task="$2" ss="$3" rec="$4" faults="$5" out="$6" jq_bin="${FSS4_TXN_JQ:-jq}"
	printf '[]\n' > "$out/stages.json"
	local cur hash ns nl rn
	cur=$(jq -r .savedRevision "$FSS4_MOCK_STORE_FILE")
	hash=$(fss4_exec_current_store_hash) || return 1
	jq --argjson ns "$((cur + 1))" '.kv.demo_table = "t2" | .loadedKv.demo_table = "t2" | .savedRevision = $ns | .epoch.savedRevision = $ns | .loadedRevision = $ns | .epoch.loadedRevision = $ns | .epoch.runEpoch = (.epoch.runEpoch + 1)' "$FSS4_MOCK_STORE_FILE" > "$out/store.json"
	fss4_exec_store_write_doc "$hash" "$out/store.json" || return 1
	local rid
	rid=$(jq -r .requestId "$task")
	jq -cn --arg rid "$rid" '{requestId:$rid, state:"loaded", savedRevision:13, loadedRevision:13, bootId:"B1", wanEpoch:4, runEpoch:8,
	  components:{table1:"verified", table2:"verified"}, guardState:"unchanged", rollback:"not_required", nextAction:"none", failure:null}' > "$out/receipt.json"
	jq -cn '[{stage:"table1_commit", outcome:"ok"}, {stage:"table2_commit", outcome:"ok"}]' > "$out/stages.json"
	fss4_exec_write_evidence "$out" || return 1
	return 0
}
''', encoding="utf-8")
        reg_env = dict(sc.env)
        r = subprocess.run(["bash", "-c", '. "$1"; fss4_exec_register demo.route "$2" demo_exec demo_preview demo_precheck',
                            "sh", str(EXEC_SH), str(mod)], env=reg_env, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)

        ep = dict(EPOCH_R12)
        pv = sc.preview({"baseRevision": 12, "epoch": ep, "op": "apply", "scope": ["demo.route"], "changes": [],
                         "inputHandle": None, "grantId": None})["out"]
        self.assertEqual(pv["kind"], "response", json.dumps(pv))
        p = pv["data"]
        self.assertEqual(sorted(p.keys()), sorted(PLAN_KEYS))
        prec_file = sc.txn / "plans" / f"{p['planId']}.json"
        self.assertTrue(prec_file.exists())
        rec_file = sc.txn / "recovery" / f"{p['planId']}.json"
        self.assertTrue(rec_file.exists())
        self.assertTrue(json.loads(rec_file.read_text())["verified"])
        self.assertTrue(list((sc.txn / "recovery").glob("preimage-*.json")))

        # Precheck denial leaves zero accepted tasks and zero store writes.
        before = sc.store.read_bytes()
        denied = sc.confirm(p, "U_PRE_DENY", extra_env={"FSS4_TEST_PRECHECK_DENY": "1"})["out"]
        self.assert_fault(denied, "PRECHECK_DENY", "change.confirm")
        self.assertEqual(sc.store.read_bytes(), before)
        self.assertEqual(sc.task_files(), [])

        ok = sc.confirm(p, "U_CUST_OK")["out"]
        self.assert_receipt(ok, "change.confirm", "loaded", 13, 13)
        self.assertEqual(ok["data"]["components"], {"table1": "verified", "table2": "verified"})
        q = sc.query("U_CUST_OK")["out"]
        self.assert_receipt(q, "change.query", "loaded", 13, 13)
        task = sc.task_by_rid("U_CUST_OK")
        self.assertEqual(task["execAdapter"], "plugin")
        self.assertEqual(task["scope"], "demo.route")
        self.assertEqual([x["stage"] for x in task["stepLog"]], ["table1_commit", "table2_commit"])
        self.assertEqual(sc.executor_runs(), 1)
        self.assert_fault(sc.confirm(p, "U_CUST_OTHER")["out"], "PLAN_USED", "change.confirm")
        sc.assert_modes_clean(self)

    def test_03_custom_plugin_forged_loaded_or_crash_never_reported_loaded(self) -> None:
        sc = self.make_sandbox("forge_plugin")
        mod = sc.dir / "forge_plugin.sh"
        mod.write_text(r'''#!/bin/sh
forge_preview() {
	jq -cn '{v:1, method:"change.preview", kind:"response", data:{
	  baseRevision:12, epoch:{bootId:"B1",wanEpoch:4,runEpoch:7,savedRevision:12,loadedRevision:12,resourceDigest:"rules1",capabilityDigest:"cap1"},
	  op:"apply", scope:["forge.scope"], changes:[{field:"x", before:"0", after:"1"}], effects:["x"], untouched:[],
	  snapshotId:"R12", planId:"Pforge1", inputDigest:"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", expiresAt:"2026-12-23T00:05:00Z", ttlSec:300}}'
}
forge_exec() {
	local out="$6"
	printf '[]\n' > "$out/stages.json"
	jq -cn '{requestId:"U_FORGE", state:"loaded", savedRevision:13, loadedRevision:13, bootId:"B1", wanEpoch:4, runEpoch:8,
	  components:{x:"verified"}, guardState:"unchanged", rollback:"not_required", nextAction:"none", failure:null}' > "$out/receipt.json"
	fss4_exec_write_evidence "$out" || return 1
	return 0
}
''', encoding="utf-8")
        r = subprocess.run(["sh", str(EXEC_SH), "register", "forge.scope", str(mod), "forge_exec", "forge_preview"], env=sc.env, capture_output=True)
        self.assertEqual(r.returncode, 0)
        pv = sc.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["forge.scope"],
                         "changes": [], "inputHandle": None, "grantId": None})["out"]
        self.assertEqual(pv["kind"], "response", json.dumps(pv))
        p = pv["data"]
        before_store = sc.store.read_bytes()
        cf = sc.confirm(p, "U_FORGE")["out"]
        self.assertNotEqual(cf["data"].get("state"), "loaded", json.dumps(cf))
        self.assertIn(cf["data"]["state"], ("unknown", "protected"))
        self.assertIsNone(cf["data"]["loadedRevision"])
        self.assertEqual(sc.store.read_bytes(), before_store)
        self.assertEqual(cf["data"]["nextAction"], "reconcile")
        # Blocked subsequent new write.
        p2 = sc.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["forge.scope"],
                         "changes": [], "inputHandle": None, "grantId": None})["out"]
        if p2["kind"] == "response":
            self.assert_fault(sc.confirm(p2["data"], "U_FORGE_NEXT")["out"], "CONFLICT", "change.confirm")

    def test_04_stage_content_decides_format_and_isolation(self) -> None:
        sc = self.make_sandbox("content_fmt")
        jb = json.dumps(make_native_backup()).encode()
        lb = make_legacy_bytes()
        h_json = self.stage_ok(sc, "looks_like_script.sh", jb, fmt="legacy")
        h_legacy = self.stage_ok(sc, "looks_like_json.json", lb, fmt="json")
        self.assertNotEqual(h_json, h_legacy)
        out_json = sc.call("input.stage", stage_req("looks_like_script.sh", len(jb), "legacy"))["out"]
        out_legacy = sc.call("input.stage", stage_req("looks_like_json.json", len(lb), "json"))["out"]
        self.assertEqual(out_json["data"]["format"], "json")
        self.assertEqual(out_legacy["data"]["format"], "legacy")
        self.assertEqual(out_json["data"]["byteCount"], len(jb))
        self.assertEqual(out_json["data"]["fileDigest"], hashlib.sha256(jb).hexdigest())
        # Staged bytes byte-exact and mode 0600; business store and tasks untouched.
        hkey = h_json[1:]
        data_file = sc.txn / "inputs" / f"{hkey}.data"
        self.assertEqual(data_file.read_bytes(), jb)
        self.assertEqual(stat.S_IMODE(data_file.stat().st_mode), 0o600)
        self.assertEqual(json.loads(sc.store.read_text())["savedRevision"], 12)
        self.assertEqual(sc.task_files(), [])
        sc.assert_modes_clean(self)

    def test_05_input_stage_traversal_symlink_package_and_space_rejected(self) -> None:
        sc = self.make_sandbox("bad_stage")
        good = json.dumps(make_native_backup()).encode()
        (sc.upload / "ok").write_bytes(good)
        bad_reqs = [
            stage_req("../escape", len(good), "json"),
            stage_req("a/b", len(good), "json"),
            stage_req("..", len(good), "json"),
            stage_req("", len(good), "json"),
            stage_req("ok", len(good) + 5, "json"),
            stage_req("ok", "123", "json"),
            stage_req("ok", len(good), "xml"),
            stage_req("ok", len(good), "json", filename="../../evil.sh"),
            stage_req("ok", len(good), "json", filename="a/b.json"),
            stage_req("ok", len(good), "json", unexpected=1),
        ]
        for r in bad_reqs:
            before = sc.store.read_bytes()
            out = sc.call("input.stage", r)["out"]
            self.assertIn(out["kind"], ("error",))
            self.assertIn(out["data"]["code"], ("INVALID_REQUEST", "INVALID_INPUT"))
            self.assertEqual(out["data"]["writes"], 0)
            self.assertEqual(sc.store.read_bytes(), before)
        dup_raw = compact(stage_req("ok", len(good))).replace('"byteCount":', '"byteCount":1,"byteCount":')
        self.assert_fault(sc.call("input.stage", raw=dup_raw)["out"], "INVALID_REQUEST", "input.stage")

        sym = sc.upload / "sym_link"
        sym.symlink_to(sc.upload / "ok")
        self.assert_fault(sc.call("input.stage", stage_req("sym_link", len(good), "json"))["out"], "INVALID_INPUT", "input.stage")
        pkg_bytes = b"\x1f\x8b\x08\x00binarygarbage\x00\xff\xfe"
        (sc.upload / "pkg.tar.gz").write_bytes(pkg_bytes)
        self.assert_fault(sc.call("input.stage", stage_req("pkg.tar.gz", len(pkg_bytes), "json"))["out"], "INVALID_INPUT", "input.stage")
        (sc.upload / "pkg.json").write_bytes(json.dumps({"format": "fancyss-package", "schema_version": 2}).encode())
        r_pkg = sc.call("input.stage", stage_req("pkg.json", len(json.dumps({"format": "fancyss-package", "schema_version": 2}).encode()), "json"))["out"]
        self.assert_fault(r_pkg, "INVALID_INPUT", "input.stage")

        # Low space at input.stage.
        small = sc.stage_bytes("ok2", good, "json", extra_env={"FSS4_FREE_BYTES": "512"})
        self.assert_fault(small["out"], "NO_SPACE", "input.stage")
        small2 = sc.stage_bytes("ok2", good, "json", extra_env={"FSS4_FAULT": "low_space"})
        self.assert_fault(small2["out"], "NO_SPACE", "input.stage")
        # Verify no partial staged data records from rejected uploads.
        self.assertEqual(list((sc.txn / "inputs").glob("*.data")) if (sc.txn / "inputs").exists() else [], [])
        sc.assert_modes_clean(self)

    def test_06_malicious_legacy_script_rejected_and_never_executed(self) -> None:
        sc = self.make_sandbox("evil_sh")
        marker_file = sc.dir / "PWNED_SENTINEL"
        cases = [
            b"dbus set ss_basic_mode=7\nrm -rf /tmp/whatever\n",
            b"dbus set ss_basic_mode='7'; touch " + str(marker_file).encode() + b"\n",
            b'dbus set ss_basic_mode="$(touch ' + str(marker_file).encode() + b')"\n',
            b"dbus set ss_basic_mode=`touch " + str(marker_file).encode() + b"`\n",
            b"source /tmp/evil.sh\ndbus set ss_basic_mode='7'\n",
            b". /tmp/evil.sh\ndbus set ss_basic_mode='7'\n",
            b"dbus set PATH=/bin/sh\n",
            b"dbus set ssconf_basic_../x=1\n",
            b"dbus set ss_basic_mode='1'\ndbus set ss_basic_mode='2'\n",
            b"dbus set ss_basic_mode='unclosed\n",
            b"dbus set ss_basic_mode=7 | sh\n",
            b"dbus set ss_basic_mode=$(id)\n",
            b"dbus set ss_basic_mode='7'\n#!/bin/bash\neval 'x'\n",
            b"\n# only comments, no assignments\n",
            b"dbus set ss_basic_mode=\"a\\qb\"\n",
        ]
        for raw in cases:
            (sc.upload / "evil.sh").write_bytes(raw)
            before_store = sc.store.read_bytes()
            out = sc.call("input.stage", stage_req("evil.sh", len(raw), "legacy"))["out"]
            self.assert_fault(out, "INVALID_INPUT", "input.stage")
            self.assertEqual(sc.store.read_bytes(), before_store)
            self.assertFalse(marker_file.exists(), "legacy payload executed!")
            self.assertEqual(list((sc.txn / "inputs").glob("*.data")) if (sc.txn / "inputs").exists() else [], [])

        # Single-quoted literal containing $() is pure string data (never executed); staged as data only, no business write.
        inert = b"dbus set ss_basic_mode='$(touch " + str(marker_file).encode() + b")'" + bytes([10])
        (sc.upload / "inert.sh").write_bytes(inert)
        before_inert = sc.store.read_bytes()
        out_inert = sc.call("input.stage", stage_req("inert.sh", len(inert), "legacy"))["out"]
        self.assertEqual(out_inert["kind"], "response", json.dumps(out_inert))
        self.assertFalse(marker_file.exists(), "single-quoted literal executed!")
        self.assertEqual(sc.store.read_bytes(), before_inert)

    def test_07_truncated_json_and_legacy_rejected(self) -> None:
        sc = self.make_sandbox("trunc")
        jb = json.dumps(make_native_backup()).encode()
        for cut in (jb[:40], jb[:-5], jb + b"\n{trailing"):
            (sc.upload / "bad.json").write_bytes(cut)
            self.assert_fault(sc.call("input.stage", stage_req("bad.json", len(cut), "json"))["out"], "INVALID_INPUT", "input.stage")
        lb = make_legacy_bytes()
        for raw in (lb[:-20], lb + b"dbus set ss_basic_dns_plan\n"):
            (sc.upload / "bad.sh").write_bytes(raw)
            self.assert_fault(sc.call("input.stage", stage_req("bad.sh", len(raw), "legacy"))["out"], "INVALID_INPUT", "input.stage")
        self.assertEqual(sc.read_store()["savedRevision"], 12)
        self.assertFalse(sc.task_files())

    def test_08_preflight_readonly_order_refs_acl_and_preferences(self) -> None:
        for schema in (1, 2):
            sc = self.make_sandbox(f"pf_{schema}", schema=schema)
            jb = json.dumps(make_native_backup(order=("41", "2", "8"))).encode()
            lb = make_legacy_bytes(line_order=(41, 2, 8))
            hj = self.stage_ok(sc, "native.sh", jb, "legacy")
            hl = self.stage_ok(sc, "legacy.json", lb, "json")

            tree_before = tree_snapshot(sc.txn)
            store_before = sc.store.read_bytes()
            pj = sc.call("input.preflight", preflight_req(hj))["out"]
            pl = sc.call("backup.preflight", preflight_req(hl, "backup.preflight"))["out"]
            self.assertEqual(tree_snapshot(sc.txn), tree_before, "preflight modified txn dir")
            self.assertEqual(sc.store.read_bytes(), store_before, "preflight modified store")
            self.assertEqual(pj["kind"], "response", json.dumps(pj))
            d_j = pj["data"]
            self.assertEqual(sorted(d_j.keys()), sorted(PREFLIGHT_OUT_KEYS))
            self.assertEqual(d_j["format"], "json")
            self.assertEqual(d_j["summary"]["order"], ["41", "2", "8"])
            self.assertEqual(d_j["summary"]["current"], "41")
            self.assertEqual(d_j["summary"]["failover"], "8")
            self.assertEqual(d_j["summary"]["acl"]["matchCount"], 2)
            self.assertEqual(d_j["summary"]["acl"]["emptyMatchCount"], 1)
            refs = d_j["summary"]["references"]
            self.assertEqual(refs["system"]["binding"], "fixed")
            self.assertEqual(refs["front"]["binding"], "inherit")
            self.assertEqual(refs["ipv6Node"]["binding"], "fixed")
            self.assertEqual(d_j["summary"]["preferences"]["ipv4Only"], {"present": False, "effective": "0"})
            for k in OPT_KEYS:
                self.assertEqual(d_j["summary"]["preferences"]["optimization"][k], {"present": False, "effective": "0"})
            self.assertEqual(d_j["businessWrites"], 0)

            d_l = pl["data"]
            self.assertEqual(d_l["format"], "legacy")
            self.assertEqual(d_l["summary"]["order"], ["2", "8", "41"], "legacy uses numeric order not script line order")
            self.assertEqual(refs["system"]["binding"], "fixed")
            lrefs = d_l["summary"]["references"]
            self.assertEqual(lrefs["front"]["binding"], "none", "legacy dialer NONE is none not inherit")
            self.assertEqual(d_l["summary"]["preferences"]["ipv4Only"]["present"], False)
            # Preflight validates envelope strictly and duplicate keys rejected.
            self.assert_fault(sc.call("input.preflight", raw=compact(preflight_req(hj)).replace('"inputHandle":', '"inputHandle":"x","inputHandle":'))["out"],
                              "INVALID_REQUEST", "input.preflight")
            wrong_m = sc.call("input.preflight", {"v": 1, "method": "backup.preflight", "kind": "request", "data": {"inputHandle": hj}})["out"]
            self.assert_fault(wrong_m, "INVALID_REQUEST", "input.preflight")

    def test_09_restore_both_formats_both_store_schemas_and_readback(self) -> None:
        for fmt in ("json", "legacy"):
            for schema in (1, 2):
                sc = self.make_sandbox(f"rest_{fmt}_{schema}", schema=schema)
                content = json.dumps(make_native_backup(order=("41", "2", "8"))).encode() if fmt == "json" else make_legacy_bytes()
                ih = self.stage_ok(sc, "b.file", content, "auto")
                pv = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]
                self.assertEqual(pv["kind"], "response", json.dumps(pv))
                p = pv["data"]
                self.assertEqual(sorted(p.keys()), sorted(PLAN_KEYS))
                self.assertEqual(p["scope"], ["backup.restore"])
                self.assertEqual(p["untouched"], ["binaryVersion", "packageArchive", "pluginVersion", "otherDrafts"])
                cf = sc.confirm(p, f"U_R_{fmt}_{schema}")["out"]
                self.assert_receipt(cf, "change.confirm", "loaded", 13, 13)
                self.assertEqual(cf["data"]["runEpoch"], 8)
                q = sc.query(f"U_R_{fmt}_{schema}")["out"]
                self.assert_receipt(q, "change.query", "loaded", 13, 13)

                st = sc.read_store()
                self.assertEqual((st["savedRevision"], st["loadedRevision"], st["epoch"]["runEpoch"]), (13, 13, 8))
                self.assertEqual(st["loadedKv"], st["kv"], "loaded snapshot equals saved snapshot after verified load")
                self.assertEqual(st["kv"]["ss_basic_enable"], "0")
                self.assertEqual(st["kv"]["ss_basic_dns_plan"], "2")
                self.assertEqual(st["kv"]["ss_basic_version_local"], "3.6.10")
                for k in OPT_KEYS:
                    self.assertEqual(st["kv"].get(k, "0"), "0")
                if fmt == "json":
                    self.assertEqual(st["kv"]["ss_acl_match_1"], "")
                    if schema == 2:
                        self.assertEqual(st["kv"]["fss_node_order"], "41,2,8")
                        self.assertEqual(st["kv"]["fss_node_current"], "41")
                        self.assertEqual(st["kv"]["fss_node_failover_backup"], "8")
                        nd41 = json.loads(st["kv"]["fss_node_41"])
                        self.assertEqual(nd41["_identity"], "u41")
                        self.assertEqual(nd41["hy2_pass"], f"{PW_MARKER}-hy2")
                    else:
                        self.assertEqual(st["kv"]["ssconf_basic_node"], "41")
                        self.assertEqual(st["kv"]["ss_failover_s4_3"], "8")
                else:
                    if schema == 2:
                        self.assertEqual(st["kv"]["fss_node_order"], "2,8,41")
                        self.assertEqual(st["kv"]["fss_node_current"], "2")
                        nd41 = json.loads(st["kv"]["fss_node_41"])
                        self.assertEqual(nd41["password"], f"{PW_MARKER}-L41")
                    else:
                        self.assertEqual(st["kv"]["ssconf_basic_password_41"], f"{PW_MARKER}-L41")
                        self.assertEqual(st["kv"]["ss_acl_default_ports"], "443,8443")
                        self.assertNotIn("ss_acl_default_port", st["kv"])
                # Staged plaintext removed at task end; independent recovery point retained; modes clean.
                self.assertEqual(list((sc.txn / "inputs").glob("*.data")), [])
                rec = json.loads((sc.txn / "recovery" / f"{p['planId']}.json").read_text())
                self.assertTrue((sc.txn / "recovery" / rec["preimageDataFile"]).exists())
                sc.assert_modes_clean(self)

    def test_10_independent_recovery_point_and_disk_budget_enforced(self) -> None:
        # Missing preimage data -> confirm rejected zero writes, no task accepted, retry after restoring preimage works.
        sc = self.make_sandbox("rec_missing")
        content = json.dumps(make_native_backup()).encode()
        ih = self.stage_ok(sc, "b.json", content)
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        rec = json.loads((sc.txn / "recovery" / f"{p['planId']}.json").read_text())
        pd = sc.txn / "recovery" / rec["preimageDataFile"]
        saved_pd = pd.read_bytes()
        pd.unlink()
        before = sc.store.read_bytes()
        out = sc.confirm(p, "U_REC_MISS")["out"]
        self.assert_fault(out, "CONFLICT", "change.confirm", "recovery")
        self.assertEqual(sc.store.read_bytes(), before)
        self.assertEqual(sc.task_files(), [])
        self.assertEqual(sc.executor_runs(), 0)

        # Corrupted preimage bytes -> rejected; restore exact preimage bytes -> retry same plan/rid succeeds.
        pd.write_bytes(b"tampered preimage")
        self.assert_fault(sc.confirm(p, "U_REC_MISS")["out"], "CONFLICT", "change.confirm", "recovery")
        pd.write_bytes(saved_pd)
        self.assert_receipt(sc.confirm(p, "U_REC_MISS")["out"], "change.confirm", "loaded", 13, 13)

        # Low space at confirm: precheck NO_SPACE with zero task/store writes; space restored -> retry succeeds.
        sc2 = self.make_sandbox("no_space_confirm")
        ih2 = self.stage_ok(sc2, "b.json", content)
        p2 = sc2.preview(restore_preview_data(12, EPOCH_R12, ih2))["out"]["data"]
        before2 = sc2.store.read_bytes()
        low = sc2.call("change.confirm", confirm_req(p2, "U_LOW_S"), extra_env={"FSS4_FREE_BYTES": "1024"})["out"]
        self.assert_fault(low, "NO_SPACE", "change.confirm", "space")
        self.assertEqual(sc2.store.read_bytes(), before2)
        self.assertEqual(sc2.task_files(), [])
        self.assert_receipt(sc2.confirm(p2, "U_LOW_S")["out"], "change.confirm", "loaded")

        # Low space at preview rejected with NO_SPACE and no plan persisted.
        sc3 = self.make_sandbox("no_space_prev")
        ih3 = self.stage_ok(sc3, "b.json", content)
        lp = sc3.preview(restore_preview_data(12, EPOCH_R12, ih3), extra_env={"FSS4_FREE_BYTES": "1"})["out"]
        self.assert_fault(lp, "NO_SPACE", "change.preview", "space")
        self.assertEqual(sc3.task_files(), [])

    def test_11_two_uploads_selected_digest_and_tamper_input_changed(self) -> None:
        sc = self.make_sandbox("double_upload")
        b1 = make_native_backup(order=("2", "8", "41"), node_current="2")
        b2 = make_native_backup(order=("8", "2", "41"), node_current="8")
        c1 = json.dumps(b1).encode()
        c2 = json.dumps(b2).encode()
        h1 = self.stage_ok(sc, "F1.json", c1, "json")
        # Advance mtime on second upload to try to lure latest-file selection.
        future = time.time() + 3600
        os.utime(sc.upload / "F1.json", (future - 2000, future - 2000))
        h2 = self.stage_ok(sc, "F2.json", c2, "json")
        self.assertNotEqual(h1, h2)
        self.assertNotIn(h1, str(h2))

        p = sc.preview(restore_preview_data(12, EPOCH_R12, h1))["out"]["data"]
        # Tamper staged payload bytes of selected handle F1 (simulate confirming F2 instead).
        hkey1 = h1[1:]
        data1 = sc.txn / "inputs" / f"{hkey1}.data"
        orig_bytes = data1.read_bytes()
        data1.write_bytes(c2)
        before = sc.store.read_bytes()
        bad = sc.confirm(p, "U_SWAP")["out"]
        self.assert_fault(bad, "INPUT_CHANGED", "change.confirm")
        self.assertEqual(sc.store.read_bytes(), before)
        self.assertEqual(sc.executor_runs(), 0)
        self.assertEqual(sc.task_files(), [])

        # Restore staged bytes -> selected original file F1 is what executes (never newest F2).
        data1.write_bytes(orig_bytes)
        self.assert_receipt(sc.confirm(p, "U_SWAP")["out"], "change.confirm", "loaded", 13, 13)
        st = sc.read_store()
        self.assertEqual(st["kv"]["fss_node_order"], "2,8,41")
        self.assertEqual(st["kv"]["fss_node_current"], "2")
        # Handle is consumed once; new preview with same handle denied without store writes.
        p2 = sc.preview(restore_preview_data(13, st["epoch"], h1))["out"]
        self.assert_fault(p2, "INPUT_USED", "change.preview")

        # Pure double-upload without tamper: newer F2 present never overrides plan's selected F1.
        sc2 = self.make_sandbox("choose_f1")
        ha = self.stage_ok(sc2, "A.json", c1)
        self.stage_ok(sc2, "B.json", c2)
        os.utime(sc2.upload / "B.json", (future, future))
        pa = sc2.preview(restore_preview_data(12, EPOCH_R12, ha))["out"]["data"]
        self.assert_receipt(sc2.confirm(pa, "U_CHOOSE_A")["out"], "change.confirm", "loaded")
        self.assertEqual(sc2.read_store()["kv"]["fss_node_order"], "2,8,41")

    def test_12_secondary_confirmation_grant_file_and_clear_draft_cancel(self) -> None:
        sc = self.make_sandbox("grant_clear")
        # Restore without grant -> GRANT_REQUIRED.
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        no_g = sc.preview(restore_preview_data(12, EPOCH_R12, ih, grant=None))["out"]
        self.assert_fault(no_g, "GRANT_REQUIRED", "change.preview", "grantId")

        # Grant file bound to backup.restore -> clear preview FORBIDDEN; restore allowed.
        gf = sc.dir / "grant.json"
        gf.write_text(json.dumps({"grantId": GRANT_MARKER, "scope": "backup.restore"}), encoding="utf-8")
        gf.chmod(0o600)
        c_wrong = sc.preview(clear_preview_data(12, EPOCH_R12), extra_env={"FSS4_GRANT_FILE": str(gf)})["out"]
        self.assert_fault(c_wrong, "FORBIDDEN", "change.preview", "grantId")
        r_env = {"FSS4_GRANT_FILE": str(gf)}
        pv_r = sc.preview(restore_preview_data(12, EPOCH_R12, ih), extra_env=r_env)["out"]
        self.assertEqual(pv_r["kind"], "response", json.dumps(pv_r))

        # Clear draft preview -> cancel (no confirm) leaves store and business keys byte-identical and no tasks.
        before = sc.store.read_bytes()
        pc = sc.preview(clear_preview_data(12, EPOCH_R12, mode="nodes"), extra_env={"FSS4_GRANT_FILE": None})["out"]
        self.assertEqual(pc["kind"], "response", json.dumps(pc))
        p_clear = pc["data"]
        self.assertEqual(p_clear["scope"], ["backup.clear"])
        self.assertEqual(sc.store.read_bytes(), before)
        self.assertEqual(sc.task_files(), [], "clear preview draft must not create task records")
        tree_after_preview = tree_snapshot(sc.txn)
        q_unknown = sc.query("U_NEVER_CONFIRMED")["out"]
        self.assert_fault(q_unknown, "RECEIPT_UNAVAILABLE", "change.query", writes=None)
        self.assertEqual(tree_snapshot(sc.txn), tree_after_preview, "cancel/query changed files")
        self.assertEqual(sc.store.read_bytes(), before)

        # Clear with inputHandle non-null rejected; clear with grant file mismatch scope denied above; now confirm nodes-only clear.
        bad_clear = sc.preview(clear_preview_data(12, EPOCH_R12, inputHandle=ih))["out"]
        self.assert_fault(bad_clear, "INVALID_REQUEST", "change.preview")
        r_nodes = sc.confirm(p_clear, "U_CLEAR_NODES")["out"]
        self.assert_receipt(r_nodes, "change.confirm", "loaded", 13, 13)
        st = sc.read_store()
        self.assertNotIn("fss_node_2", st["kv"])
        self.assertNotIn("fss_node_8", st["kv"])
        self.assertEqual(st["kv"]["fss_node_order"], "")
        self.assertEqual(st["kv"]["ss_basic_mode"], "7", "nodes-only clear retains global settings")
        self.assertEqual(st["loadedKv"]["ss_basic_dns_plan"], st["kv"]["ss_basic_dns_plan"])
        # Recovery point preimage still retained after clear (never deletes last verified preimage).
        rec = json.loads((sc.txn / "recovery" / f"{p_clear['planId']}.json").read_text())
        self.assertTrue((sc.txn / "recovery" / rec["preimageDataFile"]).exists())
        sc.assert_modes_clean(self)

    def test_13_clear_all_and_subscriptions_and_independent_scope(self) -> None:
        # Clear all: 4.0 new-install defaults for internal prefs, version keys retained, next_id not reused.
        sc = self.make_sandbox("clear_all")
        st0 = sc.read_store()
        st0["kv"]["fss_node_next_id"] = "99"
        sc.write_store(st0)
        p = sc.preview(clear_preview_data(12, st0["epoch"], mode="all"))["out"]["data"]
        self.assertIn("write_clear_candidate", p["effects"])
        self.assert_receipt(sc.confirm(p, "U_CLR_ALL")["out"], "change.confirm", "loaded", 13, 13)
        st = sc.read_store()
        self.assertEqual(st["kv"]["ss_basic_version_local"], "3.6.10")
        self.assertEqual(st["kv"]["fss_node_next_id"], "99")
        self.assertEqual(st["kv"]["ss_basic_node_ipv4_only"], "0")
        for k in OPT_KEYS:
            self.assertEqual(st["kv"][k], "0")
        self.assertFalse([k for k in st["kv"] if k.startswith("ss_acl_")])
        self.assertFalse([k for k in st["kv"] if k.startswith("fss_node_") and k[9:].isdigit()])

        # Clear subscriptions only: removes subscription nodes and resets only pointers pointing to them.
        sc2 = self.make_sandbox("clear_subs")
        st2 = sc2.read_store()
        sub_node = node_doc(8, "4", _source="subscribe", _profile_id="prof-1")
        st2["kv"]["fss_node_8"] = json.dumps(sub_node)
        st2["kv"]["fss_node_failover_backup"] = "41"
        sc2.write_store(st2)
        p2 = sc2.preview(clear_preview_data(12, st2["epoch"], mode="subscriptions"))["out"]["data"]
        self.assert_receipt(sc2.confirm(p2, "U_CLR_SUBS")["out"], "change.confirm", "loaded")
        kv = sc2.read_store()["kv"]
        self.assertNotIn("fss_node_8", kv)
        self.assertIn("fss_node_2", kv)
        self.assertIn("fss_node_41", kv)
        self.assertEqual(kv["fss_node_current"], "2", "unaffected current node retained")
        self.assertEqual(kv["fss_node_failover_backup"], "41", "unaffected fallback pointing to local node 41 retained")

    def test_14_fault_pre_write_zero_write_retry_and_test_mode_gating(self) -> None:
        sc = self.make_sandbox("pre_write")
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        before = sc.store.read_bytes()
        out = sc.call("change.confirm", confirm_req(p, "U_PRE"), extra_env={"FSS4_FAULT": "pre_write"})["out"]
        r = self.assert_receipt(out, "change.confirm", "failed", 12, 12)
        self.assertEqual((r["guardState"], r["rollback"], r["nextAction"]), ("unchanged", "not_required", "preview"))
        self.assertEqual(sc.store.read_bytes(), before)
        self.assertEqual(sc.executor_runs(), 0)
        task = sc.task_by_rid("U_PRE")
        self.assertEqual(task["businessWrites"], 0)
        # businessWrites=0 failed task leaves plan consumable for a new requestId.
        self.assert_receipt(sc.confirm(p, "U_PRE_RETRY")["out"], "change.confirm", "loaded", 13, 13)
        self.assertEqual(sc.executor_runs(), 1)
        self.assertEqual(sc.confirm(p, "U_PRE")["out"]["data"], r, "original failed rid keeps original receipt")
        self.assertEqual(sc.executor_runs(), 1)

        # FSS4_TEST_MODE != 1 disables fault injection.
        sc2 = self.make_sandbox("fault_gate")
        content_gate = json.dumps(make_native_backup()).encode()
        st_gate = sc2.stage_bytes("b.json", content_gate, extra_env={"FSS4_TEST_MODE": "0"})["out"]
        self.assertEqual(st_gate["kind"], "response", st_gate)
        p2 = sc2.preview(restore_preview_data(12, EPOCH_R12, st_gate["data"]["inputHandle"]),
                         extra_env={"FSS4_TEST_MODE": "0"})["out"]["data"]
        store_before_gate = sc2.store.read_bytes()
        out2 = sc2.confirm(p2, "U_GATE", extra_env={
            "FSS4_TEST_MODE": "0", "FSS4_FAULT": "pre_write", "FSS4_PREVIEW_NOW_EPOCH": str(T0 - 100000)
        })["out"]
        # Fault and PREVIEW_NOW fixtures are all inert when FSS4_TEST_MODE != 1: preview/confirm use real clock and writes succeed.
        self.assert_receipt(out2, "change.confirm", "loaded", 13, 13)
        self.assertNotEqual(sc2.store.read_bytes(), store_before_gate)
        self.assertEqual(sc2.executor_runs(), 1)

    def test_15_fault_mid_write_reverse_compensation_verified(self) -> None:
        sc = self.make_sandbox("mid_write")
        pre_kv = sc.read_store()["kv"]
        pre_lkv = sc.read_store()["loadedKv"]
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        out = sc.call("change.confirm", confirm_req(p, "U_MID"), extra_env={"FSS4_FAULT": "mid_write"})["out"]
        r = self.assert_receipt(out, "change.confirm", "old_running", 14, 12)
        self.assertEqual(r["guardState"], "restored")
        self.assertEqual(r["rollback"], "restored")
        st = sc.read_store()
        self.assertEqual(st["kv"], pre_kv, "persisted kv restored to exact preimage values")
        self.assertEqual(st["loadedKv"], pre_lkv, "old runtime snapshot untouched")
        self.assertEqual(st["loadedRevision"], 12)
        task = sc.task_by_rid("U_MID")
        step_names = [s["stage"] for s in task["stepLog"]]
        self.assertIn("compensated", step_names)
        self.assertTrue(any(s.startswith("rollback_") for s in step_names))
        self.assertEqual(sc.query("U_MID")["out"]["data"], r)
        # Guard released/restored -> a fresh new plan can confirm cleanly without reconcile.
        st_now = sc.read_store()
        ih2 = self.stage_ok(sc, "b2.json", json.dumps(make_native_backup(order=("2", "41", "8"))).encode())
        pv2 = sc.preview(restore_preview_data(st_now["savedRevision"], st_now["epoch"], ih2))["out"]
        self.assertEqual(pv2["kind"], "response", json.dumps(pv2))
        self.assert_receipt(sc.confirm(pv2["data"], "U_AFTER_MID")["out"], "change.confirm", "loaded")
        sc.assert_modes_clean(self)

    def test_16_fault_rollback_ok_and_fault_spec_unverified_readback_or_undo(self) -> None:
        for fault_name in ("rollback_ok",):
            sc = self.make_sandbox("rb_ok")
            ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
            p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
            out = sc.call("change.confirm", confirm_req(p, "U_RBOK"), extra_env={"FSS4_FAULT": fault_name})["out"]
            self.assert_receipt(out, "change.confirm", "old_running", 14, 12)
            self.assertEqual(out["data"]["rollback"], "restored")

        for spec in ('{"readback": false, "undo": true}', '{"undo": false}'):
            sc = self.make_sandbox("rb_spec")
            ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
            p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
            out = sc.call("change.confirm", confirm_req(p, "U_SPEC"),
                          extra_env={"FSS4_FAULT": "mid_write", "FSS4_FAULT_SPEC": spec})["out"]
            r = self.assert_receipt(out, "change.confirm")
            self.assertIn(r["state"], ("protected", "unknown"), json.dumps(r))
            self.assertIsNone(r["loadedRevision"])
            self.assertIn(r["guardState"], ("active", "unknown"))
            self.assertIn(r["rollback"], ("failed", "unavailable"))
            rec_p = sc.txn / "recovery" / f"{p['planId']}.json"
            self.assertTrue(rec_p.exists(), "snapshot must be retained on unverified rollback")
            task = sc.task_by_rid("U_SPEC")
            self.assertTrue(task.get("retainSnapshot"), "task records snapshot retention requirement")
            # Next new confirm blocked for reconcile.
            ep_now = sc.read_store()["epoch"]
            pv2 = sc.preview(restore_preview_data(sc.read_store()["savedRevision"], ep_now, ih))
            if pv2["out"]["kind"] == "response":
                self.assert_fault(sc.confirm(pv2["out"]["data"], "U_SPEC_NEXT")["out"], "CONFLICT", "change.confirm")

    def test_17_fault_load_fail_protected_and_unified_guard_blocks_all_scopes(self) -> None:
        sc = self.make_sandbox("load_fail")
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        out = sc.call("change.confirm", confirm_req(p, "U_LF"), extra_env={"FSS4_FAULT": "load_fail"})["out"]
        r = self.assert_receipt(out, "change.confirm", "protected", 13, None)
        self.assertEqual(r["guardState"], "active")
        self.assertEqual(r["nextAction"], "reconcile")
        self.assertFalse(sc.task_by_rid("U_LF")["autoRetry"] if "autoRetry" in sc.task_by_rid("U_LF") else False)
        guard_doc = json.loads((sc.txn / "guard.json").read_text())
        self.assertEqual(guard_doc["state"], "active")
        st = sc.read_store()
        self.assertEqual(st["loadedRevision"], 12, "loadedRevision not advanced without load proof")
        self.assertEqual(st["epoch"]["runEpoch"], 7)

        # Original query/replay stable and executor runs 1.
        self.assertEqual(sc.query("U_LF")["out"]["data"], r)
        self.assertEqual(sc.confirm(p, "U_LF")["out"]["data"], r)
        self.assertEqual(sc.executor_runs(), 1)

        # Unified guard blocks dns.plan too.
        dp = sc.preview({"baseRevision": st["savedRevision"], "epoch": st["epoch"], "op": "apply", "scope": ["dns.plan"],
                         "changes": [{"field": "ss_basic_dns_plan", "before": st["kv"]["ss_basic_dns_plan"], "after": "1" if st["kv"]["ss_basic_dns_plan"] != "1" else "2"}],
                         "inputHandle": None, "grantId": None})["out"]
        if dp["kind"] == "response":
            self.assert_fault(sc.confirm(dp["data"], "U_DNS_BLOCKED")["out"], "CONFLICT", "change.confirm")
        # New backup.restore also blocked by guard (CONFLICT retry reconcile).
        ih2 = self.stage_ok(sc, "b2.json", json.dumps(make_native_backup(order=("2", "8", "41"))).encode())
        pv2 = sc.preview(restore_preview_data(sc.read_store()["savedRevision"], sc.read_store()["epoch"], ih2))["out"]
        self.assertEqual(pv2["kind"], "response")
        self.assert_fault(sc.confirm(pv2["data"], "U_BAK_BLOCKED")["out"], "CONFLICT", "change.confirm")
        sc.assert_modes_clean(self)

    def test_18_rollback_fail_and_guard_write_failure_guard_unknown_still_blocks(self) -> None:
        sc = self.make_sandbox("rb_fail")
        pre_kv = sc.read_store()["kv"]
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        out = sc.call("change.confirm", confirm_req(p, "U_RBF"), extra_env={"FSS4_FAULT": "rollback_fail"})["out"]
        r = self.assert_receipt(out, "change.confirm", "protected", 14, None)
        self.assertEqual(r["guardState"], "active")
        self.assertEqual(r["rollback"], "failed")
        self.assertNotEqual(sc.read_store()["kv"], pre_kv, "partial write residual visible rather than fake restored")
        self.assertTrue((sc.txn / "recovery" / json.loads((sc.txn / "recovery" / f"{p['planId']}.json").read_text())["preimageDataFile"]).exists())

        # Guard file cannot be persisted -> guardState unknown (never claim active), still blocks new writes via task blocker.
        sc2 = self.make_sandbox("guard_mv_fail")
        sc2.add_mv_shim("/guard.json")
        ih2 = self.stage_ok(sc2, "b.json", json.dumps(make_native_backup()).encode())
        p2 = sc2.preview(restore_preview_data(12, EPOCH_R12, ih2))["out"]["data"]
        out2 = sc2.call("change.confirm", confirm_req(p2, "U_GFAIL"), extra_env={"FSS4_FAULT": "load_fail"})["out"]
        r2 = self.assert_receipt(out2, "change.confirm")
        self.assertNotEqual(r2["state"], "loaded")
        self.assertIsNone(r2["loadedRevision"])
        self.assertEqual(r2["guardState"], "unknown", "guard write failed -> guardState must be unknown")
        # New restore blocked even though guard.json was never written.
        ih3 = self.stage_ok(sc2, "b2.json", json.dumps(make_native_backup(order=("2", "8", "41"))).encode())
        pv3 = sc2.preview(restore_preview_data(sc2.read_store()["savedRevision"], sc2.read_store()["epoch"], ih3))["out"]
        self.assertEqual(pv3["kind"], "response", json.dumps(pv3))
        d_blk = self.assert_fault(sc2.confirm(pv3["data"], "U_AFTER_GFAIL")["out"], "CONFLICT", "change.confirm")
        self.assertEqual(d_blk["retry"], "reconcile")
        self.assertEqual(d_blk["observed"], "U_GFAIL")

    def test_19_sigkill_loading_old_running_and_load_written_unknown_readonly_query(self) -> None:
        # Crash before load write (coarse stage saved) -> old_running; crash after load write before final receipt -> unknown.
        for stage, expected_state in (("loading", "old_running"), ("load_written", "unknown")):
            sc = self.make_sandbox(f"kill_{stage}")
            ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
            p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
            self.start_hold_and_kill(sc, p, f"U_KILL_{stage}", stage)
            tree_before = tree_snapshot(sc.txn)
            store_before = sc.store.read_bytes()
            task_path = next(f for f in sc.task_files() if json.loads(f.read_text())["requestId"] == f"U_KILL_{stage}")
            task_bytes = task_path.read_bytes()
            q = sc.query(f"U_KILL_{stage}")["out"]
            r = self.assert_receipt(q, "change.query", expected_state, None, None if expected_state == "unknown" else 12)
            if expected_state == "old_running":
                self.assertEqual(r["savedRevision"], 13)
                self.assertEqual(r["loadedRevision"], 12)
            else:
                self.assertEqual(r["nextAction"], "reconcile")
            self.assertEqual(tree_snapshot(sc.txn), tree_before, "query modified journal files")
            self.assertEqual(sc.store.read_bytes(), store_before, "query modified business store")
            self.assertEqual(task_path.read_bytes(), task_bytes, "query rewrote non-terminal task file")

            # Unfinished non-terminal task blocks new requests (except nonblocking states).
            ih2 = self.stage_ok(sc, "b2.json", json.dumps(make_native_backup(order=("2", "8", "41"))).encode())
            pv2 = sc.preview(restore_preview_data(13, sc.read_store()["epoch"], ih2))["out"]
            self.assertEqual(pv2["kind"], "response")
            self.assert_fault(sc.confirm(pv2["data"], f"U_NEW_AFTER_KILL_{stage}")["out"], "CONFLICT", "change.confirm")

    def test_20_reply_lost_after_durable_loaded_exit75_query_loaded_once(self) -> None:
        sc = self.make_sandbox("reply_lost")
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        r = sc.call("change.confirm", confirm_req(p, "U_REPLY_B"), extra_env={"FSS4_FAULT": "reply"})
        self.assertEqual((r["rc"], r["raw"], r["stderr"]), (75, "", b""))
        self.assertEqual(sc.read_store()["loadedRevision"], 13)
        self.assertEqual(sc.executor_runs(), 1)
        self.assertEqual(list((sc.txn / "inputs").glob("*.data")), [], "staged input cleaned before reply-loss exit")
        q = sc.query("U_REPLY_B")["out"]
        self.assert_receipt(q, "change.query", "loaded", 13, 13)
        rep = sc.confirm(p, "U_REPLY_B")["out"]
        self.assertEqual(rep["data"], q["data"])
        self.assertEqual(sc.executor_runs(), 1)

    def test_21_background_store_change_preload_blocked_and_loaded_tamper_unknown(self) -> None:
        sc = self.make_sandbox("bg_change")
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        token = sc.dir / "bg.token"
        proc = subprocess.Popen(sc.shell_prefix("sh") + [str(TXN_SH), "change.confirm"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=dict(sc.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE="loading"),
                                start_new_session=True)
        proc.stdin.write(json.dumps(confirm_req(p, "U_BG")).encode())
        proc.stdin.close()
        proc.stdin = None
        try:
            deadline = time.time() + 20
            while not Path(str(token) + ".ready").exists():
                if time.time() > deadline:
                    self.fail("background hold timeout")
                time.sleep(0.05)
            st = sc.read_store()
            st["kv"]["ss_basic_mode"] = "3"
            atomic_json_write(sc.store, st)
            token.touch()
            out_b = proc.stdout.read()
            err_b = proc.stderr.read()
            proc.wait(timeout=30)
            self.assertEqual(proc.returncode, 0, err_b)
            self.assertEqual(err_b, b"")
            body = json.loads(out_b)
            self.assertNotEqual(body["data"]["state"], "loaded")
            self.assertEqual(sc.read_store()["kv"]["ss_basic_mode"], "3", "stale candidate did not clobber background write")
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            proc.stdout.close()
            proc.stderr.close()

        # Background edit before confirm -> CONFLICT storeDigest; after loaded tamper -> query unknown read-only.
        sc2 = self.make_sandbox("digest_check")
        ih2 = self.stage_ok(sc2, "b.json", json.dumps(make_native_backup()).encode())
        p2 = sc2.preview(restore_preview_data(12, EPOCH_R12, ih2))["out"]["data"]
        st2 = sc2.read_store()
        st2["kv"]["ss_basic_mode"] = "9"
        sc2.write_store(st2)
        self.assert_fault(sc2.confirm(p2, "U_PRE_BG")["out"], "CONFLICT", "change.confirm", "mockStore")
        # Fresh preview on modified store then confirm loaded then tamper loaded store.
        cur2 = sc2.read_store()
        ih3 = self.stage_ok(sc2, "b2.json", json.dumps(make_native_backup()).encode())
        p3 = sc2.preview(restore_preview_data(cur2["savedRevision"], cur2["epoch"], ih3))["out"]["data"]
        self.assert_receipt(sc2.confirm(p3, "U_TAMP_AFTER")["out"], "change.confirm", "loaded")
        st3 = sc2.read_store()
        st3["kv"]["ss_basic_mode"] = "1"
        sc2.write_store(st3)
        before_tree = tree_snapshot(sc2.txn)
        before_store = sc2.store.read_bytes()
        q = sc2.query("U_TAMP_AFTER")["out"]
        self.assert_receipt(q, "change.query", "unknown", None, None)
        self.assertEqual(q["data"]["nextAction"], "reconcile")
        self.assertEqual(sc2.store.read_bytes(), before_store)
        self.assertEqual(tree_snapshot(sc2.txn), before_tree)

    def test_22_identity_conflicts_dangling_refs_and_front_cycles_zero_write(self) -> None:
        # Duplicate _identity across nodes -> IDENTITY_CONFLICT at preflight and preview with zero writes.
        sc = self.make_sandbox("dup_id")
        b = make_native_backup()
        b["nodes"][1]["_identity"] = b["nodes"][0]["_identity"]
        ih = self.stage_ok(sc, "dup.json", json.dumps(b).encode())
        pf = sc.call("input.preflight", preflight_req(ih))["out"]["data"]
        self.assertEqual(pf["state"], "invalid")
        self.assertFalse(pf["allowed"])
        self.assertTrue(any(i["code"] == "IDENTITY_CONFLICT" for i in pf["issues"]))
        before = sc.store.read_bytes()
        pv = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]
        self.assert_fault(pv, "IDENTITY_CONFLICT", "change.preview")
        self.assertEqual(sc.store.read_bytes(), before)

        # Dangling current node locator -> DANGLING_CURRENT_REF and zero writes.
        b2 = make_native_backup(node_current="99")
        ih2 = self.stage_ok(sc, "dangle.json", json.dumps(b2).encode())
        pf2 = sc.call("input.preflight", preflight_req(ih2))["out"]["data"]
        self.assertFalse(pf2["allowed"])
        self.assertTrue(any(i["code"] == "DANGLING_CURRENT_REF" for i in pf2["issues"]))
        self.assert_fault(sc.preview(restore_preview_data(12, EPOCH_R12, ih2))["out"], "DANGLING_CURRENT_REF", "change.preview")

        # Empty failover preserved and never backfilled to first node.
        b3 = make_native_backup(node_failover_backup="")
        ih3 = self.stage_ok(sc, "nofb.json", json.dumps(b3).encode())
        self.assertTrue(sc.preview(restore_preview_data(12, EPOCH_R12, ih3))["out"]["kind"] == "response")
        # uidMap conflict via metadata file.
        md = sc.dir / "metadata.json"
        md.write_text(json.dumps({"uidMap": [{"locator": 2, "uid": "A:uX", "identity": "u2"}]}), encoding="utf-8")
        b4 = make_native_backup()
        b4["nodes"][0]["_id"] = "2"
        b4["node_order"] = ["2"]
        b4["nodes"] = [n for n in b["nodes"] if n["_id"] == "2"] or [node_doc(2, "4")]
        b4["nodes"][0]["_identity"] = "different-identity"
        b4["node_order"] = ["2"]
        b4["node_current"] = "2"
        b4["node_failover_backup"] = ""
        ih4 = self.stage_ok(sc, "uidclash.json", json.dumps(b4).encode())
        pf4 = sc.call("input.preflight", preflight_req(ih4), extra_env={"FSS4_METADATA_FILE": str(md)})["out"]["data"]
        self.assertIn("IDENTITY_CONFLICT", [i["code"] for i in pf4["issues"]])

        # Front chain cycle 2 -> 8 -> 2 blocks preview.
        bc = make_native_backup()
        bc["nodes"][0]["_id"] = "2"
        n2 = node_doc(2, "4", _dialer_proxy="8")
        n8 = node_doc(8, "4", _dialer_proxy="2")
        bc["nodes"] = [n2, n8]
        bc["node_order"] = ["2", "8"]
        bc["node_current"] = "2"
        bc["node_failover_backup"] = ""
        bc["global"]["ss_basic_shunt_default_node"] = "2"
        bc["global"]["ss_basic_proxy_ipv6_node"] = "2"
        bc["global"]["ss_basic_block_webrtc_node"] = "2"
        ih_c = self.stage_ok(sc, "cycle.json", json.dumps(bc).encode())
        pfc = sc.call("input.preflight", preflight_req(ih_c))["out"]["data"]
        self.assertIn("FRONT_CHAIN_CYCLE", [i["code"] for i in pfc["issues"]])
        self.assert_fault(sc.preview(restore_preview_data(12, EPOCH_R12, ih_c))["out"], "FRONT_CHAIN_CYCLE", "change.preview")

    def test_23_full_lite_capability_quarantine_and_internal_switches(self) -> None:
        # Full backup with types 6, 7, 9 active reference on Lite -> CAPABILITY/FULL_ONLY_ACTIVE_REF zero writes.
        b = make_native_backup(node_current="2", node_failover_backup="8")
        b["nodes"] = [node_doc(2, "6"), node_doc(8, "7"), node_doc(41, "9")]
        b["node_order"] = ["2", "8", "41"]
        b["global"]["ss_basic_anytls_udp"] = "1"
        content = json.dumps(b).encode()

        sc_full = self.make_sandbox("cap_full", store_doc=make_store())
        hf = self.stage_ok(sc_full, "full.json", content)
        pff = sc_full.call("input.preflight", preflight_req(hf))["out"]["data"]
        self.assertTrue(pff["allowed"], json.dumps(pff["issues"]))
        self.assertEqual(pff["summary"]["capabilities"]["pkgType"], "full")

        sc_lite = self.make_sandbox("cap_lite_active", store_doc=make_store())
        hl = self.stage_ok(sc_lite, "full.json", content)
        pfl = sc_lite.call("input.preflight", preflight_req(hl), extra_env={"FSS4_PKG_TYPE": "lite"})["out"]["data"]
        self.assertFalse(pfl["allowed"])
        self.assertIn("FULL_ONLY_ACTIVE_REF", [i["code"] for i in pfl["issues"]])
        before = sc_lite.store.read_bytes()
        pvl = sc_lite.preview(restore_preview_data(12, EPOCH_R12, hl), extra_env={"FSS4_PKG_TYPE": "lite"})["out"]
        self.assert_fault(pvl, "FULL_ONLY_ACTIVE_REF", "change.preview")
        self.assertEqual(sc_lite.store.read_bytes(), before)

        # Unreferenced Full-only node on Lite: quarantined (data preserved), allowed with needs_review.
        b_unref = make_native_backup(node_current="41", node_failover_backup="")
        b_unref["nodes"] = [node_doc(41, "4"), node_doc(8, "6")]
        b_unref["node_order"] = ["41", "8"]
        b_unref["node_current"] = "41"
        b_unref["node_failover_backup"] = ""
        b_unref["global"]["ss_basic_proxy_ipv6_node"] = "41"
        b_unref["global"]["ss_basic_anytls_udp"] = "1"
        sc_q = self.make_sandbox("cap_lite_quar", store_doc=make_store())
        hq = self.stage_ok(sc_q, "unref.json", json.dumps(b_unref).encode())
        pfq = sc_q.call("input.preflight", preflight_req(hq), extra_env={"FSS4_PKG_TYPE": "lite"})["out"]["data"]
        self.assertTrue(pfq["allowed"], json.dumps(pfq["issues"]))
        self.assertEqual(pfq["state"], "needs_review")
        self.assertIn("8", pfq["quarantinedNodeIds"])
        pq = sc_q.preview(restore_preview_data(12, EPOCH_R12, hq), extra_env={"FSS4_PKG_TYPE": "lite"})["out"]["data"]
        self.assert_receipt(sc_q.confirm(pq, "U_LITE_Q")["out"], "change.confirm", "loaded", 13, 13)
        kv = sc_q.read_store()["kv"]
        self.assertIn("fss_node_8", kv, "quarantined Full-only node data must be preserved on Lite")
        self.assertNotIn("ss_basic_anytls_udp", kv, "capability-managed internal switch must not be backfilled from backup")
        for k in OPT_KEYS:
            self.assertEqual(kv[k], "0")

    def test_24_legacy_prefs_acl_default_port_and_special_chars_roundtrip(self) -> None:
        sc = self.make_sandbox("legacy_prefs", schema=2)
        extra = [
            "dbus set ss_basic_node_ipv4_only='1'",
            f"dbus set ssconf_basic_name_2={shq('名字-2')}",
            f"dbus set ssconf_basic_password_2={shq(chr(112) + 'a' + chr(39) + chr(98))}",
        ]
        raw = make_legacy_bytes(omit=("ss_acl_default_ports",)) + ("\n".join(extra) + "\n").encode("utf-8")
        # Note make_legacy_bytes already includes ss_basic_name_2 -> duplicate key would be rejected by strict parser!
        # Build clean without duplicate keys:
        lines = ["#!/bin/sh", "dbus set ssconf_basic_node='2'", "dbus set ss_failover_s4_3=''",
                 "dbus set ss_basic_dns_plan='2'", "dbus set ss_acl_default_port='8080,443'",
                 "dbus set ss_acl_match_1=''", "dbus set ss_acl_match_2='203.0.113.9'",
                 "dbus set ss_basic_node_ipv4_only='1'",
                 f"dbus set ssconf_basic_name_2={shq('名字-2')}",
                 f"dbus set ssconf_basic_password_2={shq('pa' + chr(39) + 'b-$HOME')}",
                 "dbus set ssconf_basic_type_2='4'", "dbus set ssconf_basic_name_41='n41'", "dbus set ssconf_basic_type_41='0'",
                 "dbus set ssconf_basic_name_8='n8'", "dbus set ssconf_basic_type_8='3'"]
        raw = ("\n".join(lines) + "\n").encode("utf-8")
        ih = self.stage_ok(sc, "leg.sh", raw, "json")
        pf = sc.call("input.preflight", preflight_req(ih))["out"]["data"]
        self.assertTrue(pf["allowed"], json.dumps(pf["issues"]))
        prefs = pf["summary"]["preferences"]
        self.assertEqual(prefs["ipv4Only"], {"present": True, "effective": "1"})
        for k in OPT_KEYS:
            self.assertEqual(prefs["optimization"][k], {"present": False, "effective": "0"})
            self.assertIn(k, pf["defaultsApplied"])
        self.assertEqual(pf["summary"]["acl"]["emptyMatchCount"], 1)
        self.assertEqual(pf["summary"]["acl"]["defaultPorts"], "8080,443")
        # Empty failover allowed, needs_review only for warnings (not blocking).
        self.assertEqual(pf["summary"]["failover"], "")

        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        self.assert_receipt(sc.confirm(p, "U_LEG_PREF")["out"], "change.confirm", "loaded", 13, 13)
        kv = sc.read_store()["kv"]
        self.assertEqual(kv["ss_basic_node_ipv4_only"], "1")
        self.assertEqual(kv["ss_acl_match_1"], "")
        self.assertEqual(kv["ss_acl_default_ports"], "8080,443")
        self.assertNotIn("ss_acl_default_port", kv)
        self.assertEqual(json.loads(kv["fss_node_2"])["name"], "名字-2")
        self.assertEqual(json.loads(kv["fss_node_2"])["password"], "pa'b-$HOME")
        self.assertEqual(kv["fss_node_failover_backup"], "")

    def test_25_operator_isolation_and_permissions(self) -> None:
        sc = self.make_sandbox("operator", )
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        # Operator B preflight on A's handle -> FORBIDDEN writes 0.
        pf_b = sc.call("input.preflight", preflight_req(ih), extra_env={"FSS4_OPERATOR_ID": "op-beta", "FSS4_OPERATOR_FILE": None})["out"]
        self.assert_fault(pf_b, "FORBIDDEN", "input.preflight")
        # Operator B confirm on A's inputHandle -> FORBIDDEN precheck zero writes.
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        before = sc.store.read_bytes()
        cf_b = sc.confirm(p, "U_OP_B", extra_env={"FSS4_OPERATOR_ID": "op-beta", "FSS4_OPERATOR_FILE": None})["out"]
        self.assert_fault(cf_b, "FORBIDDEN", "change.confirm")
        self.assertEqual(sc.store.read_bytes(), before)
        # Loose operator file mode rejected.
        sc.operator_file.chmod(0o644)
        self.assert_fault(sc.confirm(p, "U_OP_MODE")["out"], "FORBIDDEN", "change.confirm", "operator")
        sc.operator_file.chmod(0o600)
        self.assert_receipt(sc.confirm(p, "U_OP_OK")["out"], "change.confirm", "loaded")
        # Different operator query on A's request -> FORBIDDEN, never receipt.
        q_b = sc.query("U_OP_OK", extra_env={"FSS4_OPERATOR_ID": "op-beta", "FSS4_OPERATOR_FILE": None})["out"]
        self.assert_fault(q_b, "FORBIDDEN", "change.query")

    def test_26_paths_modes_symlink_ancestors_and_public_upload_rejected(self) -> None:
        sc = self.make_sandbox("paths")
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        # Public upload dir forbidden as txn dir.
        pub_txn = sc.upload / "txn_sub"
        r_pub = sc.preview(restore_preview_data(12, EPOCH_R12, ih), extra_env={"FSS4_TXN_DIR": str(pub_txn), "FSS4_PUBLIC_UPLOAD": str(sc.upload)})["out"]
        self.assert_fault(r_pub, "DURABILITY_UNAVAILABLE", "change.preview", "txnDir")
        self.assertFalse(pub_txn.exists())
        # Relative txnDir rejected.
        r_rel = sc.preview(restore_preview_data(12, EPOCH_R12, ih), extra_env={"FSS4_TXN_DIR": "rel-txn"})["out"]
        self.assert_fault(r_rel, "DURABILITY_UNAVAILABLE", "change.preview")
        # Existing wrong-mode txn subdir not chmodded (separate sandbox with manual txn tree).
        sc_m = self.make_sandbox("wrong_sub_mode")
        sc_m.txn.mkdir(parents=True, mode=0o700)
        for sub in ("plans", "requests", "tasks", "recovery", "plans-used"):
            (sc_m.txn / sub).mkdir(mode=0o700)
        (sc_m.txn / "plans").chmod(0o755)
        r_mode = sc_m.preview(restore_preview_data(12, EPOCH_R12, "F" + "0" * 64))["out"]
        self.assert_fault(r_mode, "DURABILITY_UNAVAILABLE", "change.preview", "txnDir")
        self.assertEqual(stat.S_IMODE((sc_m.txn / "plans").stat().st_mode), 0o755)
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        self.assert_receipt(sc.confirm(p, "U_MODE_OK")["out"], "change.confirm", "loaded")
        sc.assert_modes_clean(self)

    def test_27_credentials_handle_grant_never_in_argv_plans_tasks_logs(self) -> None:
        sc = self.make_sandbox("redact")
        b = make_native_backup()
        b["global"]["ss_basic_custom_secret"] = URL_MARKER
        b["nodes"][0]["hy2_pass"] = PW_MARKER + "-HY2SPECIAL"
        content = json.dumps(b).encode()
        ih = self.stage_ok(sc, "secret.json", content)
        pf = sc.call("input.preflight", preflight_req(ih))["out"]
        self.assertEqual(pf["kind"], "response")
        for marker in (PW_MARKER, UUID_MARKER, URL_MARKER, GRANT_MARKER):
            self.assertNotIn(marker, json.dumps(pf), "preflight leaked secret")
        pv_out = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]
        self.assertEqual(pv_out["kind"], "response")
        for marker in (PW_MARKER, UUID_MARKER, URL_MARKER, GRANT_MARKER, ih):
            self.assertNotIn(marker, json.dumps(pv_out), "preview leaked marker/handle")

        cf = sc.confirm(pv_out["data"], "U_REDACT")["out"]
        self.assert_receipt(cf, "change.confirm", "loaded")
        q = sc.query("U_REDACT")["out"]
        for marker in (PW_MARKER, UUID_MARKER, URL_MARKER, GRANT_MARKER, ih):
            self.assertNotIn(marker, json.dumps(cf), "confirm leaked")
            self.assertNotIn(marker, json.dumps(q), "query leaked")

        # jq argv trace never receives credentials, raw grant token, or raw inputHandle.
        jq_args = sc.jq_trace.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace")
        sha_args = sc.sha_trace.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace")
        for marker in (PW_MARKER, UUID_MARKER, URL_MARKER, GRANT_MARKER, ih):
            self.assertNotIn(marker, jq_args, f"marker in jq argv: {marker}")
            self.assertNotIn(marker, sha_args, f"marker in sha argv: {marker}")

        # All txn files except restricted preimage blobs contain no credential markers, no raw handle or grantId.
        for f in sc.txn.rglob("*"):
            if not f.is_file():
                continue
            data = f.read_bytes()
            for marker in (GRANT_MARKER.encode(), ih.encode()):
                self.assertNotIn(marker, data, f"leaked in {f}")
            is_preimage_blob = f.parent.name == "recovery" and (f.name.startswith("preimage-") or f.name.startswith("scope-preimage-"))
            if not is_preimage_blob:
                self.assertNotIn(PW_MARKER.encode(), data, f"password leaked into non-preimage {f}")
                self.assertNotIn(URL_MARKER.encode(), data, f"URL leaked into non-preimage {f}")
            if "inputHandle" in f.name:
                self.fail("unexpected inputHandle file")

    def test_28_sourced_exec_cli_equivalence_and_source_side_effect_free(self) -> None:
        sc = self.make_sandbox("sourced")
        content = json.dumps(make_native_backup()).encode()
        (sc.upload / "s1.json").write_bytes(content)
        before_dirs = sorted(p.relative_to(sc.dir).as_posix() for p in sc.dir.rglob("*") if p.is_dir())

        # Sourcing all new scripts alone produces no stdout/stderr and touches nothing.
        r_src = subprocess.run(
            ["sh", "-c", '. "$1"; . "$2"; printf "SOURCE_OK\\n"', "sh", str(EXEC_SH), str(BACKUP_SH)],
            env=sc.env, capture_output=True, text=True,
        )
        self.assertEqual((r_src.returncode, r_src.stdout, r_src.stderr), (0, "SOURCE_OK\n", ""))
        self.assertFalse(sc.txn.exists())

        # Compare txn CLI, exec standalone CLI, and sourced handle on identical stage input.
        req = stage_req("s1.json", len(content), "legacy")
        r_txn_cli = sc.call("input.stage", req)["out"]
        r_exec_cli = sc.call("input.stage", req, script=EXEC_SH)["out"]
        r_sourced = sc.call("input.stage", req, script=EXEC_SH, sourced=True)["out"]
        # Deterministic handle for same uploadId/fileDigest/clock: all three equal exactly.
        self.assertEqual(r_txn_cli, r_exec_cli)
        self.assertEqual(r_txn_cli, r_sourced)
        ih = r_txn_cli["data"]["inputHandle"]
        pf_txn = sc.call("input.preflight", preflight_req(ih))["out"]
        pf_exec = sc.call("input.preflight", preflight_req(ih), script=EXEC_SH)["out"]
        self.assertEqual(pf_txn, pf_exec)
        self.assertEqual(pf_txn["data"]["fileDigest"], hashlib.sha256(content).hexdigest())

        # Standalone exec CLI register + preview works too.
        r_alias_pf = sc.call("backup.preflight", preflight_req(ih, "backup.preflight"), script=EXEC_SH)["out"]
        self.assertEqual(r_alias_pf["kind"], "response")
        self.assertEqual(r_alias_pf["method"], "backup.preflight")
        sc.assert_modes_clean(self)

    def test_29_scripts_never_call_real_dbus_service_install_or_embed_them(self) -> None:
        for sh_path in (EXEC_SH, BACKUP_SH, TXN_SH):
            src = sh_path.read_text(encoding="utf-8")
            for forbidden in ("dbus get", "dbus list", "service restart", "service start", "service stop", "dummy_script.sh exec"):
                self.assertNotIn(forbidden, src, f"{sh_path.name} contains {forbidden}")
        sc = self.make_sandbox("spies_check")
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        sc.confirm(p, "U_SPY")["out"]
        sc.query("U_SPY")["out"]
        sc.call("input.preflight", preflight_req(ih))["out"]
        self.assertEqual(sc.spies_log.read_bytes(), b"")
        self.assertFalse((sc.upload / "sentinel.txt").read_bytes() != b"UPLOAD_SENTINEL\n")


    # ---- Rework coverage for shared router safety and #104 review items ----

    def reg_custom(self, sc: Scenario, script: Path, scope: str = "test.plug",
                   func: str = "tp_exec", pfunc: str | None = "tp_preview", prefunc: str | None = "tp_precheck") -> None:
        args = [scope, str(script), func]
        args.append(pfunc or "")
        args.append(prefunc or "")
        r = subprocess.run(["bash", "-c", '. "$1"; shift; fss4_exec_register "$@"', "sh", str(EXEC_SH)] + args,
                           env=sc.env, capture_output=True)
        self.assertEqual(r.returncode, 0, f"register failed: {r.stderr!r}")

    def make_plugin_module(self, path: Path, exec_body: str, precheck_body: str | None = None) -> None:
        pre = precheck_body if precheck_body is not None else "return 0"
        # Use clean preview jq without string * operator (jq has no string multiplication).
        src = r'''#!/bin/sh
tp_preview() (
	local req_file="$1" jq_bin="${FSS4_TXN_JQ:-${FSS4_JQ_BIN:-jq}}"
	"$jq_bin" -cn --slurpfile r "$req_file" '
		($r[0].data) as $d |
		{ v:1, method:"change.preview", kind:"response",
		  data:{
		    baseRevision:$d.baseRevision, epoch:$d.epoch, op:$d.op, scope:$d.scope,
		    changes:[{field:"plugin.delta", before:"0", after:"1"}],
		    effects:["plugin_step"], untouched:["unrelated"], snapshotId:"R12",
		    planId:"P1111111111111111111111111111111111111111111111111111111111111111",
		    inputDigest:"1111111111111111111111111111111111111111111111111111111111111111",
		    expiresAt:"2026-12-23T00:05:00Z", ttlSec:300 } }
'
)

tp_precheck() {
''' + pre + '''
}

tp_exec() (
	local plan_file="$1" task_file="$2" scope_state_file="$3" recovery_file="$4" fault_file="$5" out_dir="$6"
	local jq_bin="${FSS4_TXN_JQ:-jq}"
	mkdir -p "$out_dir"
''' + exec_body + '''
)
'''
        path.write_text(src, encoding="utf-8")
        path.chmod(0o755)

    def good_plugin_exec(self, extra_files: bool = True, components: str = '{"config":"verified","runtime":"verified"}') -> str:
        # Mutates mock store via router store helper and writes matching evidence via router helper.
        return r'''
	local st_file="$out_dir/store.full.json" cur_h ns run_n
	cur_h="$(fss4_exec_current_store_hash)" || exit 2
	jq '.' "$FSS4_MOCK_STORE_FILE" > "$st_file"
	jq -c '.kv.tp_marker = "1" | .kv.ss_basic_mode = (.kv.ss_basic_mode // "7") | .savedRevision = (.savedRevision + 1) | .epoch.savedRevision = .savedRevision | .loadedRevision = .savedRevision | .epoch.loadedRevision = .loadedRevision | .epoch.runEpoch = (.epoch.runEpoch + 1)' "$st_file" > "$out_dir/store.next.json"
	fss4_exec_store_write_doc "$cur_h" "$out_dir/store.next.json" || exit 3
	local st_now sv ld rn bt wn
	st_now="$FSS4_MOCK_STORE_FILE"
	sv=$(jq -r .savedRevision "$st_now"); ld=$(jq -r .loadedRevision "$st_now"); rn=$(jq -r .epoch.runEpoch "$st_now")
	bt=$(jq -r .epoch.bootId "$st_now"); wn=$(jq -r .epoch.wanEpoch "$st_now")
	jq -cn --arg rid "$FSS4_EXEC_CURRENT_RID" --argjson sv "$sv" --argjson ld "$ld" --argjson rn "$rn" --arg b "$bt" --argjson w "$wn" \
	  --arg comp '__COMP__' \
	  '{requestId:$rid, state:"loaded", savedRevision:$sv, loadedRevision:$ld, bootId:$b, wanEpoch:$w, runEpoch:$rn,
	    components:($comp|fromjson), guardState:"unchanged", rollback:"not_required", nextAction:"none", failure:null}' > "$out_dir/receipt.json"
	jq -cn '[{stage:"write_candidate", outcome:"ok"}]' > "$out_dir/stages.json"
'''.replace("__COMP__", components)

    def test_30_checkpoint_strict_path_request_and_atomic_no_store_guard(self) -> None:
        sc = self.make_sandbox("ckp_strict")
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        p = sc.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        self.assert_receipt(sc.confirm(p, "U_A")["out"], "change.confirm", "loaded")
        # Build a second distinct victim task record B (hash-named like real journal files).
        task_a = next(f for f in sc.task_files() if json.loads(f.read_text())["requestId"] == "U_A")
        doc_a = json.loads(task_a.read_text())
        rb = "U_VICTIM_B"
        hb = hashlib.sha256(rb.encode()).hexdigest()
        task_b = sc.txn / "tasks" / f"{hb}.json"
        doc_b = dict(doc_a, requestId=rb, terminal=True, stage="loaded")
        atomic_json_write(task_b, doc_b)
        task_b.chmod(0o600)

        ctx = sc.dir / "ctx_ckp"
        ctx.mkdir(mode=0o700)
        (ctx / "task.json").write_text(json.dumps(doc_a), encoding="utf-8")
        (ctx / "context.json").write_text(json.dumps({"requestId": "U_A"}), encoding="utf-8")
        for f in (ctx / "task.json", ctx / "context.json"):
            f.chmod(0o600)
        rec_file = ctx / "rec.json"
        rec_obj = dict(doc_a["receipt"], requestId="U_A", state="saved", loadedRevision=doc_a["loadedBefore"])
        rec_file.write_text(json.dumps(rec_obj), encoding="utf-8")
        rec_file.chmod(0o600)

        def ck(tf, esh="", essh="", extra_env=None):
            env = dict(sc.env, FSS4_TXN_ROOT=str(sc.txn), FSS4_TXN_WORK=str(sc.scratch),
                       FSS4_EXEC_REAL_TASK_FILE=tf, FSS4_EXEC_CTX_DIR=str(ctx), FSS4_EXEC_CURRENT_RID="U_A")
            if extra_env:
                env.update(extra_env)
            cmd = '. "$1"; FSS4_TXN_JQ=$(fss4_pick_jq); FSS4_TXN_SHA=$(fss4_pick_sha256); export FSS4_TXN_JQ FSS4_TXN_SHA; fss4_exec_checkpoint "saved" "$3" "true" "$4" "$5"'
            return subprocess.run(["bash", "-c", cmd, "sh", str(EXEC_SH), str(tf), str(rec_file), esh, essh], env=env, capture_output=True)

        store_before = sc.store.read_bytes()
        # Cross-request victim B file rejected (ctx/current request is U_A).
        self.assertNotEqual(ck(str(task_b)).returncode, 0)
        # Path traversal ../ rejected even if resolves to real file A.
        rel_trav = str(sc.txn) + "/tasks/../tasks/" + task_a.name
        self.assertNotEqual(ck(rel_trav).returncode, 0)
        # Non-hex filename and symlink task file rejected.
        bad_name = sc.txn / "tasks" / "not-hex.json"
        atomic_json_write(bad_name, doc_a); bad_name.chmod(0o600)
        self.assertNotEqual(ck(str(bad_name)).returncode, 0)
        bad_name.unlink()
        sym_t = sc.txn / "tasks" / (hashlib.sha256(b"U_SYM").hexdigest() + ".json")
        sym_t.symlink_to(task_a)
        self.assertNotEqual(ck(str(sym_t)).returncode, 0)
        sym_t.unlink()
        # Invalid expectedSavedHash format rejected.
        self.assertNotEqual(ck(str(task_a), esh="not-a-hash").returncode, 0)
        self.assertEqual(sc.store.read_bytes(), store_before)

        # Atomicity proof: mv failure on target task path -> task A unchanged (no half-written stage).
        a_bytes = task_a.read_bytes()
        sc.add_mv_shim(task_a.name)
        r_fail = ck(str(task_a), esh="a" * 64)
        self.assertNotEqual(r_fail.returncode, 0, r_fail.stderr)
        self.assertEqual(task_a.read_bytes(), a_bytes, "checkpoint must be one atomic write (no partial stage without hash)")
        # Remove mv shim from PATH for clean run.
        sc.env["PATH"] = ":".join(e for e in sc.env["PATH"].split(":") if e != sc.shim_dir.as_posix())
        r_ok = ck(str(task_a), esh="a" * 64, essh="b" * 64)
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        after_a = json.loads(task_a.read_text())
        self.assertEqual(after_a["stage"], "saved")
        self.assertEqual(after_a["expectedSavedHash"], "a" * 64)
        self.assertEqual(after_a["expectedScopeStateHash"], "b" * 64)
        self.assertFalse(after_a["terminal"])
        self.assertEqual(sc.store.read_bytes(), store_before, "checkpoint never touches store")
        self.assertFalse((sc.txn / "guard.json").exists(), "checkpoint never creates guard")
        # Clean leftover stage artifact in task journal so later assertions unaffected (sandbox isolated).

    def test_31_early_exit_clears_inflight_and_lands_terminal(self) -> None:
        # (a) Plugin script deleted after preview -> terminal failed, inflight cleared, plan not consumed, next write succeeds.
        sc = self.make_sandbox("early_missing_script")
        mod = sc.dir / "early_plugin.sh"
        self.make_plugin_module(mod, self.good_plugin_exec())
        self.reg_custom(sc, mod, scope="test.early")
        pv = sc.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["test.early"],
                         "changes": [], "inputHandle": None, "grantId": None})["out"]
        self.assertEqual(pv["kind"], "response", json.dumps(pv))
        p = pv["data"]
        mod.unlink()
        store_before = sc.store.read_bytes()
        cf = sc.confirm(p, "U_EARLY_MISS")
        self.assertEqual((cf["rc"], cf["stderr"]), (0, b""))
        r = self.assert_receipt(cf["out"], "change.confirm", "failed")
        self.assertEqual(r["nextAction"], "preview")
        self.assertEqual(sc.store.read_bytes(), store_before)
        self.assertFalse((sc.txn / "inflight.json").exists(), "inflight left after script-missing early exit")
        t = sc.task_by_rid("U_EARLY_MISS")
        self.assertTrue(t["terminal"])
        self.assertEqual(t["businessWrites"], 0)
        # Subsequent unrelated dns.plan write is NOT blocked by zero-write failed task; restore script and retry plugin plan too.
        dp = sc.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "save", "scope": ["dns.plan"],
                         "changes": [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}], "inputHandle": None, "grantId": None})["out"]
        self.assertEqual(dp["kind"], "response")
        self.assert_receipt(sc.confirm(dp["data"], "U_DNS_AFTER_EARLY")["out"], "change.confirm", "saved_only")
        self.assert_receipt(sc.query("U_EARLY_MISS")["out"], "change.query", "failed")

        # (b) Context copy failure before plugin run -> terminal failed, inflight cleared.
        sc2 = self.make_sandbox("early_ctx_fail")
        mod2 = sc2.dir / "p2.sh"
        self.make_plugin_module(mod2, self.good_plugin_exec())
        self.reg_custom(sc2, mod2, scope="test.ctx")
        pv2 = sc2.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["test.ctx"],
                           "changes": [], "inputHandle": None, "grantId": None})["out"]["data"]
        real_cp = shutil.which("cp") or "/usr/bin/cp"
        cp_shim = sc2.shim_dir / "cp"
        cp_shim.write_text(f'#!/bin/sh\nlast=""\nfor a in "$@"; do last="$a"; done\ncase "$last" in */ctx.*/task.json) exit 1 ;; esac\nexec "{real_cp}" "$@"\n', encoding="utf-8")
        cp_shim.chmod(0o755)
        cpath = sc2.env["PATH"]
        out_ctx = sc2.call("change.confirm", confirm_req(pv2, "U_CTX_FAIL"), extra_env={"PATH": f"{sc2.shim_dir}:{cpath}"})["out"]
        self.assert_receipt(out_ctx, "change.confirm", "failed")
        self.assertFalse((sc2.txn / "inflight.json").exists())
        self.assertTrue(sc2.task_by_rid("U_CTX_FAIL")["terminal"])

        # (c) Plugin exit 9 without store write -> failed terminal non-blocking; after store write + exit 9 -> unknown terminal with inflight cleared.
        sc3 = self.make_sandbox("early_exit_codes")
        mod3 = sc3.dir / "p3.sh"
        self.make_plugin_module(mod3, 'printf "[]\\n" > "$out_dir/stages.json"\nexit 9')
        self.reg_custom(sc3, mod3, scope="test.crash0")
        pv3 = sc3.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["test.crash0"],
                           "changes": [], "inputHandle": None, "grantId": None})["out"]["data"]
        self.assert_receipt(sc3.confirm(pv3, "U_CRASH0")["out"], "change.confirm", "failed")
        self.assertFalse((sc3.txn / "inflight.json").exists())
        # Zero-write crash allows new dns write immediately.
        d3 = sc3.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "save", "scope": ["dns.plan"],
                          "changes": [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}], "inputHandle": None, "grantId": None})["out"]
        self.assertEqual(d3["kind"], "response")

        sc4 = self.make_sandbox("early_exit_after_write")
        body_write_then_exit = self.good_plugin_exec() + "\nexit 9\n"
        # Overwrite exit 9 AFTER writing receipt is fine—plugin exit nonzero with store changed -> unknown.
        mod4 = sc4.dir / "p4.sh"
        self.make_plugin_module(mod4, body_write_then_exit)
        self.reg_custom(sc4, mod4, scope="test.crashw")
        pv4 = sc4.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["test.crashw"],
                           "changes": [], "inputHandle": None, "grantId": None})["out"]["data"]
        r4 = sc4.confirm(pv4, "U_CRASHW")["out"]
        self.assert_receipt(r4, "change.confirm", "unknown")
        self.assertIsNone(r4["data"]["loadedRevision"])
        self.assertFalse((sc4.txn / "inflight.json").exists())
        self.assertTrue(sc4.task_by_rid("U_CRASHW")["terminal"])
        self.assertIn(json.loads((sc4.txn / "guard.json").read_text())["state"], ("active",))

    def test_32_precheck_fault_out_strict_validation_and_fallback(self) -> None:
        sc = self.make_sandbox("fault_out")
        variants = {
            "bad_writes7": '{"code":"DENY_A","path":"scope.0","retry":"preview","writes":7,"requestId":null,"expected":null,"observed":null}',
            "bad_writes_str": '{"code":"DENY_A","path":"scope.0","retry":"preview","writes":"0","requestId":null,"expected":null,"observed":null}',
            "bad_missing_key": '{"code":"DENY_A","path":"scope.0","retry":"preview","writes":0,"requestId":null,"expected":null}',
            "bad_extra_key": '{"code":"DENY_A","path":"scope.0","retry":"preview","writes":0,"requestId":null,"expected":null,"observed":null,"extra":1}',
            "bad_nonjson": '{not valid json',
            "bad_code_type": '{"code":123,"path":"scope.0","retry":"preview","writes":0,"requestId":null,"expected":null,"observed":null}',
            "bad_path_type": '{"code":"DENY_A","path":[],"retry":"preview","writes":0,"requestId":null,"expected":null,"observed":null}',
            "bad_retry_query": '{"code":"DENY_A","path":"scope.0","retry":"query","writes":0,"requestId":null,"expected":null,"observed":null}',
            "bad_other_rid": '{"code":"DENY_A","path":"scope.0","retry":"preview","writes":0,"requestId":"OTHER","expected":null,"observed":null}',
            "bad_dup_key": '{"code":"DENY_A","code":"DENY_B","path":"scope.0","retry":"preview","writes":0,"requestId":null,"expected":null,"observed":null}',
            "good_custom": '{"code":"CUSTOM_DENY","path":"scope.0","retry":"preview","writes":0,"requestId":null,"expected":null,"observed":null}',
        }
        for tag, payload in variants.items():
            mod = sc.dir / f"prec_{tag}.sh"
            self.make_plugin_module(mod, self.good_plugin_exec(), precheck_body=f'printf \'%s\' {shq(payload)} > "$5"\nreturn 1')
            scope_name = f"test.pf.{tag}"
            self.reg_custom(sc, mod, scope=scope_name)
            pv = sc.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": [scope_name],
                             "changes": [], "inputHandle": None, "grantId": None})["out"]
            self.assertEqual(pv["kind"], "response", f"{tag} preview: {pv}")
            rid = f"U_PF_{tag}"
            cf = sc.call("change.confirm", confirm_req(pv["data"], rid))
            self.assertEqual((cf["rc"], cf["stderr"]), (0, b""))
            out = cf["out"]
            self.assertIsNotNone(out, f"{tag}: empty confirm response")
            self.assertEqual(out["kind"], "error", json.dumps(out))
            d = self.assert_fault(out, "CUSTOM_DENY" if tag == "good_custom" else "CONFLICT", "change.confirm")
            self.assertEqual(d["writes"], 0)
            self.assertFalse((sc.txn / "inflight.json").exists())
            # Precheck failure before accepted task creates no task record and never blocks subsequent prechecks.
            self.assertIsNone(sc.task_by_rid(rid))

    def test_33_scope_state_digest_preimage_and_live_change_blocking(self) -> None:
        sc = self.make_sandbox("ss_evidence")
        ss_file = sc.dir / "scope_state.json"
        raw_ss = {"liveTags": ["t1"], "runtime": {"generation": 3}}
        atomic_json_write(ss_file, raw_ss); ss_file.chmod(0o600)
        ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode())
        env_ss = {"FSS4_MOCK_SCOPE_STATE_FILE": str(ss_file)}
        pv = sc.preview(restore_preview_data(12, EPOCH_R12, ih), extra_env=env_ss)["out"]
        self.assertEqual(pv["kind"], "response", json.dumps(pv))
        p = pv["data"]
        plan_rec = json.loads((sc.txn / "plans" / f"{p['planId']}.json").read_text())
        self.assertRegex(plan_rec.get("scopeStateDigest", ""), r"^[0-9a-f]{64}$")
        rec = json.loads((sc.txn / "recovery" / f"{p['planId']}.json").read_text())
        self.assertEqual(rec["scopeStateDigest"], plan_rec["scopeStateDigest"])
        sp_file = sc.txn / "recovery" / rec["scopePreimageFile"]
        self.assertTrue(sp_file.name.startswith("scope-preimage-") and rec["scopePreimageFile"] == sp_file.name)
        self.assertEqual(stat.S_IMODE(sp_file.stat().st_mode), 0o600)
        # Scope preimage content is RAW scopeState object (no wrapper keys added).
        sp_json = json.loads(sp_file.read_text())
        self.assertEqual(sp_json, raw_ss)
        self.assertNotIn("store", sp_json)

        # Mutate current scopeState after preview -> confirm rejected with CONFLICT scopeState, zero business writes, no task/inflight.
        raw_ss2 = dict(raw_ss, liveTags=["t1", "t2"])
        atomic_json_write(ss_file, raw_ss2); ss_file.chmod(0o600)
        store_before = sc.store.read_bytes()
        cf = sc.confirm(p, "U_SS_CONF", extra_env=env_ss)["out"]
        self.assert_fault(cf, "CONFLICT", "change.confirm", "scopeState")
        self.assertEqual(sc.store.read_bytes(), store_before)
        self.assertFalse((sc.txn / "inflight.json").exists())
        self.assertIsNone(sc.task_by_rid("U_SS_CONF"))

        # Restore original scopeState -> same plan/rid retry succeeds loaded (precheck failure did not consume plan).
        atomic_json_write(ss_file, raw_ss); ss_file.chmod(0o600)
        r_ok = self.assert_receipt(sc.confirm(p, "U_SS_CONF", extra_env=env_ss)["out"], "change.confirm", "loaded", 13, 13)
        task = sc.task_by_rid("U_SS_CONF")
        self.assertRegex(task.get("expectedScopeStateHash", ""), r"^[0-9a-f]{64}$")

        # Post-loaded external scopeState tamper -> query returns unknown (loaded evidence mismatch) read-only.
        atomic_json_write(ss_file, dict(raw_ss, external="changed")); ss_file.chmod(0o600)
        before_tree = tree_snapshot(sc.txn)
        q = sc.query("U_SS_CONF", extra_env=env_ss)["out"]
        self.assert_receipt(q, "change.query", "unknown")
        self.assertEqual(tree_snapshot(sc.txn), before_tree)

        # Duplicate keys / non-object / multi-value scopeState rejected at preview with zero plan/store writes.

        # Dedicated fresh sandbox for invalid scopeState at preview (input staged with valid scopeState first).
        for idx, bad_content in enumerate(('{"a":1,"a":2}', '["not","object"]', '{"a":1}\n{"b":2}')):
            sc_b = self.make_sandbox(f"bad_ss_{idx}")
            good_ss = sc_b.dir / "good_ss.json"
            atomic_json_write(good_ss, {"ok": True}); good_ss.chmod(0o600)
            ih_b = self.stage_ok(sc_b, "b.json", json.dumps(make_native_backup()).encode(), extra_env={"FSS4_MOCK_SCOPE_STATE_FILE": str(good_ss)})
            good_ss.write_text(bad_content, encoding="utf-8"); good_ss.chmod(0o600)
            out_b = sc_b.preview(restore_preview_data(12, EPOCH_R12, ih_b), extra_env={"FSS4_MOCK_SCOPE_STATE_FILE": str(good_ss)})["out"]
            self.assertEqual(out_b["kind"], "error", json.dumps(out_b))
            self.assertEqual(out_b["data"]["code"], "CONFLICT")
            self.assertEqual(out_b["data"]["path"], "scopeState")
            self.assertEqual(list((sc_b.txn / "plans").glob("*.json")), [])
            self.assertEqual(sc_b.executor_runs(), 0)

        # Scope preimage tamper at confirm -> CONFLICT recovery, zero write.
        sc_c = self.make_sandbox("sp_tamper")
        ih_c = self.stage_ok(sc_c, "b.json", json.dumps(make_native_backup()).encode())
        p_c = sc_c.preview(restore_preview_data(12, EPOCH_R12, ih_c))["out"]["data"]
        rec_c = json.loads((sc_c.txn / "recovery" / f"{p_c['planId']}.json").read_text())
        sp_c = sc_c.txn / "recovery" / rec_c["scopePreimageFile"]
        sp_c.write_text('{"corrupted":true}', encoding="utf-8")
        before_c = sc_c.store.read_bytes()
        self.assert_fault(sc_c.confirm(p_c, "U_SP_TAMP")["out"], "CONFLICT", "change.confirm", "recovery")
        self.assertEqual(sc_c.store.read_bytes(), before_c)

    def test_34_raw_scope_state_context_and_wrapper_unwrap(self) -> None:
        for wrapper in (False, True):
            sc = self.make_sandbox(f"raw_ss_{wrapper}")
            raw_doc = {"liveTags": ["a", "b"], "inner": {"k": 7}}
            ss_file = sc.dir / "mock_ss.json"
            doc_to_write = {"schema": 1, "store": {"ignored": True}, "scopeState": raw_doc} if wrapper else raw_doc
            atomic_json_write(ss_file, doc_to_write); ss_file.chmod(0o600)
            obs_file = sc.dir / f"observed_{wrapper}.json"

            mod = sc.dir / "raw_plugin.sh"
            body = self.good_plugin_exec() + '\nfss4_exec_write_evidence "$out_dir" || exit 5; jq "." "$3" > "' + str(obs_file).replace('"', '') + '"\n'
            # Note $3 is scope_state_file (plan=$1 task=$2 scope_state=$3) -> write observed BEFORE store ops to be safe; append after still path arg intact.
            self.make_plugin_module(mod, body)
            self.reg_custom(sc, mod, scope="test.rawss")
            pv = sc.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["test.rawss"],
                             "changes": [], "inputHandle": None, "grantId": None},
                            extra_env={"FSS4_MOCK_SCOPE_STATE_FILE": str(ss_file)})["out"]
            self.assertEqual(pv["kind"], "response", json.dumps(pv))
            p = pv["data"]
            self.assert_receipt(sc.confirm(p, "U_RAW_OK", extra_env={"FSS4_MOCK_SCOPE_STATE_FILE": str(ss_file)})["out"], "change.confirm", "loaded")
            obs = json.loads(obs_file.read_text(encoding="utf-8"))
            self.assertEqual(obs, raw_doc, "plugin must receive raw scopeState object without wrapper")
            self.assertNotIn("store", obs)

    def test_35_loaded_requires_components_evidence_and_matching_scope_state(self) -> None:
        cases = [
            ("good", '{"a":"verified","b":"unchanged","c":"skipped"}', True, "loaded"),
            ("pending_comp", '{"a":"verified","b":"pending"}', True, "unknown"),
            ("failed_comp", '{"a":"failed"}', True, "unknown"),
            ("missing_ev", '{"a":"verified"}', False, "unknown"),
            ("bad_ev_digest", '{"a":"verified"}', "wrong_digest", "unknown"),
        ]
        for tag, comps, make_ev, expected_state in cases:
            sc = self.make_sandbox(f"ld_ev_{tag}")
            mod = sc.dir / "ev_plugin.sh"
            body = self.good_plugin_exec(components=comps)
            if make_ev is True:
                body += '\nfss4_exec_write_evidence "$out_dir" || exit 5\n'
            elif make_ev == "wrong_digest":
                body += '\njq -cn \'{schema:1, scopeStateDigest:"0000000000000000000000000000000000000000000000000000000000000000"}\' > "$out_dir/evidence.json"\n'
            # make_ev False -> do not write evidence.json (and good_plugin_exec does not write it itself).
            self.make_plugin_module(mod, body)
            self.reg_custom(sc, mod, scope="test.ldev")
            pv = sc.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["test.ldev"],
                             "changes": [], "inputHandle": None, "grantId": None})["out"]
            self.assertEqual(pv["kind"], "response", json.dumps(pv))
            cf = sc.confirm(pv["data"], f"U_LD_{tag}")["out"]
            self.assert_receipt(cf, "change.confirm", expected_state)
            q = sc.query(f"U_LD_{tag}")["out"]
            self.assertEqual(q["data"]["state"], expected_state, f"{tag}: query must not upgrade unverified loaded")
            self.assertFalse((sc.txn / "inflight.json").exists())

        # Active guard present on disk does NOT substitute for load evidence on a fake loaded receipt.
        sc_g = self.make_sandbox("guard_not_load_ev")
        ih = self.stage_ok(sc_g, "b.json", json.dumps(make_native_backup()).encode())
        p = sc_g.preview(restore_preview_data(12, EPOCH_R12, ih))["out"]["data"]
        # Plant active guard before confirm? Confirm itself is blocked by existing guard; instead test plugin writing guard then fake loaded via custom scope.
        mod_g = sc_g.dir / "gplug.sh"
        gbody = r'''
	fss4_txn_set_guard_and_verify "active" "$FSS4_EXEC_CURRENT_RID" "TEST_GUARD" "$out_dir/g.flag" || exit 1
	jq -cn --arg rid "$FSS4_EXEC_CURRENT_RID" '{requestId:$rid, state:"loaded", savedRevision:13, loadedRevision:13, bootId:"B1", wanEpoch:4, runEpoch:7,
	  components:{config:"verified"}, guardState:"active", rollback:"not_required", nextAction:"none", failure:null}' > "$out_dir/receipt.json"
	printf '[]\n' > "$out_dir/stages.json"
	fss4_exec_write_evidence "$out_dir" || exit 1
'''
        self.make_plugin_module(mod_g, gbody)
        self.reg_custom(sc_g, mod_g, scope="test.gfake")
        pv_g = sc_g.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["test.gfake"],
                             "changes": [], "inputHandle": None, "grantId": None})["out"]["data"]
        r_g = sc_g.confirm(pv_g, "U_GFAKE")["out"]
        self.assert_receipt(r_g, "change.confirm", "unknown")

        def guard_exec_body(guard_sh: str, state: str, gs: str) -> str:
            # Compliant evidence.json and store/epoch-matching receipt; isolate guard state logic.
            receipt_jq = (
                '{requestId:$rid, state:$st, savedRevision:$sv, '
                'loadedRevision:(if $st == "loaded" then $sv else null end), bootId:$b, wanEpoch:$w, runEpoch:$rn, '
                'components:{config:"verified"}, guardState:$g, '
                'rollback:(if $st == "loaded" then "not_required" else "unavailable" end), '
                'nextAction:(if $st == "loaded" then "none" else "reconcile" end), failure:null}'
            )
            return guard_sh + (
                '\tlocal st_now="$FSS4_MOCK_STORE_FILE"\n'
                '\tlocal sv ld rn bt wn\n'
                '\tsv=$(jq -r .savedRevision "$st_now"); ld=$(jq -r .loadedRevision "$st_now"); rn=$(jq -r .epoch.runEpoch "$st_now")\n'
                '\tbt=$(jq -r .epoch.bootId "$st_now"); wn=$(jq -r .epoch.wanEpoch "$st_now")\n'
                '\tjq -cn --arg rid "$FSS4_EXEC_CURRENT_RID" --arg st "' + state + '" --arg g "' + gs + '" \\\n'
                '\t  --argjson sv "$sv" --argjson ld "$ld" --argjson rn "$rn" --arg b "$bt" --argjson w "$wn" \\\n'
                '\t  \'' + receipt_jq + '\' > "$out_dir/receipt.json"\n'
                '\tprintf \'[]\\n\' > "$out_dir/stages.json"\n'
                '\tfss4_exec_write_evidence "$out_dir" || exit 6\n'
            )

        loaded_base = self.good_plugin_exec()
        active_guard_sh = 'fss4_txn_set_guard_and_verify "active" "$FSS4_EXEC_CURRENT_RID" "TEST_PLUGIN_GUARD" "$out_dir/g.flag"\n'
        unknown_guard_sh = 'fss4_txn_set_guard_and_verify "unknown" "$FSS4_EXEC_CURRENT_RID" "TEST_UNKNOWN_GUARD" "$out_dir/g.flag"\n'
        ev_sh = 'fss4_exec_write_evidence "$out_dir" || exit 6\n'

        def loaded_with_gs(gs: str) -> str:
            return loaded_base + (
                'jq --arg g "' + gs + '" \'.guardState = $g\' "$out_dir/receipt.json" > "$out_dir/r.new" '
                '&& mv -f "$out_dir/r.new" "$out_dir/receipt.json"\n'
            )

        guard_cases = [
            # Forged loaded reporting unchanged/restored while plugin wrote an active guard on disk.
            ("fl_unch_dactive", loaded_with_gs("unchanged") + active_guard_sh + ev_sh, "unknown", "active"),
            ("fl_rest_dactive", loaded_with_gs("restored") + active_guard_sh + ev_sh, "unknown", "active"),
            # Forged loaded on disk unknown guard, or claiming unknown guardState itself: still never loaded.
            ("fl_unch_dung", loaded_with_gs("unchanged") + unknown_guard_sh + ev_sh, "unknown", "unknown"),
            ("fl_gunk_dung", loaded_with_gs("unknown") + unknown_guard_sh + ev_sh, "unknown", "unknown"),
            # Receipt claims guardState=active but disk has NO guard.json evidence -> unknown + unknown guardState.
            ("rga_nodisk_loaded", guard_exec_body("", "loaded", "active"), "unknown", "unknown"),
            ("rga_nodisk_prot", guard_exec_body("", "protected", "active"), "unknown", "unknown"),
            # Legitimate receipts remain unchanged: loaded (no guard), protected+active, unknown+active, unknown+unknown.
            ("legit_loaded_restored", loaded_with_gs("restored") + ev_sh, "loaded", "restored"),
            ("legit_prot_active", guard_exec_body(active_guard_sh, "protected", "active"), "protected", "active"),
            ("legit_unk_dactive", guard_exec_body(active_guard_sh, "unknown", "active"), "unknown", "active"),
            ("legit_unk_dung", guard_exec_body(unknown_guard_sh, "unknown", "unknown"), "unknown", "unknown"),
        ]
        for tag, body, exp_state, exp_gs in guard_cases:
            sc_g2 = self.make_sandbox("grev_" + tag)
            mod_g2 = sc_g2.dir / "grev.sh"
            self.make_plugin_module(mod_g2, body)
            self.reg_custom(sc_g2, mod_g2, scope="test.grev")
            pv2 = sc_g2.preview({"baseRevision": 12, "epoch": dict(EPOCH_R12), "op": "apply", "scope": ["test.grev"],
                                 "changes": [], "inputHandle": None, "grantId": None})["out"]
            self.assertEqual(pv2["kind"], "response", (tag, pv2))
            rid_g = f"U_GREV_{tag}"
            cf2 = sc_g2.confirm(pv2["data"], rid_g)["out"]
            rec2 = self.assert_receipt(cf2, "change.confirm", exp_state)
            self.assertEqual(rec2["guardState"], exp_gs, (tag, rec2))
            if exp_state == "unknown":
                self.assertIsNone(rec2["loadedRevision"], (tag, rec2))
                self.assertEqual(rec2["nextAction"], "reconcile", (tag, rec2))
            if not tag.startswith("legit_"):
                self.assertIsNotNone(rec2["failure"], (tag, rec2))
                self.assertEqual(rec2["failure"]["code"], "GUARD_EVIDENCE_MISMATCH", (tag, rec2))
            if exp_state == "loaded":
                self.assertFalse((sc_g2.txn / "guard.json").exists(), (tag, "no guard expected"))
                self.assertIsNotNone(rec2["loadedRevision"], (tag, rec2))
            q2 = sc_g2.query(rid_g)["out"]
            self.assertEqual(q2["kind"], "response", (tag, q2))
            self.assertEqual(q2["data"]["state"], exp_state, (tag, q2))
            self.assertEqual(q2["data"]["guardState"], exp_gs, (tag, q2))
            task2 = sc_g2.task_by_rid(rid_g)
            self.assertEqual(task2["receipt"]["state"], exp_state, (tag, task2))

    def test_36_old_program_dependencies_precheck_and_zero_write(self) -> None:
        # 1) scopeState fields and env fixtures -> preflight issue + preview OLD_PROGRAM_UNAVAILABLE zero write.
        for mode_kind in ("scope_state", "env_json", "env_file", "dep_array"):
            sc = self.make_sandbox(f"oldprog_{mode_kind}")
            extra_env = {}
            if mode_kind == "scope_state":
                ssf = sc.dir / "ss_old.json"
                atomic_json_write(ssf, {"oldBinaryRecoverable": False, "oldDependencies": True}); ssf.chmod(0o600)
                extra_env["FSS4_MOCK_SCOPE_STATE_FILE"] = str(ssf)
            elif mode_kind == "env_json":
                extra_env["FSS4_OLD_PROGRAM_JSON"] = '{"oldBinaryRecoverable":true,"oldDependencies":false}'
            elif mode_kind == "env_file":
                jf = sc.dir / "oldprog.json"
                jf.write_text('{"oldBinaryRecoverable":false,"oldDependencies":true}', encoding="utf-8")
                extra_env["FSS4_OLD_PROGRAM_FILE"] = str(jf)
            else:
                extra_env["FSS4_OLD_PROGRAM_JSON"] = '{"oldDependencies":["libmissing.so"]}'

            ih = self.stage_ok(sc, "b.json", json.dumps(make_native_backup()).encode(), extra_env=extra_env)
            pf = sc.call("input.preflight", preflight_req(ih), extra_env=extra_env)["out"]
            self.assertEqual(pf["kind"], "response", json.dumps(pf))
            d_pf = pf["data"]
            self.assertFalse(d_pf["allowed"])
            self.assertEqual(d_pf["state"], "invalid")
            self.assertIn("OLD_PROGRAM_UNAVAILABLE", [i["code"] for i in d_pf["issues"]])
            self.assertFalse(d_pf["summary"]["oldProgram"]["oldBinaryRecoverable"] and d_pf["summary"]["oldProgram"]["oldDependencies"])
            before_store = sc.store.read_bytes()
            pv = sc.preview(restore_preview_data(12, EPOCH_R12, ih), extra_env=extra_env)["out"]
            self.assert_fault(pv, "OLD_PROGRAM_UNAVAILABLE", "change.preview", "recovery")
            self.assertEqual(sc.store.read_bytes(), before_store)
            self.assertEqual(sc.executor_runs(), 0)

        # 2) Old program availability flips AFTER preview -> lock-time precheck blocks OLD_PROGRAM_UNAVAILABLE; revert -> same plan/rid succeeds.
        sc2 = self.make_sandbox("oldprog_flip")
        ih2 = self.stage_ok(sc2, "b.json", json.dumps(make_native_backup()).encode())
        p2 = sc2.preview(restore_preview_data(12, EPOCH_R12, ih2))["out"]["data"]
        bad_env = {"FSS4_TEST_MODE": "1", "FSS4_OLD_PROGRAM_JSON": '{"oldBinaryRecoverable":true,"oldDependencies":false}'}
        before2 = sc2.store.read_bytes()
        cf_bad = sc2.confirm(p2, "U_OLD_FLIP", extra_env=bad_env)
        self.assert_fault(cf_bad["out"], "OLD_PROGRAM_UNAVAILABLE", "change.confirm")
        self.assertEqual(sc2.store.read_bytes(), before2)
        self.assertEqual(sc2.task_files(), [])
        self.assertFalse((sc2.txn / "inflight.json").exists())
        self.assert_receipt(sc2.confirm(p2, "U_OLD_FLIP")["out"], "change.confirm", "loaded", 13, 13)

        # 3) Old program fixtures ignored when FSS4_TEST_MODE != 1.
        out_ign = sc2.stage_bytes("ign.json", json.dumps(make_native_backup()).encode(), "json",
                                  extra_env={"FSS4_TEST_MODE": "0", "FSS4_OLD_PROGRAM_JSON": '{"oldBinaryRecoverable":false,"oldDependencies":false}'})
        ih_ign = out_ign["out"]["data"]["inputHandle"]
        pf_ign = sc2.call("input.preflight", preflight_req(ih_ign),
                          extra_env={"FSS4_TEST_MODE": "0", "FSS4_OLD_PROGRAM_JSON": '{"oldBinaryRecoverable":false,"oldDependencies":false}'})["out"]["data"]
        self.assertTrue(pf_ign["summary"]["oldProgram"]["oldBinaryRecoverable"])
        self.assertTrue(pf_ign["summary"]["oldProgram"]["oldDependencies"])
        self.assertTrue(pf_ign["allowed"])

    def test_37_clear_subscriptions_schema1_all_fields_local_preserved_and_dangling_blocks(self) -> None:
        # Positive: schema1 all ssconf_basic_*_<id> fields of subscription nodes removed; local fields retained verbatim.
        sc = self.make_sandbox("s1_sub_pos", schema=1)
        st = sc.read_store()
        kv = st["kv"]
        # Local node 2 has no _source key; local node 41 has _source='local'. Subscription 8 via _profile_id only; 77 via _source=subscribe.
        for nid in (2, 8, 41):
            kv[f"ssconf_basic_extra_field_{nid}"] = f"val-{nid}"
        kv["ssconf_basic__source_2"] = "local"
        kv["ssconf_basic__source_41"] = "local"
        kv.pop("ssconf_basic__source_2")  # local node without _source key still local
        kv["ssconf_basic__profile_id_8"] = "profile-sub-a"
        kv["ssconf_basic__source_77"] = "subscribe"
        kv["ssconf_basic_name_77"] = "sub77"
        kv["ssconf_basic_type_77"] = "4"
        kv["ssconf_basic_password_77"] = PW_MARKER + "-77"
        kv["ss_failover_s4_3"] = ""  # not pointing to removed sub node
        kv["ssconf_basic_node"] = "2"
        sc.write_store(st)

        local_keys_2 = [k for k in kv if k.startswith("ssconf_basic_") and k.endswith("_2") and k.split("_")[-1].isdigit()]
        local_keys_41 = [k for k in kv if k.startswith("ssconf_basic_") and k.endswith("_41") and k.split("_")[-1].isdigit()]
        sub8_keys = [k for k in kv if k.startswith("ssconf_basic_") and k.endswith("_8") and k.split("_")[-1].isdigit()]
        sub77_keys = [k for k in kv if k.startswith("ssconf_basic_") and k.endswith("_77") and k.split("_")[-1].isdigit()]
        self.assertGreater(len(sub8_keys), 4)
        self.assertGreaterEqual(len(sub77_keys), 4)

        p = sc.preview(clear_preview_data(12, st["epoch"], mode="subscriptions"))["out"]
        self.assertEqual(p["kind"], "response", json.dumps(p))
        self.assert_receipt(sc.confirm(p["data"], "U_S1_SUB_CLR")["out"], "change.confirm", "loaded")
        kv_after = sc.read_store()["kv"]
        for k in sub8_keys + sub77_keys:
            self.assertNotIn(k, kv_after, f"schema1 subscription field key leaked: {k}")
        for k in local_keys_2 + local_keys_41:
            self.assertEqual(kv_after.get(k), kv[k], f"local node field modified: {k}")
        self.assertEqual(kv_after["ss_basic_mode"], "7")

        # Active reference negatives: each blocks with DANGLING_* and zero business write at preview.
        active_cases = [
            ("ss_basic_shunt_default_node", "8", "DANGLING_NODE_REF"),
            ("ss_failover_s4_3", "8", "DANGLING_FAILOVER_REF"),
            ("ssconf_basic_node", "8", "DANGLING_CURRENT_REF"),
            ("ss_basic_shunt_default_dialer_node", "8", "DANGLING_NODE_REF"),
        ]
        for field, val, code in active_cases:
            sc_n = self.make_sandbox(f"s1_dang_{field}", schema=1)
            st_n = sc_n.read_store()
            st_n["kv"]["ssconf_basic__profile_id_8"] = "sub-prof-8"
            st_n["kv"]["ss_failover_s4_3"] = ""
            st_n["kv"]["ssconf_basic_node"] = "2"
            st_n["kv"]["ss_basic_shunt_default_node"] = "2"
            st_n["kv"][field] = val
            sc_n.write_store(st_n)
            before_b = sc_n.store.read_bytes()
            out_n = sc_n.preview(clear_preview_data(12, st_n["epoch"], mode="subscriptions"))["out"]
            self.assert_fault(out_n, code, "change.preview", writes=0)
            self.assertEqual(sc_n.store.read_bytes(), before_b)
            self.assertEqual(sc_n.executor_runs(), 0)

        # Active rule pointing to subscription node 8 -> DANGLING_RULE_REF.
        sc_r = self.make_sandbox("s1_dang_rule", schema=1)
        st_r = sc_r.read_store()
        st_r["kv"]["ssconf_basic__profile_id_8"] = "sub-rule-prof"
        st_r["kv"]["ss_failover_s4_3"] = ""
        st_r["kv"]["ss_basic_shunt_default_node"] = "2"
        st_r["kv"]["ss_basic_shunt_rules"] = json.dumps([{"id": "r1", "enabled": 1, "target_node_id": "8", "ipv6_mode": "inherit"}])
        sc_r.write_store(st_r)
        before_rb = sc_r.store.read_bytes()
        self.assert_fault(sc_r.preview(clear_preview_data(12, st_r["epoch"], mode="subscriptions"))["out"], "DANGLING_RULE_REF", "change.preview")
        self.assertEqual(sc_r.store.read_bytes(), before_rb)

    def test_38_clear_subscriptions_front_dangling_and_inactive_cleanup_recorded(self) -> None:
        # Schema2 front _dialer_proxy and schema1 _dialer_proxy dangling blocks.
        for schema, front_kind in ((2, "node"), (2, "global_front"), (1, "node")):
            sc = self.make_sandbox(f"front_dang_{schema}_{front_kind}", schema=schema)
            st = sc.read_store()
            kv = st["kv"]
            # Ensure node 8 is subscription in either schema representation.
            if schema == 2:
                nd = json.loads(kv["fss_node_8"]); nd["_source"] = "subscribe"; kv["fss_node_8"] = json.dumps(nd)
                kv["fss_node_failover_backup"] = ""
                if front_kind == "node":
                    nd2 = json.loads(kv["fss_node_2"]); nd2["_dialer_proxy"] = "8"; kv["fss_node_2"] = json.dumps(nd2)
                else:
                    kv["ss_basic_shunt_default_dialer_node"] = "8"
            else:
                kv["ssconf_basic__profile_id_8"] = "prof8"
                kv["ss_failover_s4_3"] = ""
                if front_kind == "node":
                    kv["ssconf_basic__dialer_proxy_2"] = "8"
                else:
                    kv["ss_basic_shunt_default_dialer_node"] = "8"
            sc.write_store(st)
            before = sc.store.read_bytes()
            want_code = "DANGLING_DIALER_REF" if front_kind == "node" else "DANGLING_NODE_REF"
            out = sc.preview(clear_preview_data(12, st["epoch"], mode="subscriptions"))["out"]
            self.assert_fault(out, want_code, "change.preview")
            self.assertEqual(sc.store.read_bytes(), before)
            # Store still has the front reference (never cleared to fake loaded).
            self.assertEqual(sc.read_store()["kv"], st["kv"])

        # Non-active cleanup + recorded in plan_rec and task; loaded candidate has cleaned refs.
        for as_base64 in (False, True):
            sc = self.make_sandbox(f"inactive_clean_{as_base64}")
            st = sc.read_store()
            kv = st["kv"]
            sub8 = json.loads(kv["fss_node_8"]); sub8["_source"] = "subscribe"; kv["fss_node_8"] = json.dumps(sub8)
            kv["fss_node_failover_backup"] = ""
            kv["ss_basic_block_webrtc"] = "0"
            kv["ss_basic_block_webrtc_node"] = "8"  # inactive webrtc ref -> cleaned
            rule = [{"id": "dis1", "enabled": 0, "target_node_id": "8", "target_node_identity": "u8",
                     "dialer_node_id": "8", "ipv6_mode": "node", "ipv6_node_id": "8"}]
            rule_json = json.dumps(rule)
            kv["ss_basic_shunt_rules"] = base64.b64encode(rule_json.encode()).decode() if as_base64 else rule_json
            kv["ss_basic_shunt_default_node"] = "2"  # active pointer to retained local node 2 (must stay 2)
            sc.write_store(st)
            p = sc.preview(clear_preview_data(12, st["epoch"], mode="subscriptions"))["out"]
            self.assertEqual(p["kind"], "response", json.dumps(p))
            pid = p["data"]["planId"]
            prec = json.loads((sc.txn / "plans" / f"{pid}.json").read_text())
            cleared_list = prec.get("clearedInactiveRefs", [])
            self.assertIn("ss_basic_block_webrtc_node", cleared_list)
            self.assertIn("rule.target_node_id", cleared_list)
            self.assert_receipt(sc.confirm(p["data"], "U_INACT_CLR")["out"], "change.confirm", "loaded")
            task = sc.task_by_rid("U_INACT_CLR")
            self.assertIn("rule.dialer_node_id", task.get("clearedInactiveRefs", []))
            kv_after = sc.read_store()["kv"]
            self.assertEqual(kv_after["ss_basic_block_webrtc_node"], "")
            self.assertEqual(kv_after["ss_basic_shunt_default_node"], "2")
            rules_after = json.loads(base64.b64decode(kv_after["ss_basic_shunt_rules"]).decode() if as_base64 else kv_after["ss_basic_shunt_rules"])
            self.assertEqual(rules_after[0]["target_node_id"], "NONE")
            self.assertEqual(rules_after[0]["dialer_node_id"], "")
            self.assertEqual(rules_after[0]["ipv6_node_id"], "")
            self.assertEqual(rules_after[0]["target_node_identity"], "")

    def test_39_fixture_vars_inert_without_test_mode_and_active_with(self) -> None:
        content = json.dumps(make_native_backup()).encode()
        # FREE_BYTES ignored when FSS4_TEST_MODE=0 -> input.stage succeeds via real df; TEST_MODE=1 -> NO_SPACE.
        sc = self.make_sandbox("fix_gating")
        r_no_tm = sc.stage_bytes("a.json", content, extra_env={"FSS4_TEST_MODE": "0", "FSS4_FREE_BYTES": "1"})
        self.assertEqual(r_no_tm["out"]["kind"], "response", json.dumps(r_no_tm["out"]))
        self.assertIsNotNone(r_no_tm["out"]["data"]["expiresAt"])
        in_rec_off = json.loads(next((sc.txn / "inputs").glob("*.json")).read_text(encoding="utf-8"))
        self.assertGreater(in_rec_off["expiresAtEpoch"], T0 + 86400 * 30, "input.stage used real clock, not PREVIEW_NOW fixture")
        r_tm = sc.stage_bytes("b.json", content, extra_env={"FSS4_TEST_MODE": "1", "FSS4_FREE_BYTES": "1"})
        self.assert_fault(r_tm["out"], "NO_SPACE", "input.stage")

        # PKG_TYPE ignored without TEST_MODE: active Full-only type 6 on 'lite' fixture still preflighted as full.
        b6 = make_native_backup(node_current="2", node_failover_backup="")
        b6["nodes"] = [node_doc(2, "6")]
        b6["global"]["ss_basic_shunt_default_node"] = "2"
        b6["global"]["ss_basic_proxy_ipv6_node"] = "2"
        b6["global"]["ss_basic_block_webrtc_node"] = ""
        b6["node_order"] = ["2"]
        c6 = json.dumps(b6).encode()
        (sc.upload / "six.json").write_bytes(c6)
        st6 = sc.call("input.stage", stage_req("six.json", len(c6), "json"),
                      extra_env={"FSS4_TEST_MODE": "0", "FSS4_PKG_TYPE": "lite"})["out"]
        ih6 = st6["data"]["inputHandle"]
        pf_no = sc.call("input.preflight", preflight_req(ih6),
                        extra_env={"FSS4_TEST_MODE": "0", "FSS4_PKG_TYPE": "lite"})["out"]["data"]
        self.assertEqual(pf_no["pkgType"], "full")
        self.assertTrue(pf_no["allowed"])
        (sc.upload / "six_tm.json").write_bytes(c6)
        st6_tm = sc.call("input.stage", stage_req("six_tm.json", len(c6), "json"),
                         extra_env={"FSS4_TEST_MODE": "1", "FSS4_PKG_TYPE": "lite"})["out"]
        ih6_tm = st6_tm["data"]["inputHandle"]
        pf_yes = sc.call("input.preflight", preflight_req(ih6_tm),
                         extra_env={"FSS4_TEST_MODE": "1", "FSS4_PKG_TYPE": "lite"})["out"]["data"]
        self.assertEqual(pf_yes["pkgType"], "lite")
        self.assertFalse(pf_yes["allowed"])

        # PREVIEW_NOW ignored at PR3 preview when TEST_MODE=0 -> real-clock expiresAt and confirmable plan.
        from datetime import datetime, timezone
        fake_iso = datetime.fromtimestamp(T0 + 300, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        sc2 = self.make_sandbox("prev_now_gate")
        st_off = sc2.stage_bytes("off.json", content, extra_env={"FSS4_TEST_MODE": "0"})["out"]
        self.assertEqual(st_off["kind"], "response", st_off)
        ih_off = st_off["data"]["inputHandle"]
        pv_off = sc2.preview(restore_preview_data(12, EPOCH_R12, ih_off), extra_env={"FSS4_TEST_MODE": "0"})["out"]
        self.assertEqual(pv_off["kind"], "response", json.dumps(pv_off))
        self.assertIsNotNone(pv_off["data"]["expiresAt"])
        self.assertNotEqual(pv_off["data"]["expiresAt"], fake_iso)
        c_off = sc2.confirm(pv_off["data"], "U_TM0_PREV", extra_env={"FSS4_TEST_MODE": "0", "FSS4_PREVIEW_NOW_EPOCH": str(T0 - 500)})
        self.assertEqual(c_off["out"]["kind"], "response", c_off)
        self.assertEqual(c_off["out"]["data"]["state"], "loaded", c_off)

        sc3 = self.make_sandbox("prev_now_gate_on")
        ih3 = self.stage_ok(sc3, "on.json", content)
        pv_on = sc3.preview(restore_preview_data(12, EPOCH_R12, ih3), extra_env={"FSS4_TEST_MODE": "1"})["out"]["data"]
        self.assertEqual(pv_on["expiresAt"], fake_iso)

    def test_40_phase0_regressions_false_enabled_concurrent_stage_and_large_rollback(self) -> None:
        # 107-B3: JSON boolean enabled:false shunt rule is NOT treated as active (no DANGLING_RULE_REF / FULL_ONLY_ACTIVE_REF).
        sc_b3 = self.make_sandbox("b3_false_rule")
        st = sc_b3.read_store()
        kv = st["kv"]
        sub8 = json.loads(kv["fss_node_8"]); sub8["_source"] = "subscribe"; kv["fss_node_8"] = json.dumps(sub8)
        kv["fss_node_failover_backup"] = ""
        kv["ss_basic_shunt_rules"] = json.dumps([{"id": "off_bool", "enabled": False, "target_node_id": "8", "ipv6_mode": "inherit"}])
        sc_b3.write_store(st)
        pv_clr = sc_b3.preview(clear_preview_data(12, st["epoch"], mode="subscriptions"))["out"]
        self.assertEqual(pv_clr["kind"], "response", json.dumps(pv_clr))
        self.assert_receipt(sc_b3.confirm(pv_clr["data"], "U_B3_BOOL_CLR")["out"], "change.confirm", "loaded")

        # Also preflight on lite package with JSON boolean enabled:false pointing to Full-only type 6 -> allowed (quarantined, NOT error).
        b_lite = make_native_backup(node_current="2", node_failover_backup="")
        b_lite["nodes"] = [node_doc(2, "4"), node_doc(6, "6")]
        b_lite["node_order"] = ["2", "6"]
        b_lite["global"]["ss_basic_shunt_default_node"] = "2"
        b_lite["global"]["ss_basic_proxy_ipv6_node"] = "2"
        b_lite["global"]["ss_basic_block_webrtc_node"] = ""
        b_lite["global"]["ss_basic_shunt_rules"] = json.dumps([{"id": "off6", "enabled": False, "target_node_id": "6", "ipv6_mode": "inherit"}])
        ih_lite = self.stage_ok(sc_b3, "lite_false.json", json.dumps(b_lite).encode(), extra_env={"FSS4_PKG_TYPE": "lite"})
        pf_lite = sc_b3.call("input.preflight", preflight_req(ih_lite), extra_env={"FSS4_PKG_TYPE": "lite"})["out"]["data"]
        self.assertTrue(pf_lite["allowed"], json.dumps(pf_lite))
        self.assertIn("6", pf_lite["quarantinedNodeIds"])

        # 107-M4: two operators staging identical file at same T0 get distinct non-colliding inputHandles;
        # invalid preview never creates FSS4_TXN_DIR.
        sc_m4 = self.make_sandbox("m4_conc_stage")
        raw_b = json.dumps(make_native_backup()).encode()
        (sc_m4.upload / "shared.json").write_bytes(raw_b)
        st_a = sc_m4.call("input.stage", stage_req("shared.json", len(raw_b), "json"),
                          extra_env={"FSS4_OPERATOR_ID": "op-alpha", "FSS4_OPERATOR_FILE": None})["out"]
        st_b = sc_m4.call("input.stage", stage_req("shared.json", len(raw_b), "json"),
                          extra_env={"FSS4_OPERATOR_ID": "op-beta", "FSS4_OPERATOR_FILE": None})["out"]
        self.assertEqual(st_a["kind"], "response")
        self.assertEqual(st_b["kind"], "response")
        self.assertNotEqual(st_a["data"]["inputHandle"], st_b["data"]["inputHandle"])
        # Both handles remain independently usable by their respective owners!
        self.assertEqual(sc_m4.call("input.preflight", preflight_req(st_a["data"]["inputHandle"]),
                                    extra_env={"FSS4_OPERATOR_ID": "op-alpha", "FSS4_OPERATOR_FILE": None})["out"]["kind"], "response")
        self.assertEqual(sc_m4.call("input.preflight", preflight_req(st_b["data"]["inputHandle"]),
                                    extra_env={"FSS4_OPERATOR_ID": "op-beta", "FSS4_OPERATOR_FILE": None})["out"]["kind"], "response")
        # Invalid preview (missing grantId) does NOT create a non-existent FSS4_TXN_DIR.
        ghost_txn = sc_m4.dir / "ghost_txn"
        r_ghost = sc_m4.preview(restore_preview_data(12, EPOCH_R12, st_a["data"]["inputHandle"], grantId=None),
                                extra_env={"FSS4_TXN_DIR": str(ghost_txn)})["out"]
        self.assert_fault(r_ghost, "GRANT_REQUIRED", "change.preview")
        self.assertFalse(ghost_txn.exists())

        # 107-M5: reverse-order rollback + large >200-key backup rollback caps stages.json (<=200, names <=64) cleanly.
        sc_m5 = self.make_sandbox("m5_big_rb")
        big_bak = make_native_backup()
        for idx in range(1, 220):
            big_bak["global"][f"ss_basic_long_custom_preference_key_number_{idx:03d}_extra_padding_abcdef"] = str(idx)
        ih_big = self.stage_ok(sc_m5, "big.json", json.dumps(big_bak).encode())
        p_big = sc_m5.preview(restore_preview_data(12, EPOCH_R12, ih_big))["out"]["data"]
        orig_kv_big = sc_m5.read_store()["kv"]
        cf_big = sc_m5.confirm(p_big, "U_BIG_RB", extra_env={"FSS4_FAULT": "mid_write"})
        rec_big = self.assert_receipt(cf_big["out"], "change.confirm", "old_running")
        self.assertEqual(rec_big["rollback"], "restored")
        self.assertEqual(sc_m5.read_store()["kv"], orig_kv_big)
        task_big = sc_m5.task_by_rid("U_BIG_RB")
        step_log = task_big.get("stepLog", [])
        self.assertLessEqual(len(step_log), 200)
        for item in step_log:
            self.assertLessEqual(len(item["stage"]), 64, item)
        self.assertTrue(any(s["stage"] == "rollback_keys_overflow" for s in step_log), step_log[-10:])
        # Reverse order check on rollback_<key> entries.
        rb_keys = [s["stage"] for s in step_log if s["stage"].startswith("rollback_ss_basic_")]
        self.assertGreaterEqual(len(rb_keys), 2)
        self.assertEqual(rb_keys, sorted(rb_keys, reverse=True))

        # 107-M1 (plugin crash reconcile): plugin task stopped at stage="loading" with active guard -> protected (NOT old_running).
        sc_m1 = self.make_sandbox("m1_plugin_guard")
        ih_m1 = self.stage_ok(sc_m1, "m1.json", json.dumps(make_native_backup()).encode())
        p_m1 = sc_m1.preview(restore_preview_data(12, EPOCH_R12, ih_m1))["out"]["data"]
        self.start_hold_and_kill(sc_m1, p_m1, "U_BAK_LOAD_GUARD", "loading")
        gp = sc_m1.txn / "guard.json"
        atomic_json_write(gp, {"schema": 1, "state": "active", "requestId": "U_BAK_LOAD_GUARD", "reason": "TEST_PLUGIN_GUARD"})
        gp.chmod(0o600)
        q_m1 = sc_m1.query("U_BAK_LOAD_GUARD")["out"]
        rec_m1 = self.assert_receipt(q_m1, "change.query", "protected")
        self.assertIsNone(rec_m1["loadedRevision"])
        self.assertEqual(rec_m1["guardState"], "active")
        self.assertEqual(rec_m1["nextAction"], "reconcile")


if __name__ == "__main__":
    unittest.main()

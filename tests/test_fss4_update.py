#!/usr/bin/env python3
from __future__ import annotations

import copy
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
TXN_SH = ROOT / "fancyss/scripts/ss_fss4_txn.sh"
EXEC_SH = ROOT / "fancyss/scripts/ss_fss4_exec.sh"
UPDATE_SH = ROOT / "fancyss/scripts/ss_fss4_update.sh"

EPOCH_R12 = {
    "bootId": "B1", "wanEpoch": 4, "runEpoch": 7, "savedRevision": 12, "loadedRevision": 12,
    "resourceDigest": "rules1", "capabilityDigest": "cap1",
}
FAULT_KEYS = ["code", "path", "retry", "writes", "requestId", "expected", "observed"]
RECEIPT_KEYS = [
    "requestId", "state", "savedRevision", "loadedRevision", "bootId", "wanEpoch", "runEpoch",
    "components", "guardState", "rollback", "nextAction", "failure",
]
PLAN_KEYS = [
    "baseRevision", "epoch", "op", "scope", "changes", "planId", "inputDigest",
    "effects", "untouched", "snapshotId", "expiresAt", "ttlSec",
]
RECEIPT_STATES = {"accepted", "saved", "loading", "loaded", "saved_only", "old_running", "failed", "protected", "unknown"}
COMPONENT_STATES = {"pending", "unchanged", "verified", "restored", "failed", "unknown", "skipped"}
GUARD_STATES = {"unchanged", "active", "restored", "unknown"}
ROLLBACK_STATES = {"not_required", "verified", "restored", "unavailable", "failed", "not_attempted"}
NEXT_ACTIONS = {"none", "apply", "query", "reconcile", "preview", "repair"}
STAGE_OUTCOMES = {"intent", "ok", "readback", "failed", "compensated", "unverified"}
STAGE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

PW_MARKER = "UpdPlainPassword-Marker-4107"
UUID_MARKER = "UpdUuidSecret-Marker-6291"
URL_MARKER = "https://sub.invalid/upd-secret-8823"
GRANT_MARKER = "UpdGrantTokenMarker7712"
INPUT_HANDLE_MARKER = "F" + ("a" * 64)
ALL_MARKERS = (PW_MARKER, UUID_MARKER, URL_MARKER, GRANT_MARKER)

APPLET_NAMES = (
    "sha256sum", "awk", "mktemp", "cat", "chmod", "rm", "mkdir", "cp", "mv",
    "stat", "sync", "flock", "sleep", "head", "df", "wc", "grep", "tail", "cut",
    "tr", "sort", "date",
)
SPY_NAMES = (
    "dbus", "dummy_script.sh", "service", "rc_service", "systemctl", "iptables", "ip6tables",
    "nft", "logger", "ssconfig.sh", "crontab", "cru", "node-tool", "sub-tool", "xray",
    "websocketd", "kill", "killall", "pkill", "pidof", "ps", "netstat", "lsof", "tar",
    "gzip", "curl", "wget", "opkg", "nvram", "reboot", "halt", "poweroff",
)
T0 = 1790000000
IROOT = "/koolshare"


def compact(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fentry(text: str) -> dict:
    raw = text.encode("utf-8")
    return {"content": text, "sha256": sha256_hex(raw), "sizeBytes": len(raw)}


def target_path(key: str, iroot: str = IROOT) -> str:
    if key == "xray":
        return f"{iroot}/bin/xray"
    if key.startswith("/"):
        return key
    k = key[2:] if key.startswith("./") else key
    return f"{iroot}/{k}"


def package_digest(cfiles: dict) -> str:
    norm = {}
    for k, v in cfiles.items():
        norm[target_path(k)] = v
    items = sorted(
        ({"path": k, "sha256": v["sha256"], "size": v["sizeBytes"]} for k, v in norm.items()),
        key=lambda x: x["path"],
    )
    return sha256_hex(json.dumps(items, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def make_kv(enabled: bool = True) -> dict:
    nd = {
        "_id": "2", "type": "4", "name": "node2", "server": "n2.example.invalid",
        "port": "443", "password": PW_MARKER, "xray_uuid": UUID_MARKER, "_identity": "u2", "_source": "local",
    }
    return {
        "ss_basic_enable": "1" if enabled else "0",
        "ss_basic_version_local": "3.6.10",
        "ss_basic_dns_plan": "1",
        "ss_basic_mode": "7",
        "ss_basic_password": PW_MARKER,
        "ss_basic_subscription_url": URL_MARKER,
        "fss_data_schema": "2", "fss_node_order": "2", "fss_node_current": "2",
        "fss_node_2": compact(nd),
    }


def make_store(enabled: bool = True, **overrides) -> dict:
    st = {
        "schema": 2, "snapshotId": "R12", "savedRevision": 12, "loadedRevision": 12,
        "epoch": dict(EPOCH_R12), "kv": make_kv(enabled),
        "loadedKv": {"ss_basic_dns_plan": "1"},
    }
    st.update(overrides)
    st["epoch"]["savedRevision"] = st["savedRevision"]
    st["epoch"]["loadedRevision"] = st["loadedRevision"]
    return st


def make_scope_state(pkg_type: str = "full", enabled: bool = True, data_ok: bool = True,
                     xray_on_data: bool = False, target_version: str = "4.0.0",
                     task_id: str = "UT-126-1") -> dict:
    files = {
        f"{IROOT}/bin/websocketd": fentry("ws-old"),
        f"{IROOT}/install.sh": fentry("inst-old"),
        f"{IROOT}/scripts/ss_xray.sh": fentry("script-old"),
        f"{IROOT}/lib/libxray-dep.so": fentry("dep-old"),
        f"{IROOT}/other-keep.cfg": fentry("keep-unrelated-obj"),
    }
    if xray_on_data:
        files["/data/xray"] = fentry("xray-old-data")
        files[f"{IROOT}/bin/xray"] = {"link": "/data/xray"}
        xproc_path = "/data/xray"
    else:
        files[f"{IROOT}/bin/xray"] = fentry("xray-old-jffs")
        xproc_path = f"{IROOT}/bin/xray"
    cfiles = {
        "bin/xray": fentry(f"xray-new-{pkg_type}-marker-payload"),
        "install.sh": fentry("inst-new"),
        "bin/websocketd": fentry("ws-new"),
        "scripts/ss_xray.sh": fentry("script-new"),
        "lib/libxray-dep.so": fentry("dep-new"),
    }
    pdig = package_digest(cfiles)
    return {
        "pkgType": pkg_type, "arch": "hnd", "dataAvailable": data_ok,
        "xrayLocation": "/data" if xray_on_data else "/jffs",
        "expectedPort": 1080,
        "oldDependencies": [f"{IROOT}/lib/libxray-dep.so"],
        "files": files,
        "service": {"running": enabled, "pid": 4100},
        "processes": ([
            {"pid": 4100, "name": "xray", "owner": "xray", "path": xproc_path,
             "port": 1080, "alive": True, "stableTicks": 5}
        ] if enabled else []),
        "comm": {
            "running": True, "pid": 8031, "port": 803, "path": f"{IROOT}/bin/websocketd",
            "wsConnected": True, "handoffPhase": "idle", "handoffCount": 0,
        },
        "registration": {"module": "shadowsocks", "name": "shadowsocks", "version": "3.6.10", "install": "4"},
        "space": {"jffsFreeBytes": 64 * 1024 * 1024, "dataFreeBytes": 256 * 1024 * 1024, "tmpFreeBytes": 128 * 1024 * 1024},
        "staging": {"other-task-staging": {"owner": "other-request", "paths": ["keep"]}},
        "candidate": {
            "pkgType": pkg_type, "arch": "hnd", "version": target_version,
            "taskId": task_id, "installRoot": IROOT, "files": cfiles, "packageDigest": pdig,
        },
    }


def atomic_json_write(path: Path, doc) -> None:
    tmp = path.parent / f".atomic-{os.getpid()}-{time.time_ns()}.json"
    tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    tmp.chmod(0o600)
    os.replace(tmp, path)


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


class Scenario:
    def __init__(self, outer: Path, jq_bin: str, sha_bin: str, busybox: str,
                 pkg_type: str = "full", enabled: bool = True, data_ok: bool = True,
                 xray_on_data: bool = False, store_doc: dict | None = None,
                 ss_doc: dict | None = None, use_applets: bool = False):
        self.dir = outer
        self.dir.mkdir(parents=True, exist_ok=True)
        self.dir.chmod(0o700)
        self.pkg_type = pkg_type
        self.store = self.dir / "restricted-store.json"
        self.store.write_text(json.dumps(store_doc or make_store(enabled), ensure_ascii=False), encoding="utf-8")
        self.store.chmod(0o600)
        self.ss = self.dir / "scope-state.json"
        self.ss.write_text(json.dumps(ss_doc or make_scope_state(pkg_type, enabled, data_ok, xray_on_data), ensure_ascii=False), encoding="utf-8")
        self.ss.chmod(0o600)
        self.txn = self.dir / "restricted" / "txn-v1"
        self.lock = self.dir / "run-lock" / "fss4.writer"
        self.lock.parent.mkdir(mode=0o700)
        self.operator_file = self.dir / "operator.json"
        self.operator_file.write_text(json.dumps({"operatorId": "op-alpha"}), encoding="utf-8")
        self.operator_file.chmod(0o600)
        self.scratch = self.dir / "scratch"
        self.scratch.mkdir(mode=0o700)

        self.spies_log = self.dir / "spies.log"
        self.spies_log.write_bytes(b"")
        self.jq_trace = self.dir / "jq.argv"
        self.jq_trace.write_bytes(b"")
        self.bin_spy = self.dir / "bin_spy"
        self.bin_spy.mkdir()
        for spy in SPY_NAMES:
            p = self.bin_spy / spy
            p.write_text(f'#!/bin/sh\nprintf "%s $*\\n" "{spy}" >> "{self.spies_log.as_posix()}"\nexit 99\n', encoding="utf-8")
            p.chmod(0o755)

        self.applet_bin = self.dir / "bin_applet"
        self.busybox = busybox
        self.use_applets = use_applets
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
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done >> " + f'"{self.jq_trace.as_posix()}.sha"\n' +
            f'exec "{sha_target}" "$@"\n', encoding="utf-8")
        sha_wrap.chmod(0o755)
        self.sha_trace = Path(str(self.jq_trace) + ".sha")

        jq_wrap = self.dir / "jq_wrap.sh"
        jq_wrap.write_text(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done >> " + f'"{self.jq_trace.as_posix()}"\n' +
            f'exec "{jq_bin}" "$@"\n', encoding="utf-8")
        jq_wrap.chmod(0o755)

        path_entries = [self.bin_spy.as_posix()]
        if use_applets:
            path_entries.append(self.applet_bin.as_posix())
        path_entries.append(os.environ.get("PATH", "/usr/bin:/bin"))
        self.env = {
            "PATH": ":".join(path_entries), "LC_ALL": "C", "TMPDIR": self.scratch.as_posix(),
            "FSS4_JQ_BIN": jq_wrap.as_posix(), "FSS4_SHA256SUM_BIN": sha_wrap.as_posix(),
            "FSS4_MOCK_STORE_FILE": self.store.as_posix(), "FSS4_TXN_DIR": self.txn.as_posix(),
            "FSS4_MOCK_SCOPE_STATE_FILE": self.ss.as_posix(), "FSS4_LOCK_FILE": self.lock.as_posix(),
            "FSS4_OPERATOR_FILE": self.operator_file.as_posix(), "FSS4_PREVIEW_NOW_EPOCH": str(T0),
            "FSS4_CHANGE_SH": (ROOT / "fancyss/scripts/ss_fss4_change.sh").as_posix(),
            "FSS4_TEST_MODE": "1", "FSS4_LEGACY_LOCK_FILES": "", "FSS4_PKG_TYPE": pkg_type,
        }
        self.jq_bin = jq_bin
        self.sha_bin = sha_bin
        self.shim_dir = self.dir / "shim_bin"
        self.shim_dir.mkdir()
        self.busybox_path = busybox
        self.real_mv = shutil.which("mv") or "/usr/bin/mv"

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
            f'exec "{self.real_mv}" "$@"\n', encoding="utf-8")
        shim.chmod(0o755)
        entries = self.env["PATH"].split(":")
        self.env["PATH"] = self.shim_dir.as_posix() + ":" + ":".join(e for e in entries if e != self.shim_dir.as_posix())

    def call(self, method: str, req=None, *, raw: str | None = None, extra_env: dict | None = None,
             shell: str = "default", timeout: int = 60, check_scratch: bool = True) -> dict:
        env = dict(self.env)
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = str(v)
        prefix = self.shell_prefix(shell)
        payload = (raw if raw is not None else (json.dumps(req) if req is not None else "")).encode("utf-8")
        proc = subprocess.run(prefix + [str(TXN_SH), method], input=payload, capture_output=True, env=env, timeout=timeout)
        if self.spies_log.read_bytes() != b"":
            raise AssertionError(f"forbidden real command called: {self.spies_log.read_bytes()!r}")
        if check_scratch and list(self.scratch.iterdir()):
            raise AssertionError(f"scratch not clean after {method}: {list(self.scratch.iterdir())!r}")
        out = None
        if proc.stdout.strip():
            try:
                out = json.loads(proc.stdout.decode("utf-8"))
            except Exception:
                out = None
        return {"rc": proc.returncode, "raw": proc.stdout.decode("utf-8", errors="replace"), "stderr": proc.stderr, "out": out}

    def register(self) -> None:
        body = (
            f'. "{EXEC_SH}" && '
            f'fss4_exec_register update.package "{UPDATE_SH}" fss4_update_exec fss4_update_preview fss4_update_precheck && '
            f'fss4_exec_register update.core "{UPDATE_SH}" fss4_update_exec fss4_update_preview fss4_update_precheck && '
            f'fss4_exec_register update.registrationRepair "{UPDATE_SH}" fss4_update_repair_exec fss4_update_repair_preview fss4_update_repair_precheck'
        )
        proc = subprocess.run(self.shell_prefix() + ["-c", body], capture_output=True, env=self.env, timeout=30)
        if proc.returncode != 0 or self.spies_log.read_bytes() != b"":
            raise AssertionError(f"register failed rc={proc.returncode} err={proc.stderr!r} spies={self.spies_log.read_bytes()!r}")

    def preview_data(self, scope: str, *, mode: str | None = None, task_id: str | None = None,
                     repair_for: str | None = None, **extra) -> dict:
        st = self.read_store()
        changes = list(extra.pop("changes", []))
        if mode is not None:
            changes.append({"field": "update.mode", "before": "", "after": mode})
        if task_id is not None:
            changes.append({"field": "update.taskId", "before": "", "after": task_id})
        if repair_for is not None:
            changes.append({"field": "update.repairForRequestId", "before": "", "after": repair_for})
        d = {"baseRevision": st["savedRevision"], "epoch": copy.deepcopy(st["epoch"]),
             "op": "apply", "scope": [scope], "changes": changes, "inputHandle": None, "grantId": None}
        d.update(extra)
        return d

    def preview(self, scope: str, data: dict | None = None, **kw) -> dict:
        d = data if data is not None else self.preview_data(scope)
        return self.call("change.preview", {"v": 1, "method": "change.preview", "kind": "request", "data": d}, **kw)

    def confirm(self, plan: dict, rid: str, extra_env: dict | None = None, digest: str | None = None) -> dict:
        req = {"v": 1, "method": "change.confirm", "kind": "request",
               "data": {"planId": plan["planId"], "requestId": rid, "inputDigest": digest or plan["inputDigest"]}}
        return self.call("change.confirm", req, extra_env=extra_env)

    def query(self, rid: str, **kw) -> dict:
        return self.call("change.query", {"v": 1, "method": "change.query", "kind": "request", "data": {"requestId": rid}}, **kw)

    def read_store(self) -> dict:
        return json.loads(self.store.read_text(encoding="utf-8"))

    def read_ss(self) -> dict:
        return json.loads(self.ss.read_text(encoding="utf-8"))

    def executor_doc(self) -> dict:
        f = self.txn / "executor.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else {"runs": 0, "businessWrites": 0}

    def scope_state_digest(self) -> str:
        doc = self.read_ss()
        canon = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return sha256_hex(canon)

    def durable_evidence(self, rid: str) -> dict | None:
        f = self.txn / "update-journal" / f"evidence-{sha256_hex(rid.encode('utf-8'))}.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None

    def set_task_id(self, task_id: str) -> None:
        doc = self.read_ss()
        doc["candidate"]["taskId"] = task_id
        self.write_ss(doc)

    def write_ss(self, doc: dict) -> None:
        atomic_json_write(self.ss, doc)
        self.ss.chmod(0o600)

    def task_files(self) -> list[Path]:
        d = self.txn / "tasks"
        return sorted(d.glob("*.json")) if d.exists() else []

    def task_by_rid(self, rid: str) -> dict | None:
        f = self.txn / "tasks" / f"{sha256_hex(rid.encode('utf-8'))}.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None

    def task_path(self, rid: str) -> Path:
        return self.txn / "tasks" / f"{sha256_hex(rid.encode('utf-8'))}.json"

    def executor_runs(self) -> int:
        f = self.txn / "executor.json"
        return json.loads(f.read_text(encoding="utf-8"))["runs"] if f.exists() else 0

    def counters(self, ss: dict | None = None) -> dict:
        c = (ss or self.read_ss()).get("counters") or {}
        return {"stopCalls": c.get("stopCalls", 0), "startCalls": c.get("startCalls", 0),
                "deletes": c.get("deletes", 0), "registrationWrites": c.get("registrationWrites", 0),
                "replacements": c.get("replacements", 0)}

    def assert_modes_clean(self, tc: unittest.TestCase) -> None:
        if self.txn.exists():
            for root_dir, dirs, files in os.walk(self.txn, followlinks=False):
                rp = Path(root_dir)
                tc.assertFalse(rp.is_symlink())
                tc.assertEqual(stat.S_IMODE(rp.stat().st_mode), 0o700, f"dir mode {rp}")
                for dn in dirs:
                    dp = rp / dn
                    tc.assertFalse(dp.is_symlink())
                    tc.assertEqual(stat.S_IMODE(dp.stat().st_mode), 0o700, f"dir mode {dp}")
                for fn in files:
                    fp = rp / fn
                    tc.assertFalse(fp.is_symlink(), f"symlink {fp}")
                    tc.assertFalse(fn.startswith(".tmp."), f"temp leftover {fp}")
                    tc.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600, f"file mode {fp}")
        tc.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o600)
        tc.assertEqual(stat.S_IMODE(self.ss.stat().st_mode), 0o600)
        tc.assertEqual(list(self.scratch.iterdir()), [])


class Fss4UpdateTests(unittest.TestCase):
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

    def make_sandbox(self, name: str = "s", register: bool = True, **kw) -> Scenario:
        kw.setdefault("use_applets", self.use_applets)
        td = tempfile.TemporaryDirectory(prefix=f"fss4_upd_{name}_")
        self._tmps.append(td)
        bb = kw.pop("busybox", self.busybox)
        sc = Scenario(Path(td.name), self.jq_bin, self.sha_bin, bb, **kw)
        if register:
            sc.register()
        return sc

    def assert_fault(self, out: dict, code: str | None = None, method: str = "change.preview", writes=0) -> dict:
        self.assertIsNotNone(out, "expected JSON output")
        self.assertEqual(out.get("v"), 1)
        self.assertEqual(out.get("method"), method)
        self.assertEqual(out.get("kind"), "error", json.dumps(out, ensure_ascii=False))
        d = out["data"]
        self.assertEqual(sorted(d.keys()), sorted(FAULT_KEYS))
        if code is not None:
            self.assertEqual(d["code"], code, json.dumps(d, ensure_ascii=False))
        self.assertEqual(d["writes"], writes)
        self.assertIsInstance(d["path"], str) and self.assertTrue(d["path"])
        return d

    def assert_receipt(self, out: dict, method: str = "change.confirm", state: str | None = None, rid: str | None = None) -> dict:
        self.assertIsNotNone(out, "expected receipt envelope")
        self.assertEqual(out.get("v"), 1)
        self.assertEqual(out.get("method"), method)
        self.assertEqual(out.get("kind"), "response", json.dumps(out, ensure_ascii=False))
        r = out["data"]
        self.assertEqual(sorted(r.keys()), sorted(RECEIPT_KEYS))
        self.assertIn(r["state"], RECEIPT_STATES)
        if state is not None:
            self.assertEqual(r["state"], state, json.dumps(r, ensure_ascii=False))
        if rid is not None:
            self.assertEqual(r["requestId"], rid)
        self.assertIsInstance(r["savedRevision"], int) and r["savedRevision"] >= 0
        self.assertTrue(r["loadedRevision"] is None or (isinstance(r["loadedRevision"], int) and r["loadedRevision"] >= 0))
        self.assertIsInstance(r["components"], dict) and len(r["components"]) >= 1
        for v in r["components"].values():
            self.assertIn(v, COMPONENT_STATES)
        self.assertIn(r["guardState"], GUARD_STATES)
        self.assertIn(r["rollback"], ROLLBACK_STATES)
        self.assertIn(r["nextAction"], NEXT_ACTIONS)
        if r["failure"] is not None:
            self.assertEqual(sorted(r["failure"].keys()), ["code", "path"])
            self.assertTrue(r["failure"]["code"] and r["failure"]["path"])
        if r["state"] == "loaded":
            self.assertIsNotNone(r["loadedRevision"])
            self.assertEqual(r["loadedRevision"], r["savedRevision"])
            self.assertEqual(r["nextAction"], "none")
        for text in (json.dumps(r, ensure_ascii=False),):
            for m in ALL_MARKERS:
                self.assertNotIn(m, text)
        return r

    def assert_plan_valid(self, plan: dict, scope: str) -> None:
        self.assertEqual(sorted(plan.keys()), sorted(PLAN_KEYS))
        self.assertEqual(plan["scope"], [scope])
        self.assertTrue(plan["planId"].startswith("P") and len(plan["planId"]) <= 128)
        self.assertTrue(re.match(r"^[0-9a-f]{64}$", plan["inputDigest"]))
        self.assertEqual(plan["inputDigest"], plan["planId"][1:])
        for m in ALL_MARKERS + (GRANT_MARKER,):
            self.assertNotIn(m, json.dumps(plan))

    def assert_guard_disk(self, sc: Scenario, rid: str, expected: str | None = "active") -> None:
        g = sc.txn / "guard.json"
        if expected is None:
            self.assertFalse(g.exists(), "guard.json should not exist")
            return
        self.assertTrue(g.exists())
        doc = json.loads(g.read_text(encoding="utf-8"))
        self.assertEqual(doc["state"], expected)
        self.assertEqual(doc["requestId"], rid)

    def direct_precheck(self, sc: Scenario, plan: dict, tag: str = "d") -> tuple[int, dict | None]:
        base = sc.dir / f"direct_pc_{tag}_{time.time_ns()}"
        base.mkdir(mode=0o700)
        try:
            plan_p = base / "plan.json"
            plan_p.write_text(json.dumps(plan), encoding="utf-8")
            plan_p.chmod(0o600)
            rec_rec = sc.txn / "recovery" / f"{plan['planId']}.json"
            plan_rec = sc.txn / "plans" / f"{plan['planId']}.json"
            work_d = base / "work"
            work_d.mkdir(mode=0o700)
            fo = base / "fault.json"
            body = '. "$1"; . "$2"; fss4_update_precheck "$3" "$4" "$5" "$6" "$7"'
            env = dict(sc.env, FSS4_TXN_JQ=sc.env["FSS4_JQ_BIN"], FSS4_TXN_SHA=sc.env["FSS4_SHA256SUM_BIN"])
            proc = subprocess.run(
                sc.shell_prefix() + ["-c", body, "sh", str(TXN_SH), str(UPDATE_SH), str(plan_p), str(plan_rec), str(rec_rec), str(work_d), str(fo)],
                capture_output=True, env=env, timeout=60)
            self.assertEqual(sc.spies_log.read_bytes(), b"")
            fdoc = json.loads(fo.read_text(encoding="utf-8")) if fo.exists() and fo.stat().st_size else None
            return proc.returncode, fdoc
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def direct_exec(self, sc: Scenario, plan: dict, rid: str, fault_doc: dict | None, test_mode: str = "1", fn: str = "fss4_update_exec") -> dict:
        base = sc.dir / f"direct_ex_{rid}_{time.time_ns()}"
        fake_root = base / "fake_root"
        tasks_d = fake_root / "tasks"
        tasks_d.mkdir(parents=True, mode=0o700)
        fake_root.chmod(0o700)
        base.chmod(0o700)
        try:
            task_doc = {
                "schema": 1, "requestId": rid, "operatorId": "op-alpha", "planId": plan["planId"],
                "inputDigest": plan["inputDigest"], "op": "apply", "bootId": plan["epoch"]["bootId"],
                "wanEpoch": plan["epoch"]["wanEpoch"], "runEpoch": plan["epoch"]["runEpoch"],
                "savedBefore": plan["epoch"]["savedRevision"], "loadedBefore": plan["epoch"]["loadedRevision"],
                "scope": plan["scope"][0], "execAdapter": "plugin", "stage": "accepted", "terminal": False, "runStarted": True,
            }
            tf = tasks_d / f"{sha256_hex(rid.encode('utf-8'))}.json"
            tf.write_text(json.dumps(task_doc), encoding="utf-8")
            tf.chmod(0o600)
            plan_p = base / "plan.json"
            plan_p.write_text(json.dumps(plan), encoding="utf-8")
            plan_p.chmod(0o600)
            rec_rec = sc.txn / "recovery" / f"{plan['planId']}.json"
            ss_p = sc.ss
            fault_p = base / "faults.json"
            fault_p.write_text(json.dumps(fault_doc if fault_doc is not None else {}), encoding="utf-8")
            fault_p.chmod(0o600)
            out_d = base / "out"
            out_d.mkdir(mode=0o700)
            ctx_d = base / "ctx"
            ctx_d.mkdir(mode=0o700)
            env = dict(sc.env,
                       FSS4_TEST_MODE=test_mode, FSS4_TXN_JQ=sc.env["FSS4_JQ_BIN"], FSS4_TXN_SHA=sc.env["FSS4_SHA256SUM_BIN"],
                       FSS4_TXN_ROOT=fake_root.as_posix(), FSS4_EXEC_REAL_TASK_FILE=tf.as_posix(),
                       FSS4_EXEC_CTX_DIR=ctx_d.as_posix(), FSS4_EXEC_CURRENT_RID=rid)
            env.pop("FSS4_FAULT", None)
            env.pop("FSS4_FAULT_SPEC", None)
            body = f'. "$1"; . "$2"; {fn} "$3" "$4" "$5" "$6" "$7" "$8"'
            proc = subprocess.run(
                sc.shell_prefix() + ["-c", body, "sh", str(TXN_SH), str(UPDATE_SH), str(plan_p), str(tf),
                                     str(ss_p), str(rec_rec), str(fault_p), str(out_d)],
                capture_output=True, env=env, timeout=60)
            self.assertEqual(sc.spies_log.read_bytes(), b"")
            rec_f = out_d / "receipt.json"
            ev_f = out_d / "evidence.json"
            return {
                "rc": proc.returncode, "stderr": proc.stderr,
                "receipt": json.loads(rec_f.read_text(encoding="utf-8")) if rec_f.exists() else None,
                "evidence": json.loads(ev_f.read_text(encoding="utf-8")) if ev_f.exists() else None,
            }
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def run_repair(self, sc: Scenario, orig_rid: str, repair_rid: str, extra_env: dict | None = None) -> dict:
        rpr = sc.call("change.preview", {"v": 1, "method": "change.preview", "kind": "request", "data": {
            "baseRevision": sc.read_store()["savedRevision"], "epoch": copy.deepcopy(sc.read_store()["epoch"]),
            "op": "apply", "scope": ["update.registrationRepair"],
            "changes": [{"field": "update.repairForRequestId", "before": "", "after": orig_rid}],
            "inputHandle": None, "grantId": None,
        }})
        self.assertEqual(rpr["out"].get("kind"), "response", rpr["out"])
        rplan = rpr["out"]["data"]
        self.assert_plan_valid(rplan, "update.registrationRepair")
        rcf = sc.confirm(rplan, repair_rid, extra_env=extra_env)
        return {"preview_plan": rplan, "confirm": rcf}

    def preview_ok(self, sc: Scenario, scope: str, mode: str | None = None, data_extra: dict | None = None, **kw) -> dict:
        extra = dict(data_extra or {})
        task_id = extra.pop("taskId", None)
        mode_arg = extra.pop("mode", mode)
        repair_for = extra.pop("originalRequestId", None)
        d = sc.preview_data(scope, mode=mode_arg, task_id=task_id, repair_for=repair_for, **extra)
        r = sc.preview(scope, data=d, **kw)
        self.assertEqual(r["rc"], 0, r["stderr"])
        self.assertEqual(r["out"]["kind"], "response", json.dumps(r["out"], ensure_ascii=False))
        plan = r["out"]["data"]
        self.assert_plan_valid(plan, scope)
        return plan

    def start_held_update(self, sc: Scenario, plan: dict, rid: str, hold_stage: str, extra_env: dict | None = None):
        token = sc.dir / f"hold_{rid}_{time.time_ns()}.token"
        env = dict(sc.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE=hold_stage, FSS4_TEST_MODE="1")
        if extra_env:
            env.update({k: str(v) for k, v in extra_env.items()})
        req = json.dumps({"v": 1, "method": "change.confirm", "kind": "request",
                          "data": {"planId": plan["planId"], "requestId": rid, "inputDigest": plan["inputDigest"]}}).encode()
        cmd = sc.shell_prefix() + [str(TXN_SH), "change.confirm"]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, start_new_session=True)
        proc.stdin.write(req)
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
        return proc, token, req

    def start_hold_and_kill(self, sc: Scenario, plan: dict, rid: str, hold_stage: str, extra_env: dict | None = None):
        proc, token, _ = self.start_held_update(sc, plan, rid, hold_stage, extra_env)
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10)
        proc.stdout.close()
        proc.stderr.close()
        time.sleep(0.05)
        # SIGKILL bypasses router EXIT trap; clean its orphaned private temp dir in test scratch only.
        for child in sc.scratch.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
        self.assertEqual(sc.spies_log.read_bytes(), b"")
        self.assertEqual(list(sc.scratch.iterdir()), [])
        return token

    # ---- tests ----

    def test_01_registration_scope_and_cli(self) -> None:
        sc = self.make_sandbox("reg", register=False)
        br, ep = sc.read_store()["savedRevision"], sc.read_store()["epoch"]
        r = sc.preview("update.package")
        self.assert_fault(r["out"], "SCOPE_DENIED", "change.preview", writes=0)
        r_pr = sc.preview("update.registrationRepair", data=sc.preview_data("update.registrationRepair", repair_for="U-none"))
        self.assert_fault(r_pr["out"], "SCOPE_DENIED", "change.preview", writes=0)
        self.assertFalse(sc.txn.exists() and sc.task_files())

        # Official exec router CLI registration (contract §2.1).
        env = dict(sc.env, FSS4_TXN_DIR=sc.txn.as_posix())
        for scope, fn, pf, cf in (
            ("update.package", "fss4_update_exec", "fss4_update_preview", "fss4_update_precheck"),
            ("update.core", "fss4_update_exec", "fss4_update_preview", "fss4_update_precheck"),
            ("update.registrationRepair", "fss4_update_repair_exec", "fss4_update_repair_preview", "fss4_update_repair_precheck"),
        ):
            p = subprocess.run(
                sc.shell_prefix() + [str(EXEC_SH), "register", scope, str(UPDATE_SH), fn, pf, cf],
                capture_output=True, env=env, text=True, timeout=30)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout), {"ok": True})

        regdir = sc.txn / "executors"
        self.assertEqual(stat.S_IMODE(regdir.stat().st_mode), 0o700)
        regs = list(regdir.glob("*.json"))
        self.assertEqual(len(regs), 3)
        exp_funcs = {
            "update.package": ("fss4_update_exec", "fss4_update_preview", "fss4_update_precheck"),
            "update.core": ("fss4_update_exec", "fss4_update_preview", "fss4_update_precheck"),
            "update.registrationRepair": ("fss4_update_repair_exec", "fss4_update_repair_preview", "fss4_update_repair_precheck"),
        }
        seen_scopes = set()
        for f in regs:
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
            doc = json.loads(f.read_text(encoding="utf-8"))
            seen_scopes.add(doc["scope"])
            self.assertEqual((doc["func"], doc["previewFunc"], doc["precheckFunc"]), exp_funcs[doc["scope"]])
        self.assertEqual(seen_scopes, set(exp_funcs.keys()))

        # Invalid registration paths rejected by router.
        for bad_script in ("relative/ss_fss4_update.sh", str(sc.txn / "missing.sh")):
            p = subprocess.run(sc.shell_prefix() + [str(EXEC_SH), "register", "update.bad", bad_script, "fss4_update_exec"],
                               capture_output=True, env=env, text=True, timeout=30)
            self.assertNotEqual(p.returncode, 0)

        # Unregistered third-party scope still denied after registering our two scopes.
        r2 = sc.preview("update.other")
        self.assert_fault(r2["out"], "SCOPE_DENIED", "change.preview", writes=0)
        # Multi-scope request denied by router (single-scope exclusivity).
        st = sc.read_store()
        d = {"baseRevision": st["savedRevision"], "epoch": ep, "op": "apply",
             "scope": ["update.package", "update.core"], "changes": [], "inputHandle": None, "grantId": None}
        r3 = sc.call("change.preview", {"v": 1, "method": "change.preview", "kind": "request", "data": d})
        self.assert_fault(r3["out"], None, "change.preview", writes=0)
        self.assertEqual(r3["out"]["data"]["code"], "SCOPE_DENIED")

        # Own plugin CLI register helper (both scopes in one command).
        sc2 = self.make_sandbox("regcli", register=False)
        p2 = subprocess.run(
            sc2.shell_prefix() + [str(UPDATE_SH), "register", str(UPDATE_SH), str(EXEC_SH)],
            capture_output=True, env=dict(sc2.env, FSS4_TXN_DIR=sc2.txn.as_posix()), text=True, timeout=30)
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertEqual(json.loads(p2.stdout), {"ok": True})

    def test_02_preview_contract_readonly_and_no_handle_leak(self) -> None:
        sc = self.make_sandbox("prv")
        for scope in ("update.package", "update.core"):
            before_store = sc.store.read_bytes()
            before_ss = sc.ss.read_bytes()
            d = sc.preview_data(scope, inputHandle=INPUT_HANDLE_MARKER, grantId=GRANT_MARKER)
            r = sc.preview(scope, data=d)
            self.assertEqual(r["rc"], 0, r["stderr"])
            plan = r["out"]["data"]
            self.assert_plan_valid(plan, scope)
            self.assertEqual(plan["baseRevision"], 12)
            self.assertEqual(plan["epoch"], EPOCH_R12)
            self.assertEqual(plan["snapshotId"], "R12")
            self.assertEqual(plan["ttlSec"], 300)
            self.assertIsInstance(plan["expiresAt"], str) and plan["expiresAt"]
            self.assertIsInstance(plan["effects"], list) and all(isinstance(x, str) for x in plan["effects"])
            self.assertIsInstance(plan["untouched"], list) and plan["untouched"]
            fields = [c["field"] for c in plan["changes"]]
            for f in ("update.space.jffsPeakBytes", "update.space.dataPeakBytes", "update.space.tmpPeakBytes",
                      "update.space.rollbackReserveBytes", "update.targetVersion", "update.packageDigest"):
                self.assertIn(f, fields)
            for c in plan["changes"]:
                self.assertEqual(sorted(c.keys()), ["after", "before", "field"])
                self.assertIsInstance(c["before"], str)
                self.assertIsInstance(c["after"], str)
            self.assertEqual(sc.store.read_bytes(), before_store)
            self.assertEqual(sc.ss.read_bytes(), before_ss)
            self.assertEqual(sc.task_files(), [])
            # Plan record and recovery outer metadata never contain inputHandle/grantId or config secrets.
            plan_rec_text = (sc.txn / "plans" / f"{plan['planId']}.json").read_text(encoding="utf-8")
            rec_text = (sc.txn / "recovery" / f"{plan['planId']}.json").read_text(encoding="utf-8")
            for blob in (r["raw"], plan_rec_text, rec_text):
                for m in ALL_MARKERS + (INPUT_HANDLE_MARKER,):
                    self.assertNotIn(m, blob)
            rec = json.loads(rec_text)
            self.assertTrue(rec["budgetBytes"] > 0)

    def test_03_preview_validation_errors_readonly(self) -> None:
        sc = self.make_sandbox("pval")
        base = sc.preview_data("update.package")
        cases = []
        cases.append(("baseRevision", dict(base, baseRevision=11), "CONFLICT"))
        bad_ep = copy.deepcopy(base["epoch"])
        bad_ep["bootId"] = "B2"
        cases.append(("epoch", dict(base, epoch=bad_ep), "CONFLICT"))
        cases.append(("op", dict(base, op="save"), "INVALID_INPUT"))
        cases.append(("unknown_scope", dict(base, scope=["unknown.x"]), "SCOPE_DENIED"))
        cases.append(("extra_key", dict(base, secretExtra="x"), "INVALID_REQUEST"))
        cases.append(("top_level_mode", dict(base, mode="full"), "INVALID_REQUEST"))
        cases.append(("top_level_task", dict(base, taskId="UT-126-1"), "INVALID_REQUEST"))
        missing_gh = dict(base); missing_gh.pop("grantId")
        cases.append(("missing_grant_key", missing_gh, "INVALID_REQUEST"))
        cases.append(("bad_task", sc.preview_data("update.package", task_id="bad id with space"), "TASK_INVALID"))
        cases.append(("mismatch_task", sc.preview_data("update.package", task_id="UT-DIFFERENT-99"), "TASK_MISMATCH"))
        cases.append(("bad_grant_type", dict(base, grantId={"x": 1}), "INVALID_INPUT"))
        cases.append(("dotdot_grant", dict(base, grantId=".."), "INVALID_INPUT"))
        cases.append(("bad_change_field", sc.preview_data("update.package", changes=[{"field": "ss_basic_mode", "before": "7", "after": "1"}]), "SCOPE_DENIED"))
        for name, d, code in cases:
            with self.subTest(name=name):
                r = sc.preview("update.package", data=d)
                self.assert_fault(r["out"], code, "change.preview", writes=0)
        # Duplicate keys in raw request body rejected.
        raw = '{"v":1,"v":1,"method":"change.preview","kind":"request","data":{}}'
        rd = sc.call("change.preview", raw=raw)
        self.assert_fault(rd["out"], "INVALID_REQUEST", "change.preview", writes=0)
        self.assertEqual(sc.task_files(), [])

    def test_04_matrix_16_combinations(self) -> None:
        for scope in ("update.package", "update.core"):
            combos = []
            for pkg_type in ("full", "lite"):
                for enabled in (True, False):
                    for data_ok in (True, False):
                        combos.append((pkg_type, enabled, data_ok))

            for idx, (pkg_type, enabled, data_ok) in enumerate(combos):
                with self.subTest(scope=scope, pkg=pkg_type, enabled=enabled, data_ok=data_ok):
                    # Fresh sandbox per cell to verify absolute counters and isolation cleanly.
                    xdat = (idx % 2 == 1)
                    ss_doc = make_scope_state(pkg_type, enabled, data_ok, xray_on_data=xdat,
                                              task_id=f"UT-{pkg_type}-{int(enabled)}-{int(data_ok)}-{int(xdat)}")
                    st_doc = make_store(enabled)
                    cell = self.make_sandbox(f"cell_{idx}_{scope[-4:]}", pkg_type=pkg_type, enabled=enabled,
                                             data_ok=data_ok, xray_on_data=xdat, store_doc=st_doc, ss_doc=ss_doc)
                    old_ss = copy.deepcopy(cell.read_ss())
                    old_xray_sha = (old_ss["files"]["/data/xray"] if xdat else old_ss["files"][f"{IROOT}/bin/xray"])["sha256"]
                    old_inst_sha = old_ss["files"][f"{IROOT}/install.sh"]["sha256"]

                    plan = self.preview_ok(cell, scope, data_extra={"taskId": ss_doc["candidate"]["taskId"]})
                    ch_map = {c["field"]: c for c in plan["changes"]}
                    jffs_peak = int(ch_map["update.space.jffsPeakBytes"]["after"])
                    data_peak = int(ch_map["update.space.dataPeakBytes"]["after"])
                    rb_res = int(ch_map["update.space.rollbackReserveBytes"]["after"])
                    self.assertGreater(jffs_peak, 0)
                    self.assertGreater(rb_res, 0)
                    if data_ok and xdat:
                        self.assertGreater(data_peak, 0)
                    else:
                        self.assertEqual(data_peak, 0, "no /data peak when xray not on available /data")

                    r = cell.confirm(plan, f"U-{idx}")
                    self.assertEqual(r["rc"], 0, r["stderr"])
                    rec = self.assert_receipt(r["out"], "change.confirm", "loaded", rid=f"U-{idx}")
                    self.assertEqual(rec["savedRevision"], 13)
                    self.assertEqual(rec["loadedRevision"], 13)
                    self.assertEqual(rec["failure"], None)
                    self.assertEqual(rec["guardState"], "unchanged")
                    for comp in ("files", "registration", "version", "comm", "service"):
                        self.assertEqual(rec["components"][comp], "verified", comp)

                    ss_after = cell.read_ss()
                    st_after = cell.read_store()
                    c_after = cell.counters(ss_after)
                    c_before = cell.counters(old_ss)
                    self.assertEqual(c_after["replacements"], c_before["replacements"] + 1)
                    self.assertEqual(c_after["stopCalls"], c_before["stopCalls"] + (1 if enabled else 0))
                    if enabled:
                        self.assertEqual(c_after["startCalls"], c_before["startCalls"] + 1)
                        self.assertTrue(ss_after["service"]["running"])
                        self.assertEqual(rec["runEpoch"], 8)
                        # Process ownership / port / path / sha verification on disk fixture.
                        pid = ss_after["service"]["pid"]
                        own = [p for p in ss_after["processes"] if p["pid"] == pid and p.get("alive")]
                        self.assertEqual(len(own), 1)
                        exp_bin_path = "/data/xray" if (data_ok and xdat) else f"{IROOT}/bin/xray"
                        self.assertEqual(own[0]["path"], exp_bin_path)
                        self.assertEqual(own[0]["port"], 1080)
                        self.assertEqual(own[0]["owner"], "xray")
                        self.assertEqual(ss_after["files"][exp_bin_path]["sha256"], ss_doc["candidate"]["files"]["bin/xray"]["sha256"])
                        self.assertNotEqual(own[0]["path"] and ss_after["files"][exp_bin_path]["sha256"], old_xray_sha)
                    else:
                        self.assertFalse(ss_after["service"]["running"], "originally stopped service must stay stopped")
                        self.assertEqual(c_after["startCalls"], c_before["startCalls"], "originally stopped service must never be started")
                        self.assertEqual(rec["runEpoch"], 7)
                        self.assertFalse([p for p in ss_after["processes"] if p.get("name") == "xray" and p.get("alive")])

                    # Xray placement location check (/data vs /jffs fallback).
                    if data_ok and xdat:
                        self.assertEqual(ss_after["files"][f"{IROOT}/bin/xray"].get("link"), "/data/xray")
                        self.assertEqual(ss_after["files"]["/data/xray"]["sha256"], ss_doc["candidate"]["files"]["bin/xray"]["sha256"])
                    else:
                        self.assertNotIn("link", ss_after["files"][f"{IROOT}/bin/xray"])
                        self.assertEqual(ss_after["files"][f"{IROOT}/bin/xray"]["sha256"], ss_doc["candidate"]["files"]["bin/xray"]["sha256"])

                    # Package scope replaces scripts/install.sh; core scope leaves install.sh untouched.
                    if scope == "update.package":
                        self.assertEqual(ss_after["files"][f"{IROOT}/install.sh"]["sha256"], ss_doc["candidate"]["files"]["install.sh"]["sha256"])
                    else:
                        self.assertEqual(ss_after["files"][f"{IROOT}/install.sh"]["sha256"], old_inst_sha)

                    # Registration, plugin version, original enable flag, config/identity preserved.
                    self.assertEqual(ss_after["registration"]["version"], "4.0.0")
                    self.assertEqual(ss_after["registration"]["install"], "4")
                    self.assertEqual(st_after["kv"]["ss_basic_version_local"], "4.0.0")
                    self.assertEqual(st_after["kv"]["ss_basic_enable"], "1" if enabled else "0")
                    for k, v in make_kv(enabled).items():
                        if k != "ss_basic_version_local":
                            self.assertEqual(st_after["kv"][k], v, f"config key changed: {k}")
                    self.assertEqual(ss_after["files"][f"{IROOT}/other-keep.cfg"]["sha256"], old_ss["files"][f"{IROOT}/other-keep.cfg"]["sha256"])
                    self.assertIn("other-task-staging", ss_after.get("staging", {}))
                    # Each task has persisted binary recovery path before replacement.
                    tf = cell.task_by_rid(f"U-{idx}")
                    self.assertIsNotNone(tf)
                    self.assertGreaterEqual(tf.get("businessWrites"), 1)
                    q = cell.query(f"U-{idx}")
                    self.assert_receipt(q["out"], "change.query", "loaded", rid=f"U-{idx}")
                    ev_doc = cell.durable_evidence(f"U-{idx}")
                    self.assertIsNotNone(ev_doc)
                    self.assertEqual(ev_doc["scopeStateDigest"], cell.scope_state_digest())
                    cell.assert_modes_clean(self)

    def test_05_rules_and_incremental_manifest_rules(self) -> None:
        # Rules update: no xray replacement, no service stop when enabled, rule files placed.
        sc = self.make_sandbox("rules")
        ss = sc.read_ss()
        cfiles = {"rules/chnroute.txt": fentry("rule-chn-1"), "rules/chnroute6.txt": fentry("rule-chn6-1")}
        ss["candidate"]["files"] = cfiles
        ss["candidate"]["packageDigest"] = package_digest(cfiles)
        sc.write_ss(ss)
        old_xsha = sc.read_ss()["files"][f"{IROOT}/bin/xray"]["sha256"]
        plan = self.preview_ok(sc, "update.package", mode="rules")
        r = sc.confirm(plan, "U-rules")
        self.assert_receipt(r["out"], "change.confirm", "loaded", rid="U-rules")
        ss2 = sc.read_ss()
        self.assertEqual(ss2["files"][f"{IROOT}/bin/xray"]["sha256"], old_xsha)
        self.assertEqual(ss2["files"][f"{IROOT}/rules/chnroute.txt"]["sha256"], cfiles["rules/chnroute.txt"]["sha256"])
        self.assertEqual(sc.counters(ss2)["stopCalls"], 0)
        self.assertTrue(ss2["service"]["running"])

        # Incremental install requires manifest; full/core do not (covered by matrix without manifest).
        sc2 = self.make_sandbox("inc")
        ss2s = sc2.read_ss()
        cfiles2 = ss2s["candidate"]["files"]
        # No manifest -> incremental fails pre-stop at preview and at precheck.
        r_prev = sc2.preview("update.package", data=sc2.preview_data("update.package", mode="incremental"))
        self.assert_fault(r_prev["out"], "INCREMENTAL_MANIFEST_REQUIRED", "change.preview", writes=0)
        self.assertEqual(sc2.task_files(), [])

        # Valid manifest -> incremental loaded.
        ss_ok = sc2.read_ss()
        ss_ok["candidate"]["incrementalManifest"] = {
            "baseVersion": "3.6.10", "packageDigest": ss_ok["candidate"]["packageDigest"],
            "files": {target_path(k): v["sha256"] for k, v in cfiles2.items()},
        }
        sc2.write_ss(ss_ok)
        plan_inc = self.preview_ok(sc2, "update.package", mode="incremental")
        r_inc = sc2.confirm(plan_inc, "U-inc-ok")
        self.assert_receipt(r_inc["out"], "change.confirm", "loaded", rid="U-inc-ok")

        # Wrong manifest base version / wrong sha / manifest list missing changed file fail with zero task writes.
        bad_cases = []
        b1 = copy.deepcopy(ss_ok)
        b1["candidate"]["taskId"] = "UT-inc-badbase"
        b1["candidate"]["incrementalManifest"]["baseVersion"] = "3.5.0"
        bad_cases.append((b1, "INCREMENTAL_BASE_MISMATCH"))
        b2 = copy.deepcopy(ss_ok)
        b2["candidate"]["taskId"] = "UT-inc-badsha"
        b2["candidate"]["incrementalManifest"]["baseVersion"] = sc2.read_store()["kv"]["ss_basic_version_local"]
        b2["candidate"]["incrementalManifest"]["files"]["/koolshare/bin/xray"] = "0" * 64
        bad_cases.append((b2, "INCREMENTAL_MANIFEST_INVALID"))
        for doc, code in bad_cases:
            sc2.write_ss(doc)
            st = sc2.read_store()
            d = {"baseRevision": st["savedRevision"], "epoch": copy.deepcopy(st["epoch"]), "op": "apply",
                 "scope": ["update.package"], "changes": [{"field": "update.mode", "before": "", "after": "incremental"}],
                 "inputHandle": None, "grantId": None}
            rp = sc2.preview("update.package", data=d)
            self.assert_fault(rp["out"], code, "change.preview", writes=0)

    def test_06_pre_stop_faults_zero_side_effects(self) -> None:
        # All pre-stop preview/precheck failures share one sandbox because zero tasks are created.
        sc = self.make_sandbox("prestop")

        def mutate_common(name):
            doc = copy.deepcopy(sc.read_ss())
            doc["candidate"]["taskId"] = f"UT-ps-{name}"
            return doc

        # Preview-stage failures: (name, mutator, expected_code, scope)
        prev_cases = []
        d = mutate_common("noxray"); d["candidate"]["files"].pop("bin/xray"); prev_cases.append(("missing_xray_pkg", d, "CANDIDATE_FILE_MISSING", "update.package", None))
        d = mutate_common("noinst"); d["candidate"]["files"].pop("install.sh"); prev_cases.append(("missing_inst", d, "CANDIDATE_FILE_MISSING", "update.package", None))
        d = mutate_common("arch"); d["candidate"]["arch"] = "arm"; prev_cases.append(("wrong_arch", d, "ARCH_MISMATCH", "update.package", None))
        d = mutate_common("pkg"); d["candidate"]["pkgType"] = "lite"; prev_cases.append(("wrong_pkg_full", d, "PKG_TYPE_MISMATCH", "update.package", None))
        d = mutate_common("litpkg"); d["pkgType"] = "lite"; d["candidate"]["pkgType"] = "full"; prev_cases.append(("wrong_pkg_lite", d, "PKG_TYPE_MISMATCH", "update.package", None))
        d = mutate_common("pkgdig"); d["candidate"]["packageDigest"] = "f" * 64; prev_cases.append(("bad_pkg_dig", d, "PACKAGE_DIGEST_MISMATCH", "update.package", None))
        d = mutate_common("filedig"); d["candidate"]["files"]["bin/xray"]["content"] = "tampered-xray"; prev_cases.append(("bad_file_dig", d, "FILE_DIGEST_MISMATCH", "update.package", None))
        d = mutate_common("norec"); d["oldBinaryRecoverable"] = False; prev_cases.append(("no_copy_flag", d, "NO_RECOVERY_COPY", "update.package", None))
        d = mutate_common("depmiss"); d["oldDependencies"] = [f"{IROOT}/lib/not-there.so"]; prev_cases.append(("no_dep_copy", d, "NO_RECOVERY_COPY", "update.package", None))
        d = mutate_common("noxold"); d["files"].pop(f"{IROOT}/bin/xray"); prev_cases.append(("old_xray_missing", d, "NO_RECOVERY_COPY", "update.package", None))
        d = mutate_common("trav"); d["candidate"]["files"]["../evil.sh"] = fentry("evil"); prev_cases.append(("path_traversal", d, "INVALID_PACKAGE_PATH", "update.package", None))
        d = mutate_common("abs"); d["candidate"]["files"]["/etc/passwd"] = fentry("evil"); prev_cases.append(("outside_root", d, "INVALID_PACKAGE_PATH", "update.package", None))
        d = mutate_common("coremiss"); d["candidate"]["files"].pop("bin/xray"); prev_cases.append(("core_missing_xray", d, "CANDIDATE_FILE_MISSING", "update.core", "core"))

        store_bytes_before = sc.store.read_bytes()
        for name, doc, code, scope, mode in prev_cases:
            with self.subTest(preview=name):
                ss_before = sc.ss.read_bytes()
                sc.write_ss(doc)
                d = sc.preview_data(scope, mode=mode)
                r = sc.preview(scope, data=d)
                self.assert_fault(r["out"], code, "change.preview", writes=0)
                # Zero change to store, zero task, zero stop/delete/register/replace counters.
                self.assertEqual(sc.store.read_bytes(), store_bytes_before)
                self.assertEqual(sc.task_files(), [])
                c = sc.counters()
                self.assertEqual((c["stopCalls"], c["deletes"], c["registrationWrites"], c["replacements"]), (0, 0, 0, 0))
                self.assertFalse(c.get("stopCalls"))
                sc.write_ss(json.loads(ss_before.decode("utf-8")))

        # Precheck-stage failures: preview good -> corrupt candidate before confirm -> precheck fault, zero task, plan reusable.
        def apply_pc_mut(d, name):
            if name == "arch":
                d["candidate"]["arch"] = "qca"
            elif name == "pkg":
                d["candidate"]["pkgType"] = "lite"
            elif name == "missing":
                d["candidate"]["files"].pop("install.sh")
            elif name == "norec":
                d["oldBinaryRecoverable"] = False
            elif name == "digest":
                d["candidate"]["files"]["install.sh"]["sha256"] = "1" * 64
            elif name == "nospace":
                d["space"]["jffsFreeBytes"] = 1
            elif name == "data_nospace":
                d["dataAvailable"] = True
                d["space"]["dataFreeBytes"] = 1
                d["files"]["/data/xray"] = fentry("old-data-bin")
                d["files"][f"{IROOT}/bin/xray"] = {"link": "/data/xray"}
                d["xrayLocation"] = "/data"
            else:
                raise AssertionError(name)

        for name, code in [("arch", "ARCH_MISMATCH"), ("pkg", "PKG_TYPE_MISMATCH"), ("missing", "CANDIDATE_FILE_MISSING"),
                           ("norec", "NO_RECOVERY_COPY"), ("digest", "FILE_DIGEST_MISMATCH"), ("nospace", "NO_SPACE"),
                           ("data_nospace", "NO_SPACE")]:
            with self.subTest(precheck=name):
                ss_good = make_scope_state("full", True, True, False, task_id=f"UT-pc-good-{name}")
                sc.write_ss(ss_good)
                plan = self.preview_ok(sc, "update.package")
                bad = copy.deepcopy(ss_good)
                apply_pc_mut(bad, name)
                sc.write_ss(bad)
                rid = f"U-pc-{name}"
                n_tasks_before = len(sc.task_files())
                store_before_bad = sc.store.read_bytes()
                rc = sc.confirm(plan, rid)
                # Router scopeState preview binding intercepts scopeState drift before task creation (writes=0).
                self.assert_fault(rc["out"], "CONFLICT", "change.confirm", writes=0)
                self.assertEqual(rc["out"]["data"]["path"], "scopeState")
                # Plugin precheck itself also rejects with its specific fault code when invoked directly.
                d_rc, f_out = self.direct_precheck(sc, plan, tag=f"pc_{name}")
                self.assertNotEqual(d_rc, 0)
                self.assertIsNotNone(f_out)
                self.assertEqual(f_out["code"], code, f_out)
                self.assertEqual(f_out["writes"], 0)
                self.assertIn(f_out["retry"], ("preview", "repair"))
                self.assertIsNone(sc.task_by_rid(rid))
                self.assertEqual(len(sc.task_files()), n_tasks_before)
                self.assertFalse((sc.txn / "plans-used" / f"{sha256_hex(plan['planId'].encode())}.json").exists())
                self.assertEqual(sc.store.read_bytes(), store_before_bad)
                # Restore good fixture and retry SAME planId and SAME requestId -> succeeds (contract §3.2).
                sc.write_ss(ss_good)
                rr = sc.confirm(plan, rid)
                self.assert_receipt(rr["out"], "change.confirm", "loaded", rid=rid)

    def test_07_space_ledger_and_boundary_retry(self) -> None:
        sc = self.make_sandbox("spaceb")
        ss = sc.read_ss()
        ss["files"]["/data/xray"] = fentry("old-xray-data-sz")
        ss["files"][f"{IROOT}/bin/xray"] = {"link": "/data/xray"}
        ss["xrayLocation"] = "/data"
        sc.write_ss(ss)
        plan = self.preview_ok(sc, "update.package")
        ch = {c["field"]: c for c in plan["changes"]}
        jf_free = int(ch["update.space.jffsPeakBytes"]["before"])
        jf_peak = int(ch["update.space.jffsPeakBytes"]["after"])
        df_free = int(ch["update.space.dataPeakBytes"]["before"])
        df_peak = int(ch["update.space.dataPeakBytes"]["after"])
        rb_res = int(ch["update.space.rollbackReserveBytes"]["after"])
        tmp_peak = int(ch["update.space.tmpPeakBytes"]["after"])
        self.assertEqual(jf_free, 64 * 1024 * 1024)
        self.assertEqual(df_free, 256 * 1024 * 1024)
        self.assertGreater(jf_peak, rb_res + 262144)
        self.assertGreater(df_peak, 262144)
        self.assertGreater(tmp_peak, 0)
        self.assertGreater(rb_res, 0)

        # jffs boundary: free == peak fails NO_SPACE; lowering free after preview caught in precheck; retry same rid succeeds.
        s_low = sc.read_ss()
        s_low["space"]["jffsFreeBytes"] = jf_peak
        sc.write_ss(s_low)
        r_jf = sc.preview("update.package")
        self.assert_fault(r_jf["out"], "NO_SPACE", "change.preview", writes=0)
        self.assertEqual(r_jf["out"]["data"]["path"], "space.jffs")

        s_low2 = sc.read_ss()
        s_low2["space"]["jffsFreeBytes"] = jf_peak - 1
        sc.write_ss(s_low2)
        rc = sc.confirm(plan, "U-space-jf")
        self.assert_fault(rc["out"], None, "change.confirm", writes=0)
        self.assertIn(rc["out"]["data"]["code"], ("NO_SPACE", "CONFLICT"))
        d_rc, f_out = self.direct_precheck(sc, plan, tag="space_jf")
        self.assertNotEqual(d_rc, 0)
        self.assertEqual(f_out["code"], "NO_SPACE")
        self.assertEqual(f_out["path"], "space.jffs")
        self.assertEqual(f_out["writes"], 0)
        self.assertIsNone(sc.task_by_rid("U-space-jf"))
        s_low2["space"]["jffsFreeBytes"] = jf_free
        sc.write_ss(s_low2)
        # /data boundary: free == dataPeak fails NO_SPACE with path space.data.
        s_low3 = sc.read_ss()
        s_low3["space"]["dataFreeBytes"] = df_peak
        sc.write_ss(s_low3)
        r_df = sc.preview("update.package")
        self.assert_fault(r_df["out"], "NO_SPACE", "change.preview", writes=0)
        self.assertEqual(r_df["out"]["data"]["path"], "space.data")
        # tmp boundary: tmpPeak from plan changes.
        s_low4 = sc.read_ss()
        s_low4["space"]["dataFreeBytes"] = df_free
        s_low4["space"]["tmpFreeBytes"] = tmp_peak
        sc.write_ss(s_low4)
        r_tmp = sc.preview("update.package")
        self.assert_fault(r_tmp["out"], "NO_SPACE", "change.preview", writes=0)
        self.assertEqual(r_tmp["out"]["data"]["path"], "space.tmp")

        # /data unavailable ignores tiny /data free space and succeeds via /jffs fallback.
        s_ok = sc.read_ss()
        s_ok["space"]["tmpFreeBytes"] = 128 * 1024 * 1024
        s_ok["dataAvailable"] = False
        s_ok["space"]["dataFreeBytes"] = 0
        sc.write_ss(s_ok)
        plan_ok = self.preview_ok(sc, "update.package", data_extra={"taskId": s_ok["candidate"]["taskId"]})
        ch_ok = {c["field"]: c for c in plan_ok["changes"]}
        self.assertEqual(int(ch_ok["update.space.dataPeakBytes"]["after"]), 0)
        rc_ok = sc.confirm(plan_ok, "U-space-fallback")
        self.assert_receipt(rc_ok["out"], "change.confirm", "loaded", rid="U-space-fallback")

    def test_08_plan_tamper_and_ttl_expired(self) -> None:
        sc = self.make_sandbox("tamper")
        plan = self.preview_ok(sc, "update.package")
        pr_file = sc.txn / "plans" / f"{plan['planId']}.json"
        orig_bytes = pr_file.read_bytes()
        doc = json.loads(orig_bytes.decode("utf-8"))
        idx_tv = next(i for i, c in enumerate(doc["plan"]["changes"]) if c["field"] == "update.targetVersion")
        doc["plan"]["changes"][idx_tv]["after"] = "0.0.0-tampered"
        atomic_json_write(pr_file, doc)
        r = sc.confirm(plan, "U-tamper")
        self.assert_fault(r["out"], "CONFLICT", "change.confirm", writes=0)
        self.assertIsNone(sc.task_by_rid("U-tamper"))
        # Restore plan record; same planId/requestId works.
        atomic_json_write(pr_file, json.loads(orig_bytes.decode("utf-8")))
        pr_file.chmod(0o600)
        rr = sc.confirm(plan, "U-tamper")
        self.assert_receipt(rr["out"], "change.confirm", "loaded", rid="U-tamper")

        # TTL: age == 300 is EXPIRED with zero writes.
        sc.set_task_id("UT-ttl-2")
        plan2 = self.preview_ok(sc, "update.core")
        r_exp = sc.confirm(plan2, "U-ttl-exp", extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 300)})
        self.assert_fault(r_exp["out"], "EXPIRED", "change.confirm", writes=0)
        self.assertIsNone(sc.task_by_rid("U-ttl-exp"))

    def test_09_test_mode_gating_and_pre_write_retry(self) -> None:
        # FSS4_TEST_MODE=0: plugin preview ignores low_space; direct exec with non-empty fault_file ignores ALL fault fields.
        sc = self.make_sandbox("gating")
        sc.set_task_id("UT-gate-1")
        plan = self.preview_ok(sc, "update.package")
        d2 = sc.preview_data("update.core")
        rp = sc.preview("update.core", data=d2, extra_env={"FSS4_TEST_MODE": "0", "FSS4_FAULT": "low_space"})
        self.assertEqual(rp["out"]["kind"], "response", rp["out"])
        d_res = self.direct_exec(sc, plan, "U-gate-1", {
            "fault": "core_exit", "coreExit": True, "oldUnrecoverable": True,
            "casConflict": True, "corruptScopeStateEvidence": True,
        }, test_mode="0")
        self.assertEqual(d_res["rc"], 0, d_res["stderr"])
        self.assertEqual(d_res["receipt"]["state"], "loaded", d_res)
        self.assertNotIn("externalWriterMarker", sc.read_ss())
        ev_d = d_res["evidence"]
        self.assertIsNotNone(ev_d)
        self.assertEqual(ev_d["scopeStateDigest"], sc.scope_state_digest())
        # Even a pre_write fault in a directly supplied fault_file is ignored when FSS4_TEST_MODE != 1.
        sc2g = self.make_sandbox("gating2")
        p2g = self.preview_ok(sc2g, "update.package")
        d_pre = self.direct_exec(sc2g, p2g, "U-gate-pw", {"fault": "pre_write"}, test_mode="0")
        self.assertEqual(d_pre["receipt"]["state"], "loaded", d_pre)

        # pre_write -> failed, 0 businessWrites, 0 stop/delete/register/replace, plan not consumed.
        sc2 = self.make_sandbox("prewrite")
        plan2 = self.preview_ok(sc2, "update.package")
        store_b = sc2.store.read_bytes()
        ss_b = sc2.read_ss()
        rw = sc2.confirm(plan2, "U-pw", extra_env={"FSS4_FAULT": "pre_write"})
        rec = self.assert_receipt(rw["out"], "change.confirm", "failed", rid="U-pw")
        self.assertEqual(rec["savedRevision"], 12)
        self.assertEqual(rec["loadedRevision"], 12)
        self.assertEqual(rec["guardState"], "unchanged")
        self.assertEqual(rec["rollback"], "not_required")
        self.assertEqual(rec["nextAction"], "preview")
        self.assertEqual(rec["failure"]["code"], "PRE_WRITE_ABORT")
        self.assertEqual(sc2.store.read_bytes(), store_b)
        ss_after = sc2.read_ss()
        self.assertEqual(ss_after["files"], ss_b["files"])
        self.assertEqual(sc2.counters(ss_after)["replacements"], 0)
        tf = sc2.task_by_rid("U-pw")
        self.assertEqual(tf["businessWrites"], 0)
        # Journal persisted before abort proves recovery path & old binary backup (not config snapshot).
        jfiles = [p for p in (sc2.txn / "update-journal").glob("*.json") if not p.name.startswith(("binbackup-", "evidence-", "repair-"))]
        self.assertEqual(len(jfiles), 1)
        jdoc = json.loads(jfiles[0].read_text(encoding="utf-8"))
        self.assertFalse(jdoc["replaced"])
        self.assertTrue(Path(jdoc["recoveryPath"]).exists())
        bfile = Path(jdoc["recoveryPath"])
        self.assertEqual(sha256_hex(bfile.read_bytes()), jdoc["binaryBackupDigest"])
        bdoc = json.loads(bfile.read_text(encoding="utf-8"))
        old_xsha = ss_b["files"][f"{IROOT}/bin/xray"]["sha256"]
        self.assertEqual(bdoc["files"][bdoc["xrayResolved"]]["sha256"], old_xsha)

        rw2 = sc2.confirm(plan2, "U-pw", extra_env={"FSS4_FAULT": "pre_write"})
        self.assert_receipt(rw2["out"], "change.confirm", "failed", rid="U-pw")
        # Same plan with new requestId (after clearing fault) can succeed because businessWrites==0 failed did not consume plan.
        rr = sc2.confirm(plan2, "U-pw-new")
        self.assert_receipt(rr["out"], "change.confirm", "loaded", rid="U-pw-new")
        self.assertEqual(sc2.counters()["replacements"], 1)

    def test_10_ws_handoff_disconnect_before_and_after(self) -> None:
        for hold_stage, exp_phase, exp_hc in (("ws_handoff_before", "ws_handoff_intent", 0),
                                             ("ws_handoff_after", "handoff_done", 1)):
            with self.subTest(hold=hold_stage):
                sc = self.make_sandbox(f"ws_{hold_stage}")
                plan = self.preview_ok(sc, "update.package")
                rid = f"U-ws-{hold_stage}"
                self.start_hold_and_kill(sc, plan, rid, hold_stage)

                ss_after = sc.read_ss()
                self.assertEqual(sc.counters(ss_after)["replacements"], 0)
                self.assertTrue(ss_after["service"]["running"], "service not yet stopped at ws handoff stage")
                self.assertEqual(ss_after["comm"].get("handoffCount", 0), exp_hc)
                tf_path = sc.task_path(rid)
                tf = json.loads(tf_path.read_text(encoding="utf-8"))
                self.assertFalse(tf.get("terminal"))
                self.assertTrue(tf.get("runStarted"))

                jfiles = [p for p in (sc.txn / "update-journal").glob("*.json") if not p.name.startswith(("binbackup-", "evidence-", "repair-"))]
                jdoc = json.loads(jfiles[0].read_text(encoding="utf-8"))
                self.assertEqual(jdoc["phase"], exp_phase)
                self.assertFalse(jdoc["replaced"])
                self.assertEqual(jdoc["requestId"], rid)

                snap_files = [tf_path, sc.store, sc.ss, sc.txn / "guard.json"]

                def bytes_map():
                    return {str(p): p.read_bytes() for p in snap_files if p.exists()}

                before_b = bytes_map()
                q1 = sc.query(rid)
                rec1 = self.assert_receipt(q1["out"], "change.query", "unknown", rid=rid)
                self.assertEqual(rec1["loadedRevision"], None)
                self.assertEqual(rec1["nextAction"], "reconcile")
                q2 = sc.query(rid)
                self.assertEqual(q1["out"]["data"], q2["out"]["data"])
                # Re-confirming original requestId returns reconcile receipt without re-running replacement.
                rc = sc.confirm(plan, rid)
                self.assert_receipt(rc["out"], "change.confirm", "unknown", rid=rid)
                self.assertEqual(bytes_map(), before_b, "query/reconcile must be read-only on task/store/scope/guard")
                self.assertEqual(sc.counters()["replacements"], 0)

                # A different new requestId is blocked by unfinished task (CONFLICT, zero writes).
                r_new = sc.confirm(plan, rid + "-other")
                self.assert_fault(r_new["out"], "CONFLICT", "change.confirm", writes=0)

    def test_11_disconnect_after_replace_unknown_no_replay(self) -> None:
        sc = self.make_sandbox("afterrep")
        plan = self.preview_ok(sc, "update.package")
        rid = "U-after-rep"
        self.start_hold_and_kill(sc, plan, rid, "after_replace")

        ss_after = sc.read_ss()
        self.assertEqual(sc.counters(ss_after)["replacements"], 1)
        cand_xsha = ss_after["files"][f"{IROOT}/bin/xray"]["sha256"]
        self.assertNotEqual(cand_xsha, make_scope_state()["files"][f"{IROOT}/bin/xray"]["sha256"])
        # Files written but not registered in store yet -> store plugin version still old.
        self.assertEqual(sc.read_store()["kv"]["ss_basic_version_local"], "3.6.10")
        tf = sc.task_by_rid(rid)
        self.assertEqual(tf["stage"], "files_replaced")
        self.assertFalse(tf.get("terminal"))

        tpath = sc.task_path(rid)
        snap = {str(p): p.read_bytes() for p in (tpath, sc.store, sc.ss)}
        q1 = sc.query(rid)
        rec1 = self.assert_receipt(q1["out"], "change.query", "unknown", rid=rid)
        self.assertEqual(rec1["failure"]["code"], "RECONCILE_REQUIRED")
        q2 = sc.query(rid)
        self.assertEqual(q1["out"], q2["out"])
        rc = sc.confirm(plan, rid)
        self.assert_receipt(rc["out"], "change.confirm", "unknown", rid=rid)
        self.assertEqual({str(p): p.read_bytes() for p in (tpath, sc.store, sc.ss)}, snap)
        self.assertEqual(sc.counters()["replacements"], 1, "replacement at most once after cross-process queries")

    def test_12_loading_checkpoint_crash_query_old_running(self) -> None:
        sc = self.make_sandbox("loadhold")
        plan = self.preview_ok(sc, "update.package")
        rid = "U-load-hold"
        self.start_hold_and_kill(sc, plan, rid, "loading")

        tf = sc.task_by_rid(rid)
        self.assertFalse(tf.get("terminal"))
        self.assertIn(tf["stage"], ("saved", "loading"))
        self.assertTrue(re.match(r"^[0-9a-f]{64}$", tf.get("expectedSavedHash", "")))
        stages = tf.get("stages") or []
        seqs = [s.get("seq") for s in stages]
        self.assertEqual(seqs, list(range(1, len(seqs) + 1)))
        for s in stages:
            self.assertIn("receipt", s)
            self.assertEqual(sorted(s["receipt"].keys()), sorted(RECEIPT_KEYS))
        tpath = sc.task_path(rid)
        snap = {str(p): p.read_bytes() for p in (tpath, sc.store, sc.ss)}
        q = sc.query(rid)
        rec = self.assert_receipt(q["out"], "change.query", "old_running", rid=rid)
        self.assertEqual(rec["loadedRevision"], 12)
        self.assertEqual(rec["nextAction"], "apply")
        self.assertEqual(rec["failure"]["code"], "LOAD_NOT_COMPLETED")
        self.assertEqual({str(p): p.read_bytes() for p in (tpath, sc.store, sc.ss)}, snap)

    def test_13_background_query_while_running_and_late_marker(self) -> None:
        sc = self.make_sandbox("bgq")
        plan = self.preview_ok(sc, "update.package")
        rid = "U-bg-query"
        token = sc.dir / "hold_bg.token"
        env = dict(sc.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE="saved", FSS4_TEST_MODE="1")
        payload = json.dumps({"v": 1, "method": "change.confirm", "kind": "request",
                              "data": {"planId": plan["planId"], "requestId": rid, "inputDigest": plan["inputDigest"]}}).encode()
        proc = subprocess.Popen(sc.shell_prefix() + [str(TXN_SH), "change.confirm"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, start_new_session=True)
        proc.stdin.write(payload)
        proc.stdin.close()
        proc.stdin = None
        deadline = time.time() + 20
        while not Path(str(token) + ".ready").exists():
            if proc.poll() is not None:
                self.fail("background confirm exited before hold")
            if time.time() > deadline:
                os.killpg(proc.pid, signal.SIGKILL)
                self.fail("background confirm hold timeout")
            time.sleep(0.05)
        try:
            q_mid = sc.query(rid, timeout=30, check_scratch=False)
            rmid = self.assert_receipt(q_mid["out"], "change.query", rid=rid)
            self.assertIn(rmid["state"], ("saved", "old_running", "loading"))
            token.write_text("release\n")
            out, err = proc.communicate(timeout=30)
            self.assertEqual(proc.returncode, 0, f"bg err={err!r} out={out!r}")
            msg = json.loads(out.decode("utf-8"))
            self.assert_receipt(msg, "change.confirm", "loaded", rid=rid)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        q_end = sc.query(rid)
        self.assert_receipt(q_end["out"], "change.query", "loaded", rid=rid)
        self.assertEqual(sc.counters()["replacements"], 1)
        self.assertEqual(list(sc.scratch.iterdir()), [])
        self.assertEqual(sc.spies_log.read_bytes(), b"")

        # Late reboot/handoff marker: marker arrives on later simulated tick, still succeeds and records marker stage.
        sc.set_task_id("UT-late-marker-2")
        p2 = self.preview_ok(sc, "update.package")
        r2 = sc.confirm(p2, "U-late-mk", extra_env={"FSS4_FAULT": "late_reboot_marker"})
        self.assert_receipt(r2["out"], "change.confirm", "loaded", rid="U-late-mk")
        tf2 = sc.task_by_rid("U-late-mk")
        self.assertIn({"stage": "reboot_marker", "outcome": "ok"}, tf2["stepLog"])
        self.assertTrue(sc.read_ss()["comm"]["rebootMarkerReady"])

    def test_14_reply_lost_exit75_query_duplicate_and_tamper(self) -> None:
        sc = self.make_sandbox("reply75")
        plan = self.preview_ok(sc, "update.package")
        rid = "U-reply-75"
        r = sc.confirm(plan, rid, extra_env={"FSS4_FAULT": "reply"})
        self.assertEqual(r["rc"], 75, f"expected exit 75 on reply loss: {r}")
        self.assertEqual(r["raw"].strip(), "")

        q = sc.query(rid)
        rec = self.assert_receipt(q["out"], "change.query", "loaded", rid=rid)
        self.assertEqual((rec["savedRevision"], rec["loadedRevision"]), (13, 13))
        self.assertEqual(sc.counters()["replacements"], 1)
        runs1 = sc.executor_runs()
        self.assertEqual(runs1, 1)

        # Duplicate confirmation with same requestId after reply loss returns persisted receipt without re-running.
        d = sc.confirm(plan, rid)
        self.assert_receipt(d["out"], "change.confirm", "loaded", rid=rid)
        self.assertEqual(sc.counters()["replacements"], 1)
        self.assertEqual(sc.executor_runs(), runs1)

        # External store tamper after loaded breaks expectedStoreHash/revision evidence on query -> unknown+reconcile.
        st = sc.read_store()
        st["kv"]["ss_basic_mode"] = "9"
        atomic_json_write(sc.store, st)
        q2 = sc.query(rid)
        rec2 = self.assert_receipt(q2["out"], "change.query", "unknown", rid=rid)
        self.assertEqual(rec2["nextAction"], "reconcile")
        self.assertEqual(rec2["loadedRevision"], None)

    def test_15_duplicate_id_reuse_plan_used_and_concurrency(self) -> None:
        sc = self.make_sandbox("dup")
        sc.set_task_id("UT-dup-core")
        plan = self.preview_ok(sc, "update.core")
        rid = "U-dup-1"
        r1 = sc.confirm(plan, rid)
        rec1 = self.assert_receipt(r1["out"], "change.confirm", "loaded", rid=rid)
        r2 = sc.confirm(plan, rid)
        self.assertEqual(r2["out"]["data"], rec1)
        self.assertEqual(sc.counters()["replacements"], 1)

        r_id = sc.confirm(plan, rid, digest="b" * 64)
        self.assert_fault(r_id["out"], "ID_REUSED", "change.confirm", writes=0)
        r_pu = sc.confirm(plan, "U-other-rid-planused")
        self.assert_fault(r_pu["out"], "PLAN_USED", "change.confirm", writes=0)

        # Concurrent same requestId: replacement at most once.
        for mode_name in ("same_rid", "diff_rid"):
            with self.subTest(concurrent=mode_name):
                cs = self.make_sandbox(f"conc_{mode_name}")
                cs.set_task_id(f"UT-conc-{mode_name}")
                cp = self.preview_ok(cs, "update.package")
                rids = ["U-c-same", "U-c-same"] if mode_name == "same_rid" else ["U-c-one", "U-c-two"]
                procs = []
                for r in rids:
                    payload = json.dumps({"v": 1, "method": "change.confirm", "kind": "request",
                                          "data": {"planId": cp["planId"], "requestId": r, "inputDigest": cp["inputDigest"]}}).encode()
                    p = subprocess.Popen(cs.shell_prefix() + [str(TXN_SH), "change.confirm"], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=cs.env, start_new_session=True)
                    p.stdin.write(payload)
                    p.stdin.close()
                    p.stdin = None
                    procs.append(p)
                outs = []
                for p in procs:
                    out, _ = p.communicate(timeout=60)
                    try:
                        outs.append(json.loads(out.decode("utf-8")))
                    except Exception:
                        outs.append({"raw": out.decode("utf-8", errors="replace")})
                self.assertEqual(cs.spies_log.read_bytes(), b"")
                self.assertEqual(cs.counters()["replacements"], 1, f"concurrent replacements >1: {outs}")
                self.assertEqual(cs.read_store()["savedRevision"], 13)
                self.assertEqual(cs.counters()["replacements"], 1)
                if mode_name == "same_rid":
                    # A duplicate can observe an active writer after the bounded
                    # wait. Validate that progress, then demand the same final
                    # receipt as the writer. Never count progress as success.
                    completed = []
                    for o in outs:
                        receipt = self.assert_receipt(o, "change.confirm", rid=rids[0])
                        if receipt["state"] == "loaded":
                            completed.append(receipt)
                        else:
                            self.assertIn(receipt["state"], ("accepted", "saved", "loading"))
                            self.assertEqual(receipt["nextAction"], "query")
                            self.assertEqual(receipt["loadedRevision"], 12)
                    self.assertTrue(completed, outs)
                    final = self.assert_receipt(cs.query(rids[0])["out"], "change.query", "loaded", rid=rids[0])
                    self.assertEqual((final["savedRevision"], final["loadedRevision"]), (13, 13))
                    for receipt in completed:
                        self.assertEqual(receipt, final)
                    self.assertEqual(cs.counters()["replacements"], 1)

    def test_duplicate_during_loading_queries_original(self) -> None:
        sc = self.make_sandbox("duplicate_loading")
        sc.set_task_id("UT-duplicate-loading")
        plan = self.preview_ok(sc, "update.package")
        rid = "U-duplicate-loading"
        proc, token, payload = self.start_held_update(sc, plan, rid, "loading")
        try:
            # Freeze only the isolated writer group. Its descriptor still owns
            # the lock while the second process observes the persisted stage.
            os.killpg(proc.pid, signal.SIGSTOP)
            duplicate = sc.call("change.confirm", raw=payload.decode(), check_scratch=False)
            progress = self.assert_receipt(duplicate["out"], "change.confirm", "loading", rid=rid)
            self.assertEqual(progress["nextAction"], "query")
            self.assertEqual((progress["savedRevision"], progress["loadedRevision"]), (13, 12))
            token.write_text("release\n")
            os.killpg(proc.pid, signal.SIGCONT)
            out, err = proc.communicate(timeout=60)
            self.assertEqual(proc.returncode, 0, err)
            done = self.assert_receipt(json.loads(out), "change.confirm", "loaded", rid=rid)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate(timeout=10)
        final = self.assert_receipt(sc.query(rid)["out"], "change.query", "loaded", rid=rid)
        self.assertEqual(done, final)
        self.assertEqual(sc.counters()["replacements"], 1)

    def test_16_registration_failure_repair_scope_flow(self) -> None:
        # Transient registration failure repaired inline -> loaded, files not rolled back.
        sc = self.make_sandbox("regfix")
        plan = self.preview_ok(sc, "update.package")
        r = sc.confirm(plan, "U-reg-fix", extra_env={"FSS4_FAULT": "registration_fail"})
        rec = self.assert_receipt(r["out"], "change.confirm", "loaded", rid="U-reg-fix")
        self.assertEqual(rec["components"]["registration"], "verified")
        self.assertEqual(rec["components"]["files"], "verified")
        tf = sc.task_by_rid("U-reg-fix")
        sl = [(s["stage"], s["outcome"]) for s in tf["stepLog"]]
        self.assertIn(("register_package", "failed"), sl)
        self.assertIn(("registration_repair", "ok"), sl)
        self.assertLess(sl.index(("registration_repair", "ok")), sl.index(("registration_readback", "readback")))
        self.assertGreaterEqual(sc.counters()["registrationWrites"], 2)
        self.assert_guard_disk(sc, "U-reg-fix", expected=None)

        # Unrecoverable registration failure after files replaced & service stopped -> guarded protected task, blocks unrelated writes, then targeted repair scope.
        sc2 = self.make_sandbox("regunrep")
        plan2 = self.preview_ok(sc2, "update.package")
        cand_xsha = sc2.read_ss()["candidate"]["files"]["bin/xray"]["sha256"]
        r2 = sc2.confirm(plan2, "U-reg-bad", extra_env={"FSS4_FAULT": "registration_unrepairable"})
        rec2 = self.assert_receipt(r2["out"], "change.confirm", "protected", rid="U-reg-bad")
        self.assertEqual(rec2["guardState"], "active")
        self.assertEqual(rec2["loadedRevision"], None)
        self.assertEqual(rec2["rollback"], "not_attempted")
        self.assertEqual(rec2["nextAction"], "reconcile")
        self.assertEqual(rec2["failure"]["code"], "REGISTRATION_UNRECOVERED")
        self.assertEqual(rec2["components"]["registration"], "failed")
        self.assertEqual(rec2["components"]["files"], "verified")
        self.assert_guard_disk(sc2, "U-reg-bad", expected="active")
        t_bad = sc2.task_by_rid("U-reg-bad")
        self.assertTrue(t_bad["terminal"])
        self.assertTrue(t_bad.get("retainSnapshot"))
        q_orig = sc2.query("U-reg-bad")
        self.assert_receipt(q_orig["out"], "change.query", "protected", rid="U-reg-bad")
        ss_orig_after = sc2.read_ss()
        self.assertEqual(ss_orig_after["files"][f"{IROOT}/bin/xray"]["sha256"], cand_xsha)
        self.assertEqual(ss_orig_after["registration"]["version"], "3.6.10")
        self.assertEqual(sc2.read_store()["kv"]["ss_basic_version_local"], "3.6.10")

        # Guarded protected task MUST block unrelated writes (update.package / dns.plan) until repaired!
        p_conf = self.preview_ok(sc2, "update.package")
        r_blk = sc2.confirm(p_conf, "U-blk-by-reg")
        fb = self.assert_fault(r_blk["out"], "CONFLICT", "change.confirm", writes=0)
        self.assertEqual(fb["retry"], "reconcile")
        st_blk = sc2.read_store()
        p_dns = sc2.call("change.preview", {"v": 1, "method": "change.preview", "kind": "request", "data": {
            "baseRevision": st_blk["savedRevision"], "epoch": copy.deepcopy(st_blk["epoch"]),
            "op": "save", "scope": ["dns.plan"], "changes": [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}],
            "inputHandle": None, "grantId": None,
        }})["out"]["data"]
        r_dns_blk = sc2.confirm(p_dns, "U-dns-blk-by-reg")
        self.assertEqual(self.assert_fault(r_dns_blk["out"], "CONFLICT", "change.confirm", writes=0)["retry"], "reconcile")

        # Targeted update.registrationRepair succeeds, clears active guard, and unblocks subsequent writes.
        rep_out = self.run_repair(sc2, "U-reg-bad", "U-rep-1")
        r_rec = self.assert_receipt(rep_out["confirm"]["out"], "change.confirm", "saved_only", rid="U-rep-1")
        self.assertEqual(r_rec["guardState"], "restored")
        self.assertEqual(r_rec["loadedRevision"], 12)
        self.assertEqual(r_rec["savedRevision"], 13)
        self.assertEqual(r_rec["failure"], None)
        self.assertEqual(r_rec["nextAction"], "none")
        self.assertEqual(r_rec["components"]["registration"], "verified")
        self.assertEqual(r_rec["components"]["files"], "verified")
        self.assertEqual(r_rec["components"]["version"], "verified")
        self.assertEqual(r_rec["components"]["service"], "unchanged")

        ss3 = sc2.read_ss()
        self.assertEqual(ss3["registration"]["version"], "4.0.0")
        self.assertEqual(ss3["registration"]["install"], "4")
        self.assertEqual(sc2.read_store()["kv"]["ss_basic_version_local"], "4.0.0")
        self.assertEqual(ss3["files"], ss_orig_after["files"], "repair must not replace/modify any files")
        self.assertEqual(ss3["counters"]["replacements"], ss_orig_after["counters"]["replacements"])
        self.assertEqual(sc2.counters(ss3)["startCalls"], sc2.counters(ss_orig_after)["startCalls"])
        self.assertEqual(ss3["service"], ss_orig_after["service"])
        self.assertGreater(sc2.counters(ss3)["registrationWrites"], sc2.counters(ss_orig_after)["registrationWrites"])
        self.assert_guard_disk(sc2, "U-rep-1", expected=None)
        self.assertEqual(sc2.durable_evidence("U-rep-1")["scopeStateDigest"], sc2.scope_state_digest())
        q_rep = sc2.query("U-rep-1")
        self.assert_receipt(q_rep["out"], "change.query", "saved_only", rid="U-rep-1")
        # Subsequent unrelated write is now unblocked!
        st_unb = sc2.read_store()
        p_unb = sc2.call("change.preview", {"v": 1, "method": "change.preview", "kind": "request", "data": {
            "baseRevision": st_unb["savedRevision"], "epoch": copy.deepcopy(st_unb["epoch"]),
            "op": "save", "scope": ["dns.plan"], "changes": [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}],
            "inputHandle": None, "grantId": None,
        }})["out"]["data"]
        self.assert_receipt(sc2.confirm(p_unb, "U-unblocked-dns")["out"], "change.confirm", "saved_only", rid="U-unblocked-dns")

        # Originally stopped (kv=1, running=false) repair never starts service and preserves kv.ss_basic_enable="1".
        sc_st = self.make_sandbox("rep_stop", enabled=False)
        st_kv1 = make_store(True)
        atomic_json_write(sc_st.store, st_kv1)
        sc_st.store.chmod(0o600)
        p_st = self.preview_ok(sc_st, "update.package")
        r_st = sc_st.confirm(p_st, "U-orig-st", extra_env={"FSS4_FAULT": "registration_unrepairable"})
        self.assert_receipt(r_st["out"], "change.confirm", "protected", rid="U-orig-st")
        rep_st = self.run_repair(sc_st, "U-orig-st", "U-rep-st")
        self.assert_receipt(rep_st["confirm"]["out"], "change.confirm", "saved_only", rid="U-rep-st")
        ss_st_after = sc_st.read_ss()
        self.assertFalse(ss_st_after["service"]["running"])
        self.assertEqual(sc_st.counters(ss_st_after)["startCalls"], 0)
        self.assertEqual(sc_st.read_store()["kv"]["ss_basic_enable"], "1")

        # Repair rejection cases (wrong/missing/non-reg-failure original task, cross-operator, tampered files).
        def repair_preview_req(scen: Scenario, orig_id: str) -> dict:
            st_x = scen.read_store()
            return {"v": 1, "method": "change.preview", "kind": "request", "data": {
                "baseRevision": st_x["savedRevision"], "epoch": copy.deepcopy(st_x["epoch"]),
                "op": "apply", "scope": ["update.registrationRepair"],
                "changes": [{"field": "update.repairForRequestId", "before": "", "after": orig_id}],
                "inputHandle": None, "grantId": None,
            }}

        r_miss = sc2.call("change.preview", repair_preview_req(sc2, "U-does-not-exist"))
        self.assert_fault(r_miss["out"], "ORIGINAL_TASK_UNAVAILABLE", "change.preview", writes=0)

        # Successful loaded task rid is not repairable.
        sc_ok = self.make_sandbox("rep_neg")
        p_ok = self.preview_ok(sc_ok, "update.package")
        sc_ok.confirm(p_ok, "U-loaded-orig")
        r_bad = sc_ok.call("change.preview", repair_preview_req(sc_ok, "U-loaded-orig"))
        self.assert_fault(r_bad["out"], "ORIGINAL_TASK_NOT_REPAIRABLE", "change.preview", writes=0)

        # pre_write failed task rid is NOT REGISTRATION_UNRECOVERED -> not repairable.
        sc_pw = self.make_sandbox("rep_pw")
        p_pw = self.preview_ok(sc_pw, "update.package")
        sc_pw.confirm(p_pw, "U-pw-orig", extra_env={"FSS4_FAULT": "pre_write"})
        r_pw = sc_pw.call("change.preview", repair_preview_req(sc_pw, "U-pw-orig"))
        self.assert_fault(r_pw["out"], "ORIGINAL_TASK_NOT_REPAIRABLE", "change.preview", writes=0)

        # Cross-operator repair denied.
        sc_op = self.make_sandbox("rep_op")
        p_op = self.preview_ok(sc_op, "update.package")
        sc_op.confirm(p_op, "U-op-orig", extra_env={"FSS4_FAULT": "registration_unrepairable"})
        atomic_json_write(sc_op.operator_file, {"operatorId": "op-intruder"})
        sc_op.operator_file.chmod(0o600)
        r_op = sc_op.call("change.preview", repair_preview_req(sc_op, "U-op-orig"))
        self.assert_fault(r_op["out"], "FORBIDDEN", "change.preview", writes=0)

        # Tampered placed files after original failure -> repair preview refuses CONFLICT on files with 0 writes.
        sc_tf = self.make_sandbox("rep_tf")
        p_tf = self.preview_ok(sc_tf, "update.package")
        sc_tf.confirm(p_tf, "U-tf-orig", extra_env={"FSS4_FAULT": "registration_unrepairable"})
        ss_tf = sc_tf.read_ss()
        ss_tf["files"][f"{IROOT}/bin/xray"] = fentry("tampered-xray-content-after-fail")
        sc_tf.write_ss(ss_tf)
        ss_bytes_before = sc_tf.ss.read_bytes()
        r_tf = sc_tf.call("change.preview", repair_preview_req(sc_tf, "U-tf-orig"))
        self.assert_fault(r_tf["out"], "CONFLICT", "change.preview", writes=0)
        self.assertEqual(r_tf["out"]["data"]["path"], "files")
        self.assertEqual(sc_tf.ss.read_bytes(), ss_bytes_before)
        self.assertEqual(sc_tf.task_by_rid("U-tf-orig")["receipt"]["state"], "protected")

        # Repair fault rollback keeps original active guard intact and remains retryable via targeted repair.
        sc_rr = self.make_sandbox("rep_retry")
        p_rr = self.preview_ok(sc_rr, "update.package")
        sc_rr.confirm(p_rr, "U-rr-orig", extra_env={"FSS4_FAULT": "registration_unrepairable"})
        first = self.run_repair(sc_rr, "U-rr-orig", "U-rr-1", extra_env={"FSS4_FAULT": "repair_fail"})
        r_rb = self.assert_receipt(first["confirm"]["out"], "change.confirm", "old_running", rid="U-rr-1")
        self.assertEqual(r_rb["rollback"], "restored")
        self.assertGreaterEqual(sc_rr.task_by_rid("U-rr-1")["businessWrites"], 1)
        self.assertEqual(sc_rr.executor_doc()["businessWrites"], sc_rr.task_by_rid("U-rr-1")["businessWrites"])
        self.assertEqual(sc_rr.read_ss()["registration"]["version"], "3.6.10")
        self.assert_guard_disk(sc_rr, "U-rr-orig", expected="active")
        second = self.run_repair(sc_rr, "U-rr-orig", "U-rr-2")
        self.assert_receipt(second["confirm"]["out"], "change.confirm", "saved_only", rid="U-rr-2")
        self.assert_guard_disk(sc_rr, "U-rr-2", expected=None)
        self.assertEqual(sc_rr.read_ss()["registration"]["version"], "4.0.0")
        self.assertEqual(sc_rr.counters()["replacements"], 1, "file replacement happened only once across original run, failed repair and successful repair")

    def test_materialize_bound_recovery_tree(self) -> None:
        for data, damaged in [(False, False), (True, False), (False, True)]:
            with self.subTest(data=data, damaged=damaged):
                rid = "U-image"
                ss = make_scope_state(xray_on_data=data)
                ss["recoveryImage"] = True
                ss["recoveryActivation"] = data
                ss["files"][IROOT + "/ss/version"] = fentry("3.6.10\n")
                ss["files"][IROOT + "/ss/ssconfig.sh"] = fentry("old service")
                payload = bytes(range(256))
                ss["files"][IROOT + "/lib/libxray-dep.so"] = dict(
                    sha256=sha256_hex(payload), sizeBytes=len(payload))
                sc = self.make_sandbox(f"image_{data}_{damaged}", ss_doc=ss)
                plan = self.preview_ok(sc, "update.package")
                folder = sc.txn / "update-images" / sha256_hex(rid.encode())
                folder.mkdir(mode=0o700, parents=True)
                before, restored = folder / "before", folder / "restored"
                before.mkdir(mode=0o700)
                if data:
                    restored = folder / "active"
                    restored.mkdir(mode=0o700)
                    (restored / "candidate").write_text("new")
                for name, item in ss["files"].items():
                    path = before / name.lstrip("/")
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if "link" in item:
                        path.symlink_to("../../data/xray")
                        continue
                    path.write_bytes(item["content"].encode() if "content" in item else payload)
                    path.chmod(0o700)
                dep = Path("koolshare/lib/libxray-dep.so")
                if damaged:
                    (before / dep).write_bytes(b"truncated")
                result = sc.confirm(plan, rid, extra_env={"FSS4_FAULT": "comm_fail"})
                if damaged:
                    self.assertFalse(restored.exists())
                    self.assertEqual(sc.counters()["stopCalls"], 0)
                    self.assertEqual(sc.counters()["replacements"], 0)
                    self.assertNotEqual(result["out"]["data"].get("state"), "loaded")
                    continue
                receipt = self.assert_receipt(result["out"], "change.confirm", "old_running", rid=rid)
                self.assertEqual(receipt["rollback"], "restored")
                self.assertEqual((restored / dep).read_bytes(), payload)
                self.assertNotEqual((restored / dep).stat().st_ino, (before / dep).stat().st_ino)
                self.assertEqual((restored / "koolshare/bin/xray").is_symlink(), data)
                for name in ss["files"]:
                    rel = name.lstrip("/")
                    self.assertEqual((before / rel).read_bytes(), (restored / rel).read_bytes())
                self.assertEqual(sc.query(rid)["out"]["data"], receipt)
                if data:
                    self.assertEqual((folder / "displaced/candidate").read_text(), "new")
                    digest = folder.name
                    env = dict(sc.env, FSS4_UPD_ACTIVATE="true", FSS4_UPD_RHASH=digest,
                               FSS4_UPD_RID=rid, FSS4_UPD_WORK=str(sc.scratch),
                               FSS4_UPD_JQ=sc.env["FSS4_JQ_BIN"], FSS4_UPD_SHA=sc.env["FSS4_SHA256SUM_BIN"],
                               FSS4_UPD_BFILE=str(sc.txn / "update-journal" / f"binbackup-{digest}.json"),
                               FSS4_UPD_JFILE=str(sc.txn / "update-journal" / f"{digest}.json"))

                    def replay():
                        body = f'. "{EXEC_SH}" && . "{UPDATE_SH}" && fss4_upd_recovery_image restore'
                        return subprocess.run(sc.shell_prefix() + ["-c", body], env=env, capture_output=True)

                    # Simulate reboot after displacing the candidate, before promotion.
                    restored.rename(folder / "restored")
                    extra = folder / "restored/unexpected"
                    extra.write_text("not in manifest")
                    self.assertNotEqual(replay().returncode, 0)
                    self.assertFalse(restored.exists())
                    extra.unlink()
                    result = replay()
                    self.assertEqual(result.returncode, 0, result)
                    inode = restored.stat().st_ino
                    self.assertEqual(replay().returncode, 0)
                    self.assertEqual(restored.stat().st_ino, inode)
                    (restored / dep).write_bytes(b"truncated")
                    self.assertNotEqual(replay().returncode, 0)

    def test_17_service_failures_compatible_rollback(self) -> None:
        cases = [
            ("update.core", "core_exit", True, "CORE_EXIT_AFTER_START"),
            ("update.core", "port_occupied", True, "CORE_PORT_CONFLICT"),
            ("update.core", "core_path_invalid", True, "CORE_PATH_INVALID"),
            ("update.package", "core_exit", True, "CORE_EXIT_AFTER_START"),
            ("update.package", "port_occupied", True, "CORE_PORT_CONFLICT"),
            ("update.package", "comm_fail", True, "COMM_RESTORE_FAILED"),
            ("update.package", "mid_write", False, "MID_WRITE_ABORT"),
            ("update.package", "mid_write", True, "MID_WRITE_ABORT"),
            ("update.package", "rollback_ok", True, "INJECTED_WRITE_FAIL"),
            ("update.package", "load_fail", True, "LOAD_FAIL_INJECTED"),
        ]
        for idx, (scope, fault, enabled, exp_code) in enumerate(cases):
            with self.subTest(scope=scope, fault=fault, enabled=enabled):
                xdat = (idx % 2 == 0)
                sc = self.make_sandbox(f"rb_{idx}", enabled=enabled, xray_on_data=xdat)
                old_ss = copy.deepcopy(sc.read_ss())
                old_st = copy.deepcopy(sc.read_store())
                old_xsha = (old_ss["files"]["/data/xray"] if xdat else old_ss["files"][f"{IROOT}/bin/xray"])["sha256"]
                old_ws_sha = old_ss["files"][f"{IROOT}/bin/websocketd"]["sha256"]
                old_dep_sha = old_ss["files"][f"{IROOT}/lib/libxray-dep.so"]["sha256"]
                sc.set_task_id(f"UT-rb-{idx}")
                plan = self.preview_ok(sc, scope)
                rid = f"U-rb-{idx}"
                r = sc.confirm(plan, rid, extra_env={"FSS4_FAULT": fault})
                rec = self.assert_receipt(r["out"], "change.confirm", "old_running", rid=rid)
                self.assertEqual(rec["rollback"], "restored")
                self.assertEqual(rec["guardState"], "restored")
                self.assertEqual(rec["loadedRevision"], 12)
                st_rb = sc.read_store()
                self.assertEqual(rec["savedRevision"], st_rb["savedRevision"])
                self.assertGreater(rec["savedRevision"], 12, "rollback uses new compensation savedRevision")
                self.assertEqual(rec["nextAction"], "apply")
                self.assertEqual(rec["failure"]["code"], exp_code)
                for c in ("files", "registration", "version", "comm", "service"):
                    self.assertEqual(rec["components"][c], "restored", c)
                self.assert_guard_disk(sc, rid, expected=None)

                ss2 = sc.read_ss()
                st2 = sc.read_store()
                # Old binary, dependencies, ws binary, registration and store config all restored (not just config snapshot).
                xp_old = "/data/xray" if xdat else f"{IROOT}/bin/xray"
                self.assertEqual(ss2["files"][xp_old]["sha256"], old_xsha)
                self.assertEqual(ss2["files"][f"{IROOT}/bin/websocketd"]["sha256"], old_ws_sha)
                self.assertEqual(ss2["files"][f"{IROOT}/lib/libxray-dep.so"]["sha256"], old_dep_sha)
                self.assertEqual(ss2["registration"], old_ss["registration"])
                self.assertEqual(st2["kv"], old_st["kv"], "store kv must equal preimage after rollback")
                self.assertEqual(st2["loadedKv"], old_st["loadedKv"])
                self.assertEqual(st2["loadedRevision"], 12)
                self.assertGreater(st2["savedRevision"], 12)
                self.assertEqual(rec["runEpoch"], st2["epoch"]["runEpoch"])
                tf_rb = sc.task_by_rid(rid)
                ex_rb = sc.executor_doc()
                self.assertGreaterEqual(tf_rb["businessWrites"], 1, "rollback records actual action writes, not net diff 0")
                self.assertEqual(ex_rb["runs"], 1)
                self.assertEqual(ex_rb["businessWrites"], tf_rb["businessWrites"])
                self.assertGreaterEqual(ex_rb["businessWrites"], 1)
                q_rb = sc.query(rid)
                self.assert_receipt(q_rb["out"], "change.query", "old_running", rid=rid)
                self.assertEqual(sc.executor_doc(), ex_rb, "query is read-only on executor counters")
                self.assertEqual(ss2["service"]["running"], enabled)
                if enabled:
                    on_port = [p for p in ss2["processes"] if p.get("port") == 1080 and p.get("alive")]
                    self.assertEqual(len(on_port), 1, "exactly one listener on service port after rollback")
                    self.assertEqual(on_port[0]["pid"], ss2["service"]["pid"])
                    self.assertEqual(on_port[0]["owner"], "xray")
                    self.assertEqual(ss2["files"][on_port[0]["path"]]["sha256"], old_xsha)
                    self.assertGreaterEqual(on_port[0].get("stableTicks", 0), 2)
                else:
                    self.assertEqual(sc.counters(ss2)["startCalls"], sc.counters(old_ss)["startCalls"])
                # Each segment rollback readback logged.
                sl = {(s["stage"], s["outcome"]) for s in sc.task_by_rid(rid)["stepLog"]}
                for sname in ("rollback_files_readback", "rollback_reg_readback", "rollback_version_readback",
                              "rollback_comm_readback", "rollback_service_readback"):
                    self.assertIn((sname, "readback"), sl)
                self.assertIn(("compensated", "compensated"), sl)
                sc.assert_modes_clean(self)

    def test_18_old_unrecoverable_guard_unknown_and_config_not_substitute(self) -> None:
        # Old binary unrecoverable: guard active, protected, never claim rollback/loaded despite intact config preimage.
        sc = self.make_sandbox("unrec_a")
        plan = self.preview_ok(sc, "update.core")
        rid = "U-unrec-a"
        r = sc.confirm(plan, rid, extra_env={"FSS4_FAULT": "core_exit", "FSS4_FAULT_SPEC": '{"oldUnrecoverable":true}'})
        rec = self.assert_receipt(r["out"], "change.confirm", "protected", rid=rid)
        self.assertEqual(rec["guardState"], "active")
        self.assertEqual(rec["rollback"], "failed")
        self.assertEqual(rec["loadedRevision"], None)
        self.assertEqual(rec["nextAction"], "reconcile")
        self.assertEqual(rec["failure"]["code"], "OLD_BINARY_UNRECOVERABLE")
        self.assert_guard_disk(sc, rid, "active")
        self.assertEqual(sc.read_store()["loadedRevision"], 12, "store loadedRevision not advanced on unrecoverable")
        tf = sc.task_by_rid(rid)
        self.assertTrue(tf.get("retainSnapshot"))
        rec_meta = json.loads((sc.txn / "recovery" / f"{plan['planId']}.json").read_text(encoding="utf-8"))
        preimage_path = sc.txn / "recovery" / rec_meta["preimageDataFile"]
        self.assertTrue(preimage_path.exists(), "config preimage retained on protected")
        self.assertNotEqual(rec["state"], "loaded")

        # Guard write failure via real mv shim -> guardState unknown (never fake active).
        sc2 = self.make_sandbox("unrec_mv")
        sc2.add_mv_shim("guard.json")
        sc2.set_task_id("UT-unrec-mv")
        plan2 = self.preview_ok(sc2, "update.core")
        r2 = sc2.confirm(plan2, "U-unrec-mv", extra_env={"FSS4_FAULT": "old_unrecoverable"})
        rec2 = self.assert_receipt(r2["out"], "change.confirm", "protected", rid="U-unrec-mv")
        self.assertEqual(rec2["guardState"], "unknown")
        self.assert_guard_disk(sc2, "U-unrec-mv", expected=None)

        # Other rollback failure combinations -> protected + active/unknown guard, loadedRevision null.
        for name, fault, spec, code, rb_st in [
            ("guard_fail_env", "old_unrecoverable", '{"guardWriteFail":true}', "OLD_BINARY_UNRECOVERABLE", "failed"),
            ("rollback_fail", "rollback_fail", None, None, "failed"),
            ("readback_false", "core_exit", '{"readback":false}', "ROLLBACK_UNVERIFIED", "failed"),
            ("undo_false", "core_exit", '{"undo":false}', "ROLLBACK_UNVERIFIED", "failed"),
            ("incompat", "core_exit", '{"rollbackCompatible":false}', "ROLLBACK_INCOMPATIBLE", "unavailable"),
        ]:
            with self.subTest(name=name):
                cs = self.make_sandbox(f"rb_fail_{name}")
                cp = self.preview_ok(cs, "update.package" if name in ("rollback_fail",) else "update.core")
                cr = f"U-{name}"
                env = {"FSS4_FAULT": fault}
                if spec:
                    env["FSS4_FAULT_SPEC"] = spec
                rr = cs.confirm(cp, cr, extra_env=env)
                rc = self.assert_receipt(rr["out"], "change.confirm", "protected", rid=cr)
                self.assertIn(rc["guardState"], ("active", "unknown"))
                self.assertEqual(rc["rollback"], rb_st)
                self.assertEqual(rc["loadedRevision"], None)
                self.assertEqual(rc["nextAction"], "reconcile")
                if code:
                    self.assertEqual(rc["failure"]["code"], code)
                if rc["guardState"] == "active":
                    self.assert_guard_disk(cs, cr, "active")
                self.assertTrue(cs.task_by_rid(cr).get("retainSnapshot"))
                cs.assert_modes_clean(self)

    def test_19_cleanup_limited_to_own_staging(self) -> None:
        sc = self.make_sandbox("clean")
        keep_file_sha = sc.read_ss()["files"][f"{IROOT}/other-keep.cfg"]["sha256"]
        sc.set_task_id("UT-clean-1")
        p1 = self.preview_ok(sc, "update.package")
        r1 = sc.confirm(p1, "U-clean-1")
        self.assert_receipt(r1["out"], "change.confirm", "loaded", rid="U-clean-1")
        ss1 = sc.read_ss()
        self.assertIn("other-task-staging", ss1.get("staging", {}))
        self.assertNotIn("U-clean-1", ss1.get("staging", {}))
        self.assertEqual(ss1["files"][f"{IROOT}/other-keep.cfg"]["sha256"], keep_file_sha)
        # No staging entries owned by either requestId remain.
        for v in (ss1.get("staging") or {}).values():
            self.assertNotEqual(v.get("owner"), "U-clean-1")

        # Rollback also removes only this run's staging key.
        sc.set_task_id("UT-clean-2")
        p2 = self.preview_ok(sc, "update.package")
        r2 = sc.confirm(p2, "U-clean-2", extra_env={"FSS4_FAULT": "core_exit"})
        self.assert_receipt(r2["out"], "change.confirm", "old_running", rid="U-clean-2")
        ss2 = sc.read_ss()
        self.assertIn("other-task-staging", ss2.get("staging", {}))
        self.assertEqual(ss2["files"][f"{IROOT}/other-keep.cfg"]["sha256"], keep_file_sha)

    def test_20_hygiene_receipt_stepLog_hash_and_argv_audit(self) -> None:
        sc = self.make_sandbox("hyg")
        # Task 1: pre_write failed (0 business writes).
        sc.set_task_id("UT-hyg-1")
        p1 = self.preview_ok(sc, "update.package")
        r1 = sc.confirm(p1, "U-hyg-1", extra_env={"FSS4_FAULT": "pre_write"})
        self.assert_receipt(r1["out"], "change.confirm", "failed", rid="U-hyg-1")
        # Task 2: full package loaded.
        sc.set_task_id("UT-hyg-2")
        p2 = self.preview_ok(sc, "update.package")
        r2 = sc.confirm(p2, "U-hyg-2")
        self.assert_receipt(r2["out"], "change.confirm", "loaded", rid="U-hyg-2")
        # Task 3: core service failure rolled back.
        sc.set_task_id("UT-hyg-3")
        p3 = self.preview_ok(sc, "update.core")
        r3 = sc.confirm(p3, "U-hyg-3", extra_env={"FSS4_FAULT": "core_exit"})
        self.assert_receipt(r3["out"], "change.confirm", "old_running", rid="U-hyg-3")

        tasks = sc.task_files()
        self.assertEqual(len(tasks), 3)
        for tf_p in tasks:
            tf = json.loads(tf_p.read_text(encoding="utf-8"))
            for r in [tf["receipt"]] + [s["receipt"] for s in tf.get("stages", [])]:
                self.assertEqual(sorted(r.keys()), sorted(RECEIPT_KEYS))
                self.assertTrue(all(v in COMPONENT_STATES for v in r["components"].values()))
                self.assertEqual(r["requestId"], tf["requestId"])
            sl = tf.get("stepLog") or []
            self.assertLessEqual(len(sl), 200)
            for item in sl:
                self.assertEqual(sorted(item.keys()), ["outcome", "stage"])
                self.assertTrue(STAGE_RE.match(item["stage"]), item)
                self.assertIn(item["outcome"], STAGE_OUTCOMES)
            self.assertNotIn(PW_MARKER, tf_p.read_text(encoding="utf-8"))

        # argv logs never carry secrets or simulated file content strings.
        jq_argv = sc.jq_trace.read_bytes().decode("utf-8", errors="replace")
        sha_argv = sc.sha_trace.read_bytes().decode("utf-8", errors="replace") if sc.sha_trace.exists() else ""
        for blob in (jq_argv, sha_argv):
            for m in ALL_MARKERS + ("xray-new-full-marker-payload", "xray-old-jffs"):
                self.assertNotIn(m, blob)

        # exec-work context directories cleaned by router.
        exec_work = sc.txn / "exec-work"
        if exec_work.exists():
            self.assertEqual(list(exec_work.iterdir()), [])
        sc.assert_modes_clean(self)


    def test_21_runtime_running_authoritative_over_kv_enable(self) -> None:
        for scope in ("update.package", "update.core"):
            with self.subTest(scope=scope, case="kv1_running_false"):
                # kv.ss_basic_enable="1" config says enabled, but runtime service.running=false -> must not start.
                sc = self.make_sandbox(f"kvr_{scope[-4:]}", enabled=False)
                atomic_json_write(sc.store, make_store(True))
                sc.store.chmod(0o600)
                plan = self.preview_ok(sc, scope)
                r = sc.confirm(plan, f"U-kvr-{scope[-4:]}")
                rec = self.assert_receipt(r["out"], "change.confirm", "loaded")
                ss2 = sc.read_ss()
                self.assertFalse(ss2["service"]["running"])
                self.assertEqual(sc.counters(ss2)["startCalls"], 0)
                self.assertEqual(sc.counters(ss2)["stopCalls"], 0)
                self.assertEqual(rec["runEpoch"], 7)
                self.assertEqual(rec["components"]["service"], "verified")
                self.assertEqual(sc.read_store()["kv"]["ss_basic_enable"], "1")

            with self.subTest(scope=scope, case="kv0_running_true"):
                # kv.ss_basic_enable="0" config says disabled, but runtime service.running=true -> runtime wins.
                sc2 = self.make_sandbox(f"kvr2_{scope[-4:]}", enabled=True)
                atomic_json_write(sc2.store, make_store(False))
                sc2.store.chmod(0o600)
                plan2 = self.preview_ok(sc2, scope)
                r2 = sc2.confirm(plan2, f"U-kvr2-{scope[-4:]}")
                rec2 = self.assert_receipt(r2["out"], "change.confirm", "loaded")
                ss3 = sc2.read_ss()
                self.assertTrue(ss3["service"]["running"])
                self.assertEqual(sc2.counters(ss3)["startCalls"], 1)
                self.assertEqual(sc2.counters(ss3)["stopCalls"], 1)
                self.assertEqual(rec2["runEpoch"], 8)
                self.assertEqual(sc2.read_store()["kv"]["ss_basic_enable"], "0")

        # Rollback also respects runtime original running=false (kv=1/running=false).
        sc3 = self.make_sandbox("kvr_rb", enabled=False)
        atomic_json_write(sc3.store, make_store(True))
        sc3.store.chmod(0o600)
        p3 = self.preview_ok(sc3, "update.package")
        r3 = sc3.confirm(p3, "U-kvr-rb", extra_env={"FSS4_FAULT": "mid_write"})
        self.assert_receipt(r3["out"], "change.confirm", "old_running", rid="U-kvr-rb")
        ss3 = sc3.read_ss()
        self.assertFalse(ss3["service"]["running"])
        self.assertEqual(sc3.counters(ss3)["startCalls"], 0)
        self.assertEqual(sc3.read_store()["kv"]["ss_basic_enable"], "1")
        sc3.assert_modes_clean(self)

    def test_22_rollback_action_business_writes_and_counters(self) -> None:
        for fault in ("mid_write", "core_exit"):
            with self.subTest(fault=fault):
                sc = self.make_sandbox(f"rbw_{fault}")
                old_st = copy.deepcopy(sc.read_store())
                p = self.preview_ok(sc, "update.package", mode=("full" if fault == "mid_write" else None))
                rid = f"U-bw-{fault}"
                r = sc.confirm(p, rid, extra_env={"FSS4_FAULT": fault})
                rec = self.assert_receipt(r["out"], "change.confirm", "old_running", rid=rid)
                st_after = sc.read_store()
                # Net kv diff equals 0 (restored original values), yet businessWrites records rollback action >= 1.
                self.assertEqual(st_after["kv"], old_st["kv"])
                self.assertEqual(st_after["loadedKv"], old_st["loadedKv"])
                self.assertGreater(st_after["savedRevision"], old_st["savedRevision"])
                tf = sc.task_by_rid(rid)
                ex = sc.executor_doc()
                self.assertGreaterEqual(tf["businessWrites"], 1)
                self.assertEqual(ex["runs"], 1)
                self.assertEqual(ex["businessWrites"], tf["businessWrites"])
                self.assertEqual(rec["savedRevision"], st_after["savedRevision"])
                self.assertEqual(rec["loadedRevision"], st_after["loadedRevision"])
                sc.assert_modes_clean(self)

    def test_23_scope_state_cas_evidence_and_fixture_gating(self) -> None:
        # Direct CAS unit checks: correct pre-hash commits, stale pre-hash rejected without overwrite.
        sc = self.make_sandbox("cas_unit")
        base = sc.dir / "cas_direct"
        base.mkdir(mode=0o700)
        try:
            src = base / "next.json"
            doc = sc.read_ss()
            doc["casProbe"] = "first"
            src.write_text(json.dumps(doc), encoding="utf-8")
            src.chmod(0o600)
            cur_h = subprocess.run([sc.jq_bin, "-jcS", ".", sc.ss.as_posix()], capture_output=True, text=True, check=True).stdout
            cur_h = hashlib.sha256(cur_h.encode("utf-8")).hexdigest()
            body = '. "$1"; . "$2"; fss4_update_scope_state_write_cas "$3" "$4"'
            env = dict(sc.env, FSS4_TXN_JQ=sc.env["FSS4_JQ_BIN"], FSS4_TXN_SHA=sc.env["FSS4_SHA256SUM_BIN"])
            r_ok = subprocess.run(sc.shell_prefix() + ["-c", body, "sh", str(TXN_SH), str(UPDATE_SH), cur_h, src.as_posix()],
                                  capture_output=True, env=env, timeout=30)
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(sc.read_ss()["casProbe"], "first")
            before_bad = sc.ss.read_bytes()
            r_stale = subprocess.run(sc.shell_prefix() + ["-c", body, "sh", str(TXN_SH), str(UPDATE_SH), cur_h, src.as_posix()],
                                     capture_output=True, env=env, timeout=30)
            self.assertNotEqual(r_stale.returncode, 0)
            self.assertEqual(sc.ss.read_bytes(), before_bad, "CAS mismatch must never overwrite target")
            self.assertEqual(stat.S_IMODE(sc.ss.stat().st_mode), 0o600)
        finally:
            shutil.rmtree(base, ignore_errors=True)

        # Mid-exec CAS conflict fault (TEST_MODE=1): external concurrent write preserved, never loaded, evidence matches disk.
        ssc = self.make_sandbox("cas_fault")
        pc = self.preview_ok(ssc, "update.package")
        rc = ssc.confirm(pc, "U-cas-conf", extra_env={"FSS4_FAULT": "cas_conflict"})
        rcc = self.assert_receipt(rc["out"], "change.confirm", rid="U-cas-conf")
        self.assertNotEqual(rcc["state"], "loaded")
        self.assertIn(rcc["state"], ("protected", "unknown"))
        self.assertEqual(rcc["loadedRevision"], None)
        ssc_doc = ssc.read_ss()
        self.assertEqual(ssc_doc.get("externalWriterMarker"), "external-concurrent-write")
        self.assertEqual(ssc.durable_evidence("U-cas-conf")["scopeStateDigest"], ssc.scope_state_digest())
        ssc.assert_modes_clean(self)

        # CAS fault ignored when FSS4_TEST_MODE=0 even if fault_file directly carries it.
        ssg = self.make_sandbox("cas_gate0")
        pg = self.preview_ok(ssg, "update.package")
        d_cas = self.direct_exec(ssg, pg, "U-cas-0", {"fault": "cas_conflict", "casConflict": True}, test_mode="0")
        self.assertEqual(d_cas["receipt"]["state"], "loaded", d_cas)
        self.assertNotIn("externalWriterMarker", ssg.read_ss())

        # Evidence digest positive on failed pre_write (zero store/scopeState writes), old_running and loaded.
        for tag, extra in (("ev_pw", {"FSS4_FAULT": "pre_write"}), ("ev_rb", {"FSS4_FAULT": "core_exit"}), ("ev_ld", {})):
            with self.subTest(positive_ev=tag):
                se = self.make_sandbox(tag)
                pe = self.preview_ok(se, "update.package")
                re_ = se.confirm(pe, f"U-{tag}", extra_env=extra)
                self.assert_receipt(re_["out"], "change.confirm", rid=f"U-{tag}")
                ev_doc = se.durable_evidence(f"U-{tag}")
                self.assertIsNotNone(ev_doc)
                self.assertTrue(re.match(r"^[0-9a-f]{64}$", ev_doc["scopeStateDigest"]))
                self.assertEqual(ev_doc["scopeStateDigest"], se.scope_state_digest())

        # Evidence digest corruption negative: router new evidence check rejects mismatch (never reports loaded).
        ev_bad = self.make_sandbox("ev_bad")
        peb = self.preview_ok(ev_bad, "update.package")
        rbad = ev_bad.confirm(peb, "U-ev-bad", extra_env={"FSS4_FAULT_SPEC": '{"corruptScopeStateEvidence":true}'})
        rb_out = rbad["out"]
        self.assertIsNotNone(rb_out, rbad)
        if rb_out["kind"] == "response":
            self.assertNotEqual(rb_out["data"]["state"], "loaded", rb_out)
            self.assertEqual(rb_out["data"]["loadedRevision"], None)
            # Router emits unknown when store already advanced, or failed when zero side effects.
            if rb_out["data"]["state"] == "unknown":
                self.assertIn(rb_out["data"]["guardState"], ("active", "unknown"))
        self.assertNotEqual(ev_bad.durable_evidence("U-ev-bad")["scopeStateDigest"], ev_bad.scope_state_digest())

        # Evidence corruption fault also gated by FSS4_TEST_MODE=0 at plugin wrapper level.
        ev_g = self.make_sandbox("ev_gate0")
        peg = self.preview_ok(ev_g, "update.package")
        dg = self.direct_exec(ev_g, peg, "U-ev-0", {"fault": "cas_conflict", "corruptScopeStateEvidence": True}, test_mode="0")
        self.assertEqual(dg["receipt"]["state"], "loaded", dg)
        self.assertEqual(dg["evidence"]["scopeStateDigest"], ev_g.scope_state_digest())
        ssc.assert_modes_clean(self)


    def test_24_preview_clock_fixture_only_in_test_mode(self) -> None:
        from datetime import datetime, timezone

        def iso_plus(epoch_sec: int) -> str:
            return datetime.fromtimestamp(epoch_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        def exp_epoch(s: str) -> int:
            return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())

        sc = self.make_sandbox("clk24")
        sc.set_task_id("UT-clk-orig")
        p_orig = self.preview_ok(sc, "update.package")
        r_orig = sc.confirm(p_orig, "U-clk-orig", extra_env={"FSS4_FAULT": "registration_unrepairable"})
        self.assert_receipt(r_orig["out"], "change.confirm", "protected", rid="U-clk-orig")

        def call_prev(kind: str, env: dict) -> dict:
            if kind == "repair":
                st = sc.read_store()
                d = {"baseRevision": st["savedRevision"], "epoch": copy.deepcopy(st["epoch"]),
                     "op": "apply", "scope": ["update.registrationRepair"],
                     "changes": [{"field": "update.repairForRequestId", "before": "", "after": "U-clk-orig"}],
                     "inputHandle": None, "grantId": None}
                return sc.preview("update.registrationRepair", data=d, extra_env=env)["out"]
            scope = "update.package" if kind == "package" else "update.core"
            return sc.preview(scope, data=sc.preview_data(scope), extra_env=env)["out"]

        ss_bytes_before = sc.ss.read_bytes()
        for kind in ("package", "core", "repair"):
            with self.subTest(preview=kind):
                # 1) TEST_MODE=1 honors fixture T0 (T0 + 300).
                o_t = call_prev(kind, {"FSS4_TEST_MODE": "1", "FSS4_PREVIEW_NOW_EPOCH": str(T0), "FSS4_CLOCK_TRUSTED": "1"})
                self.assertEqual(o_t["kind"], "response", o_t)
                self.assertEqual(o_t["data"]["expiresAt"], iso_plus(T0 + 300))

                # 2) TEST_MODE=0 counterexample: FSS4_PREVIEW_NOW_EPOCH=T0 must be ignored -> real date + 300.
                t_before = int(time.time())
                o_real = call_prev(kind, {"FSS4_TEST_MODE": "0", "FSS4_PREVIEW_NOW_EPOCH": str(T0), "FSS4_CLOCK_TRUSTED": "1"})
                t_after = int(time.time())
                self.assertEqual(o_real["kind"], "response", o_real)
                ex = o_real["data"]["expiresAt"]
                self.assertIsInstance(ex, str) and ex
                self.assertNotEqual(ex, iso_plus(T0 + 300))
                exp_ep = exp_epoch(ex)
                self.assertGreaterEqual(exp_ep, t_before + 300)
                self.assertLessEqual(exp_ep, t_after + 300)
                pid = o_real["data"]["planId"]
                plan_rec = json.loads((sc.txn / "plans" / f"{pid}.json").read_text(encoding="utf-8"))
                self.assertGreaterEqual(plan_rec["createdAtEpoch"], t_before)
                self.assertLessEqual(plan_rec["createdAtEpoch"], t_after)
                if plan_rec.get("wallCreatedAtEpoch") is not None:
                    self.assertGreaterEqual(plan_rec["wallCreatedAtEpoch"], t_before)
                    self.assertLessEqual(plan_rec["wallCreatedAtEpoch"], t_after)

                # 3) CLOCK_TRUSTED=0 -> expiresAt null in BOTH test and non-test modes (fixture set).
                for tm in ("1", "0"):
                    o_un = call_prev(kind, {"FSS4_TEST_MODE": tm, "FSS4_PREVIEW_NOW_EPOCH": str(T0), "FSS4_CLOCK_TRUSTED": "0"})
                    self.assertEqual(o_un["kind"], "response", o_un)
                    self.assertIsNone(o_un["data"]["expiresAt"])

                # 4) TEST_MODE=1 with missing fixture clock -> null (never silently falls back to real clock).
                o_no = call_prev(kind, {"FSS4_TEST_MODE": "1", "FSS4_PREVIEW_NOW_EPOCH": None})
                self.assertEqual(o_no["kind"], "response", o_no)
                self.assertIsNone(o_no["data"]["expiresAt"])

        self.assertEqual(sc.ss.read_bytes(), ss_bytes_before, "previews must not mutate scopeState")
        sc.assert_modes_clean(self)

        # End-to-end non-test confirm with real wall clock: preview expiresAt works with router TTL, confirm loaded.
        se = self.make_sandbox("clk_e2e")
        pe = self.preview_ok(se, "update.package", extra_env={"FSS4_TEST_MODE": "0", "FSS4_PREVIEW_NOW_EPOCH": str(T0)})
        self.assertNotEqual(pe["expiresAt"], iso_plus(T0 + 300))
        ce = se.confirm(pe, "U-real-clock-1", extra_env={"FSS4_TEST_MODE": "0", "FSS4_PREVIEW_NOW_EPOCH": str(T0)})
        self.assert_receipt(ce["out"], "change.confirm", "loaded", rid="U-real-clock-1")
        se.assert_modes_clean(self)

    def test_25_pkg_type_gating_handle_grant_binding_and_ws_false_rollback(self) -> None:
        # S-A6.2: FSS4_PKG_TYPE=lite ignored when FSS4_TEST_MODE=0 (defaults to full) when scopeState omits pkgType.
        sc = self.make_sandbox("pkggate")
        ss_no_pkg = sc.read_ss()
        ss_no_pkg.pop("pkgType", None)
        sc.write_ss(ss_no_pkg)
        r0 = sc.preview("update.package", extra_env={"FSS4_TEST_MODE": "0", "FSS4_PKG_TYPE": "lite"})
        self.assertEqual(r0["out"]["kind"], "response", r0["out"])
        r1 = sc.preview("update.package", extra_env={"FSS4_TEST_MODE": "1", "FSS4_PKG_TYPE": "lite"})
        self.assert_fault(r1["out"], "PKG_TYPE_MISMATCH", "change.preview", writes=0)

        # 107-B4: grantId / inputHandle bound into canonical inputDigest without leaking secret strings.
        p_none = self.preview_ok(sc, "update.package")
        p_grant = self.preview_ok(sc, "update.package", data_extra={"grantId": GRANT_MARKER})
        p_handle = self.preview_ok(sc, "update.package", data_extra={"inputHandle": INPUT_HANDLE_MARKER})
        self.assertNotEqual(p_none["inputDigest"], p_grant["inputDigest"])
        self.assertNotEqual(p_none["inputDigest"], p_handle["inputDigest"])
        self.assertNotEqual(p_grant["inputDigest"], p_handle["inputDigest"])
        # Same inputs remain deterministic.
        p_grant2 = self.preview_ok(sc, "update.package", data_extra={"grantId": GRANT_MARKER})
        self.assertEqual(p_grant["inputDigest"], p_grant2["inputDigest"])
        # Confirm succeeds when plan carries grantId/inputHandle binding (recomputed in precheck).
        self.assert_receipt(sc.confirm(p_grant, "U-upd-grant-bind")["out"], "change.confirm", "loaded", rid="U-upd-grant-bind")

        # 107-B3: wsConnected=false preserved on rollback (not flipped to true by jq //).
        sc_ws = self.make_sandbox("wsfalse")
        ss_ws = sc_ws.read_ss()
        ss_ws["comm"]["wsConnected"] = False
        sc_ws.write_ss(ss_ws)
        p_ws = self.preview_ok(sc_ws, "update.package")
        r_ws = sc_ws.confirm(p_ws, "U-ws-false", extra_env={"FSS4_FAULT": "core_exit"})
        self.assert_receipt(r_ws["out"], "change.confirm", "old_running", rid="U-ws-false")
        self.assertIs(sc_ws.read_ss()["comm"]["wsConnected"], False, "rollback must preserve wsConnected=false")
        sc_ws.assert_modes_clean(self)


if __name__ == "__main__":
    unittest.main()

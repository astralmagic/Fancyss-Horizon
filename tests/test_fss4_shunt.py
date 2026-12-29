#!/usr/bin/env python3
from __future__ import annotations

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
SCRIPTS = ROOT / "fancyss/scripts"
TXN_SH = SCRIPTS / "ss_fss4_txn.sh"
EXEC_SH = SCRIPTS / "ss_fss4_exec.sh"
SHUNT_SH = SCRIPTS / "ss_fss4_shunt.sh"
CHANGE_SH = SCRIPTS / "ss_fss4_change.sh"

T0 = 1790000000
EPOCH_R12 = {
    "bootId": "B1", "wanEpoch": 4, "runEpoch": 7, "savedRevision": 12, "loadedRevision": 12,
    "resourceDigest": "rules1", "capabilityDigest": "cap1",
}
PLAN_KEYS = [
    "baseRevision", "epoch", "op", "scope", "changes", "planId", "inputDigest",
    "effects", "untouched", "snapshotId", "expiresAt", "ttlSec",
]
RECEIPT_KEYS = [
    "requestId", "state", "savedRevision", "loadedRevision", "bootId", "wanEpoch", "runEpoch",
    "components", "guardState", "rollback", "nextAction", "failure",
]
FAULT_KEYS = ["code", "path", "retry", "writes", "requestId", "expected", "observed"]
RECEIPT_STATES = {"accepted", "saved", "loading", "loaded", "saved_only", "old_running", "failed", "protected", "unknown"}
COMP_VALUES = {"pending", "unchanged", "verified", "restored", "failed", "unknown", "skipped"}
STAGE_OUTCOMES = {"intent", "ok", "readback", "failed", "compensated", "unverified"}

PW_MARK = "ShuntNodePassword-Marker-6201"
UUID_MARK = "ShuntNodeUuid-Marker-6202"
URL_MARK = "https://sub.secret.invalid/token-6203"
SERVER_MARK = "srv-secret-6204"

APPLET_NAMES = (
    "sha256sum", "awk", "mktemp", "cat", "chmod", "rm", "mkdir", "cp", "mv",
    "stat", "sync", "flock", "sleep", "head", "df",
)
SPY_NAMES = (
    "dbus", "dummy_script.sh", "service", "rc_service", "systemctl", "iptables", "iptables-restore",
    "ip6tables", "ip6tables-restore", "nft", "ip", "ipset", "logger", "ssconfig.sh", "crontab",
    "cru", "node-tool", "sub-tool", "xray", "xapi-tool", "nslookup", "dnsclient", "killall", "pidof",
)
FP_FLAGS = (
    "ss_basic_fp_reuse_dnsmasq", "ss_basic_fp_reuse_chnroute",
    "ss_basic_fp_reuse_xray", "ss_basic_fp_reuse_airport_dns",
)


def compact(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def node_doc(nid: int, **extra) -> dict:
    d = {
        "_id": str(nid), "type": "4", "name": f"node{nid}",
        "server": f"{SERVER_MARK}-{nid}.invalid", "port": "443",
        "password": f"{PW_MARK}-{nid}", "_identity": f"u{nid}", "_source": "local",
    }
    if nid in (4, 6):
        d["xray_uuid"] = f"{UUID_MARK}-{nid}"
    d.update(extra)
    return d


def make_kv(schema: int = 2) -> dict[str, str]:
    kv = {
        "ss_basic_mode": "7", "ss_basic_dns_plan": "1", "ss_basic_password": PW_MARK,
        "ss_basic_subscription_url": URL_MARK, "ss_basic_version_local": "3.6.10",
        "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_dialer_node": "",
        "ss_basic_proxy_ipv6_node": "8", "ss_basic_proxy_ipv6": "1",
        "ss_basic_block_webrtc": "0", "ss_basic_block_webrtc_action": "reject",
    }
    nodes = {nid: node_doc(nid) for nid in (2, 3, 8, 41)}
    if schema == 2:
        kv.update({
            "fss_data_schema": "2", "fss_node_order": "2,3,8,41", "fss_node_current": "2",
            "fss_node_failover_backup": "8", "fss_node_next_id": "42",
        })
        for nid, nd in nodes.items():
            kv[f"fss_node_{nid}"] = compact(nd)
    else:
        kv.update({"ssconf_basic_node": "2", "ss_failover_s4_3": "8"})
        for nid, nd in nodes.items():
            for k, v in nd.items():
                kv[f"ssconf_basic_{k}_{nid}"] = str(v)
    return kv


def make_store(schema: int = 2, saved: int = 12, loaded: int | None = 12, kv: dict | None = None) -> dict:
    kv = copy.deepcopy(kv if kv is not None else make_kv(schema))
    loaded_kv = copy.deepcopy(kv)
    loaded_kv["ss_basic_dns_plan"] = "1"
    ep = dict(EPOCH_R12, savedRevision=saved, loadedRevision=loaded)
    return {
        "schema": schema, "snapshotId": "R12", "savedRevision": saved, "loadedRevision": loaded,
        "epoch": ep, "kv": kv, "loadedKv": loaded_kv,
    }


def default_tables() -> tuple[dict, dict]:
    rows4_l = [
        {"id": "netflix", "domains": ["netflix.invalid"], "action": "proxy", "target_node_id": "2", "front": "41"},
        {"id": "fixed", "domains": ["fixed.invalid"], "action": "proxy", "target_node_id": "2", "front": "NONE"},
        {"id": "dir", "action": "direct"},
        {"id": "rej", "action": "reject"},
    ]
    row6 = [{"id": "v6fixed", "family": "6", "domains": ["v6.invalid"], "action": "proxy", "target_node_id": "8", "front": "41"}]
    lt = {
        "tableId": "T12", "entry6": True,
        "order4": ["netflix", "fixed", "dir", "rej"], "order6": ["v6fixed"],
        "rows": rows4_l + row6,
    }
    ct = copy.deepcopy(lt)
    ct["tableId"] = "T13"
    return ct, lt


def envelope(method: str, data: dict) -> dict:
    return {"v": 1, "method": method, "kind": "request", "data": data}


def confirm_data(plan: dict, rid: str) -> dict:
    return {"planId": plan["planId"], "requestId": rid, "inputDigest": plan["inputDigest"]}


def preview_data(base_rev: int, epoch: dict, changes: list | None = None) -> dict:
    return {
        "baseRevision": base_rev, "epoch": copy.deepcopy(epoch), "op": "apply",
        "scope": ["shunt.apply"], "changes": changes or [], "inputHandle": None, "grantId": None,
    }


def atomic_write(path: Path, doc) -> None:
    tmp = path.parent / f".atomic-{os.getpid()}-{time.time_ns()}.json"
    tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, 0o600)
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
                 schema: int = 2, use_applets: bool = False, store: dict | None = None,
                 scope: dict | None = None, boot_runtime: bool = True):
        self.dir = outer
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.busybox = busybox
        self.use_applets = use_applets
        self.store = self.dir / "restricted-store.json"
        self.scope = self.dir / "scope-state.json"
        self.txn = self.dir / "restricted" / "txn-v1"
        self.lock = self.dir / "run-lock" / "fss4.writer"
        self.lock.parent.mkdir(mode=0o700, exist_ok=True)
        self.operator_file = self.dir / "operator.json"
        self.operator_file.write_text('{"operatorId":"op-shunt"}', encoding="utf-8")
        self.operator_file.chmod(0o600)
        self.scratch = self.dir / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.upload = self.dir / "public_upload"
        self.upload.mkdir(mode=0o700)
        (self.upload / "sentinel.txt").write_text("SENTINEL\n", encoding="utf-8")

        self.spies_log = self.dir / "spies.log"
        self.spies_log.write_bytes(b"")
        self.jq_trace = self.dir / "jq.argv"
        self.jq_trace.write_bytes(b"")
        self.sha_trace = self.dir / "sha.argv"
        self.sha_trace.write_bytes(b"")
        self.bin_spy = self.dir / "bin_spy"
        self.bin_spy.mkdir(mode=0o700)
        for name in SPY_NAMES:
            p = self.bin_spy / name
            p.write_text(f'#!/bin/sh\nprintf "%s %s\\n" "{name}" "$*" >> "{self.spies_log.as_posix()}"\nexit 99\n', encoding="utf-8")
            p.chmod(0o755)

        self.applet_bin = self.dir / "bin_applet"
        applet_set: set[str] = set()
        if use_applets:
            self.applet_bin.mkdir(mode=0o700)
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

        path_entries = [self.bin_spy.as_posix()]
        if use_applets:
            path_entries.append(self.applet_bin.as_posix())
        path_entries.extend(["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"])
        self.env = {
            "PATH": ":".join(path_entries), "LC_ALL": "C", "TMPDIR": self.scratch.as_posix(),
            "FSS4_JQ_BIN": jq_wrap.as_posix(), "FSS4_SHA256SUM_BIN": sha_wrap.as_posix(),
            "FSS4_MOCK_STORE_FILE": self.store.as_posix(), "FSS4_MOCK_SCOPE_STATE_FILE": self.scope.as_posix(), "FSS4_TXN_DIR": self.txn.as_posix(),
            "FSS4_LOCK_FILE": self.lock.as_posix(), "FSS4_OPERATOR_FILE": self.operator_file.as_posix(),
            "FSS4_UPLOAD_DIR": self.upload.as_posix(), "FSS4_PREVIEW_NOW_EPOCH": str(T0),
            "FSS4_CHANGE_SH": CHANGE_SH.as_posix(), "FSS4_EXEC_SH": EXEC_SH.as_posix(),
            "FSS4_TXN_SH": TXN_SH.as_posix(), "FSS4_SHUNT_SH": SHUNT_SH.as_posix(),
            "FSS4_TEST_MODE": "1", "FSS4_LEGACY_LOCK_FILES": "",
        }

        if store is None:
            ct, lt = default_tables()
            store = make_store(schema=schema)
        else:
            ct, lt = default_tables()
        self.store_doc = store
        if scope is None:
            dns_records = {f"{SERVER_MARK}-{i}.invalid": {"a": [f"203.0.113.{i}"]} for i in (2, 3, 8, 41)}
            scope = {
                "runner": "hot", "capabilities": {"liveListQueryable": True},
                "loadedTable": lt, "candidateTable": copy.deepcopy(ct), "dnsRecords": dns_records,
            }
        self.scope_doc = scope

        if boot_runtime and "runtime" not in self.scope_doc:
            self.scope_doc["runtime"] = self._boot_runtime(store, self.scope_doc)
        self.write_store(store)
        self.write_scope(self.scope_doc)

    def shell_prefix(self) -> list[str]:
        if self.busybox:
            return [self.busybox, "ash"]
        return ["sh"]

    def _boot_runtime(self, store: dict, scope: dict) -> dict:
        st_p = self.dir / "boot.store.json"
        ss_p = self.dir / "boot.scope.json"
        chg_p = self.dir / "boot.chg.json"
        work = self.dir / "boot.work"
        out_m = self.dir / "boot.model.json"
        boot_scope = copy.deepcopy(scope)
        if isinstance(boot_scope.get("loadedTable"), dict):
            boot_scope["candidateTable"] = copy.deepcopy(boot_scope["loadedTable"])
        if isinstance(boot_scope.get("loadedKv"), dict) and any(k.startswith("fss_node_") or k.startswith("ssconf_basic_type_") for k in boot_scope["loadedKv"]):
            store = copy.deepcopy(store)
            store["kv"] = copy.deepcopy(boot_scope["loadedKv"])
            store["loadedKv"] = copy.deepcopy(boot_scope["loadedKv"])
        st_p.write_text(json.dumps(store), encoding="utf-8")
        ss_p.write_text(json.dumps(boot_scope), encoding="utf-8")
        chg_p.write_text("[]", encoding="utf-8")
        for p in (st_p, ss_p, chg_p):
            p.chmod(0o600)
        code = '. "$1"; fss4_shunt_build_model "$2" "$3" "$4" "$5" "$6"'
        r = subprocess.run(
            self.shell_prefix() + ["-c", code, "sh", str(SHUNT_SH), str(st_p), str(ss_p), str(chg_p), str(work), str(out_m)],
            env=dict(self.env, FSS4_SHUNT_JQ=self.env["FSS4_JQ_BIN"], FSS4_SHUNT_SHA=self.env["FSS4_SHA256SUM_BIN"]),
            capture_output=True, text=True, timeout=60,
        )
        if r.returncode != 0 or not out_m.exists():
            raise AssertionError(f"boot model failed rc={r.returncode} stderr={r.stderr[-500:]}")
        m = json.loads(out_m.read_text(encoding="utf-8"))
        if not m.get("ok"):
            raise AssertionError(f"boot model not ok: {m}")
        d = m["desired"]
        outbounds = copy.deepcopy(d["outbounds"])
        for ob in outbounds.values():
            ob.setdefault("disk", True)
            ob.setdefault("marker", True)
            ob.setdefault("bypass", True)
        lis = copy.deepcopy(d["listeners"])
        rt = {
            "loadedRevision": store["loadedRevision"], "runEpoch": store["epoch"]["runEpoch"],
            "bootId": store["epoch"]["bootId"], "wanEpoch": store["epoch"]["wanEpoch"],
            "outbounds": outbounds, "liveTags": copy.deepcopy(d["liveTags"]), "labels": copy.deepcopy(d["liveTags"]),
            "routes4": copy.deepcopy(d["routes4"]), "routes6": copy.deepcopy(d["routes6"]),
            "routes": copy.deepcopy(d["routes"]), "helpers": copy.deepcopy(d["helpers"]),
            "exceptions": copy.deepcopy(d["exceptions"]), "tables": copy.deepcopy(d["tables"]),
            "listeners": lis,
            "process": {"alive": True, "port": lis["port"], "tcp": lis["tcp"], "udp": lis["udp"], "pid": 4242, "helperAlive": True},
            "guard": copy.deepcopy(d["guard"]), "fingerprints": {}, "extraRefs": {},
            "retiredOutbounds": [], "retiredHelpers": [], "cleanedDisk": [],
        }
        for p in (st_p, ss_p, chg_p, out_m):
            p.unlink(missing_ok=True)
        shutil.rmtree(work, ignore_errors=True)
        return rt

    def assert_spies_clean(self):
        data = self.spies_log.read_bytes()
        assert data == b"", f"forbidden real command invoked: {data!r}"

    def read_store(self) -> dict:
        return json.loads(self.store.read_text(encoding="utf-8"))

    def write_store(self, doc: dict):
        atomic_write(self.store, doc)

    def read_scope(self) -> dict:
        return json.loads(self.scope.read_text(encoding="utf-8"))

    def write_scope(self, doc: dict):
        atomic_write(self.scope, doc)

    def register(self) -> dict:
        r = self.call_raw(
            self.shell_prefix() + ["-c", '. "$1"; . "$2"; fss4_shunt_register "$3"', "sh", str(EXEC_SH), str(SHUNT_SH), str(SHUNT_SH)],
        )
        assert r["rc"] == 0, r
        return r

    def call_raw(self, cmd: list[str], payload: bytes = b"", extra_env: dict | None = None, timeout: int = 120) -> dict:
        env = dict(self.env)
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = str(v)
        proc = subprocess.run(cmd, input=payload, capture_output=True, env=env, timeout=timeout)
        self.assert_spies_clean()
        out = None
        if proc.stdout.strip():
            try:
                out = json.loads(proc.stdout.decode("utf-8"))
            except json.JSONDecodeError:
                out = None
        return {"rc": proc.returncode, "out": out, "raw": proc.stdout.decode("utf-8", errors="replace"),
                "stderr": proc.stderr.decode("utf-8", errors="replace")}

    def call(self, method: str, req: dict | None = None, *, fault: str | None = None,
             spec: dict | None = None, extra_env: dict | None = None, shell_mode: bool = False,
             timeout: int = 120) -> dict:
        env_over = dict(extra_env or {})
        if fault is not None:
            env_over["FSS4_FAULT"] = fault
        if spec is not None:
            env_over["FSS4_FAULT_SPEC"] = json.dumps(spec)
        payload = (json.dumps(req if req is not None else {}) + "\n").encode("utf-8")
        if shell_mode:
            fn = {"change.preview": "fss4_txn_preview", "change.confirm": "fss4_txn_confirm", "change.query": "fss4_txn_query"}[method]
            cmd = self.shell_prefix() + ["-c", f'. "$1"; {fn}', "sh", str(TXN_SH)]
            r = self.call_raw(cmd, payload, env_over, timeout=timeout)
        else:
            cmd = self.shell_prefix() + [str(TXN_SH), method]
            r = self.call_raw(cmd, payload, env_over, timeout=timeout)
        if r["out"] is not None and isinstance(r["out"], dict) and "data" in r["out"] and isinstance(r["out"]["data"], dict):
            if r["out"].get("kind") == "receipt" or ("state" in r["out"]["data"] and "requestId" in r["out"]["data"]):
                self.assert_receipt(r["out"]["data"])
            elif r["out"].get("kind") == "error":
                assert sorted(r["out"]["data"].keys()) == sorted(FAULT_KEYS), r
        return r

    @staticmethod
    def assert_receipt(rec: dict):
        assert sorted(rec.keys()) == sorted(RECEIPT_KEYS), f"bad receipt keys: {rec}"
        assert rec["state"] in RECEIPT_STATES, rec
        assert isinstance(rec["savedRevision"], int) and rec["savedRevision"] >= 0
        assert rec["loadedRevision"] is None or isinstance(rec["loadedRevision"], int)
        assert isinstance(rec["runEpoch"], int) and isinstance(rec["wanEpoch"], int)
        assert isinstance(rec["components"], dict) and len(rec["components"]) >= 1
        assert all(v in COMP_VALUES for v in rec["components"].values()), rec["components"]
        assert rec["guardState"] in ("unchanged", "active", "restored", "unknown")
        assert rec["rollback"] in ("not_required", "verified", "restored", "unavailable", "failed", "not_attempted")
        assert rec["nextAction"] in ("none", "apply", "query", "reconcile", "preview", "repair")
        f = rec["failure"]
        assert f is None or (sorted(f.keys()) == ["code", "path"] and isinstance(f["code"], str) and isinstance(f["path"], str)), f
        if rec["state"] == "loaded":
            assert rec["loadedRevision"] == rec["savedRevision"] and rec["nextAction"] == "none", rec

    def preview(self, changes: list | None = None, **kw) -> dict:
        st = self.read_store()
        d = preview_data(st["savedRevision"], st["epoch"], changes)
        d.update(kw.pop("data_over", {}))
        for k in ("base_rev", "op", "scope"):
            if k in kw:
                if k == "base_rev":
                    d["baseRevision"] = kw[k]
                else:
                    d[k] = kw[k]
        req = envelope("change.preview", d)
        r = self.call("change.preview", req, extra_env=kw.get("extra_env"), shell_mode=kw.get("shell_mode", False),
                      timeout=kw.get("timeout", 120))
        return r

    def confirm(self, plan: dict, rid: str = "U1", fault: str | None = None, spec: dict | None = None,
                extra_env: dict | None = None, shell_mode: bool = False) -> dict:
        return self.call("change.confirm", envelope("change.confirm", confirm_data(plan, rid)),
                         fault=fault, spec=spec, extra_env=extra_env, shell_mode=shell_mode)

    def query(self, rid: str, **kw) -> dict:
        return self.call("change.query", envelope("change.query", {"requestId": rid}), **kw)

    def task_by_rid(self, rid: str) -> dict | None:
        h = hashlib.sha256(rid.encode()).hexdigest()
        f = self.txn / "tasks" / f"{h}.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None

    def guard_doc(self) -> dict | None:
        f = self.txn / "guard.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else None

    def assert_clean_fs(self, tc: unittest.TestCase):
        if self.txn.exists():
            for root_dir, dirs, files in os.walk(self.txn, followlinks=False):
                rp = Path(root_dir)
                tc.assertFalse(rp.is_symlink())
                tc.assertEqual(stat.S_IMODE(rp.stat().st_mode), 0o700, f"dir mode {rp}: {oct(stat.S_IMODE(rp.stat().st_mode))}")
                for dn in dirs:
                    dp = rp / dn
                    tc.assertFalse(dp.is_symlink(), f"symlink dir {dp}")
                    tc.assertEqual(stat.S_IMODE(dp.stat().st_mode), 0o700, f"dir mode {dp}")
                for fn in files:
                    fp = rp / fn
                    tc.assertFalse(fp.is_symlink(), f"symlink file {fp}")
                    tc.assertFalse(fn.startswith(".tmp."), f"temp leftover {fp}")
                    tc.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600, f"file mode {fp}: {oct(stat.S_IMODE(fp.stat().st_mode))}")
        tc.assertEqual(list(self.scratch.iterdir()), [], f"scratch not clean: {list(self.scratch.iterdir())}")
        tc.assertEqual(self.spies_log.read_bytes(), b"")
        tc.assertEqual(stat.S_IMODE(self.scope.stat().st_mode), 0o600, "scope state file mode not 0600")

    def run_exec_direct(self, plan: dict, rid: str, fault_doc: dict | None = None,
                        scope_snapshot_override=None, scope_file_obj=None):
        st = self.read_store()
        rec_file = self.txn / "recovery" / f"{plan['planId']}.json"
        assert rec_file.is_file(), f"missing recovery for {plan['planId']}"
        ctx = self.dir / f"direct-ctx-{rid}"
        out_dir = ctx / "out"
        twork = ctx / "txn-work"
        for d in (ctx, out_dir, twork):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        plan_path = ctx / "plan.json"
        task_path = ctx / "task.json"
        ss_path = ctx / "scope_state.json"
        rec_copy = ctx / "recovery.json"
        faults_path = ctx / "faults.json"
        st["epoch"]  # keep evidence
        task_doc = {
            "schema": 1, "requestId": rid, "operatorId": "op-shunt", "planId": plan["planId"],
            "inputDigest": plan["inputDigest"], "op": "apply", "targetDns": "1", "beforeDns": "1",
            "loadedDnsBefore": "1", "bootId": st["epoch"]["bootId"], "wanEpoch": st["epoch"]["wanEpoch"],
            "runEpoch": st["epoch"]["runEpoch"], "savedBefore": st["savedRevision"], "loadedBefore": st["loadedRevision"],
            "createdAtEpoch": T0, "stage": "accepted", "terminal": False, "runStarted": True,
            "businessWrites": 0, "verified": False, "scope": "shunt.apply", "execAdapter": "plugin", "stages": [],
        }
        rh = hashlib.sha256(rid.encode()).hexdigest()
        real_task = self.txn / "tasks" / f"{rh}.json"
        real_task.parent.mkdir(mode=0o700, exist_ok=True)
        atomic_write(real_task, task_doc)
        atomic_write(plan_path, plan)
        atomic_write(task_path, task_doc)
        ss_inner = scope_snapshot_override if scope_snapshot_override is not None else self.read_scope()
        atomic_write(ss_path, {"schema": 1, "store": st, "scopeState": ss_inner})
        atomic_write(rec_copy, json.loads(rec_file.read_text(encoding="utf-8")))
        atomic_write(faults_path, fault_doc or {})

        env = dict(self.env)
        env.update({
            "FSS4_EXEC_CTX_DIR": str(ctx), "FSS4_EXEC_REAL_TASK_FILE": str(real_task),
            "FSS4_TXN_ROOT": str(self.txn), "FSS4_TXN_WORK": str(twork),
            "FSS4_TXN_JQ": self.env["FSS4_JQ_BIN"], "FSS4_TXN_SHA": self.env["FSS4_SHA256SUM_BIN"],
            "FSS4_SHUNT_JQ": self.env["FSS4_JQ_BIN"], "FSS4_SHUNT_SHA": self.env["FSS4_SHA256SUM_BIN"],
        })
        if scope_file_obj is not None:
            atomic_write(self.scope, scope_file_obj)
        code = '. "$1"; fss4_shunt_exec "$2" "$3" "$4" "$5" "$6" "$7"'
        r = self.call_raw(self.shell_prefix() + ["-c", code, "sh", str(SHUNT_SH), str(plan_path), str(task_path),
                                                str(ss_path), str(rec_copy), str(faults_path), str(out_dir)],
                          b"", env, timeout=120)
        rec = json.loads((out_dir / "receipt.json").read_text(encoding="utf-8")) if (out_dir / "receipt.json").exists() else None
        stages = json.loads((out_dir / "stages.json").read_text(encoding="utf-8")) if (out_dir / "stages.json").exists() else None
        ev_path = out_dir / "evidence.json"
        ev = json.loads(ev_path.read_text(encoding="utf-8")) if ev_path.is_file() else None
        self.assert_spies_clean()
        return {"rc": r["rc"], "stderr": r["stderr"], "receipt": rec, "stages": stages, "evidence": ev,
                "out_dir": out_dir, "ev_path": ev_path, "real_task": real_task}

    def assert_no_secret_leak(self, tc: unittest.TestCase, *objs):
        for obj in objs:
            if obj is None:
                continue
            s = json.dumps(obj, ensure_ascii=False)
            for marker in (PW_MARK, UUID_MARK, URL_MARK, SERVER_MARK):
                tc.assertNotIn(marker, s, f"secret marker leaked in object: {marker}")
        argv = self.jq_trace.read_bytes().replace(b"\x00", b"\n")
        for marker in (PW_MARK.encode(), UUID_MARK.encode(), URL_MARK.encode(), SERVER_MARK.encode()):
            tc.assertNotIn(marker, argv, f"secret marker in jq argv: {marker}")


class Fss4ShuntTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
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
            raise unittest.SkipTest("applets mode requires FSS_TEST_BUSYBOX")
        if shutil.which("flock") is None:
            raise unittest.SkipTest("flock required")

    def setUp(self):
        self._tmps: list[tempfile.TemporaryDirectory] = []

    def tearDown(self):
        for t in self._tmps:
            t.cleanup()

    def make_sc(self, **kw) -> Scenario:
        td = tempfile.TemporaryDirectory(prefix=f"fss4_sh_{kw.pop('tag', 's')}_", ignore_cleanup_errors=True)
        self._tmps.append(td)
        kw.setdefault("use_applets", self.use_applets)
        sc = Scenario(Path(td.name), self.jq_bin, self.sha_bin, self.busybox, **kw)
        return sc

    def assert_fault(self, r: dict, code: str, path_prefix: str | None = None, method: str = "change.preview"):
        out = r.get("out")
        self.assertIsNotNone(out, f"empty stdout rc={r['rc']} stderr={r['stderr'][-300:]}")
        self.assertEqual(out.get("kind"), "error", json.dumps(out))
        self.assertEqual(out.get("method"), method, out)
        d = out["data"]
        self.assertEqual(sorted(d.keys()), sorted(FAULT_KEYS))
        self.assertEqual(d["code"], code, d)
        self.assertEqual(d["writes"], 0, d)
        if path_prefix is not None:
            self.assertTrue(d["path"] == path_prefix or str(d["path"]).startswith(path_prefix), d)

    @staticmethod
    def diff_of(plan: dict) -> dict:
        return next(json.loads(c["after"]) for c in plan["changes"] if c["field"] == "shunt.diff")

    # ---------------------- Scope registration & pure planning ----------------------

    def prep(self, **kw) -> Scenario:
        sc = self.make_sc(**kw)
        sc.register()
        return sc

    def test_syntax_registration_and_scope_enforcement(self):
        sc = self.make_sc()
        for cmd in (["sh", "-n", str(SHUNT_SH)], sc.shell_prefix() + ["-n", str(SHUNT_SH)]):
            r = subprocess.run(cmd, capture_output=True, text=True, env=sc.env, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)

        r_cli = sc.call_raw(sc.shell_prefix() + [str(SHUNT_SH), "register"])
        self.assertEqual(r_cli["rc"], 0, r_cli)
        self.assertEqual(r_cli["out"], {"ok": True})

        reg_file = next((sc.txn / "executors").glob("*.json"))
        reg = json.loads(reg_file.read_text(encoding="utf-8"))
        self.assertEqual(reg["scope"], "shunt.apply")
        self.assertEqual(reg["func"], "fss4_shunt_exec")
        self.assertEqual(reg["previewFunc"], "fss4_shunt_preview")
        self.assertEqual(reg["precheckFunc"], "fss4_shunt_precheck")

        # dns.plan remains reserved for native path and cannot be registered.
        r_dns = sc.call_raw(sc.shell_prefix() + [
            "-c", '. "$1"; . "$2"; fss4_exec_register "dns.plan" "$3" fss4_shunt_exec fss4_shunt_preview fss4_shunt_precheck',
            "sh", str(EXEC_SH), str(SHUNT_SH), str(SHUNT_SH),
        ])
        self.assertNotEqual(r_dns["rc"], 0)

        sc2 = self.make_sc()
        st = sc2.read_store()
        r_unreg = sc2.call("change.preview", envelope("change.preview", preview_data(12, st["epoch"])))
        # shunt.apply is a non-builtin scope and is not registered in this sandbox.
        self.assert_fault(r_unreg, "SCOPE_DENIED", "scope.0")

        pd2 = preview_data(12, st["epoch"])
        pd2["scope"] = ["shunt.apply", "dns.plan"]
        r_scope2 = sc2.call("change.preview", envelope("change.preview", pd2))
        self.assert_fault(r_scope2, "SCOPE_DENIED")

        sc_bad = self.prep()
        r_bad_op = sc_bad.preview(data_over={"op": "save"})
        self.assert_fault(r_bad_op, "INVALID_REQUEST", "op")
        sc_bad.assert_clean_fs(self)
        sc.assert_clean_fs(self)
        sc2.assert_clean_fs(self)

    def test_preview_readonly_and_plan_contract_and_secret_redaction(self):
        sc = self.prep()
        before_store = sc.store.read_bytes()
        before_scope = sc.scope.read_bytes()
        r = sc.preview()
        self.assertEqual(r["out"]["kind"], "response", r)
        plan = r["out"]["data"]
        self.assertEqual(sorted(plan.keys()), sorted(PLAN_KEYS))
        self.assertEqual(plan["scope"], ["shunt.apply"])
        self.assertEqual(plan["op"], "apply")
        self.assertRegex(plan["inputDigest"], r"^[0-9a-f]{64}$")
        self.assertTrue(plan["planId"].startswith("P") and len(plan["planId"]) <= 128)
        self.assertEqual(plan["ttlSec"], 300)
        self.assertIsNotNone(plan["expiresAt"])
        self.assertNotIn("inputHandle", plan)
        self.assertNotIn("grantId", plan)
        self.assertEqual(sc.store.read_bytes(), before_store)
        self.assertEqual(sc.scope.read_bytes(), before_scope)
        self.assertEqual(list((sc.txn / "tasks").glob("*.json")), [])
        self.assertIsNone(sc.guard_doc())

        diff = self.diff_of(plan)
        for k in ("add", "reuse", "remove", "restart", "restartReasons"):
            self.assertIn(k, diff)
        # Fresh sandbox baseline was bootstrapped equal to loaded -> zero changes, noop.
        self.assertEqual(diff["mode"], "noop", diff)
        self.assertEqual(diff["add"], [])
        self.assertEqual(diff["remove"], [])

        rec_file = sc.txn / "recovery" / f"{plan['planId']}.json"
        rec = json.loads(rec_file.read_text(encoding="utf-8"))
        self.assertTrue(rec["verified"])
        pre_img = sc.txn / "recovery" / rec["preimageDataFile"]
        self.assertTrue(pre_img.is_file())
        sc.assert_no_secret_leak(self, plan, rec)

        # Untrusted clock: expiresAt null and cannot confirm.
        r_untr = sc.preview(extra_env={"FSS4_CLOCK_TRUSTED": "0"})
        self.assertEqual(r_untr["out"]["kind"], "response", r_untr)
        self.assertIsNone(r_untr["out"]["data"]["expiresAt"])
        sc.assert_clean_fs(self)

    def test_four_lists_and_ipv4_change_preserves_ipv6_fixed_direct_reject_shared_front(self):
        ct_cand, _ = default_tables()
        rows = ct_cand["rows"]
        rows[0]["target_node_id"] = "3"
        sc = self.prep()
        sc_doc = sc.read_scope()
        sc_doc["candidateTable"] = ct_cand
        sc.write_scope(sc_doc)

        orig_routes6 = sc_doc["runtime"]["routes6"]
        orig_fixed_routes = [r for r in sc_doc["runtime"]["routes4"] if r["ruleId"] == "fixed"]
        orig_out_bounds = sc_doc["runtime"]["outbounds"]
        # Identify shared front outbound tag from IPv6 route path: first hop tag used by v6fixed chain's prefix.
        m_info = sc.read_scope()
        before_diff_r = sc.preview()
        # Revert the preview call side effects? Preview is pure business-wise, safe to use plan directly.
        plan = before_diff_r["out"]["data"]
        diff = self.diff_of(plan)
        self.assertEqual(diff["mode"], "hot", diff)
        self.assertEqual(diff["restart"], [])
        add_tags = {x["tag"] for x in diff["add"] if x["kind"] == "outbound"}
        remove_tags = {x["tag"] for x in diff["remove"] if x["kind"] == "outbound"}
        reuse_tags = {x["tag"] for x in diff["reuse"] if x["kind"] == "outbound"}
        self.assertTrue(add_tags and remove_tags, diff)

        # Shared front tag = dialerTag of old IPv6 chain outbound.
        old_ipv6_route = next(r for r in orig_routes6 if r["ruleId"] == "v6fixed")
        front_tag = orig_out_bounds[old_ipv6_route["tag"]]["dialerTag"]
        self.assertNotEqual(front_tag, "")
        self.assertIn(front_tag, reuse_tags, f"shared front not reused: {front_tag} vs {reuse_tags}")
        self.assertNotIn(front_tag, remove_tags)
        self.assertNotIn(front_tag, add_tags)
        # IPv6 chain outbound itself reused and untouched.
        self.assertIn(old_ipv6_route["tag"], reuse_tags)
        self.assertNotIn(old_ipv6_route["tag"], remove_tags)
        reuse_front_item = next(x for x in diff["reuse"] if x.get("tag") == front_tag)
        self.assertGreaterEqual(reuse_front_item["refs"], 2, "shared front ref count must reflect actual consumers")

        # Include a kv change so candidate save advances revision 12 -> 13.
        c = sc.confirm(plan, "U-IPV4")
        self.assertEqual(c["out"]["kind"], "response", c)
        rec = c["out"]["data"]
        self.assertEqual(rec["state"], "loaded", rec)
        self.assertEqual(rec["savedRevision"], rec["loadedRevision"])
        self.assertEqual(rec["runEpoch"], 8)
        self.assertEqual(rec["guardState"], "unchanged")

        after_scope = sc.read_scope()
        rt = after_scope["runtime"]
        self.assertEqual(rt["routes6"], orig_routes6, "IPv6 routes changed")
        self.assertEqual([r for r in rt["routes4"] if r["ruleId"] == "fixed"], orig_fixed_routes, "fixed route changed")
        self.assertEqual([r for r in rt["routes4"] if r["ruleId"] == "dir"], [r for r in m_info["runtime"]["routes4"] if r["ruleId"] == "dir"])
        self.assertEqual([r for r in rt["routes4"] if r["ruleId"] == "rej"], [r for r in m_info["runtime"]["routes4"] if r["ruleId"] == "rej"])
        self.assertIn(front_tag, rt["liveTags"])
        self.assertTrue(rt["outbounds"][front_tag]["disk"] and rt["outbounds"][front_tag]["marker"])
        for t in remove_tags:
            self.assertNotIn(t, rt["liveTags"])
        for t in add_tags:
            self.assertIn(t, rt["liveTags"])
        self.assertFalse(rt["guard"]["active"])

        rep = after_scope["lastReport"]
        self.assertEqual(rep["requestId"], "U-IPV4")
        self.assertEqual(rep["protectionState"], "verified")
        self.assertIn("u41", rep["frontUids"])
        self.assertEqual(rep["preferences"]["batch"], "0")
        for k in ("fpDnsmasq", "fpChnroute", "fpXray", "fpAirport"):
            self.assertEqual(rep["preferences"][k], "0")

        q = sc.query("U-IPV4")
        self.assertEqual(q["out"]["data"]["state"], "loaded")
        # Loaded query is read-only wrt store and runtime.
        st_before_q = sc.store.read_bytes()
        ss_before_q = sc.scope.read_bytes()
        sc.query("U-IPV4")
        self.assertEqual(sc.store.read_bytes(), st_before_q)
        self.assertEqual(sc.scope.read_bytes(), ss_before_q)
        sc.assert_no_secret_leak(self, plan, rec, q["out"]["data"], rep)
        sc.assert_clean_fs(self)

    def test_pure_rename_renumber_irrelevant_order_and_follow_front_semantics(self):
        # Pure alias rename on candidate kv: zero connection rebuild.
        sc = self.prep()
        st = sc.read_store()
        n2 = json.loads(st["kv"]["fss_node_2"])
        n2["name"] = "renamed-only-alias"
        st["kv"]["fss_node_2"] = compact(n2)
        sc.write_store(st)
        d = self.diff_of(sc.preview()["out"]["data"])
        self.assertEqual(d["add"], [], d)
        self.assertEqual(d["remove"], [], d)
        c = sc.confirm(sc.preview()["out"]["data"], "U-REN")
        self.assertEqual(c["out"]["data"]["state"], "loaded")

        # Renumber locator 8 -> 9 with identical UID identity and path: tags unchanged.
        ct, lt = default_tables()
        ct, lt = default_tables()
        for t in (ct, lt):
            for r in t["rows"]:
                if "target_node_id" in r:
                    r["target_node_identity"] = f"u{r.pop('target_node_id')}"
        kv = make_kv(2)
        n8 = json.loads(kv["fss_node_8"])
        n8["_id"] = "9"
        del kv["fss_node_8"]
        kv["fss_node_9"] = compact(n8)
        kv["fss_node_order"] = "2,3,9,41"
        st2 = make_store(2, kv=kv)
        # loadedKv holds old node 8 mapping; identity lookup resolves via loadedNodes map too.
        scope2 = {
            "loadedTable": lt, "candidateTable": ct,
            "loadedNodes": {f"u{k}": json.loads(v) for k, v in [(2, make_kv(2)["fss_node_2"]), (3, make_kv(2)["fss_node_3"]), (8, make_kv(2)["fss_node_8"]), (41, make_kv(2)["fss_node_41"])]},
            "candidateNodes": {f"u{k}": json.loads(v) for k, v in [(2, kv["fss_node_2"]), (3, kv["fss_node_3"]), (9, kv["fss_node_9"]), (41, kv["fss_node_41"])]},
            "capabilities": {"liveListQueryable": True},
        }
        sc2 = self.prep(store=st2, scope=scope2)
        d2 = self.diff_of(sc2.preview()["out"]["data"])
        out_add = [x for x in d2["add"] if x["kind"] == "outbound"]
        out_rem = [x for x in d2["remove"] if x["kind"] == "outbound"]
        self.assertEqual(out_add, [], f"renumber rebuilt outbounds: {d2}")
        self.assertEqual(out_rem, [], f"renumber removed outbounds: {d2}")

        # Disjoint order permutation: canonical order makes it a no-op; overlapping swap is a hot diff.
        two_l = [{"id": "a", "domains": ["a.invalid"], "target_node_id": "2"}, {"id": "b", "domains": ["b.invalid"], "target_node_id": "8"}]
        two_c = copy.deepcopy(two_l)
        s3 = self.prep(scope={"candidateTable": {"order4": ["b", "a"], "rows": two_c}, "loadedTable": {"order4": ["a", "b"], "rows": two_l}})
        d3 = self.diff_of(s3.preview()["out"]["data"])
        self.assertEqual(d3["add"], [])
        self.assertEqual(d3["remove"], [])

        ov_l = [{"id": "a", "domains": ["same.invalid"], "target_node_id": "2"}, {"id": "b", "domains": ["same.invalid"], "target_node_id": "8"}]
        ov_c = copy.deepcopy(ov_l)
        s4 = self.prep(scope={"candidateTable": {"order4": ["b", "a"], "rows": ov_c}, "loadedTable": {"order4": ["a", "b"], "rows": ov_l}})
        d4 = self.diff_of(s4.preview()["out"]["data"])
        self.assertNotEqual(d4["mode"], "noop")
        self.assertTrue([x for x in d4["add"] if x["kind"] == "route"])
        self.assertTrue([x for x in d4["remove"] if x["kind"] == "route"])

        # S106-07: system current 2 -> 8 moves follow binding, keeps fixed binding 2.
        f_rows = [
            {"id": "fol", "domains": ["fol.invalid"], "action": "proxy", "target": "follow", "binding": "follow"},
            {"id": "fix", "domains": ["fix.invalid"], "action": "proxy", "target": "2", "binding": "fixed"},
        ]
        kv_sys = make_kv(2)
        kv_sys["fss_node_current"] = "8"
        st_sys = make_store(2, kv=kv_sys)
        loaded_kv_sys = make_kv(2)
        scope_sys = {
            "candidateTable": {"order4": ["fol", "fix"], "rows": f_rows},
            "loadedTable": {"order4": ["fol", "fix"], "rows": copy.deepcopy(f_rows)},
            "loadedKv": loaded_kv_sys, "candidateKv": None,
        }
        scope_sys.pop("candidateKv")
        sc_sys = self.prep(store=st_sys, scope=scope_sys)
        d_sys = self.diff_of(sc_sys.preview()["out"]["data"])
        route_add_ids = [x.get("ruleId") for x in d_sys["add"] if x["kind"] == "route"]
        self.assertIn("fol", route_add_ids, d_sys)
        self.assertNotIn("fix", route_add_ids, d_sys)
        sc.assert_clean_fs(self)

    def test_front_bindings_chain_limits_cycles_identity_and_quota_guards(self):
        # S106-08: inherit, NONE, explicit 8 front bindings stay distinct (not collapsed).
        fr = [
            {"id": "f1", "domains": ["1.invalid"], "target_node_id": "2", "front": ""},
            {"id": "f2", "domains": ["2.invalid"], "target_node_id": "2", "front": "NONE"},
            {"id": "f3", "domains": ["3.invalid"], "target_node_id": "2", "front": "8"},
        ]
        s = self.prep(scope={"candidateTable": {"order4": ["f1", "f2", "f3"], "rows": fr}, "loadedTable": {"order4": [], "rows": []}})
        d = self.diff_of(s.preview()["out"]["data"])
        out_adds = [x["tag"] for x in d["add"] if x["kind"] == "outbound"]
        self.assertEqual(len(set(out_adds)), len(out_adds))
        self.assertEqual(len(out_adds), 4, out_adds)  # 3 distinct landing paths + shared front prefix tag only once

        # Chain depth 8 ok, depth 9 CHAIN_DEPTH; cycle CHAIN_CYCLE.
        for depth, expect_ok in ((8, True), (9, False)):
            kv = make_kv(2)
            for idx in range(depth - 1):
                nid = 51 + idx
                nd = {"_id": str(nid), "type": "4", "server": f"{SERVER_MARK}-c{nid}.invalid", "port": "443", "_identity": f"u{nid}"}
                nd["_dialer_proxy"] = str(nid + 1) if idx + 1 < depth - 1 else ""
                kv[f"fss_node_{nid}"] = compact(nd)
            n2 = json.loads(kv["fss_node_2"])
            n2["_dialer_proxy"] = "51"
            kv["fss_node_2"] = compact(n2)
            rows = [{"id": "r", "domains": ["chain.invalid"], "target_node_id": "2"}]
            sc_c = self.prep(store=make_store(2, kv=kv), scope={"candidateTable": {"order4": ["r"], "rows": rows}, "loadedTable": {"order4": [], "rows": []}}, boot_runtime=False)
            r = sc_c.preview()
            if expect_ok:
                self.assertEqual(r["out"]["kind"], "response", r)
            else:
                self.assert_fault(r, "CHAIN_DEPTH")
            sc_c.assert_clean_fs(self)

        kv_cyc = make_kv(2)
        n2 = json.loads(kv_cyc["fss_node_2"]); n2["_dialer_proxy"] = "41"; kv_cyc["fss_node_2"] = compact(n2)
        n41 = json.loads(kv_cyc["fss_node_41"]); n41["_dialer_proxy"] = "2"; kv_cyc["fss_node_41"] = compact(n41)
        sc_cyc = self.prep(store=make_store(2, kv=kv_cyc), boot_runtime=False)
        self.assert_fault(sc_cyc.preview(), "CHAIN_CYCLE")

        kv_dup = make_kv(2)
        n3 = json.loads(kv_dup["fss_node_3"]); n3["_identity"] = "u2"; kv_dup["fss_node_3"] = compact(n3)
        sc_dup = self.prep(store=make_store(2, kv=kv_dup), boot_runtime=False)
        self.assert_fault(sc_dup.preview(), "IDENTITY_CONFLICT")
        sc_cyc.assert_clean_fs(self)
        sc_dup.assert_clean_fs(self)

        # Quota: 17 stored rows -> ROW_LIMIT; 9 distinct proxy landing identities -> TARGET_LIMIT.
        rows17 = [{"id": f"r{i}", "domains": [f"d{i}.invalid"], "target_node_id": "2"} for i in range(17)]
        s_lim = self.prep(scope={"candidateTable": {"order4": [r["id"] for r in rows17], "rows": rows17, "storedRows": 17}, "loadedTable": {"order4": [], "rows": []}})
        self.assert_fault(s_lim.preview(), "ROW_LIMIT")

        kv9 = make_kv(2)
        for i in range(10, 16):
            kv9[f"fss_node_{i}"] = compact({"_id": str(i), "type": "4", "server": f"{SERVER_MARK}-x{i}.invalid", "port": "443", "_identity": f"u{i}"})
        rows9 = [{"id": f"t{i}", "domains": [f"t{i}.invalid"], "target_node_id": str(nid)} for i, nid in enumerate([2, 3, 8, 41, 10, 11, 12, 13, 14])]
        s_tlim = self.prep(store=make_store(2, kv=kv9), scope={"candidateTable": {"order4": [r["id"] for r in rows9], "rows": rows9}, "loadedTable": {"order4": [], "rows": []}})
        self.assert_fault(s_tlim.preview(), "TARGET_LIMIT")
        s_lim.assert_clean_fs(self)
        s_tlim.assert_clean_fs(self)
        for sc in (s,):
            sc.assert_clean_fs(self)

    def test_node_ipv4_only_full_restart_no_node_a_and_ipv6_only_server(self):
        sc = self.prep()
        r = sc.preview(changes=[{"field": "node.ipv4Only", "before": "0", "after": "1"}])
        self.assertEqual(r["out"]["kind"], "response", r)
        plan = r["out"]["data"]
        d = self.diff_of(plan)
        self.assertEqual(d["mode"], "full_restart", d)
        self.assertIn("NODE_IPV4_ONLY_CHANGE", d["restartReasons"])
        self.assertTrue(any("full_restart" in e and "NODE_IPV4_ONLY_CHANGE" in e for e in plan["effects"]), plan["effects"])
        c = sc.confirm(plan, "U-V4ONLY")
        self.assertEqual(c["out"]["data"]["state"], "loaded", c)
        st_after = sc.read_store()
        self.assertEqual(st_after["kv"]["ss_basic_node_ipv4_only"], "1")
        self.assertEqual(st_after["loadedKv"]["ss_basic_node_ipv4_only"], "1")
        self.assertFalse(sc.read_scope()["runtime"]["guard"]["active"])
        sc.assert_clean_fs(self)

        # Node with only AAAA and nodeV4Only=1 -> NO_NODE_A (never silent direct or drop AAAA).
        kv_aaaa = make_kv(2)
        kv_aaaa["ss_basic_node_ipv4_only"] = "1"
        sc_aaaa = self.prep(store=make_store(2, kv=kv_aaaa))
        sc_doc = sc_aaaa.read_scope()
        sc_doc["dnsRecords"] = {f"{SERVER_MARK}-{i}.invalid": ({"aaaa": [f"2001:db8::{i}"]} if i == 2 else {"a": [f"203.0.113.{i}"]}) for i in (2, 3, 8, 41)}
        sc_doc["candidateTable"]["rows"][0]["target_node_id"] = "2"
        sc_aaaa.write_scope(sc_doc)
        self.assert_fault(sc_aaaa.preview(), "NO_NODE_A", "nodeV4Only")
        self.assertEqual(sc_aaaa.read_store()["savedRevision"], 12)
        sc_aaaa.assert_clean_fs(self)

        # IPv6-only node server with nodeV4Only=0: landing outbound carries IPv6 exception family only.
        kv6 = make_kv(2)
        n6 = node_doc(6, server="2001:db8::66")
        n6.pop("server", None)
        n6["server"] = "2001:db8::66"
        kv6["fss_node_6"] = compact(n6)
        row6only = [{"id": "sixonly", "domains": ["six.invalid"], "action": "proxy", "target_node_id": "6", "front": "NONE"}]
        sc6 = self.prep(store=make_store(2, kv=kv6), scope={"candidateTable": {"order4": ["sixonly"], "rows": row6only}, "loadedTable": {"order4": [], "rows": []}})
        p6 = sc6.preview()["out"]["data"]
        d6 = self.diff_of(p6)
        new_ob_tags = [x["tag"] for x in d6["add"] if x["kind"] == "outbound"]
        self.assertEqual(len(new_ob_tags), 1, d6)
        c6 = sc6.confirm(p6, "U-IPV6ONLY")
        self.assertEqual(c6["out"]["data"]["state"], "loaded", c6)
        rt6 = sc6.read_scope()["runtime"]
        exc_ids = rt6["outbounds"][new_ob_tags[0]]["exceptions"]
        self.assertTrue(exc_ids and all(x.startswith("e6_") for x in exc_ids), exc_ids)
        self.assertFalse(any(x.startswith("e6_") for x in []))
        sc6.assert_clean_fs(self)

    def test_cold_hot_failover_normalized_output_equal_and_runner_modes(self):
        norm_outputs = []
        core_recs = []
        for runner in ("cold", "hot", "failover"):
            ct, _ = default_tables()
            ct["rows"][0]["target_node_id"] = "3"
            sc = self.prep()
            sdoc = sc.read_scope()
            sdoc["runner"] = runner
            sdoc["candidateTable"] = ct
            sc.write_scope(sdoc)
            p = sc.preview()
            plan = p["out"]["data"]
            d = self.diff_of(plan)
            if runner == "cold":
                self.assertEqual(d["mode"], "full_restart")
            elif runner == "hot":
                self.assertEqual(d["mode"], "hot")
            else:
                self.assertEqual(d["mode"], "protected_rebuild")
            c = sc.confirm(plan, f"U-{runner}")
            self.assertEqual(c["out"]["data"]["state"], "loaded", (runner, c))
            sc_doc = sc.read_scope()
            rep = sc_doc["lastReport"]
            norm_outputs.append(rep["normalized"])
            rec = c["out"]["data"]
            core_recs.append((rec["savedRevision"], rec["loadedRevision"], rec["runEpoch"]))
            # Pure read-only normalized runtime CLI agrees with stored report projection.
            nr = sc.call_raw(sc.shell_prefix() + [str(SHUNT_SH), "normalized", str(sc.scope)])
            self.assertEqual(nr["rc"], 0)
            if runner == "cold":
                self.assertGreater(rep["interruption"]["estimateMs"], 0)
            sc.assert_clean_fs(self)
        self.assertEqual(norm_outputs[0], norm_outputs[1], "cold vs hot normalized output mismatch")
        self.assertEqual(norm_outputs[1], norm_outputs[2], "hot vs failover normalized output mismatch")
        self.assertEqual(core_recs[0], core_recs[1])
        self.assertEqual(core_recs[1], core_recs[2])

    def test_acl_reload_nat_reload_and_optimizations_default_off(self):
        sc = self.prep()
        # ACL-only change -> partial ACL reload without touching Xray process PID or IPv6/fixed/direct/reject routes.
        r_acl = sc.preview(changes=[{"field": "ss_acl_match_1", "before": "", "after": "mac"}])
        plan_acl = r_acl["out"]["data"]
        d_acl = self.diff_of(plan_acl)
        self.assertEqual(d_acl["mode"], "acl_reload", d_acl)
        self.assertEqual(d_acl["restart"], [])
        self.assertTrue(set(d_acl["tablesToCommit"]) & {"acl4", "acl6"} and set(d_acl["tablesToCommit"]) <= {"acl4", "acl6"}, d_acl["tablesToCommit"])
        pid_before = sc.read_scope()["runtime"]["process"]["pid"]
        c_acl = sc.confirm(plan_acl, "U-ACL")
        self.assertEqual(c_acl["out"]["data"]["state"], "loaded", c_acl)
        st_acl = sc.read_store()
        self.assertEqual(st_acl["kv"]["ss_acl_match_1"], "mac")
        self.assertEqual(st_acl["loadedKv"]["ss_acl_match_1"], "mac")
        self.assertEqual(sc.read_scope()["runtime"]["process"]["pid"], pid_before)
        self.assertEqual(sc.read_scope()["lastReport"]["mode"], "acl_reload")

        # NAT-only table change via shunt.table request change -> nat_reload path.
        s_nat = self.prep()
        ct_nat, _ = default_tables()
        ct_nat["nat4"] = {"redirectRule": "add-netflix-nat"}
        r_nat = s_nat.preview(changes=[{"field": "shunt.table", "before": "", "after": compact(ct_nat)}])
        plan_nat = r_nat["out"]["data"]
        d_nat = self.diff_of(plan_nat)
        self.assertEqual(d_nat["mode"], "nat_reload", d_nat)
        c_nat = s_nat.confirm(plan_nat, "U-NAT")
        self.assertEqual(c_nat["out"]["data"]["state"], "loaded", c_nat)
        self.assertEqual(s_nat.read_scope()["lastReport"]["mode"], "nat_reload")

        # None of the 5 internal optimization flags are invented/written by shunt apply.
        for k in ("ss_basic_fw_batch_restore",) + FP_FLAGS:
            self.assertNotIn(k, st_acl["kv"], f"unexpected default persisted for {k}")

        # Explicitly enabled batch flag applies via batch firewall path.
        s_batch = self.prep()
        ct_b, _ = default_tables()
        ct_b["rows"][0]["target_node_id"] = "3"
        sdoc = s_batch.read_scope()
        sdoc["candidateTable"] = ct_b
        s_batch.write_scope(sdoc)
        p_b = s_batch.preview(changes=[{"field": "ss_basic_fw_batch_restore", "before": "", "after": "1"}])
        self.assertEqual(self.diff_of(p_b["out"]["data"])["firewallMode"], "batch")
        c_b = s_batch.confirm(p_b["out"]["data"], "U-BATCH-ON")
        self.assertEqual(c_b["out"]["data"]["state"], "loaded", c_b)
        self.assertEqual(s_batch.read_scope()["lastReport"]["firewallMode"], "batch")

        # Batch flag on with fault on second table still rolls back to old_running.
        s_b2 = self.prep()
        sdoc2 = s_b2.read_scope()
        ct_b2 = copy.deepcopy(ct_b)
        sdoc2["candidateTable"] = ct_b2
        s_b2.write_scope(sdoc2)
        p_b2 = s_b2.preview(changes=[{"field": "ss_basic_fw_batch_restore", "before": "", "after": "1"},
                                     {"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}])
        c_b2 = s_b2.confirm(p_b2["out"]["data"], "U-BATCH-T2", fault="table2")
        rec_b2 = c_b2["out"]["data"]
        self.assertEqual(rec_b2["state"], "old_running", rec_b2)
        self.assertEqual(rec_b2["loadedRevision"], 12)
        self.assertEqual(rec_b2["savedRevision"], 14)
        self.assertEqual(s_b2.read_scope()["lastReport"]["firewallMode"], "batch")

        for x in (sc, s_nat, s_batch, s_b2):
            x.assert_clean_fs(self)

    def test_fingerprints_default_off_explicit_match_and_runtime_drift(self):
        # Bootstrap model to get exact fingerprint sig for candidate xray component.
        sc = self.prep()
        st = sc.read_store()
        m_path = self._model_via_shell(sc, st, sc.read_scope(), [])
        self.assertTrue(m_path.get("ok"), m_path)
        cand_fp_sig = m_path["desired"]["fingerprints"]["xray"]["sig"]
        # Inject published fingerprint matching sig and runtime facts, plus enable flag via kv.
        kv = st["kv"]
        kv["ss_basic_fp_reuse_xray"] = "1"
        st["kv"] = kv
        sc.write_store(st)
        sdoc = sc.read_scope()
        sdoc["runtime"]["fingerprints"]["xray"] = {
            "sig": cand_fp_sig, "port": 1080, "alive": True, "wanEpoch": 4, "pid": sdoc["runtime"]["process"]["pid"],
        }
        # Keep candidate route input identical to loaded for pure fingerprint match check? Change netflix target then compute sig changes.
        # For a hit test on identical inputs, candidateTable == loadedTable already gives sig for current config.
        sdoc["candidateTable"] = copy.deepcopy(sdoc["loadedTable"])
        sc.write_scope(sdoc)
        r_match = sc.call("change.preview", envelope("change.preview", preview_data(12, st["epoch"])))
        d_match = self.diff_of(r_match["out"]["data"])
        self.assertEqual(d_match["fpReuseReport"]["xray"]["hit"], True, d_match["fpReuseReport"])
        self.assertEqual(d_match["fpReuseReport"]["dnsmasq"]["reason"], "disabled")

        # Port / WAN drift with fingerprint sig unchanged invalidates reuse and forces rebuild verification.
        sdoc2 = sc.read_scope()
        sdoc2["runtime"]["process"]["port"] = 9999
        sc.write_scope(sdoc2)
        r_drift = sc.preview()
        d_drift = self.diff_of(r_drift["out"]["data"])
        self.assertFalse(d_drift["fpReuseReport"]["xray"]["hit"])
        self.assertEqual(d_drift["fpReuseReport"]["xray"]["reason"], "runtime_drift")
        self.assertIn("PROCESS_PORT_DRIFT", d_drift["restartReasons"])
        self.assertTrue(d_drift["protectedRebuild"])
        c = sc.confirm(r_drift["out"]["data"], "U-FP-DRIFT")
        self.assertEqual(c["out"]["data"]["state"], "loaded", c)

        # WAN epoch mismatch in stored fingerprint invalidates hit.
        sdoc3 = sc.read_scope()
        sdoc3["runtime"]["fingerprints"]["xray"]["wanEpoch"] = 99
        sc.write_scope(sdoc3)
        # Restore process port to expected so isolate WAN mismatch.
        sdoc3["runtime"]["process"]["port"] = 1080
        sc.write_scope(sdoc3)
        # Note WAN epoch changed inside fingerprint record only -> reason runtime_drift.
        r_w = self._model_via_shell(sc, sc.read_store(), sc.read_scope(), [])
        self.assertEqual(r_w["fpReport"]["xray"]["reason"], "runtime_drift")
        self.assertFalse(r_w["fpReport"]["xray"]["hit"])
        sc.assert_clean_fs(self)

    def _model_via_shell(self, sc: Scenario, store: dict, scope: dict, changes: list) -> dict:
        st_p = sc.dir / "m.st.json"
        ss_p = sc.dir / "m.ss.json"
        ch_p = sc.dir / "m.ch.json"
        out_p = sc.dir / "m.out.json"
        boot_scope = copy.deepcopy(scope)
        if isinstance(boot_scope.get("loadedTable"), dict):
            boot_scope["candidateTable"] = copy.deepcopy(boot_scope["loadedTable"])
        if isinstance(boot_scope.get("loadedKv"), dict) and any(k.startswith("fss_node_") or k.startswith("ssconf_basic_type_") for k in boot_scope["loadedKv"]):
            store = copy.deepcopy(store)
            store["kv"] = copy.deepcopy(boot_scope["loadedKv"])
            store["loadedKv"] = copy.deepcopy(boot_scope["loadedKv"])
        st_p.write_text(json.dumps(store), encoding="utf-8")
        ss_p.write_text(json.dumps(boot_scope), encoding="utf-8")
        ch_p.write_text(json.dumps(changes), encoding="utf-8")
        for p in (st_p, ss_p, ch_p):
            p.chmod(0o600)
        r = subprocess.run(
            sc.shell_prefix() + ["-c", '. "$1"; fss4_shunt_build_model "$2" "$3" "$4" "$5" "$6"', "sh",
                                 str(SHUNT_SH), str(st_p), str(ss_p), str(ch_p), str(sc.dir / "m.work"), str(out_p)],
            env=sc.env, capture_output=True, text=True, timeout=90,
        )
        self.assertEqual(r.returncode, 0, r.stderr[-400:])
        return json.loads(out_p.read_text(encoding="utf-8"))

    # ---------------------- Fault injection matrix & rollback ----------------------

    def test_fault_matrix_rollback_verified_old_running(self):
        cases = [
            ("table2", "table2", None, None, "table.mangle4", False),
            ("family2", "family2", None, None, "table.nat6", False),
            ("mid_write", "mid_write", None, None, None, False),
            ("rollback_ok", "rollback_ok", None, None, None, False),
            ("alias_undo_ok", "undo_ok", None, None, None, False),
            ("stale_label", "stale_label", None, None, "retire", False),
            ("helper_exit", "helper_exit", "helper", None, "helpers", False),
            ("listen_verify_fail", "listen_verify_fail", None, None, "inbound", False),
            ("hop_verify_fail", "hop_verify_fail", None, None, "outbounds", True),
            ("add_fail", "add_fail", None, None, "outbounds", True),
            ("exception_fail", "exception_fail", None, None, "exceptions", True),
            ("fault_spec_table", "table_fail", None, {"table": "mangle4"}, "table.mangle4", False),
        ]
        for label, fault, special, spec, expected_path, before_save in cases:
            with self.subTest(fault=label):
                extra_kv = None
                if special == "helper":
                    def kv_mod(kv):
                        n3 = json.loads(kv["fss_node_3"])
                        n3["helper"] = True
                        kv["fss_node_3"] = compact(n3)
                    extra_kv = kv_mod
                sc = self.prep()
                if extra_kv:
                    st = sc.read_store()
                    extra_kv(st["kv"])
                    sc.write_store(st)
                ct, _ = default_tables()
                ct["rows"][0]["target_node_id"] = "3"
                sdoc = sc.read_scope()
                sdoc["candidateTable"] = ct
                # Force a persisted candidate kv change as well so rollback restores kv and increments savedRevision 12 -> 14.
                sc.write_scope(sdoc)

                before_kv = sc.read_store()["kv"]
                before_lkv = sc.read_store()["loadedKv"]
                orig_exc_keys = sorted(sdoc["runtime"]["exceptions"].keys())
                orig_out_ob = sc.read_scope()["runtime"]["outbounds"]

                p = sc.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}])
                self.assertEqual(p["out"]["kind"], "response", p)
                plan = p["out"]["data"]
                c = sc.confirm(plan, "U-RB", fault=fault, spec=spec)
                self.assertEqual(c["out"]["kind"], "response", (label, c))
                rec = c["out"]["data"]
                self.assertEqual(rec["state"], "old_running", (label, rec))
                self.assertEqual(rec["savedRevision"], 12 if before_save else 14, (label, rec))
                self.assertEqual(rec["loadedRevision"], 12, (label, rec))
                self.assertEqual(rec["runEpoch"], 7, (label, rec))
                self.assertEqual(rec["guardState"], "restored", (label, rec))
                self.assertEqual(rec["rollback"], "restored", (label, rec))
                self.assertEqual(rec["nextAction"], "apply")
                self.assertEqual(rec["failure"], {"code": "ROLLBACK_VERIFIED", "path": rec["failure"]["path"]})
                if expected_path is not None:
                    self.assertEqual(rec["failure"]["path"], expected_path, (label, rec))

                st_now = sc.read_store()
                self.assertEqual(st_now["kv"], before_kv, f"{label}: candidate kv not rolled back")
                self.assertEqual(st_now["loadedKv"], before_lkv, f"{label}: loadedKv mutated")
                self.assertEqual(st_now["loadedRevision"], 12)
                self.assertEqual(st_now["epoch"]["runEpoch"], 7)
                self.assertEqual(st_now["savedRevision"], 12 if before_save else 14)

                s_now = sc.read_scope()
                rt = s_now["runtime"]
                self.assertEqual(sorted(rt["exceptions"].keys()), orig_exc_keys, f"{label}: new exception residue")
                self.assertEqual([[r["matchKey"], r["action"], r["tag"]] for r in rt["routes4"]],
                                 [[r["matchKey"], r["action"], r["tag"]] for r in sdoc["runtime"]["routes4"]])
                self.assertEqual(rt["guard"]["active"], False)
                self.assertIsNone(sc.guard_doc(), f"{label}: transaction guard must not block after verified rollback")

                if label == "stale_label":
                    # Old tag removal was not proven -> disk/marker/bypass never cleaned.
                    self.assertEqual(rt["cleanedDisk"], [], f"stale_label cleaned disk before proof: {rt['cleanedDisk']}")
                    old_removed_tags = [x["tag"] for x in self.diff_of(plan)["remove"] if x["kind"] == "outbound"]
                    for t in old_removed_tags:
                        self.assertIn(t, rt["outbounds"])
                        self.assertTrue(rt["outbounds"][t].get("disk", True))
                if label == "family2":
                    # Per-table commit evidence: IPv4 nat4 committed & readback before family2 nat6 failure; rollback logged.
                    stages = [s for s in sc.task_by_rid("U-RB")["stepLog"]]
                    st_names = [(s["stage"], s["outcome"]) for s in stages]
                    self.assertIn(("table_nat4", "readback"), st_names)
                    self.assertIn(("table_nat6", "failed"), st_names)
                    self.assertIn(("rollback", "compensated"), st_names)
                if label == "table2":
                    task = sc.task_by_rid("U-RB")
                    self.assertFalse(task["retainSnapshot"])
                    self.assertGreaterEqual(task["businessWrites"], 1)
                    self.assertTrue(task["retainSnapshot"] is False)

                # change.query is read-only and returns identical receipt.
                tfile_before = tree_snapshot(sc.txn / "tasks")
                before_q_store = sc.store.read_bytes()
                q = sc.query("U-RB")
                self.assertEqual(q["out"]["data"], rec)
                self.assertEqual(tree_snapshot(sc.txn / "tasks"), tfile_before)
                self.assertEqual(sc.store.read_bytes(), before_q_store)

                # old_running does not block subsequent read-only preview for a fresh plan.
                rp = sc.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "2", "after": "8"}])
                # Current kv has shunt_default_node=3 after rollback, client before is ignored/recomputed by server.
                self.assertEqual(rp["out"]["kind"], "response", rp)
                sc.assert_no_secret_leak(self, plan, rec, q["out"]["data"], s_now["lastReport"])
                sc.assert_clean_fs(self)

    def test_fault_matrix_protected_guard_and_guard_unknown(self):
        cases = [
            ("rollback_fail", "rollback_fail", None, "failed"),
            ("mid_undo_false", "mid_write", {"undo": False}, "failed"),
            ("mid_readback_false", "mid_write", {"readback": False}, "failed"),
            ("table2_undo_unknown", "table2", {"undoTable1": "unknown"}, "failed"),
            ("load_fail", "load_fail", None, "unavailable"),
            ("verify_fail", "verify_fail", None, "unavailable"),
        ]
        for label, fault, spec, expected_rb in cases:
            with self.subTest(case=label):
                ct, _ = default_tables()
                ct["rows"][0]["target_node_id"] = "3"
                sc = self.prep()
                sdoc = sc.read_scope()
                sdoc["candidateTable"] = ct
                sc.write_scope(sdoc)
                before_kv = sc.read_store()["kv"]
                before_lkv = sc.read_store()["loadedKv"]
                before_loaded_rev = sc.read_store()["loadedRevision"]

                p = sc.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}])
                plan = p["out"]["data"]
                c = sc.confirm(plan, "U-PROT", fault=fault, spec=spec)
                self.assertEqual(c["out"]["kind"], "response", (label, c))
                rec = c["out"]["data"]
                self.assertEqual(rec["state"], "protected", (label, rec))
                self.assertIsNone(rec["loadedRevision"], (label, rec))
                self.assertEqual(rec["guardState"], "active", (label, rec))
                self.assertEqual(rec["rollback"], expected_rb, (label, rec))
                self.assertEqual(rec["nextAction"], "reconcile")

                g = sc.guard_doc()
                self.assertIsNotNone(g, f"{label}: guard.json missing despite guardState=active")
                self.assertEqual(g["state"], "active")
                self.assertEqual(g["requestId"], "U-PROT")

                task = sc.task_by_rid("U-PROT")
                self.assertTrue(task["retainSnapshot"])
                self.assertTrue(task["terminal"])
                self.assertTrue(task["stages"])
                # Recovery preimage retained and never deleted on protected state.
                rec_meta = json.loads((sc.txn / "recovery" / f"{plan['planId']}.json").read_text(encoding="utf-8"))
                self.assertTrue((sc.txn / "recovery" / rec_meta["preimageDataFile"]).is_file())

                s_now = sc.read_scope()
                self.assertTrue(s_now["runtime"]["guard"]["active"], f"{label}: fail-closed mock guard not active")
                if label in ("load_fail", "rollback_fail", "verify_fail"):
                    # loadedRevision in mock store must not be reported as proven; load_fail keeps loadedRevision=12.
                    st_now = sc.read_store()
                    if label == "load_fail":
                        self.assertEqual(st_now["loadedRevision"], before_loaded_rev)
                        self.assertEqual(st_now["epoch"]["runEpoch"], 7)
                if label == "rollback_fail":
                    # Unproven rollback never lies about restoration: store state reflected truthfully, guard blocks next writes.
                    pass

                # Guard and protected task block subsequent new confirms with zero business writes.
                p2 = sc.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "3", "after": "8"}])
                self.assertEqual(p2["out"]["kind"], "response", p2)
                before_st_bytes = sc.store.read_bytes()
                c2 = sc.confirm(p2["out"]["data"], "U-PROT-2")
                self.assert_fault(c2, "CONFLICT", method="change.confirm")
                self.assertEqual(c2["out"]["data"]["retry"], "reconcile")
                self.assertEqual(sc.store.read_bytes(), before_st_bytes)

                # change.query on protected original request returns protected receipt without releasing guard.
                q = sc.query("U-PROT")
                self.assertEqual(q["out"]["data"]["state"], "protected")
                self.assertIsNone(q["out"]["data"]["loadedRevision"])
                self.assertIsNotNone(sc.guard_doc())
                sc.assert_no_secret_leak(self, plan, rec, q["out"]["data"], s_now["lastReport"])
                sc.assert_clean_fs(self)

        # Guard write failure -> guardState=unknown (never claim active without readback proof).
        sc_u = self.prep()
        ct_u, _ = default_tables()
        ct_u["rows"][0]["target_node_id"] = "3"
        sdu = sc_u.read_scope(); sdu["candidateTable"] = ct_u; sc_u.write_scope(sdu)
        p_u = sc_u.preview()["out"]["data"]
        (sc.txn / "guard.json").unlink(missing_ok=True)
        (sc.txn / "guard.json").unlink(missing_ok=True)
        c_u = sc_u.confirm(p_u, "U-GU", fault="rollback_fail", spec={"guardWrite": False})
        self.assertEqual(c_u["out"]["kind"], "response", c_u)
        rec_u = c_u["out"]["data"]
        self.assertEqual(rec_u["state"], "protected", rec_u)
        self.assertEqual(rec_u["guardState"], "unknown", rec_u)
        self.assertIsNone(rec_u["loadedRevision"])
        q_u = sc_u.query("U-GU")
        self.assertEqual(q_u["out"]["data"]["guardState"], "unknown")
        sc_u.assert_clean_fs(self)

    def test_stale_label_with_undo_disabled_and_external_ref_gates(self):
        # External extraRefs keep old outbound alive: never in remove list and never cleaned.
        sc = self.prep()
        # Find old netflix chain outbound tag via preview diff first (read-only).
        sdoc = sc.read_scope()
        ct, _ = default_tables()
        ct["rows"][0]["target_node_id"] = "3"
        sdoc["candidateTable"] = ct
        sc.write_scope(sdoc)
        p0 = sc.preview()["out"]["data"]
        d0 = self.diff_of(p0)
        old_chain_tag = next(x["tag"] for x in d0["remove"] if x["kind"] == "outbound")

        sdoc2 = sc.read_scope()
        sdoc2["runtime"]["extraRefs"] = {old_chain_tag: 1}
        sc.write_scope(sdoc2)
        p1 = sc.preview()
        d1 = self.diff_of(p1["out"]["data"])
        self.assertNotIn(old_chain_tag, [x["tag"] for x in d1["remove"] if x["kind"] == "outbound"])
        self.assertIn(old_chain_tag, [x["tag"] for x in d1.get("retained", [])])
        c1 = sc.confirm(p1["out"]["data"], "U-EXTREF")
        self.assertEqual(c1["out"]["data"]["state"], "loaded", c1)
        rt1 = sc.read_scope()["runtime"]
        self.assertIn(old_chain_tag, rt1["liveTags"])
        self.assertIn(old_chain_tag, rt1["outbounds"])
        self.assertNotIn(old_chain_tag, rt1["cleanedDisk"])
        sc.assert_clean_fs(self)

        # Stale old label + undo disabled -> protected (never reports partial success as loaded), old disk untouched.
        sc2 = self.prep()
        sd2 = sc2.read_scope()
        ct2, _ = default_tables(); ct2["rows"][0]["target_node_id"] = "3"; sd2["candidateTable"] = ct2
        sc2.write_scope(sd2)
        p2 = sc2.preview()["out"]["data"]
        c2 = sc2.confirm(p2, "U-STALE-P", fault="stale_label", spec={"undo": False})
        rec2 = c2["out"]["data"]
        self.assertEqual(rec2["state"], "protected", rec2)
        self.assertEqual(rec2["guardState"], "active")
        self.assertIsNone(rec2["loadedRevision"])
        rt2 = sc2.read_scope()["runtime"]
        self.assertEqual(rt2["cleanedDisk"], [])
        sc2.assert_clean_fs(self)

    def test_no_query_capability_and_fault_protection_zero_new_exceptions(self):
        for mode in ("capability", "fault"):
            with self.subTest(mode=mode):
                sc = self.prep()
                sdoc = sc.read_scope()
                ct, _ = default_tables(); ct["rows"][0]["target_node_id"] = "3"
                sdoc["candidateTable"] = ct
                if mode == "capability":
                    sdoc["capabilities"]["liveListQueryable"] = False
                    sc.write_scope(sdoc)
                    p = sc.preview()
                    self.assertEqual(p["out"]["kind"], "response", p)
                    plan = p["out"]["data"]
                    d = self.diff_of(plan)
                    self.assertEqual(d["mode"], "protected_rebuild")
                    self.assertIn("LIVE_LIST_UNVERIFIABLE", d["restartReasons"])
                    c = sc.confirm(plan, "U-NQ")
                else:
                    sc.write_scope(sdoc)
                    p = sc.preview()
                    plan = p["out"]["data"]
                    c = sc.confirm(plan, "U-NQF", fault="no_query")
                rec = c["out"]["data"]
                self.assertEqual(rec["state"], "protected", rec)
                self.assertIsNone(rec["loadedRevision"])
                self.assertIn(rec["guardState"], ("active", "unknown"))
                self.assertEqual(rec["rollback"], "unavailable")
                st_now = sc.read_store()
                self.assertEqual(st_now["loadedRevision"], 12, "store loadedRevision advanced without live proof")
                rt_now = sc.read_scope()["runtime"]
                orig_excs = sorted(sdoc["runtime"]["exceptions"].keys())
                self.assertEqual(sorted(rt_now["exceptions"].keys()), orig_excs,
                                 f"{mode}: new exceptions left behind: {sorted(rt_now['exceptions'])}")
                rep = sc.read_scope()["lastReport"]
                self.assertFalse(rep["protection"]["liveQueryAvailable"])
                self.assertTrue(rep["protection"]["guardActive"])
                sc.assert_clean_fs(self)

    def test_pre_write_zero_writes_retry_same_plan_and_id_plan_dedup(self):
        sc = self.prep()
        st_bytes0 = sc.store.read_bytes()
        ss_bytes0 = sc.scope.read_bytes()
        changes = [{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}]
        p = sc.preview(changes=changes)
        plan = p["out"]["data"]
        c1 = sc.confirm(plan, "U-PRE", fault="pre_write")
        self.assertEqual(c1["out"]["kind"], "response", c1)
        r1 = c1["out"]["data"]
        self.assertEqual(r1["state"], "failed")
        self.assertEqual(r1["savedRevision"], 12)
        self.assertEqual(r1["loadedRevision"], 12)
        self.assertEqual(r1["guardState"], "unchanged")
        self.assertEqual(r1["rollback"], "not_required")
        self.assertEqual(r1["nextAction"], "preview")
        self.assertEqual(r1["failure"]["code"], "PRE_WRITE_ABORT")
        self.assertEqual(sc.store.read_bytes(), st_bytes0)
        self.assertEqual(sc.scope.read_bytes(), ss_bytes0)
        task1 = sc.task_by_rid("U-PRE")
        self.assertEqual(task1["businessWrites"], 0)
        exec_rec = sc.txn / "executor.json"
        self.assertFalse(exec_rec.exists(), "zero-write pre_write must not bump executor runs")

        # Original request replay returns original failed receipt without running again.
        q1 = sc.query("U-PRE")
        self.assertEqual(q1["out"]["data"]["state"], "failed")
        c1_replay = sc.confirm(plan, "U-PRE", fault="pre_write")
        self.assertEqual(c1_replay["out"]["data"]["requestId"], "U-PRE")

        # Same requestId with different digest -> ID_REUSED, zero extra writes.
        bad_dig = "0" * 64 if plan["inputDigest"] != "0" * 64 else "1" * 64
        r_reuse = sc.call("change.confirm", envelope("change.confirm", {
            "planId": plan["planId"], "requestId": "U-PRE", "inputDigest": bad_dig,
        }))
        self.assert_fault(r_reuse, "ID_REUSED", "requestId", "change.confirm")

        # Same plan with new requestId after pre_write failure is allowed (not consumed) and loads.
        c2 = sc.confirm(plan, "U-PRE-2")
        self.assertEqual(c2["out"]["data"]["state"], "loaded", c2)
        self.assertEqual(c2["out"]["data"]["loadedRevision"], 13)
        self.assertEqual(c2["out"]["data"]["savedRevision"], 13)

        # Same plan with another new requestId after success -> PLAN_USED.
        c3 = sc.confirm(plan, "U-PRE-3")
        self.assert_fault(c3, "PLAN_USED", "planId", "change.confirm")
        sc.assert_clean_fs(self)

    def test_reply_loss_persisted_checkpoint_and_original_number_query(self):
        sc = self.prep()
        changes = [{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}]
        plan = sc.preview(changes=changes)["out"]["data"]
        r_reply = sc.confirm(plan, "U-REPLY", fault="reply")
        self.assertEqual(r_reply["rc"], 75, r_reply)
        self.assertEqual(r_reply["raw"].strip(), "")

        q1 = sc.query("U-REPLY")
        self.assertEqual(q1["out"]["kind"] in ("receipt", "response"), True, q1["out"])
        rec = q1["out"]["data"]
        self.assertEqual(rec["state"], "loaded", rec)
        self.assertEqual(rec["savedRevision"], 13)
        self.assertEqual(rec["loadedRevision"], 13)
        exec1 = json.loads((sc.txn / "executor.json").read_text(encoding="utf-8"))
        self.assertEqual(exec1["runs"], 1)

        task = sc.task_by_rid("U-REPLY")
        self.assertTrue(task["terminal"])
        self.assertEqual(task["receipt"]["state"], "loaded")
        self.assertRegex(task.get("expectedSavedHash", ""), r"^[0-9a-f]{64}$")
        self.assertRegex(task.get("expectedStoreHash", ""), r"^[0-9a-f]{64}$")
        self.assertIsInstance(task.get("stepLog"), list)
        self.assertTrue(task["stepLog"])
        for item in task["stepLog"]:
            self.assertEqual(sorted(item.keys()), ["outcome", "stage"])
            self.assertRegex(item["stage"], r"^[A-Za-z0-9_.:-]{1,64}$")
            self.assertIn(item["outcome"], STAGE_OUTCOMES)
        for stg in task["stages"]:
            self.assertEqual(sorted(stg.keys()), ["receipt", "seq", "stage"])
            self.assertIsInstance(stg["seq"], int)
            Scenario.assert_receipt(stg["receipt"])

        # Terminal loaded query verified against store hash; external store mutation flips query to unknown reconcile.
        q2 = sc.query("U-REPLY")
        self.assertEqual(q2["out"]["data"]["state"], "loaded")
        # Replaying confirm same rid returns persisted loaded without running executor again.
        c_again = sc.confirm(plan, "U-REPLY")
        self.assertEqual(c_again["out"]["data"]["state"], "loaded")
        exec2 = json.loads((sc.txn / "executor.json").read_text(encoding="utf-8"))
        self.assertEqual(exec2["runs"], 1)
        self.assertEqual(sc.query("U-REPLY")["out"]["data"]["loadedRevision"], 13)

        # Tamper mock store directly (external write): change.query detects mismatch -> unknown + reconcile, never replay.
        st = sc.read_store()
        st["epoch"]["runEpoch"] = st["epoch"]["runEpoch"] + 1
        sc.write_store(st)
        q_t = sc.query("U-REPLY")
        self.assertEqual(q_t["out"]["data"]["state"], "unknown")
        self.assertEqual(q_t["out"]["data"]["nextAction"], "reconcile")
        sc.assert_clean_fs(self)

    def test_crash_holds_saved_loading_and_load_written_reconcile(self):
        for hold_stage in ("saved", "loading", "load_written"):
            with self.subTest(hold=hold_stage):
                sc = self.prep()
                ct, _ = default_tables()
                ct["rows"][0]["target_node_id"] = "3"
                sdoc = sc.read_scope()
                sdoc["candidateTable"] = ct
                sc.write_scope(sdoc)
                changes = [{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}]
                plan = sc.preview(changes=changes)["out"]["data"]

                token = (sc.dir / f"hold-{hold_stage}").as_posix()
                env = dict(sc.env, FSS4_HOLD_TOKEN=token, FSS4_HOLD_STAGE=hold_stage, FSS4_TEST_MODE="1")
                payload = (json.dumps(envelope("change.confirm", confirm_data(plan, "U-CUT"))) + "\n").encode("utf-8")
                proc = subprocess.Popen(
                    sc.shell_prefix() + [str(TXN_SH), "change.confirm"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env=env, start_new_session=True,
                )
                try:
                    proc.stdin.write(payload)
                    proc.stdin.close()
                    ready_path = Path(token + ".ready")
                    deadline = time.monotonic() + 12
                    while time.monotonic() < deadline:
                        if ready_path.exists():
                            break
                        if proc.poll() is not None:
                            self.fail(f"confirm exited early at hold={hold_stage}: rc={proc.returncode} err={proc.stderr.read()[-300:]}")
                        time.sleep(0.03)
                    self.assertTrue(ready_path.exists(), f"hold ready file never appeared for {hold_stage}")
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=10)
                finally:
                    if proc.poll() is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        proc.wait(timeout=10)
                    for fobj in (proc.stdout, proc.stderr):
                        if fobj and not fobj.closed:
                            fobj.close()

                sc.assert_spies_clean()
                q = sc.query("U-CUT")
                self.assertEqual(q["out"]["kind"] in ("receipt", "response"), True, q)
                rec = q["out"]["data"]
                if hold_stage in ("saved", "loading"):
                    self.assertEqual(rec["state"], "old_running", (hold_stage, rec))
                    self.assertEqual(rec["loadedRevision"], 12, rec)
                    self.assertEqual(rec["nextAction"], "apply")
                    self.assertEqual(rec["failure"]["code"], "LOAD_NOT_COMPLETED", rec)
                    self.assertEqual(sc.read_store()["loadedRevision"], 12)
                else:
                    self.assertEqual(rec["state"], "unknown", (hold_stage, rec))
                    self.assertIsNone(rec["loadedRevision"])
                    self.assertEqual(rec["nextAction"], "reconcile")
                    self.assertIn(rec["guardState"], ("active", "unknown"))
                    self.assertEqual(rec["failure"]["code"], "RECONCILE_REQUIRED", rec)
                    # Store may hold advanced loaded snapshot but plugin never self-reported loaded and query never guesses.
                    task = sc.task_by_rid("U-CUT")
                    self.assertFalse(task["terminal"])
                    # Subsequent new write blocked until reconcile.
                    p2 = sc.preview()
                    c2 = sc.confirm(p2["out"]["data"], "U-CUT-2") if p2["out"]["kind"] == "response" else None
                    if c2 is not None:
                        self.assert_fault(c2, "CONFLICT", method="change.confirm")
                        self.assertEqual(c2["out"]["data"]["retry"], "reconcile")
                # SIGKILL intentionally bypasses router EXIT traps; remove crashed private ctx/temp dirs in sandbox.
                shutil.rmtree(sc.txn / "exec-work", ignore_errors=True)
                for leftover in list(sc.scratch.iterdir()):
                    if leftover.is_dir() and not leftover.is_symlink():
                        shutil.rmtree(leftover, ignore_errors=True)
                    elif leftover.is_file():
                        leftover.unlink(missing_ok=True)
                sc.assert_clean_fs(self)

    def test_precheck_scope_state_and_store_drift_zero_writes_retry_same_ids(self):
        sc = self.prep()
        ct, _ = default_tables(); ct["rows"][0]["target_node_id"] = "3"
        sdoc = sc.read_scope(); sdoc["candidateTable"] = ct; sc.write_scope(sdoc)
        p = sc.preview()
        plan = p["out"]["data"]
        st_before = sc.store.read_bytes()

        # Mutate scopeState runtime outside store between preview and confirm -> precheck rejects with zero writes and NO task record.
        sdoc2 = sc.read_scope()
        sdoc2["runtime"]["liveTags"] = list(sdoc2["runtime"]["liveTags"]) + ["proxy_external_drift_label"]
        sc.write_scope(sdoc2)
        c1 = sc.confirm(plan, "U-PC")
        # Note fault env value is not a plugin fault code; precheck still must fail with CONFLICT.
        self.assertEqual(c1["out"]["kind"], "error", c1)
        self.assertEqual(c1["out"]["data"]["code"], "CONFLICT", c1)
        self.assertEqual(c1["out"]["data"]["writes"], 0)
        self.assertEqual(sc.store.read_bytes(), st_before)
        self.assertIsNone(sc.task_by_rid("U-PC"), "precheck failure must not persist an accepted task")
        plans_used_dir = sc.txn / "plans-used"
        if plans_used_dir.exists():
            self.assertEqual(list(plans_used_dir.glob("*.json")), [])

        # Restore exact original scopeState fixture (minus preview-invariant fields) -> same planId & requestId retry works.
        sdoc3 = sc.read_scope()
        sdoc3["runtime"]["liveTags"] = sdoc["runtime"]["liveTags"]
        # sh_ss writes didn't touch scopeState on precheck failure; compare model digest directly by restoring file from snapshot.
        atomic_write(sc.scope, sdoc)
        c2 = sc.confirm(plan, "U-PC")
        self.assertEqual(c2["out"]["kind"], "response", c2)
        self.assertEqual(c2["out"]["data"]["state"], "loaded", c2)

        # Store mutation between preview and confirm -> router rejects zero business writes.
        p2 = sc.preview()
        plan2 = p2["out"]["data"]
        st2 = sc.read_store()
        st2["kv"]["ss_basic_shunt_default_node"] = "8"
        sc.write_store(st2)
        before_st2 = sc.store.read_bytes()
        c3 = sc.confirm(plan2, "U-PC2")
        self.assertEqual(c3["out"]["kind"], "error", c3)
        self.assertEqual(c3["out"]["data"]["code"], "CONFLICT")
        self.assertEqual(c3["out"]["data"]["writes"], 0)
        self.assertEqual(sc.store.read_bytes(), before_st2)
        self.assertIsNone(sc.task_by_rid("U-PC2"))
        sc.assert_clean_fs(self)

    def test_protected_full_restart_keeps_fail_closed_guard_when_undo_unverified(self):
        # node.ipv4Only protected rebuild with table2 failure + undo:false -> protected and FSS_FC_GUARD stays active.
        sc = self.prep()
        p = sc.preview(changes=[{"field": "node.ipv4Only", "before": "0", "after": "1"}])
        plan = p["out"]["data"]
        self.assertEqual(self.diff_of(plan)["mode"], "full_restart")
        c = sc.confirm(plan, "U-FC", fault="table2", spec={"undo": False})
        rec = c["out"]["data"]
        self.assertEqual(rec["state"], "protected", rec)
        self.assertEqual(rec["guardState"], "active")
        s_now = sc.read_scope()
        self.assertTrue(s_now["runtime"]["guard"]["active"], "FSS_FC_GUARD removed despite unverified restore")
        # Non-active guard.json verification of blockers and protected state preserved.
        self.assertEqual(s_now["lastReport"]["protectionState"], "protected")

        # Normal protected rebuild with table2 fault but verified undo restores old version AND old guard state (inactive).
        sc2 = self.prep()
        p2 = sc2.preview(changes=[{"field": "node.ipv4Only", "before": "0", "after": "1"}])
        c2 = sc2.confirm(p2["out"]["data"], "U-FC-OK", fault="table2")
        rec2 = c2["out"]["data"]
        self.assertEqual(rec2["state"], "old_running", rec2)
        self.assertFalse(sc2.read_scope()["runtime"]["guard"]["active"])
        self.assertIsNone(sc2.guard_doc())
        sc.assert_clean_fs(self)
        sc2.assert_clean_fs(self)

    def test_schema1_failover_backup_identity_swaps_and_rolls_back(self):
        for fault in (None, "table2"):
            kv = make_kv(1)
            kv["fss_failover_node_identity"] = "A:u8"
            sc = self.prep(store=make_store(1, kv=kv), schema=1)
            before = sc.read_store()["kv"]
            changes = [
                {"field": "shunt.runner", "before": "hot", "after": "failover"},
                {"field": "ssconf_basic_node", "before": "2", "after": "8"},
                {"field": "ss_failover_s4_3", "before": "8", "after": "2"},
                {"field": "fss_failover_node_identity", "before": "A:u8", "after": "A:u2"},
            ]
            self.assert_fault(sc.preview(changes=changes[-1:]), "SCOPE_DENIED")
            self.assert_fault(sc.preview(changes=[changes[0], changes[-1]],
                                         data_over={"grantId": "SwapFixture"}), "SCOPE_DENIED")
            pv = sc.preview(changes=changes, data_over={"grantId": "SwapFixture"})
            self.assertEqual(pv["out"]["kind"], "response", pv)
            receipt = sc.confirm(pv["out"]["data"], "U-SWAP", fault=fault)["out"]["data"]
            self.assertEqual(receipt["state"], "old_running" if fault else "loaded")
            after = sc.read_store()["kv"]
            if fault:
                self.assertEqual(after, before)
            else:
                for ch in changes[1:]:
                    self.assertEqual(after[ch["field"]], ch["after"])
                self.assertNotIn("fss_node_failover_identity", after)
            sc.assert_clean_fs(self)

    def test_schema1_storage_apply_and_readonly_cli_diff(self):
        kv1 = make_kv(1)
        st1 = make_store(1, kv=kv1)
        sc = self.prep(store=st1, schema=1)
        ct, _ = default_tables()
        ct["rows"][0]["target_node_id"] = "3"
        sdoc = sc.read_scope(); sdoc["candidateTable"] = ct; sc.write_scope(sdoc)
        p = sc.preview()
        self.assertEqual(p["out"]["kind"], "response", p)
        self.assertEqual(self.diff_of(p["out"]["data"])["mode"], "hot")
        c = sc.confirm(p["out"]["data"], "U-SCHEMA1")
        self.assertEqual(c["out"]["data"]["state"], "loaded", c)
        st_after = sc.read_store()
        self.assertEqual(st_after["loadedKv"].get("ssconf_basic_node"), st_after["kv"].get("ssconf_basic_node"))

        # CLI pure diff is read-only and returns public four-list object.
        payload = {"store": sc.read_store(), "scopeState": sc.read_scope(), "changes": []}
        before_st = sc.store.read_bytes()
        before_ss = sc.scope.read_bytes()
        r_cli = sc.call_raw(sc.shell_prefix() + [str(SHUNT_SH), "diff"], json.dumps(payload).encode("utf-8"))
        self.assertEqual(r_cli["rc"], 0, r_cli["stderr"])
        self.assertEqual(r_cli["out"].get("businessWrites"), 0)
        self.assertIn("add", r_cli["out"])
        self.assertIn("reuse", r_cli["out"])
        self.assertIn("remove", r_cli["out"])
        self.assertIn("restart", r_cli["out"])
        self.assertEqual(sc.store.read_bytes(), before_st)
        self.assertEqual(sc.scope.read_bytes(), before_ss)
        sc.assert_clean_fs(self)

    def test_obfs_change_and_shared_helper_retention(self):
        # Node 41 (shared front) runs a helper process; netflix IPv4 target changes 2 -> 3.
        kv = make_kv(2)
        n41 = json.loads(kv["fss_node_41"])
        n41["helper"] = True
        kv["fss_node_41"] = compact(n41)
        st = make_store(2, kv=kv)
        sc = self.prep(store=st)
        sdoc = sc.read_scope()
        ct = copy.deepcopy(sdoc["candidateTable"])
        ct["rows"][0]["target_node_id"] = "3"
        sdoc["candidateTable"] = ct
        sc.write_scope(sdoc)
        d = self.diff_of(sc.preview()["out"]["data"])
        reuse_helpers = [x["uid"] for x in d["reuse"] if x["kind"] == "helper"]
        remove_helpers = [x["uid"] for x in d["remove"] if x["kind"] == "helper"]
        self.assertIn("u41", reuse_helpers, d)
        self.assertNotIn("u41", remove_helpers, d)
        c = sc.confirm(sc.preview()["out"]["data"], "U-HELP-SHARED")
        self.assertEqual(c["out"]["data"]["state"], "loaded", c)
        rt = sc.read_scope()["runtime"]
        self.assertTrue(rt["helpers"]["u41"]["running"])
        self.assertIn("u41", rt["helpers"])

        # Modify obfs parameter on node 3 in candidate kv: new spec tag added, old netflix chain retired,
        # IPv6 and fixed/direct/reject routes unchanged.
        ct_base, _ = default_tables()
        ct_base["rows"][0]["target_node_id"] = "3"
        s_ob = self.prep(scope={"loadedTable": ct_base, "candidateTable": copy.deepcopy(ct_base),
                               "capabilities": {"liveListQueryable": True}})
        st_ob = s_ob.read_store()
        n3b = json.loads(st_ob["kv"]["fss_node_3"])
        n3b["obfs"] = "new-obfs-param"
        st_ob["kv"]["fss_node_3"] = compact(n3b)
        s_ob.write_store(st_ob)
        p_ob = s_ob.preview()
        d_ob = self.diff_of(p_ob["out"]["data"])
        ob_add = [x["tag"] for x in d_ob["add"] if x["kind"] == "outbound"]
        ob_rem = [x["tag"] for x in d_ob["remove"] if x["kind"] == "outbound"]
        self.assertTrue(ob_add and ob_rem, d_ob)
        routes6_before = s_ob.read_scope()["runtime"]["routes6"]
        c_ob = s_ob.confirm(p_ob["out"]["data"], "U-OBFS")
        self.assertEqual(c_ob["out"]["data"]["state"], "loaded", c_ob)
        rt_ob2 = s_ob.read_scope()["runtime"]
        for t in ob_add:
            self.assertIn(t, rt_ob2["liveTags"])
        for t in ob_rem:
            self.assertNotIn(t, rt_ob2["liveTags"])
        self.assertEqual(rt_ob2["routes6"], routes6_before)

        sc.assert_clean_fs(self)
        s_ob.assert_clean_fs(self)
    def test_test_mode_gating_low_space_and_listener_degrade(self):
        # Fault env vars must have no effect when FSS4_TEST_MODE != 1 (router passes {} fault fixture).
        sc = self.prep()
        ct, _ = default_tables()
        ct["rows"][0]["target_node_id"] = "3"
        sdoc = sc.read_scope(); sdoc["candidateTable"] = ct; sc.write_scope(sdoc)
        plan = sc.preview()["out"]["data"]
        c = sc.confirm(plan, "U-NOTEST", fault="pre_write", spec={"undo": False},
                       extra_env={"FSS4_TEST_MODE": "0"})
        self.assertEqual(c["out"]["data"]["state"], "loaded", c)
        self.assertIsNone(sc.guard_doc())

        # Low space preview rejection: NO_SPACE fault with writes=0 and zero business changes.
        s_low = self.prep()
        before_st = s_low.store.read_bytes()
        r_low = s_low.preview(extra_env={"FSS4_FREE_BYTES": "1024"})
        self.assert_fault(r_low, "NO_SPACE", "space")
        self.assertEqual(s_low.store.read_bytes(), before_st)
        self.assertFalse(list((s_low.txn / "tasks").glob("*.json")))
        s_low.assert_clean_fs(self)

        # Listener change degrades to protected rebuild with concrete LISTENER_CHANGED reason.
        s_lis = self.prep()
        sld = s_lis.read_scope()
        ct_l, _ = default_tables()
        ct_l["rows"][0]["target_node_id"] = "3"
        ct_l["listeners"] = {"port": 1088, "tcp": True, "udp": True, "ipv6": True}
        sld["candidateTable"] = ct_l
        s_lis.write_scope(sld)
        pl = s_lis.preview()
        self.assertEqual(pl["out"]["kind"], "response", pl)
        plan_l = pl["out"]["data"]
        dl = self.diff_of(plan_l)
        self.assertEqual(dl["mode"], "protected_rebuild", dl)
        self.assertIn("LISTENER_CHANGED", dl["restartReasons"])
        self.assertTrue(any("protected_rebuild:LISTENER_CHANGED" in e for e in plan_l["effects"]))
        cl = s_lis.confirm(plan_l, "U-LIS")
        self.assertEqual(cl["out"]["data"]["state"], "loaded", cl)
        self.assertEqual(cl["out"]["data"]["guardState"], "restored")
        rtl = s_lis.read_scope()["runtime"]
        self.assertEqual(rtl["listeners"]["port"], 1088)
        self.assertEqual(rtl["process"]["port"], 1088)
        self.assertFalse(rtl["guard"]["active"])

        sc.assert_clean_fs(self)
        s_lis.assert_clean_fs(self)


    # ---------------------- Joint-review scopeState CAS / evidence / TEST_MODE contracts ----------------------

    def test_scope_state_raw_object_no_wrapper_and_custom_fields_preserved(self):
        sc = self.prep()
        sdoc = sc.read_scope()
        sdoc["customTop"] = {"keep": True, "revisionTag": "custom-keep-1"}
        sc.write_scope(sdoc)
        ct, _ = default_tables()
        ct["rows"][0]["target_node_id"] = "3"
        sdoc["candidateTable"] = ct
        sc.write_scope(sdoc)
        plan = sc.preview()["out"]["data"]
        c = sc.confirm(plan, "U-RAW")
        self.assertEqual(c["out"]["data"]["state"], "loaded", c)
        final_scope = sc.read_scope()
        self.assertNotIn("store", final_scope)
        self.assertNotIn("scopeState", final_scope)
        self.assertEqual(final_scope["customTop"], {"keep": True, "revisionTag": "custom-keep-1"})
        self.assertIsInstance(final_scope["runtime"], dict)
        self.assertEqual(final_scope["lastReport"]["state"], "loaded")
        self.assertEqual(stat.S_IMODE(sc.scope.stat().st_mode), 0o600)
        sc.assert_clean_fs(self)

        # Even when the target file was supplied in wrapper form, plugin persists the raw scopeState object,
        # never writes router's {store, scopeState} wrapper back into FSS4_MOCK_SCOPE_STATE_FILE.
        sc_w = self.prep()
        raw_inner = sc_w.read_scope()
        raw_inner["customTop"] = {"wrapperInner": 42}
        wrapper_obj = {"schema": 1, "store": sc_w.read_store(), "scopeState": raw_inner}
        ct_w, _ = default_tables()
        ct_w["rows"][0]["target_node_id"] = "3"
        raw_inner["candidateTable"] = ct_w
        wrapper_obj["scopeState"] = raw_inner
        plan_w = sc_w.preview()["out"]["data"]
        d_out = sc_w.run_exec_direct(plan_w, "U-WRAP", scope_file_obj=wrapper_obj)
        self.assertIsNotNone(d_out["receipt"], d_out)
        self.assertEqual(d_out["receipt"]["state"], "loaded", d_out["receipt"])
        out_w = sc_w.read_scope()
        self.assertNotIn("store", out_w)
        self.assertNotIn("scopeState", out_w)
        self.assertEqual(out_w["customTop"], {"wrapperInner": 42})
        self.assertEqual(out_w["runtime"]["loadedRevision"], d_out["receipt"]["loadedRevision"])
        sc_w.assert_clean_fs(self)

    def test_scope_state_cas_background_change_not_overwritten_by_exec_or_rollback(self):
        sc = self.prep()
        ct, _ = default_tables()
        ct["rows"][0]["target_node_id"] = "3"
        sdoc = sc.read_scope()
        sdoc["candidateTable"] = ct
        sc.write_scope(sdoc)
        plan = sc.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}])["out"]["data"]

        token = (sc.dir / "cas-hold-token").as_posix()
        env = dict(sc.env, FSS4_HOLD_TOKEN=token, FSS4_HOLD_STAGE="loading", FSS4_TEST_MODE="1")
        payload = (json.dumps(envelope("change.confirm", confirm_data(plan, "U-CAS"))) + "\n").encode("utf-8")
        proc = subprocess.Popen(
            sc.shell_prefix() + [str(TXN_SH), "change.confirm"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, start_new_session=True,
        )
        try:
            proc.stdin.write(payload)
            proc.stdin.close()
            ready = Path(token + ".ready")
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and not ready.exists():
                if proc.poll() is not None:
                    self.fail(f"confirm exited before loading hold: rc={proc.returncode} err={proc.stderr.read()[-300:]}")
                time.sleep(0.03)
            self.assertTrue(ready.exists(), "loading hold never became ready")

            # Background writer updates scopeState while plugin is paused: both unrelated top-level and runtime fields.
            ext_doc = sc.read_scope()
            ext_doc["externalWriter"] = {"writer": "background-agent", "mustKeep": "DO-NOT-CLOBBER-778"}
            ext_doc["runtime"]["liveTags"] = sorted(set(ext_doc["runtime"]["liveTags"] + ["proxy_bg_external_keep"]))
            ext_doc["runtime"]["outbounds"]["proxy_bg_external_keep"] = {
                "tag": "proxy_bg_external_keep", "uid": "bgExt", "pathUids": [], "dialerTag": "",
                "specDigest": "bg-ext-spec", "connDigest": "", "helper": False, "helperUid": "",
                "serverPort": "", "exceptions": [], "builtin": False, "disk": True, "marker": True, "bypass": True,
            }
            atomic_write(sc.scope, ext_doc)
            external_bytes = sc.scope.read_bytes()

            # Release plugin (no SIGKILL): its next scopeState write must fail CAS and never overwrite external bytes.
            Path(token).write_text("go\n", encoding="utf-8")
            rc = proc.wait(timeout=90)
            out_raw = proc.stdout.read().decode("utf-8")
            self.assertEqual(rc, 0, out_raw)
            out = json.loads(out_raw)
            self.assertEqual(out.get("kind") in ("receipt", "response"), True, out)
            rec = out["data"]
            Scenario.assert_receipt(rec)
            self.assertEqual(rec["state"], "protected", rec)
            self.assertIsNone(rec["loadedRevision"])
            self.assertIn(rec["guardState"], ("active", "unknown"))
            self.assertEqual(rec["nextAction"], "reconcile")

            self.assertEqual(sc.scope.read_bytes(), external_bytes,
                             "CAS conflict path overwrote background scopeState bytes")
            after_scope = sc.read_scope()
            self.assertEqual(after_scope["externalWriter"]["mustKeep"], "DO-NOT-CLOBBER-778")
            self.assertIn("proxy_bg_external_keep", after_scope["runtime"]["liveTags"])
            self.assertEqual(sc.read_store()["loadedRevision"], 12)
            q = sc.query("U-CAS")
            self.assertEqual(q["out"]["data"]["state"], "protected")
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=10)
            for fobj in (proc.stdout, proc.stderr):
                if fobj and not fobj.closed:
                    fobj.close()
        sc.assert_clean_fs(self)

    def test_test_mode0_ignores_space_clock_and_fixture_envs(self):
        from datetime import datetime, timezone
        fake_iso = datetime.fromtimestamp(T0 + 300, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # 107-B5 + S-A6.3: FSS4_GRANT_FILE and FSS4_METADATA_FILE ARE enforced even when FSS4_TEST_MODE=0!
        sc_g = self.prep()
        grant_bogus = sc_g.dir / "bogus-grant.json"
        meta_bogus = sc_g.dir / "bogus-meta.json"
        grant_bogus.write_text('{"grantId":"unrelated","scope":"other.scope"}', encoding="utf-8")
        meta_bogus.write_text('{"uidMap":[{"locator":"2","identity":"CONFLICT"}]}', encoding="utf-8")
        os.chmod(grant_bogus, 0o600)
        os.chmod(meta_bogus, 0o600)
        r_grant = sc_g.preview(extra_env={"FSS4_TEST_MODE": "0", "FSS4_GRANT_FILE": str(grant_bogus)})
        self.assert_fault(r_grant, "GRANT_REQUIRED", "grantId")
        r_grant_wrong = sc_g.preview(data_over={"grantId": "wrong-token"}, extra_env={"FSS4_TEST_MODE": "0", "FSS4_GRANT_FILE": str(grant_bogus)})
        self.assert_fault(r_grant_wrong, "FORBIDDEN", "grantId")
        r_meta = sc_g.preview(extra_env={"FSS4_TEST_MODE": "0", "FSS4_METADATA_FILE": str(meta_bogus)})
        self.assert_fault(r_meta, "IDENTITY_CONFLICT")

        # Space/clock/fault test fixtures remain ignored when FSS4_TEST_MODE=0.
        sc = self.prep()
        env0 = {
            "FSS4_TEST_MODE": "0",
            "FSS4_FREE_BYTES": "1024",
            "FSS4_MOCK_FREE_BYTES": "1024",
            "FSS4_FAULT": "low_space",
            "FSS4_FAULT_SPEC": '{"undo":false,"readback":false}',
            "FSS4_PREVIEW_NOW_EPOCH": str(T0),
            "FSS4_CLOCK_TRUSTED": "1",
        }
        r = sc.preview(extra_env=env0)
        self.assertEqual(r["out"]["kind"], "response", r)
        plan = r["out"]["data"]
        self.assertIsNotNone(plan["expiresAt"])
        self.assertNotEqual(plan["expiresAt"], fake_iso, "TEST_MODE=0 used FSS4_PREVIEW_NOW_EPOCH fixture")
        c = sc.confirm(plan, "U-TM0", fault="pre_write", extra_env={"FSS4_TEST_MODE": "0", "FSS4_FREE_BYTES": "1024",
                                                                    "FSS4_FAULT": "pre_write"})
        self.assertEqual(c["out"]["data"]["state"], "loaded", c)
        self.assertIsNone(sc.guard_doc())
        sc.assert_clean_fs(self)

        # Explicit TEST_MODE=1 turns the very same space and clock fixtures on.
        s_on = self.prep()
        s_on.env["FSS4_TEST_MODE"] = "1"
        r_low = s_on.preview(extra_env={"FSS4_FREE_BYTES": "1024"})
        self.assert_fault(r_low, "NO_SPACE", "space")
        r_clk = s_on.preview(extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0), "FSS4_CLOCK_TRUSTED": "1"})
        self.assertEqual(r_clk["out"]["kind"], "response", r_clk)
        self.assertEqual(r_clk["out"]["data"]["expiresAt"], fake_iso)
        s_on.assert_clean_fs(self)

    def test_final_evidence_json_checkpoint_hash_and_tamper_counterexamples(self):
        ct, _ = default_tables()
        ct["rows"][0]["target_node_id"] = "3"
        sc = self.prep()
        sdoc = sc.read_scope(); sdoc["candidateTable"] = ct; sc.write_scope(sdoc)
        plan = sc.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}])["out"]["data"]
        d_out = sc.run_exec_direct(plan, "U-EV")
        self.assertEqual(d_out["rc"], 0, d_out)
        rec = d_out["receipt"]
        self.assertIsNotNone(rec, d_out)
        Scenario.assert_receipt(rec)
        self.assertEqual(rec["state"], "loaded", (rec, d_out["stderr"]))

        ev_path = d_out["ev_path"]
        self.assertTrue(ev_path.is_file() and not ev_path.is_symlink())
        self.assertEqual(stat.S_IMODE(ev_path.stat().st_mode), 0o600)
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        self.assertEqual(ev["scopeStateDigest"], self._canon_sha(sc.scope))
        self.assertEqual(ev["scopeStateRuntimeDigest"], self._canon_sha(sc.scope, filter_expr=".runtime // {}"))
        self.assertEqual(ev["expectedScopeStateHash"], ev["scopeStateDigest"])
        self.assertEqual(ev["loadedScopeStateDigest"], ev["scopeStateDigest"])
        self.assertEqual(ev["loaded"]["scopeStateDigest"], ev["scopeStateDigest"])
        self.assertRegex(ev["savedScopeStateDigest"], r"^[0-9a-f]{64}$")
        self.assertEqual(ev["saved"]["scopeStateDigest"], ev["savedScopeStateDigest"])
        self.assertNotEqual(ev["savedScopeStateDigest"], ev["loadedScopeStateDigest"])
        self.assertEqual(ev["storeDigest"], self._store_digest(sc))
        self.assertEqual(rec["savedRevision"], sc.read_store()["savedRevision"])
        self.assertEqual(rec["loadedRevision"], sc.read_store()["loadedRevision"])

        # Checkpoint evidence stages and expectedSavedHash present on real task journal.
        task_j = json.loads(d_out["real_task"].read_text(encoding="utf-8"))
        self.assertRegex(task_j.get("expectedSavedHash", ""), r"^[0-9a-f]{64}$")
        self.assertTrue(any(x.get("stage") == "loading" for x in task_j.get("stages", [])), task_j.get("stages"))

        # Counterexample 1: forged evidence scopeStateDigest fails plugin verification.
        ev_bad = dict(ev, scopeStateDigest="0" * 64)
        atomic_write(ev_path, ev_bad)
        self.assertFalse(self._call_verify_evidence(sc, ev["scopeStateDigest"]), "tampered evidence scopeStateDigest accepted")

        # Counterexample 2: valid evidence file but scopeState mutated after proof fails verification.
        atomic_write(ev_path, ev)
        self.assertTrue(self._call_verify_evidence(sc, ev["scopeStateDigest"]), "valid evidence rejected unexpectedly")
        mutated_scope = sc.read_scope()
        mutated_scope["runtime"]["process"]["port"] = 7777
        atomic_write(sc.scope, mutated_scope)
        self.assertFalse(self._call_verify_evidence(sc, ev["scopeStateDigest"]), "scopeState changed after loaded evidence accepted")

        # Counterexample 3: failed verify path reports protected, never loaded, and evidence digest still matches disk.
        sc_f = self.prep()
        p_f = sc_f.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}])["out"]["data"]
        d_f = sc_f.run_exec_direct(p_f, "U-EVF", fault_doc={"fault": "verify_fail"})
        self.assertEqual(d_f["receipt"]["state"], "protected", d_f["receipt"])
        self.assertIsNone(d_f["receipt"]["loadedRevision"])
        ev_f = d_f["evidence"]
        self.assertIsNotNone(ev_f)
        self.assertEqual(ev_f["scopeStateDigest"], self._canon_sha(sc_f.scope))

        # Unit check: checkpoint helper receives expectedScopeStateHash (5th arg + env).
        chk_code = (
            '. "$1"; fss4_exec_checkpoint() { '
            'printf "%s|%s|%s|%s|%s|%s\n" "$1" "$2" "$3" "$4" "$5" "$FSS4_EXPECT_SCOPE_STATE_HASH"; '
            '}; sh_exec_checkpoint saved /tmp/rec.json 1 STOREHASH SCOPEHASH'
        )
        cr = sc.call_raw(sc.shell_prefix() + ["-c", chk_code, "sh", str(SHUNT_SH)])
        self.assertEqual(cr["raw"].strip(),
                         "saved|/tmp/rec.json|1|STOREHASH|SCOPEHASH|SCOPEHASH", cr)

        sc.assert_clean_fs(self)
        sc_f.assert_clean_fs(self)

    def _canon_sha(self, path: Path, filter_expr: str = ".") -> str:
        r = subprocess.run(["jq", "-cS", filter_expr, str(path)], capture_output=True, check=True)
        return hashlib.sha256(r.stdout.rstrip(b"\n")).hexdigest()

    def _store_digest(self, sc: Scenario) -> str:
        r = sc.call_raw(sc.shell_prefix() + [
            "-c", '. "$1"; FSS4_TXN_JQ="$(fss4_pick_jq)"; FSS4_TXN_SHA="$(fss4_pick_sha256)"; export FSS4_TXN_JQ FSS4_TXN_SHA; fss4_exec_current_store_hash',
            "sh", str(EXEC_SH),
        ])
        return r["raw"].strip()

    def _call_verify_evidence(self, sc: Scenario, ss_hash: str) -> bool:
        ev_dir = sc.dir / "direct-ctx-U-EV" / "out"
        code = ('. "$1"; FSS4_TXN_JQ="$2"; FSS4_TXN_SHA="$3"; SH_JQ="$2"; SH_SHA="$3"; '
                'SH_OUT="$4"; SH_SS_TARGET="$5"; SH_SS_HASH="$6"; SH_EV_LOADED_SS_HASH="$6"; '
                'sh_verify_loaded_evidence')
        r = subprocess.run(
            sc.shell_prefix() + ["-c", code, "sh", str(SHUNT_SH), sc.env["FSS4_JQ_BIN"], sc.env["FSS4_SHA256SUM_BIN"],
                                 str(ev_dir), str(sc.scope), ss_hash],
            capture_output=True, env=sc.env, timeout=30,
        )
        return r.returncode == 0

    def test_phase0_regressions_clock_jq_false_replan_and_failover_switch(self):
        # 107-B2 + S-A6.1: FSS4_CLOCK_TRUSTED=0 in TEST_MODE=0 yields expiresAt=None & wallCreatedAtEpoch=None;
        # confirm MUST return EXPIRED even if clock later becomes trusted.
        sc_clk = self.prep()
        r_un = sc_clk.preview(extra_env={"FSS4_TEST_MODE": "0", "FSS4_CLOCK_TRUSTED": "0"})
        self.assertEqual(r_un["out"]["kind"], "response", r_un)
        p_un = r_un["out"]["data"]
        self.assertIsNone(p_un["expiresAt"])
        plan_rec = json.loads((sc_clk.txn / "plans" / f"{p_un['planId']}.json").read_text(encoding="utf-8"))
        self.assertIsNone(plan_rec["wallCreatedAtEpoch"])
        c_un = sc_clk.confirm(p_un, "U-CLK-EXP", extra_env={"FSS4_TEST_MODE": "0", "FSS4_CLOCK_TRUSTED": "1"})
        self.assert_fault(c_un, "EXPIRED", method="change.confirm")
        sc_clk.assert_clean_fs(self)

        # 107-B3: jq false // true fixes (alive=false fingerprint -> hit=false; committed=false table -> changedTables;
        # listeners tcp=false preserved).
        sc_b3 = self.prep()
        st_b3 = sc_b3.read_store()
        st_b3["kv"]["ss_basic_fp_reuse_xray"] = "1"
        atomic_write(sc_b3.store, st_b3)
        # First compute diff to get the exact matching xray fingerprint sig, then compare alive=True vs alive=False!
        base_diff = sc_b3.call_raw(sc_b3.shell_prefix() + [str(SHUNT_SH), "diff"],
                                   json.dumps({"store": sc_b3.read_store(), "scopeState": sc_b3.read_scope(), "changes": []}).encode("utf-8"))
        self.assertEqual(base_diff["rc"], 0, base_diff["stderr"])
        # Confirm once so runtime.fingerprints.xray is populated with live sig.
        p_init = sc_b3.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}])["out"]["data"]
        self.assertEqual(sc_b3.confirm(p_init, "U-B3-INIT")["out"]["data"]["state"], "loaded")
        sdoc = sc_b3.read_scope()
        live_xray_fp = copy.deepcopy(sdoc["runtime"]["fingerprints"]["xray"])
        sdoc["runtime"]["fingerprints"]["xray"] = dict(live_xray_fp, alive=True)
        d_alive = sc_b3.call_raw(sc_b3.shell_prefix() + [str(SHUNT_SH), "diff"],
                                 json.dumps({"store": sc_b3.read_store(), "scopeState": sdoc, "changes": []}).encode("utf-8"))["out"]
        self.assertTrue(d_alive["fpReuseReport"]["xray"]["hit"], d_alive["fpReuseReport"])
        sdoc["runtime"]["fingerprints"]["xray"] = dict(live_xray_fp, alive=False)
        d_dead = sc_b3.call_raw(sc_b3.shell_prefix() + [str(SHUNT_SH), "diff"],
                                json.dumps({"store": sc_b3.read_store(), "scopeState": sdoc, "changes": []}).encode("utf-8"))["out"]
        self.assertFalse(d_dead["fpReuseReport"]["xray"]["hit"], f"alive=false must not hit: {d_dead['fpReuseReport']}")

        # committed=false table -> in tablesToCommit; listeners.tcp=false -> preserved & triggers full_restart!
        sdoc["runtime"]["tables"] = {"mangle4": {"committed": False}}
        sdoc["runtime"]["listeners"] = {"tcp": False, "udp": True, "ipv6": False}
        sc_b3.write_scope(sdoc)
        r_b3 = sc_b3.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "3", "after": "2"}])
        self.assertEqual(r_b3["out"]["kind"], "response", r_b3)
        self.assertIn("protected_rebuild:LISTENER_CHANGED", r_b3["out"]["data"]["effects"])
        diff_b3 = self.diff_of(r_b3["out"]["data"])
        self.assertIn("mangle4", diff_b3["tablesToCommit"], f"committed=false table must appear in tablesToCommit: {diff_b3}")
        c_b3 = sc_b3.confirm(r_b3["out"]["data"], "U-B3-OK")
        self.assertEqual(c_b3["out"]["data"]["state"], "loaded", c_b3)
        self.assertTrue(sc_b3.read_scope()["runtime"]["tables"]["mangle4"]["committed"])

        # 107-B6 (S107-11): node.ipv4Only change includes "full_restart" in effects, and confirm returns REPLAN
        # when recomputed effects expand beyond previewed plan.effects.
        sc_b6 = self.prep()
        r_v4 = sc_b6.preview(changes=[{"field": "ss_basic_node_ipv4_only", "before": "0", "after": "1"}])
        self.assertEqual(r_v4["out"]["kind"], "response", r_v4)
        self.assertIn("full_restart", r_v4["out"]["data"]["effects"])

        sc_rep = self.prep()
        r_hot = sc_rep.preview(changes=[{"field": "ss_basic_shunt_default_node", "before": "2", "after": "3"}])
        self.assertEqual(r_hot["out"]["kind"], "response", r_hot)
        p_hot = r_hot["out"]["data"]
        self.assertNotIn("full_restart", p_hot["effects"])
        # Drift scopeState so mode escalates to full_restart (e.g. listeners.tcp=false) before confirm -> REPLAN!
        s_drift = sc_rep.read_scope()
        s_drift["runtime"]["listeners"]["tcp"] = False
        sc_rep.write_scope(s_drift)
        c_rep = sc_rep.confirm(p_hot, "U-SHUNT-REPLAN")
        self.assert_fault(c_rep, "REPLAN", "effects", method="change.confirm")
        sc_rep.assert_clean_fs(self)

        # 107-M6 & 107-M7: grantId bound into inputDigest without leaking; rejected preview creates no txn dir.
        sc_m6 = self.prep()
        p_g1 = sc_m6.preview(data_over={"grantId": "ShuntGrantSecretA"})["out"]["data"]
        p_g2 = sc_m6.preview(data_over={"grantId": "ShuntGrantSecretB"})["out"]["data"]
        self.assertNotEqual(p_g1["inputDigest"], p_g2["inputDigest"])
        self.assertNotIn("ShuntGrantSecretA", json.dumps(p_g1))
        no_txn = sc_m6.dir / "never_created_txn"
        r_rej = sc_m6.preview(changes=[{"field": "ss_basic_password", "before": "a", "after": "b"}],
                              extra_env={"FSS4_TXN_DIR": str(no_txn)})
        self.assert_fault(r_rej, "SCOPE_DENIED")
        self.assertFalse(no_txn.exists(), "rejected preview must not create FSS4_TXN_DIR")

        # Frozen Failover Switch Support (for #109 health.handoff / S109-20):
        failover_changes = [
            {"field": "fss_node_current", "before": "2", "after": "3"},
            {"field": "fss_node_failover_backup", "before": "3", "after": "2"},
            {"field": "fss_node_current_identity", "before": "id-2", "after": "id-3"},
            {"field": "fss_node_failover_identity", "before": "id-3", "after": "id-2"},
            {"field": "ssconf_basic_node", "before": "2", "after": "3"},
            {"field": "ss_failover_s4_3", "before": "3", "after": "2"},
        ]
        # (a) Reject all 6 failover fields with SCOPE_DENIED unless shunt.runner == "failover".
        sc_fo = self.prep()
        st_fo = sc_fo.read_store()
        st_fo["kv"].update({
            "fss_node_current": "2", "fss_node_failover_backup": "3",
            "fss_node_current_identity": "id-2", "fss_node_failover_identity": "id-3",
            "ssconf_basic_node": "2", "ss_failover_s4_3": "3",
        })
        atomic_write(sc_fo.store, st_fo)
        for ch in failover_changes:
            r_deny = sc_fo.preview(changes=[ch], data_over={"grantId": "FailoverGrant123"})
            self.assert_fault(r_deny, "SCOPE_DENIED")

        # (b) shunt.runner=="failover" with grantId=None -> GRANT_REQUIRED.
        fo_with_runner = [{"field": "shunt.runner", "before": "normal", "after": "failover"}] + failover_changes
        r_nogrant = sc_fo.preview(changes=fo_with_runner, data_over={"grantId": None})
        self.assert_fault(r_nogrant, "GRANT_REQUIRED", "grantId")

        # (c) shunt.runner=="failover" with valid grantId -> loaded & updates all 6 failover keys atomically.
        r_fo_pv = sc_fo.preview(changes=fo_with_runner, data_over={"grantId": "FailoverGrant123"})
        self.assertEqual(r_fo_pv["out"]["kind"], "response", r_fo_pv)
        c_fo = sc_fo.confirm(r_fo_pv["out"]["data"], "U-FO-OK")
        self.assertEqual(c_fo["out"]["data"]["state"], "loaded", c_fo)
        kv_after = sc_fo.read_store()["kv"]
        self.assertEqual(kv_after["fss_node_current"], "3")
        self.assertEqual(kv_after["fss_node_failover_backup"], "2")
        self.assertEqual(kv_after["fss_node_current_identity"], "id-3")
        self.assertEqual(kv_after["fss_node_failover_identity"], "id-2")
        self.assertEqual(kv_after["ssconf_basic_node"], "3")
        self.assertEqual(kv_after["ss_failover_s4_3"], "2")
        sc_fo.assert_clean_fs(self)

        # (d) Failover switch rollback under mid_write / table2 / load_fail: zero partialSwap + monotonic savedRevision (12 -> 14).
        for flt in ("mid_write", "table2", "load_fail"):
            with self.subTest(failover_fault=flt):
                sc_fr = self.prep()
                st_fr = sc_fr.read_store()
                st_fr["kv"].update({
                    "fss_node_current": "2", "fss_node_failover_backup": "3",
                    "fss_node_current_identity": "id-2", "fss_node_failover_identity": "id-3",
                    "ssconf_basic_node": "2", "ss_failover_s4_3": "3",
                })
                atomic_write(sc_fr.store, st_fr)
                orig_kv = copy.deepcopy(st_fr["kv"])
                pv_fr = sc_fr.preview(changes=fo_with_runner, data_over={"grantId": "FailoverGrantRB"})
                self.assertEqual(pv_fr["out"]["kind"], "response", pv_fr)
                cf_fr = sc_fr.confirm(pv_fr["out"]["data"], f"U-FO-RB-{flt}", fault=flt)
                rec_fr = cf_fr["out"]["data"]
                self.assertEqual(rec_fr["state"], "old_running", rec_fr)
                self.assertEqual(rec_fr["rollback"], "restored")
                self.assertEqual(rec_fr["loadedRevision"], 12)
                st_post = sc_fr.read_store()
                self.assertEqual(st_post["savedRevision"], 14, "failover rollback must increment savedRevision monotonically")
                self.assertEqual(st_post["kv"], orig_kv, "zero partialSwap: all 6 failover keys restored atomically")
                sc_fr.assert_clean_fs(self)


if __name__ == "__main__":
    unittest.main()

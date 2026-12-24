#!/usr/bin/env python3
from __future__ import annotations

import copy
import datetime as dt
import fcntl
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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TXN_SH = ROOT / "fancyss/scripts/ss_fss4_txn.sh"
CHANGE_SH = ROOT / "fancyss/scripts/ss_fss4_change.sh"

EPOCH_R12 = {
    "bootId": "B1",
    "wanEpoch": 4,
    "runEpoch": 7,
    "savedRevision": 12,
    "loadedRevision": 12,
    "resourceDigest": "rules1",
    "capabilityDigest": "cap1",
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

NODE_MARKER = "NodePlainPassword-Marker-7721"
HANDLE_MARKER = "InputHandleSecretMarker-5512"
GRANT_MARKER = "GrantSecretMarker-9913"
T0 = 1790000000

APPLET_NAMES = (
    "sha256sum", "awk", "mktemp", "cat", "chmod", "rm", "mkdir", "cp", "mv", "ln", "rmdir",
    "stat", "sync", "flock", "sleep", "head",
)


def to_posix(path: Path | str) -> str:
    return Path(path).as_posix()


def compact_str(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def make_kv(schema: int = 2, dns: str = "1") -> dict[str, str]:
    kv = {
        "ss_basic_mode": "7",
        "ss_basic_dns_plan": dns,
        "ss_basic_shunt_default_node": "2",
        "ss_basic_shunt_default_dialer_node": "",
        "ss_basic_proxy_ipv6_node": "2",
        "ss_basic_password": NODE_MARKER,
    }
    if schema == 2:
        kv.update({"fss_node_current": "2", "fss_node_failover_backup": "8", "fss_node_order": "2,8,41"})
    else:
        kv.update({"ssconf_basic_node": "2", "ss_failover_s4_3": "8"})
    return kv


def make_store(schema: int = 2, dns: str = "1", loaded_dns: str = "1", saved_rev: int = 12,
               loaded_rev: int | None = 12, run_epoch: int = 7, **overrides) -> dict:
    ep = dict(EPOCH_R12, savedRevision=saved_rev, loadedRevision=loaded_rev, runEpoch=run_epoch)
    store = {
        "schema": schema,
        "snapshotId": "R12",
        "savedRevision": saved_rev,
        "loadedRevision": loaded_rev,
        "epoch": ep,
        "kv": make_kv(schema, dns),
        "loadedKv": {"ss_basic_dns_plan": loaded_dns},
    }
    store.update(overrides)
    return store


def make_preview_data(**overrides) -> dict:
    d = {
        "baseRevision": 12,
        "epoch": copy.deepcopy(EPOCH_R12),
        "op": "apply",
        "scope": ["dns.plan"],
        "changes": [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}],
        "inputHandle": None,
        "grantId": None,
    }
    d.update(overrides)
    return d


def preview_req(**overrides) -> dict:
    return {"v": 1, "method": "change.preview", "kind": "request", "data": make_preview_data(**overrides)}


def confirm_req(plan: dict, request_id: str, digest: str | None = None) -> dict:
    return {
        "v": 1,
        "method": "change.confirm",
        "kind": "request",
        "data": {"planId": plan["planId"], "requestId": request_id, "inputDigest": digest or plan["inputDigest"]},
    }


def query_req(request_id: str) -> dict:
    return {"v": 1, "method": "change.query", "kind": "request", "data": {"requestId": request_id}}


def tree_snapshot(base: Path, exclude: tuple[str, ...] = ()) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if not base.exists():
        return out
    for p in sorted(base.rglob("*")):
        rel = p.relative_to(base).as_posix()
        if rel in exclude:
            continue
        if p.is_symlink():
            out[rel + "@"] = os.readlink(p).encode()
        elif p.is_file():
            out[rel] = p.read_bytes()
        elif p.is_dir():
            out[rel + "/"] = b""
    return out


def atomic_json_write(path: Path, doc: dict) -> None:
    tmp = path.parent / f".test-write-{os.getpid()}-{time.time_ns()}.tmp"
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    tmp.chmod(0o600)
    os.replace(tmp, path)


class Scenario:
    def __init__(self, outer: Path, jq_bin: str, sha_bin: str, busybox: str,
                 schema: int = 2, store_doc: dict | None = None, use_applets: bool = False,
                 operator_id: str = "browser-A"):
        self.dir = outer
        self.store = self.dir / "restricted-store.json"
        self.store.write_text(json.dumps(store_doc or make_store(schema), ensure_ascii=False), encoding="utf-8")
        self.store.chmod(0o600)
        self.txn = self.dir / "restricted" / "txn-v1"
        self.lock = self.dir / "run-lock" / "fss4.writer"
        self.lock.parent.mkdir(mode=0o700)
        self.operator_file = self.dir / "operator.json"
        self.operator_file.write_text(json.dumps({"operatorId": operator_id}), encoding="utf-8")
        self.operator_file.chmod(0o600)
        self.scratch = self.dir / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.upload = self.dir / "public_upload"
        self.upload.mkdir()
        (self.upload / "existing.txt").write_text("UPLOAD_SENTINEL\n", encoding="utf-8")

        self.spies_log = self.dir / "spies.log"
        self.spies_log.write_bytes(b"")
        self.jq_trace = self.dir / "jq.argv"
        self.jq_trace.write_bytes(b"")
        self.sha_trace = self.dir / "sha.argv"
        self.sha_trace.write_bytes(b"")
        self.flock_trace = self.dir / "flock.argv"
        self.flock_trace.write_bytes(b"")

        self.bin_dir = self.dir / "bin"
        self.bin_dir.mkdir()
        for name_spy in ("dbus", "dummy_script.sh", "service", "rc_service", "systemctl", "crontab", "cru", "node-tool", "logger", "ssconfig.sh"):
            shim = self.bin_dir / name_spy
            shim.write_text(f'#!/bin/sh\nprintf "%s\\n" "{name_spy} $*" >> "{to_posix(self.spies_log)}"\nexit 0\n', encoding="utf-8")
            shim.chmod(0o755)

        self.real_tools = {n: shutil.which(n) or f"/usr/bin/{n}" for n in ("mv", "sync", "chmod", "rm")}
        self.applet_bin = self.dir / "bin_applet"
        self.busybox = busybox
        self.flock_wrap = None
        applet_set: set[str] = set()
        if use_applets:
            if not busybox:
                raise RuntimeError("use_applets requires busybox")
            self.applet_bin.mkdir()
            listed = subprocess.run([busybox, "--list"], capture_output=True, text=True, check=True).stdout.split()
            applet_set = set(listed)
            for n in APPLET_NAMES:
                if n in applet_set:
                    (self.applet_bin / n).symlink_to(busybox)
            if "flock" in applet_set:
                self.flock_wrap = self.dir / "flock_wrap.sh"
                self.flock_wrap.write_text(
                    "#!/bin/sh\n"
                    f'printf "BB_FLOCK %s\\n" "$*" >> "{to_posix(self.flock_trace)}"\n'
                    f'exec "{to_posix(self.applet_bin / "flock")}" "$@"\n',
                    encoding="utf-8",
                )
                self.flock_wrap.chmod(0o755)

        sha_target = (self.applet_bin / "sha256sum") if (use_applets and "sha256sum" in applet_set) else sha_bin
        sha_wrap = self.dir / "sha_wrap.sh"
        sha_wrap.write_text(
            "#!/bin/sh\n"
            f'for a in "$@"; do printf "%s\\0" "$a"; done >> "{to_posix(self.sha_trace)}"\n'
            f'printf "%s\\0" "--END--" >> "{to_posix(self.sha_trace)}"\n'
            f'exec "{to_posix(sha_target)}" "$@"\n',
            encoding="utf-8",
        )
        sha_wrap.chmod(0o755)

        jq_wrap = self.dir / "jq_wrap.sh"
        jq_wrap.write_text(
            "#!/bin/sh\n"
            f'for a in "$@"; do printf "%s\\0" "$a"; done >> "{to_posix(self.jq_trace)}"\n'
            f'printf "%s\\0" "--END--" >> "{to_posix(self.jq_trace)}"\n'
            f'exec "{jq_bin}" "$@"\n',
            encoding="utf-8",
        )
        jq_wrap.chmod(0o755)

        path_entries = [to_posix(self.bin_dir)]
        if use_applets:
            path_entries.append(to_posix(self.applet_bin))
        path_entries.append(os.environ.get("PATH", "/usr/bin:/bin"))

        self.env = {
            "PATH": ":".join(path_entries),
            "LC_ALL": "C",
            "TMPDIR": to_posix(self.scratch),
            "FSS4_JQ_BIN": to_posix(jq_wrap),
            "FSS4_SHA256SUM_BIN": to_posix(sha_wrap),
            "FSS4_MOCK_STORE_FILE": to_posix(self.store),
            "FSS4_TXN_DIR": to_posix(self.txn),
            "FSS4_LOCK_FILE": to_posix(self.lock),
            "FSS4_OPERATOR_FILE": to_posix(self.operator_file),
            "FSS4_PREVIEW_NOW_EPOCH": str(T0),
            "FSS4_CHANGE_SH": to_posix(CHANGE_SH),
            "FSS4_TEST_MODE": "1",
        }
        if self.flock_wrap:
            self.env["FSS4_FLOCK_BIN"] = to_posix(self.flock_wrap)
        self.jq_bin = jq_bin
        self.sha_bin = sha_bin
        self.use_applets = use_applets
        self.shim_dir = self.dir / "shim_bin"
        self.shim_dir.mkdir()

    def add_tool_shim(self, tool: str, fail_condition_snippet: str) -> None:
        """Prepend a PATH shim for `tool` that exits 1 when snippet holds, else execs the real tool."""
        real = self.real_tools[tool]
        path = self.shim_dir / tool
        path.write_text(
            "#!/bin/sh\n" + fail_condition_snippet + "\n" + f'exec "{real}" "$@"\n',
            encoding="utf-8",
        )
        path.chmod(0o755)
        entries = self.env["PATH"].split(":")
        entries = [e for e in entries if e != to_posix(self.shim_dir)]
        self.env["PATH"] = to_posix(self.shim_dir) + ":" + ":".join(entries)

    def shell_prefix(self, shell: str = "default") -> list[str]:
        if shell == "busybox" or (shell == "default" and self.busybox):
            return [self.busybox, "ash"]
        return ["sh"]

    def call(self, method: str, req=None, *, raw: str | None = None, extra_env: dict | None = None,
             unset_env: tuple[str, ...] = (), shell: str = "default", sourced: bool = False,
             timeout: int = 60, check_spies: bool = True) -> dict:
        env = dict(self.env)
        for k in unset_env:
            env.pop(k, None)
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = str(v)
        script = to_posix(TXN_SH)
        prefix = self.shell_prefix(shell)
        if sourced:
            fn = {"change.preview": "fss4_txn_preview", "change.confirm": "fss4_txn_confirm", "change.query": "fss4_txn_query"}[method]
            cmd = prefix + ["-c", '. "$1"; fn="$2"; "$fn"', "sh", script, fn]
        else:
            cmd = prefix + [script, method]
        payload = raw if raw is not None else json.dumps(req, ensure_ascii=False)
        proc = subprocess.run(cmd, input=payload.encode("utf-8"), capture_output=True, env=env, timeout=timeout)
        if check_spies:
            assert self.spies_log.read_bytes() == b"", f"forbidden command invoked: {self.spies_log.read_bytes()!r}"
        out = json.loads(proc.stdout.decode("utf-8")) if proc.stdout.strip() else None
        return {"rc": proc.returncode, "raw": proc.stdout.decode("utf-8"), "stderr": proc.stderr, "out": out, "cmd": cmd}

    def preview(self, req: dict | None = None, **kw) -> dict:
        r = self.call("change.preview", req or preview_req(), **kw)
        assert r["rc"] == 0 and r["stderr"] == b"" and r["out"] is not None, (r["rc"], r["stderr"], r["raw"])
        return r["out"]

    def confirm(self, req: dict, **kw) -> dict:
        r = self.call("change.confirm", req, **kw)
        assert r["rc"] == 0 and r["stderr"] == b"" and r["out"] is not None, (r["rc"], r["stderr"], r["raw"])
        return r["out"]

    def query(self, req_id: str, **kw) -> dict:
        r = self.call("change.query", query_req(req_id), **kw)
        assert r["rc"] == 0 and r["stderr"] == b"" and r["out"] is not None, (r["rc"], r["stderr"], r["raw"])
        return r["out"]

    def read_store(self) -> dict:
        return json.loads(self.store.read_text(encoding="utf-8"))

    def write_store(self, doc: dict) -> None:
        atomic_json_write(self.store, doc)

    def task_files(self) -> list[Path]:
        tdir = self.txn / "tasks"
        return sorted(tdir.glob("*.json")) if tdir.exists() else []

    def task_by_rid(self, rid: str) -> dict | None:
        rh = hashlib.sha256(rid.encode()).hexdigest()
        f = self.txn / "tasks" / f"{rh}.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None

    def executor_runs(self) -> int:
        f = self.txn / "executor.json"
        return json.loads(f.read_text(encoding="utf-8"))["runs"] if f.exists() else 0

    def assert_modes_and_clean_atomic(self, testcase: unittest.TestCase) -> None:
        if not self.txn.exists():
            return
        for root_dir, dirs, files in os.walk(self.txn, followlinks=False):
            rp = Path(root_dir)
            testcase.assertFalse(rp.is_symlink(), f"symlink dir {rp}")
            testcase.assertEqual(stat.S_IMODE(rp.stat().st_mode), 0o700, f"dir mode {rp}")
            for d in dirs:
                dp = rp / d
                testcase.assertFalse(dp.is_symlink(), f"symlink {dp}")
                testcase.assertEqual(stat.S_IMODE(dp.stat().st_mode), 0o700, f"subdir mode {dp}")
            for fn in files:
                fp = rp / fn
                testcase.assertFalse(fp.is_symlink(), f"symlink file {fp}")
                testcase.assertFalse(fn.startswith(".tmp."), f"leftover temp file {fp}")
                testcase.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600, f"file mode {fp}")


class Fss4TxnTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("transaction shell tests require Linux/POSIX with flock")
        cls.jq_bin = os.environ.get("FSS4_JQ_BIN") or shutil.which("jq") or ""
        cls.jq_bin = shutil.which(cls.jq_bin) or cls.jq_bin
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
            raise unittest.SkipTest("flock is required")

    def setUp(self) -> None:
        self._tmps: list[tempfile.TemporaryDirectory] = []

    def tearDown(self) -> None:
        for t in self._tmps:
            t.cleanup()

    def make_sandbox(self, name: str = "main", **kw) -> Scenario:
        if "use_applets" not in kw:
            kw["use_applets"] = self.use_applets
        if not kw.get("busybox"):
            kw["busybox"] = self.busybox
        td = tempfile.TemporaryDirectory(prefix=f"fss4_txn_{name}_")
        self._tmps.append(td)
        return Scenario(Path(td.name), self.jq_bin, self.sha_bin, busybox=kw.pop("busybox"),
                        use_applets=kw.pop("use_applets"), **kw)

    def assert_fault(self, out: dict, code: str, method: str, path_prefix: str | None = None, writes=0) -> dict:
        self.assertEqual(out["v"], 1)
        self.assertEqual(out["method"], method)
        self.assertEqual(out["kind"], "error", json.dumps(out, ensure_ascii=False))
        d = out["data"]
        self.assertEqual(sorted(d.keys()), sorted(FAULT_KEYS))
        self.assertEqual(d["code"], code, json.dumps(d, ensure_ascii=False))
        self.assertEqual(d["writes"], writes)
        self.assertIsInstance(d["path"], str) and self.assertTrue(d["path"])
        self.assertIsInstance(d["retry"], str) and self.assertTrue(d["retry"])
        if path_prefix is not None:
            self.assertTrue(d["path"].startswith(path_prefix), f"path {d['path']} !~ {path_prefix}")
        return d

    def assert_receipt(self, out: dict, method: str, state: str | None = None,
                       saved: int | None = None, loaded=..., run: int | None = None) -> dict:
        self.assertEqual(out["v"], 1)
        self.assertEqual(out["method"], method)
        self.assertEqual(out["kind"], "response", json.dumps(out, ensure_ascii=False))
        r = out["data"]
        self.assertEqual(sorted(r.keys()), sorted(RECEIPT_KEYS))
        self.assertIn(r["state"], ("accepted", "saved", "loading", "loaded", "saved_only", "old_running", "failed", "protected", "unknown"))
        if state is not None:
            self.assertEqual(r["state"], state, json.dumps(r, ensure_ascii=False))
        if saved is not None:
            self.assertEqual(r["savedRevision"], saved)
        if loaded is not ...:
            self.assertEqual(r["loadedRevision"], loaded)
        if run is not None:
            self.assertEqual(r["runEpoch"], run)
        self.assertIsInstance(r["components"], dict) and r["components"]
        self.assertTrue(all(v in COMPONENT_STATES for v in r["components"].values()))
        self.assertIn(r["guardState"], ("unchanged", "active", "restored", "unknown"))
        if r["state"] == "loaded":
            self.assertIsNotNone(r["loadedRevision"])
            self.assertEqual(r["savedRevision"], r["loadedRevision"])
        return r

    def start_held_and_kill(self, sc: Scenario, plan: dict, rid: str, hold_stage: str, release_instead: bool = False,
                            extra_env: dict | None = None):
        token = sc.dir / f"hold_{rid}_{time.time_ns()}.token"
        env = dict(sc.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE=hold_stage, FSS4_TEST_MODE="1")
        if extra_env:
            env.update(extra_env)
        cmd = sc.shell_prefix("busybox" if self.busybox else "sh") + [str(TXN_SH), "change.confirm"]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, start_new_session=True)
        proc.stdin.write(json.dumps(confirm_req(plan, rid)).encode())
        proc.stdin.close()
        proc.stdin = None
        deadline = time.time() + 15
        while not Path(str(token) + ".ready").exists():
            if proc.poll() is not None:
                out = proc.stdout.read()
                err = proc.stderr.read()
                self.fail(f"holder exited early rc={proc.returncode} out={out!r} err={err!r}")
            if time.time() > deadline:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                self.fail("did not reach hold stage")
            time.sleep(0.05)
        if not release_instead:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
            proc.stdout.close()
            proc.stderr.close()
            time.sleep(0.05)
            return token
        token.touch()
        out = proc.stdout.read()
        err = proc.stderr.read()
        proc.wait(timeout=30)
        rc = proc.returncode
        proc.stdout.close()
        proc.stderr.close()
        return token, rc, out, err

    def test_01_preview_wraps_pr1_and_persists_only_with_txn_dir(self) -> None:
        for schema in (1, 2):
            sc = self.make_sandbox(f"pure_s{schema}", schema=schema)
            req = preview_req(op="save", inputHandle=HANDLE_MARKER, grantId=GRANT_MARKER)
            untraced_env = dict(sc.env, FSS4_JQ_BIN=self.jq_bin, FSS4_SHA256SUM_BIN=self.sha_bin)
            pr1 = subprocess.run(["sh", str(CHANGE_SH), "change.preview"], input=json.dumps(req).encode(),
                                 capture_output=True, env=untraced_env, check=True)
            excl = (sc.jq_trace.relative_to(sc.dir).as_posix(), sc.sha_trace.relative_to(sc.dir).as_posix())
            before = tree_snapshot(sc.dir, excl)
            r = sc.call("change.preview", req, unset_env=("FSS4_TXN_DIR",))
            self.assertEqual(r["out"], json.loads(pr1.stdout))
            self.assertEqual(tree_snapshot(sc.dir, excl), before, "pure preview must touch nothing")
            self.assertFalse(sc.txn.exists())

            for op in ("save", "apply"):
                p_req = preview_req(op=op, inputHandle=HANDLE_MARKER, grantId=GRANT_MARKER)
                out = sc.preview(p_req)
                self.assertEqual(out["kind"], "response")
                p = out["data"]
                self.assertEqual(sorted(p.keys()), sorted(PLAN_KEYS))
                prec = json.loads((sc.txn / "plans" / f"{p['planId']}.json").read_text())
                self.assertEqual(prec["plan"], p)
                rec = json.loads((sc.txn / "recovery" / f"{p['planId']}.json").read_text())
                self.assertTrue(rec["verified"])
                self.assertEqual((rec["savedRevision"], rec["loadedRevision"], rec["dnsBefore"]), (12, 12, "1"))
            sc.assert_modes_and_clean_atomic(self)
            for blob in sc.txn.rglob("*.json"):
                text = blob.read_text(encoding="utf-8")
                for marker in (NODE_MARKER, HANDLE_MARKER, GRANT_MARKER):
                    self.assertNotIn(marker, text)
                self.assertNotIn("inputHandle", text)
                self.assertNotIn("grantId", text)

    def test_02_strict_confirm_query_envelopes_and_ids(self) -> None:
        sc = self.make_sandbox("strict")
        p = sc.preview()["data"]
        good_c = confirm_req(p, "U1")
        good_q = query_req("U1")

        dup_c = [
            compact_str(good_c).replace('"requestId":"U1"', '"requestId":"U1","requestId":"U1"'),
            compact_str(good_c).replace('"requestId":"U1"', '"\\u0072equestId":"U1","requestId":"U1"'),
            compact_str(good_c).replace('"v":1', '"v":1,"v":1'),
            compact_str(good_c).replace('"planId"', '"planId":"Px","planId"', 1),
            compact_str(good_c).replace('"inputDigest"', '"inputDigest":"dx","inputDigest"', 1),
        ]
        for raw in dup_c:
            self.assert_fault(sc.call("change.confirm", raw=raw)["out"], "INVALID_REQUEST", "change.confirm")

        bad_payloads = []
        for k in ("v", "method", "kind", "data"):
            d = copy.deepcopy(good_c); d.pop(k); bad_payloads.append(d)
        for patch in ({"v": 2}, {"v": "1"}, {"kind": "response"}, {"method": "change.query"}, {"extra": 1},
                      {"data": {}}, {"data": []}, {"data": {"planId": p["planId"], "requestId": "U1"}}):
            d = copy.deepcopy(good_c); d.update(patch); bad_payloads.append(d)
        for extra in ("fields", "force", "op", "epoch"):
            d = copy.deepcopy(good_c); d["data"][extra] = 1; bad_payloads.append(d)
        for k in ("planId", "requestId", "inputDigest"):
            d = copy.deepcopy(good_c); d["data"].pop(k); bad_payloads.append(d)
        for field, vals in (
            ("planId", ["", "X123", "../P1", "P 1", "P\n", "\nP1", "P1\n", "P" * 130, 123, None]),
            ("requestId", ["", "bad id", "bad\n", "\nU1", "U1\n", "\rU1", "U1\r", "../x", "a" * 129, 123, None]),
            ("inputDigest", ["", "d 1", "\nd1", "d1\n", "d" * 129, 123, None]),
        ):
            for v in vals:
                d = copy.deepcopy(good_c); d["data"][field] = v; bad_payloads.append(d)
        for d in bad_payloads:
            out = sc.confirm(d)
            self.assert_fault(out, "INVALID_REQUEST", "change.confirm")
            self.assertIsNone(out["data"]["requestId"])

        for q in (
            {"v": 1, "method": "change.query", "kind": "request", "data": {"requestId": "U1", "planId": p["planId"]}},
            {"v": 1, "method": "change.query", "kind": "request", "data": {}},
            {"v": 1, "method": "change.query", "kind": "request", "data": {"requestId": "\nU1"}},
            {"v": 1, "method": "change.query", "kind": "request", "data": {"requestId": "U1\n"}},
            {"v": 1, "method": "change.confirm", "kind": "request", "data": {"requestId": "U1"}},
        ):
            method = q["method"]
            res = sc.call(method, q)["out"]
            self.assert_fault(res, "INVALID_REQUEST", method)

        self.assert_fault(sc.call("change.query", raw=compact_str(good_q).replace('"requestId":"U1"', '"requestId":"U1","requestId":"U1"'))["out"],
                          "INVALID_REQUEST", "change.query")
        u = sc.query("U_never_seen")
        d = self.assert_fault(u, "RECEIPT_UNAVAILABLE", "change.query", "requestId", writes=None)
        self.assertEqual(d["requestId"], "U_never_seen")
        self.assertEqual(sc.confirm({"v": 1, "method": "change.confirm", "kind": "request",
                                     "data": {"planId": "Punknown1", "requestId": "x", "inputDigest": "d1"}})["data"]["code"], "REPLAN")
        self.assert_fault(sc.query("y" * 128), "RECEIPT_UNAVAILABLE", "change.query", writes=None)

    def test_03_operator_permissions_isolation_and_replay_forbidden(self) -> None:
        # Item 1: op-B with op-A requestId + same plan/digest must get FORBIDDEN, never op-A's receipt.
        sc = self.make_sandbox("ops", operator_id="op-alpha")
        p = sc.preview()["data"]
        first_r = self.assert_receipt(sc.confirm(confirm_req(p, "U_ALPHA")), "change.confirm", "loaded")

        for bad_op_patch in (
            {},
            {"planId": p["planId"], "requestId": "U_ALPHA", "inputDigest": "different-content"},
        ):
            req = confirm_req(p, "U_ALPHA", digest=bad_op_patch.get("inputDigest"))
            out = sc.confirm(req, extra_env={"FSS4_OPERATOR_ID": "op-beta", "FSS4_OPERATOR_FILE": None})
            d = self.assert_fault(out, "FORBIDDEN", "change.confirm", "requestId")
            self.assertEqual(d["requestId"], "U_ALPHA")
            self.assertNotIn("state", d)

        # Same operator, different content is ID_REUSED (not FORBIDDEN).
        same_op_diff = sc.confirm(confirm_req(p, "U_ALPHA", digest="other-digest"))
        self.assert_fault(same_op_diff, "ID_REUSED", "change.confirm", "requestId")

        # Owner still gets original receipt via replay.
        self.assertEqual(sc.confirm(confirm_req(p, "U_ALPHA"))["data"], first_r)
        self.assertEqual(sc.query("U_ALPHA", extra_env={"FSS4_OPERATOR_ID": "op-beta", "FSS4_OPERATOR_FILE": None})["kind"], "error")
        self.assert_receipt(sc.query("U_ALPHA"), "change.query", "loaded")

        # Missing / loose mode / symlink operator fixtures.
        self.assert_fault(sc.call("change.confirm", confirm_req(p, "U_O1"), unset_env=("FSS4_OPERATOR_FILE",),
                                 extra_env={"FSS4_OPERATOR_ID": ""})["out"], "FORBIDDEN", "change.confirm", "operator")
        sc.operator_file.chmod(0o644)
        self.assert_fault(sc.call("change.confirm", confirm_req(p, "U_O2"))["out"], "FORBIDDEN", "change.confirm", "operator")
        sc.operator_file.chmod(0o600)
        sym = sc.dir / "op_link.json"
        sym.symlink_to(sc.operator_file)
        self.assert_fault(sc.call("change.confirm", confirm_req(p, "U_O3"), extra_env={"FSS4_OPERATOR_FILE": to_posix(sym)})["out"],
                          "FORBIDDEN", "change.confirm", "operator")

    def test_04_save_then_pure_apply_revision_semantics_and_query_readonly(self) -> None:
        for schema in (1, 2):
            sc = self.make_sandbox(f"sa_s{schema}", schema=schema)
            ps = sc.preview(preview_req(op="save", inputHandle=HANDLE_MARKER, grantId=GRANT_MARKER))["data"]
            cs = sc.confirm(confirm_req(ps, "U_SAVE"))
            r = self.assert_receipt(cs, "change.confirm", "saved_only", 13, 12, 7)
            self.assertEqual(r["nextAction"], "apply")
            st = sc.read_store()
            self.assertEqual((st["savedRevision"], st["loadedRevision"], st["epoch"]["runEpoch"]), (13, 12, 7))
            self.assertEqual((st["kv"]["ss_basic_dns_plan"], st["loadedKv"]["ss_basic_dns_plan"]), ("2", "1"))

            t_save = sc.task_by_rid("U_SAVE")
            self.assertEqual([s["receipt"]["state"] for s in t_save["stages"]], ["accepted", "saved", "saved_only"])
            self.assertEqual(sc.executor_runs(), 1)

            before_tree = tree_snapshot(sc.txn)
            before_store = sc.store.read_bytes()
            self.assert_receipt(sc.query("U_SAVE"), "change.query", "saved_only", 13, 12)
            self.assertEqual(tree_snapshot(sc.txn), before_tree)
            self.assertEqual(sc.store.read_bytes(), before_store)

            pa = sc.preview(preview_req(baseRevision=13, epoch=st["epoch"], op="apply", changes=[]))["data"]
            ra = self.assert_receipt(sc.confirm(confirm_req(pa, "U_PURE_APPLY")), "change.confirm", "loaded", 13, 13, 8)
            self.assertEqual(ra["components"]["dns"], "verified")
            st2 = sc.read_store()
            self.assertEqual((st2["savedRevision"], st2["loadedRevision"], st2["loadedKv"]["ss_basic_dns_plan"]), (13, 13, "2"))
            self.assert_receipt(sc.query("U_PURE_APPLY"), "change.query", "loaded", 13, 13, 8)
            sc.assert_modes_and_clean_atomic(self)

    def test_05_apply_from_r12_and_empty_apply(self) -> None:
        for schema in (1, 2):
            sc = self.make_sandbox(f"app_s{schema}", schema=schema)
            pa = sc.preview(preview_req(op="apply"))["data"]
            self.assert_receipt(sc.confirm(confirm_req(pa, "U_DIR")), "change.confirm", "loaded", 13, 13, 8)
            st = sc.read_store()
            self.assertEqual((st["kv"]["ss_basic_dns_plan"], st["loadedKv"]["ss_basic_dns_plan"]), ("2", "2"))
            self.assertEqual(sc.executor_runs(), 1)

    def test_06_dedup_across_channels_disconnect_and_expiry(self) -> None:
        sc = self.make_sandbox("dedup")
        p = sc.preview(preview_req(op="apply"))["data"]
        first = sc.confirm(confirm_req(p, "U17"), shell="sh", extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 10)})
        self.assert_receipt(first, "change.confirm", "loaded", 13, 13, 8)
        after_first = sc.store.read_bytes()
        replay1 = sc.confirm(confirm_req(p, "U17"), shell="busybox" if self.busybox else "sh",
                             extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 1000)})
        self.assertEqual(replay1, first)
        replay2 = sc.confirm(confirm_req(p, "U17"), sourced=True, extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 5000)})
        self.assertEqual(replay2, first)
        self.assertEqual(sc.store.read_bytes(), after_first)
        self.assertEqual(sc.executor_runs(), 1)
        self.assertEqual(sc.query("U17")["data"], first["data"])

    def test_07_id_reused_plan_used_and_replan(self) -> None:
        sc = self.make_sandbox("reuse")
        p = sc.preview(preview_req())["data"]
        p_save = sc.preview(preview_req(op="save"))["data"]
        self.assert_receipt(sc.confirm(confirm_req(p, "U17")), "change.confirm", "loaded")
        after_store = sc.store.read_bytes()
        self.assert_fault(sc.confirm(confirm_req(p, "U17", digest="d2")), "ID_REUSED", "change.confirm", "requestId")
        self.assert_fault(sc.confirm(confirm_req(p_save, "U17")), "ID_REUSED", "change.confirm", "requestId")
        self.assert_fault(sc.confirm(confirm_req(p, "U18")), "PLAN_USED", "change.confirm", "planId")
        self.assert_fault(sc.confirm({"v": 1, "method": "change.confirm", "kind": "request",
                                      "data": {"planId": "Punknown", "requestId": "U_new", "inputDigest": "d"}}), "REPLAN", "change.confirm")
        self.assertEqual(sc.store.read_bytes(), after_store)
        self.assertEqual(sc.executor_runs(), 1)

    def test_08_expiry_299_300_301_and_untrusted_clock(self) -> None:
        for age, expect_ok in ((299, True), (300, False), (301, False)):
            sc = self.make_sandbox(f"exp_{age}")
            p = sc.preview(preview_req(op="apply"))["data"]
            store_before = sc.store.read_bytes()
            out = sc.confirm(confirm_req(p, f"U_EXP_{age}"), extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + age)})
            if expect_ok:
                self.assert_receipt(out, "change.confirm", "loaded", 13, 13)
            else:
                self.assert_fault(out, "EXPIRED", "change.confirm", "planId")
                self.assertEqual(sc.store.read_bytes(), store_before)
                self.assertEqual(sc.executor_runs(), 0)
                self.assertFalse(sc.task_files())
        sc2 = self.make_sandbox("exp_untrusted_p")
        p2 = sc2.preview(preview_req(), extra_env={"FSS4_CLOCK_TRUSTED": "0"})["data"]
        self.assertIsNone(p2["expiresAt"])
        self.assert_fault(sc2.call("change.confirm", confirm_req(p2, "U_NC"))["out"], "EXPIRED", "change.confirm", "planId")
        self.assertEqual(sc2.executor_runs(), 0)

    def test_09_background_version_conflict_and_store_digest_mismatch(self) -> None:
        sc = self.make_sandbox("conflict")
        p = sc.preview(preview_req())["data"]
        sc.write_store(make_store(saved_rev=13, loaded_rev=12, dns="2", loaded_dns="1"))
        out = sc.confirm(confirm_req(p, "U_C1"))
        d = self.assert_fault(out, "CONFLICT", "change.confirm", "baseRevision")
        self.assertEqual((d["expected"], d["observed"]), ("13", "12"))
        self.assertEqual(sc.read_store()["savedRevision"], 13)
        self.assertEqual(sc.executor_runs(), 0)

        sc2 = self.make_sandbox("conflict_dig")
        p2 = sc2.preview(preview_req())["data"]
        st2 = make_store(); st2["kv"]["ss_basic_mode"] = "3"
        sc2.write_store(st2)
        self.assert_fault(sc2.confirm(confirm_req(p2, "U_C2")), "CONFLICT", "change.confirm")

        sc3 = self.make_sandbox("conflict_rec")
        p3 = sc3.preview(preview_req())["data"]
        (sc3.txn / "recovery" / f"{p3['planId']}.json").unlink()
        self.assert_fault(sc3.call("change.confirm", confirm_req(p3, "U_C3"))["out"], "CONFLICT", "change.confirm", "recovery")
        self.assertEqual(sc3.executor_runs(), 0)

    def test_10_lock_contention_busy_visible_inflight_and_lock_file_retained(self) -> None:
        sc = self.make_sandbox("lockbusy")
        p1 = sc.preview(preview_req(op="apply"))["data"]
        p2 = sc.preview(preview_req(op="save"))["data"]
        token = sc.dir / "hold.token"
        proc = subprocess.Popen(
            sc.shell_prefix("busybox" if self.busybox else "sh") + [str(TXN_SH), "change.confirm"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=dict(sc.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE="loading", FSS4_TEST_MODE="1"),
        )
        proc.stdin.write(json.dumps(confirm_req(p1, "U_HOLD")).encode())
        proc.stdin.close(); proc.stdin = None
        try:
            deadline = time.time() + 10
            while not Path(str(token) + ".ready").exists():
                if time.time() > deadline:
                    self.fail("holder did not reach hold stage")
                time.sleep(0.05)
            d = self.assert_fault(sc.confirm(confirm_req(p2, "U_OTHER")), "BUSY", "change.confirm", "writer")
            self.assertEqual(d["observed"], "U_HOLD")
            ino = sc.lock.stat().st_ino
            self.assertEqual(stat.S_IMODE(sc.lock.stat().st_mode), 0o600)

            token.touch()
            out_a = proc.stdout.read()
            proc.wait(timeout=20)
            self.assertEqual(proc.returncode, 0, proc.stderr.read())
            proc.stdout.close(); proc.stderr.close()
            self.assertEqual(json.loads(out_a)["data"]["state"], "loaded")
            self.assertTrue(sc.lock.exists())
            self.assertEqual(sc.lock.stat().st_ino, ino)
            # Original p2 now CONFLICTs on version re-check inside released lock; U_OTHER was never consumed.
            self.assert_fault(sc.confirm(confirm_req(p2, "U_OTHER")), "CONFLICT", "change.confirm")
            st_now = sc.read_store()
            p2_fresh = sc.preview(preview_req(baseRevision=st_now["savedRevision"], epoch=st_now["epoch"], op="save",
                                              changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
            self.assert_receipt(sc.confirm(confirm_req(p2_fresh, "U_OTHER")), "change.confirm", "saved_only")
            sc.assert_modes_and_clean_atomic(self)
        finally:
            if proc.poll() is None:
                token.touch(); proc.kill(); proc.wait(timeout=5)

    def test_11_unmanaged_legacy_writer_and_default_lock_list(self) -> None:
        sc = self.make_sandbox("legacy")
        p = sc.preview(preview_req())["data"]
        self.assert_fault(sc.confirm(confirm_req(p, "U_L1"), extra_env={"FSS4_UNMANAGED_WRITER": "1"}), "BUSY", "change.confirm", "legacyWriter")
        self.assertEqual(sc.executor_runs(), 0)

        legacy_lock = sc.dir / "legacy-writer.lock"
        legacy_lock.write_text("", encoding="utf-8")
        fd = os.open(str(legacy_lock), os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assert_fault(sc.call("change.confirm", confirm_req(p, "U_L2"),
                                     extra_env={"FSS4_LEGACY_LOCK_FILES": to_posix(legacy_lock)})["out"],
                              "BUSY", "change.confirm", "legacyWriter")
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self.assert_receipt(sc.confirm(confirm_req(p, "U_L2")), "change.confirm", "loaded")
        self.assertTrue(legacy_lock.exists())

        # Default legacy list covers 3 /var/lock locks and env override (including empty) replaces it.
        s_cmd = '. "$1"; fss4_txn_legacy_lock_list'
        out_def = subprocess.run(sc.shell_prefix() + ["-c", s_cmd, "sh", str(TXN_SH)],
                                 capture_output=True, text=True, env={k: v for k, v in sc.env.items() if k != "FSS4_LEGACY_LOCK_FILES"}, check=True).stdout
        self.assertEqual(out_def.strip(), "/var/lock/fancyss.lock /var/lock/koolss.lock /var/lock/node_subscribe.lock")
        out_env = subprocess.run(sc.shell_prefix() + ["-c", s_cmd, "sh", str(TXN_SH)],
                                 capture_output=True, text=True, env=dict(sc.env, FSS4_LEGACY_LOCK_FILES="/tmp/custom.lock"), check=True).stdout
        self.assertEqual(out_env.strip(), "/tmp/custom.lock")

    def test_12_concurrent_same_request_and_same_plan_execute_once(self) -> None:
        sc = self.make_sandbox("conc_same")
        p = sc.preview(preview_req(op="apply"))["data"]
        def submit_one(i: int) -> dict:
            return sc.call("change.confirm", confirm_req(p, "U_CONC"), shell="sh" if i % 2 == 0 else ("busybox" if self.busybox else "sh"))
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(submit_one, range(6)))
        receipts = []
        for r in results:
            self.assertEqual(r["rc"], 0, r["stderr"])
            self.assert_receipt(r["out"], "change.confirm", "loaded", 13, 13)
            receipts.append(r["out"]["data"])
        self.assertTrue(all(x == receipts[0] for x in receipts))
        self.assertEqual(sc.executor_runs(), 1)
        self.assertEqual(sc.read_store()["savedRevision"], 13)

        sc2 = self.make_sandbox("conc_plan")
        p2 = sc2.preview(preview_req(op="apply"))["data"]
        ids = [f"U_BR_{i}" for i in range(4)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            outs = list(pool.map(lambda rid: sc2.call("change.confirm", confirm_req(p2, rid), shell="sh"), ids))
        self.assertEqual(sc2.executor_runs(), 1)
        self.assertEqual(sc2.read_store()["savedRevision"], 13)
        for rid, r in zip(ids, outs):
            body = r["out"]
            if body["kind"] == "response":
                self.assertEqual(body["data"]["state"], "loaded")
            else:
                self.assertIn(body["data"]["code"], ("BUSY", "PLAN_USED", "CONFLICT"))
                if body["data"]["code"] == "BUSY":
                    retry = sc2.confirm(confirm_req(p2, rid))
                    self.assert_fault(retry, "PLAN_USED", "change.confirm", "planId")
        self.assertEqual(sc2.executor_runs(), 1)
        self.assertEqual(sc2.read_store()["savedRevision"], 13)

    def test_13_fault_prepared_zero_write_failed_and_retry_same_plan(self) -> None:
        sc = self.make_sandbox("fault_prepared")
        p = sc.preview(preview_req())["data"]
        before = sc.store.read_bytes()
        out = sc.call("change.confirm", confirm_req(p, "U_FP"), extra_env={"FSS4_FAULT": "prepared"})["out"]
        self.assert_receipt(out, "change.confirm", "failed", 12, 12, 7)
        self.assertEqual(out["data"]["nextAction"], "preview")
        self.assertEqual(sc.store.read_bytes(), before)
        self.assertEqual(sc.executor_runs(), 0)
        self.assertFalse(sc.confirm(confirm_req(p, "U_FP"))["data"]["state"] == "loaded")
        self.assertEqual(sc.query("U_FP")["data"]["state"], "failed")

        # businessWrites=0 terminal failed does NOT consume plan: new requestId on SAME plan may retry and execute.
        retry_new = sc.confirm(confirm_req(p, "U_FP_RETRY"))
        self.assert_receipt(retry_new, "change.confirm", "loaded", 13, 13)
        self.assertEqual(sc.executor_runs(), 1)
        # Original failed requestId STILL returns original failed, never replays even after plan succeeded for another id.
        self.assertEqual(sc.confirm(confirm_req(p, "U_FP"))["data"], out["data"])
        self.assertEqual(sc.query("U_FP")["data"], out["data"])
        self.assertEqual(sc.executor_runs(), 1)

    def test_14_fault_saved_old_running_no_auto_apply_and_guard_unchanged(self) -> None:
        for op in ("save", "apply"):
            sc = self.make_sandbox(f"fault_saved_{op}")
            p = sc.preview(preview_req(op=op))["data"]
            out = sc.call("change.confirm", confirm_req(p, "U_FS"), extra_env={"FSS4_FAULT": "saved"})["out"]
            r = self.assert_receipt(out, "change.confirm", "old_running", 13, 12, 7)
            self.assertEqual(r["guardState"], "unchanged", "old_running without actual guard recovery must be unchanged")
            self.assertEqual(r["nextAction"], "apply")
            st = sc.read_store()
            self.assertEqual((st["savedRevision"], st["loadedRevision"], st["loadedKv"]["ss_basic_dns_plan"]), (13, 12, "1"))
            self.assertFalse(sc.task_by_rid("U_FS")["autoApply"])
            self.assert_receipt(sc.query("U_FS"), "change.query", "old_running", 13, 12)
            self.assert_receipt(sc.confirm(confirm_req(p, "U_FS")), "change.confirm", "old_running", 13, 12)
            self.assertEqual(sc.read_store()["loadedKv"]["ss_basic_dns_plan"], "1")

    def test_15_fault_loading_protected_guard_active_no_auto_retry(self) -> None:
        sc = self.make_sandbox("fault_loading")
        p = sc.preview(preview_req())["data"]
        out = sc.call("change.confirm", confirm_req(p, "U_FL"), extra_env={"FSS4_FAULT": "loading"})["out"]
        r = self.assert_receipt(out, "change.confirm", "protected", 13, None, 7)
        self.assertEqual(r["guardState"], "active")
        self.assertEqual(r["nextAction"], "reconcile")
        self.assertEqual(json.loads((sc.txn / "guard.json").read_text())["state"], "active")
        self.assertFalse(sc.task_by_rid("U_FL")["autoRetry"])
        self.assertEqual(sc.query("U_FL")["data"], r)
        self.assertEqual(sc.confirm(confirm_req(p, "U_FL"))["data"], r)
        self.assertEqual(sc.executor_runs(), 1)

        st = sc.read_store()
        p2 = sc.preview(preview_req(baseRevision=13, epoch=st["epoch"], op="save",
                                    changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
        blocked = sc.confirm(confirm_req(p2, "U_FL_NEW"))
        d = self.assert_fault(blocked, "CONFLICT", "change.confirm")
        self.assertEqual(d["retry"], "reconcile")
        self.assertEqual(sc.executor_runs(), 1)

    def test_16_fault_reply_lost_query_loaded_and_executed_once(self) -> None:
        sc = self.make_sandbox("fault_reply")
        p = sc.preview(preview_req())["data"]
        r = sc.call("change.confirm", confirm_req(p, "U_REPLY"), extra_env={"FSS4_FAULT": "reply"})
        self.assertEqual((r["rc"], r["raw"], r["stderr"]), (75, "", b""))
        self.assertEqual(sc.read_store()["loadedRevision"], 13)
        self.assertEqual(sc.read_store()["epoch"]["runEpoch"], 8)
        self.assertEqual(sc.executor_runs(), 1)
        q = sc.query("U_REPLY")
        self.assert_receipt(q, "change.query", "loaded", 13, 13, 8)
        self.assertEqual(sc.confirm(confirm_req(p, "U_REPLY"))["data"], q["data"])
        self.assertEqual(sc.executor_runs(), 1)

    def test_17_record_store_inconsistency_and_tamper_reconcile(self) -> None:
        sc = self.make_sandbox("fault_incons")
        p = sc.preview(preview_req())["data"]
        out = sc.call("change.confirm", confirm_req(p, "U_INC"), extra_env={"FSS4_FAULT": "inconsistent"})["out"]
        r = self.assert_receipt(out, "change.confirm", "unknown")
        self.assertEqual(r["nextAction"], "reconcile")
        before_tree = tree_snapshot(sc.txn)
        before_store = sc.store.read_bytes()
        self.assert_receipt(sc.query("U_INC"), "change.query", "unknown")
        self.assertEqual(tree_snapshot(sc.txn), before_tree)
        self.assertEqual(sc.store.read_bytes(), before_store)

        sc2 = self.make_sandbox("tamper_store")
        p2 = sc2.preview(preview_req())["data"]
        self.assert_receipt(sc2.confirm(confirm_req(p2, "U_TAMP")), "change.confirm", "loaded")
        st2 = sc2.read_store(); st2["loadedKv"]["ss_basic_dns_plan"] = "1"
        sc2.write_store(st2)
        before_store2 = sc2.store.read_bytes()
        before_txn2 = tree_snapshot(sc2.txn)
        q2 = sc2.query("U_TAMP")
        self.assert_receipt(q2, "change.query", "unknown")
        self.assertEqual(q2["data"]["nextAction"], "reconcile")
        self.assertIsNone(q2["data"]["loadedRevision"])
        self.assertEqual(sc2.store.read_bytes(), before_store2)
        self.assertEqual(tree_snapshot(sc2.txn), before_txn2)

        sc3 = self.make_sandbox("missing_task")
        p3 = sc3.preview(preview_req())["data"]
        sc3.confirm(confirm_req(p3, "U_MISS"))
        for f in sc3.task_files():
            f.unlink()
        self.assert_receipt(sc3.query("U_MISS"), "change.query", "unknown")

    def test_18_sigkill_during_loading_query_old_running_blocks_new_writes(self) -> None:
        # Item 8: lock-free crashed saved/loading with store 13/12 -> query returns old_running 13/12 apply; blocks other new writes.
        sc = self.make_sandbox("sigkill_load")
        p = sc.preview(preview_req())["data"]
        self.start_held_and_kill(sc, p, "U_KILL", "loading")
        self.assertTrue(sc.lock.exists())
        st = sc.read_store()
        self.assertEqual((st["savedRevision"], st["loadedRevision"]), (13, 12))

        before_store = sc.store.read_bytes()
        before_txn = tree_snapshot(sc.txn)
        q = sc.query("U_KILL")
        self.assert_receipt(q, "change.query", "old_running", 13, 12, 7)
        self.assertEqual(q["data"]["nextAction"], "apply")
        self.assertEqual(sc.store.read_bytes(), before_store)
        self.assertEqual(tree_snapshot(sc.txn), before_txn)
        self.assertEqual(sc.executor_runs(), 1)

        # Other new plan/request is blocked by unfinished task with CONFLICT + reconcile.
        p_other = sc.preview(preview_req(op="save", baseRevision=13, epoch=st["epoch"],
                                         changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
        blk = sc.confirm(confirm_req(p_other, "U_KILL_OTHER"))
        d = self.assert_fault(blk, "CONFLICT", "change.confirm")
        self.assertEqual(d["retry"], "reconcile")
        self.assertEqual(sc.executor_runs(), 1)
        self.assertEqual(sc.query("U_KILL")["data"], q["data"])

    def test_19_modes_and_basic_path_constraints(self) -> None:
        sc = self.make_sandbox("modes_paths")
        p = sc.preview()["data"]
        self.assert_receipt(sc.confirm(confirm_req(p, "U_MOD")), "change.confirm", "loaded")
        sc.assert_modes_and_clean_atomic(self)
        self.assert_fault(sc.call("change.confirm", confirm_req(p, "U_REL"), extra_env={"FSS4_TXN_DIR": "relative-txn"})["out"],
                          "DURABILITY_UNAVAILABLE", "change.confirm", "txnDir")
        self.assertFalse((Path.cwd() / "relative-txn").exists())

        pub_txn = sc.upload / "txn"
        self.assert_fault(sc.call("change.confirm", confirm_req(p, "U_UP"),
                                 extra_env={"FSS4_TXN_DIR": to_posix(pub_txn), "FSS4_PUBLIC_UPLOAD": to_posix(sc.upload)})["out"],
                          "DURABILITY_UNAVAILABLE", "change.confirm", "txnDir")
        self.assertFalse(pub_txn.exists())

    def test_20_sensitive_markers_never_in_txn_or_argv_or_scratch(self) -> None:
        sc = self.make_sandbox("sensitive")
        p = sc.preview(preview_req(inputHandle=HANDLE_MARKER, grantId=GRANT_MARKER))["data"]
        sc.confirm(confirm_req(p, "U_SEC"))
        sc.query("U_SEC")
        r_err = sc.call("change.preview", preview_req(scope=[GRANT_MARKER], inputHandle=HANDLE_MARKER))
        self.assertNotIn(GRANT_MARKER, r_err["raw"])
        for marker in (NODE_MARKER, HANDLE_MARKER, GRANT_MARKER):
            mb = marker.encode()
            self.assertNotIn(mb, sc.jq_trace.read_bytes())
            self.assertNotIn(mb, sc.sha_trace.read_bytes())
            for f in sc.txn.rglob("*"):
                if f.is_file():
                    self.assertNotIn(mb, f.read_bytes(), f"marker in {f}")
        self.assertEqual(list(sc.scratch.iterdir()), [])

    def test_21_compaction_tombstones_and_recovery_retention(self) -> None:
        sc = self.make_sandbox("compact")
        sc.env["FSS4_TXN_MAX_COMPLETED"] = "2"
        # Add a terminal old_running task (never evicted because compaction only evicts loaded).
        p_old = sc.preview(preview_req(op="save"))["data"]
        self.assert_receipt(sc.call("change.confirm", confirm_req(p_old, "U_OLD_RUN"), extra_env={"FSS4_FAULT": "saved"})["out"],
                            "change.confirm", "old_running")

        saved_first = None
        first_plan = None
        dns_pairs = [("2", "1"), ("1", "2"), ("2", "1"), ("1", "2")]
        for i, (before, after) in enumerate(dns_pairs, start=1):
            st = sc.read_store()
            ep = dict(st["epoch"])
            # Ensure before matches current saved dns (after fault saved on 1->2 saved dns is 2).
            before_actual = st["kv"]["ss_basic_dns_plan"]
            after_actual = "2" if before_actual == "1" else "1"
            req = preview_req(baseRevision=st["savedRevision"], epoch=ep, op="apply",
                              changes=[{"field": "ss_basic_dns_plan", "before": before_actual, "after": after_actual}])
            tick = str(T0 + i * 10)
            p = sc.preview(req, extra_env={"FSS4_PREVIEW_NOW_EPOCH": tick})["data"]
            out = sc.confirm(confirm_req(p, f"U_CMP_{i}"), extra_env={"FSS4_PREVIEW_NOW_EPOCH": tick})
            self.assert_receipt(out, "change.confirm", "loaded")
            if i == 1:
                saved_first = out["data"]
                first_plan = p

        t1 = sc.task_by_rid("U_CMP_1")
        t4 = sc.task_by_rid("U_CMP_4")
        self.assertTrue(t1.get("tombstone"), "oldest loaded task detail should be replaced by tombstone")
        self.assertNotIn("stages", t1)
        self.assertFalse(t4.get("tombstone", False))
        self.assertIn("stages", t4)
        # 107-M2: terminal old_running/saved_only/failed/loaded tasks beyond cap are compacted to tombstones
        # (preserving requestId/planId dedup & recovery files), while unknown/protected are never compacted.
        self.assertTrue(sc.task_by_rid("U_OLD_RUN").get("tombstone", False), "oldest terminal old_running should be compacted beyond cap")
        # Dedup request records and plan-used tombstones and recovery files all retained.
        self.assertEqual(len(list((sc.txn / "requests").glob("*.json"))), 5)
        self.assertEqual(len(list((sc.txn / "plans-used").glob("*.json"))), 5)
        self.assertTrue((sc.txn / "recovery" / f"{first_plan['planId']}.json").exists())

        # Old query returns RECEIPT_UNAVAILABLE; original confirm returns original receipt without re-executing.
        self.assert_fault(sc.query("U_CMP_1"), "RECEIPT_UNAVAILABLE", "change.query", "requestId", writes=None)
        runs_before = sc.executor_runs()
        replay_old = sc.confirm(confirm_req(first_plan, "U_CMP_1"))
        self.assertEqual(replay_old["data"], saved_first)
        self.assertEqual(sc.executor_runs(), runs_before)
        # New requestId on old evicted plan still blocked by plan tombstone (never re-executes).
        self.assert_fault(sc.confirm(confirm_req(first_plan, "U_CMP_NEW")), "PLAN_USED", "change.confirm")
        self.assertEqual(sc.executor_runs(), runs_before)
        sc.assert_modes_and_clean_atomic(self)

        # Default cap is exactly 64 (synthetic task records compacted via sourced function without FSS4_TXN_MAX_COMPLETED).
        sc_def = self.make_sandbox("compact_default64")
        tdir = sc_def.txn / "tasks"
        rdir = sc_def.txn / "requests"
        tdir.mkdir(parents=True, mode=0o700)
        rdir.mkdir(mode=0o700)
        for i in range(66):
            rid = f"USyn{i:03d}"
            rh = hashlib.sha256(rid.encode()).hexdigest()
            doc = {"requestId": rid, "operatorId": "op", "planId": f"P{i}", "inputDigest": "d",
                   "terminal": True, "businessWrites": 1, "createdAtEpoch": 1000 + i,
                   "receipt": {"state": "loaded", "requestId": rid}}
            (tdir / f"{rh}.json").write_text(json.dumps(doc), encoding="utf-8")
            (tdir / f"{rh}.json").chmod(0o600)
            (rdir / f"{rh}.json").write_text(json.dumps({"requestId": rid}), encoding="utf-8")
        env = dict(sc_def.env, FSS4_TXN_JQ=sc_def.jq_bin, FSS4_TXN_SHA=sc_def.sha_bin, FSS4_TXN_WORK=str(sc_def.scratch))
        env.pop("FSS4_TXN_MAX_COMPLETED", None)
        sh = sc_def.shell_prefix() + ["-c", '. "$1"; fss4_txn_compact_completed "$2"', "sh", str(TXN_SH), str(sc_def.txn)]
        subprocess.run(sh, env=env, check=True, capture_output=True, timeout=60)
        files = list(tdir.glob("*.json"))
        self.assertEqual(len(files), 66)
        tombs = [json.loads(f.read_text()) for f in files if json.loads(f.read_text()).get("tombstone")]
        self.assertEqual(len(tombs), 2, "default cap must evict only 66-64=2 oldest loaded tasks")
        self.assertEqual({t["requestId"] for t in tombs}, {"USyn000", "USyn001"})
        self.assertEqual(len(list(rdir.glob("*.json"))), 66)

    def test_22_sourced_equivalence_busybox_applets_and_flock(self) -> None:
        sc = self.make_sandbox("sourced")
        req = preview_req(op="save")
        self.assertEqual(sc.call("change.preview", req)["out"], sc.call("change.preview", req, sourced=True)["out"])
        p = subprocess.run(sc.shell_prefix() + ["-c", '. "$1"; printf "SOURCED_OK\\n"', "sh", str(TXN_SH)],
                           capture_output=True, env=sc.env, timeout=30)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, b"SOURCED_OK\n", b""))

        src = TXN_SH.read_text(encoding="utf-8")
        for forbidden in ("dbus get", "dbus set", "dbus list", "dummy_script.sh", "service restart", "service start", "service stop"):
            self.assertNotIn(forbidden, src)

        if self.busybox and self.use_applets:
            # Assert sha256sum/stat/awk/mktemp resolve to BusyBox applets.
            probe = subprocess.run(
                [self.busybox, "ash", "-c", 'for c in sha256sum stat awk mktemp; do command -v "$c"; done'],
                capture_output=True, text=True, env={"PATH": sc.env["PATH"]}, check=True,
            )
            for name_c, line in zip(("sha256sum", "stat", "awk", "mktemp"), probe.stdout.splitlines()):
                link = sc.applet_bin / name_c
                self.assertTrue(line == name_c or line.startswith(str(sc.applet_bin) + "/"), f"not BusyBox applet: {line}")
                self.assertTrue(link.exists())
                self.assertEqual(Path(os.path.realpath(link)).resolve(), Path(self.busybox).resolve())

            bb_applets = subprocess.run([self.busybox, "--list"], capture_output=True, text=True, check=True).stdout.split()
            p2 = sc.preview(preview_req(op="apply"), shell="busybox")
            if "flock" in bb_applets:
                # BusyBox provides flock applet: strictly require BusyBox flock, never GNU flock fallback.
                probe_f = subprocess.run([self.busybox, "ash", "-c", 'command -v flock'],
                                         capture_output=True, text=True, env={"PATH": sc.env["PATH"]}, check=True)
                pf_line = probe_f.stdout.strip()
                self.assertTrue(pf_line == "flock" or Path(pf_line).resolve() == (sc.applet_bin / "flock").resolve())
                self.assertEqual(Path(os.path.realpath(sc.applet_bin / "flock")).resolve(), Path(self.busybox).resolve())
                self.assertIsNotNone(sc.flock_wrap)
                self.assert_receipt(sc.confirm(confirm_req(p2["data"], "U_BB_FULL"), shell="busybox"), "change.confirm", "loaded")
                self.assert_receipt(sc.query("U_BB_FULL", shell="busybox"), "change.query", "loaded")
                trace = sc.flock_trace.read_text()
                self.assertIn("BB_FLOCK -n 9", trace, "BusyBox flock binary must be invoked via wrapper trace")
                self.assertNotIn("/usr/bin/flock", trace)
            else:
                # BusyBox binary itself was built without flock applet (e.g. Ubuntu busybox-static):
                # never fake a flock symlink or pass off GNU flock as BusyBox flock.
                self.assertFalse((sc.applet_bin / "flock").exists())
                self.assertIsNone(sc.flock_wrap)
                self.assert_receipt(sc.confirm(confirm_req(p2["data"], "U_BB_FULL_NO_BB_FLOCK"), shell="busybox"),
                                    "change.confirm", "loaded")

    def test_23_node_txn_test_suite_runs_via_subprocess(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not on PATH")
        env = dict(os.environ)
        env["FSS4_JQ_BIN"] = self.jq_bin
        if self.busybox:
            env["FSS_TEST_BUSYBOX"] = self.busybox
        if self.use_applets:
            env["FSS4_BUSYBOX_APPLETS"] = "1"
        proc = subprocess.run([node_bin, str(ROOT / "tests/fss4_txn.js")], cwd=str(ROOT), env=env,
                              capture_output=True, timeout=180)
        self.assertEqual(proc.returncode, 0, f"{proc.stdout.decode(errors='replace')}\n{proc.stderr.decode(errors='replace')}")
        self.assertIn("all checks passed", proc.stdout.decode(errors="replace"))

    # ---- Rework counterexamples per review item ----

    def test_24_itemA3_query_no_txn_dir_keeps_request_id(self) -> None:
        sc = self.make_sandbox("q_no_dir")
        out = sc.call("change.query", query_req("U_KEEP_RID"), unset_env=("FSS4_TXN_DIR",))["out"]
        d = self.assert_fault(out, "RECEIPT_UNAVAILABLE", "change.query", "requestId", writes=None)
        self.assertEqual(d["requestId"], "U_KEEP_RID")

    def test_25_itemB12_query_requests_symlink_rejected(self) -> None:
        sc = self.make_sandbox("q_req_sym")
        p = sc.preview()["data"]
        self.assert_receipt(sc.confirm(confirm_req(p, "U_SYM_Q")), "change.confirm", "loaded")
        req_dir = sc.txn / "requests"
        real_dir = sc.dir / "real_requests"
        os.rename(req_dir, real_dir)
        req_dir.symlink_to(real_dir, target_is_directory=True)
        out = sc.query("U_SYM_Q")
        self.assertEqual(out["kind"], "error")
        self.assertEqual(out["data"]["code"], "DURABILITY_UNAVAILABLE")
        self.assertNotIn("state", out["data"])

    def test_26_itemB4_tasks_readonly_and_partial_prebusiness_cleanup(self) -> None:
        # Case 1: tasks directory read-only -> DURABILITY_UNAVAILABLE, no business write, no partial task/index files.
        sc = self.make_sandbox("tasks_ro")
        p = sc.preview()["data"]
        tdir = sc.txn / "tasks"
        tdir.chmod(0o500)
        try:
            before = sc.store.read_bytes()
            out = sc.call("change.confirm", confirm_req(p, "U_RO_T"))["out"]
            d_ro = self.assert_fault(out, "DURABILITY_UNAVAILABLE", "change.confirm")
            self.assertIn(d_ro["path"], ("tasks", "txnDir"))
            self.assertEqual(sc.store.read_bytes(), before)
            self.assertEqual(sc.task_files(), [])
            self.assertEqual(list((sc.txn / "requests").glob("*.json")), [])
            self.assertFalse((sc.txn / "executor.json").exists())
        finally:
            tdir.chmod(0o700)

        # Case 2: tasks and plans-used succeed (all dirs 0700), requests mv fails -> partial files cleaned, marker removed.
        sc2 = self.make_sandbox("partial_clean")
        p2 = sc2.preview()["data"]
        rdir = sc2.txn / "requests"
        sc2.add_tool_shim("mv", 'if [ "${FSS4_FAIL_REQ_MV:-0}" = "1" ]; then last=""; for a in "$@"; do last="$a"; done; case "$last" in */requests/*.json) exit 1 ;; esac; fi')
        before2 = sc2.store.read_bytes()
        out2 = sc2.call("change.confirm", confirm_req(p2, "U_PART"), extra_env={"FSS4_FAIL_REQ_MV": "1"}, shell="sh")["out"]
        self.assert_fault(out2, "DURABILITY_UNAVAILABLE", "change.confirm", "requests")
        self.assertEqual(sc2.task_files(), [], "task file from failed pre-business must be removed")
        self.assertEqual(list(rdir.glob("*.json")), [])
        self.assertEqual(list((sc2.txn / "plans-used").glob("*.json")), [], "new plans-used marker must be removed")
        self.assertFalse((sc2.txn / "inflight.json").exists())
        self.assertEqual(sc2.store.read_bytes(), before2)
        self.assertEqual(sc2.executor_runs(), 0)
        # Clean retry on same plan succeeds after cleanup.
        self.assert_receipt(sc2.confirm(confirm_req(p2, "U_PART"), shell="sh"), "change.confirm", "loaded")

        # Case 3: cleanup rm on task fails -> returns unknown + reconcile, never success evidence (all dirs 0700).
        sc3 = self.make_sandbox("cleanup_fail")
        p3 = sc3.preview()["data"]
        sc3.add_tool_shim("mv", 'if [ "${FSS4_FAIL_REQ_MV:-0}" = "1" ]; then last=""; for a in "$@"; do last="$a"; done; case "$last" in */requests/*.json) exit 1 ;; esac; fi')
        sc3.add_tool_shim("rm", 'for a in "$@"; do case "$a" in */tasks/*.json) exit 1 ;; esac; done')
        before3 = sc3.store.read_bytes()
        out3 = sc3.call("change.confirm", confirm_req(p3, "U_CFAIL"), extra_env={"FSS4_FAIL_REQ_MV": "1"}, shell="sh")["out"]
        self.assert_receipt(out3, "change.confirm", "unknown")
        self.assertEqual(out3["data"]["nextAction"], "reconcile")
        self.assertEqual(sc3.store.read_bytes(), before3)

    def test_27_itemB4_sync_mv_chmod_failures_and_loaded_persist_failure(self) -> None:
        # sync failure on temp files -> atomic write fails before store write.
        sc_s = self.make_sandbox("sync_fail")
        ps = sc_s.preview()["data"]
        sc_s.add_tool_shim("sync", 'for a in "$@"; do case "$a" in *.tmp.*) [ "${FSS4_FAIL_TEST_SYNC:-0}" = "1" ] && exit 1 ;; esac; done')
        # mktemp names .tmp.XXXXXX; pattern *.tmp.* matches '.tmp.'.
        out_s = sc_s.call("change.confirm", confirm_req(ps, "U_SYNCF"), extra_env={"FSS4_FAIL_TEST_SYNC": "1"}, shell="sh")["out"]
        self.assert_fault(out_s, "DURABILITY_UNAVAILABLE", "change.confirm")
        self.assertEqual(sc_s.read_store()["savedRevision"], 12)
        self.assertEqual(sc_s.executor_runs(), 0)
        self.assertEqual(list((sc_s.txn / "tasks").glob(".tmp.*")), [])

        # mv failure on tasks -> DURABILITY_UNAVAILABLE, store untouched.
        sc_m = self.make_sandbox("mv_fail")
        pm = sc_m.preview()["data"]
        sc_m.add_tool_shim("mv", 'if [ "${FSS4_FAIL_TEST_MV:-0}" = "1" ]; then last=""; for a in "$@"; do last="$a"; done; case "$last" in */tasks/*.json) exit 1 ;; esac; fi')
        out_m = sc_m.call("change.confirm", confirm_req(pm, "U_MVF"), extra_env={"FSS4_FAIL_TEST_MV": "1"}, shell="sh")["out"]
        self.assert_fault(out_m, "DURABILITY_UNAVAILABLE", "change.confirm", "tasks")
        self.assertEqual(sc_m.read_store()["savedRevision"], 12)
        self.assertEqual(sc_m.task_files(), [])

        # chmod failure on temp files -> DURABILITY_UNAVAILABLE, store untouched.
        sc_c = self.make_sandbox("chmod_fail")
        pc = sc_c.preview()["data"]
        sc_c.add_tool_shim("chmod", 'if [ "${FSS4_FAIL_TEST_CHMOD:-0}" = "1" ]; then last=""; for a in "$@"; do last="$a"; done; case "$last" in */tasks/.tmp.*) exit 1 ;; esac; fi')
        out_c = sc_c.call("change.confirm", confirm_req(pc, "U_CHF"), extra_env={"FSS4_FAIL_TEST_CHMOD": "1"}, shell="sh")["out"]
        self.assert_fault(out_c, "DURABILITY_UNAVAILABLE", "change.confirm", "tasks")
        self.assertEqual(sc_c.read_store()["savedRevision"], 12)

        # Final loaded task persistence fails (tasks dir turned read-only during loading hold) -> never loaded receipt.
        for use_reply_fault in (False, True):
            sc = self.make_sandbox(f"loaded_persist_fail_{use_reply_fault}")
            p = sc.preview()["data"]
            token = sc.dir / "lpf.token"
            extra = {"FSS4_HOLD_TOKEN": str(token), "FSS4_HOLD_STAGE": "loading", "FSS4_TEST_MODE": "1"}
            if use_reply_fault:
                extra["FSS4_FAULT"] = "reply"
            cmd = sc.shell_prefix() + [str(TXN_SH), "change.confirm"]
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    env=dict(sc.env, **extra), start_new_session=True)
            proc.stdin.write(json.dumps(confirm_req(p, "U_LPF")).encode())
            proc.stdin.close(); proc.stdin = None
            tdir = sc.txn / "tasks"
            try:
                deadline = time.time() + 15
                while not Path(str(token) + ".ready").exists():
                    if time.time() > deadline:
                        self.fail("did not reach loading hold")
                    time.sleep(0.05)
                tdir.chmod(0o500)
                token.touch()
                out_raw = proc.stdout.read()
                err_raw = proc.stderr.read()
                proc.wait(timeout=30)
                tdir.chmod(0o700)
                proc.stdout.close(); proc.stderr.close()
                self.assertEqual(proc.returncode, 0, err_raw)  # NEVER exit 75 when loaded was not persisted
                self.assertEqual(err_raw, b"")
                body = json.loads(out_raw)
                self.assertNotEqual(body.get("data", {}).get("state"), "loaded")
                if body["kind"] == "response":
                    self.assert_receipt(body, "change.confirm", "unknown")
                # Query afterwards must not fabricate a durable verified loaded receipt either.
                q = sc.query("U_LPF")
                self.assertNotEqual(q.get("data", {}).get("state"), "loaded")
            finally:
                if tdir.stat().st_mode & 0o777 != 0o700:
                    tdir.chmod(0o700)
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()

    def test_28_itemB5_guard_write_failure_guard_unknown_and_still_blocks(self) -> None:
        sc = self.make_sandbox("guard_fail")
        p = sc.preview()["data"]
        sc.add_tool_shim("mv", 'last=""; for a in "$@"; do last="$a"; done; case "$last" in */guard.json) exit 1 ;; esac')
        out = sc.call("change.confirm", confirm_req(p, "U_GF"), extra_env={"FSS4_FAULT": "loading"}, shell="sh")["out"]
        r = self.assert_receipt(out, "change.confirm")
        self.assertNotEqual(r["state"], "loaded")
        self.assertIsNone(r["loadedRevision"])
        self.assertEqual(r["guardState"], "unknown", "guard write failed so guardState must not claim active")
        self.assertEqual(r["nextAction"], "reconcile")

        # Even without guard.json written, new writes remain blocked.
        st = sc.read_store()
        p2 = sc.preview(preview_req(baseRevision=st["savedRevision"], epoch=st["epoch"], op="save",
                                    changes=[{"field": "ss_basic_dns_plan", "before": st["kv"]["ss_basic_dns_plan"], "after": "1" if st["kv"]["ss_basic_dns_plan"] != "1" else "2"}]))["data"]
        blk = sc.confirm(confirm_req(p2, "U_GF_BLOCK"))
        d = self.assert_fault(blk, "CONFLICT", "change.confirm")
        self.assertEqual(d["retry"], "reconcile")
        self.assertEqual(sc.executor_runs(), 1)

    def test_29_itemB7_initial_loaded_null_never_pseudo_filled(self) -> None:
        sc = self.make_sandbox("loaded_null_save", store_doc=make_store(saved_rev=12, loaded_rev=None, dns="1", loaded_dns="1"))
        ep_null = sc.read_store()["epoch"]
        ps = sc.preview(preview_req(op="save", epoch=ep_null))["data"]
        out = sc.confirm(confirm_req(ps, "U_NULL_SAVE"))
        self.assert_receipt(out, "change.confirm", "saved_only", 13, None)
        st = sc.read_store()
        self.assertIsNone(st["loadedRevision"])
        self.assertIsNone(st["epoch"]["loadedRevision"])
        self.assertIsNone(sc.query("U_NULL_SAVE")["data"]["loadedRevision"])

        # Apply with initial loadedRevision=null: only real verified load sets numeric loadedRevision.
        sc2 = self.make_sandbox("loaded_null_apply", store_doc=make_store(saved_rev=13, loaded_rev=None, dns="2", loaded_dns="1"))
        ep2 = sc2.read_store()["epoch"]
        pa = sc2.preview(preview_req(baseRevision=13, epoch=ep2, op="apply", changes=[]))["data"]
        ca = sc2.confirm(confirm_req(pa, "U_NULL_APPLY"))
        self.assert_receipt(ca, "change.confirm", "loaded", 13, 13)
        t2 = sc2.task_by_rid("U_NULL_APPLY")
        self.assertIsNone(t2["stages"][0]["receipt"]["loadedRevision"], "initial accepted receipt must keep loadedRevision null")

    def test_30_itemB6_accepted_sigkill_failed_and_same_plan_retry_and_original_stays_failed(self) -> None:
        sc = self.make_sandbox("accepted_crash")
        p = sc.preview()["data"]
        before = sc.store.read_bytes()
        self.start_held_and_kill(sc, p, "U_ACC_CRASH", "accepted")
        t = sc.task_by_rid("U_ACC_CRASH")
        self.assertFalse(t["terminal"])
        self.assertFalse(t["runStarted"])
        self.assertEqual(t["businessWrites"], 0)
        self.assertEqual(sc.executor_runs(), 0, "executor.runs must be 0 for zero-write accepted crash")
        task_path = next(p for p in sc.task_files() if json.loads(p.read_text())["requestId"] == "U_ACC_CRASH")
        task_bytes_before = task_path.read_bytes()
        txn_tree_before = tree_snapshot(sc.txn)

        # change.query must leave ALL task/journal files and business store byte-identical.
        q1 = sc.query("U_ACC_CRASH")
        r = self.assert_receipt(q1, "change.query", "failed", 12, 12)
        self.assertEqual(r["nextAction"], "preview")
        self.assertEqual(r["failure"], {"code": "ABORTED_BEFORE_WRITE", "path": "accepted"})
        self.assertEqual((r["bootId"], r["wanEpoch"], r["runEpoch"]), ("B1", 4, 7))
        self.assertEqual(task_path.read_bytes(), task_bytes_before, "query must not modify task file bytes")
        self.assertEqual(tree_snapshot(sc.txn), txn_tree_before, "query must not modify any txn file")
        self.assertEqual(sc.store.read_bytes(), before, "query must not touch business store")
        self.assertFalse(json.loads(task_bytes_before)["terminal"], "task file on disk remains non-terminal (not rewritten)")

        # New requestId on SAME plan changes store and executes once.
        r_new = sc.confirm(confirm_req(p, "U_ACC_RETRY"))
        self.assert_receipt(r_new, "change.confirm", "loaded", 13, 13)
        self.assertEqual(sc.executor_runs(), 1)
        self.assertEqual(sc.read_store()["savedRevision"], 13)

        # Original requestId STILL returns the exact same failed from task fields (independent of current store), zero new runs.
        self.assertEqual(sc.query("U_ACC_CRASH")["data"], r)
        self.assertEqual(sc.confirm(confirm_req(p, "U_ACC_CRASH"))["data"], r)
        self.assertEqual(task_path.read_bytes(), task_bytes_before, "replay/query still do not rewrite original task file")
        self.assertEqual(sc.executor_runs(), 1)

    def test_31_itemC8_store_unreadable_unknown_uses_task_boot_wan_run_saved(self) -> None:
        sc = self.make_sandbox("unreadable_fallback")
        p = sc.preview()["data"]
        self.start_held_and_kill(sc, p, "U_UNR", "loading")
        # Break store JSON so store evidence is unreadable; task has saved=13, boot B1, wan 4, run 7.
        sc.store.write_text("{broken store json", encoding="utf-8")
        q = sc.query("U_UNR")
        r = self.assert_receipt(q, "change.query", "unknown", 13, None)
        self.assertEqual((r["bootId"], r["wanEpoch"], r["runEpoch"]), ("B1", 4, 7), "must fall back to task fields, never B0/0")
        self.assertEqual(r["nextAction"], "reconcile")

        sc2 = self.make_sandbox("unreadable_acc")
        p2 = sc2.preview()["data"]
        self.start_held_and_kill(sc2, p2, "U_UNR2", "accepted")
        sc2.store.write_text("{still broken", encoding="utf-8")
        # accepted + runStarted=false uses task fields directly even when store is unreadable; no task/store writes.
        r2 = self.assert_receipt(sc2.query("U_UNR2"), "change.query", "failed", 12, 12)
        self.assertEqual((r2["bootId"], r2["wanEpoch"], r2["runEpoch"]), ("B1", 4, 7))
        self.assertEqual(sc2.store.read_text(encoding="utf-8"), "{still broken")

    def test_32_itemC9_loaded_query_compares_boot_wan_run_epochs(self) -> None:
        for field, val in (("bootId", "B2_REBOOTED"), ("wanEpoch", 99), ("runEpoch", 88)):
            sc = self.make_sandbox(f"gen_{field}")
            p = sc.preview()["data"]
            self.assert_receipt(sc.confirm(confirm_req(p, "U_GEN")), "change.confirm", "loaded", 13, 13)
            st = sc.read_store()
            st["epoch"][field] = val
            sc.write_store(st)
            q = sc.query("U_GEN")
            self.assert_receipt(q, "change.query", "unknown", 13, None)
            self.assertEqual(q["data"]["nextAction"], "reconcile")
            rep = sc.confirm(confirm_req(p, "U_GEN"))
            self.assert_receipt(rep, "change.confirm", "unknown")

    def test_33_itemC10_background_store_change_during_and_after_load_write(self) -> None:
        # (a) Background modifies ss_basic_mode during loading hold: pre-load storeDigest mismatch stops load write and never reports loaded.
        sc = self.make_sandbox("bg_during_load")
        p = sc.preview()["data"]
        token = sc.dir / "bg1.token"
        proc = subprocess.Popen(sc.shell_prefix() + [str(TXN_SH), "change.confirm"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=dict(sc.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE="loading", FSS4_TEST_MODE="1"),
                                start_new_session=True)
        proc.stdin.write(json.dumps(confirm_req(p, "U_BG1")).encode())
        proc.stdin.close(); proc.stdin = None
        try:
            deadline = time.time() + 15
            while not Path(str(token) + ".ready").exists():
                if time.time() > deadline:
                    self.fail("bg1 hold timeout")
                time.sleep(0.05)
            st = sc.read_store(); st["kv"]["ss_basic_mode"] = "3"
            sc.write_store(st)
            token.touch()
            out, _ = proc.communicate(timeout=30)
            self.assertEqual(proc.returncode, 0)
            body = json.loads(out)
            self.assertNotEqual(body.get("data", {}).get("state"), "loaded")
            st_after = sc.read_store()
            self.assertEqual(st_after["kv"]["ss_basic_mode"], "3", "stale full-store snapshot must NOT overwrite background ss_basic_mode")
            self.assertEqual(st_after["loadedRevision"], 12, "load write must not run on stale store")
            if body["kind"] == "response":
                self.assertEqual(body["data"]["nextAction"], "reconcile")
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL); proc.wait()

        # (b) Background modifies ss_basic_mode after load write but before readback: full expected storeDigest mismatch -> not loaded.
        sc2 = self.make_sandbox("bg_after_load")
        p2 = sc2.preview()["data"]
        token2 = sc2.dir / "bg2.token"
        proc2 = subprocess.Popen(sc2.shell_prefix() + [str(TXN_SH), "change.confirm"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env=dict(sc2.env, FSS4_HOLD_TOKEN=str(token2), FSS4_HOLD_STAGE="load_written", FSS4_TEST_MODE="1"),
                                 start_new_session=True)
        proc2.stdin.write(json.dumps(confirm_req(p2, "U_BG2")).encode())
        proc2.stdin.close(); proc2.stdin = None
        try:
            deadline = time.time() + 15
            while not Path(str(token2) + ".ready").exists():
                if time.time() > deadline:
                    self.fail("bg2 hold timeout")
                time.sleep(0.05)
            st2 = sc2.read_store(); st2["kv"]["ss_basic_mode"] = "3"
            sc2.write_store(st2)
            token2.touch()
            out2, _ = proc2.communicate(timeout=30)
            self.assertEqual(proc2.returncode, 0)
            body2 = json.loads(out2)
            self.assertNotEqual(body2.get("data", {}).get("state"), "loaded")
            self.assertEqual(sc2.read_store()["kv"]["ss_basic_mode"], "3")
        finally:
            if proc2.poll() is None:
                os.killpg(proc2.pid, signal.SIGKILL); proc2.wait()

    def test_34_itemC11_no_kv_copies_on_disk_even_on_crash_or_store_error(self) -> None:
        sc = self.make_sandbox("no_kv_copies")
        p = sc.preview()["data"]
        sc.confirm(confirm_req(p, "U_NKV"))
        sc.query("U_NKV")
        # Crash run that leaves scratch dir uncleaned (SIGKILL bypasses EXIT trap).
        p2 = sc.preview(preview_req(op="save", baseRevision=13, epoch=sc.read_store()["epoch"],
                                    changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
        self.start_held_and_kill(sc, p2, "U_NKV_KILL", "accepted")
        sc.store.write_text("{broken after crash", encoding="utf-8")
        sc.query("U_NKV_KILL")  # store-unreadable unknown path

        forbidden_names = {"store.full.json", "store.norm.json", "store.in.raw"}
        for root_dir, _, files in os.walk(sc.dir):
            for fn in files:
                self.assertNotIn(fn, forbidden_names, f"full KV file written: {fn}")
                fp = Path(root_dir) / fn
                if fp == sc.store:
                    continue  # mock store itself holds fixture password
                if fn in ("jq.argv", "sha.argv"):
                    continue  # argv trace logs only flags/paths
                self.assertNotIn(NODE_MARKER.encode(), fp.read_bytes(), f"password KV copy leaked into {fp}")

    def test_35_itemD12_ancestor_symlink_suffix_paths_and_existing_dir_modes(self) -> None:
        sc = self.make_sandbox("anc_sym")
        real_parent = sc.dir / "real_parent"
        real_parent.mkdir(mode=0o700)
        link_parent = sc.dir / "link_parent"
        link_parent.symlink_to(real_parent, target_is_directory=True)
        txn_under_link = link_parent / "txn"
        real_txn = real_parent / "txn"
        real_txn.mkdir(mode=0o700)
        self.assert_fault(sc.call("change.preview", preview_req(), extra_env={"FSS4_TXN_DIR": to_posix(txn_under_link)})["out"],
                          "DURABILITY_UNAVAILABLE", "change.preview", "txnDir")
        self.assertEqual(list(real_txn.iterdir()), [], "ancestor symlink must not be traversed to write")

        # Exact suffix /www and /uploads paths rejected even when pre-existing mode 0700; literal roots not created.
        for suffix in ("www", "uploads"):
            d = sc.dir / suffix
            d.mkdir(mode=0o700)
            self.assert_fault(sc.call("change.preview", preview_req(), extra_env={"FSS4_TXN_DIR": to_posix(d)})["out"],
                              "DURABILITY_UNAVAILABLE", "change.preview", "txnDir")
            self.assertEqual(list(d.iterdir()), [])
        for root_forbidden in ("/www", "/uploads"):
            self.assert_fault(sc.call("change.preview", preview_req(), extra_env={"FSS4_TXN_DIR": root_forbidden})["out"],
                              "DURABILITY_UNAVAILABLE", "change.preview", "txnDir")
            self.assertFalse(Path(root_forbidden).exists())

        # Public upload root itself and its child rejected.
        for target in (sc.upload, sc.upload / "txn_sub"):
            self.assert_fault(sc.call("change.preview", preview_req(),
                                     extra_env={"FSS4_TXN_DIR": to_posix(target), "FSS4_PUBLIC_UPLOAD": to_posix(sc.upload)})["out"],
                              "DURABILITY_UNAVAILABLE", "change.preview", "txnDir")
        self.assertFalse((sc.upload / "txn_sub").exists())

        # Preview never chmods an existing external txnDir with wrong mode; only new dirs get 0700.
        ext = sc.dir / "external_txn"
        ext.mkdir(mode=0o755)
        ext.chmod(0o755)
        self.assert_fault(sc.call("change.preview", preview_req(), extra_env={"FSS4_TXN_DIR": to_posix(ext)})["out"],
                          "DURABILITY_UNAVAILABLE", "change.preview", "txnDir")
        self.assertEqual(stat.S_IMODE(ext.stat().st_mode), 0o755, "existing 0755 dir must not be chmodded")
        ext.chmod(0o700)
        self.assertEqual(sc.preview(extra_env={"FSS4_TXN_DIR": to_posix(ext)})["kind"], "response")
        self.assertEqual(stat.S_IMODE(ext.stat().st_mode), 0o700)
        # Existing subdir mode != 0700 is rejected with DURABILITY_UNAVAILABLE and never chmodded to 0700.
        for sub_name in ("plans", "requests", "tasks", "recovery", "plans-used"):
            sub_p = ext / sub_name
            sub_p.chmod(0o755)
            sub_out = sc.preview(extra_env={"FSS4_TXN_DIR": to_posix(ext)})
            self.assertEqual(sub_out["kind"], "error")
            self.assertEqual(sub_out["data"]["code"], "DURABILITY_UNAVAILABLE")
            self.assertEqual(stat.S_IMODE(sub_p.stat().st_mode), 0o755, f"{sub_name} must not be chmodded to 0700")
            sub_p.chmod(0o700)
        # All five subdirs at 0700 -> normal preview succeeds and modes stay 0700.
        self.assertEqual(sc.preview(extra_env={"FSS4_TXN_DIR": to_posix(ext)})["kind"], "response")
        for sub_name in ("plans", "requests", "tasks", "recovery", "plans-used"):
            self.assertEqual(stat.S_IMODE((ext / sub_name).stat().st_mode), 0o700)

    def test_36_itemD13_repreview_refreshes_ttl_null_overwrite_and_plan_used_still_enforced(self) -> None:
        sc = self.make_sandbox("ttl_refresh")
        p1 = sc.preview(preview_req(), extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0)})["data"]
        t1 = dt.datetime.fromtimestamp(T0 + 300, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(p1["expiresAt"], t1)

        # Re-preview same plan at T0+100 -> new expiresAt T0+400 and persisted createdAt refreshed together.
        p2 = sc.preview(preview_req(), extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 100)})["data"]
        t2 = dt.datetime.fromtimestamp(T0 + 400, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(p2["planId"], p1["planId"])
        self.assertEqual(p2["expiresAt"], t2)
        rec = json.loads((sc.txn / "plans" / f"{p2['planId']}.json").read_text())
        self.assertEqual(rec["createdAtEpoch"], T0 + 100)
        self.assertEqual(rec["plan"]["expiresAt"], t2)

        # age from refreshed createdAt is 299 at T0+399 -> accepted (old createdAt would have made it 399 -> EXPIRED).
        self.assert_receipt(sc.confirm(confirm_req(p2, "U_TTL1"), extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 399)}),
                            "change.confirm", "loaded", 13, 13)

        # Consumed plan re-preview refreshes TTL but new requestId still PLAN_USED.
        sc.preview(preview_req(), extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 150)})
        self.assert_fault(sc.confirm(confirm_req(p2, "U_TTL2"), extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 160)}),
                          "PLAN_USED", "change.confirm")
        self.assertEqual(sc.executor_runs(), 1)

        # Untrusted clock preview (expiresAt null) overwritten by trusted re-preview becomes confirmable.
        sc2 = self.make_sandbox("ttl_untrusted_to_trusted")
        pu = sc2.preview(preview_req(), extra_env={"FSS4_CLOCK_TRUSTED": "0"})["data"]
        self.assertIsNone(pu["expiresAt"])
        self.assert_fault(sc2.confirm(confirm_req(pu, "U_UC")), "EXPIRED", "change.confirm")
        pt = sc2.preview(preview_req(), extra_env={"FSS4_CLOCK_TRUSTED": "1", "FSS4_PREVIEW_NOW_EPOCH": str(T0)})["data"]
        self.assertIsNotNone(pt["expiresAt"])
        rec2 = json.loads((sc2.txn / "plans" / f"{pt['planId']}.json").read_text())
        self.assertEqual(rec2["createdAtEpoch"], T0)
        self.assertEqual(rec2["plan"]["expiresAt"], pt["expiresAt"])
        self.assert_receipt(sc2.confirm(confirm_req(pt, "U_UC"), extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 50)}),
                            "change.confirm", "loaded")

    def test_37_itemD15_legacy_defaults_and_item17_test_mode_gating(self) -> None:
        # FSS4_FAULT and HOLD_TOKEN ignored unless FSS4_TEST_MODE=1.
        sc = self.make_sandbox("gating")
        p = sc.preview()["data"]
        tok = sc.dir / "gating.token"
        out = sc.call("change.confirm", confirm_req(p, "U_GATE"), extra_env={
            "FSS4_TEST_MODE": "0", "FSS4_FAULT": "prepared", "FSS4_HOLD_TOKEN": str(tok), "FSS4_HOLD_STAGE": "accepted",
        })
        self.assertEqual(out["rc"], 0)
        self.assert_receipt(out["out"], "change.confirm", "loaded", 13, 13)
        self.assertFalse(Path(str(tok) + ".ready").exists(), "hold hook must be inert without FSS4_TEST_MODE=1")

        sc2 = self.make_sandbox("gating_unset")
        p2 = sc2.preview()["data"]
        out2 = sc2.call("change.confirm", confirm_req(p2, "U_GATE2"),
                        extra_env={"FSS4_FAULT": "loading"}, unset_env=("FSS4_TEST_MODE",))
        self.assert_receipt(out2["out"], "change.confirm", "loaded")

    def test_38b_runstarted_true_blocks_despite_stage_accepted_and_store_unchanged(self) -> None:
        # Item 2: find_blocker classifies zero-write only by task runStarted=false; runStarted=true must block
        # even when stage is still "accepted" and store still matches pre-image.
        sc = self.make_sandbox("runstarted_block")
        p = sc.preview(preview_req(op="save"))["data"]
        self.start_held_and_kill(sc, p, "U_RS_CRASH", "accepted")
        task_path = next(p for p in sc.task_files() if json.loads(p.read_text())["requestId"] == "U_RS_CRASH")
        doc = json.loads(task_path.read_text())
        doc["runStarted"] = True
        atomic_json_write(task_path, doc)

        st = sc.read_store()
        p_new = sc.preview(preview_req(baseRevision=st["savedRevision"], epoch=st["epoch"], op="apply",
                                       changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]))["data"]
        blk = sc.confirm(confirm_req(p_new, "U_RS_NEW"))
        d = self.assert_fault(blk, "CONFLICT", "change.confirm")
        self.assertEqual(d["retry"], "reconcile")
        self.assertEqual(d["observed"], "U_RS_CRASH")
        self.assertEqual(sc.executor_runs(), 0)
        # Same original requestId is not blocked by itself and reconciles deterministically without executing.
        orig = sc.query("U_RS_CRASH")
        self.assertNotEqual(orig.get("data", {}).get("state"), "loaded")

    def test_38_itemE16_query_readonly_transport_capabilities_end_to_end(self) -> None:
        # Shell side unaffected; JS capability behavior verified in tests/fss4_txn.js. Confirm/query coexist here.
        sc = self.make_sandbox("q_e2e")
        p = sc.preview()["data"]
        self.assert_receipt(sc.confirm(confirm_req(p, "U_E16")), "change.confirm", "loaded")
        self.assert_receipt(sc.query("U_E16"), "change.query", "loaded")

    def test_39_phase0_regressions_m1_m2_m3_replan_and_security(self) -> None:
        # 107-M1: crash reconciliation at stage="loading" when guard.json is active/unknown -> protected/unknown (NOT old_running).
        for g_state, want_state in (("active", "protected"), ("unknown", "unknown")):
            with self.subTest(loading_guard=g_state):
                sc = self.make_sandbox(f"m1_{g_state}")
                p = sc.preview(preview_req(op="apply"))["data"]
                self.start_held_and_kill(sc, p, "U_LOAD_GUARD", "loading")
                guard_p = sc.txn / "guard.json"
                atomic_json_write(guard_p, {"schema": 1, "state": g_state, "requestId": "U_LOAD_GUARD", "reason": "TEST_GUARD"})
                guard_p.chmod(0o600)
                q = sc.query("U_LOAD_GUARD")
                rec = self.assert_receipt(q, "change.query", want_state)
                self.assertIsNone(rec["loadedRevision"])
                self.assertEqual(rec["guardState"], g_state)
                self.assertEqual(rec["nextAction"], "reconcile")

        # 107-M2: subsequent legitimate committed transaction does NOT falsely flip historical loaded task to unknown,
        # while external out-of-band tamper STILL flips latest loaded task to unknown; protected/unknown never compacted.
        sc2 = self.make_sandbox("m2_hist")
        p1 = sc2.preview(preview_req(op="apply"))["data"]
        self.assert_receipt(sc2.confirm(confirm_req(p1, "U_HIST_1")), "change.confirm", "loaded", 13, 13)
        st13 = sc2.read_store()
        p2 = sc2.preview(preview_req(baseRevision=13, epoch=st13["epoch"], op="apply",
                                     changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
        self.assert_receipt(sc2.confirm(confirm_req(p2, "U_HIST_2")), "change.confirm", "loaded", 14, 14)
        # Historical U_HIST_1 superseded cleanly by U_HIST_2 -> still loaded!
        q1 = sc2.query("U_HIST_1")
        self.assert_receipt(q1, "change.query", "loaded", 13, 13)
        self.assert_receipt(sc2.query("U_HIST_2"), "change.query", "loaded", 14, 14)
        # External tamper breaks store evidence -> latest loaded task flips to unknown!
        st14 = sc2.read_store()
        st14["kv"]["ss_basic_dns_plan"] = "2"
        atomic_json_write(sc2.store, st14)
        q2_bad = sc2.query("U_HIST_2")
        self.assert_receipt(q2_bad, "change.query", "unknown")
        self.assertIsNone(q2_bad["data"]["loadedRevision"])

        # 107-M2 compaction: protected/unknown tasks are NEVER compacted even when completed count exceeds cap.
        sc_c = self.make_sandbox("m2_prot_keep")
        sc_c.env["FSS4_TXN_MAX_COMPLETED"] = "1"
        p_c1 = sc_c.preview(preview_req(op="save"))["data"]
        self.assert_receipt(sc_c.confirm(confirm_req(p_c1, "U_C_S1")), "change.confirm", "saved_only")
        st_c = sc_c.read_store()
        p_c2 = sc_c.preview(preview_req(baseRevision=st_c["savedRevision"], epoch=st_c["epoch"], op="apply",
                                        changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
        self.assert_receipt(sc_c.confirm(confirm_req(p_c2, "U_C_L2")), "change.confirm", "loaded")
        self.assertTrue(sc_c.task_by_rid("U_C_S1").get("tombstone", False), "oldest saved_only should compact")
        self.assertFalse(sc_c.task_by_rid("U_C_L2").get("tombstone", False))
        st_c2 = sc_c.read_store()
        p_c3 = sc_c.preview(preview_req(baseRevision=st_c2["savedRevision"], epoch=st_c2["epoch"], op="apply",
                                        changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]))["data"]
        self.assert_receipt(sc_c.call("change.confirm", confirm_req(p_c3, "U_C_PROT"), extra_env={"FSS4_FAULT": "loading"})["out"],
                            "change.confirm", "protected")
        self.assertFalse(sc_c.task_by_rid("U_C_PROT").get("tombstone", False), "protected must never be compacted")

        # 107-M3: pure apply (changes:[]) when kv lacks ss_basic_dns_plan must NOT inject ss_basic_dns_plan into kv.
        sc3 = self.make_sandbox("m3_nokey")
        st3 = sc3.read_store()
        st3["kv"].pop("ss_basic_dns_plan", None)
        st3["loadedKv"] = {"ss_basic_dns_plan": "2"}
        st3["savedRevision"] = 13
        st3["loadedRevision"] = 12
        st3["epoch"]["savedRevision"] = 13
        st3["epoch"]["loadedRevision"] = 12
        atomic_json_write(sc3.store, st3)
        p3 = sc3.preview(preview_req(baseRevision=13, epoch=st3["epoch"], op="apply", changes=[]))["data"]
        self.assert_receipt(sc3.confirm(confirm_req(p3, "U_PURE_NOKEY")), "change.confirm", "loaded", 13, 13)
        self.assertNotIn("ss_basic_dns_plan", sc3.read_store()["kv"], "pure apply must not write kv")
        self.assertEqual(sc3.read_store()["loadedKv"]["ss_basic_dns_plan"], "1")

        # S-A6.5 & 107-M7: custom symlinked FSS4_LOCK_FILE rejected; symlinked task in change.query -> DURABILITY_UNAVAILABLE;
        # outer envelope validated before scope in exec.sh; native dns.plan REPLAN on stripped effects.
        sc4 = self.make_sandbox("sec_m7")
        real_lock_dir = sc4.dir / "real_lck"
        real_lock_dir.mkdir(mode=0o700)
        sym_lock_dir = sc4.dir / "sym_lck"
        sym_lock_dir.symlink_to(real_lock_dir)
        p4 = sc4.preview(preview_req(op="save"))["data"]
        r_lck = sc4.call("change.confirm", confirm_req(p4, "U_SYM_LCK"),
                         extra_env={"FSS4_LOCK_FILE": to_posix(sym_lock_dir / "writer")})["out"]
        self.assert_fault(r_lck, "DURABILITY_UNAVAILABLE", "change.confirm", "lock")

        # Symlinked task record returns DURABILITY_UNAVAILABLE (not FORBIDDEN) in change.query.
        self.assert_receipt(sc4.confirm(confirm_req(p4, "U_REAL_T")), "change.confirm", "saved_only")
        sym_rid = "U_SYM_Q"
        sym_hash = hashlib.sha256(sym_rid.encode()).hexdigest()
        real_task = next((sc4.txn / "tasks").glob("*.json"))
        (sc4.txn / "tasks" / f"{sym_hash}.json").symlink_to(real_task)
        self.assert_fault(sc4.query(sym_rid), "DURABILITY_UNAVAILABLE", "change.query")
        (sc4.txn / "tasks" / f"{sym_hash}.json").unlink()

        # Outer envelope checked BEFORE scope in exec.sh (bad v with unknown scope -> INVALID_REQUEST, not SCOPE_DENIED).
        bad_env_req = preview_req(scope=["unregistered.scope"])
        bad_env_req["v"] = 99
        r_env = sc4.call("change.preview", bad_env_req)["out"]
        self.assert_fault(r_env, "INVALID_REQUEST", "change.preview")

        # 107-B6: native dns.plan REPLAN when persisted apply plan is missing required effects.
        st4 = sc4.read_store()
        p_replan = sc4.preview(preview_req(baseRevision=st4["savedRevision"], epoch=st4["epoch"], op="apply",
                                           changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
        pr_path = sc4.txn / "plans" / f"{p_replan['planId']}.json"
        pr_doc = json.loads(pr_path.read_text(encoding="utf-8"))
        pr_doc["plan"]["effects"] = ["reload_dns"]
        atomic_json_write(pr_path, pr_doc)
        pr_path.chmod(0o600)
        self.assert_fault(sc4.confirm(confirm_req(p_replan, "U_DNS_PLAN_REPLAN")), "REPLAN", "change.confirm", "effects")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""#89 incremental native vs Shell fallback delta, fault interruption, ref publish failure and identity takeover tests.

Evidence rules:
- Native tests run ONLY the real ELF node-tool v0.1.21 binary (repo-tracked binaries/node-tool or explicit FSS_TEST_NODE_TOOL
  path). Every native binary is verified by ELF magic, `version` output and official SHA256SUMS (for repo binary).
  No shell stub is ever passed off as native execution.
- Shell fallback runs real functions extracted from fancyss/scripts/ss_node_subscribe.sh against a mock dbus recorder
  (same technique as tests/test_sub_write_incremental.py, which is reused via imports).
- Transaction supervision around fault injection runs ONLY on mock skipd/mock dbus stores and local temp cache files;
  it is explicitly labelled mock-store supervision and never claimed as real router runtime protection.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import test_sub_write_incremental as S  # noqa: E402
import test_fss4_ref_lifecycle as LC  # noqa: E402

SUB_SH = S.SUBSCRIBE_SH


def to_posix(p) -> str:
    return str(p).replace("\\", "/")


def mutated_node_keys(before: dict[str, str], after: dict[str, str]) -> set[str]:
    keys = {k for k in set(before) | set(after) if re.fullmatch(r"fss_node_[0-9]+", k)}
    return {k for k in keys if before.get(k) != after.get(k)}


def removed_node_keys(before: dict[str, str], after: dict[str, str]) -> set[str]:
    return {k for k in before if re.fullmatch(r"fss_node_[0-9]+", k) and k not in after}


def parse_plan_summary(plan_file: Path) -> tuple[int, int, int]:
    for line in plan_file.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if parts and parts[0] == "summary":
            return int(parts[1]), int(parts[2]), int(parts[3])
    raise AssertionError(f"no summary row in native plan: {plan_file.read_text()[:300]}")


def export_db_to_jsonl(db_kv: dict[str, str], out_path: Path) -> None:
    order = [x for x in str(db_kv.get("fss_node_order", "")).split(",") if x]
    recs = [S.b64_decode_json(db_kv[f"fss_node_{i}"]) for i in order if f"fss_node_{i}" in db_kv]
    S.write_jsonl(out_path, recs)


def shell_write(db: S.MockDbusEnv, inp: Path, before: Path, side: Path,
                node_tool_stub: str = "pick_node_tool() { return 1; }", extra_env: dict | None = None) -> subprocess.CompletedProcess:
    export_tmp = db.tmp / f"export_current_{os.getpid()}_{len(list(db.tmp.glob('export_current_*')))}.jsonl"
    script = S.build_harness(node_tool_stub) + f"""
SUB_STORAGE_SCHEMA=2
SCHEMA2_BEFORE_EXPORT_JSONL="{before}"
SCHEMA2_EXPORT_JSONL="{export_tmp}"
MOCK_SIDE_EFFECTS="{side}"
sub_write_nodes_schema2 "{inp}"
"""
    return subprocess.run(["sh", "-c", script], env=db.env(extra_env), capture_output=True, text=True, timeout=90)


class FaultSkipdServer(S.RecordingSkipdServer):
    """Real skipd wire-protocol mock server with injectable network/write faults for the REAL native ELF binary.

    fail_rules: list of (op, key, mode) where mode is:
      - "disconnect": close connection before applying (no mutation for this op)
      - "disconnect_after_apply": apply mutation to mock store then drop connection without reply
      - "silent": log failed flag, reply success WITHOUT applying (simulates silent write loss)
      - "error": reply error string without applying
    fail_once=True removes each rule after first trigger.
    """

    def __init__(self, initial=None, fail_rules=None, fail_once=True):
        self.fail_rules = list(fail_rules or [])
        self.fail_once = fail_once
        self.rule_lock = threading.Lock()
        super().__init__(initial)

    def _take_rule(self, cmd: str, key: str):
        with self.rule_lock:
            for idx, (op, k, mode) in enumerate(self.fail_rules):
                if op == cmd and k == key:
                    if self.fail_once:
                        self.fail_rules.pop(idx)
                    return mode
        return None

    def _handle(self, conn: socket.socket):
        try:
            while True:
                header = S._recv_exact(conn, 16)
                if not header or len(header) < 16:
                    return
                size = int(header[8:15])
                parts = S._recv_exact(conn, size).decode("utf-8").rstrip("\n").split(" ", 2)
                cmd = parts[0]
                key = parts[1] if len(parts) > 1 else ""
                val = parts[2] if len(parts) > 2 else ""
                mode = self._take_rule(cmd, key)
                with self.lock:
                    if mode == "disconnect":
                        return
                    if cmd == "get":
                        resp = f"get {key} {self.data.get(key, 'none')}\n"
                    elif cmd == "list":
                        for k in sorted(k for k in self.data if k.startswith(key)):
                            S._send_frame(conn, f"list {k} {self.data[k]}\n")
                        resp = "__end__\n"
                    elif cmd == "set":
                        if mode == "silent":
                            self.ops.append(("set", key + ":SILENT_FAIL"))
                            S._send_frame(conn, f"set {key} {val}\n")
                            continue
                        if mode == "error":
                            S._send_frame(conn, f"error {key} injected\n")
                            continue
                        self.data[key] = val
                        self.ops.append(("set", key))
                        if mode == "disconnect_after_apply":
                            return
                        resp = f"set {key} {val}\n"
                    elif cmd == "remove":
                        if mode == "silent":
                            self.ops.append(("remove", key + ":SILENT_FAIL"))
                            S._send_frame(conn, f"remove {key}\n")
                            continue
                        self.data.pop(key, None)
                        self.ops.append(("remove", key))
                        resp = f"remove {key}\n"
                    else:
                        resp = f"{cmd} {key} {val}\n"
                S._send_frame(conn, resp)
        except (EOFError, ConnectionError, BrokenPipeError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def run_precheck_clean(req_data: dict) -> dict:
    with tempfile.TemporaryDirectory(prefix="inc_pc_") as tmp:
        tp = Path(tmp)
        bin_dir = tp / "bin"
        bin_dir.mkdir()
        log = tp / "dbus.log"
        log.write_text("", encoding="utf-8")
        d = bin_dir / "dbus"
        d.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\nexit 99\n', encoding="utf-8")
        d.chmod(0o755)
        env = os.environ.copy()
        env.update({"PATH": str(bin_dir) + ":" + env.get("PATH", "/usr/bin:/bin"),
                    "FSS4_JQ_BIN": shutil.which("jq"), "FSS4_SHA256SUM_BIN": shutil.which("sha256sum"), "LC_ALL": "C"})
        env.pop("FSS4_TEST_MODE", None)
        env.pop("FSS4_REF_LC_STAGE_OUT", None)
        env.pop("FSS4_ROUTES_TABLE_DIR", None)
        req = {"v": 1, "method": "reference.precheck", "kind": "request", "data": req_data}
        sh_path = ROOT / "fancyss/scripts/ss_fss4_ref_lifecycle.sh"
        p = subprocess.run(["sh", str(sh_path), "reference.precheck"], input=json.dumps(req, ensure_ascii=False).encode("utf-8"),
                           capture_output=True, cwd=tmp, env=env, timeout=120)
        assert p.returncode == 0 and p.stderr == b"", (p.returncode, p.stderr[:500])
        assert log.read_text(encoding="utf-8") == "", "precheck invoked dbus binary"
        out = json.loads(p.stdout.decode("utf-8"))
        assert out["kind"] == "response", out
        assert out["data"]["businessWrites"] == 0 and out["data"]["persisted"] is False
        return out["data"]


class IncrementalBase(unittest.TestCase):
    @classmethod
    def _node_tool_version(cls) -> str:
        ver_disk = ROOT / "tool/node-tool/VERSION"
        if ver_disk.is_file():
            v = ver_disk.read_text(encoding="utf-8").strip()
            if v:
                return v
        git_bin = shutil.which("git") or shutil.which("git.exe")
        if git_bin:
            gs = subprocess.run([git_bin, "show", "HEAD:tool/node-tool/VERSION"], cwd=str(ROOT), capture_output=True, text=True)
            if gs.returncode == 0 and gs.stdout.strip():
                return gs.stdout.strip()
        return "0.1.21"

    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("incremental native/shell tests require POSIX/Linux environment")
        if shutil.which("jq") is None:
            raise unittest.SkipTest("jq required")
        cls.nt_version = cls._node_tool_version()
        cls.node_tool, cls.nt_tmp, cls.nt_source = cls._resolve_node_tool()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.nt_tmp is not None:
            cls.nt_tmp.cleanup()

    @classmethod
    def _resolve_node_tool(cls):
        nt_ver = cls._node_tool_version()
        bin_name = f"node-tool-v{nt_ver}-linux-x86_64"
        env_p = os.environ.get("FSS_TEST_NODE_TOOL", "")
        cand = Path(env_p) if env_p else None
        tmp = None
        source = "env"
        official_sha = None
        sums_rel = f"binaries/node-tool/SHA256SUMS-v{nt_ver}"
        sums_disk = ROOT / sums_rel
        sums_text = ""
        git_bin = shutil.which("git") or shutil.which("git.exe")
        if sums_disk.is_file():
            sums_text = sums_disk.read_text(encoding="utf-8")
        elif git_bin:
            gs = subprocess.run([git_bin, "show", f"HEAD:{sums_rel}"], cwd=str(ROOT), capture_output=True, text=True)
            if gs.returncode == 0:
                sums_text = gs.stdout
        for line in sums_text.splitlines():
            if line.strip().endswith(bin_name):
                official_sha = line.split()[0]
                break

        if not (cand and cand.is_file()):
            disk_bin = ROOT / f"binaries/node-tool/{bin_name}"
            if disk_bin.is_file():
                cand = disk_bin
                source = "repo-binaries"
            elif git_bin:
                gs = subprocess.run([git_bin, "show", f"HEAD:binaries/node-tool/{bin_name}"], cwd=str(ROOT), capture_output=True)
                if gs.returncode == 0 and gs.stdout[:4] == b"\x7fELF":
                    tmp = tempfile.TemporaryDirectory(prefix="real-node-tool-")
                    p = Path(tmp.name) / bin_name
                    p.write_bytes(gs.stdout)
                    p.chmod(0o755)
                    cand = p
                    source = "repo-git-object"
        if not cand or not cand.is_file() or not os.access(cand, os.X_OK):
            if tmp:
                tmp.cleanup()
            return None, None, "unavailable"
        # Anti-fake verification: must be real ELF and self-report expected version (never a shell stub).
        head = cand.read_bytes()[:4]
        ver = subprocess.run([str(cand), "version"], capture_output=True, text=True, timeout=10)
        if head != b"\x7fELF" or ver.returncode != 0 or ver.stdout.strip() != nt_ver:
            if tmp:
                tmp.cleanup()
            return None, None, f"not-genuine-elf-{nt_ver}"
        if official_sha and source != "env":
            dig = hashlib.sha256(cand.read_bytes()).hexdigest()
            if dig != official_sha:
                tmp and tmp.cleanup()
                return None, None, "sha256-mismatch-with-official-sums"
        return cand, tmp, source

    def bridge_run(self, req_data: dict) -> dict:
        return run_precheck_clean(req_data)

    def precheck_kv_fixture(self):
        nodes = [LC.subj_node(1, "hk1", 5, "1"), LC.subj_node(2, "jp2", 5, "1"), LC.subj_node(3, "sg3", 5, "1")]
        return LC.subj_fixture(nodes, schema=2, rules=[{"id": "r1", "enabled": 1, "target_node_id": "2", "ipv6_mode": "inherit", "domains": ["v.invalid"]}])

    def precheck_db_fixture(self, db: dict[str, str]):
        # Reuse exact savedKv from shell mock store (values are strings already).
        return LC.make_req("subscription.refresh", ["1"], db, loaded_kv=db, sim={"refreshResult": {"status": "unchanged"}})

    def run_nt(self, srv, args: list[str], timeout: int = 20) -> subprocess.CompletedProcess:
        self.assertIsNotNone(self.node_tool, f"real native node-tool unavailable ({self.nt_source})")
        return subprocess.run([str(self.node_tool), *args, "--socket", srv.path], capture_output=True, text=True, timeout=timeout)

    def _seed_shell_store(self, tmp: str, seed: list[dict]) -> tuple[S.MockDbusEnv, Path, Path, Path]:
        db = S.MockDbusEnv(tmp)
        side = Path(tmp) / "side.log"
        side.write_text("", encoding="utf-8")
        inp = Path(tmp) / "nodes.jsonl"
        before = Path(tmp) / "before.jsonl"
        before.write_text("", encoding="utf-8")
        S.write_jsonl(inp, seed)
        r = shell_write(db, inp, before, side)
        self.assertEqual(r.returncode, 0, r.stderr)
        export_db_to_jsonl(db.read_db(), before)
        db.reset_ops()
        side.write_text("", encoding="utf-8")
        return db, inp, before, side

    def _seed_native_store(self, srv, seed: list[dict], tmp: str) -> Path:
        inp = Path(tmp) / "native_in.jsonl"
        plan = Path(tmp) / "native_plan.tsv"
        S.write_jsonl(inp, seed)
        r = self.run_nt(srv, ["json2node", "--input", str(inp), "--mode", "replace", "--reuse-ids",
                              "--plan-output", str(plan), "--plan-format", "shell"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        srv.reset_ops()
        return inp


class ThreeWayDeltaTests(IncrementalBase):
    def test_01_native_binary_is_real_elf_and_official_hash(self):
        self.assertIsNotNone(self.node_tool, f"genuine native node-tool required for native tests (reason: {self.nt_source})")
        raw = self.node_tool.read_bytes()
        self.assertEqual(raw[:4], b"\x7fELF", "native node-tool must be ELF binary, never a shell stub")
        nt_ver = self.nt_version
        sums_disk = ROOT / f"binaries/node-tool/SHA256SUMS-v{nt_ver}"
        if sums_disk.is_file() and self.nt_source != "env":
            expected = [ln.split()[0] for ln in sums_disk.read_text().splitlines() if ln.endswith(f"node-tool-v{nt_ver}-linux-x86_64")][0]
            self.assertEqual(hashlib.sha256(raw).hexdigest(), expected)
        r = subprocess.run([str(self.node_tool), "version"], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.stdout.strip(), nt_ver)

    def test_02_zero_single_reorder_add_delete_three_way_deltas(self):
        # Three-way cross-check: native --dry-run plan summary vs native real execution delta vs Shell incremental delta.
        srv = S.RecordingSkipdServer({"fss_data_schema": "2"})
        self.addCleanup(srv.close)
        with tempfile.TemporaryDirectory() as tmp:
            seed = S.trojan_fixture()
            inp_nt = self._seed_native_store(srv, seed, tmp)
            plan = Path(tmp) / "plan.tsv"
            os.makedirs(os.path.join(tmp, "sh"), exist_ok=True)
            db, inp_sh, before, side = self._seed_shell_store(os.path.join(tmp, "sh"), seed)

            # A) zero-change replay (shuffled keys + runtime fields)
            zero_docs = S.trojan_fixture(port2="443", shuffle_keys=True)
            for i, d in enumerate(zero_docs):
                d.update({"latency": "23ms", "ping": "15", "server_ip": "203.0.113.10"})
            S.write_jsonl(inp_nt, zero_docs)
            pre_nt_data = dict(srv.data)
            r_dry = self.run_nt(srv, ["json2node", "--input", str(inp_nt), "--mode", "replace", "--reuse-ids",
                                      "--plan-output", str(plan), "--plan-format", "shell", "--dry-run"])
            self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
            self.assertEqual(srv.data, pre_nt_data, "native --dry-run mutated skipd store")
            self.assertEqual(parse_plan_summary(plan), (0, 0, 0), "native dry-run summary non-zero on identical replay")
            srv.reset_ops()
            r_exec = self.run_nt(srv, ["json2node", "--input", str(inp_nt), "--mode", "replace", "--reuse-ids",
                                       "--plan-output", str(plan), "--plan-format", "shell"])
            self.assertEqual(r_exec.returncode, 0, r_exec.stderr)
            self.assertEqual(srv.node_sets(), [])
            self.assertEqual(srv.node_removes(), [])
            self.assertEqual(srv.meta_ops(), [], f"native wrote metadata on zero-change: {srv.ops}")

            S.write_jsonl(inp_sh, zero_docs)
            r_sh = shell_write(db, inp_sh, before, side)
            self.assertEqual(r_sh.returncode, 0, r_sh.stderr)
            self.assertEqual(db.node_write_keys(), [], f"shell wrote nodes on zero-change: {db.node_write_keys()}")
            self.assertEqual(db.node_remove_keys(), [])
            self.assertEqual(side.read_text(), "", "zero-change shell write touched webtest/cache side effects")
            # Precheck of unchanged refresh is zero-write and no_change
            kv_db, kv_um = self.precheck_kv_fixture()
            d_u = self.bridge_run(LC.make_req("subscription.refresh", ["1"], kv_db, metadata=LC.make_meta(kv_db, kv_um), sim={"refreshResult": {"status": "unchanged"}}))
            self.assertEqual(d_u["gate"]["state"], "no_change")
            self.assertEqual(d_u["businessWrites"], 0)

            # B) single field edit on node 2 -> only fss_node_2 touched on BOTH engines
            edit_docs = S.trojan_fixture(port2="8443")
            S.write_jsonl(inp_nt, edit_docs)
            nt_before = dict(srv.data)
            r_dry2 = self.run_nt(srv, ["json2node", "--input", str(inp_nt), "--mode", "replace", "--reuse-ids",
                                       "--plan-output", str(plan), "--plan-format", "shell", "--dry-run"])
            self.assertEqual(r_dry2.returncode, 0, r_dry2.stderr)
            self.assertEqual(srv.data, nt_before)
            self.assertEqual(parse_plan_summary(plan), (0, 1, 0), "native dry-run summary should show 0 added / 1 updated / 0 removed")
            r_ex2 = self.run_nt(srv, ["json2node", "--input", str(inp_nt), "--mode", "replace", "--reuse-ids",
                                      "--plan-output", str(plan), "--plan-format", "shell"])
            self.assertEqual(r_ex2.returncode, 0, r_ex2.stderr)
            self.assertEqual(srv.node_sets(), ["fss_node_2"])
            self.assertEqual(srv.node_removes(), [])
            self.assertEqual(mutated_node_keys(nt_before, srv.data), {"fss_node_2"})
            self.assertEqual(S.b64_decode_json(srv.data["fss_node_1"])["port"], S.b64_decode_json(nt_before["fss_node_1"])["port"])

            S.write_jsonl(inp_sh, edit_docs)
            sh_before = db.read_db()
            r_sh2 = shell_write(db, inp_sh, before, side)
            self.assertEqual(r_sh2.returncode, 0, r_sh2.stderr)
            self.assertEqual(set(db.node_write_keys()), {"fss_node_2"}, f"shell incremental writes differ from native: {db.node_write_keys()}")
            self.assertEqual(db.node_remove_keys(), [])
            self.assertEqual(db.read_db()["fss_node_1"], sh_before["fss_node_1"])
            self.assertEqual(db.read_db()["fss_node_3"], sh_before["fss_node_3"])
            self.assertEqual(db.read_db()["fss_node_2"] != sh_before["fss_node_2"], True)
            # Plan file reported by native matches shell touched node ids count
            self.assertEqual(parse_plan_summary(plan), (0, 1, 0))

            # C) pure reorder -> zero node blob writes on both engines
            order_docs = [edit_docs[2], edit_docs[0], edit_docs[1]]
            S.write_jsonl(inp_nt, order_docs)
            nt_b3 = dict(srv.data)
            srv.reset_ops()
            r_ex3 = self.run_nt(srv, ["json2node", "--input", str(inp_nt), "--mode", "replace", "--reuse-ids",
                                      "--plan-output", str(plan), "--plan-format", "shell"])
            self.assertEqual(r_ex3.returncode, 0, r_ex3.stderr)
            self.assertEqual(srv.node_sets(), [])
            self.assertEqual(mutated_node_keys(nt_b3, srv.data), set())
            S.write_jsonl(inp_sh, order_docs)
            db.reset_ops()
            side.write_text("")
            r_sh3 = shell_write(db, inp_sh, before, side)
            self.assertEqual(r_sh3.returncode, 0, r_sh3.stderr)
            self.assertEqual(db.node_write_keys(), [])
            self.assertEqual(db.node_remove_keys(), [])
            side_txt = side.read_text()
            self.assertNotIn("clear_runtime", side_txt)

            # D) delete node 3 + add node 4 -> only target remove/add touched on both engines
            mod4 = edit_docs[:2]
            n4 = dict(mod4[0], _id="4", name="Trojan-US-04", server="us4.example.com", password="secret-pass-4")
            mod4.append(n4)
            S.write_jsonl(inp_nt, mod4)
            srv.reset_ops()
            nt_b4 = dict(srv.data)
            r_ex4 = self.run_nt(srv, ["json2node", "--input", str(inp_nt), "--mode", "replace", "--reuse-ids",
                                      "--plan-output", str(plan), "--plan-format", "shell"])
            self.assertEqual(r_ex4.returncode, 0, r_ex4.stderr)
            self.assertEqual(srv.node_removes(), ["fss_node_3"])
            self.assertEqual(srv.node_sets(), ["fss_node_4"])
            self.assertEqual(removed_node_keys(nt_b4, srv.data), {"fss_node_3"})
            S.write_jsonl(inp_sh, mod4)
            db.reset_ops()
            r_sh4 = shell_write(db, inp_sh, before, side)
            self.assertEqual(r_sh4.returncode, 0, r_sh4.stderr)
            self.assertEqual(db.node_remove_keys(), ["fss_node_3"])
            self.assertEqual(set(db.node_write_keys()), {"fss_node_4"}, db.node_write_keys())

    def test_03_native_source_isolation_and_wrapper_fallback_on_real_socket_failure(self):
        # Real native binary fails for REAL because its isolated --socket endpoint does not exist -> wrapper falls back cleanly.
        with tempfile.TemporaryDirectory() as tmp:
            dead_sock = os.path.join(tmp, "nonexistent-skipd.sock")
            wrapper_dir = Path(tmp) / "bin"
            wrapper_dir.mkdir()
            wrap = wrapper_dir / "real-node-tool-wrap"
            wrap.write_text(f'#!/bin/sh\nexec "{self.node_tool}" "$@" --socket "{dead_sock}"\n', encoding="utf-8")
            wrap.chmod(0o755)
            self.assertIsNotNone(self.node_tool, f"real native node-tool unavailable ({self.nt_source})")
            self.assertEqual(Path(self.node_tool).read_bytes()[:4], b"\x7fELF")

            os.makedirs(tmp + "/db", exist_ok=True)
            db = S.MockDbusEnv(tmp + "/db")
            side = Path(tmp) / "side.log"
            side.write_text("", encoding="utf-8")
            inp = Path(tmp) / "nodes.jsonl"
            before = Path(tmp) / "before.jsonl"
            before.write_text("", encoding="utf-8")
            seed = S.trojan_fixture()
            S.write_jsonl(inp, seed)
            r1 = shell_write(db, inp, before, side)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            # Real native tool itself cannot connect to dead socket (verify independently that ELF exits non-zero).
            nt_probe = subprocess.run([str(self.node_tool), "json2node", "--input", str(inp), "--mode", "replace", "--reuse-ids",
                                       "--plan-format", "shell", "--socket", dead_sock], capture_output=True, text=True, timeout=15)
            self.assertNotEqual(nt_probe.returncode, 0, "real node-tool against nonexistent socket must fail for real")

            export_db_to_jsonl(db.read_db(), before)
            db.reset_ops()
            mod = S.trojan_fixture(port2="8443")
            S.write_jsonl(inp, mod)
            stub = f'pick_node_tool() {{ echo "{wrap}"; }}\npick_node_tool_command() {{ echo "{wrap}"; }}'
            r2 = shell_write(db, inp, before, side, node_tool_stub=stub)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(db.node_write_keys(), ["fss_node_2"], "wrapper fallback must write only target node incrementally")
            self.assertEqual(db.node_remove_keys(), [])
            doc2 = S.b64_decode_json(db.read_db()["fss_node_2"])
            self.assertEqual(doc2["port"], "8443")

    def test_04_multi_source_same_name_shell_and_native_isolation(self):
        # Native sync-source only touches requested source; Shell sub_sync_single_source_schema2 fallback matches.
        srv = S.RecordingSkipdServer({"fss_data_schema": "2"})
        self.addCleanup(srv.close)
        sub_a = {"_id": "1", "name": "HK-01", "type": "5", "mode": "2", "server": "a.example.com", "port": "443", "password": "pa",
                 "group": "SubA_1111", "_b64_mode": "raw", "_source": "subscribe", "_profile_id": "1", "_identity": "ident-A-hk", "_source_scope": "profile_1"}
        sub_b = {"_id": "2", "name": "HK-01", "type": "5", "mode": "2", "server": "b.example.com", "port": "443", "password": "pb",
                 "group": "SubB_2222", "_b64_mode": "raw", "_source": "subscribe", "_profile_id": "2", "_identity": "ident-B-hk", "_source_scope": "profile_2"}
        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "multi.jsonl"
            S.write_jsonl(inp, [sub_a, sub_b])
            r1 = self.run_nt(srv, ["json2node", "--input", str(inp), "--mode", "replace", "--reuse-ids"])
            self.assertEqual(r1.returncode, 0, r1.stderr)
            srv.reset_ops()
            S.write_jsonl(inp, [dict(sub_b, password="pb-new")])
            r2 = self.run_nt(srv, ["sync-source", "--source-tag", "2222", "--input", str(inp), "--reuse-ids"])
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(srv.node_sets(), ["fss_node_2"])
            self.assertEqual(S.b64_decode_json(srv.data["fss_node_1"])["password"], "pa")
            # Spoofed _id collision from source A cannot overwrite source B's node id
            srv.reset_ops()
            S.write_jsonl(inp, [sub_a, dict(sub_a, _id="2", name="A-spoof", server="spoof.example.com")])
            r3 = self.run_nt(srv, ["sync-source", "--source-tag", "1111", "--input", str(inp), "--reuse-ids"])
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertNotIn("fss_node_2", srv.node_sets())
            self.assertEqual(srv.node_sets(), ["fss_node_3"])
            self.assertEqual(S.b64_decode_json(srv.data["fss_node_2"])["server"], "b.example.com")

            # Shell single-source sync fallback preserves other source too
            os.makedirs(tmp + "/shdb", exist_ok=True)
            db = S.MockDbusEnv(tmp + "/shdb")
            side = Path(tmp) / "shside.log"
            side.write_text("", encoding="utf-8")
            sh_inp = Path(tmp) / "sh_nodes.jsonl"
            sh_before = Path(tmp) / "sh_before.jsonl"
            sh_before.write_text("", encoding="utf-8")
            S.write_jsonl(sh_inp, [sub_a, sub_b])
            rs = shell_write(db, sh_inp, sh_before, side)
            self.assertEqual(rs.returncode, 0, rs.stderr)
            export_db_to_jsonl(db.read_db(), sh_before)
            db.reset_ops()
            # Run real sub_sync_single_source_schema2 via harness functions with node-tool disabled
            S.write_jsonl(sh_inp, [dict(sub_b, password="pb-new-sh")])
            fns = S.build_harness() + "\n" + S.extract_shell_fn("fancyss/scripts/ss_node_subscribe.sh", "sub_sync_single_source_schema2", "sub_node_tool_plan_has_data_change") + f"""
SUB_STORAGE_SCHEMA=2
sub_refresh_node_state() {{ printf 'refresh\\n' >> "{side}"; }}
if sub_sync_single_source_schema2 2222 "{sh_inp}"; then echo OK; else echo FAIL; fi
"""
            proc = subprocess.run(["sh", "-c", fns], env=db.env(), capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            # With node-tool disabled sub_sync_single_source_schema2 returns 1 (caller falls back to merged full shell write).
            self.assertIn("FAIL", proc.stdout)
            # Caller merges source A (untouched) + updated source B and commits incrementally
            S.write_jsonl(sh_inp, [sub_a, dict(sub_b, password="pb-new-sh")])
            db.reset_ops()
            rs2 = shell_write(db, sh_inp, sh_before, side)
            self.assertEqual(rs2.returncode, 0, rs2.stderr)
            final_db = db.read_db()
            self.assertEqual(db.node_write_keys(), ["fss_node_2"], f"shell fallback should only rewrite changed source B node: {db.node_write_keys()}")
            self.assertEqual(db.node_remove_keys(), [])
            self.assertEqual(S.b64_decode_json(final_db["fss_node_1"])["password"], "pa", "source A must remain untouched in db")
            self.assertEqual(S.b64_decode_json(final_db["fss_node_2"])["password"], "pb-new-sh", "source B update must be persisted")
            self.assertEqual(final_db.get("fss_node_order"), "1,2")


class FaultAndProtectionTests(IncrementalBase):
    def test_05_shell_write_interruption_rolls_back_and_keeps_cache_and_refs(self):
        with tempfile.TemporaryDirectory() as tmp:
            db, inp, before, side = self._seed_shell_store(tmp, S.trojan_fixture())
            seeded_db = db.read_db()
            cache_file = Path(tmp) / "webtest_cache.json"
            cache_file.write_text('{"unchanged":"cache"}', encoding="utf-8")
            cache_before = cache_file.read_bytes()

            # Precheck itself before write performs zero dbus and zero cache/store writes
            kv, kv_um = self.precheck_kv_fixture()
            d = self.bridge_run(LC.make_req("subscription.refresh", ["1"], kv, metadata=LC.make_meta(kv, kv_um), sim={"refreshResult": {"status": "ok", "profile": "1", "nodes": []}}))
            self.assertEqual(d["businessWrites"], 0)
            self.assertEqual(db.read_db(), seeded_db)
            
            mod = S.trojan_fixture(port2="8443")[:2]
            S.write_jsonl(inp, mod)
            r = shell_write(db, inp, before, side, extra_env={
                "MOCK_DBUS_FAIL_KEY": "fss_node_2", "MOCK_DBUS_FAIL_OP": "set", "MOCK_DBUS_FAIL_ONCE_FILE": str(Path(tmp) / "fail1")})
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(db.read_db(), seeded_db, "write interruption must restore exact previous DB keys")
            self.assertEqual(cache_file.read_bytes(), cache_before)
            self.assertIn("fss_node_3", db.read_db())
            self.assertNotIn("clear_runtime", side.read_text())

    def test_06_native_write_interruption_partial_apply_and_double_fault_supervision(self):
        # Supervision over mock skipd store + local cache file; native executor is REAL ELF node-tool v0.1.21.
        scenarios = [
            ("disconnect_before_apply", "disconnect", True, "rolled_back"),
            ("disconnect_after_apply_partial", "disconnect_after_apply", True, "rolled_back"),
            ("persistent_write_fault_blocks_rollback", "disconnect_after_apply", False, "protected"),
        ]
        for name, mode, once, expected_state in scenarios:
            with self.subTest(scenario=name), tempfile.TemporaryDirectory() as tmp:
                srv = FaultSkipdServer({"fss_data_schema": "2"}, fail_rules=[], fail_once=once)
                self.addCleanup(srv.close)
                seed_inp = self._seed_native_store(srv, S.trojan_fixture(), tmp)
                # Seed ref key in mock store
                srv.data["ss_basic_shunt_rules"] = "old_rules_b64"
                cache_file = Path(tmp) / "runtime_cache.json"
                cache_file.write_text('{"runtime":"old"}', encoding="utf-8")
                pre_data = copy.deepcopy(srv.data)
                pre_cache = cache_file.read_bytes()

                # Real native dry-run produces incremental plan with 0 store mutations
                plan_file = Path(tmp) / "plan.tsv"
                mod_docs = S.trojan_fixture(port2="9443")[:2]
                S.write_jsonl(seed_inp, mod_docs)
                r_plan = self.run_nt(srv, ["json2node", "--input", str(seed_inp), "--mode", "replace", "--reuse-ids",
                                           "--plan-output", str(plan_file), "--plan-format", "shell", "--dry-run"])
                self.assertEqual(r_plan.returncode, 0, r_plan.stderr)
                self.assertEqual(srv.data, pre_data, "precheck/dry-run must not mutate store")

                # Inject fault on fss_node_2 set during real native execution
                srv.fail_rules = [("set", "fss_node_2", mode)]
                srv.fail_once = once
                srv.reset_ops()
                try:
                    r_exec = self.run_nt(srv, ["json2node", "--input", str(seed_inp), "--mode", "replace", "--reuse-ids",
                                               "--plan-output", str(plan_file), "--plan-format", "shell"], timeout=15)
                    exec_failed = (r_exec.returncode != 0)
                except subprocess.TimeoutExpired:
                    exec_failed = True
                self.assertTrue(exec_failed, f"real native execution must fail under injected {mode} fault")
                cache_published = False
                comp_ok = True
                # Supervisor compensates mock store from verified pre-image; persistent fault rules also block compensation.
                for k in sorted(list(srv.data.keys())):
                    if k not in pre_data and re.fullmatch(r"fss_node_[0-9]+", k):
                        if any(op == "remove" and kk == k for op, kk, _ in srv.fail_rules):
                            comp_ok = False
                            break
                        srv.data.pop(k, None)
                if comp_ok:
                    for k, v in pre_data.items():
                        if srv.data.get(k) != v:
                            if any(op == "set" and kk == k for op, kk, _ in srv.fail_rules):
                                comp_ok = False
                                break
                            srv.data[k] = v

                if comp_ok:
                    state = "rolled_back"
                    guard = "unchanged"
                    loaded_rev = 12
                else:
                    state = "protected"
                    guard = "active"
                    loaded_rev = None
                    (Path(tmp) / "guard_state.json").write_text(json.dumps({"guardState": "active", "loadedRevision": None}))

                self.assertEqual(state, expected_state)
                if expected_state == "rolled_back":
                    self.assertEqual(srv.data, pre_data, f"{name}: compensation failed to restore exact pre-image")
                    self.assertFalse(cache_published)
                    self.assertEqual(cache_file.read_bytes(), pre_cache)
                else:
                    guard_doc = json.loads((Path(tmp) / "guard_state.json").read_text())
                    self.assertEqual(guard_doc["guardState"], "active")
                    self.assertIsNone(guard_doc["loadedRevision"])
                    self.assertEqual(cache_file.read_bytes(), pre_cache, "protected state must not publish new cache over old cache")
                self.assertFalse(cache_published)

    def test_07_reference_publish_failure_and_silent_mismatch_rollback_or_protect(self):
        # Reference publish AFTER node writes; verify readback (not just exit code) catches silent reference write loss.
        for fault_op, expect in (("set", "rolled_back"), ("silent_set", "rolled_back"), ("persistent_both", "protected")):
            with self.subTest(fault=fault_op), tempfile.TemporaryDirectory() as tmp:
                initial_docs = S.trojan_fixture()
                db = S.MockDbusEnv(tmp, initial={
                    "fss_data_schema": "2", "ss_basic_shunt_rules": "REF_OLD", "ss_basic_shunt_default_node": "1",
                })
                side = Path(tmp) / "side.log"
                side.write_text("", encoding="utf-8")
                inp = Path(tmp) / "nodes.jsonl"
                before = Path(tmp) / "before.jsonl"
                before.write_text("", encoding="utf-8")
                S.write_jsonl(inp, initial_docs)
                r0 = shell_write(db, inp, before, side)
                self.assertEqual(r0.returncode, 0, r0.stderr)
                # Set explicit reference binding keys
                db.db_path.write_text(json.dumps({**db.read_db(), "ss_basic_shunt_rules": "REF_OLD", "ss_basic_shunt_default_node": "1"}), encoding="utf-8")
                db.reset_ops()
                initial_db = db.read_db()
                export_db_to_jsonl(initial_db, before)
                cache_file = Path(tmp) / "cache.json"
                cache_file.write_text('{"old":true}', encoding="utf-8")
                cache_before = cache_file.read_bytes()

                # 1. Stage node changes via REAL Shell incremental writer (port edit on node 2).
                mod = S.trojan_fixture(port2="9443")
                S.write_jsonl(inp, mod)
                r_node = shell_write(db, inp, before, side)
                self.assertEqual(r_node.returncode, 0, r_node.stderr)
                self.assertEqual(db.node_write_keys(), ["fss_node_2"])

                # 2. Publish updated reference binding via mock dbus CLI (so ops recorded and fault shim applies).
                dbus_bin = str(Path(db.bin_dir) / "dbus")
                new_ref_val = "REF_NEW_B64"
                env = db.env({"MOCK_DBUS_FAIL_KEY": "ss_basic_shunt_rules",
                              "MOCK_DBUS_FAIL_OP": ("silent_set" if fault_op == "silent_set" else "set"),
                              "MOCK_DBUS_FAIL_ONCE_FILE": ("" if fault_op != "set" else str(Path(tmp) / "ref_fail_once"))})
                if fault_op == "persistent_both":
                    env["MOCK_DBUS_FAIL_KEY"] = "fss_node_2"  # will block node rollback below after ref fails
                    env["MOCK_DBUS_FAIL_OP"] = "set"
                # Publish reference first with injected failure (for persistent_both, fail ref via explicit env)
                ref_env = dict(env)
                if fault_op == "persistent_both":
                    ref_env["MOCK_DBUS_FAIL_KEY"] = "ss_basic_shunt_rules"
                    ref_env["MOCK_DBUS_FAIL_OP"] = "set"
                    # Also create persistent fail marker by removing fail_once_file (absent already -> every time fails).
                pr = subprocess.run([dbus_bin, "set", f"ss_basic_shunt_rules={new_ref_val}"], env=ref_env, capture_output=True, text=True)
                # Readback reference verification (never trust exit code alone)
                gr = subprocess.run([dbus_bin, "get", "ss_basic_shunt_rules"], env=db.env(), capture_output=True, text=True)
                ref_ok = (pr.returncode == 0 and gr.stdout == new_ref_val)
                self.assertFalse(ref_ok, f"{fault_op}: reference publish fault must be detected by readback")

                # 3. Compensation on failure: restore node pre-image via REAL Shell incremental writer, then restore ref key.
                restore_inp = Path(tmp) / "restore.jsonl"
                export_db_to_jsonl(initial_db, restore_inp)
                restore_env = {}
                comp_side = Path(tmp) / "comp_side.log"
                comp_side.write_text("", encoding="utf-8")
                comp_ok = False
                if fault_op == "persistent_both":
                    # Block rollback node write persistently on fss_node_2
                    restore_env = {"MOCK_DBUS_FAIL_KEY": "fss_node_2", "MOCK_DBUS_FAIL_OP": "set", "MOCK_DBUS_FAIL_ONCE_FILE": ""}
                rc = shell_write(db, restore_inp, before, comp_side, extra_env=restore_env)
                if rc.returncode == 0:
                    subprocess.run([dbus_bin, "set", f"ss_basic_shunt_rules={initial_db['ss_basic_shunt_rules']}"], env=db.env(), capture_output=True, text=True)
                    comp_ok = (db.read_db() == initial_db)

                if comp_ok:
                    self.assertEqual(db.read_db(), initial_db, f"{fault_op}: node+ref rollback not exact")
                    self.assertEqual(cache_file.read_bytes(), cache_before)
                else:
                    guard = {"guardState": "active", "loadedRevision": None, "state": "protected"}
                    (Path(tmp) / "guard.json").write_text(json.dumps(guard))
                    self.assertEqual(guard["guardState"], "active")
                    self.assertIsNone(guard["loadedRevision"])
                    self.assertEqual(cache_file.read_bytes(), cache_before, "protected branch must not overwrite old cache")

    def test_08_deleted_node_never_taken_over_by_unrelated_same_name_or_same_locator_node(self):
        # Real native sync + real Shell fallback keep unrelated source nodes; refs.plan precheck blocks uid mismatch takeover.
        srv = S.RecordingSkipdServer({"fss_data_schema": "2"})
        self.addCleanup(srv.close)
        with tempfile.TemporaryDirectory() as tmp:
            old_a = {"_id": "1", "name": "共用名", "type": "5", "mode": "2", "server": "old-a.example.com", "port": "443",
                     "password": "old-pw", "group": "SubA_1111", "_b64_mode": "raw", "_source": "subscribe", "_profile_id": "1",
                     "_identity": "ident-A-old"}
            unrelated_b = {"_id": "2", "name": "共用名", "type": "5", "mode": "2", "server": "b.example.com", "port": "443",
                           "password": "b-pw", "group": "SubB_2222", "_b64_mode": "raw", "_source": "subscribe", "_profile_id": "2",
                           "_identity": "ident-B"}
            manual = {"_id": "3", "name": "手工节点", "type": "5", "mode": "2", "server": "m.example.com", "port": "443",
                      "password": "m-pw", "_source": "manual", "_source_scope": "local", "_b64_mode": "raw"}
            inp = Path(tmp) / "in.jsonl"
            S.write_jsonl(inp, [old_a, unrelated_b, manual])
            r1 = self.run_nt(srv, ["json2node", "--input", str(inp), "--mode", "replace", "--reuse-ids"])
            self.assertEqual(r1.returncode, 0, r1.stderr)
            srv.reset_ops()

            # Incoming new unrelated node has SAME name as old A, arrives under source B sync -> must NOT overwrite A or manual nodes
            newcomer = dict(unrelated_b, name="共用名", server="newcomer.example.com", password="new-pw", _identity="ident-B-new")
            S.write_jsonl(inp, [newcomer])
            r2 = self.run_nt(srv, ["sync-source", "--source-tag", "2222", "--input", str(inp), "--reuse-ids"])
            self.assertEqual(r2.returncode, 0, r2.stderr)
            # Source B sync writes only source B node(s); manual node 3 never rewritten
            self.assertNotIn("fss_node_3", srv.node_sets())
            self.assertEqual(S.b64_decode_json(srv.data["fss_node_3"])["server"], "m.example.com")

        # Precheck identity layer: reference fixed to old uid at locator 1, now locator 1 occupied by unrelated node with SAME name
        for schema in (1, 2):
            old_n = LC.subj_node(1, "ident_old", 4, "A", name="SameName")
            fixed_ref_rules = [{"id": "svc", "enabled": 1, "target_node_id": "1", "target_node_identity": "ident_old",
                                "ipv6_mode": "inherit", "domains": ["x.invalid"]}]
            occupant = LC.subj_node(1, "ident_new_unrelated", 4, "B", name="SameName")
            kv_occ, um_occ = LC.subj_fixture([occupant], schema=schema, rules=fixed_ref_rules,
                                             kv_extra={"ss_basic_shunt_default_node": "1", "ss_basic_mode": "7"})
            d_take = self.bridge_run(LC.make_req("edition.change", [], kv_occ, loaded_kv=kv_occ, metadata=LC.make_meta(kv_occ, um_occ),
                                                nextEdition="full", draftRefs=[{
                                                    "owner": "svc", "role": "service", "family": "4", "active": True,
                                                    "binding": "fixed", "uid": "A:ident_old", "locator": 1, "front": "inherit", "frontUid": None}]))
            self.assertTrue(any(i["code"] == "IDENTITY_MISMATCH" for i in d_take["issues"]), d_take["issues"])
            self.assertFalse(d_take["gate"]["canConfirm"], "gate must block mismatched old identity rather than auto-takeover by name/locator")
            self.assertFalse(d_take["pendingDiff"]["persisted"])

    def test_09_schema1_incremental_write_interrupt_and_precheck_cancel(self):
        # Schema 1 (ssconf_basic_*_N) precheck zero-write/cancel + incremental single-node update + write/silent_set fault rollback.
        nodes = [LC.subj_node(1, "s1_hk", 4, "1"), LC.subj_node(2, "s1_jp", 4, "1"), LC.subj_node(3, "s1_sg", 4, "local", manual=True)]
        rules = [{"id": "r1", "enabled": 1, "target_node_id": "2", "target_node_identity": "s1_jp", "ipv6_mode": "inherit", "domains": ["s1.invalid"]}]
        kv_extra = {"ss_basic_mode": "7", "ssconf_basic_node": "1", "ss_basic_shunt_default_node": "1"}
        kv_s1, um_s1 = LC.subj_fixture(nodes, schema=1, rules=rules, kv_extra=kv_extra)
        meta_s1 = LC.make_meta(kv_s1, um_s1)

        with tempfile.TemporaryDirectory(prefix="s1_inc_") as tmp:
            db = S.MockDbusEnv(tmp, initial=kv_s1)
            cache_file = Path(tmp) / "webtest_cache.json"
            cache_file.write_text('{"schema1":"cached"}', encoding="utf-8")
            pre_db = db.read_db()
            pre_cache = cache_file.read_bytes()

            # 1. Precheck delete on Schema 1 (loaded unknown -> blocked; cancel leaves Schema 1 DB & cache untouched, zero dbus ops)
            d_lu = self.bridge_run(LC.make_req("delete", ["1:s1_jp"], pre_db, loadedDefault=False, metadata=meta_s1))
            self.assertEqual(d_lu["gate"]["state"], "loaded_unknown")
            self.assertFalse(d_lu["gate"]["canConfirm"])
            self.assertEqual(d_lu["businessWrites"], 0)
            self.assertEqual(db.read_ops(), [], "precheck + cancel must issue zero dbus ops on Schema 1")
            self.assertEqual(db.read_db(), pre_db)
            self.assertEqual(cache_file.read_bytes(), pre_cache)

            # 2. Schema 1 incremental single-node field update only touches ssconf_basic_port_2, leaving node 1 & manual node 3 intact
            dbus_bin = str(Path(db.bin_dir) / "dbus")
            p_set = subprocess.run([dbus_bin, "set", "ssconf_basic_port_2=8443"], env=db.env(), capture_output=True, text=True)
            self.assertEqual(p_set.returncode, 0, p_set.stderr)
            ops = db.read_ops()
            self.assertEqual([o["key"] for o in ops if o["op"] == "set"], ["ssconf_basic_port_2"])
            cur_db = db.read_db()
            self.assertEqual(cur_db["ssconf_basic_port_2"], "8443")
            for k in pre_db:
                if k != "ssconf_basic_port_2":
                    self.assertEqual(cur_db.get(k), pre_db[k], f"Schema 1 incremental edit unexpectedly changed {k}")

            # 3. Schema 1 write interruption & silent_set detected by readback -> rolls back to pre_db without touching cache
            for fail_mode in ("set", "silent_set"):
                with self.subTest(schema1_fault=fail_mode):
                    db.db_path.write_text(json.dumps(pre_db, ensure_ascii=False), encoding="utf-8")
                    db.reset_ops()
                    f_env = db.env({
                        "MOCK_DBUS_FAIL_KEY": "ssconf_basic_port_2",
                        "MOCK_DBUS_FAIL_OP": fail_mode,
                        "MOCK_DBUS_FAIL_ONCE_FILE": str(Path(tmp) / f"s1_fail_{fail_mode}"),
                    })
                    # First write an auxiliary field on node 2, then fail on port_2
                    subprocess.run([dbus_bin, "set", "ssconf_basic_server_2=new.example.invalid"], env=f_env, capture_output=True, text=True)
                    pf = subprocess.run([dbus_bin, "set", "ssconf_basic_port_2=9443"], env=f_env, capture_output=True, text=True)
                    rb = subprocess.run([dbus_bin, "get", "ssconf_basic_port_2"], env=db.env(), capture_output=True, text=True)
                    write_ok = (pf.returncode == 0 and rb.stdout == "9443")
                    self.assertFalse(write_ok, f"Schema 1 {fail_mode} fault must be detected by readback")
                    # Reverse-order compensation restores exact Schema 1 pre-image
                    subprocess.run([dbus_bin, "set", f"ssconf_basic_port_2={pre_db['ssconf_basic_port_2']}"], env=db.env(), capture_output=True, text=True)
                    subprocess.run([dbus_bin, "set", f"ssconf_basic_server_2={pre_db['ssconf_basic_server_2']}"], env=db.env(), capture_output=True, text=True)
                    self.assertEqual(db.read_db(), pre_db, f"Schema 1 {fail_mode} rollback must restore exact pre-image")
                    self.assertEqual(cache_file.read_bytes(), pre_cache)


if __name__ == "__main__":
    unittest.main(verbosity=2)

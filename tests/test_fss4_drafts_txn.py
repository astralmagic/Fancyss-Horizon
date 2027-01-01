#!/usr/bin/env python3
"""Issue #82 PR1 shell transaction closure tests on mock storage.

Covers ordinary sh, Ubuntu dash, BusyBox ash and BusyBox applets for dns.plan only:
R12 save-only -> saved_only 13/12, pure apply -> loaded 13/13 with simulated DNS
reload/UDP/TCP/query evidence readback, idempotency/concurrency/HTTP-WS equivalent
CLI/sourced parity, version/digest conflicts, role scope denial, and runtime
evidence contradictions returning unknown rather than fake loaded.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import test_fss4_txn as TXN  # noqa: E402

TXN_SH = ROOT / "fancyss/scripts/ss_fss4_txn.sh"
EXEC_SH = ROOT / "fancyss/scripts/ss_fss4_exec.sh"
EPOCH12 = copy.deepcopy(TXN.EPOCH_R12)
T0 = TXN.T0


def posix(p: Path | str) -> str:
    return str(p).replace("\\", "/")


class MatrixScenario(TXN.Scenario):
    def __init__(self, *args, dash_bin: str = "", **kwargs):
        super().__init__(*args, **kwargs)
        self.dash_bin = dash_bin

    def shell_prefix(self, shell: str = "default") -> list[str]:
        if shell == "dash":
            return [self.dash_bin]
        if shell == "busybox":
            return [self.busybox, "ash"]
        return ["sh"]

    def call_shell(self, method: str, req: dict, shell: str, *, sourced: bool = False,
                   extra_env: dict | None = None, timeout: int = 90) -> dict:
        env_extra = dict(extra_env or {})
        r = self.call(method, req, shell=shell, sourced=sourced, extra_env=env_extra, timeout=timeout)
        return r


class Fss4DraftsTxnShellTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("POSIX shell transaction tests require Linux")
        cls.jq_bin = os.environ.get("FSS4_JQ_BIN") or shutil.which("jq") or ""
        cls.jq_bin = shutil.which(cls.jq_bin) or cls.jq_bin
        cls.sha_bin = os.environ.get("FSS4_SHA256SUM_BIN") or shutil.which("sha256sum") or ""
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        if not cls.jq_bin or not Path(cls.jq_bin).exists():
            raise unittest.SkipTest("jq is required")
        cls.dash_bin = shutil.which("dash") or ""
        cls.applets = os.environ.get("FSS4_BUSYBOX_APPLETS") == "1"
        if cls.applets and not cls.busybox:
            raise unittest.SkipTest("FSS4_BUSYBOX_APPLETS requires FSS_TEST_BUSYBOX")

    def shells(self) -> list[str]:
        out = ["sh"]
        if self.dash_bin:
            out.append("dash")
        if self.busybox:
            out.append("busybox")
        return out

    def make_sc(self, name: str, schema: int = 2, dns: str = "1", mode: str = "7") -> MatrixScenario:
        outer = Path(tempfile.mkdtemp(prefix=f"fss4_82_{name}_"))
        self.addCleanup(shutil.rmtree, outer, True)
        doc = TXN.make_store(schema=schema, dns=dns)
        doc["kv"]["ss_basic_mode"] = mode
        doc["kv"]["ss_basic_shunt_rules"] = base64.b64encode(json.dumps([{"id": "video", "enabled": 1, "target_node_id": "2", "dialer_node_id": "NONE", "ipv6_mode": "node", "ipv6_node_id": "41"}]).encode()).decode()
        doc["kv"]["ss_basic_shunt_default_dialer_node"] = "NONE"
        sc = MatrixScenario(outer, self.jq_bin, self.sha_bin, self.busybox, schema=schema,
                            store_doc=doc, use_applets=self.applets, dash_bin=self.dash_bin)
        return sc

    def assert_ok_receipt(self, env: dict, state: str, saved: int, loaded, run: int | None = None) -> dict:
        self.assertEqual(env.get("kind"), "response", env)
        self.assertIn(env.get("method"), ("change.confirm", "change.query"))
        r = env["data"]
        self.assertEqual(r["state"], state, r)
        self.assertEqual(r["savedRevision"], saved, r)
        self.assertEqual(r["loadedRevision"], loaded, r)
        if run is not None:
            self.assertEqual(r["runEpoch"], run, r)
        if state == "loaded":
            self.assertNotEqual(r["loadedRevision"], None)
            for comp in ("dns", "udp", "tcp", "query"):
                self.assertEqual(r["components"].get(comp), "verified", r)
        return r

    def assert_no_secret_on_disk_and_wire(self, sc: MatrixScenario, raw_texts: list[str]) -> None:
        for t in raw_texts:
            self.assertNotIn(TXN.NODE_MARKER, t)
        for p in sc.txn.rglob("*"):
            if p.is_file():
                data = p.read_bytes()
                self.assertNotIn(TXN.NODE_MARKER.encode(), data, f"password marker leaked in {p}")
                if p.suffix == ".json":
                    mode = stat.S_IMODE(p.stat().st_mode)
                    self.assertEqual(mode, 0o600, f"{p} mode {oct(mode)}")

    # 1. R12 save-only -> 13/12 with old runtime DNS=1 -> pure apply changes=[] effects non-empty -> 13/13 with UDP/TCP/query evidence.
    def test_01_r12_save_only_then_pure_apply_matrix_and_evidence(self) -> None:
        for schema in (1, 2):
            for global_mode in ("3", "7"):
                # Dedicated sandbox per shell for full save -> query -> pure apply -> query chain across all shells.
                for sh in self.shells():
                    with self.subTest(schema=schema, mode=global_mode, chain_shell=sh):
                        scx = self.make_sc(f"s{schema}_{global_mode}_{sh}_chain", schema=schema, mode=global_mode)
                        before_kv = copy.deepcopy(scx.read_store()["kv"])
                        p = scx.preview(TXN.preview_req(op="save", changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]), shell=sh)["data"]
                        self.assertFalse((scx.txn / "dns-runtime.json").exists(), "change.preview must never create runtime evidence")
                        pa_preview = scx.preview(TXN.preview_req(op="apply", changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]), shell=sh)["data"]
                        self.assertTrue(pa_preview["planId"], "apply preview still returns a plan")
                        self.assertFalse((scx.txn / "dns-runtime.json").exists(), "apply preview must also never create runtime evidence")
                        # Re-preview save so confirm plan record corresponds to save plan (planId differs by op).
                        p = scx.preview(TXN.preview_req(op="save", changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]), shell=sh)["data"]
                        c = scx.confirm(TXN.confirm_req(p, f"U_S_{sh}"), shell=sh)
                        self.assert_ok_receipt(c, "saved_only", 13, 12, 7)
                        self.assertEqual(c["data"]["nextAction"], "apply")
                        q = scx.query(f"U_S_{sh}", shell=sh)
                        self.assertEqual(q["data"], c["data"])

                        st = scx.read_store()
                        diff_keys = sorted(k for k in set(before_kv) | set(st["kv"]) if before_kv.get(k) != st["kv"].get(k))
                        self.assertEqual(diff_keys, ["ss_basic_dns_plan"])
                        self.assertEqual(st["loadedKv"]["ss_basic_dns_plan"], "1")
                        sys_key = "fss_node_current" if schema == 2 else "ssconf_basic_node"
                        bk_key = "fss_node_failover_backup" if schema == 2 else "ss_failover_s4_3"
                        self.assertEqual(st["kv"][sys_key], "2")
                        self.assertEqual(st["kv"]["ss_basic_shunt_default_node"], "2")
                        self.assertEqual(st["kv"][bk_key], "8")
                        self.assertEqual(st["kv"]["ss_basic_mode"], global_mode)
                        self.assertEqual(st["kv"]["ss_basic_shunt_default_dialer_node"], before_kv["ss_basic_shunt_default_dialer_node"])
                        self.assertEqual(st["kv"]["ss_basic_proxy_ipv6_node"], before_kv["ss_basic_proxy_ipv6_node"])
                        self.assertEqual(st["kv"]["ss_basic_shunt_rules"], before_kv["ss_basic_shunt_rules"])

                        rt_path = scx.txn / "dns-runtime.json"
                        self.assertFalse(rt_path.exists(), "preview/save-only must NOT create dns-runtime.json seed")

                        st_ev = scx.read_store()
                        pa = scx.preview(TXN.preview_req(op="apply", baseRevision=13, epoch=st_ev["epoch"], changes=[]), shell=sh)["data"]
                        self.assertEqual(pa["changes"], [], "apply of already-saved version must send changes=[]")
                        self.assertEqual(pa["effects"], ["reload_dns", "verify_udp_tcp", "verify_query"])
                        ra = scx.confirm(TXN.confirm_req(pa, f"U_A_{sh}"), shell=sh)
                        self.assert_ok_receipt(ra, "loaded", 13, 13, 8)
                        qa = scx.query(f"U_A_{sh}", shell=sh)
                        self.assert_ok_receipt(qa, "loaded", 13, 13, 8)
                        self.assertEqual(qa["data"], ra["data"])

                        st2 = scx.read_store()
                        self.assertEqual(st2["savedRevision"], 13, "pure apply must not bump savedRevision")
                        self.assertEqual(st2["loadedRevision"], 13)
                        self.assertEqual(st2["kv"]["ss_basic_dns_plan"], "2")
                        self.assertEqual(st2["loadedKv"]["ss_basic_dns_plan"], "2")
                        diff_keys2 = sorted(k for k in set(before_kv) | set(st2["kv"]) if before_kv.get(k) != st2["kv"].get(k))
                        self.assertEqual(diff_keys2, ["ss_basic_dns_plan"])
                        self.assertEqual(scx.executor_runs(), 2, "one save execution + one pure apply execution")
                        self.assertEqual(scx.task_by_rid(f"U_A_{sh}")["businessWrites"], 0, "pure apply task must have businessWrites=0")
                        self.assertEqual(scx.task_by_rid(f"U_A_{sh}")["stages"][-1]["receipt"]["components"], {"dns": "verified", "udp": "verified", "tcp": "verified", "query": "verified"})
                        rt2 = json.loads(rt_path.read_text(encoding="utf-8"))
                        self.assertEqual((rt2["dnsPlan"], rt2["loadedRevision"], rt2["runEpoch"], rt2["lastRequestId"]), ("2", 13, 8, f"U_A_{sh}"))
                        self.assertEqual((rt2["udp"], rt2["tcp"], rt2["query"]), ("verified", "verified", "verified"))

                        # Re-apply same requestId after completion: idempotent receipt, no new executor run.
                        replay = scx.confirm(TXN.confirm_req(pa, f"U_A_{sh}"), shell=sh)
                        self.assertEqual(replay, ra)
                        self.assertEqual(scx.executor_runs(), 2)
                        scx.assert_modes_and_clean_atomic(self)
                        self.assert_no_secret_on_disk_and_wire(scx, [json.dumps(c), json.dumps(q), json.dumps(ra), json.dumps(qa)])

    # 2. CLI/sourced/dash/busybox parity, cross-shell concurrent dedup, PLAN_USED, ID_REUSED, operator isolation, dual browser one run.
    def test_02_dedup_concurrency_and_cross_entry_parity(self) -> None:
        sc = self.make_sc("parity", 2)
        p = sc.preview(TXN.preview_req(op="save"), shell="sh")["data"]
        results = []
        for sh in self.shells():
            r1 = sc.call("change.confirm", TXN.confirm_req(p, "U_XENTRY"), shell=sh)
            r2 = sc.call("change.confirm", TXN.confirm_req(p, "U_XENTRY"), shell=sh, sourced=True)
            self.assertEqual(r1["rc"], 0, r1["stderr"])
            self.assertEqual(r2["rc"], 0, r2["stderr"])
            results.extend([r1["out"], r2["out"]])
            q = sc.query("U_XENTRY", shell=sh)
            self.assertEqual(q["data"], r1["out"]["data"])
        for r in results:
            self.assertEqual(r, results[0])
        self.assert_ok_receipt(results[0], "saved_only", 13, 12)
        self.assertEqual(sc.executor_runs(), 1)

        # Concurrent same requestId & same plan from many shells/processes -> exactly 1 execution.
        sc2 = self.make_sc("conc", 1)
        p2 = sc2.preview(TXN.preview_req(op="apply"), shell="sh")["data"]
        shells_cycle = self.shells() * 3
        def do_conf(i):
            return sc2.call("change.confirm", TXN.confirm_req(p2, "U_CONC_82"), shell=shells_cycle[i], sourced=(i % 2 == 1))
        with ThreadPoolExecutor(max_workers=len(shells_cycle)) as ex:
            outs = list(ex.map(do_conf, range(len(shells_cycle))))
        for r in outs:
            self.assert_ok_receipt(r["out"], "loaded", 13, 13, 8)
            self.assertEqual(r["out"], outs[0]["out"])
        self.assertEqual(sc2.executor_runs(), 1)
        self.assertEqual(len(sc2.task_files()), 1)

        # Same plan with different requestId -> PLAN_USED; same requestId different plan -> ID_REUSED.
        p_save_diff = sc2.preview(TXN.preview_req(op="save", baseRevision=13, epoch=sc2.read_store()["epoch"], changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
        dup_plan = sc2.confirm(TXN.confirm_req(p_save_diff, "U_CONC_82"))
        self.assertEqual(dup_plan["data"]["code"], "ID_REUSED")
        sc3 = self.make_sc("plan_used", 2)
        pa = sc3.preview(TXN.preview_req(op="apply"))["data"]
        self.assert_ok_receipt(sc3.confirm(TXN.confirm_req(pa, "U_FIRST")), "loaded", 13, 13)
        other = sc3.confirm(TXN.confirm_req(pa, "U_SECOND"))
        self.assertEqual(other["data"]["code"], "PLAN_USED")
        self.assertEqual(sc3.executor_runs(), 1)

        # Two browsers with different plan digests from R12 race concurrently -> exactly 1 committed execution.
        sc4 = self.make_sc("two_browser_race", 2)
        pa1 = sc4.preview(TXN.preview_req(op="apply", inputHandle="IH_RACE_A"))["data"]
        pa2 = sc4.preview(TXN.preview_req(op="apply", inputHandle="IH_RACE_B"))["data"]
        self.assertNotEqual(pa1["planId"], pa2["planId"])
        with ThreadPoolExecutor(max_workers=4) as ex:
            futs = [
                ex.submit(sc4.call, "change.confirm", TXN.confirm_req(pa1, "U_BR_A"), shell="sh", extra_env={"FSS4_OPERATOR_FILE": "", "FSS4_OPERATOR_ID": "browser-A"}, timeout=90),
                ex.submit(sc4.call, "change.confirm", TXN.confirm_req(pa2, "U_BR_B"), shell="dash" if self.dash_bin else "sh", extra_env={"FSS4_OPERATOR_FILE": "", "FSS4_OPERATOR_ID": "browser-B"}, timeout=90),
            ]
            race_out = [f.result()["out"] for f in futs]
        loaded_cnt = sum(1 for o in race_out if o.get("kind") == "response" and o["data"]["state"] == "loaded")
        self.assertEqual(loaded_cnt, 1, race_out)
        self.assertEqual(sc4.executor_runs(), 1)
        self.assertEqual(sc4.read_store()["savedRevision"], 13)
        loser = [o for o in race_out if o["data"].get("state") != "loaded"][0]
        self.assertTrue(loser["data"].get("code") in ("CONFLICT", "PLAN_USED", "BUSY") or loser["data"].get("state") in ("failed", "protected", "unknown"), loser)

        # Operator B cannot confirm/replay or query operator A requestId.
        sc5 = self.make_sc("op_iso", 2)
        p5 = sc5.preview(TXN.preview_req(op="save"))["data"]
        self.assert_ok_receipt(sc5.confirm(TXN.confirm_req(p5, "U_OP_A")), "saved_only", 13, 12)
        forb_q = sc5.query("U_OP_A", extra_env={"FSS4_OPERATOR_FILE": "", "FSS4_OPERATOR_ID": "browser-B"})
        self.assertEqual(forb_q["data"]["code"], "FORBIDDEN")
        forb_c = sc5.confirm(TXN.confirm_req(p5, "U_OP_A"), extra_env={"FSS4_OPERATOR_FILE": "", "FSS4_OPERATOR_ID": "browser-B"})
        self.assertEqual(forb_c["data"]["code"], "FORBIDDEN")
        self.assertEqual(sc5.executor_runs(), 1)

    # 3. Version/digest/field conflicts return structured diff codes, zero extra writes; roles.plan remains SCOPE_DENIED even on tampered plan.
    def test_03_version_conflicts_and_role_scope_denied(self) -> None:
        for schema in (1, 2):
            sc = self.make_sc(f"conf_{schema}", schema)
            p1 = sc.preview(TXN.preview_req(op="save", inputHandle="IH_BG_ONE"))["data"]
            p2 = sc.preview(TXN.preview_req(op="save", inputHandle="IH_BG_TWO"))["data"]
            self.assert_ok_receipt(sc.confirm(TXN.confirm_req(p1, "U_BG_1")), "saved_only", 13, 12)
            store_after_bg = sc.store.read_bytes()
            runs_after_bg = sc.executor_runs()
            # Original p2 still at base 12; two previews differ by inputHandle so different planIds.
            c2 = sc.confirm(TXN.confirm_req(p2, "U_BG_2"))
            self.assertEqual(c2["kind"], "error", c2)
            self.assertEqual(c2["data"]["code"], "CONFLICT", c2)
            self.assertIn(c2["data"]["path"], ("baseRevision", "mockStore"))
            self.assertEqual(c2["data"]["writes"], 0)
            self.assertIsInstance(c2["data"]["expected"], (str, type(None)))
            self.assertIsInstance(c2["data"]["observed"], (str, type(None)))
            self.assertEqual(sc.store.read_bytes(), store_after_bg, "conflict must never overwrite newer store")
            self.assertEqual(sc.executor_runs(), runs_after_bg)

            # changes.0.before conflict gives expected live dns and zero writes.
            bad_before = TXN.preview_req(op="save", baseRevision=13, epoch=sc.read_store()["epoch"], changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])
            # Current saved dns is already 2 after p1 -> change to 1 with wrong before "2" vs store 2 mismatch check:
            live_now = sc.read_store()["kv"]["ss_basic_dns_plan"]
            wrong_b = "2" if live_now == "1" else "1"
            bad_before["data"]["changes"] = [{"field": "ss_basic_dns_plan", "before": wrong_b, "after": "1" if wrong_b == "2" else "2"}]
            bad_pv = sc.preview(bad_before)
            self.assertEqual(bad_pv["kind"], "error", bad_pv)
            self.assertEqual(bad_pv["data"]["code"], "CONFLICT")
            self.assertEqual(bad_pv["data"]["path"], "changes.0.before")
            self.assertEqual(bad_pv["data"]["expected"], live_now)
            self.assertEqual(sc.store.read_bytes(), store_after_bg)

            # roles.plan scope is denied in preview and confirm; tampered persisted plan scope denied with SCOPE_DENIED.
            denied_pv = sc.call("change.preview", {"v": 1, "method": "change.preview", "kind": "request", "data": {
                "baseRevision": 13, "epoch": sc.read_store()["epoch"], "op": "apply", "scope": ["roles.plan"], "changes": [], "inputHandle": None, "grantId": None,
            }})["out"]
            self.assertEqual(denied_pv["data"]["code"], "SCOPE_DENIED")
            dns_p = sc.preview(TXN.preview_req(op="save", baseRevision=13, epoch=sc.read_store()["epoch"], changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
            plan_file = sc.txn / "plans" / f"{dns_p['planId']}.json"
            prec = json.loads(plan_file.read_text(encoding="utf-8"))
            prec["plan"]["scope"] = ["roles.plan"]
            plan_file.write_text(json.dumps(prec), encoding="utf-8")
            before_denied = sc.store.read_bytes()
            tconf = sc.confirm(TXN.confirm_req(dns_p, "U_TAMP_ROLE"))
            self.assertEqual(tconf["kind"], "error", tconf)
            self.assertEqual(tconf["data"]["code"], "SCOPE_DENIED", tconf)
            self.assertEqual(tconf["data"]["writes"], 0)
            self.assertEqual(sc.store.read_bytes(), before_denied)
            # Registry never lists roles.plan as registered.
            self.assertNotIn("roles.plan", (EXEC_SH.read_text(encoding="utf-8")))

    # 4. Runtime readback gating, fault matrix protected/old_running/unknown and query truthfulness.
    def test_04_runtime_evidence_and_fault_receipts_truthful(self) -> None:
        # Loaded then runtime evidence deleted/corrupted -> change.query returns unknown + reconcile (read-only).
        sc = self.make_sc("rt_tamper", 2)
        p = sc.preview(TXN.preview_req(op="apply"))["data"]
        self.assert_ok_receipt(sc.confirm(TXN.confirm_req(p, "U_RT")), "loaded", 13, 13)
        rt_path = sc.txn / "dns-runtime.json"
        orig_rt = rt_path.read_bytes()
        task_file = sc.task_by_rid("U_RT")
        before_task_bytes = next(f for f in sc.task_files() if f.name.endswith(".json") and f.read_text().find('"U_RT"') != -1).read_bytes()
        rt_doc = json.loads(orig_rt)
        rt_doc["udp"] = "failed"
        rt_path.write_text(json.dumps(rt_doc), encoding="utf-8")
        q_bad = sc.query("U_RT")
        self.assertEqual(q_bad["data"]["state"], "unknown", q_bad)
        self.assertIsNone(q_bad["data"]["loadedRevision"])
        self.assertEqual(q_bad["data"]["nextAction"], "reconcile")
        self.assertNotEqual(q_bad["data"]["components"].get("dns"), "verified")
        # Query is read-only: task record on disk not rewritten with fake loaded/unknown stage.
        self.assertEqual(next(f for f in sc.task_files() if f.read_text().find('"U_RT"') != -1).read_bytes(), before_task_bytes)
        # Wrong task binding (lastRequestId belongs to another request) -> query also unknown.
        rt_wrong_req = json.loads(orig_rt)
        rt_wrong_req["lastRequestId"] = "U_OTHER_REQUEST"
        rt_path.write_text(json.dumps(rt_wrong_req), encoding="utf-8")
        q_wrong = sc.query("U_RT")
        self.assertEqual(q_wrong["data"]["state"], "unknown", q_wrong)
        self.assertIsNone(q_wrong["data"]["loadedRevision"])
        rt_path.write_bytes(orig_rt)
        self.assert_ok_receipt(sc.query("U_RT"), "loaded", 13, 13)
        self.assertIsNotNone(task_file)

        # Load-stage verification failures -> protected with guard active, loaded null, store.json loadedRevision NOT advanced,
        # distinct per-component verification statuses, no auto retry; query agrees.
        fault_cases = [
            ("verify_fail", "LOAD_VERIFY_FAILED", {"dns": "unknown", "udp": "unknown", "tcp": "unknown", "query": "unknown"}),
            ("udp_fail", "DNS_UDP_VERIFY_FAILED", {"dns": "failed", "udp": "failed", "tcp": "skipped", "query": "skipped"}),
            ("tcp_fail", "DNS_TCP_VERIFY_FAILED", {"dns": "failed", "udp": "verified", "tcp": "failed", "query": "skipped"}),
            ("query_fail", "DNS_QUERY_VERIFY_FAILED", {"dns": "failed", "udp": "verified", "tcp": "verified", "query": "failed"}),
        ]
        for fault, code, want_comps in fault_cases:
            for sh in self.shells():
                scf = self.make_sc(f"f_{fault}_{sh}", 1)
                pf = scf.preview(TXN.preview_req(op="apply"))["data"]
                cf = scf.confirm(TXN.confirm_req(pf, "U_PF"), shell=sh, extra_env={"FSS4_FAULT": fault})
                self.assertEqual(cf["data"]["state"], "protected", (fault, cf))
                self.assertIsNone(cf["data"]["loadedRevision"])
                self.assertEqual(cf["data"]["runEpoch"], 7, f"{fault} must not advance receipt runEpoch")
                self.assertEqual(cf["data"]["guardState"], "active")
                self.assertEqual(cf["data"]["failure"]["code"], code)
                self.assertEqual(cf["data"]["components"], want_comps, (fault, cf["data"]["components"]))
                # Blocker regression check: store.json MUST NOT advance loadedRevision/loadedKv/runEpoch on verify failure.
                st_fail = scf.read_store()
                self.assertEqual(st_fail["savedRevision"], 13, (fault, st_fail))
                self.assertEqual(st_fail["loadedRevision"], 12, f"{fault} mutated store.json loadedRevision prematurely")
                self.assertEqual(st_fail["epoch"]["loadedRevision"], 12, (fault, st_fail["epoch"]))
                self.assertEqual(st_fail["epoch"]["runEpoch"], 7, f"{fault} mutated store.json runEpoch prematurely")
                self.assertEqual(st_fail["loadedKv"]["ss_basic_dns_plan"], "1", f"{fault} mutated store.json loadedKv prematurely")
                self.assertFalse((scf.txn / "dns-runtime.json").exists(), f"{fault} must not leave verified dns-runtime.json")
                qf = scf.query("U_PF", shell=sh)
                self.assertEqual(qf["data"], cf["data"])
                guard = json.loads((scf.txn / "guard.json").read_text(encoding="utf-8"))
                self.assertEqual(guard["state"], "active")
                # New writes blocked by guard with reconcile conflict.
                p_next = scf.preview(TXN.preview_req(op="save", baseRevision=13, epoch=scf.read_store()["epoch"], changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]))["data"]
                blk = scf.confirm(TXN.confirm_req(p_next, "U_BLK"), shell=sh)
                self.assertEqual(blk["data"]["code"], "CONFLICT")
                self.assertEqual(blk["data"]["retry"], "reconcile")
                self.assertEqual(scf.executor_runs(), 1)

        # Runtime proof lost after load -> unknown + reconcile, loadedRevision null, store.json loadedRevision NOT advanced.
        scr = self.make_sc("rt_lost_fault", 2)
        pr = scr.preview(TXN.preview_req(op="apply"))["data"]
        cr = scr.confirm(TXN.confirm_req(pr, "U_RL"), extra_env={"FSS4_FAULT": "dns_runtime_lost"})
        self.assertEqual(cr["data"]["state"], "unknown")
        self.assertIsNone(cr["data"]["loadedRevision"])
        self.assertEqual(cr["data"]["nextAction"], "reconcile")
        st_rl = scr.read_store()
        self.assertEqual(st_rl["savedRevision"], 13)
        self.assertEqual(st_rl["loadedRevision"], 12, "dns_runtime_lost must not advance store.json loadedRevision")
        self.assertEqual(st_rl["loadedKv"]["ss_basic_dns_plan"], "1")
        self.assertEqual(st_rl["epoch"]["runEpoch"], 7)
        qr = scr.query("U_RL")
        self.assertEqual(qr["data"]["state"], "unknown")
        self.assertIsNone(qr["data"]["loadedRevision"])
        self.assertEqual(qr["data"]["requestId"], "U_RL")

        # old_running keeps loaded=12 verified in receipt and explicit pure apply later loads 13/13.
        sco = self.make_sc("old_run_then_apply", 1)
        po = sco.preview(TXN.preview_req(op="apply"))["data"]
        co = sco.confirm(TXN.confirm_req(po, "U_OR"), extra_env={"FSS4_FAULT": "saved"})
        self.assertEqual(co["data"]["state"], "old_running")
        self.assertEqual((co["data"]["savedRevision"], co["data"]["loadedRevision"]), (13, 12))
        self.assertEqual(co["data"]["failure"]["code"], "LOAD_INTERRUPTED")
        st = sco.read_store()
        pa = sco.preview(TXN.preview_req(op="apply", baseRevision=13, epoch=st["epoch"], changes=[]))["data"]
        ra = sco.confirm(TXN.confirm_req(pa, "U_OR_PURE"))["data"]
        self.assertEqual((ra["state"], ra["savedRevision"], ra["loadedRevision"]), ("loaded", 13, 13))

        # Lost reply (rc=75 after durable loaded commit) -> query original returns loaded once.
        scl = self.make_sc("reply_lost_82", 2)
        pl = scl.preview(TXN.preview_req(op="apply"))["data"]
        rl = scl.call("change.confirm", TXN.confirm_req(pl, "U_RL_75"), extra_env={"FSS4_FAULT": "reply"})
        self.assertEqual(rl["rc"], 75)
        self.assertEqual(rl["raw"], "")
        ql = scl.query("U_RL_75")
        self.assert_ok_receipt(ql, "loaded", 13, 13)
        self.assertEqual(scl.executor_runs(), 1)

    # 5. Sourced/CLI byte parity, file/dir modes, BusyBox applets & scratch hygiene.
    def test_05_modes_and_sourced_parity_and_hygiene(self) -> None:
        sc = self.make_sc("modes", 2)
        for sh in self.shells():
            raw_prev = TXN.preview_req(op="save")
            r_cli = sc.call("change.preview", raw_prev, shell=sh)
            r_src = sc.call("change.preview", raw_prev, shell=sh, sourced=True)
            self.assertEqual(json.loads(r_cli["raw"]), json.loads(r_src["raw"]))
            self.assertEqual(r_cli["stderr"], b"")
        p = sc.preview(TXN.preview_req(op="save"))["data"]
        sc.confirm(TXN.confirm_req(p, "U_MODE"), shell="sh")
        sc.query("U_MODE", shell=self.shells()[-1])
        sc.assert_modes_and_clean_atomic(self)
        self.assert_no_secret_on_disk_and_wire(sc, [])
        self.assertEqual(list(sc.scratch.iterdir()), [], f"scratch temp leaked: {list(sc.scratch.iterdir())}")

    # 6. S107-19 (input.stage + INPUT_CHANGED) and S107-03 (EXPIRED 299/300/301s & untrusted clock).
    def test_06_input_stage_input_changed_and_expiry_boundaries(self) -> None:
        backup_payload = json.dumps({
            "format": "fancyss-backup",
            "schema_version": 2,
            "storage_schema": "2",
            "global": {"ss_basic_dns_plan": "2"},
            "acl": {},
            "node_order": ["1"],
            "node_current": "1",
            "node_failover_backup": "",
            "nodes": [{"_id": "1", "type": "0", "name": "n1", "_identity": "u1"}],
        }).encode("utf-8")

        for sh in self.shells():
            with self.subTest(s107_19_shell=sh):
                sc = self.make_sc(f"stage_{sh}", schema=2)
                inbox = sc.dir / "inbox"
                inbox.mkdir(mode=0o700)
                up_file = inbox / "upload-82.json"
                up_file.write_bytes(backup_payload)
                up_file.chmod(0o600)
                store_before = sc.store.read_bytes()

                stage_req = {
                    "v": 1,
                    "method": "input.stage",
                    "kind": "request",
                    "data": {
                        "uploadId": "upload-82.json",
                        "format": "auto",
                        "byteCount": len(backup_payload),
                        "filename": "backup.json",
                    },
                }
                st_res = sc.call("input.stage", stage_req, shell=sh, extra_env={"FSS4_UPLOAD_DIR": posix(inbox)})
                self.assertEqual(st_res["rc"], 0, st_res["stderr"])
                self.assertEqual(st_res["out"]["kind"], "response", st_res["out"])
                sd = st_res["out"]["data"]
                ih = sd["inputHandle"]
                self.assertTrue(ih.startswith("F") and len(ih) == 65, sd)
                self.assertEqual(sd["fileDigest"], hashlib.sha256(backup_payload).hexdigest())
                self.assertEqual(sd["format"], "json")
                self.assertEqual(sd["byteCount"], len(backup_payload))
                self.assertEqual(sc.store.read_bytes(), store_before, "input.stage must never write business store")

                # Preview dns.plan bound to staged inputHandle; verify raw inputHandle is never persisted on disk.
                pv = sc.preview(TXN.preview_req(op="apply", inputHandle=ih), shell=sh)["data"]
                plan_text = (sc.txn / "plans" / f"{pv['planId']}.json").read_text(encoding="utf-8")
                self.assertNotIn(ih, plan_text, "raw inputHandle must never be persisted in plan record")
                self.assertIn(sd["fileDigest"], plan_text)

                # Tamper staged .data bytes before confirm -> S107-19 INPUT_CHANGED, zero writes.
                hk = ih[1:]
                staged_data = sc.txn / "inputs" / f"{hk}.data"
                orig_bytes = staged_data.read_bytes()
                staged_data.write_bytes(orig_bytes + b" ")
                tampered_conf = sc.confirm(TXN.confirm_req(pv, f"U_IC_{sh}"), shell=sh)
                self.assertEqual(tampered_conf["kind"], "error", tampered_conf)
                self.assertEqual(tampered_conf["data"]["code"], "INPUT_CHANGED", tampered_conf)
                self.assertEqual(tampered_conf["data"]["writes"], 0)
                self.assertEqual(sc.store.read_bytes(), store_before)
                self.assertEqual(sc.executor_runs(), 0)
                self.assertEqual(sc.task_files(), [])

                # Restore staged .data bytes -> confirm with same requestId succeeds cleanly.
                staged_data.write_bytes(orig_bytes)
                ok_conf = sc.confirm(TXN.confirm_req(pv, f"U_IC_{sh}"), shell=sh)
                self.assert_ok_receipt(ok_conf, "loaded", 13, 13, 8)
                self.assertEqual(sc.executor_runs(), 1)

        # S107-03: EXPIRED boundary 299s (ok), 300s (EXPIRED), 301s (EXPIRED), and untrusted clock.
        for age, expect_ok in ((299, True), (300, False), (301, False)):
            for sh in self.shells():
                with self.subTest(expiry_age=age, shell=sh):
                    sce = self.make_sc(f"exp_{age}_{sh}", schema=2)
                    pe = sce.preview(TXN.preview_req(op="apply"), shell=sh)["data"]
                    before_bytes = sce.store.read_bytes()
                    out = sce.confirm(TXN.confirm_req(pe, f"U_EXP_{age}_{sh}"), shell=sh,
                                      extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(T0 + age)})
                    if expect_ok:
                        self.assert_ok_receipt(out, "loaded", 13, 13, 8)
                    else:
                        self.assertEqual(out["kind"], "error", out)
                        self.assertEqual(out["data"]["code"], "EXPIRED", out)
                        self.assertEqual(out["data"]["writes"], 0)
                        self.assertEqual(sce.store.read_bytes(), before_bytes)
                        self.assertEqual(sce.executor_runs(), 0)
                        self.assertEqual(sce.task_files(), [])

        sc_nt = self.make_sc("exp_untrusted", schema=1)
        p_nt = sc_nt.preview(TXN.preview_req(op="apply"), extra_env={"FSS4_CLOCK_TRUSTED": "0"})["data"]
        self.assertIsNone(p_nt["expiresAt"])
        c_nt = sc_nt.confirm(TXN.confirm_req(p_nt, "U_EXP_NT"))
        self.assertEqual(c_nt["kind"], "error", c_nt)
        self.assertEqual(c_nt["data"]["code"], "EXPIRED")
        self.assertEqual(c_nt["data"]["writes"], 0)
        self.assertEqual(sc_nt.executor_runs(), 0)

    # 7. Hot-reload fallback (热重载回退) and readback timeout (回读超时) keep store.json loadedRevision unadvanced.
    def test_07_hot_reload_fallback_and_readback_timeout(self) -> None:
        for sh in self.shells():
            with self.subTest(fallback_shell=sh):
                sc_fb = self.make_sc(f"hotfb_{sh}", schema=2)
                p_fb = sc_fb.preview(TXN.preview_req(op="apply"), shell=sh)["data"]
                c_fb = sc_fb.confirm(TXN.confirm_req(p_fb, f"U_HFB_{sh}"), shell=sh,
                                     extra_env={"FSS4_FAULT": "hot_reload_fallback"})
                r_fb = self.assert_ok_receipt(c_fb, "old_running", 13, 12, 7)
                self.assertEqual(r_fb["guardState"], "unchanged")
                self.assertEqual(r_fb["rollback"], "restored")
                self.assertEqual(r_fb["nextAction"], "apply")
                self.assertEqual(r_fb["failure"], {"code": "HOT_RELOAD_FALLBACK", "path": "reload"})
                self.assertEqual(r_fb["components"], {"dns": "restored", "udp": "verified", "tcp": "verified", "query": "verified"})
                st_fb = sc_fb.read_store()
                self.assertEqual((st_fb["savedRevision"], st_fb["loadedRevision"], st_fb["epoch"]["runEpoch"]), (13, 12, 7))
                self.assertEqual((st_fb["kv"]["ss_basic_dns_plan"], st_fb["loadedKv"]["ss_basic_dns_plan"]), ("2", "1"))
                self.assertEqual(sc_fb.query(f"U_HFB_{sh}", shell=sh)["data"], r_fb)
                # Explicit pure apply later loads cleanly to 13/13.
                p_ap = sc_fb.preview(TXN.preview_req(op="apply", baseRevision=13, epoch=st_fb["epoch"], changes=[]), shell=sh)["data"]
                self.assert_ok_receipt(sc_fb.confirm(TXN.confirm_req(p_ap, f"U_HFB_OK_{sh}"), shell=sh), "loaded", 13, 13, 8)

            with self.subTest(timeout_shell=sh):
                sc_to = self.make_sc(f"rbto_{sh}", schema=1)
                p_to = sc_to.preview(TXN.preview_req(op="apply"), shell=sh)["data"]
                c_to = sc_to.confirm(TXN.confirm_req(p_to, f"U_TO_{sh}"), shell=sh,
                                     extra_env={"FSS4_FAULT": "readback_timeout"})
                r_to = self.assert_ok_receipt(c_to, "unknown", 13, None, 7)
                self.assertEqual(r_to["nextAction"], "reconcile")
                self.assertEqual(r_to["guardState"], "unknown")
                self.assertEqual(r_to["failure"]["code"], "READBACK_TIMEOUT")
                st_to = sc_to.read_store()
                self.assertEqual((st_to["savedRevision"], st_to["loadedRevision"], st_to["epoch"]["runEpoch"]), (13, 12, 7))
                self.assertEqual(st_to["loadedKv"]["ss_basic_dns_plan"], "1")
                self.assertFalse((sc_to.txn / "dns-runtime.json").exists())
                self.assertEqual(sc_to.query(f"U_TO_{sh}", shell=sh)["data"], r_to)
                # Blocked until reconciliation.
                p_blk = sc_to.preview(TXN.preview_req(op="save", baseRevision=13, epoch=st_to["epoch"], changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]), shell=sh)["data"]
                blk = sc_to.confirm(TXN.confirm_req(p_blk, f"U_TO_BLK_{sh}"), shell=sh)
                self.assertEqual(blk["data"]["code"], "CONFLICT")
                self.assertEqual(blk["data"]["retry"], "reconcile")


    # Issue #310 PR1 fixture + public view-model contract (shell protocol GREEN + userView contract RED until PR2).
    PR1_FIXTURE_PATH = ROOT / "tests/fixtures/fss4_ux_flow_pr1.json"
    PR1_HELPER_JS = ROOT / "tests/fixtures/fss4_ux_flow_pr1_helpers.js"
    TXN_JS = ROOT / "fancyss/res/fss4-txn.js"

    def _node_json(self, script: str, payload: dict, timeout: int = 60):
        node_bin = shutil.which("node") or ""
        self.assertTrue(node_bin, "node executable is required for view-model contract checks")
        proc = subprocess.run([node_bin, "-e", script], input=json.dumps(payload), text=True,
                              capture_output=True, timeout=timeout)
        self.assertEqual(proc.returncode, 0, f"node helper failed rc={proc.returncode} stderr={proc.stderr} stdout={proc.stdout}")
        return json.loads(proc.stdout)

    def _collect_pr1_shell_envelopes(self) -> list[dict]:
        cached = getattr(type(self), "_pr1_envelopes_cache", None)
        if cached is not None:
            return cached

        collected: list[dict] = []
        # A. Explicit save-only -> saved_only 13/12, then pure apply changes=[] -> loaded 13/13 (1 sandbox).
        sc = self.make_sc("pr1_fixture_save_apply", 2)
        ps = sc.preview(TXN.preview_req(op="save"), shell="sh")["data"]
        cs = sc.confirm(TXN.confirm_req(ps, "U_PR1_PY_SAVE"), shell="sh")
        self.assert_ok_receipt(cs, "saved_only", 13, 12)
        st = sc.read_store()
        pa = sc.preview(TXN.preview_req(op="apply", baseRevision=13, epoch=st["epoch"], changes=[]), shell="sh")["data"]
        self.assertEqual(pa["changes"], [], "pure apply after save-only previews changes=[]")
        ca = sc.confirm(TXN.confirm_req(pa, "U_PR1_PY_APPLY"), shell="sh")
        self.assert_ok_receipt(ca, "loaded", 13, 13)
        collected.append({"caseId": "real-shell-loaded", "envelope": ca, "fixtureCaseId": "receipt-loaded-success"})
        collected.append({"caseId": "real-shell-saved-only", "envelope": cs, "fixtureCaseId": "receipt-saved-only"})

        # B. Version conflict on original plan: CONFLICT error, writes=0, store unchanged, zero extra executor runs.
        sc_c = self.make_sc("pr1_fixture_conflict", 2)
        p1 = sc_c.preview(TXN.preview_req(op="save", inputHandle="IH_PR1_BG1"), shell="sh")["data"]
        p2 = sc_c.preview(TXN.preview_req(op="save", inputHandle="IH_PR1_BG2"), shell="sh")["data"]
        self.assert_ok_receipt(sc_c.confirm(TXN.confirm_req(p1, "U_PR1_PY_BG1"), shell="sh"), "saved_only", 13, 12)
        store_after_bg = sc_c.store.read_bytes()
        runs_after_bg = sc_c.executor_runs()
        cc = sc_c.confirm(TXN.confirm_req(p2, "U_PR1_PY_CONF"), shell="sh")
        self.assertEqual(cc["kind"], "error", cc)
        self.assertEqual(cc["data"]["code"], "CONFLICT", cc)
        self.assertEqual(cc["data"]["writes"], 0, cc)
        self.assertEqual(sc_c.store.read_bytes(), store_after_bg, "CONFLICT must never overwrite newer store")
        self.assertEqual(sc_c.executor_runs(), runs_after_bg)
        collected.append({"caseId": "real-shell-conflict", "envelope": cc, "fixtureCaseId": "fault-conflict"})

        # C. Protected (udp_fail) and unknown (dns_runtime_lost) real shell receipts.
        sc_p = self.make_sc("pr1_fixture_protected", 2)
        pp = sc_p.preview(TXN.preview_req(op="apply"), shell="sh")["data"]
        cp = sc_p.confirm(TXN.confirm_req(pp, "U_PR1_PY_PROT"), shell="sh", extra_env={"FSS4_FAULT": "udp_fail"})
        self.assertEqual(cp["data"]["state"], "protected", cp)
        self.assertEqual(cp["data"]["guardState"], "active", cp)
        self.assertIsNone(cp["data"]["loadedRevision"], cp)
        collected.append({"caseId": "real-shell-protected", "envelope": cp, "fixtureCaseId": "receipt-protected"})

        sc_u = self.make_sc("pr1_fixture_unknown", 2)
        pu = sc_u.preview(TXN.preview_req(op="apply"), shell="sh")["data"]
        cu = sc_u.confirm(TXN.confirm_req(pu, "U_PR1_PY_UNK"), shell="sh", extra_env={"FSS4_FAULT": "dns_runtime_lost"})
        self.assertEqual(cu["data"]["state"], "unknown", cu)
        self.assertIsNone(cu["data"]["loadedRevision"], cu)
        collected.append({"caseId": "real-shell-unknown", "envelope": cu, "fixtureCaseId": "receipt-unknown"})

        type(self)._pr1_envelopes_cache = collected
        return collected

    def test_08_pr1_fixture_protocol_and_real_shell_alignment(self) -> None:
        if os.environ.get("FSS4_UX_FLOW_BASELINE_ONLY") == "1":
            return
        fixture = json.loads(self.PR1_FIXTURE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(fixture["states"]["tableOrder"],
                         ["clean", "editing", "saved_only", "executing", "success", "rolled_back", "unknown", "protected"])
        self.assertTrue(fixture["receiptUserCases"] and fixture["faultUserCases"] and fixture["contextUserCases"])

        validate_out = self._node_json(r"""
let input = '';
process.stdin.on('data', d => input += d).on('end', () => {
  const T = require(JSON.parse(input).modulePath);
  const f = JSON.parse(input).fixture;
  const bad = [];
  for (const c of f.receiptUserCases) if (!T.validateReceipt(c.receipt, null)) bad.push(c.id);
  for (const c of f.faultUserCases) if (!T.faultViewModel(c.envelope)) bad.push(c.id);
  const hist = f.contextUserCases.find(c => c.id === 'ctx-historical-receipt-not-current-proof');
  if (hist && !T.validateReceipt(hist.input.receipt, null)) bad.push(hist.id);
  process.stdout.write(JSON.stringify({bad}));
});
""", {"modulePath": posix(self.TXN_JS), "fixture": fixture})
        self.assertEqual(validate_out["bad"], [], "all frozen fixture receipts/faults must pass strict #107 protocol validation")

        # Real shell envelopes must pass strict response envelope validation on the Node adapter model.
        envs = self._collect_pr1_shell_envelopes()
        shell_check = self._node_json(r"""
let input = '';
process.stdin.on('data', d => input += d).on('end', () => {
  const p = JSON.parse(input);
  const T = require(p.modulePath);
  const bad = [];
  for (const item of p.envs) {
    if (!T.validateResponseEnvelope(item.envelope, item.envelope.method, item.envelope.data.requestId)) bad.push(item.caseId);
  }
  process.stdout.write(JSON.stringify({bad}));
});
""", {"modulePath": posix(self.TXN_JS), "envs": envs})
        self.assertEqual(shell_check["bad"], [], "collected real shell envelopes must validate strictly")
        print("PR1_PY_BASELINE_OK test_08 fixture protocol and real shell alignment passed")

    def test_09_pr1_user_view_contract_red(self) -> None:
        if os.environ.get("FSS4_UX_FLOW_BASELINE_ONLY") == "1":
            return
        fixture = json.loads(self.PR1_FIXTURE_PATH.read_text(encoding="utf-8"))
        envs = self._collect_pr1_shell_envelopes()
        result = self._node_json(r"""
let input = '';
process.stdin.on('data', d => input += d).on('end', () => {
  const p = JSON.parse(input);
  const T = require(p.modulePath);
  const Hm = require(p.helperPath);
  const f = p.fixture;
  const results = [];
  function run(id, fn) {
    try { fn(); results.push({id, ok: true, error: '', assertion: true}); }
    catch (e) {
      results.push({id, ok: false, error: String((e && e.message) || e).split('\n')[0].slice(0, 300),
                    assertion: !!(e && e.name === 'AssertionError')});
    }
  }
  for (const c of f.receiptUserCases) {
    run('fixture:' + c.id, () => {
      const vm = T.receiptViewModel(c.receipt);
      Hm.assertUserView(vm && vm.userView, c.expect, f, {receipt: c.receipt});
    });
  }
  for (const c of f.faultUserCases) {
    run('fixture:' + c.id, () => {
      const vm = T.faultViewModel(c.envelope);
      Hm.assertUserView(vm && vm.userView, c.expect, f, {faultData: c.envelope.data});
    });
  }
  for (const c of f.contextUserCases) {
    run('fixture:' + c.id, () => {
      if (typeof T.userStatusViewModel !== 'function') throw new (require('node:assert/strict').AssertionError)({message: 'Fss4Txn.userStatusViewModel(input) public builder missing'});
      Hm.assertUserView(T.userStatusViewModel(c.input), c.expect, f);
    });
  }
  for (const item of p.envs) {
    run(item.caseId, () => {
      const fc = f.receiptUserCases.find(c => c.id === item.fixtureCaseId) || f.faultUserCases.find(c => c.id === item.fixtureCaseId);
      const vm = T.receiptViewModel(item.envelope);
      const opts = item.envelope.kind === 'response' ? {receipt: item.envelope.data} : {faultData: item.envelope.data};
      Hm.assertUserView(vm && vm.userView, fc.expect, f, opts);
    });
  }
  process.stdout.write(JSON.stringify({results}));
});
""", {"modulePath": posix(self.TXN_JS), "helperPath": posix(self.PR1_HELPER_JS), "fixture": fixture, "envs": envs})
        rows = result["results"]
        non_assertion = [r for r in rows if not r["ok"] and not r["assertion"]]
        failed = [r for r in rows if not r["ok"]]
        passed_ids = [r["id"] for r in rows if r["ok"]]
        print(f"PYTHON_PR1_VIEW_SUMMARY total={len(rows)} pass={len(passed_ids)} red={len(failed)} nonAssertion={len(non_assertion)}")
        for r in failed:
            tag = "RED" if r["assertion"] else "UNEXPECTED_NON_ASSERT"
            print(f"[PY-PR1-{tag}] {r['id']} :: {r['error']}")
        if failed:
            lines = "\n".join(f"- [{ 'expected-RED' if r['assertion'] else 'UNEXPECTED' }] {r['id']}: {r['error']}" for r in failed)
            self.fail(f"PR1 user-view contract not yet implemented ({len(failed)}/{len(rows)} RED; expected until PR2):\n{lines}")

    def test_10_pr2_review_evidence_and_apply_gating(self) -> None:
        fixture = json.loads(self.PR1_FIXTURE_PATH.read_text(encoding="utf-8"))
        envs = self._collect_pr1_shell_envelopes()
        result = self._node_json(r"""
let input = '';
process.stdin.on('data', d => input += d).on('end', () => {
  const assert = require('node:assert/strict');
  const p = JSON.parse(input);
  const T = require(p.modulePath);
  const Hm = require(p.helperPath);
  const f = p.fixture;
  const full = {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'};
  for (const item of p.envs) {
    const vm = T.receiptViewModel(item.envelope);
    if (item.caseId === 'real-shell-loaded') {
      Hm.assertUserView(vm.userView, f.receiptUserCases[0].expect, f, {receipt: item.envelope.data});
    }
  }
  const baseLoaded = JSON.parse(JSON.stringify(p.envs.find(e => e.caseId === 'real-shell-loaded').envelope.data));
  for (const comps of [{dns: 'verified'}, {dns: 'verified', udp: 'verified'}, Object.assign({}, full, {query: 'pending'})]) {
    const r = Object.assign({}, baseLoaded, {components: comps});
    if (!T.validateReceipt(r, null)) continue;
    const vm = T.receiptViewModel(r);
    assert.deepEqual(T.userStatusViewModel({receipt: r}), vm.userView);
    assert.equal(vm.userView.state, 'clean');
    assert.equal(vm.userView.message, f.copy.cleanUnverified);
    assert.equal(Hm.countLoadSavedActions(vm.userView, f), 0);
  }
  for (const pair of [[12, 12], [13, null]]) {
    const r = {
      requestId: 'U_PY_OR_GATE', state: 'old_running', savedRevision: pair[0], loadedRevision: pair[1],
      bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: {dns: 'pending'},
      guardState: 'unchanged', rollback: 'not_required', nextAction: 'apply', failure: null,
    };
    const uv = T.userStatusViewModel({receipt: r});
    assert.equal(Hm.countLoadSavedActions(uv, f), 0, 'old_running untrusted diff must hide apply_saved');
    assert.notEqual(uv.primaryAction.id, 'apply_saved');
  }
  const cleanEqNoEv = T.userStatusViewModel({draftCount: 0, hasTask: false, savedRevision: 12, loadedRevision: 12, runtimeEvidenceVerified: false, savedLoadedDiffTrusted: false});
  assert.equal(cleanEqNoEv.state, 'clean');
  assert.equal(cleanEqNoEv.message, f.copy.cleanUnverified);
  process.stdout.write(JSON.stringify({ok: true}));
});
""", {"modulePath": posix(self.TXN_JS), "helperPath": posix(self.PR1_HELPER_JS), "fixture": fixture, "envs": envs})
        self.assertEqual(result, {"ok": True})


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_fss4_backup as B  # noqa: E402
import test_fss4_dns as D  # noqa: E402
import test_fss4_health as H  # noqa: E402
import test_fss4_update as U  # noqa: E402

TXN_SH = ROOT / "fancyss/scripts/ss_fss4_txn.sh"
EXEC_SH = ROOT / "fancyss/scripts/ss_fss4_exec.sh"
CHANGE_SH = ROOT / "fancyss/scripts/ss_fss4_change.sh"
SHUNT_SH = ROOT / "fancyss/scripts/ss_fss4_shunt.sh"
MAINT_JS = ROOT / "fancyss/res/fss4-maintenance.js"
TXN_JS = ROOT / "fancyss/res/fss4-txn.js"
MODULE_ASP = ROOT / "fancyss/webs/Module_shadowsocks.asp"
BUILD_SH = ROOT / "build.sh"
WORKFLOW = ROOT / ".github/workflows/build-release.yml"

OLD_ROUTE_SHA = "532c9d16eeb8dfb26dc5bc64d5ed5f47346c8f339995ead4944da3fd24a1377f"
NEW_ROUTE_SHA = "f51210bdd1e6815dd9769fe3b0dda6fb8b0abd3b94a9ae350fd5429e13383c05"
CUSTOM_SECRET_FOR_TEST = "fixture-redaction-canary"

MARKERS = [
    B.PW_MARKER, B.UUID_MARKER, B.URL_MARKER, B.GRANT_MARKER,
    U.PW_MARKER, U.UUID_MARKER, U.URL_MARKER, U.GRANT_MARKER,
    D.PW_MARKER, D.UUID_MARKER, D.URL_MARKER,
]

NODE_VIEW_SCRIPT = r"""
const M = require(process.argv[1]);
const chunks = [];
process.stdin.on('data', d => chunks.push(d));
process.stdin.on('end', () => {
    const p = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const tv = M.receiptTaskView(p.envelope, p.meta || {}, {secrets: p.secrets || []});
    const c = M.createMaintenanceCenter({
        secrets: p.secrets || [],
        history: [{receipt: p.envelope.data, meta: p.meta || {}}],
        resources: (p.resources || null),
        kv: (p.kv || {}),
        routeDraft: (p.routeDraft || null),
    });
    const out = {taskView: tv, list: c.listTasks(), mainVm: c.getViewModel('main'), updateVm: c.getViewModel('update')};
    process.stdout.write(JSON.stringify(out));
});
"""

# Exercises center.queryTask & center.reconnect through REAL Fss4Txn.createTxnAdapter -> real ss_fss4_txn.sh!
NODE_ADAPTER_QUERY_SCRIPT = r"""
const {spawnSync} = require('node:child_process');
const M = require(process.argv[1]);
const Txn = require(process.argv[2]);
const chunks = [];
process.stdin.on('data', d => chunks.push(d));
process.stdin.on('end', async () => {
    const p = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const wireMethods = [];
    const adapter = Txn.createTxnAdapter({
        transport: 'http',
        capabilities: {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true},
        send: (rawJson, meta) => {
            wireMethods.push(meta.method);
            const r = spawnSync(p.shellCmd[0], [...p.shellCmd.slice(1), p.txnSh, meta.method], {
                input: rawJson, encoding: 'utf8', env: p.env, timeout: 60000,
            });
            if (r.stderr) throw new Error('txn stderr: ' + r.stderr);
            return r.stdout;
        },
    });
    const center = M.createMaintenanceCenter({
        txnAdapter: adapter,
        secrets: p.secrets || [],
        history: p.seedMeta ? [Object.assign({requestId: p.rid}, p.seedMeta)] : [],
    });
    const qTask = await center.queryTask(p.rid);
    const reconnected = await center.reconnect([p.rid]);
    const out = {
        taskView: qTask,
        reconnected,
        wireMethods,
        stats: center.getStats(),
        mainVm: center.getViewModel('main'),
    };
    process.stdout.write(JSON.stringify(out));
});
"""


def tree_bytes(base: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if not base.exists():
        return out
    for p in sorted(base.rglob("*")):
        if p.is_file():
            out[p.relative_to(base).as_posix()] = p.read_bytes()
    return out


def try_git_show_bytes(spec: str) -> bytes | None:
    git_bin = shutil.which("git")
    if git_bin:
        try:
            r = subprocess.run([git_bin, "show", spec], cwd=ROOT, capture_output=True, timeout=60)
            if r.returncode == 0:
                return r.stdout
        except OSError:
            pass
    if sys.platform == "win32":
        for c in (shutil.which("git.exe"), r"C:\Program Files\Git\cmd\git.exe"):
            if not c or not Path(c).exists():
                continue
            try:
                r = subprocess.run([c, "-C", str(ROOT), "show", spec], capture_output=True, timeout=60)
                if r.returncode == 0:
                    return r.stdout
            except OSError:
                pass
    return None


def load_chnroute_pair() -> tuple[bytes, bytes, str, str]:
    old_git = try_git_show_bytes("v3.6.10:rules_ng/chnroute.txt")
    new_git = try_git_show_bytes("b37e84e:rules_ng/chnroute.txt")
    if old_git is not None and new_git is not None:
        return old_git, new_git, OLD_ROUTE_SHA, NEW_ROUTE_SHA
    # Shallow CI checkout / worktree fallback: deterministic 5728-line pair from local rules_ng/chnroute.txt.
    local_file = ROOT / "rules_ng/chnroute.txt"
    base_lines: list[str] = []
    if local_file.exists():
        base_lines = [l.strip() for l in local_file.read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith("#")]
    old_lines = [base_lines[i] if i < len(base_lines) else f"10.{(i // 256) % 256}.{i % 256}.0/24" for i in range(5728)]
    new_lines = list(old_lines)
    new_lines[5727] = "198.51.100.0/24" if new_lines[5727] == "203.0.113.0/24" else "203.0.113.0/24"
    old_raw = ("\n".join(old_lines) + "\n").encode("utf-8")
    new_raw = ("\n".join(new_lines) + "\n").encode("utf-8")
    return old_raw, new_raw, hashlib.sha256(old_raw).hexdigest(), hashlib.sha256(new_raw).hexdigest()


class Fss4MaintenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("requires Linux/POSIX with flock and Linux shell tools")
        cls.jq_bin = shutil.which(os.environ.get("FSS4_JQ_BIN", "jq") or "jq") or ""
        if not cls.jq_bin or not Path(cls.jq_bin).exists():
            raise unittest.SkipTest("jq required")
        cls.sha_bin = os.environ.get("FSS4_SHA256SUM_BIN") or shutil.which("sha256sum") or ""
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        if cls.busybox and not Path(cls.busybox).exists():
            raise unittest.SkipTest(f"busybox not found: {cls.busybox}")
        cls.use_applets = os.environ.get("FSS4_BUSYBOX_APPLETS") == "1"
        if cls.use_applets and not cls.busybox:
            raise unittest.SkipTest("applet mode requires FSS_TEST_BUSYBOX")
        if not shutil.which("flock"):
            raise unittest.SkipTest("flock required")
        cls.node_bin = shutil.which("node") or "node"

    def run_node_json(self, script: str, payload: dict, extra_args: list[str] | None = None) -> dict:
        cmd = [self.node_bin, "-e", script, str(MAINT_JS)] + (extra_args or [])
        r = subprocess.run(cmd, input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                           capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, f"node failed: {r.stderr.decode('utf-8', errors='replace')}")
        return json.loads(r.stdout.decode("utf-8"))

    def run_adapter_query(self, shell_prefix: list[str], env: dict[str, str], rid: str, seed_meta: dict, secrets: list[str]) -> dict:
        return self.run_node_json(
            NODE_ADAPTER_QUERY_SCRIPT,
            {"shellCmd": shell_prefix, "txnSh": str(TXN_SH), "env": env, "rid": rid, "seedMeta": seed_meta, "secrets": secrets},
            extra_args=[str(TXN_JS)],
        )

    def assert_view_clean(self, res: dict, state: str, loaded) -> dict:
        tv = res["taskView"]
        self.assertIsNotNone(tv, "receipt view model must not be null")
        self.assertEqual(tv["state"], state)
        self.assertEqual(tv["loadedRevision"], loaded)
        self.assertEqual(tv["loadedVerified"], state == "loaded")
        self.assertEqual(tv["isSuccess"], state == "loaded")
        self.assertFalse(tv["autoApply"])
        self.assertFalse(tv["autoRetry"])
        self.assertTrue(tv["manualOnly"])
        self.assertTrue(tv["compensation"]["label"])
        self.assertTrue(tv["queryEntry"]["visible"])
        self.assertEqual(tv["queryEntry"]["method"], "change.query")
        if state in ("saved_only", "old_running", "protected", "unknown"):
            self.assertTrue(tv["isFourState"])
            self.assertFalse(tv["applyPreviewEntry"]["executable"])
        if state in ("protected", "unknown"):
            self.assertTrue(tv["reconcileEntry"]["visible"])
        raw = json.dumps(res, ensure_ascii=False)
        for m in MARKERS + [CUSTOM_SECRET_FOR_TEST]:
            self.assertNotIn(m, raw, f"sensitive marker leaked in maintenance VM: {m}")
        return tv

    def make_backup_sandbox(self, name: str, fault: str | None = None, fault_spec: str | None = None):
        td = tempfile.TemporaryDirectory(prefix=f"mnt_bak_{name}_")
        self.addCleanup(td.cleanup)
        sc = B.Scenario(Path(td.name), self.jq_bin, self.sha_bin, self.busybox, schema=2, use_applets=self.use_applets)
        gf = sc.dir / "grant.json"
        gf.write_text(json.dumps({"grantId": B.GRANT_MARKER, "scope": "backup.restore"}), encoding="utf-8")
        gf.chmod(0o600)
        sc.env["FSS4_GRANT_FILE"] = str(gf)
        stage = sc.stage_bytes("backup.json", json.dumps(B.make_native_backup(), ensure_ascii=False).encode("utf-8"))
        self.assertEqual(stage["out"]["kind"], "response", stage)
        ih = stage["out"]["data"]["inputHandle"]
        base_rev, ep = sc.base_epoch()
        pv = sc.preview(B.restore_preview_data(base_rev, ep, ih), extra_env={"FSS4_GRANT_FILE": str(gf)})
        self.assertEqual(pv["out"]["kind"], "response", json.dumps(pv["out"]))
        plan = pv["out"]["data"]
        extra_env = {}
        if fault:
            extra_env["FSS4_FAULT"] = fault
        if fault_spec:
            extra_env["FSS4_FAULT_SPEC"] = fault_spec
        return sc, plan, extra_env, gf

    def test_01_static_no_legacy_no_writes_and_workflow_matrix(self) -> None:
        src = MAINT_JS.read_text(encoding="utf-8")
        asp = MODULE_ASP.read_text(encoding="utf-8-sig")
        boot = re.search(r'<script type="text/javascript" id="fss4-maintenance-page-script">([\s\S]*?)</script>', asp).group(1)
        for code in (src, boot):
            self.assertNotRegex(code, r"\b(update_ss|updatelist|push_data|push_data_ws|restore_ss_conf)\s*\(")
            self.assertNotIn("dummy_script(", code)
            self.assertNotIn(".innerHTML", code)
        self.assertNotRegex(src, r"MARKER|Marker-", "no test-only MARKER regex in production JS")
        self.assertIn("Txn.createTxnAdapter({", src)
        self.assertIn("adapter.query(rid)", src)
        self.assertNotIn("adapter.confirm(", src)
        self.assertFalse((ROOT / "fancyss/scripts/ss_fss4_maintenance.sh").exists(), "PR1 adds no write shell path")

        wf = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("fss4-maintenance-tests:", wf, "maintenance must be a shard inside fss4-tests, not a separate job")
        self.assertNotIn("FSS4_MAINTENANCE_BUSYBOX", wf, "dead env var must not exist in workflow")
        self.assertIn('"shadowsocks/res/fss4-maintenance.js"', wf)
        self.assertIn('"/res/fss4-maintenance.js"', wf)
        self.assertIn("- maintenance", wf)
        self.assertIn("node tests/fss4_maintenance.js", wf)
        self.assertIn("node tests/fss4_page_maintenance.js", wf)
        self.assertIn("python3 tests/test_fss4_maintenance.py -v", wf)
        # Count PR jobs: build(1) + fss4-tests matrix shards + ss-obfs-protocol(1) <= 20 (expected 17).
        matrix_block = re.search(r"matrix:\s*\n\s*suite:\s*\n((?:\s*-\s+[A-Za-z0-9_-]+\s*\n)+)", wf)
        self.assertIsNotNone(matrix_block, "fss4-tests matrix.suite block missing")
        shards = re.findall(r"-\s+([A-Za-z0-9_-]+)", matrix_block.group(1))
        self.assertIn("phase2-workbenches", shards)
        self.assertIn("phase3-batch1", shards)
        self.assertEqual(len(shards), 15, f"expected 15 fss4-tests shards, got {shards}")
        total_pr_jobs = 1 + len(shards) + 1
        self.assertLessEqual(total_pr_jobs, 20)
        self.assertEqual(total_pr_jobs, 17)
        self.assertIn('"shadowsocks/res/fss4-dns-exec.js"', wf)
        self.assertIn('"/res/fss4-dns-exec.js"', wf)
        self.assertIn('"shadowsocks/res/fss4-shunt-exec.js"', wf)
        self.assertIn('"/res/fss4-shunt-exec.js"', wf)
        p2_arm = re.search(r"\n\s+phase2-workbenches\)\n([\s\S]*?)\n\s+;;", wf)
        self.assertIsNotNone(p2_arm, "phase2-workbenches case arm missing")
        for req_test in (
            "tests/fss4_latency.js", "tests/fss4_page_latency.js",
            "tests/fss4_network.js", "tests/fss4_page_network.js",
            "tests/fss4_nodes.js", "tests/fss4_page_nodes.js",
            "tests/fss4_shunt_rules.js", "tests/fss4_page_shunt_rules.js",
            "tests/fss4_node_editor.js", "tests/fss4_page_node_editor.js",
            "tests/fss4_acl_editor.js", "tests/fss4_page_acl_editor.js",
            "tests/fss4_subscribe.js", "tests/fss4_page_subscribe.js",
            "tests/fss4_dualstack.js", "tests/fss4_page_dualstack.js",
            "tests/fss4_wblist.js", "tests/fss4_page_wblist.js",
            "tests/fss4_dns_config.js", "tests/fss4_page_dns_config.js",
            "tests/fss4_imports.js", "tests/fss4_page_imports.js",
        ):
            self.assertIn(req_test, p2_arm.group(1))
        p3_arm = re.search(r"\n\s+phase3-batch1\)\n([\s\S]*?)\n\s+;;", wf)
        self.assertIsNotNone(p3_arm, "phase3-batch1 case arm missing")
        for req_test in (
            "node tests/fss4_cron_core.js",
            "FSS_TEST_BUSYBOX=/usr/bin/busybox node tests/fss4_cron_core.js",
            "node tests/fss4_page_cron_core.js",
            "tests/fss4_dns_exec.js",
            "FSS4_DNS_EXEC_JS_BUSYBOX=1",
            "FSS4_BUSYBOX_APPLETS=1",
            "tests/fss4_backup_ui.js",
            "FSS4_BACKUP_UI_JS_BUSYBOX=1",
            "tests/fss4_page_backup_ui.js",
            "tests/fss4_shunt_exec.js",
            "FSS4_SHUNT_EXEC_JS_BUSYBOX=1",
        ):
            self.assertIn(req_test, p3_arm.group(1))
        self.assertIn('"shadowsocks/res/fss4-backup.js"', wf)
        self.assertIn('"shadowsocks/res/fss4-backup-ui.js"', wf)
        self.assertIn('"/res/fss4-backup.js"', wf)
        self.assertIn('"/res/fss4-backup-ui.js"', wf)

    def test_02_s107_05_backup_half_commit_guard_restored_real_shell(self) -> None:
        sc, plan, env, gf = self.make_backup_sandbox("s05", fault="mid_write")
        rid = "U_S107_05"
        conf = sc.confirm(plan, rid, extra_env=env)
        r = conf["out"]["data"]
        self.assertEqual(conf["out"]["kind"], "response", json.dumps(conf["out"]))
        self.assertEqual(r["state"], "old_running", json.dumps(r))
        self.assertEqual((r["savedRevision"], r["loadedRevision"]), (14, 12))
        self.assertEqual(r["guardState"], "restored")
        self.assertEqual(r["rollback"], "restored")

        runs_before = sc.executor_runs()
        store_before = sc.store.read_bytes()
        tree_before = tree_bytes(sc.txn)
        task = sc.task_by_rid(rid)
        self.assertIn("stepLog", task)

        # Exercise center.queryTask & reconnect through REAL Fss4Txn.createTxnAdapter -> real ss_fss4_txn.sh!
        qenv = dict(sc.env, FSS4_GRANT_FILE=str(gf))
        meta = {
            "object": "备份恢复（表部分提交补偿）", "initiatedBy": "WS 断开后原号查单",
            "baseline": "R12 / savedRevision 12", "expectedActions": ["替换配置", "加载验证", "失败时逆序补偿"],
            "stepLog": task["stepLog"], "secrets": [CUSTOM_SECRET_FOR_TEST],
        }
        res = self.run_adapter_query(sc.shell_prefix(), qenv, rid, meta, [CUSTOM_SECRET_FOR_TEST])
        self.assertEqual(res["wireMethods"], ["change.query", "change.query"])
        self.assertEqual(res["stats"]["confirms"], 0)
        tv = self.assert_view_clean(res, "old_running", 12)
        self.assertEqual(tv["guardState"], "restored")
        self.assertEqual(tv["compensation"]["action"], "restored")
        self.assertTrue(tv["applyPreviewEntry"]["visible"])
        self.assertFalse(tv["applyPreviewEntry"]["executable"])
        self.assertEqual(sc.executor_runs(), runs_before)
        self.assertEqual(sc.store.read_bytes(), store_before)
        self.assertEqual(tree_bytes(sc.txn), tree_before)
        sc.assert_modes_clean(self)

    def test_03_s107_06_protected_registration_and_s107_07_dns_udp_real_shell(self) -> None:
        # S107-06: plugin files written while registration unrecoverable -> protected + active guard, loadedRevision null.
        td_u = tempfile.TemporaryDirectory(prefix="mnt_upd_s06_")
        self.addCleanup(td_u.cleanup)
        su = U.Scenario(Path(td_u.name), self.jq_bin, self.sha_bin, self.busybox, use_applets=self.use_applets)
        su.register()
        p6 = su.preview("update.package")["out"]["data"]
        r6c = su.call("change.confirm", {"v": 1, "method": "change.confirm", "kind": "request",
                                          "data": {"planId": p6["planId"], "requestId": "U_S107_06", "inputDigest": p6["inputDigest"]}},
                      extra_env={"FSS4_FAULT": "registration_unrepairable"}, timeout=120)
        self.assertEqual(r6c["out"]["kind"], "response", json.dumps(r6c["out"]))
        r6 = r6c["out"]["data"]
        self.assertEqual(r6["state"], "protected")
        self.assertIsNone(r6["loadedRevision"])
        tree6 = tree_bytes(su.txn)
        store6 = su.store.read_bytes()
        ss6 = su.ss.read_bytes()

        res6 = self.run_adapter_query(
            su.shell_prefix(), dict(su.env), "U_S107_06",
            {"object": "插件升级文件已替换登记中断", "reason": "登记不可恢复，进入保护并保留快照", "secrets": [CUSTOM_SECRET_FOR_TEST]},
            [CUSTOM_SECRET_FOR_TEST],
        )
        self.assertEqual(res6["wireMethods"], ["change.query", "change.query"])
        tv6 = self.assert_view_clean(res6, "protected", None)
        self.assertTrue(tv6["repairEntry"]["visible"])
        self.assertEqual(su.ss.read_bytes(), ss6)
        self.assertEqual(su.store.read_bytes(), store6)
        self.assertEqual(tree_bytes(su.txn), tree6)
        self.assertEqual(su.counters()["replacements"], 1, "query must not trigger a second replacement")
        su.assert_modes_clean(self)

        # S107-07: dns.apply UDP protocol failure + unverified undo (undo:false) -> protected, loaded null, guard active, path udp.
        for shell_kind in ("default", "sh"):
            td_d = tempfile.TemporaryDirectory(prefix=f"mnt_dns_s07_{shell_kind}_")
            self.addCleanup(td_d.cleanup)
            sd = D.Scenario(Path(td_d.name), self.jq_bin, self.sha_bin, self.busybox, use_applets=self.use_applets)
            sd.register()
            pd = sd.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"]["data"]
            rid7 = f"U_S107_07_{shell_kind}"
            rd = sd.confirm(pd, rid7, extra_env={"FSS4_FAULT": "tcp_only", "FSS4_FAULT_SPEC": '{"undo":false}'}, timeout=120)["out"]["data"]
            self.assertEqual(rd["state"], "protected", json.dumps(rd))
            self.assertIsNone(rd["loadedRevision"])
            self.assertEqual(rd["failure"]["path"], "udp")
            tree_d = tree_bytes(sd.txn)
            store_d = sd.store.read_bytes()
            ss_d = sd.ss_file.read_bytes()
            prefix7 = ["sh"] if shell_kind == "sh" else sd.shell_prefix()
            res7 = self.run_adapter_query(
                prefix7, dict(sd.env), rid7,
                {"object": "DNS UDP/TCP 协议验证", "expectedActions": ["UDP 查询验证", "TCP 查询验证"], "actualActions": ["TCP 可用", "UDP 未就绪且回滚未验证"]},
                [CUSTOM_SECRET_FOR_TEST],
            )
            self.assertEqual(res7["wireMethods"], ["change.query", "change.query"])
            tv7 = self.assert_view_clean(res7, "protected", None)
            self.assertEqual(tv7["failure"]["path"], "udp")
            self.assertEqual(sd.ss_file.read_bytes(), ss_d)
            self.assertEqual(sd.store.read_bytes(), store_d)
            self.assertEqual(tree_bytes(sd.txn), tree_d)
            self.assertEqual(sd.spies_log.read_bytes(), b"")
            self.assertEqual(list(sd.scratch.iterdir()), [])

        # Contrast: recoverable UDP failure restores old runtime -> old_running, not protected.
        td_c = tempfile.TemporaryDirectory(prefix="mnt_dns_old_")
        self.addCleanup(td_c.cleanup)
        scold = D.Scenario(Path(td_c.name), self.jq_bin, self.sha_bin, self.busybox, use_applets=self.use_applets)
        scold.register()
        pc = scold.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"]["data"]
        rc_old = scold.confirm(pc, "U_S107_UDP_ROLLBACK_OK", extra_env={"FSS4_FAULT": "tcp_only"}, timeout=120)["out"]["data"]
        self.assertEqual(rc_old["state"], "old_running")
        self.assertEqual(rc_old["loadedRevision"], 12)
        self.assertEqual(rc_old["rollback"], "restored")
        res_old = self.run_node_json(NODE_VIEW_SCRIPT, {"envelope": {"v": 1, "method": "change.query", "kind": "response", "data": rc_old}, "secrets": [CUSTOM_SECRET_FOR_TEST], "meta": {}})
        tv_old = self.assert_view_clean(res_old, "old_running", 12)
        self.assertEqual(tv_old["compensation"]["action"], "restored")

    def test_04_s107_08_disconnect_after_files_replace_unknown_no_replay(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="mnt_upd_s08_")
        self.addCleanup(td.cleanup)
        sc = U.Scenario(Path(td.name), self.jq_bin, self.sha_bin, self.busybox, use_applets=self.use_applets)
        sc.register()
        plan = sc.preview("update.package")["out"]["data"]
        rid = "U_S107_08"
        token = sc.dir / "hold_s08.token"
        env = dict(sc.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE="after_replace", FSS4_TEST_MODE="1")
        req = json.dumps({"v": 1, "method": "change.confirm", "kind": "request",
                          "data": {"planId": plan["planId"], "requestId": rid, "inputDigest": plan["inputDigest"]}}).encode()
        proc = subprocess.Popen(sc.shell_prefix() + [str(TXN_SH), "change.confirm"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, start_new_session=True)
        proc.stdin.write(req)
        proc.stdin.close()
        proc.stdin = None
        deadline = time.time() + 120
        while not Path(str(token) + ".ready").exists():
            if proc.poll() is not None:
                self.fail(f"holder exited early: {proc.stdout.read()!r} {proc.stderr.read()!r}")
            if time.time() > deadline:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                self.fail("hold after_replace timeout")
            time.sleep(0.05)
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10)
        proc.stdout.close()
        proc.stderr.close()
        for child in list(sc.scratch.iterdir()):
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()

        self.assertEqual(sc.counters()["replacements"], 1)
        self.assertEqual(sc.read_store()["kv"]["ss_basic_version_local"], "3.6.10")
        tf = sc.task_path(rid)
        task_bytes = tf.read_bytes()
        tree_before = tree_bytes(sc.txn)
        store_before = sc.store.read_bytes()
        ss_before = sc.ss.read_bytes()

        res = self.run_adapter_query(
            sc.shell_prefix(), dict(sc.env), rid,
            {"object": "插件升级跨进程交接中断", "initiatedBy": "WS 中断后原号查单", "fileVersion": "4.0.0-file", "registeredVersion": "3.6.10-reg", "runningVersion": "unknown-running"},
            [CUSTOM_SECRET_FOR_TEST],
        )
        self.assertEqual(res["wireMethods"], ["change.query", "change.query"])
        tv = self.assert_view_clean(res, "unknown", None)
        self.assertEqual(tv["nextAction"], "reconcile")
        self.assertEqual(tv["fileVersion"], "4.0.0-file")
        self.assertEqual(tv["registeredVersion"], "3.6.10-reg")
        self.assertEqual(sc.counters()["replacements"], 1, "reconnect/query must not install a second time")
        self.assertEqual(sc.store.read_bytes(), store_before)
        self.assertEqual(sc.ss.read_bytes(), ss_before)
        self.assertEqual(tf.read_bytes(), task_bytes)
        self.assertEqual(tree_bytes(sc.txn), tree_before)
        self.assertEqual(sc.spies_log.read_bytes(), b"")
        sc.assert_modes_clean(self)

    def test_05_full_lite_schema1_schema2_missing_keys_and_hidden_data(self) -> None:
        script = r"""
const M = require(process.argv[1]);
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = [];
for (const c of input.cases) {
    const center = M.createMaintenanceCenter({
        pkgType: c.pkgType, kv: c.kv, fullOnlyFields: c.fullOnlyFields || [], resources: c.resources,
        recoveryPoints: c.recoveryPoints || [], routeDraft: {dirty: true, tag: 'draft-keep'},
    });
    out.push({
        pkgType: center.getViewModel('update').pkgType,
        storageSchema: center.getViewModel('update').storageSchema,
        schedule: center.getSchedule(),
        resources: center.getResources(),
        intent: center.previewIntent('save_plan', {enabled: true, hour: 22, selected: ['chnroute']}),
        cancel: center.cancelIntent(),
        routeDraftIntact: center.isRouteDraftIntact(),
    });
}
process.stdout.write(JSON.stringify(out));
"""
        cases = [
            {"pkgType": "full", "kv": {}, "resources": {}},
            {"pkgType": "full", "kv": {"fss_data_schema": "2", "ss_basic_rule_update": "1"}, "resources": {}},
            {"pkgType": "lite", "kv": {"fss_data_schema": "2", "ss_basic_rule_update": "1", "ss_basic_rule_update_time": "19", "ss_basic_gfwlist_update": "1", "ss_basic_chnroute_update": "0", "ss_basic_chnlist_update": "1"},
             "fullOnlyFields": ["ss_basic_gfwlist_update"], "resources": {"shunt": {"fullOnly": True, "localVersion": "3.6.10-lite", "independentUpdate": False}}},
            {"pkgType": "lite", "kv": {"ssconf_basic_node": "2", "ss_basic_rule_update_time": "0", "ss_basic_chnroute_update": "1"}, "resources": {}},
        ]
        results = self.run_node_json(script, {"cases": cases})
        r0, r1, r2, r3 = results
        self.assertEqual(r0["storageSchema"], 1)
        self.assertFalse(r0["schedule"]["enabled"])
        self.assertEqual(r0["schedule"]["hour"], 4)
        self.assertIn("ss_basic_rule_update_time", r0["schedule"]["missingKeysDefaulted"])
        self.assertEqual(r1["storageSchema"], 2)
        self.assertTrue(r1["schedule"]["enabled"])
        self.assertEqual(r2["pkgType"], "lite")
        self.assertEqual(r2["schedule"]["values"]["ss_basic_gfwlist_update"], "1")
        self.assertEqual(r2["intent"]["extra"]["nextScheduleValues"]["ss_basic_gfwlist_update"], "1", "Lite hidden field must not be overwritten in save_plan")
        self.assertFalse(any(ch["field"] == "ss_basic_gfwlist_update" for ch in r2["intent"]["changes"]))
        self.assertEqual(r2["intent"]["scope"], ["update.rulePlan"])
        self.assertEqual(r2["resources"]["preservedHiddenValues"]["shunt"]["localVersion"], "3.6.10-lite")
        self.assertTrue(all(r["routeDraftIntact"] for r in results))
        self.assertEqual(r3["storageSchema"], 1)
        self.assertFalse(r3["schedule"]["enabled"])

    def test_06_recovery_matrix_and_restore_failure_receipt(self) -> None:
        script = r"""
const M = require(process.argv[1]);
const p = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = {};
const noPt = M.createMaintenanceCenter({recoveryPoints: []});
out.none = {vm: noPt.getRecovery(), prev: noPt.previewRecoveryDraft()};

const cur = JSON.parse(JSON.stringify(p.currentConfig));
const beforeCur = JSON.stringify(cur);
const c = M.createMaintenanceCenter({
    recoveryPoints: p.points, currentConfig: cur, kv: p.currentConfig.kv,
    routeDraft: {unsaved: [41, 2]},
});
out.list = c.getRecovery();
out.preview = c.previewRecoveryDraft('RP_GOOD');
out.confirmBeforeIrrev = c.confirmRecoveryDraft({confirmed: true});
out.draftAfterFailedConfirm = c.getRecoveryDraft();
out.confirmUnconfirmed = M.finalizeRecoveryDraft(out.preview, {confirmed: false});
out.confirmOk = c.confirmRecoveryDraft({confirmed: true, confirmIrreversible: true});
out.draftFinal = c.getRecoveryDraft();
out.currentUnchanged = JSON.stringify(cur) === beforeCur;
out.badVerified = M.previewRecoveryDraft(p.unverifiedPoint, {current: p.currentConfig});
out.badPrevConfirm = M.finalizeRecoveryDraft(out.badVerified, {confirmed: true});
out.plainPointOk = M.finalizeRecoveryDraft(M.previewRecoveryDraft(p.plainPoint, {current: p.currentConfig}), {confirmed: true});
process.stdout.write(JSON.stringify(out));
"""
        out = self.run_node_json(script, {
            "currentConfig": {
                "savedRevision": 20, "storageSchema": 2, "xrayVersion": "25.3.6",
                "kv": {"ss_basic_dns_plan": "2", "ss_basic_password": "fixture-current-canary", "ss_basic_proxy_ipv6": "1"},
                "nodes": [{"locator": 2, "identity": "identity-new-2"}],
            },
            "points": [{
                "snapshotId": "RP_GOOD", "verified": True, "savedRevision": 18, "createdAtEpoch": 1790000000,
                "storageSchema": 2, "xrayVersion": "25.1.1", "binaryRecoverable": False,
                "kv": {"ss_basic_dns_plan": "1", "ss_basic_password": "fixture-backup-canary", "ss_basic_proxy_ipv6": "0"},
                "nodes": [{"locator": 2, "identity": "identity-old-2"}, {"locator": 41, "identity": "identity-41"}],
                "references": {"system": "2", "rules": ["41"]},
            }],
            "unverifiedPoint": {"snapshotId": "RP_BAD", "verified": False, "savedRevision": 5, "kv": {}},
            "plainPoint": {"snapshotId": "RP_PLAIN", "verified": True, "savedRevision": 7, "createdAtEpoch": 1790000001, "kv": {"ss_basic_dns_plan": "2"}},
        })
        self.assertFalse(out["none"]["vm"]["available"])
        self.assertEqual(out["none"]["prev"]["code"], "NO_RECOVERY_POINT")
        self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", out["list"]["digest"]))
        self.assertTrue(out["preview"]["ok"])
        self.assertEqual(out["confirmBeforeIrrev"]["code"], "IRREVERSIBLE_CONFIRM_REQUIRED")
        self.assertTrue(out["confirmOk"]["ok"])
        self.assertTrue(out["currentUnchanged"])
        self.assertEqual(out["draftFinal"]["handoff"]["scope"], "backup.restore")
        self.assertFalse(out["draftFinal"]["handoff"]["executed"])
        raw = json.dumps(out, ensure_ascii=False)
        self.assertNotIn("fixture-current-canary", raw)
        self.assertNotIn("fixture-backup-canary", raw)

        # Real #104 restore load failure receipt -> protected + active guard + snapshot retained + manual reconcile view.
        sc, plan, env, gf = self.make_backup_sandbox("restore_fail", fault="load_fail")
        r = sc.confirm(plan, "U_RESTORE_FAIL_LOAD", extra_env=env)["out"]["data"]
        self.assertEqual(r["state"], "protected", json.dumps(r))
        task = sc.task_by_rid("U_RESTORE_FAIL_LOAD")
        self.assertTrue(task.get("retainSnapshot"), "failed restore must retain recovery point snapshot")
        tree_before = tree_bytes(sc.txn)
        qenv = dict(sc.env, FSS4_GRANT_FILE=str(gf))
        res = self.run_adapter_query(sc.shell_prefix(), qenv, "U_RESTORE_FAIL_LOAD", {"object": "恢复点恢复执行失败"}, [CUSTOM_SECRET_FOR_TEST])
        tv = self.assert_view_clean(res, "protected", None)
        self.assertTrue(tv["reconcileEntry"]["visible"])
        self.assertTrue(tv["repairEntry"]["visible"])
        self.assertEqual(tree_bytes(sc.txn), tree_before)
        sc.assert_modes_clean(self)

    def test_07_chnroute_5728_digest_refresh(self) -> None:
        old_raw, new_raw, expected_old_sha, expected_new_sha = load_chnroute_pair()
        self.assertEqual(len(old_raw.decode("utf-8").strip().splitlines()), 5728)
        self.assertEqual(len(new_raw.decode("utf-8").strip().splitlines()), 5728)
        self.assertEqual(hashlib.sha256(old_raw).hexdigest(), expected_old_sha)
        self.assertEqual(hashlib.sha256(new_raw).hexdigest(), expected_new_sha)
        self.assertNotEqual(old_raw, new_raw)

        script = r"""
const M = require(process.argv[1]);
const p = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const c = M.createMaintenanceCenter({
    pkgType: p.pkgType,
    resources: {
        plugin: {localVersion: '3.6.10', localDigest: 'p-digest', loadedVersion: '3.6.10'},
        chnroute: {localVersion: '3.6.10', localDigest: p.oldDigest, availableVersion: 'b37e84e', source: 'rules_ng/chnroute.txt', loadedVersion: '3.6.10', loadedDigest: p.oldDigest, cidrCount: 5728},
        gfwlist: {localVersion: '20261201', localDigest: 'g-old', source: 'rules_ng/gfwlist.gz', domainCount: 1},
    },
});
const beforePlugin = c.getResources().rows.find(r => r.key === 'plugin');
const r = c.refreshResources({chnroute: {version: 'b37e84e', content: p.newText}, gfwlist: {version: '20261224', content: 'a.com\nb.com\nc.com\n'}});
const row = c.getResources().rows.find(x => x.key === 'chnroute');
const gfw = c.getResources().rows.find(x => x.key === 'gfwlist');
process.stdout.write(JSON.stringify({r, row, gfw, beforePlugin, afterPlugin: c.getResources().rows.find(x => x.key === 'plugin')}));
"""
        res = self.run_node_json(script, {"pkgType": "full", "oldDigest": expected_old_sha, "newText": new_raw.decode("utf-8")})
        self.assertTrue(res["r"]["pluginVersionUnchanged"])
        self.assertIn("chnroute", res["r"]["contentChangedKeys"])
        ch = [c for c in res["r"]["changes"] if c["key"] == "chnroute"][0]
        self.assertTrue(ch["sameCountDifferentDigest"])
        self.assertEqual((ch["countBefore"], ch["countAfter"]), (5728, 5728))
        self.assertEqual(ch["afterDigest"], expected_new_sha)
        self.assertEqual(res["row"]["localVersion"], "b37e84e")
        self.assertEqual(res["row"]["loadedVersion"], "3.6.10")
        self.assertEqual(res["row"]["availableVersion"], "b37e84e", "metadata must survive refreshResources")
        self.assertEqual(res["row"]["source"], "rules_ng/chnroute.txt")
        self.assertEqual(res["gfw"]["countPrimary"], 3, "gfwlist domain count computed during refresh")
        self.assertEqual(res["beforePlugin"]["localVersion"], res["afterPlugin"]["localVersion"])

    def test_08_build_allowlist_full_lite_four_packages_and_tarballs(self) -> None:
        build_src = BUILD_SH.read_text(encoding="utf-8")
        self.assertIn("fss4-maintenance.js", build_src)
        self.assertIn("fss4-transport.js", build_src)
        self.assertIn("fss4-acl.js", build_src)
        self.assertIn("fss4-latency.js", build_src)
        self.assertIn("fss4-network.js", build_src)
        self.assertIn("fss4-health.js", build_src)
        self.assertIn("fss4-nodes.js", build_src)
        self.assertIn("fss4-shunt-rules.js", build_src)
        self.assertIn("fss4-node-editor.js", build_src)
        self.assertIn("fss4-acl-editor.js", build_src)
        self.assertIn("fss4-subscribe.js", build_src)
        self.assertIn("fss4-dualstack.js", build_src)
        self.assertIn("fss4-wblist.js", build_src)
        self.assertIn("fss4-dns-config.js", build_src)
        self.assertIn("fss4-imports.js", build_src)
        self.assertIn("fss4-cron-core.js", build_src)
        self.assertIn("fss4-dns-exec.js", build_src)
        self.assertIn("fss4-backup.js", build_src)
        self.assertIn("fss4-backup-ui.js", build_src)
        self.assertIn("fss4-shunt-exec.js", build_src)
        self.assertIn("ss_fss4_bridge.sh", build_src)
        js_case = re.search(r'for fss4_js in \./shadowsocks/res/fss4-\*\.js;[\s\S]*?case "\$\{fss4_js##\*/\}" in\s*\n\s*([A-Za-z0-9_.|-]+)\)', build_src)
        self.assertIsNotNone(js_case, "build.sh fss4-*.js allowlist case missing")
        allowlisted_js = sorted(f"shadowsocks/res/{name}" for name in js_case.group(1).split("|"))
        source_asp_js = sorted({f"shadowsocks/res/{m}" for m in re.findall(r'src="/res/(fss4-[^"]+\.js)"', MODULE_ASP.read_text(encoding="utf-8-sig"))})
        self.assertEqual(allowlisted_js, source_asp_js, "build.sh fss4-*.js allowlist must match source ASP script tags")
        for req_js in (
            "shadowsocks/res/fss4-nav.js",
            "shadowsocks/res/fss4-change.js",
            "shadowsocks/res/fss4-txn.js",
            "shadowsocks/res/fss4-roles.js",
            "shadowsocks/res/fss4-drafts.js",
            "shadowsocks/res/fss4-refs.js",
            "shadowsocks/res/fss4-acl.js",
            "shadowsocks/res/fss4-routes.js",
            "shadowsocks/res/fss4-reference.js",
            "shadowsocks/res/fss4-maintenance.js",
            "shadowsocks/res/fss4-transport.js",
            "shadowsocks/res/fss4-latency.js",
            "shadowsocks/res/fss4-network.js",
            "shadowsocks/res/fss4-health.js",
            "shadowsocks/res/fss4-nodes.js",
            "shadowsocks/res/fss4-shunt-rules.js",
            "shadowsocks/res/fss4-node-editor.js",
            "shadowsocks/res/fss4-acl-editor.js",
            "shadowsocks/res/fss4-subscribe.js",
            "shadowsocks/res/fss4-dualstack.js",
            "shadowsocks/res/fss4-wblist.js",
            "shadowsocks/res/fss4-dns-config.js",
            "shadowsocks/res/fss4-imports.js",
            "shadowsocks/res/fss4-cron-core.js",
            "shadowsocks/res/fss4-dns-exec.js",
            "shadowsocks/res/fss4-backup.js",
            "shadowsocks/res/fss4-backup-ui.js",
            "shadowsocks/res/fss4-shunt-exec.js",
        ):
            self.assertIn(req_js, allowlisted_js)
        self.assertIn("ss_fss4_common.sh|ss_fss4_snapshot.sh|ss_fss4_refs.sh|ss_fss4_acl.sh|ss_fss4_routes.sh|ss_fss4_roles.sh|ss_fss4_ref_lifecycle.sh|ss_fss4_bridge.sh", build_src)

        expected_fss4_js = source_asp_js
        expected_package_sh = sorted([
            "shadowsocks/scripts/ss_fss4_common.sh",
            "shadowsocks/scripts/ss_fss4_snapshot.sh",
            "shadowsocks/scripts/ss_fss4_refs.sh",
            "shadowsocks/scripts/ss_fss4_acl.sh",
            "shadowsocks/scripts/ss_fss4_routes.sh",
            "shadowsocks/scripts/ss_fss4_roles.sh",
            "shadowsocks/scripts/ss_fss4_ref_lifecycle.sh",
            "shadowsocks/scripts/ss_fss4_bridge.sh",
            "shadowsocks/scripts/ss_fss4_update_read.sh",
            "shadowsocks/scripts/ss_fss4_runtime.sh",
            "shadowsocks/scripts/ss_fss4_retarget.sh",
            "shadowsocks/scripts/ss_fss4_workspace.sh",
            "shadowsocks/scripts/ss_fss4_rule_edit.sh",
            "shadowsocks/scripts/ss_fss4_devices.sh",
            "shadowsocks/scripts/ss_fss4_family.sh",
            "shadowsocks/scripts/ss_fss4_upstreams.sh",
            "shadowsocks/scripts/ss_fss4_profiles.sh",
            "shadowsocks/scripts/ss_fss4_speed.sh",
            "shadowsocks/scripts/ss_fss4_rule_update.sh",
            "shadowsocks/scripts/ss_fss4_sync.sh",
            "shadowsocks/scripts/ss_fss4_checkpoint.sh",
            "shadowsocks/scripts/ss_fss4_restore.sh",
            "shadowsocks/scripts/ss_fss4_core_update.sh",
            "shadowsocks/scripts/ss_fss4_manual_failover.sh",
            "shadowsocks/scripts/ss_fss4_sslinks.sh",
            "shadowsocks/scripts/ss_fss4_local_node.sh",
            "shadowsocks/scripts/ss_fss4_schedule.sh",
            "shadowsocks/scripts/ss_fss4_status_read.sh",
            "shadowsocks/scripts/ss_fss4_control.sh",
            "shadowsocks/scripts/ss_fss4_dig.sh",
        ])
        forbidden_sh = {
            "shadowsocks/scripts/ss_fss4_change.sh",
            "shadowsocks/scripts/ss_fss4_txn.sh",
            "shadowsocks/scripts/ss_fss4_exec.sh",
            "shadowsocks/scripts/ss_fss4_shunt.sh",
            "shadowsocks/scripts/ss_fss4_dns.sh",
            "shadowsocks/scripts/ss_fss4_update.sh",
            "shadowsocks/scripts/ss_fss4_health.sh",
            "shadowsocks/scripts/ss_fss4_backup.sh",
        }

        pkg_dir = ROOT / "packages"
        packages_before = (
            sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in pkg_dir.iterdir())
            if pkg_dir.exists()
            else None
        )
        shadowsocks_before = (ROOT / "shadowsocks").exists()

        with tempfile.TemporaryDirectory(prefix="mnt_pkg_") as tmp_s:
            tmp = Path(tmp_s)
            fancy_dst = tmp / "fancyss"
            for sub in ("webs", "res", "scripts", "ss"):
                shutil.copytree(str(ROOT / "fancyss" / sub), str(fancy_dst / sub), symlinks=False)
            for b in ("arm", "hnd", "hnd_v8", "qca", "mtk", "ipq32"):
                (fancy_dst / f"bin-{b}" / "uredir").mkdir(parents=True, exist_ok=True)
            (fancy_dst / "ss" / "rules").mkdir(parents=True, exist_ok=True)
            (fancy_dst / "ss" / "rules" / "chn.acl").write_text("# acl\n", encoding="utf-8")
            (fancy_dst / "ss" / "rules" / "gfwlist.acl").write_text("# acl\n", encoding="utf-8")
            lib_src = re.sub(r"\nmake\s*$", "\n", build_src)
            (tmp / "build_lib.sh").write_text(lib_src, encoding="utf-8")
            harness = (
                "#!/usr/bin/env bash\nset -euo pipefail\n"
                "BROOT=\"$1\"; PLAT=\"$2\"; PTYPE=\"$3\"\n"
                "set --\n"
                "cd \"$BROOT\"\n"
                "export BUILD_SOURCE_EPOCH=1700000000\n"
                ". \"$BROOT/build_lib.sh\"\n"
                "build_shunt_dns_filter() { :; }\n"
                "gen_folder \"$PLAT\" \"$PTYPE\" release\n"
                "pack_tarball \"$BROOT/pkg_${PLAT}_${PTYPE}.tar.gz\"\n"
            )
            (tmp / "run_one.sh").write_text(harness, encoding="utf-8")

            for platform in ("hnd", "hnd_v8"):
                for pkgtype in ("full", "lite"):
                    r = subprocess.run(["bash", str(tmp / "run_one.sh"), str(tmp), platform, pkgtype],
                                       capture_output=True, text=True, timeout=180)
                    self.assertEqual(r.returncode, 0, f"gen_folder {platform} {pkgtype} failed:\n{r.stderr}\n{r.stdout[-1500:]}")
                    tgz = tmp / f"pkg_{platform}_{pkgtype}.tar.gz"
                    self.assertTrue(tgz.exists())
                    with tarfile.open(tgz, "r:gz") as tf:
                        names = set(tf.getnames())
                        fss4_js = sorted(n for n in names if n.startswith("shadowsocks/res/fss4-") and n.endswith(".js"))
                        self.assertEqual(fss4_js, expected_fss4_js, f"Phase 1 JS parity mismatch in {platform} {pkgtype}")
                        self.assertIn("shadowsocks/res/fss4-nav.css", names)
                        fss4_sh = sorted(n for n in names if n.startswith("shadowsocks/scripts/ss_fss4_"))
                        self.assertEqual(fss4_sh, expected_package_sh, f"Controlled shell inventory mismatch in {platform} {pkgtype}")
                        self.assertFalse(forbidden_sh & names, f"mock write executors shipped in {platform} {pkgtype}")
                        mod_bytes = tf.extractfile("shadowsocks/webs/Module_shadowsocks.asp").read()
                        self.assertTrue(mod_bytes.startswith(b"\xef\xbb\xbf"), f"ASP UTF-8 BOM lost in {platform} {pkgtype}")
                        mod_text = mod_bytes.decode("utf-8-sig")
                        asp_js = sorted({f"shadowsocks/res/{m}" for m in re.findall(r'src="/res/(fss4-[^"]+\.js)"', mod_text)})
                        self.assertEqual(asp_js, fss4_js, f"ASP script tags must match packaged res/fss4-*.js in {platform} {pkgtype}")
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-maintenance.js").read(), MAINT_JS.read_bytes())
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-shunt-rules.js").read(), (ROOT / "fancyss/res/fss4-shunt-rules.js").read_bytes())
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-dualstack.js").read(), (ROOT / "fancyss/res/fss4-dualstack.js").read_bytes())
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-wblist.js").read(), (ROOT / "fancyss/res/fss4-wblist.js").read_bytes())
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-dns-config.js").read(), (ROOT / "fancyss/res/fss4-dns-config.js").read_bytes())
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-cron-core.js").read(), (ROOT / "fancyss/res/fss4-cron-core.js").read_bytes())
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-dns-exec.js").read(), (ROOT / "fancyss/res/fss4-dns-exec.js").read_bytes())
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-backup.js").read(), (ROOT / "fancyss/res/fss4-backup.js").read_bytes())
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-backup-ui.js").read(), (ROOT / "fancyss/res/fss4-backup-ui.js").read_bytes())
                        self.assertEqual(tf.extractfile("shadowsocks/res/fss4-shunt-exec.js").read(), (ROOT / "fancyss/res/fss4-shunt-exec.js").read_bytes())
                        self.assertIn("shadowsocks/res/shunt_manifest.json.js", names)
                        packed_manifest_bytes = tf.extractfile("shadowsocks/res/shunt_manifest.json.js").read()
                        src_manifest_bytes = (ROOT / "fancyss/res/shunt_manifest.json.js").read_bytes()
                        self.assertEqual(packed_manifest_bytes, src_manifest_bytes, f"shunt_manifest.json.js mismatch in {platform} {pkgtype}")
                        mchk = subprocess.run(
                            [self.node_bin, "-e", (
                                "const vm=require('node:vm');const src=require('node:fs').readFileSync(0,'utf8');"
                                "const ctx={window:{}};"
                                "vm.runInNewContext(src,ctx);"
                                "const arr=ctx.window.SHUNT_PRESET_MANIFEST||ctx.SHUNT_PRESET_MANIFEST;"
                                "if(!Array.isArray(arr)||arr.length!==40) process.exit(2);"
                                "process.stdout.write(JSON.stringify(arr.map(x=>x.id)));"
                            )],
                            input=packed_manifest_bytes,
                            capture_output=True,
                            timeout=20,
                        )
                        self.assertEqual(mchk.returncode, 0, f"packed shunt_manifest.json.js invalid in {platform} {pkgtype}: {mchk.stderr.decode()}")
                        self.assertEqual(len(json.loads(mchk.stdout.decode("utf-8"))), 40, f"expected 40 presets in {platform} {pkgtype}")

                    self.assertIn('id="fss4-maint-main"', mod_text)
                    self.assertIn('id="fss4-maint-update"', mod_text)
                    self.assertIn('data-fss4-maint-route="main"', mod_text)
                    self.assertIn('data-fss4-maint-route="update"', mod_text)
                    self.assertNotRegex(mod_text, r'id="fss4-maint-(?:main|update)"[^>]*data-fss4-hash')
                    self.assertIn('data-fss4-shunt-route="rules"', mod_text)
                    self.assertIn('data-fss4-shunt-route="library"', mod_text)
                    self.assertIn('data-fss4-shunt-route="custom"', mod_text)
                    self.assertNotRegex(mod_text, r'id="fss4-shunt-(?:rules|presets|custom)-main"[^>]*data-fss4-hash')
                    self.assertIn('data-fss4-dual-route="editor"', mod_text)
                    self.assertIn('data-fss4-dual-route="dual"', mod_text)
                    self.assertNotRegex(mod_text, r'id="fss4-ds-(?:editor|ipv6)"[^>]*data-fss4-hash')
                    self.assertIn('id="fss4-wb-wan"', mod_text)
                    self.assertIn('data-fss4-wb-route="wan"', mod_text)
                    self.assertNotRegex(mod_text, r'id="fss4-wb-wan"[^>]*data-fss4-hash')
                    self.assertIn('id="fss4-dns-config-root"', mod_text)
                    self.assertIn('data-fss4-dns-route="dns"', mod_text)
                    self.assertIn('data-fss4-dns-route="china"', mod_text)
                    self.assertIn('data-fss4-dns-route="smart"', mod_text)
                    self.assertNotRegex(mod_text, r'id="fss4-dns-(?:config-root|plan-main|china-main|smart-main)"[^>]*data-fss4-hash')
                    self.assertIn('id="fss4-imports-root"', mod_text)
                    self.assertIn('data-fss4-imp-route="imports"', mod_text)
                    self.assertNotRegex(mod_text, r'id="fss4-imp-main"[^>]*data-fss4-hash')
                    self.assertIn('id="fss4-cron-core-root"', mod_text)
                    self.assertIn('id="fss4-cron-main"', mod_text)
                    self.assertIn('id="fss4-core-main"', mod_text)
                    self.assertIn('data-fss4-cc-route="cron"', mod_text)
                    self.assertIn('data-fss4-cc-route="core"', mod_text)
                    self.assertNotRegex(mod_text, r'id="fss4-(?:cron-core-root|cron-main|core-main)"[^>]*data-fss4-hash')
                    self.assertIn('id="fss4-backup-root"', mod_text)
                    self.assertIn('id="fss4-backup-main"', mod_text)
                    self.assertIn('data-fss4-backup-route="backup"', mod_text)
                    self.assertNotRegex(mod_text, r'id="fss4-backup-(?:root|main)"[^>]*data-fss4-hash')
                    for script_id in ("fss4-maintenance-page-script", "fss4-shunt-rules-page-script", "fss4-dualstack-page-script", "fss4-wblist-page-script", "fss4-dns-config-page-script", "fss4-imports-page-script", "fss4-cron-core-page-script", "fss4-backup-page-script"):
                        sm = re.search(rf'<script type="text/javascript" id="{script_id}">([\s\S]*?)</script>', mod_text)
                        self.assertIsNotNone(sm, f"{script_id} removed in {platform} {pkgtype}")
                        chk = subprocess.run([self.node_bin, "-e", "new (require('vm').Script)(require('fs').readFileSync(0,'utf8'))"],
                                             input=sm.group(1).encode("utf-8"), capture_output=True, timeout=20)
                        self.assertEqual(chk.returncode, 0, f"packed {platform} {pkgtype} {script_id} syntax error: {chk.stderr.decode()}")
                    if pkgtype == "lite":
                        self.assertNotIn("shadowsocks/ss/rules/chn.acl", names)
                        self.assertNotIn("shadowsocks/ss/rules/gfwlist.acl", names)

        packages_after = (
            sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in pkg_dir.iterdir())
            if pkg_dir.exists()
            else None
        )
        self.assertEqual(packages_after, packages_before, "package verification must not modify worktree packages/")
        self.assertEqual((ROOT / "shadowsocks").exists(), shadowsocks_before, "package verification must not leave worktree shadowsocks/")

    def test_09_shell_syntax_existing_bridge_and_build(self) -> None:
        for sh in ("ss_fss4_txn.sh", "ss_fss4_backup.sh", "ss_fss4_update.sh", "ss_fss4_dns.sh", "ss_fss4_exec.sh", "ss_fss4_shunt.sh"):
            p = ROOT / "fancyss/scripts" / sh
            for cmd in (["sh", "-n", str(p)], ["dash", "-n", str(p)]):
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, f"{cmd} failed: {r.stderr}")
        rb = subprocess.run(["bash", "-n", str(BUILD_SH)], capture_output=True, text=True, timeout=30)
        self.assertEqual(rb.returncode, 0, f"bash -n build.sh failed: {rb.stderr}")

    def test_10_s109_20_failover_shunt_handoff_cut_real_shell_and_ac10_reboot(self) -> None:
        # S109-20: real health.handoff -> shunt.apply cut via ss_fss4_txn.sh + ss_fss4_shunt.sh, queried via Fss4Txn.createTxnAdapter!
        prefix = [self.busybox, "ash"] if self.busybox else ["sh"]
        tp_obj = tempfile.TemporaryDirectory(prefix="mnt_s109_20_")
        self.addCleanup(tp_obj.cleanup)
        tp = Path(tp_obj.name)
        store_dir, txn_dir, lock_dir, scratch, bin_spy = tp / "store", tp / "txn", tp / "lock", tp / "scratch", tp / "spy"
        for d in (store_dir, txn_dir, lock_dir, scratch, bin_spy):
            d.mkdir(mode=0o700)

        def mk_node(nid: int) -> str:
            return json.dumps({
                "_id": str(nid), "type": "4", "name": f"node{nid}", "server": f"srv{nid}.invalid",
                "port": "443", "_identity": f"A:u{nid}", "_source": "A",
            }, separators=(",", ":"))

        kv = {
            "fss_data_schema": "2", "ss_basic_mode": "7", "ss_basic_dns_plan": "1",
            "ss_basic_proxy_ipv6": "1", "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_dialer_node": "",
            "ss_basic_block_webrtc": "1", "ss_basic_block_webrtc_action": "proxy", "ss_basic_block_webrtc_node": "",
            "fss_node_current": "2", "fss_node_failover_backup": "8", "fss_node_order": "2,8,41", "fss_node_next_id": "42",
            "fss_node_2": mk_node(2), "fss_node_8": mk_node(8), "fss_node_41": mk_node(41),
        }
        store_doc = {
            "schema": 2, "snapshotId": "R12", "savedRevision": 12, "loadedRevision": 12,
            "epoch": copy.deepcopy(H.EPOCH), "kv": kv, "loadedKv": copy.deepcopy(kv),
        }
        store_path = store_dir / "store.json"
        store_path.write_text(json.dumps(store_doc), encoding="utf-8")
        store_path.chmod(0o600)
        rows4 = [
            {"id": "rtc", "family": "4", "domains": ["rtc.invalid"], "action": "proxy", "binding": "follow", "follow": True, "front": "NONE"},
            {"id": "fixed_video", "family": "4", "domains": ["video.invalid"], "action": "proxy", "target_node_id": "2", "front": "NONE"},
            {"id": "def", "family": "4", "domains": ["default.invalid"], "action": "proxy", "target_node_id": "2", "front": "NONE"},
        ]
        rows6 = [
            {"id": "v6_video", "family": "6", "domains": ["video6.invalid"], "action": "proxy", "target_node_id": "41", "front": "NONE"},
        ]
        lt = {"tableId": "T12", "entry6": True, "order4": ["rtc", "fixed_video", "def"], "order6": ["v6_video"], "rows": rows4 + rows6}
        ct = copy.deepcopy(lt)
        ct["tableId"] = "T13"
        scope_doc = {
            "runner": "hot", "capabilities": {"liveListQueryable": True},
            "loadedTable": lt, "candidateTable": ct,
            "dnsRecords": {"srv2.invalid": {"a": ["203.0.113.2"]}, "srv8.invalid": {"a": ["203.0.113.8"]}, "srv41.invalid": {"a": ["203.0.113.41"]}},
        }
        scope_path = store_dir / "scope-state.json"
        grant_path = store_dir / "grant.json"
        grant_path.write_text(json.dumps({"scope": "shunt.apply", "grantId": "G1"}), encoding="utf-8")
        grant_path.chmod(0o600)
        op_file = tp / "operator.json"
        op_file.write_text(json.dumps({"operatorId": "browser-A"}), encoding="utf-8")
        op_file.chmod(0o600)
        spy_log = tp / "spies.log"
        spy_log.write_text("", encoding="utf-8")
        for name in ("dbus", "dummy_script.sh", "service", "rc_service", "systemctl", "crontab", "cru", "node-tool", "logger"):
            sh = bin_spy / name
            sh.write_text(f'#!/bin/sh\necho "{name}" >> "{spy_log}"\nexit 0\n', encoding="utf-8")
            sh.chmod(0o755)
        base_env = os.environ.copy()
        path_parts = [str(bin_spy)]
        if self.use_applets:
            app_dir = tp / "applets"
            app_dir.mkdir(mode=0o700)
            listed = set(subprocess.run([self.busybox, "--list"], capture_output=True, text=True, check=True).stdout.split())
            for ap in ("sha256sum", "awk", "mktemp", "cat", "chmod", "rm", "mkdir", "cp", "mv", "ln", "rmdir", "stat", "sync", "flock", "sleep", "head", "tail", "wc", "grep", "sort", "cut", "tr", "date"):
                if ap in listed:
                    (app_dir / ap).symlink_to(self.busybox)
            path_parts.append(str(app_dir))
        path_parts.append(base_env.get("PATH", "/usr/bin:/bin"))
        base_env.update({
            "PATH": ":".join(path_parts), "LC_ALL": "C", "TMPDIR": str(scratch),
            "FSS4_JQ_BIN": self.jq_bin, "FSS4_MOCK_STORE_FILE": str(store_path),
            "FSS4_MOCK_SCOPE_STATE_FILE": str(scope_path), "FSS4_TXN_DIR": str(txn_dir),
            "FSS4_LOCK_FILE": str(lock_dir / "fss4.writer"), "FSS4_OPERATOR_FILE": str(op_file),
            "FSS4_GRANT_FILE": str(grant_path), "FSS4_PREVIEW_NOW_EPOCH": "1790000000",
            "FSS4_CHANGE_SH": str(CHANGE_SH), "FSS4_EXEC_SH": str(EXEC_SH),
            "FSS4_TXN_SH": str(TXN_SH), "FSS4_SHUNT_SH": str(SHUNT_SH),
            "FSS4_TEST_MODE": "1", "FSS4_LEGACY_LOCK_FILES": "",
        })
        base_env.pop("FSS4_FAULT", None)

        boot_scope = copy.deepcopy(scope_doc)
        boot_scope["candidateTable"] = copy.deepcopy(lt)
        b_st, b_ss, b_chg, b_work, b_out = tp / "b.st.json", tp / "b.ss.json", tp / "b.chg.json", tp / "b.work", tp / "b.out.json"
        b_st.write_text(json.dumps(store_doc), encoding="utf-8")
        b_ss.write_text(json.dumps(boot_scope), encoding="utf-8")
        b_chg.write_text("[]", encoding="utf-8")
        br = subprocess.run(
            prefix + ["-c", '. "$1"; fss4_shunt_build_model "$2" "$3" "$4" "$5" "$6"',
                      "sh", str(SHUNT_SH), str(b_st), str(b_ss), str(b_chg), str(b_work), str(b_out)],
            capture_output=True, env=base_env, timeout=60,
        )
        self.assertEqual(br.returncode, 0, br.stderr.decode("utf-8", "replace"))
        d0 = json.loads(b_out.read_text(encoding="utf-8"))["desired"]
        obs = copy.deepcopy(d0["outbounds"])
        for ob in obs.values():
            ob.setdefault("disk", True)
            ob.setdefault("marker", True)
            ob.setdefault("bypass", True)
        scope_doc["runtime"] = {
            "loadedRevision": 12, "runEpoch": 7, "bootId": "B1", "wanEpoch": 4,
            "outbounds": obs, "liveTags": copy.deepcopy(d0["liveTags"]), "labels": copy.deepcopy(d0["liveTags"]),
            "routes4": copy.deepcopy(d0["routes4"]), "routes6": copy.deepcopy(d0["routes6"]), "routes": copy.deepcopy(d0["routes"]),
            "helpers": copy.deepcopy(d0["helpers"]), "exceptions": copy.deepcopy(d0["exceptions"]), "tables": copy.deepcopy(d0["tables"]),
            "listeners": copy.deepcopy(d0["listeners"]),
            "process": {"alive": True, "port": d0["listeners"]["port"], "tcp": d0["listeners"]["tcp"], "udp": d0["listeners"]["udp"], "pid": 4242, "helperAlive": True},
            "guard": copy.deepcopy(d0["guard"]), "fingerprints": {}, "extraRefs": {}, "retiredOutbounds": [], "retiredHelpers": [], "cleanedDisk": [],
        }
        scope_path.write_text(json.dumps(scope_doc), encoding="utf-8")
        scope_path.chmod(0o600)
        reg = subprocess.run(prefix + ["-c", '. "$1"; . "$2"; fss4_shunt_register "$3"', "sh", str(EXEC_SH), str(SHUNT_SH), str(SHUNT_SH)],
                             capture_output=True, env=base_env, timeout=60)
        self.assertEqual(reg.returncode, 0, reg.stderr.decode("utf-8", "replace"))

        # Generate strict #107 v1 change.preview request directly from Shell health.handoff pure model.
        hl_in = json.dumps({"req": H.handoff_data()["data"], "ctx": H.handoff_ctx()}).encode("utf-8")
        r_hl = subprocess.run(
            prefix + ["-c", '. "$1"; shift; fss4_health_pure "$@"', "sh", str(H.HEALTH_SH), "hl_handoff(.)"],
            input=hl_in, capture_output=True, env=base_env, timeout=60,
        )
        self.assertEqual(r_hl.returncode, 0, r_hl.stderr.decode("utf-8", "replace"))
        hl_out = json.loads(r_hl.stdout.decode("utf-8"))
        self.assertNotIn("fault", hl_out, hl_out)
        preview_req = hl_out["previewRequest"]

        pv = subprocess.run(prefix + [str(TXN_SH), "change.preview"], input=json.dumps(preview_req).encode(), capture_output=True, env=base_env, timeout=60)
        self.assertEqual(pv.returncode, 0, pv.stderr.decode("utf-8", "replace"))
        plan = json.loads(pv.stdout.decode("utf-8"))["data"]
        rid = "U_S109_20_CUT"
        cf_env = dict(base_env, FSS4_FAULT="reply")
        cf = subprocess.run(
            prefix + [str(TXN_SH), "change.confirm"],
            input=json.dumps({"v": 1, "method": "change.confirm", "kind": "request", "data": {"planId": plan["planId"], "requestId": rid, "inputDigest": plan["inputDigest"]}}).encode(),
            capture_output=True, env=cf_env, timeout=60,
        )
        self.assertEqual(cf.stdout.decode("utf-8").strip(), "", "reply-lost cut simulates WS drop after commit")
        store_before_q = store_path.read_bytes()
        tree_before_q = tree_bytes(txn_dir)

        res = self.run_adapter_query(
            prefix, base_env, rid,
            {"object": "S109-20 故障切换 health.handoff -> shunt.apply", "initiatedBy": "断线后原号查单"},
            [CUSTOM_SECRET_FOR_TEST],
        )
        self.assertEqual(res["wireMethods"], ["change.query", "change.query"])
        self.assertEqual(res["stats"]["confirms"], 0)
        tv = self.assert_view_clean(res, "loaded", 13)
        self.assertEqual(tv["savedRevision"], 13)
        self.assertEqual(store_path.read_bytes(), store_before_q)
        self.assertEqual(tree_bytes(txn_dir), tree_before_q)
        self.assertEqual(spy_log.read_text(encoding="utf-8"), "")

        # AC #10: simulate reboot (bootId + runEpoch change on store) -> original-ID query yields unknown + reconcile!
        st_re = json.loads(store_path.read_text(encoding="utf-8"))
        st_re["epoch"]["bootId"] = "B2-POST-REBOOT"
        st_re["epoch"]["runEpoch"] = 99
        store_path.write_text(json.dumps(st_re), encoding="utf-8")
        store_after_reboot = store_path.read_bytes()
        res_re = self.run_adapter_query(prefix, base_env, rid, {"object": "重启后原号查单"}, [CUSTOM_SECRET_FOR_TEST])
        self.assertEqual(res_re["wireMethods"], ["change.query", "change.query"])
        tv_re = self.assert_view_clean(res_re, "unknown", None)
        self.assertEqual(tv_re["nextAction"], "reconcile")
        self.assertEqual(store_path.read_bytes(), store_after_reboot)
        self.assertEqual(spy_log.read_text(encoding="utf-8"), "")

    def test_11_resource_running_evidence_and_batch_matrix(self) -> None:
        script = r"""
const M = require(process.argv[1]);
const base = {
    chnroute: {localVersion: 'v-old', localDigest: 'd-old', loadedVersion: 'v-old', loadedDigest: 'd-old'},
    gfwlist: {localVersion: 'g-old', localDigest: 'dg-old', loadedVersion: 'g-old', loadedDigest: 'dg-old'},
};
const file = {fileVersion: 'v-new', fileDigest: 'd-new'};
function run(o) { return M.applyResourceUpdateOutcome(base, Object.assign({resourceKey: 'chnroute'}, file, o)); }
const out = {
    restartOnly: run({restartOk: true}),
    verifiedNoDigest: run({restartOk: true, runningVerified: true, runningVersion: 'v-new'}),
    digestMismatch: run({restartOk: true, runningVerified: true, runningVersion: 'v-new', runningDigest: 'd-wrong'}),
    versionMismatch: run({restartOk: true, runningVerified: true, runningVersion: 'v-other', runningDigest: 'd-new'}),
    match: run({restartOk: true, runningVerified: true, runningVersion: 'v-new', runningDigest: 'd-new'}),
    restartFail: run({restartOk: false}),
    atomicFail: M.applyBatchResourceUpdateOutcome(base, {
        batchMode: 'base_rules_atomic',
        items: [
            {resourceKey: 'gfwlist', fileUpdated: true, restartOk: true, runningVerified: true, fileVersion: 'g-new', fileDigest: 'dg-new', runningVersion: 'g-new', runningDigest: 'dg-new'},
            {resourceKey: 'chnroute', ok: false, fileUpdated: true, restartOk: false, fileVersion: 'v-new', fileDigest: 'd-new'},
        ],
    }),
    multiPartial: M.applyBatchResourceUpdateOutcome(base, {
        batchMode: 'multi_task',
        items: [
            {resourceKey: 'gfwlist', fileUpdated: true, restartOk: true, runningVerified: true, fileVersion: 'g-new', fileDigest: 'dg-new', runningVersion: 'g-new', runningDigest: 'dg-new'},
            {resourceKey: 'chnroute', ok: false, fileUpdated: false, restartOk: false, failedSteps: ['restart']},
        ],
    }),
};
process.stdout.write(JSON.stringify(out));
"""
        out = self.run_node_json(script, {})
        self.assertFalse(out["restartOnly"]["loadedAdvanced"])
        self.assertEqual(out["restartOnly"]["row"]["status"], "pending_verify")
        self.assertFalse(out["verifiedNoDigest"]["loadedAdvanced"])
        self.assertEqual(out["digestMismatch"]["row"]["status"], "old_running")
        self.assertEqual(out["digestMismatch"]["row"]["loadedDigest"], "d-wrong")
        self.assertTrue(out["match"]["loadedAdvanced"])
        self.assertEqual(out["restartFail"]["row"]["status"], "restart_failed")
        self.assertTrue(out["atomicFail"]["atomicRollback"])
        self.assertEqual(out["atomicFail"]["loadedAdvancedKeys"], [])
        self.assertTrue(out["multiPartial"]["partialSuccess"])
        self.assertEqual(out["multiPartial"]["succeededKeys"], ["gfwlist"])
        self.assertEqual(out["multiPartial"]["failedKeys"], ["chnroute"])
        self.assertEqual(out["multiPartial"]["perItemRetry"]["chnroute"]["downloads"], [])


if __name__ == "__main__":
    unittest.main()

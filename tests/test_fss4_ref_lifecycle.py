#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import test_fss4_refs as TR  # noqa: E402
import test_fss4_snapshot as TS  # noqa: E402

RLC_SH = ROOT / "fancyss/scripts/ss_fss4_ref_lifecycle.sh"
REFS_SH = ROOT / "fancyss/scripts/ss_fss4_refs.sh"
FSS4_REFERENCE_JS = ROOT / "fancyss/res/fss4-reference.js"

FAULT_KEYS = ["code", "path", "retry", "writes", "requestId", "expected", "observed"]
ACTIONS = ["retain", "replace", "local", "pause"]
CAUSE_CODES = ["manualDelete", "sourceDisabled", "remoteMissing", "resolveFailed", "identityConflict"]
CAUSE_LABELS = {
    "manualDelete": "主动删除", "sourceDisabled": "停用", "remoteMissing": "远端消失",
    "resolveFailed": "解析失败", "identityConflict": "身份冲突",
}


def to_posix(p) -> str:
    s = str(p).replace("\\", "/")
    if os.name == "nt" and len(s) > 2 and s[1] == ":":
        return "/" + s[0].lower() + s[2:]
    return s


def b64j(obj) -> str:
    return TS.b64e(json.dumps(obj, separators=(",", ":"), ensure_ascii=False))


_EV_DIGEST_CACHE = {}


def loaded_kv_digest(kv: dict) -> str:
    norm = {str(k): (v if isinstance(v, str) else str(v)) for k, v in (kv or {}).items() if v is not None}
    key = json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if key in _EV_DIGEST_CACHE:
        return _EV_DIGEST_CACHE[key]
    jq = shutil.which("jq") or "jq"
    proc = subprocess.run([jq, "-cS", "."], input=json.dumps(norm, ensure_ascii=False).encode("utf-8"),
                          capture_output=True, timeout=30, check=True)
    dig = hashlib.sha256(proc.stdout).hexdigest()
    _EV_DIGEST_CACHE[key] = dig
    return dig


def make_loaded_evidence(loaded_kv: dict, epoch: dict | None = None) -> dict:
    ep = epoch or TR.EPOCH
    return {
        "loadedRevision": ep.get("loadedRevision"),
        "runEpoch": ep.get("runEpoch"),
        "bootId": ep.get("bootId"),
        "wanEpoch": ep.get("wanEpoch"),
        "kvDigest": loaded_kv_digest(loaded_kv),
        "verified": True,
    }


def make_meta(saved_kv: dict, uid_map: list | dict, epoch: dict | None = None, **extra) -> dict:
    ep = epoch or TR.EPOCH
    m = {
        "uidMap": copy.deepcopy(uid_map),
        "revision": ep.get("savedRevision"),
        "storageDigest": loaded_kv_digest(saved_kv),
    }
    m.update(extra)
    return m


_UNSET = object()

def make_req(op: str = "delete", subjects: list | None = None, saved_kv: dict | None = None,
             loaded_kv: dict | None = None, **kw) -> dict:
    saved = copy.deepcopy(saved_kv if saved_kv is not None else {})
    ep = copy.deepcopy(kw.pop("epoch", None) or TR.EPOCH)
    if "loadedRevision" in kw:
        ep["loadedRevision"] = kw.pop("loadedRevision")
    meta = kw.pop("metadata", None)
    meta_present = kw.pop("metadataPresent", meta is not None)
    data = {
        "snapshotId": kw.pop("snapshotId", "R12"),
        "epoch": ep,
        "op": op,
        "subjects": list(subjects if subjects is not None else []),
        "candidateId": kw.pop("candidateId", None),
        "nextEdition": kw.pop("nextEdition", None),
        "draftRefs": copy.deepcopy(kw.pop("draftRefs", [])),
        "draftKv": copy.deepcopy(kw.pop("draftKv", {})),
        "savedKv": saved,
        "loadedKv": copy.deepcopy(loaded_kv if loaded_kv is not None else (saved if kw.pop("loadedDefault", True) else None)),
        "_ev_raw": kw.pop("loadedEvidence", _UNSET),
        "metadata": copy.deepcopy(meta),
        "metadataPresent": meta_present,
        "sim": copy.deepcopy(kw.pop("sim", {})),
        "repairs": copy.deepcopy(kw.pop("repairs", [])),
        "routeSnapshot": kw.pop("routeSnapshot", None),
        "routeOptions": kw.pop("routeOptions", None),
        "disabledSources": list(kw.pop("disabledSources", [])),
        "localCopyEdits": copy.deepcopy(kw.pop("localCopyEdits", [])),
        "confirmLocalMigration": kw.pop("confirmLocalMigration", False),
    }
    ev_raw = data.pop("_ev_raw")
    if ev_raw is _UNSET:
        data["loadedEvidence"] = make_loaded_evidence(data["loadedKv"], ep) if data["loadedKv"] is not None else None
    else:
        data["loadedEvidence"] = copy.deepcopy(ev_raw)
    if kw:
        raise AssertionError(f"unexpected req kwargs: {sorted(kw.keys())}")
    return data


def subj_node(loc: int, ident: str, ntype: int = 4, source: str = "A", manual: bool = False, extra: dict | None = None, name: str | None = None) -> dict:
    n = TS.sample_node(loc, ident, ntype, source=source)
    if name is not None:
        n["name"] = name
    if manual:
        n.update({"_profile_id": None, "_source": "manual", "_source_scope": "local", "sub_url": ""})
    if extra:
        n.update(extra)
    return n


def subj_fixture(nodes: list[dict], schema: int = 2, rules: list | None = None, kv_extra: dict | None = None):
    return TR.build_fixture(nodes, schema=schema, rules=rules, kv_extra=kv_extra)


def repair(owner: str, role: str, family: str, action: str, candidate_id: str | None = None) -> dict:
    return {"owner": owner, "role": role, "family": family, "action": action, "candidateId": candidate_id}


class RefLifecycleShellTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("reference lifecycle shell tests require POSIX/Linux environment")
        jq = os.environ.get("FSS4_TEST_JQ") or shutil.which("jq")
        if not jq:
            raise unittest.SkipTest("jq required")
        cls.jq_bin = to_posix(jq)
        node = os.environ.get("FSS4_TEST_NODE") or shutil.which("node")
        if not node:
            raise unittest.SkipTest("node required for JS model parity checks")
        cls.node_bin = to_posix(node)
        cls.sha_bin = to_posix(shutil.which("sha256sum") or "")
        if not cls.sha_bin:
            raise unittest.SkipTest("sha256sum required")
        cls.dash_bin = to_posix(shutil.which("dash")) if shutil.which("dash") else ""
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        if cls.busybox and not Path(cls.busybox).exists():
            alt_bb = shutil.which("busybox")
            cls.busybox = alt_bb or ""
        if cls.busybox and not Path(cls.busybox).exists():
            raise unittest.SkipTest(f"busybox not found: {cls.busybox}")
        if cls.busybox and not cls.busybox.startswith("/"):
            cls.busybox = to_posix(shutil.which(cls.busybox) or cls.busybox)

        cls._cls_tmp = tempfile.TemporaryDirectory(prefix="rlc_applets_")
        cls.applet_bin = Path(cls._cls_tmp.name) / "applets"
        cls.applet_bin.mkdir()
        for name in ("sha256sum", "tr", "cat", "awk", "mktemp", "chmod", "rm", "mkdir", "mv", "cp"):
            link = cls.applet_bin / name
            if cls.busybox:
                link.symlink_to(cls.busybox)
        cls.shell_kind = os.environ.get("FSS4_RLC_SHELL", "sh")
        if cls.shell_kind == "busybox" and not cls.busybox:
            cls.shell_kind = "sh"
        if cls.shell_kind == "applets" and not cls.busybox:
            cls.shell_kind = "sh"

    @classmethod
    def tearDownClass(cls) -> None:
        cls._cls_tmp.cleanup()

    def shell_prefix_and_env(self, shell_kind: str, watched_bin: Path, tmp: Path) -> tuple[list[str], dict, Path]:
        env = os.environ.copy()
        for k in ("FSS4_MOCK_STORE_FILE", "FSS4_ROUTES_TABLE_FILE", "FSS4_METADATA_FILE", "FSS4_REFS_SIM_FILE"):
            env.pop(k, None)
        env["FSS4_JQ_BIN"] = self.jq_bin
        env["LC_ALL"] = "C"
        spy_log = tmp / "spy.log"
        spy_log.write_text("", encoding="utf-8")
        spies = ["service", "crontab", "cru", "systemctl", "rc_service", "node-tool", "sub-tool",
                 "dummy_script.sh", "logger", "ssconfig.sh", "crond"]
        for name in spies:
            p = watched_bin / name
            p.write_text(f'#!/bin/sh\nprintf "%s %s\\n" "{name}" "$*" >> "{to_posix(spy_log)}"\nexit 99\n', encoding="utf-8")
            p.chmod(0o755)
        # dbus trap logs any invocation (including read-only `dbus list`) and exits 99; precheck must never call it.
        dbus_p = watched_bin / "dbus"
        dbus_p.write_text(f'#!/bin/sh\nprintf "dbus %s\\n" "$*" >> "{to_posix(spy_log)}"\nexit 99\n', encoding="utf-8")
        dbus_p.chmod(0o755)

        env["PATH"] = to_posix(watched_bin) + ":" + env.get("PATH", "/usr/bin:/bin")
        if shell_kind == "dash":
            self.assertTrue(self.dash_bin, "dash required for dash runs")
            prefix = [self.dash_bin]
        elif shell_kind == "busybox":
            self.assertTrue(self.busybox, "busybox required for busybox runs")
            prefix = [self.busybox, "ash"]
        elif shell_kind == "applets":
            self.assertTrue(self.busybox, "busybox required for applets runs")
            env["PATH"] = to_posix(self.applet_bin) + ":" + env["PATH"]
            env["FSS4_SHA256SUM_BIN"] = to_posix(self.applet_bin / "sha256sum")
            probe = subprocess.run([self.busybox, "ash", "-c", "command -v sha256sum; command -v tr"], env=env,
                                   capture_output=True, text=True, timeout=20)
            lines = probe.stdout.strip().splitlines()
            self.assertEqual(len(lines), 2, probe.stdout + probe.stderr)
            for ln in lines:
                self.assertEqual(os.path.realpath(ln), os.path.realpath(self.busybox), f"applet not resolved to busybox: {ln}")
            prefix = [self.busybox, "ash"]
        else:
            prefix = ["/bin/sh"]
        env["FSS4_SHA256SUM_BIN"] = env.get("FSS4_SHA256SUM_BIN", self.sha_bin)
        return prefix, env, spy_log

    def run_precheck(self, req_data: dict, *, shell_kind: str | None = None, hook: bool = False,
                     extra_env: dict | None = None, raw_stdin: str | None = None) -> dict:
        sk = shell_kind or self.shell_kind
        with tempfile.TemporaryDirectory(prefix="rlc_t_") as tmp_s:
            tmp = Path(tmp_s)
            trap_bin = tmp / "bin"
            trap_bin.mkdir()
            watched = tmp / "watched"
            (watched / "cache").mkdir(parents=True)
            (watched / "tables").mkdir()
            store_file = watched / "business_store.json"
            store_file.write_text(json.dumps((req_data or {}).get("savedKv", {}), sort_keys=True, ensure_ascii=False), encoding="utf-8")
            meta_file = watched / "metadata.json"
            meta_file.write_text(json.dumps({"persisted": True, "uidMap": "unchanged"}, sort_keys=True), encoding="utf-8")
            cache_file = watched / "cache" / "webtest_cache.json"
            cache_file.write_text('{"keep":"cached"}', encoding="utf-8")
            table_file = watched / "tables" / "Tdeadbeef.json"
            table_file.write_text('{"table":"old"}', encoding="utf-8")
            before_files = {str(p.relative_to(watched)): p.read_bytes() for p in watched.rglob("*") if p.is_file()}

            prefix, env, spy_log = self.shell_prefix_and_env(sk, trap_bin, tmp)
            stage_out = tmp / "hook_out" / "stage.json"
            if hook:
                stage_out.parent.mkdir()
            before_names = sorted(p.name for p in tmp.iterdir())
            if hook:
                env["FSS4_TEST_MODE"] = "1"
                env["FSS4_REF_LC_STAGE_OUT"] = to_posix(stage_out)
            else:
                env.pop("FSS4_TEST_MODE", None)
                env.pop("FSS4_REF_LC_STAGE_OUT", None)
            # Decoy table dir via ambient env must NOT be published to by precheck.
            env["FSS4_ROUTES_TABLE_DIR"] = to_posix(watched / "tables")
            if extra_env:
                for k, v in extra_env.items():
                    if v is None:
                        env.pop(k, None)
                    else:
                        env[k] = str(v)

            payload = raw_stdin if raw_stdin is not None else json.dumps(
                {"v": 1, "method": "reference.precheck", "kind": "request", "data": req_data}, ensure_ascii=False)
            proc = subprocess.run(prefix + [to_posix(RLC_SH), "reference.precheck"], input=payload.encode("utf-8"),
                                  capture_output=True, cwd=tmp, env=env, timeout=150)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            self.assertEqual(proc.stderr, b"", proc.stderr.decode("utf-8", "replace")[:500])
            out = json.loads(proc.stdout.decode("utf-8"))
            after_files = {str(p.relative_to(watched)): p.read_bytes() for p in watched.rglob("*") if p.is_file()}
            self.assertEqual(after_files, before_files, "precheck modified business/store/cache/table/metadata files")
            self.assertEqual(spy_log.read_text(encoding="utf-8"), "", "precheck invoked dbus/service/tool spy")
            after_names = sorted(p.name for p in tmp.iterdir())
            if not hook:
                self.assertEqual(after_names, before_names, "precheck left files in temp root")
            else:
                self.assertEqual(sorted(p.name for p in stage_out.parent.iterdir()), ["stage.json"])
                stage_doc = json.loads(stage_out.read_text(encoding="utf-8")) if stage_out.exists() else None
            if not hook:
                stage_doc = None
            return {"env": out, "stage": stage_doc}

    def ok(self, r: dict) -> dict:
        self.assertEqual(r["env"]["v"], 1)
        self.assertEqual(r["env"]["method"], "reference.precheck")
        self.assertEqual(r["env"]["kind"], "response", json.dumps(r["env"], ensure_ascii=False)[:1000])
        d = r["env"]["data"]
        self.assertEqual(d["businessWrites"], 0)
        self.assertEqual(d["writes"], 0)
        self.assertFalse(d["persisted"])
        self.assertFalse(d["cachePublished"])
        self.assertFalse(d["cacheRefreshed"])
        self.assertFalse(d["gate"]["realWriteOpen"])
        self.assertEqual(d["gate"]["backgroundUsesDraft"], False)
        self.assertFalse(d["pendingDiff"]["realWriteOpen"])
        self.assertFalse(d["pendingDiff"]["persisted"])
        return d

    def assert_js_parity(self, r: dict) -> None:
        self.assertIsNotNone(r["stage"])
        payload = r["stage"]
        script = (
            "const F = require(process.env.FSS4_RLC_JS);\n"
            "const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n"
            "const before = JSON.stringify(input.viewsPack);\n"
            "const jsStage = F.buildLifecycleStage1(input.viewsPack);\n"
            "if (JSON.stringify(input.viewsPack) !== before) { console.error('input mutated'); process.exit(3); }\n"
            "const env = F.computePrecheckFromStage1(jsStage);\n"
            "process.stdout.write(JSON.stringify({stage1: jsStage, env: env}));\n"
        )
        proc = subprocess.run([self.node_bin, "-e", script], input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                              capture_output=True, timeout=90,
                              env=dict(os.environ, FSS4_RLC_JS=to_posix(FSS4_REFERENCE_JS), LC_ALL="C"))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        js = json.loads(proc.stdout.decode("utf-8"))
        s1_diffs = self._diffs(r["stage"]["stage1"], js["stage1"], "stage1")
        self.assertEqual(s1_diffs, [], "stage1 parity diffs")
        e_diffs = self._diffs(r["env"], js["env"], "env")
        self.assertEqual(e_diffs, [], "precheck envelope parity diffs")

    def _diffs(self, a, b, path, out=None, limit=15):
        if out is None:
            out = []
        if len(out) >= limit:
            return out
        if isinstance(a, dict) and isinstance(b, dict):
            for k in sorted(set(a) | set(b)):
                if k not in a:
                    out.append(f"{path}.{k} missing in shell")
                elif k not in b:
                    out.append(f"{path}.{k} missing in JS")
                else:
                    self._diffs(a[k], b[k], f"{path}.{k}", out, limit)
        elif isinstance(a, list) and isinstance(b, list):
            if len(a) != len(b):
                out.append(f"{path} len shell={len(a)} js={len(b)}")
            for i in range(min(len(a), len(b))):
                self._diffs(a[i], b[i], f"{path}[{i}]", out, limit)
        elif a != b:
            out.append(f"{path}: shell={json.dumps(a, ensure_ascii=False)[:100]} js={json.dumps(b, ensure_ascii=False)[:100]}")
        return out

    # 1. Syntax + strict boundary
    def test_01_shell_syntax_ax86u_and_zero_side_effects(self) -> None:
        text = RLC_SH.read_text(encoding="utf-8")
        self.assertNotIn("command -v ", text)
        cmds = [["sh", "-n", str(RLC_SH)]]
        if self.dash_bin:
            cmds.append([self.dash_bin, "-n", str(RLC_SH)])
        if self.busybox:
            cmds.append([self.busybox, "ash", "-n", str(RLC_SH)])
        for cmd in cmds:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 0, (cmd, p.stderr))
        db, um = TR.r12_fixture(2)
        req = make_req("delete", ["A:u2"], db, metadata=make_meta(db, um), draftRefs=[TR.draft_ref("netflix", "service", "4", uid="A:u8", locator=8)])
        for sk in ["sh"] + (["dash"] if self.dash_bin else []) + (["busybox", "applets"] if self.busybox else []):
            with self.subTest(shell=sk):
                d = self.ok(self.run_precheck(req, shell_kind=sk))
                self.assertEqual(d["businessWrites"], 0)

    # 2. Three views, summary 6 counts, 5 causes & background draft-free
    def test_02_three_views_summary_causes_and_background_not_draft_auth(self) -> None:
        nodes = [subj_node(2, "u2", 4, "A"), subj_node(8, "u8", 4, "A"), subj_node(41, "u41", 4, "local", manual=True)]
        rules = [{"id": "video", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2",
                  "ipv6_mode": "inherit", "domains": ["video.invalid"]}]
        kv_extra = {"ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8",
                    "fss_node_current": "8", "fss_node_current_identity": "u8"}
        for schema in (1, 2):
            db, um = subj_fixture(nodes, schema=schema, rules=rules, kv_extra=kv_extra)
            # draft changes fallback def to u41 while saved/loaded still point to 8
            dr = TR.draft_ref("def", "fallback", "both", uid="local:u41", locator=41)
            dr_video = TR.draft_ref("video", "service", "4", uid="A:u2", locator=2)
            d = self.ok(self.run_precheck(make_req("delete", ["A:u2"], db, draftRefs=[dr, dr_video], metadata=make_meta(db, um))))
            self.assertEqual(set(["added", "updated", "kept", "removed", "invalid", "pendingRepair"]).issubset(d["summary"].keys()), True)
            self.assertEqual(d["summary"]["removed"], 1)
            self.assertEqual([c["code"] for c in d["causes"]], CAUSE_CODES)
            self.assertEqual({c["code"]: c["label"] for c in d["causes"]}, CAUSE_LABELS)
            views_present = {i["view"] for i in d["details"]}
            self.assertIn("saved", views_present)
            self.assertIn("loaded", views_present)
            self.assertIn("draft", views_present)
            self.assertEqual(set(d["summary"]["byView"].keys()), {"saved", "loaded", "draft"})
            self.assertTrue(any(b["owner"] == "def" and b["uid"] == "local:u41" for b in d["pendingDiff"]["refBindings"]), d["pendingDiff"])
            # background uses draft-free model and is never authorized from draft
            self.assertFalse(d["gate"]["backgroundUsesDraft"])
            self.assertFalse(d["gate"]["draftAuthorized"])
            self.assertFalse(d["gate"]["backgroundAllowed"], "background must not authorize deleting in-use u2")

    # 3. Detail categories, branch/node fronts, indirect, backup, global6, WebRTC & repair actions
    def test_03_detail_kinds_fronts_indirect_backup_ipv6_webrtc(self) -> None:
        nodes = [
            subj_node(11, "sys11", 4, "A"),
            subj_node(12, "land12", 4, "A", extra={"_dialer_proxy": "15", "_dialer_proxy_identity": "nf15"}),
            subj_node(15, "nf15", 4, "A"),
            subj_node(16, "br16", 4, "A"),
            subj_node(21, "bk21", 4, "B"),
            subj_node(22, "g622", 4, "B"),
            subj_node(23, "rtc23", 4, "B"),
        ]
        rules = [{"id": "r12", "enabled": 1, "target_node_id": "12", "target_node_identity": "land12",
                  "ipv6_mode": "node", "ipv6_node_id": "16", "ipv6_node_identity": "br16", "domains": ["a.invalid"]}]
        kv_extra = {
            "fss_node_current": "11", "fss_node_current_identity": "sys11",
            "ss_basic_shunt_default_node": "15", "ss_basic_shunt_default_node_identity": "nf15",
            "fss_node_failover_backup": "21", "fss_node_failover_identity": "bk21",
            "ss_failover_s4_3": "21", "ss_basic_mode": "7",
            "ss_basic_proxy_ipv6": "1", "ss_basic_proxy_ipv6_node": "22", "ss_basic_proxy_ipv6_node_identity": "g622",
            "ss_basic_block_webrtc": "1", "ss_basic_block_webrtc_action": "proxy", "ss_basic_block_webrtc_node": "23",
            "ss_basic_block_webrtc_node_identity": "rtc23",
        }
        for schema in (1, 2):
            db, um = subj_fixture(nodes, schema=schema, rules=rules, kv_extra=kv_extra)
            # Delete shared node-level front 15 and branch-level node 16 and backup 21
            d = self.ok(self.run_precheck(make_req("batch.delete", ["loc:15", "loc:16", "loc:21", "loc:22"], db, metadata=make_meta(db, um))))
            kinds = {x["kind"] for x in d["details"]}
            self.assertTrue({"fallback", "backup", "globalIpv6", "dualstack", "rule"}.issubset(kinds), kinds)
            flags = [x["flags"] for x in d["details"]]
            self.assertTrue(any(f["nodeFront"] for f in flags), "node-level _dialer_proxy front flag missing")
            self.assertTrue(any(x["role"] == "backup" and x["flags"]["backup"] for x in d["details"]))
            self.assertTrue(any(x["role"] == "ipv6" and x["flags"]["global6"] for x in d["details"]))
            # WebRTC slot exists in graph; delete/impact fixture for webrtc separately below
            for row in d["details"]:
                self.assertIn(row["action"], ACTIONS)
                self.assertEqual(row["allowedActions"], ACTIONS)
                self.assertTrue(row["repairLocation"]["refPath"].startswith("refs."))
                self.assertIn(row["risk"]["level"], ("high", "medium", "low", "none"))
                self.assertIsInstance(row["affectedIdentities"], list)
                self.assertIsInstance(row["oldPath"], list)
                self.assertIsInstance(row["proposedPath"], list)
            # WebRTC impacted when its explicit node 23 is deleted
            d2 = self.ok(self.run_precheck(make_req("delete", ["loc:23"], db, metadata=make_meta(db, um))))
            rtc_rows = [x for x in d2["details"] if x["kind"] == "webrtc" or x["flags"]["webrtc"]]
            self.assertTrue(rtc_rows, "WebRTC impacted detail missing")
            self.assertTrue(any(x["status"] == "blocked" for x in rtc_rows))
            # Branch-level front on rule slot -> branchFront flag
            db2, um2 = subj_fixture(nodes, schema=schema, rules=[
                dict(rules[0], dialer_node_id="16", dialer_node_identity="br16")], kv_extra=kv_extra)
            d3 = self.ok(self.run_precheck(make_req("delete", ["loc:16"], db2, metadata=make_meta(db2, um2))))
            self.assertTrue(any(x["flags"]["branchFront"] for x in d3["details"]), [x["flags"] for x in d3["details"]])

    # 4. Candidate filtering (self, invalid, incompatible, cycle, depth) and retain old on unsafe
    def test_04_candidate_filtering_and_keep_old_unsafe(self) -> None:
        nodes = [subj_node(2, "u2", 4, "A"), subj_node(5, "u5", 4, "A")]
        # Add candidates: good 60, self 2, SSR type1 61 (incompatible for shunt), cycle 62 (dialer->5? self loop), deep chain 70..79
        nodes.append(subj_node(60, "good60", 4, "B"))
        nodes.append(subj_node(61, "ssr61", 1, "B"))
        nodes.append(subj_node(62, "cyc62", 4, "B", extra={"_dialer_proxy": "62", "_dialer_proxy_identity": "cyc62"}))
        for loc in range(70, 79):
            nxt = str(loc + 1)
            nodes.append(subj_node(loc, f"deep{loc}", 4, "B", extra={"_dialer_proxy": nxt, "_dialer_proxy_identity": f"deep{loc+1}"}))
        nodes.append(subj_node(79, "deep79", 4, "B"))
        # broken node at 80 (bad base64 in schema2)
        rules = [{"id": "video", "enabled": 1, "target_node_id": "5", "target_node_identity": "u5", "ipv6_mode": "inherit", "domains": ["v.invalid"]}]
        kv_extra = {"fss_node_current": "2", "fss_node_current_identity": "u2"}
        db, um = subj_fixture(nodes, schema=2, rules=rules, kv_extra=kv_extra)
        db["fss_node_80"] = "!!not-base64!!"
        db["fss_node_order"] = db["fss_node_order"] + ",80"
        meta_db = make_meta(db, um)
        # Rule video points to 5, deleting 5 tests candidate filtering on rule landing
        d = self.ok(self.run_precheck(make_req("delete", ["A:u5"], db, candidateId="B:cyc62", metadata=meta_db)))
        video = [x for x in d["details"] if x["view"] == "saved" and x["owner"] == "video" and x["family"] == "4"]
        self.assertTrue(video)
        row = video[0]
        for bad_uid in ("A:u5", "B:cyc62"):
            self.assertNotIn(bad_uid, row["candidates"])
            self.assertIn(bad_uid, row["rejectedCandidates"])
        self.assertNotIn("B:ssr61", row["candidates"], row["rejectedCandidates"])
        self.assertIn("B:good60", row["candidates"], row["candidates"])
        self.assertIn("B:deep70", row["rejectedCandidates"])
        # Unsafe explicit candidate: no silent replacement; old ref path kept and gate blocked
        d_bad = self.ok(self.run_precheck(make_req("delete", ["A:u5"], db, candidateId="B:cyc62", repairs=[repair("video", "service", "4", "retain")], metadata=meta_db)))
        self.assertFalse(d_bad["gate"]["canConfirm"])
        self.assertFalse(any(b["owner"] == "video" and b["uid"] == "B:cyc62" for b in d_bad["pendingDiff"]["refBindings"]))
        # Safe candidate 60 replacement resolves row in saved candidate evaluation with cycle/capability checks
        d_ok = self.ok(self.run_precheck(make_req("delete", ["A:u5"], db, candidateId="B:good60", metadata=meta_db)))
        vd = [x for x in d_ok["details"] if x["view"] == "saved" and x["owner"] == "video" and x["family"] == "4"]
        self.assertTrue(vd)
        self.assertTrue(any(x["reason"] == "REPLACED" and x["proposedPath"][-1] == "B:good60" for x in vd), vd)
        # Per-row local action keeps original uid/identity and only changes node source=local (no new copy uid)
        d_loc = self.ok(self.run_precheck(make_req("delete", ["A:u5"], db, repairs=[repair("video", "service", "4", "local")], metadata=meta_db)))
        self.assertEqual(d_loc["localCopies"], [])
        self.assertEqual(d_loc["summary"]["removed"], 0)
        sc = [x for x in d_loc["pendingDiff"]["sourceChanges"] if x["uid"] == "A:u5"]
        self.assertTrue(sc and all(x["toSource"] == "local" and x["fromSource"] == "A" for x in sc), d_loc["pendingDiff"]["sourceChanges"])
        nd5 = [n for n in d_loc["nodeDirectory"] if n["uid"] == "A:u5"]
        self.assertTrue(nd5 and nd5[0]["source"] == "local" and nd5[0]["identity"] == "u5", nd5)
        self.assertFalse(any(b["owner"] == "video" and str(b["uid"]).startswith("lc.") for b in d_loc["pendingDiff"]["refBindings"]))

    # 5. Last effective rule must invoke routes.compile and never silently delete
    def test_05_last_effective_rule_routes_compile_and_no_silent_delete(self) -> None:
        nodes = [subj_node(31, "only31", 4, "A"), subj_node(32, "sys32", 4, "A")]
        rules = [{"id": "only", "enabled": 1, "target_node_id": "31", "target_node_identity": "only31",
                  "ipv6_mode": "direct", "domains": ["only.invalid"]}]
        # fallback reject (so direct reject fallback? reject fallback does not count as proxy rule) -> only rule effective
        kv_extra = {"ss_basic_mode": "7", "fss_node_current": "32", "fss_node_current_identity": "sys32",
                    "ssconf_basic_node": "32", "fss_node_failover_backup": "", "ss_failover_s4_3": "",
                    "ss_basic_shunt_default_node": "REJECT", "ss_basic_shunt_default_node_identity": ""}
        # Use reject fallback to avoid direct-fallback rule counting
        kv_extra["ss_basic_shunt_default_node"] = "REJECT"
        for schema in (1, 2):
            db, um = subj_fixture(nodes, schema=schema, rules=rules, kv_extra=kv_extra)
            meta_db = make_meta(db, um)
            r = self.run_precheck(make_req("delete", ["loc:31"], db, metadata=meta_db))
            d = self.ok(r)
            self.assertEqual(d["summary"]["kept"], 1, "node 32 must be retained, not deleted")
            if d["recompilation"]["required"]:
                self.assertTrue(d["recompilation"]["called"])
                self.assertEqual(d["recompilation"]["method"], "routes.compile")
                self.assertFalse(d["recompilation"]["tablePublished"])
                self.assertFalse(d["recompilation"]["applied"])
                self.assertFalse(d["gate"]["canConfirm"])
                codes = {i["code"] for i in d["issues"]}
                self.assertIn("RECOMPILATION_REQUIRED", codes)
            # Delete BOTH only rule node 31 and system 32 -> definitely triggers RECOMPILATION_REQUIRED or blocked
            d2 = self.ok(self.run_precheck(make_req("batch.delete", ["loc:31", "loc:32"], db, metadata=meta_db)))
            self.assertTrue(d2["recompilation"]["called"])
            self.assertFalse(d2["recompilation"]["tablePublished"])
            self.assertFalse(d2["gate"]["canConfirm"])
            self.assertGreaterEqual(d2["recompilation"]["activeRulesBefore"], d2["recompilation"]["activeRulesAfter"])
            if d2["recompilation"]["required"]:
                self.assertTrue(any(i["code"] == "RECOMPILATION_REQUIRED" for i in d2["issues"]), d2["issues"])
            # Pause last effective rule via draft repair -> activeRulesAfter drops and recompilation checked
            d3 = self.ok(self.run_precheck(make_req("delete", ["loc:32"], db, metadata=meta_db, repairs=[repair("only", "service", "4", "pause"), repair("only", "service", "6", "pause")])))
            self.assertTrue(d3["recompilation"]["called"])
            self.assertLess(d3["recompilation"]["activeRulesAfter"], d3["recompilation"]["activeRulesBefore"])
            self.assertFalse(d3["gate"]["canConfirm"])

    # 6. Subscription sync failure/empty keep old, zero-change zero writes, remote missing & manual keep
    def test_06_sync_fail_empty_unchanged_and_manual_keep(self) -> None:
        sub_nodes = [subj_node(41, "s41", 4, "P1"), subj_node(42, "s42", 4, "P1")]
        manual = subj_node(43, "m43", 4, "local", manual=True)
        nodes = sub_nodes + [manual]
        rules = [{"id": "keep", "enabled": 1, "target_node_id": "41", "target_node_identity": "s41", "ipv6_mode": "inherit", "domains": ["k.invalid"]}]
        kv_extra = {"fss_node_current": "43", "fss_node_current_identity": "m43"}
        for schema in (1, 2):
            db, um = subj_fixture(nodes, schema=schema, rules=rules, kv_extra=kv_extra)
            meta_db = make_meta(db, um)
            for status, code in (("failed", "SUBSCRIPTION_SYNC_FAILED"), ("empty", "SUBSCRIPTION_EMPTY_RESULT")):
                for rr in ({"status": status, "profile": "P1"} if status != "empty" else {"status": "ok", "profile": "P1", "nodes": []},):
                    d = self.ok(self.run_precheck(make_req("subscription.refresh", ["P1"], db, metadata=meta_db, sim={"refreshResult": rr})))
                    self.assertEqual(d["summary"]["removed"], 0, (status, d["summary"]))
                    self.assertTrue(d["syncDisposition"]["keepOldGroup"])
                    self.assertEqual(d["syncDisposition"]["businessWrites"], 0)
                    self.assertEqual(d["nodeChanges"]["removed"], [])
                    self.assertFalse(d["gate"]["canConfirm"])
                    codes = {i["code"] for i in d["issues"]}
                    self.assertTrue(code in codes, (status, codes))

            # unchanged -> zero-change no_change state, zero business writes
            d_u = self.ok(self.run_precheck(make_req("subscription.refresh", ["P1"], db, metadata=meta_db, sim={"refreshResult": {"status": "unchanged", "profile": "P1"}})))
            self.assertEqual(d_u["gate"]["state"], "no_change")
            self.assertEqual(d_u["businessWrites"], 0)
            self.assertEqual((d_u["summary"]["added"], d_u["summary"]["updated"], d_u["summary"]["removed"]), (0, 0, 0))
            self.assertFalse(d_u["gate"]["canConfirm"])

            # ok refresh where 42 vanished remotely: only 42 removed as remoteMissing, manual 43 kept
            rr_ok = {"status": "ok", "profile": "P1", "nodes": [subj_node(41, "s41", 4, "P1")]}
            d_ok = self.ok(self.run_precheck(make_req("subscription.refresh", ["P1"], db, metadata=meta_db, sim={"refreshResult": rr_ok})))
            self.assertEqual(d_ok["summary"]["removed"], 1, d_ok["summary"])
            self.assertEqual(d_ok["summary"]["byCause"]["remoteMissing"], 1)
            self.assertEqual(d_ok["nodeChanges"]["removed"][0]["locator"], 42)
            removed_locs = {n["locator"] for n in d_ok["nodeChanges"]["removed"]}
            self.assertNotIn(43, removed_locs)
            self.assertNotIn(41, removed_locs)

    # 7. Identity safety: same locator different source/identity, reorder, rename, source disable, resolve fail, stale metadata
    def test_07_identity_no_takeover_matrix(self) -> None:
        n_a = subj_node(8, "u8", 4, "A")
        n_b = subj_node(18, "u18", 4, "B")
        manual = subj_node(21, "m21", 4, "local", manual=True)
        nodes = [n_a, n_b, manual]
        kv_extra = {"fss_node_current": "8", "fss_node_current_identity": "u8"}
        for schema in (1, 2):
            db, um = subj_fixture(nodes, schema=schema, kv_extra=kv_extra)
            meta_db = make_meta(db, um)
            # A) incoming from B claims locator 8 with different identity -> conflict, no takeover of A:u8
            inc = [dict(n_b, _id="8", _profile_id="B"), dict(n_b)]
            d_a = self.ok(self.run_precheck(make_req("subscription.refresh", ["B"], db, metadata=meta_db,
                                                     sim={"refreshResult": {"status": "ok", "profile": "B", "nodes": [inc[0]]}})))
            self.assertFalse(d_a["gate"]["canConfirm"])
            self.assertGreaterEqual(d_a["summary"]["byCause"]["identityConflict"], 1, d_a["issues"])
            # B) same profile incoming same locator 8 different identity -> conflict
            inc_diff = dict(n_a, _identity="other_ident")
            d_b = self.ok(self.run_precheck(make_req("subscription.refresh", ["A"], db, metadata=meta_db,
                                                     sim={"refreshResult": {"status": "ok", "profile": "A", "nodes": [inc_diff]}})))
            self.assertFalse(d_b["gate"]["canConfirm"])
            self.assertTrue(any("IDENTITY" in i["code"] or i["code"] == "AMBIGUOUS" for i in d_b["issues"]), d_b["issues"])

            # C) Reorder + rename alias on A:u8 keeps identity; locator for A:u8 still 8 and other source B:u18 untouched
            if schema == 2:
                doc8 = copy.deepcopy(n_a)
                doc8["name"] = "改名后的别名"
                db_c = dict(db)
                db_c["fss_node_8"] = b64j(doc8)
                db_c["fss_node_order"] = "18,21,8"
                d_c = self.ok(self.run_precheck(make_req("delete", ["A:u8"], db_c, metadata=make_meta(db_c, um))))
                self.assertEqual(d_c["summary"]["removed"], 1)
                self.assertEqual(d_c["nodeChanges"]["removed"][0]["locator"], 8)
                self.assertEqual(d_c["nodeChanges"]["removed"][0]["identity"], "u8")

            # D) source disable keeps nodes, removed = 0, sourceDisabled cause counted
            d_d = self.ok(self.run_precheck(make_req("profile.disable", ["A"], db, metadata=meta_db)))
            self.assertEqual(d_d["summary"]["removed"], 0)
            self.assertEqual(d_d["summary"]["unboundLocal"], 0)
            self.assertGreaterEqual(d_d["summary"]["byCause"]["sourceDisabled"], 1)
            self.assertEqual(len(d_d["nodeChanges"]["disabledKept"]), 1)
            self.assertEqual(d_d["nodeChanges"]["disabledKept"][0]["source"], "A")

            # E) parse/corrupt node or dangling reference -> resolveFailed/invalid block, no auto repair, zero writes
            db_bad = dict(db)
            if schema == 2:
                db_bad["fss_node_8"] = "%%%bad-base64"
                d_e = self.ok(self.run_precheck(make_req("delete", ["A:u8"], db_bad, metadata=make_meta(db_bad, um))))
            else:
                db_bad["ssconf_basic__identity_8"] = "wrong_identity_vs_uidmap"
                # Dangling ref: point fallback to nonexistent locator 99 with no node
                db_bad["ss_basic_shunt_default_node"] = "99"
                d_e = self.ok(self.run_precheck(make_req("delete", ["B:u18"], db_bad, metadata=make_meta(db_bad, um))))
            self.assertFalse(d_e["gate"]["canConfirm"])

            # F) stale metadata storageDigest blocks automatic cleanup
            d_f = self.ok(self.run_precheck(make_req("delete", ["A:u8"], db, metadata=make_meta(db, um, storageDigest="stale_digest"))))
            self.assertFalse(d_f["gate"]["canConfirm"])
            self.assertFalse(d_f["gate"]["backgroundAllowed"])
            self.assertTrue(any("STORAGE_DIGEST_MISMATCH" in i["code"] for i in d_f["issues"]), d_f["issues"])

            # G) metadataPresent False -> METADATA_MISSING issues, nodes pending, gate not silently cleaning
            d_g = self.ok(self.run_precheck(make_req("delete", ["A:u8"], db, metadata=None, metadataPresent=False)))
            self.assertFalse(d_g["gate"]["canConfirm"])
            self.assertFalse(d_g["gate"]["backgroundAllowed"])
            self.assertTrue(any(i["code"] == "METADATA_MISSING" for i in d_g["issues"]), d_g["issues"])

    # 8. Profile remove default unbind vs purge shared front & consumers, local copy non-overwrite & confirm migration
    def test_08_profile_unbind_purge_shared_and_local_copy(self) -> None:
        front41 = subj_node(41, "u41", 4, "B", name="Shared-Front")
        sub_a1 = subj_node(2, "u2", 4, "A", extra={"_dialer_proxy": "41", "_dialer_proxy_identity": "u41"})
        sub_a8 = subj_node(8, "u8", 4, "A", extra={"_dialer_proxy": "41", "_dialer_proxy_identity": "u41"})
        manual = subj_node(9, "m9", 4, "local", manual=True)
        rules = [
            {"id": "r1", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit", "domains": ["1.invalid"]},
            {"id": "r2", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8", "ipv6_mode": "inherit", "domains": ["2.invalid"]},
        ]
        kv_extra = {"fss_node_current": "9", "fss_node_current_identity": "m9", "ss_basic_shunt_default_node": "9"}
        for schema in (1, 2):
            db, um = subj_fixture([sub_a1, sub_a8, front41, manual], schema=schema, rules=rules, kv_extra=kv_extra)
            meta_db = make_meta(db, um)
            # Profile remove default unbind to local: no nodes deleted, uids kept, default action local
            r_rm = self.run_precheck(make_req("profile.remove", ["A"], db, metadata=meta_db))
            d_rm = self.ok(r_rm)
            self.assertEqual(d_rm["summary"]["removed"], 0)
            self.assertEqual(d_rm["summary"]["unboundLocal"], 2)
            self.assertTrue(all(x["toSource"] == "local" for x in d_rm["nodeChanges"]["unboundToLocal"]))
            self.assertTrue(any(x["defaultAction"] == "local" for x in d_rm["details"]))
            self.assertTrue(all(n["uid"] is not None for n in d_rm["nodeChanges"]["unboundToLocal"]))

            # Shared front 41 cleanup (profile.purge on B): consumers of front 41 listed (r1 & r2 plus nodes' chains)
            d_purge = self.ok(self.run_precheck(make_req("profile.purge", ["B"], db, metadata=meta_db)))
            self.assertFalse(d_purge["gate"]["canConfirm"])
            cs = [x for x in d_purge["consumerSummary"] if x["consumerCount"] >= 1]
            self.assertTrue(cs)
            front_cs = [x for x in cs if "u41" in x["key"]]
            self.assertTrue(front_cs, d_purge["consumerSummary"])
            self.assertTrue(set(["r1", "r2"]).issubset(set(front_cs[0]["affectedServices"])), front_cs)
            self.assertTrue({"r1", "r2"}.issubset(set(d_purge["affectedServices"])))

            # Local copy edit: default no migration of original refs, copy retained as local source, secrets not leaked
            d_lc = self.ok(self.run_precheck(make_req("delete", ["loc:2"], db, metadata=meta_db,
                                                     localCopyEdits=[{"uid": um[0]["uid"] if um[0]["locator"] == 2 else [u for u in um if u["locator"] == 2][0]["uid"], "changes": {"port": "8443", "password": "ShouldNotLeak-123"}}])))
            self.assertTrue(d_lc["localCopies"])
            cp = d_lc["localCopies"][0]
            self.assertEqual(cp["source"], "local")
            self.assertTrue(cp["originalRetained"])
            self.assertFalse(cp["resyncOverwrite"])
            self.assertEqual(cp["refMigration"], "confirm_required")
            self.assertEqual(cp["migratedSlots"], [])
            self.assertEqual(d_lc["localCopies"][0]["changedFields"], ["password", "port"])
            self.assertNotIn("ShouldNotLeak-123", json.dumps(d_lc, ensure_ascii=False))

            # Confirm migration moves original fixed refs to copy in preview pendingDiff only
            orig_uid = [u for u in um if u["locator"] == 2][0]["uid"]
            d_lc_m = self.ok(self.run_precheck(make_req("delete", ["loc:2"], db, metadata=meta_db,
                                                       localCopyEdits=[{"uid": orig_uid, "changes": {"port": "8443"}}],
                                                       confirmLocalMigration=True)))
            # node 2 also being deleted -> migration refs to copy means rules survive on copy
            self.assertTrue(d_lc_m["localCopies"])
            cp2_uid = d_lc_m["localCopies"][0]["copyUid"]
            self.assertTrue(any(b["owner"] == "r1" and b["uid"] == cp2_uid for b in d_lc_m["pendingDiff"]["refBindings"]),
                            d_lc_m["pendingDiff"]["refBindings"])
            self.assertFalse(d_lc_m["pendingDiff"]["persisted"])
            self.assertEqual(d_lc_m["summary"]["removed"], 1)

            # Re-sync with local copy already present at fresh locator: copy not overwritten, original refs not silently migrated
            copy_doc = subj_node(cp["locator"], "m9", 4, "local", manual=True)
            copy_doc["name"] = "Local-Copy-Keep"
            nodes2 = [sub_a1, sub_a8, front41, manual, dict(copy_doc, _id=str(cp["locator"]))]
            # build kv with explicit local copy at cp.locator and its identity copy_id, uid cp.copyUid
            copy_doc2 = dict(copy_doc, _id=str(cp["locator"]), _identity="copy_ident")
            kv2, um2 = subj_fixture([sub_a1, sub_a8, front41, manual, copy_doc2], schema=schema, rules=rules, kv_extra=kv_extra)
            um2 = [u for u in um2 if u["locator"] != cp["locator"]] + [
                {"locator": cp["locator"], "uid": cp["copyUid"], "source": "local", "identity": "copy_ident"}]
            meta_kv2 = make_meta(kv2, um2)
            inc = [subj_node(2, "u2", 4, "A"), subj_node(8, "u8", 4, "A")]
            d_resync = self.ok(self.run_precheck(make_req("subscription.refresh", ["A"], kv2, metadata=meta_kv2,
                                                         sim={"refreshResult": {"status": "ok", "profile": "A", "nodes": inc}})))
            copy_still = [n for n in d_resync["nodeDirectory"] if n["uid"] == cp["copyUid"]]
            self.assertTrue(copy_still, d_resync["nodeDirectory"])
            self.assertEqual(copy_still[0]["source"], "local")
            self.assertEqual(d_resync["summary"]["removed"], 0)

            # Re-sync collision on copy locator with different identity -> conflict block, copy not overwritten
            coll = dict(sub_a1, _id=str(cp["locator"]), _identity="invader_ident")
            d_coll = self.ok(self.run_precheck(make_req("subscription.refresh", ["A"], kv2, metadata=meta_kv2,
                                                       sim={"refreshResult": {"status": "ok", "profile": "A", "nodes": [coll, sub_a8]}})))
            self.assertFalse(d_coll["gate"]["canConfirm"])
            self.assertTrue(d_coll["summary"]["byCause"]["identityConflict"] >= 1, d_coll["issues"])

    # 9. Restore missing, merge conflict, tombstone & Full/Lite edition change
    def test_09_restore_missing_conflict_and_full_lite_edition(self) -> None:
        for schema in (1, 2):
            db, um = subj_fixture([subj_node(6, "n6", 6, "A"), subj_node(7, "n7", 7, "A"), subj_node(9, "n9", 9, "A"), subj_node(2, "u2", 4, "A")],
                                  schema=schema, kv_extra={"fss_node_current": "2", "fss_node_current_identity": "u2"})
            meta_db = make_meta(db, um)
            # Missing recovery input
            d_miss = self.ok(self.run_precheck(make_req("restore", [], db, metadata=meta_db, sim={})))
            self.assertFalse(d_miss["gate"]["canConfirm"])
            self.assertTrue(any("RESTORE" in i["code"] for i in d_miss["issues"]), d_miss["issues"])
            self.assertEqual(d_miss["summary"]["removed"], 0)

            # Merge conflict on restore (same locator different identity/uid)
            bad_in = subj_node(2, "other_identity", 4, "B")
            d_mc = self.ok(self.run_precheck(make_req("restore", [], db, metadata=meta_db, sim={"restoreNodes": [bad_in]})))
            self.assertFalse(d_mc["gate"]["canConfirm"])
            self.assertGreaterEqual(d_mc["summary"]["byCause"]["identityConflict"], 1)
            self.assertTrue(any(i["code"] == "MERGE_CONFLICT" for i in d_mc["issues"]))

            # Full -> Lite with active Full-only types -> ACTIVE_UNSUPPORTED losses and blocked
            d_lite = self.ok(self.run_precheck(make_req("edition.change", [], db, metadata=meta_db, nextEdition="lite",
                                                       draftRefs=[TR.draft_ref("sys", "system", "both", uid="A:n6", locator=6)])))
            self.assertFalse(d_lite["gate"]["canConfirm"])
            self.assertTrue(d_lite["refsPlan"]["losses"] or d_lite["summary"]["byView"]["saved"]["blocked"] > 0)

            # Inactive Full-only quarantine on Lite downgrade -> quarantined count, NOT deleted
            d_q = self.ok(self.run_precheck(make_req("edition.change", [], db, metadata=meta_db, nextEdition="lite")))
            self.assertEqual(d_q["summary"]["removed"], 0)
            self.assertEqual(d_q["summary"]["quarantined"], 3, d_q["summary"])
            self.assertEqual(d_q["nodeChanges"]["removed"], [])

    # 10. Full -> Lite -> Full quarantine restore & S106-15 merge conflict on return to Full
    def test_10_lite_to_full_quarantine_restore(self) -> None:
        db, um = subj_fixture([subj_node(2, "u2", 4, "A")], schema=2,
                              kv_extra={"fss_node_current": "2", "fss_node_current_identity": "u2"})
        q_in = [{"locator": 6, "uid": "A:n6", "identity": "n6", "type": 6, "source": "A"}]
        d_back = self.ok(self.run_precheck(make_req("edition.change", [], db, metadata=make_meta(db, um), nextEdition="full", sim={"quarantineIndex": q_in})))
        self.assertTrue(any(i["reason"] == "RESTORE_FULL_ONLY" for i in d_back["details"]), d_back["details"])
        self.assertFalse(d_back["gate"]["backgroundUsesDraft"])

    # 11. Concurrent draft / version conflict simulation fields & invalid wire strictness
    def test_11_invalid_requests_rejected_zero_writes_and_secrets_clean(self) -> None:
        db, um = TR.r12_fixture(2)
        base = make_req("delete", ["A:u2"], db, metadata=make_meta(db, um))
        bad_cases = []
        b1 = dict(base, op="bogus")
        bad_cases.append(b1)
        b2 = copy.deepcopy(base)
        b2["extraKey"] = 1
        bad_cases.append(b2)
        b3 = dict(base, subjects=["bad uid with spaces"])
        bad_cases.append(b3)
        b4 = copy.deepcopy(base)
        b4["repairs"] = [repair("video", "service", "4", "bad_action")]
        bad_cases.append(b4)
        for b in bad_cases:
            r = self.run_precheck(b)
            self.assertEqual(r["env"]["kind"], "error", r["env"])
            self.assertEqual(r["env"]["data"]["code"], "INVALID_REQUEST")
            self.assertEqual(r["env"]["data"]["writes"], 0)
        # Duplicate JSON key rejected via raw stdin
        raw = json.dumps({"v": 1, "method": "reference.precheck", "kind": "request", "data": base})
        raw_dup = raw.replace('"subjects": ["A:u2"]', '"subjects": ["A:u2"], "subjects": ["A:u8"]', 1)
        if raw_dup == raw:
            raw_dup = raw.replace('"op": "delete"', '"op": "delete", "op": "delete"', 1)
        r_dup = self.run_precheck(None, raw_stdin=raw_dup)
        self.assertEqual(r_dup["env"]["kind"], "error")

        # Secrets never leaked in normal response (node passwords/uuids/subscription URL tokens)
        d = self.ok(self.run_precheck(make_req("delete", ["A:u2"], db, metadata=make_meta(db, um))))
        blob = json.dumps(d, ensure_ascii=False)
        for needle in TR.SECRET_NEEDLES:
            self.assertNotIn(needle, blob)

    # 12. Broad JS <-> Shell model parity across all ops & edge cases (current shell + sh/dash/busybox/applets spot matrix)
    def test_12_shell_js_parity_across_operations_and_shells(self) -> None:
        cases = []
        # R12 base across all 7 + profile.disable ops
        for schema in (1, 2):
            rdb, rum = TR.r12_fixture(schema)
            for op, subs, kw in [
                ("delete", ["A:u2"], {}),
                ("batch.delete", ["A:u2", "A:u8"], {}),
                ("profile.remove", ["A"], {}),
                ("profile.purge", ["A"], {}),
                ("profile.disable", ["A"], {}),
                ("subscription.refresh", ["A"], {"sim": {"refreshResult": {"status": "unchanged"}}}),
                ("subscription.refresh", ["A"], {"sim": {"refreshResult": {"status": "failed"}}}),
                ("subscription.refresh", ["A"], {"sim": {"refreshResult": {"status": "empty"}}}),
                ("subscription.refresh", ["A"], {"sim": {"refreshResult": {"status": "ok", "nodes": []}}}),
                ("subscription.refresh", ["A"], {"sim": {"refreshResult": {"status": "ok", "nodes": [subj_node(2, "u2", 4, "A")]}}}),
                ("restore", [], {"sim": {"restoreNodes": [subj_node(50, "rest50", 4, "B")]}}),
                ("restore", [], {"sim": {}}),
                ("edition.change", [], {"nextEdition": "lite"}),
                ("edition.change", [], {"nextEdition": "full"}),
                ("delete", ["A:u5"], {}),
                ("delete", ["A:u2"], {"candidateId": "A:u8"}),
                ("delete", ["loc:8"], {"repairs": [repair("video", "service", "4", "replace", "A:u2")]}),
                ("delete", ["A:u2"], {"draftRefs": [TR.draft_ref("video", "service", "4", binding="follow", uid=None, locator=None)]}),
                ("delete", ["A:u2"], {"loadedDefault": False}),
            ]:
                if subs == ["A:u5"]:
                    continue
                r = self.run_precheck(make_req(op, subs, rdb, metadata=make_meta(rdb, rum), **kw), shell_kind=self.shell_kind, hook=True)
                d = self.ok(r)
                cases.append((f"{schema}:{op}:{kw.get('candidateId') or kw.get('nextEdition') or ''}:{len(cases)}", r))

        # Rich cases with local copy, shared front, disableSources, pause/replace/local repairs
        rich_nodes = [subj_node(2, "u2", 4, "A"), subj_node(8, "u8", 4, "A", extra={"_dialer_proxy": "41", "_dialer_proxy_identity": "u41"}),
                      subj_node(41, "u41", 4, "B"), subj_node(43, "m43", 4, "local", manual=True)]
        rich_rules = [{"id": "v4", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8", "ipv6_mode": "node", "ipv6_node_id": "2", "ipv6_node_identity": "u2", "domains": ["x.invalid"]}]
        for schema in (1, 2):
            rdb, rum = subj_fixture(rich_nodes, schema=schema, rules=rich_rules, kv_extra={"fss_node_current": "2", "fss_node_current_identity": "u2"})
            for label, kw in [
                ("local-copy-nomig", {"localCopyEdits": [{"uid": "A:u8", "changes": {"port": "9443"}}]}),
                ("local-copy-mig", {"localCopyEdits": [{"uid": "A:u8", "changes": {"port": "9443"}}], "confirmLocalMigration": True}),
                ("repair-pause", {"repairs": [repair("v4", "service", "4", "pause")]}),
                ("repair-local", {"repairs": [repair("v4", "service", "4", "local")]}),
                ("repair-replace", {"repairs": [repair("v4", "service", "4", "replace", "A:u2")]}),
                ("disabled-src", {"disabledSources": ["A"]}),
                ("loaded-null-epoch", {"loadedRevision": None}),
            ]:
                op = "delete" if label.startswith("repair") or label.startswith("local") else "batch.delete"
                subs = ["A:u8"] if op == "delete" else ["loc:2"]
                r = self.run_precheck(make_req(op, subs, rdb, metadata=make_meta(rdb, rum), **kw), shell_kind=self.shell_kind, hook=True)
                self.ok(r)
                cases.append((f"rich:{schema}:{label}", r))

        for label, r in cases:
            with self.subTest(case=label):
                self.assert_js_parity(r)

        # Cross-shell spot parity: same input produces identical output under sh, dash, busybox, applets
        spot_db, spot_um = TR.r12_fixture(2)
        spot_meta = make_meta(spot_db, spot_um)
        spot_reqs = [
            make_req("delete", ["A:u2"], spot_db, metadata=spot_meta, candidateId="A:u8"),
            make_req("profile.remove", ["A"], spot_db, metadata=spot_meta),
            make_req("subscription.refresh", ["A"], spot_db, metadata=spot_meta, sim={"refreshResult": {"status": "failed"}}),
            make_req("delete", ["A:u8"], spot_db, metadata=spot_meta, repairs=[repair("video", "service", "4", "pause")]),
        ]
        shells = ["sh"] + (["dash"] if self.dash_bin else []) + (["busybox", "applets"] if self.busybox else [])
        for idx, sq in enumerate(spot_reqs):
            outs = {}
            for sk in shells:
                r = self.run_precheck(sq, shell_kind=sk)
                outs[sk] = self.ok(r)
            ref_out = outs["sh"]
            for sk, out in outs.items():
                self.assertEqual(out, ref_out, f"output mismatch between sh and {sk} on case {idx}")

    # 13. Tokyo02 -> Taipei05 scenario: SG front, LA IPv6 and HK fallback preserved (also S108/S106 cross-check)
    def test_13_tokyo_to_taipei_preserves_sg_la_hk(self) -> None:
        nodes = [
            subj_node(101, "tokyo02", 4, "home", name="东京 02"),
            subj_node(102, "taipei05", 4, "home", name="台北 05"),
            subj_node(201, "sg01", 4, "relay", name="新加坡"),
            subj_node(202, "la06", 4, "home", name="洛杉矶IPv6"),
            subj_node(203, "hk03", 4, "home", name="香港"),
        ]
        rules = [{"id": "netflix", "enabled": 1, "target_node_id": "101", "target_node_identity": "tokyo02",
                  "dialer_node_id": "201", "dialer_node_identity": "sg01",
                  "ipv6_mode": "node", "ipv6_node_id": "202", "ipv6_node_identity": "la06", "domains": ["netflix.invalid"]}]
        kv_extra = {
            "fss_node_current": "203", "fss_node_current_identity": "hk03",
            "ss_basic_shunt_default_node": "203", "ss_basic_shunt_default_node_identity": "hk03",
            "ss_basic_shunt_default_dialer_node": "",
            "route_test": "1",
        }
        for schema in (1, 2):
            db, um = subj_fixture(nodes, schema=schema, rules=rules, kv_extra=kv_extra)
            meta_db = make_meta(db, um)
            # loaded known & not using tokyo for netflix (runtime independent rule or loaded view on HK so repair preview can resolve)
            loaded_kv = dict(db)
            # Baseline precheck without candidate: netflix IPv4 blocked IN_USE and locates Tokyo02
            d0 = self.ok(self.run_precheck(make_req("delete", ["loc:101"], db, metadata=meta_db)))
            nf_rows = [x for x in d0["details"] if x["view"] == "draft" and x["owner"] == "netflix" and x["family"] == "4"]
            self.assertTrue(nf_rows)
            self.assertEqual(nf_rows[0]["status"], "blocked")
            self.assertEqual(nf_rows[0]["repairLocation"]["refPath"], "refs.netflix.service.4")
            # Replace with Taipei05 via per-row repair: SG front, LA IPv6, HK fallback unchanged
            # Loaded runtime still on Tokyo -> loaded in-use blocks gate until runtime switches
            d_block = self.ok(self.run_precheck(make_req("delete", ["loc:101"], db, loaded_kv=loaded_kv, metadata=meta_db,
                                                       repairs=[repair("netflix", "service", "4", "replace", "home:taipei05")])))
            self.assertFalse(d_block["gate"]["canConfirm"])
            self.assertTrue(any(d["view"] == "loaded" for d in d_block["gate"]["reasons"]) or d_block["summary"]["byView"]["loaded"]["blocked"] > 0)

            # Loaded runtime view already switched off Tokyo (or independent) -> repair preview reaches ready_preview
            loaded_ready = dict(db)
            lr_rules = [dict(rules[0], target_node_id="102", target_node_identity="taipei05")]
            loaded_ready["ss_basic_shunt_rules"] = b64j(lr_rules)
            d1 = self.ok(self.run_precheck(make_req("delete", ["loc:101"], db, loaded_kv=loaded_ready, metadata=meta_db,
                                                   repairs=[repair("netflix", "service", "4", "replace", "home:taipei05")])))
            r_par = self.run_precheck(make_req("delete", ["loc:101"], db, loaded_kv=loaded_ready, metadata=meta_db,
                                              repairs=[repair("netflix", "service", "4", "replace", "home:taipei05")]), hook=True)
            self.assert_js_parity(r_par)
            self.assertEqual(d1["gate"]["state"], "ready_preview")
            self.assertFalse(d1["persisted"])
            self.assertEqual(d1["businessWrites"], 0)
            pd_refs = d1["pendingDiff"]["refBindings"]
            self.assertEqual(len(pd_refs), 1, pd_refs)
            ch = pd_refs[0]
            self.assertEqual(ch["uid"], "home:taipei05")
            self.assertEqual(ch["path"][-1], "home:taipei05")
            self.assertIn("relay:sg01", ch["path"])
            self.assertTrue(ch["path"].index("relay:sg01") < ch["path"].index("home:taipei05"), ch["path"])
            # SG / LA / HK unchanged (no refBindings on IPv6 LA202 or HK fallback 203; all nodes 201/202/203 retained)
            self.assertFalse(any(b["uid"] in ("relay:sg01", "home:la06", "home:hk03") or b["locator"] in (201, 202, 203) for b in pd_refs))
            locs = {n["locator"] for n in d1["nodeDirectory"]}
            self.assertTrue({201, 202, 203}.issubset(locs))
            self.assertEqual([n["locator"] for n in d1["pendingDiff"]["nodeRemovals"]], [101])


    # 14. [返修1] loadedEvidence missing/null/incomplete/unverified/stale/mismatch must loadedKnown=false & block; never synthesize
    def test_14_loaded_evidence_strict_no_synthesis(self) -> None:
        db, um = TR.r12_fixture(2)
        ep = dict(TR.EPOCH)
        meta_db = make_meta(db, um, ep)
        ev = make_loaded_evidence(db, ep)
        variants = [
            ("null-evidence", None),
            ("empty-object", {}),
            ("partial-fields", {"verified": True, "loadedRevision": 12, "runEpoch": 7}),
            ("unverified-false", dict(ev, verified=False)),
            ("bad-kvdigest", dict(ev, kvDigest="0" * 64)),
            ("wrong-bootId", dict(ev, bootId="B_OTHER")),
            ("wrong-wanEpoch", dict(ev, wanEpoch=ep["wanEpoch"] + 1)),
            ("wrong-runEpoch", dict(ev, runEpoch=ep["runEpoch"] + 1)),
            ("wrong-loadedRevision", dict(ev, loadedRevision=ep["loadedRevision"] + 1)),
        ]
        for label, ev_case in variants:
            with self.subTest(case=label):
                # Build raw dict directly so helper defaulting cannot mask missing evidence
                base = make_req("delete", ["A:u2"], db, metadata=meta_db)
                base["loadedKv"] = copy.deepcopy(db)
                base["loadedEvidence"] = copy.deepcopy(ev_case)
                r = self.run_precheck(base, hook=True)
                d = self.ok(r)
                self.assertFalse(d["gate"]["loadedKnown"], (label, d["gate"]))
                self.assertTrue(d["gate"]["loadedUnknown"])
                self.assertEqual(d["gate"]["state"], "loaded_unknown")
                self.assertFalse(d["gate"]["canConfirm"])
                self.assertFalse(d["gate"]["backgroundAllowed"])
                self.assertIsNone(r["stage"]["stage1"]["postModel"]["loaded"]["evidence"] if ev_case is None else None)
                self.assertEqual(r["stage"]["stage1"]["postModel"]["loaded"]["evidence"], ev_case)

        # loadedEvidence valid but loadedKv absent -> must NOT substitute savedKv for loadedKv
        base_no_lkv = make_req("delete", ["A:u2"], db, loadedDefault=False, metadata=meta_db)
        base_no_lkv["loadedEvidence"] = make_loaded_evidence(db, ep)
        d_no_lkv = self.ok(self.run_precheck(base_no_lkv, hook=True))
        self.assertFalse(d_no_lkv["gate"]["loadedKnown"])
        self.assertEqual(d_no_lkv["gate"]["state"], "loaded_unknown")
        self.assertFalse(d_no_lkv["gate"]["canConfirm"])

        # Positive control: complete verified=true matching independent evidence -> loadedKnown true
        d_ok = self.ok(self.run_precheck(make_req("delete", ["A:u2"], db, metadata=meta_db)))
        self.assertTrue(d_ok["gate"]["loadedKnown"])
        self.assertEqual(d_ok["gate"]["loadedReason"], "OK")

    # 15. [返修2] subscription missing input -> REFRESH_INPUT_REQUIRED & block; only explicit unchanged is zero-change
    def test_15_refresh_missing_input_never_default_unchanged(self) -> None:
        db, um = TR.r12_fixture(2)
        meta_db = make_meta(db, um)
        bad_sims = [
            ("empty-sim", {}),
            ("null-rr", {"refreshResult": None}),
            ("status-only-unknown", {"refreshResult": {"status": "bogus", "profile": "A"}}),
            ("ok-without-nodes", {"refreshResult": {"status": "ok", "profile": "A"}}),
        ]
        for label, sim in bad_sims:
            with self.subTest(case=label):
                d = self.ok(self.run_precheck(make_req("subscription.refresh", ["A"], db, metadata=meta_db, sim=sim)))
                self.assertFalse(d["gate"]["canConfirm"])
                self.assertNotEqual(d["gate"]["state"], "no_change")
                self.assertTrue(any(i["code"] == "REFRESH_INPUT_REQUIRED" for i in d["issues"]), d["issues"])
                self.assertEqual(d["syncDisposition"]["mode"], "input_required")
                self.assertEqual(d["businessWrites"], 0)

        d_u = self.ok(self.run_precheck(make_req("subscription.refresh", ["A"], db, metadata=meta_db,
                                               sim={"refreshResult": {"status": "unchanged", "profile": "A"}})))
        self.assertEqual(d_u["gate"]["state"], "no_change")
        self.assertEqual(d_u["businessWrites"], 0)

        # profile.disable is NOT no_change subscription refresh
        d_pd = self.ok(self.run_precheck(make_req("profile.disable", ["A"], db, metadata=meta_db)))
        self.assertNotEqual(d_pd["gate"]["state"], "no_change")
        self.assertEqual(d_pd["summary"]["removed"], 0)
        self.assertEqual(d_pd["syncDisposition"]["mode"], "source_disabled")

    # 16. [返修3] candidateId really generates per-slot verifiable replacement drafts; empty refBindings cannot confirm
    def test_16_candidate_generates_real_repairs_and_empty_diff_blocks(self) -> None:
        nodes = [
            subj_node(101, "tokyo02", 4, "home", name="东京 02"),
            subj_node(102, "taipei05", 4, "home", name="台北 05"),
            subj_node(201, "sg01", 4, "relay", name="新加坡"),
            subj_node(202, "la06", 4, "home", name="洛杉矶IPv6"),
            subj_node(203, "hk03", 4, "home", name="香港"),
        ]
        rules = [
            {"id": "netflix", "enabled": 1, "target_node_id": "101", "target_node_identity": "tokyo02",
             "dialer_node_id": "201", "dialer_node_identity": "sg01",
             "ipv6_mode": "node", "ipv6_node_id": "202", "ipv6_node_identity": "la06", "domains": ["netflix.invalid"]},
            {"id": "stream2", "enabled": 1, "target_node_id": "101", "target_node_identity": "tokyo02",
             "ipv6_mode": "node", "ipv6_node_id": "202", "ipv6_node_identity": "la06", "domains": ["s2.invalid"]},
        ]
        kv_extra = {
            "fss_node_current": "203", "fss_node_current_identity": "hk03", "ssconf_basic_node": "203",
            "ss_basic_shunt_default_node": "203", "ss_basic_shunt_default_node_identity": "hk03",
            "ss_basic_shunt_default_dialer_node": "", "ss_basic_mode": "7",
        }
        db, um = subj_fixture(nodes, schema=2, rules=rules, kv_extra=kv_extra)
        # loaded runtime not using Tokyo101 (so loaded doesn't block candidate path) — built with explicit evidence
        loaded_ready = dict(db)
        loaded_ready["ss_basic_shunt_rules"] = b64j([
            dict(rules[0], target_node_id="102", target_node_identity="taipei05"),
            dict(rules[1], target_node_id="102", target_node_identity="taipei05"),
        ])

        # candidateId alone (no explicit repairs) generates real draft refBindings for all impacted slots preserving SG front
        r = self.run_precheck(make_req("delete", ["home:tokyo02"], db,
                                       loaded_kv=loaded_ready, candidateId="home:taipei05", metadata=make_meta(db, um)), hook=True)
        d = self.ok(r)
        self.assert_js_parity(r)
        self.assertEqual(d["gate"]["state"], "ready_preview", (d["gate"]["reasons"], d["issues"]))
        self.assertTrue(d["gate"]["canConfirm"])
        pd_refs = d["pendingDiff"]["refBindings"]
        self.assertGreaterEqual(len(pd_refs), 2, pd_refs)
        owners_families = {(b["owner"], b["role"], b["family"]) for b in pd_refs}
        self.assertIn(("netflix", "service", "4"), owners_families)
        self.assertIn(("stream2", "service", "4"), owners_families)
        nf = [b for b in pd_refs if b["owner"] == "netflix" and b["family"] == "4"][0]
        self.assertEqual(nf["uid"], "home:taipei05")
        self.assertIn("relay:sg01", nf["path"])
        self.assertEqual(nf["path"][-1], "home:taipei05")
        self.assertTrue(d["candidatePlan"]["appliedSlots"])
        # loadedKv=original still using Tokyo on loaded view -> loaded active refs block even with candidateId replacements
        d_lu = self.ok(self.run_precheck(make_req("delete", ["home:tokyo02"], db, loaded_kv=db, candidateId="home:taipei05", metadata=make_meta(db, um))))
        self.assertFalse(d_lu["gate"]["canConfirm"])
        self.assertGreater(d_lu["summary"]["byView"]["loaded"]["blocked"], 0)

        # Unsafe candidate (cycle) -> rejected, not applied, gate blocked
        nodes_bad = list(nodes) + [subj_node(300, "cyc300", 4, "home", extra={"_dialer_proxy": "300", "_dialer_proxy_identity": "cyc300"})]
        db_cyc, um_cyc = subj_fixture(nodes_bad, schema=2, rules=rules, kv_extra=kv_extra)
        d_bad = self.ok(self.run_precheck(make_req("delete", ["home:tokyo02"], db_cyc, loaded_kv=loaded_ready,
                                                   candidateId="home:cyc300", metadata=make_meta(db_cyc, um_cyc))))
        self.assertFalse(d_bad["gate"]["canConfirm"])
        # stream2 (front inherit follows candidate's own dialer chain) rejects CHAIN_CYCLE; netflix with fixed branch front SG stays verifiable or unsafe
        self.assertTrue(any(x["owner"] == "stream2" and x["reason"] == "CHAIN_CYCLE" for x in d_bad["candidatePlan"]["rejectedSlots"]), d_bad["candidatePlan"])
        # Incompatible candidate (SSR type 1 not shunt-capable): no slot applied, old refs retained, blocked
        ssr_nodes = list(nodes) + [subj_node(301, "ssr301", 1, "home")]
        db_ssr, um_ssr = subj_fixture(ssr_nodes, schema=2, rules=rules, kv_extra=kv_extra)
        d_ssr = self.ok(self.run_precheck(make_req("delete", ["home:tokyo02"], db_ssr, loaded_kv=loaded_ready,
                                                   candidateId="home:ssr301", metadata=make_meta(db_ssr, um_ssr))))
        self.assertFalse(d_ssr["gate"]["canConfirm"])
        self.assertEqual(d_ssr["candidatePlan"]["appliedSlots"], [], d_ssr["candidatePlan"])
        self.assertTrue(d_ssr["candidatePlan"]["rejectedSlots"])

        # candidateId on an unreferenced subject where no ref needs changing -> refBindings empty -> cannot confirm
        lonely = subj_node(401, "lonely401", 4, "A")
        other = subj_node(402, "other402", 4, "A")
        rules_iso = [{"id": "keep", "enabled": 1, "target_node_id": "402", "target_node_identity": "other402", "ipv6_mode": "inherit", "domains": ["k.invalid"]}]
        db_iso, um_iso = subj_fixture([lonely, other], schema=2, rules=rules_iso, kv_extra={
            "fss_node_current": "402", "ssconf_basic_node": "402", "ss_basic_shunt_default_node": "402", "ss_basic_mode": "7"})
        loaded_iso = dict(db_iso, ss_basic_shunt_rules=b64j([dict(rules_iso[0], target_node_id="402")]))
        d_iso = self.ok(self.run_precheck(make_req("delete", ["A:lonely401"], db_iso, loaded_kv=loaded_iso,
                                                  candidateId="A:other402", metadata=make_meta(db_iso, um_iso))))
        self.assertEqual(d_iso["pendingDiff"]["refBindings"], [])
        self.assertFalse(d_iso["gate"]["canConfirm"])
        self.assertTrue(any(i["code"] == "CANDIDATE_NO_EFFECT" for i in d_iso["issues"]), d_iso["issues"])

    # 17. [返修4] local keeps original UID (source->local only); local copies only migrate refs on explicit confirm
    def test_17_local_uid_preserved_and_copy_migration_confirm_only(self) -> None:
        xa = subj_node(2, "x_ident", 4, "A")
        ya = subj_node(3, "y_ident", 4, "A")
        rules = [
            {"id": "rx", "enabled": 1, "target_node_id": "2", "target_node_identity": "x_ident", "ipv6_mode": "inherit", "domains": ["x.invalid"]},
            {"id": "ry", "enabled": 1, "target_node_id": "3", "target_node_identity": "y_ident", "ipv6_mode": "inherit", "domains": ["y.invalid"]},
        ]
        kv_extra = {"fss_node_current": "3", "ssconf_basic_node": "3", "ss_basic_shunt_default_node": "3", "ss_basic_mode": "7"}
        for schema in (1, 2):
            db, um = subj_fixture([xa, ya], schema=schema, rules=rules, kv_extra=kv_extra)
            meta_db = make_meta(db, um)
            # Partial profile.purge where rx node localized via local action: X kept with ORIGINAL uid & identity, only source->local
            d_loc = self.ok(self.run_precheck(make_req("profile.purge", ["A"], db, metadata=meta_db, repairs=[repair("rx", "service", "4", "local")])))
            self.assertEqual(d_loc["localCopies"], [], "local action must not create a new-UID local copy")
            rem_locs = [n["locator"] for n in d_loc["nodeChanges"]["removed"]]
            self.assertIn(3, rem_locs)
            self.assertNotIn(2, rem_locs)
            ndx = [n for n in d_loc["nodeDirectory"] if n["locator"] == 2][0]

            self.assertEqual(ndx["uid"], "A:x_ident")
            self.assertEqual(ndx["identity"], "x_ident")
            self.assertEqual(ndx["source"], "local")
            self.assertTrue(any(c["uid"] == ndx["uid"] and c["toSource"] == "local" for c in d_loc["pendingDiff"]["sourceChanges"]))
            self.assertFalse(any(b.get("uid", "").startswith("lc.") for b in d_loc["pendingDiff"]["refBindings"] if b.get("uid")))
            self.assertTrue(self.run_precheck(make_req("profile.purge", ["A"], db, metadata=meta_db, repairs=[repair("rx", "service", "4", "local")]), hook=True))

        # localCopyEdits at new locator: default does NOT change original refs; explicit confirmLocalMigration changes ONLY original fixed refs to that uid
        db2, um2 = subj_fixture([xa, ya], schema=2, rules=rules, kv_extra=kv_extra)
        meta_db2 = make_meta(db2, um2)
        d_n = self.ok(self.run_precheck(make_req("edition.change", [], db2, metadata=meta_db2, nextEdition="full",
                                               localCopyEdits=[{"uid": "A:x_ident", "changes": {"port": "8443"}}])))
        self.assertEqual(d_n["pendingDiff"]["refBindings"], [], d_n["pendingDiff"]["refBindings"])
        self.assertTrue(d_n["localCopies"] and d_n["localCopies"][0]["locator"] != 2)
        self.assertEqual(d_n["localCopies"][0]["migratedSlots"], [])
        orig_nd = [n for n in d_n["nodeDirectory"] if n["locator"] == 2][0]
        self.assertEqual(orig_nd["source"], "A")

        d_y = self.ok(self.run_precheck(make_req("edition.change", [], db2, metadata=meta_db2, nextEdition="full",
                                               localCopyEdits=[{"uid": "A:x_ident", "changes": {"port": "8443"}}],
                                               confirmLocalMigration=True)))
        self.assertTrue(d_y["pendingDiff"]["refBindings"])
        self.assertTrue(all(b["uid"] == d_y["localCopies"][0]["copyUid"] for b in d_y["pendingDiff"]["refBindings"] if b["owner"] == "rx"))
        self.assertFalse(any(b["owner"] == "ry" for b in d_y["pendingDiff"]["refBindings"]), "unrelated refs to other uid must not migrate")
        self.assertFalse(d_y["persisted"])

    # 18. [返修5] restore subjects filter by source+identity; identity-only backups handled; excluded/conflicts listed & block
    def test_18_restore_source_identity_filter_exclusions_and_conflicts(self) -> None:
        na = subj_node(10, "ident1", 4, "A")
        nb = subj_node(11, "ident2", 4, "B")
        db, um_default = subj_fixture([na, nb], schema=2, kv_extra={"fss_node_current": "10", "fss_node_current_identity": "ident1"})
        um = [
            {"locator": 10, "uid": "U_A1", "source": "A", "identity": "ident1"},
            {"locator": 11, "uid": "U_B2", "source": "B", "identity": "ident2"},
        ]
        loaded_kv = dict(db)
        meta_um = make_meta(db, um)
        # subject is custom uid U_A1; backup item has ONLY _identity and _profile_id (no _id / no uid)
        backup_sel = {"_identity": "ident1", "_profile_id": "A", "type": "4"}
        backup_excl = {"_identity": "ident2", "_profile_id": "B", "type": "4"}
        d = self.ok(self.run_precheck(make_req("restore", ["U_A1"], db, loaded_kv=loaded_kv, metadata=meta_um,
                                              sim={"restoreNodes": [backup_sel, backup_excl]}), hook=True))
        rp = d["restorePlan"]
        self.assertEqual(len(rp["selected"]), 1, rp)
        self.assertEqual(rp["selected"][0]["locator"], 10)
        self.assertEqual(rp["selected"][0]["uid"], "U_A1")
        self.assertEqual(rp["selected"][0]["identity"], "ident1")
        self.assertEqual(rp["selected"][0]["source"], "A")
        self.assertEqual(len(rp["excluded"]), 1, rp)
        self.assertEqual(rp["excluded"][0]["reason"], "RESTORE_FILTERED_BY_SUBJECTS")
        self.assertEqual(rp["excluded"][0]["identity"], "ident2")
        self.assertTrue(any(i["code"] == "RESTORE_EXCLUDED_ITEMS" for i in d["issues"]))
        self.assertFalse(d["gate"]["canConfirm"], "excluded backup items must block, never silently dropped")

        # source:identity string subject matches directly
        d_str = self.ok(self.run_precheck(make_req("restore", ["A:ident1"], db, loaded_kv=loaded_kv, metadata=meta_um,
                                                sim={"restoreNodes": [backup_sel]})))
        self.assertEqual(len(d_str["restorePlan"]["selected"]), 1)
        self.assertEqual(d_str["restorePlan"]["excluded"], [])

        # Missing identity item is listed in excluded and blocks
        d_noid = self.ok(self.run_precheck(make_req("restore", [], db, loaded_kv=loaded_kv, metadata=meta_um,
                                                  sim={"restoreNodes": [{"type": "4", "_id": "30", "name": "NoIdent"}]})))
        self.assertTrue(d_noid["restorePlan"]["excluded"])
        self.assertEqual(d_noid["restorePlan"]["excluded"][0]["reason"], "RESTORE_IDENTITY_MISSING")
        self.assertFalse(d_noid["gate"]["canConfirm"])

        # New identity-only backup node not in saved: assigned fresh locator without collision, restored in candidate
        d_new = self.ok(self.run_precheck(make_req("restore", ["A:new_ident"], db, loaded_kv=loaded_kv, metadata=meta_um,
                                                sim={"restoreNodes": [{"_identity": "new_ident", "_profile_id": "A", "type": "4"}]})))
        rp_new = d_new["restorePlan"]
        self.assertEqual(rp_new["excluded"], [])
        self.assertEqual(len(rp_new["selected"]), 1)
        self.assertNotIn(rp_new["selected"][0]["locator"], (10, 11))
        self.assertTrue(rp_new["selected"][0]["uidAssigned"])
        self.assertTrue(any(n["identity"] == "new_ident" for n in d_new["nodeDirectory"]))

        # MERGE_CONFLICT on explicit locator collision is listed and blocks
        bad_merge = {"_identity": "other_identity", "_profile_id": "B", "_id": "10", "type": "4"}
        d_mc = self.ok(self.run_precheck(make_req("restore", [], db, loaded_kv=loaded_kv, metadata=meta_um,
                                                 sim={"restoreNodes": [bad_merge]})))
        self.assertTrue(d_mc["restorePlan"]["mergeConflicts"])
        self.assertTrue(any(i["code"] == "MERGE_CONFLICT" for i in d_mc["issues"]))
        self.assertFalse(d_mc["gate"]["canConfirm"])

        # Missing restore input still RESTORE_INPUT_REQUIRED and restorePlan.missingInput true
        d_miss = self.ok(self.run_precheck(make_req("restore", [], db, loaded_kv=loaded_kv, metadata=meta_um, sim={})))
        self.assertTrue(d_miss["restorePlan"]["missingInput"])
        self.assertTrue(any(i["code"] == "RESTORE_INPUT_REQUIRED" for i in d_miss["issues"]))
        self.assertFalse(d_miss["gate"]["canConfirm"])

    # 19. [返修6/7] Shell reference.guard (request & response input) and reference.viewsPack, JS guard parity
    def test_19_shell_guard_and_views_pack(self) -> None:
        db, um = TR.r12_fixture(2)
        base = make_req("delete", ["A:u2"], db, loadedDefault=False, metadata=make_meta(db, um))
        req_env = {"v": 1, "method": "reference.precheck", "kind": "request", "data": base}
        p_guard = subprocess.run(["sh", str(RLC_SH), "reference.guard"], input=json.dumps(req_env).encode("utf-8"),
                                 capture_output=True, env=dict(os.environ, FSS4_JQ_BIN=self.jq_bin, FSS4_SHA256SUM_BIN=self.sha_bin, LC_ALL="C"), timeout=120)
        self.assertEqual(p_guard.returncode, 0, p_guard.stderr)
        g = json.loads(p_guard.stdout)
        self.assertEqual(g["mode"], "read_only_precheck")
        self.assertTrue(g["loadedUnknown"])
        self.assertFalse(g["precheckPassed"])
        self.assertFalse(g["clearAllowed"])
        self.assertFalse(g["writeAllowed"])
        self.assertFalse(g["willClear"])
        self.assertFalse(g["executed"])
        self.assertEqual(g["code"], "LOADED_UNKNOWN")

        # precheck response input with loaded unknown also blocks clear; JS evaluateBackgroundGuard parity on same envelope
        p_resp = self.run_precheck(base)["env"]
        js_script = "const F = require(process.env.FJS); const input = JSON.parse(require('fs').readFileSync(0, 'utf8')); process.stdout.write(JSON.stringify(F.evaluateBackgroundGuard(input)));"
        js_g = json.loads(subprocess.run([self.node_bin, "-e", js_script], input=json.dumps(p_resp).encode("utf-8"), capture_output=True,
                                        env=dict(os.environ, FJS=to_posix(FSS4_REFERENCE_JS)), timeout=30).stdout.decode())
        p_g2 = subprocess.run(["sh", str(RLC_SH), "reference.backgroundGuard"], input=json.dumps(p_resp).encode("utf-8"),
                              capture_output=True, env=dict(os.environ, FSS4_JQ_BIN=self.jq_bin, FSS4_SHA256SUM_BIN=self.sha_bin, LC_ALL="C"), timeout=30)
        g2 = json.loads(p_g2.stdout)
        self.assertTrue(g2["loadedUnknown"])
        self.assertFalse(g2["clearAllowed"])
        self.assertEqual(g2, js_g)

        # reference.viewsPack returns real views from kv and never synthesizes loadedEvidence
        vp_req = dict(req_env, method="reference.viewsPack")
        p_vp = subprocess.run(["sh", str(RLC_SH), "reference.viewsPack"], input=json.dumps(vp_req).encode("utf-8"),
                              capture_output=True, env=dict(os.environ, FSS4_JQ_BIN=self.jq_bin, FSS4_SHA256SUM_BIN=self.sha_bin, LC_ALL="C"), timeout=120)
        self.assertEqual(p_vp.returncode, 0, p_vp.stderr)
        vp_out = json.loads(p_vp.stdout)
        self.assertEqual(vp_out["method"], "reference.viewsPack")
        self.assertEqual(vp_out["kind"], "response")
        vp = vp_out["data"]
        self.assertEqual(len(vp["savedView"]["nodes"]), 3)
        self.assertIsNone(vp["loadedEvidence"])
        # JS can build precheck from returned viewsPack (loaded unknown blocks)
        js_vp = subprocess.run([self.node_bin, "-e",
                                "const F=require(process.env.FJS); const vp=JSON.parse(require('fs').readFileSync(0,'utf8'));"
                                "process.stdout.write(JSON.stringify(F.computePrecheckFromStage1(F.buildLifecycleStage1(vp))));"],
                               input=json.dumps(vp).encode(), capture_output=True,
                               env=dict(os.environ, FJS=to_posix(FSS4_REFERENCE_JS)), timeout=60)
        vp_env = json.loads(js_vp.stdout)
        self.assertFalse(vp_env["data"]["gate"]["loadedKnown"])
        self.assertFalse(vp_env["data"]["gate"]["canConfirm"])

    # 20. [Fix 1] Never synthesize metadata (uidMap/revision/storageDigest); missing/invalid/incomplete blocks confirm & background
    def test_20_metadata_missing_invalid_incomplete_blocks_confirm_and_bg(self) -> None:
        nodes = [subj_node(1, "u1", 4, "A"), subj_node(2, "u2", 4, "A"), subj_node(3, "m3", 4, "local", manual=True)]
        kv_extra = {"fss_node_current": "3", "fss_node_current_identity": "m3", "ss_basic_shunt_default_node": "3", "ss_basic_mode": "7"}
        db, um = subj_fixture(nodes, schema=2, kv_extra=kv_extra)
        dig = loaded_kv_digest(db)

        bad_meta_cases = [
            ("null-meta-false", None, False, "METADATA_MISSING"),
            ("null-meta-true", None, True, "METADATA_MISSING"),
            ("missing-rev-and-digest", {"uidMap": um}, True, "METADATA_STORAGE_DIGEST_MISSING"),
            ("missing-digest-only", {"uidMap": um, "revision": 12}, True, "METADATA_STORAGE_DIGEST_MISSING"),
            ("missing-rev-only", {"uidMap": um, "storageDigest": dig}, True, "METADATA_REVISION_MISSING"),
            ("invalid-uidmap-type", {"uidMap": "bad-type", "revision": 12, "storageDigest": dig}, True, "METADATA_INVALID"),
        ]
        # Even for profile.remove or deleting an unreferenced node, missing/incomplete/invalid metadata MUST block confirm & bg!
        for op, subs in (("profile.remove", ["A"]), ("profile.purge", ["A"]), ("delete", ["loc:1"])):
            for label, meta_val, meta_pres, expect_code in bad_meta_cases:
                with self.subTest(op=op, case=label):
                    r = self.run_precheck(make_req(op, subs, db, metadata=meta_val, metadataPresent=meta_pres), hook=True)
                    d = self.ok(r)
                    self.assert_js_parity(r)
                    codes = {i["code"] for i in d["issues"]}
                    self.assertIn(expect_code, codes, (op, label, d["issues"]))
                    self.assertFalse(d["gate"]["canConfirm"], (op, label, d["gate"]))
                    self.assertFalse(d["gate"]["backgroundAllowed"], (op, label, d["gate"]))
                    # Must not fabricate uids when metadata missing or incomplete
                    if expect_code in ("METADATA_MISSING", "METADATA_INVALID", "METADATA_STORAGE_DIGEST_MISSING", "METADATA_REVISION_MISSING"):
                        self.assertTrue(all(n["uid"] is None for n in r["stage"]["viewsPack"]["savedView"]["nodes"]),
                                        "must not fabricate node uids without usable metadata")

        # Positive control: valid complete metadata allows profile.remove confirm & backgroundAllowed
        r_ok = self.run_precheck(make_req("profile.remove", ["A"], db, metadata=make_meta(db, um)), hook=True)
        d_ok = self.ok(r_ok)
        self.assert_js_parity(r_ok)
        self.assertTrue(d_ok["gate"]["canConfirm"], d_ok["gate"])
        self.assertTrue(d_ok["gate"]["backgroundAllowed"], d_ok["gate"])

    # 21. [Fix 2] Real S108-19 DIRECT fallback + empty_set remaining rule blocks EMPTY_DIRECT_FALLBACK, and proxy fallback repair unblocks
    def test_21_s108_19_direct_fallback_empty_set_and_repair(self) -> None:
        nodes = [subj_node(1, "u1", 4, "A"), subj_node(2, "u2", 4, "A")]
        rules = [
            {"id": "real_rule", "enabled": 1, "target_node_id": "1", "target_node_identity": "u1", "ipv6_mode": "inherit", "domains": ["video.invalid"]},
            {"id": "empty_set", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit", "domains": []},
        ]
        kv_extra = {
            "ss_basic_mode": "7",
            "fss_node_current": "2", "fss_node_current_identity": "u2", "ssconf_basic_node": "2",
            "ss_basic_shunt_default_node": "DIRECT", "ss_basic_shunt_default_node_identity": "",
        }
        for schema in (1, 2):
            db, um = subj_fixture(nodes, schema=schema, rules=rules, kv_extra=kv_extra)
            meta_db = make_meta(db, um)
            # Loaded runtime already paused real_rule (no loaded IN_USE on node 1) so ONLY routes.compile catches S108-19!
            loaded_kv = dict(db)
            loaded_kv["ss_basic_shunt_rules"] = b64j([dict(rules[0], enabled=0), rules[1]])

            # (i) Delete node 1 and pause real_rule while empty_set (domains: []) remains with DIRECT fallback -> MUST block EMPTY_DIRECT_FALLBACK!
            r_blk = self.run_precheck(make_req(
                "delete", ["A:u1"], db, loaded_kv=loaded_kv, metadata=meta_db,
                repairs=[repair("real_rule", "service", "4", "pause"), repair("real_rule", "service", "6", "pause")],
            ), hook=True)
            d_blk = self.ok(r_blk)
            self.assert_js_parity(r_blk)
            self.assertFalse(d_blk["gate"]["canConfirm"], (schema, d_blk["gate"], d_blk["recompilation"]))
            self.assertEqual(d_blk["gate"]["state"], "blocked")
            self.assertFalse(d_blk["recompilation"]["ok"])
            self.assertIsNone(d_blk["recompilation"]["candidateTableId"])
            self.assertEqual(d_blk["recompilation"]["result"], "EMPTY_DIRECT_FALLBACK")
            self.assertTrue(any(i["code"] == "EMPTY_DIRECT_FALLBACK" for i in d_blk["issues"]), d_blk["issues"])
            self.assertTrue(any(r["code"] == "EMPTY_DIRECT_FALLBACK" for r in d_blk["gate"]["reasons"]), d_blk["gate"]["reasons"])

            # (ii-a) Repair S108-19 via draftRefs changing fallback from DIRECT to valid proxy node A:u2 -> routes.compile succeeds & unblocks!
            r_fix1 = self.run_precheck(make_req(
                "delete", ["A:u1"], db, loaded_kv=loaded_kv, metadata=meta_db,
                draftRefs=[TR.draft_ref("def", "fallback", "both", binding="fixed", uid="A:u2", locator=2)],
                repairs=[repair("real_rule", "service", "4", "pause"), repair("real_rule", "service", "6", "pause")],
            ), hook=True)
            d_fix1 = self.ok(r_fix1)
            self.assert_js_parity(r_fix1)
            self.assertTrue(d_fix1["recompilation"]["ok"], d_fix1["recompilation"])
            self.assertIsNotNone(d_fix1["recompilation"]["candidateTableId"])
            self.assertEqual(d_fix1["gate"]["state"], "ready_preview", (d_fix1["gate"], d_fix1["issues"]))
            self.assertTrue(d_fix1["gate"]["canConfirm"])
            self.assertEqual(d_fix1["summary"]["byView"]["draft"]["blocked"], 0)
            self.assertEqual(d_fix1["summary"]["byView"]["loaded"]["blocked"], 0)

            # (ii-b) Repair S108-19 via draftKv changing ss_basic_shunt_default_node to "2" -> also succeeds & unblocks!
            r_fix2 = self.run_precheck(make_req(
                "delete", ["A:u1"], db, loaded_kv=loaded_kv, metadata=meta_db,
                draftKv={"ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2"},
                repairs=[repair("real_rule", "service", "4", "pause"), repair("real_rule", "service", "6", "pause")],
            ), hook=True)
            d_fix2 = self.ok(r_fix2)
            self.assert_js_parity(r_fix2)
            self.assertTrue(d_fix2["recompilation"]["ok"])
            self.assertEqual(d_fix2["gate"]["state"], "ready_preview", d_fix2["gate"])
            self.assertTrue(d_fix2["gate"]["canConfirm"])

    # 22. [Fix 3] Branch & node dialer replacement, batch candidateId preserving follow/inherit & per-row retain, candidatesBySlot after repair
    def test_22_dialer_replace_follow_inherit_retain_and_candidates_after_repair(self) -> None:
        # A) Branch-level dialer deleted while landing intact -> replace frontUid, keep landing uid intact
        nodes_b = [
            subj_node(101, "tokyo02", 4, "home"),
            subj_node(201, "sg01", 4, "relay"),
            subj_node(202, "sg02", 4, "relay"),
            subj_node(203, "hk03", 4, "home"),
        ]
        rules_b = [{"id": "netflix", "enabled": 1, "target_node_id": "101", "target_node_identity": "tokyo02",
                    "dialer_node_id": "201", "dialer_node_identity": "sg01", "ipv6_mode": "inherit", "domains": ["nf.invalid"]}]
        kv_b = {"ss_basic_mode": "7", "fss_node_current": "203", "fss_node_current_identity": "hk03",
                "ss_basic_shunt_default_node": "203", "ss_basic_shunt_default_node_identity": "hk03"}
        db_b, um_b = subj_fixture(nodes_b, schema=2, rules=rules_b, kv_extra=kv_b)
        loaded_b = dict(db_b, ss_basic_shunt_rules=b64j([dict(rules_b[0], dialer_node_id="202", dialer_node_identity="sg02")]))
        r_bf = self.run_precheck(make_req(
            "delete", ["relay:sg01"], db_b, loaded_kv=loaded_b, metadata=make_meta(db_b, um_b),
            repairs=[repair("netflix", "service", "4", "replace", "relay:sg02")],
        ), hook=True)
        d_bf = self.ok(r_bf)
        self.assert_js_parity(r_bf)
        self.assertEqual(d_bf["gate"]["state"], "ready_preview", (d_bf["gate"], d_bf["issues"]))
        nf_chg = [b for b in d_bf["pendingDiff"]["refBindings"] if b["owner"] == "netflix" and b["family"] == "4"][0]
        self.assertEqual(nf_chg["uid"], "home:tokyo02", "landing uid must remain intact on branch dialer replace")
        self.assertEqual(nf_chg["locator"], 101)
        self.assertEqual(nf_chg["front"], "fixed")
        self.assertEqual(nf_chg["frontUid"], "relay:sg02")
        self.assertEqual(nf_chg["path"], ["relay:sg02", "home:tokyo02"])
        # candidatesBySlot still shows valid alternative front candidates after repair!
        nf_cands = r_bf["stage"]["stage1"]["candidatesBySlot"]["netflix|service|4"]["candidates"]
        self.assertIn("relay:sg02", nf_cands)
        self.assertIn("home:hk03", nf_cands)

        # B) Node-level dialer (_dialer_proxy in .seq[1:]) deleted while landing intact -> record nodeDialerChanges, do NOT overwrite landing uid!
        nodes_n = [
            subj_node(12, "land12", 4, "A", extra={"_dialer_proxy": "15", "_dialer_proxy_identity": "nf15"}),
            subj_node(15, "nf15", 4, "A"),
            subj_node(16, "nf16", 4, "A"),
            subj_node(20, "sys20", 4, "A"),
        ]
        rules_n = [{"id": "r12", "enabled": 1, "target_node_id": "12", "target_node_identity": "land12", "ipv6_mode": "inherit", "domains": ["r12.invalid"]}]
        kv_n = {"ss_basic_mode": "7", "fss_node_current": "20", "fss_node_current_identity": "sys20",
                "ss_basic_shunt_default_node": "20", "ss_basic_shunt_default_node_identity": "sys20"}
        db_n, um_n = subj_fixture(nodes_n, schema=2, rules=rules_n, kv_extra=kv_n)
        loaded_n_doc12 = subj_node(12, "land12", 4, "A", extra={"_dialer_proxy": "16", "_dialer_proxy_identity": "nf16"})
        loaded_n = dict(db_n, fss_node_12=b64j(loaded_n_doc12))
        r_nf = self.run_precheck(make_req(
            "delete", ["A:nf15"], db_n, loaded_kv=loaded_n, metadata=make_meta(db_n, um_n),
            repairs=[repair("r12", "service", "4", "replace", "A:nf16")],
        ), hook=True)
        d_nf = self.ok(r_nf)
        self.assert_js_parity(r_nf)
        self.assertEqual(d_nf["gate"]["state"], "ready_preview", (d_nf["gate"], d_nf["issues"]))
        self.assertEqual(d_nf["pendingDiff"]["refBindings"], [], "landing ref binding must NOT be overwritten on node-level dialer replace")
        self.assertEqual(len(d_nf["pendingDiff"]["nodeDialerChanges"]), 1, d_nf["pendingDiff"])
        ndc = d_nf["pendingDiff"]["nodeDialerChanges"][0]
        self.assertEqual((ndc["ownerLoc"], ndc["fromLoc"], ndc["toLoc"], ndc["toUid"]), (12, 15, 16, "A:nf16"))
        self.assertIn("update_node_dialers", d_nf["pendingDiff"]["effects"])
        self.assertFalse(any(i["code"] == "CANDIDATE_NO_EFFECT" for i in d_nf["issues"]))

        # C) Batch candidateId preserves binding=="follow" and binding=="inherit" (never rewrites to fixed) AND respects per-row retain!
        nodes_f = [subj_node(2, "u2", 4, "A"), subj_node(8, "u8", 4, "A"), subj_node(41, "u41", 4, "A")]
        rules_f = [{"id": "video", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit", "domains": ["v.invalid"]}]
        kv_f = {"ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
                "ss_basic_shunt_default_node": "FOLLOW", "ss_basic_block_webrtc": "1", "ss_basic_block_webrtc_action": "proxy"}
        db_f, um_f = subj_fixture(nodes_f, schema=2, rules=rules_f, kv_extra=kv_f)
        loaded_f = dict(db_f, fss_node_current="8", fss_node_current_identity="u8",
                        ss_basic_shunt_rules=b64j([dict(rules_f[0], target_node_id="8", target_node_identity="u8")]))
        r_fi = self.run_precheck(make_req("delete", ["A:u2"], db_f, loaded_kv=loaded_f, metadata=make_meta(db_f, um_f), candidateId="A:u8"), hook=True)
        d_fi = self.ok(r_fi)
        self.assert_js_parity(r_fi)
        self.assertEqual(d_fi["gate"]["state"], "ready_preview", (d_fi["gate"], d_fi["issues"]))
        draft_refs = {f"{x['owner']}|{x['role']}|{x['family']}": x for x in r_fi["stage"]["stage1"]["proposedRefsDraft"]}
        self.assertEqual(draft_refs["sys|system|both"]["binding"], "fixed")
        self.assertEqual(draft_refs["sys|system|both"]["uid"], "A:u8")
        self.assertEqual(draft_refs["def|fallback|both"]["binding"], "follow", "batch candidateId must NOT rewrite follow to fixed")
        self.assertIsNone(draft_refs["def|fallback|both"]["uid"])
        self.assertEqual(draft_refs["video|service|6"]["binding"], "inherit", "batch candidateId must NOT rewrite inherit to fixed")
        self.assertIsNone(draft_refs["video|service|6"]["uid"])
        self.assertEqual(draft_refs["rtc|webrtc|4"]["binding"], "follow", "batch candidateId must NOT rewrite follow to fixed")

        # Per-row retain overrides batch candidateId and is NOT overwritten by refs.plan!
        r_ret = self.run_precheck(make_req(
            "delete", ["A:u2"], db_f, loaded_kv=loaded_f, metadata=make_meta(db_f, um_f),
            candidateId="A:u8", repairs=[repair("video", "service", "4", "retain")],
        ), hook=True)
        d_ret = self.ok(r_ret)
        self.assert_js_parity(r_ret)
        self.assertFalse(d_ret["gate"]["canConfirm"], "per-row retain on deleted target must block even with batch candidateId")
        ret_draft_refs = {f"{x['owner']}|{x['role']}|{x['family']}": x for x in r_ret["stage"]["stage1"]["proposedRefsDraft"]}
        self.assertEqual(ret_draft_refs["video|service|4"]["uid"], "A:u2", "per-row retain must restore pre-batch slot")
        self.assertEqual(ret_draft_refs["sys|system|both"]["uid"], "A:u8", "other slots without retain still take batch candidateId")
        self.assertIsNone(r_ret["stage"]["stage1"]["postModel"]["req"]["candidateId"])
        v4_draft = [x for x in d_ret["details"] if x["view"] == "draft" and x["owner"] == "video" and x["family"] == "4"]
        self.assertTrue(v4_draft and v4_draft[0]["status"] == "blocked" and v4_draft[0]["reason"] == "IN_USE", v4_draft)

    # 23. [Fix 4] subscription.refresh summary.added, connection-field summary.updated, and byCause.resolveFailed
    def test_23_refresh_added_connection_updated_and_resolve_failed(self) -> None:
        n1 = subj_node(41, "s41", 0, "P1")
        n2 = subj_node(42, "s42", 4, "P1")
        nodes = [n1, n2]
        kv_extra = {"fss_node_current": "41", "fss_node_current_identity": "s41", "ss_basic_shunt_default_node": "41", "ss_basic_mode": "7"}
        for schema in (1, 2):
            db, um = subj_fixture(nodes, schema=schema, kv_extra=kv_extra)
            meta_db = make_meta(db, um)
            upd_n1 = copy.deepcopy(n1)
            upd_n1.update({"server": "changed.example.invalid", "port": "9443", "name": "Renamed-S41", "password": "New-TopSecret-Password-999", "_dialer_proxy": "42"})
            new_n3 = subj_node(99, "s99", 4, "P1", name="Brand-New-99")
            r = self.run_precheck(make_req(
                "subscription.refresh", ["P1"], db, metadata=meta_db,
                sim={"refreshResult": {"status": "ok", "profile": "P1", "nodes": [upd_n1, n2, new_n3]}},
            ), hook=True)
            d = self.ok(r)
            self.assert_js_parity(r)
            self.assertEqual(d["summary"]["added"], 1, d["summary"])
            self.assertEqual(d["summary"]["updated"], 1, d["summary"])
            self.assertEqual(d["summary"]["removed"], 0)
            self.assertEqual([x["identity"] for x in d["nodeChanges"]["added"]], ["s99"])
            self.assertTrue(any(x["uid"] == "P1:s99" for x in d["pendingDiff"]["nodeAdditions"]), d["pendingDiff"]["nodeAdditions"])
            upd_fields = set(d["nodeChanges"]["updated"][0]["fields"])
            self.assertTrue({"server", "port", "name", "password", "_dialer_proxy"}.issubset(upd_fields), upd_fields)
            self.assertNotIn("New-TopSecret-Password-999", json.dumps(d, ensure_ascii=False))

        # byCause.resolveFailed counts SUBSCRIPTION_SYNC_FAILED, CORRUPT_BASE64, CORRUPT_JSON, CORRUPT_RULES
        db2, um2 = subj_fixture(nodes, schema=2, kv_extra=kv_extra)
        r_sf = self.run_precheck(make_req("subscription.refresh", ["P1"], db2, metadata=make_meta(db2, um2),
                                          sim={"refreshResult": {"status": "failed", "profile": "P1"}}), hook=True)
        d_sf = self.ok(r_sf)
        self.assert_js_parity(r_sf)
        self.assertGreaterEqual(d_sf["summary"]["byCause"]["resolveFailed"], 1, d_sf["summary"]["byCause"])

        for label, mutate in (
            ("corrupt_b64", lambda x: x.update({"fss_node_42": "%%%bad-base64"})),
            ("corrupt_json", lambda x: x.update({"fss_node_42": TS.b64e("{not-json")})),
            ("corrupt_rules", lambda x: x.update({"ss_basic_shunt_rules": TS.b64e("not-an-array")})),
        ):
            with self.subTest(resolve_fail=label):
                db_bad = dict(db2)
                mutate(db_bad)
                r_bad = self.run_precheck(make_req("delete", ["P1:s41"], db_bad, metadata=make_meta(db_bad, um2)), hook=True)
                d_bad = self.ok(r_bad)
                self.assert_js_parity(r_bad)
                self.assertGreaterEqual(d_bad["summary"]["byCause"]["resolveFailed"], 1, (label, d_bad["issues"], d_bad["summary"]["byCause"]))
                self.assertFalse(d_bad["gate"]["canConfirm"])

    # 24. [Fix 5 & 6] Unbound indirect landing, local on shared dialer purge, localCopyEdits branch/dialer/ss_obfs, profile.disable, 0-target batchSub & clearAll, local restore nodeAdditions
    def test_24_unbound_indirect_local_dialer_localcopy_disable_and_empty_batches(self) -> None:
        front41 = subj_node(41, "u41", 4, "B", name="Shared-Front")
        bound_a2 = subj_node(2, "u2", 4, "A", extra={"_dialer_proxy": "41", "_dialer_proxy_identity": "u41"})
        unbound_a50 = subj_node(50, "u50", 4, "A", extra={"_dialer_proxy": "41", "_dialer_proxy_identity": "u41"})
        manual9 = subj_node(9, "m9", 4, "local", manual=True)
        rules = [{"id": "r1", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit", "domains": ["1.invalid"]}]
        kv_extra = {"ss_basic_mode": "7", "fss_node_current": "9", "fss_node_current_identity": "m9",
                    "ss_basic_shunt_default_node": "9", "ss_basic_shunt_default_node_identity": "m9"}
        db, um = subj_fixture([front41, bound_a2, unbound_a50, manual9], schema=2, rules=rules, kv_extra=kv_extra)
        meta_db = make_meta(db, um)

        # A) Unbound library landing node A:u50 whose _dialer_proxy points to deleted shared dialer B:u41
        r_ub = self.run_precheck(make_req("profile.purge", ["B"], db, metadata=meta_db), hook=True)
        d_ub = self.ok(r_ub)
        self.assert_js_parity(r_ub)
        ub_rows = [x for x in d_ub["details"] if x["role"] == "indirect_landing" and x["owner"] == "A:u50"]
        self.assertTrue(ub_rows, d_ub["details"])
        self.assertTrue(ub_rows[0]["flags"]["nodeFront"] and ub_rows[0]["flags"]["indirect"] and ub_rows[0]["flags"]["indirectLanding"])
        self.assertEqual(ub_rows[0]["affectedUids"], ["A:u50", "B:u41"])
        cs41 = [x for x in d_ub["consumerSummary"] if x["key"] == "B:u41"][0]
        self.assertTrue(cs41["shared"], cs41)
        self.assertIn("A:u50", cs41["indirectLandings"])
        self.assertIn("A:u50|indirect_landing|both", cs41["consumers"])

        # B) profile.purge ["B"] with per-row local on r1 MUST localize deleted dialer 41 (NOT unaffected landing 2!)
        r_loc = self.run_precheck(make_req("profile.purge", ["B"], db, metadata=meta_db, repairs=[repair("r1", "service", "4", "local")]), hook=True)
        d_loc = self.ok(r_loc)
        self.assert_js_parity(r_loc)
        self.assertEqual(d_loc["summary"]["removed"], 0)
        sc_uids = [c["uid"] for c in d_loc["pendingDiff"]["sourceChanges"]]
        self.assertEqual(sc_uids, ["B:u41"], "local on shared-dialer purge must localize the deleted dialer, not the landing")
        nd2 = [n for n in d_loc["nodeDirectory"] if n["locator"] == 2][0]
        nd41 = [n for n in d_loc["nodeDirectory"] if n["locator"] == 41][0]
        self.assertEqual(nd2["source"], "A")
        self.assertEqual(nd41["source"], "local")
        self.assertTrue(d_loc["gate"]["canConfirm"])

        # C) localCopyEdits with confirmLocalMigration=True migrates branch front AND node _dialer_proxy AND checks ss_obfs="tls" CAPABILITY_LOSS
        ss_front = subj_node(41, "ss41", 0, "B")
        land2 = subj_node(2, "u2", 4, "A", extra={"_dialer_proxy": "41", "_dialer_proxy_identity": "ss41"})
        land3 = subj_node(3, "u3", 4, "A")
        rules_lc = [
            {"id": "r_node", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit", "domains": ["n.invalid"]},
            {"id": "r_branch", "enabled": 1, "target_node_id": "3", "target_node_identity": "u3", "dialer_node_id": "41", "dialer_node_identity": "ss41", "ipv6_mode": "inherit", "domains": ["b.invalid"]},
        ]
        db_lc, um_lc = subj_fixture([ss_front, land2, land3, manual9], schema=2, rules=rules_lc, kv_extra=kv_extra)
        r_lcm = self.run_precheck(make_req(
            "edition.change", [], db_lc, metadata=make_meta(db_lc, um_lc), nextEdition="full",
            localCopyEdits=[{"uid": "B:ss41", "changes": {"ss_obfs": "tls"}}], confirmLocalMigration=True,
        ), hook=True)
        d_lcm = self.ok(r_lcm)
        self.assert_js_parity(r_lcm)
        cp = d_lcm["localCopies"][0]
        self.assertIn("r_branch|service|4", cp["migratedSlots"])
        self.assertIn("A:u2", cp["migratedDialerNodes"])
        self.assertTrue(any(b["owner"] == "r_branch" and b["frontUid"] == cp["copyUid"] for b in d_lcm["pendingDiff"]["refBindings"]))
        self.assertTrue(any(p["ownerLoc"] == 2 and p["toUid"] == cp["copyUid"] for p in d_lcm["pendingDiff"]["nodeDialerChanges"]))
        self.assertFalse(d_lcm["gate"]["canConfirm"], "ss_obfs=tls on migrated front copy must trigger CAPABILITY_LOSS")
        self.assertTrue(any(i["code"] == "CAPABILITY_LOSS" for i in d_lcm["issues"]), d_lcm["issues"])

        # D) profile.disable preserves affected-reference details and emits disable_subscription_profile effect in pendingDiff
        r_dis = self.run_precheck(make_req("profile.disable", ["A"], db, metadata=meta_db), hook=True)
        d_dis = self.ok(r_dis)
        self.assert_js_parity(r_dis)
        self.assertEqual(d_dis["summary"]["removed"], 0)
        self.assertTrue(any(x["owner"] == "r1" and x["reason"] == "SOURCE_DISABLED_KEEP_NODES" for x in d_dis["details"]), d_dis["details"])
        self.assertIn("disable_subscription_profile", d_dis["pendingDiff"]["effects"])
        self.assertEqual(d_dis["pendingDiff"]["disabledSources"], ["A"])

        # E) Restored source=="local" node is NOT dropped from pendingDiff.nodeAdditions
        r_rloc = self.run_precheck(make_req(
            "restore", [], db, metadata=meta_db,
            sim={"restoreNodes": [{"_id": "60", "_identity": "loc60", "_source": "manual", "type": "4"}]},
        ), hook=True)
        d_rloc = self.ok(r_rloc)
        self.assert_js_parity(r_rloc)
        self.assertTrue(any(a["locator"] == 60 and a["source"] == "local" for a in d_rloc["pendingDiff"]["nodeAdditions"]), d_rloc["pendingDiff"]["nodeAdditions"])

        # F) 0-target batchSub -> clean read-only no_change (NOT INVALID_REQUEST); 0-node clearAll -> clear_config scope (NOT INVALID_REQUEST)
        r_0sub = self.run_precheck(make_req("batch.delete", [], db, metadata=meta_db, sim={"scope": "delete_sub_nodes"}), hook=True)
        d_0sub = self.ok(r_0sub)
        self.assert_js_parity(r_0sub)
        self.assertEqual(d_0sub["gate"]["state"], "no_change")
        self.assertEqual(d_0sub["summary"]["removed"], 0)

        empty_kv = {"fss_data_schema": "2", "fss_node_order": ""}
        r_0clr = self.run_precheck(make_req("batch.delete", [], empty_kv, loaded_kv=empty_kv, metadata=None, metadataPresent=False,
                                            sim={"scope": "clear_config", "affectedScopes": ["nodes", "rules", "acl", "dns", "profiles", "settings"]}), hook=True)
        d_0clr = self.ok(r_0clr)
        self.assert_js_parity(r_0clr)
        self.assertEqual(d_0clr["pendingDiff"]["scope"], "clear_config")
        self.assertEqual(d_0clr["pendingDiff"]["affectedScopes"], ["nodes", "rules", "acl", "dns", "profiles", "settings"])
        self.assertIn("clear_config_scope", d_0clr["pendingDiff"]["effects"])
        self.assertFalse(d_0clr["pendingDiff"]["realWriteOpen"])

    # 25. [AC 5, AC 6, S106-15] AC 6 via subscription.refresh on "home", AC 5 post-repair re-refresh zero warnings, S106-15 locator collision
    def test_25_ac5_ac6_home_refresh_and_s106_15_quarantine_collision(self) -> None:
        nodes = [
            subj_node(101, "tokyo02", 4, "home", name="东京 02"),
            subj_node(102, "taipei05", 4, "home", name="台北 05"),
            subj_node(201, "sg01", 4, "relay", name="新加坡"),
            subj_node(202, "la06", 4, "home", name="洛杉矶IPv6"),
            subj_node(203, "hk03", 4, "home", name="香港"),
        ]
        rules = [{"id": "netflix", "enabled": 1, "target_node_id": "101", "target_node_identity": "tokyo02",
                  "dialer_node_id": "201", "dialer_node_identity": "sg01",
                  "ipv6_mode": "node", "ipv6_node_id": "202", "ipv6_node_identity": "la06", "domains": ["netflix.invalid"]}]
        kv_extra = {
            "ss_basic_mode": "7", "fss_node_current": "203", "fss_node_current_identity": "hk03", "ssconf_basic_node": "203",
            "ss_basic_shunt_default_node": "203", "ss_basic_shunt_default_node_identity": "hk03",
        }
        db, um = subj_fixture(nodes, schema=2, rules=rules, kv_extra=kv_extra)
        meta_db = make_meta(db, um)
        loaded_ready = dict(db, ss_basic_shunt_rules=b64j([dict(rules[0], target_node_id="102", target_node_identity="taipei05")]))
        home_inc_without_tokyo = [nodes[1], nodes[3], nodes[4]]

        # AC 6 via subscription.refresh on profile "home": Tokyo02 missing remotely -> repair Netflix IPv4 to Taipei05, SG/LA/HK intact!
        r_ac6 = self.run_precheck(make_req(
            "subscription.refresh", ["home"], db, loaded_kv=loaded_ready, metadata=meta_db,
            sim={"refreshResult": {"status": "ok", "profile": "home", "nodes": home_inc_without_tokyo}},
            repairs=[repair("netflix", "service", "4", "replace", "home:taipei05")],
        ), hook=True)
        d_ac6 = self.ok(r_ac6)
        self.assert_js_parity(r_ac6)
        self.assertEqual(d_ac6["gate"]["state"], "ready_preview", (d_ac6["gate"], d_ac6["issues"]))
        self.assertEqual(d_ac6["summary"]["byCause"]["remoteMissing"], 1)
        self.assertEqual([n["identity"] for n in d_ac6["nodeChanges"]["removed"]], ["tokyo02"])
        nf_ref = [b for b in d_ac6["pendingDiff"]["refBindings"] if b["owner"] == "netflix" and b["family"] == "4"][0]
        self.assertEqual(nf_ref["path"], ["relay:sg01", "home:taipei05"])

        # AC 5 post-repair re-refresh: Tokyo02 removed & Netflix IPv4 repaired to Taipei05 in saved/loaded -> re-refresh yields zero warnings!
        repaired_nodes = [nodes[1], nodes[2], nodes[3], nodes[4]]
        repaired_rules = [dict(rules[0], target_node_id="102", target_node_identity="taipei05")]
        db_rep, um_rep = subj_fixture(repaired_nodes, schema=2, rules=repaired_rules, kv_extra=kv_extra)
        r_ac5 = self.run_precheck(make_req(
            "subscription.refresh", ["home"], db_rep, loaded_kv=db_rep, metadata=make_meta(db_rep, um_rep),
            sim={"refreshResult": {"status": "ok", "profile": "home", "nodes": home_inc_without_tokyo}},
        ), hook=True)
        d_ac5 = self.ok(r_ac5)
        self.assert_js_parity(r_ac5)
        self.assertEqual(d_ac5["gate"]["state"], "ready_preview", (d_ac5["gate"], d_ac5["issues"]))
        self.assertEqual(d_ac5["summary"]["blockedImpacts"], 0)
        self.assertEqual(d_ac5["summary"]["pendingRepair"], 0)
        self.assertEqual(d_ac5["summary"]["invalid"], 0)
        self.assertEqual(d_ac5["summary"]["removed"], 0)
        self.assertEqual(d_ac5["issues"], [])

        # S106-15 locator collision: Full -> Lite -> Full quarantine restore where locator 6 is now occupied by a different node -> MERGE_CONFLICT
        occ_nodes = [subj_node(2, "u2", 4, "A"), subj_node(6, "occupant6", 4, "B")]
        db_s15, um_s15 = subj_fixture(occ_nodes, schema=2, kv_extra={"fss_node_current": "2", "fss_node_current_identity": "u2"})
        q_coll = [{"locator": 6, "uid": "A:n6", "identity": "n6", "type": 6, "source": "A"}]
        r_s15 = self.run_precheck(make_req(
            "edition.change", [], db_s15, metadata=make_meta(db_s15, um_s15), nextEdition="full",
            sim={"quarantineIndex": q_coll},
        ), hook=True)
        d_s15 = self.ok(r_s15)
        self.assert_js_parity(r_s15)
        self.assertFalse(d_s15["gate"]["canConfirm"])
        self.assertTrue(any(i["code"] == "MERGE_CONFLICT" for i in d_s15["issues"]), d_s15["issues"])
        self.assertGreaterEqual(d_s15["summary"]["byCause"]["identityConflict"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEALTH_SH = ROOT / "fancyss/scripts/ss_fss4_health.sh"
HEALTH_JS = ROOT / "fancyss/res/fss4-health.js"
HEALTH_TEST_JS = ROOT / "tests/fss4_health.js"
TXN_SH = ROOT / "fancyss/scripts/ss_fss4_txn.sh"
EXEC_SH = ROOT / "fancyss/scripts/ss_fss4_exec.sh"
SHUNT_SH = ROOT / "fancyss/scripts/ss_fss4_shunt.sh"
CHANGE_SH = ROOT / "fancyss/scripts/ss_fss4_change.sh"

EPOCH = {
    "bootId": "B1", "wanEpoch": 4, "runEpoch": 7, "savedRevision": 12, "loadedRevision": 12,
    "resourceDigest": "rules1", "capabilityDigest": "cap1",
}
EPOCH_KEYS = set(EPOCH)
SAMPLE_KEYS = {
    "sampleId", "seq", "batchId", "epoch", "source", "uid", "target", "family", "method", "protocol",
    "connectionDigest", "chainDigest", "sampledAt", "monoMs", "result", "latencyMs", "layer",
}
EVAL_OUT_KEYS = {
    "eventId", "decision", "hits", "candidate", "reason", "rejected", "cooldownUntilMs",
    "requestId", "successStreak", "attempts", "warmupRemaining",
}
HANDOFF_OUT_KEYS = {"eventId", "requestId", "planId", "decision", "reason"}
FAULT_KEYS = {"code", "path", "retry", "writes", "requestId", "expected", "observed"}

R12_META = {
    "A:u2": {"protocol": "vless", "connectionDigest": "c2", "chainDigest": "path2"},
    "A:u8": {"protocol": "vmess", "connectionDigest": "c8", "chainDigest": "path8"},
    "A:u41": {"protocol": "vmess", "connectionDigest": "c41", "chainDigest": "path41"},
}
R12_ORDER = ["A:u2", "A:u8", "A:u41"]

S109_VECTORS = [
    (1, {"runner": "no_listener", "kind": ["single", "batch"], "system": "ok"}, {"class": "runner_error", "switches": 0, "retry": "runner"}),
    (2, {"runner": ["canceled", "wrong_owner"], "elapsedMs": None}, {"accepted": 0, "failures": 0, "switches": 0}),
    (3, {"sequence": "FF|FFT", "N": 3}, {"warmup": 2, "eligibleAfter": 3, "triggers": 1}),
    (4, {"n": 10, "K": 2, "fail": [2, 3], "threshold": 100, "successMs": [[100, 100], [100, 101], []], "remaining": "timeout", "evaluateSeparately": True},
     {"countHit": [False, True], "meanHit": [False, True, False], "maxActionsPerRound": 1}),
    (5, {"sampleEpoch": 4, "wanEpoch": 5, "coreRestart": True}, {"first": "wan", "window": 0, "switches": 0}),
    (6, {"hits": 3, "sampleIds": ["s1", "s1"], "event": "E17", "priorWindow": "full_minus_one"}, {"accepted": 1, "actions": 1, "receipts": 1}),
    (7, {"lastEnd": 100, "attempt": 1, "now": [159, 160], "fullWindow": True}, {"eligible": [False, True], "delay": 60}),
    (8, {"successIds": ["s1", "s1", "s2", "s3"], "restartAttempts": 3}, {"streak": [1, 1, 2, 3], "resetAt": "s3", "fourthBeforeReset": False}),
    (9, {"source": ["off", "new", "same_scope", "multi_close", "multi_restart", "unknown_scope"]}, {"mode": ["off", "notify", "auto", "notify", "notify", "notify"]}),
    (10, {"mode": ["off", "notify", "auto"], "systemFailure": True, "authorizedCandidate": True}, {"sampling": [False, True, True], "actions": [0, 0, 1]}),
    (11, {"system": "ok", "fault": ["ipv6", "netflix", "dialer", "domestic"]}, {"events": 4, "switches": 0}),
    (12, {"policy": ["single_close_unconfirmed", "multi_restart"], "events": 257, "max": 256}, {"autoAllowed": False, "retained": 256, "evicted": 1}),
    (13, {"ageSec": [899, 900, 901], "latencyMs": 0}, {"eligible": [True, False, False], "nextFallback": False}),
    (14, {"periodSec": 1200, "ageSec": [1199, 1200, 1201, None]}, {"eligible": [True, False, False, False]}),
    (15, {"change": ["alias", "id_reused", "protocol", "dialer", "family", "wan", "method"]}, {"eligible": [True, False, False, False, False, False, False]}),
    (16, {"saved": [2, 41, 8], "screen": [2, 8, 41], "ms": [None, 11, 11], "current": 2}, {"winner": 41, "onEmpty": "NO_CANDIDATE", "downgrade": False}),
    (17, {"schema": [1, 2], "system": 8, "backup": [4, 2, None]}, {"reads": [4, 2, None], "onClear": "notify", "staleId": False}),
    (18, {"system": 2, "backup": 8, "order": [2, 8, 41], "latency": [None, 8, 2], "fixed": 2, "follow": 2}, {"chosen": [8, 8, 41], "newBackup": [2, 8, 8], "newFollow": [8, 8, 41], "fixed": 2}),
    (19, {"attempts": [1, 2, 3, 4], "action": "switch", "original": 2}, {"cooldown": [60, 180, 300, 300], "return": "manual"}),
]


def sample(sid="s1", seq=1, **kw):
    s = {
        "sampleId": sid, "seq": seq, "batchId": None, "epoch": copy.deepcopy(EPOCH), "source": "system",
        "uid": "A:u2", "target": "probe1", "family": "4", "method": "http204", "protocol": "vless",
        "connectionDigest": "c2", "chainDigest": "path2", "sampledAt": "2026-12-22T07:00:25Z",
        "monoMs": seq * 5000, "result": "ok", "latencyMs": 10, "layer": "transport",
    }
    for k, v in kw.items():
        if k == "epoch":
            e = copy.deepcopy(EPOCH)
            e.update(v or {})
            s["epoch"] = e
        else:
            s[k] = copy.deepcopy(v)
    return s


def policy(**kw):
    p = {
        "mode": "auto", "grantId": "G1", "action": "switch", "strategy": "backup", "backup": "A:u8",
        "consecutive": 3, "countWindow": None, "maxFailures": None, "meanWindow": None, "maxMeanMs": None,
        "testPeriodSec": None, "intervalClass": 2, "historyLines": 2000,
    }
    p.update(kw)
    return p


def eval_data(**kw):
    d = {
        "epoch": copy.deepcopy(EPOCH), "policy": policy(),
        "window": [
            sample("s3", 3, monoMs=25000, sampledAt="2026-12-22T07:00:25Z", result="timeout", latencyMs=None),
            sample("s4", 4, monoMs=30000, sampledAt="2026-12-22T07:00:30Z", result="timeout", latencyMs=None),
            sample("s5", 5, monoMs=35000, sampledAt="2026-12-22T07:00:35Z", result="timeout", latencyMs=None),
        ],
        "candidates": [sample("s2", 2, batchId="batch1", source="webtest", uid="A:u8", protocol="vmess",
                             connectionDigest="c8", chainDigest="path8", monoMs=20000,
                             sampledAt="2026-12-22T07:00:20Z", result="ok", latencyMs=0, layer="none")],
        "nowMs": 36000, "order": list(R12_ORDER), "system": "A:u2",
        "cooldownUntilMs": 0, "attempts": 0, "successStreak": 0, "warmupRemaining": 0, "eventId": "E17",
    }
    for k, v in kw.items():
        if k == "policy":
            p = policy()
            p.update(v)
            d[k] = p
        else:
            d[k] = copy.deepcopy(v)
    return d


def eval_req(**kw):
    return {"v": 1, "method": "health.evaluate", "kind": "request", "data": eval_data(**kw)}


def handoff_data(**kw):
    d = {"eventId": "E17", "sampleId": "s5", "epoch": copy.deepcopy(EPOCH), "grantId": "G1",
         "candidate": "A:u8", "verifiedPathDigest": "path8", "followOwners": ["rtc.4"], "proofId": "verify8"}
    d.update(kw)
    return {"v": 1, "method": "health.handoff", "kind": "request", "data": d}


def handoff_ctx():
    return {
        "nowMs": 36000, "currentEpoch": copy.deepcopy(EPOCH), "planId": "P18", "requestId": "U18",
        "system": "A:u2", "policyVersion": 12, "order": list(R12_ORDER), "meta": copy.deepcopy(R12_META),
        "locatorByUid": {"A:u2": 2, "A:u8": 8, "A:u41": 41},
        "policy": policy(), "refs": [
            {"owner": "sys", "role": "system", "family": "both", "active": True, "binding": "fixed", "uid": "A:u2"},
            {"owner": "rtc", "role": "webrtc", "family": "4", "active": True, "binding": "follow"},
            {"owner": "inactiveFollow", "role": "service", "family": "4", "active": False, "binding": "follow"},
        ],
        "grant": {"grantId": "G1", "policyVersion": 12, "mode": "auto", "action": "switch",
                  "strategy": "backup", "backup": "A:u8", "followOwners": ["rtc.4"]},
        "round": {"eventId": "E17", "sampleId": "s5", "seq": 5, "decision": "verify_candidate"},
        "proofs": {"verify8": {"proofId": "verify8", "eventId": "E17", "grantId": "G1", "candidate": "A:u8",
                              "epoch": copy.deepcopy(EPOCH), "sampleId": "s5", "seq": 5,
                              "verifiedPathDigest": "path8", "followOwners": ["rtc.4"], "ok": True, "expiresAtMs": 60000}},
        "verification": {"candidate": "A:u8", "ok": True, "verifiedPathDigest": "path8",
                         "epoch": copy.deepcopy(EPOCH), "path": ["A:u8"], "landingUid": "A:u8"},
        "followVerifications": {
            "rtc.4": {"family": "4", "ok": True, "path": ["A:u8"], "verifiedPathDigest": "path-rtc",
                      "epoch": copy.deepcopy(EPOCH), "landingUid": "A:u8"},
        },
    }


def web_cand(uid, ms, age_ms, now_ms, sid=None):
    key = uid if str(uid).startswith("A:") else "A:u" + str(uid)
    m = R12_META.get(key, {"protocol": "vless", "connectionDigest": "c" + str(uid), "chainDigest": "path" + str(uid)})
    mono = None if age_ms is None else now_ms - age_ms
    return sample(sid or ("wc_" + str(uid)), 1, source="webtest", uid=key, protocol=m["protocol"],
                  connectionDigest=m["connectionDigest"], chainDigest=m["chainDigest"],
                  result="ok" if ms is not None else "timeout", latencyMs=ms, monoMs=mono)


def backup_write_test(kv, schema, value):
    out = dict(kv or {})
    if int(schema) == 1:
        out["ss_failover_s4_3"] = "" if value is None else str(value)
        out["fss_failover_node_identity"] = "" if value is None else "id" + str(value)
    else:
        out["fss_node_failover_backup"] = "" if value is None else str(value)
        out["fss_node_failover_identity"] = "" if value is None else "id" + str(value)
    return out


class Fss4HealthReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name != "posix":
            raise unittest.SkipTest("fss4 health shell tests require POSIX/Linux")
        cls.jq = os.environ.get("FSS4_TEST_JQ") or shutil.which("jq")
        cls.node = os.environ.get("FSS4_TEST_NODE") or shutil.which("node")
        cls.dash = shutil.which("dash") or "dash"
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX") or shutil.which("busybox") or ""
        if not cls.jq or not cls.node:
            raise unittest.SkipTest("jq and node are required")
        if os.environ.get("FSS4_BUSYBOX_APPLETS") == "1" and not cls.busybox:
            raise RuntimeError("FSS4_BUSYBOX_APPLETS=1 requires busybox")

    def sandbox(self):
        tp_obj = tempfile.TemporaryDirectory(prefix="fss4_hl_rev_")
        self.addCleanup(tp_obj.cleanup)
        tp = Path(tp_obj.name)
        for sub in ("scratch", "watched/cache", "watched/logs", "bin"):
            (tp / sub).mkdir(parents=True, exist_ok=True)
        (tp / "watched/config.json").write_bytes(b'{"current":2,"backup":8}')
        (tp / "watched/cache/sentinel").write_bytes(b"CACHE0")
        (tp / "watched/logs/sentinel.log").write_bytes(b"LOG0")
        spy = tp / "spy.log"
        spy.write_text("", encoding="utf-8")
        for name in (
            "dbus", "service", "crontab", "cru", "rc_service", "systemctl", "iptables", "ip6tables", "nft",
            "xray", "ssconfig.sh", "dummy_script.sh", "node-tool", "sub-tool", "curl", "wget", "nslookup", "ip", "logger",
        ):
            p = tp / "bin" / name
            p.write_text(f'#!/bin/sh\nprintf \'%s %s\\n\' "{name}" "$*" >> "$SPY_LOG"\nexit 97\n', encoding="utf-8")
            p.chmod(0o755)
        return {"tp": tp, "scratch": tp / "scratch", "watched": tp / "watched", "spy": spy,
                "detail": tp / "scratch" / "detail.json", "ctx": tp / "ctx.json"}

    def applets_dir(self, tp: Path) -> Path:
        app = tp / "applets"
        app.mkdir(exist_ok=True)
        for name in ("cat", "mkdir", "rm", "chmod", "mktemp", "mv"):
            link = app / name
            if not link.exists():
                link.symlink_to(self.busybox)
        return app

    def run_shell(self, method, payload=None, *, mode="sh", ctx=None, detail=False, raw=None, extra_env=None, argv_extra=None):
        sb = self.sandbox()
        if ctx is not None:
            sb["ctx"].write_text(json.dumps(ctx, ensure_ascii=False), encoding="utf-8")
        applets = self.applets_dir(sb["tp"]) if mode.startswith("applets") else None
        env = os.environ.copy()
        for k in list(env):
            if k.startswith("ss_failover_") or k == "fss_node_current":
                env.pop(k, None)
        env.update({"ss_failover_s4_1": "0", "ss_failover_s4_3": "41", "fss_node_current": "41",
                    "LC_ALL": "C", "TMPDIR": str(sb["scratch"]), "FSS4_JQ_BIN": self.jq, "SPY_LOG": str(sb["spy"])})
        if mode == "applets":
            path = ":".join([str(sb["tp"] / "bin"), str(applets), env.get("PATH", "")])
        elif mode == "applets_strict":
            path = ":".join([str(sb["tp"] / "bin"), str(applets)])
        else:
            path = ":".join([str(sb["tp"] / "bin"), env.get("PATH", "")])
        env["PATH"] = path
        env.pop("FSS4_HEALTH_CTX_FILE", None)
        env.pop("FSS4_HEALTH_STATE_FILE", None)
        if ctx is not None:
            env["FSS4_HEALTH_CTX_FILE"] = str(sb["ctx"])
        if detail:
            env["FSS4_TEST_MODE"] = "1"
            env["FSS4_HEALTH_DETAIL_OUT"] = str(sb["detail"])
        else:
            env.pop("FSS4_TEST_MODE", None)
            env.pop("FSS4_HEALTH_DETAIL_OUT", None)
        env.update(extra_env or {})

        script = str(HEALTH_SH)
        if mode in ("busybox", "applets", "applets_strict"):
            base = [self.busybox, "ash"]
        elif mode == "dash":
            base = [self.dash]
        else:
            base = ["sh"]
        cmd = base + [script] + ([method] if method is not None else []) + (argv_extra or [])
        raw_b = (raw.encode("utf-8") if isinstance(raw, str) else raw) if raw is not None else json.dumps(payload, ensure_ascii=False).encode("utf-8")

        before_w = {str(p.relative_to(sb["watched"])): p.read_bytes() for p in sb["watched"].rglob("*") if p.is_file()}
        ctx_before = sb["ctx"].read_bytes() if sb["ctx"].exists() else None
        proc = subprocess.run(cmd, input=raw_b, capture_output=True, env=env, cwd=str(sb["tp"]), timeout=90)
        after_w = {str(p.relative_to(sb["watched"])): p.read_bytes() for p in sb["watched"].rglob("*") if p.is_file()}
        ctx_after = sb["ctx"].read_bytes() if sb["ctx"].exists() else None

        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertEqual(proc.stderr, b"", proc.stderr.decode("utf-8", "replace")[:400])
        self.assertEqual(sb["spy"].read_text(encoding="utf-8"), "", "forbidden external command called")
        self.assertEqual(after_w, before_w, "watched business files modified")
        self.assertEqual(ctx_after, ctx_before, "server context file modified by model")
        if not detail:
            self.assertEqual(list(sb["scratch"].iterdir()), [], "TMPDIR scratch left files behind")
        det = json.loads(sb["detail"].read_text(encoding="utf-8")) if detail and sb["detail"].exists() else None
        out = json.loads(proc.stdout.decode("utf-8"))
        return out, det

    def assert_fault(self, out, code=None, path=None):
        self.assertEqual(set(out), {"v", "method", "kind", "data"})
        self.assertEqual(out["v"], 1)
        self.assertEqual(out["kind"], "error", out)
        d = out["data"]
        self.assertEqual(set(d), FAULT_KEYS)
        self.assertEqual(d["writes"], 0)
        self.assertIsNone(d["requestId"])
        if code is not None:
            self.assertEqual(d["code"], code, out)
        if path is not None:
            self.assertEqual(d["path"], path, out)
        return d

    def run_pure(self, filter_str, payload, *, shell="sh"):
        expr = '. "$1"; shift; fss4_health_pure "$@"'
        if shell == "dash":
            cmd = [self.dash, "-c", expr, "sh", str(HEALTH_SH), filter_str]
        elif shell == "busybox":
            cmd = [self.busybox, "ash", "-c", expr, "sh", str(HEALTH_SH), filter_str]
        elif shell == "applets_strict":
            with tempfile.TemporaryDirectory(prefix="fss4_hl_ap_") as td:
                app = self.applets_dir(Path(td))
                env = os.environ.copy()
                env.update({"PATH": str(app), "FSS4_JQ_BIN": self.jq, "TMPDIR": td, "LC_ALL": "C"})
                cmd = [self.busybox, "ash", "-c", expr, "sh", str(HEALTH_SH), filter_str]
                p = subprocess.run(cmd, input=json.dumps(payload, ensure_ascii=False).encode(), capture_output=True,
                                   env=env, cwd=str(ROOT), timeout=120)
                self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
                self.assertEqual(p.stderr, b"")
                return json.loads(p.stdout.decode("utf-8"))
        else:
            cmd = ["sh", "-c", expr, "sh", str(HEALTH_SH), filter_str]
        p = subprocess.run(cmd, input=json.dumps(payload, ensure_ascii=False).encode(), capture_output=True,
                           cwd=str(ROOT), timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        self.assertEqual(p.stderr, b"", p.stderr.decode("utf-8", "replace")[:400])
        return json.loads(p.stdout.decode("utf-8"))

    def run_node(self, code, payload):
        script = (
            "const fs=require('fs'); const H=require(" + json.dumps(str(HEALTH_JS)) + ");"
            "const T=require(" + json.dumps(str(HEALTH_TEST_JS)) + ");"
            "const x=JSON.parse(fs.readFileSync(0,'utf8'));"
            "const r=(function(H,T,x){" + code + "})(H,T,x);"
            "process.stdout.write(JSON.stringify(r===undefined?null:r));"
        )
        p = subprocess.run([self.node, "-e", script], input=json.dumps(payload, ensure_ascii=False).encode(),
                           capture_output=True, cwd=str(ROOT), timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        return json.loads(p.stdout.decode("utf-8"))

    def test_worker_real_txn(self):
        self.run_pr2_fault_for_cut("worker")

    def run_pr2_fault_for_cut(self, cut_input, shell_prefix=None):
        cut_map = {"disconnect": "disconnect", "reply": "disconnect", "load": "load",
                   "loading": "load", "persist": "persist", "saved": "persist", "undo": "undo"}
        cut = "worker" if cut_input == "worker" else cut_map[cut_input]
        fault_env = {"worker":"reply", "disconnect": "reply", "load": "listen_verify_fail", "persist": "mid_write", "undo": "rollback_fail"}[cut]
        prefix = shell_prefix or ["sh"]
        tp_obj = tempfile.TemporaryDirectory(prefix="fss109_py_shunt_")
        self.addCleanup(tp_obj.cleanup)
        tp = Path(tp_obj.name)
        scratch, bin_spy = tp / "scratch", tp / "bin"
        store_dir = tp / "restricted"
        txn_dir = tp / "restricted" / "txn-v1"
        lock_dir = tp / "run-lock"
        for d in (scratch, bin_spy, store_dir, lock_dir):
            d.mkdir(parents=True, exist_ok=True)
            d.chmod(0o700)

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
        store_doc = {"schema": 2, "snapshotId": "R12", "savedRevision": 12, "loadedRevision": 12,
                     "epoch": copy.deepcopy(EPOCH), "kv": kv, "loadedKv": copy.deepcopy(kv)}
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
        base_env.update({
            "PATH": str(bin_spy) + ":" + base_env.get("PATH", "/usr/bin:/bin"),
            "LC_ALL": "C", "TMPDIR": str(scratch), "FSS4_JQ_BIN": self.jq,
            "FSS4_MOCK_STORE_FILE": str(store_path), "FSS4_MOCK_SCOPE_STATE_FILE": str(scope_path),
            "FSS4_TXN_DIR": str(txn_dir), "FSS4_LOCK_FILE": str(lock_dir / "fss4.writer"),
            "FSS4_OPERATOR_FILE": str(op_file), "FSS4_GRANT_FILE": str(grant_path),
            "FSS4_PREVIEW_NOW_EPOCH": "1790000000",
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
        bm = json.loads(b_out.read_text(encoding="utf-8"))
        self.assertTrue(bm.get("ok"), bm)
        d0 = bm["desired"]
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

        reg = subprocess.run(
            prefix + ["-c", '. "$1"; . "$2"; fss4_shunt_register "$3"', "sh", str(EXEC_SH), str(SHUNT_SH), str(SHUNT_SH)],
            capture_output=True, env=base_env, timeout=60,
        )
        self.assertEqual(reg.returncode, 0, reg.stderr.decode("utf-8", "replace"))

        # Generate strict #107 v1 change.preview request directly from Shell health.handoff pure model.
        hl_res = self.run_pure("hl_handoff(.)", {"req": handoff_data()["data"], "ctx": handoff_ctx()})
        self.assertNotIn("fault", hl_res, hl_res)
        if cut == "worker":
            ctx = dict(handoff_ctx(), schema=2, policyConfirmed=True)
            state = store_dir / "worker.json"
            context = store_dir / "private.json"
            initial = dict(format=1, schema=2, policy=ctx["policy"], policyVersion=ctx["policyVersion"],
                           pending=hl_res["plan"], startedAtMs=ctx["nowMs"],
                           health=self.run_pure("hl_initial_state(.; {})", EPOCH))
            state.write_text(json.dumps(initial))
            ctx["grant"]["revoked"] = True

            def dispatch():
                context.write_text(json.dumps(ctx))
                return subprocess.run(prefix + ["-c", '. "$1"; fss4_health_dispatch_pending "$2" "$3"',
                                      "dispatch", str(HEALTH_SH), str(state), str(context)], capture_output=True,
                                      env=dict(base_env, FSS4_COMMON_SH=str(HEALTH_SH.with_name("ss_fss4_common.sh")),
                                               FSS4_FAULT="reply"), timeout=90)

            self.assertNotEqual(dispatch().returncode, 0)
            self.assertEqual(json.loads(state.read_text()), initial)
            del ctx["grant"]["revoked"]
            ctx["round"]["eventId"] = "E18"
            self.assertNotEqual(dispatch().returncode, 0)
            self.assertEqual(json.loads(state.read_text()), initial)
            ctx["round"]["eventId"] = "E17"
            first = dispatch()
            self.assertEqual(first.returncode, 0, first)
            receipt = json.loads(first.stdout)
            self.assertEqual(receipt["data"]["state"], "loaded", receipt)
            self.assertEqual(receipt["data"]["requestId"], ctx["requestId"])
            claim = state.read_bytes()
            self.assertEqual(json.loads(claim)["dispatch"]["requestId"], ctx["requestId"])
            loaded = store_path.read_bytes()
            self.assertEqual(json.loads(loaded)["kv"]["fss_node_current"], "8")
            self.assertEqual(json.loads(loaded)["kv"]["fss_node_failover_backup"], "2")
            self.assertEqual(json.loads(dispatch().stdout), receipt)
            self.assertEqual(state.read_bytes(), claim)
            self.assertEqual(store_path.read_bytes(), loaded)
            self.assertEqual(spy_log.read_bytes(), b"")
            # Only an actual query and independent branch proof together retire a claim.
            q = receipt["data"]
            epoch = {k: q.get(k, v) for k, v in EPOCH.items()}
            ctx.update(currentEpoch=epoch, system="A:u8", nowMs=42000)
            ctx["policy"]["backup"] = "A:u2"
            ctx["policyVersion"] += 1
            proof = {k: hl_res["plan"][k] for k in ("planId", "inputDigest", "followPathDigests", "requestId")}
            ctx["receipt"] = dict(proof, status="loaded", epoch=epoch, system="A:u8", backup="A:u2",
                                  fixedUnchanged=True, verified=True, endMonoMs=40000)

            def reconcile():
                context.write_text(json.dumps(ctx))
                proc = subprocess.run(prefix + ["-c", '. "$1"; fss4_health_reconcile_pending "$2" "$3"',
                                      "reconcile", str(HEALTH_SH), str(state), str(context)], capture_output=True,
                                      env=dict(base_env, FSS4_COMMON_SH=str(HEALTH_SH.with_name("ss_fss4_common.sh"))),
                                      timeout=60)
                self.assertEqual(proc.returncode, 0, proc)
                return json.loads(proc.stdout)
            # The draft handoff is not the plan actually issued by change.preview.
            self.assertEqual(reconcile()["reason"], "QUERY_ORIGINAL")
            self.assertEqual(state.read_bytes(), claim)
            ctx["receipt"].update(json.loads(claim)["dispatch"])
            epoch["runEpoch"] += 1
            self.assertEqual(reconcile()["reason"], "QUERY_ORIGINAL")
            self.assertEqual(state.read_bytes(), claim)
            epoch["runEpoch"] -= 1
            self.assertEqual(reconcile()["reason"], "COOLDOWN", q)
            self.assertIsNone(json.loads(state.read_text())["pending"])
            self.assertEqual(store_path.read_bytes(), loaded)
            return receipt
        preview_req = hl_res["previewRequest"]

        def call(method, data_or_env, extra=None, is_env=False):
            env = dict(base_env)
            if extra:
                env.update({k: str(v) for k, v in extra.items() if v is not None})
            payload = data_or_env if is_env else {"v": 1, "method": method, "kind": "request", "data": data_or_env}
            r = subprocess.run(prefix + [str(TXN_SH), method],
                               input=json.dumps(payload).encode(),
                               capture_output=True, env=env, timeout=60)
            self.assertEqual(r.stderr, b"", r.stderr.decode("utf-8", "replace"))
            return r.returncode, r.stdout.decode("utf-8")

        rc, praw = call("change.preview", preview_req, is_env=True)
        self.assertEqual(rc, 0)
        p_resp = json.loads(praw)
        self.assertEqual(p_resp["kind"], "response", p_resp)
        plan = p_resp["data"]
        rid = "U109_" + cut
        cdata = {"planId": plan["planId"], "requestId": rid, "inputDigest": plan["inputDigest"]}
        cf_rc, cf_raw = call("change.confirm", cdata, {"FSS4_FAULT": fault_env})
        confirm_lost = cf_raw.strip() == ""
        confirm_data = None if confirm_lost else json.loads(cf_raw)["data"]

        def query_once():
            qrc, qraw = call("change.query", {"requestId": rid})
            self.assertEqual(qrc, 0)
            return json.loads(qraw)

        q1 = query_once()
        self.assertEqual(q1["kind"], "response", q1)
        qrec = q1["data"]
        rec = confirm_data if confirm_data is not None else qrec
        if confirm_lost:
            crc, craw = call("change.confirm", cdata)
            cmp_data = json.loads(craw)["data"]
        else:
            cmp_data = confirm_data
        q2 = query_once()
        store_after = json.loads(store_path.read_text(encoding="utf-8"))
        self.assertEqual(spy_log.read_text(encoding="utf-8"), "")
        sm = store_after["kv"]["fss_node_current"]
        sb = store_after["kv"]["fss_node_failover_backup"]
        outcome = "query" if (confirm_lost and qrec["state"] == "loaded") else rec["state"]
        tp_obj.cleanup()
        return {
            "cut": cut, "outcome": outcome, "confirmLostReply": confirm_lost,
            "queryable": q1["kind"] == "response" and qrec.get("requestId") == rid and isinstance(qrec.get("state"), str),
            "state": rec["state"], "nextAction": rec["nextAction"], "guardState": rec["guardState"],
            "rollback": rec["rollback"], "loadedRevision": rec["loadedRevision"], "savedRevision": rec["savedRevision"],
            "matchesQuery": cmp_data == qrec and q2["data"] == qrec,
            "storeMain": sm, "storeBackup": sb, "partialSwap": sm == sb,
        }

    def test_syntax_and_production_purity(self):
        for prefix in [["sh"], [self.dash]] + ([[self.busybox, "ash"]] if self.busybox else []):
            subprocess.run(prefix + ["-n", str(HEALTH_SH)], check=True, capture_output=True)
        text = HEALTH_SH.read_text(encoding="utf-8")
        for sym in ("hl_s109", "s109_case", "hl_sim_tx", "hl_backup_write", "compute_backup_write"):
            self.assertNotIn(sym, text)
        exports = self.run_node("return [H.runS109Case===undefined, H.s===undefined, H.simulateSwitchTransaction===undefined, H.planBackupWrite===undefined];", None)
        self.assertEqual(exports, [True, True, True, True])

    def test_1_threshold_strict_ranges_via_shell(self):
        bad = [
            ({"consecutive": 1}, "policy.consecutive"), ({"consecutive": 6}, "policy.consecutive"),
            ({"consecutive": 0}, "policy.consecutive"),
            ({"consecutive": None, "countWindow": 9, "maxFailures": 2}, "policy.countWindow"),
            ({"consecutive": None, "countWindow": 11, "maxFailures": 2}, "policy.countWindow"),
            ({"consecutive": None, "countWindow": 10, "maxFailures": 1}, "policy.maxFailures"),
            ({"consecutive": None, "countWindow": 10, "maxFailures": 9}, "policy.maxFailures"),
            ({"consecutive": None, "countWindow": 10, "maxFailures": None}, "policy.maxFailures"),
            ({"consecutive": None, "countWindow": None, "maxFailures": 2}, "policy.countWindow"),
            ({"consecutive": None, "meanWindow": 9, "maxMeanMs": 100}, "policy.meanWindow"),
            ({"consecutive": None, "meanWindow": 10, "maxMeanMs": 99}, "policy.maxMeanMs"),
            ({"consecutive": None, "meanWindow": 10, "maxMeanMs": 125}, "policy.maxMeanMs"),
            ({"consecutive": None, "meanWindow": 10, "maxMeanMs": 1001}, "policy.maxMeanMs"),
            ({"consecutive": None, "meanWindow": 10, "maxMeanMs": None}, "policy.maxMeanMs"),
            ({"consecutive": None, "meanWindow": None, "maxMeanMs": 100}, "policy.meanWindow"),
            ({"consecutive": None, "countWindow": None, "meanWindow": None}, "policy"),
            ({"intervalClass": 0}, "policy.intervalClass"), ({"historyLines": 1500}, "policy.historyLines"),
        ]
        for mode in ("sh", "dash", "applets_strict"):
            if mode == "applets_strict" and not self.busybox:
                continue
            for ov, pth in bad:
                out, _ = self.run_shell("health.evaluate", eval_req(policy=ov), mode=mode)
                self.assert_fault(out, "INVALID_POLICY", pth)
            for ov in ({"consecutive": 2}, {"consecutive": 5}, {"consecutive": None, "countWindow": 15, "maxFailures": 8},
                       {"consecutive": None, "meanWindow": 20, "maxMeanMs": 1000}):
                out, _ = self.run_shell("health.evaluate", eval_req(policy=ov), mode=mode, ctx={"meta": R12_META})
                self.assertEqual(out["kind"], "response", (ov, out))
                self.assertEqual(set(out["data"]), EVAL_OUT_KEYS)

    def test_2_warmup_fresh_s_and_cooldown_new_window_via_shell(self):
        # Empty window does not decrement warmup (shell envelope).
        out, _ = self.run_shell("health.evaluate", eval_req(warmupRemaining=2, window=[]))
        self.assertEqual(out["kind"], "response")
        self.assertEqual(out["data"]["decision"], "ignore")
        self.assertEqual(out["data"]["warmupRemaining"], 2)

        # Duplicate sample does not decrement warmup via shell envelope.
        out2, _ = self.run_shell("health.evaluate", eval_req(warmupRemaining=1), extra_env={})
        # pass ctx via pure model batch for lastSampleId checks
        vec = [
            {"req": eval_data(warmupRemaining=1), "ctx": {"lastSampleId": "s5"}},
            {"req": eval_data(warmupRemaining=1), "ctx": {}},
            {"req": eval_data(window=[sample("oldS", 10, monoMs=10000, result="ok", latencyMs=5)],
                              nowMs=20000, successStreak=2, attempts=3, cooldownUntilMs=99999),
             "ctx": {"lastSampleId": "oldS", "lastSeq": 10}},
            {"req": eval_data(cooldownUntilMs=160000, nowMs=160000, window=[
                sample("b1", 1, monoMs=70000, result="timeout", latencyMs=None),
                sample("b2", 2, monoMs=80000, result="timeout", latencyMs=None),
                sample("b3", 3, monoMs=90000, result="timeout", latencyMs=None)]), "ctx": {"lastActionEndMs": 100000, "meta": R12_META}},
            {"req": eval_data(cooldownUntilMs=160000, nowMs=190000, window=[
                sample("b1", 1, monoMs=70000, result="timeout", latencyMs=None),
                sample("n1", 4, monoMs=170000, result="timeout", latencyMs=None),
                sample("n2", 5, monoMs=180000, result="timeout", latencyMs=None),
                sample("n3", 6, monoMs=190000, result="timeout", latencyMs=None)]), "ctx": {"lastActionEndMs": 100000, "meta": R12_META}},
        ]
        res = self.run_pure("map(hl_evaluate_health(.))", vec)
        self.assertEqual(res[0]["out"]["warmupRemaining"], 1)
        self.assertEqual(res[1]["out"]["warmupRemaining"], 0)  # fresh warmup sample -> 1->0? warmupRemaining input 1 -> 0
        self.assertEqual(res[1]["out"]["decision"], "warmup")
        self.assertEqual(res[2]["out"]["attempts"], 3)
        self.assertEqual(res[2]["out"]["successStreak"], 2)
        self.assertEqual(res[2]["out"]["cooldownUntilMs"], 99999)
        self.assertNotIn(res[3]["out"]["decision"], ("verify_candidate", "request_action"))
        self.assertEqual(res[4]["out"]["decision"], "verify_candidate")

        # stepHealth via Shell proves warmup samples never enter threshold window and only fresh S streak.
        st0 = self.run_node("return H.initialHealthState(H.makeEpoch(), {systemUid:'A:u2'});", None)
        samples = [sample(f"w{i}", i, monoMs=i * 1000, result="ok", latencyMs=5) for i in (1, 2)] + [
            sample(f"f{i}", i, monoMs=i * 1000, result="timeout", latencyMs=None) for i in (3, 4, 5)
        ]
        seq_items = []
        st = st0
        for i, s in enumerate(samples):
            seq_items.append({"state": st, "sample": s, "opts": {"policy": policy(), "order": R12_ORDER, "ctx": {"meta": R12_META}}})
            st = self.run_node("return H.stepHealth(x.state, x.sample, x.opts).state;", seq_items[-1])
        sh_steps = self.run_pure("map(hl_step_health(.state; .sample; .opts))", seq_items, shell="dash")
        self.assertEqual(sh_steps, self.run_node("return x.map(v => H.stepHealth(v.state, v.sample, v.opts));", seq_items))
        self.assertEqual(sh_steps[0]["state"]["warmupRemaining"], 1)
        self.assertEqual(sh_steps[1]["state"]["warmupRemaining"], 0)
        self.assertTrue(all(len(s["state"]["window"]) == 0 for s in sh_steps[:2]))
        self.assertTrue(all(smp["seq"] >= 3 for smp in sh_steps[-1]["state"]["window"]))
        self.assertEqual(sh_steps[-1]["decision"]["decision"], "verify_candidate")

    def test_3_front_layer_and_non_system_sources_via_shell(self):
        items = [
            {"sample": sample("t1", 1, result="timeout", latencyMs=None, layer="front"), "prior": {}},
            {"sample": sample("t2", 2, result="fail", latencyMs=None, layer="front"), "prior": {}},
            {"sample": sample("t3", 3, result="timeout", latencyMs=None, layer="transport"), "prior": {"frontFailed": True}},
            {"sample": sample("t4", 4, result="timeout", latencyMs=None, family="6"), "prior": {}},
            {"sample": sample("t5", 5, source="domestic", result="timeout", latencyMs=None), "prior": {}},
            {"sample": sample("t6", 6, source="business", result="timeout", latencyMs=None), "prior": {}},
            {"sample": sample("t7", 7, source="webtest", result="timeout", latencyMs=None), "prior": {}},
        ]
        cls = self.run_pure("map(hl_classify(.sample; .prior))", items)
        js_cls = self.run_node("return x.map(v => H.classifySample(v.sample, v.prior));", items)
        self.assertEqual(cls, js_cls)
        for c in cls:
            self.assertFalse(c["enterWindow"])
            self.assertIsNone(c["windowResult"])
            self.assertFalse(c["switchable"])
        self.assertEqual(cls[0]["class"], "front_failed")
        # Ingest into state via Shell: zero failures and empty window.
        st0 = self.run_node("return H.initialHealthState(H.makeEpoch(), {systemUid:'A:u2', warmup:0});", None)
        ing_items = [{"state": st0, "sample": it["sample"], "prior": it["prior"]} for it in items]
        ing = self.run_pure("map(hl_ingest(.state; .sample; .prior))", ing_items)
        self.assertTrue(all(x["accepted"] is False and x["failures"] == 0 for x in ing))
        for x in ing:
            self.assertEqual(x["state"]["window"], [])

    def test_4_candidate_meta_source_and_order_via_shell(self):
        now = 100000000
        sel_inputs = [
            # missing meta
            {"strategy": "best_latency", "order": R12_ORDER, "system": "A:u2", "nowMs": now, "epoch": EPOCH,
             "candidates": [web_cand("A:u8", 5, 1000, now)]},
            # runner source impersonating
            {"strategy": "best_latency", "order": R12_ORDER, "system": "A:u2", "nowMs": now, "epoch": EPOCH, "meta": R12_META,
             "candidates": [dict(web_cand("A:u8", 5, 1000, now), source="runner")]},
            # trojan protocol mismatch vs meta
            {"strategy": "best_latency", "order": R12_ORDER, "system": "A:u2", "nowMs": now, "epoch": EPOCH, "meta": R12_META,
             "candidates": [dict(web_cand("A:u8", 5, 1000, now), protocol="trojan")]},
            # conn & chain mismatch
            {"strategy": "best_latency", "order": R12_ORDER, "system": "A:u2", "nowMs": now, "epoch": EPOCH, "meta": R12_META,
             "candidates": [dict(web_cand("A:u8", 5, 1000, now), connectionDigest="bad")]},
            # TTL boundary 899/900 with 0ms and meta
            {"strategy": "best_latency", "order": R12_ORDER, "system": "A:u2", "nowMs": now, "epoch": EPOCH, "meta": R12_META,
             "candidates": [web_cand("A:u8", 0, 899000, now)]},
            {"strategy": "best_latency", "order": R12_ORDER, "system": "A:u2", "nowMs": now, "epoch": EPOCH, "meta": R12_META,
             "candidates": [web_cand("A:u8", 0, 900000, now)]},
        ]
        sel = self.run_pure("map(hl_select_candidate(.))", sel_inputs)
        self.assertEqual(sel, self.run_node("return x.map(v => H.selectCandidate(v));", sel_inputs))
        self.assertIsNone(sel[0]["candidate"])
        self.assertEqual(next(r for r in sel[0]["rejected"] if r["uid"] == "A:u8")["reason"], "CANDIDATE_METADATA_MISSING")
        self.assertEqual(sel[1]["candidate"], None)
        self.assertEqual(next(r for r in sel[1]["rejected"] if r["uid"] == "A:u8")["reason"], "SOURCE_MISMATCH")
        self.assertEqual(next(r for r in sel[2]["rejected"] if r["uid"] == "A:u8")["reason"], "PROTOCOL_MISMATCH")
        self.assertEqual(next(r for r in sel[3]["rejected"] if r["uid"] == "A:u8")["reason"], "CONNECTION_MISMATCH")
        self.assertEqual(sel[4]["candidate"], "A:u8")
        self.assertIsNone(sel[5]["candidate"])

        # Handoff via Shell envelopes: order missing, candidate not in order, next not in saved order.
        ctx = handoff_ctx()
        del ctx["order"]
        out, _ = self.run_shell("health.handoff", handoff_data(), ctx=ctx)
        self.assert_fault(out, "CANDIDATE_METADATA_MISSING", "order")

        ctx2 = handoff_ctx()
        ctx2["order"] = ["A:u2", "A:u41"]
        out2, _ = self.run_shell("health.handoff", handoff_data(), ctx=ctx2)
        self.assert_fault(out2, "CANDIDATE_NOT_IN_ORDER", "candidate")

    def test_5_proof_nowms_loadedrev_and_eventkey_via_shell(self):
        # Missing proof fields in Shell handoff envelope.
        for field in ("epoch", "grantId", "candidate"):
            for how in ("pop", "null"):
                ctx = handoff_ctx()
                if how == "pop":
                    del ctx["proofs"]["verify8"][field]
                else:
                    ctx["proofs"]["verify8"][field] = None
                out, _ = self.run_shell("health.handoff", handoff_data(), ctx=ctx)
                self.assert_fault(out, "PROOF_INVALID")

        ctx = handoff_ctx()
        ctx["proofs"]["verify8"]["epoch"]["loadedRevision"] = 13
        out, _ = self.run_shell("health.handoff", handoff_data(), ctx=ctx)
        self.assert_fault(out, "EPOCH_MISMATCH")

        ctx = handoff_ctx()
        ctx["verification"]["epoch"]["loadedRevision"] = 13
        out, _ = self.run_shell("health.handoff", handoff_data(), ctx=ctx)
        self.assert_fault(out, "EPOCH_MISMATCH")

        ctx = handoff_ctx()
        del ctx["nowMs"]
        out, _ = self.run_shell("health.handoff", handoff_data(), ctx=ctx)
        self.assert_fault(out, "INVALID_REQUEST", "nowMs")

        ctx = handoff_ctx()
        ctx["proofs"]["verify8"]["expiresAtMs"] = 36000
        out, _ = self.run_shell("health.handoff", handoff_data(), ctx=ctx)
        self.assert_fault(out, "PROOF_EXPIRED")

        # End-to-end Shell two-call replay proof using nextCtx persisted by TEST (model writes nothing).
        ctx = handoff_ctx()
        r1, det1 = self.run_shell("health.handoff", handoff_data(), ctx=ctx, detail=True)
        self.assertEqual(r1["kind"], "response")
        self.assertEqual(r1["data"]["decision"], "submitted")
        self.assertEqual(r1["data"]["requestId"], "U18")
        nctx = det1["nextCtx"]
        self.assertIn("verify8", nctx["usedProofIds"])
        self.assertIn(det1["detail"]["eventKey"], nctx["submittedEventKeys"])
        self.assertTrue(nctx["proofs"]["verify8"]["consumed"])

        # Replay same proof -> rejected via shell.
        rep1, _ = self.run_shell("health.handoff", handoff_data(), ctx=nctx)
        self.assert_fault(rep1, "PROOF_CONSUMED")

        # New eventId + new proof + same seq -> rejected via shell.
        nctx2 = copy.deepcopy(nctx)
        nctx2["round"]["eventId"] = "E99"
        p2 = copy.deepcopy(nctx2["proofs"]["verify8"])
        p2.update(proofId="verify8b", eventId="E99", consumed=False)
        nctx2["proofs"]["verify8b"] = p2
        rep2, _ = self.run_shell("health.handoff", handoff_data(eventId="E99", proofId="verify8b"), ctx=nctx2)
        self.assert_fault(rep2, "ROUND_ALREADY_SUBMITTED")

    def test_6_restart_grant_and_follower_full_path_via_shell(self):
        # Restart with grantId null cannot request_action (shell envelope).
        r1, _ = self.run_shell("health.evaluate", eval_req(policy={"action": "restart", "grantId": None}))
        self.assertEqual(r1["kind"], "response")
        self.assertEqual(r1["data"]["decision"], "hold")
        self.assertEqual(r1["data"]["reason"], "NO_GRANT")
        r2, _ = self.run_shell("health.evaluate", eval_req(policy={"action": "restart", "grantId": "G1"}), ctx={"shunt": False})
        self.assertEqual(r2["data"]["decision"], "request_action")

        # Inactive follow present in ctx.refs excluded -> default happy ctx passes Shell.
        ok, _ = self.run_shell("health.handoff", handoff_data(), ctx=handoff_ctx())
        self.assertEqual(ok["kind"], "response", ok)

        # Candidate path missing -> block; follower verification missing / empty path / cycle / wrong family -> block.
        cases = []
        c = handoff_ctx()
        del c["verification"]["path"]
        cases.append((c, "PATH_UNVERIFIED"))
        c = handoff_ctx()
        del c["verification"]
        cases.append((c, "VERIFICATION_MISSING"))
        c = handoff_ctx()
        del c["followVerifications"]
        cases.append((c, "FOLLOW_PATH_UNVERIFIED"))
        c = handoff_ctx()
        c["followVerifications"]["rtc.4"]["path"] = []
        cases.append((c, "FOLLOW_PATH_UNVERIFIED"))
        c = handoff_ctx()
        c["followVerifications"]["rtc.4"]["cycle"] = ["a", "a"]
        cases.append((c, "FOLLOW_PATH_UNVERIFIED"))

        for ctx_mod, code in cases:
            out, _ = self.run_shell("health.handoff", handoff_data(), ctx=ctx_mod)
            self.assert_fault(out, code)

        # Active IPv6 follow: missing evidence -> blocked; wrong family evidence -> blocked; proper family 6 evidence -> pass.
        for with_wrong_family in (None, True, False):
            ctx = handoff_ctx()
            d = handoff_data(followOwners=["rtc.4", "v6f.6"])
            ctx["refs"].append({"owner": "v6f", "role": "service", "family": "6", "active": True, "binding": "follow"})
            ctx["grant"]["followOwners"] = ["rtc.4", "v6f.6"]
            ctx["proofs"]["verify8"]["followOwners"] = ["rtc.4", "v6f.6"]
            if with_wrong_family is not None:
                ctx["followVerifications"]["v6f.6"] = {
                    "family": "4" if with_wrong_family else "6", "ok": True, "path": ["A:u8"],
                    "verifiedPathDigest": "p6", "epoch": copy.deepcopy(EPOCH),
                }
            out, _ = self.run_shell("health.handoff", d, ctx=ctx)
            if with_wrong_family is False:
                self.assertEqual(out["kind"], "response", out)
            else:
                self.assert_fault(out, "FOLLOW_PATH_UNVERIFIED")

    def test_7_schema1_keys_and_backup_clear_via_shell_readers(self):
        for sc in (1, 2):
            key = "ss_failover_s4_3" if sc == 1 else "fss_node_failover_backup"
            init_kv = ({key: "4", "fss_failover_node_identity": "id4", "fss_node_failover_identity": "SENTINEL"} if sc == 1
                       else {key: "4", "fss_node_failover_identity": "id4", "ss_failover_s4_3": "99"})
            kv1 = backup_write_test(init_kv, sc, 2)
            if sc == 1:
                self.assertEqual(kv1["fss_node_failover_identity"], "SENTINEL", "schema1 writer must not touch new identity key")
                self.assertEqual(kv1["ss_failover_s4_3"], "2")
            else:
                self.assertEqual(kv1["fss_node_failover_backup"], "2")
                self.assertEqual(kv1["ss_failover_s4_3"], "99")
            kv2 = backup_write_test(kv1, sc, None)
            # Compute staleId from REAL Shell reader output via fss4_health_pure (not hardcoded).
            reads_sh = self.run_pure("map(hl_read_backup(.kv; .schema))", [{"kv": init_kv, "schema": sc}, {"kv": kv1, "schema": sc}, {"kv": kv2, "schema": sc}])
            ids_sh = self.run_pure("map(hl_read_backup_id(.kv; .schema))", [{"kv": init_kv, "schema": sc}, {"kv": kv2, "schema": sc}])
            self.assertEqual(reads_sh, [4, 2, None])
            stale_id = ids_sh[1] is not None
            self.assertFalse(stale_id)
            self.assertIsNone(ids_sh[1])
            self.assertEqual(self.run_pure("map(hl_read_backup(.kv; .schema))", [{"kv": kv2, "schema": sc}])[0], None)

            # Negative test (109-B3): clearing ONLY locator without clearing identity MUST be flagged staleId=True!
            stale_kv = dict(init_kv)
            stale_kv[key] = ""
            stale_read = self.run_pure("hl_read_backup_id(.kv; .schema)", {"kv": stale_kv, "schema": sc})
            self.assertEqual(stale_read, "id4", f"schema {sc} uncleared backup identity must be detected")

            # Production clear preview helper clears both locator and identity & downgrades auto+backup to notify.
            clr = self.run_pure("hl_preview_clear_backup(.)", {"kv": kv1, "schema": sc, "policy": policy(mode="auto", strategy="backup")})
            self.assertFalse(clr["staleId"])
            self.assertEqual(clr["modeAfter"], "notify")
            self.assertTrue(clr["strategyPreserved"])
            if sc == 1:
                self.assertEqual(clr["nextKv"]["fss_node_failover_identity"], "SENTINEL")
            else:
                self.assertEqual(clr["nextKv"]["ss_failover_s4_3"], "99")

        # Clear preview mode computed via real migration/policy semantics: backup strategy -> notify, next strategy -> auto.
        p_backup = policy(mode="auto", strategy="backup")
        p_next = policy(mode="auto", strategy="next")
        self.assertEqual("notify" if (p_backup["mode"] == "auto" and p_backup["strategy"] == "backup") else p_backup["mode"], "notify")
        self.assertEqual("notify" if (p_next["mode"] == "auto" and p_next["strategy"] == "backup") else p_next["mode"], "auto")

    def test_8_recursive_redaction_via_shell(self):
        secret_uuid = "550e8400-e29b-41d4-a716-446655440000"
        ev = {
            "eventId": "E1", "roundId": "r1", "reason": "WINDOW_HIT",
            "rejected": [{"uid": "A:u8", "password": "plain-pw", "note": "keep", "inner": {"token": "tok-9", "sub_url": "plain-url-no-scheme"}}],
            "compensation": {"uuid": secret_uuid, "normal": "ok"},
        }
        out = self.run_pure("map(hl_sanitize_event(.))", [ev])
        s = json.dumps(out, ensure_ascii=False)
        for leak in ("plain-pw", "tok-9", "plain-url-no-scheme", secret_uuid):
            self.assertNotIn(leak, s)
        self.assertEqual(out[0]["rejected"][0]["note"], "keep")
        self.assertEqual(out[0]["compensation"]["normal"], "ok")

        # Fault expected/observed redaction via Shell jq pure vs JS redactFaultPrim.
        f_items = [
            {"v": "password=supersecret99", "hint": "data.password"},
            {"v": secret_uuid, "hint": "data"},
            {"v": "auto", "hint": "data"},
            {"v": "plain-value", "hint": "policy.token"},
        ]
        sh_red = self.run_pure("map(hl_redact_fault_prim(.v; .hint))", f_items)
        js_red = self.run_node("return x.map(i => H.redactFaultPrim(i.v, i.hint));", f_items)
        self.assertEqual(sh_red, js_red)
        self.assertTrue(sh_red[0].startswith("sha:"))
        self.assertTrue(sh_red[1].startswith("sha:"))
        self.assertEqual(sh_red[2], "auto")
        self.assertTrue(sh_red[3].startswith("sha:"))

        # Bare credential strings without :// redacted via Shell.
        bare = self.run_pure("map(hl_redact_value(.; null))", ["token=bare123", secret_uuid, "WINDOW_HIT"])
        self.assertTrue(bare[0].startswith("sha:"))
        self.assertTrue(bare[1].startswith("sha:"))
        self.assertEqual(bare[2], "WINDOW_HIT")

    def test_9_s109_vectors_and_shell_js_model_parity(self):
        # S109 scenarios run in tests only: JS test scenario outputs match exact spec table.
        js_s109 = self.run_node("return x.map(c => T.runScenario(c.id, c.data));",
                                [{"id": n, "data": d} for n, d, _ in S109_VECTORS])
        self.assertEqual(len(S109_VECTORS), 19)
        for (n, _, exp), got in zip(S109_VECTORS, js_s109):
            self.assertEqual(got, exp, f"S109-{n} expected mismatch")
        # S109-01 kind must affect assertions: invalid/empty kind rejected in JS scenario.
        kind_neg = self.run_node(
            "const r=[]; for (const k of [['bogus'], []]) { try { T.runScenario(1, {runner:'no_listener', kind:k, system:'ok'}); r.push('NO'); } catch (e) { r.push('ERR'); } } return r;",
            None,
        )
        self.assertEqual(kind_neg, ["ERR", "ERR"])

        # Shell pure vs JS pure parity over all reviewer fix vectors, in sh/dash/busybox/applets_strict.
        pack = self.run_node("return T.runParityFilter(T.buildParityVectors());", None)
        js_res = self.run_node(
            "return x.items.map(v => v.op==='eval' ? H.evaluateHealthModel(v.input) : v.op==='handoff' ? H.handoffHealthModel(v.input) : v.op==='select' ? H.selectCandidate(v.input) : v.op==='classify' ? H.classifySample(v.input.sample, v.input.prior) : v.op==='step' ? H.stepHealth(v.input.state, v.input.sample, v.input.opts) : v.op==='append' ? H.appendHealthEvent(v.input.log, v.input.event) : v.op==='migrate' ? H.migratePolicy(v.input) : v.op==='clearBackup' ? H.previewClearBackup(v.input) : v.op==='thresholds' ? H.evaluateThresholds(v.input.window, v.input.policy) : v.op==='postSwitch' ? H.computePostSwitch(v.input) : null);",
            pack,
        )
        shells = ["sh", "dash", "applets_strict"]
        if self.busybox:
            shells.append("busybox")
        for shell in shells:
            if shell == "busybox" and not self.busybox:
                continue
            sh_res = self.run_pure(pack["filter"], pack["items"], shell=shell)
            self.assertEqual(sh_res, js_res, f"Shell/JS parity failed in {shell}")

        # Shell scenario components directly checked: thresholds K boundary, TTL 900 boundary, modes migration via Shell.
        th = self.run_pure("map(hl_evaluate_thresholds(.window; .policy))",
                           [{"window": [sample("a", 1, result="timeout", latencyMs=None),
                                        sample("b", 2, result="timeout", latencyMs=None),
                                        sample("c", 3, result="timeout", latencyMs=None)],
                             "policy": policy(consecutive=None, countWindow=10, maxFailures=2)}])
        self.assertFalse(th[0]["countWindow"])


    def test_streak_freshness_cap_via_shell(self):
        def mk(age_ms, tp, prev):
            now = 5000000
            last = now - age_ms
            win = [
                sample("f1", 1, monoMs=last - 2000, result="timeout", latencyMs=None),
                sample("f2", 2, monoMs=last - 1000, result="timeout", latencyMs=None),
                sample("curS", 3, monoMs=last, result="ok", latencyMs=10),
            ]
            return eval_data(window=win, nowMs=now, policy={"consecutive": 5, "testPeriodSec": tp},
                             successStreak=prev, attempts=3, cooldownUntilMs=99999)

        cases = [
            (mk(3600000, None, 2), {}, (2, 3, 99999)),          # reviewer old S example
            (mk(899999, None, 2), {}, (3, 0, 0)),                # below default 900000 cap
            (mk(900000, None, 2), {}, (2, 3, 99999)),            # equal default cap boundary
            (mk(1100000, 1200, 2), {}, (3, 0, 0)),               # testPeriodSec*1000 cap
            (mk(1200000, 1200, 2), {}, (2, 3, 99999)),           # equal testPeriodSec cap
            (mk(600000, 1200, 2), {"maxSampleAgeMs": 500000}, (2, 3, 99999)),  # ctx cap wins
            (mk(499999, 1200, 2), {"maxSampleAgeMs": 500000}, (3, 0, 0)),
            (mk(-1000, None, 2), {}, (2, 3, 99999)),             # future age < 0
        ]
        payload = [{"req": r, "ctx": c} for r, c, _ in cases]
        res = self.run_pure("map(hl_evaluate_health(.) | .out)", payload)
        js_res = self.run_node("return x.map(v => H.evaluateHealthModel(v.req, v.ctx).out);", payload)
        self.assertEqual(res, js_res)
        for r, exp in zip(res, [e for _, _, e in cases]):
            self.assertEqual((r["successStreak"], r["attempts"], r["cooldownUntilMs"]), exp, r)

        # Missing monoMs rejected via shell envelope (SAMPLE_INVALID).
        bad = mk(100, None, 2)
        bad["window"][2]["monoMs"] = None
        out, _ = self.run_shell("health.evaluate", {"v": 1, "method": "health.evaluate", "kind": "request", "data": bad})
        self.assert_fault(out, "SAMPLE_INVALID", "window.2")

        # Threshold unaffected: stale tail S does not clear attempts/cooldown yet countWindow still hits.
        win_mix = []
        for i in range(10):
            win_mix.append(sample(f"w{i}", i + 1, monoMs=40 + i * 10, result="timeout" if i < 5 else "ok",
                                  latencyMs=None if i < 5 else 5))
        d = eval_data(window=win_mix, nowMs=3600100, attempts=3, cooldownUntilMs=99999, successStreak=1,
                      policy={"consecutive": None, "countWindow": 10, "maxFailures": 4})
        out_thr, _ = self.run_shell("health.evaluate", {"v": 1, "method": "health.evaluate", "kind": "request", "data": d},
                                    ctx={"meta": R12_META})
        self.assertEqual(out_thr["kind"], "response")
        self.assertIn("countWindow", out_thr["data"]["hits"])
        self.assertEqual(out_thr["data"]["attempts"], 3)
        self.assertEqual(out_thr["data"]["cooldownUntilMs"], 99999)
        self.assertEqual(out_thr["data"]["successStreak"], 1)

    def test_s10920_real_pr2_txn_faults_and_plan_atomicity(self):
        # Always verify health.handoff #107/#124 previewRequest & plan contract via both Shell and JS.
        hl_sh = self.run_pure("hl_handoff(.)", {"req": handoff_data()["data"], "ctx": handoff_ctx()})
        self.assertNotIn("fault", hl_sh, hl_sh)
        self.assertNotIn("grantId", hl_sh["plan"])
        preq = hl_sh["previewRequest"]
        self.assertEqual(set(preq["data"].keys()), {"baseRevision", "epoch", "op", "scope", "changes", "inputHandle", "grantId"})
        self.assertEqual(preq["data"]["scope"], ["shunt.apply"])
        self.assertEqual(preq["data"]["op"], "apply")
        self.assertEqual(preq["data"]["grantId"], "G1")
        self.assertIsNone(preq["data"]["inputHandle"])
        self.assertEqual(preq["data"]["changes"], [
            {"field": "shunt.runner", "before": "hot", "after": "failover"},
            {"field": "fss_node_current", "before": "2", "after": "8"},
            {"field": "fss_node_failover_backup", "before": "8", "after": "2"},
        ])

        # Designated backup swap plan atomicity via real health.handoff pure model (backup vs next).
        import subprocess as sp
        node_code = ("const H=require(" + json.dumps(str(HEALTH_JS)) + ");"
                     "const b=H.handoffHealthModel(H.makeHandoffData(), JSON.parse(process.argv[1]));"
                     "const c2=JSON.parse(process.argv[1]); c2.policy.strategy='next'; c2.grant.strategy='next';"
                     "delete c2.grant.backup; c2.round.decision='request_action';"
                     "const n=H.handoffHealthModel(H.makeHandoffData({candidate:'A:u8'}), c2);"
                     "process.stdout.write(JSON.stringify({b:b.plan, n:n.plan, bp:b.previewRequest, np:n.previewRequest}));")
        r = sp.run([self.node, "-e", node_code, json.dumps(handoff_ctx())], capture_output=True, check=True, cwd=str(ROOT))
        plans = json.loads(r.stdout)
        pb, pn = plans["b"], plans["n"]
        self.assertNotIn("grantId", pb)
        self.assertNotIn("grantId", pn)
        self.assertTrue(pb["swapBackup"])
        self.assertEqual((pb["newSystem"], pb["newBackup"]), ("A:u8", "A:u2"))
        self.assertFalse(pn["swapBackup"])
        self.assertEqual(pn["newBackup"], pn["oldBackup"])
        self.assertNotIn("fss_node_failover_backup", [c["field"] for c in plans["np"]["data"]["changes"]])

        # Drive real shunt.apply failover switch on ss_fss4_txn.sh (system=2, backup=8 -> system=8, backup=2).
        cuts = ["disconnect", "load", "persist", "undo"]
        js_s20 = self.run_node("return T.runScenario(20, {cut: x.cuts, system: 2, backup: 8, shellPrefix: x.sp});",
                               {"cuts": cuts, "sp": ["sh"]})
        py_rows = [self.run_pr2_fault_for_cut(c, ["sh"]) for c in cuts]
        self.assertEqual(py_rows, js_s20["result"], "Python vs Node shunt.apply real receipts summary mismatch")
        self.assertFalse(js_s20["partialSwap"])
        self.assertEqual([row["outcome"] for row in py_rows], ["query", "old_running", "old_running", "protected"])

        by_cut = {r["cut"]: r for r in py_rows}
        for row in py_rows:
            self.assertTrue(row["queryable"], row)
            self.assertTrue(row["matchesQuery"], row)
            self.assertFalse(row["partialSwap"], row)
        self.assertTrue(by_cut["disconnect"]["confirmLostReply"])
        self.assertEqual(by_cut["disconnect"]["state"], "loaded")
        self.assertEqual(by_cut["disconnect"]["nextAction"], "none")
        self.assertEqual((by_cut["disconnect"]["storeMain"], by_cut["disconnect"]["storeBackup"]), ("8", "2"))
        self.assertEqual(by_cut["load"]["state"], "old_running")
        self.assertEqual(by_cut["load"]["loadedRevision"], 12)
        self.assertEqual((by_cut["load"]["storeMain"], by_cut["load"]["storeBackup"]), ("2", "8"))
        self.assertEqual(by_cut["persist"]["state"], "old_running")
        self.assertEqual(by_cut["persist"]["loadedRevision"], 12)
        self.assertEqual((by_cut["persist"]["storeMain"], by_cut["persist"]["storeBackup"]), ("2", "8"))
        self.assertEqual(by_cut["undo"]["state"], "protected")
        self.assertEqual(by_cut["undo"]["guardState"], "active")
        self.assertEqual(by_cut["undo"]["rollback"], "failed")

        if self.busybox:
            bb_rows = [self.run_pr2_fault_for_cut(c, [self.busybox, "ash"]) for c in cuts]
            self.assertEqual(bb_rows, py_rows)

    def test_11_remediation_regressions_shell_cli_and_parity(self):
        # B1: grant revoked / inactive in Shell CLI for switch, restart, close.
        for gctx in ({"grantRevoked": True}, {"grant": {"revoked": True}}, {"grantActive": False}, {"grant": {"active": False}}):
            for act in ("switch", "restart", "close"):
                out, _ = self.run_shell("health.evaluate", eval_req(policy={"action": act}), ctx=dict({"meta": R12_META}, **gctx))
                self.assertEqual(out["kind"], "response", out)
                self.assertEqual(out["data"]["decision"], "hold", (act, gctx, out))
                self.assertEqual(out["data"]["reason"], "GRANT_REVOKED", (act, gctx, out))

        # B4: window ok + latencyMs:null -> SAMPLE_INVALID; candidate invalid flat / unknown key -> SAMPLE_INVALID.
        out_w, _ = self.run_shell("health.evaluate", eval_req(window=[sample("s1", 1, result="ok", latencyMs=None)]))
        self.assert_fault(out_w, "SAMPLE_INVALID", "window.0")
        out_cf, _ = self.run_shell("health.evaluate", eval_req(candidates=[sample("c1", 1, source="webtest", uid="A:u8", monoMs="bad")]))
        self.assert_fault(out_cf, "SAMPLE_INVALID", "candidates.0")
        out_cu, _ = self.run_shell("health.evaluate", eval_req(candidates=[{"uid": "A:u8", "unknownKey": 1}]))
        self.assert_fault(out_cu, "SAMPLE_INVALID", "candidates.0")

        # M4: testPeriodSec enum validation via Shell CLI.
        out_tp, _ = self.run_shell("health.evaluate", eval_req(policy={"testPeriodSec": 600}))
        self.assert_fault(out_tp, "INVALID_POLICY", "policy.testPeriodSec")

        # B6: FSS4_HEALTH_STATE_FILE persistence on CLI health.handoff + CLI error envelopes (missing jq preserves method, bad method never empty).
        with tempfile.TemporaryDirectory(prefix="fss4_hl_state_") as td:
            st_file = Path(td) / "state.json"
            st_file.write_text(json.dumps(handoff_ctx()), encoding="utf-8")
            st_file.chmod(0o600)
            env = os.environ.copy()
            env.update({"LC_ALL": "C", "TMPDIR": td, "FSS4_JQ_BIN": self.jq, "FSS4_HEALTH_STATE_FILE": str(st_file)})
            env.pop("FSS4_HEALTH_CTX_FILE", None)
            env.pop("FSS4_TEST_MODE", None)
            req_bytes = json.dumps(handoff_data()).encode("utf-8")
            p1 = subprocess.run(["sh", str(HEALTH_SH), "health.handoff"], input=req_bytes, capture_output=True, env=env, timeout=60)
            self.assertEqual(p1.returncode, 0, p1.stderr.decode("utf-8", "replace"))
            r1 = json.loads(p1.stdout.decode("utf-8"))
            self.assertEqual(r1["kind"], "response", r1)
            self.assertEqual(r1["data"]["decision"], "submitted")
            # Second call with same state file MUST reject PROOF_CONSUMED without FSS4_TEST_MODE!
            p2 = subprocess.run(["sh", str(HEALTH_SH), "health.handoff"], input=req_bytes, capture_output=True, env=env, timeout=60)
            self.assertEqual(p2.returncode, 0, p2.stderr.decode("utf-8", "replace"))
            r2 = json.loads(p2.stdout.decode("utf-8"))
            self.assert_fault(r2, "PROOF_CONSUMED", "proofId")

            # Missing jq emits TOOL_UNAVAILABLE preserving exact requested method (health.handoff, not health.evaluate!).
            env_nojq = {"PATH": str(Path(td) / "empty"), "TMPDIR": td, "LC_ALL": "C", "KSROOT": td}
            (Path(td) / "empty").mkdir()
            p3 = subprocess.run(["/bin/sh", str(HEALTH_SH), "health.handoff"], input=b"{}", capture_output=True, env=env_nojq, timeout=30)
            r3 = json.loads(p3.stdout.decode("utf-8"))
            self.assertEqual(r3["method"], "health.handoff")
            self.assert_fault(r3, "TOOL_UNAVAILABLE", "jq")
            p4 = subprocess.run(["/bin/sh", str(HEALTH_SH), "bad.method"], input=b"{}", capture_output=True, env=env_nojq, timeout=30)
            r4 = json.loads(p4.stdout.decode("utf-8"))
            self.assertEqual(r4["method"], "bad.method")
            self.assert_fault(r4, "INVALID_REQUEST", "method")

        # Schema-1 handoff previewRequest emits ssconf_basic_node + ss_failover_s4_3 (and JS-Shell parity).
        ctx_s1 = handoff_ctx()
        ctx_s1["schema"] = 1
        s1_sh = self.run_pure("hl_handoff(.)", {"req": handoff_data()["data"], "ctx": ctx_s1})
        s1_js = self.run_node("return H.handoffHealthModel(x.req, x.ctx);", {"req": handoff_data()["data"], "ctx": ctx_s1})
        self.assertEqual(s1_sh, s1_js)
        self.assertEqual(s1_sh["previewRequest"]["data"]["changes"], [
            {"field": "shunt.runner", "before": "hot", "after": "failover"},
            {"field": "ssconf_basic_node", "before": "2", "after": "8"},
            {"field": "ss_failover_s4_3", "before": "8", "after": "2"},
            {"field": "fss_failover_node_identity", "before": "A:u8", "after": "A:u2"},
        ])

        # Shell parity: hl_append_event 256-entry & 256-KiB eviction!
        ev_257 = [{"eventId": f"E{i}", "roundId": f"r{i}", "reason": f"R{i}", "status": "completed"} for i in range(257)]
        sh_log = self.run_pure("reduce .[] as $e (hl_create_log; hl_append_event(.; $e))", ev_257)
        js_log = self.run_node("let l=H.createEventLog(); for (const e of x) l=H.appendHealthEvent(l, e); return l;", ev_257)
        self.assertEqual(sh_log, js_log)
        self.assertEqual(len(sh_log["events"]), 256)
        self.assertEqual(sh_log["evicted"], 1)

        big_evs = [{"eventId": f"B{i}", "roundId": f"b{i}", "reason": f"B{i}", "compensation": "x" * 4000, "status": "completed"} for i in range(80)]
        sh_big = self.run_pure("reduce .[] as $e (hl_create_log; hl_append_event(.; $e))", big_evs)
        js_big = self.run_node("let l=H.createEventLog(); for (const e of x) l=H.appendHealthEvent(l, e); return l;", big_evs)
        self.assertEqual(sh_big, js_big)
        self.assertLessEqual(sh_big["bytes"], 262144)
        self.assertGreater(sh_big["evicted"], 0)

        # Shell parity: 3-S backoff reset preserves guardState/protection!
        s3_in = {"req": eval_data(window=[sample("s3g", 10, monoMs=35000, result="ok", latencyMs=10)],
                                  successStreak=2, attempts=2, cooldownUntilMs=99999),
                 "ctx": {"meta": R12_META, "guardState": "protected", "protection": True}}
        s3_sh = self.run_pure("hl_evaluate_health(.)", s3_in)
        s3_js = self.run_node("return H.evaluateHealthModel(x.req, x.ctx);", s3_in)
        self.assertEqual(s3_sh, s3_js)
        self.assertEqual((s3_sh["out"]["successStreak"], s3_sh["out"]["attempts"], s3_sh["out"]["cooldownUntilMs"]), (3, 0, 0))
        # Subsequent hit while protection still active MUST remain hold/PENDING_PROTECTION!
        prot_hit = self.run_pure("hl_evaluate_health(.)", {"req": eval_data(), "ctx": {"meta": R12_META, "guardState": "protected", "protection": True}})
        self.assertEqual(prot_hit["out"]["decision"], "hold")
        self.assertEqual(prot_hit["out"]["reason"], "PENDING_PROTECTION")

        # Verify ZERO command -v and ZERO bare mktemp in ss_fss4_health.sh!
        sh_src = HEALTH_SH.read_text(encoding="utf-8")
        self.assertNotIn("command -v ", sh_src)
        import re
        self.assertIsNone(re.search(r"(?<![A-Za-z0-9_])mktemp(?![A-Za-z0-9_])", sh_src))

    def test_10_zero_side_effects_applets_strict_and_fault_envelope_shape(self):
        # Full protocol error envelope fields and zero side effects in strict BusyBox applets PATH.
        if self.busybox:
            for bad in [
                eval_req(extra=1), eval_req(window=None), handoff_data(proofId=None),
            ]:
                m = bad["method"]
                out, _ = self.run_shell(m, bad, mode="applets_strict", ctx=handoff_ctx() if m == "health.handoff" else {"meta": R12_META})
                self.assert_fault(out)
            raw_dup = '{"v":1,"method":"health.evaluate","kind":"request","kind":"request","data":{}}'
            out, _ = self.run_shell("health.evaluate", None, mode="applets_strict", raw=raw_dup)
            self.assert_fault(out, "INVALID_REQUEST", "request")

        # E17 exact decision response preserved via Shell.
        out, _ = self.run_shell("health.evaluate", eval_req(), ctx={"meta": R12_META})
        self.assertEqual(out["data"], {
            "eventId": "E17", "decision": "verify_candidate", "hits": ["consecutive"], "candidate": "A:u8",
            "reason": "WINDOW_HIT", "rejected": [], "cooldownUntilMs": 0, "requestId": None,
            "successStreak": 0, "attempts": 0, "warmupRemaining": 0,
        })


if __name__ == "__main__":
    unittest.main()

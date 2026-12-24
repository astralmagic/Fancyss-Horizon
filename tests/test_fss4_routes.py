#!/usr/bin/env python3
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROUTES_SH = ROOT / "fancyss/scripts/ss_fss4_routes.sh"
ROUTES_JS = ROOT / "fancyss/res/fss4-routes.js"

EPOCH = {"bootId": "B1", "wanEpoch": 4, "runEpoch": 7, "savedRevision": 12, "loadedRevision": 12,
         "resourceDigest": "rules1", "capabilityDigest": "cap1"}
TV_IP, TV_MAC = "192.0.2.26", "02:00:00:00:00:26"
PHONE_IP, PHONE_MAC = "192.0.2.27", "02:00:00:00:00:27"
OUT_KEYS = {"tableId", "order4", "order6", "dns4", "dns6", "acl4", "acl6", "storedRows", "configuredTargets", "runtimeTargets", "issues"}
TRACE_KEYS = {"entered", "family", "aclId", "ruleId", "action", "mode", "source", "path", "nodeLookup",
              "dnsA", "dnsAAAA", "hijack", "ext", "evidence", "reason"}
FAULT_KEYS = {"code", "path", "retry", "writes", "requestId", "expected", "observed"}
BLOCK_CODES = {"ROW_LIMIT", "TARGET_LIMIT", "EMPTY_DIRECT_FALLBACK", "NO_NODE_A", "WEBRTC_TARGET_INVALID"}


def ref(owner, role, family, binding, active=True, uid=None, locator=None, front="inherit", front_uid=None):
    return {"owner": owner, "role": role, "family": family, "active": active, "binding": binding,
            "uid": uid, "locator": locator, "front": front, "frontUid": front_uid}


def node(loc, *, uid=None, identity=None, ntype=4, **extra):
    n = {"locator": loc, "uid": uid or f"A:u{loc}", "identity": identity if identity is not None else f"u{loc}",
         "source": "A", "type": ntype, "state": "ready"}
    n.update(extra)
    return n


def acl_row(index, rid, *, match="mac", ip=None, mac=TV_MAC, mode="7", port="443", udp=None, quic=None):
    return {"index": index, "id": rid, "match": match, "ip": ip, "mac": mac, "name": None,
            "mode": mode, "port": port, "udp": udp, "quic": quic}


def compile_data(**kw):
    d = {"snapshotId": "R12", "epoch": copy.deepcopy(EPOCH), "view": "saved", "resolver": "china",
         "nodeV4Only": False, "entry6": True, "policy6": "fallback"}
    d.update(kw)
    return d


def device(**kw):
    d = {"entry": "lan", "source4": TV_IP, "mac": TV_MAC, "family": "4", "transport": "tcp", "port": 443,
         "domain": "video.invalid", "address": None, "dnsSource": "trusted"}
    d.update(kw)
    return d


def req_env(method, data):
    return {"v": 1, "method": method, "kind": "request", "data": data}


def compile_req(**kw):
    return req_env("routes.compile", compile_data(**kw))


def trace_req(table_id, dev=None, epoch=None):
    return req_env("routes.trace", {"tableId": table_id, "epoch": copy.deepcopy(epoch or EPOCH), "device": dev or device()})


def make_r12_snapshot(schema=2):
    nodes = [node(2, uid="A:u2", identity="u2", server="n2.example.invalid", a=["203.0.113.2"], aaaa=["2001:db8::2"]),
             node(8, uid="A:u8", identity="u8", server="n8.example.invalid", a=["203.0.113.8"], aaaa=["2001:db8::8"]),
             node(41, uid="A:u41", identity="u41", server="n41.example.invalid", a=["203.0.113.41"], aaaa=["2001:db8::41"])]
    refs = [
        ref("sys", "system", "both", "fixed", uid="A:u2", locator=2),
        ref("def", "fallback", "both", "fixed", uid="A:u2", locator=2),
        ref("video", "service", "4", "fixed", uid="A:u2", locator=2),
        ref("video", "service", "6", "fixed", uid="A:u41", locator=41),
        ref("rtc", "webrtc", "4", "follow"),
    ]
    rules = [{"id": "video", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2",
              "ipv6_mode": "node", "ipv6_node_id": "41", "ipv6_node_identity": "u41", "domains": ["video.invalid"]}]
    rows = [acl_row(1, "tv", match="mac", mac=TV_MAC, mode="7", port="443")]
    kv = {"ss_basic_mode": "7", "ss_basic_block_webrtc": "1", "ss_basic_block_webrtc_action": "proxy",
          "ss_basic_block_webrtc_ipv6": "0", "ss_basic_proxy_ipv6": "1", "ss_basic_node_ipv4_only": "0",
          "ss_basic_proxy_ipv6_priority": "fallback", "fss_data_schema": str(schema)}
    return {"snapshotId": "R12", "epoch": copy.deepcopy(EPOCH), "schema": schema, "edition": "full",
            "nodes": nodes, "refs": refs, "rules": rules, "kv": kv,
            "acl": {"rows": rows, "mainMode": 7, "dnsHijack": True},
            "capabilities": {"udp": True, "ext": True, "mangle": True, "entry6": True, "tproxy6": True}}


def make_overlap_snapshot(order="AB", policy="override", b6=4, *, schema=2, a4="proxy", a6="inherit", entry6=True):
    nodes = [node(i, uid=f"N:{i}", identity=f"n{i}", ntype=4) for i in (1, 2, 4, 5)]
    umap = {1: "N:1", 2: "N:2", 4: "N:4", 5: "N:5"}
    a_t = a4 if a4 in ("direct", "reject") else None
    rules_by = {
        "A": {"id": "A", "enabled": 1, "target_node_id": a_t or "1", "ipv6_mode": a6, "domains": ["overlap.invalid"]},
        "B": {"id": "B", "enabled": 1, "target_node_id": "2", "ipv6_mode": ("reject" if b6 == "reject" else "node"),
              "ipv6_node_id": None if b6 == "reject" else str(b6), "domains": ["overlap.invalid"]},
    }
    rules = [copy.deepcopy(rules_by[c]) for c in order]
    refs = [ref("sys", "system", "both", "fixed", uid="N:1", locator=1), ref("def", "fallback", "both", "fixed", uid="N:1", locator=1)]
    for rid, r in rules_by.items():
        refs.append(ref(rid, "service", "4", "direct" if a_t == "direct" else ("reject" if a_t == "reject" else "fixed"),
                        uid=None if a_t else f"N:{1 if rid == 'A' else 2}", locator=None if a_t else (1 if rid == "A" else 2)))
        if r["ipv6_mode"] == "inherit":
            refs.append(ref(rid, "service", "6", "inherit"))
        elif r["ipv6_mode"] == "reject":
            refs.append(ref(rid, "service", "6", "reject"))
        else:
            refs.append(ref(rid, "service", "6", "fixed", uid=umap[b6], locator=b6))
    refs.append(ref("sys", "ipv6", "6", "fixed", uid="N:5", locator=5))
    rows = [acl_row(1, "tv", match="mac", mac=TV_MAC, mode="7", port="all")]
    kv = {"ss_basic_mode": "7", "ss_basic_proxy_ipv6": "1" if entry6 else "0", "ss_basic_proxy_ipv6_priority": policy,
          "fss_data_schema": str(schema)}
    return {"snapshotId": "OVL", "epoch": copy.deepcopy(EPOCH), "schema": schema, "edition": "full",
            "nodes": nodes, "refs": refs, "rules": rules,
            "global6": {"mode": "node", "targetUid": "N:5", "id": "global"},
            "kv": kv, "acl": {"rows": rows, "mainMode": 7, "dnsHijack": True},
            "capabilities": {"udp": True, "ext": True, "mangle": True, "entry6": True, "tproxy6": True}}


class Fss4RoutesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("fss4 routes shell entry requires POSIX/Linux")
        cls.jq = os.environ.get("FSS4_TEST_JQ") or shutil.which("jq")
        cls.node = os.environ.get("FSS4_TEST_NODE") or shutil.which("node")
        cls.dash = shutil.which("dash")
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX") or shutil.which("busybox") or ""
        if not cls.jq or not cls.node:
            raise unittest.SkipTest("jq and node are required")
        if os.environ.get("FSS4_BUSYBOX_APPLETS") == "1" and not cls.busybox:
            raise RuntimeError("FSS4_BUSYBOX_APPLETS=1 requires busybox")

    def sandbox(self, snap=None, explicit_table_dir=True) -> dict:
        tp_obj = tempfile.TemporaryDirectory(prefix="fss4_rt_")
        self.addCleanup(tp_obj.cleanup)
        tp = Path(tp_obj.name)
        (tp / "scratch").mkdir()
        (tp / "tables").mkdir()
        (tp / "watched" / "cache").mkdir(parents=True)
        (tp / "watched" / "logs").mkdir()
        (tp / "watched" / "cache" / "sentinel").write_bytes(b"CACHE0")
        (tp / "watched" / "logs" / "sentinel.log").write_bytes(b"LOG0")
        (tp / "watched" / "metadata.json").write_bytes(b'{"revision":12}')
        (tp / "bin").mkdir()
        spy = tp / "spy.log"
        spy.write_text("", encoding="utf-8")
        for name in ("dbus", "service", "crontab", "cru", "rc_service", "systemctl", "iptables", "ip6tables", "nft",
                     "xray", "ssconfig.sh", "dummy_script.sh", "node-tool", "sub-tool", "curl", "wget", "nslookup", "ip"):
            p = tp / "bin" / name
            p.write_text(f'#!/bin/sh\nprintf \'%s %s\\n\' "{name}" "$*" >> "$SPY_LOG"\nexit 97\n', encoding="utf-8")
            p.chmod(0o755)
        sb = {"tp": tp, "tables": tp / "tables", "detail": tp / "scratch" / "detail.json", "spy": spy,
              "snap_file": tp / "snapshot.json", "scratch": tp / "scratch", "watched": tp / "watched",
              "explicit_table_dir": bool(explicit_table_dir)}
        if snap is not None:
            sb["snap_file"].write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
        return sb

    def applets_dir(self, tp: Path) -> Path:
        app = tp / "applets"
        app.mkdir(exist_ok=True)
        for name in ("cat", "mkdir", "rm", "chmod", "mktemp", "mv"):
            link = app / name
            if not link.exists():
                link.symlink_to(self.busybox)
        return app

    def run_shell(self, method: str, payload: dict | str, *, sb: dict | None = None, snap: dict | None = None,
                  shell: str | None = None, detail: bool = True, extra_env: dict | None = None,
                  env_files: dict | None = None, explicit_table_dir: bool | None = None) -> dict:
        own_sb = sb is None
        if own_sb:
            sb = self.sandbox(snap)
        elif snap is not None:
            sb["snap_file"].write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
        if sb["detail"].exists():
            sb["detail"].unlink()
        mode = shell or ("applets" if os.environ.get("FSS4_BUSYBOX_APPLETS") == "1" else ("busybox" if self.busybox and os.environ.get("FSS4_USE_BUSYBOX_DEFAULT", "1") == "1" and os.environ.get("FSS_TEST_BUSYBOX") else "sh"))
        path_parts = [str(sb["tp"] / "bin")]
        if mode == "applets":
            path_parts.append(str(self.applets_dir(sb["tp"])))
        env = os.environ.copy()
        for k in ("ss_basic_mode", "ss_basic_proxy_ipv6", "ss_basic_proxy_ipv6_priority", "ss_basic_node_ipv4_only"):
            env.pop(k, None)
        # Poison process globals: model must use only request/snapshot inputs.
        env.update({"ss_basic_mode": "1", "ss_basic_proxy_ipv6": "0", "ss_basic_proxy_ipv6_priority": "override",
                    "ss_basic_node_ipv4_only": "1"})
        env.update({
            "PATH": ":".join(path_parts) + ":" + env.get("PATH", ""), "LC_ALL": "C",
            "TMPDIR": str(sb["scratch"]), "FSS4_JQ_BIN": self.jq,
            "SPY_LOG": str(sb["spy"]),
            "FSS4_ROUTES_SNAPSHOT_FILE": str(sb["snap_file"]),
        })
        use_table_dir = sb["explicit_table_dir"] if explicit_table_dir is None else explicit_table_dir
        env.pop("FSS4_ROUTES_TABLE_DIR", None)
        env.pop("FSS4_ROUTES_PUBLISH", None)
        if use_table_dir:
            env["FSS4_ROUTES_TABLE_DIR"] = str(sb["tables"])
        env.pop("FSS4_ROUTES_TABLE_FILE", None)
        env.pop("FSS4_ROUTES_EVIDENCE_FILE", None)
        env.pop("FSS4_MOCK_STORE_FILE", None)
        if detail:
            env["FSS4_TEST_MODE"] = "1"
            env["FSS4_ROUTES_DETAIL_OUT"] = str(sb["detail"])
        else:
            env.pop("FSS4_TEST_MODE", None)
            env.pop("FSS4_ROUTES_DETAIL_OUT", None)
        if env_files:
            for k, obj in env_files.items():
                p = sb["tp"] / f"{k}.json"
                p.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
                env[k] = str(p)
        if extra_env:
            env.update({k: str(v) for k, v in extra_env.items()})
        script = str(ROUTES_SH)
        if mode in ("busybox", "applets"):
            prefix = [self.busybox, "ash"]
        elif mode == "dash":
            prefix = [self.dash or "dash"]
        else:
            prefix = ["sh"]
        raw = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        before_watched = {str(p.relative_to(sb["watched"])): p.read_bytes() for p in sb["watched"].rglob("*") if p.is_file()}
        before_tables = {str(p.relative_to(sb["tables"])): p.read_bytes() for p in sb["tables"].rglob("*") if p.is_file()}
        proc = subprocess.run(prefix + [script, method], input=raw.encode("utf-8"), capture_output=True, env=env,
                              cwd=str(sb["tp"]), timeout=90)
        after_watched = {str(p.relative_to(sb["watched"])): p.read_bytes() for p in sb["watched"].rglob("*") if p.is_file()}
        after_tables = {str(p.relative_to(sb["tables"])): p.read_bytes() for p in sb["tables"].rglob("*") if p.is_file()}
        if not use_table_dir and "FSS4_ROUTES_TABLE_DIR" not in (extra_env or {}):
            self.assertEqual(after_tables, before_tables, "default compile without explicit FSS4_ROUTES_TABLE_DIR must not write table dir")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertEqual(proc.stderr, b"", proc.stderr.decode("utf-8", "replace")[:500])
        self.assertEqual(sb["spy"].read_text(encoding="utf-8"), "", "forbidden command or dbus invoked")
        self.assertEqual(after_watched, before_watched, "business files changed")
        out = json.loads(proc.stdout.decode("utf-8"))
        det = json.loads(sb["detail"].read_text(encoding="utf-8")) if detail and sb["detail"].exists() else None
        return {"out": out, "detail": det, "tables_before": before_tables, "tables_after": after_tables}

    def assert_fault(self, out: dict, code: str, path: str | None = None, method: str | None = None) -> dict:
        self.assertEqual(set(out.keys()), {"v", "method", "kind", "data"})
        self.assertEqual(out["v"], 1)
        self.assertEqual(out["kind"], "error", out)
        if method:
            self.assertEqual(out["method"], method)
        d = out["data"]
        self.assertEqual(set(d.keys()), FAULT_KEYS)
        self.assertEqual(d["code"], code, out)
        if path is not None:
            self.assertEqual(d["path"], path, out)
        self.assertEqual(d["writes"], 0)
        self.assertIsNone(d["requestId"])
        return d

    def run_js(self, code: str, payload) -> object:
        script = "const fs=require('fs'); const R=require(" + json.dumps(str(ROUTES_JS)) + ");" + \
                 "const input=JSON.parse(fs.readFileSync(0,'utf8')); const out=(function(R,input){" + code + "})(R,input);" + \
                 "process.stdout.write(JSON.stringify(out===undefined?null:out));"
        proc = subprocess.run([self.node, "-e", script], input=json.dumps(payload, ensure_ascii=False).encode(),
                              capture_output=True, timeout=60, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        return json.loads(proc.stdout.decode("utf-8"))

    def run_pure(self, filt: str, model_input) -> object:
        proc = subprocess.run(["sh", "-c", '. "$1"; shift; fss4_routes_pure "$1" "${2:-}"', "sh", str(ROUTES_SH), filt],
                              input=json.dumps(model_input, ensure_ascii=False).encode(), capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        return json.loads(proc.stdout.decode("utf-8"))

    def compile_ok(self, sb: dict, **kw) -> dict:
        r = self.run_shell("routes.compile", compile_req(**kw), sb=sb, detail=True)
        self.assertEqual(r["out"]["kind"], "response", r["out"])
        self.assertIsNotNone(r["out"]["data"]["tableId"], r["out"]["data"])
        return r

    def trace(self, sb: dict, table_id: str, dev: dict, epoch: dict | None = None, **kw) -> dict:
        r = self.run_shell("routes.trace", trace_req(table_id, dev, epoch), sb=sb, detail=True, **kw)
        self.assertEqual(r["out"]["kind"], "response", r["out"])
        self.assertEqual(set(r["out"]["data"].keys()), TRACE_KEYS)
        self.assertEqual(r["tables_before"], r["tables_after"], "trace must never mutate table store")
        self.assertTrue(len(r["tables_before"]) >= 1, "trace must read a real table file from explicit table store")
        return r

    @staticmethod
    def ev_valid(tree) -> bool:
        if isinstance(tree, dict):
            return all((k != "evidence" or v in ("predicted", "loaded", "probe", "unknown")) and Fss4RoutesTests.ev_valid(v)
                       for k, v in tree.items())
        if isinstance(tree, list):
            return all(Fss4RoutesTests.ev_valid(v) for v in tree)
        return True

    def test_01_r12_exact_compile_and_trace_samples(self):
        sb = self.sandbox(make_r12_snapshot())
        r = self.compile_ok(sb)
        d = r["out"]["data"]
        self.assertEqual(set(d.keys()), OUT_KEYS)
        for k in ("tableId", "order4", "order6", "dns4", "dns6", "acl4", "acl6", "storedRows", "configuredTargets", "runtimeTargets", "issues"):
            if k == "tableId":
                self.assertRegex(d[k], r"^T[0-9a-f]{32}$")
            else:
                self.assertEqual(d[k], {
                    "order4": ["rtc", "video", "def"], "order6": ["video", "def"], "dns4": ["video"], "dns6": ["video"],
                    "acl4": ["tv", "rest"], "acl6": ["tv", "rest"], "storedRows": 1, "configuredTargets": 2,
                    "runtimeTargets": 2, "issues": [],
                }[k], (k, d[k]))
        self.assertTrue(self.ev_valid(d))
        t = self.trace(sb, d["tableId"], device(family="6"))["out"]["data"]
        self.assertEqual(t, {
            "entered": True, "family": "6", "aclId": "tv", "ruleId": "video", "action": "proxy", "mode": 7,
            "source": "explicit6", "path": ["A:u41"], "nodeLookup": "dual", "dnsA": "keep", "dnsAAAA": "keep",
            "hijack": True, "ext": False, "evidence": "predicted", "reason": "FIRST_MATCH",
        }, t)
        # Internal row contract: position, orig ID, family, match summary, ingress, action, UID chain, inherit source, stop reason.
        rows = r["detail"]["table"]["rows"]
        vr6 = [x for x in rows if x["family"] == "6" and x["kind"] == "business"][0]
        for k in ("position", "origId", "family", "match", "entry", "action", "path", "inheritSource", "stopReason"):
            self.assertIn(k, vr6)
        self.assertEqual(vr6["path"], ["A:u41"])
        # Blocked compile returns null tableId and never publishes; trace STALE_TABLE fault is v1 method routes.trace.
        unknown = self.run_shell("routes.trace", trace_req("T" + "0" * 32, device()), sb=sb)["out"]
        self.assert_fault(unknown, "STALE_TABLE", "tableId", "routes.trace")
        stale_ep = dict(EPOCH, wanEpoch=EPOCH["wanEpoch"] + 1)
        st2 = self.run_shell("routes.trace", trace_req(d["tableId"], device(), epoch=stale_ep), sb=sb)["out"]
        self.assert_fault(st2, "STALE_TABLE", "tableId", "routes.trace")
        self.assertEqual(len(r["tables_after"]), 1)

    def test_02_strict_v1_missing_vs_null_duplicate_keys_and_conflict(self):
        sb = self.sandbox(make_r12_snapshot())
        good = compile_data()
        bad_datas = [
            ({k: v for k, v in good.items() if k != "resolver"}, "data"),
            (dict(good, resolver=None), "data.resolver"),
            (dict(good, extra=1), "data"),
            (dict(good, view="live"), "data.view"),
            (dict(good, nodeV4Only=0), "data.nodeV4Only"),
            (dict(good, entry6="true"), "data.entry6"),
            (dict(good, policy6="strict"), "data.policy6"),
            (dict(good, snapshotId="bad id"), "data.snapshotId"),
            (dict(good, snapshotId=None), "data.snapshotId"),
        ]
        for d, path in bad_datas:
            out = self.run_shell("routes.compile", req_env("routes.compile", d), sb=sb, detail=False)["out"]
            self.assert_fault(out, "INVALID_REQUEST", path, "routes.compile")
        for env_bad, path in [
            (dict(compile_req(), v=2), "v"), (dict(compile_req(), kind="response"), "kind"),
            (dict(compile_req(), method="routes.trace"), "method"), ({"v": 1, "method": "routes.compile"}, "request"),
        ]:
            out = self.run_shell("routes.compile", env_bad, sb=sb, detail=False)["out"]
            self.assert_fault(out, "INVALID_REQUEST", path, "routes.compile")
        dup_raw = json.dumps(compile_req()).replace('"view": "saved"', '"view":"draft","view":"saved"')
        if '"view":"draft","view":"saved"' not in dup_raw:
            dup_raw = '{"v":1,"v":1,"method":"routes.compile","kind":"request","data":{}}'
        self.assert_fault(self.run_shell("routes.compile", dup_raw, sb=sb, detail=False)["out"], "INVALID_REQUEST", "request", "routes.compile")

        # trace strict device rules: domain or address required, family single, port bounds, strict keys.
        for dev, path in [
            (device(domain=None, address=None), "data.device.domain"),
            (device(domain=""), "data.device.domain"),
            (device(family="both"), "data.device.family"),
            (device(port=0), "data.device.port"),
            (device(source4="999.1.1.1"), "data.device.source4"),
            (device(bad=1), "data.device"),
        ]:
            out = self.run_shell("routes.trace", trace_req("T" + "0" * 32, dev), sb=sb, detail=False)["out"]
            self.assert_fault(out, "INVALID_REQUEST", path, "routes.trace")

        # Explicit params vs snapshot mismatch -> CONFLICT (not silently overridden).
        for field, val in [("nodeV4Only", True), ("entry6", False), ("policy6", "override"), ("view", "loaded")]:
            snap = make_r12_snapshot()
            snap["params"] = {field: val}
            sb2 = self.sandbox(snap)
            req_val = (not val) if isinstance(val, bool) else ("saved" if field == "view" else "fallback")
            out = self.run_shell("routes.compile", compile_req(**{field: req_val}), sb=sb2, detail=False)["out"]
            # For nodeV4Only False param vs True bound -> CONFLICT; entry6 False param vs True bound -> CONFLICT.
            self.assert_fault(out, "CONFLICT", field, "routes.compile")
        snap_ep = make_r12_snapshot()
        snap_ep["epoch"] = dict(EPOCH, wanEpoch=99)
        sb3 = self.sandbox(snap_ep)
        self.assert_fault(self.run_shell("routes.compile", compile_req(), sb=sb3, detail=False)["out"], "CONFLICT", "epoch", "routes.compile")
        snap_res = make_r12_snapshot()
        snap_res["resolver"] = "smart"
        sb4 = self.sandbox(snap_res)
        self.assert_fault(self.run_shell("routes.compile", compile_req(resolver="china"), sb=sb4, detail=False)["out"], "CONFLICT", "resolver", "routes.compile")

    def test_03_draft_prediction_no_process_global_and_shell_variants(self):
        snap = make_r12_snapshot()
        snap["draft"] = {"rules": [dict(snap["rules"][0], ipv6_mode="reject", ipv6_node_id=None)], "refs": [
            ref("video", "service", "6", "reject")
        ]}
        sb = self.sandbox(snap)
        outs = {}
        for mode in ("sh", "dash", "busybox", "applets"):
            if mode == "busybox" and not self.busybox:
                self.skipTest("busybox not installed")
            r = self.run_shell("routes.compile", compile_req(view="draft", policy6="fallback"), sb=sb, shell=mode, detail=True)
            self.assertEqual(r["out"]["kind"], "response", r["out"])
            self.assertIsNotNone(r["out"]["data"]["tableId"])
            outs[mode] = (r["out"], r["detail"])
        base_env, base_det = outs["sh"]
        self.assertEqual(base_det["candidate"]["evidence"], "predicted")
        self.assertTrue(base_det["meta"]["hypotheticalOnly"])
        for mode in outs:
            self.assertEqual(outs[mode][0], base_env, mode)
        # Ambient process vars (poisoned in run_shell) never replaced inputs: draft rule stays reject in candidate config.
        vr = [x for x in base_det["candidate"]["rows"] if x["family"] == "6" and x["kind"] == "business"][0]
        self.assertEqual((vr["action"], vr["binding"]), ("reject", "reject"))

    def test_04_js_shell_pure_parity_r12_and_overlap(self):
        cases = []
        for snap, req in [
            (make_r12_snapshot(1), compile_data()),
            (make_r12_snapshot(2), compile_data()),
            (make_overlap_snapshot("AB", "override", 4), compile_data(snapshotId="OVL", policy6="override")),
            (make_overlap_snapshot("AB", "fallback", 4), compile_data(snapshotId="OVL", policy6="fallback")),
            (make_overlap_snapshot("BA", "override", 4), compile_data(snapshotId="OVL", policy6="override", resolver="smart")),
            (make_overlap_snapshot("AB", "override", "reject"), compile_data(snapshotId="OVL", policy6="override")),
            (make_overlap_snapshot("AB", "override", 4, entry6=False), compile_data(snapshotId="OVL", policy6="override", entry6=False)),
        ]:
            req["snapshotId"] = snap["snapshotId"]
            cases.append({"snap": snap, "req": req})
        js_outs = self.run_js(
            "return input.map(function(c){ var d = R.computeRoutesCompileDetailed(c.req, c.snap); return d.model; });", cases)
        for i, c in enumerate(cases):
            sb = self.sandbox(c["snap"])
            sh = self.run_shell("routes.compile", compile_req(**c["req"]), sb=sb, detail=True)
            self.assertEqual(sh["out"], {"v": 1, "method": "routes.compile", "kind": "response", "data": js_outs[i]["out"]},
                             f"compile envelope mismatch case {i}")
            self.assertEqual(sh["detail"], js_outs[i], f"full compile model mismatch case {i}")
            if not js_outs[i]["out"]["tableId"]:
                continue
            for fam in ("4", "6"):
                dom = "overlap.invalid" if c["snap"].get("global6") else "video.invalid"
                treq = trace_req(js_outs[i]["out"]["tableId"], device(family=fam, domain=dom))
                sh_t = self.run_shell("routes.trace", treq, sb=sb, detail=True)
                js_t = self.run_js(
                    "return R.computeRoutesTraceDetailed(input.treq, {table:input.table}, {});",
                    {"treq": treq["data"], "table": sh["detail"]["table"]})
                self.assertEqual(sh_t["out"], js_t["env"], f"trace envelope mismatch case {i} fam {fam}")
                self.assertEqual(sh_t["detail"], {"trace": js_t["trace"], "detail": js_t["detail"]},
                                 f"trace detail mismatch case {i} fam {fam}")

    def test_05_s108_05_to_07_node_ipv4_only_vs_business_aaaa(self):
        i1 = {"nodeV4Only": True, "nodeA": 0, "nodeAAAA": 1, "business6": ["node", "inherit", "reject"]}
        nl1_js = self.run_js("return R.nodeLookupDecision(input);", i1)
        nl1_sh = self.run_pure("node_lookup_decision(.)", i1)
        self.assertEqual(nl1_js, nl1_sh)
        self.assertEqual(nl1_sh["code"], "NO_NODE_A")
        self.assertFalse(nl1_sh["silentDirect"])
        self.assertFalse(nl1_sh["dropAllAAAA"])
        self.assertEqual(nl1_sh["businessAAAA"], ["keep", "keep", "filter"])

        i2 = {"nodeV4Only": True, "landingA": 1, "dialerCache": "AAAA", "dialerA": 1}
        nl2 = self.run_pure("node_lookup_decision(.)", i2)
        self.assertFalse(nl2["reuseAAAA"])
        self.assertEqual(nl2["query"], "A")
        self.assertEqual(nl2["path"], "ok")
        self.assertEqual(nl2, self.run_js("return R.computeNodeLookup(input);", i2))

        i3 = {"nodeV4Only": False, "nodeA": 0, "nodeAAAA": 1, "wan6": True, "business6": ["node", "inherit", "reject"]}
        nl3 = self.run_js("return R.nodeLookupDecision(input);", i3)
        self.assertEqual(nl3["server"], "AAAA")
        self.assertEqual(nl3["businessAAAA"], ["keep", "keep", "filter"])

        # Compile-level NO_NODE_A with pure AAAA landing domain and stale AAAA cache -> blocked tableId null, no publish.
        snap = make_r12_snapshot()
        snap["nodes"][2]["a"] = []
        snap["nodes"][2]["server"] = "n41.purev6.invalid"
        snap["dnsRecords"] = {"n41.purev6.invalid": {"a": [], "aaaa": ["2001:db8::41"]}}
        snap["cache"] = {"AAAA": {"n41.purev6.invalid": ["2001:db8::41"], "video.invalid": ["2001:db8::99"]}}
        snap["nodeV4Only"] = True
        snap["kv"]["ss_basic_node_ipv4_only"] = "1"
        sb = self.sandbox(snap)
        blk = self.run_shell("routes.compile", compile_req(nodeV4Only=True), sb=sb)["out"]
        self.assertEqual(blk["kind"], "response")
        self.assertIsNone(blk["data"]["tableId"])
        self.assertIn("NO_NODE_A", [x["code"] for x in blk["data"]["issues"]])
        self.assertEqual(list(sb["tables"].glob("*")), [])

        # S108-06: landing has A and dialer cache has stale AAAA, dialer has A -> path ok and trace nodeLookup A.
        snap6 = make_r12_snapshot()
        snap6["nodes"][2].update({"server": "front.example.invalid", "nodeA": 1, "nodeAAAA": 1})
        snap6["nodes"][0].update({"server": "landing.example.invalid", "nodeA": 1, "nodeAAAA": 1})
        snap6["nodeV4Only"] = True
        snap6["kv"]["ss_basic_node_ipv4_only"] = "1"
        snap6["cache"] = {"AAAA": {"front.example.invalid": ["2001:db8::8"]}}
        sb6 = self.sandbox(snap6)
        ok6 = self.compile_ok(sb6, nodeV4Only=True)["out"]["data"]
        t6 = self.trace(sb6, ok6["tableId"], device(family="6"))["out"]["data"]
        self.assertEqual(t6["nodeLookup"], "A")
        self.assertEqual(t6["dnsAAAA"], "keep", "business AAAA must not be dropped by nodeV4Only")

        # Literal IPv6 server is NOT restricted by nodeV4Only domain A lookup when reachable.
        snap_lit = make_r12_snapshot()
        snap_lit["nodes"][2]["server"] = "2001:db8::41"
        snap_lit["nodeV4Only"] = True
        snap_lit["kv"]["ss_basic_node_ipv4_only"] = "1"
        sb_lit = self.sandbox(snap_lit)
        self.compile_ok(sb_lit, nodeV4Only=True)

    def test_06_s108_08_wan6_pending_and_stale_callback(self):
        wt = {"wanEpoch": 5, "callback": 4, "rule6": "node"}
        r = self.run_pure("wan6_scenario(.)", wt)
        self.assertEqual(r, {"discard": True, "config6": "node", "runtime6": "pending", "change4": False})
        self.assertEqual(self.run_js("return R.wan6Scenario(input);", wt), r)

        snap = make_r12_snapshot()
        snap["wan6"] = {"pending": True, "wanEpoch": 5}
        sb = self.sandbox(snap)
        ok = self.compile_ok(sb)["out"]["data"]
        self.assertEqual(ok["order6"], [])
        self.assertEqual(ok["order4"], ["rtc", "video", "def"], "IPv4 order must not change while IPv6 waits")
        # configured IPv6 branch retained in candidate internal rows and configuredOrder6
        det = self.run_shell("routes.compile", compile_req(), sb=sb)["detail"]
        self.assertIn("video", det["table"]["configuredOrder6"])
        self.assertEqual(det["meta"]["runtime6"], "pending")
        t6 = self.trace(sb, ok["tableId"], device(family="6"))["out"]["data"]
        self.assertFalse(t6["entered"])
        self.assertEqual(t6["reason"], "WAN6_PENDING")
        self.assertEqual(t6["dnsAAAA"], "keep")
        t4 = self.trace(sb, ok["tableId"], device(family="4"))["out"]["data"]
        self.assertTrue(t4["entered"])
        self.assertEqual(t4["ruleId"], "video")

    def test_07_s108_09_overlap_vectors_both_dns_and_schemas(self):
        vectors = [("AB", "override", 4), ("AB", "fallback", 4), ("BA", "override", 4), ("AB", "override", "reject")]
        v4_all, v6_all, filt_all, keep_a_all = [], [], [], []
        for vi, (order, pol, b6) in enumerate(vectors):
            for resolver in ("china", "smart"):
                for schema in (1, 2):
                    snap = make_overlap_snapshot(order, pol, b6, schema=schema)
                    snap["acl"]["rows"].append(acl_row(2, "rest", match="mac", mac=PHONE_MAC, mode="7", port="all"))
                    sb = self.sandbox(snap)
                    c = self.compile_ok(sb, snapshotId="OVL", policy6=pol, resolver=resolver)["out"]["data"]
                    self.assertEqual(c["dns4"], list(order))
                    t4 = self.trace(sb, c["tableId"], device(family="4", domain="OVERLAP.invalid."))["out"]["data"]
                    t6 = self.trace(sb, c["tableId"], device(family="6", domain="overlap.invalid"))["out"]["data"]
                    # Domain normalization is shared by matcher: uppercase + trailing dot matches same rule.
                    v4loc = self.trace(sb, c["tableId"], device(family="4", domain="overlap.invalid"))["detail"]["detail"]["landingLocator"]
                    v6det = self.trace(sb, c["tableId"], device(family="6", domain="overlap.invalid"))["detail"]["detail"]
                    v4res = "reject" if t4["action"] == "reject" else v4loc
                    v6res = "reject" if t6["action"] == "reject" else v6det["landingLocator"]
                    if resolver == "china" and schema == 1:
                        v4_all.append(v4res)
                        v6_all.append(v6res)
                        filt_all.append(t6["dnsAAAA"] == "filter")
                        keep_a_all.append(t6["dnsA"] == "keep" and t4["dnsA"] == "keep")
                    # TV ACL in both families, phone hits rest ACL row.
                    t4_tv = self.trace(sb, c["tableId"], device(family="4"))["out"]["data"]
                    t4_ph = self.trace(sb, c["tableId"], device(family="4", source4=PHONE_IP, mac=PHONE_MAC))["out"]["data"]
                    self.assertEqual(t4_tv["aclId"], "tv")
                    self.assertEqual(t4_ph["aclId"], "rest")
                    if vi == 3 and resolver == "china" and schema == 2:
                        other_dom = self.trace(sb, c["tableId"], device(family="6", domain="other-domain.invalid"))["out"]["data"]
                        self.assertEqual(other_dom["dnsAAAA"], "keep", "B6 reject filters only its matched domain AAAA")
                    # resolver options produce identical sequence IDs and DNS decisions for the same table config
                    sb_c = self.sandbox(snap)
                    c_ch = self.compile_ok(sb_c, snapshotId="OVL", policy6=pol, resolver="china")["out"]["data"]
                    self.assertEqual(c["dns4"], c_ch["dns4"])
                    self.assertEqual(c["dns6"], c_ch["dns6"])
        self.assertEqual(v4_all, [1, 1, 2, 1])
        self.assertEqual(v6_all, [4, 1, 4, "reject"])
        self.assertEqual(filt_all, [False, False, False, True])
        self.assertEqual(keep_a_all, [True, True, True, True])

        # Directly assertable products from section 3: business v4/v6 and dns first-match, two resolvers.
        snap = make_overlap_snapshot("AB", "override", 4)
        snap["acl"]["rows"].append(acl_row(2, "rest", match="mac", mac=PHONE_MAC, mode="7", port="all"))
        for resolver in ("china", "smart"):
            sb = self.sandbox(snap)
            d = self.compile_ok(sb, snapshotId="OVL", policy6="override", resolver=resolver)["out"]["data"]
            allr = self.run_shell("routes.compile", compile_req(snapshotId="OVL", policy6="override"), sb=sb)["detail"]["table"]["rows"]
            b_rows4 = [x for x in allr if x["family"] == "4" and x["installed"] and x["kind"] != "special"]
            self.assertEqual([x["id"] for x in b_rows4], ["A", "B", "def"])
            full6 = [x["id"] for x in allr if x["family"] == "6" and x["installed"]]
            self.assertEqual(full6, ["B", "statusProbe6", "global", "def"], "IPv6 probe6 must sit after business and before global6")
            r6 = [x for x in allr if x["family"] == "6" and x["installed"] and x["kind"] != "special"]
            self.assertEqual([x["id"] for x in r6], ["B", "global", "def"])
            self.assertEqual(d["dns6"], ["B"])
            t4 = self.trace(sb, d["tableId"], device(family="4", domain="overlap.invalid"))["out"]["data"]
            t6 = self.trace(sb, d["tableId"], device(family="6", domain="overlap.invalid"))["out"]["data"]
            self.assertEqual((t4["aclId"], t6["aclId"]), ("tv", "tv"))
            self.assertEqual((t4["dnsA"], t4["dnsAAAA"], t6["dnsA"], t6["dnsAAAA"]), ("keep", "keep", "keep", "keep"))
        # Only destination IP must NOT use the overlap domain expectation.
        ip_only = self.trace(sb, d["tableId"], device(family="4", domain=None, address="203.0.113.10"))["out"]["data"]
        self.assertNotEqual(ip_only["ruleId"], "A")

    def test_08_s108_10_ip_only_and_cached_aaaa_not_inferred(self):
        snap = make_overlap_snapshot("AB", "fallback", 4)
        snap["rules"] = [{"id": "ip6reject", "enabled": 1, "target_node_id": "1", "ipv6_mode": "reject", "ips": ["2001:db8::/64"], "domains": []}]
        snap["refs"] = [r for r in snap["refs"] if r["owner"] not in ("A", "B")] + [
            ref("ip6reject", "service", "4", "fixed", uid="N:1", locator=1), ref("ip6reject", "service", "6", "reject")]
        snap["cacheAAAA"] = {"2001:db8::7": "overlap.invalid", "overlap.invalid": ["2001:db8::7"]}
        sb = self.sandbox(snap)
        d = self.compile_ok(sb, snapshotId="OVL", policy6="fallback")["out"]["data"]
        self.assertEqual(d["dns6"], [], "IP-only rule must not enter domain DNS sequence")
        t = self.trace(sb, d["tableId"], device(family="6", domain=None, address="2001:db8::7"))["out"]["data"]
        self.assertEqual(t["action"], "reject")
        self.assertEqual((t["dnsA"], t["dnsAAAA"]), ("not_applicable", "not_applicable"))
        self.assertFalse(self.trace(sb, d["tableId"], device(family="6", domain=None, address="2001:db8::7"))["detail"]["detail"]["domainInferred"])

    def test_09_s108_11_direct_reject_inherit_priority(self):
        for a4 in ("direct", "reject"):
            snap = make_overlap_snapshot("AB", "override", 4, a4=a4, a6="inherit")
            sb = self.sandbox(snap)
            d = self.compile_ok(sb, snapshotId="OVL", policy6="override")["out"]["data"]
            tr = self.trace(sb, d["tableId"], device(family="6", domain="overlap.invalid"))
            t = tr["out"]["data"]
            self.assertEqual(t["action"], a4)
            self.assertEqual(t["ruleId"], "A")
            self.assertFalse(tr["detail"]["detail"]["usedGlobal"])

    def test_10_s108_12_entry6_closed_and_invalid_explicit_target(self):
        snap_off = make_overlap_snapshot("AB", "fallback", 4, entry6=False)
        sb_off = self.sandbox(snap_off)
        c_off = self.compile_ok(sb_off, snapshotId="OVL", policy6="fallback", entry6=False)["out"]["data"]
        t_off = self.run_shell("routes.trace", trace_req(c_off["tableId"], device(family="6", domain="overlap.invalid")), sb=sb_off)["out"]["data"]
        js_off = self.run_js("return {status: R.traceStatus(input)};", t_off)["status"]
        self.assertEqual(js_off, "not_entered")
        self.assertFalse(t_off["entered"])

        snap_bad = make_overlap_snapshot("AB", "fallback", 4)
        for r in snap_bad["rules"]:
            if r["id"] == "A":
                r.update({"ipv6_mode": "node", "ipv6_node_id": "99"})
        for rf in snap_bad["refs"]:
            if rf["owner"] == "A" and rf["family"] == "6":
                rf.update({"binding": "fixed", "uid": "N:missing99", "locator": 99})
        sb_bad = self.sandbox(snap_bad)
        c_bad = self.compile_ok(sb_bad, snapshotId="OVL", policy6="fallback")["out"]["data"]
        r_bad = self.run_shell("routes.trace", trace_req(c_bad["tableId"], device(family="6", domain="overlap.invalid")), sb=sb_bad)
        t_bad = r_bad["out"]["data"]
        status_bad = self.run_js("return {status: R.traceStatus(input), result: input.action === 'blocked'};", t_bad)
        self.assertEqual(status_bad["status"], "blocked")
        self.assertEqual(t_bad["ruleId"], "A", "invalid explicit target must not jump to next rule B")
        self.assertFalse(r_bad["detail"]["detail"]["fallthrough"])
        self.assertEqual(self.run_js("return input.map(function(t){return R.traceStatus(t);});", [t_off, t_bad]), ["not_entered", "blocked"])

    def test_11_s108_16_distinguish_not_entered_and_fallback(self):
        base = make_r12_snapshot()
        results_label, results_detail = [], []
        scenarios = [
            # no_mac_row: first ACL MAC row does not match TV MAC, second row matches -> next_acl
            ([acl_row(1, "other", mac="02:00:00:00:00:99", port="all"), acl_row(2, "tv", mac=TV_MAC, mode="7", port="all")],
             device(family="4", domain="video.invalid"), "next_acl"),
            # port_excluded: selected ACL row excludes port 443 -> not_entered
            ([acl_row(1, "tv", mac=TV_MAC, mode="7", port="22")], device(family="4", port=443), "not_entered"),
            # no_service: ACL entered, domain matches no business service rule -> fallback to def
            ([acl_row(1, "tv", mac=TV_MAC, mode="7", port="all")], device(family="4", domain="unmatched.invalid"), "fallback"),
            # router_ext: router entry EXT policy
            ([acl_row(1, "router", match="ip", ip=TV_IP, mac=None, mode="7", port="all")],
             device(entry="router", family="4", domain="unmatched.invalid"), "ext_policy"),
        ]
        for rows, dev, _ in scenarios:
            snap = copy.deepcopy(base)
            snap["acl"]["rows"] = rows
            sb = self.sandbox(snap)
            d = self.compile_ok(sb)["out"]["data"]
            tr = self.run_shell("routes.trace", trace_req(d["tableId"], dev), sb=sb)
            t = tr["out"]["data"]
            lbl = self.run_js("return R.traceResultLabel(input);", t)
            results_label.append(lbl)
            results_detail.append(tr["detail"]["detail"]["result"])
        self.assertEqual(results_label, ["next_acl", "not_entered", "fallback", "ext_policy"])
        self.assertEqual(results_detail, ["next_acl", "not_entered", "fallback", "ext_policy"])

    @staticmethod
    def many_rule_snapshot(n_rules: int, *, unique_v6: int | None = None, entry6: bool = True, last_disabled: bool = True):
        nodes = [node(1, uid="N:1", identity="n1"), node(2, uid="N:2", identity="n2")]
        extra_ids = list(range(10, 10 + max(unique_v6 or 0, n_rules + 2)))
        for i in extra_ids:
            nodes.append(node(i, uid=f"N:{i}", identity=f"n{i}"))
        rules, refs = [], [ref("sys", "system", "both", "fixed", uid="N:1", locator=1), ref("def", "fallback", "both", "direct")]
        for i in range(n_rules):
            rid = f"r{i + 1}"
            en = 0 if (last_disabled and i == n_rules - 1) else 1
            t6loc = extra_ids[i] if unique_v6 else 1
            rules.append({"id": rid, "enabled": en, "target_node_id": "1", "ipv6_mode": "node", "ipv6_node_id": str(t6loc),
                          "domains": [f"dom{i}.invalid"]})
            refs.append(ref(rid, "service", "4", "fixed", active=en == 1, uid="N:1", locator=1))
            refs.append(ref(rid, "service", "6", "fixed", active=en == 1, uid=f"N:{t6loc}", locator=t6loc))
        refs.append(ref("sys", "ipv6", "6", "follow", active=False))
        kv = {"ss_basic_mode": "7", "ss_basic_proxy_ipv6": "1" if entry6 else "0", "ss_basic_proxy_ipv6_priority": "fallback"}
        return {"snapshotId": "LIM", "epoch": copy.deepcopy(EPOCH), "schema": 2, "nodes": nodes, "refs": refs, "rules": rules,
                "kv": kv, "acl": {"rows": [acl_row(1, "tv", mac=TV_MAC, port="all")], "mainMode": 7},
                "capabilities": {"udp": True, "ext": True, "mangle": True}, "global6": {"mode": "follow"}}

    def test_12_s108_17_18_row_and_target_limits_no_truncation(self):
        s16 = self.many_rule_snapshot(16, entry6=True)
        sb16 = self.sandbox(s16)
        c16 = self.compile_ok(sb16, snapshotId="LIM")["out"]["data"]
        self.assertEqual((c16["storedRows"], c16["configuredTargets"]), (16, 1))

        s17 = self.many_rule_snapshot(17, entry6=True)
        sb17 = self.sandbox(s17)
        r17 = self.run_shell("routes.compile", compile_req(snapshotId="LIM"), sb=sb17)
        d17 = r17["out"]["data"]
        self.assertIsNone(d17["tableId"])
        self.assertEqual(d17["storedRows"], 17)
        self.assertIn("ROW_LIMIT", [i["code"] for i in d17["issues"]])
        self.assertEqual(list(sb17["tables"].glob("*")), [], "blocked compile must not publish candidate")
        self.assertEqual(r17["tables_before"], r17["tables_after"])
        # Full candidate rows retained internally (no silent truncation), business enabled rows = 16.
        b_en = [x for x in r17["detail"]["candidate"]["rows"] if x["kind"] == "business" and x["family"] == "4" and x["installed"]]
        self.assertEqual(len(b_en), 16)

        for unique, ok in ((8, True), (9, False)):
            su = self.many_rule_snapshot(8 if unique == 8 else 9, unique_v6=unique, entry6=False)
            sbu = self.sandbox(su)
            out = self.run_shell("routes.compile", compile_req(snapshotId="LIM", entry6=False), sb=sbu)["out"]
            d = out["data"]
            self.assertEqual(d["configuredTargets"], unique, "dormant IPv6 explicit targets must count toward configured quota")
            self.assertEqual(d["tableId"] is not None, ok, d)
            if not ok:
                self.assertIn("TARGET_LIMIT", [i["code"] for i in d["issues"]])
            else:
                self.assertLess(d["runtimeTargets"], d["configuredTargets"], "dormant IPv6 targets are not runtime-compiled")

    def test_13_s108_19_direct_fallback_protection_keeps_old_version(self):
        base = make_overlap_snapshot("AB", "fallback", 4)
        base["refs"] = [r for r in base["refs"] if not (r["owner"] == "def")]
        base["refs"].append(ref("def", "fallback", "both", "direct"))
        base["kv"]["ss_basic_shunt_default_node"] = "DIRECT"
        # Base has two valid rules; disable/delete/empty/invalid variants remove every compilable match product.
        sb = self.sandbox(base)
        good = self.compile_ok(sb, snapshotId="OVL", policy6="fallback")["out"]["data"]
        self.assertIsNotNone(good["tableId"])
        old_files = {p.name: p.read_bytes() for p in sb["tables"].glob("*")}
        self.assertTrue(old_files)

        variants = []
        s_disable = copy.deepcopy(base)
        for r in s_disable["rules"]:
            r["enabled"] = 0
        variants.append(s_disable)
        s_del = copy.deepcopy(base)
        s_del["rules"] = []
        variants.append(s_del)
        s_empty = copy.deepcopy(base)
        s_empty["rules"] = [dict(s_empty["rules"][0], domains=[], ips=[])]
        variants.append(s_empty)
        s_inv = copy.deepcopy(base)
        s_inv["rules"] = [dict(s_inv["rules"][0], target_node_id="999")]
        s_inv["refs"] = [rf for rf in s_inv["refs"] if not (rf["owner"] == "A" and rf["family"] == "4")] + [
            ref("A", "service", "4", "fixed", uid="N:missing999", locator=999)]
        variants.append(s_inv)

        for snap in variants:
            r = self.run_shell("routes.compile", compile_req(snapshotId="OVL", policy6="fallback"), sb=sb, snap=snap)["out"]
            self.assertEqual(r["kind"], "response", r)
            d = r["data"]
            self.assertIsNone(d["tableId"])
            self.assertIn("EMPTY_DIRECT_FALLBACK", [i["code"] for i in d["issues"]])
            disp = self.run_js("return R.compileResult(input);", d)
            self.assertEqual(disp, {"result": "EMPTY_DIRECT_FALLBACK", "canApply": False, "keepOld": True, "repair": "add_valid_or_change_default"})
        after_files = {p.name: p.read_bytes() for p in sb["tables"].glob("*")}
        self.assertEqual(after_files, old_files, "old published table must survive all rejected compiles")

    def test_14_s108_20_cold_partial_and_digest_invalidation(self):
        snap = make_overlap_snapshot("AB", "fallback", 4)
        sb = self.sandbox(snap)
        c1 = self.compile_ok(sb, snapshotId="OVL", policy6="fallback")["out"]["data"]
        c2 = self.compile_ok(sb, snapshotId="OVL", policy6="fallback")["out"]["data"]
        self.assertEqual(c1, c2, "same input cold/partial must produce identical decision tables")
        for k in ("order4", "order6"):
            self.assertEqual(c1[k], c2[k])
        self.assertEqual(c1["dns4"], c2["dns4"])
        self.assertEqual(c1["acl4"], c2["acl4"])

        # Resolver choice does not alter sequence or DNS selection order (dnsDiff 0, aclDiff 0).
        c_smart = self.compile_ok(sb, snapshotId="OVL", policy6="fallback", resolver="smart")["out"]["data"]
        for k in ("order4", "order6", "dns4", "dns6", "acl4", "acl6"):
            self.assertEqual(c1[k], c_smart[k], k)

        # Same count, changed resource digest -> different tableId and old tableId stale for new epoch.
        ep2 = dict(EPOCH, resourceDigest="rules2")
        snap2 = make_overlap_snapshot("AB", "fallback", 4)
        snap2["epoch"] = copy.deepcopy(ep2)
        sb2 = self.sandbox(snap2)
        c3 = self.compile_ok(sb2, snapshotId="OVL", policy6="fallback", epoch=ep2)["out"]["data"]
        self.assertNotEqual(c1["tableId"], c3["tableId"])
        st = self.run_shell("routes.trace", trace_req(c1["tableId"], device(), epoch=ep2), sb=sb2)["out"]
        self.assert_fault(st, "STALE_TABLE", "tableId", "routes.trace")

        # Same resourceDigest and same rule count but reordered rules -> rules digest changes tableId.
        snap3 = make_overlap_snapshot("AB", "fallback", 4)
        # Reorder via draft rules order on draft view (also verifies rules array order drives sequence).
        snap3["draft"] = {"rules": list(reversed(snap3["rules"]))}
        sb3 = self.sandbox(snap3)
        c3b = self.compile_ok(sb3, snapshotId="OVL", view="draft", policy6="fallback")["out"]["data"]
        self.assertNotEqual(c1["tableId"], c3b["tableId"])
        self.assertEqual(c3b["order4"][:2], ["B", "A"])

    def test_15_front_chain_outermost_to_landing_uid_array(self):
        snap = make_r12_snapshot()
        snap["nodes"].append(node(9, uid="A:u9", identity="u9"))
        snap["extras"] = {"2": {"dialerRaw": "8"}, "8": {"dialerRaw": "9"}}
        sb = self.sandbox(snap)
        c = self.compile_ok(sb)["out"]["data"]
        t = self.trace(sb, c["tableId"], device(family="4"))["out"]["data"]
        self.assertEqual(t["path"], ["A:u9", "A:u8", "A:u2"], "path must run outermost front -> landing")
        t6 = self.trace(sb, c["tableId"], device(family="6"))["out"]["data"]
        self.assertEqual(t6["path"], ["A:u41"])

        # Cycle in front chain -> explicit business row blocked in place (no fallthrough to default direct).
        snap_c = make_overlap_snapshot("AB", "fallback", 4)
        snap_c["extras"] = {"1": {"dialerRaw": "2"}, "2": {"dialerRaw": "1"}}
        sb_c = self.sandbox(snap_c)
        cc = self.compile_ok(sb_c, snapshotId="OVL", policy6="fallback")["out"]["data"]
        tc = self.trace(sb_c, cc["tableId"], device(family="4", domain="overlap.invalid"))
        self.assertEqual(tc["out"]["data"]["action"], "blocked")
        self.assertEqual(tc["detail"]["detail"]["result"], "blocked")
        self.assertFalse(tc["detail"]["detail"]["fallthrough"])

    def test_16_capability_limit_and_dns_filter_capability_limit(self):
        # Lite build does not support AnyTLS type 9 -> rule cannot silently fall through or direct.
        snap_lite = make_overlap_snapshot("AB", "fallback", 4)
        snap_lite["edition"] = "lite"
        snap_lite["nodes"][0]["type"] = 9  # node 1 (rule A IPv4 landing) becomes Full-only type 9
        sb_lite = self.sandbox(snap_lite)
        cl = self.compile_ok(sb_lite, snapshotId="OVL", policy6="fallback")["out"]["data"]
        tl = self.trace(sb_lite, cl["tableId"], device(family="4", domain="overlap.invalid"))["out"]["data"]
        self.assertEqual(tl["action"], "blocked")
        self.assertIn("CAPABILITY_LOSS", [i["code"] for i in cl["issues"]])

        # AAAA filter capability missing: report unknown limitation, keep A, do not claim filter hit.
        snap_cap = make_overlap_snapshot("AB", "override", "reject")
        snap_cap["capabilities"]["aaaaFilter"] = False
        sb_cap = self.sandbox(snap_cap)
        cc = self.compile_ok(sb_cap, snapshotId="OVL", policy6="override")["out"]["data"]
        self.assertIn("DNS_CAPABILITY_LIMITED", [i["code"] for i in cc["issues"]])
        tc = self.trace(sb_cap, cc["tableId"], device(family="6", domain="overlap.invalid"))["out"]["data"]
        self.assertEqual(tc["dnsAAAA"], "unknown")
        self.assertEqual(tc["dnsA"], "keep")
        self.assertTrue(self.ev_valid(tc))

    def test_17_dedicated_entry_order_gating_and_name_collision(self):
        snap = make_r12_snapshot()
        # Business rule literally named/ID'd like special services must remain in business section.
        biz_rtc = {"id": "rtc", "enabled": 1, "target_node_id": "2", "ipv6_mode": "inherit", "domains": ["rtc-biz.invalid"]}
        snap["rules"] = [biz_rtc, snap["rules"][0]]
        snap["refs"] = [r for r in snap["refs"] if not (r["owner"] == "video")] + [
            ref("video", "service", "4", "fixed", uid="A:u2", locator=2),
            ref("video", "service", "6", "fixed", uid="A:u41", locator=41),
            ref("rtc", "service", "4", "fixed", uid="A:u2", locator=2),
            ref("rtc", "service", "6", "inherit"),
        ]
        # Replace WebRTC special config with explicit special ID and switch on; business owner 'rtc' ref above was overwritten?
        # Keep distinct owner 'rtc_biz' via rule id 'rtc' would collide with webrtc ref owner 'rtc'; use business name 'rtc' and id 'rtc_biz'.
        snap["rules"][0] = dict(biz_rtc, id="rtc_biz", name="rtc")
        snap["refs"] = [r for r in snap["refs"] if not (r["owner"] == "rtc" and r["role"] == "service")] + [
            ref("rtc_biz", "service", "4", "fixed", uid="A:u2", locator=2), ref("rtc_biz", "service", "6", "inherit")]
        snap["special"] = {
            "socks": {"enabled": True, "inboundTags": ["socks-in"], "protocols": ["tcp", "udp"], "ports": "1080"},
            "api": {"enabled": True, "inboundTags": ["api-in"], "protocols": ["tcp"], "ports": "10085"},
            "dnsRelay": {"enabled": True, "inboundTags": ["dns_udp_53"], "protocols": ["udp"], "ports": "all"},
            "statusProbe": {"enabled": True, "inboundTags": ["tproxy-in"], "protocols": ["tcp"], "ports": "all"},
            "webrtc": {"enabled": True, "id": "rtc", "ports": "3478-3481,5349"},
            "statusProbe6": {"enabled": True, "inboundTags": ["tproxy-in-v6"], "protocols": ["tcp"], "ports": "all"},
            "webrtc6": {"enabled": True, "id": "rtc6", "ports": "3478-3481,5349"},
        }
        snap["global6"] = {"mode": "direct"}
        snap["kv"]["ss_basic_block_webrtc"] = "1"
        snap["acl"]["rows"][0]["port"] = "all"
        snap["acl"]["rows"][0]["udp"] = "1"
        sb = self.sandbox(snap)
        d = self.compile_ok(sb)["out"]["data"]
        self.assertEqual(d["order4"][:6], ["socks", "api", "dnsRelay", "statusProbe", "rtc", "rtc_biz"])
        self.assertEqual(d["order4"][-1], "def")
        self.assertIn("rtc_biz", d["order4"][5:-1])
        # Full IPv6 slot ordering: socks/api/dnsRelay pre, business, probe6/webrtc6 post, global6, fss_default.
        det_rows = self.run_shell("routes.compile", compile_req(), sb=sb)["detail"]["table"]["rows"]
        seq6 = [x for x in det_rows if x["family"] == "6" and x["installed"]]
        self.assertEqual([x["id"] for x in seq6], ["socks", "api", "dnsRelay", "rtc_biz", "video", "statusProbe6", "rtc6", "global6", "def"])

        # Special inbound/protocol/port matching: exact matches hit special slot; mismatches do not.
        t_socks = self.trace(sb, d["tableId"], device(entry="socks-in", port=1080, domain="any.invalid"))["out"]["data"]
        self.assertEqual((t_socks["ruleId"], t_socks["source"]), ("socks", "special"))
        t_socks_wrong_port = self.trace(sb, d["tableId"], device(entry="socks-in", port=1081, domain="rtc-biz.invalid"))["out"]["data"]
        self.assertEqual(t_socks_wrong_port["ruleId"], "rtc_biz", "socks port mismatch must not hit socks special")
        t_dns = self.trace(sb, d["tableId"], device(entry="dns_udp_53", transport="udp", port=53, domain="x.invalid"))["out"]["data"]
        self.assertEqual(t_dns["ruleId"], "dnsRelay")
        t_dns_tcp = self.trace(sb, d["tableId"], device(entry="dns_udp_53", transport="tcp", port=53, domain="rtc-biz.invalid"))["out"]["data"]
        self.assertEqual(t_dns_tcp["ruleId"], "rtc_biz", "TCP must not hit UDP DNS relay special")
        t_rtc_udp = self.trace(sb, d["tableId"], device(transport="udp", port=3478, domain="other.invalid"))["out"]["data"]
        self.assertEqual(t_rtc_udp["ruleId"], "rtc")
        t_rtc_tcp = self.trace(sb, d["tableId"], device(transport="tcp", port=3478, domain="rtc-biz.invalid"))["out"]["data"]
        self.assertEqual(t_rtc_tcp["ruleId"], "rtc_biz", "TCP must not hit WebRTC UDP special, and named business rule stays business")
        t_biz_named = self.trace(sb, d["tableId"], device(domain="rtc-biz.invalid"))["out"]["data"]
        self.assertEqual(t_biz_named["ruleId"], "rtc_biz")

        # Switch off -> special omitted from sequence entirely.
        snap_off = copy.deepcopy(snap)
        snap_off["special"]["socks"] = {"enabled": False}
        sb_off = self.sandbox(snap_off)
        c_off = self.compile_ok(sb_off)["out"]["data"]
        self.assertNotIn("socks", c_off["order4"])

        # Global IPv6 follow keeps inherit branch even under override (rule says fallback or global follow keeps path).
        snap_gf = make_overlap_snapshot("AB", "override", 4)
        snap_gf["global6"] = {"mode": "follow"}
        snap_gf["kv"]["ss_basic_proxy_ipv6_priority"] = "override"
        sb_gf = self.sandbox(snap_gf)
        c_gf = self.compile_ok(sb_gf, snapshotId="OVL", policy6="override")["out"]["data"]
        t_gf = self.trace(sb_gf, c_gf["tableId"], device(family="6", domain="overlap.invalid"))["out"]["data"]
        self.assertEqual((t_gf["ruleId"], t_gf["action"]), ("A", "proxy"), "global6 follow keeps A inherit branch")
        self.assertEqual(c_gf["dns6"], ["A", "B"])

    def test_18_webrtc_explicit_fixed_invalid_blocks_no_silent_system(self):
        snap = make_r12_snapshot()
        # Replace follow rtc with explicit fixed WebRTC target that is dangling.
        snap["refs"] = [r for r in snap["refs"] if not (r["role"] == "webrtc")] + [
            ref("rtc", "webrtc", "4", "fixed", uid="A:u404", locator=404)]
        snap["kv"]["ss_basic_block_webrtc_node"] = "404"
        sb = self.sandbox(snap)
        r = self.run_shell("routes.compile", compile_req(), sb=sb)
        self.assertEqual(r["out"]["kind"], "response", r["out"])
        d = r["out"]["data"]
        self.assertIsNone(d["tableId"], "explicit WebRTC fixed invalid must block compile, never fall back to system proxy")
        self.assertIn("WEBRTC_TARGET_INVALID", [i["code"] for i in d["issues"]])
        self.assertEqual(list(sb["tables"].glob("*")), [])

        # Valid explicit fixed WebRTC target uses its own chain (and front if set), not silently system 2.
        snap_ok = make_r12_snapshot()
        snap_ok["refs"] = [r for r in snap_ok["refs"] if not (r["role"] == "webrtc")] + [
            ref("rtc", "webrtc", "4", "fixed", uid="A:u8", locator=8)]
        snap_ok["kv"]["ss_basic_block_webrtc_node"] = "8"
        snap_ok["acl"]["rows"][0]["port"] = "all"
        snap_ok["acl"]["rows"][0]["udp"] = "1"
        sb_ok = self.sandbox(snap_ok)
        c_ok = self.compile_ok(sb_ok)["out"]["data"]
        t_rtc = self.trace(sb_ok, c_ok["tableId"], device(transport="udp", port=3478, domain="stun.invalid"))["out"]["data"]
        self.assertEqual((t_rtc["ruleId"], t_rtc["action"], t_rtc["path"]), ("rtc", "proxy", ["A:u8"]))

    def test_19_evidence_predicted_loaded_probe_unknown(self):
        sb = self.sandbox(make_r12_snapshot())
        c = self.compile_ok(sb)["out"]["data"]
        tid = c["tableId"]
        self.assertEqual(self.trace(sb, tid, device())["out"]["data"]["evidence"], "predicted")

        # Router-originated or mismatched probe must NOT prove an unobserved LAN device request.
        router_probe = {"family": "4", "entry": "router", "source4": TV_IP, "transport": "tcp", "port": 443,
                        "domain": "video.invalid", "realRequest": True, "initiator": "router", "runEpoch": 7, "observed": {"action": "proxy"}}
        t_router_only = self.run_shell("routes.trace", trace_req(tid, device()), sb=sb,
                                       env_files={"FSS4_ROUTES_EVIDENCE_FILE": {"probes": [router_probe]}})["out"]["data"]
        self.assertEqual(t_router_only["evidence"], "predicted")
        fake_dev_router_init = dict(router_probe, entry="lan", initiator="router", scope="router")
        t_fake = self.run_shell("routes.trace", trace_req(tid, device()), sb=sb,
                                env_files={"FSS4_ROUTES_EVIDENCE_FILE": {"probes": [fake_dev_router_init]}})["out"]["data"]
        self.assertEqual(t_fake["evidence"], "predicted")

        # Real device-originated request matching family/entry/5-tuple/domain/generation -> probe.
        good_probe = {"family": "4", "entry": "lan", "source4": TV_IP, "mac": TV_MAC, "transport": "tcp", "port": 443,
                      "domain": "video.invalid", "realRequest": True, "initiator": "device:192.0.2.26", "runEpoch": 7,
                      "loadedRevision": 12, "wanEpoch": 4, "bootId": "B1", "observed": {"action": "proxy", "outcome": "ok"}}
        t_probe = self.run_shell("routes.trace", trace_req(tid, device()), sb=sb,
                                 env_files={"FSS4_ROUTES_EVIDENCE_FILE": {"probes": [good_probe]}})["out"]["data"]
        self.assertEqual(t_probe["evidence"], "probe")
        stale_probe = dict(good_probe, runEpoch=6)
        t_stale_probe = self.run_shell("routes.trace", trace_req(tid, device()), sb=sb,
                                       env_files={"FSS4_ROUTES_EVIDENCE_FILE": {"probes": [stale_probe]}})["out"]["data"]
        self.assertEqual(t_stale_probe["evidence"], "predicted")
        other_dom_probe = dict(good_probe, domain="other.invalid")
        t_other = self.run_shell("routes.trace", trace_req(tid, device()), sb=sb,
                                 env_files={"FSS4_ROUTES_EVIDENCE_FILE": {"probes": [other_dom_probe]}})["out"]["data"]
        self.assertEqual(t_other["evidence"], "predicted")

        # loaded evidence requires matching loaded generation AND component readback verification.
        snap_l = make_r12_snapshot()
        snap_l["loadedEvidence"] = {"verified": True, "loadedRevision": 12, "runEpoch": 7, "bootId": "B1", "wanEpoch": 4,
                                    "components": {"route": "verified", "dns": "verified"}}
        sb_l = self.sandbox(snap_l)
        cl = self.compile_ok(sb_l, view="loaded")["out"]["data"]
        self.assertEqual(self.trace(sb_l, cl["tableId"], device())["out"]["data"]["evidence"], "loaded")

        snap_l_bad = make_r12_snapshot()
        snap_l_bad["loadedEvidence"] = {"verified": True, "loadedRevision": 11, "runEpoch": 7, "bootId": "B1", "wanEpoch": 4,
                                        "components": {"route": "verified"}}
        sb_lb = self.sandbox(snap_l_bad)
        clb = self.compile_ok(sb_lb, view="loaded")["out"]["data"]
        self.assertEqual(self.trace(sb_lb, clb["tableId"], device())["out"]["data"]["evidence"], "predicted")

        snap_l_no_rb = make_r12_snapshot()
        snap_l_no_rb["loadedEvidence"] = {"verified": True, "loadedRevision": 12, "runEpoch": 7, "bootId": "B1", "wanEpoch": 4,
                                          "components": {"route": "failed"}}
        sb_lr = self.sandbox(snap_l_no_rb)
        clr = self.compile_ok(sb_lr, view="loaded")["out"]["data"]
        self.assertEqual(self.trace(sb_lr, clr["tableId"], device())["out"]["data"]["evidence"], "predicted")

        # Unknown device source for IPv6 ACL cannot be reported as verified/predicted match.
        t_unk = self.trace(sb, tid, device(family="6", mac=""))["out"]["data"]
        self.assertEqual(t_unk["evidence"], "unknown")
        for item in (t_probe, t_unk, t_other):
            self.assertIn(item["evidence"], ("predicted", "loaded", "probe", "unknown"))

    def test_20_real_snapshot_read_schema1_and_schema2_integration(self):
        import base64
        import test_fss4_snapshot as T

        T.Fss4SnapshotTests.setUpClass()
        helper = T.Fss4SnapshotTests("test_r12_schema2_ready_exact_spec")
        for schema in (1, 2):
            db = T.r12_db(schema, with_native_identity=(schema == 1))
            db["ss_basic_proxy_ipv6"] = "1"
            meta = helper.meta_for(db, um=T.r12_uid_map())
            res = helper.run_snapshot(db, schema=schema, metadata=meta)
            snap_data = helper.assert_envelope(res["out"])
            self.assertEqual(snap_data["state"], "ready", snap_data["issues"])
            raw_rules = json.loads(base64.b64decode(db["ss_basic_shunt_rules"]).decode("utf-8"))
            handle = {
                "snapshotId": "R12", "epoch": copy.deepcopy(EPOCH), "schema": schema, "edition": "full",
                "state": snap_data["state"], "nodes": snap_data["nodes"], "refs": snap_data["refs"],
                "rules": raw_rules, "kv": db,
                "acl": {"rows": [acl_row(1, "tv", mac=TV_MAC, mode="7", port="443"),
                                 acl_row(2, "rest", match="mac", mac=PHONE_MAC, mode="7", port="all")], "mainMode": 7, "dnsHijack": True},
                "capabilities": {"udp": True, "ext": True, "mangle": True},
            }
            sb = self.sandbox(handle)
            d = self.compile_ok(sb)["out"]["data"]
            self.assertEqual((d["order4"], d["order6"], d["storedRows"], d["configuredTargets"]),
                             (["rtc", "video", "def"], ["video", "def"], 1, 2))
            t6 = self.trace(sb, d["tableId"], device(family="6"))["out"]["data"]
            self.assertEqual((t6["path"], t6["action"], t6["source"]), (["A:u41"], "proxy", "explicit6"))

            # ACL kv form (ss_acl_* keys) also flows through PR1 normalizer.
            handle2 = copy.deepcopy(handle)
            handle2["acl"] = {"kv": {"ss_acl_match_1": "mac", "ss_acl_mac_1": TV_MAC, "ss_acl_mode_1": "7", "ss_acl_port_1": "443"}, "mainMode": 7}
            sb2 = self.sandbox(handle2)
            d2 = self.compile_ok(sb2)["out"]["data"]
            self.assertEqual(d2["acl4"], ["acl_1", "rest"])
            self.assertEqual(self.trace(sb2, d2["tableId"], device(family="6"))["out"]["data"]["aclId"], "acl_1")

    def test_21_lists_source_conflicts_sanitization_and_lite_acl(self):
        snap = make_overlap_snapshot("AB", "override", 4)
        snap["lists"] = [
            {"id": "d1", "list": "direct", "line": 3, "domains": ["shared.example"]},
            {"id": "p1", "list": "proxy", "line": 7, "domains": ["shared.example"]},
        ]
        snap["dnsSources"] = [
            {"domain": "overlap.invalid", "kind": "business", "source": "sub_one", "sourceId": "s1", "group": "chn", "upstream": "chn", "aaaa": "keep"},
            {"domain": "overlap.invalid", "kind": "business", "source": "sub_two", "sourceId": "s2", "group": "gfw", "upstream": "gfw", "aaaa": "keep"},
        ]
        snap["choiceOrder"] = ["gfw"]
        snap["rules"][0]["password"] = "TopSecretPasswordXYZ"
        snap["rules"][0]["sub_url"] = "https://user:tok_secret_url_123@sub.example.invalid/path"
        snap["rules"][0]["custom_b64"] = "dG9wLXNlY3JldA=="
        sb = self.sandbox(snap)
        r = self.compile_ok(sb, snapshotId="OVL", policy6="override")
        d = r["out"]["data"]
        self.assertIsNotNone(d["tableId"])
        lc_issues = [i for i in d["issues"] if i["code"] == "LIST_CONFLICT"]
        self.assertEqual(len(lc_issues), 1)
        self.assertEqual((lc_issues[0]["expected"], lc_issues[0]["observed"]), ("direct row 3", "proxy row 7"))
        self.assertIn("DNS_POLICY_CONFLICT", [i["code"] for i in d["issues"]])
        pol = [p for p in r["detail"]["meta"]["sourcePolicies"] if p["domain"] == "overlap.invalid"][0]
        self.assertTrue(pol["policyConflict"])
        self.assertEqual(pol["policy"]["group"], "gfw")
        self.assertEqual(pol["chosenBy"], "choice_order")
        self.assertEqual(sorted(pol["sourceNames"]), ["sub_one", "sub_two"])
        self.assertEqual(pol["sources"][0]["source"] in ("sub_one", "sub_two"), True)

        # JS detailed model identical to shell detailed model for conflicts/sanitization inputs.
        js_det = self.run_js("return R.computeRoutesCompileDetailed(input.req, input.snap).model;",
                             {"req": compile_data(snapshotId="OVL", policy6="override"), "snap": snap})
        self.assertEqual(r["detail"], js_det)

        # All outputs, issues and persisted candidate table exclude secrets / URLs.
        t = self.trace(sb, d["tableId"], device(family="6", domain="overlap.invalid"))["out"]
        table_files_text = "".join(p.read_text(encoding="utf-8") for p in sb["tables"].glob("*"))
        for blob in (json.dumps(r["out"]), json.dumps(t), table_files_text, json.dumps(d["issues"])):
            for needle in ("TopSecretPasswordXYZ", "tok_secret_url_123", "https://", "dG9wLXNlY3JldA=="):
                self.assertNotIn(needle, blob)

    def test_22_test_hook_default_off_and_sourced_entries(self):
        sb = self.sandbox(make_r12_snapshot(), explicit_table_dir=False)
        never = sb["scratch"] / "never.json"
        r = self.run_shell("routes.compile", compile_req(), sb=sb, detail=False,
                           extra_env={"FSS4_ROUTES_DETAIL_OUT": str(never)})
        self.assertEqual(r["out"]["kind"], "response")
        self.assertFalse(never.exists(), "detail hook must be disabled unless FSS4_TEST_MODE=1")
        r = self.run_shell("routes.compile", compile_req(), sb=sb, detail=True)

        # Sourced pure helper without filesystem writes works from stdin and from model file.
        model_in = {"req": compile_data(), "snap": make_r12_snapshot(), "ctx": {}}
        mfile = sb["scratch"] / "model-in.json"
        mfile.write_text(json.dumps(model_in), encoding="utf-8")
        proc = subprocess.run(["sh", "-c", '. "$1"; fss4_routes_pure "compute_routes_compile" "$2"', "sh", str(ROUTES_SH), mfile],
                              capture_output=True, timeout=60, env=dict(os.environ, FSS4_JQ_BIN=self.jq, TMPDIR=str(sb["scratch"])))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertEqual(json.loads(proc.stdout), r["detail"])

        # Default compile wrote no table files; trace from an explicit FSS4_ROUTES_TABLE_FILE handle.
        self.assertEqual(r["tables_after"], {})
        self.assertEqual(list(sb["tables"].iterdir()), [])
        tid = r["out"]["data"]["tableId"]
        tbl_file = sb["scratch"] / "explicit-table.json"
        tbl_file.write_text(json.dumps({"v": 1, "kind": "fss4-route-table", "table": r["detail"]["table"]}), encoding="utf-8")
        src_proc = subprocess.run(["sh", "-c", '. "$1"; fss4_routes_trace', "sh", str(ROUTES_SH)],
                                  input=json.dumps(trace_req(tid, device())).encode(), capture_output=True, timeout=60,
                                  env=dict(os.environ, FSS4_JQ_BIN=self.jq, TMPDIR=str(sb["scratch"]), FSS4_ROUTES_TABLE_FILE=str(tbl_file)))
        self.assertEqual(src_proc.returncode, 0, src_proc.stderr.decode())
        self.assertEqual(json.loads(src_proc.stdout)["data"]["ruleId"], "video")

    def test_23_package_build_does_not_strip_routes_files(self):
        build_text = (ROOT / "build.sh").read_text(encoding="utf-8")
        for line in build_text.splitlines():
            if "rm -" not in line:
                continue
            self.assertNotIn("ss_fss4_routes.sh", line)
            self.assertNotIn("fss4-routes.js", line)
        self.assertTrue(ROUTES_SH.exists() and ROUTES_JS.exists())

    def test_24_extended_full_model_parity_special_limits_pending_evidence(self):
        pairs = []
        # Blocked limits and NO_NODE_A (non-fault blocked response models)
        s_row = self.many_rule_snapshot(17)
        pairs.append((s_row, compile_data(snapshotId="LIM")))
        s_tg = self.many_rule_snapshot(9, unique_v6=9, entry6=False)
        pairs.append((s_tg, compile_data(snapshotId="LIM", entry6=False)))
        s_noa = make_r12_snapshot()
        s_noa["nodes"][2].update({"server": "pure6.example.invalid", "nodeA": 0, "nodeAAAA": 1})
        s_noa["nodeV4Only"] = True
        s_noa["kv"]["ss_basic_node_ipv4_only"] = "1"
        pairs.append((s_noa, compile_data(nodeV4Only=True)))

        # Custom special rows + WebRTC invalid + WAN6 pending + global follow override
        s_sp = make_r12_snapshot()
        s_sp["special"] = {"socks": {"enabled": True, "ports": "1080"}, "api": {"enabled": True, "ports": "10085"},
                           "dnsRelay": {"enabled": True}, "statusProbe": {"enabled": True}}
        s_sp["acl"]["rows"][0]["port"] = "all"
        pairs.append((s_sp, compile_data()))
        s_wi = make_r12_snapshot()
        s_wi["refs"] = [r for r in s_wi["refs"] if r["role"] != "webrtc"] + [ref("rtc", "webrtc", "4", "fixed", uid="A:u404", locator=404)]
        pairs.append((s_wi, compile_data()))
        s_wp = make_r12_snapshot()
        s_wp["wan6"] = {"pending": True, "wanEpoch": 5}
        pairs.append((s_wp, compile_data()))
        s_gf = make_overlap_snapshot("AB", "override", 4)
        s_gf["global6"] = {"mode": "follow"}
        s_gf["kv"]["ss_basic_proxy_ipv6_priority"] = "override"
        pairs.append((s_gf, compile_data(snapshotId="OVL", policy6="override")))

        for snap, req in pairs:
            req["snapshotId"] = snap["snapshotId"]
            sb = self.sandbox(snap)
            sh = self.run_shell("routes.compile", req_env("routes.compile", req), sb=sb, detail=True)
            # Direct compileCore comparison avoids envelope detail model key mismatch.
            js_core = self.run_js("return R.compileCore(input);", {"req": req, "snap": snap, "ctx": {}})
            self.assertIsNotNone(sh["detail"], sh["out"])
            self.assertEqual(sh["detail"], js_core)
            self.assertEqual(sh["out"]["data"], js_core["out"])

            if js_core["table"] is None:
                continue
            traces = [
                (trace_req(js_core["table"]["tableId"], device(family="4", domain="overlap.invalid" if snap.get("global6") else "video.invalid")), {}),
                (trace_req(js_core["table"]["tableId"], device(family="6", domain="overlap.invalid" if snap.get("global6") else "video.invalid")), {}),
            ]
            for treq, ctx in traces:
                sh_t = self.run_shell("routes.trace", treq, sb=sb, detail=True,
                                      env_files=({"FSS4_ROUTES_EVIDENCE_FILE": ctx} if ctx else None))
                js_t = self.run_js("return R.traceCore(input);", {"req": treq["data"], "table": js_core["table"], "ctx": ctx})
                self.assertEqual(sh_t["detail"], js_t, (snap["snapshotId"], treq, sh_t["out"], js_t))

        # Loaded + probe trace parity with evidence ctx.
        snap_l = make_r12_snapshot()
        snap_l["loadedEvidence"] = {"verified": True, "loadedRevision": 12, "runEpoch": 7, "bootId": "B1", "wanEpoch": 4,
                                    "components": {"route": "verified"}}
        sb_l = self.sandbox(snap_l)
        r_l = self.run_shell("routes.compile", compile_req(view="loaded"), sb=sb_l)
        tbl_l = r_l["detail"]["table"]
        tid_l = tbl_l["tableId"]
        for ctx in ({}, {"probes": [{"family": "4", "entry": "lan", "source4": TV_IP, "transport": "tcp", "port": 443,
                                      "domain": "video.invalid", "realRequest": True, "initiator": "client-1", "runEpoch": 7, "observed": True}]}):
            treq = trace_req(tid_l, device())
            ef = {"FSS4_ROUTES_EVIDENCE_FILE": ctx} if ctx else None
            sh_t = self.run_shell("routes.trace", trace_req(tid_l, device()), sb=sb_l, env_files=ef)
            js_t = self.run_js("return R.traceCore(input);", {"req": treq["data"], "table": tbl_l, "ctx": ctx})
            self.assertEqual(sh_t["detail"], js_t)

    # ---- 主审返修独立反例：以下断言在 Shell 与 JS 两端各自对固定预期值成立，再做一致性比较 ----

    def compile_both(self, sb: dict, snap: dict, **ckw):
        req = compile_data(**ckw)
        sh_r = self.run_shell("routes.compile", req_env("routes.compile", req), sb=sb, snap=snap, detail=True)
        js_r = self.run_js(
            "var d = R.computeRoutesCompileDetailed(input.req, input.snap); return {env:d.env, table:d.table, model:d.model};",
            {"req": req, "snap": snap})
        if sh_r["detail"] is not None and isinstance(js_r.get("model"), dict) and "out" in js_r["model"]:
            self.assertEqual(sh_r["detail"], js_r["model"], "full compile model parity")
        return sh_r, js_r

    def trace_both(self, sb: dict, sh_table_id: str, js_table: dict, dev: dict, epoch: dict | None = None, ctx: dict | None = None):
        tr = trace_req(sh_table_id, dev, epoch)
        sh_t = self.run_shell("routes.trace", tr, sb=sb, detail=True,
                              env_files=({"FSS4_ROUTES_EVIDENCE_FILE": ctx} if ctx is not None else None))
        js_env = self.run_js(
            "return R.computeRoutesTraceEnvelope(input.tr, {table:input.t}, input.ctx);",
            {"tr": tr["data"], "t": js_table, "ctx": ctx or {}})
        self.assertEqual(sh_t["out"]["kind"], "response", sh_t["out"])
        self.assertEqual(js_env["kind"], "response", js_env)
        self.assertEqual(sh_t["out"], js_env, "trace envelope parity")
        return sh_t["out"]["data"], js_env["data"]

    def test_25_r1_default_compile_no_publish_real_table_dir(self):
        for detail in (False, True):
            sb = self.sandbox(make_r12_snapshot(), explicit_table_dir=False)
            r = self.run_shell("routes.compile", compile_req(), sb=sb, detail=detail)
            self.assertEqual(r["out"]["kind"], "response")
            self.assertIsNotNone(r["out"]["data"]["tableId"])
            self.assertEqual(r["tables_after"], {}, "default compile must not write monitored table dir")
            self.assertEqual(list(sb["tables"].iterdir()), [])
            expected_scratch = {"detail.json"} if detail else set()
            self.assertEqual({p.name for p in sb["scratch"].iterdir() if p.is_file()}, expected_scratch)
            self.assertEqual({str(p.relative_to(sb["scratch"])) for p in sb["scratch"].rglob("*") if p.is_dir()}, set(),
                             "temp work dirs must be cleaned and no cache dirs created")
        # Without explicit table dir and without explicit table file, compiled table is not retrievable across CLI calls.
        sb0 = self.sandbox(make_r12_snapshot(), explicit_table_dir=False)
        c0 = self.compile_ok(sb0)["out"]["data"]
        tr_unknown = self.run_shell("routes.trace", trace_req(c0["tableId"]), sb=sb0)["out"]
        self.assert_fault(tr_unknown, "STALE_TABLE", "tableId", "routes.trace")
        self.assertEqual(list(sb0["tables"].iterdir()), [])

        # JS pure compile never touches filesystem either (run in same sandbox cwd with table dir empty).
        before_tp = {str(p.relative_to(sb0["tp"])) for p in sb0["tp"].rglob("*") if p.is_file()}
        js_c = self.run_js("return R.computeRoutesCompileEnvelope(input.req, input.snap);",
                           {"req": compile_data(), "snap": make_r12_snapshot()})
        after_tp = {str(p.relative_to(sb0["tp"])) for p in sb0["tp"].rglob("*") if p.is_file()}
        self.assertEqual(js_c["data"], c0)
        self.assertEqual(before_tp, after_tp, "JS compile must not write any files")
        self.assertEqual(list(sb0["tables"].iterdir()), [])

        # Explicit opt-in dir: allowed compile writes exactly one table; blocked compile and trace leave it byte-identical.
        sb1 = self.sandbox(make_r12_snapshot(), explicit_table_dir=True)
        c1r = self.compile_ok(sb1)
        self.assertEqual(len(c1r["tables_before"]), 0)
        self.assertEqual(len(c1r["tables_after"]), 1)
        old_map = dict(c1r["tables_after"])
        t1 = self.trace(sb1, c1r["out"]["data"]["tableId"], device())
        self.assertEqual(t1["tables_after"], old_map)
        s_blk = make_r12_snapshot()
        s_blk["nodes"][2].update({"a": [], "nodeA": 0})
        s_blk["nodeV4Only"] = True
        s_blk["kv"]["ss_basic_node_ipv4_only"] = "1"
        blk = self.run_shell("routes.compile", compile_req(nodeV4Only=True), sb=sb1, snap=s_blk)
        self.assertIsNone(blk["out"]["data"]["tableId"])
        self.assertEqual(blk["tables_before"], old_map)
        self.assertEqual(blk["tables_after"], old_map, "blocked compile must keep old published table byte-identical")

    def test_26_r2_preset_custom_b64_material_and_direct_fallback(self):
        b64 = lambda s: __import__("base64").b64encode(s.encode()).decode()
        base = make_r12_snapshot()
        base["refs"] = [r for r in base["refs"] if r["owner"] != "def"] + [ref("def", "fallback", "both", "direct")]
        base["kv"]["ss_basic_shunt_default_node"] = "DIRECT"
        custom_text = "# comment line\ndomain:Custom-Example.Invalid\nfull:exact.custom.invalid\nip-cidr:203.0.113.64/26\nIP-CIDR:2001:db8:99::/64\n"
        custom_rule = {"id": "c1", "source": "custom", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2",
                       "ipv6_mode": "node", "ipv6_node_id": "41", "ipv6_node_identity": "u41", "custom_b64": b64(custom_text)}
        s_c = copy.deepcopy(base)
        s_c["rules"] = [custom_rule]
        s_c["refs"] = [r for r in s_c["refs"] if not r["owner"] == "video"] + [
            ref("c1", "service", "4", "fixed", uid="A:u2", locator=2), ref("c1", "service", "6", "fixed", uid="A:u41", locator=41)]
        sb_c = self.sandbox(s_c)
        sh_c, js_c = self.compile_both(sb_c, s_c)
        for res in (sh_c["out"], js_c["env"]):
            self.assertEqual(res["kind"], "response", res)
            self.assertIsNotNone(res["data"]["tableId"], res["data"])
            self.assertNotIn("EMPTY_DIRECT_FALLBACK", [i["code"] for i in res["data"]["issues"]])
            self.assertIn("c1", res["data"]["order4"])
        for fam, dev, exp_rule, exp_act in [
            ("4", device(family="4", domain="CUSTOM-EXAMPLE.INVALID."), "c1", "proxy"),
            ("4", device(family="4", domain="exact.custom.invalid"), "c1", "proxy"),
            ("4", device(family="4", domain="sub.exact.custom.invalid"), "def", "direct"),
            ("4", device(family="4", domain=None, address="203.0.113.80"), "c1", "proxy"),
            ("6", device(family="6", domain=None, address="2001:db8:99::5"), "c1", "proxy"),
        ]:
            ts, tj = self.trace_both(sb_c, sh_c["out"]["data"]["tableId"], js_c["table"], dev)
            for t in (ts, tj):
                self.assertEqual((t["ruleId"], t["action"]), (exp_rule, exp_act), (fam, dev, t))

        # Builtin preset: site asset list + bare site domain + ip asset tags and inline CIDR expanded from snapshot resources.
        s_p = copy.deepcopy(base)
        s_p["rules"] = [{"id": "p1", "source": "builtin", "preset": "ai_test", "enabled": 1, "target_node_id": "2", "ipv6_mode": "inherit"}]
        s_p["refs"] = [r for r in s_p["refs"] if not r["owner"] == "video"] + [
            ref("p1", "service", "4", "fixed", uid="A:u2", locator=2), ref("p1", "service", "6", "inherit")]
        s_p["presets"] = [{"id": "ai_test", "site": ["asset_ai", "direct-p.example.org"], "ip": ["ip_asset_1", "198.51.100.0/24"]}]
        s_p["siteAssets"] = {"asset_ai": ["domain:ai-one.example", "full:ai-exact.example"]}
        s_p["ipAssets"] = {"ip_asset_1": ["ip-cidr:198.51.100.16/28", "198.51.100.48"]}
        sb_p = self.sandbox(s_p)
        sh_p, js_p = self.compile_both(sb_p, s_p)
        for res in (sh_p["out"], js_p["env"]):
            self.assertIsNotNone(res["data"]["tableId"], res)
            self.assertEqual(res["data"]["storedRows"], 1)
        for dev, exp_rule in [
            (device(domain="www.ai-one.example"), "p1"), (device(domain="ai-exact.example"), "p1"),
            (device(domain="sub.ai-exact.example"), "def"), (device(domain="direct-p.example.org"), "p1"),
            (device(domain=None, address="198.51.100.20"), "p1"), (device(domain=None, address="198.51.100.2"), "p1"),
        ]:
            ts, tj = self.trace_both(sb_p, sh_p["out"]["data"]["tableId"], js_p["table"], dev)
            for t in (ts, tj):
                self.assertEqual(t["ruleId"], exp_rule, (dev, t))

        # Custom preset from kv.ss_basic_shunt_custom_presets (domain_b64 / ip_b64) expands and compiles.
        s_cp = copy.deepcopy(base)
        s_cp["kv"]["ss_basic_shunt_custom_presets"] = b64(json.dumps([
            {"id": "cp_kv", "domain_b64": b64("domain:cp-kv.example\n"), "ip_b64": b64("ip-cidr:203.0.113.128/25\n")}
        ]))
        s_cp["rules"] = [{"id": "cp_rule", "source": "builtin", "preset": "cp_kv", "enabled": 1, "target_node_id": "2", "ipv6_mode": "inherit"}]
        s_cp["refs"] = [r for r in s_cp["refs"] if not r["owner"] == "video"] + [
            ref("cp_rule", "service", "4", "fixed", uid="A:u2", locator=2), ref("cp_rule", "service", "6", "inherit")]
        sb_cp = self.sandbox(s_cp)
        sh_cp, js_cp = self.compile_both(sb_cp, s_cp)
        for res in (sh_cp["out"], js_cp["env"]):
            self.assertIsNotNone(res["data"]["tableId"], res)
        for dev in (device(domain="a.cp-kv.example"), device(domain=None, address="203.0.113.200")):
            ts, tj = self.trace_both(sb_cp, sh_cp["out"]["data"]["tableId"], js_cp["table"], dev)
            for t in (ts, tj):
                self.assertEqual(t["ruleId"], "cp_rule")

        # Genuinely empty custom_b64 (only comments) still triggers EMPTY_DIRECT_FALLBACK.
        s_empty = copy.deepcopy(base)
        s_empty["rules"] = [dict(custom_rule, custom_b64=b64("# nothing\n\n"))]
        s_empty["refs"] = [r for r in s_empty["refs"] if r["owner"] != "c1"]
        sb_e = self.sandbox(s_empty)
        sh_e, js_e = self.compile_both(sb_e, s_empty)
        for res in (sh_e["out"], js_e["env"]):
            self.assertIsNone(res["data"]["tableId"])
            self.assertIn("EMPTY_DIRECT_FALLBACK", [i["code"] for i in res["data"]["issues"]])

    def test_27_r3_configured_targets_by_uid_not_identity(self):
        nodes = [node(10 + i, uid=f"U{i + 1}", identity="shared-ident", server="x.invalid", a=["203.0.113.1"]) for i in range(9)]
        def snap_n(n, same_uid=False):
            refs = [ref("sys", "system", "both", "fixed", uid="U1", locator=10), ref("def", "fallback", "both", "direct")]
            rules = []
            for i in range(n):
                loc = 10 if same_uid else (10 + i)
                u = "U1" if same_uid else f"U{i + 1}"
                rules.append({"id": f"r{i + 1}", "enabled": 1, "target_node_id": str(loc), "ipv6_mode": "reject", "domains": [f"u{i}.invalid"]})
                refs.append(ref(f"r{i + 1}", "service", "4", "fixed", uid=u, locator=loc))
                refs.append(ref(f"r{i + 1}", "service", "6", "reject"))
            refs.append(ref("sys", "ipv6", "6", "follow", active=False))
            return {"snapshotId": "LIM", "epoch": copy.deepcopy(EPOCH), "schema": 2, "nodes": nodes, "refs": refs, "rules": rules,
                    "global6": {"mode": "follow"}, "kv": {"ss_basic_mode": "7", "ss_basic_proxy_ipv6": "1", "ss_basic_proxy_ipv6_priority": "fallback"},
                    "acl": {"rows": [acl_row(1, "tv", mac=TV_MAC, port="all")], "mainMode": 7}, "capabilities": {"udp": True, "ext": True, "mangle": True}}
        for n, exp_t, ok in ((8, 8, True), (9, 9, False)):
            s = snap_n(n)
            sb = self.sandbox(s)
            sh, js = self.compile_both(sb, s, snapshotId="LIM")
            for res in (sh["out"], js["env"]):
                d = res["data"]
                self.assertEqual(d["configuredTargets"], exp_t, "quota must dedup by UID, not shared identity")
                self.assertEqual(d["tableId"] is not None, ok)
                if not ok:
                    self.assertIn("TARGET_LIMIT", [i["code"] for i in d["issues"]])
        # 9 rules all pointing to same UID count once.
        s_same = snap_n(9, same_uid=True)
        sb_s = self.sandbox(s_same)
        sh_s, js_s = self.compile_both(sb_s, s_same, snapshotId="LIM")
        for res in (sh_s["out"], js_s["env"]):
            self.assertEqual(res["data"]["configuredTargets"], 1)
            self.assertIsNotNone(res["data"]["tableId"])

    def test_28_r4_table_id_binds_global_special_acl_caps_and_no_overwrite(self):
        s0 = make_overlap_snapshot("AB", "override", 4)
        s0["special"] = {"socks": {"enabled": True, "inboundTags": ["socks-in"], "ports": "1080", "protocols": ["tcp"]}}
        sb = self.sandbox(s0, explicit_table_dir=True)
        sh0, js0 = self.compile_both(sb, s0, snapshotId="OVL", policy6="override")
        t0 = sh0["out"]["data"]["tableId"]
        self.assertIsNotNone(t0)

        s_g6 = copy.deepcopy(s0)
        s_g6["global6"]["targetUid"] = "N:4"  # only global6.targetUid changed (nodes N:4 and N:5 both exist)
        sh_g, js_g = self.compile_both(sb, s_g6, snapshotId="OVL", policy6="override")
        s_sp = copy.deepcopy(s0)
        s_sp["special"]["socks"]["ports"] = "1081"  # only socks.ports changed
        sh_sp, js_sp = self.compile_both(sb, s_sp, snapshotId="OVL", policy6="override")
        s_acl = copy.deepcopy(s0)
        s_acl["acl"]["rows"][0]["mode"] = "2"
        sh_ac, js_ac = self.compile_both(sb, s_acl, snapshotId="OVL", policy6="override")
        s_cap = copy.deepcopy(s0)
        s_cap["capabilities"]["udp"] = False
        sh_cap, js_cap = self.compile_both(sb, s_cap, snapshotId="OVL", policy6="override")

        tids = [t0, sh_g["out"]["data"]["tableId"], sh_sp["out"]["data"]["tableId"], sh_ac["out"]["data"]["tableId"], sh_cap["out"]["data"]["tableId"]]
        self.assertEqual(len(set(tids)), 5, f"each behavior change must change tableId: {tids}")
        self.assertEqual(sh_g["out"]["data"]["tableId"], js_g["env"]["data"]["tableId"])
        self.assertEqual(sh_sp["out"]["data"]["tableId"], js_sp["env"]["data"]["tableId"])
        # Five distinct candidate files coexist; none overwrote an earlier table file.
        final_files = {p.name: p.read_bytes() for p in sb["tables"].glob("*") if p.is_file()}
        self.assertEqual(len(final_files), 5, list(final_files))
        for m in (sh0["tables_after"], sh_g["tables_after"], sh_sp["tables_after"], sh_ac["tables_after"]):
            for fname, content in m.items():
                self.assertEqual(final_files.get(fname), content, "older table file was overwritten")
        # Tracing the first table still returns original global6 target/path for a domain only hitting global layer.
        t_old_g6 = self.trace(sb, t0, device(family="6", domain="unmatched.example"))["out"]["data"]
        self.assertEqual(t_old_g6["ruleId"], "global")

    def test_29_r5_probe_strict_source_observed_and_consistency(self):
        sb = self.sandbox(make_r12_snapshot(), explicit_table_dir=True)
        sh_c, js_c = self.compile_both(sb, make_r12_snapshot())
        tid = sh_c["out"]["data"]["tableId"]
        dev4 = device(family="4", domain="video.invalid")
        base_probe = {"family": "4", "entry": "lan", "source4": TV_IP, "mac": TV_MAC, "transport": "tcp", "port": 443,
                      "domain": "video.invalid", "address": None, "realRequest": True, "initiator": "device:192.0.2.26",
                      "runEpoch": 7, "loadedRevision": 12, "bootId": "B1", "wanEpoch": 4,
                      "observed": {"action": "proxy", "ruleId": "video", "path": ["A:u2"]}}
        ts0, tj0 = self.trace_both(sb, tid, js_c["table"], dev4, ctx={"probes": [base_probe]})
        for t in (ts0, tj0):
            self.assertEqual(t["evidence"], "probe")

        # Explicit loadedRevision=12 positive and epoch.loadedRevision=null rejection (independent on both ends).
        pos12 = copy.deepcopy(base_probe)
        pos12["loadedRevision"] = 12
        tps, tpj = self.trace_both(sb, tid, js_c["table"], dev4, ctx={"probes": [pos12]})
        for t in (tps, tpj):
            self.assertEqual(t["evidence"], "probe")
        ep_null_lr = dict(EPOCH, loadedRevision=None)
        tns, tnj = self.trace_both(sb, tid, js_c["table"], dev4, epoch=ep_null_lr, ctx={"probes": [pos12]})
        for t in (tns, tnj):
            self.assertNotEqual(t["evidence"], "probe")
            self.assertEqual(t["evidence"], "predicted")

        # Uppercase MAC still matches case-insensitively when all else is valid.
        up_mac = dict(base_probe, mac=TV_MAC.upper())
        ts_u, tj_u = self.trace_both(sb, tid, js_c["table"], dev4, ctx={"probes": [up_mac]})
        for t in (ts_u, tj_u):
            self.assertEqual(t["evidence"], "probe")

        negatives = []
        def neg(label, fn):
            r = copy.deepcopy(base_probe)
            fn(r)
            negatives.append((label, r))
        neg("missing_source4", lambda r: r.pop("source4"))
        neg("wrong_source4", lambda r: r.update(source4="192.0.2.99"))
        neg("missing_mac", lambda r: r.pop("mac"))
        neg("wrong_mac", lambda r: r.update(mac=PHONE_MAC))
        neg("missing_observed", lambda r: r.pop("observed"))
        neg("empty_observed", lambda r: r.update(observed={}))
        neg("string_observed", lambda r: r.update(observed="ok"))
        neg("observed_action_mismatch", lambda r: r.update(observed={"action": "direct", "ruleId": "video"}))
        neg("observed_rule_mismatch", lambda r: r.update(observed={"ruleId": "other-rule"}))
        neg("observed_path_mismatch", lambda r: r.update(observed={"path": ["A:u41"]}))
        neg("missing_runEpoch", lambda r: r.pop("runEpoch"))
        neg("missing_loadedRevision", lambda r: r.pop("loadedRevision"))
        neg("null_loadedRevision", lambda r: r.update(loadedRevision=None))
        neg("stale_loadedRevision_11", lambda r: r.update(loadedRevision=11))
        neg("stale_runEpoch", lambda r: r.update(runEpoch=6))
        neg("wrong_bootId", lambda r: r.update(bootId="B2"))
        neg("wrong_wanEpoch", lambda r: r.update(wanEpoch=99))
        neg("router_initiator", lambda r: r.update(initiator="router"))
        neg("router_origin_only", lambda r: (r.pop("initiator"), r.update(origin="router")))
        neg("router_scope", lambda r: r.update(scope="router"))
        neg("router_initiatorType", lambda r: r.update(initiatorType="router"))
        neg("not_real_request", lambda r: r.update(realRequest=False))
        neg("family_mismatch", lambda r: r.update(family="6"))
        neg("entry_mismatch", lambda r: r.update(entry="router"))
        neg("transport_mismatch", lambda r: r.update(transport="udp"))
        neg("port_mismatch", lambda r: r.update(port=8443))
        neg("domain_mismatch", lambda r: r.update(domain="other.invalid"))
        for label, rec in negatives:
            ts, tj = self.trace_both(sb, tid, js_c["table"], dev4, ctx={"probes": [rec]})
            for t in (ts, tj):
                self.assertEqual(t["evidence"], "predicted", f"{label} must not be probe: {t}")
                self.assertNotEqual(t["evidence"], "probe")

        # IP-only device request vs domain probe record or record missing address.
        dev_ip = device(family="4", domain=None, address="203.0.113.9")
        dom_probe_for_ip = copy.deepcopy(base_probe)
        ip_probe = dict(base_probe, domain=None, address="203.0.113.9", observed={"action": "proxy", "ruleId": "def", "path": ["A:u2"]})
        for bad in (dom_probe_for_ip, {k: v for k, v in ip_probe.items() if k != "address"}):
            ts, tj = self.trace_both(sb, tid, js_c["table"], dev_ip, ctx={"probes": [bad]})
            for t in (ts, tj):
                self.assertNotEqual(t["evidence"], "probe")
        ts_ip_ok, tj_ip_ok = self.trace_both(sb, tid, js_c["table"], dev_ip, ctx={"probes": [ip_probe]})
        for t in (ts_ip_ok, tj_ip_ok):
            self.assertEqual(t["evidence"], "probe")

    def test_30_r6_node_missing_server_and_entry6_node_lookup(self):
        s_no = make_r12_snapshot()
        for k in ("server", "a", "aaaa"):
            s_no["nodes"][2].pop(k, None)
        sb_no = self.sandbox(s_no, explicit_table_dir=True)
        sh_no, js_no = self.compile_both(sb_no, s_no)
        for res in (sh_no["out"], js_no["env"]):
            self.assertIsNotNone(res["data"]["tableId"])
        tid_no = sh_no["out"]["data"]["tableId"]
        ts_no, tj_no = self.trace_both(sb_no, tid_no, js_no["table"], device(family="6", domain="video.invalid"))
        for t in (ts_no, tj_no):
            self.assertEqual(t["nodeLookup"], "unavailable", "missing server must not default to dual")
            self.assertNotEqual(t["nodeLookup"], "dual")

        s_no4 = copy.deepcopy(s_no)
        s_no4["nodeV4Only"] = True
        s_no4["kv"]["ss_basic_node_ipv4_only"] = "1"
        sb_no4 = self.sandbox(s_no4, explicit_table_dir=True)
        sh_no4, js_no4 = self.compile_both(sb_no4, s_no4, nodeV4Only=True)
        for res in (sh_no4["out"], js_no4["env"]):
            self.assertIsNone(res["data"]["tableId"])
            self.assertIn("NO_NODE_A", [i["code"] for i in res["data"]["issues"]])

        # AAAA-only server node on an IPv4 proxy branch while entry6=false: nodeLookup must not report AAAA.
        s_e6 = make_r12_snapshot()
        s_e6["nodes"][2].update({"server": "only6.example.invalid", "a": [], "nodeA": 0, "nodeAAAA": 1})
        for r in s_e6["rules"]:
            r["target_node_id"] = "41"
        for rf in s_e6["refs"]:
            if rf["owner"] == "video" and rf["family"] == "4":
                rf.update({"uid": "A:u41", "locator": 41})
        s_e6["entry6"] = False
        s_e6["kv"]["ss_basic_proxy_ipv6"] = "0"
        sb_e6 = self.sandbox(s_e6, explicit_table_dir=True)
        sh_e6, js_e6 = self.compile_both(sb_e6, s_e6, entry6=False)
        for res in (sh_e6["out"], js_e6["env"]):
            self.assertIsNotNone(res["data"]["tableId"])
            self.assertEqual(res["data"]["order6"], [])
        tid_e6 = sh_e6["out"]["data"]["tableId"]
        t4s, t4j = self.trace_both(sb_e6, tid_e6, js_e6["table"], device(family="4", domain="video.invalid"))
        for t in (t4s, t4j):
            self.assertEqual(t["action"], "proxy")
            self.assertNotEqual(t["nodeLookup"], "AAAA")
            self.assertEqual(t["nodeLookup"], "none")
        t6s, t6j = self.trace_both(sb_e6, tid_e6, js_e6["table"], device(family="6", domain="video.invalid"))
        for t in (t6s, t6j):
            self.assertEqual(t["nodeLookup"], "none")

    def test_31_r7_duplicate_ids_ref_find_webrtc_and_probe_only_entry(self):
        # Special rtc ID colliding with business rule ID rtc -> DUPLICATE_RULE_ID and tableId null.
        s1 = make_r12_snapshot()
        s1["rules"].append({"id": "rtc", "enabled": 1, "target_node_id": "2", "ipv6_mode": "inherit", "domains": ["rtc-biz.invalid"]})
        sb1 = self.sandbox(s1, explicit_table_dir=False)
        sh1, js1 = self.compile_both(sb1, s1)
        for res in (sh1["out"], js1["env"]):
            self.assertIsNone(res["data"]["tableId"])
            self.assertEqual(res["data"]["order4"], [])
            self.assertIn("DUPLICATE_RULE_ID", [i["code"] for i in res["data"]["issues"]])
        self.assertEqual(list(sb1["tables"].iterdir()), [])

        # socks collision and duplicate business IDs also block.
        s2 = make_r12_snapshot()
        s2["special"] = {"socks": {"enabled": True}}
        s2["rules"].append({"id": "socks", "enabled": 1, "target_node_id": "2", "ipv6_mode": "inherit", "domains": ["socks-biz.invalid"]})
        sb2 = self.sandbox(s2)
        sh2, js2 = self.compile_both(sb2, s2)
        for res in (sh2["out"], js2["env"]):
            self.assertIsNone(res["data"]["tableId"])
            self.assertIn("DUPLICATE_RULE_ID", [i["code"] for i in res["data"]["issues"]])

        s_dup = make_r12_snapshot()
        s_dup["rules"] = [dict(s_dup["rules"][0], id="dup"), dict(s_dup["rules"][0], id="dup", domains=["other.invalid"])]
        s_dup["refs"] = [r for r in s_dup["refs"] if r["owner"] != "video"] + [
            ref("dup", "service", "4", "fixed", uid="A:u2", locator=2)]
        s_dup["rules"][0]["ipv6_mode"] = "inherit"
        sb_dup = self.sandbox(s_dup)
        sh_d, js_d = self.compile_both(sb_dup, s_dup)
        for res in (sh_d["out"], js_d["env"]):
            self.assertIsNone(res["data"]["tableId"])
            self.assertIn("DUPLICATE_RULE_ID", [i["code"] for i in res["data"]["issues"]])

        # refFind excludes webrtc role: owner collision with webrtc ref must not bind WebRTC target 8.
        s_ref = make_r12_snapshot()
        s_ref["refs"].append(ref("svcX", "webrtc", "both", "fixed", active=True, uid="A:u8", locator=8))
        s_ref["rules"].append({"id": "svcX", "enabled": 1, "target_node_id": "2", "ipv6_mode": "inherit", "domains": ["svcx.invalid"]})
        sb_ref = self.sandbox(s_ref)
        sh_ref, js_ref = self.compile_both(sb_ref, s_ref)
        for res in (sh_ref["out"], js_ref["env"]):
            self.assertIsNotNone(res["data"]["tableId"])
        tid_ref = sh_ref["out"]["data"]["tableId"]
        trs, trj = self.trace_both(sb_ref, tid_ref, js_ref["table"], device(family="4", domain="svcx.invalid"))
        for t in (trs, trj):
            self.assertEqual((t["ruleId"], t["path"]), ("svcX", ["A:u2"]), "business rule must not bind webrtc-role ref")

        # statusProbe / probeOnly only matched via explicit probe entry; normal tproxy-in/lan/router do not hit it.
        s_p = make_r12_snapshot()
        s_p["special"] = {"statusProbe": {"enabled": True, "protocols": ["tcp"], "ports": "all", "targetUid": "A:u8"},
                          "statusProbe6": {"enabled": True, "protocols": ["tcp"], "ports": "all", "targetUid": "A:u8"}}
        sb_p = self.sandbox(s_p)
        sh_p, js_p = self.compile_both(sb_p, s_p)
        tid_p = sh_p["out"]["data"]["tableId"]
        for entry in ("tproxy-in", "lan"):
            ts, tj = self.trace_both(sb_p, tid_p, js_p["table"], device(entry=entry, domain="video.invalid"))
            for t in (ts, tj):
                self.assertEqual((t["ruleId"], t["path"]), ("video", ["A:u2"]), f"normal entry {entry} must not hit probeOnly")
        t6s, t6j = self.trace_both(sb_p, tid_p, js_p["table"], device(entry="tproxy-in-v6", family="6", domain="video.invalid"))
        for t in (t6s, t6j):
            self.assertEqual(t["ruleId"], "video")
        # router normal request with ACL ip-mark row
        s_pr = copy.deepcopy(s_p)
        s_pr["acl"]["rows"] = [acl_row(1, "extrow", match="ip", ip=TV_IP, mac=None, mode="7", port="all")]
        sb_pr = self.sandbox(s_pr)
        sh_pr, js_pr = self.compile_both(sb_pr, s_pr)
        tsr, tjr = self.trace_both(sb_pr, sh_pr["out"]["data"]["tableId"], js_pr["table"], device(entry="router", domain="video.invalid"))
        for t in (tsr, tjr):
            self.assertEqual(t["ruleId"], "video", "router normal request must not hit statusProbe")
        for entry, exp_id in (("status_probe", "statusProbe"), ("statusProbe", "statusProbe")):
            ts, tj = self.trace_both(sb_p, tid_p, js_p["table"], device(entry=entry, domain="probe.local.invalid"))
            for t in (ts, tj):
                self.assertEqual((t["ruleId"], t["path"]), (exp_id, ["A:u8"]))
        ts6, tj6 = self.trace_both(sb_p, tid_p, js_p["table"], device(entry="status_probe6", family="6", domain="probe6.invalid"))
        for t in (ts6, tj6):
            self.assertEqual((t["ruleId"], t["path"]), ("statusProbe6", ["A:u8"]))

    def test_32_r8_ipv6_reject_dns_filter_ignores_entry6_and_wan_pending(self):
        # entry6=false override: dns6 retains B reject, domain gets A keep / AAAA filter even though route6 not entered.
        s_off = make_overlap_snapshot("AB", "override", "reject", entry6=False)
        sb_off = self.sandbox(s_off)
        sh_c, js_c = self.compile_both(sb_off, s_off, snapshotId="OVL", entry6=False, policy6="override")
        for res in (sh_c["out"], js_c["env"]):
            self.assertIsNotNone(res["data"]["tableId"])
            self.assertEqual(res["data"]["order6"], [])
            self.assertEqual(res["data"]["dns6"], ["B"], "dns6 must retain decidable reject row while entry6 closed")
        tid = sh_c["out"]["data"]["tableId"]
        ts, tj = self.trace_both(sb_off, tid, js_c["table"], device(family="6", domain="overlap.invalid"))
        for t in (ts, tj):
            self.assertEqual(t["entered"], False)
            self.assertEqual((t["dnsA"], t["dnsAAAA"]), ("keep", "filter"))
        ts_o, tj_o = self.trace_both(sb_off, tid, js_c["table"], device(family="6", domain="other-domain.invalid"))
        for t in (ts_o, tj_o):
            self.assertEqual(t["dnsAAAA"], "keep")
        ts_ip, tj_ip = self.trace_both(sb_off, tid, js_c["table"], device(family="6", domain=None, address="2001:db8::7"))
        for t in (ts_ip, tj_ip):
            self.assertEqual((t["dnsA"], t["dnsAAAA"]), ("not_applicable", "not_applicable"))

        # WAN6 pending: order6 empty runtime, dns6 still retains B reject and filters overlap AAAA only.
        s_wp = make_overlap_snapshot("AB", "override", "reject", entry6=True)
        s_wp["wan6"] = {"pending": True, "wanEpoch": 5}
        sb_wp = self.sandbox(s_wp)
        sh_w, js_w = self.compile_both(sb_wp, s_wp, snapshotId="OVL", entry6=True, policy6="override")
        for res in (sh_w["out"], js_w["env"]):
            self.assertEqual(res["data"]["order6"], [])
            self.assertEqual(res["data"]["dns6"], ["B"])
        tsw, tjw = self.trace_both(sb_wp, sh_w["out"]["data"]["tableId"], js_w["table"], device(family="6", domain="overlap.invalid"))
        for t in (tsw, tjw):
            self.assertEqual(t["reason"], "WAN6_PENDING")
            self.assertEqual((t["dnsA"], t["dnsAAAA"]), ("keep", "filter"))
        tsw_ip, tjw_ip = self.trace_both(sb_wp, sh_w["out"]["data"]["tableId"], js_w["table"], device(family="6", domain=None, address="2001:db8::8"))
        for t in (tsw_ip, tjw_ip):
            self.assertEqual((t["dnsA"], t["dnsAAAA"]), ("not_applicable", "not_applicable"))

        # BA fallback with entry6=false: B first in dns6 sequence still filters overlap AAAA; first-match order preserved.
        s_ba = make_overlap_snapshot("BA", "fallback", "reject", entry6=False)
        sb_ba = self.sandbox(s_ba)
        sh_b, js_b = self.compile_both(sb_ba, s_ba, snapshotId="OVL", entry6=False, policy6="fallback")
        for res in (sh_b["out"], js_b["env"]):
            self.assertEqual(res["data"]["dns6"], ["B", "A"])
        tbs, tbj = self.trace_both(sb_ba, sh_b["out"]["data"]["tableId"], js_b["table"], device(family="6", domain="overlap.invalid"))
        for t in (tbs, tbj):
            self.assertEqual((t["dnsA"], t["dnsAAAA"]), ("keep", "filter"))

    def test_33_r9_webrtc_block_only_when_ref_active_and_action_proxy(self):
        def mk(active_flag, action_kv, sp_webrtc=None):
            s = make_r12_snapshot()
            s["refs"] = [r for r in s["refs"] if r["role"] != "webrtc"] + [
                ref("rtc", "webrtc", "4", "fixed", active=active_flag, uid="A:u404", locator=404)]
            s["kv"]["ss_basic_block_webrtc"] = "1"
            s["kv"]["ss_basic_block_webrtc_action"] = action_kv
            if sp_webrtc is not None:
                s["special"] = {"webrtc": sp_webrtc}
            return s

        # 1) active=true + action proxy + dangling fixed target -> blocked.
        s1 = mk(True, "proxy")
        sb1 = self.sandbox(s1)
        sh1, js1 = self.compile_both(sb1, s1)
        for res in (sh1["out"], js1["env"]):
            self.assertIsNone(res["data"]["tableId"])
            self.assertIn("WEBRTC_TARGET_INVALID", [i["code"] for i in res["data"]["issues"]])

        # 2) active=false must not block even with switch on and proxy action.
        for block_flag in ("1", "0"):
            s2 = mk(False, "proxy")
            s2["kv"]["ss_basic_block_webrtc"] = block_flag
            sb2 = self.sandbox(s2)
            sh2, js2 = self.compile_both(sb2, s2)
            for res in (sh2["out"], js2["env"]):
                self.assertIsNotNone(res["data"]["tableId"], res["data"])
                self.assertNotIn("WEBRTC_TARGET_INVALID", [i["code"] for i in res["data"]["issues"]])
                self.assertNotIn("rtc", res["data"]["order4"])

        # 3) action=reject must not block (kv action reject and explicit special action reject variants).
        s3a = mk(True, "reject")
        sb3a = self.sandbox(s3a)
        sh3a, js3a = self.compile_both(sb3a, s3a)
        for res in (sh3a["out"], js3a["env"]):
            self.assertIsNotNone(res["data"]["tableId"], res["data"])
            self.assertNotIn("WEBRTC_TARGET_INVALID", [i["code"] for i in res["data"]["issues"]])
            self.assertNotIn("rtc", res["data"]["order4"])

        s3b = mk(True, "proxy", sp_webrtc={"enabled": True, "action": "reject", "targetUid": "A:u404"})
        sb3b = self.sandbox(s3b)
        sh3b, js3b = self.compile_both(sb3b, s3b)
        for res in (sh3b["out"], js3b["env"]):
            self.assertIsNotNone(res["data"]["tableId"], res["data"])
            self.assertNotIn("WEBRTC_TARGET_INVALID", [i["code"] for i in res["data"]["issues"]])

    def test_34_phase0_remediation_blockers_b2_to_b7(self):
        # 108-B2: ACL mode 0 bypass preserves mode=0 (not null) in both Shell and JS.
        s_b2 = make_r12_snapshot()
        s_b2["acl"]["rows"] = [acl_row(1, "tv", match="mac", mac=TV_MAC, mode="0", port="all")]
        sb_b2 = self.sandbox(s_b2)
        sh_b2, js_b2 = self.compile_both(sb_b2, s_b2)
        for fam in ("4", "6"):
            ts, tj = self.trace_both(sb_b2, sh_b2["out"]["data"]["tableId"], js_b2["table"], device(family=fam))
            for t in (ts, tj):
                self.assertEqual((t["entered"], t["mode"], t["action"], t["reason"]), (False, 0, "direct", "MODE_0_BYPASS"))

        # 108-B3: boolean false specials stay disabled in both JS and Shell (including webrtc: false over kv=1).
        s_b3 = make_r12_snapshot()
        s_b3["special"] = {"socks": False, "api": False, "dnsRelay": False, "webrtc": False}
        sb_b3 = self.sandbox(s_b3)
        sh_b3, js_b3 = self.compile_both(sb_b3, s_b3)
        for res in (sh_b3["out"], js_b3["env"]):
            self.assertNotIn("socks", res["data"]["order4"])
            self.assertNotIn("api", res["data"]["order4"])
            self.assertNotIn("dnsRelay", res["data"]["order4"])
            self.assertNotIn("rtc", res["data"]["order4"])

        # 108-B4: acl4/acl6 only include valid+applicable rows plus default/rest; entry6=false -> acl6=[].
        s_b4 = make_r12_snapshot()
        s_b4["acl"]["rows"] = [
            acl_row(1, "tv", match="mac", mac=TV_MAC, mode="7", port="443"),
            acl_row(2, "ipOnly", match="ip", ip="192.0.2.0/24", mac=None, mode="7", port="443"),
            acl_row(3, "combo", match="ip_mac", ip=PHONE_IP, mac=PHONE_MAC, mode="7", port="443"),
            acl_row(4, "badHost", match="ip_mac", ip="192.0.2.0/24", mac=PHONE_MAC, mode="7", port="443"),
            acl_row(5, "badRow", match="bogus", ip=TV_IP, mac=TV_MAC, mode="7", port="443"),
        ]
        sb_b4 = self.sandbox(s_b4)
        sh_b4, js_b4 = self.compile_both(sb_b4, s_b4)
        for res in (sh_b4["out"], js_b4["env"]):
            self.assertEqual(res["data"]["acl4"], ["tv", "ipOnly", "combo", "rest"])
            self.assertEqual(res["data"]["acl6"], ["tv", "rest"])
        s_b4_off = copy.deepcopy(s_b4)
        s_b4_off["kv"]["ss_basic_proxy_ipv6"] = "0"
        sb_b4_off = self.sandbox(s_b4_off)
        sh_b4o, js_b4o = self.compile_both(sb_b4_off, s_b4_off, entry6=False)
        for res in (sh_b4o["out"], js_b4o["env"]):
            self.assertEqual(res["data"]["acl4"], ["tv", "ipOnly", "combo", "rest"])
            self.assertEqual(res["data"]["acl6"], [])

        # 108-B5: literal IPs and one-sided dnsRecords never default missing side to 1.
        s_b5 = make_r12_snapshot()
        s_b5["nodes"][0] = node(2, uid="A:u2", identity="u2", server="203.0.113.2")
        s_b5["nodes"][2] = node(41, uid="A:u41", identity="u41", server="2001:db8::41")
        sb_b5 = self.sandbox(s_b5)
        sh_b5, js_b5 = self.compile_both(sb_b5, s_b5)
        t4s, t4j = self.trace_both(sb_b5, sh_b5["out"]["data"]["tableId"], js_b5["table"], device(family="4"))
        t6s, t6j = self.trace_both(sb_b5, sh_b5["out"]["data"]["tableId"], js_b5["table"], device(family="6"))
        for t in (t4s, t4j):
            self.assertEqual(t["nodeLookup"], "A", "literal IPv4 must be A, not dual")
        for t in (t6s, t6j):
            self.assertEqual(t["nodeLookup"], "AAAA", "literal IPv6 must be AAAA, not dual")

        s_b5_dr = make_r12_snapshot()
        s_b5_dr["nodes"][2] = node(41, uid="A:u41", identity="u41", server="oneside6.example.invalid")
        s_b5_dr["dnsRecords"] = {"oneside6.example.invalid": {"aaaa": ["2001:db8::41"]}}
        s_b5_dr["kv"]["ss_basic_node_ipv4_only"] = "1"
        sb_b5_dr = self.sandbox(s_b5_dr)
        sh_dr, js_dr = self.compile_both(sb_b5_dr, s_b5_dr, nodeV4Only=True)
        for res in (sh_dr["out"], js_dr["env"]):
            self.assertIsNone(res["data"]["tableId"])
            self.assertIn("NO_NODE_A", [i["code"] for i in res["data"]["issues"]])

        # 108-B6: global6 included in activeUids; disabled & WAN6-pending IPv6 rules do not falsely break compile.
        s_b6 = make_overlap_snapshot("AB", "override", 4)
        for n in s_b6["nodes"]:
            n.update({"server": f"n{n['locator']}.example.invalid", "a": [f"203.0.113.{n['locator']}"], "aaaa": [f"2001:db8::{n['locator']}"]})
        sb_b6 = self.sandbox(s_b6)
        sh_b6, js_b6 = self.compile_both(sb_b6, s_b6, snapshotId="OVL", policy6="override")
        tg6s, tg6j = self.trace_both(sb_b6, sh_b6["out"]["data"]["tableId"], js_b6["table"], device(family="6", domain="unmatched.example"))
        for t in (tg6s, tg6j):
            self.assertEqual((t["ruleId"], t["nodeLookup"]), ("global", "dual"))
        s_b6_noa = copy.deepcopy(s_b6)
        s_b6_noa["nodes"][3] = node(5, uid="N:5", identity="n5", server="g6only.invalid", a=[], aaaa=["2001:db8::5"])
        s_b6_noa["kv"]["ss_basic_node_ipv4_only"] = "1"
        sb_b6_noa = self.sandbox(s_b6_noa)
        sh_g6noa, js_g6noa = self.compile_both(sb_b6_noa, s_b6_noa, snapshotId="OVL", policy6="override", nodeV4Only=True)
        for res in (sh_g6noa["out"], js_g6noa["env"]):
            self.assertIsNone(res["data"]["tableId"])
            self.assertIn("NO_NODE_A", [i["code"] for i in res["data"]["issues"]])

        # Disabled IPv6-only rule with AAAA-only node must not trigger NO_NODE_A.
        s_b6_dis = make_r12_snapshot()
        s_b6_dis["nodes"].append(node(55, uid="A:u55", identity="u55", server="dis6.invalid", a=[], aaaa=["2001:db8::55"]))
        s_b6_dis["rules"].append({"id": "dis_v6", "enabled": 0, "target_node_id": "2", "ipv6_mode": "node", "ipv6_node_id": "55", "domains": ["dis.invalid"]})
        s_b6_dis["kv"]["ss_basic_node_ipv4_only"] = "1"
        sb_b6_dis = self.sandbox(s_b6_dis)
        sh_dis, js_dis = self.compile_both(sb_b6_dis, s_b6_dis, nodeV4Only=True)
        for res in (sh_dis["out"], js_dis["env"]):
            self.assertIsNotNone(res["data"]["tableId"], "disabled IPv6 rule must not block compile with NO_NODE_A")

        # WAN6 pending with AAAA-only IPv6 rule and nodeV4Only=false must not fail IPv4 compile (S108-08 change4=false).
        s_b6_wp = make_r12_snapshot()
        s_b6_wp["nodes"][2] = node(41, uid="A:u41", identity="u41", server="pure6.invalid", a=[], aaaa=["2001:db8::41"])
        s_b6_wp["wan6"] = {"pending": True, "wanEpoch": 5}
        sb_b6_wp = self.sandbox(s_b6_wp)
        sh_wp, js_wp = self.compile_both(sb_b6_wp, s_b6_wp, nodeV4Only=False)
        for res in (sh_wp["out"], js_wp["env"]):
            self.assertIsNotNone(res["data"]["tableId"], "WAN6 pending IPv6-only AAAA node must not break IPv4 compile")
            self.assertEqual(res["data"]["order4"], ["rtc", "video", "def"])

        # 108-B7: dedicated inbounds bypass strict R12 LAN ACL (TCP-443 only); non-mode-7 ACL rows skip mode-7 shunt.
        s_b7 = make_r12_snapshot()
        s_b7["special"] = {
            "socks": {"enabled": True, "inboundTags": ["socks-in"], "protocols": ["tcp", "udp"], "ports": "1080"},
            "dnsRelay": {"enabled": True, "inboundTags": ["dns_udp_53"], "protocols": ["udp"], "ports": "all"},
            "statusProbe": {"enabled": True, "inboundTags": ["tproxy-in"], "protocols": ["tcp"], "ports": "all", "targetUid": "A:u8"},
        }
        sb_b7 = self.sandbox(s_b7)
        sh_b7, js_b7 = self.compile_both(sb_b7, s_b7)
        tid_b7 = sh_b7["out"]["data"]["tableId"]
        for dev, exp_rule in [
            (device(entry="socks-in", port=1080, domain="any.invalid"), "socks"),
            (device(entry="dns_udp_53", transport="udp", port=53, domain="any.invalid"), "dnsRelay"),
            (device(entry="status_probe", port=80, domain="probe.invalid"), "statusProbe"),
        ]:
            ts, tj = self.trace_both(sb_b7, tid_b7, js_b7["table"], dev)
            for t in (ts, tj):
                self.assertEqual((t["entered"], t["aclId"], t["ruleId"], t["source"]), (True, None, exp_rule, "special"))

        s_non7 = make_r12_snapshot()
        s_non7["acl"]["rows"] = [
            acl_row(1, "tvGfw", match="mac", mac=TV_MAC, mode="1", port="all"),
            acl_row(2, "phoneChn", match="mac", mac=PHONE_MAC, mode="2", port="all"),
        ]
        s_non7["lists"] = [
            {"id": "p_gfw", "list": "proxy", "line": 1, "domains": ["gfw.example"]},
            {"id": "d_chn", "list": "direct", "line": 2, "domains": ["cn.example"]},
        ]
        sb_non7 = self.sandbox(s_non7)
        sh_n7, js_n7 = self.compile_both(sb_non7, s_non7)
        tid_n7 = sh_n7["out"]["data"]["tableId"]
        # Mode 1 (GFW): video.invalid not in proxy list -> direct mode_1 (NOT shunt rule "video").
        ts1, tj1 = self.trace_both(sb_non7, tid_n7, js_n7["table"], device(family="4", domain="video.invalid"))
        for t in (ts1, tj1):
            self.assertEqual((t["mode"], t["ruleId"], t["action"], t["source"], t["reason"]), (1, None, "direct", "mode_1", "NON_SHUNT_MODE"))
        # Mode 1 (GFW): gfw.example in proxy list -> proxy list_proxy via sysInfo.
        ts1p, tj1p = self.trace_both(sb_non7, tid_n7, js_n7["table"], device(family="4", domain="gfw.example"))
        for t in (ts1p, tj1p):
            self.assertEqual((t["mode"], t["ruleId"], t["action"], t["source"], t["path"]), (1, None, "proxy", "list_proxy", ["A:u2"]))
        # Mode 2 (CHN): video.invalid -> proxy mode_2 via sysInfo (NOT shunt video v6 A:u41!).
        ts2, tj2 = self.trace_both(sb_non7, tid_n7, js_n7["table"], device(family="6", source4=PHONE_IP, mac=PHONE_MAC, domain="video.invalid"))
        for t in (ts2, tj2):
            self.assertEqual((t["mode"], t["ruleId"], t["action"], t["source"], t["path"]), (2, None, "proxy", "mode_2", ["A:u2"]))
        # Mode 2 (CHN): cn.example in direct list -> direct list_direct.
        ts2d, tj2d = self.trace_both(sb_non7, tid_n7, js_n7["table"], device(family="4", source4=PHONE_IP, mac=PHONE_MAC, domain="cn.example"))
        for t in (ts2d, tj2d):
            self.assertEqual((t["mode"], t["ruleId"], t["action"], t["source"], t["reason"]), (2, None, "direct", "list_direct", "LIST_DIRECT"))

    def test_35_phase0_remediation_majors_m1_to_m7_minors_and_def_front(self):
        # 108-M1: v.lists in binding (mutating lists changes tableId), LIST_COVERAGE_HINT separate from LIST_CONFLICT, evaluated in trace.
        s_m1a = make_r12_snapshot()
        s_m1a["lists"] = [
            {"id": "d1", "list": "direct", "line": 1, "domains": ["example.invalid"]},
            {"id": "p1", "list": "proxy", "line": 4, "domains": ["sub.example.invalid"]},
        ]
        s_m1b = copy.deepcopy(s_m1a)
        s_m1b["lists"].append({"id": "d2", "list": "direct", "line": 5, "domains": ["video.invalid"]})
        sb_m1 = self.sandbox(s_m1a, explicit_table_dir=True)
        sh_1a, js_1a = self.compile_both(sb_m1, s_m1a)
        sh_1b, js_1b = self.compile_both(sb_m1, s_m1b)
        self.assertNotEqual(sh_1a["out"]["data"]["tableId"], sh_1b["out"]["data"]["tableId"], "mutating v.lists must change tableId")
        cov_iss = [i for i in sh_1a["out"]["data"]["issues"] if i["code"] == "LIST_COVERAGE_HINT"]
        self.assertEqual(len(cov_iss), 1)
        self.assertEqual(cov_iss[0]["path"], "lists.sub.example.invalid")
        self.assertEqual([i for i in sh_1a["out"]["data"]["issues"] if i["code"] == "LIST_CONFLICT"], [])
        # Mode 7 trace hits direct list for video.invalid in s_m1b.
        ts_dir, tj_dir = self.trace_both(sb_m1, sh_1b["out"]["data"]["tableId"], js_1b["table"], device(family="4", domain="video.invalid"))
        for t in (ts_dir, tj_dir):
            self.assertEqual((t["action"], t["source"], t["reason"], t["ruleId"]), ("direct", "list_direct", "LIST_DIRECT", None))

        # 108-M2: draft switching direct fallback -> proxy compiles with 0 rules; IPv6-only CIDR with entry6=false fails EMPTY_DIRECT_FALLBACK.
        s_m2 = make_r12_snapshot()
        s_m2["refs"] = [r for r in s_m2["refs"] if r["owner"] != "def"] + [ref("def", "fallback", "both", "direct")]
        s_m2["kv"]["ss_basic_shunt_default_node"] = "DIRECT"
        s_m2["directFallback"] = True
        s_m2["draft"] = {"rules": [], "fallback": {"binding": "fixed", "targetUid": "A:u2"}}
        sb_m2 = self.sandbox(s_m2)
        sh_m2, js_m2 = self.compile_both(sb_m2, s_m2, view="draft")
        for res in (sh_m2["out"], js_m2["env"]):
            self.assertIsNotNone(res["data"]["tableId"], "draft switching direct fallback to proxy must succeed")
            self.assertNotIn("EMPTY_DIRECT_FALLBACK", [i["code"] for i in res["data"]["issues"]])

        s_m2_v6 = make_r12_snapshot()
        s_m2_v6["refs"] = [r for r in s_m2_v6["refs"] if r["owner"] not in ("def", "video")] + [
            ref("def", "fallback", "both", "direct"),
            ref("v6cidr", "service", "4", "fixed", uid="A:u2", locator=2),
            ref("v6cidr", "service", "6", "fixed", uid="A:u41", locator=41),
        ]
        s_m2_v6["rules"] = [{"id": "v6cidr", "enabled": 1, "target_node_id": "2", "ipv6_mode": "node", "ipv6_node_id": "41", "ips": ["2001:db8::/64"], "domains": []}]
        s_m2_v6["kv"]["ss_basic_proxy_ipv6"] = "0"
        sb_m2_v6 = self.sandbox(s_m2_v6)
        sh_v6off, js_v6off = self.compile_both(sb_m2_v6, s_m2_v6, entry6=False)
        for res in (sh_v6off["out"], js_v6off["env"]):
            self.assertIsNone(res["data"]["tableId"], "IPv6-only CIDR with entry6=false must trigger EMPTY_DIRECT_FALLBACK")
            self.assertIn("EMPTY_DIRECT_FALLBACK", [i["code"] for i in res["data"]["issues"]])

        # 108-M3: rt_param_conflict evaluates resolved draft kv (not stale base snap.kv).
        s_m3 = make_r12_snapshot()
        s_m3["nodeV4Only"] = False
        s_m3["entry6"] = False
        s_m3["kv"]["ss_basic_node_ipv4_only"] = "0"
        s_m3["kv"]["ss_basic_proxy_ipv6"] = "0"
        s_m3["draft"] = {"kv": {"ss_basic_node_ipv4_only": "1", "ss_basic_proxy_ipv6": "1"}}
        sb_m3 = self.sandbox(s_m3)
        sh_m3, js_m3 = self.compile_both(sb_m3, s_m3, view="draft", nodeV4Only=True, entry6=True)
        for res in (sh_m3["out"], js_m3["env"]):
            self.assertEqual(res["kind"], "response")
            self.assertIsNotNone(res["data"]["tableId"])
        sh_m3_bad = self.run_shell("routes.compile", compile_req(view="draft", nodeV4Only=False, entry6=True), sb=sb_m3)["out"]
        self.assert_fault(sh_m3_bad, "CONFLICT", "nodeV4Only", "routes.compile")

        # 108-M4: china and smart resolvers produce distinct tableId values and never overwrite each other.
        sb_m4 = self.sandbox(make_r12_snapshot(), explicit_table_dir=True)
        sh_ch, js_ch = self.compile_both(sb_m4, make_r12_snapshot(), resolver="china")
        sh_sm, js_sm = self.compile_both(sb_m4, make_r12_snapshot(), resolver="smart")
        self.assertNotEqual(sh_ch["out"]["data"]["tableId"], sh_sm["out"]["data"]["tableId"])
        self.assertEqual(len(list(sb_m4["tables"].glob("*.json"))), 2)

        # 108-M5: unknown device source returns evidence="unknown" even on a loaded table.
        s_m5 = make_r12_snapshot()
        s_m5["loadedEvidence"] = {"verified": True, "loadedRevision": 12, "runEpoch": 7, "bootId": "B1", "wanEpoch": 4, "components": {"route": "verified"}}
        sb_m5 = self.sandbox(s_m5)
        sh_m5, js_m5 = self.compile_both(sb_m5, s_m5, view="loaded")
        tid_m5 = sh_m5["out"]["data"]["tableId"]
        ts_u6, tj_u6 = self.trace_both(sb_m5, tid_m5, js_m5["table"], device(family="6", mac=""))
        ts_u4, tj_u4 = self.trace_both(sb_m5, tid_m5, js_m5["table"], device(family="4", source4=""))
        for t in (ts_u6, tj_u6, ts_u4, tj_u4):
            self.assertEqual(t["evidence"], "unknown", "unknown device source must stay unknown on loaded table")

        # 108-M7: per-hop dialer cache (S108-06) + all-hop nodeLookup + keywords DNS AAAA filter + dnsPolicy.aaaa.
        s_m7_blk = make_r12_snapshot()
        s_m7_blk["nodes"][1] = node(8, uid="A:u8", identity="u8", server="front6only.invalid", a=[], aaaa=["2001:db8::8"])
        s_m7_blk["extras"] = {"2": {"dialerRaw": "8"}}
        s_m7_blk["cache"] = {"AAAA": {"front6only.invalid": ["2001:db8::8"]}}
        s_m7_blk["kv"]["ss_basic_node_ipv4_only"] = "1"
        sb_m7_blk = self.sandbox(s_m7_blk)
        sh_7b, js_7b = self.compile_both(sb_m7_blk, s_m7_blk, nodeV4Only=True)
        for res in (sh_7b["out"], js_7b["env"]):
            self.assertIsNone(res["data"]["tableId"], "AAAA-only dialer hop with stale AAAA cache must fail NO_NODE_A")
            self.assertIn("NO_NODE_A", [i["code"] for i in res["data"]["issues"]])

        s_m7_ok = make_r12_snapshot()
        s_m7_ok["extras"] = {"2": {"dialerRaw": "8"}}
        s_m7_ok["cache"] = {"AAAA": {"n8.example.invalid": ["2001:db8::8"]}}
        s_m7_ok["kv"]["ss_basic_node_ipv4_only"] = "1"
        sb_m7_ok = self.sandbox(s_m7_ok)
        sh_7o, js_7o = self.compile_both(sb_m7_ok, s_m7_ok, nodeV4Only=True)
        nl_u8 = [x for x in sh_7o["detail"]["meta"]["nodeLookups"] if x["uid"] == "A:u8"][0]
        self.assertEqual((nl_u8["query"], nl_u8["reuseAAAA"], nl_u8["cacheDropped"]), ("A", False, True))
        t7s, t7j = self.trace_both(sb_m7_ok, sh_7o["out"]["data"]["tableId"], js_7o["table"], device(family="4"))
        for t in (t7s, t7j):
            self.assertEqual((t["path"], t["nodeLookup"]), (["A:u8", "A:u2"], "A"))

        s_m7_hop = make_r12_snapshot()
        s_m7_hop["nodes"].append(node(9, uid="A:u9", identity="u9"))
        s_m7_hop["extras"] = {"2": {"dialerRaw": "9"}}
        sb_m7_hop = self.sandbox(s_m7_hop)
        sh_7h, js_7h = self.compile_both(sb_m7_hop, s_m7_hop)
        t7hs, t7hj = self.trace_both(sb_m7_hop, sh_7h["out"]["data"]["tableId"], js_7h["table"], device(family="4"))
        for t in (t7hs, t7hj):
            self.assertEqual((t["path"], t["nodeLookup"]), (["A:u9", "A:u2"], "unavailable"), "front hop unavailable must propagate to nodeLookup")

        b64 = lambda s: __import__("base64").b64encode(s.encode()).decode()
        s_kw = make_r12_snapshot()
        s_kw["rules"] = [{"id": "kwRule", "enabled": 1, "target_node_id": "2", "ipv6_mode": "reject", "custom_b64": b64("keyword:stream\n")}]
        s_kw["refs"] = [r for r in s_kw["refs"] if r["owner"] != "video"]
        sb_kw = self.sandbox(s_kw)
        sh_kw, js_kw = self.compile_both(sb_kw, s_kw)
        for res in (sh_kw["out"], js_kw["env"]):
            self.assertEqual((res["data"]["dns4"], res["data"]["dns6"]), (["kwRule"], ["kwRule"]))
        t_kw_sh = self.run_shell("routes.trace", trace_req(sh_kw["out"]["data"]["tableId"], device(family="6", domain="my-stream.example.invalid")), sb=sb_kw)
        t_kw_js = self.run_js("return R.computeRoutesTraceDetailed(input.tr, {table:input.t}, {});",
                              {"tr": trace_req(sh_kw["out"]["data"]["tableId"], device(family="6", domain="my-stream.example.invalid"))["data"], "t": js_kw["table"]})
        self.assertEqual(t_kw_sh["out"], t_kw_js["env"])
        self.assertEqual((t_kw_sh["out"]["data"]["dnsA"], t_kw_sh["out"]["data"]["dnsAAAA"]), ("keep", "filter"))
        self.assertEqual(t_kw_sh["detail"]["detail"]["dnsPolicy"]["aaaa"], "filter")
        self.assertEqual(t_kw_js["detail"]["dnsPolicy"]["aaaa"], "filter")

        # Frozen #4: ss_basic_shunt_default_dialer_node applies ONLY to fallback, never leaking onto sys/video/rtc.
        s_df = make_r12_snapshot()
        s_df["refs"] = [r for r in s_df["refs"] if r["role"] != "fallback"] + [
            ref("def", "fallback", "both", "fixed", uid="A:u2", locator=2, front="fixed", front_uid="A:u8")]
        s_df["kv"]["ss_basic_shunt_default_dialer_node"] = "8"
        s_df["acl"]["rows"][0]["port"] = "all"
        s_df["acl"]["rows"][0]["udp"] = "1"
        sb_df = self.sandbox(s_df)
        sh_df, js_df = self.compile_both(sb_df, s_df)
        tid_df = sh_df["out"]["data"]["tableId"]
        t_def_s, t_def_j = self.trace_both(sb_df, tid_df, js_df["table"], device(family="4", domain="unmatched.invalid"))
        t_vid_s, t_vid_j = self.trace_both(sb_df, tid_df, js_df["table"], device(family="4", domain="video.invalid"))
        t_rtc_s, t_rtc_j = self.trace_both(sb_df, tid_df, js_df["table"], device(family="4", transport="udp", port=3478, domain="stun.invalid"))
        for t in (t_def_s, t_def_j):
            self.assertEqual((t["ruleId"], t["path"]), ("def", ["A:u8", "A:u2"]))
        for t in (t_vid_s, t_vid_j):
            self.assertEqual((t["ruleId"], t["path"]), ("video", ["A:u2"]), "defFrontLoc must not leak onto service rules")
        for t in (t_rtc_s, t_rtc_j):
            self.assertEqual((t["ruleId"], t["path"]), ("rtc", ["A:u2"]), "defFrontLoc must not leak onto webrtc/system")

        # Minors N1 (sourcePolicies input_order parity) & N2 (empty webrtc_action fallback + missing webrtc_ipv6 default).
        s_min = make_r12_snapshot()
        s_min["kv"]["ss_basic_block_webrtc_action"] = ""
        s_min["kv"].pop("ss_basic_block_webrtc_ipv6", None)
        s_min["dnsSources"] = [
            {"domain": "video.invalid", "kind": "business", "source": "s_z", "sourceId": "1", "group": "zebra", "upstream": "z", "aaaa": "keep"},
            {"domain": "video.invalid", "kind": "business", "source": "s_a", "sourceId": "2", "group": "alpha", "upstream": "a", "aaaa": "keep"},
        ]
        sb_min = self.sandbox(s_min)
        sh_min, js_min = self.compile_both(sb_min, s_min)
        self.assertIn("rtc", sh_min["out"]["data"]["order4"])
        self.assertIn("rtc6", sh_min["out"]["data"]["order6"])
        sp_min = sh_min["detail"]["meta"]["sourcePolicies"][0]
        self.assertEqual((sp_min["chosenBy"], sp_min["policy"]["group"]), ("input_order", "zebra"))


if __name__ == "__main__":
    unittest.main()

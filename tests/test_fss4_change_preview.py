#!/usr/bin/env python3
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHANGE_SH = ROOT / "fancyss/scripts/ss_fss4_change.sh"
CHANGE_JS = ROOT / "tests/fss4_change.js"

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
PLAN_KEYS = [
    "baseRevision", "epoch", "op", "scope", "changes", "planId", "inputDigest",
    "effects", "untouched", "snapshotId", "expiresAt", "ttlSec",
]
UNTOUCHED_DNS = ["nodes", "fallback", "profiles", "businessIPv6"]
SAVE_EFFECTS: list[str] = []
APPLY_EFFECTS_LIST = ["reload_dns", "verify_udp_tcp", "verify_query"]

NODE_MARKER = "NodePlainPassword-Marker-9931"
HANDLE_MARKER = "InputHandleMarker778899"
GRANT_MARKER = "GrantMarkerA1B2C3D4E5F6"


def to_posix(path: Path | str) -> str:
    return Path(path).as_posix()


def make_kv(schema: int = 2) -> dict[str, str]:
    kv = {
        "ss_basic_mode": "7",
        "ss_basic_dns_plan": "1",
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


def make_store(schema: int = 2, **overrides) -> dict:
    store = {
        "schema": schema,
        "snapshotId": "R12",
        "savedRevision": 12,
        "loadedRevision": 12,
        "epoch": copy.deepcopy(EPOCH_R12),
        "kv": make_kv(schema),
    }
    store.update(overrides)
    if "loadedKv" not in overrides and isinstance(store.get("kv"), dict):
        store["loadedKv"] = {"ss_basic_dns_plan": store["kv"].get("ss_basic_dns_plan", "1")}
    return store


def make_data(**overrides) -> dict:
    data = {
        "baseRevision": 12,
        "epoch": copy.deepcopy(EPOCH_R12),
        "op": "apply",
        "scope": ["dns.plan"],
        "changes": [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}],
        "inputHandle": None,
        "grantId": None,
    }
    data.update(overrides)
    return data


def make_request(**data_overrides) -> dict:
    return {"v": 1, "method": "change.preview", "kind": "request", "data": make_data(**data_overrides)}


def compact(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def canonical_digest(data: dict, effects: list[str], snapshot_id: str = "R12") -> str:
    canon = {
        "baseRevision": data["baseRevision"],
        "epoch": data["epoch"],
        "op": data["op"],
        "scope": data["scope"],
        "changes": [{"field": c["field"], "before": c["before"], "after": c["after"]} for c in data["changes"]],
        "inputHandle": data["inputHandle"],
        "grantId": data["grantId"],
        "effects": effects,
        "snapshotId": snapshot_id,
    }
    return hashlib.sha256(json.dumps(canon, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def snapshot_tree(base: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for p in sorted(base.rglob("*")):
        rel = p.relative_to(base).as_posix()
        if p.is_symlink():
            raise AssertionError(f"unexpected symlink under watched tree: {p}")
        if p.is_file():
            out[rel] = p.read_bytes()
        elif p.is_dir():
            out[rel + "/"] = b""
        else:
            raise AssertionError(f"unexpected special file under watched tree: {p}")
    return out


class Fss4ChangePreviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.jq_bin = os.environ.get("FSS4_JQ_BIN") or shutil.which("jq") or ""
        if not cls.jq_bin or not Path(cls.jq_bin).exists():
            # Fall back to command lookup via shell if FSS4_JQ_BIN is not an absolute path.
            found = shutil.which(cls.jq_bin) if cls.jq_bin else None
            if not found:
                raise unittest.SkipTest("jq is required (install jq or set FSS4_JQ_BIN)")
            cls.jq_bin = found
        cls.sha_bin = os.environ.get("FSS4_SHA256SUM_BIN") or shutil.which("sha256sum") or ""
        if not cls.sha_bin:
            raise unittest.SkipTest("sha256sum is required")
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        if cls.busybox and not Path(cls.busybox).exists():
            raise unittest.SkipTest(f"busybox not found: {cls.busybox}")

    def run_preview(
        self,
        request: dict | None = None,
        *,
        stdin_raw: str | None = None,
        schema: int = 2,
        store_doc: dict | str | None = None,
        unset_store_env: bool = False,
        store_missing: bool = False,
        extra_env: dict | None = None,
        use_sourced_fn: bool = False,
        cli_arg: str | None = None,
        sha_bin_override: str | None = None,
        extra_shell_body: str | None = None,
        use_applets: bool | None = None,
    ) -> dict:
        applet_mode = (os.environ.get("FSS4_BUSYBOX_APPLETS") == "1") if use_applets is None else use_applets
        if applet_mode and not self.busybox:
            raise unittest.SkipTest("applet mode requires FSS_TEST_BUSYBOX")
        with tempfile.TemporaryDirectory(prefix="fss4_chg_") as outer_tmp:
            outer = Path(outer_tmp)
            watched = outer / "watched"
            watched.mkdir()
            workdir = watched / "state"
            workdir.mkdir()
            scratch = watched / "scratch"
            scratch.mkdir()
            logs_dir = watched / "logs"
            logs_dir.mkdir()
            upload_dir = watched / "public_upload"
            upload_dir.mkdir()
            cache_dir = watched / "cache"
            cache_dir.mkdir()
            restricted = watched / "restricted"
            restricted.mkdir(mode=0o700)

            store_path = restricted / "mock-store.json"
            doc = store_doc if store_doc is not None else make_store(schema)
            store_text = doc if isinstance(doc, str) else json.dumps(doc, ensure_ascii=False)
            store_path.write_text(store_text, encoding="utf-8")
            store_path.chmod(0o600)

            (workdir / "ops.jsonl").write_text("OPS_SENTINEL_NO_WRITES\n", encoding="utf-8")
            (logs_dir / "fancyss.log").write_text("LOG_SENTINEL_NO_WRITES\n", encoding="utf-8")
            (upload_dir / "existing.txt").write_text("UPLOAD_SENTINEL\n", encoding="utf-8")
            (cache_dir / "nodes_index.txt").write_text("CACHE_SENTINEL\n", encoding="utf-8")

            trace_dir = outer / "trace"
            trace_dir.mkdir()
            spies_log = trace_dir / "spies.log"
            dbus_trace = trace_dir / "dbus.bin"
            jq_trace = trace_dir / "jq_argv.bin"
            sha_trace = trace_dir / "sha_argv.bin"
            for f in (spies_log, dbus_trace, jq_trace, sha_trace):
                f.write_bytes(b"")

            bin_dir = outer / "bin"
            bin_dir.mkdir()
            for name in ("dbus", "dummy_script.sh", "service", "rc_service", "systemctl", "crontab", "cru", "node-tool", "logger", "ssconfig.sh"):
                shim = bin_dir / name
                body = f'#!/bin/sh\nprintf "%s\\n" "{name} $*" >> "${to_posix(spies_log)}"\n'
                if name == "dbus":
                    body += f'printf "%s\\0" "$@" >> "{to_posix(dbus_trace)}"\n'
                    body += "if [ \"${1:-}\" = \"get\" ] || [ \"${1:-}\" = \"list\" ]; then printf '%s\\n' 'ss_basic_dns_plan=1'; fi\n"
                body += "exit 0\n"
                shim.write_text(body, encoding="utf-8")
                shim.chmod(0o755)

            jq_wrap = outer / "jq_wrap.sh"
            jq_wrap.write_text(
                "#!/bin/sh\n"
                f'for a in "$@"; do printf "%s\\0" "$a"; done >> "{to_posix(jq_trace)}"\n'
                f'printf "%s\\0" "--END--" >> "{to_posix(jq_trace)}"\n'
                f'exec "{self.jq_bin}" "$@"\n',
                encoding="utf-8",
            )
            jq_wrap.chmod(0o755)

            applet_bin = outer / "bin_applet"
            applet_names = ("sha256sum", "awk", "mktemp", "cat", "chmod", "rm", "mkdir", "cp", "mv", "ln", "rmdir")
            if applet_mode:
                applet_bin.mkdir()
                for name in applet_names:
                    link = applet_bin / name
                    link.symlink_to(self.busybox)
                    self.assertEqual(Path(os.path.realpath(link)).resolve(), Path(self.busybox).resolve())

            sha_wrap = outer / "sha_wrap.sh"
            sha_exec_target = to_posix(applet_bin / "sha256sum") if applet_mode else self.sha_bin
            sha_wrap.write_text(
                "#!/bin/sh\n"
                f'for a in "$@"; do printf "%s\\0" "$a"; done >> "{to_posix(sha_trace)}"\n'
                f'printf "%s\\0" "--END--" >> "{to_posix(sha_trace)}"\n'
                f'exec "{sha_exec_target}" "$@"\n',
                encoding="utf-8",
            )
            sha_wrap.chmod(0o755)

            before_tree = snapshot_tree(watched)

            env = os.environ.copy()
            for k in ("FSS4_MOCK_STORE_FILE", "FSS4_PREVIEW_NOW_EPOCH", "FSS4_CLOCK_TRUSTED", "FSS4_SHA256SUM_BIN"):
                env.pop(k, None)
            env["PATH"] = to_posix(bin_dir) + ":" + env.get("PATH", "")
            if applet_mode:
                # Keep spy shims first (none of them overlap tool names), put BusyBox applets before system coreutils.
                base_path = env.get("PATH", "")
                env["PATH"] = to_posix(bin_dir) + ":" + to_posix(applet_bin) + ":" + base_path
                probe = subprocess.run(
                    [self.busybox, "ash", "-c", "for c in sha256sum awk mktemp cat chmod rm; do command -v \"$c\"; done"],
                    capture_output=True, env={"PATH": env["PATH"]}, timeout=30,
                )
                self.assertEqual(probe.returncode, 0, probe.stderr)
                resolved = probe.stdout.decode("utf-8").split()
                self.assertEqual(len(resolved), 6)
                for p in resolved:
                    self.assertEqual(str(Path(p).parent), to_posix(applet_bin), f"applet not first on PATH: {p}")
                    self.assertEqual(Path(os.path.realpath(p)).resolve(), Path(self.busybox).resolve())
            env["TMPDIR"] = to_posix(scratch)
            env["FSS4_JQ_BIN"] = to_posix(jq_wrap)
            env["FSS4_SHA256SUM_BIN"] = to_posix(sha_wrap)
            env["LC_ALL"] = "C"
            if not unset_store_env:
                env["FSS4_MOCK_STORE_FILE"] = to_posix(store_path)
            if store_missing:
                env["FSS4_MOCK_STORE_FILE"] = to_posix(restricted / "does-not-exist.json")
            if sha_bin_override is not None:
                env["FSS4_SHA256SUM_BIN"] = sha_bin_override
            if extra_env:
                env.update(extra_env)

            script_posix = to_posix(CHANGE_SH)
            shell_prefix = [self.busybox, "ash"] if self.busybox else ["sh"]
            if use_sourced_fn:
                body = extra_shell_body or 'fss4_change_preview'
                cmd = shell_prefix + ["-c", '. "$1"; ' + body, "sh", script_posix]
            else:
                cmd = shell_prefix + [script_posix, cli_arg or "change.preview"]

            payload = stdin_raw if stdin_raw is not None else json.dumps(request if request is not None else make_request(), ensure_ascii=False)
            proc = subprocess.run(cmd, input=payload.encode("utf-8"), capture_output=True, env=env, timeout=60)
            after_tree = snapshot_tree(watched)

            self.assertEqual(proc.returncode, 0, f"exit={proc.returncode} stderr={proc.stderr!r} stdout={proc.stdout!r}")
            self.assertEqual(proc.stderr, b"", f"unexpected stderr: {proc.stderr!r}")
            self.assertEqual(before_tree, after_tree, "preview modified files/directories in watched tree")
            self.assertEqual(spies_log.read_bytes(), b"", f"spy command invoked: {spies_log.read_bytes()!r}")
            self.assertEqual(dbus_trace.read_bytes(), b"", f"dbus invoked: {dbus_trace.read_bytes()!r}")
            self.assertNotIn("md5sum", CHANGE_SH.read_text(encoding="utf-8"))

            jq_args = jq_trace.read_bytes().split(b"\0")[:-1]
            sha_args = sha_trace.read_bytes().split(b"\0")[:-1]
            out = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(out.get("v"), 1)
            self.assertEqual(out.get("method"), "change.preview")
            self.assertIn(out.get("kind"), ("response", "error"))

            return {
                "out": out,
                "raw": proc.stdout.decode("utf-8"),
                "jq_args": jq_args,
                "sha_args": sha_args,
                "cmd": cmd,
                "path_env": env["PATH"],
                "applet_bin": to_posix(applet_bin) if applet_mode else None,
            }

    def assert_fault(self, out: dict, code: str, path_prefix: str | None = None) -> dict:
        self.assertEqual(out["kind"], "error", json.dumps(out, ensure_ascii=False))
        d = out["data"]
        self.assertEqual(sorted(d.keys()), sorted(FAULT_KEYS), json.dumps(d, ensure_ascii=False))
        self.assertEqual(d["code"], code, json.dumps(d, ensure_ascii=False))
        self.assertEqual(d["writes"], 0)
        self.assertIsNone(d["requestId"])
        self.assertIsInstance(d["retry"], str)
        self.assertTrue(d["retry"])
        self.assertIsInstance(d["path"], str)
        self.assertTrue(d["path"])
        if path_prefix is not None:
            self.assertTrue(d["path"].startswith(path_prefix), f"expected path prefix {path_prefix}, got {d['path']}")
        return d

    def assert_plan(
        self,
        out: dict,
        *,
        op: str,
        before: str = "1",
        after: str = "2",
        input_handle=None,
        grant_id=None,
        check_digest: bool = True,
        changes=None,
        base_revision: int = 12,
        epoch: dict | None = None,
    ) -> dict:
        expected_changes = changes if changes is not None else [{"field": "ss_basic_dns_plan", "before": before, "after": after}]
        expected_epoch = epoch if epoch is not None else EPOCH_R12
        self.assertEqual(out["kind"], "response", json.dumps(out, ensure_ascii=False))
        p = out["data"]
        self.assertEqual(sorted(p.keys()), sorted(PLAN_KEYS), json.dumps(p, ensure_ascii=False))
        self.assertEqual(p["baseRevision"], base_revision)
        self.assertEqual(p["epoch"], expected_epoch)
        self.assertEqual(len(p["epoch"]), 7)
        self.assertEqual(p["op"], op)
        self.assertEqual(p["scope"], ["dns.plan"])
        self.assertEqual(p["changes"], expected_changes)
        expected_effects = APPLY_EFFECTS_LIST if op == "apply" else SAVE_EFFECTS
        self.assertEqual(p["effects"], expected_effects)
        self.assertEqual(p["untouched"], UNTOUCHED_DNS)
        self.assertEqual(p["snapshotId"], "R12")
        self.assertEqual(p["ttlSec"], 300)
        self.assertRegex(p["inputDigest"], r"^[0-9a-f]{64}$")
        self.assertEqual(p["planId"], "P" + p["inputDigest"])
        if p["expiresAt"] is not None:
            self.assertRegex(p["expiresAt"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        if check_digest:
            req_data = make_data(baseRevision=base_revision, epoch=expected_epoch, op=op, changes=expected_changes, inputHandle=input_handle, grantId=grant_id)
            self.assertEqual(p["inputDigest"], canonical_digest(req_data, expected_effects))
        return p

    def test_save_and_apply_plan_for_both_schemas(self) -> None:
        for schema in (1, 2):
            for op in ("save", "apply"):
                with self.subTest(schema=schema, op=op):
                    r = self.run_preview(make_request(op=op))
                    plan = self.assert_plan(r["out"], op=op)
                    self.assertIsNone(plan["expiresAt"])
                    if op == "save":
                        self.assertNotIn("reload", r["raw"])
                        self.assertNotIn("restart", r["raw"])
                    else:
                        self.assertNotIn("full_restart", r["raw"])
                    self.assertNotIn(NODE_MARKER, r["raw"])
                    for k in ("ssconf_basic_node", "fss_node_current", "ss_basic_shunt_default_node", "dialer"):
                        self.assertNotIn(k, r["raw"])
            save_plan = self.assert_plan(self.run_preview(make_request(op="save"))["out"], op="save")
            apply_plan = self.assert_plan(self.run_preview(make_request(op="apply"))["out"], op="apply")
            self.assertNotEqual(save_plan["planId"], apply_plan["planId"])
            self.assertNotEqual(save_plan["inputDigest"], apply_plan["inputDigest"])
            repeat = self.assert_plan(self.run_preview(make_request(op="save"))["out"], op="save")
            self.assertEqual(save_plan, repeat)

            reverse = self.assert_plan(
                self.run_preview(make_request(op="save", changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]),
                                 store_doc=make_store(schema, kv=dict(make_kv(schema), ss_basic_dns_plan="2")))["out"],
                op="save", before="2", after="1",
            )
            self.assertNotEqual(reverse["planId"], save_plan["planId"])

    def test_r12_minimal_change_only_dns_write_set_both_stores(self) -> None:
        # S107-09 analogue on the mock store: system A=2, fallback A=2, B=8 residual fields and IPv6 draft never enter changes.
        for schema in (1, 2):
            with self.subTest(schema=schema):
                store = make_store(schema)
                store["kv"]["focus"] = "8"
                r_save = self.run_preview(make_request(op="save", changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]), schema=schema, store_doc=store)
                p_save = self.assert_plan(r_save["out"], op="save")
                self.assertEqual([c["field"] for c in p_save["changes"]], ["ss_basic_dns_plan"])
                self.assertEqual(p_save["effects"], [])
                self.assertEqual(p_save["untouched"], ["nodes", "fallback", "profiles", "businessIPv6"])
                self.assertEqual(p_save["baseRevision"], 12)

                r_apply = self.run_preview(make_request(op="apply", changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]), schema=schema, store_doc=store)
                p_apply = self.assert_plan(r_apply["out"], op="apply")
                self.assertEqual([c["field"] for c in p_apply["changes"]], ["ss_basic_dns_plan"])
                self.assertEqual(p_apply["effects"], ["reload_dns", "verify_udp_tcp", "verify_query"])
                self.assertEqual(p_apply["untouched"], ["nodes", "fallback", "profiles", "businessIPv6"])

    def test_http_and_ws_delivery_share_same_message_model(self) -> None:
        raw_req = json.dumps(make_request(op="apply", inputHandle=HANDLE_MARKER, grantId=GRANT_MARKER), ensure_ascii=False)
        r_cli = self.run_preview(stdin_raw=raw_req)
        r_fn = self.run_preview(stdin_raw=raw_req, use_sourced_fn=True)
        self.assertEqual(r_cli["raw"], r_fn["raw"])
        self.assert_plan(r_cli["out"], op="apply", input_handle=HANDLE_MARKER, grant_id=GRANT_MARKER)
        # Non-null inputHandle / grantId do not echo in Plan output or command-line arguments.
        for marker in (HANDLE_MARKER, GRANT_MARKER):
            self.assertNotIn(marker, r_cli["raw"])
            for blob in r_cli["jq_args"] + r_cli["sha_args"] + [x.encode() for x in r_cli["cmd"]]:
                self.assertNotIn(marker.encode(), blob)

        for bad_method in ("change.confirm", "change.query", "input.stage", "snapshot.read", "refs.plan", "restart"):
            r_arg = self.run_preview(cli_arg=bad_method)
            self.assert_fault(r_arg["out"], "INVALID_REQUEST", "method")

        # Explicit null for nullable fields is valid and included in canonical digest.
        r_null = self.run_preview(make_request(inputHandle=None, grantId=None))
        self.assert_plan(r_null["out"], op="apply")

    def test_controllable_clock_expiry_and_untrusted_wall_clock(self) -> None:
        for now_epoch in (1790000000, 0, 1700000000, 1893455999):
            with self.subTest(now_epoch=now_epoch):
                r = self.run_preview(make_request(), extra_env={"FSS4_PREVIEW_NOW_EPOCH": str(now_epoch)})
                p = self.assert_plan(r["out"], op="apply")
                expected = dt.datetime.fromtimestamp(now_epoch + 300, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                self.assertEqual(p["expiresAt"], expected)
        r_untrusted = self.run_preview(make_request(), extra_env={"FSS4_PREVIEW_NOW_EPOCH": "1790000000", "FSS4_CLOCK_TRUSTED": "0"})
        self.assertIsNone(self.assert_plan(r_untrusted["out"], op="apply")["expiresAt"])
        r_garbage_clock = self.run_preview(make_request(), extra_env={"FSS4_PREVIEW_NOW_EPOCH": "not-a-time"})
        self.assertIsNone(self.assert_plan(r_garbage_clock["out"], op="apply")["expiresAt"])

    def test_forged_before_returns_conflict_and_server_recomputes(self) -> None:
        for forged_before in ("2", "0", "", "FOLLOW", "ForgedBeforeSecretMarker"):
            with self.subTest(before=forged_before):
                r = self.run_preview(make_request(changes=[{"field": "ss_basic_dns_plan", "before": forged_before, "after": "2"}]))
                d = self.assert_fault(r["out"], "CONFLICT", "changes.0.before")
                self.assertEqual(d["expected"], "1")
                if forged_before == "2":
                    self.assertEqual(d["observed"], "2")
                elif forged_before != "":
                    self.assertEqual(d["observed"], "redacted")
                self.assertNotIn("ForgedBeforeSecretMarker", r["raw"])

        # Forged before equal to after must still be CONFLICT rather than NO_CHANGE.
        r_eq = self.run_preview(make_request(changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "2"}]))
        self.assert_fault(r_eq["out"], "CONFLICT", "changes.0.before")

        # Store moved to dns=2 at revision 13: server computes before='2' from store.
        store2 = make_store(2, savedRevision=13, epoch=dict(EPOCH_R12, savedRevision=13), kv=dict(make_kv(2), ss_basic_dns_plan="2"))
        stale_before = make_request(baseRevision=13, epoch=dict(EPOCH_R12, savedRevision=13), op="save",
                                    changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "1"}])
        self.assert_fault(self.run_preview(stale_before, store_doc=store2)["out"], "CONFLICT", "changes.0.before")

        ok_rev = make_request(baseRevision=13, epoch=dict(EPOCH_R12, savedRevision=13), op="save",
                              changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}])
        out_ok = self.run_preview(ok_rev, store_doc=store2)["out"]
        self.assertEqual(out_ok["kind"], "response")
        self.assertEqual(out_ok["data"]["changes"], [{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}])

    def test_base_revision_and_epoch_conflicts(self) -> None:
        for bad_rev in (11, 13, 0):
            with self.subTest(baseRevision=bad_rev):
                self.assert_fault(self.run_preview(make_request(baseRevision=bad_rev))["out"], "CONFLICT", "baseRevision")

        for key, val in (
            ("bootId", "B2"), ("wanEpoch", 5), ("runEpoch", 8), ("savedRevision", 13),
            ("loadedRevision", 13), ("loadedRevision", None), ("resourceDigest", "rules2"), ("capabilityDigest", "cap2"),
        ):
            with self.subTest(epoch_key=key, val=val):
                ep = copy.deepcopy(EPOCH_R12)
                ep[key] = val
                self.assert_fault(self.run_preview(make_request(epoch=ep))["out"], "CONFLICT", "epoch")

        # Background store change (revision bumped in mock store) conflicts with R12 baseline.
        moved = make_store(savedRevision=13, epoch=dict(EPOCH_R12, savedRevision=13))
        self.assert_fault(self.run_preview(make_request(), store_doc=moved)["out"], "CONFLICT", "baseRevision")

        # Resource digest changed in store epoch invalidates old plan even when baseRevision matches.
        moved_ep = make_store(epoch=dict(EPOCH_R12, resourceDigest="rules9"))
        self.assert_fault(self.run_preview(make_request(), store_doc=moved_ep)["out"], "CONFLICT", "epoch")

    def test_duplicate_json_keys_and_duplicate_change_paths(self) -> None:
        compact_good = compact(make_request())
        dup_payloads = [
            compact_good.replace('"v":1', '"v":1,"v":1', 1),
            compact_good.replace('"method":"change.preview"', '"method":"change.preview","method":"change.preview"', 1),
            compact_good.replace('"op":"apply"', '"op":"apply","op":"apply"', 1),
            compact_good.replace('"scope":["dns.plan"]', '"scope":["dns.plan"],"scope":["dns.plan"]', 1),
            compact_good.replace('"bootId":"B1"', '"bootId":"B1","bootId":"B1"', 1),
            compact_good.replace('"field":"ss_basic_dns_plan"', '"field":"ss_basic_dns_plan","field":"ss_basic_dns_plan"', 1),
            compact_good.replace('"after":"2"', '"after":"2","after":"1"', 1),
            compact_good.replace('"epoch":{', '"epoch":{"bootId":"B1",', 1),
        ]
        for raw in dup_payloads:
            with self.subTest(raw=raw[:110]):
                self.assertNotEqual(raw, compact_good)
                r = self.run_preview(stdin_raw=raw)
                self.assert_fault(r["out"], "INVALID_REQUEST")

        two_same = make_request(changes=[
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
        ])
        self.assert_fault(self.run_preview(two_same)["out"], "INVALID_REQUEST", "changes.")

        two_distinct = make_request(changes=[
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
            {"field": "ss_basic_node_ipv4_only", "before": "0", "after": "1"},
        ])
        self.assert_fault(self.run_preview(two_distinct)["out"], "SCOPE_DENIED", "changes.1.field")

    def test_strict_unknown_missing_and_wrong_type_fields(self) -> None:
        bad_requests: list = []
        good = make_request()

        for k in ("v", "method", "kind", "data"):
            d = copy.deepcopy(good)
            d.pop(k)
            bad_requests.append(d)
        for extra in ({"extra": 1}, {"fields": {}}, {"v": 2}, {"v": "1"}, {"kind": "response"}, {"method": "change.confirm"},
                      {"method": "change.query"}, {"method": "input.stage"}, {"method": "snapshot.read"}, {"method": None}, {"v": None}):
            d = copy.deepcopy(good)
            d.update(extra)
            bad_requests.append(d)

        for k in make_data().keys():
            d = copy.deepcopy(good)
            d["data"].pop(k)
            bad_requests.append(d)
        bad_requests.append({"data": make_data()})

        for k in EPOCH_R12.keys():
            d = copy.deepcopy(good)
            d["data"]["epoch"].pop(k)
            bad_requests.append(d)
        for bad_epoch_patch in (
            {"extraEpoch": 1}, {"wanEpoch": "4"}, {"runEpoch": -1}, {"savedRevision": 12.5}, {"savedRevision": True},
            {"loadedRevision": "12"}, {"bootId": None}, {"resourceDigest": None}, {"capabilityDigest": 123}, {"epoch": []},
        ):
            d = copy.deepcopy(good)
            if "epoch" in bad_epoch_patch:
                d["data"]["epoch"] = bad_epoch_patch["epoch"]
            else:
                d["data"]["epoch"].update(bad_epoch_patch)
            bad_requests.append(d)

        for bad_data_patch in (
            {"baseRevision": "12"}, {"baseRevision": -1}, {"baseRevision": 1.5}, {"baseRevision": 9007199254740992}, {"baseRevision": None},
            {"op": "restart"}, {"op": "SAVE"}, {"op": None}, {"scope": "dns.plan"}, {"scope": None}, {"changes": {}}, {"changes": None},
            {"inputHandle": ""}, {"inputHandle": "bad handle"}, {"inputHandle": 123}, {"grantId": ""}, {"grantId": "bad\nline"},
            {"epoch": None}, {"epoch": []}, {"epoch": "B1"},
        ):
            d = copy.deepcopy(good)
            d["data"].update(bad_data_patch)
            bad_requests.append(d)

        for bad_change in (
            [{"field": "ss_basic_dns_plan", "after": "2"}],
            [{"field": "ss_basic_dns_plan", "before": "1"}],
            [{"field": None, "before": "1", "after": "2"}],
            [{"field": "ss_basic_dns_plan", "before": None, "after": "2"}],
            [{"field": "ss_basic_dns_plan", "before": 1, "after": "2"}],
            [{"field": "ss_basic_dns_plan", "before": "1", "after": "2", "extra": 1}],
            ["ss_basic_dns_plan"],
            [None],
        ):
            bad_requests.append(make_request(changes=bad_change))

        for raw_val in ("", "{broken", "{}{}", "[]", "null", "123", '"str"', json.dumps(good) + "\n" + json.dumps(good)):
            r = self.run_preview(stdin_raw=raw_val)
            self.assert_fault(r["out"], "INVALID_REQUEST")

        for d in bad_requests:
            with self.subTest(d=json.dumps(d, ensure_ascii=False)[:140]):
                r = self.run_preview(d)
                self.assert_fault(r["out"], "INVALID_REQUEST")

        # Opposite check: explicit null inputHandle/grantId remain accepted.
        self.assert_plan(self.run_preview(make_request(inputHandle=None, grantId=None))["out"], op="apply")

    def test_scope_denied_cases(self) -> None:
        for scope in (["profile:A"], ["node.ipv4Only"], ["sync"], ["dns.plan", "profile:A"], ["DNS.PLAN"], [], ["dns.plan", "dns.plan"]):
            with self.subTest(scope=scope):
                r = self.run_preview(make_request(scope=scope))
                self.assert_fault(r["out"], "SCOPE_DENIED", "scope")

        for field in (
            "ss_basic_mode", "ssconf_basic_node", "fss_node_current", "ss_basic_shunt_default_node",
            "ss_basic_shunt_default_dialer_node", "ss_basic_proxy_ipv6_node", "ss_basic_node_ipv4_only", "node.name", "DNS_PLAN",
        ):
            with self.subTest(field=field):
                r = self.run_preview(make_request(changes=[{"field": field, "before": "1", "after": "2"}]))
                self.assert_fault(r["out"], "SCOPE_DENIED", "changes.0.field")

        for op in ("apply", "save"):
            r = self.run_preview(make_request(op=op, scope=["dns.plan"], changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]))
            self.assertEqual(r["out"]["kind"], "response")

    def test_invalid_dns_values(self) -> None:
        for bad_after in ("0", "3", "", "DNS", "true", "2 ", " 1", "01", 2, 1, 0, True, False, None, ["2"]):
            with self.subTest(after=bad_after):
                r = self.run_preview(make_request(changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": bad_after}]))
                self.assert_fault(r["out"], "INVALID_INPUT", "changes.0.after")

    def test_no_diff_and_empty_changes(self) -> None:
        r_same = self.run_preview(make_request(changes=[{"field": "ss_basic_dns_plan", "before": "1", "after": "1"}]))
        self.assert_fault(r_same["out"], "NO_CHANGE", "changes.0.after")

        r_empty = self.run_preview(make_request(changes=[]))
        self.assert_fault(r_empty["out"], "NO_CHANGE", "changes")

        # Store already at '2' and client requests '1' is a real diff, not no-op.
        r_back = self.run_preview(
            make_request(changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]),
            store_doc=make_store(kv=dict(make_kv(2), ss_basic_dns_plan="2")),
        )
        self.assert_plan(r_back["out"], op="apply", before="2", after="1")

    def test_mock_store_only_no_real_dbus_fallback_and_bad_store(self) -> None:
        r_unset = self.run_preview(unset_store_env=True)
        self.assert_fault(r_unset["out"], "STORAGE_READ_ERROR")
        r_missing = self.run_preview(store_missing=True)
        self.assert_fault(r_missing["out"], "STORAGE_READ_ERROR")

        for bad_store in (
            "{broken json",
            "{} {}",
            {},
            make_store(extraKey=1),
            {k: v for k, v in make_store().items() if k != "epoch"},
            {k: v for k, v in make_store().items() if k != "loadedKv"},
            make_store(savedRevision="12"),
            make_store(snapshotId="bad snapshot id"),
            make_store(snapshotId="R12\n"),
            make_store(kv={"ss_basic_dns_plan": "9"}),
            make_store(kv=[]),
            make_store(schema=3),
            make_store(loadedKv={}),
            make_store(loadedKv={"ss_basic_dns_plan": "3"}),
            make_store(loadedKv={"ss_basic_dns_plan": 1}),
            make_store(loadedRevision=13, savedRevision=12),
            make_store(loadedRevision=12, savedRevision=12, kv=dict(make_kv(2), ss_basic_dns_plan="2"), loadedKv={"ss_basic_dns_plan": "1"}),
            make_store(savedRevision=13, epoch=dict(EPOCH_R12, savedRevision=12)),
        ):
            with self.subTest(store=str(bad_store)[:80]):
                r = self.run_preview(store_doc=bad_store)
                self.assert_fault(r["out"], "STORAGE_READ_ERROR")

        # Schema 1 and schema 2 mock stores both work explicitly.
        for schema in (1, 2):
            r = self.run_preview(make_request(op="save"), schema=schema, store_doc=make_store(schema))
            self.assert_plan(r["out"], op="save")

    def test_sourcing_side_effect_free_and_sha256_unavailable(self) -> None:
        req = make_request(op="save")
        r_cli = self.run_preview(req)
        r_fn = self.run_preview(req, use_sourced_fn=True)
        self.assertEqual(r_cli["out"], r_fn["out"])

        # Sourcing alone must produce no output and touch nothing.
        proc_script = '. "$1"; printf "SOURCED_OK\\n"\n'
        with tempfile.TemporaryDirectory() as td:
            env = os.environ.copy()
            env["FSS4_JQ_BIN"] = self.jq_bin
            proc = subprocess.run((([self.busybox, "ash"] if self.busybox else ["sh"]) + ["-c", proc_script, "sh", to_posix(CHANGE_SH)]),
                                  input=b"", capture_output=True, env=env, timeout=30)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"SOURCED_OK\n")
            self.assertEqual(proc.stderr, b"")

        r_sha_missing = self.run_preview(sha_bin_override="/nonexistent/sha256sum-missing")
        self.assert_fault(r_sha_missing["out"], "TOOL_UNAVAILABLE", "sha256sum")
        with tempfile.TemporaryDirectory() as td:
            fake_sha = Path(td) / "sha256sum-fail"
            fake_sha.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake_sha.chmod(0o755)
            r_sha_fail = self.run_preview(sha_bin_override=to_posix(fake_sha))
            self.assert_fault(r_sha_fail["out"], "TOOL_UNAVAILABLE", "sha256sum")

    def test_business_payload_not_in_dummy_script_cmdline_upload_or_logs(self) -> None:
        sensitive_grant = "SensitiveGrantPayloadABCDEF123456"
        sensitive_handle = "OpaqueHandlePayloadXYZ987654321"
        req = make_request(op="apply", inputHandle=sensitive_handle, grantId=sensitive_grant)
        r_ok = self.run_preview(req)
        self.assert_plan(r_ok["out"], op="apply", input_handle=sensitive_handle, grant_id=sensitive_grant)

        # Also exercise error branches where client supplied strings appear in request.
        r_err = self.run_preview(make_request(scope=[sensitive_grant], inputHandle=sensitive_handle))
        self.assert_fault(r_err["out"], "SCOPE_DENIED")
        self.assertNotIn(sensitive_grant, r_err["raw"])
        self.assertNotIn(sensitive_handle, r_err["raw"])

        for marker in (sensitive_grant, sensitive_handle, NODE_MARKER):
            for blob in r_ok["jq_args"] + r_ok["sha_args"] + [x.encode() for x in r_ok["cmd"]]:
                self.assertNotIn(marker.encode(), blob)
            self.assertNotIn(marker, r_ok["raw"])
            self.assertNotIn(marker, r_err["raw"])

        # Fake public upload / ordinary log paths outside TMPDIR must also remain untouched when referenced via env.
        r_env_paths = self.run_preview(make_request(inputHandle=sensitive_handle, grantId=sensitive_grant),
                                       extra_env={"UPLOAD_DIR": "/tmp/should-not-be-used-fss4", "FSS4_PUBLIC_UPLOAD": "/tmp/should-not-be-used-fss4"})
        self.assert_plan(r_env_paths["out"], op="apply", input_handle=sensitive_handle, grant_id=sensitive_grant)
        self.assertFalse(Path("/tmp/should-not-be-used-fss4").exists())

    def test_pure_apply_empty_changes_saved_not_loaded(self) -> None:
        for schema in (1, 2):
            with self.subTest(schema=schema):
                ep = dict(EPOCH_R12, savedRevision=13, loadedRevision=12)
                kv = dict(make_kv(schema), ss_basic_dns_plan="2")
                loaded_kv = dict(make_kv(schema), ss_basic_dns_plan="1")
                store = make_store(schema, savedRevision=13, loadedRevision=12, epoch=ep, kv=kv, loadedKv=loaded_kv)

                req_apply = make_request(baseRevision=13, epoch=ep, op="apply", changes=[])
                out_apply = self.run_preview(req_apply, schema=schema, store_doc=store)["out"]
                plan = self.assert_plan(out_apply, op="apply", changes=[], base_revision=13, epoch=ep)
                self.assertEqual(plan["untouched"], ["nodes", "fallback", "profiles", "businessIPv6"])
                self.assertEqual(plan["effects"], ["reload_dns", "verify_udp_tcp", "verify_query"])

                # Same store with a real 1->2 draft is a different plan digest.
                other = self.run_preview(
                    make_request(baseRevision=13, epoch=ep, op="apply", changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "1"}]),
                    schema=schema, store_doc=store,
                )
                # before is server-computed saved dns '2', so before='2', after='1' is a valid write change.
                p_other = self.assert_plan(other["out"], op="apply", before="2", after="1", base_revision=13, epoch=ep)
                self.assertNotEqual(plan["planId"], p_other["planId"])

                # save with empty changes is NO_CHANGE even when loaded differs from saved.
                req_save = make_request(baseRevision=13, epoch=ep, op="save", changes=[])
                self.assert_fault(self.run_preview(req_save, schema=schema, store_doc=store)["out"], "NO_CHANGE", "changes")

                # saved dns == loaded dns -> apply with empty changes is NO_CHANGE.
                loaded_same = dict(make_kv(schema), ss_basic_dns_plan="2")
                store_same = make_store(schema, savedRevision=13, loadedRevision=12, epoch=ep, kv=kv, loadedKv=loaded_same)
                self.assert_fault(self.run_preview(req_apply, schema=schema, store_doc=store_same)["out"], "NO_CHANGE")

                # Same savedRevision == loadedRevision and equal values: apply empty changes -> NO_CHANGE.
                ep12 = copy.deepcopy(EPOCH_R12)
                store_eq = make_store(schema, savedRevision=12, loadedRevision=12, epoch=ep12)
                self.assert_fault(self.run_preview(make_request(op="apply", changes=[]), store_doc=store_eq)["out"], "NO_CHANGE")

        # Invariant violations: loadedRevision > savedRevision and equal-revision divergent DNS.
        for schema in (1, 2):
            bad_order = make_store(schema, savedRevision=12, loadedRevision=13, epoch=dict(EPOCH_R12, loadedRevision=13))
            self.assert_fault(self.run_preview(store_doc=bad_order)["out"], "STORAGE_READ_ERROR")
            bad_order_epoch = make_store(schema, savedRevision=12, loadedRevision=12, epoch=dict(EPOCH_R12, loadedRevision=13))
            self.assert_fault(self.run_preview(store_doc=bad_order_epoch)["out"], "STORAGE_READ_ERROR")

    def test_apply_redundant_change_with_saved_loaded_diff(self) -> None:
        redundant_change = [{"field": "ss_basic_dns_plan", "before": "2", "after": "2"}]
        for schema in (1, 2):
            with self.subTest(schema=schema):
                ep = dict(EPOCH_R12, savedRevision=13, loadedRevision=12)
                kv = dict(make_kv(schema), ss_basic_dns_plan="2")
                loaded_kv = dict(make_kv(schema), ss_basic_dns_plan="1")
                store = make_store(schema, savedRevision=13, loadedRevision=12, epoch=ep, kv=kv, loadedKv=loaded_kv)

                # op=apply, client sends redundant 2->2 while saved=2 != loaded=1: allowed load-only apply Plan.
                r_apply = self.run_preview(make_request(baseRevision=13, epoch=ep, op="apply", changes=copy.deepcopy(redundant_change)),
                                           schema=schema, store_doc=store)
                self.assert_plan(r_apply["out"], op="apply", before="2", after="2", base_revision=13, epoch=ep)
                self.assertEqual(r_apply["out"]["data"]["effects"], ["reload_dns", "verify_udp_tcp", "verify_query"])

                # Same condition with op=save stays NO_CHANGE (save never triggers reload effects).
                r_save = self.run_preview(make_request(baseRevision=13, epoch=ep, op="save", changes=copy.deepcopy(redundant_change)),
                                          schema=schema, store_doc=store)
                self.assert_fault(r_save["out"], "NO_CHANGE", "changes.0.after")

                # Empty-changes pure apply on the same store still works and produces distinct plan digest.
                r_empty_apply = self.run_preview(make_request(baseRevision=13, epoch=ep, op="apply", changes=[]),
                                                 schema=schema, store_doc=store)
                self.assert_plan(r_empty_apply["out"], op="apply", changes=[], base_revision=13, epoch=ep)
                self.assertNotEqual(r_apply["out"]["data"]["planId"], r_empty_apply["out"]["data"]["planId"])

                # apply redundant change when saved DNS == loaded DNS is still NO_CHANGE.
                loaded_same = dict(make_kv(schema), ss_basic_dns_plan="2")
                store_same = make_store(schema, savedRevision=13, loadedRevision=12, epoch=ep, kv=kv, loadedKv=loaded_same)
                r_apply_same = self.run_preview(make_request(baseRevision=13, epoch=ep, op="apply", changes=copy.deepcopy(redundant_change)),
                                                schema=schema, store_doc=store_same)
                self.assert_fault(r_apply_same["out"], "NO_CHANGE", "changes.0.after")

    def test_store_duplicate_keys_and_newline_ids(self) -> None:
        good_store_text = compact(make_store())
        dup_stores = [
            good_store_text.replace('"kv":{', '"kv":{"ss_basic_dns_plan":"2",', 1),
            good_store_text.replace('"ss_basic_dns_plan":"1"', '"ss_basic_dns_plan":"1","ss_basic_dns_plan":"1"', 1),
            good_store_text.replace('"ss_basic_dns_plan":"1"', '"ss_basic_dns_plan":"2","ss_basic_dns_plan":"1"', 1),
            good_store_text.replace('"ss_basic_dns_plan":"1"', '"ss_basic_dns_\\u0070lan":"1","ss_basic_dns_plan":"1"', 1),
            good_store_text.replace('"loadedKv":{', '"loadedKv":{"ss_basic_dns_plan":"2",', 1),
            good_store_text.replace('"schema":2', '"schema":2,"schema":2', 1),
            good_store_text.replace('"bootId":"B1"', '"bootId":"B1","bootId":"B1"', 1),
        ]
        for raw_store in dup_stores:
            with self.subTest(store=raw_store[:100]):
                self.assertNotEqual(raw_store, good_store_text)
                r = self.run_preview(store_doc=raw_store)
                self.assert_fault(r["out"], "STORAGE_READ_ERROR")
                self.assertNotIn("ss_basic_password", r["raw"])

        for bad_id in ("abc\n", "abc\r\n", "\nabc", "a\nb", ".", "..", "a" * 129):
            for field in ("inputHandle", "grantId"):
                with self.subTest(field=field, bad_id=repr(bad_id)):
                    self.assert_fault(self.run_preview(make_request(**{field: bad_id}))["out"], "INVALID_REQUEST", field)

        max_id = "a" * 128
        self.assert_plan(self.run_preview(make_request(inputHandle=max_id, grantId=max_id))["out"], op="apply", input_handle=max_id, grant_id=max_id)
        self.assert_fault(self.run_preview(make_request(inputHandle="abc\n", grantId=None))["out"], "INVALID_REQUEST", "inputHandle")

    def test_busybox_applet_tools_end_to_end(self) -> None:
        if not self.busybox:
            self.skipTest("FSS_TEST_BUSYBOX is not set")
        # run_preview itself verifies sha256sum/awk/mktemp/cat/chmod/rm resolve to BusyBox applets during execution.
        ep = dict(EPOCH_R12, savedRevision=13, loadedRevision=12)
        store = make_store(2, savedRevision=13, loadedRevision=12, epoch=ep,
                           kv=dict(make_kv(2), ss_basic_dns_plan="2"), loadedKv={"ss_basic_dns_plan": "1"})
        r_probe = self.run_preview(make_request(baseRevision=13, epoch=ep, op="apply", changes=[]),
                                   store_doc=store, use_applets=True,
                                   extra_env={"FSS4_PREVIEW_NOW_EPOCH": "1790000000"})
        self.assertIsNotNone(r_probe["applet_bin"])
        # Note: sha256sum used by script goes through tracing wrapper -> BusyBox applet sha256sum.
        self.assert_plan(r_probe["out"], op="apply", changes=[], base_revision=13, epoch=ep)
        self.assertEqual(r_probe["out"]["data"]["expiresAt"], "2026-09-21T14:18:20Z")
        self.assertTrue(len(r_probe["sha_args"]) > 0, "sha256sum wrapper was not exercised")

        # Full normal save/apply and conflict flow under BusyBox applets.
        self.assert_plan(self.run_preview(make_request(op="save"), use_applets=True)["out"], op="save")
        self.assert_plan(self.run_preview(make_request(op="apply"), use_applets=True)["out"], op="apply")
        self.assert_fault(self.run_preview(make_request(changes=[{"field": "ss_basic_dns_plan", "before": "2", "after": "2"}]),
                                           use_applets=True)["out"], "CONFLICT")

    def test_js_draft_model_and_transport_probe_via_node(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node is required for JS integration test")
        env = os.environ.copy()
        env["FSS4_JQ_BIN"] = self.jq_bin
        env["FSS4_SHA256SUM_BIN"] = self.sha_bin
        with tempfile.TemporaryDirectory(prefix="fss4_bb_app_") as atmp:
            if self.busybox:
                env["FSS_TEST_BUSYBOX"] = self.busybox
                if os.environ.get("FSS4_BUSYBOX_APPLETS") == "1":
                    env["FSS4_BUSYBOX_APPLETS"] = "1"
                    for name in ("sha256sum", "awk", "mktemp", "cat", "chmod", "rm"):
                        os.symlink(self.busybox, Path(atmp) / name)
                    env["FSS4_BUSYBOX_APPLET_DIR"] = to_posix(atmp)
            proc = subprocess.run([node_bin, to_posix(CHANGE_JS)], cwd=to_posix(ROOT), env=env, capture_output=True, timeout=120)
            self.assertEqual(proc.returncode, 0, f"JS tests failed:\n{proc.stdout.decode(errors='replace')}\n{proc.stderr.decode(errors='replace')}")
            self.assertIn("all checks passed", proc.stdout.decode(errors="replace"))


if __name__ == "__main__":
    unittest.main()

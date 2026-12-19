#!/usr/bin/env python3
from __future__ import annotations

import base64
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUBSCRIBE_SH = ROOT / "fancyss/scripts/ss_node_subscribe.sh"


def extract_shell_fn(rel_path: str, *names: str) -> str:
    text = (ROOT / rel_path).read_text(encoding="utf-8")
    out = []
    for name in names:
        m = re.search(rf"^{re.escape(name)}\s*\(\)\s*\{{", text, re.M)
        if not m:
            raise AssertionError(f"Function {name} not found in {rel_path}")
        start = m.start()
        depth = 0
        pos = m.end() - 1
        while pos < len(text):
            ch = text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    out.append(text[start : pos + 1])
                    break
            pos += 1
    return "\n\n".join(out) + "\n"


def b64_encode_json(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def b64_decode_json(blob: str) -> dict:
    return json.loads(base64.b64decode(blob.encode("ascii")).decode("utf-8"))


class MockDbusEnv:
    """Reusable mock skipd/dbus CLI recorder with write-count tracking and fault injection."""

    def __init__(self, tmp_dir: str, initial: dict | None = None):
        self.tmp = Path(tmp_dir)
        self.db_path = self.tmp / "mock_dbus.json"
        self.ops_path = self.tmp / "mock_dbus_ops.jsonl"
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir(exist_ok=True)
        self.db_path.write_text(json.dumps(initial or {}, ensure_ascii=False), encoding="utf-8")
        self.ops_path.write_text("", encoding="utf-8")
        self._install_dbus_shim()

    def _install_dbus_shim(self):
        shim = self.bin_dir / "dbus"
        shim.write_text(
            """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

db_path = Path(os.environ["MOCK_DBUS_DB"])
ops_path = Path(os.environ["MOCK_DBUS_OPS"])
fail_key = os.environ.get("MOCK_DBUS_FAIL_KEY", "")
fail_op = os.environ.get("MOCK_DBUS_FAIL_OP", "set")
fail_once_file = os.environ.get("MOCK_DBUS_FAIL_ONCE_FILE", "")

data = json.loads(db_path.read_text(encoding="utf-8"))
args = sys.argv[1:]
if not args:
    sys.exit(1)

cmd = args[0]

def log_op(op, key, val=None, failed=False):
    rec = {"op": op, "key": key, "failed": failed}
    if val is not None:
        rec["len"] = len(val)
    with ops_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\\n")

def should_fail(op, key):
    if not fail_key or op != fail_op or key != fail_key:
        return False
    if fail_once_file:
        p = Path(fail_once_file)
        if p.exists():
            return False
        p.write_text("triggered\\n", encoding="utf-8")
    return True

if cmd == "get":
    key = args[1] if len(args) > 1 else ""
    val = data.get(key, "")
    sys.stdout.write(str(val))
    sys.exit(0)
elif cmd == "set":
    spec = args[1] if len(args) > 1 else ""
    if "=" not in spec:
        sys.exit(1)
    key, val = spec.split("=", 1)
    if should_fail("set", key):
        log_op("set", key, val, failed=True)
        sys.exit(1)
    data[key] = val
    db_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    log_op("set", key, val)
    sys.exit(0)
elif cmd == "remove":
    key = args[1] if len(args) > 1 else ""
    if should_fail("remove", key):
        log_op("remove", key, failed=True)
        sys.exit(1)
    data.pop(key, None)
    db_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    log_op("remove", key)
    sys.exit(0)
elif cmd == "list":
    prefix = args[1] if len(args) > 1 else ""
    for k in sorted(data.keys()):
        if k.startswith(prefix):
            sys.stdout.write(f"{k}={data[k]}\\n")
    sys.exit(0)
else:
    sys.exit(1)
""",
            encoding="utf-8",
        )
        shim.chmod(shim.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def read_db(self) -> dict:
        return json.loads(self.db_path.read_text(encoding="utf-8"))

    def read_ops(self) -> list[dict]:
        lines = [ln for ln in self.ops_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        return [json.loads(ln) for ln in lines]

    def reset_ops(self):
        self.ops_path.write_text("", encoding="utf-8")

    def node_write_keys(self) -> list[str]:
        return [
            op["key"]
            for op in self.read_ops()
            if op["op"] == "set" and not op["failed"] and re.fullmatch(r"fss_node_[0-9]+", op["key"])
        ]

    def node_remove_keys(self) -> list[str]:
        return [
            op["key"]
            for op in self.read_ops()
            if op["op"] == "remove" and not op["failed"] and re.fullmatch(r"fss_node_[0-9]+", op["key"])
        ]

    def env(self, extra: dict | None = None) -> dict:
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}:{env.get('PATH', '')}"
        env["MOCK_DBUS_DB"] = str(self.db_path)
        env["MOCK_DBUS_OPS"] = str(self.ops_path)
        if extra:
            env.update(extra)
        return env


def trojan_fixture(port2: str = "443", shuffle_keys: bool = False, include_created: bool = False) -> list[dict]:
    nodes = [
        {
            "_id": "1",
            "name": "Trojan-HK-01",
            "type": "5",
            "mode": "2",
            "server": "hk1.example.com",
            "port": "443",
            "password": "secret-pass-1",
            "sni": "hk1.example.com",
            "group": "AirportA",
            "_source": "subscribe",
            "_source_scope": "profile_1",
            "_profile_id": "1",
        },
        {
            "_id": "2",
            "name": "Trojan-JP-02",
            "type": "5",
            "mode": "2",
            "server": "jp2.example.com",
            "port": port2,
            "password": "secret-pass-2",
            "sni": "jp2.example.com",
            "group": "AirportA",
            "_source": "subscribe",
            "_source_scope": "profile_1",
            "_profile_id": "1",
        },
        {
            "_id": "3",
            "name": "Trojan-SG-03",
            "type": "5",
            "mode": "2",
            "server": "sg3.example.com",
            "port": "443",
            "password": "secret-pass-3",
            "sni": "sg3.example.com",
            "group": "AirportA",
            "_source": "subscribe",
            "_source_scope": "profile_1",
            "_profile_id": "1",
        },
    ]
    if include_created:
        for idx, n in enumerate(nodes, 1):
            n["_created_at"] = 1700000000000 + idx * 1000
    if shuffle_keys:
        nodes = [{k: n[k] for k in reversed(list(n.keys()))} for n in nodes]
    return nodes


def write_jsonl(path: Path, records: list[dict]):
    path.write_text(
        "\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in records) + "\n",
        encoding="utf-8",
    )


def build_harness(node_tool_stub: str = 'pick_node_tool() { return 1; }') -> str:
    fns = extract_shell_fn(
        "fancyss/scripts/ss_node_subscribe.sh",
        "sub_validate_jsonl_file",
        "sub_file_has_complete_numeric_ids",
        "sub_rollback_schema2_writes",
        "sub_write_nodes_schema2",
        "sub_append_nodes_schema2",
        "sub_sync_single_source_schema2",
        "sub_try_sync_single_source_fast_path",
    )
    return (
        """
echo_date() { :; }
fss_now_ts_ms() { echo "${MOCK_NOW_TS:-1760000000000}"; }
fss_b64_decode() { printf '%s' "$1" | base64 -d 2>/dev/null || printf '%s' "$1" | base64 -D 2>/dev/null; }
fss_clear_webtest_cache_node() { printf 'clear_node:%s\\n' "$1" >> "${MOCK_SIDE_EFFECTS}"; }
fss_clear_webtest_runtime_results() { printf 'clear_runtime\\n' >> "${MOCK_SIDE_EFFECTS}"; }
fss_set_storage_schema_cache() { :; }
fss_mark_native_schema2_storage() { :; }
fss_touch_node_catalog_ts() { printf 'touch_catalog\\n' >> "${MOCK_SIDE_EFFECTS}"; }
fss_touch_node_config_ts() { printf 'touch_config\\n' >> "${MOCK_SIDE_EFFECTS}"; }
sub_prepare_schema2_export_jsonl() {
    : > "${SCHEMA2_EXPORT_JSONL}"
    local order ids id blob
    order="$(dbus get fss_node_order)"
    for id in $(printf '%s' "${order}" | tr ',' ' '); do
        blob="$(dbus get "fss_node_${id}")"
        [ -n "${blob}" ] || continue
        fss_b64_decode "${blob}" >> "${SCHEMA2_EXPORT_JSONL}"
        printf '\\n' >> "${SCHEMA2_EXPORT_JSONL}"
    done
}
sub_refresh_node_state() { :; }
"""
        + node_tool_stub
        + "\n"
        + fns
    )


class SubWriteSchema2ShellFallbackTests(unittest.TestCase):
    def test_subscribe_script_shell_syntax(self):
        res = subprocess.run(["sh", "-n", str(SUBSCRIBE_SH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def _run_write(
        self,
        db: MockDbusEnv,
        input_file: Path,
        before_export: Path,
        side_effects: Path,
        node_tool_stub: str = "pick_node_tool() { return 1; }",
        extra_env: dict | None = None,
    ) -> subprocess.CompletedProcess:
        export_tmp = db.tmp / "export_current.jsonl"
        script = build_harness(node_tool_stub) + f"""
SUB_STORAGE_SCHEMA=2
SCHEMA2_BEFORE_EXPORT_JSONL="{before_export}"
SCHEMA2_EXPORT_JSONL="{export_tmp}"
MOCK_SIDE_EFFECTS="{side_effects}"
sub_write_nodes_schema2 "{input_file}"
"""
        return subprocess.run(["sh", "-c", script], env=db.env(extra_env), capture_output=True, text=True)

    def _export_current_db_to_file(self, db: MockDbusEnv, out_path: Path):
        data = db.read_db()
        order = [i for i in data.get("fss_node_order", "").split(",") if i]
        recs = [b64_decode_json(data[f"fss_node_{i}"]) for i in order if f"fss_node_{i}" in data]
        write_jsonl(out_path, recs)

    def test_three_trojan_nodes_replay_zero_writes_and_single_edit_writes_only_node2(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = MockDbusEnv(tmp)
            side = Path(tmp) / "side.log"
            side.write_text("", encoding="utf-8")
            inp = Path(tmp) / "nodes.jsonl"
            before = Path(tmp) / "before.jsonl"
            before.write_text("", encoding="utf-8")

            # Round 1: initial 3-node import
            write_jsonl(inp, trojan_fixture(port2="443", include_created=True))
            r1 = self._run_write(db, inp, before, side, extra_env={"MOCK_NOW_TS": "1760000001000"})
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(db.node_write_keys(), ["fss_node_1", "fss_node_2", "fss_node_3"])
            exported1 = [json.loads(ln) for ln in inp.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(exported1), 3)
            snap1 = db.read_db()
            n1_initial = b64_decode_json(snap1["fss_node_1"])
            n2_initial = b64_decode_json(snap1["fss_node_2"])
            n3_initial = b64_decode_json(snap1["fss_node_3"])
            self.assertEqual(n1_initial["_schema"], 2)
            self.assertEqual(n1_initial["_rev"], 1)
            self.assertEqual(n1_initial["_source"], "subscribe")

            # Round 2: identical replay (omitting _created_at & reversing key order) -> 0 node writes!
            self._export_current_db_to_file(db, before)
            db.reset_ops()
            side.write_text("", encoding="utf-8")
            write_jsonl(inp, trojan_fixture(port2="443", shuffle_keys=True, include_created=False))
            r2 = self._run_write(db, inp, before, side, extra_env={"MOCK_NOW_TS": "1760000002000"})
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(db.node_write_keys(), [], f"Expected 0 node writes, got ops={db.read_ops()}")
            self.assertEqual(db.node_remove_keys(), [])
            self.assertEqual(side.read_text(encoding="utf-8").strip(), "")
            exported2 = [json.loads(ln) for ln in inp.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(exported2), 3)
            self.assertEqual([n["_id"] for n in exported2], ["1", "2", "3"])
            snap2 = db.read_db()
            self.assertEqual(snap2["fss_node_1"], snap1["fss_node_1"])
            self.assertEqual(snap2["fss_node_2"], snap1["fss_node_2"])
            self.assertEqual(snap2["fss_node_3"], snap1["fss_node_3"])

            # Round 3: modify ONLY node 2 port -> ONLY fss_node_2 written, all 3 exported, 1 & 3 untouched!
            self._export_current_db_to_file(db, before)
            db.reset_ops()
            side.write_text("", encoding="utf-8")
            write_jsonl(inp, trojan_fixture(port2="8443", shuffle_keys=True, include_created=False))
            r3 = self._run_write(db, inp, before, side, extra_env={"MOCK_NOW_TS": "1760000003000"})
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertEqual(db.node_write_keys(), ["fss_node_2"])
            self.assertEqual(db.node_remove_keys(), [])
            exported3 = [json.loads(ln) for ln in inp.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(exported3), 3)
            self.assertEqual([n["port"] for n in exported3], ["443", "8443", "443"])
            snap3 = db.read_db()
            self.assertEqual(snap3["fss_node_1"], snap1["fss_node_1"])
            self.assertEqual(snap3["fss_node_3"], snap1["fss_node_3"])
            n1_after = b64_decode_json(snap3["fss_node_1"])
            n2_after = b64_decode_json(snap3["fss_node_2"])
            n3_after = b64_decode_json(snap3["fss_node_3"])
            self.assertEqual((n1_after["_schema"], n1_after["_rev"], n1_after["_source"]), (2, 1, "subscribe"))
            self.assertEqual((n3_after["_schema"], n3_after["_rev"], n3_after["_source"]), (2, 1, "subscribe"))
            self.assertEqual(n2_after["port"], "8443")
            self.assertEqual(n2_after["_schema"], 2)
            self.assertEqual(n2_after["_rev"], 2)
            self.assertEqual(n2_after["_source"], "subscribe")
            self.assertEqual(n2_after["_created_at"], n2_initial["_created_at"])

    def test_node_tool_failure_falls_back_cleanly_to_incremental_shell_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = MockDbusEnv(tmp)
            side = Path(tmp) / "side.log"
            side.write_text("", encoding="utf-8")
            inp = Path(tmp) / "nodes.jsonl"
            before = Path(tmp) / "before.jsonl"
            before.write_text("", encoding="utf-8")

            fake_tool = Path(tmp) / "failing-node-tool"
            fake_tool.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake_tool.chmod(0o755)
            stub = f'pick_node_tool() {{ echo "{fake_tool}"; }}'

            write_jsonl(inp, trojan_fixture(port2="443"))
            self.assertEqual(self._run_write(db, inp, before, side, node_tool_stub=stub).returncode, 0)
            self._export_current_db_to_file(db, before)
            db.reset_ops()

            write_jsonl(inp, trojan_fixture(port2="9443"))
            res = self._run_write(db, inp, before, side, node_tool_stub=stub)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(db.node_write_keys(), ["fss_node_2"])
            exported = [json.loads(ln) for ln in inp.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(exported), 3)

    def test_validation_rejects_empty_invalid_json_and_duplicate_ids_without_touching_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            initial_node = trojan_fixture()[0] | {"_schema": 2, "_rev": 1, "_b64_mode": "raw"}
            db = MockDbusEnv(
                tmp,
                initial={
                    "fss_data_schema": "2",
                    "fss_node_order": "1",
                    "fss_node_next_id": "2",
                    "fss_node_1": b64_encode_json(initial_node),
                },
            )
            before_db = db.read_db()
            side = Path(tmp) / "side.log"
            side.write_text("", encoding="utf-8")
            before = Path(tmp) / "before.jsonl"
            write_jsonl(before, [initial_node])

            for name, content in [
                ("empty", "\n  \n"),
                ("bad_json", '{"_id":"1","name":"ok"}\nnot-json\n'),
                ("non_object", '["array-not-object"]\n'),
                (
                    "duplicate_ids",
                    json.dumps(trojan_fixture()[0]) + "\n" + json.dumps(trojan_fixture()[0]) + "\n",
                ),
            ]:
                with self.subTest(case=name):
                    db.reset_ops()
                    inp = Path(tmp) / f"{name}.jsonl"
                    inp.write_text(content, encoding="utf-8")
                    res = self._run_write(db, inp, before, side)
                    self.assertNotEqual(res.returncode, 0)
                    self.assertEqual(db.read_ops(), [])
                    self.assertEqual(db.read_db(), before_db)

    def test_write_interruption_rolls_back_nodes_and_preserves_removed_and_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = MockDbusEnv(tmp)
            side = Path(tmp) / "side.log"
            side.write_text("", encoding="utf-8")
            inp = Path(tmp) / "nodes.jsonl"
            before = Path(tmp) / "before.jsonl"
            before.write_text("", encoding="utf-8")

            # Seed 3 nodes
            write_jsonl(inp, trojan_fixture(port2="443", include_created=True))
            self.assertEqual(self._run_write(db, inp, before, side).returncode, 0)
            seeded_db = db.read_db()
            self._export_current_db_to_file(db, before)

            # Case 1: update node 1 and node 2, drop node 3, inject failure on fss_node_2
            mod = trojan_fixture(port2="8443")[:2]
            mod[0]["port"] = "8441"
            write_jsonl(inp, mod)
            orig_inp_text = inp.read_text(encoding="utf-8")
            fail_once = Path(tmp) / "fail_once_1"
            res = self._run_write(
                db,
                inp,
                before,
                side,
                extra_env={
                    "MOCK_DBUS_FAIL_KEY": "fss_node_2",
                    "MOCK_DBUS_FAIL_OP": "set",
                    "MOCK_DBUS_FAIL_ONCE_FILE": str(fail_once),
                },
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(db.read_db(), seeded_db)
            self.assertEqual(inp.read_text(encoding="utf-8"), orig_inp_text)

            # Case 2: update node 1, drop node 3, inject failure on fss_node_order -> node 3 MUST NOT be deleted!
            fail_once2 = Path(tmp) / "fail_once_2"
            res2 = self._run_write(
                db,
                inp,
                before,
                side,
                extra_env={
                    "MOCK_DBUS_FAIL_KEY": "fss_node_order",
                    "MOCK_DBUS_FAIL_OP": "set",
                    "MOCK_DBUS_FAIL_ONCE_FILE": str(fail_once2),
                },
            )
            self.assertNotEqual(res2.returncode, 0)
            self.assertEqual(db.read_db(), seeded_db)
            self.assertIn("fss_node_3", db.read_db())

    def test_single_source_sync_fallback_and_append_path_with_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = MockDbusEnv(tmp)
            side = Path(tmp) / "side.log"
            side.write_text("", encoding="utf-8")
            inp = Path(tmp) / "nodes.jsonl"
            before = Path(tmp) / "before.jsonl"
            before.write_text("", encoding="utf-8")

            # Seed 2 nodes (1 subscribe + 1 user)
            seed = trojan_fixture()[:2]
            seed[0]["_source"] = "user"
            write_jsonl(inp, seed)
            self.assertEqual(self._run_write(db, inp, before, side).returncode, 0)
            self.assertEqual(b64_decode_json(db.read_db()["fss_node_1"])["_source"], "user")

            # Verify sub_sync_single_source_schema2 returns non-zero cleanly when tool missing
            sync_script = build_harness("pick_node_tool_command() { return 1; }") + f"""
SUB_STORAGE_SCHEMA=2
sub_sync_single_source_schema2 "src1" "{inp}"
"""
            res_sync = subprocess.run(["sh", "-c", sync_script], env=db.env(), capture_output=True, text=True)
            self.assertNotEqual(res_sync.returncode, 0)

            # Append path: add a 3rd node without _id
            append_file = Path(tmp) / "append.jsonl"
            new_node = dict(trojan_fixture()[2])
            new_node.pop("_id")
            write_jsonl(append_file, [new_node])
            db.reset_ops()
            append_script = build_harness() + f"""
SUB_STORAGE_SCHEMA=2
MOCK_SIDE_EFFECTS="{side}"
sub_append_nodes_schema2 "{append_file}" 1
"""
            res_app = subprocess.run(["sh", "-c", append_script], env=db.env(), capture_output=True, text=True)
            self.assertEqual(res_app.returncode, 0, res_app.stderr)
            self.assertEqual(db.node_write_keys(), ["fss_node_3"])
            self.assertEqual(db.read_db()["fss_node_order"], "1,2,3")

            # Append rollback on injected failure on new node 4
            before_fail_db = db.read_db()
            new_node4 = dict(trojan_fixture()[2], name="Trojan-US-04")
            new_node4.pop("_id")
            write_jsonl(append_file, [new_node4])
            fail_once = Path(tmp) / "fail_append"
            res_app_fail = subprocess.run(
                ["sh", "-c", append_script],
                env=db.env(
                    {
                        "MOCK_DBUS_FAIL_KEY": "fss_node_4",
                        "MOCK_DBUS_FAIL_OP": "set",
                        "MOCK_DBUS_FAIL_ONCE_FILE": str(fail_once),
                    }
                ),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res_app_fail.returncode, 0)
            self.assertEqual(db.read_db(), before_fail_db)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT_SH = ROOT / "fancyss/scripts/ss_fss4_snapshot.sh"

EPOCH_R12 = {
    "bootId": "B1",
    "wanEpoch": 4,
    "runEpoch": 7,
    "savedRevision": 12,
    "loadedRevision": 12,
    "resourceDigest": "rules1",
    "capabilityDigest": "cap1",
}

EXPECTED_R12_REFS = [
    {"owner": "sys", "role": "system", "family": "both", "binding": "fixed", "active": True, "uid": "A:u2", "locator": 2, "front": "inherit", "frontUid": None},
    {"owner": "def", "role": "fallback", "family": "both", "binding": "fixed", "active": True, "uid": "A:u2", "locator": 2, "front": "inherit", "frontUid": None},
    {"owner": "bk", "role": "backup", "family": "both", "binding": "fixed", "active": True, "uid": "A:u8", "locator": 8, "front": "inherit", "frontUid": None},
    {"owner": "video", "role": "service", "family": "4", "binding": "fixed", "active": True, "uid": "A:u2", "locator": 2, "front": "inherit", "frontUid": None},
    {"owner": "video", "role": "service", "family": "6", "binding": "fixed", "active": True, "uid": "A:u41", "locator": 41, "front": "inherit", "frontUid": None},
    {"owner": "rtc", "role": "webrtc", "family": "4", "binding": "follow", "active": True, "uid": None, "locator": None, "front": "inherit", "frontUid": None},
]

SECRET_MARKERS = ("SuperSecret", "Plain-Password-XYZ", "tok_secret_url_123", "uuid-secret-", "vmess-uuid-", "hy2-secret-")
B64_FIELDS = ("password", "naive_pass", "v2ray_json", "xray_json", "tuic_json")
_UNSET = object()


def b64e(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def to_shell_path(path: Path | str) -> str:
    s = str(path).replace("\\", "/")
    if os.name == "nt" and re.match(r"^[A-Za-z]:/", s):
        return "/" + s[0].lower() + s[2:]
    return s


def to_posix_native(path: Path | str) -> str:
    return Path(path).as_posix()


class ReadonlyDbusEnv:
    """Mock dbus CLI recording every get/list/set/remove call plus external mutation injection."""

    def __init__(self, tmp_dir: Path, initial: dict[str, str]):
        self.tmp = tmp_dir
        self.db_path = self.tmp / "mock_dbus.json"
        self.ops_path = self.tmp / "mock_dbus_ops.jsonl"
        self.mutations_path = self.tmp / "mock_external_mutations.jsonl"
        self.spy_log = self.tmp / "spy_calls.log"
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.db_path.write_text(json.dumps(initial, ensure_ascii=False), encoding="utf-8")
        self.ops_path.write_text("", encoding="utf-8")
        self._install_shims()

    def _install_shims(self) -> None:
        dbus_shim = self.bin_dir / "dbus"
        dbus_shim.write_text(
            """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

db_path = Path(os.environ["MOCK_DBUS_DB"])
ops_path = Path(os.environ["MOCK_DBUS_OPS"])
mut_path = Path(os.environ["MOCK_DBUS_MUTATIONS"])
count_file = db_path.parent / "list_calls.count"
fail_list_prefix = os.environ.get("MOCK_DBUS_FAIL_LIST_PREFIX", "")
mut_spec_raw = os.environ.get("MOCK_DBUS_MUTATE_SPEC", "")
meta_file_env = os.environ.get("MOCK_METADATA_FILE", "")

args = sys.argv[1:]
if not args:
    sys.exit(2)
cmd = args[0]
arg1 = args[1] if len(args) > 1 else ""

with ops_path.open("a", encoding="utf-8", newline="\\n") as fh:
    fh.write(json.dumps({"op": cmd, "key": arg1, "failed": False}) + "\\n")

data = json.loads(db_path.read_text(encoding="utf-8"))

if cmd == "list":
    n = int(count_file.read_text()) if count_file.exists() else 0
    n += 1
    count_file.write_text(str(n), encoding="utf-8")
    if mut_spec_raw:
        spec = json.loads(mut_spec_raw)
        if spec.get("on_list_call") == n:
            for k, v in (spec.get("set") or {}).items():
                data[k] = v
            for k in spec.get("remove") or []:
                data.pop(k, None)
            db_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            if spec.get("metaSet") is not None and meta_file_env:
                Path(meta_file_env).write_text(spec["metaSet"], encoding="utf-8")
            with mut_path.open("a", encoding="utf-8", newline="\\n") as mf:
                mf.write(json.dumps({"on_list_call": n}) + "\\n")
    if fail_list_prefix and arg1.startswith(fail_list_prefix):
        sys.exit(1)
    out = []
    for k in sorted(data.keys()):
        if k.startswith(arg1):
            out.append(f"{k}={data[k]}\\n")
    sys.stdout.buffer.write("".join(out).encode("utf-8"))
    sys.exit(0)
elif cmd == "get":
    sys.stdout.buffer.write(str(data.get(arg1, "")).encode("utf-8"))
    sys.exit(0)
elif cmd == "set":
    if "=" not in arg1:
        sys.exit(2)
    k, v = arg1.split("=", 1)
    data[k] = v
    db_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    sys.exit(0)
elif cmd == "remove":
    data.pop(arg1, None)
    db_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    sys.exit(0)
sys.exit(2)
""",
            encoding="utf-8",
        )
        dbus_shim.chmod(dbus_shim.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        for name in ("crontab", "cru", "service", "rc_service", "systemctl", "node-tool", "crond"):
            spy = self.bin_dir / name
            spy.write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> \"$MOCK_SPY_LOG\"\nexit 0\n",
                encoding="utf-8",
            )
            spy.chmod(spy.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def read_ops(self) -> list[dict]:
        return [json.loads(line) for line in self.ops_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sample_node(locator: int, identity: str, ntype: int, source: str = "A", name: str | None = None) -> dict:
    node = {
        "_schema": 2,
        "_id": str(locator),
        "_rev": 1,
        "_b64_mode": "raw",
        "_identity": identity,
        "_profile_id": source,
        "_source": "subscribe",
        "_source_scope": f"profile_{source}",
        "_airport_identity": f"airport_{source.lower()}",
        "type": str(ntype),
        "name": name if name is not None else f"R12-{identity}",
        "sub_url": "https://user:tok_secret_url_123@sub.example.invalid/token",
    }
    if ntype == 0:
        node.update({"server": f"n{locator}.example.invalid", "port": "8388", "method": "aes-256-gcm", "password": "Plain-Password-XYZ"})
    elif ntype == 4:
        node.update({"xray_prot": "vless", "xray_uuid": f"uuid-secret-{locator}", "server": f"n{locator}.example.invalid", "port": "443"})
    elif ntype == 3:
        node.update({"v2ray_uuid": f"vmess-uuid-{locator}", "server": f"n{locator}.example.invalid", "port": "443"})
    elif ntype == 8:
        node.update({"hy2_server": f"n{locator}.example.invalid", "hy2_port": "443", "hy2_pass": f"hy2-secret-{locator}"})
    else:
        node.update({"server": f"n{locator}.example.invalid", "port": "443"})
    return node


def db_from_logical_nodes(nodes: list[dict], schema: int, with_native_identity: bool = False) -> dict[str, str]:
    db: dict[str, str] = {}
    for n in nodes:
        loc = int(n["_id"])
        if schema == 2:
            db[f"fss_node_{loc}"] = b64e(json.dumps(n, separators=(",", ":"), ensure_ascii=False))
            db["fss_data_schema"] = "2"
            db["fss_node_order"] = ",".join(str(x["_id"]) for x in nodes)
        else:
            for k, v in n.items():
                if k.startswith("_") or v is None or v == "":
                    continue
                db[f"ssconf_basic_{k}_{loc}"] = b64e(v) if k in B64_FIELDS else str(v)
            if with_native_identity:
                db[f"ssconf_basic__identity_{loc}"] = n["_identity"]
                db[f"ssconf_basic__profile_id_{loc}"] = n["_profile_id"]
    return db


def r12_rules(with_identity: bool = True) -> list[dict]:
    rule = {
        "id": "video",
        "enabled": 1,
        "target_node_id": "2",
        "dialer_node_id": "",
        "dialer_node_identity": "",
        "ipv6_mode": "node",
        "ipv6_node_id": "41",
        "ipv6_dialer_node_id": "",
        "ipv6_dialer_node_identity": "",
        "domain": "video.invalid",
    }
    if with_identity:
        rule["target_node_identity"] = "u2"
        rule["ipv6_node_identity"] = "u41"
    return [rule]


def r12_db(schema: int = 2, with_native_identity: bool = False) -> dict[str, str]:
    nodes = [sample_node(2, "u2", 4), sample_node(8, "u8", 3), sample_node(41, "u41", 8)]
    shadows = schema == 2 or with_native_identity
    db = db_from_logical_nodes(nodes, schema, with_native_identity=with_native_identity)
    db.update({
        "ss_basic_mode": "7",
        "ss_basic_shunt_default_node": "2",
        "ss_basic_shunt_rules": b64e(json.dumps(r12_rules(shadows), separators=(",", ":"))),
        "ss_basic_block_webrtc": "1",
        "ss_basic_block_webrtc_action": "proxy",
        "ss_basic_block_webrtc_node": "",
        "ss_basic_block_webrtc_ipv6": "0",
    })
    if schema == 2:
        db["fss_node_next_id"] = "42"
        db["fss_node_current"] = "2"
        db["fss_node_failover_backup"] = "8"
    else:
        db["ssconf_basic_node"] = "2"
        db["ss_failover_s4_3"] = "8"
    if shadows:
        db["fss_node_current_identity"] = "u2"
        db["fss_node_failover_identity"] = "u8"
        db["ss_basic_shunt_default_node_identity"] = "u2"
    return db


def r12_uid_map() -> list[dict]:
    return [
        {"locator": 2, "uid": "A:u2", "source": "A", "identity": "u2"},
        {"locator": 8, "uid": "A:u8", "source": "A", "identity": "u8"},
        {"locator": 41, "uid": "A:u41", "source": "A", "identity": "u41"},
    ]


def make_request(schema: int = 2, edition: str = "full", **data_overrides) -> dict:
    data = {
        "schema": schema,
        "edition": edition,
        "view": "saved",
        "snapshotId": "R12",
        "epoch": copy.deepcopy(EPOCH_R12),
    }
    data.update(data_overrides)
    return {"v": 1, "method": "snapshot.read", "kind": "request", "data": data}


def decode_node_b64(db: dict[str, str], locator: int) -> dict:
    return json.loads(base64.b64decode(db[f"fss_node_{locator}"]).decode("utf-8"))


def set_node_b64(db: dict[str, str], locator: int, doc: dict) -> None:
    db[f"fss_node_{locator}"] = b64e(json.dumps(doc, separators=(",", ":")))


def set_rules(db: dict[str, str], rules: list) -> None:
    db["ss_basic_shunt_rules"] = b64e(json.dumps(rules, separators=(",", ":")))


def ref_by(refs: list[dict], owner: str, role: str, family: str) -> dict:
    matches = [r for r in refs if (r["owner"], r["role"], r["family"]) == (owner, role, family)]
    if len(matches) != 1:
        raise AssertionError(f"expected one ref {(owner, role, family)}, got {matches}")
    return matches[0]


def issue_codes(out: dict) -> list[str]:
    return [i["code"] for i in out["data"].get("issues", [])]


class Fss4SnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        jq = os.environ.get("FSS4_TEST_JQ") or shutil.which("jq")
        if not jq:
            raise unittest.SkipTest("jq is required (install jq or set FSS4_TEST_JQ)")
        cls.jq_path = Path(jq).as_posix()
        sha = shutil.which("sha256sum")
        if not sha:
            raise unittest.SkipTest("sha256sum is required")
        cls.sha_path = Path(sha).as_posix()
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        cls._digest_cache = {}

    def compute_storage_digest(self, db: dict[str, str]) -> str:
        cache_key = json.dumps(db, sort_keys=True, ensure_ascii=False)
        cached = self._digest_cache.get(cache_key)
        if cached is not None:
            return cached
        with tempfile.TemporaryDirectory(prefix="fss4_dig_") as tmp:
            tmp_path = Path(tmp)
            env_helper = ReadonlyDbusEnv(tmp_path, db)
            collect_dir = tmp_path / "collect"
            env = os.environ.copy()
            env["PATH"] = to_shell_path(env_helper.bin_dir) + ":" + env.get("PATH", "")
            env["MOCK_DBUS_DB"] = str(env_helper.db_path)
            env["MOCK_DBUS_OPS"] = str(env_helper.ops_path)
            env["MOCK_DBUS_MUTATIONS"] = str(env_helper.mutations_path)
            env["MOCK_SPY_LOG"] = str(env_helper.spy_log)
            env["FSS4_JQ_BIN"] = self.jq_path
            env["FSS4_SHA_BIN"] = self.sha_path
            cmd = [
                "sh", "-c",
                '. "$1" && fss4_collect_kv "$2" "$FSS4_JQ_BIN" >/dev/null && fss4_sha256_stdin "$FSS4_SHA_BIN" < "$2/allkv.json"',
                "sh", to_posix_native(SNAPSHOT_SH), to_posix_native(collect_dir),
            ]
            proc = subprocess.run(cmd, input=b"", capture_output=True, env=env, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
            digest = proc.stdout.decode("ascii").strip()
            allkv_bytes = (collect_dir / "allkv.json").read_bytes()
            self.assertEqual(digest, hashlib.sha256(allkv_bytes).hexdigest(), "script digest differs from SHA-256 of allkv.json")
            ops = env_helper.read_ops()
            self.assertTrue(ops)
            self.assertTrue(all(o["op"] in ("get", "list") for o in ops))
            self._digest_cache[cache_key] = digest
            return digest

    def meta_for(
        self,
        db: dict[str, str],
        um=_UNSET,
        rev=_UNSET,
        sd=_UNSET,
        omit: tuple[str, ...] = (),
        epoch: dict | None = None,
    ) -> dict:
        ep = epoch or EPOCH_R12
        m = {
            "revision": ep["savedRevision"] if rev is _UNSET else rev,
            "storageDigest": self.compute_storage_digest(db) if sd is _UNSET else sd,
            "uidMap": r12_uid_map() if um is _UNSET else um,
        }
        for k in omit:
            m.pop(k, None)
        return m

    def run_snapshot(
        self,
        db: dict[str, str],
        schema: int = 2,
        metadata: dict | str | None = None,
        request: dict | None = None,
        stdin_raw: str | None = None,
        cli_args: list[str] | None = None,
        use_sourced_fn: bool = False,
        mutate_spec: dict | None = None,
        fail_list_prefix: str = "",
        sha256_bin_override: str | None = None,
        unset_metadata_env: bool = False,
    ) -> dict:
        with tempfile.TemporaryDirectory(prefix="fss4_test_") as tmp:
            tmp_path = Path(tmp)
            env_helper = ReadonlyDbusEnv(tmp_path, db)
            meta_file = tmp_path / "restricted" / "metadata-v1.json"
            if metadata is not None:
                meta_file.parent.mkdir(parents=True, exist_ok=True)
                content = metadata if isinstance(metadata, str) else json.dumps(metadata, ensure_ascii=False)
                meta_file.write_text(content, encoding="utf-8")
            meta_bytes_before = meta_file.read_bytes() if meta_file.exists() else None

            scratch = tmp_path / "scratch"
            scratch.mkdir()
            cache_dir = tmp_path / "cache_sentinel"
            cache_dir.mkdir()
            (cache_dir / "nodes_index.txt").write_text("sentinel-cache\n", encoding="utf-8")
            cache_before = (cache_dir / "nodes_index.txt").read_bytes()

            db_bytes_before = env_helper.db_path.read_bytes()
            env = os.environ.copy()
            env.pop("FSS4_METADATA_FILE", None)
            env.pop("FSS4_SHA256SUM_BIN", None)
            env["PATH"] = to_shell_path(env_helper.bin_dir) + ":" + env.get("PATH", "")
            env["MOCK_DBUS_DB"] = str(env_helper.db_path)
            env["MOCK_DBUS_OPS"] = str(env_helper.ops_path)
            env["MOCK_DBUS_MUTATIONS"] = str(env_helper.mutations_path)
            env["MOCK_SPY_LOG"] = str(env_helper.spy_log)
            env["MOCK_METADATA_FILE"] = str(meta_file)
            env["FSS4_METADATA_FILE"] = to_posix_native(meta_file)
            env["TMPDIR"] = to_posix_native(scratch)
            env["FSS4_JQ_BIN"] = self.jq_path
            env["LC_ALL"] = "C"
            if unset_metadata_env:
                env.pop("FSS4_METADATA_FILE", None)
            if sha256_bin_override is not None:
                env["FSS4_SHA256SUM_BIN"] = sha256_bin_override
            if mutate_spec is not None:
                env["MOCK_DBUS_MUTATE_SPEC"] = json.dumps(mutate_spec)
            if fail_list_prefix:
                env["MOCK_DBUS_FAIL_LIST_PREFIX"] = fail_list_prefix

            script_path = to_posix_native(SNAPSHOT_SH)
            if use_sourced_fn:
                shell = [self.busybox, "ash"] if self.busybox else ["sh"]
                cmd = shell + ["-c", '. "$1"; fss4_snapshot_read', "sh", script_path]
                proc_input = stdin_raw if stdin_raw is not None else json.dumps(request or make_request(schema), ensure_ascii=False)
            else:
                if self.busybox:
                    cmd = [self.busybox, "ash", script_path] + (cli_args if cli_args is not None else ["snapshot.read"])
                else:
                    cmd = ["sh", script_path] + (cli_args if cli_args is not None else ["snapshot.read"])
                if stdin_raw is not None:
                    proc_input = stdin_raw
                else:
                    proc_input = json.dumps(request or make_request(schema), ensure_ascii=False)

            proc = subprocess.run(cmd, input=proc_input.encode("utf-8"), capture_output=True, env=env, timeout=60)
            raw_stdout = proc.stdout.decode("utf-8", errors="replace")
            stderr = proc.stderr.decode("utf-8", errors="replace")
            self.assertEqual(proc.returncode, 0, f"snapshot exited {proc.returncode}: {stderr}\n{raw_stdout}")
            self.assertTrue(raw_stdout.strip(), f"empty stdout; stderr={stderr}")

            for marker in SECRET_MARKERS:
                self.assertNotIn(marker, raw_stdout, "credential/secret leaked into snapshot stdout")
            for secret in ("Plain-Password-XYZ", "SuperSecret"):
                self.assertNotIn(b64e(secret), raw_stdout, "base64 credential leaked into stdout")

            out = json.loads(raw_stdout)
            ops = env_helper.read_ops()
            db_unchanged = env_helper.db_path.read_bytes() == db_bytes_before
            spy_calls = env_helper.spy_log.read_text(encoding="utf-8") if env_helper.spy_log.exists() else ""
            scratch_left = list(scratch.iterdir())
            cache_after = (cache_dir / "nodes_index.txt").read_bytes()
            meta_unchanged = (meta_file.read_bytes() if meta_file.exists() else None) == meta_bytes_before
            meta_exists = meta_file.exists()
            mutations = env_helper.mutations_path.read_text(encoding="utf-8") if env_helper.mutations_path.exists() else ""

            self.assertFalse(spy_calls, f"cron/service/node-tool spy invoked: {spy_calls}")
            self.assertEqual(scratch_left, [], f"adapter leaked temp files: {scratch_left}")
            self.assertEqual(cache_before, cache_after, "cache sentinel changed")
            for op in ops:
                self.assertIn(op["op"], ("get", "list"), f"non-read dbus op recorded: {op}")
            self.assertEqual([o for o in ops if o["op"] in ("set", "remove")], [])

            if mutate_spec is not None and mutate_spec.get("expect_mutation", True):
                self.assertTrue(mutations, "fault injection did not trigger external mutation")
            elif mutate_spec is None:
                self.assertTrue(db_unchanged, "dbus database file changed during read")
            if not (mutate_spec is not None and mutate_spec.get("metaSet") is not None):
                self.assertTrue(meta_unchanged, "metadata fixture changed during read")

            return {"out": out, "raw": raw_stdout, "ops": ops, "db_unchanged": db_unchanged, "meta_exists": meta_exists}

    def assert_envelope(self, out: dict, kind: str = "response") -> dict:
        self.assertEqual(out.get("v"), 1, msg=json.dumps(out, ensure_ascii=False)[:3000])
        self.assertEqual(out.get("method"), "snapshot.read", msg=json.dumps(out, ensure_ascii=False)[:3000])
        self.assertEqual(out.get("kind"), kind, msg=json.dumps(out, ensure_ascii=False)[:3000])
        return out["data"]

    def test_r12_schema2_ready_exact_spec(self) -> None:
        db = r12_db(2)
        res = self.run_snapshot(db, 2, metadata=self.meta_for(db))
        out = res["out"]
        data = self.assert_envelope(out)
        self.assertEqual(set(data), {"state", "nodes", "refs", "epoch", "issues"})
        self.assertEqual(data["state"], "ready")
        self.assertEqual(data["issues"], [])
        self.assertEqual(data["refs"], EXPECTED_R12_REFS)
        self.assertEqual(data["epoch"], EPOCH_R12)
        self.assertEqual(len(data["epoch"]), 7)
        self.assertEqual([n["locator"] for n in data["nodes"]], [2, 8, 41])
        self.assertEqual([n["uid"] for n in data["nodes"]], ["A:u2", "A:u8", "A:u41"])
        self.assertEqual([n["source"] for n in data["nodes"]], ["A", "A", "A"])
        self.assertEqual([n["identity"] for n in data["nodes"]], ["u2", "u8", "u41"])
        self.assertEqual([n["type"] for n in data["nodes"]], [4, 3, 8])
        for n in data["nodes"]:
            self.assertEqual(set(n), {"uid", "source", "identity", "locator", "type", "state", "connectionDigest"})
            self.assertEqual(n["state"], "ready")
            self.assertRegex(n["connectionDigest"], r"^[0-9a-f]{64}$")
        for r in data["refs"]:
            self.assertEqual(set(r), {"owner", "role", "family", "active", "binding", "uid", "locator", "front", "frontUid"})
        self.assertTrue(all(op["op"] == "list" for op in res["ops"]))
        self.assertEqual(len([o for o in res["ops"] if o["op"] == "list"]), 18)
        self.assertTrue(res["db_unchanged"])

    def test_schema1_without_native_identity_pending_even_with_uidmap(self) -> None:
        for um in (r12_uid_map(), [{"locator": e["locator"], "uid": e["uid"], "source": "A"} for e in r12_uid_map()]):
            with self.subTest(um=um):
                db = r12_db(1, with_native_identity=False)
                res = self.run_snapshot(db, 1, metadata=self.meta_for(db, um=um), request=make_request(1))
                data = self.assert_envelope(res["out"])
                self.assertEqual(data["state"], "needs_review")
                self.assertNotEqual(data["state"], "ready")
                self.assertIn("MISSING_IDENTITY", issue_codes(res["out"]))
                for n in data["nodes"]:
                    self.assertIsNone(n["uid"])
                    self.assertEqual(n["state"], "pending")
                    self.assertIsNone(n["identity"])
                self.assertEqual([n["locator"] for n in data["nodes"]], [2, 8, 41])
                expected_fixed = [
                    ref_by(data["refs"], "sys", "system", "both"),
                    ref_by(data["refs"], "def", "fallback", "both"),
                    ref_by(data["refs"], "bk", "backup", "both"),
                    ref_by(data["refs"], "video", "service", "4"),
                    ref_by(data["refs"], "video", "service", "6"),
                ]
                self.assertEqual([r["locator"] for r in expected_fixed], [2, 2, 8, 2, 41])
                for r in expected_fixed:
                    self.assertEqual(r["binding"], "fixed")
                    self.assertIsNone(r["uid"])
                self.assertTrue(res["db_unchanged"])
                self.assertFalse(any(k.startswith("ssconf_basic__identity_") for k in db))

    def test_schema1_with_verifiable_native_identity_ready(self) -> None:
        db = r12_db(1, with_native_identity=True)
        res = self.run_snapshot(db, 1, metadata=self.meta_for(db), request=make_request(1))
        data = self.assert_envelope(res["out"])
        self.assertEqual(data["state"], "ready")
        self.assertEqual(data["issues"], [])
        self.assertEqual(data["refs"], EXPECTED_R12_REFS)
        self.assertEqual([n["locator"] for n in data["nodes"]], [2, 8, 41])
        self.assertEqual([n["uid"] for n in data["nodes"]], ["A:u2", "A:u8", "A:u41"])
        self.assertTrue(all(n["identity"] for n in data["nodes"]))

        db_explicit1 = dict(db)
        db_explicit1["fss_data_schema"] = "1"
        res2 = self.run_snapshot(db_explicit1, 1, metadata=self.meta_for(db_explicit1), request=make_request(1))
        self.assertEqual(res2["out"]["data"]["state"], "ready")

    def test_unregistered_nodes_pending_no_uid_invention(self) -> None:
        # Empty uidMap with otherwise valid metadata gives UID_UNREGISTERED and pending nodes.
        for schema in (1, 2):
            with self.subTest(schema=schema):
                db = r12_db(schema, with_native_identity=(schema == 1))
                res = self.run_snapshot(db, schema, metadata=self.meta_for(db, um=[]), request=make_request(schema))
                data = self.assert_envelope(res["out"])
                self.assertEqual(data["state"], "needs_review")
                self.assertIn("UID_UNREGISTERED", issue_codes(res["out"]))
                self.assertNotIn("A:u2", res["raw"])
                for n in data["nodes"]:
                    self.assertIsNone(n["uid"])
                    self.assertEqual(n["state"], "pending")
                sys_ref = ref_by(data["refs"], "sys", "system", "both")
                self.assertEqual(sys_ref["binding"], "fixed")
                self.assertEqual(sys_ref["locator"], 2)
                self.assertIsNone(sys_ref["uid"])
                rtc = ref_by(data["refs"], "rtc", "webrtc", "4")
                self.assertEqual(rtc["binding"], "follow")
                self.assertIsNone(rtc["uid"])

        # Schema 2 record missing native _identity stays pending and never gets backfilled identity or uid.
        db2 = r12_db(2)
        doc8 = decode_node_b64(db2, 8)
        del doc8["_identity"]
        set_node_b64(db2, 8, doc8)
        res3 = self.run_snapshot(db2, 2, metadata=self.meta_for(db2))
        data3 = self.assert_envelope(res3["out"])
        self.assertEqual(data3["state"], "needs_review")
        n8 = [n for n in data3["nodes"] if n["locator"] == 8][0]
        self.assertIsNone(n8["identity"])
        self.assertIsNone(n8["uid"])
        self.assertEqual(n8["state"], "pending")
        self.assertIn("MISSING_IDENTITY", issue_codes(res3["out"]))
        self.assertTrue(res3["db_unchanged"])

    def test_explicit_order_and_numeric_order_preserved(self) -> None:
        db2 = r12_db(2)
        db2["fss_node_order"] = "41,2,8"
        data2 = self.assert_envelope(self.run_snapshot(db2, 2, metadata=self.meta_for(db2))["out"])
        self.assertEqual(data2["state"], "ready")
        self.assertEqual([n["locator"] for n in data2["nodes"]], [41, 2, 8])

        db1 = r12_db(1, with_native_identity=True)
        data1 = self.assert_envelope(self.run_snapshot(db1, 1, metadata=self.meta_for(db1), request=make_request(1))["out"])
        self.assertEqual(data1["state"], "ready")
        self.assertEqual([n["locator"] for n in data1["nodes"]], [2, 8, 41])

    def test_rename_reorder_and_renumber_keep_registered_uid(self) -> None:
        db = r12_db(2)
        doc8 = decode_node_b64(db, 8)
        doc8["name"] = "Renamed-Alias-Only"
        set_node_b64(db, 8, doc8)
        db["fss_node_order"] = "41,8,2"
        first = self.assert_envelope(self.run_snapshot(db, 2, metadata=self.meta_for(db))["out"])
        self.assertEqual(first["state"], "ready")
        self.assertEqual([n["locator"] for n in first["nodes"]], [41, 8, 2])
        n8 = [n for n in first["nodes"] if n["locator"] == 8][0]
        self.assertEqual(n8["uid"], "A:u8")
        n8_orig = [n for n in self.assert_envelope(self.run_snapshot(r12_db(2), 2, metadata=self.meta_for(r12_db(2)))["out"])["nodes"] if n["locator"] == 8][0]
        self.assertEqual(n8["connectionDigest"], n8_orig["connectionDigest"])

        db["fss_node_9"] = db.pop("fss_node_8")
        doc9 = decode_node_b64(db, 9)
        doc9["_id"] = "9"
        set_node_b64(db, 9, doc9)
        db["fss_node_order"] = "2,9,41"
        db["fss_node_failover_backup"] = "9"
        db["fss_node_failover_identity"] = "u8"
        third = self.assert_envelope(self.run_snapshot(db, 2, metadata=self.meta_for(db))["out"])
        self.assertEqual(third["state"], "ready")
        self.assertEqual([n["locator"] for n in third["nodes"]], [2, 9, 41])
        self.assertEqual([n["uid"] for n in third["nodes"]], ["A:u2", "A:u8", "A:u41"])

    def test_missing_empty_corrupt_nodes_form_issues_without_repair(self) -> None:
        cases = []
        db_missing = r12_db(2)
        del db_missing["fss_node_8"]
        cases.append((db_missing, "MISSING_NODE", "missing"))
        db_empty = r12_db(2)
        db_empty["fss_node_8"] = ""
        cases.append((db_empty, "EMPTY_NODE", ""))
        db_b64 = r12_db(2)
        db_b64["fss_node_8"] = "!!!not-valid-base64!!!"
        cases.append((db_b64, "CORRUPT_BASE64", "invalid_base64"))
        db_json = r12_db(2)
        db_json["fss_node_8"] = b64e("not a json object")
        cases.append((db_json, "CORRUPT_JSON", "invalid_json"))

        for db, code, observed in cases:
            with self.subTest(code=code):
                res = self.run_snapshot(db, 2, metadata=self.meta_for(db))
                data = self.assert_envelope(res["out"])
                self.assertEqual(data["state"], "invalid")
                self.assertIn(code, issue_codes(res["out"]))
                issue = [i for i in data["issues"] if i["code"] == code][0]
                self.assertEqual(issue["observed"], observed)
                self.assertEqual(issue["writes"], 0)
                self.assertTrue(res["db_unchanged"])
                n8 = [n for n in data["nodes"] if n["locator"] == 8][0]
                self.assertEqual(n8["state"], "invalid")
                self.assertIsNone(n8["uid"])

        db1_missing = r12_db(1)
        del db1_missing["ssconf_basic_name_8"]
        db1_missing["ssconf_basic_server_8"] = "partial.example.invalid"
        r1m = self.run_snapshot(db1_missing, 1, metadata=self.meta_for(db1_missing), request=make_request(1))
        self.assertEqual(r1m["out"]["data"]["state"], "needs_review")
        m_iss = [i for i in r1m["out"]["data"]["issues"] if i["code"] == "MISSING_NODE_FIELD" and i["path"].endswith(".name")]
        self.assertEqual(len(m_iss), 1)
        self.assertEqual(m_iss[0]["observed"], "missing")

        db1_empty = r12_db(1)
        db1_empty["ssconf_basic_name_8"] = ""
        r1e = self.run_snapshot(db1_empty, 1, metadata=self.meta_for(db1_empty), request=make_request(1))
        e_iss = [i for i in r1e["out"]["data"]["issues"] if i["code"] == "EMPTY_NODE_FIELD" and i["path"].endswith(".name")]
        self.assertEqual(len(e_iss), 1)
        self.assertEqual(e_iss[0]["observed"], "")

    def test_duplicate_order_invalid_tokens_orphans_and_unknown_schema(self) -> None:
        db_dup = r12_db(2)
        db_dup["fss_node_order"] = "2,8,2,41"
        r_dup = self.run_snapshot(db_dup, 2, metadata=self.meta_for(db_dup))
        d_dup = self.assert_envelope(r_dup["out"])
        self.assertEqual(d_dup["state"], "invalid")
        self.assertIn("DUPLICATE_ORDER", issue_codes(r_dup["out"]))
        self.assertEqual([n["locator"] for n in d_dup["nodes"]], [2, 8, 2, 41])
        self.assertTrue(r_dup["db_unchanged"])

        for order in ("2,,41", "2,8,", "2,abc,41", "2,0,41"):
            with self.subTest(order=order):
                db_t = r12_db(2)
                db_t["fss_node_order"] = order
                r_t = self.run_snapshot(db_t, 2, metadata=self.meta_for(db_t))
                self.assertEqual(r_t["out"]["data"]["state"], "invalid")
                self.assertIn("INVALID_ORDER_ENTRY", issue_codes(r_t["out"]))
                self.assertTrue(r_t["db_unchanged"])

        db_orphan = r12_db(2)
        db_orphan["fss_node_99"] = b64e(json.dumps(sample_node(99, "u99", 4)))
        r_orph = self.run_snapshot(db_orphan, 2, metadata=self.meta_for(db_orphan))
        self.assertEqual(r_orph["out"]["data"]["state"], "needs_review")
        self.assertIn("ORPHAN_NODE", issue_codes(r_orph["out"]))
        self.assertEqual([n["locator"] for n in r_orph["out"]["data"]["nodes"]], [2, 8, 41])

        db_no_order = r12_db(2)
        del db_no_order["fss_node_order"]
        r_no = self.run_snapshot(db_no_order, 2, metadata=self.meta_for(db_no_order))
        self.assertEqual(r_no["out"]["data"]["state"], "needs_review")
        self.assertIn("ORDER_MISSING", issue_codes(r_no["out"]))
        self.assertIn("ORPHAN_NODE", issue_codes(r_no["out"]))

        db_schema = r12_db(2)
        db_schema["fss_data_schema"] = "3"
        r_s = self.run_snapshot(db_schema, 2, metadata=self.meta_for(db_schema))
        d_s = self.assert_envelope(r_s["out"])
        self.assertEqual(d_s["state"], "invalid")
        self.assertEqual(d_s["nodes"], [])
        self.assertEqual(d_s["refs"], [])
        self.assertIn("UNKNOWN_SCHEMA", issue_codes(r_s["out"]))

    def test_empty_states_and_zero_node_dangling_or_bad_rules(self) -> None:
        for db, schema in (
            ({}, 1),
            ({"fss_data_schema": "1"}, 1),
            ({"fss_data_schema": "2"}, 2),
            ({"fss_data_schema": "2", "fss_node_order": ""}, 2),
        ):
            with self.subTest(db=db):
                r = self.run_snapshot(db, schema, metadata=None, request=make_request(schema))
                data = self.assert_envelope(r["out"])
                self.assertEqual(data["state"], "empty")
                self.assertEqual(data["nodes"], [])
                self.assertEqual(data["refs"], [])
                self.assertEqual(data["issues"], [])
                self.assertEqual(data["epoch"], EPOCH_R12)

        # Zero nodes but dangling system target must NOT report empty.
        db_d1 = {"ssconf_basic_node": "7"}
        r_d1 = self.run_snapshot(db_d1, 1, metadata=self.meta_for(db_d1, um=[]), request=make_request(1))
        d_d1 = self.assert_envelope(r_d1["out"])
        self.assertNotEqual(d_d1["state"], "empty")
        self.assertEqual(d_d1["state"], "needs_review")
        self.assertIn("REFERENCE_DANGLING", issue_codes(r_d1["out"]))
        self.assertEqual(ref_by(d_d1["refs"], "sys", "system", "both")["locator"], 7)

        db_d2 = {"fss_data_schema": "2", "fss_node_order": "", "fss_node_current": "41"}
        r_d2 = self.run_snapshot(db_d2, 2, metadata=self.meta_for(db_d2, um=[]), request=make_request(2))
        self.assertEqual(r_d2["out"]["data"]["state"], "needs_review")
        self.assertIn("REFERENCE_DANGLING", issue_codes(r_d2["out"]))

        # Zero nodes with corrupt rules must report CORRUPT_RULES.
        db_cr = {"fss_data_schema": "2", "ss_basic_shunt_rules": "%%%not-base64%%%"}
        r_cr = self.run_snapshot(db_cr, 2, metadata=self.meta_for(db_cr, um=[]), request=make_request(2))
        self.assertNotEqual(r_cr["out"]["data"]["state"], "empty")
        self.assertIn("CORRUPT_RULES", issue_codes(r_cr["out"]))

        # Zero nodes with a valid rule targeting missing node 77 must list dangling ref.
        db_r = {"ss_basic_shunt_rules": b64e(json.dumps([{"id": "svc", "target_node_id": "77", "ipv6_mode": "inherit"}]))}
        r_r = self.run_snapshot(db_r, 1, metadata=self.meta_for(db_r, um=[]), request=make_request(1))
        d_r = self.assert_envelope(r_r["out"])
        self.assertEqual(d_r["state"], "needs_review")
        self.assertIn("REFERENCE_DANGLING", issue_codes(r_r["out"]))
        self.assertEqual(ref_by(d_r["refs"], "svc", "service", "4")["locator"], 77)

    def test_fixed_follow_and_front_states_not_mixed(self) -> None:
        for raw, expected_front, expected_fuid in (
            (None, "inherit", None),
            ("", "inherit", None),
            ("NONE", "none", None),
            ("none", "none", None),
            ("8", "fixed", "A:u8"),
        ):
            with self.subTest(dialer=raw):
                db = r12_db(2)
                if raw is not None:
                    db["ss_basic_shunt_default_dialer_node"] = raw
                data = self.assert_envelope(self.run_snapshot(db, 2, metadata=self.meta_for(db))["out"])
                self.assertEqual(data["state"], "ready")
                d = ref_by(data["refs"], "def", "fallback", "both")
                self.assertEqual((d["binding"], d["uid"], d["locator"]), ("fixed", "A:u2", 2))
                self.assertEqual(d["front"], expected_front)
                self.assertEqual(d["frontUid"], expected_fuid)

        db_follow = r12_db(2)
        db_follow["ss_basic_shunt_default_node"] = "FOLLOW"
        r_f = self.run_snapshot(db_follow, 2, metadata=self.meta_for(db_follow))
        d_f = self.assert_envelope(r_f["out"])
        self.assertEqual(d_f["state"], "ready")
        d = ref_by(d_f["refs"], "def", "fallback", "both")
        self.assertEqual((d["binding"], d["uid"], d["locator"]), ("follow", None, None))
        self.assertEqual(ref_by(d_f["refs"], "sys", "system", "both")["binding"], "fixed")

        db_legacy = r12_db(2)
        db_legacy["ss_basic_shunt_default_node"] = ""
        db_legacy["ss_basic_shunt_default_node_identity"] = ""
        r_l = self.run_snapshot(db_legacy, 2, metadata=self.meta_for(db_legacy))
        d_l = self.assert_envelope(r_l["out"])
        self.assertEqual(d_l["state"], "needs_review")
        dl = ref_by(d_l["refs"], "def", "fallback", "both")
        self.assertEqual(dl["binding"], "legacy")
        self.assertIsNone(dl["uid"])
        self.assertIsNone(dl["locator"])

        db_bk = r12_db(2)
        del db_bk["fss_node_failover_backup"]
        r_bk = self.run_snapshot(db_bk, 2, metadata=self.meta_for(db_bk))
        d_bk = self.assert_envelope(r_bk["out"])
        self.assertEqual(d_bk["state"], "ready")
        bk = ref_by(d_bk["refs"], "bk", "backup", "both")
        self.assertEqual((bk["binding"], bk["uid"], bk["locator"]), ("none", None, None))

    def test_webrtc_active_fixed_missing_and_disabled_retained(self) -> None:
        db_fixed = r12_db(2)
        db_fixed["ss_basic_block_webrtc_node"] = "8"
        db_fixed["ss_basic_block_webrtc_node_identity"] = "u8"
        d = self.assert_envelope(self.run_snapshot(db_fixed, 2, metadata=self.meta_for(db_fixed))["out"])
        rtc = ref_by(d["refs"], "rtc", "webrtc", "4")
        self.assertEqual((rtc["binding"], rtc["uid"], rtc["locator"], rtc["active"]), ("fixed", "A:u8", 8, True))
        self.assertFalse(any(r["owner"] == "rtc" and r["family"] == "6" for r in d["refs"]))

        db_miss = r12_db(2)
        db_miss["fss_node_order"] = "2,8"
        del db_miss["fss_node_41"]
        db_miss["ss_basic_block_webrtc_node"] = "41"
        r_m = self.run_snapshot(db_miss, 2, metadata=self.meta_for(db_miss))
        d_m = self.assert_envelope(r_m["out"])
        self.assertEqual(d_m["state"], "needs_review")
        self.assertIn("REFERENCE_DANGLING", issue_codes(r_m["out"]))
        rtc_m = ref_by(d_m["refs"], "rtc", "webrtc", "4")
        self.assertEqual((rtc_m["binding"], rtc_m["locator"], rtc_m["uid"], rtc_m["active"]), ("fixed", 41, None, True))

        for switch, action in (("0", "proxy"), ("1", "reject")):
            db_off = r12_db(2)
            db_off["ss_basic_block_webrtc"] = switch
            db_off["ss_basic_block_webrtc_action"] = action
            db_off["ss_basic_block_webrtc_node"] = "8"
            d_off = self.assert_envelope(self.run_snapshot(db_off, 2, metadata=self.meta_for(db_off))["out"])
            rtc_off = ref_by(d_off["refs"], "rtc", "webrtc", "4")
            self.assertFalse(rtc_off["active"])
            self.assertEqual((rtc_off["binding"], rtc_off["locator"], rtc_off["uid"]), ("fixed", 8, "A:u8"))

    def test_shunt_rule_ipv6_modes_and_direct_reject(self) -> None:
        for mode, exp_binding in (("inherit", "inherit"), ("reject", "reject"), ("direct", "direct")):
            with self.subTest(ipv6_mode=mode):
                db = r12_db(2)
                rules = r12_rules()
                rules[0]["ipv6_mode"] = mode
                set_rules(db, rules)
                d = self.assert_envelope(self.run_snapshot(db, 2, metadata=self.meta_for(db))["out"])
                v6 = ref_by(d["refs"], "video", "service", "6")
                self.assertEqual(v6["binding"], exp_binding)
                self.assertIsNone(v6["uid"])
                self.assertIsNone(v6["locator"])
                self.assertEqual(ref_by(d["refs"], "video", "service", "4")["uid"], "A:u2")

        db_dis = r12_db(2)
        rules = r12_rules()
        rules[0]["enabled"] = "0"
        rules[0]["target_node_id"] = "DIRECT"
        rules[0]["dialer_node_id"] = "NONE"
        set_rules(db_dis, rules)
        d_dis = self.assert_envelope(self.run_snapshot(db_dis, 2, metadata=self.meta_for(db_dis))["out"])
        self.assertEqual(d_dis["state"], "ready")
        v4_dis = ref_by(d_dis["refs"], "video", "service", "4")
        self.assertEqual(v4_dis["binding"], "direct")
        self.assertFalse(v4_dis["active"])
        self.assertIsNone(v4_dis["uid"])
        self.assertEqual(v4_dis["front"], "none")
        self.assertIsNone(v4_dis["frontUid"])

        db_rej = r12_db(2)
        db_rej["ss_basic_shunt_default_node"] = "REJECT"
        d_rej = self.assert_envelope(self.run_snapshot(db_rej, 2, metadata=self.meta_for(db_rej))["out"])
        self.assertEqual(ref_by(d_rej["refs"], "def", "fallback", "both")["binding"], "reject")

        db_miss_m = r12_db(2)
        r0 = r12_rules()[0]
        del r0["ipv6_mode"]
        set_rules(db_miss_m, [r0])
        self.assertEqual(ref_by(self.assert_envelope(self.run_snapshot(db_miss_m, 2, metadata=self.meta_for(db_miss_m))["out"])["refs"], "video", "service", "6")["binding"], "inherit")
        db_empty_m = r12_db(2)
        r1 = r12_rules()[0]
        r1["ipv6_mode"] = ""
        set_rules(db_empty_m, [r1])
        r_em = self.run_snapshot(db_empty_m, 2, metadata=self.meta_for(db_empty_m))
        self.assertIn("INVALID_IPV6_MODE", issue_codes(r_em["out"]))
        self.assertEqual(r_em["out"]["data"]["state"], "needs_review")

    def test_identity_source_mismatch_and_duplicate_identity_no_takeover(self) -> None:
        um = r12_uid_map()
        um[1] = {"locator": 8, "uid": "B:u8", "source": "B", "identity": "u8"}
        r_src = self.run_snapshot(r12_db(2), 2, metadata=self.meta_for(r12_db(2), um=um))
        d_src = self.assert_envelope(r_src["out"])
        self.assertEqual(d_src["state"], "needs_review")
        self.assertIn("SOURCE_MISMATCH", issue_codes(r_src["out"]))
        self.assertIsNone([n for n in d_src["nodes"] if n["locator"] == 8][0]["uid"])
        self.assertIsNone(ref_by(d_src["refs"], "bk", "backup", "both")["uid"])
        self.assertEqual(ref_by(d_src["refs"], "bk", "backup", "both")["binding"], "fixed")

        db_rep = r12_db(2)
        doc2 = decode_node_b64(db_rep, 2)
        doc2["_identity"] = "u2-replacement"
        set_node_b64(db_rep, 2, doc2)
        r_rep = self.run_snapshot(db_rep, 2, metadata=self.meta_for(db_rep))
        d_rep = self.assert_envelope(r_rep["out"])
        self.assertEqual(d_rep["state"], "needs_review")
        self.assertIn("IDENTITY_MISMATCH", issue_codes(r_rep["out"]))
        sys_ref = ref_by(d_rep["refs"], "sys", "system", "both")
        self.assertEqual((sys_ref["binding"], sys_ref["uid"]), ("fixed", None))
        self.assertIsNone(ref_by(d_rep["refs"], "def", "fallback", "both")["uid"])

        db_amb = r12_db(2)
        doc8 = decode_node_b64(db_amb, 8)
        doc8["_identity"] = "u2"
        set_node_b64(db_amb, 8, doc8)
        um_amb = r12_uid_map()
        um_amb[1]["identity"] = "u2"
        r_amb = self.run_snapshot(db_amb, 2, metadata=self.meta_for(db_amb, um=um_amb))
        d_amb = self.assert_envelope(r_amb["out"])
        self.assertEqual(d_amb["state"], "needs_review")
        self.assertIn("AMBIGUOUS_IDENTITY", issue_codes(r_amb["out"]))
        self.assertIsNone(ref_by(d_amb["refs"], "sys", "system", "both")["uid"])
        self.assertIsNone(ref_by(d_amb["refs"], "bk", "backup", "both")["uid"])

        db_name = r12_db(2)
        d2 = decode_node_b64(db_name, 2)
        d8 = decode_node_b64(db_name, 8)
        d2["name"] = d8["name"] = "Identical-Display-Name"
        d8["_profile_id"] = "B"
        d8["_source_scope"] = "profile_B"
        set_node_b64(db_name, 2, d2)
        set_node_b64(db_name, 8, d8)
        um_name = r12_uid_map()
        um_name[1] = {"locator": 8, "uid": "B:u8", "source": "B", "identity": "u8"}
        d_nm = self.assert_envelope(self.run_snapshot(db_name, 2, metadata=self.meta_for(db_name, um=um_name))["out"])
        self.assertEqual(d_nm["state"], "ready")
        self.assertEqual(ref_by(d_nm["refs"], "sys", "system", "both")["uid"], "A:u2")
        self.assertEqual(ref_by(d_nm["refs"], "bk", "backup", "both")["uid"], "B:u8")

    def test_uidmap_duplicate_locator_and_duplicate_uid(self) -> None:
        # Duplicate locator entries in uidMap.
        um_dup_loc = r12_uid_map() + [{"locator": 2, "uid": "A:other2", "source": "A", "identity": "u2"}]
        r1 = self.run_snapshot(r12_db(2), 2, metadata=self.meta_for(r12_db(2), um=um_dup_loc))
        d1 = self.assert_envelope(r1["out"])
        self.assertEqual(d1["state"], "needs_review")
        self.assertIn("UIDMAP_DUPLICATE_LOCATOR", issue_codes(r1["out"]))
        n2 = [n for n in d1["nodes"] if n["locator"] == 2][0]
        self.assertIsNone(n2["uid"])
        self.assertEqual(n2["state"], "pending")
        self.assertIsNone(ref_by(d1["refs"], "sys", "system", "both")["uid"])

        # Same uid mapped to multiple locators must leave all involved nodes and refs without that uid.
        um_dup_uid = r12_uid_map()
        um_dup_uid[0]["uid"] = "A:shared"
        um_dup_uid[1]["uid"] = "A:shared"
        r2 = self.run_snapshot(r12_db(2), 2, metadata=self.meta_for(r12_db(2), um=um_dup_uid))
        d2 = self.assert_envelope(r2["out"])
        self.assertEqual(d2["state"], "needs_review")
        self.assertIn("UIDMAP_DUPLICATE_UID", issue_codes(r2["out"]))
        for n in d2["nodes"]:
            if n["locator"] in (2, 8):
                self.assertIsNone(n["uid"])
                self.assertEqual(n["state"], "pending")
        self.assertEqual([n for n in d2["nodes"] if n["locator"] == 41][0]["uid"], "A:u41")
        self.assertIsNone(ref_by(d2["refs"], "sys", "system", "both")["uid"])
        self.assertIsNone(ref_by(d2["refs"], "bk", "backup", "both")["uid"])
        ready_uids = [n["uid"] for n in d2["nodes"] if n["state"] == "ready"]
        self.assertEqual(len(ready_uids), len(set(ready_uids)))

        # Object shorthand uidMap with duplicate uid values is also caught.
        um_short = {"2": "A:dup", "8": "A:dup", "41": "A:u41"}
        r3 = self.run_snapshot(r12_db(2), 2, metadata=self.meta_for(r12_db(2), um=um_short))
        self.assertIn("UIDMAP_DUPLICATE_UID", issue_codes(r3["out"]))
        self.assertEqual([n["uid"] for n in r3["out"]["data"]["nodes"]], [None, None, "A:u41"])

    def test_metadata_revision_and_storage_digest_required(self) -> None:
        db = r12_db(2)

        # Missing metadata file on non-empty storage: METADATA_MISSING and needs_review.
        r_absent = self.run_snapshot(db, 2, metadata=None)
        self.assertEqual(r_absent["out"]["data"]["state"], "needs_review")
        self.assertIn("METADATA_MISSING", issue_codes(r_absent["out"]))
        self.assertFalse(r_absent["meta_exists"])

        # Wrong revision (numeric mismatch, string mismatch not needed: string numeric accepted and compared).
        r_rev_bad = self.run_snapshot(db, 2, metadata=self.meta_for(db, rev=13))
        self.assertEqual(r_rev_bad["out"]["data"]["state"], "needs_review")
        self.assertIn("METADATA_REVISION_MISMATCH", issue_codes(r_rev_bad["out"]))
        self.assertTrue(all(n["state"] == "pending" and n["uid"] is None for n in r_rev_bad["out"]["data"]["nodes"]))
        self.assertIsNone(ref_by(r_rev_bad["out"]["data"]["refs"], "sys", "system", "both")["uid"])

        # Missing key, explicit null, and wrong-type revision all get METADATA_REVISION_MISSING.
        for m in (self.meta_for(db, omit=("revision",)), self.meta_for(db, rev=None), self.meta_for(db, rev="abc")):
            r = self.run_snapshot(db, 2, metadata=m)
            self.assertEqual(r["out"]["data"]["state"], "needs_review")
            self.assertIn("METADATA_REVISION_MISSING", issue_codes(r["out"]))

        # Wrong, missing, null, and empty storageDigest.
        r_sd_bad = self.run_snapshot(db, 2, metadata=self.meta_for(db, sd="0" * 64))
        self.assertEqual(r_sd_bad["out"]["data"]["state"], "needs_review")
        self.assertIn("METADATA_STORAGE_DIGEST_MISMATCH", issue_codes(r_sd_bad["out"]))
        self.assertTrue(all(n["uid"] is None and n["state"] == "pending" for n in r_sd_bad["out"]["data"]["nodes"]))

        for m in (self.meta_for(db, omit=("storageDigest",)), self.meta_for(db, sd=None), self.meta_for(db, sd="")):
            r = self.run_snapshot(db, 2, metadata=m)
            self.assertEqual(r["out"]["data"]["state"], "needs_review")
            self.assertIn("METADATA_STORAGE_DIGEST_MISSING", issue_codes(r["out"]))

        # Explicit null revisionDigest fields do not become CONFLICT: response envelope with needs_review.
        self.assertEqual(r_sd_bad["out"]["kind"], "response")

        # Optional sha256: prefix on storageDigest is accepted.
        r_pref = self.run_snapshot(db, 2, metadata=self.meta_for(db, sd="sha256:" + self.compute_storage_digest(db)))
        self.assertEqual(r_pref["out"]["data"]["state"], "ready")

        # fss4_saved_revision is NOT substituted for metadata revision/storageDigest checks:
        # pre-existing fss4_saved_revision=999 with matching metadata passes ready, and with mismatched metadata fails on metadata codes.
        db_opt = dict(db)
        db_opt["fss4_saved_revision"] = "999"
        r_opt_ok = self.run_snapshot(db_opt, 2, metadata=self.meta_for(db_opt))
        self.assertEqual(r_opt_ok["out"]["data"]["state"], "ready")
        m_stale = self.meta_for(db)
        r_stale_meta = self.run_snapshot(db_opt, 2, metadata=m_stale)
        self.assertEqual(r_stale_meta["out"]["kind"], "response")
        self.assertEqual(r_stale_meta["out"]["data"]["state"], "needs_review")
        self.assertIn("METADATA_STORAGE_DIGEST_MISMATCH", issue_codes(r_stale_meta["out"]))

    def test_metadata_change_mid_read_returns_conflict(self) -> None:
        db = r12_db(2)
        meta = self.meta_for(db)
        meta2 = dict(meta)
        meta2["revision"] = 99
        res = self.run_snapshot(
            db, 2, metadata=meta,
            mutate_spec={"on_list_call": 10, "set": {}, "metaSet": json.dumps(meta2)},
        )
        self.assertEqual(res["out"]["kind"], "error")
        self.assertEqual(res["out"]["data"]["code"], "CONFLICT")
        self.assertEqual(res["out"]["data"]["writes"], 0)

    def test_connection_digest_change_requires_review(self) -> None:
        db0 = r12_db(2)
        base = self.assert_envelope(self.run_snapshot(db0, 2, metadata=self.meta_for(db0))["out"])
        um = r12_uid_map()
        for entry, node in zip(um, base["nodes"]):
            entry["connectionDigest"] = node["connectionDigest"]
        db_for_um = r12_db(2)
        r_ok = self.run_snapshot(db_for_um, 2, metadata=self.meta_for(db_for_um, um=um))
        self.assertEqual(r_ok["out"]["data"]["state"], "ready")

        db_change = r12_db(2)
        doc2 = decode_node_b64(db_change, 2)
        doc2["port"] = "8443"
        set_node_b64(db_change, 2, doc2)
        # Metadata uidMap has connectionDigest from old DB, metadata storageDigest matches NEW DB so meta is current but conn changed.
        r_ch = self.run_snapshot(db_change, 2, metadata=self.meta_for(db_change, um=um))
        d_ch = self.assert_envelope(r_ch["out"])
        self.assertEqual(d_ch["state"], "needs_review")
        self.assertIn("CONNECTION_CHANGED", issue_codes(r_ch["out"]))
        self.assertEqual([n for n in d_ch["nodes"] if n["locator"] == 2][0]["state"], "pending")
        self.assertIsNone(ref_by(d_ch["refs"], "sys", "system", "both")["uid"])

        db_alias = r12_db(2)
        doc2a = decode_node_b64(db_alias, 2)
        doc2a["name"] = "Only-Alias-Changed"
        set_node_b64(db_alias, 2, doc2a)
        r_al = self.run_snapshot(db_alias, 2, metadata=self.meta_for(db_alias, um=um))
        self.assertEqual(r_al["out"]["data"]["state"], "ready")

    def test_connection_digest_consistent_across_schema1_and_schema2(self) -> None:
        ss_node = sample_node(5, "u5", 0)
        db2 = r12_db(2)
        set_node_b64(db2, 5, ss_node)
        db2.update({"fss_node_order": "2,8,41,5", "fss_node_next_id": "43"})
        um = [
            {"locator": 2, "uid": "A:u2", "source": "A", "identity": "u2"},
            {"locator": 8, "uid": "A:u8", "source": "A", "identity": "u8"},
            {"locator": 41, "uid": "A:u41", "source": "A", "identity": "u41"},
            {"locator": 5, "uid": "A:u5", "source": "A", "identity": "u5"},
        ]
        r2 = self.run_snapshot(db2, 2, metadata=self.meta_for(db2, um=um))
        d2 = self.assert_envelope(r2["out"])
        self.assertEqual(d2["state"], "ready")
        dig2 = {n["locator"]: n["connectionDigest"] for n in d2["nodes"]}

        db1 = r12_db(1, with_native_identity=True)
        for k, v in db_from_logical_nodes([ss_node], 1, with_native_identity=True).items():
            db1[k] = v
        r1 = self.run_snapshot(db1, 1, metadata=self.meta_for(db1, um=um), request=make_request(1))
        d1 = self.assert_envelope(r1["out"])
        self.assertEqual(d1["state"], "ready")
        dig1 = {n["locator"]: n["connectionDigest"] for n in d1["nodes"]}
        self.assertEqual(dig1, dig2, "same logical connection must have identical connectionDigest across schema 1 and 2")

        # Schema 2 encoded b64 password on subscribe node normalizes to same plain password too.
        db2_enc = dict(db2)
        doc5 = decode_node_b64(db2_enc, 5)
        doc5["_b64_mode"] = "b64"
        doc5["password"] = b64e(doc5["password"])
        set_node_b64(db2_enc, 5, doc5)
        d2_enc = self.assert_envelope(self.run_snapshot(db2_enc, 2, metadata=self.meta_for(db2_enc, um=um))["out"])
        self.assertEqual({n["locator"]: n["connectionDigest"] for n in d2_enc["nodes"]}, dig2)

        # Changing base64 password in legacy changes digest and still matches changed schema 2 digest.
        ss_newpass = dict(ss_node)
        ss_newpass["password"] = "Plain-Password-CHANGED-999"
        mdb2 = dict(db2)
        set_node_b64(mdb2, 5, ss_newpass)
        mdb1 = dict(db1)
        for k, v in db_from_logical_nodes([ss_newpass], 1, with_native_identity=True).items():
            mdb1[k] = v
        mdig2 = {n["locator"]: n["connectionDigest"] for n in self.assert_envelope(self.run_snapshot(mdb2, 2, metadata=self.meta_for(mdb2, um=um))["out"])["nodes"]}
        mdig1 = {n["locator"]: n["connectionDigest"] for n in self.assert_envelope(self.run_snapshot(mdb1, 1, metadata=self.meta_for(mdb1, um=um), request=make_request(1))["out"])["nodes"]}
        self.assertEqual(mdig1, mdig2)
        self.assertNotEqual(mdig1[5], dig1[5], "password change must change connectionDigest")
        self.assertEqual(mdig1[2], dig1[2], "other nodes digest must stay unchanged")

    def test_sha256sum_unavailable_or_failing_never_falls_back_to_md5(self) -> None:
        script_text = SNAPSHOT_SH.read_text(encoding="utf-8")
        self.assertNotIn("md5sum", script_text, "MD5 fallback must not exist")

        r_missing = self.run_snapshot(r12_db(2), 2, metadata=self.meta_for(r12_db(2)), sha256_bin_override="/nonexistent/sha256sum-missing")
        d_missing = self.assert_envelope(r_missing["out"], kind="error")
        self.assertEqual(d_missing["code"], "TOOL_UNAVAILABLE")
        self.assertEqual(d_missing["path"], "sha256sum")
        self.assertEqual(d_missing["writes"], 0)
        self.assertEqual(r_missing["ops"], [])

        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "sha256sum"
            fake.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake.chmod(0o755)
            db = r12_db(2)
            r_fail = self.run_snapshot(db, 2, metadata=self.meta_for(db), sha256_bin_override=to_posix_native(fake))
            d_fail = self.assert_envelope(r_fail["out"], kind="error")
            self.assertEqual(d_fail["code"], "TOOL_UNAVAILABLE")
            self.assertEqual(d_fail["writes"], 0)
            self.assertEqual([o for o in r_fail["ops"] if o["op"] in ("set", "remove")], [])

    def test_strict_message_schema_and_duplicate_key_rejection(self) -> None:
        db = r12_db(2)
        meta = self.meta_for(db)
        good = make_request(2)

        # Valid explicit null for nullable loadedRevision is accepted.
        ep_null_loaded = copy.deepcopy(good)
        ep_null_loaded["data"]["epoch"]["loadedRevision"] = None
        r_ok = self.run_snapshot(db, 2, metadata=meta, request=ep_null_loaded)
        self.assertEqual(r_ok["out"]["data"]["state"], "ready")
        self.assertIsNone(r_ok["out"]["data"]["epoch"]["loadedRevision"])

        bad_json_list = []
        # Duplicate keys at root, data, and epoch — including duplicate with identical value.
        s = json.dumps(good)
        bad_json_list.append(s.replace('"v": 1', '"v": 1, "v": 1', 1))
        bad_json_list.append(s.replace('"schema": 2', '"schema": 2, "schema": 2', 1))
        bad_json_list.append(s.replace('"savedRevision": 12', '"savedRevision": 12, "savedRevision": 12', 1))
        bad_json_list.append(s.replace('"epoch":', '"epoch": {"bootId":"B1"}, "epoch":', 1))

        # Bare data is rejected.
        bad_json_list.append(json.dumps(good["data"]))

        # Root key variations.
        for mut in (
            lambda d: d.pop("kind"),
            lambda d: d.pop("method"),
            lambda d: d.pop("v"),
            lambda d: d.pop("data"),
            lambda d: d.update(extra=1),
            lambda d: d.update(v=2),
            lambda d: d.update(method="refs.plan"),
            lambda d: d.update(kind="response"),
        ):
            d = copy.deepcopy(good)
            mut(d)
            bad_json_list.append(json.dumps(d))

        # Data key variations and missing required fields.
        for key in ("schema", "edition", "view", "snapshotId", "epoch"):
            d = copy.deepcopy(good)
            d["data"].pop(key)
            bad_json_list.append(json.dumps(d))
        for mut in (
            lambda d: d["data"].update(unknown=1),
            lambda d: d["data"].update(schema="2"),
            lambda d: d["data"].update(schema=3),
            lambda d: d["data"].update(edition=None),
            lambda d: d["data"].update(view=None),
            lambda d: d["data"].update(snapshotId=None),
            lambda d: d["data"].update(snapshotId=""),
            lambda d: d["data"].update(snapshotId="bad id with spaces"),
            lambda d: d["data"].update(epoch=None),
        ):
            d = copy.deepcopy(good)
            mut(d)
            bad_json_list.append(json.dumps(d))

        # Epoch key variations: missing each of 7 keys and extra key.
        for key in tuple(EPOCH_R12.keys()):
            d = copy.deepcopy(good)
            d["data"]["epoch"].pop(key)
            bad_json_list.append(json.dumps(d))
        for mut in (
            lambda e: e.update(extraEpoch=1),
            lambda e: e.update(savedRevision=None),
            lambda e: e.update(wanEpoch="4"),
            lambda e: e.update(runEpoch=-1),
            lambda e: e.update(bootId=None),
            lambda e: e.update(resourceDigest=None),
            lambda e: e.update(capabilityDigest=None),
            lambda e: e.update(loadedRevision="12"),
        ):
            d = copy.deepcopy(good)
            mut(d["data"]["epoch"])
            bad_json_list.append(json.dumps(d))

        for raw in bad_json_list:
            with self.subTest(raw=raw[:120]):
                r = self.run_snapshot(db, 2, metadata=meta, stdin_raw=raw)
                d = self.assert_envelope(r["out"], kind="error")
                self.assertEqual(d["code"], "INVALID_REQUEST", msg=raw[:300])
                self.assertEqual(d["writes"], 0)
                self.assertEqual(r["ops"], [], f"invalid request reached dbus: {raw[:200]}")

        # view="loaded" remains a structured Fault with writes=0 and zero dbus ops.
        d_load = copy.deepcopy(good)
        d_load["data"]["view"] = "loaded"
        r_load = self.run_snapshot(db, 2, metadata=meta, request=d_load)
        dl = self.assert_envelope(r_load["out"], kind="error")
        self.assertEqual(dl["writes"], 0)
        self.assertEqual(r_load["ops"], [])

    def test_conflict_two_pass_external_writes_and_optional_version_key(self) -> None:
        base = self.run_snapshot(r12_db(2), 2, metadata=self.meta_for(r12_db(2)))
        self.assertEqual(base["out"]["data"]["state"], "ready")
        n_lists = len([o for o in base["ops"] if o["op"] == "list"])
        self.assertEqual(n_lists, 18)
        self.assertEqual(n_lists % 2, 0)
        first_p2 = n_lists // 2 + 1

        for mut_set in (
            {"ss_basic_shunt_default_node": "8"},
            {"fss4_saved_revision": "13"},
            {"fss_node_order": "41,2,8"},
        ):
            with self.subTest(mut=mut_set):
                r = self.run_snapshot(
                    r12_db(2), 2, metadata=self.meta_for(r12_db(2)),
                    mutate_spec={"on_list_call": first_p2, "set": mut_set},
                )
                self.assertEqual(r["out"]["kind"], "error")
                self.assertEqual(r["out"]["data"]["code"], "CONFLICT")
                self.assertEqual(r["out"]["data"]["writes"], 0)

    def test_compat_preference_keys_in_digest_trigger_conflict(self) -> None:
        keys = [
            "ss_acl_match_1",
            "ss_basic_node_ipv4_only",
            "ss_basic_fw_batch_restore",
            "ss_basic_fp_reuse_dnsmasq",
            "ss_basic_fp_reuse_chnroute",
            "ss_basic_fp_reuse_xray",
            "ss_basic_fp_reuse_airport_dns",
        ]
        base_db = r12_db(2)
        for k in keys:
            base_db[k] = "0"
        base = self.run_snapshot(base_db, 2, metadata=self.meta_for(base_db))
        self.assertEqual(base["out"]["data"]["state"], "ready")
        n_lists = len([o for o in base["ops"] if o["op"] == "list"])
        self.assertEqual(n_lists % 2, 0)
        first_p2 = n_lists // 2 + 1

        for k in keys:
            with self.subTest(key=k):
                db = dict(base_db)
                res = self.run_snapshot(
                    db, 2, metadata=self.meta_for(db),
                    mutate_spec={"on_list_call": first_p2, "set": {k: "1"}},
                )
                self.assertEqual(res["out"]["kind"], "error")
                self.assertEqual(res["out"]["data"]["code"], "CONFLICT")
                self.assertEqual(res["out"]["data"]["writes"], 0)

        # Absent -> present for these keys is also detected (not only value edits).
        db_abs = r12_db(2)
        r_abs = self.run_snapshot(db_abs, 2, metadata=self.meta_for(db_abs), mutate_spec={"on_list_call": first_p2, "set": {"ss_basic_node_ipv4_only": "1"}})
        self.assertEqual(r_abs["out"]["data"]["code"], "CONFLICT")

    def test_cross_format_residual_and_lite_preservation(self) -> None:
        db2 = r12_db(2)
        db2["ss_failover_s4_3"] = "41"
        db2["ssconf_basic_node"] = "41"
        r2 = self.run_snapshot(db2, 2, metadata=self.meta_for(db2))
        d2 = self.assert_envelope(r2["out"])
        self.assertEqual(d2["state"], "needs_review")
        self.assertIn("CROSS_FORMAT_RESIDUAL", issue_codes(r2["out"]))
        self.assertEqual(ref_by(d2["refs"], "sys", "system", "both")["locator"], 2)
        self.assertEqual(ref_by(d2["refs"], "bk", "backup", "both")["locator"], 8)

        for schema in (1, 2):
            with self.subTest(schema=schema):
                db = r12_db(schema, with_native_identity=True)
                for loc, typ in ((2, 6), (8, 7), (41, 9)):
                    if schema == 2:
                        doc = decode_node_b64(db, loc)
                        doc["type"] = str(typ)
                        set_node_b64(db, loc, doc)
                    else:
                        db[f"ssconf_basic_type_{loc}"] = str(typ)
                d = self.assert_envelope(self.run_snapshot(db, schema, metadata=self.meta_for(db), request=make_request(schema, edition="lite"))["out"])
                self.assertEqual([n["type"] for n in d["nodes"]], [6, 7, 9])
                self.assertEqual(d["state"], "ready")
                self.assertEqual(d["issues"], [])

    def test_entry_equivalence_source_only_and_error_safety(self) -> None:
        db = r12_db(2)
        meta = self.meta_for(db)
        req = make_request(2)
        r_cli = self.run_snapshot(db, 2, metadata=meta, request=req)
        r_fn = self.run_snapshot(db, 2, metadata=meta, request=req, use_sourced_fn=True)
        self.assertEqual(r_cli["out"], r_fn["out"])

        with tempfile.TemporaryDirectory(prefix="fss4_src_") as tmp:
            env_helper = ReadonlyDbusEnv(Path(tmp), db)
            env = os.environ.copy()
            env["PATH"] = to_shell_path(env_helper.bin_dir) + ":" + env.get("PATH", "")
            env["MOCK_DBUS_DB"] = str(env_helper.db_path)
            env["MOCK_DBUS_OPS"] = str(env_helper.ops_path)
            env["MOCK_DBUS_MUTATIONS"] = str(env_helper.mutations_path)
            env["MOCK_SPY_LOG"] = str(env_helper.spy_log)
            env["FSS4_JQ_BIN"] = self.jq_path
            proc = subprocess.run(["sh", "-c", '. "$1"', "sh", to_posix_native(SNAPSHOT_SH)], input=b"", capture_output=True, env=env, timeout=30)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")
            self.assertEqual(env_helper.read_ops(), [])

        r_arg = self.run_snapshot(db, 2, cli_args=["refs.plan"])
        self.assertEqual(self.assert_envelope(r_arg["out"], kind="error")["writes"], 0)
        self.assertEqual(r_arg["ops"], [])

        r_fail = self.run_snapshot(db, 2, metadata=meta, fail_list_prefix="fss_node_")
        self.assertEqual(self.assert_envelope(r_fail["out"], kind="error")["writes"], 0)
        self.assertTrue(all(o["op"] in ("get", "list") for o in r_fail["ops"]))

        # Invalid JSON / multiple concatenated JSON requests are rejected before any dbus access.
        for raw in ("", "{broken", "{}{}", "[" + json.dumps(req) + "]"):
            r = self.run_snapshot(db, 2, metadata=meta, stdin_raw=raw)
            self.assertEqual(self.assert_envelope(r["out"], kind="error")["writes"], 0)
            self.assertEqual(r["ops"], [])

    def test_per_source_identity_uniqueness_106_b4(self) -> None:
        # Same _identity "u8" in DIFFERENT sources A and B must BOTH stay ready (not AMBIGUOUS_IDENTITY).
        nodes = [sample_node(2, "u8", 4, source="A"), sample_node(8, "u8", 3, source="B"), sample_node(41, "u41", 8, source="A")]
        db = db_from_logical_nodes(nodes, 2)
        db.update({
            "fss_node_next_id": "42",
            "fss_node_current": "2", "fss_node_current_identity": "u8",
            "fss_node_failover_backup": "8", "fss_node_failover_identity": "u8",
            "ss_basic_mode": "7",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u8",
        })
        um = [
            {"locator": 2, "uid": "A:u8", "source": "A", "identity": "u8"},
            {"locator": 8, "uid": "B:u8", "source": "B", "identity": "u8"},
            {"locator": 41, "uid": "A:u41", "source": "A", "identity": "u41"},
        ]
        res = self.run_snapshot(db, 2, metadata=self.meta_for(db, um=um))
        data = self.assert_envelope(res["out"])
        self.assertEqual(data["state"], "ready", json.dumps(data))
        self.assertEqual(data["issues"], [])
        self.assertEqual([n["uid"] for n in data["nodes"]], ["A:u8", "B:u8", "A:u41"])
        self.assertTrue(all(n["state"] == "ready" for n in data["nodes"]))

        # Duplicate _identity "u8" within the SAME source A must still flag AMBIGUOUS_IDENTITY.
        nodes_same = [sample_node(2, "u8", 4, source="A"), sample_node(8, "u8", 3, source="A"), sample_node(41, "u41", 8, source="A")]
        db_same = db_from_logical_nodes(nodes_same, 2)
        db_same.update({
            "fss_node_next_id": "42",
            "fss_node_current": "2", "fss_node_failover_backup": "8",
            "ss_basic_mode": "7", "ss_basic_shunt_default_node": "2",
        })
        um_same = [
            {"locator": 2, "uid": "A:u8a", "source": "A", "identity": "u8"},
            {"locator": 8, "uid": "A:u8b", "source": "A", "identity": "u8"},
            {"locator": 41, "uid": "A:u41", "source": "A", "identity": "u41"},
        ]
        res_same = self.run_snapshot(db_same, 2, metadata=self.meta_for(db_same, um=um_same))
        d_same = self.assert_envelope(res_same["out"])
        self.assertEqual(d_same["state"], "needs_review")
        self.assertIn("AMBIGUOUS_IDENTITY", issue_codes(res_same["out"]))
        for loc in (2, 8):
            n = [x for x in d_same["nodes"] if x["locator"] == loc][0]
            self.assertEqual(n["state"], "pending")
            self.assertIsNone(n["uid"])

    def test_metadata_role_bindings_and_tombstones_106_b5(self) -> None:
        # B:u8 replaces A:u8 at locator 8 with IDENTICAL _identity "u8"; roleBindings pins bk|backup|both -> A:u8.
        db = r12_db(2)
        b8 = sample_node(8, "u8", 3, source="B")
        set_node_b64(db, 8, b8)
        um = [
            {"locator": 2, "uid": "A:u2", "source": "A", "identity": "u2"},
            {"locator": 8, "uid": "B:u8", "source": "B", "identity": "u8"},
            {"locator": 41, "uid": "A:u41", "source": "A", "identity": "u41"},
        ]
        for rb in (
            {"bk|backup|both": "A:u8"},
            {"bk|backup|both": {"uid": "A:u8"}},
            [{"owner": "bk", "role": "backup", "family": "both", "uid": "A:u8"}],
        ):
            with self.subTest(rb=rb):
                meta = self.meta_for(db, um=um)
                meta["roleBindings"] = rb
                res = self.run_snapshot(db, 2, metadata=meta)
                data = self.assert_envelope(res["out"])
                self.assertEqual(data["state"], "needs_review")
                self.assertIn("IDENTITY_MISMATCH", issue_codes(res["out"]))
                bk = ref_by(data["refs"], "bk", "backup", "both")
                self.assertIsNone(bk["uid"], "roleBindings mismatch must not silently auto-bind to B:u8")
                mism = [i for i in data["issues"] if i["code"] == "IDENTITY_MISMATCH" and i["path"] == "refs.bk.backup.both"]
                self.assertEqual(len(mism), 1)
                self.assertEqual((mism[0]["expected"], mism[0]["observed"]), ("A:u8", "B:u8"))

        # Tombstones: deleted (source A, identity u8) recreated unregistered -> TOMBSTONE_REUSED / pending / uid null.
        db_t = r12_db(2)
        um_no8 = [e for e in r12_uid_map() if e["locator"] != 8]
        meta_t = self.meta_for(db_t, um=um_no8)
        meta_t["tombstones"] = [{"uid": "A:u8", "source": "A", "identity": "u8"}]
        res_t = self.run_snapshot(db_t, 2, metadata=meta_t)
        dt = self.assert_envelope(res_t["out"])
        self.assertEqual(dt["state"], "needs_review")
        self.assertIn("TOMBSTONE_REUSED", issue_codes(res_t["out"]))
        n8_t = [n for n in dt["nodes"] if n["locator"] == 8][0]
        self.assertEqual(n8_t["state"], "pending")
        self.assertIsNone(n8_t["uid"])

        # Tombstoned UID still present in stale uidMap must NEVER be reused.
        meta_stale_t = self.meta_for(db_t, um=r12_uid_map())
        meta_stale_t["tombstones"] = ["A:u8"]
        res_st = self.run_snapshot(db_t, 2, metadata=meta_stale_t)
        dst = self.assert_envelope(res_st["out"])
        self.assertEqual(dst["state"], "needs_review")
        self.assertIn("TOMBSTONE_REUSED", issue_codes(res_st["out"]))
        self.assertIsNone([n for n in dst["nodes"] if n["locator"] == 8][0]["uid"])

        # Confirmed re-creation with NEW uid and matching connectionDigest passes ready.
        base_nodes = self.assert_envelope(self.run_snapshot(db_t, 2, metadata=self.meta_for(db_t))["out"])["nodes"]
        cd8 = [n["connectionDigest"] for n in base_nodes if n["locator"] == 8][0]
        um_re = [
            {"locator": 2, "uid": "A:u2", "source": "A", "identity": "u2"},
            {"locator": 8, "uid": "A:u8_v2", "source": "A", "identity": "u8", "connectionDigest": cd8},
            {"locator": 41, "uid": "A:u41", "source": "A", "identity": "u41"},
        ]
        meta_re = self.meta_for(db_t, um=um_re)
        meta_re["tombstones"] = [{"uid": "A:u8", "source": "A", "identity": "u8"}]
        res_re = self.run_snapshot(db_t, 2, metadata=meta_re)
        dre = self.assert_envelope(res_re["out"])
        self.assertEqual(dre["state"], "ready")
        self.assertEqual([n for n in dre["nodes"] if n["locator"] == 8][0]["uid"], "A:u8_v2")

    def test_m3_m4_m1_anytls_conflict_meta_conflict_redaction_epoch_and_loc0(self) -> None:
        # M3: ss_basic_anytls_udp included in two-pass digest triggers CONFLICT.
        db = r12_db(2)
        db["ss_basic_anytls_udp"] = "0"
        base = self.run_snapshot(db, 2, metadata=self.meta_for(db))
        self.assertEqual(base["out"]["data"]["state"], "ready")
        first_p2 = len([o for o in base["ops"] if o["op"] == "list"]) // 2 + 1
        r_au = self.run_snapshot(db, 2, metadata=self.meta_for(db), mutate_spec={"on_list_call": first_p2, "set": {"ss_basic_anytls_udp": "1"}})
        self.assertEqual(r_au["out"]["kind"], "error")
        self.assertEqual(r_au["out"]["data"]["code"], "CONFLICT")

        # M3: metadata-only conflict reports differing expected/observed (meta_hash1 vs meta_hash2).
        meta = self.meta_for(db)
        meta2 = dict(meta, revision=99)
        r_mc = self.run_snapshot(db, 2, metadata=meta, mutate_spec={"on_list_call": 10, "set": {}, "metaSet": json.dumps(meta2)})
        dmc = self.assert_envelope(r_mc["out"], kind="error")
        self.assertEqual(dmc["code"], "CONFLICT")
        self.assertNotEqual(dmc["expected"], dmc["observed"])

        # M4: reflected DBus URLs/secrets/control chars sanitized in nodes[].source, refs[].owner, issues[].observed.
        db_s = r12_db(2)
        doc2 = decode_node_b64(db_s, 2)
        doc2["_profile_id"] = "https://user:tok_secret_url_123@sub.invalid/x"
        set_node_b64(db_s, 2, doc2)
        db_s["ss_basic_shunt_default_node"] = "https://user:Plain-Password-XYZ@evil.invalid/a\x07"
        rules_s = [{"id": "https://user:SuperSecret@rule.invalid/r", "enabled": 1, "target_node_id": "2", "ipv6_mode": "bad\nmode"}]
        set_rules(db_s, rules_s)
        r_s = self.run_snapshot(db_s, 2, metadata=self.meta_for(db_s))
        ds = self.assert_envelope(r_s["out"])
        self.assertNotIn("://", r_s["raw"])
        for n in ds["nodes"]:
            if n["source"] is not None:
                self.assertLessEqual(len(n["source"]), 64)
                self.assertNotIn("://", n["source"])
        for rf in ds["refs"]:
            self.assertLessEqual(len(rf["owner"]), 64)
            self.assertNotIn("://", rf["owner"])
        for iss in ds["issues"]:
            if isinstance(iss["observed"], str):
                self.assertNotIn("://", iss["observed"])
                self.assertNotIn("\n", iss["observed"])

        # M4: empty, control-char, or overlong epoch strings rejected before DBus access.
        for bad_ep in (
            dict(EPOCH_R12, bootId=""),
            dict(EPOCH_R12, bootId="B1\nX"),
            dict(EPOCH_R12, bootId="B" * 129),
            dict(EPOCH_R12, resourceDigest=""),
            dict(EPOCH_R12, capabilityDigest="cap\x071"),
        ):
            r_ep = self.run_snapshot(r12_db(2), 2, metadata=self.meta_for(r12_db(2)), request=make_request(2, epoch=bad_ep))
            dep = self.assert_envelope(r_ep["out"], kind="error")
            self.assertEqual(dep["code"], "INVALID_REQUEST")
            self.assertEqual(r_ep["ops"], [])

        # m1: schema 1 locator 0 is never emitted as a node.
        db1 = r12_db(1, with_native_identity=True)
        db1["ssconf_basic_name_0"] = "zero-node"
        db1["ssconf_basic_type_0"] = "4"
        r_z = self.run_snapshot(db1, 1, metadata=self.meta_for(db1), request=make_request(1))
        dz = self.assert_envelope(r_z["out"])
        self.assertTrue(all(n["locator"] > 0 for n in dz["nodes"]))
        self.assertEqual([n["locator"] for n in dz["nodes"]], [2, 8, 41])


if __name__ == "__main__":
    unittest.main()

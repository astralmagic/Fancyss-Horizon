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
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import test_fss4_snapshot as T  # noqa: E402

REFS_SH = ROOT / "fancyss/scripts/ss_fss4_refs.sh"
SNAPSHOT_SH = ROOT / "fancyss/scripts/ss_fss4_snapshot.sh"
REFS_JS = ROOT / "fancyss/res/fss4-refs.js"

EPOCH = T.EPOCH_R12
FAULT_KEYS = ["code", "path", "retry", "writes", "requestId", "expected", "observed"]
IMPACT_KEYS = ["view", "owner", "role", "family", "path", "status", "reason"]
OUT_KEYS = {"allowed", "impacts", "losses", "issues", "requiresConfirm"}
STATUSES = {"ok", "unchanged", "changed", "paused", "blocked", "unknown"}

EXPECTED_R12_IMPACT_OUT = {
    "allowed": False,
    "impacts": [
        {"owner": "sys", "view": "saved", "role": "system", "family": "both", "path": ["A:u2"], "status": "blocked", "reason": "IN_USE"},
        {"owner": "def", "view": "saved", "role": "fallback", "family": "both", "path": ["A:u2"], "status": "blocked", "reason": "IN_USE"},
        {"owner": "video", "view": "saved", "role": "service", "family": "4", "path": ["A:u2"], "status": "blocked", "reason": "IN_USE"},
        {"owner": "rtc", "view": "saved", "role": "webrtc", "family": "4", "path": ["A:u2"], "status": "blocked", "reason": "IN_USE"},
        {"owner": "sys", "view": "loaded", "role": "system", "family": "both", "path": ["A:u2"], "status": "blocked", "reason": "IN_USE"},
        {"owner": "def", "view": "loaded", "role": "fallback", "family": "both", "path": ["A:u2"], "status": "blocked", "reason": "IN_USE"},
        {"owner": "video", "view": "loaded", "role": "service", "family": "4", "path": ["A:u2"], "status": "blocked", "reason": "IN_USE"},
        {"owner": "rtc", "view": "loaded", "role": "webrtc", "family": "4", "path": ["A:u2"], "status": "blocked", "reason": "IN_USE"},
    ],
    "losses": [],
    "issues": [{"code": "IN_USE", "path": "nodes.A:u2", "retry": "repair", "writes": 0, "requestId": None, "expected": None, "observed": None}],
    "requiresConfirm": False,
}

SECRET_NEEDLES = (
    "Plain-Password-XYZ", "SuperSecret", "tok_secret_url_123", "uuid-secret-", "vmess-uuid-", "hy2-secret-",
    "anytls-secret", "naive-secret", "trojan-secret", "P@ssw0rd",
)


def to_posix(path: Path | str) -> str:
    s = str(path).replace("\\", "/")
    if os.name == "nt" and re.match(r"^[A-Za-z]:/", s):
        return "/" + s[0].lower() + s[2:]
    return s


def make_refs_req(op: str = "delete", subjects: list | None = None, epoch: dict | None = None, **kw) -> dict:
    data = {
        "snapshotId": kw.pop("snapshotId", "R12"),
        "epoch": copy.deepcopy(epoch if epoch is not None else EPOCH),
        "op": op,
        "subjects": list(subjects if subjects is not None else ["A:u2"]),
        "candidateId": kw.pop("candidateId", None),
        "nextEdition": kw.pop("nextEdition", None),
        "draftRefs": kw.pop("draftRefs", []),
    }
    if kw:
        data.update(kw)
    return {"v": 1, "method": "refs.plan", "kind": "request", "data": data}


def draft_ref(owner: str, role: str, family: str = "both", binding: str = "fixed", active: bool = True,
              uid=None, locator=None, front: str = "inherit", frontUid=None) -> dict:
    return {
        "owner": owner, "role": role, "family": family, "active": active, "binding": binding,
        "uid": uid, "locator": locator, "front": front, "frontUid": frontUid,
    }


def node_spec(loc: int, ident: str, ntype: int, source: str = "A", uid: str | None = None, extra: dict | None = None) -> dict:
    n = T.sample_node(loc, ident, ntype, source=source)
    if extra:
        n.update(extra)
    return n


def build_fixture(
    nodes: list[dict],
    schema: int = 2,
    rules: list | None = None,
    kv_extra: dict | None = None,
    uid_map: list | dict | None = None,
    native_identity: bool = True,
) -> tuple[dict, list | dict]:
    """Build string->string mock dbus kv and matching uidMap from logical node dicts."""
    db: dict[str, str] = {}
    locs = [int(n["_id"]) for n in nodes]
    for n in nodes:
        loc = int(n["_id"])
        if schema == 2:
            db[f"fss_node_{loc}"] = T.b64e(json.dumps(n, separators=(",", ":"), ensure_ascii=False))
        else:
            for k, v in n.items():
                if v is None or v == "" or k in ("_id", "_rev", "_b64_mode", "_schema", "_source_scope"):
                    continue
                if k.startswith("_") and not native_identity and k in ("_identity", "_profile_id"):
                    continue
                key = f"ssconf_basic_{k}_{loc}"
                db[key] = T.b64e(str(v)) if k in T.B64_FIELDS else str(v)
    if schema == 2:
        db["fss_data_schema"] = "2"
        db["fss_node_order"] = ",".join(str(x) for x in locs)
        db["fss_node_next_id"] = str(max(locs) + 1 if locs else 1)
    else:
        db["fss_data_schema"] = "1"
    if rules is not None:
        db["ss_basic_shunt_rules"] = T.b64e(json.dumps(rules, separators=(",", ":")))
    if kv_extra:
        for k, v in kv_extra.items():
            if v is None:
                db.pop(k, None)
            else:
                db[k] = str(v)
    if uid_map is None:
        um = []
        for n in nodes:
            ident = str(n["_identity"])
            src = str(n.get("_profile_id") or "local")
            um.append({"locator": int(n["_id"]), "uid": f"{src}:{ident}", "source": src, "identity": ident})
        uid_map = um
    return db, uid_map


def r12_fixture(schema: int = 2) -> tuple[dict, list]:
    db = T.r12_db(schema, with_native_identity=(schema == 1))
    return db, T.r12_uid_map()


def make_view_from_snapshot(snap_data: dict, extras_pack: dict) -> dict:
    return {
        "state": snap_data["state"],
        "nodes": snap_data["nodes"],
        "refs": snap_data["refs"],
        "issues": snap_data["issues"],
        "extras": extras_pack["extras"],
        "fronts": extras_pack["fronts"],
        "kvFlags": extras_pack["kvFlags"],
    }


class FastDbus:
    LIST_ARGS = [
        "fss_node_", "ssconf_basic_", "ss_basic_", "ss_failover_", "ss_acl_",
        "fss_data_schema", "fss_current_node_identity", "fss_failover_node_identity", "fss4_saved_revision",
        "ss_basic_anytls_udp",
    ]

    def __init__(self, root: Path, db: dict[str, str]):
        self.root = root
        self.bin_dir = root / "bin"
        self.qdir = root / "q"
        self.bin_dir.mkdir(parents=True)
        self.qdir.mkdir()
        self.ops_path = root / "dbus_ops.jsonl"
        self.ops_path.write_text("", encoding="utf-8")
        self.spy_path = root / "spies.log"
        self.spy_path.write_text("", encoding="utf-8")
        self.db = dict(db)
        self._write_lists()
        self._install_shims()

    def _write_lists(self) -> None:
        for p in self.LIST_ARGS:
            body = "".join(f"{k}={self.db[k]}\n" for k in sorted(self.db) if k.startswith(p))
            (self.qdir / f"list_{p}.txt").write_text(body, encoding="utf-8")
        for k, v in self.db.items():
            if re.match(r"^[A-Za-z0-9_]+$", k):
                (self.qdir / f"get_{k}.txt").write_text(str(v), encoding="utf-8")

    def _install_shims(self) -> None:
        dbus_shim = self.bin_dir / "dbus"
        dbus_shim.write_text(
            "#!/bin/sh\n"
            'printf \'%s\\t%s\\n\' "${1:-}" "${2:-}" >> "$MOCK_DBUS_OPS"\n'
            'if [ "${1:-}" = "list" ] && [ -d "$MOCK_QDIR/hooks" ]; then\n'
            '  n=0\n'
            '  [ -f "$MOCK_QDIR/count" ] && n=$(cat "$MOCK_QDIR/count")\n'
            '  n=$((n + 1))\n'
            '  printf \'%s\\n\' "$n" > "$MOCK_QDIR/count"\n'
            '  if [ -f "$MOCK_QDIR/hooks/$n.sh" ]; then . "$MOCK_QDIR/hooks/$n.sh"; fi\n'
            'fi\n'
            'if [ "${1:-}" = "list" ] && [ -n "${MOCK_DBUS_FAIL_PREFIX:-}" ]; then\n'
            '  case "${2:-}" in $MOCK_DBUS_FAIL_PREFIX*) exit 1 ;; esac\n'
            'fi\n'
            'if [ "${1:-}" = "list" ]; then\n'
            '  f="$MOCK_QDIR/list_${2:-}.txt"\n'
            '  [ -f "$f" ] && cat "$f"\n'
            '  exit 0\n'
            'fi\n'
            'if [ "${1:-}" = "get" ]; then\n'
            '  f="$MOCK_QDIR/get_${2:-}.txt"\n'
            '  [ -f "$f" ] && cat "$f"\n'
            '  exit 0\n'
            'fi\n'
            'exit 9\n',
            encoding="utf-8",
        )
        dbus_shim.chmod(0o755)
        for name in ("service", "crontab", "cru", "rc_service", "systemctl", "node-tool", "sub-tool", "crond", "dummy_script.sh", "logger", "ssconfig.sh"):
            sp = self.bin_dir / name
            sp.write_text(f'#!/bin/sh\nprintf \'%s %s\\n\' "{name}" "$*" >> "$MOCK_SPY_LOG"\nexit 0\n', encoding="utf-8")
            sp.chmod(0o755)

    def read_ops(self) -> list[tuple[str, str]]:
        out = []
        for ln in self.ops_path.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                parts = ln.split("\t", 1)
                out.append((parts[0], parts[1] if len(parts) > 1 else ""))
        return out


class Fss4RefsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("refs.plan adapter tests require POSIX/Linux shell environment")
        jq = os.environ.get("FSS4_TEST_JQ") or shutil.which("jq")
        if not jq:
            raise unittest.SkipTest("jq is required (set FSS4_TEST_JQ or install jq)")
        cls.jq_bin = to_posix(Path(jq))
        cls.dash_bin = shutil.which("dash") or ""
        node = os.environ.get("FSS4_TEST_NODE") or shutil.which("node")
        if not node:
            raise unittest.SkipTest("node is required for JS model parity checks")
        cls.node_bin = to_posix(Path(node))
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        if cls.busybox and not Path(cls.busybox).exists():
            raise unittest.SkipTest(f"busybox not found: {cls.busybox}")
        cls.use_applets = os.environ.get("FSS4_BUSYBOX_APPLETS") == "1"
        if cls.use_applets and not cls.busybox:
            raise RuntimeError("FSS4_BUSYBOX_APPLETS=1 requires FSS_TEST_BUSYBOX")

        cls._cls_tmp = tempfile.TemporaryDirectory(prefix="fss4_refs_cls_")
        cls_root = Path(cls._cls_tmp.name)
        cls.applet_bin = cls_root / "applets"
        cls.sha_bin = shutil.which("sha256sum") or ""
        if cls.use_applets:
            cls.applet_bin.mkdir()
            for name in ("sha256sum", "cat", "awk", "mktemp", "chmod", "rm", "mkdir", "cp", "mv", "ln", "rmdir"):
                link = cls.applet_bin / name
                link.symlink_to(cls.busybox)
            cls.sha_bin = to_posix(cls.applet_bin / "sha256sum")
            probe = subprocess.run(
                [cls.busybox, "ash", "-c", "for c in sha256sum mktemp rm chmod mkdir; do command -v \"$c\"; done"],
                capture_output=True, env={"PATH": to_posix(cls.applet_bin) + ":/usr/bin:/bin"}, timeout=30,
            )
            if probe.returncode != 0:
                raise RuntimeError("busybox applet probe failed: " + probe.stderr.decode())
            for p in probe.stdout.decode().split():
                if Path(p).parent.as_posix() != to_posix(cls.applet_bin) or os.path.realpath(p) != os.path.realpath(cls.busybox):
                    raise RuntimeError(f"applet path not resolving to busybox: {p}")
        if not cls.sha_bin:
            raise unittest.SkipTest("sha256sum is required")
        cls._digest_cache = {}

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "_cls_tmp"):
            cls._cls_tmp.cleanup()

    def shell_env_base(self, tmp_path: Path, fd: FastDbus) -> dict:
        env = os.environ.copy()
        for k in ("FSS4_MOCK_STORE_FILE", "FSS4_REFS_SIM_FILE", "FSS4_REFS_MODEL_OUT", "MOCK_DBUS_FAIL_PREFIX",
                  "MOCK_DBUS_MUTATE_SPEC", "FSS4_SHA256SUM_BIN", "FSS4_METADATA_FILE"):
            env.pop(k, None)
        path_prefix = to_posix(fd.bin_dir)
        if self.use_applets:
            path_prefix += ":" + to_posix(self.applet_bin)
        env["PATH"] = path_prefix + ":" + env.get("PATH", "")
        env["MOCK_DBUS_OPS"] = to_posix(fd.ops_path)
        env["MOCK_QDIR"] = to_posix(fd.qdir)
        env["MOCK_SPY_LOG"] = to_posix(fd.spy_path)
        env["FSS4_JQ_BIN"] = self.jq_bin
        env["FSS4_SHA256SUM_BIN"] = self.sha_bin
        env["FSS4_SNAPSHOT_SH"] = to_posix(SNAPSHOT_SH)
        env["LC_ALL"] = "C"
        return env

    def storage_digest(self, db: dict[str, str]) -> str:
        key = json.dumps(db, sort_keys=True, ensure_ascii=False)
        if key in self._digest_cache:
            return self._digest_cache[key]
        with tempfile.TemporaryDirectory(prefix="fss4_refs_dig_") as tmp:
            tp = Path(tmp)
            fd = FastDbus(tp / "d", db)
            env = self.shell_env_base(tp, fd)
            out_dir = tp / "coll"
            cmd = [
                self.busybox, "ash", "-c",
                '. "$1"; fss4_collect_kv "$2" "$3" >/dev/null && fss4_sha256_stdin "$FSS4_SHA256SUM_BIN" < "$2/allkv.json"',
                "sh", to_posix(SNAPSHOT_SH), to_posix(out_dir), self.jq_bin,
            ] if self.busybox else [
                "sh", "-c",
                '. "$1"; fss4_collect_kv "$2" "$3" >/dev/null && fss4_sha256_stdin "$FSS4_SHA256SUM_BIN" < "$2/allkv.json"',
                "sh", to_posix(SNAPSHOT_SH), to_posix(out_dir), self.jq_bin,
            ]
            proc = subprocess.run(cmd, input=b"", capture_output=True, env=env, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            dig = proc.stdout.decode("ascii").strip()
            self.assertTrue(all(op in ("list", "get") for op, _ in fd.read_ops()))
        self._digest_cache[key] = dig
        return dig

    def meta_for(self, db: dict, epoch: dict | None = None, uid_map=None, extra: dict | None = None) -> dict:
        ep = epoch or EPOCH
        m = {
            "revision": ep["savedRevision"],
            "storageDigest": self.storage_digest(db),
            "uidMap": uid_map if uid_map is not None else T.r12_uid_map(),
        }
        if extra:
            m.update(extra)
        return m


    def kv_canon_digest(self, kv: dict) -> str:
        key = json.dumps(kv, sort_keys=True, ensure_ascii=False)
        cache = getattr(self.__class__, "_kv_canon_cache", None)
        if cache is None:
            cache = self.__class__._kv_canon_cache = {}
        if key in cache:
            return cache[key]
        kv_norm = {str(k): (v if isinstance(v, str) else str(v)) for k, v in kv.items() if v is not None}
        proc = subprocess.run([self.jq_bin, "-cS", "."], input=json.dumps(kv_norm, ensure_ascii=False).encode("utf-8"), capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        dig = hashlib.sha256(proc.stdout).hexdigest()
        cache[key] = dig
        return dig

    def default_evidence(self, ep: dict, loaded_kv: dict) -> dict:
        return {
            "loadedRevision": ep.get("loadedRevision"),
            "runEpoch": ep.get("runEpoch"),
            "bootId": ep.get("bootId"),
            "wanEpoch": ep.get("wanEpoch"),
            "kvDigest": self.kv_canon_digest(loaded_kv),
            "verified": True,
        }

    def run_refs(
        self,
        db: dict[str, str],
        request: dict | None = None,
        *,
        stdin_raw: str | None = None,
        cli_args: list[str] | None = None,
        metadata=None,
        omit_metadata: bool = False,
        uid_map=None,
        meta_extra: dict | None = None,
        sim: dict | None = None,
        store: dict | None = None,
        loaded_mode: str = "known",
        loaded_kv: dict | None = None,
        loaded_evidence: dict | None = None,
        use_sourced_fn: bool = False,
        shell_kind: str = "default",
        extra_env: dict | None = None,
        mutate_hooks: dict[int, str] | None = None,
        jq_trace: bool = False,
        check_side_effects: bool = True,
        allow_nonzero_rc: bool = False,
    ) -> dict:
        ep = (request or {}).get("data", {}).get("epoch", EPOCH) if isinstance(request, dict) else EPOCH
        if request is not None and isinstance(request.get("data"), dict) and isinstance(request["data"].get("epoch"), dict):
            ep = request["data"]["epoch"]
        with tempfile.TemporaryDirectory(prefix="fss4_refs_t_") as tmp:
            tp = Path(tmp)
            watched = tp / "watched"
            watched.mkdir()
            fd = FastDbus(watched / "dbus", db)
            env = self.shell_env_base(watched, fd)

            meta_file = watched / "restricted" / "metadata.json"
            meta_file.parent.mkdir(parents=True)
            meta_obj = metadata
            if omit_metadata:
                pass
            elif meta_obj is None:
                um = uid_map
                if um is None:
                    # Default R12 uidMap only when locators match; otherwise let caller pass uid_map.
                    um = T.r12_uid_map() if all(k in db for k in ("fss_node_2", "fss_node_8", "fss_node_41")) else []
                meta_obj = self.meta_for(db, epoch=ep, uid_map=um, extra=meta_extra)
            meta_file.write_text(json.dumps(meta_obj, ensure_ascii=False) if isinstance(meta_obj, dict) else str(meta_obj), encoding="utf-8")
            if not omit_metadata:
                env["FSS4_METADATA_FILE"] = to_posix(meta_file)

            sim_doc = copy.deepcopy(sim) if sim is not None else {}
            if loaded_mode == "known":
                sim_doc.setdefault("loadedKv", copy.deepcopy(loaded_kv if loaded_kv is not None else db))
                if "loadedEvidence" not in sim_doc:
                    if loaded_evidence is not None:
                        sim_doc["loadedEvidence"] = copy.deepcopy(loaded_evidence)
                    else:
                        sim_doc["loadedEvidence"] = self.default_evidence(ep, sim_doc["loadedKv"])
            elif loaded_mode == "custom":
                if loaded_kv is not None:
                    sim_doc.setdefault("loadedKv", copy.deepcopy(loaded_kv))
                if loaded_evidence is not None:
                    sim_doc.setdefault("loadedEvidence", copy.deepcopy(loaded_evidence))

            sim_file = watched / "restricted" / "sim.json"
            sim_file.write_text(json.dumps(sim_doc, ensure_ascii=False), encoding="utf-8")
            env["FSS4_REFS_SIM_FILE"] = to_posix(sim_file)

            if store is not None:
                store_file = watched / "restricted" / "store.json"
                store_file.write_text(json.dumps(store, ensure_ascii=False), encoding="utf-8")
                env["FSS4_MOCK_STORE_FILE"] = to_posix(store_file)

            cache_dir = watched / "cache"
            cache_dir.mkdir()
            (cache_dir / "nodes_index.txt").write_text("CACHE_SENTINEL_0\n", encoding="utf-8")
            logs_dir = watched / "logs"
            logs_dir.mkdir()
            (logs_dir / "fancyss.log").write_text("LOG_SENTINEL_0\n", encoding="utf-8")
            txn_dir = watched / "txn_never_created"
            env["FSS4_TXN_DIR"] = to_posix(txn_dir)

            scratch = watched / "scratch"
            scratch.mkdir()
            env["TMPDIR"] = to_posix(scratch)

            model_out = tp / "model_input.json"
            if loaded_mode != "off_model":
                env["FSS4_TEST_MODE"] = "1"
                env["FSS4_REFS_MODEL_OUT"] = to_posix(model_out)

            jq_trace_path = tp / "jq_argv.bin"
            if jq_trace:
                jq_wrap = tp / "jq_wrap.sh"
                jq_wrap.write_text(
                    "#!/bin/sh\n"
                    'for a in "$@"; do printf "%s\\0" "$a" >> "$JQ_TRACE_OUT"; done\n'
                    f'exec "{self.jq_bin}" "$@"\n',
                    encoding="utf-8",
                )
                jq_wrap.chmod(0o755)
                env["FSS4_JQ_BIN"] = to_posix(jq_wrap)
                env["JQ_TRACE_OUT"] = to_posix(jq_trace_path)

            if mutate_hooks:
                hooks_dir = fd.qdir / "hooks"
                hooks_dir.mkdir()
                for n, body in mutate_hooks.items():
                    (hooks_dir / f"{n}.sh").write_text(body + "\n", encoding="utf-8")

            if extra_env:
                env.update(extra_env)

            before_state = self._snapshot_watched(watched, fd)
            script_posix = to_posix(REFS_SH)
            if shell_kind == "busybox" and self.busybox:
                shell_prefix = [self.busybox, "ash"]
            elif shell_kind == "dash":
                self.assertTrue(self.dash_bin, "dash binary required for dash test mode")
                shell_prefix = [to_posix(self.dash_bin)]
            else:
                shell_prefix = ["sh"]

            if use_sourced_fn:
                cmd = shell_prefix + ["-c", '. "$1"; fss4_refs_plan', "sh", script_posix]
            else:
                cmd = shell_prefix + [script_posix] + (cli_args if cli_args is not None else ["refs.plan"])
            payload = stdin_raw if stdin_raw is not None else json.dumps(request if request is not None else make_refs_req(), ensure_ascii=False)
            proc = subprocess.run(cmd, input=payload.encode("utf-8"), capture_output=True, env=env, timeout=120)
            raw = proc.stdout.decode("utf-8", "replace")
            stderr = proc.stderr.decode("utf-8", "replace")
            after_state = self._snapshot_watched(watched, fd)

            ops = fd.read_ops()
            spies = fd.spy_path.read_text(encoding="utf-8")
            model_input = json.loads(model_out.read_text(encoding="utf-8")) if model_out.exists() else None

            if check_side_effects:
                self.assertEqual(proc.returncode, 0 if not allow_nonzero_rc else proc.returncode, f"rc={proc.returncode} stderr={stderr} stdout={raw[:500]}")
                self.assertEqual(stderr, "", f"unexpected stderr: {stderr[:1000]}")
                self.assertTrue(raw.strip(), "empty stdout from refs.plan")
                for needle in SECRET_NEEDLES:
                    self.assertNotIn(needle, raw, f"credential leaked: {needle}")
                self.assertNotIn("://", raw, f"URL leaked into refs.plan output: {raw[:500]}")
                self.assertEqual(spies, "", f"service/cron/node-tool/dummy spies called: {spies}")
                self.assertTrue(all(op in ("list", "get") for op, _ in ops), f"non-read dbus op: {ops}")
                self.assertFalse(txn_dir.exists(), "FSS4_TXN_DIR was created by read-only refs.plan")
                self.assertEqual(after_state["scratch"], [], f"temp scratch leaked files: {after_state['scratch']}")
                self.assertEqual(after_state["cache"], before_state["cache"], "cache sentinel changed")
                self.assertEqual(after_state["logs"], before_state["logs"], "log sentinel changed")
                self.assertEqual(after_state["meta_bytes"], before_state["meta_bytes"], "metadata file changed")
                self.assertEqual(after_state["store_bytes"], before_state["store_bytes"], "store file changed")
                if mutate_hooks is None:
                    self.assertEqual(after_state["q_files"], before_state["q_files"], "mock dbus list files changed without external hook")
                if jq_trace:
                    jq_raw = jq_trace_path.read_bytes() if jq_trace_path.exists() else b""
                    for needle in SECRET_NEEDLES:
                        self.assertNotIn(needle.encode("utf-8"), jq_raw, f"secret passed in jq argv: {needle}")

            out = json.loads(raw) if raw.strip() else None
            return {
                "out": out, "raw": raw, "stderr": stderr, "ops": ops, "model_input": model_input,
                "scratch_left": after_state["scratch"], "txn_exists": txn_dir.exists(),
                "store_unchanged": after_state["store_bytes"] == before_state["store_bytes"],
            }

    def _snapshot_watched(self, watched: Path, fd: FastDbus) -> dict:
        scratch = watched / "scratch"
        cache_dir = watched / "cache"
        logs_dir = watched / "logs"
        meta_file = watched / "restricted" / "metadata.json"
        return {
            "scratch": sorted(p.name for p in scratch.iterdir()) if scratch.exists() else [],
            "cache": {p.name: p.read_bytes() for p in cache_dir.iterdir()} if cache_dir.exists() else {},
            "logs": {p.name: p.read_bytes() for p in logs_dir.iterdir()} if logs_dir.exists() else {},
            "meta_bytes": meta_file.read_bytes() if meta_file.exists() else None,
            "store_bytes": (watched / "restricted" / "store.json").read_bytes() if (watched / "restricted" / "store.json").exists() else None,
            "q_files": {p.name: p.read_bytes() for p in fd.qdir.glob("list_*.txt")},
        }

    def assert_envelope(self, out: dict, kind: str = "response") -> dict:
        self.assertIsInstance(out, dict)
        self.assertEqual(set(out.keys()), {"v", "method", "kind", "data"}, json.dumps(out)[:500])
        self.assertEqual(out["v"], 1)
        self.assertEqual(out["method"], "refs.plan")
        self.assertEqual(out["kind"], kind, json.dumps(out, ensure_ascii=False)[:2000])
        return out["data"]

    def assert_response_shape(self, data: dict) -> None:
        self.assertEqual(set(data.keys()), OUT_KEYS, json.dumps(data, ensure_ascii=False)[:1000])
        self.assertIsInstance(data["allowed"], bool)
        self.assertIsInstance(data["requiresConfirm"], bool)
        if data["requiresConfirm"]:
            self.assertTrue(data["allowed"])
        if data["allowed"]:
            for i in data["impacts"]:
                self.assertNotIn(i["status"], ("blocked", "unknown"))
        for arr_key in ("impacts", "losses"):
            for i in data[arr_key]:
                self.assertEqual(set(i.keys()), set(IMPACT_KEYS), json.dumps(i))
                self.assertIn(i["view"], ("saved", "loaded", "draft"))
                self.assertIn(i["status"], STATUSES)
                self.assertIsInstance(i["path"], list)
                self.assertLessEqual(len(i["path"]), 8)
                self.assertRegex(i["reason"], r"^[A-Z0-9_]{1,64}$")
        for i in data["issues"]:
            self.assertEqual(set(i.keys()), set(FAULT_KEYS), json.dumps(i))
            self.assertEqual(i["writes"], 0)
            self.assertEqual(type(i["writes"]), int)
            self.assertIsNone(i["requestId"])
            self.assertIn(i["retry"], ("preview", "repair"))

    def run_pure(self, filter_expr: str, input_obj, use_busybox: bool = False, use_dash: bool = False) -> object:
        if use_busybox and self.busybox:
            shell = [self.busybox, "ash"]
        elif use_dash:
            self.assertTrue(self.dash_bin, "dash required")
            shell = [to_posix(self.dash_bin)]
        else:
            shell = ["/bin/sh"]
        cmd = shell + ["-c", '. "$1"; fss4_refs_pure "$2"', "sh", to_posix(REFS_SH), filter_expr]
        env = os.environ.copy()
        env["FSS4_JQ_BIN"] = self.jq_bin
        env["FSS4_SNAPSHOT_SH"] = to_posix(SNAPSHOT_SH)
        if self.use_applets and self.busybox and use_busybox:
            env["PATH"] = to_posix(self.applet_bin) + ":" + env.get("PATH", "")
        env["LC_ALL"] = "C"
        proc = subprocess.run(cmd, input=json.dumps(input_obj, ensure_ascii=False).encode("utf-8"), capture_output=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, f"pure jq failed: {proc.stderr.decode()} filter={filter_expr}")
        return json.loads(proc.stdout.decode("utf-8"))

    def run_js(self, mode_or_script: str, payload=None) -> object:
        nl = chr(10)
        if mode_or_script == "model":
            inner = nl.join([
                "return input.map(function(mi) {",
                "    const before = JSON.stringify(mi);",
                "    const env = R.computeRefsPlanEnvelope(mi);",
                "    const pureOk = JSON.stringify(mi) === before;",
                "    const ad = R.createRefsAdapter({capabilities: {authenticated: true, sameOrigin: true, queryableResponse: true}, send: function() { throw new Error('no send'); }});",
                "    return {env: env, model: R.computeRefsPlanModel(mi), v: R.validateResponse(env), pureOk: pureOk, a: ad.previewLocal(mi)};",
                "});",
            ])
        else:
            body = mode_or_script[len("CUSTOM:"):] if mode_or_script.startswith("CUSTOM:") else mode_or_script
            stripped = body.strip()
            if nl in stripped or stripped.startswith("const ") or stripped.startswith("return "):
                inner = stripped
            else:
                inner = "return (" + stripped + ");"
        script = nl.join([
            "const R = require(process.env.FSS4_REFS_MODULE);",
            "const T = require(process.env.FSS4_TXN_MODULE);",
            "const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));",
            "const out = (function(R, T, input) {",
            inner,
            "}).call(null, R, T, input);",
            "process.stdout.write(JSON.stringify(out === undefined ? null : out));",
        ])
        env = os.environ.copy()
        env["FSS4_REFS_MODULE"] = str(REFS_JS)
        env["FSS4_TXN_MODULE"] = str(ROOT / "fancyss/res/fss4-txn.js")
        proc = subprocess.run([self.node_bin, "-e", script], input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                              capture_output=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, f"node failed: {proc.stderr.decode('utf-8', 'replace')}")
        return json.loads(proc.stdout.decode("utf-8"))

    def assert_js_model_parity(self, results: list[dict]) -> None:
        mis = [r["model_input"] for r in results]
        self.assertTrue(all(m is not None for m in mis), "model_input hook did not produce ModelInput JSON")
        js = self.run_js("model", mis)
        for idx, item in enumerate(js):
            self.assertTrue(item["pureOk"], "JS computeRefsPlanModel mutated input")
            self.assertTrue(item["v"], f"JS validateResponse failed on envelope {idx}: {json.dumps(item['env'])[:400]}")
            self.assertEqual(item["env"], results[idx]["out"], f"JS envelope differs from shell refs.plan envelope on case {idx}")
            self.assertEqual(item["a"], results[idx]["out"], f"adapter previewLocal differs from shell refs.plan envelope on case {idx}")

    def assert_js_pure_fault_and_check(self, mi: dict, code: str) -> None:
        js_env = self.run_js("CUSTOM:R.computeRefsPlanEnvelope(input)", mi)
        self.assertEqual(js_env["kind"], "error")
        self.assertEqual(js_env["data"]["code"], code)
        self.assertEqual(js_env["data"]["writes"], 0)
        self.assertTrue(self.run_js("CUSTOM:R.validateResponse(input)", js_env))


    def snapshot_read(self, db: dict, schema: int = 2, meta: dict | None = None, request: dict | None = None) -> dict:
        with tempfile.TemporaryDirectory(prefix="fss4_snap_wrap_") as tmp:
            tp = Path(tmp)
            fd = FastDbus(tp / "d", db)
            env = self.shell_env_base(tp, fd)
            if meta is not None:
                mf = tp / "meta.json"
                mf.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
                env["FSS4_METADATA_FILE"] = to_posix(mf)
            req = request or T.make_request(schema)
            shell = [self.busybox, "ash"] if self.busybox and self.use_applets else ["sh"]
            proc = subprocess.run(shell + [to_posix(SNAPSHOT_SH), "snapshot.read"], input=json.dumps(req).encode(), capture_output=True, env=env, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode())
            return json.loads(proc.stdout.decode("utf-8"))


    # ---------------- Tests ----------------

    def test_01_r12_exact_sample_both_schemas_and_js_parity(self) -> None:
        outs = []
        for schema in (2, 1):
            with self.subTest(schema=schema):
                db, um = r12_fixture(schema)
                meta = self.meta_for(db, EPOCH, uid_map=um)
                req = make_refs_req("delete", ["A:u2"])
                r = self.run_refs(db, req, metadata=meta, uid_map=um, jq_trace=(schema == 2))
                data = self.assert_envelope(r["out"])
                self.assert_response_shape(data)
                self.assertEqual(data, EXPECTED_R12_IMPACT_OUT)
                self.assertTrue(all(op == "list" for op, _ in r["ops"]))
                outs.append(r)
        self.assertEqual(outs[0]["out"]["data"], outs[1]["out"]["data"], "schema 1 and schema 2 must give identical impact plan")
        self.assert_js_model_parity(outs)

        db, um = r12_fixture(2)
        meta = self.meta_for(db, EPOCH, uid_map=um)
        bad = make_refs_req("delete", ["A:u2"])
        bad["data"]["allowed"] = True
        rb = self.run_refs(db, bad, metadata=meta, loaded_mode="none")
        d = self.assert_envelope(rb["out"], kind="error")
        self.assertEqual(d["code"], "INVALID_REQUEST")
        self.assertEqual(d["writes"], 0)
        self.assertEqual(rb["ops"], [])

    def test_02_strict_request_envelope_dupkeys_unknown_illegal_ids(self) -> None:
        db, um = r12_fixture(2)
        meta = self.meta_for(db, EPOCH, uid_map=um)
        good = make_refs_req("delete", ["A:u2"])
        good_draft = draft_ref("video", "service", "4", binding="fixed", active=True, uid="A:u2", locator=2)
        r_ok = self.run_refs(db, make_refs_req("delete", ["A:u2"], draftRefs=[good_draft]), metadata=meta, loaded_mode="none")
        self.assertEqual(self.assert_envelope(r_ok["out"])["allowed"], False)

        bad: list[str] = []
        s = json.dumps(good)
        bad += [
            s.replace('"v": 1', '"v": 1, "v": 1', 1),
            s.replace('"op": "delete"', '"op": "delete", "op": "delete"', 1),
            s.replace('"savedRevision": 12', '"savedRevision": 12, "savedRevision": 12', 1),
            s.replace('"draftRefs": []', '"draftRefs": [], "draftRefs": []', 1),
            "",
            "{broken",
            "{}{}",
            "[" + s + "]",
            json.dumps(good["data"]),
        ]
        for key in ("v", "method", "kind", "data"):
            d = copy.deepcopy(good)
            d.pop(key)
            bad.append(json.dumps(d))
        for mut in (
            lambda d: d.update(extra=1),
            lambda d: d.update(v=2),
            lambda d: d.update(v=True),
            lambda d: d.update(method="snapshot.read"),
            lambda d: d.update(kind="response"),
        ):
            d = copy.deepcopy(good)
            mut(d)
            bad.append(json.dumps(d))
        for k in make_refs_req()["data"].keys():
            d = copy.deepcopy(good)
            d["data"].pop(k)
            bad.append(json.dumps(d))
        for mut in (
            lambda d: d.update(unknownKey=1),
            lambda d: d.update(allowed=False),
            lambda d: d.update(snapshotId=""),
            lambda d: d.update(snapshotId="bad id"),
            lambda d: d.update(snapshotId="a/b"),
            lambda d: d.update(snapshotId="."),
            lambda d: d.update(snapshotId="x" * 129),
            lambda d: d.update(snapshotId=None),
            lambda d: d.update(op="delete_all"),
            lambda d: d.update(op=None),
            lambda d: d.update(op=1),
            lambda d: d.update(subjects=[]),
            lambda d: d.update(subjects=[""]),
            lambda d: d.update(subjects=["bad uid"]),
            lambda d: d.update(subjects=["A:u2", "A:u2"]),
            lambda d: d.update(subjects=[1]),
            lambda d: d.update(subjects="A:u2"),
            lambda d: d.update(subjects=["U" + str(i) for i in range(513)]),
            lambda d: d.update(candidateId=""),
            lambda d: d.update(candidateId="bad/cand"),
            lambda d: d.update(candidateId=7),
            lambda d: d.update(nextEdition="tiny"),
            lambda d: d.update(nextEdition=1),
            lambda d: d.update(draftRefs={}),
            lambda d: d.update(draftRefs=[1]),
        ):
            d = copy.deepcopy(good)
            mut(d["data"])
            bad.append(json.dumps(d))

        for mut in (
            lambda e: e.pop("bootId"),
            lambda e: e.update(extra=1),
            lambda e: e.update(savedRevision="12"),
            lambda e: e.update(savedRevision=-1),
            lambda e: e.update(bootId=""),
            lambda e: e.update(bootId="B\n1"),
            lambda e: e.update(bootId="B" * 129),
            lambda e: e.update(resourceDigest=""),
            lambda e: e.update(capabilityDigest="cap\x07"),
            lambda e: e.update(loadedRevision="12"),
            lambda e: e.update(runEpoch=1.5),
            lambda e: e.update(wanEpoch=True),
        ):
            d = copy.deepcopy(good)
            mut(d["data"]["epoch"])
            bad.append(json.dumps(d))

        ec_missing = make_refs_req("edition.change", [], nextEdition=None)
        bad.append(json.dumps(ec_missing))
        ec_bad_ed = make_refs_req("edition.change", [], nextEdition="lite2")
        bad.append(json.dumps(ec_bad_ed))
        for op in ("delete", "batch.delete", "profile.remove", "profile.purge", "subscription.refresh"):
            bad.append(json.dumps(make_refs_req(op, [])))

        ok_dr = draft_ref("video", "service", "4", binding="fixed", active=True, uid="A:u2", locator=2)
        dr_variants = []
        d0 = copy.deepcopy(ok_dr)
        d0["extra"] = 1
        dr_variants.append(d0)
        for k in ok_dr:
            dd = copy.deepcopy(ok_dr)
            dd.pop(k)
            dr_variants.append(dd)
        for patch in (
            {"owner": "bad owner"},
            {"owner": "a|b"},
            {"role": "a|b"},
            {"family": 4},
            {"family": "v4"},
            {"active": "1"},
            {"binding": "maybe"},
            {"binding": "fixed", "locator": None},
            {"binding": "fixed", "locator": 2.5},
            {"binding": "fixed", "locator": 0},
            {"binding": "direct", "locator": 2, "uid": None},
            {"binding": "reject", "uid": "A:u2"},
            {"binding": "follow", "uid": "A:u2", "locator": None},
            {"binding": "inherit", "locator": 4, "uid": None},
            {"binding": "none", "uid": "A:u2"},
            {"front": "bogus"},
            {"front": "fixed", "frontUid": None},
            {"front": "inherit", "frontUid": "A:u8"},
            {"front": "none", "frontUid": "A:u8"},
            {"uid": "a b"},
            {"frontUid": "a/b"},
        ):
            dd = copy.deepcopy(ok_dr)
            dd.update(patch)
            dr_variants.append(dd)
        for item in dr_variants:
            bad.append(json.dumps(make_refs_req("delete", ["A:u2"], draftRefs=[item])))
        dup_slots = [ok_dr, copy.deepcopy(ok_dr)]
        bad.append(json.dumps(make_refs_req("delete", ["A:u2"], draftRefs=dup_slots)))

        for raw in bad:
            with self.subTest(raw=raw[:90]):
                r = self.run_refs(db, metadata=meta, stdin_raw=raw, loaded_mode="none")
                d = self.assert_envelope(r["out"], kind="error")
                self.assertEqual(set(d.keys()), set(FAULT_KEYS), json.dumps(d))
                self.assertEqual(d["code"], "INVALID_REQUEST", raw[:200])
                self.assertEqual(d["writes"], 0)
                self.assertIs(type(d["writes"]), int)
                self.assertIsNone(d["requestId"])
                self.assertEqual(d["retry"], "preview")
                self.assertEqual(r["ops"], [], f"invalid request reached dbus: {raw[:120]}")

    def test_03_cli_sourced_busybox_dash_entry_equivalence(self) -> None:
        db, um = r12_fixture(2)
        meta = self.meta_for(db, EPOCH, uid_map=um)
        req = make_refs_req("delete", ["A:u2"])
        base = self.run_refs(db, req, metadata=meta, shell_kind="dash" if self.dash_bin else "default")
        self.assertEqual(base["raw"], self.run_refs(db, req, metadata=meta, use_sourced_fn=True, shell_kind="dash" if self.dash_bin else "default")["raw"])
        self.assertEqual(base["raw"], self.run_refs(db, req, metadata=meta, shell_kind="default")["raw"])
        self.assertEqual(base["raw"], self.run_refs(db, req, metadata=meta, use_sourced_fn=True)["raw"])
        if self.busybox:
            self.assertEqual(base["raw"], self.run_refs(db, req, metadata=meta, shell_kind="busybox")["raw"])
            self.assertEqual(base["raw"], self.run_refs(db, req, metadata=meta, shell_kind="busybox", use_sourced_fn=True)["raw"])

        with tempfile.TemporaryDirectory(prefix="fss4_src_check_") as tmp:
            tp = Path(tmp)
            fd = FastDbus(tp / "d", db)
            env = self.shell_env_base(tp, fd)
            proc = subprocess.run(["sh", "-c", '. "$1"', "sh", to_posix(REFS_SH)], input=b"", capture_output=True, env=env, timeout=30)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")
            self.assertEqual(proc.stderr, b"")
            self.assertEqual(fd.read_ops(), [])

        for bad_arg in (["snapshot.read"], ["refs.apply"], ["refs.plan", "extra"]):
            r = self.run_refs(db, metadata=meta, cli_args=bad_arg, loaded_mode="none")
            d = self.assert_envelope(r["out"], kind="error")
            self.assertEqual(d["code"], "INVALID_REQUEST")
            self.assertEqual(d["writes"], 0)
            self.assertEqual(r["ops"], [])

        r_fail = self.run_refs(db, req, metadata=meta, extra_env={"MOCK_DBUS_FAIL_PREFIX": "fss_node_"})
        df = self.assert_envelope(r_fail["out"], kind="error")
        self.assertEqual(df["writes"], 0)
        self.assertTrue(all(op == "list" for op, _ in r_fail["ops"]))

    def test_04_two_pass_conflict_external_mutation_returns_conflict(self) -> None:
        db, um = r12_fixture(2)
        meta = self.meta_for(db, EPOCH, uid_map=um)
        # Hook during snapshot.read second pass (list calls 20-28) and during refs post pass (>29).
        for call_n in (21, 31):
            body = 'printf "ss_basic_shunt_default_node=8\\n" >> "$MOCK_QDIR/list_ss_basic_.txt"'
            r = self.run_refs(db, make_refs_req("delete", ["A:u2"]), metadata=meta, mutate_hooks={call_n: body})
            d = self.assert_envelope(r["out"], kind="error")
            self.assertEqual(d["code"], "CONFLICT", json.dumps(d))
            self.assertEqual(d["writes"], 0)
            self.assertEqual(d["retry"], "preview")
            self.assertTrue(all(op == "list" for op, _ in r["ops"]))

    def test_05_s106_05_same_number_different_source_identity_mismatch(self) -> None:
        db, um = r12_fixture(2)
        # Replace locator 8 with B:u8 (different native identity and source).
        b8 = node_spec(8, "u8b", 3, source="B")
        db["fss_node_8"] = T.b64e(json.dumps(b8, separators=(",", ":")))
        um2 = [e for e in um if e["locator"] != 8] + [{"locator": 8, "uid": "B:u8", "source": "B", "identity": "u8b"}]

        # A) Browser draft fixed ref still carries old uid A:u8 at locator 8 -> must not auto-bind to B:u8.
        dr = draft_ref("bk", "backup", "both", binding="fixed", active=True, uid="A:u8", locator=8)
        req = make_refs_req("delete", ["A:u2"], draftRefs=[dr])
        r_a = self.run_refs(db, req, uid_map=um2)
        da = self.assert_envelope(r_a["out"])
        self.assert_response_shape(da)
        bk_draft = [i for i in da["impacts"] if i["view"] == "draft" and i["owner"] == "bk"]
        self.assertTrue(bk_draft, json.dumps(da["impacts"]))
        self.assertTrue(any(i["reason"] == "IDENTITY_MISMATCH" and i["status"] == "blocked" for i in bk_draft))
        self.assertTrue(all(i["path"] != ["B:u8"] for i in bk_draft))
        codes = [i["code"] for i in da["issues"] if i["code"] == "IDENTITY_MISMATCH"]
        self.assertTrue(codes)
        auto_bind = any(i["path"] == ["B:u8"] and i["reason"] in ("REPLACED", "IN_USE") for i in bk_draft)
        self.assertEqual({"code": "IDENTITY_MISMATCH", "autoBind": auto_bind}, {"code": "IDENTITY_MISMATCH", "autoBind": False})

        # B) Metadata roleBindings expected A:u8 for def fallback while fallback slot now resolves to B:u8 uid.
        db_b = dict(db)
        db_b["fss_node_current"] = "2"
        # Make slot def fallback have uid B:u8 by pointing default node to 8 with no stale identity shadow.
        db_b["ss_basic_shunt_default_node"] = "8"
        db_b["ss_basic_shunt_default_node_identity"] = "u8b"
        um_b = um2
        meta_b = self.meta_for(db_b, EPOCH, uid_map=um_b, extra={"roleBindings": [{"owner": "def", "role": "fallback", "family": "both", "uid": "A:u8"}]})
        req_b = make_refs_req("edition.change", [], nextEdition="full")
        r_b = self.run_refs(db_b, req_b, metadata=meta_b, uid_map=um_b)
        d_b = self.assert_envelope(r_b["out"])
        self.assertFalse(d_b["allowed"])
        def_saved = [i for i in d_b["impacts"] if i["view"] == "saved" and i["owner"] == "def"]
        self.assertTrue(any(i["reason"] == "IDENTITY_MISMATCH" and i["status"] == "blocked" for i in def_saved), json.dumps(def_saved))
        mism_iss = [i for i in d_b["issues"] if i["code"] == "IDENTITY_MISMATCH" and i["expected"] == "A:u8"]
        self.assertTrue(mism_iss)
        self.assertTrue(all(i["observed"] == "B:u8" for i in mism_iss))

        # C) subscription.refresh incoming same locator 8 with different identity must keep old data and block.
        db_c, um_c = r12_fixture(2)
        sim_c = {"refreshResult": {"status": "ok", "profile": "A", "nodes": [{"locator": 8, "identity": "u8b", "source": "A", "type": 3}]}}
        r_c = self.run_refs(db_c, make_refs_req("subscription.refresh", ["A"]), uid_map=um_c, sim=sim_c)
        d_c = self.assert_envelope(r_c["out"])
        self.assertFalse(d_c["allowed"])
        self.assertIn("IDENTITY_MISMATCH", [i["code"] for i in d_c["issues"]])
        self.assertTrue(any(i["reason"] == "IDENTITY_MISMATCH" and i["status"] == "blocked" for i in d_c["impacts"]))

        # D) 106-B4 + 106-B5: A:u8 and B:u8 have IDENTICAL _identity "u8" in different sources;
        # both remain ready in snapshot, and object-form roleBindings {"def|fallback|both": {"uid": "A:u8"}} catches B:u8 at locator 8!
        nodes_d = [node_spec(2, "u8", 4, source="A"), node_spec(8, "u8", 3, source="B"), node_spec(41, "u41", 8, source="A")]
        um_d = [
            {"locator": 2, "uid": "A:u8", "source": "A", "identity": "u8"},
            {"locator": 8, "uid": "B:u8", "source": "B", "identity": "u8"},
            {"locator": 41, "uid": "A:u41", "source": "A", "identity": "u41"},
        ]
        db_d, _ = build_fixture(nodes_d, 2, kv_extra={
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u8",
            "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8",
            "fss_node_failover_backup": "8", "fss_node_failover_identity": "u8",
        }, uid_map=um_d)
        meta_d = self.meta_for(db_d, EPOCH, uid_map=um_d, extra={"roleBindings": {"def|fallback|both": {"uid": "A:u8"}}})
        r_d = self.run_refs(db_d, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta_d, uid_map=um_d)
        dd = self.assert_envelope(r_d["out"])
        self.assertFalse(dd["allowed"])
        self.assertEqual([n["state"] for n in r_d["model_input"]["saved"]["nodes"]], ["ready", "ready", "ready"])
        self.assertEqual([n["uid"] for n in r_d["model_input"]["saved"]["nodes"]], ["A:u8", "B:u8", "A:u41"])
        def_d = [i for i in dd["impacts"] if i["view"] == "saved" and i["owner"] == "def"]
        self.assertTrue(any(i["reason"] == "IDENTITY_MISMATCH" and i["status"] == "blocked" for i in def_d), json.dumps(def_d))
        self.assert_js_model_parity([r_a, r_b, r_c, r_d])

    def test_06_s106_06_reorder_rename_renumber_uid_stable_and_schema_parity(self) -> None:
        db, um = r12_fixture(2)
        doc8 = T.decode_node_b64(db, 8)
        cd_orig = T.decode_node_b64(r12_fixture(2)[0], 8)
        doc8["name"] = "Local-Alias-Kept-999"
        doc8["_id"] = "9"
        del db["fss_node_8"]
        db["fss_node_9"] = T.b64e(json.dumps(doc8, separators=(",", ":")))
        db["fss_node_order"] = "41,9,2"
        db["fss_node_failover_backup"] = "9"
        db["fss_node_failover_identity"] = "u8"
        um2 = [dict(e, locator=9) if e["uid"] == "A:u8" else e for e in um]
        meta = self.meta_for(db, EPOCH, uid_map=um2)
        r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta, uid_map=um2)
        d = self.assert_envelope(r["out"])
        self.assert_response_shape(d)
        self.assertTrue(d["allowed"], json.dumps(d)[:800])
        n8 = [n for n in r["model_input"]["saved"]["nodes"] if n["uid"] == "A:u8"]
        self.assertEqual(len(n8), 1)
        self.assertEqual(n8[0]["locator"], 9)
        orig_cd = [n["connectionDigest"] for n in self.snapshot_read(T.r12_db(2), 2, self.meta_for(T.r12_db(2)))["data"]["nodes"] if n["uid"] == "A:u8"][0]
        self.assertEqual(n8[0]["connectionDigest"], orig_cd)
        alias_kept = T.decode_node_b64(db, 9)["name"] == "Local-Alias-Kept-999"
        self.assertEqual({"uid": n8[0]["uid"], "locator": n8[0]["locator"], "aliasKept": alias_kept},
                         {"uid": "A:u8", "locator": 9, "aliasKept": True})

        # Pure graph_ref_targets jq vs JS identical on this saved view.
        view = r["model_input"]["saved"]
        inp = {"view": view, "rb": {}, "au": "0", "ed": "full"}
        q_targets = self.run_pure("graph_ref_targets(.view; .rb; .au; .ed)", inp)
        js_targets = self.run_js("CUSTOM:R.graphRefTargets(input.view, input.rb, input.au, input.ed)", inp)
        self.assertEqual(q_targets, js_targets)
        bk_t = [t for t in q_targets if t["owner"] == "bk"][0]
        self.assertEqual((bk_t["locator"], bk_t["path"]), (9, ["A:u8"]))

    def test_07_s106_07_system_switch_fixed_follow_backup_ipv6_independent(self) -> None:
        db, um = r12_fixture(2)
        meta = self.meta_for(db, EPOCH, uid_map=um)
        kv_patch = {"fss_node_current": "8", "fss_node_current_identity": "u8"}
        r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta, sim={"kvPatch": kv_patch})
        d = self.assert_envelope(r["out"])
        self.assert_response_shape(d)
        cand_view = r["model_input"]["candidate"]
        q_t = self.run_pure("graph_ref_targets(.view; .rb; .au; .ed)", {"view": cand_view, "rb": {}, "au": "0", "ed": "full"})
        js_t = self.run_js("CUSTOM:R.graphRefTargets(input.view, input.rb, input.au, input.ed)", {"view": cand_view, "rb": {}, "au": "0", "ed": "full"})
        self.assertEqual(q_t, js_t)
        by_owner = {(t["owner"], t["role"], t["family"]): t for t in q_t}
        fixed_loc = by_owner[("def", "fallback", "both")]["locator"]
        follow_loc = by_owner[("rtc", "webrtc", "4")]["locator"]
        indep6_loc = by_owner[("video", "service", "6")]["locator"]
        self.assertEqual({"fixed": fixed_loc, "follow": follow_loc, "independent6": indep6_loc},
                         {"fixed": 2, "follow": 8, "independent6": 41})

        # Same overlay via draftRefs on top of candidate refs.
        base_refs = cand_view["refs"]
        dr = draft_ref("sys", "system", "both", binding="fixed", active=True, uid="A:u2", locator=2)
        draft_refs = self.run_pure("overlay_draft(.base; .draft)", {"base": base_refs, "draft": [dr]})
        js_draft = self.run_js("CUSTOM:R.overlayDraft(input.base, input.draft)", {"base": base_refs, "draft": [dr]})
        self.assertEqual(draft_refs, js_draft)
        dr_view = dict(cand_view, refs=draft_refs)
        # Overlay sys fixed back to 2 on candidate (sys 8): now sys fixed 2 again while rtc follows sys -> 2.
        q_t2 = self.run_pure("graph_ref_targets(.view; .rb; .au; .ed)", {"view": dr_view, "rb": {}, "au": "0", "ed": "full"})
        rtc2 = [t for t in q_t2 if t["owner"] == "rtc" and t["family"] == "4"][0]
        self.assertEqual(rtc2["locator"], 2)

    def test_08_s106_08_front_inherit_none_fixed_tri_state(self) -> None:
        # Pure view with landing 2 having _dialer_proxy 41, and default dialer also 41 for default-source check.
        nodes = [
            {"uid": "A:u2", "source": "A", "identity": "u2", "locator": 2, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u41", "source": "A", "identity": "u41", "locator": 41, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u8", "source": "A", "identity": "u8", "locator": 8, "type": 4, "state": "ready", "connectionDigest": "c"},
        ]
        extras = {"2": {"ssObfs": "0", "dialerRaw": "41", "dialerIdent": "u41"}, "41": {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""}, "8": {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""}}
        view = {"state": "ready", "nodes": nodes, "refs": [], "issues": [], "extras": extras, "fronts": {}, "kvFlags": {"mode": "7", "defFrontLoc": None}}
        cases = [
            ("", draft_ref("video", "service", "4", binding="fixed", active=True, uid="A:u2", locator=2, front="inherit", frontUid=None)),
            ("NONE", draft_ref("video", "service", "4", binding="fixed", active=True, uid="A:u2", locator=2, front="none", frontUid=None)),
            (8, draft_ref("video", "service", "4", binding="fixed", active=True, uid="A:u2", locator=2, front="fixed", frontUid="A:u8")),
        ]
        effs, collapsed = [], []
        for raw, ref in cases:
            q = self.run_pure("effective_front(.view; .r; .au; .ed)", {"view": view, "r": ref, "au": "0", "ed": "full"})
            js = self.run_js("CUSTOM:R.effectiveFront(input.view, input.r, input.au, input.ed)", {"view": view, "r": ref, "au": "0", "ed": "full"})
            self.assertEqual(q, js)
            effs.append(q["effective"])
            collapsed.append(q["collapsed"])
        self.assertEqual({"effective": effs, "collapsed": any(collapsed)}, {"effective": [41, None, 8], "collapsed": False})

        # M1: ss_basic_shunt_default_dialer_node (defFrontLoc) applies to def only and MUST NOT leak onto video/sys.
        view2 = copy.deepcopy(view)
        view2["extras"]["2"]["dialerRaw"] = ""
        view2["kvFlags"]["defFrontLoc"] = 41
        def_fixed_ref = draft_ref("def", "fallback", "both", binding="fixed", uid="A:u2", locator=2, front="fixed", frontUid="A:u41")
        sys_inherit_ref = draft_ref("sys", "system", "both", binding="fixed", uid="A:u2", locator=2, front="inherit", frontUid=None)
        v4_fixed_front = draft_ref("video", "service", "4", binding="fixed", uid="A:u2", locator=2, front="fixed", frontUid="A:u8")
        v6_inherit_ref = draft_ref("video", "service", "6", binding="inherit", uid=None, locator=None, front="inherit", frontUid=None)
        view2["refs"] = [def_fixed_ref, sys_inherit_ref, v4_fixed_front, v6_inherit_ref]
        for non_def_ref in (cases[0][1], sys_inherit_ref):
            q_nd = self.run_pure("effective_front(.view; .r; .au; .ed)", {"view": view2, "r": non_def_ref, "au": "0", "ed": "full"})
            j_nd = self.run_js("CUSTOM:R.effectiveFront(input.view, input.r, input.au, input.ed)", {"view": view2, "r": non_def_ref, "au": "0", "ed": "full"})
            self.assertEqual(q_nd, j_nd)
            self.assertIsNone(q_nd["effective"], f"defFrontLoc leaked onto {non_def_ref['owner']}")
        q_def_self = self.run_pure("effective_front(.view; .r; .au; .ed)", {"view": view2, "r": def_fixed_ref, "au": "0", "ed": "full"})
        j_def_self = self.run_js("CUSTOM:R.effectiveFront(input.view, input.r, input.au, input.ed)", {"view": view2, "r": def_fixed_ref, "au": "0", "ed": "full"})
        self.assertEqual(q_def_self, j_def_self)
        self.assertEqual(q_def_self["effective"], 41)
        # service family=6 binding=inherit inherits family=4 explicit fixed front.
        q_v6 = self.run_pure("effective_front(.view; .r; .au; .ed)", {"view": view2, "r": v6_inherit_ref, "au": "0", "ed": "full"})
        j_v6 = self.run_js("CUSTOM:R.effectiveFront(input.view, input.r, input.au, input.ed)", {"view": view2, "r": v6_inherit_ref, "au": "0", "ed": "full"})
        self.assertEqual(q_v6, j_v6)
        self.assertEqual(q_v6["effective"], 8)

        # Snapshot level three raw dialer values keep separate binding/front modes.
        for raw, exp_front in (("", "inherit"), ("NONE", "none"), ("8", "fixed")):
            db, um = r12_fixture(2)
            db["ss_basic_shunt_default_dialer_node"] = raw
            if raw == "8":
                db["ss_basic_shunt_default_dialer_node_identity"] = "u8"
            s = self.snapshot_read(db, 2, self.meta_for(db, uid_map=um))
            fref = [r for r in s["data"]["refs"] if r["owner"] == "def"][0]
            self.assertEqual(fref["front"], exp_front)

    def test_09_binding_taxonomy_and_empty_backup_no_backfill(self) -> None:
        db, um = r12_fixture(2)
        rules = [
            {"id": "r_fixed", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit"},
            {"id": "r_follow", "enabled": 1, "target_node_id": "FOLLOW", "ipv6_mode": "reject"},
            {"id": "r_direct", "enabled": 1, "target_node_id": "DIRECT", "ipv6_mode": "direct"},
            {"id": "r_reject", "enabled": 1, "target_node_id": "REJECT", "ipv6_mode": "inherit"},
            {"id": "r_legacy", "enabled": 1, "target_node_id": "", "ipv6_mode": "inherit"},
        ]
        set_rules_b64 = T.b64e(json.dumps(rules, separators=(",", ":")))
        db["ss_basic_shunt_rules"] = set_rules_b64
        db["ss_basic_shunt_default_node"] = "REJECT"
        db["fss_node_failover_backup"] = ""
        db["fss_node_failover_identity"] = ""
        um2 = um
        meta = self.meta_for(db, uid_map=um2)
        r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta, uid_map=um2)
        d = self.assert_envelope(r["out"])
        self.assert_response_shape(d)
        saved_refs = r["model_input"]["saved"]["refs"]
        bindings = {x["binding"] for x in saved_refs}
        self.assertTrue({"fixed", "follow", "legacy", "direct", "reject", "none", "inherit"}.issubset(bindings), bindings)
        bk = [x for x in saved_refs if x["owner"] == "bk"][0]
        self.assertEqual((bk["binding"], bk["uid"], bk["locator"]), ("none", None, None))
        for x in saved_refs:
            if x["binding"] in ("direct", "reject", "none", "follow", "legacy", "inherit"):
                self.assertIsNone(x["locator"])
                self.assertIsNone(x["uid"])
        q_t = self.run_pure("graph_ref_targets(.view; .rb; .au; .ed)", {"view": r["model_input"]["saved"], "rb": {}, "au": "0", "ed": "full"})
        js_t = self.run_js("CUSTOM:R.graphRefTargets(input.view, input.rb, input.au, input.ed)", {"view": r["model_input"]["saved"], "rb": {}, "au": "0", "ed": "full"})
        self.assertEqual(q_t, js_t)

    def test_10_s106_11_duplicate_identity_ambiguous_needs_confirmation(self) -> None:
        for schema in (2, 1):
            with self.subTest(schema=schema):
                nodes = [
                    node_spec(2, "u2", 4, source="A", extra={"name": "same-alias"}),
                    node_spec(8, "u2", 4, source="A", extra={"name": "same-alias"}),
                    node_spec(41, "u41", 8, source="A"),
                ]
                um = [
                    {"locator": 2, "uid": "A:u2", "source": "A", "identity": "u2"},
                    {"locator": 8, "uid": "A:u2b", "source": "A", "identity": "u2"},
                    {"locator": 41, "uid": "A:u41", "source": "A", "identity": "u41"},
                ]
                kv = {
                    "ss_basic_mode": "7",
                    "ssconf_basic_node" if schema == 1 else "fss_node_current": "2",
                    "ss_basic_shunt_default_node": "2",
                }
                db, um = build_fixture(nodes, schema, kv_extra=kv, uid_map=um)
                meta = self.meta_for(db, uid_map=um)
                s = self.snapshot_read(db, schema, meta, T.make_request(schema))
                self.assertEqual(s["data"]["state"], "needs_review")
                self.assertIn("AMBIGUOUS_IDENTITY", [i["code"] for i in s["data"]["issues"]])

                r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta, uid_map=um)
                d = self.assert_envelope(r["out"])
                self.assert_response_shape(d)
                self.assertFalse(d["allowed"])
                codes = [i["code"] for i in d["issues"]]
                self.assertIn("AMBIGUOUS_IDENTITY", codes)
                total_writes = sum(i["writes"] for i in d["issues"])
                summary = {"code": "AMBIGUOUS", "confirmation": s["data"]["state"] == "needs_review", "writes": total_writes}
                self.assertEqual(summary, {"code": "AMBIGUOUS", "confirmation": True, "writes": 0})
                self.assert_js_model_parity([r])

    def test_11_s106_12_corrupt_missing_dup_order_no_autorepair(self) -> None:
        base, um = r12_fixture(2)
        variants = []
        db1 = dict(base)
        db1["fss_node_8"] = "!!!not-valid-base64!!!"
        variants.append(("base64", db1, "CORRUPT_BASE64"))

        db2 = dict(base)
        db2["fss_node_order"] = "2,8,2,41"
        variants.append(("duplicate_order", db2, "DUPLICATE_ORDER"))

        db3 = dict(base)
        del db3["fss_node_8"]
        variants.append(("missing_node", db3, "MISSING_NODE"))

        db4 = dict(base)
        del db4["fss_node_order"]
        variants.append(("missing_index", db4, "ORDER_MISSING"))

        db5 = dict(base)
        db5["ss_basic_shunt_rules"] = "%%%bad-rules%%%"
        variants.append(("corrupt_rules", db5, "CORRUPT_RULES"))

        results = []
        for label, db_c, exp_code in variants:
            with self.subTest(variant=label):
                meta_c = self.meta_for(db_c, uid_map=um)
                before_bytes = dict(db_c)
                s1 = self.snapshot_read(db_c, 2, meta_c)
                self.assertNotEqual(s1["data"]["state"], "ready", label)
                self.assertIn(exp_code, [i["code"] for i in s1["data"]["issues"]])
                r = self.run_refs(db_c, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta_c, uid_map=um)
                d = self.assert_envelope(r["out"])
                self.assert_response_shape(d)
                self.assertFalse(d["allowed"], label)
                codes = [i["code"] for i in d["issues"]]
                self.assertIn(exp_code, codes)
                self.assertTrue(all(i["writes"] == 0 for i in d["issues"]))
                self.assertEqual(db_c, before_bytes)
                s2 = self.snapshot_read(db_c, 2, meta_c)
                self.assertEqual(s2, s1, "second read changed state -> auto-repair suspected")
                results.append(r)
        self.assert_js_model_parity(results)

    def test_12_s106_17_profile_remove_unbind_local_vs_purge_shared_front(self) -> None:
        # Profile A owns shared front 41 and node 8. Node 2 belongs to profile B.
        nodes = [
            node_spec(2, "u2b", 4, source="B"),
            node_spec(8, "u8", 4, source="A"),
            node_spec(41, "u41", 4, source="A"),
            node_spec(3, "u3c", 4, source="C", extra={"_dialer_proxy": "41", "_dialer_proxy_identity": "u41"}),
        ]
        rules = [
            {"id": "R1", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2b",
             "dialer_node_id": "41", "dialer_node_identity": "u41", "ipv6_mode": "reject"},
            {"id": "R2", "enabled": 1, "target_node_id": "3", "target_node_identity": "u3c",
             "dialer_node_id": "", "ipv6_mode": "reject"},
        ]
        kv = {
            "ss_basic_mode": "7",
            "fss_node_current": "2", "fss_node_current_identity": "u2b",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2b",
            "ss_failover_s4_3": "",
        }
        db, um = build_fixture(nodes, 2, rules=rules, kv_extra=kv)

        # cleanup = false -> profile.remove default unbind to local keeps nodes and uids.
        r_keep = self.run_refs(db, make_refs_req("profile.remove", ["A"]), uid_map=um)
        dk = self.assert_envelope(r_keep["out"])
        self.assert_response_shape(dk)
        self.assertTrue(dk["allowed"], json.dumps(dk)[:600])
        self.assertTrue(dk["requiresConfirm"])
        self.assertTrue(any(i["reason"] == "UNBIND_TO_LOCAL" for i in dk["impacts"]))
        self.assertFalse(any(i["reason"] == "IN_USE" for i in dk["impacts"]))
        um_uids_before = {e["uid"] for e in um}
        retained_uids = {n["uid"] for n in r_keep["model_input"]["saved"]["nodes"] if n["uid"]}
        retained_uid_ok = um_uids_before.issubset(retained_uids)
        self.assertTrue(retained_uid_ok)

        # cleanup = true -> profile.purge deletes profile A nodes incl shared front 41; two consumers R1 and R2 break.
        r_purge = self.run_refs(db, make_refs_req("profile.purge", ["A"]), uid_map=um)
        dp = self.assert_envelope(r_purge["out"])
        self.assert_response_shape(dp)
        self.assertFalse(dp["allowed"])
        r1_saved = [i for i in dp["impacts"] if i["view"] == "saved" and i["owner"] == "R1"]
        r2_saved = [i for i in dp["impacts"] if i["view"] == "saved" and i["owner"] == "R2"]
        self.assertEqual(len(r1_saved), 1)
        self.assertEqual(len(r2_saved), 1)
        self.assertEqual(r1_saved[0]["status"], "blocked")
        self.assertEqual(r1_saved[0]["reason"], "IN_USE")
        self.assertEqual(r2_saved[0]["reason"], "IN_USE")
        # Both paths ordered outermost front first: shared front 41 first.
        self.assertEqual(r1_saved[0]["path"][0], "A:u41")
        self.assertEqual(r2_saved[0]["path"][0], "A:u41")
        consumers = len({i["owner"] for i in dp["impacts"] if i["view"] == "saved" and i["owner"] in ("R1", "R2") and i["status"] == "blocked"})
        first_reason = r1_saved[0]["reason"]
        self.assertEqual({"retainedUid": retained_uid_ok, "onCleanup": first_reason, "consumers": consumers},
                         {"retainedUid": True, "onCleanup": "IN_USE", "consumers": 2})

        # Pure repair options: retain/replace/local/pause subsets valid and present per context.
        q_opts = self.run_pure("repair_options(.op; true)", {"op": "profile.remove"})
        js_opts = self.run_js("CUSTOM:R.repairOptions(input)", "profile.remove")
        self.assertEqual(q_opts, js_opts)
        self.assertTrue({"retain", "local", "pause"}.issubset(q_opts))
        opts_all = self.run_pure("repair_options(.op; true)", {"op": "profile.purge"})
        self.assertTrue({"retain", "replace", "local", "pause"}.issubset(opts_all))
        self.assert_js_model_parity([r_keep, r_purge])

    def test_13_s106_18_webrtc_dangling_paused_rule_no_silent_follow(self) -> None:
        db, um = r12_fixture(2)
        del db["fss_node_41"]
        db["fss_node_order"] = "2,8"
        um2 = [e for e in um if e["locator"] != 41]
        rules = [
            {"id": "video", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit"},
            {"id": "R2", "enabled": 0, "target_node_id": "41", "ipv6_mode": "inherit"},
        ]
        db["ss_basic_shunt_rules"] = T.b64e(json.dumps(rules, separators=(",", ":")))
        db["ss_basic_block_webrtc"] = "1"
        db["ss_basic_block_webrtc_action"] = "proxy"
        db["ss_basic_block_webrtc_node"] = "41"
        db["ss_basic_block_webrtc_node_identity"] = ""
        db["ss_basic_block_webrtc_ipv6"] = "0"
        meta = self.meta_for(db, uid_map=um2)
        r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta, uid_map=um2)
        d = self.assert_envelope(r["out"])
        self.assert_response_shape(d)
        self.assertFalse(d["allowed"])
        rtc_imp = [i for i in d["impacts"] if i["owner"] == "rtc" and i["family"] == "4"]
        self.assertTrue(rtc_imp)
        active_status = rtc_imp[0]["status"]
        rtc_ref = [x for x in r["model_input"]["saved"]["refs"] if x["owner"] == "rtc" and x["family"] == "4"][0]
        silent_follow = rtc_ref["binding"] != "fixed" or any(i["path"] == ["A:u2"] for i in rtc_imp)
        report_paused = any(i["owner"] == "R2" for i in d["impacts"])
        paused_imp = [i for i in d["impacts"] if i["owner"] == "R2"][0]
        self.assertEqual(paused_imp["status"], "paused")
        self.assertEqual({"active": active_status, "reportPaused": report_paused, "silentFollow": silent_follow},
                         {"active": "blocked", "reportPaused": True, "silentFollow": False})
        self.assertEqual(rtc_imp[0]["reason"], "REFERENCE_DANGLING")
        self.assertEqual(rtc_imp[0]["path"], ["loc:41"])
        self.assert_js_model_parity([r])

        # Inactive/disabled ref affected by deletion is listed as paused and does NOT block deletion.
        nodes = [node_spec(2, "u2", 4), node_spec(8, "u8", 4)]
        rules_dis = [{"id": "offRule", "enabled": 0, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit"}]
        kv_dis = {
            "ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8",
            "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8",
            "fss_node_failover_backup": "",
        }
        db_d, um_d = build_fixture(nodes, 2, rules=rules_dis, kv_extra=kv_dis)
        r_d = self.run_refs(db_d, make_refs_req("delete", ["A:u2"]), uid_map=um_d)
        dd = self.assert_envelope(r_d["out"])
        self.assertTrue(dd["allowed"], json.dumps(dd)[:800])
        off_imp = [i for i in dd["impacts"] if i["owner"] == "offRule" and i["family"] == "4"]
        self.assertEqual(len(off_imp), 2)
        self.assertTrue(all(i["status"] == "paused" for i in off_imp))
        self.assert_js_model_parity([r_d])

    def test_14_s106_19_chain_depth_8_9_cycle_and_outermost_path(self) -> None:
        def make_chain_view(locs: list[int]) -> dict:
            nodes, extras = [], {}
            for i, loc in enumerate(locs):
                nodes.append({"uid": f"A:u{loc}", "source": "A", "identity": f"u{loc}", "locator": loc, "type": 4, "state": "ready", "connectionDigest": "c"})
                nxt = str(locs[i + 1]) if i + 1 < len(locs) else ""
                extras[str(loc)] = {"ssObfs": "0", "dialerRaw": nxt, "dialerIdent": (f"u{locs[i + 1]}" if nxt else "")}
            return {"state": "ready", "nodes": nodes, "refs": [], "issues": [], "extras": extras, "fronts": {}, "kvFlags": {"mode": "7"}}

        v8 = make_chain_view([2, 101, 102, 103, 104, 105, 106, 107])
        v9 = make_chain_view([2, 101, 102, 103, 104, 105, 106, 107, 108])
        vcyc = make_chain_view([2, 8])
        vcyc["extras"]["2"]["dialerRaw"] = "8"
        vcyc["extras"]["2"]["dialerIdent"] = "u8"
        vcyc["extras"]["8"] = {"ssObfs": "0", "dialerRaw": "2", "dialerIdent": "u2"}

        c8 = self.run_pure("expand_node_chain(.view; .loc; \"0\"; \"full\")", {"view": v8, "loc": 2})
        j8 = self.run_js("CUSTOM:R.expandNodeChain(input.view, input.loc, '0', 'full')", {"view": v8, "loc": 2})
        self.assertEqual(c8, j8)
        c9 = self.run_pure("expand_node_chain(.view; .loc; \"0\"; \"full\")", {"view": v9, "loc": 2})
        j9 = self.run_js("CUSTOM:R.expandNodeChain(input.view, input.loc, '0', 'full')", {"view": v9, "loc": 2})
        self.assertEqual(c9, j9)
        self.assertIsNone(c8["code"])
        self.assertEqual(c8["path"], [f"A:u{x}" for x in [107, 106, 105, 104, 103, 102, 101, 2]], "path must be outermost front -> landing")
        self.assertEqual(c9["code"], "CHAIN_DEPTH")

        cc = self.run_pure("expand_node_chain(.view; .loc; \"0\"; \"full\")", {"view": vcyc, "loc": 2})
        jc = self.run_js("CUSTOM:R.expandNodeChain(input.view, input.loc, '0', 'full')", {"view": vcyc, "loc": 2})
        self.assertEqual(cc, jc)
        self.assertEqual(cc["code"], "CHAIN_CYCLE")
        self.assertIn("A:u2", cc["cycle"])
        self.assertEqual({"depthResult": ["ok" if c8["code"] is None else c8["code"], "ok" if c9["code"] is None else c9["code"]], "cycle": cc["code"]},
                         {"depthResult": ["ok", "CHAIN_DEPTH"], "cycle": "CHAIN_CYCLE"})

        # Front dangling and front identity mismatch pure checks.
        v_fd = make_chain_view([2, 55])
        v_fd["extras"]["2"]["dialerRaw"] = "99"
        v_fd["extras"]["2"]["dialerIdent"] = ""
        q_fd = self.run_pure("expand_node_chain(.view; .loc; \"0\"; \"full\")", {"view": v_fd, "loc": 2})
        j_fd = self.run_js("CUSTOM:R.expandNodeChain(input.view, input.loc, '0', 'full')", {"view": v_fd, "loc": 2})
        self.assertEqual(q_fd, j_fd)
        self.assertEqual(q_fd["code"], "FRONT_DANGLING")

        v_idm = make_chain_view([2, 55])
        v_idm["extras"]["2"]["dialerRaw"] = "55"
        v_idm["extras"]["2"]["dialerIdent"] = "wrong-ident"
        q_im = self.run_pure("expand_node_chain(.view; .loc; \"0\"; \"full\")", {"view": v_idm, "loc": 2})
        j_im = self.run_js("CUSTOM:R.expandNodeChain(input.view, input.loc, '0', 'full')", {"view": v_idm, "loc": 2})
        self.assertEqual(q_im, j_im)
        self.assertEqual(q_im["code"], "IDENTITY_MISMATCH")

        # End-to-end refs.plan with cyclic dialer chain on an active rule target.
        db, um = build_fixture(
            [node_spec(2, "u2", 4, extra={"_dialer_proxy": "8", "_dialer_proxy_identity": "u8"}),
             node_spec(8, "u8", 4, extra={"_dialer_proxy": "2", "_dialer_proxy_identity": "u2"})],
            2,
            rules=[{"id": "cycRule", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit"}],
            kv_extra={"ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8", "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8"},
        )
        r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full"), uid_map=um)
        d = self.assert_envelope(r["out"])
        self.assertFalse(d["allowed"])
        self.assertTrue(any(i["owner"] == "cycRule" and i["reason"] == "CHAIN_CYCLE" and i["status"] == "blocked" for i in d["impacts"]))
        self.assertIn("CHAIN_CYCLE", [i["code"] for i in d["issues"]])

        # Depth-9 chain via live _dialer_proxy fields -> refs.plan CHAIN_DEPTH block.
        chain_locs = [20] + [30 + i for i in range(8)]  # 9 nodes total including landing 20
        d_nodes = []
        for i, loc in enumerate(chain_locs):
            nxt = str(chain_locs[i + 1]) if i + 1 < len(chain_locs) else ""
            ex = {"_dialer_proxy": nxt} if nxt else {}
            d_nodes.append(node_spec(loc, f"u{loc}", 4, extra=ex))
        d_nodes.append(node_spec(8, "u8", 4))
        db_dep, um_dep = build_fixture(d_nodes, 2, rules=[
            {"id": "depRule", "enabled": 1, "target_node_id": "20", "target_node_identity": "u20", "ipv6_mode": "reject"}
        ], kv_extra={"ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8", "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8"})
        r_dep = self.run_refs(db_dep, make_refs_req("edition.change", [], nextEdition="full"), uid_map=um_dep)
        d_dep = self.assert_envelope(r_dep["out"])
        self.assertFalse(d_dep["allowed"])
        dep_rows = [i for i in d_dep["impacts"] if i["owner"] == "depRule" and i["view"] == "saved" and i["family"] == "4"]
        self.assertEqual(len(dep_rows), 1)
        self.assertEqual((dep_rows[0]["status"], dep_rows[0]["reason"]), ("blocked", "CHAIN_DEPTH"))
        self.assertLessEqual(len(dep_rows[0]["path"]), 8)
        self.assert_js_model_parity([r, r_dep])

    def test_15_sibling_shared_chain_not_cycle_and_edge_counts(self) -> None:
        nodes = [
            {"uid": "A:u41", "source": "A", "identity": "u41", "locator": 41, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u40", "source": "A", "identity": "u40", "locator": 40, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u2", "source": "A", "identity": "u2", "locator": 2, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u8", "source": "A", "identity": "u8", "locator": 8, "type": 4, "state": "ready", "connectionDigest": "c"},
        ]
        extras = {
            "41": {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""},
            "40": {"ssObfs": "0", "dialerRaw": "41", "dialerIdent": "u41"},
            "2": {"ssObfs": "0", "dialerRaw": "40", "dialerIdent": "u40"},
            "8": {"ssObfs": "0", "dialerRaw": "40", "dialerIdent": "u40"},
        }
        refs = [
            draft_ref("R1", "service", "4", binding="fixed", active=True, uid="A:u2", locator=2, front="inherit"),
            draft_ref("R2", "service", "4", binding="fixed", active=True, uid="A:u8", locator=8, front="inherit"),
        ]
        view = {"state": "ready", "nodes": nodes, "refs": refs, "issues": [], "extras": extras, "fronts": {}, "kvFlags": {"mode": "7"}}
        inp = {"view": view, "rb": {}, "au": "0", "ed": "full"}
        qg = self.run_pure("build_usage_graph(.view; .rb; .au; .ed)", inp)
        jg = self.run_js("CUSTOM:R.buildUsageGraph(input.view, input.rb, input.au, input.ed)", inp)
        self.assertEqual(qg, jg)
        self.assertEqual(qg["paths"]["R1|service|4"], ["A:u41", "A:u40", "A:u2"])
        self.assertEqual(qg["paths"]["R2|service|4"], ["A:u41", "A:u40", "A:u8"])
        self.assertEqual(qg["nodeConsumers"]["A:u40"], ["R1|service|4", "R2|service|4"])
        edge_40_41 = [e for e in qg["edges"] if e["from"] == "A:u40" and e["to"] == "A:u41"]
        self.assertEqual(len(edge_40_41), 1)
        self.assertEqual(edge_40_41[0]["count"], 2, "shared dial edge must count 2 referencing usages")

        # Live refs.plan deleting shared outer front 41 lists both sibling consumers.
        db_nodes = [
            node_spec(41, "u41", 4), node_spec(40, "u40", 4, extra={"_dialer_proxy": "41", "_dialer_proxy_identity": "u41"}),
            node_spec(2, "u2", 4, extra={"_dialer_proxy": "40", "_dialer_proxy_identity": "u40"}),
            node_spec(8, "u8", 4, extra={"_dialer_proxy": "40", "_dialer_proxy_identity": "u40"}),
        ]
        rules = [
            {"id": "R1", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit"},
            {"id": "R2", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8", "ipv6_mode": "inherit"},
        ]
        db, um = build_fixture(db_nodes, 2, rules=rules, kv_extra={
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "DIRECT",
        })
        # Remove node 41 (shared front) only.
        r = self.run_refs(db, make_refs_req("delete", ["A:u41"]), uid_map=um)
        d = self.assert_envelope(r["out"])
        self.assertFalse(d["allowed"])
        for owner in ("R1", "R2"):
            rows = [i for i in d["impacts"] if i["view"] == "saved" and i["owner"] == owner and i["family"] == "4"]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["status"], rows[0]["reason"]), ("blocked", "IN_USE"))
            self.assertEqual(rows[0]["path"][0], "A:u41")
        self.assert_js_model_parity([r])

    def test_16_candidate_replacement_filters_and_keep_old_on_unsafe(self) -> None:
        # Pure view testing list_repair_candidates across every exclusion category.
        specs = [
            (2, "u_sub", 4, ""),
            (61, "c_naive", 6, ""),
            (62, "c_sstls", 0, ""),
            (63, "c_cyc1", 4, "64"),
            (64, "c_cyc2", 4, "63"),
            (65, "c_dep", 4, "201"),
            (66, "c_indir", 4, "2"),
            (67, "c_ok", 4, ""),
        ]
        for n in range(201, 209):
            specs.append((n, f"c_chain{n}", 4, str(n + 1) if n < 208 else ""))
        nodes, extras = [], {}
        for loc, ident, ntype, dial in specs:
            nodes.append({"uid": f"A:{ident}", "source": "A", "identity": ident, "locator": loc, "type": ntype, "state": "ready", "connectionDigest": "c"})
            extras[str(loc)] = {"ssObfs": "tls" if loc == 62 else "0", "dialerRaw": dial, "dialerIdent": ""}
        # Invalid-state node must be excluded as CANDIDATE_MISSING by uid/state rules (uid not assigned to invalid nodes -> pass direct uid test separately).
        r_ref = draft_ref("onlyRule", "service", "4", binding="fixed", active=True, uid="A:u_sub", locator=2, front="inherit")
        view = {"state": "ready", "nodes": nodes, "refs": [r_ref], "issues": [], "extras": extras, "fronts": {}, "kvFlags": {"mode": "7"}}
        q = self.run_pure("list_repair_candidates(.view; .r; .rem; .rb; \"0\"; \"full\")", {"view": view, "r": r_ref, "rem": [2], "rb": {}})
        js = self.run_js("CUSTOM:R.listRepairCandidates(input.view, input.r, input.rem, input.rb, '0', 'full')", {"view": view, "r": r_ref, "rem": [2], "rb": {}})
        self.assertEqual(q, js)
        self.assertIn("A:c_ok", q["candidates"])
        rej = q["rejected"]
        self.assertEqual(rej["A:u_sub"], "CANDIDATE_SELF")
        self.assertEqual(rej["A:c_naive"], "CAPABILITY_LOSS")
        self.assertEqual(rej["A:c_sstls"], "CAPABILITY_LOSS")
        self.assertEqual(rej["A:c_cyc1"], "CHAIN_CYCLE")
        self.assertEqual(rej["A:c_dep"], "CHAIN_DEPTH")
        self.assertEqual(rej["A:c_indir"], "IN_USE")

        # Branch fixed front replacement: front 40 removed while landing 9 stays -> candidate 67 replaces front only.
        f_nodes = [
            {"uid": "A:u9", "source": "A", "identity": "u9", "locator": 9, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u40", "source": "A", "identity": "u40", "locator": 40, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u41f", "source": "A", "identity": "u41f", "locator": 41, "type": 4, "state": "ready", "connectionDigest": "c"},
        ]
        f_extras = {str(l): {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""} for l in (9, 40, 41)}
        f_ref = draft_ref("frontRule", "service", "4", binding="fixed", active=True, uid="A:u9", locator=9, front="fixed", frontUid="A:u40")
        f_view = {"state": "ready", "nodes": f_nodes, "refs": [f_ref], "issues": [], "extras": f_extras, "fronts": {}, "kvFlags": {"mode": "7"}}
        fq = self.run_pure("make_graph(.view; {}; \"0\"; \"full\"; false) as $g | evaluate_candidate($g; .r; .cand; .rem)", {
            "view": f_view, "r": f_ref, "cand": "A:u41f", "rem": [40]})
        fj = self.run_js("CUSTOM:R.listRepairCandidates(input.view, input.r, input.rem, {}, '0', 'full')", {
            "view": f_view, "r": f_ref, "rem": [40]})
        self.assertTrue(fq["ok"])
        self.assertIn("A:u41f", fj["candidates"])
        self.assertEqual(fq["path"][-1], "A:u9")
        self.assertIn("A:u41f", fq["path"])
        self.assertNotIn("A:u40", fq["path"])

        # Live refs.plan candidateId integration with a subject referenced only in saved view (loaded known, not using subject).
        db, um = build_fixture(
            [node_spec(8, "u8", 4), node_spec(5, "u5", 4), node_spec(60, "u60", 4),
             node_spec(61, "c_naive", 6), node_spec(63, "c_cyc1", 4, extra={"_dialer_proxy": "64"}),
             node_spec(64, "c_cyc2", 4, extra={"_dialer_proxy": "63"}),
             node_spec(65, "c_dep", 4, extra={"_dialer_proxy": "201"})] +
            [node_spec(n, f"c_chain{n}", 4, extra={"_dialer_proxy": str(n + 1) if n < 208 else ""}) for n in range(201, 209)],
            2,
            rules=[{"id": "onlySaved", "enabled": 1, "target_node_id": "5", "target_node_identity": "u5", "ipv6_mode": "reject"}],
            kv_extra={"ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8", "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8"},
        )
        # loadedKv without onlySaved rule so loaded runtime does not reference node 5.
        lkv = dict(db)
        lkv["ss_basic_shunt_rules"] = T.b64e("[]")
        uids = {e["locator"]: e["uid"] for e in um}

        # Safe candidate replacement allowed -> requiresConfirm true, path ends in candidate uid, no old subject.
        r_ok = self.run_refs(db, make_refs_req("delete", ["A:u5"], candidateId="A:u60"), uid_map=um, loaded_kv=lkv)
        d_ok = self.assert_envelope(r_ok["out"])
        self.assert_response_shape(d_ok)
        self.assertTrue(d_ok["allowed"], json.dumps(d_ok)[:1000])
        self.assertTrue(d_ok["requiresConfirm"])
        imp_ok = [i for i in d_ok["impacts"] if i["owner"] == "onlySaved" and i["view"] == "saved"]
        self.assertEqual(len(imp_ok), 1)
        self.assertEqual((imp_ok[0]["status"], imp_ok[0]["reason"]), ("changed", "REPLACED"))
        self.assertEqual(imp_ok[0]["path"][-1], "A:u60")
        self.assertNotIn("A:u5", imp_ok[0]["path"])
        self.assertEqual(d_ok["losses"], [])
        self.assertEqual(d_ok["issues"], [])

        cases = [
            ("A:u5", "CANDIDATE_SELF"),
            ("A:ghost", "CANDIDATE_MISSING"),
            (uids[61], "CAPABILITY_LOSS"),
            (uids[63], "CHAIN_CYCLE"),
            (uids[65], "CHAIN_DEPTH"),
        ]
        bad_runs = []
        for cand, exp_reason in cases:
            r_bad = self.run_refs(db, make_refs_req("delete", ["A:u5"], candidateId=cand), uid_map=um, loaded_kv=lkv)
            d_bad = self.assert_envelope(r_bad["out"])
            self.assertFalse(d_bad["allowed"], cand)
            row = [i for i in d_bad["impacts"] if i["owner"] == "onlySaved" and i["view"] == "saved"]
            self.assertEqual(len(row), 1)
            self.assertEqual((row[0]["status"], row[0]["reason"]), ("blocked", exp_reason))
            self.assertEqual(row[0]["path"][-1], "A:u5", "unsafe candidate replaced old ref anyway")
            bad_runs.append(r_bad)
        self.assert_js_model_parity([r_ok] + bad_runs)

    def test_17_capability_matrix_full9_lite6_ss_anytls_and_dbus_switch(self) -> None:
        full_q = self.run_pure("capability_matrix(.ed; .au)", {"ed": "full", "au": "0"})
        full_j = self.run_js("CUSTOM:R.capabilityMatrix(input.ed, input.au)", {"ed": "full", "au": "0"})
        self.assertEqual(full_q, full_j)
        lite_q = self.run_pure("capability_matrix(.ed; .au)", {"ed": "lite", "au": "1"})
        lite_j = self.run_js("CUSTOM:R.capabilityMatrix(input.ed, input.au)", {"ed": "lite", "au": "1"})
        self.assertEqual(lite_q, lite_j)

        full_types = sorted(int(k) for k, v in full_q.items() if v["save"] and v["run"])
        lite_types = sorted(int(k) for k, v in lite_q.items() if v["save"] and v["run"])
        multi = sorted(int(k) for k, v in full_q.items() if v["shunt"] and v["front"] and int(k) != 0)
        self.assertEqual(full_types, [0, 1, 3, 4, 5, 6, 7, 8, 9, 10])
        self.assertEqual(lite_types, [0, 1, 3, 4, 5, 8, 10])
        self.assertEqual((full_q["10"]["shunt"], full_q["10"]["front"]), (True, False))
        full_au0 = self.run_pure("capability_matrix(.ed; .au)", {"ed": "full", "au": "0"})
        full_au1 = self.run_pure("capability_matrix(.ed; .au)", {"ed": "full", "au": "1"})
        self.assertEqual(full_au0["9"]["udp"], False)
        self.assertEqual(full_au1["9"]["udp"], True)
        summary = {
            "full": len(full_types), "lite": len(lite_types), "multi": multi,
            "udp6": full_q["6"]["udp"], "udp9": full_au0["9"]["udp"],
        }
        self.assertEqual(summary, {"full": 10, "lite": 7, "multi": [3, 4, 5, 8], "udp6": False, "udp9": False})

        # SS obfs matrix parity for shunt and front capabilities.
        obfs_list = ["", "0", "http", "tls", "unknown-x"]
        q_ss = self.run_pure("map(cap_for_type(0; .; \"full\"; \"1\"))", obfs_list)
        j_ss = self.run_js("CUSTOM:input.map(function(o){ return R.capForType(0, o, 'full', '1'); })", obfs_list)
        self.assertEqual(q_ss, j_ss)
        for i, ob in enumerate(obfs_list):
            ok = ob in ("", "0", "http")
            self.assertEqual(q_ss[i]["shunt"], ok, ob)
            self.assertEqual(q_ss[i]["front"], ok, ob)
            self.assertEqual(q_ss[i]["run"], True)

        # ss_basic_anytls_udp from DBus list-only read reaches model anytlsUdp.
        for v in ("1", "0"):
            db, um = r12_fixture(2)
            db["ss_basic_anytls_udp"] = v
            r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full"), uid_map=um)
            self.assert_response_shape(r["out"]["data"])
            self.assertEqual(r["model_input"]["anytlsUdp"], v)
            self.assertTrue(all(op == "list" for op, _ in r["ops"]))

    def test_18_edition_change_lite_active_unsupported_and_quarantine_isolation(self) -> None:
        nodes = [
            node_spec(2, "u2", 4),
            node_spec(6, "u6", 6),
            node_spec(7, "u7", 7),
            node_spec(9, "u9", 9),
        ]
        um = [
            {"locator": n["locator"] if "locator" in n else int(n["_id"]), "uid": f"A:{n['_identity']}", "source": "A", "identity": n["_identity"]}
            for n in nodes
        ]
        # Active unsupported case: rule targets type 6 actively.
        rules_act = [{"id": "r6", "enabled": 1, "target_node_id": "6", "target_node_identity": "u6", "ipv6_mode": "inherit"}]
        db_a, um = build_fixture(nodes, 2, rules=rules_act, kv_extra={
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2", "fss_node_failover_backup": "",
            "ss_basic_anytls_udp": "1",
        })
        r_a = self.run_refs(db_a, make_refs_req("edition.change", [], nextEdition="lite"), uid_map=um)
        d_a = self.assert_envelope(r_a["out"])
        self.assert_response_shape(d_a)
        self.assertFalse(d_a["allowed"])
        r6_rows = [i for i in d_a["impacts"] if i["owner"] == "r6" and i["view"] in ("saved", "draft")]
        self.assertTrue(any(i["reason"] == "ACTIVE_UNSUPPORTED" and i["status"] == "blocked" for i in r6_rows))
        self.assertIn("ACTIVE_UNSUPPORTED", [i["code"] for i in d_a["issues"]])
        # useFirst false: impacted r6 path still lands on A:u6, never rewritten to first node.
        use_first = any(i["path"] and i["path"][-1] != "A:u6" for i in r6_rows)
        self.assertEqual({"code": "ACTIVE_UNSUPPORTED", "useFirst": use_first}, {"code": "ACTIVE_UNSUPPORTED", "useFirst": False})
        self.assert_js_model_parity([r_a])

        # Inactive/unreferenced Full-only 6/7/9 -> quarantined & retained, no auto-enable.
        rules_inact = [{"id": "r6", "enabled": 0, "target_node_id": "6", "target_node_identity": "u6", "ipv6_mode": "inherit"}]
        db_i, um_i = build_fixture(nodes, 2, rules=rules_inact, kv_extra={
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2", "fss_node_failover_backup": "",
        })
        r_lite = self.run_refs(db_i, make_refs_req("edition.change", [], nextEdition="lite"), uid_map=um_i)
        d_lite = self.assert_envelope(r_lite["out"])
        self.assertTrue(d_lite["allowed"], json.dumps(d_lite)[:1000])
        self.assertTrue(d_lite["requiresConfirm"])
        q_rows = [i for i in d_lite["impacts"] if i["owner"] == "quarantine"]
        self.assertEqual(len(q_rows), 3)
        isolated_paths = sorted(p for i in q_rows for p in i["path"])
        self.assertEqual(isolated_paths, ["A:u6", "A:u7", "A:u9"])

        r_full = self.run_refs(db_i, make_refs_req("edition.change", [], nextEdition="full"), uid_map=um_i)
        d_full = self.assert_envelope(r_full["out"])
        self.assertTrue(d_full["allowed"])
        nodes_back = [n for n in r_full["model_input"]["saved"]["nodes"] if n["type"] in (6, 7, 9)]
        restored = len(nodes_back)
        enabled_after = rules_inact[0]["enabled"]
        self.assertEqual({"isolated": len(q_rows), "restored": restored, "enabled": enabled_after == 1},
                         {"isolated": 3, "restored": 3, "enabled": False})
        self.assert_js_model_parity([r_lite, r_full])

    def test_19_saved_vs_loaded_reverse_index_and_epoch_separation(self) -> None:
        # Saved rule vRule moved from node 2 to node 9, while loadedKv still has vRule on node 2.
        # savedRevision 13 > loadedRevision 12 (unapplied save) is valid when loaded evidence matches loadedRevision 12.
        nodes = [node_spec(2, "u2", 4), node_spec(8, "u8", 4), node_spec(9, "u9", 4)]
        rules_s = [{"id": "vRule", "enabled": 1, "target_node_id": "9", "target_node_identity": "u9", "ipv6_mode": "inherit"}]
        rules_l = [{"id": "vRule", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit"}]
        kv_common = {
            "ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8",
            "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8", "fss_node_failover_backup": "",
        }
        db_s, um = build_fixture(nodes, 2, rules=rules_s, kv_extra=kv_common)
        lkv, _ = build_fixture(nodes, 2, rules=rules_l, kv_extra=kv_common)
        ep = dict(EPOCH, savedRevision=13, loadedRevision=12)
        meta = self.meta_for(db_s, epoch=ep, uid_map=um)
        req = make_refs_req("delete", ["A:u2"], epoch=ep)
        r = self.run_refs(db_s, req, metadata=meta, uid_map=um, loaded_kv=lkv)
        d = self.assert_envelope(r["out"])
        self.assertFalse(d["allowed"])
        saved_v = [i for i in d["impacts"] if i["view"] == "saved" and i["owner"] == "vRule"]
        loaded_v = [i for i in d["impacts"] if i["view"] == "loaded" and i["owner"] == "vRule"]
        self.assertEqual(saved_v, [], "saved view still pointed to deleted subject")
        self.assertTrue(any(i["status"] == "blocked" and i["reason"] == "IN_USE" and i["path"] == ["A:u2"] for i in loaded_v), json.dumps(loaded_v))
        self.assert_js_model_parity([r])

        # loadedKv / loadedRevision via FSS4_MOCK_STORE_FILE instead of sim file.
        store = {"loadedKv": lkv, "loadedEvidence": self.default_evidence(EPOCH, lkv)}
        r_st = self.run_refs(db_s, req, metadata=meta, uid_map=um, store=store, loaded_mode="none")
        d_st = self.assert_envelope(r_st["out"])
        self.assertFalse(d_st["allowed"])
        self.assertTrue(any(i["view"] == "loaded" and i["owner"] == "vRule" and i["status"] == "blocked" for i in d_st["impacts"]))
        self.assert_js_model_parity([r_st])

    def test_20_loaded_unknown_all_evidence_fault_modes_block_active_delete(self) -> None:
        nodes = [node_spec(8, "u8", 4), node_spec(5, "u5", 4), node_spec(60, "u60", 4)]
        rules_s = [{"id": "onlySaved", "enabled": 1, "target_node_id": "5", "target_node_identity": "u5", "ipv6_mode": "reject"}]
        kv_c = {
            "ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8",
            "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8", "fss_node_failover_backup": "",
        }
        db_s, um = build_fixture(nodes, 2, rules=rules_s, kv_extra=kv_c)
        lkv, _ = build_fixture(nodes, 2, rules=[], kv_extra=kv_c)
        cand_uid = "A:u60"
        ev_full = self.default_evidence(EPOCH, lkv)
        self.assertEqual(ev_full["kvDigest"], self.kv_canon_digest(lkv))

        r_ok = self.run_refs(db_s, make_refs_req("delete", ["A:u5"], candidateId=cand_uid), uid_map=um, loaded_kv=lkv)
        self.assertTrue(r_ok["out"]["data"]["allowed"], json.dumps(r_ok["out"])[:800])
        js_ok = self.run_js("CUSTOM:R.computeRefsPlanModel(input)", r_ok["model_input"])
        self.assertTrue(js_ok["allowed"])
        self.assertEqual(r_ok["model_input"]["loaded"]["kvDigest"], ev_full["kvDigest"])
        self.assertTrue(self.run_js("CUSTOM:R.validatePlanDataOut(input)", r_ok["out"]["data"]))

        variants = []
        # Only loadedRevision=12 (with verified) without other fields must be unknown.
        variants.append(("only_loaded_rev", {"loadedRevision": 12}, "LOADED_EVIDENCE_MISSING"))
        variants.append(("missing_evidence_object", None, "LOADED_EVIDENCE_MISSING"))
        variants.append(("verified_false", dict(ev_full, verified=False), "LOADED_EVIDENCE_UNVERIFIED"))
        variants.append(("verified_number_one", dict(ev_full, verified=1), "LOADED_EVIDENCE_UNVERIFIED"))
        for field in ("verified", "loadedRevision", "runEpoch", "bootId", "wanEpoch", "kvDigest"):
            ev_missing = dict(ev_full)
            del ev_missing[field]
            exp_code = "LOADED_EVIDENCE_MISSING"
            variants.append((f"missing_{field}", ev_missing, exp_code))
            if field != "verified":
                variants.append((f"null_{field}", dict(ev_full, **{field: None}), "LOADED_EVIDENCE_MISSING"))
        variants.extend([
            ("stale_loaded_rev", dict(ev_full, loadedRevision=11), "LOADED_EVIDENCE_STALE"),
            ("stale_boot", dict(ev_full, bootId="B0"), "LOADED_EVIDENCE_STALE"),
            ("stale_wan", dict(ev_full, wanEpoch=99), "LOADED_EVIDENCE_STALE"),
            ("stale_run", dict(ev_full, runEpoch=99), "LOADED_EVIDENCE_STALE"),
            ("digest_mismatch", dict(ev_full, kvDigest="0" * 64), "LOADED_EVIDENCE_MISMATCH"),
            ("no_kv_no_ev", None, "LOADED_EVIDENCE_MISSING"),
        ])

        runs = []
        for name, ev_override, exp_code in variants:
            with self.subTest(variant=name):
                if name in ("only_loaded_rev", "missing_evidence_object") or name.startswith("missing_") or name.startswith("null_") or name in (
                    "verified_false", "verified_number_one", "stale_loaded_rev", "stale_boot", "stale_wan", "stale_run", "digest_mismatch"
                ):
                    kw = {"loaded_mode": "custom", "loaded_kv": lkv, "loaded_evidence": ev_override}
                else:
                    kw = {"loaded_mode": "none", "sim": {}}
                r = self.run_refs(db_s, make_refs_req("delete", ["A:u5"], candidateId=cand_uid), uid_map=um, **kw)
                d = self.assert_envelope(r["out"])
                self.assert_response_shape(d)
                self.assertFalse(d["allowed"], f"{name} allowed active deletion despite unknown loaded state")
                u_imp = [i for i in d["impacts"] if i["view"] == "loaded" and i["status"] == "unknown"]
                self.assertTrue(u_imp, name)
                self.assertTrue(all(i["reason"] == exp_code for i in u_imp), (name, exp_code, u_imp))
                self.assertIn(exp_code, [i["code"] for i in d["issues"]])
                # Independent JS model expectation (asserted on JS output directly, not only parity).
                js_d = self.run_js("CUSTOM:R.computeRefsPlanModel(input)", r["model_input"])
                self.assertFalse(js_d["allowed"])
                self.assertTrue(any(i["view"] == "loaded" and i["status"] == "unknown" for i in js_d["impacts"]))
                runs.append(r)

        # store.loadedRevision=12 alone (without loadedEvidence) must NOT make loaded known.
        r_store_only = self.run_refs(db_s, make_refs_req("delete", ["A:u5"], candidateId=cand_uid), uid_map=um,
                                     store={"loadedKv": lkv, "loadedRevision": 12}, loaded_mode="none")
        d_so = self.assert_envelope(r_store_only["out"])
        self.assertFalse(d_so["allowed"])
        self.assertTrue(any(i["view"] == "loaded" and i["status"] == "unknown" and i["reason"] == "LOADED_EVIDENCE_MISSING" for i in d_so["impacts"]))
        runs.append(r_store_only)

        # epoch.loadedRevision null -> LOADED_REVISION_UNKNOWN.
        ep_null = dict(EPOCH, loadedRevision=None)
        r_rn = self.run_refs(db_s, make_refs_req("delete", ["A:u5"], candidateId=cand_uid, epoch=ep_null), uid_map=um, loaded_kv=lkv)
        self.assertFalse(r_rn["out"]["data"]["allowed"])
        runs.append(r_rn)

        # loadedKv invalid state -> LOADED_SNAPSHOT_INVALID when evidence digest matches that bad kv.
        bad_lkv = dict(lkv, fss_data_schema="3")
        r_li = self.run_refs(db_s, make_refs_req("delete", ["A:u5"], candidateId=cand_uid), uid_map=um,
                             loaded_mode="custom", loaded_kv=bad_lkv, loaded_evidence=self.default_evidence(EPOCH, bad_lkv))
        d_li = self.assert_envelope(r_li["out"])
        self.assertFalse(d_li["allowed"])
        self.assertTrue(any(i["view"] == "loaded" and i["status"] == "unknown" and i["reason"] == "LOADED_SNAPSHOT_INVALID" for i in d_li["impacts"]))
        runs.append(r_li)
        self.assert_js_model_parity(runs)

    def test_21_subscription_refresh_failure_empty_partial_and_conflict(self) -> None:
        nodes = [
            node_spec(2, "u2b", 4, source="B"), node_spec(8, "u8a", 4, source="A"), node_spec(12, "u12a", 4, source="A"),
        ]
        rules = [{"id": "useA8", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8a", "ipv6_mode": "reject"}]
        kv_c = {
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2b",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2b", "fss_node_failover_backup": "",
        }
        db, um = build_fixture(nodes, 2, rules=rules, kv_extra=kv_c)
        runs = []

        # Missing refreshResult -> explicit REFRESH_INPUT_REQUIRED error envelope (no zero-change claim).
        r_missing = self.run_refs(db, make_refs_req("subscription.refresh", ["A"]), uid_map=um, sim={})
        dm = self.assert_envelope(r_missing["out"], kind="error")
        self.assertEqual(dm["code"], "REFRESH_INPUT_REQUIRED")
        self.assertEqual(dm["writes"], 0)
        self.assertIsNone(dm["requestId"])
        mi_missing = r_missing["model_input"]
        self.assertIsNotNone(mi_missing)
        self.assert_js_pure_fault_and_check(mi_missing, "REFRESH_INPUT_REQUIRED")
        js_fault_env = self.run_js("CUSTOM:R.computeRefsPlanEnvelope(input)", mi_missing)
        self.assertEqual(js_fault_env, r_missing["out"])

        # Explicit status unchanged -> exact zero-change allowed pass.
        r_zero = self.run_refs(db, make_refs_req("subscription.refresh", ["A"]), uid_map=um, sim={"refreshResult": {"status": "unchanged"}})
        expected_zero = {"allowed": True, "impacts": [], "losses": [], "issues": [], "requiresConfirm": False}
        self.assertEqual(self.assert_envelope(r_zero["out"]), expected_zero)
        js_zero = self.run_js("CUSTOM:R.computeRefsPlanModel(input)", r_zero["model_input"])
        self.assertEqual(js_zero, expected_zero)
        runs.append(r_zero)

        # Failed refresh -> never delete-all.
        r_fail = self.run_refs(db, make_refs_req("subscription.refresh", ["A"]), uid_map=um, sim={"refreshResult": {"status": "failed"}})
        df = self.assert_envelope(r_fail["out"])
        self.assertFalse(df["allowed"])
        self.assertIn("SUBSCRIPTION_SYNC_FAILED", [i["code"] for i in df["issues"]])
        self.assertFalse(any(i["reason"] == "IN_USE" for i in df["impacts"]))
        runs.append(r_fail)

        # status empty AND status ok with nodes=[] both keep old group and delete nothing.
        for rr in ({"status": "empty"}, {"status": "ok", "nodes": []}):
            r_em = self.run_refs(db, make_refs_req("subscription.refresh", ["A"]), uid_map=um, sim={"refreshResult": rr})
            de = self.assert_envelope(r_em["out"])
            self.assertFalse(de["allowed"])
            self.assertIn("SUBSCRIPTION_EMPTY_RESULT", [i["code"] for i in de["issues"]])
            self.assertFalse(any(i["reason"] == "IN_USE" for i in de["impacts"]))
            saved_nodes_after = r_em["model_input"]["saved"]["nodes"]
            self.assertEqual({n["locator"] for n in saved_nodes_after}, {2, 8, 12}, "empty refresh removed nodes from candidate state")
            js_de = self.run_js("CUSTOM:R.computeRefsPlanModel(input)", r_em["model_input"])
            self.assertFalse(js_de["allowed"])
            self.assertIn("SUBSCRIPTION_EMPTY_RESULT", [i["code"] for i in js_de["issues"]])
            self.assertFalse(any(i["reason"] == "IN_USE" for i in js_de["impacts"]))
            runs.append(r_em)

        # ok with missing/non-array nodes is invalid input (not confirmed empty).
        for rr in ({"status": "ok"}, {"status": "weird"}):
            r_bad = self.run_refs(db, make_refs_req("subscription.refresh", ["A"]), uid_map=um, sim={"refreshResult": rr})
            dbad = self.assert_envelope(r_bad["out"], kind="error")
            self.assertEqual(dbad["code"], "REFRESH_INPUT_REQUIRED")

        # Confirmed partial ok refresh with non-empty nodes: only unreferenced node 12 disappears -> confirm required.
        rr_part = {"status": "ok", "profile": "A", "nodes": [{"locator": 8, "identity": "u8a", "source": "A", "type": 4}]}
        r_part = self.run_refs(db, make_refs_req("subscription.refresh", ["A"]), uid_map=um, sim={"refreshResult": rr_part})
        dp = self.assert_envelope(r_part["out"])
        self.assertTrue(dp["allowed"])
        self.assertTrue(dp["requiresConfirm"])
        runs.append(r_part)

        # Omitting referenced node 8 -> only useA8 impacted, unrelated refs untouched.
        rr_part_bad = {"status": "ok", "profile": "A", "nodes": [{"locator": 12, "identity": "u12a", "source": "A", "type": 4}]}
        r_pb = self.run_refs(db, make_refs_req("subscription.refresh", ["A"]), uid_map=um, sim={"refreshResult": rr_part_bad})
        dpb = self.assert_envelope(r_pb["out"])
        self.assertFalse(dpb["allowed"])
        self.assertTrue(any(i["owner"] == "useA8" and i["status"] == "blocked" and i["reason"] == "IN_USE" for i in dpb["impacts"]))
        self.assertFalse(any(i["owner"] == "sys" for i in dpb["impacts"]))
        runs.append(r_pb)

        # Ambiguous incoming identity -> AMBIGUOUS and no deletion of ambiguous nodes.
        rr_amb = {"status": "ok", "profile": "A", "nodes": [
            {"locator": 8, "identity": "u8a", "source": "A", "type": 4},
            {"locator": 30, "identity": "u8a", "source": "A", "type": 4},
        ]}
        r_amb = self.run_refs(db, make_refs_req("subscription.refresh", ["A"]), uid_map=um, sim={"refreshResult": rr_amb})
        self.assertFalse(r_amb["out"]["data"]["allowed"])
        self.assertIn("AMBIGUOUS", [i["code"] for i in r_amb["out"]["data"]["issues"]])
        runs.append(r_amb)

        self.assert_js_model_parity(runs)

    def test_22_s106_20_sync_type_change_capability_loss_and_storage_untouched(self) -> None:
        for schema in (2, 1):
            db, um = r12_fixture(schema)
            um_use = um
            meta = self.meta_for(db, uid_map=um_use)
            sim_ov = {"nodeOverrides": {"2": {"type": 7}}}
            r_ov = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta, uid_map=um_use, sim=sim_ov)
            d = self.assert_envelope(r_ov["out"])
            self.assert_response_shape(d)
            self.assertFalse(d["allowed"])
            self.assertIn("CAPABILITY_LOSS", [i["code"] for i in d["issues"]])
            self.assertTrue(any(x["reason"] == "CAPABILITY_LOSS" for x in d["losses"]))
            self.assertTrue(all(op == "list" for op, _ in r_ov["ops"]))
            js_d = self.run_js("CUSTOM:R.computeRefsPlanModel(input)", r_ov["model_input"])
            self.assertFalse(js_d["allowed"])
            self.assertIn("CAPABILITY_LOSS", [i["code"] for i in js_d["issues"]])
            self.assertTrue(any(x["reason"] == "CAPABILITY_LOSS" for x in js_d["losses"]))

            nodes_payload = []
            for n in (r_ov["model_input"]["saved"]["nodes"]):
                t = 7 if n["locator"] == 2 else n["type"]
                nodes_payload.append({"locator": n["locator"], "identity": n["identity"], "source": "A", "type": t})
            sim_rr = {"refreshResult": {"status": "ok", "profile": "A", "nodes": nodes_payload}}
            r_b = self.run_refs(db, make_refs_req("subscription.refresh", ["A"]), metadata=meta, uid_map=um_use, sim=sim_rr)
            db_b = self.assert_envelope(r_b["out"])
            self.assertFalse(db_b["allowed"])
            self.assertTrue(any(x["reason"] == "CAPABILITY_LOSS" for x in db_b["losses"]))
            self.assert_js_model_parity([r_ov, r_b])

        # SS obfs change to tls on an active SS shunt landing causes CAPABILITY_LOSS via nodeOverrides ssObfs.
        ss_nodes = [node_spec(2, "u2", 0, extra={"ss_obfs": "0"}), node_spec(8, "u8", 4)]
        db_ss, um_ss = build_fixture(ss_nodes, 2, rules=[
            {"id": "ssRule", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "reject"}
        ], kv_extra={"ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8", "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8"})
        r_ss = self.run_refs(db_ss, make_refs_req("edition.change", [], nextEdition="full"), uid_map=um_ss, sim={"nodeOverrides": {"2": {"ssObfs": "tls"}}})
        d_ss = self.assert_envelope(r_ss["out"])
        self.assertFalse(d_ss["allowed"])
        self.assertTrue(any(i["reason"] == "CAPABILITY_LOSS" for i in d_ss["impacts"]))
        self.assert_js_model_parity([r_ss])

    def test_23_recompilation_required_last_direct_and_reject_fallback_s108_19(self) -> None:
        repair_policy = "add_valid_or_change_default"

        def base_direct_db(fallback: str = "REJECT") -> tuple[dict, list]:
            nodes = [node_spec(2, "u2", 4), node_spec(8, "u8", 4)]
            rules = [
                {"id": "D1", "enabled": 1, "target_node_id": "DIRECT", "ipv6_mode": "inherit"},
                {"id": "D2", "enabled": 1, "target_node_id": "DIRECT", "ipv6_mode": "inherit"},
                {"id": "P1", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8", "ipv6_mode": "inherit"},
            ]
            return build_fixture(nodes, 2, rules=rules, kv_extra={
                "ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8",
                "ss_basic_shunt_default_node": fallback, "fss_node_failover_backup": "",
            })

        results = []
        # S108-19 four remove modes + reject fallback change.
        # 1. disable_last: pause D1 and D2 via draftRefs -> afterDirect 0.
        db_d, um_d = base_direct_db("REJECT")
        snap_d = self.snapshot_read(db_d, 2, self.meta_for(db_d, uid_map=um_d))
        d1_f4 = [r for r in snap_d["data"]["refs"] if r["owner"] == "D1" and r["family"] == "4"][0]
        d2_f4 = [r for r in snap_d["data"]["refs"] if r["owner"] == "D2" and r["family"] == "4"][0]
        dr_dis = [
            dict(d1_f4, active=False), dict(d2_f4, active=False),
        ]
        r1 = self.run_refs(db_d, make_refs_req("edition.change", [], nextEdition="full", draftRefs=dr_dis), uid_map=um_d)
        results.append(r1)

        # 2. delete_pair: kvPatch removes D1 & D2 leaving P1 -> direct count 0.
        db_k, um_k = base_direct_db("REJECT")
        only_p1 = [r for r in json.loads(base64.b64decode(db_k["ss_basic_shunt_rules"]).decode()) if r["id"] == "P1"]
        kv_del_pair = {"ss_basic_shunt_rules": T.b64e(json.dumps(only_p1, separators=(",", ":")))}
        r2 = self.run_refs(db_k, make_refs_req("edition.change", [], nextEdition="full"), uid_map=um_k, sim={"kvPatch": kv_del_pair})
        results.append(r2)

        # 3. empty_set: kvPatch removes all rules with reject fallback.
        kv_empty = {"ss_basic_shunt_rules": T.b64e("[]")}
        r3 = self.run_refs(db_k, make_refs_req("edition.change", [], nextEdition="full"), uid_map=um_k, sim={"kvPatch": kv_empty})
        results.append(r3)

        # 4. invalid_target: D1/D2 direct targets corrupted to invalid values so effective direct count drops to 0.
        bad_rules = json.loads(base64.b64decode(db_k["ss_basic_shunt_rules"]).decode())
        for row in bad_rules:
            if row["id"] in ("D1", "D2"):
                row["target_node_id"] = "BOGUS_TARGET"
        kv_bad = {"ss_basic_shunt_rules": T.b64e(json.dumps(bad_rules, separators=(",", ":")))}
        r4 = self.run_refs(db_k, make_refs_req("edition.change", [], nextEdition="full"), uid_map=um_k, sim={"kvPatch": kv_bad})
        results.append(r4)

        # 5. reject fallback itself modified via draftRefs.
        db_r, um_r = base_direct_db("REJECT")
        dr_def = draft_ref("def", "fallback", "both", binding="direct", active=True, uid=None, locator=None)
        r5 = self.run_refs(db_r, make_refs_req("edition.change", [], nextEdition="full", draftRefs=[dr_def]), uid_map=um_r)
        results.append(r5)

        for idx, r in enumerate(results):
            d = self.assert_envelope(r["out"])
            self.assert_response_shape(d)
            self.assertFalse(d["allowed"], idx)
            self.assertIn("RECOMPILATION_REQUIRED", [i["code"] for i in d["issues"]], json.dumps(d)[:1200])
            self.assertTrue(any(i["reason"] == "RECOMPILATION_REQUIRED" for i in d["impacts"]))
            can_apply = d["allowed"]
            keep_old = r["store_unchanged"]
            summary = {"canApply": can_apply, "keepOld": keep_old, "repair": repair_policy}
            self.assertEqual(summary, {"canApply": False, "keepOld": True, "repair": "add_valid_or_change_default"})
        self.assert_js_model_parity(results)

    def test_24_commit_readiness_and_adapter_enforcement(self) -> None:
        adapter_checks = self.run_js("CUSTOM:" + r"""
const ep = {bootId:'B1', wanEpoch:4, runEpoch:7, savedRevision:12, loadedRevision:12, resourceDigest:'rules1', capabilityDigest:'cap1'};
const goodData = {snapshotId:'R12', epoch:ep, op:'profile.remove', subjects:['A'], candidateId:null, nextEdition:null, draftRefs:[]};
let sends = 0;
const noCap = R.createRefsAdapter({capabilities:{authenticated:false}, send:function(){ sends++; return '{}'; }});
const rNoCap = noCap.plan(R.makeRequest(goodData));
const badReq = R.makeRequest(goodData); badReq.data.allowed = true;
const adLocal = R.createRefsAdapter({capabilities:{authenticated:true, sameOrigin:true, queryableResponse:true}, send:function(){ sends++; return '{}'; }});
const rBadLocal = adLocal.plan(badReq);
const dupResp = '{"v":1,"v":1,"method":"refs.plan","kind":"response","data":{}}';
const adDup = R.createRefsAdapter({capabilities:{authenticated:true, sameOrigin:true, queryableResponse:true}, send:function(){ return dupResp; }});
const rDup = adDup.plan(R.makeRequest(goodData));
const badPlan = {v:1, method:'refs.plan', kind:'response', data:{allowed:true, impacts:[{view:'saved', owner:'sys', role:'system', family:'both', path:['A:u2'], status:'blocked', reason:'IN_USE'}], losses:[], issues:[], requiresConfirm:false}};
const adBadP = R.createRefsAdapter({capabilities:{authenticated:true, sameOrigin:true, queryableResponse:true}, send:function(){ return JSON.stringify(badPlan); }});
const rBadP = adBadP.plan(R.makeRequest(goodData));
const adThrow = R.createRefsAdapter({capabilities:{authenticated:true, sameOrigin:true, queryableResponse:true}, send:function(){ throw new Error('net down'); }});
const rThrow = adThrow.plan(R.makeRequest(goodData));
return [rNoCap, rBadLocal, rDup, rBadP, rThrow, sends];
""", None)
        r_no_cap, r_bad_local, r_dup, r_bad_p, r_throw, sends = adapter_checks
        self.assertEqual(sends, 0, "adapter called transport for locally invalid input")
        for env, code in ((r_no_cap, "TRANSPORT_UNAVAILABLE"), (r_bad_local, "INVALID_REQUEST"), (r_dup, "INVALID_RESPONSE"),
                          (r_bad_p, "INVALID_RESPONSE"), (r_throw, "TRANSPORT_UNAVAILABLE")):
            self.assertEqual(env["kind"], "error")
            self.assertEqual(env["method"], "refs.plan")
            self.assertEqual(env["data"]["code"], code)
            self.assertEqual(env["data"]["writes"], 0)
            self.assertIsNone(env["data"]["requestId"])
            self.assertIn(env["data"]["retry"], ("preview", "repair"))

        db, um = r12_fixture(2)
        r_ok = self.run_refs(db, make_refs_req("profile.remove", ["A"]), uid_map=um)
        d_ok = self.assert_envelope(r_ok["out"])
        self.assertTrue(d_ok["allowed"])
        self.assertTrue(d_ok["requiresConfirm"])
        self.assert_response_shape(d_ok)
        ep_keys = {"bootId", "wanEpoch", "runEpoch", "savedRevision", "loadedRevision", "resourceDigest", "capabilityDigest"}
        self.assertEqual(set(r_ok["model_input"]["req"]["epoch"].keys()), ep_keys)
        self.assertEqual(r_ok["model_input"]["req"]["snapshotId"], "R12")
        self.assert_js_model_parity([r_ok])


    def test_25_dash_posix_r12_and_pure_helpers(self) -> None:
        self.assertNotIn("$'", REFS_SH.read_text(encoding="utf-8"), "ANSI-C $'...' quoting is not POSIX dash compatible")
        if not self.dash_bin:
            self.skipTest("dash not installed in this container")
        db, um = r12_fixture(2)
        r = self.run_refs(db, make_refs_req("delete", ["A:u2"]), uid_map=um, shell_kind="dash")
        self.assertEqual(self.assert_envelope(r["out"]), EXPECTED_R12_IMPACT_OUT)
        self.assertEqual(r["stderr"], "")
        self.assertTrue(all(op == "list" for op, _ in r["ops"]))
        self.assert_js_model_parity([r])
        # Pure helper invoked from dash directly.
        q = self.run_pure("capability_matrix(.ed; .au)", {"ed": "lite", "au": "1"}, use_dash=True)
        j = self.run_js("CUSTOM:R.capabilityMatrix(input.ed, input.au)", {"ed": "lite", "au": "1"})
        self.assertEqual(q, j)

    def test_26_candidate_preserves_chain_and_branch_segments(self) -> None:
        # Case A (106-B3): landing 41 has _dialer_proxy 40 -> 9, while candidate 50 has no _dialer_proxy (or its own _dialer_proxy 60).
        # On front="inherit", replacing landing 41 with candidate 50 follows candidate 50's OWN _dialer_proxy chain, NOT deleted 41's old dialer!
        # On front="fixed" (frontUid=A:u40), replacing landing 41 keeps the ref's explicit front chain [9, 40, 50].
        nodes_a = [
            {"uid": "A:u9", "source": "A", "identity": "u9", "locator": 9, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u40", "source": "A", "identity": "u40", "locator": 40, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u41", "source": "A", "identity": "u41", "locator": 41, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u50", "source": "A", "identity": "u50", "locator": 50, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u60", "source": "A", "identity": "u60", "locator": 60, "type": 4, "state": "ready", "connectionDigest": "c"},
        ]
        extras_a = {
            "9": {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""},
            "40": {"ssObfs": "0", "dialerRaw": "9", "dialerIdent": "u9"},
            "41": {"ssObfs": "0", "dialerRaw": "40", "dialerIdent": "u40"},
            "50": {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""},
            "60": {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""},
        }
        r_a = draft_ref("ruleA", "service", "4", binding="fixed", active=True, uid="A:u41", locator=41, front="inherit")
        view_a = {"state": "ready", "nodes": nodes_a, "refs": [r_a], "issues": [], "extras": extras_a, "fronts": {}, "kvFlags": {"mode": "7"}}
        qa = self.run_pure("make_graph(.view; {}; .au; .ed; false) as $g | evaluate_candidate($g; .r; .cand; .rem)",
                           {"view": view_a, "r": r_a, "cand": "A:u50", "rem": [41], "au": "0", "ed": "full"})
        ja = self.run_js("CUSTOM:R.evaluateCandidateForView(input.view, input.r, input.cand, input.rem, '0', 'full')",
                         {"view": view_a, "r": r_a, "cand": "A:u50", "rem": [41], "au": "0", "ed": "full"})
        self.assertEqual(qa, {"ok": True, "path": ["A:u50"]})
        self.assertEqual(ja, {"ok": True, "path": ["A:u50"]})

        # Candidate 50 with its own _dialer_proxy 60 on front="inherit" -> path ["A:u60", "A:u50"].
        view_a_own = copy.deepcopy(view_a)
        view_a_own["extras"]["50"] = {"ssObfs": "0", "dialerRaw": "60", "dialerIdent": "u60"}
        qa_own = self.run_pure("make_graph(.view; {}; .au; .ed; false) as $g | evaluate_candidate($g; .r; .cand; .rem)",
                               {"view": view_a_own, "r": r_a, "cand": "A:u50", "rem": [41], "au": "0", "ed": "full"})
        ja_own = self.run_js("CUSTOM:R.evaluateCandidateForView(input.view, input.r, input.cand, input.rem, '0', 'full')",
                             {"view": view_a_own, "r": r_a, "cand": "A:u50", "rem": [41], "au": "0", "ed": "full"})
        self.assertEqual(qa_own, {"ok": True, "path": ["A:u60", "A:u50"]})
        self.assertEqual(ja_own, {"ok": True, "path": ["A:u60", "A:u50"]})

        # Explicit branch front="fixed" (frontUid A:u40) keeps ref's explicit front [9, 40, 50].
        r_a_fix = draft_ref("ruleAFix", "service", "4", binding="fixed", active=True, uid="A:u41", locator=41, front="fixed", frontUid="A:u40")
        qa_fix = self.run_pure("make_graph(.view; {}; .au; .ed; false) as $g | evaluate_candidate($g; .r; .cand; .rem)",
                               {"view": view_a, "r": r_a_fix, "cand": "A:u50", "rem": [41], "au": "0", "ed": "full"})
        ja_fix = self.run_js("CUSTOM:R.evaluateCandidateForView(input.view, input.r, input.cand, input.rem, '0', 'full')",
                             {"view": view_a, "r": r_a_fix, "cand": "A:u50", "rem": [41], "au": "0", "ed": "full"})
        self.assertEqual(qa_fix, {"ok": True, "path": ["A:u9", "A:u40", "A:u50"]})
        self.assertEqual(ja_fix, {"ok": True, "path": ["A:u9", "A:u40", "A:u50"]})

        # E2E refs.plan candidateId replacement on this exact topology (front="inherit" -> candidate's own chain ["A:u60", "A:u50"]).
        db_nodes_a = [node_spec(41, "u41", 4, extra={"_dialer_proxy": "40", "_dialer_proxy_identity": "u40"}),
                      node_spec(40, "u40", 4, extra={"_dialer_proxy": "9", "_dialer_proxy_identity": "u9"}),
                      node_spec(9, "u9", 4),
                      node_spec(50, "u50", 4, extra={"_dialer_proxy": "60", "_dialer_proxy_identity": "u60"}),
                      node_spec(60, "u60", 4)]
        rules_a = [{"id": "onlySaved", "enabled": 1, "target_node_id": "41", "target_node_identity": "u41", "ipv6_mode": "reject"}]
        kv_a = {"ss_basic_mode": "7", "fss_node_current": "9", "fss_node_current_identity": "u9",
                "ss_basic_shunt_default_node": "9", "ss_basic_shunt_default_node_identity": "u9"}
        db_a, um_a = build_fixture(db_nodes_a, 2, rules=rules_a, kv_extra=kv_a)
        lkv_a = dict(db_a, ss_basic_shunt_rules=T.b64e("[]"))
        r_e2e = self.run_refs(db_a, make_refs_req("delete", ["A:u41"], candidateId="A:u50"), uid_map=um_a, loaded_kv=lkv_a)
        de = self.assert_envelope(r_e2e["out"])
        self.assertTrue(de["allowed"], json.dumps(de)[:800])
        saved_rows = [i for i in de["impacts"] if i["view"] == "saved" and i["owner"] == "onlySaved" and i["family"] == "4"]
        self.assertEqual(len(saved_rows), 1)
        self.assertEqual(saved_rows[0]["status"], "changed")
        self.assertEqual(saved_rows[0]["reason"], "REPLACED")
        self.assertEqual(saved_rows[0]["path"], ["A:u60", "A:u50"])
        js_e2e = self.run_js("CUSTOM:R.computeRefsPlanModel(input)", r_e2e["model_input"])
        js_rows = [i for i in js_e2e["impacts"] if i["view"] == "saved" and i["owner"] == "onlySaved" and i["family"] == "4"]
        self.assertEqual(js_rows[0]["path"], ["A:u60", "A:u50"])
        self.assertTrue(js_e2e["allowed"])

        # Case B: branch fixed front chain outermost->landing [42, 41, 40, 9]: delete middle front segment 41 -> only 41 replaced by 50.
        nodes_b = [
            {"uid": "A:u42", "source": "A", "identity": "u42", "locator": 42, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u41", "source": "A", "identity": "u41", "locator": 41, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u40", "source": "A", "identity": "u40", "locator": 40, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u9", "source": "A", "identity": "u9", "locator": 9, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u50", "source": "A", "identity": "u50", "locator": 50, "type": 4, "state": "ready", "connectionDigest": "c"},
        ]
        # Landing 9 branch front fixed = node 40 (frontUid A:u40); node 40 _dialer_proxy = 41; node 41 _dialer_proxy = 42.
        extras_b = {
            "9": {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""},
            "40": {"ssObfs": "0", "dialerRaw": "41", "dialerIdent": "u41"},
            "41": {"ssObfs": "0", "dialerRaw": "42", "dialerIdent": "u42"},
            "42": {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""},
            "50": {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""},
        }
        r_b = draft_ref("ruleB", "service", "4", binding="fixed", active=True, uid="A:u9", locator=9, front="fixed", frontUid="A:u40")
        view_b = {"state": "ready", "nodes": nodes_b, "refs": [r_b], "issues": [], "extras": extras_b, "fronts": {}, "kvFlags": {"mode": "7"}}
        # Verify original chain shape [42, 41, 40, 9] first (independent expected).
        qb = self.run_pure("make_graph(.view; {}; .au; .ed; false) as $g | evaluate_candidate($g; .r; .cand; .rem)",
                           {"view": view_b, "r": r_b, "cand": "A:u50", "rem": [41], "au": "0", "ed": "full"})
        jb = self.run_js("CUSTOM:R.evaluateCandidateForView(input.view, input.r, input.cand, input.rem, '0', 'full')",
                         {"view": view_b, "r": r_b, "cand": "A:u50", "rem": [41], "au": "0", "ed": "full"})
        expected_b = {"ok": True, "path": ["A:u42", "A:u50", "A:u40", "A:u9"]}
        self.assertEqual(qb, expected_b)
        self.assertEqual(jb, expected_b)

    def test_27_uid_reuse_meta_uidmap_occupant_mismatch(self) -> None:
        # metaUidMap has stale A:old -> locator 5, but locator 5 currently occupied by B:u5.
        nodes = [node_spec(5, "u5b", 4, source="B"), node_spec(8, "u8b", 4, source="B")]
        rules = [{"id": "useB5", "enabled": 1, "target_node_id": "5", "target_node_identity": "u5b", "ipv6_mode": "reject"}]
        kv_c = {"ss_basic_mode": "7", "fss_node_current": "5", "fss_node_current_identity": "u5b",
                "ss_basic_shunt_default_node": "5", "ss_basic_shunt_default_node_identity": "u5b"}
        db, um_cur = build_fixture(nodes, 2, rules=rules, kv_extra=kv_c, uid_map=[
            {"locator": 5, "uid": "B:u5", "source": "B", "identity": "u5b"},
            {"locator": 8, "uid": "B:u8", "source": "B", "identity": "u8b"},
        ])
        um_stale = um_cur + [{"locator": 5, "uid": "A:old", "source": "A", "identity": "u5old"}]
        r = self.run_refs(db, make_refs_req("delete", ["A:old"]), metadata=self.meta_for(db, uid_map=um_stale), uid_map=um_stale)
        d = self.assert_envelope(r["out"])
        self.assertFalse(d["allowed"])
        self.assertIn("IDENTITY_MISMATCH", [i["code"] for i in d["issues"]])
        self.assertFalse(any(i["reason"] == "IN_USE" and "B:u5" in i["path"] for i in d["impacts"]), "occupant B:u5 was treated as deletion target")

        # Pure subject_resolve on shell and JS independently returns locs=[] (locator 5 NOT scheduled for removal).
        sr_in = {"nodes": r["model_input"]["saved"]["nodes"], "mum": r["model_input"]["metaUidMap"], "subjects": ["A:old"]}
        q_sr = self.run_pure("subject_resolve(.nodes; .mum; .subjects)", sr_in)
        js_sr = self.run_js("CUSTOM:R.subjectResolve(input.nodes, input.mum, input.subjects)", sr_in)
        self.assertEqual(q_sr["locs"], [])
        self.assertEqual(js_sr["locs"], [])
        self.assertEqual(len(q_sr["conflicts"]), 1)
        self.assertEqual(q_sr["conflicts"][0]["loc"], 5)
        self.assertEqual(js_sr, q_sr)
        self.assert_js_model_parity([r])

        # Also pending occupant with uid:null at mapped locator must not be deleted.
        doc5 = T.decode_node_b64(db, 5)
        doc5["type"] = "not-an-int-type-value"  # causes pending node (INVALID_NODE_FIELD? string non-numeric type) -> pending/uid null
        db_p = dict(db)
        db_p["fss_node_5"] = T.b64e(json.dumps(doc5, separators=(",", ":")))
        meta_p = self.meta_for(db_p, uid_map=um_stale)
        r_p = self.run_refs(db_p, make_refs_req("delete", ["A:old"]), metadata=meta_p, uid_map=um_stale)
        dp = self.assert_envelope(r_p["out"])
        self.assertFalse(dp["allowed"])
        self.assertFalse(any(i["reason"] == "IN_USE" for i in dp["impacts"]), "pending occupant at stale locator was scheduled for removal")
        self.assert_js_model_parity([r_p])

    def test_28_restore_null_occupant_missing_and_empty_inputs(self) -> None:
        base_nodes = [{"uid": None, "source": "B", "identity": "occId", "locator": 41, "type": 4, "state": "pending", "connectionDigest": None}]
        view = {"state": "ready", "nodes": base_nodes, "refs": [], "issues": [], "extras": {}, "fronts": {}, "kvFlags": {}}
        cases = [
            # occupant uid:null vs incoming uid set -> MERGE_CONFLICT, no overwrite
            ({"locator": 41, "uid": "A:u41", "identity": "u41", "source": "A", "type": 7}, True),
            # occupant uid null + incoming uid null -> conflict too
            ({"locator": 41, "uid": None, "identity": "occId", "source": "B", "type": 7}, True),
        ]
        for inc, want_conflict in cases:
            q = self.run_pure("restore_apply(.view; .incoming)", {"view": view, "incoming": [inc]})
            js = self.run_js("CUSTOM:R.restoreApply(input.view, input.incoming)", {"view": view, "incoming": [inc]})
            for res in (q, js):
                overwrites = 0 if res["nodes"][0] == base_nodes[0] else 1
                self.assertEqual(res["conflicts"] == [41], want_conflict)
                self.assertEqual(overwrites, 0)
                self.assertEqual(res["nodes"], base_nodes)

        # Different uid / different identity on non-null occupant also conflict and never overwrite.
        occ2 = {"uid": "B:u41", "source": "B", "identity": "idB", "locator": 41, "type": 4, "state": "ready", "connectionDigest": "c1"}
        view2 = dict(view, nodes=[occ2])
        for inc in (
            {"locator": 41, "uid": "A:u41", "identity": "idA", "source": "A", "type": 7},
            {"locator": 41, "uid": "B:u41", "identity": "idA", "source": "B", "type": 7},
        ):
            q = self.run_pure("restore_apply(.view; .incoming)", {"view": view2, "incoming": [inc]})
            js = self.run_js("CUSTOM:R.restoreApply(input.view, input.incoming)", {"view": view2, "incoming": [inc]})
            self.assertEqual(q["conflicts"], [41])
            self.assertEqual(js["conflicts"], [41])
            self.assertEqual(q["nodes"], [occ2])
            self.assertEqual(js["nodes"], [occ2])

        # Matching uid+identity positive control updates type without conflict.
        inc_ok = {"locator": 41, "uid": "B:u41", "identity": "idB", "source": "B", "type": 5}
        q_ok = self.run_pure("restore_apply(.view; .incoming)", {"view": view2, "incoming": [inc_ok]})
        self.assertEqual(q_ok["conflicts"], [])
        self.assertEqual(q_ok["nodes"][0]["type"], 5)
        self.assertEqual(q_ok["nodes"][0]["uid"], "B:u41")

        # E2E restore to uid:null occupant and missing restoreNodes and empty restoreNodes.
        db, um = r12_fixture(2)
        doc8 = T.decode_node_b64(db, 8)
        doc8["type"] = "bad-type-nonnum"  # pending uid null at locator 8
        db_null = dict(db, fss_node_8=T.b64e(json.dumps(doc8, separators=(",", ":"))))
        meta_null = self.meta_for(db_null, uid_map=um)
        r_e2e = self.run_refs(db_null, make_refs_req("restore", []), metadata=meta_null, uid_map=um,
                              sim={"restoreNodes": [{"locator": 8, "uid": "A:u8", "identity": "u8", "source": "A", "type": 3}]})
        de = self.assert_envelope(r_e2e["out"])
        self.assertFalse(de["allowed"])
        self.assertIn("MERGE_CONFLICT", [i["code"] for i in de["issues"]])
        self.assert_js_model_parity([r_e2e])

        # Missing restoreNodes -> RESTORE_INPUT_REQUIRED fault envelope.
        r_miss = self.run_refs(db, make_refs_req("restore", []), uid_map=um, sim={})
        dmiss = self.assert_envelope(r_miss["out"], kind="error")
        self.assertEqual(dmiss["code"], "RESTORE_INPUT_REQUIRED")
        self.assertEqual(dmiss["writes"], 0)
        self.assertIsNotNone(r_miss["model_input"])
        self.assert_js_pure_fault_and_check(r_miss["model_input"], "RESTORE_INPUT_REQUIRED")
        self.assertEqual(self.run_js("CUSTOM:R.computeRefsPlanEnvelope(input)", r_miss["model_input"]), r_miss["out"])

        # Explicit empty restoreNodes=[] must never clear existing nodes.
        r_empty = self.run_refs(db, make_refs_req("restore", []), uid_map=um, sim={"restoreNodes": []})
        dempty = self.assert_envelope(r_empty["out"])
        self.assertTrue(dempty["allowed"], json.dumps(dempty)[:600])
        self.assertFalse(any(i["reason"] == "IN_USE" for i in dempty["impacts"]))
        self.assertEqual({n["uid"] for n in r_empty["model_input"]["saved"]["nodes"]}, {"A:u2", "A:u8", "A:u41"})
        q_apply = self.run_pure("restore_apply(.view; .incoming)", {"view": r_empty["model_input"]["saved"], "incoming": []})
        self.assertEqual(q_apply["nodes"], r_empty["model_input"]["saved"]["nodes"])
        self.assert_js_model_parity([r_empty])

    def test_29_last_rule_loss_any_fallback_including_fixed(self) -> None:
        # Rule Ronly with ipv6_mode inherit and disabled via draftRefs on all its branch refs; vary fallback binding.
        for fb_raw, fb_exp_binding in (("8", "fixed"), ("FOLLOW", "follow"), ("DIRECT", "direct"), ("REJECT", "reject")):
            with self.subTest(fallback=fb_raw):
                db, um = build_fixture([node_spec(8, "u8", 4), node_spec(2, "u2", 4)], 2,
                                       rules=[{"id": "Ronly", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit"}],
                                       kv_extra={"ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8",
                                                 "ss_basic_shunt_default_node": fb_raw})
                meta = self.meta_for(db, uid_map=um)
                snap = self.snapshot_read(db, 2, meta)
                if fb_raw == "NONE":
                    # NONE raw maps to invalid target/legacy per snapshot; use empty backup-safe fallback via binding legacy rule or fixed for positive cases
                    pass
                rows = [r for r in snap["data"]["refs"] if r["owner"] == "Ronly"]
                self.assertTrue(rows)
                dr_off = [dict(r, active=False) for r in rows]
                r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full", draftRefs=dr_off), metadata=meta, uid_map=um)
                d = self.assert_envelope(r["out"])
                self.assertFalse(d["allowed"], f"fallback {fb_raw} allowed losing last effective rule")
                self.assertIn("RECOMPILATION_REQUIRED", [i["code"] for i in d["issues"]])
                self.assertTrue(any(i["reason"] == "RECOMPILATION_REQUIRED" for i in d["impacts"]))
                js_d = self.run_js("CUSTOM:R.computeRefsPlanModel(input)", r["model_input"])
                self.assertFalse(js_d["allowed"])
                self.assertIn("RECOMPILATION_REQUIRED", [i["code"] for i in js_d["issues"]])

        # Positive control: fixed fallback, two active rules, disabling only one does NOT trigger RECOMPILATION_REQUIRED.
        db2, um2 = build_fixture([node_spec(8, "u8", 4), node_spec(2, "u2", 4)], 2, rules=[
            {"id": "Ra", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "reject"},
            {"id": "Rb", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "reject"},
        ], kv_extra={"ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8", "ss_basic_shunt_default_node": "8"})
        snap2 = self.snapshot_read(db2, 2, self.meta_for(db2, uid_map=um2))
        ra_rows = [r for r in snap2["data"]["refs"] if r["owner"] == "Ra"]
        dr_one = [dict(r, active=False) for r in ra_rows]
        r_pos = self.run_refs(db2, make_refs_req("edition.change", [], nextEdition="full", draftRefs=dr_one), metadata=self.meta_for(db2, uid_map=um2), uid_map=um2)
        d_pos = self.assert_envelope(r_pos["out"])
        self.assertNotIn("RECOMPILATION_REQUIRED", [i["code"] for i in d_pos["issues"]])
        self.assertTrue(d_pos["allowed"])
        self.assert_js_model_parity([r_pos])

    def test_30_issue_redaction_nonurl_password_and_locator_digits(self) -> None:
        raw_issues = [
            {"code": "INVALID_VALUE", "path": "nodes.5.password", "retry": "repair", "writes": 0, "requestId": None,
             "expected": "OldNonUrlPassAAA", "observed": "NewNonUrlPassBBB"},
            {"code": "INVALID_VALUE", "path": "refs.password.service.6", "retry": "repair", "writes": 0, "requestId": None,
             "expected": None, "observed": "XyZ987SecretTokenPlain"},
            {"code": "INVALID_IPV6_MODE", "path": "refs.video.service.6", "retry": "repair", "writes": 0, "requestId": None,
             "expected": "node", "observed": "bypass"},
        ]
        q = self.run_pure("clean_issues(.in)", {"in": raw_issues})
        js = self.run_js("CUSTOM:R.cleanIssues(input.in)", {"in": raw_issues})
        for res in (q, js):
            self.assertIsNone(res[0]["expected"])
            self.assertIsNone(res[0]["observed"])
            self.assertIn("redacted", res[0]["path"])
            self.assertNotIn("password", res[0]["path"])
            self.assertIsNone(res[1]["observed"])
            self.assertIsNone(res[1]["expected"])
            self.assertEqual(res[2]["observed"], "bypass")
            self.assertEqual(res[2]["expected"], "node")
        blob = json.dumps(q)
        self.assertNotIn("OldNonUrlPassAAA", blob)
        self.assertNotIn("NewNonUrlPassBBB", blob)
        self.assertNotIn("XyZ987SecretTokenPlain", blob)
        self.assertEqual(q, js)

        # E2E non-URL password on a sensitive-path snapshot issue: rule id 'password' + bad ipv6_mode value.
        db, um = r12_fixture(2)
        secret_val = "NonUrlSecretValue778899"
        rules = [{"id": "password", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": secret_val}]
        db["ss_basic_shunt_rules"] = T.b64e(json.dumps(rules, separators=(",", ":")))
        r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="full"), metadata=self.meta_for(db, uid_map=um), uid_map=um)
        self.assert_envelope(r["out"])
        self.assertNotIn(secret_val, r["raw"], "non-URL password value leaked into refs.plan issues")
        self.assert_js_model_parity([r])

        # Locator supports up to 9 digits independently of protocol type range.
        norm_cases = [
            {"locator": 123456789, "type": 4},
            {"locator": "999999999", "type": 1000},
            {"locator": 1000000000, "type": 4},
        ]
        expected_norm = [
            {"locator": 123456789, "type": 4},
            {"locator": 999999999, "type": None},
            {"locator": None, "type": 4},
        ]
        qn = [self.run_pure("norm_incoming(.n; null)", {"n": n}) for n in norm_cases]
        jn = self.run_js("CUSTOM:input.map(function(n){ return R.normIncoming(n, null); })", norm_cases)
        for res_list, exp in zip((qn, jn), (expected_norm, expected_norm)):
            for got, exp_item in zip(res_list, exp):
                self.assertEqual((got["locator"], got["type"]), (exp_item["locator"], exp_item["type"]))
        self.assertEqual(qn, jn)

    def test_31_b1_draft_refs_never_override_saved_block(self) -> None:
        # Saved uses A:u5 via rule onlySaved; loaded does NOT use A:u5.
        # Client passes draftRefs moving onlySaved away from A:u5 -> saved IN_USE MUST still keep allowed:false
        # and response MUST pass validatePlanDataOut!
        nodes = [node_spec(8, "u8", 4), node_spec(5, "u5", 4), node_spec(60, "u60", 4)]
        rules_s = [{"id": "onlySaved", "enabled": 1, "target_node_id": "5", "target_node_identity": "u5", "ipv6_mode": "reject"}]
        kv_c = {"ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8",
                "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8", "fss_node_failover_backup": ""}
        db, um = build_fixture(nodes, 2, rules=rules_s, kv_extra=kv_c)
        lkv = dict(db, ss_basic_shunt_rules=T.b64e("[]"))
        dr_clear = [draft_ref("onlySaved", "service", "4", binding="fixed", active=True, uid="A:u60", locator=60)]
        r = self.run_refs(db, make_refs_req("delete", ["A:u5"], draftRefs=dr_clear), uid_map=um, loaded_kv=lkv)
        d = self.assert_envelope(r["out"])
        self.assert_response_shape(d)
        self.assertFalse(d["allowed"], "draftRefs must not authorize bypassing saved IN_USE block")
        self.assertFalse(d["requiresConfirm"])
        self.assertTrue(any(i["view"] == "saved" and i["owner"] == "onlySaved" and i["status"] == "blocked" and i["reason"] == "IN_USE" for i in d["impacts"]))
        self.assert_js_model_parity([r])

    def test_32_b2_full_to_lite_checks_front_dialer_hops(self) -> None:
        # Active refs with VLESS landing (type 4) + Full-only front hop (6/7/9) via fixed front OR _dialer_proxy.
        runs = []
        for ftype in (6, 7, 9):
            for mode in ("dialer", "fixed_front"):
                with self.subTest(ftype=ftype, mode=mode):
                    if mode == "dialer":
                        nodes = [
                            node_spec(2, "u2", 4, extra={"_dialer_proxy": "60", "_dialer_proxy_identity": "u60"}),
                            node_spec(8, "u8", 4),
                            node_spec(60, "u60", ftype),
                        ]
                        rules = [{"id": "rFront", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "reject"}]
                    else:
                        nodes = [node_spec(2, "u2", 4), node_spec(8, "u8", 4), node_spec(60, "u60", ftype)]
                        rules = [{"id": "rFront", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2",
                                  "dialer_node_id": "60", "dialer_node_identity": "u60", "ipv6_mode": "reject"}]
                    kv = {"ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8",
                          "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8", "fss_node_failover_backup": ""}
                    db, um = build_fixture(nodes, 2, rules=rules, kv_extra=kv)
                    r = self.run_refs(db, make_refs_req("edition.change", [], nextEdition="lite"), uid_map=um)
                    d = self.assert_envelope(r["out"])
                    self.assert_response_shape(d)
                    self.assertFalse(d["allowed"])
                    self.assertTrue(any(i["owner"] == "rFront" and i["status"] == "blocked" and i["reason"] == "ACTIVE_UNSUPPORTED" for i in d["impacts"]), json.dumps(d))
                    self.assertTrue(any(i["reason"] == "ACTIVE_UNSUPPORTED" for i in d["losses"]))
                    self.assertFalse(any(i["owner"] == "quarantine" and "A:u60" in i["path"] for i in d["impacts"]))
                    runs.append(r)
        self.assert_js_model_parity(runs)

    def test_33_b3_candidate_induced_cycle_depth_and_incapable_front(self) -> None:
        # Topology: 9 -> 40 -> 41 (delete 41, replace with candidate 50).
        base_nodes = [
            {"uid": "A:u9", "source": "A", "identity": "u9", "locator": 9, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u40", "source": "A", "identity": "u40", "locator": 40, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u41", "source": "A", "identity": "u41", "locator": 41, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u50", "source": "A", "identity": "u50", "locator": 50, "type": 4, "state": "ready", "connectionDigest": "c"},
            {"uid": "A:u61", "source": "A", "identity": "u61", "locator": 61, "type": 6, "state": "ready", "connectionDigest": "c"},
        ] + [{"uid": f"A:u{k}", "source": "A", "identity": f"u{k}", "locator": k, "type": 4, "state": "ready", "connectionDigest": "c"} for k in range(51, 58)]
        ref9 = draft_ref("rChain", "service", "4", binding="fixed", active=True, uid="A:u9", locator=9, front="inherit")

        def mk_view(ex_override: dict) -> dict:
            ex = {str(n["locator"]): {"ssObfs": "0", "dialerRaw": "", "dialerIdent": ""} for n in base_nodes}
            ex["9"]["dialerRaw"] = "40"
            ex["40"]["dialerRaw"] = "41"
            ex.update(ex_override)
            return {"state": "ready", "nodes": base_nodes, "refs": [ref9], "issues": [], "extras": ex, "fronts": {}, "kvFlags": {"mode": "7"}}

        # 1) Candidate-induced cycle: 9 -> 40 -> 50 -> 9
        v_cyc = mk_view({"50": {"ssObfs": "0", "dialerRaw": "9", "dialerIdent": ""}})
        q_cyc = self.run_pure("make_graph(.view; {}; \"0\"; \"full\"; false) as $g | evaluate_candidate($g; .r; \"A:u50\"; [41])", {"view": v_cyc, "r": ref9})
        j_cyc = self.run_js("CUSTOM:R.evaluateCandidateForView(input.view, input.r, 'A:u50', [41], '0', 'full')", {"view": v_cyc, "r": ref9})
        self.assertEqual(q_cyc, {"ok": False, "reason": "CHAIN_CYCLE"})
        self.assertEqual(j_cyc, q_cyc)

        # 2) Candidate-induced >8 hops: 9 -> 40 -> 50 -> 51 -> 52 -> 53 -> 54 -> 55 -> 56 (9 hops -> CHAIN_DEPTH)
        ex_dep = {str(k): {"ssObfs": "0", "dialerRaw": str(k + 1), "dialerIdent": ""} for k in range(50, 56)}
        v_dep = mk_view(ex_dep)
        q_dep = self.run_pure("make_graph(.view; {}; \"0\"; \"full\"; false) as $g | evaluate_candidate($g; .r; \"A:u50\"; [41])", {"view": v_dep, "r": ref9})
        j_dep = self.run_js("CUSTOM:R.evaluateCandidateForView(input.view, input.r, 'A:u50', [41], '0', 'full')", {"view": v_dep, "r": ref9})
        self.assertEqual(q_dep, {"ok": False, "reason": "CHAIN_DEPTH"})
        self.assertEqual(j_dep, q_dep)

        # 3) Candidate-induced exactly 8 hops: 9 -> 40 -> 50 -> 51 -> 52 -> 53 -> 54 -> 55 -> ok with complete 8-hop path!
        ex_ok8 = {str(k): {"ssObfs": "0", "dialerRaw": str(k + 1), "dialerIdent": ""} for k in range(50, 55)}
        v_ok8 = mk_view(ex_ok8)
        q_ok8 = self.run_pure("make_graph(.view; {}; \"0\"; \"full\"; false) as $g | evaluate_candidate($g; .r; \"A:u50\"; [41])", {"view": v_ok8, "r": ref9})
        j_ok8 = self.run_js("CUSTOM:R.evaluateCandidateForView(input.view, input.r, 'A:u50', [41], '0', 'full')", {"view": v_ok8, "r": ref9})
        self.assertEqual(q_ok8, {"ok": True, "path": ["A:u55", "A:u54", "A:u53", "A:u52", "A:u51", "A:u50", "A:u40", "A:u9"]})
        self.assertEqual(j_ok8, q_ok8)

        # 4) Candidate-induced incapable front: 50 -> 61 (Naive type 6) -> CAPABILITY_LOSS (both front hop and landing replacement).
        v_cap = mk_view({"50": {"ssObfs": "0", "dialerRaw": "61", "dialerIdent": ""}})
        q_cap = self.run_pure("make_graph(.view; {}; \"0\"; \"full\"; false) as $g | evaluate_candidate($g; .r; \"A:u50\"; [41])", {"view": v_cap, "r": ref9})
        j_cap = self.run_js("CUSTOM:R.evaluateCandidateForView(input.view, input.r, 'A:u50', [41], '0', 'full')", {"view": v_cap, "r": ref9})
        self.assertEqual(q_cap, {"ok": False, "reason": "CAPABILITY_LOSS"})
        self.assertEqual(j_cap, q_cap)

        q_cap_land = self.run_pure("make_graph(.view; {}; \"0\"; \"full\"; false) as $g | evaluate_candidate($g; .r; \"A:u50\"; [9])", {"view": v_cap, "r": ref9})
        j_cap_land = self.run_js("CUSTOM:R.evaluateCandidateForView(input.view, input.r, 'A:u50', [9], '0', 'full')", {"view": v_cap, "r": ref9})
        self.assertEqual(q_cap_land, {"ok": False, "reason": "CAPABILITY_LOSS"})
        self.assertEqual(j_cap_land, q_cap_land)

    def test_34_b5_quarantine_index_lite_to_full_and_tombstones(self) -> None:
        # S106-14: Lite -> Full with unoccupied quarantineIndex restores 3 Full-only nodes cleanly (enabled: false).
        nodes_lite = [node_spec(2, "u2", 4)]
        rules_dis = [{"id": "r6", "enabled": 0, "target_node_id": "6", "ipv6_mode": "reject"}]
        kv = {"ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
              "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2", "fss_node_failover_backup": ""}
        db_l, um_l = build_fixture(nodes_lite, 2, rules=rules_dis, kv_extra=kv)
        qidx = [
            {"locator": 6, "uid": "A:u6", "source": "A", "identity": "u6", "type": 6},
            {"locator": 7, "uid": "A:u7", "source": "A", "identity": "u7", "type": 7},
            {"locator": 9, "uid": "A:u9", "source": "A", "identity": "u9", "type": 9},
        ]
        meta_q = self.meta_for(db_l, EPOCH, uid_map=um_l, extra={"quarantineIndex": qidx})
        r_rest = self.run_refs(db_l, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta_q, uid_map=um_l, sim={"edition": "lite"})
        dr = self.assert_envelope(r_rest["out"])
        self.assert_response_shape(dr)
        self.assertTrue(dr["allowed"], json.dumps(dr))
        self.assertTrue(dr["requiresConfirm"])
        q_rest = [i for i in dr["impacts"] if i["reason"] == "RESTORE_FULL_ONLY"]
        self.assertEqual(sorted(p for i in q_rest for p in i["path"]), ["A:u6", "A:u7", "A:u9"])
        r6_ref = [x for x in r_rest["model_input"]["saved"]["refs"] if x["owner"] == "r6" and x["family"] == "4"][0]
        self.assertFalse(r6_ref["active"])

        # S106-15: Lite -> Full with local occupant B:u41 at locator 41 collides with quarantined A:u41 -> MERGE_CONFLICT, overwrites 0.
        nodes_occ = [node_spec(2, "u2", 4, source="A"), node_spec(41, "u41b", 4, source="B")]
        um_occ = [
            {"locator": 2, "uid": "A:u2", "source": "A", "identity": "u2"},
            {"locator": 41, "uid": "B:u41", "source": "B", "identity": "u41b"},
        ]
        db_o, _ = build_fixture(nodes_occ, 2, kv_extra=kv, uid_map=um_occ)
        meta_o = self.meta_for(db_o, EPOCH, uid_map=um_occ, extra={"quarantineIndex": [{"locator": 41, "uid": "A:u41", "source": "A", "identity": "u41", "type": 7}]})
        r_conf = self.run_refs(db_o, make_refs_req("edition.change", [], nextEdition="full"), metadata=meta_o, uid_map=um_occ, sim={"edition": "lite"})
        dc = self.assert_envelope(r_conf["out"])
        self.assert_response_shape(dc)
        self.assertFalse(dc["allowed"])
        self.assertIn("MERGE_CONFLICT", [i["code"] for i in dc["issues"]])
        self.assertTrue(any(i["reason"] == "MERGE_CONFLICT" and i["status"] == "blocked" for i in dc["impacts"]))

        # Tombstone reused blocks restore and blocks snapshot with recreated tombstoned node.
        meta_t = self.meta_for(db_l, EPOCH, uid_map=um_l, extra={"tombstones": [{"uid": "A:u6", "source": "A", "identity": "u6"}]})
        r_t = self.run_refs(db_l, make_refs_req("restore", []), metadata=meta_t, uid_map=um_l,
                            sim={"restoreNodes": [{"locator": 6, "uid": "A:u6", "source": "A", "identity": "u6", "type": 4}]})
        dt = self.assert_envelope(r_t["out"])
        self.assertFalse(dt["allowed"])
        self.assertIn("TOMBSTONE_REUSED", [i["code"] for i in dt["issues"]])
        self.assert_js_model_parity([r_rest, r_conf, r_t])

    def test_35_b6_b7_candidate_follow_inherit_single_rule_and_ipv6_role(self) -> None:
        # B6: Single active rule with ipv6_mode="inherit" + WebRTC follow sys; replacing node 5 with valid candidate A:u60
        # must replace fixed, follow, AND inherit refs without falsely emitting RECOMPILATION_REQUIRED!
        nodes = [node_spec(5, "u5", 4), node_spec(60, "u60", 4), node_spec(8, "u8", 4)]
        rules_s = [{"id": "onlyInherit", "enabled": 1, "target_node_id": "5", "target_node_identity": "u5", "ipv6_mode": "inherit"}]
        kv_s = {
            "ss_basic_mode": "7", "fss_node_current": "5", "fss_node_current_identity": "u5",
            "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8",
            "fss_node_failover_backup": "",
            "ss_basic_block_webrtc": "1", "ss_basic_block_webrtc_action": "proxy", "ss_basic_block_webrtc_node": "",
        }
        db_s, um_s = build_fixture(nodes, 2, rules=rules_s, kv_extra=kv_s)
        lkv = dict(db_s, fss_node_current="8", fss_node_current_identity="u8", ss_basic_shunt_rules=T.b64e("[]"))
        r_b6 = self.run_refs(db_s, make_refs_req("delete", ["A:u5"], candidateId="A:u60"), uid_map=um_s, loaded_kv=lkv)
        d_b6 = self.assert_envelope(r_b6["out"])
        self.assert_response_shape(d_b6)
        self.assertTrue(d_b6["allowed"], json.dumps(d_b6))
        self.assertNotIn("RECOMPILATION_REQUIRED", [i["code"] for i in d_b6["issues"]])
        for owner, fam in (("sys", "both"), ("rtc", "4"), ("onlyInherit", "4"), ("onlyInherit", "6")):
            rows = [i for i in d_b6["impacts"] if i["view"] == "saved" and i["owner"] == owner and i["family"] == fam]
            self.assertEqual(len(rows), 1, (owner, fam, d_b6["impacts"]))
            self.assertEqual((rows[0]["status"], rows[0]["reason"], rows[0]["path"]), ("changed", "REPLACED", ["A:u60"]))

        # B7: Setting ss_basic_proxy_ipv6_node (role="ipv6") must NOT bypass last-rule protection!
        kv_b7 = {
            "ss_basic_mode": "7", "fss_node_current": "8", "fss_node_current_identity": "u8",
            "ss_basic_shunt_default_node": "8", "ss_basic_shunt_default_node_identity": "u8",
            "ss_basic_proxy_ipv6_node": "60", "ss_basic_proxy_ipv6_node_identity": "u60",
            "fss_node_failover_backup": "",
        }
        db_b7, um_b7 = build_fixture(nodes, 2, rules=rules_s, kv_extra=kv_b7)
        snap_b7 = self.snapshot_read(db_b7, 2, self.meta_for(db_b7, uid_map=um_b7))
        self.assertTrue(any(x["role"] == "ipv6" for x in snap_b7["data"]["refs"]))
        dr_off = [dict(x, active=False) for x in snap_b7["data"]["refs"] if x["owner"] == "onlyInherit"]
        r_b7 = self.run_refs(db_b7, make_refs_req("edition.change", [], nextEdition="full", draftRefs=dr_off), uid_map=um_b7)
        d_b7 = self.assert_envelope(r_b7["out"])
        self.assertFalse(d_b7["allowed"], "role=ipv6 bypassed last-rule protection")
        self.assertIn("RECOMPILATION_REQUIRED", [i["code"] for i in d_b7["issues"]])
        self.assert_js_model_parity([r_b6, r_b7])

    def test_36_m3_m5_m6_m7_m4_regressions(self) -> None:
        # M3: Mid-call metadata mutation during refs.plan returns CONFLICT.
        db, um = r12_fixture(2)
        meta = self.meta_for(db, EPOCH, uid_map=um)
        meta_hook = 'printf \'{"revision":99,"storageDigest":"%s","uidMap":[]}\' "' + meta["storageDigest"] + '" > "$FSS4_METADATA_FILE"'
        r_m3 = self.run_refs(db, make_refs_req("delete", ["A:u2"]), metadata=meta, mutate_hooks={30: meta_hook}, check_side_effects=False)
        d_m3 = self.assert_envelope(r_m3["out"], kind="error")
        self.assertEqual(d_m3["code"], "CONFLICT")
        self.assertEqual(d_m3["writes"], 0)

        # M5: front:"fixed" pointing to pending node reports FRONT_PENDING (not FRONT_DANGLING).
        nodes_m5 = [node_spec(2, "u2", 4), node_spec(8, "u8", 4)]
        um_m5 = [{"locator": 2, "uid": "A:u2", "source": "A", "identity": "u2"}]  # node 8 unregistered -> pending
        rules_m5 = [{"id": "rPend", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "dialer_node_id": "8", "ipv6_mode": "reject"}]
        kv_m5 = {"ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
                 "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2", "fss_node_failover_backup": ""}
        db_m5, _ = build_fixture(nodes_m5, 2, rules=rules_m5, kv_extra=kv_m5, uid_map=um_m5)
        r_m5 = self.run_refs(db_m5, make_refs_req("edition.change", [], nextEdition="full"), uid_map=um_m5)
        d_m5 = self.assert_envelope(r_m5["out"])
        self.assertFalse(d_m5["allowed"])
        rp_rows = [i for i in d_m5["impacts"] if i["view"] == "saved" and i["owner"] == "rPend" and i["family"] == "4"]
        self.assertEqual(len(rp_rows), 1)
        self.assertEqual((rp_rows[0]["status"], rp_rows[0]["reason"]), ("blocked", "FRONT_PENDING"))

        # M6: refresh_plan null identity guard, cross-profile locator collision, and non-null type preservation.
        nodes_m6 = [node_spec(2, "u2loc", 4, source="local"), node_spec(8, "u8a", 4, source="A")]
        kv_m6 = {"ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2loc",
                 "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2loc", "fss_node_failover_backup": ""}
        db_m6, um_m6 = build_fixture(nodes_m6, 2, kv_extra=kv_m6)
        # Cross-profile collision: incoming A node uses locator 2 occupied by local node -> IDENTITY_MISMATCH.
        sim_coll = {"refreshResult": {"status": "ok", "profile": "A", "nodes": [
            {"locator": 8, "identity": "u8a", "source": "A", "type": 4},
            {"locator": 2, "identity": "u99a", "source": "A", "type": 4},
        ]}}
        r_m6_coll = self.run_refs(db_m6, make_refs_req("subscription.refresh", ["A"]), uid_map=um_m6, sim=sim_coll)
        d_m6c = self.assert_envelope(r_m6_coll["out"])
        self.assertFalse(d_m6c["allowed"])
        self.assertIn("IDENTITY_MISMATCH", [i["code"] for i in d_m6c["issues"]])

        # Incoming node with missing type (null) must NOT overwrite valid saved type 4 with null.
        sim_nullt = {"refreshResult": {"status": "ok", "profile": "A", "nodes": [
            {"locator": 8, "identity": "u8a", "source": "A"},
        ]}}
        r_m6_nt = self.run_refs(db_m6, make_refs_req("subscription.refresh", ["A"]), uid_map=um_m6, sim=sim_nullt)
        d_m6nt = self.assert_envelope(r_m6_nt["out"])
        self.assertTrue(d_m6nt["allowed"], json.dumps(d_m6nt))

        # restore_apply uid-match at different locator checks source/identity and conflicts on mismatch.
        occ_u = {"uid": "A:u8", "source": "A", "identity": "u8", "locator": 9, "type": 4, "state": "ready", "connectionDigest": "c"}
        v_ra = {"state": "ready", "nodes": [occ_u], "refs": [], "issues": [], "extras": {}, "fronts": {}, "kvFlags": {}}
        q_ra = self.run_pure("restore_apply(.v; .inc)", {"v": v_ra, "inc": [{"locator": 8, "uid": "A:u8", "source": "B", "identity": "u8", "type": 7}]})
        j_ra = self.run_js("CUSTOM:R.restoreApply(input.v, input.inc)", {"v": v_ra, "inc": [{"locator": 8, "uid": "A:u8", "source": "B", "identity": "u8", "type": 7}]})
        self.assertEqual(q_ra["conflicts"], [8])
        self.assertEqual(q_ra["nodes"][0]["type"], 4)
        self.assertEqual(j_ra, q_ra)

        # M7: custom JSON sets share:false / shareReason:"UNSUPPORTED_SHARE" in cap_for_type & node_cap.
        q_cj = self.run_pure("cap_for_type(4; \"0\"; \"full\"; \"0\"; true)", None)
        j_cj = self.run_js("CUSTOM:R.capForType(4, '0', 'full', '0', true)", None)
        self.assertEqual(q_cj["share"], False)
        self.assertEqual(q_cj["shareReason"], "UNSUPPORTED_SHARE")
        self.assertEqual(j_cj, q_cj)
        q_ncj = self.run_pure("node_cap({locator:2, type:4}; {\"2\":{ssObfs:\"0\", useJson:true}}; \"full\"; \"0\")", None)
        j_ncj = self.run_js("CUSTOM:R.nodeCap({locator:2, type:4}, {'2':{ssObfs:'0', useJson:true}}, 'full', '0')", None)
        self.assertEqual(q_ncj["share"], False)
        self.assertEqual(q_ncj["shareReason"], "UNSUPPORTED_SHARE")
        self.assertEqual(j_ncj, q_ncj)

        # m4: legacy ref pointing to pending node reports REFERENCE_PENDING (not kind:"node").
        v_leg = {
            "state": "needs_review",
            "nodes": [{"uid": None, "source": "A", "identity": "u2", "locator": 2, "type": 4, "state": "pending", "connectionDigest": "c"}],
            "refs": [draft_ref("def", "fallback", "both", binding="legacy", active=True)],
            "issues": [], "extras": {}, "fronts": {}, "kvFlags": {"mode": "7", "legacySysLoc": 2},
        }
        q_leg = self.run_pure("make_graph(.v; {}; \"0\"; \"full\"; false) as $g | expand_ref_chain($g; .v.refs[0])", {"v": v_leg})
        j_leg = self.run_js("CUSTOM:R.expandRefChainForView(input.v, input.v.refs[0], '0', 'full')", {"v": v_leg})
        self.assertEqual(q_leg["code"], "REFERENCE_PENDING")
        self.assertEqual(j_leg, q_leg)

        self.assert_js_model_parity([r_m5, r_m6_coll, r_m6_nt])


if __name__ == "__main__":
    unittest.main()

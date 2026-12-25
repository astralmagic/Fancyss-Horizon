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
SCRIPTS = ROOT / "fancyss/scripts"
ROLES_SH = SCRIPTS / "ss_fss4_roles.sh"
SNAPSHOT_SH = SCRIPTS / "ss_fss4_snapshot.sh"
REFS_SH = SCRIPTS / "ss_fss4_refs.sh"
TXN_SH = SCRIPTS / "ss_fss4_txn.sh"

import sys
sys.path.insert(0, str(ROOT / "tests"))
import test_fss4_txn as TXN  # noqa: E402

EPOCH = {
    "bootId": "B1", "wanEpoch": 4, "runEpoch": 7, "savedRevision": 12,
    "loadedRevision": 12, "resourceDigest": "rules1", "capabilityDigest": "cap1",
}
FAULT_KEYS = ["code", "path", "retry", "writes", "requestId", "expected", "observed"]
PASSWORD_MARKER = "RoleTestPlainPassword-993811"
URL_MARKER = "https://sub.example.invalid/feed?token=tok_secret_8177"
UUID_MARKER = "uuid-secret-81ab-41cd-99ef"

B64_NODE_FIELDS = {"password", "naive_pass", "v2ray_json", "xray_json", "tuic_json"}
UNSET = object()


def to_posix(p: Path | str) -> str:
    s = str(p).replace("\\", "/")
    if os.name == "nt" and re.match(r"^[A-Za-z]:/", s):
        return "/" + s[0].lower() + s[2:]
    return s


def b64e(value) -> str:
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8") if not isinstance(value, (str, bytes)) else (
        value.encode("utf-8") if isinstance(value, str) else value
    )
    return base64.b64encode(raw).decode("ascii")


def b64d(raw: str) -> bytes:
    return base64.b64decode(raw.encode("ascii"))


def b64d_json(raw: str):
    return json.loads(b64d(raw).decode("utf-8"))


def node_doc(loc: int, ident: str | None, ntype: int, mode=UNSET, source: str = "A",
             dialer=None, dialer_ident=None, extra: dict | None = None) -> dict:
    d = {
        "type": str(ntype),
        "name": f"Node-{loc}",
        "_id": str(loc),
        "password": PASSWORD_MARKER,
        "server": "node.example.invalid",
        "port": "443",
    }
    if ident is not None:
        d["_identity"] = ident
    d["_profile_id"] = source
    if mode is not UNSET:
        d["mode"] = mode
    if dialer is not None:
        d["_dialer_proxy"] = dialer
        d["_dialer_proxy_identity"] = dialer_ident or ""
    if extra:
        d.update(extra)
    return d


def build_kv(schema: int, nodes: list[dict], rules: list | None = None, extra: dict | None = None,
             include_identity_shadow: bool = True) -> dict[str, str]:
    kv: dict[str, str] = {
        "fss_data_schema": str(schema),
        "ss_basic_mode": "7",
        "ss_basic_shunt_ingress_mode": "2",
        "ss_basic_shunt_default_node": "2",
        "ss_basic_shunt_default_dialer_node": "",
        "ss_basic_dns_plan": "1",
        "ss_basic_shunt_rules": b64e(rules if rules is not None else []),
        "ss_basic_block_webrtc": "0",
        "ss_basic_block_webrtc_action": "reject",
        "ss_basic_node_ipv4_only": "0",
        "ss_basic_fw_batch_restore": "1",
    }
    locs = [int(n["_id"]) for n in nodes]
    if schema == 2:
        kv["fss_node_order"] = ",".join(str(x) for x in locs)
        kv["fss_node_next_id"] = str((max(locs) if locs else 0) + 1)
        for n in nodes:
            doc = {k: v for k, v in n.items() if v is not None}
            if "password" in doc:
                doc["password"] = b64e(str(doc["password"]))
            kv[f"fss_node_{n['_id']}"] = b64e(doc)
    else:
        for n in nodes:
            for k, v in n.items():
                if v is None:
                    continue
                if k in ("_id", "_profile_id"):
                    continue
                key = f"ssconf_basic_{k}_{n['_id']}"
                kv[key] = b64e(str(v)) if k in B64_NODE_FIELDS else str(v)
    kv["ssconf_basic_node"] = "2"
    kv["ss_failover_s4_3"] = "8"
    if include_identity_shadow:
        kv["fss_node_current_identity"] = "u2"
        kv["fss_failover_node_identity"] = "u8"
    if extra:
        for k, v in extra.items():
            if v is None:
                kv.pop(k, None)
            else:
                kv[k] = str(v)
    if schema == 2:
        kv.pop("ssconf_basic_node", None)
        kv.pop("ss_failover_s4_3", None)
    else:
        kv.pop("fss_node_current", None)
        kv.pop("fss_node_failover_backup", None)
    return kv


def default_nodes() -> list[dict]:
    # Non-contiguous order deliberately 41, 2, 8 in kv builder below by default fixture.
    return [
        node_doc(2, "u2", 0, mode="3", extra={"ss_obfs": "0"}),
        node_doc(8, "u8", 4, mode="5"),
        node_doc(41, "u41", 8),
    ]


def default_rules() -> list[dict]:
    return [
        {
            "id": "video", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2",
            "dialer_node_id": "", "dialer_node_identity": "",
            "ipv6_mode": "node", "ipv6_node_id": "41", "ipv6_node_identity": "u41",
            "ipv6_dialer_node_id": "NONE", "ipv6_dialer_node_identity": "",
            "remark": "video-keep", "port": "443", "x_hidden_ext": "keep-hidden",
        },
        {
            "id": "paused", "enabled": 0, "target_node_id": "8", "target_node_identity": "u8",
            "ipv6_mode": "inherit", "dialer_node_id": "NONE",
        },
    ]


def rich_kv(schema: int, mode: str = "7") -> dict[str, str]:
    extra = {
        "ss_basic_mode": mode,
        "ss_basic_shunt_ingress_mode": "5",
        "ss_basic_shunt_default_node": "2",
        "ss_basic_shunt_default_node_identity": "u2",
        "ss_basic_shunt_default_dialer_node": "NONE",
        "ss_basic_shunt_default_dialer_node_identity": "",
        "ss_basic_proxy_ipv6": "1",
        "ss_basic_proxy_ipv6_node": "41",
        "ss_basic_proxy_ipv6_node_identity": "u41",
        "ss_basic_dns_plan": "1",
        "fss4_saved_revision": "12",
        "ss_basic_dns_upstream_1": "223.5.5.5",
        "ss_acl_ip_0": "192.0.2.10",
        "ss_acl_mac_0": "02:00:00:00:00:10",
        "ss_acl_mode_0": "2",
        "ss_acl_match_0": "ip",
        "ss_basic_fp_reuse_dnsmasq": "1",
        "ss_basic_fp_reuse_chnroute": "0",
        "ss_basic_fp_reuse_xray": "1",
        "ss_basic_fp_reuse_airport_dns": "0",
        "ss_basic_subscribe_url": URL_MARKER,
        "ss_basic_uuid_ext": UUID_MARKER,
    }
    if schema == 2:
        extra.update({
            "fss_node_current": "2", "fss_node_current_identity": "u2",
            "fss_node_failover_backup": "8", "fss_node_failover_identity": "u8",
        })
    else:
        extra.update({
            "ssconf_basic_node": "2", "ss_failover_s4_3": "8",
            "fss_node_current_identity": "u2", "fss_failover_node_identity": "u8",
        })
    kv = build_kv(schema, default_nodes(), default_rules(), extra)
    # Put explicit non-sorted order in schema 2 to verify order fidelity.
    if schema == 2:
        kv["fss_node_order"] = "41,2,8"
    else:
        # Schema 1 numeric order is sorted by locator; non-contiguous 2/8/41 already non-contiguous.
        pass
    return kv


def make_uid_map(nodes: list[dict]) -> list[dict]:
    out = []
    for n in nodes:
        src = n.get("_profile_id") or "local"
        ident = n.get("_identity")
        out.append({"locator": int(n["_id"]), "uid": f"{src}:{ident}", "source": src, "identity": ident})
    return out


def snapshot_dir_bytes(base: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if not base.exists():
        return out
    for p in sorted(base.rglob("*")):
        rel = p.relative_to(base).as_posix()
        if p.is_symlink():
            out[rel + "@"] = os.readlink(p).encode("utf-8")
        elif p.is_file():
            out[rel] = p.read_bytes()
        elif p.is_dir():
            out[rel + "/"] = b""
    return out


class RolesEnv:
    """Isolated mock DBus + spy + fixture root. Never touches real router paths."""

    APPLET_CANDIDATES = (
        "sha256sum", "awk", "mktemp", "cat", "chmod", "rm", "mkdir", "cp", "mv", "ln", "rmdir",
        "stat", "sync", "tr", "sed", "sort", "wc", "head", "tail", "cut", "which",
    )

    def __init__(self, outer: Path, kv: dict[str, str], busybox: str = "", use_applets: bool = False,
                 metadata: dict | None = None, dash_bin: str = ""):
        self.dir = outer
        self.watched = self.dir / "watched"
        self.watched.mkdir(mode=0o700)
        self.tmp = self.watched / "tmp"
        self.tmp.mkdir(mode=0o700)
        self.scratch_outside = self.dir / "scratch_outside"
        self.scratch_outside.mkdir(mode=0o700)
        self.all_list = self.dir / "all.list"
        self.set_kv(kv)
        self.ops_log = self.dir / "dbus_ops.log"
        self.ops_log.write_text("", encoding="utf-8")
        self.spies_log = self.dir / "spies.log"
        self.spies_log.write_text("", encoding="utf-8")

        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.dbus = self.bin / "dbus"
        self.dbus.write_text(
            "#!/bin/sh\n"
            f'printf "%s|%s\\n" "${{1:-}}" "${{2:-}}" >> "{to_posix(self.ops_log)}"\n'
            'if [ "${1:-}" != "list" ]; then exit 9; fi\n'
            f'awk -v p="${{2:-}}" \'index($0, p) == 1 {{ print }}\' "{to_posix(self.all_list)}"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        self.dbus.chmod(0o755)
        for name in ("service", "rc_service", "systemctl", "crontab", "cru", "dummy_script.sh",
                     "node-tool", "sub-tool", "logger", "ssconfig.sh", "ssconfig", "crond"):
            sp = self.bin / name
            sp.write_text(f'#!/bin/sh\nprintf "%s %s\\n" "{name}" "$*" >> "{to_posix(self.spies_log)}"\nexit 0\n', encoding="utf-8")
            sp.chmod(0o755)

        self.jq_real = os.environ.get("FSS4_JQ_BIN") or shutil.which("jq") or ""
        self.sha_real = os.environ.get("FSS4_SHA256SUM_BIN") or shutil.which("sha256sum") or ""
        self.busybox = busybox
        self.dash_bin = dash_bin or shutil.which("dash") or ""
        self.use_applets = use_applets
        self.applet_bin = self.dir / "applets"
        if use_applets:
            if not busybox:
                raise RuntimeError("applets mode requires busybox")
            self.applet_bin.mkdir()
            listed = set(subprocess.run([busybox, "--list"], capture_output=True, text=True, check=True).stdout.split())
            for name in self.APPLET_CANDIDATES:
                if name in listed:
                    (self.applet_bin / name).symlink_to(busybox)

        sha_target = str(self.applet_bin / "sha256sum") if (use_applets and (self.applet_bin / "sha256sum").exists()) else self.sha_real
        self.sha_wrap = self.dir / "sha_wrap.sh"
        self.sha_wrap.write_text(f'#!/bin/sh\nexec "{to_posix(sha_target)}" "$@"\n', encoding="utf-8")
        self.sha_wrap.chmod(0o755)

        self.meta_path = self.watched / "metadata.json"
        if metadata is not None:
            self.meta_path.write_text(json.dumps(metadata, ensure_ascii=False), encoding="utf-8")
            self.meta_path.chmod(0o600)
        self.kv_fixture = self.dir / "kv_fixture.json"
        self.kv_fixture.write_text(json.dumps(kv, ensure_ascii=False), encoding="utf-8")

        self.env = {
            "PATH": ":".join([to_posix(self.bin)] + ([to_posix(self.applet_bin)] if use_applets else []) + ["/usr/bin", "/bin"]),
            "TMPDIR": to_posix(self.tmp),
            "LC_ALL": "C",
            "FSS4_JQ_BIN": to_posix(self.jq_real),
            "FSS4_SHA256SUM_BIN": to_posix(self.sha_wrap),
            "FSS4_METADATA_FILE": to_posix(self.meta_path),
            "FSS4_COMMON_SH": to_posix(SCRIPTS / "ss_fss4_common.sh"),
            "FSS4_SNAPSHOT_SH": to_posix(SNAPSHOT_SH),
            "FSS4_REFS_SH": to_posix(REFS_SH),
        }

    def set_kv(self, kv: dict[str, str]) -> None:
        self.kv = dict(kv)
        self.all_list.write_text("".join(f"{k}={v}\n" for k, v in sorted(self.kv.items())), encoding="utf-8")

    def write_meta(self, meta: dict, with_digest: bool = True) -> dict:
        meta = copy.deepcopy(meta)
        meta.setdefault("revision", 12)
        self.meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        self.meta_path.chmod(0o600)
        if with_digest:
            coll = self.dir / ("coll_" + hashlib.sha256(os.urandom(4)).hexdigest()[:8])
            cmd = f'. "$1" && fss4_collect_kv "$2" "$3" >/dev/null'
            subprocess.run(["sh", "-c", cmd, "sh", to_posix(SNAPSHOT_SH), to_posix(coll), to_posix(self.jq_real)],
                           env=dict(self.env), check=True, capture_output=True, timeout=60)
            raw = (coll / "allkv.json").read_bytes()
            meta["storageDigest"] = hashlib.sha256(raw).hexdigest()
            coll_dir = coll
            shutil.rmtree(coll_dir, ignore_errors=True)
            self.meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        return meta

    def shell_prefix(self, kind: str = "sh") -> list[str]:
        if kind == "sh":
            return ["sh"]
        if kind == "dash":
            if not self.dash_bin:
                raise unittest.SkipTest("dash not available")
            return [to_posix(self.dash_bin)]
        if kind == "busybox":
            if not self.busybox:
                raise unittest.SkipTest("busybox not configured")
            return [to_posix(self.busybox), "ash"]
        raise ValueError(kind)

    def call_roles(self, method: str, data: dict | None = None, *, raw: str | None = None,
                   shell: str = "sh", kv_file: bool = False, sourced: bool = False,
                   extra_env: dict | None = None, unset_env: tuple[str, ...] = ()) -> dict:
        env = dict(self.env)
        for k in unset_env:
            env.pop(k, None)
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = str(v)
        if kv_file and "FSS4_KV_FILE" not in (extra_env or {}):
            env["FSS4_KV_FILE"] = to_posix(self.kv_fixture)
        elif "FSS4_KV_FILE" in env and (extra_env or {}).get("FSS4_KV_FILE") == "":
            env.pop("FSS4_KV_FILE", None)
        ops_before = self.ops_log.read_text(encoding="utf-8")
        spies_before = self.spies_log.read_bytes()
        payload = raw if raw is not None else json.dumps({"v": 1, "method": method, "kind": "request", "data": data}, ensure_ascii=False)
        prefix = self.shell_prefix(shell)
        fn_map = {
            "roles.read": "fss4_roles_read",
            "roles.resolve": "fss4_roles_resolve",
            "roles.migration.preview": "fss4_roles_migration_preview",
            "roles.migration.confirm": "fss4_roles_migration_confirm",
            "roles.edition": "fss4_roles_edition",
            "roles.install": "fss4_roles_install",
            "roles.compat": "fss4_roles_compat",
        }
        if sourced:
            fn = fn_map[method]
            cmd = prefix + ["-c", '. "$1"; "$2"', "sh", to_posix(ROLES_SH), fn]
        else:
            cmd = prefix + [to_posix(ROLES_SH), method]
        proc = subprocess.run(cmd, input=payload.encode("utf-8"), capture_output=True, env=env, timeout=120)
        assert proc.returncode == 0, f"rc={proc.returncode} stderr={proc.stderr!r} stdout={proc.stdout!r}"
        assert proc.stderr == b"", f"unexpected stderr: {proc.stderr!r}"
        assert self.spies_log.read_bytes() == spies_before, f"spy invoked: {self.spies_log.read_text()}"
        ops_after = self.ops_log.read_text(encoding="utf-8")
        new_ops = ops_after[len(ops_before):].strip().splitlines()
        return {"out": json.loads(proc.stdout.decode("utf-8")), "raw": proc.stdout.decode("utf-8"), "dbusOps": new_ops}

    def make_install_dir(self, name: str, kv: dict[str, str], meta: dict | None = None) -> Path:
        d = self.tmp / name
        d.mkdir(mode=0o700, parents=False, exist_ok=True)
        d.chmod(0o700)
        (d / "kv.json").write_text(json.dumps(kv, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        (d / "kv.json").chmod(0o600)
        if meta is not None:
            (d / "metadata-v1.json").write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
            (d / "metadata-v1.json").chmod(0o600)
        return d

    def install_call(self, d: Path, data: dict, shell: str = "sh", inject: str | None = None,
                     test_mode: bool = True, extra_env: dict | None = None) -> dict:
        env = {"FSS4_INSTALL_DIR": to_posix(d), "FSS4_KV_FILE": ""}
        if test_mode:
            env["FSS4_TEST_MODE"] = "1"
        else:
            env["FSS4_TEST_MODE"] = "0"
        if inject is not None:
            env["FSS4_ROLES_INJECT"] = inject
        else:
            env["FSS4_ROLES_INJECT"] = ""
        if extra_env:
            env.update(extra_env)
        r = self.call_roles("roles.install", data, shell=shell, extra_env=env)
        return r

    @staticmethod
    def install_req(job_id: str, op: str = "run", schema: int = 2, edition: str = "full") -> dict:
        return {"jobId": job_id, "op": op, "schema": schema, "edition": edition, "fromVersion": "3.6.10"}


class Fss4RolesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.jq_bin = os.environ.get("FSS4_JQ_BIN") or shutil.which("jq") or ""
        if not cls.jq_bin or not Path(cls.jq_bin).exists():
            raise unittest.SkipTest("jq is required (set FSS4_JQ_BIN)")
        cls.sha_bin = os.environ.get("FSS4_SHA256SUM_BIN") or shutil.which("sha256sum") or ""
        if not cls.sha_bin:
            raise unittest.SkipTest("sha256sum is required")
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        if cls.busybox and not Path(cls.busybox).exists():
            raise unittest.SkipTest(f"busybox not found: {cls.busybox}")
        cls.applet_mode = os.environ.get("FSS4_BUSYBOX_APPLETS") == "1"
        if cls.applet_mode and not cls.busybox:
            raise unittest.SkipTest("FSS4_BUSYBOX_APPLETS requires FSS_TEST_BUSYBOX")
        cls.shell_kind = "busybox" if cls.busybox else "sh"

    def make_env(self, schema: int = 2, kv: dict | None = None, meta: dict | None = None) -> RolesEnv:
        outer = Path(tempfile.mkdtemp(prefix="fss4_roles_py_"))
        self.addCleanup(shutil.rmtree, outer, True)
        kv_doc = kv if kv is not None else rich_kv(schema)
        env = RolesEnv(outer, kv_doc, busybox=self.busybox, use_applets=self.applet_mode,
                       dash_bin=shutil.which("dash") or "")
        if meta is not None:
            env.write_meta(meta)
        return env

    def assert_fault(self, res: dict, method: str, code: str | None = None) -> dict:
        out = res["out"]
        self.assertEqual(out["v"], 1)
        self.assertEqual(out["method"], method)
        self.assertEqual(out["kind"], "error", out)
        self.assertEqual(sorted(out["data"].keys()), sorted(FAULT_KEYS))
        self.assertEqual(out["data"]["writes"], 0)
        self.assertIsNone(out["data"]["requestId"])
        if code is not None:
            self.assertEqual(out["data"]["code"], code, out)
        return out["data"]

    def assert_no_secret_leak(self, raw: str) -> None:
        for marker in (PASSWORD_MARKER, URL_MARKER, "tok_secret_8177", UUID_MARKER):
            self.assertNotIn(marker, raw, f"sensitive marker leaked: {marker}")

    def assert_read_only_dbus(self, res: dict, allow_dbus: bool = True) -> None:
        if allow_dbus:
            self.assertTrue(all(op.startswith("list|") for op in res["dbusOps"]), res["dbusOps"])
        else:
            self.assertEqual(res["dbusOps"], [], f"unexpected dbus calls: {res['dbusOps']}")

    def shell_matrix(self):
        kinds = ["sh"]
        if shutil.which("dash"):
            kinds.append("dash")
        if self.busybox:
            kinds.append("busybox")
        return kinds

    # 1. Separation of focus, single-node preference, system, fixed/follow fallback, backup, IPv6, front.
    def test_01_role_model_separation_and_mode7_never_node_preference(self) -> None:
        for schema in (1, 2):
            kv = rich_kv(schema, mode="7")
            # Add a node polluted with legacy mode 7.
            if schema == 2:
                doc = b64d_json(kv["fss_node_8"])
                doc["mode"] = "7"
                kv["fss_node_8"] = b64e(doc)
            else:
                kv["ssconf_basic_mode_8"] = "7"
            env = self.make_env(schema, kv)
            base = {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH, "focusLocator": 8}
            for sh_kind in self.shell_matrix():
                before = snapshot_dir_bytes(env.watched)
                res = env.call_roles("roles.read", base, shell=sh_kind)
                d = res["out"]["data"]
                self.assertEqual(res["out"]["kind"], "response", res)
                self.assertEqual(d["writes"], 0)
                self.assertEqual(d["mode"]["planMode"], "7")
                self.assertEqual(d["mode"]["usage"], "shunt")
                self.assertEqual(d["focus"]["locator"], 8)
                self.assertEqual(d["focus"]["identity"], "u8")
                # System stays A=2 even though UI focus is B=8.
                self.assertEqual(d["system"]["locator"], 2)
                self.assertEqual(d["singleNodePreference"]["nodeLocator"], 2)
                self.assertEqual(d["singleNodePreference"]["mode"], "3")
                # Polluted node mode 7 is NOT a valid preference and is never filled by global mode 7.
                nm = {x["locator"]: x for x in d["nodeModes"]}
                self.assertIsNone(nm[8]["mode"])
                self.assertTrue(nm[8]["needsReselect"])
                self.assertEqual(nm[8]["reselectReason"], "shunt_mode_7")
                self.assertIsNone(nm[41]["mode"])
                self.assertTrue(nm[41]["needsReselect"])
                self.assertIsNot(d["nodeModes"], d["mode"])
                # Backup & independent IPv6 & front preserved separately.
                self.assertEqual(d["backup"]["locator"], 8)
                self.assertEqual(d["independent6"]["enabled"]["effective"], True)
                self.assertEqual(d["independent6"]["global"]["locator"], 41)
                v6_rule = [r for r in d["independent6"]["rules"] if r["owner"] == "video"][0]
                self.assertTrue(v6_rule["independent"])
                self.assertEqual(v6_rule["locator"], 41)
                # Schema-specific node mode storage locations preserved.
                self.assertEqual(nm[2]["storageKey"], "ssconf_basic_mode_2" if schema == 1 else "fss_node_2.mode")
                self.assertEqual(snapshot_dir_bytes(env.watched), before)
                self.assert_read_only_dbus(res, allow_dbus=True)
                self.assert_no_secret_leak(res["raw"])

            # Non-7 global mode must not fill a missing node preference either.
            kv5 = rich_kv(schema, mode="5")
            if schema == 2:
                doc = b64d_json(kv5["fss_node_41"])
                doc["mode"] = ""
                kv5["fss_node_41"] = b64e(doc)
            else:
                kv5["ssconf_basic_mode_41"] = ""
            env5 = self.make_env(schema, kv5)
            d5 = env5.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}, kv_file=True)["out"]["data"]
            nm5 = {x["locator"]: x for x in d5["nodeModes"]}
            self.assertEqual(d5["mode"]["planMode"], "5")
            self.assertIsNone(nm5[41]["mode"])
            self.assertTrue(nm5[41]["needsReselect"])
            self.assertEqual(d5["singleNodePreference"]["canFillFromGlobal"], False)

    # 2. Empty, DIRECT, NONE, fixed same-number, invalid identity, locator reuse, front tri-state on both storages.
    def test_02_special_tokens_front_tristate_and_identity_reuse_readonly(self) -> None:
        for schema in (1, 2):
            for raw_t, expected_b in [
                ("", "legacy"), ("DIRECT", "direct"), ("NONE", "none"), ("REJECT", "reject"), ("FOLLOW", "follow"),
            ]:
                kv = rich_kv(schema)
                kv["ss_basic_shunt_default_node"] = raw_t
                if raw_t in ("DIRECT", "REJECT", "NONE", "FOLLOW"):
                    kv["ss_basic_shunt_default_node_identity"] = ""
                env = self.make_env(schema, kv)
                before = snapshot_dir_bytes(env.watched)
                for sh_kind in self.shell_matrix():
                    res = env.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}, shell=sh_kind)
                    d = res["out"]["data"]
                    self.assertEqual(d["fallback"]["binding"], expected_b, (schema, raw_t, d["fallback"]))
                    self.assertEqual(d["fallback"]["raw"], raw_t)
                    self.assertEqual(d["writes"], 0)
                    self.assert_read_only_dbus(res)
                    self.assertEqual(snapshot_dir_bytes(env.watched), before)
                # Explicit fixed 2 equals system 2 in locator but remains binding=fixed, never follow.
                kv2 = rich_kv(schema)
                kv2["ss_basic_shunt_default_node"] = "2"
                kv2["ss_basic_shunt_default_node_identity"] = "u2"
                kv2["ss_basic_shunt_default_dialer_node"] = "8"
                kv2["ss_basic_shunt_default_dialer_node_identity"] = "u8"
                env2 = self.make_env(schema, kv2)
                d2 = env2.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}, kv_file=True)["out"]["data"]
                self.assertEqual(d2["fallback"]["binding"], "fixed")
                self.assertEqual(d2["fallback"]["relationOrigin"], "key")
                self.assertEqual(d2["fallback"]["front"]["mode"], "fixed")
                self.assertEqual(d2["fallback"]["front"]["locator"], 8)

            # Front inherit("") vs NONE vs fixed must remain three separate relations.
            kv_f = rich_kv(schema)
            rules_f = copy.deepcopy(default_rules())
            rules_f[0]["dialer_node_id"] = ""
            rules_f[0]["ipv6_dialer_node_id"] = "NONE"
            rules_f[1]["enabled"] = 1
            rules_f[1]["dialer_node_id"] = "8"
            rules_f[1]["dialer_node_identity"] = "u8"
            kv_f["ss_basic_shunt_rules"] = b64e(rules_f)
            kv_f["ss_basic_shunt_default_node"] = "DIRECT"
            kv_f["ss_basic_shunt_default_dialer_node"] = "8"
            env_f = self.make_env(schema, kv_f)
            df = env_f.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}, kv_file=True)["out"]["data"]
            self.assertEqual(df["fallback"]["front"]["mode"], "fixed")  # raw config preserved
            self.assertFalse(df["fallback"]["frontApplicable"])  # direct has no effective front
            self.assertIsNone(df["fallback"]["frontEffectiveLocator"])
            rd = df["roleDetails"]
            v4f = rd["video|service|4"]
            v6f = rd["video|service|6"]
            rf8 = rd["paused|service|4"]
            self.assertEqual((v4f["front"]["mode"], v6f["front"]["mode"], rf8["front"]["mode"]), ("inherit", "none", "fixed"))
            self.assertEqual(v4f["front"]["raw"], "")
            self.assertEqual(v6f["front"]["raw"], "NONE")
            self.assertNotEqual(v4f["front"]["raw"], v6f["front"]["raw"])

            # Dangling fixed front is NOT collapsed to inherit/none.
            kv_d = rich_kv(schema)
            kv_d["ss_basic_shunt_default_dialer_node"] = "99999"
            kv_d["ss_basic_shunt_default_dialer_node_identity"] = "missing_front_id"
            env_d = self.make_env(schema, kv_d)
            dd = env_d.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}, kv_file=True)["out"]["data"]
            self.assertEqual(dd["fallback"]["front"]["mode"], "fixed")
            self.assertIn(dd["fallback"]["front"]["state"], ("dangling", "identity_missing"))
            self.assertIsNone(dd["fallback"]["front"]["uid"])
            self.assertTrue(dd["fallback"]["requiresChoice"])

            # Same locator reused by a new identity and stale target identity: fixed stays fixed, uid null, no rebind.
            kv_r = rich_kv(schema)
            if schema == 2:
                doc = b64d_json(kv_r["fss_node_8"])
                doc["_identity"] = "u8_reused_new"
                kv_r["fss_node_8"] = b64e(doc)
                kv_r["ss_basic_shunt_default_node"] = "8"
                kv_r["ss_basic_shunt_default_node_identity"] = "u8"
            else:
                kv_r["ssconf_basic__identity_8"] = "u8_reused_new"
                kv_r["ss_basic_shunt_default_node"] = "8"
                kv_r["ss_basic_shunt_default_node_identity"] = "u8"
            um = make_uid_map(default_nodes())  # maps old u8
            env_r = self.make_env(schema, kv_r, meta={"uidMap": um, "roleBindings": {}})
            env_r.write_meta({"uidMap": um, "roleBindings": {}})
            before = snapshot_dir_bytes(env_r.watched)
            rr = env_r.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}, shell=self.shell_kind)["out"]["data"]
            self.assertEqual(rr["fallback"]["binding"], "fixed")
            self.assertEqual(rr["fallback"]["state"], "identity_mismatch")
            self.assertIsNone(rr["fallback"]["uid"])
            self.assertEqual(rr["fallback"]["locator"], 8)
            self.assertNotEqual(rr["fallback"]["binding"], "follow")
            self.assertIn("IDENTITY_MISMATCH", [i["code"] for i in rr["issues"]])
            self.assertEqual(snapshot_dir_bytes(env_r.watched), before)

            # Missing native identity on node at fixed locator -> identity_missing, not silently bound uid.
            kv_m = rich_kv(schema)
            if schema == 2:
                doc = b64d_json(kv_m["fss_node_2"])
                doc.pop("_identity")
                kv_m["fss_node_2"] = b64e(doc)
            else:
                kv_m.pop("ssconf_basic__identity_2")
            kv_m["ss_basic_shunt_default_node_identity"] = ""
            env_m = self.make_env(schema, kv_m)
            dm = env_m.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}, kv_file=True)["out"]["data"]
            self.assertEqual(dm["fallback"]["binding"], "fixed")
            self.assertEqual(dm["fallback"]["state"], "identity_missing")
            self.assertIsNone(dm["fallback"]["uid"])

    # 3. Switch system A->B: only explicit follow resolves to B; fixed A/C, direct, reject, independent IPv6 unchanged.
    def test_03_switch_system_to_B_only_explicit_follow_moves(self) -> None:
        for schema in (1, 2):
            kv = rich_kv(schema)
            kv["ss_basic_shunt_default_node"] = "FOLLOW"  # explicit follow in fallback
            kv["ss_basic_shunt_default_node_identity"] = ""
            kv["ss_basic_shunt_default_dialer_node"] = "NONE"
            kv["ss_basic_shunt_default_dialer_node_identity"] = ""
            rules = [
                {"id": "fixedA", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit"},
                {"id": "fixedC", "enabled": 1, "target_node_id": "41", "target_node_identity": "u41", "ipv6_mode": "node", "ipv6_node_id": "41", "ipv6_node_identity": "u41"},
                {"id": "followR", "enabled": 1, "target_node_id": "FOLLOW", "target_node_identity": "", "ipv6_mode": "inherit"},
                {"id": "directR", "enabled": 1, "target_node_id": "DIRECT", "target_node_identity": "", "ipv6_mode": "direct"},
                {"id": "rejectR", "enabled": 1, "target_node_id": "REJECT", "target_node_identity": "", "ipv6_mode": "reject"},
                {"id": "legacyR", "enabled": 1, "target_node_id": "", "target_node_identity": "", "ipv6_mode": "inherit"},
                {"id": "metaF", "enabled": 1, "target_node_id": "2", "target_node_identity": "u2", "ipv6_mode": "inherit"},
            ]
            kv["ss_basic_shunt_rules"] = b64e(rules)
            # metadata explicit follow on fixedC? Add another role via metadata roleBindings binding follow.
            meta = {"uidMap": make_uid_map(default_nodes()),
                    "roleBindings": {"fixedA|service|4": {"binding": "fixed", "uid": "A:u2"},
                                     "metaF|service|4": {"binding": "follow", "uid": None}}}
            env = self.make_env(schema, kv, meta=meta)
            env.write_meta(meta)
            base = {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}
            r0 = env.call_roles("roles.read", base, shell=self.shell_kind)["out"]["data"]
            bindings = {(x["owner"], x["family"]): x["binding"] for x in r0["refs"]}
            self.assertEqual(bindings[("fixedA", "4")], "fixed")
            self.assertEqual(bindings[("followR", "4")], "follow")
            # Metadata explicit follow on paused|service|4 is also honored as explicit follow.
            self.assertEqual(bindings[("metaF", "4")], "follow")

            before = snapshot_dir_bytes(env.watched)
            res = env.call_roles("roles.resolve", {**base, "target": {"binding": "fixed", "locator": 8, "identity": "u8"}}, shell=self.shell_kind)
            out = res["out"]["data"]
            self.assertEqual(out["writes"], 0)
            self.assertEqual(snapshot_dir_bytes(env.watched), before)
            by_owner = {(x["owner"], x["family"]): x for x in out["resolved"]}
            # Follow targets resolve to B=8, fixed A stays 2, fixed C stays 41, independent IPv6 stays 41.
            self.assertEqual(by_owner[("followR", "4")]["resolvedLocator"], 8)
            self.assertTrue(by_owner[("followR", "4")]["viaFollow"])
            self.assertEqual(by_owner[("metaF", "4")]["resolvedLocator"], 8)
            self.assertEqual(by_owner[("fixedA", "4")]["resolvedLocator"], 2)
            self.assertFalse(by_owner[("fixedA", "4")]["viaFollow"])
            self.assertEqual(by_owner[("fixedC", "4")]["resolvedLocator"], 41)
            self.assertEqual(by_owner[("fixedC", "6")]["resolvedLocator"], 41)
            self.assertEqual(by_owner[("directR", "4")]["targetKind"], "direct")
            self.assertEqual(by_owner[("rejectR", "4")]["targetKind"], "reject")
            self.assertEqual(by_owner[("legacyR", "4")]["targetKind"], "legacy")
            self.assertIsNone(by_owner[("legacyR", "4")]["resolvedLocator"])
            # Global independent IPv6 fixed 41 must stay 41, not B=8.
            self.assertEqual(by_owner[("sys", "6")]["binding"], "fixed")
            self.assertEqual(by_owner[("sys", "6")]["resolvedLocator"], 41)
            self.assert_no_secret_leak(res["raw"])

            # Invalid target identity on B must not rebind to occupant of 8.
            bad_t = env.call_roles("roles.resolve", {**base, "target": {"binding": "fixed", "locator": 8, "identity": "wrong_id"}})["out"]["data"]
            f_after = [x for x in bad_t["resolved"] if x["owner"] == "followR" and x["family"] == "4"][0]
            self.assertEqual(bad_t["systemTarget"]["state"], "identity_mismatch")
            self.assertNotEqual(f_after["resolvedLocator"], 2)  # not silently A either
            self.assertIsNone(f_after["resolvedLocator"])

    # 4. Fresh install recommendation vs upgrade preservation, and DNS minimal preview boundary.
    def test_04_fresh_recommendation_upgrade_preservation_and_defaults(self) -> None:
        # Pure empty fresh storage on both schemas -> empty state, recommendation present only when compatible node exists.
        for schema in (1, 2):
            empty_kv = {"fss_data_schema": str(schema), "ss_basic_dns_plan": "1"}
            if schema == 2:
                empty_kv["fss_node_order"] = ""
            env = self.make_env(schema, empty_kv)
            d = env.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "F1", "epoch": EPOCH}, kv_file=True)["out"]["data"]
            self.assertEqual(d["state"], "empty")
            self.assertFalse(d["freshRecommendation"]["recommended"])
            self.assertFalse(d["freshRecommendation"]["autoEnable"])
            self.assertEqual(d["freshRecommendation"]["planMode"], "7")
            self.assertEqual(d["freshRecommendation"]["entryMode"], "2")
            self.assertEqual(d["freshRecommendation"]["fallback"]["binding"], "follow")

            # Single compatible node (SS obfs 0 and type 4) recommends 7 + entry 2 + explicit follow, still autoEnable false.
            for ntype, extra_n in [(0, {"ss_obfs": "0"}), (4, {})]:
                kv1 = build_kv(schema, [node_doc(2, "u2", ntype, mode="2", extra=extra_n)], [], {
                    "ss_basic_mode": "2", "ss_basic_enable": "0",
                })
                env1 = self.make_env(schema, kv1)
                d1 = env1.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "F2", "epoch": EPOCH}, kv_file=True)["out"]["data"]
                rec = d1["freshRecommendation"]
                self.assertTrue(rec["recommended"], (ntype, rec))
                self.assertEqual(rec["planMode"], "7")
                self.assertEqual(rec["entryMode"], "2")
                self.assertEqual(rec["fallback"]["binding"], "follow")
                self.assertFalse(rec["autoEnable"])
                self.assertFalse(rec["enableNow"])
                self.assertEqual(d1["mode"]["enable"]["effective"], False)

            # SSR-only (type 1) cannot shunt -> not recommended by shunt compatibility check.
            kvs = build_kv(schema, [node_doc(2, "u2", 1, mode="2")], [], {"ss_basic_enable": "0"})
            es = self.make_env(schema, kvs)
            ds = es.call_roles("roles.read", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "F3", "epoch": EPOCH}, kv_file=True)["out"]["data"]
            self.assertFalse(ds["freshRecommendation"]["recommended"])

            # Upgrade from 3.6.9 (missing optimization keys, old mode, entry 5, ACL, DNS, recovery, dualstack): preserved verbatim.
            up_kv = rich_kv(schema, mode="5")
            up_kv["ss_basic_shunt_ingress_mode"] = "5"
            up_kv["ss_basic_fw_batch_restore"] = "0"
            up_kv["ss_basic_fp_reuse_dnsmasq"] = "1"
            for k in ("ss_basic_fp_reuse_chnroute", "ss_basic_fp_reuse_xray", "ss_basic_fp_reuse_airport_dns", "ss_basic_node_ipv4_only"):
                up_kv.pop(k, None)
            envu = self.make_env(schema, up_kv)
            before = snapshot_dir_bytes(envu.watched)
            prev = envu.call_roles("roles.migration.preview", {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "U1", "epoch": EPOCH}, kv_file=True)
            pd = prev["out"]["data"]
            self.assertEqual(prev["out"]["kind"], "response")
            self.assertIsNone(pd["businessPayload"])
            self.assertEqual(pd["semanticConfirmed"], False)
            self.assertEqual(pd["writes"], 0)
            self.assertEqual(pd["businessWrites"], 0)
            self.assertEqual(pd["cron"], 0)
            self.assertEqual(pd["preserved"]["mode"]["raw"], "5")
            self.assertEqual(pd["preserved"]["ingress"]["raw"], "5")
            self.assertEqual(pd["preserved"]["rules"]["count"], 2)
            self.assertEqual(pd["preserved"]["dns"]["planRaw"], "1")
            self.assertEqual(pd["preserved"]["recovery"]["batchRestoreRaw"], "0")
            self.assertIsNone(pd["preserved"]["recovery"]["flags"]["chnroute"])  # missing preserved as missing
            self.assertEqual(pd["preserved"]["ipv6"]["nodeRaw"], "41")
            self.assertEqual(snapshot_dir_bytes(envu.watched), before)
            self.assert_no_secret_leak(prev["raw"])
            self.assertNotIn("://", prev["raw"])

    def test_05_dns_minimal_path_cancel_B_via_107_both_storages(self) -> None:
        # Reuse #107 txn Scenario directly (lock, plan persistence, recovery and receipts).
        for schema in (1, 2):
            for global_mode in ("3", "7"):
                with self.subTest(schema=schema, global_mode=global_mode):
                    outer = Path(tempfile.mkdtemp(prefix="fss4_roles_dns_"))
                    self.addCleanup(shutil.rmtree, outer, True)
                    kv = rich_kv(schema, mode=global_mode)
                    kv["ss_basic_shunt_default_node"] = "2"
                    store_doc = {
                        "schema": schema, "snapshotId": "R12", "savedRevision": 12, "loadedRevision": 12,
                        "epoch": copy.deepcopy(EPOCH), "kv": kv, "loadedKv": {"ss_basic_dns_plan": "1"},
                    }
                    shell_list = ["sh"] + (["busybox"] if self.busybox else [])
                    for shell_run in shell_list:
                        with self.subTest(shell=shell_run):
                            sub_outer = outer / shell_run
                            sub_outer.mkdir()
                            sc = TXN.Scenario(sub_outer, self.jq_bin, self.sha_bin, self.busybox, schema=schema,
                                              store_doc=copy.deepcopy(store_doc), use_applets=self.applet_mode)
                            before_kv = copy.deepcopy(sc.read_store()["kv"])
                            d = {
                                "baseRevision": 12, "epoch": copy.deepcopy(sc.read_store()["epoch"]), "op": "save",
                                "scope": ["dns.plan"], "changes": [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}],
                                "inputHandle": None, "grantId": None,
                            }
                            req = {"v": 1, "method": "change.preview", "kind": "request", "data": d}
                            p = sc.preview(req, shell=shell_run)["data"]
                            self.assertEqual(p["changes"], [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])
                            self.assertEqual(p["scope"], ["dns.plan"])
                            self.assertEqual(p["effects"], [])
                            self.assertEqual(p["untouched"], ["nodes", "fallback", "profiles", "businessIPv6"])
                            wire = json.dumps(req)
                            for forbidden in ("shunt_default", "dialer", "shunt_rules", "proxy_ipv6_node", "node_mode"):
                                self.assertNotIn(forbidden, wire)

                            c = sc.confirm(TXN.confirm_req(p, "U_DNS_81"), shell=shell_run)
                            self.assertEqual(c["kind"], "response", c)
                            rd = c["data"]
                            self.assertEqual(rd["state"], "saved_only")
                            self.assertEqual(rd["savedRevision"], 13)
                            self.assertEqual(rd["loadedRevision"], 12)
                            self.assertEqual(rd["nextAction"], "apply")
                            q = sc.query("U_DNS_81", shell=shell_run)["data"]
                            self.assertEqual(q["state"], "saved_only")
                            self.assertEqual(q["savedRevision"], 13)
                            self.assertEqual(q["loadedRevision"], 12)

                            after_store = sc.read_store()
                            after_kv = after_store["kv"]
                            diff_keys = sorted(k for k in set(before_kv) | set(after_kv) if before_kv.get(k) != after_kv.get(k))
                            self.assertEqual(diff_keys, ["ss_basic_dns_plan"])
                            self.assertEqual(after_kv["ss_basic_dns_plan"], "2")
                            self.assertEqual(after_store["loadedKv"]["ss_basic_dns_plan"], "1")
                            sys_k = "fss_node_current" if schema == 2 else "ssconf_basic_node"
                            bk_k = "fss_node_failover_backup" if schema == 2 else "ss_failover_s4_3"
                            self.assertEqual(after_kv[sys_k], "2")
                            self.assertEqual(after_kv["ss_basic_shunt_default_node"], "2")
                            self.assertEqual(after_kv[bk_k], "8")
                            self.assertEqual(after_kv["ss_basic_mode"], global_mode)
                            self.assertEqual(after_kv["ss_basic_shunt_rules"], before_kv["ss_basic_shunt_rules"])
                            self.assertEqual(after_kv["ss_basic_proxy_ipv6_node"], "41")
                            self.assert_no_secret_leak(json.dumps(c) + json.dumps(q))

                            bad_d = copy.deepcopy(d)
                            bad_d["scope"] = ["roles.plan"]
                            denied = sc.call("change.preview", {"v": 1, "method": "change.preview", "kind": "request", "data": bad_d}, shell=shell_run)
                            self.assertEqual(denied["out"]["kind"], "error")
                            self.assertEqual(denied["out"]["data"]["code"], "SCOPE_DENIED")
                            self.assertEqual(denied["out"]["data"]["writes"], 0)
                            bad_d2 = copy.deepcopy(d)
                            bad_d2["changes"] = [{"field": "ss_basic_shunt_default_node", "before": "2", "after": "8"}]
                            denied2 = sc.call("change.preview", {"v": 1, "method": "change.preview", "kind": "request", "data": bad_d2}, shell=shell_run)
                            self.assertEqual(denied2["out"]["data"]["code"], "SCOPE_DENIED")
                            self.assertEqual(sc.read_store()["savedRevision"], 13)
                            self.assert_no_secret_leak(denied["raw"] + denied2["raw"])
                            self.assertEqual(sc.spies_log.read_bytes(), b"")

    # 6. Install structural pipeline stages, preservation, idempotency, modes and query zero writes.
    def test_06_install_pipeline_idempotency_modes_and_zero_business_delta(self) -> None:
        for schema in (1, 2):
            kv = rich_kv(schema, mode="7")
            meta_before = {"uidMap": make_uid_map(default_nodes()), "roleBindings": {"def|fallback|both": {"uid": "A:u2"}}}
            env = self.make_env(schema, kv)
            d = env.make_install_dir(f"inst_ok_{schema}", kv, meta=meta_before)
            orig_kv_bytes = (d / "kv.json").read_bytes()
            orig_meta_bytes = (d / "metadata-v1.json").read_bytes()
            tree_before = snapshot_dir_bytes(d)

            # query before any run does not create job dirs or modify anything.
            q0 = env.install_call(d, env.install_req("J_Q0", op="query", schema=schema))["out"]["data"]
            self.assertFalse(q0["found"])
            self.assertEqual(snapshot_dir_bytes(d), tree_before)

            r1 = env.install_call(d, env.install_req("J1", schema=schema), shell=self.shell_kind)["out"]["data"]
            self.assertTrue(r1["ok"], r1)
            self.assertEqual(r1["stages"], ["capture", "verify", "stage", "compare", "publish"])
            self.assertEqual(r1["state"], "published")
            self.assertEqual(r1["active"], "new")
            self.assertEqual(r1["publishCount"], 1)
            self.assertEqual(r1["publishTotal"], 1)
            self.assertEqual(r1["captureRuns"], 1)
            self.assertTrue(r1["kvPreserved"])
            self.assertTrue(r1["recoveryVerified"])
            self.assertEqual(r1["businessWrites"], 0)
            self.assertEqual(r1["kvWrites"], 0)
            self.assertEqual(r1["jobs"], 0)
            # Business kv file byte-identical before and after install (structure sidecar only).
            self.assertEqual((d / "kv.json").read_bytes(), orig_kv_bytes)
            published_meta = json.loads((d / "metadata-v1.json").read_text(encoding="utf-8"))
            self.assertEqual(published_meta["structureVersion"], 1)
            self.assertEqual(published_meta["roleBindings"], meta_before["roleBindings"])
            self.assertEqual(published_meta["uidMap"], meta_before["uidMap"])
            self.assert_no_secret_leak(json.dumps(r1))

            if os.name == "posix":
                for root_d, dirs, files in os.walk(d):
                    self.assertFalse(Path(root_d).is_symlink())
                    self.assertEqual(stat.S_IMODE(Path(root_d).stat().st_mode) & 0o777, 0o700, root_d)
                    for fn in files:
                        fp = Path(root_d) / fn
                        if fp.is_symlink():
                            self.fail(f"symlink file in install dir: {fp}")
                        self.assertEqual(stat.S_IMODE(fp.stat().st_mode) & 0o777, 0o600, fp)

            # Re-run same jobId -> idempotent, no extra publish or steps, zero tree change.
            tree_published = snapshot_dir_bytes(d)
            r2 = env.install_call(d, env.install_req("J1", schema=schema), shell=self.shell_kind)["out"]["data"]
            self.assertTrue(r2["ok"])
            self.assertTrue(r2["alreadyPublished"])
            self.assertEqual(r2["publishCount"], 1)
            self.assertEqual(r2["publishTotal"], 1)
            self.assertEqual(len(r2["steps"]), 5)
            self.assertEqual(snapshot_dir_bytes(d), tree_published)

            # query on published job does not modify anything.
            q1 = env.install_call(d, env.install_req("J1", op="query", schema=schema))["out"]["data"]
            self.assertTrue(q1["found"])
            self.assertEqual(q1["state"], "published")
            self.assertEqual(snapshot_dir_bytes(d), tree_published)

            # Sourcing entry and CLI produce identical response payloads.
            d_cli = env.install_call(d, env.install_req("J_SRC", schema=schema))["out"]["data"]
            d_src = env.call_roles("roles.install", env.install_req("J_SRC2", schema=schema), sourced=True,
                                   extra_env={"FSS4_INSTALL_DIR": to_posix(d), "FSS4_KV_FILE": ""})["out"]["data"]
            self.assertEqual(d_cli["stages"], d_src["stages"])
            self.assertTrue(d_src["ok"])

            # Empty uidMap must not be inferred during structural conversion.
            d2 = env.make_install_dir(f"inst_nometa_{schema}", kv)
            r_nom = env.install_call(d2, env.install_req("J_NM", schema=schema))["out"]["data"]
            self.assertTrue(r_nom["ok"])
            m_nom = json.loads((d2 / "metadata-v1.json").read_text(encoding="utf-8"))
            self.assertEqual(m_nom["uidMap"], {})
            self.assertEqual(m_nom["roleBindings"], {})
            self.assertEqual((d2 / "kv.json").read_bytes(), orig_kv_bytes)

            # 3.6.9 origin manifest label preserved and bad origin label rejected by strict validation.
            req_369 = env.install_req("J_369", schema=schema)
            req_369["fromVersion"] = "3.6.9"
            d_369 = env.make_install_dir(f"inst_369_{schema}", kv)
            r_369 = env.install_call(d_369, req_369)["out"]["data"]
            self.assertTrue(r_369["ok"])
            m_369_manifest = json.loads((d_369 / "recovery" / "J_369" / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m_369_manifest["fromVersion"], "3.6.9")
            bad_v = env.install_req("J_BADV", schema=schema)
            bad_v["fromVersion"] = "bad/version"
            self.assert_fault(env.install_call(d_369, bad_v), "roles.install", "INVALID_REQUEST")

    # 7. Compare all six required dimensions; failures and publish faults retain old storage; path guards.
    def test_07_install_compare_dimensions_fault_rollback_and_guards(self) -> None:
        cases = [
            ("corrupt_stage_count", "nodeCount"),
            ("corrupt_stage_order", "order"),
            ("corrupt_stage_missing", "missingKeys"),
            ("corrupt_stage_identity", "identities"),
            ("corrupt_stage_role", "roles"),
            ("corrupt_stage_plan", "plan"),
        ]
        for schema in (1, 2):
            kv = rich_kv(schema)
            env = self.make_env(schema, kv)
            # Pre-existing published metadata file must remain byte-identical on failed runs.
            d_pre = env.make_install_dir(f"inst_pre_{schema}", kv, meta={"uidMap": make_uid_map(default_nodes()), "roleBindings": {"x": "A:u2"}})
            r_init = env.install_call(d_pre, env.install_req("BASEPUB", schema=schema))["out"]["data"]
            self.assertTrue(r_init["ok"])
            base_meta_bytes = (d_pre / "metadata-v1.json").read_bytes()
            orig_kv_bytes = (d_pre / "kv.json").read_bytes()

            for inj, dim in cases + [("fail_verify", None), ("fail_stage", None), ("fail_compare", None), ("fail_publish", None), ("fail_after_publish", None)]:
                with self.subTest(schema=schema, inject=inj):
                    jid = f"J_{inj[:14]}_{schema}"
                    tree_before = snapshot_dir_bytes(d_pre)
                    tree_before_nojob = {k: v for k, v in tree_before.items() if not k.startswith(f"jobs/{jid}/")}
                    r = env.install_call(d_pre, env.install_req(jid, schema=schema), inject=inj)["out"]["data"]
                    self.assertFalse(r["ok"], r)
                    self.assertEqual(r["state"], "failed")
                    self.assertEqual(r["active"], "old")
                    self.assertTrue(r["kvPreserved"], r)
                    self.assertTrue(r["partialVisible"] is False)
                    self.assertEqual(r["publishCount"], 0)
                    self.assertEqual(r["jobs"], 0)
                    self.assertEqual((d_pre / "kv.json").read_bytes(), orig_kv_bytes)
                    self.assertEqual((d_pre / "metadata-v1.json").read_bytes(), base_meta_bytes)
                    if inj.startswith("corrupt_stage_"):
                        self.assertEqual(r["failedStage"], "compare")
                        self.assertEqual(r["code"], "COMPARE_MISMATCH")
                        self.assertIn(dim, r["mismatchFields"], (inj, r["mismatchFields"]))
                        self.assertEqual(r["stages"], ["capture", "verify", "stage"])
                        self.assertEqual(r["steps"][-1]["stage"], "compare")
                    elif inj == "fail_after_publish":
                        self.assertEqual(r["failedStage"], "publish")
                        self.assertEqual(r["rollback"], "verified")
                        self.assertEqual(r["stages"], ["capture", "verify", "stage", "compare"])
                    else:
                        exp_stage = inj.split("_")[1]
                        self.assertEqual(r["failedStage"], exp_stage)
                    self.assert_no_secret_leak(json.dumps(r))
                    # Non-job active files unchanged.
                    for k in ("kv.json", "metadata-v1.json", "active.json"):
                        self.assertEqual(tree_before.get(k), snapshot_dir_bytes(d_pre).get(k))

            # Fresh install (no pre-existing metadata) after fail_after_publish leaves metadata absent.
            d_clean = env.make_install_dir(f"inst_clean_{schema}", kv)
            r_cl = env.install_call(d_clean, env.install_req("JCLEAN", schema=schema), inject="fail_after_publish")["out"]["data"]
            self.assertFalse(r_cl["ok"])
            self.assertFalse((d_clean / "metadata-v1.json").exists())
            self.assertTrue(r_cl["kvPreserved"])

    def test_07b_protected_when_restore_fails_and_injection_gating_and_dir_guards(self) -> None:
        kv = rich_kv(2)
        env = self.make_env(2, kv)
        d = env.make_install_dir("inst_prot", kv, meta={"uidMap": make_uid_map(default_nodes())})
        orig_kv = (d / "kv.json").read_bytes()

        # Fail-closed protection when rollback itself fails after publish.
        r_prot = env.install_call(d, env.install_req("JPROT"), inject="fail_after_publish_and_restore")["out"]["data"]
        self.assertFalse(r_prot["ok"])
        self.assertEqual(r_prot["state"], "protected")
        self.assertEqual(r_prot["rollback"], "failed")
        self.assertEqual(r_prot["active"], "protected")

        # Without FSS4_TEST_MODE=1 injection env is ignored -> succeeds cleanly.
        r_no_tm = env.install_call(d, env.install_req("J_NOTM"), test_mode=False, inject="fail_verify")["out"]["data"]
        self.assertTrue(r_no_tm["ok"], r_no_tm)

        # Install root outside TMPDIR is refused with zero writes.
        outside = env.dir / "outside_root"
        outside.mkdir(mode=0o700)
        outside.chmod(0o700)
        (outside / "kv.json").write_text(json.dumps(kv), encoding="utf-8")
        r_out = env.install_call(outside, env.install_req("J_OUT"), extra_env={"TMPDIR": to_posix(env.tmp)})
        self.assert_fault(r_out, "roles.install")
        self.assertFalse((outside / "metadata-v1.json").exists())
        self.assertFalse((outside / "jobs").exists())

        # Non-0700 install dir refused.
        d_badmode = env.make_install_dir("inst_badmode", kv)
        d_badmode.chmod(0o755)
        res_bm = env.install_call(d_badmode, env.install_req("J_BM2"))
        self.assert_fault(res_bm, "roles.install")

        # Symlink install root refused.
        link = env.tmp / "link_inst"
        link.symlink_to(d, target_is_directory=True)
        r_sym = env.call_roles("roles.install", env.install_req("J_SYM"), extra_env={"FSS4_INSTALL_DIR": to_posix(link)})
        self.assert_fault(r_sym, "roles.install")
        self.assertEqual((d / "kv.json").read_bytes(), orig_kv)

    def test_08_install_reentry_after_failure_and_rollback_twice_and_cut_resume(self) -> None:
        for schema in (1, 2):
            kv = rich_kv(schema)
            env = self.make_env(schema, kv)
            d = env.make_install_dir(f"inst_re_{schema}", kv, meta={"uidMap": make_uid_map(default_nodes())})
            orig_kv = (d / "kv.json").read_bytes()

            # 1) Failed first attempt at compare then re-enter SAME jobId without fault -> succeeds once, old failure not published.
            jid = f"RETRY_{schema}"
            r_fail = env.install_call(d, env.install_req(jid, schema=schema), inject="corrupt_stage_role")["out"]["data"]
            self.assertFalse(r_fail["ok"])
            self.assertEqual(r_fail["attempt"], 1)
            self.assertEqual(r_fail["publishTotal"], 0)
            self.assertTrue(r_fail["kvPreserved"])
            r_retry = env.install_call(d, env.install_req(jid, schema=schema))["out"]["data"]
            self.assertTrue(r_retry["ok"], r_retry)
            self.assertEqual(r_retry["attempt"], 2)
            self.assertEqual(r_retry["publishTotal"], 1)
            self.assertEqual(r_retry["publishCount"], 1)
            self.assertTrue(r_retry["kvPreserved"])

            # 2) Cut before publish -> active old, jobs 0, partialVisible false; re-enter resumes once without recapture.
            jid2 = f"CUT_{schema}"
            r_cut = env.install_call(d, env.install_req(jid2, schema=schema), inject="cut_before_publish")["out"]["data"]
            self.assertEqual(r_cut["state"], "paused_before_publish")
            self.assertEqual(r_cut["active"], "old")
            self.assertEqual(r_cut["jobs"], 0)
            self.assertFalse(r_cut["partialVisible"])
            self.assertEqual(r_cut["publishCount"], 0)
            self.assertEqual(r_cut["stages"], ["capture", "verify", "stage", "compare"])
            tree_paused = snapshot_dir_bytes(d)
            q_paused = env.install_call(d, env.install_req(jid2, op="query", schema=schema))["out"]["data"]
            self.assertEqual(q_paused["state"], "paused_before_publish")
            self.assertEqual(snapshot_dir_bytes(d), tree_paused)

            r_cont = env.install_call(d, env.install_req(jid2, schema=schema))["out"]["data"]
            self.assertTrue(r_cont["ok"], r_cont)
            self.assertTrue(r_cont["resumed"])
            self.assertEqual(r_cont["stages"], ["capture", "verify", "stage", "compare", "publish"])
            self.assertEqual(len(r_cont["steps"]), 5)
            self.assertEqual(r_cont["captureRuns"], 1)
            self.assertEqual(r_cont["publishTotal"], 1)
            r_again = env.install_call(d, env.install_req(jid2, schema=schema))["out"]["data"]
            self.assertTrue(r_again["alreadyPublished"])
            self.assertEqual(r_again["publishTotal"], 1)

            # Pause then external kv change -> resume must CONFLICT and never overwrite external write.
            jid3 = f"CUTCON_{schema}"
            env.install_call(d, env.install_req(jid3, schema=schema), inject="cut_before_publish")
            kv_ext = copy.deepcopy(kv)
            kv_ext["ss_basic_dns_plan"] = "2"
            (d / "kv.json").write_text(json.dumps(kv_ext, separators=(",", ":")), encoding="utf-8")
            ext_bytes = (d / "kv.json").read_bytes()
            r_conf = env.install_call(d, env.install_req(jid3, schema=schema))
            self.assert_fault(r_conf, "roles.install", "CONFLICT")
            self.assertEqual((d / "kv.json").read_bytes(), ext_bytes)
            # Restore kv before rollback tests.
            (d / "kv.json").write_bytes(orig_kv)

            # 3) In-place upgrade rollback + re-enter, twice: external change simulated then verified recovery rollback.
            jid_rb = f"ROLL_{schema}"
            r_rb_base = env.install_call(d, env.install_req(jid_rb, schema=schema))["out"]["data"]
            self.assertTrue(r_rb_base["ok"])
            kv_at_publish = (d / "kv.json").read_bytes()
            for cycle in (1, 2):
                # Simulate in-place upgrade changing business keys and metadata.
                changed = copy.deepcopy(kv)
                changed["ss_basic_mode"] = "2"
                changed["ss_basic_dns_plan"] = "2"
                changed["ss_basic_shunt_default_node"] = "8"
                (d / "kv.json").write_text(json.dumps(changed, separators=(",", ":")), encoding="utf-8")
                (d / "metadata-v1.json").write_text('{"corruptedOrNew":true}', encoding="utf-8")
                r_rollback = env.install_call(d, env.install_req(jid_rb, op="rollback", schema=schema))["out"]["data"]
                self.assertTrue(r_rollback["ok"], r_rollback)
                self.assertEqual(r_rollback["state"], "rolled_back")
                self.assertEqual(r_rollback["rollback"], "verified")
                self.assertTrue(r_rollback["kvPreserved"])
                self.assertEqual((d / "kv.json").read_bytes(), kv_at_publish)
                # Original role semantics read back after rollback.
                env.set_kv(kv)
                back_roles = env.call_roles("roles.read", {
                    "schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH,
                }, kv_file=True, extra_env={"FSS4_KV_FILE": str(d / "kv.json")})["out"]["data"]
                self.assertEqual(back_roles["mode"]["raw"], kv["ss_basic_mode"])
                self.assertEqual(back_roles["fallback"]["raw"], kv["ss_basic_shunt_default_node"])
                # Re-enter same jobId after rollback -> fresh attempt publishes structure again cleanly.
                if cycle == 1:
                    r_reenter = env.install_call(d, env.install_req(jid_rb, schema=schema))["out"]["data"]
                    self.assertTrue(r_reenter["ok"], r_reenter)
                    self.assertEqual(r_reenter["state"], "published")

    # 9. First-open / preview / later / cancel read-only, and first confirm writes semantics only after explicit confirmation.
    def test_09_first_open_and_confirm_boundaries_and_semantic_roundtrip(self) -> None:
        for schema in (1, 2):
            # Empty fallback -> legacy unconfirmed; node 41 missing preference -> reselect required.
            kv = rich_kv(schema)
            kv["ss_basic_shunt_default_node"] = ""
            kv["ss_basic_shunt_default_node_identity"] = ""
            if schema == 2:
                doc = b64d_json(kv["fss_node_41"])
                doc.pop("mode", None)
                kv["fss_node_41"] = b64e(doc)
            else:
                kv.pop("ssconf_basic_mode_41", None)
            env = self.make_env(schema, kv)
            base = {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}
            inst = env.make_install_dir(f"inst_confirm_{schema}", kv)
            r_inst = env.install_call(inst, env.install_req("RJ1", schema=schema))["out"]["data"]
            self.assertTrue(r_inst["ok"])
            tree_inst = snapshot_dir_bytes(inst)
            tree_watched = snapshot_dir_bytes(env.watched)

            # 1) Open / migration preview / later-equivalent / cancel leaves everything untouched.
            for sh_kind in self.shell_matrix():
                pv = env.call_roles("roles.migration.preview", base, shell=sh_kind, kv_file=False)["out"]["data"]
                self.assertEqual(pv["migrationState"], "needs_review")
                self.assertIn("def|fallback|both", pv["confirmBlockers"])
                self.assertIn("nodeMode:41", pv["confirmBlockers"])
                self.assertIsNone(pv["businessPayload"])
                self.assertEqual(pv["writes"], 0)
                self.assertEqual(pv["businessWrites"], 0)
                self.assert_no_secret_leak(json.dumps(pv))
                # Legacy linkage shown for explanation only, never proposed as inferred follow.
                row_fb = [r for r in pv["rows"] if r["slot"] == "def|fallback|both"][0]
                self.assertIsNone(row_fb["proposedRelation"])
                self.assertIsNotNone(row_fb["currentInterpretation"]["legacyLinkage"])
                self.assertFalse(row_fb["currentInterpretation"]["legacyLinkage"]["notInferredFollow"] is False)
                self.assertEqual(snapshot_dir_bytes(inst), tree_inst)
                self.assertEqual(snapshot_dir_bytes(env.watched), tree_watched)

            # Confirm helper calls always point FSS4_KV_FILE to current fixture file or dbus; use both modes.
            def do_confirm(data, use_kv_file=True, shell="sh"):
                extra = {"FSS4_INSTALL_DIR": to_posix(inst)}
                if use_kv_file:
                    env.kv_fixture.write_text(json.dumps(kv, ensure_ascii=False), encoding="utf-8")
                    return env.call_roles("roles.migration.confirm", data, shell=shell, kv_file=True, extra_env=extra)
                return env.call_roles("roles.migration.confirm", data, shell=shell, extra_env=extra)

            # confirmed=false -> CONFIRMATION_REQUIRED, zero writes.
            c0 = do_confirm({**base, "selections": {}, "confirmed": False, "planDigest": "0" * 64, "recoveryJobId": "RJ1"})
            self.assert_fault(c0, "roles.migration.confirm", "CONFIRMATION_REQUIRED")
            # Missing recovery -> NO_SNAPSHOT.
            c1 = do_confirm({**base, "selections": {}, "confirmed": True, "planDigest": "0" * 64, "recoveryJobId": "NO_SUCH_JOB"})
            self.assert_fault(c1, "roles.migration.confirm", "NO_SNAPSHOT")
            # Stale planDigest with verified recovery -> CONFLICT (or CHOICE_REQUIRED only after digest passes; must be CONFLICT).
            c_stale = do_confirm({**base, "selections": {}, "confirmed": True, "planDigest": "0" * 64, "recoveryJobId": "RJ1"})
            self.assert_fault(c_stale, "roles.migration.confirm", "CONFLICT")

            # External storage change after preview invalidates planDigest even with explicit choices.
            sel_pre = {
                "def|fallback|both": {"binding": "follow", "locator": None, "identity": None},
                "nodeMode:41": {"mode": "2"},
            }
            pv_pre = env.call_roles("roles.migration.preview", {**base, "selections": sel_pre}, kv_file=True)["out"]["data"]
            kv_ext_change = copy.deepcopy(kv)
            kv_ext_change["ss_basic_shunt_default_node"] = "8"
            kv_changed_file = env.tmp / f"kv_ext_changed_{schema}.json"
            kv_changed_file.write_text(json.dumps(kv_ext_change, ensure_ascii=False), encoding="utf-8")
            c_ext = env.call_roles("roles.migration.confirm",
                                   {**base, "selections": sel_pre, "confirmed": True, "planDigest": pv_pre["planDigest"], "recoveryJobId": "RJ1"},
                                   extra_env={"FSS4_INSTALL_DIR": to_posix(inst), "FSS4_KV_FILE": to_posix(kv_changed_file)})
            self.assert_fault(c_ext, "roles.migration.confirm", "CONFLICT")
            self.assertEqual(json.loads(kv_changed_file.read_text(encoding="utf-8")), kv_ext_change)

            # Valid selection resolving legacy fallback to explicit follow and node 41 to mode 2.
            sel = {
                "def|fallback|both": {"binding": "follow", "locator": None, "identity": None},
                "nodeMode:41": {"mode": "2"},
            }
            pv_ok = env.call_roles("roles.migration.preview", {**base, "selections": sel}, kv_file=True)["out"]["data"]
            self.assertEqual(pv_ok["migrationState"], "ready_to_confirm", pv_ok["confirmBlockers"])
            self.assertIsNone(pv_ok["businessPayload"])  # business payload never generated before final confirm

            # Still unresolved node preference -> CHOICE_REQUIRED.
            c_unres = do_confirm({**base, "selections": {"def|fallback|both": sel["def|fallback|both"]}, "confirmed": True, "planDigest": pv_ok["planDigest"], "recoveryJobId": "RJ1"})
            self.assert_fault(c_unres, "roles.migration.confirm", "CONFLICT")  # digest mismatch evaluated before choice set
            pv_bad_sel = env.call_roles("roles.migration.preview", {**base, "selections": {"def|fallback|both": sel["def|fallback|both"]}}, kv_file=True)["out"]["data"]
            c_choice = do_confirm({**base, "selections": {"def|fallback|both": sel["def|fallback|both"]}, "confirmed": True, "planDigest": pv_bad_sel["planDigest"], "recoveryJobId": "RJ1"})
            self.assert_fault(c_choice, "roles.migration.confirm", "CHOICE_REQUIRED")

            # Explicit node mode 7 rejected with INVALID_NODE_MODE on confirm.
            bad_mode_sel = {**sel, "nodeMode:41": {"mode": "7"}}
            pv_m7 = env.call_roles("roles.migration.preview", {**base, "selections": bad_mode_sel}, kv_file=True)["out"]["data"]
            self.assertEqual(pv_m7["migrationState"], "needs_review")
            self.assertTrue(any(r.get("invalidNodeMode7") for r in pv_m7["rows"]))
            c_m7 = do_confirm({**base, "selections": bad_mode_sel, "confirmed": True, "planDigest": pv_m7["planDigest"], "recoveryJobId": "RJ1"}, shell=self.shell_kind)
            self.assert_fault(c_m7, "roles.migration.confirm", "INVALID_NODE_MODE")

            # Successful explicit confirm returns candidate payload with zero persistence (install dir & kv byte-identical).
            for sh_kind in self.shell_matrix():
                kv_file_path = env.tmp / f"kv_confirm_{schema}_{sh_kind.replace('/', '_')}.json"
                kv_file_path.write_text(json.dumps(kv, ensure_ascii=False), encoding="utf-8")
                before_all = snapshot_dir_bytes(env.watched)
                res_c = env.call_roles("roles.migration.confirm",
                                       {**base, "selections": sel, "confirmed": True, "planDigest": pv_ok["planDigest"], "recoveryJobId": "RJ1"},
                                       shell=sh_kind, extra_env={"FSS4_INSTALL_DIR": to_posix(inst), "FSS4_KV_FILE": to_posix(kv_file_path)})
                self.assertEqual(res_c["out"]["kind"], "response", res_c)
                cd = res_c["out"]["data"]
                self.assertTrue(cd["confirmed"])
                self.assertTrue(cd["semanticConfirmed"])
                self.assertFalse(cd["persisted"])
                self.assertEqual(cd["writes"], 0)
                self.assertEqual(cd["businessWrites"], 0)
                payload = cd["payload"]
                self.assertEqual(payload["scope"], "roles.plan")
                self.assertFalse(payload["persisted"])
                self.assertTrue(payload["preservedVerified"])
                self.assertEqual(payload["kvPatch"]["ss_basic_shunt_default_node"], "FOLLOW")
                self.assertIn("nodeModeChanges", payload)
                self.assertNotIn("7", [nc["after"] for nc in payload["nodeModeChanges"]])
                self.assertIn("dns", payload["untouched"])
                self.assertIn("rules", payload["untouched"])
                self.assertEqual(cd["recovery"]["verified"], True)
                self.assertEqual(snapshot_dir_bytes(env.watched), before_all)
                self.assert_no_secret_leak(res_c["raw"])

            # Apply confirmed candidate to simulated storage and read back semantics (both storages roundtrip).
            sim_kv = copy.deepcopy(kv)
            for k, v in payload["kvPatch"].items():
                sim_kv[k] = v
            for nc in payload["nodeModeChanges"]:
                if schema == 1:
                    sim_kv[f"ssconf_basic_mode_{nc['locator']}"] = nc["after"]
                else:
                    key_n = f"fss_node_{nc['locator']}"
                    doc = b64d_json(sim_kv[key_n])
                    doc["mode"] = nc["after"]
                    sim_kv[key_n] = b64e(doc)
            sim_meta = {"uidMap": make_uid_map(default_nodes()), "roleBindings": payload["roleBindings"]}
            env_sim = self.make_env(schema, sim_kv, meta=sim_meta)
            env_sim.write_meta(sim_meta)
            post = env_sim.call_roles("roles.read", base, shell=self.shell_kind)["out"]["data"]
            self.assertEqual(post["fallback"]["binding"], "follow")
            self.assertEqual(post["mode"]["planMode"], "7")  # plan mode 7 retained separately from node modes
            nm_post = {x["locator"]: x["mode"] for x in post["nodeModes"]}
            self.assertEqual(nm_post[41], "2")
            self.assertEqual(nm_post[2], "3")
            self.assertEqual(nm_post[8], "5")
            self.assertNotIn(7, [v for v in nm_post.values() if v is not None])
            self.assertEqual(post["fallback"]["raw"], "FOLLOW")
            # Simulate confirm then rollback via recovery point restores original bytes and semantics.
            r_rollback = env.install_call(inst, env.install_req("RJ1", op="rollback", schema=schema))["out"]["data"]
            self.assertTrue(r_rollback["ok"])
            self.assertEqual(json.loads((inst / "kv.json").read_text(encoding="utf-8")), kv)

            # Tampered recovery file -> confirm and compat export both refuse (NO_SNAPSHOT) with zero business writes.
            inst_t = env.make_install_dir(f"inst_tamper_{schema}", kv)
            env.install_call(inst_t, env.install_req("RTAMP", schema=schema))
            rec_kv_file = inst_t / "recovery" / "RTAMP" / "kv.raw"
            rec_kv_file.write_bytes(rec_kv_file.read_bytes() + b" ")
            before_tamper = snapshot_dir_bytes(inst_t)
            c_t = env.call_roles("roles.migration.confirm",
                                 {**base, "selections": sel, "confirmed": True, "planDigest": pv_ok["planDigest"], "recoveryJobId": "RTAMP"},
                                 kv_file=True, extra_env={"FSS4_INSTALL_DIR": to_posix(inst_t)})
            self.assert_fault(c_t, "roles.migration.confirm", "NO_SNAPSHOT")
            comp_t = env.call_roles("roles.compat", {"jobId": "RTAMP", "format": "legacy", "allowLossy": True},
                                    extra_env={"FSS4_INSTALL_DIR": to_posix(inst_t)})
            self.assertFalse(comp_t["out"]["data"]["export"])
            self.assertEqual(comp_t["out"]["data"]["code"], "NO_SNAPSHOT")
            self.assertEqual(snapshot_dir_bytes(inst_t), before_tamper)

    # 10. Legacy compatibility download lists losses, requires full recovery point, keeps bundle secrets off stdout.
    def test_10_compat_download_losses_recovery_and_redaction(self) -> None:
        kv = rich_kv(2)
        env = self.make_env(2, kv)
        d = env.make_install_dir("inst_compat", kv)
        r_inst = env.install_call(d, env.install_req("CJOB"))["out"]["data"]
        self.assertTrue(r_inst["ok"])
        recovery_kv_bytes = (d / "recovery" / "CJOB" / "kv.raw").read_bytes()

        # Put explicit follow and scopeGrants into CURRENT metadata to create exactly 2 downgrade losses.
        cur_meta = {
            "structureVersion": 1,
            "roleBindings": {"def|fallback|both": {"binding": "follow", "uid": None}},
            "scopeGrants": {"roles.plan": True},
        }
        (d / "metadata-v1.json").write_text(json.dumps(cur_meta), encoding="utf-8")

        # S106-04: missing verified snapshot -> code NO_SNAPSHOT, losses 2, export false.
        miss = env.call_roles("roles.compat", {"jobId": "MISSING_JOB", "format": "legacy", "allowLossy": False},
                              extra_env={"FSS4_INSTALL_DIR": to_posix(d)})["out"]["data"]
        self.assertEqual({"code": miss["code"], "losses": miss["losses"], "export": miss["export"]},
                         {"code": "NO_SNAPSHOT", "losses": 2, "export": False})
        self.assertEqual(miss["lossCount"], 2)

        # Verified recovery point exists, lossy legacy export lists losses first and blocks until explicit allowLossy.
        blk = env.call_roles("roles.compat", {"jobId": "CJOB", "format": "legacy", "allowLossy": False},
                             extra_env={"FSS4_INSTALL_DIR": to_posix(d)})["out"]["data"]
        self.assertFalse(blk["export"])
        self.assertEqual(blk["code"], "LOSSY_CONFIRM_REQUIRED")
        self.assertEqual(blk["losses"], 2)
        self.assertEqual(sorted(x["feature"] for x in blk["lossList"]), ["explicitFollow", "scopeGrant"])
        self.assertTrue(blk["recoveryVerified"])

        # allowLossy=true with complete recovery point -> opaque handle + digest only on stdout, file mode 0600.
        ok_leg = env.call_roles("roles.compat", {"jobId": "CJOB", "format": "legacy", "allowLossy": True},
                                extra_env={"FSS4_INSTALL_DIR": to_posix(d)})
        ld = ok_leg["out"]["data"]
        self.assertTrue(ld.get("export"), str(ld))
        self.assertIsNone(ld["code"])
        self.assertEqual(ld["handle"], "ECJOB")
        self.assert_no_secret_leak(ok_leg["raw"])
        self.assertNotIn("://", ok_leg["raw"])
        bundle_path = d / "downloads" / ld["fileName"]
        self.assertTrue(bundle_path.exists())
        self.assertEqual(hashlib.sha256(bundle_path.read_bytes()).hexdigest(), ld["sha256"])
        self.assertEqual(len(bundle_path.read_bytes()), ld["byteCount"])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(bundle_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((d / "downloads").stat().st_mode), 0o700)
        bdoc = json.loads(bundle_path.read_text(encoding="utf-8"))
        self.assertEqual(bdoc["kind"], "legacy-kv")
        # Password in legacy bundle exists only in restricted file, never in response.

        # Full lossless JSON recovery bundle restores exact original kv + original recovery metadata.
        ok_json = env.call_roles("roles.compat", {"jobId": "CJOB", "format": "json", "allowLossy": False},
                                 extra_env={"FSS4_INSTALL_DIR": to_posix(d)})["out"]["data"]
        self.assertTrue(ok_json["export"])
        self.assert_no_secret_leak(json.dumps(ok_json))
        jdoc = json.loads((d / "downloads" / ok_json["fileName"]).read_text(encoding="utf-8"))
        self.assertEqual(jdoc["kind"], "fss4-full-recovery")
        self.assertEqual(jdoc["kv"], json.loads(recovery_kv_bytes.decode("utf-8")))
        self.assertEqual(jdoc["kv"]["ss_basic_shunt_default_node"], kv["ss_basic_shunt_default_node"])
        self.assertIn("recoveryManifest", jdoc)
        # Public upload sentinel never touched/created by download path.
        self.assertFalse((env.watched / "public_upload").exists())

    def write_loaded_sim(self, env: RolesEnv, kv: dict[str, str], loaded_overrides: dict | None = None) -> Path:
        lkv = copy.deepcopy(kv)
        if loaded_overrides:
            lkv.update(loaded_overrides)
        kv_path = env.dir / "loaded_kv_for_sha.json"
        kv_path.write_text(json.dumps(lkv, ensure_ascii=False), encoding="utf-8")
        filt = 'if type != "object" then {} else with_entries(select(.value != null) | .value |= (if type == "string" then . else tostring end)) end'
        proc = subprocess.run([env.jq_real, "-cS", filt, to_posix(kv_path)], capture_output=True, check=True)
        kvsha = hashlib.sha256(proc.stdout).hexdigest()
        sim = {
            "loadedKv": lkv,
            "loadedEvidence": {"verified": True, "loadedRevision": 12, "runEpoch": 7, "bootId": "B1", "wanEpoch": 4, "kvDigest": kvsha},
        }
        sim_path = env.dir / "loaded_sim.json"
        sim_path.write_text(json.dumps(sim, ensure_ascii=False), encoding="utf-8")
        return sim_path

    # 11. Full/Lite edition guard: intercept active 6/7/9 with alternatives or disable, quarantine inactive, restore Full by identity.
    def test_11_full_lite_active_intercept_quarantine_restore_and_conflict(self) -> None:
        nodes_full = [
            node_doc(2, "u2", 4, mode="3"), node_doc(8, "u8", 4, mode="5"), node_doc(41, "u41", 4, mode="2"),
            node_doc(6, "u6", 6, mode="2"), node_doc(7, "u7", 7, mode="2"), node_doc(9, "u9", 9, mode="2"),
        ]
        um = make_uid_map(nodes_full)

        # A) Active references to types 6, 7 and 9 -> ACTIVE_UNSUPPORTED, choices replace/disable listed, useFirst false, read-only.
        rules_act = [
            {"id": "r6", "enabled": 1, "target_node_id": "6", "target_node_identity": "u6", "ipv6_mode": "inherit"},
            {"id": "r7", "enabled": 1, "target_node_id": "7", "target_node_identity": "u7", "ipv6_mode": "inherit"},
            {"id": "r9", "enabled": 1, "target_node_id": "9", "target_node_identity": "u9", "ipv6_mode": "inherit"},
        ]
        kv_act = build_kv(2, nodes_full, rules_act, {
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2",
            "fss_node_failover_backup": "", "ss_basic_anytls_udp": "1",
        })
        env_a = self.make_env(2, kv_act, meta={"uidMap": um, "roleBindings": {}})
        sim_a = self.write_loaded_sim(env_a, kv_act)
        base_a = {"schema": 2, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}
        before_a = snapshot_dir_bytes(env_a.watched)
        ed_a = env_a.call_roles("roles.edition", {**base_a, "nextEdition": "lite"}, shell=self.shell_kind,
                                extra_env={"FSS4_REFS_SIM_FILE": to_posix(sim_a)})
        self.assertEqual(ed_a["out"]["kind"], "response", ed_a)
        da = ed_a["out"]["data"]
        self.assertEqual(da["code"], "ACTIVE_UNSUPPORTED", json.dumps(da)[:1000])
        self.assertFalse(da["allowed"])
        self.assertFalse(da["useFirst"])
        self.assertFalse(da["autoSelectFirst"])
        self.assertEqual(da["overwrites"], 0)
        self.assertEqual(sorted(x["locator"] for x in da["activeUnsupported"]), [6, 7, 9])
        for item in da["activeUnsupported"]:
            self.assertTrue(item["alternatives"], item)
            self.assertTrue(all(u in ("A:u2", "A:u8", "A:u41") for u in item["alternatives"]), item)
            self.assertEqual(item["choices"], ["replace", "disable"])
            self.assertEqual(item["disableOption"]["action"], "disable")
            self.assertIsNone(item["autoSelected"])
            # Never rewrote impacted path to first node.
            self.assertTrue(any(p in ("A:u6", "A:u7", "A:u9") for p in [item["uid"]]))
        self.assertEqual(snapshot_dir_bytes(env_a.watched), before_a)
        self.assert_no_secret_leak(ed_a["raw"])

        # B) Unreferenced/inactive-only 6/7/9 -> quarantine isolation; restore Full by identity without auto-enable.
        rules_inact = [
            {"id": "r6", "enabled": 0, "target_node_id": "6", "target_node_identity": "u6", "ipv6_mode": "inherit"},
            {"id": "r7", "enabled": 0, "target_node_id": "7", "target_node_identity": "u7", "ipv6_mode": "inherit"},
        ]
        kv_inact = build_kv(2, nodes_full, rules_inact, {
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2",
            "fss_node_failover_backup": "", "ss_basic_anytls_udp": "1",
        })
        env_i = self.make_env(2, kv_inact, meta={"uidMap": um, "roleBindings": {}})
        sim_i = self.write_loaded_sim(env_i, kv_inact)
        ed_lite = env_i.call_roles("roles.edition", {**base_a, "nextEdition": "lite"}, extra_env={"FSS4_REFS_SIM_FILE": to_posix(sim_i)})["out"]["data"]
        self.assertTrue(ed_lite["allowed"], json.dumps(ed_lite)[:1200])
        self.assertEqual(ed_lite["isolated"], 3, ed_lite["quarantine"])
        self.assertEqual(sorted(q["uid"] for q in ed_lite["quarantine"]), ["A:u6", "A:u7", "A:u9"])
        self.assertFalse(ed_lite["useFirst"])

        # Build Lite current storage without those Full-only nodes, then request Full restore from quarantineIndex.
        lite_nodes = [n for n in nodes_full if n["type"] not in (6, 7, 9)]
        kv_lite = build_kv(2, lite_nodes, rules_inact, {
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2",
            "fss_node_failover_backup": "", "ss_basic_anytls_udp": "1",
        })
        env_r = self.make_env(2, kv_lite, meta={"uidMap": make_uid_map(lite_nodes), "roleBindings": {}})
        sim_r = self.write_loaded_sim(env_r, kv_lite)
        base_r = {"schema": 2, "edition": "lite", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}
        before_r = snapshot_dir_bytes(env_r.watched)
        ed_full = env_r.call_roles("roles.edition", {**base_r, "nextEdition": "full", "quarantineIndex": ed_lite["quarantine"]},
                                   extra_env={"FSS4_REFS_SIM_FILE": to_posix(sim_r)})["out"]["data"]
        self.assertEqual(ed_full["restored"], 3, json.dumps(ed_full)[:1500])
        self.assertEqual(ed_full["conflicts"], [])
        self.assertTrue(ed_full["allowed"], json.dumps(ed_full)[:1200])
        self.assertFalse(ed_full["enabled"])
        self.assertFalse(ed_full["useFirst"])
        for r_item in ed_full["restore"]:
            self.assertEqual(r_item["status"], "restored")
            self.assertFalse(r_item["autoEnable"])
        # Original paused rule stays disabled (never auto-enabled on restore).
        r6_orig = [r for r in b64d_json(kv_lite["ss_basic_shunt_rules"]) if r["id"] == "r6"][0]
        self.assertEqual(str(r6_orig["enabled"]), "0")
        self.assertEqual(snapshot_dir_bytes(env_r.watched), before_r)
        self.assert_no_secret_leak(json.dumps(ed_full))

        # C) Return Full with local occupant at locator 41 (different uid/source/identity) -> MERGE_CONFLICT, 0 overwrites, pending.
        occupant_node = node_doc(6, "u6_local_other", 4, mode="3", source="B")
        occ_nodes = lite_nodes + [occupant_node]
        kv_occ = build_kv(2, occ_nodes, rules_inact, {
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2",
            "fss_node_failover_backup": "", "ss_basic_anytls_udp": "1",
        })
        um_occ = make_uid_map(lite_nodes) + [{"locator": 6, "uid": "B:u6_local_other", "source": "B", "identity": "u6_local_other"}]
        env_c = self.make_env(2, kv_occ, meta={"uidMap": um_occ, "roleBindings": {}})
        sim_c = self.write_loaded_sim(env_c, kv_occ)
        ed_conf = env_c.call_roles("roles.edition", {**base_r, "nextEdition": "full", "quarantineIndex": ed_lite["quarantine"]},
                                   extra_env={"FSS4_REFS_SIM_FILE": to_posix(sim_c)})["out"]["data"]
        self.assertFalse(ed_conf["allowed"])
        self.assertEqual(ed_conf["code"], "MERGE_CONFLICT", json.dumps(ed_conf)[:1200])
        self.assertEqual(ed_conf["overwrites"], 0)
        self.assertEqual(ed_conf["useFirst"], False)
        conflict_items = [r for r in ed_conf["restore"] if r["status"] == "conflict_pending"]
        self.assertTrue(conflict_items)
        self.assertTrue(any(r["locator"] == 6 for r in conflict_items))
        self.assert_no_secret_leak(json.dumps(ed_conf))

    # 12. Strict validation, CLI/sourced parity, pure read zero-write matrix and legacyCompat defaults (S106-01/02/09).
    def test_12_validation_sourcing_parity_and_legacy_defaults(self) -> None:
        kv = rich_kv(1)
        # Remove optimization and node ipv4 keys so missing semantics checked.
        for k in ("ss_basic_node_ipv4_only", "ss_basic_fw_batch_restore", "ss_basic_fp_reuse_dnsmasq",
                  "ss_basic_fp_reuse_chnroute", "ss_basic_fp_reuse_xray", "ss_basic_fp_reuse_airport_dns"):
            kv.pop(k, None)
        env = self.make_env(1, kv)
        base = {"schema": 1, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}

        # S106-02: missing keys interpreted as off/auto/00000 in view only; business writes 0 and raw kv unchanged.
        before = snapshot_dir_bytes(env.watched)
        d = env.call_roles("roles.read", base, shell=self.shell_kind)["out"]["data"]
        lc = d["preserved"]["legacyCompat"]
        self.assertEqual(lc["nodeIpv4Only"], False)
        self.assertFalse(lc["nodeIpv4OnlyPresent"])
        self.assertEqual(lc["match"], "auto")
        self.assertEqual(lc["flags"], "00000")
        self.assertFalse(lc["inferredAuthorization"])
        self.assertEqual(d["writes"], 0)
        self.assertEqual(snapshot_dir_bytes(env.watched), before)
        self.assertNotIn("ss_basic_node_ipv4_only", json.loads(env.kv_fixture.read_text(encoding="utf-8")))

        # CLI vs sourced function identical for roles.read, preview and resolve.
        for method, data in [
            ("roles.read", base),
            ("roles.migration.preview", base),
            ("roles.resolve", {**base, "target": {"binding": "fixed", "locator": 8, "identity": "u8"}}),
        ]:
            cli_r = env.call_roles(method, data, shell=self.shell_kind)["raw"]
            src_r = env.call_roles(method, data, shell=self.shell_kind, sourced=True)["raw"]
            self.assertEqual(cli_r, src_r, method)

        # Duplicate JSON keys, unknown fields, loaded view, wrong method, malformed epoch rejected with 0 writes.
        dup_raw = '{"v":1,"method":"roles.read","kind":"request","data":{"schema":1,"schema":2}}'
        self.assert_fault(env.call_roles("roles.read", raw=dup_raw), "roles.read", "INVALID_REQUEST")
        self.assert_fault(env.call_roles("roles.read", {**base, "extraKey": 1}), "roles.read", "INVALID_REQUEST")
        self.assert_fault(env.call_roles("roles.read", {**base, "view": "loaded"}), "roles.read", "UNSUPPORTED_VIEW")
        bad_ep = copy.deepcopy(base)
        bad_ep["epoch"] = dict(EPOCH, savedRevision=-1)
        self.assert_fault(env.call_roles("roles.read", bad_ep), "roles.read", "INVALID_REQUEST")
        bad_m = env.call_roles("roles.read", {**base, "schema": 3}, raw=None)
        self.assert_fault(bad_m, "roles.read", "INVALID_REQUEST")
        # CLI method argument mismatch.
        proc = subprocess.run(["sh", to_posix(ROLES_SH), "bogus.method"], input=b"{}", env=dict(env.env), capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["data"]["code"], "INVALID_REQUEST")

        # Sourcing the script has zero side effects on files or DBus and works without `command` builtin (BusyBox ash).
        if self.busybox:
            out_dir = env.tmp / "source_side_effect"
            out_dir.mkdir(mode=0o700)
            script = (
                f'mkdir -p "{to_posix(out_dir)}"\ncd "{to_posix(out_dir)}"\n'
                'command() { return 127; }\n'
                f'PATH="{to_posix(env.bin)}:/usr/bin:/bin"\nexport PATH\n'
                f'. "{to_posix(ROLES_SH)}"\n'
                'printf "SOURCED_OK\\n"\n'
            )
            p = subprocess.run([to_posix(self.busybox), "ash", "-c", script], env=dict(env.env),
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stdout.strip(), "SOURCED_OK")
            self.assertEqual(list(out_dir.iterdir()), [])
        self.assertNotIn("command -v ", ROLES_SH.read_text(encoding="utf-8"))

    # 13. Shell confirm candidate payload roundtrips (single and shunt twice each) with zero hidden-field loss.
    def test_13_shell_confirm_mode_roundtrips_lossless(self) -> None:
        for schema in (1, 2):
            for first_type, ss_extra in [(0, {"ss_obfs": "0"}), (4, {})]:
                nodes = [
                    node_doc(2, "u2", first_type, mode="3", extra=ss_extra),
                    node_doc(8, "u8", 4 if first_type == 0 else 0, mode="5"),
                    node_doc(41, "u41", 8, mode="1"),
                ]
                extra = {
                    "ss_basic_mode": "7", "ss_basic_shunt_ingress_mode": "2",
                    "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2",
                    "ss_basic_shunt_default_dialer_node": "41", "ss_basic_shunt_default_dialer_node_identity": "u41",
                    "ss_basic_proxy_ipv6": "1", "ss_basic_proxy_ipv6_node": "41", "ss_basic_proxy_ipv6_node_identity": "u41",
                    "ss_basic_fw_batch_restore": "1",
                }
                if schema == 2:
                    extra.update({"fss_node_current": "2", "fss_node_failover_backup": "8", "fss_node_current_identity": "u2"})
                else:
                    extra.update({"ssconf_basic_node": "2", "ss_failover_s4_3": "8", "fss_node_current_identity": "u2"})
                kv0 = build_kv(schema, nodes, default_rules(), extra)
                kv0["fss4_saved_revision"] = "12"
                if schema == 2:
                    kv0["fss_node_order"] = "41,2,8"
                    kv0["ssconf_basic_node"] = "2"
                env = self.make_env(schema, kv0, meta={
                    "uidMap": make_uid_map(nodes),
                    "roleBindings": {"def|fallback|both": {"binding": "fixed", "uid": "A:u2"}},
                })
                inst = env.make_install_dir(f"inst_rt_{schema}_{first_type}", kv0)
                r_inst = env.install_call(inst, env.install_req("RJRT", schema=schema))["out"]["data"]
                self.assertTrue(r_inst["ok"])

                # Two roundtrip pairs per direction: 7->2->7 twice, 7->5->7 twice, plus from single 2->7->2 twice.
                sequences = ["2", "7", "2", "7", "5", "7", "5", "7"]
                cur_kv = copy.deepcopy(kv0)
                for step_idx, plan_mode in enumerate(sequences):
                    kv_file = env.tmp / f"rt_{schema}_{first_type}_{step_idx}.json"
                    kv_file.write_text(json.dumps(cur_kv, ensure_ascii=False), encoding="utf-8")
                    base = {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}
                    sel = {"planMode": {"mode": plan_mode}, "shuntEntry": {"mode": kv0["ss_basic_shunt_ingress_mode"]}}
                    pv = env.call_roles("roles.migration.preview", {**base, "selections": sel},
                                        shell=self.shell_kind, kv_file=True, extra_env={"FSS4_KV_FILE": to_posix(kv_file)})["out"]["data"]
                    self.assertEqual(pv["migrationState"], "ready_to_confirm", pv["confirmBlockers"])
                    step_dir = env.make_install_dir(f"inst_rt_step_{schema}_{first_type}_{step_idx}", cur_kv)
                    r_step_inst = env.install_call(step_dir, env.install_req(f"RJRT{step_idx}", schema=schema))["out"]["data"]
                    self.assertTrue(r_step_inst["ok"], r_step_inst)
                    cf = env.call_roles("roles.migration.confirm",
                                        {**base, "selections": sel, "confirmed": True, "planDigest": pv["planDigest"], "recoveryJobId": f"RJRT{step_idx}"},
                                        shell=self.shell_kind,
                                        extra_env={"FSS4_KV_FILE": to_posix(kv_file), "FSS4_INSTALL_DIR": to_posix(step_dir)})["out"]["data"]
                    self.assertTrue(cf["persisted"] is False)
                    bp = cf["payload"]
                    self.assertEqual(bp["planMode"], plan_mode)
                    for nc in bp["nodeModeChanges"]:
                        self.assertNotEqual(nc["after"], "7")
                    # Apply only returned kvPatch to simulated storage.
                    nxt = copy.deepcopy(cur_kv)
                    for k, v in bp["kvPatch"].items():
                        nxt[k] = v
                    cur_kv = nxt
                    # Also assert read-only model fallback/front/dns unchanged after each intermediate apply.
                    kv_file.write_text(json.dumps(cur_kv, ensure_ascii=False), encoding="utf-8")
                    mid_model = env.call_roles("roles.read", base, kv_file=True, extra_env={"FSS4_KV_FILE": to_posix(kv_file)})["out"]["data"]
                    self.assertEqual(mid_model["fallback"]["raw"], "2")
                    self.assertEqual(mid_model["fallback"]["front"]["mode"], "fixed")
                    self.assertEqual(mid_model["fallback"]["front"]["locator"], 41)
                    self.assertEqual(mid_model["independent6"]["global"]["locator"], 41)
                    self.assertEqual(mid_model["preserved"]["dns"]["planRaw"], "1")
                    # Never fill node preferences with scheme 7.
                    for nm in mid_model["nodeModes"]:
                        self.assertNotEqual(nm["mode"], "7")
                # After full cycles returning to 7, storage dict must equal original byte-for-byte content map.
                self.assertEqual(cur_kv, kv0)

    def auto_choices(self, pv: dict, fixed_loc: int = 2, fixed_ident: str = "uA") -> dict:
        out = {}
        for r in pv["rows"]:
            if not r["requiresChoice"]:
                continue
            if r["kind"] == "role":
                if "follow" in r["choices"]:
                    out[r["slot"]] = {"binding": "follow", "locator": None, "identity": None}
                else:
                    out[r["slot"]] = {"binding": "fixed", "locator": fixed_loc, "identity": fixed_ident}
            elif r["kind"] == "front":
                out[r["slot"]] = {"front": "inherit", "locator": None, "identity": None}
            elif r["kind"] == "nodeMode":
                cur = r["currentInterpretation"].get("mode")
                out[r["slot"]] = {"mode": cur if cur in ("1", "2", "3", "5") else "2"}
            elif r["slot"] == "planMode":
                out[r["slot"]] = {"mode": "7"}
            elif r["slot"] in ("shuntEntry", "singleMode"):
                out[r["slot"]] = {"mode": "2"}
        return out

    # 14. Schema 1 fixed system change syncs legacy identity mirror and reads back clean (2/uA -> 8/u8).
    def test_14_schema1_system_identity_sync_and_readback(self) -> None:
        for mirror_present in (True, False):
            nodes = [node_doc(2, "uA", 4, mode="3"), node_doc(8, "u8", 0, mode="5", extra={"ss_obfs": "0"}), node_doc(41, "u41", 8, mode="2")]
            extra = {
                "ss_basic_mode": "7", "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "uA",
                "ss_basic_shunt_default_dialer_node": "", "fss4_saved_revision": "12",
            }
            rules14 = default_rules()
            rules14[0]["target_node_identity"] = "uA"
            kv1 = build_kv(1, nodes, rules14, extra)
            kv1["ssconf_basic_node"] = "2"
            if mirror_present:
                kv1["fss_node_current_identity"] = "uA"
            else:
                kv1.pop("fss_node_current_identity", None)
            kv1["fss_current_node_identity"] = "uA"
            env = self.make_env(1, kv1, meta={
                "uidMap": make_uid_map(nodes),
                "roleBindings": {"def|fallback|both": {"binding": "fixed", "uid": "A:uA"}},
            })
            base = {"schema": 1, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}
            kv_file = env.tmp / f"sys1_kv_{mirror_present}.json"
            kv_file.write_text(json.dumps(kv1, ensure_ascii=False), encoding="utf-8")

            inst = env.make_install_dir(f"inst_sys1_{mirror_present}", kv1)
            r_inst = env.install_call(inst, env.install_req("RJ_SYS", schema=1))["out"]["data"]
            self.assertTrue(r_inst["ok"], r_inst)

            sel = {"sys|system|both": {"binding": "fixed", "locator": 8, "identity": "u8"}}
            pv = env.call_roles("roles.migration.preview", {**base, "selections": sel}, kv_file=True, extra_env={"FSS4_KV_FILE": to_posix(kv_file)})["out"]["data"]
            self.assertEqual(pv["migrationState"], "ready_to_confirm", pv["confirmBlockers"])
            cf = env.call_roles("roles.migration.confirm",
                                {**base, "selections": sel, "confirmed": True, "planDigest": pv["planDigest"], "recoveryJobId": "RJ_SYS"},
                                extra_env={"FSS4_KV_FILE": to_posix(kv_file), "FSS4_INSTALL_DIR": to_posix(inst)})["out"]["data"]
            self.assertTrue(cf.get("confirmed"), cf)
            bp = cf["payload"]
            kp = bp["kvPatch"]
            self.assertEqual(kp.get("ssconf_basic_node"), "8")
            self.assertEqual(kp.get("fss_current_node_identity"), "u8")
            self.assertNotIn("fss_node_current", kp)  # never create cross-format locator residual on schema 1
            if mirror_present:
                self.assertEqual(kp.get("fss_node_current_identity"), "u8")
            else:
                self.assertNotIn("fss_node_current_identity", kp)  # absent key not unnecessarily added

            sim_kv = copy.deepcopy(kv1)
            sim_kv.update(kp)
            kv_file.write_text(json.dumps(sim_kv, ensure_ascii=False), encoding="utf-8")
            d = env.call_roles("roles.read", base, kv_file=True, extra_env={"FSS4_KV_FILE": to_posix(kv_file)})["out"]["data"]
            self.assertEqual(d["system"]["locator"], 8)
            self.assertEqual(d["system"]["identity"], "u8")
            self.assertEqual(d["system"]["identityRaw"], "u8")
            self.assertEqual(d["system"]["binding"], "fixed")
            self.assertEqual(d["system"]["state"], "ok")
            self.assertIsNone(d["system"]["code"])
            self.assertFalse(any(i["path"].startswith("refs.sys.system") for i in d["issues"]))
            self.assertFalse(any(i["code"] in ("IDENTITY_KEY_CONFLICT", "CROSS_FORMAT_RESIDUAL") for i in d["issues"]))

        # Schema 2 keeps fss_node_current_identity path.
        nodes2 = [node_doc(2, "uA", 4, mode="3"), node_doc(8, "u8", 0, mode="5"), node_doc(41, "u41", 8, mode="2")]
        rules2 = default_rules()
        rules2[0]["target_node_identity"] = "uA"
        kv2 = build_kv(2, nodes2, rules2, {"ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "uA", "fss4_saved_revision": "12", "fss_node_current_identity": "uA"})
        kv2["fss_node_current"] = "2"
        env2 = self.make_env(2, kv2, meta={
            "uidMap": make_uid_map(nodes2),
            "roleBindings": {"def|fallback|both": {"binding": "fixed", "uid": "A:uA"}},
        })
        inst2 = env2.make_install_dir("inst_sys2", kv2)
        env2.install_call(inst2, env2.install_req("RJ_S2", schema=2))
        base2 = {"schema": 2, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": EPOCH}
        sel2 = {"sys|system|both": {"binding": "fixed", "locator": 8, "identity": "u8"}}
        pv2 = env2.call_roles("roles.migration.preview", {**base2, "selections": sel2}, kv_file=True, extra_env={"FSS4_KV_FILE": to_posix(env2.kv_fixture)})["out"]["data"]
        self.assertEqual(pv2["migrationState"], "ready_to_confirm", pv2["confirmBlockers"])
        cf2 = env2.call_roles("roles.migration.confirm",
                              {**base2, "selections": sel2, "confirmed": True, "planDigest": pv2["planDigest"], "recoveryJobId": "RJ_S2"},
                              extra_env={"FSS4_INSTALL_DIR": to_posix(inst2), "FSS4_KV_FILE": to_posix(env2.kv_fixture)})["out"]["data"]
        self.assertEqual(cf2["payload"]["kvPatch"].get("fss_node_current"), "8")
        self.assertEqual(cf2["payload"]["kvPatch"].get("fss_node_current_identity"), "u8")
        self.assertNotIn("ssconf_basic_node", cf2["payload"]["kvPatch"])
        self.assertNotIn("fss_current_node_identity", cf2["payload"]["kvPatch"])

    # 15. Recovery point binding to current storageDigest and savedRevision in shell and install pipeline.
    def test_15_recovery_binding_rejects_unrelated_or_stale_recovery(self) -> None:
        for schema in (1, 2):
            base_kv = rich_kv(schema, mode="7")
            base_kv["fss4_saved_revision"] = "12"
            base_kv["ss_basic_shunt_default_node"] = "2"
            env = self.make_env(schema, base_kv)
            base = {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R12", "epoch": copy.deepcopy(EPOCH)}

            def setup_case(tag: str):
                kv_cur = copy.deepcopy(base_kv)
                e = self.make_env(schema, kv_cur)
                inst = e.make_install_dir(f"inst_bind_{tag}", kv_cur)
                r = e.install_call(inst, e.install_req("REC_ORIG", schema=schema))["out"]["data"]
                self.assertTrue(r["ok"])
                self.assertIsNotNone(r["recovery"])
                self.assertEqual(r["recovery"]["savedRevision"], 12)
                self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", r["recovery"]["storageDigest"]))
                return e, inst

            def run_confirm(e, inst, kv_now, recovery_job, rev_override=None, fixed_target=("2", "2")):
                kv_f = e.tmp / f"bind_kv_{recovery_job}_{len(kv_now)}.json"
                kv_f.write_text(json.dumps(kv_now, ensure_ascii=False), encoding="utf-8")
                b = copy.deepcopy(base)
                if rev_override is not None:
                    b["epoch"]["savedRevision"] = rev_override
                pv = e.call_roles("roles.migration.preview", {**b, "selections": {}}, kv_file=True, extra_env={"FSS4_KV_FILE": to_posix(kv_f)})["out"]["data"]
                choices = self.auto_choices(pv, fixed_loc=int(fixed_target[0]), fixed_ident=fixed_target[1])
                pv2 = e.call_roles("roles.migration.preview", {**b, "selections": choices}, kv_file=True, extra_env={"FSS4_KV_FILE": to_posix(kv_f)})["out"]["data"]
                self.assertEqual(pv2["migrationState"], "ready_to_confirm", pv2["confirmBlockers"])
                return e.call_roles("roles.migration.confirm",
                                    {**b, "selections": choices, "confirmed": True, "planDigest": pv2["planDigest"], "recoveryJobId": recovery_job},
                                    shell=self.shell_kind,
                                    extra_env={"FSS4_KV_FILE": to_posix(kv_f), "FSS4_INSTALL_DIR": to_posix(inst)})

            # A) Unrelated self-hash-valid recovery from different KV with SAME savedRevision=12 -> CONFLICT path recovery.
            e_a, inst_a = setup_case("foreign")
            kv_foreign = copy.deepcopy(base_kv)
            kv_foreign["ss_basic_shunt_default_node"] = "8"
            kv_foreign["ss_basic_shunt_default_node_identity"] = "u8"
            (inst_a / "kv.json").write_text(json.dumps(kv_foreign, separators=(",", ":")), encoding="utf-8")
            r_for = e_a.install_call(inst_a, e_a.install_req("FOREIGN_REC", schema=schema))["out"]["data"]
            self.assertTrue(r_for["ok"])
            # FOREIGN_REC internal recovery files are self-hash consistent:
            check_self = subprocess.run(["sh", "-c", '. "$1" && fss4_roles_verify_recovery "$2" "$3" "$4" FOREIGN_REC', "sh",
                                         to_posix(ROLES_SH), e_a.env["FSS4_JQ_BIN"], e_a.sha_wrap, to_posix(inst_a)],
                                        env=dict(e_a.env), capture_output=True, timeout=60)
            self.assertEqual(check_self.returncode, 0, "FOREIGN_REC must itself be internally hash-valid")
            # Current fixture still base_kv (savedRevision 12, original digest); preview on base_kv yields fresh valid planDigest.
            res_for = run_confirm(e_a, inst_a, base_kv, "FOREIGN_REC")
            self.assert_fault(res_for, "roles.migration.confirm", "CONFLICT")
            self.assertEqual(res_for["out"]["data"]["path"], "recovery")

            # B) Current KV value changed while savedRevision unchanged, fresh preview + fresh planDigest, old recovery -> CONFLICT recovery.
            kv_changed_same_rev = copy.deepcopy(base_kv)
            kv_changed_same_rev["ss_basic_shunt_default_node"] = "DIRECT"
            res_kv_ch = run_confirm(e_a, inst_a, kv_changed_same_rev, "REC_ORIG")
            self.assert_fault(res_kv_ch, "roles.migration.confirm", "CONFLICT")
            self.assertEqual(res_kv_ch["out"]["data"]["path"], "recovery")

            # C) savedRevision changed to 99 in current KV (fresh preview on changed KV) with old recovery -> CONFLICT recovery.
            kv_rev99 = copy.deepcopy(base_kv)
            kv_rev99["fss4_saved_revision"] = "99"
            res_rev99 = run_confirm(e_a, inst_a, kv_rev99, "REC_ORIG")
            self.assert_fault(res_rev99, "roles.migration.confirm", "CONFLICT")
            self.assertEqual(res_rev99["out"]["data"]["path"], "recovery")

            # D) savedRevision=99 in request epoch with unchanged KV -> CONFLICT and zero writes.
            res_ep99 = run_confirm(e_a, inst_a, base_kv, "REC_ORIG", rev_override=99)
            self.assert_fault(res_ep99, "roles.migration.confirm", "CONFLICT")

            # E) Manifest savedRevision field tampered to 99 (self-hashes of kv.raw/meta.raw still intact) -> CONFLICT recovery.
            mf_path = inst_a / "recovery" / "REC_ORIG" / "manifest.json"
            mf_doc = json.loads(mf_path.read_text(encoding="utf-8"))
            mf_doc["savedRevision"] = 99
            mf_path.write_text(json.dumps(mf_doc, separators=(",", ":")), encoding="utf-8")
            res_mf99 = run_confirm(e_a, inst_a, base_kv, "REC_ORIG")
            self.assert_fault(res_mf99, "roles.migration.confirm", "CONFLICT")
            self.assertEqual(res_mf99["out"]["data"]["path"], "recovery")

            # F) Positive control: recovery matching current digest and savedRevision passes binding (later checks intact).
            e_ok, inst_ok = setup_case("positive")
            ok_res = run_confirm(e_ok, inst_ok, base_kv, "REC_ORIG")
            self.assertEqual(ok_res["out"]["kind"], "response", ok_res)
            self.assertTrue(ok_res["out"]["data"]["confirmed"])
            self.assertEqual(ok_res["out"]["data"]["recovery"]["savedRevision"], 12)

            # G) Install resume with tampered recovery storageDigest refuses CONFLICT and leaves active KV untouched.
            e_r, inst_r = setup_case("resume_tamper")
            jid = f"PAUSE_T_{schema}"
            r_cut = e_r.install_call(inst_r, e_r.install_req(jid, schema=schema), inject="cut_before_publish")["out"]["data"]
            self.assertEqual(r_cut["state"], "paused_before_publish")
            pmf = inst_r / "recovery" / jid / "manifest.json"
            pm = json.loads(pmf.read_text(encoding="utf-8"))
            pm["storageDigest"] = "0" * 64
            pmf.write_text(json.dumps(pm, separators=(",", ":")), encoding="utf-8")
            active_before = (inst_r / "kv.json").read_bytes()
            r_res_bad = e_r.install_call(inst_r, e_r.install_req(jid, schema=schema))
            self.assert_fault(r_res_bad, "roles.install", "CONFLICT")
            self.assertEqual((inst_r / "kv.json").read_bytes(), active_before)

            # H) Install rollback post-check verifies current KV equals recovery bytes after external drift.
            e_rb, inst_rb = setup_case("rb_check")
            ext_kv = copy.deepcopy(base_kv)
            ext_kv["ss_basic_dns_plan"] = "2"
            (inst_rb / "kv.json").write_text(json.dumps(ext_kv), encoding="utf-8")
            r_rollback = e_rb.install_call(inst_rb, e_rb.install_req("REC_ORIG", op="rollback", schema=schema))["out"]["data"]
            self.assertTrue(r_rollback["ok"])
            self.assertEqual((inst_rb / "kv.json").read_bytes(), (inst_rb / "recovery" / "REC_ORIG" / "kv.raw").read_bytes())

    # 16. Four-package pruning simulation: keep role model + pure helpers, exclude write executors, survive ASP Lite sed, run from package.
    def test_16_build_pruning_four_package_simulation_and_sed_survival(self) -> None:
        import tarfile
        build_text = (ROOT / "build.sh").read_text(encoding="utf-8")
        loops = []
        pos = 0
        while True:
            idx = build_text.find("\tfor fss4_", pos)
            if idx == -1:
                break
            end = build_text.index("\tdone\n", idx) + len("\tdone\n")
            loops.append(build_text[idx:end])
            pos = end
        self.assertTrue(loops, "build.sh fss4 pruning loops missing")
        loop_snippet = "\n".join(loops)

        outer = Path(tempfile.mkdtemp(prefix="fss4_pkg_sim_"))
        self.addCleanup(shutil.rmtree, outer, True)

        # Run build.sh's actual pruning loop against synthetic stage trees, then inject real scripts for execution proof.
        def make_stage(pkg_dir: Path, run_real_seds: bool):
            scripts_dir = pkg_dir / "shadowsocks" / "scripts"
            res_dir = pkg_dir / "shadowsocks" / "res"
            asp_dir = pkg_dir / "shadowsocks" / "webs"
            for sub in (scripts_dir, res_dir, asp_dir):
                sub.mkdir(parents=True, exist_ok=True)
            for name in ["common", "snapshot", "refs", "roles", "change", "txn", "exec", "acl", "routes", "backup", "shunt", "dns", "update", "health"]:
                (scripts_dir / f"ss_fss4_{name}.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            for name in ["nav", "change", "roles", "refs", "txn", "drafts", "backup", "acl", "health", "routes"]:
                (res_dir / f"fss4-{name}.js").write_text("//mock\n", encoding="utf-8")
            (res_dir / "fss4-nav.css").write_text("/*mock*/\n", encoding="utf-8")
            shutil.copyfile(ROOT / "fancyss/webs/Module_shadowsocks.asp", asp_dir / "Module_shadowsocks.asp")
            r = subprocess.run(["bash", "-c", loop_snippet], cwd=pkg_dir, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)

            # Replace placeholders with real source scripts and JS module (never touches fancyss/bin-*).
            for helper in ("ss_fss4_roles.sh", "ss_fss4_common.sh", "ss_fss4_snapshot.sh", "ss_fss4_refs.sh"):
                shutil.copyfile(ROOT / "fancyss/scripts" / helper, scripts_dir / helper)
                (scripts_dir / helper).chmod(0o755)
            shutil.copyfile(ROOT / "fancyss/res/fss4-roles.js", res_dir / "fss4-roles.js")

            left_s = {p.name for p in scripts_dir.glob("ss_fss4_*.sh")}
            left_j = {p.name for p in res_dir.glob("fss4-*.js")}
            required_s = {"ss_fss4_roles.sh", "ss_fss4_common.sh", "ss_fss4_snapshot.sh", "ss_fss4_refs.sh"}
            forbidden_s = {"ss_fss4_change.sh", "ss_fss4_txn.sh", "ss_fss4_exec.sh",
                           "ss_fss4_backup.sh", "ss_fss4_shunt.sh", "ss_fss4_dns.sh",
                           "ss_fss4_update.sh", "ss_fss4_health.sh"}
            required_j = {"fss4-nav.js", "fss4-roles.js"}
            forbidden_j = {"fss4-backup.js", "fss4-acl.js", "fss4-health.js"}
            self.assertTrue(required_s.issubset(left_s), left_s)
            self.assertTrue(forbidden_s.isdisjoint(left_s), left_s & forbidden_s)
            self.assertTrue(required_j.issubset(left_j), left_j)
            self.assertTrue(forbidden_j.isdisjoint(left_j), left_j & forbidden_j)

            if run_real_seds:
                # Apply every ASP sed line from build.sh (superset of Full/Lite trims) to prove our additions survive both.
                sed_lines = [line.strip() for line in build_text.splitlines()
                             if "sed -i" in line and "Module_shadowsocks.asp" in line and line.strip().startswith("sed ")]
                self.assertTrue(sed_lines)
                for line in sed_lines:
                    rr = subprocess.run(["bash", "-c", line], cwd=pkg_dir, capture_output=True, text=True, timeout=30)
                    self.assertEqual(rr.returncode, 0, (line, rr.stderr))
            asp_out = (asp_dir / "Module_shadowsocks.asp").read_text(encoding="utf-8-sig")
            self.assertIn("/res/fss4-nav.js", asp_out)
            self.assertIn("/res/fss4-roles.js", asp_out)
            self.assertIn("fss4_open_role_preview", asp_out)
            self.assertIn("fss4_apply_fallback_fields_for_save", asp_out)

        expected_keep = {
            "shadowsocks/res/fss4-nav.js",
            "shadowsocks/res/fss4-nav.css",
            "shadowsocks/res/fss4-roles.js",
            "shadowsocks/scripts/ss_fss4_roles.sh",
            "shadowsocks/scripts/ss_fss4_common.sh",
            "shadowsocks/scripts/ss_fss4_snapshot.sh",
            "shadowsocks/scripts/ss_fss4_refs.sh",
        }
        forbidden = {
            "shadowsocks/scripts/ss_fss4_change.sh", "shadowsocks/scripts/ss_fss4_txn.sh",
            "shadowsocks/scripts/ss_fss4_exec.sh",
        }
        for plat in ("hnd", "hnd_v8"):
            for kind in ("full", "lite"):
                pkg_root = outer / f"{plat}_{kind}"
                make_stage(pkg_root, run_real_seds=(kind == "lite"))
                tar_path = outer / f"fancyss_{plat}_{kind}.tar.gz"
                with tarfile.open(tar_path, "w:gz") as tf:
                    tf.add(pkg_root / "shadowsocks", arcname="shadowsocks")
                with tarfile.open(tar_path, "r:gz") as tf:
                    names = set(tf.getnames())
                    self.assertFalse(expected_keep - names)
                    self.assertFalse(forbidden & names)
                    asp_txt = tf.extractfile("shadowsocks/webs/Module_shadowsocks.asp").read().decode("utf-8-sig")
                    self.assertIn("/res/fss4-roles.js", asp_txt)
                if plat == "hnd" and kind == "lite":
                    # Run roles.read from the pruned package's scripts directory to verify dependency closure.
                    kv_fixture = pkg_root / "fixture_kv.json"
                    kv_fixture.write_text(json.dumps(rich_kv(1), ensure_ascii=False), encoding="utf-8")
                    env = dict(os.environ)
                    env.update({
                        "FSS4_JQ_BIN": self.jq_bin, "FSS4_KV_FILE": to_posix(kv_fixture),
                        "PATH": "/usr/bin:/bin", "LC_ALL": "C",
                    })
                    script_path = pkg_root / "shadowsocks/scripts/ss_fss4_roles.sh"
                    for prefix in (["sh"], ["dash"] if shutil.which("dash") else ["sh"], [self.busybox, "ash"] if self.busybox else []):
                        if not prefix:
                            continue
                        p = subprocess.run(prefix + [to_posix(script_path), "roles.read"], input=json.dumps({
                            "v": 1, "method": "roles.read", "kind": "request",
                            "data": {"schema": 1, "edition": "full", "view": "saved", "snapshotId": "PKG", "epoch": EPOCH},
                        }).encode("utf-8"), capture_output=True, env=env, timeout=60)
                        self.assertEqual(p.returncode, 0, p.stderr)
                        out = json.loads(p.stdout.decode("utf-8"))
                        self.assertEqual(out["kind"], "response", out)

    # 17. Missing reference *_identity never silently binds occupant; metaRb fixed mismatch fires even when occupant uid is null.
    def test_17_missing_ref_identity_and_metaRb_null_uid_mismatch(self) -> None:
        for schema in (1, 2):
            nodes = [
                node_doc(2, "u2", 4, mode="3"),
                node_doc(8, "u8", 4, mode="5"),
                node_doc(41, "u41", 8, mode="2"),
            ]
            rules = [
                {"id": "noid", "enabled": 1, "target_node_id": "8", "target_node_identity": "",
                 "dialer_node_id": "41", "dialer_node_identity": "", "ipv6_mode": "inherit"},
            ]
            kv = build_kv(schema, nodes, rules, {
                "ss_basic_mode": "7",
                "ss_basic_shunt_default_node": "8",
                "ss_basic_shunt_default_node_identity": "",
                "ss_basic_shunt_default_dialer_node": "41",
                "ss_basic_shunt_default_dialer_node_identity": "",
                "ss_basic_proxy_ipv6": "1",
                "ss_basic_proxy_ipv6_node": "41",
                "ss_basic_proxy_ipv6_node_identity": "",
            })
            if schema == 2:
                kv["fss_node_current"] = "2"
                kv["fss_node_current_identity"] = "u2"
                kv["fss_node_failover_backup"] = ""
            else:
                kv["ssconf_basic_node"] = "2"
                kv["fss_node_current_identity"] = "u2"
                kv["ss_failover_s4_3"] = ""
            env = self.make_env(schema, kv)
            base = {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R17", "epoch": EPOCH}
            d = env.call_roles("roles.read", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
            # Numeric fallback, fallback front, rule target, rule front, global IPv6 without *_identity must NOT bind ok.
            fb = d["fallback"]
            self.assertEqual(fb["binding"], "fixed")
            self.assertEqual(fb["state"], "identity_missing")
            self.assertEqual(fb["targetCode"], "MISSING_REFERENCE_IDENTITY")
            self.assertIsNone(fb["uid"])
            self.assertIsNone(fb["identity"])
            self.assertEqual(fb["locator"], 8)
            self.assertEqual(fb["raw"], "8")
            self.assertTrue(fb["requiresChoice"])
            self.assertEqual(fb["repairIssue"], "#89")
            self.assertEqual(fb["front"]["state"], "identity_missing")
            self.assertEqual(fb["front"]["code"], "MISSING_REFERENCE_IDENTITY")
            self.assertIsNone(fb["front"]["uid"])
            self.assertIsNone(fb["front"]["identity"])
            r_noid = d["roleDetails"]["noid|service|4"]
            self.assertEqual(r_noid["state"], "identity_missing")
            self.assertEqual(r_noid["front"]["state"], "identity_missing")
            self.assertEqual(d["roleDetails"]["sys|ipv6|6"]["state"], "identity_missing")

            pv = env.call_roles("roles.migration.preview", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
            self.assertEqual(pv["migrationState"], "needs_review")
            self.assertIn("def|fallback|both", pv["confirmBlockers"])
            self.assertIn("front:def|fallback|both", pv["confirmBlockers"])
            self.assertIn("noid|service|4", pv["confirmBlockers"])
            self.assertIn("front:noid|service|4", pv["confirmBlockers"])
            row_fb = [r for r in pv["rows"] if r["slot"] == "def|fallback|both"][0]
            self.assertIsNone(row_fb["proposedRelation"])
            self.assertEqual(row_fb["legacyValue"]["raw"], "8")
            self.assertEqual(row_fb["legacyValue"]["identityRaw"], "")

            # Confirmed metadata with matching uidMap + metaRb validates missing *_identity cleanly.
            env_meta = self.make_env(schema, kv, meta={
                "uidMap": make_uid_map(nodes),
                "roleBindings": {"def|fallback|both": {"binding": "fixed", "uid": "A:u8"}},
            })
            dm = env_meta.call_roles("roles.read", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
            self.assertEqual(dm["fallback"]["state"], "ok")
            self.assertEqual(dm["fallback"]["uid"], "A:u8")
            self.assertEqual(dm["fallback"]["identity"], "u8")
            self.assertEqual(dm["fallback"]["relationOrigin"], "metadata")

            # metaRb explicitly binds fixed to A:u8, but occupant at locator 8 has uid=None (unmapped/replaced) -> IDENTITY_MISMATCH!
            kv_with_ident = copy.deepcopy(kv)
            kv_with_ident["ss_basic_shunt_default_node_identity"] = "u8"
            env_null_uid = self.make_env(schema, kv_with_ident, meta={
                "uidMap": [],  # occupant has uid: None
                "roleBindings": {"def|fallback|both": {"binding": "fixed", "uid": "A:u8"}},
            })
            dn = env_null_uid.call_roles("roles.read", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
            self.assertEqual(dn["fallback"]["state"], "identity_mismatch")
            self.assertEqual(dn["fallback"]["targetCode"], "IDENTITY_MISMATCH")
            self.assertIsNone(dn["fallback"]["uid"])
            self.assertTrue(dn["fallback"]["requiresChoice"])

    # 18. Same-number legacy fallback (system=2, default=2, metaPresent=False) MUST require explicit choice (S106-01 / AC 7).
    def test_18_same_number_legacy_fallback_requires_explicit_choice(self) -> None:
        for schema in (1, 2):
            nodes = [node_doc(2, "u2", 4, mode="3"), node_doc(8, "u8", 4, mode="5")]
            rules = [{"id": "r1", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8", "ipv6_mode": "inherit"}]
            kv = build_kv(schema, nodes, rules, {
                "ss_basic_mode": "7",
                "ss_basic_shunt_default_node": "2",
                "ss_basic_shunt_default_node_identity": "u2",
                "ss_basic_shunt_default_dialer_node": "NONE",
            })
            if schema == 2:
                kv["fss_node_current"] = "2"
                kv["fss_node_current_identity"] = "u2"
                kv["fss_node_failover_backup"] = ""
            else:
                kv["ssconf_basic_node"] = "2"
                kv["fss_node_current_identity"] = "u2"
                kv["ss_failover_s4_3"] = ""
            env = self.make_env(schema, kv)  # metaPresent == False
            base = {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R18", "epoch": EPOCH}
            m = env.call_roles("roles.read", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
            self.assertEqual(m["fallback"]["binding"], "fixed")  # never inferred follow
            self.assertTrue(m["fallback"]["requiresChoice"])
            self.assertIsNotNone(m["fallback"]["legacyLinkage"])
            self.assertTrue(m["fallback"]["legacyLinkage"]["sameLocatorAsSystem"])
            self.assertTrue(m["fallback"]["legacyLinkage"]["notInferredFollow"])

            pv0 = env.call_roles("roles.migration.preview", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
            self.assertEqual(pv0["migrationState"], "needs_review")
            self.assertIn("def|fallback|both", pv0["confirmBlockers"])
            row_fb = [r for r in pv0["rows"] if r["slot"] == "def|fallback|both"][0]
            self.assertTrue(row_fb["legacyLinkage"])
            self.assertIsNone(row_fb["proposedRelation"])
            self.assertTrue(row_fb["requiresChoice"])

            # Explicit user choice (fixed OR follow) clears blocker cleanly.
            for choice in (
                {"binding": "fixed", "locator": 2, "identity": "u2"},
                {"binding": "follow", "locator": None, "identity": None},
            ):
                pv1 = env.call_roles("roles.migration.preview", {**base, "selections": {"def|fallback|both": choice}},
                                     shell=self.shell_kind, kv_file=True)["out"]["data"]
                self.assertEqual(pv1["migrationState"], "ready_to_confirm", pv1["confirmBlockers"])
                self.assertEqual(pv1["confirmBlockers"], [])

    # 19. AC 2 node defaults + singleNodePreference.requiresReselect + AC 9 explicit FOLLOW 2x roundtrip + put_if guard.
    def test_19_ac2_defaults_ac9_follow_roundtrip_and_put_if_guard(self) -> None:
        # Pure jq node_new_defaults & node_edit_defaults checks.
        for expr, expected_mode, expected_reselect in [
            ('node_new_defaults(4)', "2", False),
            ('node_edit_defaults({"mode":"3"}; "7")', "3", False),
            ('node_edit_defaults({"mode":"7"}; "7")', None, True),
            ('node_edit_defaults({"mode":""}; "5")', None, True),
            ('node_edit_defaults({}; "2")', None, True),
        ]:
            proc = subprocess.run(
                ["sh", "-c", '. "$1" && fss4_roles_pure "$2"', "sh", to_posix(ROLES_SH), expr],
                input="{}", capture_output=True, text=True,
                env=dict(os.environ, FSS4_JQ_BIN=self.jq_bin, FSS4_COMMON_SH=to_posix(SCRIPTS / "ss_fss4_common.sh"),
                         FSS4_SNAPSHOT_SH=to_posix(SNAPSHOT_SH), FSS4_REFS_SH=to_posix(REFS_SH)),
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["mode"], expected_mode, (expr, out))
            self.assertEqual(out["requiresReselect"], expected_reselect, (expr, out))
            self.assertTrue(out["globalFillForbidden"])

        # AC 9: Explicit FOLLOW fallback 2x round-trips (7 -> 2 -> 7 -> 2 -> 7 -> 5 -> 7 -> 5 -> 7) on both schemas,
        # AND put_if guard: unselected fallback keys are NEVER overwritten when only planMode is selected.
        for schema in (1, 2):
            nodes = [node_doc(2, "u2", 4, mode="7"), node_doc(8, "u8", 0, mode="5", extra={"ss_obfs": "0"}), node_doc(41, "u41", 8, mode="1")]
            kv_polluted = build_kv(schema, nodes, default_rules(), {
                "ss_basic_mode": "7",
                "ss_basic_shunt_default_node": "FOLLOW",
                "ss_basic_shunt_default_node_identity": "",
                "ss_basic_shunt_default_dialer_node": "NONE",
                "ss_basic_shunt_default_dialer_node_identity": "",
                "fss4_saved_revision": "12",
            })
            if schema == 2:
                kv_polluted["fss_node_current"] = "2"
                kv_polluted["fss_node_current_identity"] = "u2"
                kv_polluted["fss_node_failover_backup"] = ""
            else:
                kv_polluted["ssconf_basic_node"] = "2"
                kv_polluted["fss_node_current_identity"] = "u2"
                kv_polluted["ss_failover_s4_3"] = ""
            env_p = self.make_env(schema, kv_polluted)
            base = {"schema": schema, "edition": "full", "view": "saved", "snapshotId": "R19", "epoch": EPOCH}
            m_p = env_p.call_roles("roles.read", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
            self.assertTrue(m_p["singleNodePreference"]["requiresReselect"])
            self.assertEqual(m_p["singleNodePreference"]["reselectReason"], "shunt_mode_7")
            self.assertIsNone(m_p["singleNodePreference"]["mode"])

            # Fix node 2 mode to "3" for clean 2x FOLLOW roundtrips.
            nodes_ok = [node_doc(2, "u2", 4, mode="3"), node_doc(8, "u8", 0, mode="5", extra={"ss_obfs": "0"}), node_doc(41, "u41", 8, mode="1")]
            kv0 = build_kv(schema, nodes_ok, default_rules(), {
                "ss_basic_mode": "7", "ss_basic_shunt_ingress_mode": "2",
                "ss_basic_shunt_default_node": "FOLLOW", "ss_basic_shunt_default_node_identity": "",
                "ss_basic_shunt_default_dialer_node": "NONE", "ss_basic_shunt_default_dialer_node_identity": "",
                "fss4_saved_revision": "12",
            })
            if schema == 2:
                kv0["fss_node_current"] = "2"
                kv0["fss_node_current_identity"] = "u2"
                kv0["fss_node_failover_backup"] = "8"
                kv0["fss_node_failover_identity"] = "u8"
            else:
                kv0["ssconf_basic_node"] = "2"
                kv0["fss_node_current_identity"] = "u2"
                kv0["ss_failover_s4_3"] = "8"
                kv0["fss_failover_node_identity"] = "u8"
            env = self.make_env(schema, kv0, meta={"uidMap": make_uid_map(nodes_ok), "roleBindings": {"def|fallback|both": {"binding": "follow", "uid": None}}})
            cur_kv = copy.deepcopy(kv0)
            for idx, pm in enumerate(["2", "7", "2", "7", "5", "7", "5", "7"]):
                kv_f = env.tmp / f"follow_rt_{schema}_{idx}.json"
                kv_f.write_text(json.dumps(cur_kv, ensure_ascii=False), encoding="utf-8")
                sel = {"planMode": {"mode": pm}}
                pv = env.call_roles("roles.migration.preview", {**base, "selections": sel},
                                    shell=self.shell_kind, kv_file=True, extra_env={"FSS4_KV_FILE": to_posix(kv_f)})["out"]["data"]
                self.assertEqual(pv["migrationState"], "ready_to_confirm", pv["confirmBlockers"])
                step_d = env.make_install_dir(f"inst_frt_{schema}_{idx}", cur_kv)
                self.assertTrue(env.install_call(step_d, env.install_req(f"FRT{idx}", schema=schema))["out"]["data"]["ok"])
                cf = env.call_roles("roles.migration.confirm",
                                    {**base, "selections": sel, "confirmed": True, "planDigest": pv["planDigest"], "recoveryJobId": f"FRT{idx}"},
                                    shell=self.shell_kind, extra_env={"FSS4_KV_FILE": to_posix(kv_f), "FSS4_INSTALL_DIR": to_posix(step_d)})["out"]["data"]
                kp = cf["payload"]["kvPatch"]
                # Only ss_basic_mode may change when only planMode was selected (put_if guard!).
                self.assertEqual(set(kp.keys()), {"ss_basic_mode"} if cur_kv["ss_basic_mode"] != pm else set(), kp)
                cur_kv = {**cur_kv, **kp}
                self.assertEqual(cur_kv["ss_basic_shunt_default_node"], "FOLLOW")
                self.assertEqual(cur_kv["ss_basic_shunt_default_dialer_node"], "NONE")
            self.assertEqual(cur_kv, kv0)

            # Direct fallback with leftover raw dialer: selecting ONLY planMode must NOT overwrite fallback or dialer keys!
            kv_dir = copy.deepcopy(kv0)
            kv_dir["ss_basic_shunt_default_node"] = "DIRECT"
            kv_dir["ss_basic_shunt_default_dialer_node"] = "41"
            kv_dir["ss_basic_shunt_default_dialer_node_identity"] = "u41"
            env_dir = self.make_env(schema, kv_dir, meta={"uidMap": make_uid_map(nodes_ok), "roleBindings": {}})
            kv_df = env_dir.tmp / f"dir_putif_{schema}.json"
            kv_df.write_text(json.dumps(kv_dir, ensure_ascii=False), encoding="utf-8")
            pv_d = env_dir.call_roles("roles.migration.preview", {**base, "selections": {"planMode": {"mode": "2"}}},
                                      shell=self.shell_kind, kv_file=True, extra_env={"FSS4_KV_FILE": to_posix(kv_df)})["out"]["data"]
            self.assertEqual(pv_d["migrationState"], "ready_to_confirm", pv_d["confirmBlockers"])
            d_dir = env_dir.make_install_dir(f"inst_dir_putif_{schema}", kv_dir)
            self.assertTrue(env_dir.install_call(d_dir, env_dir.install_req("DRP1", schema=schema))["out"]["data"]["ok"])
            cf_d = env_dir.call_roles("roles.migration.confirm",
                                      {**base, "selections": {"planMode": {"mode": "2"}}, "confirmed": True, "planDigest": pv_d["planDigest"], "recoveryJobId": "DRP1"},
                                      shell=self.shell_kind, extra_env={"FSS4_KV_FILE": to_posix(kv_df), "FSS4_INSTALL_DIR": to_posix(d_dir)})["out"]["data"]
            self.assertEqual(cf_d["payload"]["changedFields"], ["ss_basic_mode"])

    # 20. AC 10 Full -> Lite -> Full: original dialers preserved/compared, rolesInModel populated on Lite, alternatives exclude SSR & SS+tls.
    def test_20_full_lite_full_original_dialers_rolesInModel_and_alternatives(self) -> None:
        nodes_full = [
            node_doc(2, "u2", 0, mode="3", extra={"ss_obfs": "0"}),      # SS non-tls -> shunt ok
            node_doc(3, "u3", 0, mode="2", extra={"ss_obfs": "tls"}),    # SS+tls -> NOT shunt alternative!
            node_doc(5, "u5", 1, mode="2"),                              # SSR -> NOT shunt alternative!
            node_doc(8, "u8", 4, mode="5"),                              # VLESS -> shunt ok
            node_doc(41, "u41", 8, mode="2"),                            # Hy2 -> shunt ok
            node_doc(6, "u6", 6, mode="2", dialer="8", dialer_ident="u8"),  # Full-only with node-level _dialer_proxy
            node_doc(7, "u7", 7, mode="2"),                              # Full-only without dialer (for active test)
        ]
        um = make_uid_map(nodes_full)

        # A) Active type 7 -> alternatives exclude SSR(5) & SS+tls(3), include only 2/8/41 (both with and without candidate uidMap).
        rules_act = [{"id": "r7", "enabled": 1, "target_node_id": "7", "target_node_identity": "u7", "ipv6_mode": "inherit"}]
        kv_act = build_kv(2, nodes_full, rules_act, {
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2",
            "fss_node_failover_backup": "", "ss_basic_anytls_udp": "1",
        })
        for use_meta in (True, False):
            # When use_meta=False, candidate alternative nodes (2, 3, 5, 8, 41) have no uidMap entry (uid=None);
            # alternatives must NOT drop them and must fall back cleanly to loc:<n> while still excluding SSR & SS+tls.
            um_case = um if use_meta else [e for e in um if e["locator"] == 7]
            env_a = self.make_env(2, kv_act, meta={"uidMap": um_case, "roleBindings": {}})
            sim_a = self.write_loaded_sim(env_a, kv_act)
            ed_a = env_a.call_roles("roles.edition", {
                "schema": 2, "edition": "full", "view": "saved", "snapshotId": "R20", "epoch": EPOCH, "nextEdition": "lite",
            }, shell=self.shell_kind, extra_env={"FSS4_REFS_SIM_FILE": to_posix(sim_a)})["out"]["data"]
            self.assertEqual(ed_a["code"], "ACTIVE_UNSUPPORTED")
            alts = ed_a["activeUnsupported"][0]["alternatives"]
            if use_meta:
                self.assertEqual(alts, ["A:u2", "A:u41", "A:u8"])
            else:
                self.assertEqual(alts, ["loc:2", "loc:41", "loc:8"])

        # Also verify pure edition_summary works with zero uidMap entries on ALL nodes (including node 7 itself).
        env_nu = self.make_env(2, kv_act, meta=None)
        m_nu = env_nu.call_roles("roles.read", {
            "schema": 2, "edition": "full", "view": "saved", "snapshotId": "R20", "epoch": EPOCH,
        }, shell=self.shell_kind, kv_file=True)["out"]["data"]
        rp_nu = {"allowed": False, "requiresConfirm": True, "issues": [],
                 "impacts": [{"view": "saved", "owner": "r7", "role": "service", "family": "4",
                              "path": ["loc:7"], "status": "blocked", "reason": "ACTIVE_UNSUPPORTED"}]}
        proc_nu = subprocess.run(
            ["sh", "-c", '. "$1" && fss4_roles_pure "edition_summary"', "sh", to_posix(ROLES_SH)],
            input=json.dumps({"model": m_nu, "refsPlan": rp_nu, "nextEdition": "lite", "quarantineIndex": []}),
            capture_output=True, text=True,
            env=dict(os.environ, FSS4_JQ_BIN=self.jq_bin, FSS4_COMMON_SH=to_posix(SCRIPTS / "ss_fss4_common.sh"),
                     FSS4_SNAPSHOT_SH=to_posix(SNAPSHOT_SH), FSS4_REFS_SH=to_posix(REFS_SH)),
            timeout=30,
        )
        self.assertEqual(proc_nu.returncode, 0, proc_nu.stderr)
        ed_nu = json.loads(proc_nu.stdout)
        self.assertEqual(ed_nu["code"], "ACTIVE_UNSUPPORTED")
        self.assertEqual(ed_nu["activeUnsupported"][0]["alternatives"], ["loc:2", "loc:41", "loc:8"])

        # B) Paused rule r6 referencing node 6 with branch dialer 41 + node-level _dialer_proxy 8 -> Full -> Lite -> Full.
        nodes_b = [n for n in nodes_full if n["type"] != "7"]
        um_b = make_uid_map(nodes_b)
        rules_paused = [{
            "id": "r6", "enabled": 0, "target_node_id": "6", "target_node_identity": "u6",
            "dialer_node_id": "41", "dialer_node_identity": "u41", "ipv6_mode": "inherit",
        }]
        kv_p = build_kv(2, nodes_b, rules_paused, {
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2",
            "fss_node_failover_backup": "", "ss_basic_anytls_udp": "1",
        })
        env_p = self.make_env(2, kv_p, meta={"uidMap": um_b, "roleBindings": {}})
        sim_p = self.write_loaded_sim(env_p, kv_p)
        ed_lite = env_p.call_roles("roles.edition", {
            "schema": 2, "edition": "full", "view": "saved", "snapshotId": "R20", "epoch": EPOCH, "nextEdition": "lite",
        }, shell=self.shell_kind, extra_env={"FSS4_REFS_SIM_FILE": to_posix(sim_p)})["out"]["data"]
        self.assertTrue(ed_lite["allowed"], ed_lite)
        self.assertEqual(len(ed_lite["quarantine"]), 1)
        q6 = ed_lite["quarantine"][0]
        self.assertEqual(q6["dialerProxy"], "8")
        self.assertEqual(q6["dialerProxyIdentity"], "u8")
        self.assertEqual(q6["originalDialers"]["nodeDialer"]["locator"], 8)
        self.assertEqual(q6["originalDialers"]["nodeDialer"]["identity"], "u8")
        self.assertTrue(any(rd["slot"] == "r6|service|4" and rd["locator"] == 41 for rd in q6["originalDialers"]["roleDialers"]))
        self.assertTrue(any(r["slot"] == "r6|service|4" for r in q6["roles"]))

        # Restore on Lite (where node 6 is absent/dangling so uid in roleDetails is None): rolesInModel MUST still list r6!
        lite_nodes = [n for n in nodes_b if n["type"] != "6"]
        kv_lite = build_kv(2, lite_nodes, rules_paused, {
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_node_identity": "u2",
            "fss_node_failover_backup": "", "ss_basic_anytls_udp": "1",
        })
        env_r = self.make_env(2, kv_lite, meta={"uidMap": make_uid_map(lite_nodes), "roleBindings": {}})
        sim_r = self.write_loaded_sim(env_r, kv_lite)
        ed_full = env_r.call_roles("roles.edition", {
            "schema": 2, "edition": "lite", "view": "saved", "snapshotId": "R20", "epoch": EPOCH,
            "nextEdition": "full", "quarantineIndex": ed_lite["quarantine"],
        }, shell=self.shell_kind, extra_env={"FSS4_REFS_SIM_FILE": to_posix(sim_r)})["out"]["data"]
        self.assertTrue(ed_full["allowed"], ed_full)
        rest6 = ed_full["restore"][0]
        self.assertEqual(rest6["status"], "restored")
        self.assertEqual(rest6["dialerProxy"], "8")
        self.assertEqual(rest6["dialerProxyIdentity"], "u8")
        self.assertTrue(any(r["slot"] == "r6|service|4" for r in rest6["rolesInModel"]), rest6["rolesInModel"])
        self.assertTrue(rest6["dialerRecovery"]["allMatched"])
        self.assertEqual(rest6["dialerRecovery"]["nodeDialer"]["status"], "available")
        self.assertTrue(rest6["comparison"]["dialerMatch"])
        self.assertEqual(rest6["comparison"]["roleCount"], 1)

    # 21. #88 DIRECT_NO_ACTIVE_RULE accuracy, #89 capability/cycle handoffs, and impactScope (indirect IPv6, sys|ipv6|6, WebRTC active vs inactive).
    def test_21_direct_fallback_capability_cycle_and_impact_scope(self) -> None:
        base_nodes = [
            node_doc(2, "u2", 4, mode="3"),
            node_doc(3, "u3", 0, mode="2", extra={"ss_obfs": "tls"}),  # SS+tls incompatible
            node_doc(5, "u5", 1, mode="2"),                            # SSR incompatible
            node_doc(6, "u6", 6, mode="2"),                            # Naive incompatible for shunt
            node_doc(8, "u8", 4, mode="5"),
            node_doc(41, "u41", 8, mode="2", dialer="42", dialer_ident="u42"),
            node_doc(42, "u42", 4, mode="2", dialer="41", dialer_ident="u41"),  # 2-hop cycle 41 <-> 42
        ]
        base = {"schema": 2, "edition": "full", "view": "saved", "snapshotId": "R21", "epoch": EPOCH}

        # Case A: All enabled rules broken/incompatible/cyclic -> activeRuleCount == 0 -> DIRECT_NO_ACTIVE_RULE (#88) + #89 on rules.
        bad_rules = [
            {"id": "bad_id", "enabled": 1, "target_node_id": "8", "target_node_identity": "wrong_u8", "ipv6_mode": "inherit"},
            {"id": "ssr_r", "enabled": 1, "target_node_id": "5", "target_node_identity": "u5", "ipv6_mode": "inherit"},
            {"id": "tls_r", "enabled": 1, "target_node_id": "3", "target_node_identity": "u3", "ipv6_mode": "inherit"},
            {"id": "full6_r", "enabled": 1, "target_node_id": "6", "target_node_identity": "u6", "ipv6_mode": "inherit"},
            {"id": "self_loop", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8", "dialer_node_id": "8", "dialer_node_identity": "u8", "ipv6_mode": "inherit"},
            {"id": "two_hop", "enabled": 1, "target_node_id": "41", "target_node_identity": "u41", "dialer_node_id": "", "ipv6_mode": "inherit"},
            {"id": "bad_front_cap", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8", "dialer_node_id": "5", "dialer_node_identity": "u5", "ipv6_mode": "inherit"},
        ]
        kv_bad = build_kv(2, base_nodes, bad_rules, {
            "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
            "ss_basic_shunt_default_node": "DIRECT", "ss_basic_shunt_default_node_identity": "",
            "fss_node_failover_backup": "",
        })
        env_bad = self.make_env(2, kv_bad)
        d_bad = env_bad.call_roles("roles.read", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
        self.assertEqual(d_bad["activeRuleCount"], 0)
        self.assertEqual(d_bad["fallback"]["code"], "DIRECT_NO_ACTIVE_RULE")
        self.assertEqual(d_bad["fallback"]["repairIssue"], "#88")
        for rname in ("ssr_r", "tls_r", "full6_r"):
            rd = d_bad["roleDetails"][f"{rname}|service|4"]
            self.assertEqual(rd["state"], "incompatible", rname)
            self.assertEqual(rd["targetCode"], "INCOMPATIBLE_PROTOCOL", rname)
            self.assertEqual(rd["repairIssue"], "#89", rname)
        self.assertEqual(d_bad["roleDetails"]["self_loop|service|4"]["front"]["state"], "cycle")
        self.assertEqual(d_bad["roleDetails"]["self_loop|service|4"]["front"]["code"], "CHAIN_CYCLE")
        self.assertEqual(d_bad["roleDetails"]["self_loop|service|4"]["repairIssue"], "#89")
        self.assertEqual(d_bad["roleDetails"]["two_hop|service|4"]["front"]["state"], "cycle")
        self.assertEqual(d_bad["roleDetails"]["bad_front_cap|service|4"]["front"]["state"], "incompatible")
        self.assertEqual(d_bad["roleDetails"]["bad_front_cap|service|4"]["repairIssue"], "#89")

        # Case B: Valid FOLLOW rule counts toward activeRuleCount -> DIRECT fallback allowed; impactScope includes indirect IPv6 + sys|ipv6|6 + WebRTC active/inactive split.
        follow_rules = [
            {"id": "f_rule", "enabled": 1, "target_node_id": "FOLLOW", "target_node_identity": "", "ipv6_mode": "inherit"},
            {"id": "fixed_r", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8", "ipv6_mode": "inherit"},
        ]
        for rtc_active in (False, True):
            kv_ok = build_kv(2, base_nodes, follow_rules, {
                "ss_basic_mode": "7", "fss_node_current": "2", "fss_node_current_identity": "u2",
                "ss_basic_shunt_default_node": "DIRECT", "ss_basic_shunt_default_node_identity": "",
                "fss_node_failover_backup": "",
                "ss_basic_proxy_ipv6": "1", "ss_basic_proxy_ipv6_node": "",
                "ss_basic_block_webrtc": "1" if rtc_active else "0",
                "ss_basic_block_webrtc_action": "proxy" if rtc_active else "reject",
                "ss_basic_block_webrtc_node": "",
            })
            # Also verify FOLLOW-only (remove fixed_r) yields activeRuleCount == 1!
            if not rtc_active:
                kv_ok["ss_basic_shunt_rules"] = b64e([follow_rules[0]])
            env_ok = self.make_env(2, kv_ok)
            d_ok = env_ok.call_roles("roles.read", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
            self.assertEqual(d_ok["activeRuleCount"], 1 if not rtc_active else 2)
            self.assertNotEqual(d_ok["fallback"]["code"], "DIRECT_NO_ACTIVE_RULE")
            pv_ok = env_ok.call_roles("roles.migration.preview", base, shell=self.shell_kind, kv_file=True)["out"]["data"]
            sys_row = [r for r in pv_ok["rows"] if r["slot"] == "sys|system|both"][0]
            self.assertIn("f_rule|service|4", sys_row["impactScope"])
            self.assertIn("f_rule|service|6", sys_row["impactScope"])  # indirect inherit viaFollow!
            self.assertIn("sys|ipv6|6", sys_row["impactScope"])        # global IPv6 enabled + empty node -> follow!
            if rtc_active:
                self.assertIn("rtc|webrtc|4", sys_row["impactScope"])
                self.assertNotIn("rtc|webrtc|4", sys_row["inactiveImpactScope"])
            else:
                self.assertNotIn("rtc|webrtc|4", sys_row["impactScope"])
                self.assertIn("rtc|webrtc|4", sys_row["inactiveImpactScope"])

    # 22. roles.compat FOLLOW inside ss_basic_shunt_rules, roles.install lock on both run & rollback, expanded redaction.
    def test_22_compat_rules_follow_install_locking_and_redaction(self) -> None:
        # A) roles.compat detects & strips FOLLOW in ss_basic_shunt_rules (both v4 target and v6 node).
        kv = rich_kv(2)
        rules_f = [
            {"id": "rf4", "enabled": 1, "target_node_id": "FOLLOW", "target_node_identity": "", "ipv6_mode": "inherit"},
            {"id": "rf6", "enabled": 1, "target_node_id": "8", "target_node_identity": "u8", "ipv6_mode": "node", "ipv6_node_id": "FOLLOW", "ipv6_node_identity": ""},
        ]
        kv["ss_basic_shunt_rules"] = b64e(rules_f)
        env = self.make_env(2, kv)
        d = env.make_install_dir("inst_compat_rules", kv)
        self.assertTrue(env.install_call(d, env.install_req("CRF1"))["out"]["data"]["ok"])
        blk = env.call_roles("roles.compat", {"jobId": "CRF1", "format": "legacy", "allowLossy": False},
                             shell=self.shell_kind, extra_env={"FSS4_INSTALL_DIR": to_posix(d)})["out"]["data"]
        self.assertFalse(blk["export"])
        self.assertEqual(blk["code"], "LOSSY_CONFIRM_REQUIRED")
        self.assertTrue(any(x["feature"] == "explicitFollowRule" for x in blk["lossList"]), blk["lossList"])
        ok_exp = env.call_roles("roles.compat", {"jobId": "CRF1", "format": "legacy", "allowLossy": True},
                                shell=self.shell_kind, extra_env={"FSS4_INSTALL_DIR": to_posix(d)})["out"]["data"]
        self.assertTrue(ok_exp["export"])
        bdoc = json.loads((d / "downloads" / ok_exp["fileName"]).read_text(encoding="utf-8"))
        out_rules = b64d_json(bdoc["kv"]["ss_basic_shunt_rules"])
        self.assertEqual(out_rules[0]["target_node_id"], "")
        self.assertEqual(out_rules[1]["target_node_id"], "8")
        self.assertEqual(out_rules[1]["ipv6_mode"], "inherit")
        self.assertEqual(out_rules[1]["ipv6_node_id"], "")

        # B) roles.install locks BOTH op=run AND op=rollback (flock path + mkdir stale-PID fallback).
        d_lock = env.make_install_dir("inst_lock_test", kv)
        self.assertTrue(env.install_call(d_lock, env.install_req("LK1"))["out"]["data"]["ok"])
        # Test mkdir fallback with live PID (current test process) -> BUSY on both run and rollback!
        lockd = d_lock / ".install.lock.d"
        lockd.mkdir(mode=0o700)
        (lockd / "pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
        r_busy_run = env.install_call(d_lock, env.install_req("LK2", op="run"), extra_env={"FSS4_FLOCK_BIN": ""})
        self.assert_fault(r_busy_run, "roles.install", "BUSY")
        r_busy_rb = env.install_call(d_lock, env.install_req("LK1", op="rollback"), extra_env={"FSS4_FLOCK_BIN": ""})
        self.assert_fault(r_busy_rb, "roles.install", "BUSY")
        # Stale dead PID in fallback lock is cleaned and rollback succeeds!
        (lockd / "pid").write_text("999999\n", encoding="utf-8")
        r_stale_rb = env.install_call(d_lock, env.install_req("LK1", op="rollback"), extra_env={"FSS4_FLOCK_BIN": ""})["out"]["data"]
        self.assertTrue(r_stale_rb["ok"], r_stale_rb)
        # Test flock path when held by an external process -> BUSY on both run and rollback!
        flock_bin = shutil.which("flock")
        if flock_bin:
            lockf = d_lock / ".install.lock"
            lockf.touch(mode=0o600)
            holder = subprocess.Popen([flock_bin, "-x", str(lockf), "sh", "-c", "echo HELD; sleep 5"],
                                      stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(holder.stdout.readline().strip(), "HELD")
                self.assert_fault(env.install_call(d_lock, env.install_req("LK3", op="run")), "roles.install", "BUSY")
                self.assert_fault(env.install_call(d_lock, env.install_req("LK1", op="rollback")), "roles.install", "BUSY")
            finally:
                holder.terminate()
                holder.wait(timeout=5)
                if holder.stdout is not None:
                    holder.stdout.close()

        # C) Expanded redaction in safe_prim covers _pass, uuid, publickey, shortid, online_links, base64_links, _json, subscribe_profile_payload.
        for bad_val in (
            "naive_pass=xyz", "uuid-1234", "publickey_abc", "shortid=deadbeef",
            "online_links_raw", "base64_links_blob", "xray_json_secret", "subscribe_profile_payload_raw",
        ):
            proc = subprocess.run(
                ["sh", "-c", '. "$1" && fss4_roles_pure "safe_prim(.)"', "sh", to_posix(ROLES_SH)],
                input=json.dumps(bad_val), capture_output=True, text=True,
                env=dict(os.environ, FSS4_JQ_BIN=self.jq_bin, FSS4_COMMON_SH=to_posix(SCRIPTS / "ss_fss4_common.sh"),
                         FSS4_SNAPSHOT_SH=to_posix(SNAPSHOT_SH), FSS4_REFS_SH=to_posix(REFS_SH)),
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout), None, bad_val)


if __name__ == "__main__":
    unittest.main()

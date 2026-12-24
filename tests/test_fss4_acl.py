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
ACL_SH = ROOT / "fancyss/scripts/ss_fss4_acl.sh"
ACL_JS = ROOT / "fancyss/res/fss4-acl.js"
TXN_JS = ROOT / "fancyss/res/fss4-txn.js"

EPOCH = {"bootId": "B1", "wanEpoch": 4, "runEpoch": 7, "savedRevision": 12, "loadedRevision": 12, "resourceDigest": "rules1", "capabilityDigest": "cap1"}
TV_IP = "192.0.2.26"
TV_MAC = "02:00:00:00:00:26"
PHONE_IP = "192.0.2.27"
PHONE_MAC = "02:00:00:00:00:27"
FAULT_KEYS = {"code", "path", "retry", "writes", "requestId", "expected", "observed"}
OUT_KEYS = {
    "acl4", "acl6", "hijack", "ext", "storedRows", "issues", "decisions",
    "allowed", "changed", "reason", "before", "after", "preview", "defaultRow",
    "snapshotId", "schema", "view", "evidence",
}
ITEM_KEYS = {
    "id", "index", "position", "kind", "family", "label", "valid", "applicable",
    "raw", "effective", "source", "reason", "notEnteredReason", "evidence",
}
LIVE_KEYS = [
    "ss_acl_default_mode", "ss_acl_default_mode_format", "ss_acl_default_udp",
    "ss_acl_default_quic", "ss_acl_default_ports", "ss_basic_mode",
    "ss_basic_udpall", "ss_basic_block_quic", "ss_basic_dns_hijack",
]
LIST_PREFIXES = ["ss_acl_"] + LIVE_KEYS


def row(index=1, *, rid=None, match=None, ip=None, mac=None, name=None, mode=None, port=None, udp=None, quic=None) -> dict:
    def s(v):
        return v if v is None or isinstance(v, str) else str(v)
    return {
        "index": index, "id": rid, "match": s(match), "ip": s(ip), "mac": s(mac), "name": s(name),
        "mode": s(mode), "port": s(port), "udp": s(udp), "quic": s(quic),
    }


def defaults(*, mode="", format="", udp="", quic="", ports="", udpAll="", blockQuic="") -> dict:
    return {"mode": str(mode), "format": str(format), "udp": str(udp), "quic": str(quic),
            "ports": str(ports), "udpAll": str(udpAll), "blockQuic": str(blockQuic)}


def probe(pid, *, ip=TV_IP, source6="2001:db8::26", mac=TV_MAC, entry="lan", transport="tcp", port=443,
          domain="video.invalid", address=None, dnsSource="trusted", serviceMatched=None) -> dict:
    return {
        "id": pid, "entry": entry, "source4": ip, "source6": source6, "mac": mac, "transport": transport,
        "port": port, "domain": domain, "address": address, "dnsSource": dnsSource, "serviceMatched": serviceMatched,
    }


def make_data(**kw) -> dict:
    d = {
        "snapshotId": "R12", "epoch": copy.deepcopy(EPOCH), "schema": 2, "view": "saved",
        "kv": {}, "rows": None, "rowOrder": None, "defaults": None, "mainMode": None,
        "capabilities": {"udp": True, "ext": True, "mangle": True}, "entry6": True, "dnsHijack": True,
        "neighbors": {}, "probes": [], "previewTargets": ["tv", "phone"], "draft": None,
    }
    d.update(kw)
    if "rows" in kw and kw["rows"] is not None and "kv" not in kw:
        d["kv"] = None
    if "kv" in kw and kw["kv"] is not None and "rows" not in kw:
        d["rows"] = None
    return d


def make_req(data: dict) -> dict:
    return {"v": 1, "method": "acl.normalize", "kind": "request", "data": data}


def decision(data: dict, pid: str, family: str) -> dict:
    found = [d for d in data["decisions"] if d["probeId"] == pid and d["family"] == family]
    assert len(found) == 1, (pid, family, len(found))
    return found[0]


def row_items(items: list[dict]) -> list[dict]:
    return [x for x in items if x["kind"] == "row"]


def subj_change(data: dict, target: str, scope: str) -> dict:
    subs = [s for s in data["preview"]["subjects"] if s["target"] == target]
    assert len(subs) == 1, (target, len(subs))
    chs = [c for c in subs[0]["changes"] if c["scope"] == scope]
    assert len(chs) == 1, (scope, len(chs))
    return chs[0]


def json_diff(a, b, path="$"):
    if type(a) is not type(b):
        return f"{path}: {a!r} != {b!r}"
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                return f"{path}.{k} presence {k in a}/{k in b}"
            d = json_diff(a[k], b[k], f"{path}.{k}")
            if d:
                return d
        return ""
    if isinstance(a, list):
        if len(a) != len(b):
            return f"{path} len {len(a)} != {len(b)}"
        for i, (x, y) in enumerate(zip(a, b)):
            d = json_diff(x, y, f"{path}[{i}]")
            if d:
                return d
        return ""
    return "" if a == b else f"{path}: {a!r} != {b!r}"


def tree_snapshot(root: Path, exclude_top: set[str] | None = None) -> dict:
    out = {}
    exclude_top = exclude_top or set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if Path(dirpath) == root and exclude_top:
            dirnames[:] = [d for d in dirnames if d not in exclude_top]
        for name in sorted(list(dirnames) + list(filenames)):
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            mode = p.stat(follow_symlinks=False).st_mode & 0o777
            if p.is_symlink():
                out[rel] = ("link", os.readlink(p), mode)
            elif p.is_dir():
                out[rel] = ("dir", "", mode)
            elif p.is_file():
                out[rel] = ("file", p.read_bytes(), mode)
            else:
                out[rel] = ("other", "", mode)
    return out


def tree_diff(before: dict, after: dict) -> dict:
    bkeys, akeys = set(before), set(after)
    return {
        "added": sorted(akeys - bkeys),
        "removed": sorted(bkeys - akeys),
        "modified": sorted(k for k in (akeys & bkeys) if before[k] != after[k]),
    }


def assert_evidence_only(tree) -> None:
    if isinstance(tree, dict):
        for k, v in tree.items():
            if k == "evidence":
                assert v in ("predicted", "unknown"), v
            assert_evidence_only(v)
    elif isinstance(tree, list):
        for v in tree:
            assert_evidence_only(v)


class FastDbus:
    def __init__(self, root: Path, db: dict[str, str]):
        self.root = root
        self.bin_dir = root / "bin"
        self.qdir = root / "q"
        self.bin_dir.mkdir(parents=True)
        self.qdir.mkdir()
        self.ops_path = root / "dbus_ops.log"
        self.ops_path.write_text("", encoding="utf-8")
        self.spy_path = root / "spies.log"
        self.spy_path.write_text("", encoding="utf-8")
        self.db = dict(db)
        self._write_lists()
        self._install()

    def _write_lists(self) -> None:
        for prefix in LIST_PREFIXES:
            body = "".join(f"{k}={self.db[k]}\n" for k in sorted(self.db) if k.startswith(prefix))
            (self.qdir / f"list_{prefix}.txt").write_text(body, encoding="utf-8")
        for k, v in self.db.items():
            if re.fullmatch(r"[A-Za-z0-9_]+", k):
                (self.qdir / f"get_{k}.txt").write_text(str(v), encoding="utf-8")

    def _install(self) -> None:
        script = (
            "#!/bin/sh\n"
            "printf '%s\\t%s\\n' \"${1:-}\" \"${2:-}\" >> \"$MOCK_DBUS_OPS\"\n"
            "case \"${1:-}\" in\n"
            "  list)\n"
            "    n=0\n"
            "    [ -f \"$MOCK_QDIR/count\" ] && n=$(cat \"$MOCK_QDIR/count\")\n"
            "    n=$((n + 1))\n"
            "    printf '%s\\n' \"$n\" > \"$MOCK_QDIR/count\"\n"
            "    if [ -f \"$MOCK_QDIR/hooks/$n.sh\" ]; then . \"$MOCK_QDIR/hooks/$n.sh\"; fi\n"
            "    f=\"$MOCK_QDIR/list_${2:-}.txt\"\n"
            "    [ -f \"$f\" ] && cat \"$f\"\n"
            "    exit 0\n"
            "    ;;\n"
            "  get)\n"
            "    f=\"$MOCK_QDIR/get_${2:-}.txt\"\n"
            "    [ -f \"$f\" ] && cat \"$f\"\n"
            "    exit 0\n"
            "    ;;\n"
            "  *) exit 9 ;;\n"
            "esac\n"
        )
        p = self.bin_dir / "dbus"
        p.write_text(script, encoding="utf-8")
        p.chmod(0o755)
        for name in ("service", "crontab", "cru", "rc_service", "systemctl", "iptables", "ip6tables", "arp", "ip",
                     "node-tool", "sub-tool", "dummy_script.sh", "ssconfig.sh"):
            sp = self.bin_dir / name
            sp.write_text(f'#!/bin/sh\nprintf \'%s %s\\n\' "{name}" "$*" >> "$MOCK_SPY_LOG"\nexit 0\n', encoding="utf-8")
            sp.chmod(0o755)

    def ops(self) -> list[tuple[str, str]]:
        out = []
        for line in self.ops_path.read_text(encoding="utf-8").splitlines():
            if line:
                parts = line.split("\t", 1)
                out.append((parts[0], parts[1] if len(parts) > 1 else ""))
        return out


class Fss4AclTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("fss4 ACL shell entry requires POSIX/Linux")
        cls.jq = os.environ.get("FSS4_TEST_JQ") or shutil.which("jq")
        cls.node = os.environ.get("FSS4_TEST_NODE") or shutil.which("node")
        cls.dash = shutil.which("dash")
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX") or shutil.which("busybox") or ""
        if not cls.jq or not cls.node:
            raise unittest.SkipTest("jq and node are required")
        cls.use_applets_env = os.environ.get("FSS4_BUSYBOX_APPLETS") == "1"
        cls._tmp_cls = tempfile.TemporaryDirectory(prefix="fss4_acl_cls_")
        cls.applet_bin = Path(cls._tmp_cls.name) / "applets"
        cls.applet_bin.mkdir()
        if cls.busybox and not Path(cls.busybox).exists():
            raise unittest.SkipTest(f"busybox missing: {cls.busybox}")
        if cls.use_applets_env and not cls.busybox:
            raise RuntimeError("FSS4_BUSYBOX_APPLETS=1 requires busybox")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp_cls.cleanup()

    def applet_dir_for(self, tp: Path) -> Path:
        app = tp / "applets"
        app.mkdir(exist_ok=True)
        for name in ("cat", "mkdir", "rm", "chmod", "mktemp"):
            link = app / name
            if not link.exists():
                link.symlink_to(self.busybox)
        return app

    def run_acl(self, data=None, *, raw: str | None = None, shell_kind: str | None = None,
                cli_args=None, sourced=False, db_for_live=None, hooks=None, check_clean=True,
                extra_env=None, prepare=None) -> dict:
        kind = shell_kind or ("applets" if self.use_applets_env else "default")
        with tempfile.TemporaryDirectory(prefix="fss4_acl_t_") as tmp:
            tp = Path(tmp)
            watched = tp / "watched"
            watched.mkdir()
            fd = FastDbus(tp / "harness", db_for_live or {})
            for sub in ("cache", "logs", "cron", "run"):
                (watched / sub).mkdir()
            (watched / "cache/sentinel").write_text("CACHE0", encoding="utf-8")
            (watched / "logs/sentinel.log").write_text("LOG0", encoding="utf-8")
            (watched / "metadata.json").write_text('{"revision":12}', encoding="utf-8")
            scratch = watched / "scratch"
            scratch.mkdir()
            if prepare is not None:
                prepare(watched, tp)
            before = self._watched_snapshot(tp, fd)

            env = os.environ.copy()
            app = None
            path_parts = [str(fd.bin_dir)]
            if kind == "applets":
                if not self.busybox:
                    self.skipTest("busybox required")
                app = self.applet_dir_for(tp)
                path_parts.append(str(app))
            env["PATH"] = ":".join(path_parts) + ":" + env.get("PATH", "")
            env["LC_ALL"] = "C"
            env["TMPDIR"] = str(scratch)
            env["MOCK_DBUS_OPS"] = str(fd.ops_path)
            env["MOCK_QDIR"] = str(fd.qdir)
            env["MOCK_SPY_LOG"] = str(fd.spy_path)
            env["FSS4_JQ_BIN"] = self.jq
            env.pop("FSS4_ACL_MODEL_OUT", None)
            env.pop("FSS4_TEST_MODE", None)
            if extra_env:
                for k, v in extra_env.items():
                    env[k] = str(v).format(scratch=str(scratch), watched=str(watched)) if isinstance(v, str) else str(v)
            if hooks:
                hdir = fd.qdir / "hooks"
                hdir.mkdir(exist_ok=True)
                for n, body in hooks.items():
                    (hdir / f"{n}.sh").write_text(body + "\n", encoding="utf-8")

            script = str(ACL_SH)
            if kind == "busybox" or kind == "applets":
                prefix = [self.busybox, "ash"]
            elif kind == "dash":
                self.assertIsNotNone(self.dash, "dash required")
                prefix = [self.dash]
            else:
                prefix = ["sh"]

            if sourced:
                cmd = prefix + ["-c", '. "$1"; fss4_acl_normalize', "sh", script]
            else:
                cmd = prefix + [script] + (["acl.normalize"] if cli_args is None else cli_args)
            payload = raw if raw is not None else json.dumps(make_req(data), ensure_ascii=False)
            proc = subprocess.run(cmd, input=payload.encode("utf-8"), capture_output=True, env=env, timeout=90, cwd=str(tp))
            raw_out = proc.stdout.decode("utf-8", "replace")
            after = self._watched_snapshot(tp, fd)
            ops = fd.ops()
            spies = fd.spy_path.read_text(encoding="utf-8")
            tdiff = tree_diff(before["tree"], after["tree"])

            if check_clean:
                self.assertEqual(proc.returncode, 0, f"rc={proc.returncode} stderr={proc.stderr.decode()} stdout={raw_out[:300]}")
                self.assertEqual(proc.stderr, b"", proc.stderr.decode("utf-8", "replace")[:1000])
                self.assertTrue(raw_out.strip(), "empty stdout")
                self.assertEqual(spies, "", f"forbidden command invoked: {spies}")
                self.assertTrue(all(op == "list" for op, _ in ops), f"non-list dbus op: {ops}")
                self.assertEqual(tdiff, {"added": [], "removed": [], "modified": []}, f"business directory tree changed: {tdiff}")
                self.assertEqual(after["tree"], before["tree"])
                if not hooks:
                    self.assertEqual(after["q_files"], before["q_files"], "mock dbus list fixtures changed")
            return {
                "out": json.loads(raw_out) if raw_out.strip() else None, "raw": raw_out, "ops": ops, "spies": spies,
                "stderr": proc.stderr.decode("utf-8", "replace"), "rc": proc.returncode,
                "tree_before": before["tree"], "tree_after": after["tree"], "tree_diff": tdiff,
            }

    @staticmethod
    def _watched_snapshot(tp: Path, fd: FastDbus) -> dict:
        return {
            "tree": tree_snapshot(tp, {"harness", "applets"}),
            "q_files": {p.name: p.read_bytes() for p in fd.qdir.glob("list_*.txt")},
        }

    def assert_envelope(self, out: dict, kind: str = "response") -> dict:
        self.assertIsInstance(out, dict)
        self.assertEqual(set(out.keys()), {"v", "method", "kind", "data"})
        self.assertEqual(out["v"], 1)
        self.assertEqual(out["method"], "acl.normalize")
        self.assertEqual(out["kind"], kind, json.dumps(out)[:1000])
        return out["data"]

    def assert_shape(self, data: dict) -> None:
        self.assertEqual(set(data.keys()), OUT_KEYS, set(data.keys()) ^ OUT_KEYS)
        self.assertEqual(data["evidence"], "predicted")
        self.assertIs(type(data["storedRows"]), int)
        self.assertIs(type(data["allowed"]), bool)
        self.assertIs(type(data["changed"]), bool)
        self.assertIs(type(data["preview"]["writes"]), int)
        self.assertEqual(data["preview"]["writes"], 0)
        self.assertFalse(data["preview"]["applied"])
        self.assertTrue(data["preview"]["hypotheticalOnly"])
        self.assertIs(type(data["preview"]["draftChanged"]), bool)
        self.assertIs(type(data["preview"]["scopeGateApplicable"]), bool)
        sub_changed = any(c["changed"] for s in data["preview"]["subjects"] for c in s["changes"])
        self.assertEqual(data["changed"], sub_changed)
        for arr in ("acl4", "acl6"):
            ids = [x["id"] for x in row_items(data[arr])]
            self.assertEqual(len(ids), len(set(ids)), f"duplicate row id in {arr}")
        cand_ids = [r["id"] for r in data["preview"]["candidateRows"]]
        self.assertEqual(len(cand_ids), len(set(cand_ids)), "duplicate candidate id")
        self.assertEqual(data["acl4"], data["before"]["acl4"])
        self.assertEqual(data["acl6"], data["before"]["acl6"])
        self.assertEqual(data["decisions"], data["before"]["decisions"])
        self.assertEqual(len(data["acl4"]), data["storedRows"] + 1)
        self.assertEqual(len(data["acl6"]), data["storedRows"] + 1)
        self.assertEqual(len(data["hijack"]), data["storedRows"] + 1)
        self.assertEqual(len(data["ext"]), data["storedRows"] + 1)
        for arr in ("acl4", "acl6", "hijack", "ext"):
            for it in data[arr]:
                self.assertEqual(set(it.keys()), ITEM_KEYS)
                self.assertIn("raw", it)
                self.assertIn("effective", it)
                self.assertIsInstance(it["source"], str)
                self.assertIn("notEnteredReason", it)
                self.assertIn(it["evidence"], ("predicted", "unknown"))
                if not it["valid"]:
                    self.assertIsNone(it["effective"])
        for iss in data["issues"]:
            self.assertEqual(set(iss.keys()), FAULT_KEYS)
            self.assertEqual(iss["writes"], 0)
            self.assertIsNone(iss["requestId"])
        assert_evidence_only(data)

    def run_js(self, script_body: str, payload):
        js = (
            "const R = require(" + json.dumps(str(ACL_JS)) + ");"
            "const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
            "const out = (function(R, input) {" + script_body + "})(R, input);"
            "process.stdout.write(JSON.stringify(out === undefined ? null : out));"
        )
        p = subprocess.run([self.node, "-e", js], input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                           capture_output=True, timeout=90)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        return json.loads(p.stdout.decode("utf-8"))

    def test_01_s108_01_auto_matching_and_later_mac_completion_no_write(self):
        rows = [
            row(1, match="", ip=TV_IP, mac=TV_MAC, mode=7, port="all"),
            row(2, match="", ip="192.0.2.30", mac="", mode=2, port="80,443"),
            row(3, match="", ip="192.0.2.0/24", mac="02:00:00:00:00:99", mode=1, port="443"),
            row(4, match="", ip="", mac="", mode=2, port="all"),
        ]
        base = make_data(rows=rows, neighbors={}, mainMode=7, probes=[probe("tv")])
        for sk in ("default", "dash", "busybox", "applets"):
            if sk == "dash" and not self.dash:
                continue
            if sk in ("busybox", "applets") and not self.busybox:
                continue
            r = self.run_acl(base, shell_kind=sk)
            self.assertEqual(r["ops"], [])
            d = self.assert_envelope(r["out"])
            self.assert_shape(d)
            self.assertEqual([x["label"] for x in row_items(d["acl4"])], ["mac", "ip", "cidr", "invalid"])
            self.assertEqual([x["label"] for x in row_items(d["acl6"])], ["mac", None, None, None])
            self.assertEqual(d["storedRows"], 4)
            self.assertEqual([i["code"] for i in d["issues"]], ["ACL_INVALID"])
            self.assertEqual(d["acl4"][3]["raw"], {k: rows[3][k] for k in ("match", "ip", "mac", "name", "mode", "port", "udp", "quic")})
            self.assertIsNone(d["acl4"][3]["effective"])
            # auto CIDR ignores stale MAC for matching and exposes IPv4 IP mark, not MAC-only EXT suppression.
            self.assertEqual(d["acl4"][2]["effective"]["match"], "cidr")
            self.assertTrue(d["acl4"][0]["effective"]["sourceRule"].startswith("-m mac --mac-source"))
            self.assertIsNotNone(d["ext"][0]["effective"]["mark"])

        # Missing MAC in auto row resolves from read-only neighbor snapshot only, never mutates raw.
        d2 = dict(base, neighbors={"192.0.2.30": "AA:BB:CC:DD:EE:30"})
        before = copy.deepcopy(d2)
        out2 = self.assert_envelope(self.run_acl(d2)["out"])
        self.assertEqual(d2, before)
        self.assertEqual(out2["acl4"][1]["effective"]["match"], "mac")
        self.assertEqual(out2["acl4"][1]["effective"]["macOrigin"], "neighbor")
        self.assertEqual(out2["acl4"][1]["raw"]["mac"], "")
        self.assertEqual(out2["acl6"][1]["label"], "mac")

    def test_02_s108_02_mac_renew_and_same_mac_multiple_ips(self):
        rows = [
            row(1, rid="macOnly", match="mac", ip="", mac="AA:BB:CC:DD:EE:01", mode=7, port="443"),
            row(2, rid="ipA", match="ip", ip="192.0.2.10", mac="AA:BB:CC:DD:EE:09", mode=0, port="all"),
            row(3, rid="ipB", match="ip", ip="192.0.2.11", mac="", mode=2, port="80,443"),
        ]
        p1 = probe("before", ip="192.0.2.10", source6="2001:db8::10", mac="aa:bb:cc:dd:ee:01")
        p2 = probe("renewed", ip="192.0.2.55", source6="2001:db8::55", mac="AA:BB:CC:DD:EE:01")
        r = self.assert_envelope(self.run_acl(make_data(rows=rows, mainMode=7, neighbors={"192.0.2.10": "11:22:33:44:55:66"}, probes=[p1, p2]))["out"])
        self.assert_shape(r)
        self.assertEqual([r["acl4"][0]["label"], r["acl6"][0]["label"]], ["mac", "mac"])
        self.assertFalse(r["ext"][0]["applicable"])
        self.assertEqual(r["ext"][0]["notEnteredReason"], "EXT_NO_IP_MARK")
        self.assertEqual(decision(r, "before", "4")["aclId"], "macOnly")
        self.assertEqual(decision(r, "renewed", "4")["aclId"], "macOnly")
        self.assertEqual(decision(r, "renewed", "6")["aclId"], "macOnly")
        self.assertEqual(decision(r, "renewed", "6")["dns"]["effective"]["matchBy"], "mac")
        self.assertEqual(decision(r, "renewed", "4")["dns"]["hijack"], True)
        # Explicit ip clears MAC in effective view, preserves raw, never uses neighbor lookup, and skips IPv6 to default.
        self.assertEqual(r["acl4"][1]["effective"]["mac"], "")
        self.assertEqual(r["acl4"][1]["raw"]["mac"], "AA:BB:CC:DD:EE:09")
        self.assertEqual(r["acl4"][2]["label"], "ip")
        p_ip = probe("sameMacOtherIp", ip="192.0.2.11", source6="2001:db8::11", mac="AA:BB:CC:DD:EE:01")
        r2 = self.assert_envelope(self.run_acl(make_data(rows=rows[1:], mainMode=7, probes=[p_ip]))["out"])
        self.assertEqual(decision(r2, "sameMacOtherIp", "4")["aclId"], "ipB")
        self.assertEqual(decision(r2, "sameMacOtherIp", "6")["aclId"], "default")
        self.assertEqual(decision(r2, "sameMacOtherIp", "6")["skipped"][0]["reason"], "IP_MODE_NO_IPV6")

    def test_03_s108_03_ip_ipmac_matrix_and_strict_combination(self):
        rows = [
            row(1, rid="ipcidr", match="ip", ip="192.0.2.0/24", mac=TV_MAC, mode=7, port="443"),
            row(2, rid="combo", match="ip_mac", ip=TV_IP, mac=TV_MAC, mode=2, port="80,443"),
            row(3, rid="cidrcombo", match="ip_mac", ip="192.0.2.0/24", mac=TV_MAC, mode=7, port="all"),
        ]
        d = self.assert_envelope(self.run_acl(make_data(rows=rows, probes=[probe("tv")]))["out"])
        self.assert_shape(d)
        self.assertEqual([x["label"] for x in row_items(d["acl4"])], ["cidr", "ip+mac", "HOST_REQUIRED"])
        self.assertEqual([x["label"] for x in row_items(d["acl6"])], [None, None, None])
        self.assertEqual(d["acl4"][0]["effective"]["mac"], "")
        self.assertEqual(d["acl4"][0]["raw"]["mac"], TV_MAC)
        self.assertEqual(d["issues"][-1]["code"], "HOST_REQUIRED")
        self.assertIsNone(d["acl4"][2]["effective"])

        probes = [
            probe("ipOnly", ip=TV_IP, mac="02:00:00:00:00:99"),
            probe("macOnly", ip="192.0.2.200", mac=TV_MAC),
            probe("both", ip=TV_IP, mac=TV_MAC),
            probe("v6sameMac", ip="192.0.2.200", mac=TV_MAC),
        ]
        r2 = self.assert_envelope(self.run_acl(make_data(rows=[rows[1]], mainMode=7, probes=probes))["out"])
        # Row mode 2 (proxy); default follow main 7 also proxy, distinguish by aclId.
        self.assertEqual(decision(r2, "ipOnly", "4")["aclId"], "default")
        self.assertEqual(decision(r2, "macOnly", "4")["aclId"], "default")
        self.assertEqual(decision(r2, "both", "4")["aclId"], "combo")
        self.assertEqual(decision(r2, "both", "4")["reason"], "FIRST_MATCH")
        self.assertEqual(decision(r2, "v6sameMac", "6")["aclId"], "default")

    def test_04_s108_04_saved_order_bad_rows_never_wildcard_and_port_stop(self):
        tv_bypass = row(9, rid="tvBypass", match="mac", ip="", mac=TV_MAC, mode=0, port="all")
        subnet = row(2, rid="subnetProxy", match="ip", ip="192.0.2.0/24", mac="", mode=7, port="80,443")
        d = self.assert_envelope(self.run_acl(make_data(rows=[tv_bypass, subnet], mainMode=7, probes=[probe("tv")]))["out"])
        tv4 = decision(d, "tv", "4")
        self.assertEqual(tv4["rowIndex"], 9)
        selected_item = [x for x in d["acl4"] if x["id"] == tv4["aclId"]][0]
        self.assertEqual(selected_item["position"], 0)
        self.assertEqual(tv4["aclId"], "tvBypass")
        self.assertFalse(tv4["entered"])
        self.assertEqual((tv4["reason"], tv4["notEnteredReason"], tv4["result"]), ("MODE_0_BYPASS", "MODE_0_BYPASS", "not_entered"))
        rev = self.assert_envelope(self.run_acl(make_data(rows=[subnet, tv_bypass], mainMode=7, probes=[probe("tv")]))["out"])
        self.assertEqual(decision(rev, "tv", "4")["aclId"], "subnetProxy")

        bad_rows = [
            row(1, match="mac", mac="zz:00:00:00:00:01", mode=2, port="80"),
            row(2, match="ip_mac", ip=TV_IP, mac="", mode=2, port="80"),
            row(3, match="bogus", ip=TV_IP, mac=TV_MAC, mode=2, port="80"),
            row(4, match="ip", ip=TV_IP, mode=None, port="80"),
            row(5, match="ip", ip=TV_IP, mode=2, port=""),
            row(6, match="ip", ip=TV_IP, mode="6", port="80"),
            row(7, match="mac", ip="", mac=None, mode=2, port="80"),
        ]
        later = row(8, rid="later", match="mac", mac=TV_MAC, mode=7, port="443")
        bd = self.assert_envelope(self.run_acl(make_data(rows=bad_rows + [later], probes=[probe("tv")]))["out"])
        self.assert_shape(bd)
        self.assertEqual(bd["storedRows"], 8)
        self.assertEqual(len(bd["issues"]), 7)
        self.assertTrue(all(i["code"] == "ACL_INVALID" for i in bd["issues"]))
        self.assertTrue(all(x["effective"] is None and x["notEnteredReason"] == "ACL_INVALID" for x in row_items(bd["acl4"])[:-1]))
        self.assertEqual(bd["acl4"][0]["raw"]["mac"], "zz:00:00:00:00:01")
        t4 = decision(bd, "tv", "4")
        self.assertEqual(t4["aclId"], "later")
        self.assertEqual(len(t4["skipped"]), 7)
        self.assertTrue(all(s["reason"] == "ACL_INVALID" for s in t4["skipped"]))

        # First applicable device row is selected BEFORE port check: excluded port stops and cannot fall through.
        stop_rows = [
            row(1, rid="narrow", match="mac", mac=TV_MAC, mode=7, port="80,443"),
            row(2, rid="wide", match="mac", mac=TV_MAC, mode=5, port="all"),
        ]
        sd = self.assert_envelope(self.run_acl(make_data(rows=stop_rows, probes=[probe("tv", port=22), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)]))["out"])
        p_ex = decision(sd, "tv", "4")
        self.assertEqual((p_ex["aclId"], p_ex["entered"], p_ex["reason"], p_ex["result"]), ("narrow", False, "PORT_EXCLUDED", "not_entered"))
        self.assertEqual([s["id"] for s in p_ex["skipped"]], [])
        p_ok = decision(sd, "phone", "4")
        self.assertEqual(p_ok["aclId"], "default")

        # S108-16 exact four outcome categories.
        r_no_mac = self.assert_envelope(self.run_acl(make_data(
            rows=[row(1, match="", ip=TV_IP, mac="", mode=2, port="all"), row(2, match="mac", mac=TV_MAC, mode=7, port="443")],
            neighbors={}, probes=[probe("tv")],
        ))["out"])
        no_mac_res = decision(r_no_mac, "tv", "6")["result"]
        no_svc = self.assert_envelope(self.run_acl(make_data(
            rows=[row(1, match="mac", mac=TV_MAC, mode=7, port="443")], probes=[probe("tv", serviceMatched=False)],
        ))["out"])
        router = self.assert_envelope(self.run_acl(make_data(
            rows=[row(1, match="mac", mac=TV_MAC, mode=0, port="all")], probes=[probe("router", entry="router")],
        ))["out"])
        s16 = {"result": [no_mac_res, p_ex["result"], decision(no_svc, "tv", "4")["result"], decision(router, "router", "4")["result"]]}
        self.assertEqual(s16, {"result": ["next_acl", "not_entered", "fallback", "ext_policy"]})
        # Router EXT ignored the MAC-only mode-0 row (no IP mark) and used EXT default policy.
        self.assertEqual(decision(router, "router", "4")["aclId"], "default")

    def test_05_s108_13_default_scope_zero_to_one_to_zero_and_confirm_preview(self):
        for main_mode in (7, 2):
            tv_row = row(9, rid="tvEx", match="mac", mac=TV_MAC, mode=1, port="all")
            common = dict(rows=[], defaults=defaults(mode="0", format="2", udp="0", quic="1", ports="all", udpAll="0", blockQuic="1"),
                          mainMode=main_mode, probes=[probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)])
            b0 = self.assert_envelope(self.run_acl(make_data(**common))["out"])
            self.assertEqual(b0["defaultRow"]["raw"]["mode"], "0")
            self.assertEqual(b0["defaultRow"]["effective"]["mode"], main_mode)
            self.assertEqual(b0["defaultRow"]["effective"]["modeSource"], "forced_main_zero_exceptions")

            add_draft = {"op": "upsert", "index": 9, "position": 0, "row": tv_row, "defaults": None, "confirm": False}
            r_add = self.assert_envelope(self.run_acl(make_data(**common, draft=add_draft))["out"])
            self.assert_shape(r_add)
            self.assertFalse(r_add["allowed"])
            self.assertEqual((r_add["reason"], r_add["changed"]), ("IMPACT_EXPANDED", True))
            self.assertEqual(r_add["preview"]["cancelReason"], "IMPACT_EXPANDED")
            self.assertTrue(r_add["preview"]["otherRowsUnchanged"])
            self.assertFalse(r_add["preview"]["applied"])
            self.assertEqual(len(r_add["acl4"]) - 1, 0, "stored ACL view must not be replaced by unconfirmed draft")
            phone_add_mode = decision(r_add["after"], "phone", "4")["effective"]["mode"]
            self.assertEqual(phone_add_mode, 0)

            cand_rows = r_add["preview"]["candidateRows"]
            r_del = self.assert_envelope(self.run_acl(make_data(rows=cand_rows, defaults=common["defaults"], mainMode=main_mode,
                                                               probes=common["probes"], draft={"op": "delete", "index": 9, "position": None, "row": None, "defaults": None, "confirm": False}))["out"])
            self.assertFalse(r_del["allowed"])
            phone_del_mode = decision(r_del["after"], "phone", "4")["effective"]["mode"]
            self.assertEqual(decision(r_del["before"], "phone", "4")["effective"]["mode"], 0)
            seq = [decision(b0, "phone", "4")["effective"]["mode"], phone_add_mode, phone_del_mode]
            self.assertEqual(seq, [main_mode, 0, main_mode])
            self.assertEqual(r_del["preview"]["candidateRows"], [])

            # Explicit confirmation includes expansion in hypothetical draft preview only; still zero writes.
            conf_add = dict(add_draft, confirm=True)
            r_conf = self.assert_envelope(self.run_acl(make_data(**common, draft=conf_add))["out"])
            self.assertTrue(r_conf["allowed"])
            self.assertEqual(r_conf["reason"], "IMPACT_EXPANDED_CONFIRMED")
            self.assertEqual(len(r_conf["preview"]["candidateRows"]), 1)
            self.assertEqual(r_conf["acl4"], r_add["acl4"])

        # Unknown comparison target cancels even with confirm=true.
        unk_draft = {"op": "upsert", "index": 9, "position": None, "row": row(9, match="mac", mac=TV_MAC, mode=7, port="443"), "defaults": None, "confirm": True}
        u = self.assert_envelope(self.run_acl(make_data(rows=[], defaults=defaults(mode="0"), mainMode=7, draft=unk_draft, previewTargets=["tv", "ghost"]))["out"])
        self.assertFalse(u["allowed"])
        self.assertEqual(u["reason"], "IMPACT_UNKNOWN")

        # Only target row edited; unrelated invalid row remains byte-for-byte untouched and does not get rewritten.
        rows0 = [row(1, rid="keep1", match="mac", mac=TV_MAC, mode=7, port="443"), row(2, rid="bad", match="bad", ip="x", mode="bad", port=""),
                 row(3, rid="keep3", match="ip", ip="198.51.100.0/24", mode=2, port="80")]
        d_edit = {"op": "upsert", "index": 3, "position": None, "row": row(3, rid="keep3", match="ip", ip="198.51.100.0/24", mode=5, port="443"), "defaults": None, "confirm": False}
        e = self.assert_envelope(self.run_acl(make_data(rows=rows0, probes=[probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)], draft=d_edit))["out"])
        self.assertTrue(e["allowed"])
        self.assertFalse(e["preview"]["scopeGateApplicable"])
        self.assertFalse(e["changed"])
        self.assertFalse(e["preview"]["changed"])
        self.assertTrue(e["preview"]["draftChanged"])
        self.assertTrue(all(not c["changed"] for s in e["preview"]["subjects"] for c in s["changes"]))
        self.assertEqual(e["preview"]["changedIndexes"], [3])
        self.assertTrue(e["preview"]["otherRowsUnchanged"])
        self.assertFalse(e["preview"]["defaultChanged"])
        for orig, cand in zip(rows0[:2], e["preview"]["candidateRows"][:2]):
            self.assertEqual({k: cand[k] for k in orig.keys()}, orig)

        bad_cand = dict(d_edit, row=row(3, rid="keep3", match="ip_mac", ip="198.51.100.0/24", mac=TV_MAC, mode=5, port="443"))
        bc = self.assert_envelope(self.run_acl(make_data(rows=rows0, probes=[probe("tv")], draft=bad_cand))["out"])
        self.assertFalse(bc["allowed"])
        self.assertEqual(bc["reason"], "HOST_REQUIRED")

    def test_06_s108_14_legacy_and_format2_defaults_ports_and_kv_schema12(self):
        for schema in (1, 2):
            for fmt in ("1", "2"):
                kv = {
                    "ss_acl_mode_1": "2", "ss_acl_ip_1": "198.51.100.7", "ss_acl_port_1": "22",
                    "ss_acl_default_mode": "follow", "ss_acl_default_mode_format": fmt,
                    "ss_acl_default_udp": "1", "ss_acl_default_ports": "443", "ss_acl_default_quic": "1",
                    "ss_acl_default_port": "999", "ss_basic_mode": "7",
                }
                d = self.assert_envelope(self.run_acl(make_data(kv=kv, schema=schema, mainMode=None))["out"])
                self.assert_shape(d)
                exp = self.assert_envelope(self.run_acl(make_data(rows=[row(1, match="ip", ip="198.51.100.7", mode=2, port="22")],
                                                               defaults=defaults(mode="follow", format=fmt, udp="1", quic="1", ports="443"),
                                                               mainMode=7, schema=schema))["out"])
                if fmt == "1":
                    self.assertEqual((d["defaultRow"]["effective"]["udp"], d["defaultRow"]["effective"]["ports"], int(d["defaultRow"]["effective"]["blockQuic"])), (False, "22,80,443,8080,8443", 1))
                else:
                    self.assertEqual((d["defaultRow"]["effective"]["udp"], d["defaultRow"]["effective"]["ports"], int(d["defaultRow"]["effective"]["blockQuic"])), (True, "443", 1))
                self.assertEqual(d["acl4"][0]["effective"]["ports"], "22")

        # Missing match/mode default key and default mode 0 legacy non-follow behavior.
        kv_missing = {"ss_acl_mode_1": "2", "ss_acl_ip_1": "192.0.2.8", "ss_acl_port_1": "all", "ss_acl_default_udp": "1"}
        dm = self.assert_envelope(self.run_acl(make_data(kv=kv_missing, schema=1))["out"])
        self.assertEqual(dm["defaultRow"]["effective"]["ports"], "22,80,443,8080,8443")
        self.assertFalse(dm["defaultRow"]["effective"]["udp"])

    def test_07_s108_15_udp_quic_capability_matrix_linked_fix_and_raw_retention(self):
        summary = {"udp": [], "blockQuic": [], "rawMutations": 0}
        for mode, cap in ((0, True), (3, True), (7, False)):
            r = row(1, match="mac", mac=TV_MAC, mode=mode, port="80,443", udp="1", quic="0")
            result = self.run_acl(make_data(rows=[r], capabilities={"udp": cap, "ext": True, "mangle": True}, probes=[]))
            d = self.assert_envelope(result["out"])
            eff = d["acl4"][0]["effective"]
            summary["udp"].append(eff["udp"])
            summary["blockQuic"].append(eff["blockQuic"])
            self.assertEqual(d["acl4"][0]["raw"]["udp"], "1")
            self.assertEqual(d["acl4"][0]["raw"]["quic"], "0")
            if mode == 0:
                self.assertEqual(eff["ports"], "all")
            summary["rawMutations"] += len(result["tree_diff"]["added"]) + len(result["tree_diff"]["removed"]) + len(result["tree_diff"]["modified"])
        self.assertEqual(summary, {"udp": [False, True, False], "blockQuic": [False, False, True], "rawMutations": 0})

        # Linked fix and full mode x UDP capability x raw UDP/QUIC preference invariants.
        checks = []
        for mode in (0, 1, 2, 3, 5, 7):
            for cap in (False, True):
                for udp_raw, quic_raw in (("0", "0"), ("0", "1"), ("1", "0"), ("1", "1")):
                    r = row(1, match="mac", mac=TV_MAC, mode=mode, port="443", udp=udp_raw, quic=quic_raw)
                    d = self.assert_envelope(self.run_acl(make_data(rows=[r], capabilities={"udp": cap, "ext": True, "mangle": True}, probes=[]))["out"])
                    eff = d["acl4"][0]["effective"]
                    if mode == 0:
                        self.assertEqual((eff["udp"], eff["blockQuic"]), (False, False))
                    elif not cap:
                        self.assertEqual((eff["udp"], eff["blockQuic"], eff["udpLocked"], eff["quicLocked"]), (False, True, True, True))
                    elif mode == 3:
                        self.assertEqual((eff["udp"], eff["ports"], eff["blockQuic"]), (True, "all", quic_raw == "1"))
                    elif udp_raw == "0" and quic_raw == "0":
                        self.assertEqual((eff["udp"], eff["blockQuic"], eff["quicLinkedFix"]), (False, True, True))
                    if mode == 3 and cap:
                        self.assertEqual(eff["udp"], True)
                    checks.append({"udp": eff["udp"], "blockQuic": eff["blockQuic"], "raw": [d["acl4"][0]["raw"]["udp"], d["acl4"][0]["raw"]["quic"]]})
        self.assertEqual(len(checks), 48)
        self.assertTrue(all(c["raw"][0] in ("0", "1") and c["raw"][1] in ("0", "1") for c in checks))

    def test_08_R12_tv_bypass_vs_phone_inclusion_and_family_specific_dns(self):
        tv_mac_row = row(1, rid="tv", match="mac", ip=TV_IP, mac=TV_MAC, mode=0, port="all", udp="1", quic="0")
        subnet_proxy = row(2, rid="rest", match="ip", ip="192.0.2.0/24", mac="", mode=7, port="80,443")
        probes = [probe("tv", port=443, domain="video.invalid"), probe("phone", ip=PHONE_IP, source6="2001:db8::27", mac=PHONE_MAC, port=443, domain="video.invalid")]
        d = self.assert_envelope(self.run_acl(make_data(rows=[tv_mac_row, subnet_proxy], mainMode=7, defaults=defaults(mode="follow", format="2", udp="1", quic="1", ports="443"),
                                                      probes=probes))["out"])
        self.assert_shape(d)
        for fam in ("4", "6"):
            tv = decision(d, "tv", fam)
            ph = decision(d, "phone", fam)
            self.assertEqual((tv["aclId"], tv["entered"], tv["outcome"], tv["reason"], tv["notEnteredReason"]),
                             ("tv", False, "not_entered", "MODE_0_BYPASS", "MODE_0_BYPASS"))
            if fam == "4":
                self.assertEqual((ph["aclId"], ph["entered"], ph["outcome"], ph["reason"]), ("rest", True, "entered", "NEXT_ACL"))
                self.assertEqual((ph["result"], ph["reasonCategory"]), ("next_acl", "next_acl"))
            else:
                self.assertEqual((ph["aclId"], ph["entered"], ph["outcome"], ph["reason"]), ("default", True, "entered", "DEFAULT_MATCH"))
                self.assertEqual((ph["result"], ph["reasonCategory"]), ("default", "default"))
            self.assertEqual(ph["effective"]["mode"], 7)
            self.assertNotEqual(tv["notEnteredReason"], ph["notEnteredReason"])
            self.assertEqual((tv["dns"]["action"], tv["dns"]["hijack"], tv["dns"]["reason"]), ("return", False, "MODE_0_DNS_DIRECT"))
            self.assertEqual((ph["dns"]["action"], ph["dns"]["hijack"]), ("dnat", True))
            self.assertEqual(tv["raw"]["port"], 443)
            self.assertEqual(tv["raw"]["domain"], "video.invalid")

        # Combo bypass only applies in IPv4; IPv6 cannot borrow TV MAC from ip_mac row and continues to default.
        combo = row(1, rid="tvCombo", match="ip_mac", ip=TV_IP, mac=TV_MAC, mode=0, port="all")
        dc = self.assert_envelope(self.run_acl(make_data(rows=[combo], mainMode=7, probes=probes))["out"])
        self.assertEqual(decision(dc, "tv", "4")["aclId"], "tvCombo")
        self.assertFalse(decision(dc, "tv", "4")["entered"])
        self.assertEqual(decision(dc, "tv", "6")["aclId"], "default")
        self.assertTrue(decision(dc, "tv", "6")["entered"])
        self.assertEqual(decision(dc, "tv", "6")["dns"]["hijack"], True)

        # DNS hijack uses actual source family: explicit ip row is absent from IPv6 hijack chain.
        dns6_actions = [x for x in d["hijack"] if x["kind"] == "row"][1]
        self.assertFalse(dns6_actions["effective"]["applicable6"])
        self.assertEqual(dns6_actions["effective"]["action6"], "none")
        self.assertEqual(d["hijack"][-1]["effective"]["action6"], "dnat")

    def test_09_strict_v1_unknown_missing_duplicate_and_illegal_requests_zero_dbus(self):
        good = make_data(rows=[row(1, match="ip_mac", ip=TV_IP, mac=TV_MAC, mode=7, port="443", udp="1", quic="0")], probes=[probe("tv")])
        good_s = json.dumps(make_req(good))
        bad_raw = [
            good_s.replace('"v": 1', '"v": 1, "v": 1', 1),
            good_s.replace('"method": "acl.normalize"', '"method": "acl.normalize", "method": "acl.normalize"', 1),
            good_s.replace('"savedRevision": 12', '"savedRevision": 12, "savedRevision": 12', 1),
            good_s.replace('"mode": "7"', '"mode": "7", "mode": "7"', 1),
            good_s.replace('"neighbors": {}', '"neighbors": {}, "neighbors": {}', 1),
            "", "{broken", "{}{}", "[" + good_s + "]",
        ]
        mutators = [
            lambda d: d.update(unknown=1),
            lambda d: d.update(v=2), lambda d: d.update(v=True), lambda d: d.update(v="1"),
            lambda d: d.update(method="routes.compile"), lambda d: d.update(method="acl.apply"),
            lambda d: d.update(kind="response"),
        ]
        for mut in mutators:
            obj = copy.deepcopy(make_req(good))
            mut(obj)
            bad_raw.append(json.dumps(obj))
        for k in ("v", "method", "kind", "data"):
            obj = copy.deepcopy(make_req(good))
            obj.pop(k)
            bad_raw.append(json.dumps(obj))

        data_mutations = []
        for k in make_data().keys():
            data_mutations.append(lambda d, k=k: d.pop(k))
        data_mutations += [
            lambda d: d.update(extra=1), lambda d: d.update(schema=3), lambda d: d.update(schema=True), lambda d: d.update(schema="1"),
            lambda d: d.update(view="live"), lambda d: d.update(snapshotId="bad id"), lambda d: d.update(snapshotId=""),
            lambda d: d.update(kv={"x": 1}), lambda d: d.update(kv={"bad-key": "1"}),
            lambda d: d.update(rows={}, kv=None), lambda d: d.update(kv={}, rows=[]),
            lambda d: d.update(rowOrder=[1]), lambda d: d.update(rowOrder=["1"]),
            lambda d: d.update(mainMode=4), lambda d: d.update(mainMode=True),
            lambda d: d.update(capabilities={"udp": True, "ext": True}), lambda d: d.update(capabilities={"udp": "1", "ext": True, "mangle": True}),
            lambda d: d.update(entry6=1), lambda d: d.update(dnsHijack="0"),
            lambda d: d.update(neighbors={"999.1.1.1": TV_MAC}), lambda d: d.update(neighbors={TV_IP: "bad"}),
            lambda d: d.update(probes=[probe("tv", ip="bad")]), lambda d: d.update(probes=[probe("tv", mac="bad")]),
            lambda d: d.update(probes=[probe("tv", port=0)]), lambda d: d.update(probes=[probe("tv", port=65536)]),
            lambda d: d.update(probes=[probe("tv", transport="icmp")]), lambda d: d.update(probes=[probe("tv", entry="wan")]),
            lambda d: d.update(probes=[probe("tv", address="999.1.1.1")]), lambda d: d.update(probes=[probe("tv", domain="bad\nhost")]),
            lambda d: d.update(probes=[probe("tv"), probe("tv")]),
            lambda d: d.update(previewTargets=["tv"]), lambda d: d.update(previewTargets=["tv", "tv"]),
            lambda d: d.update(previewTargets=["bad id", "tv"]),
            lambda d: d.update(epoch=dict(EPOCH, extra=1)), lambda d: d.update(epoch=dict(EPOCH, savedRevision=True)),
            lambda d: d.update(defaults=dict(defaults(), extra="1")),
            lambda d: d.update(rows=[dict(row(1, match="ip", ip=TV_IP, mode=2, port="all"), extra=1)]),
            lambda d: d.update(rows=[dict(row(1, match="ip", ip=TV_IP, mode=2, port="all"), index=0)]),
            lambda d: d.update(rows=[row(1, mode=2, port="all"), row(1, match="ip", ip=TV_IP, mode=2, port="all")]),
            lambda d: d.update(rows=[row(1, rid="same", mode=2, port="all", ip="1.1.1.1"), row(2, rid="same", mode=2, port="all", ip="1.1.1.2")]),
            lambda d: d.update(draft={"op": "delete", "index": 1, "position": None, "row": None, "defaults": None, "confirm": "false"}),
            lambda d: d.update(draft={"op": "drop", "index": 1, "position": None, "row": None, "defaults": None, "confirm": False}),
            lambda d: d.update(draft={"op": "upsert", "index": 2, "position": None, "row": row(3), "defaults": None, "confirm": False}),
            lambda d: d.update(draft={"op": "set_default", "index": 1, "position": None, "row": None, "defaults": defaults(), "confirm": False}),
        ]
        for fn in data_mutations:
            obj = copy.deepcopy(make_req(good))
            fn(obj["data"])
            bad_raw.append(json.dumps(obj))

        dup_flags = self.run_js("return input.map(function(s) { return R.hasDuplicateJsonKey(s); });", bad_raw)
        shell_bad = []
        parseable_objects = []
        for raw, is_dup in zip(bad_raw, dup_flags):
            r = self.run_acl(raw=raw, check_clean=False)
            try:
                parsed_raw = json.loads(raw)
            except Exception:
                parsed_raw = None
            if isinstance(parsed_raw, dict) and not is_dup:
                shell_bad.append(r["out"])
                parseable_objects.append(parsed_raw)
            out = r["out"]
            diff_msg = ""
            if out.get("kind") != "error":
                try:
                    diff_msg = json_diff(json.loads(raw), make_req(good))
                except Exception as exc:
                    diff_msg = repr(exc) + " raw=" + raw
            self.assertEqual(out.get("kind"), "error", "accepted bad raw diff: " + diff_msg)
            d = self.assert_envelope(out, kind="error")
            self.assertEqual(set(d.keys()), FAULT_KEYS, raw[:100])
            self.assertEqual(d["code"], "INVALID_REQUEST", raw[:200])
            self.assertEqual(d["retry"], "preview")
            self.assertEqual(d["writes"], 0)
            self.assertIs(type(d["writes"]), int)
            self.assertIsNone(d["requestId"])
            self.assertEqual(r["ops"], [], f"invalid request touched DBus: {raw[:120]}")
            self.assertEqual(r["spies"], "")

        # Invalid request against live storage mode must fail before first dbus list.
        live_bad = copy.deepcopy(make_req(make_data(kv=None, rows=None)))
        live_bad["data"]["unknown"] = True
        r_live = self.run_acl(raw=json.dumps(live_bad))
        self.assertEqual(self.assert_envelope(r_live["out"], "error")["code"], "INVALID_REQUEST")
        self.assertEqual(r_live["ops"], [])

        # JS strict validator agrees on object-level invalid cases and raw duplicate helper detects nested duplicates.
        js_flags = self.run_js("return input.map(function(x) { return {dup: R.hasDuplicateJsonKey(x), obj: (function(){ try { return R.checkRequestEnvelope(JSON.parse(x)); } catch(e) { return false; } })()}; });",
                               [s for s in bad_raw if s.strip()])
        self.assertTrue(all(x["dup"] or not x["obj"] for x in js_flags))
        js_bad_envs = self.run_js(
            "return input.map(function(x) { return R.computeAclNormalizeEnvelope(x); });",
            parseable_objects,
        )
        for i, (je, se) in enumerate(zip(js_bad_envs, shell_bad)):
            self.assertTrue(je == se, f"invalid mismatch #{i} diff={json_diff(parseable_objects[i], make_req(good))} js={str(je.get('data',{}).get('path'))} sh={str(se.get('data',{}).get('path'))}")

    def test_10_shell_entry_modes_sourced_live_list_two_pass_and_conflict(self):
        rows = [row(1, rid="tv", match="mac", mac=TV_MAC, mode=7, port="443"), row(2, rid="cidr", match="ip", ip="192.0.2.0/24", mode=2, port="80,443")]
        data = make_data(rows=rows, mainMode=7, probes=[probe("tv")])
        r_cli = self.run_acl(data)
        self.assertEqual(r_cli["raw"], self.run_acl(data, sourced=True)["raw"])
        self.assertEqual(r_cli["raw"], self.run_acl(data, cli_args=[])["raw"])
        for sk in ("sh", "dash", "busybox", "applets"):
            if sk == "dash" and not self.dash:
                continue
            if sk in ("busybox", "applets") and not self.busybox:
                continue
            self.assertEqual(self.run_acl(data, shell_kind=sk)["raw"], r_cli["raw"], sk)
        for bad_args in (["routes.compile"], ["acl.apply"], ["acl.normalize", "extra"]):
            rr = self.run_acl(data, cli_args=bad_args)
            self.assertEqual(self.assert_envelope(rr["out"], "error")["code"], "INVALID_REQUEST")
            self.assertEqual(rr["ops"], [])

        # Shell pure model matches JS pure model without protocol wrapper.
        pure_js = self.run_js("return R.computeAclNormalizeModel(input);", data)
        pp = subprocess.run(["sh", "-c", '. "$1"; fss4_acl_pure compute_acl_normalize', "sh", str(ACL_SH)],
                            input=json.dumps(data).encode(), capture_output=True, timeout=60,
                            env=dict(os.environ, FSS4_JQ_BIN=self.jq))
        self.assertEqual(pp.returncode, 0, pp.stderr.decode())
        pure_jq = json.loads(pp.stdout.decode())
        self.assertEqual(pure_jq, pure_js)

        # Live DBus mode uses list only and produces same ACL result as collected fixture.
        live_kv = {
            "ss_acl_match_1": "mac", "ss_acl_ip_1": TV_IP, "ss_acl_mac_1": TV_MAC, "ss_acl_mode_1": "7", "ss_acl_port_1": "443",
            "ss_acl_default_mode": "follow", "ss_acl_default_mode_format": "2", "ss_basic_mode": "7",
        }
        fixture_kv = dict(live_kv)
        live_data = make_data(kv=None, rows=None, mainMode=None, probes=[probe("tv")])
        live_r = self.run_acl(live_data, db_for_live=live_kv)
        self.assertTrue(live_r["ops"])
        self.assertTrue(all(op == "list" for op, _ in live_r["ops"]))
        live_d = self.assert_envelope(live_r["out"])
        fix_d = self.assert_envelope(self.run_acl(make_data(kv=fixture_kv, mainMode=None, probes=[probe("tv")]))["out"])
        self.assertEqual(live_d, fix_d)

        # Two-pass mutation on second pass returns CONFLICT with zero non-list DBus operations.
        live_keys_count = 1 + len(LIVE_KEYS)
        mut_body = 'printf "ss_acl_mode_1=0\\n" >> "$MOCK_QDIR/list_ss_acl_.txt"\n'
        rc = self.run_acl(live_data, db_for_live=live_kv, hooks={live_keys_count + 1: mut_body}, check_clean=False)
        self.assertTrue(rc["ops"])
        self.assertTrue(all(op == "list" for op, _ in rc["ops"]))
        cd = self.assert_envelope(rc["out"], "error")
        self.assertEqual((cd["code"], cd["writes"], cd["retry"]), ("CONFLICT", 0, "preview"))

        for script in (str(ACL_SH),):
            for cmd in (["sh", "-n", script], ["busybox", "ash", "-n", script]):
                if cmd[0] == "busybox" and not self.busybox:
                    continue
                p = subprocess.run(cmd, capture_output=True)
                self.assertEqual(p.returncode, 0, p.stderr.decode())
            if self.dash:
                p = subprocess.run([self.dash, "-n", script], capture_output=True)
                self.assertEqual(p.returncode, 0, p.stderr.decode())

    def test_11_broad_js_shell_model_and_envelope_parity(self):
        cases = []
        base_probe = [probe("tv"), probe("phone", ip=PHONE_IP, source6="2001:db8::27", mac=PHONE_MAC)]
        variants = [
            ("", TV_IP, TV_MAC, "7", "443"), ("", TV_IP, None, "0", "all"), ("", "192.0.2.0/24", None, "1", "80,443"),
            ("mac", "", TV_MAC, "3", "all"), ("mac", "192.0.2.44", "AA:BB:CC:DD:EE:55", "5", "22,443"),
            ("ip", "192.0.2.0/25", TV_MAC, "2", "443"), ("ip", TV_IP, None, "7", "22,80,443"),
            ("ip_mac", TV_IP, TV_MAC, "7", "443"), ("ip_mac", "192.0.2.0/24", TV_MAC, "7", "443"),
            ("ip_mac", TV_IP, None, "7", "443"), ("bad", TV_IP, TV_MAC, "2", "all"),
        ]
        for i in range(48):
            chosen = []
            for k in range(i % 4 + 1):
                m, ip, mac, md, pt = variants[(i + k) % len(variants)]
                chosen.append(row(k * 3 + 1, rid=f"r{i}_{k}", match=m, ip=ip, mac=mac, mode=md, port=pt,
                                  udp=(str(k % 2) if (i + k) % 3 else None), quic=(str((k + 1) % 2) if i % 2 else None)))
            kw = dict(rows=chosen, mainMode=[7, 2, 0, 3, 1, 5][i % 6], entry6=(i % 5 != 0), dnsHijack=(i % 7 != 0),
                      capabilities={"udp": i % 3 != 0, "ext": i % 4 != 0, "mangle": i % 6 != 0},
                      defaults=defaults(mode=["follow", "0", "2"][i % 3], format=str(1 + (i % 2)), udp=str(i % 2),
                                        quic=str((i // 2) % 2), ports=["443", "80,443", "all"][i % 3]),
                      neighbors={} if i % 2 else {TV_IP: TV_MAC}, probes=base_probe if i % 4 else [probe("tv", ip="")])
            if i % 6 == 1:
                kw["draft"] = {"op": "upsert", "index": 1, "position": None, "row": row(1, rid=(None if i % 12 == 1 else "r1_new"), match="mac", mac=PHONE_MAC, mode="7", port="443"),
                               "defaults": None, "confirm": bool(i % 2)}
            elif i % 6 == 2 and chosen:
                kw["draft"] = {"op": "delete", "index": chosen[0]["index"], "position": None, "row": None, "defaults": None, "confirm": False}
            elif i % 6 == 3:
                kw["draft"] = {"op": "set_default", "index": 0, "position": None, "row": None, "defaults": defaults(mode="0", format="2", udp="1", quic="0", ports="443"), "confirm": False}
            if i % 5 == 1:
                # kv input variant with rowOrder permutation (intersects upsert + id=None cases).
                kv = {}
                for r in chosen:
                    for f in ("match", "ip", "mac", "mode", "port", "udp", "quic"):
                        if r[f] is not None:
                            kv[f"ss_acl_{f}_{r['index']}"] = r[f]
                order = [r["index"] for r in reversed(chosen)]
                kw.update(kv=kv, rows=None, rowOrder=order, schema=1 + (i % 2))
            cases.append(make_data(**kw))

        shell_envs = []
        shell_pure = []
        pp = subprocess.run(["sh", "-c", '. "$1"; fss4_acl_pure ".[] | compute_acl_normalize"', "sh", str(ACL_SH)],
                            input=json.dumps(cases).encode(), capture_output=True, timeout=120, env=dict(os.environ, FSS4_JQ_BIN=self.jq))
        self.assertEqual(pp.returncode, 0, pp.stderr.decode())
        shell_pure = [json.loads(line) for line in pp.stdout.decode().splitlines() if line.strip()]
        self.assertEqual(len(shell_pure), len(cases))
        for d in cases:
            r = self.run_acl(d)
            shell_envs.append(r["out"])

        js_out = self.run_js(
            "return input.map(function(d) { var s = JSON.stringify(d); var pure = R.computeAclNormalizeModel(d); var e = R.computeAclNormalizeEnvelope(d); return {env:e, pure:pure, valid:R.validateResponse(e), pureOk:JSON.stringify(d) === s}; });",
            cases,
        )
        for i, j in enumerate(js_out):
            self.assertTrue(j["valid"], f"JS response validation failed case {i}")
            self.assertTrue(j["pureOk"], f"JS model mutated input case {i}")
            self.assertEqual(shell_pure[i], j["pure"], f"pure model mismatch case {i}")
            self.assertEqual(shell_envs[i], j["env"], f"strict envelope mismatch case {i}")
    def test_12_entry6_false_never_installs_acl6_and_matches_decisions(self):
        rows = [
            row(1, rid="tvMac", match="mac", ip=TV_IP, mac=TV_MAC, mode=7, port="443"),
            row(2, rid="cidrIp", match="ip", ip="192.0.2.0/24", mode=2, port="443"),
            row(3, rid="autoNoMac", match="", ip="192.0.2.50", mac="", mode=2, port="all"),
            row(4, rid="bad", match="bad_enum", mode=2, port="all"),
        ]
        probes = [probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)]
        base = make_data(rows=rows, mainMode=7, entry6=False, dnsHijack=True, neighbors={}, probes=probes)
        r_first = self.run_acl(base, shell_kind="default")
        for sk in ("dash", "busybox", "applets"):
            if sk == "dash" and not self.dash:
                continue
            if sk in ("busybox", "applets") and not self.busybox:
                continue
            self.assertEqual(self.run_acl(base, shell_kind=sk)["raw"], r_first["raw"], sk)
        d = self.assert_envelope(r_first["out"])
        self.assert_shape(d)
        self.assertEqual(len(d["acl6"]), 5)
        for it in d["acl6"]:
            self.assertFalse(it["applicable"], it["id"])
            self.assertEqual(it["reason"], "ENTRY6_DISABLED", it["id"])
            self.assertEqual(it["notEnteredReason"], "ENTRY6_DISABLED", it["id"])
            self.assertNotEqual(it["reason"], "ACL_COMPILED")
            if it["effective"] is not None:
                self.assertIsNone(it["effective"]["sourceRule"])
                self.assertEqual(it["effective"]["action"], "none")
        for pid in ("tv", "phone"):
            dec6 = decision(d, pid, "6")
            self.assertEqual((dec6["entered"], dec6["outcome"], dec6["reason"], dec6["notEnteredReason"]),
                             (False, "not_entered", "ENTRY6_DISABLED", "ENTRY6_DISABLED"))
            self.assertEqual((dec6["dns"]["hijack"], dec6["dns"]["action"], dec6["dns"]["reason"]),
                             (False, "none", "ENTRY6_DISABLED"))
        self.assertTrue(d["acl4"][0]["applicable"])
        self.assertEqual(decision(d, "tv", "4")["reason"], "FIRST_MATCH")
        self.assertEqual(decision(d, "phone", "4")["reason"], "NEXT_ACL")

        on = self.assert_envelope(self.run_acl(dict(base, entry6=True))["out"])
        self.assertTrue(on["acl6"][0]["applicable"])
        self.assertEqual(on["acl6"][0]["reason"], "ACL_COMPILED")
        self.assertEqual(on["acl6"][0]["effective"]["sourceRule"], f"-m mac --mac-source {TV_MAC}")
        self.assertEqual(on["acl6"][1]["reason"], "IP_MODE_NO_IPV6")
        self.assertFalse(on["acl6"][1]["applicable"])
        self.assertTrue(on["acl6"][-1]["applicable"])
        self.assertTrue(decision(on, "tv", "6")["entered"])

    def test_13_next_acl_vs_first_match_valid_candidates_and_port_stop(self):
        rows = [
            row(1, rid="tv", match="mac", mac=TV_MAC, mode=7, port="443"),
            row(2, rid="phoneRow", match="mac", mac=PHONE_MAC, mode=7, port="443"),
        ]
        d = self.assert_envelope(self.run_acl(make_data(rows=rows, probes=[probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)]))["out"])
        tv4 = decision(d, "tv", "4")
        self.assertEqual((tv4["reason"], tv4["result"], tv4["reasonCategory"], tv4["aclId"], tv4["skipped"]),
                         ("FIRST_MATCH", "first_match", "first_match", "tv", []))
        for fam in ("4", "6"):
            ph = decision(d, "phone", fam)
            self.assertEqual((ph["reason"], ph["result"], ph["reasonCategory"], ph["aclId"]),
                             ("NEXT_ACL", "next_acl", "next_acl", "phoneRow"))
            self.assertEqual(len(ph["skipped"]), 1)
            self.assertEqual(ph["skipped"][0]["id"], "tv")

        # Only an invalid row before the matched row does not count as a valid candidate row.
        only_bad = self.assert_envelope(self.run_acl(make_data(
            rows=[row(9, rid="bad", match="bogus", mode="bad", port=""), rows[0]],
            probes=[probe("tv")],
        ))["out"])
        tv_bad = decision(only_bad, "tv", "4")
        self.assertEqual((tv_bad["reason"], tv_bad["result"], tv_bad["reasonCategory"]), ("FIRST_MATCH", "first_match", "first_match"))
        self.assertEqual([s["reason"] for s in tv_bad["skipped"]], ["ACL_INVALID"])

        # Later selected row still stops immediately on port exclusion; row 3 is never visited.
        stop = self.assert_envelope(self.run_acl(make_data(
            rows=rows + [row(3, rid="wideLater", match="mac", mac=PHONE_MAC, mode=5, port="all")],
            probes=[probe("phone", ip=PHONE_IP, mac=PHONE_MAC, port=22)],
        ))["out"])
        p = decision(stop, "phone", "4")
        self.assertEqual((p["aclId"], p["entered"], p["reason"], p["result"], p["reasonCategory"]),
                         ("phoneRow", False, "PORT_EXCLUDED", "not_entered", "not_entered"))
        self.assertEqual([s["id"] for s in p["skipped"]], ["tv"])

    def test_14_expansion_gate_quic_fields_and_actual_dns_scope(self):
        r1 = row(1, rid="r1", match="mac", mac=TV_MAC, mode=7, port="80,443", udp="0", quic="1")
        r2 = row(2, rid="r2", match="ip", ip="198.51.100.0/24", mode=2, port="80,443")
        probes = [probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)]
        base = dict(rows=[r1, r2], defaults=defaults(mode="follow", format="2", udp="1", quic="1", ports="443"),
                    mainMode=7, probes=probes)

        # Middle-row mode 7 -> 2 with identical ports/UDP/entry must not be rejected or marked scope-expanded.
        edit_mode = {"op": "upsert", "index": 1, "position": None, "row": dict(r1, mode="2"), "defaults": None, "confirm": False}
        m = self.assert_envelope(self.run_acl(make_data(**base, draft=edit_mode))["out"])
        self.assert_shape(m)
        self.assertFalse(m["preview"]["scopeGateApplicable"])
        self.assertTrue(m["allowed"])
        self.assertEqual(m["reason"], "NO_IMPACT_EXPANSION")
        self.assertFalse(m["preview"]["scopeExpanded"])
        self.assertTrue(m["changed"])
        self.assertEqual(subj_change(m, "tv", "acl4")["fields"], ["mode"])
        self.assertTrue(subj_change(m, "tv", "acl4")["changed"])
        self.assertFalse(subj_change(m, "tv", "acl4")["expanded"])
        self.assertFalse(subj_change(m, "tv", "dns4")["changed"])
        self.assertFalse(subj_change(m, "tv", "dns6")["changed"])

        # Middle-row port expansion is reported in scopeExpanded but not gated as first/last exception change.
        port_draft = {"op": "upsert", "index": 1, "position": None, "row": dict(r1, port="all"), "defaults": None, "confirm": False}
        pe = self.assert_envelope(self.run_acl(make_data(**base, draft=port_draft))["out"])
        self.assertFalse(pe["preview"]["scopeGateApplicable"])
        self.assertTrue(pe["preview"]["scopeExpanded"])
        self.assertTrue(pe["allowed"])

        # set_default never triggers the first/last exception gate.
        sd_draft = {"op": "set_default", "index": 0, "position": None, "row": None,
                    "defaults": defaults(mode="0", format="2", udp="1", quic="0", ports="443"), "confirm": False}
        sd = self.assert_envelope(self.run_acl(make_data(**base, draft=sd_draft))["out"])
        self.assertFalse(sd["preview"]["scopeGateApplicable"])
        self.assertTrue(sd["allowed"])
        self.assertNotEqual(sd["reason"], "IMPACT_EXPANDED")

        # blockQuic true->false is compared and expands QUIC path; false->true narrows it.
        q_on = row(1, rid="r1", match="mac", mac=TV_MAC, mode=7, port="443", udp="1", quic="1")
        q_base = dict(base, rows=[q_on, r2])
        q_off_draft = {"op": "upsert", "index": 1, "position": None, "row": dict(q_on, quic="0"), "defaults": None, "confirm": False}
        qoff = self.assert_envelope(self.run_acl(make_data(**q_base, draft=q_off_draft))["out"])
        qc = subj_change(qoff, "tv", "acl4")
        self.assertTrue(qc["changed"])
        self.assertTrue(qc["expanded"])
        self.assertIn("blockQuic", qc["fields"])
        self.assertNotIn("mode", qc["fields"])
        self.assertNotIn("udp", qc["fields"])
        self.assertTrue(qoff["changed"])

        q_off_row = dict(q_on, quic="0")
        q_rev_draft = {"op": "upsert", "index": 1, "position": None, "row": dict(q_off_row, quic="1"), "defaults": None, "confirm": False}
        qrev = self.assert_envelope(self.run_acl(make_data(**dict(base, rows=[q_off_row, r2]), draft=q_rev_draft))["out"])
        qcr = subj_change(qrev, "tv", "acl4")
        self.assertTrue(qcr["changed"])
        self.assertFalse(qcr["expanded"])
        self.assertEqual(qcr["fields"], ["blockQuic"])

        # DNS narrowing (dnat -> return) is a DNS change but NOT DNS expansion; reverse expands hijack.
        d_dns = self.assert_envelope(self.run_acl(make_data(
            rows=[dict(r1, port="443")], probes=probes,
            draft={"op": "upsert", "index": 1, "position": None, "row": dict(r1, mode="0", port="443"), "defaults": None, "confirm": False},
        ))["out"])
        for scope, qtype in (("dns4", "A"), ("dns6", "AAAA")):
            dc = subj_change(d_dns, "tv", scope)
            self.assertTrue(dc["changed"])
            self.assertFalse(dc["expanded"])
            self.assertEqual(dc["fields"], ["action", "hijack"])
            self.assertEqual(dc["queryType"], qtype)

        d_dns_up = self.assert_envelope(self.run_acl(make_data(
            rows=[dict(r1, mode="0", port="443")], probes=probes,
            draft={"op": "upsert", "index": 1, "position": None, "row": dict(r1, mode="7", port="443"), "defaults": None, "confirm": False},
        ))["out"])
        self.assertTrue(subj_change(d_dns_up, "tv", "dns4")["expanded"])
        self.assertTrue(subj_change(d_dns_up, "tv", "dns6")["expanded"])

    def test_15_duplicate_draft_id_roworder_and_live_guards(self):
        rows = [
            row(1, rid="tv", match="mac", mac=TV_MAC, mode=7, port="443"),
            row(2, rid="phoneRow", match="mac", mac=PHONE_MAC, mode=7, port="443"),
        ]
        probes = [probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)]
        for target_ix, new_id in ((1, "phoneRow"), (3, "tv")):
            draft = {"op": "upsert", "index": target_ix, "position": None,
                     "row": row(target_ix, rid=new_id, match="mac", mac=TV_MAC, mode=2, port="443"), "defaults": None, "confirm": False}
            r = self.assert_envelope(self.run_acl(make_data(rows=rows, probes=probes, draft=draft))["out"])
            self.assert_shape(r)
            self.assertFalse(r["allowed"])
            self.assertEqual(r["reason"], "DUPLICATE_ACL_ID")
            self.assertEqual(r["preview"]["candidateError"], "DUPLICATE_ACL_ID")
            self.assertEqual(r["after"], r["before"], "duplicate candidate must not appear in after")
            self.assertEqual([x["id"] for x in row_items(r["after"]["acl4"])], ["tv", "phoneRow"])

        # Target row may keep its own id (or null -> preserve) and may adopt a fresh unique id.
        for self_id in ("tv", None, "tvRenamed"):
            draft = {"op": "upsert", "index": 1, "position": None,
                     "row": row(1, rid=self_id, match="mac", mac=TV_MAC, mode=2, port="443"), "defaults": None, "confirm": False}
            r = self.assert_envelope(self.run_acl(make_data(rows=rows, probes=probes, draft=draft))["out"])
            self.assertIsNone(r["preview"]["candidateError"])
            ids = [x["id"] for x in row_items(r["after"]["acl4"])]
            self.assertEqual(len(ids), len(set(ids)))
            if self_id == "tvRenamed":
                self.assertIn("tvRenamed", ids)

        # kv rowOrder duplicate / missing / unknown rejected in strict entry and in pure model.
        kv = {
            "ss_acl_ip_1": "192.0.2.1", "ss_acl_mode_1": "2", "ss_acl_port_1": "80",
            "ss_acl_ip_2": "192.0.2.2", "ss_acl_mode_2": "2", "ss_acl_port_2": "80",
            "ss_acl_ip_3": "192.0.2.3", "ss_acl_mode_3": "2", "ss_acl_port_3": "80",
        }
        ok_order = self.assert_envelope(self.run_acl(make_data(kv=kv, rowOrder=[2, 3, 1]))["out"])
        self.assertEqual([x["index"] for x in row_items(ok_order["acl4"])], [2, 3, 1])
        for bad_order in ([1, 1, 3], [1, 3], [1, 2, 4]):
            d = make_data(kv=kv, rowOrder=bad_order)
            shell_out = self.run_acl(d)["out"]
            out = self.assert_envelope(shell_out, kind="error")
            self.assertEqual((out["code"], out["path"]), ("INVALID_REQUEST", "data.rowOrder"))
            js_env = self.run_js("return R.computeAclNormalizeEnvelope(input);", d)
            js_pure = self.run_js("return R.computeModel(input);", d)
            self.assertEqual(js_env, shell_out)
            self.assertEqual(js_pure.get("__fault", {}).get("path"), "data.rowOrder")

        # Live collection: missing/unknown order rejected AFTER collection; duplicate rejected before DBus.
        # Build live kv with suffixes 1 and 3 so [1,3] is complete and [1] is missing.
        live_kv = {
            "ss_acl_match_1": "mac", "ss_acl_mac_1": TV_MAC, "ss_acl_mode_1": "7", "ss_acl_port_1": "443",
            "ss_acl_match_3": "mac", "ss_acl_mac_3": PHONE_MAC, "ss_acl_mode_3": "2", "ss_acl_port_3": "80",
        }
        for bad_order in ([1], [1, 9]):
            r_live = self.run_acl(make_data(kv=None, rows=None, rowOrder=bad_order, probes=[probe("tv")]), db_for_live=live_kv)
            d_live = self.assert_envelope(r_live["out"], kind="error")
            self.assertEqual((d_live["code"], d_live["path"]), ("INVALID_REQUEST", "data.rowOrder"))
            self.assertTrue(r_live["ops"])
            self.assertTrue(all(op == "list" for op, _ in r_live["ops"]))
        r_dup = self.run_acl(make_data(kv=None, rows=None, rowOrder=[1, 1], probes=[probe("tv")]), db_for_live=live_kv)
        self.assertEqual(self.assert_envelope(r_dup["out"], kind="error")["path"], "data.rowOrder")
        self.assertEqual(r_dup["ops"], [])

        r_live_ok = self.assert_envelope(self.run_acl(make_data(kv=None, rows=None, rowOrder=[3, 1], probes=[probe("tv")]), db_for_live=live_kv)["out"])
        self.assert_shape(r_live_ok)
        self.assertEqual([x["index"] for x in row_items(r_live_ok["acl4"])], [3, 1])

    def test_16_bad_envelope_paths_and_restricted_test_hook(self):
        raw_list = [
            "{}", "null", "[]", "1", '"str"', '{"v":1}', '{"v":1,"method":"acl.normalize"}',
            '{"kind":"request"}', '{"v":true,"method":"acl.normalize","kind":"request","data":{}}',
            '{"v":1,"method":"acl.normalize","kind":"response","data":{}}',
            json.dumps(make_req("not-object")),
            json.dumps(dict(make_req(make_data()), v=2)),
            json.dumps(dict(make_req(make_data()), method="acl.other")),
        ]
        shell_outs = [self.run_acl(raw=s)["out"] for s in raw_list]
        for s, out in zip(raw_list, shell_outs):
            d = self.assert_envelope(out, kind="error")
            self.assertEqual(d["code"], "INVALID_REQUEST", s)
            self.assertEqual(d["writes"], 0)
        self.assertEqual(shell_outs[0]["data"]["path"], "request")
        self.assertEqual(shell_outs[1]["data"]["path"], "request")
        self.assertEqual(shell_outs[2]["data"]["path"], "request")
        self.assertEqual(shell_outs[-3]["data"]["path"], "data")

        parsed = [json.loads(s) for s in raw_list]
        js_direct = self.run_js("return input.map(function(x) { return R.computeAclNormalizeEnvelope(x); });", parsed)
        self.assertEqual(js_direct, shell_outs, "JS direct bad-envelope responses differ from Shell")
        js_adapter = self.run_js(
            "let sends = 0; const ad = R.createAclAdapter({capabilities:{authenticated:true,sameOrigin:true,queryableResponse:true},"
            "send:function(){ sends++; return '{}'; }});"
            "const results = input.map(function(x) { return ad.normalize(x); }); return {results:results, sends:sends};",
            parsed,
        )
        self.assertEqual(js_adapter["sends"], 0)
        self.assertEqual(js_adapter["results"], shell_outs, "JS adapter local refusal paths differ from Shell")

        # Production default: test hook is completely disabled.
        data = make_data(rows=[row(1, match="mac", mac=TV_MAC, mode=7, port="443")], probes=[probe("tv")])
        off = self.run_acl(data, extra_env={"FSS4_ACL_MODEL_OUT": "{scratch}/never.json"})
        self.assertEqual(off["tree_diff"], {"added": [], "removed": [], "modified": []})
        self.assertEqual(self.assert_envelope(off["out"])["storedRows"], 1)

        # FSS4_TEST_MODE=1 still rejects relative paths, traversal, existing targets and symlinks.
        neg_cases = [
            ("relative-model.json", None),
            ("{scratch}/../escaped.json", None),
            ("{scratch}/existing.json", lambda w, tp: (w / "scratch/existing.json").write_text("SENTINEL", encoding="utf-8")),
            ("{scratch}/link.json", self._make_symlink_target),
            ("{scratch}/escdir/model.json", self._make_escape_dir),
        ]
        for path, prep in neg_cases:
            r = self.run_acl(data, extra_env={"FSS4_TEST_MODE": "1", "FSS4_ACL_MODEL_OUT": path}, prepare=prep)
            self.assertEqual(self.assert_envelope(r["out"])["storedRows"], 1)
            self.assertEqual(r["tree_diff"], {"added": [], "removed": [], "modified": []}, path)
            self.assertEqual(r["spies"], "")
            self.assertEqual(r["stderr"], "")

        # Valid opt-in hook writes only inside TMPDIR, file mode 0600, live model input includes collected kv.
        live_kv = {"ss_acl_match_1": "mac", "ss_acl_mac_1": TV_MAC, "ss_acl_mode_1": "7", "ss_acl_port_1": "443"}
        live_data = make_data(kv=None, rows=None, probes=[probe("tv")])
        pos = self.run_acl(live_data, db_for_live=live_kv, check_clean=False,
                           extra_env={"FSS4_TEST_MODE": "1", "FSS4_ACL_MODEL_OUT": "{scratch}/model-in.json"})
        self.assertEqual(pos["rc"], 0)
        self.assertEqual(pos["stderr"], "")
        self.assertEqual(pos["spies"], "")
        self.assertTrue(all(op == "list" for op, _ in pos["ops"]))
        self.assertEqual(pos["tree_diff"], {"added": ["watched/scratch/model-in.json"], "removed": [], "modified": []})
        entry_kind, content, mode = pos["tree_after"]["watched/scratch/model-in.json"]
        self.assertEqual(entry_kind, "file")
        self.assertEqual(mode & 0o077, 0)
        hook_doc = json.loads(content.decode("utf-8"))
        self.assertEqual(hook_doc["kv"], live_kv)
        self.assertIsNone(hook_doc["rows"])

    @staticmethod
    def _make_symlink_target(watched: Path, tp: Path) -> None:
        (watched / "real-target.json").write_text("REAL", encoding="utf-8")
        os.symlink("../real-target.json", str(watched / "scratch/link.json"))

    @staticmethod
    def _make_escape_dir(watched: Path, tp: Path) -> None:
        outside = tp / "outside_target"
        outside.mkdir()
        os.symlink(str(outside), str(watched / "scratch/escdir"))

    def test_17_tree_diff_detects_new_files_and_review_case_parity(self):
        with tempfile.TemporaryDirectory(prefix="fss4_tree_unit_") as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            (root / "sub/keep").write_bytes(b"k")
            (root / "sub/gone").write_bytes(b"g")
            before = tree_snapshot(root)
            (root / "sub/new_dir").mkdir()
            (root / "sub/new_dir/new_file").write_bytes(b"new")
            (root / "sub/keep").write_bytes(b"changed")
            (root / "sub/gone").unlink()
            diff = tree_diff(before, tree_snapshot(root))
            self.assertEqual(diff["added"], ["sub/new_dir", "sub/new_dir/new_file"])
            self.assertEqual(diff["removed"], ["sub/gone"])
            self.assertEqual(diff["modified"], ["sub/keep"])

        # Parity across all new review behaviors (including disallowed drafts whose after stays safe).
        cases = []
        for e6 in (False, True):
            cases.append(make_data(
                rows=[row(1, rid="a", match="mac", mac=TV_MAC, mode=7, port="80,443", udp="1", quic="1"),
                      row(2, rid="b", match="ip_mac", ip=PHONE_IP, mac=PHONE_MAC, mode=2, port="80")],
                entry6=e6, probes=[probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)],
            ))
        base_rows = [row(1, rid="one", match="mac", mac=TV_MAC, mode=7, port="80,443", udp="1", quic="1"),
                     row(2, rid="two", match="mac", mac=PHONE_MAC, mode=2, port="80,443", udp="0", quic="1")]
        drafts = [
            {"op": "upsert", "index": 1, "position": None, "row": dict(base_rows[0], mode="2"), "defaults": None, "confirm": False},
            {"op": "upsert", "index": 1, "position": None, "row": dict(base_rows[0], quic="0"), "defaults": None, "confirm": False},
            {"op": "upsert", "index": 1, "position": None, "row": dict(base_rows[0], id="two"), "defaults": None, "confirm": False},
            {"op": "upsert", "index": 9, "position": None, "row": row(9, rid="three", match="mac", mac="02:00:00:00:00:99", mode="0", port="all"), "defaults": None, "confirm": False},
            {"op": "delete", "index": 1, "position": None, "row": None, "defaults": None, "confirm": False},
            {"op": "set_default", "index": 0, "position": None, "row": None, "defaults": defaults(mode="0", format="2", udp="0", quic="1", ports="80,443"), "confirm": False},
        ]
        for dr in drafts:
            cases.append(make_data(rows=base_rows, defaults=defaults(mode="follow", format="2"), mainMode=7,
                                   probes=[probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)], draft=dr))

        shell_envs = [self.run_acl(c)["out"] for c in cases]
        pp = subprocess.run(["sh", "-c", '. "$1"; fss4_acl_pure ".[] | compute_acl_normalize"', "sh", str(ACL_SH)],
                            input=json.dumps(cases).encode(), capture_output=True, timeout=120, env=dict(os.environ, FSS4_JQ_BIN=self.jq))
        self.assertEqual(pp.returncode, 0, pp.stderr.decode())
        pure_jq = [json.loads(line) for line in pp.stdout.decode().splitlines() if line.strip()]
        js = self.run_js(
            "return input.map(function(d) { var e = R.computeAclNormalizeEnvelope(d); return {env:e, pure:R.computeModel(d), ok:R.validateResponse(e)}; });",
            cases,
        )
        self.assertEqual(len(js), len(cases))
        for i, item in enumerate(js):
            self.assertTrue(item["ok"], f"response validator rejected case {i}")
            self.assertEqual(shell_envs[i], item["env"], f"review envelope mismatch {i}")
            self.assertEqual(pure_jq[i], item["pure"], f"review pure mismatch {i}")
            self.assert_shape(item["env"]["data"])

    def test_18_phase0_remediation_b1_m6_and_invalid_default_ports(self):
        # 108-B1: kv mode + draft upsert with row.id == None preserves existing row id ("acl_1") in both Shell and JS.
        kv = {
            "ss_acl_match_1": "mac", "ss_acl_mac_1": TV_MAC, "ss_acl_mode_1": "7", "ss_acl_port_1": "443",
            "ss_acl_match_2": "ip", "ss_acl_ip_2": "198.51.100.0/24", "ss_acl_mode_2": "2", "ss_acl_port_2": "80",
            "ss_basic_mode": "7",
        }
        b1_data = make_data(
            kv=kv, schema=2,
            probes=[probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)],
            draft={"op": "upsert", "index": 1, "position": None,
                   "row": row(1, rid=None, match="mac", mac=TV_MAC, mode="2", port="80,443"),
                   "defaults": None, "confirm": False},
        )
        sh_b1 = self.run_acl(b1_data)["out"]
        js_b1 = self.run_js("return R.computeAclNormalizeEnvelope(input);", b1_data)
        self.assertEqual(sh_b1, js_b1, "108-B1 kv+upsert(id=null) JS/Shell mismatch")
        d_b1 = self.assert_envelope(sh_b1)
        self.assert_shape(d_b1)
        self.assertTrue(d_b1["allowed"])
        self.assertEqual(d_b1["after"]["acl4"][0]["id"], "acl_1")
        self.assertEqual(d_b1["preview"]["candidateRows"][0]["id"], "acl_1")
        self.assertEqual(d_b1["after"]["acl4"][0]["effective"]["mode"], 2)

        # 108-M6a: quicBlocked is true for UDP/443 when blockQuic && mode != 0 even if UDP proxy is disabled; false for mode 0.
        m6_quic = make_data(
            rows=[
                row(1, rid="udpOff", match="mac", mac=TV_MAC, mode="7", port="443", udp="0", quic="1"),
                row(2, rid="bypass", match="mac", mac=PHONE_MAC, mode="0", port="all", udp="0", quic="1"),
            ],
            probes=[
                probe("tv", transport="udp", port=443),
                probe("phone", ip=PHONE_IP, mac=PHONE_MAC, transport="udp", port=443),
            ],
        )
        sh_q = self.run_acl(m6_quic)["out"]
        js_q = self.run_js("return R.computeAclNormalizeEnvelope(input);", m6_quic)
        self.assertEqual(sh_q, js_q, "108-M6a quicBlocked JS/Shell mismatch")
        dq = self.assert_envelope(sh_q)
        tv_q4 = decision(dq, "tv", "4")
        self.assertFalse(tv_q4["entered"])
        self.assertEqual(tv_q4["reason"], "UDP_DISABLED")
        self.assertTrue(tv_q4["effective"]["quicBlocked"], "UDP/443 with blockQuic=true and mode!=0 must set quicBlocked=true")
        ph_q4 = decision(dq, "phone", "4")
        self.assertFalse(ph_q4["effective"]["quicBlocked"], "mode 0 bypass must not block QUIC")

        # 108-M6b: ext_decision_base is restricted to IPv4 TCP only (IPv6 or UDP on router -> not_entered / EXT_IPV4_TCP_ONLY).
        m6_ext = make_data(
            rows=[row(1, rid="r1", match="ip", ip=TV_IP, mode="7", port="all", udp="1", quic="0")],
            probes=[
                probe("rTcp", entry="router", transport="tcp", port=443),
                probe("rUdp", entry="router", transport="udp", port=443),
            ],
        )
        sh_e = self.run_acl(m6_ext)["out"]
        js_e = self.run_js("return R.computeAclNormalizeEnvelope(input);", m6_ext)
        self.assertEqual(sh_e, js_e, "108-M6b ext IPv4 TCP-only JS/Shell mismatch")
        de = self.assert_envelope(sh_e)
        self.assertTrue(decision(de, "rTcp", "4")["entered"])
        self.assertEqual(decision(de, "rTcp", "4")["result"], "ext_policy")
        for pid, fam in (("rTcp", "6"), ("rUdp", "4"), ("rUdp", "6")):
            dec_x = decision(de, pid, fam)
            self.assertFalse(dec_x["entered"], (pid, fam))
            self.assertEqual((dec_x["outcome"], dec_x["reason"], dec_x["result"]), ("not_entered", "EXT_IPV4_TCP_ONLY", "not_entered"))

        # 108-M6c: dns_eval checks entry6=false BEFORE missing MAC -> ENTRY6_DISABLED / predicted (not DEVICE_SOURCE_UNKNOWN).
        m6_dns = make_data(
            rows=[row(1, rid="r1", match="mac", mac=TV_MAC, mode="7", port="443")],
            entry6=False,
            probes=[probe("noMac", mac="")],
        )
        sh_d = self.run_acl(m6_dns)["out"]
        js_d = self.run_js("return R.computeAclNormalizeEnvelope(input);", m6_dns)
        self.assertEqual(sh_d, js_d, "108-M6c dns_eval entry6-before-mac JS/Shell mismatch")
        dd = self.assert_envelope(sh_d)
        d6 = decision(dd, "noMac", "6")
        self.assertEqual((d6["dns"]["reason"], d6["dns"]["evidence"], d6["dns"]["hijack"]), ("ENTRY6_DISABLED", "predicted", False))

        # Minor: invalid defaults.ports does not crash jq tonumber in port_in_ports or acl_change; JS == Shell.
        bad_def_ports = make_data(
            rows=[],
            defaults=defaults(mode="follow", format="2", udp="0", quic="1", ports="not_a_port"),
            mainMode=7,
            probes=[probe("tv"), probe("phone", ip=PHONE_IP, mac=PHONE_MAC)],
            draft={"op": "upsert", "index": 1, "position": 0,
                   "row": row(1, rid="tv", match="mac", mac=TV_MAC, mode="7", port="443"),
                   "defaults": None, "confirm": False},
        )
        sh_bp = self.run_acl(bad_def_ports)["out"]
        js_bp = self.run_js("return R.computeAclNormalizeEnvelope(input);", bad_def_ports)
        self.assertEqual(sh_bp, js_bp, "invalid defaults.ports JS/Shell mismatch")
        dbp = self.assert_envelope(sh_bp)
        self.assert_shape(dbp)
        self.assertFalse(dbp["allowed"])
        self.assertEqual(dbp["reason"], "IMPACT_UNKNOWN")


if __name__ == "__main__":
    unittest.main()

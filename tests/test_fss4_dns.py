#!/usr/bin/env python3
from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TXN_SH = ROOT / "fancyss/scripts/ss_fss4_txn.sh"
EXEC_SH = ROOT / "fancyss/scripts/ss_fss4_exec.sh"
DNS_SH = ROOT / "fancyss/scripts/ss_fss4_dns.sh"
CHANGE_SH = ROOT / "fancyss/scripts/ss_fss4_change.sh"

EPOCH_R12 = {
    "bootId": "B1", "wanEpoch": 4, "runEpoch": 7, "savedRevision": 12, "loadedRevision": 12,
    "resourceDigest": "rules1", "capabilityDigest": "cap1",
}
PLAN_KEYS = [
    "baseRevision", "epoch", "op", "scope", "changes", "planId", "inputDigest",
    "effects", "untouched", "snapshotId", "expiresAt", "ttlSec",
]
RECEIPT_KEYS = [
    "requestId", "state", "savedRevision", "loadedRevision", "bootId", "wanEpoch", "runEpoch",
    "components", "guardState", "rollback", "nextAction", "failure",
]
FAULT_KEYS = ["code", "path", "retry", "writes", "requestId", "expected", "observed"]
COMP_STATES = {"pending", "unchanged", "verified", "restored", "failed", "unknown", "skipped"}
STAGE_OUTCOMES = {"intent", "ok", "readback", "failed", "compensated", "unverified"}
T0 = 1790000000

PW_MARKER = "NodeSecretPassword-7701"
UUID_MARKER = "NodeUuidSecret-9902"
URL_MARKER = "https://sub.example.invalid/very-secret-token-5501"
SOURCE_SECRET_LABEL = "https://sub.example.invalid/secret-source-path-8803"

APPLET_NAMES = (
    "sha256sum", "awk", "mktemp", "cat", "chmod", "rm", "mkdir", "cp", "mv",
    "stat", "sync", "flock", "sleep", "head", "df", "sort", "wc", "tr", "sed",
)
SPY_NAMES = (
    "dbus", "dummy_script.sh", "service", "rc_service", "systemctl", "iptables", "ip6tables",
    "nft", "logger", "ssconfig.sh", "crontab", "cru", "node-tool", "sub-tool", "xray",
    "chinadns-ng", "smartdns", "dnsmasq", "unbound", "pdnsd", "stubby", "nslookup", "dig",
    "host", "drill", "resolvectl", "curl", "wget", "ping", "ping6", "ss", "netstat", "lsof",
    "ip", "ipset", "doggo", "kdig",
)


def compact(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def canon_sha256(doc) -> str:
    s = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def node_doc(nid: int, server: str, ident: str | None = None, airport: str = "", front: str = "") -> dict:
    d = {
        "_id": str(nid), "type": "4", "name": f"n{nid}", "server": server, "port": "443",
        "password": f"{PW_MARKER}-{nid}", "xray_uuid": f"{UUID_MARKER}-{nid}",
        "_identity": ident or f"u{nid}", "_source": "local",
    }
    if airport:
        d["_airport_identity"] = airport
    if front:
        d["_dialer_proxy"] = front
    return d


def make_store(schema: int = 2, dns: str = "1", **kw) -> dict:
    nodes = {
        2: node_doc(2, "n2.dual.example.invalid", "u2", "airA", "41"),
        8: node_doc(8, "n8.dual.example.invalid", "u8"),
        41: node_doc(41, "n41.front.example.invalid", "u41", "airA"),
        42: node_doc(42, "n42.purev6.example.invalid", "u42"),
        77: node_doc(77, "198.51.100.77", "u77"),  # literal IP node server: not a domain group entry
    }
    order = ["2", "8", "41", "42", "77"]
    kv = {
        "ss_basic_mode": "7", "ss_basic_dns_plan": str(dns), "ss_basic_password": PW_MARKER,
        "ss_basic_subscription_url": URL_MARKER, "ss_basic_node_ipv4_only": "0",
        "ss_basic_proxy_ipv6": "1", "ss_basic_proxy_ipv6_outbound": "follow",
        "ss_basic_shunt_default_node": "2", "ss_basic_shunt_default_dialer_node": "",
        "ss_basic_chng_china_dns_1_chk": "1", "ss_basic_chng_china_net_1_typ": "UDP",
        "ss_basic_chng_china_udp_1_opt": "192.0.2.53",
        "ss_basic_chng_trust_dns_1_chk": "1", "ss_basic_chng_trust_net_1_typ": "DoT",
        "ss_basic_chng_trust_dot_1_usr": "dns-trust.example.invalid",
    }
    if schema == 2:
        kv.update({"fss_data_schema": "2", "fss_node_order": ",".join(order), "fss_node_current": "2",
                   "fss_node_next_id": "78"})
        for nid, nd in nodes.items():
            kv[f"fss_node_{nid}"] = compact(nd)
    else:
        kv.update({"ssconf_basic_node": "2", "ss_failover_s4_3": "8"})
        for nid, nd in nodes.items():
            for k, v in nd.items():
                kv[f"ssconf_basic_{k}_{nid}"] = str(v)
    ep = dict(EPOCH_R12, savedRevision=12, loadedRevision=12)
    st = {
        "schema": schema, "snapshotId": "R12", "savedRevision": 12, "loadedRevision": 12,
        "epoch": ep, "kv": kv, "loadedKv": {"ss_basic_dns_plan": str(dns)},
    }
    for k, v in kw.items():
        st[k] = v
    return st


def base_scope_state() -> dict:
    return {
        "businessDomains": ["video.invalid"],
        "businessIPv6": {"enabled": True, "policy6": "follow", "aaaa": "keep"},
        "upstreams": {
            "chn": [{"proto": "udp", "address": "192.0.2.53", "port": 53}],
            "gfw": [{"proto": "tls", "address": "dns-trust.example.invalid", "port": 853}],
        },
        "answers": {
            "n2.dual.example.invalid": {"A": ["203.0.113.2"], "AAAA": ["2001:db8::2"]},
            "n8.dual.example.invalid": {"A": ["203.0.113.8"], "AAAA": ["2001:db8::8"]},
            "n41.front.example.invalid": {"A": ["203.0.113.41"], "AAAA": ["2001:db8::41"]},
            "n42.purev6.example.invalid": {"A": [], "AAAA": ["2001:db8::42"]},
            "video.invalid": {"A": ["198.51.100.10"], "AAAA": ["2001:db8::99"]},
            "dns-trust.example.invalid": {"A": ["192.0.2.53"], "AAAA": ["2001:db8::53"]},
        },
        "bootstrap": {"dns-trust.example.invalid": {"A": ["192.0.2.53"], "ok": True}},
        "listeners": {"udp": True, "tcp": True},
    }


def preview_req(base_rev: int, epoch: dict, changes=None, scope=("dns.apply",), op: str = "apply", **kw) -> dict:
    d = {
        "baseRevision": base_rev, "epoch": copy.deepcopy(epoch), "op": op, "scope": list(scope),
        "changes": changes if changes is not None else [], "inputHandle": None, "grantId": None,
    }
    d.update(kw)
    return {"v": 1, "method": "change.preview", "kind": "request", "data": d}


def confirm_req(plan: dict, rid: str) -> dict:
    return {"v": 1, "method": "change.confirm", "kind": "request",
            "data": {"planId": plan["planId"], "requestId": rid, "inputDigest": plan["inputDigest"]}}


def query_req(rid: str) -> dict:
    return {"v": 1, "method": "change.query", "kind": "request", "data": {"requestId": rid}}


def tree_snapshot(base: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if not base.exists():
        return out
    for p in sorted(base.rglob("*")):
        rel = p.relative_to(base).as_posix()
        if p.is_symlink():
            out[rel + "@"] = os.readlink(p).encode()
        elif p.is_file():
            out[rel] = p.read_bytes()
        elif p.is_dir():
            out[rel + "/"] = b""
    return out


def canon_sha256_store(store_path: Path) -> str:
    # Canonical full store hash used by router (FSS4_STORE_JQ projection). Compute via jq in sandbox shell tests
    # or fall back to FSS4_STORE_HASH semantics through canonical projection.
    doc = json.loads(store_path.read_text(encoding="utf-8"))
    lrev = doc["loadedRevision"] if doc["loadedRevision"] is not None else doc["epoch"]["loadedRevision"]
    dns = doc["kv"].get("ss_basic_dns_plan", "1")
    proj = {
        "savedRevision": doc["savedRevision"],
        "loadedRevision": lrev,
        "epoch": doc["epoch"],
        "kv": doc["kv"],
        "loadedKv": doc["loadedKv"],
        "snapshotId": doc["snapshotId"],
        "dnsBefore": dns,
        "loadedDns": doc["loadedKv"]["ss_basic_dns_plan"],
    }
    return hashlib.sha256(json.dumps(proj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def atomic_json_write(path: Path, doc) -> None:
    tmp = path.parent / f".atomic-{os.getpid()}-{time.time_ns()}.json"
    tmp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    tmp.chmod(0o600)
    os.replace(tmp, path)


class Scenario:
    def __init__(self, outer: Path, jq_bin: str, sha_bin: str, busybox: str,
                 schema: int = 2, store_doc: dict | None = None, ss_doc: dict | None = None,
                 use_applets: bool = False):
        self.dir = outer
        self.dir.mkdir(parents=True, exist_ok=True)
        self.store = self.dir / "restricted-store.json"
        self.store.write_text(json.dumps(store_doc or make_store(schema), ensure_ascii=False), encoding="utf-8")
        self.store.chmod(0o600)
        self.ss_file = self.dir / "scope-state.json"
        self.ss_file.write_text(json.dumps(base_scope_state() if ss_doc is None else ss_doc, ensure_ascii=False), encoding="utf-8")
        self.ss_file.chmod(0o600)
        self.txn = self.dir / "restricted" / "txn-v1"
        self.lock = self.dir / "run-lock" / "fss4.writer"
        self.lock.parent.mkdir(mode=0o700)
        self.operator_file = self.dir / "operator.json"
        self.operator_file.write_text('{"operatorId":"op-alpha"}', encoding="utf-8")
        self.operator_file.chmod(0o600)
        self.scratch = self.dir / "scratch"
        self.scratch.mkdir(mode=0o700)

        self.spies_log = self.dir / "spies.log"
        self.spies_log.write_bytes(b"")
        self.jq_trace = self.dir / "jq.argv"
        self.jq_trace.write_bytes(b"")
        self.sha_trace = self.dir / "sha.argv"
        self.sha_trace.write_bytes(b"")
        self.bin_dir = self.dir / "bin_spy"
        self.bin_dir.mkdir()
        for spy in SPY_NAMES:
            p = self.bin_dir / spy
            p.write_text(f'#!/bin/sh\nprintf "%s $*\\n" "{spy}" >> "{self.spies_log.as_posix()}"\nexit 0\n', encoding="utf-8")
            p.chmod(0o755)

        self.busybox = busybox
        self.use_applets = use_applets
        self.applet_bin = self.dir / "bin_applet"
        applet_set: set[str] = set()
        if use_applets:
            self.applet_bin.mkdir()
            applet_set = set(subprocess.run([busybox, "--list"], capture_output=True, text=True, check=True).stdout.split())
            for name in APPLET_NAMES:
                if name in applet_set:
                    (self.applet_bin / name).symlink_to(busybox)

        sha_target = (self.applet_bin / "sha256sum") if (use_applets and "sha256sum" in applet_set) else sha_bin
        sha_wrap = self.dir / "sha_wrap.sh"
        sha_wrap.write_text(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done >> " + f'"{self.sha_trace.as_posix()}"\n'
            'printf "%s\\0" "--END--" >> ' + f'"{self.sha_trace.as_posix()}"\n' +
            f'exec "{sha_target}" "$@"\n', encoding="utf-8")
        sha_wrap.chmod(0o755)

        jq_wrap = self.dir / "jq_wrap.sh"
        jq_wrap.write_text(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done >> " + f'"{self.jq_trace.as_posix()}"\n'
            'printf "%s\\0" "--END--" >> ' + f'"{self.jq_trace.as_posix()}"\n' +
            f'exec "{jq_bin}" "$@"\n', encoding="utf-8")
        jq_wrap.chmod(0o755)

        path_entries = [self.bin_dir.as_posix()]
        if use_applets:
            path_entries.append(self.applet_bin.as_posix())
        path_entries.append(os.environ.get("PATH", "/usr/bin:/bin"))
        self.env = {
            "PATH": ":".join(path_entries), "LC_ALL": "C", "TMPDIR": self.scratch.as_posix(),
            "FSS4_JQ_BIN": jq_wrap.as_posix(), "FSS4_SHA256SUM_BIN": sha_wrap.as_posix(),
            "FSS4_MOCK_STORE_FILE": self.store.as_posix(), "FSS4_TXN_DIR": self.txn.as_posix(),
            "FSS4_LOCK_FILE": self.lock.as_posix(), "FSS4_OPERATOR_FILE": self.operator_file.as_posix(),
            "FSS4_PREVIEW_NOW_EPOCH": str(T0), "FSS4_CHANGE_SH": CHANGE_SH.as_posix(),
            "FSS4_TEST_MODE": "1", "FSS4_LEGACY_LOCK_FILES": "",
            "FSS4_MOCK_SCOPE_STATE_FILE": self.ss_file.as_posix(),
        }
        self.jq_bin = jq_bin
        self.sha_bin = sha_bin

    def shell_prefix(self, shell: str = "default") -> list[str]:
        if shell == "sh" or not self.busybox:
            return ["sh"] if shell != "busybox" else [self.busybox, "ash"]
        return [self.busybox, "ash"]

    def run_plugin_shell(self, body: str, extra_env: dict | None = None, timeout: int = 60) -> dict:
        env = dict(self.env)
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = str(v)
        cmd = self.shell_prefix() + ["-c", body, "sh", str(DNS_SH), str(EXEC_SH), str(TXN_SH)]
        proc = subprocess.run(cmd, capture_output=True, env=env, timeout=timeout)
        assert self.spies_log.read_bytes() == b"", f"forbidden real command called: {self.spies_log.read_bytes()!r}"
        return {"rc": proc.returncode, "stdout": proc.stdout.decode("utf-8", errors="replace"),
                "stderr": proc.stderr.decode("utf-8", errors="replace")}

    def register(self, via: str = "exec") -> dict:
        if via == "plugin":
            r = subprocess.run(self.shell_prefix() + [str(DNS_SH), "register"], env=self.env, capture_output=True, text=True, timeout=30)
        else:
            r = subprocess.run(
                self.shell_prefix() + [str(EXEC_SH), "register", "dns.apply", str(DNS_SH),
                                       "fss4_dns_exec", "fss4_dns_preview", "fss4_dns_precheck"],
                env=self.env, capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, f"register failed: {r.stdout} {r.stderr}"
        assert json.loads(r.stdout) == {"ok": True}
        assert self.spies_log.read_bytes() == b""
        return json.loads(r.stdout)

    def call(self, method: str, req=None, *, extra_env: dict | None = None, unset_env: tuple[str, ...] = (),
             shell: str = "default", sourced: bool = False, cli_script: Path | None = None,
             cli_args: list[str] | None = None, raw_stdin: str | None = None, timeout: int = 60) -> dict:
        env = dict(self.env)
        for k in unset_env:
            env.pop(k, None)
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = str(v)
        prefix = self.shell_prefix(shell)
        if cli_script is not None:
            if cli_args is not None:
                cmd = prefix + [str(cli_script)] + [str(a) for a in cli_args]
                payload = (raw_stdin if raw_stdin is not None else (json.dumps(req) if req is not None else "")).encode()
            else:
                cmd = prefix + [str(cli_script)]
                payload = (raw_stdin if raw_stdin is not None else (json.dumps(req) if req is not None else "")).encode()
        elif sourced:
            body = f'. "$1"; . "$2"; case "$3" in change.preview) fss4_txn_preview ;; change.confirm) fss4_txn_confirm ;; change.query) fss4_txn_query ;; esac'
            cmd = prefix + ["-c", body, "sh", str(TXN_SH), str(EXEC_SH), method]
            payload = json.dumps(req).encode()
        else:
            cmd = prefix + [str(TXN_SH), method]
            payload = json.dumps(req).encode()
        proc = subprocess.run(cmd, input=payload, capture_output=True, env=env, timeout=timeout)
        assert self.spies_log.read_bytes() == b"", f"forbidden real command called: {self.spies_log.read_bytes()!r}"
        out = None
        if proc.stdout.strip():
            try:
                out = json.loads(proc.stdout.decode("utf-8"))
            except Exception:
                out = None
        return {"rc": proc.returncode, "raw": proc.stdout.decode("utf-8", errors="replace"),
                "stderr": proc.stderr.decode("utf-8", errors="replace"), "out": out}

    def plugin_cli(self, subcmd: str, payload=None, shell: str = "default") -> dict:
        r = self.call("", payload, cli_script=DNS_SH, cli_args=[subcmd], shell=shell)
        return r

    def preview(self, changes=None, *, extra_env: dict | None = None, unset_env: tuple[str, ...] = (),
                sourced: bool = False, **kw) -> dict:
        st = self.read_store()
        changes = changes if changes is not None else []
        return self.call("change.preview", preview_req(st["savedRevision"], st["epoch"], changes, **kw),
                         extra_env=extra_env, unset_env=unset_env, sourced=sourced)

    def confirm(self, plan: dict, rid: str, **kw) -> dict:
        return self.call("change.confirm", confirm_req(plan, rid), **kw)

    def query(self, rid: str, **kw) -> dict:
        return self.call("change.query", query_req(rid), **kw)

    def read_store(self) -> dict:
        return json.loads(self.store.read_text(encoding="utf-8"))

    def write_store(self, doc: dict) -> None:
        atomic_json_write(self.store, doc)

    def read_ss(self) -> dict:
        return json.loads(self.ss_file.read_text(encoding="utf-8"))

    def write_ss(self, doc: dict) -> None:
        atomic_json_write(self.ss_file, doc)

    def runtime_summary(self) -> dict | None:
        f = self.txn / "dns-runtime.json"
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None

    def task_by_rid(self, rid: str) -> dict | None:
        f = self.txn / "tasks" / (hashlib.sha256(rid.encode()).hexdigest() + ".json")
        return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None

    def executor_runs(self) -> int:
        f = self.txn / "executor.json"
        return json.loads(f.read_text(encoding="utf-8"))["runs"] if f.exists() else 0

    def assert_clean_modes(self, tc: unittest.TestCase, check_scratch: bool = True) -> None:
        if self.txn.exists():
            for root_dir, dirs, files in os.walk(self.txn, followlinks=False):
                rp = Path(root_dir)
                tc.assertFalse(rp.is_symlink())
                tc.assertEqual(stat.S_IMODE(rp.stat().st_mode), 0o700, f"dir mode {rp}")
                for dn in dirs:
                    dp = rp / dn
                    tc.assertFalse(dp.is_symlink())
                    tc.assertEqual(stat.S_IMODE(dp.stat().st_mode), 0o700)
                for fn in files:
                    fp = rp / fn
                    tc.assertFalse(fp.is_symlink(), f"symlink {fp}")
                    tc.assertFalse(fn.startswith(".tmp."), f"temp leftover {fp}")
                    tc.assertEqual(stat.S_IMODE(fp.stat().st_mode), 0o600, f"file mode {fp}: {oct(stat.S_IMODE(fp.stat().st_mode))}")
        tc.assertEqual(self.store.stat().st_mode & 0o777, 0o600)
        tc.assertEqual(self.ss_file.stat().st_mode & 0o777, 0o600)
        if check_scratch:
            leftovers = list(self.scratch.iterdir())
            tc.assertEqual(leftovers, [], f"scratch not clean: {leftovers}")
        self.assert_no_secrets_in_journal(tc)

    def assert_no_secrets_in_journal(self, tc: unittest.TestCase) -> None:
        markers = (PW_MARKER.encode(), UUID_MARKER.encode(), URL_MARKER.encode(), SOURCE_SECRET_LABEL.encode())
        files: list[Path] = []
        if self.txn.exists():
            files.extend(p for p in self.txn.rglob("*") if p.is_file()
                         and "/recovery/preimage-" not in p.as_posix() and "/exec-work/" not in p.as_posix())
        files.append(self.txn / "dns-runtime.json")
        for f in files:
            if f.exists():
                data = f.read_bytes()
                for m in markers:
                    tc.assertNotIn(m, data, f"secret marker leaked into {f}")
        jq_argv = self.jq_trace.read_bytes()
        for m in markers:
            tc.assertNotIn(m, jq_argv, f"secret marker in jq argv")


class Fss4DnsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if os.name != "posix":
            raise unittest.SkipTest("requires Linux/POSIX with flock")
        cls.jq_bin = shutil.which(os.environ.get("FSS4_JQ_BIN", "jq") or "jq") or ""
        if not cls.jq_bin or not Path(cls.jq_bin).exists():
            raise unittest.SkipTest("jq is required")
        cls.sha_bin = os.environ.get("FSS4_SHA256SUM_BIN") or shutil.which("sha256sum") or ""
        cls.busybox = os.environ.get("FSS_TEST_BUSYBOX", "")
        if cls.busybox and not Path(cls.busybox).exists():
            raise unittest.SkipTest(f"busybox not found: {cls.busybox}")
        cls.use_applets = os.environ.get("FSS4_BUSYBOX_APPLETS") == "1"
        if cls.use_applets and not cls.busybox:
            raise unittest.SkipTest("applets mode requires FSS_TEST_BUSYBOX")
        if shutil.which("flock") is None:
            raise unittest.SkipTest("flock required")

    def setUp(self) -> None:
        self._tmps: list[tempfile.TemporaryDirectory] = []

    def tearDown(self) -> None:
        for t in self._tmps:
            t.cleanup()

    def make_sandbox(self, name: str = "s", register: bool = True, **kw) -> Scenario:
        use_applets = kw.pop("use_applets", self.use_applets)
        bb = kw.pop("busybox", self.busybox)
        td = tempfile.TemporaryDirectory(prefix=f"fss4_dns_{name}_")
        self._tmps.append(td)
        sc = Scenario(Path(td.name), self.jq_bin, self.sha_bin, bb, use_applets=use_applets, **kw)
        if register:
            sc.register(via="plugin" if name.endswith("_pl") else "exec")
        return sc

    def assert_fault(self, out: dict, code: str, method: str = "change.preview", path_prefix: str | None = None,
                     writes=0) -> dict:
        self.assertIsNotNone(out, "expected JSON output")
        self.assertEqual(out.get("v"), 1)
        self.assertEqual(out.get("method"), method)
        self.assertEqual(out.get("kind"), "error", json.dumps(out, ensure_ascii=False))
        d = out["data"]
        self.assertEqual(sorted(d.keys()), sorted(FAULT_KEYS))
        self.assertEqual(d["code"], code, json.dumps(d, ensure_ascii=False))
        if code != "CONFLICT" or writes == 0:
            self.assertEqual(d["writes"], writes)
        if path_prefix is not None:
            self.assertTrue(d["path"].startswith(path_prefix), f"{d['path']} !~ {path_prefix}")
        return d

    def assert_receipt(self, out: dict, method: str = "change.confirm", state: str | None = None,
                       saved: int | None = None, loaded=...) -> dict:
        self.assertIsNotNone(out, "expected JSON output")
        self.assertEqual(out.get("v"), 1)
        self.assertEqual(out.get("method"), method)
        self.assertEqual(out.get("kind"), "response", json.dumps(out, ensure_ascii=False))
        r = out["data"]
        self.assertEqual(sorted(r.keys()), sorted(RECEIPT_KEYS))
        self.assertIn(r["state"], ("accepted", "saved", "loading", "loaded", "saved_only", "old_running", "failed", "protected", "unknown"))
        if state is not None:
            self.assertEqual(r["state"], state, json.dumps(r, ensure_ascii=False))
        if saved is not None:
            self.assertEqual(r["savedRevision"], saved)
        if loaded is not ...:
            self.assertEqual(r["loadedRevision"], loaded)
        self.assertTrue(r["components"] and all(v in COMP_STATES for v in r["components"].values()))
        self.assertIn(r["guardState"], ("unchanged", "active", "restored", "unknown"))
        self.assertIn(r["rollback"], ("not_required", "verified", "restored", "unavailable", "failed", "not_attempted"))
        self.assertIn(r["nextAction"], ("none", "apply", "query", "reconcile", "preview", "repair"))
        if r["failure"] is not None:
            self.assertEqual(sorted(r["failure"].keys()), sorted(["code", "path"]))
        if r["state"] == "loaded":
            self.assertIsNotNone(r["loadedRevision"])
            self.assertEqual(r["loadedRevision"], r["savedRevision"])
            self.assertEqual(r["nextAction"], "none")
        return r

    def assert_plan(self, out: dict) -> dict:
        self.assertEqual(out.get("kind"), "response", json.dumps(out, ensure_ascii=False))
        p = out["data"]
        self.assertEqual(sorted(p.keys()), sorted(PLAN_KEYS))
        self.assertEqual(p["scope"], ["dns.apply"])
        self.assertEqual(p["op"], "apply")
        self.assertTrue(p["planId"].startswith("P") and len(p["planId"]) <= 128)
        self.assertRegex(p["inputDigest"], r"^[0-9a-f]{64}$")
        self.assertNotIn("inputHandle", p)
        self.assertNotIn("grantId", p)
        self.assertEqual(p["ttlSec"], 300)
        self.assertTrue(p["effects"] and "reload_dns" in p["effects"])
        self.assertIn("businessIPv6", p["untouched"])
        self.assertIn("firewall", p["untouched"])
        return p

    def pure_compile(self, sc: Scenario, store: dict | None = None, ss: dict | None = None,
                     changes=None, shell: str = "default") -> dict:
        store = store or sc.read_store()
        ss = ss if ss is not None else sc.read_ss()
        payload = {"store": store, "scopeState": ss, "req": {"changes": changes or [], "epoch": store["epoch"]}}
        r = sc.plugin_cli("compile", payload, shell=shell)
        self.assertEqual(r["rc"], 0, r["stderr"])
        return json.loads(r["raw"])

    def pure_event(self, sc: Scenario, state: dict, events: list, context: dict, shell: str = "default") -> dict:
        r = sc.plugin_cli("event", {"state": state, "events": events, "context": context}, shell=shell)
        self.assertEqual(r["rc"], 0, r["stderr"])
        return json.loads(r["raw"])

    def pure_node_lookup(self, sc: Scenario, inp: dict) -> dict:
        r = sc.plugin_cli("node-lookup", inp)
        self.assertEqual(r["rc"], 0, r["stderr"])
        return json.loads(r["raw"])

    def start_hold_and_kill(self, sc: Scenario, plan: dict, rid: str, hold_stage: str) -> None:
        token = sc.dir / f"hold_{rid}_{time.time_ns()}.token"
        env = dict(sc.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE=hold_stage, FSS4_TEST_MODE="1")
        cmd = sc.shell_prefix() + [str(TXN_SH), "change.confirm"]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, start_new_session=True)
        proc.stdin.write(json.dumps(confirm_req(plan, rid)).encode())
        proc.stdin.close()
        proc.stdin = None
        deadline = time.time() + 25
        while not Path(str(token) + ".ready").exists():
            if proc.poll() is not None:
                out = proc.stdout.read()
                err = proc.stderr.read()
                self.fail(f"holder exited early rc={proc.returncode} out={out!r} err={err!r}")
            if time.time() > deadline:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                self.fail("hold stage timeout")
            time.sleep(0.05)
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=10)
        proc.stdout.close()
        proc.stderr.close()
        time.sleep(0.05)

    # ---- Tests ----

    def test_01_register_and_scope_and_preview_readonly(self) -> None:
        sc = self.make_sandbox("unreg", register=False)
        r = sc.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])
        self.assert_fault(r["out"], "SCOPE_DENIED", "change.preview", "scope.0")
        self.assertFalse(sc.txn.exists(), "unregistered preview must not create txn dir")
        self.assertEqual(sc.executor_runs(), 0)

        sc.register("plugin")
        sc.register("exec")
        key = hashlib.sha256(b"dns.apply").hexdigest()
        reg_file = sc.txn / "executors" / f"{key}.json"
        self.assertTrue(reg_file.is_file())
        reg = json.loads(reg_file.read_text())
        self.assertEqual(reg["kind"], "fss4-exec-registration")
        self.assertEqual(reg["scope"], "dns.apply")
        self.assertEqual(reg["func"], "fss4_dns_exec")
        self.assertEqual(reg["previewFunc"], "fss4_dns_preview")
        self.assertEqual(reg["precheckFunc"], "fss4_dns_precheck")

        # dns.plan remains native and cannot be overridden.
        rp = subprocess.run(["sh", str(EXEC_SH), "register", "dns.plan", str(DNS_SH), "fss4_dns_exec"],
                            env=sc.env, capture_output=True, text=True)
        self.assertNotEqual(rp.returncode, 0)
        self.assertEqual(rp.stdout.strip(), '{"ok":false,"code":"SCOPE_DENIED"}')
        self.assertFalse(subprocess.run(["sh", str(DNS_SH), "register", "dns.plan"], env=sc.env,
                                        capture_output=True).returncode == 0)

        st_bytes = sc.store.read_bytes()
        ss_bytes = sc.ss_file.read_bytes()
        for bad_scope, path_p in ((["unknown.scope"], "scope.0"), (["dns.apply", "dns.plan"], "scope.1"), ([], "scope")):
            rr = sc.preview(scope=bad_scope)
            self.assert_fault(rr["out"], "SCOPE_DENIED", "change.preview", path_p)

        ch = [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]
        pv = sc.preview(ch)
        p = self.assert_plan(pv["out"])
        self.assertEqual(p["baseRevision"], 12)
        self.assertEqual(p["snapshotId"], "R12")
        self.assertIsNotNone(p["expiresAt"])
        # read-only business state + preimage persisted by router
        self.assertEqual(sc.store.read_bytes(), st_bytes)
        self.assertEqual(sc.ss_file.read_bytes(), ss_bytes)
        self.assertFalse((sc.txn / "guard.json").exists())
        self.assertEqual(sc.executor_runs(), 0)
        self.assertFalse((sc.txn / "tasks" / "dummy.json").exists())
        rec = json.loads((sc.txn / "recovery" / f"{p['planId']}.json").read_text())
        self.assertTrue(rec["verified"])
        self.assertEqual(rec["scope"], "dns.apply")
        pd = sc.txn / "recovery" / rec["preimageDataFile"]
        self.assertTrue(pd.is_file())
        self.assertEqual(hashlib.sha256(pd.read_bytes()).hexdigest(), rec["preimageDigest"])
        sc.assert_clean_modes(self)

    def test_02_preview_validation_conflict_and_low_space(self) -> None:
        sc = self.make_sandbox("val")
        for kw, code in [
            ({"op": "save"}, "INVALID_REQUEST"),
            ({"inputHandle": "Fabc"}, "INVALID_REQUEST"),
            ({"changes": [{"field": "ss_basic_dns_plan", "before": "1", "after": "3"}]}, "INVALID_INPUT"),
            ({"changes": [{"field": "ss_basic_mode", "before": "7", "after": "1"}]}, "SCOPE_DENIED"),
            ({"changes": [{"field": "ss_basic_dns_plan", "before": "2", "after": "2"}]}, "CONFLICT"),
        ]:
            r = sc.preview(**kw)
            self.assert_fault(r["out"], code, "change.preview")
        dup_changes = [
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
            {"field": "ss_basic_dns_plan", "before": "1", "after": "1"},
        ]
        self.assert_fault(sc.preview(dup_changes)["out"], "INVALID_REQUEST", "change.preview")

        st = sc.read_store()
        bad_ep = dict(st["epoch"], wanEpoch=99)
        r = sc.call("change.preview", preview_req(st["savedRevision"], bad_ep))
        self.assert_fault(r["out"], "CONFLICT", "change.preview", "epoch.wanEpoch")
        bad_br = preview_req(st["savedRevision"] + 5, st["epoch"])
        self.assert_fault(sc.call("change.preview", bad_br)["out"], "CONFLICT", "change.preview", "baseRevision")

        # Raw duplicate key and extra top-level key rejected.
        raw_dup = json.dumps(preview_req(12, st["epoch"])).replace('"baseRevision": 12', '"baseRevision": 12, "baseRevision": 12', 1)
        dup_r = subprocess.run(["sh", str(TXN_SH), "change.preview"], input=raw_dup.encode(),
                               capture_output=True, env=sc.env, timeout=30)
        self.assert_fault(json.loads(dup_r.stdout), "INVALID_REQUEST", "change.preview")
        extra = preview_req(12, st["epoch"], extraKey=1)
        self.assert_fault(sc.call("change.preview", extra)["out"], "INVALID_REQUEST", "change.preview")

        self.assert_fault(sc.preview(extra_env={"FSS4_FAULT": "low_space"})["out"], "NO_SPACE", "change.preview")
        self.assert_fault(sc.preview(extra_env={"FSS4_FREE_BYTES": "1"})["out"], "NO_SPACE", "change.preview")
        self.assertEqual(sc.read_store()["savedRevision"], 12)
        sc.assert_clean_modes(self)

    def test_03_two_plans_cold_equivalence_and_ipv6_isolation(self) -> None:
        for plan_val, plan_name in (("1", "chinadns-ng"), ("2", "smartdns")):
            with self.subTest(plan=plan_val):
                ss = base_scope_state()
                ss["sources"] = [
                    {"id": "d1", "kind": "node", "domain": "dedup.example.invalid", "source": "subD",
                     "group": "airport_airD", "upstream": "tls://dot-d.example.invalid"},
                ]
                ss["bootstrapTargets"] = ["dot-d.example.invalid"]
                ss["answers"]["dedup.example.invalid"] = {"A": ["203.0.113.50"], "AAAA": ["2001:db8::50"]}
                sc = self.make_sandbox(f"plan{plan_val}", ss_doc=ss, store_doc=make_store(2, dns=str(2 if plan_val == "1" else 1)))
                cur_plan = sc.read_store()["kv"]["ss_basic_dns_plan"]
                ch = [{"field": "ss_basic_dns_plan", "before": cur_plan, "after": plan_val}]
                cold = self.pure_compile(sc, changes=ch)
                self.assertEqual(cold["dnsPlan"], plan_val)
                self.assertEqual(cold["planName"], plan_name)
                self.assertIn("n2.dual.example.invalid", cold["directGroups"]["node"])
                self.assertIn("n41.front.example.invalid", cold["directGroups"]["node"])
                self.assertIn("dedup.example.invalid", cold["directGroups"]["byGroup"]["airport_airD"])
                self.assertNotIn("video.invalid", cold["directGroups"]["node"])
                self.assertIn("video.invalid", cold["businessDomains"])
                self.assertNotIn("198.51.100.77", cold["directGroups"]["node"])  # literal IP not a domain group

                if plan_val == "1":
                    self.assertEqual(cold["chinaDnsNg"]["nodeTag"], "tag:node")
                    ng_node = next(g for g in cold["chinaDnsNg"]["groups"] if g["name"] == "node")
                    self.assertEqual(ng_node["ipset"], "ignlist,ignlist6")
                else:
                    self.assertIn("node_direct", [d["name"] for d in cold["smartdns"]["domainSets"]])
                    self.assertIn("airport_airD", [d["name"] for d in cold["smartdns"]["domainSets"]])
                    self.assertIn("node_direct", cold["smartdns"]["antiInherit"])
                    self.assertIn("airport_airD", cold["smartdns"]["antiInherit"])
                    node_rules = [r for r in cold["smartdns"]["rules"] if r["set"] == "node_direct"]
                    self.assertTrue(node_rules and node_rules[0]["afterProxy"] and node_rules[0]["antiInherit"])
                    self.assertEqual(node_rules[0]["ipset"], "#4:ignlist,#6:ignlist6")

                # Preview read-only + apply loaded
                store_before = sc.store.read_bytes()
                p = self.assert_plan(sc.preview(ch)["out"])
                self.assertEqual(sc.store.read_bytes(), store_before)
                r = sc.confirm(p, f"U_APPLY_{plan_val}")
                self.assert_receipt(r["out"], state="loaded", saved=13, loaded=13)
                self.assertEqual(r["out"]["data"]["bootId"], "B1")
                self.assertEqual(r["out"]["data"]["wanEpoch"], 4)
                st = sc.read_store()
                self.assertEqual(st["loadedKv"]["ss_basic_dns_plan"], plan_val)
                self.assertEqual(st["kv"]["ss_basic_mode"], "7")
                self.assertEqual(st["kv"]["ss_basic_proxy_ipv6"], "1")
                self.assertEqual(st["kv"]["ss_basic_shunt_default_node"], "2")

                rt_sum = sc.runtime_summary()
                self.assertEqual(rt_sum["dnsPlan"], plan_val)
                self.assertEqual(rt_sum["publishCount"], 1)
                self.assertEqual(rt_sum["ready"]["dnsOnly"], True)
                self.assertEqual(rt_sum["ready"]["firewallReady"], "unverified")
                self.assertEqual(rt_sum["ready"]["hostReady"], "unverified")
                self.assertEqual(rt_sum["businessIPv6"]["aaaa"], "keep")
                # Business AAAA untouched: business aaaa policy keep and no business domain filter line
                self.assertNotIn("video.invalid/#6", json.dumps(rt_sum["smartdns"]["ipv6Policy"]))
                self.assertTrue(all("video.invalid" not in line for line in rt_sum["smartdns"]["ipv6Policy"]))

                # Cold start vs partial runtime equivalence: dirty runtime cache/queue/publish does not alter config products.
                dirty_ss = copy.deepcopy(sc.read_ss())
                dirty_ss["runtime"]["cache"]["AAAA"]["stale.example.invalid"] = ["2001:db8::dead"]
                dirty_ss["runtime"]["queue"] = [{"id": "q-old", "type": "redial_recover", "version": 1, "wanEpoch": 1}]
                cold_after = self.pure_compile(sc, store=make_store(2, dns=plan_val), ss=dirty_ss, changes=[])
                clean_cold = self.pure_compile(sc, store=make_store(2, dns=plan_val), ss=ss, changes=[])
                for key in ("directGroups", "upstreams", "configRefs"):
                    self.assertEqual(cold_after[key], clean_cold[key], f"cold mismatch {key}")
                self.assertEqual(cold_after["smartdns"]["antiInherit"], clean_cold["smartdns"]["antiInherit"])
                sc.assert_clean_modes(self)

    def test_04_source_aggregation_conflict_provenance_and_schema1(self) -> None:
        sc = self.make_sandbox("conf", register=False)
        store2 = make_store(2)
        ss = base_scope_state()
        dom = "shared-node.example.invalid"
        # Same domain from two policies -> conflict with provenance; input order selects (no invented priority).
        src_a = {"id": "sa", "kind": "node", "domain": dom, "source": "subA", "group": "grp_alpha", "upstream": "chn"}
        src_b = {"id": "sb", "kind": "node", "domain": dom, "source": "subB", "group": "grp_beta", "upstream": "tls:198.51.100.9"}
        ss["sources"] = [src_a, src_b]
        c1 = self.pure_compile(sc, store=store2, ss=ss)
        rec = c1["byDomain"][dom]
        self.assertTrue(rec["policyConflict"])
        self.assertEqual(rec["policy"]["group"], "grp_alpha")
        self.assertEqual(rec["chosenBy"], "input_order")
        self.assertEqual(rec["sourceNames"], ["subA", "subB"])
        self.assertEqual(len(rec["policies"]), 2)
        self.assertIn({"source": "subA", "kind": "node", "sourceId": "sa"}, rec["sources"])
        self.assertTrue(any(w["code"] == "DNS_POLICY_CONFLICT" and w["domain"] == dom and w["sources"] == ["subA", "subB"]
                            for w in c1["warnings"]))

        ss_rev = copy.deepcopy(ss)
        ss_rev["sources"] = [src_b, src_a]
        c2 = self.pure_compile(sc, store=store2, ss=ss_rev)
        self.assertEqual(c2["byDomain"][dom]["policy"]["group"], "grp_beta")

        ss_choice = copy.deepcopy(ss)
        ss_choice["choiceOrder"] = ["grp_beta"]
        c3 = self.pure_compile(sc, store=store2, ss=ss_choice)
        self.assertEqual(c3["byDomain"][dom]["policy"]["group"], "grp_beta")
        self.assertEqual(c3["byDomain"][dom]["chosenBy"], "choice_order")

        # Same policy merges without conflict; distinct source provenance still listed.
        ss_same = base_scope_state()
        ss_same["sources"] = [
            {"id": "s1", "kind": "node", "domain": "same.example.invalid", "source": "subX", "group": "node", "upstream": "chn"},
            {"id": "s2", "kind": "front", "domain": "SAME.example.invalid.", "source": "subY", "group": "node", "upstream": "chn"},
        ]
        cs = self.pure_compile(sc, store=store2, ss=ss_same)
        rs = cs["byDomain"]["same.example.invalid"]
        self.assertFalse(rs["policyConflict"])
        self.assertEqual(set(rs["roles"]), {"node", "front"})
        self.assertEqual(rs["sourceNames"], ["subX", "subY"])

        # Schema 1 and schema 2 node/front server extraction match on shared logical domains.
        s1_store = make_store(1)
        s2_store = make_store(2)
        m1 = self.pure_compile(sc, store=s1_store, ss=base_scope_state())
        m2 = self.pure_compile(sc, store=s2_store, ss=base_scope_state())
        self.assertEqual(m1["nodeDomains"], m2["nodeDomains"])
        self.assertEqual(m1["frontDomains"], m2["frontDomains"])
        self.assertIn("n41.front.example.invalid", m1["frontDomains"])
        self.assertIn("n2.dual.example.invalid", m1["nodeDomains"])
        self.assertIn("n41.front.example.invalid", m1["nodeDomains"])  # front server also needs direct bootstrap group
        # resourceDigest and wanEpoch participate in candidate digest binding
        s_rd = make_store(2)
        s_rd["epoch"]["resourceDigest"] = "rules2"
        c_rd = self.pure_compile(sc, store=s_rd, ss=base_scope_state())
        self.assertNotEqual(c_rd["candidateDigest"], m2["candidateDigest"])
        s_wan = make_store(2)
        s_wan["epoch"]["wanEpoch"] = 5
        c_wan = self.pure_compile(sc, store=s_wan, ss=base_scope_state())
        self.assertNotEqual(c_wan["candidateDigest"], m2["candidateDigest"])

    def test_05_bootstrap_failure_preserves_old_and_retry_once(self) -> None:
        ss = base_scope_state()
        ss["bootstrap"] = {"dns-trust.example.invalid": {"A": [], "ok": False}}
        ss["runtime"] = {
            "published": True, "candidateDigest": "a" * 64, "version": 12,
            "directGroups": {"node": ["old-node.invalid"]}, "cache": {"A": {}, "AAAA": {"old.invalid": ["2001:db8::old"]}},
            "ready": {"version": 12, "udp": True, "tcp": True, "marker": "old-ready"},
        }
        sc = self.make_sandbox("bs_pre", ss_doc=ss)
        ch = [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]
        p = self.assert_plan(sc.preview(ch)["out"])
        ss_before = sc.ss_file.read_bytes()
        store_before = sc.store.read_bytes()
        c = sc.confirm(p, "U_BS_SAME")
        self.assert_fault(c["out"], "BOOTSTRAP_FAILED", "change.confirm", "bootstrap", writes=0)
        self.assertIsNone(sc.task_by_rid("U_BS_SAME"), "precheck failure must not persist accepted task")
        self.assertEqual(sc.store.read_bytes(), store_before)
        self.assertEqual(sc.ss_file.read_bytes(), ss_before)
        self.assertEqual(sc.executor_runs(), 0)

        # Router binds scopeState digest at preview: fixing bootstrap fixture needs fresh preview;
        # precheck failure left no task/requests index so original requestId is still reusable.
        fixed_ss = sc.read_ss()
        fixed_ss["bootstrap"] = {"dns-trust.example.invalid": {"A": ["192.0.2.53"], "ok": True}}
        sc.write_ss(fixed_ss)
        p_fixed = self.assert_plan(sc.preview(ch)["out"])
        c2 = sc.confirm(p_fixed, "U_BS_SAME")
        self.assert_receipt(c2["out"], state="loaded", saved=13, loaded=13)
        self.assertEqual(sc.runtime_summary()["publishCount"], 1)
        self.assertEqual(sc.executor_runs(), 1)
        # Old stale cache from runtime was not merged into published node groups
        self.assertNotIn("old-node.invalid", sc.runtime_summary()["directGroups"]["node"])
        sc.assert_clean_modes(self)

        # Exec-time bootstrap fault (fault_file path) -> failed receipt, 0 business writes, plan not consumed.
        sc2 = self.make_sandbox("bs_exec", ss_doc=base_scope_state())
        sc2.ss_file.write_text(json.dumps(dict(sc2.read_ss(), runtime={
            "published": True, "directGroups": {"node": ["old-node.invalid"]},
            "cache": {"A": {}, "AAAA": {"biz.invalid": ["2001:db8::1"]}},
            "ready": {"version": 12, "marker": "old-ready"},
        })), encoding="utf-8")
        sc2.ss_file.chmod(0o600)
        rt_before = sc2.read_ss()["runtime"]
        p2 = self.assert_plan(sc2.preview(ch)["out"])
        cf = sc2.confirm(p2, "U_BSE_1", extra_env={"FSS4_FAULT": "bootstrap_fail"})
        r = self.assert_receipt(cf["out"], state="failed", saved=12, loaded=12)
        self.assertEqual(r["rollback"], "not_required")
        self.assertEqual(r["guardState"], "unchanged")
        self.assertEqual(r["failure"]["code"], "BOOTSTRAP_FAILED")
        t = sc2.task_by_rid("U_BSE_1")
        self.assertEqual(t["businessWrites"], 0)
        self.assertTrue(any(s["stage"] == "precheck_groups" and s["outcome"] == "failed" for s in t["stepLog"]))
        rt_after = sc2.read_ss()["runtime"]
        self.assertEqual(rt_after["directGroups"], rt_before["directGroups"])
        self.assertEqual(rt_after["cache"], rt_before["cache"])
        self.assertEqual(rt_after["ready"], rt_before["ready"])
        self.assertEqual(rt_after, rt_before, "pre-publish zero-write failure must not mutate scopeState runtime")
        self.assertIsNone(sc2.runtime_summary())  # failed pre-publish must not write new published runtime record
        # Retry with new requestId on same plan without fault -> loaded once.
        c2 = sc2.confirm(p2, "U_BSE_2")
        self.assert_receipt(c2["out"], state="loaded", saved=13, loaded=13)
        self.assertEqual(sc2.runtime_summary()["publishCount"], 1)
        self.assertEqual(sc2.read_ss()["runtime"]["backoff"]["attempts"], 0)
        sc2.assert_clean_modes(self)

    def test_06_single_protocol_rollback_old_running_and_retry(self) -> None:
        for udp, tcp, want_path in ((True, False, "tcp"), (False, True, "udp")):
            with self.subTest(udp=udp, tcp=tcp):
                ss = base_scope_state()
                ss["listeners"] = {"udp": udp, "tcp": tcp}
                ss["runtime"] = {"cache": {"A": {}, "AAAA": {"keep.invalid": ["2001:db8::55"]}}, "ready": {"marker": "old"}}
                sc = self.make_sandbox(f"proto_{udp}_{tcp}", ss_doc=ss)
                ch = [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]
                p = self.assert_plan(sc.preview(ch)["out"])
                orig = sc.read_store()
                ss_before_rt = sc.read_ss()["runtime"]
                r = self.assert_receipt(sc.confirm(p, f"U_P_{udp}_{tcp}")["out"], state="old_running", loaded=12)
                self.assertEqual(r["rollback"], "restored")
                self.assertIn(r["guardState"], ("restored", "unchanged"))
                self.assertEqual(r["nextAction"], "apply")
                self.assertEqual(r["failure"]["code"], "DNS_PROTOCOL_NOT_READY")
                self.assertEqual(r["failure"]["path"], want_path)
                cur = sc.read_store()
                self.assertEqual(cur["savedRevision"], 14, "107-B1: post-load rollback must monotonically increment savedRevision")
                self.assertEqual(cur["loadedRevision"], 12)
                self.assertEqual(cur["kv"], orig["kv"])
                self.assertEqual(cur["loadedKv"], orig["loadedKv"])
                self.assertEqual(sc.executor_runs(), 1, "rollback run with persistent write must increment executor.json runs")
                self.assertFalse((sc.txn / "guard.json").exists())
                rt_now = sc.read_ss()["runtime"]
                self.assertEqual(rt_now["cache"], ss_before_rt["cache"])
                self.assertEqual(rt_now["ready"], ss_before_rt["ready"])
                self.assertEqual(rt_now.get("publishCount", 0), 0)
                self.assertIsNone(sc.runtime_summary(), "failed apply must not publish dns-runtime.json")
                t = sc.task_by_rid(r["requestId"])
                self.assertFalse(t.get("retainSnapshot", False))
                sc.assert_clean_modes(self)

                # Fault cleared -> current version retries and publishes at most once; old task never blocks.
                ss_ok = sc.read_ss()
                ss_ok["listeners"] = {"udp": True, "tcp": True}
                sc.write_ss(ss_ok)
                live_p = sc.read_store()["kv"]["ss_basic_dns_plan"]
                ch_retry = [] if live_p == "2" else [{"field": "ss_basic_dns_plan", "before": live_p, "after": "2"}]
                p_retry = self.assert_plan(sc.preview(ch_retry)["out"])
                self.assert_receipt(sc.confirm(p_retry, f"U_RETRY_{udp}_{tcp}")["out"], state="loaded")
                self.assertEqual(sc.runtime_summary()["publishCount"], 1)
                self.assert_receipt(sc.confirm(p_retry, f"U_RETRY_{udp}_{tcp}")["out"], state="loaded")
                self.assert_receipt(sc.query(f"U_RETRY_{udp}_{tcp}")["out"], "change.query", "loaded")
                self.assertEqual(sc.runtime_summary()["publishCount"], 1)
                self.assertEqual(sc.executor_runs(), 2)
                sc.assert_clean_modes(self)

    def test_07_controlled_query_refused_aaaa_and_filter_leak(self) -> None:
        # Refused / NODATA AAAA for a keep-policy domain is expected; A still verified and kept.
        ss = base_scope_state()
        ss["businessDomains"] = ["video.invalid", "refused6.example.invalid"]
        ss["answers"]["refused6.example.invalid"] = {"A": ["198.51.100.7"], "AAAA": [], "aaaaRefused": True}
        sc = self.make_sandbox("ref6", ss_doc=ss)
        p = self.assert_plan(sc.preview()["out"])
        self.assert_receipt(sc.confirm(p, "U_REF6")["out"], state="loaded")
        rt = sc.runtime_summary()
        self.assertTrue(rt["verify"]["queryReady"] and rt["verify"]["aReady"] and rt["verify"]["aaaaReady"])
        sc.assert_clean_modes(self)

        # Business keep-domain AAAA dropped by candidate -> post-load verify fails, rollback verified -> old_running.
        ss2 = base_scope_state()
        ss2["localQueries"] = {"video.invalid": {"AAAA": []}}
        sc2 = self.make_sandbox("dropbiz", ss_doc=ss2)
        p2 = self.assert_plan(sc2.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
        orig_kv2 = sc2.read_store()["kv"]
        r2 = self.assert_receipt(sc2.confirm(p2, "U_DROPA6")["out"], state="old_running", loaded=12)
        self.assertEqual(r2["rollback"], "restored")
        self.assertEqual(r2["failure"]["code"], "DNS_QUERY_VERIFY_FAILED")
        self.assertEqual(r2["failure"]["path"], "AAAA")
        self.assertFalse((sc2.txn / "guard.json").exists())
        self.assertEqual(sc2.read_store()["kv"], orig_kv2)
        self.assertIsNone(sc2.runtime_summary())
        sc2.assert_clean_modes(self)

        # Node AAAA filter leak (expected filtered, fixture leaks IPv6) -> verify fails, rollback verified -> old_running.
        ss3 = base_scope_state()
        ss3["answers"]["n42.purev6.example.invalid"]["A"] = ["203.0.113.42"]
        ss3["localQueries"] = {"n2.dual.example.invalid": {"AAAA": ["2001:db8::leak"]}}
        sc3 = self.make_sandbox("leak4", ss_doc=ss3)
        ch4 = [{"field": "ss_basic_node_ipv4_only", "before": "0", "after": "1"}]
        p3 = self.assert_plan(sc3.preview(ch4)["out"])
        r3 = self.assert_receipt(sc3.confirm(p3, "U_LEAK")["out"], state="old_running", loaded=12)
        self.assertEqual(r3["rollback"], "restored")
        self.assertEqual(r3["failure"]["code"], "DNS_QUERY_VERIFY_FAILED")
        self.assertEqual(r3["failure"]["path"], "AAAA")
        self.assertEqual(sc3.read_store()["kv"]["ss_basic_node_ipv4_only"], "0")
        self.assertFalse((sc3.txn / "guard.json").exists())
        sc3.assert_clean_modes(self)

    def test_08_node_ipv4_only_pure_aaaa_dialer_cache_and_business_egress(self) -> None:
        # Pure AAAA node with nodeV4Only -> NO_NODE_A at precheck, stale AAAA cache never reused, cache untouched.
        ss = base_scope_state()
        ss["runtime"] = {"cache": {"A": {}, "AAAA": {"n42.purev6.example.invalid": ["2001:db8::42"], "video.invalid": ["2001:db8::99"]}}}
        sc = self.make_sandbox("noa", ss_doc=ss)
        ch4 = [{"field": "ss_basic_node_ipv4_only", "before": "0", "after": "1"}]
        p = self.assert_plan(sc.preview(ch4)["out"])
        ss_bytes = sc.ss_file.read_bytes()
        cf = sc.confirm(p, "U_NOA")
        self.assert_fault(cf["out"], "NO_NODE_A", "change.confirm", "nodeV4Only", writes=0)
        self.assertIsNone(sc.task_by_rid("U_NOA"))
        self.assertEqual(sc.ss_file.read_bytes(), ss_bytes)
        self.assertEqual(sc.read_store()["kv"]["ss_basic_node_ipv4_only"], "0")

        # Pure node lookup CLI decisions (S108-05 / S108-06 / S108-07)
        nl1 = self.pure_node_lookup(sc, {"nodeV4Only": True, "nodeA": 0, "nodeAAAA": 1, "business6": ["node", "inherit", "reject"]})
        self.assertEqual(nl1["code"], "NO_NODE_A")
        self.assertFalse(nl1["silentDirect"])
        self.assertFalse(nl1["dropAllAAAA"])
        self.assertFalse(nl1["routeToDirect"])
        self.assertEqual(nl1["businessAAAA"], ["keep", "keep", "filter"])

        nl2 = self.pure_node_lookup(sc, {"nodeV4Only": True, "nodeA": 1, "landingA": 1, "dialerCache": "AAAA", "dialerA": 1})
        self.assertFalse(nl2["reuseAAAA"])
        self.assertEqual(nl2["query"], "A")
        self.assertEqual(nl2["path"], "ok")
        self.assertTrue(nl2["dialer"]["cacheDropped"])

        nl2b = self.pure_node_lookup(sc, {"nodeV4Only": True, "nodeA": 1, "dialerCache": "AAAA", "dialerA": 0})
        self.assertNotEqual(nl2b["path"], "ok")
        self.assertFalse(nl2b["silentDirect"])

        nl3 = self.pure_node_lookup(sc, {"nodeV4Only": False, "nodeA": 0, "nodeAAAA": 1, "wan6": True,
                                         "business6": ["node", "inherit", "reject"]})
        self.assertEqual(nl3["server"], "AAAA")
        self.assertEqual(nl3["businessAAAA"], ["keep", "keep", "filter"])

        # Successful nodeV4Only apply once node42 has A: drops stale node/front AAAA cache only.
        ss_ok = base_scope_state()
        ss_ok["answers"]["n42.purev6.example.invalid"]["A"] = ["203.0.113.42"]
        ss_ok["runtime"] = {"cache": {"A": {}, "AAAA": {
            "n2.dual.example.invalid": ["2001:db8::2"], "n41.front.example.invalid": ["2001:db8::41"],
            "video.invalid": ["2001:db8::99"],
        }}}
        sc2 = self.make_sandbox("v4ok", ss_doc=ss_ok)
        for plan_val in ("1", "2"):
            cur_p = sc2.read_store()["kv"]["ss_basic_dns_plan"]
            cur_v4 = sc2.read_store()["kv"].get("ss_basic_node_ipv4_only", "0")
            chs = [{"field": "ss_basic_node_ipv4_only", "before": cur_v4, "after": "1"}]
            if cur_p != plan_val:
                chs.append({"field": "ss_basic_dns_plan", "before": cur_p, "after": plan_val})
            p2 = self.assert_plan(sc2.preview(chs)["out"])
            self.assert_receipt(sc2.confirm(p2, f"U_V4_{plan_val}")["out"], state="loaded")
            rt = sc2.runtime_summary()
            self.assertTrue(rt["nodeV4Only"])
            self.assertNotIn("n2.dual.example.invalid", rt["cache"]["AAAA"])
            self.assertNotIn("n41.front.example.invalid", rt["cache"]["AAAA"])
            self.assertEqual(rt["cache"]["AAAA"]["video.invalid"], ["2001:db8::99"])
            self.assertEqual(rt["businessIPv6"]["aaaa"], "keep")
            self.assertEqual(sc2.read_store()["kv"]["ss_basic_proxy_ipv6"], "1")
            self.assertTrue(all("video.invalid" not in line for line in rt["smartdns"]["ipv6Policy"]))
            self.assertIn("address /domain-set:node_direct/#6", rt["smartdns"]["ipv6Policy"])
            if plan_val == "1":
                self.assertIn("tag:node", rt["chinaDnsNg"]["noIpv6Tags"])
                for g in rt["chinaDnsNg"]["groups"]:
                    self.assertEqual(g["ipset"], "ignlist")
            else:
                self.assertIn("node_direct", rt["antiInherit"])
        sc2.assert_clean_modes(self)

    def test_09_wan6_delayed_and_stale_callbacks_zero_write(self) -> None:
        sc = self.make_sandbox("evstale")
        st0 = {"config6": "node", "runtime6": "pending", "change4": False, "queue": [],
               "backoff": {"attempts": 0, "delaySec": 0, "nextAtSec": 0}}
        # WAN6 delayed defer with current version & WAN epoch 5
        r1 = self.pure_event(sc, st0, [{"id": "d1", "type": "wan6_delayed", "version": 13, "wanEpoch": 5}],
                             {"currentVersion": 13, "wanEpoch": 5, "wan6Ready": False, "nowSec": 100, "drainQueue": False})
        self.assertTrue(r1["dirty"])
        self.assertEqual(r1["state"]["runtime6"], "pending")
        self.assertEqual(r1["state"]["config6"], "node")
        self.assertEqual(len(r1["state"]["queue"]), 1)
        self.assertEqual(r1["state"]["queue"][0]["wanEpoch"], 5)
        self.assertEqual(r1["state"]["queue"][0]["version"], 13)

        # Old callback epoch 4 arrives while current WAN epoch is 5: discard, zero state writes.
        st1 = r1["state"]
        r_old = self.pure_event(sc, st1, [{"id": "cb-old", "type": "wan6_ready", "version": 13, "wanEpoch": 4}],
                                {"currentVersion": 13, "wanEpoch": 5, "wan6Ready": False, "nowSec": 105, "drainQueue": False})
        self.assertFalse(r_old["dirty"])
        self.assertEqual(r_old["state"], st1)
        self.assertEqual(r_old["report"]["discarded"], 1)
        self.assertEqual(r_old["report"]["applied"], 0)
        self.assertEqual(r_old["report"]["businessWrites"], 0)

        # S108-08 vector: callback epoch 4, current wanEpoch 5, config6 node -> discard, pending unchanged.
        st_s108 = dict(st0, wanEpoch=5)
        r108 = self.pure_event(sc, st_s108, [{"type": "wan6_callback", "version": 12, "wanEpoch": 4}],
                               {"currentVersion": 13, "wanEpoch": 5, "wan6Ready": True, "nowSec": 110})
        self.assertFalse(r108["dirty"])
        self.assertEqual(r108["state"]["config6"], "node")
        self.assertEqual(r108["state"]["runtime6"], "pending")
        self.assertEqual(r108["state"].get("change4", False), False)

        # Current WAN6 ready callback applies and clears queued wait; duplicate id does not execute twice.
        r_ok = self.pure_event(sc, st1, [{"id": "cb-now", "type": "wan6_ready", "version": 13, "wanEpoch": 5}],
                               {"currentVersion": 13, "wanEpoch": 5, "wan6Ready": True, "nowSec": 120})
        self.assertTrue(r_ok["dirty"])
        self.assertEqual(r_ok["state"]["runtime6"], "ready")
        self.assertEqual(r_ok["state"]["queue"], [])
        self.assertEqual(r_ok["report"]["applied"], 1)
        r_dup = self.pure_event(sc, r_ok["state"], [{"id": "cb-now", "type": "wan6_ready", "version": 13, "wanEpoch": 5}],
                                {"currentVersion": 13, "wanEpoch": 5, "wan6Ready": True, "nowSec": 121})
        self.assertFalse(r_dup["dirty"])
        self.assertEqual(r_dup["report"]["duplicates"], 1)
        self.assertEqual(r_dup["report"]["applied"], 0)

        # Router-level epoch/storeDigest binding: changing store wanEpoch after preview rejects confirm with 0 writes.
        p = self.assert_plan(sc.preview()["out"])
        st_mod = sc.read_store()
        st_mod["epoch"]["wanEpoch"] = 5
        sc.write_store(st_mod)
        c = sc.confirm(p, "U_WAN_CHANGED")
        self.assert_fault(c["out"], "CONFLICT", "change.confirm", writes=0)
        self.assertIsNone(sc.task_by_rid("U_WAN_CHANGED"))
        sc.assert_clean_modes(self, check_scratch=False)

    def test_10_disable_and_user_close_cancel_queued_tasks(self) -> None:
        sc = self.make_sandbox("evcancel")
        ctx = {"currentVersion": 20, "wanEpoch": 6, "wan6Ready": False, "nowSec": 50}
        r_q = self.pure_event(sc, {}, [
            {"id": "q1", "type": "redial", "version": 20, "wanEpoch": 6, "needsWan6": True},
            {"id": "q2", "type": "dns_reload", "version": 20, "wanEpoch": 6},
            {"id": "q3", "type": "wan6_defer", "version": 20, "wanEpoch": 6},
        ], ctx)
        self.assertEqual(len(r_q["state"]["queue"]), 2)
        self.assertEqual(r_q["report"]["applied"], 1)

        for ev_t in ("disable", "user_close"):
            out = self.pure_event(sc, r_q["state"], [{"id": f"c-{ev_t}", "type": ev_t, "version": 20, "wanEpoch": 6}], ctx)
            self.assertTrue(out["dirty"])
            self.assertEqual(out["state"]["queue"], [])
            self.assertFalse(out["state"]["enabled"])
            if ev_t == "user_close":
                self.assertTrue(out["state"]["userClosed"])
            self.assertEqual(out["report"]["businessWrites"], 0)
            # Subsequent operational callbacks/events for current version do not requeue or apply.
            out2 = self.pure_event(sc, out["state"], [
                {"id": f"after-{ev_t}-1", "type": "redial", "version": 20, "wanEpoch": 6},
                {"id": f"after-{ev_t}-2", "type": "plan_switch", "version": 20, "wanEpoch": 6, "dnsPlan": "2"},
            ], dict(ctx, wan6Ready=True))
            self.assertEqual(out2["state"]["queue"], [])
            self.assertEqual(out2["report"]["applied"], 0)
            self.assertGreaterEqual(out2["report"]["cancelled"], 1)

    def test_11_subscription_domain_change_and_plan_switch_events(self) -> None:
        sc = self.make_sandbox("evsub")
        ctx = {"currentVersion": 30, "wanEpoch": 8, "wan6Ready": True, "nowSec": 200}
        st0 = {"domainOverrides": {}}
        # Stale domain change for older version -> ignored, domainOverrides untouched
        r_stale = self.pure_event(sc, st0, [{"id": "s-old", "type": "subscription_domain", "version": 29, "wanEpoch": 8,
                                             "payload": {"sourceId": "u2", "domain": "evil-old.invalid"}}], ctx)
        self.assertFalse(r_stale["dirty"])
        self.assertEqual(r_stale["state"], st0)
        # Current subscription domain change -> applied into runtime.domainOverrides
        r_new = self.pure_event(sc, r_stale["state"], [{"id": "s-new", "type": "subscription_domain", "version": 30, "wanEpoch": 8,
                                                       "payload": {"sourceId": "u2", "domain": "n2.newdomain.example.invalid"}}], ctx)
        self.assertTrue(r_new["dirty"])
        self.assertEqual(r_new["report"]["applied"], 1)
        self.assertEqual(r_new["state"]["domainOverrides"]["u2"], "n2.newdomain.example.invalid")

        # Next cold compile consumes persisted runtime.domainOverrides for that node identity
        ss = base_scope_state()
        ss["runtime"] = r_new["state"]
        c = self.pure_compile(sc, ss=ss)
        self.assertIn("n2.newdomain.example.invalid", c["directGroups"]["node"])
        self.assertNotIn("n2.dual.example.invalid", c["directGroups"]["node"])

        # plan_switch event updates runtime planSwitch without touching business kv
        r_sw = self.pure_event(sc, r_new["state"], [{"id": "ps1", "type": "plan_switch", "version": 30, "wanEpoch": 8, "dnsPlan": "2"}], ctx)
        self.assertEqual(r_sw["state"]["planSwitch"], "2")
        # Unactivated plan upstream settings stay in store kv; plan switch only changes effective plan key
        before_kv = sc.read_store()["kv"]
        ch = [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]
        p = self.assert_plan(sc.preview(ch)["out"])
        self.assert_receipt(sc.confirm(p, "U_PSW")["out"], state="loaded")
        after_kv = sc.read_store()["kv"]
        for k in before_kv:
            if k != "ss_basic_dns_plan" and k != "ss_basic_node_ipv4_only":
                self.assertEqual(after_kv[k], before_kv[k], f"unrelated kv changed: {k}")

    def test_12_bounded_backoff_exhaustion_and_success_reset(self) -> None:
        sc = self.make_sandbox("backoff")
        base_ctx = {"currentVersion": 40, "wanEpoch": 9, "wan6Ready": True, "maxAttempts": 3, "retryDelays": [60, 180, 300]}
        ev = [{"id": "r-fail", "type": "dns_reload", "version": 40, "wanEpoch": 9, "ok": False}]
        r1 = self.pure_event(sc, {}, ev, dict(base_ctx, nowSec=1000))
        self.assertEqual(r1["state"]["queue"][0]["attempts"], 1)
        self.assertEqual(r1["state"]["queue"][0]["nextAtSec"], 1060)
        self.assertEqual(r1["state"]["backoff"]["delaySec"], 60)
        # Before nextAtSec -> deferred, no retry count bump
        r_early = self.pure_event(sc, r1["state"], [], dict(base_ctx, nowSec=1059))
        self.assertEqual(r_early["report"]["retried"], 0)
        self.assertEqual(r_early["report"]["deferred"], 1)
        r2 = self.pure_event(sc, r1["state"], [], dict(base_ctx, nowSec=1060))
        self.assertEqual(r2["state"]["queue"][0]["attempts"], 2)
        self.assertEqual(r2["state"]["queue"][0]["nextAtSec"], 1060 + 180)
        self.assertEqual(r2["state"]["backoff"]["delaySec"], 180)
        r3 = self.pure_event(sc, r2["state"], [], dict(base_ctx, nowSec=1060 + 180))
        self.assertEqual(r3["state"]["queue"], [])
        self.assertEqual(r3["report"]["exhausted"], 1)
        self.assertEqual(r3["state"]["failedRetries"][-1]["code"], "RETRY_EXHAUSTED")
        # No fourth retry even far in the future
        r4 = self.pure_event(sc, r3["state"], [], dict(base_ctx, nowSec=999999))
        self.assertFalse(r4["dirty"])
        self.assertEqual(r4["report"]["retried"], 0)
        self.assertEqual(r4["report"]["applied"], 0)

        # Success resets backoff and marks completed
        s_ok_in = dict(r2["state"])
        ok_ev = [{"id": "r-ok", "type": "dns_reload", "version": 40, "wanEpoch": 9, "ok": True}]
        rok = self.pure_event(sc, {}, ok_ev, dict(base_ctx, nowSec=1000))
        self.assertEqual(rok["state"]["backoff"], {"attempts": 0, "delaySec": 0, "nextAtSec": 0})
        self.assertEqual(rok["state"]["queue"], [])

    def test_13_mid_write_compensation_and_rollback_fail_protection(self) -> None:
        for flt in ("mid_write", "rollback_ok"):
            sc = self.make_sandbox(f"rb_{flt}")
            p = self.assert_plan(sc.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
            orig = sc.read_store()
            r = self.assert_receipt(sc.confirm(p, f"U_{flt}", extra_env={"FSS4_FAULT": flt})["out"], state="old_running", loaded=12)
            self.assertEqual(r["rollback"], "restored")
            self.assertEqual(r["guardState"], "restored")
            self.assertGreater(r["savedRevision"], 12)
            cur = sc.read_store()
            self.assertEqual(cur["kv"], orig["kv"])
            self.assertEqual(cur["loadedKv"], orig["loadedKv"])
            t = sc.task_by_rid(r["requestId"])
            stages = [s["stage"] for s in t["stepLog"]]
            self.assertIn("rollback", stages)
            self.assertIn("compensated", stages)
            # Old runtime still running and published dns-runtime.json not advanced
            self.assertIsNone(sc.runtime_summary())
            # Plan consumed after business write attempt
            pv2 = self.assert_plan(sc.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
            # new preview creates new plan; same old plan with new requestId must hit PLAN_USED
            c_used = sc.confirm(p, f"U_{flt}_REUSE")
            self.assert_fault(c_used["out"], "PLAN_USED", "change.confirm", writes=0)
            self.assertIsNotNone(pv2)
            sc.assert_clean_modes(self)

        for extra_env in ({"FSS4_FAULT": "rollback_fail"}, {"FSS4_FAULT": "mid_write", "FSS4_FAULT_SPEC": '{"undo":false}'}):
            sc = self.make_sandbox("rb_fail")
            p = self.assert_plan(sc.preview()["out"])
            r = self.assert_receipt(sc.confirm(p, "U_RBFAIL", extra_env=extra_env)["out"], state="protected", loaded=None)
            self.assertEqual(r["rollback"], "failed")
            self.assertEqual(r["guardState"], "active")
            t = sc.task_by_rid(r["requestId"])
            self.assertTrue(t["retainSnapshot"])
            rec = json.loads((sc.txn / "recovery" / f"{p['planId']}.json").read_text())
            self.assertTrue((sc.txn / "recovery" / rec["preimageDataFile"]).is_file())
            # guardState active verified on disk, subsequent write blocked
            self.assert_fault(sc.confirm(p, "U_RBFAIL_BLK")["out"], "CONFLICT", "change.confirm", writes=0)
            sc.assert_clean_modes(self)

    def test_14_sigkill_loading_and_load_written_readonly_query(self) -> None:
        for hold_stage, expected in (("loading", "old_running"), ("load_written", "unknown")):
            sc = self.make_sandbox(f"kill_{hold_stage}")
            p = self.assert_plan(sc.preview()["out"])
            self.start_hold_and_kill(sc, p, f"U_KILL_{hold_stage}", hold_stage)
            task_path = next(f for f in (sc.txn / "tasks").glob("*.json")
                             if json.loads(f.read_text())["requestId"] == f"U_KILL_{hold_stage}")
            task_before = task_path.read_bytes()
            tree_before = tree_snapshot(sc.txn)
            store_before = sc.store.read_bytes()
            q = sc.query(f"U_KILL_{hold_stage}")["out"]
            r = self.assert_receipt(q, "change.query", expected, None, 12 if expected == "old_running" else None)
            if expected == "old_running":
                self.assertEqual(r["nextAction"], "apply")
                self.assertEqual(r["failure"]["code"], "LOAD_NOT_COMPLETED")
            else:
                self.assertEqual(r["nextAction"], "reconcile")
                self.assertEqual(r["failure"]["code"], "RECONCILE_REQUIRED")
            self.assertEqual(tree_snapshot(sc.txn), tree_before, "query modified journal tree")
            self.assertEqual(sc.store.read_bytes(), store_before, "query modified business store")
            self.assertEqual(task_path.read_bytes(), task_before, "query rewrote non-terminal task")
            # Unfinished task blocks new writes
            p2 = self.assert_plan(sc.preview()["out"])
            self.assert_fault(sc.confirm(p2, f"U_NEW_{hold_stage}")["out"], "CONFLICT", "change.confirm", writes=0)
            sc.assert_clean_modes(self, check_scratch=False)

    def test_15_reply_loss_dedup_and_plan_used_no_duplicate_publish(self) -> None:
        sc = self.make_sandbox("reply")
        ch = [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]
        p = self.assert_plan(sc.preview(ch)["out"])
        r = sc.confirm(p, "U_REPLY_DNS", extra_env={"FSS4_FAULT": "reply"})
        self.assertEqual((r["rc"], r["raw"]), (75, ""))
        self.assertEqual(sc.read_store()["loadedRevision"], 13)
        self.assertEqual(sc.runtime_summary()["publishCount"], 1)
        self.assertEqual(sc.executor_runs(), 1)

        q = sc.query("U_REPLY_DNS")["out"]
        rq = self.assert_receipt(q, "change.query", "loaded", 13, 13)
        # Same requestId replay: original receipt, no second execution
        rep = sc.confirm(p, "U_REPLY_DNS")["out"]
        self.assert_receipt(rep, state="loaded", saved=13, loaded=13)
        self.assertEqual(rep["data"], rq)
        # Same planId with a different requestId -> PLAN_USED, still one publish
        c2 = sc.confirm(p, "U_REPLY_DNS_OTHER")["out"]
        self.assert_fault(c2, "PLAN_USED", "change.confirm", writes=0)
        self.assertEqual(sc.runtime_summary()["publishCount"], 1)
        self.assertEqual(sc.executor_runs(), 1)
        self.assertEqual(sc.read_store()["savedRevision"], 13)
        sc.assert_clean_modes(self)

    def test_16_checkpoints_steps_digests_and_query_tamper_reconcile(self) -> None:
        sc = self.make_sandbox("ckpt")
        ch = [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]
        p = self.assert_plan(sc.preview(ch)["out"])
        r = self.assert_receipt(sc.confirm(p, "U_CKPT")["out"], state="loaded", saved=13, loaded=13)
        t = sc.task_by_rid("U_CKPT")
        self.assertTrue(t["terminal"] and t["verified"])
        self.assertEqual(t["execAdapter"], "plugin")
        self.assertEqual(t["scope"], "dns.apply")
        self.assertIsInstance(t["businessWrites"], int)
        self.assertGreaterEqual(t["businessWrites"], 1)
        self.assertRegex(t["expectedStoreHash"], r"^[0-9a-f]{64}$")
        self.assertRegex(t["expectedSavedHash"], r"^[0-9a-f]{64}$")
        self.assertRegex(t["expectedScopeStateHash"], r"^[0-9a-f]{64}$")
        self.assertEqual(t["expectedScopeStateHash"], canon_sha256(sc.read_ss()))
        self.assertNotEqual(t["expectedStoreHash"], t["expectedSavedHash"])
        step_names = [s["stage"] for s in t["stepLog"]]
        for want in ("verify_recovery", "bootstrap_upstream", "precheck_groups", "write_candidate", "readback_candidate",
                     "load_candidate", "verify_udp_tcp", "verify_query", "publish_dns", "readback_loaded"):
            self.assertIn(want, step_names)
        for s in t["stepLog"]:
            self.assertEqual(sorted(s.keys()), ["outcome", "stage"])
            self.assertTrue(s["outcome"] in STAGE_OUTCOMES)
        stg_receipts = [s["receipt"] for s in t["stages"]]
        states = [x["state"] for x in stg_receipts]
        for want_st in ("accepted", "saved", "loading", "loaded"):
            self.assertIn(want_st, states)
        for s in t["stages"]:
            self.assertEqual(s["receipt"]["requestId"], "U_CKPT")
            self.assertEqual(sorted(s["receipt"].keys()), sorted(RECEIPT_KEYS))
        self.assertLessEqual(len(t["stepLog"]), 200)

        # Shared router scopeState precheck + plugin precheck: scopeState edit between preview/confirm -> 0 writes, retryable same ID.
        sc2 = self.make_sandbox("inchg")
        p2 = self.assert_plan(sc2.preview(ch)["out"])
        orig_ss_bytes = sc2.ss_file.read_bytes()
        ss_changed = sc2.read_ss()
        ss_changed["businessDomains"] = ["changed-business.invalid"]
        sc2.write_ss(ss_changed)
        c_bad = sc2.confirm(p2, "U_SAME_ID")
        self.assert_fault(c_bad["out"], "CONFLICT", "change.confirm", "scopeState", writes=0)
        self.assertIsNone(sc2.task_by_rid("U_SAME_ID"))
        self.assertFalse((sc2.txn / "plans-used").exists() and list((sc2.txn / "plans-used").glob("*.json")))

        # Direct plugin precheck Fault on changed scopeState digest/candidate binding (bypassing router's outer check):
        # restore exact bytes first so scope preimage/digest match, then verify plugin precheck passes.
        sc2.ss_file.write_bytes(orig_ss_bytes)
        os.chmod(sc2.ss_file, 0o600)
        self.assert_receipt(sc2.confirm(p2, "U_SAME_ID")["out"], state="loaded")

        # Tamper store kv after loaded -> query reports unknown/reconcile read-only (does not overwrite store/task).
        # Also query for untampered loaded is checked in test_22 / test_19.
        task_file = sc.txn / "tasks" / (hashlib.sha256(b"U_CKPT").hexdigest() + ".json")
        task_before = task_file.read_bytes()
        tampered = sc.read_store()
        tampered["kv"]["ss_basic_mode"] = "5"
        sc.write_store(tampered)
        store_bytes_before = sc.store.read_bytes()
        q = sc.query("U_CKPT")["out"]
        self.assert_receipt(q, "change.query", "unknown")
        self.assertEqual(sc.store.read_bytes(), store_bytes_before)
        self.assertEqual(task_file.read_bytes(), task_before)
        self.assertIsNotNone(r)

    def test_17_fault_fixtures_gated_by_test_mode(self) -> None:
        # TEST_MODE=0: preview ignores FREE_BYTES/low_space and succeeds (no NO_SPACE).
        sc = self.make_sandbox("gate")
        env_off = {"FSS4_TEST_MODE": "0", "FSS4_FAULT": "low_space", "FSS4_FREE_BYTES": "1", "FSS4_MOCK_FREE_BYTES": "1"}
        p = self.assert_plan(sc.preview(extra_env=env_off)["out"])

        # Direct lock-precheck in TEST_MODE=0 with FREE_BYTES=1 and low_space fault: returns 0, no Fault written.
        rec_file = sc.txn / "recovery" / f"{p['planId']}.json"
        plan_file = sc.dir / "gate_plan.json"
        plan_file.write_text(json.dumps(p), encoding="utf-8")
        pre_work = sc.dir / "gate_pre_work"
        pre_work.mkdir(mode=0o700)
        fo = pre_work / "fault.json"
        pre_body = (
            '. "$1" || exit 10\n'
            'fss4_dns_precheck "$2" "$3" "$4" "$5" "$6"\n'
        )
        cmd_pre = (
            ['sh', '-c', pre_body, 'sh', str(DNS_SH), str(plan_file),
             str(sc.txn / "plans" / f"{p['planId']}.json"), str(rec_file), str(pre_work), str(fo)]
        )
        import subprocess as _sp
        pr_ok = _sp.run(cmd_pre, env=dict(sc.env, **env_off), capture_output=True, text=True, timeout=30)
        self.assertEqual(pr_ok.returncode, 0, f"TEST_MODE=0 must not trigger NO_SPACE precheck: {pr_ok.stderr}")
        self.assertFalse(fo.exists(), "TEST_MODE=0 precheck must not write NO_SPACE fault")

        # Same precheck in TEST_MODE=1 triggers NO_SPACE Fault (writes 0, retry preview/repair).
        fo1 = pre_work / "fault_on.json"
        cmd_pre1 = (
            ['sh', '-c', pre_body, 'sh', str(DNS_SH), str(plan_file),
             str(sc.txn / "plans" / f"{p['planId']}.json"), str(rec_file), str(pre_work), str(fo1)]
        )
        pr_no = _sp.run(cmd_pre1, env={**sc.env, **env_off, "FSS4_TEST_MODE": "1"}, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(pr_no.returncode, 0)
        fd = json.loads(fo1.read_text())
        self.assertEqual(fd["code"], "NO_SPACE")
        self.assertEqual(fd["writes"], 0)
        self.assertIn(fd["retry"], ("preview", "repair"))

        # Router TEST_MODE=1 precheck low_space -> NO_SPACE confirm Fault writes 0, no task.
        sc_ns = self.make_sandbox("space_ns")
        p_ns = self.assert_plan(sc_ns.preview()["out"])
        c_ns = sc_ns.confirm(p_ns, "U_SPACE_1", extra_env={"FSS4_FREE_BYTES": "1", "FSS4_TEST_MODE": "1"})
        self.assert_fault(c_ns["out"], "NO_SPACE", "change.confirm", writes=0)
        self.assertIsNone(sc_ns.task_by_rid("U_SPACE_1"))

        # TEST_MODE=0 raw FSS4_FAULT/FAULT_SPEC env ignored by exec (fault_file is the only source, and router sends {}).
        ctx_d, task_d, wt_d = self._prepare_direct_exec_inputs(sc, "fmode0")
        fl_off = ctx_d / "f_empty.json"
        fl_off.write_text('{}', encoding="utf-8")
        out_d = ctx_d / "out_exec"
        ex_code = (
            '. "$1" || exit 10\n'
            '. "$2" || exit 11\n'
            'export FSS4_TXN_JQ="${FSS4_DNS_JQ}" FSS4_TXN_SHA="${FSS4_DNS_SHA}"\n'
            'export FSS4_EXEC_REAL_TASK_FILE="$4"\n'
            'export FSS4_TXN_WORK="$5"\n'
            'export FSS4_TXN_ROOT="${FSS4_TXN_DIR}"\n'
            'fss4_dns_exec "$3/plan.json" "$3/task_snap.json" "$3/scope_snap.json" "$3/recovery.json" "$6" "$7"\n'
        )
        p_ex = _sp.run(sc.shell_prefix() + ["-c", ex_code, "sh", str(DNS_SH), str(TXN_SH), str(ctx_d),
                                           task_d.as_posix(), wt_d.as_posix(), fl_off.as_posix(), out_d.as_posix()],
                       env=dict(sc.env, FSS4_TEST_MODE="0", FSS4_FAULT="load_fail", FSS4_FAULT_SPEC='{"tcpReady":false}'),
                       capture_output=True, text=True, timeout=60)
        self.assertEqual(p_ex.returncode, 0, p_ex.stderr)
        self.assertEqual(json.loads((out_d / "receipt.json").read_text())["state"], "loaded")
        sc.assert_clean_modes(self, check_scratch=False)

        sc2 = self.make_sandbox("gate_on")
        p2 = self.assert_plan(sc2.preview()["out"])
        r2 = sc2.confirm(p2, "U_GATE_ON", extra_env={"FSS4_TEST_MODE": "1", "FSS4_FAULT_SPEC": '{"tcpReady":false}'})
        self.assert_receipt(r2["out"], state="old_running", loaded=12)
        self.assertEqual(r2["out"]["data"]["rollback"], "restored")
        self.assertEqual(r2["out"]["data"]["failure"]["code"], "DNS_PROTOCOL_NOT_READY")
        sc2.assert_clean_modes(self)

    def test_18_ttl_id_reuse_and_optional_grant(self) -> None:
        sc = self.make_sandbox("ttl")
        p = self.assert_plan(sc.preview()["out"])
        e_exp = sc.env | {"FSS4_PREVIEW_NOW_EPOCH": str(T0 + 300)}
        old_env = sc.env
        try:
            sc.env = e_exp
            c = sc.confirm(p, "U_EXPIRED")["out"]
        finally:
            sc.env = old_env
        self.assert_fault(c, "EXPIRED", "change.confirm", writes=0)

        # Same requestId with a different planId/inputDigest -> ID_REUSED
        p_other = self.assert_plan(sc.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
        first = self.assert_receipt(sc.confirm(p, "U_SAME_RID")["out"], state="loaded")
        second = sc.confirm(p_other, "U_SAME_RID")["out"]
        self.assert_fault(second, "ID_REUSED", "change.confirm", writes=0)
        self.assertIsNotNone(first)

        # Optional grant binding when FSS4_GRANT_FILE configured
        gf = sc.dir / "grant.json"
        gf.write_text(json.dumps({"grantId": "GrantToken-A1", "scope": "dns.apply"}), encoding="utf-8")
        gf.chmod(0o600)
        env_g = {"FSS4_GRANT_FILE": str(gf)}
        self.assert_fault(sc.preview(extra_env=env_g)["out"], "GRANT_REQUIRED", "change.preview")
        st = sc.read_store()
        g_req_ok = preview_req(st["savedRevision"], st["epoch"], grantId="GrantToken-A1")
        p_g = self.assert_plan(sc.call("change.preview", g_req_ok, extra_env=env_g)["out"])
        g_req_bad = preview_req(st["savedRevision"], st["epoch"], grantId="GrantToken-WRONG")
        self.assert_fault(sc.call("change.preview", g_req_bad, extra_env=env_g)["out"], "FORBIDDEN", "change.preview")
        c_g = sc.call("change.confirm", confirm_req(p_g, "U_GRANT_OK"), extra_env=env_g)["out"]
        self.assert_receipt(c_g, state="loaded")
        sc.assert_clean_modes(self)

    def test_19_sourced_entry_and_cross_shell_pure_equivalence(self) -> None:
        sc = self.make_sandbox("sourced")
        # Sourced fss4_txn_preview / fss4_txn_confirm entry works and registers/dispatches plugin
        ch = [{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}]
        st = sc.read_store()
        pr = sc.call("change.preview", preview_req(st["savedRevision"], st["epoch"], ch), sourced=True)["out"]
        p = self.assert_plan(pr)
        cf = sc.call("change.confirm", confirm_req(p, "U_SRC"), sourced=True)["out"]
        self.assert_receipt(cf, state="loaded", saved=13, loaded=13)
        q = sc.call("change.query", query_req("U_SRC"), sourced=True)["out"]
        self.assert_receipt(q, "change.query", "loaded")
        sc.assert_clean_modes(self)

        # Pure compile output is byte-identical across host sh and busybox ash when busybox is available
        bb = self.busybox or next((b for b in ("/usr/sbin/busybox", "/usr/bin/busybox", "/bin/busybox") if Path(b).exists()), "")
        if bb:
            sc_bb = self.make_sandbox("xshell", busybox=bb)
            out_sh = sc_bb.plugin_cli("compile", {"store": make_store(2), "scopeState": base_scope_state(),
                                                  "req": {"changes": [], "epoch": EPOCH_R12}}, shell="sh")
            out_bb = sc_bb.plugin_cli("compile", {"store": make_store(2), "scopeState": base_scope_state(),
                                                  "req": {"changes": [], "epoch": EPOCH_R12}}, shell="busybox")
            self.assertEqual(out_sh["rc"], 0)
            self.assertEqual(out_bb["rc"], 0)
            self.assertEqual(json.loads(out_sh["raw"]), json.loads(out_bb["raw"]))

    def test_20_shell_syntax_static_and_cli_pure(self) -> None:
        for sh_cmd in ([["sh", "-n", str(DNS_SH)]] + ([[self.busybox, "sh", "-n", str(DNS_SH)]] if self.busybox else [])):
            r = subprocess.run(sh_cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        # Ensure no forbidden external execution keywords invoked by plugin script
        text = DNS_SH.read_text(encoding="utf-8")
        for forbidden in ("iptables ", "systemctl ", "rc_service ", "dummy_script.sh", "/koolshare/bin/", "bin-hnd"):
            self.assertNotIn(forbidden, text)

    def test_21_both_dns_matrix_dual_pure_front_dedicated_schema12(self) -> None:
        for plan_val in ("1", "2"):
            for schema in (1, 2):
                with self.subTest(plan=plan_val, schema=schema):
                    # Pure AAAA allowed when nodeV4Only off -> preferredFamily AAAA, DNS apply loaded
                    ss = base_scope_state()
                    cur_dns = str(2 if plan_val == "1" else 1)
                    store = make_store(schema, dns=cur_dns)
                    sc = self.make_sandbox(f"mat_{plan_val}_{schema}", store_doc=store, ss_doc=ss)
                    ch = [{"field": "ss_basic_dns_plan", "before": cur_dns, "after": plan_val}] if cur_dns != plan_val else []
                    p = self.assert_plan(sc.preview(ch)["out"])
                    self.assert_receipt(sc.confirm(p, f"U_M_{plan_val}_{schema}")["out"], state="loaded")
                    rt = sc.runtime_summary()
                    self.assertEqual(rt["nodeAvailability"]["n42.purev6.example.invalid"]["preferredFamily"], "AAAA")
                    self.assertEqual(rt["nodeAvailability"]["n42.purev6.example.invalid"]["code"], None)
                    self.assertEqual(rt["nodeAvailability"]["n42.purev6.example.invalid"]["routeToDirect"], False)
                    self.assertIn("n41.front.example.invalid", rt["directGroups"]["node"])
                    self.assertIn("n2.dual.example.invalid", rt["directGroups"]["node"])
                    self.assertNotIn("video.invalid", rt["directGroups"]["node"])

                    # nodeV4Only on -> pure AAAA explicitly NO_NODE_A, never silent direct, business AAAA not globally dropped
                    live_kv = sc.read_store()["kv"]
                    ch4 = ([{"field": "ss_basic_dns_plan", "before": live_kv["ss_basic_dns_plan"], "after": plan_val}]
                           if live_kv["ss_basic_dns_plan"] != plan_val else [])
                    ch4.append({"field": "ss_basic_node_ipv4_only",
                                "before": live_kv.get("ss_basic_node_ipv4_only", "0"), "after": "1"})
                    p4 = self.assert_plan(sc.preview(ch4)["out"])
                    cf4 = sc.confirm(p4, f"U_M4_{plan_val}_{schema}")
                    self.assert_fault(cf4["out"], "NO_NODE_A", "change.confirm", "nodeV4Only", writes=0)
                    self.assertEqual(sc.read_store()["kv"]["ss_basic_node_ipv4_only"], "0")
                    sc.assert_clean_modes(self)

    def test_22_exec_event_drain_stale_and_empty_cache_once(self) -> None:
        ss = base_scope_state()
        ss["runtime"] = {"cache": {"A": {}, "AAAA": {}}, "publishCount": 0, "config6": "node"}
        ss["events"] = [
            {"id": "stale-sub", "type": "subscription_domain", "version": 11, "wanEpoch": 3,
             "payload": {"sourceId": "u2", "domain": "stale-changed.invalid"}},
            {"id": "stale-cb", "type": "wan6_ready", "version": 12, "wanEpoch": 3},
            {"id": "cur-redial", "type": "redial", "version": 12, "wanEpoch": 4},
            {"id": "cur-reload", "type": "dns_reload", "version": 12, "wanEpoch": 4},
        ]
        sc = self.make_sandbox("exec_ev", ss_doc=ss)
        p = self.assert_plan(sc.preview()["out"])
        r = self.assert_receipt(sc.confirm(p, "U_EXEV")["out"], state="loaded")
        self.assertEqual(r["savedRevision"], 13)
        rt_sum = sc.runtime_summary()
        self.assertEqual(rt_sum["publishCount"], 1)
        rep = rt_sum["lastEventReport"]
        self.assertGreaterEqual(rep["discarded"], 2)
        self.assertGreaterEqual(rep["applied"], 2)
        ss_after = sc.read_ss()
        self.assertNotIn("events", ss_after)
        self.assertNotIn("u2", ss_after["runtime"].get("domainOverrides", {}))
        self.assertNotIn("stale-changed.invalid", json.dumps(rt_sum["directGroups"]))
        self.assertEqual(ss_after["runtime"]["queue"], [])
        # Repeated query / replay never republishes
        self.assert_receipt(sc.query("U_EXEV")["out"], "change.query", "loaded")
        self.assert_receipt(sc.confirm(p, "U_EXEV")["out"], state="loaded")
        self.assertEqual(sc.runtime_summary()["publishCount"], 1)
        self.assertEqual(sc.executor_runs(), 1)
        sc.assert_clean_modes(self)

        # Explicit empty cache with controlled bootstrap/answers still verifies from current fixtures
        sc2 = self.make_sandbox("empty_cache")
        ss2 = sc2.read_ss()
        ss2["runtime"] = {"cache": {"A": {}, "AAAA": {}}, "publishCount": 0}
        sc2.write_ss(ss2)
        p2 = self.assert_plan(sc2.preview()["out"])
        self.assert_receipt(sc2.confirm(p2, "U_EMPTY_CACHE")["out"], state="loaded")
        self.assertTrue(sc2.runtime_summary()["ready"]["query"])
        self.assertEqual(sc2.runtime_summary()["publishCount"], 1)
        sc2.assert_clean_modes(self)

        # Current redial with fresh WAN epoch invalidates previous WAN epoch queued items
        st_w = {"config6": "node", "runtime6": "pending", "queue": [
            {"id": "old-q", "type": "wan6_wait", "version": 12, "wanEpoch": 3, "needsWan6": True, "attempts": 0, "nextAtSec": 0}
        ]}
        rr = self.pure_event(sc, st_w, [{"id": "new-redial", "type": "wan_redial", "version": 12, "wanEpoch": 4}],
                             {"currentVersion": 12, "wanEpoch": 4, "wan6Ready": True, "nowSec": 500})
        self.assertTrue(rr["dirty"])
        self.assertEqual(rr["state"]["queue"], [])
        self.assertEqual(rr["report"]["applied"], 1)
        self.assertGreaterEqual(rr["report"]["discarded"], 1)

    def test_23_tcp_only_recovery_and_unverified_rollback_counterexamples(self) -> None:
        # tcp_only via controlled fault_file spec: old groups/cache/config read back -> old_running + rollback restored.
        ss = base_scope_state()
        ss["runtime"] = {
            "published": True, "candidateDigest": "b" * 64, "version": 12, "publishCount": 0,
            "directGroups": {"node": ["old-node-group.invalid"]},
            "cache": {"A": {"old-node-group.invalid": ["192.0.2.9"]}, "AAAA": {"video.invalid": ["2001:db8::99"]}},
            "ready": {"version": 12, "udp": True, "tcp": True, "marker": "old-ready"},
        }
        sc = self.make_sandbox("tcp_only", ss_doc=ss)
        orig_store = sc.read_store()
        orig_rt = sc.read_ss()["runtime"]
        p = self.assert_plan(sc.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
        cf = sc.confirm(p, "U_TCP_ONLY_1", extra_env={"FSS4_FAULT_SPEC": '{"tcpReady":false}'})
        r = self.assert_receipt(cf["out"], state="old_running", loaded=12)
        self.assertEqual(r["rollback"], "restored")
        self.assertNotEqual(r["guardState"], "active")
        self.assertFalse((sc.txn / "guard.json").exists())
        cur_store = sc.read_store()
        self.assertEqual(cur_store["savedRevision"], 14, "107-B1: rollback must increment savedRevision monotonically")
        self.assertEqual(cur_store["kv"], orig_store["kv"])
        self.assertEqual(cur_store["loadedKv"], orig_store["loadedKv"])
        self.assertEqual(cur_store["loadedRevision"], orig_store["loadedRevision"])
        self.assertEqual(sc.executor_runs(), 1)
        rt_now = sc.read_ss()["runtime"]
        for k in ("directGroups", "cache", "ready", "publishCount"):
            self.assertEqual(rt_now[k], orig_rt[k], f"old runtime {k} changed")
        self.assertIsNone(sc.runtime_summary())
        # Old task does not block retry; clear fault -> current version published once
        p2 = self.assert_plan(sc.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
        self.assert_receipt(sc.confirm(p2, "U_TCP_ONLY_2")["out"], state="loaded")
        self.assertEqual(sc.runtime_summary()["publishCount"], 1)
        self.assertEqual(sc.executor_runs(), 2)
        # Old failed requestId replay returns original old_running without running again
        old_replay = sc.confirm(p, "U_TCP_ONLY_1")["out"]
        # Original request U_TCP_ONLY_1 dedups to its stored old_running receipt
        self.assert_receipt(old_replay, state="old_running")
        self.assertEqual(sc.runtime_summary()["publishCount"], 1)
        self.assertEqual(sc.executor_runs(), 2)
        sc.assert_clean_modes(self)

        # Unverified restore counterexamples -> protected + active guard (and unknown guard still blocks).
        for tag, spec, want_guard in (
            ("undo_false", '{"tcpReady":false,"undo":false}', "active"),
            ("rb_false", '{"tcpReady":false,"readback":false}', "active"),
            ("guard_unknown", '{"tcpReady":false,"undo":false,"guardWrite":false}', "unknown"),
        ):
            sc2 = self.make_sandbox(f"prot_{tag}")
            p2 = self.assert_plan(sc2.preview()["out"])
            out = sc2.confirm(p2, f"U_PROT_{tag}", extra_env={"FSS4_FAULT_SPEC": spec})["out"]
            r2 = self.assert_receipt(out, state="protected", loaded=None)
            self.assertEqual(r2["rollback"], "failed")
            self.assertEqual(r2["guardState"], want_guard)
            self.assertTrue((sc2.task_by_rid(r2["requestId"])).get("retainSnapshot"))
            if want_guard == "active":
                self.assertTrue((sc2.txn / "guard.json").is_file())
            else:
                self.assertFalse((sc2.txn / "guard.json").exists(), "guardWrite:false must not leave a real guard.json")
            # Even with guardState unknown, protected terminal task blocks subsequent writes via router blocker.
            p3 = self.assert_plan(sc2.preview()["out"])
            self.assert_fault(sc2.confirm(p3, f"U_PROT_BLK_{tag}")["out"], "CONFLICT", "change.confirm", writes=0)
            sc2.assert_clean_modes(self)

    def test_24_same_generation_disable_and_false_boolean_flags(self) -> None:
        sc = self.make_sandbox("dis_same")
        # Pure reducer: enabled:false input preserved through norm_rt and empty drain (not swallowed by defaults)
        r_pure = self.pure_event(sc, {"enabled": False, "queue": []}, [], {"currentVersion": 12, "wanEpoch": 4, "wan6Ready": False})
        self.assertFalse(r_pure["state"]["enabled"])
        self.assertFalse(r_pure["dirty"])

        # Same-generation disable event in scopeState.events must use reduced state -> cancel queue, enabled=false, no publish.
        q_items = [
            {"id": "q-a", "type": "dns_reload", "version": 12, "wanEpoch": 4, "needsWan6": False, "attempts": 0, "nextAtSec": 99999},
            {"id": "q-b", "type": "wan6_wait", "version": 12, "wanEpoch": 4, "needsWan6": True, "attempts": 0, "nextAtSec": 99999},
        ]
        ss = base_scope_state()
        ss["runtime"] = {"queue": q_items, "enabled": True, "userClosed": False, "publishCount": 0}
        ss["events"] = [
            {"id": "ev_dis", "type": "disable", "version": 12, "wanEpoch": 4},
            {"id": "ev_after", "type": "dns_reload", "version": 12, "wanEpoch": 4},
        ]
        sc_ss = ss
        sc.write_ss(sc_ss)
        p = self.assert_plan(sc.preview()["out"])
        store_before = sc.store.read_bytes()
        out = sc.confirm(p, "U_DIS_SAME")["out"]
        r = self.assert_receipt(out, state="failed", saved=12, loaded=12)
        self.assertEqual(r["failure"]["code"], "DNS_RECOVERY_DISABLED")
        self.assertEqual(sc.store.read_bytes(), store_before)
        self.assertIsNone(sc.runtime_summary())
        ss_after = sc.read_ss()
        self.assertIs(ss_after["runtime"]["enabled"], False)
        self.assertEqual(ss_after["runtime"]["queue"], [])
        self.assertEqual(ss_after["runtime"].get("publishCount", 0), 0)
        self.assertEqual(sc.task_by_rid("U_DIS_SAME")["businessWrites"], 0)
        sc.assert_clean_modes(self)

        # User re-enables later -> not permanently blocked by disable task; publishes once.
        ss_re = sc.read_ss()
        ss_re["runtime"]["enabled"] = True
        sc.write_ss(ss_re)
        p2 = self.assert_plan(sc.preview()["out"])
        self.assert_receipt(sc.confirm(p2, "U_AFTER_REENABLE")["out"], state="loaded")
        self.assertEqual(sc.runtime_summary()["publishCount"], 1)
        self.assertEqual(sc.executor_runs(), 1)

        # Top-level enabled:false fixture + user_close event: false not swallowed, queue cancelled.
        sc2 = self.make_sandbox("dis_false_top")
        ss2 = base_scope_state()
        ss2["enabled"] = False
        ss2["userClosed"] = True
        ss2["runtime"] = {"queue": q_items, "enabled": True, "publishCount": 0}
        sc2.write_ss(ss2)
        p3 = self.assert_plan(sc2.preview()["out"])
        self.assert_receipt(sc2.confirm(p3, "U_TOP_DIS")["out"], state="failed")
        ss2_after = sc2.read_ss()
        self.assertIs(ss2_after["runtime"]["enabled"], False)
        self.assertIs(ss2_after["enabled"], False)
        self.assertIs(ss2_after["runtime"]["userClosed"], True)
        self.assertEqual(ss2_after["runtime"]["queue"], [])
        self.assertIsNone(sc2.runtime_summary())

        # wan6Ready:false fixture must not be swallowed by // true: pure AAAA domain with nodeV4Only off fails precheck.
        sc3 = self.make_sandbox("wan6_false")
        ss3 = base_scope_state()
        ss3["wan6Ready"] = False
        sc3.write_ss(ss3)
        p4 = self.assert_plan(sc3.preview()["out"])
        cf4 = sc3.confirm(p4, "U_WAN6_FALSE")
        self.assert_fault(cf4["out"], "GROUP_PRECHECK_FAILED", "change.confirm", "groups", writes=0)

    def _prepare_direct_exec_inputs(self, sc: Scenario, tag: str = "d"):
        """Persist a verified plan + recovery via preview, and a synthetic task journal entry for direct fss4_dns_exec calls."""
        p = self.assert_plan(sc.preview()["out"])
        rec_file = sc.txn / "recovery" / f"{p['planId']}.json"
        plan_rec = json.loads((sc.txn / "plans" / f"{p['planId']}.json").read_text())
        ctx_dir = sc.dir / f"direct_ctx_{tag}"
        ctx_dir.mkdir(mode=0o700)
        (ctx_dir / "plan.json").write_text(json.dumps(plan_rec["plan"]), encoding="utf-8")
        (ctx_dir / "recovery.json").write_text(rec_file.read_text(encoding="utf-8"), encoding="utf-8")
        rid = f"U_DIRECT_{tag}"
        rh = hashlib.sha256(rid.encode()).hexdigest()
        task_real = sc.txn / "tasks" / f"{rh}.json"
        st = sc.read_store()
        task_doc = {
            "schema": 1, "requestId": rid, "operatorId": "op-alpha", "planId": p["planId"], "inputDigest": p["inputDigest"],
            "op": "apply", "bootId": st["epoch"]["bootId"], "wanEpoch": st["epoch"]["wanEpoch"], "runEpoch": st["epoch"]["runEpoch"],
            "savedBefore": st["savedRevision"], "loadedBefore": st["loadedRevision"], "stage": "accepted",
            "terminal": False, "runStarted": True, "businessWrites": 0, "verified": False, "stages": [],
        }
        atomic_json_write(task_real, task_doc)
        (ctx_dir / "task_snap.json").write_text(json.dumps(task_doc), encoding="utf-8")
        (ctx_dir / "scope_snap.json").write_text(json.dumps({"schema": 1, "store": st, "scopeState": sc.read_ss()}), encoding="utf-8")
        work_t = ctx_dir / "router_work"
        work_t.mkdir(mode=0o700)
        return ctx_dir, task_real, work_t

    def test_25_readonly_fault_file_never_written_and_modes(self) -> None:
        sc = self.make_sandbox("ro_fault", register=True)
        ctx_dir, task_real, work_t = self._prepare_direct_exec_inputs(sc, "ro")
        out_dir = ctx_dir / "out_ro"
        fl_file = ctx_dir / "fault_readonly.json"
        fl_file.write_text('{"fault":"bootstrap_fail"}', encoding="utf-8")
        fl_file.chmod(0o444)
        sha_before = hashlib.sha256(fl_file.read_bytes()).hexdigest()
        mtime_before = fl_file.stat().st_mtime_ns

        # Build script cleanly with explicit positional paths (avoid accidental variable interpolation).
        def run_direct(fault_path: Path, out_d: Path):
            fl_arg = fault_path.as_posix()
            code = (
                '. "$1" || exit 10\n'
                '. "$2" || exit 11\n'
                'export FSS4_TXN_JQ="${FSS4_DNS_JQ}" FSS4_TXN_SHA="${FSS4_DNS_SHA}"\n'
                'export FSS4_EXEC_REAL_TASK_FILE="$4"\n'
                'export FSS4_TXN_WORK="$5"\n'
                'export FSS4_TXN_ROOT="${FSS4_TXN_DIR}"\n'
                'fss4_dns_exec "$3/plan.json" "$3/task_snap.json" "$3/scope_snap.json" "$3/recovery.json" "$6" "$7"\n'
            )
            cmd = sc.shell_prefix() + ["-c", code, "sh", str(DNS_SH), str(TXN_SH), str(ctx_dir), task_real.as_posix(), work_t.as_posix(), fl_arg, out_d.as_posix()]
            # positional mapping: $1 DNS, $2 TXN, $3 ctx_dir, $4 task_real, $5 work_t, $6 fl, $7 out_d
            p = subprocess.run(cmd, capture_output=True, text=True, env=sc.env, timeout=60)
            assert sc.spies_log.read_bytes() == b""
            return p

        r1 = run_direct(fl_file, out_dir)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(fl_file.stat().st_mode & 0o777, 0o444)
        self.assertEqual(hashlib.sha256(fl_file.read_bytes()).hexdigest(), sha_before)
        self.assertEqual(fl_file.stat().st_mtime_ns, mtime_before)
        rec1 = json.loads((out_dir / "receipt.json").read_text())
        self.assertEqual(rec1["state"], "failed")
        self.assertEqual(rec1["failure"]["code"], "BOOTSTRAP_FAILED")
        # Evidence written on failed path too, with final scopeStateDigest matching live scopeState
        ev1 = json.loads((out_dir / "evidence.json").read_text())
        self.assertEqual(ev1["scopeStateDigest"], canon_sha256(sc.read_ss()))
        self.assertIs(ev1["loadedVerified"], False)

        # Missing fault_file path must NOT be created by plugin (old cp bug would have created it).
        missing_fl = ctx_dir / "never_created_fault.json"
        out_missing = ctx_dir / "out_missing"
        # Use fixture bootstrap failure so pre-publish fails without touching fault_file
        ss_bad = sc.read_ss()
        ss_bad["bootstrap"] = {"dns-trust.example.invalid": {"A": [], "ok": False}}
        sc.write_ss(ss_bad)
        # Also write non-existent fault file check with readback fl_file={} + fixture fail: run direct
        r2 = run_direct(missing_fl, out_missing)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertFalse(missing_fl.exists(), "plugin must never create/cp into missing fault_file")
        rec2 = json.loads((out_missing / "receipt.json").read_text())
        self.assertEqual(rec2["state"], "failed")

        # Normal loaded path with 0444 read-only fault_file {}: must reach loaded and never mutate fault_file.
        sc.write_ss(base_scope_state())
        ctx2, task2, wt2 = self._prepare_direct_exec_inputs(sc, "loaded_ro")
        fl_ok = ctx_dir / "fault_ok_ro.json"
        fl_ok.write_text('{}', encoding="utf-8")
        fl_ok.chmod(0o444)
        out_loaded = ctx_dir / "out_loaded"
        code = (
            '. "$1" || exit 10\n'
            '. "$2" || exit 11\n'
            'export FSS4_TXN_JQ="${FSS4_DNS_JQ}" FSS4_TXN_SHA="${FSS4_DNS_SHA}"\n'
            'export FSS4_EXEC_REAL_TASK_FILE="$4"\n'
            'export FSS4_TXN_WORK="$5"\n'
            'export FSS4_TXN_ROOT="${FSS4_TXN_DIR}"\n'
            'fss4_dns_exec "$3/plan.json" "$3/task_snap.json" "$3/scope_snap.json" "$3/recovery.json" "$6" "$7"\n'
        )
        ctx_dir = ctx2
        p3 = subprocess.run(sc.shell_prefix() + ["-c", code, "sh", str(DNS_SH), str(TXN_SH), str(ctx2),
                                               task2.as_posix(), wt2.as_posix(), fl_ok.as_posix(), out_loaded.as_posix()],
                            capture_output=True, text=True, env=sc.env, timeout=60)
        self.assertEqual(p3.returncode, 0, p3.stderr)
        self.assertEqual(fl_ok.stat().st_mode & 0o777, 0o444)
        self.assertEqual(fl_ok.read_text(), "{}")
        rec3 = json.loads((out_loaded / "receipt.json").read_text())
        self.assertEqual(rec3["state"], "loaded", json.dumps(rec3))
        ev3 = json.loads((out_loaded / "evidence.json").read_text())
        self.assertEqual(ev3["scopeStateDigest"], canon_sha256(sc.read_ss()))
        self.assertEqual(ev3["expectedStoreHash"], canon_sha256_store(sc.store))
        self.assertIs(ev3["loadedVerified"], True)
        self.assertRegex(ev3.get("expectedSavedHash", ""), r"^[0-9a-f]{64}$")
        self.assertEqual(stat.S_IMODE((out_loaded / "evidence.json").stat().st_mode), 0o600)

    def test_26_scope_state_cas_and_evidence_counterexamples(self) -> None:
        sc = self.make_sandbox("cas_ev")
        # Unit-level CAS: stale expected hash must refuse overwrite and leave background bytes untouched.
        cand_doc = {"runtime": {"published": True, "marker": "plugin-cand"}}
        cand_file = sc.dir / "cand_ss.json"
        cand_file.write_text(json.dumps(cand_doc), encoding="utf-8")
        cand_file.chmod(0o600)
        base_ss = sc.read_ss()
        base_hash = canon_sha256(base_ss)
        bg_doc = dict(base_ss, backgroundOnlyKey="BG_WRITE_MUST_SURVIVE")
        sc.write_ss(bg_doc)
        bg_bytes = sc.ss_file.read_bytes()

        script = (
            '. "$2" || exit 10\n'
            'fss4_dns_pick_tools || exit 11\n'
            'fss4_dns_save_ss "$3" "$4"\n'
        )
        r_stale = subprocess.run(sc.shell_prefix() + ["-c", script, "sh", str(TXN_SH), str(DNS_SH),
                                                    cand_file.as_posix(), base_hash],
                                 capture_output=True, text=True, env=sc.env, timeout=30)
        self.assertNotEqual(r_stale.returncode, 0, "CAS with stale pre-hash must fail")
        self.assertEqual(sc.ss_file.read_bytes(), bg_bytes, "stale CAS overwrote background scopeState")
        # Fresh hash succeeds and merges caller doc cleanly
        r_fresh = subprocess.run(sc.shell_prefix() + ["-c", script, "sh", str(TXN_SH), str(DNS_SH),
                                                    cand_file.as_posix(), canon_sha256(sc.read_ss())],
                                 capture_output=True, text=True, env=sc.env, timeout=30)
        self.assertEqual(r_fresh.returncode, 0, r_fresh.stderr)
        self.assertEqual(sc.read_ss(), cand_doc)
        self.assertEqual(stat.S_IMODE(sc.ss_file.stat().st_mode), 0o600)

        # End-to-end background change during load_written hold: background field preserved, not overwritten by stale merge.
        sc2 = self.make_sandbox("cas_bg")
        p = self.assert_plan(sc2.preview()["out"])
        token = sc2.dir / "hold_bg.token"
        env = dict(sc2.env, FSS4_HOLD_TOKEN=str(token), FSS4_HOLD_STAGE="load_written")
        proc = subprocess.Popen(sc2.shell_prefix() + [str(TXN_SH), "change.confirm"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, start_new_session=True)
        proc.stdin.write(json.dumps(confirm_req(p, "U_BG_HOLD")).encode())
        proc.stdin.close()
        proc.stdin = None
        deadline = time.time() + 25
        while not Path(str(token) + ".ready").exists():
            if proc.poll() is not None:
                self.fail(f"holder exited early: {proc.stdout.read()!r} {proc.stderr.read()!r}")
            if time.time() > deadline:
                os.killpg(proc.pid, signal.SIGKILL)
                self.fail("load_written hold timeout")
            time.sleep(0.05)
        ss_bg = sc2.read_ss()
        ss_bg["backgroundMarker"] = "BG_CONCURRENT_99"
        sc2.write_ss(ss_bg)
        token.write_text("release\n", encoding="utf-8")
        out_stdout = proc.stdout.read()
        proc.wait(timeout=30)
        proc.stdout.close()
        proc.stderr.close()
        out = json.loads(out_stdout)
        self.assert_receipt(out, state="loaded")
        self.assertEqual(sc2.read_ss().get("backgroundMarker"), "BG_CONCURRENT_99")
        self.assertEqual(sc2.runtime_summary()["publishCount"], 1)
        sc2.assert_clean_modes(self)

        # Evidence counterexamples via direct loaded exec on fresh out_dir:
        # (a) positive self-check passes; (b) background scopeState change after run -> check fails;
        # (c) tampered evidence scopeStateDigest -> fails; (d) forced evidence check failure inside exec wrapper -> protected, never loaded.
        sc3 = self.make_sandbox("ev_neg")
        ctx3, task3, wt3 = self._prepare_direct_exec_inputs(sc3, "evpos")
        out3 = ctx3 / "out_ev"
        code_direct = (
            '. "$1" || exit 10\n'
            '. "$2" || exit 11\n'
            'export FSS4_TXN_JQ="${FSS4_DNS_JQ}" FSS4_TXN_SHA="${FSS4_DNS_SHA}"\n'
            'export FSS4_EXEC_REAL_TASK_FILE="$4"\n'
            'export FSS4_TXN_WORK="$5"\n'
            'export FSS4_TXN_ROOT="${FSS4_TXN_DIR}"\n'
            'fss4_dns_exec "$3/plan.json" "$3/task_snap.json" "$3/scope_snap.json" "$3/recovery.json" "$6" "$7"\n'
        )
        fl_empty = ctx3 / "f_empty.json"
        fl_empty.write_text("{}", encoding="utf-8")
        fl_empty.chmod(0o444)
        p_ok = subprocess.run(sc.shell_prefix() + ["-c", code_direct, "sh", str(DNS_SH), str(TXN_SH), str(ctx3),
                                                   task3.as_posix(), wt3.as_posix(), fl_empty.as_posix(), out3.as_posix()],
                              capture_output=True, text=True, env=sc3.env, timeout=60)
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertEqual(json.loads((out3 / "receipt.json").read_text())["state"], "loaded")
        ev_ok = json.loads((out3 / "evidence.json").read_text())
        self.assertEqual(ev_ok["scopeStateDigest"], canon_sha256(sc3.read_ss()))

        # Tampered evidence scopeStateDigest -> plugin checker rejects
        ev_bad = dict(ev_ok, scopeStateDigest="0" * 64)
        (out3 / "evidence.json").write_text(json.dumps(ev_bad), encoding="utf-8")
        r_chk = subprocess.run(sc.shell_prefix() + ["-c",
                              '. "$1"; fss4_dns_pick_tools; FSS4_DNS_OUT="$2" FSS4_DNS_WORK="$3"; export FSS4_DNS_WORK; fss4_dns_check_exec_evidence loaded',
                              "sh", str(DNS_SH), str(out3), (out3 / "work").as_posix()], capture_output=True, text=True, env=sc3.env, timeout=30)
        self.assertNotEqual(r_chk.returncode, 0, "tampered evidence scopeStateDigest must fail check")

        # Background scopeState change after exec makes old evidence inconsistent -> check fails
        (out3 / "evidence.json").write_text(json.dumps(ev_ok), encoding="utf-8")
        ss_after_ev = sc3.read_ss()
        ss_after_ev["bgLater"] = True
        sc3.write_ss(ss_after_ev)
        r_chk2 = subprocess.run(sc.shell_prefix() + ["-c",
                               '. "$1"; fss4_dns_pick_tools; FSS4_DNS_OUT="$2" FSS4_DNS_WORK="$3"; export FSS4_DNS_WORK; fss4_dns_check_exec_evidence loaded',
                               "sh", str(DNS_SH), str(out3), (out3 / "work").as_posix()], capture_output=True, text=True, env=sc3.env, timeout=30)
        self.assertNotEqual(r_chk2.returncode, 0, "scopeState changed after run -> stale evidence must fail check")

        # Outer exec wrapper forced negative: when evidence checker fails, loaded receipt is replaced by protected + guard.
        sc4 = self.make_sandbox("ev_wrap_neg")
        ctx4, task4, wt4 = self._prepare_direct_exec_inputs(sc4, "evneg")
        out4 = ctx4 / "out_wrap"
        fl4 = ctx4 / "f4.json"
        fl4.write_text("{}", encoding="utf-8")
        nl = chr(10)
        code_wrap = code_direct.replace('fss4_dns_exec "$3/plan.json"', "fss4_dns_check_exec_evidence() { return 1; }" + nl + 'fss4_dns_exec "$3/plan.json"', 1)
        p_wrap = subprocess.run(sc.shell_prefix() + ["-c", code_wrap, "sh", str(DNS_SH), str(TXN_SH), str(ctx4),
                                                     task4.as_posix(), wt4.as_posix(), fl4.as_posix(), out4.as_posix()],
                                capture_output=True, text=True, env=sc4.env, timeout=60)
        self.assertEqual(p_wrap.returncode, 0, p_wrap.stderr)
        rec4 = json.loads((out4 / "receipt.json").read_text())
        self.assertNotEqual(rec4["state"], "loaded", f"unverified loaded must never be emitted: {rec4}")
        self.assertEqual(rec4["state"], "protected")
        self.assertIn(rec4["guardState"], ("active", "unknown"))
        ev4 = json.loads((out4 / "evidence.json").read_text())
        self.assertIs(ev4["loadedVerified"], False)
        self.assertEqual(ev4["scopeStateDigest"], canon_sha256(sc4.read_ss()))

    def test_27_preview_clock_semantics_fake_clock_counterexample(self) -> None:
        def iso_epoch(iso: str) -> int:
            return int(datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())

        exp_t0 = datetime.fromtimestamp(T0 + 300, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # TEST_MODE=1 uses fixture T0 when clock trusted
        sc = self.make_sandbox("clock_gate")
        p_t0 = self.assert_plan(sc.preview(extra_env={"FSS4_TEST_MODE": "1", "FSS4_PREVIEW_NOW_EPOCH": str(T0)})["out"])
        self.assertEqual(p_t0["expiresAt"], exp_t0)
        # Direct shared clock parity
        r_now = subprocess.run(["sh", "-c", '. "$1"; fss4_exec_now_epoch', "sh", str(EXEC_SH)],
                               env=dict(sc.env, FSS4_TEST_MODE="1", FSS4_PREVIEW_NOW_EPOCH=str(T0)),
                               capture_output=True, text=True, timeout=15)
        self.assertEqual(r_now.stdout.strip(), str(T0))

        # TEST_MODE=0 must completely ignore fake FSS4_PREVIEW_NOW_EPOCH and use real date+300 (preview AND confirm).
        fake_ts = 1000000000
        t_before = int(time.time())
        pv_real = sc.preview(extra_env={"FSS4_TEST_MODE": "0", "FSS4_PREVIEW_NOW_EPOCH": str(fake_ts)})
        t_after = int(time.time())
        p_real = self.assert_plan(pv_real["out"])
        exp_ep = iso_epoch(p_real["expiresAt"])
        self.assertGreaterEqual(exp_ep, t_before + 300)
        self.assertLessEqual(exp_ep, t_after + 300 + 3)
        self.assertNotEqual(exp_ep, fake_ts + 300)
        self.assertNotEqual(p_real["expiresAt"], exp_t0)
        # End-to-end confirm with fake clock in TEST_MODE=0 is not falsely EXPIRED (router wall clock + real now).
        self.assert_receipt(sc.confirm(p_real, "U_REAL_CLOCK_CONFIRM", extra_env={"FSS4_TEST_MODE": "0", "FSS4_PREVIEW_NOW_EPOCH": str(fake_ts)})["out"], state="loaded")

        # CLOCK_TRUSTED=0 -> expiresAt null in both modes even with fixture clock set.
        for tm in ("0", "1"):
            pv_u = sc.preview(extra_env={"FSS4_TEST_MODE": tm, "FSS4_CLOCK_TRUSTED": "0",
                                         "FSS4_PREVIEW_NOW_EPOCH": str(T0)})
            self.assertIsNone(self.assert_plan(pv_u["out"])["expiresAt"])

        # Static guard: no direct FSS4_PREVIEW_NOW_EPOCH read outside fss4_dns_now_epoch fallback block.
        src_lines = DNS_SH.read_text(encoding="utf-8").splitlines()
        in_now_fn = False
        for ln in src_lines:
            if ln.startswith("fss4_dns_now_epoch() {"):
                in_now_fn = True
            if "FSS4_PREVIEW_NOW_EPOCH" in ln:
                self.assertTrue(in_now_fn, f"direct fixture clock read outside fss4_dns_now_epoch: {ln}")
            if in_now_fn and ln == "}":
                in_now_fn = False

    def test_28_phase0_regressions_b1_b6_m6_m7(self) -> None:
        # 107-B1: post-load rollback increments savedRevision (12 -> 14), never reuses 12, old R12 plan conflicts.
        ss = base_scope_state()
        ss["listeners"] = {"udp": True, "tcp": False}
        sc = self.make_sandbox("b1_mono", ss_doc=ss)
        p_old12 = self.assert_plan(sc.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
        p_unused12 = self.assert_plan(sc.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}], grantId="UnusedR12Grant")["out"])
        r_rb = self.assert_receipt(sc.confirm(p_old12, "U_B1_RB")["out"], state="old_running", loaded=12)
        self.assertEqual(r_rb["savedRevision"], 14)
        self.assertEqual(sc.read_store()["savedRevision"], 14)
        self.assertEqual(sc.executor_runs(), 1)
        # Another unused R12 plan cannot match post-rollback store because savedRevision advanced to 14.
        r_stale = sc.confirm(p_unused12, "U_B1_STALE")
        self.assert_fault(r_stale["out"], "CONFLICT", "change.confirm", writes=0)

        # 107-B6 (S107-11): ss_basic_node_ipv4_only / node.ipv4Only escalates effects with full_restart,
        # and confirm precheck emits REPLAN when recomputed effects expand beyond plan.effects.
        ss2 = base_scope_state()
        ss2["answers"]["n42.purev6.example.invalid"]["A"] = ["203.0.113.42"]
        sc2 = self.make_sandbox("b6_replan", ss_doc=ss2)
        p_v4 = self.assert_plan(sc2.preview([
            {"field": "ss_basic_dns_plan", "before": "1", "after": "2"},
            {"field": "ss_basic_node_ipv4_only", "before": "0", "after": "1"},
        ])["out"])
        self.assertIn("full_restart", p_v4["effects"])
        p_v4_alias = self.assert_plan(sc2.preview([{"field": "node.ipv4Only", "before": "0", "after": "1"}])["out"])
        self.assertIn("full_restart", p_v4_alias["effects"])

        # Preview without nodeV4Only -> scopeState flips nodeV4Only=True before confirm -> REPLAN (effects)!
        sc3 = self.make_sandbox("b6_replan_confirm", ss_doc=ss2)
        p_no_v4 = self.assert_plan(sc3.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
        self.assertNotIn("full_restart", p_no_v4["effects"])
        ss3 = sc3.read_ss()
        ss3["nodeV4Only"] = True
        sc3.write_ss(ss3)
        r_rep = sc3.confirm(p_no_v4, "U_DNS_REPLAN")
        self.assert_fault(r_rep["out"], "REPLAN", "change.confirm", "effects", writes=0)
        self.assertIsNone(sc3.task_by_rid("U_DNS_REPLAN"))

        # 107-M6: deterministic inputDigest/planId across identical previews; grantId changes inputDigest without leaking.
        sc4 = self.make_sandbox("m6_det")
        p_a = self.assert_plan(sc4.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
        p_b = self.assert_plan(sc4.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}])["out"])
        self.assertEqual(p_a["inputDigest"], p_b["inputDigest"])
        self.assertEqual(p_a["planId"], p_b["planId"])
        p_g = self.assert_plan(sc4.preview([{"field": "ss_basic_dns_plan", "before": "1", "after": "2"}], grantId="GrantDnsSecret99")["out"])
        self.assertNotEqual(p_a["inputDigest"], p_g["inputDigest"])
        self.assertNotIn("GrantDnsSecret99", json.dumps(p_g))

        # 107-M7: symlinked or missing FSS4_MOCK_STORE_FILE cleanly emits STORAGE_READ_ERROR.
        sym_store = sc4.dir / "sym_store.json"
        sym_store.symlink_to(sc4.store)
        r_sym = sc4.preview(extra_env={"FSS4_MOCK_STORE_FILE": str(sym_store)})
        self.assertEqual(r_sym["rc"], 0)
        self.assert_fault(r_sym["out"], "STORAGE_READ_ERROR", "change.preview", writes=0)
        r_miss = sc4.preview(extra_env={"FSS4_MOCK_STORE_FILE": str(sc4.dir / "no_such_store.json")})
        self.assertEqual(r_miss["rc"], 0)
        self.assert_fault(r_miss["out"], "STORAGE_READ_ERROR", "change.preview", writes=0)

    def test_29_phase3_source_remove_table_id_and_url_source_redaction(self) -> None:
        sc = self.make_sandbox("p3_ev", register=False)
        ctx = {"currentVersion": 50, "wanEpoch": 11, "tableId": "T_CUR_50", "wan6Ready": False, "nowSec": 500}
        # Stale tableId AND missing tableId events + pre-queued drain items must be discarded with 0 writes.
        r_stale_tid = self.pure_event(sc, {
            "runtime6": "pending",
            "queue": [
                {"id": "q-old-tid", "type": "dns_reload", "version": 50, "wanEpoch": 11, "tableId": "T_OLD_49", "needsWan6": False, "nextAtSec": 0, "ok": True},
                {"id": "q-miss-tid", "type": "dns_reload", "version": 50, "wanEpoch": 11, "needsWan6": False, "nextAtSec": 0, "ok": True},
            ],
        }, [
            {"id": "ev-stale-tid", "type": "wan6_ready", "version": 50, "wanEpoch": 11, "tableId": "T_OLD_49"},
            {"id": "ev-miss-tid", "type": "wan6_ready", "version": 50, "wanEpoch": 11},
        ], ctx)
        self.assertEqual(r_stale_tid["report"]["discarded"], 4)
        self.assertEqual(r_stale_tid["report"]["applied"], 0)
        self.assertEqual(r_stale_tid["state"]["queue"], [])

        # URL credential source_remove must sanitize BEFORE queueing (drainQueue=False) and applying!
        raw_url_cred = "https://user:Pass99@sub.invalid/feed?k=1"
        r_q_cred = self.pure_event(sc, {}, [
            {"id": "ev-rm-cred", "type": "source_remove", "version": 50, "wanEpoch": 11, "tableId": "T_CUR_50", "sourceId": raw_url_cred},
        ], dict(ctx, drainQueue=False))
        self.assertNotIn("Pass99", json.dumps(r_q_cred, ensure_ascii=False))
        self.assertEqual(r_q_cred["state"]["queue"][0]["payload"]["sourceId"], "subscription_source")
        self.assertEqual(r_q_cred["state"]["queue"][0]["tableId"], "T_CUR_50")

        # Wait-period source_remove + plan_switch + sub_domain on sources & frontDomains
        r_rm = self.pure_event(sc, {"domainOverrides": {"subRem": "old-rem.example.invalid"}}, [
            {"id": "ev-rm", "type": "source_remove", "version": 50, "wanEpoch": 11, "tableId": "T_CUR_50", "sourceId": "subRem"},
            {"id": "ev-ps", "type": "plan_switch", "version": 50, "wanEpoch": 11, "tableId": "T_CUR_50", "dnsPlan": "2"},
            {"id": "ev-sd-s", "type": "sub_domain", "version": 50, "wanEpoch": 11, "tableId": "T_CUR_50", "payload": {"sourceId": "subOv", "domain": "ov-src.example.invalid"}},
            {"id": "ev-sd-f", "type": "sub_domain", "version": 50, "wanEpoch": 11, "tableId": "T_CUR_50", "payload": {"sourceId": "frontOv", "domain": "ov-front.example.invalid"}},
        ], ctx)
        self.assertTrue(r_rm["dirty"])
        self.assertNotIn("subRem", r_rm["state"]["domainOverrides"])
        self.assertIn("subRem", r_rm["state"]["removedSources"])
        self.assertEqual(r_rm["state"]["planSwitch"], "2")

        ss = base_scope_state()
        ss["runtime"] = r_rm["state"]
        ss["frontDomains"] = [{"sourceId": "frontOv", "source": "front_explicit", "domain": "old-front.example.invalid"}]
        ss["sources"] = [
            {"id": "s-rem", "kind": "node", "domain": "removed-src.example.invalid", "source": "subRem", "sourceId": "subRem", "group": "grp_rem"},
            {"id": "s-ov", "kind": "node", "domain": "old-src.example.invalid", "source": "subOv", "sourceId": "subOv", "group": "grp_ov"},
            {"id": "s-sec", "kind": "node", "domain": "shared-url.example.invalid", "sourceId": raw_url_cred,
             "source": "https://user:TopSecretPass99@sub.example.invalid/feed?token=TOK777", "group": "grp_sec"},
        ]
        st_v4 = make_store(2, dns="1")
        st_v4["kv"]["ss_basic_node_ipv4_only"] = "1"
        comp = self.pure_compile(sc, store=st_v4, ss=ss)
        self.assertEqual(comp["dnsPlan"], "2", "runtime.planSwitch must switch active DNS plan on compile")
        self.assertNotIn("removed-src.example.invalid", comp["nodeDomains"])
        self.assertIn("ov-src.example.invalid", comp["nodeDomains"])
        self.assertNotIn("old-src.example.invalid", comp["nodeDomains"])
        self.assertIn("ov-front.example.invalid", comp["frontDomains"])
        self.assertNotIn("old-front.example.invalid", comp["frontDomains"])
        self.assertIn("shared-url.example.invalid", comp["nodeDomains"])
        self.assertIn("tag:grp_sec", comp["chinaDnsNg"]["noIpv6Tags"])
        comp_txt = json.dumps(comp, ensure_ascii=False)
        for leak in ("TopSecretPass99", "Pass99", "TOK777", "https://user:", "https:__user"):
            self.assertNotIn(leak, comp_txt)
        self.assertEqual(comp["byDomain"]["shared-url.example.invalid"]["sourceNames"], ["subscription_source"])
        self.assertTrue(all(s["sourceId"] == "subscription_source" for s in comp["byDomain"]["shared-url.example.invalid"]["sources"]))

        # Verify ChinaDNS-NG configRefs dedicated-source no-ipv6 tag parity on plan 1
        ss_p1 = copy.deepcopy(ss)
        ss_p1["runtime"]["planSwitch"] = "1"
        comp_p1 = self.pure_compile(sc, store=st_v4, ss=ss_p1)
        self.assertEqual(comp_p1["dnsPlan"], "1")
        self.assertIn("chinadns-ng.no-ipv6.tag:grp_sec", comp_p1["configRefs"])

        # End-to-end confirm persists removedSources into scopeState.runtime + honors keep+NOERROR rcode + tableId drain
        sc_e2e = self.make_sandbox("p3_e2e")
        ss_e2e = base_scope_state()
        ss_e2e["tableId"] = "T_E2E_12"
        ss_e2e["localQueries"] = {"video.invalid": {"aaaaRcode": "NOERROR"}}
        ss_e2e["events"] = [
            {"id": "e2e-stale-tid", "type": "source_remove", "version": 12, "wanEpoch": 4, "tableId": "T_OLD_11", "sourceId": "mustNotRemove"},
            {"id": "e2e-rm", "type": "source_remove", "version": 12, "wanEpoch": 4, "tableId": "T_E2E_12", "sourceId": "subDroppedE2E"},
        ]
        sc_e2e.write_ss(ss_e2e)
        p_e2e = self.assert_plan(sc_e2e.preview()["out"])
        self.assert_receipt(sc_e2e.confirm(p_e2e, "U_P3_E2E")["out"], state="loaded")
        rt_after = sc_e2e.read_ss()["runtime"]
        self.assertIn("subDroppedE2E", rt_after.get("removedSources", []))
        self.assertNotIn("mustNotRemove", rt_after.get("removedSources", []))
        sc_e2e.assert_clean_modes(self)


if __name__ == "__main__":
    unittest.main()

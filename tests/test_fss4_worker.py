"""Reopen the real health worker between samples in an isolated #107 writer."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_fss4_health import HEALTH_SH, handoff_ctx, sample


class Worker(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "worker"
        self.ctx = dict(handoff_ctx(), schema=2, policyConfirmed=True, proofId="verify8", shunt=True)

    def tick(self, seq, fail=False):
        ctx = self.ctx
        ctx["currentSample"] = sample("s" + str(seq), seq, result="timeout",
                                      latencyMs=None, monoMs=10000 + 5000 * seq)
        ctx["nowMs"] = ctx["currentSample"]["monoMs"] + 1000
        (self.root / "context").write_text(json.dumps(ctx))
        shell = ["busybox", "ash"] if ctx["schema"] == 1 else ["sh"]
        result = subprocess.run(shell + ["-c", """
            . "$1"
            fss4_health_worker_tick "$PWD/worker" "$PWD/context" 9>>"$PWD/fss4.writer"
            """, "tick", str(HEALTH_SH)], cwd=self.root,
            env=dict(os.environ, TMPDIR=str(self.root), FSS4_COMMON_SH=str(HEALTH_SH.with_name("ss_fss4_common.sh"))),
            capture_output=True, text=True, timeout=15)
        if fail:
            self.assertNotEqual(result.returncode, 0)
            return
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(self.state.stat().st_mode & 0o077, 0)
        return json.loads(result.stdout)

    def test_handoff_and_query(self):
        for schema in (1, 2):
            self.state.unlink(missing_ok=True)
            self.ctx.update(schema=schema, receipt=None)
            for i in range(1, 5):
                self.assertIsNone(self.tick(i)["requestId"])
            self.assertEqual(self.tick(4)["reason"], "DUPLICATE")
            result = self.tick(5)
            self.assertEqual(result["decision"], "submitted", result)
            before = self.state.read_bytes()
            plan = json.loads(before)["pending"]
            self.assertEqual(plan["newSystem"], "A:u8")
            self.assertEqual(plan["newBackup"], "A:u2")
            self.assertEqual(plan["followOwners"], ["rtc.4"])
            self.assertEqual(plan["changes"][1]["field"], "ssconf_basic_node" if schema == 1 else "fss_node_current")
            self.assertEqual(self.tick(6)["reason"], "QUERY_ORIGINAL")
            receipt = {k: plan[k] for k in ("requestId", "planId", "inputDigest", "epoch", "followPathDigests")}
            receipt.update(status="restored", system="A:u2", backup="A:u8",
                           verified=True, fixedUnchanged=False, endMonoMs=40000)
            self.ctx["receipt"] = receipt
            self.assertEqual(self.tick(6)["reason"], "QUERY_ORIGINAL")
            self.assertEqual(self.state.read_bytes(), before)
            receipt["fixedUnchanged"] = True
            self.assertEqual(self.tick(6)["cooldownUntilMs"], 100000)
            self.assertIsNone(json.loads(self.state.read_text())["pending"])

    def test_status_collector(self):
        import hashlib
        import shutil
        ctx = self.ctx
        file = self.root / "daemon.json"
        def collect(seq, *, owned=True, duplicate=False, stale=False, timeout=True):
            row = dict(name="foreign4", ok=False, status_code=0, elapsed_ms=5200)
            rows = [row, dict(name="foreign6", ok=True), dict(name="china", ok=True)]
            if duplicate:
                rows.append(row)
            file.write_text(json.dumps(dict(seq=seq, results=rows)))
            s = sample("s" + str(seq), seq)
            ctx["nowMs"] = s["monoMs"] + 1000
            ctx["currentSample"] = sample("ignored", 300)
            ctx["statusBinding"] = dict(s, processVerified=owned, listenerVerified=True,
                                        failure="timeout" if timeout else "framework",
                                        sha256=hashlib.sha256(file.read_bytes()).hexdigest())
            if stale:
                file.write_text("{}")
            (self.root / "context").write_text(json.dumps(ctx))
            r = subprocess.run([shutil.which("busybox"), "ash", "-c", """
                . "$1"
                fss4_health_status_tick "$PWD/worker" "$PWD/context" "$PWD/daemon.json" 9>>"$PWD/fss4.writer"
                """, "collector", str(HEALTH_SH)], cwd=self.root,
                env=dict(os.environ, TMPDIR=str(self.root), FSS4_TEST_MODE="1",
                         FSS4_COMMON_SH=str(HEALTH_SH.with_name("ss_fss4_common.sh"))),
                capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 0, r)
            return json.loads(r.stdout)
        for bad in (dict(owned=False), dict(duplicate=True), dict(stale=True), dict(timeout=False)):
            self.assertEqual(collect(1, **bad)["decision"], "hold")
        for n in range(1, 5):
            self.assertIsNone(collect(n)["requestId"])
        self.assertEqual(collect(5)["decision"], "submitted")
        self.assertEqual(collect(5)["reason"], "QUERY_ORIGINAL")
        self.assertNotIn("ignored", self.state.read_text())

    def test_producer_binding(self):
        import time
        root = self.root
        def put(name, value):
            p = root / name
            p.parent.mkdir(exist_ok=True, parents=True)
            p.write_text(value)
            return p
        for pid, mode, name in [(77, "daemon", "status-tool.pid"), (88, "serve", "status-tool-serve.pid")]:
            put("var/run/" + name, str(pid))
            put(f"proc/{pid}/stat", f"{pid} (status-tool) " + "1 " * 20)
            (root / f"proc/{pid}/exe").symlink_to("/jffs/.koolshare/bin/status-tool")
            put(f"proc/{pid}/cmdline", "status-tool\0" + mode +
                "\0--state-file\0/tmp/upload/ss_status_daemon.json\0--foreign-proxy\0socks5://127.0.0.1:23456\0")
        now = int(time.time())
        file = put("tmp/upload/ss_status_daemon.json", json.dumps(dict(results=[], updated_at_ms=now*1000)))
        boot = int(time.time()) - 100
        kernel = put("proc/stat", f"btime {boot}\n")
        def capture(core=1):
            return subprocess.run(["busybox", "ash", "-c", """
. "$1/ss_fss4_runtime.sh" && . "$1/ss_fss4_status_read.sh"
fss4_rt_owner() { echo "proc $CORE 11 22"; }
fss4_status_capture "$PWD/private"
""", "capture", str(HEALTH_SH.parent)], cwd=root,
                env=dict(os.environ, CORE=str(core), FSS4_TEST_MODE="1", FSS4_TEST_ROOT=str(root)),
                text=True, capture_output=True, timeout=10)
        self.assertNotEqual(capture().returncode, 0)
        (root / "var/run/status-tool.pid").unlink()
        good = capture()
        self.assertTrue(good.stdout.startswith("serve "), good)
        self.assertEqual(file.read_bytes(), (root / "private").read_bytes())
        hz = os.sysconf("SC_CLK_TCK")
        stamp = now - boot
        valid = file.read_text()
        for invalid in [None, (now-10)*1000, (now+60)*1000, "bad"]:
            file.write_text(json.dumps(dict(results=[], updated_at_ms=invalid)))
            self.assertNotEqual(capture().returncode, 0)
        file.write_text(valid)
        self.assertNotEqual(capture(hz * stamp).returncode, 0)
        self.assertNotEqual(capture(hz * (stamp - 1)).returncode, 0)
        self.assertEqual(capture(hz * (stamp - 2)).returncode, 0)
        stat = root / "proc/88/stat"
        old = stat.read_text()
        stat.write_text("88 (status-tool) " + "1 " * 19 + str(hz * stamp))
        self.assertNotEqual(capture().returncode, 0)
        stat.write_text(old)
        kernel.write_text("cpu 0 0\n")
        self.assertNotEqual(capture().returncode, 0)
        kernel.write_text(f"btime {boot}\n")
        args = root / "proc/88/cmdline"
        old = args.read_text()
        args.write_text(old + "--state-file=elsewhere\0")
        self.assertNotEqual(capture().returncode, 0)
        args.write_text(old)
        os.utime(file, (1, time.time()-20))
        self.assertNotEqual(capture().returncode, 0)
        # Dynamic max_age: --interval-ms 30000 scales TTL to 70s (accepts 25s, rejects 80s).
        args.write_text(old + "--interval-ms\x0030000\x00")
        t25 = int(time.time()) - 25
        file.write_text(json.dumps(dict(results=[], updated_at_ms=t25*1000)))
        os.utime(file, (1, t25))
        scaled = capture()
        self.assertEqual(scaled.returncode, 0, scaled)
        self.assertEqual(scaled.stdout.strip().split()[-1], "70", scaled.stdout)
        args.write_text(old + "--interval-ms=030000\x00")
        self.assertEqual(capture().stdout.strip().split()[-1], "70")
        args.write_text(old + "--interval-ms=30000\x00--interval-ms\x00")
        self.assertNotEqual(capture().returncode, 0)
        args.write_text(old + "--interval-ms\x0030000\x00")
        file.write_text(json.dumps(dict(results=[], updated_at_ms=(now-80)*1000)))
        os.utime(file, (1, time.time()-80))
        self.assertNotEqual(capture().returncode, 0)
        file.write_text(valid)
        file.touch()
        put("proc/88/cmdline", "status-tool\0serve\0")
        self.assertNotEqual(capture().returncode, 0)

    def test_no_trigger(self):
        self.ctx["policyConfirmed"] = False
        self.tick(1, fail=True)
        self.assertFalse(self.state.exists())
        self.ctx["policyConfirmed"] = True
        self.ctx["followVerifications"]["rtc.4"]["ok"] = False
        for i in range(1, 6):
            self.assertIsNone(self.tick(i)["requestId"])
        self.ctx["policy"]["mode"] = "notify"
        self.tick(6, fail=True)
        self.ctx["policyVersion"] += 1
        self.ctx["wanRecovering"] = True
        self.assertEqual(self.tick(6)["decision"], "hold")
        self.assertEqual(json.loads(self.state.read_text())["health"]["window"], [])
        self.ctx["wanRecovering"] = False
        for i in range(7, 12):
            result = self.tick(i)
        self.assertEqual(result["decision"], "notify")
        self.state.write_text("{")
        self.tick(12, fail=True)
        self.assertEqual(self.state.read_text(), "{")


if __name__ == "__main__":
    unittest.main()

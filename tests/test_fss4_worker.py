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

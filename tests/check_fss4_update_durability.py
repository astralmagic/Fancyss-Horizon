"""Inject journal failures only in disposable copies of the mock executor."""
import unittest
from unittest.mock import patch
import test_fss4_update as update


class Durability(unittest.TestCase):
    def test_boundaries(self):
        t = update.Fss4UpdateTests()
        t.setUpClass()
        t.setUp()
        self.addCleanup(t.tearDown)
        for index, phase in enumerate(("ws_handoff_intent", "handoff_done", "replace_intent", "files_replaced", "saved")):
            with self.subTest(phase=phase):
                sc = t.make_sandbox(phase)
                plan = t.preview_ok(sc, "update.package")
                before = sc.read_ss()
                copy = sc.dir / "update-test.sh"
                src = update.UPDATE_SH.read_text(encoding="utf-8")
                header = "fss4_upd_journal_patch() {"
                self.assertEqual(src.count(header), 1)
                inject = """\n    case "$1" in *'"%s"'*) return 1 ;; esac""" % phase
                copy.write_text(src.replace(header, header + inject), encoding="utf-8")
                copy.chmod(0o700)
                with patch.object(update, "UPDATE_SH", copy):
                    result = t.direct_exec(sc, plan, "U-durable-" + str(index), {})
                self.assertEqual(result["rc"], 0, result)
                rec = result["receipt"]
                self.assertEqual(rec["failure"]["code"], "DURABILITY_UNAVAILABLE", rec)
                after = sc.read_ss()
                if index == 0:
                    self.assertEqual(rec["state"], "failed")
                    self.assertEqual(before, after)
                else:
                    self.assertEqual(rec["state"], "old_running", rec)
                    self.assertEqual(rec["rollback"], "restored")
                    self.assertEqual(before["files"], after["files"])
                    self.assertEqual(before["registration"], after["registration"])
                    self.assertEqual(before["service"]["running"], after["service"]["running"])


if __name__ == "__main__":
    unittest.main()

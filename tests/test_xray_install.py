"""Exercise the actual installer in private directories, without router privileges."""
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from test_p2_regressions import ROOT, shell_function


class XrayInstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.core = self.root / "bin/xray"
        self.data = self.root / "data/xray"
        self.src = self.root / "new"
        self.core.parent.mkdir()
        self.data.parent.mkdir()
        self.src.write_text("#!/bin/sh\necho Xray new\n")
        self.lib = (ROOT / "fancyss/scripts/ss_xray_install.sh").read_text()
        self.lib = self.lib.replace("/koolshare/bin/xray", str(self.core))
        self.lib = self.lib.replace("=/data/xray", "=" + str(self.data))
        self.lib = self.lib.replace("/tmp/fancyss_xray_install.lock", str(self.root / "lock"))
        self.lib += """
echo_date(){ echo "$@"; }
df(){ echo "ubi:data 17200 5412 10876 33% /data"; }
"""
        self.shell = ["busybox", "sh"] if shutil.which("busybox") else ["sh"]

    def run_script(self, code, ok=True):
        result = subprocess.run(self.shell + ["-c", self.lib + code], cwd=self.root,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode == 0, ok, result)
        self.assertFalse((self.root / "lock").exists())
        self.assertFalse(list(self.root.glob("*/xray.install.*")))
        return result.stdout

    plan = 'xri_stage ./new && xri_activate && xri_commit\n'

    def test_missing_and_repeat(self):
        self.run_script(self.plan)
        self.assertEqual(self.core.readlink(), self.data)
        self.assertEqual(self.core.read_bytes(), self.src.read_bytes())
        inode = self.core.stat().st_ino
        self.run_script("cp(){ return 1; }\n" + self.plan)
        self.assertEqual(self.core.stat().st_ino, inode)

    def test_data_copy_link_and_space_fallback(self):
        for mock in ['cp(){ case "$2" in */data/*) return 1;; esac; /bin/cp "$@"; }',
                     'ln(){ return 1; }', 'df(){ echo "ubi:data 100 99 1 99% /data"; }']:
            with self.subTest(mock=mock):
                self.run_script(mock + "\n" + self.plan)
                self.assertFalse(self.core.is_symlink())
                self.assertEqual(self.core.read_bytes(), self.src.read_bytes())
                self.assertFalse(self.data.exists())
                self.core.unlink()

    def test_bad_input_or_write_preserves_old(self):
        self.core.write_text("old")
        for mock in ["cp(){ return 1; }", "chmod(){ return 1; }", "mv(){ return 1; }",
                     "cp(){ echo truncated > \"$2\"; }",
                     "echo broken > new", "rm new"]:
            with self.subTest(mock=mock):
                self.run_script(mock + "\n" + self.plan, ok=False)
                self.assertEqual(self.core.read_text(), "old")

    def test_post_install_probe_failure_rolls_back(self):
        self.data.write_text("old")
        self.core.symlink_to(self.data)
        self.src.write_text('#!/bin/sh\ncase "$0" in */bin/xray) exit 1;; esac\necho Xray new\n')
        self.run_script(self.plan, ok=False)
        self.assertEqual(self.core.readlink(), self.data)
        self.assertEqual(self.data.read_text(), "old")

    def test_link_publish_failure(self):
        self.run_script('mv(){ [ "$3" != "$xri_bin" ] && /bin/mv "$@"; }\n' + self.plan, ok=False)
        self.assertFalse(self.core.is_symlink())
        self.assertFalse(self.data.exists())

    def test_broken_link_and_failed_offload(self):
        self.core.symlink_to(self.data)
        self.run_script('df(){ :; }\n' + self.plan)
        self.assertFalse(self.core.is_symlink())
        self.assertEqual(self.core.read_bytes(), self.src.read_bytes())

    def test_abort_after_activation_restores_regular_and_symlink(self):
        self.core.write_text("old")
        for layout in ["regular", "link"]:
            with self.subTest(layout=layout):
                if layout == "link":
                    self.core.rename(self.data)
                    self.core.symlink_to(self.data)
                self.run_script("df(){ :; }\nxri_stage ./new && xri_activate || exit 2\n"
                                'grep -q new "$xri_bin" || exit 3\nexit 9\n', ok=False)
                self.assertEqual(self.core.is_symlink(), layout == "link")
                self.assertEqual(self.core.read_text(), "old")

    def test_standalone_download_and_checksum_errors(self):
        self.core.write_text("old")
        code = shell_function("fancyss/scripts/ss_xray.sh", "update_now")
        code = code.replace("/tmp/xray-update.", str(self.root / "xray-update."))
        for failure in ["network", "checksum"]:
            out = self.run_script(code + "\nfailure=" + failure + """
ARCH=armv7
curl(){
    [ "$failure" != network ] || return 1
    for last do :; done
    case "$last" in
        */md5sum.txt) echo "bad  xray_armv7" > "$last";;
        *) cp ./new "$last";;
    esac
}
install_binary(){ echo installed; }
update_now v1
""", ok=False)
            self.assertNotIn("installed", out)
            self.assertEqual(self.core.read_text(), "old")
            self.assertFalse(list(self.root.glob("xray-update.*")))

    def test_standalone_restart_failure(self):
        self.core.write_text("#!/bin/sh\necho Xray old\n")
        self.core.chmod(0o755)
        code = shell_function("fancyss/scripts/ss_xray.sh", "install_binary")
        code = code.replace("/koolshare/perp", str(self.root / "perp"))
        out = self.run_script(code + """
pidof(){ [ -f stopped ] || echo 123; }
killall(){ touch stopped; }
sleep(){ :; }
start_xray(){ "$xri_bin" -version | tee -a attempts | grep -q old; }
xri_stage ./new && install_binary
""", ok=False)
        self.assertNotIn("更新成功", out)
        self.assertEqual((self.root / "attempts").read_text(), "Xray new\nXray old\n")
        self.assertIn("Xray old", self.core.read_text())

    def test_failed_package_extraction_and_exit_status(self):
        code = shell_function("fancyss/scripts/ss_update.sh", "install_fancyss")
        code = code.replace("/tmp/", str(self.root) + "/") + "\ninstall_fancyss\n"
        (self.root / "installer").write_text("touch executed; exit 17\n")
        archive = self.root / "shadowsocks.tar.gz"
        archive.write_bytes(b"bad")
        self.run_script(code, ok=False)
        for has_core in [False, True]:
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(self.root / "installer", "shadowsocks/install.sh")
                if has_core:
                    tar.add(self.src, "shadowsocks/bin/xray")
            out = self.run_script(code, ok=False)
            self.assertEqual((self.root / "executed").exists(), has_core)
            if has_core:
                self.assertIn("17", out)

    def test_installer_order(self):
        installer = shell_function("fancyss/install.sh", "install_now")
        self.assertNotIn("rm -rf /koolshare/bin/xray", installer)
        self.assertNotIn("rm -rf /data/xray", installer)
        self.assertNotIn('_BINS="xray ', installer)
        steps = ['xri_stage ', 'ssconfig.sh stop', 'rm -rf /koolshare/ss/*',
                 'xri_activate', 'xri_verify ', 'xri_commit', 'dbus set ss_basic_version_local=']
        indices = [installer.index(step) for step in steps]
        self.assertEqual(indices, sorted(indices))


if __name__ == "__main__":
    unittest.main()

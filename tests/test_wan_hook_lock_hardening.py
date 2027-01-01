"""Regression tests for fancyss WAN/nat hook lock integrity and reboot guards."""
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from test_partial_reload import ROOT, extract_shell_function

SSCONFIG_PATH = ROOT / "fancyss" / "ss" / "ssconfig.sh"
SS_CONFIG_PATH = ROOT / "fancyss" / "scripts" / "ss_config.sh"


def extract_case_branch(path: Path, branch: str) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    start = None
    for idx, line in enumerate(lines):
        if line.strip() == f"{branch})":
            start = idx
            break
    if start is None:
        raise AssertionError(f"Case branch {branch} not found in {path}")
    out = []
    for line in lines[start:]:
        if out and line and not line[0].isspace():
            break
        out.append(line)
    return "case \"$ACTION\" in\n" + "\n".join(out) + "\nesac\n"


_SSCONFIG_TEXT = SSCONFIG_PATH.read_text(encoding="utf-8")


def _extract_or_fallback(name: str, fallback: str) -> str:
    try:
        return extract_shell_function(SSCONFIG_PATH, name)
    except AssertionError:
        return fallback


LOCK_FUNCS = "\n".join(
    [
        extract_shell_function(SSCONFIG_PATH, "set_lock"),
        _extract_or_fallback(
            "set_lock_try",
            'set_lock_try() {\n\texec 1000>"$LOCK_FILE"\n\tflock -n -x 1000\n}',
        ),
        extract_shell_function(SSCONFIG_PATH, "unset_lock"),
        _extract_or_fallback("system_rebooting", 'system_rebooting() {\n\treturn 1\n}'),
    ]
)

START_CASE = extract_case_branch(SSCONFIG_PATH, "start")
STOP_CASE = extract_case_branch(SSCONFIG_PATH, "stop")
START_NAT_CASE = extract_case_branch(SSCONFIG_PATH, "start_nat")


def run_bash(script: str, *, timeout: int = 10) -> subprocess.CompletedProcess:
    shell = shutil.which("bash") or "/bin/sh"
    return subprocess.run(
        [shell, "-c", script],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


@unittest.skipUnless(shutil.which("flock"), "requires real flock")
class HookLockHardeningTests(unittest.TestCase):
    def test_unset_lock_keeps_inode_and_blocks_split_brain_across_unlink(self):
        for label, src in (("ssconfig", SSCONFIG_PATH), ("ss_config", SS_CONFIG_PATH)):
            with self.subTest(source=label), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                lock_file = tmp / "koolss.lock"
                if label == "ssconfig":
                    funcs = "\n".join(
                        [
                            extract_shell_function(src, "set_lock"),
                            _extract_or_fallback(
                                "set_lock_try",
                                'set_lock_try() {\n\texec 1000>"$LOCK_FILE"\n\tflock -n -x 1000\n}',
                            ),
                            extract_shell_function(src, "unset_lock"),
                        ]
                    )
                    try_acquire = "set_lock_try"
                else:
                    funcs = "\n".join(
                        extract_shell_function(src, name) for name in ("set_lock", "unset_lock")
                    )
                    try_acquire = "flock -n -x 1000"

                script = f"""
set -u
LOCK_FILE="{lock_file}"
http_response() {{ :; }}
{funcs}

# Holder H owns inode X; P opens fd 1000 on inode X before H releases.
(
    exec 1000>"$LOCK_FILE"
    flock -x 1000
    touch "{tmp}/h_held"
    while [ ! -f "{tmp}/go" ]; do sleep 0.02; done
    unset_lock
) &
h_pid=$!
while [ ! -f "{tmp}/h_held" ]; do sleep 0.01; done

(
    exec 1000>"$LOCK_FILE"
    touch "{tmp}/p_opened"
    sleep 0.1
    flock -x 1000
    touch "{tmp}/p_held"
    sleep 0.8
    flock -u 1000
) &
p_pid=$!
while [ ! -f "{tmp}/p_opened" ]; do sleep 0.01; done

touch "{tmp}/go"
wait "$h_pid"
[ -f "$LOCK_FILE" ] || {{ echo "lock file unlinked on release"; exit 20; }}

# Wait for P to acquire the original inode and still hold it while C tries.
while [ ! -f "{tmp}/p_held" ]; do sleep 0.01; done
if (
    exec 1000>"$LOCK_FILE"
    {try_acquire}
); then
    echo "C acquired lock while P holds original lock (split inode bug)"
    exit 21
fi
wait "$p_pid"
[ -f "$LOCK_FILE" ] || exit 22
"""
                res = run_bash(script, timeout=10)
                self.assertEqual(res.returncode, 0, f"{label}: {res.stdout}\n{res.stderr}")


class HookCaseBehaviorTests(unittest.TestCase):
    def test_hooks_skip_on_reboot_flag(self):
        for label, code, action in (
            ("start_nat", START_NAT_CASE, "start_nat"),
            ("start", START_CASE, "start"),
            ("stop", STOP_CASE, "stop"),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                flag = Path(td) / "reboot.flag"
                flag.touch()
                script = f"""
set -u
ACTION="{action}"
LOCK_FILE="{td}/koolss.lock"
LOG_FILE="{td}/ss_log.txt"
FSS_REBOOT_FLAG_FILE="{flag}"
FSS_SHUNT_DNS_READY_FILE="{td}/dns.ready"
ss_basic_enable=1
logger() {{ :; }}
start_ws() {{ echo start_ws >> "{td}/calls"; }}
disable_ss() {{ echo disable_ss >> "{td}/calls"; }}
fss_socks5_open_bin() {{ echo /koolshare/bin/xray; }}
fss_run_logged() {{ echo run >> "{td}/calls"; }}
{LOCK_FUNCS}
{code}
"""
                res = run_bash(script, timeout=3)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertFalse((Path(td) / "calls").exists(), f"{label} ran during reboot")

    def test_start_nat_nonblocking_skips_when_lock_busy(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            lock_file = tmp / "koolss.lock"
            script = f"""
set -u
exec 9>"{lock_file}"
flock -x 9
(
    ACTION="start_nat"
    LOCK_FILE="{lock_file}"
    LOG_FILE="{tmp}/ss_log.txt"
    FSS_REBOOT_FLAG_FILE="{tmp}/reboot"
    FSS_SHUNT_DNS_READY_FILE="{tmp}/dns.ready"
    ss_basic_enable=1
    logger() {{ echo "logger" >> "{tmp}/calls"; }}
    fss_socks5_open_bin() {{ echo /koolshare/bin/xray; }}
    fss_run_logged() {{ echo "rerun" >> "{tmp}/calls"; }}
{LOCK_FUNCS}
{START_NAT_CASE}
)
rc=$?
flock -u 9
exit "$rc"
"""
            t0 = time.monotonic()
            res = run_bash(script, timeout=2)
            elapsed = time.monotonic() - t0
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertLess(elapsed, 1.5, "start_nat blocked waiting on lock")
            self.assertFalse((tmp / "calls").exists() and "rerun" in (tmp / "calls").read_text())

    def test_start_hook_nonblocking_skips_when_lock_busy(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            lock_file = tmp / "koolss.lock"
            script = f"""
set -u
exec 9>"{lock_file}"
flock -x 9
(
    ACTION="start"
    LOCK_FILE="{lock_file}"
    LOG_FILE="{tmp}/ss_log.txt"
    FSS_REBOOT_FLAG_FILE="{tmp}/reboot"
    FSS_SHUNT_DNS_READY_FILE="{tmp}/dns.ready"
    ss_basic_enable=1
    logger() {{ :; }}
    start_ws() {{ echo start_ws >> "{tmp}/calls"; }}
    fss_run_logged() {{ echo run >> "{tmp}/calls"; }}
{LOCK_FUNCS}
{START_CASE}
)
rc=$?
flock -u 9
exit "$rc"
"""
            t0 = time.monotonic()
            res = run_bash(script, timeout=2)
            elapsed = time.monotonic() - t0
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertLess(elapsed, 1.5, "wan-start hook blocked waiting on lock")
            self.assertFalse((tmp / "calls").exists())

    def test_start_nat_still_runs_when_lock_free(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            script = f"""
set -u
ACTION="start_nat"
LOCK_FILE="{tmp}/koolss.lock"
LOG_FILE="{tmp}/ss_log.txt"
FSS_REBOOT_FLAG_FILE="{tmp}/reboot"
FSS_SHUNT_DNS_READY_FILE="{tmp}/dns.ready"
ss_basic_enable=1
logger() {{ :; }}
fss_socks5_open_bin() {{ echo /koolshare/bin/xray; }}
fss_run_logged() {{ shift 2; "$@"; }}
apply_ss_by_nat() {{ echo "apply_by_nat" >> "{tmp}/calls"; }}
{LOCK_FUNCS}
{START_NAT_CASE}
"""
            res = run_bash(script, timeout=3)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("apply_by_nat", (tmp / "calls").read_text())


class ShellSyntaxTests(unittest.TestCase):
    def test_modified_scripts_parse(self):
        shell = shutil.which("bash") or "/bin/sh"
        for path in (SSCONFIG_PATH, SS_CONFIG_PATH):
            res = subprocess.run([shell, "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{path}: {res.stderr}")


if __name__ == "__main__":
    unittest.main()

"""Exercise ss_webtest's real PID, generation and per-port checks on loopback."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

from test_partial_reload import ROOT, extract_shell_function


SCRIPT = ROOT / "fancyss/scripts/ss_webtest.sh"
LISTENER = """
from pathlib import Path
import os, socket, time
sockets = [socket.socket(), socket.socket()]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
    sock.listen()
Path("pid").write_text(str(os.getpid()))
Path("ports.tmp").write_text("".join(f"{i}|{s.getsockname()[1]}\\n" for i, s in enumerate(sockets, 1)))
os.replace("ports.tmp", "pairs")
time.sleep(15)
"""


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux /proc")
class TestWebtestRunner(unittest.TestCase):
    def test_xray_group(self):
        shells = [["sh"]]
        busybox = shutil.which("busybox")
        if busybox:
            shells.append([busybox, "ash"])
        for shell in shells:
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as tmp, socket.socket() as other:
                other.bind(("127.0.0.1", 0))
                other.listen()
                root = Path(tmp)
                env = dict(os.environ, PYTHON=sys.executable, FOREIGN=str(other.getsockname()[1]))
                if len(shell) > 1:
                    for tool in ("awk", "ls", "readlink"):
                        (root / tool).symlink_to(busybox)
                    env["PATH"] = tmp + os.pathsep + env["PATH"]
                (root / "run").write_text(LISTENER)
                (root / "nodes").write_text("1\n2\n")
                (root / "tool").write_text("#!/bin/sh\n: > dispatched\nexit 0\n")
                (root / "tool").chmod(0o755)
                functions = "\n".join(extract_shell_function(SCRIPT, name) for name in (
                    "wt_xray_generation", "wt_xray_owned", "wt_wait_xray_owned",
                    "wt_cleanup_xray_group_runtime", "wt_try_webtest_tool_batch",
                    "wt_latency_state_is_terminal", "test_xray_group",
                ))
                subprocess.run([*shell, "-n", str(SCRIPT)], check=True)
                result = subprocess.run([*shell, "-c", functions + r"""
TMP2="$PWD"
WT_WEBTEST_STOP_FLAG="$PWD/stop"
killall() { [ "$1" != wt-xray ] || touch unsafe; }
ln() { [ "$2" != /koolshare/bin/xray ] || command ln -sf "$PYTHON" "$3"; }
usleep() { sleep 0.06; }
wt_pick_webtest_tool() { echo "$PWD/tool"; }
wt_prepare_xray_group_runtime() { echo "$PWD|$PWD|$PWD/nodes|$PWD/pairs"; }
wt_set_batch_state_from_file() { echo "$2" >> states; }
wt_calc_batch_timeout_secs() { echo 5; }
wt_webtest_tool_import_results() { touch imported; }
wt_webtest_tool_build_job() {
    owner=$(cat pid)
    gen=$(wt_xray_generation "$owner")
    exe=$(readlink -f "$PYTHON")
    [ "$owner" = "$owner_pid" ] || exit 11
    wt_xray_owned "$owner" "$gen" "$exe" pairs || exit 12
    wt_xray_owned "$owner" "0$gen" "$exe" pairs && exit 13
    wt_xray_owned "$owner" "$gen" /wrong/binary pairs && exit 14
    head -n1 pairs > bad
    echo "2|$FOREIGN" >> bad
    wt_xray_owned "$owner" "$gen" "$exe" bad && exit 15
    head -n1 pairs > bad
    echo "2|1" >> bad
    wt_xray_owned "$owner" "$gen" "$exe" bad && exit 16
    cat pairs pairs > bad
    wt_xray_owned "$owner" "$gen" "$exe" bad && exit 17
    if [ -f cancel ]; then touch "$WT_WEBTEST_STOP_FLAG"; fi
    return 0
}
test_xray_group nodes xg
[ -f dispatched ] && [ -f imported ] && [ ! -f unsafe ] || exit 21
wait
wt_xray_owned "$owner" "$gen" "$exe" pairs && exit 22
rm -f dispatched imported pairs states
touch cancel
test_xray_group nodes xg
[ -f stop ] && [ ! -f dispatched ] && [ ! -f imported ] || exit 23
wait
rm -f stop cancel pairs states
echo 'raise SystemExit(1)' > run
test_xray_group nodes xg
[ "$(tail -n1 states)" = process_not_ready ] && [ ! -f dispatched ] || exit 24
wt_latency_state_is_terminal process_not_ready || exit 25
"""], cwd=tmp, env=env, capture_output=True, text=True, timeout=25)
                self.assertEqual(result.returncode, 0, result.stderr + (root / "log.txt").read_text())

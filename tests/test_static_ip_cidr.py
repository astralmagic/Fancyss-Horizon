import base64
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_partial_reload import extract_shell_function as extract_function


ROOT = Path(__file__).resolve().parents[1]
SSCONFIG = ROOT / "fancyss/ss/ssconfig.sh"
NODE_COMMON = ROOT / "fancyss/scripts/ss_node_common.sh"
ASP_PATH = ROOT / "fancyss/webs/Module_shadowsocks.asp"


def extract_js_functions(path: Path, *names: str) -> str:
    text = path.read_text(encoding="utf-8")
    chunks = []
    for name in names:
        m = re.search(rf"^function {re.escape(name)}\([^\n]*\)\s*\{{.*?^\}}", text, re.M | re.S)
        if not m:
            raise AssertionError(f"JS function {name} not found in {path}")
        chunks.append(m.group(0))
    return "\n\n".join(chunks)


def run_bash(script: str, env=None):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".sh", encoding="utf-8", delete=False) as tf:
        tf.write(script)
        script_path = tf.name
    try:
        return subprocess.run(["bash", script_path], capture_output=True, text=True, env=merged_env)
    finally:
        try:
            os.unlink(script_path)
        except OSError:
            pass


class StaticIpCidrTests(unittest.TestCase):
    def test_frontend_validator_line_by_line_mixed_ipv4_ipv6_cidr_and_errors(self):
        js_code = extract_js_functions(
            ASP_PATH,
            "is_valid_static_ipv4_addr",
            "is_valid_static_ipv6_addr",
            "is_valid_static_ip_cidr",
            "validate_static_ip_cidr_textarea",
        )
        harness = js_code + r"""
const assert = require('assert');

// Valid mixed IPv4/IPv6, compressed IPv6, CIDR boundaries, comments, duplicates
const validText = [
  '# full-line comment',
  '192.0.2.1\u30002001:db8::1\u00a0192.0.2.2',
  '  ',
  '1.1.1.1 # inline comment',
  '192.0.2.0/1 198.51.100.1/32',
  '2001:db8::/32',
  '::1',
  '2400:3200::1/128',
  '2001:DB8::1/1',
  '::ffff:192.0.2.1/128',
  '1:2:3:4:5:6:7:8',
  '1.1.1.1', // duplicate allowed on input
].join('\n');
assert.strictEqual(validate_static_ip_cidr_textarea(validText, 'IP/CIDR黑名单').ok, true);

const invalidCases = [
  ['1.1.1.1\n256.1.1.1', 2, '256.1.1.1'],
  ['1.1.1.1\u20032.2.2.2', 1, '1.1.1.1\u20032.2.2.2'],
  ['010.1.2.3', 1, '010.1.2.3'],
  ['1.2.3.4/0', 1, '1.2.3.4/0'],
  ['1.2.3.4/33', 1, '1.2.3.4/33'],
  ['1.2.3.4/08', 1, '1.2.3.4/08'],
  ['2001:db8::/0', 1, '2001:db8::/0'],
  ['2001:db8::/129', 1, '2001:db8::/129'],
  ['2001:::1', 1, '2001:::1'],
  ['2001:db8::1::2', 1, '2001:db8::1::2'],
  ['1:2:3:4:5:6:7::8', 1, '1:2:3:4:5:6:7::8'],
  ['fe80::1%eth0', 1, 'fe80::1%eth0'],
  ['# ok\nnot-an-ip', 2, 'not-an-ip'],
];
for (const [text, expectLine, expectTok] of invalidCases) {
  const res = validate_static_ip_cidr_textarea(text, 'IP/CIDR黑名单');
  assert.strictEqual(res.ok, false, `should reject ${expectTok}`);
  assert.strictEqual(res.line, expectLine, `wrong line for ${expectTok}`);
  assert.strictEqual(res.token, expectTok, `wrong token for ${expectTok}`);
  assert.ok(res.message.includes(`第 ${expectLine} 行`), res.message);
}
"""
        res = subprocess.run(["node", "-e", harness], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_backend_decode_and_collect_validates_dedupes_and_ignores_invalid_without_broken_pipe(self):
        fn_code = "\n".join(
            [
                extract_function(SSCONFIG, "fss_decode_static_ip_list"),
                extract_function(SSCONFIG, "fss_collect_current_static_ip_lists"),
            ]
        )
        raw_black = "\n".join(
            [
                "# comment line",
                "198.51.100.10 # inline",
                "198.51.100.10",
                "192.0.2.0/24",
                "192.0.2.1\u30002001:db8::2\u00a0192.0.2.2",
                "2001:DB8::1/64",
                "2001:db8::1/64",
                "::1/128",
                "256.1.1.1",
                "1.2.3.4/0",
                "1.2.3.4/33",
                "2001:db8::/0",
                "2001:db8::/129",
                "2001:::1",
                "fe80::1%eth0",
                "bad;token",
            ]
        )
        raw_white = "\n".join(
            [
                "203.0.113.5",
                "203.0.113.5",
                "2400:3200::1",
                "not-a-valid-ip",
            ]
        )
        black_b64 = base64.b64encode(raw_black.encode()).decode()
        white_b64 = base64.b64encode(raw_white.encode()).decode()

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bv4, bv6, wv4, wv6 = t / "b4", t / "b6", t / "w4", t / "w6"
            script = f"""
set -u
base64_decode() {{ python3 -c 'import base64,sys; sys.stdout.write(base64.b64decode(sys.stdin.read()).decode())'; }}
fss_list_node_server_ips() {{ printf '203.0.113.99\\n2001:db8::99\\ninvalid-node-ip\\n'; }}
ss_basic_mode=2
ISP_DNS1="223.5.5.5"
ISP_DNS2="2400:3200::1"
ss_wan_black_ip="{black_b64}"
ss_wan_white_ip="{white_b64}"
{fn_code}
fss_collect_current_static_ip_lists "{bv4}" "{bv6}" "{wv4}" "{wv6}"
"""
            res = run_bash(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("256.1.1.1", res.stderr)
            self.assertIn("bad;token", res.stderr)
            self.assertNotIn("Broken pipe", res.stderr)

            b4_lines = bv4.read_text().splitlines()
            b6_lines = bv6.read_text().splitlines()
            w4_lines = wv4.read_text().splitlines()
            w6_lines = wv6.read_text().splitlines()

            self.assertIn("149.154.0.0/16", b4_lines)  # Telegram preserved
            self.assertIn("198.51.100.10", b4_lines)
            self.assertIn("192.0.2.0/24", b4_lines)
            self.assertEqual(b4_lines.count("198.51.100.10"), 1)
            self.assertTrue({"192.0.2.1", "192.0.2.2"} <= set(b4_lines))
            self.assertEqual(b6_lines, ["2001:db8::1/64", "2001:db8::2", "::1/128"])
            self.assertEqual(w4_lines, ["203.0.113.5", "203.0.113.99", "223.5.5.5"])
            self.assertEqual(w6_lines, ["2001:db8::99", "2400:3200::1"])

    def test_preparation_errors_do_not_reach_ipset_on_either_path(self):
        code = "\n".join(extract_function(SSCONFIG, name) for name in (
            "fss_decode_static_ip_list", "fss_collect_current_static_ip_lists",
            "fss_stage_static_set", "fss_commit_staged_ipsets", "fss_apply_static_ipsets_atomic", "reconcile_fail_closed_ipsets",
        ))
        script = code + r"""
cd "$WORK" || exit 10
FSS_WHITE_DOMAIN_FILE="$PWD/domains"
FSS_WHITE_DOMAIN_SIG_FILE="$PWD/signature"
echo prior > signature
ss_basic_mode=2
ss_wan_black_ip=encoded
ss_wan_white_ip=encoded
ISP_DNS1=223.5.5.5
fss_mktemp_dir() { mktemp -d "$PWD/test.XXXXXX"; }
fss_white_domain_sig() { echo next; }
fss_static_ignlist_v4() { echo 127.0.0.0/8; }
fss_static_ignlist_v6() { echo ::1; }
fss_list_node_server_ips() { echo 192.0.2.1; }
add_current_server_ip_to_ignlist() { :; }
base64_decode() { cat >/dev/null; echo 198.51.100.10; [ "$FAIL" != decode ]; }
awk() {
    case "$FAIL:$*" in
        validate:*黑名单*quiet=1*|ignore:*label=ignlist*) cat >/dev/null; return 2 ;;
    esac
    command awk "$@"
}
printf() {
    if [ "$FAIL" = write ] && [ "$2" = 149.154.0.0/16 ] && [ "$1" = '%s\n' ]; then
        return 1
    fi
    command printf "$@"
}
sort() { [ "$FAIL" != sort ] && command sort "$@"; }
sed() {
    case "$FAIL:$*" in render:*white_static6*) return 1 ;; esac
    command sed "$@"
}
ipset() { echo "$*" >> ipset.calls; cat >/dev/null; }
if "$ENTRY"; then exit 11; fi
[ ! -e ipset.calls ] && [ "$(cat signature)" = prior ]
"""
        for entry in ("fss_apply_static_ipsets_atomic", "reconcile_fail_closed_ipsets"):
            for fault in ("decode", "validate", "write", "sort", "render", "ignore"):
                if fault == "ignore" and entry != "reconcile_fail_closed_ipsets":
                    continue
                with self.subTest(entry=entry, fault=fault), tempfile.TemporaryDirectory() as tmp:
                    result = run_bash(script, {"WORK": tmp, "ENTRY": entry, "FAIL": fault})
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_atomic_static_swap_preserves_dynamic_black_list6_and_rolls_back_on_failure(self):
        fn_code = "\n".join(
            [
                extract_function(SSCONFIG, "fss_decode_static_ip_list"),
                extract_function(SSCONFIG, "fss_collect_current_static_ip_lists"),
                extract_function(SSCONFIG, "fss_stage_static_set"),
                extract_function(SSCONFIG, "fss_commit_staged_ipsets"),
                extract_function(SSCONFIG, "fss_apply_static_ipsets_atomic"),
                extract_function(SSCONFIG, "fss_static_ignlist_v4"),
                extract_function(SSCONFIG, "fss_static_ignlist_v6"),
                extract_function(SSCONFIG, "fss_white_domain_sig"),
                extract_function(SSCONFIG, "reconcile_fail_closed_ipsets"),
                extract_function(NODE_COMMON, "fss_mktemp_dir"),
            ]
        )
        black_b64 = base64.b64encode(b"198.51.100.20\n2001:db8::20\n").decode()
        white_b64 = base64.b64encode(b"203.0.113.30\n2001:db8::30\n").decode()

        # Stateful mock ipset storing set contents in JSON so we can verify exact swap & rollback!
        mock_ipset = r"""
import json, os, sys
state_file = os.environ["MOCK_IPSET_STATE"]
fail_restore = os.environ.get("FAIL_RESTORE", "0") == "1"
fail_swap_target = os.environ.get("FAIL_SWAP_TARGET", "")

with open(state_file, "r") as f:
    state = json.load(f)

def save():
    with open(state_file, "w") as f:
        json.dump(state, f)

args = sys.argv[1:]
if args[:2] in (["list", "-name"], ["list", "-n"]):
    if os.environ.get("FAIL_LIST"):
        sys.exit(1)
    print("\n".join(state))
    sys.exit(0)
if args[0] == "rename":
    if os.environ.get("FAIL_RENAME") or args[1] not in state or args[2] in state:
        sys.exit(1)
    state[args[2]] = state.pop(args[1])
    save()
    sys.exit(0)
if args and args[0] == "-R":
    if fail_restore:
        sys.exit(1)
    for line in sys.stdin:
        parts = line.strip().split()
        if not parts or parts[0] == "COMMIT":
            continue
        cmd = parts[0]
        if cmd == "create":
            state.setdefault(parts[1], [])
        elif cmd == "flush":
            state[parts[1]] = []
        elif cmd == "add":
            if parts[2] not in state.setdefault(parts[1], []):
                state[parts[1]].append(parts[2])
        elif cmd == "swap":
            a, b = parts[1], parts[2]
            state[a], state[b] = state.get(b, []), state.get(a, [])
        elif cmd == "destroy":
            state.pop(parts[1], None)
    save()
    sys.exit(0)
elif len(args) >= 3 and args[0] == "swap":
    a, b = args[1], args[2]
    if a == os.environ.get("FAIL_ROLLBACK") and state.get(b) == ["10.0.0.1"]:
        sys.exit(1)
    if fail_swap_target and a == fail_swap_target:
        sys.exit(1)
    state[a], state[b] = state.get(b, []), state.get(a, [])
    save()
    sys.exit(0)
elif len(args) >= 2 and args[0] == "destroy":
    state.pop(args[1], None)
    save()
    sys.exit(0)
sys.exit(0)
"""
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            mock_bin = t / "ipset"
            mock_bin.write_text("#!/usr/bin/env python3\n" + mock_ipset, encoding="utf-8")
            mock_bin.chmod(0o755)
            state_file = t / "ipset_state.json"

            initial_state = {
                "black_static": ["10.0.0.1"],
                "black_static6": ["2001:db8::old1"],
                "white_static": ["10.0.0.2"],
                "white_static6": ["2001:db8::old2"],
                "black_list6": ["2606:4700::dyn"],
                "white_list6": ["2400:da00::dyn"],
            }

            def run_case(extra_env, entry="fss_apply_static_ipsets_atomic", *, retry=False):
                if not retry:
                    (t / "signature").write_text("previous\n")
                    state_file.write_text(json.dumps(initial_state))
                (t / "domains").touch()
                script = f"""
set -u
PATH="{t}:$PATH"
FSS_IPSET_BACKUP_DIR="{t}/owned"
base64_decode() {{ python3 -c 'import base64,sys; sys.stdout.write(base64.b64decode(sys.stdin.read()).decode())'; }}
fss_list_node_server_ips() {{ printf '203.0.113.55\\n2001:db8::55\\n'; }}
ss_basic_mode=2
ISP_DNS1="223.5.5.5"
ISP_DNS2="2400:3200::1"
ss_wan_black_ip="{black_b64}"
ss_wan_white_ip="{white_b64}"
FSS_WHITE_DOMAIN_FILE="{t}/domains"
FSS_WHITE_DOMAIN_SIG_FILE="{t}/signature"
ss_basic_server_ip="203.0.113.55"
FSS_STATIC_WHITE_SNAP_V4="{t}/legacy4"
FSS_STATIC_WHITE_SNAP_V6="{t}/legacy6"
add_current_server_ip_to_ignlist() {{ :; }}
{fn_code}
{entry}
"""
                env = dict(MOCK_IPSET_STATE=str(state_file), **extra_env)
                res = run_bash(script, env=env)
                return res, json.loads(state_file.read_text())

            # Case 1: Normal atomic swap updates ONLY *_static* and preserves dynamic black_list6/white_list6
            res_ok, st_ok = run_case({})
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("198.51.100.20", st_ok["black_static"])
            self.assertNotIn("10.0.0.1", st_ok["black_static"])
            self.assertEqual(st_ok["black_static6"], ["2001:db8::20"])
            self.assertIn("203.0.113.30", st_ok["white_static"])
            self.assertIn("203.0.113.55", st_ok["white_static"])
            self.assertIn("223.5.5.5", st_ok["white_static"])
            self.assertEqual(sorted(st_ok["white_static6"]), ["2001:db8::30", "2001:db8::55", "2400:3200::1"])
            # Dynamic sets untouched!
            self.assertEqual(st_ok["black_list6"], ["2606:4700::dyn"])
            self.assertEqual(st_ok["white_list6"], ["2400:da00::dyn"])
            # No temp sets left behind
            self.assertFalse(any(k.endswith("_tmp") for k in st_ok))

            # Case 2: Phase 1 prepare failure -> live sets untouched, temp sets cleaned
            res_prep, st_prep = run_case({"FAIL_RESTORE": "1"})
            self.assertNotEqual(res_prep.returncode, 0)
            self.assertEqual(st_prep, initial_state)

            # Case 3: 2nd set swap failure (black_static6) -> 1st set (black_static) rolled back cleanly!
            res_s2, st_s2 = run_case({"FAIL_SWAP_TARGET": "black_static6"})
            self.assertNotEqual(res_s2.returncode, 0)
            self.assertEqual(st_s2, initial_state)

            # Case 4: 3rd set swap failure (white_static) -> 1st & 2nd sets rolled back cleanly!
            res_s3, st_s3 = run_case({"FAIL_SWAP_TARGET": "white_static"})
            self.assertNotEqual(res_s3.returncode, 0)
            self.assertEqual(st_s3, initial_state)

            res_s4, st_s4 = run_case({"FAIL_SWAP_TARGET": "white_static6"})
            self.assertNotEqual(res_s4.returncode, 0)
            self.assertEqual(st_s4, initial_state)

            failed, actual = run_case({"FAIL_SWAP_TARGET": "white_static", "FAIL_ROLLBACK": "black_static"})
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("black_static 回滚失败", failed.stderr)
            self.assertEqual(actual["black_static_tmp"], initial_state["black_static"])
            for key in initial_state.keys() - {"black_static"}:
                self.assertEqual(actual[key], initial_state[key])
            self.assertEqual(set(actual) - set(initial_state), {"black_static_tmp"})

            # Full restart also swaps ignlist and (after a domain change) dynamic white lists.
            entry = "reconcile_fail_closed_ipsets"
            initial_state.update(ignlist=["10.1.1.1"], ignlist6=["fd00::1"], white_list=["192.0.2.9"])
            for target in ("ignlist6", "black_static6", "white_static6", "white_list6"):
                with self.subTest(target=target):
                    failed, actual = run_case({"FAIL_SWAP_TARGET": target}, entry)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertIn(target, failed.stderr)
                    self.assertEqual(actual, initial_state)
                    self.assertEqual((t / "signature").read_text(), "previous\n")
            failed, actual = run_case({"FAIL_SWAP_TARGET": "white_list6", "FAIL_ROLLBACK": "black_static"}, entry)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("black_static 回滚失败", failed.stderr)
            self.assertEqual(actual.pop("black_static_fc_tmp"), initial_state["black_static"])
            self.assertIn("198.51.100.20", actual.pop("black_static"))
            self.assertEqual(actual, {k: v for k, v in initial_state.items() if k != "black_static"})
            succeeded, actual = run_case({}, entry)
            self.assertEqual(succeeded.returncode, 0, succeeded.stderr)
            self.assertEqual(actual["black_list6"], initial_state["black_list6"])
            self.assertEqual(actual["white_list6"], [])
            self.assertEqual((t / "signature").read_text(), "empty\n")
            self.assertFalse(any(k.endswith("_tmp") for k in actual))

            # Reuse the same simulated kernel across invocations, including the
            # previously retained rollback copy and an unrelated set.
            for prefix in ("black_static_fc_tmp", "black_static_tmp"):
                for suffix in ("_other", "0", "01", "2026"):
                    initial_state[prefix + "_bak" + suffix] = ["192.0.2.123"]
            for entry, stage in (("reconcile_fail_closed_ipsets", "black_static_fc_tmp"),
                                 ("fss_apply_static_ipsets_atomic", "black_static_tmp")):
                with self.subTest(entry=entry):
                    fault = dict(FAIL_SWAP_TARGET="white_static6", FAIL_ROLLBACK="black_static")
                    failed, actual = run_case(fault, entry)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertEqual(actual[stage], initial_state["black_static"])
                    for error in (dict(FAIL_LIST="1"), dict(FAIL_RENAME="1")):
                        failed, unchanged = run_case(error, entry, retry=True)
                        self.assertNotEqual(failed.returncode, 0)
                        self.assertEqual(unchanged, actual)
                    for error in (dict(FAIL_RESTORE="1"), dict(FAIL_SWAP_TARGET="black_static6")):
                        failed, actual = run_case(error, entry, retry=True)
                        self.assertNotEqual(failed.returncode, 0)
                        self.assertEqual(actual[stage + "_bak1"], initial_state["black_static"])
                        self.assertIn("198.51.100.20", actual["black_static"])
                        self.assertEqual((t / "signature").read_text(), "previous\n")
                    actual[stage] = ["192.0.2.99"]
                    state_file.write_text(json.dumps(actual))
                    failed, actual = run_case(dict(FAIL_RESTORE="1"), entry, retry=True)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertEqual(actual[stage + "_bak1"], initial_state["black_static"])
                    self.assertEqual(actual[stage + "_bak2"], ["192.0.2.99"])
                    ok, actual = run_case({}, entry, retry=True)
                    self.assertEqual(ok.returncode, 0, ok.stderr)
                    self.assertEqual(set(actual), set(initial_state))
                    self.assertEqual(actual["black_static_fc_tmp_bak_other"], ["192.0.2.123"])
                    self.assertEqual(list((t / "owned").iterdir()), [])
                    # Once a name is free, a new external set must not inherit ownership.
                    actual[stage + "_bak1"] = ["192.0.2.77"]
                    state_file.write_text(json.dumps(actual))
                    ok, actual = run_case({}, entry, retry=True)
                    self.assertEqual(ok.returncode, 0, ok.stderr)
                    self.assertEqual(actual[stage + "_bak1"], ["192.0.2.77"])

    def test_reconcile_fail_closed_orders_creates_before_swaps_and_rejects_invalid_entries(self):
        fn_code = "\n".join(
            [
                extract_function(SSCONFIG, "fss_static_ignlist_v4"),
                extract_function(SSCONFIG, "fss_static_ignlist_v6"),
                extract_function(SSCONFIG, "fss_decode_static_ip_list"),
                extract_function(SSCONFIG, "fss_collect_current_static_ip_lists"),
                extract_function(SSCONFIG, "fss_white_domain_sig"),
                extract_function(SSCONFIG, "fss_stage_static_set"),
                extract_function(SSCONFIG, "fss_commit_staged_ipsets"),
                extract_function(SSCONFIG, "reconcile_fail_closed_ipsets"),
                extract_function(NODE_COMMON, "fss_mktemp_dir"),
                extract_function(NODE_COMMON, "fss_content_signature"),
            ]
        )
        black_b64 = base64.b64encode(b"198.51.100.20\n256.0.0.1\n2001:db8::20\n").decode()
        white_b64 = base64.b64encode(b"203.0.113.30\n2001:db8::/0\n").decode()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            captured = t / "restore.txt"
            wd = t / "white_list.txt"
            ws = t / "white.sig"
            wd.write_text("apple.com\n")
            ws.write_text("old\n")
            script = f"""
set -u
base64_decode() {{ python3 -c 'import base64,sys; sys.stdout.write(base64.b64decode(sys.stdin.read()).decode())'; }}
dbus() {{ return 0; }}
fss_list_node_server_ips() {{ printf '203.0.113.55\\n'; }}
add_wan_bypass_ips_to_ignlist() {{ return 0; }}
add_current_server_ip_to_ignlist() {{ return 0; }}
ss_basic_mode=7
CURRENT_NODE_SERVER_RESOLVED_IP="203.0.113.10"
ss_basic_server_ip="203.0.113.10"
ISP_DNS1="223.5.5.5"
ISP_DNS2=""
ss_wan_black_ip="{black_b64}"
ss_wan_white_ip="{white_b64}"
FSS_WHITE_DOMAIN_FILE="{wd}"
FSS_WHITE_DOMAIN_SIG_FILE="{ws}"
FSS_STATIC_WHITE_SNAP_V4="{t}/legacy4"
FSS_STATIC_WHITE_SNAP_V6="{t}/legacy6"
ipset() {{
    if [ "$1" = "-R" ]; then
        cat > "{captured}"
        return 0
    fi
    echo "$*" >> "{captured}"
}}
{fn_code}
reconcile_fail_closed_ipsets
"""
            res = run_bash(script)
            self.assertEqual(res.returncode, 0, res.stderr)
            lines = captured.read_text().splitlines()
            add_indices = [i for i, l in enumerate(lines) if l.startswith("add ")]
            swap_indices = [i for i, l in enumerate(lines) if l.startswith("swap ")]
            destroy_indices = [i for i, l in enumerate(lines) if l.startswith("destroy ")]
            self.assertTrue(add_indices and swap_indices and destroy_indices)
            self.assertLess(max(add_indices), min(swap_indices), "all adds must complete before any swap")
            self.assertLess(max(swap_indices), min(destroy_indices), "all swaps must complete before any destroy")
            body = "\n".join(lines)
            self.assertNotIn("256.0.0.1", body)
            self.assertNotIn("2001:db8::/0", body)
            self.assertNotIn("swap black_list ", body)
            self.assertNotIn("swap black_list6 ", body)


if __name__ == "__main__":
    unittest.main()

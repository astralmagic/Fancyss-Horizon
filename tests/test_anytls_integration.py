"""Fixture-only packaging/runtime integration; never source production scripts."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = {
    "mtk": "aarch64", "hnd_v8": "aarch64", "ipq32": "armv7a",
    "hnd": "armv7hf", "qca": "armv7a", "arm": "armv5te",
}


def functions(path):
    # Only top-level definitions: nested function closing braces are indented.
    # Excludes metadata commands on load and the build entry point at EOF.
    return "\n".join(re.findall(
        r"^[A-Za-z_][A-Za-z_0-9]*\(\)\s*\{.*?^\}",
        (ROOT / path).read_text(), re.M | re.S,
    ))


def function(path, name):
    return re.search(r"^" + re.escape(name) + r"\(\)\s*\{.*?^\}",
                     (ROOT / path).read_text(), re.M | re.S).group(0)


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="anytls fixture ")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for tool in ("anytls-zig", "anytls-go"):
            path = self.root / "tool" / tool / "VERSION"
            path.parent.mkdir(parents=True)
            path.write_text("0.1.0\n")
        for platform, arch in PLATFORMS.items():
            (self.root / "fancyss" / f"bin-{platform}").mkdir(parents=True)
            self.asset(f"binaries/anytls-zig/anytls-zig-v0.1.0-linux-{arch}", f"zig-{arch}")
            self.asset(f"tool/anytls-go/dist/anytls-go-v0.1.0-linux-{arch}", f"go-{arch}")
        self.asset("tool/anytls-go/scripts/build-release.sh", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$BUILD_LOG\"\nexit ${BUILD_EXIT:-0}\n")

    def asset(self, path, content):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content)
        file.chmod(0o755)

    def run_shell(self, body, backend=None, **extra):
        env = dict(os.environ, BUILD_LOG=str(self.root / "build.log"), **extra)
        env.pop("ANYTLS_BACKEND", None)
        if backend is not None:
            env["ANYTLS_BACKEND"] = backend
        return subprocess.run(["bash", "-c", functions("build.sh") + '\nCURR_PATH="$1"\n' + body,
                               "fixture", str(self.root)], env=env, capture_output=True, text=True)

    def assert_mapping(self, backend):
        for platform, arch in PLATFORMS.items():
            expected = "zig" if backend == "zig" or platform == "arm" else "go"
            self.assertEqual((self.root / "fancyss" / f"bin-{platform}" / "anytls-zig").read_text(),
                             f"{expected}-{arch}")

    def test_default_mapping_never_builds_go(self):
        result = self.run_shell("sync_anytls_binaries && verify_anytls_binaries")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_mapping("zig")
        self.assertFalse((self.root / "build.log").exists())

    def test_go_opt_in_builds_once(self):
        result = self.run_shell("sync_anytls_binaries && verify_anytls_binaries", "go")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_mapping("go")
        calls = (self.root / "build.log").read_text().splitlines()
        self.assertEqual(len(calls), 1)
        self.assertEqual(set(calls[0].split()), {"aarch64", "armv7a", "armv7hf", "--no-upx"})

    def test_zig_explicit_selection_never_builds_go(self):
        result = self.run_shell("sync_anytls_binaries && verify_anytls_binaries", "zig")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_mapping("zig")
        self.assertFalse((self.root / "build.log").exists())

    def test_invalid_backend_and_build_failure_stop(self):
        for backend, extra in (("typo", {}), ("go", {"BUILD_EXIT": "3"})):
            with self.subTest(backend=backend):
                result = self.run_shell("sync_anytls_binaries", backend, **extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "fancyss/bin-mtk/anytls-zig").exists())

    def test_verification_detects_wrong_backend_and_missing_executable(self):
        for mutation in ('printf stale > "$CURR_PATH/fancyss/bin-hnd/anytls-zig"',
                         'chmod -x "$CURR_PATH/fancyss/bin-qca/anytls-zig"',
                         'ANYTLS_BACKEND=zig'):
            with self.subTest(mutation=mutation):
                result = self.run_shell("ANYTLS_BACKEND=go sync_anytls_binaries || exit; " + mutation + "; verify_anytls_binaries")
                self.assertNotEqual(result.returncode, 0)

    def test_sync_binary_propagates_go_build_failure(self):
        result = self.run_shell("sync_binary", "go", BUILD_EXIT="3")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len((self.root / "build.log").read_text().splitlines()), 1)

    def test_full_verifier_uses_selected_backend(self):
        for tool in ("geotool", "xapi-tool", "sub-tool", "node-tool", "ws-tool", "status-tool", "webtest-tool"):
            self.asset(f"tool/{tool}/VERSION", "0.1.0\n")
            names = {"ws-tool": ("websocketd",), "status-tool": ("status-tool", "statusctl"),
                     "webtest-tool": ("webtest-tool", "webtestctl")}.get(tool, (tool,))
            for platform, arch in PLATFORMS.items():
                if tool == "xapi-tool" and platform == "arm":
                    continue
                for name in names:
                    self.asset(f"binaries/{names[0]}/{name}-v0.1.0-linux-{arch}", name + arch)
                    self.asset(f"fancyss/bin-{platform}/{name}", name + arch)
        result = self.run_shell("sync_anytls_binaries && verify_zig_tool_binaries")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_shell('printf stale > "$CURR_PATH/fancyss/bin-hnd/anytls-zig"; verify_zig_tool_binaries')
        self.assertNotEqual(result.returncode, 0)


class LaunchTests(unittest.TestCase):
    def test_loaded_dns_bootstrap_survives_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            bootstrap = Path(tmp) / "bootstrap"
            source = function("fancyss/ss/ssconfig.sh", "refresh_node_direct_domain_file")
            script = source + '''
fss_require_base_dns(){ :; }
fss_refresh_node_direct_cache(){ :; }
fss_airport_dns_override_load(){ AIRPORT_DNS_ACTIVE=1; printf bootstrap > "$BOOTSTRAP"; }
fss_refresh_airport_special_runtime_domain_files(){ rm "$BOOTSTRAP"; }
FSS_NODE_DIRECT_RUNTIME_OTHER_FILE="$BOOTSTRAP.other"
FSS_NODE_DIRECT_RUNTIME_FILE="$BOOTSTRAP.runtime"
refresh_node_direct_domain_file
'''
            result = subprocess.run(["bash", "-c", script],
                                    env=dict(os.environ, BOOTSTRAP=str(bootstrap)),
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(bootstrap.read_text(), "bootstrap")

    def test_password_write_failure_prevents_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "bin/anytls-zig").touch()
            (root / "password").mkdir()
            source = function("fancyss/ss/ssconfig.sh", "anytls_hostport") + "\n" + function("fancyss/ss/ssconfig.sh", "start_anytls")
            source = source.replace("/koolshare", tmp).replace("/tmp/anytls_pass", str(root / "password"))
            script = source + '''
run(){ echo 'anytls-go 0.1.0'; }
echo_date(){ :; }
close_in_five(){ :; }
run_bg_detached(){ touch "$FIXTURE/launched"; }
start_anytls
'''
            env = dict(os.environ, FIXTURE=tmp, ss_basic_anytls_server="example.test",
                       ss_basic_anytls_pass="fixture secret")
            result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((root / "launched").exists())
            self.assertNotIn("fixture secret", result.stdout + result.stderr)

    def test_detached_launch_has_null_stdin_and_ignores_hup(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report"
            script = functions("fancyss/scripts/ss_base.sh") + '\nrun_bg_detached bash -c \'if read -r value; then echo leaked > "$1"; fi; trap -p HUP >> "$1"; kill -HUP $$; echo done >> "$1"\' fixture "$1"\nwait\n'
            result = subprocess.run(["bash", "-c", script, "fixture", str(report)],
                                    input="must-not-be-read\n", text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("done", report.read_text())
            self.assertNotIn("leaked", report.read_text())

    def test_production_anytls_arguments_and_private_password(self):
        for insecure, sni in (("0", ""), ("1", "tls.example")):
            with self.subTest(insecure=insecure, sni=sni), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "bin").mkdir()
                (root / "bin/anytls-zig").touch()
                original = root / "original"
                original.write_text("do not overwrite")
                password = root / "password"
                password.symlink_to(original)
                source = function("fancyss/ss/ssconfig.sh", "anytls_hostport") + "\n" + function("fancyss/ss/ssconfig.sh", "start_anytls")
                # Redirect only filesystem paths; run the actual production function.
                source = source.replace("/koolshare", str(root)).replace("/tmp/anytls_pass", str(password))
                script = source + '''
run(){ echo 'anytls-go 0.1.0'; }
echo_date(){ :; }
close_in_five(){ exit 90; }
detect_running_status2(){ :; }
detect_running_status3(){ :; }
run_bg(){ exit 91; }
count=0
run_bg_detached(){ count=$((count + 1)); printf '%s\\n' "$@" > "$FIXTURE/args$count"; }
start_anytls
'''
                secret = "fixture password ' $ &"
                env = dict(os.environ, FIXTURE=tmp, ss_basic_anytls_server="2001:db8::1",
                           ss_basic_anytls_port="443", ss_basic_anytls_pass=secret,
                           ss_basic_anytls_ai=insecure, ss_basic_anytls_sni=sni)
                result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(password.stat().st_mode & 0o777, 0o600)
                self.assertFalse(password.is_symlink())
                self.assertEqual(password.read_text(), secret)
                self.assertEqual(original.read_text(), "do not overwrite")
                self.assertEqual((root / "args1").read_text().splitlines(),
                                 ["ipt2socks", "-p", "23456", "-l", "3333", "-b", "0.0.0.0", "-B", "::", "-n", "10000", "-R"])
                expected = [str(root / "bin/anytls-zig"), "-server", "[2001:db8::1]:443",
                            "--password-file", str(password), "-l", "127.0.0.1:23456"]
                if sni:
                    expected += ["-sni", sni]
                expected += ["--insecure" if insecure == "1" else "--verify"]
                self.assertEqual((root / "args2").read_text().splitlines(), expected)
                self.assertNotIn(secret, result.stdout + result.stderr + (root / "args2").read_text())

    def test_anytls_udp_capability_tracks_binary_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            fake_bin = root / "bin/anytls-zig"
            fake_bin.write_text("#!/bin/sh\necho \"$FAKE_ANYTLS_VER\"\nexit \"${FAKE_ANYTLS_RC:-0}\"\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            fn_proxy = function("fancyss/ss/ssconfig.sh", "proxy_core_supports_udp")
            fn_helper = function("fancyss/scripts/ss_base.sh", "fss_anytls_supports_udp")
            fn_no_udp = function("fancyss/scripts/ss_base.sh", "fss_base_apply_node_no_udp")

            cases = (
                ("0.1.12", "0", 0),
                ("0.1.10", "0", 0),
                ("v0.1.12", "0", 0),
                ("0.2.0", "0", 0),
                ("1.0.0", "0", 0),
                ("0.1.6", "0", 1),
                ("0.1.9", "0", 1),
                ("v0.1.8", "0", 1),
                ("0.0.9", "0", 1),
                ("0.1.12-dirty", "0", 1),
                ("0.1.12.1", "0", 1),
                ("", "0", 1),
                ("anytls-go 0.1.0", "0", 1),
                ("anytls-go 0.1.12", "0", 1),
                ("0.1.12", "1", 1),
            )
            for ver, rc, expect_rc in cases:
                with self.subTest(ver=ver, rc=rc):
                    # Standalone proxy_core_supports_udp (without ss_base helper)
                    script_standalone = (
                        f"KSROOT='{root}'\n"
                        + fn_proxy
                        + "\nrun() { \"$@\"; }\nss_basic_type=9\nproxy_core_supports_udp\n"
                    )
                    res = subprocess.run(
                        ["bash", "-c", script_standalone],
                        env=dict(os.environ, FAKE_ANYTLS_VER=ver, FAKE_ANYTLS_RC=rc),
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(res.returncode, expect_rc, res.stderr)

                    # Combined ss_base fss_anytls_supports_udp + fss_base_apply_node_no_udp (mangle preservation!)
                    script_base = (
                        f"set -eu\nKSROOT='{root}'\n"
                        + fn_helper
                        + "\n"
                        + fn_no_udp
                        + "\n"
                        + fn_proxy
                        + "\nrun() { \"$@\"; }\nss_basic_type=9\nmangle=1\nfss_base_apply_node_no_udp\nprintf '%s' \"$mangle\"\n"
                    )
                    res_base = subprocess.run(
                        ["bash", "-c", script_base],
                        env=dict(os.environ, FAKE_ANYTLS_VER=ver, FAKE_ANYTLS_RC=rc),
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(res_base.returncode, 0, res_base.stderr)
                    self.assertEqual(res_base.stdout, "1" if expect_rc == 0 else "0")

            # Non-executable and missing binary MUST fail closed (return 1, mangle=0)
            fake_bin.chmod(0o644)
            script_nonexec = f"KSROOT='{root}'\n{fn_helper}\n{fn_no_udp}\n{fn_proxy}\nss_basic_type=9\nmangle=1\nfss_base_apply_node_no_udp\nproxy_core_supports_udp && printf 'UDP=1:' || printf 'UDP=0:'\nprintf 'M=%s' \"$mangle\"\n"
            res_ne = subprocess.run(["bash", "-c", script_nonexec], capture_output=True, text=True)
            self.assertEqual(res_ne.stdout, "UDP=0:M=0", res_ne.stderr)

            fake_bin.unlink()
            res_missing = subprocess.run(["bash", "-c", script_nonexec], capture_output=True, text=True)
            self.assertEqual(res_missing.stdout, "UDP=0:M=0", res_missing.stderr)

            # WebUI acl_current_node_supports_udp must track runtime ss_basic_anytls_udp for AnyTLS (type 9)
            # and keep Naive (type 6) disabled (fail-closed for legacy Zig / anytls-go / unset).
            asp = (ROOT / "fancyss/webs/Module_shadowsocks.asp").read_text(encoding="utf-8")
            m_js = re.search(r"^function acl_current_node_supports_udp\(\) \{.*?^\}", asp, re.M | re.S)
            self.assertIsNotNone(m_js)
            js_check = (
                "let cur = '9'; let db_ss = {ss_basic_anytls_udp: '1'};\n"
                "function get_acl_current_node_type() { return cur; }\n"
                + m_js.group(0)
                + "\nconst assert = require('assert');\n"
                + "assert.strictEqual(acl_current_node_supports_udp(), true);\n"
                + "db_ss.ss_basic_anytls_udp = '0'; assert.strictEqual(acl_current_node_supports_udp(), false);\n"
                + "delete db_ss.ss_basic_anytls_udp; assert.strictEqual(acl_current_node_supports_udp(), false);\n"
                + "cur = '6'; db_ss.ss_basic_anytls_udp = '1'; assert.strictEqual(acl_current_node_supports_udp(), false);\n"
                + "cur = '4'; assert.strictEqual(acl_current_node_supports_udp(), true);\n"
            )
            res_js = subprocess.run(["node", "-e", js_check], capture_output=True, text=True)
            self.assertEqual(res_js.returncode, 0, res_js.stderr)

    def test_anytls_separates_udp_proxy_from_udp_dns_relay_and_lite_menu_strip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            fake_bin = root / "bin/anytls-zig"
            fake_bin.write_text("#!/bin/sh\necho 0.1.12\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            fns = "\n".join(
                [
                    function("fancyss/scripts/ss_base.sh", "fss_anytls_supports_udp"),
                    function("fancyss/ss/ssconfig.sh", "proxy_core_supports_udp"),
                    function("fancyss/ss/ssconfig.sh", "proxy_core_supports_udp_dns_relay"),
                    function("fancyss/ss/ssconfig.sh", "get_dns_selected_net"),
                    function("fancyss/ss/ssconfig.sh", "get_dns_effective_net"),
                    function("fancyss/ss/ssconfig.sh", "parse_dns_addr_port"),
                    function("fancyss/ss/ssconfig.sh", "format_dns_endpoint"),
                    function("fancyss/ss/ssconfig.sh", "get_dns_para"),
                    function("fancyss/ss/ssconfig.sh", "get_dns"),
                    function("fancyss/ss/ssconfig.sh", "iter_dns_udp_relay_targets"),
                    function("fancyss/ss/ssconfig.sh", "chng_upstream"),
                    function("fancyss/ss/ssconfig.sh", "smartdns_append_group_servers"),
                ]
            )
            sd_single = root / "smartdns_single.conf"
            sd_shunt = root / "smartdns_shunt.conf"
            script = f"""
set -u
KSROOT='{root}'
run() {{ "$@"; }}
echo_date() {{ printf 'LOG:%s\\n' "$*"; }}
smartdns_server_flags() {{ echo "-group gfw"; }}
smartdns_group_items_tsv() {{ printf '1\\037udp\\037cf\\037CF\\037custom\\0371\\0371.1.1.1\\03753\\037\\037\\037\\037udp\\n'; }}
smartdns_append_server_line() {{
    local out="$1" proto="$2" addr="$3" port="$4" flags="$7" proxy="$8"
    printf '%s %s:%s proxy=%s %s\\n' "$proto" "$addr" "$port" "$proxy" "$flags" >> "$out"
}}
SMARTDNS_RELAY_PORT_BASE=1055
ss_basic_type=9
ss_basic_mode=2
ss_basic_dns_plan=1
ss_basic_chng_trust_dns_1_chk=1
ss_basic_chng_trust_net_1_typ=udp
ss_basic_chng_trust_udp_1_opt=1.1.1.1
ss_basic_chng_trust_udp_1_usr=""
ss_basic_chng_trust_dns_2_chk=0
ss_basic_chng_trust_net_2_typ=tcp
ss_basic_chng_trust_dns_3_chk=0
ss_basic_chng_trust_net_3_typ=tcp
{fns}
proxy_core_supports_udp && echo "UDP_PROXY=1" || echo "UDP_PROXY=0"
proxy_core_supports_udp_dns_relay && echo "UDP_DNS_RELAY=1" || echo "UDP_DNS_RELAY=0"
echo "SINGLE_CHNG=[$(chng_upstream trust 1)]"
echo "SINGLE_RELAYS=[$(iter_dns_udp_relay_targets)]"
smartdns_append_group_servers "{sd_single}" 2 gfw main

ss_basic_mode=7
proxy_core_supports_udp_dns_relay && echo "SHUNT_UDP_DNS_RELAY=1" || echo "SHUNT_UDP_DNS_RELAY=0"
echo "SHUNT_CHNG=[$(chng_upstream trust 1)]"
echo "SHUNT_RELAYS=[$(iter_dns_udp_relay_targets | tr '\\037' '|')]"
smartdns_append_group_servers "{sd_shunt}" 7 gfw main
"""
            res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stderr, "", f"unexpected stderr in DNS relay test: {res.stderr}")
            self.assertIn("UDP_PROXY=1", res.stdout)
            self.assertIn("UDP_DNS_RELAY=0", res.stdout)
            self.assertIn("SINGLE_CHNG=[]", res.stdout)
            self.assertIn("SINGLE_RELAYS=[]", res.stdout)
            sd_single_text = sd_single.read_text(encoding="utf-8")
            self.assertNotIn("127.0.0.1:1055", sd_single_text)
            self.assertIn("tcp 8.8.8.8:53 proxy=1", sd_single_text)

            # Positive assertions for shunt mode (Xray provides local 1055 UDP DNS relay)
            self.assertIn("SHUNT_UDP_DNS_RELAY=1", res.stdout)
            self.assertIn("SHUNT_CHNG=[udp://127.0.0.1#1055?count=0?life=0]", res.stdout)
            self.assertIn("SHUNT_RELAYS=[1055|1.1.1.1|53|chinadns-ng trust DNS 1|]", res.stdout)
            sd_shunt_text = sd_shunt.read_text(encoding="utf-8")
            self.assertIn("udp 127.0.0.1:1055 proxy=0", sd_shunt_text)

            # Verify build.sh lite sed rules completely strip AnyTLS/Naive DNS hints from ss-menu.js
            build_text = (ROOT / "build.sh").read_text(encoding="utf-8")
            sed_cmds = re.findall(r"sed -i '([^']+)' \./shadowsocks/res/ss-menu\.js", build_text)
            self.assertTrue(sed_cmds, "expected ss-menu.js lite sed rules in build.sh")
            menu_copy = root / "ss-menu.js"
            menu_copy.write_text((ROOT / "fancyss/res/ss-menu.js").read_text(encoding="utf-8"), encoding="utf-8")
            cmd = ["sed", "-i.bak"]
            for expr in sed_cmds:
                cmd.extend(["-e", expr])
            cmd.append(str(menu_copy))
            subprocess.run(cmd, check=True)
            stripped = menu_copy.read_text(encoding="utf-8")
            self.assertNotIn("AnyTLS", stripped)
            self.assertNotIn("NaïveProxy", stripped)

    def test_anytls_udp_capability_excluded_from_backup_and_recomputed_on_clear_or_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "ss").mkdir()
            (root / "ss/version").write_text("3.6.0-lts\n", encoding="utf-8")
            fake_bin = root / "bin/anytls-zig"
            fake_bin.write_text("#!/bin/sh\necho '0.1.12'\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            db_file = root / "dbus.kv"

            fns = "\n".join(
                [
                    function("fancyss/scripts/ss_base.sh", "fss_anytls_supports_udp"),
                    function("fancyss/scripts/ss_base.sh", "fss_sync_anytls_udp_capability_dbus"),
                    function("fancyss/scripts/ss_node_common.sh", "fss_emit_kv_lines"),
                    function("fancyss/scripts/ss_node_common.sh", "fss_kv_lines_to_json"),
                    function("fancyss/scripts/ss_node_common.sh", "fss_export_global_json"),
                    function("fancyss/scripts/ss_node_common.sh", "fss_clear_global_config_storage"),
                    function("fancyss/scripts/ss_conf.sh", "list_ss_clearable_keys"),
                    function("fancyss/scripts/ss_conf.sh", "clear_ss_config_storage"),
                    function("fancyss/scripts/ss_conf.sh", "remove_silent"),
                    function("fancyss/scripts/ss_conf.sh", "restore_sh"),
                    function("fancyss/scripts/ss_conf.sh", "restore_json"),
                ]
            ).replace("/koolshare", str(root))

            dbus_mock = f"""
DB_FILE="{db_file}"
dbus() {{
    local cmd="$1"; shift
    case "$cmd" in
    get)
        awk -F= -v k="$1" '$1==k {{sub(/^[^=]*=/,""); print; exit}}' "$DB_FILE" 2>/dev/null
        ;;
    set)
        local kv="$1"
        local k="${{kv%%=*}}"
        local v="${{kv#*=}}"
        awk -F= -v k="$k" '$1!=k' "$DB_FILE" 2>/dev/null > "${{DB_FILE}}.tmp" || true
        printf '%s=%s\\n' "$k" "$v" >> "${{DB_FILE}}.tmp"
        mv -f "${{DB_FILE}}.tmp" "$DB_FILE"
        ;;
    remove)
        awk -F= -v k="$1" '$1!=k' "$DB_FILE" 2>/dev/null > "${{DB_FILE}}.tmp" || true
        mv -f "${{DB_FILE}}.tmp" "$DB_FILE"
        ;;
    list)
        local p="$1"
        grep "^${{p}}" "$DB_FILE" 2>/dev/null || true
        ;;
    esac
}}
"""
            # 1) Backup export MUST exclude ss_basic_anytls_udp; clear MUST preserve/recompute it.
            db_file.write_text("ss_basic_mode=2\nss_basic_anytls_udp=1\n", encoding="utf-8")
            script_export = f"""
set -u
KSROOT='{root}'
echo_date() {{ :; }}
fss_clear_v2_nodes() {{ :; }}
fss_v2_count_nodes() {{ echo 0; }}
{dbus_mock}
{fns}
echo "EXPORT=$(fss_export_global_json)"
remove_silent
echo "AFTER_CLEAR=$(dbus get ss_basic_anytls_udp)"
"""
            res_exp = subprocess.run(
                ["bash", "-c", script_export],
                env=dict(os.environ, FAKE_ANYTLS_VER="0.1.12"),
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_exp.returncode, 0, res_exp.stderr)
            self.assertNotIn("ss_basic_anytls_udp", [line for line in res_exp.stdout.splitlines() if line.startswith("EXPORT=")][0])
            self.assertIn("AFTER_CLEAR=1", res_exp.stdout)

            # 2) Restore matrix: old backup (missing key), stale 0 on Zig 0.1.12, stale 1 on Go 0.1.0
            for label, ver, restored_val, expect in (
                ("zig_missing_key", "0.1.12", None, "1"),
                ("zig_stale_0", "0.1.12", "0", "1"),
                ("go_stale_1", "anytls-go 0.1.0", "1", "0"),
            ):
                fake_bin.write_text(f"#!/bin/sh\necho '{ver}'\n", encoding="utf-8")
                fake_bin.chmod(0o755)
                for restore_fn in ("restore_sh", "restore_json"):
                    with self.subTest(case=label, fn=restore_fn):
                        db_file.write_text("ss_basic_mode=2\n", encoding="utf-8")
                        set_stmt = f'dbus set ss_basic_anytls_udp="{restored_val}"' if restored_val is not None else ":"
                        script_restore = f"""
set -u
KSROOT='{root}'
echo_date() {{ :; }}
fss_refresh_node_direct_cache() {{ :; }}
fss_schedule_webtest_cache_warm() {{ :; }}
fss_restore_legacy_backup_sh_fast() {{ {set_stmt}; return 0; }}
fss_restore_native_backup_v2() {{ {set_stmt}; return 0; }}
{dbus_mock}
{fns}
{restore_fn}
printf 'CAP=%s\\n' "$(dbus get ss_basic_anytls_udp)"
"""
                        res_r = subprocess.run(
                            ["bash", "-c", script_restore],
                            capture_output=True,
                            text=True,
                        )
                        self.assertEqual(res_r.returncode, 0, res_r.stderr)
                        self.assertEqual(res_r.stderr, "", res_r.stderr)
                        self.assertIn(f"CAP={expect}", res_r.stdout)


if __name__ == "__main__":
    unittest.main()

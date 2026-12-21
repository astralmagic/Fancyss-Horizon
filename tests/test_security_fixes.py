#!/usr/bin/env python3
import base64
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def extract_shell_fn(rel_path: str, *names: str) -> str:
    text = (ROOT / rel_path).read_text(encoding="utf-8")
    out = []
    for name in names:
        m = re.search(rf"^{re.escape(name)}\s*\(\)\s*\{{", text, re.M)
        if not m:
            raise AssertionError(f"Function {name} not found in {rel_path}")
        start = m.start()
        depth = 0
        pos = m.end() - 1
        while pos < len(text):
            ch = text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    out.append(text[start : pos + 1])
                    break
            pos += 1
    return "\n\n".join(out) + "\n"


def extract_js_fn(rel_path: str, *names: str) -> str:
    text = (ROOT / rel_path).read_text(encoding="utf-8")
    out = []
    for name in names:
        m = re.search(rf"^function\s+{re.escape(name)}\s*\([^)]*\)\s*\{{", text, re.M)
        if not m:
            raise AssertionError(f"JS function {name} not found in {rel_path}")
        start = m.start()
        depth = 0
        pos = m.end() - 1
        while pos < len(text):
            ch = text[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    out.append(text[start : pos + 1])
                    break
            pos += 1
    return "\n\n".join(out) + "\n"


class SecurityRegressionTests(unittest.TestCase):
    def test_html_escape_escapes_single_quotes_and_tags(self):
        js = extract_js_fn("fancyss/webs/Module_shadowsocks.asp", "htmlEscape", "escape_acl_html")
        js += """
const raw = `<img src=x onerror='alert("1")'>&`;
const e1 = htmlEscape(raw);
const e2 = escape_acl_html(raw);
if (e1.includes('<') || e1.includes('>') || e1.includes('"') || e1.includes("'")) throw Error("htmlEscape failed: " + e1);
if (e2.includes('<') || e2.includes('>') || e2.includes('"') || e2.includes("'")) throw Error("escape_acl_html failed: " + e2);
"""
        subprocess.run(["node", "-e", js], check=True)

    def test_node_table_and_options_escape_untrusted_fields(self):
        asp = (ROOT / "fancyss/webs/Module_shadowsocks.asp").read_text(encoding="utf-8")
        self.assertNotIn("option3.append('<option value=\"' + field + '\">' + c[\"name\"] + '</option>');", asp)
        self.assertNotIn("html += '<div class=\"nickname\">' + c[\"name\"] + '</div>';", asp)
        self.assertNotIn("html += '<div class=\"server\">' + c[\"server\"] + '</div>';", asp)

    def test_websocket_rejects_arbitrary_commands_and_non_lan(self):
        ws_text = (ROOT / "fancyss/ss/websocket").read_text(encoding="utf-8")
        self.assertNotIn("cmd $MSG", ws_text)
        self.assertNotIn('echo "$(env)"', ws_text)
        self.assertIn("is_lan_remote_addr", ws_text)

    def test_obfs_start_script_escapes_single_quotes_and_validates_ports(self):
        fns = extract_shell_fn("fancyss/ss/ssconfig.sh", "ss_shell_quote_sq", "write_ss_obfs_start_script")
        with tempfile.TemporaryDirectory() as tmp:
            script_out = os.path.join(tmp, "start-obfs.sh")
            marker = os.path.join(tmp, "pwned")
            sh_cmd = fns + f"""
write_ss_obfs_start_script "{script_out}" "1.2.3.4" "443" "1080" "tls" "a'; touch '{marker}'; #" ""
sh -n "{script_out}"
"""
            res = subprocess.run(["sh", "-c", sh_cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(os.path.exists(marker))
            # Non-numeric port must be rejected
            bad = subprocess.run(
                ["sh", "-c", fns + f'write_ss_obfs_start_script "{script_out}" "1.2.3.4" "443;id" "1080" "tls" "" ""'],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad.returncode, 0)

    def test_legacy_backup_capture_never_executes_shell_commands(self):
        fns = extract_shell_fn("fancyss/scripts/ss_node_common.sh", "fss_capture_legacy_backup_sh")
        with tempfile.TemporaryDirectory() as tmp:
            backup = os.path.join(tmp, "ssconf_backup.sh")
            out = os.path.join(tmp, "out.kv")
            marker = os.path.join(tmp, "executed")
            Path(backup).write_text(
                f'#!/bin/sh\ntouch "{marker}"\ndbus set ss_basic_enable="1"\ndbus set ssconf_basic_name_1="node$(touch {marker})"\n',
                encoding="utf-8",
            )
            res = subprocess.run(
                ["sh", "-c", fns + f'fss_capture_legacy_backup_sh "{backup}" "{out}"'],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(os.path.exists(marker))
            captured = Path(out).read_text(encoding="utf-8")
            self.assertIn("ss_basic_enable=1", captured)

    def test_download_resv_log_blocks_path_traversal(self):
        fns = extract_shell_fn("fancyss/scripts/ss_conf.sh", "download_resv_log")
        script = fns + """
echo_date() { :; }
dbus() { echo "../../etc/passwd"; }
rm() { :; }
mkdir() { :; }
ln() { :; }
cp() { echo "CP_CALLED"; return 0; }
download_resv_log
"""
        res = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("CP_CALLED", res.stdout)

    def test_acl_index_rejects_non_numeric_before_eval(self):
        fns = extract_shell_fn("fancyss/scripts/ss_base.sh", "resolve_acl_mac", "is_acl_rule_complete")
        script = fns + """
is_acl_rule_complete "1;echo_INJECTED" && exit 10
resolve_acl_mac "1;echo_INJECTED" && exit 11
exit 0
"""
        res = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("INJECTED", res.stdout)

    def test_json_escape_helpers_neutralize_quotes_and_newlines(self):
        fns = extract_shell_fn("fancyss/ss/ssconfig.sh", "json_escape_str", "get_value_null", "get_value_empty")
        script = fns + """
val=$(get_value_null 'a","injected":true,"b')
printf '%s' "$val" | jq -e 'type == "string"' >/dev/null
"""
        res = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_cron_validators_reject_injection(self):
        fns = extract_shell_fn("fancyss/ss/ssconfig.sh", "is_cron_int_range", "is_cron_hour_csv")
        script = fns + """
is_cron_int_range "12" 0 23 || exit 1
is_cron_int_range "12 * * * * /bin/sh" 0 23 && exit 2
is_cron_hour_csv "3,8,12" || exit 3
is_cron_hour_csv "3,8;id" && exit 4
is_cron_hour_csv "25" && exit 5
exit 0
"""
        res = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_ci_workflow_has_no_raw_inputs_tools_interpolation(self):
        wf_path = ROOT / ".github/workflows/build-zig-tools.yml"
        if not wf_path.exists():
            self.skipTest("workflow file not present in sparse checkout")
        wf = wf_path.read_text(encoding="utf-8")
        self.assertNotIn("${{ inputs.tools ||", wf)
        self.assertIn("TOOLS_INPUT: ${{ inputs.tools }}", wf)
        self.assertIn("VALIDATED_TARGETS", wf)
        self.assertNotIn("actions/checkout@v4", wf)

    def test_update_and_download_scripts_verify_tls_by_default(self):
        for rel in (
            "fancyss/scripts/ss_update.sh",
            "fancyss/scripts/ss_xray.sh",
            "fancyss/scripts/ss_dns_test.sh",
        ):
            content = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("--no-check-certificate", content, rel)
            self.assertNotIn("curl-update -4sk", content, rel)
            self.assertNotIn("curl-update -4k", content, rel)
        update_sh = (ROOT / "fancyss/scripts/ss_update.sh").read_text(encoding="utf-8")
        self.assertIn("tar -ztf shadowsocks.tar.gz", update_sh)

    def test_zig_submodule_security_fixes_present(self):
        checks = {
            "tool/node-tool/src/main.zig": (
                "isValidShellIdentifier",
                'writeAll("WT_NODE_ENV_FIELDS=\'")',
                "isSafePruneExportPath",
                "isSafeNodeId",
                "parseValidPort",
                "writeSecretFileAtomic",
                "0o600",
            ),
            "tool/ws-tool/src/main.zig": (
                "isAllowedOrigin",
                'eqlIgnoreCase(name, "Proxy")',
                "max_concurrent_connections",
                "tryAcquireConnectionSlot",
                "setStreamTimeouts",
                "c_sys.setsockopt",
                "stream_owned",
            ),
            "tool/sub-tool/src/main.zig": ("const sni_owned = try rawUriQueryValueAlloc",),
            "tool/webtest-tool/src/main.zig": (
                "isSafeRuntimePath",
                "isPeerAuthorized",
                "0o600",
                "jsonToU32",
                "jsonToU16",
                "jsonToU8",
                "@as(usize, host_len) + 2",
            ),
            "tool/status-tool/src/main.zig": (
                "v <= std.math.maxInt(u32)",
                "parsed.host.len == 0 or parsed.host.len > 255",
                "@as(usize, host_len) + 2",
                "c.setsockopt",
            ),
            "tool/xapi-tool/src/grpc.zig": ("len > data.len - 5",),
            "tool/xapi-tool/src/http2.zig": ("parseFrameHeader", "continuation = 0x9,\n    _,"),
            "tool/xapi-tool/src/main.zig": ("fn writeJsonString", "+|"),
            "tool/geotool/src/geoip.zig": ("InvalidCIDRPrefix", "if (prefix > max_prefix)", "validateNoControlChars"),
            "tool/geotool/src/geosite.zig": ("InvalidDomainValue", "validateNoControlChars", "validateDomainHostChars"),
            "tool/anytls-zig/src/main.zig": ("insecure: bool = false,", "MissingTlsVerificationHost"),
        }
        for rel, needles in checks.items():
            p = ROOT / rel
            if not p.exists():
                continue
            content = p.read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, content, f"{rel} missing {needle}")
        anytls_p = ROOT / "tool/anytls-zig/src/main.zig"
        if anytls_p.exists():
            self.assertNotIn("allow_truncation_attacks = true", anytls_p.read_text(encoding="utf-8"))

    def test_uninstall_only_removes_koolshare_jq_when_system_jq_executable(self):
        text = (ROOT / "fancyss/uninstall.sh").read_text(encoding="utf-8")
        self.assertNotIn("if [ -n /usr/bin/jq ]", text)
        self.assertIn("if [ -x /usr/bin/jq ]", text)

    def test_dnsmasq_postconf_quotes_config_path_with_spaces(self):
        text = (ROOT / "fancyss/ss/rules/dnsmasq.postconf").read_text(encoding="utf-8")
        self.assertNotIn("cat ${CONFIG}", text)
        self.assertNotIn(" ${CONFIG}\n", text)
        self.assertIn('"${CONFIG}"', text)
        res = subprocess.run(["sh", "-n", str(ROOT / "fancyss/ss/rules/dnsmasq.postconf")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_sslinks_login_hides_password_and_token_from_curl_argv(self):
        fns = extract_shell_fn("fancyss/scripts/sslinks_login.sh", "sslinks_login", "sslinks_write_profile")
        self.assertNotIn("/tmp/sslinks_", fns)
        with tempfile.TemporaryDirectory() as tmp:
            argv_log = Path(tmp) / "curl_argv.log"
            fake_jq = Path(tmp) / "fake_jq"
            fake_jq.write_text(f"""#!/bin/sh
printf '%s\\n' "$*" >> "{argv_log}"
exec jq "$@"
""")
            fake_jq.chmod(0o755)
            fake_curl = Path(tmp) / "fake_curl"
            fake_curl.write_text(
                f"""#!/bin/sh
printf '%s\\n' "$*" >> "{argv_log}"
for arg in "$@"; do
  case "$arg" in
    *passport/auth/login*)
      cat > "{tmp}/login-body"
      if [ "$BAD_AUTH" = 1 ]; then
        printf '%s' '{{"data":{{"auth_data":"bad\\nheader"}}}}'
        exit 0
      fi
      printf '{{"data":{{"auth_data":"Bearer SUPER_SECRET_TOKEN_123"}}}}'
      exit 0
      ;;
    *user/getSubscribe*)
      cat > "{tmp}/auth-header"
      printf '{{"data":{{"subscribe_url":"https://sub.example.com/a"}}}}'
      exit 0
      ;;
  esac
done
exit 1
""",
                encoding="utf-8",
            )
            fake_curl.chmod(0o755)
            script = fns + f"""
SSLINKS_EMAIL_KEY=e
SSLINKS_PASSWORD_KEY=p
SSLINKS_UA="fancyss-test"
sslinks_jq_bin() {{ echo "{fake_jq}"; }}
sslinks_curl_bin() {{ echo "{fake_curl}"; }}
sslinks_curl_proxy_args() {{ echo ""; }}
sslinks_set_result() {{ printf '%s' "$1" > "{tmp}/result"; }}
sslinks_log() {{ :; }}
subprof_list_profile_ids() {{ :; }}
subprof_write_profile_json() {{ printf '%s' "$1" > "{tmp}/profile"; echo "prof1"; }}
subprof_rebuild_cron_jobs() {{ :; }}
dbus() {{
  case "$2" in
    e) echo "user@example.com" ;;
    p) echo "MY_SUPER_SECRET_PASS" ;;
  esac
}}
sslinks_login
"""
            res = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            logged = argv_log.read_text(encoding="utf-8")
            self.assertNotIn("MY_SUPER_SECRET_PASS", logged)
            self.assertNotIn("SUPER_SECRET_TOKEN_123", logged)
            self.assertIn("--data-binary", logged)
            self.assertIn("-K -", logged)
            self.assertNotIn("https://sub.example.com/a", logged)
            self.assertEqual(json.loads((Path(tmp) / "login-body").read_text())["password"], "MY_SUPER_SECRET_PASS")
            header = Path(tmp) / "auth-header"
            self.assertEqual(header.read_text(), 'header = "authorization: Bearer SUPER_SECRET_TOKEN_123"\n')
            self.assertEqual(json.loads((Path(tmp) / "profile").read_text())["url"], "https://sub.example.com/a")
            self.assertEqual(json.loads((Path(tmp) / "result").read_text())["subscribe_url"], "https://sub.example.com/a")
            header.unlink()
            bad = subprocess.run(["sh", "-c", script], env=dict(os.environ, BAD_AUTH="1"))
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(header.exists())

    def test_dns_token_sanitizer_blocks_config_injection(self):
        fns = extract_shell_fn("fancyss/ss/ssconfig.sh", "fss_dns_sanitize_token")
        script = fns + """
fss_dns_sanitize_token "223.5.5.5:53" >/dev/null || exit 1
fss_dns_sanitize_token "https://dns.alidns.com/dns-query" >/dev/null || exit 2
fss_dns_sanitize_token "8.8.8.8 -group gfw" >/dev/null && exit 3
fss_dns_sanitize_token "8.8.8.8;conf-file /tmp/evil" >/dev/null && exit 4
fss_dns_sanitize_token "$(printf '8.8.8.8\\nconf-file /tmp/evil')" >/dev/null && exit 5
exit 0
"""
        res = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_build_sh_strict_mode_and_chinadns_verification(self):
        text = (ROOT / "build.sh").read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", text[:200])
        self.assertIn("verify_chinadns_ng_binaries", text)
        res = subprocess.run(["bash", "-n", str(ROOT / "build.sh")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_ss_webtest_rss_uses_loopback_and_safe_json(self):
        text = (ROOT / "fancyss/scripts/ss_webtest.sh").read_text(encoding="utf-8")
        self.assertNotIn('"local_address":"0.0.0.0"', text)
        self.assertIn('--arg local_address "127.0.0.1"', text)
        self.assertIn("''|0*|*[!0-9]*)", text)
        self.assertIn('chmod 600 "${json_file}"', text)
        res = subprocess.run(["sh", "-n", str(ROOT / "fancyss/scripts/ss_webtest.sh")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

        # Behavioral check: leading-zero port must be rejected, quotes/backslashes escaped, mode 0600 enforced
        fns = extract_shell_fn("fancyss/scripts/ss_webtest_gen.sh", "wt_json_escape_str")
        rss_fn = extract_shell_fn("fancyss/scripts/ss_webtest.sh", "test_07_sr")
        with tempfile.TemporaryDirectory(prefix="fss_sec_rss_") as td:
            tmp = Path(td)
            (tmp / "conf_m1").mkdir()
            (tmp / "results").mkdir()
            (tmp / "pids").mkdir()
            nodes_file = tmp / "nodes.txt"
            nodes_file.write_text("1\n2\n", encoding="utf-8")
            script = fns + "\n" + rss_fn + f"""
TMP2="{tmp}"
wt_node_get() {{
    field="$1"; nu="$2"
    case "${{nu}}:${{field}}" in
        1:server) echo "1.2.3.4" ;;
        1:port) echo "0443" ;;
        2:server) echo "5.6.7.8" ;;
        2:port) echo "443" ;;
        2:password) printf 'p"a\\\\ss' | base64 ;;
        *:rss_protocol) echo "origin" ;;
        *:rss_protocol_param) echo "" ;;
        *:rss_obfs) echo "plain" ;;
        *:rss_obfs_param) echo "" ;;
        *:method) echo "aes-256-cfb" ;;
    esac
}}
base64_decode() {{ base64 -d; }}
wt_is_ipv4() {{ return 0; }}
wt_prepare_node_env_cache() {{ return 0; }}
wt_prepare_protocol_targets_workspace() {{ mkdir -p "$3"; : > "$1"; : > "$2"; return 0; }}
wt_standalone_node_ready() {{ return 0; }}
_get_server_ip() {{ echo "$1"; }}
killall() {{ return 0; }}
wt_get_reserved_port() {{ echo "10888"; }}
wt_append_webtest_file() {{ :; }}
wt_write_pid_hook_scripts() {{ return 0; }}
wt_append_protocol_target_row() {{ printf '%s\\n' "$*" >> "{tmp}/targets.log"; return 0; }}
wt_set_batch_state_from_file() {{ :; }}
wt_try_webtest_tool_targets_batch() {{ return 0; }}
WT_SSR_THREADS=1
test_07_sr "{nodes_file}" "m1" "1"
"""
            run_res = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            self.assertIn("1>failed", (tmp / "results/1.txt").read_text(encoding="utf-8"))
            self.assertFalse((tmp / "conf_m1/1.json").exists())
            conf2 = tmp / "conf_m1/2.json"
            self.assertTrue(conf2.exists())
            self.assertEqual(conf2.stat().st_mode & 0o777, 0o600)
            parsed = json.loads(conf2.read_text(encoding="utf-8"))
            self.assertEqual(parsed["local_address"], "127.0.0.1")
            self.assertEqual(parsed["server_port"], 443)
            self.assertEqual(parsed["password"], 'p"a\\ss')

    def test_install_sh_uses_mktemp_for_async_helpers(self):
        text = (ROOT / "fancyss/install.sh").read_text(encoding="utf-8")
        self.assertIn("install_mktemp_file()", text)
        self.assertNotIn('helper="/tmp/fancyss_restart_websocketd.sh"', text)
        self.assertNotIn('helper="/tmp/fancyss_self_update_websocketd_restart.sh"', text)
        self.assertNotIn('helper="/tmp/fancyss_restart_status_runtime.sh"', text)
        self.assertNotIn('tmp_kv="/tmp/fancyss_kv.txt"', text)
        res = subprocess.run(["sh", "-n", str(ROOT / "fancyss/install.sh")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

        # Behavioral check: install_mktemp_file works both with mktemp and in no-mktemp fallback without colliding
        fn = extract_shell_fn("fancyss/install.sh", "install_mktemp_file")
        script = fn + """
f1="$(install_mktemp_file fancyss_utest)" || exit 1
f2="$(install_mktemp_file fancyss_utest)" || exit 2
[ "$f1" != "$f2" ] || exit 3
rm -f "$f1" "$f2"
type() { return 1; }
f3="$(install_mktemp_file fancyss_utest_fb)" || exit 4
f4="$(install_mktemp_file fancyss_utest_fb)" || exit 5
[ "$f3" != "$f4" ] || exit 6
printf '%s\\n%s\\n' "$f3" "$f4"
rm -f "$f3" "$f4"
rmdir "$(dirname "$f3")" "$(dirname "$f4")" 2>/dev/null || true
"""
        run_res = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
        self.assertEqual(run_res.returncode, 0, run_res.stderr)


if __name__ == "__main__":
    unittest.main()

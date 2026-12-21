"""Regression tests for M3 PR 66-E: single-pass URI credential decode, share round-trip, and dialing."""
from __future__ import annotations

import base64
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_partial_reload import ROOT, SSCONFIG_PATH, extract_shell_function


SUB_SH = ROOT / "fancyss/scripts/ss_node_subscribe.sh"
COMMON_SH = ROOT / "fancyss/scripts/ss_node_common.sh"
WEBTEST_GEN_SH = ROOT / "fancyss/scripts/ss_webtest_gen.sh"
ASP_PATH = ROOT / "fancyss/webs/Module_shadowsocks.asp"
SUB_TOOL_DEFAULT = ROOT / "binaries/sub-tool/sub-tool-v0.1.27-linux-x86_64"


def extract_js_function(path: Path, name: str) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(rf"^function {re.escape(name)}\([^\n]*\)\s*\{{.*?^\}}", text, re.M | re.S)
    if not m:
        raise AssertionError(f"JS function {name} not found in {path}")
    return m.group(0)


def run_bash_file(script: str, cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    script_file = cwd / "_run.sh"
    script_file.write_text(script, encoding="utf-8")
    return subprocess.run(["bash", str(script_file)], cwd=cwd, env=merged, capture_output=True, text=True, timeout=20)


class TestUriCredentialsDecode(unittest.TestCase):
    def test_parse_cache_invalidates_old_ss_endpoints(self):
        text = SUB_SH.read_text(encoding="utf-8")
        m = re.search(r'^SUB_PARSED_CACHE_META_SCHEMA="(\d+)"', text, re.M)
        self.assertIsNotNone(m)
        self.assertGreaterEqual(int(m.group(1)), 10)

    def test_webtest_shell_json_helpers_escape_quotes_and_backslashes(self):
        names = (
            "wt_json_escape_str",
            "wt_get_value_empty",
            "wt_get_value_null",
            "wt_get_value_speed",
            "wt_get_host",
            "wt_get_ws_header",
        )
        fns = "\n".join(extract_shell_function(WEBTEST_GEN_SH, name) for name in names)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ss_fns = "\n".join(
                extract_shell_function(SSCONFIG_PATH, name)
                for name in ("json_escape_str", "get_value_empty", "get_value_null")
            )
            script = f"""
{fns}
{ss_fns}
wt_get_value_empty 'p"w\\2022'
wt_get_value_null 's"n\\i'
wt_get_value_speed 'u"p\\1'
wt_get_host 'h"o\\st'
wt_get_ws_header 'w"s\\host'
wt_get_value_empty "$(printf 'a\\tb\\rc\\nd\\001e')"
get_value_empty "$(printf 'a\\tb\\rc\\nd\\001e')"
get_value_null "$(printf 's\\tn\\010i')"
"""
            res = run_bash_file(script, root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            values = [json.loads(line) for line in res.stdout.splitlines() if line.strip()]
            self.assertEqual(values[0], 'p"w\\2022')
            self.assertEqual(values[1], 's"n\\i')
            self.assertEqual(values[2], 'u"p\\1mbps')
            self.assertEqual(values[3], ['h"o\\st'])
            self.assertEqual(values[4], {"Host": 'w"s\\host'})
            self.assertEqual(values[5], "a\tb\rc\nd\x01e")
            self.assertEqual(values[6], "a\tb\rc\nd\x01e")
            self.assertEqual(values[7], "s\tn\x08i")

    def test_json_helpers_preserve_shell_control_bytes_without_jq(self):
        # NUL cannot be carried in a shell variable. Exercise all other C0 bytes.
        value = "a" + "".join(map(chr, range(1, 32))) + 'b"\\中文'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "awk").symlink_to(shutil.which("awk"))
            for path, helper in ((SSCONFIG_PATH, "json_escape_str"), (WEBTEST_GEN_SH, "wt_json_escape_str")):
                with self.subTest(helper=helper):
                    script = extract_shell_function(path, helper) + f'\nPATH="$AWK_DIR"\n{helper} "$VALUE"'
                    res = run_bash_file(script, root, {"AWK_DIR": tmp, "VALUE": value})
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertEqual(json.loads('"' + res.stdout.rstrip("\n") + '"'), value)

    def test_shell_fallback_ss_trojan_naive_single_pass_component_decode(self):
        fns = "\n".join(
            extract_shell_function(SUB_SH, name)
            for name in (
                "sub_uri_percent_decode",
                "sub_uri_split_host_port",
                "sub_uri_query_value",
                "sub_uri_bool_value",
                "sub_uri_query_bool",
                "add_ss_node",
                "add_trojan_node",
                "add_naive_node",
            )
        )
        b64_ss2022 = base64.b64encode(b"2022-blake3-aes-128-gcm:foo+bar/baz==:qux==").decode()
        b64_ss2022_pct = b64_ss2022.rstrip("=") + "%3D" * (len(b64_ss2022) - len(b64_ss2022.rstrip("=")))
        b64_lit = base64.b64encode(b"aes-256-gcm:raw+a%3Dpass%25").decode()
        b64_legacy = base64.b64encode(b"aes-256-gcm:leg+a%3D1@1.2.3.4:8388").decode()
        b64_endpoint_remark = base64.b64encode(b"aes-256-gcm:a@b#c@s.example.com:8443#user@eu.example.com:9443").decode()
        b64_legacy_at_remark = base64.b64encode(b"aes-256-gcm:pass@s.example.com:8443#team@home").decode()
        b64_legacy_both = base64.b64encode(b"aes-256-gcm:a#b@c@[2001:db8::1]:8443#team@home").decode()
        b64_at_pass = base64.b64encode(b"aes-256-gcm:a@b").decode()
        b64_hash_pass = base64.b64encode(b"aes-256-gcm:a#b").decode()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_file = root / "offline_node_new.txt"
            harness = (
                fns
                + f"""
DIR="{root}"
SUB_MODE=2
SUB_AI=0
DOMAIN_NAME="sub.example"
SUB_SOURCE_TAG="src1"
echo_date() {{ :; }}
sub_log_node_success() {{ :; }}
isutf8() {{ return 0; }}
normalize_group_name() {{ printf '%s' "$1"; }}
base64_encode() {{ base64 | tr -d '\\r\\n'; }}
dec64() {{
    local s="$1"
    s=$(printf '%s' "$s" | tr '_-' '/+')
    local rem=$(( ${{#s}} % 4 ))
    [ "$rem" -eq 2 ] && s="${{s}}=="
    [ "$rem" -eq 3 ] && s="${{s}}="
    printf '%s' "$s" | base64 -d 2>/dev/null
}}
json_init() {{ _J_ARGS=(); }}
json_add_string() {{ _J_ARGS+=(--arg "$1" "$2"); }}
json_write_object() {{ jq -cn "${{_J_ARGS[@]}}" '$ARGS.named' >> "$1"; }}

# 1. Plaintext SIP022 SS2022 with all edge chars
add_ss_node '2022-blake3-aes-128-gcm:a+b%2Bc%3Dd%3Ae%40f%25g%253Dh%20i%zz@1.2.3.4:443#SS2022-Plain' 2
# 2. Plaintext SIP022 with %3A separator
add_ss_node '2022-blake3-aes-256-gcm%3AkeyA%3D%3D%3AkeyB%3D%3D@1.2.3.4:443#SS2022-Colon' 2
# 2b. Mixed separators: %3A method delimiter plus literal ':' in the password
add_ss_node '2022-blake3-aes-256-gcm%3AkeyA%3D%3D:keyB%3D%3D@1.2.3.4:443#SS2022-MixedSep' 2
# 3. Base64 userinfo with %3D padding
add_ss_node '{b64_ss2022_pct}@1.2.3.4:443#SS2022-B64' 2
# 4. Base64 userinfo containing literal %3D must NOT double-decode
add_ss_node '{b64_lit}@1.2.3.4:443#SS-Lit' 2
# 4b. Literal '@' / '#' inside a Base64-decoded password are not URI delimiters
add_ss_node '{b64_at_pass}@1.2.3.4:443#SS-B64-At' 2
add_ss_node '{b64_hash_pass}@1.2.3.4:443#SS-B64-Hash' 2
# 5. Legacy full-base64 SS URI (including inner #remark containing '@')
add_ss_node '{b64_legacy}#SS-Legacy' 2
add_ss_node '{b64_legacy_at_remark}' 2
add_ss_node '{b64_endpoint_remark}' 2
add_ss_node '{b64_endpoint_remark}#Outer' 2
add_ss_node '{b64_legacy_both}#SS-Legacy-Both' 2
# 6. Trojan URI
add_trojan_node 'p+1%2B2%3D3%3A4%405%256%253D7%208%zz@t.example.com:443?sni=t.example.com#Trojan-Pct' 2
# 7. NaiveProxy https & quic with leading/trailing spaces, @, :, +, %3D, %zz, IPv6
add_naive_node 'naive+https' '%20u%40%3A+%2541%20:%20p%3A%40%2B%253D%20%zz@[2001:db8::1]:8443/#Naive-H' 2
add_naive_node 'naive+quic' '%20u%40%3A+%2541%20:%20p%3A%40%2B%253D%20%zz@[2001:db8::1]:8443/#Naive-Q' 2
"""
            )
            res = run_bash_file(harness, root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            rows = [json.loads(line) for line in out_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            by_name = {row["name"]: row for row in rows}
            self.assertEqual(by_name["SS2022-Plain"]["method"], "2022-blake3-aes-128-gcm")
            self.assertEqual(by_name["SS2022-Plain"]["password"], "a+b+c=d:e@f%g%3Dh i%zz")
            self.assertEqual(by_name["SS2022-Colon"]["method"], "2022-blake3-aes-256-gcm")
            self.assertEqual(by_name["SS2022-Colon"]["password"], "keyA==:keyB==")
            self.assertEqual(by_name["SS2022-MixedSep"]["method"], "2022-blake3-aes-256-gcm")
            self.assertEqual(by_name["SS2022-MixedSep"]["password"], "keyA==:keyB==")
            self.assertEqual(by_name["SS2022-B64"]["password"], "foo+bar/baz==:qux==")
            self.assertEqual(by_name["SS-Lit"]["password"], "raw+a%3Dpass%25")
            self.assertEqual(by_name["SS-B64-At"]["server"], "1.2.3.4")
            self.assertEqual(by_name["SS-B64-At"]["password"], "a@b")
            self.assertEqual(by_name["SS-B64-Hash"]["server"], "1.2.3.4")
            self.assertEqual(by_name["SS-B64-Hash"]["password"], "a#b")
            self.assertEqual(by_name["SS-Legacy"]["password"], "leg+a%3D1")
            self.assertEqual(by_name["SS-Legacy"]["server"], "1.2.3.4")
            self.assertEqual(by_name["SS-Legacy"]["port"], "8388")
            self.assertEqual(by_name["team@home"]["server"], "s.example.com")
            self.assertEqual(by_name["team@home"]["port"], "8443")
            self.assertEqual(by_name["team@home"]["password"], "pass")
            for name in ("user@eu.example.com:9443", "Outer"):
                self.assertEqual(by_name[name]["server"], "s.example.com")
                self.assertEqual(by_name[name]["port"], "8443")
                self.assertEqual(by_name[name]["password"], "a@b#c")
            self.assertEqual(by_name["SS-Legacy-Both"]["server"], "2001:db8::1")
            self.assertEqual(by_name["SS-Legacy-Both"]["port"], "8443")
            self.assertEqual(by_name["SS-Legacy-Both"]["password"], "a#b@c")
            self.assertEqual(by_name["Trojan-Pct"]["trojan_uuid"], "p+1+2=3:4@5%6%3D7 8%zz")
            self.assertEqual(by_name["Trojan-Pct"]["trojan_sni"], "t.example.com")
            for nname, prot in (("Naive-H", "https"), ("Naive-Q", "quic")):
                self.assertEqual(by_name[nname]["naive_prot"], prot)
                self.assertEqual(by_name[nname]["naive_user"], " u@:+%41 ")
                self.assertEqual(base64.b64decode(by_name[nname]["naive_pass"]).decode(), " p:@+%3D %zz")
                self.assertEqual(by_name[nname]["naive_server"], "2001:db8::1")
                self.assertEqual(by_name[nname]["naive_port"], "8443")

    def test_frontend_share_round_trip_and_naive_dial_encoding(self):
        js = "\n".join(
            extract_js_function(ASP_PATH, name)
            for name in (
                "format_share_remote_host",
                "append_share_query_param",
                "is_truthy_share_value",
                "build_trojan_standard_link",
                "build_naive_standard_link",
            )
        )
        node_script = (
            js
            + r"""
const Base64 = {
    encode: (s) => Buffer.from(String(s), 'utf8').toString('base64'),
    decode: (s) => Buffer.from(String(s), 'base64').toString('utf8'),
};
function get_node_share_field(nodeId, c, field) { return c[field] || ""; }
const tUri = build_trojan_standard_link("1", {
    server: 't.example.com',
    port: '443',
    trojan_uuid: 'p+1=2:3@4%3D 5%zz',
    trojan_sni: 't.example.com',
    name: 'Trojan RT'
});
const nUri = build_naive_standard_link({
    naive_prot: 'https',
    naive_server: '2001:db8::1',
    naive_port: '8443',
    naive_user: ' u@:+%41 ',
    naive_pass: Base64.encode(" p:@+%3D ' %zz"),
    name: 'Naive RT'
});
console.log(JSON.stringify({ tUri, nUri }));
"""
        )
        js_res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
        shared = json.loads(js_res.stdout)
        self.assertTrue(shared["tUri"].startswith("trojan://"))
        self.assertTrue(shared["nUri"].startswith("naive+https://"))

        # Re-import shared URIs through Shell fallback & verify NaiveProxy dial URI builder
        fns = "\n".join(
            [
                extract_shell_function(COMMON_SH, "fss_naive_build_proxy_uri"),
                extract_shell_function(SUB_SH, "sub_uri_percent_decode"),
                extract_shell_function(SUB_SH, "sub_uri_split_host_port"),
                extract_shell_function(SUB_SH, "sub_uri_query_value"),
                extract_shell_function(SUB_SH, "sub_uri_query_bool"),
                extract_shell_function(SUB_SH, "add_trojan_node"),
                extract_shell_function(SUB_SH, "add_naive_node"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_file = root / "offline_node_new.txt"
            t_body = shared["tUri"][len("trojan://"):]
            n_body = shared["nUri"][len("naive+https://"):]
            script = (
                fns
                + f"""
DIR="{root}"
SUB_MODE=2; SUB_AI=0
echo_date() {{ :; }}
sub_log_node_success() {{ :; }}
base64_encode() {{ base64 | tr -d '\\r\\n'; }}
json_init() {{ _J_ARGS=(); }}
json_add_string() {{ _J_ARGS+=(--arg "$1" "$2"); }}
json_write_object() {{ jq -cn "${{_J_ARGS[@]}}" '$ARGS.named' >> "$1"; }}
add_trojan_node {shlex.quote(t_body)} 2
add_naive_node 'naive+https' {shlex.quote(n_body)} 2
DIAL_URI="$(fss_naive_build_proxy_uri https ' u@:+%41 ' " p:@+%3D ' %zz" '2001:db8::1' '8443')"
printf 'DIAL_URI=%s\\n' "$DIAL_URI"
"""
            )
            res = run_bash_file(script, root)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            rows = [json.loads(line) for line in out_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            by_name = {r["name"]: r for r in rows}
            self.assertEqual(by_name["Trojan RT"]["trojan_uuid"], "p+1=2:3@4%3D 5%zz")
            self.assertEqual(by_name["Naive RT"]["naive_user"], " u@:+%41 ")
            self.assertEqual(base64.b64decode(by_name["Naive RT"]["naive_pass"]).decode(), " p:@+%3D ' %zz")
            self.assertIn(
                "DIAL_URI=https://%20u%40%3A%2B%2541%20:%20p%3A%40%2B%253D%20%27%20%25zz@[2001:db8::1]:8443",
                res.stdout,
            )

    def test_native_sub_tool_matches_uri_and_clash_yaml_contracts(self):
        sub_tool = Path(os.environ.get("FSS_TEST_SUB_TOOL", SUB_TOOL_DEFAULT))
        if not os.environ.get("FSS_TEST_SUB_TOOL") and not (platform.system() == "Linux" and platform.machine() == "x86_64" and sub_tool.is_file()):
            self.skipTest("Native Linux x86_64 sub-tool binary not present on this host")
        b64_lit = base64.b64encode(b"aes-256-gcm:raw+a%3Dpass%25").decode()
        b64_at_pass = base64.b64encode(b"aes-256-gcm:a@b").decode()
        b64_hash_pass = base64.b64encode(b"aes-256-gcm:a#b").decode()
        b64_endpoint_remark = base64.b64encode(b"aes-256-gcm:a@b#c@s.example.com:8443#user@eu.example.com:9443").decode()
        b64_legacy_at_remark = base64.b64encode(b"aes-256-gcm:pass@s.example.com:8443#team@home").decode()
        uri_payload = "\n".join(
            [
                "ss://2022-blake3-aes-128-gcm:a+b%2Bc%3Dd%3Ae%40f%25g%253Dh%20i%zz@1.2.3.4:443#SS2022-Plain",
                "ss://2022-blake3-aes-256-gcm%3AkeyA%3D%3D%3AkeyB%3D%3D@1.2.3.4:443#SS2022-Colon",
                "ss://2022-blake3-aes-256-gcm%3AkeyA%3D%3D:keyB%3D%3D@1.2.3.4:443#SS2022-MixedSep",
                f"ss://{b64_lit}@1.2.3.4:443#SS-Lit",
                f"ss://{b64_at_pass}@1.2.3.4:443#SS-B64-At",
                f"ss://{b64_hash_pass}@1.2.3.4:443#SS-B64-Hash",
                f"ss://{b64_legacy_at_remark}",
                f"ss://{b64_endpoint_remark}",
                f"ss://{b64_endpoint_remark}#Outer",
                "trojan://p+1%2B2%3D3%3A4%405%256%253D7%208%zz@t.example.com:443?sni=t.example.com#Trojan-Pct",
                "naive+https://%20u%40%3A+%2541%20:%20p%3A%40%2B%253D%20%zz@[2001:db8::1]:8443/#Naive-Pct",
            ]
        ) + "\n"
        yaml_payload = (
            "proxies:\n"
            "  - {name: Y-SS, type: ss, server: s.example.com, port: 443, cipher: 2022-blake3-aes-128-gcm, password: 'a+b%2B%3D%253D'}\n"
            "  - {name: Y-Trojan, type: trojan, server: t.example.com, port: 443, password: 'p+1%40%3A%253D'}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            u_in, u_out = root / "uri.txt", root / "uri.jsonl"
            y_in, y_out = root / "clash.yaml", root / "clash.jsonl"
            u_in.write_text(uri_payload, encoding="utf-8")
            y_in.write_text(yaml_payload, encoding="utf-8")
            subprocess.run([str(sub_tool), "parse-uri-lines", "--input", str(u_in), "--output", str(u_out), "--format", "fancyss"], check=True)
            subprocess.run([str(sub_tool), "parse-uri-lines", "--input", str(y_in), "--output", str(y_out), "--format", "fancyss"], check=True)
            u_rows = {r["name"]: r for r in (json.loads(l) for l in u_out.read_text().splitlines() if l.strip())}
            y_rows = {r["name"]: r for r in (json.loads(l) for l in y_out.read_text().splitlines() if l.strip())}
            self.assertEqual(base64.b64decode(u_rows["SS2022-Plain"]["password"]).decode(), "a+b+c=d:e@f%g%3Dh i%zz")
            self.assertEqual(base64.b64decode(u_rows["SS2022-Colon"]["password"]).decode(), "keyA==:keyB==")
            self.assertEqual(u_rows["SS2022-MixedSep"]["method"], "2022-blake3-aes-256-gcm")
            self.assertEqual(base64.b64decode(u_rows["SS2022-MixedSep"]["password"]).decode(), "keyA==:keyB==")
            self.assertEqual(base64.b64decode(u_rows["SS-Lit"]["password"]).decode(), "raw+a%3Dpass%25")
            self.assertEqual(u_rows["SS-B64-At"]["server"], "1.2.3.4")
            self.assertEqual(base64.b64decode(u_rows["SS-B64-At"]["password"]).decode(), "a@b")
            self.assertEqual(u_rows["SS-B64-Hash"]["server"], "1.2.3.4")
            self.assertEqual(base64.b64decode(u_rows["SS-B64-Hash"]["password"]).decode(), "a#b")
            self.assertEqual(u_rows["team@home"]["server"], "s.example.com")
            self.assertEqual(u_rows["team@home"]["port"], "8443")
            self.assertEqual(base64.b64decode(u_rows["team@home"]["password"]).decode(), "pass")
            for name in ("user@eu.example.com:9443", "Outer"):
                self.assertEqual(u_rows[name]["server"], "s.example.com")
                self.assertEqual(str(u_rows[name]["port"]), "8443")
                self.assertEqual(base64.b64decode(u_rows[name]["password"]).decode(), "a@b#c")
            self.assertEqual(u_rows["Trojan-Pct"]["trojan_uuid"], "p+1+2=3:4@5%6%3D7 8%zz")
            self.assertEqual(u_rows["Naive-Pct"]["naive_user"], " u@:+%41 ")
            self.assertEqual(base64.b64decode(u_rows["Naive-Pct"]["naive_pass"]).decode(), " p:@+%3D %zz")
            self.assertEqual(base64.b64decode(y_rows["Y-SS"]["password"]).decode(), "a+b%2B%3D%253D")
            self.assertEqual(y_rows["Y-Trojan"]["trojan_uuid"], "p+1%40%3A%253D")


if __name__ == "__main__":
    unittest.main()

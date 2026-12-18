import base64
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parents[1]
SSCONFIG = ROOT / "fancyss/ss/ssconfig.sh"
WEBTEST_GEN = ROOT / "fancyss/scripts/ss_webtest_gen.sh"
SUBSCRIBE = ROOT / "fancyss/scripts/ss_node_subscribe.sh"
COMMON = ROOT / "fancyss/scripts/ss_node_common.sh"
PAGE = ROOT / "fancyss/webs/Module_shadowsocks.asp"


def shell_function(path, name):
    match = re.search(
        r"^" + re.escape(name) + r"\(\)\s*\{.*?^\}",
        path.read_text(encoding="utf-8"),
        re.M | re.S,
    )
    if not match:
        raise AssertionError(f"function not found: {path}:{name}")
    return match.group(0)


def shell_functions(path, *names):
    return "\n".join(shell_function(path, name) for name in names)


def js_function(path, name):
    match = re.search(
        r"^function " + re.escape(name) + r"\([^\n]*\)\s*\{.*?^\}",
        path.read_text(encoding="utf-8"),
        re.M | re.S,
    )
    if not match:
        raise AssertionError(f"function not found: {path}:{name}")
    return match.group(0)


def js_functions(path, *names):
    return "\n".join(js_function(path, name) for name in names)


def run_bash(script):
    with tempfile.TemporaryDirectory() as tmp:
        script_path = Path(tmp) / "case.sh"
        script_path.write_text(script, encoding="utf-8", newline="\n")
        result = subprocess.run(
            ["bash", script_path.as_posix()],
            cwd=ROOT,
            env=os.environ.copy(),
            capture_output=True,
            text=True,
            timeout=20,
        )
    if result.returncode != 0:
        numbered = "\n".join(f"{i + 1}: {line}" for i, line in enumerate(script.splitlines()))
        raise AssertionError(result.stdout + result.stderr + "\n" + numbered)
    return result


def run_node(script):
    if not shutil.which("node"):
        raise unittest.SkipTest("node is not installed")
    result = subprocess.run(
        ["node", "-e", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if result.returncode != 0:
        raise AssertionError(result.stdout + result.stderr)
    return result.stdout.strip()


class XhttpH3SubscriptionTests(unittest.TestCase):
    def test_share_then_paste_preserves_encoded_path_and_ipv6(self):
        functions = js_functions(
            PAGE, "is_truthy_share_value", "append_share_query_param", "format_share_remote_host",
            "build_xray_standard_link", "submit_subscription_uri_from_manager",
        )
        payload = run_node(functions + """
            const db_ss = {}, $ = () => ({val: () => value});
            $.trim = s => s.trim();
            const Base64 = {encode: s => Buffer.from(s).toString("base64")};
            function push_subscription_data(action, post) { console.log(post.ss_base64_links); }
            const value = build_xray_standard_link({
                name: "H3 #1", server: "2001:db8::1", port: "443", xray_prot: "vless",
                xray_uuid: "11111111-1111-1111-1111-111111111111", xray_network: "xhttp",
                xray_network_security: "tls", xray_network_security_alpn_h3: "1",
                xray_network_path: "/x?ed=2560&next=%2Fx#n"
            });
            submit_subscription_uri_from_manager();
        """)
        alias = re.search(r"^alias urldecode=.*$", SUBSCRIBE.read_text(encoding="utf-8"), re.M)[0]
        script = "shopt -s expand_aliases\n" + alias + "\n" + shell_functions(
            SUBSCRIBE, "sub_uri_scheme", "sub_uri_body", "sub_uri_query_value",
            "sub_uri_bool_value", "sub_uri_query_bool", "json_init", "json_add_string",
            "json_write_object", "add_vless_node", "start_offline_update",
        )
        with tempfile.TemporaryDirectory() as tmp:
            result = run_bash(script + textwrap.dedent(f"""
                DIR={json.dumps(tmp)}
                SUB_MODE=2
                SUB_AI=0
                dbus() {{
                    [ "$1" = get ] || return 0
                    case "$2" in
                        ss_base64_links) printf '%s' {json.dumps(payload)} ;;
                        ss_basic_pkg_type) echo full ;;
                    esac
                }}
                echo_date() {{ :; }}
                sub_log_node_success() {{ :; }}
                sub_filter_offline_duplicate_nodes() {{ :; }}
                json2skipd() {{ cat "$DIR/$1.txt"; }}
                sub_after_nodes_written() {{ :; }}
                start_offline_update
            """))
        node = json.loads(result.stdout)
        self.assertEqual(node["server"], "2001:db8::1")
        self.assertEqual(node["name"], "H3 #1")
        self.assertEqual(node["xray_network_path"], "/x?ed=2560&next=%2Fx#n")
        self.assertEqual(node["xray_network_security"], "tls")
        self.assertEqual(node["xray_network_security_alpn_h3"], "1")

    def test_vless_xhttp_h3_link_preserves_alpn(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = (
                "11111111-1111-1111-1111-111111111111@example.com:443"
                "?encryption=none&security=tls&type=xhttp&host=cdn.example.com"
                "&path=/xhttp&mode=stream-one&sni=example.com&alpn=h3,h2#H3-node"
            )
            script = shell_functions(
                SUBSCRIBE,
                "sub_uri_query_value",
                "sub_uri_bool_value",
                "sub_uri_query_bool",
                "json_init",
                "json_add_string",
                "json_write_object",
                "add_vless_node",
            )
            script += textwrap.dedent(
                f"""
                urldecode() {{ cat; }}
                sub_log_node_success() {{ :; }}
                DIR={json.dumps(tmp)}
                SUB_MODE=2
                SUB_AI=0
                add_vless_node {json.dumps(link)} 2 vless
                add_vless_node {json.dumps(link.replace("type=xhttp", "type=ws"))} 2 vless
                """
            )
            run_bash(script)
            node, ws = map(json.loads, (Path(tmp) / "offline_node_new.txt").read_text().splitlines())

        self.assertNotIn("xray_network_security_alpn_h3", ws)
        self.assertEqual(ws["xray_network_security_alpn_h2"], "1")
        self.assertEqual(node["xray_network"], "xhttp")
        self.assertEqual(node["xray_network_security"], "tls")
        self.assertEqual(node["xray_network_security_alpn_h3"], "1")
        self.assertNotIn("xray_network_security_alpn_h2", node)
        self.assertNotIn("xray_network_security_alpn_http", node)
        self.assertEqual(node["xray_xhttp_mode"], "stream-one")
        self.assertEqual(node["xray_network_path"], "/xhttp")

    def test_share_link_exports_h3(self):
        functions = js_functions(
            PAGE,
            "is_truthy_share_value",
            "append_share_query_param",
            "format_share_remote_host",
            "build_xray_standard_link",
        )
        node = {
            "name": "H3-node",
            "server": "example.com",
            "port": "443",
            "xray_uuid": "11111111-1111-1111-1111-111111111111",
            "xray_prot": "vless",
            "xray_encryption": "none",
            "xray_network": "xhttp",
            "xray_network_host": "cdn.example.com",
            "xray_network_path": "/xhttp",
            "xray_xhttp_mode": "stream-one",
            "xray_network_security": "tls",
            "xray_network_security_sni": "example.com",
            "xray_network_security_alpn_h3": "1",
            "xray_network_security_alpn_h2": "1",
            "xray_network_security_alpn_http": "1",
        }
        uri = run_node(functions + f"\nprocess.stdout.write(build_xray_standard_link({json.dumps(node)}));")
        query = parse_qs(urlsplit(uri).query)
        self.assertEqual(query["type"], ["xhttp"])
        self.assertEqual(query["security"], ["tls"])
        self.assertEqual(query["alpn"], ["h3"])
        self.assertEqual(query["mode"], ["stream-one"])
        self.assertEqual(query["path"], ["/xhttp"])
        node["xray_network"] = "ws"
        ws_uri = run_node(functions + f"\nprocess.stdout.write(build_xray_standard_link({json.dumps(node)}));")
        self.assertEqual(parse_qs(urlsplit(ws_uri).query)["alpn"], ["h2,http/1.1"])

    def test_stale_h3_flag_does_not_override_other_transports(self):
        functions = js_functions(PAGE, "normalize_xray_alpn_selection")
        saved = run_node(functions + """
            const fields = {x_network: {value: "grpc"}, x_network_security: {value: "tls"},
                x_network_security_alpn_h3: {checked: true}, x_network_security_alpn_h2: {checked: true},
                x_network_security_alpn_http: {checked: true}};
            function E(key) { return fields[key]; }
            console.log(JSON.stringify(normalize_xray_alpn_selection("x")));
        """)
        self.assertEqual(json.loads(saved), {"h3": "", "h2": "1", "http": "1"})
        result = run_bash(shell_function(COMMON, "fss_xray_alpn_json") + """
            fss_xray_alpn_json 1 1 1 ws tls
            fss_xray_alpn_json 1 1 0 grpc tls
            fss_xray_alpn_json 1 0 0 xhttp reality
        """)
        self.assertEqual(list(map(json.loads, result.stdout.splitlines())), [["h2", "http/1.1"], ["h2"], None])


class XhttpH3ConfigTests(unittest.TestCase):
    def test_main_config_generates_h3_and_keeps_existing_alpn(self):
        functions = shell_function(COMMON, "fss_xray_alpn_json") + "\n" + shell_functions(
            SSCONFIG,
            "json_escape_str",
            "get_value_null",
            "get_value_empty",
            "get_function_switch",
            "creat_vless_json",
        )
        with tempfile.TemporaryDirectory() as tmp:
            h3_file = Path(tmp) / "h3.json"
            h2_file = Path(tmp) / "h2.json"
            script = functions + textwrap.dedent(
                f"""
                WEB_ACTION=1
                VLESS_CONFIG_TEMP={json.dumps(tmp + '/vless.tmp.json')}
                VLESS_CONFIG_FILE={json.dumps(str(h3_file))}
                ss_basic_xray_use_json=0
                ss_basic_server=example.com
                ss_basic_server_orig=example.com
                ss_basic_port=443
                ss_basic_xray_uuid=11111111-1111-1111-1111-111111111111
                ss_basic_xray_prot=vless
                ss_basic_xray_encryption=none
                ss_basic_xray_network=xhttp
                ss_basic_xray_network_host=cdn.example.com
                ss_basic_xray_network_path=/xhttp
                ss_basic_xray_xhttp_mode=stream-one
                ss_basic_xray_network_security=tls
                ss_basic_xray_network_security_sni=example.com
                ss_basic_xray_network_security_alpn_h3=1
                ss_basic_xray_network_security_alpn_h2=1
                ss_basic_xray_network_security_alpn_http=1
                ss_basic_xray_fingerprint=chrome
                ss_basic_tfo=0
                echo_date() {{ :; }}
                __get_type_abbr_name() {{ printf Xray; }}
                gen_xray_dns_inbound() {{ :; }}
                apply_xray_chain_proxy_to_config() {{ return 0; }}
                append_xray_ipv6_tproxy_inbound() {{ return 0; }}
                test_xray_conf() {{ return 0; }}
                warn_xray_allow_insecure_removed() {{ :; }}
                close_in_five() {{ exit 1; }}
                run() {{
                    if [ "$1" = jq ]; then
                        shift
                        while [ "$#" -gt 1 ]; do shift; done
                        cat "$1"
                    else
                        "$@"
                    fi
                }}
                creat_vless_json
                VLESS_CONFIG_FILE={json.dumps(str(h2_file))}
                ss_basic_xray_network_security_alpn_h3=
                ss_basic_xray_network_security_alpn_h2=1
                ss_basic_xray_network_security_alpn_http=1
                creat_vless_json
                """
            )
            run_bash(script)
            h3 = json.loads(h3_file.read_text())["outbounds"][0]["streamSettings"]
            h2 = json.loads(h2_file.read_text())["outbounds"][0]["streamSettings"]

        self.assertEqual(h3["network"], "xhttp")
        self.assertEqual(h3["security"], "tls")
        self.assertEqual(h3["tlsSettings"]["alpn"], ["h3"])
        self.assertEqual(h3["xhttpSettings"], {
            "path": "/xhttp",
            "host": "cdn.example.com",
            "mode": "stream-one",
        })
        self.assertEqual(h2["tlsSettings"]["alpn"], ["h2", "http/1.1"])

    def test_webtest_config_generates_h3_and_keeps_existing_alpn(self):
        functions = shell_function(COMMON, "fss_xray_alpn_json") + "\n" + shell_functions(
            WEBTEST_GEN,
            "wt_get_value_null",
            "wt_get_value_empty",
            "wt_get_out_file_path",
            "wt_gen_vless_outbound",
        )
        with tempfile.TemporaryDirectory() as tmp:
            h3_file = Path(tmp) / "h3.json"
            h2_file = Path(tmp) / "h2.json"
            script = functions + textwrap.dedent(
                f"""
                TEST_ALPN_H3=1
                TEST_ALPN_H2=1
                TEST_ALPN_HTTP=1
                WT_GEN_OUT_FILE={json.dumps(str(h3_file))}
                ss_basic_tfo=0
                wt_node_get_plain() {{
                    case "$1" in
                    server) printf example.com ;;
                    port) printf 443 ;;
                    xray_uuid) printf 11111111-1111-1111-1111-111111111111 ;;
                    xray_prot) printf vless ;;
                    xray_encryption) printf none ;;
                    xray_network) printf xhttp ;;
                    xray_network_host) printf cdn.example.com ;;
                    xray_network_path) printf /xhttp ;;
                    xray_xhttp_mode) printf stream-one ;;
                    xray_network_security) printf tls ;;
                    xray_network_security_sni) printf example.com ;;
                    xray_network_security_alpn_h3) printf '%s' "$TEST_ALPN_H3" ;;
                    xray_network_security_alpn_h2) printf '%s' "$TEST_ALPN_H2" ;;
                    xray_network_security_alpn_http) printf '%s' "$TEST_ALPN_HTTP" ;;
                    xray_fingerprint) printf chrome ;;
                    *) printf '' ;;
                    esac
                }}
                wt_get_server_addr() {{ printf example.com; }}
                wt_warn_xray_allow_insecure() {{ :; }}
                wt_strip_null_keys() {{ :; }}
                wt_apply_chain_dialer_to_outbound() {{ return 0; }}
                get_function_switch() {{ [ "$1" = 1 ] && printf true || printf false; }}
                wt_gen_vless_outbound 1 test
                TEST_ALPN_H3=
                TEST_ALPN_H2=1
                TEST_ALPN_HTTP=1
                WT_GEN_OUT_FILE={json.dumps(str(h2_file))}
                wt_gen_vless_outbound 1 test
                """
            )
            run_bash(script)
            h3 = json.loads(h3_file.read_text())["streamSettings"]
            h2 = json.loads(h2_file.read_text())["streamSettings"]

        self.assertEqual(h3["network"], "xhttp")
        self.assertEqual(h3["tlsSettings"]["alpn"], ["h3"])
        self.assertEqual(h3["xhttpSettings"]["mode"], "stream-one")
        self.assertEqual(h2["tlsSettings"]["alpn"], ["h2", "http/1.1"])


class XhttpH3StorageTests(unittest.TestCase):
    def test_h3_is_registered_for_storage_and_both_edit_forms(self):
        page = PAGE.read_text(encoding="utf-8")
        common = COMMON.read_text(encoding="utf-8")
        base = (ROOT / "fancyss/scripts/ss_base.sh").read_text(encoding="utf-8")
        self.assertIn('"xray_network_security_alpn_h3"', page)
        self.assertIn('id="ss_basic_xray_network_security_alpn_h3"', page)
        self.assertIn('id="ss_node_table_xray_network_security_alpn_h3"', page)
        self.assertIn("xray_network_security_alpn_h3\n", common)
        self.assertRegex(base, r'base_2="[^"]*xray_network_security_alpn_h3')

    @unittest.skipUnless(shutil.which("jq") or os.environ.get("FSS_TEST_JQ"), "jq is not installed")
    def test_legacy_migration_backup_restore_and_legacy_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jq_wrapper = textwrap.dedent("""
                if [ -n "${FSS_TEST_JQ:-}" ]; then
                    jq() { "${FSS_TEST_JQ}" "$@"; }
                fi
            """)
            fields = {
                "type": "4",
                "name": "H3 legacy",
                "mode": "2",
                "server": "example.com",
                "port": "443",
                "xray_uuid": "11111111-1111-1111-1111-111111111111",
                "xray_prot": "vless",
                "xray_encryption": "none",
                "xray_network": "xhttp",
                "xray_xhttp_mode": "stream-one",
                "xray_network_security": "tls",
                "xray_network_security_alpn_h3": "1",
            }
            dump = root / "legacy.dump"
            dump.write_bytes(b"".join(
                f"7\0{key}\0{value}\0".encode() for key, value in fields.items()
            ))
            order = root / "order"
            order.write_text("7\n")
            meta = root / "meta"
            meta.write_text("")
            script = jq_wrapper + f'source {json.dumps(str(COMMON))}\n'
            script += f'fss_legacy_node_dump_to_v2_tsv {json.dumps(str(dump))} {json.dumps(str(order))} legacy 1700000000000 {json.dumps(str(meta))}\n'
            migrated_id, migrated_b64 = run_bash(script).stdout.strip().split("\t")
            self.assertEqual(migrated_id, "7")
            migrated = json.loads(base64.b64decode(migrated_b64))
            self.assertEqual(migrated["xray_network_security_alpn_h3"], "1")
            self.assertEqual(migrated["xray_network"], "xhttp")

            backup = root / "backup.json"
            backup.write_text(json.dumps({
                "format": "fancyss-backup",
                "schema_version": 2,
                "node_order": ["7"],
                "nodes": [migrated],
                "global": {},
                "acl": {},
                "node_current": "7",
                "node_next_id": 8,
            }))
            dbus_log = root / "dbus.log"
            script = jq_wrapper + f'KSROOT={json.dumps(str(root / "koolshare"))}\n'
            script += f'source {json.dumps(str(COMMON))}\n'
            script += f'DBUS_LOG={json.dumps(str(dbus_log))}\n'
            script += textwrap.dedent("""
                dbus() {
                    case "$1" in
                    set) printf '%s\n' "$2" >> "$DBUS_LOG" ;;
                    get|list|export|remove) : ;;
                    esac
                    return 0
                }
                echo_date() { :; }
            """)
            script += f'fss_restore_native_backup_v2 {json.dumps(str(backup))}\n'
            run_bash(script)
            restored_line = next(
                line for line in dbus_log.read_text().splitlines()
                if line.startswith("fss_node_7=")
            )
            restored = json.loads(base64.b64decode(restored_line.split("=", 1)[1]))
            self.assertEqual(restored["xray_network_security_alpn_h3"], "1")

            restored_file = root / "restored.json"
            restored_file.write_text(json.dumps(restored))
            script = jq_wrapper + f'source {json.dumps(str(COMMON))}\n'
            script += f'fss_node_v2_to_legacy_script_lines 7 < {json.dumps(str(restored_file))}\n'
            legacy = run_bash(script).stdout
            self.assertIn("dbus set ssconf_basic_xray_network_security_alpn_h3_7='1'", legacy)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_node_edit_waits_for_verified_readback(self):
        subprocess.run(["node", "tests/node_edit_save.js"], check=True, cwd=ROOT, timeout=20)

    def test_node_table_add_and_edit_save_h3(self):
        functions = js_functions(PAGE, "normalize_xray_alpn_selection", "save_xray_alpn_fields", "add_ss_node_conf", "edit_ss_node_conf", "save_node_edits")
        values = {
            "ss_node_table_mode": "2",
            "ss_node_table_name": "H3-node",
            "ss_node_table_server": "example.com",
            "ss_node_table_port": "443",
            "ss_node_table_xray_uuid": "11111111-1111-1111-1111-111111111111",
            "ss_node_table_xray_encryption": "none",
            "ss_node_table_xray_network": "xhttp",
            "ss_node_table_xray_network_host": "cdn.example.com",
            "ss_node_table_xray_network_path": "/xhttp",
            "ss_node_table_xray_xhttp_mode": "stream-one",
            "ss_node_table_xray_network_security": "tls",
            "ss_node_table_xray_network_security_sni": "example.com",
            "ss_node_table_xray_fingerprint": "chrome",
        }
        script = functions + f"""
const initialValues = {json.dumps(values)};
const fields = new Proxy({{}}, {{
    get(target, key) {{
        if (!target[key]) target[key] = {{value: initialValues[key] || '', checked: false}};
        return target[key];
    }}
}});
fields.ss_node_table_xray_network_security_alpn_h3.checked = true;
fields.ss_node_table_xray_network_security_alpn_h2.checked = true;
fields.ss_node_table_xray_network_security_alpn_http.checked = true;
function E(id) {{ return id == 'ss_node_table_dialer_proxy' ? null : fields[id]; }}
let submitted;
function $(selector) {{ return {{val: () => fields[selector.slice(1)].value, prop() {{}}}}; }}
$.trim = value => String(value ?? '').trim();
$.extend = Object.assign;
$.ajax = options => {{ submitted = JSON.parse(options.data).fields; }};
function get_next_node_id() {{ return 7; }}
function get_node_storage_schema() {{ return 1; }}
function get_compare_store() {{ return {{}}; }}
function compfilter(_old, current) {{ return current; }}
function build_schema2_postsave_request() {{ return null; }}
function get_node_table_xray_protocol() {{ return 'vless'; }}
function should_show_xray_flow() {{ return false; }}
function get_node_table_scroll_top() {{ return 0; }}
function cancel_add_node() {{}}
function alert(message) {{ throw Error(message); }}
let edit_id = 7, nodeEditPending = false;
add_ss_node_conf('xray');
const added = submitted;
submitted = null;
edit_ss_node_conf('xray');
const edited = submitted;
const keys = [
    'ssconf_basic_xray_network_7',
    'ssconf_basic_xray_xhttp_mode_7',
    'ssconf_basic_xray_network_security_7',
    'ssconf_basic_xray_network_security_alpn_h3_7',
    'ssconf_basic_xray_network_security_alpn_h2_7',
    'ssconf_basic_xray_network_security_alpn_http_7'
];
process.stdout.write(JSON.stringify([
    Object.fromEntries(keys.map(key => [key, added[key]])),
    Object.fromEntries(keys.map(key => [key, edited[key]]))
]));
"""
        added, edited = json.loads(run_node(script))
        for saved in (added, edited):
            self.assertEqual(saved["ssconf_basic_xray_network_7"], "xhttp")
            self.assertEqual(saved["ssconf_basic_xray_xhttp_mode_7"], "stream-one")
            self.assertEqual(saved["ssconf_basic_xray_network_security_7"], "tls")
            self.assertEqual(saved["ssconf_basic_xray_network_security_alpn_h3_7"], "1")
            self.assertEqual(saved["ssconf_basic_xray_network_security_alpn_h2_7"], "")
            self.assertEqual(saved["ssconf_basic_xray_network_security_alpn_http_7"], "")


if __name__ == "__main__":
    unittest.main()

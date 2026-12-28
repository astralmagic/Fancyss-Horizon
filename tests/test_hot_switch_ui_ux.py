from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ASP_PATH = ROOT / "fancyss/webs/Module_shadowsocks.asp"
MENU_PATH = ROOT / "fancyss/res/ss-menu.js"
SS_CONF_PATH = ROOT / "fancyss/scripts/ss_conf.sh"
SSCONFIG_PATH = ROOT / "fancyss/ss/ssconfig.sh"

from test_partial_reload import eval_js_router


def require_node() -> str:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node is not installed")
    return node


def extract_top_level_functions(text: str, names: list[str]) -> str:
    wanted = set(names)
    found: dict[str, str] = {}
    for match in re.finditer(r"^function (\w+)\([^\n]*\)\s*\{[\s\S]*?^\}", text, re.M):
        name = match.group(1)
        if name in wanted and name not in found:
            found[name] = match.group(0)
    missing = [n for n in names if n not in found]
    if missing:
        raise AssertionError(f"Missing JS functions: {missing}")
    return "\n\n".join(found[n] for n in names)


def run_node_json(script: str) -> dict:
    node = require_node()
    proc = subprocess.run(
        [node, "-"],
        input="console.log = () => {};\n" + script,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
    )
    if proc.returncode:
        raise AssertionError(proc.stderr)
    return json.loads(proc.stdout)


class HotSwitchUiUxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.asp_bytes = ASP_PATH.read_bytes()
        cls.asp_text = cls.asp_bytes.decode("utf-8-sig")
        cls.menu_text = MENU_PATH.read_text(encoding="utf-8")
        cls.ss_conf_text = SS_CONF_PATH.read_text(encoding="utf-8")
        cls.ssconfig_text = SSCONFIG_PATH.read_text(encoding="utf-8")

    def test_mode7_rule_save_notice_and_submission_match_hot_reload_setting(self):
        notice = extract_top_level_functions(self.asp_text, ["show_shunt_rule_restart_notice"])
        for enabled in (True, False):
            dom = {"ss_basic_mode": {"value": "7"}, "ss_basic_shunt_hot_reload": {"checked": enabled}}
            msg = run_node_json(notice + """
const dom = """ + json.dumps(dom) + """;
function E(id) { return dom[id]; }
function alert(msg) { process.stdout.write(JSON.stringify({msg})); }
show_shunt_rule_restart_notice();
""")["msg"]
            self.assertIn("保存&应用", msg)
            self.assertEqual("热重载" in msg, enabled)
            action = eval_js_router({"ss_basic_shunt_rules": "W10=", "ss_basic_shunt_rule_ts": "102"},
                                    dom=dom, db_ss={"ss_basic_mode": "7"})
            self.assertEqual(action["action"], "start_shunt_hot" if enabled else "start")
            params = eval_js_router({"fss_node_53": "eyJwb3J0IjoiOTQ0MyJ9", "fss_node_config_ts": "103"},
                                    dom=dom, db_ss={"ss_basic_mode": "7", "ssconf_basic_node": "44"})
            self.assertEqual(params["action"], "start")

    def test_asp_utf8_bom_and_build_sh_full_and_lite_sed_safety(self) -> None:
        node = require_node()
        # Module_shadowsocks.asp must preserve UTF-8 BOM
        self.assertTrue(self.asp_bytes.startswith(b"\xef\xbb\xbf"), "Module_shadowsocks.asp lost UTF-8 BOM")

        for variant in ("full", "lite"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                asp_copy = tmp_dir / "Module_shadowsocks.asp"
                menu_copy = tmp_dir / "ss-menu.js"
                asp_copy.write_bytes(self.asp_bytes)
                menu_copy.write_text(self.menu_text, encoding="utf-8")

                sed_cmds: list[list[str]] = []
                if variant == "lite":
                    sed_cmds.extend([
                        ["sed", "-i", "/fancyss-full/d", str(asp_copy)],
                        ["sed", "-i", "/fancyss-full/d", str(menu_copy)],
                        ["sed", "-i", "/fancyss-dns/d", str(asp_copy)],
                        ["sed", "-i", "/naiveproxy/d", str(menu_copy)],
                        ["sed", "-i", "/naiveproxy/d", str(asp_copy)],
                        ["sed", "-i", "/tuic/d", str(menu_copy)],
                        ["sed", "-i", "/fancyss_full_1/,/fancyss_full_2/d", str(asp_copy)],
                        ["sed", "-i", "/fancyss_naive_1/,/fancyss_naive_2/d", str(asp_copy)],
                        ["sed", "-i", "/fancyss_tuic_1/,/fancyss_tuic_2/d", str(asp_copy)],
                        ["sed", "-i", "/fancyss_anytls_1/,/fancyss_anytls_2/d", str(asp_copy)],
                        ["sed", "-i", "/proto-anytls/d", str(asp_copy)],
                    ])
                # Release stripping rules (applied to both full and lite)
                sed_cmds.extend([
                    ["sed", "-i", "s/[ \t]*\\/\\/fancyss-full//g", str(asp_copy)],
                    ["sed", "-i", "s/[ \t]*\\/\\/fancyss-full//g", str(menu_copy)],
                    ["sed", "-i", "s/[ \t]*<!--fancyss-full-->//g", str(asp_copy)],
                    ["sed", "-i", "s/[ \t]*<!--fancyss_full_[1-2]-->//g", str(asp_copy)],
                    ["sed", "-i", "/^[ \t]*\\/\\//d", str(asp_copy)],
                    ["sed", "-i", "/^[ \t]*\\/\\//d", str(menu_copy)],
                    ["sed", "-i", "s/<!--.*-->//g", str(asp_copy)],
                    ["sed", "-i", "/^[[:space:]]*$/d", str(asp_copy)],
                ])
                for cmd in sed_cmds:
                    subprocess.run(cmd, check=True)

                subprocess.run([node, "--check", str(menu_copy)], check=True)

                stripped_asp = asp_copy.read_text(encoding="utf-8-sig")
                scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", stripped_asp)
                self.assertGreater(len(scripts), 0)
                for idx, body in enumerate(scripts):
                    clean = re.sub(r"<%[\s\S]*?%>", "0", body)
                    js_file = tmp_dir / f"script_{idx}.js"
                    js_file.write_text(clean, encoding="utf-8")
                    res = subprocess.run([node, "--check", str(js_file)], capture_output=True, text=True)
                    self.assertEqual(
                        res.returncode,
                        0,
                        f"[{variant}] Script block {idx} failed node --check after build.sh sed:\n{res.stderr}",
                    )

                self.assertIn("ss_basic_xray_node_hot_switch", stripped_asp)
                self.assertIn("fss_hot_switch_toast", stripped_asp)
                self.assertIn("quick_switch_node", stripped_asp)
                self.assertIn("classify_fast_action_log", stripped_asp)

    def test_hot_switch_install_and_reset_preserve_opt_out(self) -> None:
        install = (ROOT / "fancyss/install.sh").read_text(encoding="utf-8")
        default = next(line for line in install.splitlines() if "dbus set ss_basic_xray_node_hot_switch=" in line)
        reset = self.ss_conf_text.split("remove_now(){", 1)[1].split("\n}", 1)[0]
        # ss_base.sh exported the old value before remove_now clears DBus.
        # Exercise both paths without starting or stopping any actual service.
        stubs = r"""
dbus() {
    case "$1:$2" in
        get:ss_basic_xray_node_hot_switch) printf '%s' "$stored" ;;
        set:ss_basic_xray_node_hot_switch=*) stored=${2#*=} ;;
    esac
}
echo_date() { :; }
sh() { :; }
get_pkg_type() { :; }
fss_cleanup_acl_default_port_keys() { :; }
clear_ss_config_storage() { stored=""; }
"""
        for path, action in (("install", default), ("reset", reset)):
            for old, expected in (("", "0"), ("0", "0"), ("1", "1")):
                with self.subTest(path=path, old=old):
                    script = stubs + f"""
stored='{old}'
export ss_basic_xray_node_hot_switch="$stored"
apply_defaults() {{
{action}
}}
apply_defaults
printf '%s' "$stored"
"""
                    result = subprocess.run(["sh"], input=script, capture_output=True, text=True, timeout=10, check=True)
                    self.assertEqual(result.stdout, expected)

    def test_skin_css_settings_toggle_and_backend_light_log_marker(self) -> None:
        self.assertRegex(
            self.asp_text,
            r"id:'ss_basic_xray_node_hot_switch',\s*type:'checkbox',\s*value:false",
        )
        self.assertIn("dbus set ss_basic_xray_node_hot_switch=1", self.ss_conf_text)
        install_text = (ROOT / "fancyss/install.sh").read_text(encoding="utf-8")
        self.assertIn("dbus set ss_basic_xray_node_hot_switch=0", install_text)
        self.assertIn('<div id="fss_hot_switch_toast" class="fss-hot-toast"', self.asp_text)
        self.assertIn(
            '[reload-node] 节点轻量切换完成（节点 #${target_id}，light，已复用防火墙、ipset 与 DNS 服务）。',
            self.ssconfig_text,
        )

        # Base .node-card.is-switching includes default gradient fallback
        self.assertRegex(self.asp_text, r"\.node-card\.is-switching\{[^}]*background:linear-gradient")

        # Every skin defines distinct pending dashed style and Toast background
        for skin in ("ROG", "ASUSWRT", "TUF", "TS"):
            self.assertRegex(
                self.asp_text,
                rf'body\[skin="{skin}"\] \.node-card\.is-selected \{{[^}}]*dashed',
                f"Skin {skin} missing dashed .node-card.is-selected rule",
            )
            self.assertIn(f'body[skin="{skin}"] .fss-hot-toast', self.asp_text)

        self.assertIn("node-card-tool node-card-switch", self.asp_text)
        self.assertIn('data-node="\' + safeCardNodeId', self.asp_text)
        self.assertIn("node-table-quick-btn", self.asp_text)
        self.assertIn("node-table-state-tag", self.asp_text)
        self.assertIn(".node-table-quick-btn{display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;box-sizing:border-box;", self.asp_text)
        self.assertIn('var width = ["", "5%", "56%", "0%", "10%", "10%", "19%"];', self.asp_text)
        self.assertIn('var width = ["", "5%", "29%", "27%", "10%", "10%", "19%"];', self.asp_text)
        self.assertIn('var width = ["", "5%", "62%", "0%", "16%", "0%", "17%"];', self.asp_text)
        self.assertIn('var width = ["", "5%", "36%", "32%", "10%", "0%", "17%"];', self.asp_text)

    def test_xray_node_hot_switch_partial_reload_routing_and_upgrade_safety(self) -> None:
        self.assertEqual(eval_js_router({"ss_basic_xray_node_hot_switch": "1"})["action"], "start")
        self.assertEqual(eval_js_router({"ss_basic_xray_node_hot_switch": "0"})["action"], "start")
        self.assertEqual(
            eval_js_router({"fss_node_current": "5", "ss_basic_xray_node_hot_switch": "1"})["action"],
            "start",
        )

        js_code = (
            extract_top_level_functions(
                self.asp_text,
                [
                    "init_global_form_options",
                    "save",
                    "get_compare_store",
                    "get_node_storage_schema",
                    "should_save_main_panel_node",
                    "extract_switch_target_node_id",
                    "is_saved_service_running",
                    "is_pure_node_switch_request",
                ],
            )
            + "\n"
            + extract_top_level_functions(self.menu_text, ["compfilter"])
        )
        router_start = self.asp_text.index("var PARTIAL_RELOAD_KEY_SCOPES = {")
        router_end = self.asp_text.index("var realtimeLogStartTimer = null;", router_start)
        router_code = self.asp_text[router_start:router_end]

        harness = f"""
const fields = {{}};
for (const id of [
    "ss_basic_enable", "ss_basic_mode", "ssconf_basic_node",
    "ss_basic_shunt_hot_reload", "ss_basic_xray_node_hot_switch",
    "ss_basic_exclude", "ss_basic_include", "ss_failover_s4_3",
    "ss_dnsmasq", "ss_wan_white_ip", "ss_wan_white_domain",
    "ss_wan_black_ip", "ss_wan_black_domain", "ss_online_links", "ss_basic_custom",
    "ss_basic_proxy_ipv6", "ss_basic_proxy_ipv6_outbound", "ss_basic_proxy_ipv6_node", "ss_basic_proxy_ipv6_priority",
    "ss_basic_block_webrtc", "ss_basic_block_webrtc_action", "ss_basic_block_webrtc_node",
    "ss_basic_block_webrtc_ports", "ss_basic_block_webrtc_ipv6", "ss_basic_status_mode"
]) {{
    fields[id] = {{ value: "", checked: false }};
}}
fields.ss_basic_enable.checked = true;
fields.ss_basic_mode.value = "2";
fields.ssconf_basic_node.value = "2";
fields.ss_basic_status_mode.value = "serve";
fields.ss_basic_proxy_ipv6_outbound.value = "follow";
fields.ss_basic_proxy_ipv6_priority.value = "override";
fields.ss_basic_block_webrtc_action.value = "reject";
fields.ss_basic_block_webrtc_ports.value = "common";
fields.ss_basic_block_webrtc_ipv6.checked = true;
fields.ss_basic_xray_node_hot_switch.checked = true;

var db_ss = {{
    ss_basic_enable: "1",
    ss_basic_status: "1",
    ss_basic_mode: "2",
    ss_basic_shunt_hot_reload: "0",
    ss_basic_status_mode: "serve",
    ss_basic_proxy_ipv6: "0",
    ss_basic_proxy_ipv6_outbound: "follow",
    ss_basic_proxy_ipv6_priority: "override",
    ss_basic_block_webrtc: "0",
    ss_basic_block_webrtc_action: "reject",
    ss_basic_block_webrtc_ports: "common",
    ss_basic_block_webrtc_ipv6: "1",
    ss_basic_shunt_rules: "W10=",
    ss_basic_shunt_rule_ts: "1"
}};
var db_fss = {{ fss_data_schema: "2", fss_node_current: "1", fss_node_current_identity: "id-1" }};
var mainPanelNodeId = "";
var submit_flag = "0";
var hotSwitchInFlight = false;
var activeFastActionSession = null;
var shuntRulesState = [];
var shuntCustomPresetsState = [];
var SHUNT_CUSTOM_PRESETS_FIELD_MAX = 8192;
var pattern = /\\s/g;
const calls = [];
let statusWaitingCalls = 0;
function E(id) {{ return fields[id] || null; }}
const $ = {{ extend: Object.assign }};
const Base64 = {{ encode: s => s, decode: s => s }};
function base64_encode_utf8(s) {{ return Buffer.from(String(s), "utf8").toString("base64"); }}
function resolve_node_id(id) {{ return String(id || ""); }}
function get_node_type() {{ return "4"; }}
function get_node_identity(id) {{ return id ? ("id-" + id) : ""; }}
function get_node_persistent_mode() {{ return "2"; }}
function set_ss_status_waiting() {{ statusWaitingCalls++; }}
function acl_current_node_supports_udp() {{ return true; }}
function collect_smartdns_dns_groups_for_save() {{ return true; }}
function check_shunt_rule_limits() {{ return true; }}
function encode_shunt_custom_presets_payload() {{ return ""; }}
function should_touch_shunt_rule_ts() {{ return false; }}
function strip_legacy_node_fields(d) {{ delete d.ssconf_basic_mode_2; }}
function build_schema2_upsert_fields() {{ return {{}}; }}
function refresh_ipv6_node_options() {{}}
function refresh_webrtc_node_options() {{}}
function is_ws_available() {{ return false; }}
function push_data(script, arg, obj) {{
    calls.push({{ script, arg, obj: Object.assign({{}}, obj), actionCode: db_ss["ss_basic_action"], submitFlag: submit_flag, statusWaitingCalls }});
}}
{router_code}
{js_code}

fields.ss_basic_xray_node_hot_switch.checked = false;
// Case 1: Upgraded user without ss_basic_xray_node_hot_switch key; checkbox unchecked (default false) -> pure reload_node, no Waiting reset
save();
const case1 = calls.pop();

// Case 2: init_global_form_options normalizes undefined -> "0" and unchecks the box
fields.ss_basic_xray_node_hot_switch.checked = false;
init_global_form_options(db_ss);
const normalizedVal = db_ss["ss_basic_xray_node_hot_switch"];
const normalizedChecked = fields.ss_basic_xray_node_hot_switch.checked;

// Case 3: User checks ss_basic_xray_node_hot_switch -> forces full "start" and DOES call set_ss_status_waiting
fields.ss_basic_xray_node_hot_switch.checked = true;
save();
const case3 = calls.pop();

// Case 4: Saved as "0", user re-checks -> forces full "start"
db_ss["ss_basic_xray_node_hot_switch"] = "0";
fields.ss_basic_xray_node_hot_switch.checked = true;
fields.ssconf_basic_node.value = "1";
save();
const case4 = calls.pop();

// Case 5: Validation failure must NOT leave submit_flag stuck at "1"
submit_flag = "0";
fields.ss_basic_xray_node_hot_switch.checked = true;
db_ss["ss_basic_xray_node_hot_switch"] = "1";
const origCheck = check_shunt_rule_limits;
check_shunt_rule_limits = () => false;
const failedRet = save();
const submitFlagAfterValidationFail = submit_flag;
check_shunt_rule_limits = origCheck;

// Case 6 (H1): save() MUST block concurrent submission while hotSwitchInFlight or activeFastActionSession is unfinished
const callsBeforeH1 = calls.length;
hotSwitchInFlight = true;
const blockedWhileHot = save();
hotSwitchInFlight = false;
activeFastActionSession = {{ seq: 99, finished: false }};
const blockedWhileActive = save();
const callsAfterBlocked = calls.length;
activeFastActionSession.finished = true;
fields.ssconf_basic_node.value = "2";
save();
const case6AfterFinished = calls.pop();

const restored = ["", null, "0", "1"].map(value => {{
    db_ss.ss_basic_xray_node_hot_switch = value;
    fields.ss_basic_xray_node_hot_switch.checked = value === "1";
    init_global_form_options(db_ss);
    const normalized = db_ss.ss_basic_xray_node_hot_switch;
    // A later background refresh can restore the raw, unnormalized key.
    db_ss.ss_basic_xray_node_hot_switch = value;
    save();
    const request = calls.pop();
    return [normalized, fields.ss_basic_xray_node_hot_switch.checked, request.arg,
            Object.hasOwn(request.obj, "ss_basic_xray_node_hot_switch")];
}});

process.stdout.write(JSON.stringify({{
    case1, normalizedVal, normalizedChecked, case3, case4, failedRet, submitFlagAfterValidationFail, restored,
    h1: {{
        blockedWhileHot,
        blockedWhileActive,
        noDispatchWhileBlocked: callsAfterBlocked === callsBeforeH1,
        dispatchedAfterFinished: !!case6AfterFinished && case6AfterFinished.arg === "reload_node"
    }}
}}));
"""
        out = run_node_json(harness)
        self.assertEqual(out["case1"]["arg"], "reload_node")
        self.assertNotIn("ss_basic_xray_node_hot_switch", out["case1"]["obj"])
        self.assertEqual(out["case1"]["actionCode"], "29")
        self.assertEqual(out["case1"]["submitFlag"], "1")
        self.assertEqual(out["case1"]["statusWaitingCalls"], 0)
        self.assertEqual(out["normalizedVal"], "0")
        self.assertFalse(out["normalizedChecked"])
        self.assertEqual(out["restored"], [
            ["0", False, "reload_node", False],
            ["0", False, "reload_node", False],
            ["0", False, "reload_node", False],
            ["1", True, "reload_node", False],
        ])
        self.assertEqual(out["case3"]["arg"], "start")
        self.assertEqual(out["case3"]["obj"]["ss_basic_xray_node_hot_switch"], "1")
        self.assertEqual(out["case3"]["actionCode"], "2")
        self.assertEqual(out["case3"]["statusWaitingCalls"], 1)
        self.assertEqual(out["case4"]["arg"], "start")
        self.assertEqual(out["case4"]["obj"]["ss_basic_xray_node_hot_switch"], "1")
        self.assertFalse(out["failedRet"])
        self.assertEqual(out["submitFlagAfterValidationFail"], "0")
        self.assertFalse(out["h1"]["blockedWhileHot"])
        self.assertFalse(out["h1"]["blockedWhileActive"])
        self.assertTrue(out["h1"]["noDispatchWhileBlocked"])
        self.assertTrue(out["h1"]["dispatchedAfterFinished"])

    def test_loading_progress_titles_and_hide_loading_bar_skip_refresh(self) -> None:
        js_code = extract_top_level_functions(self.menu_text, ["LoadingSSProgress", "hideSSLoadingBar"])
        harness = f"""
const dom = {{
    LoadingBar: {{ style: {{ visibility: "hidden" }} }},
    loading_block3: {{ innerHTML: "" }},
    loading_block2: {{ htmlText: "" }}
}};
const htmlEl = {{ style: {{ overflow: "hidden" }} }};
global.document = {{
    getElementById: id => dom[id] || null,
    getElementsByTagName: tag => tag === "html" ? [htmlEl] : []
}};
global.E = id => dom[id] || null;
global.$ = sel => ({{ html: v => {{ dom[sel.slice(1)].htmlText = v; }} }});
global.db_ss = {{}};
global.x = 5;
global.checkss = 1;
global.loadingBarSkipRefreshOnClose = false;
let refreshCalls = 0;
let timerCleared = 0;
global.refreshpage = () => {{ refreshCalls++; }};
global.clear_count_down_close_timer = () => {{ timerCleared++; }};

{js_code}

const titles = {{}};
for (const code of ["2", "28", "29", "30", "31", "32"]) {{
    db_ss["ss_basic_action"] = code;
    LoadingSSProgress(5);
    titles[code] = {{ title: dom.loading_block3.innerHTML, tips: dom.loading_block2.htmlText }};
}}

dom.LoadingBar.style.visibility = "visible";
htmlEl.style.overflow = "hidden";
hideSSLoadingBar({{ skipRefresh: true }});
const afterSkipOpt = {{
    vis: dom.LoadingBar.style.visibility,
    overflow: htmlEl.style.overflow,
    refreshCalls,
    timerCleared,
    x
}};

loadingBarSkipRefreshOnClose = true;
dom.LoadingBar.style.visibility = "visible";
htmlEl.style.overflow = "hidden";
hideSSLoadingBar();
const afterSkipFlag = {{
    vis: dom.LoadingBar.style.visibility,
    overflow: htmlEl.style.overflow,
    refreshCalls,
    flagReset: loadingBarSkipRefreshOnClose
}};

dom.LoadingBar.style.visibility = "visible";
htmlEl.style.overflow = "hidden";
hideSSLoadingBar();
const afterDefault = {{
    vis: dom.LoadingBar.style.visibility,
    overflow: htmlEl.style.overflow,
    refreshCalls
}};

process.stdout.write(JSON.stringify({{ titles, afterSkipOpt, afterSkipFlag, afterDefault }}));
"""
        out = run_node_json(harness)
        self.assertIn("快速切换节点中", out["titles"]["29"]["title"])
        self.assertIn("分流规则热重载中", out["titles"]["30"]["title"])
        self.assertIn("保存插件设置中", out["titles"]["31"]["title"])
        self.assertIn("局部重载配置中", out["titles"]["32"]["title"])
        self.assertIn("大陆白名单模式启用中", out["titles"]["2"]["title"])
        self.assertEqual(out["afterSkipOpt"]["vis"], "hidden")
        self.assertEqual(out["afterSkipOpt"]["overflow"], "")
        self.assertEqual(out["afterSkipOpt"]["refreshCalls"], 0)
        self.assertEqual(out["afterSkipOpt"]["timerCleared"], 1)
        self.assertEqual(out["afterSkipFlag"]["refreshCalls"], 0)
        self.assertFalse(out["afterSkipFlag"]["flagReset"])
        self.assertEqual(out["afterDefault"]["refreshCalls"], 1)

    def test_pure_switch_detection_and_log_classification_including_h1_light_id(self) -> None:
        js_code = extract_top_level_functions(
            self.asp_text,
            ["extract_switch_target_node_id", "is_saved_service_running", "is_pure_node_switch_request", "classify_fast_action_log"],
        )
        harness = f"""
var db_ss = {{ ss_basic_enable: "1", ss_basic_status: "1" }};
{js_code}

const pureCases = {{
    schema2: is_pure_node_switch_request("ss_config.sh", "reload_node", {{ fss_node_current: "5", fss_node_current_identity: "abc" }}),
    schema1: is_pure_node_switch_request("ss_config.sh", "reload_node", {{ ssconf_basic_node: "5", ssconf_basic_mode_5: "2" }}),
    mode7_sync: is_pure_node_switch_request("ss_config.sh", "reload_node", {{
        fss_node_current: "5", fss_node_current_identity: "abc",
        ss_basic_shunt_default_node: "5", ss_basic_shunt_default_node_identity: "abc", ss_basic_shunt_rule_ts: "999"
    }}),
    mode7_direct_blocked: is_pure_node_switch_request("ss_config.sh", "reload_node", {{
        fss_node_current: "5", ss_basic_shunt_default_node: "DIRECT"
    }}),
    node_param_edit_blocked: is_pure_node_switch_request("ss_config.sh", "reload_node", {{
        fss_node_current: "5", fss_node_5: "eyJwb3J0IjoiNDQzIn0="
    }}),
    global_edit_blocked: is_pure_node_switch_request("ss_config.sh", "reload_node", {{
        fss_node_current: "5", ss_basic_tfo: "1"
    }}),
    combo_arg_blocked: is_pure_node_switch_request("ss_config.sh", "reload_node-status", {{ fss_node_current: "5" }}),
    flag_silent_blocked: is_pure_node_switch_request("ss_config.sh", "reload_node", {{ fss_node_current: "5" }}, "1"),
    stopped_service_blocked: (() => {{
        db_ss.ss_basic_status = "0";
        const r = is_pure_node_switch_request("ss_config.sh", "reload_node", {{ fss_node_current: "5" }});
        db_ss.ss_basic_status = "1";
        return r;
    }})()
}};

const logCases = {{
    non_mode7_hot: classify_fast_action_log(
        "reload_node",
        "[reload-node] 已通过 Xray API 无重启热切换至节点 #5（hot，未重启代理与防火墙）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------",
        "5"
    ),
    mode7_hot: classify_fast_action_log(
        "reload_node",
        "[reload-node] 已通过 Xray API 热切换至节点 #5（hot，未重启代理与防火墙）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------",
        "5"
    ),
    stale_hot_target_mismatch: classify_fast_action_log(
        "reload_node",
        "[reload-node] 已通过 Xray API 无重启热切换至节点 #3（hot，未重启代理与防火墙）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------",
        "5"
    ),
    light_after_hot_miss_matching_id: classify_fast_action_log(
        "reload_node",
        "[reload-node] 单节点热切换未命中条件，降级尝试轻量重载代理...\\n[reload-node] 节点轻量切换完成（节点 #5，light，已复用防火墙、ipset 与 DNS 服务）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------",
        "5"
    ),
    stale_light_target_mismatch_h1: classify_fast_action_log(
        "reload_node",
        "[reload-node] 节点轻量切换完成（节点 #2，light，已复用防火墙、ipset 与 DNS 服务）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------",
        "5"
    ),
    legacy_light_missing_id_h1: classify_fast_action_log(
        "reload_node",
        "[reload-node] 节点轻量切换完成（light，已复用防火墙、ipset 与 DNS 服务）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------",
        "5"
    ),
    fallback_full: classify_fast_action_log(
        "reload_node",
        "[reload-node] 轻量切换未通过，回退 Fail-Closed 完整重启。\\n[partial-reload] 局部重载（node）失败，自动回退到完整重启。\\n------------------------ 【科学上网】 启动完毕 ------------------------",
        "5"
    ),
    hot_with_dnsmasq_sighup_fallback: classify_fast_action_log(
        "reload_node",
        "[fp-reuse] dnsmasq SIGHUP 后核验失败，回退完整重启。\\n[reload-node] 已通过 Xray API 无重启热切换至节点 #5（hot，未重启代理与防火墙）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------",
        "5"
    ),
    light_with_dnsmasq_sighup_fallback: classify_fast_action_log(
        "reload_node",
        "[fp-reuse] dnsmasq SIGHUP 后核验失败，回退完整重启。\\n[reload-node] 节点轻量切换完成（节点 #5，light，已复用防火墙、ipset 与 DNS 服务）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------",
        "5"
    ),
    mode7_light_after_cold_rebuild_hint: classify_fast_action_log(
        "reload_node",
        "[hot-reload] 生成新分流节点出站配置失败，回退冷启动完整重建。\\n[reload-node] 模式 7 热切换未命中条件，降级尝试轻量重载代理...\\n[reload-node] 节点轻量切换完成（节点 #5，light，已复用防火墙、ipset 与 DNS 服务）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------",
        "5"
    ),
    shunt_hot_with_dnsmasq_sighup_fallback: classify_fast_action_log(
        "start_shunt_hot",
        "[hot-reload] 热重载完成。\\n[fp-reuse] dnsmasq SIGHUP 后核验失败，回退完整重启。",
        ""
    ),
    lock_busy_empty: classify_fast_action_log("reload_node", "", "5"),
    save_only_ok: classify_fast_action_log("save_only", "[partial-reload] 配置已保存生效！", ""),
    shunt_hot_ok: classify_fast_action_log("start_shunt_hot", "[hot-reload] 热重载完成。", ""),
    shunt_hot_fallback: classify_fast_action_log("start_shunt_hot", "[hot-reload] 热更新失败，回退到完整重启。\\n------------------------ 【科学上网】 启动完毕 ------------------------", ""),
    full_start: classify_fast_action_log("start", "------------------------ 【科学上网】 启动完毕 ------------------------", "")
}};

process.stdout.write(JSON.stringify({{ pureCases, logCases }}));
"""
        out = run_node_json(harness)
        p = out["pureCases"]
        self.assertTrue(p["schema2"])
        self.assertTrue(p["schema1"])
        self.assertTrue(p["mode7_sync"])
        self.assertFalse(p["mode7_direct_blocked"])
        self.assertFalse(p["node_param_edit_blocked"])
        self.assertFalse(p["global_edit_blocked"])
        self.assertFalse(p["combo_arg_blocked"])
        self.assertFalse(p["flag_silent_blocked"])
        self.assertFalse(p["stopped_service_blocked"])

        l = out["logCases"]
        self.assertEqual(l["non_mode7_hot"], {"tier": "hot", "ok": True, "canSkipRefresh": True, "countdown": 1})
        self.assertEqual(l["mode7_hot"], {"tier": "hot", "ok": True, "canSkipRefresh": True, "countdown": 1})
        self.assertEqual(l["stale_hot_target_mismatch"], {"tier": "error", "ok": False, "canSkipRefresh": False, "countdown": 5})
        self.assertEqual(l["light_after_hot_miss_matching_id"], {"tier": "light", "ok": True, "canSkipRefresh": True, "countdown": 2})
        self.assertEqual(l["stale_light_target_mismatch_h1"], {"tier": "error", "ok": False, "canSkipRefresh": False, "countdown": 5})
        self.assertEqual(l["legacy_light_missing_id_h1"], {"tier": "error", "ok": False, "canSkipRefresh": False, "countdown": 5})
        self.assertEqual(l["fallback_full"], {"tier": "fallback", "ok": False, "canSkipRefresh": False, "countdown": 5})
        self.assertEqual(l["hot_with_dnsmasq_sighup_fallback"], {"tier": "hot", "ok": True, "canSkipRefresh": True, "countdown": 1})
        self.assertEqual(l["light_with_dnsmasq_sighup_fallback"], {"tier": "light", "ok": True, "canSkipRefresh": True, "countdown": 2})
        self.assertEqual(l["mode7_light_after_cold_rebuild_hint"], {"tier": "light", "ok": True, "canSkipRefresh": True, "countdown": 2})
        self.assertEqual(l["shunt_hot_with_dnsmasq_sighup_fallback"], {"tier": "shunt_hot", "ok": True, "canSkipRefresh": False, "countdown": 2})
        self.assertEqual(l["lock_busy_empty"], {"tier": "error", "ok": False, "canSkipRefresh": False, "countdown": 5})
        self.assertEqual(l["save_only_ok"], {"tier": "save_only", "ok": True, "canSkipRefresh": False, "countdown": 1})
        self.assertEqual(l["shunt_hot_ok"], {"tier": "shunt_hot", "ok": True, "canSkipRefresh": False, "countdown": 2})
        self.assertEqual(l["shunt_hot_fallback"], {"tier": "fallback", "ok": False, "canSkipRefresh": False, "countdown": 5})
        self.assertEqual(l["full_start"], {"tier": "full", "ok": True, "canSkipRefresh": False, "countdown": 5})

    def test_end_to_end_ws_http_toast_review_regressions_and_heartbeat(self) -> None:
        self.check_transport_session(self.transport_fixture())

    def transport_fixture(self) -> str:
        asp_fns = extract_top_level_functions(
            self.asp_text,
            [
                "node_switch_busy",
                "node_table_write_pending",
                "is_saved_service_running",
                "finish_fast_action",
                "node_file_result",
                "render_action_log",
                "push_data_ws",
                "get_backend_action_profile",
                "should_use_realtime_log",
                "schedule_realtime_log_start",
                "get_text_file_poll_state",
                "clear_text_file_poll_state",
                "schedule_text_file_poll",
                "note_text_file_poll_progress",
                "poll_text_file",
                "push_data",
                "handle_ss_status_heartbeat",
                "apply_ss_status",
                "get_realtime_log",
                "clear_count_down_close_timer",
                "start_count_down_close",
                "count_down_close",
                "escape_hot_switch_html",
                "extract_switch_target_node_id",
                "get_node_display_name",
                "is_pure_node_switch_request",
                "classify_fast_action_log",
                "clear_hot_switch_toast_timers",
                "ensure_hot_switch_toast_el",
                "schedule_hot_switch_toast_auto_hide",
                "hide_hot_switch_toast",
                "render_hot_switch_toast",
                "start_hot_switch_elapsed_ticker",
                "is_fast_action_session_current",
                "invalidate_active_fast_action_session",
                "begin_fast_action_session",
                "promote_hot_switch_to_modal",
                "get_local_switch_heartbeat_suppress_ms",
                "commit_in_place_node_switch",
                "complete_fast_action_session",
                "handle_fast_action_request_error",
                "quick_switch_node",
                "remove_conf_table",
            ],
        )
        menu_fns = extract_top_level_functions(self.menu_text, ["LoadingSSProgress", "hideSSLoadingBar"])

        return f"""
String.prototype.myReplace = function(f, e) {{
    return this.replace(new RegExp(f, "mg"), e);
}};

let nextTimerId = 1;
const timers = new Map();
global.setTimeout = (fn, ms) => {{
    const id = nextTimerId++;
    timers.set(id, {{ fn, ms }});
    return id;
}};
global.clearTimeout = (id) => {{
    timers.delete(id);
}};
function runTimersByDelay(targetMs) {{
    let ran = 0;
    for (const [id, entry] of [...timers.entries()]) {{
        if (entry.ms === targetMs) {{
            timers.delete(id);
            entry.fn();
            ran++;
        }}
    }}
    return ran;
}}

const toastListeners = {{}};
const dom = {{
    LoadingBar: {{ style: {{ visibility: "hidden" }} }},
    loading_block3: {{ innerHTML: "" }},
    loading_block2: {{ htmlText: "" }},
    log_content3: {{ value: "", scrollTop: 0, scrollHeight: 120 }},
    ok_button: {{ style: {{ display: "none" }} }},
    ok_button1: {{ value: "确定" }},
    reset_select: {{ style: {{ display: "" }} }},
    ss_basic_enable: {{ checked: true }},
    ss_basic_interval: {{ value: "3" }},
    ssconf_basic_node: {{ value: "1" }},
    ss_state2: {{ innerHTML: "" }},
    ss_state3: {{ innerHTML: "" }},
    ss_state4: {{ innerHTML: "" }},
    fss_hot_switch_toast: {{
        id: "fss_hot_switch_toast",
        className: "fss-hot-toast",
        style: {{ display: "none" }},
        innerHTML: "",
        addEventListener: (ev, fn) => {{ toastListeners[ev] = fn; }},
        querySelector: () => null
    }}
}};
const htmlEl = {{ style: {{ overflow: "" }} }};
global.document = {{
    getElementById: id => dom[id] || null,
    getElementsByTagName: tag => tag === "html" ? [htmlEl] : []
}};
global.E = id => dom[id] || null;
const alerts = [];
global.alert = msg => {{ alerts.push(String(msg || "")); }};
const ajaxQueue = [];
global.$ = Object.assign(
    sel => ({{
        html: v => {{ if (typeof sel === "string" && dom[sel.slice(1)]) dom[sel.slice(1)].htmlText = v; }},
        attr: k => (sel && typeof sel === "object" ? sel[k] : undefined)
    }}),
    {{
        extend: Object.assign,
        inArray: (item, arr) => arr.indexOf(item),
        ajax: opts => {{ ajaxQueue.push(opts); }}
    }}
);

let createdSockets = [];
let wsCtorThrow = false;
let wsSendThrow = false;
global.WebSocket = function(url) {{
    if (wsCtorThrow) {{
        throw new Error("ws constructor blocked");
    }}
    this.url = url;
    this.sent = [];
    this.closed = false;
    this.send = m => {{
        if (wsSendThrow) {{
            throw new Error("ws send failed");
        }}
        this.sent.push(m);
    }};
    this.close = () => {{ this.closed = true; }};
    createdSockets.push(this);
}};

var hostname = "192.168.50.1";
var ws = null;
var db_ss = {{
    ss_basic_enable: "1",
    ss_basic_status: "1",
    ss_basic_mode: "2",
    ss_basic_action: "29",
    ss_failover_enable: "0",
    ss_basic_interval: "3"
}};
var db_fss = {{ fss_data_schema: "2", fss_node_current: "1", fss_node_current_identity: "id-1" }};
var dbus = {{}};
var confs = {{
    "1": {{ node: "1", name: "JP-01" }},
    "2": {{ node: "2", name: '<img src=x onerror="alert(1)">HK-02' }},
    "3": {{ node: "3", name: "US-03" }}
}};
var ss_nodes = ["1", "2", "3"];
var node_idx = 1;
var submit_flag = "0";
var x = 5;
var checkss = 0;
var statusFrontHasValidPayload = false;
var realtimeLogStartTimer = null;
var realtimeLogStartOwner = null;
var textFilePollStates = {{}};
var activeFastActionSession = null;
var loadingBarSkipRefreshOnClose = false;
var countDownCloseTimer = null;
var localSwitchHeartbeatSuppressUntil = 0;
var localSwitchHeartbeatSuppressGraceUntil = 0;
var hotSwitchToastAutoHideTimer = null;
var hotSwitchToastElapsedTimer = null;
var hotSwitchToastHovering = false;
var hotSwitchInFlight = false;
var hotSwitchSeq = 0;
var nodeOrderPending = false, nodeEditPending = false, schema2NodeDeleteInFlight = false;
var nodeCardSuppressSelectUntil = 0;

let wsAvailable = true;
let showLoadingBarCount = 0;
let refreshPageCount = 0;
let frontStatusProbeCount = 0;
let layerConfirmCount = 0;
let saveCalls = 0;
let shuntBlockedNodes = [];
let enqueueDeleteCalls = [];

function is_ws_available() {{ return wsAvailable; }}
function get_node_storage_schema() {{ return db_fss.fss_data_schema == "2" ? 2 : 1; }}
function get_saved_current_node_id() {{ return get_node_storage_schema() == 2 ? db_fss.fss_node_current : db_ss.ssconf_basic_node; }}
function get_node_identity(id) {{ return id ? ("id-" + id) : ""; }}
function resolve_node_id(id) {{ return confs[String(id)] ? String(id) : ""; }}
function attach_schema2_postsave_marker() {{}}
function build_schema2_postsave_request() {{ return null; }}
function enqueue_schema2_node_delete(id) {{ enqueueDeleteCalls.push(String(id)); }}
function showSSLoadingBar() {{
    showLoadingBarCount++;
    dom.LoadingBar.style.visibility = "visible";
    htmlEl.style.overflow = "hidden";
    LoadingSSProgress(5);
}}
function refreshpage() {{ refreshPageCount++; }}
function clear_front_status_poll_timer() {{}}
function get_ss_status_front() {{ frontStatusProbeCount++; }}
function ss_node_sel() {{}}
function select_default_node(o, opts) {{ dom.reset_select.style.display = (dom.ssconf_basic_node.value == get_saved_current_node_id() ? "none" : ""); }}
function sync_node_card_current_state() {{}}
function set_ss_status_layout() {{}}
function set_ss_status_waiting() {{}}
function update_ss_status_tip() {{}}
function status_payload_matches_current_mode() {{ return true; }}
function current_mode_is_shunt() {{ return db_ss.ss_basic_mode == "7"; }}
function is_shunt_supported_node(id) {{ return id !== "3"; }}
function show_shunt_node_block_layer(id) {{ shuntBlockedNodes.push(id); }}
function save() {{ saveCalls++; return true; }}
const layer = {{
    confirm: () => {{ layerConfirmCount++; }},
    close: () => {{}}
}};

{menu_fns}
{asp_fns}

function receipt(id, text) {{
    return "[node-request] " + id + " begin\\n" +
        text.replace("XU6J03M6", "[node-request] " + id + " end 0\\nXU6J03M6");
}}
"""

    def check_transport_session(self, fixture: str) -> None:
        harness = fixture + f"""
// === Scenario 1: WS pure hot switch + XSS + M3 heartbeat scaling & early @@0 clear ===
push_data_ws("ss_config.sh", "reload_node", {{ fss_node_current: "2", fss_node_current_identity: "id-2" }});
const ajax1 = ajaxQueue.shift();
ajax1.success({{ result: JSON.parse(ajax1.data).id }});
const sock1 = createdSockets[createdSockets.length - 1];
sock1.onopen();
const dupBlocked = quick_switch_node("3");
handle_ss_status_heartbeat(true);
const hbPost1 = ajaxQueue.shift();
const midWsState = {{
    showLoadingBarCount,
    toastClass: dom.fss_hot_switch_toast.className,
    toastDisplay: dom.fss_hot_switch_toast.style.display,
    toastHtml: dom.fss_hot_switch_toast.innerHTML,
    hotSwitchInFlight,
    dupBlocked,
    layerConfirmCount,
    heartbeatDeferred: !hbPost1
}};

sock1.onmessage({{ data: "[reload-node] 已通过 Xray API 无重启热切换至节点 #2（hot，未重启代理与防火墙）。" }});
sock1.onmessage({{ data: "------------------------ 【科学上网】 局部重载完毕 ------------------------" }});
sock1.onmessage({{ data: "XU6J03M6" }});
runTimersByDelay(250);
// #172 bounds local suppression even for slow status polling.
const scaledSuppressRemaining = localSwitchHeartbeatSuppressUntil - Date.now();
// Immediately after commit (within 2500ms grace floor), a stale pre-switch @@0 MUST NOT clear suppression
apply_ss_status("国外OK@@国内OK@@0", true, true);
const suppressProtectedDuringGrace = localSwitchHeartbeatSuppressUntil > Date.now();
// Heartbeat=1 while window active -> suppressed
apply_ss_status("国外OK@@国内OK@@1", true, true);
while (ajaxQueue.length) ajaxQueue.shift();
const confirmWhileSuppressed = layerConfirmCount;
// Once grace floor elapses, clean heartbeat=0 clears suppression window early (M3)!
localSwitchHeartbeatSuppressGraceUntil = Date.now() - 10;
apply_ss_status("国外OK@@国内OK@@0", true, true);
const suppressClearedEarly = localSwitchHeartbeatSuppressUntil === 0;
// Next genuine failover heartbeat=1 immediately alerts!
apply_ss_status("国外OK@@国内OK@@1", true, true);
while (ajaxQueue.length) ajaxQueue.shift();
const confirmAfterEarlyClear = layerConfirmCount;

// Hover pause & leave auto-hide
toastListeners.mouseenter();
const toastStillVisibleOnHover = dom.fss_hot_switch_toast.style.display === "flex";
toastListeners.mouseleave();
runTimersByDelay(1200);
const toastHiddenAfterLeave = dom.fss_hot_switch_toast.style.display === "none";

// Read-only promote after completion closes without refresh
promote_hot_switch_to_modal();
const afterPromoteReadOnly = {{
    modalVis: dom.LoadingBar.style.visibility,
    okBtnVal: dom.ok_button1.value,
    title: dom.loading_block3.innerHTML,
    hasLog: dom.log_content3.value.indexOf("无重启热切换至节点 #2") !== -1
}};
hideSSLoadingBar();

const afterS1 = {{
    currentNode: db_fss.fss_node_current,
    currentId: db_fss.fss_node_current_identity,
    nodeIdx: node_idx,
    resetHidden: dom.reset_select.style.display === "none",
    submitFlag: submit_flag,
    hotSwitchInFlight,
    refreshPageCount,
    frontStatusProbeCount,
    scaledSuppressRemaining,
    suppressProtectedDuringGrace,
    confirmWhileSuppressed,
    suppressClearedEarly,
    confirmAfterEarlyClear,
    toastStillVisibleOnHover,
    toastHiddenAfterLeave,
    afterPromoteReadOnly,
    modalClosedWithoutRefresh: dom.LoadingBar.style.visibility === "hidden" && refreshPageCount === 0
}};

// === Scenario C1: Legacy sessionless get_realtime_log() (download_route_file) AFTER a finished in-place switch ===
const prevRefreshC1 = refreshPageCount;
dom.ok_button.style.display = "none";
dom.LoadingBar.style.visibility = "visible";
x = 5;
get_realtime_log();
const legacyPoll = ajaxQueue.shift();
legacyPoll.success("导出完成\\nXU6J03M6");
const c1OkShown = dom.ok_button.style.display === "";
const c1CountdownVal = dom.ok_button1.value;
hideSSLoadingBar();
const c1Refreshed = refreshPageCount === prevRefreshC1 + 1;

// === Scenario 2 + L1: Failover mode + mid-flight "查看日志" stays 手动关闭 & closes without refresh ===
db_ss.ss_failover_enable = "1";
const prevProbeCount = frontStatusProbeCount;
const prevRefresh2 = refreshPageCount;
push_data_ws("ss_config.sh", "reload_node", {{ fss_node_current: "3", fss_node_current_identity: "id-3" }});
const ajax2 = ajaxQueue.shift();
ajax2.success({{ result: JSON.parse(ajax2.data).id }});
const sock2 = createdSockets[createdSockets.length - 1];
sock2.onopen();
promote_hot_switch_to_modal();
const modalShownMidFlight = dom.LoadingBar.style.visibility === "visible";
sock2.onmessage({{ data: "[reload-node] 已通过 Xray API 无重启热切换至节点 #3（hot，未重启代理与防火墙）。" }});
sock2.onmessage({{ data: "------------------------ 【科学上网】 局部重载完毕 ------------------------" }});
sock2.onmessage({{ data: "XU6J03M6" }});
runTimersByDelay(250);
while (ajaxQueue.length) ajaxQueue.shift();
const l1ManualCloseKept = dom.ok_button1.value === "手动关闭" && dom.LoadingBar.style.visibility === "visible";
hideSSLoadingBar();
const afterS2 = {{
    modalShownMidFlight,
    currentNode: db_fss.fss_node_current,
    noExtraFrontProbeInFailover: frontStatusProbeCount === prevProbeCount,
    l1ManualCloseKept,
    closedNoRefresh: dom.LoadingBar.style.visibility === "hidden" && refreshPageCount === prevRefresh2
}};
db_ss.ss_failover_enable = "0";

// === Scenario 3: WS pure switch falls back to full restart -> auto-promotes modal & DOES refreshpage ===
const prevRefresh3 = refreshPageCount;
push_data_ws("ss_config.sh", "reload_node", {{ fss_node_current: "1", fss_node_current_identity: "id-1" }});
const ajax3 = ajaxQueue.shift();
ajax3.success({{ result: JSON.parse(ajax3.data).id }});
const sock3 = createdSockets[createdSockets.length - 1];
sock3.onopen();
sock3.onmessage({{ data: "[reload-node] 轻量切换未通过，回退 Fail-Closed 完整重启。" }});
sock3.onmessage({{ data: "[partial-reload] 局部重载（node）失败，自动回退到完整重启。" }});
sock3.onmessage({{ data: "------------------------ 【科学上网】 启动完毕 ------------------------" }});
sock3.onmessage({{ data: "XU6J03M6" }});
const fallbackTitle = dom.loading_block3.innerHTML;
const fallbackModalOpen = dom.LoadingBar.style.visibility === "visible";
const fallbackNodeNotCommitted = db_fss.fss_node_current === "3";
const fallbackCountdownVal = dom.ok_button1.value;
hideSSLoadingBar();
invalidate_active_fast_action_session(); // simulate the reloaded page
const fallbackTriggeredRefresh = refreshPageCount === prevRefresh3 + 1;

// === Scenario M4 + H1: Mid-flight WS->HTTP fallback closes old socket, delays 350ms when no lines received, never kills new socket ===
wsAvailable = true;
push_data_ws("ss_config.sh", "reload_node", {{ fss_node_current: "1", fss_node_current_identity: "id-1" }});
const ajaxM4A = ajaxQueue.shift();
ajaxM4A.success({{ result: JSON.parse(ajaxM4A.data).id }});
const sockM4Old = createdSockets[createdSockets.length - 1];
sockM4Old.onopen();
// Disconnect before any WS line received -> must schedule 350ms delay (not immediate poll) and close sockM4Old
sockM4Old.onclose();
const m4OldClosedOnFallback = sockM4Old.closed;
const m4NoImmediatePoll = ajaxQueue.length === 0;
runTimersByDelay(350);
const pollM4A = ajaxQueue.shift();
pollM4A.success(receipt("ws-"+JSON.parse(ajaxM4A.data).id,"[reload-node] 节点轻量切换完成（节点 #1，light，已复用防火墙、ipset 与 DNS 服务）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------\\nXU6J03M6"));
while (ajaxQueue.length) ajaxQueue.shift();
// Start a new WS switch (Session B)
push_data_ws("ss_config.sh", "reload_node", {{ fss_node_current: "2", fss_node_current_identity: "id-2" }});
const ajaxM4B = ajaxQueue.shift();
ajaxM4B.success({{ result: JSON.parse(ajaxM4B.data).id }});
const sockM4New = createdSockets[createdSockets.length - 1];
sockM4New.onopen();
// Late message from old stalled socket MUST NOT close sockM4New or clear submit_flag!
sockM4Old.onmessage({{ data: "XU6J03M6" }});
const m4NewStillOpen = !sockM4New.closed && submit_flag === "1" && hotSwitchInFlight === true;
// Finish Session B cleanly
sockM4New.onmessage({{ data: "[reload-node] 已通过 Xray API 无重启热切换至节点 #2（hot，未重启代理与防火墙）。" }});
sockM4New.onmessage({{ data: "------------------------ 【科学上网】 局部重载完毕 ------------------------" }});
sockM4New.onmessage({{ data: "XU6J03M6" }});
while (ajaxQueue.length) ajaxQueue.shift();

// === Scenario H2 + M1: Late HTTP error AFTER 1500ms fallback poller started stops polling & stale callbacks never clobber Session 2's submit_flag ===
wsAvailable = false;
push_data("ss_config.sh", "reload_node", {{ fss_node_current: "1", fss_node_current_identity: "id-1" }});
const sessionH2 = activeFastActionSession;
const ajaxH2 = ajaxQueue.shift();
ajaxH2.beforeSend();
// 1500ms timer fires BEFORE POST errors -> starts realtime_log poll
runTimersByDelay(1500);
const pollH2 = ajaxQueue.shift();
// Now POST errors!
ajaxH2.error();
const h2PollStateCleared = !textFilePollStates["realtime_log"];
// Late poll onError & onSuccess for finished sessionH2 MUST NOT re-schedule 500ms polling or overwrite anything
const timersBeforeLatePoll = timers.size;
pollH2.error({{}});
pollH2.success("stale\\nXU6J03M6");
const h2NoRescheduleOnLateCallbacks = !textFilePollStates["realtime_log"];

// M1: Start a second session (non-pure start) so submit_flag="1", then fire stale callbacks from sessionH2
hideSSLoadingBar();
invalidate_active_fast_action_session();
submit_flag = "1";
push_data("ss_config.sh", "save_only", {{ ss_basic_tablet: "1" }});
const ajaxSaveOnly = ajaxQueue.shift();
ajaxSaveOnly.beforeSend();
const sessionSaveOnly = activeFastActionSession;
handle_fast_action_request_error(sessionH2, "late stale error");
complete_fast_action_session(sessionH2, "stale log");
const m1SubmitFlagProtected = submit_flag === "1";
// M2: quick_switch_node MUST be blocked while submit_flag == "1" even though hotSwitchInFlight is false
saveCalls = 0;
const m2BlockedWhileSubmitFlag = quick_switch_node("3") === false && saveCalls === 0;
// Complete save_only -> countdown = 1s
ajaxSaveOnly.success({{ result: JSON.parse(ajaxSaveOnly.data).id }});
const pollSaveOnly = ajaxQueue.shift();
pollSaveOnly.success("[partial-reload] 配置已保存生效！\\nXU6J03M6");
const saveOnlyCountdown = dom.ok_button1.value;
hideSSLoadingBar({{ skipRefresh: true }});

// === Scenario: start_shunt_hot (2s) & timeout promotion (noChange > 1000) ===
push_data("ss_config.sh", "start_shunt_hot", {{ ss_basic_shunt_rules: "W10=" }});
const ajaxShunt = ajaxQueue.shift();
ajaxShunt.beforeSend();
ajaxShunt.success({{ result: JSON.parse(ajaxShunt.data).id }});
const pollShunt = ajaxQueue.shift();
pollShunt.success("[hot-reload] 热重载完成。\\nXU6J03M6");
const shuntHotCountdown = dom.ok_button1.value;
hideSSLoadingBar({{ skipRefresh: true }});

// Log timeout in Toast mode -> auto-promotes modal & forces refresh
const prevRefreshTimeout = refreshPageCount;
push_data("ss_config.sh", "reload_node", {{ fss_node_current: "1", fss_node_current_identity: "id-1" }});
const ajaxTo = ajaxQueue.shift();
ajaxTo.beforeSend();
ajaxTo.success({{ result: JSON.parse(ajaxTo.data).id }});
const pollTo = ajaxQueue.shift();
textFilePollStates["realtime_log"].responseLen = 4;
textFilePollStates["realtime_log"].noChange = 1001;
pollTo.success("wait");
const timeoutModalOpen = dom.LoadingBar.style.visibility === "visible" && dom.loading_block3.innerHTML.indexOf("超时") !== -1;
const timeoutLockCleared = !hotSwitchInFlight && submit_flag === "0";
hideSSLoadingBar();
invalidate_active_fast_action_session();
const timeoutTriggeredRefresh = refreshPageCount === prevRefreshTimeout + 1;

// === Scenario R2-H1: 45 normal onSuccess polls + 1 transient onError keeps polling; 41 consecutive onErrors abort ===
push_data("ss_config.sh", "start", {{ ss_basic_mode: "2" }});
const ajaxR2H1 = ajaxQueue.shift();
ajaxR2H1.beforeSend();
runTimersByDelay(1500);
for (let i = 0; i < 45; i++) {{
    const p = ajaxQueue.shift();
    p.success("step " + i + "\\n");
    runTimersByDelay(100);
}}
// Single transient HTTP drop after 45 normal polls (state.attempt == 46) MUST keep polling!
const pTransientErr = ajaxQueue.shift();
pTransientErr.error({{}});
const r2h1TransientKeptPolling = !activeFastActionSession.finished && !!textFilePollStates["realtime_log"] && textFilePollStates["realtime_log"].timer !== null;
// 1 more success resets consecutiveErrors back to 0, then 41 consecutive errors abort cleanly
runTimersByDelay(500);
const pRecovered = ajaxQueue.shift();
pRecovered.success("recovered\\n");
runTimersByDelay(100);
for (let i = 0; i < 41; i++) {{
    const pe = ajaxQueue.shift();
    pe.error({{}});
    if (i < 40) runTimersByDelay(500);
}}
const r2h1ConsecutiveAborted = activeFastActionSession.finished && submit_flag === "0" && !textFilePollStates["realtime_log"];
hideSSLoadingBar({{ skipRefresh: true }});

// === Scenario R2-H2: Stale Session #1 in-flight XHR resolving must NOT cancel Session #2's live realtime_log timer ===
push_data("ss_config.sh", "reload_node", {{ fss_node_current: "1", fss_node_current_identity: "id-1" }});
const ajaxR2H2_S1 = ajaxQueue.shift();
ajaxR2H2_S1.beforeSend();
ajaxR2H2_S1.success({{ result: JSON.parse(ajaxR2H2_S1.data).id }});
const staleS1Xhr = ajaxQueue.shift();
// S1 errors out (finished=true), user immediately starts S2
ajaxR2H2_S1.error();
hideSSLoadingBar();
invalidate_active_fast_action_session();
push_data("ss_config.sh", "reload_node", {{ fss_node_current: "3", fss_node_current_identity: "id-3" }});
const ajaxR2H2_S2 = ajaxQueue.shift();
ajaxR2H2_S2.beforeSend();
ajaxR2H2_S2.success({{ result: JSON.parse(ajaxR2H2_S2.data).id }});
const s2Xhr1 = ajaxQueue.shift();
s2Xhr1.success("running S2...\\n");
const s2TimerBeforeStale = textFilePollStates["realtime_log"] && textFilePollStates["realtime_log"].timer;
// Now S1's old in-flight XHR resolves (both error & success tested) -> MUST NOT cancel S2's live timer!
staleS1Xhr.error({{}});
staleS1Xhr.success("old S1\\nXU6J03M6");
const r2h2S2TimerIntact = !!s2TimerBeforeStale && !!textFilePollStates["realtime_log"] && textFilePollStates["realtime_log"].timer === s2TimerBeforeStale && timers.has(s2TimerBeforeStale);
// Finish S2 cleanly
runTimersByDelay(100);
const s2Xhr2 = ajaxQueue.shift();
s2Xhr2.success(receipt("http-"+JSON.parse(ajaxR2H2_S2.data).id,"[reload-node] 已通过 Xray API 无重启热切换至节点 #3（hot，未重启代理与防火墙）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------\\nXU6J03M6"));
while (ajaxQueue.length) ajaxQueue.shift();
const r2h2S2Committed = db_fss.fss_node_current === "3";
// Restore node to "2" for Scenario R3 + Scenario 6 below
db_fss.fss_node_current = "2";

// === Scenario R3-H2: download_route_file invalidating activeFastActionSession to null blocks stale Session 1 poller/WS AND begin_fast_action_session drops stale sessionless poller ===
push_data("ss_config.sh", "reload_node", {{ fss_node_current: "3", fss_node_current_identity: "id-3" }});
const ajaxR3H2 = ajaxQueue.shift();
ajaxR3H2.beforeSend();
ajaxR3H2.success({{ result: JSON.parse(ajaxR3H2.data).id }});
const r3h2StaleSession = activeFastActionSession;
const r3h2StaleXhr = ajaxQueue.shift();
// Simulate download_route_file(12) superseding active session
invalidate_active_fast_action_session();
hide_hot_switch_toast();
loadingBarSkipRefreshOnClose = false;
db_ss.ss_basic_action = "26";
x = 5;
dom.log_content3.value = "";
dom.ok_button.style.display = "none";
showSSLoadingBar();
get_realtime_log();
const r3h2ExportXhr = ajaxQueue.shift();
// Stale Session 1 XHR + direct complete_fast_action_session must NOT clobber export modal or state!
r3h2StaleXhr.success("导出JSON备份完成\\nXU6J03M6");
complete_fast_action_session(r3h2StaleSession, "导出JSON备份完成\\nXU6J03M6");
const r3h2ExportTitlePreserved = dom.loading_block3.innerHTML.indexOf("生成新版本JSON配置") !== -1 && dom.ok_button.style.display === "none";
// Now start a new session while sessionless export XHR is still in flight -> stale sessionless XHR must be dropped by poll_text_file token!
push_data("ss_config.sh", "reload_node", {{ fss_node_current: "1", fss_node_current_identity: "id-1" }});
const ajaxR3H2New = ajaxQueue.shift();
ajaxR3H2New.beforeSend();
ajaxR3H2New.success({{ result: JSON.parse(ajaxR3H2New.data).id }});
const r3h2NewXhr = ajaxQueue.shift();
r3h2ExportXhr.success("旧导出完成\\nXU6J03M6");
const r3h2NewSessionSurvivedStaleLegacy = !activeFastActionSession.finished && hotSwitchInFlight === true && submit_flag === "1";
r3h2NewXhr.success(receipt("http-"+JSON.parse(ajaxR3H2New.data).id,"[reload-node] 已通过 Xray API 无重启热切换至节点 #1（hot，未重启代理与防火墙）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------\\nXU6J03M6"));
while (ajaxQueue.length) ajaxQueue.shift();
const r3h2NewCommitted = db_fss.fss_node_current === "1";
db_fss.fss_node_current = "2";
hideSSLoadingBar({{ skipRefresh: true }});

// === Scenario R3-M2: push_data_ws constructor throw, CONNECTING 2500ms timeout, and sock.send throw all fall back to HTTP cleanly ===
wsAvailable = true;
// Subcase 1: new WebSocket throws synchronously
wsCtorThrow = true;
push_data_ws("ss_config.sh", "reload_node", {{ fss_node_current: "3", fss_node_current_identity: "id-3" }});
const ajaxM2aWs = ajaxQueue.shift();
ajaxM2aWs.success({{ result: JSON.parse(ajaxM2aWs.data).id }});
wsCtorThrow = false;
const ajaxM2aHttp = ajaxQueue.shift();
const m2CtorFallbackDispatched = !!ajaxM2aHttp && JSON.parse(ajaxM2aHttp.data).method === "ss_config.sh";
ajaxM2aHttp.beforeSend();
ajaxM2aHttp.success({{ result: JSON.parse(ajaxM2aHttp.data).id }});
const pollM2a = ajaxQueue.shift();
pollM2a.success(receipt("http-"+JSON.parse(ajaxM2aHttp.data).id,"[reload-node] 已通过 Xray API 无重启热切换至节点 #3（hot，未重启代理与防火墙）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------\\nXU6J03M6"));
while (ajaxQueue.length) ajaxQueue.shift();
const m2CtorCommitted = db_fss.fss_node_current === "3" && !hotSwitchInFlight && submit_flag === "0";
db_fss.fss_node_current = "2";

// Subcase 2: WS stays CONNECTING -> 2500ms watchdog falls back to HTTP, closes hung socket, late onopen does NOT send!
push_data_ws("ss_config.sh", "reload_node", {{ fss_node_current: "1", fss_node_current_identity: "id-1" }});
const ajaxM2bWs = ajaxQueue.shift();
ajaxM2bWs.success({{ result: JSON.parse(ajaxM2bWs.data).id }});
const hungSock = createdSockets[createdSockets.length - 1];
runTimersByDelay(2500);
const ajaxM2bHttp = ajaxQueue.shift();
const m2ConnectTimeoutFallback = hungSock.closed && !!ajaxM2bHttp && JSON.parse(ajaxM2bHttp.data).method === "ss_config.sh";
hungSock.onopen();
const m2LateOnopenIgnored = hungSock.sent.length === 0;
ajaxM2bHttp.beforeSend();
ajaxM2bHttp.success({{ result: JSON.parse(ajaxM2bHttp.data).id }});
const pollM2b = ajaxQueue.shift();
pollM2b.success(receipt("http-"+JSON.parse(ajaxM2bHttp.data).id,"[reload-node] 已通过 Xray API 无重启热切换至节点 #1（hot，未重启代理与防火墙）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------\\nXU6J03M6"));
while (ajaxQueue.length) ajaxQueue.shift();
db_fss.fss_node_current = "2";

// Subcase 3: sock.send throws inside onopen -> falls back to HTTP cleanly
wsSendThrow = true;
push_data_ws("ss_config.sh", "reload_node", {{ fss_node_current: "3", fss_node_current_identity: "id-3" }});
const ajaxM2cWs = ajaxQueue.shift();
ajaxM2cWs.success({{ result: JSON.parse(ajaxM2cWs.data).id }});
const badSendSock = createdSockets[createdSockets.length - 1];
badSendSock.onopen();
wsSendThrow = false;
const ajaxM2cHttp = ajaxQueue.shift();
const m2SendThrowFallback = badSendSock.closed && !!ajaxM2cHttp && JSON.parse(ajaxM2cHttp.data).method === "ss_config.sh";
ajaxM2cHttp.beforeSend();
ajaxM2cHttp.success({{ result: JSON.parse(ajaxM2cHttp.data).id }});
const pollM2c = ajaxQueue.shift();
pollM2c.success(receipt("http-"+JSON.parse(ajaxM2cHttp.data).id,"[reload-node] 已通过 Xray API 无重启热切换至节点 #3（hot，未重启代理与防火墙）。\\n------------------------ 【科学上网】 局部重载完毕 ------------------------\\nXU6J03M6"));
while (ajaxQueue.length) ajaxQueue.shift();
db_fss.fss_node_current = "2";

// === Scenario R3-M3 + R3-L2: flag="2" push_data_ws "fancyss" must NOT clobber submit_flag, and remove_conf_table must block deleting nodes while hotSwitchInFlight ===
push_data_ws("ss_config.sh", "reload_node", {{ fss_node_current: "3", fss_node_current_identity: "id-3" }});
const ajaxM3Main = ajaxQueue.shift();
ajaxM3Main.success({{ result: JSON.parse(ajaxM3Main.data).id }});
const sockM3Main = createdSockets[createdSockets.length - 1];
sockM3Main.onopen();
// Silent flag="2" write completes with "fancyss" while main switch is in flight
push_data_ws("ss_dummy.sh", "", {{ ss_adv_sub: "1" }}, "2");
const ajaxM3Silent = ajaxQueue.shift();
ajaxM3Silent.success({{ result: JSON.parse(ajaxM3Silent.data).id }});
const sockM3Silent = createdSockets[createdSockets.length - 1];
sockM3Silent.onopen();
sockM3Silent.onmessage({{ data: "fancyss" }});
const m3SubmitFlagIntact = submit_flag === "1" && hotSwitchInFlight === true;
// L2: deleting target node #3 or sibling node #1 while hotSwitchInFlight must be blocked!
alerts.length = 0;
enqueueDeleteCalls.length = 0;
const l2TargetDelRet = remove_conf_table({{ id: "td_node_3" }});
const l2OtherDelRet = remove_conf_table({{ id: "td_node_1" }});
const l2BlockedDuringSwitch = l2TargetDelRet === false && l2OtherDelRet === false && enqueueDeleteCalls.length === 0 && alerts.length === 2 && alerts[0].indexOf("正在切换至此节点") !== -1;
// Finish main switch cleanly
sockM3Main.onmessage({{ data: "[reload-node] 已通过 Xray API 无重启热切换至节点 #3（hot，未重启代理与防火墙）。" }});
sockM3Main.onmessage({{ data: "------------------------ 【科学上网】 局部重载完毕 ------------------------XU6J03M6" }});
while (ajaxQueue.length) ajaxQueue.shift();
db_fss.fss_node_current = "2";
wsAvailable = false;

// === Scenario 6: quick_switch_node same-node, Mode 7 block, 4.0 isolation, normal switch ===
saveCalls = 0;
const sameNodeRet = quick_switch_node("2");
const sameNodeToast = dom.fss_hot_switch_toast.innerHTML;
const saveCallsAfterSameNode = saveCalls;
db_ss.ss_basic_mode = "7";
quick_switch_node("3");
db_ss.ss_basic_mode = "2";
global.is_fss4_nav_enabled = () => true;
const beforeQuick = ajaxQueue.length;
const blockedIn4 = quick_switch_node("1") === false && ajaxQueue.length === beforeQuick;
delete global.is_fss4_nav_enabled;
quick_switch_node("1");
const quickAction = JSON.parse(ajaxQueue.shift().data).params[0];

process.stdout.write(JSON.stringify({{
    midWsState,
    afterS1,
    c1: {{ c1OkShown, c1CountdownVal, c1Refreshed }},
    afterS2,
    fallback: {{ fallbackTitle, fallbackModalOpen, fallbackNodeNotCommitted, fallbackCountdownVal, fallbackTriggeredRefresh }},
    m4: {{ m4OldClosedOnFallback, m4NoImmediatePoll, m4NewStillOpen }},
    h2m1m2: {{ h2PollStateCleared, h2NoRescheduleOnLateCallbacks, m1SubmitFlagProtected, m2BlockedWhileSubmitFlag, saveOnlyCountdown, shuntHotCountdown }},
    timeout: {{ timeoutModalOpen, timeoutLockCleared, timeoutTriggeredRefresh }},
    r2: {{ r2h1TransientKeptPolling, r2h1ConsecutiveAborted, r2h2S2TimerIntact, r2h2S2Committed }},
    r3: {{
        r3h2ExportTitlePreserved,
        r3h2NewSessionSurvivedStaleLegacy,
        r3h2NewCommitted,
        m2CtorFallbackDispatched,
        m2CtorCommitted,
        m2ConnectTimeoutFallback,
        m2LateOnopenIgnored,
        m2SendThrowFallback,
        m3SubmitFlagIntact,
        l2BlockedDuringSwitch
    }},
    quickSwitch: {{
        sameNodeRet,
        sameNodeHasInfo: sameNodeToast.indexOf("当前已在使用节点") !== -1,
        saveCallsAfterSameNode,
        shuntBlockedNodes,
        blockedIn4,
        quickAction
    }}
}}));
"""
        out = run_node_json(harness)

        # Scenario 1 + M3
        m1 = out["midWsState"]
        self.assertEqual(m1["showLoadingBarCount"], 0)
        self.assertIn("is-switching", m1["toastClass"])
        self.assertEqual(m1["toastDisplay"], "flex")
        self.assertNotIn("<img src=x", m1["toastHtml"])
        self.assertIn("&lt;img src=x", m1["toastHtml"])
        self.assertTrue(m1["hotSwitchInFlight"])
        self.assertFalse(m1["dupBlocked"])
        self.assertEqual(m1["layerConfirmCount"], 0)
        self.assertTrue(m1["heartbeatDeferred"])

        s1 = out["afterS1"]
        self.assertEqual(s1["currentNode"], "2")
        self.assertEqual(s1["currentId"], "id-2")
        self.assertEqual(s1["nodeIdx"], 2)
        self.assertTrue(s1["resetHidden"])
        self.assertEqual(s1["submitFlag"], "0")
        self.assertFalse(s1["hotSwitchInFlight"])
        self.assertEqual(s1["refreshPageCount"], 0)
        self.assertEqual(s1["frontStatusProbeCount"], 1)
        self.assertGreater(s1["scaledSuppressRemaining"], 0)
        self.assertLessEqual(s1["scaledSuppressRemaining"], 8000)
        self.assertTrue(s1["suppressProtectedDuringGrace"])
        self.assertEqual(s1["confirmWhileSuppressed"], 0)
        self.assertTrue(s1["suppressClearedEarly"])
        self.assertEqual(s1["confirmAfterEarlyClear"], 1)
        self.assertTrue(s1["toastStillVisibleOnHover"])
        self.assertTrue(s1["toastHiddenAfterLeave"])
        self.assertEqual(s1["afterPromoteReadOnly"]["modalVis"], "visible")
        self.assertEqual(s1["afterPromoteReadOnly"]["okBtnVal"], "手动关闭")
        self.assertTrue(s1["afterPromoteReadOnly"]["hasLog"])
        self.assertTrue(s1["modalClosedWithoutRefresh"])

        # C1 regression
        self.assertTrue(out["c1"]["c1OkShown"])
        self.assertEqual(out["c1"]["c1CountdownVal"], "自动关闭（5）")
        self.assertTrue(out["c1"]["c1Refreshed"])

        # Scenario 2 + L1
        s2 = out["afterS2"]
        self.assertTrue(s2["modalShownMidFlight"])
        self.assertEqual(s2["currentNode"], "3")
        self.assertTrue(s2["noExtraFrontProbeInFailover"])
        self.assertTrue(s2["l1ManualCloseKept"])
        self.assertTrue(s2["closedNoRefresh"])

        # Scenario 3 fallback
        fb = out["fallback"]
        self.assertIn("回退完整重启", fb["fallbackTitle"])
        self.assertTrue(fb["fallbackModalOpen"])
        self.assertTrue(fb["fallbackNodeNotCommitted"])
        self.assertEqual(fb["fallbackCountdownVal"], "自动关闭（5）")
        self.assertTrue(fb["fallbackTriggeredRefresh"])

        # M4 + H1
        self.assertTrue(out["m4"]["m4OldClosedOnFallback"])
        self.assertTrue(out["m4"]["m4NoImmediatePoll"])
        self.assertTrue(out["m4"]["m4NewStillOpen"])

        # H2 + M1 + M2 + save_only / start_shunt_hot countdowns
        h2 = out["h2m1m2"]
        self.assertTrue(h2["h2PollStateCleared"])
        self.assertTrue(h2["h2NoRescheduleOnLateCallbacks"])
        self.assertTrue(h2["m1SubmitFlagProtected"])
        self.assertTrue(h2["m2BlockedWhileSubmitFlag"])
        self.assertEqual(h2["saveOnlyCountdown"], "自动关闭（1）")
        self.assertEqual(h2["shuntHotCountdown"], "自动关闭（2）")

        # Timeout promotion
        self.assertTrue(out["timeout"]["timeoutModalOpen"])
        self.assertTrue(out["timeout"]["timeoutLockCleared"])
        self.assertTrue(out["timeout"]["timeoutTriggeredRefresh"])

        # R2-H1 & R2-H2 regressions
        self.assertTrue(out["r2"]["r2h1TransientKeptPolling"])
        self.assertTrue(out["r2"]["r2h1ConsecutiveAborted"])
        self.assertTrue(out["r2"]["r2h2S2TimerIntact"])
        self.assertTrue(out["r2"]["r2h2S2Committed"])

        # R3 regressions (H2, M2, M3, L2)
        r3 = out["r3"]
        self.assertTrue(r3["r3h2ExportTitlePreserved"])
        self.assertTrue(r3["r3h2NewSessionSurvivedStaleLegacy"])
        self.assertTrue(r3["r3h2NewCommitted"])
        self.assertTrue(r3["m2CtorFallbackDispatched"])
        self.assertTrue(r3["m2CtorCommitted"])
        self.assertTrue(r3["m2ConnectTimeoutFallback"])
        self.assertTrue(r3["m2LateOnopenIgnored"])
        self.assertTrue(r3["m2SendThrowFallback"])
        self.assertTrue(r3["m3SubmitFlagIntact"])
        self.assertTrue(r3["l2BlockedDuringSwitch"])

        # Quick switch
        qs = out["quickSwitch"]
        self.assertFalse(qs["sameNodeRet"])
        self.assertTrue(qs["sameNodeHasInfo"])
        self.assertEqual(qs["saveCallsAfterSameNode"], 0)
        self.assertEqual(qs["shuntBlockedNodes"], ["3"])
        self.assertTrue(qs["blockedIn4"])
        self.assertNotIn("handle_node_card_dblclick", self.asp_text)
        self.assertNotRegex(self.asp_text, r'ondblclick="[^"]*quick_switch_node')
        self.assertEqual(qs["quickAction"], "reload_node")

    def test_switch_recovery_and_concurrency(self) -> None:
        cases = {
            "stale before ACK": """
                const post = startHttp(false);
                runTimersByDelay(1500);
                ajaxQueue.shift().success(successLog);
                post.error({status:503});
                assert.equal(get_saved_current_node_id(), "1");
                assert.equal(dom.LoadingBar.style.visibility, "visible");
            """,
            "our log arrives before POST fails": """
                const post=startHttp(false);
                runTimersByDelay(1500);
                ajaxQueue.shift().success(receipt("http-"+JSON.parse(post.data).id,"early line\\nXU6J03M6"));
                post.error({status:503});
                assert.ok(dom.log_content3.value.includes("early line"));
                assert.equal(get_saved_current_node_id(),"1");
                assert.ok(activeFastActionSession.requiresRefresh);
            """,
            "another writer replaces current log": """
                const post=startHttp(true);
                ajaxQueue.shift().success("[node-request] http-"+JSON.parse(post.data).id+" begin\\nour line\\n");
                runTimersByDelay(100);
                ajaxQueue.shift().success(receipt("http-9999999999","foreign line\\n"+successLog));
                assert.ok(dom.log_content3.value.includes("our line"));
                assert.ok(!dom.log_content3.value.includes("foreign line"));
                assert.ok(activeFastActionSession.requiresRefresh);
            """,
            "same target wrong receipt after ACK": """
                const post = startHttp(true);
                ajaxQueue.shift().success(receipt("http-9999999999", successLog));
                assert.equal(get_saved_current_node_id(), "1");
                assert.equal(dom.LoadingBar.style.visibility, "visible");
            """,
            "missing receipt": """
                startHttp(true);
                ajaxQueue.shift().success(successLog);
                assert.equal(get_saved_current_node_id(), "1");
            """,
            "nonzero exit": """
                const post=startHttp(true);
                const log=receipt("http-"+JSON.parse(post.data).id,successLog);
                ajaxQueue.shift().success(log.replace(" end 0"," end 7"));
                assert.equal(get_saved_current_node_id(),"1");
                assert.ok(activeFastActionSession.requiresRefresh);
            """,
            "deadline stops hung request": """
                const post=startHttp(true);
                const read=ajaxQueue.shift();
                runTimersByDelay(120000);
                assert.ok(activeFastActionSession.requiresRefresh);
                assert.equal(dom.LoadingBar.style.visibility,"visible");
                read.success(receipt("http-"+JSON.parse(post.data).id,successLog));
                assert.equal(get_saved_current_node_id(),"1");
            """,
            "log error protects target": """
                startHttp(true);
                ajaxQueue.shift().success("switching...");
                runTimersByDelay(100);
                for (let i=0; i<41; i++) {
                    const req = ajaxQueue.shift();
                    assert.ok(req.timeout > 0);
                    req.error({status:503});
                    runTimersByDelay(500);
                }
                assert.equal(dom.LoadingBar.style.visibility, "visible");
                assert.ok(dom.log_content3.value.includes("switching..."));
                remove_conf_table({id:"td_node_2"});
                assert.deepEqual(enqueueDeleteCalls, []);
                for (let i=0; i<5; i++) runTimersByDelay(1000);
                assert.equal(refreshPageCount, 1);
            """,
            "timeout before socket": """
                push_data_ws("ss_config.sh","reload_node",target);
                const post=ajaxQueue.shift();
                assert.ok(post.timeout > 0);
                post.error({}, "timeout");
                assert.equal(dom.LoadingBar.style.visibility,"visible");
                assert.equal(ajaxQueue.length,0);
            """,
            "export before open": """
                const socket = startWs();
                for (const arg of [2,1,12]) download_route_file(arg);
                socket.onopen();
                assert.equal(socket.sent.length,1);
                assert.match(socket.sent[0], /^ss_config\\.sh reload_node( |$)/);
                assert.equal(ajaxQueue.length,0);
            """,
            "edited node uses full countdown": """
                push_data("ss_config.sh","reload_node",{...target,ssconf_basic_server_2:"edit.example"});
                const post=ajaxQueue.shift();
                post.beforeSend();
                post.success({result:JSON.parse(post.data).id});
                ajaxQueue.shift().success(successLog);
                assert.equal(dom.LoadingBar.style.visibility,"visible");
                for(let i=0;i<4;i++) runTimersByDelay(1000);
                assert.equal(refreshPageCount,0);
                runTimersByDelay(1000);
                assert.equal(refreshPageCount,1);
            """,
            "package after completion": """
                const post=startHttp(true);
                ajaxQueue.shift().success(receipt("http-"+JSON.parse(post.data).id,successLog));
                ajaxQueue.length=0;
                download_route_file(2);
                assert.equal(activeFastActionSession,null);
                assert.equal(JSON.parse(ajaxQueue.shift().data).method,"ss_conf.sh");
                runTimersByDelay(600);
                ajaxQueue.shift().success("done\\nXU6J03M6");
                for (let i=0; i<5; i++) runTimersByDelay(1000);
                assert.equal(refreshPageCount,1);
            """,
            "quick switch waits for pending table writes": """
                nodeOrderPending=true;
                quick_switch_node("2");
                nodeOrderPending=false;
                nodeEditPending=true;
                quick_switch_node("2");
                assert.equal(ajaxQueue.length,0);
            """,
            "schema 1 reorder during WS connection": """
                db_fss.fss_data_schema="1";
                db_ss.ssconf_basic_node="1";
                push_data_ws("ss_config.sh","reload_node",{ssconf_basic_node:"2"});
                const post=ajaxQueue.shift();
                post.success({result:JSON.parse(post.data).id});
                let restored=false;
                function refresh_html(){restored=true}
                save_new_order();
                assert.ok(restored);
                assert.equal(ajaxQueue.length,0);
                createdSockets[0].onopen();
                assert.equal(createdSockets[0].sent.length,1);
            """,
            "disconnect preserves both logs": """
                const socket = startWs();
                socket.onopen();
                socket.onmessage({data:"WS-only diagnostic"});
                socket.onclose();
                ajaxQueue.shift().success("HTTP: interrupted\\nXU6J03M6");
                assert.ok(dom.log_content3.value.includes("WS-only diagnostic"));
                assert.ok(dom.log_content3.value.includes("HTTP: interrupted"));
                assert.ok(dom.log_content3.value.includes("断开"));
            """,
            "selection during switch": """
                dom.ssconf_basic_node.value="2";
                const post=startHttp(true);
                select_node_card("3");
                ajaxQueue.shift().success(receipt("http-"+JSON.parse(post.data).id,successLog));
                assert.equal(get_saved_current_node_id(),"2");
                assert.equal(dom.ssconf_basic_node.value,"3");
                assert.notEqual(dom.reset_select.style.display,"none");
            """,
            "verify identity before acknowledging heartbeat": """
                db_ss.ss_failover_enable="1";
                const post=startHttp(true);
                ajaxQueue.shift().success(receipt("http-"+JSON.parse(post.data).id,successLog));
                // Even a 63s probe interval must not leave our heartbeat set.
                const read=ajaxQueue.shift();
                assert.equal(read.url,"/_api/fss_node");
                read.success({result:[target]});
                assert.equal(JSON.parse(ajaxQueue.shift().data).fields.ss_heart_beat,"0");
                apply_ss_status("ok@@ok@@1\\n",true,true);
                ajaxQueue.shift().success({result:[target]});
                ajaxQueue.shift();
                const until=localSwitchHeartbeatSuppressUntil;
                localSwitchHeartbeatSuppressUntil=Date.now()-1;
                apply_ss_status("ok@@ok@@1",true,true);
                assert.equal(ajaxQueue.length,0);
                assert.equal(layerConfirmCount,0);
                localSwitchHeartbeatSuppressUntil=until;
                apply_ss_status("new@@ok@@1",true,true);
                ajaxQueue.shift().success({result:[{...target,fss_node_current_identity:"changed"}]});
                assert.equal(layerConfirmCount,1);
                apply_ss_status("new@@ok@@1",true,true);
                assert.equal(layerConfirmCount,1);
            """,
            "Mode 7 linked fallback leaves new selection pending": """
                wsAvailable=false;
                db_ss.ss_basic_mode="7";
                var shuntFallbackNodeId=db_ss.ss_basic_shunt_default_node="1";
                quick_switch_node("2");
                const post=ajaxQueue.shift();
                const req=JSON.parse(post.data);
                assert.equal(req.fields.ss_basic_shunt_default_node,"2");
                assert.equal(req.fields.ss_basic_shunt_default_node_identity,"id-2");
                post.beforeSend();
                post.success({result:req.id});
                shuntFallbackNodeId=dom.ssconf_basic_node.value="4";
                ajaxQueue.shift().success(receipt("http-"+req.id,successLog));
                assert.equal(db_ss.ss_basic_shunt_default_node,"2");
                assert.equal(shuntFallbackNodeId,"4");
            """,
            "Mode 7 DIRECT is independent": """
                wsAvailable=false;
                db_ss.ss_basic_mode="7";
                db_ss.ss_basic_shunt_default_node="DIRECT";
                quick_switch_node("2");
                assert.deepEqual(JSON.parse(ajaxQueue.shift().data).fields,target);
            """,
            "stopped quick switch starts service": """
                wsAvailable=false;
                db_ss.ss_basic_status="0";
                quick_switch_node("2");
                const req=JSON.parse(ajaxQueue.shift().data);
                assert.deepEqual(req.params,["start"]);
                assert.deepEqual(req.fields,{...target,ss_basic_enable:"1"});
            """,
            "later failover": """
                dom.ss_basic_interval.value = "5";
                db_ss.ss_failover_enable = "1";
                const post = startHttp(true);
                ajaxQueue.shift().success(receipt("http-"+JSON.parse(post.data).id,successLog));
                assert.equal(get_saved_current_node_id(),"2");
                assert.ok(localSwitchHeartbeatSuppressUntil <= Date.now()+8000);
                localSwitchHeartbeatSuppressUntil -= 10000;
                apply_ss_status("ok@@ok@@1",true,true);
                assert.equal(layerConfirmCount,1);
            """,
            "quick switch isolates unsaved settings": """
                wsAvailable=false;
                db_fss.fss_data_schema="1";
                db_ss.ssconf_basic_node="1";
                dom.ss_basic_block_webrtc={checked:true};
                dom.ss_basic_mode={value:"2"};
                confs["2"].mode="1";
                quick_switch_node("2");
                const post=JSON.parse(ajaxQueue.shift().data);
                assert.deepEqual(post.params,["reload_node"]);
                assert.deepEqual(post.fields,{ssconf_basic_node:"2",fss_current_node_identity:"id-2"});
                assert.equal(dom.ss_basic_mode.value,"2");
                assert.ok(dom.ss_basic_block_webrtc.checked);
            """
        }
        for name, script in cases.items():
            with self.subTest(name=name):
                self.run_transport_case(script)

    def test_quick_switch_keeps_target_draft_and_saved_global_mode(self) -> None:
        panel = extract_top_level_functions(self.asp_text, [
            "ss_node_sel", "fill_main_panel_node", "ssconf_node2obj", "conf2obj",
        ])
        self.run_transport_case(panel + r"""
var NODE_FIELD_REWRITE_LIST = ["mode","server"];
var mainPanelNodeId = "";
function is_node_runtime_field(){return false}
function is_node_bool_field(){return false}
function verifyFields(){}
function get_node_dialer_raw_meta(){return {}}
function refresh_dialer_proxy_select(){}
function refresh_basic_method_width(){}
function refresh_basic_input_width(){}
function refresh_shunt_ui(){}
wsAvailable=false;
db_fss.fss_data_schema="1";
db_ss.ssconf_basic_node="1";
db_ss.ssconf_basic_mode_2="1";
db_ss.ssconf_basic_server_2="example.test";
dom.ss_basic_mode={value:"2",getAttribute:()=>"select"};
dom.ss_basic_server={value:"",getAttribute:()=>"text"};
dom.ssconf_basic_node.getAttribute=()=>"select";
select_node_card("2");
assert.equal(dom.ss_basic_mode.value,"2");
dom.ss_basic_server.value="draft.example";
quick_switch_node("2");
const post=ajaxQueue.shift();
const req=JSON.parse(post.data);
assert.deepEqual(req.fields,{ssconf_basic_node:"2",fss_current_node_identity:"id-2"});
post.beforeSend();
post.success({result:req.id});
ajaxQueue.shift().success(receipt("http-"+req.id,successLog));
assert.equal(dom.ss_basic_server.value,"draft.example");
assert.equal(db_ss.ssconf_basic_node,"2");
// Reopening the page fills the saved node without importing its old mode.
mainPanelNodeId="";
ss_node_sel();
assert.equal(dom.ss_basic_server.value,"example.test");
assert.equal(dom.ss_basic_mode.value,"2");
""")

    def run_transport_case(self, script: str) -> None:
        extras = extract_top_level_functions(self.asp_text, ["download_route_file", "select_node_card", "save_new_order"])
        run_node_json(self.transport_fixture() + extras + r"""
const assert = require("node:assert/strict");
const target = {fss_node_current:"2",fss_node_current_identity:"id-2"};
const successLog = "[reload-node] 已通过 Xray API 无重启热切换至节点 #2（hot，未重启代理与防火墙）。\n局部重载完毕\nXU6J03M6\n";
function get_route_file_meta(){return null}
function is_shunt_direct_target(id){return id==="DIRECT"}
function validate_shunt_branch_dialer(){return {ok:true}}
function startHttp(ack) {
    push_data("ss_config.sh","reload_node",target);
    const post=ajaxQueue.shift();
    post.beforeSend();
    if(ack) post.success({result:JSON.parse(post.data).id});
    return post;
}
function startWs(){
    push_data_ws("ss_config.sh","reload_node",target);
    const post=ajaxQueue.shift();
    post.success({result:JSON.parse(post.data).id});
    return createdSockets[0];
}
""" + script + "\nprocess.stdout.write('{}');")

    def test_consecutive_in_place_switches_schema2_non_mode7_and_mode7(self) -> None:
        asp_fns = extract_top_level_functions(
            self.asp_text,
            [
                "get_compare_store",
                "get_node_storage_schema",
                "get_saved_current_node_id",
                "should_save_main_panel_node",
                "sync_shunt_current_node_selection",
                "sync_shunt_fallback_with_current_node",
                "fss4_apply_fallback_fields_for_save",
                "save",
                "extract_switch_target_node_id",
                "is_pure_node_switch_request",
                "is_saved_service_running",
                "get_local_switch_heartbeat_suppress_ms",
                "commit_in_place_node_switch",
            ],
        )
        menu_fns = extract_top_level_functions(self.menu_text, ["compfilter"])
        router_start = self.asp_text.index("var PARTIAL_RELOAD_KEY_SCOPES = {")
        router_end = self.asp_text.index("var realtimeLogStartTimer = null;", router_start)
        router_code = self.asp_text[router_start:router_end]

        harness = f"""
function runSequence(mode) {{
    const fields = {{}};
    for (const id of [
        "ss_basic_enable", "ss_basic_mode", "ssconf_basic_node",
        "ss_basic_shunt_hot_reload", "ss_basic_xray_node_hot_switch",
        "ss_basic_exclude", "ss_basic_include", "ss_failover_s4_3",
        "ss_dnsmasq", "ss_wan_white_ip", "ss_wan_white_domain",
        "ss_wan_black_ip", "ss_wan_black_domain", "ss_online_links", "ss_basic_custom",
        "ss_basic_proxy_ipv6", "ss_basic_proxy_ipv6_outbound", "ss_basic_proxy_ipv6_node", "ss_basic_proxy_ipv6_priority",
        "ss_basic_block_webrtc", "ss_basic_block_webrtc_action", "ss_basic_block_webrtc_node",
        "ss_basic_block_webrtc_ports", "ss_basic_block_webrtc_ipv6", "ss_basic_status_mode",
        "reset_select"
    ]) {{
        fields[id] = {{ value: "", checked: false, style: {{ display: "" }} }};
    }}
    fields.ss_basic_enable.checked = true;
    fields.ss_basic_mode.value = mode;
    fields.ssconf_basic_node.value = "1";
    fields.ss_basic_status_mode.value = "serve";
    fields.ss_basic_proxy_ipv6_outbound.value = "follow";
    fields.ss_basic_proxy_ipv6_priority.value = "override";
    fields.ss_basic_block_webrtc_action.value = "reject";
    fields.ss_basic_block_webrtc_ports.value = "common";
    fields.ss_basic_block_webrtc_ipv6.checked = true;
    fields.ss_basic_shunt_hot_reload.checked = (mode === "7");
    fields.ss_basic_xray_node_hot_switch.checked = (mode !== "7");

    global.E = id => fields[id] || null;
    global.$ = {{ extend: Object.assign, inArray: (item, arr) => arr.indexOf(item) }};
    global.Base64 = {{ encode: s => s, decode: s => s }};
    global.base64_encode_utf8 = s => Buffer.from(String(s), "utf8").toString("base64");
    global.db_ss = {{
        ss_basic_enable: "1",
        ss_basic_status: "1",
        ss_basic_mode: mode,
        ss_basic_shunt_hot_reload: mode === "7" ? "1" : "0",
        ss_basic_xray_node_hot_switch: mode !== "7" ? "1" : "0",
        ss_basic_status_mode: "serve",
        ss_basic_proxy_ipv6: "0",
        ss_basic_proxy_ipv6_outbound: "follow",
        ss_basic_proxy_ipv6_priority: "override",
        ss_basic_block_webrtc: "0",
        ss_basic_block_webrtc_action: "reject",
        ss_basic_block_webrtc_ports: "common",
        ss_basic_block_webrtc_ipv6: "1",
        ss_basic_shunt_rules: "W10=",
        ss_basic_shunt_rule_ts: "100"
    }};
    if (mode === "7") {{
        global.db_ss.ss_basic_shunt_default_node = "1";
        global.db_ss.ss_basic_shunt_default_node_identity = "id-1";
    }}
    global.db_fss = {{ fss_data_schema: "2", fss_node_current: "1", fss_node_current_identity: "id-1" }};
    global.dbus = {{}};
    global.ss_nodes = ["1", "2", "3"];
    global.node_idx = 1;
    global.mainPanelNodeId = "";
    global.shuntFallbackNodeId = mode === "7" ? "1" : "";
    global.shuntRulesState = [];
    global.shuntCustomPresetsState = [];
    global.SHUNT_CUSTOM_PRESETS_FIELD_MAX = 8192;
    global.pattern = /\\s/g;
    global.submit_flag = "0";
    global.hotSwitchInFlight = false;
    global.localSwitchHeartbeatSuppressUntil = 0;

    global.resolve_node_id = id => String(id || "");
    global.resolve_node_id_with_identity = id => String(id || "");
    global.get_node_type = () => "4";
    global.get_node_identity = id => id ? ("id-" + id) : "";
    global.get_node_persistent_mode = () => "2";
    global.current_mode_is_shunt = () => mode === "7";
    global.is_shunt_supported_node = () => true;
    global.is_shunt_direct_target = v => v === "DIRECT";
    global.get_shunt_default_node_id = () => shuntFallbackNodeId;
    global.get_shunt_runtime_node_id = () => fields.ssconf_basic_node.value;
    global.acl_current_node_supports_udp = () => true;
    global.collect_smartdns_dns_groups_for_save = () => true;
    global.check_shunt_rule_limits = () => true;
    global.encode_shunt_custom_presets_payload = () => "";
    global.should_touch_shunt_rule_ts = next => mode === "7" && next.ss_basic_shunt_default_node !== db_ss.ss_basic_shunt_default_node;
    global.strip_legacy_node_fields = d => {{ for (const k of Object.keys(d)) if (/^ssconf_basic_mode_\\d+$/.test(k)) delete d[k]; }};
    global.build_schema2_upsert_fields = () => ({{}});
    global.is_ws_available = () => false;
    global.ss_node_sel = () => {{}};
    global.select_default_node = () => {{}};

    const steps = [];
    global.push_data = (script, arg, obj, flag) => {{
        if (flag === "2") return;
        const pure = is_pure_node_switch_request(script, arg, obj, flag);
        steps.push({{ arg, pure, keys: Object.keys(obj).sort() }});
        if (pure) {{
            commit_in_place_node_switch({{ targetNodeId: extract_switch_target_node_id(obj), obj }});
        }}
        submit_flag = "0";
    }};

    for (const target of ["2", "3", "1"]) {{
        fields.ssconf_basic_node.value = target;
        save();
    }}
    return {{
        steps,
        finalNode: db_fss.fss_node_current,
        finalShuntDefault: db_ss.ss_basic_shunt_default_node,
        finalNodeIdx: node_idx
    }};
}}

{router_code}
{menu_fns}
{asp_fns}

process.stdout.write(JSON.stringify({{
    mode2: runSequence("2"),
    mode7: runSequence("7")
}}));
"""
        out = run_node_json(harness)
        for mode_key in ("mode2", "mode7"):
            seq = out[mode_key]
            self.assertEqual(len(seq["steps"]), 3)
            for step in seq["steps"]:
                self.assertEqual(step["arg"], "reload_node", f"{mode_key}: {step}")
                self.assertTrue(step["pure"], f"{mode_key}: {step}")
            self.assertEqual(seq["finalNode"], "1")
            self.assertEqual(seq["finalNodeIdx"], 1)
        self.assertEqual(out["mode7"]["finalShuntDefault"], "1")

    def test_card_and_table_running_vs_pending_vs_switching_state_sync(self) -> None:
        js_code = extract_top_level_functions(
            self.asp_text,
            ["is_saved_service_running", "sync_node_table_current_state", "sync_node_card_current_state"],
        )
        harness = f"""
function makeEl() {{
    return {{
        classes: new Set(),
        textVal: "",
        attrs: {{}},
        children: {{}},
        addClass(s) {{ s.split(/\\s+/).filter(Boolean).forEach(c => this.classes.add(c)); return this; }},
        removeClass(s) {{ s.split(/\\s+/).filter(Boolean).forEach(c => this.classes.delete(c)); return this; }},
        text(v) {{ this.textVal = v; return this; }},
        attr(k, v) {{ this.attrs[k] = v; return this; }},
        find(sel) {{ return this.children[sel] || makeEl(); }},
        length: 1
    }};
}}

function makeGroup(items) {{
    return {{
        length: items.length,
        addClass(s) {{ items.forEach(i => i.addClass(s)); return this; }},
        removeClass(s) {{ items.forEach(i => i.removeClass(s)); return this; }},
        text(v) {{ items.forEach(i => i.text(v)); return this; }},
        attr(k, v) {{ items.forEach(i => i.attr(k, v)); return this; }},
        find(sel) {{ return makeGroup(items.map(i => i.find(sel))); }}
    }};
}}

const cards = {{ "1": makeEl(), "2": makeEl(), "3": makeEl() }};
const rows = {{ "1": makeEl(), "2": makeEl(), "3": makeEl() }};
for (const id of ["1", "2", "3"]) {{
    cards[id].children[".node-card-type"] = makeEl();
    cards[id].children[".node-card-state-badge"] = makeEl();
    cards[id].children[".node-card-switch"] = makeEl();
    rows[id].children[".node-table-state-tag"] = makeEl();
    rows[id].children[".node-table-quick-btn"] = makeEl();
}}

let preferCards = true;
const dom = {{
    ss_basic_enable: {{ checked: true }},
    ssconf_basic_node: {{ value: "2" }}
}};
var db_ss = {{ ss_basic_enable: "1", ss_basic_status: "1" }};
var activeFastActionSession = null;
function E(id) {{ return dom[id] || null; }}
function get_saved_current_node_id() {{ return "1"; }}
function resolve_node_id(v) {{ return String(v || ""); }}
function get_node_view_prefers_cards() {{ return preferCards; }}

global.$ = function(sel) {{
    if (sel === ".node-card") return makeGroup(Object.values(cards));
    if (sel === ".node-card-type") return makeGroup(Object.values(cards).map(c => c.children[".node-card-type"]));
    if (sel === ".node-card-state-badge") return makeGroup(Object.values(cards).map(c => c.children[".node-card-state-badge"]));
    if (sel === ".node-card-switch") return makeGroup(Object.values(cards).map(c => c.children[".node-card-switch"]));
    if (sel.startsWith("#node_")) return cards[sel.slice(6)] || {{ length: 0 }};
    if (sel === "#ss_node_list_table") return {{ length: 1 }};
    if (sel === "#ss_node_list_table tr") return makeGroup(Object.values(rows));
    if (sel === "#ss_node_list_table .node-table-state-tag") return makeGroup(Object.values(rows).map(r => r.children[".node-table-state-tag"]));
    if (sel === "#ss_node_list_table .node-table-quick-btn") return makeGroup(Object.values(rows).map(r => r.children[".node-table-quick-btn"]));
    if (sel.startsWith("#ss_node_list_table #node_")) return rows[sel.slice("#ss_node_list_table #node_".length)] || {{ length: 0 }};
    return {{ length: 0 }};
}};

{js_code}

preferCards = true;
sync_node_card_current_state();
const cardPending = {{
    c1: {{ cls: [...cards["1"].classes], badge: cards["1"].children[".node-card-state-badge"].textVal, swTitle: cards["1"].children[".node-card-switch"].attrs.title }},
    c2: {{ cls: [...cards["2"].classes], badge: cards["2"].children[".node-card-state-badge"].textVal, swTitle: cards["2"].children[".node-card-switch"].attrs.title }}
}};

sync_node_card_current_state("3");
const cardSwitching = {{
    c3: {{ cls: [...cards["3"].classes], badge: cards["3"].children[".node-card-state-badge"].textVal }}
}};

preferCards = false;
sync_node_card_current_state();
const tablePending = {{
    r1: {{ cls: [...rows["1"].classes], tag: rows["1"].children[".node-table-state-tag"].textVal }},
    r2: {{ cls: [...rows["2"].classes], tag: rows["2"].children[".node-table-state-tag"].textVal }}
}};

sync_node_card_current_state("3");
const tableSwitching = {{
    r3: {{ cls: [...rows["3"].classes], tag: rows["3"].children[".node-table-state-tag"].textVal }}
}};

db_ss.ss_basic_status = "0";
preferCards = true;
sync_node_card_current_state();
preferCards = false;
sync_node_card_current_state();
const stopped = [cards["1"].children[".node-card-state-badge"].textVal, rows["1"].children[".node-table-state-tag"].textVal];
process.stdout.write(JSON.stringify({{ cardPending, cardSwitching, tablePending, tableSwitching, stopped }}));
"""
        out = run_node_json(harness)
        self.assertIn("is-current", out["cardPending"]["c1"]["cls"])
        self.assertEqual(out["cardPending"]["c1"]["badge"], "运行中")
        self.assertEqual(out["cardPending"]["c1"]["swTitle"], "当前运行节点")
        self.assertIn("is-selected", out["cardPending"]["c2"]["cls"])
        self.assertEqual(out["cardPending"]["c2"]["badge"], "待应用")
        self.assertEqual(out["cardPending"]["c2"]["swTitle"], "一键快速切换至此节点")
        self.assertIn("is-switching", out["cardSwitching"]["c3"]["cls"])
        self.assertEqual(out["cardSwitching"]["c3"]["badge"], "切换中...")

        self.assertIn("is-table-current", out["tablePending"]["r1"]["cls"])
        self.assertEqual(out["tablePending"]["r1"]["tag"], "运行中")
        self.assertIn("is-table-pending", out["tablePending"]["r2"]["cls"])
        self.assertEqual(out["tablePending"]["r2"]["tag"], "待应用")
        self.assertIn("is-table-switching", out["tableSwitching"]["r3"]["cls"])
        self.assertEqual(out["tableSwitching"]["r3"]["tag"], "切换中...")
        self.assertNotIn("运行中", out["stopped"])


if __name__ == "__main__":
    unittest.main()

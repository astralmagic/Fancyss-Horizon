"""Unit and fault-injection tests for Issue #140 (P0 fast manual node switching)."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_partial_reload import (
    ASP_PATH,
    ROOT,
    SSCONFIG_PATH,
    SS_CONFIG_PATH,
    WEBSOCKET_PATH,
    eval_js_router,
    extract_shell_function,
)

BASE_SCRIPT = ROOT / "fancyss/scripts/ss_base.sh"


def functions(path: Path, *names: str) -> str:
    return "\n\n".join(extract_shell_function(path, name) for name in names)


def run_sh(script: str, shell: str = "bash", env: dict | None = None) -> subprocess.CompletedProcess:
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(
        [shell, "-c", script],
        capture_output=True,
        text=True,
        timeout=20,
        env=full_env,
    )


class FrontendFastNodeSwitchRouterTests(unittest.TestCase):
    def test_schema2_pure_node_switch_routes_to_reload_node(self):
        res = eval_js_router({
            "fss_node_current": "12",
            "fss_node_current_identity": "v1:abc123",
        })
        self.assertEqual(res["action"], "reload_node")
        self.assertFalse(res["shuntHot"])

    def test_schema1_pure_node_switch_with_optional_node_mode_routes_to_reload_node(self):
        res = eval_js_router({
            "ssconf_basic_node": "8",
            "ssconf_basic_mode_8": "2",
        })
        self.assertEqual(res["action"], "reload_node")

    def test_mode7_main_node_switch_with_synced_default_node_routes_to_reload_node(self):
        for hot_checked in (True, False):
            with self.subTest(hot_checked=hot_checked):
                res = eval_js_router(
                    {
                        "fss_node_current": "19",
                        "fss_node_current_identity": "v1:n19",
                        "ss_basic_shunt_default_node": "19",
                        "ss_basic_shunt_default_node_identity": "v1:n19",
                        "ss_basic_shunt_rule_ts": "1766666666000",
                    },
                    dom={
                        "ss_basic_mode": {"value": "7"},
                        "ss_basic_shunt_hot_reload": {"checked": hot_checked, "value": "1" if hot_checked else "0"},
                    },
                    db_ss={"ss_basic_mode": "7"},
                )
                self.assertEqual(res["action"], "reload_node")

    def test_mode7_main_node_switch_with_direct_fallback_or_rule_edit_forces_full_restart(self):
        res_direct = eval_js_router(
            {
                "fss_node_current": "19",
                "ss_basic_shunt_default_node": "DIRECT",
                "ss_basic_shunt_rule_ts": "1766666666000",
            },
            dom={"ss_basic_mode": {"value": "7"}},
            db_ss={"ss_basic_mode": "7"},
        )
        self.assertEqual(res_direct["action"], "start")

        res_combo_rules = eval_js_router(
            {
                "fss_node_current": "19",
                "ss_basic_shunt_default_node": "19",
                "ss_basic_shunt_rules": "W10=",
                "ss_basic_shunt_rule_ts": "1766666666000",
            },
            dom={"ss_basic_mode": {"value": "7"}},
            db_ss={"ss_basic_mode": "7"},
        )
        self.assertEqual(res_combo_rules["action"], "start")

    def test_mode7_shunt_default_only_edit_preserves_start_shunt_hot_behavior(self):
        res_hot = eval_js_router(
            {"ss_basic_shunt_default_node": "22", "ss_basic_shunt_rule_ts": "123456"},
            dom={"ss_basic_mode": {"value": "7"}, "ss_basic_shunt_hot_reload": {"checked": True}},
            db_ss={"ss_basic_mode": "7"},
        )
        self.assertEqual(res_hot["action"], "start_shunt_hot")
        self.assertTrue(res_hot["shuntHot"])

        res_off = eval_js_router(
            {"ss_basic_shunt_default_node": "22", "ss_basic_shunt_rule_ts": "123456"},
            dom={"ss_basic_mode": {"value": "7"}, "ss_basic_shunt_hot_reload": {"checked": False}},
            db_ss={"ss_basic_mode": "7"},
        )
        self.assertEqual(res_off["action"], "start")

    def test_node_switch_with_mode_change_or_full_key_forces_full_restart(self):
        res_mode_change = eval_js_router(
            {"fss_node_current": "5", "ss_basic_mode": "1"},
            dom={"ss_basic_mode": {"value": "1"}},
            db_ss={"ss_basic_mode": "2"},
        )
        self.assertEqual(res_mode_change["action"], "start")

        res_ipv6 = eval_js_router({
            "fss_node_current": "5",
            "ss_basic_proxy_ipv6": "1",
        })
        self.assertEqual(res_ipv6["action"], "start")

    def test_node_switch_combines_cleanly_with_partial_scopes(self):
        res = eval_js_router({
            "fss_node_current": "5",
            "ss_basic_tablet": "1",
            "ss_basic_rule_update": "1",
            "ss_failover_enable": "1",
            "ss_acl_default_mode": "0",
        })
        self.assertEqual(res["action"], "reload_node-iptables-cron-status")

    def test_reload_node_actions_pass_websocket_allowlist_regex(self):
        ws_text = WEBSOCKET_PATH.read_text(encoding="utf-8")
        m = re.search(r"grep -Eq '(\^\(\\\. \)\?ss_\[a-z0-9_\]\+\\\.sh[^']+)'", ws_text)
        self.assertIsNotNone(m)
        pattern = re.compile(m.group(1))
        for action in (
            "reload_node",
            "reload_node-cron",
            "reload_node-iptables-cron-status",
        ):
            self.assertRegex(f"ss_config.sh {action}", pattern)

    def test_save_preserves_target_node_persisted_mode_on_pure_node_switch(self):
        node = shutil.which("node")
        if not node:
            raise unittest.SkipTest("node is not installed")
        js = f"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const page = fs.readFileSync({json.dumps(str(ASP_PATH))}, 'utf8');
const menu = fs.readFileSync({json.dumps(str(ROOT / "fancyss/res/ss-menu.js"))}, 'utf8');
const fields = {{}};
const ids = [
    'ss_basic_enable', 'ss_basic_mode', 'ssconf_basic_node', 'ss_basic_name',
    'ss_basic_server', 'ss_basic_port', 'ss_basic_method', 'ss_basic_password',
    'ss_basic_ss_obfs', 'ss_basic_ss_obfs_host', 'ss_basic_shunt_hot_reload',
    'ss_basic_block_webrtc_action', 'ss_failover_s4_3', 'ss_dnsmasq',
    'ss_wan_white_ip', 'ss_wan_white_domain', 'ss_wan_black_ip', 'ss_wan_black_domain',
    'ss_online_links', 'ss_basic_custom', 'ss_basic_exclude', 'ss_basic_include',
    'ss_basic_dialer_proxy'
];
for (const id of ids) {{
    fields[id] = {{ value: '', checked: false, getAttribute: () => null }};
}}
fields.ss_basic_enable.checked = true;
fields.ss_basic_enable.value = '1';
fields.ss_basic_mode.value = '2';
fields.ssconf_basic_node.value = '2';
fields.ss_basic_server.value = 'hk2.example.com';
fields.ss_basic_port.value = '443';
fields.ss_basic_method.value = 'aes-128-gcm';
fields.ss_basic_password.value = 'secret';
fields.ss_basic_ss_obfs.value = '0';
fields.ss_basic_ss_obfs_host.value = '';
fields.ss_basic_block_webrtc_action.value = 'reject';

const db_ss = {{
    ss_basic_enable: '1',
    ss_basic_status: '1',
    ss_basic_mode: '2',
    ssconf_basic_node: '1',
    ss_basic_block_webrtc_action: 'reject',
    ss_basic_shunt_hot_reload: '0',
    ss_basic_shunt_rules: 'W10=',
    ssconf_basic_mode_2: '1',
    ssconf_basic_server_2: 'hk2.example.com',
    ssconf_basic_port_2: '443',
    ssconf_basic_method_2: 'aes-128-gcm',
    ssconf_basic_password_2: 'c2VjcmV0'
}};
const confs = {{
    '1': {{ type: '0', mode: '2', name: 'n1' }},
    '2': {{ type: '0', mode: '1', name: 'n2', server: 'hk2.example.com', port: '443', method: 'aes-128-gcm', password: 'secret' }}
}};

let dispatchedAction = null;
let submittedPayload = null;
const ctx = vm.createContext({{
    alert: (m) => {{ throw new Error('unexpected alert: ' + m); }},
    E: (id) => fields[id] || null,
    $: {{ extend: Object.assign }},
    db_ss,
    db_fss: {{ fss_data_schema: '1' }},
    confs,
    mainPanelNodeId: '2',
    Base64: {{ encode: (s) => Buffer.from(String(s)).toString('base64') }},
    pattern: /\\s/g,
    resolve_node_id: (id) => String(id || ''),
    get_saved_current_node_id: () => '1',
    get_node_type: (id) => confs[id] ? confs[id].type : '',
    get_node_identity: (id) => id ? ('v1:' + id) : '',
    get_node_storage_schema: () => 1,
    should_save_main_panel_node: () => true,
    set_ss_status_waiting: () => {{}},
    collect_smartdns_dns_groups_for_save: () => true,
    check_shunt_rule_limits: () => true,
    validate_static_ip_cidr_textarea: () => ({{ ok: true }}),
    should_touch_shunt_rule_ts: () => false,
    acl_current_node_supports_udp: () => true,
    base64_encode_utf8: (s) => Buffer.from(String(s)).toString('base64'),
    encode_shunt_custom_presets_payload: () => '',
    SHUNT_CUSTOM_PRESETS_FIELD_MAX: 8192,
    get_shunt_default_node_id: () => '',
    is_ws_available: () => false,
    push_data: (script, arg, obj) => {{ dispatchedAction = arg; submittedPayload = obj; }},
    get_compare_store: () => db_ss,
    shuntRulesState: [],
    shuntCustomPresetsState: [],
}});

const routerStart = page.indexOf('var PARTIAL_RELOAD_KEY_SCOPES = {{');
const routerEnd = page.indexOf('var realtimeLogStartTimer = null;', routerStart);
vm.runInContext(page.slice(routerStart, routerEnd), ctx);

const wanted = ['get_node_persistent_mode', 'fss4_node_preference_for_save', 'fss4_apply_fallback_fields_for_save', 'compfilter', 'save'];
for (const src of [page, menu]) {{
    for (const m of src.matchAll(/^function (\\w+)\\([^\\n]*\\)\\s*\\{{[^]*?^\\}}/gm)) {{
        if (wanted.includes(m[1])) vm.runInContext(m[0], ctx);
    }}
}}

ctx.save();
assert.equal(dispatchedAction, 'reload_node', 'pure switch to node with different historical mode must route to reload_node');
assert.equal(submittedPayload.ssconf_basic_node, '2');
assert.equal(submittedPayload.fss_current_node_identity, 'v1:2');
assert.ok(!('ssconf_basic_mode_2' in submittedPayload), 'must not emit spurious ssconf_basic_mode_2 change');
"""
        proc = subprocess.run([node, "-e", js], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)


class BackendFastNodeSwitchTests(unittest.TestCase):
    def test_ss_config_dispatches_node_scope_and_falls_back_on_failure(self):
        fn = extract_shell_function(SS_CONFIG_PATH, "reload_fancyss_scopes")
        for rc, expect_fallback in ((0, False), (1, True)):
            with self.subTest(rc=rc):
                with tempfile.TemporaryDirectory() as tmp:
                    log_file = Path(tmp) / "dispatch.log"
                    script = f"""
echo_date() {{ printf 'LOG:%s\\n' "$*" >> '{log_file}'; }}
start_fancyss() {{ printf 'CALL:start_fancyss\\n' >> '{log_file}'; }}
sh() {{
    printf 'SH:%s\\n' "$*" >> '{log_file}'
    return {rc}
}}
{fn}
reload_fancyss_scopes "reload_node-cron"
"""
                    proc = run_sh(script, shell="sh")
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    lines = log_file.read_text(encoding="utf-8").splitlines()
                    self.assertIn("SH:/koolshare/ss/ssconfig.sh reload_scopes node-cron", lines)
                    self.assertEqual("CALL:start_fancyss" in lines, expect_fallback)

    def test_firewall_profile_normalizes_xray_family_and_keeps_legacy_compat(self):
        fn = functions(
            SSCONFIG_PATH,
            "firewall_profile",
            "firewall_profile_matches",
            "ipv6_rule_policy_requires_restart",
        )
        with tempfile.TemporaryDirectory() as tmp:
            fw_file = Path(tmp) / "fw_profile"
            script = f"""
set -e
FIREWALL_PROFILE='{fw_file}'
XRAY_RUNTIME_CONF='{tmp}/xray.json'
pidof() {{ return 1; }}
iptables() {{ [ "$2" = nat ]; }}
ss_basic_mode=2
mangle=1

# 1. VLESS -> Trojan -> Hy2 -> SS(plain) all normalize to 2:xray:1 and match each other
ss_basic_type=4
ss_basic_ss_obfs=""
[ "$(firewall_profile)" = "2:xray:1" ]
firewall_profile > "$FIREWALL_PROFILE"

for next_type in 5 8 3 0; do
    ss_basic_type="$next_type"
    ss_basic_ss_obfs=""
    [ "$(firewall_profile)" = "2:xray:1" ]
    firewall_profile_matches
done

# 2. Legacy saved numeric Xray profile (e.g., 2:4:1) still matches normalized xray
echo "2:4:1" > "$FIREWALL_PROFILE"
ss_basic_type=5
firewall_profile_matches

# 3. SS TLS obfs must NOT match plain xray
ss_basic_type=0
ss_basic_ss_obfs="tls"
[ "$(firewall_profile)" = "2:xray_obfs:1" ]
! firewall_profile_matches

# 4. Non-Xray protocols (SSR=1, Naive=6, TUIC=7, AnyTLS=9) must NOT match xray
ss_basic_ss_obfs=""
for non_xray in 1 6 7 9; do
    ss_basic_type="$non_xray"
    ! firewall_profile_matches
done
"""
            proc = run_sh(fn + "\n" + script, shell="sh")
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_runtime_node_profile_detects_airport_dns_and_udp_relay_changes(self):
        fn = functions(
            SSCONFIG_PATH,
            "runtime_node_profile",
            "write_runtime_node_profile",
            "runtime_node_profile_matches",
        )
        with tempfile.TemporaryDirectory() as tmp:
            prof = Path(tmp) / "node.profile"
            script = f"""
set -e
RUNTIME_NODE_PROFILE='{prof}'
ss_basic_dns_plan=1
AIRPORT_DNS_CURRENT_MATCHED=0
AIRPORT_DNS_AIRPORT_IDENTITY=""
AIRPORT_DNS_PREFERRED_PLAN=""
UDP_OK=1
UDP_DNS_OK=1
proxy_core_supports_udp() {{ [ "$UDP_OK" = "1" ]; }}
proxy_core_supports_udp_dns_relay() {{ [ "$UDP_DNS_OK" = "1" ]; }}

# Missing snapshot must fail closed
! runtime_node_profile_matches

write_runtime_node_profile
runtime_node_profile_matches

# Airport special DNS match change must fail match
AIRPORT_DNS_CURRENT_MATCHED=1
AIRPORT_DNS_AIRPORT_IDENTITY="airport_a"
AIRPORT_DNS_PREFERRED_PLAN="smartdns"
! runtime_node_profile_matches

# Reset to matching baseline, then change UDP DNS relay capability (e.g. Xray -> AnyTLS)
AIRPORT_DNS_CURRENT_MATCHED=0
AIRPORT_DNS_AIRPORT_IDENTITY=""
AIRPORT_DNS_PREFERRED_PLAN=""
runtime_node_profile_matches
UDP_DNS_OK=0
! runtime_node_profile_matches
"""
            proc = run_sh(fn + "\n" + script, shell="sh")
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_reload_node_only_mode7_hot_and_dns_flag_and_fallback_to_light(self):
        fn = functions(ROOT / "fancyss/scripts/ss_node_common.sh", "fss_shunt_sync_applied_rule_ts") + "\n" + functions(
            SSCONFIG_PATH,
            "reload_node_only",
            "reload_scopes",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hot_script = root / "hot.sh"
            events = root / "events.log"
            dns_flag = root / "need_dns_reload"

            hot_script.write_text(
                f"""#!/bin/sh
echo "HOT:$*" >> '{events}'
[ "${{HOT_TOUCH_DNS_FLAG:-0}}" = "1" ] && echo "new_domain" > '{dns_flag}'
exit "${{HOT_RC:-0}}"
""",
                encoding="utf-8",
            )
            hot_script.chmod(0o755)

            applied_ts = root / "applied_rule_ts"
            applied_ts.write_text("100\n", encoding="utf-8")

            base = f"""
FSS_SHUNT_HOT_SCRIPT='{hot_script}'
HOT_NEED_DNS_RELOAD_FILE='{dns_flag}'
HOT_APPLIED_RULE_TS_FILE='{applied_ts}'
FSS_IPV6_RUNTIME_STATE_FILE='{root}/ipv6.state'
ss_basic_status=1
ss_basic_mode=7
ss_basic_shunt_hot_reload=1
ss_basic_shunt_default_node=24
ss_basic_shunt_rule_ts=200
ssconf_basic_node=24
echo_date() {{ :; }}
iptables() {{ [ "$2" = nat ]; }}
fss_base_load_current_node_env() {{ return 0; }}
refresh_runtime_context() {{ :; }}
init_protocol_config_paths() {{ :; }}
validate_chain_proxy_preflight() {{ return 0; }}
preflight_ipv6_runtime_state() {{ return 0; }}
firewall_profile_matches() {{ return 0; }}
runtime_node_profile_matches() {{ return 0; }}
ipv6_rule_policy_requires_restart() {{ return 1; }}
reload_dns_process() {{ echo "DNS_RELOAD" >> '{events}'; return "${{DNS_RC:-0}}"; }}
reload_proxy_only() {{ echo "LIGHT_PROXY" >> '{events}'; return "${{LIGHT_RC:-0}}"; }}
write_numbers() {{ echo "WRITE_NUMBERS" >> '{events}'; }}
fss_record_node_name_snapshot() {{ echo "NAME_SNAP" >> '{events}'; }}
dbus() {{ echo "DBUS:$*" >> '{events}'; }}
{fn}
"""
            # Case 1: Mode 7 hot switch succeeds without touching proxy restart or DNS, and syncs applied_rule_ts
            events.write_text("")
            res1 = run_sh(base + '\nreload_scopes "node"\n')
            self.assertEqual(res1.returncode, 0, res1.stderr)
            ev1 = events.read_text().splitlines()
            self.assertIn("HOT:stage_default_node 24", ev1)
            self.assertNotIn("LIGHT_PROXY", ev1)
            self.assertNotIn("DNS_RELOAD", ev1)
            self.assertIn("DBUS:set ss_heart_beat=1", ev1)
            self.assertEqual(applied_ts.read_text().strip(), "200")

            # Case 2: Mode 7 hot switch sets need_dns_reload -> runs in-process reload_dns_process and clears flag
            events.write_text("")
            res2 = run_sh(base + '\nHOT_TOUCH_DNS_FLAG=1 reload_scopes "node"\n')
            self.assertEqual(res2.returncode, 0, res2.stderr)
            ev2 = events.read_text().splitlines()
            self.assertIn("HOT:stage_default_node 24", ev2)
            self.assertIn("DNS_RELOAD", ev2)
            self.assertNotIn("LIGHT_PROXY", ev2)
            self.assertFalse(dns_flag.exists())

            # Case 3: Mode 7 hot switch fails -> smoothly degrades to Tier 2 light (reload_proxy_only)
            events.write_text("")
            res3 = run_sh(base + '\nHOT_RC=1 reload_scopes "node"\n')
            self.assertEqual(res3.returncode, 0, res3.stderr)
            ev3 = events.read_text().splitlines()
            self.assertIn("HOT:stage_default_node 24", ev3)
            self.assertIn("LIGHT_PROXY", ev3)

            # Case 4: Mode 7 with DIRECT fallback MUST NOT call stage_default_node (preserve DIRECT via Tier 2 light)
            events.write_text("")
            res_direct = run_sh(base + '\nss_basic_shunt_default_node=DIRECT\nreload_scopes "node"\n')
            self.assertEqual(res_direct.returncode, 0, res_direct.stderr)
            ev_direct = events.read_text().splitlines()
            self.assertNotIn("HOT:stage_default_node 24", ev_direct)
            self.assertIn("LIGHT_PROXY", ev_direct)

            # Case 5: Active FSS_FC_GUARD blocks reload_node_only before touching anything
            events.write_text("")
            res4 = run_sh(base + '\niptables() { return 0; }\nreload_scopes "node"\n')
            self.assertNotEqual(res4.returncode, 0)
            self.assertEqual(events.read_text().strip(), "")

    def test_reload_proxy_only_injects_chain_bypass_ips_and_reloads_dns_for_unlisted_domain(self):
        fn = (
            functions(BASE_SCRIPT, "close_in_five")
            + "\n\n"
            + functions(
                SSCONFIG_PATH,
                "init_protocol_config_paths",
                "fss_domain_in_node_direct_runtime",
                "reload_proxy_only",
                "add_current_server_ip_to_ignlist",
                "clear_current_node_server_ip",
                "record_current_node_server_ip",
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xray_conf = root / "xray.json"
            xray_conf.write_text('{"old": true}\n')
            node_domains = root / "ss_node_domains.txt"
            node_domains.write_text("existing.example.com\n")
            events = root / "events.log"
            patched_fn = fn.replace("/tmp/fss_reload_proxy_prev_xray.json", str(root / "prev_xray.json")).replace(
                "/koolshare/ss/xray.json", str(xray_conf)
            )
            script = f"""
ss_basic_status=1
ss_basic_mode=2
ss_basic_type=5
ss_basic_ss_obfs=""
ss_basic_server="brandnew.example.com"
ss_basic_shunt_hot_reload=0
FSS_NODE_DIRECT_RUNTIME_FILE='{node_domains}'
echo_date() {{ :; }}
unset_lock() {{ :; }}
iptables() {{ return 0; }}
fss_base_load_current_node_env() {{ return 0; }}
firewall_profile_matches() {{ return 0; }}
runtime_node_profile_matches() {{ return 0; }}
validate_chain_proxy_preflight() {{ return 0; }}
refresh_runtime_context() {{ :; }}
normalize_ss2022_password() {{ echo "normalize_ss2022_password" >> '{events}'; }}
resolv_server_ip() {{
    clear_current_node_server_ip
    record_current_node_server_ip "198.51.100.10"
}}
is_domain() {{ return 0; }}
ipset() {{ echo "ipset:$*" >> '{events}'; }}
creat_trojan_json() {{
    echo '{{"protocol":"trojan","hop":"203.0.113.55"}}' > '{xray_conf}'
    return 0
}}
record_chain_bypass_addrs_from_config() {{
    FSS_CHAIN_EXTRA_BYPASS_IPS="203.0.113.55"
}}
add_wan_bypass_ips_to_ignlist() {{
    echo "chain_bypass:${{FSS_CHAIN_EXTRA_BYPASS_IPS}}" >> '{events}'
}}
kill_proxy_only() {{ echo "kill_proxy_only" >> '{events}'; }}
start_trojan() {{ echo "start_trojan" >> '{events}'; return 0; }}
reload_dns_process() {{ echo "reload_dns_process" >> '{events}'; return "${{DNS_FAIL_RC:-0}}"; }}
get_proxy_server_ip() {{ :; }}
write_numbers() {{ :; }}
check_frn_public_ip() {{ echo "BLOCKING_FRN_CHECK_FORBIDDEN" >> '{events}'; }}
{patched_fn}
reload_proxy_only
"""
            res = run_sh(script)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            ev = events.read_text().splitlines()
            self.assertIn("normalize_ss2022_password", ev)
            self.assertIn("ipset:-! add ignlist 198.51.100.10", ev)
            self.assertIn("chain_bypass:203.0.113.55", ev)
            # Both unlisted-domain DNS reload and chain bypass MUST happen before kill_proxy_only
            self.assertLess(ev.index("reload_dns_process"), ev.index("kill_proxy_only"))
            self.assertLess(ev.index("chain_bypass:203.0.113.55"), ev.index("kill_proxy_only"))
            self.assertIn("start_trojan", ev)
            self.assertNotIn("BLOCKING_FRN_CHECK_FORBIDDEN", ev)
            self.assertIn("brandnew.example.com", node_domains.read_text().splitlines())

            # Fault injection: if pre-kill reload_dns_process fails, old proxy is NOT killed and xray.json is restored
            events.write_text("")
            xray_conf.write_text('{"old": true}\n')
            node_domains.write_text("existing.example.com\n")
            res_dns_fail = run_sh(script, env={"DNS_FAIL_RC": "1"})
            self.assertNotEqual(res_dns_fail.returncode, 0)
            self.assertNotIn("kill_proxy_only", events.read_text())
            self.assertEqual(xray_conf.read_text(), '{"old": true}\n')

    def test_reload_proxy_only_aborts_before_kill_on_profile_or_chain_failure(self):
        fn = functions(SSCONFIG_PATH, "reload_proxy_only")
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.log"
            for fail_check in ("profile", "chain"):
                with self.subTest(fail_check=fail_check):
                    events.write_text("")
                    script = f"""
ss_basic_status=1
ss_basic_mode=2
ss_basic_type=4
echo_date() {{ :; }}
iptables() {{ return 0; }}
fss_base_load_current_node_env() {{ return 0; }}
firewall_profile_matches() {{ return 0; }}
runtime_node_profile_matches() {{ [ "{fail_check}" != "profile" ]; }}
validate_chain_proxy_preflight() {{ [ "{fail_check}" != "chain" ]; }}
kill_proxy_only() {{ echo "KILL_FORBIDDEN" >> '{events}'; }}
{fn}
reload_proxy_only
"""
                    res = run_sh(script)
                    self.assertNotEqual(res.returncode, 0)
                    self.assertNotIn("KILL_FORBIDDEN", events.read_text())

    def test_apply_ss_fp_reuse_xray_covers_trojan_and_hy2(self):
        fn = functions(SSCONFIG_PATH, "start_trojan", "start_hy2")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            events = root / "events.log"
            conf = root / "xray.json"
            conf.write_text('{"tag":"test"}\n')
            for fn_name, var_name in (("start_trojan", "TROJAN_CONFIG_FILE"), ("start_hy2", "HY2_CONFIG_FILE")):
                with self.subTest(fn_name=fn_name):
                    events.write_text("")
                    script = f"""
LINUX_VER=41
ss_basic_trojan_tfo=0
ss_basic_hy2_tfo=0
ss_basic_fp_reuse_xray=1
{var_name}='{conf}'
echo_date() {{ :; }}
fss_xray_gomemlimit() {{ echo "128MiB"; }}
run_bg() {{ echo "RUN:$*" >> '{events}'; }}
detect_running_status3() {{ return 0; }}
pidof() {{ echo "4321"; }}
fss_fp_clear_xray() {{ echo "CLEAR_XRAY" >> '{events}'; }}
fss_fp_xray_input_sig() {{ echo "sig_in"; }}
fss_fp_file_sig() {{ echo "sig_file"; }}
fss_fp_proc_identity() {{ echo "proc_$1"; }}
fss_fp_publish() {{ echo "PUB:$1=$2" >> '{events}'; }}
{fn}
cd() {{ :; }}
{fn_name}
"""
                    res = run_sh(script)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    ev = events.read_text().splitlines()
                    self.assertIn("CLEAR_XRAY", ev)
                    self.assertIn("PUB:xray=sig_in", ev)
                    self.assertIn("PUB:xray_json=sig_file", ev)
                    self.assertIn("PUB:xray_proc_id=proc_4321", ev)


if __name__ == "__main__":
    unittest.main()

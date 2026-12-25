// Page-level tests for Module_shadowsocks.asp integration with fss4-roles.js (Issue #81 rework).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const page = fs.readFileSync(path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp'), 'utf8');
const menu = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'ss-menu.js'), 'utf8');
const rolesJsCode = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-roles.js'), 'utf8');

// 1. Script tag and packaging wiring checks.
assert.ok(page.charCodeAt(0) === 0xfeff, 'ASP UTF-8 BOM preserved');
const scriptTag = '<script language="JavaScript" type="text/javascript" src="/res/fss4-roles.js"></script>';
assert.ok(page.includes(scriptTag), 'ASP loads /res/fss4-roles.js');
assert.ok(page.indexOf(scriptTag) < page.indexOf('function save()'), 'roles module script tag loads before main page script');
const buildSh = fs.readFileSync(path.join(ROOT, 'build.sh'), 'utf8');
assert.ok(buildSh.includes('ss_fss4_common.sh|ss_fss4_snapshot.sh|ss_fss4_refs.sh|ss_fss4_roles.sh'), 'build.sh retains role read-only scripts');
assert.ok(buildSh.includes('fss4-nav.js|fss4-roles.js'), 'build.sh retains fss4-nav.js and fss4-roles.js');

// Clean browser-like VM load of fss4-roles.js without CommonJS module/require or Fss4Change present.
const browserBox = {atob: s => atob(s), btoa: s => btoa(s), TextDecoder, TextEncoder, Uint8Array};
vm.runInNewContext(rolesJsCode, browserBox, {filename: 'fss4-roles.js'});
assert.ok(browserBox.Fss4Roles && typeof browserBox.Fss4Roles.projectRoles === 'function');
const standaloneSess = browserBox.Fss4Roles.createRoleSession({
    model: browserBox.Fss4Roles.projectRoles({kv: {fss_data_schema: '1', ss_basic_mode: '7', ss_basic_dns_plan: '1'}}),
    kv: {fss_data_schema: '1', ss_basic_mode: '7', ss_basic_dns_plan: '1'},
});
assert.equal(standaloneSess.getDraftState().activePlanMode, '7');
const standaloneDnsReq = JSON.parse(JSON.stringify(standaloneSess.buildDnsSavePreviewRequest({after: '2'})));
assert.deepEqual(standaloneDnsReq.data.changes, [{field: 'ss_basic_dns_plan', before: '1', after: '2'}]);

function b64(obj) { return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64'); }
function extractFns(source, names) {
    const out = [];
    for (const m of source.matchAll(/^function (\w+)\([^\n]*\)\s*\{[^]*?^\}/gm)) {
        if (names.includes(m[1])) out.push(m[0]);
    }
    return out.join('\n');
}

const PAGE_FNS = [
    'prune_schema2_node_payload', 'set_node_table_field_value',
    'is_shunt_direct_target', 'is_shunt_follow_target', 'is_shunt_reject_target', 'count_active_shunt_rules',
    'normalize_shunt_rule', 'get_saved_shunt_default_node_id', 'get_shunt_default_node_id', 'update_shunt_default_target', 'delete_shunt_rule',
    'fss4_node_preference_for_save', 'fss4_apply_fallback_fields_for_save', 'fss4_html_escape_safe', 'fss4_detect_pkg_edition',
    'fss4_role_preview_store', 'fss4_page_kv_snapshot', 'fss4_role_binding_label', 'fss4_role_front_label', 'fss4_role_format_target_with_alias',
    'fss4_render_role_preview_html', 'fss4_paint_role_preview_panel', 'fss4_role_preview_entry_html',
    'fss4_open_role_preview', 'fss4_open_migration_preview', 'fss4_later_role_preview', 'fss4_download_legacy_compat',
    'fss4_cancel_role_preview', 'fss4_role_txn_scope_enabled', 'fss4_confirm_role_preview',
    'save', 'ss_node_sel', 'ssconf_node2obj', 'fill_main_panel_node', 'compfilter', 'should_touch_shunt_rule_ts',
    'get_node_persistent_mode', 'get_node_storage_schema', 'get_compare_store', 'build_schema2_node_payload', 'should_save_main_panel_node',
].filter(n => n !== 'compfilter');
const MENU_FNS = ['compfilter'];

function jqueryLikeExtend() {
    let deep = false, idx = 0;
    const args = Array.from(arguments);
    if (typeof args[0] === 'boolean') { deep = args[0]; idx = 1; }
    const target = args[idx++] || {};
    for (; idx < args.length; idx++) {
        const src = args[idx];
        if (!src) continue;
        for (const k of Object.keys(src)) {
            if (deep && src[k] && typeof src[k] === 'object') {
                target[k] = Array.isArray(src[k]) ? src[k].slice() : jqueryLikeExtend(true, target[k] || {}, src[k]);
            } else target[k] = src[k];
        }
    }
    return target;
}

function makePageHarness(schema) {
    const identities = {'2': 'uA', '8': 'u8', '41': 'u41'};
    const nodeTypes = {'2': '0', '8': '4', '41': '8'};
    const nodeModes = {'2': '3', '8': '5', '41': '1'};
    const baseDocs = {
        '2': {type: '0', name: 'SS-A', _identity: 'uA', _id: '2', mode: '3', ss_obfs: '0', server: 'a.invalid', port: '443'},
        '8': {type: '4', name: 'X-B', _identity: 'u8', _id: '8', mode: '5', server: 'b.invalid', port: '443'},
        '41': {type: '8', name: 'H-C', _identity: 'u41', _id: '41', mode: '1', hy2_server: 'c.invalid', hy2_port: '443'},
    };
    const rules = [
        {id: 'video', enabled: 1, target_node_id: '2', target_node_identity: 'uA', dialer_node_id: '', ipv6_mode: 'node', ipv6_node_id: '41', ipv6_node_identity: 'u41', remark: 'keep'},
        {id: 'paused', enabled: 0, target_node_id: '8', target_node_identity: 'u8', ipv6_mode: 'inherit'},
    ];
    const store = {
        ss_basic_mode: '7', ss_basic_shunt_ingress_mode: '2', ss_basic_shunt_rule_ts: '12345',
        ss_basic_shunt_rules: Buffer.from(JSON.stringify(rules)).toString('base64'),
        ss_basic_shunt_default_node: '8', ss_basic_shunt_default_node_identity: 'u8',
        ss_basic_shunt_default_dialer_node: 'NONE', ss_basic_shunt_default_dialer_node_identity: '',
        ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_node: '41',
        ss_basic_dns_plan: '1', ss_basic_enable: '1',
        ssconf_basic_node: '2', ss_failover_s4_3: '8',
        fss_node_current_identity: 'uA', fss_current_node_identity: '',
    };
    const dbFss = {fss_data_schema: String(schema), fss_node_order: '2,8,41', fss_node_2: b64(baseDocs['2']), fss_node_8: b64(baseDocs['8']), fss_node_41: b64(baseDocs['41'])};
    if (schema === 2) {
        store.fss_node_current = '2';
        store.fss_node_failover_backup = '8';
        delete store.ssconf_basic_node;
        delete store.ss_failover_s4_3;
    } else {
        for (const id of Object.keys(baseDocs)) {
            for (const k of Object.keys(baseDocs[id])) {
                if (k === '_id') continue;
                store[`ssconf_basic_${k}_${id}`] = baseDocs[id][k];
            }
            store[`ssconf_basic__identity_${id}`] = identities[id];
        }
    }

    const fields = {};
    const fieldIds = [
        'ss_basic_mode', 'ssconf_basic_node', 'ss_basic_name', 'ss_basic_password', 'ss_basic_port',
        'ss_basic_server', 'ss_basic_method', 'ss_basic_ss_obfs', 'ss_basic_ss_obfs_host',
        'ss_basic_xray_json', 'ss_basic_v2ray_json', 'ss_basic_tuic_json', 'ss_basic_naive_pass', 'ss_basic_anytls_pass',
        'ss_failover_s4_3', 'ss_dnsmasq', 'ss_wan_white_ip', 'ss_wan_white_domain', 'ss_wan_black_ip', 'ss_wan_black_domain',
        'ss_online_links', 'ss_basic_custom', 'ss_basic_enable', 'ss_basic_exclude', 'ss_basic_include',
        'ss_basic_proxy_ipv6_node', 'ss_basic_block_webrtc_node', 'ss_basic_block_webrtc_action',
        'ss_basic_block_webrtc_ports', 'ss_basic_shunt_ingress_mode', 'ss_basic_proxy_ipv6',
    ];
    for (const id of fieldIds) fields[id] = {value: id === 'ss_basic_enable' ? '1' : '', checked: id === 'ss_basic_enable', getAttribute: () => null, appendChild() {}};
    fields.ss_basic_mode.value = '7';
    fields.ssconf_basic_node.value = '2';
    fields.ss_failover_s4_3.value = '8';
    fields.ss_basic_name.value = 'SS-A';
    const previewBox = {innerHTML: '', style: {display: 'none'}};

    let pushCount = 0, pushWsCount = 0, ajaxPostCount = 0, lastSubmitted = null;
    const $ = function(sel) {
        if (typeof sel === 'string' && sel.startsWith('#')) {
            const id = sel.slice(1);
            return {0: fields[id], length: fields[id] ? 1 : 0, find: () => ({remove() {}, end() {} }), on() {}, val: () => fields[id] && fields[id].value, html() {}, off() {}, data() {}};
        }
        return {html() {}, on() {}, off() {}};
    };
    $.extend = jqueryLikeExtend;
    $.trim = s => String(s || '').trim();
    $.inArray = (item, arr) => arr.indexOf(item);
    $.ajax = opts => {
        if (opts && String(opts.type || 'GET').toUpperCase() === 'POST') {
            ajaxPostCount++;
            throw new Error('unexpected POST during read-only/preview/save harness');
        }
        return {done() {}};
    };

    const confs = {};
    for (const id of Object.keys(baseDocs)) {
        confs[id] = schema === 2 ? JSON.parse(JSON.stringify(baseDocs[id])) : Object.assign({}, baseDocs[id], {_identity: identities[id]});
    }
    const sandbox = {
        window: null, globalThis: null, Fss4Roles: browserBox.Fss4Roles,
        db_ss: store, db_fss: dbFss, confs, fss_nodes_raw: {}, ss_nodes: ['2', '8', '41'],
        mainPanelNodeId: '2', node_form_defaults: {}, shuntFallbackNodeId: '8',
        shuntFallbackDialerId: 'NONE', shuntFallbackDialerIdentity: '',
        shuntRulesState: rules.map(r => Object.assign({}, r)), shuntCustomPresetsState: [], SHUNT_CUSTOM_PRESETS_FIELD_MAX: 65536,
        SHUNT_DIRECT_TARGET: 'DIRECT', SHUNT_FOLLOW_TARGET: 'FOLLOW', SHUNT_REJECT_TARGET: 'REJECT', SHUNT_DIALER_NONE: 'NONE',
        PKG_TYPE: 'full',
        normalize_hy2_port_spec: v => String(v || '443'),
        show_shunt_rule_restart_notice: () => {},
        render_shunt_rule_list: () => {},
        E: id => { if (id === 'fss4_role_preview_box') return previewBox; if (!fields[id] && (id.startsWith('ss_basic_') || id.startsWith('ss_node_table_'))) fields[id] = {value: '', checked: false, getAttribute: () => null, appendChild() {}}; return fields[id] || null; },
        document: {getElementById: id => (id === 'fss4_role_preview_box' ? previewBox : null), createElement: () => ({style: {}})},
        $, alert: () => {}, pattern: /\s/g,
        push_data: (script, arg, data) => { pushCount++; lastSubmitted = data; },
        push_data_ws: (script, arg, data) => { pushWsCount++; lastSubmitted = data; },
        is_ws_available: () => false,
        base64_encode_utf8: objStr => Buffer.from(String(objStr), 'utf8').toString('base64'),
        base64_decode_utf8: s => Buffer.from(String(s), 'base64').toString('utf8'),
        Base64: {encode: s => Buffer.from(String(s), 'utf8').toString('base64'), decode: s => Buffer.from(String(s), 'base64').toString('utf8')},
        get_node_identity: id => identities[String(id)] || '',
        get_saved_current_node_id: () => (schema === 2 ? store.fss_node_current : store.ssconf_basic_node) || '2',
        get_current_node_id: () => '2',
        resolve_node_id: id => (identities[String(id)] ? String(id) : ''),
        get_node_type: id => nodeTypes[String(id)] || '',
        is_shunt_supported_node: id => !!nodeTypes[String(id)],
        is_shunt_direct_target: v => String(v || '').toUpperCase() === 'DIRECT',
        is_shunt_reject_target: v => String(v || '').toUpperCase() === 'REJECT',
        get_shunt_default_node_id: () => (ctx.shuntFallbackNodeId || '2'),
        get_shunt_runtime_node_id: () => (ctx.shuntFallbackNodeId && ctx.shuntFallbackNodeId !== 'DIRECT' ? ctx.shuntFallbackNodeId : '2'),
        current_mode_is_shunt: () => String(fields.ss_basic_mode.value || store.ss_basic_mode) === '7',
        should_save_main_panel_node: () => false,
        should_touch_shunt_rule_ts: null,
        compfilter: null,
        validate_shunt_branch_dialer: () => ({ok: true, reason: ''}),
        normalize_shunt_rule: r => r,
        check_shunt_rule_limits: () => true,
        encode_shunt_custom_presets_payload: () => '',
        collect_smartdns_dns_groups_for_save: () => true,
        set_ss_status_waiting() {},
        is_node_runtime_field: () => false,
        is_node_bool_field: () => false,
        get_node_empty_default: () => null,
        get_node_empty_default_map: () => ({}),
        normalize_node_empty_default: (_, f, v) => v,
        sanitize_node_payload_value: (_, v) => v,
        get_schema2_allowed_field_map: () => ({mode: true, type: true}),
        NODE_BOOL_FIELDS: [],
        normalize_schema2_node_timestamp: (_, t) => t,
        get_fss_raw_node: id => confs[String(id)] || null,
        get_schema2_touch_timestamp: () => '1700000000000',
        schema2_payload_has_material_changes: () => true,
        schema2_payload_changes_direct_domains: () => false,
        get_schema2_compare_field_value: (_, k) => '',
        NODE_FIELD_REWRITE_LIST: ['type', 'name', 'mode', 'server', 'port', 'method'],
        NODE_BOOL_FIELDS_REWRITE: [],
        build_schema2_upsert_fields: (bag, nodeId) => {
            // Mirrors ASP build_schema2_node_payload's ssconf_basic_<field>_<nodeId> application contract.
            const doc = JSON.parse(JSON.stringify(confs[String(nodeId)] || {type: nodeTypes[nodeId]}));
            const suffix = '_' + nodeId;
            for (const key of Object.keys(bag)) {
                if (key.indexOf('ssconf_basic_') === 0 && key.slice(-suffix.length) === suffix) {
                    const field = key.slice('ssconf_basic_'.length, -suffix.length);
                    if (bag[key] === '') delete doc[field]; else doc[field] = bag[key];
                }
            }
            return {['fss_node_' + nodeId]: b64(doc)};
        },
        strip_legacy_node_fields: bag => {
            for (const k of Object.keys(bag)) if (k.startsWith('ssconf_basic_')) delete bag[k];
            return bag;
        },
        get_dbus_data: null,
    };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    for (const name of ['sync_pkg_runtime_meta', 'normalize_latency_val', 'normalize_smartdns_mode_value', 'init_smartdns_dns_ui',
        'generate_node_info', 'sync_shunt_state_from_dbus', 'refresh_html', 'is_latency_feature_enabled', 'init_subscription_manager_entry',
        'refresh_shunt_ui', 'check_reference_notice', 'toggle_func', 'setTimeout', 'version_show', 'message_show', 'need_auto_migrate_nodes',
        'refresh_basic_method_width', 'refresh_basic_input_width', 'sync_shunt_fallback_with_current_node', 'set_ss_status_waiting',
        'acl_current_node_supports_udp', 'showhide', 'sync_ipv6_proxy_ui', 'refresh_webrtc_node_options', 'verifyFields',
        'refresh_options', 'validate_acl_row_source', 'is_valid_acl_mac_str', 'is_valid_acl_ipv4_host', 'is_valid_acl_ipv4_source',
        'handle_acl_ip_input', 'handle_acl_match_change', 'update_acl_input_source_title', 'setClientIP', 'set_acl_input_mac',
        'get_acl_source_title', 'get_acl_source_meta', 'acl_ipv6_proxy_enabled', 'is_acl_cidr_ip', 'addTr', 'delTr',
        'getACLConfigs', 'refresh_acl_table', 'get_acl_udp_value', 'get_acl_quic_value', 'is_acl_game_mode',
        'is_valid_static_ipv4_addr', 'is_valid_static_ipv6_addr', 'is_valid_static_ip_cidr', 'validate_static_ip_cidr_textarea',
        'is_node_runtime_field', 'is_node_bool_field', 'sync_shunt_current_node_selection']) {
        if (typeof ctx[name] !== 'function') ctx[name] = () => {};
    }
    ctx.conf2obj = obj => { for (const k of Object.keys(obj || {})) if (fields[k] && typeof obj[k] !== 'object') fields[k].value = String(obj[k] == null ? '' : obj[k]); };
    ctx.get_node_dialer_raw_meta = () => ({dialer: '', identity: '', name: '', unresolved: false});
    ctx.refresh_dialer_proxy_select = () => {};
    ctx.validate_chain_dialer_selection = () => ({ok: true, reason: ''});
    ctx.is_node_type_chain_supported = () => true;
    ctx.is_node_id_chain_supported = () => true;
    ctx.apply_dialer_proxy_to_node_bag = () => {};
    ctx.refresh_ipv6_node_options = () => {};
    ctx.show_shunt_node_block_layer = () => {};
    ctx.get_acl_checkbox_save_value = id => (ctx.E(id) && ctx.E(id).checked ? '1' : '0');
    ctx.validate_static_ip_cidr_textarea = () => ({ok: true});
    ctx.validate_acl_row_source = (v) => ({ok: true, ip: v || '', mac: '', match: ''});
    ctx.get_acl_port_save_value = id => (ctx.E(id) ? ctx.E(id).value : '');
    ctx.should_show_xray_flow = () => false;
    ctx.resolve_config_submit_action = () => 'start';

    ctx.sync_shunt_current_node_selection = id => (id ? String(id) : '');
    // Load constants referenced by extracted functions.
    vm.runInContext('var NODE_BOOL_FIELDS = []; var NODE_RUNTIME_FIELDS = []; var NODE_FIELD_REWRITE_LIST = ["type", "name", "mode", "server", "port"];', ctx);
    const code = extractFns(page, PAGE_FNS) + '\n' + extractFns(menu, MENU_FNS) + '\n' +
        extractFns(page, ['build_schema2_node_payload', 'get_node_persistent_mode']);
    vm.runInContext(code, ctx);
    ctx.confs = confs;
    ctx.db_ss = store;
    ctx.db_fss = dbFss;
    // Minimal get_dbus_data simulation: load store values into fields without touching storage.
    ctx.loadFormFromStore = () => {
        fields.ss_basic_mode.value = store.ss_basic_mode;
        fields.ssconf_basic_node.value = schema === 2 ? store.fss_node_current : store.ssconf_basic_node;
        fields.ss_failover_s4_3.value = schema === 2 ? store.fss_node_failover_backup : store.ss_failover_s4_3;
        fields.ss_basic_name.value = confs[fields.ssconf_basic_node.value].name || '';
    };
    ctx.loadFormFromStore();

    return {
        ctx, store, dbFss, confs, fields, previewBox,
        stats: () => ({pushCount, pushWsCount, ajaxPostCount}),
        lastSubmitted: () => lastSubmitted,
        resetSubmitted: () => { lastSubmitted = null; },
        applySubmittedToStore: () => {
            if (!lastSubmitted) return;
            for (const [k, v] of Object.entries(lastSubmitted)) {
                if (/^fss_node_\d+$/.test(k)) {
                    if (v === '') delete dbFss[k]; else dbFss[k] = v;
                } else {
                    if (v === '') delete store[k]; else store[k] = v;
                }
            }
            ctx.db_ss = store;
            ctx.db_fss = dbFss;
            if (schema === 1 && lastSubmitted.ssconf_basic_node) store.ssconf_basic_node = lastSubmitted.ssconf_basic_node;
            if (schema === 2 && lastSubmitted.fss_node_current) store.fss_node_current = lastSubmitted.fss_node_current;
        },
        kvFromStore: () => {
            const kv = {};
            for (const [k, v] of Object.entries(store)) kv[k] = String(v);
            for (const [k, v] of Object.entries(dbFss)) kv[k] = String(v);
            return kv;
        },
    };
}

// 2. Read-only page entry: open / later / cancel zero writes and zero network POST/push.
for (const schema of [1, 2]) {
    const h = makePageHarness(schema);
    const beforeStore = JSON.stringify(h.store);
    const beforeDbFss = JSON.stringify(h.dbFss);

    const opened = h.ctx.fss4_open_role_preview();
    assert.equal(opened.ok, true);
    assert.equal(opened.writes, 0);
    assert.equal(opened.preview.businessPayload, null);
    assert.equal(opened.preview.semanticConfirmed, false);
    assert.ok(h.previewBox.innerHTML.includes('系统代理') && h.previewBox.innerHTML.includes('未命中出口'));
    assert.equal(h.previewBox.style.display, 'block');
    // Panel HTML must not contain sensitive/raw URLs or password fields.
    assert.ok(!h.previewBox.innerHTML.includes('a.invalid') && !h.previewBox.innerHTML.includes('b.invalid'));

    const later = h.ctx.fss4_later_role_preview();
    assert.equal(later.ok, true);
    assert.equal(later.state, 'later');
    assert.equal(later.writes, 0);
    assert.ok(h.previewBox.innerHTML.includes('未写入任何配置'));

    const cancelled = h.ctx.fss4_cancel_role_preview();
    assert.equal(cancelled.ok, true);
    assert.equal(cancelled.state, 'cancelled');
    assert.equal(cancelled.writes, 0);
    assert.equal(h.previewBox.style.display, 'none');

    // Alias entry also read-only.
    assert.equal(h.ctx.fss4_open_migration_preview().writes, 0);

    assert.equal(JSON.stringify(h.store), beforeStore, 'db_ss mutated by open/later/cancel');
    assert.equal(JSON.stringify(h.dbFss), beforeDbFss, 'db_fss mutated by open/later/cancel');
    assert.deepEqual(h.stats(), {pushCount: 0, pushWsCount: 0, ajaxPostCount: 0}, 'network/push invoked during read-only entry');

    // 3. Confirm on page waits for #82 scope and never fakes success or writes.
    const conf = h.ctx.fss4_confirm_role_preview();
    assert.equal(conf.ok, false);
    assert.equal(conf.confirmed, false);
    assert.equal(conf.persisted, false);
    assert.equal(conf.code, 'SCOPE_DENIED');
    assert.equal(conf.writes, 0);
    assert.ok(h.previewBox.innerHTML.includes('确认未执行'));
    assert.ok(h.previewBox.innerHTML.includes('#82'));

    // Flag or caller submit hook alone never opens roles.plan (#82 PR1 keeps role scope closed, never invokes hook).
    h.ctx.window.FSS4_ROLE_TXN_SCOPE_ENABLED = true;
    assert.equal(h.ctx.fss4_role_txn_scope_enabled(), false);
    assert.equal(h.ctx.fss4_confirm_role_preview().code, 'SCOPE_DENIED');
    let roleSubmitCalls = 0;
    h.ctx.window.FSS4_ROLE_TXN_SUBMIT = () => { roleSubmitCalls++; return {state: 'loaded', savedRevision: 99, loadedRevision: 99}; };
    h.ctx.window.FSS4_ROLE_TXN_SCOPE_ENABLED = true;
    const forcedConf = h.ctx.fss4_confirm_role_preview();
    assert.equal(forcedConf.code, 'SCOPE_DENIED');
    assert.equal(forcedConf.confirmed, false);
    assert.equal(roleSubmitCalls, 0, 'closed role scope must never call caller submit hook');
    assert.ok(String(forcedConf.message || '').includes('#82'));
    delete h.ctx.window.FSS4_ROLE_TXN_SCOPE_ENABLED;
    delete h.ctx.window.FSS4_ROLE_TXN_SUBMIT;

    assert.equal(JSON.stringify(h.store), beforeStore, 'confirm boundary mutated db_ss');
    assert.deepEqual(h.stats(), {pushCount: 0, pushWsCount: 0, ajaxPostCount: 0}, 'confirm boundary pushed/POSTed');
}

// 4. Page save regression: mode 7 exit preserves fallback, browsing B does not hijack fallback,
// global 7 never overwrites node preference, schema 1 identity mirror synced, roundtrips twice.
for (const schema of [1, 2]) {
    const h = makePageHarness(schema);
    // Browse node 41 while in mode 7 via real ss_node_sel() -> fallback draft must stay 8.
    h.fields.ssconf_basic_node.value = '41';
    h.ctx.ss_node_sel();
    assert.equal(h.ctx.shuntFallbackNodeId, '8', `browsing 41 changed fallback in schema ${schema}`);

    // Switch system/main selector to 8 and save in mode 7.
    h.fields.ssconf_basic_node.value = '8';
    h.ctx.shuntFallbackNodeId = '8';
    h.ctx.mainPanelNodeId = '8';
    h.resetSubmitted();
    assert.equal(h.ctx.save(), undefined);
    assert.ok(h.lastSubmitted(), 'save submitted');
    h.applySubmittedToStore();
    assert.equal(h.store[ssSysKey(schema)], '8', 'system updated to 8');
    if (schema === 1) {
        assert.equal(h.store.fss_current_node_identity, 'u8', 'schema1 fss_current_node_identity synced to u8');
    } else {
        assert.equal(h.store.fss_node_current_identity, 'u8');
    }
    // Read back role model from merged store: system fixed 8 identity u8 without mismatch.
    const afterSysModel = h.ctx.Fss4Roles.projectRoles({kv: h.kvFromStore()});
    assert.equal(afterSysModel.system.locator, 8);
    assert.equal(afterSysModel.system.binding, 'fixed');
    assert.equal(afterSysModel.system.identity, 'u8');
    assert.equal(afterSysModel.system.state, 'ok');
    assert.notEqual(afterSysModel.system.code, 'IDENTITY_MISMATCH');
    assert.ok(!afterSysModel.issues.some(i => i.code === 'IDENTITY_KEY_CONFLICT'));

    // Node 8 mode preference is '5' -> global 7 save must not write 7 to node preference.
    const readNodeMode = () => {
        if (schema === 2) {
            const doc = JSON.parse(Buffer.from(h.dbFss.fss_node_8 || b64({mode: '5', type: '4', name: 'X-B', _identity: 'u8'}), 'base64').toString('utf8'));
            return doc.mode;
        }
        return h.store.ssconf_basic_mode_8;
    };
    assert.notEqual(readNodeMode(), '7', 'global 7 polluted node preference');

    // Two full roundtrips 7 -> 2 -> 7 and 7 -> 5 -> 7 via real save(), checking fallback & front preserved.
    h.ctx.mainPanelNodeId = '8';
    h.fields.ssconf_basic_node.value = '8';
    for (const singleMode of ['2', '5', '2', '5']) {
        h.fields.ss_basic_mode.value = singleMode;
        h.resetSubmitted();
        h.ctx.save();
        const sub = h.lastSubmitted();
        assert.ok(sub, 'roundtrip save submitted');
        assert.ok(!Object.prototype.hasOwnProperty.call(sub, 'ss_basic_shunt_default_node'), `non-7 save diff carried fallback target: ${JSON.stringify(sub)}`);
        assert.ok(!Object.prototype.hasOwnProperty.call(sub, 'ss_basic_shunt_default_node_identity'), 'non-7 save diff carried fallback identity');
        h.applySubmittedToStore();
        assert.equal(h.store.ss_basic_shunt_default_node, '8', 'fallback target wiped on mode exit');
        assert.equal(h.store.ss_basic_shunt_default_node_identity, 'u8');
        assert.equal(h.store.ss_basic_shunt_default_dialer_node, 'NONE');

        h.fields.ss_basic_mode.value = '7';
        h.resetSubmitted();
        h.ctx.save();
        h.applySubmittedToStore();
        assert.equal(h.store.ss_basic_mode, '7');
        assert.equal(h.store.ss_basic_shunt_default_node, '8');
        assert.equal(h.store.ss_basic_shunt_default_node_identity, 'u8');
        assert.equal(h.store.ss_basic_shunt_default_dialer_node, 'NONE');
        assert.notEqual(readNodeMode(), '7');
        // Existing node preferences remain their own values (3,5,1), never overwritten by global mode.
        assert.equal(h.ctx.Fss4Roles.nodePreferenceSaveMode('3', singleMode, '3'), '3');
        assert.equal(h.ctx.Fss4Roles.nodePreferenceSaveMode('5', '7', '2'), '5');
        assert.notEqual(h.ctx.Fss4Roles.nodePreferenceSaveMode('', '7', '2'), '7');
    }

    // Real build_schema2_node_payload mode guard never emits "7" into node doc.
    const p1 = h.ctx.build_schema2_node_payload({ssconf_basic_mode_2: '7', ssconf_basic_type_2: '4'}, '2', 'manual', true, '1700000000001');
    assert.notEqual(p1.mode, '7');
    const p2 = h.ctx.build_schema2_node_payload({ssconf_basic_mode_2: '5', ssconf_basic_type_2: '4'}, '2', 'manual', true, '1700000000002');
    assert.equal(p2.mode, '5');

    // 5. Phase 1 review regressions: 7-protocol save() mode preservation (SS type 0 & Hy2 type 8),
    // 7->2->ss_node_sel() no jump-back, AC 2 edit defaults, update_shunt_default_target isolation,
    // normalize_shunt_rule FOLLOW/direct preservation, #88 delete_shunt_rule protection, preview columns & Lite edition.
    for (const [nid, expectMode] of [['2', '3'], ['41', '1']]) {
        const hP = makePageHarness(schema);
        hP.ctx.mainPanelNodeId = nid;
        hP.fields.ssconf_basic_node.value = nid;
        hP.fields.ss_basic_mode.value = '7';
        hP.ctx.E('ss_basic_hy2_port').value = '443';
        hP.resetSubmitted();
        hP.ctx.save();
        hP.applySubmittedToStore();
        const savedMode = schema === 2
            ? JSON.parse(Buffer.from(hP.dbFss['fss_node_' + nid], 'base64').toString('utf8')).mode
            : hP.store['ssconf_basic_mode_' + nid];
        assert.equal(savedMode, expectMode, `schema ${schema} node ${nid} mode overwritten in mode 7 save`);

        // Switching 7 -> 2 and calling ss_node_sel() must NOT jump back to 7.
        hP.fields.ss_basic_mode.value = '2';
        hP.fields.ssconf_basic_node.value = '8';
        hP.ctx.ss_node_sel();
        assert.equal(hP.fields.ss_basic_mode.value, '2', `schema ${schema} 7->2->ss_node_sel jumped back to 7`);
        // Saving in global mode 2 must still preserve node 2/41's stored mode preference.
        hP.ctx.mainPanelNodeId = nid;
        hP.fields.ssconf_basic_node.value = nid;
        hP.resetSubmitted();
        hP.ctx.save();
        hP.applySubmittedToStore();
        const savedMode2 = schema === 2
            ? JSON.parse(Buffer.from(hP.dbFss['fss_node_' + nid], 'base64').toString('utf8')).mode
            : hP.store['ssconf_basic_mode_' + nid];
        assert.equal(savedMode2, expectMode, `schema ${schema} node ${nid} preference overwritten by global mode 2`);
    }

    // AC 2: set_node_table_field_value on existing node with missing or polluted '7' mode does NOT silently fill '2'.
    const hEd = makePageHarness(schema);
    hEd.ctx.set_node_table_field_value({type: '0', mode: ''}, 'mode');
    assert.equal(hEd.ctx.E('ss_node_table_mode').value, '', 'edit missing mode must stay empty for reselect');
    hEd.ctx.set_node_table_field_value({type: '0', mode: '7'}, 'mode');
    assert.equal(hEd.ctx.E('ss_node_table_mode').value, '', 'edit polluted 7 mode must stay empty for reselect');
    hEd.ctx.set_node_table_field_value({type: '0', mode: '3'}, 'mode');
    assert.equal(hEd.ctx.E('ss_node_table_mode').value, '3', 'edit valid mode preserved');

    // update_shunt_default_target must never mutate #ssconf_basic_node and supports FOLLOW.
    hEd.fields.ssconf_basic_node.value = '2';
    hEd.ctx.update_shunt_default_target('41');
    assert.equal(hEd.ctx.shuntFallbackNodeId, '41');
    assert.equal(hEd.fields.ssconf_basic_node.value, '2', 'fallback change must not mutate system node');
    hEd.ctx.update_shunt_default_target('FOLLOW');
    assert.equal(hEd.ctx.shuntFallbackNodeId, 'FOLLOW');
    assert.equal(hEd.fields.ssconf_basic_node.value, '2');

    // normalize_shunt_rule preserves FOLLOW, ipv6_mode:'direct', and ipv6_dialer_node_id.
    const nr = hEd.ctx.normalize_shunt_rule({id: 'r_keep', enabled: '1', target_node_id: 'FOLLOW', ipv6_mode: 'direct', ipv6_dialer_node_id: '8', ipv6_dialer_node_identity: 'u8'}, 1);
    assert.equal(nr.target_node_id, 'FOLLOW');
    assert.equal(nr.ipv6_mode, 'direct');
    assert.equal(nr.ipv6_dialer_node_id, '8');

    // #88 delete_shunt_rule blocks deleting last enabled rule when fallback is DIRECT.
    let alertMsg = '';
    hEd.ctx.alert = m => { alertMsg = String(m || ''); };
    hEd.ctx.shuntFallbackNodeId = 'DIRECT';
    hEd.ctx.shuntRulesState = [{id: 'only_active', enabled: '1'}, {id: 'paused_r', enabled: '0'}];
    hEd.ctx.delete_shunt_rule('only_active');
    assert.equal(hEd.ctx.shuntRulesState.length, 2, '#88 must block deleting last active rule with DIRECT fallback');
    assert.equal(hEd.ctx.shuntFallbackNodeId, 'DIRECT', 'DIRECT fallback must not be silently wiped');
    assert.ok(alertMsg.includes('#88'));

    // Preview panel renders 旧值, 影响范围, 旧版兼容下载, and auto-detects Lite edition.
    hEd.ctx.PKG_TYPE = 'lite';
    const litePv = hEd.ctx.fss4_open_role_preview();
    assert.equal(litePv.model.edition, 'lite');
    assert.ok(hEd.previewBox.innerHTML.includes('旧值') && hEd.previewBox.innerHTML.includes('影响范围'));
    assert.ok(hEd.previewBox.innerHTML.includes('旧版兼容下载'));
    const expRes = hEd.ctx.fss4_download_legacy_compat();
    assert.equal(expRes.ok, true);
    assert.equal(expRes.writes, 0);
}

function ssSysKey(schema) { return schema === 2 ? 'fss_node_current' : 'ssconf_basic_node'; }

console.log('fss4_page_roles.js: all assertions passed');

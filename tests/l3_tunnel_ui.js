// Exercise type=10 (L3 Tunnel: WireGuard + FinalMask / MASQUE RFC 9484) 3.6.x UI logic in Module_shadowsocks.asp.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const vm = require('node:vm');

const page = fs.readFileSync('fancyss/webs/Module_shadowsocks.asp', 'utf8');

// 1. Verify UTF-8 BOM + pure LF + zero fancyss-full markers on type=10 L3 lines (D1: Full & Lite).
const rawBytes = fs.readFileSync('fancyss/webs/Module_shadowsocks.asp');
assert.ok(rawBytes[0] === 0xef && rawBytes[1] === 0xbb && rawBytes[2] === 0xbf, 'Module_shadowsocks.asp must keep UTF-8 BOM');
assert.equal(rawBytes.includes(Buffer.from('\r\n')), false, 'Module_shadowsocks.asp must stay pure LF');
for (const [idx, line] of page.split('\n').entries()) {
    if (/(l3Title|ss_node_table_l3_|ss_basic_l3_|ss_node_table_wg_|ss_basic_wg_|ss_node_table_masque_|ss_basic_masque_)/.test(line)) {
        assert.equal(/fancyss-full/i.test(line), false, `Line ${idx + 1} must NOT be gated by fancyss-full (D1)`);
    }
}

// Generate real ECDSA P-256 keys (PKCS#8, SEC1, SPKI) for WARP validation tests.
const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const warpPkcs8B64 = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
const warpSec1Pem = privateKey.export({ type: 'sec1', format: 'pem' }).toString();
const warpSpkiB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const { privateKey: p384Priv } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
const p384B64 = p384Priv.export({ type: 'pkcs8', format: 'der' }).toString('base64');
const wgPrivB64 = crypto.randomBytes(32).toString('base64');
const wgPubB64 = crypto.randomBytes(32).toString('base64');
const wgPskB64 = crypto.randomBytes(32).toString('base64');

const extractedFunctions = [
    'extract_l3_endpoint_host', 'get_l3_custom_json_obj', 'get_l3_custom_primary_outbound',
    'is_node_conf_l3_tunnel', 'is_node_id_l3_tunnel', 'get_l3_node_badge_text',
    'l3_is_valid_ipv4', 'l3_is_valid_ipv6',
    'l3_addr_list_has_v4', 'l3_addr_list_has_v6', 'is_l3_conf_v6_ready', 'is_l3_node_id_v6_ready',
    'is_l3_conf_requires_udp_front', 'get_front_hop_udp_grade', 'is_front_hop_mux_enabled',
    'is_node_type_chain_supported', 'is_node_id_can_be_dialer_proxy', 'is_node_id_chain_supported',
    'is_node_id_multi_outbound_json', 'l3_normalize_p256_b64', 'l3_validate_p256_b64_or_pem',
    'validate_l3_form_fields', 'l3_uri_decode_once', 'l3_split_endpoint_host_port',
    'parse_l3_quick_import_text', 'apply_l3_quick_import', 'update_l3_dynamic_ui',
    'validate_chain_dialer_selection', 'refresh_dialer_proxy_select', 'get_node_dialer_raw_meta',
    'apply_dialer_proxy_to_node_bag', 'build_l3_standard_link', 'add_ss_node_conf', 'edit_ss_node_conf',
    'save_node_edits', 'node_edits_match', 'get_schema2_compare_field_value',
    'get_node_empty_default_map', 'get_node_empty_default', 'normalize_node_empty_default',
    'is_node_bool_field', 'is_node_b64_field', 'is_node_raw_secret_field', 'decode_legacy_anytls_pass_if_needed',
    'is_node_runtime_field', 'get_node_storage_schema', 'get_schema2_allowed_field_map',
    'prune_schema2_node_payload', 'sanitize_node_payload_value', 'normalize_schema2_node_timestamp',
    'build_schema2_node_payload', 'encode_schema2_node_payload', 'schema2_b64_value_for_ui',
    'get_fss_raw_node', 'normalize_fss_node_for_ui', 'build_node_derived_info',
    'ssconf_node2obj', 'quick_switch_node', 'strip_legacy_node_fields',
    'get_node_display_type_label', 'get_node_card_protocol_class',
];

function buildContext(schema, nodes = {}, extra = {}) {
    const fields = {};
    const alerts = [];
    const requests = [];
    const wsCalls = [];
    const E = id => (fields[id] ||= {
        value: '',
        checked: false,
        disabled: false,
        className: '',
        textContent: '',
        _options: [],
        set innerHTML(_) { this._options = []; this.value = ''; },
        appendChild(opt) { this._options.push(opt); },
    });
    const $ = sel => ({
        val: () => (fields[sel.slice(1)] ? fields[sel.slice(1)].value : ''),
        prop(k, v) { E('edit_node')[k] = v; return this; },
    });
    $.trim = s => String(s || '').trim();
    $.extend = (...args) => {
        if (args[0] === true) return Object.assign(args[1], ...args.slice(2));
        return Object.assign(...args);
    };
    $.ajax = opts => requests.push(opts);
    $.inArray = (item, arr) => arr.indexOf(item);

    const Base64 = {
        encode: s => Buffer.from(String(s || ''), 'utf8').toString('base64'),
        decode: s => Buffer.from(String(s || ''), 'base64').toString('utf8'),
    };
    const db_fss = { fss_data_schema: String(schema), fss_node_order: Object.keys(nodes).join(','), fss_node_next_id: '50' };
    const db_ss = {};
    for (const [id, conf] of Object.entries(nodes)) {
        if (schema === 2) {
            db_fss['fss_node_' + id] = Base64.encode(JSON.stringify(conf));
        } else {
            for (const [k, v] of Object.entries(conf)) db_ss['ssconf_basic_' + k + '_' + id] = v;
        }
    }
    const ctx = vm.createContext({
        $, E, Base64, alerts, requests, wsCalls, fields,
        isArray: Array.isArray,
        alert: m => alerts.push(m),
        atob: s => Buffer.from(s, 'base64').toString('binary'),
        document: { createElement: () => ({ value: '', textContent: '' }) },
        confs: nodes,
        fss_nodes_raw: {},
        ss_nodes: Object.keys(nodes),
        db_fss, db_ss,
        node_max: Object.keys(nodes).length,
        edit_id: '10',
        mainPanelNodeId: '99',
        nodeEditPending: false,
        nodeOrderPending: false,
        hotSwitchInFlight: false,
        submit_flag: '0',
        nodeTableRefreshSeq: 0,
        pack_js: s => JSON.stringify(JSON.parse(s)),
        base64_decode_utf8: s => Buffer.from(String(s || ''), 'base64').toString('utf8'),
        base64_encode_utf8: s => Buffer.from(String(s || ''), 'utf8').toString('base64'),
        getFieldValue: (id, def) => (fields[id] && fields[id].value !== '' ? fields[id].value : (def || '')),
        get_fss_node_ids: () => Object.keys(nodes),
        get_next_node_id: () => '50',
        get_saved_current_node_id: () => '1',
        get_compare_store: () => ({}),
        compfilter: (_, ns) => ns,
        get_shunt_supported_target_nodes: () => Object.entries(nodes).map(([id, c]) => ({ id, label: c.name || ('#' + id) })),
        build_schema2_upsert_fields: (ns, id, source, preserveExisting) => {
            const payload = ctx.build_schema2_node_payload(ns, id, source, preserveExisting, 1700000000);
            return { ['fss_node_' + id]: ctx.encode_schema2_node_payload(payload) };
        },
        build_schema2_postsave_request: () => null,
        get_node_identity: id => 'id_' + id,
        get_node_table_scroll_top: () => 0,
        node_table_write_pending: () => false,
        resolve_node_id: id => String(id || ''),
        is_shunt_supported_node: () => true,
        is_shunt_direct_target: v => String(v || '').toUpperCase() === 'DIRECT',
        is_saved_service_running: () => true,
        get_node_display_name: id => (nodes[id] && nodes[id].name) || ('#' + id),
        render_hot_switch_toast() {},
        show_shunt_node_block_layer() {},
        validate_shunt_branch_dialer: () => ({ ok: true, reason: '' }),
        set_ss_status_waiting() {},
        is_ws_available: () => false,
        push_data: (script, action, flds) => wsCalls.push({ script, action, fields: flds }),
        push_data_ws: (script, action, flds) => wsCalls.push({ script, action, fields: flds }),
        schedule_schema2_node_direct_refresh() {},
        invalidate_schema2_webtest_results() {},
        schedule_schema2_webtest_warm() {},
        refresh_table() {},
        cancel_add_node() {},
        applyNodeVisibility() {},
        verifyFields() {},
        ...extra,
    });

    for (const match of page.matchAll(/^var NODE_(?:B64_FIELDS|BOOL_FIELDS|RUNTIME_FIELDS|STORAGE_COMMON_FIELDS|COMMON_FIELDS|FIELD_REWRITE_LIST) = .*;$/gm)) {
        vm.runInContext(match[0], ctx);
    }
    for (const match of page.matchAll(/^var NODE_(?:EMPTY_DEFAULT_FIELDS_BY_TYPE|STORAGE_FIELDS_BY_TYPE) = \{[\s\S]*?^\};/gm)) {
        vm.runInContext(match[0], ctx);
    }
    for (const match of page.matchAll(/^var ph_l3_finalmask = .*;$/gm)) {
        vm.runInContext(match[0], ctx);
    }
    for (const match of page.matchAll(/^function (\w+)\([^\n]*\)\s*\{[\s\S]*?^\}/gm)) {
        if (extractedFunctions.includes(match[1])) vm.runInContext(match[0], ctx);
    }
    return ctx;
}

// 1b. Verify C8 (escaped ph_l3_finalmask), M8 (#table_add_nodes password+peekaboo), and M7 (Lite 7-tab single row).
{
    const ctx = buildContext(2);
    assert.ok(ctx.ph_l3_finalmask && !ctx.ph_l3_finalmask.includes('"'), 'C8: ph_l3_finalmask must escape double quotes as &quot;');
    assert.ok(ctx.ph_l3_finalmask.includes('&quot;udp&quot;'), 'C8: ph_l3_finalmask must contain valid &quot; JSON example');

    for (const secretId of [
        'ss_node_table_wg_secret_key',
        'ss_node_table_wg_preshared_key',
        'ss_node_table_wg_fm_pass',
        'ss_node_table_masque_pass',
        'ss_node_table_masque_warp_privkey',
    ]) {
        const line = page.split('\n').find(l => l.includes(`id:'${secretId}'`));
        assert.ok(line, `Missing form field ${secretId}`);
        assert.ok(line.includes("type:'password'") && line.includes("peekaboo:'1'"), `M8: ${secretId} must use type:'password' + peekaboo:'1'`);
    }

    // M7: Simulate build.sh Lite stripping on the vpnClientTitle block
    const tabMatch = page.match(/<table[^>]*class="vpnClientTitle"[\s\S]*?<\/table>/);
    assert.ok(tabMatch, 'vpnClientTitle table must exist');
    const liteTable = tabMatch[0]
        .split('\n')
        .filter(l => !l.includes('fancyss-full'))
        .join('\n')
        .replace(/<td width="20%" align="center" id="/g, '<td width="14.285%" align="center" id="');
    assert.equal((liteTable.match(/<tr>/g) || []).length, 1, 'M7: Lite tab bar must collapse into 1 clean <tr>');
    assert.equal((liteTable.match(/<\/tr>/g) || []).length, 1, 'M7: Lite tab bar must have 1 matching </tr>');
    assert.equal((liteTable.match(/<td width="14\.285%"/g) || []).length, 7, 'M7: Lite tab bar must render 7 equal-width tabs');
    assert.ok(liteTable.includes('id="l3Title"'), 'M7: Lite tab bar must retain l3Title');
}

// 2. Schema constants & Schema 1 ssconf_node2obj defaults (M9).
{
    const ctx = buildContext(2);
    assert.equal(ctx.is_node_bool_field('wg_no_kernel_tun'), false, 'wg_no_kernel_tun must NOT be in NODE_BOOL_FIELDS');
    for (const f of ['l3_finalmask_json', 'wg_secret_key', 'wg_preshared_key', 'wg_fm_pass', 'masque_pass', 'masque_warp_privkey']) {
        assert.equal(ctx.is_node_b64_field(f), true, `${f} must be in NODE_B64_FIELDS`);
    }
    assert.equal(ctx.NODE_EMPTY_DEFAULT_FIELDS_BY_TYPE['10'].l3_proto, 'wireguard');
    assert.equal(ctx.NODE_EMPTY_DEFAULT_FIELDS_BY_TYPE['10'].wg_no_kernel_tun, '1');
    assert.equal(ctx.NODE_EMPTY_DEFAULT_FIELDS_BY_TYPE['10'].masque_alpn, 'h3');
    assert.ok(ctx.NODE_STORAGE_FIELDS_BY_TYPE['10'].includes('masque_warp_privkey'));
    assert.ok(ctx.NODE_FIELD_REWRITE_LIST.includes('l3_finalmask_json'));

    // M9: Schema 1 sparse L3 node fills defaults in ssconf_node2obj so <select>s are never blank
    const s1Ctx = buildContext(1, { '1': { type: '10', name: 'Sparse-WG', server: '1.2.3.4', port: '51820' } });
    const obj1 = s1Ctx.ssconf_node2obj('1');
    assert.equal(obj1.ss_basic_l3_proto, 'wireguard');
    assert.equal(obj1.ss_basic_wg_no_kernel_tun, '1');
    assert.equal(obj1.ss_basic_wg_fm_mode, '0');
    assert.equal(obj1.ss_basic_masque_alpn, 'h3');
    assert.equal(obj1.ss_basic_masque_ip_stack, 'dual');
    assert.equal(obj1.ss_basic_l3_domain_strategy, 'ForceIP');
}

// 3. P-256 key validation/normalization (C4) + strict IP/CIDR + gated FinalMask (M6).
{
    const ctx = buildContext(2);
    assert.equal(ctx.l3_validate_p256_b64_or_pem(warpPkcs8B64), true, 'PKCS#8 P-256 DER b64 valid');
    assert.equal(ctx.l3_validate_p256_b64_or_pem(warpSec1Pem), true, 'SEC1 P-256 PEM valid');
    assert.equal(ctx.l3_validate_p256_b64_or_pem(warpSpkiB64), true, 'SPKI P-256 DER b64 valid');
    assert.equal(ctx.l3_validate_p256_b64_or_pem(p384B64), false, 'P-384 must be rejected');
    assert.equal(ctx.l3_validate_p256_b64_or_pem('not-valid-key'), false, 'garbage key rejected');

    // C4: single-line PEM (as pasted into <input>) normalizes cleanly to standard Base64 DER
    const singleLinePem = warpSec1Pem.replace(/\r?\n/g, ' ');
    const normSingle = ctx.l3_normalize_p256_b64(singleLinePem);
    assert.ok(normSingle && !normSingle.includes('BEGIN') && !normSingle.includes(' '), 'C4: single-line PEM must normalize to raw Base64 DER');
    assert.equal(normSingle, ctx.l3_normalize_p256_b64(warpSec1Pem));

    // M6: strict IPv4 / IPv6 / CIDR checks
    assert.equal(ctx.l3_is_valid_ipv4('999.999.999.999', true), false);
    assert.equal(ctx.l3_is_valid_ipv4('172.16.0.2/33', true), false);
    assert.equal(ctx.l3_is_valid_ipv4('1.1.1.1/32', false), false);
    assert.equal(ctx.l3_is_valid_ipv4('1.1.1.1', false), true);
    assert.equal(ctx.l3_is_valid_ipv6(':::', true), false);
    assert.equal(ctx.l3_is_valid_ipv6('2606:4700:110::2/129', true), false);
    assert.equal(ctx.l3_is_valid_ipv6('2606:4700:4700::1111/128', false), false);
    assert.equal(ctx.l3_is_valid_ipv6('2606:4700:4700::1111', false), true);

    // Valid WG + Salamander form
    const p = 'ss_node_table';
    ctx.E(p + '_server').value = 'wg.example.com';
    ctx.E(p + '_port').value = '51820';
    ctx.E(p + '_l3_proto').value = 'wireguard';
    ctx.E(p + '_wg_secret_key').value = wgPrivB64;
    ctx.E(p + '_wg_public_key').value = wgPubB64;
    ctx.E(p + '_wg_local_addr').value = '172.16.0.2/32,2606:4700:110::2/128';
    ctx.E(p + '_wg_mtu').value = '1280';
    ctx.E(p + '_wg_keepalive').value = '25';
    ctx.E(p + '_wg_fm_mode').value = 'salamander';
    ctx.E(p + '_wg_fm_pass').value = 'topsecret';
    ctx.E(p + '_l3_remote_dns').value = '1.1.1.1,2606:4700:4700::1111';
    // M6: stale invalid hidden FinalMask JSON must NOT block save when wg_fm_mode != custom
    ctx.E(p + '_l3_finalmask_json').value = '{not-valid-json';
    assert.equal(ctx.validate_l3_form_fields(p).ok, true, 'M6: hidden stale FinalMask JSON must be ignored when wg_fm_mode=salamander');
    ctx.E(p + '_l3_finalmask_json').value = '';

    // Reject missing Salamander pass
    ctx.E(p + '_wg_fm_pass').value = '';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
    ctx.E(p + '_wg_fm_pass').value = 'topsecret';

    // Reject out-of-range MTU
    ctx.E(p + '_wg_mtu').value = '1200';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
    ctx.E(p + '_wg_mtu').value = '1280';

    // Reject domain name and CIDR in l3_remote_dns (M6)
    ctx.E(p + '_l3_remote_dns').value = 'dns.google';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
    ctx.E(p + '_l3_remote_dns').value = '1.1.1.1/32';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false, 'M6: l3_remote_dns must reject /CIDR');
    ctx.E(p + '_l3_remote_dns').value = '1.1.1.1';

    // Reject invalid octet/CIDR in wg_local_addr (M6)
    ctx.E(p + '_wg_local_addr').value = '999.1.2.3/32';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
    ctx.E(p + '_wg_local_addr').value = '172.16.0.2/32,2606:4700:110::2/128';

    // Reject udphop not last in custom FinalMask
    ctx.E(p + '_wg_fm_mode').value = 'custom';
    ctx.E(p + '_l3_finalmask_json').value = JSON.stringify({ udp: [{ type: 'udphop' }, { type: 'salamander', settings: { password: 'x' } }] });
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
    ctx.E(p + '_l3_finalmask_json').value = JSON.stringify({ udp: [{ type: 'salamander', settings: { password: 'x' } }, { type: 'noise' }] });
    assert.equal(ctx.validate_l3_form_fields(p).ok, true);

    // Valid MASQUE standard H2 + reject colon in user & bad path
    ctx.E(p + '_l3_proto').value = 'masque';
    ctx.E(p + '_masque_mode').value = 'standard';
    ctx.E(p + '_masque_alpn').value = 'h2';
    ctx.E(p + '_masque_path').value = '/.well-known/masque/ip/*/*/';
    ctx.E(p + '_masque_user').value = 'alice';
    ctx.E(p + '_masque_pass').value = 'pw';
    ctx.E(p + '_l3_finalmask_json').value = '';
    assert.equal(ctx.validate_l3_form_fields(p).ok, true);

    ctx.E(p + '_masque_user').value = 'bad:user';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
    ctx.E(p + '_masque_user').value = 'alice';
    ctx.E(p + '_masque_path').value = 'relative/path';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);

    // Valid MASQUE WARP + reject >1 IPv4
    ctx.E(p + '_masque_mode').value = 'warp';
    ctx.E(p + '_masque_path').value = '/';
    ctx.E(p + '_masque_warp_privkey').value = warpSec1Pem;
    ctx.E(p + '_masque_warp_pubkey').value = warpSpkiB64;
    ctx.E(p + '_masque_local_addr').value = '172.16.0.2,2606:4700:110::2';
    assert.equal(ctx.validate_l3_form_fields(p).ok, true);

    ctx.E(p + '_masque_local_addr').value = '172.16.0.2,172.16.0.3';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
}

// 4. Quick-import parser (.conf multi-line DNS, wg://, masque://, WARP usque JSON M5 + PEM C4).
{
    const ctx = buildContext(2);
    const confText = `[Interface]
PrivateKey = ${wgPrivB64}
Address = 10.7.0.2/32
Address = fd00::2/128
DNS = 1.1.1.1
DNS = 2606:4700:4700::1111
MTU = 1380

[Peer]
PublicKey = ${wgPubB64}
PresharedKey = ${wgPskB64}
Endpoint = [2001:db8::9]:51820
PersistentKeepalive = 30`;
    const rConf = ctx.parse_l3_quick_import_text(confText);
    assert.equal(rConf.ok, true);
    assert.equal(rConf.fields.l3_proto, 'wireguard');
    assert.equal(rConf.fields.server, '2001:db8::9');
    assert.equal(rConf.fields.port, '51820');
    assert.equal(rConf.fields.wg_local_addr, '10.7.0.2/32,fd00::2/128');
    assert.equal(rConf.fields.l3_remote_dns, '1.1.1.1,2606:4700:4700::1111');
    assert.equal(rConf.fields.wg_mtu, '1380');
    assert.equal(rConf.fields.wg_keepalive, '30');
    assert.equal(rConf.fields.wg_preshared_key, wgPskB64);

    const wgUri = `wg://${encodeURIComponent(wgPrivB64)}@wg.example.com:51821/?publickey=${encodeURIComponent(wgPubB64)}&address=172.16.0.2/32&reserved=1,2,3&fm_mode=salamander&fm_pass=myobfs#WG%20Node`;
    const rWg = ctx.parse_l3_quick_import_text(wgUri);
    assert.equal(rWg.ok, true);
    assert.equal(rWg.fields.server, 'wg.example.com');
    assert.equal(rWg.fields.port, '51821');
    assert.equal(rWg.fields.wg_reserved, '1,2,3');
    assert.equal(rWg.fields.wg_fm_mode, 'salamander');
    assert.equal(rWg.fields.wg_fm_pass, 'myobfs');
    assert.equal(rWg.fields.name, 'WG Node');

    const mqUri = `masque://bob:p%40ss@mq.example.com:443?alpn=h2&sni=mq.example.com&path=%2F.well-known%2Fmasque%2Fip%2F*%2F*%2F&ip_stack=v4only#MQ%20H2`;
    const rMq = ctx.parse_l3_quick_import_text(mqUri);
    assert.equal(rMq.ok, true);
    assert.equal(rMq.fields.l3_proto, 'masque');
    assert.equal(rMq.fields.masque_alpn, 'h2');
    assert.equal(rMq.fields.masque_user, 'bob');
    assert.equal(rMq.fields.masque_pass, 'p@ss');
    assert.equal(rMq.fields.masque_ip_stack, 'v4only');
    assert.equal(rMq.fields.name, 'MQ H2');

    // M5 + C4: usque JSON with endpoint_pub_key, PEM private_key, address array, and no endpoint_v4
    const usqueJson = JSON.stringify({
        private_key: warpSec1Pem,
        endpoint_pub_key: warpSpkiB64,
        address: ['172.16.0.2', '2606:4700:110::2'],
    });
    const rUsque = ctx.parse_l3_quick_import_text(usqueJson);
    assert.equal(rUsque.ok, true, 'M5: usque JSON with endpoint_pub_key must parse');
    assert.equal(rUsque.fields.server, '162.159.198.1', 'M5: must NOT fall back server to j.address array');
    assert.equal(rUsque.fields.port, '443');
    assert.equal(rUsque.fields.masque_local_addr, '172.16.0.2,2606:4700:110::2');
    assert.ok(!rUsque.fields.masque_warp_privkey.includes('BEGIN'), 'C4: PEM must normalize to Base64 DER');

    // M5: IPv6 endpoint_v6 parsing
    const usqueV6 = JSON.stringify({
        endpoint_v6: '[2606:4700:d0::a29f:c001]:2408',
        private_key: warpPkcs8B64,
        endpoint_pub_key: warpSpkiB64,
        ipv4: '172.16.0.2',
    });
    const rUsqueV6 = ctx.parse_l3_quick_import_text(usqueV6);
    assert.equal(rUsqueV6.ok, true);
    assert.equal(rUsqueV6.fields.server, '2606:4700:d0::a29f:c001');
    assert.equal(rUsqueV6.fields.port, '2408');
}

// 5. D2 / D3 / UDP / Mux / MTU / FinalMask chain matrix + quick_switch_node D4 & chain guards.
{
    const customWgJson = Buffer.from(JSON.stringify({
        outbounds: [{ protocol: 'wireguard', settings: { address: ['172.16.0.2/32'], peers: [{ endpoint: '1.2.3.4:51820' }] } }],
    })).toString('base64');
    const nodes = {
        '1': { name: 'VLESS-Front', type: '4' },
        '2': { name: 'SS-Plain', type: '0', ss_obfs: '0' },
        '3': { name: 'SS-TLS-Obfs', type: '0', ss_obfs: 'tls' },
        '4': { name: 'VMess-Mux', type: '3', v2ray_mux_enable: '1' },
        '5': { name: 'WG-L3', type: '10', l3_proto: 'wireguard', wg_local_addr: '172.16.0.2/32', wg_mtu: '1420', wg_fm_mode: 'salamander' },
        '6': { name: 'MQ-H3', type: '10', l3_proto: 'masque', masque_mode: 'standard', masque_alpn: 'h3', masque_ip_stack: 'dual' },
        '7': { name: 'MQ-H2', type: '10', l3_proto: 'masque', masque_mode: 'standard', masque_alpn: 'h2', masque_ip_stack: 'v4only', l3_finalmask_json: 'e30=' },
        '8': { name: 'Custom-WG-JSON', type: '4', xray_use_json: '1', xray_json: customWgJson },
        '9': { name: 'WG-BadFront', type: '10', l3_proto: 'wireguard', wg_local_addr: '172.16.0.2/32,2606:4700:110::2/128', _dialer_proxy: '3' },
    };
    const ctx = buildContext(2, nodes);

    // D2: type=10 and custom WG JSON cannot be dialer_proxy
    assert.equal(ctx.is_node_id_can_be_dialer_proxy('5'), false);
    assert.equal(ctx.is_node_id_can_be_dialer_proxy('6'), false);
    assert.equal(ctx.is_node_id_can_be_dialer_proxy('8'), false);
    assert.equal(ctx.is_node_id_can_be_dialer_proxy('1'), true);
    const d2Chk = ctx.validate_chain_dialer_selection('1', '5', '4', '');
    assert.equal(d2Chk.ok, false);
    assert.match(d2Chk.reason, /L3_FRONT_DISALLOWED/);
    const d2Custom = ctx.validate_chain_dialer_selection('1', '8', '4', '');
    assert.equal(d2Custom.ok, false);
    assert.match(d2Custom.reason, /L3_FRONT_DISALLOWED/);

    // Dropdown excludes L3 nodes (5, 6, 7, 8, 9) and SS-TLS-Obfs (3)
    ctx.refresh_dialer_proxy_select('ss_node_table_dialer_proxy', '5', '');
    const optVals = ctx.E('ss_node_table_dialer_proxy')._options.map(o => o.value);
    assert.deepEqual(optVals, ['', '1', '2', '4']);

    // D3: WG over SS-Plain => ok:true + warning; WG MTU>1280 + preset FinalMask skip warning
    const d3Wg = ctx.validate_chain_dialer_selection('5', '2', '10', '', nodes['5']);
    assert.equal(d3Wg.ok, true);
    assert.ok(d3Wg.warnings.some(w => /Shadowsocks 原生 UDP/.test(w)), 'D3 warning expected for WG over SS');
    assert.ok(d3Wg.warnings.some(w => /MTU=1420/.test(w)), 'MTU warning expected');
    assert.ok(d3Wg.warnings.some(w => /预设 FinalMask.*自动跳过/.test(w)), 'Preset FinalMask skip warning expected');

    // D3: MASQUE/H3 over SS-Plain => ok:true + D3 warning
    const d3MqH3 = ctx.validate_chain_dialer_selection('6', '2', '10', '', nodes['6']);
    assert.equal(d3MqH3.ok, true);
    assert.ok(d3MqH3.warnings.some(w => /Shadowsocks 原生 UDP/.test(w)), 'D3 warning expected for MASQUE H3 over SS');

    // MASQUE/H2 over SS-Plain => ok:true, NO D3 UDP warning, custom FinalMask preservation notice
    const mqH2 = ctx.validate_chain_dialer_selection('7', '2', '10', '', nodes['7']);
    assert.equal(mqH2.ok, true);
    assert.equal(mqH2.warnings.some(w => /Shadowsocks 原生 UDP/.test(w)), false, 'MASQUE H2 does NOT require UDP front');
    assert.ok(mqH2.warnings.some(w => /保留自定义 FinalMask/.test(w)), 'MASQUE custom FinalMask preservation warning expected');

    // Mux warning on front hop
    const muxChk = ctx.validate_chain_dialer_selection('6', '4', '10', '', nodes['6']);
    assert.equal(muxChk.ok, true);
    assert.ok(muxChk.warnings.some(w => /Mux/.test(w)), 'Mux front-hop warning expected');

    // D4 v6 readiness checks
    assert.equal(ctx.is_l3_node_id_v6_ready('5'), false, 'WG IPv4-only not v6 ready');
    assert.equal(ctx.is_l3_node_id_v6_ready('6'), true, 'MASQUE standard dual is v6 ready');
    assert.equal(ctx.is_l3_node_id_v6_ready('7'), false, 'MASQUE standard v4only not v6 ready');
    assert.equal(ctx.is_l3_node_id_v6_ready('8'), false, 'Custom WG JSON IPv4-only not v6 ready');

    // quick_switch_node D4 & chain guards (v3.6.13 rebase integration)
    ctx.db_ss.ss_basic_mode = '2';
    ctx.db_ss.ss_basic_proxy_ipv6 = '1';
    ctx.db_ss.ss_basic_proxy_ipv6_outbound = 'follow';
    assert.equal(ctx.quick_switch_node('5'), false, 'quick_switch_node must block IPv4-only L3 node when IPv6 follow is enabled');
    assert.equal(ctx.wsCalls.length, 0);
    assert.match(ctx.alerts.pop(), /L3_NO_V6_LOCAL_ADDR/);

    assert.equal(ctx.quick_switch_node('9'), false, 'quick_switch_node must block L3 node with invalid dialer chain');
    assert.equal(ctx.wsCalls.length, 0);
    assert.ok(ctx.alerts.pop());

    assert.equal(ctx.quick_switch_node('6'), false);
    assert.equal(ctx.wsCalls.length, 1, 'quick_switch_node must allow dual-stack MASQUE node');
    assert.equal(ctx.wsCalls[0].action, 'reload_node');
    ctx.submit_flag = '0';

    // Mode 7 DIRECT fallback is independent -> allow quick switch to node 5
    ctx.db_ss.ss_basic_mode = '7';
    ctx.db_ss.ss_basic_shunt_default_node = 'DIRECT';
    ctx.quick_switch_node('5');
    assert.equal(ctx.wsCalls.length, 2, 'Mode 7 DIRECT fallback must allow switching saved node');

    // Badge & display labels
    assert.equal(ctx.get_l3_node_badge_text(nodes['5']), 'WG·FM');
    assert.equal(ctx.get_l3_node_badge_text(nodes['6']), 'MQ·H3');
    assert.equal(ctx.get_l3_node_badge_text(nodes['7']), 'MQ·H2');
    assert.equal(ctx.get_node_card_protocol_class(nodes['5']), 'proto-l3');
}

// 6. Real Schema 1 & Schema 2 add/normalize/share-link roundtrip (M10: real build_schema2_node_payload!).
for (const schema of [1, 2]) {
    const ctx = buildContext(schema, { '1': { name: 'VLESS-Front', type: '4' } });
    const p = 'ss_node_table';
    ctx.E(p + '_name').value = 'My WG L3';
    ctx.E(p + '_mode').value = '2';
    ctx.E(p + '_server').value = 'wg.example.com';
    ctx.E(p + '_port').value = '51820';
    ctx.E(p + '_l3_proto').value = 'wireguard';
    ctx.E(p + '_wg_secret_key').value = wgPrivB64;
    ctx.E(p + '_wg_public_key').value = wgPubB64;
    ctx.E(p + '_wg_local_addr').value = '172.16.0.2/32,2606:4700:110::2/128';
    ctx.E(p + '_wg_mtu').value = '1280';
    ctx.E(p + '_wg_keepalive').value = '25';
    ctx.E(p + '_wg_no_kernel_tun').value = '1';
    ctx.E(p + '_wg_fm_mode').value = 'salamander';
    ctx.E(p + '_wg_fm_pass').value = 'obfs-secret';
    ctx.E(p + '_dialer_proxy').value = '1';

    ctx.add_ss_node_conf('l3');
    assert.equal(ctx.alerts.length, 0, `schema ${schema} add_ss_node_conf unexpected alert: ${ctx.alerts}`);
    assert.equal(ctx.requests.length, 1);
    const payload = JSON.parse(ctx.requests[0].data);
    if (schema === 2) {
        const saved = JSON.parse(Buffer.from(payload.fields.fss_node_50, 'base64').toString('utf8'));
        assert.equal(saved._schema, 2);
        assert.equal(saved._b64_mode, 'raw');
        assert.equal(saved.type, '10');
        assert.equal(saved.l3_proto, 'wireguard');
        assert.equal(saved.wg_no_kernel_tun, '1');
        // Real build_schema2_node_payload stores decoded raw secrets in Schema 2!
        assert.equal(saved.wg_secret_key, wgPrivB64, 'M10: real Schema 2 payload must store raw wg_secret_key');
        assert.equal(saved.wg_fm_pass, 'obfs-secret', 'M10: real Schema 2 payload must store raw wg_fm_pass');
        assert.equal(saved._dialer_proxy, '1');

        // Round-trip through real normalize_fss_node_for_ui -> build_l3_standard_link -> parse_l3_quick_import_text
        const uiConf = ctx.normalize_fss_node_for_ui('50', saved);
        const link = ctx.build_l3_standard_link(uiConf);
        assert.ok(String(link).startsWith('wg://'), 'WG share link generated');
        assert.ok(String(link).includes('fm=salamander'));
        const roundtrip = ctx.parse_l3_quick_import_text(link);
        assert.equal(roundtrip.ok, true);
        assert.equal(roundtrip.fields.wg_secret_key, wgPrivB64);
        assert.equal(roundtrip.fields.wg_fm_mode, 'salamander');
        assert.equal(roundtrip.fields.wg_fm_pass, 'obfs-secret');
    } else {
        assert.equal(payload.fields.ssconf_basic_type_50, '10');
        assert.equal(payload.fields.ssconf_basic_wg_no_kernel_tun_50, '1');
        assert.equal(Buffer.from(payload.fields.ssconf_basic_wg_secret_key_50, 'base64').toString('utf8'), wgPrivB64);
    }
}

console.log('l3_tunnel_ui.js: ALL ASSERTIONS PASSED');

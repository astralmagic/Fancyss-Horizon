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
    'l3_addr_list_has_v4', 'l3_addr_list_has_v6', 'is_l3_conf_v6_ready', 'is_l3_node_id_v6_ready',
    'is_l3_conf_requires_udp_front', 'get_front_hop_udp_grade', 'is_front_hop_mux_enabled',
    'is_node_type_chain_supported', 'is_node_id_can_be_dialer_proxy', 'is_node_id_chain_supported',
    'is_node_id_multi_outbound_json', 'l3_validate_p256_b64_or_pem', 'validate_l3_form_fields',
    'l3_uri_decode_once', 'parse_l3_quick_import_text', 'apply_l3_quick_import', 'update_l3_dynamic_ui',
    'validate_chain_dialer_selection', 'refresh_dialer_proxy_select', 'get_node_dialer_raw_meta',
    'apply_dialer_proxy_to_node_bag', 'build_l3_standard_link', 'add_ss_node_conf', 'edit_ss_node_conf',
    'save_node_edits', 'node_edits_match', 'get_schema2_compare_field_value',
    'get_node_empty_default_map', 'normalize_node_empty_default', 'is_node_bool_field',
    'is_node_b64_field', 'is_node_runtime_field', 'get_node_storage_schema',
    'get_node_display_type_label', 'get_node_card_protocol_class',
];

function buildContext(schema, nodes = {}, extra = {}) {
    const fields = {};
    const alerts = [];
    const requests = [];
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
    $.extend = Object.assign;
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
        $, E, Base64, alerts, requests, fields,
        alert: m => alerts.push(m),
        atob: s => Buffer.from(s, 'base64').toString('binary'),
        document: { createElement: () => ({ value: '', textContent: '' }) },
        confs: nodes,
        ss_nodes: Object.keys(nodes),
        db_fss, db_ss,
        node_max: Object.keys(nodes).length,
        edit_id: '10',
        mainPanelNodeId: '99',
        nodeEditPending: false,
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
        build_schema2_upsert_fields: (ns, id) => {
            const obj = {};
            const suffix = '_' + id;
            for (const [k, v] of Object.entries(ns)) {
                if (k.startsWith('ssconf_basic_') && k.endsWith(suffix)) {
                    obj[k.slice('ssconf_basic_'.length, -suffix.length)] = v;
                }
            }
            return { ['fss_node_' + id]: Base64.encode(JSON.stringify(obj)) };
        },
        strip_legacy_node_fields: (ns) => { for (const k in ns) if (k.startsWith('ssconf_basic_')) delete ns[k]; },
        build_schema2_postsave_request: () => null,
        get_node_identity: id => 'id_' + id,
        get_node_table_scroll_top: () => 0,
        schedule_schema2_node_direct_refresh() {},
        invalidate_schema2_webtest_results() {},
        schedule_schema2_webtest_warm() {},
        refresh_table() {},
        cancel_add_node() {},
        applyNodeVisibility() {},
        verifyFields() {},
        ...extra,
    });

    for (const match of page.matchAll(/^var NODE_(?:B64_FIELDS|BOOL_FIELDS|RUNTIME_FIELDS|COMMON_FIELDS|FIELD_REWRITE_LIST) = .*;$/gm)) {
        vm.runInContext(match[0], ctx);
    }
    for (const match of page.matchAll(/^var NODE_(?:EMPTY_DEFAULT_FIELDS_BY_TYPE|STORAGE_FIELDS_BY_TYPE) = \{[\s\S]*?^\};/gm)) {
        vm.runInContext(match[0], ctx);
    }
    for (const match of page.matchAll(/^function (\w+)\([^\n]*\)\s*\{[\s\S]*?^\}/gm)) {
        if (extractedFunctions.includes(match[1])) vm.runInContext(match[0], ctx);
    }
    return ctx;
}

// 2. Schema constants check.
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
}

// 3. P-256 key validation + form validation (positive & negative).
{
    const ctx = buildContext(2);
    assert.equal(ctx.l3_validate_p256_b64_or_pem(warpPkcs8B64), true, 'PKCS#8 P-256 DER b64 valid');
    assert.equal(ctx.l3_validate_p256_b64_or_pem(warpSec1Pem), true, 'SEC1 P-256 PEM valid');
    assert.equal(ctx.l3_validate_p256_b64_or_pem(warpSpkiB64), true, 'SPKI P-256 DER b64 valid');
    assert.equal(ctx.l3_validate_p256_b64_or_pem(p384B64), false, 'P-384 must be rejected');
    assert.equal(ctx.l3_validate_p256_b64_or_pem('not-valid-key'), false, 'garbage key rejected');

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
    assert.equal(ctx.validate_l3_form_fields(p).ok, true);

    // Reject missing Salamander pass
    ctx.E(p + '_wg_fm_pass').value = '';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
    ctx.E(p + '_wg_fm_pass').value = 'topsecret';

    // Reject out-of-range MTU
    ctx.E(p + '_wg_mtu').value = '1200';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
    ctx.E(p + '_wg_mtu').value = '1280';

    // Reject domain name in l3_remote_dns
    ctx.E(p + '_l3_remote_dns').value = 'dns.google';
    assert.equal(ctx.validate_l3_form_fields(p).ok, false);
    ctx.E(p + '_l3_remote_dns').value = '1.1.1.1';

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

// 4. Quick-import parser (.conf, wg://, masque://, WARP JSON).
{
    const ctx = buildContext(2);
    const confText = `[Interface]
PrivateKey = ${wgPrivB64}
Address = 10.7.0.2/32, fd00::2/128
DNS = 1.1.1.1, 2606:4700:4700::1111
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

    const warpJson = JSON.stringify({
        endpoint: '162.159.198.1:443',
        private_key: warpPkcs8B64,
        public_key: warpSpkiB64,
        ipv4: '172.16.0.2',
        ipv6: '2606:4700:110::2',
    });
    const rWarp = ctx.parse_l3_quick_import_text(warpJson);
    assert.equal(rWarp.ok, true);
    assert.equal(rWarp.fields.l3_proto, 'masque');
    assert.equal(rWarp.fields.masque_mode, 'warp');
    assert.equal(rWarp.fields.server, '162.159.198.1');
    assert.equal(rWarp.fields.masque_local_addr, '172.16.0.2,2606:4700:110::2');
}

// 5. D2 / D3 / UDP / Mux / MTU / FinalMask chain matrix + refresh_dialer_proxy_select exclusion.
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

    // Dropdown excludes L3 nodes (5, 6, 7, 8) and SS-TLS-Obfs (3)
    ctx.refresh_dialer_proxy_select('ss_node_table_dialer_proxy', '5', '');
    const optVals = ctx.E('ss_node_table_dialer_proxy')._options.map(o => o.value);
    assert.deepEqual(optVals, ['', '1', '2', '4']);

    // D3: WG over SS-Plain => ok:true + warning; WG MTU>1280 + FinalMask warnings too
    const d3Wg = ctx.validate_chain_dialer_selection('5', '2', '10', '', nodes['5']);
    assert.equal(d3Wg.ok, true);
    assert.ok(d3Wg.warnings.some(w => /Shadowsocks 原生 UDP/.test(w)), 'D3 warning expected for WG over SS');
    assert.ok(d3Wg.warnings.some(w => /MTU=1420/.test(w)), 'MTU warning expected');
    assert.ok(d3Wg.warnings.some(w => /FinalMask/.test(w)), 'FinalMask skip warning expected');

    // D3: MASQUE/H3 over SS-Plain => ok:true + D3 warning
    const d3MqH3 = ctx.validate_chain_dialer_selection('6', '2', '10', '', nodes['6']);
    assert.equal(d3MqH3.ok, true);
    assert.ok(d3MqH3.warnings.some(w => /Shadowsocks 原生 UDP/.test(w)), 'D3 warning expected for MASQUE H3 over SS');

    // MASQUE/H2 over SS-Plain => ok:true, NO D3 UDP warning, YES FinalMask skip warning
    const mqH2 = ctx.validate_chain_dialer_selection('7', '2', '10', '', nodes['7']);
    assert.equal(mqH2.ok, true);
    assert.equal(mqH2.warnings.some(w => /Shadowsocks 原生 UDP/.test(w)), false, 'MASQUE H2 does NOT require UDP front');
    assert.ok(mqH2.warnings.some(w => /FinalMask/.test(w)), 'MASQUE custom FinalMask skip warning expected');

    // Mux warning on front hop
    const muxChk = ctx.validate_chain_dialer_selection('6', '4', '10', '', nodes['6']);
    assert.equal(muxChk.ok, true);
    assert.ok(muxChk.warnings.some(w => /Mux/.test(w)), 'Mux front-hop warning expected');

    // D4 v6 readiness checks
    assert.equal(ctx.is_l3_node_id_v6_ready('5'), false, 'WG IPv4-only not v6 ready');
    assert.equal(ctx.is_l3_node_id_v6_ready('6'), true, 'MASQUE standard dual is v6 ready');
    assert.equal(ctx.is_l3_node_id_v6_ready('7'), false, 'MASQUE standard v4only not v6 ready');
    assert.equal(ctx.is_l3_node_id_v6_ready('8'), false, 'Custom WG JSON IPv4-only not v6 ready');

    // Badge & display labels
    assert.equal(ctx.get_l3_node_badge_text(nodes['5']), 'WG·FM');
    assert.equal(ctx.get_l3_node_badge_text(nodes['6']), 'MQ·H3');
    assert.equal(ctx.get_l3_node_badge_text(nodes['7']), 'MQ·H2');
    assert.equal(ctx.get_node_card_protocol_class(nodes['5']), 'proto-l3');
}

// 6. Add & Edit roundtrip for type=10 in both Schema 1 and Schema 2 + share links.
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
        assert.equal(saved.type, '10');
        assert.equal(saved.l3_proto, 'wireguard');
        assert.equal(saved.wg_no_kernel_tun, '1');
        assert.equal(Buffer.from(saved.wg_secret_key, 'base64').toString('utf8'), wgPrivB64);
        assert.equal(Buffer.from(saved.wg_fm_pass, 'base64').toString('utf8'), 'obfs-secret');
        assert.equal(saved._dialer_proxy, '1');
        const link = ctx.build_l3_standard_link(saved);
        assert.ok(String(link).startsWith('wg://'), 'WG share link generated');
        assert.ok(String(link).includes('fm=salamander'));
        const roundtrip = ctx.parse_l3_quick_import_text(link);
        assert.equal(roundtrip.ok, true);
        assert.equal(roundtrip.fields.wg_fm_mode, 'salamander');
        assert.equal(roundtrip.fields.wg_fm_pass, 'obfs-secret');
    } else {
        assert.equal(payload.fields.ssconf_basic_type_50, '10');
        assert.equal(payload.fields.ssconf_basic_wg_no_kernel_tun_50, '1');
        assert.equal(Buffer.from(payload.fields.ssconf_basic_wg_secret_key_50, 'base64').toString('utf8'), wgPrivB64);
    }
}

console.log('l3_tunnel_ui.js: ALL ASSERTIONS PASSED');

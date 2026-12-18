// Exercise the real edit entry point with controlled timing for both API calls.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const page = fs.readFileSync('fancyss/webs/Module_shadowsocks.asp', 'utf8');
const functions = ['edit_ss_node_conf', 'save_node_edits', 'node_edits_match', 'get_schema2_compare_field_value',
    'normalize_xray_alpn_selection', 'save_xray_alpn_fields', 'set_node_table_field_value'];
const code = [...page.matchAll(/^function (\w+)\([^\n]*\)\s*\{[\s\S]*?^\}/gm)]
    .filter(m => functions.includes(m[1])).map(m => m[0]).join('\n');

for (const schema of [1, 2]) {
    const requests = [], messages = [];
    const fields = {};
    const E = id => id === 'ss_node_table_dialer_proxy' ? null :
        (fields[id] ||= {value: '', checked: false, disabled: false});
    const prefix = 'ss_node_table_xray_';
    E(prefix + 'network').value = 'xhttp';
    E(prefix + 'network_security').value = 'tls';
    E(prefix + 'network_security_alpn_h3').checked = true;
    E(prefix + 'xhttp_mode').value = 'stream-one';
    const initial = {type: '4', xray_xhttp_mode: 'auto', xray_network_security_alpn_h3: '0'};
    const encode = obj => Buffer.from(JSON.stringify(obj)).toString('base64');
    const $ = selector => ({
        val: () => E(selector.slice(1)).value,
        prop(key, value) { E('edit_node')[key] = value; return this; },
    });
    $.ajax = options => requests.push(options);
    $.extend = Object.assign;
    let closed = 0, refreshed = 0;
    const ctx = vm.createContext({
        $, E, edit_id: '19', nodeEditPending: false, nodeTableRefreshSeq: 0,
        db_fss: {fss_node_19: encode(initial)}, db_ss: {}, confs: {}, mainPanelNodeId: '15',
        get_node_storage_schema: () => schema, get_node_table_xray_protocol: () => 'vless',
        should_show_xray_flow: () => false, get_compare_store: () => ({}),
        build_schema2_upsert_fields: ns => ({fss_node_19: encode(Object.fromEntries(
            Object.entries(ns).map(([k, v]) => [k.slice('ssconf_basic_'.length, -3), v])))}),
        strip_legacy_node_fields(ns) { for (const k in ns) if (k.startsWith('ssconf_basic_')) delete ns[k]; },
        compfilter: (_, ns) => ns, build_schema2_postsave_request: () => null,
        base64_decode_utf8: s => Buffer.from(s, 'base64').toString(),
        is_node_bool_field: f => f.includes('alpn'), normalize_node_empty_default: (_, f, v) => v,
        is_node_runtime_field: () => false, get_node_table_scroll_top: () => 0,
        alert: m => messages.push(m), cancel_add_node() { closed++; },
        generate_node_info() {
            refreshed++;
            ctx.confs['19'] = schema === 2 ? JSON.parse(ctx.base64_decode_utf8(ctx.db_fss.fss_node_19)) :
                {xray_xhttp_mode: ctx.db_ss.ssconf_basic_xray_xhttp_mode_19};
        },
        refresh_options() {}, refresh_html() {}, refresh_shunt_ui() {}, set_node_table_scroll_top() {},
        schedule_schema2_node_direct_refresh() {}, invalidate_schema2_webtest_results() {},
        schedule_schema2_webtest_warm() {}, normalize_latency_val() {},
        ss_node_sel() { throw Error('unrelated main panel reset'); }
    });
    vm.runInContext(code, ctx);
    const save = () => ctx.edit_ss_node_conf('xray');
    save();
    assert.equal(closed, 0, 'must wait for POST');
    assert.equal(E('edit_node').disabled, true);
    save();
    assert.equal(requests.length, 1, 'double submit');
    requests.shift().error();
    assert.equal(messages.length, 1);
    assert.equal(closed, 0);
    assert.equal(E(prefix + 'xhttp_mode').value, 'stream-one');
    assert.equal(E('edit_node').disabled, false);
    save();
    requests.shift().success({error: 'rejected'});
    assert.equal(closed, 0);
    assert.equal(requests.length, 0);
    const post = () => {
        save();
        const req = requests.shift();
        const payload = JSON.parse(req.data);
        req.success({result: payload.id});
        assert.equal(closed, 0, 'must wait for readback');
        const read = requests.shift();
        assert.equal(read.cache, false);
        assert.equal(read.url, schema === 2 ? '/_api/fss_node' : '/_api/ss');
        return [read, payload.fields];
    };
    post()[0].error();
    post()[0].success({result: [{fss_node_19: encode(initial), ssconf_basic_xray_xhttp_mode_19: 'auto'}]});
    assert.equal(messages.length, 4);
    assert.equal(closed, 0);
    assert.equal(refreshed, 0);
    const [read, saved] = post();
    read.success({result: [saved]});
    assert.equal(refreshed, 1);
    assert.equal(closed, 1);
    assert.equal(E('edit_node').disabled, false);
    E(prefix + 'xhttp_mode').value = 'auto';
    ctx.set_node_table_field_value(ctx.confs['19'], 'xray_xhttp_mode');
    assert.equal(E(prefix + 'xhttp_mode').value, 'stream-one');
}

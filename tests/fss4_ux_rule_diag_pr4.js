// #310 PR4 · rule source context <-> diagnostics round trip, same-generation hit evidence and failure taxonomy.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness.js');
const UX = require('../fancyss/res/fss4-ux.js');
const S = require('../fancyss/res/fss4-shunt-rules.js');
const D = require('../fancyss/res/fss4-dualstack.js');
const Diag = require('../fancyss/res/fss4-diagnostics.js');
const Nav = require('../fancyss/res/fss4-nav.js');

const manifestCtx = {};
vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/shunt_manifest.json.js'), 'utf8'), manifestCtx);
const manifest = manifestCtx.SHUNT_PRESET_MANIFEST;
const manifestNetflix = manifest.find(p => p.id === 'netflix');

UX.register(u => {
    u.state.nodes = () => u.win.fixtureNodes || [];
    u.state.deviceSummary = () => '跟随主模式';
});
for (const file of ['fss4-ux-fields', 'fss4-ux-paths', 'fss4-ux-diagnostics']) {
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/' + file + '.js'), 'utf8'), {window: {Fss4UX: UX}}, {filename: file});
}

const nodes = [
    {id: '1', name: '默认节点', type: '4', shunt: true, front: true},
    {id: '2', name: '落地二', type: '4', shunt: true, front: true},
    {id: '3', name: '前置三', type: '4', shunt: true, front: true},
    {id: '4', name: '落地四', type: '4', shunt: true, front: true}
].map(n => Object.assign({uid: 'N:u' + n.id, identity: 'i' + n.id, source: 'local'}, n));

const customPresets = [
    S.serializeCustomPreset({id: 'custom_tv', label: '电视', description: '客厅电视自定义域名', domains: 'domain:example.org\nfull:sub.example.org'}),
    S.serializeCustomPreset({id: 'custom_ip', label: '纯IP合集', description: '仅地址段合集', ips: '192.0.2.0/24'})
];
const defaultRules = [
    {id: 'net', preset: 'netflix', target_node_id: '2', target_node_uid: 'N:u2', target_node_identity: 'i2',
        dialer_node_id: '3', dialer_node_uid: 'N:u3', dialer_node_identity: 'i3',
        ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_uid: 'N:u4', ipv6_node_identity: 'i4'},
    {id: 'tv', preset: 'custom_tv', target_node_id: '2', target_node_uid: 'N:u2', target_node_identity: 'i2'},
    {id: 'iponly', preset: 'custom_ip', target_node_id: '1', target_node_uid: 'N:u1', target_node_identity: 'i1'}
];
const enc = v => S.base64EncodeUtf8(JSON.stringify(v));
const next = () => new Promise(resolve => setImmediate(resolve));

function setup(hash, opts) {
    opts = opts || {};
    const {win, doc} = createMiniWindow({hash: hash || '#rules'});
    win.requestAnimationFrame = fn => fn();
    win.scrollTo = (x, y) => { win.scrollY = typeof x === 'object' ? x.top : y; };
    doc.createElementNS = (ns, tag) => doc.createElement(tag);
    const proto = Object.getPrototypeOf(doc.body);
    if (!('isConnected' in proto)) {
        Object.defineProperty(proto, 'isConnected', {
            get() { return !!(this.ownerDocument && this.ownerDocument.documentElement.contains(this)); }
        });
    }
    win.crypto = require('node:crypto').webcrypto;
    Object.assign(win, {
        Fss4Nav: Nav, Fss4ShuntRules: S, Fss4Dualstack: D, Fss4Routes: require('../fancyss/res/fss4-routes.js'),
        Fss4Diagnostics: Diag, Fss4Logs: require('../fancyss/res/fss4-logs.js'),
        Fss4Health: require('../fancyss/res/fss4-health.js'), Fss4Network: require('../fancyss/res/fss4-network.js'),
        Fss4Failover: require('../fancyss/res/fss4-failover.js'), Fss4Wblist: require('../fancyss/res/fss4-wblist.js'),
        Fss4Acl: require('../fancyss/res/fss4-acl.js'),
        SHUNT_PRESET_MANIFEST: manifest
    });
    const writes = [];
    function spyStore() {
        const data = {};
        return {getItem: k => (k in data ? data[k] : null), setItem: (k, v) => { writes.push([k, String(v)]); data[k] = String(v); },
            removeItem: k => { delete data[k]; }};
    }
    win.localStorage = spyStore();
    win.sessionStorage = spyStore();
    win.db_ss = Object.assign({
        ss_basic_mode: '7', ss_basic_enable: '1', ssconf_basic_node: '1', ss_basic_shunt_unified: '1',
        ss_basic_shunt_default_node: '1', ss_basic_shunt_default_node_identity: 'i1',
        ss_basic_shunt_rules: enc(opts.rules || defaultRules),
        ss_basic_shunt_custom_presets: enc(customPresets),
        ss_basic_proxy_ipv6: '1', ss_basic_shunt_ingress_mode: '2', ss_basic_dns_plan: '1'
    }, opts.db || {});
    win.db_fss = {fss_data_schema: '1'};
    win.fixtureNodes = (opts.nodes || nodes).slice();
    const savedDb = JSON.stringify(win.db_ss);
    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    if (opts.beforeCreate) opts.beforeCreate(win);
    const u = UX.create(win, mount);
    u.state.aclPreview = () => ({
        ok: true, entry6: true, mainMode: 7, scopeSummary: {invalidRowCount: 0},
        defaultRow: {id: 'default', valid: true, raw: {}, effective: {mode: 7, ports: 'all', udp: true, ipv6Applicable: true}},
        rows: []
    });
    u.state.routeInputs = () => ({});
    u.evidence = () => ({loadedRevision: 12, savedRevision: 12, dnsPlan: '1'});
    u.state.nativeAction = () => { throw new Error('PR4 read/navigation flow must not call nativeAction'); };
    u.render();

    function buttons() { return Array.from(doc.querySelectorAll('button')); }
    function byLabel(label) {
        const b = buttons().find(x => (x.getAttribute('aria-label') || x.textContent) === label);
        assert.ok(b, 'missing button label ' + label);
        return b;
    }
    function byText(text) {
        const b = buttons().find(x => x.textContent === text);
        assert.ok(b, 'missing button text ' + text);
        return b;
    }
    function field(key) {
        const f = doc.getElementById('ux-' + key);
        assert.ok(f, 'missing field ' + key);
        return f;
    }
    function setInput(key, value) {
        const f = field(key);
        f.value = value;
        const l = (f._listeners || []).find(x => x.type === 'input');
        assert.ok(l, 'input listener ' + key);
        l.fn({target: f, currentTarget: f});
    }
    function resultText() {
        const box = doc.getElementById('ux-diag-result');
        assert.ok(box, 'result box must exist');
        return box.textContent;
    }
    return {win, doc, u, buttons, byLabel, byText, field, setInput, resultText,
        assertClean: () => {
            assert.equal(JSON.stringify(win.db_ss), savedDb, 'db_ss mutated');
            assert.equal(writes.length, 0, 'browser persistent storage written: ' + JSON.stringify(writes));
        }};
}

function topDialog(doc) {
    const list = doc.querySelectorAll('.ux-dialog');
    return list[list.length - 1] || null;
}
function ruleRowEl(doc, rid) {
    const row = Array.from(doc.querySelectorAll('[data-rid]')).find(r => r.getAttribute('data-rid') === rid);
    assert.ok(row, 'rule row for ' + rid);
    return row;
}
function rowEditBtn(doc, rid) {
    const b = Array.from(ruleRowEl(doc, rid).getElementsByTagName('button')).find(x => x.textContent === '编辑');
    assert.ok(b, 'edit button in rule row ' + rid);
    return b;
}

async function run() {
    assert.equal(Nav.GROUPS.length, 5);
    assert.equal(Nav.PAGES.length, 13);

    // 1. Rule rows open source-aware rule editor; preset library shows source counts and examples.
    {
        const {u, doc, field, assertClean} = setup('#rules');
        let text = doc.body.textContent;
        assert.match(text, /Netflix/);
        assert.match(text, /电视/);
        assert.match(text, /纯IP合集/);
        assert.match(text, /未命中出口/);
        assert.doesNotMatch(text, /命中\s*0\s*次|0\s*次命中/);
        assert.ok(ruleRowEl(doc, 'iponly'), 'IP-only rule row present');

        u.go('rules', {tab: 'presets'});
        text = doc.body.textContent;
        assert.match(text, /内置合集/);
        assert.match(text, /域名 36/);
        assert.match(text, /IP 122/);
        assert.match(text, new RegExp(manifestNetflix.examples[0].replace(/\./g, '\\.')));
        assert.match(text, /客厅电视自定义域名/);
        assert.match(text, /定制合集/);

        u.go('rules', {tab: 'rules'});
        rowEditBtn(doc, 'net').click();
        const m1 = topDialog(doc);
        assert.ok(m1);
        assert.match(m1.textContent, /匹配合集/);
        assert.match(m1.textContent, /Netflix/);
        assert.match(m1.textContent, new RegExp(manifestNetflix.examples[0].replace(/\./g, '\\.')));
        assert.match(m1.textContent, /来源/);
        assert.match(m1.textContent, /前置节点/);
        assert.match(m1.textContent, /前置三/);
        assert.equal(m1.querySelector('#ux-shunt_rule_source'), null, 'existing rule edit never offers preset switch');
        const v6 = m1.querySelector('#ux-shunt_rule_ipv6_mode');
        assert.ok(v6, 'ipv6 mode select present');
        for (const o of v6.querySelectorAll('option')) {
            assert.ok(['inherit', 'node', 'reject'].includes(String(o.value)), 'ipv6 option ' + String(o.value));
        }
        for (const id of ['shunt_rule_action', 'shunt_rule_target', 'shunt_rule_dialer']) {
            assert.ok(m1.getElementsByTagName('select').some(n => n.id === 'ux-' + id), 'editor keeps ' + id);
        }
        field('shunt_rule_target').value = '4';
        field('shunt_rule_target')._listeners.find(l => l.type === 'change').fn({target: field('shunt_rule_target')});
        const cancelBtn = Array.from(topDialog(doc).getElementsByTagName('button')).find(b => b.textContent === '取消');
        assert.ok(cancelBtn);
        cancelBtn.click();
        assert.equal(u.items().length, 0);
        assertClean();
    }

    // 2. Custom rule -> #diag -> original rule round trip, context fields and honest config estimation.
    {
        const {win, doc, u, byText, field, resultText, assertClean} = setup('#rules');
        win.scrollY = 260;
        u.state.testRulePath('tv');
        assert.equal(u.route(), 'diag');
        assert.equal(field('diag-target').value, 'example.org');
        assert.equal(field('diag-port').value, '443|tcp');
        assert.equal(field('diag-family').value, '4');
        assert.ok(win.location.hash.indexOf('q=example.org') >= 0 && win.location.hash.indexOf('source=rules') >= 0);
        assert.ok(!/token|password|secret/i.test(win.location.hash));
        const initialResult = resultText();
        for (const word of ['检查结果', '配置推算', '按当前配置估算的结果', '来源', '匹配规则', '规则核对', '命中所选规则', '前置', '落地']) {
            assert.ok(initialResult.indexOf(word) >= 0, 'result missing ' + word + ' in ' + initialResult);
        }
        assert.doesNotMatch(resultText(), /命中\s*0\s*次|草稿预测/);
        assertClean();

        byText('返回').click();
        for (let i = 0; i < 20 && u.route() !== 'rules'; i++) await next();
        assert.equal(u.route(), 'rules');
        assert.ok(doc.getElementById('ux-path-tv'), 'source rule row rendered after return');

        u.set('paths.rule.' + encodeURIComponent('tv') + '.ipv4',
            {target_node_id: '3', target_node_uid: 'N:u3', target_node_identity: 'i3'},
            {base: {target_node_id: '2', target_node_uid: 'N:u2', target_node_identity: 'i2'}, label: '电视 IPv4', page: 'rules', objectId: 'tv', scope: 'paths'});
        u.go('diag');
        assert.equal(field('diag-target').value, 'example.org');
        assert.equal(field('diag-port').value, '443|tcp');
        byText('检查路径').click();
        assert.match(resultText(), /配置推算/);
        assert.doesNotMatch(resultText(), /草稿预测/);
        u.revert('paths.rule.' + encodeURIComponent('tv') + '.ipv4');
        assertClean();

        u.state.testRulePath('tv', {port: '8443', transport: 'udp', family: '6', device: 'default'});
        assert.equal(u.route(), 'diag');
        assert.equal(field('diag-port').value, '8443|udp');
        assert.equal(field('diag-family').value, '6');
        assert.equal(field('diag-target').value, 'example.org');
        assertClean();
    }

    // 2b. Untrusted/mismatched hit sample readers never surface fake hit counts or leak secrets on diag.
    {
        const {doc, u, resultText, assertClean} = setup('#rules');
        u.state.testRulePath('tv');
        const nowSec = Math.floor(Date.now() / 1000);
        const badRecords = [
            {rec: {ruleId: 'net', count: 7, sampledAt: nowSec - 1, epoch: {loadedRevision: 12}, writes: 0}, label: 'cross-rule'},
            {rec: {ruleId: 'tv', count: 7, sampledAt: nowSec - 1, epoch: {loadedRevision: 12}, writes: 1}, label: 'non-readonly writes'},
            {rec: {ruleId: 'tv', sampledAt: nowSec - 1, epoch: {loadedRevision: 12}, writes: 0}, label: 'missing count'},
            {rec: {ruleId: 'tv', count: 7, sampledAt: nowSec - 1, epoch: null, writes: 0}, label: 'missing epoch'},
        ];
        for (const item of badRecords) {
            u.state.ruleHitRecord = () => item.rec;
            u.render();
            assert.doesNotMatch(resultText(), /命中\s*\d+\s*次|0\s*次/, item.label + ' must never show hit count');
        }
        u.state.ruleHitRecord = () => { throw new Error('token=SECRET_HIT_READER'); };
        u.render();
        assert.doesNotMatch(resultText(), /命中\s*\d+\s*次|SECRET_HIT_READER/);
        assert.doesNotMatch(doc.body.textContent, /SECRET_HIT_READER/);
        assertClean();
    }

    // 3. Built-in representative domain gets content-backed config prediction; honest fallback without examples.
    {
        const {u, doc, byText, field, setInput, resultText, assertClean} = setup('#rules');
        u.state.testRulePath('net');
        assert.equal(field('diag-target').value, manifestNetflix.examples[0]);
        assert.match(resultText(), /命中所选规则/);
        assert.match(resultText(), /前置三/);
        assert.match(resultText(), /落地二/);
        assert.match(resultText(), /配置推算/);
        assert.match(resultText(), /按当前配置估算的结果/);
        assertClean();

        u.state.testRulePath('net', {family: '6'});
        assert.equal(field('diag-family').value, '6');
        assert.match(resultText(), /配置推算/);
        assertClean();

        setInput('diag-target', 'other-domain-not-in-examples.example');
        byText('检查路径').click();
        assert.doesNotMatch(resultText(), /(?<!未)命中所选规则/);
        assert.match(resultText(), /未命中所选规则/);
        assert.ok(doc.getElementById('ux-diag-service-check'), 'offers check by service name');
        assertClean();

        const savedManifest = u.win.SHUNT_PRESET_MANIFEST;
        u.win.SHUNT_PRESET_MANIFEST = savedManifest.map(p => {
            const c = Object.assign({}, p);
            delete c.examples;
            return c;
        });
        u.go('rules');
        u.state.testRulePath('net');
        assert.doesNotMatch(resultText(), /未在本地展开|实机命中/);
        assert.match(resultText(), /配置推算/);
        u.win.SHUNT_PRESET_MANIFEST = savedManifest;
        assertClean();

        u.go('rules');
        u.state.testRulePath('iponly');
        assert.equal(field('diag-target').value, '纯IP合集');
        assert.match(resultText(), /纯IP合集/);
        assertClean();
    }

    // 4. DIG failure recovery, retry and non-leakage of raw sensitive payloads / URLs / storage.
    {
        const {win, doc, u, byText, setInput, assertClean} = setup('#dig');
        u.state.sampleDns = undefined;
        setInput('ss_basic_dig_opt_usr', 'video.example');
        byText('开始查询').click();
        await next(); await next();
        assert.match(doc.body.textContent, /回执不可用/);
        assert.doesNotMatch(doc.body.textContent, /加载 DNS|应用 DNS/);

        u.state.sampleDns = () => Promise.resolve({schema: 1, kind: 'wrong', token: 'SECRET_TOKEN'});
        byText('重试').click();
        await next(); await next();
        assert.match(doc.body.textContent, /响应不可验证/);
        assert.ok(doc.body.textContent.indexOf('SECRET_TOKEN') < 0);
        assert.ok(win.location.hash.indexOf('SECRET_TOKEN') < 0);

        u.state.sampleDns = () => Promise.resolve({schema: 1, kind: 'dns-sample', group: 'custom', type: 'A', writes: 0,
            loadedRevision: 12, sampledAt: Math.floor(Date.now() / 1000), upstream: 'external', plan: '1',
            count: 1, elapsedMs: 41, result: 'ok'});
        byText('重试').click();
        await next(); await next();
        assert.match(doc.body.textContent, /查询成功/);
        assert.match(doc.body.textContent, /41 ms/);
        assert.doesNotMatch(doc.body.textContent, /SECRET_TOKEN/);
        assertClean();
    }

    // 5. Executor runtime observation failure never reported as healthy Xray and never leaks error details.
    {
        const {win, doc, u, byText, assertClean} = setup('#diag');
        win.Fss4Transport = {observe: () => Promise.reject(new Error('ws://secret-host/token=SECRET'))};
        win.Fss4Overview = {runtimeReadback: () => null};
        u.render();
        byText('检查路径').click();
        byText('读取运行状态').click();
        await next(); await next();
        assert.doesNotMatch(doc.body.textContent, /SECRET|secret-host/);
        assert.doesNotMatch(doc.body.textContent, /服务运行中/);
        assert.match(doc.body.textContent, /未读取到设备状态|执行失败|尚未读取运行状态/);
        assertClean();
    }

    // 6. PR #311 review regressions: mixed inline domain+IP ruleSourceView, expired runtime sample failure,
    //    sync/async book.refresh failure display, and malformed #rules focus hash safety.
    {
        const mixedB64 = Buffer.from('example.com\n1.1.1.1/32\n2001:db8::/32\n', 'utf8').toString('base64');
        const mixedSv = S.ruleSourceView({id: 'mixed_inline', remark: '混合内联', custom_b64: mixedB64}, {});
        assert.equal(mixedSv.kind, 'inline_custom');
        assert.equal(mixedSv.domainCount, 1);
        assert.equal(mixedSv.ipCount, 2);
        assert.equal(mixedSv.valid, true, 'valid mixed domain+IP inline_custom rule must remain valid');
        assert.deepEqual(mixedSv.examples, ['example.com']);

        // Expired prior runtime sample must not suppress a subsequent runtime-read failure.
        const {win, doc, u, byText, assertClean} = setup('#diag');
        u.state.latestRuntime = () => ({owner: true, order: 'matched', sampledAt: Math.floor((Date.now() - 120000) / 1000)});
        win.Fss4Transport = {observe: () => Promise.reject(new Error('token=SECRET'))};
        win.Fss4Overview = {runtimeReadback: () => null};
        u.render();
        byText('检查路径').click();
        byText('读取运行状态').click();
        await next();
        assert.match(doc.body.textContent, /采样已过期/);
        assert.match(doc.body.textContent, /执行失败/, 'runtimeIssue must still display when expired sample exists');
        assertClean();

        // book.refresh rejecting without mutating book status still renders execution_failed on #logs.
        const logEnv = setup('#logs', {
            beforeCreate: (w) => {
                w.fetch = () => Promise.resolve({status: 200, ok: true, text: () => Promise.resolve('')});
                const origLogs = w.Fss4Logs.logs;
                w.Fss4Logs = Object.assign({}, w.Fss4Logs, {
                    logs: (sz) => {
                        const bk = origLogs(sz);
                        return Object.assign({}, bk, {refresh: () => Promise.reject(new Error('boom'))});
                    },
                });
            },
        });
        await next();
        assert.match(logEnv.doc.body.textContent, /执行失败/, 'rejected book.refresh must display execution_failed even if book.read().status is empty');
        logEnv.assertClean();

        // Malformed percent-encoding in #rules focus parameter must not throw URIError.
        const rulesEnv = setup('#rules');
        rulesEnv.u.go('rules', {focus: 'ux-path-%E0%A4%A'});
        assert.match(rulesEnv.doc.body.textContent, /分流规则/);
        rulesEnv.assertClean();
    }

    console.log('tests/fss4_ux_rule_diag_pr4.js: PR4 rule source, context diagnostics, hit evidence and failure taxonomy passed');
}

run().catch(err => { console.error(err); process.exitCode = 1; });

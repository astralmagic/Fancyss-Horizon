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

async function run() {
    assert.equal(Nav.GROUPS.length, 6);
    assert.equal(Nav.PAGES.length, 33);

    // 1. Rule cards and editors share preset source, counts, representative domains, reference source and fronts.
    {
        const {u, doc, byLabel, byText, field, assertClean} = setup('#rules');
        const text = doc.body.textContent;
        assert.match(text, /内置合集/);
        assert.match(text, /域名 36/);
        assert.match(text, /IP 122/);
        assert.match(text, new RegExp(manifestNetflix.examples[0].replace(/\./g, '\\.')));
        assert.match(text, /未观测/);
        assert.doesNotMatch(text, /命中\s*0\s*次|0\s*次命中/);
        assert.match(text, /前置三/);
        assert.match(text, /落地二/);

        // Custom card summarizes real custom entries, never keyword tokens or fake domains.
        assert.match(text, /客厅电视自定义域名/);
        assert.match(text, /example\.org/);
        const ipRow = Array.from(doc.querySelectorAll('.route')).find(r => r.textContent.indexOf('纯IP合集') >= 0);
        assert.ok(ipRow, 'IP-only rule card present');

        // Retarget modal shows full source context and keeps original edit entry.
        byLabel('编辑 Netflix').click();
        const m1 = doc.querySelector('.ux-dialog');
        assert.ok(m1);
        assert.match(m1.textContent, /匹配合集/);
        assert.match(m1.textContent, /Netflix/);
        assert.match(m1.textContent, new RegExp(manifestNetflix.examples[0].replace(/\./g, '\\.')));
        assert.match(m1.textContent, /引用来源/);
        assert.match(m1.textContent, /IPv4 前置/);
        assert.match(m1.textContent, /前置三/);
        byText('取消').click();
        assertClean();

        // Native rule editor preserves all branch controls and shows source block; cancel writes 0.
        byLabel('编辑 Netflix').click();
        doc.querySelector('.ux-dialog').getElementsByTagName('button').find(b => b.textContent === '编辑规则').click();
        const m2 = doc.querySelector('.ux-dialog');
        for (const id of ['shunt_rule_action', 'shunt_rule_target', 'shunt_rule_dialer']) {
            assert.ok(m2.getElementsByTagName('select').some(n => n.id === 'ux-' + id), 'editor keeps ' + id);
        }
        assert.match(m2.textContent, /匹配合集/);
        assert.match(m2.textContent, /引用来源/);
        assert.match(m2.textContent, /IPv4 前置/);
        field('shunt_rule_target').value = '4';
        field('shunt_rule_target')._listeners.find(l => l.type === 'change').fn({target: field('shunt_rule_target')});
        byText('取消').click();
        assert.equal(u.items().length, 0);
        assertClean();
    }

    // 2. Custom rule -> #diag -> original rule round trip, context fields, evidence layers, hit records and draft split.
    {
        const {win, doc, u, byLabel, byText, field, setInput, resultText, assertClean} = setup('#rules');
        win.scrollY = 260;
        byLabel('测试路径 电视').click();
        assert.equal(u.route(), 'diag');
        assert.equal(field('diag-target').value, 'example.org');
        assert.equal(field('diag-port').value, '443');
        assert.equal(field('diag-family').value, '4');
        assert.equal(field('diag-transport').value, 'tcp');
        assert.ok(win.location.hash.indexOf('q=example.org') >= 0 && win.location.hash.indexOf('source=rules') >= 0);
        assert.ok(!/token|password|secret/i.test(win.location.hash));
        const initialResult = resultText();
        for (const word of ['入口', '有效匹配', 'DNS', '前置', '落地', '证据时间', '命中所选规则', '未观测', '已加载 v12']) {
            assert.ok(initialResult.indexOf(word) >= 0, 'result missing ' + word + ' in ' + initialResult);
        }
        assert.doesNotMatch(resultText(), /命中\s*0\s*次/);
        assert.equal(doc.getElementById('ux-diag-result').getAttribute('data-draft'), '0');
        assertClean();

        // Same-epoch real record requires full bootId/runEpoch/wanEpoch/loadedRevision match.
        const nowSec = Math.floor(Date.now() / 1000);
        const fullEpoch = {bootId: 'boot-1', runEpoch: 7, wanEpoch: 3, loadedRevision: 12};
        u.state.ruleHitEpoch = fullEpoch;
        u.state.ruleHitRecord = ruleId => ({ruleId: 'tv', count: 5, sampledAt: nowSec - 1, lastHitAt: nowSec - 3,
            epoch: Object.assign({}, fullEpoch), writes: 0});
        u.render();
        assert.match(resultText(), /命中 5 次/);
        assert.match(resultText(), /最近命中/);
        u.state.ruleHitRecord = ruleId => ({ruleId: 'tv', count: 5, sampledAt: nowSec - 120, lastHitAt: nowSec - 120,
            epoch: Object.assign({}, fullEpoch), writes: 0});
        u.render();
        assert.match(resultText(), /已过期/);
        assert.doesNotMatch(resultText(), /0\s*次/);
        u.state.ruleHitRecord = () => ({ruleId: 'tv', count: 5, sampledAt: nowSec - 1, epoch: {loadedRevision: 12}, writes: 0});
        u.render();
        assert.match(resultText(), /未观测/);
        assert.doesNotMatch(resultText(), /5\s*次|0\s*次/);
        // Cross-restart and missing-wanEpoch counterexamples in UI.
        u.state.ruleHitRecord = () => ({ruleId: 'tv', count: 5, sampledAt: nowSec - 1, epoch: Object.assign({}, fullEpoch, {bootId: 'boot-old'}), writes: 0});
        u.render();
        assert.match(resultText(), /未观测/);
        assert.doesNotMatch(resultText(), /5\s*次|0\s*次/);
        u.state.ruleHitRecord = () => ({ruleId: 'tv', count: 5, sampledAt: nowSec - 1, epoch: Object.assign({}, fullEpoch), writes: 1});
        u.render();
        assert.match(resultText(), /未观测/);
        assert.doesNotMatch(resultText(), /5\s*次|0\s*次/);
        u.state.ruleHitRecord = null;
        u.render();
        assert.match(resultText(), /未观测/);

        // Return to exact rule restores focus target and scroll; draft prediction stays explicit.
        byText('返回原规则').click();
        assert.equal(u.route(), 'rules');
        assert.ok(doc.activeElement && doc.activeElement.id === 'ux-path-tv',
            'focus restored to source rule, got ' + (doc.activeElement && doc.activeElement.id));
        assert.equal(win.scrollY, 260);

        u.set('paths.rule.' + encodeURIComponent('tv') + '.ipv4',
            {target_node_id: '3', target_node_uid: 'N:u3', target_node_identity: 'i3'},
            {base: {target_node_id: '2', target_node_uid: 'N:u2', target_node_identity: 'i2'}, label: '电视 IPv4', page: 'rules', objectId: 'tv', scope: 'paths'});
        // Back to diag with no params keeps prior query conditions and result context.
        u.go('diag');
        assert.equal(field('diag-target').value, 'example.org');
        assert.equal(field('diag-port').value, '443');
        byText('检查路径').click();
        assert.equal(doc.getElementById('ux-diag-result').getAttribute('data-draft'), '0');
        const defaultRes = resultText();
        byText('查看草稿预测').click();
        assert.equal(doc.getElementById('ux-diag-result').getAttribute('data-draft'), '1');
        assert.match(resultText(), /草稿预测/);
        assert.notEqual(resultText(), defaultRes, 'draft prediction differs from saved baseline');
        byText('查看默认预测').click();
        assert.equal(doc.getElementById('ux-diag-result').getAttribute('data-draft'), '0');

        // Non-default device/protocol/port/family context via handoff API is preserved.
        u.state.testRulePath('tv', {port: '8443', transport: 'udp', family: '6', device: 'default'});
        assert.equal(u.route(), 'diag');
        assert.equal(field('diag-port').value, '8443');
        assert.equal(field('diag-transport').value, 'udp');
        assert.equal(field('diag-family').value, '6');
        assert.equal(field('diag-target').value, 'example.org');
        assertClean();
    }

    // 2b. Untrusted/mismatched hit samples never surface as 0 hits or cross-rule/fake counts, and never leak secrets.
    {
        const {doc, u, byLabel, resultText, assertClean} = setup('#rules');
        byLabel('测试路径 电视').click();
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
            assert.match(resultText(), /未观测/, item.label + ' must stay 未观测: ' + resultText());
            assert.doesNotMatch(resultText(), /命中\s*\d+\s*次|0\s*次/, item.label + ' must never show hit count');
        }
        u.state.ruleHitRecord = () => { throw new Error('token=SECRET_HIT_READER'); };
        u.render();
        assert.match(resultText(), /未观测/);
        assert.doesNotMatch(doc.body.textContent, /SECRET_HIT_READER/);
        assertClean();
    }

    // 3. Built-in representative domain gets real content-backed config prediction via example materials; honest fallback without them.
    {
        const {u, doc, byLabel, byText, field, setInput, resultText, assertClean} = setup('#rules');
        byLabel('测试路径 Netflix').click();
        assert.equal(field('diag-target').value, manifestNetflix.examples[0]);
        assert.match(resultText(), /命中所选规则/);
        assert.match(resultText(), /前置三/);
        assert.match(resultText(), /落地二/);
        assert.match(resultText(), /材料范围/);
        assert.match(resultText(), /非完整合集/);
        assert.match(resultText(), /非实机命中/);
        assert.match(resultText(), /配置预测/);
        assert.doesNotMatch(resultText(), /未在本地展开/);
        assertClean();

        u.state.testRulePath('net', {family: '6'});
        assert.equal(field('diag-family').value, '6');
        assert.match(resultText(), /命中所选规则/);
        assert.match(resultText(), /材料范围/);
        assertClean();

        // Non-example domain does not overclaim match and keeps honest fallback note.
        setInput('diag-target', 'other-domain-not-in-examples.example');
        byText('检查路径').click();
        assert.doesNotMatch(resultText(), /命中所选规则/);
        assert.match(resultText(), /按服务名核对|未命中所选规则/);
        assertClean();

        // Without bundled examples metadata, fall back honestly instead of fabricating matches.
        const savedManifest = u.win.SHUNT_PRESET_MANIFEST;
        u.win.SHUNT_PRESET_MANIFEST = savedManifest.map(p => {
            const c = Object.assign({}, p);
            delete c.examples;
            return c;
        });
        u.go('rules');
        byLabel('测试路径 Netflix').click();
        assert.doesNotMatch(resultText(), /命中所选规则/);
        assert.match(resultText(), /未在本地展开|未命中所选规则/);
        u.win.SHUNT_PRESET_MANIFEST = savedManifest;
        assertClean();

        // IP-only preset falls back to existing acceptable service name, never an invented domain.
        u.go('rules');
        byLabel('测试路径 纯IP合集').click();
        assert.equal(field('diag-target').value, '纯IP合集');
        assert.match(resultText(), /纯IP合集/);
        assertClean();
    }

    // 4. DIG failure recovery, retry and non-leakage of raw sensitive payloads / URLs / storage.
    {
        const {win, doc, u, byText, setInput, assertClean} = setup('#dig');
        u.state.sampleDns = undefined;
        setInput('ss_basic_dig_opt_usr', 'video.example');
        byText('执行 DIG').click();
        await next();
        assert.match(doc.body.textContent, /回执不可用/);
        assert.doesNotMatch(doc.body.textContent, /加载 DNS|应用 DNS/);

        u.state.sampleDns = () => Promise.resolve({schema: 1, kind: 'wrong', token: 'SECRET_TOKEN'});
        byText('重新查询').click();
        await next();
        assert.match(doc.body.textContent, /响应不可验证/);
        assert.ok(doc.body.textContent.indexOf('SECRET_TOKEN') < 0);
        assert.ok(win.location.hash.indexOf('SECRET_TOKEN') < 0);

        u.state.sampleDns = () => Promise.resolve({schema: 1, kind: 'dns-sample', group: 'custom', type: 'A', writes: 0,
            loadedRevision: 12, sampledAt: Math.floor(Date.now() / 1000), upstream: 'external', plan: '1',
            count: 1, elapsedMs: 41, result: 'ok'});
        byText('重新查询').click();
        await next();
        assert.match(doc.body.textContent, /有应答/);
        assert.match(doc.body.textContent, /41 ms/);
        assert.doesNotMatch(doc.body.textContent, /SECRET_TOKEN/);
        assertClean();
    }

    // 5. Executor runtime observation failure is categorized on #diag, never reported as healthy Xray.
    {
        const {win, doc, u, byText, assertClean} = setup('#diag');
        win.Fss4Transport = {observe: () => Promise.reject(new Error('ws://secret-host/token=SECRET'))};
        win.Fss4Overview = {runtimeReadback: () => null};
        u.render();
        byText('检查路径').click();
        byText('读取运行状态').click();
        await next();
        assert.match(doc.body.textContent, /执行失败/);
        assert.doesNotMatch(doc.body.textContent, /SECRET|secret-host/);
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
        assert.match(rulesEnv.doc.body.textContent, /分流与出口/);
        rulesEnv.assertClean();
    }

    console.log('tests/fss4_ux_rule_diag_pr4.js: PR4 rule source, context diagnostics, hit evidence and failure taxonomy passed');
}

run().catch(err => { console.error(err); process.exitCode = 1; });

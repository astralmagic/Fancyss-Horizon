#!/usr/bin/env node
/* ASP VM + DOM page tests for Issue #90 (#devices and #rtc).
 * Verifies:
 * - Static ASP wiring (fss4-acl.js BEFORE fss4-routes.js, fss4-network.js AFTER fss4-transport.js,
 *   mount divs with data-fss4-net-route, NEVER data-fss4-hash, zero static input/select/textarea added,
 *   UTF-8 BOM + LF, release comment stripping syntax safety, legacy functions intact)
 * - Exact ASP <script src="/res/fss4-*.js"> load order boots ALL fss4 scripts cleanly with zero uncaught errors
 * - Fail-closed unknown / DEPENDENCY_MISSING behavior when Fss4Acl is absent
 * - Fresh install / empty DBus opens cleanly with ZERO auto-loaded demo fixtures
 * - win.db_acl hydration & Fss4Nav history.pushState/replaceState route transitions
 * - #devices and #rtc DOM rendering via createElement/textContent only (zero .innerHTML, zero inline onclick)
 * - Hidden-control value preservation, stale UID fix (#4 -> missing #8), mode/ingress round-trip without scope expansion
 * - Quick settings (saved/draft/loaded), Dual-DNS conflicts, single-node entry, device priority & binding basis
 * - XSS literal textContent, secret redaction (including device names, node labels & remarks), unique DOM IDs, Lite/Full parity.
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const ASP_BUF = fs.readFileSync(ASP_PATH);
const ASP = ASP_BUF.toString('utf8');
const TXN_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'), 'utf8');
const REFS_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js'), 'utf8');
const NET_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-network.js'), 'utf8');
const NavMod = require(path.join(ROOT, 'fancyss', 'res', 'fss4-nav.js'));
const NavTest = require('./fss4_nav.js');

// 1. Static ASP & hygiene assertions
assert.ok(ASP_BUF[0] === 0xef && ASP_BUF[1] === 0xbb && ASP_BUF[2] === 0xbf, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.equal(ASP.includes('\r\n'), false, 'Module_shadowsocks.asp must use LF line endings');
assert.equal((ASP.match(/src="\/res\/fss4-acl\.js"/g) || []).length, 1, 'Module must load fss4-acl.js exactly once');
assert.equal((ASP.match(/src="\/res\/fss4-network\.js"/g) || []).length, 1, 'Module must load fss4-network.js exactly once');

const aclIdx = ASP.indexOf('src="/res/fss4-acl.js"');
const routesIdx = ASP.indexOf('src="/res/fss4-routes.js"');
assert.ok(aclIdx > 0 && routesIdx > aclIdx, 'fss4-acl.js MUST load BEFORE fss4-routes.js in Module_shadowsocks.asp');

const transportTag = '<script language="JavaScript" type="text/javascript" src="/res/fss4-transport.js"></script>';
const netTag = '<script language="JavaScript" type="text/javascript" src="/res/fss4-network.js"></script>';
const tIdx = ASP.indexOf(transportTag);
const nIdx = ASP.indexOf(netTag);
const dnsServersIdx = ASP.indexOf('src="/res/dns_servers.json.js"');
assert.ok(tIdx > 0 && nIdx > tIdx && nIdx < dnsServersIdx, 'fss4-network.js must load after fss4-transport.js and before dns_servers.json.js');

assert.ok(ASP.includes('id="fss4-network-root"'), '#fss4-network-root missing');
assert.ok(ASP.includes('id="fss4-net-devices"') && ASP.includes('data-fss4-net-route="devices"'), '#fss4-net-devices mount missing');
assert.ok(ASP.includes('id="fss4-net-rtc"') && ASP.includes('data-fss4-net-route="rtc"'), '#fss4-net-rtc mount missing');
assert.ok(!/id="fss4-net-(?:devices|rtc)"[^>]*data-fss4-hash/.test(ASP), 'network mount containers must NEVER carry data-fss4-hash');
assert.ok(ASP.includes('fss4_network_sync_from_dbus'), 'get_dbus_data hook fss4_network_sync_from_dbus missing');

// Verify ZERO static <input>/<select>/<textarea> inside #fss4-network-root block (preserves #93 330/308 control audit)
const rootBlockMatch = ASP.match(/<div id="fss4-network-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlockMatch, 'fss4-network-root block not found');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlockMatch[0]), 'fss4-network-root must not contain static input/select/textarea tags');

// Legacy 3.6.10 functions must stay intact!
for (const legacyFn of ['function refresh_acl_table(', 'function sync_ipv6_proxy_ui(', 'function refresh_webrtc_node_options(']) {
    assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 function must remain intact: ' + legacyFn);
}

const cssMatch = ASP.match(/<style type="text\/css">([\s\S]*?fss4-net-mount[\s\S]*?)<\/style>/);
assert.ok(cssMatch, 'network CSS block missing');
assert.ok(cssMatch[1].includes('@media (max-width: 760px)'), '760px media query missing for network mount');
assert.ok(cssMatch[1].includes('overflow-wrap') && cssMatch[1].includes('word-break'), 'long text wrapping missing');
assert.ok(!/fss4-net-[^{]*\{[^}]*width:\s*([89]\d\d|\d{4,})px/.test(cssMatch[1]), 'fixed width > 760px on network mount');

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-network-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, 'fss4-network-page-script missing');
const bootSrc = scriptMatch[1];
assert.ok(!bootSrc.includes('innerHTML'), 'bootstrap script must not use innerHTML');
assert.ok(!bootSrc.includes('<%'), 'bootstrap script must not use ASP server tags');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|save_failover|refresh_acl_table)\s*\(/.test(bootSrc), 'bootstrap must not invoke legacy write functions');
new vm.Script(bootSrc, {filename: 'fss4-network-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-network-page-script.release.js'});

// Extract exact ordered /res/fss4-*.js script list from ASP!
const ASP_FSS4_SCRIPTS = Array.from(ASP.matchAll(/src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.ok(ASP_FSS4_SCRIPTS.indexOf('fss4-acl.js') !== -1 && ASP_FSS4_SCRIPTS.indexOf('fss4-acl.js') < ASP_FSS4_SCRIPTS.indexOf('fss4-routes.js'),
    'exact ASP script order must place fss4-acl.js before fss4-routes.js');

// 2. Strict Fake DOM (forbids innerHTML reads/writes!)
class FakeElement {
    constructor(doc, tag) {
        this.ownerDocument = doc;
        this.tagName = String(tag).toLowerCase();
        this.childNodes = [];
        this.parentNode = null;
        this.style = {};
        this.attributes = {};
        this.className = '';
        this._text = '';
        this._listeners = {};
        this.type = '';
        this.checked = false;
        this.disabled = false;
        this.value = '';
    }
    get firstChild() { return this.childNodes[0] || null; }
    set textContent(v) { this._text = String(v); this.childNodes = []; }
    get textContent() {
        if (this.childNodes.length) return this.childNodes.map(c => c.textContent).join('') + (this._text || '');
        return this._text || '';
    }
    set innerHTML(_) { throw new Error('innerHTML assignment is forbidden'); }
    get innerHTML() { throw new Error('innerHTML read is forbidden'); }
    appendChild(ch) {
        if (ch.parentNode) ch.parentNode.removeChild(ch);
        ch.parentNode = this;
        this.childNodes.push(ch);
        return ch;
    }
    removeChild(ch) {
        const i = this.childNodes.indexOf(ch);
        if (i !== -1) this.childNodes.splice(i, 1);
        ch.parentNode = null;
        return ch;
    }
    setAttribute(k, v) { this.attributes[k] = String(v); }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
    addEventListener(type, fn) {
        if (!this._listeners[type]) this._listeners[type] = [];
        this._listeners[type].push(fn);
    }
    dispatch(type) {
        for (const fn of (this._listeners[type] || []).slice()) fn({type, target: this});
    }
    click() {
        if (this.disabled) return;
        this.dispatch('click');
    }
}

class FakeDocument {
    constructor() {
        this.byId = Object.create(null);
        this.listeners = {};
    }
    createElement(tag) { return new FakeElement(this, tag); }
    getElementById(id) { return this.byId[id] || null; }
    addEventListener(type, fn) { (this.listeners[type] || (this.listeners[type] = [])).push(fn); }
    emit(type) { for (const fn of (this.listeners[type] || [])) fn({type}); }
    register(id, tag = 'div') {
        const el = new FakeElement(this, tag);
        el.setAttribute('id', id);
        this.byId[id] = el;
        return el;
    }
}

function walk(el, fn) {
    fn(el);
    for (const c of el.childNodes.slice()) walk(c, fn);
}
function findAll(root, pred) {
    const out = [];
    walk(root, el => { if (pred(el)) out.push(el); });
    return out;
}
function findField(root, fieldName) {
    const matches = findAll(root, el => el.getAttribute('data-fss4-net-field') === fieldName);
    assert.ok(matches.length > 0, 'field control not found: ' + fieldName);
    return matches[0];
}

const SECRET_PW = 'S3cr3t-Net-Pass!2026';
const SECRET_URL = 'https://sub.invalid/network-secret-token-8899';
const SECRET_DEV_NAME = 'SecretDevToken!77';
const SECRET_NODE_LABEL = 'SecretNodeLabel!88';
const SECRET_REMARK = 'SecretRuleRemark!99';

function makePageSandbox({pkgType = 'full', hash = '', navEnabled = false, dbSs = null, dbFss = null, dbAcl = null, loadExactAspScripts = true} = {}) {
    const doc = new FakeDocument();
    for (let i = 0; i <= 10; i++) {
        const t = doc.register('tablet_' + i);
        t.style.display = i === 0 ? 'block' : 'none';
    }
    doc.register('apply_button').style.display = 'block';
    doc.register('ss_failover_save').style.display = 'block';
    const nRoot = doc.register('fss4-network-root');
    nRoot.style.display = 'none';
    const nDev = doc.register('fss4-net-devices');
    nDev.setAttribute('data-fss4-net-route', 'devices');
    nDev.style.display = 'none';
    const nRtc = doc.register('fss4-net-rtc');
    nRtc.setAttribute('data-fss4-net-route', 'rtc');
    nRtc.style.display = 'none';
    nRoot.appendChild(nDev);
    nRoot.appendChild(nRtc);

    if (navEnabled) {
        // Canonical Fss4Nav pages only; retired classic pages (net-ingress / webrtc / acl) are never registered.
        for (const canonicalId of ['fss4-page-device-access', 'fss4-page-network-family']) {
            const pageEl = doc.register(canonicalId, 'section');
            const card = doc.createElement('div');
            card.className = 'fss4-page-card';
            pageEl.appendChild(card);
        }
    }

    let legacyCalls = 0;
    const legacy = () => { legacyCalls++; throw new Error('legacy write called'); };
    const winListeners = {};
    const navCalls = [];
    const loc = {hash};
    const hist = {
        pushState(st, title, url) {
            if (typeof url === 'string' && url.includes('#')) loc.hash = url.slice(url.indexOf('#'));
        },
        replaceState(st, title, url) {
            if (typeof url === 'string' && url.includes('#')) loc.hash = url.slice(url.indexOf('#'));
        },
    };
    const defaultDbSs = {
        ss_basic_mode: '7',
        ss_basic_shunt_ingress_mode: '2',
        ss_basic_proxy_ipv6: '1',
        ss_basic_proxy_ipv6_outbound: 'follow',
        ss_basic_node_ipv4_only: '0',
        ss_basic_block_webrtc: '1',
        ss_basic_block_webrtc_action: 'proxy',
        ss_basic_block_webrtc_node: '4',
        ss_basic_block_webrtc_ports: 'common',
        ss_basic_block_webrtc_ipv6: '1',
        ss_basic_password: SECRET_PW,
        ss_basic_subscription_url: SECRET_URL,
    };
    const sandbox = {
        console,
        document: doc,
        location: loc,
        history: hist,
        addEventListener(type, fn) { (winListeners[type] || (winListeners[type] = [])).push(fn); },
        emitWindow(type) { for (const fn of (winListeners[type] || []).slice()) fn({type}); },
        PKG_TYPE: pkgType,
        PKG_ARCH: 'hnd_v8',
        db_ss: dbSs !== null ? dbSs : defaultDbSs,
        db_fss: dbFss !== null ? dbFss : {},
        db_acl: dbAcl !== null ? dbAcl : {},
        push_data: legacy, push_data_ws: legacy, dummy_script: legacy, save: legacy,
        fetch: legacy, XMLHttpRequest: function() { return {open: legacy, send: legacy}; },
        setTimeout, clearTimeout, JSON, Object, Array, String, Number, Boolean, Date, RegExp, Math, Error, isFinite,
    };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    vm.createContext(sandbox);

    if (loadExactAspScripts) {
        // Load EVERY /res/fss4-*.js script in the EXACT order declared in Module_shadowsocks.asp!
        for (const fname of ASP_FSS4_SCRIPTS) {
            const fullPath = path.join(ROOT, 'fancyss', 'res', fname);
            vm.runInContext(fs.readFileSync(fullPath, 'utf8'), sandbox, {filename: fname});
        }
    } else {
        // Negative partial-bundle test: omit Fss4Acl and Fss4Routes to prove Fail-Closed unknown behavior!
        vm.runInContext(TXN_SRC, sandbox, {filename: 'fss4-txn.js'});
        vm.runInContext(REFS_SRC, sandbox, {filename: 'fss4-refs.js'});
        vm.runInContext(NET_SRC, sandbox, {filename: 'fss4-network.js'});
    }

    if (navEnabled) {
        sandbox.is_fss4_nav_enabled = () => true;
        // Preserve real Fss4Nav.resolveRoute while recording navigateHash(fullHash) calls cleanly!
        const realNav = sandbox.Fss4Nav;
        sandbox.Fss4Nav = {
            isEnabled: () => true,
            resolveRoute: realNav ? realNav.resolveRoute : null,
            navigateHash: (fullHash) => {
                const resolved = realNav && typeof realNav.resolveRoute === 'function' ? realNav.resolveRoute(fullHash) : null;
                navCalls.push({hash: fullHash, resolved});
            },
        };
    }
    vm.runInContext(bootSrc, sandbox, {filename: 'fss4-network-page-script.js'});
    return {doc, sandbox, getLegacyCalls: () => legacyCalls, navCalls, dbBefore: JSON.stringify(sandbox.db_ss)};
}

function runChecks() {
    // 1. Exact ASP <script> boot order proves Fss4Acl, Fss4Routes, Fss4Refs, Fss4Network ALL boot cleanly!
    const pFresh = makePageSandbox({pkgType: 'full', hash: '', navEnabled: true, dbSs: {}, dbFss: {}, dbAcl: {}});
    assert.ok(pFresh.sandbox.Fss4Acl, 'Fss4Acl must boot cleanly from exact ASP script order');
    assert.ok(pFresh.sandbox.Fss4Routes, 'Fss4Routes must boot cleanly from exact ASP script order');
    assert.ok(pFresh.sandbox.Fss4Refs, 'Fss4Refs must boot cleanly from exact ASP script order');
    assert.ok(pFresh.sandbox.Fss4Network, 'Fss4Network must boot cleanly from exact ASP script order');

    // Review Fix #6: Fresh install / empty DBus MUST NOT auto-load demo fixtures on DOMContentLoaded!
    pFresh.doc.emit('DOMContentLoaded');
    const freshDevText = pFresh.doc.getElementById('fss4-net-devices').textContent;
    const freshRtcText = pFresh.doc.getElementById('fss4-net-rtc').textContent;
    for (const demoTok of ['HK-VLESS-02', 'JP-VLESS-04', 'TV客厅', 'Netflix']) {
        assert.ok(!freshDevText.includes(demoTok) && !freshRtcText.includes(demoTok),
            'fresh install / empty DBus must NEVER auto-load demo fixture: ' + demoTok);
    }
    assert.equal(pFresh.getLegacyCalls(), 0);

    // 2. Standalone mode with explicit useSampleFixtures: true
    const p = makePageSandbox({pkgType: 'full', hash: ''});
    p.sandbox.Fss4NetworkPage.init({useSampleFixtures: true});
    p.doc.emit('DOMContentLoaded');
    assert.equal(p.doc.getElementById('tablet_0').style.display, 'block', 'normal load must not switch legacy tabs');
    assert.equal(p.doc.getElementById('fss4-network-root').style.display, 'none');

    p.sandbox.Fss4NetworkPage.show('#devices');
    const devEl = p.doc.getElementById('fss4-net-devices');
    assert.equal(devEl.style.display, 'block');
    assert.equal(p.doc.getElementById('fss4-net-rtc').style.display, 'none');
    const devText = devEl.textContent;
    for (const tok of [
        'prediction_only', 'pending_verification',
        '快捷状态汇总（已保存 / 草稿 / 已加载）',
        '双 DNS 方案、A/AAAA 规则与冲突检查',
        '1. 节点域名仅解析 IPv4', '2. WAN6 运行状态', '3. 业务 IPv6 代理出口',
        '统一判定表规则顺序', 'statusProbe / statusProbe6',
        '优先级 #1', '绑定依据：',
        'TV客厅', '手机', '其他设备（默认规则）',
        '规则级 REJECT 与全局拦截分离', '定位 ACL 行（#acl）', '带入路径诊断（#diag）',
    ]) {
        assert.ok(devText.includes(tok), '#devices DOM missing: ' + tok);
    }
    assert.equal(findAll(devEl, el => Boolean(el.getAttribute('data-fss4-net-ipv6-row'))).length, 3, 'must render 3 separate IPv6/DNS rows');
    assert.equal(findAll(devEl, el => Boolean(el.getAttribute('data-fss4-net-quick'))).length, 5, 'must render 5 quick settings items');
    assert.ok(!devText.includes(SECRET_PW) && !devText.includes(SECRET_URL), 'secret leaked into #devices DOM');

    // Mode round-trip (7 -> 2 -> 7) and ingress switch (2 -> 5 -> 2) through DOM selects without scope expansion!
    const center = p.sandbox.Fss4NetworkPage.getCenter();
    const webrtcBefore = center.getWebrtcSummary().enabled;
    const aclCountBefore = center.getViewModel('devices').devices.length;
    const modeSel = findField(devEl, 'ss_basic_mode');
    modeSel.value = '2';
    modeSel.dispatch('change');
    assert.ok(devEl.textContent.includes('暂停状态'), 'single-node mode must show paused shunt preservation');
    assert.ok(devEl.textContent.includes('单节点策略入口'), 'single-node mode must render single-node policy entry');
    assert.equal(center.getViewModel('devices').devices.length, aclCountBefore, 'mode switch must not expand ACL');
    assert.equal(center.getWebrtcSummary().enabled, webrtcBefore, 'mode switch must not auto-toggle WebRTC');

    const ingSel = findField(devEl, 'ss_basic_shunt_ingress_mode');
    ingSel.value = '5';
    ingSel.dispatch('change');
    assert.equal(center.getIngressSummary().shuntIngress.draft, '5');
    findField(devEl, 'ss_basic_mode').value = '7';
    findField(devEl, 'ss_basic_mode').dispatch('change');
    assert.equal(center.getIngressSummary().shuntIngress.draft, '5', 'shunt ingress preserved across mode round-trip');
    findField(devEl, 'ss_basic_shunt_ingress_mode').value = '2';
    findField(devEl, 'ss_basic_shunt_ingress_mode').dispatch('change');
    assert.equal(center.getIngressSummary().shuntIngress.draft, '2');
    assert.equal(p.getLegacyCalls(), 0);
    assert.equal(JSON.stringify(p.sandbox.db_ss), p.dbBefore, 'DOM preview edits must never mutate db_ss');

    // Leaving #devices in standalone mode hides #fss4-network-root
    p.sandbox.location.hash = '#home';
    p.sandbox.emitWindow('hashchange');
    assert.equal(p.doc.getElementById('fss4-network-root').style.display, 'none');

    // 3. #rtc view: hidden-control value preservation, DHCPv6 546-547, call-impact warning & stale UID fix
    p.sandbox.Fss4NetworkPage.show('#rtc');
    const rtcEl = p.doc.getElementById('fss4-net-rtc');
    assert.equal(rtcEl.style.display, 'block');
    const rtcText = rtcEl.textContent;
    for (const tok of [
        '语音/视频', '3478–3481, 5349, 19302–19309', 'DNS (53)', 'DHCP (67-68)', 'DHCPv6 (546-547)', 'NTP (123)',
        '自动回退系统节点次数：0',
    ]) {
        assert.ok(rtcText.includes(tok), '#rtc DOM missing: ' + tok);
    }

    const nodeSel = findField(rtcEl, 'ss_basic_block_webrtc_node');
    nodeSel.value = '4';
    nodeSel.dispatch('change');
    assert.equal(center.getWebrtcSummary().draft.ss_basic_block_webrtc_node, '4');

    const actSel = findField(rtcEl, 'ss_basic_block_webrtc_action');
    actSel.value = 'reject';
    actSel.dispatch('change');
    const hiddenNodeRow = findAll(rtcEl, el => el.getAttribute('data-fss4-net-row') === 'webrtc-node-picker')[0];
    assert.equal(hiddenNodeRow.style.display, 'none', 'switching to reject must hide node picker');
    assert.equal(center.getWebrtcSummary().draft.ss_basic_block_webrtc_node, '4', 'hiding node picker must preserve stored node 4');
    assert.ok(rtcEl.textContent.includes('隐藏项已保留：原转发节点值 #4'), 'DOM must surface preserved hidden node value');

    const enChk = findField(rtcEl, 'ss_basic_block_webrtc');
    enChk.checked = false;
    enChk.dispatch('change');
    assert.equal(center.getWebrtcSummary().draft.ss_basic_block_webrtc_node, '4');
    assert.equal(center.getWebrtcSummary().draft.ss_basic_block_webrtc_action, 'reject');

    findField(rtcEl, 'ss_basic_block_webrtc').checked = true;
    findField(rtcEl, 'ss_basic_block_webrtc').dispatch('change');
    findField(rtcEl, 'ss_basic_block_webrtc_action').value = 'proxy';
    findField(rtcEl, 'ss_basic_block_webrtc_action').dispatch('change');
    assert.equal(findField(rtcEl, 'ss_basic_block_webrtc_node').value, '4');

    // Dynamic IDs NEVER collide with static ASP control IDs and are unique across multiple mounts!
    const staticAspIds = new Set(['ss_basic_block_webrtc', 'ss_basic_block_webrtc_action', 'ss_basic_block_webrtc_node', 'ss_basic_block_webrtc_ports', 'ss_basic_block_webrtc_ipv6', 'ss_basic_mode', 'ss_basic_shunt_ingress_mode']);
    const rtcIds = findAll(rtcEl, el => Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
    for (const id of rtcIds) assert.ok(!staticAspIds.has(id), 'dynamic ID must not collide with static ASP ID: ' + id);
    const mA = p.doc.createElement('div'), mB = p.doc.createElement('div');
    const hA = p.sandbox.Fss4Network.mountNetwork(mA, {document: p.doc, center, route: 'rtc'});
    const hB = p.sandbox.Fss4Network.mountNetwork(mB, {document: p.doc, center, route: 'rtc'});
    const idsA = findAll(mA, el => Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
    const idsB = findAll(mB, el => Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
    for (const idA of idsA) assert.ok(!idsB.includes(idA), 'duplicate ID across mounts: ' + idA);
    hA.unmount();
    hB.unmount();

    // 4. #84 Fss4Nav integration: win.db_acl hydration, history.pushState transition hook, XSS & FULL secret redaction!
    const pNav = makePageSandbox({
        pkgType: 'lite',
        hash: '#home',
        navEnabled: true,
        dbSs: {
            ss_basic_mode: '7',
            ss_basic_shunt_ingress_mode: '5',
            ss_basic_proxy_ipv6: '1',
            ss_basic_proxy_ipv6_outbound: 'follow',
            ss_basic_node_ipv4_only: '1',
            ss_basic_block_webrtc: '1',
            ss_basic_block_webrtc_action: 'proxy',
            ss_basic_block_webrtc_node: '7',
            ss_basic_block_webrtc_ports: 'all',
            ss_basic_block_webrtc_ipv6: '0',
            ssconf_basic_node: '2',
            ssconf_basic_type_2: '4',
            ssconf_basic_name_2: `Lite-VLESS-2 ${SECRET_NODE_LABEL}`,
            ssconf_basic_type_7: '7',
            ssconf_basic_name_7: `Lite-TUIC-7 ${SECRET_NODE_LABEL}`,
            ss_basic_shunt_rules: JSON.stringify([{id: 'r_rej', enabled: 1, target_node_id: '2', ipv6_mode: 'reject', domains: ['x.invalid'], remark: `Rem ${SECRET_REMARK}`}]),
            ss_basic_password: SECRET_PW,
        },
        dbFss: {},
        dbAcl: {},
    });
    pNav.doc.emit('DOMContentLoaded');
    pNav.sandbox.Fss4NetworkPage.init({recreate: true, secrets: [SECRET_DEV_NAME, SECRET_NODE_LABEL, SECRET_REMARK]});
    pNav.sandbox.fss4_network_sync_from_dbus();

    // Simulate on-demand /_api/ss_acl populating win.db_acl, then Fss4Nav navigating via history.pushState!
    pNav.sandbox.db_acl = {
        ss_acl_match_1: 'ip_mac',
        ss_acl_ip_1: '192.0.2.26',
        ss_acl_mac_1: '02:00:00:00:00:26',
        ss_acl_name_1: `<img src=x onerror=alert(1)> ${SECRET_DEV_NAME}`,
        ss_acl_mode_1: '7',
        ss_acl_port_1: '443',
    };
    pNav.sandbox.fss4_network_sync_from_dbus();
    pNav.sandbox.history.pushState({}, '', '#devices');

    const canonicalDevPage = pNav.doc.getElementById('fss4-page-device-access');
    const canonicalNetPage = pNav.doc.getElementById('fss4-page-network-family');
    assert.ok(canonicalDevPage && canonicalNetPage, 'canonical workbench containers must be present');
    for (const retiredId of ['fss4-page-net-ingress', 'fss4-page-webrtc', 'fss4-page-acl', 'fss4-page-rtc']) {
        assert.equal(pNav.doc.getElementById(retiredId), null, 'retired classic container must not exist: ' + retiredId);
    }
    // Legacy inline isNavHosted() still queries retired classic ids, so it is false on the 13-page IA;
    // the module renders into its own route containers (#fss4-net-devices / #fss4-net-rtc).
    assert.equal(pNav.sandbox.Fss4NetworkPage.isNavHosted(), false, 'legacy classic inline host check must be false without retired containers');
    const ingPage = pNav.doc.getElementById('fss4-net-devices');
    pNav.sandbox.Fss4NetworkPage.show('#devices');
    assert.equal(ingPage.style.display, 'block');
    assert.equal(pNav.doc.getElementById('fss4-network-root').style.display, 'block', 'module root visible when rendering directly');

    // Verify db_acl row arrived via DBus hydration, XSS stays literal textContent, and ALL secrets redacted in both views!
    const navCenter = pNav.sandbox.Fss4NetworkPage.getCenter();
    const navDevVm = navCenter.getViewModel('devices');
    assert.equal(navDevVm.storageSchema, 1, 'live Schema 1 must not be overwritten to Schema 2');
    assert.equal(navDevVm.edition, 'lite');
    assert.ok(navDevVm.devices.some(d => d.id === 'acl_1'), 'win.db_acl row must be hydrated into #devices');
    assert.equal(navDevVm.webrtc.binding.status, 'invalid');
    assert.equal(navDevVm.webrtc.binding.reasonCode, 'ACTIVE_UNSUPPORTED');
    assert.equal(navDevVm.webrtc.autoFallbackToSystemCount, 0);
    assert.ok(ingPage.textContent.includes('<img src=x onerror=alert(1)>'), 'XSS payload rendered only as literal textContent');
    assert.equal(findAll(ingPage, el => el.tagName === 'img' || el.tagName === 'script').length, 0, 'XSS created DOM element');

    const rtcPage = pNav.doc.getElementById('fss4-net-rtc');
    pNav.sandbox.Fss4NetworkPage.show('#rtc');
    assert.equal(rtcPage.style.display, 'block');
    assert.ok(rtcPage.textContent.length > 0, '#rtc module view must render content directly');
    const combinedDom = ingPage.textContent + rtcPage.textContent;
    for (const sec of [SECRET_PW, SECRET_DEV_NAME, SECRET_NODE_LABEL, SECRET_REMARK]) {
        assert.ok(!combinedDom.includes(sec), 'DOM leaked secret: ' + sec);
    }
    pNav.sandbox.Fss4NetworkPage.show('#devices');

    // Clicking ACL locate & #diag handoff buttons serialize query params onto hash for real Fss4Nav.navigateHash!
    const aclLocateBtn = findAll(ingPage, el => el.tagName === 'button' && el.getAttribute('data-fss4-net-action') === 'locate-acl')[0];
    assert.ok(aclLocateBtn);
    aclLocateBtn.click();
    const aclNavCall = pNav.navCalls[pNav.navCalls.length - 1];
    assert.ok(aclNavCall.hash.startsWith('#acl?'), 'ACL locate must serialize query params onto hash: ' + aclNavCall.hash);
    assert.ok(aclNavCall.hash.includes('field=ss_acl_match_1') && aclNavCall.hash.includes('focus=ss_acl_row_1'), aclNavCall.hash);
    assert.equal(aclNavCall.resolved.pageId, 'device-access');
    assert.equal(aclNavCall.resolved.canonicalHash, '#devices');
    assert.equal(aclNavCall.resolved.params.field, 'ss_acl_match_1', 'real Fss4Nav.resolveRoute must preserve field param');
    // Legacy #acl mapping folds focus into field (field=ss_acl_match_1 wins), so no separate focus param remains.
    assert.equal(aclNavCall.resolved.params.focus, undefined);

    const devicesResolved = pNav.sandbox.Fss4Nav.resolveRoute('#devices');
    assert.equal(devicesResolved.pageId, 'device-access');
    assert.equal(devicesResolved.canonicalHash, '#devices');
    const rtcResolved = pNav.sandbox.Fss4Nav.resolveRoute('#rtc');
    assert.equal(rtcResolved.pageId, 'network-family');
    assert.equal(rtcResolved.canonicalHash, '#network');
    assert.equal(rtcResolved.params.focus, 'rtc', '#rtc legacy mapping must preserve focus=rtc');

    const handoffBtn = findAll(ingPage, el => el.tagName === 'button' && el.getAttribute('data-fss4-net-action') === 'handoff-diag')[0];
    assert.ok(handoffBtn);
    handoffBtn.click();
    const diagNavCall = pNav.navCalls[pNav.navCalls.length - 1];
    assert.ok(diagNavCall.hash.startsWith('#diag?'), 'diag handoff must serialize query params onto hash: ' + diagNavCall.hash);
    assert.ok(diagNavCall.hash.includes('device=acl_1') && diagNavCall.hash.includes('family=4') && diagNavCall.hash.includes('source=devices'), diagNavCall.hash);
    assert.equal(diagNavCall.resolved.pageId, 'diag-path');
    assert.equal(diagNavCall.resolved.canonicalHash, '#diag');
    assert.equal(diagNavCall.resolved.params.source, 'devices');
    assert.equal(diagNavCall.resolved.params.device, 'acl_1');
    assert.equal(diagNavCall.resolved.params.family, '4');

    // In-place win.db_acl edit with UNCHANGED key count (mode 7 -> 0) MUST refresh #devices on DBus sync + show!
    assert.equal(pNav.sandbox.Fss4NetworkPage.getCenter().getViewModel('devices').devices.find(d => d.id === 'acl_1').ipv4.mode, 7);
    pNav.sandbox.db_acl.ss_acl_mode_1 = '0';
    pNav.sandbox.fss4_network_sync_from_dbus();
    pNav.sandbox.Fss4NetworkPage.show('#devices');
    assert.equal(
        pNav.sandbox.Fss4NetworkPage.getCenter().getViewModel('devices').devices.find(d => d.id === 'acl_1').ipv4.mode,
        0,
        'in-place win.db_acl value change with unchanged key count must refresh view model on DBus sync'
    );
    assert.ok(ingPage.textContent.length > 0, '#devices DOM must stay rendered after refresh');
    assert.equal(JSON.stringify(pNav.sandbox.db_ss), pNav.dbBefore, 'navigation, rendering & DBus hydration must never mutate db_ss');
    assert.equal(pNav.getLegacyCalls(), 0);

    // 5. Negative test (Review Fix #1): omitting Fss4Acl MUST fail closed with unknown / DEPENDENCY_MISSING in DOM!
    const pMissing = makePageSandbox({pkgType: 'full', hash: '#devices', navEnabled: true, loadExactAspScripts: false});
    pMissing.doc.emit('DOMContentLoaded');
    pMissing.sandbox.fss4_network_sync_from_dbus();
    const missDevEl = pMissing.doc.getElementById('fss4-net-devices');
    assert.ok(missDevEl.textContent.includes('DEPENDENCY_MISSING'), 'missing Fss4Acl must render explicit Fail-Closed DEPENDENCY_MISSING notice');
    assert.ok(missDevEl.textContent.includes('unknown'), 'missing Fss4Acl must mark evidence as unknown');
    assert.equal(pMissing.sandbox.Fss4NetworkPage.getCenter().getViewModel('devices').devices.length, 0);
    assert.equal(pMissing.getLegacyCalls(), 0);

    // 6. Unmount cleanup
    assert.equal(p.sandbox.Fss4NetworkPage.unmount(), true);
    assert.equal(devEl.childNodes.length, 0);
    assert.equal(p.getLegacyCalls(), 0);

    // 7. Real Fss4Nav controller: 13 canonical page containers only; legacy hashes activate canonical pages.
    assert.equal(NavMod.PAGES.length, 13, 'Fss4Nav must expose exactly 13 canonical pages');
    const realNavFix = NavTest.buildFixture({edition: 'full', hash: '#acl?field=ss_acl_match_1&focus=ss_acl_row_1'});
    realNavFix.win.is_fss4_nav_enabled = () => true;
    realNavFix.ctrl.start();
    assert.equal(realNavFix.ctrl.getDiagnostics().activePageId, 'device-access', 'real Fss4Nav starts #acl on canonical device-access');
    assert.ok(realNavFix.doc.getElementById('fss4-page-device-access'), 'real Fss4Nav creates #fss4-page-device-access');
    assert.ok(realNavFix.doc.getElementById('fss4-page-network-family'), 'real Fss4Nav creates #fss4-page-network-family');
    for (const retiredId of ['fss4-page-net-ingress', 'fss4-page-webrtc', 'fss4-page-acl', 'fss4-page-rtc']) {
        assert.equal(realNavFix.doc.getElementById(retiredId), null, 'real Fss4Nav must NOT create retired classic container: ' + retiredId);
    }
    realNavFix.ctrl.navigateHash('#rtc');
    assert.equal(realNavFix.ctrl.getDiagnostics().activePageId, 'network-family', 'real Fss4Nav routes #rtc to network-family');
    realNavFix.ctrl.stop();
}

runChecks();
console.log('tests/fss4_page_network.js: all checks passed');

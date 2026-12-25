// Page mount, DOM safety, #84 Fss4Nav integration, live DBus hydration and interaction tests for Issue #92 PR1.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const ASP = fs.readFileSync(path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp'), 'utf8');
const TXN_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'), 'utf8');
const MAINT_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-maintenance.js'), 'utf8');
const SHUNT_MANIFEST_SRC = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'shunt_manifest.json.js'), 'utf8');

// Static ASP integration checks.
assert.equal((ASP.match(/src="\/res\/fss4-txn\.js"/g) || []).length, 1, 'Module must load fss4-txn.js exactly once');
assert.equal((ASP.match(/src="\/res\/fss4-maintenance\.js"/g) || []).length, 1, 'Module must load fss4-maintenance.js exactly once');
assert.ok(ASP.includes('id="fss4-maint-main"') && ASP.includes('data-fss4-maint-route="main"'), '#main mount point with data-fss4-maint-route missing');
assert.ok(ASP.includes('id="fss4-maint-update"') && ASP.includes('data-fss4-maint-route="update"'), '#update mount point with data-fss4-maint-route missing');
assert.ok(!/id="fss4-maint-(?:main|update)"[^>]*data-fss4-hash/.test(ASP), 'maintenance mount containers must NEVER carry data-fss4-hash (prevents fss4-nav click hijack)');
assert.ok(ASP.includes('fss4_maint_sync_from_dbus'), 'get_dbus_data hook for fss4_maint_sync_from_dbus missing');

// Legacy action buttons must remain intact and unblocked.
for (const legacyFn of ['update_ss(', 'updatelist(1)', 'updatelist(2)', 'xray_binary_update', 'restore_ss_conf']) {
    assert.ok(ASP.includes(legacyFn), 'legacy action must remain intact in ASP: ' + legacyFn);
}

const styleMatch = ASP.match(/<style type="text\/css">([\s\S]*?fss4-maint-mount[\s\S]*?)<\/style>/);
assert.ok(styleMatch, 'maintenance CSS block missing');
const css = styleMatch[1];
assert.ok(css.includes('@media (max-width: 760px)'), '760px media query missing');
assert.ok(css.includes('overflow-wrap') || css.includes('word-break'), 'long text wrapping CSS missing');
assert.ok(!/fss4-maint-[^{]*\{[^}]*width:\s*([89]\d\d|\d{4,})px/.test(css), 'fixed width exceeding 760px on maintenance container');

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-maintenance-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, 'maintenance bootstrap script missing');
const bootSrc = scriptMatch[1];
assert.ok(!/\b(update_ss|updatelist|push_data|push_data_ws|dummy_script|restore_ss_conf)\s*\(/.test(bootSrc), 'bootstrap calls legacy write/update functions');
assert.ok(!bootSrc.includes('innerHTML'), 'bootstrap uses innerHTML');
assert.ok(!bootSrc.includes('<%'), 'bootstrap depends on ASP server tags');
new vm.Script(bootSrc, {filename: 'fss4-maintenance-page-script.js'});
const releaseStripped = bootSrc.split(/\r?\n/).filter(line => !/^\s*\/\//.test(line)).join('\n');
new vm.Script(releaseStripped, {filename: 'fss4-maintenance-page-script.release.js'});

assert.ok(!MAINT_SRC.includes('.innerHTML'), 'fss4-maintenance.js must never use innerHTML');
assert.ok(!/\b(update_ss|updatelist|push_data|dummy_script|restore_ss_conf)\s*\(/.test(MAINT_SRC), 'fss4-maintenance.js invokes legacy entry points');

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
        this.readyState = 'loading';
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
function domText(el) { return el.textContent; }
function findAll(root, pred) {
    const out = [];
    walk(root, el => { if (pred(el)) out.push(el); });
    return out;
}
function findButton(root, text) {
    const all = findAll(root, el => el.tagName === 'button' && el.textContent.includes(text));
    assert.ok(all.length > 0, `button not found containing ${JSON.stringify(text)}; buttons=` + findAll(root, el => el.tagName === 'button').map(b => b.textContent).join('|'));
    return all[0];
}

// Realistic non-MARKER secrets (with spaces, punctuation, short "e" / "id", Schema 2 fss_node_1).
const PW_REAL = 's3cr3t P@ss word!';
const URL_REAL = 'https://sub.invalid/page-secret-token-7788';
const CUSTOM_REAL = 'Pr0d-Custom-Secret-554433';
const NODE2_SECRET = 'Node2-Reality-Pass Word!88';

function assertNoLeaks(text) {
    for (const m of [PW_REAL, URL_REAL, CUSTOM_REAL, NODE2_SECRET]) {
        assert.ok(!text.includes(m), 'DOM text leaked secret: ' + m);
    }
}

function makePageSandbox({pkgType = 'full', hash = '', navEnabled = false, dbSs = null, dbFss = null, includeManifest = false} = {}) {
    const doc = new FakeDocument();
    for (let i = 0; i <= 10; i++) {
        const t = doc.register('tablet_' + i);
        t.style.display = i === 0 ? 'block' : 'none';
    }
    doc.register('apply_button').style.display = 'block';
    doc.register('ss_failover_save').style.display = 'block';
    const mRoot = doc.register('fss4-maintenance-root');
    mRoot.style.display = 'none';
    const mMain = doc.register('fss4-maint-main');
    mMain.setAttribute('data-fss4-maint-route', 'main');
    mMain.style.display = 'none';
    const mUpd = doc.register('fss4-maint-update');
    mUpd.setAttribute('data-fss4-maint-route', 'update');
    mUpd.style.display = 'none';
    mRoot.appendChild(mMain);
    mRoot.appendChild(mUpd);

    if (navEnabled) {
        const pTxn = doc.register('fss4-page-txn-records', 'section');
        const pTxnCard = doc.createElement('div');
        pTxnCard.className = 'fss4-page-card';
        pTxn.appendChild(pTxnCard);
        const pUpd = doc.register('fss4-page-versions-rules', 'section');
        const pUpdCard = doc.createElement('div');
        pUpdCard.className = 'fss4-page-card';
        pUpd.appendChild(pUpdCard);
    }

    let legacyCalls = 0;
    const legacy = () => { legacyCalls++; throw new Error('legacy write called'); };
    const $fn = function() { return {on() {}, off() {}, hide() {}, show() {}, trigger() {}, removeClass() {}, addClass() {}, hasClass() { return false; }, is() { return false; }}; };
    $fn.ajax = legacy;
    const winListeners = {};
    const defaultDbSs = {
        ss_basic_rule_update: '1', ss_basic_rule_update_time: '7',
        ss_basic_gfwlist_update: '1', ss_basic_chnroute_update: '1', ss_basic_chnlist_update: '0',
        ss_basic_password: PW_REAL, ss_basic_subscription_url: URL_REAL,
        ss_basic_version_local: '3.6.10', ss_basic_xray_version: 'v25.1.1',
        fss_data_schema: '2',
    };
    const sandbox = {
        console,
        document: doc,
        location: {hash},
        addEventListener(type, fn) { (winListeners[type] || (winListeners[type] = [])).push(fn); },
        emitWindow(type) { for (const fn of (winListeners[type] || []).slice()) fn({type}); },
        PKG_TYPE: pkgType,
        PKG_ARCH: 'hnd_v8',
        db_ss: dbSs !== null ? dbSs : defaultDbSs,
        db_fss: dbFss !== null ? dbFss : {},
        $: $fn, jQuery: $fn,
        update_ss: legacy, updatelist: legacy, push_data: legacy, push_data_ws: legacy,
        dummy_script: legacy, restore_ss_conf: legacy,
        fetch: legacy, XMLHttpRequest: function() { return {open: legacy, send: legacy, setRequestHeader: legacy}; },
        setTimeout, clearTimeout, Promise, JSON, Object, Array, String, Number, Boolean, Date, RegExp, Math, Error, isFinite,
    };
    if (navEnabled) {
        sandbox.is_fss4_nav_enabled = () => true;
        sandbox.Fss4Nav = {isEnabled: () => true};
    }
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    vm.createContext(sandbox);
    if (includeManifest) vm.runInContext(SHUNT_MANIFEST_SRC, sandbox, {filename: 'shunt_manifest.json.js'});
    vm.runInContext(TXN_SRC, sandbox, {filename: 'fss4-txn.js'});
    vm.runInContext(MAINT_SRC, sandbox, {filename: 'fss4-maintenance.js'});
    vm.runInContext(bootSrc, sandbox, {filename: 'page-bootstrap.js'});
    return {doc, sandbox, getLegacyCalls: () => legacyCalls, dbBefore: JSON.stringify(sandbox.db_ss), winListeners};
}

async function flush() {
    await new Promise(r => setTimeout(r, 15));
}

async function runPageChecks() {
    // 1. Default sample-fixture page interaction & DOM safety checks.
    const p = makePageSandbox({pkgType: 'full', hash: ''});
    p.sandbox.Fss4MaintenancePage.init({useSampleFixtures: true});
    p.doc.emit('DOMContentLoaded');
    assert.ok(p.sandbox.Fss4MaintenancePage.getHandle('#main'), 'main handle initialized');
    assert.ok(p.sandbox.Fss4MaintenancePage.getHandle('#update'), 'update handle initialized');
    assert.equal(p.doc.getElementById('tablet_0').style.display, 'block', 'normal page load must not switch tabs');
    assert.equal(p.doc.getElementById('fss4-maint-main').style.display, 'none');
    assert.equal(p.getLegacyCalls(), 0);
    assert.equal(JSON.stringify(p.sandbox.db_ss), p.dbBefore);

    // 2. Show #main: four states, XSS literal textContent, realistic secret redaction.
    const mainHandle = p.sandbox.Fss4MaintenancePage.show('#main');
    const mainEl = p.doc.getElementById('fss4-maint-main');
    assert.equal(mainEl.style.display, 'block');
    assert.equal(p.doc.getElementById('fss4-maint-update').style.display, 'none');
    assert.equal(p.doc.getElementById('tablet_0').style.display, 'none');
    assert.equal(p.doc.getElementById('apply_button').style.display, 'none');
    const mainText = domText(mainEl);
    for (const token of ['saved_only', 'old_running', 'protected', 'unknown', '按原任务号查单', '人工对账入口', '保存版', '已加载版', '补偿']) {
        assert.ok(mainText.includes(token), 'main DOM missing ' + token);
    }

    const xssTask = mainHandle.center.recordTask({
        requestId: 'U_PAGE_XSS', state: 'unknown', savedRevision: 17, loadedRevision: null, bootId: 'B1', wanEpoch: 4, runEpoch: 9,
        components: {files: 'unknown'}, guardState: 'unknown', rollback: 'unavailable', nextAction: 'reconcile', failure: {code: 'XSS_CHECK', path: 'files'},
        object: '<img src=x onerror=alert(1)>',
        reason: '<script>alert(1)</script> ' + CUSTOM_REAL,
        stepLog: [`password="${PW_REAL}" ${CUSTOM_REAL} <b>bold</b> ` + '长日志'.repeat(400)],
        log: `url=${URL_REAL}\n<script>window.bad=1</script>`,
    }, {secrets: [CUSTOM_REAL]});
    assert.ok(xssTask);
    mainHandle.render();
    const mainText2 = domText(mainEl);
    assertNoLeaks(mainText2);
    assert.ok(mainText2.includes('<img src=x onerror=alert(1)>'), 'HTML payload must appear only as literal textContent');
    assert.equal(findAll(mainEl, el => el.tagName === 'img' || el.tagName === 'script').length, 0, 'injected HTML created DOM elements');

    // Original query without production adapter -> zero writes, notice displayed.
    findButton(mainEl, '按原任务号查单').click();
    await flush();
    assert.ok(domText(mainEl).includes('未接入生产查询通道'));
    assert.equal(p.getLegacyCalls(), 0);

    // Recovery interaction through DOM buttons: preview -> schema direction current->snapshot -> independent irreversible confirm.
    findButton(mainEl, '恢复到草稿（先预览）').click();
    const prevText = domText(mainEl);
    assert.ok(prevText.includes('不可逆二进制项'));
    const normalConfirm = findButton(mainEl, '确认建立恢复草稿');
    assert.equal(normalConfirm.disabled, true);
    normalConfirm.click();
    assert.equal(mainHandle.center.getRecoveryDraft(), null);
    findButton(mainEl, '独立确认不可逆二进制项并建立草稿').click();
    const draft = mainHandle.center.getRecoveryDraft();
    assert.ok(draft && draft.draftCreated === true);
    assert.equal(draft.handoff.scope, 'backup.restore');
    assert.equal(draft.handoff.executed, false);
    assertNoLeaks(domText(mainEl));

    // Verify schema arrow direction in DOM: currentSchema(2) -> snapshotSchema(1) displays "schema 2→1"!
    const schemaArrowRoot = p.doc.createElement('div');
    const schemaCenter = p.sandbox.Fss4Maintenance.createMaintenanceCenter({
        recoveryPoints: [{snapshotId: 'R-S1', verified: true, savedRevision: 5, storageSchema: 1, kv: {ss_basic_mode: '2'}}],
        currentConfig: {savedRevision: 12, storageSchema: 2, kv: {fss_data_schema: '2', ss_basic_mode: '7'}},
    });
    const schemaMount = p.sandbox.Fss4Maintenance.mountMaintenance(schemaArrowRoot, {document: p.doc, center: schemaCenter, route: 'main'});
    schemaCenter.previewRecoveryDraft('R-S1');
    schemaMount.render();
    assert.ok(domText(schemaArrowRoot).includes('schema 2→1'), 'recovery preview must show currentSchema → snapshotSchema (2→1)');
    schemaMount.unmount();

    // Standalone fallback mode: navigating away from #main/#update MUST hide #fss4-maintenance-root!
    p.sandbox.location.hash = '#home';
    p.sandbox.emitWindow('hashchange');
    assert.equal(p.doc.getElementById('fss4-maintenance-root').style.display, 'none', 'leaving #main in standalone mode must hide maintenance root');
    assert.equal(p.doc.getElementById('fss4-maint-main').style.display, 'none');

    // 3. Switch to #update: resources, shunt package-only, schedule toggle, intents mutex & #126 scopes.
    const updHandle = p.sandbox.Fss4MaintenancePage.show('#update');
    const updEl = p.doc.getElementById('fss4-maint-update');
    assert.equal(updEl.style.display, 'block');
    const updText = domText(updEl);
    for (const token of ['插件', 'Xray 核心', 'GFWList', 'CHNList', 'CHNRoute', '分流素材', '随包更新', '本地版本', '可更新版本', '已下载版本', '已加载版本']) {
        assert.ok(updText.includes(token), 'update DOM missing ' + token);
    }
    const shuntCard = findAll(updEl, el => el.getAttribute('data-resource-key') === 'shunt')[0];
    assert.ok(shuntCard);
    assert.equal(findAll(shuntCard, el => el.tagName === 'button' && el.textContent.includes('更新')).length, 0);

    // Disable schedule -> controls hidden, selection retained.
    const selBefore = updHandle.center.getSchedule().selected.slice();
    const enBox = findAll(updEl, el => el.getAttribute('data-fss4-maint-field') === 'ss_basic_rule_update')[0];
    assert.ok(enBox, 'schedule checkbox uses data-fss4-maint-field');
    enBox.checked = false;
    enBox.dispatch('change');
    const planWrap = findAll(updEl, el => el.className === 'fss4-maint-sched-plan')[0];
    assert.equal(planWrap.style.display, 'none');
    assert.deepEqual(Array.from(updHandle.center.getSchedule().selected), Array.from(selBefore));
    enBox.checked = true;
    enBox.dispatch('change');

    // Multiple mounts never create duplicate static DOM element IDs!
    const mRootA = p.doc.createElement('div');
    const mRootB = p.doc.createElement('div');
    const mountA = p.sandbox.Fss4Maintenance.mountMaintenance(mRootA, {document: p.doc, center: updHandle.center, route: 'update'});
    const mountB = p.sandbox.Fss4Maintenance.mountMaintenance(mRootB, {document: p.doc, center: updHandle.center, route: 'update'});
    mountA.render();
    mountB.render();
    const idsA = findAll(mRootA, el => Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
    const idsB = findAll(mRootB, el => Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
    assert.ok(idsA.length >= 2 && idsB.length >= 2);
    for (const idA of idsA) assert.ok(!idsB.includes(idA), 'multiple mounts must never create duplicate ID: ' + idA);
    mountA.unmount();
    mountB.unmount();

    // Save plan, manual rules, plugin, core intents with #126 scopes.
    updHandle.center.setScheduleDraft({selected: ['chnroute'], hour: 0, enabled: true});
    updHandle.render();
    findButton(updEl, '保存规则更新计划（独立预览）').click();
    assert.equal(updHandle.center.getActiveIntent().kind, 'save_plan');
    assert.equal(updHandle.center.getActiveIntent().scopeLabel, 'update.rulePlan');
    findButton(updEl, '取消意图预览（不写入任何配置）').click();

    findButton(updEl, '手动更新所选规则（独立预览）').click();
    assert.equal(updHandle.center.getActiveIntent().scopeLabel, 'update.rules');
    findButton(updEl, '取消意图预览（不写入任何配置）').click();

    findButton(updEl, '插件更新（独立意图预览）').click();
    assert.equal(updHandle.center.getActiveIntent().scopeLabel, 'update.package');
    findButton(updEl, '取消意图预览（不写入任何配置）').click();

    findButton(updEl, 'Xray 更新（独立意图预览）').click();
    assert.equal(updHandle.center.getActiveIntent().scopeLabel, 'update.core');
    findButton(updEl, '取消意图预览（不写入任何配置）').click();

    // 4. #84 Fss4Nav integration: mounts inside #fss4-page-txn-records & #fss4-page-versions-rules, zero competing hashchange hiding!
    const pNav = makePageSandbox({
        pkgType: 'full', hash: '#main', navEnabled: true, includeManifest: true,
        dbSs: {
            ss_basic_version_local: '3.6.10', ss_basic_xray_version: 'v25.3.6',
            ss_basic_mode: '2', ss_basic_password: PW_REAL,
            gfwlist_numbers: '5,642', chnroute_numbers: '5,728', chnroute_ips: '108,000,000', chnlist_numbers: '103,211',
            update_gfwlist: '2026-12-20', update_chnlist: '2026-12-20', update_chnroute: '2026-12-21',
        },
        dbFss: {
            fss_node_1: JSON.stringify({name: 'HK1', server: 'hk1.secret.test', password: NODE2_SECRET}),
        },
    });
    pNav.doc.emit('DOMContentLoaded');
    pNav.sandbox.fss4_maint_sync_from_dbus();
    const txnPage = pNav.doc.getElementById('fss4-page-txn-records');
    const updPage = pNav.doc.getElementById('fss4-page-versions-rules');
    const navMainEl = pNav.doc.getElementById('fss4-maint-main');
    const navUpdEl = pNav.doc.getElementById('fss4-maint-update');
    assert.equal(pNav.sandbox.Fss4MaintenancePage.isNavHosted(), true);
    assert.ok(findAll(txnPage, el => el === navMainEl).length === 1, '#fss4-maint-main must be mounted inside #fss4-page-txn-records');
    assert.ok(findAll(updPage, el => el === navUpdEl).length === 1, '#fss4-maint-update must be mounted inside #fss4-page-versions-rules');
    assert.equal(pNav.doc.getElementById('fss4-maintenance-root').style.display, 'none', 'standalone root stays hidden when Fss4Nav hosts mounts');
    assert.equal(pNav.doc.getElementById('apply_button').style.display, 'block', 'Fss4Nav mode must NOT hide #apply_button');
    assert.equal(pNav.doc.getElementById('tablet_0').style.display, 'block', 'Fss4Nav mode must NOT hide #tablet_0');

    // Hashchange while Fss4Nav enabled must NEVER hide #apply_button or #tablet_0!
    pNav.sandbox.location.hash = '#update';
    pNav.sandbox.emitWindow('hashchange');
    assert.equal(pNav.doc.getElementById('apply_button').style.display, 'block');
    assert.equal(pNav.doc.getElementById('tablet_0').style.display, 'block');

    // Real-router live hydration assertions:
    // - Schema 1 preserved (no fss_data_schema in db_ss/db_fss -> schema 1, NOT overwritten to 2!)
    // - Missing ss_basic_rule_update stays disabled (NOT overwritten to '1' by sample fixtures!)
    // - Live versions, live 3.6.10 rule stats, real SHUNT_PRESET_MANIFEST hydrated!
    // - Secrets from BOTH db_ss and db_fss automatically collected and redacted!
    const navCenter = pNav.sandbox.Fss4MaintenancePage.getCenter();
    const liveUpdVm = navCenter.getViewModel('update');
    assert.equal(liveUpdVm.storageSchema, 1, 'live Schema 1 router must NOT be overwritten to Schema 2 by sample fixtures');
    assert.equal(liveUpdVm.schedule.enabled, false, 'missing ss_basic_rule_update must stay disabled on live router');
    assert.equal(liveUpdVm.resources.rows.find(r => r.key === 'plugin').localVersion, '3.6.10');
    assert.equal(liveUpdVm.resources.rows.find(r => r.key === 'xray').localVersion, 'v25.3.6');
    assert.equal(liveUpdVm.resources.rows.find(r => r.key === 'gfwlist').countPrimary, 5642);
    assert.equal(liveUpdVm.resources.rows.find(r => r.key === 'gfwlist').localVersion, '2026-12-20');
    assert.equal(liveUpdVm.resources.rows.find(r => r.key === 'chnroute').countPrimary, 5728);
    assert.equal(liveUpdVm.resources.rows.find(r => r.key === 'chnroute').countSecondary, 108000000);
    assert.equal(liveUpdVm.resources.rows.find(r => r.key === 'chnlist').countPrimary, 103211);
    const navShuntAi = liveUpdVm.resources.rows.find(r => r.key === 'shunt:ai');
    assert.ok(navShuntAi && navShuntAi.bundled === true && navShuntAi.updateChannel === 'bundled', 'real SHUNT_PRESET_MANIFEST hydrated as bundled');
    assert.equal(navCenter.listTasks().length, 0, 'live router must not inject fake sample task fixtures');

    // Verify secrets from BOTH db_ss and db_fss are redacted in rendered DOM without breaking ViewModel!
    navCenter.recordTask({
        requestId: 'U_LIVE_SEC', state: 'saved_only', savedRevision: 4, loadedRevision: 3,
        bootId: 'B1', wanEpoch: 1, runEpoch: 2, components: {dns: 'pending'},
        guardState: 'unchanged', rollback: 'not_required', nextAction: 'apply', failure: null,
        reason: `db_ss=${PW_REAL} db_fss=${NODE2_SECRET}`,
        stepLog: [{stage: 'save', outcome: 'ok', message: `host=hk1.secret.test pass="${PW_REAL}"`}],
    });
    pNav.sandbox.Fss4MaintenancePage.getHandle('#main').render();
    assertNoLeaks(domText(navMainEl));
    assert.ok(!domText(navMainEl).includes('hk1.secret.test'), 'db_fss Schema 2 node server must be redacted');
    assert.equal(pNav.getLegacyCalls(), 0);

    // 5. Realistic short ASCII ("e", "id") + multi-word password + Schema 2 fss_node_1 in Page DOM:
    // ViewModel keys/structure stay intact AND zero secret leaks!
    const pShort = makePageSandbox({
        pkgType: 'full', hash: '',
        dbSs: {ss_basic_password: 'e', ss_basic_token: 'id', ss_basic_anytls_pass: PW_REAL, fss_data_schema: '2'},
        dbFss: {fss_node_1: JSON.stringify({name: 'N1', server: 's1.secret.invalid', password: NODE2_SECRET})},
    });
    pShort.sandbox.Fss4MaintenancePage.init({
        history: [{
            requestId: 'U_SHORT_ASCII_DOM', state: 'old_running', savedRevision: 13, loadedRevision: 12,
            bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: {dns: 'pending'},
            guardState: 'unchanged', rollback: 'not_required', nextAction: 'apply', failure: null,
            object: '短密码任务',
            reason: `fail password="${PW_REAL}" node=${NODE2_SECRET} s1.secret.invalid 普通保留文本`,
            stepLog: [{stage: 'load', outcome: 'failed', message: `pass=e tok=id "${PW_REAL}"`}],
            log: `raw ${NODE2_SECRET} "${PW_REAL}"`,
        }],
    });
    const shortMainHandle = pShort.sandbox.Fss4MaintenancePage.show('#main');
    shortMainHandle.actions.onSelect('U_SHORT_ASCII_DOM');
    const shortVm = shortMainHandle.center.getViewModel('main');
    assert.equal(shortVm.page, 'main', 'VM page intact with short ASCII secrets e/id');
    assert.equal(shortVm.taskList[0].state, 'old_running', 'VM task state intact with short ASCII secrets e/id');
    assert.equal(shortVm.taskList[0].savedRevision, 13, 'VM savedRevision intact');
    const shortDom = domText(pShort.doc.getElementById('fss4-maint-main'));
    assertNoLeaks(shortDom);
    assert.ok(!shortDom.includes('s1.secret.invalid'));
    assert.ok(!shortDom.includes('[r[redacted]'));
    assert.ok(shortDom.includes('普通保留文本'));

    // 6. Fail-Closed default capabilities in Fss4MaintenancePage.init({send}):
    let sendCalled = 0;
    const pFc = makePageSandbox({pkgType: 'full', hash: ''});
    pFc.sandbox.Fss4MaintenancePage.init({
        useSampleFixtures: true,
        send: () => { sendCalled++; return '{}'; },
    });
    const fcQ = await pFc.sandbox.Fss4MaintenancePage.getCenter().queryTask('U-SAMPLE-UNKNOWN');
    assert.equal(sendCalled, 0, 'Fss4MaintenancePage must default capabilities Fail-Closed');
    assert.equal(fcQ.queryError.code, 'TRANSPORT_UNAVAILABLE');

    // 7. Lite hidden fullOnlyFields preserved in DOM & save_plan intent!
    const pLite = makePageSandbox({pkgType: 'lite', hash: '#update'});
    const fxLite = pLite.sandbox.Fss4Maintenance.createSampleFixtures('lite');
    fxLite.resources.shunt.fullOnly = true;
    pLite.sandbox.Fss4MaintenancePage.init({
        useSampleFixtures: true,
        pkgType: 'lite',
        fullOnlyFields: ['ss_basic_gfwlist_update'],
        resources: fxLite.resources,
    });
    pLite.sandbox.Fss4MaintenancePage.show('#update');
    const liteEl = pLite.doc.getElementById('fss4-maint-update');
    const liteHandle = pLite.sandbox.Fss4MaintenancePage.getHandle('#update');
    assert.equal(findAll(liteEl, el => el.getAttribute('data-fss4-maint-field') === 'ss_basic_gfwlist_update').length, 0);
    assert.equal(liteHandle.center.getSchedule().values.ss_basic_gfwlist_update, '1');
    const litePlan = liteHandle.center.previewIntent('save_plan', {enabled: true, hour: 12, selected: ['chnroute']});
    assert.equal(litePlan.extra.nextScheduleValues.ss_basic_gfwlist_update, '1');
    assert.ok(!litePlan.changes.some(c => c.field === 'ss_basic_gfwlist_update'));
    assert.equal(pLite.getLegacyCalls(), 0);

    // 8. Unmount keeps zero business writes.
    assert.equal(p.sandbox.Fss4MaintenancePage.unmount(), true);
    assert.equal(mainEl.childNodes.length, 0);
    assert.equal(p.getLegacyCalls(), 0);
}

runPageChecks().then(() => {
    console.log('tests/fss4_page_maintenance.js: all checks passed');
}, err => {
    console.error(err);
    process.exitCode = 1;
});

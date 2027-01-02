// System maintenance page: canonical system route, page-local drafts and scoped transactions.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness.js');
const UX = require('../fancyss/res/fss4-ux.js');
const B = require('../fancyss/res/fss4-backup-ui.js');
const C = require('../fancyss/res/fss4-cron-core.js');
const M = require('../fancyss/res/fss4-maintenance.js');
const Nav = require('../fancyss/res/fss4-nav.js');
const maintPath = require.resolve('../fancyss/res/fss4-ux-maintenance.js');
const maintSource = fs.readFileSync(maintPath, 'utf8');
for (const section of ['fields', 'maintenance']) {
    vm.runInNewContext(fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-' + section + '.js'), 'utf8'), {window: {Fss4UX: UX}});
}

assert.doesNotMatch(maintSource, /\bu\.set\s*\(/, 'maintenance must not write global session drafts');
assert.doesNotMatch(maintSource, /\bu\.form\s*\(/, 'maintenance must not use u.form');
assert.doesNotMatch(maintSource, /u\.compat|view=classic|Beta/, 'maintenance must not reference classic fallback or Beta');
assert.deepEqual(maintSource.match(/u\.page\s*\(\s*'[^']+'/g), ["u.page('system'"], 'only system page is registered');

for (const [hash, params] of [
    ['#update', {tab: 'update'}],
    ['#backup', {tab: 'backup'}],
    ['#cron', {tab: 'schedule', focus: 'cron'}],
    ['#core', {tab: 'schedule', focus: 'core'}]
]) {
    const r = Nav.resolveRoute(hash);
    assert.equal(r.canonicalHash, '#system', hash + ' canonical hash');
    assert.equal(r.params.tab, params.tab);
    if (params.focus) assert.equal(r.params.focus, params.focus);
}

function setup(route, db = {}, extra = {}) {
    const {win, doc} = createMiniWindow({hash: '#' + route});
    win.Fss4Nav = Nav;
    win.Fss4BackupUi = B;
    win.Fss4CronCore = C;
    win.Fss4Maintenance = M;
    win.SHUNT_PRESET_MANIFEST = [{id: 'demo', count: 1}];
    win.db_ss = {ss_basic_version_local: '4.0.0-dev.43', ss_basic_xray_version: '25.12.8',
        ss_basic_enable: '0', ss_basic_mode: '7', ...db};
    win.db_fss = {fss_data_schema: '1'};
    win.requestAnimationFrame = fn => fn();
    win.Uint8Array = Uint8Array;
    win.scrollTo = () => {};
    Object.assign(win, extra);
    const saved = JSON.stringify(win.db_ss);
    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    const u = UX.create(win, mount);
    function button(text, root = doc.body) {
        const found = root.querySelectorAll('button').find(el => (el.getAttribute('aria-label') || el.textContent) === text);
        assert.ok(found, text + ' button not found in: ' + root.textContent.slice(-300));
        return found;
    }
    function field(key) { return doc.getElementById('ux-' + key); }
    function set(key, v, type = 'change') {
        const control = field(key);
        assert.ok(control, 'field ' + key);
        if (control.type === 'checkbox') control.checked = typeof v === 'boolean' ? v : v === '1';
        else control.value = String(v);
        const listener = control._listeners.find(item => item.type === type);
        assert.ok(listener, key + ' ' + type + ' listener');
        listener.fn({target: control});
    }
    function saveBar() { return doc.querySelector('[data-ux-savebar] .ux-savebar'); }
    function pageText() { return doc.querySelector('.ux-body').textContent; }
    return {win, u, doc, field, set, button, saveBar, pageText,
        click: text => button(text).click(),
        text: () => doc.body.textContent,
        check: () => assert.equal(JSON.stringify(win.db_ss), saved)};
}
const tick = () => new Promise(resolve => setImmediate(resolve));
async function flush() { await tick(); await tick(); }

function assertCleanCopy(text) {
    for (const word of ['预检', 'reload', '回读', '草稿', 'Beta', '原型', '模拟', '后端', 'RPC', '快照', '白名单子集',
        '已取消', '集中在一页', '本页不再', '不再提供', '仅支持预检', '外部文件仅支持', '旧版', '兼容管理', 'view=classic']) {
        assert.ok(!text.includes(word), 'banned word ' + word + ' in: ' + text.slice(0, 400));
    }
}

async function updateSegment() {
    const t = setup('system', {ss_basic_xray_version: '25.12.8'}, {PKG_ARCH: 'hnd_v8'});
    assert.equal(t.u.route(), 'system');
    const h2 = t.doc.querySelector('.ux-body h2');
    assert.equal(h2.textContent, '系统维护');
    assert.equal(t.doc.querySelector('.ux-top .sub'), null, 'no meta subtitle');
    for (const label of ['版本与规则', '备份与恢复', '定时与性能']) t.button(label);
    assert.throws(() => t.u.page('update', () => {}), /Non-canonical/);
    assert.throws(() => t.u.page('system', () => {}), /Duplicate/);
    assert.equal(t.doc.querySelector('a.ux-compat'), null);
    for (const a of t.doc.querySelectorAll('a')) assert.ok(!(a.getAttribute('href') || '').includes('view=classic'));

    assert.match(t.pageText(), /当前版本/);
    assert.match(t.pageText(), /4\.0\.0-dev\.43/);
    assert.match(t.pageText(), /25\.12\.8 · hnd_v8/);
    t.button('立即更新规则');
    t.button('更新或修复 Xray');
    const soft = t.doc.querySelector('a[href="/Module_Softcenter.asp"]');
    assert.ok(soft && soft.textContent === '前往软件中心');
    assert.ok(t.doc.querySelector('a[href*="Changelog.txt"]'));

    // Tasks button uses openTasksModal and never main route.
    let tasksOpened = 0;
    t.u.state.openTasksModal = () => { tasksOpened++; };
    t.click('任务与恢复');
    assert.equal(tasksOpened, 1);
    assert.equal(t.u.route(), 'system');

    assertCleanCopy(t.pageText());
    // Toggle auto rule update -> page-local draft only.
    t.set('ss_basic_rule_update', true);
    assert.ok(t.saveBar(), 'save bar shown when dirty');
    t.set('ss_basic_rule_update_time', '6');
    assert.equal(t.u.items().length, 0, 'no global session items after changing ruleSchedule');

    // Switching segments locally keeps URL clean and draft intact.
    t.click('备份与恢复');
    assert.equal(t.u.route(), 'system');
    assert.equal(t.win.location.hash, '#system');
    assertCleanCopy(t.pageText());
    assert.doesNotMatch(t.pageText(), /核对备份文件|ss_file|重置插件|外部文件/);
    assert.equal(t.doc.getElementById('ux-ss_file'), null);
    t.button('创建恢复点');
    t.button('还原最近一份设置');
    t.button('导出 JSON 配置');
    t.button('导出兼容格式');
    assert.match(t.pageText(), /备份文件包含节点密钥和订阅地址，请妥善保管/);

    t.click('版本与规则');
    assert.equal(t.field('ss_basic_rule_update_time').value, '6', 'draft preserved across segment switch');

    const calls = [];
    t.u.state.nativeAction = spec => {
        calls.push(spec);
        assert.equal(spec.confirm, false);
        if (spec.onSuccess) spec.onSuccess();
    };
    t.click('保存');
    await flush();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].action, 'ruleSchedule');
    assert.equal(Object.keys(calls[0].params).length, 5);
    assert.equal(calls[0].params.ss_basic_rule_update_time, '6');
    assert.equal(calls[0].params.ss_basic_gfwlist_update, '1');
    assert.equal(t.saveBar(), null, 'draft cleared after save');
    assert.equal(t.u.items().length, 0);
    t.check();
}

async function scheduleSegment() {
    const t = setup('system?tab=schedule&focus=cron', {
        ss_basic_enable: '1', ss_reboot_check: '1', ss_basic_time_min: '30', ss_basic_time_hour: '4',
        ss_basic_nonetcheck: '0', ss_basic_shunt_unified: '0'
    }, {time_zone: 'CST-8', PKG_TYPE: 'full', PKG_ARCH: 'hnd'});
    await flush();
    assert.equal(t.u.route(), 'system');
    assert.equal(t.u.params().tab, undefined, 'params.tab consumed once');
    assert.equal(t.u.params().focus, undefined, 'params.focus consumed once');
    assert.equal(t.button('定时与性能').getAttribute('aria-pressed'), 'true');
    assert.ok(t.doc.getElementById('ux-system-cron'));
    assert.ok(t.doc.getElementById('ux-system-core'));
    assert.equal(t.doc.activeElement && t.doc.activeElement.id, 'ux-system-cron', 'focus=cron focuses cron card');
    assert.match(t.pageText(), /CST-8/);
    assert.match(t.pageText(), /重启后生效/);
    assertCleanCopy(t.pageText());

    // Restart uses restart nativeAction with confirm:false (silent background apply).
    let restartSpec;
    t.u.state.nativeAction = s => { restartSpec = s; };
    t.click('立即重启');
    assert.equal(restartSpec.action, 'restart');
    assert.equal(restartSpec.confirm, false);
    assert.equal(restartSpec.title, '重启插件');
    assert.equal(restartSpec.label, '重启插件');
    assert.ok(restartSpec.details && restartSpec.details.getAttribute('data-impact') === 'restart', 'restart impact line from u.impactLine');

    // Direct cron + perf edits save sequentially via schedule + performance.
    t.set('ss_reboot_check', '4');
    t.set('ss_basic_inter_pre', '2');
    assert.ok(t.field('ss_basic_inter_hour'), 'interval hour visible after mode change');
    t.set('ss_basic_inter_hour', '7');
    t.set('ss_basic_nonetcheck', true);
    assert.equal(t.u.items().length, 0);
    assert.ok(t.saveBar());

    const order = [];
    let activeCount = 0, maxConcurrent = 0;
    t.u.state.nativeAction = spec => {
        activeCount++;
        maxConcurrent = Math.max(maxConcurrent, activeCount);
        order.push(spec);
        return new Promise(resolve => setTimeout(() => {
            activeCount--;
            if (spec.onSuccess) spec.onSuccess();
            resolve();
        }, 5));
    };
    t.click('保存');
    await new Promise(resolve => setTimeout(resolve, 60));
    assert.equal(maxConcurrent, 1, 'nativeAction calls never overlap');
    assert.deepEqual(order.map(s => s.action), ['schedule', 'performance']);
    assert.equal(order[0].confirm, false);
    assert.deepEqual({...order[0].params}, {ss_reboot_check: '4', ss_basic_inter_pre: '2', ss_basic_inter_hour: '7'});
    assert.equal(order[1].confirm, false);
    assert.deepEqual({...order[1].params}, {ss_basic_nonetcheck: '1'});
    assert.equal(t.saveBar(), null, 'fs draft cleared after sequential save');
    t.check();

    // focus=core deep link and lite gating on separate instance below.
}

async function deepLinksAndCoreLimit() {
    const unified = setup('system?tab=schedule', {ss_basic_mode: '7', ss_basic_shunt_unified: '1',
        ss_basic_shunt_hot_reload: '0', ss_basic_enable: '0'}, {PKG_TYPE: 'full', PKG_ARCH: 'hnd'});
    assert.match(unified.pageText(), /需重启插件后生效/);
    assert.doesNotMatch(unified.pageText(), /统一出口/);

    const t = setup('system?tab=schedule&focus=core', {ss_basic_enable: '0'}, {PKG_TYPE: 'lite', PKG_ARCH: 'hnd'});
    await flush();
    assert.equal(t.button('定时与性能').getAttribute('aria-pressed'), 'true');
    assert.equal(t.doc.activeElement && t.doc.activeElement.id, 'ux-system-core');
    assert.equal(t.field('ss_basic_mcore').disabled, true, 'Lite mcore disabled when off');
    assert.equal(t.doc.querySelectorAll('button').find(b => b.textContent === '立即重启'), undefined, 'restart hidden when plugin stopped');

    // core / cron params.tab map to schedule as well.
    const t2 = setup('system?tab=core');
    assert.equal(t2.button('定时与性能').getAttribute('aria-pressed'), 'true');
    const t3 = setup('system?tab=cron');
    assert.equal(t3.button('定时与性能').getAttribute('aria-pressed'), 'true');
}

async function serviceActiveAndRuleUpdate() {
    let powerOpened = 0;
    const t = setup('system?tab=update', {ss_basic_enable: '1'}, {openPowerProbe: true});
    t.u.state.openPower = () => { powerOpened++; };
    t.u.state.coreUpdate = async () => { throw new Error('must not call coreUpdate while running'); };
    t.u.render();
    t.click('更新或修复 Xray');
    assert.match(t.text(), /更新核心前需要先停用插件。/);
    assertCleanCopy(t.text());
    t.click('停用插件');
    assert.equal(powerOpened, 1);

    // Manual rule update keeps preview/confirm/query receipts and clean copy.
    const storage = new Map(), calls = [];
    const tr = setup('update', {ss_basic_enable: '1'}, {
        crypto: {getRandomValues(bytes) { bytes.fill(12); }},
        sessionStorage: {getItem: k => storage.get(k), setItem: (k, v) => storage.set(k, v), removeItem: k => storage.delete(k)}
    });
    const item = {date: '2026-12-30 06:05', count: '505', count_ip: '9999'};
    tr.u.state.ruleUpdate = async (op, data) => {
        calls.push(op);
        const requestId = data.requestId;
        if (op === 'preview') return {requestId, state: 'ready', files: ['gfwlist.gz', 'chnroute.txt'], writes: 0, reload: true, digest: 'd'.repeat(64)};
        return {requestId, state: 'applied', stats: {gfwlist: item, chnroute: item, chnlist: item}};
    };
    tr.u.render();
    tr.click('立即更新规则');
    await flush();
    assert.match(tr.text(), /更新规则数据/);
    assertCleanCopy(tr.text());
    tr.click('确认更新');
    await flush(); await flush();
    assert.deepEqual(calls, ['preview', 'confirm']);
    assert.match(tr.text(), /规则已更新/);
    assertCleanCopy(tr.text());
    tr.check();
}

async function checkpointFlow() {
    const t = setup('system?tab=backup');
    assert.equal(t.button('备份与恢复').getAttribute('aria-pressed'), 'true');
    t.win.crypto = {getRandomValues(bytes) { bytes.fill(7); }};
    t.u.state.checkpoint = async (op, data) => {
        const summary = {version: '4.0.0', arch: 'hnd', edition: 'full', schema: 1, legacySplit: false, nodes: 2, missing: 0, fields: 40};
        if (op === 'preview') return {requestId: data.requestId, state: 'ready', writes: 0, rotates: true, digest: 'a'.repeat(64), summary};
        return {requestId: data.requestId, state: 'verified', summary, created: 1767000000, compatible: true, matches: true};
    };
    t.u.render();
    t.click('创建恢复点');
    await flush();
    t.click('确认创建');
    await flush(); await flush();
    assert.match(t.text(), /恢复点已核验|本机恢复点已核验/);
    assertCleanCopy(t.text());
    t.check();
}

async function exportAndRestoreFlow() {
    const t = setup('system?tab=backup', {ss_basic_mode: '7'}, {
        crypto: {getRandomValues(bytes) { bytes.fill(3); }},
        Blob: global.Blob,
        URL: {createObjectURL: () => 'blob:test', revokeObjectURL: () => {}},
        $: {ajax: opts => opts.success({result: [{}]})}
    });
    const ss = {...t.win.db_ss};
    t.u.readSnapshot = (win, ok) => ok(ss, {});
    t.click('导出 JSON 配置');
    await flush(); await flush();
    assert.match(t.text(), /确认导出配置/);
    assertCleanCopy(t.text());
    t.click('确认下载');
    assert.doesNotMatch(t.text(), /无法导出|下载失败/);

    const ops = [];
    t.u.state.restore = async (op, data) => {
        ops.push(op);
        if (op === 'preview') return {requestId: data.requestId, state: 'ready', writes: 0, digest: 'b'.repeat(64),
            summary: {slot: data.slot, changed: 1, nodes: 2, fields: 10, created: 1767000000,
                counts: {preferences: 1, checks: 0, performance: 0, devices: 0, lists: 0}}};
        return {requestId: data.requestId, state: 'saved'};
    };
    t.u.render();
    t.click('还原最近一份设置');
    await flush();
    assert.match(t.text(), /确认还原设置/);
    assertCleanCopy(t.text());
    t.click('确认还原设置');
    await flush(); await flush();
    assert.deepEqual(ops, ['preview', 'confirm']);
    assert.match(t.text(), /已还原设置，插件保持停用/);
    assertCleanCopy(t.text());
    t.check();
}

async function crossPageDraftDoesNotLockMaintenance() {
    const t = setup('system?tab=update', {ss_basic_enable: '0', ss_basic_rule_update: '0'}, {
        crypto: {getRandomValues(bytes) { bytes.fill(5); }}
    });
    t.u.state.coreUpdate = async (op, data) => ({requestId: data.requestId, state: 'current', writes: 0});
    t.u.set('other.page.field', 'changed', {base: 'orig', page: 'dns', scope: 'dns.plan', label: '其他页设置'});
    assert.equal(t.u.items().length, 1);
    t.u.render();
    t.click('更新或修复 Xray');
    await flush(); await flush();
    assert.match(t.text(), /本机已是相同或更高版本/, 'maintenance preview runs while another page has unsaved edits');
    assert.doesNotMatch(t.text(), /请先保存或放弃本页更改|请先处理未提交的更改/);
    assert.equal(t.u.items().length, 1, 'other page draft untouched');
    u_close(t);

    // Page-local dirty draft still protects maintenance recovery preview.
    const local = setup('system?tab=update', {ss_basic_enable: '0', ss_basic_rule_update: '0'}, {
        crypto: {getRandomValues(bytes) { bytes.fill(5); }}
    });
    let called = 0;
    local.u.state.coreUpdate = async () => { called++; return {state: 'current'}; };
    local.set('ss_basic_rule_update', true);
    local.click('更新或修复 Xray');
    await flush();
    assert.equal(called, 0, 'page-local dirty draft still blocks conflicting maintenance preview');
    assert.match(local.text(), /请先保存或放弃本页更改/);
}
function u_close(t) { t.u.closeAllModals(); }

async function restartSilentApply() {
    const t = setup('system?tab=schedule', {ss_basic_enable: '1', ss_reboot_check: '1'}, {PKG_TYPE: 'full', PKG_ARCH: 'hnd'});
    t.win.Fss4Dualstack = require('../fancyss/res/fss4-dualstack');
    t.win.crypto = require('node:crypto').webcrypto;
    const tasksSource = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-tasks.js'), 'utf8');
    let plugin;
    vm.runInNewContext(tasksSource, {window: {Fss4UX: {register(fn) { plugin = fn; }}}});
    plugin(t.u);
    t.u.readSnapshot = (w, ok) => ok(w.db_ss, w.db_fss);
    t.win.$ = {ajax(opts) { opts.success({result: [Object.assign({}, t.win.db_ss)]}); }};
    const wire = [];
    const routingKeys = ('ss_basic_mode ss_basic_enable ss_basic_shunt_unified ss_basic_shunt_ingress_mode ' +
        'ss_basic_shunt_default_node ss_basic_shunt_default_node_identity ss_basic_shunt_default_dialer_node ' +
        'ss_basic_shunt_default_dialer_node_identity ss_basic_shunt_rules ss_basic_shunt_custom_presets ' +
        'ss_basic_proxy_ipv6 ss_basic_proxy_ipv6_outbound ss_basic_proxy_ipv6_node ss_basic_dns_plan ssconf_basic_node').split(' ');
    t.win.Fss4Transport = {createRouterTransport() {
        return {
            close() {},
            nativeAction(verb, data) {
                wire.push({verb, data});
                if (verb === 'preview') return Promise.resolve({state: 'ready', writes: 0, requestId: data.requestId, action: data.action});
                if (verb === 'confirm') {
                    const savedHash = t.win.Fss4Dualstack.sha256Hex(routingKeys.map(k => String(t.win.db_ss[k] == null ? '' : t.win.db_ss[k]) + '\n').join(''));
                    return Promise.resolve({state: 'applied', action: 'restart', requestId: data.requestId, schema: 1, savedHash});
                }
                return Promise.resolve({});
            }
        };
    }};
    t.click('立即重启');
    assert.ok(t.doc.querySelector('[data-ux-task-float]'), 'restart shows non-blocking progress card immediately');
    assert.equal(t.doc.querySelectorAll('.ux-dialog').length, 0, 'restart opens no confirmation dialog');
    await flush(); await flush(); await flush();
    assert.deepEqual(wire.map(w => w.verb), ['preview', 'confirm'], 'restart runs silent preview -> confirm once');
    assert.equal(wire[0].data.requestId, wire[1].data.requestId);
    assert.equal(t.u.progress.state(), 'success');
    assert.match(t.doc.querySelector('[data-ux-task-float]').textContent, /已生效/);
    t.check();
}

Promise.resolve()
    .then(updateSegment)
    .then(scheduleSegment)
    .then(restartSilentApply)
    .then(deepLinksAndCoreLimit)
    .then(crossPageDraftDoesNotLockMaintenance)
    .then(serviceActiveAndRuleUpdate)
    .then(checkpointFlow)
    .then(exportAndRestoreFlow)
    .then(() => console.log('System maintenance page tests passed'))
    .catch(error => { console.error(error); process.exitCode = 1; });

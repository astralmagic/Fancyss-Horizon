// PR-A contract tests: silent preview→confirm default, non-blocking progress card, and explicit confirm opt-in.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');
const {createMiniWindow} = require('./fss4_dom_harness.js');
const S = require('../fancyss/res/fss4-shunt-rules.js');
const D = require('../fancyss/res/fss4-dualstack.js');
const Nav = require('../fancyss/res/fss4-nav.js');

const UX_SRC = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux.js'), 'utf8');
const PATHS_SRC = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-paths.js'), 'utf8');
const TASKS_SRC = fs.readFileSync(require.resolve('../fancyss/res/fss4-ux-tasks.js'), 'utf8');

const realDelay = ms => new Promise(r => setTimeout(r, ms));

function makeEnv(opts = {}) {
    const {win, doc, scheduler} = createMiniWindow({hash: opts.hash || '#home'});
    win.crypto = crypto.webcrypto;
    win.Fss4Nav = Nav; win.Fss4ShuntRules = S; win.Fss4Dualstack = D;
    win.SHUNT_PRESET_MANIFEST = {};
    win.requestAnimationFrame = fn => fn();
    win.scrollTo = () => {};

    const mod = {module: {exports: {}}};
    vm.runInNewContext(UX_SRC, Object.assign({console}, mod));
    const FUX = mod.module.exports;
    const winBox = {window: {Fss4UX: FUX}, console};
    vm.runInNewContext(PATHS_SRC, winBox);
    vm.runInNewContext(TASKS_SRC, winBox);
    FUX.register(u => { u.state.nodes = function () { return []; }; });

    const calls = [], clients = [], pendingConfirms = [];
    let previewBehavior = opts.previewBehavior || 'ok';
    win.Fss4Transport = {
        createRouterTransport() {
            const clientObj = {
                id: clients.length + 1, closed: false,
                close() { this.closed = true; },
                nativeAction(verb, data) {
                    calls.push({verb, data, clientId: this.id});
                    if (verb === 'preview') {
                        if (previewBehavior === 'fail') return Promise.resolve({state: 'error', error: 'STALE_RULES', requestId: data.requestId, action: data.action});
                        return new Promise(resolve => {
                            clientObj._resolvePreview = () => resolve({state: 'ready', writes: 0, requestId: data.requestId, action: data.action, summary: opts.previewSummary || undefined});
                            clientObj._failPreview = () => resolve({state: 'error', error: 'STALE_RULES', requestId: data.requestId, action: data.action});
                        });
                    }
                    if (verb === 'confirm') {
                        if (opts.deferConfirm) return new Promise((resolve, reject) => pendingConfirms.push({resolve, reject, data}));
                        const result = applyMockDb(win, data);
                        return Promise.resolve(result);
                    }
                    if (verb === 'query') {
                        return Promise.resolve({requestId: data.requestId, action: 'order', state: 'running'});
                    }
                    return Promise.resolve({});
                }
            };
            clients.push(clientObj);
            return clientObj;
        }
    };
    win.db_ss = Object.assign({ss_basic_mode: '7', ss_basic_enable: '0', ss_basic_shunt_default_node: '1', ssconf_basic_node: '1',
        ss_basic_shunt_unified: '1', ss_basic_shunt_ingress_mode: '2', ss_basic_shunt_rules: ''}, opts.db || {});
    win.db_fss = Object.assign({fss_data_schema: '2', fss_node_order: '2,1'}, opts.fss || {});

    function applyMockDb(w, data) {
        const params = data.params || {};
        if (data.action === 'order') w.db_fss.fss_node_order = String(params.after || w.db_fss.fss_node_order || '');
        const hash = w.Fss4Dualstack.sha256Hex(String(w.db_fss.fss_node_order || '') + '\n');
        return {state: 'saved', savedHash: hash, schema: Number(w.db_fss.fss_data_schema || 2), requestId: data.requestId, action: data.action};
    }

    const mount = doc.createElement('div');
    doc.body.appendChild(mount);
    const u = FUX.create(win, mount);
    win.$ = {ajax() {}};
    u.readSnapshot = (w, ok) => ok(win.db_ss, win.db_fss);
    u.render();
    return {u, win, doc, scheduler, calls, clients, pendingConfirms,
        resolvePreview() {
            const target = clients.find(c => c._resolvePreview && !c._previewDone);
            if (target) { target._previewDone = true; target._resolvePreview(); }
        },
        failPreview() {
            const target = clients.find(c => c._failPreview && !c._previewDone);
            if (target) { target._previewDone = true; target._failPreview(); }
        }};
}

async function flush(ms = 5) { await realDelay(ms); }

async function run() {
    // 1. Widget itself is non-blocking, survives route renders, minimize/expand and auto-hide only on success.
    {
        const env = makeEnv(), u = env.u, doc = env.doc;
        u.progress.start({title: '正在应用设置', steps: ['校验配置', '写入并应用', '核对结果'], status: '正在检查设置…'});
        const card = doc.querySelector('[data-ux-task-float]');
        assert.ok(card && card.parentNode === doc.body, 'progress card mounted on document.body');
        assert.equal(doc.querySelectorAll('.ux4-mask').length, 0, 'progress card opens zero modal masks');
        assert.ok(!card.hasAttribute('role') || card.getAttribute('role') !== 'dialog', 'progress card is not a dialog');
        assert.ok(card.querySelector('[role="progressbar"]'), 'has progressbar element');
        u.go('rules');
        assert.equal(doc.body.contains(card), true, 'card survives route change and u.render()');
        card.querySelector('.ux-tf-min').click();
        assert.ok(card.className.indexOf('is-mini') >= 0, 'minimize turns card into compact pill');
        card.querySelector('.ux-tf-min').click();
        assert.ok(card.className.indexOf('is-mini') < 0, 'expand restores full card');
        u.progress.update({percent: 60, step: 1, status: '正在写入配置'});
        assert.equal(card.querySelector('.ux-tf-bar').style.width, '60%');
        assert.equal(card.querySelectorAll('[data-step-state="on"]').length, 1);
        u.progress.succeed('已生效', '设置已完成');
        env.scheduler.advance(3000);
        assert.equal(u.progress.visible(), true, 'success stays visible before 4s auto-hide');
        env.scheduler.advance(1500);
        assert.equal(u.progress.visible(), false, 'success auto-hides after 4s');
        u.progress.start({title: '正在应用设置'});
        u.progress.fail('应用未完成', {message: '服务验证未通过', extra: ['任务编号：UX_TEST']});
        assert.equal(doc.contains(card), false, 'old card node detached when new run started');
        const errCard = doc.querySelector('[data-ux-task-float]');
        assert.equal(errCard.getAttribute('data-task-state'), 'error');
        assert.equal(errCard.querySelector('.ux-tf-details').hidden, false, 'error expands details by default');
        env.scheduler.advance(60000);
        assert.equal(u.progress.visible(), true, 'error card never auto-hides');
        u.progress.close();
        assert.equal(u.progress.visible(), false);
    }

    // 1b. Indeterminate beats percent, manual close keeps task running, fail remounts, stale handles cannot clobber.
    {
        const env = makeEnv(), u = env.u, doc = env.doc;
        u.progress.start({title: '正在应用设置', steps: ['校验', '写入']});
        u.progress.update({percent: 45, indeterminate: true});
        const c1 = doc.querySelector('[data-ux-task-float]');
        const bar1 = c1.querySelector('.ux-tf-bar');
        assert.ok(bar1.className.indexOf('indet') >= 0, 'indeterminate flag wins over percent');
        assert.equal(bar1.style.width, '', 'indeterminate bar has no fixed width');
        assert.equal(c1.querySelector('[role="progressbar"]').hasAttribute('aria-valuenow'), false, 'indeterminate removes aria-valuenow');

        u.progress.close();
        assert.equal(u.progress.visible(), false, 'manual close detaches card');
        assert.equal(u.progress.active(), true, 'manual close does not mark running task finished');
        u.render();
        const pill = doc.querySelector('.ux-status-pill');
        assert.ok(pill && pill.textContent.indexOf('应用中') >= 0, 'topbar still shows applying after manual close');
        pill.click();
        assert.equal(u.progress.visible(), true, 'clicking topbar re-opens hidden progress card');

        u.progress.fail('连接中断');
        assert.equal(u.progress.visible(), true, 'failure card remounts even after user closed it');
        assert.equal(u.progress.state(), 'error');
        env.scheduler.advance(60000);
        assert.equal(u.progress.visible(), true, 'remounted error card still does not auto-hide');

        const h1 = u.progress.start({title: '旧任务'});
        const h2 = u.progress.start({title: '新任务'});
        h1.update({status: '旧任务更新'});
        h1.succeed('旧任务成功');
        h1.fail('旧任务失败');
        h1.close();
        assert.equal(doc.querySelectorAll('[data-ux-task-float]').length, 1, 'only one progress card exists in DOM at any time');
        assert.equal(u.progress.state(), 'running', 'stale handle calls are ignored');
        assert.equal(u.progress.visible(), true, 'stale handle close cannot hide new task');
        assert.equal(doc.querySelector('[data-ux-task-float] .ux-tf-title').textContent, '新任务');
        assert.ok(doc.querySelector('[data-ux-task-float] .ux-tf-status').textContent.indexOf('旧任务') < 0, 'stale handle cannot overwrite status text');
        h2.dismiss();
        assert.equal(u.progress.active(), false);
    }

    // 2. Default nativeAction runs silent preview -> confirm, non-blocking card stays live through confirm and route switch.
    {
        const env = makeEnv({deferConfirm: true});
        const u = env.u;
        let okCount = 0, failCount = 0;
        const promise = u.state.nativeAction({action: 'order', params: {before: '2,1', after: '1,2'},
            onSuccess() { okCount++; }, onFailure() { failCount++; }});
        assert.equal(u.modalDepth(), 0, 'silent nativeAction opens no modal during preview');
        assert.equal(u.progress.active(), true, 'progress card active immediately');
        env.resolvePreview();
        await flush();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 1, 'confirm sent once after preview');
        assert.equal(u.modalDepth(), 0, 'no confirmation card opened between preview and confirm');
        const pvWire = env.calls.find(c => c.verb === 'preview').data;
        const cfWire = env.calls.find(c => c.verb === 'confirm').data;
        assert.equal(pvWire.requestId, cfWire.requestId, 'preview and confirm share requestId');
        u.go('lists');
        assert.equal(env.doc.contains(u.progress.node()), true, 'progress card remains visible while confirm in flight after route change');
        env.scheduler.advance(2300);
        await flush();
        const queries = env.calls.filter(c => c.verb === 'query');
        assert.ok(queries.length >= 1, 'liveness query polled during slow confirm');
        assert.ok(queries.every(q => q.clientId !== cfWireClientId(env)), 'liveness query uses a separate transport client');
        const busyR = await u.dnsReview({auto: true, targetValue: '2'});
        assert.ok(busyR && busyR.code === 'BUSY', 'auto DNS review refused while another apply is running');
        assert.equal(u.progress.active(), true, 'busy DNS review leaves active progress card intact');
        env.win.db_fss.fss_node_order = '1,2';
        env.pendingConfirms[0].resolve({
            state: 'saved', savedHash: env.win.Fss4Dualstack.sha256Hex('1,2\n'), schema: 2,
            requestId: cfWire.requestId, action: 'order'
        });
        await promise;
        await flush();
        assert.equal(okCount, 1, 'onSuccess called once after verified write');
        assert.equal(failCount, 0);
        assert.equal(u.progress.state(), 'success', 'progress card ends in success state');
        assert.equal(u.state.receipts()[0].status, 'saved');
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 1, 'never re-confirmed');
    }

    // 3. Silent preview failure never confirms and closes progress spinner.
    {
        const env = makeEnv({previewBehavior: 'fail'});
        let failedCode = '';
        await env.u.state.nativeAction({action: 'order', params: {after: '1,2'}, onFailure(c) { failedCode = c; }});
        await flush();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0, 'failed preview never sends confirm');
        assert.equal(env.u.progress.active(), false, 'no stuck progress spinner after preview failure');
        assert.ok(env.doc.body.textContent.includes('操作未执行'), 'preview failure still explains pre-write rejection');
        assert.equal(failedCode, 'STALE_RULES');
    }

    // 3b. Silent preview failure from an open editor modal stacks error card above editor and preserves editor.
    {
        const env = makeEnv({previewBehavior: 'fail'});
        env.u.modal('测试编辑器', env.u.note('正在编辑'), [env.u.cancel()]);
        const depthBefore = env.u.modalDepth();
        let failedCount = 0;
        await env.u.state.nativeAction({action: 'order', confirm: false, params: {after: '1,2'}, onFailure() { failedCount++; }});
        await flush();
        assert.equal(env.u.modalDepth(), depthBefore + 1, 'error modal stacked on top of editor instead of replacing it');
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0, 'failed preview sends zero confirm');
        assert.equal(env.u.progress.visible(), false, 'progress card hidden while error modal shown');
        env.doc.querySelectorAll('.ux-dialog')[env.doc.querySelectorAll('.ux-dialog').length - 1]
            .querySelector('button').click();
        assert.equal(env.u.modalDepth(), depthBefore, 'closing error modal returns to original editor');
        assert.equal(failedCount, 1);
    }

    // 3c. Preview fails asynchronously after user opened another modal mid-flight: error stacks, never replaces user modal.
    {
        const env = makeEnv();
        env.u.modal('用户弹窗乙', env.u.note('乙的内容标记XYZ'), [env.u.cancel()]);
        const depthBefore = env.u.modalDepth();
        const p = env.u.state.nativeAction({action: 'order', confirm: false, params: {after: '1,2'}});
        env.failPreview();
        await p;
        await flush();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0);
        assert.equal(env.u.modalDepth(), depthBefore + 1, 'preview failure pushes a new modal layer');
        const layers = env.doc.querySelectorAll('.ux-dialog');
        const topText = layers[layers.length - 1].textContent;
        assert.ok(topText.includes('操作未执行'), 'top modal is the preview failure notice');
        assert.ok(env.doc.body.textContent.includes('乙的内容标记XYZ'), 'user modal content remains mounted underneath');
    }

    // 4. Explicit confirm:true (used for destructive confirms) still asks once then applies with non-blocking progress.
    {
        const env = makeEnv({deferConfirm: true});
        let okCount = 0;
        uStart();
        function uStart() {
            env.u.state.nativeAction({action: 'order', confirm: true, title: '删除确认测试', label: '确认执行',
                params: {before: '2,1', after: '1,2'}, onSuccess() { okCount++; }});
        }
        assert.ok(env.u.modalDepth() >= 1, 'explicit confirm:true opens confirmation modal');
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0, 'no confirm wire before user click');
        env.resolvePreview();
        await flush();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0, 'preview ready still waits for user confirmation click');
        const btns = Array.from(env.doc.querySelectorAll('.ux-dialog button'));
        const confirmBtn = btns.find(b => b.textContent === '确认执行');
        assert.ok(confirmBtn, 'confirm button found');
        confirmBtn.click();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 1, 'user click triggers exactly one confirm');
        assert.ok(env.doc.querySelector('[data-ux-task-float]'), 'non-blocking progress card shows during apply');
        const cfWire = env.calls.find(c => c.verb === 'confirm').data;
        env.win.db_fss.fss_node_order = '1,2';
        env.pendingConfirms[0].resolve({state: 'saved', savedHash: env.win.Fss4Dualstack.sha256Hex('1,2\n'), schema: 2, requestId: cfWire.requestId, action: 'order'});
        await flush();
        assert.equal(okCount, 1);
        assert.equal(env.u.progress.state(), 'success');
    }

    // 4b. confirm:true preview fails while user opened another modal above flow layer: Z untouched, stale confirm disabled.
    {
        const env = makeEnv();
        const u = env.u;
        const p = u.state.nativeAction({action: 'order', confirm: true, label: '确认执行危险项',
            params: {before: '2,1', after: '1,2'}});
        await flush();
        assert.ok(u.currentModal() && u.currentModal().textContent.includes('请稍候'), 'flow busy modal is on top during preview');
        u.pushModal('用户弹窗Z', u.note('Z层专属标记QAZ'), [u.cancel()]);
        const depthWithZ = u.modalDepth();
        env.failPreview();
        await p;
        await flush();
        assert.equal(env.calls.filter(c => c.verb === 'confirm').length, 0, 'no confirm sent after failed preview');
        assert.equal(u.modalDepth(), depthWithZ + 1, 'error modal pushed above Z without popping Z or orphaning flow modal');
        assert.ok(docText(env.doc).includes('Z层专属标记QAZ'), 'user modal Z content still mounted');
        const liveConfirmBtns = Array.from(env.doc.querySelectorAll('button'))
            .filter(b => b.textContent === '确认执行危险项' && !b.disabled);
        assert.equal(liveConfirmBtns.length, 0, 'no live confirm button remains after failed preview');
        u.close();
        assert.ok(docText(env.doc).includes('Z层专属标记QAZ'), 'closing error modal reveals user modal Z on top');
        assert.equal(u.currentModal() && u.currentModal().textContent.includes('Z层专属标记QAZ'), true);
    }

    // 4c. confirm:true preview ready while user modal Z is open on top: flow confirm stacks above Z, never replaces Z.
    {
        const env = makeEnv();
        const u = env.u;
        u.pushModal('用户弹窗Z2', u.note('Z2保留标记WSX'), [u.cancel()]);
        u.state.nativeAction({action: 'order', confirm: true, label: '确认危险执行',
            params: {before: '2,1', after: '1,2'}});
        u.pushModal('在preview期间又开的Z3', u.note('Z3专属标记EDC'), [u.cancel()]);
        env.resolvePreview();
        await flush();
        assert.ok(u.currentModal() && u.currentModal().textContent.includes('确认危险执行'), 'preview-ready confirm stacked on very top');
        assert.ok(docText(env.doc).includes('Z2保留标记WSX'), 'underlying Z2 preserved');
        assert.ok(docText(env.doc).includes('Z3专属标记EDC'), 'user modal Z3 opened during preview preserved');
    }

    console.log('fss4_ux_direct_apply: all contract checks passed');
}

function docText(doc) { return doc.body.textContent || ''; }

function cfWireClientId(env) {
    const c = env.calls.find(x => x.verb === 'confirm');
    return c ? c.clientId : -1;
}

run().catch(e => { console.error(e); process.exit(1); });

// Issue #310 PR3 focused tests: bounded runTransaction orchestration and fss4-ux.js unified footer/modal semantics.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {createMiniWindow} = require('./fss4_dom_harness.js');

const ROOT = path.resolve(__dirname, '..');
const D = require(path.join(ROOT, 'fancyss/res/fss4-drafts.js'));
const T = require(path.join(ROOT, 'fancyss/res/fss4-txn.js'));
const UX = require(path.join(ROOT, 'fancyss/res/fss4-ux.js'));
const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/fss4_ux_flow_pr1.json'), 'utf8'));
const H = require('./fixtures/fss4_ux_flow_pr1_helpers.js');

const EPOCH12 = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
const GOOD_CAPS = {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};
const cases = [];
function test(name, fn) { cases.push({name, fn}); }
const sleep = ms => new Promise(r => setTimeout(r, ms));

function rec(sim, rid, state, over) {
    return Object.assign({
        requestId: rid, state, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev,
        bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch,
        components: state === 'loaded' ? {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'} : {dns: 'pending'},
        guardState: 'unchanged', rollback: 'not_required',
        nextAction: state === 'loaded' ? 'none' : (state === 'saved_only' ? 'apply' : (state === 'unknown' ? 'reconcile' : 'query')),
        failure: null,
    }, over || {});
}

function makeSimSession(mode, simExtra) {
    const sim = Object.assign({
        kv: {ss_basic_dns_plan: '1'}, loadedKv: {ss_basic_dns_plan: '1'}, savedRev: 12, loadedRev: 12, runEpoch: 7,
        confirms: 0, previews: 0, queries: [], planIds: [], unknownReceipt: false,
    }, simExtra || {});
    function send(raw) {
        const m = JSON.parse(raw);
        if (m.method === 'change.preview') {
            sim.previews += 1;
            const digest = ('abcdef0123456789'.repeat(4)).slice(0, 60) + String(1000 + sim.previews).slice(-4);
            const planId = 'P' + digest;
            sim.planIds.push(planId);
            return JSON.stringify({v: 1, method: m.method, kind: 'response', data: {
                baseRevision: m.data.baseRevision, epoch: m.data.epoch, op: m.data.op, scope: m.data.scope, changes: m.data.changes,
                planId, inputDigest: digest,
                effects: m.data.op === 'save' ? [] : ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'], snapshotId: 'R12', expiresAt: null, ttlSec: 300,
            }});
        }
        if (m.method === 'change.confirm') {
            sim.confirms += 1;
            const rid = m.data.requestId;
            const p = (sim.plans || {})[m.data.planId] || null;
            sim.lastRid = rid;
            if (mode === 'unknown') {
                sim.unknownReceipt = true;
                sim.kv.ss_basic_dns_plan = '2'; sim.dnsBefore = '2'; sim.savedRev = 13;
                return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, rid, 'accepted', {savedRevision: 13})});
            }
            return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, rid, 'accepted')});
        }
        if (m.method === 'change.query') {
            const rid = m.data.requestId;
            sim.queries.push(rid);
            if (sim.transientQueryFaults > 0) {
                sim.transientQueryFaults -= 1;
                return JSON.stringify({v: 1, method: m.method, kind: 'error', data: {
                    code: 'TRANSPORT_UNAVAILABLE', path: 'transport', retry: 'query', writes: null,
                    requestId: rid, expected: null, observed: null,
                }});
            }
            const n = sim.queries.length;
            if (mode === 'permanent_accepted') {
                return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, rid, 'accepted')});
            }
            if (mode === 'failed') {
                return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, rid, 'failed', {
                    failure: {code: 'DNS_QUERY_FAILED', path: 'query'}, nextAction: 'none',
                })});
            }
            if (mode === 'unknown') {
                return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, rid, 'unknown', {
                    savedRevision: 13, loadedRevision: null, components: {dns: 'unknown'}, guardState: 'unknown',
                    rollback: 'unavailable', nextAction: 'reconcile', failure: {code: 'READBACK_TIMEOUT', path: 'readback'},
                })});
            }
            if (n === 1) return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, rid, 'accepted')});
            if (n === 2) return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, rid, 'loading', {savedRevision: 13})});
            sim.savedRev = 13; sim.loadedRev = 13; sim.runEpoch = 8; sim.kv.ss_basic_dns_plan = '2'; sim.dnsBefore = '2';
            sim.ev = {dnsPlan: '2', savedRevision: 13, loadedRevision: 13, runEpoch: 8, lastRequestId: rid, bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'};
            return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, rid, 'loaded')});
        }
        throw new Error('unexpected method ' + m.method);
    }
    const s = D.createDraftSession({
        schema: 2, kv: Object.assign({}, sim.kv), loadedKv: Object.assign({}, sim.loadedKv), epoch: Object.assign({}, EPOCH12),
        baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: GOOD_CAPS, send,
        readLiveKv: () => Object.assign({}, sim.kv), readRuntimeEvidence: () => sim.ev || null,
    });
    return {s, sim, send};
}

test('PR3 runTransaction reusePreview confirms once on previewed planId and polls to loaded', async () => {
    const {s, sim} = makeSimSession('async');
    s.setFieldDraft('ss_basic_dns_plan', '2');
    const pv = await s.preview('apply', {keys: ['ss_basic_dns_plan'], requestId: 'U_PR3_REUSE'});
    assert.equal(pv.ok, true);
    const beforePreviews = sim.previews;
    const res = await s.runTransaction('apply', {reusePreview: true, requestId: pv.requestId, pollIntervalMs: 1});
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.receipt.state, 'loaded');
    assert.equal(res.loadedVerified, true);
    assert.equal(sim.previews, beforePreviews, 'no second preview when reusing confirmed plan');
    assert.equal(sim.confirms, 1);
    assert.ok(sim.queries.length >= 3 && sim.queries.every(id => id === 'U_PR3_REUSE'));
    assert.equal(res.confirmView.planId, pv.plan.planId);
    H.assertUserView(s.getUserStatusView(), {
        state: 'success', message: fixture.copy.success, primaryAction: fixture.actions.viewResult,
        forbidActionIds: fixture.actionIds.manualQuery, loadSavedCount: 0, manualQueryRequired: false,
    }, fixture);
});

test('PR3 runTransaction reusePreview rejects changed drafts with REPLAN and zero confirm', async () => {
    const {s, sim} = makeSimSession('async');
    s.setFieldDraft('ss_basic_dns_plan', '2');
    const pv = await s.preview('apply', {keys: ['ss_basic_dns_plan'], requestId: 'U_PR3_STALE'});
    assert.equal(pv.ok, true);
    s.setFieldDraft('ss_basic_dns_plan', '1');
    const res = await s.runTransaction('apply', {reusePreview: true, requestId: pv.requestId, pollIntervalMs: 1});
    assert.equal(res.ok, false);
    assert.equal(res.code, 'REPLAN');
    assert.equal(sim.confirms, 0);
    assert.equal(s.getDraftCount(), 0);
});

test('PR3 runTransaction permanent accepted is bounded by maxPolls and never fakes loaded', async () => {
    const {s, sim} = makeSimSession('permanent_accepted');
    s.setFieldDraft('ss_basic_dns_plan', '2');
    const res = await s.runTransaction('apply', {requestId: 'U_PR3_PERM', pollIntervalMs: 1, maxPolls: 4, maxDurationMs: 1000});
    assert.equal(sim.confirms, 1);
    assert.equal(sim.queries.length, 4);
    assert.equal(res.pollTimedOut, true);
    assert.equal(res.receipt.state, 'accepted');
    assert.equal(res.ok, false);
    assert.equal(res.loadedVerified, false);
    assert.equal(res.view.loadedVerified, false);
});

test('PR3 runTransaction enforces maxDurationMs and cancellation token without re-confirm', async () => {
    const {s, sim} = makeSimSession('permanent_accepted');
    s.setFieldDraft('ss_basic_dns_plan', '2');
    const start = Date.now();
    const res = await s.runTransaction('apply', {requestId: 'U_PR3_TIME', pollIntervalMs: 25, maxPolls: 500, maxDurationMs: 60});
    assert.ok(Date.now() - start < 200, 'bounded by maxDurationMs rather than maxPolls');
    assert.equal(res.ok, false);
    assert.notEqual(res.receipt.state, 'loaded');
    assert.equal(sim.confirms, 1);

    const second = makeSimSession('permanent_accepted');
    second.s.setFieldDraft('ss_basic_dns_plan', '2');
    let polls = 0;
    const cRes = await second.s.runTransaction('apply', {
        requestId: 'U_PR3_CANCEL', pollIntervalMs: 1, maxPolls: 50,
        isCancelled: () => ++polls > 2,
    });
    assert.equal(cRes.ok, false);
    assert.equal(second.sim.confirms, 1);
    assert.ok(second.sim.queries.length <= 3);
});

test('PR3 runTransaction stops immediately on explicit failed receipt', async () => {
    const {s, sim} = makeSimSession('failed');
    s.setFieldDraft('ss_basic_dns_plan', '2');
    const res = await s.runTransaction('apply', {requestId: 'U_PR3_FAIL', pollIntervalMs: 1, maxPolls: 20});
    assert.equal(sim.confirms, 1);
    assert.equal(sim.queries.length, 1);
    assert.equal(res.ok, false);
    assert.equal(res.receipt.state, 'failed');
    assert.equal(res.loadedVerified, false);
    H.assertUserView(s.getUserStatusView(), {
        state: 'failed', primaryAction: fixture.actions.repreview,
        forbidActionIds: fixture.actionIds.manualQuery, loadSavedCount: 0,
    }, fixture);
});

for (const pluginName of ['tasks', 'fields', 'network']) {
    vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'fancyss/res/fss4-ux-' + pluginName + '.js'), 'utf8'), {window: {Fss4UX: UX}}, {filename: pluginName});
}

function mountUx(mode) {
    const {win, doc} = createMiniWindow({hash: '#dns'});
    const storageMap = new Map();
    win.sessionStorage = {
        getItem: k => (storageMap.has(k) ? storageMap.get(k) : null),
        setItem: (k, v) => { storageMap.set(k, String(v)); },
        removeItem: k => { storageMap.delete(k); },
        clear: () => { storageMap.clear(); },
    };
    win.db_ss = {ss_basic_dns_plan: '1', ss_basic_mode: '7', ss_basic_enable: '1', ss_basic_chng: '3', ss_basic_smrt: '1'};
    win.db_fss = {fss_data_schema: '2'};
    win.Fss4Nav = require(path.join(ROOT, 'fancyss/res/fss4-nav.js'));
    win.Fss4DnsConfig = require(path.join(ROOT, 'fancyss/res/fss4-dns-config.js'));
    win.Fss4Txn = T;
    win.FSS4_UX_FLOW_POLL_OPTS = {pollIntervalMs: 5, maxPolls: 6, maxDurationMs: 1000};
    win.scrollTo = () => {};
    win.requestAnimationFrame = fn => fn();
    const sim = {kv: {ss_basic_dns_plan: '1'}, loadedKv: {ss_basic_dns_plan: '1'}, savedRev: 12, loadedRev: mode === 'clean_unverified' ? null : 12,
        loadedDns: mode === 'clean_unverified' ? null : '1', runEpoch: 7, dnsBefore: '1', plans: {}, seq: 0, confirms: 0, queries: 0, lastRequestId: null, ev: null,
        previewChanges: [], applyCount: 0, taskOp: null, guardState: 'unchanged', resolveOnQuery: false,
        reconcileCalls: 0, lastReconcileArgs: null, reconcileBehavior: null, events: []};
    win.__sim = sim;
    function epoch() {
        return {bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev, resourceDigest: 'r1', capabilityDigest: 'c1'};
    }
    function probeData() {
        return {
            ok: true, transport: 'http', hasSessionToken: true, sessionTtlSec: 300, dnsPlanAuthorized: true,
            allowedScopes: ['dns.plan'], realWriteScope: 'dns.plan', field: 'ss_basic_dns_plan',
            savedRevision: sim.savedRev, loadedRevision: sim.loadedRev, dnsBefore: sim.dnsBefore, loadedDns: sim.loadedDns,
            externalDrift: false, serviceEnabled: true, guardState: sim.guardState, bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch,
            durabilityOk: true, legacyLockBusy: false, epoch: epoch(), capabilities: GOOD_CAPS,
            tools: {ssconfig: true, listenerCheck: true, dnsclient: true},
        };
    }
    let lp = probeData();
    function send(raw) {
        const m = JSON.parse(raw);
        if (m.method === 'change.preview') {
            sim.seq += 1;
            const digest = ('abcdef0123456789'.repeat(4)).slice(0, 60) + String(1000 + sim.seq).slice(-4);
            const pid = 'P' + digest;
            sim.lastPlanId = pid;
            sim.previewChanges.push({op: m.data.op, changes: JSON.parse(JSON.stringify(m.data.changes || []))});
            sim.plans[pid] = {op: m.data.op, pure: m.data.changes.length === 0,
                target: m.data.changes[0] ? m.data.changes[0].after : sim.kv.ss_basic_dns_plan};
            return JSON.stringify({v: 1, method: m.method, kind: 'response', data: {
                baseRevision: m.data.baseRevision, epoch: m.data.epoch, op: m.data.op, scope: m.data.scope, changes: m.data.changes,
                planId: pid, inputDigest: digest, effects: m.data.op === 'save' ? [] : ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'], snapshotId: 'R12', expiresAt: null, ttlSec: 300,
            }});
        }
        if (m.method === 'change.confirm') {
            sim.confirms += 1;
            const rid = m.data.requestId;
            sim.lastRequestId = rid;
            sim.target = sim.plans[m.data.planId].target;
            sim.taskOp = sim.plans[m.data.planId].op;
            return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, rid, 'accepted')});
        }
        if (m.method === 'change.query') {
            sim.queries += 1;
            sim.events.push('query:' + m.data.requestId);
            if (sim.taskOp === 'save' && !sim.resolveOnQuery) {
                sim.kv.ss_basic_dns_plan = sim.target; sim.dnsBefore = sim.target; sim.savedRev = 13;
                sim.ev = null;
                return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, m.data.requestId, 'saved_only', {
                    savedRevision: 13, loadedRevision: sim.loadedRev, components: {dns: 'pending'}, nextAction: 'apply',
                })});
            }
            sim.applyCount += 1;
            if (mode === 'unknown' && !sim.resolveOnQuery) {
                sim.kv.ss_basic_dns_plan = sim.target; sim.dnsBefore = sim.target; sim.savedRev = 13;
                return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, m.data.requestId, 'unknown', {
                    savedRevision: 13, loadedRevision: null, components: {dns: 'unknown'},
                    guardState: sim.guardState === 'active' ? 'active' : 'unknown',
                    rollback: 'unavailable', nextAction: 'reconcile', failure: {code: 'READBACK_TIMEOUT', path: 'readback'},
                })});
            }
            sim.kv.ss_basic_dns_plan = sim.target; sim.loadedKv.ss_basic_dns_plan = sim.target;
            sim.dnsBefore = sim.target; sim.loadedDns = sim.target; sim.savedRev = 13; sim.loadedRev = 13; sim.runEpoch = 8;
            sim.ev = {dnsPlan: sim.target, savedRevision: 13, loadedRevision: 13, runEpoch: 8, lastRequestId: m.data.requestId,
                bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'};
            return JSON.stringify({v: 1, method: m.method, kind: 'response', data: rec(sim, m.data.requestId, 'loaded')});
        }
        throw new Error('unexpected ' + m.method);
    }
    const bridge = {
        probe: () => { lp = probeData(); return Promise.resolve(lp); },
        createDraftSessionOpts: ov => Object.assign({schema: 2, kv: Object.assign({}, sim.kv), loadedKv: Object.assign({}, sim.loadedKv),
            epoch: epoch(), baseRevision: sim.savedRev, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev,
            transport: 'http', capabilities: GOOD_CAPS, send, readLiveKv: () => Object.assign({}, sim.kv),
            readRuntimeEvidence: () => sim.ev ? Object.assign({}, sim.ev) : null}, ov || {}),
        getLastProbe: () => lp,
        getRuntimeEvidence: () => sim.rtOverride !== undefined ? sim.rtOverride : (sim.ev ? Object.assign({}, sim.ev) : null),
        reconcileGuard: (opts) => {
            sim.reconcileCalls += 1;
            sim.lastReconcileArgs = Object.assign({}, opts);
            sim.events.push('reconcile:' + opts.requestId);
            if (typeof sim.reconcileBehavior === 'function') return Promise.resolve(sim.reconcileBehavior(opts));
            return Promise.resolve({ok: false, code: 'TRANSPORT_UNAVAILABLE', reconciled: false, guardState: 'active', writes: 0});
        },
    };
    const createdSessions = [];
    const sessionReconcileCounts = new Map();
    win.Fss4Drafts = Object.assign(Object.create(D), {
        createDraftSession: (opts) => {
            const s = D.createDraftSession(opts);
            createdSessions.push(s);
            sessionReconcileCounts.set(s, 0);
            const origReconcile = s.reconcile.bind(s);
            s.reconcile = (ro) => { sessionReconcileCounts.set(s, (sessionReconcileCounts.get(s) || 0) + 1); return origReconcile(ro); };
            return s;
        },
    });
    win.Fss4Transport = {createRouterTransport: () => bridge};
    win.$ = {ajax: ({url, success}) => {
        const data = url === '/_api/ss' ? win.db_ss : (url === '/_api/fss_data' ? {fss_data_schema: '2'} : {});
        success({result: [data]});
    }};
    doc.contains = n => doc.body.contains(n);
    const root = doc.createElement('div');
    doc.body.appendChild(root);
    const u = UX.create(win, root);
    return {u, win, doc, sim, storage: storageMap, sessions: createdSessions,
        sessionReconcileCalls: s => sessionReconcileCounts.get(s) || 0};
}

function findBtn(doc, text) {
    return doc.querySelectorAll('button').find(b => b.textContent === text) || null;
}
function selectDnsPlan(doc, val) {
    const wrap = doc.getElementById('ux-ss_basic_dns_plan');
    assert.ok(wrap, 'DNS plan segmented group exists');
    const b = Array.from(wrap.querySelectorAll('button')).find(x => x.getAttribute('data-ux-plan') === val);
    assert.ok(b, 'DNS plan button for ' + val + ' exists');
    b.click();
}
function clickPageSaveBtn(doc) {
    const bar = doc.querySelector('[data-ux-savebar]') || doc;
    const b = findBtn(bar, '保存并生效');
    assert.ok(b, 'page save bar offers 保存并生效');
    b.click();
}
function footerOf(doc) {
    const f = doc.querySelector('.ux-footer');
    assert.ok(f && !f.hidden, 'global footer is visible');
    return f;
}
function topDialog(doc) {
    const list = doc.querySelectorAll('.ux-dialog');
    return list[list.length - 1] || null;
}
function stageDnsDraft(m, value) {
    m.u.set('ss_basic_dns_plan', String(value), {scope: 'dns.plan'});
    m.u.render();
}

test('PR3 fss4-ux footer editing/clean semantics and single-card technical details', async () => {
    const clean = mountUx('clean_unverified');
    await sleep(20);
    clean.u.render();
    let f = clean.doc.querySelector('.ux-footer');
    assert.equal(f.hidden, true, 'clean global footer is hidden');
    assert.equal(f.textContent, '', 'clean global footer has no content');
    assert.equal(clean.u.items().length, 0);
    assert.equal(clean.u.evidence().loadedRevision, null);
    assert.equal(Array.from(f.querySelectorAll('button')).filter(b => /加载已保存|应用已保存/.test(b.textContent)).length, 0);

    const m = mountUx('normal');
    await sleep(20);
    stageDnsDraft(m, '2');
    f = footerOf(m.doc);
    assert.ok(f.textContent.includes('1 项待生效，尚未改变流量'));
    assert.equal(Array.from(f.querySelectorAll('button')).filter(b => b.textContent === '保存并生效').length, 1);
    assert.ok(findBtn(m.doc, '仅保存（不应用到运行）'));

    findBtn(f, '保存并生效').click();
    for (let i = 0; i < 100 && !findBtn(m.doc, '确认并生效'); i++) await sleep(5);
    const cardBtn = findBtn(m.doc, '确认并生效');
    assert.ok(cardBtn, 'confirmation card rendered');
    const dlg = topDialog(m.doc);
    const details = dlg.querySelectorAll('details');
    const techDetails = Array.from(details).filter(d => d.hasAttribute('data-fss4-technical-details'));
    assert.ok(techDetails.length > 0);
    for (const d of techDetails) assert.equal(d.hasAttribute('open'), false, 'technical details collapsed by default');
    const clone = dlg.cloneNode(true);
    clone.querySelectorAll('details').forEach(n => n.parentNode.removeChild(n));
    for (const tok of fixture.technical.mainForbiddenTokens) {
        assert.ok(!clone.textContent.includes(tok), 'main card must not contain ' + tok + ': ' + clone.textContent);
    }
    assert.ok(Array.from(details).some(d => d.textContent.includes(m.sim.lastPlanId)), 'technical details contain planId');
    cardBtn.click();
    for (let i = 0; i < 200 && m.sim.loadedRev !== 13; i++) await sleep(5);
    await sleep(30);
    assert.equal(m.sim.confirms, 1);
    assert.equal(m.sim.loadedRev, 13);
    assert.ok(!findBtn(m.doc, '加载已保存 DNS'));
});

test('PR3 fss4-ux unknown keeps query-original and manual reconcile without re-confirm', async () => {
    const m = mountUx('unknown');
    await sleep(20);
    stageDnsDraft(m, '2');
    findBtn(footerOf(m.doc), '保存并生效').click();
    for (let i = 0; i < 100 && !findBtn(m.doc, '确认并生效'); i++) await sleep(5);
    findBtn(m.doc, '确认并生效').click();
    for (let i = 0; i < 200 && !findBtn(m.doc, '核对恢复'); i++) await sleep(5);
    assert.ok(findBtn(m.doc, '查询上次结果'), 'unknown modal offers query original');
    assert.ok(findBtn(m.doc, '核对恢复'), 'unknown modal offers manual reconcile');
    assert.equal(m.sim.confirms, 1);
    const qBefore = m.sim.queries;
    findBtn(topDialog(m.doc), '关闭').click();
    const footer = footerOf(m.doc);
    assert.doesNotMatch(footer.textContent, /尚未改变流量|保存并生效|放弃更改/);
    findBtn(footer, '查询上次结果').click();
    for (let i = 0; i < 100 && m.sim.queries === qBefore; i++) await sleep(5);
    await sleep(20);
    assert.ok(m.sim.queries > qBefore, 'manual query ran read-only original query');
    assert.equal(m.sim.confirms, 1, 'manual query never re-confirms');
    assert.ok(m.u.state.receipts()[0] && m.u.state.receipts()[0].pending);
    findBtn(m.doc, '核对恢复').click();
    assert.ok(findBtn(m.doc, '确认核对恢复'), 'reconcile requires separate explicit confirmation');
    assert.equal(m.sim.confirms, 1);
});

test('DNS page draft offers only progress and query while a receipt is pending', async () => {
    const m = mountUx('unknown');
    await sleep(20);
    let releaseHeldQuery = null, heldQuery = false;
    const origCreate = m.win.Fss4Drafts.createDraftSession;
    m.win.Fss4Drafts.createDraftSession = opts => origCreate(Object.assign({}, opts, {
        send(raw) {
            if (!heldQuery && JSON.parse(raw).method === 'change.query') {
                heldQuery = true;
                return new Promise(resolve => {
                    releaseHeldQuery = () => { releaseHeldQuery = null; resolve(opts.send(raw)); };
                });
            }
            return opts.send(raw);
        },
    }));
    selectDnsPlan(m.doc,'2');
    clickPageSaveBtn(m.doc);
    for (let i=0;i<100 && !releaseHeldQuery;i++) await sleep(5);
    assert.ok(releaseHeldQuery, 'confirm completed and first query is in flight');
    const card = m.doc.querySelector('[data-ux-task-float]');
    assert.ok(card, 'page save enters floating progress card directly');
    assert.equal(card.parentNode, m.doc.body);
    assert.equal(card.getAttribute('data-task-state'), 'running');
    assert.equal(m.doc.querySelectorAll('.ux4-mask').length, 0, 'progress card is non-blocking (zero modal masks)');
    assert.equal(findBtn(m.doc, '确认并生效'), null, 'page save auto chain opens no preview confirmation card');
    assert.equal(!!m.doc.querySelector('[data-ux-savebar] .ux-savebar'), false, 'DNS savebar hidden while task active');
    assert.equal(m.doc.querySelector('.ux-footer').hidden, true, 'global footer hidden while floating progress card active');
    releaseHeldQuery();
    for (let i=0;i<200 && !findBtn(m.doc,'查询上次结果');i++) await sleep(5);
    assert.ok(findBtn(topDialog(m.doc), '查询上次结果'), 'unknown result offers query original');
    assert.ok(findBtn(topDialog(m.doc), '核对恢复'), 'unknown result offers manual reconcile');
    assert.equal(m.u.progress.visible(), false, 'unknown closes floating progress card');
    assert.equal(m.u.state.receipts()[0].pending, true, 'unknown keeps task pending');
    assert.equal(m.sim.confirms, 1);
    assert.equal(!!m.doc.querySelector('[data-ux-savebar] .ux-savebar'), false);
    findBtn(topDialog(m.doc), '关闭').click();
    await sleep(20);
    assert.ok(findBtn(footerOf(m.doc), '查询上次结果'));
    assert.ok(findBtn(footerOf(m.doc), '核对恢复'));
    assert.doesNotMatch(footerOf(m.doc).textContent, /保存并生效|放弃更改/);
    assert.equal(!!m.doc.querySelector('[data-ux-savebar] .ux-savebar'), false);
    const box = m.doc.getElementById('ux-ss_basic_node_ipv4_only');
    box.checked = true;
    box._listeners.find(l=>l.type==='change').fn({target:box});
    m.sim.resolveOnQuery = true;
    findBtn(footerOf(m.doc),'查询上次结果').click();
    for (let i=0;i<100 && m.u.state.receipts()[0].pending;i++) await sleep(5);
    assert.equal(m.u.state.receipts()[0].status,'loaded');
    assert.equal(m.doc.getElementById('ux-ss_basic_node_ipv4_only').checked,true);
    assert.ok(m.doc.querySelector('[data-ux-savebar] .ux-savebar'));
    assert.equal(m.sim.confirms,1);
});

function m_simLoaded(sim) { return sim.loadedRev === 13 && sim.savedRev === 13; }

test('PR5 runTransaction transient query transport faults query original id and never re-confirm', async () => {
    const {s, sim} = makeSimSession('async', {transientQueryFaults: 2});
    s.setFieldDraft('ss_basic_dns_plan', '2');
    const res = await s.runTransaction('apply', {requestId: 'U_PR5_TRANSIENT', pollIntervalMs: 1, maxPolls: 12, maxDurationMs: 5000});
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.receipt.state, 'loaded');
    assert.equal(res.loadedVerified, true);
    assert.equal(sim.confirms, 1);
    assert.ok(sim.queries.length >= 3 && m_simLoaded(sim), 'transient faults recovered by querying original task: ' + sim.queries.length);
    assert.ok(sim.queries.every(id => id === 'U_PR5_TRANSIENT'), 'every change.query uses original requestId');
});

test('PR5 fss4-ux explicit save-only then apply-saved pure apply writes no value and keeps savedRevision', async () => {
    const m = mountUx('normal');
    await sleep(20);
    stageDnsDraft(m, '2');
    findBtn(footerOf(m.doc), '仅保存（不应用到运行）').click();
    for (let i = 0; i < 100 && !findBtn(m.doc, '确认仅保存'); i++) await sleep(5);
    findBtn(m.doc, '确认仅保存').click();
    for (let i = 0; i < 200 && m.sim.savedRev !== 13; i++) await sleep(5);
    await sleep(30);
    assert.equal(m.sim.savedRev, 13);
    assert.equal(m.sim.loadedRev, 12, 'save-only never advances loadedRevision');
    assert.equal(m.sim.loadedKv.ss_basic_dns_plan, '1', 'save-only never updates loaded DNS value');
    assert.equal(m.sim.applyCount, 0, 'save-only performed 0 applies/reloads');
    assert.equal(m.sim.confirms, 1);

    if (topDialog(m.doc)) { m.u.close(); m.u.render(); }
    let f = footerOf(m.doc);
    assert.ok(f.textContent.includes('已保存，尚未应用到运行'), 'saved-only footer copy: ' + f.textContent);
    const applyBtn = Array.from(f.querySelectorAll('button')).find(b => b.textContent === '应用已保存版本');
    assert.ok(applyBtn, 'footer exposes 应用已保存版本');
    applyBtn.click();
    assert.equal(findBtn(m.doc, '确认并生效'), null, 'footer 应用已保存版本 runs pure apply directly without preview card');
    assert.equal(m.u.modalDepth(), 0, 'auto apply-saved uses non-blocking progress card instead of modal');
    for (let i = 0; i < 200 && m.sim.loadedRev !== 13; i++) await sleep(5);
    await sleep(30);
    assert.equal(m.sim.loadedRev, 13);
    assert.equal(m.sim.savedRev, 13, 'pure apply after save-only must not bump savedRevision');
    assert.equal(m.sim.loadedKv.ss_basic_dns_plan, '2', 'runtime loaded the saved value 2');
    assert.equal(m.sim.applyCount, 1, 'exactly one apply executed');
    assert.equal(m.sim.confirms, 2, 'one confirm for save-only and one for explicit apply');
    const purePv = m.sim.previewChanges[m.sim.previewChanges.length - 1];
    assert.equal(purePv.op, 'apply');
    assert.deepEqual(Array.from(purePv.changes), [], 'apply-saved previews changes=[] (no value rewrite)');
    if (topDialog(m.doc)) { m.u.close(); m.u.render(); }
    f = m.doc.querySelector('.ux-footer');
    assert.equal(f.hidden, true, 'clean footer hidden after apply-saved completes');
    assert.equal(Array.from(f.querySelectorAll('button')).filter(b => b.textContent === '应用已保存版本').length, 0);
    assert.ok(!findBtn(m.doc, '应用已保存版本'), 'no 应用已保存版本 action remains after apply-saved');
    assert.ok(!f.textContent.includes('加载已保存 DNS'));
});

test('applying the saved DNS version keeps a different local plan selection', async () => {
    const m = mountUx('normal');
    await sleep(20);
    stageDnsDraft(m, '2');
    findBtn(footerOf(m.doc),'仅保存（不应用到运行）').click();
    for (let i=0;i<100 && !findBtn(m.doc,'确认仅保存');i++) await sleep(5);
    findBtn(m.doc,'确认仅保存').click();
    for (let i=0;i<100 && m.sim.savedRev!==13;i++) await sleep(5);
    await sleep(20);
    m.u.close();
    selectDnsPlan(m.doc, '1');
    m.u.dnsReview({op:'apply', targetValue:'1', auto:false});
    for (let i=0;i<100 && !findBtn(topDialog(m.doc),'应用已保存版本');i++) await sleep(5);
    assert.ok(topDialog(m.doc) && findBtn(topDialog(m.doc), '应用已保存版本'), 'non-auto preview card offers pure apply-saved');
    findBtn(topDialog(m.doc),'应用已保存版本').click();
    for (let i=0;i<100 && !findBtn(m.doc,'确认并生效');i++) await sleep(5);
    findBtn(m.doc,'确认并生效').click();
    for (let i=0;i<100 && m.sim.loadedRev!==13;i++) await sleep(5);
    await sleep(20);
    m.u.close();
    assert.equal(m.sim.loadedKv.ss_basic_dns_plan, '2');
    assert.deepEqual(Array.from(m.sim.previewChanges.at(-1).changes), []);
    assert.match(m.doc.body.textContent, /待保存：ChinaDNS-NG/);
    assert.equal(m.doc.querySelectorAll('.ux-net-runtime-status').length,1);
});

function hasAncestorTag(node, tagName) {
    let cur = node && node.parentNode;
    while (cur) {
        if (String(cur.tagName || '').toLowerCase() === tagName) return true;
        cur = cur.parentNode;
    }
    return false;
}

async function driveUxToUnknown(m) {
    await sleep(20);
    stageDnsDraft(m, '2');
    findBtn(footerOf(m.doc), '保存并生效').click();
    for (let i = 0; i < 100 && !findBtn(m.doc, '确认并生效'); i++) await sleep(5);
    findBtn(m.doc, '确认并生效').click();
    for (let i = 0; i < 200 && !findBtn(m.doc, '核对恢复'); i++) await sleep(5);
    assert.ok(findBtn(m.doc, '核对恢复'), 'reached unknown result card');
    return m.sim.lastRequestId;
}

async function clickAndWait(m, label, done, maxMs = 3000) {
    const b = findBtn(m.doc, label);
    assert.ok(b && !b.disabled, 'expected enabled button ' + label);
    b.click();
    const start = Date.now();
    while (!done() && Date.now() - start < maxMs) await sleep(5);
    await sleep(40);
}

test('PR3 review reconcile: unresolved non-active guard never clears pending, storage or session lock', async () => {
    for (const faultQuery of [false, true]) {
        const m = mountUx('unknown');
        const origId = await driveUxToUnknown(m);
        const storedBefore = JSON.parse(m.storage.get('fss4.ux.pending.v1'));
        assert.equal(storedBefore.id, origId);
        const sess = m.sessions.find(s => s.getRequestId && s.getRequestId() === origId);
        assert.ok(sess && sess.getPhase() === 'unknown', 'session starts locked in unknown');
        if (faultQuery) {
            sess.queryOriginal = async () => ({ok: false, kind: 'fault', code: 'TRANSPORT_UNAVAILABLE', writes: null});
        }
        findBtn(m.doc, '核对恢复').click();
        await clickAndWait(m, '确认核对恢复', () => !!findBtn(m.doc, '查询上次结果') && findBtn(m.doc, '核对恢复') !== null);
        assert.equal(m.sim.reconcileCalls, 0, 'non-active guard must NOT call change.reconcile');
        assert.equal(m.sim.confirms, 1, 'never re-confirms during reconcile');
        assert.ok(m.u.state.receipts()[0] && m.u.state.receipts()[0].pending === true, 'pending task retained');
        assert.equal(m.u.state.receipts()[0].id, origId, 'original requestId preserved in receipts');
        const storedAfter = JSON.parse(m.storage.get('fss4.ux.pending.v1') || 'null');
        assert.ok(storedAfter && storedAfter.id === origId && storedAfter.kind === 'dns', 'storage still holds original task id');
        assert.equal(sess.getPhase(), 'unknown', 'local unknown lock must NOT be wiped by failed manual reconcile');
        assert.equal(m.sessionReconcileCalls(sess), 0, 'session.reconcile local unlock never called on unresolved query');
    }
});

test('PR3 review reconcile: active guard only lifted by complete change.reconcile covering original task', async () => {
    // 1. Partial / unverified change.reconcile (missing original task in clearedTasks) keeps guard + pending + storage.
    const failM = mountUx('unknown');
    const failOrig = await driveUxToUnknown(failM);
    failM.sim.guardState = 'active';
    failM.sim.reconcileBehavior = opts => ({ok: true, requestId: opts.requestId, reconciled: true, guardState: 'unchanged', clearedTasks: []});
    findBtn(failM.doc, '核对恢复').click();
    await clickAndWait(failM, '确认核对恢复', () => !!findBtn(failM.doc, '确认核对恢复') || !!findBtn(failM.doc, '核对恢复'));
    assert.equal(failM.sim.reconcileCalls, 1, 'active guard called change.reconcile once');
    assert.notEqual(failM.sim.lastReconcileArgs.requestId, failOrig, 'change.reconcile uses fresh requestId, never original id');
    assert.ok(failM.u.state.receipts()[0].pending, 'pending task preserved after incomplete change.reconcile');
    assert.equal(JSON.parse(failM.storage.get('fss4.ux.pending.v1')).id, failOrig, 'storage original id preserved');
    assert.equal(failM.u.evidence().canWriteDns, false, 'write remains closed under active guard');

    // 2. Full change.reconcile success: query original first, then change.reconcile with fresh id, then clear + unlock.
    const okM = mountUx('unknown');
    const okOrig = await driveUxToUnknown(okM);
    okM.sim.guardState = 'active';
    okM.sim.reconcileBehavior = opts => { okM.sim.guardState = 'unchanged'; return {ok: true, requestId: opts.requestId, reconciled: true, guardState: 'unchanged',
        clearedTasks: [okOrig], savedRevision: 13, loadedRevision: 12, dnsPlan: '2', writes: 0}; };
    findBtn(okM.doc, '核对恢复').click();
    await clickAndWait(okM, '确认核对恢复', () => !topDialog(okM.doc));
    assert.equal(okM.sim.reconcileCalls, 1);
    assert.equal(okM.sim.lastReconcileArgs.requestId.startsWith('REC_'), true);
    const qIdx = okM.sim.events.lastIndexOf('query:' + okOrig);
    const rIdx = okM.sim.events.findIndex(e => e === 'reconcile:' + okM.sim.lastReconcileArgs.requestId);
    assert.ok(qIdx >= 0 && rIdx > qIdx, 'original task queried before change.reconcile: ' + JSON.stringify(okM.sim.events));
    assert.equal(okM.u.state.receipts().filter(r => r.id === okOrig && r.pending).length, 0, 'no pending entry left for reconciled task');
    assert.equal(okM.u.state.receipts().filter(r => r.id === okOrig).length, 1, 'history keeps single deduplicated entry for original id');
    assert.equal(okM.storage.has('fss4.ux.pending.v1'), false, 'sessionStorage pending key removed only after proven reconcile');
    assert.equal(okM.u.evidence().canWriteDns, false, 'post-reconcile keeps write gated until config sync');
    assert.ok(String(okM.u.state.guardBanner() && okM.u.state.guardBanner().textContent).includes('同步最新配置'), 'post-reconcile offers sync entry');
});

test('PR3 review reconcile: trusted terminal from query resolves non-guard task without change.reconcile', async () => {
    const m = mountUx('unknown');
    const origId = await driveUxToUnknown(m);
    m.sim.resolveOnQuery = true;
    findBtn(m.doc, '核对恢复').click();
    await clickAndWait(m, '确认核对恢复', () => m.u.state.receipts()[0] && m.u.state.receipts()[0].pending === false);
    assert.equal(m.sim.reconcileCalls, 0, 'non-active guard resolved by trusted query never calls change.reconcile');
    assert.equal(m.sim.confirms, 1);
    assert.equal(m.storage.has('fss4.ux.pending.v1'), false);
    assert.equal(m.u.state.receipts()[0].id, origId);
    assert.equal(m.u.state.receipts()[0].pending, false);
    assert.equal(m.u.items().length, 0, 'verified loaded terminal clears applied local draft');
});

test('PR3 review save-only lives in secondary details menus and overview requires runtime evidence', async () => {
    const m = mountUx('normal');
    await sleep(20);
    stageDnsDraft(m, '2');
    const footer = footerOf(m.doc);
    const fSaveBtns = Array.from(footer.querySelectorAll('button')).filter(b => b.textContent === '仅保存（不应用到运行）');
    assert.equal(fSaveBtns.length, 1);
    assert.ok(hasAncestorTag(fSaveBtns[0], 'details'), 'footer save-only is inside <details> secondary menu');
    const fDetails = fSaveBtns[0].parentNode.parentNode;
    assert.equal(fDetails.tagName.toLowerCase(), 'details');
    assert.equal(fDetails.hasAttribute('open'), false, 'footer save-only menu collapsed by default');
    assert.ok(fDetails.querySelector('summary'), 'details menu has keyboard-operable native summary');
    assert.equal(fSaveBtns[0].getAttribute('type'), 'button');

    findBtn(footer, '保存并生效').click();
    for (let i = 0; i < 100 && !findBtn(m.doc, '确认并生效'); i++) await sleep(5);
    const dlg = topDialog(m.doc);
    const cardSaveBtns = Array.from(dlg.querySelectorAll('button')).filter(b => b.textContent === '仅保存（不应用到运行）');
    assert.equal(cardSaveBtns.length, 1, 'only one save-only entry inside confirmation card');
    assert.ok(hasAncestorTag(cardSaveBtns[0], 'details'), 'card save-only inside details secondary menu, not flat action row');
    assert.equal(cardSaveBtns[0].className.includes('primary'), false);
    findBtn(dlg, '取消').click();
    stageDnsDraft(m, '1');
    assert.equal(m.u.items().length, 0);

    // Open & cancel one preview to initialize uxDns bridge/probe, then test clean overview evidence gate.
    m.u.dnsReview({op: 'apply'});
    for (let i = 0; i < 100 && !findBtn(m.doc, '确认并生效'); i++) await sleep(5);
    findBtn(m.doc, '取消').click();

    m.sim.rtOverride = null; // revisions equal and loadedRevision non-null, but no verified runtime evidence
    m.u.dnsReview();
    let text = topDialog(m.doc).textContent;
    assert.ok(text.includes('运行状态待核实'), 'overview says 运行状态待核实 without verified runtime evidence');
    assert.ok(!text.includes('当前配置已生效'), 'overview must not claim 当前配置已生效 from revision equality alone');
    findBtn(topDialog(m.doc), '取消').click();

    m.sim.rtOverride = {dnsPlan: '1', savedRevision: 12, loadedRevision: 12, runEpoch: 7, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'};
    m.u.dnsReview();
    text = topDialog(m.doc).textContent;
    assert.ok(text.includes('当前配置已生效'), 'overview positive control with verified runtime evidence: ' + text);
});

test('PR311 review: protected receipt preserves pending+storage, shows protected footer, and enforces clearedTasks', async () => {
    const m = mountUx('normal');
    await sleep(20);
    // Inject protected receipt via custom session override on sim
    const origCreate = m.win.Fss4Drafts.createDraftSession;
    const protRec = rid => ({
        requestId: rid, state: 'protected', savedRevision: 13, loadedRevision: null,
        bootId: 'B1', wanEpoch: 4, runEpoch: 7,
        components: {dns: 'failed', udp: 'unknown', tcp: 'unknown', query: 'unknown'},
        guardState: 'active', rollback: 'failed', nextAction: 'reconcile',
        failure: {code: 'DNS_VERIFY_FAILED', path: 'query'},
    });
    m.win.Fss4Drafts.createDraftSession = (opts) => origCreate(Object.assign({}, opts, {
        send: (raw) => {
            const req = JSON.parse(raw);
            if (req.method === 'change.preview') return opts.send(raw);
            m.sim.guardState = 'active';
            m.sim.lastRequestId = req.data.requestId;
            return JSON.stringify({v: 1, method: req.method, kind: 'response', data: protRec(req.data.requestId)});
        },
    }));
    selectDnsPlan(m.doc, '2');
    clickPageSaveBtn(m.doc);
    assert.ok(m.doc.querySelector('[data-ux-task-float]'), 'page save starts non-blocking progress card');
    assert.equal(m.doc.querySelectorAll('.ux4-mask').length, 0, 'protected flow progress never blocks via mask');
    assert.equal(findBtn(m.doc, '确认并生效'), null, 'auto page save never renders preview confirm button');
    for (let i = 0; i < 200 && !findBtn(m.doc, '核对恢复'); i++) await sleep(5);
    assert.equal(m.u.progress.visible(), false, 'protected receipt closes progress card into result dialog');

    const origId = m.sim.lastRequestId;
    assert.ok(origId, 'captured protected requestId');
    assert.equal(JSON.parse(m.storage.get('fss4.ux.pending.v1')).id, origId, 'protected task must stay persisted in sessionStorage');
    assert.equal(m.u.state.receipts()[0].pending, true, 'protected task remains pending until reconciled');
    assert.ok(m.u.state.guardButton(), '#main guardButton reflects uxDns protected state');
    assert.equal(m.u.state.maintenanceBlocked(), true, 'maintenanceBlocked reflects uxDns protected state');
    assert.equal(m.doc.querySelector('[data-ux-savebar="dns"] .ux-savebar') === null,true, 'no page actions while protected');
    // Calling nativeAction while uxDns is protected must offer 核对保护状态, not a dead 同步配置 button.
    m.u.state.nativeAction({action: 'service', title: '服务测试', params: {}});
    assert.ok(findBtn(topDialog(m.doc), '核对保护状态'),
        'nativeAction during protected DNS state must direct user to 核对保护状态');
    findBtn(topDialog(m.doc), '取消').click();
    findBtn(topDialog(m.doc), '关闭').click();
    assert.ok(findBtn(footerOf(m.doc), '查看保护与恢复入口'));
    assert.doesNotMatch(footerOf(m.doc).textContent, /尚未改变流量|保存并生效|放弃更改/);

    // Revert local draft and check footer still reports protection, not clean empty state.
    selectDnsPlan(m.doc, '1');
    const footText = m.doc.querySelector('.ux-footer').textContent;
    assert.ok(footText.includes('已暂停相关变更') && footText.includes('查看保护与恢复入口'),
        'footer must show protected copy and entry even when draft count is 0: ' + footText);

    // Empty clearedTasks must be REJECTED (cannot lift guard for protected task).
    m.sim.reconcileBehavior = o => ({ok: true, requestId: o.requestId, reconciled: true, guardState: 'unchanged', clearedTasks: []});
    findBtn(m.doc, '核对恢复').click();
    for (let i = 0; i < 100 && !findBtn(m.doc, '确认核对恢复'); i++) await sleep(5);
    findBtn(m.doc, '确认核对恢复').click();
    for (let i = 0; i < 100 && m.sim.reconcileCalls < 1; i++) await sleep(5);
    await sleep(30);
    assert.equal(m.u.state.receipts()[0].pending, true, 'empty clearedTasks must keep protected task pending');
    assert.equal(JSON.parse(m.storage.get('fss4.ux.pending.v1')).id, origId, 'storage kept after incomplete reconcile');

    // Matching clearedTasks lifts guard and clears pending + storage.
    m.sim.reconcileBehavior = o => {
        m.sim.guardState = 'unchanged';
        return {ok: true, requestId: o.requestId, reconciled: true, guardState: 'unchanged', clearedTasks: [origId]};
    };
    findBtn(m.doc, '核对恢复').click();
    for (let i = 0; i < 100 && !findBtn(m.doc, '确认核对恢复'); i++) await sleep(5);
    findBtn(m.doc, '确认核对恢复').click();
    for (let i = 0; i < 100 && m.sim.reconcileCalls < 2; i++) await sleep(5);
    await sleep(30);
    assert.equal(m.storage.has('fss4.ux.pending.v1'), false, 'storage cleared only after clearedTasks covers origId');
    assert.equal(m.u.state.receipts().filter(r => r.id === origId && r.pending).length, 0);
});

test('PR311 review: CONFLICT repreview resyncs and reopens preview instead of readonly modal, and #dns hides misleading load entry', async () => {
    // 1. Clean unverified #dns page says 运行状态待核实 (no 暂无加载回执) and has no misleading 保存 / 应用 DNS button.
    const clean = mountUx('clean_unverified');
    await sleep(30);
    clean.u.render();
    const dnsText = clean.doc.body.textContent;
    assert.ok(dnsText.includes('运行状态待核实'), '#dns shows 运行状态待核实 without loaded receipt');
    assert.ok(!dnsText.includes('暂无加载回执'), '#dns must not show old 暂无加载回执 copy');
    assert.equal(findBtn(clean.doc, '保存 / 应用 DNS'), null, '#dns hides 保存 / 应用 DNS on clean unverified device');

    // 2. CONFLICT during confirm blocks stale writes, and clicking 重新预览 resyncs and opens fresh preview card.
    const m = mountUx('normal');
    await sleep(20);
    let conflictOnce = true;
    const origCreate = m.win.Fss4Drafts.createDraftSession;
    m.win.Fss4Drafts.createDraftSession = (opts) => origCreate(Object.assign({}, opts, {
        send: (raw) => {
            const req = JSON.parse(raw);
            if (req.method === 'change.confirm' && conflictOnce) {
                conflictOnce = false;
                return JSON.stringify({v: 1, method: req.method, kind: 'error', data: {
                    code: 'CONFLICT', path: 'baseRevision', retry: 'preview', writes: 0,
                    requestId: req.data.requestId, expected: 12, observed: 13,
                }});
            }
            return opts.send(raw);
        },
    }));
    selectDnsPlan(m.doc, '2');
    // Only footer primary CTA should have class 'primary' during DNS edit.
    const mainPrimaryBtns = Array.from(m.doc.querySelector('.ux-body').querySelectorAll('button'))
        .filter(b => b.textContent === '保存 / 应用 DNS' && /\bprimary\b/.test(b.className));
    assert.equal(mainPrimaryBtns.length, 0, '#dns header button must not duplicate primary emphasis with footer');

    clickPageSaveBtn(m.doc);
    assert.ok(m.doc.querySelector('[data-ux-task-float]'), 'page save auto chain starts progress card');
    assert.equal(findBtn(m.doc, '确认并生效'), null, 'auto page save skips preview confirmation card');
    for (let i = 0; i < 200 && !findBtn(m.doc, '重新预览'); i++) await sleep(5);
    assert.equal(m.u.progress.visible(), false, 'CONFLICT closes progress card and shows conflict dialog');
    assert.equal(m.u.evidence().canWriteDns, false, 'stale baseline remains blocked immediately after CONFLICT');

    const previewsBefore = m.sim.seq;
    findBtn(m.doc, '重新预览').click();
    for (let i = 0; i < 100 && !findBtn(m.doc, '确认并生效'); i++) await sleep(5);
    assert.ok(m.sim.seq > previewsBefore, 'clicking 重新预览 after CONFLICT must issue a fresh change.preview');
    assert.ok(!m.doc.querySelector('.ux-dialog').textContent.includes('当前连接未开放直接写入'),
        '重新预览 must open fresh confirmation card instead of readonly modal');
});

test('PR311 review: cross-task mutual exclusion with fss4-ux-tasks and rolled_back view_diff opens review', async () => {
    // 1. Persisted non-DNS pending task (policy) blocks uxEvidence().canWriteDns; uxDns pending blocks policy/maintenance.
    const m = mountUx('normal');
    await sleep(20);
    assert.equal(m.u.evidence().canWriteDns, true, 'baseline canWriteDns is true');
    m.storage.set('fss4.ux.pending.v1', JSON.stringify({id: 'POL_PENDING_1', kind: 'policy', at: Date.now()}));
    m.u.state.startReceipts();
    assert.equal(m.u.evidence().canWriteDns, false, 'non-DNS pending task in fss4-ux-tasks must block DNS writes');
    m.storage.delete('fss4.ux.pending.v1');

    // 2. rolled_back receipt exposes 查看差异 which opens review modal instead of silently closing.
    const rb = mountUx('normal');
    await sleep(20);
    const origCreate = rb.win.Fss4Drafts.createDraftSession;
    rb.win.Fss4Drafts.createDraftSession = (opts) => origCreate(Object.assign({}, opts, {
        send: (raw) => {
            const req = JSON.parse(raw);
            if (req.method === 'change.preview') return opts.send(raw);
            return JSON.stringify({v: 1, method: req.method, kind: 'response', data: {
                requestId: req.data.requestId, state: 'failed', savedRevision: 12, loadedRevision: 12,
                bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: {dns: 'restored'},
                guardState: 'unchanged', rollback: 'restored', nextAction: 'none',
                failure: {code: 'DNS_QUERY_FAILED', path: 'query'},
            }});
        },
    }));
    selectDnsPlan(rb.doc, '2');
    rb.u.dnsReview({op:'apply', targetValue:'2', auto:false});
    for (let i = 0; i < 100 && !findBtn(rb.doc, '确认并生效'); i++) await sleep(5);
    assert.ok(findBtn(rb.doc, '确认并生效'), 'non-auto review opens preview confirmation card');
    findBtn(rb.doc, '确认并生效').click();
    for (let i = 0; i < 200 && !findBtn(rb.doc, '查看差异'); i++) await sleep(5);
    findBtn(rb.doc, '查看差异').click();
    const dlg = rb.doc.querySelector('.ux-dialog');
    assert.ok(dlg && dlg.textContent.includes('待应用修改') && dlg.textContent.includes('DNS 主方案'),
        'clicking 查看差异 on rolled_back must open review dialog showing pending diff: ' + (dlg && dlg.textContent));
});

(async () => {
    let failed = 0;
    for (const c of cases) {
        try { await c.fn(); console.log('PASS', c.name); }
        catch (e) { failed += 1; console.error('FAIL', c.name, '\n', e && e.stack ? e.stack : e); }
    }
    console.log(`fss4_ux_flow_pr3.js: ${cases.length - failed}/${cases.length} passed`);
    if (failed) process.exitCode = 1;
})();

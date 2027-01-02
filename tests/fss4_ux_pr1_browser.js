"use strict";
const assert=require("node:assert/strict"), fs=require("node:fs"), path=require("node:path");
async function setServerCfg(port, cfg) {
    const res = await fetch(`http://127.0.0.1:${port}/__test/config?v=${encodeURIComponent(JSON.stringify(cfg))}`);
    assert.equal(res.status, 200);
}
function installUxFlowSimulatorOnPage(cfg) {
    const initLoadedRev = cfg.loadedRevision === undefined ? 12 : cfg.loadedRevision;
    const mode = cfg.mode || 'async';
    if (cfg.pollOpts) window.FSS4_UX_FLOW_POLL_OPTS = cfg.pollOpts;
    window.__pr1 = {cards: [], wires: [], userQueryClicks: 0, probeCount: 0, manualQueryFnCalls: 0};
    const tracker = {lastEl: null};
    window.__pr1Tracker = tracker;
    const track = {};
    const resetTrack = () => {
        track.progressSeen = false; track.progressStates = []; track.progressOnBody = false;
        track.maxMasksDuringProgress = 0; track.confirmCardSeen = false; track.anyDialogSeen = false;
        track.nonModalOk = true;
    };
    resetTrack();
    window.__pr1Track = track;
    window.__pr1ResetLog = () => { window.__pr1.cards = []; window.__pr1.wires = []; window.__pr1.userQueryClicks = 0; tracker.lastEl = null; resetTrack(); };

    let realFss4UX = null;
    const wrapFss4UX = (v) => {
        if (v && !v.__pr1RegWrapped && typeof v.register === 'function') {
            const origReg = v.register;
            v.register = function(fn) {
                return origReg.call(this, function(u) {
                    window.__pr1Ux = u;
                    return fn.apply(this, arguments);
                });
            };
            try { Object.defineProperty(v, '__pr1RegWrapped', {value: true, enumerable: false}); } catch (_) { v.__pr1RegWrapped = true; }
        }
        return v;
    };
    Object.defineProperty(window, 'Fss4UX', {
        configurable: true, get: () => realFss4UX, set: (v) => { realFss4UX = wrapFss4UX(v); },
    });

    function sampleTrack() {
        const pf = document.querySelector('[data-ux-task-float]');
        const masks = document.querySelectorAll('.ux4-mask').length;
        const dlg = document.querySelector('section.ux-dialog');
        if (pf) {
            track.progressSeen = true;
            const st = pf.getAttribute('data-task-state') || '';
            if (st && track.progressStates.indexOf(st) < 0) track.progressStates.push(st);
            if (pf.parentNode === document.body) track.progressOnBody = true;
            if (masks > track.maxMasksDuringProgress) track.maxMasksDuringProgress = masks;
            if (masks > 0 || document.body.classList.contains('ux4-open') || pf.querySelector('.ux-dialog, .ux4-mask')) track.nonModalOk = false;
        }
        if (dlg) {
            track.anyDialogSeen = true;
            if (Array.from(dlg.querySelectorAll('button')).some(b => /^确认并生效$|^确认仅保存$/.test((b.textContent || '').trim()))) track.confirmCardSeen = true;
        }
    }
    document.addEventListener('readystatechange', () => {
        if (window.__pr1TrackObs || !document.body) return;
        window.__pr1TrackObs = new MutationObserver(sampleTrack);
        window.__pr1TrackObs.observe(document.body, {childList: true, subtree: true, attributes: true, attributeFilter: ['data-task-state', 'class', 'open', 'hidden']});
    });

    const GOOD_CAPS = {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};
    const sim = {
        kv: {ss_basic_dns_plan: '1'}, loadedKv: {ss_basic_dns_plan: '1'},
        savedRev: 12, loadedRev: initLoadedRev, runEpoch: 7,
        dnsBefore: '1', loadedDns: initLoadedRev === null ? null : '1',
        plans: {}, tasks: {}, seq: 0, confirmSends: 0, reloads: 0, applyCommits: 0,
        lastPlanId: null, lastRequestId: null, runtimeEvidence: null,
    };
    window.__pr1Sim = sim;

    function epoch() {
        return {bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev,
            resourceDigest: 'rules1', capabilityDigest: 'cap1'};
    }
    function makeProbe() {
        return {
            ok: true, code: null, transport: 'http', hasSessionToken: true, sessionTtlSec: 300,
            dnsPlanAuthorized: true, allowedScopes: ['dns.plan'], realWriteScope: 'dns.plan', field: 'ss_basic_dns_plan',
            savedRevision: sim.savedRev, loadedRevision: sim.loadedRev, dnsBefore: sim.dnsBefore, loadedDns: sim.loadedDns,
            externalDrift: false, serviceEnabled: true, guardState: 'unchanged', bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch,
            durabilityOk: true, legacyLockBusy: false, epoch: epoch(), capabilities: GOOD_CAPS,
            tools: {ssconfig: true, listenerCheck: true, dnsclient: true},
        };
    }
    let lastProbe = makeProbe();

    function rec(rid, state, over) {
        return Object.assign({
            requestId: rid, state, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev,
            bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch,
            components: state === 'loaded' ? {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'} : {dns: 'pending'},
            guardState: 'unchanged', rollback: 'not_required',
            nextAction: state === 'loaded' ? 'none' : (state === 'saved_only' ? 'apply' : 'query'), failure: null,
        }, over || {});
    }

    function syncSimPlan(v, syncNow) {
        const url = '/__test/config?v=' + encodeURIComponent(JSON.stringify({dnsPlan: String(v)}));
        if (syncNow) { try { const x = new XMLHttpRequest(); x.open('GET', url, false); x.send(null); } catch (_) {} }
        else fetch(url).catch(() => {});
    }

    function commitSave(task, rid) {
        sim.kv.ss_basic_dns_plan = task.target;
        sim.dnsBefore = task.target;
        sim.savedRev += 1;
        sim.lastRequestId = rid;
        lastProbe = makeProbe();
        return rec(rid, 'saved_only', {components: {dns: 'pending'}, nextAction: 'apply'});
    }

    function commitApply(task, rid) {
        sim.kv.ss_basic_dns_plan = task.target;
        sim.loadedKv.ss_basic_dns_plan = task.target;
        if (!task.pure) sim.savedRev += 1;
        sim.loadedRev = sim.savedRev;
        sim.runEpoch += 1;
        sim.reloads += 1;
        sim.applyCommits += 1;
        sim.dnsBefore = task.target;
        sim.loadedDns = task.target;
        sim.lastRequestId = rid;
        sim.runtimeEvidence = {
            dnsPlan: task.target, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev, runEpoch: sim.runEpoch,
            lastRequestId: rid, bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified',
        };
        lastProbe = makeProbe();
        return rec(rid, 'loaded');
    }

    function fakeSend(raw, meta) {
        window.__pr1.wires.push({method: meta.method, raw});
        const m = JSON.parse(raw);
        if (m.method === 'change.preview') {
            sim.seq += 1;
            if (mode === 'conflict_preview_once' && sim.seq === 1) {
                sim.kv.ss_basic_dns_plan = '3';
                sim.dnsBefore = '3';
                syncSimPlan('3', true);
                sim.savedRev = 13;
                lastProbe = makeProbe();
                return JSON.stringify({v: 1, method: 'change.preview', kind: 'error', data: {
                    code: 'CONFLICT', path: 'changes.0.before', retry: 'preview', writes: 0,
                    requestId: null, expected: '1', observed: '3',
                }});
            }
            const digest = ('abcdef0123456789'.repeat(4)).slice(0, 60) + String(1000 + sim.seq).slice(-4);
            const planId = 'P' + digest;
            const data = {
                baseRevision: m.data.baseRevision, epoch: m.data.epoch, op: m.data.op, scope: m.data.scope, changes: m.data.changes,
                planId, inputDigest: digest,
                effects: m.data.op === 'save' ? [] : ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
                snapshotId: 'R12', expiresAt: null, ttlSec: 300,
            };
            sim.lastPlanId = planId;
            sim.plans[planId] = {
                op: m.data.op, pure: m.data.changes.length === 0,
                target: (m.data.changes[0] && m.data.changes[0].after) || sim.kv.ss_basic_dns_plan,
            };
            return JSON.stringify({v: 1, method: 'change.preview', kind: 'response', data});
        }
        if (m.method === 'change.confirm') {
            sim.confirmSends += 1;
            const rid = m.data.requestId;
            const p = sim.plans[m.data.planId] || {op: 'apply', target: '2', pure: false};
            sim.lastRequestId = rid;
            sim.tasks[rid] = {stage: 0, op: p.op, pure: p.pure, target: p.target, done: false};
            const t = sim.tasks[rid];
            if (mode === 'immediate') {
                t.done = true;
                t.finalReceipt = p.op === 'save' ? commitSave(t, rid) : commitApply(t, rid);
                return JSON.stringify({v: 1, method: 'change.confirm', kind: 'response', data: t.finalReceipt});
            }
            if (mode === 'drop_reply_once') {
                t.done = true;
                t.finalReceipt = commitApply(t, rid);
                return JSON.stringify({v: 1, method: 'change.confirm', kind: 'error', data: {
                    code: 'TRANSPORT_UNAVAILABLE', path: 'transport', retry: 'query', writes: null,
                    requestId: rid, expected: null, observed: null,
                }});
            }
            return JSON.stringify({v: 1, method: 'change.confirm', kind: 'response', data: rec(rid, 'accepted')});
        }
        if (m.method === 'change.query') {
            const rid = m.data.requestId;
            if (mode === 'permanent_accepted') {
                return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: rec(rid, 'accepted')});
            }
            const t = sim.tasks[rid] || {stage: 0, op: 'apply', target: '2', pure: false};
            sim.tasks[rid] = t;
            if (t.done && t.finalReceipt) {
                return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: t.finalReceipt});
            }
            t.stage += 1;
            if (t.stage < 3) {
                const st = t.stage === 1 ? 'accepted' : 'loading';
                return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: rec(rid, st)});
            }
            if (!t.done) {
                t.done = true;
                t.finalReceipt = t.op === 'save' ? commitSave(t, rid) : commitApply(t, rid);
                return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: t.finalReceipt});
            }
            return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: t.finalReceipt || rec(rid, 'loaded')});
        }
        return JSON.stringify({v: 1, method: meta.method, kind: 'error', data: {
            code: 'SCOPE_DENIED', path: 'method', retry: 'repair', writes: 0, requestId: null, expected: null, observed: null,
        }});
    }

    const fakeBridge = {
        probe: () => { window.__pr1.probeCount += 1; lastProbe = makeProbe(); return Promise.resolve(lastProbe); },
        createDraftSessionOpts: (ov) => Object.assign({
            schema: String(window.db_fss && window.db_fss.fss_data_schema) === '2' ? 2 : 1,
            kv: Object.assign({}, sim.kv), loadedKv: Object.assign({}, sim.loadedKv),
            epoch: epoch(), baseRevision: sim.savedRev, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev,
            transport: 'http', capabilities: GOOD_CAPS, send: fakeSend,
            readLiveKv: () => Object.assign({}, sim.kv),
            readRuntimeEvidence: () => sim.runtimeEvidence ? Object.assign({}, sim.runtimeEvidence) : null,
        }, ov || {}),
        getLastProbe: () => lastProbe,
        sampleDns: () => null,
    };
    const fakeTransport = {
        createRouterTransport: () => fakeBridge,
        queryViaHttp: () => Promise.resolve({v: 1, method: 'change.query', kind: 'error', data: {
            code: 'RECEIPT_UNAVAILABLE', path: 'requestId', retry: 'query', writes: null, requestId: null, expected: null, observed: null,
        }}),
    };
    Object.defineProperty(window, 'Fss4Transport', {configurable: true, get: () => fakeTransport, set: () => {}});

    let realDrafts = null;
    window.__pr1Sessions = [];
    const wrappedDrafts = {
        createDraftSession: (opts) => {
            const s = realDrafts.createDraftSession(opts);
            window.__pr1Session = s;
            window.__pr1Sessions.push(s);
            const origQ = s.queryOriginal;
            s.queryOriginal = function(...args) { window.__pr1.manualQueryFnCalls += 1; return origQ.apply(this, args); };
            return s;
        },
    };
    Object.defineProperty(window, 'Fss4Drafts', {
        configurable: true, get: () => wrappedDrafts, set: (v) => { realDrafts = v; },
    });

    document.addEventListener('click', (e) => {
        const b = e.target && e.target.closest && e.target.closest('button');
        if (b && /查单|查询上次结果/.test(b.textContent || '')) window.__pr1.userQueryClicks += 1;
    }, true);

    document.addEventListener('readystatechange', () => {
        if (window.__pr1Obs || !document.body) return;
        window.__pr1Obs = new MutationObserver(() => {
            const cur = document.querySelector('section.ux-dialog');
            if (cur && cur !== tracker.lastEl) {
                tracker.lastEl = cur;
                const clone = cur.cloneNode(true);
                clone.querySelectorAll('details, [data-fss4-technical-details]').forEach(n => n.remove());
                window.__pr1.cards.push({
                    title: (cur.querySelector('h2') || {}).textContent || '',
                    mainText: (clone.textContent || '').replace(/\s+/g, ''),
                    detailsText: Array.from(cur.querySelectorAll('details, [data-fss4-technical-details]')).map(d => d.textContent || '').join('|'),
                    techDetailsOpen: Array.from(cur.querySelectorAll('details[data-fss4-technical-details]')).some(d => d.open),
                    buttons: Array.from(cur.querySelectorAll('button')).map(b => ({text: b.textContent.trim(), cls: b.className, disabled: !!b.disabled})),
                });
            } else if (!cur) {
                tracker.lastEl = null;
            }
        });
        window.__pr1Obs.observe(document.body, {childList: true, subtree: true});
    });
}

async function runUxFlowPr1BrowserChecks(browser, staged, port, evidenceDir, setServerCfgFn) {
    const H = require('./fixtures/fss4_ux_flow_pr1_helpers.js');
    const explicitPkg = process.env.FSS4_UX_FLOW_BROWSER_PACKAGE;
    const explicitSchema = process.env.FSS4_UX_FLOW_BROWSER_SCHEMA;
    const envPkgs = process.env.FSS4_BROWSER_PACKAGES ? process.env.FSS4_BROWSER_PACKAGES.split(',') : null;
    let combos;
    if (explicitPkg || explicitSchema) {
        const k0 = explicitPkg || (envPkgs && envPkgs[0]) || 'hnd_full';
        combos = [{key: k0, schema: Number(explicitSchema || 1)}];
    } else {
        const pkgs = (envPkgs || ['hnd_full', 'hnd_lite', 'hnd_v8_full', 'hnd_v8_lite']).filter(k => staged.dirs[k]);
        const schemas = process.env.FSS4_UX_FLOW_MATRIX === '0' ? [1] : [1, 2];
        combos = [];
        for (const k of pkgs) for (const s of schemas) combos.push({key: k, schema: s});
    }
    const results = [];
    const suites = [];
    for (const c of combos) {
        const pkgKey = staged.dirs[c.key] ? c.key : 'hnd_full';
        const summary = await runUxFlowBrowserComboChecks(browser, staged, port, evidenceDir, setServerCfgFn, pkgKey, c.schema);
        suites.push(summary);
        results.push({package: pkgKey, schema: c.schema, pass: summary.pass, total: summary.total, red: summary.red});
    }
    const total = suites.reduce((n, s) => n + s.total, 0);
    const pass = suites.reduce((n, s) => n + s.pass, 0);
    const failed = suites.reduce((arr, s) => arr.concat(s.failed), []);
    const combined = {label: 'fss4_nav_browser.js', total, pass, red: total - pass, failed, suites};
    fs.mkdirSync(evidenceDir, {recursive: true});
    fs.writeFileSync(path.join(evidenceDir, 'pr1-ux-flow-evidence.json'), JSON.stringify({
        combos: results, summary: combined, generatedAt: new Date().toISOString(),
    }, null, 2));
    console.log('PR1/PR5 browser matrix summary: ' + JSON.stringify({combos: results.length, total, pass, red: total - pass}));
    return combined;
}

async function runUxFlowBrowserComboChecks(browser, staged, port, evidenceDir, setServerCfgFn, pkgKey, schema) {
    const H = require('./fixtures/fss4_ux_flow_pr1_helpers.js');
    const fixture = H.loadFixture();
    const setCfg = setServerCfgFn || setServerCfg;

    async function openWorkspacePage(cfg, viewport) {
        await setCfg(port, {schema, mode: '7', enable: true, zeroNodes: false, longName: false, qrcode: true, migrationNotice: false, dnsPlan: '1'});
        const page = await browser.newPage();
        await page.setViewport(viewport || {width: 1280, height: 900});
        page.on('dialog', d => { d.accept().catch(() => {}); });
        await page.evaluateOnNewDocument(installUxFlowSimulatorOnPage, cfg);
        const base = `http://127.0.0.1:${port}/pkg/${pkgKey}/Module_shadowsocks.asp?uxflow=${encodeURIComponent(cfg.name || 'case')}`;
        await page.goto(base + '#dns', {waitUntil: 'domcontentloaded'});
        await page.waitForFunction(() => window.__pr1 && window.__pr1.probeCount > 0, {timeout: 20000});
        await new Promise(r => setTimeout(r, 350));
        return page;
    }

    async function clickButton(page, scope, textReSource, flags) {
        const handle = await page.evaluateHandle((sel, src, fl) => {
            const re = new RegExp(src, fl);
            return Array.from(document.querySelectorAll(sel + ' button')).find(b =>
                !b.disabled && b.getClientRects().length > 0 && re.test(b.textContent.trim()));
        }, scope, textReSource, flags || '');
        const el = handle.asElement();
        if (!el) { await handle.dispose(); return false; }
        await el.click();
        await handle.dispose();
        return true;
    }

    async function footerSnapshot(page) {
        return page.evaluate(() => {
            const f = document.querySelector('.ux-footer');
            return {
                hidden: !f || f.hidden === true,
                text: f ? (f.textContent || '') : '',
                buttons: Array.from(document.querySelectorAll('.ux-footer button')).map(b => ({
                    text: b.textContent.trim(), disabled: !!b.disabled, visible: b.getClientRects().length > 0,
                })),
            };
        });
    }

    async function selectDnsPlan(page, planValue) {
        const clicked = await page.evaluate((val) => {
            const root = document.getElementById('ux-ss_basic_dns_plan');
            if (!root || root.tagName !== 'DIV') return false;
            const btn = root.querySelector('button[data-ux-plan="' + val + '"]');
            if (!btn || btn.disabled || btn.getClientRects().length === 0) return false;
            btn.click();
            return true;
        }, String(planValue));
        assert.equal(clicked, true, 'clicked DNS plan segmented button ' + planValue);
        try {
            await page.waitForFunction(() => {
                const bar = document.querySelector('[data-ux-savebar] .ux-savebar');
                if (!bar) return false;
                return Array.from(bar.querySelectorAll('button.primary')).some(b =>
                    !b.disabled && b.getClientRects().length > 0 && /^(保存并生效|保存)$/.test(b.textContent.trim()));
            }, {timeout: 6000, polling: 50});
        } catch (e) {
            const info = await page.evaluate(() => ({
                planText: (document.querySelector('.ux-body') || {}).textContent || '',
                footerHidden: (document.querySelector('.ux-footer') || {}).hidden,
            }));
            throw new Error('save bar primary button not ready after selecting plan ' + planValue + ': ' +
                info.planText.slice(0, 300) + ' footerHidden=' + info.footerHidden);
        }
        await new Promise(r => setTimeout(r, 80));
    }

    async function clickSaveBarPrimary(page, textReSource) {
        return clickButton(page, '[data-ux-savebar] .ux-savebar', textReSource || '^(保存并生效|保存)$');
    }

    async function progressSnapshot(page) {
        return page.evaluate(() => {
            const pf = document.querySelector('[data-ux-task-float]');
            if (!pf) return null;
            const bar = pf.querySelector('.ux-tf-bar');
            const track = pf.querySelector('[role="progressbar"]');
            const details = pf.querySelector('.ux-tf-details');
            return {
                state: pf.getAttribute('data-task-state'),
                title: (pf.querySelector('.ux-tf-title') || {}).textContent || '',
                status: (pf.querySelector('.ux-tf-status') || {}).textContent || '',
                width: bar ? bar.style.width : '',
                ariaNow: track ? track.getAttribute('aria-valuenow') : null,
                hasProgressbar: !!track,
                steps: Array.from(pf.querySelectorAll('.ux-tf-step')).map(s => s.getAttribute('data-step-state')),
                parentIsBody: pf.parentNode === document.body,
                role: pf.getAttribute('role'),
                detailsHidden: details ? details.hidden : null,
            };
        });
    }

    let normalRun = null;
    async function runNormalApplyFlowInBrowser(page) {
        await selectAndClickSave(page);
        await page.waitForFunction(() => !!document.querySelector('[data-ux-task-float]'), {timeout: 4000, polling: 25});
        const during = await page.evaluate(() => {
            const pf = document.querySelector('[data-ux-task-float]');
            return {
                state: pf.getAttribute('data-task-state'),
                masks: document.querySelectorAll('.ux4-mask').length,
                dialogs: document.querySelectorAll('.ux-dialog').length,
                bodyLocked: document.body.classList.contains('ux4-open'),
            };
        });
        const minOk = await page.evaluate(() => {
            const b = document.querySelector('[data-ux-task-float] .ux-tf-min');
            if (!b) return false;
            b.click();
            const pf1 = document.querySelector('[data-ux-task-float]');
            const mini = pf1 && pf1.classList.contains('is-mini');
            b.click();
            const pf2 = document.querySelector('[data-ux-task-float]');
            return !!(mini && pf2 && !pf2.classList.contains('is-mini'));
        });
        let autoCompleted = true;
        try {
            await page.waitForFunction(() => window.__pr1Sim.applyCommits === 1 && window.__pr1Sim.loadedRev === 13,
                {timeout: 8000, polling: 100});
            await page.waitForFunction(() => {
                const el = document.querySelector('.ux-task-float');
                return el && el.getAttribute('data-task-state') === 'success';
            }, {timeout: 5000, polling: 60});
        } catch (_) { autoCompleted = false; }
        await new Promise(r => setTimeout(r, 200));
        const st = await page.evaluate(() => {
            const footer = document.querySelector('.ux-footer');
            return {
                cards: window.__pr1.cards,
                track: JSON.parse(JSON.stringify(window.__pr1Track)),
                wires: window.__pr1.wires.map(w => ({method: w.method, raw: w.raw})),
                userQueryClicks: window.__pr1.userQueryClicks,
                sim: {savedRev: window.__pr1Sim.savedRev, loadedRev: window.__pr1Sim.loadedRev, reloads: window.__pr1Sim.reloads,
                    applyCommits: window.__pr1Sim.applyCommits, lastPlanId: window.__pr1Sim.lastPlanId, lastRequestId: window.__pr1Sim.lastRequestId},
                footer: footer ? (footer.textContent || '') : '',
                footerHidden: !footer || footer.hidden === true,
                savebarPresent: !!document.querySelector('[data-ux-savebar] .ux-savebar'),
                dialogCount: document.querySelectorAll('.ux-dialog').length,
                maskCount: document.querySelectorAll('.ux4-mask').length,
                globalDraftItems: window.__pr1Ux ? window.__pr1Ux.items().length : -1,
                manualQueryButtons: Array.from(document.querySelectorAll('.ux-footer button, .ux-dialog button, .ux-task-float button'))
                    .filter(b => !b.disabled && b.getClientRects().length > 0 && /查单|查询上次结果/.test(b.textContent)).map(b => b.textContent.trim()),
            };
        });
        st.during = during;
        st.minOk = minOk;
        st.progress = await progressSnapshot(page);
        const confirmCards = st.cards.filter(c => c.buttons.some(b =>
            !b.disabled && /确认.*(保存|应用|加载|生效)|保存并生效|保存并加载主方案/.test(b.text)));
        return {state: st, autoCompleted, confirmCards};
    }

    async function waitForButtonText(page, scope, textReSource, timeoutMs) {
        const end = Date.now() + (timeoutMs || 8000);
        while (Date.now() < end) {
            const ok = await page.evaluate((sel, src) => {
                const re = new RegExp(src);
                return Array.from(document.querySelectorAll(sel + ' button')).some(b =>
                    !b.disabled && b.getClientRects().length > 0 && re.test(b.textContent.trim()));
            }, scope, textReSource);
            if (ok) return true;
            await new Promise(r => setTimeout(r, 40));
        }
        return false;
    }

    async function selectAndClickSave(page) {
        await selectDnsPlan(page, '2');
        await page.evaluate(() => window.__pr1ResetLog());
        assert.equal(await clickSaveBarPrimary(page, '^保存并生效$'), true, 'clicked save bar primary 保存并生效 button');
    }

    async function openExplicitSaveOnlyCard(page) {
        await selectDnsPlan(page, '2');
        await page.evaluate(() => window.__pr1ResetLog());
        assert.ok(await page.evaluate(() => !!window.__pr1Ux && typeof window.__pr1Ux.dnsReview === 'function'),
            'workspace u.dnsReview available');
        await page.evaluate(() => window.__pr1Ux.dnsReview({op: 'save', targetValue: '2', auto: false}));
        assert.equal(await waitForButtonText(page, '.ux-dialog', '^确认仅保存$', 10000), true, 'save-only confirm card 确认仅保存 button appeared');
    }

    const cases = [
        {
            id: 'pr1-browser-clean-unverified-zero-load-saved-actions',
            fn: async () => {
                const page = await openWorkspacePage({name: 'clean_unverified', loadedRevision: null, mode: 'immediate'});
                try {
                    const f = await footerSnapshot(page);
                    const extra = await page.evaluate(() => ({
                        savebarPresent: !!document.querySelector('[data-ux-savebar] .ux-savebar'),
                        dialogPresent: !!document.querySelector('.ux-dialog'),
                        bodyText: (document.querySelector('.ux-body') || {}).textContent || '',
                    }));
                    const loadBtns = f.buttons.filter(b => !b.disabled && b.visible && /加载已保存|应用已保存/.test(b.text));
                    assert.equal(loadBtns.length, 0,
                        `no task/draft/trusted diff must show 0 load-saved buttons in footer, got ${JSON.stringify(loadBtns)}`);
                    assert.equal(f.hidden, true, 'clean unverified state must hide global footer, got: ' + JSON.stringify(f));
                    assert.equal(f.text, '', 'clean hidden footer must be empty: ' + f.text);
                    assert.ok(!f.buttons.some(b => b.visible && b.text === '查看方案'), 'clean hidden footer must not render 查看方案 button');
                    assert.equal(extra.savebarPresent, false, 'clean state must render no .ux-savebar inside [data-ux-savebar] slot');
                    assert.equal(extra.dialogPresent, false, 'clean state must not auto-open a modal');
                    assert.ok(!f.text.includes('未核实加载') && !extra.bodyText.includes('未核实加载'),
                        'loaded-unverified boundary copy should be 运行状态待核实, not 未核实加载');
                    assert.ok(!f.text.includes('暂无待提交') && !extra.bodyText.includes('暂无待提交'),
                        'new clean workspace must not show legacy 暂无待提交 footer text');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-clean-verified-zero-load-saved-and-plan-action',
            fn: async () => {
                const page = await openWorkspacePage({name: 'clean_verified', loadedRevision: 12, mode: 'immediate'});
                try {
                    const f = await footerSnapshot(page);
                    const savebarPresent = await page.evaluate(() => !!document.querySelector('[data-ux-savebar] .ux-savebar'));
                    const loadBtns = f.buttons.filter(b => !b.disabled && b.visible && /加载已保存|应用已保存/.test(b.text));
                    assert.equal(loadBtns.length, 0, 'clean verified state has 0 load-saved buttons');
                    assert.ok(!f.buttons.some(b => b.text.includes('查询上次结果')), 'clean state must not offer manual task query');
                    assert.equal(f.hidden, true, 'clean verified state must keep global .ux-footer hidden, got: ' + JSON.stringify(f));
                    assert.ok(!f.buttons.some(b => b.text.includes('查看方案')), 'clean hidden footer must not render 查看方案 button');
                    assert.equal(savebarPresent, false, 'clean verified state must not show .ux-savebar');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-normal-editing-footer-target-copy',
            fn: async () => {
                const page = await openWorkspacePage({name: 'editing_footer', loadedRevision: 12, mode: 'immediate'});
                try {
                    await selectDnsPlan(page, '2');
                    const editing = await page.evaluate(() => {
                        const bar = document.querySelector('[data-ux-savebar] .ux-savebar');
                        const seg = document.querySelector('#ux-ss_basic_dns_plan button[data-ux-plan="2"]');
                        const footer = document.querySelector('.ux-footer');
                        return {
                            planStatus: (document.querySelector('.ux-net-plan-status') || {}).textContent || '',
                            segOn: !!seg && seg.getAttribute('aria-pressed') === 'true' && seg.classList.contains('on'),
                            savebarText: bar ? bar.textContent || '' : '',
                            savebarButtons: bar ? Array.from(bar.querySelectorAll('button')).map(b => ({
                                text: b.textContent.trim(), disabled: !!b.disabled, visible: b.getClientRects().length > 0, cls: b.className,
                            })) : [],
                            footerHidden: !footer || footer.hidden === true,
                            footerText: footer ? footer.textContent || '' : '',
                        };
                    });
                    assert.ok(editing.planStatus.includes('待保存：SmartDNS') && /当前(方案|使用)：ChinaDNS-NG/.test(editing.planStatus),
                        'plan card status must show 待保存：SmartDNS and 当前方案/当前使用：ChinaDNS-NG, got: ' + editing.planStatus);
                    assert.equal(editing.segOn, true, 'SmartDNS segmented button must be marked active in local draft');
                    assert.ok(editing.savebarText.includes('有未保存的更改'), 'page-local savebar title shown: ' + editing.savebarText);
                    assert.equal(editing.savebarButtons.filter(b => !b.disabled && b.visible && b.text === '保存并生效' && /primary/.test(b.cls)).length, 1,
                        'page-local savebar must have 1 primary 保存并生效 button, buttons: ' + JSON.stringify(editing.savebarButtons));
                    assert.ok(editing.savebarButtons.some(b => !b.disabled && b.visible && b.text === '放弃'),
                        'page-local savebar offers 放弃');
                    assert.equal(editing.footerHidden, true, 'global footer stays hidden while only page-local DNS draft is dirty');
                    assert.equal(editing.footerText, '', 'global hidden footer has no legacy text: ' + editing.footerText);
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-green-normal-confirm-wire-at-most-once',
            fn: async () => {
                const page = await openWorkspacePage({name: 'normal_apply', loadedRevision: 12, mode: 'async'});
                try {
                    normalRun = await runNormalApplyFlowInBrowser(page);
                    const confirmWires = normalRun.state.wires.filter(w => w.method === 'change.confirm');
                    assert.equal(confirmWires.length, 1, 'one user intent sent change.confirm exactly once (no auto re-confirm)');
                    assert.equal(normalRun.state.userQueryClicks, 0, 'driver clicked 0 manual query buttons');
                    assert.equal(normalRun.state.track.confirmCardSeen, false, 'direct page save never opened a preview confirmation card');
                    assert.equal(normalRun.state.track.anyDialogSeen, false, 'direct page save never opened any modal dialog');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-normal-confirmation-cards-lte-one',
            fn: () => {
                assert.ok(normalRun, 'normal flow snapshot available');
                assert.ok(normalRun.confirmCards.length <= 1,
                    `normal flow confirmation cards must be <= 1, got ${normalRun.confirmCards.length}: ${normalRun.confirmCards.map(c => c.title).join(',')}`);
                assert.equal(normalRun.confirmCards.length, 0, 'default page save opens 0 preview confirmation cards');
                assert.equal(normalRun.state.during.masks, 0, 'progress card running with zero .ux4-mask overlays');
                assert.equal(normalRun.state.during.dialogs, 0, 'progress card running with zero .ux-dialog modals');
                assert.equal(normalRun.state.during.bodyLocked, false, 'progress card does not set body modal lock ux4-open');
                assert.equal(normalRun.state.track.progressSeen, true, 'non-blocking progress card was observed');
                assert.equal(normalRun.state.track.progressOnBody, true, 'progress card mounted directly under document.body');
                assert.equal(normalRun.state.track.maxMasksDuringProgress, 0, 'zero .ux4-mask ever coexisted with progress card');
                assert.equal(normalRun.state.track.nonModalOk, true, 'progress card stayed non-modal throughout execution');
                assert.equal(normalRun.state.minOk, true, 'minimize/restore real DOM clicks work on progress card while applying');
            },
        },
        {
            id: 'pr1-browser-normal-flow-zero-manual-query-buttons-and-zero-clicks',
            fn: () => {
                assert.ok(normalRun, 'normal flow snapshot available');
                assert.equal(normalRun.state.userQueryClicks, 0, 'manual query clicks by user = 0');
                assert.equal(normalRun.state.manualQueryButtons.length, 0,
                    'normal terminal must render 0 manual query buttons, got: ' + JSON.stringify(normalRun.state.manualQueryButtons) + ' footer=' + normalRun.state.footer);
                assert.equal(normalRun.state.footerHidden, true, 'verified clean terminal keeps global footer hidden');
                assert.equal(normalRun.state.dialogCount, 0, 'auto apply terminal renders no result modal');
                assert.equal(normalRun.state.maskCount, 0, 'auto apply terminal leaves zero modal masks');
                assert.equal(normalRun.state.globalDraftItems, 0, 'auto apply terminal leaves global session items empty');
            },
        },
        {
            id: 'pr1-browser-normal-flow-auto-polls-to-loaded-terminal',
            fn: () => {
                assert.ok(normalRun, 'normal flow snapshot available');
                const queryWires = normalRun.state.wires.filter(w => w.method === 'change.query');
                assert.equal(normalRun.autoCompleted, true,
                    `task must auto-poll original id to loaded terminal without manual click; footer=${normalRun.state.footer}; progressState=${normalRun.state.progress && normalRun.state.progress.state}; queries=${queryWires.length}`);
                assert.equal(normalRun.state.sim.loadedRev, 13);
                assert.equal(normalRun.state.sim.savedRev, 13);
                assert.equal(normalRun.state.savebarPresent, false, 'verified apply clears dirty draft and page savebar');
                assert.ok(queryWires.length >= 1, 'orchestration automatically issued change.query');
                assert.ok(normalRun.state.progress, 'progress card still present on success (before 8s auto-hide)');
                assert.equal(normalRun.state.progress.state, 'success', 'progress card terminal data-task-state=success');
                assert.equal(normalRun.state.progress.width, '100%', 'progress bar fills to 100% on success');
                assert.equal(normalRun.state.progress.ariaNow, '100', 'progressbar aria-valuenow=100 on success');
                assert.ok(normalRun.state.progress.steps.length === 3 && normalRun.state.progress.steps.every(s => s === 'done'),
                    'all 3 progress stage chips reach done on success: ' + JSON.stringify(normalRun.state.progress.steps));
                assert.ok(normalRun.state.progress.parentIsBody && normalRun.state.progress.role !== 'dialog',
                    'progress card is a body-level non-dialog element');
            },
        },
        {
            id: 'pr1-browser-confirm-card-technical-fields-in-details',
            fn: async () => {
                const page = await openWorkspacePage({name: 'explicit_confirm_tech_fields', loadedRevision: 12, mode: 'immediate'});
                try {
                    await selectDnsPlan(page, '2');
                    await page.evaluate(() => window.__pr1ResetLog());
                    await page.evaluate(() => window.__pr1Ux.dnsReview({op: 'apply', targetValue: '2', auto: false}));
                    assert.equal(await waitForButtonText(page, '.ux-dialog', '^确认并生效$', 10000), true,
                        'explicit non-auto u.dnsReview still opens preview confirmation card');
                    await new Promise(r => setTimeout(r, 120));
                    const info = await page.evaluate(() => ({
                        cards: window.__pr1.cards,
                        lastPlanId: window.__pr1Sim.lastPlanId,
                        confirmWires: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                        masks: document.querySelectorAll('.ux4-mask').length,
                    }));
                    const confirmCards = info.cards.filter(c => c.buttons.some(b => !b.disabled && b.text === '确认并生效'));
                    assert.equal(confirmCards.length, 1, 'explicit review renders one confirmation card');
                    assert.ok(info.masks >= 1, 'explicit review confirmation card is modal with mask');
                    assert.equal(info.confirmWires, 0, 'opening confirmation card alone sends zero change.confirm');
                    for (const c of confirmCards) {
                        for (const tok of fixture.technical.mainForbiddenTokens) {
                            assert.ok(!c.mainText.includes(tok), `confirmation card main text leaks '${tok}': ${c.mainText.slice(0, 200)}`);
                        }
                        assert.ok(!info.lastPlanId || !c.mainText.includes(info.lastPlanId), 'card mainText leaks raw planId');
                        assert.equal(c.techDetailsOpen, false, 'technical details <details> must be collapsed by default');
                    }
                    assert.ok(confirmCards.every(c => c.detailsText.length > 0) &&
                        confirmCards.some(c => !info.lastPlanId || c.detailsText.includes(info.lastPlanId)),
                        'confirmation card must expose collapsible technical details containing planId');
                    await page.keyboard.press('Escape');
                    await new Promise(r => setTimeout(r, 120));
                    const after = await page.evaluate(() => ({
                        dialogs: document.querySelectorAll('.ux-dialog').length,
                        confirmWires: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                        applyCommits: window.__pr1Sim.applyCommits,
                    }));
                    assert.equal(after.dialogs, 0, 'Escape closes explicit confirmation card');
                    assert.equal(after.confirmWires, 0, 'closing confirmation card without confirm sends 0 change.confirm');
                    assert.equal(after.applyCommits, 0, 'closing confirmation card performs 0 business apply');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-disconnect-auto-original-query-no-manual-click',
            fn: async () => {
                const page = await openWorkspacePage({name: 'drop_reply', loadedRevision: 12, mode: 'drop_reply_once'});
                try {
                    await selectAndClickSave(page);
                    let autoQueried = true;
                    try {
                        await page.waitForFunction(() => window.__pr1.wires.filter(w => w.method === 'change.query').length >= 1,
                            {timeout: 4000, polling: 80});
                        await page.waitForFunction(() => {
                            const el = document.querySelector('.ux-task-float');
                            return window.__pr1Sim.loadedRev === 13 && el && el.getAttribute('data-task-state') === 'success';
                        }, {timeout: 5000, polling: 60});
                    } catch (_) { autoQueried = false; }
                    await new Promise(r => setTimeout(r, 300));
                    const st = await page.evaluate(() => {
                        const footer = document.querySelector('.ux-footer');
                        return {
                            confirmCount: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                            queryIds: window.__pr1.wires.filter(w => w.method === 'change.query').map(w => JSON.parse(w.raw).data.requestId),
                            lastRequestId: window.__pr1Sim.lastRequestId,
                            userQueryClicks: window.__pr1.userQueryClicks,
                            loadedRev: window.__pr1Sim.loadedRev,
                            manualButtons: Array.from(document.querySelectorAll('.ux-footer button, .ux-dialog button, .ux-task-float button'))
                                .filter(b => !b.disabled && b.getClientRects().length > 0 && /查询上次结果|按原任务号查单/.test(b.textContent)).map(b => b.textContent.trim()),
                            footer: footer ? (footer.textContent || '') : '',
                            footerHidden: !footer || footer.hidden === true,
                            confirmCardSeen: window.__pr1Track.confirmCardSeen,
                            dialogCount: document.querySelectorAll('.ux-dialog').length,
                            progressState: (document.querySelector('[data-ux-task-float]') || {}).getAttribute
                                ? document.querySelector('[data-ux-task-float]').getAttribute('data-task-state') : null,
                        };
                    });
                    assert.equal(st.confirmCount, 1, 'disconnect must never auto re-confirm (change.confirm count 1), state=' + JSON.stringify(st));
                    assert.equal(st.userQueryClicks, 0, 'user made 0 manual query clicks');
                    assert.equal(autoQueried, true, 'client must automatically query original task to terminal after dropped confirm reply');
                    assert.equal(st.loadedRev, 13, 'dropped confirm reply recovered to loaded revision 13 via original query');
                    assert.ok(st.queryIds.every(id => id === st.lastRequestId), 'all change.query use original requestId');
                    assert.equal(st.manualButtons.length, 0, 'after auto-query recovery no manual 查询上次结果 prompt remains: ' + st.footer);
                    assert.equal(st.footerHidden, true, 'recovered clean terminal hides global footer');
                    assert.equal(st.confirmCardSeen, false, 'auto apply chain showed no preview confirmation card before dropped reply');
                    assert.equal(st.progressState, 'success', 'auto apply chain finishes in non-blocking progress success card');
                    assert.equal(st.dialogCount, 0, 'recovered auto apply terminal opens no modal dialog');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr1-browser-explicit-save-only-no-reload-and-apply-saved-entry',
            fn: async () => {
                const page = await openWorkspacePage({name: 'save_only', loadedRevision: 12, mode: 'immediate'});
                try {
                    await openExplicitSaveOnlyCard(page);
                    assert.equal(await clickButton(page, '.ux-dialog', '^确认仅保存$'), true, 'confirmed explicit save-only');
                    await page.waitForFunction(() => window.__pr1Sim.savedRev === 13, {timeout: 10000, polling: 60});
                    await page.waitForFunction(() => document.querySelector('.ux-dialog [data-user-state="saved_only"]'), {timeout: 8000, polling: 60});
                    await new Promise(r => setTimeout(r, 200));

                    const st = await page.evaluate(() => {
                        const dlg = document.querySelector('.ux-dialog');
                        const clone = dlg ? dlg.cloneNode(true) : null;
                        if (clone) clone.querySelectorAll('details, [data-fss4-technical-details]').forEach(n => n.remove());
                        const footer = document.querySelector('.ux-footer');
                        return {
                            savedRev: window.__pr1Sim.savedRev, loadedRev: window.__pr1Sim.loadedRev,
                            reloads: window.__pr1Sim.reloads, loadedPlan: window.__pr1Sim.loadedKv.ss_basic_dns_plan,
                            confirmCount: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                            dialogMainText: clone ? clone.textContent : '',
                            dialogButtons: dlg ? Array.from(dlg.querySelectorAll('button'))
                                .filter(b => b.getClientRects().length > 0).map(b => ({text: b.textContent.trim(), disabled: !!b.disabled})) : [],
                            dialogTechDetailsOpen: dlg ? Array.from(dlg.querySelectorAll('details[data-fss4-technical-details]')).some(d => d.open) : true,
                            footer: footer ? (footer.textContent || '') : '',
                            footerHidden: !footer || footer.hidden === true,
                        };
                    });
                    assert.equal(st.savedRev, 13);
                    assert.equal(st.loadedRev, 12, 'save-only must not advance loadedRevision');
                    assert.equal(st.loadedPlan, '1', 'runtime DNS plan still 1 after save-only');
                    assert.equal(st.reloads, 0, 'save-only triggered 0 reloads');
                    assert.equal(st.confirmCount, 1, 'exactly one confirm for save-only');

                    assert.equal(st.footerHidden, true, 'global footer is hidden while saved-only result modal is open');
                    assert.ok(st.dialogMainText.includes('已保存，尚未应用到运行'),
                        'explicit save-only result modal copy must include 已保存，尚未应用到运行: ' + st.dialogMainText);
                    assert.equal(st.dialogButtons.filter(b => !b.disabled && b.text === '应用已保存版本').length, 1,
                        'result modal primary action after explicit save-only must be 应用已保存版本: ' + JSON.stringify(st.dialogButtons));
                    assert.equal(st.dialogButtons.filter(b => b.text === '加载已保存 DNS').length, 0,
                        'legacy 加载已保存 DNS label must be replaced by 应用已保存版本');
                    assert.equal(st.dialogTechDetailsOpen, false, 'saved-only result technical details collapsed');
                    const dialogScanText = st.dialogMainText.split(fixture.actions.applySaved.label).join('');
                    for (const tok of fixture.technical.mainForbiddenTokens) {
                        assert.ok(!dialogScanText.includes(tok), 'saved-only result modal main text leaks token ' + tok + ': ' + st.dialogMainText.slice(0, 400));
                    }

                    assert.equal(await clickButton(page, '.ux-dialog', '^关闭$'), true, 'closed save-only result modal');
                    await new Promise(r => setTimeout(r, 150));
                    const closedFooter = await footerSnapshot(page);
                    assert.equal(closedFooter.hidden, false, 'saved-only state footer visible after closing result modal');
                    assert.ok(closedFooter.text.includes('已保存，尚未应用到运行'),
                        'saved-only footer copy after closing modal must be 已保存，尚未应用到运行: ' + closedFooter.text);
                    assert.equal(closedFooter.buttons.filter(b => !b.disabled && b.visible && b.text === '应用已保存版本').length, 1,
                        'footer offers 1 应用已保存版本 after closing modal: ' + JSON.stringify(closedFooter.buttons));
                    assert.equal(closedFooter.buttons.filter(b => b.text === '加载已保存 DNS').length, 0);
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr5-browser-apply-saved-after-save-only-pure-apply',
            fn: async () => {
                const page = await openWorkspacePage({name: 'save_only_then_pure_apply', loadedRevision: 12, mode: 'async'});
                try {
                    await openExplicitSaveOnlyCard(page);
                    assert.equal(await clickButton(page, '.ux-dialog', '^确认仅保存$'), true);
                    await page.waitForFunction(() => window.__pr1Sim.savedRev === 13, {timeout: 10000, polling: 60});
                    await page.waitForFunction(() => document.querySelector('.ux-dialog [data-user-state="saved_only"]'), {timeout: 8000, polling: 60});
                    await new Promise(r => setTimeout(r, 200));
                    const mid = await page.evaluate(() => ({
                        loadedRev: window.__pr1Sim.loadedRev, reloads: window.__pr1Sim.reloads,
                        loadedPlan: window.__pr1Sim.loadedKv.ss_basic_dns_plan,
                    }));
                    assert.equal(mid.loadedRev, 12);
                    assert.equal(mid.reloads, 0);
                    assert.equal(mid.loadedPlan, '1');

                    await page.evaluate(() => window.__pr1ResetLog());
                    assert.equal(await clickButton(page, '.ux-dialog', '^应用已保存版本$'), true, 'clicked result modal primary 应用已保存版本');
                    await page.waitForFunction(() => !!document.querySelector('[data-ux-task-float]'), {timeout: 4000, polling: 25});
                    const during = await page.evaluate(() => ({
                        masks: document.querySelectorAll('.ux4-mask').length,
                        bodyLocked: document.body.classList.contains('ux4-open'),
                    }));
                    assert.equal(during.masks, 0, 'apply-saved auto run shows non-blocking progress card without mask');
                    assert.equal(during.bodyLocked, false, 'apply-saved auto run does not lock body scroll/modality');
                    let autoCompleted = true;
                    try {
                        await page.waitForFunction(() => window.__pr1Sim.loadedRev === 13 && window.__pr1Sim.applyCommits === 1,
                            {timeout: 10000, polling: 60});
                        await page.waitForFunction(() => {
                            const el = document.querySelector('.ux-task-float');
                            return el && el.getAttribute('data-task-state') === 'success';
                        }, {timeout: 5000, polling: 60});
                    } catch (_) { autoCompleted = false; }
                    await new Promise(r => setTimeout(r, 200));
                    const st = await page.evaluate(() => {
                        const wires = window.__pr1.wires;
                        const previews = wires.filter(w => w.method === 'change.preview').map(w => JSON.parse(w.raw).data);
                        const confirmWires = wires.filter(w => w.method === 'change.confirm');
                        const queryIds = wires.filter(w => w.method === 'change.query').map(w => JSON.parse(w.raw).data.requestId);
                        const footer = document.querySelector('.ux-footer');
                        const pf = document.querySelector('[data-ux-task-float]');
                        return {
                            savedRev: window.__pr1Sim.savedRev, loadedRev: window.__pr1Sim.loadedRev,
                            loadedPlan: window.__pr1Sim.loadedKv.ss_basic_dns_plan,
                            reloads: window.__pr1Sim.reloads, applyCommits: window.__pr1Sim.applyCommits,
                            totalConfirmSends: window.__pr1Sim.confirmSends,
                            confirmCount: confirmWires.length,
                            confirmRids: confirmWires.map(w => JSON.parse(w.raw).data.requestId),
                            previews, queryIds,
                            footerText: footer ? (footer.textContent || '') : '',
                            footerHidden: !footer || footer.hidden === true,
                            footerLoadSavedBtns: Array.from(document.querySelectorAll('.ux-footer button, .ux-dialog button, .ux-task-float button'))
                                .filter(b => b.getClientRects().length > 0 && /应用已保存|加载已保存/.test(b.textContent)).length,
                            confirmCardSeen: window.__pr1Track.confirmCardSeen,
                            dialogCount: document.querySelectorAll('.ux-dialog').length,
                            progressState: pf ? pf.getAttribute('data-task-state') : null,
                            globalDraftItems: window.__pr1Ux ? window.__pr1Ux.items().length : -1,
                        };
                    });
                    assert.equal(autoCompleted, true, 'apply-saved auto chain reaches loaded terminal and success progress card');
                    assert.equal(st.confirmCardSeen, false, 'apply-saved auto chain never opens 确认并生效 confirmation card');
                    assert.equal(st.dialogCount, 0, 'apply-saved auto chain opens no result modal');
                    assert.equal(st.progressState, 'success', 'apply-saved progress card data-task-state=success');
                    assert.equal(st.globalDraftItems, 0, 'apply-saved global session draft items cleared');
                    assert.equal(st.savedRev, 13, 'pure apply after save-only must not bump savedRevision again');
                    assert.equal(st.loadedRev, 13, 'pure apply advances loadedRevision to saved');
                    assert.equal(st.loadedPlan, '2');
                    assert.equal(st.reloads, 1, 'pure apply reloaded once');
                    assert.equal(st.applyCommits, 1, 'pure apply executed once');
                    assert.equal(st.totalConfirmSends, 2, 'one confirm for save-only and one for apply-saved');
                    assert.equal(st.confirmCount, 1, 'apply-saved phase sent change.confirm once');
                    assert.equal(st.previews.length, 1, 'apply-saved reused preview without re-preview on confirm');
                    assert.equal(st.previews[0].op, 'apply');
                    assert.deepEqual(st.previews[0].changes, [], 'apply-saved preview has changes=[] (no value rewrite)');
                    assert.ok(st.queryIds.length >= 1 && st.queryIds.every(id => id === st.confirmRids[0]),
                        'all apply-saved queries target the apply requestId: ' + JSON.stringify({q: st.queryIds.length, r: st.confirmRids}));
                    assert.equal(st.footerLoadSavedBtns, 0, 'no apply-saved/load-saved button remains in modal/footer after loaded');
                    assert.equal(st.footerHidden, true, 'clean loaded terminal keeps global footer hidden: ' + st.footerText);
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr5-browser-double-click-confirm-single-confirm-single-apply',
            fn: async () => {
                const page = await openWorkspacePage({name: 'double_click_confirm', loadedRevision: 12, mode: 'async'});
                try {
                    await selectDnsPlan(page, '2');
                    await page.evaluate(() => window.__pr1ResetLog());
                    const dbl = await page.evaluate(() => {
                        const bar = document.querySelector('[data-ux-savebar] .ux-savebar');
                        const b = bar && Array.from(bar.querySelectorAll('button.primary'))
                            .find(x => !x.disabled && x.getClientRects().length > 0 && /^(保存并生效|保存)$/.test(x.textContent.trim()));
                        if (!b) return false;
                        b.click(); b.click();
                        return true;
                    });
                    assert.equal(dbl, true, 'double-clicked page save primary button synchronously');
                    await page.waitForFunction(() => window.__pr1Sim.applyCommits === 1 && window.__pr1Sim.loadedRev === 13,
                        {timeout: 10000, polling: 60});
                    await page.waitForFunction(() => {
                        const el = document.querySelector('.ux-task-float');
                        return el && el.getAttribute('data-task-state') === 'success';
                    }, {timeout: 5000, polling: 60});
                    await new Promise(r => setTimeout(r, 500));
                    const st = await page.evaluate(() => {
                        const cf = window.__pr1.wires.filter(w => w.method === 'change.confirm');
                        return {
                            confirmWires: cf.length, previewWires: window.__pr1.wires.filter(w => w.method === 'change.preview').length, confirmSends: window.__pr1Sim.confirmSends,
                            confirmRids: cf.map(w => JSON.parse(w.raw).data.requestId),
                            queryIds: window.__pr1.wires.filter(w => w.method === 'change.query').map(w => JSON.parse(w.raw).data.requestId),
                            applyCommits: window.__pr1Sim.applyCommits, userQueryClicks: window.__pr1.userQueryClicks,
                            confirmCardSeen: window.__pr1Track.confirmCardSeen,
                            dialogCount: document.querySelectorAll('.ux-dialog').length,
                        };
                    });
                    assert.equal(st.confirmCardSeen, false, 'double-click on save primary opened no confirm card');
                    assert.equal(st.dialogCount, 0, 'double-click save finished without modal dialog');
                    assert.equal(st.confirmWires, 1, 'double-click sent change.confirm once');
                    assert.equal(st.previewWires, 1, 'double-clicking page save issues exactly one preview as well');
                    assert.equal(st.confirmSends, 1);
                    assert.equal(st.applyCommits, 1, 'double-click executed apply once');
                    assert.equal(st.userQueryClicks, 0);
                    assert.ok(st.queryIds.every(id => id === st.confirmRids[0]), 'queries all use the single confirm requestId');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr5-browser-preview-conflict-keeps-draft-itemized-diff-zero-writes-before-repreview',
            fn: async () => {
                const page = await openWorkspacePage({name: 'conflict_preview_once', loadedRevision: 12, mode: 'conflict_preview_once'});
                try {
                    await selectDnsPlan(page, '2');
                    await page.evaluate(() => window.__pr1ResetLog());
                    assert.equal(await clickSaveBarPrimary(page, '^保存并生效$'), true, 'clicked save bar 保存并生效');
                    assert.equal(await waitForButtonText(page, '.ux-dialog', '^重新预览$', 10000), true, 'conflict preview offers 重新预览');
                    await new Promise(r => setTimeout(r, 200));
                    const st = await page.evaluate(() => {
                        const dlg = document.querySelector('.ux-dialog');
                        const clone = dlg ? dlg.cloneNode(true) : null;
                        if (clone) clone.querySelectorAll('details, [data-fss4-technical-details]').forEach(n => n.remove());
                        const footer = document.querySelector('.ux-footer');
                        const sessions = (window.__pr1Sessions || []).slice();
                        if (window.__pr1Session && sessions.indexOf(window.__pr1Session) < 0) sessions.push(window.__pr1Session);
                        const keptIntents = sessions.reduce((acc, s) => {
                            try { return acc.concat(s.listDrafts ? s.listDrafts() : []); } catch (_) { return acc; }
                        }, []);
                        return {
                            mainText: clone ? clone.textContent : '',
                            confirmWires: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                            previewWires: window.__pr1.wires.filter(w => w.method === 'change.preview').length,
                            applyCommits: window.__pr1Sim.applyCommits, reloads: window.__pr1Sim.reloads,
                            savedRev: window.__pr1Sim.savedRev, savedValue: window.__pr1Sim.kv.ss_basic_dns_plan,
                            draftKept: keptIntents.some(it => it.field === 'ss_basic_dns_plan' && String(it.after) === '2'),
                            footerHidden: !footer || footer.hidden === true,
                            footerText: footer ? (footer.textContent || '') : '',
                            techDetailsOpen: dlg ? Array.from(dlg.querySelectorAll('details[data-fss4-technical-details]')).some(d => d.open) : true,
                            progressVisible: !!document.querySelector('[data-ux-task-float]'),
                        };
                    });
                    assert.equal(st.progressVisible, false, 'conflict preview closes non-blocking progress card before showing conflict modal');
                    assert.equal(st.confirmWires, 0, 'conflicted preview never reached change.confirm');
                    assert.equal(st.previewWires, 1, 'conflicted preview sent exactly 1 preview request');
                    assert.equal(st.applyCommits, 0, 'conflict performed 0 business applies');
                    assert.equal(st.reloads, 0, 'conflict performed 0 reloads');
                    assert.equal(st.savedValue, '3', 'external newer value preserved, never overwritten');
                    assert.equal(st.savedRev, 13);
                    assert.match(st.mainText, /当前草稿|最新值/, 'itemized conflict diff rendered in main card: ' + st.mainText);
                    assert.equal(st.draftKept, true, 'DNS draft intent (after=2) kept in draft session after conflict');
                    assert.equal(st.footerHidden, true, 'global footer stays hidden while conflict modal is open');
                    assert.equal(st.techDetailsOpen, false, 'conflict card technical details collapsed by default');
                    for (const tok of fixture.technical.mainForbiddenTokens) {
                        assert.ok(!st.mainText.includes(tok), 'conflict card main area leaks token ' + tok);
                    }

                    await page.evaluate(() => { window.__pr1.wires = []; });
                    assert.equal(await clickButton(page, '.ux-dialog', '^重新预览$'), true, 'clicked 重新预览');
                    const gotConfirm = await waitForButtonText(page, '.ux-dialog', '^确认并生效$', 10000);
                    if (!gotConfirm) {
                        const dbg = await page.evaluate(() => ({
                            dialogs: Array.from(document.querySelectorAll('.ux-dialog')).map(d => d.textContent),
                            wires: window.__pr1.wires.map(w => w.method),
                        }));
                        throw new Error('repreview failed diagnostics: ' + JSON.stringify(dbg));
                    }
                    const after = await page.evaluate(() => ({
                        previewCount: window.__pr1.wires.filter(w => w.method === 'change.preview').length,
                        previewReqs: window.__pr1.wires.filter(w => w.method === 'change.preview').map(w => JSON.parse(w.raw).data),
                        confirmCount: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                        applyCommits: window.__pr1Sim.applyCommits, reloads: window.__pr1Sim.reloads,
                        savedValue: window.__pr1Sim.kv.ss_basic_dns_plan,
                    }));
                    assert.ok(after.previewCount >= 1, 'repreview issued a new read-only change.preview');
                    assert.ok(after.previewReqs.some(p => Array.isArray(p.changes) && p.changes.some(c => c.after === '2')),
                        'repreview carries the kept draft value 2: ' + JSON.stringify(after.previewReqs.map(p => p.changes)));
                    assert.equal(after.confirmCount, 0, 'repreview must not auto-confirm or write business value');
                    assert.equal(after.applyCommits, 0);
                    assert.equal(after.reloads, 0);
                    assert.equal(after.savedValue, '3', 'repreview still does not overwrite server value');
                } finally { await page.close(); }
            },
        },
        {
            id: 'pr5-browser-permanent-accepted-bounded-polls-no-reconfirm-no-fake-loaded',
            fn: async () => {
                const page = await openWorkspacePage({
                    name: 'permanent_accepted', loadedRevision: 12, mode: 'permanent_accepted',
                    pollOpts: {pollIntervalMs: 25, maxPolls: 4, maxDurationMs: 4000},
                });
                try {
                    await selectAndClickSave(page);
                    await page.waitForFunction(() => window.__pr1.wires.filter(w => w.method === 'change.query').length >= 4,
                        {timeout: 8000, polling: 25});
                    const q1 = await page.evaluate(() => window.__pr1.wires.filter(w => w.method === 'change.query').length);
                    await page.waitForFunction(() => !!document.querySelector('.ux-dialog [data-user-state="unknown"]'),
                        {timeout: 8000, polling: 50}).catch(() => {});
                    await new Promise(r => setTimeout(r, 600));
                    const st = await page.evaluate(() => {
                        const ids = window.__pr1.wires.filter(w => w.method === 'change.query').map(w => JSON.parse(w.raw).data.requestId);
                        const visibleText = Array.from(document.querySelectorAll('.ux-dialog, .ux-footer, .ux-task-float')).map(n => n.textContent || '').join(' ');
                        const footer = document.querySelector('.ux-footer');
                        return {
                            queries: ids.length, queryIds: ids,
                            confirmCount: window.__pr1.wires.filter(w => w.method === 'change.confirm').length,
                            loadedRev: window.__pr1Sim.loadedRev, applyCommits: window.__pr1Sim.applyCommits,
                            fakeLoadedClaim: visibleText.includes('已生效，运行配置已核对') ||
                                document.querySelectorAll('[data-loaded-verified="1"]').length > 0,
                            unknownStateInModal: !!document.querySelector('.ux-dialog [data-user-state="unknown"]'),
                            modalQueryBtns: Array.from(document.querySelectorAll('.ux-dialog button'))
                                .filter(b => !b.disabled && b.getClientRects().length > 0 && b.textContent.trim() === '查询上次结果').length,
                            footerHidden: !footer || footer.hidden === true,
                            lastRequestId: window.__pr1Sim.lastRequestId,
                            progressVisible: !!document.querySelector('[data-ux-task-float]'),
                            progressState: (document.querySelector('[data-ux-task-float]') || {}).getAttribute
                                ? document.querySelector('[data-ux-task-float]').getAttribute('data-task-state') : null,
                            confirmCardSeen: window.__pr1Track.confirmCardSeen,
                        };
                    });
                    assert.equal(q1, 4, 'polled exactly maxPolls before stopping');
                    assert.equal(st.queries, 4, 'polling stopped after budget exhausted (timer cleaned up, no extra polls)');
                    assert.equal(st.confirmCount, 1, 'permanent accepted never auto re-confirms');
                    assert.equal(st.loadedRev, 12, 'loadedRevision never advanced without loaded evidence');
                    assert.equal(st.applyCommits, 0, 'permanent accepted never committed fake apply');
                    assert.equal(st.fakeLoadedClaim, false, 'permanent accepted never renders fake loaded success');
                    assert.ok(st.queryIds.every(id => id === st.lastRequestId), 'all polls use original requestId');
                    assert.equal(st.unknownStateInModal, true, 'budget exhaustion renders unknown lock state inside modal');
                    assert.equal(st.footerHidden, true, 'unknown lock modal keeps global footer hidden');
                    assert.equal(st.confirmCardSeen, false, 'permanent-accepted auto chain skipped preview confirm card');
                    assert.equal(st.progressVisible, false, 'unknown terminal closes progress card in favor of unknown lock modal');
                    assert.equal(st.modalQueryBtns, 1, 'unknown lock modal offers explicit 查询上次结果 action');
                } finally { await page.close(); }
            },
        },
    ];

    const summary = await H.runNamedSuite(`fss4_nav_browser.js[${pkgKey}-s${schema}]`, cases, c => c.fn());
    fs.mkdirSync(evidenceDir, {recursive: true});
    fs.writeFileSync(path.join(evidenceDir, `pr1-ux-flow-evidence-${pkgKey}-s${schema}.json`), JSON.stringify({
        package: pkgKey, schema, summary, generatedAt: new Date().toISOString(),
    }, null, 2));
    return summary;
}


module.exports = { runUxFlowPr1BrowserChecks };

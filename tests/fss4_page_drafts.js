// Page-level tests for Issue #82 PR1 (review rework): real ASP functions + DOM stubs + browser UMD modules + real ss_fss4_txn.sh.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const page = fs.readFileSync(path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp'), 'utf8');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');
const CHANGE_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_change.sh');

const BB = process.env.FSS_TEST_BUSYBOX || '';
const USE_BB = Boolean(BB && (process.env.FSS4_PAGE_DRAFTS_BUSYBOX === '1' || process.env.FSS4_DRAFTS_JS_BUSYBOX === '1'));
const USE_APPLETS = Boolean(BB && process.env.FSS4_BUSYBOX_APPLETS === '1');

const EPOCH12 = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
const GOOD_CAPS = {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};
const T0 = 1790000000;
const SECRET_PW = 'PagePwSecret-82-773311';
const SECRET_URL = 'https://sub.page.invalid/feed?token=tok_secret_page82';
const NEW_SECRET_URL = 'https://new.page.invalid/feed?token=new_secret_9988';

function b64(obj) { return Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj), 'utf8').toString('base64'); }
function posix(p) { return String(p).replace(/\\/g, '/'); }
function which(cmd) {
    const p = spawnSync('sh', ['-c', 'command -v "$1"', 'sh', cmd], {encoding: 'utf8'});
    assert.equal(p.status, 0, `missing ${cmd}`);
    return p.stdout.trim();
}
const JQ = process.env.FSS4_JQ_BIN || which('jq');
const SHA = process.env.FSS4_SHA256SUM_BIN || which('sha256sum');

// 1. Static wiring and real button markup checks.
assert.equal(page.charCodeAt(0) === 0xfeff, true, 'ASP BOM preserved');
const tags = [
    '<script language="JavaScript" type="text/javascript" src="/res/fss4-change.js"></script>',
    '<script language="JavaScript" type="text/javascript" src="/res/fss4-txn.js"></script>',
    '<script language="JavaScript" type="text/javascript" src="/res/fss4-roles.js"></script>',
    '<script language="JavaScript" type="text/javascript" src="/res/fss4-drafts.js"></script>',
];
let lastIdx = -1;
for (const t of tags) {
    const i = page.indexOf(t);
    assert.ok(i > lastIdx && i < page.indexOf('function save()'), `script tag order wrong for ${t}`);
    lastIdx = i;
}
assert.ok(page.includes('id="fss4_draft_bar"') && page.includes('id="fss4_draft_modal"'));
const barMarkupMatch = page.match(/<div id="fss4_draft_bar"[^>]*>[\s\S]*?<\/div>\s*<\/div>|<div id="fss4_draft_bar"[^>]*>[\s\S]*?<\/div>/);
assert.ok(barMarkupMatch && /id="fss4_draft_bar" style="display:none;/.test(barMarkupMatch[0]), 'static bottom bar stays hidden by default until opt-in activation');
assert.ok(barMarkupMatch[0].includes('当前无未保存差异（只读）'), 'static bottom bar must carry read-only status before JS');
assert.ok(!page.includes('onclick="fss4_draft_revert_item('), 'no unsafe inline JS string interpolation for revert buttons');
assert.ok(page.includes('id="submgr_profile_schedule_week"'), 'real subscription weekly plan control exists in ASP');
assert.ok(!page.includes('sub_schedule_week'), 'guessed sub_schedule_week must not appear in ASP');
const saveBtns = page.match(/<input[^>]*onclick="save\(\)"[^>]*value="保存&应用"[^>]*>/g) || [];
assert.ok(saveBtns.length >= 1, 'real 保存&应用 button tag present in ASP');
const REAL_SAVE_ONCLICK = (saveBtns[0].match(/onclick="([^"]*)"/) || [])[1] || 'save()';

const buildSh = fs.readFileSync(path.join(ROOT, 'build.sh'), 'utf8');
for (const f of ['fss4-nav.js', 'fss4-change.js', 'fss4-txn.js', 'fss4-roles.js', 'fss4-drafts.js']) {
    assert.ok(buildSh.includes(f), 'build.sh retains ' + f);
}

function extractFns(source, predicate) {
    const out = [];
    for (const m of source.matchAll(/^function (\w+)\([^\n]*\)\s*\{[^]*?^\}/gm)) {
        if (predicate(m[1])) out.push(m[0]);
    }
    return out.join('\n');
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-page-drafts-'));
process.on('exit', () => { try { fs.rmSync(tmpRoot, {recursive: true, force: true}); } catch (e) {} });

const appletDir = path.join(tmpRoot, 'applets');
if (USE_APPLETS) {
    fs.mkdirSync(appletDir);
    const listed = spawnSync(BB, ['--list'], {encoding: 'utf8'}).stdout.split(/\s+/);
    for (const n of ['sha256sum', 'awk', 'mktemp', 'cat', 'chmod', 'rm', 'mkdir', 'cp', 'mv', 'stat', 'sync', 'flock', 'sleep', 'head', 'tr', 'sed', 'sort', 'wc']) {
        if (listed.includes(n)) fs.symlinkSync(BB, path.join(appletDir, n));
    }
}

const ROLE_ASP_FNS = [
    'fss4_html_escape_safe', 'fss4_detect_pkg_edition', 'fss4_role_preview_store', 'fss4_page_kv_snapshot', 'fss4_role_binding_label',
    'fss4_role_front_label', 'fss4_role_format_target_with_alias', 'fss4_render_role_preview_html', 'fss4_paint_role_preview_panel',
    'fss4_role_preview_entry_html', 'fss4_open_role_preview', 'fss4_open_migration_preview',
    'fss4_later_role_preview', 'fss4_download_legacy_compat', 'fss4_cancel_role_preview', 'fss4_role_txn_scope_enabled', 'fss4_confirm_role_preview',
];
// Extract real draft functions, real role preview functions, real tabSelect, select_default_node, and real save().
const aspCode = extractFns(page, n => ROLE_ASP_FNS.includes(n) || n.startsWith('fss4_draft') || n === 'is_fss4_nav_enabled' || n === 'tabSelect' || n === 'save' || n === 'select_default_node');

function makePageHarness(schema, caseName, opts = {}) {
    const dir = path.join(tmpRoot, `${caseName}_s${schema}`);
    fs.mkdirSync(dir, {recursive: true, mode: 0o700});
    const storePath = path.join(dir, 'store.json');
    const txnDir = path.join(dir, 'txn');
    const lockDir = path.join(dir, 'lock');
    fs.mkdirSync(lockDir, {recursive: true, mode: 0o700});
    const spiesLog = path.join(dir, 'spies.log');
    fs.writeFileSync(spiesLog, '');
    const binDir = path.join(dir, 'bin');
    fs.mkdirSync(binDir);
    for (const s of ['dbus', 'service', 'systemctl', 'crontab', 'dummy_script.sh', 'logger']) {
        fs.writeFileSync(path.join(binDir, s), `#!/bin/sh\necho "${s}" >> "${posix(spiesLog)}"\nexit 9\n`, {mode: 0o755});
    }

    const baseDocs = {
        2: {type: '0', name: 'A', _identity: 'u2', _id: '2', mode: '3', password: SECRET_PW},
        8: {type: '4', name: 'B', _identity: 'u8', _id: '8', mode: '5', password: SECRET_PW},
        41: {type: '8', name: 'C', _identity: 'u41', _id: '41', mode: '1'},
    };
    const rules = [{id: 'video', enabled: 1, target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'node', ipv6_node_id: '41', ipv6_node_identity: 'u41', dialer_node_id: 'NONE'}];
    const kv = {
        fss_data_schema: String(schema), ss_basic_mode: '7', ss_basic_shunt_ingress_mode: '2',
        ss_basic_shunt_rules: b64(rules), ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'u2',
        ss_basic_shunt_default_dialer_node: 'NONE', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_node: '41',
        ss_basic_dns_plan: '1', ss_basic_enable: '1', fss4_saved_revision: '12',
        ss_basic_password: SECRET_PW, ss_basic_subscribe_url: SECRET_URL,
    };
    if (schema === 2) {
        kv.fss_node_order = '2,8,41'; kv.fss_node_current = '2'; kv.fss_node_failover_backup = '8';
        kv.fss_node_current_identity = 'u2'; kv.fss_node_failover_identity = 'u8';
        for (const id of Object.keys(baseDocs)) kv[`fss_node_${id}`] = b64(baseDocs[id]);
    } else {
        kv.ssconf_basic_node = '2'; kv.ss_failover_s4_3 = '8';
        kv.fss_node_current_identity = 'u2'; kv.fss_node_failover_identity = 'u8';
        for (const id of Object.keys(baseDocs)) {
            for (const f of ['type', 'mode', 'name']) kv[`ssconf_basic_${f}_${id}`] = baseDocs[id][f];
        }
    }
    const storeDoc = {schema, snapshotId: 'R12', savedRevision: 12, loadedRevision: 12, epoch: Object.assign({}, EPOCH12), kv, loadedKv: {ss_basic_dns_plan: '1'}};
    fs.writeFileSync(storePath, JSON.stringify(storeDoc), {mode: 0o600});

    const elements = {};
    const ids = [
        'ss_basic_mode', 'ssconf_basic_node', 'fss_node_current', 'ss_basic_dns_plan',
        'ss_basic_proxy_ipv6', 'ss_basic_proxy_ipv6_outbound', 'ss_basic_proxy_ipv6_node', 'ss_basic_node_ipv4_only',
        'submgr_profile_schedule_week', 'submgr_profile_schedule_type',
        'ss_basic_subscribe_url', 'ss_basic_password', 'ss_basic_shunt_default_node',
        'fss4_draft_bar', 'fss4_draft_modal', 'fss4_role_preview_box', 'apply_button', 'ss_failover_save',
    ];
    for (const id of ids) elements[id] = {id, value: '', checked: false, type: 'text', innerHTML: '', className: '', _classes: new Set(), style: {display: id.startsWith('fss4_') ? 'none' : ''}, getAttribute(name) { return name === 'value' ? this.value : null; }};
    elements.ss_basic_proxy_ipv6.type = 'checkbox';
    elements.ss_basic_proxy_ipv6.checked = true; elements.ss_basic_proxy_ipv6.value = '1';
    elements.ss_basic_node_ipv4_only.type = 'checkbox';
    elements.ss_basic_node_ipv4_only.checked = false; elements.ss_basic_node_ipv4_only.value = '0';
    elements.ss_basic_mode.value = '7';
    elements.ssconf_basic_node.value = '2'; elements.fss_node_current.value = '2';
    elements.ss_basic_dns_plan.value = '1'; elements.ss_basic_proxy_ipv6_node.value = '41';
    elements.ss_basic_proxy_ipv6_outbound.value = 'follow';
    elements.submgr_profile_schedule_week.value = '1'; elements.submgr_profile_schedule_type.value = '2';
    for (let i = 0; i <= 10; i++) {
        elements['tablet_' + i] = {id: 'tablet_' + i, value: '', style: {display: i === 0 ? 'block' : 'none'}, _classes: new Set(), className: ''};
        elements['show_btn' + i] = {id: 'show_btn' + i, value: 'tab' + i, style: {}, _classes: new Set(['show-btn' + i]), className: 'show-btn' + i};
    }

    const docListeners = {};
    const documentStub = {
        getElementById: id => elements[id] || null,
        createElement: () => ({style: {}}),
        addEventListener: (type, fn) => { (docListeners[type] || (docListeners[type] = [])).push(fn); },
    };
    const winListeners = {};
    function resolveSel(sel) {
        if (typeof sel !== 'string') return sel;
        if (sel.startsWith('#')) return elements[sel.slice(1)] || null;
        if (/^\.show-btn\d+$/.test(sel)) return elements['show_' + sel.slice(1)];
        return null;
    }
    function jqWrap(selOrEl) {
        const el = typeof selOrEl === 'string' ? resolveSel(selOrEl) : selOrEl;
        const wrap = {
            0: el, length: el ? 1 : 0,
            html(v) { if (v !== undefined && el) el.innerHTML = v; return el ? el.innerHTML : ''; },
            val(v) { if (v !== undefined && el) { el.value = v; return wrap; } return el ? el.value : ''; },
            show() { if (el && el.style) el.style.display = 'block'; return wrap; },
            hide() { if (el && el.style) el.style.display = 'none'; return wrap; },
            addClass(c) { if (el) { el._classes.add(c); el.className = Array.from(el._classes).join(' '); } return wrap; },
            removeClass(c) { if (el) { el._classes.delete(c); el.className = Array.from(el._classes).join(' '); } return wrap; },
            hasClass(c) { return el ? el._classes.has(c) : false; },
            is(q) { return q === ':visible' ? !!(el && el.style && el.style.display !== 'none') : false; },
            on() { return wrap; }, off() { return wrap; }, find() { return {remove() {}, end() {}}; },
            prop(k, v) { if (el && v !== undefined) el[k] = v; return el ? el[k] : undefined; },
        };
        return wrap;
    }
    const $ = sel => jqWrap(sel);
    $.extend = (t, s) => Object.assign(t || {}, s || {});
    $.trim = s => String(s || '').trim();
    $.inArray = (a, arr) => arr.indexOf(a);

    let pushCount = 0, ajaxCount = 0, windowConfirmResult = false, confirmPrompts = 0;
    const txnCalls = [];
    const bridgeState = {fault: ''};

    const sandbox = {
        console, JSON, Object, Array, String, Number, Math, Date, Promise, Set, Map, RegExp, Error, TypeError,
        isFinite, parseInt, parseFloat, encodeURIComponent, decodeURIComponent,
        setTimeout, clearTimeout, TextDecoder, TextEncoder, Uint8Array, Buffer,
        atob: s => Buffer.from(s, 'base64').toString('binary'),
        btoa: s => Buffer.from(s, 'binary').toString('base64'),
        db_ss: Object.assign({}, kv), db_fss: {}, confs: {}, mainPanelNodeId: '2',
        document: documentStub, $, alert: () => {},
        E: id => elements[id] || null,
        get_node_storage_schema: () => schema,
        get_node_type: id => (baseDocs[String(id)] || {}).type || '0',
        push_data: () => { pushCount++; throw new Error('legacy push_data must not be called'); },
        push_data_ws: () => { pushCount++; throw new Error('legacy push_data_ws must not be called'); },
        dummy_script: () => { throw new Error('dummy_script called'); },
        confirm: () => { confirmPrompts++; return windowConfirmResult; },
        addEventListener: (type, fn) => { (winListeners[type] || (winListeners[type] = [])).push(fn); },
        __tabCalls: [],
        hide_log_switch_panel: () => {},
    };
    $.ajax = () => { ajaxCount++; };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    vm.createContext(sandbox);
    for (const rel of ['fss4-change.js', 'fss4-txn.js', 'fss4-roles.js', 'fss4-drafts.js']) {
        vm.runInContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', rel), 'utf8'), sandbox, {filename: rel});
    }
    vm.runInContext(aspCode, sandbox, {filename: 'Module_shadowsocks.asp.fns.js'});
    assert.equal(typeof sandbox.save, 'function', 'real ASP save() extracted');
    assert.equal(typeof sandbox.tabSelect, 'function', 'real ASP tabSelect() extracted');
    const origTabSelect = sandbox.tabSelect;
    sandbox.tabSelect = function(w) { sandbox.__tabCalls.push(w); return origTabSelect(w); };

    const readStore = () => JSON.parse(fs.readFileSync(storePath, 'utf8'));
    const sendBridge = opts.noChannel ? null : ((raw, meta) => {
        txnCalls.push({method: meta.method, transport: meta.transport, raw});
        const env = {
            PATH: [binDir].concat(USE_APPLETS ? [appletDir] : []).concat([process.env.PATH || '/usr/bin:/bin']).join(':'),
            TMPDIR: dir, LC_ALL: 'C',
            FSS4_MOCK_STORE_FILE: storePath, FSS4_TXN_DIR: txnDir,
            FSS4_LOCK_FILE: path.join(lockDir, 'fss4.writer'),
            FSS4_OPERATOR_ID: 'page-browser', FSS4_PREVIEW_NOW_EPOCH: String(T0), FSS4_TEST_MODE: '1',
            FSS4_JQ_BIN: JQ, FSS4_SHA256SUM_BIN: SHA, FSS4_CHANGE_SH: CHANGE_SH,
        };
        if (bridgeState.fault) env.FSS4_FAULT = bridgeState.fault;
        const pre = USE_BB ? [BB, 'ash'] : ['sh'];
        const p = spawnSync(pre[0], pre.slice(1).concat([TXN_SH, meta.method]), {input: raw, encoding: 'utf8', env, timeout: 60000});
        assert.equal(p.status, 0, `page txn ${meta.method} rc=${p.status} stderr=${p.stderr} out=${p.stdout}`);
        assert.equal(p.stderr, '');
        return p.stdout;
    });

    sandbox.FSS4_UNIFIED_SESSION_OPTS = {
        schema, kv: readStore().kv, loadedKv: readStore().loadedKv, epoch: readStore().epoch,
        baseRevision: 12, savedRevision: 12, loadedRevision: 12,
        send: sendBridge, capabilities: opts.noChannel ? {} : GOOD_CAPS,
        transport: opts.transport || 'http',
        readLiveKv: () => readStore().kv,
        readRuntimeEvidence: () => {
            const f = path.join(txnDir, 'dns-runtime.json');
            return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : null;
        },
        readTaskRecord: (rid) => {
            const rh = crypto.createHash('sha256').update(rid).digest('hex');
            const f = path.join(txnDir, 'tasks', rh + '.json');
            return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : null;
        },
    };

    // Simulate real page load: bottom fss4_draft_boot() runs on script load in browser.
    sandbox.fss4_draft_boot();

    function dispatchControlChange(controlId) {
        const list = docListeners.change || [];
        assert.ok(list.length > 0, 'delegated change listener registered by boot');
        for (const fn of list) fn({target: elements[controlId]});
    }
    function makeRealSaveButton() {
        return {
            tagName: 'INPUT', type: 'button', value: '保存&应用', disabled: false,
            getAttribute(name) { return name === 'onclick' ? REAL_SAVE_ONCLICK : null; },
            click() { return vm.runInContext(REAL_SAVE_ONCLICK, sandbox, {filename: 'real-save-button.onclick.js'}); },
        };
    }

    return {
        ctx: sandbox, fields: elements, kvOriginal: JSON.parse(JSON.stringify(kv)), storePath, txnDir, dir,
        txnCalls, bridgeState, readStore, docListeners, winListeners, dispatchControlChange, makeRealSaveButton,
        stats: () => ({pushCount, ajaxCount, confirmPrompts}),
        setWindowConfirm: v => { windowConfirmResult = v; },
        spiesClean: () => assert.equal(fs.readFileSync(spiesLog, 'utf8'), '', 'forbidden shell/dbus command called'),
        runtime: () => {
            const f = path.join(txnDir, 'dns-runtime.json');
            return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : null;
        },
        executor: () => {
            const f = path.join(txnDir, 'executor.json');
            return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : {runs: 0, businessWrites: 0};
        },
    };
}

function assertOnlyDnsKvDiff(h) {
    const after = h.readStore().kv;
    const keys = Array.from(new Set(Object.keys(h.kvOriginal).concat(Object.keys(after))));
    const diff = keys.filter(k => h.kvOriginal[k] !== after[k]).sort();
    assert.deepEqual(diff, ['ss_basic_dns_plan'], `page flow changed unexpected business keys: ${diff.join(',')}`);
}

async function runAll() {
    // 2. Review items 3, 4, 6, 7: boot paint, real controls, real switchPage save/restore, cross-page preview/revert, sensitive & history safety.
    for (const schema of [1, 2]) {
        const h = makePageHarness(schema, 'real_controls');
        const ctx = h.ctx;
        ctx.fss4_draft_boot();
        assert.equal(h.fields.fss4_draft_bar.style.display, 'block', 'boot must show bottom bar');
        assert.ok(h.fields.fss4_draft_bar.innerHTML.includes('当前无未保存差异（只读）'));
        assert.ok(h.fields.fss4_draft_bar.innerHTML.includes('data-readonly="1"'));
        assert.ok(h.fields.fss4_draft_bar.innerHTML.includes('只读：当前无未保存差异'));
        assert.ok(h.winListeners.beforeunload && h.winListeners.beforeunload.length >= 1);

        // Local editor B select & tab switch does not commit into write set; cancel restores A=2 DOM.
        const sysKey = schema === 2 ? 'fss_node_current' : 'ssconf_basic_node';
        ctx.fss4_draft_begin_editor({role: 'system', field: sysKey, controlId: sysKey, page: '#rules'});
        ctx.fss4_draft_editor_select('8');
        ctx.fss4_draft_switch_page('#profiles');
        assert.equal(ctx.fss4_draft_get_session().getEditor().value, '8');
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 0, 'uncommitted editor selection not a session draft');
        ctx.fss4_draft_switch_page('#rules');
        ctx.fss4_draft_editor_cancel();
        assert.equal(h.fields[sysKey].value, '2');
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 0);

        // Real control tracking via delegated DOM change: ss_basic_proxy_ipv6 checkbox and submgr_profile_schedule_week select.
        h.fields.ss_basic_proxy_ipv6.checked = false;
        h.fields.ss_basic_proxy_ipv6.value = '0';
        h.dispatchControlChange('ss_basic_proxy_ipv6');
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 1);

        const sw1 = ctx.fss4_draft_switch_page('#profiles');
        assert.equal(sw1.ok, true);
        assert.equal(sw1.legacyTabIndex, 7);
        assert.equal(sw1.tabletId, 'tablet_7');
        assert.ok(h.ctx.__tabCalls.includes(7), 'switchPage invoked real tabSelect(7)');
        assert.equal(h.fields.tablet_7.style.display, 'block');
        assert.equal(h.fields.tablet_9.style.display, 'none');

        h.fields.submgr_profile_schedule_week.value = '6'; // 周六
        h.dispatchControlChange('submgr_profile_schedule_week');
        ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2', {page: '#home'});

        // Leave #profiles via real switchPage -> saves control values; simulate re-render wiping DOM value -> switch back restores retained value.
        ctx.fss4_draft_switch_page('#dual');
        assert.ok(h.ctx.__tabCalls.includes(9), 'switchPage(#dual) invoked real tabSelect(9)');
        assert.equal(h.fields.tablet_9.style.display, 'block');
        assert.equal(h.fields.tablet_7.style.display, 'none');
        // Simulate page entry re-render (after leaving-page capture, inside tabSelect) wiping DOM control before restore step.
        const normalTabSelect = ctx.tabSelect;
        ctx.tabSelect = function(w) { normalTabSelect(w); if (w === 7) h.fields.submgr_profile_schedule_week.value = '1'; };
        const swBack = ctx.fss4_draft_switch_page('#profiles');
        ctx.tabSelect = normalTabSelect;
        assert.ok(h.ctx.__tabCalls.includes(7));
        assert.equal(h.fields.submgr_profile_schedule_week.value, '6', 'switchPage must restore retained control value');
        assert.ok(swBack.restoredControlIds.includes('submgr_profile_schedule_week'));

        // Cross-page preview contains real IPv6 page and subscription week page rows.
        ctx.fss4_draft_note_setting('ss_basic_subscribe_url', NEW_SECRET_URL, {page: '#profiles'});
        const callsBeforeView = h.txnCalls.length;
        const viewed = ctx.fss4_draft_view_plan();
        assert.equal(h.txnCalls.length, callsBeforeView, 'view plan zero backend calls');
        assert.equal(viewed.model.count, 4);
        const modalHtml = h.fields.fss4_draft_modal.innerHTML;
        assert.ok(modalHtml.includes('设备与网络 · IPv6') && modalHtml.includes('节点与订阅 · 订阅档案'));
        assert.ok(modalHtml.includes('IPv6 代理开关') && modalHtml.includes('订阅周计划星期') && modalHtml.includes('订阅定时更新计划'));
        assert.ok(modalHtml.includes('单项撤回') && modalHtml.includes('受影响路径') && modalHtml.includes('保持不变路径'));
        assert.ok(modalHtml.includes('（敏感值已隐藏）') && modalHtml.includes('已修改'));
        assert.ok(modalHtml.includes('data-fss4-revert-id=') && modalHtml.includes('data-fss4-select-id='));
        // Cross-tab non-clobbering check: switching #profiles -> #dual -> #profiles must keep IPv6 edited value intact.
        ctx.fss4_draft_switch_page('#dual');
        assert.equal(h.fields.ss_basic_proxy_ipv6.checked, false, 'switching back to #dual must not clobber IPv6 checkbox');
        ctx.fss4_draft_switch_page('#profiles');
        assert.equal(h.fields.ss_basic_proxy_ipv6.checked, false, 'switching to #profiles must not clobber #dual control');
        for (const secret of [SECRET_URL, NEW_SECRET_URL, SECRET_PW]) {
            assert.ok(!modalHtml.includes(secret) && !h.fields.fss4_draft_bar.innerHTML.includes(secret));
        }
        assert.ok(!JSON.stringify(ctx.fss4_draft_get_session().getHistory()).includes(NEW_SECRET_URL), 'sensitive value never in history');
        assert.ok(ctx.fss4_draft_beforeunload({preventDefault() {}}));

        ctx.fss4_draft_revert_item('ss_basic_subscribe_url');
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 3);
        // Revert only subscription week item -> IPv6 & DNS remain; then re-add week and revert IPv6 -> week & DNS remain.
        ctx.fss4_draft_revert_item('submgr_profile_schedule_week');
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 2);
        assert.ok(ctx.fss4_draft_get_session().listDrafts().some(d => d.field === 'ss_basic_proxy_ipv6'));
        assert.equal(h.fields.submgr_profile_schedule_week.value, '1', 'revert restores control to baseline value');
        h.fields.submgr_profile_schedule_week.value = '5';
        h.dispatchControlChange('submgr_profile_schedule_week');
        ctx.fss4_draft_revert_item('ss_basic_proxy_ipv6');
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 2, 'week and dns remain after reverting IPv6');
        assert.ok(ctx.fss4_draft_get_session().listDrafts().some(d => d.field === 'submgr_profile_schedule_week'));
        assert.ok(ctx.fss4_draft_get_session().listDrafts().some(d => d.field === 'ss_basic_dns_plan'));

        // Sensitive editor history test on page: password editor commit/cancel never leaks raw password into history.
        ctx.fss4_draft_begin_editor({field: 'ss_basic_password', controlId: 'ss_basic_password', entryValue: SECRET_PW});
        ctx.fss4_draft_editor_select('PAGE_NEW_' + SECRET_PW);
        ctx.fss4_draft_editor_cancel();
        assert.ok(!JSON.stringify(ctx.fss4_draft_get_session().getHistory()).includes(SECRET_PW));

        // Independent task on real IPv6/week drafts carries none of them.
        const ind = ctx.fss4_draft_independent_task('restart', {params: {reason: 'manual', token: SECRET_PW}, dependsOn: ['ss_basic_proxy_ipv6']});
        assert.equal(ind.carriedDraftCount, 0);
        assert.equal(ind.params.token, '已修改');
        assert.ok(!JSON.stringify(ind).includes(SECRET_PW));

        ctx.fss4_draft_discard_all({confirmed: true});
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 0);
        assert.ok(h.fields.fss4_draft_bar.innerHTML.includes('当前无未保存差异（只读）'));

        // Role scope continues SCOPE_DENIED.
        let hookCalls = 0;
        ctx.FSS4_ROLE_TXN_SCOPE_ENABLED = true;
        ctx.FSS4_ROLE_TXN_SUBMIT = () => { hookCalls++; return {state: 'loaded'}; };
        ctx.fss4_open_role_preview();
        const rc = ctx.fss4_confirm_role_preview({confirmed: true});
        assert.equal(rc.code, 'SCOPE_DENIED');
        assert.equal(hookCalls, 0);
        h.spiesClean();
        assert.equal(h.stats().pushCount, 0);
    }

    // 3. Review item 2 & 7: real 保存&应用 button onclick counterexamples and no-channel read-only notice.
    {
        // A) Drafts exist, no secure channel -> button click returns TRANSPORT_UNAVAILABLE, zero legacy fields/dummy_script/push/store writes.
        const h = makePageHarness(2, 'nochan_button', {noChannel: true});
        const ctx = h.ctx;
        ctx.fss4_draft_boot();
        assert.ok(h.fields.fss4_draft_bar.innerHTML.includes('fss4-draft-channel-notice'));
        assert.ok(h.fields.fss4_draft_bar.innerHTML.includes('TRANSPORT_UNAVAILABLE'));
        assert.ok(h.fields.fss4_draft_bar.innerHTML.includes('当前无未保存差异（只读）'));

        h.fields.ss_basic_dns_plan.value = '2';
        h.dispatchControlChange('ss_basic_dns_plan');
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 1);
        ctx.fss4_draft_view_plan();
        assert.ok(h.fields.fss4_draft_modal.innerHTML.includes('fss4-draft-channel-notice'));
        ctx.fss4_draft_close_modal();

        const storeBytesBefore = fs.readFileSync(h.storePath);
        const dbBefore = JSON.stringify(ctx.db_ss);
        const btn = h.makeRealSaveButton();
        assert.equal(btn.getAttribute('onclick'), 'save()');
        const rClick = btn.click();
        assert.equal(rClick.ok, false);
        assert.equal(rClick.code, 'TRANSPORT_UNAVAILABLE');
        assert.equal(rClick.legacyBlocked, true);
        assert.equal(rClick.writes, 0);
        assert.equal(fs.readFileSync(h.storePath).compare(storeBytesBefore), 0, 'button click must not write store');
        assert.equal(JSON.stringify(ctx.db_ss), dbBefore);
        assert.equal(ctx.submit_flag, undefined, 'legacy save() body must never be entered when gated');
        assert.equal(h.txnCalls.length, 0);
        assert.ok(h.fields.fss4_draft_modal.innerHTML.includes('TRANSPORT_UNAVAILABLE'));

        // save_dns_only direct call without channel also returns TRANSPORT_UNAVAILABLE and writes nothing.
        const rSaveOnly = await ctx.fss4_draft_save_dns_only();
        assert.equal(rSaveOnly.code, 'TRANSPORT_UNAVAILABLE');
        assert.equal(rSaveOnly.ok, false);
        assert.equal(fs.readFileSync(h.storePath).compare(storeBytesBefore), 0);

        // Open local editor dirty intent also blocks legacy save on button click.
        ctx.fss4_draft_discard_all({confirmed: true});
        ctx.fss4_draft_begin_editor({field: 'ssconf_basic_node', controlId: 'ssconf_basic_node', entryValue: '2'});
        ctx.fss4_draft_editor_select('8');
        const rClickEd = btn.click();
        assert.equal(rClickEd.code, 'TRANSPORT_UNAVAILABLE');
        assert.equal(ctx.submit_flag, undefined);
        ctx.fss4_draft_editor_cancel();
        assert.equal(h.fields.ssconf_basic_node.value, '2');
        h.spiesClean();
        assert.equal(h.stats().pushCount, 0);
    }

    {
        // B) Drafts exist, secure mock channel present -> real button delegates to fss4_draft_open_apply_preview (preview first, zero push, zero confirm).
        const h = makePageHarness(1, 'gated_button_ok');
        const ctx = h.ctx;
        h.fields.ss_basic_dns_plan.value = '2';
        h.dispatchControlChange('ss_basic_dns_plan');
        const storeBefore = fs.readFileSync(h.storePath);
        const btn = h.makeRealSaveButton();
        const pClick = btn.click();
        assert.ok(pClick && typeof pClick.then === 'function', 'gated save() returns preview promise');
        assert.equal(pClick.unified, true);
        assert.equal(pClick.legacyBlocked, true);
        const pv = await pClick;
        assert.equal(pv.ok, true, JSON.stringify(pv));
        assert.deepEqual(JSON.parse(JSON.stringify(pv.plan.scope)), ['dns.plan']);
        assert.deepEqual(JSON.parse(JSON.stringify(pv.plan.changes)), [{field: 'ss_basic_dns_plan', before: '1', after: '2'}]);
        assert.equal(h.txnCalls.filter(c => c.method === 'change.confirm').length, 0, 'button gate only previews until explicit confirm');
        assert.equal(h.txnCalls.filter(c => c.method === 'change.preview').length, 1);
        assert.equal(fs.readFileSync(h.storePath).compare(storeBefore), 0, 'preview from button must not write store business state');
        assert.equal(ctx.submit_flag, undefined);
        assert.ok(h.fields.fss4_draft_modal.innerHTML.includes('统一计划写集'));

        // Explicit confirm from modal then applies via unified gate and query readback.
        const confirmed = await ctx.fss4_draft_confirm_current();
        assert.equal(confirmed.receipt.state, 'loaded');
        assert.equal(h.executor().runs, 1);
        assertOnlyDnsKvDiff(h);
        assert.equal(h.stats().pushCount, 0);
        h.spiesClean();
    }

    // 4. R12 both storages via real ASP functions: save_only 13/12 (no runtime evidence seed), pure apply loaded 13/13, query evidence gating.
    for (const schema of [1, 2]) {
        const h = makePageHarness(schema, 'e2e');
        const ctx = h.ctx;
        ctx.fss4_draft_boot();
        const sysKey = schema === 2 ? 'fss_node_current' : 'ssconf_basic_node';
        ctx.fss4_draft_begin_editor({field: sysKey, controlId: sysKey, entryValue: '2'});
        ctx.fss4_draft_editor_select('8');
        ctx.fss4_draft_editor_cancel();
        assert.equal(h.fields[sysKey].value, '2');

        ctx.fss4_draft_note_setting('ss_basic_proxy_ipv6_node', '8', {page: '#dual'});
        ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2', {page: '#home'});

        const pv = await ctx.fss4_draft_open_apply_preview({op: 'save'});
        assert.equal(pv.ok, true, JSON.stringify(pv));
        assert.equal(h.runtime(), null, 'preview creates no dns-runtime.json');
        assert.deepEqual(JSON.parse(JSON.stringify(pv.plan.effects)), []);

        const saved = await ctx.fss4_draft_save_dns_only();
        assert.equal(saved.ok, true, JSON.stringify(saved));
        assert.equal(saved.receipt.state, 'saved_only');
        assert.equal(saved.receipt.savedRevision, 13);
        assert.equal(saved.receipt.loadedRevision, 12);
        assert.equal(saved.loadedVerified, false);
        assertOnlyDnsKvDiff(h);
        assert.equal(h.readStore().loadedKv.ss_basic_dns_plan, '1');
        assert.equal(h.runtime(), null, 'save-only from fresh R12 leaves no runtime evidence file');
        assert.ok(h.fields.fss4_draft_modal.innerHTML.includes('已保存，未应用') && h.fields.fss4_draft_modal.innerHTML.includes('保存版 13 / 已加载版 12'));

        const applied = await ctx.fss4_draft_apply_saved_dns();
        assert.equal(applied.ok, true, JSON.stringify(applied));
        assert.equal(applied.receipt.state, 'loaded');
        assert.equal(applied.receipt.savedRevision, 13);
        assert.equal(applied.receipt.loadedRevision, 13);
        assert.equal(applied.loadedVerified, true);
        assert.deepEqual(JSON.parse(JSON.stringify(applied.receipt.components)), {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'});
        assert.equal(applied.runtimeEvidence.allVerified, true);
        assert.equal(applied.runtimeEvidence.diskReadbackVerified, true);
        assertOnlyDnsKvDiff(h);
        assert.equal(h.executor().businessWrites, 1);
        const rt = h.runtime();
        assert.equal(rt.dnsPlan, '2');
        assert.equal(rt.lastRequestId, applied.receipt.requestId);
        assert.equal(rt.udp === 'verified' && rt.tcp === 'verified' && rt.query === 'verified', true);
        assert.ok(h.fields.fss4_draft_modal.innerHTML.includes('data-loaded-verified="1"'));
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 1, 'IPv6 draft survives DNS apply');
        ctx.fss4_draft_revert_item('ss_basic_proxy_ipv6_node');
        assert.ok(h.fields.fss4_draft_bar.innerHTML.includes('data-readonly="1"'));

        // Tamper runtime evidence then queryOriginal: must report unknown with loadedRevision=null, never loaded.
        const rtPath = path.join(h.txnDir, 'dns-runtime.json');
        const badRt = JSON.parse(fs.readFileSync(rtPath, 'utf8'));
        badRt.tcp = 'failed';
        fs.writeFileSync(rtPath, JSON.stringify(badRt));
        const qBad = await ctx.fss4_draft_query_original();
        assert.equal(qBad.receipt.state, 'unknown', JSON.stringify(qBad));
        assert.equal(qBad.receipt.loadedRevision, null);
        assert.equal(qBad.loadedRevision, null);
        assert.equal(qBad.loadedVerified, false);
        assert.ok(h.fields.fss4_draft_modal.innerHTML.includes('data-state="unknown"'));
        assert.ok(h.fields.fss4_draft_modal.innerHTML.includes('data-loaded-verified="0"'));
        h.spiesClean();
        assert.equal(h.stats().pushCount, 0);
    }

    // 5. HTTP/WS same id same result + repeat confirm once on page; conflict & failure receipts stay truthful.
    {
        const h = makePageHarness(2, 'http_ws_page');
        const ctx = h.ctx;
        ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2');
        const pv = await ctx.fss4_draft_open_apply_preview({op: 'apply', requestId: 'U_PAGE_WS_1'});
        assert.equal(pv.ok, true);
        const c1 = await ctx.fss4_draft_confirm_current({requestId: 'U_PAGE_WS_1'});
        ctx.fss4_draft_get_session().setTransport('ws');
        const c2 = await ctx.fss4_draft_confirm_current({requestId: 'U_PAGE_WS_1'});
        assert.equal(c1.receipt.state, 'loaded');
        assert.equal(c2.receipt.requestId, 'U_PAGE_WS_1');
        assert.deepEqual(JSON.parse(JSON.stringify(c1.receipt)), JSON.parse(JSON.stringify(c2.receipt)));
        assert.equal(h.executor().runs, 1);
        h.spiesClean();
    }

    {
        const h = makePageHarness(2, 'conflict_page');
        const ctx = h.ctx;
        ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2');
        const hOtherBridge = (raw, meta) => {
            const env = Object.assign({}, process.env, {
                PATH: '/usr/bin:/bin', TMPDIR: h.dir, FSS4_MOCK_STORE_FILE: h.storePath, FSS4_TXN_DIR: h.txnDir,
                FSS4_LOCK_FILE: path.join(h.dir, 'lock', 'other.lock'), FSS4_OPERATOR_ID: 'other-browser',
                FSS4_PREVIEW_NOW_EPOCH: String(T0), FSS4_TEST_MODE: '1', FSS4_JQ_BIN: JQ, FSS4_SHA256SUM_BIN: SHA, FSS4_CHANGE_SH: CHANGE_SH,
            });
            const p = spawnSync('sh', [TXN_SH, meta.method], {input: raw, encoding: 'utf8', env, timeout: 60000});
            return p.stdout;
        };
        const otherSess = ctx.Fss4Drafts.createDraftSession({
            schema: 2, kv: h.readStore().kv, loadedKv: h.readStore().loadedKv, epoch: h.readStore().epoch,
            capabilities: GOOD_CAPS, send: hOtherBridge, readRuntimeEvidence: () => h.runtime(),
        });
        otherSess.setFieldDraft('ss_basic_dns_plan', '2');
        await otherSess.runTransaction('save');

        const conflict = await ctx.fss4_draft_save_dns_only();
        assert.equal(conflict.ok, false);
        assert.equal(conflict.code, 'CONFLICT');
        assert.equal(conflict.draftKept, true);
        assert.ok(h.fields.fss4_draft_modal.innerHTML.includes('冲突逐项差异（草稿已保留）'));
        assert.equal(ctx.fss4_draft_get_session().getDraftCount(), 1);

        const storeBeforeRec = fs.readFileSync(h.storePath, 'utf8');
        const cmp = ctx.fss4_draft_recovery_comparison(Object.assign({}, h.readStore().kv, {ss_basic_dns_plan: '1'}));
        assert.equal(cmp.kind, 'comparison_draft');
        assert.equal(cmp.writes, 0);
        assert.ok(h.fields.fss4_draft_modal.innerHTML.includes('恢复点比较草稿'));
        assert.equal(fs.readFileSync(h.storePath, 'utf8'), storeBeforeRec);
        h.spiesClean();
    }

    for (const [fault, expectState, expectTitle] of [
        ['saved', 'old_running', '已保存，仍在运行旧版'],
        ['loading', 'protected', '已进入保护状态'],
        ['dns_tcp_fail', 'protected', '已进入保护状态'],
        ['dns_runtime_lost', 'unknown', '状态未知，需人工对账'],
    ]) {
        const h = makePageHarness(2, `fail_${fault}`);
        const ctx = h.ctx;
        ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2');
        ctx.fss4_draft_note_setting('ss_basic_proxy_ipv6', '0', {page: '#dual'});
        h.bridgeState.fault = fault;
        await ctx.fss4_draft_open_apply_preview({op: 'apply', requestId: 'U_FAIL_' + fault});
        const r = await ctx.fss4_draft_confirm_current({requestId: 'U_FAIL_' + fault});
        assert.equal(r.ok, false, `fault=${fault}`);
        assert.equal(r.receipt.state, expectState, JSON.stringify(r));
        assert.equal(r.loadedVerified, false);
        assert.ok(ctx.fss4_draft_get_session().listDrafts().some(d => d.field === 'ss_basic_proxy_ipv6'));
        const html = h.fields.fss4_draft_modal.innerHTML;
        assert.ok(html.includes(`data-state="${expectState}"`) && html.includes('data-loaded-verified="0"'));
        assert.ok(html.includes(expectTitle));
        assert.ok(html.includes('草稿保留：是'));
        h.spiesClean();
        assert.equal(h.stats().pushCount, 0);
    }

    // 6. Phase 1 review regressions: opt-in default-OFF preserves 3.6.10 router UX; Fss4Nav delegation; confirm timeout never fakes loaded; select_default_node(1) restores node even when disabled.
    {
        const hOff = makePageHarness(2, 'optin_off', {noChannel: true});
        delete hOff.ctx.FSS4_UNIFIED_SESSION_OPTS;
        delete hOff.ctx.FSS4_UNIFIED_DRAFTS_ENABLED;
        delete hOff.ctx.FSS4_UNIFIED_TXN_SEND;
        delete hOff.ctx.FSS4_UNIFIED_GATE_ALL_SAVES;
        assert.equal(hOff.ctx.fss4_draft_is_active(), false, 'stock router without opt-in flag has unified drafts OFF');
        hOff.ctx.fss4_draft_paint_bar();
        assert.equal(hOff.fields.fss4_draft_bar.style.display, 'none', 'stock router keeps draft bar hidden');
        assert.equal(hOff.ctx.fss4_draft_legacy_save_gate(), null, 'stock router save() is not blocked by TRANSPORT_UNAVAILABLE');
    }

    {
        const hNav = makePageHarness(2, 'nav_delegate');
        const navHashes = [];
        hNav.ctx.Fss4Nav = {isEnabled: () => true, navigateHash: h => navHashes.push(h)};
        hNav.ctx.is_fss4_nav_enabled = () => true;
        hNav.ctx.fss4_draft_switch_page('#dual');
        hNav.ctx.fss4_draft_switch_page('#home');
        assert.deepEqual(navHashes, ['#dual', '#home'], 'fss4_draft_switch_page delegates to Fss4Nav.navigateHash when Fss4Nav is active');
    }

    {
        const hTo = makePageHarness(2, 'confirm_timeout');
        const ctx = hTo.ctx;
        ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2');
        await ctx.fss4_draft_open_apply_preview({op: 'apply', requestId: 'U_TO_1'});
        const s = ctx.fss4_draft_get_session();
        let directConfirmCalls = 0, directPollCalls = 0;
        const runCalls = [];
        s.confirm = async () => { directConfirmCalls++; throw new Error('ASP must delegate confirm to runTransaction'); };
        s.pollOriginal = async () => { directPollCalls++; throw new Error('ASP must delegate polling to runTransaction'); };
        const unknownReceipt = {
            requestId: 'U_TO_1', state: 'unknown', savedRevision: 12, loadedRevision: null,
            bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: {dns: 'unknown'},
            guardState: 'unknown', rollback: 'unavailable', nextAction: 'reconcile',
            failure: {code: 'READBACK_TIMEOUT', path: 'readback'},
        };
        s.runTransaction = async (op, ropts) => {
            runCalls.push({op, ropts});
            return {ok: false, state: 'unknown', code: 'READBACK_TIMEOUT', loadedVerified: false, requestId: 'U_TO_1',
                receipt: unknownReceipt, view: {userView: {state: 'unknown', title: '结果待确认', message: '暂时无法确认结果，配置已保留'}}};
        };
        const res = await ctx.fss4_draft_confirm_current({requestId: 'U_TO_1', pollIntervalMs: 1});
        assert.equal(runCalls.length, 1, 'fss4_draft_confirm_current delegates once to session.runTransaction');
        assert.equal(runCalls[0].op, 'apply');
        assert.equal(runCalls[0].ropts.reusePreview, true, 'confirm reuses the reviewed server preview');
        assert.equal(runCalls[0].ropts.requestId, 'U_TO_1', 'runTransaction receives original requestId');
        assert.equal(typeof runCalls[0].ropts.onUpdate, 'function', 'runTransaction receives progress onUpdate callback');
        assert.equal(directConfirmCalls, 0, 'ASP does not run its own confirm');
        assert.equal(directPollCalls, 0, 'ASP does not run its own pollOriginal loop');
        assert.equal(res.ok, false, 'readback timeout must never report ok=true');
        assert.equal(res.loadedVerified, false, 'readback timeout must never report loadedVerified=true');
        assert.equal(res.receipt.state, 'unknown');
        const modalHtml = hTo.fields.fss4_draft_modal.innerHTML;
        assert.ok(modalHtml.includes('>确认并生效</button>') || !modalHtml.includes('确认应用预览计划'), 'confirm button label aligned to 确认并生效');
        const saveDetails = modalHtml.match(/<details[^>]*class="[^"]*fss4-draft-secondary-menu[^"]*"[^>]*>[\s\S]*?<\/details>/);
        assert.ok(saveDetails && saveDetails[0].includes('仅保存（不应用到运行）') && !/\sopen(\s|=|>)/.test(saveDetails[0].slice(0, saveDetails[0].indexOf('>') + 1)),
            'ASP modal save-only lives inside a default-collapsed details menu');
    }

    {
        const hSel = makePageHarness(1, 'select_cancel_disabled');
        const ctx = hSel.ctx;
        ctx.db_ss.ss_basic_enable = '0';
        ctx.db_ss.ssconf_basic_node = '2';
        ctx.get_saved_current_node_id = () => '2';
        ctx.resolve_node_id = v => String(v || '');
        ctx.node_max = 3;
        ctx.fields_reset = {style: {display: ''}};
        ctx.E = id => (id === 'reset_select' ? ctx.fields_reset : (id === 'ss_basic_enable' ? {checked: true} : hSel.fields[id] || {value: '', style: {}}));
        let filledId = null;
        ctx.fill_main_panel_node = id => { filledId = id; ctx.mainPanelNodeId = id; };
        ctx.sync_node_card_current_state = () => {};
        hSel.fields.ssconf_basic_node.value = '8';
        ctx.mainPanelNodeId = '8';
        ctx.select_default_node(1);
        assert.equal(hSel.fields.ssconf_basic_node.value, '2', 'select_default_node(1) restores ssconf_basic_node even when disabled');
        assert.equal(filledId, '2', 'select_default_node(1) calls fill_main_panel_node to restore mainPanelNodeId');
    }

    // 7. Issue #310 PR3 final spec: userView action coverage, bounded recovery and txnRuns cache discipline.
    const pr3RunOnclick = (ctx, b) => {
        assert.ok(b && b.onclick, 'rendered button must expose onclick');
        let expr = b.onclick.replace(/;\s*return false;?\s*$/, '');
        expr = expr.replace(/;\s*return false;?\s*$/, '');
        return Promise.resolve(vm.runInContext('(function(){ return (' + expr + '); })()', ctx));
    };

    // A. Permanent accepted runTransaction exhaustion -> executing userView with view_progress + repreview recovery.
    {
        const hAcc = makePageHarness(2, 'pr3_view_perm_accepted');
        const ctx = hAcc.ctx;
        const origSend = hAcc.ctx.FSS4_UNIFIED_SESSION_OPTS.send;
        let simConfirmCount = 0, simQueryCount = 0;
        const mkAcc = (rid) => {
            const st = hAcc.readStore();
            return {requestId: rid, state: 'accepted', savedRevision: st.savedRevision, loadedRevision: st.loadedRevision,
                bootId: st.epoch.bootId || 'B1', wanEpoch: st.epoch.wanEpoch || 4, runEpoch: st.epoch.runEpoch || 7,
                components: {dns: 'pending'}, guardState: 'unchanged', rollback: 'not_required', nextAction: 'query', failure: null};
        };
        const customSend = (raw, meta) => {
            const m = JSON.parse(raw);
            if (m.method === 'change.preview') return origSend(raw, meta);
            if (m.method === 'change.confirm') {
                simConfirmCount++;
                return JSON.stringify({v: 1, method: 'change.confirm', kind: 'response', data: mkAcc(m.data.requestId)});
            }
            if (m.method === 'change.query') {
                simQueryCount++;
                return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: mkAcc(m.data.requestId)});
            }
            throw new Error('unexpected method ' + m.method);
        };
        ctx.fss4_draft_reset_session({send: customSend});
        ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2', {page: '#dns'});
        const pvA = await ctx.fss4_draft_open_apply_preview({op: 'apply', requestId: 'U_PAGE_PERM_ACC'});
        assert.equal(pvA.ok, true, JSON.stringify(pvA));
        const [rA1, rA2] = await Promise.all([
            ctx.fss4_draft_confirm_current({requestId: 'U_PAGE_PERM_ACC', pollIntervalMs: 2, maxPolls: 4, maxDurationMs: 3000}),
            ctx.fss4_draft_confirm_current({requestId: 'U_PAGE_PERM_ACC', pollIntervalMs: 2, maxPolls: 4, maxDurationMs: 3000}),
        ]);
        assert.equal(simConfirmCount, 1, 'concurrent double click dispatched change.confirm once');
        assert.equal(simQueryCount, 4, 'in-flight double click shared one bounded poll loop');
        assert.equal(rA1.ok, false);
        assert.equal(rA1.pollTimedOut, true);
        assert.equal(rA1.receipt.state, 'accepted');
        assert.equal(rA1.loadedVerified, false);
        assert.equal(rA2.receipt.state, 'accepted');
        const sAcc = ctx.fss4_draft_get_session();
        assert.equal(sAcc.getPhase(), 'querying');
        assert.equal(sAcc.getUserStatusView().state, 'executing');
        assert.equal(sAcc.getUserStatusView().primaryAction.id, 'view_progress');

        const modalHtmlA = hAcc.fields.fss4_draft_modal.innerHTML;
        const btnsA = pr1ListHtmlButtons(modalHtmlA);
        const vpBtns = btnsA.filter(b => !b.disabled && b.text === '查看进度');
        const rpBtns = btnsA.filter(b => !b.disabled && b.text === '重新预览');
        assert.equal(vpBtns.length, 1, 'budget-exhausted executing modal must offer one 查看进度 button');
        assert.ok(rpBtns.length >= 1, 'budget-exhausted executing modal must offer 重新预览 recovery button');
        const cfBtnsA = btnsA.filter(b => b.text === '确认并生效');
        assert.ok(cfBtnsA.length && cfBtnsA.every(b => b.disabled), 'stale confirm button stays disabled outside preview_ready');
        assert.equal(btnsA.filter(b => !b.disabled && /查单|查询原任务/.test(b.text)).length, 0, 'executing view exposes no manual query button');
        assert.ok(!modalHtmlA.includes('已生效，运行配置已回读'), 'accepted never fakes loaded');
        const barHtmlA = ctx.fss4_draft_render_bar_html();
        assert.ok(pr1ListHtmlButtons(barHtmlA).some(b => !b.disabled && b.text === '查看进度'), 'bottom bar maps view_progress action too');

        const vpRes = await pr3RunOnclick(ctx, vpBtns[0]);
        assert.ok(vpRes && vpRes.ok === true, 'view_progress button executes ASP view_progress public function');
        assert.equal(simConfirmCount, 1, 'viewing progress never re-sends confirm');
        assert.equal(simQueryCount, 4, 'viewing progress is read-only over local view (0 extra queries)');

        const rpRes = await pr3RunOnclick(ctx, rpBtns[0]);
        assert.ok(rpRes && typeof rpRes === 'object');
        assert.equal(simConfirmCount, 1, 'repreview after budget exhaustion never auto re-confirms');
        assert.equal(sAcc.getPhase(), 'preview_ready', 're-preview opens a fresh preview card from querying state');
        const afterRpBtns = pr1ListHtmlButtons(hAcc.fields.fss4_draft_modal.innerHTML).filter(b => !b.disabled && b.text === '确认并生效');
        assert.equal(afterRpBtns.length, 1, 'fresh preview card restores one enabled 确认并生效 button');
    }

    // B. ui.txnRuns cache: in-flight dedup + trusted success idempotency ONLY; failures/timedOut/cancelled evicted without confirm replay.
    {
        const hCache = makePageHarness(2, 'pr3_txnruns_cache_rules');
        const ctxC = hCache.ctx;
        const sC = ctxC.fss4_draft_get_session();
        let runCalls = 0, directConfirmCalls = 0;
        sC.confirm = async () => { directConfirmCalls++; throw new Error('ASP must never call session.confirm directly'); };
        const queue = [];
        sC.runTransaction = (op, ro) => { runCalls++; const item = queue.shift(); return item(); };
        let releaseInFlight;
        const inflightP = new Promise(resolve => { releaseInFlight = resolve; });
        const loadedRes = {
            ok: true, loadedVerified: true, expectedState: 'loaded', requestId: 'U_CACHE_INFLIGHT',
            receipt: {requestId: 'U_CACHE_INFLIGHT', state: 'loaded', savedRevision: 13, loadedRevision: 13},
            view: {userView: {state: 'success', title: '已生效', message: '已生效，运行配置已回读'}},
        };
        queue.push(() => inflightP);
        const pA = ctxC.fss4_draft_confirm_current({requestId: 'U_CACHE_INFLIGHT'});
        const pB = ctxC.fss4_draft_confirm_current({requestId: 'U_CACHE_INFLIGHT'});
        assert.equal(runCalls, 1, 'in-flight double click deduplicated to one runTransaction call');
        releaseInFlight(loadedRes);
        const [okA, okB] = await Promise.all([pA, pB]);
        assert.equal(okA.receipt.state, 'loaded');
        assert.equal(okB.receipt.state, 'loaded');
        await ctxC.fss4_draft_confirm_current({requestId: 'U_CACHE_INFLIGHT'});
        assert.equal(runCalls, 1, 'trusted loaded terminal cached for same-requestId idempotency');

        const failureCases = [
            ['U_CACHE_REPLAN', () => ({ok: false, code: 'REPLAN', draftKept: true})],
            ['U_CACHE_CONFLICT', () => ({ok: false, code: 'CONFLICT', kind: 'fault', fault: {code: 'CONFLICT', path: 'baseRevision', retry: 'preview', writes: 0}, draftKept: true})],
            ['U_CACHE_NOPLAN', () => ({ok: false, code: 'NO_PLAN', draftKept: true})],
            ['U_CACHE_PTIMEOUT', () => ({ok: false, pollTimedOut: true, loadedVerified: false, requestId: 'U_CACHE_PTIMEOUT', receipt: {requestId: 'U_CACHE_PTIMEOUT', state: 'accepted'}})],
            ['U_CACHE_PCANCEL', () => ({ok: false, pollCancelled: true, loadedVerified: false, requestId: 'U_CACHE_PCANCEL', receipt: {requestId: 'U_CACHE_PCANCEL', state: 'accepted'}})],
            ['U_CACHE_FAILED', () => ({ok: false, loadedVerified: false, state: 'failed', requestId: 'U_CACHE_FAILED', receipt: {requestId: 'U_CACHE_FAILED', state: 'failed'}})],
            ['U_CACHE_FAULT', () => ({ok: false, kind: 'fault', code: 'BUSY', fault: {code: 'BUSY'}})],
        ];
        for (const [k, maker] of failureCases) {
            queue.push(maker, maker);
            const n0 = runCalls;
            await ctxC.fss4_draft_confirm_current({requestId: k});
            await ctxC.fss4_draft_confirm_current({requestId: k});
            assert.equal(runCalls - n0, 2, `non-success result for ${k} must be evicted from txnRuns cache`);
        }
        assert.equal(directConfirmCalls, 0, 'cache eviction never re-dispatches session.confirm');
    }

    // C. Success view_result/view_plan and unknown query_original + reconcile buttons via real ASP controls.
    {
        const hOk2 = makePageHarness(2, 'pr3_success_view_actions');
        const ctx = hOk2.ctx;
        ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2');
        await ctx.fss4_draft_open_apply_preview({op: 'apply'});
        const done = await ctx.fss4_draft_confirm_current();
        assert.equal(done.receipt.state, 'loaded');
        const sOk = ctx.fss4_draft_get_session();
        const htmlOk = hOk2.fields.fss4_draft_modal.innerHTML;
        const btnsOk = pr1ListHtmlButtons(htmlOk);
        const viewResBtn = btnsOk.find(b => !b.disabled && b.text === '查看结果' && b.onclick.includes('fss4_draft_view_result'));
        const viewPlanBtn = btnsOk.find(b => !b.disabled && b.text === '查看方案' && b.onclick.includes('fss4_draft_view_plan'));
        assert.ok(viewResBtn, 'success userView primary view_result renders 查看结果 button');
        assert.ok(viewPlanBtn, 'success userView view_plan secondary renders 查看方案 button');
        assert.equal(btnsOk.filter(b => !b.disabled && /查单|查询原任务/.test(b.text)).length, 0, 'normal success has 0 manual query buttons');
        const qStatsBefore = sOk.getStats().requests['change.query'];
        const cfStatsBefore = sOk.getStats().requests['change.confirm'];
        const vrOut = await pr3RunOnclick(ctx, viewResBtn);
        assert.ok(vrOut && vrOut.ok === true);
        const vpOut = await pr3RunOnclick(ctx, viewPlanBtn);
        assert.ok(vpOut && vpOut.ok === true);
        assert.equal(sOk.getStats().requests['change.query'], qStatsBefore, 'view_result/view_plan issue 0 extra change.query');
        assert.equal(sOk.getStats().requests['change.confirm'], cfStatsBefore, 'view_result/view_plan issue 0 extra change.confirm');
    }

    {
        const hUnk2 = makePageHarness(2, 'pr3_unknown_reconcile_button');
        const ctxU = hUnk2.ctx;
        hUnk2.bridgeState.fault = 'dns_runtime_lost';
        ctxU.fss4_draft_note_setting('ss_basic_dns_plan', '2');
        await ctxU.fss4_draft_open_apply_preview({op: 'apply'});
        const rU = await ctxU.fss4_draft_confirm_current({pollIntervalMs: 1, maxPolls: 3});
        assert.equal(rU.receipt.state, 'unknown');
        const sU = ctxU.fss4_draft_get_session();
        assert.equal(sU.getPhase(), 'unknown');
        const origRidU = sU.getRequestId();
        let localReconcileCalls = 0;
        const origReconcileFn = sU.reconcile.bind(sU);
        sU.reconcile = (o) => { localReconcileCalls++; return origReconcileFn(o); };
        const btnsU = pr1ListHtmlButtons(hUnk2.fields.fss4_draft_modal.innerHTML);
        const qOrigBtn = btnsU.find(b => !b.disabled && b.text === '查询原任务' && b.onclick.includes('fss4_draft_query_original'));
        const recBtn = btnsU.find(b => !b.disabled && b.text === '人工对账' && b.onclick.includes('fss4_draft_manual_reconcile'));
        assert.ok(qOrigBtn, 'unknown userView keeps 查询原任务 button');
        assert.ok(recBtn, 'unknown userView must expose 人工对账 action button');
        const recFailRes = await pr3RunOnclick(ctxU, recBtn);
        assert.ok(recFailRes && recFailRes.ok === false, 'unresolved reconcile reports non-ok honestly');
        assert.equal(sU.getPhase(), 'unknown', 'unresolved manual reconcile must NOT release unknown lock');
        assert.equal(localReconcileCalls, 0, 's.reconcile local wipe never called on unresolved task');
        assert.equal(sU.getRequestId(), origRidU, 'original requestId preserved');

        ctxU.fss4_draft_ui_store().realDnsTransport = {
            reconcileGuard: () => Promise.resolve({ok: false, code: 'TRANSPORT_UNAVAILABLE', reconciled: false, guardState: 'active'}),
        };
        const rrFail = await ctxU.fss4_draft_manual_reconcile();
        assert.equal(rrFail.ok, false);
        assert.equal(sU.getPhase(), 'unknown');
        assert.equal(localReconcileCalls, 0);

        const recNegatives = [
            ['empty clearedTasks', (ro) => ({ok: true, requestId: ro.requestId, reconciled: true, guardState: 'unchanged', clearedTasks: [], writes: 0})],
            ['missing clearedTasks', (ro) => ({ok: true, requestId: ro.requestId, reconciled: true, guardState: 'unchanged', writes: 0})],
            ['clearedTasks without original', (ro) => ({ok: true, requestId: ro.requestId, reconciled: true, guardState: 'unchanged', clearedTasks: ['U_OTHER_TASK'], writes: 0})],
            ['mismatched requestId', (ro) => ({ok: true, requestId: 'U_WRONG_REC_REQUEST', reconciled: true, guardState: 'unchanged', clearedTasks: [origRidU], writes: 0})],
        ];
        for (const [label, makeRr] of recNegatives) {
            let seenRecArg = null;
            ctxU.fss4_draft_ui_store().realDnsTransport = {
                reconcileGuard: (ro) => { seenRecArg = ro.requestId; return Promise.resolve(makeRr(ro)); },
            };
            const rNeg = await ctxU.fss4_draft_manual_reconcile();
            assert.ok(rNeg && rNeg.ok === false, `change.reconcile ${label} must fail`);
            assert.ok(seenRecArg && seenRecArg.indexOf('REC_') === 0 && seenRecArg !== origRidU,
                `${label} reconcile must use fresh REC request id, got ${seenRecArg}`);
            assert.equal(sU.getPhase(), 'unknown', `${label} must preserve unknown lock`);
            assert.equal(localReconcileCalls, 0, `${label} must NOT call s.reconcile local unlock`);
            assert.equal(sU.getRequestId(), origRidU, `${label} must preserve original requestId`);
            assert.equal(sU.getDraftCount(), 1, `${label} must preserve draft`);
        }

        let posRecRequestId = null;
        ctxU.fss4_draft_ui_store().realDnsTransport = {
            reconcileGuard: (ro) => {
                posRecRequestId = ro.requestId;
                return Promise.resolve({ok: true, requestId: ro.requestId, reconciled: true, guardState: 'unchanged', clearedTasks: [origRidU], writes: 0});
            },
        };
        const rrOk = await ctxU.fss4_draft_manual_reconcile();
        assert.ok(posRecRequestId && posRecRequestId.indexOf('REC_') === 0 && posRecRequestId !== origRidU, 'positive reconcile uses fresh REC id');
        assert.equal(rrOk.ok, true, 'complete change.reconcile success resolves reconcile');
        assert.equal(localReconcileCalls, 1, 'local session lock unlocked only after complete server reconcile success');
        assert.notEqual(sU.getPhase(), 'unknown');
    }

    console.log('fss4_page_drafts.js: all assertions passed' + (USE_BB ? ' (busybox bridge)' : '') + (USE_APPLETS ? ' (applets)' : ''));
}

// Issue #310 PR1 page-level ASP contract block. Existing runAll() above is untouched.
// Env switches: FSS4_UX_FLOW_PR1_ONLY=1 runs only PR1 cases; FSS4_UX_FLOW_BASELINE_ONLY=1 runs only pre-existing checks.
function pr1ListHtmlButtons(html) {
    const out = [];
    for (const m of String(html || '').matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)) {
        const attrs = m[1];
        const onclick = (/onclick\s*=\s*"([^"]*)"/.exec(attrs) || /onclick\s*=\s*'([^']*)'/.exec(attrs) || [])[1] || '';
        const cls = (/class\s*=\s*"([^"]*)"/.exec(attrs) || [])[1] || '';
        out.push({
            tag: 'button', attrs, cls, onclick,
            text: m[2].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim(),
            disabled: /\bdisabled\b/.test(attrs),
        });
    }
    for (const m of String(html || '').matchAll(/<input\b[^>]*>/g)) {
        const tag = m[0];
        if (!/type\s*=\s*["']?button/i.test(tag)) continue;
        const onclick = (/onclick\s*=\s*"([^"]*)"/.exec(tag) || [])[1] || '';
        const cls = (/class\s*=\s*"([^"]*)"/.exec(tag) || [])[1] || '';
        out.push({tag: 'input', attrs: tag, cls, onclick, text: (/value\s*=\s*"([^"]*)"/.exec(tag) || [])[1] || '', disabled: /\bdisabled\b/.test(tag)});
    }
    return out;
}

function pr1DetailsBlocks(html) {
    return String(html || '').match(/<details\b[^>]*>[\s\S]*?<\/details>/g) || [];
}

function pr1MainVisibleText(html) {
    return String(html || '')
        .replace(/<details\b[^>]*>[\s\S]*?<\/details>/g, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

async function pr1RunRealAspNormalFlow(schema, caseName) {
    const h = makePageHarness(schema, caseName);
    const ctx = h.ctx;
    ctx.fss4_draft_boot();
    const s = ctx.fss4_draft_get_session();
    let manualQueryEntries = 0;
    const origManualQueryFn = ctx.fss4_draft_query_original;
    if (typeof origManualQueryFn === 'function') {
        ctx.fss4_draft_query_original = function(...args) { manualQueryEntries += 1; return origManualQueryFn.apply(this, args); };
    }

    const paints = [];
    let lastPaint = null;
    const origPaint = ctx.fss4_draft_paint_modal;
    assert.equal(typeof origPaint, 'function', 'public ASP fss4_draft_paint_modal exists');
    ctx.fss4_draft_paint_modal = function(...args) {
        const r = origPaint.apply(this, args);
        const html = h.fields.fss4_draft_modal.innerHTML;
        if (html && html !== lastPaint) { lastPaint = html; paints.push(html); }
        return r;
    };

    h.fields.ss_basic_dns_plan.value = '2';
    h.dispatchControlChange('ss_basic_dns_plan');
    assert.equal(s.getDraftCount(), 1, 'real control change creates one DNS draft');
    const barHtmlEditing = h.fields.fss4_draft_bar.innerHTML;

    const btn = h.makeRealSaveButton();
    const pv = await btn.click();
    assert.ok(pv && pv.ok === true, 'real 保存&应用 button opens unified preview plan: ' + JSON.stringify(pv && {code: pv.code, message: pv.message}));
    const previewHtml = h.fields.fss4_draft_modal.innerHTML;
    assert.ok(previewHtml, 'preview modal rendered');

    const confirmBtns = pr1ListHtmlButtons(previewHtml).filter(b =>
        !b.disabled && /确认应用预览计划|保存并生效|确认并生效|确认生效/.test(b.text) && b.onclick);
    assert.equal(confirmBtns.length, 1, 'preview card must offer exactly one enabled confirm button');
    const onclickExpr = confirmBtns[0].onclick.replace(/;\s*return false;?\s*$/, '').replace(/;\s*return false;?\s*$/, '');
    const cfResult = await vm.runInContext('(function(){ return (' + onclickExpr + '); })()', ctx);
    assert.ok(cfResult && cfResult.receipt, 'confirm flow returned a receipt: ' + JSON.stringify(cfResult && {code: cfResult.code}));
    assert.equal(cfResult.receipt.state, 'loaded', JSON.stringify(cfResult.receipt));
    assert.equal(cfResult.loadedVerified, true);
    assert.equal(h.executor().runs, 1);
    assertOnlyDnsKvDiff(h);
    h.spiesClean();
    assert.equal(h.stats().pushCount, 0);

    const terminalHtml = h.fields.fss4_draft_modal.innerHTML;
    const terminalBarHtml = h.fields.fss4_draft_bar.innerHTML;
    return {schema, h, s, paints, previewHtml, terminalHtml, barHtmlEditing, terminalBarHtml, confirmBtns,
        previewPlanId: pv.plan.planId, manualQueryEntries};
}

async function runPr1UxFlowContract() {
    const H = require('./fixtures/fss4_ux_flow_pr1_helpers.js');
    const fixture = H.loadFixture();
    const C = fixture.copy, A = fixture.actions;
    const artifacts = {};
    const cases = [];

    for (const schema of [1, 2]) {
        const tag = `s${schema}`;
        cases.push({
            id: `pr1-${tag}-green-normal-flow-protocol-and-safety`,
            fn: async () => {
                artifacts[schema] = await pr1RunRealAspNormalFlow(schema, `pr1_normal_${schema}`);
                const art = artifacts[schema];
                assert.equal(art.manualQueryEntries, 0, 'normal flow required 0 manual query entries');
                assert.equal(art.h.txnCalls.filter(c => c.method === 'change.confirm').length, 1, 'one change.confirm execution');
                const confirmCardPaints = art.paints.filter(html =>
                    pr1ListHtmlButtons(html).some(b => !b.disabled && /确认应用|保存并生效/.test(b.text)));
                assert.ok(confirmCardPaints.length <= 1, `normal classic flow confirmation card count must be <= 1, got ${confirmCardPaints.length}`);
                assert.equal(pr1ListHtmlButtons(art.previewHtml).filter(b => !b.disabled && b.cls.includes('btn-primary')).length, 1,
                    'same scope single primary button on confirmation card');
            },
        });

        cases.push({
            id: `pr1-${tag}-terminal-zero-manual-query-buttons`,
            fn: () => {
                const art = artifacts[schema];
                assert.ok(art, 'normal flow artifact missing (protocol safety case must run first)');
                const buttons = pr1ListHtmlButtons(art.terminalHtml).concat(pr1ListHtmlButtons(art.terminalBarHtml));
                const manualQueryBtns = buttons.filter(b => !b.disabled && /查单|查询原任务/.test(b.text + ' ' + b.onclick));
                assert.equal(manualQueryBtns.length, 0,
                    'normal terminal must expose 0 manual query buttons, found: ' + JSON.stringify(manualQueryBtns.map(b => b.text)));
            },
        });

        cases.push({
            id: `pr1-${tag}-preview-technical-fields-in-collapsed-details`,
            fn: () => {
                const art = artifacts[schema];
                assert.ok(art, 'normal flow artifact missing');
                const planId = art.previewPlanId;
                assert.ok(planId, 'preview planId captured from preview result');
                const mainText = pr1MainVisibleText(art.previewHtml);
                assert.ok(!mainText.includes(planId), `preview main area must not show raw planId ${planId}: ${mainText.slice(0, 300)}`);
                assert.ok(!mainText.includes('保存版') && !mainText.includes('已加载版') && !mainText.includes('requestId') && !mainText.includes('scope:'),
                    'preview main area must not show version-pair/scope protocol labels');
                const details = pr1DetailsBlocks(art.previewHtml);
                assert.ok(details.length > 0 && details.some(d => d.includes(planId)),
                    'technical details <details> block must exist and contain planId for expandable inspection');
                for (const d of details) {
                    const openTag = d.slice(0, d.indexOf('>') + 1);
                    assert.ok(!/\sopen(\s|=|>)/.test(openTag), 'technical details <details> must be collapsed by default');
                }
            },
        });

        cases.push({
            id: `pr1-${tag}-terminal-technical-fields-in-details-only`,
            fn: () => {
                const art = artifacts[schema];
                assert.ok(art, 'normal flow artifact missing');
                const r = art.s.getLastReceipt();
                assert.ok(r && r.requestId, 'terminal receipt present');
                const mainText = pr1MainVisibleText(art.terminalHtml);
                for (const tok of ['保存版', '已加载版', r.requestId, 'guardState', 'rollback', 'nextAction']) {
                    assert.ok(!mainText.includes(tok), `terminal main area must not show '${tok}': ${mainText.slice(0, 300)}`);
                }
                const details = pr1DetailsBlocks(art.terminalHtml);
                assert.ok(details.some(d => d.includes(r.requestId) || d.includes('保存版')),
                    'terminal technical details <details> must retain requestId/version readback');
            },
        });

        cases.push({
            id: `pr1-${tag}-session-userView-terminal-success-and-single-view`,
            fn: () => {
                const art = artifacts[schema];
                assert.ok(art, 'normal flow artifact missing');
                const s = art.s;
                assert.equal(typeof s.getUserStatusView, 'function', 'public session.getUserStatusView() required');
                const uv = s.getUserStatusView();
                H.assertUserView(uv, {
                    state: 'success', message: C.success, primaryAction: A.viewResult,
                    forbidActionIds: fixture.actionIds.manualQuery, loadSavedCount: 0, manualQueryRequired: false, autoQuery: false,
                }, fixture, {receipt: s.getLastReceipt()});
                const barUv = s.getBottomBarModel().userView;
                const cvUv = s.getConfirmViewModel(null).userView;
                assert.ok(barUv && cvUv, 'bottomBar and confirmView must expose .userView');
                for (const key of ['state', 'message', 'primaryAction']) {
                    assert.deepEqual(barUv[key], uv[key], `bottomBar userView mismatch on ${key}`);
                    assert.deepEqual(cvUv[key], uv[key], `confirmView userView mismatch on ${key}`);
                }
            },
        });
    }

    // Editing bottom bar contract via real ASP session before submission (pure session, zero shell calls).
    cases.push({
        id: 'pr1-editing-bottombar-userView-and-save-only-label',
        fn: () => {
            const h = makePageHarness(2, 'pr1_editing_bar', {noChannel: true});
            h.ctx.fss4_draft_boot();
            h.ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2', {page: '#home'});
            const s = h.ctx.fss4_draft_get_session();
            const bar = s.getBottomBarModel();
            assert.ok(!bar.buttons.saveDns.visible || /不应用到运行/.test(bar.buttons.saveDns.label),
                'bottom bar save-only must be secondary/hidden or labelled 不应用到运行');
            assert.equal(typeof s.getUserStatusView, 'function', 'public session.getUserStatusView() required');
            H.assertUserView(s.getUserStatusView(), {
                state: 'editing', message: '1 项待生效，尚未改变流量', primaryAction: A.saveAndApply,
                mustSecondaryActions: [A.discard, A.saveOnlySecondary], riskRequired: false, loadSavedCount: 0,
            }, fixture);
        },
    });

    cases.push({
        id: 'pr311-review-asp-protected-reconcile-and-modal-bar-invariants',
        fn: async () => {
            // 1. Clean/read-only bar must hide raw TRANSPORT_UNAVAILABLE outside <details>, and modal has <= 1 btn-primary.
            const hRo = makePageHarness(2, 'pr311_ro_bar', {noChannel: true});
            hRo.ctx.fss4_draft_boot();
            const barHtml = hRo.ctx.fss4_draft_render_bar_html();
            assert.ok(!pr1MainVisibleText(barHtml).includes('TRANSPORT_UNAVAILABLE'),
                'visible bar text must not expose raw TRANSPORT_UNAVAILABLE');
            assert.ok(pr1DetailsBlocks(barHtml).some(d => d.includes('TRANSPORT_UNAVAILABLE')),
                'bar technical details preserves raw TRANSPORT_UNAVAILABLE');
            const cleanModalHtml = hRo.ctx.fss4_draft_render_modal_html();
            assert.ok(pr1ListHtmlButtons(cleanModalHtml).filter(b => b.cls.includes('btn-primary')).length <= 1,
                'clean modal must have at most 1 btn-primary');

            // 2. Save-only preview card labels confirm button as 确认仅保存 and keeps single btn-primary.
            const h = makePageHarness(2, 'pr311_prot_rec');
            h.ctx.fss4_draft_boot();
            h.ctx.fss4_draft_note_setting('ss_basic_dns_plan', '2', {page: '#dns'});
            await h.ctx.fss4_draft_open_apply_preview({op: 'save'});
            const saveModalHtml = h.ctx.fss4_draft_render_modal_html();
            const savePrim = pr1ListHtmlButtons(saveModalHtml).filter(b => b.cls.includes('btn-primary'));
            assert.equal(savePrim.length, 1, 'save-only preview modal has exactly 1 btn-primary');
            assert.equal(savePrim[0].text, '确认仅保存', 'save-only preview confirm button says 确认仅保存, not 确认并生效');

            // 3. Protected phase manual reconcile calls rt.reconcileGuard, rejects empty clearedTasks, and unlocks on matching clearedTasks.
            const epoch = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'r1', capabilityDigest: 'c1'};
            const caps = {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};
            const digest = 'abcdef0123456789'.repeat(4);
            const protRec = rid => ({
                requestId: rid, state: 'protected', savedRevision: 13, loadedRevision: null,
                bootId: 'B1', wanEpoch: 4, runEpoch: 7,
                components: {dns: 'failed', udp: 'unknown', tcp: 'unknown', query: 'unknown'},
                guardState: 'active', rollback: 'failed', nextAction: 'reconcile',
                failure: {code: 'DNS_VERIFY_FAILED', path: 'query'},
            });
            const D = h.ctx.Fss4Drafts;
            const sProt = D.createDraftSession({
                schema: 2, kv: {ss_basic_dns_plan: '1'}, loadedKv: {ss_basic_dns_plan: '1'}, epoch,
                baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: caps,
                send: raw => {
                    const req = JSON.parse(raw);
                    if (req.method === 'change.preview') {
                        return JSON.stringify({v: 1, method: req.method, kind: 'response', data: {
                            baseRevision: req.data.baseRevision, epoch: req.data.epoch, op: req.data.op, scope: req.data.scope,
                            changes: req.data.changes, planId: 'P' + digest, inputDigest: digest,
                            effects: ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                            untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'], snapshotId: 'R12', expiresAt: null, ttlSec: 300,
                        }});
                    }
                    return JSON.stringify({v: 1, method: req.method, kind: 'response', data: protRec(req.data.requestId)});
                },
            });
            h.ctx.fss4_draft_ui_store().session = sProt;
            sProt.setFieldDraft('ss_basic_dns_plan', '2');
            await h.ctx.fss4_draft_open_apply_preview({op: 'apply'});
            await h.ctx.fss4_draft_confirm_current({pollIntervalMs: 1, maxPolls: 2});
            assert.equal(sProt.getPhase(), 'protected', 'session entered protected phase');
            const origRid = sProt.getRequestId();
            let recCalls = 0;
            h.ctx.fss4_draft_ui_store().realDnsTransport = {
                reconcileGuard: async o => {
                    recCalls += 1;
                    return {ok: true, requestId: o.requestId, reconciled: true, guardState: 'unchanged', clearedTasks: []};
                },
            };
            const rIncomplete = await h.ctx.fss4_draft_manual_reconcile();
            assert.equal(recCalls, 1, 'protected phase must call rt.reconcileGuard instead of short-circuiting');
            assert.equal(rIncomplete.ok, false, 'empty clearedTasks must not unlock protected phase');
            assert.equal(sProt.getPhase(), 'protected');

            h.ctx.fss4_draft_ui_store().realDnsTransport = {
                reconcileGuard: async o => {
                    recCalls += 1;
                    return {ok: true, requestId: o.requestId, reconciled: true, guardState: 'unchanged', clearedTasks: [origRid]};
                },
            };
            const rComplete = await h.ctx.fss4_draft_manual_reconcile();
            assert.equal(recCalls, 2);
            assert.equal(rComplete.ok, true);
            assert.equal(rComplete.reconciled, true);
            assert.notEqual(sProt.getPhase(), 'protected');

            // 4. rolled_back state renders view_diff action in both bar and modal with <= 1 btn-primary.
            const sRb = D.createDraftSession({
                schema: 2, kv: {ss_basic_dns_plan: '1'}, loadedKv: {ss_basic_dns_plan: '1'}, epoch,
                baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: caps,
                send: raw => {
                    const req = JSON.parse(raw);
                    if (req.method === 'change.preview') {
                        return JSON.stringify({v: 1, method: req.method, kind: 'response', data: {
                            baseRevision: req.data.baseRevision, epoch: req.data.epoch, op: req.data.op, scope: req.data.scope,
                            changes: req.data.changes, planId: 'P' + digest, inputDigest: digest,
                            effects: ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                            untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'], snapshotId: 'R12', expiresAt: null, ttlSec: 300,
                        }});
                    }
                    return JSON.stringify({v: 1, method: req.method, kind: 'response', data: {
                        requestId: req.data.requestId, state: 'failed', savedRevision: 12, loadedRevision: 12,
                        bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: {dns: 'restored'},
                        guardState: 'unchanged', rollback: 'restored', nextAction: 'none', failure: {code: 'DNS_QUERY_FAILED', path: 'query'},
                    }});
                },
            });
            h.ctx.fss4_draft_ui_store().session = sRb;
            sRb.setFieldDraft('ss_basic_dns_plan', '2');
            await h.ctx.fss4_draft_open_apply_preview({op: 'apply'});
            await h.ctx.fss4_draft_confirm_current({pollIntervalMs: 1, maxPolls: 2});
            assert.equal(sRb.getUserStatusView().state, 'rolled_back');
            assert.ok(pr1ListHtmlButtons(h.ctx.fss4_draft_render_bar_html()).some(b => b.text === '查看差异'), 'bar renders view_diff for rolled_back');
            const rbModalBtns = pr1ListHtmlButtons(h.ctx.fss4_draft_render_modal_html());
            assert.ok(rbModalBtns.some(b => b.text === '查看差异'), 'modal renders view_diff for rolled_back');
            assert.ok(rbModalBtns.filter(b => b.cls.includes('btn-primary')).length <= 1, 'rolled_back modal has at most 1 btn-primary');

            // 5. fss4_draft_reset_session cancels an in-flight confirm/poll so stale results never repaint the new session.
            let pollCount = 0;
            const sPoll = D.createDraftSession({
                schema: 2, kv: {ss_basic_dns_plan: '1'}, loadedKv: {ss_basic_dns_plan: '1'}, epoch,
                baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: caps,
                send: raw => {
                    const req = JSON.parse(raw);
                    if (req.method === 'change.preview') {
                        return JSON.stringify({v: 1, method: req.method, kind: 'response', data: {
                            baseRevision: req.data.baseRevision, epoch: req.data.epoch, op: req.data.op, scope: req.data.scope,
                            changes: req.data.changes, planId: 'P' + digest, inputDigest: digest,
                            effects: ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                            untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'], snapshotId: 'R12', expiresAt: null, ttlSec: 300,
                        }});
                    }
                    if (req.method === 'change.query') pollCount += 1;
                    return JSON.stringify({v: 1, method: req.method, kind: 'response', data: {
                        requestId: req.data.requestId, state: 'accepted', savedRevision: 12, loadedRevision: 12,
                        bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: {dns: 'pending'},
                        guardState: 'unchanged', rollback: 'not_required', nextAction: 'query', failure: null,
                    }});
                },
            });
            h.ctx.fss4_draft_ui_store().session = sPoll;
            sPoll.setFieldDraft('ss_basic_dns_plan', '2');
            await h.ctx.fss4_draft_open_apply_preview({op: 'apply'});
            const inflight = h.ctx.fss4_draft_confirm_current({pollIntervalMs: 50, maxPolls: 20, maxDurationMs: 5000});
            await new Promise(r => setTimeout(r, 10));
            h.ctx.fss4_draft_reset_session();
            h.fields.fss4_draft_modal.style.display = 'none';
            const cancelled = await inflight;
            assert.equal(cancelled.pollCancelled, true, 'reset_session cancels in-flight poll immediately');
            assert.equal(h.fields.fss4_draft_modal.style.display, 'none', 'cancelled stale poll must not reopen modal after reset_session');
            assert.ok(pollCount <= 2, 'cancelled poll stopped early without burning maxPolls');
        },
    });

    return require('./fixtures/fss4_ux_flow_pr1_helpers.js').runNamedSuite('fss4_page_drafts.js', cases, c => c.fn());
}

const PR1_ONLY = process.env.FSS4_UX_FLOW_PR1_ONLY === '1';
const BASELINE_ONLY = process.env.FSS4_UX_FLOW_BASELINE_ONLY === '1';

(async () => {
    if (!PR1_ONLY) {
        await runAll();
        console.log('BASELINE_OK tests/fss4_page_drafts.js all pre-existing assertions passed');
    }
    if (!BASELINE_ONLY) {
        const summary = await runPr1UxFlowContract();
        const totals = require('./fixtures/fss4_ux_flow_pr1_helpers.js').summarizeSuites([summary]);
        if (totals.red > 0) process.exitCode = 1;
    }
})().catch(e => {
    console.error('UNEXPECTED_SUITE_FAILURE', e && e.stack ? e.stack : e);
    process.exitCode = 1;
});

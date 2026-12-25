// Page-level tests for Module_shadowsocks.asp reference precheck gate (#89).
// Extracts real legacy entry functions from ASP, loads real fss4-reference.js into a browser-like VM,
// and bridges gate prechecks to the real ss_fss4_ref_lifecycle.sh. Asserts legacy write paths never run.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const page = fs.readFileSync(path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp'), 'utf8');
const refJsCode = fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-reference.js'), 'utf8');
const RLC_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_ref_lifecycle.sh');
const buildSh = fs.readFileSync(path.join(ROOT, 'build.sh'), 'utf8');
const workflow = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'build-release.yml'), 'utf8');

function extractFns(source, pred) {
    const out = [];
    for (const m of source.matchAll(/^function (\w+)\([^\n]*\)\s*\{[^]*?^\}/gm)) {
        if (pred(m[1])) out.push(m[0]);
    }
    return out.join('\n');
}

const legacyNames = ['remove_conf_table', 'get_online_nodes', 'sync_subscription_profiles', 'restore_ss_conf', 'delete_subscription_profile', 'remove_SS_node'];
const gateCode = extractFns(page, n => n.startsWith('fss4_ref_gate_'));
const legacyCode = extractFns(page, n => legacyNames.includes(n));
assert.ok(gateCode.length > 0, 'gate helper functions extracted from ASP');
for (const n of legacyNames) assert.ok(legacyCode.includes('function ' + n + '('), n + ' extracted');

// 1. Static wiring & guard-before-write checks
assert.equal(page.charCodeAt(0), 0xfeff, 'ASP UTF-8 BOM preserved');
const scriptTag = '<script language="JavaScript" type="text/javascript" src="/res/fss4-reference.js"></script>';
assert.ok(page.includes(scriptTag), 'ASP loads /res/fss4-reference.js');
assert.ok(page.indexOf(scriptTag) < page.indexOf('function save()'), 'fss4-reference.js loads before main page script');
assert.ok(page.includes('id="fss4_ref_gate_modal"'), 'gate modal container present in ASP body');
assert.ok(!page.includes('onclick="fss4_ref_gate_select_action('), 'no unsafe inline JS string interpolation in ref gate actions');
for (const tag of ['/res/fss4-refs.js', '/res/fss4-routes.js', '/res/fss4-reference.js']) {
    assert.ok(page.includes(`src="${tag}"`), 'ASP loads ' + tag);
}
for (const f of ['ss_fss4_acl.sh', 'ss_fss4_routes.sh', 'ss_fss4_ref_lifecycle.sh', 'fss4-refs.js', 'fss4-routes.js', 'fss4-reference.js']) {
    assert.ok(buildSh.includes(f), 'build.sh keeps #89 dependency ' + f);
}
assert.ok(workflow.includes('dash -n fancyss/scripts/ss_fss4_ref_lifecycle.sh'), 'CI checks dash -n on precheck script');
for (const t of ['tests/test_fss4_ref_lifecycle.py', 'tests/fss4_reference.js', 'tests/fss4_page_reference.js', 'tests/test_fss4_ref_incremental.py']) {
    assert.ok(workflow.includes(t), 'CI registers ' + t);
}

function assertGuardBefore(fnName, legacyMarker) {
    const m = new RegExp('^function ' + fnName + '\\([^\\n]*\\)\\s*\\{[^]*?^\\}', 'm').exec(page);
    assert.ok(m, fnName + ' found');
    const gi = m[0].indexOf('fss4_ref_gate_guard_legacy(');
    const li = m[0].indexOf(legacyMarker);
    assert.ok(gi !== -1 && li !== -1 && gi < li, fnName + ' must gate before legacy write marker ' + legacyMarker);
}
assertGuardBefore('remove_conf_table', 'enqueue_schema2_node_delete');
assertGuardBefore('get_online_nodes', 'save_online_nodes(action)');
assertGuardBefore('sync_subscription_profiles', 'push_subscription_data(');
assertGuardBefore('restore_ss_conf', 'push_data_ws("ss_conf.sh"');
assertGuardBefore('delete_subscription_profile', 'call_subscription_profile_api("delete"');
assertGuardBefore('remove_SS_node', 'push_data("ss_conf.sh", "3"');

// 2. Shell bridge setup with failing DBus/service/tool spies
function toPosix(p) { return String(p).replace(/\\/g, '/'); }
function findCmd(name) { const r = spawnSync('sh', ['-c', `command -v ${name}`], {encoding: 'utf8'}); return r.status === 0 ? r.stdout.trim() : ''; }
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-page-ref-'));
process.on('exit', () => { try { fs.rmSync(tmpRoot, {recursive: true, force: true}); } catch (e) {} });
const BB_ENV = process.env.FSS_TEST_BUSYBOX || '';
const BB = (BB_ENV && fs.existsSync(BB_ENV)) ? BB_ENV : findCmd('busybox');
const APP = process.env.FSS4_BUSYBOX_APPLETS === '1';
const JQ = process.env.FSS4_TEST_JQ || findCmd('jq');
const SHA = findCmd('sha256sum');

const appletDir = path.join(tmpRoot, 'applets');
if (APP && BB) {
    fs.mkdirSync(appletDir, {recursive: true});
    for (const n of ['sha256sum', 'tr', 'cat', 'awk', 'mktemp', 'rm', 'chmod', 'mkdir', 'mv']) fs.symlinkSync(BB, path.join(appletDir, n));
}
const trapBin = path.join(tmpRoot, 'trapbin');
fs.mkdirSync(trapBin, {recursive: true});
const shellSpyLog = path.join(tmpRoot, 'shell_spy.log');
fs.writeFileSync(shellSpyLog, '');
for (const s of ['dbus', 'service', 'crontab', 'cru', 'node-tool', 'sub-tool', 'dummy_script.sh']) {
    fs.writeFileSync(path.join(trapBin, s), `#!/bin/sh\nprintf '%s %s\\n' "${s}" "$*" >> "${toPosix(shellSpyLog)}"\nexit 99\n`, {mode: 0o755});
}

function shellBridge(data, meta) {
    bridgeCalls.push({data: JSON.parse(JSON.stringify(data)), meta: Object.assign({}, meta)});
    const basePath = process.env.PATH || '/usr/bin:/bin';
    const env = Object.assign({}, process.env, {
        PATH: (APP ? toPosix(appletDir) + ':' : '') + toPosix(trapBin) + ':' + basePath,
        FSS4_JQ_BIN: toPosix(JQ),
        LC_ALL: 'C',
    });
    if (!APP) env.FSS4_SHA256SUM_BIN = toPosix(SHA);
    else env.FSS4_SHA256SUM_BIN = toPosix(path.join(appletDir, 'sha256sum'));
    delete env.FSS4_ROUTES_TABLE_DIR;
    delete env.FSS4_TEST_MODE;
    const cmd = APP || BB ? [BB, 'ash'] : ['sh'];
    const proc = spawnSync(cmd[0], cmd.slice(1).concat([toPosix(RLC_SH), 'reference.precheck']), {
        input: Buffer.from(JSON.stringify({v: 1, method: 'reference.precheck', kind: 'request', data}), 'utf8'),
        env, timeout: 120000, maxBuffer: 64 * 1024 * 1024,
    });
    assert.equal(proc.status, 0, String(proc.stderr));
    assert.equal(proc.stderr.length, 0, String(proc.stderr).slice(0, 300));
    return JSON.parse(proc.stdout.toString('utf8'));
}
let bridgeCalls = [];
let transportCalls = [];

function canonKvSha(kv) {
    const keys = Object.keys(kv || {}).filter(k => kv[k] !== null && kv[k] !== undefined).sort();
    const s = '{' + keys.map(k => JSON.stringify(k) + ':' + JSON.stringify(String(kv[k]))).join(',') + '}';
    return crypto.createHash('sha256').update(Buffer.from(s + '\n', 'utf8')).digest('hex');
}
function explicitLoadedEvidence(loadedKv, loadedRev) {
    const lr = loadedRev === undefined ? 12 : loadedRev;
    return {loadedRevision: lr, runEpoch: 1, bootId: 'B1', wanEpoch: 1, kvDigest: canonKvSha(loadedKv), verified: true};
}
function explicitMetadata(fx, savedRev, kvOverride) {
    const uidMap = {};
    for (const n of fx.nodes) {
        const src = n._source === 'subscribe' ? (n._profile_id || 'sub') : 'local';
        uidMap[String(n._id)] = src + ':' + n._identity;
    }
    return {
        schema: 1,
        revision: savedRev === undefined ? 12 : savedRev,
        storageDigest: canonKvSha(kvOverride || fx.merged),
        uidMap,
    };
}

function runShellMethod(method, data) {
    const basePath = process.env.PATH || '/usr/bin:/bin';
    const env = Object.assign({}, process.env, {
        PATH: (APP ? toPosix(appletDir) + ':' : '') + toPosix(trapBin) + ':' + basePath,
        FSS4_JQ_BIN: toPosix(JQ),
        LC_ALL: 'C',
    });
    env.FSS4_SHA256SUM_BIN = toPosix(APP ? path.join(appletDir, 'sha256sum') : SHA);
    delete env.FSS4_ROUTES_TABLE_DIR;
    delete env.FSS4_TEST_MODE;
    const cmd = APP || BB ? [BB, 'ash'] : ['sh'];
    const proc = spawnSync(cmd[0], cmd.slice(1).concat([toPosix(RLC_SH), method]), {
        input: Buffer.from(JSON.stringify({v: 1, method: method, kind: 'request', data}), 'utf8'),
        env, timeout: 120000, maxBuffer: 64 * 1024 * 1024,
    });
    assert.equal(proc.status, 0, String(proc.stderr));
    assert.equal(proc.stderr.length, 0, String(proc.stderr).slice(0, 300));
    return proc.stdout.toString('utf8');
}

function transportBridge(wireJson, meta) {
    const req = JSON.parse(String(wireJson));
    transportCalls.push({method: req.method, data: req.data});
    return runShellMethod(req.method, req.data);
}


function b64(obj) { return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64'); }

function makeFixture(schema) {
    const nodes = [
        {_id: '101', _identity: 'tokyo02', _profile_id: 'home', _source: 'subscribe', type: '4', name: '东京 02', server: 'jp.invalid', port: '443'},
        {_id: '102', _identity: 'taipei05', _profile_id: 'home', _source: 'subscribe', type: '4', name: '台北 05', server: 'tw.invalid', port: '443'},
        {_id: '201', _identity: 'sg01', _profile_id: 'relay', _source: 'subscribe', type: '4', name: '新加坡前置', server: 'sg.invalid', port: '443'},
        {_id: '202', _identity: 'la06', _profile_id: 'home', _source: 'subscribe', type: '4', name: '洛杉矶IPv6', server: 'la.invalid', port: '443'},
        {_id: '203', _identity: 'hk03', _profile_id: 'home', _source: 'subscribe', type: '4', name: '香港', server: 'hk.invalid', port: '443'},
        {_id: '301', _identity: 'manual301', _source: 'manual', _source_scope: 'local', type: '4', name: '手工节点', server: 'man.invalid', port: '443'},
    ];
    const rules = [{id: 'netflix', enabled: 1, target_node_id: '101', target_node_identity: 'tokyo02',
        dialer_node_id: '201', dialer_node_identity: 'sg01',
        ipv6_mode: 'node', ipv6_node_id: '202', ipv6_node_identity: 'la06', domains: ['netflix.invalid']}];
    const db_ss = {
        fss_data_schema: String(schema), ss_basic_mode: '7', ss_basic_enable: '1',
        ss_basic_shunt_default_node: '203', ss_basic_shunt_default_node_identity: 'hk03',
        ss_basic_shunt_default_dialer_node: '', ss_basic_shunt_rules: b64(rules),
        ssconf_basic_node: '203', fss_node_current: '203', fss_node_current_identity: 'hk03',
    };
    const db_fss = {};
    if (schema === 2) {
        db_fss.fss_data_schema = '2';
        db_fss.fss_node_order = nodes.map(n => n._id).join(',');
        for (const n of nodes) db_fss['fss_node_' + n._id] = b64(n);
    } else {
        for (const n of nodes) {
            for (const [k, v] of Object.entries(n)) {
                if (k === '_id') continue;
                db_ss[`ssconf_basic_${k}_${n._id}`] = String(v);
            }
        }
    }
    const merged = Object.assign({}, db_ss, db_fss);
    const subLocIds = nodes.filter(n => n._source === 'subscribe').map(n => n._id);
    return {db_ss, db_fss, merged, nodes, rules, subLocIds, manualLocId: '301'};
}

function makePage(schema, opts) {
    opts = opts || {};
    bridgeCalls = [];
    const fx = makeFixture(schema);
    const db_ss = JSON.parse(JSON.stringify(fx.db_ss)), db_fss = JSON.parse(JSON.stringify(fx.db_fss));
    const fields = {};
    const fieldIds = ['ssconf_basic_node', 'ss_basic_shunt_default_node', 'ss_basic_proxy_ipv6_node', 'ss_basic_block_webrtc_node'];
    for (const id of fieldIds) fields[id] = {value: id === 'ssconf_basic_node' ? '203' : '203', type: 'select-one', getAttribute: () => null};
    fields.ss_basic_shunt_default_node.value = '203';
    const modalEl = {innerHTML: '', style: {display: 'none'}};
    fields.fss4_ref_gate_modal = modalEl;

    const writes = {ajaxPost: 0, pushData: 0, pushWs: 0, pushSub: 0, enqueueSchema2: 0, layerConfirm: 0, profileApi: 0, saveOnline: 0};
    const $ = function(arg) {
        if (arg && typeof arg === 'object') {
            return {attr: k => (k === 'id' ? (arg.id || 'td_node_101') : ''), length: 1};
        }
        return {attr: () => '', length: 0};
    };
    $.ajax = () => { writes.ajaxPost++; throw new Error('unexpected $.ajax write during gated preview'); };

    const trackedControlIds = ['ssconf_basic_node', 'ss_basic_shunt_default_node', 'ss_basic_proxy_ipv6_node', 'ss_basic_block_webrtc_node'];
    const sandbox = {
        console, Buffer, Fss4Reference: null,
        db_ss, db_fss, ss_nodes: ['101', '102', '201', '202', '203', '301'],
        subscribeProfileMap: {},
        $, E: id => fields[id] || null, document: {getElementById: id => fields[id] || null},
        alert: () => {}, pattern: /\s/g,
        is_ws_available: () => opts.ws !== false,
        subscription_profile_can_sync: () => true,
        layer: {confirm: () => { writes.layerConfirm++; return 1; }, msg: () => {}, close: () => {}},
        push_data: () => { writes.pushData++; },
        push_data_ws: () => { writes.pushWs++; },
        push_subscription_data: () => { writes.pushSub++; },
        enqueue_schema2_node_delete: () => { writes.enqueueSchema2++; },
        call_subscription_profile_api: () => { writes.profileApi++; },
        save_online_nodes: () => { writes.saveOnline++; },
        compfilter: () => ({}),
        get_saved_current_node_id: () => '203',
        get_node_storage_schema: () => schema,
        get_node_view_prefers_cards: () => true,
        refresh_table: () => {}, refresh_dbss: () => {}, reorder_trs: () => {}, refresh_options: () => {},
        fss4_draft_read_all_tracked_controls: () => {
            const out = {};
            for (const id of trackedControlIds) out[id] = String(fields[id].value);
            return out;
        },
        fss4_draft_set_control_value: (id, val) => { if (fields[id]) fields[id].value = String(val); },
    };
    const ctx = vm.createContext(sandbox);
    vm.runInContext(refJsCode, ctx, {filename: 'fss4-reference.js'});
    assert.ok(ctx.Fss4Reference && ctx.Fss4Reference.createReferenceGate, 'Fss4Reference loaded into page VM');
    vm.runInContext(gateCode + '\n' + legacyCode, ctx, {filename: 'Module_shadowsocks.asp#ref-gate'});
    if (opts.bridgeMode === 'transport') {
        ctx.FSS4_REFERENCE_TRANSPORT = transportBridge;
        delete ctx.FSS4_REFERENCE_PRECHECK;
        delete ctx.FSS4_REFERENCE_VIEWS_PACK;
    } else if (opts.bridgeMode === 'none') {
        if (opts.optIn !== false) ctx.FSS4_REFERENCE_GATE_ENABLED = true;
        delete ctx.FSS4_REFERENCE_PRECHECK;
        delete ctx.FSS4_REFERENCE_TRANSPORT;
        delete ctx.FSS4_REFERENCE_VIEWS_PACK;
    } else {
        ctx.FSS4_REFERENCE_PRECHECK = shellBridge;
    }
    transportCalls = [];
    if (opts.runtimeContext !== undefined) {
        const rc = Object.assign({}, opts.runtimeContext);
        if (rc.loadedKv && rc.loadedRevision === undefined) rc.loadedRevision = 12;
        if (rc.loadedKv && rc.savedRevision === undefined) rc.savedRevision = rc.loadedRevision;
        if (rc.loadedKv && rc.loadedEvidence === undefined) rc.loadedEvidence = explicitLoadedEvidence(rc.loadedKv, rc.loadedRevision);
        if (rc.metadata === undefined && opts.omitMetadata !== true) {
            rc.metadata = explicitMetadata(fx, rc.savedRevision !== undefined ? rc.savedRevision : 12);
            rc.metadataPresent = true;
        }
        ctx.FSS4_REFERENCE_RUNTIME_CONTEXT = rc;
    } else if (opts.omitMetadata !== true) {
        ctx.FSS4_REFERENCE_RUNTIME_CONTEXT = {metadata: explicitMetadata(fx, 1), metadataPresent: true};
    }
    if (opts.draftSession) {
        ctx.fss4_draft_ui_store = () => ({session: opts.draftSession});
    }
    return {ctx, fields, modalEl, writes, fx, db_ss, db_fss};
}

function assertZeroWrites(h, label) {
    const w = h.writes;
    assert.deepEqual(w, {ajaxPost: 0, pushData: 0, pushWs: 0, pushSub: 0, enqueueSchema2: 0, layerConfirm: 0, profileApi: 0, saveOnline: 0},
        label + ' legacy write spies must all be zero');
    assert.deepEqual(h.db_ss, h.fx.db_ss, label + ': db_ss mutated');
    assert.deepEqual(h.db_fss, h.fx.db_fss, label + ': db_fss mutated');
    for (const c of bridgeCalls) {
        assert.equal(c.meta.readOnly, true, 'page gate compute called with readOnly meta');
        assert.equal(c.meta.prewrite, false, 'page gate compute called with prewrite=false');
    }
}

// 3. remove_conf_table loaded unknown blocks and cancel restores exact entry draft (schema 1 & 2)
for (const schema of [1, 2]) {
    const h = makePage(schema);
    const btn = {id: 'td_node_101'};
    const ret = h.ctx.remove_conf_table(btn);
    assert.equal(ret, false, 'remove_conf_table gated returns false');
    const store = h.ctx.fss4_ref_gate_store();
    assert.equal(store.modalVisible, true);
    assert.ok(store.lastHtml.includes('已保存 saved') && store.lastHtml.includes('已加载 loaded') && store.lastHtml.includes('草稿 draft'), 'modal lists three views');
    assert.ok(store.lastHtml.includes('fss4_ref_gate_by_source'), 'modal renders per-source summary');
    assert.ok(store.lastHtml.includes('fss4-ref-cand-select') && store.lastHtml.includes('data-fss4-ref-action="replace"'), 'modal renders per-row dropdown & XSS-safe delegated buttons');
    assert.ok(store.lastHtml.includes('主动删除') && store.lastHtml.includes('远端消失') && store.lastHtml.includes('身份冲突'), 'modal lists causes');
    assert.ok(store.lastHtml.includes('已加载状态未知'), 'default without loaded evidence reports loaded unknown');
    assert.ok(store.lastHtml.includes('disabled="disabled"'), 'confirm button disabled when blocked');
    const lastR = store.gate.getState().lastResult;
    assert.equal(lastR.gate.loadedUnknown, true);
    assert.ok(lastR.details.some(d => d.view === 'saved' || d.view === 'unknown' || d.status === 'unknown'));
    const dec = h.ctx.fss4_ref_gate_confirm();
    assert.equal(dec.ok, false);
    assert.equal(dec.code, 'LOADED_UNKNOWN');
    // Mutate draft & tracked control inside gate then cancel -> exact restoration
    const entrySnap = store.gate.getState().entrySnapshot;
    h.fields.ss_basic_shunt_default_node.value = '102';
    store.gate.setDraftRefs([{owner: 'netflix', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'home:taipei05', locator: 102, front: 'inherit', frontUid: null}]);
    h.ctx.fss4_ref_gate_select_action('netflix', 'service', '4', 'pause');
    const cancelRes = h.ctx.fss4_ref_gate_cancel();
    assert.equal(cancelRes.phase, 'cancelled');
    assert.equal(cancelRes.businessWrites, 0);
    assert.equal(cancelRes.cacheRefreshed, false);
    assert.equal(cancelRes.persisted, false);
    assert.deepEqual(JSON.parse(JSON.stringify(h.ctx.fss4_ref_gate_read_draft())), JSON.parse(JSON.stringify(entrySnap)), 'cancel restores exact entry draft & controls');
    assert.equal(store.modalVisible, false);
    assert.equal(h.modalEl.style.display, 'none');
    assertZeroWrites(h, 'loaded unknown flow schema ' + schema);
}
console.log('ok - remove_conf_table loaded unknown blocks + exact cancel restore (schema 1/2)');

// 4. Tokyo02 -> Taipei05 page repair flow preserves SG front, LA IPv6, HK fallback; cancel also clean
for (const schema of [1, 2]) {
    const baseFx = makeFixture(schema);
    const loadedReady = Object.assign({}, baseFx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, baseFx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
    const h = makePage(schema, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    h.ctx.remove_conf_table({id: 'td_node_101'});
    const store = h.ctx.fss4_ref_gate_store();
    let d = store.lastDecision;
    assert.equal(d.phase, 'blocked', 'initial Tokyo removal without repair is blocked');
    assert.ok(d.repairLocations.some(l => l.refPath === 'refs.netflix.service.4'), 'repair location for netflix IPv4 provided');

    const locRet = h.ctx.fss4_ref_gate_repair_location('refs.netflix.service.4');
    assert.ok(locRet.count >= 1, 'repair location lookup finds row');
    assert.ok(store.lastHtml.includes('background:#dbeafe'), 'repair location highlights target row');

    // Unsafe retain keeps blocked
    d = h.ctx.fss4_ref_gate_select_action('netflix', 'service', '4', 'retain');
    assert.equal(d.confirmAllowed, false);

    // Replace Tokyo02 with Taipei05 -> ready_preview; background stays non-authorized because draft not committed
    d = h.ctx.fss4_ref_gate_select_action('netflix', 'service', '4', 'replace', 'home:taipei05');
    assert.equal(d.phase, 'ready_preview', 'replace repair reaches ready_preview: ' + JSON.stringify(d.reasons));
    assert.equal(d.confirmAllowed, true);
    assert.equal(d.backgroundAllowed, false, 'background not authorized by uncommitted draft repair');
    const rDraft = store.gate.getState().lastResult;
    assert.equal(rDraft.businessWrites, 0);
    assert.equal(rDraft.persisted, false);

    const conf = h.ctx.fss4_ref_gate_confirm();
    assert.equal(conf.ok, true);
    assert.equal(conf.executed, false);
    assert.equal(conf.persisted, false);
    assert.equal(conf.realWriteOpen, false);
    assert.equal(conf.businessWrites, 0);
    assert.ok(store.lastHtml.includes(conf.planId), 'modal displays pending planId');
    const pdRefs = conf.pendingDiff.refBindings;
    assert.equal(pdRefs.length, 1, JSON.stringify(pdRefs));
    assert.equal(pdRefs[0].uid, 'home:taipei05');
    assert.deepEqual(Array.from(pdRefs[0].path), ['relay:sg01', 'home:taipei05'], 'SG front preserved before Taipei05 landing');
    assert.ok(!pdRefs.some(b => [201, 202, 203].includes(b.locator)), 'SG, LA IPv6, HK fallback untouched');
    assertZeroWrites(h, 'Tokyo->Taipei replace schema ' + schema);
}
console.log('ok - Tokyo02 -> Taipei05 page gate preserves SG/LA/HK, draft never authorizes background (schema 1/2)');

// 5. Batch all vs batch subscription keep manual nodes separate; action 3 subscription sync gated
{
    const fx = makeFixture(2);
    const loadedReady = Object.assign({}, fx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, fx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
    const h0 = makePage(2, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    assert.equal(h0.ctx.get_online_nodes(0), false);
    let st0 = h0.ctx.fss4_ref_gate_store();
    assert.ok(st0.lastHtml.includes('删除全部节点影响预览'));
    assert.equal(st0.lastHtml.includes('layer.confirm'), false);
    const rem0 = st0.gate.getState().lastResult.nodeChanges.removed.map(n => n.locator);
    assert.ok(rem0.includes(301), 'batchAll includes manual node in full impact preview');
    h0.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h0, 'get_online_nodes(0)');

    const h1 = makePage(2, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    assert.equal(h1.ctx.get_online_nodes(1), false);
    const st1 = h1.ctx.fss4_ref_gate_store();
    assert.ok(st1.lastHtml.includes('删除订阅节点影响预览'));
    const rem1 = st1.gate.getState().lastResult.nodeChanges.removed.map(n => n.locator);
    assert.ok(rem1.length >= 1 && !rem1.includes(301), 'batchSub excludes manual node: ' + JSON.stringify(rem1));
    assert.ok(rem1.every(l => l !== 301));
    assert.equal(h1.db_ss.ss_basic_action, undefined, 'legacy action=13 never set');
    h1.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h1, 'get_online_nodes(1)');

    const h3 = makePage(2, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    assert.equal(h3.ctx.get_online_nodes(3), false);
    assert.ok(h3.ctx.fss4_ref_gate_store().lastHtml.includes('订阅同步影响预览'));
    h3.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h3, 'get_online_nodes(3)');
}
console.log('ok - batch all / subscription-only / save-and-subscribe entries gated, manual nodes kept in batchSub');

// 6. Subscription sync failure / empty keep old group, zero-change no_change, zero writes on page
{
    for (const [rr, expectState, msgPart] of [
        [{status: 'failed', profile: 'home'}, 'blocked', '订阅同步失败，已保留旧节点组'],
        [{status: 'empty', profile: 'home'}, 'blocked', '订阅返回空结果'],
        [{status: 'unchanged', profile: 'home'}, 'no_change', '订阅内容无变化'],
    ]) {
        const fx = makeFixture(2);
        const loadedReady = Object.assign({}, fx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, fx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
        const h = makePage(2, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12, refreshResult: rr}});
        assert.equal(h.ctx.sync_subscription_profiles('home'), false);
        const store = h.ctx.fss4_ref_gate_store();
        const r = store.gate.getState().lastResult;
        assert.equal(r.gate.state, expectState, rr.status + ' expected state ' + expectState);
        assert.equal(r.summary.removed, 0, rr.status + ' must not interpret as full deletion');
        assert.ok(store.lastHtml.includes(msgPart), 'modal shows keep-old/no-change explanation');
        const c = h.ctx.fss4_ref_gate_confirm();
        assert.equal(c.ok, false);
        h.ctx.fss4_ref_gate_cancel();
        assertZeroWrites(h, 'sync ' + rr.status);
    }
}
console.log('ok - sync failure/empty keep old group & zero-change zero writes on page');

// 7. Restore entry gated for both WS and HTTP; recovery missing blocks and never clears
for (const ws of [true, false]) {
    const fx = makeFixture(1);
    const loadedReady = Object.assign({}, fx.merged);
    const h = makePage(1, {ws, runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    assert.equal(h.ctx.restore_ss_conf(), false);
    const store = h.ctx.fss4_ref_gate_store();
    assert.ok(store.lastHtml.includes('恢复配置影响预览'));
    const r = store.gate.getState().lastResult;
    assert.equal(r.gate.canConfirm, false);
    assert.ok(r.issues.some(i => i.code === 'RESTORE_INPUT_REQUIRED' || i.code.includes('RESTORE')), JSON.stringify(r.issues));
    assert.equal(h.ctx.fss4_ref_gate_confirm().ok, false);
    h.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h, 'restore ws=' + ws);
}
console.log('ok - restore_ss_conf gated for WS and HTTP, missing recovery blocks with zero writes');

// 8. Profile delete default unbind vs purge switch in preview, legacy layer.confirm & API never called
{
    const fx = makeFixture(2);
    const loadedReady = Object.assign({}, fx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, fx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
    const h = makePage(2, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    assert.equal(h.ctx.delete_subscription_profile('home'), false);
    const store = h.ctx.fss4_ref_gate_store();
    let r = store.gate.getState().lastResult;
    assert.equal(r.refsOp, 'profile.remove');
    assert.equal(r.summary.removed, 0);
    assert.ok(r.summary.unboundLocal > 0, 'profile.remove unbinds home nodes to local instead of deleting');
    assert.ok(store.lastHtml.includes('默认解绑转本地') || store.lastHtml.includes('解绑'));

    h.ctx.fss4_ref_gate_switch_profile_mode('profilePurge');
    r = store.gate.getState().lastResult;
    assert.equal(r.refsOp, 'profile.purge');
    assert.ok(r.summary.removed > 0, 'profile.purge preview shows candidate node removals');
    assert.equal(r.persisted, false);

    h.ctx.fss4_ref_gate_switch_profile_mode('profileRemove');
    assert.equal(store.gate.getState().lastResult.refsOp, 'profile.remove');
    h.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h, 'delete_subscription_profile');
}
console.log('ok - delete_subscription_profile preview separates unbind-to-local from purge, zero legacy API');

// 9. Concurrent draft revision conflict on page gate keeps repair draft and blocks confirmation
{
    const fx = makeFixture(2);
    const loadedReady = Object.assign({}, fx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, fx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
    let curRev = 12;
    const fakeDraftSession = {getVersions: () => ({savedRevision: curRev, loadedRevision: 12, baseRevision: 12})};
    const h = makePage(2, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}, draftSession: fakeDraftSession});
    h.ctx.remove_conf_table({id: 'td_node_101'});
    const store = h.ctx.fss4_ref_gate_store();
    store.gate.setRepair('netflix', 'service', '4', 'replace', 'home:taipei05');
    assert.equal(store.gate.gateDecision().phase, 'ready_preview');
    curRev = 13;
    const dConf = store.gate.recompute({savedRevision: 13});
    assert.equal(dConf.phase, 'conflict');
    assert.equal(dConf.confirmAllowed, false);
    assert.equal(h.ctx.fss4_ref_gate_confirm().code, 'CONFLICT');
    assert.equal(store.gate.getState().repairs.length, 1, 'concurrent conflict keeps chosen repair draft');
    h.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h, 'concurrent conflict');
}
console.log('ok - concurrent revision conflict on page blocks confirm, keeps draft, cancel clean');

// 10. [返修1] page loadedKv present without complete loadedEvidence still loaded_unknown and blocked
for (const evVal of [null, {verified: true, loadedRevision: 12}, {loadedRevision: 12, runEpoch: 1, bootId: 'B1', wanEpoch: 1, kvDigest: '0'.repeat(64), verified: false}]) {
    const fx = makeFixture(2);
    const h = makePage(2, {runtimeContext: {loadedKv: fx.merged, loadedEvidence: evVal, loadedRevision: 12, savedRevision: 12}});
    h.ctx.remove_conf_table({id: 'td_node_101'});
    const store = h.ctx.fss4_ref_gate_store();
    assert.equal(store.gate.getState().lastResult.gate.loadedKnown, false, 'page must not synthesize verified evidence');
    assert.equal(h.ctx.fss4_ref_gate_confirm().code, 'LOADED_UNKNOWN');
    h.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h, 'page incomplete loaded evidence');
}
console.log('ok - item1 page loadedEvidence incomplete/unverified/mismatch blocks with loaded_unknown');

// 11. [返修2] page sync with only profileId treated as missing input, never zero-change
for (const schema of [1, 2]) {
    const fx = makeFixture(schema);
    const loadedReady = Object.assign({}, fx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, fx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
    const h = makePage(schema, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    assert.equal(h.ctx.sync_subscription_profiles('home'), false);
    const store = h.ctx.fss4_ref_gate_store();
    const r = store.gate.getState().lastResult;
    assert.notEqual(r.gate.state, 'no_change');
    assert.equal(r.gate.canConfirm, false);
    assert.ok(r.issues.some(i => i.code === 'REFRESH_INPUT_REQUIRED'), JSON.stringify(r.issues));
    assert.ok(store.lastHtml.includes('缺少订阅结果输入'), store.lastHtml.slice(0, 500));
    assert.ok(!store.lastHtml.includes('订阅内容无变化'), 'must not display zero-change for missing refresh input');
    assert.equal(h.ctx.fss4_ref_gate_confirm().ok, false);
    h.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h, 'page sync only profileId');
}
console.log('ok - item2 page sync only profileId shows REFRESH_INPUT_REQUIRED not zero-change');

// 12. [返修3] page candidateId batchReplace generates non-empty refBindings; loaded still blocks when active on target
{
    const fx = makeFixture(2);
    const loadedReady = Object.assign({}, fx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, fx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
    const h = makePage(2, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    h.ctx.remove_conf_table({id: 'td_node_101'});
    const store = h.ctx.fss4_ref_gate_store();
    const d = h.ctx.fss4_ref_gate_batch_replace('home:taipei05');
    assert.equal(d.phase, 'ready_preview', JSON.stringify(d.reasons));
    const conf = h.ctx.fss4_ref_gate_confirm();
    assert.equal(conf.ok, true);
    assert.ok(conf.pendingDiff.refBindings.length >= 1, 'candidateId batch replace must produce refBindings');
    assert.equal(conf.pendingDiff.refBindings[0].uid, 'home:taipei05');
    assert.deepEqual(Array.from(conf.pendingDiff.refBindings[0].path), ['relay:sg01', 'home:taipei05']);
    assert.equal(conf.persisted, false);
    assertZeroWrites(h, 'page candidateId batch replace');

    const h2 = makePage(2, {runtimeContext: {loadedKv: fx.merged, loadedRevision: 12, savedRevision: 12}});
    h2.ctx.remove_conf_table({id: 'td_node_101'});
    const d2 = h2.ctx.fss4_ref_gate_batch_replace('home:taipei05');
    assert.equal(d2.confirmAllowed, false, 'loaded active refs on deleted node must still block batch replace');
    assert.equal(h2.ctx.fss4_ref_gate_confirm().ok, false);
    h2.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h2, 'page batch replace loaded in-use');
}
console.log('ok - item3 page candidateId real repairs & loaded active ref blocking');

// 13. [返修6] remove_SS_node clear-config gate (schema 1/2, loaded unknown & loaded known), background guard shared, missing channel read-only
for (const schema of [1, 2]) {
    // loaded unknown default
    const h1 = makePage(schema);
    assert.equal(h1.ctx.remove_SS_node(), false);
    let st = h1.ctx.fss4_ref_gate_store();
    assert.ok(st.lastHtml.includes('清空配置影响预览'));
    assert.ok(st.lastHtml.includes('fss4_ref_gate_clear_scope'), 'clearAll renders distinct clear_config scope');
    assert.equal(st.lastDecision.phase, 'loaded_unknown');
    assert.equal(h1.ctx.fss4_ref_gate_confirm().ok, false);
    assert.equal(h1.db_ss.ss_basic_action, undefined, 'clear must not set ss_basic_action=10');
    h1.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h1, 'remove_SS_node loaded unknown schema ' + schema);

    // loaded known: active refs / last rule blocks clearing
    const fx = makeFixture(schema);
    const loadedReady = Object.assign({}, fx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, fx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
    const h2 = makePage(schema, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    assert.equal(h2.ctx.remove_SS_node(), false);
    assert.equal(h2.ctx.fss4_ref_gate_confirm().ok, false, 'clear config with unresolved active refs/loaded block must not confirm');
    assertZeroWrites(h2, 'remove_SS_node loaded known schema ' + schema);
}
// Missing production channel -> shows read-only precheck, never fakes execution
{
    const h = makePage(2, {bridgeMode: 'none'});
    assert.equal(h.ctx.remove_SS_node(), false);
    const st = h.ctx.fss4_ref_gate_store();
    assert.ok(st.lastHtml.includes('只读预检'), st.lastHtml.slice(0, 600));
    assert.ok(st.lastHtml.includes('生产预检通道未连接') || st.lastHtml.includes('未执行任何操作'));
    assert.ok(st.lastHtml.includes('data-mode="read_only_precheck"'));
    assert.equal(h.ctx.fss4_ref_gate_confirm().ok, false);
    h.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h, 'missing channel read-only precheck');
}
console.log('ok - item6 remove_SS_node gated and missing channel shows read-only precheck without fake execution');

// 14. [返修7] Default page path builds real VIEWS_PACK from current db_ss/db_fss via transport; loaded unknown still blocks
for (const schema of [1, 2]) {
    const fx = makeFixture(schema);
    const loadedReady = Object.assign({}, fx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, fx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
    const h = makePage(schema, {bridgeMode: 'transport'});
    assert.equal(h.ctx.FSS4_REFERENCE_VIEWS_PACK, undefined, 'no pre-seeded VIEWS_PACK before open');
    h.ctx.remove_conf_table({id: 'td_node_101'});
    const st = h.ctx.fss4_ref_gate_store();
    assert.ok(st.viewsPack && st.viewsPack.savedView, 'store.viewsPack generated');
    assert.ok(h.ctx.FSS4_REFERENCE_VIEWS_PACK && h.ctx.FSS4_REFERENCE_VIEWS_PACK.savedView, 'root VIEWS_PACK generated');
    assert.equal(st.viewsPack.savedView.nodes.length, 6, 'viewsPack built from all page nodes');
    assert.equal(st.viewsPack.req.savedKv.ss_basic_shunt_rules, h.db_ss.ss_basic_shunt_rules, 'viewsPack savedKv from page db_ss');
    if (schema === 2) {
        assert.equal(st.viewsPack.req.savedKv.fss_node_101, h.db_fss.fss_node_101, 'schema2 node kv from db_fss');
    } else {
        assert.equal(st.viewsPack.req.savedKv['ssconf_basic_name_101'], '东京 02', 'schema1 node kv from db_ss');
    }
    assert.ok(transportCalls.some(c => c.method === 'reference.viewsPack'), 'reference.viewsPack transport called');
    assert.ok(transportCalls.some(c => c.method === 'reference.precheck'), 'reference.precheck transport called');
    // loaded unknown default still blocks confirm on real VIEWS_PACK path
    assert.equal(st.lastResult || st.gate.getState().lastResult.gate.loadedKnown, false);
    assert.equal(h.ctx.fss4_ref_gate_confirm().code, 'LOADED_UNKNOWN');
    h.ctx.fss4_ref_gate_cancel();
    assertZeroWrites(h, 'transport viewsPack loaded unknown schema ' + schema);

    // Live mutation of page db_ss/db_fss reflected in rebuilt VIEWS_PACK
    const beforeCalls = transportCalls.length;
    if (schema === 1) h.db_ss['ssconf_basic_name_101'] = '页面改名东京';
    else {
        const doc = JSON.parse(Buffer.from(h.db_fss.fss_node_101, 'base64').toString('utf8'));
        doc.name = '页面改名东京';
        h.db_fss.fss_node_101 = b64(doc);
    }
    h.ctx.remove_conf_table({id: 'td_node_101'});
    const st2 = h.ctx.fss4_ref_gate_store();
    if (schema === 1) {
        assert.equal(st2.viewsPack.req.savedKv['ssconf_basic_name_101'], '页面改名东京');
        h.fx.db_ss['ssconf_basic_name_101'] = '页面改名东京';
    } else {
        assert.equal(JSON.parse(Buffer.from(st2.viewsPack.req.savedKv.fss_node_101, 'base64').toString('utf8')).name, '页面改名东京');
        h.fx.db_fss.fss_node_101 = h.db_fss.fss_node_101;
    }

    // Loaded known via transport path + candidate repair reaches ready_preview with zero writes (re-open to bind runtime evidence at begin)
    const liveSavedKv = Object.assign({}, h.db_ss, h.db_fss);
    h.ctx.FSS4_REFERENCE_RUNTIME_CONTEXT = {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12, loadedEvidence: explicitLoadedEvidence(loadedReady, 12), metadata: explicitMetadata(fx, 12, liveSavedKv), metadataPresent: true};
    h.ctx.remove_conf_table({id: 'td_node_101'});
    h.ctx.fss4_ref_gate_batch_replace('home:taipei05');
    const r = st2.gate.getState().lastResult;
    assert.equal(r.gate.state, 'ready_preview', JSON.stringify(r.gate.reasons));
    const conf = h.ctx.fss4_ref_gate_confirm();
    assert.equal(conf.ok, true);
    assert.equal(conf.persisted, false);
    assert.equal(conf.executed, false);
    assertZeroWrites(h, 'transport viewsPack full repair preview schema ' + schema);
}
console.log('ok - item7 VIEWS_PACK built from live db_ss/db_fss via default transport path; loaded unknown blocks');

// 15. Phase 1 review regressions: opt-in default-OFF preserves 3.6.10 buttons; missing metadata blocks; live draft overlay & auto revision drift check on confirm.
{
    // A) Default stock router without opt-in flag or transport leaves legacy buttons unblocked (does NOT deadlock).
    const hStock = makePage(2, {bridgeMode: 'none', optIn: false});
    assert.equal(hStock.ctx.fss4_ref_gate_disabled(), true, 'stock router without opt-in flag keeps legacy paths active');
    hStock.ctx.remove_conf_table({id: 'td_node_101'});
    assert.equal(hStock.writes.enqueueSchema2, 1, 'legacy schema2 delete remains callable when gate is not opted in');

    // B) Missing metadata blocks confirmation with METADATA_MISSING (no synthetic uidMap fabrication).
    const fx = makeFixture(2);
    const loadedReady = Object.assign({}, fx.merged, {ss_basic_shunt_rules: b64([Object.assign({}, fx.rules[0], {target_node_id: '102', target_node_identity: 'taipei05'})])});
    const hNoMeta = makePage(2, {omitMetadata: true, runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}});
    assert.equal(hNoMeta.ctx.remove_conf_table({id: 'td_node_101'}), false);
    const rNoMeta = hNoMeta.ctx.fss4_ref_gate_store().gate.getState().lastResult;
    assert.equal(rNoMeta.gate.canConfirm, false);
    assert.ok(rNoMeta.issues.some(i => i.code === 'METADATA_MISSING'), JSON.stringify(rNoMeta.issues));
    assert.equal(hNoMeta.ctx.fss4_ref_gate_confirm().ok, false);
    hNoMeta.ctx.fss4_ref_gate_cancel();

    // C) Live #82 draft overlay & automatic savedRevision drift detection inside fss4_ref_gate_confirm().
    let curRev = 12;
    const liveDraftSess = {
        getVersions: () => ({savedRevision: curRev, loadedRevision: 12, baseRevision: 12}),
        listDrafts: () => [{field: 'ss_basic_dns_plan', after: '2'}],
    };
    const hLive = makePage(2, {runtimeContext: {loadedKv: loadedReady, loadedRevision: 12, savedRevision: 12}, draftSession: liveDraftSess});
    hLive.ctx.remove_conf_table({id: 'td_node_101'});
    const stLive = hLive.ctx.fss4_ref_gate_store();
    assert.equal(stLive.input.draftKv.ss_basic_dns_plan, '2', 'live #82 draft overlaid into draftKv');
    hLive.ctx.fss4_ref_gate_select_action('netflix', 'service', '4', 'replace', 'home:taipei05');
    curRev = 13;
    const cDrift = hLive.ctx.fss4_ref_gate_confirm();
    assert.equal(cDrift.ok, false, 'confirm must auto-detect live savedRevision drift');
    assert.equal(cDrift.code, 'CONFLICT');
    hLive.ctx.fss4_ref_gate_cancel();
}
console.log('ok - opt-in default-OFF, METADATA_MISSING blocking, live #82 draft overlay & auto drift check');

assert.equal(fs.readFileSync(shellSpyLog, 'utf8'), '', 'page-triggered precheck invoked dbus/service/tool binaries');
console.log('fss4_page_reference.js: all page gate tests passed');

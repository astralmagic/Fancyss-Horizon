// Node tests for fancyss/res/fss4-backup.js bridging ss_fss4_txn.sh (Issue #104 on #107 PR 3).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-backup.js');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');
const EXEC_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_exec.sh');

global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
const B = require(MODULE_PATH);
delete global.push_data;
delete global.dummy_script;

const T = require(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'));

// Clean VM load: must not touch legacy push_data/dummy_script globals.
vm.runInNewContext(fs.readFileSync(MODULE_PATH, 'utf8'), {
    Fss4Txn: T,
    Fss4Change: require(path.join(ROOT, 'fancyss', 'res', 'fss4-change.js')),
});

const EPOCH = {
    bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12,
    resourceDigest: 'rules1', capabilityDigest: 'cap1',
};
const T0 = 1790000000;
const MARKERS = ['PW-JS-Secret-991', 'UUID-JS-Secret-882', 'https://sub.invalid/token-JSSECRET', 'GRANT-JS-Secret-771'];

function makeNode(id, type, extra) {
    return Object.assign({_id: String(id), type: String(type), server: `n${id}.example.invalid`, password: MARKERS[0], _identity: `u${id}`}, extra || {});
}

function makeBackup() {
    return {
        format: 'fancyss-backup',
        schema_version: 2,
        storage_schema: '2',
        created_at: '2026-12-23T00:00:00Z',
        plugin_version: '3.6.10',
        global: {
            ss_basic_mode: '7',
            ss_basic_dns_plan: '2',
            ss_basic_shunt_default_node: '2',
            ss_basic_subscription_url: MARKERS[2],
        },
        acl: {ss_acl_match_1: '', ss_acl_match_2: '1'},
        nodes: [makeNode(41, 8, {hy2_pass: MARKERS[0]}), makeNode(2, 4, {xray_uuid: MARKERS[1]}), makeNode(8, 3)],
        node_order: ['41', '2', '8'],
        node_current: '2',
        node_failover_backup: '8',
        node_next_id: '42',
    };
}

function makeStore() {
    return {
        schema: 2,
        snapshotId: 'R12',
        savedRevision: 12,
        loadedRevision: 12,
        epoch: structuredClone(EPOCH),
        kv: {
            ss_basic_dns_plan: '1', ss_basic_mode: '7', ss_basic_password: MARKERS[0],
            fss_node_order: '2,8,41', fss_node_current: '2', fss_node_failover_backup: '8', fss_data_schema: '2',
            ss_basic_shunt_default_node: '2', ss_basic_shunt_default_dialer_node: '',
        },
        loadedKv: {ss_basic_dns_plan: '1'},
    };
}

function goodCaps() {
    return {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-backup-js-'));
let bridgeCounter = 0;

function which(cmd) {
    const p = spawnSync('sh', ['-c', `type ${cmd} >/dev/null 2>&1 && which ${cmd} 2>/dev/null || true`], {encoding: 'utf8'});
    const out = (p.stdout || '').trim().split(/\r?\n/)[0] || '';
    if (out && fs.existsSync(out)) return out;
    for (const d of (process.env.PATH || '/usr/bin:/bin').split(':')) {
        const cand = path.join(d, cmd);
        if (fs.existsSync(cand)) return cand;
    }
    throw new Error(`missing command ${cmd}`);
}

const BB = process.env.FSS_TEST_BUSYBOX || '';
const USE_APPLETS = process.env.FSS4_BUSYBOX_APPLETS === '1';
const APPLET_NAMES = [
    'sha256sum', 'awk', 'mktemp', 'cat', 'chmod', 'rm', 'mkdir', 'cp', 'mv',
    'stat', 'sync', 'flock', 'sleep', 'head', 'df', 'wc', 'grep', 'tail', 'cut', 'tr', 'sort', 'date',
];
const appletDir = path.join(tmpRoot, 'applets');
let appletShaBin = '';
if (USE_APPLETS) {
    assert.ok(BB, 'FSS4_BUSYBOX_APPLETS=1 requires FSS_TEST_BUSYBOX');
    fs.mkdirSync(appletDir, {recursive: true});
    const listProc = spawnSync(BB, ['--list'], {encoding: 'utf8'});
    assert.equal(listProc.status, 0, `busybox --list failed: ${listProc.stderr}`);
    const avail = new Set((listProc.stdout || '').split(/\s+/).filter(Boolean));
    for (const name of APPLET_NAMES) {
        if (avail.has(name)) fs.symlinkSync(BB, path.join(appletDir, name));
    }
    if (avail.has('sha256sum')) appletShaBin = path.join(appletDir, 'sha256sum');
}

function setupBridge() {
    const dir = path.join(tmpRoot, `br_${++bridgeCounter}`);
    fs.mkdirSync(path.join(dir, 'up'), {recursive: true, mode: 0o700});
    fs.mkdirSync(path.join(dir, 'lock'), {recursive: true, mode: 0o700});
    const storePath = path.join(dir, 'store.json');
    const opPath = path.join(dir, 'op.json');
    fs.writeFileSync(storePath, JSON.stringify(makeStore()), {mode: 0o600});
    fs.writeFileSync(opPath, JSON.stringify({operatorId: 'js-backup-op'}), {mode: 0o600});
    fs.chmodSync(opPath, 0o600);
    const basePath = process.env.PATH || '/usr/bin:/bin';
    const env = Object.assign({}, process.env, {
        PATH: USE_APPLETS ? `${appletDir}:${basePath}` : basePath,
        LC_ALL: 'C',
        TMPDIR: dir,
        FSS4_JQ_BIN: process.env.FSS4_JQ_BIN || which('jq'),
        FSS4_SHA256SUM_BIN: appletShaBin || process.env.FSS4_SHA256SUM_BIN || which('sha256sum'),
        FSS4_MOCK_STORE_FILE: storePath,
        FSS4_TXN_DIR: path.join(dir, 'txn'),
        FSS4_LOCK_FILE: path.join(dir, 'lock', 'fss4.writer'),
        FSS4_OPERATOR_FILE: opPath,
        FSS4_UPLOAD_DIR: path.join(dir, 'up'),
        FSS4_PREVIEW_NOW_EPOCH: String(T0),
        FSS4_TEST_MODE: '1',
        FSS4_LEGACY_LOCK_FILES: '',
    });
    return {dir, storePath, env, calls: []};
}

function runShell(script, method, rawJson, env, useBusybox) {
    const useBb = useBusybox !== undefined ? useBusybox : Boolean(process.env.FSS_TEST_BUSYBOX && process.env.FSS4_BACKUP_JS_BUSYBOX === '1');
    const prefix = useBb ? [process.env.FSS_TEST_BUSYBOX, 'ash'] : ['sh'];
    const proc = spawnSync(prefix[0], [...prefix.slice(1), script, method], {input: rawJson, encoding: 'utf8', env, timeout: 60000});
    assert.equal(proc.status, 0, `shell ${method} rc=${proc.status} stderr=${proc.stderr} stdout=${proc.stdout}`);
    assert.equal(proc.stderr, '', `unexpected stderr on ${method}: ${proc.stderr}`);
    return proc.stdout;
}

function runShellCustom(script, args, env) {
    const proc = spawnSync('sh', [script, ...args], {encoding: 'utf8', env, timeout: 60000});
    assert.equal(proc.status, 0, `cli ${script} ${args} stderr=${proc.stderr}`);
    return proc.stdout;
}

function makeBridgeAdapter(br, transport, caps, opts = {}) {
    return B.createBackupAdapter({
        transport,
        capabilities: caps || goodCaps(),
        send: (rawJson, meta) => {
            br.calls.push({method: meta.method, raw: rawJson});
            if (opts.dropConfirmOnce && meta.method === 'change.confirm' && !br._dropped) {
                br._dropped = true;
                runShell(TXN_SH, meta.method, rawJson, br.env, false);
                throw new Error('WS_LOST_' + MARKERS[2]);
            }
            return runShell(TXN_SH, meta.method, rawJson, br.env, opts.busybox);
        },
    });
}

function assertNoMarkers(text, label) {
    for (const m of MARKERS) assert.ok(!String(text).includes(m), `${label} leaked marker ${m}: ${text}`);
}

function assertFault(out, method, code) {
    assert.equal(out.v, 1);
    assert.equal(out.method, method);
    assert.equal(out.kind, 'error', JSON.stringify(out));
    assert.deepEqual(Object.keys(out.data).sort(), [...T.FAULT_KEYS].sort());
    if (code) assert.equal(out.data.code, code, JSON.stringify(out));
}

async function main() {
    // 1. Builders preserve unknown fields; local check rejects extras without send.
    const brLocal = setupBridge();
    let localSends = 0;
    const localAd = B.createBackupAdapter({transport: 'http', capabilities: goodCaps(), send: () => { localSends++; return '{}'; }});
    const badStage = B.makeStageRequest({uploadId: 'u1', format: 'json', byteCount: 10, extra: 1});
    assertFault(localAd.stage(badStage), B.STAGE_METHOD, 'INVALID_REQUEST');
    assertFault(localAd.preflight({inputHandle: 'F1', extra: 1}), B.PREFLIGHT_METHOD, 'INVALID_REQUEST');
    assertFault(localAd.preview({baseRevision: 12, epoch: EPOCH, op: 'apply', scope: [B.RESTORE_SCOPE], changes: [], inputHandle: 'F1', grantId: null}),
        B.PREVIEW_METHOD, null);
    assert.equal(localSends, 0);

    // Local validation parity with Shell for malformed envelopes.
    const shellEnv = brLocal.env;
    const localCases = [
        [B.STAGE_METHOD, B.makeStageRequest({uploadId: '../evil', format: 'json', byteCount: 10}), localAd.stage(badStage)],
        [B.PREFLIGHT_METHOD, B.makePreflightRequest('../bad handle'), localAd.preflight({inputHandle: 'bad\nid'})],
    ];
    for (const [method, shellReq] of localCases) {
        const so = JSON.parse(runShell(TXN_SH, method, JSON.stringify(shellReq), shellEnv, false));
        assertFault(so, method, null);
    }

    // Leaked secret field in plan changes rejected by validator.
    const leakyPlan = {v: 1, method: 'change.preview', kind: 'response', data: {
        baseRevision: 12, epoch: structuredClone(EPOCH), op: 'apply', scope: [B.RESTORE_SCOPE],
        changes: [{field: 'ss_basic_password', before: 'x', after: 'y'}], effects: [], untouched: [],
        planId: 'P' + 'a'.repeat(64), inputDigest: 'a'.repeat(64), snapshotId: 'R12', expiresAt: null, ttlSec: 300,
    }};
    assert.equal(B.validatePlanDataOut(leakyPlan.data), false);

    // 2. Draft model: two uploads never auto-switch; explicit digest; cancel never calls send.
    let cancelSends = 0;
    const draft = B.createDraftSession();
    const fakeAd = B.createBackupAdapter({transport: 'ws', capabilities: goodCaps(), send: () => { cancelSends++; return '{}'; }});
    const d1 = {inputHandle: 'F' + '1'.repeat(64), fileDigest: 'a'.repeat(64), format: 'json', byteCount: 100, expiresAt: null};
    const d2 = {inputHandle: 'F' + '2'.repeat(64), fileDigest: 'b'.repeat(64), format: 'legacy', byteCount: 120, expiresAt: null};
    assert.equal(draft.addStage(d1).ok, true);
    assert.equal(draft.addStage(d2).ok, true);
    assert.equal(draft.getSelection(), null, 'second upload must not auto-select');
    assert.equal(draft.selectInput(d1.inputHandle, d1.fileDigest).ok, true);
    assert.equal(draft.selectInput(d2.inputHandle, d1.fileDigest).code, 'INPUT_CHANGED', 'mismatched digest rejected');
    assert.equal(draft.getSelection().inputHandle, d1.inputHandle, 'failed selection does not clobber current choice');
    draft.setScope(B.RESTORE_SCOPE);
    const pvDraft = draft.buildPreviewRequest({baseRevision: 12, epoch: EPOCH}, MARKERS[3]);
    assert.equal(pvDraft.data.inputHandle, d1.inputHandle);
    assert.equal(pvDraft.data.grantId, MARKERS[3]);
    const cancelRes = draft.cancel();
    assert.deepEqual(cancelRes, {cancelled: true, businessWrites: 0, draftKept: false});
    assert.equal(draft.getDraft().hasDraft, false);
    assert.equal(cancelSends, 0, 'draft/cancel never touches transport');

    // 3. Transport capability gating: stage/preview/confirm need 5 caps; preflight needs only 3 query caps.
    const brCaps = setupBridge();
    let capSends = 0;
    const partialCaps = {authenticated: true, sameOrigin: true, queryableResponse: true, opaqueHandle: false, prewriteIsolated: false};
    const adPartial = B.createBackupAdapter({
        transport: 'ws', capabilities: partialCaps,
        send: (raw, meta) => { capSends++; return runShell(TXN_SH, meta.method, raw, brCaps.env, false); },
    });
    assertFault(adPartial.stage({uploadId: 'x', format: 'json', byteCount: 1}), B.STAGE_METHOD, 'TRANSPORT_UNAVAILABLE');
    assertFault(adPartial.confirm({planId: 'P1', requestId: 'U1', inputDigest: 'd1'}), 'change.confirm', 'TRANSPORT_UNAVAILABLE');
    assert.equal(capSends, 0);
    // Unknown method preflight rejected without invoking wrong method envelope.
    const badPfMethod = adPartial.preflight('F1', 'snapshot.read');
    assertFault(badPfMethod, B.PREFLIGHT_METHOD, 'INVALID_REQUEST');

    // 4. Full HTTP + WS bridge to real Shell: stage -> preflight (incl. alias) -> cancel -> preview -> confirm -> query.
    const br = setupBridge();
    const httpAd = makeBridgeAdapter(br, 'http');
    const wsAd = makeBridgeAdapter(br, 'ws');
    const bRaw = JSON.stringify(makeBackup());
    fs.writeFileSync(path.join(br.env.FSS4_UPLOAD_DIR, 'upload1'), bRaw);
    // Filename suffix lies (.sh holds JSON content): content decides format.
    const st1 = httpAd.stage({format: 'legacy', uploadId: 'upload1', byteCount: Buffer.byteLength(bRaw), filename: 'confusing.sh'});
    assert.equal(st1.kind, 'response', JSON.stringify(st1));
    assert.equal(st1.data.format, 'json');
    assertNoMarkers(JSON.stringify(st1), 'input.stage response');

    const pf1 = httpAd.preflight(st1.data.inputHandle);
    assert.equal(pf1.kind, 'response', JSON.stringify(pf1));
    assert.equal(pf1.data.state, 'ready');
    assert.equal(pf1.data.summary.order[0], '41');
    assert.equal(pf1.data.summary.acl.emptyMatchCount, 1);
    assertNoMarkers(JSON.stringify(pf1), 'preflight response');

    const pfAlias = wsAd.preflight(st1.data.inputHandle, B.PREFLIGHT_ALIAS_METHOD);
    assert.equal(pfAlias.kind, 'response', JSON.stringify(pfAlias));
    assert.equal(pfAlias.data.fileDigest, st1.data.fileDigest);

    // Read-only preflight requires only 3 query caps.
    const qCapAd = makeBridgeAdapter(br, 'http', {authenticated: true, sameOrigin: true, queryableResponse: true});
    assert.equal(qCapAd.preflight(st1.data.inputHandle).data.fileDigest, st1.data.fileDigest);

    // Cancel draft without confirm: store bytes unchanged, no task records.
    const storeBefore = fs.readFileSync(br.storePath);
    const cancelDraft = B.createDraftSession();
    cancelDraft.addStage(st1.data);
    cancelDraft.selectInput(st1.data.inputHandle, st1.data.fileDigest);
    cancelDraft.setScope(B.RESTORE_SCOPE);
    const reqFromDraft = cancelDraft.buildPreviewRequest({baseRevision: 12, epoch: EPOCH}, MARKERS[3]);
    assert.equal(reqFromDraft.data.inputHandle, st1.data.inputHandle);
    cancelDraft.cancel();
    assert.deepEqual(fs.readFileSync(br.storePath), storeBefore);
    assert.equal(br.calls.filter(c => c.method === 'change.confirm').length, 0);

    // Preview restore with grant secondary confirmation; draft scope binding; confirm + replay + query.
    const pv = httpAd.preview({baseRevision: 12, epoch: EPOCH, op: 'apply', scope: [B.RESTORE_SCOPE], changes: [], inputHandle: st1.data.inputHandle, grantId: MARKERS[3]});
    assert.equal(pv.kind, 'response', JSON.stringify(pv));
    assert.deepEqual(Object.keys(pv.data).sort(), [...B.PLAN_KEYS].sort());
    assertNoMarkers(JSON.stringify(pv), 'preview response');
    // Plan files persisted without secret grantId or password markers.
    for (const fn of fs.readdirSync(path.join(br.env.FSS4_TXN_DIR, 'plans'))) {
        const txt = fs.readFileSync(path.join(br.env.FSS4_TXN_DIR, 'plans', fn), 'utf8');
        assertNoMarkers(txt, `plan record ${fn}`);
        assert.ok(!txt.includes('GrantId') && !txt.includes(MARKERS[3]));
    }

    const c1 = httpAd.confirm({planId: pv.data.planId, requestId: 'U_JS_1', inputDigest: pv.data.inputDigest});
    assert.equal(c1.kind, 'response', JSON.stringify(c1));
    assert.equal(T.validateReceipt(c1.data, 'U_JS_1'), true);
    assert.equal(T.receiptViewModel(c1).loadedVerified, true);
    const c2 = wsAd.confirm({planId: pv.data.planId, requestId: 'U_JS_1', inputDigest: pv.data.inputDigest});
    assert.deepEqual(c2, c1);
    const q1 = wsAd.query('U_JS_1');
    assert.equal(q1.data.state, 'loaded');
    const storeAfter = JSON.parse(fs.readFileSync(br.storePath, 'utf8'));
    assert.equal(storeAfter.savedRevision, 13);
    assert.equal(storeAfter.loadedRevision, 13);
    assert.equal(JSON.parse(storeAfter.kv.fss_node_41).hy2_pass, MARKERS[0], 'secret kept in restricted mock store');
    assert.equal(fs.readdirSync(path.join(br.env.FSS4_TXN_DIR, 'inputs')).filter(n => n.endsWith('.data')).length, 0, 'staged secret payload cleaned after apply');

    // 5. Drop reply after server commit: no auto-resend, original id query returns loaded once.
    const brDrop = setupBridge();
    fs.writeFileSync(path.join(brDrop.env.FSS4_UPLOAD_DIR, 'u1'), bRaw);
    const dropAd = makeBridgeAdapter(brDrop, 'ws', goodCaps(), {dropConfirmOnce: true});
    const stD = dropAd.stage({format: 'json', uploadId: 'u1', byteCount: Buffer.byteLength(bRaw)});
    const pvD = dropAd.preview({baseRevision: 12, epoch: EPOCH, op: 'apply', scope: [B.RESTORE_SCOPE], changes: [], inputHandle: stD.data.inputHandle, grantId: 'GrantDrop123'});
    const dropRes = dropAd.confirm({planId: pvD.data.planId, requestId: 'U_DROP_BAK', inputDigest: pvD.data.inputDigest});
    assertFault(dropRes, 'change.confirm', 'TRANSPORT_UNAVAILABLE');
    assert.equal(dropRes.data.retry, 'query');
    assert.equal(dropRes.data.requestId, 'U_DROP_BAK');
    assertNoMarkers(JSON.stringify(dropRes), 'transport fault');
    assert.equal(brDrop.calls.filter(c => c.method === 'change.confirm').length, 1, 'never auto-resend confirm');
    const qDrop = dropAd.query('U_DROP_BAK');
    assert.equal(qDrop.data.state, 'loaded');
    assert.equal(JSON.parse(fs.readFileSync(path.join(brDrop.env.FSS4_TXN_DIR, 'executor.json'), 'utf8')).runs, 1);

    // 6. Invalid/duplicate JSON response strings rejected locally without leaking error body.
    const badRespAd = B.createBackupAdapter({
        transport: 'http', capabilities: goodCaps(),
        send: () => '{"v":1,"v":1,"method":"input.stage","kind":"error","data":{}}',
    });
    assertFault(badRespAd.stage({uploadId: 'u1', format: 'json', byteCount: 1}), B.STAGE_METHOD, 'INVALID_RESPONSE');

    // 7. BusyBox ash bridge smoke when FSS_TEST_BUSYBOX set (and applets env propagated).
    if (process.env.FSS_TEST_BUSYBOX) {
        const brBb = setupBridge();
        fs.writeFileSync(path.join(brBb.env.FSS4_UPLOAD_DIR, 'u_bb'), bRaw);
        const bbAd = makeBridgeAdapter(brBb, 'ws', goodCaps(), {busybox: true});
        const stBb = bbAd.stage({format: 'json', uploadId: 'u_bb', byteCount: Buffer.byteLength(bRaw)});
        assert.equal(stBb.kind, 'response', JSON.stringify(stBb));
        const pvBb = bbAd.preview({baseRevision: 12, epoch: EPOCH, op: 'apply', scope: [B.RESTORE_SCOPE], changes: [], inputHandle: stBb.data.inputHandle, grantId: 'GrantBB123'});
        const cBb = bbAd.confirm({planId: pvBb.data.planId, requestId: 'U_BB_BAK', inputDigest: pvBb.data.inputDigest});
        assert.equal(cBb.data.state, 'loaded', JSON.stringify(cBb));
    }

    // 8. Strict summary/nodes whitelist, redaction, state/allowed consistency (review item 9).
    const brStrict = setupBridge();
    const adStrict = makeBridgeAdapter(brStrict, 'http');
    const nbStrict = JSON.parse(JSON.stringify(makeBackup()));
    delete nbStrict.nodes[0]._identity; // warning-only IDENTITY_MISSING -> needs_review with allowed=true
    const rawNb = JSON.stringify(nbStrict);
    fs.writeFileSync(path.join(brStrict.env.FSS4_UPLOAD_DIR, 'strict_in'), rawNb);
    const stS = adStrict.stage({uploadId: 'strict_in', format: 'json', byteCount: Buffer.byteLength(rawNb)});
    const pfS = adStrict.preflight(stS.data.inputHandle);
    assert.equal(pfS.kind, 'response', JSON.stringify(pfS));
    assert.equal(pfS.data.state, 'needs_review');
    assert.equal(pfS.data.allowed, true);
    assert.equal(B.validatePreflightDataOut(pfS.data), true);

    const badSummaries = [];
    const mut = (fn) => { const d = structuredClone(pfS.data); fn(d); return d; };
    badSummaries.push(mut(d => { d.summary.extraKey = 1; }));
    badSummaries.push(mut(d => { d.summary.nodes[0].password = 'x'; }));
    badSummaries.push(mut(d => { d.summary.nodes[0].server = 'evil.example'; }));
    badSummaries.push(mut(d => { d.summary.nodes[0].identity = 'u1'; }));
    badSummaries.push(mut(d => { d.summary.nodes[0].sourceKind = 'https://sub.invalid/x'; }));
    badSummaries.push(mut(d => { d.summary.references.system.value = 'https://sub.invalid/x'; }));
    badSummaries.push(mut(d => { d.summary.acl.defaultPorts = 'http://secret'; }));
    badSummaries.push(mut(d => { d.summary.acl.defaultMode = '7\n'; }));
    badSummaries.push(mut(d => { d.summary.oldProgram.oldBinaryRecoverable = 'yes'; }));
    badSummaries.push(mut(d => { d.state = 'ready'; })); // warning-only must be needs_review
    badSummaries.push(mut(d => { d.allowed = false; })); // zero error issues must have allowed=true
    badSummaries.push(mut(d => { d.losses = ['https://leak.invalid']; }));
    badSummaries.push(mut(d => { d.filteredKeys = ['../path']; }));
    for (const bd of badSummaries) assert.equal(B.validatePreflightDataOut(bd), false, JSON.stringify(bd));

    // Adapter rejects upstream preflight envelope violating state/allowed consistency -> INVALID_RESPONSE.
    const badPfAd = B.createBackupAdapter({
        transport: 'http', capabilities: goodCaps(),
        send: () => JSON.stringify({v: 1, method: 'input.preflight', kind: 'response', data: mut(d => { d.state = 'invalid'; })}),
    });
    assertFault(badPfAd.preflight(stS.data.inputHandle), 'input.preflight', 'INVALID_RESPONSE');

    // clearMode before/after strict Plan checks + real clear preview passes validator.
    const clearPv = adStrict.preview({baseRevision: 12, epoch: structuredClone(EPOCH), op: 'apply', scope: [B.CLEAR_SCOPE],
        changes: [{field: 'backup.clearMode', before: 'none', after: 'nodes'}], inputHandle: null, grantId: 'GrantClearJS9'});
    assert.equal(clearPv.kind, 'response', JSON.stringify(clearPv));
    assert.equal(B.validatePlanDataOut(clearPv.data), true);
    const cmBad1 = structuredClone(clearPv.data);
    cmBad1.changes.find(c => c.field === 'backup.clearMode').before = 'all';
    assert.equal(B.validatePlanDataOut(cmBad1), false);
    const cmBad2 = structuredClone(clearPv.data);
    cmBad2.changes.find(c => c.field === 'backup.clearMode').after = 'bogus';
    assert.equal(B.validatePlanDataOut(cmBad2), false);
    const cmBad3 = structuredClone(clearPv.data);
    cmBad3.changes[1].after = 'not-a-sha';
    assert.equal(B.validatePlanDataOut(cmBad3), false);

    // 107-M8: strict envelope exactKeys, snapshotId isId, planId === 'P'+inputDigest, ISO-8601 expiresAt.
    assert.equal(B.validateResponse(Object.assign({}, clearPv, {extraTop: 1}), 'change.preview'), false);
    const badSnap1 = structuredClone(clearPv.data); badSnap1.snapshotId = '..';
    assert.equal(B.validatePlanDataOut(badSnap1), false);
    const badSnap2 = structuredClone(clearPv.data); badSnap2.snapshotId = 'R12\n';
    assert.equal(B.validatePlanDataOut(badSnap2), false);
    const badPlanId = structuredClone(clearPv.data); badPlanId.planId = 'P' + '0'.repeat(64);
    assert.equal(B.validatePlanDataOut(badPlanId), false);
    const badPlanExp = structuredClone(clearPv.data); badPlanExp.expiresAt = '2026-12-23 00:05:00';
    assert.equal(B.validatePlanDataOut(badPlanExp), false);
    const badStageExp = Object.assign({}, stS.data, {expiresAt: 'not-iso'});
    assert.equal(B.validateStageDataOut(badStageExp), false);
    assertFault(localAd.preview({baseRevision: 12, epoch: EPOCH, op: 'apply', scope: [B.RESTORE_SCOPE], changes: [], inputHandle: 'F' + '1'.repeat(64), grantId: '..'}),
        B.PREVIEW_METHOD, 'INVALID_REQUEST');

    // Preview error envelopes and transport failures must use preview/repair retry, never requestId=null + retry=query.
    const badRetryUpstream = {v: 1, method: 'change.preview', kind: 'error', data: {
        code: 'CONFLICT', path: 'mockStore', retry: 'query', writes: 0, requestId: null, expected: null, observed: null}};
    const adBadRetry = B.createBackupAdapter({transport: 'ws', capabilities: goodCaps(), send: () => JSON.stringify(badRetryUpstream)});
    const rbr = adBadRetry.preview({baseRevision: 12, epoch: structuredClone(EPOCH), op: 'apply', scope: [B.RESTORE_SCOPE],
        changes: [], inputHandle: 'F' + '1'.repeat(64), grantId: 'GrantRetryJS'});
    assertFault(rbr, 'change.preview', 'INVALID_RESPONSE');
    assert.equal(rbr.data.retry, 'preview');
    assert.notEqual(rbr.data.retry === 'query' && rbr.data.requestId === null, true);

    const adPrevDrop = B.createBackupAdapter({transport: 'ws', capabilities: goodCaps(), send: () => { throw new Error('ws drop'); }});
    const rpd = adPrevDrop.preview({baseRevision: 12, epoch: structuredClone(EPOCH), op: 'apply', scope: [B.RESTORE_SCOPE],
        changes: [], inputHandle: 'F' + '1'.repeat(64), grantId: 'GrantRetryJS'});
    assertFault(rpd, 'change.preview', 'TRANSPORT_UNAVAILABLE');
    assert.equal(rpd.data.retry, 'preview');
    assert.equal(rpd.data.requestId, null);

    // Real Shell preview error also never combines retry=query with requestId=null.
    const shellPrevErr = JSON.parse(runShell(TXN_SH, 'change.preview', JSON.stringify({
        v: 1, method: 'change.preview', kind: 'request',
        data: {baseRevision: 12, epoch: structuredClone(EPOCH), op: 'apply', scope: ['unregistered.scope'], changes: [], inputHandle: null, grantId: null},
    }), brStrict.env, false));
    assert.equal(shellPrevErr.kind, 'error');
    assert.equal(shellPrevErr.data.retry === 'query' && shellPrevErr.data.requestId === null, false);

    console.log('tests/fss4_backup.js: all checks passed');
}

main().catch(err => {
    console.error(err);
    process.exitCode = 1;
}).finally(() => {
    fs.rmSync(tmpRoot, {recursive: true, force: true});
});

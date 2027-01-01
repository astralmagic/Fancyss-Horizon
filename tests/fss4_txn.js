// Node tests for fancyss/res/fss4-txn.js and bridge to ss_fss4_txn.sh (Issue #107 PR 2, #92 view model).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync, spawn} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js');
const CHANGE_MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-change.js');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');
const PR1_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_change.sh');

const EPOCH_R12 = {
    bootId: 'B1',
    wanEpoch: 4,
    runEpoch: 7,
    savedRevision: 12,
    loadedRevision: 12,
    resourceDigest: 'rules1',
    capabilityDigest: 'cap1',
};
const FAULT_KEYS = ['code', 'path', 'retry', 'writes', 'requestId', 'expected', 'observed'];
const T0 = 1790000000;

function loadModuleInCleanVm() {
    global.push_data = () => { throw new Error('legacy push_data invoked'); };
    global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
    vm.runInThisContext(fs.readFileSync(MODULE_PATH, 'utf8'), {filename: MODULE_PATH});
    const loaded = globalThis.Fss4Txn;
    delete globalThis.Fss4Txn;
    delete global.push_data;
    delete global.dummy_script;
    assert.ok(loaded && typeof loaded.createTxnAdapter === 'function');
    assert.equal(typeof loaded.receiptViewModel, 'function');
    return loaded;
}

const T = loadModuleInCleanVm();
const TC = require(MODULE_PATH);
const FChange = require(CHANGE_MODULE_PATH);
assert.equal(typeof TC.createTxnAdapter, 'function');

function makeKv(schema) {
    return {
        ss_basic_mode: '7',
        ss_basic_dns_plan: '1',
        ss_basic_shunt_default_node: '2',
        fss_node_current: '2',
        ss_basic_password: 'PW_MARKER_JS_NEVER_LEAK',
    };
}

function makeStoreDoc(schema) {
    return {
        schema: schema || 2,
        snapshotId: 'R12',
        savedRevision: 12,
        loadedRevision: 12,
        epoch: structuredClone(EPOCH_R12),
        kv: makeKv(schema || 2),
        loadedKv: {ss_basic_dns_plan: '1'},
    };
}

function goodCaps() {
    return {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};
}

function makeReceipt(overrides) {
    return Object.assign({
        requestId: 'U17',
        state: 'loaded',
        savedRevision: 13,
        loadedRevision: 13,
        bootId: 'B1',
        wanEpoch: 4,
        runEpoch: 8,
        components: {dns: 'verified'},
        guardState: 'unchanged',
        rollback: 'not_required',
        nextAction: 'none',
        failure: null,
    }, overrides || {});
}

function makePreviewReq(op) {
    return {
        v: 1,
        method: 'change.preview',
        kind: 'request',
        data: {
            baseRevision: 12,
            epoch: structuredClone(EPOCH_R12),
            op: op || 'apply',
            scope: ['dns.plan'],
            changes: [{field: 'ss_basic_dns_plan', before: '1', after: '2'}],
            inputHandle: null,
            grantId: null,
        },
    };
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-txn-js-'));

function runShell(scriptPath, method, rawJson, env, opts = {}) {
    const useBb = Boolean(opts.busybox && process.env.FSS_TEST_BUSYBOX);
    const prefix = useBb ? [process.env.FSS_TEST_BUSYBOX, 'ash'] : ['sh'];
    const cmd = [...prefix, scriptPath, method];
    const proc = spawnSync(cmd[0], cmd.slice(1), {input: rawJson, encoding: 'utf8', env, timeout: 60000});
    if (proc.error || proc.status !== 0) {
        throw new Error(`shell ${method} failed status=${proc.status} err=${proc.error} stderr=${proc.stderr} stdout=${proc.stdout}`);
    }
    assert.equal(proc.stderr, '', `unexpected stderr from ${method}: ${proc.stderr}`);
    return {status: proc.status, stdout: proc.stdout};
}

function setupBridge(name) {
    const dir = path.join(tmpDir, name);
    fs.mkdirSync(dir, {recursive: true, mode: 0o700});
    const storePath = path.join(dir, 'store.json');
    const txnDir = path.join(dir, 'txn');
    const lockPath = path.join(dir, 'lock', 'fss4.writer');
    const opPath = path.join(dir, 'op.json');
    fs.writeFileSync(storePath, JSON.stringify(makeStoreDoc(2)), {mode: 0o600});
    fs.writeFileSync(opPath, JSON.stringify({operatorId: 'js-browser-A'}), {mode: 0o600});
    fs.chmodSync(opPath, 0o600);
    fs.mkdirSync(path.dirname(lockPath), {recursive: true, mode: 0o700});

    const env = Object.assign({}, process.env, {
        FSS4_MOCK_STORE_FILE: storePath,
        FSS4_TXN_DIR: txnDir,
        FSS4_LOCK_FILE: lockPath,
        FSS4_OPERATOR_FILE: opPath,
        FSS4_PREVIEW_NOW_EPOCH: String(T0),
        TMPDIR: dir,
        LC_ALL: 'C',
        FSS4_TEST_MODE: '1',
    });
    if (process.env.FSS4_JQ_BIN) env.FSS4_JQ_BIN = process.env.FSS4_JQ_BIN;
    return {dir, storePath, txnDir, lockPath, env};
}

function assertFault(out, method, code) {
    assert.equal(out.v, 1);
    assert.equal(out.method, method);
    assert.equal(out.kind, 'error', JSON.stringify(out));
    assert.deepEqual(Object.keys(out.data).sort(), [...FAULT_KEYS].sort());
    if (code) assert.equal(out.data.code, code, JSON.stringify(out));
    assert.ok(out.data.writes === 0 || out.data.writes === null);
    assert.equal(typeof out.data.retry, 'string');
}

async function runAll() {
    // 1. Builders: valid shapes, never silently strip unknown fields; adapter rejects extras.
    const cReq = T.makeConfirmRequest({planId: 'P17', requestId: 'U17', inputDigest: 'd1'});
    assert.deepEqual(cReq, {v: 1, method: 'change.confirm', kind: 'request', data: {planId: 'P17', requestId: 'U17', inputDigest: 'd1'}});
    assert.deepEqual(T.makeConfirmFromPlan({planId: 'P17', inputDigest: 'd1'}, 'U18').data, {planId: 'P17', requestId: 'U18', inputDigest: 'd1'});
    assert.deepEqual(T.makeQueryRequest('U17'), {v: 1, method: 'change.query', kind: 'request', data: {requestId: 'U17'}});

    const extraConfirmData = {planId: 'P17', requestId: 'U17', inputDigest: 'd1', extra: 1};
    const builtExtraC = T.makeConfirmRequest(extraConfirmData);
    assert.deepEqual(builtExtraC.data, extraConfirmData, 'makeConfirmRequest must not drop unknown fields');
    const extraQueryData = {requestId: 'U17', planId: 'P17'};
    const builtExtraQ = T.makeQueryRequest(extraQueryData);
    assert.deepEqual(builtExtraQ.data, extraQueryData, 'makeQueryRequest must not drop unknown fields');

    const parityBridge = setupBridge('builder_parity');
    for (const [method, built] of [['change.confirm', builtExtraC], ['change.query', builtExtraQ]]) {
        let calls = 0;
        const ad = T.createTxnAdapter({transport: 'http', capabilities: goodCaps(), send: () => { calls++; return '{}'; }});
        const out = method === 'change.confirm' ? ad.confirm(built) : ad.query(built);
        assert.equal(calls, 0, 'adapter must reject unknown fields locally without calling send');
        const shellOut = JSON.parse(runShell(TXN_SH, method, JSON.stringify(built), parityBridge.env).stdout);
        assert.deepEqual(out, shellOut);
        assertFault(out, method, 'INVALID_REQUEST');
    }
    // Builder with data array or unknown top-level envelope fields also rejected by adapter.
    const adBadEnv = T.createTxnAdapter({transport: 'http', capabilities: goodCaps(), send: () => { throw new Error('must not send'); }});
    assertFault(adBadEnv.confirm(Object.assign({}, cReq, {extraTop: 1})), 'change.confirm', 'INVALID_REQUEST');
    assertFault(adBadEnv.query({v: 1, method: 'change.query', kind: 'request', data: {requestId: 'U17', extra: 1}}), 'change.query', 'INVALID_REQUEST');

    // isId explicitly rejects leading/trailing CR/LF and '.'/'..'; parity with Shell.
    for (const s of ['\nU1', 'U1\n', '\rU1', 'U1\r', 'U1\nx', '.', '..']) assert.equal(T.isId(s), false, JSON.stringify(s));
    assert.equal(T.isId('U1'), true);
    for (const badVal of ['\nU1', 'U1\n', '\rU1', 'U1\r', '.', '..']) {
        const m = {v: 1, method: 'change.confirm', kind: 'request', data: {planId: 'P1', requestId: badVal, inputDigest: 'd1'}};
        const a = T.createTxnAdapter({transport: 'ws', capabilities: goodCaps(), send: () => { throw new Error('no send'); }});
        const localOut = a.confirm(m);
        assertFault(localOut, 'change.confirm', 'INVALID_REQUEST');
        assert.equal(localOut.data.path, 'requestId');
        assert.deepEqual(localOut, JSON.parse(runShell(TXN_SH, 'change.confirm', JSON.stringify(m), parityBridge.env).stdout));
        const qm = {v: 1, method: 'change.query', kind: 'request', data: {requestId: badVal}};
        assertFault(a.query(qm), 'change.query', 'INVALID_REQUEST');
    }

    // 2. Receipt validator strict fields, enums and loaded invariant (incl. loaded component allowlist).
    assert.equal(T.validateReceipt(makeReceipt(), 'U17'), true);
    assert.equal(T.validateReceipt(makeReceipt({components: {dns: 'verified', fw: 'unchanged', opt: 'skipped'}}), 'U17'), true);
    const badReceipts = [
        makeReceipt({extra: 1}), makeReceipt({requestId: 'U17\n'}), makeReceipt({requestId: '\nU17'}),
        makeReceipt({state: 'done'}), makeReceipt({savedRevision: '13'}), makeReceipt({savedRevision: -1}),
        makeReceipt({loadedRevision: null}), makeReceipt({savedRevision: 14, loadedRevision: 13}),
        makeReceipt({nextAction: 'query'}), makeReceipt({components: {dns: 'accepted'}}), makeReceipt({components: {}}),
        makeReceipt({components: {dns: 'pending'}}), makeReceipt({components: {dns: 'failed'}}),
        makeReceipt({components: {dns: 'restored'}}), makeReceipt({components: {dns: 'unknown'}}),
        makeReceipt({guardState: 'ok'}), makeReceipt({rollback: 'done'}), makeReceipt({nextAction: 'auto_apply'}),
        makeReceipt({failure: {code: 'X', path: 'y', secret: 'z'}}),
    ];
    for (const r of badReceipts) assert.equal(T.validateReceipt(r, 'U17'), false, JSON.stringify(r));

    // 3. receiptViewModel strict envelope validation (A2).
    const validLoaded = makeReceipt();
    for (const method of ['change.confirm', 'change.query']) {
        const vmOk = T.receiptViewModel({v: 1, method, kind: 'response', data: validLoaded});
        assert.ok(vmOk && vmOk.loadedVerified === true && vmOk.isLoaded === true);
    }
    const badEnvelopes = [
        {v: 1, kind: 'response', data: validLoaded}, // missing method
        {v: 1, method: 'change.preview', kind: 'response', data: validLoaded},
        {v: 1, method: 'snapshot.read', kind: 'response', data: validLoaded},
        {v: 1, method: 'change.confirm', kind: 'response', data: validLoaded, extra: 1},
        {v: 1, method: 'change.confirm', kind: 'response'}, // missing data
        {v: 2, method: 'change.confirm', kind: 'response', data: validLoaded},
        {v: '1', method: 'change.confirm', kind: 'response', data: validLoaded},
        {v: 1, method: 'change.confirm', kind: 'request', data: validLoaded},
        {v: 1, method: 'change.confirm', kind: 'response', data: makeReceipt({state: 'loaded', loadedRevision: null})},
        {v: 2, method: 'change.confirm', kind: 'error', data: {code: 'BUSY', path: 'w', retry: 'query', writes: 0, requestId: null, expected: null, observed: null}},
        {v: 1, method: 'change.preview', kind: 'error', data: {code: 'BUSY', path: 'w', retry: 'query', writes: 0, requestId: null, expected: null, observed: null}},
    ];
    for (const env of badEnvelopes) {
        const vmOut = T.receiptViewModel(env);
        assert.equal(vmOut, null, `invalid envelope must yield null view model: ${JSON.stringify(env)}`);
        if (vmOut) assert.notEqual(vmOut.loadedVerified, true);
    }
    const faultEnvOk = {v: 1, method: 'change.query', kind: 'error', data: {code: 'RECEIPT_UNAVAILABLE', path: 'requestId', retry: 'query', writes: null, requestId: 'U17', expected: null, observed: null}};
    const fvOk = T.receiptViewModel(faultEnvOk);
    assert.ok(fvOk && fvOk.kind === 'fault' && fvOk.isLoaded === false);
    assert.equal(T.receiptViewModel(validLoaded).loadedVerified, true); // raw receipt still supported

    // 4. Adapter strict response correlation, duplicate keys, fault validation.
    const validEnvelope = {v: 1, method: 'change.confirm', kind: 'response', data: validLoaded};
    function adapterReply(reply, method) {
        const a = T.createTxnAdapter({transport: 'ws', capabilities: goodCaps(), send: () => (typeof reply === 'function' ? reply() : reply)});
        return method === 'change.query' ? a.query('U17') : a.confirm({planId: 'P17', requestId: 'U17', inputDigest: 'd1'});
    }
    assert.deepEqual(adapterReply(JSON.stringify(validEnvelope)), validEnvelope);
    const badReplies = [
        JSON.stringify(Object.assign({}, validEnvelope, {method: 'change.query'})),
        JSON.stringify(Object.assign({}, validEnvelope, {method: 'change.preview'})),
        JSON.stringify({v: 1, method: 'change.confirm', kind: 'response', data: makeReceipt({requestId: 'U_other'})}),
        JSON.stringify(validEnvelope).replace('"requestId":"U17"', '"requestId":"U17","requestId":"U17"'),
        JSON.stringify(validEnvelope).replace('"requestId":"U17"', '"\\u0072equestId":"U17","requestId":"U17"'),
        'not json', '', 'null',
    ];
    for (const rep of badReplies) assertFault(adapterReply(rep), 'change.confirm', 'INVALID_RESPONSE');

    const qFault = {v: 1, method: 'change.query', kind: 'error',
        data: {code: 'RECEIPT_UNAVAILABLE', path: 'requestId', retry: 'query', writes: null, requestId: 'U17', expected: null, observed: null}};
    assert.deepEqual(adapterReply(JSON.stringify(qFault), 'change.query'), qFault);

    // 5. E16: query requires only authenticated/sameOrigin/queryableResponse; confirm still requires all 5.
    const queryOnlyCaps = {authenticated: true, sameOrigin: true, queryableResponse: true, prewriteIsolated: false, opaqueHandle: false};
    for (const val of [false, undefined, 'true']) {
        const caps = Object.assign({}, queryOnlyCaps, {prewriteIsolated: val, opaqueHandle: val});
        const pQ = T.probeTransport({transport: 'ws', method: 'change.query', capabilities: caps});
        assert.equal(pQ.ok, true, `query probe must allow missing prewrite/opaque caps: ${JSON.stringify(caps)}`);
        const pC = T.probeTransport({transport: 'ws', method: 'change.confirm', capabilities: caps});
        assert.equal(pC.ok, false);
        assert.equal(pC.error.method, 'change.confirm');

        const queryReply = {v: 1, method: 'change.query', kind: 'response', data: makeReceipt()};
        let qCalls = 0, cCalls = 0;
        const aQ = T.createTxnAdapter({transport: 'ws', capabilities: caps, send: () => { qCalls++; return queryReply; }});
        assert.deepEqual(aQ.query('U17'), queryReply);
        assert.equal(qCalls, 1);

        const aC = T.createTxnAdapter({transport: 'ws', capabilities: caps, send: () => { cCalls++; return '{}'; }});
        assertFault(aC.confirm({planId: 'P17', requestId: 'U17', inputDigest: 'd1'}), 'change.confirm', 'TRANSPORT_UNAVAILABLE');
        assert.equal(cCalls, 0, 'confirm must NOT send when prewrite/opaque caps missing');
    }
    for (const cap of ['authenticated', 'sameOrigin', 'queryableResponse']) {
        const caps = Object.assign({}, queryOnlyCaps); delete caps[cap];
        let called = 0;
        const a = T.createTxnAdapter({transport: 'http', capabilities: caps, send: () => { called++; return '{}'; }});
        assertFault(a.query('U17'), 'change.query', 'TRANSPORT_UNAVAILABLE');
        assert.equal(called, 0);
    }

    // 6. HTTP and WS bridge to real Shell; query with only 3 caps works end-to-end; reply drop -> original-id query.
    const bridge = setupBridge('e2e');
    const wrapOut = JSON.parse(runShell(TXN_SH, 'change.preview', JSON.stringify(makePreviewReq('apply')), bridge.env).stdout);
    assert.equal(wrapOut.kind, 'response');
    function makeBridgeAdapter(transport, caps) {
        return T.createTxnAdapter({
            transport, capabilities: caps || goodCaps(),
            send: (rawJson, meta) => runShell(TXN_SH, meta.method, rawJson, bridge.env).stdout,
        });
    }
    const httpAd = makeBridgeAdapter('http');
    const wsAd = makeBridgeAdapter('ws');
    const cData = {planId: wrapOut.data.planId, requestId: 'U_HTTP_WS', inputDigest: wrapOut.data.inputDigest};
    const rHttp = httpAd.confirm(cData);
    assert.equal(rHttp.data.state, 'loaded');
    assert.deepEqual(httpAd.confirm(cData), rHttp);
    assert.equal(wsAd.query('U_HTTP_WS').data.state, 'loaded');
    // End-to-end query with prewriteIsolated/opaqueHandle missing against real Shell persisted record.
    const readOnlyAd = makeBridgeAdapter('http', {authenticated: true, sameOrigin: true, queryableResponse: true});
    assert.equal(readOnlyAd.query('U_HTTP_WS').data.state, 'loaded');
    assert.equal(readOnlyAd.confirm(cData).data.code, 'TRANSPORT_UNAVAILABLE');

    // Reply drop after server commit -> transport fault with query retry -> original query loaded once.
    const dropBridge = setupBridge('drop_reply');
    const planDrop = JSON.parse(runShell(TXN_SH, 'change.preview', JSON.stringify(makePreviewReq('apply')), dropBridge.env).stdout).data;
    let dropFirst = true, confirmSends = 0;
    const dropAd = T.createTxnAdapter({
        transport: 'ws', capabilities: goodCaps(),
        send: (rawJson, meta) => {
            const res = runShell(TXN_SH, meta.method, rawJson, dropBridge.env);
            if (meta.method === 'change.confirm') {
                confirmSends++;
                if (dropFirst) {
                    dropFirst = false;
                    throw new Error('CONNECTION_LOST_SECRET');
                }
            }
            return res.stdout;
        },
    });
    const dConfirm = dropAd.confirm({planId: planDrop.planId, requestId: 'U_DROP', inputDigest: planDrop.inputDigest});
    assertFault(dConfirm, 'change.confirm', 'TRANSPORT_UNAVAILABLE');
    assert.equal(dConfirm.data.retry, 'query');
    assert.equal(dConfirm.data.requestId, 'U_DROP');
    const qDrop = dropAd.query('U_DROP');
    assert.equal(qDrop.data.state, 'loaded');
    assert.equal(qDrop.data.loadedRevision, 13);
    assert.equal(confirmSends, 1, 'never auto-resend confirm after reply loss');
    assert.equal(JSON.parse(fs.readFileSync(path.join(dropBridge.txnDir, 'executor.json'), 'utf8')).runs, 1);

    // Cross-transport concurrent Promise duplicates: one execution, identical loaded receipts.
    const cbBridge = setupBridge('concurrent_js');
    const planCb = JSON.parse(runShell(TXN_SH, 'change.preview', JSON.stringify(makePreviewReq('apply')), cbBridge.env).stdout).data;
    function asyncShellAdapter(transport, busybox) {
        return T.createTxnAdapter({
            transport, capabilities: goodCaps(),
            send: (rawJson, meta) => new Promise((resolve, reject) => {
                const prefix = busybox && process.env.FSS_TEST_BUSYBOX ? [process.env.FSS_TEST_BUSYBOX, 'ash'] : ['sh'];
                const p = spawn(prefix[0], [...prefix.slice(1), TXN_SH, meta.method], {env: cbBridge.env});
                let buf = '';
                p.stdout.on('data', d => { buf += d; });
                p.on('error', reject);
                p.on('close', code => (code === 0 ? resolve(buf) : reject(new Error('rc ' + code))));
                p.stdin.end(rawJson);
            }),
        });
    }
    const both = await Promise.all([
        asyncShellAdapter('http', false).confirm({planId: planCb.planId, requestId: 'U_CROSS', inputDigest: planCb.inputDigest}),
        asyncShellAdapter('ws', true).confirm({planId: planCb.planId, requestId: 'U_CROSS', inputDigest: planCb.inputDigest}),
    ]);
    for (const b of both) assert.equal(b.data.state, 'loaded', JSON.stringify(b));
    assert.deepEqual(both[0].data, both[1].data);
    assert.equal(JSON.parse(fs.readFileSync(path.join(cbBridge.txnDir, 'executor.json'), 'utf8')).runs, 1);

    // Draft preservation on CONFLICT using PR1 session draft model.
    const cBridge = setupBridge('draft_keep');
    const session = FChange.createSession({
        schema: 2, snapshotId: 'R12', baseRevision: 12, epoch: EPOCH_R12,
        kv: Object.assign({}, makeKv(2), {ss_basic_dns_plan: '1'}),
        loadedKv: {ss_basic_dns_plan: '1'},
    });
    session.setDraftField('ss_basic_dns_plan', '2');
    const cHttp = makeBridgeAdapterFor(cBridge);
    function makeBridgeAdapterFor(br) {
        return T.createTxnAdapter({transport: 'http', capabilities: goodCaps(), send: (rawJson, meta) => runShell(TXN_SH, meta.method, rawJson, br.env).stdout});
    }
    const pvOut = JSON.parse(runShell(TXN_SH, 'change.preview', JSON.stringify(session.buildPreviewRequest('apply', {after: '2'})), cBridge.env).stdout).data;
    const moved = makeStoreDoc(2); moved.savedRevision = 13; moved.epoch.savedRevision = 13;
    fs.writeFileSync(cBridge.storePath, JSON.stringify(moved), {mode: 0o600});
    const cConflict = cHttp.confirm({planId: pvOut.planId, requestId: 'U_DRAFT', inputDigest: pvOut.inputDigest});
    assertFault(cConflict, 'change.confirm', 'CONFLICT');
    assert.equal(session.getDraftCount(), 1);
    assert.equal(session.listDrafts().length, 1);

    // 7. #92 view model state coverage.
    const savedOnlyVm = T.receiptViewModel(makeReceipt({
        state: 'saved_only', savedRevision: 13, loadedRevision: 12, runEpoch: 7,
        components: {dns: 'pending'}, nextAction: 'apply',
    }));
    assert.equal(savedOnlyVm.loadedVerified, false);
    assert.equal(savedOnlyVm.isLoaded, false);
    assert.equal(savedOnlyVm.autoApply, false);
    assert.equal(savedOnlyVm.applyEntry.visible, true);
    assert.ok(savedOnlyVm.versionsText.includes('13') && savedOnlyVm.versionsText.includes('12'));

    const oldRunningVm = T.receiptViewModel(makeReceipt({
        state: 'old_running', savedRevision: 13, loadedRevision: 12, guardState: 'unchanged',
        nextAction: 'apply', components: {dns: 'pending'}, failure: {code: 'LOAD_NOT_COMPLETED', path: 'loading'},
    }));
    assert.equal(oldRunningVm.loadedVerified, false);
    assert.equal(oldRunningVm.autoApply, false);
    assert.equal(oldRunningVm.guardState, 'unchanged');
    assert.ok(oldRunningVm.manualActions.includes('apply'));

    const protVm = T.receiptViewModel(makeReceipt({
        state: 'protected', savedRevision: 13, loadedRevision: null, guardState: 'active',
        rollback: 'unavailable', nextAction: 'reconcile', components: {dns: 'unknown'},
    }));
    assert.equal(protVm.loadedRevision, null);
    assert.equal(protVm.guardActive, true);
    assert.equal(protVm.reconcileEntry.visible, true);
    assert.equal(protVm.repairEntry.visible, true);
    assert.equal(protVm.autoRetry, false);
    assert.ok(protVm.versionsText.includes('未知'));

    const unkVm = T.receiptViewModel(makeReceipt({
        state: 'unknown', savedRevision: 14, loadedRevision: null, guardState: 'unknown',
        rollback: 'unavailable', nextAction: 'reconcile', components: {dns: 'unknown'},
    }));
    assert.equal(unkVm.loadedVerified, false);
    assert.equal(unkVm.reconcileEntry.visible, true);
    assert.ok(unkVm.manualActions.includes('reconcile'));

    const accVm = T.receiptViewModel(makeReceipt({
        state: 'accepted', savedRevision: 12, loadedRevision: 12, components: {dns: 'pending'}, nextAction: 'query',
    }));
    assert.equal(accVm.loadedVerified, false, 'accepted never treated as loaded');

    console.log('tests/fss4_txn.js: all checks passed');
}

// Issue #310 PR1 contract block. Existing runAll() above is untouched and must stay green.
// Env switches: FSS4_UX_FLOW_PR1_ONLY=1 runs only PR1 contract cases; FSS4_UX_FLOW_BASELINE_ONLY=1 runs only pre-existing checks.
async function runPr1UxFlowContract() {
    const H = require('./fixtures/fss4_ux_flow_pr1_helpers.js');
    const fixture = H.loadFixture();
    const cases = [];

    for (const c of fixture.receiptUserCases) {
        cases.push({
            id: c.id,
            fn: () => {
                assert.equal(typeof T.userStatusViewModel, 'function', 'public Fss4Txn.userStatusViewModel(input) is required for PR2');
                const vmOut = T.receiptViewModel(c.receipt);
                assert.ok(vmOut && vmOut.loadedVerified === (c.receipt.state === 'loaded'), 'existing receiptViewModel contract intact');
                H.assertUserView(vmOut.userView, c.expect, fixture, {receipt: c.receipt});
                const envVm = T.receiptViewModel({v: 1, method: 'change.query', kind: 'response', data: c.receipt});
                assert.deepEqual(envVm.userView, vmOut.userView, 'envelope and raw receipt must yield identical userView');
                assert.deepEqual(T.userStatusViewModel({receipt: c.receipt}), vmOut.userView,
                    'receiptViewModel.userView must equal userStatusViewModel({receipt})');
            },
        });
    }

    for (const c of fixture.faultUserCases) {
        cases.push({
            id: c.id,
            fn: () => {
                assert.equal(typeof T.userStatusViewModel, 'function', 'public Fss4Txn.userStatusViewModel(input) is required for PR2');
                const fvm = T.faultViewModel(c.envelope);
                assert.ok(fvm && fvm.kind === 'fault' && fvm.loadedVerified === false, 'existing faultViewModel safety intact');
                H.assertUserView(fvm.userView, c.expect, fixture, {faultData: c.envelope.data});
                const rvm = T.receiptViewModel(c.envelope);
                assert.deepEqual(rvm.userView, fvm.userView, 'receiptViewModel error envelope must delegate to same userView');
                assert.deepEqual(T.userStatusViewModel({fault: c.envelope.data}), fvm.userView,
                    'faultViewModel.userView must equal userStatusViewModel({fault})');
            },
        });
    }

    for (const c of fixture.contextUserCases) {
        cases.push({
            id: c.id,
            fn: () => {
                assert.equal(typeof T.userStatusViewModel, 'function', 'public Fss4Txn.userStatusViewModel(input) is required for PR2');
                H.assertUserView(T.userStatusViewModel(c.input), c.expect, fixture);
            },
        });
    }

    // New safety cases that already hold on baseline protocol view models (must stay green).
    cases.push({
        id: 'pr1-green-existing-nonloaded-safety-invariants',
        fn: () => {
            for (const c of fixture.receiptUserCases) {
                assert.equal(T.validateReceipt(c.receipt, null), true, 'fixture receipt must pass strict validator');
                const vmOut = T.receiptViewModel(c.receipt);
                assert.equal(vmOut.autoApply, false);
                assert.equal(vmOut.autoRetry, false);
                if (c.receipt.state !== 'loaded') {
                    assert.equal(vmOut.loadedVerified, false, 'non-loaded receipt never marked loadedVerified');
                    assert.equal(vmOut.isLoaded, false);
                }
            }
        },
    });
    cases.push({
        id: 'pr1-green-existing-fault-draft-kept-invariants',
        fn: () => {
            for (const c of fixture.faultUserCases) {
                const fvm = T.faultViewModel(c.envelope);
                assert.equal(fvm.draftKept, true);
                assert.equal(fvm.loadedVerified, false);
                assert.equal(fvm.autoApply, false);
                assert.equal(fvm.autoRetry, false);
            }
        },
    });

    cases.push({
        id: 'pr2-review-success-requires-verified-dns-components',
        fn: () => {
            const fullVerified = {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'};
            const good = makeReceipt({state: 'loaded', savedRevision: 13, loadedRevision: 13, components: fullVerified, nextAction: 'none'});
            H.assertUserView(T.userStatusViewModel({receipt: good}), {
                state: 'success', message: fixture.copy.success, primaryAction: fixture.actions.viewResult, loadSavedCount: 0,
            }, fixture, {receipt: good});

            const insufficient = [
                {dns: 'verified'},
                {dns: 'verified', udp: 'verified'},
                {dns: 'verified', udp: 'verified', tcp: 'verified'},
                {dns: 'unchanged', udp: 'verified', tcp: 'verified', query: 'verified'},
            ];
            for (const comps of insufficient) {
                const r = makeReceipt({state: 'loaded', savedRevision: 13, loadedRevision: 13, components: comps, nextAction: 'none'});
                assert.equal(T.validateReceipt(r, null), true, 'schema-valid loaded receipt used as evidence boundary probe');
                const vm = T.receiptViewModel(r);
                assert.deepEqual(T.userStatusViewModel({receipt: r}), vm.userView, 'pure seam consistency for insufficient components');
                assert.equal(vm.userView.state, 'clean', 'incomplete component evidence must not yield success');
                assert.equal(vm.userView.message, fixture.copy.cleanUnverified, 'insufficient evidence must say unverified');
                assert.equal(H.countLoadSavedActions(vm.userView, fixture), 0);
                assert.equal(vm.userView.primaryAction.id, 'view_plan');
            }
            const proofFailed = T.userStatusViewModel({receipt: good, loadedVerified: false});
            assert.equal(proofFailed.state, 'clean');
            assert.equal(proofFailed.message, fixture.copy.cleanUnverified);

            const eqVerNoEv = T.userStatusViewModel({draftCount: 0, hasTask: false, savedRevision: 12, loadedRevision: 12, runtimeEvidenceVerified: false, savedLoadedDiffTrusted: false});
            assert.equal(eqVerNoEv.state, 'clean');
            assert.equal(eqVerNoEv.message, fixture.copy.cleanUnverified, 'equal revisions without runtimeEvidenceVerified must be unverified');
            const withEv = T.userStatusViewModel({draftCount: 0, hasTask: false, savedRevision: 12, loadedRevision: 12, runtimeEvidenceVerified: true, savedLoadedDiffTrusted: false});
            assert.equal(withEv.message, fixture.copy.clean);
        },
    });

    cases.push({
        id: 'pr2-review-old-running-apply-saved-trusted-diff-only',
        fn: () => {
            const cases2 = [
                {savedRevision: 12, loadedRevision: 12, rollback: 'not_required', wantApply: false},
                {savedRevision: 13, loadedRevision: null, rollback: 'not_required', wantApply: false},
                {savedRevision: 13, loadedRevision: 12, rollback: 'not_required', wantApply: true},
            ];
            for (const x of cases2) {
                const r = makeReceipt({
                    state: 'old_running', savedRevision: x.savedRevision, loadedRevision: x.loadedRevision,
                    rollback: x.rollback, components: {dns: 'pending'}, nextAction: 'apply',
                    failure: {code: 'LOAD_NOT_COMPLETED', path: 'loading'},
                });
                const uv = T.userStatusViewModel({receipt: r});
                assert.deepEqual(T.receiptViewModel(r).userView, uv, 'receiptViewModel shares gated old_running userView');
                if (x.wantApply) {
                    H.assertUserView(uv, {
                        state: 'saved_only', message: fixture.copy.savedOnly, primaryAction: fixture.actions.applySaved,
                        loadSavedCount: 1, autoQuery: false, manualQueryRequired: false,
                    }, fixture, {receipt: r});
                } else {
                    assert.equal(H.countLoadSavedActions(uv, fixture), 0, 'saved==loaded or loaded=null must not offer apply_saved: ' + JSON.stringify(x));
                    assert.notEqual(uv.primaryAction.id, 'apply_saved');
                    assert.equal(uv.message, fixture.copy.cleanUnverified);
                    for (const s of uv.secondaryActions) assert.notEqual(s.id, 'apply_saved');
                }
            }
            for (const revs of [{s: 13, l: 12}, {s: 12, l: 12}, {s: 13, l: null}]) {
                const r = makeReceipt({
                    state: 'old_running', savedRevision: revs.s, loadedRevision: revs.l,
                    rollback: 'restored', components: {dns: 'restored'}, nextAction: 'apply',
                    failure: {code: 'HOT_RELOAD_FALLBACK', path: 'reload'},
                });
                H.assertUserView(T.userStatusViewModel({receipt: r}), {
                    state: 'rolled_back', message: fixture.copy.rolledBack, loadSavedCount: 0,
                }, fixture, {receipt: r});
            }
            const so = makeReceipt({
                state: 'saved_only', savedRevision: 13, loadedRevision: 12,
                components: {dns: 'pending'}, nextAction: 'apply',
            });
            assert.equal(T.userStatusViewModel({receipt: so}).primaryAction.id, 'apply_saved');
        },
    });

    return H.runNamedSuite('fss4_txn.js', cases, c => c.fn());
}

const PR1_ONLY = process.env.FSS4_UX_FLOW_PR1_ONLY === '1';
const BASELINE_ONLY = process.env.FSS4_UX_FLOW_BASELINE_ONLY === '1';

(async () => {
    if (!PR1_ONLY) {
        await runAll();
        console.log('BASELINE_OK tests/fss4_txn.js all pre-existing assertions passed');
    }
    if (!BASELINE_ONLY) {
        const summary = await runPr1UxFlowContract();
        const totals = require('./fixtures/fss4_ux_flow_pr1_helpers.js').summarizeSuites([summary]);
        if (totals.red > 0) process.exitCode = 1;
    }
})().catch(err => {
    console.error('UNEXPECTED_SUITE_FAILURE', err);
    process.exitCode = 1;
}).finally(() => {
    fs.rmSync(tmpDir, {recursive: true, force: true});
});

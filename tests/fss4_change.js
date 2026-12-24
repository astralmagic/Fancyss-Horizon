// Node tests for fancyss/res/fss4-change.js and its end-to-end bridge to ss_fss4_change.sh (Issue #107 PR 1).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-change.js');
const SCRIPT_PATH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_change.sh');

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
const PLAN_KEYS = ['baseRevision', 'epoch', 'op', 'scope', 'changes', 'planId', 'inputDigest', 'effects', 'untouched', 'snapshotId', 'expiresAt', 'ttlSec'];

function loadModuleInCleanVm() {
    global.push_data = () => { throw new Error('legacy push_data invoked'); };
    global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
    const globalsType = vm.runInThisContext('typeof module + "|" + typeof require');
    assert.equal(globalsType, 'undefined|undefined', 'VM global scope must have no CommonJS module/require');
    vm.runInThisContext(fs.readFileSync(MODULE_PATH, 'utf8'), {filename: MODULE_PATH});
    const loaded = globalThis.Fss4Change;
    delete globalThis.Fss4Change;
    delete global.push_data;
    delete global.dummy_script;
    assert.ok(loaded && typeof loaded.createSession === 'function', 'Fss4Change must attach to globalThis');
    return loaded;
}

const F = loadModuleInCleanVm();
const FCommonJs = require(MODULE_PATH);
assert.equal(typeof FCommonJs.createSession, 'function');
assert.deepEqual(Array.from(F.TRANSPORT_CAPABILITIES), [
    'authenticated', 'sameOrigin', 'opaqueHandle', 'queryableResponse', 'prewriteIsolated',
]);

function makeKv(schema) {
    const kv = {
        ss_basic_mode: '7',
        ss_basic_dns_plan: '1',
        ss_basic_shunt_default_node: '2',
        ss_basic_shunt_default_dialer_node: '',
        ss_basic_proxy_ipv6_node: '2',
    };
    if (schema === 2) {
        kv.fss_node_current = '2';
        kv.fss_node_failover_backup = '8';
        kv.fss_node_order = '2,8,41';
    } else {
        kv.ssconf_basic_node = '2';
        kv.ss_failover_s4_3 = '8';
    }
    return kv;
}

function makeSnapshot(schema, overrides = {}) {
    const base = {
        schema,
        snapshotId: 'R12',
        baseRevision: 12,
        epoch: structuredClone(EPOCH_R12),
        kv: makeKv(schema),
        loadedKv: {ss_basic_dns_plan: '1'},
    };
    return Object.assign(base, overrides);
}

function makeStoreDoc(schema) {
    return {
        schema,
        snapshotId: 'R12',
        savedRevision: 12,
        loadedRevision: 12,
        epoch: structuredClone(EPOCH_R12),
        kv: makeKv(schema),
        loadedKv: {ss_basic_dns_plan: '1'},
    };
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-change-js-'));
const storePaths = {};
for (const schema of [1, 2]) {
    const p = path.join(tmpDir, `mock-store-s${schema}.json`);
    fs.writeFileSync(p, JSON.stringify(makeStoreDoc(schema)), {mode: 0o600});
    storePaths[schema] = p;
}

function runShell(rawJson, schema, opts = {}) {
    const useBusybox = Boolean(opts.busybox && process.env.FSS_TEST_BUSYBOX);
    const prefix = useBusybox ? [process.env.FSS_TEST_BUSYBOX, 'ash'] : ['sh'];
    const cmd = [...prefix, SCRIPT_PATH, opts.cliArg || 'change.preview'];
    const env = Object.assign({}, process.env, {FSS4_MOCK_STORE_FILE: opts.storePath || storePaths[schema]}, opts.env || {});
    if (process.env.FSS4_BUSYBOX_APPLETS === '1' && process.env.FSS4_BUSYBOX_APPLET_DIR) {
        env.PATH = process.env.FSS4_BUSYBOX_APPLET_DIR + ':' + env.PATH;
    }
    const proc = spawnSync(cmd[0], cmd.slice(1), {input: rawJson, encoding: 'utf8', env, timeout: 60000});
    assert.equal(proc.status, 0, `shell exited ${proc.status}: ${proc.stderr}\n${proc.stdout}`);
    assert.equal(proc.stderr, '', `unexpected stderr: ${proc.stderr}`);
    return proc.stdout;
}

function goodCaps() {
    return {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};
}

function makeBridgeAdapter(transportName, schema, extra = {}) {
    const calls = [];
    const adapter = F.createPreviewAdapter({
        transport: transportName,
        capabilities: extra.capabilities || goodCaps(),
        send: (rawJson, meta) => {
            calls.push({rawJson, meta});
            if (extra.onSend) return extra.onSend(rawJson, meta, calls.length);
            return runShell(rawJson, schema, extra.shellOpts || {});
        },
    });
    return {adapter, calls};
}

function adapterWithReply(reply) {
    return F.createPreviewAdapter({transport: 'http', capabilities: goodCaps(), send: () => reply});
}

function assertFaultEnvelope(out, expectedCode) {
    assert.equal(out.v, 1);
    assert.equal(out.method, 'change.preview');
    assert.equal(out.kind, 'error');
    assert.deepEqual(Object.keys(out.data).sort(), [...FAULT_KEYS].sort());
    assert.equal(out.data.code, expectedCode, JSON.stringify(out));
    assert.equal(out.data.writes, 0);
    assert.equal(out.data.requestId, null);
    assert.ok(typeof out.data.code === 'string' && out.data.code.length > 0);
    assert.ok(typeof out.data.path === 'string' && out.data.path.length > 0);
    assert.ok(typeof out.data.retry === 'string' && out.data.retry.length > 0);
}

async function runAll() {
    // 1. Select B=8 then cancel for both schemas; selector and editor copy return to A=2.
    for (const schema of [1, 2]) {
        const session = F.createSession(makeSnapshot(schema));
        const sysField = schema === 2 ? 'fss_node_current' : 'ssconf_basic_node';
        assert.equal(session.getSelectorValue('system'), '2');
        assert.equal(session.getSelectorValue('fallback'), '2');
        assert.equal(session.getDraftCount(), 0);

        session.beginEditor('system');
        session.selectNode('8');
        assert.equal(session.getSelectorValue('system'), '8');
        assert.equal(session.getEditorCopy().selection, '8');
        assert.equal(session.getSavedSnapshot().kv[sysField], '2');
        assert.equal(session.getDraftCount(), 0);
        assert.equal(session.cancelEditor(), true);
        assert.equal(session.getSelectorValue('system'), '2');
        const edAfter = session.getEditorCopy();
        assert.equal(edAfter.open, false);
        assert.equal(edAfter.selection, '2');
        assert.equal(edAfter.values[sysField], '2');

        session.beginEditor('fallback');
        session.selectNode('8');
        assert.equal(session.getSelectorValue('fallback'), '8');
        session.cancelEditor();
        assert.equal(session.getSelectorValue('fallback'), '2');

        session.setDraftField('ss_basic_proxy_ipv6_node', '41');
        session.setDraftField('ss_basic_dns_plan', '2');
        const reqSave = session.buildPreviewRequest('save');
        assert.deepEqual(Object.keys(reqSave), ['v', 'method', 'kind', 'data']);
        assert.deepEqual(reqSave.data.changes, [{field: 'ss_basic_dns_plan', before: '1', after: '2'}]);
        assert.deepEqual(reqSave.data.scope, ['dns.plan']);
        const wire = JSON.stringify(reqSave);
        for (const forbidden of ['ssconf_basic_node', 'fss_node_current', 'ss_basic_shunt_default_node', 'dialer', 'ss_basic_proxy_ipv6_node', 'focus', 'dummy_script']) {
            assert.ok(!wire.includes(forbidden), `preview wire must not carry ${forbidden}: ${wire}`);
        }

        for (const transport of ['http', 'ws']) {
            const {adapter} = makeBridgeAdapter(transport, schema);
            const saveOut = adapter.preview(reqSave);
            assert.equal(saveOut.kind, 'response', JSON.stringify(saveOut));
            const plan = saveOut.data;
            assert.deepEqual(Object.keys(plan).sort(), [...PLAN_KEYS].sort());
            assert.deepEqual(plan.changes, [{field: 'ss_basic_dns_plan', before: '1', after: '2'}]);
            assert.deepEqual(plan.effects, []);
            assert.deepEqual(plan.untouched, ['nodes', 'fallback', 'profiles', 'businessIPv6']);
            assert.equal(plan.ttlSec, 300);
            assert.equal(plan.expiresAt, null);
            assert.equal(plan.planId, 'P' + plan.inputDigest);

            const applyOut = adapter.preview(session.buildPreviewRequest('apply'));
            assert.equal(applyOut.kind, 'response');
            assert.deepEqual(applyOut.data.effects, ['reload_dns', 'verify_udp_tcp', 'verify_query']);
            assert.notEqual(applyOut.data.planId, plan.planId);

            let httpRaw, wsRaw;
            const reqCopy = session.buildPreviewRequest('apply');
            makeBridgeAdapter('http', schema, {onSend: raw => { httpRaw = raw; return JSON.stringify(applyOut); }}).adapter.preview(reqCopy);
            makeBridgeAdapter('ws', schema, {onSend: raw => { wsRaw = raw; return applyOut; }}).adapter.preview(reqCopy);
            assert.equal(httpRaw, wsRaw);
        }
    }

    // 2. IPv6=41 draft survives node editor cancel and returns to zero when reverted to saved value.
    for (const schema of [1, 2]) {
        const session = F.createSession(makeSnapshot(schema));
        session.setDraftField('ss_basic_proxy_ipv6_node', '41');
        assert.equal(session.getDraftCount(), 1);
        assert.equal(session.getSelectorValue('ipv6'), '41');
        session.beginEditor('system');
        session.selectNode('8');
        session.cancelEditor();
        assert.equal(session.getDraftCount(), 1);
        assert.equal(session.getSelectorValue('ipv6'), '41');
        assert.equal(session.getSelectorValue('system'), '2');

        session.setDraftField('ss_basic_dns_plan', '2');
        assert.equal(session.getDraftCount(), 2);
        assert.equal(session.revertDraft('ss_basic_dns_plan'), true);
        assert.equal(session.getDraftCount(), 1);
        session.setDraftField('ss_basic_proxy_ipv6_node', '2');
        assert.equal(session.getDraftCount(), 0);
    }

    // 3. Pure apply of saved-but-not-loaded DNS via loadedKv; empty changes apply is sent to server.
    for (const schema of [1, 2]) {
        const kv = makeKv(schema);
        kv.ss_basic_dns_plan = '2';
        const loadedKv = Object.assign({}, kv, {ss_basic_dns_plan: '1'});
        const epoch = Object.assign({}, EPOCH_R12, {savedRevision: 13, loadedRevision: 12});
        const storeDoc = {
            schema, snapshotId: 'R12', savedRevision: 13, loadedRevision: 12, epoch, kv, loadedKv,
        };
        const storePath = path.join(tmpDir, `pure-apply-s${schema}.json`);
        fs.writeFileSync(storePath, JSON.stringify(storeDoc), {mode: 0o600});

        const session = F.createSession(makeSnapshot(schema, {baseRevision: 13, epoch, kv, loadedKv}));
        assert.equal(session.hasSavedLoadedDnsDiff(), true);
        assert.equal(session.getLoadedValue('ss_basic_dns_plan'), '1');

        const reqApply = session.buildPreviewRequest('apply');
        assert.deepEqual(reqApply.data.changes, []);
        const pair = makeBridgeAdapter('http', schema, {shellOpts: {storePath}});
        const planOut = pair.adapter.preview(reqApply);
        assert.equal(planOut.kind, 'response', JSON.stringify(planOut));
        assert.equal(planOut.data.baseRevision, 13);
        assert.deepEqual(planOut.data.changes, []);
        assert.deepEqual(planOut.data.effects, ['reload_dns', 'verify_udp_tcp', 'verify_query']);
        assert.deepEqual(planOut.data.untouched, ['nodes', 'fallback', 'profiles', 'businessIPv6']);
        assert.equal(pair.calls.length, 1, 'empty-changes apply must reach server');

        // Same session save with empty changes returns NO_CHANGE fault from server.
        const saveOut = pair.adapter.preview(session.buildPreviewRequest('save'));
        assertFaultEnvelope(saveOut, 'NO_CHANGE');

        // When saved and loaded DNS are equal, pure apply returns NO_CHANGE.
        const sameDoc = Object.assign({}, storeDoc, {loadedKv: Object.assign({}, kv, {ss_basic_dns_plan: '2'})});
        const samePath = path.join(tmpDir, `pure-apply-same-s${schema}.json`);
        fs.writeFileSync(samePath, JSON.stringify(sameDoc), {mode: 0o600});
        const sameSession = F.createSession(makeSnapshot(schema, {baseRevision: 13, epoch, kv, loadedKv: sameDoc.loadedKv}));
        assert.equal(sameSession.hasSavedLoadedDnsDiff(), false);
        const pairSame = makeBridgeAdapter('http', schema, {shellOpts: {storePath: samePath}});
        assertFaultEnvelope(pairSame.adapter.preview(sameSession.buildPreviewRequest('apply')), 'NO_CHANGE');

        // Redundant 2->2 entry with saved=2 != loaded=1 yields apply Plan (loaded differs); save or loaded==saved is NO_CHANGE.
        const reqRedundant = session.buildPreviewRequest('apply');
        reqRedundant.data.changes = [{field: 'ss_basic_dns_plan', before: '2', after: '2'}];
        const redOut = pair.adapter.preview(reqRedundant);
        assert.equal(redOut.kind, 'response', JSON.stringify(redOut));
        assert.deepEqual(redOut.data.changes, [{field: 'ss_basic_dns_plan', before: '2', after: '2'}]);
        assert.deepEqual(redOut.data.effects, ['reload_dns', 'verify_udp_tcp', 'verify_query']);
        assert.deepEqual(redOut.data.untouched, ['nodes', 'fallback', 'profiles', 'businessIPv6']);
        assert.equal(redOut.data.baseRevision, 13);

        const reqRedundantSave = session.buildPreviewRequest('save');
        reqRedundantSave.data.changes = [{field: 'ss_basic_dns_plan', before: '2', after: '2'}];
        assertFaultEnvelope(pair.adapter.preview(reqRedundantSave), 'NO_CHANGE');

        const reqSameRed = sameSession.buildPreviewRequest('apply');
        reqSameRed.data.changes = [{field: 'ss_basic_dns_plan', before: '2', after: '2'}];
        assertFaultEnvelope(pairSame.adapter.preview(reqSameRed), 'NO_CHANGE');
    }

    // 4. Transport probe capabilities missing -> TRANSPORT_UNAVAILABLE, writes=0, send not invoked.
    for (const cap of F.TRANSPORT_CAPABILITIES) {
        for (const badValue of [false, undefined, null, 'true', 1]) {
            const caps = goodCaps();
            caps[cap] = badValue;
            if (badValue === undefined) delete caps[cap];
            const probe = F.probeTransport({transport: 'ws', capabilities: caps});
            assert.equal(probe.ok, false);
            assert.equal(probe.code, 'TRANSPORT_UNAVAILABLE');
            assert.equal(probe.writes, 0);
            assert.equal(probe.readAllowed, true);
            assertFaultEnvelope(probe.error, 'TRANSPORT_UNAVAILABLE');
            const pair = makeBridgeAdapter('ws', 2, {capabilities: caps});
            assertFaultEnvelope(pair.adapter.preview(F.makeRequest({})), 'TRANSPORT_UNAVAILABLE');
            assert.equal(pair.calls.length, 0);
        }
    }

    // 5. JS local rejection must match Shell fault semantics byte-for-byte and never call send.
    const baseSession = F.createSession(makeSnapshot(2));
    const mk = (fn) => { const d = baseSession.buildPreviewData('save', {after: '2'}); fn(d); return {v: 1, method: 'change.preview', kind: 'request', data: d}; };
    const localRejectCases = [
        mk(d => { d.scope = ['profile:A']; }),
        mk(d => { d.scope = ['dns.plan', 'profile:A']; }),
        mk(d => { d.scope = []; }),
        mk(d => { d.scope = 5; }),
        mk(d => { d.changes[0].field = 'ss_basic_shunt_default_node'; }),
        mk(d => { d.changes = [d.changes[0], structuredClone(d.changes[0])]; }),
        mk(d => { d.changes = [d.changes[0], {field: 'ss_basic_mode', before: '7', after: '2'}]; }),
        mk(d => { d.changes = [d.changes[0], {field: 'ss_basic_dns_plan', before: '1', after: '2'}, {field: 'ss_basic_dns_plan', before: '1', after: '1'}]; }),
        mk(d => { d.changes[0].after = '3'; }),
        mk(d => { d.changes[0].after = 2; }),
        mk(d => { d.changes[0].after = null; }),
        mk(d => { d.inputHandle = 'abc\n'; }),
        mk(d => { d.inputHandle = '.'; }),
        mk(d => { d.inputHandle = '..'; }),
        mk(d => { d.grantId = 'abc\n'; }),
        mk(d => { d.grantId = '.'; }),
        mk(d => { d.grantId = '..'; }),
        mk(d => { d.grantId = 'a'.repeat(129); }),
        mk(d => { delete d.scope; }),
        mk(d => { d.unknownField = 1; }),
        (() => { const r = mk(() => {}); r.v = 2; return r; })(),
        (() => { const r = mk(() => {}); r.method = 'change.confirm'; return r; })(),
        (() => { const r = mk(() => {}); r.kind = 'response'; return r; })(),
        (() => { const r = mk(() => {}); r.extra = 1; return r; })(),
    ];
    for (const req of localRejectCases) {
        const pair = makeBridgeAdapter('http', 2);
        const localOut = pair.adapter.preview(req);
        assert.equal(pair.calls.length, 0, `local rejection must not call send: ${JSON.stringify(req)}`);
        const shellOut = JSON.parse(runShell(JSON.stringify(req), 2));
        assert.deepEqual(localOut, shellOut, `JS local fault must match Shell fault for ${JSON.stringify(req)}`);
        assertFaultEnvelope(localOut, localOut.data.code);
    }

    // 6. Strict response validation and request correlation.
    const sessionForPlan = F.createSession(makeSnapshot(2));
    const reqSave2 = sessionForPlan.buildPreviewRequest('save', {after: '2'});
    const validSaveOut = makeBridgeAdapter('http', 2).adapter.preview(reqSave2);
    assert.equal(validSaveOut.kind, 'response');
    const validApplyOut = makeBridgeAdapter('http', 2).adapter.preview(sessionForPlan.buildPreviewRequest('apply', {after: '2'}));
    assert.equal(validApplyOut.kind, 'response');

    assert.deepEqual(adapterWithReply(JSON.stringify(validSaveOut)).preview(reqSave2), validSaveOut);
    assert.deepEqual(adapterWithReply(validApplyOut).preview(sessionForPlan.buildPreviewRequest('apply', {after: '2'})), validApplyOut);
    const withExpiry = structuredClone(validSaveOut);
    withExpiry.data.expiresAt = '2026-12-22T07:05:00Z';
    assert.deepEqual(adapterWithReply(withExpiry).preview(reqSave2), withExpiry);

    const badPlans = [];
    function addBadPlan(label, mut) {
        const copyPlan = structuredClone(validSaveOut);
        mut(copyPlan.data, copyPlan);
        badPlans.push([label, copyPlan]);
    }
    addBadPlan('request save response apply', d => { d.op = 'apply'; d.effects = ['reload_dns', 'verify_udp_tcp', 'verify_query']; });
    addBadPlan('another request Plan apply sent for save', (_, root) => { Object.assign(root, structuredClone(validApplyOut)); });
    addBadPlan('baseRevision mismatch', d => { d.baseRevision = 13; });
    addBadPlan('epoch mismatch', d => { d.epoch.bootId = 'B2'; });
    addBadPlan('epoch missing field', d => { delete d.epoch.wanEpoch; });
    addBadPlan('scope mismatch', d => { d.scope = ['other']; });
    addBadPlan('changes mismatch after', d => { d.changes[0].after = '1'; });
    addBadPlan('changes extra item', d => { d.changes.push({field: 'ss_basic_dns_plan', before: '1', after: '2'}); });
    addBadPlan('save with apply effects', d => { d.effects = ['reload_dns', 'verify_udp_tcp', 'verify_query']; });
    const applyWithEmptyEffects = structuredClone(validApplyOut);
    applyWithEmptyEffects.data.effects = [];
    assertFaultEnvelope(adapterWithReply(applyWithEmptyEffects).preview(sessionForPlan.buildPreviewRequest('apply', {after: '2'})), 'INVALID_RESPONSE');
    addBadPlan('untouched reordered', d => { d.untouched = ['fallback', 'nodes', 'profiles', 'businessIPv6']; });
    addBadPlan('untouched missing businessIPv6', d => { d.untouched = ['nodes', 'fallback', 'profiles']; });
    addBadPlan('snapshotId empty', d => { d.snapshotId = ''; });
    addBadPlan('snapshotId newline', d => { d.snapshotId = 'R12\n'; });
    addBadPlan('ttlSec 299', d => { d.ttlSec = 299; });
    addBadPlan('ttlSec string', d => { d.ttlSec = '300'; });
    addBadPlan('expiresAt bad month', d => { d.expiresAt = '2026-13-22T07:05:00Z'; });
    addBadPlan('expiresAt trailing newline', d => { d.expiresAt = '2026-12-22T07:05:00Z\n'; });
    addBadPlan('expiresAt non-utc', d => { d.expiresAt = '2026-12-22 07:05:00'; });
    addBadPlan('inputDigest uppercase', d => { d.inputDigest = d.inputDigest.toUpperCase(); d.planId = 'P' + d.inputDigest; });
    addBadPlan('planId not P+digest', d => { d.planId = 'Q' + d.inputDigest; });
    addBadPlan('planId mismatching digest', d => { d.planId = 'P' + '0'.repeat(64); });
    addBadPlan('extra plan key', d => { d.extra = 1; });
    addBadPlan('missing plan key', d => { delete d.snapshotId; });

    for (const [label, payload] of badPlans) {
        const out = adapterWithReply(payload).preview(reqSave2);
        assertFaultEnvelope(out, 'INVALID_RESPONSE');
        assert.equal(out.data.path, 'response', label);
    }
    // Pure-apply Plan (changes: []) is only valid for a request with the same empty changes and epoch.
    assertFaultEnvelope(adapterWithReply(validApplyOut).preview(reqSave2), 'INVALID_RESPONSE');

    // Error envelope strict validation: server CONFLICT fault accepted, malformed rejected.
    const forgedReq = structuredClone(reqSave2);
    forgedReq.data.changes[0].before = '2';
    const realConflict = makeBridgeAdapter('http', 2).adapter.preview(forgedReq);
    assert.equal(realConflict.kind, 'error');
    assert.deepEqual(adapterWithReply(JSON.stringify(realConflict)).preview(reqSave2), realConflict);

    const badFaults = [
        d => { d.writes = 99; },
        d => { d.writes = '0'; },
        d => { d.requestId = 'U17'; },
        d => { d.code = ''; },
        d => { d.path = ''; },
        d => { d.retry = ''; },
        d => { d.code = null; },
        d => { d.extra = true; },
        d => { delete d.expected; },
    ];
    for (const mut of badFaults) {
        const f = structuredClone(realConflict);
        mut(f.data);
        assertFaultEnvelope(adapterWithReply(f).preview(reqSave2), 'INVALID_RESPONSE');
    }
    for (const badRaw of [
        'not json',
        '{"v":1,"v":1,"method":"change.preview","kind":"error","data":{}}',
        JSON.stringify(Object.assign({}, realConflict, {method: 'snapshot.read'})),
        JSON.stringify(Object.assign({}, realConflict, {v: 2})),
        JSON.stringify(Object.assign({}, realConflict, {kind: 'unknown'})),
        null,
        123,
    ]) {
        assertFaultEnvelope(adapterWithReply(badRaw).preview(reqSave2), 'INVALID_RESPONSE');
    }

    // send synchronous throw and Promise rejection become TRANSPORT_UNAVAILABLE Fault without exception text.
    const throwAdapter = F.createPreviewAdapter({
        transport: 'http',
        capabilities: goodCaps(),
        send: () => { throw new Error('SYNC_SECRET_LEAK_42'); },
    });
    const syncFault = throwAdapter.preview(reqSave2);
    assertFaultEnvelope(syncFault, 'TRANSPORT_UNAVAILABLE');
    assert.ok(!JSON.stringify(syncFault).includes('SYNC_SECRET_LEAK_42'));

    const rejectAdapter = F.createPreviewAdapter({
        transport: 'ws',
        capabilities: goodCaps(),
        send: () => Promise.reject(new Error('ASYNC_SECRET_LEAK_99')),
    });
    const rejFault = await rejectAdapter.preview(reqSave2);
    assertFaultEnvelope(rejFault, 'TRANSPORT_UNAVAILABLE');
    assert.ok(!JSON.stringify(rejFault).includes('ASYNC_SECRET_LEAK_99'));
    const cbFault = await new Promise(resolve => rejectAdapter.preview(reqSave2, (err, val) => resolve(val)));
    assertFaultEnvelope(cbFault, 'TRANSPORT_UNAVAILABLE');

    const promiseWrongPlan = F.createPreviewAdapter({
        transport: 'ws',
        capabilities: goodCaps(),
        send: () => Promise.resolve(JSON.stringify(validApplyOut)),
    });
    assertFaultEnvelope(await promiseWrongPlan.preview(reqSave2), 'INVALID_RESPONSE');

    // No-diff 1-element after==before: forwarded to server and server NO_CHANGE fault accepted by adapter.
    const rNoDiff = makeBridgeAdapter('http', 2).adapter.preview(makeRequestData({changes: [{field: 'ss_basic_dns_plan', before: '1', after: '1'}]}));
    assertFaultEnvelope(rNoDiff, 'NO_CHANGE');

    // Clock fixture and pure duplicate scanner checks (including __proto__ & missing ss_basic_dns_plan).
    const clockOut = JSON.parse(runShell(JSON.stringify(reqSave2), 2, {env: {FSS4_PREVIEW_NOW_EPOCH: '1790000000'}}));
    assert.equal(clockOut.data.expiresAt, '2026-09-21T14:18:20Z');
    assert.equal(F.hasDuplicateJsonKey('{"\\u0061":1,"a":2}'), true);
    assert.equal(F.hasDuplicateJsonKey('{"k":"a","a":1}'), false);
    assert.equal(F.hasDuplicateJsonKey('{"__proto__":1,"__proto__":2}'), true);
    assert.equal(F.hasDuplicateJsonKey('{"__proto__":1,"a":2}'), false);
    assert.equal(F.hasDuplicateJsonKey('{bad'), true);

    const missingDnsKv = makeKv(2);
    delete missingDnsKv.ss_basic_dns_plan;
    const missingDnsSession = F.createSession(makeSnapshot(2, {kv: missingDnsKv, loadedKv: {ss_basic_dns_plan: '1'}}));
    assert.equal(missingDnsSession.hasSavedLoadedDnsDiff(), false);
    assert.deepEqual(missingDnsSession.buildPreviewData('apply').changes, []);
    const missingDnsDiffSession = F.createSession(makeSnapshot(2, {kv: missingDnsKv, loadedKv: {ss_basic_dns_plan: '2'}}));
    assert.equal(missingDnsDiffSession.hasSavedLoadedDnsDiff(), true);
    assert.deepEqual(missingDnsDiffSession.buildPreviewData('apply').changes, []);

    // BusyBox ash execution matches sh when requested.
    if (process.env.FSS_TEST_BUSYBOX) {
        assert.deepEqual(JSON.parse(runShell(JSON.stringify(reqSave2), 2, {busybox: true})), validSaveOut);
    }

    console.log('tests/fss4_change.js: all checks passed');
}

function makeRequestData(overrides) {
    return {
        v: 1,
        method: 'change.preview',
        kind: 'request',
        data: Object.assign({
            baseRevision: 12,
            epoch: structuredClone(EPOCH_R12),
            op: 'apply',
            scope: ['dns.plan'],
            changes: [{field: 'ss_basic_dns_plan', before: '1', after: '2'}],
            inputHandle: null,
            grantId: null,
        }, overrides),
    };
}

runAll().catch(err => {
    console.error(err);
    process.exitCode = 1;
}).finally(() => {
    fs.rmSync(tmpDir, {recursive: true, force: true});
});

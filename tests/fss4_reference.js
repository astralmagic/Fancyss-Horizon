// Node tests for fancyss/res/fss4-reference.js (#89 precheck model parity, gate state machine, draft safety).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MOD_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-reference.js');
const SHELL_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_ref_lifecycle.sh');
const F = require(MOD_PATH);

global.push_data = () => { throw new Error('legacy push_data must not be invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script must not be invoked'); };

let passed = 0, failed = 0;
function test(name, fn) {
    try {
        fn();
        passed++;
        console.log('ok - ' + name);
    } catch (e) {
        failed++;
        console.error('FAIL - ' + name);
        console.error(e && e.stack || e);
    }
}

function b64(obj) { return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64'); }
const EPOCH = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'r1', capabilityDigest: 'c1'};

// Synthetic precheck result builder for gate state machine tests.
function synthResult(opts) {
    opts = opts || {};
    const loadedUnknown = !!opts.loadedUnknown;
    const phase = opts.phase || (loadedUnknown ? 'loaded_unknown' : (opts.canConfirm ? 'ready_preview' : 'blocked'));
    const details = (opts.impacts || []).map(i => ({
        view: i.view || 'saved', owner: i.owner || 'video', role: i.role || 'service', family: i.family || '4',
        slotKey: (i.owner || 'video') + '|' + (i.role || 'service') + '|' + (i.family || '4'),
        status: i.status || 'blocked', reason: i.reason || 'IN_USE',
        repairLocation: {refPath: 'refs.' + (i.owner || 'video') + '.service.4', targetUid: i.targetUid || 'A:u2', targetLocator: 2, issuePaths: []},
    }));
    return {
        op: opts.op || 'delete', gate: {
            state: phase, canConfirm: !!opts.canConfirm && !loadedUnknown,
            loadedKnown: !loadedUnknown, loadedUnknown,
            reasons: opts.reasons || (phase === 'blocked' ? [{code: 'IN_USE', path: 'refs.video.service.4', view: 'saved', owner: 'video', role: 'service', family: '4'}] : []),
            backgroundAllowed: !!opts.backgroundAllowed, backgroundUsesDraft: false, draftAuthorized: false, realWriteOpen: false,
        },
        summary: {added: 0, updated: 0, kept: 2, removed: opts.removed === undefined ? 1 : opts.removed},
        details, affectedServices: [], consumerSummary: [], localCopies: [], nodeDirectory: [],
        syncDisposition: {mode: 'none', message: '', businessWrites: 0, keepOldGroup: false}, issues: [],
        pendingDiff: {planId: 'RDPtest123', canConfirm: !!opts.canConfirm, realWriteOpen: false, persisted: false, executed: false, refBindings: [], businessWrites: 0},
        businessWrites: 0, persisted: false, cachePublished: false, cacheRefreshed: false,
    };
}

test('UMD browser VM loads standalone without Fss4Refs/require and exposes gate API', () => {
    const code = fs.readFileSync(MOD_PATH, 'utf8');
    const box = {};
    vm.runInNewContext(code, box, {filename: 'fss4-reference.js'});
    assert.ok(box.Fss4Reference, 'Fss4Reference attached to browser global');
    assert.equal(typeof box.Fss4Reference.createReferenceGate, 'function');
    assert.equal(typeof box.Fss4Reference.buildLifecycleResult, 'function');
    const req = box.Fss4Reference.makePrecheckRequest({op: 'delete', subjects: ['A:u1']});
    assert.equal(req.method, 'reference.precheck');
    assert.equal(Object.keys(req.data).length, 20);
});

test('makePrecheckData defaults & input immutability; legacy entry field mapping & manual node keep', () => {
    const fields = {op: 'delete', subjects: ['A:u2'], savedKv: {a: '1'}};
    const req = F.makePrecheckRequest(fields);
    assert.deepEqual(Object.keys(req.data).sort(), F.DATA_KEYS.slice().sort());
    req.data.savedKv.a = 'mutated';
    assert.equal(fields.savedKv.a, '1');

    for (const schema of ['1', '2']) {
        const kv = {fss_data_schema: schema};
        const nSub = {name: 'S', type: '4', _source: 'subscribe', _profile_id: 'home'};
        const nMan = {name: 'M', type: '4', _source: 'manual', _source_scope: 'local'};
        if (schema === '2') {
            kv.fss_node_order = '5,9';
            kv.fss_node_5 = b64(nSub);
            kv.fss_node_9 = b64(nMan);
        } else {
            kv.ssconf_basic_name_5 = 'S';
            kv.ssconf_basic__source_5 = 'subscribe';
            kv.ssconf_basic__profile_id_5 = 'home';
            kv.ssconf_basic_name_9 = 'M';
            kv.ssconf_basic__source_9 = 'manual';
        }
        assert.deepEqual(F.nodeLocatorsFromKv(kv), [5, 9]);
        assert.deepEqual(F.subscriptionLocatorsFromKv(kv), [5]);
        const bAll = F.buildLegacyPrecheckFields('batchAll', {savedKv: kv});
        const bSub = F.buildLegacyPrecheckFields('batchSub', {savedKv: kv});
        assert.equal(bAll.op, 'batch.delete');
        assert.deepEqual(bAll.subjects, ['loc:5', 'loc:9']);
        assert.deepEqual(bSub.subjects, ['loc:5'], 'batchSub must exclude manual nodes');

        assert.deepEqual(F.buildLegacyPrecheckFields('profileRemove', {profileId: 'home'}), {op: 'profile.remove', subjects: ['home']});
        assert.deepEqual(F.buildLegacyPrecheckFields('profilePurge', {profileId: 'home'}), {op: 'profile.purge', subjects: ['home']});
        assert.equal(F.buildLegacyPrecheckFields('profileDisable', {profileId: 'home'}).op, 'profile.disable');
        assert.equal(F.buildLegacyPrecheckFields('restore', {}).op, 'restore');
        assert.equal(F.buildLegacyPrecheckFields('editionLite', {}).nextEdition, 'lite');
    }
});

function canonKvSha(kv) {
    const keys = Object.keys(kv || {}).filter(k => kv[k] !== null && kv[k] !== undefined).sort();
    const s = '{' + keys.map(k => JSON.stringify(k) + ':' + JSON.stringify(String(kv[k]))).join(',') + '}';
    return crypto.createHash('sha256').update(Buffer.from(s + '\n', 'utf8')).digest('hex');
}
function explicitLoadedEv(kv, epoch) {
    const ep = epoch || EPOCH;
    return {loadedRevision: ep.loadedRevision, runEpoch: ep.runEpoch, bootId: ep.bootId, wanEpoch: ep.wanEpoch, kvDigest: canonKvSha(kv), verified: true};
}
function makeMetadata(kv, uidMap, epoch) {
    const ep = epoch || EPOCH;
    return {uidMap: uidMap, revision: ep.savedRevision, storageDigest: canonKvSha(kv)};
}
test('item1/item2/item6 pure contracts: loadedKv never defaults from savedKv; metadataPresent defaults false when null; legacy group/batchSub/clearAll/sync; background guard', () => {
    const d = F.makePrecheckData({savedKv: {fss_data_schema: '2', x: '1'}});
    assert.equal(d.loadedKv, null, 'makePrecheckData must default loadedKv to null, never savedKv');
    assert.equal(d.metadata, null);
    assert.equal(d.metadataPresent, false, 'metadataPresent must default false when metadata is omitted/null');
    const dWithMeta = F.makePrecheckData({savedKv: {x: '1'}, metadata: {uidMap: []}});
    assert.equal(dWithMeta.metadataPresent, true);

    // Legacy 3.6.9/3.6.10 subscription nodes with non-empty group (Schema 1 & Schema 2)
    const legacyS1 = {
        fss_data_schema: '1',
        ssconf_basic_name_1: 'LegacySub', ssconf_basic_group_1: 'AirportA',
        ssconf_basic_name_2: 'ManualNode', ssconf_basic__source_2: 'manual', ssconf_basic_group_2: 'ManualGrp',
        ssconf_basic_name_3: 'PureManual',
    };
    assert.deepEqual(F.subscriptionLocatorsFromKv(legacyS1), [1], 'Schema 1 legacy group must be recognized as subscription while _source=manual excluded');
    const legacyS2 = {
        fss_data_schema: '2', fss_node_order: '1,2,3',
        fss_node_1: b64({name: 'LegacySub2', group: 'AirportB'}),
        fss_node_2: b64({name: 'Manual2', _source: 'local', group: 'Grp'}),
        fss_node_3: b64({name: 'Manual3'}),
    };
    assert.deepEqual(F.subscriptionLocatorsFromKv(legacyS2), [1], 'Schema 2 legacy group must be recognized as subscription');

    // 0-target batchSub metadata
    const manualOnlyKv = {fss_data_schema: '2', fss_node_order: '9', fss_node_9: b64({name: 'OnlyManual', _source: 'manual'})};
    const bSub0 = F.buildLegacyPrecheckFields('batchSub', {savedKv: manualOnlyKv});
    assert.equal(bSub0.op, 'batch.delete');
    assert.deepEqual(bSub0.subjects, []);
    assert.equal(bSub0.emptyTargets, true);
    assert.equal(bSub0.scope, 'delete_sub_nodes');

    // clearAll vs batchAll semantic distinction + 0-node clearAll
    const bAllF = F.buildLegacyPrecheckFields('batchAll', {savedKv: {fss_data_schema: '1', ssconf_basic_name_3: 'a'}});
    const clearF = F.buildLegacyPrecheckFields('clearAll', {savedKv: {fss_data_schema: '1', ssconf_basic_name_3: 'a'}});
    assert.equal(clearF.op, 'batch.delete');
    assert.deepEqual(clearF.subjects, ['loc:3']);
    assert.equal(clearF.scope, 'clear_config');
    assert.notEqual(clearF.scope, bAllF.scope, 'clearAll must NOT alias batchAll identically');
    assert.deepEqual(clearF.affectedScopes, ['nodes', 'rules', 'acl', 'dns', 'profiles', 'settings']);
    assert.equal(clearF.sim.scope, 'clear_config');
    const clear0 = F.buildLegacyPrecheckFields('clearAll', {savedKv: {fss_data_schema: '2', fss_node_order: ''}});
    assert.deepEqual(clear0.subjects, []);
    assert.equal(clear0.sim.zeroNodeConfig, true);

    // sync all-profiles enumeration from savedKv instead of hardcoded ['default']
    const multiProfKv = {
        fss_data_schema: '2', fss_node_order: '1,2,3',
        fss_node_1: b64({name: 'H', _source: 'subscribe', _profile_id: 'home'}),
        fss_node_2: b64({name: 'R', _source: 'subscribe', _profile_id: 'relay'}),
        fss_node_3: b64({name: 'M', _source: 'manual'}),
    };
    const syncAll = F.buildLegacyPrecheckFields('sync', {savedKv: multiProfKv});
    assert.deepEqual(syncAll.subjects, ['home', 'relay'], 'sync all-profiles must enumerate actual profiles from savedKv');

    const syncFields = F.buildLegacyPrecheckFields('sync', {profileId: 'home'});
    assert.equal(syncFields.op, 'subscription.refresh');
    assert.ok(!('refreshResult' in syncFields.sim), 'sync without refreshResult must omit refreshResult (missing input)');
    const syncUn = F.buildLegacyPrecheckFields('sync', {profileId: 'home', refreshResult: {status: 'unchanged', profile: 'home'}});
    assert.equal(syncUn.sim.refreshResult.status, 'unchanged');

    // b64DecodeJson works in browser VM without Buffer or escape() (UTF-8 Chinese preserved)
    const modCode = fs.readFileSync(MOD_PATH, 'utf8');
    assert.ok(!/\bescape\s*\(/.test(modCode), 'fss4-reference.js must not use deprecated escape()');
    const bBox = {
        atob: s => Buffer.from(s, 'base64').toString('latin1'),
        TextDecoder,
        Uint8Array,
    };
    vm.runInNewContext(modCode, bBox, {filename: 'fss4-reference.js'});
    const decodedObj = bBox.Fss4Reference.b64DecodeJson(b64({name: '东京节点-02'}));
    assert.deepEqual(Object.assign({}, decodedObj), {name: '东京节点-02'});

    // Background guard never permits clear/write in dry-run; blocks explicitly on loaded unknown or unresolved refs
    const rLoadedUnknown = synthResult({loadedUnknown: true});
    const g1 = F.evaluateBackgroundGuard({v: 1, method: 'reference.precheck', kind: 'response', data: rLoadedUnknown});
    assert.equal(g1.code, 'LOADED_UNKNOWN');
    assert.equal(g1.loadedUnknown, true);
    assert.equal(g1.clearAllowed, false);
    assert.equal(g1.precheckPassed, false);

    const rCleanBg = synthResult({phase: 'ready_preview', canConfirm: true, backgroundAllowed: true});
    rCleanBg.gate.backgroundAllowed = true;
    const g2 = F.evaluateBackgroundGuard(rCleanBg);
    assert.equal(g2.loadedUnknown, false);
    assert.equal(g2.precheckPassed, true);
    assert.equal(g2.clearAllowed, false, 'dry-run background guard must not open real clear');
    assert.equal(g2.executed, false);
    assert.equal(g2.code, 'REAL_WRITE_CLOSED');

    assert.equal(F.evaluateBackgroundGuard({garbage: 1}).code, 'INVALID_PRECHECK');
});

test('gate state machine: idle -> preview -> blocked -> retain stays blocked -> replace ready -> confirmPreview only builds pendingDiff', () => {
    const seen = [];
    let stage = 0;
    const results = [
        synthResult({phase: 'blocked', canConfirm: false}),
        synthResult({phase: 'blocked', canConfirm: false}),
        synthResult({phase: 'ready_preview', canConfirm: true}),
    ];
    const gate = F.createReferenceGate({
        compute(data, meta) {
            seen.push({data, meta});
            return {v: 1, method: 'reference.precheck', kind: 'response', data: results[Math.min(stage++, 2)]};
        },
    });
    assert.equal(gate.getState().phase, 'idle');
    let d = gate.begin('remove', {op: 'delete', subjects: ['A:u2'], epoch: EPOCH});
    assert.equal(d.phase, 'blocked');
    assert.equal(gate.confirmPreview().ok, false);

    d = gate.setRepair('video', 'service', '4', 'retain');
    assert.equal(d.phase, 'blocked');
    assert.equal(d.confirmAllowed, false);

    d = gate.setRepair('video', 'service', '4', 'replace', 'A:u5');
    assert.equal(d.phase, 'ready_preview');
    assert.equal(d.confirmAllowed, true);
    assert.deepEqual(gate.getState().repairs, [{owner: 'video', role: 'service', family: '4', action: 'replace', candidateId: 'A:u5'}]);

    const c = gate.confirmPreview();
    assert.equal(c.ok, true);
    assert.equal(c.executed, false);
    assert.equal(c.persisted, false);
    assert.equal(c.realWriteOpen, false);
    assert.equal(c.businessWrites, 0);
    assert.equal(c.pendingDiff.planId, 'RDPtest123');
    assert.equal(gate.getState().phase, 'confirmed_preview');
    assert.ok(gate.getState().history.includes('repairing'));
    for (const s of seen) {
        assert.equal(s.meta.readOnly, true);
        assert.equal(s.meta.prewrite, false);
        assert.equal(s.meta.realWriteOpen, false);
    }
});

test('loaded unknown blocks confirmPreview even when caller forces it; cancel from loaded_unknown clean', () => {
    const gate = F.createReferenceGate({compute: () => synthResult({loadedUnknown: true})});
    const d = gate.begin('restore', {op: 'restore', subjects: [], epoch: EPOCH});
    assert.equal(d.phase, 'loaded_unknown');
    assert.equal(d.loadedUnknown, true);
    assert.equal(d.confirmAllowed, false);
    const c = gate.confirmPreview();
    assert.equal(c.ok, false);
    assert.equal(c.code, 'LOADED_UNKNOWN');
    const x = gate.cancel();
    assert.equal(x.phase, 'cancelled');
    assert.equal(x.persisted, false);
    assert.equal(x.cacheRefreshed, false);
});

test('cancel returns exact entry draft and DOM-control snapshot after multiple draft/repair changes', () => {
    let entrySnap = null, restoredCalls = [];
    let gateRef = null;
    gateRef = F.createReferenceGate({
        compute: (data) => synthResult({phase: data.repairs && data.repairs.length ? 'ready_preview' : 'blocked', canConfirm: !!(data.repairs && data.repairs.length)}),
        captureDraft: () => ({draftRefs: [{owner: 'video', role: 'service', family: '4', marker: 'entry'}], controls: {ss_basic_shunt_default_node: '8'}}),
        restoreDraft: snap => restoredCalls.push(snap),
    });
    gateRef.begin('remove', {op: 'delete', subjects: ['A:u2'], epoch: EPOCH, draftRefs: [{owner: 'def', role: 'fallback', family: 'both'}]});
    entrySnap = gateRef.getState().entrySnapshot;
    gateRef.setRepair('video', 'service', '4', 'local');
    gateRef.setDraftRefs([{owner: 'video', role: 'service', family: '4', binding: 'fixed', uid: 'X', locator: 99}]);
    gateRef.batchReplace('Y');
    assert.notDeepEqual(gateRef.getState().draftRefs, entrySnap.draftRefs);
    const res = gateRef.cancel();
    assert.equal(res.phase, 'cancelled');
    assert.equal(res.businessWrites, 0);
    assert.equal(res.persisted, false);
    assert.equal(res.cachePublished, false);
    assert.equal(res.cacheRefreshed, false);
    assert.equal(restoredCalls.length, 1);
    assert.deepEqual(restoredCalls[0], entrySnap);
    assert.deepEqual(gateRef.getState().draftRefs, [{owner: 'def', role: 'fallback', family: 'both'}]);
    assert.equal(gateRef.confirmPreview().ok, false, 'cancelled gate cannot be confirmed without new preview');
});

test('concurrent draft/base revision conflict preserves user repair draft and blocks confirm until rebase', () => {
    const gate = F.createReferenceGate({
        compute: data => synthResult({canConfirm: !!(data.repairs && data.repairs.length), phase: (data.repairs && data.repairs.length) ? 'ready_preview' : 'blocked'}),
    });
    gate.begin('remove', {op: 'delete', subjects: ['A:u2'], epoch: EPOCH});
    gate.setRepair('video', 'service', '4', 'replace', 'A:u5');
    assert.equal(gate.getState().phase, 'ready_preview');
    const repairsBefore = gate.getState().repairs;

    const dConf = gate.recompute({savedRevision: 13});
    assert.equal(dConf.phase, 'conflict');
    assert.equal(dConf.confirmAllowed, false);
    assert.equal(dConf.conflict, true);
    assert.deepEqual(gate.getState().repairs, repairsBefore, 'user repair draft must be kept on conflict');
    assert.equal(gate.confirmPreview().code, 'CONFLICT');

    const ep2 = Object.assign({}, EPOCH, {savedRevision: 13});
    const dRe = gate.rebase({op: 'delete', subjects: ['A:u2'], epoch: ep2});
    assert.equal(dRe.conflict, false);
    assert.equal(gate.getState().repairs.length, 1, 'rebase keeps chosen repair for review');
    const entrySnap = gate.getState().entrySnapshot;
    gate.cancel();
    assert.deepEqual(gate.getState().entrySnapshot, entrySnap);

    // SHA-256 storageDigest in liveMismatch must NOT falsely mismatch 32-hex hash32!
    const kvSha = canonKvSha({a: '1'});
    const gateSha = F.createReferenceGate({compute: () => synthResult({phase: 'ready_preview', canConfirm: true})});
    gateSha.begin('remove', {
        op: 'delete', subjects: ['A:u2'], epoch: EPOCH, savedKv: {a: '1'},
        metadata: {uidMap: [], revision: EPOCH.savedRevision, storageDigest: kvSha},
    });
    assert.equal(gateSha.recompute({savedRevision: EPOCH.savedRevision, storageDigest: kvSha}).conflict, false, 'matching SHA-256 storageDigest must not conflict');
    assert.equal(gateSha.recompute({savedRevision: EPOCH.savedRevision, storageDigest: 'sha256:' + kvSha}).conflict, false, 'sha256:-prefixed matching digest must not conflict');
    assert.equal(gateSha.recompute({savedRevision: EPOCH.savedRevision, storageDigest: '0'.repeat(64)}).conflict, true, 'different SHA-256 storageDigest must conflict');
});

test('background authorization never comes from draft grants (grantFromDraft rejected)', () => {
    const r = synthResult({phase: 'ready_preview', canConfirm: true, backgroundAllowed: true});
    const gate = F.createReferenceGate({compute: () => r});
    const d1 = gate.begin('remove', {op: 'delete', epoch: EPOCH}, {grantFromDraft: true});
    assert.equal(d1.background.allowed, false);
    assert.equal(d1.background.draftAuthRejected, true);
    assert.equal(d1.background.draftAuthorized, false);
    assert.equal(d1.background.usesDraft, false);

    const gate2 = F.createReferenceGate({compute: () => r});
    gate2.begin('remove', {op: 'delete', epoch: EPOCH});
    const d2 = gate2.gateDecision({grantFromDraft: true});
    assert.equal(d2.backgroundAllowed, false);
    assert.equal(d2.draftAuthRejected, true);
});

// --- Real Shell bridge parity from Node (default sh + dash spot, or BusyBox / applets under env) ---
function toPosix(p) { return String(p).replace(/\\/g, '/'); }
function posixExists(p) { const r = spawnSync('sh', ['-c', `test -e "${toPosix(p)}"`]); return r.status === 0; }
function findCmd(name) { const r = spawnSync('sh', ['-c', `command -v ${name}`], {encoding: 'utf8'}); return r.status === 0 ? r.stdout.trim() : ''; }

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-ref-node-'));
process.on('exit', () => { try { fs.rmSync(tmpRoot, {recursive: true, force: true}); } catch (e) {} });
const BB_ENV = process.env.FSS_TEST_BUSYBOX || '';
const BB = (BB_ENV && fs.existsSync(BB_ENV)) ? BB_ENV : findCmd('busybox');
const APP = process.env.FSS4_BUSYBOX_APPLETS === '1';
const JQ = process.env.FSS4_TEST_JQ || findCmd('jq');
const SHA = findCmd('sha256sum');

const appletDir = path.join(tmpRoot, 'applets');
if (APP && BB) {
    fs.mkdirSync(appletDir, {recursive: true});
    for (const name of ['sha256sum', 'tr', 'cat', 'awk', 'mktemp', 'rm', 'chmod', 'mkdir', 'mv']) {
        fs.symlinkSync(BB, path.join(appletDir, name));
    }
}
const trapBin = path.join(tmpRoot, 'trapbin');
fs.mkdirSync(trapBin, {recursive: true});
const spyLog = path.join(tmpRoot, 'spies.log');
fs.writeFileSync(spyLog, '');
for (const s of ['dbus', 'service', 'crontab', 'cru', 'node-tool', 'sub-tool', 'dummy_script.sh']) {
    const p = path.join(trapBin, s);
    fs.writeFileSync(p, `#!/bin/sh\nprintf '%s %s\\n' "${s}" "$*" >> "${toPosix(spyLog)}"\nexit 99\n`, {mode: 0o755});
}

function shellPrefix(mode) {
    if (mode === 'dash') return [findCmd('dash') || 'dash'];
    if (mode === 'busybox' || mode === 'applets') return [BB, 'ash'];
    return ['sh'];
}
function runShellBridge(reqData, mode) {
    const stageOut = path.join(tmpRoot, `stage_${Date.now()}_${Math.floor(Math.random() * 1e6)}.json`);
    const env = Object.assign({}, process.env, {
        PATH: toPosix(trapBin) + ':' + (APP || mode === 'applets' ? toPosix(appletDir) + ':' : '') + (process.env.PATH || '/usr/bin:/bin'),
        FSS4_JQ_BIN: toPosix(JQ),
        FSS4_TEST_MODE: '1',
        FSS4_REF_LC_STAGE_OUT: toPosix(stageOut),
        LC_ALL: 'C',
    });
    delete env.FSS4_ROUTES_TABLE_DIR;
    if (APP || mode === 'applets') env.FSS4_SHA256SUM_BIN = toPosix(path.join(appletDir, 'sha256sum'));
    else env.FSS4_SHA256SUM_BIN = toPosix(SHA);
    const prefix = shellPrefix(mode);
    const wire = JSON.stringify({v: 1, method: 'reference.precheck', kind: 'request', data: F.makePrecheckData(reqData)});
    const proc = spawnSync(prefix[0], prefix.slice(1).concat([toPosix(SHELL_SH), 'reference.precheck']), {
        input: Buffer.from(wire, 'utf8'), env, maxBuffer: 64 * 1024 * 1024, timeout: 120000,
    });
    assert.equal(proc.status, 0, String(proc.stderr));
    assert.equal(proc.stderr.length, 0, String(proc.stderr).slice(0, 300));
    const out = JSON.parse(proc.stdout.toString('utf8'));
    assert.equal(out.kind, 'response', JSON.stringify(out).slice(0, 500));
    assert.equal(fs.existsSync(stageOut), true, 'stage hook file expected');
    const stage = JSON.parse(fs.readFileSync(stageOut, 'utf8'));
    fs.unlinkSync(stageOut);
    return {out, stage};
}

function nodeFixture(schema) {
    const nodes = [
        {_id: '2', _identity: 'u2', _profile_id: 'A', _source: 'subscribe', type: '4', name: 'N2', server: 'n2.invalid', port: '443'},
        {_id: '8', _identity: 'u8', _profile_id: 'A', _source: 'subscribe', type: '4', name: 'N8', server: 'n8.invalid', port: '443'},
        {_id: '41', _identity: 'u41', _profile_id: 'A', _source: 'subscribe', type: '4', name: 'N41', server: 'n41.invalid', port: '443'},
    ];
    const db = {ss_basic_mode: '7', fss_data_schema: String(schema), fss_node_current: '2', ssconf_basic_node: '2', ss_basic_shunt_default_node: '8'};
    if (schema === 2) {
        db.fss_node_order = '2,8,41';
        for (const n of nodes) db['fss_node_' + n._id] = b64(n);
    } else {
        for (const n of nodes) {
            for (const [k, v] of Object.entries(n)) db[`ssconf_basic_${k}_${n._id}`] = v;
        }
    }
    const rules = [{id: 'video', enabled: 1, target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'inherit', domains: ['v.invalid']}];
    db.ss_basic_shunt_rules = b64(rules);
    const uidMap = nodes.map(n => ({locator: Number(n._id), uid: `${n._profile_id}:${n._identity}`, source: n._profile_id, identity: n._identity}));
    return {db, uidMap};
}

test('Node JS local precheck model matches real shell reference.precheck (sh/dash/busybox/applets per env)', () => {
    assert.ok(JQ && SHA, 'jq and sha256sum required');
    const fx2 = nodeFixture(2);
    const db2 = fx2.db;
    const meta2 = makeMetadata(db2, fx2.uidMap, EPOCH);
    const ev2 = explicitLoadedEv(db2, EPOCH);
    const cases = [
        {op: 'delete', subjects: ['loc:2'], savedKv: db2, loadedKv: db2, metadata: meta2, epoch: EPOCH},
        {op: 'profile.remove', subjects: ['A'], savedKv: db2, loadedKv: db2, metadata: meta2, epoch: EPOCH},
        {op: 'delete', subjects: ['A:u2'], savedKv: db2, loadedKv: db2, loadedEvidence: ev2, metadata: meta2, epoch: EPOCH, localCopyEdits: [{uid: 'A:u8', changes: {port: '8443'}}]},
        {op: 'subscription.refresh', subjects: ['A'], savedKv: db2, loadedKv: db2, loadedEvidence: ev2, metadata: meta2, epoch: EPOCH, sim: {refreshResult: {status: 'empty'}}},
    ];
    const primaryMode = APP ? 'applets' : (BB ? 'busybox' : 'sh');
    const cExplicit = Object.assign({}, cases[1], {loadedEvidence: ev2});
    const cMissingEv = Object.assign({}, cases[0], {loadedEvidence: null});
    const cBatchCand = Object.assign({}, cases[0], {loadedEvidence: ev2, candidateId: 'A:u8'});
    const cMissingMeta = {op: 'profile.remove', subjects: ['A'], savedKv: db2, loadedKv: db2, loadedEvidence: ev2, metadata: null, metadataPresent: false, epoch: EPOCH};
    const cEmptyBatchSub = {op: 'batch.delete', subjects: [], savedKv: db2, loadedKv: db2, loadedEvidence: ev2, metadata: meta2, epoch: EPOCH, sim: {scope: 'delete_sub_nodes'}};
    const allBridgeCases = [cExplicit, cMissingEv, cBatchCand, cMissingMeta, cEmptyBatchSub].concat(cases.slice(2));
    for (let i = 0; i < allBridgeCases.length; i++) {
        const shellRes = runShellBridge(allBridgeCases[i], primaryMode);
        const jsStage = F.buildLifecycleStage1(shellRes.stage.viewsPack);
        const jsEnv = F.computePrecheckFromStage1(jsStage);
        assert.deepEqual(jsStage, shellRes.stage.stage1, 'stage1 JS vs shell mismatch on case ' + i);
        assert.deepEqual(jsEnv, shellRes.out, 'precheck envelope JS vs shell mismatch on case ' + i);
        if (i === 0) {
            assert.equal(shellRes.out.data.gate.loadedKnown, true, 'explicit complete evidence must give loadedKnown=true');
            assert.equal(shellRes.out.data.gate.canConfirm, true, 'profile.remove with valid metadata+evidence must allow confirm');
        }
        if (i === 1) assert.equal(shellRes.out.data.gate.loadedKnown, false, 'missing loadedEvidence must give loadedKnown=false');
        if (i === 3) {
            assert.equal(shellRes.out.data.gate.canConfirm, false, 'METADATA_MISSING must block confirm');
            assert.equal(shellRes.out.data.gate.backgroundAllowed, false, 'METADATA_MISSING must block background');
            assert.ok(shellRes.out.data.issues.some(x => x.code === 'METADATA_MISSING'));
        }
        if (i === 4) {
            assert.equal(shellRes.out.data.gate.state, 'no_change', '0-target batchSub must return clean no_change');
            assert.equal(shellRes.out.data.summary.removed, 0);
        }
    }
    if (!APP && findCmd('dash')) {
        const shellDash = runShellBridge(cases[0], 'dash').out;
        assert.deepEqual(shellDash, runShellBridge(cases[0], 'sh').out, 'dash and sh outputs must be identical');
    }
    assert.equal(fs.readFileSync(spyLog, 'utf8'), '', 'dbus/service/tool spies invoked during Node bridge');
});

assert.equal(fs.readFileSync(spyLog, 'utf8'), '');
console.log(`fss4_reference.js: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
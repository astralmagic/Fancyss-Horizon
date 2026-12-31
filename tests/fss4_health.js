#!/usr/bin/env node
/* Node tests for fancyss/res/fss4-health.js and ss_fss4_health.sh bridge (#109 review fixes).
 * S109 scenario replay, schema backup key-writer fixtures and phase-oracle tables live ONLY in
 * tests. Production model calls under test are the real exported pure functions. Phase-oracle
 * results are test expectations for future #107 acceptance, never real transaction evidence.
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const HEALTH_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-health.js');
const HEALTH_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_health.sh');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');
const EXEC_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_exec.sh');
const SHUNT_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_shunt.sh');
const CHANGE_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_change.sh');

global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
const H = require(HEALTH_JS);
delete global.push_data;
delete global.dummy_script;

const EPOCH = H.makeEpoch();
const JQ = process.env.FSS4_TEST_JQ || spawnSync('sh', ['-c', 'command -v jq'], {encoding: 'utf8'}).stdout.trim() || 'jq';
const BB = process.env.FSS_TEST_BUSYBOX || '';
const USE_BB_BRIDGE = Boolean(BB && process.env.FSS4_HEALTH_JS_BUSYBOX === '1');
const USE_APPLETS = process.env.FSS4_BUSYBOX_APPLETS === '1';

function clone(o) { return JSON.parse(JSON.stringify(o)); }
function deepFreeze(o) {
    if (o && typeof o === 'object' && !Object.isFrozen(o)) {
        Object.freeze(o);
        Object.values(o).forEach(deepFreeze);
    }
    return o;
}
function mkSample(ov) { return H.makeSample(ov || {}); }
function mkPolicy(ov) { return H.makePolicy(ov || {}); }

const R12_META = {
    'A:u2': {protocol: 'vless', connectionDigest: 'c2', chainDigest: 'path2'},
    'A:u8': {protocol: 'vmess', connectionDigest: 'c8', chainDigest: 'path8'},
    'A:u41': {protocol: 'vmess', connectionDigest: 'c41', chainDigest: 'path41'},
};
const R12_ORDER = ['A:u2', 'A:u8', 'A:u41'];

function r12Refs() {
    return [
        {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2},
        {owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2},
        {owner: 'video', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u2', locator: 2},
        {owner: 'video', role: 'service', family: '6', active: true, binding: 'fixed', uid: 'A:u41', locator: 41},
        {owner: 'rtc', role: 'webrtc', family: '4', active: true, binding: 'follow', uid: null, locator: null},
        {owner: 'inactiveFollow', role: 'service', family: '4', active: false, binding: 'follow', uid: null, locator: null},
    ];
}

function serverCtx(overrides) {
    const ctx = {
        nowMs: 36000, currentEpoch: clone(EPOCH), planId: 'P18', requestId: 'U18', system: 'A:u2', policyVersion: 12,
        order: R12_ORDER.slice(), meta: clone(R12_META), locatorByUid: {'A:u2': 2, 'A:u8': 8, 'A:u41': 41},
        policy: mkPolicy(), refs: r12Refs(),
        grant: {grantId: 'G1', policyVersion: 12, mode: 'auto', action: 'switch', strategy: 'backup',
            backup: 'A:u8', followOwners: ['rtc.4']},
        round: {eventId: 'E17', sampleId: 's5', seq: 5, decision: 'verify_candidate'},
        proofs: {
            verify8: {proofId: 'verify8', eventId: 'E17', grantId: 'G1', candidate: 'A:u8', epoch: clone(EPOCH), sampleId: 's5',
                seq: 5, verifiedPathDigest: 'path8', followOwners: ['rtc.4'], ok: true, expiresAtMs: 60000},
        },
        verification: {candidate: 'A:u8', ok: true, verifiedPathDigest: 'path8', epoch: clone(EPOCH), path: ['A:u8'], landingUid: 'A:u8'},
        followVerifications: {
            'rtc.4': {family: '4', ok: true, path: ['A:u8'], verifiedPathDigest: 'path-rtc', epoch: clone(EPOCH), landingUid: 'A:u8'},
        },
    };
    return Object.assign(ctx, overrides || {});
}

// Test-only schema writer: schema 1 writes ss_failover_s4_3 + fss_failover_node_identity (never fss_node_failover_identity).
function backupWriteKeysOnly(kv, schema, value) {
    const out = clone(kv || {});
    if (Number(schema) === 1) {
        out.ss_failover_s4_3 = (value === null || value === undefined) ? '' : String(value);
        out.fss_failover_node_identity = (value === null || value === undefined) ? '' : ('id' + String(value));
    } else {
        out.fss_node_failover_backup = (value === null || value === undefined) ? '' : String(value);
        out.fss_node_failover_identity = (value === null || value === undefined) ? '' : ('id' + String(value));
    }
    return out;
}

// Drives real #107/#124 failover switch (shunt.apply registered on ss_fss4_txn.sh) using handoff previewRequest.
// All summary fields come from real Receipt envelopes and mock store readback, never a static lookup table.
function runPr2FaultForCut(cutInput, shellPrefix) {
    const mapCut = {disconnect: 'disconnect', reply: 'disconnect', load: 'load', loading: 'load', persist: 'persist', saved: 'persist', undo: 'undo'};
    const cut = mapCut[cutInput];
    if (!cut) throw new Error('unknown cut ' + cutInput);
    const faultEnv = {disconnect: 'reply', load: 'listen_verify_fail', persist: 'mid_write', undo: 'rollback_fail'}[cut];
    const prefix = shellPrefix || ['sh'];
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss109-shunt-txn-'));
    try {
        const scratch = path.join(tmpRoot, 'scratch');
        const binSpy = path.join(tmpRoot, 'bin');
        const storeDir = path.join(tmpRoot, 'restricted');
        const txnDir = path.join(tmpRoot, 'restricted', 'txn-v1');
        const lockDir = path.join(tmpRoot, 'run-lock');
        for (const d of [scratch, binSpy, storeDir, lockDir]) { fs.mkdirSync(d, {recursive: true}); fs.chmodSync(d, 0o700); }
        const storePath = path.join(storeDir, 'store.json');
        const scopePath = path.join(storeDir, 'scope-state.json');
        const grantPath = path.join(storeDir, 'grant.json');
        const mkNode = (nid) => JSON.stringify({
            _id: String(nid), type: '4', name: 'node' + nid, server: 'srv' + nid + '.invalid',
            port: '443', _identity: 'A:u' + nid, _source: 'A',
        });
        const kv = {
            fss_data_schema: '2', ss_basic_mode: '7', ss_basic_dns_plan: '1',
            ss_basic_proxy_ipv6: '1', ss_basic_shunt_default_node: '2', ss_basic_shunt_default_dialer_node: '',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_node: '',
            fss_node_current: '2', fss_node_failover_backup: '8', fss_node_order: '2,8,41', fss_node_next_id: '42',
            fss_node_2: mkNode(2), fss_node_8: mkNode(8), fss_node_41: mkNode(41),
        };
        const storeDoc = {schema: 2, snapshotId: 'R12', savedRevision: 12, loadedRevision: 12,
            epoch: clone(EPOCH), kv, loadedKv: clone(kv)};
        fs.writeFileSync(storePath, JSON.stringify(storeDoc)); fs.chmodSync(storePath, 0o600);
        const rows4 = [
            {id: 'rtc', family: '4', domains: ['rtc.invalid'], action: 'proxy', binding: 'follow', follow: true, front: 'NONE'},
            {id: 'fixed_video', family: '4', domains: ['video.invalid'], action: 'proxy', target_node_id: '2', front: 'NONE'},
            {id: 'def', family: '4', domains: ['default.invalid'], action: 'proxy', target_node_id: '2', front: 'NONE'},
        ];
        const rows6 = [
            {id: 'v6_video', family: '6', domains: ['video6.invalid'], action: 'proxy', target_node_id: '41', front: 'NONE'},
        ];
        const lt = {tableId: 'T12', entry6: true, order4: ['rtc', 'fixed_video', 'def'], order6: ['v6_video'], rows: rows4.concat(rows6)};
        const ct = clone(lt); ct.tableId = 'T13';
        const scopeDoc = {
            runner: 'hot', capabilities: {liveListQueryable: true},
            loadedTable: lt, candidateTable: ct,
            dnsRecords: {'srv2.invalid': {a: ['203.0.113.2']}, 'srv8.invalid': {a: ['203.0.113.8']}, 'srv41.invalid': {a: ['203.0.113.41']}},
        };
        fs.writeFileSync(grantPath, JSON.stringify({scope: 'shunt.apply', grantId: 'G1'})); fs.chmodSync(grantPath, 0o600);
        const opFile = path.join(tmpRoot, 'operator.json');
        fs.writeFileSync(opFile, JSON.stringify({operatorId: 'browser-A'})); fs.chmodSync(opFile, 0o600);
        const spyLog = path.join(tmpRoot, 'spies.log');
        fs.writeFileSync(spyLog, '');
        for (const name of ['dbus', 'dummy_script.sh', 'service', 'rc_service', 'systemctl', 'crontab', 'cru', 'node-tool', 'logger']) {
            fs.writeFileSync(path.join(binSpy, name), `#!/bin/sh\necho "${name}" >> "${spyLog}"\nexit 0\n`, {mode: 0o755});
        }
        const baseEnv = Object.assign({}, process.env, {
            PATH: binSpy + ':' + (process.env.PATH || '/usr/bin:/bin'),
            LC_ALL: 'C', TMPDIR: scratch, FSS4_JQ_BIN: JQ,
            FSS4_MOCK_STORE_FILE: storePath, FSS4_MOCK_SCOPE_STATE_FILE: scopePath,
            FSS4_TXN_DIR: txnDir, FSS4_LOCK_FILE: path.join(lockDir, 'fss4.writer'),
            FSS4_OPERATOR_FILE: opFile, FSS4_GRANT_FILE: grantPath, FSS4_PREVIEW_NOW_EPOCH: '1790000000',
            FSS4_CHANGE_SH: CHANGE_SH, FSS4_EXEC_SH: EXEC_SH, FSS4_TXN_SH: TXN_SH, FSS4_SHUNT_SH: SHUNT_SH,
            FSS4_TEST_MODE: '1', FSS4_LEGACY_LOCK_FILES: '',
        });
        delete baseEnv.FSS4_FAULT;

        // Boot initial mock runtime matching loadedTable via ss_fss4_shunt.sh model builder.
        const bootScope = clone(scopeDoc); bootScope.candidateTable = clone(lt);
        const bSt = path.join(tmpRoot, 'boot.store.json'), bSs = path.join(tmpRoot, 'boot.scope.json'),
            bChg = path.join(tmpRoot, 'boot.chg.json'), bWork = path.join(tmpRoot, 'boot.work'), bOut = path.join(tmpRoot, 'boot.model.json');
        fs.writeFileSync(bSt, JSON.stringify(storeDoc)); fs.writeFileSync(bSs, JSON.stringify(bootScope)); fs.writeFileSync(bChg, '[]');
        const br = spawnSync(prefix[0], [...prefix.slice(1), '-c', '. "$1"; fss4_shunt_build_model "$2" "$3" "$4" "$5" "$6"',
            'sh', SHUNT_SH, bSt, bSs, bChg, bWork, bOut], {encoding: 'utf8', env: baseEnv, timeout: 60000});
        assert.equal(br.status, 0, br.stderr);
        const bm = JSON.parse(fs.readFileSync(bOut, 'utf8'));
        assert.equal(bm.ok, true, JSON.stringify(bm));
        const d0 = bm.desired;
        const obs = clone(d0.outbounds);
        Object.values(obs).forEach(ob => { if (ob.disk === undefined) ob.disk = true; if (ob.marker === undefined) ob.marker = true; if (ob.bypass === undefined) ob.bypass = true; });
        scopeDoc.runtime = {
            loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4,
            outbounds: obs, liveTags: clone(d0.liveTags), labels: clone(d0.liveTags),
            routes4: clone(d0.routes4), routes6: clone(d0.routes6), routes: clone(d0.routes),
            helpers: clone(d0.helpers), exceptions: clone(d0.exceptions), tables: clone(d0.tables),
            listeners: clone(d0.listeners),
            process: {alive: true, port: d0.listeners.port, tcp: d0.listeners.tcp, udp: d0.listeners.udp, pid: 4242, helperAlive: true},
            guard: clone(d0.guard), fingerprints: {}, extraRefs: {}, retiredOutbounds: [], retiredHelpers: [], cleanedDisk: [],
        };
        fs.writeFileSync(scopePath, JSON.stringify(scopeDoc)); fs.chmodSync(scopePath, 0o600);

        // Register shunt.apply on ss_fss4_txn.sh.
        const reg = spawnSync(prefix[0], [...prefix.slice(1), '-c', '. "$1"; . "$2"; fss4_shunt_register "$3"',
            'sh', EXEC_SH, SHUNT_SH, SHUNT_SH], {encoding: 'utf8', env: baseEnv, timeout: 60000});
        assert.equal(reg.status, 0, reg.stderr);

        // Emit real #107 v1 change.preview request from health.handoff (system=2, backup=8 -> system=8, backup=2).
        const hr = H.handoffHealthModel(H.makeHandoffData(), serverCtx());
        assert.equal(hr.fault, undefined, JSON.stringify(hr));
        const pEnv = hr.previewRequest;
        const pr = spawnSync(prefix[0], [...prefix.slice(1), TXN_SH, 'change.preview'], {
            input: JSON.stringify(pEnv), encoding: 'utf8', env: baseEnv, timeout: 60000,
        });
        assert.equal(pr.status, 0, pr.stderr);
        const pResp = JSON.parse(pr.stdout);
        assert.equal(pResp.kind, 'response', JSON.stringify(pResp));
        const plan = pResp.data;
        const rid = 'U109_' + cut;
        const cReq = {v: 1, method: 'change.confirm', kind: 'request', data: {planId: plan.planId, requestId: rid, inputDigest: plan.inputDigest}};
        const cf = spawnSync(prefix[0], [...prefix.slice(1), TXN_SH, 'change.confirm'], {
            input: JSON.stringify(cReq), encoding: 'utf8', env: Object.assign({}, baseEnv, {FSS4_FAULT: faultEnv}), timeout: 60000,
        });
        const confirmLostReply = cf.stdout.trim() === '';
        const confirmData = confirmLostReply ? null : JSON.parse(cf.stdout).data;
        const qRun = () => {
            const q = spawnSync(prefix[0], [...prefix.slice(1), TXN_SH, 'change.query'], {
                input: JSON.stringify({v: 1, method: 'change.query', kind: 'request', data: {requestId: rid}}),
                encoding: 'utf8', env: baseEnv, timeout: 60000,
            });
            assert.equal(q.status, 0, q.stderr);
            return JSON.parse(q.stdout);
        };
        const q1 = qRun();
        assert.equal(q1.kind, 'response', JSON.stringify(q1));
        const qRec = q1.data;
        const rec = confirmData || qRec;
        const compareEnv = confirmLostReply
            ? JSON.parse(spawnSync(prefix[0], [...prefix.slice(1), TXN_SH, 'change.confirm'], {
                input: JSON.stringify(cReq), encoding: 'utf8', env: baseEnv, timeout: 60000,
            }).stdout)
            : {data: confirmData};
        const q2 = qRun();
        const storeAfter = JSON.parse(fs.readFileSync(storePath, 'utf8'));
        assert.equal(fs.readFileSync(spyLog, 'utf8'), '');
        const outcome = confirmLostReply && qRec.state === 'loaded' ? 'query' : rec.state;
        const sm = storeAfter.kv.fss_node_current, sb = storeAfter.kv.fss_node_failover_backup;
        return {
            cut, outcome, confirmLostReply,
            queryable: q1.kind === 'response' && qRec.requestId === rid && typeof qRec.state === 'string',
            state: rec.state, nextAction: rec.nextAction, guardState: rec.guardState, rollback: rec.rollback,
            loadedRevision: rec.loadedRevision, savedRevision: rec.savedRevision,
            matchesQuery: JSON.stringify(compareEnv.data) === JSON.stringify(qRec) && JSON.stringify(q2.data) === JSON.stringify(qRec),
            storeMain: sm, storeBackup: sb, partialSwap: sm === sb,
        };
    } finally {
        fs.rmSync(tmpRoot, {recursive: true, force: true});
    }
}

function charSample(ch, seq) {
    return mkSample({sampleId: 's' + seq, seq, monoMs: seq * 5000, result: ch === 'S' ? 'ok' : (ch === 'T' ? 'timeout' : 'fail'), latencyMs: ch === 'S' ? 20 : null});
}

function migrateScenarioToken(tok) {
    if (tok === 'off') return H.migratePolicy({kv: {ss_failover_enable: '0', ss_failover_s4_1: '2'}});
    if (tok === 'new') return H.migratePolicy({kv: {}, newInstall: true});
    if (tok === 'same_scope') return H.migratePolicy({kv: {ss_failover_enable: '1', ss_failover_s4_1: '2', ss_failover_s4_2: '1', ss_failover_s4_3: '8',
        ss_failover_c1: '1', ss_failover_s1: '3'}, schema: 1, shunt: true, scopeMatch: true, grantVerified: true, grantId: 'G1', backupUid: 'A:u8'});
    if (tok === 'multi_close') return H.migratePolicy({kv: {ss_failover_enable: '1', ss_failover_s4_1: '0'}, shunt: true, scopeMatch: true, grantVerified: true});
    if (tok === 'multi_restart') return H.migratePolicy({kv: {ss_failover_enable: '1', ss_failover_s4_1: '1'}, shunt: true, scopeMatch: true, grantVerified: true});
    if (tok === 'single_close_unconfirmed') return H.migratePolicy({kv: {ss_failover_enable: '1', ss_failover_s4_1: '0'}, shunt: false, scopeMatch: true, grantVerified: true});
    if (tok === 'unknown_scope') return H.migratePolicy({kv: {ss_failover_enable: '1', ss_failover_s4_1: '2'}, shunt: true, scopeMatch: false, grantVerified: false});
    return H.migratePolicy({kv: {ss_failover_enable: '1', ss_failover_s4_1: '2'}, scopeMatch: false});
}

// Test-side S109 scenario replay built strictly from production model calls.
function runScenario(id, input) {
    const n = typeof id === 'number' ? id : parseInt(String(id).replace(/^S109-/, ''), 10);
    const i = input || {};
    if (n === 1) {
        const kinds = Array.isArray(i.kind) ? i.kind : [];
        const seen = [];
        let st = H.initialHealthState(EPOCH, {systemUid: 'A:u2'});
        for (const k of kinds) {
            if (k !== 'single' && k !== 'batch') throw new Error('invalid runner kind ' + k);
            const s = mkSample({source: 'webtest', batchId: k === 'batch' ? 'batch1' : null, result: 'fail', latencyMs: null, layer: 'runner'});
            if (k === 'single') {
                seen.push(H.classifySample(s, {runner: i.runner, kind: 'single'}));
            } else {
                const r = H.ingestSample(st, s, {runner: i.runner, kind: 'batch'});
                st = r.state;
                seen.push({class: r.cls, retry: H.classifySample(s, {runner: i.runner, kind: 'batch'}).retry,
                    switchable: r.cls === 'timeout' || r.cls === 'transport_fail' || r.cls === 'ok'});
            }
        }
        assert.ok(seen.length > 0, 'kind list must be non-empty');
        const cls0 = seen[0].class;
        assert.ok(seen.every(x => x.class === cls0));
        const switches = seen.filter(x => x.switchable !== false).length;
        return {class: cls0, switches, retry: seen[0].retry};
    }
    if (n === 2) {
        let st = H.initialHealthState(EPOCH, {systemUid: 'A:u2'});
        let acc = 0, fails = 0, switches = 0;
        (Array.isArray(i.runner) ? i.runner : [i.runner]).forEach((rn, idx) => {
            const prior = rn === 'canceled' ? {canceled: true} : (rn === 'wrong_owner' ? {runner: 'wrong_owner', pidOwnerOk: false} : {});
            const s = mkSample({source: 'webtest', batchId: 'batch2', sampleId: 'b' + idx, seq: idx + 1, monoMs: (idx + 1) * 1000, result: rn === 'canceled' ? 'canceled' : 'fail', latencyMs: null});
            const cls = H.classifySample(s, prior);
            if (rn === 'wrong_owner') assert.equal(cls.class, 'runner_error');
            if (rn === 'canceled') assert.equal(cls.class, 'canceled');
            const r = H.ingestSample(st, s, prior);
            st = r.state;
            if (r.accepted && !r.warmup) { acc++; fails += r.failures; }
            if (r.cls === 'timeout' || r.cls === 'transport_fail') switches++;
        });
        return {accepted: acc, failures: fails, switches};
    }
    if (n === 3) {
        const parts = String(i.sequence || '').split('|');
        const pol = mkPolicy({consecutive: i.N || 3, strategy: 'next'});
        let st = H.initialHealthState(EPOCH, {systemUid: 'A:u2'});
        let warm = 0, post = 0, triggers = 0, firstAt = null, seq = 1;
        parts.forEach((pt, pi) => {
            pt.split('').filter(Boolean).forEach(ch => {
                const r = H.stepHealth(st, charSample(ch, seq++), {policy: pol, order: ['A:u2', 'A:u8'], candidates: [], ctx: {meta: R12_META}});
                st = r.state;
                if (r.warmup) warm++;
                else if (pi > 0 || parts.length === 1) {
                    post++; triggers += r.triggers;
                    if (r.triggers > 0 && firstAt === null) firstAt = post;
                }
            });
        });
        return {warmup: warm, eligibleAfter: firstAt, triggers};
    }
    if (n === 4) {
        const n4 = i.n, k4 = i.K, th4 = i.threshold;
        const pc = mkPolicy({consecutive: null, countWindow: n4, maxFailures: k4});
        const pm = mkPolicy({consecutive: null, meanWindow: n4, maxMeanMs: th4});
        const countHit = i.fail.map(fc => {
            const w = [];
            for (let x = 0; x < n4; x++) w.push(mkSample({sampleId: 'c' + x, seq: x + 1, result: x < fc ? 'timeout' : 'ok', latencyMs: x < fc ? null : 10}));
            return H.evaluateThresholds(w, pc).countWindow;
        });
        const meanHit = i.successMs.map(arr => {
            const w = [];
            for (let x = 0; x < n4; x++) {
                w.push(x < arr.length ? mkSample({sampleId: 'm' + x + '_' + arr[x], seq: x + 1, result: 'ok', latencyMs: arr[x]})
                    : mkSample({sampleId: 'm' + x + '_f', seq: x + 1, result: i.remaining || 'timeout', latencyMs: null}));
            }
            return H.evaluateThresholds(w, pm).meanWindow;
        });
        const comb = [];
        for (let z = 0; z < n4; z++) comb.push(mkSample({sampleId: 'z' + z, seq: z + 1, result: z < n4 - 3 ? 'ok' : 'timeout', latencyMs: z < n4 - 3 ? th4 * 2 : null}));
        const ra = H.evaluateHealthModel(H.makeEvaluateData({window: comb, policy: mkPolicy({consecutive: 3, countWindow: n4, maxFailures: k4, meanWindow: n4, maxMeanMs: th4}),
            nowMs: comb[comb.length - 1].monoMs + 100}), {meta: R12_META});
        const maxAct = !ra.fault && ['verify_candidate', 'request_action', 'notify'].includes(ra.out.decision) ? 1 : 0;
        return {countHit, meanHit, maxActionsPerRound: maxAct};
    }
    if (n === 5) {
        const ep5 = H.makeEpoch({wanEpoch: i.sampleEpoch});
        let st = H.initialHealthState(ep5, {systemUid: 'A:u2', warmup: 0});
        for (let q = 0; q < 3; q++) st.window.push(mkSample({sampleId: 'w5_' + q, seq: q + 1, monoMs: (q + 1) * 1000, result: 'timeout', latencyMs: null}));
        st.lastSeq = 3; st.lastMonoMs = 3000;
        const evs = [{type: 'wan', wanEpoch: i.wanEpoch}];
        if (i.coreRestart) evs.push({type: 'core'});
        evs.push({type: 'sample', sample: mkSample({sampleId: 'old_wan_sample', seq: 4, epoch: {wanEpoch: i.sampleEpoch}, monoMs: 4000, result: 'timeout', latencyMs: null})});
        const ar = H.arbitrateEvents(st, evs);
        return {first: ar.first, window: ar.window, switches: ar.switches};
    }
    if (n === 6) {
        const pol = mkPolicy({consecutive: 3, countWindow: 10, maxFailures: 2, meanWindow: 10, maxMeanMs: 200});
        let st = H.initialHealthState(EPOCH, {systemUid: 'A:u2', warmup: 0});
        for (let p = 1; p <= 9; p++) {
            const ok = p <= 7;
            st = H.ingestSample(st, mkSample({sampleId: 'p' + p, seq: p, monoMs: p * 1000, result: ok ? 'ok' : 'timeout', latencyMs: ok ? 300 : null}), {}).state;
        }
        let accepted = 0, actions = 0;
        const receipts = {};
        (i.sampleIds || []).forEach(rid => {
            const r = H.stepHealth(st, mkSample({sampleId: rid, seq: 10, monoMs: 10000, result: 'timeout', latencyMs: null}), {
                policy: pol, order: R12_ORDER, candidates: H.makeEvaluateData().candidates, ctx: {meta: R12_META}, eventId: i.event || 'E17',
            });
            st = r.state;
            if (r.accepted) accepted++;
            actions += r.verifyRequests + r.actionRequests;
            if (r.verifyRequests + r.actionRequests > 0) receipts[i.event || 'E17'] = true;
        });
        return {accepted, actions, receipts: Object.keys(receipts).length};
    }
    if (n === 7) {
        const delay = H.actionCooldownSec(i.attempt), until = i.lastEnd + delay;
        return {eligible: (i.now || []).map(t => H.checkCooldown({nowMs: t, cooldownUntilMs: until, lastActionEndMs: i.lastEnd, lastMonoMs: t, fullWindow: i.fullWindow !== false}).eligible), delay};
    }
    if (n === 8) {
        let st = H.initialHealthState(EPOCH, {systemUid: 'A:u2', warmup: 0});
        st.attempts = i.restartAttempts; st.cooldownUntilMs = 60000;
        const pol = mkPolicy({consecutive: 5, action: 'restart'});
        const streaks = [];
        let resetAt = null;
        (i.successIds || []).forEach((sid, idx) => {
            const seq = idx === 1 && sid === (i.successIds || [])[0] ? 1 : (i.successIds.slice(0, idx + 1).filter((x, j) => i.successIds.indexOf(x) === j).length);
            const r = H.stepHealth(st, mkSample({sampleId: sid, seq, monoMs: seq * 10000, result: 'ok', latencyMs: 10}), {policy: pol});
            const prevAtt = st.attempts;
            st = r.state;
            streaks.push(st.successStreak);
            if (prevAtt > 0 && st.attempts === 0 && resetAt === null) resetAt = sid;
        });
        const ev = H.evaluateHealthModel(H.makeEvaluateData({policy: mkPolicy({action: 'restart', consecutive: 3}),
            window: [charSample('F', 1), charSample('F', 2), charSample('F', 3)], attempts: i.restartAttempts}), {});
        return {streak: streaks, resetAt, fourthBeforeReset: !ev.fault && ev.out.decision === 'request_action'};
    }
    if (n === 9) return {mode: (i.source || []).map(s => migrateScenarioToken(s).mode)};
    if (n === 10) {
        const sampling = [], actions = [];
        (i.mode || []).forEach(m => {
            sampling.push(H.backgroundSamplingEnabled(m));
            let cnt = 0;
            if (m !== 'off' && i.systemFailure && i.authorizedCandidate) {
                const win = [charSample('F', 1), charSample('F', 2), charSample('F', 3)];
                const ctx = {meta: R12_META};
                if (m === 'auto') ctx.verification = {candidate: 'A:u8', ok: true, epoch: clone(EPOCH), sampleId: win[2].sampleId};
                const ev = H.evaluateHealthModel(H.makeEvaluateData({window: win, policy: mkPolicy({mode: m, consecutive: 3})}), ctx);
                if (!ev.fault && ev.out.decision === 'request_action') cnt = 1;
            }
            actions.push(cnt);
        });
        return {sampling, actions};
    }
    if (n === 11) {
        let log = H.createEventLog(), switches = 0;
        (i.fault || []).forEach((f, idx) => {
            const cls = H.classifySample(mkSample({sampleId: 'f' + idx, seq: idx + 1, source: f === 'ipv6' ? 'system' : f, family: f === 'ipv6' ? '6' : '4',
                result: 'timeout', latencyMs: null}), {category: f});
            if (cls.switchable) switches++;
            log = H.appendHealthEvent(log, {eventId: 'FE' + idx, roundId: 'r' + idx, kind: 'classified', class: cls.class, category: cls.category, reason: cls.reason, status: 'completed'});
        });
        return {events: log.events.length, switches};
    }
    if (n === 12) {
        const pols = (i.policy || []).map(t => migrateScenarioToken(t));
        const autoAllowed = pols.some(m => m.autoAllowed);
        let log = H.createEventLog();
        for (let k = 0; k < (i.events || 0); k++) log = H.appendHealthEvent(log, {eventId: 'E' + k, roundId: 'round-' + k, reason: 'FAIL_' + k, status: 'completed'});
        return {autoAllowed, retained: log.events.length, evicted: log.evicted};
    }
    if (n === 13 || n === 14) {
        const per = n === 13 ? 900 : (i.periodSec || 1200), bn = 1700000000000;
        const eligible = (i.ageSec || []).map(a => H.sampleTimeCheck({monoMs: a === null || a === undefined ? null : bn - a * 1000, sampledAt: '2026-12-22T07:00:00Z'}, bn, per).ok);
        const res = {eligible};
        if (n === 13) {
            const expired = [webCandSample('A:u8', 0, bn - 901000), webCandSample('A:u41', 5, bn - 901000)];
            const sel = H.selectCandidate({strategy: 'best_latency', order: ['A:u8', 'A:u41'], system: 'A:u2', candidates: expired, nowMs: bn, epoch: EPOCH, meta: R12_META});
            res.nextFallback = sel.candidate !== null;
        }
        return res;
    }
    if (n === 15) {
        const base = mkSample({uid: 'A:u8', protocol: 'vmess', connectionDigest: 'c8', chainDigest: 'path8'});
        const eligible = (i.change || []).map(c => {
            const v = clone(base);
            if (c === 'alias') v.alias = 'renamed';
            else if (c === 'id_reused') v.uid = 'A:u99';
            else if (c === 'protocol') v.protocol = 'trojan';
            else if (c === 'dialer') v.chainDigest = 'path8-front2';
            else if (c === 'family') v.family = '6';
            else if (c === 'wan') v.epoch.wanEpoch += 1;
            else if (c === 'method') v.method = 'tcping';
            return H.sampleIdentityMatch(v, base, {});
        });
        return {eligible};
    }
    if (n === 16) {
        const savedS = (i.saved || []).map(String);
        const cands = (i.screen || []).map((u, idx) => {
            const ms = (i.ms || [])[idx];
            const ws = webCandSample(String(u), ms, 10000);
            return Object.assign(ws, {sampleId: 'lat' + u, seq: idx + 1});
        });
        const meta = {};
        savedS.forEach(u => { meta[u] = R12_META['A:u' + u] || {protocol: 'vless', connectionDigest: 'c' + u, chainDigest: 'path' + u}; });
        const best = H.selectCandidate({strategy: 'best_latency', order: savedS, system: String(i.current), candidates: cands, nowMs: 12000, epoch: EPOCH, meta});
        const empty = H.selectCandidate({strategy: 'best_latency', order: savedS, system: String(i.current), candidates: [], nowMs: 12000, epoch: EPOCH, meta});
        const win = best.candidate === null ? null : (i.saved.find(x => String(x) === best.candidate) ?? null);
        return {winner: win, onEmpty: empty.reason, downgrade: !(empty.candidate === null && empty.strategy === 'best_latency')};
    }
    if (n === 17) {
        const schemas = Array.isArray(i.schema) ? i.schema : [i.schema];
        let firstRes = null;
        for (const sc of schemas) {
            const initKv = sc === 1
                ? {ss_failover_s4_3: String(i.backup[0]), fss_failover_node_identity: 'id4', fss_node_failover_identity: 'sentinel_new_key'}
                : {fss_node_failover_backup: String(i.backup[0]), fss_node_failover_identity: 'id4', ss_failover_s4_3: '99'};
            const r0 = H.readFailoverBackup(initKv, sc);
            const kv1 = backupWriteKeysOnly(initKv, sc, i.backup[1]);
            const r1 = H.readFailoverBackup(kv1, sc);
            const clr = H.previewClearBackup({kv: kv1, schema: sc, policy: mkPolicy({mode: 'auto', strategy: 'backup'})});
            const kv2 = clr.nextKv;
            const r2 = H.readFailoverBackup(kv2, sc);
            const idAfter = H.readFailoverBackupIdentity(kv2, sc);
            if (sc === 1) assert.equal(kv2.fss_node_failover_identity, 'sentinel_new_key');
            else assert.equal(kv2.ss_failover_s4_3, '99');
            assert.equal(clr.strategyPreserved, true);
            const curRes = {reads: [r0, r1, r2], onClear: clr.modeAfter, staleId: idAfter !== null};
            if (firstRes === null) firstRes = curRes;
            else assert.deepEqual(curRes, firstRes);
        }
        return firstRes;
    }
    if (n === 18) {
        const ordS = i.order.map(String), sysS = String(i.system);
        const meta = {};
        i.order.forEach(u => { meta[String(u)] = R12_META['A:u' + u] || {protocol: 'vless', connectionDigest: 'c' + u, chainDigest: 'path' + u}; });
        const cands = i.order.map((u, idx) => {
            const ms = i.latency[idx];
            const ws = webCandSample(String(u), ms, 49000);
            return Object.assign(ws, {sampleId: 't18_' + u, seq: idx + 1});
        });
        const refs = [{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: sysS, locator: i.system},
            {owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: String(i.fixed), locator: i.fixed},
            {owner: 'rtc', role: 'webrtc', family: '4', active: true, binding: 'follow', uid: null, locator: null}];
        const chosen = [], newBk = [], newFo = [];
        let fixedAfter = null;
        ['backup', 'next', 'best_latency'].forEach(stg => {
            const sel = H.selectCandidate({strategy: stg, backup: String(i.backup), order: ordS, system: sysS, candidates: cands, nowMs: 50000, epoch: EPOCH, meta});
            const origC = i.order.find(x => String(x) === sel.candidate);
            chosen.push(origC);
            const post = H.computePostSwitch({strategy: stg, system: i.system, backup: i.backup, candidate: origC});
            newBk.push(post.newBackup);
            const rr = H.applySwitchToRefs(refs, sel.candidate, origC);
            newFo.push(rr.followOwners.length ? origC : null);
            rr.refs.forEach(r => { if (r.role === 'fallback') fixedAfter = r.locator; });
        });
        return {chosen, newBackup: newBk, newFollow: newFo, fixed: fixedAfter};
    }
    if (n === 19) return {cooldown: (i.attempts || []).map(a => H.actionCooldownSec(a)), return: H.restorePrimaryMode({original: i.original}).mode};
    if (n === 20) {
        const hr = H.handoffHealthModel(H.makeHandoffData(), serverCtx());
        assert.equal(hr.out.decision, 'submitted');
        const p = hr.plan;
        const pairConsistent = p.newSystem === p.candidate && (p.swapBackup ? p.newBackup === p.oldSystem : p.newBackup === p.oldBackup);
        const cuts = (i.cut || ['disconnect', 'load', 'persist', 'undo']).map(c => {
            const m = {disconnect: 'disconnect', reply: 'disconnect', load: 'load', loading: 'load', persist: 'persist', saved: 'persist', undo: 'undo'};
            return m[c] || c;
        });
        const result = cuts.map(c => runPr2FaultForCut(c, i.shellPrefix));
        const anyPartial = result.some(r => r.partialSwap);
        return {result, outcomes: result.map(r => r.outcome), partialSwap: !pairConsistent || anyPartial};
    }
    return null;
}

function webCandSample(uid, ms, monoMs) {
    const key = String(uid).startsWith('A:') ? String(uid) : ('A:u' + String(uid));
    const m = R12_META[key] || {protocol: 'vless', connectionDigest: 'c' + uid, chainDigest: 'path' + uid};
    return mkSample({sampleId: 'w_' + uid, seq: 1, source: 'webtest', uid, protocol: m.protocol, connectionDigest: m.connectionDigest,
        chainDigest: m.chainDigest, result: ms === null ? 'timeout' : 'ok', latencyMs: ms, monoMs});
}

const S109_EXPECTED = [
    [1, {runner: 'no_listener', kind: ['single', 'batch'], system: 'ok'}, {class: 'runner_error', switches: 0, retry: 'runner'}],
    [2, {runner: ['canceled', 'wrong_owner'], elapsedMs: null}, {accepted: 0, failures: 0, switches: 0}],
    [3, {sequence: 'FF|FFT', N: 3}, {warmup: 2, eligibleAfter: 3, triggers: 1}],
    [4, {n: 10, K: 2, fail: [2, 3], threshold: 100, successMs: [[100, 100], [100, 101], []], remaining: 'timeout', evaluateSeparately: true},
        {countHit: [false, true], meanHit: [false, true, false], maxActionsPerRound: 1}],
    [5, {sampleEpoch: 4, wanEpoch: 5, coreRestart: true}, {first: 'wan', window: 0, switches: 0}],
    [6, {hits: 3, sampleIds: ['s1', 's1'], event: 'E17', priorWindow: 'full_minus_one'}, {accepted: 1, actions: 1, receipts: 1}],
    [7, {lastEnd: 100, attempt: 1, now: [159, 160], fullWindow: true}, {eligible: [false, true], delay: 60}],
    [8, {successIds: ['s1', 's1', 's2', 's3'], restartAttempts: 3}, {streak: [1, 1, 2, 3], resetAt: 's3', fourthBeforeReset: false}],
    [9, {source: ['off', 'new', 'same_scope', 'multi_close', 'multi_restart', 'unknown_scope']}, {mode: ['off', 'notify', 'auto', 'notify', 'notify', 'notify']}],
    [10, {mode: ['off', 'notify', 'auto'], systemFailure: true, authorizedCandidate: true}, {sampling: [false, true, true], actions: [0, 0, 1]}],
    [11, {system: 'ok', fault: ['ipv6', 'netflix', 'dialer', 'domestic']}, {events: 4, switches: 0}],
    [12, {policy: ['single_close_unconfirmed', 'multi_restart'], events: 257, max: 256}, {autoAllowed: false, retained: 256, evicted: 1}],
    [13, {ageSec: [899, 900, 901], latencyMs: 0}, {eligible: [true, false, false], nextFallback: false}],
    [14, {periodSec: 1200, ageSec: [1199, 1200, 1201, null]}, {eligible: [true, false, false, false]}],
    [15, {change: ['alias', 'id_reused', 'protocol', 'dialer', 'family', 'wan', 'method']}, {eligible: [true, false, false, false, false, false, false]}],
    [16, {saved: [2, 41, 8], screen: [2, 8, 41], ms: [null, 11, 11], current: 2}, {winner: 41, onEmpty: 'NO_CANDIDATE', downgrade: false}],
    [17, {schema: [1, 2], system: 8, backup: [4, 2, null]}, {reads: [4, 2, null], onClear: 'notify', staleId: false}],
    [18, {system: 2, backup: 8, order: [2, 8, 41], latency: [null, 8, 2], fixed: 2, follow: 2}, {chosen: [8, 8, 41], newBackup: [2, 8, 8], newFollow: [8, 8, 41], fixed: 2}],
    [19, {attempts: [1, 2, 3, 4], action: 'switch', original: 2}, {cooldown: [60, 180, 300, 300], return: 'manual'}],
];

function assertHandoffFault(c, d, code) {
    const out = H.computeHandoffEnvelope(H.makeRequest(H.HANDOFF_METHOD, d || H.makeHandoffData()), c);
    assert.equal(out.kind, 'error', `expected error ${code}, got ${JSON.stringify(out)}`);
    assert.equal(out.data.code, code, JSON.stringify(out.data));
    assert.equal(out.data.writes, 0);
    assert.equal(H.validateFaultData(out.data), true);
}

function testProductionBoundaryClean() {
    for (const k of ['runS109Case', 's109', 'simulateSwitchTransaction', 'simulateSwitchFaults', 'planBackupWrite']) {
        assert.equal(H[k], undefined, `production must not export ${k}`);
    }
    const shText = fs.readFileSync(HEALTH_SH, 'utf8');
    for (const sym of ['hl_s109', 's109_case', 'hl_sim_tx', 'hl_backup_write', 'compute_backup_write']) {
        assert.ok(!shText.includes(sym), `shell production must not embed ${sym}`);
    }
}

function testThresholdStrictRangeIndependently() {
    const badPolicies = [
        [{consecutive: 1}, 'policy.consecutive'], [{consecutive: 6}, 'policy.consecutive'], [{consecutive: 0}, 'policy.consecutive'],
        [{countWindow: 9, maxFailures: 2}, 'policy.countWindow'], [{countWindow: 11, maxFailures: 2}, 'policy.countWindow'],
        [{countWindow: 20, maxFailures: 1}, 'policy.maxFailures'], [{countWindow: 10, maxFailures: 9}, 'policy.maxFailures'],
        [{countWindow: 10, maxFailures: null}, 'policy.maxFailures'], [{countWindow: null, maxFailures: 2}, 'policy.countWindow'],
        [{meanWindow: 9, maxMeanMs: 100}, 'policy.meanWindow'], [{meanWindow: 25, maxMeanMs: 100}, 'policy.meanWindow'],
        [{meanWindow: 10, maxMeanMs: 99}, 'policy.maxMeanMs'], [{meanWindow: 10, maxMeanMs: 125}, 'policy.maxMeanMs'],
        [{meanWindow: 10, maxMeanMs: 999}, 'policy.maxMeanMs'], [{meanWindow: 10, maxMeanMs: 1001}, 'policy.maxMeanMs'],
        [{meanWindow: 10, maxMeanMs: null}, 'policy.maxMeanMs'], [{meanWindow: null, maxMeanMs: 100}, 'policy.meanWindow'],
        [{consecutive: null, countWindow: null, meanWindow: null}, 'policy'],
        [{intervalClass: 0}, 'policy.intervalClass'], [{intervalClass: 6}, 'policy.intervalClass'],
        [{historyLines: 1500}, 'policy.historyLines'],
    ];
    for (const [ov, pathPart] of badPolicies) {
        const req = H.makeEvaluateRequest({policy: mkPolicy(ov)});
        const env = H.computeEvaluateEnvelope(req);
        assert.equal(env.kind, 'error', `expected error for ${JSON.stringify(ov)}`);
        assert.equal(env.data.code, 'INVALID_POLICY');
        assert.equal(env.data.path, pathPart);
        assert.equal(env.data.writes, 0);
        assert.notEqual(env.data.decision, 'verify_candidate');
        assert.equal(H.evaluateHealthModel(req.data, {}).fault.code, 'INVALID_POLICY');
    }
    // Boundary valid values pass policy validation.
    for (const ov of [
        {consecutive: 2}, {consecutive: 5}, {consecutive: null, countWindow: 10, maxFailures: 2},
        {consecutive: null, countWindow: 15, maxFailures: 8}, {consecutive: null, meanWindow: 20, maxMeanMs: 100},
        {consecutive: null, meanWindow: 15, maxMeanMs: 500}, {consecutive: null, meanWindow: 10, maxMeanMs: 1000},
    ]) {
        assert.equal(H.policyError(mkPolicy(ov)), null, JSON.stringify(ov));
        assert.equal(H.computeEvaluateEnvelope(H.makeEvaluateRequest({policy: mkPolicy(ov)})).kind, 'response');
    }
    // Wrong JSON types also return error envelopes.
    assert.equal(H.computeEvaluateEnvelope(H.makeEvaluateRequest({policy: mkPolicy({consecutive: '3'})})).kind, 'error');
}

function testWarmupFreshnessAndCooldownNewWindow() {
    // Empty window never decrements warmup.
    const wEmpty = H.evaluateHealthModel(H.makeEvaluateData({warmupRemaining: 2, window: []}), {});
    assert.equal(wEmpty.out.decision, 'ignore');
    assert.equal(wEmpty.out.warmupRemaining, 2);

    // Duplicate last sample does not decrement warmup or clear counters.
    const wDup = H.evaluateHealthModel(H.makeEvaluateData({warmupRemaining: 1}), {lastSampleId: 's5'});
    assert.equal(wDup.out.warmupRemaining, 1);
    assert.equal(wDup.out.decision, 'ignore');

    // Fresh valid current sample decrements warmup via stepHealth and never enters threshold window.
    let st = H.initialHealthState(EPOCH, {systemUid: 'A:u2'});
    st.attempts = 2; st.cooldownUntilMs = 0; st.successStreak = 2;
    for (let i = 1; i <= 2; i++) {
        st = H.stepHealth(st, mkSample({sampleId: 'wf' + i, seq: i, monoMs: i * 1000, result: 'ok', latencyMs: 10}), {policy: mkPolicy()}).state;
        assert.equal(st.window.length, 0, 'warmup sample must not enter threshold window');
        assert.equal(st.warmupRemaining, 2 - i);
        assert.equal(st.successStreak, 2, 'warmup S must not change successStreak');
        assert.equal(st.attempts, 2);
    }
    // Now three fresh failures trigger once without warmup Fs counted.
    for (let i = 3; i <= 5; i++) {
        const r = H.stepHealth(st, mkSample({sampleId: 'pf' + i, seq: i, monoMs: i * 1000, result: 'timeout', latencyMs: null}), {policy: mkPolicy(), order: R12_ORDER, ctx: {meta: R12_META}});
        st = r.state;
        assert.equal(r.triggers, i === 5 ? 1 : 0);
        assert.ok(st.window.every(s => s.seq >= 3));
    }

    // Old S cannot increment streak or clear attempts/cooldown.
    const oldS = H.evaluateHealthModel(H.makeEvaluateData({
        window: [mkSample({sampleId: 'old1', seq: 10, monoMs: 10000, result: 'ok', latencyMs: 5})],
        successStreak: 2, attempts: 3, cooldownUntilMs: 99999, nowMs: 20000,
    }), {lastSampleId: 'old1', lastSeq: 10});
    assert.equal(oldS.out.decision, 'ignore');
    assert.equal(oldS.out.successStreak, 2);
    assert.equal(oldS.out.attempts, 3);
    assert.equal(oldS.out.cooldownUntilMs, 99999);
    // Stale seq <= lastSeq with different sampleId also cannot clear.
    const oldS2 = H.evaluateHealthModel(H.makeEvaluateData({
        window: [mkSample({sampleId: 'otherS', seq: 8, monoMs: 8000, result: 'ok', latencyMs: 5})],
        successStreak: 2, attempts: 3, cooldownUntilMs: 99999, nowMs: 20000,
    }), {lastSeq: 10});
    assert.equal(oldS2.out.attempts, 3);
    assert.equal(oldS2.out.successStreak, 2);

    // Cooldown at boundary requires full new window after lastActionEndMs.
    const baseWin = [
        mkSample({sampleId: 'b1', seq: 1, monoMs: 70000, result: 'timeout', latencyMs: null}),
        mkSample({sampleId: 'b2', seq: 2, monoMs: 80000, result: 'timeout', latencyMs: null}),
        mkSample({sampleId: 'b3', seq: 3, monoMs: 90000, result: 'timeout', latencyMs: null}),
    ];
    const rOld = H.evaluateHealthModel(H.makeEvaluateData({window: baseWin, cooldownUntilMs: 160000, nowMs: 160000}), {lastActionEndMs: 100000});
    assert.ok(!['verify_candidate', 'request_action'].includes(rOld.out.decision), JSON.stringify(rOld.out));
    // Two new post-action failures < N=3 still cannot trigger even though pre-cooldown old failures are in window.
    const mixed = baseWin.concat([
        mkSample({sampleId: 'n1', seq: 4, monoMs: 170000, result: 'timeout', latencyMs: null}),
        mkSample({sampleId: 'n2', seq: 5, monoMs: 180000, result: 'timeout', latencyMs: null}),
    ]);
    const rPart = H.evaluateHealthModel(H.makeEvaluateData({window: mixed, cooldownUntilMs: 160000, nowMs: 180000}), {lastActionEndMs: 100000});
    assert.ok(!['verify_candidate', 'request_action'].includes(rPart.out.decision));
    // Three new post-action failures + cooldown elapsed -> verify_candidate.
    const fullNew = mixed.concat([mkSample({sampleId: 'n3', seq: 6, monoMs: 190000, result: 'timeout', latencyMs: null})]);
    const rFull = H.evaluateHealthModel(H.makeEvaluateData({window: fullNew, cooldownUntilMs: 160000, nowMs: 190000}), {lastActionEndMs: 100000, meta: R12_META});
    assert.equal(rFull.out.decision, 'verify_candidate');
    // Standard wire EvaluateIn without out-of-band lastActionEndMs: eligible when nowMs >= cooldownUntilMs and full window present; held when nowMs < cooldownUntilMs.
    const rWireEligible = H.evaluateHealthModel(H.makeEvaluateData({cooldownUntilMs: 1000, nowMs: 36000}), {meta: R12_META});
    assert.equal(rWireEligible.out.decision, 'verify_candidate');
    const rWireHold = H.evaluateHealthModel(H.makeEvaluateData({cooldownUntilMs: 50000, nowMs: 36000}), {meta: R12_META});
    assert.equal(rWireHold.out.decision, 'hold');
    assert.equal(rWireHold.out.reason, 'COOLDOWN');
}

function testFrontAndIndependentSourcesNeverEnterFWindow() {
    let st = H.initialHealthState(EPOCH, {systemUid: 'A:u2', warmup: 0});
    const badInputs = [
        [mkSample({sampleId: 'ft1', seq: 1, result: 'timeout', latencyMs: null, layer: 'front'}), {}],
        [mkSample({sampleId: 'ft2', seq: 2, result: 'fail', latencyMs: null, layer: 'front'}), {}],
        [mkSample({sampleId: 'ft3', seq: 3, result: 'timeout', latencyMs: null, layer: 'transport'}), {frontFailed: true}],
        [mkSample({sampleId: 'i6', seq: 4, result: 'timeout', latencyMs: null, family: '6'}), {}],
        [mkSample({sampleId: 'dom', seq: 5, source: 'domestic', result: 'timeout', latencyMs: null}), {}],
        [mkSample({sampleId: 'biz', seq: 6, source: 'business', result: 'timeout', latencyMs: null}), {}],
        [mkSample({sampleId: 'nf', seq: 7, source: 'netflix', result: 'timeout', latencyMs: null}), {}],
        [mkSample({sampleId: 'wt', seq: 8, source: 'webtest', result: 'timeout', latencyMs: null}), {}],
    ];
    for (const [s, prior] of badInputs) {
        const r = H.ingestSample(st, s, prior);
        assert.equal(r.enterWindow, undefined);
        assert.equal(r.accepted, false, JSON.stringify(r));
        assert.equal(r.failures, 0);
        assert.equal(r.windowResult, null);
        st = r.state;
    }
    assert.equal(st.window.length, 0);
    assert.ok(st.log.events.length >= badInputs.length, 'classified events recorded in memory log');
    // Attributable transport timeout still counts as F.
    const goodF = H.ingestSample(st, mkSample({sampleId: 'realF', seq: 9, result: 'timeout', latencyMs: null, layer: 'transport'}), {});
    assert.equal(goodF.accepted, true);
    assert.equal(goodF.failures, 1);
}

function testCandidateMetadataSourceAndOrder() {
    const now = 100000000;
    // best_latency without meta -> CANDIDATE_METADATA_MISSING, never selected.
    const noMeta = H.selectCandidate({strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: now, epoch: EPOCH,
        candidates: [webCandSample('A:u8', 5, now - 1000)]});
    assert.equal(noMeta.candidate, null);
    assert.equal(noMeta.rejected.find(r => r.uid === 'A:u8').reason, 'CANDIDATE_METADATA_MISSING');
    const evNoMeta = H.evaluateHealthModel(H.makeEvaluateData({policy: mkPolicy({strategy: 'best_latency'}), nowMs: now}), {candidates: [webCandSample('A:u8', 5, now - 1000)]});
    assert.equal(evNoMeta.out.candidate, null);
    assert.equal(evNoMeta.out.decision, 'notify');
    assert.equal(evNoMeta.out.reason, 'NO_CANDIDATE');
    assert.equal(evNoMeta.out.rejected.find(r => r.uid === 'A:u8').reason, 'CANDIDATE_METADATA_MISSING');

    // Incomplete meta keys -> CANDIDATE_METADATA_MISSING.
    for (const missing of ['protocol', 'connectionDigest', 'chainDigest']) {
        const m = clone(R12_META);
        delete m['A:u8'][missing];
        const sel = H.selectCandidate({strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: now, epoch: EPOCH,
            meta: m, candidates: [webCandSample('A:u8', 5, now - 1000)]});
        assert.equal(sel.candidate, null);
        assert.equal(sel.rejected.find(r => r.uid === 'A:u8').reason, 'CANDIDATE_METADATA_MISSING');
    }

    // Runner sample and trojan/protocol/conn/chain mismatch cannot impersonate candidate.
    const runnerSample = Object.assign(webCandSample('A:u8', 5, now - 1000), {source: 'runner'});
    const selRunner = H.selectCandidate({strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: now, epoch: EPOCH, meta: R12_META, candidates: [runnerSample]});
    assert.equal(selRunner.candidate, null);
    assert.equal(selRunner.rejected.find(r => r.uid === 'A:u8').reason, 'SOURCE_MISMATCH');

    for (const [field, badVal, code] of [
        ['protocol', 'trojan', 'PROTOCOL_MISMATCH'], ['connectionDigest', 'fakeConn', 'CONNECTION_MISMATCH'], ['chainDigest', 'fakePath', 'CHAIN_MISMATCH'],
    ]) {
        const bad = Object.assign(webCandSample('A:u8', 5, now - 1000), {[field]: badVal});
        const sel = H.selectCandidate({strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: now, epoch: EPOCH, meta: R12_META, candidates: [bad]});
        assert.equal(sel.candidate, null);
        assert.equal(sel.rejected.find(r => r.uid === 'A:u8').reason, code);
        // backup/next must NOT be rejected because of unrelated/mismatched webtest samples (M4).
        const bSel = H.selectCandidate({strategy: 'backup', backup: 'A:u8', order: R12_ORDER, system: 'A:u2', meta: R12_META, candidates: [bad]});
        assert.equal(bSel.candidate, 'A:u8');
    }

    // TTL boundary still exact after meta enforcement.
    for (const [age, exp] of [[899, true], [900, false], [901, false]]) {
        const sel = H.selectCandidate({strategy: 'best_latency', policy: mkPolicy({strategy: 'best_latency', testPeriodSec: null}),
            order: R12_ORDER, system: 'A:u2', nowMs: now, epoch: EPOCH, meta: R12_META,
            candidates: [webCandSample('A:u8', 0, now - age * 1000)]});
        assert.equal(sel.candidate !== null, exp, `age ${age}`);
    }

    // Handoff requires saved order, candidate in order, and next follows saved order.
    let c = serverCtx(); delete c.order; delete c.savedOrder;
    assertHandoffFault(c, null, 'CANDIDATE_METADATA_MISSING');
    c = serverCtx(); c.order = ['A:u2', 'A:u41'];
    assertHandoffFault(c, null, 'CANDIDATE_NOT_IN_ORDER');
    c = serverCtx();
    c.policy.strategy = 'next'; c.grant.strategy = 'next'; delete c.grant.backup;
    c.round.decision = 'request_action';
    c.verification.path = ['A:u8'];
    // next after A:u2 is A:u8; choose A:u41 (in order but wrong saved-order next) -> blocked.
    const nextWrongD = H.makeHandoffData({candidate: 'A:u41', verifiedPathDigest: 'path41'});
    c.verification.candidate = 'A:u41'; c.verification.verifiedPathDigest = 'path41';
    c.proofs.verify8.candidate = 'A:u41'; c.proofs.verify8.verifiedPathDigest = 'path41';
    c.meta['A:u41'] = clone(R12_META['A:u41']);
    assertHandoffFault(c, nextWrongD, 'CANDIDATE_ORDER_MISMATCH');
}

function testProofNowMsAndEventKeyConsumption() {
    for (const field of ['epoch', 'grantId', 'candidate']) {
        for (const mode of ['delete', 'null']) {
            const c = serverCtx();
            if (mode === 'delete') delete c.proofs.verify8[field];
            else c.proofs.verify8[field] = null;
            assertHandoffFault(c, null, 'PROOF_INVALID');
        }
    }
    let c = serverCtx(); c.proofs.verify8.epoch.loadedRevision = 13;
    assertHandoffFault(c, null, 'EPOCH_MISMATCH');
    c = serverCtx(); c.verification.epoch.loadedRevision = 13;
    assertHandoffFault(c, null, 'EPOCH_MISMATCH');
    c = serverCtx(); delete c.nowMs;
    assertHandoffFault(c, null, 'INVALID_REQUEST');
    c = serverCtx(); c.proofs.verify8.expiresAtMs = 36000; // boundary expired (nowMs=36000)
    assertHandoffFault(c, null, 'PROOF_EXPIRED');
    c = serverCtx(); c.proofs.verify8.expiresAtMs = 'later';
    assertHandoffFault(c, null, 'PROOF_INVALID');

    // nextCtx consumes proofId and eventKey; all replays rejected.
    const r1 = H.handoffHealthModel(H.makeHandoffData(), serverCtx());
    assert.equal(r1.fault, undefined, JSON.stringify(r1));
    assert.equal(r1.nextCtx.proofs.verify8.consumed, true);
    assert.ok(r1.nextCtx.usedProofIds.includes('verify8'));
    assert.ok(r1.nextCtx.submittedEventKeys.includes(r1.detail.eventKey));

    // Same proof same event.
    let rep = H.handoffHealthModel(H.makeHandoffData(), r1.nextCtx);
    assert.equal(rep.fault.code, 'PROOF_CONSUMED');
    // Same proof different eventId.
    c = clone(r1.nextCtx);
    rep = H.handoffHealthModel(H.makeHandoffData({eventId: 'E99'}), c);
    assert.ok(rep.fault, 'same proof different event must be rejected');
    // New proof + new eventId + same round seq (round eventId also updated) -> ROUND_ALREADY_SUBMITTED via submittedEventKeys.
    c = clone(r1.nextCtx);
    c.round.eventId = 'E99';
    c.proofs.verify8new = Object.assign({}, c.proofs.verify8, {proofId: 'verify8new', eventId: 'E99', consumed: false});
    rep = H.handoffHealthModel(H.makeHandoffData({eventId: 'E99', proofId: 'verify8new'}), c);
    assert.ok(rep.fault, 'new proof same seq must be rejected');
    assert.equal(rep.fault.code, 'ROUND_ALREADY_SUBMITTED');
}

function testRestartGrantAndFullPathFollowerVerification() {
    // Restart requires grantId even on threshold hit.
    const rNoGrant = H.evaluateHealthModel(H.makeEvaluateData({policy: mkPolicy({action: 'restart', grantId: null})}), {});
    assert.equal(rNoGrant.out.decision, 'hold');
    assert.equal(rNoGrant.out.reason, 'NO_GRANT');
    const rOkGrant = H.evaluateHealthModel(H.makeEvaluateData({policy: mkPolicy({action: 'restart', grantId: 'G1'})}), {shunt: false});
    assert.equal(rOkGrant.out.decision, 'request_action');

    // Candidate full path evidence required.
    let c = serverCtx(); delete c.verification;
    assertHandoffFault(c, null, 'VERIFICATION_MISSING');
    c = serverCtx(); delete c.verification.path;
    assertHandoffFault(c, null, 'PATH_UNVERIFIED');
    c = serverCtx(); c.verification.cycle = ['A:u8', 'A:u9', 'A:u8'];
    assertHandoffFault(c, null, 'CHAIN_CYCLE');
    c = serverCtx(); c.verification.verifiedPathDigest = 'wrong-digest';
    assertHandoffFault(c, null, 'PATH_DIGEST_MISMATCH');

    // Inactive follows are excluded and never require verification (default ctx includes inactive follows and passes).
    const okBase = H.handoffHealthModel(H.makeHandoffData(), serverCtx());
    assert.equal(okBase.fault, undefined);

    // Active follower without verification evidence -> blocked.
    c = serverCtx(); delete c.followVerifications;
    assertHandoffFault(c, null, 'FOLLOW_PATH_UNVERIFIED');
    c = serverCtx(); c.followVerifications['rtc.4'].path = [];
    assertHandoffFault(c, null, 'FOLLOW_PATH_UNVERIFIED');
    c = serverCtx(); delete c.followVerifications['rtc.4'].verifiedPathDigest;
    assertHandoffFault(c, null, 'FOLLOW_PATH_UNVERIFIED');
    c = serverCtx(); c.followVerifications['rtc.4'].cycle = ['x', 'x'];
    assertHandoffFault(c, null, 'FOLLOW_PATH_UNVERIFIED');
    c = serverCtx(); c.followVerifications['rtc.4'].epoch.loadedRevision = 99;
    assertHandoffFault(c, null, 'EPOCH_MISMATCH');
    c = serverCtx(); c.followVerifications['rtc.4'].landingUid = 'A:u41';
    assertHandoffFault(c, null, 'FOLLOW_PATH_UNVERIFIED');

    // Active IPv6 follower requires explicit family 6 evidence.
    const addV6 = (c, d) => {
        c.refs.push({owner: 'v6svc', role: 'service', family: '6', active: true, binding: 'follow', uid: null});
        d.followOwners = ['rtc.4', 'v6svc.6'];
        c.grant.followOwners = ['rtc.4', 'v6svc.6'];
        c.proofs.verify8.followOwners = ['rtc.4', 'v6svc.6'];
    };
    c = serverCtx(); { const d = H.makeHandoffData(); addV6(c, d); assertHandoffFault(c, d, 'FOLLOW_PATH_UNVERIFIED'); }
    c = serverCtx();
    {
        const d = H.makeHandoffData(); addV6(c, d);
        c.followVerifications['v6svc.6'] = {family: '4', ok: true, path: ['A:u8'], verifiedPathDigest: 'p6', epoch: clone(EPOCH)};
        assertHandoffFault(c, d, 'FOLLOW_PATH_UNVERIFIED'); // wrong family evidence for IPv6 follow
    }
    c = serverCtx();
    {
        const d = H.makeHandoffData(); addV6(c, d);
        c.followVerifications['v6svc.6'] = {family: '6', ok: true, path: ['A:u8'], verifiedPathDigest: 'p6', epoch: clone(EPOCH)};
        const ok6 = H.computeHandoffEnvelope(H.makeRequest(H.HANDOFF_METHOD, d), c);
        assert.equal(ok6.kind, 'response', JSON.stringify(ok6));
    }

    // Inactive token smuggled into followOwners -> scope mismatch blocked.
    c = serverCtx(); c.grant.followOwners = ['rtc.4', 'inactiveFollow.4'];
    c.proofs.verify8.followOwners = ['rtc.4', 'inactiveFollow.4'];
    assertHandoffFault(c, H.makeHandoffData({followOwners: ['rtc.4', 'inactiveFollow.4']}), 'GRANT_CHANGED');
}

function testRecursiveRedaction() {
    const secretUuid = '550e8400-e29b-41d4-a716-446655440000';
    const raw = {
        password: 'plain-password-1', passwd: 'p2', secret: 's3', token: 'tok-123', uuid: secretUuid,
        apikey: 'ak-1', privatekey: 'pk-1', sub_url: 'https://sub.example.invalid/path',
        nested: [{note: 'keep-me', password: 'nested-pw', inner: {api_key: 'api-secret-99'}}],
    };
    const red = H.redactValue(raw, null);
    assert.equal(red.nested[0].note, 'keep-me');
    for (const v of [red.password, red.passwd, red.secret, red.token, red.uuid, red.apikey, red.privatekey, red.sub_url, red.nested[0].password, red.nested[0].inner.api_key]) {
        assert.equal(typeof v, 'string');
        assert.ok(v.startsWith('sha:'), `expected sha digest, got ${v}`);
    }
    const evStr = JSON.stringify(H.sanitizeHealthEvent({eventId: 'E1', reason: 'WINDOW_HIT', rejected: [raw]}));
    for (const leak of ['plain-password-1', 'tok-123', secretUuid, 'nested-pw', 'api-secret-99', 'sub.example.invalid']) {
        assert.ok(!evStr.includes(leak), `leaked ${leak} in ${evStr}`);
    }
    // Bare credential string patterns without :// must also be redacted; normal diagnostics preserved.
    for (const s of [secretUuid, 'token=live_secret_abc', 'password: hunter2', 'Bearer abcdef123456']) {
        const r = H.redactValue(s, null);
        assert.ok(r.startsWith('sha:'), `bare credential not redacted: ${s} -> ${r}`);
    }
    assert.equal(H.redactValue('WINDOW_HIT', null), 'WINDOW_HIT');
    assert.equal(H.redactValue('A:u8', null), 'A:u8');

    // Fault expected/observed redaction (key context and value pattern), normal diagnostics preserved.
    const f1 = H.faultEnvelope(H.EVAL_METHOD, 'INVALID_REQUEST', 'data.password', 'repair', 'supersecret-value', 'normalpw');
    assert.ok(!JSON.stringify(f1).includes('supersecret-value'));
    assert.ok(!JSON.stringify(f1).includes('normalpw'));
    assert.equal(f1.data.writes, 0);
    const f2 = H.faultEnvelope(H.EVAL_METHOD, 'INVALID_REQUEST', 'data', 'preview', 'token=abc12345', 'auto');
    assert.ok(f2.data.expected.startsWith('sha:'));
    assert.equal(f2.data.observed, 'auto');
}


function testStreakFreshnessCap() {
    const capCtx = cap => ({meta: R12_META, ...(cap === undefined ? {} : {maxSampleAgeMs: cap})});
    const mk = (ageMs, testPeriodSec, prevStreak) => {
        const now = 5000000;
        const lastMono = now - ageMs;
        const win = [
            mkSample({sampleId: 'oldF1', seq: 1, monoMs: lastMono - 2000, result: 'timeout', latencyMs: null}),
            mkSample({sampleId: 'oldF2', seq: 2, monoMs: lastMono - 1000, result: 'timeout', latencyMs: null}),
            mkSample({sampleId: 'curS', seq: 3, monoMs: lastMono, result: 'ok', latencyMs: 10}),
        ];
        return H.makeEvaluateData({window: win, nowMs: now, attempts: 3, cooldownUntilMs: 99999, successStreak: prevStreak,
            policy: mkPolicy({consecutive: 5, testPeriodSec})});
    };
    // Reviewer example: sample monoMs=100 vs nowMs=3600100 (age=3600000) must not increment or reset.
    const reviewerExample = H.evaluateHealthModel(H.makeEvaluateData({
        window: [mkSample({sampleId: 'f1', seq: 1, monoMs: 60, result: 'timeout', latencyMs: null}),
            mkSample({sampleId: 'f2', seq: 2, monoMs: 80, result: 'timeout', latencyMs: null}),
            mkSample({sampleId: 'sOld', seq: 3, monoMs: 100, result: 'ok', latencyMs: 5})],
        nowMs: 3600100, successStreak: 2, attempts: 3, cooldownUntilMs: 99999, policy: mkPolicy({consecutive: 5}),
    }), capCtx(undefined));
    assert.equal(reviewerExample.out.successStreak, 2);
    assert.equal(reviewerExample.out.attempts, 3);
    assert.equal(reviewerExample.out.cooldownUntilMs, 99999);

    // Default cap 900000: age 899999 increments streak; age 900000 (boundary) does not.
    assert.equal(H.evaluateHealthModel(mk(899999, null, 2), capCtx(undefined)).out.successStreak, 3);
    assert.equal(H.evaluateHealthModel(mk(900000, null, 2), capCtx(undefined)).out.successStreak, 2);
    // testPeriodSec fallback: 1200s -> cap 1200000ms.
    assert.equal(H.evaluateHealthModel(mk(1100000, 1200, 2), capCtx(undefined)).out.successStreak, 3);
    assert.equal(H.evaluateHealthModel(mk(1200000, 1200, 2), capCtx(undefined)).out.successStreak, 2);
    // ctx.maxSampleAgeMs priority over policy.testPeriodSec.
    assert.equal(H.evaluateHealthModel(mk(600000, 1200, 2), capCtx(500000)).out.successStreak, 2);
    assert.equal(H.evaluateHealthModel(mk(499999, 1200, 2), capCtx(500000)).out.successStreak, 3);
    // Future sample (age < 0) never increments or resets.
    const rFut = H.evaluateHealthModel(mk(-1000, null, 2), capCtx(undefined));
    assert.equal(rFut.out.successStreak, 2);
    assert.equal(rFut.out.attempts, 3);
    // Missing monoMs is invalid Sample -> error envelope via computeEvaluateEnvelope.
    const bad = mk(100, null, 2);
    bad.window[2].monoMs = null;
    const badEnv = H.computeEvaluateEnvelope(H.makeRequest(H.EVAL_METHOD, bad));
    assert.equal(badEnv.kind, 'error');
    assert.equal(badEnv.data.code, 'SAMPLE_INVALID');

    // Threshold/TTL unaffected: window has 5 F (> K=4) including a stale tail S at monoMs=100 with nowMs=3600100.
    const winMix = [];
    for (let i = 0; i < 10; i++) {
        winMix.push(i < 5 ? mkSample({sampleId: 'f' + i, seq: i + 1, monoMs: 40 + i * 10, result: 'timeout', latencyMs: null})
            : mkSample({sampleId: 's' + i, seq: i + 1, monoMs: 40 + i * 10, result: 'ok', latencyMs: 5}));
    }
    const dThr = H.makeEvaluateData({window: winMix, nowMs: 3600100, attempts: 3, cooldownUntilMs: 99999, successStreak: 1,
        policy: mkPolicy({consecutive: null, countWindow: 10, maxFailures: 4})});
    const rThr = H.evaluateHealthModel(dThr, capCtx(undefined));
    assert.ok(rThr.out.hits.includes('countWindow'), JSON.stringify(rThr.out));
    assert.equal(rThr.out.attempts, 3);
    assert.equal(rThr.out.cooldownUntilMs, 99999);
    assert.equal(rThr.out.successStreak, 1);
}

function testS109AndOtherCoreBehaviors() {
    for (const [n, inp, exp] of S109_EXPECTED) {
        assert.deepEqual(runScenario(n, inp), exp, `S109-${n} scenario mismatch`);
    }

    // S109-20: driven by real #107/#124 shunt.apply mock failover switch (system=2, backup=8 -> system=8, backup=2).
    const s20 = runScenario(20, {cut: ['disconnect', 'load', 'persist', 'undo'], system: 2, backup: 8});
    assert.equal(s20.partialSwap, false);
    assert.deepEqual(s20.outcomes, ['query', 'old_running', 'old_running', 'protected']);
    assert.equal(s20.result.length, 4);
    for (const row of s20.result) {
        assert.equal(row.queryable, true, JSON.stringify(row));
        assert.equal(row.matchesQuery, true, JSON.stringify(row));
        assert.equal(row.partialSwap, false, JSON.stringify(row));
    }
    assert.equal(s20.result[0].confirmLostReply, true);
    assert.equal(s20.result[0].state, 'loaded');
    assert.equal(s20.result[0].nextAction, 'none');
    assert.deepEqual([s20.result[0].storeMain, s20.result[0].storeBackup], ['8', '2']);
    assert.equal(s20.result[1].state, 'old_running');
    assert.deepEqual([s20.result[1].storeMain, s20.result[1].storeBackup], ['2', '8']);
    assert.equal(s20.result[2].state, 'old_running');
    assert.deepEqual([s20.result[2].storeMain, s20.result[2].storeBackup], ['2', '8']);
    assert.equal(s20.result[3].state, 'protected');
    assert.equal(s20.result[3].guardState, 'active');
    assert.equal(s20.result[3].rollback, 'failed');
    // S109-01 kind genuinely affects validation and per-kind execution.
    assert.throws(() => runScenario(1, {runner: 'no_listener', kind: ['bogus'], system: 'ok'}));
    assert.throws(() => runScenario(1, {runner: 'no_listener', kind: [], system: 'ok'}));
    assert.deepEqual(runScenario(1, {runner: 'no_listener', kind: ['single'], system: 'ok'}), {class: 'runner_error', switches: 0, retry: 'runner'});
    assert.deepEqual(runScenario(1, {runner: 'no_listener', kind: ['batch'], system: 'ok'}), {class: 'runner_error', switches: 0, retry: 'runner'});

    // S109-17 negative control: non-backup strategy keeps auto mode on clear, and schema1 writer never touches new identity key.
    const kvS1 = {ss_failover_s4_3: '4', fss_node_failover_identity: 'UNTOUCHED', fss_failover_node_identity: 'legacy-id'};
    const afterS1 = backupWriteKeysOnly(kvS1, 1, 2);
    assert.equal(afterS1.fss_node_failover_identity, 'UNTOUCHED');
    assert.equal(afterS1.ss_failover_s4_3, '2');
    const polNext = mkPolicy({mode: 'auto', strategy: 'next'});
    const onClearNext = (polNext.mode === 'auto' && H.normalizeStrategy(polNext.strategy) === 'backup') ? 'notify' : polNext.mode;
    assert.equal(onClearNext, 'auto');

    // Policy migration table & interval mapping.
    assert.deepEqual(H.migratePolicy({kv: {'ss_failover_enable': '1', 'ss_failover_s4_1': '0'}, shunt: true}).mode, 'notify');
    assert.deepEqual(H.intervalRange(1), {minSec: 2, maxSec: 3});
    assert.deepEqual(H.intervalRange(5), {minSec: 32, maxSec: 63});

    // Action outcome attempts and restart lock still verified by real model.
    let ao = {attempts: 0, cooldownUntilMs: 0};
    ao = H.applyActionOutcome(ao, {busy: true}).state;
    assert.equal(ao.attempts, 0);
    for (const [endMs, expDelay] of [[100000, 60], [200000, 180], [300000, 300], [400000, 300]]) {
        const r = H.applyActionOutcome(ao, {status: 'finished', ok: false, endMonoMs: endMs});
        assert.equal(r.delaySec, expDelay);
        ao = r.state;
    }
    assert.equal(ao.attempts, 4);

    // Resource bounds: 256 entries and 256 KiB, merge dropCount, oldest completed evicted.
    let log = H.createEventLog();
    for (let i = 0; i < 257; i++) log = H.appendHealthEvent(log, {eventId: 'E' + i, roundId: 'r' + i, reason: 'R' + i, status: 'completed'});
    assert.equal(log.events.length, 256);
    assert.equal(log.evicted, 1);
    let big = H.createEventLog();
    for (let i = 0; i < 200; i++) big = H.appendHealthEvent(big, {eventId: 'B' + i, roundId: 'b' + i, reason: 'B' + i, compensation: 'x'.repeat(4000), status: 'completed'});
    assert.ok(big.bytes <= H.EVENT_MAX_BYTES);
    assert.ok(big.evicted > 0);
}

function testVmAndAdapter() {
    const code = fs.readFileSync(HEALTH_JS, 'utf8');
    const sandbox = {console};
    sandbox.globalThis = sandbox;
    vm.runInNewContext(code, sandbox, {filename: HEALTH_JS});
    assert.ok(sandbox.Fss4Health);
    const r = vm.runInNewContext('Fss4Health.computeEvaluateEnvelope(Fss4Health.makeEvaluateRequest())', sandbox);
    assert.equal(r.kind, 'response');
    assert.equal(r.data.decision, 'verify_candidate');

    let calls = 0;
    const adapter = H.createHealthAdapter({
        send: async (raw, meta) => {
            calls++; assert.equal(meta.readOnly, true);
            const env = JSON.parse(raw);
            return JSON.stringify(H.computeEvaluateEnvelope(env, {meta: R12_META}));
        },
    });
    assert.equal(adapter.handoff, undefined);
    return adapter.evaluate(H.makeEvaluateRequest()).then(res => {
        assert.equal(calls, 1);
        assert.equal(res.kind, 'response');
    });
}

// Build pure model parity vectors covering all review fixes for Shell/jq vs JS comparison.
function buildParityVectors() {
    const out = [];
    for (const n of [1, 6, 2, 5, 0]) {
        out.push({op: 'eval', input: {req: H.makeEvaluateData({policy: mkPolicy({consecutive: n})}), ctx: {meta: R12_META}}});
    }
    for (const [w, k] of [[9, 2], [10, 1], [10, 2], [10, 9], [15, 8]]) {
        out.push({op: 'eval', input: {req: H.makeEvaluateData({policy: mkPolicy({consecutive: null, countWindow: w, maxFailures: k})}), ctx: {meta: R12_META}}});
    }
    for (const t of [99, 100, 125, 1000, 1001]) {
        out.push({op: 'eval', input: {req: H.makeEvaluateData({policy: mkPolicy({consecutive: null, meanWindow: 10, maxMeanMs: t})}), ctx: {meta: R12_META}}});
    }
    out.push({op: 'eval', input: {req: H.makeEvaluateData({warmupRemaining: 2, window: []}), ctx: {}}});
    for (const [tp, ccap, age] of [[null, undefined, 3600000], [null, undefined, 899999], [null, undefined, 900000], [1200, undefined, 1100000], [1200, undefined, 1200000], [1200, 500000, 600000], [1200, 500000, 499999]]) {
        const s = mkSample({sampleId: 'frS', seq: 5, monoMs: 5000000 - age, result: 'ok', latencyMs: 10});
        const ctx = {meta: R12_META};
        if (ccap !== undefined) ctx.maxSampleAgeMs = ccap;
        out.push({op: 'eval', input: {req: H.makeEvaluateData({window: [s], nowMs: 5000000, policy: mkPolicy({testPeriodSec: tp, consecutive: 5}), successStreak: 2, attempts: 3, cooldownUntilMs: 99999}), ctx}});
    }
    out.push({op: 'eval', input: {req: H.makeEvaluateData({warmupRemaining: 1}), ctx: {lastSampleId: 's5'}}});
    out.push({op: 'eval', input: {req: H.makeEvaluateData({cooldownUntilMs: 100, nowMs: 200}), ctx: {lastActionEndMs: 500, meta: R12_META}}});
    for (const sov of [{result: 'timeout', layer: 'front'}, {result: 'fail', layer: 'front'}, {result: 'timeout', layer: 'transport'}]) {
        out.push({op: 'classify', input: {sample: mkSample(sov), prior: {}}});
    }
    out.push({op: 'select', input: {strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: 100000, epoch: EPOCH,
        candidates: [webCandSample('A:u8', 5, 99000)]}});
    out.push({op: 'select', input: {strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: 100000, epoch: EPOCH,
        meta: R12_META, candidates: [Object.assign(webCandSample('A:u8', 5, 99000), {source: 'runner'})]}});
    out.push({op: 'select', input: {strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: 100000, epoch: EPOCH,
        meta: R12_META, candidates: [webCandSample('A:u8', 0, 100000)]}});

    // Handoff rich & mutation vectors.
    const hbase = serverCtx();
    const hmods = [
        (c, d) => {},
        (c, d) => { delete c.nowMs; },
        (c) => { delete c.proofs.verify8.epoch; },
        (c) => { delete c.proofs.verify8.grantId; },
        (c) => { delete c.proofs.verify8.candidate; },
        (c) => { c.proofs.verify8.epoch.loadedRevision = 13; },
        (c) => { c.verification.epoch.loadedRevision = 13; },
        (c) => { c.proofs.verify8.expiresAtMs = c.nowMs; },
        (c) => { c.verification.path = []; },
        (c) => { c.verification.cycle = ['A:u8']; },
        (c) => { delete c.followVerifications; },
        (c) => { c.order = ['A:u2']; },
        (c) => { c.meta = {}; },
    ];
    for (const m of hmods) {
        const c = clone(hbase), d = H.makeHandoffData();
        m(c, d);
        out.push({op: 'handoff', input: {req: d, ctx: c}});
    }
    // Two sequential handoff states: second replay computed in parity vectors as pure inputs with nextCtx from JS first.
    const h1 = H.handoffHealthModel(H.makeHandoffData(), hbase);
    out.push({op: 'handoff', input: {req: H.makeHandoffData(), ctx: h1.nextCtx}});
    const ctxSameSeqNew = clone(h1.nextCtx);
    ctxSameSeqNew.round.eventId = 'E99';
    ctxSameSeqNew.proofs.vnew = Object.assign({}, ctxSameSeqNew.proofs.verify8, {proofId: 'vnew', eventId: 'E99', consumed: false});
    out.push({op: 'handoff', input: {req: H.makeHandoffData({eventId: 'E99', proofId: 'vnew'}), ctx: ctxSameSeqNew}});

    // Step sequence vectors.
    let st = H.initialHealthState(EPOCH, {systemUid: 'A:u2'});
    const pol = mkPolicy();
    for (let i = 1; i <= 8; i++) {
        const s = i <= 2 ? mkSample({sampleId: 'w' + i, seq: i, monoMs: i * 1000, result: 'ok', latencyMs: 0})
            : mkSample({sampleId: 's' + i, seq: i, monoMs: i * 1000, result: 'timeout', latencyMs: null});
        const o = {policy: pol, order: R12_ORDER, candidates: [], ctx: {meta: R12_META}};
        out.push({op: 'step', input: {state: st, sample: s, opts: o}});
        st = H.stepHealth(st, s, o).state;
    }
    // Recursive redaction vectors through appendHealthEvent and threshold policies.
    let log = H.createEventLog();
    for (const ev of [
        {eventId: 'E1', roundId: 'r1', reason: 'timeout', verification: {ok: true}, verifyResult: 'verified', rejected: [{uid: 'A:u8', password: 'pw1', token: 'tk1', sub_url: 's3', normal: 'yes'}]},
        {eventId: 'E2', roundId: 'r1', reason: 'timeout', compensation: {secret: 'sec9', uuid: '550e8400-e29b-41d4-a716-446655440000', keep: 1}},
    ]) {
        out.push({op: 'append', input: {log, event: ev}});
        log = H.appendHealthEvent(log, ev);
    }

    // B1-B7 & M1-M6 parity vectors (eval, handoff, select, classify, step, migrate, clearBackup, thresholds, postSwitch).
    for (const ctxGrant of [{grantRevoked: true}, {grant: {revoked: true}}, {grantActive: false}, {grant: {active: false}}]) {
        for (const act of ['switch', 'restart', 'close']) {
            out.push({op: 'eval', input: {req: H.makeEvaluateData({policy: mkPolicy({action: act})}), ctx: Object.assign({meta: R12_META}, ctxGrant)}});
        }
    }
    // B7: loadedRevision null in evaluate and handoff; proof.eventId mismatch; resourceDigest mismatch; missing system.
    out.push({op: 'eval', input: {req: H.makeEvaluateData({epoch: H.makeEpoch({loadedRevision: null})}), ctx: {meta: R12_META}}});
    for (const mut of [
        (c, d) => { c.proofs.verify8.eventId = 'E_OTHER'; },
        (c, d) => { delete c.proofs.verify8.eventId; },
        (c, d) => { c.verification.sampleId = 's_wrong'; },
        (c, d) => { c.proofs.verify8.epoch.resourceDigest = 'rules2'; },
        (c, d) => { c.verification.epoch.capabilityDigest = 'cap2'; },
        (c, d) => { c.followVerifications['rtc.4'].epoch.savedRevision = 99; },
        (c, d) => { delete c.system; },
        (c, d) => { c.currentEpoch.savedRevision = null; },
        (c, d) => { c.policy.strategy = 'best_latency'; c.grant.strategy = 'best_latency'; delete c.grant.backup; },
    ]) {
        const c = clone(hbase), d = H.makeHandoffData();
        mut(c, d);
        out.push({op: 'handoff', input: {req: d, ctx: c}});
    }
    // M1: out-of-order late sample & non-system raw tail.
    out.push({op: 'eval', input: {req: H.makeEvaluateData({window: [
        mkSample({sampleId: 'o1', seq: 1, monoMs: 1000, result: 'timeout', latencyMs: null}),
        mkSample({sampleId: 'o3', seq: 3, monoMs: 3000, result: 'timeout', latencyMs: null}),
        mkSample({sampleId: 'o2', seq: 2, monoMs: 2000, result: 'timeout', latencyMs: null}),
    ]}), ctx: {meta: R12_META}}});
    out.push({op: 'eval', input: {req: H.makeEvaluateData({window: [
        mkSample({sampleId: 's3', seq: 3, monoMs: 25000, result: 'timeout', latencyMs: null}),
        mkSample({sampleId: 's4', seq: 4, monoMs: 30000, result: 'timeout', latencyMs: null}),
        mkSample({sampleId: 's5', seq: 5, monoMs: 35000, result: 'timeout', latencyMs: null}),
        mkSample({sampleId: 'v6', seq: 6, monoMs: 35500, family: '6', result: 'timeout', latencyMs: null}),
    ]}), ctx: {meta: R12_META}}});
    // M2: 4th consecutive S stays capped at 3; 3-S backoff reset preserves guard.
    out.push({op: 'eval', input: {req: H.makeEvaluateData({
        window: [mkSample({sampleId: 's4th', seq: 10, monoMs: 35000, result: 'ok', latencyMs: 10})],
        successStreak: 3, attempts: 0, cooldownUntilMs: 0,
    }), ctx: {meta: R12_META}}});
    out.push({op: 'eval', input: {req: H.makeEvaluateData({
        window: [mkSample({sampleId: 's3rd', seq: 10, monoMs: 35000, result: 'ok', latencyMs: 10})],
        successStreak: 2, attempts: 2, cooldownUntilMs: 99999,
    }), ctx: {meta: R12_META, guardState: 'protected', protection: true}}});
    // B5 + untrusted logs.
    for (const [s, p] of [
        [mkSample({source: 'webtest', result: 'fail', latencyMs: null, layer: 'runner'}), {runner: 'no_listener'}],
        [mkSample({source: 'webtest', result: 'fail', latencyMs: null}), {runner: 'wrong_owner', pidOwnerOk: false}],
        [mkSample({result: 'ok', latencyMs: null}), {}],
        [mkSample({result: 'timeout', latencyMs: null, layer: 'none'}), {}],
        [mkSample({source: 'webtest_bakcup.txt', result: 'ok', latencyMs: 5}), {}],
        [mkSample({result: 'ok', latencyMs: 5}), {fromLog: true, httpLog: '204'}],
    ]) {
        out.push({op: 'classify', input: {sample: s, prior: p}});
    }
    // M3: migratePolicy parity vectors.
    for (const mi of [
        {kv: {ss_failover_enable: '1', ss_failover_s4_1: '9', ss_failover_c1: '1', ss_failover_s1: '3', ss_failover_s4_3: '8'}, scopeMatch: true, grantVerified: true},
        {kv: {ss_failover_enable: '1', ss_failover_s4_1: '2', fss_data_schema: '2', fss_node_failover_backup: '', ss_failover_s4_3: '8', ss_failover_c1: '1', ss_failover_s1: '3'}, scopeMatch: true, grantVerified: true},
        {kv: {ss_failover_enable: '1', ss_failover_s4_1: '2', ss_failover_s4_3: '8'}, scopeMatch: true, grantVerified: true},
        {kv: {ss_failover_enable: '1', ss_failover_s4_1: '2', ss_failover_c2: '1', ss_failover_s2_1: '10', ss_failover_s4_3: '8'}, scopeMatch: true, grantVerified: true},
        {kv: {ss_failover_enable: '1', ss_failover_s4_1: '1', ss_basic_mode: '4', ss_failover_c1: '1', ss_failover_s1: '3'}, scopeMatch: true, grantVerified: true},
        {kv: {ss_failover_enable: '1', ss_failover_s4_1: '1', ss_basic_mode: '7', ss_failover_c1: '1', ss_failover_s1: '3'}, scopeMatch: true, grantVerified: true},
    ]) {
        out.push({op: 'migrate', input: mi});
    }
    // B3: clearBackup preview parity.
    out.push({op: 'clearBackup', input: {kv: {ss_failover_s4_3: '4', fss_failover_node_identity: 'id4', fss_node_failover_identity: 'KEEP'}, schema: 1, policy: mkPolicy({mode: 'auto', strategy: 'backup'})}});
    out.push({op: 'clearBackup', input: {kv: {fss_node_failover_backup: '4', fss_node_failover_identity: 'id4'}, schema: 2, policy: mkPolicy({mode: 'auto', strategy: 'next'})}});
    // M4: best_latency tie-break by [monoMs, seq], epoch null -> OLD_GENERATION, resourceDigest mismatch.
    out.push({op: 'select', input: {strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: 100000, epoch: null, meta: R12_META, candidates: [webCandSample('A:u8', 5, 99000)]}});
    out.push({op: 'select', input: {strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: 100000, epoch: EPOCH, meta: R12_META, candidates: [
        Object.assign(webCandSample('A:u8', 50, 90000), {sampleId: 'm_old', seq: 99}),
        Object.assign(webCandSample('A:u8', 10, 99000), {sampleId: 'm_new', seq: 1}),
    ]}});
    out.push({op: 'select', input: {strategy: 'best_latency', order: R12_ORDER, system: 'A:u2', nowMs: 100000, epoch: EPOCH, meta: R12_META, candidates: [
        Object.assign(webCandSample('A:u8', 5, 99000), {epoch: H.makeEpoch({resourceDigest: 'rules_old'})}),
    ]}});
    // Mean rounding parity.
    for (const msList of [[100, 100], [100, 101], [100, 100, 101], [100, 101, 101], []]) {
        const w = [];
        for (let k = 0; k < 10; k++) {
            w.push(k < msList.length ? mkSample({sampleId: 'mr' + k, seq: k + 1, result: 'ok', latencyMs: msList[k]})
                : mkSample({sampleId: 'mr' + k, seq: k + 1, result: 'timeout', latencyMs: null}));
        }
        out.push({op: 'thresholds', input: {window: w, policy: mkPolicy({consecutive: null, meanWindow: 10, maxMeanMs: 100})}});
    }
    // M6: computePostSwitch with backup ref & inactive follow ref.
    out.push({op: 'postSwitch', input: {strategy: 'backup', system: 'A:u2', backup: 'A:u8', candidate: 'A:u8', candidateLocator: 8, refs: [
        {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2},
        {owner: 'bk', role: 'backup', family: 'both', active: true, binding: 'fixed', uid: 'A:u8', locator: 8},
        {owner: 'rtc', role: 'webrtc', family: '4', active: true, binding: 'follow', uid: null, locator: null},
        {owner: 'dead', role: 'service', family: '4', active: false, binding: 'follow', uid: null, locator: null},
    ]}});
    return out;
}

function runParityFilter(items) {
    const filter = `map(. | if .op == "eval" then hl_evaluate_health(.input)
      elif .op == "handoff" then hl_handoff(.input)
      elif .op == "select" then hl_select_candidate(.input)
      elif .op == "classify" then hl_classify(.input.sample; .input.prior)
      elif .op == "step" then hl_step_health(.input.state; .input.sample; .input.opts)
      elif .op == "append" then hl_append_event(.input.log; .input.event)
      elif .op == "migrate" then hl_migrate_policy(.input)
      elif .op == "clearBackup" then hl_preview_clear_backup(.input)
      elif .op == "thresholds" then hl_evaluate_thresholds(.input.window; .input.policy)
      elif .op == "postSwitch" then hl_post_switch(.input)
      else null end)`;
    return {filter, items};
}

function testRemediationRegressions() {
    // B1: switch/restart/close all return hold/GRANT_REVOKED for all revoked/inactive grant forms.
    for (const ctxGrant of [{grantRevoked: true}, {grant: {revoked: true}}, {grantActive: false}, {grant: {active: false}}]) {
        for (const act of ['switch', 'restart', 'close']) {
            const r = H.evaluateHealthModel(H.makeEvaluateData({policy: mkPolicy({action: act})}), Object.assign({meta: R12_META}, ctxGrant));
            assert.equal(r.out.decision, 'hold', JSON.stringify({act, ctxGrant, r}));
            assert.equal(r.out.reason, 'GRANT_REVOKED', JSON.stringify({act, ctxGrant, r}));
        }
    }
    // B2: stepHealth after seq gap, mono regression, and epoch reset preserves warmup 2->1->0 and does not drop post-reset seq=1.
    let st = H.initialHealthState(EPOCH, {systemUid: 'A:u2', warmup: 0});
    st = H.stepHealth(st, mkSample({sampleId: 'a1', seq: 1, monoMs: 5000, result: 'ok', latencyMs: 10}), {policy: mkPolicy()}).state;
    assert.equal(st.lastEvalSeq, 1);
    const gap1 = H.stepHealth(st, mkSample({sampleId: 'g5', seq: 5, monoMs: 9000, result: 'ok', latencyMs: 10}), {policy: mkPolicy()});
    assert.equal(gap1.decision.decision, 'warmup');
    assert.equal(gap1.state.warmupRemaining, 1);
    assert.equal(gap1.state.successStreak, 0);
    const gap2 = H.stepHealth(gap1.state, mkSample({sampleId: 'g6', seq: 6, monoMs: 10000, result: 'ok', latencyMs: 10}), {policy: mkPolicy()});
    assert.equal(gap2.decision.decision, 'warmup');
    assert.equal(gap2.state.warmupRemaining, 0);
    // Mono regression triggers warmup cleanly without STALE_SAMPLE rejection.
    const reg1 = H.stepHealth(gap2.state, mkSample({sampleId: 'r7', seq: 7, monoMs: 4000, result: 'ok', latencyMs: 10}), {policy: mkPolicy()});
    assert.equal(reg1.decision.decision, 'warmup');
    assert.equal(reg1.state.warmupRemaining, 1);
    // Epoch reset clears lastEvalSeq so new gen seq=1 is accepted into warmup (not STALE_SAMPLE).
    const epReset = H.applyEpochEvent(reg1.state, {type: 'wan', wanEpoch: 5}).state;
    assert.equal(epReset.lastEvalSeq, null);
    assert.equal(epReset.lastEvalMonoMs, null);
    const postEp = H.stepHealth(epReset, mkSample({sampleId: 'w5_1', seq: 1, epoch: {wanEpoch: 5}, monoMs: 1000, result: 'ok', latencyMs: 5}), {policy: mkPolicy()});
    assert.equal(postEp.decision.decision, 'warmup');
    assert.equal(postEp.state.warmupRemaining, 1);

    // B3: uncleared identity IS detected as staleId=true in both schemas!
    assert.equal(H.readFailoverBackupIdentity({ss_failover_s4_3: '', fss_failover_node_identity: 'id4'}, 1), 'id4');
    assert.equal(H.readFailoverBackupIdentity({fss_node_failover_backup: '', fss_node_failover_identity: 'id4'}, 2), 'id4');

    // B4: validCandidateEntry rejects invalid flat sample, unknown structured keys, and invalid samples[]; window ok+null latency -> SAMPLE_INVALID.
    const badFlat = Object.assign(mkSample({source: 'webtest', uid: 'A:u8'}), {monoMs: 'bad'});
    const envBadCand = H.computeEvaluateEnvelope(H.makeEvaluateRequest({candidates: [badFlat]}));
    assert.equal(envBadCand.kind, 'error');
    assert.equal(envBadCand.data.code, 'SAMPLE_INVALID');
    assert.equal(envBadCand.data.path, 'candidates.0');
    const envUnkKey = H.computeEvaluateEnvelope(H.makeEvaluateRequest({candidates: [{uid: 'A:u8', bogusKey: 1}]}));
    assert.equal(envUnkKey.kind, 'error');
    assert.equal(envUnkKey.data.code, 'SAMPLE_INVALID');
    const envBadSub = H.computeEvaluateEnvelope(H.makeEvaluateRequest({candidates: [{uid: 'A:u8', samples: [badFlat]}]}));
    assert.equal(envBadSub.kind, 'error');
    assert.equal(envBadSub.data.code, 'SAMPLE_INVALID');
    const envOkNull = H.computeEvaluateEnvelope(H.makeEvaluateRequest({window: [mkSample({result: 'ok', latencyMs: null})]}));
    assert.equal(envOkNull.kind, 'error');
    assert.equal(envOkNull.data.code, 'SAMPLE_INVALID');
    assert.equal(envOkNull.data.path, 'window.0');

    // B6: handoff emits strict 7-key previewRequest and puts NO grantId in plan.
    const hr = H.handoffHealthModel(H.makeHandoffData(), serverCtx());
    assert.equal(hr.fault, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(hr.plan, 'grantId'), false);
    assert.deepEqual(Object.keys(hr.previewRequest.data).sort(), ['baseRevision', 'changes', 'epoch', 'grantId', 'inputHandle', 'op', 'scope']);
    assert.deepEqual(hr.previewRequest.data.scope, ['shunt.apply']);
    assert.equal(hr.previewRequest.data.op, 'apply');
    assert.equal(hr.previewRequest.data.grantId, 'G1');
    assert.equal(hr.previewRequest.data.inputHandle, null);
    assert.deepEqual(hr.previewRequest.data.changes[0], {field: 'shunt.runner', before: 'hot', after: 'failover'});

    // B7: epochMatches rejects loadedRevision: null; handoff rejects missing/mismatched proof.eventId, ver.sampleId, resourceDigest, missing system.
    assert.equal(H.epochMatches(H.makeEpoch({loadedRevision: null}), H.makeEpoch({loadedRevision: null})), false);
    const evNullLoaded = H.evaluateHealthModel(H.makeEvaluateData({epoch: H.makeEpoch({loadedRevision: null})}), {meta: R12_META});
    assert.equal(evNullLoaded.out.decision, 'ignore');
    assert.equal(evNullLoaded.out.reason, 'LOADED_REVISION_UNKNOWN');
    let c = serverCtx(); delete c.proofs.verify8.eventId; assertHandoffFault(c, null, 'PROOF_INVALID');
    c = serverCtx(); c.proofs.verify8.eventId = 'E_WRONG'; assertHandoffFault(c, null, 'PROOF_MISMATCH');
    c = serverCtx(); c.verification.sampleId = 's_other'; assertHandoffFault(c, null, 'SAMPLE_MISMATCH');
    c = serverCtx(); c.proofs.verify8.epoch.resourceDigest = 'rules2'; assertHandoffFault(c, null, 'EPOCH_MISMATCH');
    c = serverCtx(); delete c.system; assertHandoffFault(c, null, 'SYSTEM_UNKNOWN');

    // Contract #4 & M4: expandNodeChain does NOT inherit defFrontLoc, and checks dialerIdent, front state, and front cap.
    const viewDefFront = {
        edition: 'full',
        nodes: [{locator: 8, uid: 'A:u8', identity: 'u8', type: 4, state: 'ready'}, {locator: 9, uid: 'A:u9', identity: 'u9', type: 6, state: 'ready'}],
        extras: {'8': {dialerRaw: ''}, '9': {dialerRaw: ''}},
        refs: [{owner: 'def', role: 'fallback', front: 'fixed'}],
        kvFlags: {defFrontLoc: 9},
    };
    const chNoDef = H.expandNodeChain(viewDefFront, 8);
    assert.equal(chNoDef.code, null);
    assert.deepEqual(chNoDef.path, ['A:u8']);
    const chBadIdent = H.expandNodeChain({
        edition: 'full',
        nodes: [{locator: 8, uid: 'A:u8', identity: 'u8', type: 4, state: 'ready'}, {locator: 41, uid: 'A:u41', identity: 'u41', type: 4, state: 'ready'}],
        extras: {'8': {dialerRaw: '41', dialerIdent: 'u_other'}, '41': {dialerRaw: ''}},
    }, 8);
    assert.equal(chBadIdent.code, 'IDENTITY_MISMATCH');
    const chUnreadyFront = H.expandNodeChain({
        edition: 'full',
        nodes: [{locator: 8, uid: 'A:u8', identity: 'u8', type: 4, state: 'ready'}, {locator: 41, uid: 'A:u41', identity: 'u41', type: 4, state: 'pending'}],
        extras: {'8': {dialerRaw: '41'}, '41': {dialerRaw: ''}},
    }, 8);
    assert.equal(chUnreadyFront.code, 'FRONT_UNREADY');
    const chBadCapFront = H.expandNodeChain({
        edition: 'full',
        nodes: [{locator: 8, uid: 'A:u8', identity: 'u8', type: 4, state: 'ready'}, {locator: 41, uid: 'A:u41', identity: 'u41', type: 6, state: 'ready'}],
        extras: {'8': {dialerRaw: '41'}, '41': {dialerRaw: ''}},
    }, 8);
    assert.equal(chBadCapFront.code, 'FRONT_INCOMPATIBLE');

    // M4: testPeriodSec enum validation.
    assert.equal(H.policyError(mkPolicy({testPeriodSec: 600})), 'policy.testPeriodSec');
    assert.equal(H.policyError(mkPolicy({testPeriodSec: 1800})), null);

    // M2: applyActionOutcome resets successStreak, window, warmupRemaining; 4th S stays at 3.
    const aoDone = H.applyActionOutcome({attempts: 0, successStreak: 2, window: [mkSample()], warmupRemaining: 0}, {status: 'finished', endMonoMs: 5000});
    assert.equal(aoDone.state.successStreak, 0);
    assert.deepEqual(aoDone.state.window, []);
    assert.equal(aoDone.state.warmupRemaining, 2);

    // Contract #2: isUint upper bound & hasDuplicateJsonKey with __proto__.
    assert.equal(H.isUint(9007199254740991), true);
    assert.equal(H.hasDuplicateJsonKey('{"__proto__":1,"a":2}'), false);
    assert.equal(H.hasDuplicateJsonKey('{"__proto__":1,"__proto__":2}'), true);
    assert.equal(H.hasDuplicateJsonKey('{"a":1,"\\u0061":2}'), true);

    // M5: computeEvaluateEnvelope paths match Shell.
    assert.equal(H.computeEvaluateEnvelope(H.makeEvaluateRequest({epoch: {}})).data.path, 'epoch');
    assert.equal(H.computeEvaluateEnvelope(H.makeEvaluateRequest({policy: {}})).data.path, 'policy');
    assert.equal(H.computeEvaluateEnvelope(H.makeEvaluateRequest({window: 'bad'})).data.path, 'window');
    assert.equal(H.computeEvaluateEnvelope(H.makeEvaluateRequest({candidates: 'bad'})).data.path, 'candidates');
}

function testShellBridge() {
    if (process.platform === 'win32') return;
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-hl2-js-'));
    process.on('exit', () => { try { fs.rmSync(tmpRoot, {recursive: true, force: true}); } catch (e) {} });
    const scratch = path.join(tmpRoot, 'scratch');
    const binSpy = path.join(tmpRoot, 'spy');
    fs.mkdirSync(scratch, {recursive: true});
    fs.mkdirSync(binSpy, {recursive: true});
    const spyLog = path.join(tmpRoot, 'spy.log');
    fs.writeFileSync(spyLog, '');
    for (const name of ['dbus', 'service', 'crontab', 'cru', 'rc_service', 'systemctl', 'xray', 'dummy_script.sh', 'curl', 'wget']) {
        fs.writeFileSync(path.join(binSpy, name), `#!/bin/sh\necho "${name} $*" >> "${spyLog}"\nexit 97\n`, {mode: 0o755});
    }
    const watched = path.join(tmpRoot, 'business.json');
    fs.writeFileSync(watched, '{"current":2}');
    const appletDir = path.join(tmpRoot, 'applets');
    fs.mkdirSync(appletDir, {recursive: true});
    if (USE_APPLETS) {
        assert.ok(BB, 'applet mode requires FSS_TEST_BUSYBOX');
        for (const name of ['cat', 'mkdir', 'rm', 'chmod', 'mktemp', 'mv']) fs.symlinkSync(BB, path.join(appletDir, name));
    }
    const shellPrefix = USE_BB_BRIDGE && BB ? [BB, 'ash'] : ['sh'];
    const env = Object.assign({}, process.env, {
        PATH: USE_APPLETS ? [binSpy, appletDir].join(':') : [binSpy, process.env.PATH || ''].join(':'),
        TMPDIR: scratch, FSS4_JQ_BIN: JQ, LC_ALL: 'C',
        ss_failover_s4_1: '0', ss_failover_s4_3: '41',
    });
    for (const k of ['FSS4_HEALTH_CTX_FILE', 'FSS4_HEALTH_DETAIL_OUT', 'FSS4_TEST_MODE']) delete env[k];

    const {filter, items} = runParityFilter(buildParityVectors());
    const rp = spawnSync(shellPrefix[0], [...shellPrefix.slice(1), '-c', '. "$1"; shift; fss4_health_pure "$1"', 'sh', HEALTH_SH, filter], {
        input: JSON.stringify(items), encoding: 'utf8', env, cwd: ROOT, timeout: 90000,
    });
    assert.equal(rp.status, 0, rp.stderr);
    const shellRes = JSON.parse(rp.stdout);
    const jsRes = items.map(x => {
        if (x.op === 'eval') return H.evaluateHealthModel(x.input);
        if (x.op === 'handoff') return H.handoffHealthModel(x.input);
        if (x.op === 'select') return H.selectCandidate(x.input);
        if (x.op === 'classify') return H.classifySample(x.input.sample, x.input.prior);
        if (x.op === 'step') return H.stepHealth(x.input.state, x.input.sample, x.input.opts);
        if (x.op === 'append') return H.appendHealthEvent(x.input.log, x.input.event);
        if (x.op === 'migrate') return H.migratePolicy(x.input);
        if (x.op === 'clearBackup') return H.previewClearBackup(x.input);
        if (x.op === 'thresholds') return H.evaluateThresholds(x.input.window, x.input.policy);
        if (x.op === 'postSwitch') return H.computePostSwitch(x.input);
        return null;
    });
    assert.deepEqual(shellRes, jsRes);

    // Envelope evaluate E17 with meta via ctx file, policy invalid via envelope, and handoff proof replay via ctx files.
    const ctxFile = path.join(tmpRoot, 'ctx.json');
    fs.writeFileSync(ctxFile, JSON.stringify(serverCtx()));
    const eEnv = Object.assign({}, env, {FSS4_HEALTH_CTX_FILE: ctxFile});
    const pEval = spawnSync(shellPrefix[0], [...shellPrefix.slice(1), HEALTH_SH, 'health.evaluate'], {
        input: JSON.stringify(H.makeEvaluateRequest()), encoding: 'utf8', env: eEnv, cwd: tmpRoot, timeout: 60000,
    });
    assert.equal(pEval.status, 0, pEval.stderr);
    assert.equal(JSON.parse(pEval.stdout).kind, 'response');

    const pBad = spawnSync(shellPrefix[0], [...shellPrefix.slice(1), HEALTH_SH, 'health.evaluate'], {
        input: JSON.stringify(H.makeEvaluateRequest({policy: mkPolicy({consecutive: 1})})), encoding: 'utf8', env: eEnv, cwd: tmpRoot, timeout: 60000,
    });
    const badOut = JSON.parse(pBad.stdout);
    assert.equal(badOut.kind, 'error');
    assert.equal(badOut.data.code, 'INVALID_POLICY');
    assert.equal(badOut.data.writes, 0);

    const detFile = path.join(scratch, 'detail.json');
    const eH = Object.assign({}, eEnv, {FSS4_TEST_MODE: '1', FSS4_HEALTH_DETAIL_OUT: detFile});
    const pH = spawnSync(shellPrefix[0], [...shellPrefix.slice(1), HEALTH_SH, 'health.handoff'], {
        input: JSON.stringify(H.makeHandoffRequest()), encoding: 'utf8', env: eH, cwd: tmpRoot, timeout: 60000,
    });
    assert.equal(pH.status, 0, pH.stderr);
    const hOut = JSON.parse(pH.stdout);
    assert.equal(hOut.data.decision, 'submitted');
    const det = JSON.parse(fs.readFileSync(detFile, 'utf8'));
    fs.writeFileSync(ctxFile, JSON.stringify(det.nextCtx));
    const pReplay = spawnSync(shellPrefix[0], [...shellPrefix.slice(1), HEALTH_SH, 'health.handoff'], {
        input: JSON.stringify(H.makeHandoffRequest()), encoding: 'utf8', env: eEnv, cwd: tmpRoot, timeout: 60000,
    });
    assert.equal(JSON.parse(pReplay.stdout).kind, 'error');

    assert.deepEqual(fs.readdirSync(scratch).sort(), ['detail.json']);
    assert.equal(fs.readFileSync(watched, 'utf8'), '{"current":2}');
    assert.equal(fs.readFileSync(spyLog, 'utf8'), '');
    fs.rmSync(tmpRoot, {recursive: true, force: true});
}

async function main() {
    testProductionBoundaryClean();
    testThresholdStrictRangeIndependently();
    testWarmupFreshnessAndCooldownNewWindow();
    testFrontAndIndependentSourcesNeverEnterFWindow();
    testCandidateMetadataSourceAndOrder();
    testProofNowMsAndEventKeyConsumption();
    testRestartGrantAndFullPathFollowerVerification();
    testRecursiveRedaction();
    testStreakFreshnessCap();
    testS109AndOtherCoreBehaviors();
    testRemediationRegressions();
    await testVmAndAdapter();
    testShellBridge();
    console.log(`fss4_health.js OK (busybox=${USE_BB_BRIDGE}, applets=${USE_APPLETS})`);
}

module.exports = {runScenario, runPr2FaultForCut, serverCtx, R12_META, backupWriteKeysOnly, buildParityVectors, runParityFilter};

if (require.main === module) {
    main().catch(err => { console.error(err); process.exit(1); });
}

if (require.main===module && !process.env.FSS4_HEALTH_JS_BUSYBOX) {
    require('node:child_process').execFileSync(process.execPath,[require.resolve('./fss4_alert_policy')],{stdio:'inherit'});
}

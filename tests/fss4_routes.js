#!/usr/bin/env node
/* Node tests for fancyss/res/fss4-routes.js, adapter, VM sandbox and Shell bridge (#108 PR 2). */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-routes.js');
const TXN_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js');
const ACL_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-acl.js');
const REFS_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js');
const ROUTES_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_routes.sh');

global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
const R = require(MODULE_PATH);
const Txn = require(TXN_PATH);
delete global.push_data;
delete global.dummy_script;

const EPOCH = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
const TV_IP = '192.0.2.26', TV_MAC = '02:00:00:00:00:26', PHONE_MAC = '02:00:00:00:00:27';

function ref(owner, role, family, binding, active = true, uid = null, locator = null) {
    return {owner, role, family, active, binding, uid, locator, front: 'inherit', frontUid: null};
}
function node(loc, uid) { return {locator: loc, uid: uid || `A:u${loc}`, identity: `u${loc}`, source: 'A', type: 4, state: 'ready'}; }
function aclRow(index, id, mac, port) {
    return {index, id, match: 'mac', ip: null, mac, name: null, mode: '7', port: port || '443', udp: null, quic: null};
}
function makeR12() {
    const nodes = [node(2, 'A:u2'), node(8, 'A:u8'), node(41, 'A:u41')];
    nodes.forEach(n => { n.server = `n${n.locator}.example.invalid`; n.a = [`203.0.113.${n.locator}`]; n.aaaa = [`2001:db8::${n.locator}`]; });
    return {
        snapshotId: 'R12', epoch: Object.assign({}, EPOCH), schema: 2, edition: 'full',
        nodes,
        refs: [ref('sys', 'system', 'both', 'fixed', true, 'A:u2', 2), ref('def', 'fallback', 'both', 'fixed', true, 'A:u2', 2),
            ref('video', 'service', '4', 'fixed', true, 'A:u2', 2), ref('video', 'service', '6', 'fixed', true, 'A:u41', 41),
            ref('rtc', 'webrtc', '4', 'follow')],
        rules: [{id: 'video', enabled: 1, target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'node',
            ipv6_node_id: '41', ipv6_node_identity: 'u41', domains: ['video.invalid']}],
        kv: {ss_basic_mode: '7', ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy',
            ss_basic_block_webrtc_ipv6: '0', ss_basic_proxy_ipv6: '1', ss_basic_node_ipv4_only: '0', ss_basic_proxy_ipv6_priority: 'fallback'},
        acl: {rows: [aclRow(1, 'tv', TV_MAC, '443')], mainMode: 7, dnsHijack: true},
        capabilities: {udp: true, ext: true, mangle: true},
    };
}
function makeOverlap(order, policy, b6) {
    const nodes = [1, 2, 4, 5].map(i => ({locator: i, uid: `N:${i}`, identity: `n${i}`, source: 'N', type: 4, state: 'ready'}));
    const umap = {1: 'N:1', 2: 'N:2', 4: 'N:4', 5: 'N:5'};
    const rulesBy = {
        A: {id: 'A', enabled: 1, target_node_id: '1', ipv6_mode: 'inherit', domains: ['overlap.invalid']},
        B: {id: 'B', enabled: 1, target_node_id: '2', ipv6_mode: b6 === 'reject' ? 'reject' : 'node', ipv6_node_id: b6 === 'reject' ? null : String(b6), domains: ['overlap.invalid']},
    };
    const refs = [ref('sys', 'system', 'both', 'fixed', true, 'N:1', 1), ref('def', 'fallback', 'both', 'fixed', true, 'N:1', 1)];
    for (const rid of ['A', 'B']) {
        refs.push(ref(rid, 'service', '4', 'fixed', true, rid === 'A' ? 'N:1' : 'N:2', rid === 'A' ? 1 : 2));
        refs.push(b6 === 'reject' && rid === 'B' ? ref(rid, 'service', '6', 'reject') : (rid === 'A' ? ref(rid, 'service', '6', 'inherit') : ref(rid, 'service', '6', 'fixed', true, umap[b6], b6)));
    }
    refs.push(ref('sys', 'ipv6', '6', 'fixed', true, 'N:5', 5));
    return {snapshotId: 'OVL', epoch: Object.assign({}, EPOCH), schema: 2, nodes, refs,
        rules: order.split('').map(c => Object.assign({}, rulesBy[c])), global6: {mode: 'node', targetUid: 'N:5', id: 'global'},
        kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_priority: policy},
        acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7, dnsHijack: true},
        capabilities: {udp: true, ext: true, mangle: true}};
}
function deepFreeze(o) {
    if (o && typeof o === 'object' && !Object.isFrozen(o)) { Object.freeze(o); Object.values(o).forEach(deepFreeze); }
    return o;
}

function testPureAndSamples() {
    const snap = makeR12();
    const cd = R.makeCompileData();
    const frozenSnap = deepFreeze(JSON.parse(JSON.stringify(snap)));
    const frozenReq = deepFreeze(JSON.parse(JSON.stringify(cd)));
    const det = R.computeRoutesCompileDetailed(frozenReq, frozenSnap);
    assert.equal(R.validateResponse(det.env), true);
    const d = det.env.data;
    assert.equal(R.validateCompileOut(d), true);
    assert.deepEqual(Object.keys(d).sort(), R.COMPILE_OUT_KEYS.slice().sort());
    assert.deepEqual([d.order4, d.order6, d.dns4, d.dns6, d.acl4, d.acl6, d.storedRows, d.configuredTargets, d.runtimeTargets, JSON.stringify(d.issues)],
        [['rtc', 'video', 'def'], ['video', 'def'], ['video'], ['video'], ['tv', 'rest'], ['tv', 'rest'], 1, 2, 2, '[]']);

    const tOut = R.computeRoutesTraceEnvelope(R.makeTraceData({tableId: d.tableId, device: R.makeDevice({family: '6'})}), {table: det.table});
    assert.equal(R.validateResponse(tOut), true);
    assert.equal(R.validateTraceOut(tOut.data), true);
    assert.deepEqual(tOut.data, {
        entered: true, family: '6', aclId: 'tv', ruleId: 'video', action: 'proxy', mode: 7, source: 'explicit6',
        path: ['A:u41'], nodeLookup: 'dual', dnsA: 'keep', dnsAAAA: 'keep', hijack: true, ext: false,
        evidence: 'predicted', reason: 'FIRST_MATCH',
    });

    // Pure model helpers and exact issue vectors.
    assert.equal(R.nodeLookupDecision({nodeV4Only: true, nodeA: 0, nodeAAAA: 1, business6: ['node', 'inherit', 'reject']}).code, 'NO_NODE_A');
    const n6 = R.nodeLookupDecision({nodeV4Only: true, landingA: 1, dialerCache: 'AAAA', dialerA: 1});
    assert.deepEqual([n6.reuseAAAA, n6.query, n6.path], [false, 'A', 'ok']);
    assert.deepEqual(R.wan6Scenario({wanEpoch: 5, callback: 4, rule6: 'node'}), {discard: true, config6: 'node', runtime6: 'pending', change4: false});

    const vectors = [['AB', 'override', 4], ['AB', 'fallback', 4], ['BA', 'override', 4], ['AB', 'override', 'reject']];
    const v4 = [], v6 = [], fa = [];
    for (const [order, pol, b6] of vectors) {
        const cs = R.computeRoutesCompileDetailed(R.makeCompileData({snapshotId: 'OVL', policy6: pol}), makeOverlap(order, pol, b6));
        assert.ok(cs.table);
        const t4d = R.computeRoutesTraceDetailed(R.makeTraceData({tableId: cs.table.tableId, device: R.makeDevice({family: '4', domain: 'overlap.invalid'})}), {table: cs.table});
        const t6d = R.computeRoutesTraceDetailed(R.makeTraceData({tableId: cs.table.tableId, device: R.makeDevice({family: '6', domain: 'overlap.invalid'})}), {table: cs.table});
        v4.push(t4d.detail.landingLocator);
        v6.push(t6d.trace.action === 'reject' ? 'reject' : t6d.detail.landingLocator);
        fa.push(t6d.trace.dnsAAAA === 'filter');
        assert.equal(t6d.trace.dnsA, 'keep');
    }
    assert.deepEqual(v4, [1, 1, 2, 1]);
    assert.deepEqual(v6, [4, 1, 4, 'reject']);
    assert.deepEqual(fa, [false, false, false, true]);
}

function testStrictValidatorsAndFaults() {
    const base = R.makeCompileRequest(R.makeCompileData());
    assert.equal(R.checkRequestEnvelope('routes.compile', base), true);
    const bads = [];
    bads.push(Object.assign({}, base, {v: 2}), Object.assign({}, base, {v: true}), Object.assign({}, base, {kind: 'response'}),
        Object.assign({}, base, {method: 'routes.trace'}), Object.assign({}, base, {extra: 1}));
    const badData = R.makeCompileData({resolver: 'other'});
    bads.push(R.makeRequest('routes.compile', badData));
    for (const b of bads) {
        assert.equal(R.checkRequestEnvelope('routes.compile', b), false);
        const env = R.computeRoutesCompileEnvelope(b, makeR12());
        assert.equal(env.kind, 'error');
        assert.equal(R.validateResponse(env), true);
        assert.equal(env.data.code, 'INVALID_REQUEST');
        assert.equal(env.data.writes, 0);
    }
    // Evidence enum rejects invented values and extra fields.
    const snap = makeR12();
    const det = R.computeRoutesCompileDetailed(R.makeCompileData(), snap);
    const tEnv = R.computeRoutesTraceEnvelope(R.makeTraceData({tableId: det.table.tableId}), {table: det.table});
    for (const mut of [
        o => { o.data.evidence = 'observed'; }, o => { o.data.tableId = undefined; }, o => { o.data.extra = 1; },
    ]) {
        const bad = JSON.parse(JSON.stringify(tEnv));
        mut(bad);
        assert.equal(R.validateResponse(bad), false);
    }
    const fEnv = R.faultEnvelope('routes.trace', 'STALE_TABLE', 'tableId', 'preview');
    assert.equal(R.validateResponse(fEnv), true);
    assert.equal(R.validateFaultData(Object.assign({}, fEnv.data, {writes: 1})), false);
    assert.equal(R.validateFaultData(Object.assign({}, fEnv.data, {retry: 'later'})), false);
    // Stale table epoch mismatch and unknown table -> STALE_TABLE fault.
    const st = R.computeRoutesTraceEnvelope(R.makeTraceData({tableId: det.table.tableId, epoch: Object.assign({}, EPOCH, {wanEpoch: 99})}), {table: det.table});
    assert.equal(st.kind, 'error');
    assert.equal(st.data.code, 'STALE_TABLE');
    assert.equal(st.data.path, 'tableId');
}

function testAdapterAndTransport() {
    let sends = 0, lastWire = null, lastMeta = null;
    const backendTables = {};
    function backendSend(wire, meta) {
        sends++;
        lastWire = wire; lastMeta = meta;
        const msg = JSON.parse(wire);
        if (msg.method === 'routes.compile') {
            const det = R.computeRoutesCompileDetailed(msg, makeR12());
            if (det.table) backendTables[det.table.tableId] = det.table;
            return JSON.stringify(det.env);
        }
        const tbl = backendTables[msg.data.tableId] || null;
        return JSON.stringify(R.computeRoutesTraceEnvelope(msg, tbl ? {table: tbl} : {table: null}));
    }
    const caps = {authenticated: true, sameOrigin: true, queryableResponse: true};
    const ad = R.createRoutesAdapter({capabilities: caps, send: backendSend, transport: 'internal-test'});
    const cRes = ad.compile(R.makeCompileData());
    assert.equal(cRes.kind, 'response');
    assert.equal(sends, 1);
    assert.deepEqual(Object.keys(JSON.parse(lastWire)), ['v', 'method', 'kind', 'data']);
    assert.deepEqual(Object.keys(JSON.parse(lastWire).data).sort(), R.COMPILE_DATA_KEYS.slice().sort(), 'wire must carry only strict CompileIn keys');
    assert.equal(lastMeta.prewrite, false);
    assert.equal(lastMeta.readOnly, true);
    assert.equal(lastMeta.method, 'routes.compile');
    const tid = cRes.data.tableId;
    const tRes = ad.trace(R.makeTraceData({tableId: tid}));
    assert.equal(tRes.kind, 'response');
    assert.equal(tRes.data.path[0], 'A:u2');
    assert.deepEqual(Object.keys(JSON.parse(lastWire).data).sort(), R.TRACE_DATA_KEYS.slice().sort());

    // Local preview/trace does not call send and keeps internal table only in adapter memory.
    const beforeSends = sends;
    const lEnv = ad.previewCompileLocal(R.makeCompileData(), makeR12());
    assert.equal(lEnv.data.tableId, tid, 'deterministic tableId for identical content');
    const lt = ad.traceLocal(R.makeTraceData({tableId: tid, device: R.makeDevice({family: '6'})}));
    assert.equal(lt.data.ruleId, 'video');
    assert.equal(sends, beforeSends);

    // Transport missing capabilities refuses before send.
    const noCaps = R.createRoutesAdapter({capabilities: {}, send: () => { throw new Error('must not send'); }});
    assert.equal(noCaps.compile(R.makeCompileData()).data.code, 'TRANSPORT_UNAVAILABLE');
    assert.equal(noCaps.trace(R.makeTraceData({tableId: tid})).data.code, 'TRANSPORT_UNAVAILABLE');

    // Malformed, wrong-method or duplicate-key JSON replies become INVALID_RESPONSE (never trusted blindly).
    for (const reply of ['not-json', '{"v":1,"v":1}', JSON.stringify({v: 1, method: 'acl.normalize', kind: 'response', data: {}}),
        JSON.stringify(tEnvInvalidEvidence(tid, ad))]) {
        const badAd = R.createRoutesAdapter({capabilities: caps, send: () => reply});
        assert.equal(badAd.compile(R.makeCompileData()).data.code, 'INVALID_RESPONSE');
    }
    const throwingAd = R.createRoutesAdapter({capabilities: caps, send: () => { throw new Error('network down'); }});
    assert.equal(throwingAd.compile(R.makeCompileData()).data.code, 'TRANSPORT_UNAVAILABLE');
}
function tEnvInvalidEvidence(tid, ad) {
    const r = ad.previewCompileLocal(R.makeCompileData(), makeR12());
    const fake = {v: 1, method: 'routes.compile', kind: 'response', data: Object.assign({}, r.data, {issues: [{code: 'X', path: 'p', retry: 'preview', writes: 0, requestId: null, expected: null, observed: 's'}]})};
    // writes numeric 0 passes, now break path characters so validator rejects.
    fake.data.issues[0].path = 'bad path with spaces';
    return fake;
}

function testVmSandbox() {
    const ctx = {};
    ctx.globalThis = ctx;
    vm.createContext(ctx);
    for (const p of [TXN_PATH, ACL_PATH, REFS_PATH, MODULE_PATH]) {
        vm.runInContext(fs.readFileSync(p, 'utf8'), ctx, {filename: p});
    }
    assert.ok(ctx.Fss4Routes && typeof ctx.Fss4Routes.computeRoutesCompileEnvelope === 'function');
    const out = ctx.Fss4Routes.computeRoutesCompileEnvelope(R.makeCompileData(), makeR12());
    const nodeOut = R.computeRoutesCompileEnvelope(R.makeCompileData(), makeR12());
    assert.deepEqual(JSON.parse(JSON.stringify(out)), nodeOut);
    assert.equal(ctx.window, undefined);
}

function runShellBridge(method, payload, env) {
    const useBusybox = process.env.FSS4_ROUTES_JS_BUSYBOX === '1';
    const busybox = process.env.FSS_TEST_BUSYBOX || 'busybox';
    const scriptPath = ROUTES_SH;
    let cmd;
    if (process.env.FSS4_BUSYBOX_APPLETS === '1' && env.FSS4_TEST_APPLET_DIR) {
        cmd = [busybox, 'ash', scriptPath, method];
    } else if (useBusybox || process.env.FSS4_BUSYBOX_APPLETS === '1') {
        cmd = [busybox, 'ash', scriptPath, method];
    } else {
        cmd = ['sh', scriptPath, method];
    }
    const p = spawnSync(cmd[0], cmd.slice(1), {input: typeof payload === 'string' ? payload : JSON.stringify(payload), encoding: 'utf8', env, timeout: 60000, cwd: ROOT});
    assert.equal(p.status, 0, `shell rc=${p.status} stderr=${p.stderr}`);
    assert.equal(p.stderr, '');
    return JSON.parse(p.stdout);
}

function testShellBridge() {
    if (process.platform === 'win32') return;
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-rt-js-'));
    try {
        const snapFile = path.join(tmp, 'snap.json'), tdir = path.join(tmp, 'tables'), scratch = path.join(tmp, 'scratch'), bin = path.join(tmp, 'bin');
        fs.mkdirSync(tdir, {recursive: true}); fs.mkdirSync(scratch); fs.mkdirSync(bin);
        fs.writeFileSync(snapFile, JSON.stringify(makeR12()));
        let spy = '';
        for (const name of ['dbus', 'service', 'iptables', 'ip6tables', 'xray', 'dummy_script.sh']) {
            const fp = path.join(bin, name);
            fs.writeFileSync(fp, '#!/bin/sh\necho "' + name + '" >> "' + path.join(tmp, 'spy.log') + '"\nexit 97\n');
            fs.chmodSync(fp, 0o755);
        }
        let appletDir = null;
        if (process.env.FSS4_BUSYBOX_APPLETS === '1') {
            appletDir = path.join(tmp, 'applets'); fs.mkdirSync(appletDir);
            const bb = process.env.FSS_TEST_BUSYBOX || 'busybox';
            for (const a of ['cat', 'mkdir', 'rm', 'chmod', 'mktemp', 'mv']) fs.symlinkSync(bb, path.join(appletDir, a));
        }
        const env = Object.assign({}, process.env, {
            PATH: (appletDir ? appletDir + ':' : '') + bin + ':' + process.env.PATH,
            TMPDIR: scratch, FSS4_ROUTES_SNAPSHOT_FILE: snapFile, FSS4_ROUTES_TABLE_DIR: tdir,
            FSS4_JQ_BIN: process.env.FSS4_TEST_JQ || 'jq', LC_ALL: 'C', FSS4_TEST_APPLET_DIR: appletDir || '',
        });
        const cd = R.makeCompileData();
        const envNoDir = Object.assign({}, env);
        delete envNoDir.FSS4_ROUTES_TABLE_DIR;
        const shDefault = runShellBridge('routes.compile', R.makeCompileRequest(cd), envNoDir);
        assert.equal(shDefault.kind, 'response');
        assert.deepEqual(fs.readdirSync(tdir), [], 'default compile without explicit table dir must not publish');
        const shC = runShellBridge('routes.compile', R.makeCompileRequest(cd), env);
        const jsC = R.computeRoutesCompileEnvelope(cd, makeR12());
        assert.deepEqual(shC, jsC, 'shell/JS compile envelopes differ in bridge');
        const tid = shC.data.tableId;
        const pubFile = path.join(tdir, tid + '.json');
        const pubBytes = fs.readFileSync(pubFile);
        for (const fam of ['4', '6']) {
            const td = R.makeTraceData({tableId: tid, device: R.makeDevice({family: fam})});
            assert.deepEqual(runShellBridge('routes.trace', R.makeTraceRequest(td), env), R.computeRoutesTraceEnvelope(td, {tables: {[tid]: readTable(tdir, tid)}}));
            assert.ok(fs.readFileSync(pubFile).equals(pubBytes), 'trace must not modify published table file');
        }
        const stData = R.makeTraceData({tableId: 'T' + '0'.repeat(32)});
        assert.deepEqual(runShellBridge('routes.trace', R.makeTraceRequest(stData), env), R.faultEnvelope('routes.trace', 'STALE_TABLE', 'tableId', 'preview'));
        const rawDup = '{"v":1,"v":1,"method":"routes.compile","kind":"request","data":{}}';
        assert.equal(runShellBridge('routes.compile', rawDup, env).data.code, 'INVALID_REQUEST');
        assert.equal(fs.existsSync(path.join(tmp, 'spy.log')), false, 'forbidden commands called');
        void spy;
    } finally {
        fs.rmSync(tmp, {recursive: true, force: true});
    }
}
function readTable(tdir, tid) {
    return JSON.parse(fs.readFileSync(path.join(tdir, tid + '.json'), 'utf8')).table;
}

function testReviewFixesIndependent() {
    const b64 = s => Buffer.from(s, 'utf8').toString('base64');
    function directDef(s) {
        s.refs = s.refs.filter(r => r.owner !== 'def').concat([ref('def', 'fallback', 'both', 'direct')]);
        s.kv.ss_basic_shunt_default_node = 'DIRECT';
        return s;
    }
    function bothTrace(snap, ckw, dev, ctx) {
        const req = R.makeCompileData(ckw || {});
        const cd = R.computeRoutesCompileDetailed(req, snap);
        const tid = cd.table ? cd.table.tableId : cd.env.data.tableId;
        return {cd, tr: R.computeRoutesTraceEnvelope({tableId: tid, epoch: EPOCH, device: dev}, cd.table ? {table: cd.table} : {}, ctx || {})};
    }

    // 2) preset/custom_b64 expansion and genuine EMPTY_DIRECT_FALLBACK only for empty material.
    const sc = directDef(makeR12());
    sc.rules = [{id: 'c1', source: 'custom', enabled: 1, target_node_id: '2', ipv6_mode: 'node', ipv6_node_id: '41',
        custom_b64: b64('domain:custom-x.example\nfull:exact-x.example\nip-cidr:203.0.113.0/28\n')}];
    sc.refs = sc.refs.filter(r => r.owner !== 'video').concat([ref('c1', 'service', '4', 'fixed', true, 'A:u2', 2), ref('c1', 'service', '6', 'fixed', true, 'A:u41', 41)]);
    let r = bothTrace(sc, {}, R.makeDevice({domain: 'a.custom-x.example'}));
    assert.ok(r.cd.env.data.tableId);
    assert.equal(r.tr.data.ruleId, 'c1');
    assert.equal(bothTrace(sc, {}, R.makeDevice({domain: null, address: '203.0.113.5'})).tr.data.ruleId, 'c1');
    assert.equal(bothTrace(sc, {}, R.makeDevice({domain: 'sub.exact-x.example'})).tr.data.ruleId, 'def');
    const se = JSON.parse(JSON.stringify(sc));
    se.rules = [{id: 'e1', enabled: 1, target_node_id: '2', ipv6_mode: 'inherit', custom_b64: b64('# only comment\n')}];
    assert.equal(R.computeRoutesCompileEnvelope(R.makeCompileData(), se).data.tableId, null);
    assert.ok(R.computeRoutesCompileEnvelope(R.makeCompileData(), se).data.issues.some(i => i.code === 'EMPTY_DIRECT_FALLBACK'));

    // 3) quota dedups by UID not identity.
    const nodes = Array.from({length: 9}, (_, i) => ({locator: 10 + i, uid: 'U' + i, identity: 'same', type: 4, state: 'ready'}));
    const mkU = n => ({snapshotId: 'LIM', epoch: Object.assign({}, EPOCH), schema: 2, nodes,
        refs: [ref('def', 'fallback', 'both', 'direct'), ...Array.from({length: n}, (_, i) => ref('r' + i, 'service', '4', 'fixed', true, 'U' + i, 10 + i))],
        rules: Array.from({length: n}, (_, i) => ({id: 'r' + i, enabled: 1, target_node_id: String(10 + i), ipv6_mode: 'reject', domains: ['u' + i + '.invalid']})),
        kv: {ss_basic_mode: '7'}, global6: {mode: 'follow'}, acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7}});
    assert.equal(R.computeRoutesCompileEnvelope(R.makeCompileData({snapshotId: 'LIM'}), mkU(8)).data.configuredTargets, 8);
    const u9 = R.computeRoutesCompileEnvelope(R.makeCompileData({snapshotId: 'LIM'}), mkU(9));
    assert.equal(u9.data.tableId, null);
    assert.equal(u9.data.configuredTargets, 9);
    assert.ok(u9.data.issues.some(i => i.code === 'TARGET_LIMIT'));

    // 4) tableId binds global6.targetUid and socks.ports and ACL/caps; IDs distinct.
    const tBase = makeOverlap('AB', 'override', 4); tBase.special = {socks: {enabled: true, ports: '1080'}};
    const t0 = R.computeRoutesCompileEnvelope(R.makeCompileData({snapshotId: 'OVL', policy6: 'override'}), tBase).data.tableId;
    const tg = JSON.parse(JSON.stringify(tBase)); tg.global6.targetUid = 'N:4';
    const ts = JSON.parse(JSON.stringify(tBase)); ts.special.socks.ports = '1081';
    assert.notEqual(R.computeRoutesCompileEnvelope(R.makeCompileData({snapshotId: 'OVL', policy6: 'override'}), tg).data.tableId, t0);
    assert.notEqual(R.computeRoutesCompileEnvelope(R.makeCompileData({snapshotId: 'OVL', policy6: 'override'}), ts).data.tableId, t0);

    // 5) strict probe: observed + source/mac + generation + path consistency.
    const rs = makeR12(), cdR = R.computeRoutesCompileDetailed(R.makeCompileData(), rs);
    const dev4 = R.makeDevice({family: '4'});
    const gp = {family: '4', entry: 'lan', source4: TV_IP, mac: TV_MAC, transport: 'tcp', port: 443, domain: 'video.invalid', address: null,
        realRequest: true, initiator: 'device:1', runEpoch: 7, loadedRevision: 12, observed: {action: 'proxy', ruleId: 'video', path: ['A:u2']}};
    const traceWith = (p, ep) => R.computeRoutesTraceEnvelope({tableId: cdR.table.tableId, epoch: ep || EPOCH, device: dev4}, {table: cdR.table}, {probes: [p]}).data.evidence;
    assert.equal(traceWith(gp), 'probe');
    assert.equal(traceWith(Object.assign({}, gp, {loadedRevision: 12})), 'probe');
    assert.equal(traceWith(Object.assign({}, gp, {loadedRevision: 11})), 'predicted');
    assert.equal(traceWith(Object.assign({}, gp, {loadedRevision: null})), 'predicted');
    assert.equal(traceWith(Object.assign({}, gp), Object.assign({}, EPOCH, {loadedRevision: null})), 'predicted');
    for (const m of [p => delete p.source4, p => delete p.mac, p => delete p.observed, p => p.observed = {action: 'direct'},
        p => p.observed = {path: ['A:u41']}, p => delete p.runEpoch, p => p.runEpoch = 6, p => p.initiator = 'router', p => p.realRequest = false,
        p => delete p.loadedRevision, p => p.loadedRevision = 11, p => p.loadedRevision = null]) {
        const bad = JSON.parse(JSON.stringify(gp)); m(bad);
        assert.notEqual(traceWith(bad), 'probe');
    }

    // 6) missing server never dual; nodeV4Only NO_NODE_A; entry6 false no AAAA nodeLookup.
    const ms = makeR12(); ['server', 'a', 'aaaa'].forEach(k => delete ms.nodes[2][k]);
    const msT = R.computeRoutesCompileDetailed(R.makeCompileData(), ms).table;
    assert.equal(R.computeRoutesTraceEnvelope(R.makeTraceData({tableId: msT.tableId, device: R.makeDevice({family: '6'})}), {table: msT}).data.nodeLookup, 'unavailable');
    ms.nodeV4Only = true; ms.kv.ss_basic_node_ipv4_only = '1';
    assert.ok(R.computeRoutesCompileEnvelope(R.makeCompileData({nodeV4Only: true}), ms).data.issues.some(i => i.code === 'NO_NODE_A'));

    // 7) duplicate rtc -> DUPLICATE_RULE_ID; webrtc ref excluded from business refFind; probeOnly strict.
    const d1 = makeR12(); d1.rules.push({id: 'rtc', enabled: 1, target_node_id: '2', ipv6_mode: 'inherit', domains: ['x.invalid']});
    const dOut = R.computeRoutesCompileEnvelope(R.makeCompileData(), d1);
    assert.equal(dOut.data.tableId, null);
    assert.ok(dOut.data.issues.some(i => i.code === 'DUPLICATE_RULE_ID'));

    const ps = makeR12(); ps.special = {statusProbe: {enabled: true, protocols: ['tcp'], ports: 'all', targetUid: 'A:u8'}};
    const psT = R.computeRoutesCompileDetailed(R.makeCompileData(), ps).table;
    for (const entry of ['tproxy-in', 'lan']) {
        const t = R.computeRoutesTraceEnvelope(R.makeTraceData({tableId: psT.tableId, device: R.makeDevice({entry, family: '4'})}), {table: psT}).data;
        assert.equal(t.ruleId, 'video');
    }
    assert.equal(R.computeRoutesTraceEnvelope(R.makeTraceData({tableId: psT.tableId, device: R.makeDevice({entry: 'status_probe', domain: 'p.invalid'})}), {table: psT}).data.ruleId, 'statusProbe');

    // 8) explicit reject DNS filter independent of entry6 / WAN6 pending.
    for (const mode of ['off', 'pending']) {
        const so = makeOverlap('AB', 'override', 'reject');
        if (mode === 'off') { so.kv.ss_basic_proxy_ipv6 = '0'; so.entry6 = false; }
        else so.wan6 = {pending: true, wanEpoch: 5};
        const ckw = R.makeCompileData({snapshotId: 'OVL', policy6: 'override', entry6: mode !== 'off'});
        const co = R.computeRoutesCompileDetailed(ckw, so);
        assert.ok(co.table, co.env);
        assert.deepEqual(co.env.data.dns6, ['B']);
        const t = R.computeRoutesTraceEnvelope(R.makeTraceData({tableId: co.table.tableId, device: R.makeDevice({family: '6', domain: 'overlap.invalid'})}), {table: co.table}).data;
        assert.deepEqual([t.dnsA, t.dnsAAAA], ['keep', 'filter']);
        const ti = R.computeRoutesTraceEnvelope(R.makeTraceData({tableId: co.table.tableId, device: R.makeDevice({family: '6', domain: null, address: '2001:db8::7'})}), {table: co.table}).data;
        assert.deepEqual([ti.dnsA, ti.dnsAAAA], ['not_applicable', 'not_applicable']);
    }

    // 9) WebRTC fixed invalid blocks only when ref active and action proxy.
    const mkW = (act, action) => {
        const s = makeR12(); s.refs = s.refs.filter(r => r.role !== 'webrtc').concat([ref('rtc', 'webrtc', '4', 'fixed', act, 'A:u404', 404)]);
        s.kv.ss_basic_block_webrtc = '1'; s.kv.ss_basic_block_webrtc_action = action; return s;
    };
    assert.equal(R.computeRoutesCompileEnvelope(R.makeCompileData(), mkW(false, 'proxy')).data.tableId !== null, true);
    assert.equal(R.computeRoutesCompileEnvelope(R.makeCompileData(), mkW(true, 'reject')).data.tableId !== null, true);
    const wb = R.computeRoutesCompileEnvelope(R.makeCompileData(), mkW(true, 'proxy'));
    assert.equal(wb.data.tableId, null);
    assert.ok(wb.data.issues.some(i => i.code === 'WEBRTC_TARGET_INVALID'));

    // 10) Phase 0 remediation: B2 (mode=0), B3 (special:false), B4 (acl4/acl6 filter), B5 (literal/one-sided dns),
    //     B6 (global6 activeUids + disabled/wan6-pending), B7 (dedicated inbound + non-mode-7), M1-M5, M7, defFrontLoc.
    const sMode0 = makeR12(); sMode0.acl.rows = [Object.assign(aclRow(1, 'tv', TV_MAC, 'all'), {mode: '0'})];
    const tMode0 = bothTrace(sMode0, {}, R.makeDevice({family: '4'})).tr.data;
    assert.deepEqual([tMode0.entered, tMode0.mode, tMode0.action, tMode0.reason], [false, 0, 'direct', 'MODE_0_BYPASS']);

    const sSpFalse = makeR12(); sSpFalse.special = {socks: false, webrtc: false};
    const cSpFalse = R.computeRoutesCompileEnvelope(R.makeCompileData(), sSpFalse).data;
    assert.equal(cSpFalse.order4.includes('socks'), false);
    assert.equal(cSpFalse.order4.includes('rtc'), false);

    const sAclFilter = makeR12();
    sAclFilter.acl.rows = [
        aclRow(1, 'tv', TV_MAC, '443'),
        {index: 2, id: 'ipRow', match: 'ip', ip: '192.0.2.0/24', mac: null, name: null, mode: '7', port: '443', udp: null, quic: null},
        {index: 3, id: 'badRow', match: 'bogus', ip: TV_IP, mac: TV_MAC, name: null, mode: '7', port: '443', udp: null, quic: null},
    ];
    const cAcl = R.computeRoutesCompileEnvelope(R.makeCompileData(), sAclFilter).data;
    assert.deepEqual(cAcl.acl4, ['tv', 'ipRow', 'rest']);
    assert.deepEqual(cAcl.acl6, ['tv', 'rest']);
    sAclFilter.kv.ss_basic_proxy_ipv6 = '0';
    assert.deepEqual(R.computeRoutesCompileEnvelope(R.makeCompileData({entry6: false}), sAclFilter).data.acl6, []);

    const sLit = makeR12();
    sLit.nodes[0] = Object.assign(node(2, 'A:u2'), {server: '203.0.113.2'});
    sLit.nodes[2] = Object.assign(node(41, 'A:u41'), {server: '2001:db8::41'});
    assert.equal(bothTrace(sLit, {}, R.makeDevice({family: '4'})).tr.data.nodeLookup, 'A');
    assert.equal(bothTrace(sLit, {}, R.makeDevice({family: '6'})).tr.data.nodeLookup, 'AAAA');

    const sOneSide = makeR12();
    sOneSide.nodes[2] = Object.assign(node(41, 'A:u41'), {server: 'v6only.invalid'});
    sOneSide.dnsRecords = {'v6only.invalid': {aaaa: ['2001:db8::41']}};
    sOneSide.kv.ss_basic_node_ipv4_only = '1';
    assert.equal(R.computeRoutesCompileEnvelope(R.makeCompileData({nodeV4Only: true}), sOneSide).data.tableId, null);

    const sDed = makeR12(); sDed.special = {socks: {enabled: true, ports: '1080'}};
    const tDed = bothTrace(sDed, {}, R.makeDevice({entry: 'socks-in', port: 1080, domain: 'any.invalid'})).tr.data;
    assert.deepEqual([tDed.entered, tDed.aclId, tDed.ruleId, tDed.source], [true, null, 'socks', 'special']);

    const sNon7 = makeR12();
    sNon7.acl.rows = [Object.assign(aclRow(1, 'tv', TV_MAC, 'all'), {mode: '5'})];
    const tNon7 = bothTrace(sNon7, {}, R.makeDevice({family: '6', domain: 'video.invalid'})).tr.data;
    assert.deepEqual([tNon7.mode, tNon7.ruleId, tNon7.action, tNon7.source, tNon7.path], [5, null, 'proxy', 'mode_5', ['A:u2']]);

    const tResCh = R.computeRoutesCompileEnvelope(R.makeCompileData({resolver: 'china'}), makeR12()).data.tableId;
    const tResSm = R.computeRoutesCompileEnvelope(R.makeCompileData({resolver: 'smart'}), makeR12()).data.tableId;
    assert.notEqual(tResCh, tResSm, 'china and smart must yield distinct tableId');

    const sLoaded = makeR12();
    sLoaded.loadedEvidence = {verified: true, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, components: {route: 'verified'}};
    const tLoadedUnk = bothTrace(sLoaded, {view: 'loaded'}, R.makeDevice({family: '6', mac: ''})).tr.data;
    assert.equal(tLoadedUnk.evidence, 'unknown');

    const sKw = makeR12();
    sKw.rules = [{id: 'kwRule', enabled: 1, target_node_id: '2', ipv6_mode: 'reject', custom_b64: b64('keyword:stream\n')}];
    sKw.refs = sKw.refs.filter(r => r.owner !== 'video');
    const cKw = R.computeRoutesCompileDetailed(R.makeCompileData(), sKw);
    assert.deepEqual(cKw.env.data.dns6, ['kwRule']);
    const tKw = R.computeRoutesTraceDetailed(R.makeTraceData({tableId: cKw.table.tableId, device: R.makeDevice({family: '6', domain: 'my-stream.invalid'})}), {table: cKw.table});
    assert.deepEqual([tKw.trace.dnsA, tKw.trace.dnsAAAA, tKw.detail.dnsPolicy.aaaa], ['keep', 'filter', 'filter']);
}

function main() {
    testReviewFixesIndependent();
    testPureAndSamples();
    testStrictValidatorsAndFaults();
    testAdapterAndTransport();
    testVmSandbox();
    testShellBridge();
    process.stdout.write('fss4_routes.js: all tests passed\n');
}

if (require.main === module) main();

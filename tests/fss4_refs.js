// Node tests for fancyss/res/fss4-refs.js and read-only bridge to ss_fss4_refs.sh (#106 PR 2 / #89).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');
const crypto = require('node:crypto');

const ROOT = path.resolve(__dirname, '..');
const MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js');
const TXN_MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js');
const REFS_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_refs.sh');
const SNAP_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_snapshot.sh');

global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
const R = require(MODULE_PATH);
const T = require(TXN_MODULE_PATH);
delete global.push_data;
delete global.dummy_script;

vm.runInNewContext(fs.readFileSync(MODULE_PATH, 'utf8'), {Fss4Txn: T});

const EPOCH = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
const SECRETS = ['Plain-Password-XYZ', 'uuid-secret-', 'tok_secret_url_123', 'JS-SECRET-991'];

function b64(s) { return Buffer.from(s, 'utf8').toString('base64'); }
function posix(p) { return String(p).replace(/\\/g, '/'); }

function which(cmd) {
    const p = spawnSync('sh', ['-c', `command -v ${cmd}`], {encoding: 'utf8'});
    assert.equal(p.status, 0, `missing command ${cmd}`);
    return p.stdout.trim();
}

const JQ = process.env.FSS4_TEST_JQ || which('jq');
const BB = process.env.FSS_TEST_BUSYBOX || '';
const USE_BB_BRIDGE = Boolean(BB && process.env.FSS4_REFS_JS_BUSYBOX === '1');
const USE_APPLETS = process.env.FSS4_BUSYBOX_APPLETS === '1';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-refs-js-'));
process.on('exit', () => { try { fs.rmSync(tmpRoot, {recursive: true, force: true}); } catch (e) {} });

const appletDir = path.join(tmpRoot, 'applets');
if (USE_APPLETS) {
    assert.ok(BB, 'applet mode requires FSS_TEST_BUSYBOX');
    fs.mkdirSync(appletDir, {recursive: true});
    for (const name of ['cat', 'sha256sum', 'awk', 'mktemp', 'rm', 'chmod', 'mkdir']) {
        fs.symlinkSync(BB, path.join(appletDir, name));
    }
}
const SHA_BIN = USE_APPLETS ? path.join(appletDir, 'sha256sum') : (process.env.FSS4_SHA256SUM_BIN || which('sha256sum'));

function sampleNode(loc, ident, type, source = 'A') {
    return {
        _schema: 2, _id: String(loc), _rev: 1, _b64_mode: 'raw', _identity: ident, _profile_id: source,
        _source: 'subscribe', _source_scope: 'profile_' + source, type: String(type), name: 'Node-' + ident,
        server: `n${loc}.example.invalid`, port: '443',
        password: 'Plain-Password-XYZ', xray_uuid: `uuid-secret-${loc}`,
    };
}

function r12Db() {
    const nodes = [sampleNode(2, 'u2', 4), sampleNode(8, 'u8', 3), sampleNode(41, 'u41', 8)];
    const db = {fss_data_schema: '2', fss_node_order: '2,8,41', fss_node_next_id: '42', fss_node_current: '2',
        fss_node_current_identity: 'u2', fss_node_failover_backup: '8', fss_node_failover_identity: 'u8',
        ss_basic_mode: '7', ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'u2',
        ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_node: '', ss_basic_block_webrtc_ipv6: '0'};
    for (const n of nodes) db['fss_node_' + n._id] = b64(JSON.stringify(n));
    const rules = [{id: 'video', enabled: 1, target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'node',
        ipv6_node_id: '41', ipv6_node_identity: 'u41'}];
    db.ss_basic_shunt_rules = b64(JSON.stringify(rules));
    return db;
}

const LIST_ARGS = ['fss_node_', 'ssconf_basic_', 'ss_basic_', 'ss_failover_', 'ss_acl_',
    'fss_data_schema', 'fss_current_node_identity', 'fss_failover_node_identity', 'fss4_saved_revision', 'ss_basic_anytls_udp'];

function canonKvDigest(kvObj) {
    const map = {};
    Object.keys(kvObj).forEach(k => { if (kvObj[k] !== null && kvObj[k] !== undefined) map[k] = typeof kvObj[k] === 'string' ? kvObj[k] : String(kvObj[k]); });
    const p = spawnSync(JQ, ['-cS', '.'], {input: JSON.stringify(map), maxBuffer: 16 * 1024 * 1024});
    assert.equal(p.status, 0, p.stderr ? p.stderr.toString() : 'jq failed');
    return crypto.createHash('sha256').update(p.stdout).digest('hex');
}

function setupEnv(db, meta, sim, label) {
    const dir = path.join(tmpRoot, label + '_' + Math.random().toString(16).slice(2));
    const bin = path.join(dir, 'bin');
    const qdir = path.join(dir, 'q');
    fs.mkdirSync(bin, {recursive: true, mode: 0o700});
    fs.mkdirSync(qdir, {recursive: true, mode: 0o700});
    fs.writeFileSync(path.join(dir, 'ops.log'), '', {mode: 0o600});
    fs.writeFileSync(path.join(dir, 'spies.log'), '', {mode: 0o600});
    for (const p of LIST_ARGS) {
        const lines = Object.keys(db).sort().filter(k => k.startsWith(p)).map(k => `${k}=${db[k]}\n`).join('');
        fs.writeFileSync(path.join(qdir, `list_${p}.txt`), lines, {mode: 0o600});
    }
    const dbusPath = path.join(bin, 'dbus');
    fs.writeFileSync(dbusPath, [
        '#!/bin/sh',
        'printf \'%s\\t%s\\n\' "${1:-}" "${2:-}" >> "$MOCK_OPS"',
        'if [ "${1:-}" = "list" ]; then',
        '  f="$MOCK_QDIR/list_${2:-}.txt"',
        '  [ -f "$f" ] && cat "$f"',
        '  exit 0',
        'fi',
        'if [ "${1:-}" = "get" ]; then',
        '  f="$MOCK_QDIR/get_${2:-}.txt"',
        '  [ -f "$f" ] && cat "$f"',
        '  exit 0',
        'fi',
        'exit 9',
        '',
    ].join('\n'), {mode: 0o755});
    for (const s of ['service', 'crontab', 'cru', 'node-tool', 'sub-tool', 'dummy_script.sh', 'systemctl']) {
        const sp = path.join(bin, s);
        fs.writeFileSync(sp, `#!/bin/sh\nprintf '%s\\n' "$0 $*" >> "$MOCK_SPIES"\nexit 0\n`, {mode: 0o755});
    }
    const metaPath = path.join(dir, 'meta.json');
    const simPath = path.join(dir, 'sim.json');
    const modelOut = path.join(dir, 'model.json');
    const scratch = path.join(dir, 'scratch');
    fs.mkdirSync(scratch, {mode: 0o700});
    fs.writeFileSync(metaPath, JSON.stringify(meta), {mode: 0o600});
    fs.writeFileSync(simPath, JSON.stringify(sim), {mode: 0o600});

    let pathEnv = bin + ':';
    if (USE_APPLETS) pathEnv += appletDir + ':';
    pathEnv += (process.env.PATH || '/usr/bin:/bin');

    const env = Object.assign({}, process.env, {
        PATH: pathEnv, LC_ALL: 'C', TMPDIR: posix(scratch),
        MOCK_OPS: posix(path.join(dir, 'ops.log')), MOCK_QDIR: posix(qdir), MOCK_SPIES: posix(path.join(dir, 'spies.log')),
        FSS4_JQ_BIN: JQ, FSS4_SHA256SUM_BIN: posix(SHA_BIN), FSS4_SNAPSHOT_SH: posix(SNAP_SH),
        FSS4_METADATA_FILE: posix(metaPath), FSS4_REFS_SIM_FILE: posix(simPath), FSS4_TXN_DIR: posix(path.join(dir, 'txn_never')),
        FSS4_TEST_MODE: '1', FSS4_REFS_MODEL_OUT: posix(modelOut),
    });
    delete env.FSS4_MOCK_STORE_FILE;

    // Compute metadata storageDigest via snapshot's own collect helper.
    const collDir = path.join(dir, 'coll');
    const digCmd = `. "$1" && fss4_collect_kv "$2" "$3" >/dev/null && "$4" "$2/allkv.json"`;
    const prefix = USE_BB_BRIDGE ? [BB, 'ash'] : ['sh'];
    const dp = spawnSync(prefix[0], [...prefix.slice(1), '-c', digCmd, 'sh', posix(SNAP_SH), posix(collDir), JQ, posix(SHA_BIN)], {env, encoding: 'utf8'});
    assert.equal(dp.status, 0, dp.stderr);
    const digest = dp.stdout.trim().split(/\s+/)[0];
    meta.storageDigest = digest;
    meta.revision = EPOCH.savedRevision;
    fs.writeFileSync(metaPath, JSON.stringify(meta), {mode: 0o600});
    return {dir, env, metaPath, simPath, modelOut, scratch};
}

function shellBridge(rawJson, env, extraOpts = {}) {
    const prefix = (USE_BB_BRIDGE || extraOpts.busybox) && BB ? [BB, 'ash'] : ['sh'];
    const proc = spawnSync(prefix[0], [...prefix.slice(1), posix(REFS_SH), 'refs.plan'], {input: rawJson, encoding: 'utf8', env, timeout: 60000});
    assert.equal(proc.status, 0, `bridge rc=${proc.status} stderr=${proc.stderr} stdout=${proc.stdout}`);
    assert.equal(proc.stderr, '', `bridge stderr=${proc.stderr}`);
    return proc.stdout;
}

function assertCleanState(b, outRaw) {
    for (const m of SECRETS) assert.ok(!outRaw.includes(m), `secret leaked: ${m}`);
    assert.ok(!outRaw.includes('://'), 'URL leaked into refs.plan response');
    assert.equal(fs.readFileSync(path.join(b.dir, 'spies.log'), 'utf8'), '', 'spy invoked');
    const ops = fs.readFileSync(path.join(b.dir, 'ops.log'), 'utf8').trim().split('\n').filter(Boolean).map(l => l.split('\t')[0]);
    assert.ok(ops.every(o => o === 'list' || o === 'get'), `non-read dbus op: ${ops}`);
    assert.ok(!fs.existsSync(path.join(b.dir, 'txn_never')), 'txn dir created');
    assert.deepEqual(fs.readdirSync(b.scratch), [], 'scratch not clean');
}

function goodCaps() { return {authenticated: true, sameOrigin: true, queryableResponse: true}; }

function main() {
    // 1. Capability matrix & constants.
    assert.deepEqual(R.OPS, ['delete', 'batch.delete', 'profile.remove', 'profile.purge', 'subscription.refresh', 'restore', 'edition.change']);
    assert.deepEqual(R.REPAIR_ACTIONS, ['retain', 'replace', 'local', 'pause']);
    const fullM = R.capabilityMatrix('full', '0');
    const liteM = R.capabilityMatrix('lite', '1');
    assert.equal(Object.keys(fullM).filter(k => fullM[k].save && fullM[k].run).length, 10);
    assert.equal(Object.keys(liteM).filter(k => liteM[k].save && liteM[k].run).length, 7);
    assert.equal(fullM['10'].shunt, true);
    assert.equal(fullM['10'].front, false);
    assert.equal(liteM['10'].run, true);
    assert.equal(fullM['6'].udp, false);
    assert.equal(R.capabilityMatrix('full', '0')['9'].udp, false);
    assert.equal(R.capabilityMatrix('full', '1')['9'].udp, true);
    assert.equal(R.capForType(0, 'tls', 'full', '1').shunt, false);
    assert.equal(R.capForType(0, 'tls', 'full', '1').front, false);
    assert.equal(R.capForType(0, 'http', 'full', '1').shunt, true);
    for (const t of [1, 6, 7, 9]) {
        assert.equal(R.capForType(t, '0', 'full', '1').shunt, false);
        assert.equal(R.capForType(t, '0', 'full', '1').front, false);
    }
    assert.deepEqual(R.repairOptions('profile.remove', true), ['retain', 'local', 'pause']);

    // 2. Request builders & strict local validation.
    const goodData = {snapshotId: 'R12', epoch: EPOCH, op: 'delete', subjects: ['A:u2'], candidateId: null, nextEdition: null, draftRefs: []};
    const goodMsg = R.makeRequest(goodData);
    assert.equal(R.checkRequestEnvelope(goodMsg), true);
    assert.equal(T.hasDuplicateJsonKey(JSON.stringify(goodMsg).replace('"v":1', '"v":1,"v":1')), true);

    const badCases = [];
    const withData = fn => { const d = JSON.parse(JSON.stringify(goodData)); fn(d); return R.makeRequest(d); };
    badCases.push(withData(d => { d.allowed = true; }));
    badCases.push(withData(d => { d.subjects = []; }));
    badCases.push(withData(d => { d.subjects = ['bad uid']; }));
    badCases.push(withData(d => { d.subjects = ['A:u2', 'A:u2']; }));
    badCases.push(withData(d => { d.op = 'unknown.op'; }));
    badCases.push(withData(d => { d.nextEdition = 'lite2'; }));
    badCases.push(withData(d => { d.draftRefs = [{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'direct', uid: null, locator: 2, front: 'inherit', frontUid: null}]; }));
    badCases.push(withData(d => { d.draftRefs = [{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: null, front: 'inherit', frontUid: null}]; }));
    badCases.push(withData(d => { d.draftRefs = [{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: 'A:u8'}]; }));
    badCases.push(withData(d => { d.draftRefs = [{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'none', frontUid: 'A:u8'}]; }));
    badCases.push(withData(d => { d.epoch.bootId = ''; }));
    badCases.push(withData(d => { d.epoch.resourceDigest = 'bad\ndig'; }));
    badCases.push(withData(d => { d.epoch.capabilityDigest = 'c'.repeat(129); }));
    for (const b of badCases) assert.equal(R.checkRequestEnvelope(b), false);

    // 3. Adapter local refusals (zero send calls).
    let sends = 0;
    const countSend = () => { sends++; return '{}'; };
    const adNoCap = R.createRefsAdapter({capabilities: {authenticated: true}, send: countSend});
    const e1 = adNoCap.plan(goodMsg);
    assert.equal(e1.kind, 'error');
    assert.equal(e1.data.code, 'TRANSPORT_UNAVAILABLE');
    assert.equal(e1.data.retry, 'preview');
    assert.equal(e1.data.writes, 0);
    assert.equal(e1.data.requestId, null);
    const adBad = R.createRefsAdapter({capabilities: goodCaps(), send: countSend});
    const e2 = adBad.plan(R.makeRequest(Object.assign({}, goodData, {allowed: true})));
    assert.equal(e2.kind, 'error');
    assert.equal(e2.data.code, 'INVALID_REQUEST');
    assert.equal(sends, 0, 'adapter called send for invalid request/capability');

    const adBadResp = R.createRefsAdapter({capabilities: goodCaps(), send: () => '{"v":1,"v":1,"method":"refs.plan","kind":"response","data":{}}'});
    assert.equal(adBadResp.plan(goodMsg).data.code, 'INVALID_RESPONSE');

    // 4. Pure model loaded unknown blocks deletion (without shell).
    const mkNode = (loc, uid, type = 4) => ({uid, source: 'A', identity: 'u' + loc, locator: loc, type, state: 'ready', connectionDigest: 'c'});
    const savedRefs = [
        {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
        {owner: 'rtc', role: 'webrtc', family: '4', active: true, binding: 'follow', uid: null, locator: null, front: 'inherit', frontUid: null},
    ];
    const viewBase = {
        state: 'ready', nodes: [mkNode(2, 'A:u2'), mkNode(9, 'A:u9')], refs: savedRefs, issues: [],
        extras: {'2': {ssObfs: '0', dialerRaw: '', dialerIdent: ''}, '9': {ssObfs: '0', dialerRaw: '', dialerIdent: ''}},
        fronts: {}, kvFlags: {mode: '7'},
    };
    const mi = {
        req: goodData, anytlsUdp: '0', edition: 'full', hasKvPatch: false, metaUidMap: [], roleBindings: {},
        saved: viewBase, candidate: viewBase,
        loaded: {kvProvided: false, kvDigest: null, evidence: null, view: null},
        sim: {nodeOverrides: {}, refreshResult: null, restoreNodes: null},
    };
    const localOut = R.computeRefsPlanModel(mi);
    assert.equal(R.validatePlanDataOut(localOut), true);
    assert.equal(localOut.allowed, false);
    assert.ok(localOut.impacts.some(i => i.view === 'loaded' && i.status === 'unknown' && i.reason === 'LOADED_EVIDENCE_MISSING'));

    // 5. Real shell bridge through adapter in current CI mode (sh / busybox ash / applets).
    const db = r12Db();
    const um = [
        {locator: 2, uid: 'A:u2', source: 'A', identity: 'u2'},
        {locator: 8, uid: 'A:u8', source: 'A', identity: 'u8'},
        {locator: 41, uid: 'A:u41', source: 'A', identity: 'u41'},
    ];
    const meta = {uidMap: um};
    const fullEv = {loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, kvDigest: canonKvDigest(db), verified: true};
    const sim = {loadedKv: db, loadedEvidence: fullEv};
    const b = setupEnv(db, meta, sim, 'bridge_r12');
    const ad = R.createRefsAdapter({
        capabilities: goodCaps(), transport: 'shell-test',
        send: (rawJson) => shellBridge(rawJson, b.env),
    });
    const res = ad.plan(goodMsg);
    assert.equal(res.kind, 'response', JSON.stringify(res));
    assert.equal(R.validatePlanDataOut(res.data), true);
    assert.equal(res.data.allowed, false);
    assert.equal(res.data.requiresConfirm, false);
    assert.equal(res.data.impacts.length, 8);
    assert.deepEqual(res.data.losses, []);
    const modelInput = JSON.parse(fs.readFileSync(b.modelOut, 'utf8'));
    assert.deepEqual(ad.previewLocal(modelInput).data, res.data, 'browser local preview differs from server bridge result');
    assertCleanState(b, JSON.stringify(res));

    // Bridge loaded evidence stale -> frontend local preview and backend agree on unknown/block.
    const sim2 = {loadedKv: db, loadedEvidence: Object.assign({}, fullEv, {loadedRevision: 11})};
    const b2 = setupEnv(db, {uidMap: um}, sim2, 'bridge_stale');
    const ad2 = R.createRefsAdapter({capabilities: goodCaps(), send: (rawJson) => shellBridge(rawJson, b2.env)});
    const res2 = ad2.plan(goodMsg);
    assert.equal(res2.kind, 'response');
    assert.equal(res2.data.allowed, false);
    assert.ok(res2.data.impacts.some(i => i.view === 'loaded' && i.status === 'unknown' && i.reason === 'LOADED_EVIDENCE_STALE'));
    const mi2 = JSON.parse(fs.readFileSync(b2.modelOut, 'utf8'));
    assert.deepEqual(ad2.previewLocal(mi2).data, res2.data);
    assertCleanState(b2, JSON.stringify(res2));

    // Pure candidate filter self/cycle/depth checks on JS side.
    const listPure = R.listRepairCandidates(viewBase, savedRefs[0], [2], {}, '0', 'full');
    assert.equal(listPure.candidates.includes('A:u2'), false);

    // Independent JS expected checks for review counterexamples (not merely shell parity).
    // 1) loaded evidence strict: loadedRevision alone is unknown; missing each field unknown; verified false/1 unknown.
    const baseModelInput = {
        req: Object.assign({}, goodData, {subjects: ['A:u9'], op: 'delete'}),
        anytlsUdp: '0', edition: 'full', hasKvPatch: false, metaUidMap: [], roleBindings: {},
        saved: Object.assign({}, viewBase, {refs: []}),
        candidate: Object.assign({}, viewBase, {refs: []}),
        loaded: {kvProvided: true, kvDigest: fullEv.kvDigest, evidence: fullEv, view: viewBase},
        sim: {nodeOverrides: {}, refreshResult: null, restoreNodes: null},
    };
    assert.equal(R.computeRefsPlanModel(baseModelInput).allowed, true);
    for (const badEv of [
        {loadedRevision: 12},
        {loadedRevision: 12, verified: true},
        Object.assign({}, fullEv, {verified: false}),
        Object.assign({}, fullEv, {verified: 1}),
    ]) {
        const m2 = JSON.parse(JSON.stringify(baseModelInput));
        m2.loaded.evidence = badEv;
        const d2 = R.computeRefsPlanModel(m2);
        assert.equal(d2.allowed, false, JSON.stringify(badEv));
        assert.ok(d2.impacts.some(i => i.view === 'loaded' && i.status === 'unknown'));
        assert.equal(R.validatePlanDataOut(d2), true);
    }
    for (const field of ['verified', 'loadedRevision', 'runEpoch', 'bootId', 'wanEpoch', 'kvDigest']) {
        const ev = Object.assign({}, fullEv);
        delete ev[field];
        const m3 = JSON.parse(JSON.stringify(baseModelInput));
        m3.loaded.evidence = ev;
        assert.equal(R.computeRefsPlanModel(m3).allowed, false, 'missing ' + field);
    }

    // 2) Candidate chain splice (106-B3): front:'inherit' follows candidate's own _dialer_proxy; front:'fixed' keeps ref's explicit front.
    const cNodes = [
        {uid: 'A:u9', locator: 9, type: 4, state: 'ready', identity: 'u9', source: 'A'},
        {uid: 'A:u40', locator: 40, type: 4, state: 'ready', identity: 'u40', source: 'A'},
        {uid: 'A:u41', locator: 41, type: 4, state: 'ready', identity: 'u41', source: 'A'},
        {uid: 'A:u50', locator: 50, type: 4, state: 'ready', identity: 'u50', source: 'A'},
        {uid: 'A:u60', locator: 60, type: 4, state: 'ready', identity: 'u60', source: 'A'},
    ];
    const cExtras = {'9': {ssObfs: '0', dialerRaw: '', dialerIdent: ''}, '40': {ssObfs: '0', dialerRaw: '9', dialerIdent: 'u9'},
        '41': {ssObfs: '0', dialerRaw: '40', dialerIdent: 'u40'}, '50': {ssObfs: '0', dialerRaw: '', dialerIdent: ''},
        '60': {ssObfs: '0', dialerRaw: '', dialerIdent: ''}};
    const cView = {state: 'ready', nodes: cNodes, refs: [], issues: [], extras: cExtras, fronts: {}, kvFlags: {mode: '7'}};
    const cRef = {owner: 'rA', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u41', locator: 41, front: 'inherit', frontUid: null};
    assert.deepEqual(R.evaluateCandidateForView(cView, cRef, 'A:u50', [41], '0', 'full'), {ok: true, path: ['A:u50']});
    const cRefFixed = {owner: 'rAFix', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u41', locator: 41, front: 'fixed', frontUid: 'A:u40'};
    assert.deepEqual(R.evaluateCandidateForView(cView, cRefFixed, 'A:u50', [41], '0', 'full'), {ok: true, path: ['A:u9', 'A:u40', 'A:u50']});
    // Candidate-induced cycle: 9->40->41 delete 41 cand 50 where 50->9 -> CHAIN_CYCLE.
    const cycExtras = {'9': {ssObfs: '0', dialerRaw: '40', dialerIdent: 'u40'}, '40': {ssObfs: '0', dialerRaw: '41', dialerIdent: 'u41'},
        '41': {ssObfs: '0', dialerRaw: '', dialerIdent: ''}, '50': {ssObfs: '0', dialerRaw: '9', dialerIdent: 'u9'}};
    const cycView = {state: 'ready', nodes: cNodes, refs: [], issues: [], extras: cycExtras, fronts: {}, kvFlags: {mode: '7'}};
    const cycRef = {owner: 'rCyc', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u9', locator: 9, front: 'inherit', frontUid: null};
    assert.deepEqual(R.evaluateCandidateForView(cycView, cycRef, 'A:u50', [41], '0', 'full'), {ok: false, reason: 'CHAIN_CYCLE'});

    // 3) restoreApply uid:null occupant never overwritten.
    const occNull = {uid: null, source: 'B', identity: 'id', locator: 41, type: 4, state: 'pending', connectionDigest: null};
    const ra = R.restoreApply({nodes: [occNull], extras: {}}, [{locator: 41, uid: 'A:u41', identity: 'u41', source: 'A', type: 7}]);
    assert.deepEqual(ra.conflicts, [41]);
    assert.deepEqual(ra.nodes, [occNull]);
    assert.equal(ra.nodes[0] === occNull || JSON.stringify(ra.nodes[0]) === JSON.stringify(occNull) ? 0 : 1, 0);

    // 4) refresh/restore input-required and explicit unchanged / ok empty envelope checks via computeRefsPlanEnvelope.
    const baseReq = {snapshotId: 'R12', epoch: EPOCH, op: 'subscription.refresh', subjects: ['A'], candidateId: null, nextEdition: null, draftRefs: []};
    const rMissRef = R.computeRefsPlanEnvelope(Object.assign({}, baseModelInput, {req: baseReq, sim: {}}));
    assert.equal(rMissRef.kind, 'error');
    assert.equal(rMissRef.data.code, 'REFRESH_INPUT_REQUIRED');
    assert.equal(R.validateResponse(rMissRef), true);
    const rUnch = R.computeRefsPlanEnvelope(Object.assign({}, baseModelInput, {req: baseReq, sim: {refreshResult: {status: 'unchanged'}}}));
    assert.equal(rUnch.kind, 'response');
    assert.deepEqual(rUnch.data, {allowed: true, impacts: [], losses: [], issues: [], requiresConfirm: false});
    const rEmptyOk = R.computeRefsPlanEnvelope(Object.assign({}, baseModelInput, {req: baseReq, sim: {refreshResult: {status: 'ok', nodes: []}}}));
    assert.equal(rEmptyOk.kind, 'response');
    assert.equal(rEmptyOk.data.allowed, false);
    assert.ok(rEmptyOk.data.issues.some(i => i.code === 'SUBSCRIPTION_EMPTY_RESULT'));
    const rMissRes = R.computeRefsPlanEnvelope(Object.assign({}, baseModelInput, {req: Object.assign({}, baseReq, {op: 'restore', subjects: []}), sim: {}}));
    assert.equal(rMissRes.kind, 'error');
    assert.equal(rMissRes.data.code, 'RESTORE_INPUT_REQUIRED');
    assert.equal(R.validateResponse(rMissRes), true);

    // 5) subjectResolve UID reuse: stale A:old -> loc 5 where occupant is B:u5 -> locs empty, conflicts 1.
    const sr = R.subjectResolve(
        [{uid: 'B:u5', locator: 5, source: 'B', identity: 'u5b', state: 'ready', type: 4}],
        [{locator: 5, uid: 'A:old', source: 'A', identity: 'u5old'}], ['A:old']);
    assert.deepEqual(sr.locs, []);
    assert.equal(sr.conflicts.length, 1);

    // 6) cleanIssues credential key filter & 9-digit locator independent of type cap.
    const ci = R.cleanIssues([{code: 'BAD_FIELD', path: 'nodes.2.password', retry: 'repair', expected: 'pw1', observed: 'PlainNonUrlSecretValue'}])[0];
    assert.equal(ci.expected, null);
    assert.equal(ci.observed, null);
    assert.ok(ci.path.includes('redacted'));
    assert.equal(R.normIncoming({locator: 123456789, type: 4}, null).locator, 123456789);
    assert.equal(R.normIncoming({locator: 123456789, type: 1000}, null).type, null);

    // 7) 106-B1..B7 & M1/M5/M6/M7/m4 pure JS regressions.
    // B1: draftRefs cannot override saved IN_USE block and validatePlanDataOut always holds.
    const b1Mi = JSON.parse(JSON.stringify(baseModelInput));
    b1Mi.req.subjects = ['A:u2'];
    b1Mi.req.draftRefs = [{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u9', locator: 9, front: 'inherit', frontUid: null}];
    b1Mi.saved = viewBase;
    b1Mi.candidate = viewBase;
    b1Mi.loaded = {kvProvided: true, kvDigest: fullEv.kvDigest, evidence: fullEv, view: Object.assign({}, viewBase, {refs: []})};
    const b1Out = R.computeRefsPlanModel(b1Mi);
    assert.equal(b1Out.allowed, false);
    assert.equal(R.validatePlanDataOut(b1Out), true);

    // B2: Lite edition.change rejects Full-only type 6 front hop.
    const b2View = {
        state: 'ready',
        nodes: [mkNode(2, 'A:u2', 4), mkNode(6, 'A:u6', 6)],
        refs: [{owner: 'r1', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'fixed', frontUid: 'A:u6'}],
        issues: [], extras: {'2': {ssObfs: '0', dialerRaw: '', dialerIdent: ''}, '6': {ssObfs: '0', dialerRaw: '', dialerIdent: ''}},
        fronts: {}, kvFlags: {mode: '7'},
    };
    const b2Out = R.computeRefsPlanModel({
        req: Object.assign({}, goodData, {op: 'edition.change', subjects: [], nextEdition: 'lite'}),
        anytlsUdp: '0', edition: 'full', hasKvPatch: false, metaUidMap: [], roleBindings: {},
        saved: b2View, candidate: b2View,
        loaded: {kvProvided: true, kvDigest: fullEv.kvDigest, evidence: fullEv, view: b2View},
        sim: {nodeOverrides: {}},
    });
    assert.equal(b2Out.allowed, false);
    assert.ok(b2Out.impacts.some(i => i.owner === 'r1' && i.status === 'blocked' && i.reason === 'ACTIVE_UNSUPPORTED'));

    // B7: role='ipv6' excluded from effectiveRules.
    const b7View = Object.assign({}, viewBase, {
        refs: [{owner: 'sys', role: 'ipv6', family: '6', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null}],
    });
    assert.deepEqual(R.effectiveRules(b7View, [], '0', 'full'), []);

    // M1: defFrontLoc must NOT leak onto non-fallback refs.
    const m1View = Object.assign({}, viewBase, {
        kvFlags: {mode: '7', defFrontLoc: 9},
        refs: [{owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'fixed', frontUid: 'A:u9'}],
    });
    assert.equal(R.effectiveFront(m1View, savedRefs[0], '0', 'full').effective, null);

    // M7: custom JSON sets share:false + shareReason:'UNSUPPORTED_SHARE'.
    const cjCap = R.capForType(4, '0', 'full', '0', {xray_use_json: '1'});
    assert.equal(cjCap.share, false);
    assert.equal(cjCap.shareReason, 'UNSUPPORTED_SHARE');

    console.log(`fss4_refs.js OK (busybox=${USE_BB_BRIDGE}, applets=${USE_APPLETS})`);
}

main();

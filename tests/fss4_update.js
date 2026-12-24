// Node bridge tests for #126 simulated update adapter on #107 PR3 (no real install/dbus/service).
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');
const EXEC_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_exec.sh');
const UPDATE_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_update.sh');
const T = require(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'));

const EPOCH = {
    bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12,
    resourceDigest: 'rules1', capabilityDigest: 'cap1',
};
const T0 = 1790000000;
const SECRET = 'JsUpdSecretPassword-9911';
const BB = process.env.FSS_TEST_BUSYBOX || '';
const USE_BB = Boolean(BB && process.env.FSS4_UPDATE_JS_BUSYBOX === '1');
const USE_APPLETS = process.env.FSS4_BUSYBOX_APPLETS === '1';

function which(cmd) {
    for (const d of (process.env.PATH || '/usr/bin:/bin').split(':')) {
        if (!d) continue;
        const cand = path.join(d, cmd);
        if (fs.existsSync(cand)) return cand;
    }
    throw new Error(`missing command ${cmd}`);
}

const JQ_BIN = process.env.FSS4_JQ_BIN || process.env.JQ_BIN || which('jq');
const SHA_BIN_DEFAULT = process.env.FSS4_SHA256SUM_BIN || which('sha256sum');
const APPLET_NAMES = [
    'sha256sum', 'awk', 'mktemp', 'cat', 'chmod', 'rm', 'mkdir', 'cp', 'mv',
    'stat', 'sync', 'flock', 'sleep', 'head', 'df', 'wc', 'grep', 'tail', 'cut', 'tr', 'sort', 'date',
];
const appletTmp = USE_APPLETS ? fs.mkdtempSync(path.join(os.tmpdir(), 'fss4_upd_js_app_')) : '';
const appletDir = appletTmp ? path.join(appletTmp, 'applets') : '';
let appletShaBin = '';
if (USE_APPLETS) {
    assert.ok(BB, 'FSS4_BUSYBOX_APPLETS=1 requires FSS_TEST_BUSYBOX');
    fs.mkdirSync(appletDir, {recursive: true});
    const lp = spawnSync(BB, ['--list'], {encoding: 'utf8'});
    assert.equal(lp.status, 0, `busybox --list failed: ${lp.stderr}`);
    const avail = new Set((lp.stdout || '').split(/\s+/).filter(Boolean));
    for (const name of APPLET_NAMES) {
        if (avail.has(name)) fs.symlinkSync(BB, path.join(appletDir, name));
    }
    if (avail.has('sha256sum')) appletShaBin = path.join(appletDir, 'sha256sum');
    process.on('exit', () => { try { fs.rmSync(appletTmp, {recursive: true, force: true}); } catch (e) {} });
}

function shaHex(buf) {
    return crypto.createHash('sha256').update(buf).digest('hex');
}

function fentry(s) {
    const b = Buffer.from(s, 'utf8');
    return {content: s, sha256: shaHex(b), sizeBytes: b.length};
}

function pkgDigest(cfiles) {
    const norm = {};
    for (const [k, v] of Object.entries(cfiles)) {
        const t = k.startsWith('/') ? k : `/koolshare/${k}`;
        norm[t] = v;
    }
    const items = Object.keys(norm).sort().map((p) => ({path: p, sha256: norm[p].sha256, size: norm[p].sizeBytes}));
    return shaHex(Buffer.from(JSON.stringify(items), 'utf8'));
}

function goodCaps() {
    const caps = {};
    for (const k of T.TRANSPORT_CAPABILITIES) caps[k] = true;
    return caps;
}

function makeSandbox(pkgType = 'full', enabled = true) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4_upd_js_'));
    fs.chmodSync(dir, 0o700);
    const kv = {
        ss_basic_enable: enabled ? '1' : '0', ss_basic_version_local: '3.6.10',
        ss_basic_dns_plan: '1', ss_basic_mode: '7', ss_basic_password: SECRET,
    };
    const store = {
        schema: 2, snapshotId: 'R12', savedRevision: 12, loadedRevision: 12,
        epoch: {...EPOCH}, kv, loadedKv: {ss_basic_dns_plan: '1'},
    };
    const xkey = '/koolshare/bin/xray';
    const cfiles = {'bin/xray': fentry(`xray-new-${pkgType}`), 'install.sh': fentry('inst-new'), 'bin/websocketd': fentry('ws-new')};
    const ss = {
        pkgType, arch: 'hnd', dataAvailable: true, expectedPort: 1080,
        files: {
            '/koolshare/bin/xray': fentry('xray-old'), '/koolshare/bin/websocketd': fentry('ws-old'),
            '/koolshare/install.sh': fentry('inst-old'),
        },
        service: {running: enabled, pid: 4100},
        processes: enabled ? [{pid: 4100, name: 'xray', owner: 'xray', path: xkey, port: 1080, alive: true, stableTicks: 5}] : [],
        comm: {running: true, pid: 8031, port: 803, path: '/koolshare/bin/websocketd', wsConnected: true},
        registration: {module: 'shadowsocks', name: 'shadowsocks', version: '3.6.10', install: '4'},
        candidate: {
            pkgType, arch: 'hnd', version: '4.0.0', taskId: `UT-JS-${shaHex(Buffer.from(`${pkgType}-${enabled}-${Date.now()}`)).slice(0, 8)}`,
            files: cfiles, packageDigest: pkgDigest(cfiles),
        },
    };
    const storePath = path.join(dir, 'store.json');
    const ssPath = path.join(dir, 'scope-state.json');
    const opPath = path.join(dir, 'operator.json');
    fs.writeFileSync(storePath, JSON.stringify(store), {mode: 0o600});
    fs.writeFileSync(ssPath, JSON.stringify(ss), {mode: 0o600});
    fs.writeFileSync(opPath, JSON.stringify({operatorId: 'op-js'}), {mode: 0o600});
    fs.mkdirSync(path.join(dir, 'scratch'), {mode: 0o700});
    const basePath = process.env.PATH || '/usr/bin:/bin';
    const env = {
        PATH: USE_APPLETS ? `${appletDir}:${basePath}` : basePath,
        LC_ALL: 'C',
        TMPDIR: path.join(dir, 'scratch'),
        FSS4_JQ_BIN: JQ_BIN,
        FSS4_SHA256SUM_BIN: appletShaBin || SHA_BIN_DEFAULT,
        FSS4_MOCK_STORE_FILE: storePath,
        FSS4_MOCK_SCOPE_STATE_FILE: ssPath,
        FSS4_TXN_DIR: path.join(dir, 'txn'),
        FSS4_LOCK_FILE: path.join(dir, 'lock', 'writer'),
        FSS4_OPERATOR_FILE: opPath,
        FSS4_PREVIEW_NOW_EPOCH: String(T0),
        FSS4_TEST_MODE: '1',
        FSS4_LEGACY_LOCK_FILES: '',
        FSS4_PKG_TYPE: pkgType,
    };
    return {dir, storePath, ssPath, env};
}

function runSh(script, method, rawJson, env, extraEnv = {}) {
    const prefix = USE_BB ? [process.env.FSS_TEST_BUSYBOX, 'ash'] : ['sh'];
    const proc = spawnSync(prefix[0], [...prefix.slice(1), script, method], {
        input: rawJson || '', encoding: 'utf8', env: {...env, ...extraEnv}, timeout: 60000,
    });
    return proc;
}

function registerScopes(env) {
    const prefix = USE_BB ? [process.env.FSS_TEST_BUSYBOX, 'ash'] : ['sh'];
    for (const [scope, fn, pf, cf] of [
        ['update.package', 'fss4_update_exec', 'fss4_update_preview', 'fss4_update_precheck'],
        ['update.core', 'fss4_update_exec', 'fss4_update_preview', 'fss4_update_precheck'],
        ['update.registrationRepair', 'fss4_update_repair_exec', 'fss4_update_repair_preview', 'fss4_update_repair_precheck'],
    ]) {
        const proc = spawnSync(prefix[0], [
            ...prefix.slice(1), EXEC_SH, 'register', scope, UPDATE_SH, fn, pf, cf,
        ], {env, encoding: 'utf8', timeout: 30000});
        assert.equal(proc.status, 0, `register failed: ${proc.stderr}`);
        assert.equal(JSON.parse(proc.stdout).ok, true);
    }
}

function makeBridge(sb, transport = 'http', capabilities = goodCaps(), hooks = {}) {
    const calls = [];
    const adapter = T.createTxnAdapter({
        transport,
        capabilities,
        send: (rawJson, meta) => {
            calls.push({method: meta.method, raw: rawJson});
            if (hooks.beforeSend && hooks.beforeSend(meta.method, rawJson) === 'handled') {
                return hooks.cannedReply;
            }
            const proc = runSh(TXN_SH, meta.method, rawJson, sb.env, hooks.extraEnv ? hooks.extraEnv(meta.method) : {});
            if (hooks.dropConfirmReply && meta.method === T.CONFIRM_METHOD && !hooks.state.dropped) {
                hooks.state.dropped = true;
                throw new Error('JS_WS_CONNECTION_LOST');
            }
            if (proc.status !== 0 || proc.stderr !== '') {
                throw new Error(`shell exit ${proc.status}`);
            }
            return proc.stdout;
        },
    });
    return {adapter, calls};
}

function previewPlan(sb, scope, taskId) {
    const store = JSON.parse(fs.readFileSync(sb.storePath, 'utf8'));
    const changes = taskId ? [{field: 'update.taskId', before: '', after: taskId}] : [];
    const data = {
        baseRevision: store.savedRevision, epoch: store.epoch, op: 'apply', scope: [scope],
        changes, inputHandle: null, grantId: null,
    };
    const proc = runSh(TXN_SH, 'change.preview', JSON.stringify({v: 1, method: 'change.preview', kind: 'request', data}), sb.env);
    assert.equal(proc.status, 0, proc.stderr);
    const msg = JSON.parse(proc.stdout);
    assert.equal(msg.kind, 'response', proc.stdout);
    assert.deepEqual(Object.keys(msg.data).sort(), [
        'baseRevision', 'epoch', 'op', 'scope', 'changes', 'planId', 'inputDigest',
        'effects', 'untouched', 'snapshotId', 'expiresAt', 'ttlSec',
    ].sort());
    assert.ok(!proc.stdout.includes(SECRET));
    return msg.data;
}

function assertTreeModes(txnDir) {
    const walk = (d) => {
        const st = fs.lstatSync(d);
        assert.ok(st.isDirectory() && !st.isSymbolicLink());
        assert.equal(st.mode & 0o777, 0o700, `dir mode ${d}`);
        for (const name of fs.readdirSync(d)) {
            const p = path.join(d, name);
            assert.ok(!name.startsWith('.tmp.'), `leftover temp ${p}`);
            const cst = fs.lstatSync(p);
            assert.ok(!cst.isSymbolicLink(), `symlink ${p}`);
            if (cst.isDirectory()) walk(p);
            else {
                assert.equal(cst.mode & 0o777, 0o600, `file mode ${p}`);
                const inRecovery = p.startsWith(path.join(txnDir, 'recovery') + path.sep);
                if (!inRecovery) assert.ok(!fs.readFileSync(p).toString('utf8').includes(SECRET), `secret leaked into ${p}`);
            }
        }
    };
    walk(txnDir);
}

function assertNoSecretInTasks(txnDir) {
    const tasksDir = path.join(txnDir, 'tasks');
    if (!fs.existsSync(tasksDir)) return;
    for (const f of fs.readdirSync(tasksDir)) {
        const txt = fs.readFileSync(path.join(tasksDir, f), 'utf8');
        assert.ok(!txt.includes(SECRET), 'secret leaked into task journal');
        assert.ok(!txt.includes('xray-new'), 'file payload string leaked into task journal');
    }
}

function main() {
    // 1. Loaded happy path through #107 JS txn adapter + view model (5 segment components).
    const sb1 = makeSandbox('full', true);
    try {
        registerScopes(sb1.env);
        const plan = previewPlan(sb1, 'update.package');
        const br = makeBridge(sb1, 'http', goodCaps());
        const msg = br.adapter.confirm(T.makeConfirmFromPlan(plan, 'U-js-1'));
        assert.equal(T.validateResponseEnvelope(msg, 'change.confirm', 'U-js-1'), true, JSON.stringify(msg));
        assert.equal(T.validateReceipt(msg.data, 'U-js-1'), true);
        const vm = T.receiptViewModel(msg);
        assert.equal(vm.isLoaded, true);
        assert.equal(vm.loadedVerified, true);
        const compNames = vm.componentList.map((c) => c.name);
        for (const seg of ['files', 'registration', 'version', 'comm', 'service']) assert.ok(compNames.includes(seg));
        const q = br.adapter.queryOriginal('U-js-1');
        assert.equal(q.data.state, 'loaded');
    } finally {
        assertTreeModes(path.join(sb1.dir, 'txn'));
        assertNoSecretInTasks(path.join(sb1.dir, 'txn'));
        fs.rmSync(sb1.dir, {recursive: true, force: true});
    }

    // 1b. Mismatched explicit taskId (inside changes[]) rejected with TASK_MISMATCH; top-level taskId rejected with INVALID_REQUEST.
    const sb1b = makeSandbox('full', true);
    try {
        registerScopes(sb1b.env);
        const ep1b = JSON.parse(fs.readFileSync(sb1b.storePath, 'utf8')).epoch;
        const dBad = {
            baseRevision: 12, epoch: ep1b, op: 'apply', scope: ['update.core'],
            changes: [{field: 'update.taskId', before: '', after: 'UT-DOES-NOT-MATCH'}],
            inputHandle: null, grantId: null,
        };
        const pr = runSh(TXN_SH, 'change.preview', JSON.stringify({v: 1, method: 'change.preview', kind: 'request', data: dBad}), sb1b.env);
        const errMsg = JSON.parse(pr.stdout);
        assert.equal(errMsg.kind, 'error');
        assert.equal(errMsg.data.code, 'TASK_MISMATCH');
        assert.equal(errMsg.data.writes, 0);

        const dTopBad = {
            baseRevision: 12, epoch: ep1b, op: 'apply', scope: ['update.core'],
            changes: [], inputHandle: null, grantId: null, taskId: 'UT-TOPLEVEL',
        };
        const prTop = runSh(TXN_SH, 'change.preview', JSON.stringify({v: 1, method: 'change.preview', kind: 'request', data: dTopBad}), sb1b.env);
        const errTop = JSON.parse(prTop.stdout);
        assert.equal(errTop.kind, 'error');
        assert.equal(errTop.data.code, 'INVALID_REQUEST');
        assert.equal(errTop.data.writes, 0);
    } finally {
        fs.rmSync(sb1b.dir, {recursive: true, force: true});
    }

    // 2. Transport capability gate: confirm never reaches send when transport lacks required capabilities.
    const sb2 = makeSandbox('lite', false);
    try {
        registerScopes(sb2.env);
        const plan = previewPlan(sb2, 'update.core');
        let sendCount = 0;
        const badAdapter = T.createTxnAdapter({
            transport: 'http',
            capabilities: {authenticated: true},
            send: () => { sendCount++; return '{}'; },
        });
        const msg = badAdapter.confirm({planId: plan.planId, requestId: 'U-js-gate', inputDigest: plan.inputDigest});
        assert.equal(msg.kind, 'error');
        assert.equal(msg.data.code, 'TRANSPORT_UNAVAILABLE');
        assert.equal(T.validateFaultData(msg.data), true);
        assert.equal(sendCount, 0);
    } finally {
        fs.rmSync(sb2.dir, {recursive: true, force: true});
    }

    // 3. Reply loss on confirm (shell persists loaded then exits 75) -> transport fault retry=query, original task recovered.
    const sb3 = makeSandbox('full', true);
    try {
        registerScopes(sb3.env);
        const plan = previewPlan(sb3, 'update.core');
        const state = {dropped: false};
        const br = makeBridge(sb3, 'http', goodCaps(), {
            state,
            dropConfirmReply: true,
            extraEnv: (method) => (method === 'change.confirm' && !state.dropped ? {FSS4_FAULT: 'reply'} : {}),
        });
        // With FSS4_FAULT=reply shell exits 75 after durable loaded persistence; adapter converts thrown error to TRANSPORT_UNAVAILABLE.
        const first = br.adapter.confirm({planId: plan.planId, requestId: 'U-js-reply', inputDigest: plan.inputDigest});
        assert.equal(first.kind, 'error', JSON.stringify(first));
        assert.equal(T.validateFaultData(first.data, 'U-js-reply'), true);
        assert.equal(first.data.retry, 'query');
        assert.equal(first.data.requestId, 'U-js-reply');
        const fvm = T.faultViewModel(first);
        assert.equal(fvm.queryEntry.requestId, 'U-js-reply');
        assert.equal(fvm.autoRetry, false);

        const q = br.adapter.queryOriginal('U-js-reply');
        assert.equal(T.validateResponseEnvelope(q, 'change.query', 'U-js-reply'), true, JSON.stringify(q));
        assert.equal(q.data.state, 'loaded');
        assert.equal(q.data.loadedRevision, 13);
        // Duplicate confirm with original requestId replays persisted receipt, no second replacement.
        const again = br.adapter.confirm({planId: plan.planId, requestId: 'U-js-reply', inputDigest: plan.inputDigest});
        assert.equal(again.data.state, 'loaded');
        const ss = JSON.parse(fs.readFileSync(sb3.ssPath, 'utf8'));
        assert.equal(ss.counters.replacements, 1);
    } finally {
        assertTreeModes(path.join(sb3.dir, 'txn'));
        assertNoSecretInTasks(path.join(sb3.dir, 'txn'));
        fs.rmSync(sb3.dir, {recursive: true, force: true});
    }

    // 4. Service fault rollback and registration protection view models via adapter.
    const sb4 = makeSandbox('full', true);
    try {
        registerScopes(sb4.env);
        const p4 = previewPlan(sb4, 'update.core');
        const br4 = makeBridge(sb4, 'ws', goodCaps(), {extraEnv: (m) => (m === 'change.confirm' ? {FSS4_FAULT: 'core_exit'} : {})});
        const rb = br4.adapter.confirm({planId: p4.planId, requestId: 'U-js-rb', inputDigest: p4.inputDigest});
        assert.equal(rb.data.state, 'old_running', JSON.stringify(rb));
        assert.equal(rb.data.rollback, 'restored');
        const vmRb = T.receiptViewModel(rb);
        assert.equal(vmRb.loadedVerified, false);

        // Registration failure after files replaced & service stopped -> guarded protected task, blocks unrelated writes, repaired via update.registrationRepair.
        const ssBeforeP5 = JSON.parse(fs.readFileSync(sb4.ssPath, 'utf8'));
        ssBeforeP5.candidate.taskId = 'UT-JS-PROT';
        fs.writeFileSync(sb4.ssPath, JSON.stringify(ssBeforeP5), {mode: 0o600});
        const p5 = previewPlan(sb4, 'update.core');
        const br5 = makeBridge(sb4, 'http', goodCaps(), {extraEnv: (m) => (m === 'change.confirm' ? {FSS4_FAULT: 'registration_unrepairable'} : {})});
        const protReg = br5.adapter.confirm({planId: p5.planId, requestId: 'U-js-prot', inputDigest: p5.inputDigest});
        assert.equal(T.validateResponseEnvelope(protReg, 'change.confirm', 'U-js-prot'), true, JSON.stringify(protReg));
        assert.equal(protReg.data.state, 'protected', JSON.stringify(protReg));
        assert.equal(protReg.data.nextAction, 'reconcile');
        assert.equal(protReg.data.guardState, 'active');
        assert.equal(protReg.data.loadedRevision, null);
        assert.equal(protReg.data.failure.code, 'REGISTRATION_UNRECOVERED');
        const guardPath = path.join(sb4.dir, 'txn', 'guard.json');
        assert.ok(fs.existsSync(guardPath), 'guard.json must exist while registration is unrecovered');
        assert.equal(JSON.parse(fs.readFileSync(guardPath, 'utf8')).state, 'active');

        // Unrelated write (e.g. update.core) is blocked by active guard until repaired.
        const pBlocked = previewPlan(sb4, 'update.core');
        const brBlk = makeBridge(sb4, 'http', goodCaps());
        const blkMsg = brBlk.adapter.confirm({planId: pBlocked.planId, requestId: 'U-js-blocked', inputDigest: pBlocked.inputDigest});
        assert.equal(blkMsg.kind, 'error', JSON.stringify(blkMsg));
        assert.equal(blkMsg.data.code, 'CONFLICT');
        assert.equal(blkMsg.data.retry, 'reconcile');

        // Fresh targeted repair preview via strict 7-key v1 schema, then repair confirm via JS adapter.
        const ssPreRepair = JSON.parse(fs.readFileSync(sb4.ssPath, 'utf8'));
        const prData = {
            baseRevision: JSON.parse(fs.readFileSync(sb4.storePath, 'utf8')).savedRevision,
            epoch: JSON.parse(fs.readFileSync(sb4.storePath, 'utf8')).epoch,
            op: 'apply', scope: ['update.registrationRepair'],
            changes: [{field: 'update.repairForRequestId', before: '', after: 'U-js-prot'}],
            inputHandle: null, grantId: null,
        };
        const prProc = runSh(TXN_SH, 'change.preview', JSON.stringify({v: 1, method: 'change.preview', kind: 'request', data: prData}), sb4.env);
        assert.equal(prProc.status, 0, prProc.stderr);
        const prMsg = JSON.parse(prProc.stdout);
        assert.equal(prMsg.kind, 'response', prProc.stdout);
        const rplan = prMsg.data;
        const brRep = makeBridge(sb4, 'http', goodCaps());
        const repMsg = brRep.adapter.confirm({planId: rplan.planId, requestId: 'U-js-repair', inputDigest: rplan.inputDigest});
        assert.equal(T.validateResponseEnvelope(repMsg, 'change.confirm', 'U-js-repair'), true, JSON.stringify(repMsg));
        assert.equal(repMsg.data.state, 'saved_only', JSON.stringify(repMsg));
        assert.equal(repMsg.data.guardState, 'restored', JSON.stringify(repMsg));
        assert.equal(T.validateReceipt(repMsg.data, 'U-js-repair'), true);
        assert.ok(!fs.existsSync(guardPath), 'guard.json must be cleared after verified repair');
        const vmRep = T.receiptViewModel(repMsg);
        assert.equal(vmRep.loadedVerified, false);
        assert.equal(vmRep.state, 'saved_only');
        const ss4 = JSON.parse(fs.readFileSync(sb4.ssPath, 'utf8'));
        assert.equal(ss4.registration.version, '4.0.0');
        assert.deepEqual(ss4.files, ssPreRepair.files, 'repair never replaces files');
        assert.deepEqual(ss4.service, ssPreRepair.service, 'repair never changes service running state');
        assert.equal(ss4.counters.replacements, ssPreRepair.counters.replacements, 'replacement count unchanged by repair');
        assert.equal(ss4.service.running, false);
    } finally {
        assertTreeModes(path.join(sb4.dir, 'txn'));
        assertNoSecretInTasks(path.join(sb4.dir, 'txn'));
        fs.rmSync(sb4.dir, {recursive: true, force: true});
    }

    process.stdout.write(`fss4_update.js ok (useBusyboxShell=${USE_BB}, applets=${USE_APPLETS})\n`);
}

main();

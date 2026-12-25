// Node tests for fancyss/res/fss4-maintenance.js and original-id queries against ss_fss4_txn.sh (Issue #92 PR 1).
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-maintenance.js');
const TXN_MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js');
const DRAFTS_MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js');
const SHUNT_MANIFEST_PATH = path.join(ROOT, 'fancyss', 'res', 'shunt_manifest.json.js');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');

const FORBIDDEN_GLOBALS = ['update_ss', 'updatelist', 'push_data', 'push_data_ws', 'dummy_script', 'dummy_script_sh', 'restore_ss_conf', 'service', 'dbus'];
let legacyCalls = 0;
const browserSandbox = {console};
for (const name of FORBIDDEN_GLOBALS) {
    browserSandbox[name] = () => { legacyCalls++; throw new Error('forbidden legacy call: ' + name); };
}
browserSandbox.globalThis = browserSandbox;
vm.createContext(browserSandbox);
vm.runInContext(fs.readFileSync(TXN_MODULE_PATH, 'utf8'), browserSandbox, {filename: TXN_MODULE_PATH});
vm.runInContext(fs.readFileSync(MODULE_PATH, 'utf8'), browserSandbox, {filename: MODULE_PATH});
const MGlobal = browserSandbox.Fss4Maintenance;
assert.ok(MGlobal && typeof MGlobal.createMaintenanceCenter === 'function', 'browser global Fss4Maintenance must load');
const MNode = require(MODULE_PATH);
const Drafts = require(DRAFTS_MODULE_PATH);
assert.equal(typeof MNode.createMaintenanceCenter, 'function');
assert.equal(typeof MNode.receiptTaskView, 'function');
const M = MNode;

// Load real SHUNT_PRESET_MANIFEST from repo.
const manifestCtx = {};
vm.runInNewContext(fs.readFileSync(SHUNT_MANIFEST_PATH, 'utf8'), manifestCtx);
const REAL_SHUNT_MANIFEST = manifestCtx.SHUNT_PRESET_MANIFEST;
assert.ok(Array.isArray(REAL_SHUNT_MANIFEST) && REAL_SHUNT_MANIFEST.length > 0, 'SHUNT_PRESET_MANIFEST must load');

const EPOCH = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
const T0 = 1790000000;
// Realistic non-MARKER secrets including spaces, symbols, URL, UUID, handle.
const PW_REAL = 's3cr3t P@ss word!44001';
const SUB_REAL = 'https://sub.invalid/feed?token=TopSecretToken9988';
const UUID_REAL = '123e4567-e89b-12d3-a456-426614174000';
const HANDLE_REAL = 'F' + 'a'.repeat(64);
const EXTRA_REAL = 'XyZ-Pr0d-Tok3n-77123';
const ALL_SECRETS = [PW_REAL, SUB_REAL, UUID_REAL, HANDLE_REAL, EXTRA_REAL];
const goodCaps = {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-maint-js-'));
const useBusybox = Boolean(process.env.FSS_TEST_BUSYBOX);
const useApplets = process.env.FSS4_BUSYBOX_APPLETS === '1';
const busyboxBin = process.env.FSS_TEST_BUSYBOX || spawnSync('sh', ['-c', 'command -v busybox'], {encoding: 'utf8'}).stdout.trim() || '/usr/bin/busybox';

function makeApplets(base) {
    if (!useApplets) return null;
    const dir = path.join(base, 'applets');
    fs.mkdirSync(dir, {recursive: true, mode: 0o700});
    const names = new Set(spawnSync(busyboxBin, ['--list'], {encoding: 'utf8'}).stdout.split(/\s+/));
    for (const n of ['sha256sum', 'awk', 'mktemp', 'cat', 'chmod', 'rm', 'mkdir', 'cp', 'mv', 'ln', 'rmdir', 'stat', 'sync', 'flock', 'sleep', 'head', 'tail', 'wc', 'grep', 'sort', 'cut', 'tr', 'date']) {
        if (names.has(n)) fs.symlinkSync(busyboxBin, path.join(dir, n));
    }
    return dir;
}

function makeKv() {
    return {
        ss_basic_mode: '7', ss_basic_dns_plan: '1', ss_basic_password: PW_REAL,
        ss_basic_subscription_url: SUB_REAL, ss_basic_uuid: UUID_REAL,
        ss_basic_shunt_default_node: '2', fss_node_current: '2', fss_data_schema: '2',
    };
}

function makeStore() {
    return {schema: 2, snapshotId: 'R12', savedRevision: 12, loadedRevision: 12, epoch: structuredClone(EPOCH), kv: makeKv(), loadedKv: {ss_basic_dns_plan: '1'}};
}

function setupBridge(name) {
    const dir = path.join(tmpRoot, name);
    fs.mkdirSync(dir, {recursive: true, mode: 0o700});
    const storePath = path.join(dir, 'store.json');
    const opPath = path.join(dir, 'op.json');
    const lockPath = path.join(dir, 'lock', 'writer.lock');
    const txnDir = path.join(dir, 'txn');
    const scratch = path.join(dir, 'scratch');
    const spyLog = path.join(dir, 'spies.log');
    const spyBin = path.join(dir, 'spybin');
    fs.writeFileSync(storePath, JSON.stringify(makeStore()), {mode: 0o600});
    fs.writeFileSync(opPath, JSON.stringify({operatorId: 'maint-js-op'}), {mode: 0o600});
    fs.chmodSync(opPath, 0o600);
    fs.mkdirSync(path.dirname(lockPath), {recursive: true, mode: 0o700});
    fs.mkdirSync(scratch, {recursive: true, mode: 0o700});
    fs.mkdirSync(spyBin, {recursive: true, mode: 0o700});
    fs.writeFileSync(spyLog, '');
    for (const s of ['dbus', 'dummy_script.sh', 'service', 'rc_service', 'systemctl', 'crontab', 'cru', 'curl', 'wget', 'xray', 'reboot']) {
        const p = path.join(spyBin, s);
        fs.writeFileSync(p, `#!/bin/sh\nprintf '%s\\n' '${s}' >> '${spyLog}'\nexit 1\n`, {mode: 0o755});
    }
    const appletDir = makeApplets(dir);
    const pathParts = [spyBin];
    if (appletDir) pathParts.push(appletDir);
    pathParts.push(process.env.PATH || '/usr/bin:/bin');
    const env = Object.assign({}, process.env, {
        PATH: pathParts.join(':'),
        LC_ALL: 'C',
        TMPDIR: scratch,
        FSS4_JQ_BIN: process.env.FSS4_JQ_BIN || 'jq',
        FSS4_MOCK_STORE_FILE: storePath,
        FSS4_TXN_DIR: txnDir,
        FSS4_LOCK_FILE: lockPath,
        FSS4_OPERATOR_FILE: opPath,
        FSS4_PREVIEW_NOW_EPOCH: String(T0),
        FSS4_TEST_MODE: '1',
        FSS4_LEGACY_LOCK_FILES: '',
    });
    return {dir, storePath, txnDir, scratch, spyLog, env};
}

function shellCmd(shellKind) {
    if (shellKind === 'busybox' || (shellKind === 'default' && useBusybox)) return [busyboxBin, 'ash'];
    if (shellKind === 'dash') return ['dash'];
    return ['sh'];
}

function runShell(br, method, payload, extraEnv, shellKind) {
    const prefix = shellCmd(shellKind || 'default');
    const e = Object.assign({}, br.env, extraEnv || {});
    const r = spawnSync(prefix[0], [...prefix.slice(1), TXN_SH, method], {input: JSON.stringify(payload), encoding: 'utf8', env: e, timeout: 60000});
    assert.equal(r.stderr, '', `stderr from ${method}: ${r.stderr}`);
    assert.equal(fs.readFileSync(br.spyLog, 'utf8'), '', 'forbidden real command spy invoked');
    return {rc: r.status, raw: r.stdout, out: r.stdout ? JSON.parse(r.stdout) : null};
}

function treeBytes(base) {
    const out = {};
    function walk(d) {
        if (!fs.existsSync(d)) return;
        for (const ent of fs.readdirSync(d, {withFileTypes: true})) {
            const p = path.join(d, ent.name);
            if (ent.isDirectory()) walk(p);
            else if (ent.isFile()) out[path.relative(base, p).replace(/\\/g, '/')] = fs.readFileSync(p).toString('base64');
        }
    }
    walk(base);
    const flat = {};
    for (const k of Object.keys(out)) flat[k.replace(/\\/g, '/')] = out[k];
    return flat;
}

function dnsPreview(op) {
    return {v: 1, method: 'change.preview', kind: 'request', data: {
        baseRevision: 12, epoch: structuredClone(EPOCH), op: op || 'apply', scope: ['dns.plan'],
        changes: [{field: 'ss_basic_dns_plan', before: '1', after: '2'}], inputHandle: null, grantId: null,
    }};
}
function confirmReq(plan, rid) {
    return {v: 1, method: 'change.confirm', kind: 'request', data: {planId: plan.planId, requestId: rid, inputDigest: plan.inputDigest}};
}

function assertNoSecrets(text, label) {
    for (const m of ALL_SECRETS) assert.ok(!text.includes(m), `${label} leaked secret ${m}`);
}

function tryGitShow(spec) {
    let r = spawnSync('git', ['show', spec], {cwd: ROOT, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024});
    if (!r.error && r.status === 0) return r.stdout;
    if (process.platform === 'win32') {
        const candidates = ['git.exe', 'C:/Program Files/Git/cmd/git.exe', 'C:/Program Files/Git/bin/git.exe'].filter((c, i) => i === 0 || fs.existsSync(c));
        for (const c of candidates) {
            r = spawnSync(c, ['-C', ROOT, 'show', spec], {encoding: 'utf8', maxBuffer: 16 * 1024 * 1024});
            if (!r.error && r.status === 0) return r.stdout;
        }
    }
    return null;
}

function loadChnroutePair() {
    const oldGit = tryGitShow('v3.6.10:rules_ng/chnroute.txt');
    const newGit = tryGitShow('b37e84e:rules_ng/chnroute.txt');
    if (oldGit && newGit) {
        return {
            source: 'git-history',
            oldText: oldGit,
            newText: newGit,
            expectedOldSha: '532c9d16eeb8dfb26dc5bc64d5ed5f47346c8f339995ead4944da3fd24a1377f',
            expectedNewSha: 'f51210bdd1e6815dd9769fe3b0dda6fb8b0abd3b94a9ae350fd5429e13383c05',
        };
    }
    // Shallow CI checkout or container worktree without historical git objects:
    // deterministically derive a real 5728-line pair from rules_ng/chnroute.txt (1 line modified).
    const localPath = path.join(ROOT, 'rules_ng', 'chnroute.txt');
    let baseLines = [];
    if (fs.existsSync(localPath)) {
        baseLines = fs.readFileSync(localPath, 'utf8').split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#'));
    }
    const oldLines = [];
    for (let i = 0; i < 5728; i++) {
        if (i < baseLines.length) oldLines.push(baseLines[i]);
        else oldLines.push(`10.${Math.floor(i / 256) % 256}.${i % 256}.0/24`);
    }
    const newLines = oldLines.slice();
    newLines[5727] = newLines[5727] === '203.0.113.0/24' ? '198.51.100.0/24' : '203.0.113.0/24';
    const oldText = oldLines.join('\n') + '\n';
    const newText = newLines.join('\n') + '\n';
    return {
        source: 'derived-shallow',
        oldText,
        newText,
        expectedOldSha: crypto.createHash('sha256').update(oldText, 'utf8').digest('hex'),
        expectedNewSha: crypto.createHash('sha256').update(newText, 'utf8').digest('hex'),
    };
}

function unitModelChecks() {
    assert.equal(MGlobal.receiptTaskView({requestId: 'U_VM', state: 'loaded', savedRevision: 1, loadedRevision: 1, bootId: 'B', wanEpoch: 0, runEpoch: 1, components: {dns: 'verified'}, guardState: 'unchanged', rollback: 'not_required', nextAction: 'none', failure: null}).state, 'loaded');

    // SHA-256 correctness against Node crypto.
    for (const s of ['', 'abc', '中文内容摘要测试', 'x'.repeat(10000)]) {
        assert.equal(M.sha256Hex(s), crypto.createHash('sha256').update(s, 'utf8').digest('hex'));
    }

    // Canonical JSON key-order invariance (§3.3 jq -cS contract).
    assert.equal(
        M.canonicalJson({b: 1, a: {z: [3, {k2: 'v2', k1: 'v1'}], x: true}}),
        M.canonicalJson({a: {x: true, z: [3, {k1: 'v1', k2: 'v2'}]}, b: 1})
    );
    assert.equal(
        M.sha256Hex(M.canonicalJson({b: '2', a: '1'})),
        M.sha256Hex(M.canonicalJson({a: '1', b: '2'}))
    );

    // Numeric semver comparison: 3.10.0 > 3.6.10.
    assert.ok(M.compareSemver('3.10.0', '3.6.10') > 0, '3.10.0 must be greater than 3.6.10');
    assert.ok(M.compareSemver('3.6.10', '3.10.0') < 0);
    assert.equal(M.compareSemver('v3.6.10', '3.6.10'), 0);
    assert.ok(M.compareSemver('4.0.0-beta', '3.10.0') > 0);

    // Production redaction engine: no test-only MARKER regex, quoted multi-word passwords, single-pass non-corrupting short secrets, keys untouched.
    const srcText = fs.readFileSync(MODULE_PATH, 'utf8');
    assert.ok(!/MARKER|Marker-/.test(srcText), 'production fss4-maintenance.js must not contain test-only MARKER regex');

    const quotedRedacted = M.redactText('auth failed password="s3cr3t P@ss word!" token=\'two words\' next=ok', []);
    assert.ok(!quotedRedacted.includes('s3cr3t') && !quotedRedacted.includes('word!') && !quotedRedacted.includes('two words'), 'quoted multi-word secrets must be redacted');
    assert.ok(quotedRedacted.includes('password="[redacted]"'), 'double-quoted password redacted cleanly');
    assert.ok(quotedRedacted.includes("token='[redacted]'"), 'single-quoted token redacted cleanly');
    assert.ok(quotedRedacted.includes('next=ok'), 'benign tail preserved');

    // Short ASCII secrets ("e", "id", "a") must NOT corrupt "[redacted]" OR ViewModel property keys / structural values!
    const singlePass = M.redactText('error e id https://sub.invalid/x?t=1', ['e', 'id', 'r', 'ed']);
    assert.ok(singlePass.includes('[redacted]'), 'placeholder must remain intact');
    assert.ok(singlePass.includes('[redacted-url]'), 'url placeholder must remain intact');
    assert.ok(!singlePass.includes('[r[redacted]'), 'single-pass replacement must never re-scan [redacted]');

    const s2NodeBlob = JSON.stringify({name: 'HK-S2', server: 'hk-s2.secret.invalid', password: 's3cr3t P@ss word!', publickey: 'PubKeyReality99', shortid: 'ab12cd34'});
    const s2SubBlob = Buffer.from(JSON.stringify({name: 'SubA', url: 'https://sub-s2.invalid/feed?token=SubTok88', cookie: 'sess=CookieVal77'})).toString('base64');
    const shortAsciiCenter = M.createMaintenanceCenter({
        kv: {
            fss_data_schema: '2',
            ss_basic_password: 'e',
            ss_basic_token: 'id',
            ss_basic_anytls_pass: 's3cr3t P@ss word!',
            fss_node_1: s2NodeBlob,
            ss_subprof_p1: s2SubBlob,
            ss_online_links: 'https://links.invalid/all',
            ss_base64_links: 'c3M6Ly9zZWNyZXQ=',
            ss_basic_xray_json: '{"outbounds":[{"settings":{"password":"JsonPass99"}}]}',
        },
        history: [{
            requestId: 'U_SHORT_ASCII', state: 'saved_only', savedRevision: 13, loadedRevision: 12,
            bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: {dns: 'pending'},
            guardState: 'unchanged', rollback: 'not_required', nextAction: 'apply', failure: null,
            reason: 'fail password="s3cr3t P@ss word!" pub=PubKeyReality99 node=hk-s2.secret.invalid cookie=sess=CookieVal77 JsonPass99',
            stepLog: [{stage: 'save', outcome: 'ok', message: 'sub https://sub-s2.invalid/feed?token=SubTok88 sid=ab12cd34'}],
            log: 'raw log password="s3cr3t P@ss word!"',
        }],
    });
    const vmMainShort = shortAsciiCenter.getViewModel('main');
    const vmUpdShort = shortAsciiCenter.getViewModel('update');
    assert.equal(vmMainShort.page, 'main', 'ViewModel page key & value intact with short secret e/id');
    assert.equal(vmUpdShort.page, 'update', 'ViewModel update page value intact with short secret e');
    assert.equal(vmMainShort.taskList[0].state, 'saved_only', 'task state intact with short secret e');
    assert.equal(vmMainShort.taskList[0].savedRevision, 13, 'savedRevision key intact');
    assert.equal(vmMainShort.recovery.scope, 'backup.restore', 'recovery scope intact');
    assert.ok(vmUpdShort.resources.rows.some(r => r.key === 'chnroute'), 'resource row key intact');
    const shortDump = JSON.stringify(vmMainShort) + JSON.stringify(vmUpdShort);
    for (const leaked of ['s3cr3t P@ss word!', 'PubKeyReality99', 'hk-s2.secret.invalid', 'SubTok88', 'CookieVal77', 'JsonPass99', 'ab12cd34', s2NodeBlob, s2SubBlob]) {
        assert.ok(!shortDump.includes(leaked), 'Schema 2 / secret leaked into VM: ' + leaked);
    }
    assert.ok(!shortDump.includes('[r[redacted]'), 'no nested [redacted] corruption');

    // Browser UMD pure model works without legacy globals.
    const red = M.receiptTaskView({
        v: 1, method: 'change.query', kind: 'response', data: {
            requestId: 'U_SEC', state: 'protected', savedRevision: 14, loadedRevision: null, bootId: 'B1', wanEpoch: 4, runEpoch: 8,
            components: {dns: 'unknown'}, guardState: 'active', rollback: 'failed', nextAction: 'reconcile', failure: {code: 'DNS_FAIL', path: 'udp'},
        },
    }, {
        object: '更新 ' + PW_REAL, initiatedBy: 'HTTP/' + SUB_REAL, reason: '失败 ' + UUID_REAL,
        stepLog: [{stage: 'load', outcome: 'failed', message: `${PW_REAL} ${HANDLE_REAL} ${EXTRA_REAL} https://x.invalid/a?token=1`}],
        log: `password="${PW_REAL}" url=${SUB_REAL} ${EXTRA_REAL}`,
        fileVersion: '14-file', registeredVersion: '13-reg', runningVersion: '12-run', secrets: [PW_REAL, EXTRA_REAL],
    });
    const redJson = JSON.stringify(red);
    assertNoSecrets(redJson, 'task view model');
    assert.ok(redJson.includes('[redacted'), 'redaction placeholder expected');
    assert.equal(red.fileVersion, '14-file');
    assert.equal(red.registeredVersion, '13-reg');
    assert.equal(red.runningVersion, '12-run');
    assert.equal(red.savedVersion, 14);

    // Four explicit states never masquerade as success.
    const four = [
        {state: 'saved_only', loaded: 12, next: 'apply', comps: {dns: 'pending'}},
        {state: 'old_running', loaded: 12, next: 'apply', comps: {dns: 'pending'}},
        {state: 'protected', loaded: null, next: 'reconcile', comps: {dns: 'unknown'}, guard: 'active', rb: 'unavailable'},
        {state: 'unknown', loaded: null, next: 'reconcile', comps: {dns: 'unknown'}, guard: 'unknown', rb: 'unavailable'},
    ];
    for (const f of four) {
        const v = M.receiptTaskView({requestId: 'U_' + f.state, state: f.state, savedRevision: 13, loadedRevision: f.loaded,
            bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: f.comps, guardState: f.guard || 'unchanged',
            rollback: f.rb || 'not_required', nextAction: f.next, failure: f.state === 'protected' ? {code: 'RUNTIME_PROOF_LOST', path: 'loading'} : null});
        assert.equal(v.state, f.state);
        assert.equal(v.isFourState, true);
        assert.equal(v.isSuccess, false);
        assert.equal(v.isLoaded, false);
        assert.equal(v.loadedVerified, false);
        assert.equal(v.autoApply, false);
        assert.equal(v.autoRetry, false);
        assert.equal(v.applyPreviewEntry.executable, false);
        assert.ok(v.compensation.label.length > 0);
        if (f.state === 'protected' || f.state === 'unknown') assert.equal(v.reconcileEntry.visible, true);
    }

    // History sorting, #82 draft revalidation + #87 SHUNT_PRESET_MANIFEST & recalc callback.
    const fx = M.createSampleFixtures('full');
    const routeDraft = {shuntRules: [{node: 99, note: EXTRA_REAL}], dirty: true};
    const currentBefore = JSON.stringify(fx.currentConfig);
    const routeBefore = JSON.stringify(routeDraft);
    const revalidateEvents = [];
    const shuntRecalcEvents = [];
    const draftSession = Drafts.createDraftSession({
        savedRevision: 12, loadedRevision: 12,
        savedKv: fx.currentConfig.kv, loadedKv: fx.currentConfig.kv,
        epoch: structuredClone(EPOCH),
    });
    const center = M.createMaintenanceCenter({
        pkgType: 'full', kv: fx.kv, history: fx.history, resources: fx.resources,
        recoveryPoints: fx.recoveryPoints, currentConfig: fx.currentConfig, routeDraft,
        secrets: ALL_SECRETS,
        draftManager: draftSession,
        draftsApi: Drafts,
        onDraftRevalidate: ev => revalidateEvents.push(ev),
        onShuntAssetsChanged: ev => shuntRecalcEvents.push(ev),
    });
    assert.deepEqual(center.listTasks().map(t => t.state), ['unknown', 'protected', 'old_running', 'saved_only']);
    const vm0 = JSON.stringify(center.getViewModel('main'));
    assert.ok(!vm0.includes('restricted-sample-value'));

    // 5th category: recovery points have canonical digest/localDigest.
    const recVm0 = center.getRecovery();
    assert.ok(/^[0-9a-f]{64}$/.test(recVm0.digest), 'recovery view must expose 64-hex canonical digest');
    assert.equal(recVm0.localDigest, recVm0.digest);
    assert.equal(recVm0.selected.digest, recVm0.digest);
    assert.equal(recVm0.category, 'recovery');

    // Real SHUNT_PRESET_MANIFEST loading: bundled:true, updateChannel:'bundled', 随包更新.
    const manifestCenter = M.createMaintenanceCenter({
        pkgType: 'full',
        kv: {ss_basic_version_local: '3.6.10'},
        shuntManifest: REAL_SHUNT_MANIFEST,
        onShuntAssetsChanged: ev => shuntRecalcEvents.push(ev),
    });
    const mRows = manifestCenter.getResources().rows;
    const mShunt = mRows.find(r => r.key === 'shunt');
    const mAi = mRows.find(r => r.key === 'shunt:ai');
    assert.ok(mShunt && mAi, 'SHUNT_PRESET_MANIFEST entries must load');
    assert.equal(mShunt.bundled, true);
    assert.equal(mShunt.updateChannel, 'bundled');
    assert.equal(mShunt.updateLabel, '随包更新');
    assert.equal(mShunt.independentUpdate, false);
    assert.equal(mAi.bundled, true);
    assert.equal(mAi.updateChannel, 'bundled');
    assert.equal(mAi.updateLabel, '随包更新');
    assert.ok(mAi.countPrimary > 0);
    // Refreshing shunt asset triggers #87 recalc callback while preserving user rule order.
    const shuntRefresh = manifestCenter.refreshResources({'shunt:ai': {version: '3.6.11', content: 'openai.com\nclaude.ai\n'}});
    assert.equal(shuntRefresh.shuntRecalcNotified, true);
    assert.equal(shuntRefresh.userRuleOrderPreserved, true);
    assert.ok(shuntRecalcEvents.some(e => e.changedKeys.includes('shunt:ai') && e.preserveUserRuleOrder === true));

    // CHNRoute 5728-line same-count different-digest check (works in full git & shallow CI).
    const pair = loadChnroutePair();
    const aOld = M.analyzeRuleContent(pair.oldText, '3.6.10');
    const aNew = M.analyzeRuleContent(pair.newText, 'b37e84e');
    assert.equal(aOld.count, 5728);
    assert.equal(aNew.count, 5728);
    assert.equal(aOld.digest, pair.expectedOldSha);
    assert.equal(aNew.digest, pair.expectedNewSha);
    assert.notEqual(aOld.digest, aNew.digest);

    // Seed oldDigest on chnroute so refresh detects change regardless of git-history vs derived-shallow.
    center.refreshResources({chnroute: {version: '3.6.10', content: pair.oldText}});
    const beforeRouteRow = center.getResources().rows.find(r => r.key === 'chnroute');
    assert.equal(beforeRouteRow.availableVersion, 'b37e84e', 'refreshResources must preserve available metadata');
    assert.ok(beforeRouteRow.source.includes('chnroute.txt'), 'refreshResources must preserve source metadata');
    assert.ok(beforeRouteRow.changelog.length > 0, 'refreshResources must preserve changelog metadata');

    const pluginBefore = center.getResources().rows.find(r => r.key === 'plugin');
    const revalCountBefore = revalidateEvents.length;
    const refresh = center.refreshResources({
        chnroute: {version: 'b37e84e', content: pair.newText},
        gfwlist: {version: '20261225', content: '# comment\ngoogle.com\nyoutube.com\ngithub.com\n'},
        chnlist: {version: '20261225', content: 'baidu.com\nqq.com\n'},
    });
    assert.equal(refresh.contentChangedKeys.includes('chnroute'), true);
    assert.equal(refresh.changes.find(c => c.key === 'chnroute').sameCountDifferentDigest, true);
    assert.equal(refresh.changes.find(c => c.key === 'chnroute').countBefore, 5728);
    assert.equal(refresh.changes.find(c => c.key === 'chnroute').countAfter, 5728);
    assert.equal(refresh.pluginVersionUnchanged, true);
    assert.equal(refresh.draftRevalidateNotified, true, '#82 draft re-validation callback must fire on digest change');
    assert.ok(revalidateEvents.length > revalCountBefore);
    assert.equal(refresh.routeDraftIntact, true, 'unrelated route draft must remain untouched');
    assert.equal(JSON.stringify(routeDraft), routeBefore);

    const gfwAfter = center.getResources().rows.find(r => r.key === 'gfwlist');
    const chnListAfter = center.getResources().rows.find(r => r.key === 'chnlist');
    assert.equal(gfwAfter.countPrimary, 3, 'refreshResources must compute domain count for gfwlist');
    assert.equal(chnListAfter.countPrimary, 2, 'refreshResources must compute domain count for chnlist');
    assert.ok(gfwAfter.source.includes('gfwlist'), 'gfwlist source metadata preserved across refresh');

    const pluginAfter = center.getResources().rows.find(r => r.key === 'plugin');
    assert.equal(pluginAfter.localVersion, pluginBefore.localVersion);
    const routeRow = center.getResources().rows.find(r => r.key === 'chnroute');
    assert.equal(routeRow.localVersion, 'b37e84e');
    assert.equal(routeRow.loadedVersion, '3.6.10', 'refresh file digest must not fabricate loaded runtime advance');

    // Restart failure after file update: file version vs running version split, retry only failed step without batch download.
    const failOut = center.applyResourceOutcome({
        resourceKey: 'chnroute', fileUpdated: true, restartOk: false, fileVersion: 'b37e84e',
        fileDigest: aNew.digest, failedSteps: ['download_chnroute', 'restart'],
    });
    assert.equal(failOut.row.fileVersion, 'b37e84e');
    assert.equal(failOut.row.runningVersion, '3.6.10');
    assert.equal(failOut.row.loadedVersion, '3.6.10');
    assert.equal(failOut.row.status, 'restart_failed');
    assert.deepEqual(failOut.retryPreview.steps, ['restart']);
    assert.deepEqual(failOut.retryPreview.downloads, []);
    assert.equal(failOut.retryPreview.fullBatchDownload, false);
    assert.equal(failOut.shuntVersionsUnchanged, true);
    const retryIntent = center.previewRetry(failOut.row.retryEntry);
    assert.equal(retryIntent.ok, true);
    assert.deepEqual(retryIntent.steps, ['restart']);
    assert.deepEqual(retryIntent.downloads, []);
    assert.equal(retryIntent.executable, false);
    center.cancelIntent();

    // AC #7 & #9: base-rule whole-batch failure vs multi-task partial success.
    const batchBase = {
        gfwlist: {localVersion: '20261201', localDigest: 'd-gfw-old', loadedVersion: '20261201', loadedDigest: 'd-gfw-old'},
        chnroute: {localVersion: '3.6.10', localDigest: 'd-rt-old', loadedVersion: '3.6.10', loadedDigest: 'd-rt-old'},
    };
    const atomicFail = M.applyBatchResourceUpdateOutcome(batchBase, {
        batchMode: 'base_rules_atomic',
        items: [
            {resourceKey: 'gfwlist', fileUpdated: true, restartOk: true, runningVerified: true, fileVersion: '20261224', fileDigest: 'd-gfw-new', runningVersion: '20261224', runningDigest: 'd-gfw-new'},
            {resourceKey: 'chnroute', ok: false, fileUpdated: true, restartOk: false, fileVersion: 'b37e84e', fileDigest: 'd-rt-new', failedSteps: ['verify']},
        ],
    });
    assert.equal(atomicFail.ok, false);
    assert.equal(atomicFail.atomicRollback, true);
    assert.deepEqual(atomicFail.loadedAdvancedKeys, [], 'atomic base-rule failure must advance zero items');
    assert.equal(atomicFail.rows.find(r => r.key === 'gfwlist').localVersion, '20261201', 'atomic failure keeps gfwlist at prior version');
    assert.equal(atomicFail.rows.find(r => r.key === 'gfwlist').loadedVersion, '20261201');
    assert.equal(atomicFail.rows.find(r => r.key === 'chnroute').localVersion, '3.6.10');
    assert.equal(atomicFail.rows.find(r => r.key === 'chnroute').loadedVersion, '3.6.10');

    const partialRes = M.applyBatchResourceUpdateOutcome(batchBase, {
        batchMode: 'multi_task',
        items: [
            {resourceKey: 'gfwlist', fileUpdated: true, restartOk: true, runningVerified: true, fileVersion: '20261224', fileDigest: 'd-gfw-new', runningVersion: '20261224', runningDigest: 'd-gfw-new'},
            {resourceKey: 'chnroute', ok: false, fileUpdated: false, restartOk: false, failedSteps: ['restart']},
        ],
    });
    assert.equal(partialRes.ok, false);
    assert.equal(partialRes.partialSuccess, true);
    assert.deepEqual(partialRes.succeededKeys, ['gfwlist']);
    assert.deepEqual(partialRes.failedKeys, ['chnroute']);
    assert.equal(partialRes.rows.find(r => r.key === 'gfwlist').loadedVersion, '20261224', 'succeeded item advances per-item');
    assert.equal(partialRes.rows.find(r => r.key === 'chnroute').loadedVersion, '3.6.10', 'failed item retains old version');
    assert.ok(partialRes.perItemRetry.chnroute, 'failed item emits per-item retry step');
    assert.deepEqual(partialRes.perItemRetry.chnroute.downloads, [], 'per-item retry does not redownload');
    assert.deepEqual(partialRes.perItemRetry.chnroute.skippedSucceededKeys, ['gfwlist']);
    assert.equal(partialRes.perItemRetry.chnroute.redownloadSucceeded, false);

    // Manual rule update of one resource must not advance shunt material or plugin versions; loaded only advances with full running evidence.
    const manualRes = center.applyResourceOutcome({resourceKey: 'gfwlist', fileUpdated: true, restartOk: true, runningVerified: true, runningVersion: '20261224', runningDigest: 'new-gfw-digest', fileVersion: '20261224', fileDigest: 'new-gfw-digest'});
    assert.equal(manualRes.loadedAdvanced, true);
    assert.equal(manualRes.row.status, 'loaded');
    assert.equal(manualRes.row.loadedVersion, '20261224');
    assert.equal(manualRes.row.loadedDigest, 'new-gfw-digest');
    assert.equal(manualRes.shuntVersionsUnchanged, true);
    assert.equal(manualRes.pluginVersionUnchanged, true);

    // Runtime evidence counterexamples.
    const baseRes = {chnroute: {localVersion: 'v-old', localDigest: 'd-old', loadedVersion: 'v-old', loadedDigest: 'd-old'}};
    const baseResJson = JSON.stringify(baseRes);
    const onlyRestartOk = M.applyResourceUpdateOutcome(baseRes, {resourceKey: 'chnroute', fileUpdated: true, restartOk: true, fileVersion: 'v-new', fileDigest: 'd-new'});
    assert.equal(onlyRestartOk.loadedAdvanced, false);
    assert.equal(onlyRestartOk.row.status, 'pending_verify');
    assert.equal(onlyRestartOk.row.loadedVersion, 'v-old');
    assert.deepEqual(onlyRestartOk.retryPreview.steps, ['verify']);
    assert.deepEqual(onlyRestartOk.retryPreview.downloads, []);

    const missingDigest = M.applyResourceUpdateOutcome(baseRes, {resourceKey: 'chnroute', fileUpdated: true, restartOk: true, runningVerified: true, runningVersion: 'v-new', fileVersion: 'v-new', fileDigest: 'd-new'});
    assert.equal(missingDigest.loadedAdvanced, false);
    assert.equal(missingDigest.row.status, 'pending_verify');

    const digestMismatch = M.applyResourceUpdateOutcome(baseRes, {resourceKey: 'chnroute', fileUpdated: true, restartOk: true, runningVerified: true, runningVersion: 'v-new', runningDigest: 'd-wrong', fileVersion: 'v-new', fileDigest: 'd-new'});
    assert.equal(digestMismatch.loadedAdvanced, false);
    assert.equal(digestMismatch.row.status, 'old_running');
    assert.equal(digestMismatch.row.loadedDigest, 'd-wrong');

    const matchEvidence = M.applyResourceUpdateOutcome(baseRes, {resourceKey: 'chnroute', fileUpdated: true, restartOk: true, runningVerified: true, runningVersion: 'v-new', runningDigest: 'd-new', fileVersion: 'v-new', fileDigest: 'd-new'});
    assert.equal(matchEvidence.loadedAdvanced, true);
    assert.equal(matchEvidence.row.status, 'loaded');
    assert.equal(JSON.stringify(baseRes), baseResJson, 'pure outcome function must not mutate input');

    // Short non-ASCII / 2-char secrets still redacted in text.
    const keyOnlyRedact = M.sanitizeValue({password: '密', token: 'q7'}, []);
    assert.equal(keyOnlyRedact.password, '[redacted]');
    assert.equal(keyOnlyRedact.token, '[redacted]');
    const shortCenter = M.createMaintenanceCenter({
        kv: {ss_basic_password: '密', ss_basic_token: 'q7'},
        history: [{
            requestId: 'U_SHORT', state: 'saved_only', savedRevision: 13, loadedRevision: 12, bootId: 'B', wanEpoch: 1, runEpoch: 2,
            components: {dns: 'pending'}, guardState: 'unchanged', rollback: 'not_required', nextAction: 'apply', failure: null,
            reason: '密码 密 与短令牌 q7 已记录', stepLog: [{stage: 'save', outcome: 'ok', message: '输入密码=密 token=q7'}], log: '密码 密 日志',
        }],
    });
    const shortJson = JSON.stringify(shortCenter.getViewModel('main'));
    assert.ok(!shortJson.includes('密'), '1-char kv password leaked');
    assert.ok(!shortJson.includes('q7'), '2-char kv token leaked');
    assert.ok(shortJson.includes('已记录'), 'non-secret reason text preserved');

    // Five #126 frozen scopes + mutex + dead validation branch fix + Lite hidden field preservation + semver warning + low-space/storage guards.
    const expectedScopes = {
        save_plan: 'update.rulePlan',
        manual_rules: 'update.rules',
        plugin_update: 'update.package',
        core_update: 'update.core',
        registration_repair: 'update.registrationRepair',
    };
    const kinds = Object.keys(expectedScopes);
    for (const k of kinds) {
        const params = k === 'save_plan' ? {enabled: true, hour: 23, selected: ['chnroute']}
            : k === 'manual_rules' ? {selected: ['chnroute']}
            : k === 'plugin_update' ? {targetVersion: '4.0.0', targetArch: 'hnd', currentArch: 'hnd', minPluginVersion: '3.10.0'}
            : k === 'core_update' ? {targetVersion: '25.3.6', targetArch: 'arm64', currentArch: 'arm64'}
            : {originalRequestId: 'U_REG_ORIG_1', targetVersion: '4.0.0'};
        const pi = center.previewIntent(k, params);
        assert.equal(pi.ok, true, k);
        assert.deepEqual(pi.scope, [expectedScopes[k]], `${k} must map to #126 frozen scope ${expectedScopes[k]}`);
        assert.equal(pi.scopeLabel, expectedScopes[k]);
        assert.equal(pi.actionKind, k);
        assert.equal(pi.readOnly, true);
        assert.equal(pi.executable, false);
        assert.equal(pi.businessWrites, 0);
        assert.equal(pi.routeDraftIncluded, false);
        assert.equal(JSON.stringify(pi).includes(EXTRA_REAL), false, 'route draft secret must not be carried into intent');
        if (k === 'plugin_update') {
            assert.ok(pi.warnings.some(w => w.includes('3.10.0')), 'numeric semver must warn when plugin 3.6.10 < minPluginVersion 3.10.0');
        }
        for (const other of kinds) {
            if (other === k) continue;
            const blocked = center.previewIntent(other, {enabled: true, hour: 1, selected: ['chnroute'], targetVersion: '9.9.9', originalRequestId: 'U_X'});
            assert.equal(blocked.ok, false);
            assert.equal(blocked.code, 'TASK_MUTEX_BUSY');
        }
        const cRes = center.cancelIntent();
        assert.equal(cRes.businessWrites, 0);
        assert.equal(cRes.routeDraftKept, true);
    }

    // Semver counterexample: plugin 3.10.0 >= minPluginVersion 3.6.10 -> zero warnings!
    const semverOk = M.buildTaskIntent('plugin_update', {targetVersion: '4.0.0', minPluginVersion: '3.6.10'}, {pluginVersion: '3.10.0'});
    assert.equal(semverOk.ok, true);
    assert.equal(semverOk.warnings.length, 0, '3.10.0 >= 3.6.10 must NOT produce lexicographic false warning');

    // Fix dead validation branch in save_plan & manual_rules: bogus keys -> INVALID_RESOURCE_SELECTION!
    assert.equal(center.previewIntent('save_plan', {enabled: true, hour: 4, selected: ['shunt', 'bogus']}).code, 'INVALID_RESOURCE_SELECTION');
    assert.equal(center.previewIntent('save_plan', {enabled: true, hour: 4, selected: ['chnroute', 'unknown_rule']}).code, 'INVALID_RESOURCE_SELECTION');
    assert.equal(center.previewIntent('manual_rules', {selected: ['shunt', 'bogus']}).code, 'INVALID_RESOURCE_SELECTION');

    // Lite hidden fullOnlyFields preserved untouched in save_plan (no {before:'1', after:'0'} diff).
    const litePlanIntent = M.buildTaskIntent('save_plan', {enabled: true, hour: 22, selected: ['chnroute']}, {
        pkgType: 'lite',
        kv: {ss_basic_rule_update: '1', ss_basic_rule_update_time: '4', ss_basic_gfwlist_update: '1', ss_basic_chnroute_update: '0', ss_basic_chnlist_update: '0'},
        fullOnlyFields: ['ss_basic_gfwlist_update'],
    });
    assert.equal(litePlanIntent.ok, true);
    assert.equal(litePlanIntent.extra.nextScheduleValues.ss_basic_gfwlist_update, '1', 'hidden Lite field must remain 1');
    assert.ok(!litePlanIntent.changes.some(c => c.field === 'ss_basic_gfwlist_update'), 'hidden Lite field must not emit diff {before:1, after:0}');

    // Pre-execution NO_SPACE & STORAGE_READ_ERROR guards in both buildTaskIntent & previewRecoveryDraft.
    assert.equal(M.buildTaskIntent('plugin_update', {targetVersion: '4.0.0', spaceOk: false}, {}).code, 'NO_SPACE');
    assert.equal(M.buildTaskIntent('core_update', {targetVersion: '25.3.6', freeSpaceBytes: 1024, requiredSpaceBytes: 10485760}, {}).code, 'NO_SPACE');
    assert.equal(M.buildTaskIntent('save_plan', {enabled: true, hour: 4, storageReadable: false}, {}).code, 'STORAGE_READ_ERROR');
    assert.equal(M.previewRecoveryDraft(fx.recoveryPoints[1], {current: fx.currentConfig, spaceOk: false}).code, 'NO_SPACE');
    assert.equal(M.previewRecoveryDraft(fx.recoveryPoints[1], {current: fx.currentConfig, freeSpaceBytes: 512, requiredSpaceBytes: 4096}).code, 'NO_SPACE');
    assert.equal(M.previewRecoveryDraft(fx.recoveryPoints[1], {current: fx.currentConfig, storageReadable: false}).code, 'STORAGE_READ_ERROR');

    // Recovery points: #82 comparisonDraft handoff, expanded dual-stack, device scope, shunt_rules & Schema 2 dialer refs, canonical configDigest.
    const noneCenter = M.createMaintenanceCenter({recoveryPoints: []});
    assert.equal(noneCenter.getRecovery().available, false);
    assert.equal(noneCenter.previewRecoveryDraft().code, 'NO_RECOVERY_POINT');

    const p1 = center.previewRecoveryDraft('R-SNAP-VALID');
    assert.equal(p1.ok, true);
    assert.equal(p1.currentUnchanged, true);
    assert.ok(p1.conflicts.some(c => c.type === 'identity_changed'));
    assert.ok(p1.conflicts.some(c => c.type === 'missing_node'));
    assert.equal(p1.requiresIrreversibleConfirmation, true);
    assert.ok(p1.comparisonDraft && p1.comparisonDraft.kind === 'comparison_draft' && p1.comparisonDraft.createdFromRecovery === true, '#82 createRecoveryComparisonDraft must attach comparisonDraft');
    assert.equal(p1.comparisonDraft.writes, 0);
    assert.ok(!JSON.stringify(p1).includes('restricted-sample-value'));

    assert.equal(center.confirmRecoveryDraft({confirmed: false}).draftCreated, false);
    assert.equal(center.confirmRecoveryDraft({confirmed: true}).code, 'IRREVERSIBLE_CONFIRM_REQUIRED');
    const cYes = center.confirmRecoveryDraft({confirmed: true, confirmIrreversible: true});
    assert.equal(cYes.ok, true);
    assert.equal(cYes.draftCreated, true);
    assert.equal(cYes.handoff.scope, 'backup.restore');
    assert.equal(cYes.handoff.executed, false);
    assert.ok(cYes.comparisonDraft && cYes.comparisonDraft.kind === 'comparison_draft');
    assert.equal(JSON.stringify(fx.currentConfig), currentBefore);

    // Expanded recovery preview: canonical digest key-order invariance, real device ACL values, dual-stack keys, shunt_rules base64 + Schema 2 _dialer_proxy refs, sensitive redaction.
    const shuntRulesB64 = Buffer.from(JSON.stringify([
        {name: 'AI', target_node_id: '55', ipv6_node_id: '56', dialer_node_id: '57', ipv6_dialer_node_id: '58'},
    ])).toString('base64');
    const snapKvA = {
        fss_data_schema: '2',
        ss_basic_proxy_ipv6: '0',
        ss_basic_node_ipv4_only: '1',
        ss_basic_ipv6_outbound: '1',
        ss_basic_shunt_ipv6_default_node: '56',
        ss_acl_default_mode: '1',
        ss_acl_default_port: 'all',
        ss_acl_match: 'mac',
        ss_acl_ip_1: '192.0.2.20',
        ss_acl_node_1: '59',
        ss_basic_shunt_rules: shuntRulesB64,
        fss_node_2: JSON.stringify({name: 'N2', _identity: 'id-2', _dialer_proxy: '60', password: 'SnapSecretPassword99'}),
        ss_subprof_p1: s2SubBlob,
    };
    const snapKvB = {};
    Object.keys(snapKvA).reverse().forEach(k => { snapKvB[k] = snapKvA[k]; });
    const curExpanded = {
        savedRevision: 15, storageSchema: 2,
        kv: {
            fss_data_schema: '2',
            ss_basic_proxy_ipv6: '0',
            ss_basic_node_ipv4_only: '0',
            ss_basic_ipv6_outbound: '0',
            ss_acl_default_mode: '0',
            ss_acl_default_port: '80,443',
            ss_acl_match: 'ip',
            ss_acl_ip_1: '192.0.2.10',
            fss_node_2: JSON.stringify({name: 'N2', _identity: 'id-2', password: 'CurSecretPassword88'}),
        },
    };
    const prevA = M.previewRecoveryDraft({snapshotId: 'R-EXP', verified: true, savedRevision: 14, kv: snapKvA}, {current: curExpanded});
    const prevB = M.previewRecoveryDraft({snapshotId: 'R-EXP', verified: true, savedRevision: 14, kv: snapKvB}, {current: curExpanded});
    assert.equal(prevA.configDigest, prevB.configDigest, 'canonicalJson digest must be key-order invariant');
    assert.equal(prevA.comparison.dualStack.differs, true, 'dualStack must detect ss_basic_node_ipv4_only / ss_basic_ipv6_* changes');
    assert.ok(prevA.comparison.dualStack.changedKeys.includes('ss_basic_node_ipv4_only'));
    assert.ok(prevA.comparison.dualStack.changedKeys.includes('ss_basic_ipv6_outbound'));
    assert.equal(prevA.comparison.deviceScope.currentRules, 1);
    assert.equal(prevA.comparison.deviceScope.snapshotRules, 1);
    assert.equal(prevA.comparison.deviceScope.differs, true, 'deviceScope must compare real ACL values & defaults even when rule counts match');
    assert.ok(prevA.comparison.deviceScope.changedKeys.includes('ss_acl_default_mode'));
    assert.ok(prevA.comparison.deviceScope.changedKeys.includes('ss_acl_ip_1'));
    assert.ok(prevA.comparison.deviceScope.changedKeys.includes('ss_acl_match'));
    const extractedRefs = M.extractPointRefs({}, snapKvA, 2);
    for (const expectedRef of ['55', '56', '57', '58', '59', '60']) {
        assert.ok(extractedRefs.includes(expectedRef), 'extractPointRefs must find ref ' + expectedRef);
    }
    const fssNodeDiff = prevA.changes.find(c => c.field === 'fss_node_2');
    assert.ok(fssNodeDiff && fssNodeDiff.before === '[redacted]' && fssNodeDiff.after === '[redacted]', 'fss_node_2 diff must be redacted wholesale');
    const subProfDiff = prevA.changes.find(c => c.field === 'ss_subprof_p1');
    assert.ok(subProfDiff && subProfDiff.after === '[redacted]', 'ss_subprof_p1 diff must be redacted wholesale');
    assert.ok(!JSON.stringify(prevA).includes('SnapSecretPassword99') && !JSON.stringify(prevA).includes(s2SubBlob));

    // AC #4: Legacy 3.x / Schema 1 backup restore preview.
    const legacySnap = {
        snapshotId: 'R-LEGACY-3610', verified: true, savedRevision: 3, createdAtEpoch: T0 - 3600,
        storageSchema: 1,
        kv: {
            ss_basic_mode: '2', ss_basic_dns_plan: '1', ssconf_basic_node: '2',
            ssconf_basic_name_1: 'Node1', ssconf_basic_name_2: 'Node2',
            ss_acl_default_mode: '0', ss_acl_ip_1: '192.168.50.9',
        },
    };
    const legacyCur = {
        savedRevision: 12, storageSchema: 2,
        kv: {fss_data_schema: '2', ss_basic_mode: '7', fss_node_current: '2', fss_node_2: JSON.stringify({name: 'Node2', _identity: 'uid-2'})},
    };
    const legPrev = M.previewRecoveryDraft(legacySnap, {current: legacyCur});
    assert.equal(legPrev.ok, true);
    assert.equal(legPrev.comparison.currentSchema, 2);
    assert.equal(legPrev.comparison.snapshotSchema, 1);
    assert.equal(legPrev.comparison.schemaDiffers, true);
    assert.ok(legPrev.conflicts.some(c => c.type === 'identity_missing'), 'legacy 3.x backup without UID must report identity_missing');
    assert.equal(legPrev.autoRebind, false);
    assert.equal(legPrev.fallbackToFirstNode, false);
    assert.equal(legPrev.currentUnchanged, true);

    assert.equal(center.cancelAll().businessWrites, 0);
    assert.deepEqual(center.getStats(), {queries: 0, reconnects: 0, confirms: 0, applies: 0, retries: 0, businessWrites: 0});
    assert.equal(JSON.stringify(routeDraft), routeBefore);
}

async function queryCorrelationAndFailureChecks() {
    function receiptFor(rid, state, over) {
        return Object.assign({
            requestId: rid, state: state, savedRevision: 13, loadedRevision: state === 'loaded' ? 13 : 12,
            bootId: 'B1', wanEpoch: 4, runEpoch: 7,
            components: {dns: state === 'loaded' ? 'verified' : 'pending'},
            guardState: 'unchanged', rollback: 'not_required',
            nextAction: state === 'loaded' ? 'none' : 'apply', failure: null,
        }, over || {});
    }
    function envFor(rid, state, method, over) {
        return {v: 1, method: method || 'change.query', kind: 'response', data: receiptFor(rid, state, over)};
    }

    // Fail-Closed transport capabilities: unproven send without explicit capabilities MUST fail closed with TRANSPORT_UNAVAILABLE!
    let unprovenSendCalls = 0;
    const failClosedCenter = M.createMaintenanceCenter({
        transport: 'http',
        send: () => { unprovenSendCalls++; return JSON.stringify(envFor('U_UNPROVEN', 'loaded')); },
    });
    const fcRes = await failClosedCenter.queryTask('U_UNPROVEN');
    assert.equal(unprovenSendCalls, 0, 'unproven transport without explicit capabilities must NEVER invoke send');
    assert.equal(fcRes.kind, 'fault');
    assert.equal(fcRes.failure.code, 'TRANSPORT_UNAVAILABLE');
    assert.equal(fcRes.businessWrites, 0);

    // 1. Response with wrong data.requestId must return INVALID_RESPONSE and leave tasks/rawMeta/current receipt untouched.
    let nextReply = envFor('U_OTHER_1', 'loaded', 'change.query');
    const c1 = M.createMaintenanceCenter({
        txnAdapter: {query: () => nextReply},
        history: [{receipt: receiptFor('U_KEEP', 'saved_only'), object: '原任务对象', expectedActions: ['保存 DNS'], stepLog: [{stage: 'save', outcome: 'ok', message: '真实保存日志'}]}],
    });
    const beforeStep1 = JSON.stringify(c1.getTask('U_KEEP').stepLog);
    const mismatchRes = await c1.queryTask('U_KEEP');
    assert.equal(mismatchRes.ok, false);
    assert.equal(mismatchRes.code, 'INVALID_RESPONSE');
    assert.equal(mismatchRes.path, 'requestId');
    assert.equal(c1.getTask('U_KEEP').state, 'saved_only');
    assert.equal(JSON.stringify(c1.getTask('U_KEEP').stepLog), beforeStep1);
    assert.equal(c1.getTask('U_OTHER_1'), null, 'other rid must never be written to tasks');
    assert.equal(c1.listTasks().length, 1);

    nextReply = envFor('U_KEEP', 'loaded', 'change.query');
    const recovered1 = await c1.queryTask('U_KEEP');
    assert.equal(recovered1.state, 'loaded');
    assert.equal(recovered1.queryError, null);

    // 2. Existing loaded receipt survives transport exception, rejected Promise and query error envelopes; original logs untouched.
    let mode = 'throw';
    const loadedEnv = envFor('U_LOADED_Q', 'loaded');
    const adapter2 = {
        query: () => {
            if (mode === 'throw') throw new Error('WS sync drop ' + PW_REAL);
            if (mode === 'reject') return Promise.reject(new Error('WS async drop ' + SUB_REAL));
            if (mode === 'err') return {v: 1, method: 'change.query', kind: 'error', data: {code: 'RECEIPT_UNAVAILABLE', path: 'requestId', retry: 'query', writes: null, requestId: 'U_LOADED_Q', expected: null, observed: null}};
            return loadedEnv;
        },
    };
    const c2 = M.createMaintenanceCenter({
        txnAdapter: adapter2,
        secrets: [PW_REAL, SUB_REAL],
        history: [{receipt: loadedEnv.data, object: '可信已加载任务', stepLog: [{stage: 'loaded', outcome: 'ok', message: '原始回执阶段日志'}], log: '原始可信日志'}],
    });
    for (const m of ['throw', 'reject', 'err']) {
        mode = m;
        const r = await c2.queryTask('U_LOADED_Q');
        assert.equal(r.state, 'loaded', m + ' must preserve loaded state');
        assert.equal(r.loadedRevision, 13);
        assert.equal(r.queryError.code, m === 'err' ? 'RECEIPT_UNAVAILABLE' : 'TRANSPORT_UNAVAILABLE');
        const json2 = JSON.stringify(c2.getViewModel('main'));
        assert.ok(!json2.includes(PW_REAL) && !json2.includes(SUB_REAL), 'transport exception message leaked secret');
    }
    mode = 'ok';
    assert.equal((await c2.queryTask('U_LOADED_Q')).queryError, null);

    // 3. S109-20 failover shunt.apply / health.handoff cut receipts via real Fss4Txn.createTxnAdapter.
    const s109Receipts = {
        U_S109_20_PROTECTED: receiptFor('U_S109_20_PROTECTED', 'protected', {
            savedRevision: 13, loadedRevision: null, components: {shunt: 'unknown', outbounds: 'unknown'},
            guardState: 'active', rollback: 'failed', nextAction: 'reconcile', failure: {code: 'SHUNT_CUT_UNVERIFIED', path: 'shunt.apply'},
        }),
        U_S109_20_OLD: receiptFor('U_S109_20_OLD', 'old_running', {
            savedRevision: 13, loadedRevision: 12, components: {shunt: 'restored', outbounds: 'restored'},
            guardState: 'restored', rollback: 'restored', nextAction: 'apply', failure: {code: 'SHUNT_CUT_ROLLED_BACK', path: 'shunt.apply'},
        }),
        U_S109_20_LOADED: receiptFor('U_S109_20_LOADED', 'loaded', {
            savedRevision: 13, loadedRevision: 13, components: {shunt: 'verified', outbounds: 'verified'},
            guardState: 'unchanged', rollback: 'not_required', nextAction: 'none', failure: null,
        }),
    };
    const s109Methods = [];
    const s109Adapter = browserSandbox.Fss4Txn.createTxnAdapter({
        transport: 'http', capabilities: goodCaps,
        send: (rawJson, meta) => {
            s109Methods.push(meta.method);
            const req = JSON.parse(rawJson);
            return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: s109Receipts[req.data.requestId]});
        },
    });
    const s109Center = M.createMaintenanceCenter({
        txnAdapter: s109Adapter,
        history: [
            {requestId: 'U_S109_20_PROTECTED', object: 'health.handoff -> shunt.apply 故障切换切点', initiatedBy: '故障切换交接'},
            {requestId: 'U_S109_20_OLD', object: 'health.handoff -> shunt.apply 切点回退', initiatedBy: '故障切换交接'},
            {requestId: 'U_S109_20_LOADED', object: 'health.handoff -> shunt.apply 切点已加载', initiatedBy: '故障切换交接'},
        ],
    });
    const s109List = await s109Center.reconnect(['U_S109_20_PROTECTED', 'U_S109_20_OLD', 'U_S109_20_LOADED']);
    assert.ok(s109Methods.every(m => m === 'change.query'), 'S109-20 reconnect must only invoke change.query');
    assert.equal(s109Center.getTask('U_S109_20_PROTECTED').state, 'protected');
    assert.equal(s109Center.getTask('U_S109_20_PROTECTED').reconcileEntry.visible, true);
    assert.equal(s109Center.getTask('U_S109_20_OLD').state, 'old_running');
    assert.equal(s109Center.getTask('U_S109_20_OLD').compensation.action, 'restored');
    assert.equal(s109Center.getTask('U_S109_20_LOADED').isLoaded, true);
    assert.equal(s109List.length, 3);
    assert.equal(s109Center.getStats().confirms, 0);
}

async function shellBridgeChecks() {
    const scenarios = [
        {caseId: 'S107-01', name: 's01_dedup', op: 'apply', fault: '', shell: 'sh', rid: 'U_S107_01', state: 'loaded', saved: 13, loaded: 13, runs: 1, dupConfirm: true},
        {caseId: 'S107-13', name: 's13_prepared', op: 'apply', fault: 'prepared', shell: 'dash', rid: 'U_S107_13', state: 'failed', saved: 12, loaded: 12, runs: 0},
        {caseId: 'S107-14', name: 's14_saved', op: 'apply', fault: 'saved', shell: 'default', rid: 'U_S107_14', state: 'old_running', saved: 13, loaded: 12, runs: 1},
        {caseId: 'S107-15', name: 's15_loading', op: 'apply', fault: 'loading', shell: useBusybox ? 'busybox' : 'dash', rid: 'U_S107_15', state: 'protected', saved: 13, loaded: null, runs: 1},
        {caseId: 'S107-16', name: 's16_reply', op: 'apply', fault: 'reply', shell: 'default', rid: 'U_S107_16', state: 'loaded', saved: 13, loaded: 13, runs: 1, replyLost: true},
    ];
    if (!useBusybox && !fs.existsSync(busyboxBin)) scenarios[3].shell = 'dash';

    for (const s of scenarios) {
        const br = setupBridge(s.name);
        const pv = runShell(br, 'change.preview', dnsPreview(s.op), {}, s.shell);
        assert.equal(pv.out.kind, 'response', JSON.stringify(pv.out));
        const plan = pv.out.data;
        if (s.dupConfirm) {
            const c1 = runShell(br, 'change.confirm', confirmReq(plan, s.rid), s.fault ? {FSS4_FAULT: s.fault} : {}, 'sh');
            const c2 = runShell(br, 'change.confirm', confirmReq(plan, s.rid), s.fault ? {FSS4_FAULT: s.fault} : {}, 'dash');
            assert.deepEqual(c1.out, c2.out, 'cross-channel confirm replay must be identical');
        } else {
            const c = runShell(br, 'change.confirm', confirmReq(plan, s.rid), s.fault ? {FSS4_FAULT: s.fault} : {}, s.shell);
            if (s.replyLost) {
                assert.equal(c.rc, 75);
                assert.equal(c.raw, '');
            } else {
                assert.equal(c.out.kind, 'response', JSON.stringify(c.out));
                assert.equal(c.out.data.state, s.state);
            }
        }

        const execFile = path.join(br.txnDir, 'executor.json');
        const runsBefore = fs.existsSync(execFile) ? JSON.parse(fs.readFileSync(execFile, 'utf8')).runs : 0;
        assert.equal(runsBefore, s.runs, s.caseId + ' initial runs');
        const storeBefore = fs.readFileSync(br.storePath);
        const treeBefore = treeBytes(br.txnDir);

        const wireMethods = [];
        const wireEnvelopes = [];
        const adapter = browserSandbox.Fss4Txn.createTxnAdapter({
            transport: s.shell === 'sh' ? 'http' : 'ws',
            capabilities: goodCaps,
            send: (rawJson, meta) => {
                wireMethods.push(meta.method);
                wireEnvelopes.push(JSON.parse(rawJson));
                assert.equal(meta.prewrite, false);
                return runShell(br, meta.method, JSON.parse(rawJson), {}, s.shell).raw;
            },
        });
        const center = M.createMaintenanceCenter({
            txnAdapter: adapter,
            secrets: [PW_REAL, SUB_REAL],
            routeDraft: {shunt: [8, 2, 41]},
            history: [{
                requestId: s.rid, object: '维护事务对象 ' + s.caseId, initiatedBy: 'WS 断开后重连',
                baseline: 'R12 / baseRevision 12', expectedActions: ['写入保存值', '加载并回读'], durationMs: 2300,
                fileVersion: 'fv-' + s.caseId, registeredVersion: 'rv-' + s.caseId, runningVersion: 'run-' + s.caseId,
                stepLog: [{stage: 'received', outcome: 'ok', detail: PW_REAL}],
            }],
        });
        const tq = await center.queryTask(s.rid);
        assert.equal(tq.state, s.state, `${s.caseId} query state`);
        assert.equal(tq.savedRevision, s.saved);
        assert.equal(tq.loadedRevision, s.loaded);
        assert.equal(tq.loadedVerified, s.state === 'loaded');
        assert.equal(tq.isSuccess, s.state === 'loaded');
        assert.equal(tq.object, '维护事务对象 ' + s.caseId);
        assert.equal(tq.durationText, '2.3 秒');
        assert.equal(tq.fileVersion, 'fv-' + s.caseId);
        if (s.state === 'protected' || s.state === 'unknown') {
            assert.equal(tq.reconcileEntry.visible, true);
            assert.equal(tq.loadedRevision, null);
            assert.equal(tq.autoRetry, false);
        }
        if (s.state === 'failed') assert.equal(tq.failure.code, 'PREPARED_ABORT');

        const beforeReconnectWire = wireMethods.length;
        const listAfterReconnect = await center.reconnect();
        assert.ok(listAfterReconnect.some(t => t.requestId === s.rid && t.state === s.state));
        assert.ok(wireMethods.slice(beforeReconnectWire).every(m => m === 'change.query'));
        assert.ok(wireMethods.every(m => m === 'change.query'));
        assert.ok(wireEnvelopes.every(e => e.method === 'change.query' && e.data.requestId === s.rid));

        const runsAfter = fs.existsSync(execFile) ? JSON.parse(fs.readFileSync(execFile, 'utf8')).runs : 0;
        assert.equal(runsAfter, s.runs, `${s.caseId} execution runs increased after queries`);
        assert.deepEqual(fs.readFileSync(br.storePath), storeBefore);
        assert.deepEqual(treeBytes(br.txnDir), treeBefore);
        assert.equal(center.getStats().confirms, 0);
        assert.equal(center.getStats().businessWrites, 0);
        assert.equal(center.isRouteDraftIntact(), true);
        const fullJson = JSON.stringify(center.getViewModel('main')) + JSON.stringify(center.getViewModel('update'));
        assert.ok(!fullJson.includes(PW_REAL) && !fullJson.includes(SUB_REAL), 'store secret leaked into view model');
        assert.equal(fs.readFileSync(br.spyLog, 'utf8'), '');
    }

    // AC #10: Post-reboot (bootId / runEpoch change) original-ID query -> unknown + reconcile, zero replay.
    const brReboot = setupBridge('ac10_reboot');
    const pvR = runShell(brReboot, 'change.preview', dnsPreview('apply'), {}, 'sh');
    const planR = pvR.out.data;
    const cR = runShell(brReboot, 'change.confirm', confirmReq(planR, 'U_AC10_REBOOT'), {}, 'sh');
    assert.equal(cR.out.data.state, 'loaded');
    const execBeforeReboot = JSON.parse(fs.readFileSync(path.join(brReboot.txnDir, 'executor.json'), 'utf8')).runs;
    // Simulate router reboot: new bootId + runEpoch on persisted store.
    const storeRebooted = JSON.parse(fs.readFileSync(brReboot.storePath, 'utf8'));
    storeRebooted.epoch.bootId = 'B2-REBOOTED';
    storeRebooted.epoch.runEpoch = 99;
    fs.writeFileSync(brReboot.storePath, JSON.stringify(storeRebooted), {mode: 0o600});
    const storeRebootBytes = fs.readFileSync(brReboot.storePath);
    const rebootMethods = [];
    const rebootCenter = M.createMaintenanceCenter({
        transport: 'http', capabilities: goodCaps,
        send: (rawJson, meta) => {
            rebootMethods.push(meta.method);
            return runShell(brReboot, meta.method, JSON.parse(rawJson), {}, 'sh').raw;
        },
        history: [{requestId: 'U_AC10_REBOOT', object: '重启前 DNS 应用任务', initiatedBy: '重启后原号查单'}],
    });
    const rebootTask = await rebootCenter.queryTask('U_AC10_REBOOT');
    assert.equal(rebootTask.state, 'unknown', 'bootId/runEpoch mismatch after reboot must yield unknown');
    assert.equal(rebootTask.loadedRevision, null);
    assert.equal(rebootTask.reconcileEntry.visible, true);
    assert.equal(rebootTask.nextAction, 'reconcile');
    assert.deepEqual(rebootMethods, ['change.query']);
    assert.equal(JSON.parse(fs.readFileSync(path.join(brReboot.txnDir, 'executor.json'), 'utf8')).runs, execBeforeReboot, 'reboot query must not replay execution');
    assert.deepEqual(fs.readFileSync(brReboot.storePath), storeRebootBytes, 'reboot query must not mutate store');

    // Concurrent query deduplication (REAL wireCount === 1 assertion, no void tautology!).
    const br = setupBridge('concurrent_query');
    const pv = runShell(br, 'change.preview', dnsPreview('save'), {}, 'sh');
    const plan = pv.out.data;
    runShell(br, 'change.confirm', confirmReq(plan, 'U_CONC_Q'), {}, 'sh');
    let wireCount = 0, failOnce = true;
    const center = M.createMaintenanceCenter({
        transport: 'http', capabilities: {authenticated: true, sameOrigin: true, queryableResponse: true},
        secrets: [PW_REAL],
        send: (rawJson, meta) => {
            wireCount++;
            assert.equal(meta.method, 'change.query');
            if (failOnce) { failOnce = false; throw new Error('simulated WS drop ' + PW_REAL); }
            return new Promise(resolve => setTimeout(() => resolve(runShell(br, meta.method, JSON.parse(rawJson), {}, 'sh').raw), 10));
        },
    });
    const results = await Promise.all([center.queryTask('U_CONC_Q'), center.queryTask('U_CONC_Q'), center.reconnect(['U_CONC_Q'])]);
    assert.equal(wireCount, 1, 'concurrent queryTask + reconnect for same requestId must dedup into 1 wire call');
    assert.equal(results[0].state, 'error');
    assert.equal(results[1].state, 'error');
    assert.equal(center.getStats().confirms, 0);

    // Subsequent concurrent success queries also dedup into 1 additional wire call (total 2).
    const [ok1, ok2, ok3] = await Promise.all([center.queryTask('U_CONC_Q'), center.queryTask('U_CONC_Q'), center.queryTask('U_CONC_Q')]);
    assert.equal(wireCount, 2, 'concurrent recovery queries must dedup into 1 wire call');
    assert.equal(ok1.state, 'saved_only');
    assert.equal(ok2.state, 'saved_only');
    assert.equal(ok3.state, 'saved_only');
    assert.ok(!JSON.stringify(center.getViewModel('main')).includes(PW_REAL));
}

(async function main() {
    unitModelChecks();
    await queryCorrelationAndFailureChecks();
    await shellBridgeChecks();
    assert.equal(legacyCalls, 0, 'legacy update/save/push/dummy functions were called');
    console.log('tests/fss4_maintenance.js: all checks passed (busybox=' + useBusybox + ', applets=' + useApplets + ')');
})().catch(err => {
    console.error(err);
    process.exitCode = 1;
}).finally(() => {
    fs.rmSync(tmpRoot, {recursive: true, force: true});
});

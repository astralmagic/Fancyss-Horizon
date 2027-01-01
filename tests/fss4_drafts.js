// Node tests for fancyss/res/fss4-drafts.js bridged to real ss_fss4_txn.sh on mock storage (Issue #82 PR1).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');
const crypto = require('node:crypto');

const ROOT = path.resolve(__dirname, '..');
const DRAFTS_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');
const CHANGE_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_change.sh');

global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
const Change = require(path.join(ROOT, 'fancyss', 'res', 'fss4-change.js'));
const Txn = require(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'));
const D = require(DRAFTS_JS);
delete global.push_data;
delete global.dummy_script;

// Browser-style load (UMD via root.Fss4Change / root.Fss4Txn, no CommonJS).
const browserBox = {Fss4Change: Change, Fss4Txn: Txn};
vm.runInNewContext(fs.readFileSync(DRAFTS_JS, 'utf8'), browserBox, {filename: DRAFTS_JS});
assert.ok(browserBox.Fss4Drafts && typeof browserBox.Fss4Drafts.createDraftSession === 'function');
assert.deepEqual(Array.from(browserBox.Fss4Drafts.OPEN_WRITE_SCOPES), ['dns.plan']);
assert.ok(!browserBox.Fss4Drafts.OPEN_WRITE_SCOPES.includes('roles.plan'));

const EPOCH12 = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
const GOOD_CAPS = {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};
const T0 = 1790000000;
const SECRET_PW = 'PwSecret-Drafts-82-9911';
const SECRET_URL = 'https://sub.drafts.invalid/feed?token=tok_secret_82draft';

const JQ = process.env.FSS4_JQ_BIN || '';
const BB = process.env.FSS_TEST_BUSYBOX || '';
const USE_BB_SHELL = process.env.FSS4_DRAFTS_JS_BUSYBOX === '1' && Boolean(BB);
const USE_APPLETS = process.env.FSS4_BUSYBOX_APPLETS === '1' && Boolean(BB);

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-drafts-js-'));
process.on('exit', () => { try { fs.rmSync(tmpRoot, {recursive: true, force: true}); } catch (e) {} });

const appletDir = path.join(tmpRoot, 'applets');
if (USE_APPLETS) {
    fs.mkdirSync(appletDir);
    const listed = spawnSync(BB, ['--list'], {encoding: 'utf8'}).stdout.split(/\s+/);
    for (const n of ['sha256sum', 'awk', 'mktemp', 'cat', 'chmod', 'rm', 'mkdir', 'cp', 'mv', 'ln', 'rmdir', 'stat', 'sync', 'flock', 'sleep', 'head', 'tr', 'sed', 'sort', 'wc']) {
        if (listed.includes(n)) fs.symlinkSync(BB, path.join(appletDir, n));
    }
}

function which(cmd) {
    const p = spawnSync('sh', ['-c', 'command -v "$1"', 'sh', cmd], {encoding: 'utf8'});
    assert.equal(p.status, 0, `missing ${cmd}`);
    return p.stdout.trim();
}
const SHA = process.env.FSS4_SHA256SUM_BIN || (USE_APPLETS && fs.existsSync(path.join(appletDir, 'sha256sum')) ? path.join(appletDir, 'sha256sum') : which('sha256sum'));
const JQ_PATH = JQ || which('jq');

function b64(obj) { return Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj), 'utf8').toString('base64'); }
function posix(p) { return String(p).replace(/\\/g, '/'); }

function makeRichKv(schema, mode = '7') {
    const nodes = [
        {id: '2', ident: 'u2', type: '0', mode: '3'},
        {id: '8', ident: 'u8', type: '4', mode: '5'},
        {id: '41', ident: 'u41', type: '8'},
    ];
    const rules = [
        {id: 'video', enabled: 1, target_node_id: '2', target_node_identity: 'u2', dialer_node_id: 'NONE', ipv6_mode: 'node', ipv6_node_id: '41', ipv6_node_identity: 'u41'},
        {id: 'web', enabled: 1, target_node_id: '41', target_node_identity: 'u41', ipv6_mode: 'inherit'},
    ];
    const kv = {
        fss_data_schema: String(schema),
        ss_basic_mode: mode, ss_basic_shunt_ingress_mode: '2',
        ss_basic_shunt_rules: b64(rules),
        ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'u2',
        ss_basic_shunt_default_dialer_node: 'NONE', ss_basic_shunt_default_dialer_node_identity: '',
        ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_node: '41', ss_basic_proxy_ipv6_node_identity: 'u41',
        ss_basic_dns_plan: '1', fss4_saved_revision: '12',
        ss_basic_password: SECRET_PW, ss_basic_subscribe_url: SECRET_URL,
    };
    if (schema === 2) {
        kv.fss_node_order = '2,8,41';
        kv.fss_node_current = '2'; kv.fss_node_current_identity = 'u2';
        kv.fss_node_failover_backup = '8'; kv.fss_node_failover_identity = 'u8';
        for (const n of nodes) kv[`fss_node_${n.id}`] = b64({_id: n.id, _identity: n.ident, _profile_id: 'A', type: n.type, mode: n.mode, password: b64(SECRET_PW)});
    } else {
        kv.ssconf_basic_node = '2'; kv.ss_failover_s4_3 = '8';
        kv.fss_node_current_identity = 'u2'; kv.fss_node_failover_identity = 'u8';
        for (const n of nodes) {
            kv[`ssconf_basic_mode_${n.id}`] = n.mode || '';
            kv[`ssconf_basic_type_${n.id}`] = n.type;
            kv[`ssconf_basic__identity_${n.id}`] = n.ident;
        }
    }
    return kv;
}

function makeBridge(name, schema = 2, mode = '7') {
    const dir = path.join(tmpRoot, name);
    fs.mkdirSync(dir, {recursive: true, mode: 0o700});
    const storePath = path.join(dir, 'store.json');
    const txnDir = path.join(dir, 'txn');
    const lockDir = path.join(dir, 'lock');
    fs.mkdirSync(lockDir, {recursive: true, mode: 0o700});
    const initialKv = makeRichKv(schema, mode);
    const doc = {schema, snapshotId: 'R12', savedRevision: 12, loadedRevision: 12, epoch: Object.assign({}, EPOCH12), kv: initialKv, loadedKv: {ss_basic_dns_plan: '1'}};
    fs.writeFileSync(storePath, JSON.stringify(doc), {mode: 0o600});

    const spiesLog = path.join(dir, 'spies.log');
    fs.writeFileSync(spiesLog, '');
    const binDir = path.join(dir, 'bin');
    fs.mkdirSync(binDir);
    for (const s of ['dbus', 'service', 'rc_service', 'systemctl', 'crontab', 'cru', 'dummy_script.sh', 'node-tool', 'logger', 'ssconfig.sh']) {
        const p = path.join(binDir, s);
        fs.writeFileSync(p, `#!/bin/sh\nprintf '%s %s\\n' "${s}" "$*" >> "${posix(spiesLog)}"\nexit 9\n`, {mode: 0o755});
    }

    const state = {
        dir, storePath, txnDir, lockDir, initialKv, spiesLog,
        fault: '', nowEpoch: T0, uploadDir: null, transportWires: {http: [], ws: []}, operators: {}, hook: null,
    };
    state.readStore = () => JSON.parse(fs.readFileSync(storePath, 'utf8'));
    state.readRuntime = () => {
        const f = path.join(txnDir, 'dns-runtime.json');
        return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : null;
    };
    state.executor = () => {
        const f = path.join(txnDir, 'executor.json');
        return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : {runs: 0, businessWrites: 0};
    };
    state.spool = (faultVal) => { state.fault = faultVal || ''; };
    state.send = (raw, meta) => {
        if (state.hook) {
            const h = state.hook;
            if (h.enabled) {
                const r = h(raw, meta);
                if (r !== undefined) return r;
            }
        }
        state.transportWires[meta.transport || 'http'].push(raw);
        const env = {
            PATH: [binDir].concat(USE_APPLETS ? [appletDir] : []).concat([process.env.PATH || '/usr/bin:/bin']).join(':'),
            TMPDIR: dir, LC_ALL: 'C',
            FSS4_MOCK_STORE_FILE: storePath, FSS4_TXN_DIR: txnDir,
            FSS4_LOCK_FILE: path.join(lockDir, 'fss4.writer'),
            FSS4_OPERATOR_ID: meta.operatorId || 'browser-A',
            FSS4_PREVIEW_NOW_EPOCH: String(meta.nowEpoch !== undefined ? meta.nowEpoch : state.nowEpoch), FSS4_TEST_MODE: '1',
            FSS4_JQ_BIN: JQ_PATH, FSS4_SHA256SUM_BIN: SHA,
            FSS4_CHANGE_SH: CHANGE_SH,
        };
        if (state.uploadDir) env.FSS4_UPLOAD_DIR = state.uploadDir;
        if (state.fault) env.FSS4_FAULT = state.fault;
        if (meta.faultOverride !== undefined) {
            if (meta.faultOverride) env.FSS4_FAULT = meta.faultOverride;
            else delete env.FSS4_FAULT;
        }
        const pre = USE_BB_SHELL ? [BB, 'ash'] : ['sh'];
        const p = spawnSync(pre[0], pre.slice(1).concat([TXN_SH, meta.method]), {
            input: raw, encoding: 'utf8', env, timeout: 60000, maxBuffer: 8 * 1024 * 1024,
        });
        if (meta.allowExit75 && p.status === 75) return '';
        assert.equal(p.status, 0, `txn ${meta.method} rc=${p.status} stderr=${p.stderr} stdout=${p.stdout}`);
        assert.equal(p.stderr, '', `stderr from ${meta.method}: ${p.stderr}`);
        return p.stdout;
    };
    return state;
}

function sessionFor(b, extra) {
    const opts = Object.assign({
        schema: b.storePath ? JSON.parse(fs.readFileSync(b.storePath, 'utf8')).schema : 2,
        kv: b.readStore().kv, loadedKv: b.readStore().loadedKv, epoch: b.readStore().epoch,
        baseRevision: b.readStore().savedRevision,
        transport: 'http', capabilities: GOOD_CAPS,
        send: (raw, meta) => b.send(raw, meta),
        readLiveKv: () => b.readStore().kv,
        readRuntimeEvidence: () => b.readRuntime(),
        readTaskRecord: (rid) => {
            const rh = crypto.createHash('sha256').update(rid).digest('hex');
            const f = path.join(b.txnDir, 'tasks', rh + '.json');
            return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : null;
        },
    }, extra || {});
    return D.createDraftSession(opts);
}

function makeFakeAcceptedTransport() {
    const sent = [];
    const r = (state) => ({
        requestId: 'U_ACC', state, savedRevision: 12, loadedRevision: 12, bootId: 'B1', wanEpoch: 4, runEpoch: 7,
        components: {dns: state === 'loaded' ? 'verified' : 'pending'}, guardState: 'unchanged', rollback: 'not_required',
        nextAction: state === 'loaded' ? 'none' : 'query', failure: null,
    });
    return {
        sent,
        send: (raw, meta) => {
            sent.push({raw, meta});
            const m = JSON.parse(raw);
            if (m.method === 'change.preview') {
                const pd = Object.assign({}, m.data, {
                    planId: 'P' + 'a'.repeat(64), inputDigest: 'a'.repeat(64), effects: ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                    untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'], snapshotId: 'R12', expiresAt: null, ttlSec: 300,
                });
                delete pd.inputHandle;
                delete pd.grantId;
                return JSON.stringify({v: 1, method: 'change.preview', kind: 'response', data: pd});
            }
            return JSON.stringify({v: 1, method: m.method, kind: 'response', data: r('accepted')});
        },
    };
}

function assertOnlyDnsDiff(beforeKv, afterKv) {
    const keys = Array.from(new Set(Object.keys(beforeKv).concat(Object.keys(afterKv))));
    const diff = keys.filter(k => beforeKv[k] !== afterKv[k]).sort();
    assert.deepEqual(diff, ['ss_basic_dns_plan'], `unexpected business kv diff: ${JSON.stringify(diff)}`);
}

function assertNoSecretsInBridge(b) {
    assert.equal(fs.readFileSync(b.spiesLog, 'utf8'), '', 'forbidden dbus/service/dummy_script invoked');
    for (const w of Object.values(b.transportWires)) {
        for (const raw of w) {
            assert.ok(!raw.includes(SECRET_PW), 'password leaked into txn wire');
            assert.ok(!raw.includes(SECRET_URL), 'subscription URL leaked into txn wire');
        }
    }
    function walk(d) {
        for (const e of fs.readdirSync(d, {withFileTypes: true})) {
            const p = path.join(d, e.name);
            if (e.isDirectory()) walk(p);
            else {
                const t = fs.readFileSync(p, 'utf8');
                assert.ok(!t.includes(SECRET_PW), `password leaked into ${p}`);
                assert.ok(!t.includes(SECRET_URL), `subscription URL leaked into ${p}`);
            }
        }
    }
    walk(b.txnDir);
}

async function runAll() {
    // A. Pure model: bottom bar, redaction, editor snapshot, selection whitelist, grouping, independent tasks, role gate.
    {
        const m = D.createDraftSession({schema: 2, kv: makeRichKv(2), epoch: Object.assign({}, EPOCH12), capabilities: GOOD_CAPS, send: () => { throw new Error('send must not be called'); }});
        let bar = m.getBottomBarModel();
        assert.equal(bar.count, 0);
        assert.equal(bar.readOnly, true);
        assert.equal(bar.buttons.viewPlan.enabled, true);
        assert.equal(bar.buttons.previewApply.enabled, false);

        m.setFieldDraft('ss_basic_password', 'NEW-' + SECRET_PW);
        m.setFieldDraft('ss_basic_subscribe_url', 'https://other.invalid/new?token=newtok');
        const dm = m.getDiffModel();
        assert.equal(dm.count, 2);
        assert.ok(dm.items.every(r => r.sensitive && r.modifiedText === '已修改' && r.currentValue === null && r.modifiedValue === null));
        const serialized = JSON.stringify(dm) + JSON.stringify(m.getConfirmViewModel('save'));
        assert.ok(!serialized.includes(SECRET_PW) && !serialized.includes('NEW-') && !serialized.includes('sub.drafts.invalid') && !serialized.includes('other.invalid'));
        m.discardAll({confirmed: true});
        assert.equal(m.getDraftCount(), 0);
        assert.equal(m.getBottomBarModel().readOnly, true);

        // Local editor A=2 -> B=8 -> cancel restores 2 and leaves zero draft; tab switch keeps input.
        const sysF = 'fss_node_current';
        m.beginEditor({id: 'sys-edit', field: sysF, entryValue: '2', page: '#rules'});
        m.selectEditor('8');
        assert.equal(m.getEditor().value, '8');
        m.switchPage('#profiles');
        assert.equal(m.getEditor().value, '8', 'editor selection lost on page switch');
        m.switchPage('#rules');
        const cancel = m.cancelEditor();
        assert.equal(cancel.restored, '2');
        assert.equal(m.getDraftCount(), 0);
        assert.equal(m.beforeUnloadPrompt(), null);

        m.beginEditor({id: 'sys-edit2', field: sysF, entryValue: '2'});
        m.selectEditor('8');
        m.commitEditor();
        assert.equal(m.getDraftCount(), 1);
        m.setFieldDraft('ss_basic_dns_plan', '2');
        m.setFieldDraft('ss_basic_proxy_ipv6_node', '8');
        m.setSelected('ss_basic_dns_plan', false);
        assert.deepEqual(m.buildWriteSet().changes, [], 'unselected DNS draft must not enter write set');
        m.setSelected('ss_basic_dns_plan', true);
        const ws = m.buildWriteSet();
        assert.deepEqual(ws.changes, [{field: 'ss_basic_dns_plan', before: '1', after: '2'}]);
        assert.deepEqual(ws.scope, ['dns.plan']);
        assert.ok(ws.skipped.some(s => s.scope === 'ipv6.plan'));
        m.revert('ipv6.plan'); // by scope won't match; revert by field below
        m.revert('ss_basic_proxy_ipv6_node');
        m.revert(sysF);
        assert.equal(m.getDraftCount(), 1, 'reverting other items must keep DNS draft');
        assert.ok(m.hasUnsaved() && typeof m.beforeUnloadPrompt() === 'string');
        m.revert('ss_basic_dns_plan');
        assert.equal(m.getDraftCount(), 0);

        // Single user intent grouping (Netflix IPv4 replace) vs changed-back count zero.
        m.setIntent({id: 'rule:netflix:ipv4', field: 'ss_basic_shunt_rules', before: 'rawA', after: 'rawB', object: 'Netflix 分流', page: '#rules', role: 'service', family: '4', affected: ['rule.netflix.target', 'follow.system'], unchanged: ['ipv6.rule', 'front', 'system', 'fallback'], derived: ['dns.rule_sync']});
        assert.equal(m.getDraftCount(), 1);
        assert.deepEqual(m.getDiffModel().items[0].unchanged, ['ipv6.rule', 'front', 'system', 'fallback']);
        m.setIntent({id: 'rule:netflix:ipv4', field: 'ss_basic_shunt_rules', before: 'rawA', after: 'rawA'});
        assert.equal(m.getDraftCount(), 0, 'change back to original must zero the count');

        // node.ipv4Only full restart vs dns reload preview, unselected not in write set.
        m.setFieldDraft('ss_basic_node_ipv4_only', '1');
        m.setFieldDraft('ss_basic_dns_plan', '2');
        const rows = m.getDiffModel().items;
        assert.equal(rows.find(r => r.field === 'ss_basic_node_ipv4_only').actionApply, 'full_restart');
        assert.equal(rows.find(r => r.field === 'ss_basic_dns_plan').actionApply, 'reload_dns');

        // Independent tasks never carry unrelated drafts.
        for (const k of ['speedtest', 'log', 'download', 'update', 'restart', 'subscription_sync']) {
            const t = m.buildIndependentTask({kind: k, params: {scopeTag: 'only-own'}, dependsOn: ['ss_basic_node_ipv4_only']});
            assert.equal(t.draftIncluded, false);
            assert.equal(t.carriedDraftCount, 0);
            assert.deepEqual(t.paramsKeys, ['scopeTag']);
            const json = JSON.stringify(t);
            assert.ok(!json.includes('"after":"1"') || !json.includes('ss_basic_dns_plan'));
            assert.ok(!json.includes(SECRET_PW));
        }
        const tDep = m.buildIndependentTask({kind: 'restart', dependsOn: ['ss_basic_node_ipv4_only']});
        assert.equal(tDep.requiresSeparateConfirm, true);
        assert.equal(tDep.dependencies[0].source, 'saved');
        assert.equal(tDep.dependencies[0].value, '', 'independent task must read saved value, not unsaved draft');
        assert.equal(tDep.dependencies[0].draftValueUsed, false);

        // Role confirmation gate: closed roles.plan never passes even with scope list, recovery or fake loaded receipt.
        const fakeLoaded = {requestId: 'UR1', state: 'loaded', savedRevision: 13, loadedRevision: 13, bootId: 'B1', wanEpoch: 4, runEpoch: 8, components: {dns: 'verified'}, guardState: 'unchanged', rollback: 'not_required', nextAction: 'none', failure: null};
        const gate = D.gateRoleConfirmation({scope: 'roles.plan', openScopes: ['roles.plan', 'dns.plan'], confirmed: true, hasRecovery: true, recoveryVerified: true, receipt: fakeLoaded, expectedRequestId: 'UR1'});
        assert.equal(gate.ok, false);
        assert.equal(gate.code, 'SCOPE_DENIED');
        assert.equal(gate.persisted, false);
        assert.ok(gate.message.includes('#82'));

        // Pure apply planning after saved-not-loaded produces changes: [] (checked via baseline mock refresh).
        const pure = D.createDraftSession({schema: 1, kv: Object.assign({}, makeRichKv(1), {ss_basic_dns_plan: '2'}), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12, {savedRevision: 13}), savedRevision: 13, loadedRevision: 12, baseRevision: 13});
        const pd = pure.buildPreviewData('apply');
        assert.deepEqual(pd.changes, []);
        assert.deepEqual(pd.scope, ['dns.plan']);
    }

    // B. R12 both storages: cancel B -> save-only DNS 1->2 (saved_only 13/12, only dns key changed, runtime still 1) -> pure apply -> loaded 13/13 with UDP/TCP/query evidence.
    for (const schema of [1, 2]) {
        const b = makeBridge(`r12_${schema}`, schema);
        const s = sessionFor(b);
        s.beginEditor({id: 'edB', field: schema === 2 ? 'fss_node_current' : 'ssconf_basic_node', entryValue: '2'});
        s.selectEditor('8');
        assert.equal(s.cancelEditor().restored, '2');

        s.setFieldDraft('ss_basic_proxy_ipv6_node', '8'); // non-open cross-page draft must stay out of write set and stay in drafts
        s.setFieldDraft('ss_basic_dns_plan', '2');
        const pv = await s.preview('save');
        assert.equal(pv.ok, true, JSON.stringify(pv));
        assert.equal(b.readRuntime(), null, 'preview must not create dns-runtime.json');
        assert.deepEqual(pv.plan.changes, [{field: 'ss_basic_dns_plan', before: '1', after: '2'}]);
        assert.deepEqual(pv.plan.effects, []);
        assert.equal(pv.confirmView.deferredRows.some(r => r.field === 'ss_basic_proxy_ipv6_node'), true);

        const res = await s.runTransaction('save');
        assert.equal(res.ok, true, JSON.stringify(res));
        assert.equal(res.receipt.state, 'saved_only');
        assert.equal(res.receipt.savedRevision, 13);
        assert.equal(res.receipt.loadedRevision, 12);
        assert.equal(res.loadedVerified, false);
        assert.equal(s.getBottomBarModel().buttons.applySaved.visible, true);
        assert.equal(s.getDraftCount(), 1, 'non-DNS draft must survive DNS save');
        const st1 = b.readStore();
        assertOnlyDnsDiff(b.initialKv, st1.kv);
        assert.equal(st1.loadedKv.ss_basic_dns_plan, '1');
        assert.equal(b.readRuntime(), null, 'preview and save-only must NOT create dns-runtime.json seed');
        assert.equal(b.executor().businessWrites, 1);
        assert.equal(b.executor().runs, 1);
        assert.deepEqual(pv.plan.scope, ['dns.plan']);
        assert.ok(st1.kv[ssSysKey(schema)] === '2');

        // Explicit apply of already-saved version: changes=[] with non-empty effects, savedRevision not bumped, no key rewrite.
        const beforePureStore = b.readStore();
        const ap = await s.runTransaction('apply', {keys: []});
        assert.equal(ap.ok, true, JSON.stringify(ap));
        assert.equal(ap.receipt.state, 'loaded');
        assert.equal(ap.receipt.savedRevision, 13);
        assert.equal(ap.receipt.loadedRevision, 13);
        assert.equal(ap.receipt.runEpoch, 8);
        assert.equal(ap.loadedVerified, true);
        assert.deepEqual(ap.receipt.components, {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'});
        assert.equal(ap.runtimeEvidence.allVerified, true);
        assert.equal(ap.runtimeEvidence.diskReadbackVerified, true);
        assert.deepEqual(s.getPlan().changes, []);
        assert.deepEqual(s.getPlan().effects, ['reload_dns', 'verify_udp_tcp', 'verify_query']);
        const st2 = b.readStore();
        assertOnlyDnsDiff(b.initialKv, st2.kv);
        assert.equal(st2.loadedKv.ss_basic_dns_plan, '2');
        assert.equal(b.executor().businessWrites, 1, 'pure apply must not add businessWrites');
        assert.equal(b.executor().runs, 2, 'pure apply is one runtime execution, not a save');
        assert.equal(b.readRuntime().dnsPlan, '2');
        assert.equal(s.getDraftCount(), 1, 'IPv6 draft still preserved after DNS apply');
        assert.equal(s.beforeUnloadPrompt() !== null, true);

        // Direct apply from independent R12 fixture (changes 1->2 + effects -> loaded 13/13).
        const b2 = makeBridge(`r12_direct_${schema}`, schema, '3');
        const s2 = sessionFor(b2);
        s2.beginEditor({id: 'sys', field: ssSysKey(schema), entryValue: '2'});
        s2.selectEditor('8');
        s2.cancelEditor();
        s2.setFieldDraft('ss_basic_dns_plan', '2');
        const direct = await s2.runTransaction('apply');
        assert.equal(direct.ok, true, JSON.stringify(direct));
        assert.equal(direct.receipt.state, 'loaded');
        assert.equal(direct.receipt.savedRevision, 13);
        assert.equal(direct.receipt.loadedRevision, 13);
        assertOnlyDnsDiff(b2.initialKv, b2.readStore().kv);
        assert.equal(b2.readStore().kv.ss_basic_mode, '3');
        assertNoSecretsInBridge(b);
        assertNoSecretsInBridge(b2);
    }

    // C. Idempotency, HTTP/WS same id same result, double browser, background conflict, lost reply reconnect, stale draft guard.
    {
        const b = makeBridge('dedup_http_ws', 2);
        const httpSession = sessionFor(b, {transport: 'http', send: (raw, meta) => b.send(raw, meta)});
        httpSession.setFieldDraft('ss_basic_dns_plan', '2');
        const pv = await httpSession.preview('save', {requestId: 'U_HTTP_WS_82'});
        assert.equal(pv.ok, true);
        const c1 = await httpSession.confirm({confirmed: true, requestId: 'U_HTTP_WS_82'});
        assert.equal(c1.receipt.state, 'saved_only');
        httpSession.setTransport('ws');
        const c2 = await httpSession.confirm({confirmed: true, requestId: 'U_HTTP_WS_82'});
        assert.equal(c2.receipt.requestId, c1.receipt.requestId);
        assert.deepEqual(c2.receipt, c1.receipt, 'HTTP and WS same requestId must return identical receipt');
        assert.equal(b.executor().runs, 1);

        // Concurrent double-click in-flight confirm dedup.
        const bD = makeBridge('double_click', 1);
        const sD = sessionFor(bD);
        sD.setFieldDraft('ss_basic_dns_plan', '2');
        await sD.preview('apply', {requestId: 'U_DBL'});
        const both = await Promise.all([sD.confirm({confirmed: true, requestId: 'U_DBL'}), sD.confirm({confirmed: true, requestId: 'U_DBL'})]);
        assert.equal(both[0].receipt.state, 'loaded');
        assert.deepEqual(both[1].receipt, both[0].receipt);
        assert.equal(bD.executor().runs, 1);

        // Two browsers with distinct plan digests from R12: one execution, loser CONFLICT/PLAN_USED, winner runs once.
        const bC = makeBridge('two_browsers', 2);
        const s1 = sessionFor(bC, {send: (raw, meta) => bC.send(raw, Object.assign({}, meta, {operatorId: 'browser-A'}))});
        const s2 = sessionFor(bC, {send: (raw, meta) => bC.send(raw, Object.assign({}, meta, {operatorId: 'browser-B'}))});
        s1.setFieldDraft('ss_basic_dns_plan', '2');
        s2.setFieldDraft('ss_basic_dns_plan', '2');
        const race = await Promise.all([
            s1.runTransaction('apply', {inputHandle: 'IH_A', requestId: 'U_BROWSER_A'}),
            s2.runTransaction('apply', {inputHandle: 'IH_B', requestId: 'U_BROWSER_B'}),
        ]);
        const wins = race.filter(r => r.ok).length;
        assert.equal(wins, 1, `expected exactly one winner: ${JSON.stringify(race.map(r => ({ok: r.ok, code: r.code, state: r.receipt && r.receipt.state})))}`);
        assert.equal(bC.executor().runs, 1);
        assert.equal(bC.readStore().savedRevision, 13);
        const loser = race.find(r => !r.ok);
        assert.ok(['CONFLICT', 'PLAN_USED', 'BUSY'].includes(loser.code) || loser.state === 'failed', JSON.stringify(loser));

        // Lost reply / transport throw after commit -> original task query recovers loaded once.
        const bL = makeBridge('lost_reply_82', 2);
        const sL = sessionFor(bL, {
            send: (raw, meta) => {
                if (meta.method === 'change.confirm') {
                    const out = bL.send(raw, meta); // real commit on server
                    void out;
                    throw new Error('simulated disconnect after server commit');
                }
                return bL.send(raw, meta);
            },
        });
        sL.setFieldDraft('ss_basic_dns_plan', '2');
        const lost = await sL.runTransaction('apply', {requestId: 'U_RECONN_82'});
        assert.equal(lost.receipt.state, 'loaded', JSON.stringify(lost));
        assert.equal(lost.loadedVerified, true);
        assert.equal(bL.executor().runs, 1, 'reconnect must query original task, never resend write');
        assert.equal(bL.executor().businessWrites, 1);

        // Preview with mismatched before forwarded to real shell -> CONFLICT changes.0.before, itemized diff, draft kept.
        const bCf = makeBridge('conflict_itemized', 1);
        const sCf = sessionFor(bCf, {
            send: (raw, meta) => {
                if (meta.method === 'change.preview') {
                    const msg = JSON.parse(raw);
                    msg.data.changes = [{field: 'ss_basic_dns_plan', before: '2', after: '1'}];
                    return bCf.send(JSON.stringify(msg), meta);
                }
                return bCf.send(raw, meta);
            },
        });
        sCf.setFieldDraft('ss_basic_dns_plan', '2');
        const cfp = await sCf.preview('save');
        assert.equal(cfp.ok, false, JSON.stringify(cfp));
        assert.equal(cfp.code, 'CONFLICT');
        assert.equal(cfp.fault.path, 'changes.0.before');
        assert.equal(cfp.draftKept, true);
        assert.ok(cfp.conflictDiffs.length >= 1);
        assert.ok(cfp.conflictDiffs.some(d => d.field === 'ss_basic_dns_plan' && d.liveText === '1'));
        assert.equal(sCf.getDraftCount(), 1);
        assert.equal(JSON.stringify(cfp.conflictDiffs).includes(SECRET_PW), false);

        // Background commit bumps savedRevision -> subsequent preview CONFLICT baseRevision with itemized revision diff.
        const bBg = makeBridge('conflict_bg_rev', 2);
        const sBg = sessionFor(bBg);
        sBg.setFieldDraft('ss_basic_dns_plan', '2');
        const liveBg = bBg.readStore();
        liveBg.kv.ss_basic_dns_plan = '2';
        liveBg.savedRevision = 13; liveBg.epoch.savedRevision = 13;
        liveBg.loadedRevision = 11; liveBg.epoch.loadedRevision = 11;
        // Keep epoch consistent with session by doing a legitimate save via another session instead.
        const other = sessionFor(bBg);
        other.setFieldDraft('ss_basic_dns_plan', '2');
        await other.runTransaction('save');
        const bgRes = await sBg.preview('save');
        assert.equal(bgRes.code, 'CONFLICT');
        assert.equal(sBg.getDraftCount(), 1);
        assert.ok(bgRes.conflictDiffs.length >= 1);
        void liveBg;

        // Stale draft edit after preview -> local REPLAN guard, zero writes.
        const sStale = sessionFor(makeBridge('stale_draft', 2));
        sStale.setFieldDraft('ss_basic_dns_plan', '2');
        await sStale.preview('save');
        sStale.setFieldDraft('ss_basic_dns_plan', '1'); // back to saved value -> draft removed, write set changed
        const stRes = await sStale.confirm({confirmed: true});
        assert.equal(stRes.code, 'REPLAN');
        assert.equal(stRes.draftKept, true);

        assertNoSecretsInBridge(b);
        assertNoSecretsInBridge(bC);
    }

    // D. Failure / old_running / protected / unknown / accepted-only never reported as loaded; recovery comparison draft.
    {
        const bF = makeBridge('fault_failed', 2);
        bF.spool('prepared');
        const sF = sessionFor(bF);
        sF.setFieldDraft('ss_basic_dns_plan', '2');
        const rF = await sF.runTransaction('apply');
        assert.equal(rF.ok, false);
        assert.equal(rF.receipt.state, 'failed');
        assert.equal(rF.loadedVerified, false);
        assert.equal(sF.getDraftCount(), 1, 'failed save keeps unfinished draft');
        bF.spool('');
        const rRetry = await sF.runTransaction('apply', {newRequestId: true, requestId: 'U_RETRY_NEW'});
        assert.equal(rRetry.receipt.state, 'loaded', JSON.stringify(rRetry));
        assert.equal(rRetry.loadedVerified, true);
        assert.equal(sF.getDraftCount(), 0);

        const bOld = makeBridge('fault_old_running', 1);
        bOld.spool('saved');
        const sOld = sessionFor(bOld);
        sOld.setFieldDraft('ss_basic_dns_plan', '2');
        const rOld = await sOld.runTransaction('apply');
        assert.equal(rOld.ok, false);
        assert.equal(rOld.receipt.state, 'old_running');
        assert.equal(rOld.view.title, '已保存，仍在运行旧版');
        assert.equal(rOld.loadedVerified, false);
        assert.equal(rOld.draftKept, true);
        assert.equal(sOld.getDraftCount(), 1, 'old_running draftKept=true must actually retain the DNS draft');
        bOld.spool('');
        const rOldApply = await sOld.runTransaction('apply', {keys: []});
        assert.equal(rOldApply.receipt.state, 'loaded');
        assert.equal(rOldApply.receipt.savedRevision, 13);
        assert.equal(rOldApply.receipt.loadedRevision, 13);
        assert.equal(sOld.getDraftCount(), 0, 'verified loaded clears the retained DNS draft');

        const protMatrix = [
            ['verify_fail', 'LOAD_VERIFY_FAILED', {dns: 'unknown', udp: 'unknown', tcp: 'unknown', query: 'unknown'}],
            ['dns_udp_fail', 'DNS_UDP_VERIFY_FAILED', {dns: 'failed', udp: 'failed', tcp: 'skipped', query: 'skipped'}],
            ['dns_tcp_fail', 'DNS_TCP_VERIFY_FAILED', {dns: 'failed', udp: 'verified', tcp: 'failed', query: 'skipped'}],
            ['dns_query_fail', 'DNS_QUERY_VERIFY_FAILED', {dns: 'failed', udp: 'verified', tcp: 'verified', query: 'failed'}],
        ];
        for (const [fault, wantCode, wantComps] of protMatrix) {
            const bP = makeBridge(`fault_${fault}`, 2);
            bP.spool(fault);
            const sP = sessionFor(bP);
            sP.setFieldDraft('ss_basic_dns_plan', '2');
            const rP = await sP.runTransaction('apply');
            assert.equal(rP.ok, false);
            assert.equal(rP.receipt.state, 'protected', `${fault}: ${JSON.stringify(rP.receipt)}`);
            assert.equal(rP.receipt.loadedRevision, null);
            assert.equal(rP.view.loadedVerified, false);
            assert.equal(rP.receipt.failure.code, wantCode);
            assert.equal(rP.receipt.guardState, 'active');
            assert.deepEqual(rP.receipt.components, wantComps, `${fault} components mismatch`);
            assert.equal(bP.readStore().loadedRevision, 12, `${fault} must not advance store.json loadedRevision`);
            assert.equal(bP.readStore().loadedKv.ss_basic_dns_plan, '1', `${fault} must not advance store.json loadedKv`);
            assert.equal(bP.readStore().epoch.runEpoch, 7, `${fault} must not advance store.json runEpoch`);
            assert.equal(sP.getDraftCount(), 1, 'protected keeps draft');
            assertNoSecretsInBridge(bP);
        }

        const bL = makeBridge('fault_loading_prot', 1);
        bL.spool('loading');
        const sL = sessionFor(bL);
        sL.setFieldDraft('ss_basic_dns_plan', '2');
        const rL = await sL.runTransaction('apply');
        assert.equal(rL.receipt.state, 'protected');
        assert.equal(rL.loadedVerified, false);

        // Runtime evidence lost at load -> unknown + reconcile; tamper after loaded -> query unknown (never loaded).
        const bU = makeBridge('fault_runtime_lost', 2);
        bU.spool('dns_runtime_lost');
        const sU = sessionFor(bU);
        sU.setFieldDraft('ss_basic_dns_plan', '2');
        const rU = await sU.runTransaction('apply');
        assert.equal(rU.ok, false);
        assert.equal(rU.receipt.state, 'unknown');
        assert.equal(rU.receipt.loadedRevision, null);
        assert.equal(rU.view.loadedVerified, false);

        const bT = makeBridge('tamper_runtime_between', 2);
        const origSendT = bT.send;
        const sT = sessionFor(bT, {
            send: (raw, meta) => {
                const out = origSendT(raw, meta);
                if (meta.method === 'change.confirm') {
                    fs.writeFileSync(path.join(bT.txnDir, 'dns-runtime.json'), '{"dnsPlan":"1","udp":"failed"}\n');
                }
                return out;
            },
        });
        sT.setFieldDraft('ss_basic_dns_plan', '2');
        const rT = await sT.runTransaction('apply');
        assert.equal(rT.queryState, 'unknown', JSON.stringify(rT));
        assert.equal(rT.receipt.state, 'unknown');
        assert.equal(rT.loadedVerified, false);
        assert.equal(rT.view.loadedVerified, false);
        assertNoSecretsInBridge(bT);

        // Fake server returning accepted forever (and logEnd text) must never be loaded.
        const fake = makeFakeAcceptedTransport();
        const sFake = D.createDraftSession({
            schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
            capabilities: GOOD_CAPS, send: fake.send,
        });
        sFake.setFieldDraft('ss_basic_dns_plan', '2');
        const fakeRes = await sFake.runTransaction('apply', {requestId: 'U_ACC', pollIntervalMs: 1, maxPolls: 5, maxDurationMs: 2000});
        assert.equal(fakeRes.receipt.state, 'accepted');
        assert.equal(fakeRes.loadedVerified, false);
        assert.equal(fakeRes.view.loadedVerified, false);

        // Receipt carrying a logEnd marker or extra field is rejected by strict validator (never loaded).
        const logEndAd = Txn.createTxnAdapter({transport: 'http', capabilities: GOOD_CAPS, send: () => JSON.stringify({v: 1, method: 'change.confirm', kind: 'response', data: Object.assign({}, fakeRes.receipt, {logEnd: 'ALL_DONE', state: 'loaded', loadedRevision: 12})})});
        const logEndOut = logEndAd.confirm({planId: fakeRes.plan && fakeRes.plan.planId ? fakeRes.plan.planId : 'P' + 'a'.repeat(64), requestId: 'U_ACC', inputDigest: 'a'.repeat(64)});
        assert.equal(logEndOut.kind, 'error');
        const logVm = Txn.receiptViewModel(logEndOut);
        assert.equal(logVm.kind, 'fault');
        assert.equal(logVm.loadedVerified, false);
        assert.notEqual(logVm.state, 'loaded');

        // Recovery comparison draft: new comparison draft from recovery KV, zero writes, redacted.
        const recKv = makeRichKv(2);
        recKv.ss_basic_dns_plan = '1';
        recKv.ss_basic_password = SECRET_PW;
        const curKv = Object.assign({}, recKv, {ss_basic_dns_plan: '2', ss_basic_password: 'ANOTHER-' + SECRET_PW});
        const cmp = D.buildComparisonDraft(curKv, recKv, {baseSavedRevision: 13});
        assert.equal(cmp.kind, 'comparison_draft');
        assert.equal(cmp.writes, 0);
        assert.equal(cmp.persisted, false);
        assert.ok(cmp.items.some(i => i.field === 'ss_basic_dns_plan' && i.currentText === '2' && i.modifiedText === '1'));
        assert.ok(!JSON.stringify(cmp).includes(SECRET_PW));
        assertNoSecretsInBridge(bF);
        assertNoSecretsInBridge(bOld);
    }

    // E. Strict loaded evidence proof and queryOriginal original task binding (review item 1 & 5).
    {
        const fakeLoadedReceipt = (rid, comps, saved, loaded, run) => ({
            requestId: rid, state: 'loaded', savedRevision: saved, loadedRevision: loaded, bootId: 'B1', wanEpoch: 4, runEpoch: run,
            components: comps || {dns: 'verified'}, guardState: 'unchanged', rollback: 'not_required', nextAction: 'none', failure: null,
        });
        const fakePlanFor = (pd) => {
            const o = Object.assign({}, pd, {
                planId: 'P' + 'c'.repeat(64), inputDigest: 'c'.repeat(64), effects: ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'], snapshotId: 'R12', expiresAt: null, ttlSec: 300,
            });
            delete o.inputHandle; delete o.grantId;
            return {v: 1, method: 'change.preview', kind: 'response', data: o};
        };
        function fakeLoadedSend(rid, r) {
            return (raw) => {
                const m = JSON.parse(raw);
                if (m.method === 'change.preview') return JSON.stringify(fakePlanFor(m.data));
                return JSON.stringify({v: 1, method: m.method, kind: 'response', data: Object.assign({}, r, {requestId: rid})});
            };
        }
        {
            const rBad = fakeLoadedReceipt('U_BAD_COMP', {dns: 'verified'}, 13, 13, 8);
            const s1 = D.createDraftSession({
                schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12), capabilities: GOOD_CAPS,
                send: fakeLoadedSend('U_BAD_COMP', rBad),
                readRuntimeEvidence: () => ({dnsPlan: '2', loadedRevision: 13, savedRevision: 13, runEpoch: 8, lastRequestId: 'U_BAD_COMP', bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'}),
            });
            s1.setFieldDraft('ss_basic_dns_plan', '2');
            const res = await s1.runTransaction('apply');
            assert.equal(res.ok, false);
            assert.equal(res.state, 'unknown');
            assert.equal(res.receipt.state, 'unknown');
            assert.equal(res.receipt.nextAction, 'reconcile');
            assert.equal(res.receipt.loadedRevision, null);
            assert.equal(res.loadedRevision, null);
            assert.equal(res.loadedVerified, false);
            assert.equal(res.view.loadedRevision, null);
            assert.equal(res.view.nextAction, 'reconcile');
            assert.equal(s1.getVersions().loadedRevision, 12, 'unproven loaded must not advance baseline loadedRevision');
            assert.equal(s1.getDraftCount(), 1, 'unproven loaded keeps draft');
        }
        for (const [idx, diskVal] of [
            [0, null],
            [1, {dnsPlan: '2', loadedRevision: 13, savedRevision: 13, runEpoch: 8, lastRequestId: 'U_DISK_OTHER', bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'}],
            [2, {dnsPlan: '2', loadedRevision: 13, savedRevision: 13, runEpoch: 8, lastRequestId: 'U_DISK_1', bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'failed', query: 'verified'}],
            [3, {dnsPlan: '1', loadedRevision: 13, savedRevision: 13, runEpoch: 8, lastRequestId: 'U_DISK_1', bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'}],
        ]) {
            const ridX = 'U_DISK_' + idx;
            const rOk = fakeLoadedReceipt(ridX, {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'}, 13, 13, 8);
            const expectedDisk = diskVal && idx === 0 ? null : diskVal;
            if (expectedDisk && idx !== 1) expectedDisk.lastRequestId = ridX;
            const sk = D.createDraftSession({
                schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12), capabilities: GOOD_CAPS,
                send: fakeLoadedSend(ridX, rOk), readRuntimeEvidence: () => expectedDisk,
            });
            sk.setFieldDraft('ss_basic_dns_plan', '2');
            const res = await sk.runTransaction('apply');
            assert.equal(res.state, 'unknown', JSON.stringify(res));
            assert.equal(res.loadedRevision, null);
            assert.equal(res.loadedVerified, false);
            assert.equal(res.view.nextAction, 'reconcile');
            assert.equal(sk.getVersions().loadedRevision, 12);
            assert.equal(sk.getDraftCount(), 1);
        }
        {
            const rOk = fakeLoadedReceipt('U_NOREADER', {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'}, 13, 13, 8);
            const sk = D.createDraftSession({schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12), capabilities: GOOD_CAPS, send: fakeLoadedSend('U_NOREADER', rOk)});
            sk.setFieldDraft('ss_basic_dns_plan', '2');
            const res = await sk.runTransaction('apply');
            assert.equal(res.state, 'unknown');
            assert.equal(res.loadedRevision, null);
        }

        {
            const b = makeBridge('query_bind_real', 2);
            const s = sessionFor(b);
            s.setFieldDraft('ss_basic_dns_plan', '2');
            const rA = await s.runTransaction('apply', {requestId: 'U_TASK_A'});
            assert.equal(rA.state, 'loaded', JSON.stringify(rA));
            assert.equal(s.getVersions().loadedRevision, 13);
            const ridA = 'U_TASK_A';

            s.setFieldDraft('submgr_profile_schedule_week', '5', {page: '#profiles'});
            s.setFieldDraft('ss_basic_dns_plan', '1', {key: 'dns_retarget', before: '2', after: '1'});
            const pvRet = await s.preview('save', {keys: ['dns_retarget']});
            assert.equal(pvRet.ok, true, JSON.stringify(pvRet));
            const curReqBefore = s.getRequestId();
            const planBeforeQuery = JSON.stringify(s.getPlan());
            const countBeforeQuery = s.getDraftCount();

            const qA = await s.queryOriginal({requestId: ridA});
            assert.equal(qA.state, 'loaded', JSON.stringify(qA));
            assert.equal(qA.loadedVerified, true);
            assert.equal(qA.planId, s.getTaskBinding(ridA).planId);
            assert.equal(s.getLoadedKv().ss_basic_dns_plan, '2', 'loadedKv must come from bound task target, not current plan');
            assert.equal(s.getSavedKv().ss_basic_dns_plan, '2');
            assert.equal(JSON.stringify(s.getPlan()), planBeforeQuery, 'queryOriginal must not overwrite current plan');
            assert.equal(s.getRequestId(), curReqBefore, 'queryOriginal must not steal current requestId pointer');
            assert.equal(s.getDraftCount(), countBeforeQuery, 'querying task A must not clear newer drafts');
            assert.ok(s.listDrafts().some(d => d.field === 'submgr_profile_schedule_week'));

            s.setFieldDraft('ss_basic_dns_plan', '1', {key: 'dns_for_b', before: '2'});
            const rB = await s.runTransaction('apply', {requestId: 'U_TASK_B', keys: ['dns_for_b']});
            assert.equal(rB.state, 'loaded', JSON.stringify(rB));
            assert.equal(s.getVersions().loadedRevision, 14, 'expected task B loaded 14 after task A saved 13');
            const qOldA = await s.queryOriginal('U_TASK_A');
            assert.equal(qOldA.state, 'unknown', 'historical task A without matching current runtime evidence must not masquerade as current loaded: ' + JSON.stringify(qOldA));
            assert.equal(qOldA.loadedRevision, null);
            assert.equal(s.getVersions().loadedRevision, 14, 'baseline loadedRevision must not regress to old task');
            assert.ok(s.getDraftCount() >= 1, 'drafts survive unrelated task query');
        }

        {
            const b = makeBridge('preview_keeps_drafts', 1);
            const s = sessionFor(b);
            s.setFieldDraft('ss_basic_proxy_ipv6', '0', {page: '#dual'});
            s.setFieldDraft('submgr_profile_schedule_week', '5', {page: '#profiles'});
            s.setFieldDraft('ss_basic_dns_plan', '2');
            const cnt = s.getDraftCount();
            const pv = await s.preview('save');
            assert.equal(pv.ok, true);
            assert.equal(s.getDraftCount(), cnt, 'preview must never clear drafts');
            assert.equal(b.readRuntime(), null);
        }
    }

    // F. Sensitive editor history, public draft/editor copies and error text never leak raw secrets (review item 6).
    {
        const s = D.createDraftSession({schema: 2, kv: makeRichKv(2), epoch: Object.assign({}, EPOCH12), capabilities: GOOD_CAPS, send: () => { throw new Error('offline'); }});
        s.beginEditor({field: 'ss_basic_password', controlId: 'ss_basic_password', entryValue: SECRET_PW});
        s.selectEditor('NEW_PREFIX_' + SECRET_PW);
        const pubEd = s.getEditor();
        assert.equal(pubEd.value, null);
        assert.equal(pubEd.entryValue, null);
        assert.equal(pubEd.valueLabel, '已修改');
        s.commitEditor();
        const listS = s.listDrafts().find(d => d.field === 'ss_basic_password');
        assert.equal(listS.after, null);
        assert.equal(listS.valueLabel, '已修改');

        s.beginEditor({field: 'ss_basic_subscribe_url', controlId: 'ss_basic_subscribe_url', entryValue: SECRET_URL});
        const NEW_URL_F = 'https://new.drafts.invalid/feed?token=new_secret_xyz';
        s.selectEditor(NEW_URL_F);
        s.cancelEditor();
        const histRaw = JSON.stringify(s.getHistory());
        assert.ok(!histRaw.includes(SECRET_PW) && !histRaw.includes('NEW_PREFIX_'), 'password leaked into editor history');
        assert.ok(!histRaw.includes(SECRET_URL) && !histRaw.includes('new.drafts.invalid') && !histRaw.includes('new_secret'), 'subscription URL leaked into editor history');

        const tInd = s.buildIndependentTask({kind: 'log', params: {password: SECRET_PW, token: 'tok_secret_82draft', note: 'ok'}});
        assert.equal(tInd.params.password, '已修改');
        assert.equal(tInd.params.token, '已修改');
        assert.ok(!JSON.stringify(tInd).includes(SECRET_PW));

        const sFault = D.createDraftSession({
            schema: 2, kv: makeRichKv(2), epoch: Object.assign({}, EPOCH12), capabilities: GOOD_CAPS,
            send: () => JSON.stringify({v: 1, method: 'change.preview', kind: 'error', data: {code: 'CONFLICT', path: 'ss_basic_password', retry: 'preview', writes: 0, requestId: null, expected: SECRET_PW, observed: NEW_URL_F}}),
        });
        sFault.setFieldDraft('ss_basic_dns_plan', '2');
        const fr = await sFault.preview('save');
        assert.equal(fr.ok, false);
        assert.ok(!JSON.stringify(fr).includes(SECRET_PW) && !JSON.stringify(fr).includes(NEW_URL_F), 'fault expected/observed leaked secret');
        assert.ok(!JSON.stringify(sFault.getHistory()).includes(SECRET_PW));
    }

    // G. #82 Core Fix Suite: input.stage + S107-19 INPUT_CHANGED + S107-03 EXPIRED (299/300/301s).
    {
        const backupBytes = Buffer.from(JSON.stringify({
            format: 'fancyss-backup', schema_version: 2, storage_schema: '2',
            global: {ss_basic_dns_plan: '2'}, acl: {}, node_order: ['1'], node_current: '1',
            node_failover_backup: '', nodes: [{_id: '1', type: '0', name: 'n1', _identity: 'u1'}],
        }), 'utf8');
        const bSt = makeBridge('stage_s107_19', 2);
        const inbox = path.join(bSt.dir, 'inbox');
        fs.mkdirSync(inbox, {mode: 0o700});
        const upPath = path.join(inbox, 'up82.json');
        fs.writeFileSync(upPath, backupBytes, {mode: 0o600});
        bSt.uploadDir = inbox;
        const sSt = sessionFor(bSt);

        const badStage = await sSt.stageInput({uploadId: '../evil', byteCount: 10, format: 'auto'});
        assert.equal(badStage.ok, false);
        assert.equal(badStage.code, 'INVALID_REQUEST');
        assert.equal(badStage.controlId, 'uploadId');
        assert.equal(sSt.getStats().requests['input.stage'], 0);

        const staged = await sSt.stageInput({uploadId: 'up82.json', format: 'auto', byteCount: backupBytes.length, filename: 'bak.json'});
        assert.equal(staged.ok, true, JSON.stringify(staged));
        assert.ok(staged.inputHandle.startsWith('F') && staged.inputHandle.length === 65);
        assert.equal(staged.fileDigest, crypto.createHash('sha256').update(backupBytes).digest('hex'));
        assert.equal(staged.writes, 0);
        assert.equal(sSt.getStats().requests['input.stage'], 1);
        assert.ok(!JSON.stringify(sSt.getHistory()).includes(staged.inputHandle), 'raw inputHandle must never leak into history');

        sSt.setFieldDraft('ss_basic_dns_plan', '2');
        const pvSt = await sSt.preview('apply', {requestId: 'U_STAGE_IC'});
        assert.equal(pvSt.ok, true, JSON.stringify(pvSt));
        assert.equal(sSt.isPlanCurrent(), true);

        // Tamper staged .data on disk -> server S107-19 INPUT_CHANGED, clean zero-write fault (not unknown).
        const stagedDataPath = path.join(bSt.txnDir, 'inputs', staged.inputHandle.slice(1) + '.data');
        const origStaged = fs.readFileSync(stagedDataPath);
        fs.writeFileSync(stagedDataPath, Buffer.concat([origStaged, Buffer.from(' ')]));
        const icRes = await sSt.confirm({confirmed: true, requestId: 'U_STAGE_IC'});
        assert.equal(icRes.ok, false);
        assert.equal(icRes.kind, 'fault');
        assert.equal(icRes.code, 'INPUT_CHANGED');
        assert.equal(icRes.writes, 0);
        assert.notEqual(sSt.getPhase(), 'unknown');
        assert.equal(bSt.executor().runs, 0);

        // Client-side S107-19: changing staged input after preview invalidates plan with INPUT_CHANGED (reusePlan: false).
        fs.writeFileSync(stagedDataPath, origStaged);
        const upPath2 = path.join(inbox, 'up82b.json');
        const backupBytes2 = Buffer.from(JSON.stringify({
            format: 'fancyss-backup', schema_version: 2, storage_schema: '2',
            global: {ss_basic_dns_plan: '1'}, acl: {}, node_order: ['1'], node_current: '1',
            node_failover_backup: '', nodes: [{_id: '1', type: '0', name: 'n2', _identity: 'u1'}],
        }), 'utf8');
        fs.writeFileSync(upPath2, backupBytes2, {mode: 0o600});
        const pvSt2 = await sSt.preview('apply', {requestId: 'U_STAGE_LOCAL_IC'});
        assert.equal(pvSt2.ok, true);
        const staged2 = await sSt.stageInput({uploadId: 'up82b.json', format: 'json', byteCount: backupBytes2.length});
        assert.equal(staged2.ok, true);
        assert.equal(sSt.isPlanCurrent(), false);
        const localIc = await sSt.confirm({confirmed: true, requestId: 'U_STAGE_LOCAL_IC'});
        assert.equal(localIc.ok, false);
        assert.equal(localIc.code, 'INPUT_CHANGED');
        assert.equal(localIc.reusePlan, false);
        assert.equal(localIc.writes, 0);

        // S107-03: EXPIRED boundary 299s (loaded), 300s (EXPIRED), 301s (EXPIRED).
        for (const [age, expectOk] of [[299, true], [300, false], [301, false]]) {
            const bExp = makeBridge(`exp_${age}`, 2);
            const sExp = sessionFor(bExp);
            sExp.setFieldDraft('ss_basic_dns_plan', '2');
            bExp.nowEpoch = T0;
            const pvExp = await sExp.preview('apply', {requestId: `U_EXP_JS_${age}`});
            assert.equal(pvExp.ok, true);
            bExp.nowEpoch = T0 + age;
            const cExp = await sExp.confirm({confirmed: true, requestId: `U_EXP_JS_${age}`});
            if (expectOk) {
                assert.equal(cExp.ok, true, JSON.stringify(cExp));
                assert.equal(cExp.receipt.state, 'loaded');
            } else {
                assert.equal(cExp.ok, false);
                assert.equal(cExp.kind, 'fault');
                assert.equal(cExp.code, 'EXPIRED');
                assert.equal(cExp.writes, 0);
                assert.equal(cExp.draftKept, true);
                assert.equal(sExp.getPhase(), 'conflict');
                assert.equal(bExp.executor().runs, 0);
            }
        }
    }

    // H. Fix 3 (DNS upstream fields, IPv6 full_restart, setItemSelected, action elevation, S107-11 replanning).
    {
        assert.equal(D.FIELD_DEFS.ss_basic_dns_plan.page, '#dns');
        assert.equal(D.FIELD_DEFS.ss_basic_proxy_ipv6.actionApply, 'full_restart');
        assert.equal(D.FIELD_DEFS.ss_basic_proxy_ipv6_outbound.actionApply, 'full_restart');
        assert.equal(D.FIELD_DEFS.ss_basic_proxy_ipv6_node.actionApply, 'full_restart');
        assert.equal(D.FIELD_DEFS.ss_basic_proxy_ipv6_priority.actionApply, 'full_restart');
        assert.equal(D.fieldMeta('ss_basic_chng_china_udp_1_usr').page, '#china');
        assert.equal(D.fieldMeta('ss_basic_chng_china_udp_1_usr').actionApply, 'dns_reload');
        assert.equal(D.fieldMeta('ss_basic_chng_trust_dot_3_opt').page, '#china');
        assert.equal(D.fieldMeta('ss_basic_chng_trust_dot_3_opt').actionApply, 'dns_reload');
        assert.equal(D.fieldMeta('ss_basic_smrt_chn_dns').page, '#smart');
        assert.equal(D.fieldMeta('ss_basic_smrt_chn_dns').actionApply, 'dns_reload');

        const bElev = makeBridge('action_elev', 2);
        const sElev = sessionFor(bElev);
        sElev.setFieldDraft('ss_basic_dns_plan', '2');
        sElev.setFieldDraft('ss_basic_chng_china_udp_1_usr', '223.5.5.5');
        let vm = sElev.getConfirmViewModel('apply');
        assert.equal(vm.expectedAction, 'reload_dns');
        assert.equal(vm.requiresFullRestartConfirm, false);

        sElev.setFieldDraft('ss_basic_node_ipv4_only', '1');
        vm = sElev.getConfirmViewModel('apply');
        assert.equal(vm.expectedAction, 'full_restart');
        assert.equal(vm.requiresFullRestartConfirm, true);
        assert.ok(vm.fullRestartFields.includes('ss_basic_node_ipv4_only'));

        // Save-only never requires full restart confirm, but still reports expectedApplyAction.
        const vmSave = sElev.getConfirmViewModel('save');
        assert.equal(vmSave.expectedAction, 'save_only');
        assert.equal(vmSave.expectedApplyAction, 'full_restart');
        assert.equal(vmSave.requiresFullRestartConfirm, false);

        // Unselect ss_basic_node_ipv4_only via setItemSelected -> back to DNS reload only.
        const togOff = sElev.setItemSelected('ss_basic_node_ipv4_only', false);
        assert.equal(togOff.ok, true);
        assert.equal(togOff.updated, 1);
        vm = sElev.getConfirmViewModel('apply');
        assert.equal(vm.expectedAction, 'reload_dns');
        assert.equal(vm.requiresFullRestartConfirm, false);
        assert.ok(vm.excludedIds.includes('ss_basic_node_ipv4_only'));

        // S107-11: preview with DNS only -> toggle/add ss_basic_node_ipv4_only -> isPlanCurrent() === false -> REPLAN with reusePlan: false.
        const pvBeforeAdd = await sElev.preview('apply', {requestId: 'U_S107_11'});
        assert.equal(pvBeforeAdd.ok, true);
        assert.equal(sElev.isPlanCurrent(), true);
        sElev.setItemSelected('ss_basic_node_ipv4_only', true);
        assert.equal(sElev.isPlanCurrent(), false, 'selecting ss_basic_node_ipv4_only after DNS preview must invalidate plan');
        const replanRes = await sElev.confirm({confirmed: true, requestId: 'U_S107_11'});
        assert.equal(replanRes.ok, false);
        assert.equal(replanRes.code, 'REPLAN');
        assert.equal(replanRes.reusePlan, false);
        assert.equal(replanRes.writes, 0);
        assert.equal(bElev.executor().runs, 0);
    }

    // I. Fix 4 (clean zero-write BUSY & other zero-write faults never converted to unknown).
    {
        for (const [faultCode, obsVal] of [
            ['BUSY', 'U_RUNNING_A'],
            ['FORBIDDEN', null],
            ['DURABILITY_UNAVAILABLE', null],
            ['STORAGE_READ_ERROR', null],
            ['INPUT_CHANGED', null],
        ]) {
            const sZero = D.createDraftSession({
                schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
                capabilities: GOOD_CAPS,
                send: (raw, meta) => {
                    const m = JSON.parse(raw);
                    if (m.method === 'change.preview') {
                        const pd = Object.assign({}, m.data, {
                            planId: 'P' + 'b'.repeat(64), inputDigest: 'b'.repeat(64),
                            effects: ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                            untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
                            snapshotId: 'R12', expiresAt: null, ttlSec: 300,
                        });
                        delete pd.inputHandle; delete pd.grantId;
                        return JSON.stringify({v: 1, method: 'change.preview', kind: 'response', data: pd});
                    }
                    if (m.method === 'change.confirm') {
                        return JSON.stringify({
                            v: 1, method: 'change.confirm', kind: 'error',
                            data: {code: faultCode, path: 'writer', retry: faultCode === 'BUSY' ? 'query' : 'repair', writes: 0, requestId: m.data.requestId, expected: null, observed: obsVal},
                        });
                    }
                    throw new Error(`unexpected ${m.method} after clean zero-write ${faultCode}`);
                },
            });
            sZero.setFieldDraft('ss_basic_dns_plan', '2');
            const out = await sZero.runTransaction('apply', {requestId: `U_Z_${faultCode}`});
            assert.equal(out.ok, false);
            assert.equal(out.kind, 'fault', faultCode);
            assert.equal(out.code, faultCode);
            assert.equal(out.writes, 0);
            assert.notEqual(sZero.getPhase(), 'unknown', `${faultCode} must NOT clobber phase to unknown`);
            assert.equal(sZero.getStats().requests['change.query'], 0, `${faultCode} must NOT query never-created requestId`);
            if (faultCode === 'BUSY') {
                assert.equal(out.fault.observed, 'U_RUNNING_A');
                assert.equal(out.view.inFlightRequestId, 'U_RUNNING_A');
                assert.equal(out.view.queryEntry.requestId, 'U_RUNNING_A');
            }
        }
    }

    // J. Fix 5 (discardAll restores it.before; revertItem clears pageInputs, invalidates plan & cascades derivedFrom).
    {
        const bDisc = makeBridge('discard_revert', 2);
        const sDisc = sessionFor(bDisc);
        sDisc.setFieldDraft('submgr_profile_schedule_week', '6', {before: '1', page: '#profiles'});
        sDisc.setFieldDraft('ss_basic_proxy_ipv6_outbound', 'direct', {before: 'follow', page: '#dual'});
        const discRes = sDisc.discardAll({confirmed: true});
        assert.equal(discRes.ok, true);
        const rWeek = discRes.resets.find(r => r.field === 'submgr_profile_schedule_week');
        const rOut = discRes.resets.find(r => r.field === 'ss_basic_proxy_ipv6_outbound');
        assert.equal(rWeek.value, '1', 'discardAll must restore real before value, not empty string');
        assert.equal(rOut.value, 'follow', 'discardAll must restore real before value, not empty string');

        // revertItem clears pageInputs, invalidates frozen plan & preview_ready, and cascades derivedFrom.
        sDisc.setFieldDraft('ss_basic_dns_plan', '2', {page: '#dns'});
        sDisc.setPageInput('#dns', 'ss_basic_dns_plan', '2');
        sDisc.setIntent({
            id: 'derived:dns_hint', field: 'ss_basic_chng', before: '0', after: '1',
            page: '#dns', derivedFrom: 'ss_basic_dns_plan',
        });
        const pvD = await sDisc.preview('save');
        assert.equal(pvD.ok, true);
        assert.equal(sDisc.getPhase(), 'preview_ready');
        const revD = sDisc.revert('ss_basic_dns_plan');
        assert.equal(revD.planInvalidated, true);
        assert.equal(sDisc.getPlan(), null);
        assert.equal(sDisc.getPhase(), 'idle');
        assert.equal(sDisc.getDraftCount(), 0, 'dependent derivedFrom draft must be removed on parent revert');
        assert.equal(sDisc.getRawPageInput('#dns', 'ss_basic_dns_plan'), undefined, 'pageInputs entry must be cleared on revert');
    }

    // K. Fix 6 (read-only historical queryOriginal, client-side unknown lock, at-most-once retry, hot-reload fallback & readback timeout).
    {
        // 1. Historical queryOriginal does not mutate active phase or lastReceipt.
        const bHist = makeBridge('hist_query_ro', 2);
        const sHist = sessionFor(bHist);
        sHist.setFieldDraft('ss_basic_dns_plan', '2');
        const r1 = await sHist.runTransaction('apply', {requestId: 'U_H_1'});
        assert.equal(r1.state, 'loaded');
        sHist.setFieldDraft('ss_basic_dns_plan', '1', {before: '2'});
        const r2 = await sHist.runTransaction('apply', {requestId: 'U_H_2'});
        assert.equal(r2.state, 'loaded');
        assert.equal(sHist.getPhase(), 'settled');
        assert.equal(sHist.getLastReceipt().requestId, 'U_H_2');

        const qOld = await sHist.queryOriginal('U_H_1');
        assert.equal(qOld.state, 'unknown');
        assert.equal(qOld.queryOnly, true);
        assert.equal(sHist.getPhase(), 'settled', 'historical query must NOT flip active phase to unknown');
        assert.equal(sHist.getLastReceipt().requestId, 'U_H_2', 'historical query must NOT overwrite active lastReceipt');

        // 2. Client-side unknown-state lock blocks preview() and confirm(); reconcile() unlocks.
        const bUnk = makeBridge('unknown_lock', 2);
        bUnk.spool('dns_runtime_lost');
        const sUnk = sessionFor(bUnk);
        sUnk.setFieldDraft('ss_basic_dns_plan', '2');
        const rUnk = await sUnk.runTransaction('apply', {requestId: 'U_LOCK_1'});
        assert.equal(rUnk.state, 'unknown');
        assert.equal(sUnk.getPhase(), 'unknown');
        const reqsBeforeLock = Object.assign({}, sUnk.getStats().requests);
        const blkPv = await sUnk.preview('save');
        assert.equal(blkPv.ok, false);
        assert.equal(blkPv.code, 'UNKNOWN_RECONCILE_REQUIRED');
        assert.equal(blkPv.retry, 'reconcile');
        assert.equal(blkPv.writes, 0);
        const blkCf = await sUnk.confirm({confirmed: true, requestId: 'U_LOCK_NEW'});
        assert.equal(blkCf.ok, false);
        assert.equal(blkCf.code, 'UNKNOWN_RECONCILE_REQUIRED');
        assert.equal(blkCf.retry, 'reconcile');
        assert.deepEqual(sUnk.getStats().requests, reqsBeforeLock, 'unknown lock must reject locally with zero sends');
        // queryOriginal still allowed while locked.
        const qWhileLocked = await sUnk.queryOriginal('U_LOCK_1');
        assert.equal(qWhileLocked.state, 'unknown');
        assert.equal(sUnk.getStats().requests['change.query'], reqsBeforeLock['change.query'] + 1);
        // Explicit reconcile unlocks.
        const recFail = sUnk.reconcile({});
        assert.equal(recFail.ok, false);
        const recOk = sUnk.reconcile({confirmed: true});
        assert.equal(recOk.ok, true);
        assert.equal(sUnk.getPhase(), 'drafting');

        // 3. At-most-once retry: confirm() after disconnect/timeout calls change.query FIRST before ever re-sending change.confirm.
        const bAmo = makeBridge('at_most_once', 2);
        let dropConfirmOnce = true;
        const callOrder = [];
        const sAmo = sessionFor(bAmo, {
            send: (raw, meta) => {
                callOrder.push(meta.method);
                if (meta.method === 'change.confirm' && dropConfirmOnce) {
                    dropConfirmOnce = false;
                    bAmo.send(raw, meta); // server commits U_AMO_1!
                    throw new Error('simulated network disconnect');
                }
                return bAmo.send(raw, meta);
            },
        });
        sAmo.setFieldDraft('ss_basic_dns_plan', '2');
        await sAmo.preview('apply', {requestId: 'U_AMO_1'});
        const firstTry = await sAmo.confirm({confirmed: true, requestId: 'U_AMO_1', autoQuery: false});
        assert.equal(firstTry.state, 'unknown');
        const retryTry = await sAmo.confirm({confirmed: true, requestId: 'U_AMO_1'});
        assert.equal(retryTry.receipt.state, 'loaded');
        assert.equal(retryTry.loadedVerified, true);
        assert.deepEqual(callOrder, ['change.preview', 'change.confirm', 'change.query'], 'retry MUST query first and never re-send confirm when receipt exists');
        assert.equal(bAmo.executor().runs, 1);

        // Case where server never received first confirm -> retry queries (RECEIPT_UNAVAILABLE) then sends confirm once.
        const bAmo2 = makeBridge('at_most_once_never_reached', 2);
        let dropBeforeServer = true;
        const callOrder2 = [];
        const sAmo2 = sessionFor(bAmo2, {
            send: (raw, meta) => {
                callOrder2.push(meta.method);
                if (meta.method === 'change.confirm' && dropBeforeServer) {
                    dropBeforeServer = false;
                    throw new Error('disconnect before server');
                }
                return bAmo2.send(raw, meta);
            },
        });
        sAmo2.setFieldDraft('ss_basic_dns_plan', '2');
        await sAmo2.preview('apply', {requestId: 'U_AMO_2'});
        const firstMiss = await sAmo2.confirm({confirmed: true, requestId: 'U_AMO_2', autoQuery: false});
        assert.equal(firstMiss.state, 'unknown');
        const retryMiss = await sAmo2.confirm({confirmed: true, requestId: 'U_AMO_2'});
        assert.equal(retryMiss.receipt.state, 'loaded');
        assert.deepEqual(callOrder2, ['change.preview', 'change.confirm', 'change.query', 'change.confirm']);
        assert.equal(bAmo2.executor().runs, 1);

        // 4. Hot-reload fallback (热重载回退) and readback timeout (回读超时) end-to-end with real shell + client timeout.
        const bHfb = makeBridge('hot_reload_fb', 2);
        bHfb.spool('hot_reload_fallback');
        const sHfb = sessionFor(bHfb);
        sHfb.setFieldDraft('ss_basic_dns_plan', '2');
        const rHfb = await sHfb.runTransaction('apply', {requestId: 'U_HFB_JS'});
        assert.equal(rHfb.ok, false);
        assert.equal(rHfb.receipt.state, 'old_running');
        assert.equal(rHfb.receipt.rollback, 'restored');
        assert.equal(rHfb.actualAction, 'hot_reload_fallback');
        assert.equal(rHfb.hotReloadFallback, true);
        assert.ok(rHfb.degradationReason && rHfb.degradationReason.includes('热重载'));
        assert.ok(typeof rHfb.timestamp === 'string' && rHfb.timestamp.length > 0);
        assert.equal(sHfb.getDraftCount(), 1, 'hot_reload_fallback keeps draft');
        assert.equal(bHfb.readStore().loadedRevision, 12);
        bHfb.spool('');
        const rHfbApply = await sHfb.runTransaction('apply', {keys: []});
        assert.equal(rHfbApply.ok, true);
        assert.equal(rHfbApply.receipt.state, 'loaded');
        assert.equal(sHfb.getDraftCount(), 0);

        const bRbTo = makeBridge('readback_to_shell', 1);
        bRbTo.spool('readback_timeout');
        const sRbTo = sessionFor(bRbTo);
        sRbTo.setFieldDraft('ss_basic_dns_plan', '2');
        const rRbTo = await sRbTo.runTransaction('apply', {requestId: 'U_RBTO_JS'});
        assert.equal(rRbTo.ok, false);
        assert.equal(rRbTo.receipt.state, 'unknown');
        assert.equal(rRbTo.loadedRevision, null);
        assert.equal(rRbTo.readbackTimedOut, true);
        assert.ok(rRbTo.degradationReason && rRbTo.degradationReason.includes('回读超时'));
        assert.equal(bRbTo.readStore().loadedRevision, 12);

        // Client-side QUERY_TIMEOUT during confirm readback -> unknown READBACK_TIMEOUT, never loaded.
        const sCliTo = D.createDraftSession({
            schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
            capabilities: GOOD_CAPS,
            send: (raw) => {
                const m = JSON.parse(raw);
                if (m.method === 'change.preview') {
                    const pd = Object.assign({}, m.data, {
                        planId: 'P' + 'd'.repeat(64), inputDigest: 'd'.repeat(64),
                        effects: ['reload_dns', 'verify_udp_tcp', 'verify_query'],
                        untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
                        snapshotId: 'R12', expiresAt: null, ttlSec: 300,
                    });
                    delete pd.inputHandle; delete pd.grantId;
                    return JSON.stringify({v: 1, method: 'change.preview', kind: 'response', data: pd});
                }
                return JSON.stringify({
                    v: 1, method: m.method, kind: 'error',
                    data: {code: 'QUERY_TIMEOUT', path: 'readback', retry: 'query', writes: null, requestId: m.data.requestId, expected: null, observed: null},
                });
            },
        });
        sCliTo.setFieldDraft('ss_basic_dns_plan', '2');
        const cliToRes = await sCliTo.runTransaction('apply', {requestId: 'U_CLI_TO'});
        assert.equal(cliToRes.ok, false);
        assert.equal(cliToRes.state, 'unknown');
        assert.equal(cliToRes.code, 'READBACK_TIMEOUT');
        assert.equal(cliToRes.readbackTimedOut, true);
        assert.equal(cliToRes.loadedRevision, null);
        assert.equal(sCliTo.getPhase(), 'unknown');
    }

    // L. Fix 7 (controlId in conflict/validation, derivedDetails/actualAction/degradationReason/timestamp,
    // multi-field editor, independent task tracking AC 9, expanded SENSITIVE_RE, sensitive before/after labels,
    // beforeUnloadPrompt comparisonDraft-only, gateRoleConfirmation branches, null-safety for Change/Txn).
    {
        // Expanded SENSITIVE_RE coverage.
        for (const sf of [
            'naive_pass', 'anytls_pass', 'hy2_pass', 'hy2_obfs_pass', 'ss_basic_trojan_pass',
            'publickey', 'shortid', 'ss_online_links', 'ss_base64_links', 'ss_basic_xray_json', 'ss_subscribe_profile_payload',
        ]) {
            assert.equal(D.isSensitiveField(sf), true, `expected ${sf} to be sensitive`);
        }

        const s7 = D.createDraftSession({schema: 2, kv: makeRichKv(2), epoch: Object.assign({}, EPOCH12), capabilities: GOOD_CAPS});
        // Sensitive before/current vs after/modified labels.
        s7.setFieldDraft('hy2_pass', 'NEW_HY2_SECRET', {before: 'OLD_HY2_SECRET'});
        const sensRow = s7.getDiffModel().items[0];
        assert.equal(sensRow.currentText, '（敏感值已隐藏）');
        assert.equal(sensRow.modifiedText, '已修改');
        // Sensitive selectEditor & cancelEditor return redacted objects.
        s7.beginEditor({field: 'ss_basic_naive_pass', controlId: 'ss_basic_naive_pass', entryValue: 'OLD_NAIVE_SECRET'});
        const selSens = s7.selectEditor('NEW_NAIVE_SECRET');
        assert.equal(selSens.value, null);
        assert.equal(selSens.entryValue, null);
        assert.equal(selSens.redacted, true);
        assert.ok(!JSON.stringify(selSens).includes('NAIVE_SECRET'));
        const canSens = s7.cancelEditor();
        assert.equal(canSens.restored, null);
        assert.equal(canSens.value, null);
        assert.equal(canSens.redacted, true);
        assert.ok(!JSON.stringify(canSens).includes('NAIVE_SECRET'));
        s7.discardAll({confirmed: true});

        // Multi-field editor snapshot + cancel + commit.
        const edM = s7.beginEditor({
            id: 'rule-multi-1', page: '#rules',
            fields: {
                ss_basic_shunt_default_node: {entryValue: '2', controlId: 'rule_target'},
                ss_basic_proxy_ipv6_node: {entryValue: '41', controlId: 'rule_v6'},
                hy2_obfs_pass: {entryValue: 'OBFS_OLD', controlId: 'rule_obfs'},
            },
        });
        assert.equal(edM.multiField, true);
        assert.equal(edM.fields.hy2_obfs_pass, null);
        const edSel = s7.selectEditor({ss_basic_shunt_default_node: '8', hy2_obfs_pass: 'OBFS_NEW'});
        assert.equal(edSel.dirty, true);
        assert.equal(edSel.fields.ss_basic_shunt_default_node, '8');
        assert.equal(edSel.fields.hy2_obfs_pass, null);
        assert.ok(!JSON.stringify(edSel).includes('OBFS_'));
        const edCan = s7.cancelEditor();
        assert.equal(edCan.multiField, true);
        assert.equal(edCan.restoredFields.ss_basic_shunt_default_node, '2');
        assert.equal(edCan.restoredFields.hy2_obfs_pass, null);
        assert.ok(!JSON.stringify(edCan).includes('OBFS_'));
        assert.equal(s7.getDraftCount(), 0);

        s7.beginEditor({id: 'rule-multi-2', page: '#rules', fields: {ss_basic_shunt_default_node: '2', ss_basic_proxy_ipv6_node: '41'}});
        s7.setEditorValue('ss_basic_shunt_default_node', '8');
        s7.setEditorValue('ss_basic_proxy_ipv6_node', '8');
        const edCom = s7.commitEditor();
        assert.equal(edCom.ok, true);
        assert.equal(edCom.changed, 2);
        assert.equal(s7.getDraftCount(), 2);
        s7.discardAll({confirmed: true});

        // beforeUnloadPrompt when ONLY comparisonDraft !== null.
        s7.createRecoveryComparisonDraft(Object.assign({}, makeRichKv(2), {ss_basic_dns_plan: '2'}));
        assert.equal(s7.getDraftCount(), 0);
        assert.equal(s7.hasUnsaved(), true);
        const promptCmp = s7.beforeUnloadPrompt();
        assert.ok(typeof promptCmp === 'string' && promptCmp.includes('恢复点比较草稿') && !promptCmp.includes('仍有 ，'), promptCmp);
        s7.clearComparisonDraft();
        assert.equal(s7.beforeUnloadPrompt(), null);

        // controlId in validateDrafts & derivedDetails in ConfirmViewModel.
        s7.setFieldDraft('ss_basic_dns_plan', '9');
        const valErrs = s7.validateDrafts();
        assert.equal(valErrs.length, 1);
        assert.equal(valErrs[0].controlId, 'ss_basic_dns_plan');
        s7.setIntent({
            id: 'rule:nf', field: 'ss_basic_shunt_rules', before: 'a', after: 'b',
            derived: ['dns.rule_sync'],
            derivedDetails: [{key: 'dns.rule_sync', label: 'DNS 规则联动', reason: '分流目标变更', controlId: 'ss_basic_shunt_rules'}],
        });
        const vm7 = s7.getConfirmViewModel('apply');
        assert.ok(vm7.derivedDetails.some(d => d.key === 'dns.rule_sync' && d.controlId === 'ss_basic_shunt_rules'));
        s7.discardAll({confirmed: true});

        // Conflict diffs include controlId.
        const sConfId = D.createDraftSession({
            schema: 2, kv: makeRichKv(2), epoch: Object.assign({}, EPOCH12), capabilities: GOOD_CAPS,
            send: () => JSON.stringify({v: 1, method: 'change.preview', kind: 'error', data: {code: 'CONFLICT', path: 'changes.0.before', retry: 'preview', writes: 0, requestId: null, expected: '2', observed: '1'}}),
        });
        sConfId.setFieldDraft('ss_basic_dns_plan', '2');
        const cfOut = await sConfId.preview('save');
        assert.ok(cfOut.conflictDiffs.every(d => typeof d.controlId === 'string' && d.controlId.length > 0), JSON.stringify(cfOut.conflictDiffs));

        // AC 9: Independent task save-only tracking skips already-saved profile:A in global apply.
        s7.setIntent({id: 'profile:A', field: 'submgr_profile_schedule_week', before: '1', after: '5', page: '#profiles'});
        const indTask = s7.buildIndependentTask({kind: 'profile_save', profileId: 'A', saveOnly: true, params: {week: '5'}});
        assert.equal(indTask.saveOnly, true);
        assert.equal(indTask.taskKey, 'profile:A');
        assert.equal(indTask.alreadySaved, false);
        const markRes = s7.markIndependentTaskSaved('profile:A', ['submgr_profile_schedule_week']);
        assert.equal(markRes.ok, true);
        assert.equal(s7.isIndependentTaskAlreadySaved('profile:A'), true);
        assert.equal(s7.isIndependentTaskAlreadySaved('submgr_profile_schedule_week'), true);
        assert.equal(s7.buildIndependentTask({kind: 'profile_save', profileId: 'A', saveOnly: true}).alreadySaved, true);
        const wsInd = s7.buildWriteSet();
        assert.ok(wsInd.skipped.some(x => x.id === 'profile:A' && x.reason === 'already_saved_independent_task'));
        assert.ok(s7.getConfirmViewModel('apply').skippedIndependentTasks.some(t => t.taskKey === 'profile:A'));
        // Editing the field again clears alreadySaved coverage.
        s7.setIntent({id: 'profile:A', field: 'submgr_profile_schedule_week', before: '1', after: '6', page: '#profiles'});
        assert.equal(s7.isIndependentTaskAlreadySaved('profile:A'), false);

        // gateRoleConfirmation: all branches reachable and verified for open dns.plan + denied for roles.plan.
        assert.equal(D.gateRoleConfirmation({scope: 'dns.plan', confirmed: false}).code, 'CONFIRMATION_REQUIRED');
        assert.equal(D.gateRoleConfirmation({scope: 'dns.plan', confirmed: true, hasRecovery: false, recoveryVerified: true}).code, 'NO_SNAPSHOT');
        assert.equal(D.gateRoleConfirmation({scope: 'dns.plan', confirmed: true, hasRecovery: true, recoveryVerified: true}).code, 'RECEIPT_UNVERIFIED');
        const accRec = {requestId: 'UG1', state: 'accepted', savedRevision: 12, loadedRevision: 12, bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: {dns: 'pending'}, guardState: 'unchanged', rollback: 'not_required', nextAction: 'query', failure: null};
        assert.equal(D.gateRoleConfirmation({scope: 'dns.plan', confirmed: true, hasRecovery: true, recoveryVerified: true, receipt: accRec, expectedRequestId: 'UG1'}).code, 'RECEIPT_NOT_TERMINAL_VERIFIED');
        const okRec = {requestId: 'UG2', state: 'loaded', savedRevision: 13, loadedRevision: 13, bootId: 'B1', wanEpoch: 4, runEpoch: 8, components: {dns: 'verified'}, guardState: 'unchanged', rollback: 'not_required', nextAction: 'none', failure: null};
        const gateOk = D.gateRoleConfirmation({scope: 'dns.plan', confirmed: true, hasRecovery: true, recoveryVerified: true, receipt: okRec, expectedRequestId: 'UG2'});
        assert.equal(gateOk.ok, true);
        assert.equal(gateOk.persisted, true);

        // Null-safety when Fss4Change / Fss4Txn are absent.
        const nullBox = {Fss4Change: null, Fss4Txn: null};
        vm.runInNewContext(fs.readFileSync(DRAFTS_JS, 'utf8'), nullBox, {filename: 'null-deps-drafts.js'});
        const sNull = nullBox.Fss4Drafts.createDraftSession({schema: 2, kv: makeRichKv(2), epoch: Object.assign({}, EPOCH12)});
        sNull.setFieldDraft('ss_basic_dns_plan', '2');
        const vmNull = sNull.getConfirmViewModel('apply');
        assert.deepEqual(Array.from(vmNull.effects), ['reload_dns', 'verify_udp_tcp', 'verify_query']);
        assert.equal(nullBox.Fss4Drafts.gateRoleConfirmation({scope: 'dns.plan', confirmed: true, hasRecovery: true, recoveryVerified: true}).code, 'RECEIPT_UNVERIFIED');
    }

    assert.deepEqual(D.OPEN_WRITE_SCOPES, ['dns.plan']);
    console.log('fss4_drafts.js: all assertions passed' + (USE_BB_SHELL ? ' (busybox ash bridge)' : '') + (USE_APPLETS ? ' (applets)' : ''));
}

function ssSysKey(schema) { return schema === 2 ? 'fss_node_current' : 'ssconf_basic_node'; }

// Issue #310 PR1 session / runTransaction contract block (public seams only; production untouched).
// Env switches: FSS4_UX_FLOW_PR1_ONLY=1 runs only PR1 cases; FSS4_UX_FLOW_BASELINE_ONLY=1 runs only pre-existing checks.
function pr1PurePreviewEnvelope(m) {
    const digest = 'a'.repeat(60) + String(m.data.baseRevision).padStart(4, '0');
    return {v: 1, method: 'change.preview', kind: 'response', data: {
        baseRevision: m.data.baseRevision, epoch: m.data.epoch, op: m.data.op, scope: m.data.scope, changes: m.data.changes,
        planId: 'P' + digest, inputDigest: digest,
        effects: m.data.op === 'save' ? [] : ['reload_dns', 'verify_udp_tcp', 'verify_query'],
        untouched: ['nodes', 'fallback', 'profiles', 'businessIPv6'],
        snapshotId: 'R12', expiresAt: null, ttlSec: 300,
    }};
}

function pr1BaseSession(extra) {
    const kv = makeRichKv(2);
    return D.createDraftSession(Object.assign({
        schema: 2, kv, loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
        baseRevision: 12, savedRevision: 12, loadedRevision: 12,
        transport: 'http', capabilities: GOOD_CAPS,
        send: () => { throw new Error('unexpected send in local-only case'); },
    }, extra || {}));
}

function pr1SessionConsistentUserView(s, cvOp) {
    assert.equal(typeof s.getUserStatusView, 'function', 'public session.getUserStatusView() is required');
    const uv = s.getUserStatusView();
    const barUv = s.getBottomBarModel().userView;
    assert.ok(barUv && typeof barUv === 'object', 'getBottomBarModel().userView must be present');
    for (const key of ['state', 'message', 'primaryAction', 'secondaryActions', 'riskConfirmation']) {
        assert.deepEqual(barUv[key], uv[key], `single userView mismatch between session and bottom bar on ${key}`);
    }
    const cv = s.getConfirmViewModel(cvOp === undefined ? 'apply' : cvOp);
    assert.ok(cv.userView && cv.userView.state === uv.state, 'getConfirmViewModel().userView must share single session state');
    return uv;
}

function pr1BuildPr1DraftCases(H, fixture) {
    const A = fixture.actions;
    const C = fixture.copy;
    const manualQueryIds = fixture.actionIds.manualQuery;
    const cases = [];

    cases.push({
        id: 'pr1-green-bottombar-clean-applySaved-hidden',
        fn: () => {
            const s = pr1BaseSession();
            const bar = s.getBottomBarModel();
            assert.equal(bar.count, 0);
            assert.equal(bar.readOnly, true);
            assert.equal(bar.buttons.applySaved.visible, false);
            assert.equal(bar.buttons.previewApply.enabled, false);
        },
    });

    cases.push({
        id: 'pr1-session-clean-and-unverified-no-load-actions',
        fn: () => {
            const sClean = pr1BaseSession();
            const uvClean = pr1SessionConsistentUserView(sClean, 'apply');
            assert.equal(uvClean.state, 'clean');
            assert.ok([C.clean, C.cleanUnverified].includes(uvClean.message), `clean message: ${uvClean.message}`);
            assert.equal(uvClean.primaryAction.id, A.viewPlan.id);
            assert.equal(H.countLoadSavedActions(uvClean, fixture), 0);

            const sUnk = pr1BaseSession({loadedRevision: null, epoch: Object.assign({}, EPOCH12, {loadedRevision: null})});
            const uvUnk = pr1SessionConsistentUserView(sUnk, 'apply');
            H.assertUserView(uvUnk, {
                state: 'clean', message: C.cleanUnverified, primaryAction: A.viewPlan,
                loadSavedCount: 0, autoQuery: false, manualQueryRequired: false,
            }, fixture);
            assert.equal(sUnk.getBottomBarModel().buttons.applySaved.visible, false);
        },
    });

    cases.push({
        id: 'pr1-bottombar-applySaved-hidden-when-loaded-unverified',
        fn: () => {
            const kv = makeRichKv(2);
            kv.ss_basic_dns_plan = '2';
            const s = pr1BaseSession({kv, loadedKv: {ss_basic_dns_plan: '1'}, loadedRevision: null, epoch: Object.assign({}, EPOCH12, {loadedRevision: null, savedRevision: 13}), savedRevision: 13, baseRevision: 13});
            assert.equal(s.getDraftCount(), 0);
            assert.equal(s.getBottomBarModel().buttons.applySaved.visible, false,
                'unverified loadedRevision=null must not offer apply/load-saved action without explicit save-only or trusted diff');
        },
    });

    cases.push({
        id: 'pr1-bottombar-save-only-not-main-primary',
        fn: () => {
            const s = pr1BaseSession();
            s.setFieldDraft('ss_basic_dns_plan', '2');
            const btn = s.getBottomBarModel().buttons.saveDns;
            assert.ok(!btn.visible || /不应用到运行/.test(btn.label),
                '仅保存 must be secondary menu item with 不应用到运行 label, or hidden from main bar');
        },
    });

    cases.push({
        id: 'pr1-session-editing-normal-one-primary-copy',
        fn: () => {
            const s = pr1BaseSession();
            s.setFieldDraft('ss_basic_dns_plan', '2');
            const uv = pr1SessionConsistentUserView(s, 'apply');
            H.assertUserView(uv, {
                state: 'editing', message: '1 项待生效，尚未改变流量',
                primaryAction: A.saveAndApply,
                mustSecondaryActions: [A.discard, A.saveOnlySecondary],
                riskRequired: false, loadSavedCount: 0, autoQuery: false,
            }, fixture);
            assert.equal(s.getDraftCount(), 1);
        },
    });

    cases.push({
        id: 'pr1-session-full-restart-risk-and-zero-write',
        fn: () => {
            const s = pr1BaseSession();
            s.setFieldDraft('ss_basic_node_ipv4_only', '1');
            assert.equal(s.getConfirmViewModel('apply').requiresFullRestartConfirm, true, 'existing full_restart gate intact');
            assert.equal(s.getStats().requests['change.confirm'], 0);
            const uv = pr1SessionConsistentUserView(s, 'apply');
            H.assertUserView(uv, {
                state: 'editing', primaryAction: A.saveAndApply,
                riskRequired: true, riskImpact: fixture.risk.fullRestartImpact,
                extraForbiddenStrings: ['full_restart'], loadSavedCount: 0,
            }, fixture);
        },
    });

    cases.push({
        id: 'pr1-runTransaction-explicit-save-only-then-pure-apply',
        fn: async () => {
            const b = makeBridge('pr1_save_then_apply', 2);
            const s = sessionFor(b);
            s.setFieldDraft('ss_basic_dns_plan', '2');
            const rSave = await s.runTransaction('save');
            assert.equal(rSave.ok, true, JSON.stringify(rSave));
            assert.equal(rSave.receipt.state, 'saved_only');
            assert.equal(rSave.receipt.savedRevision, 13);
            assert.equal(rSave.receipt.loadedRevision, 12);
            assert.equal(b.readRuntime(), null, 'explicit save-only must not reload');
            assert.equal(b.executor().businessWrites, 1);
            assert.equal(b.readStore().loadedKv.ss_basic_dns_plan, '1', 'save-only must not auto-apply');
            assertOnlyDnsDiff(b.initialKv, b.readStore().kv);

            assert.equal(typeof s.getUserStatusView, 'function', 'public session.getUserStatusView() is required');
            H.assertUserView(s.getUserStatusView(), {
                state: 'saved_only', message: C.savedOnly, primaryAction: A.applySaved,
                loadSavedCount: 1, autoQuery: false, manualQueryRequired: false,
            }, fixture);
            H.assertUserView(rSave.view && rSave.view.userView, {
                state: 'saved_only', message: C.savedOnly, primaryAction: A.applySaved,
                loadSavedCount: 1, autoQuery: false,
            }, fixture, {receipt: rSave.receipt});
            assert.equal(s.getBottomBarModel().buttons.applySaved.visible, true, 'explicit save-only result allows apply entry');

            const rAp = await s.runTransaction('apply', {keys: []});
            assert.equal(rAp.ok, true, JSON.stringify(rAp));
            assert.equal(rAp.receipt.state, 'loaded');
            assert.equal(rAp.receipt.savedRevision, 13, 'pure apply must not bump savedRevision');
            assert.equal(rAp.receipt.loadedRevision, 13);
            const lastPreviewRaw = b.transportWires.http.concat(b.transportWires.ws)
                .map(w => JSON.parse(w)).filter(m => m.method === 'change.preview').pop();
            assert.deepEqual(lastPreviewRaw.data.changes, [], 'apply already-saved version must preview changes=[]');
            assert.equal(b.executor().businessWrites, 1, 'pure apply must add zero business writes');
            assert.equal(b.executor().runs, 2);
            assert.equal(typeof s.getUserStatusView, 'function', 'public session.getUserStatusView() is required');
            H.assertUserView(s.getUserStatusView(), {
                state: 'success', message: C.success, primaryAction: A.viewResult,
                forbidActionIds: manualQueryIds, loadSavedCount: 0, manualQueryRequired: false, autoQuery: false,
            }, fixture);
            H.assertUserView(rAp.view && rAp.view.userView, {
                state: 'success', message: C.success, primaryAction: A.viewResult,
                forbidActionIds: manualQueryIds, loadSavedCount: 0,
            }, fixture, {receipt: rAp.receipt});
            assertNoSecretsInBridge(b);
        },
    });

    cases.push({
        id: 'pr1-runTransaction-async-polls-original-id-no-manual-query',
        fn: async () => {
            const sim = {savedRev: 12, loadedRev: 12, runEpoch: 7, dns: '1', kvDns: '1', confirms: 0, qids: [], ev: null};
            function rec(rid, state, over) {
                return Object.assign({
                    requestId: rid, state, savedRevision: sim.savedRev, loadedRevision: sim.loadedRev, bootId: 'B1', wanEpoch: 4, runEpoch: sim.runEpoch,
                    components: state === 'loaded' ? {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'} : {dns: 'pending'},
                    guardState: 'unchanged', rollback: 'not_required',
                    nextAction: state === 'loaded' ? 'none' : 'query', failure: null,
                }, over || {});
            }
            const send = (raw, meta) => {
                const m = JSON.parse(raw);
                if (m.method === 'change.preview') return JSON.stringify(pr1PurePreviewEnvelope(m));
                if (m.method === 'change.confirm') {
                    sim.confirms += 1;
                    const rid = m.data.requestId;
                    sim.tasks = sim.tasks || {};
                    sim.tasks[rid] = 0;
                    return JSON.stringify({v: 1, method: 'change.confirm', kind: 'response', data: rec(rid, 'accepted')});
                }
                if (m.method === 'change.query') {
                    const rid = m.data.requestId;
                    sim.qids.push(rid);
                    const step = (sim.tasks[rid] || 0) + 1;
                    sim.tasks[rid] = step;
                    if (step === 1) return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: rec(rid, 'accepted', {savedRevision: 13})});
                    if (step === 2) return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: rec(rid, 'loading', {savedRevision: 13, loadedRevision: 12})});
                    sim.savedRev = 13; sim.loadedRev = 13; sim.runEpoch = 8; sim.dns = '2'; sim.kvDns = '2';
                    sim.ev = {dnsPlan: '2', savedRevision: 13, loadedRevision: 13, runEpoch: 8, lastRequestId: rid, bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'};
                    return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: rec(rid, 'loaded')});
                }
                throw new Error('unexpected method ' + m.method);
            };
            const s = D.createDraftSession({
                schema: 2, kv: Object.assign({}, makeRichKv(2)), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
                baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: GOOD_CAPS,
                send, readLiveKv: () => Object.assign(makeRichKv(2), {ss_basic_dns_plan: sim.kvDns}), readRuntimeEvidence: () => sim.ev,
            });
            s.setFieldDraft('ss_basic_dns_plan', '2');
            let externalManualQueries = 0;
            const origQuery = s.queryOriginal;
            s.queryOriginal = function(qo) { externalManualQueries += 1; return origQuery(qo); };
            const res = await s.runTransaction('apply', {requestId: 'U_PR1_ASYNC1'});
            assert.equal(externalManualQueries, 0, 'user made 0 manual query calls');
            assert.equal(sim.confirms, 1, 'change.confirm executed exactly once, never re-dispatched');
            assert.equal(s.getStats().requests['change.confirm'], 1);
            assert.equal(res.ok, true, 'runTransaction must auto-poll original task to terminal state: ' + JSON.stringify({state: res.state, code: res.code}));
            assert.equal(res.receipt.state, 'loaded');
            assert.equal(res.loadedVerified, true);
            assert.ok(sim.qids.length >= 3 && sim.qids.every(id => id === 'U_PR1_ASYNC1'), 'all queries target original requestId');
            assert.equal(typeof s.getUserStatusView, 'function', 'public session.getUserStatusView() is required');
            assert.equal(H.countManualQueryActions(s.getUserStatusView(), fixture), 0, 'terminal userView has 0 manual query actions');
            H.assertUserView(s.getUserStatusView(), {
                state: 'success', message: C.success, primaryAction: A.viewResult,
                forbidActionIds: manualQueryIds, loadSavedCount: 0, manualQueryRequired: false,
            }, fixture);
            H.assertUserView(res.view && res.view.userView, {
                state: 'success', message: C.success, primaryAction: A.viewResult,
                forbidActionIds: manualQueryIds, loadSavedCount: 0,
            }, fixture, {receipt: res.receipt});
        },
    });

    cases.push({
        id: 'pr1-session-conflict-keeps-draft-and-clean-user-view',
        fn: async () => {
            let businessWrites = 0;
            const send = (raw, meta) => {
                const m = JSON.parse(raw);
                if (m.method === 'change.preview') return JSON.stringify(pr1PurePreviewEnvelope(m));
                if (m.method === 'change.confirm') {
                    return JSON.stringify({v: 1, method: 'change.confirm', kind: 'error', data: {
                        code: 'CONFLICT', path: 'baseRevision', retry: 'preview', writes: 0,
                        requestId: m.data.requestId, expected: '13', observed: '12',
                    }});
                }
                return JSON.stringify({v: 1, method: 'change.query', kind: 'error', data: {
                    code: 'RECEIPT_UNAVAILABLE', path: 'requestId', retry: 'query', writes: null, requestId: m.data.requestId, expected: null, observed: null,
                }});
            };
            const s = D.createDraftSession({
                schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
                baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: GOOD_CAPS,
                send, readLiveKv: () => Object.assign(makeRichKv(2), {ss_basic_dns_plan: '3'}),
            });
            s.setFieldDraft('ss_basic_dns_plan', '2');
            const r = await s.runTransaction('apply', {requestId: 'U_PR1_CONF1'});
            assert.equal(r.code, 'CONFLICT');
            assert.equal(r.draftKept, true);
            assert.equal(r.conflictDiffs.length >= 1, true, 'existing itemized conflict diffs preserved');
            assert.equal(s.getDraftCount(), 1, 'draft must survive CONFLICT');
            assert.equal(businessWrites, 0);
            assert.equal(s.getStats().requests['change.confirm'], 1, 'no auto confirm retry on conflict');
            const uv = pr1SessionConsistentUserView(s, 'apply');
            H.assertUserView(uv, {
                state: 'conflict', message: C.conflict, primaryAction: A.repreview,
                loadSavedCount: 0, autoQuery: false, draftKept: true, extraForbiddenStrings: ['baseRevision'],
            }, fixture);
            H.assertUserView(r.view && r.view.userView, {
                state: 'conflict', message: C.conflict, primaryAction: A.repreview,
                loadSavedCount: 0, extraForbiddenStrings: ['CONFLICT'],
            }, fixture, {faultData: r.fault});
        },
    });

    cases.push({
        id: 'pr1-runTransaction-disconnect-queries-original-once',
        fn: async () => {
            const sim = {confirmSends: 0, queries: [], done: false, runEpoch: 7, ev: null};
            const send = (raw, meta) => {
                const m = JSON.parse(raw);
                if (m.method === 'change.preview') return JSON.stringify(pr1PurePreviewEnvelope(m));
                if (m.method === 'change.confirm') {
                    sim.confirmSends += 1;
                    sim.done = true;
                    sim.runEpoch = 8;
                    sim.ev = {dnsPlan: '2', savedRevision: 13, loadedRevision: 13, runEpoch: 8, lastRequestId: m.data.requestId, bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'};
                    // Commit happened on server, but reply lost on transport:
                    return JSON.stringify({v: 1, method: 'change.confirm', kind: 'error', data: {
                        code: 'TRANSPORT_UNAVAILABLE', path: 'transport', retry: 'query', writes: null,
                        requestId: m.data.requestId, expected: null, observed: null,
                    }});
                }
                if (m.method === 'change.query') {
                    sim.queries.push(m.data.requestId);
                    return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: {
                        requestId: m.data.requestId, state: sim.done ? 'loaded' : 'accepted', savedRevision: 13, loadedRevision: 13,
                        bootId: 'B1', wanEpoch: 4, runEpoch: 8,
                        components: {dns: 'verified', udp: 'verified', tcp: 'verified', query: 'verified'},
                        guardState: 'unchanged', rollback: 'not_required', nextAction: 'none', failure: null,
                    }});
                }
                throw new Error('unexpected method');
            };
            const s = D.createDraftSession({
                schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
                baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: GOOD_CAPS,
                send, readLiveKv: () => Object.assign(makeRichKv(2), {ss_basic_dns_plan: sim.done ? '2' : '1'}), readRuntimeEvidence: () => sim.ev,
            });
            s.setFieldDraft('ss_basic_dns_plan', '2');
            const res = await s.runTransaction('apply', {requestId: 'U_PR1_DROP1'});
            assert.equal(sim.confirmSends, 1, 'disconnect never auto re-sends change.confirm');
            assert.equal(s.getStats().requests['change.confirm'], 1);
            assert.ok(sim.queries.length >= 1 && sim.queries.every(id => id === 'U_PR1_DROP1'), 'queries use original requestId');
            assert.equal(res.receipt.state, 'loaded');
            assert.equal(res.loadedVerified, true);
            assert.equal(typeof s.getUserStatusView, 'function', 'public session.getUserStatusView() is required');
            H.assertUserView(s.getUserStatusView(), {
                state: 'success', message: C.success, primaryAction: A.viewResult,
                forbidActionIds: manualQueryIds, loadSavedCount: 0, manualQueryRequired: false,
            }, fixture);
            H.assertUserView(res.view && res.view.userView, {
                state: 'success', message: C.success, primaryAction: A.viewResult,
                forbidActionIds: manualQueryIds, loadSavedCount: 0,
            }, fixture, {receipt: res.receipt});
        },
    });

    cases.push({
        id: 'pr2-review-runTransaction-save-queries-original-readback',
        fn: async () => {
            const b = makeBridge('pr2_save_query_readback', 2);
            const s = sessionFor(b);
            s.setFieldDraft('ss_basic_dns_plan', '2');
            const rSave = await s.runTransaction('save', {requestId: 'U_PR2_SAVE_Q', pollIntervalMs: 1});
            assert.equal(rSave.ok, true, JSON.stringify(rSave));
            assert.equal(rSave.receipt.state, 'saved_only');
            assert.equal(rSave.confirmState, 'saved_only');
            assert.equal(rSave.expectedState, 'saved_only');
            assert.equal(rSave.queryState, 'saved_only', 'save-only must read back via change.query and report queryState=saved_only');
            assert.ok(rSave.pollCount >= 1, 'pollOriginal performed at least one query');

            const wires = b.transportWires.http.concat(b.transportWires.ws).map(w => JSON.parse(w));
            const confirmIdx = wires.findIndex(m => m.method === 'change.confirm');
            const confirmWires = wires.filter(m => m.method === 'change.confirm');
            const queryWires = wires.filter(m => m.method === 'change.query');
            assert.equal(confirmWires.length, 1, 'change.confirm sent exactly once');
            assert.ok(queryWires.length >= 1, 'at least one change.query after confirm');
            assert.ok(wires.findIndex(m => m.method === 'change.query') > confirmIdx, 'query happens after confirm');
            for (const q of queryWires) assert.equal(q.data.requestId, confirmWires[0].data.requestId, 'query uses original requestId');

            assert.equal(b.readRuntime(), null, 'save-only readback must not trigger reload');
            assert.equal(b.readStore().loadedKv.ss_basic_dns_plan, '1', 'runtime loadedKv unchanged by save-only');
            assert.equal(b.executor().businessWrites, 1, 'no extra business write from query readback');
            assert.equal(b.executor().runs, 1, 'no apply/reload executor run from save-only');
            assert.equal(s.getBottomBarModel().buttons.applySaved.visible, true, 'confirmed saved_only readback offers single apply_saved');
            H.assertUserView(s.getUserStatusView(), {
                state: 'saved_only', message: C.savedOnly, primaryAction: A.applySaved, loadSavedCount: 1,
            }, fixture);
            H.assertUserView(rSave.view && rSave.view.userView, {
                state: 'saved_only', message: C.savedOnly, primaryAction: A.applySaved, loadSavedCount: 1,
            }, fixture, {receipt: rSave.receipt});
        },
    });

    cases.push({
        id: 'pr2-review-session-clean-runtime-evidence-not-version-equality',
        fn: () => {
            const sNoReader = pr1BaseSession();
            const uv0 = pr1SessionConsistentUserView(sNoReader, 'apply');
            assert.equal(uv0.state, 'clean');
            assert.equal(uv0.message, C.cleanUnverified, 'version equality without runtime evidence reader must not claim verified clean');
            assert.equal(H.countLoadSavedActions(uv0, fixture), 0);
            assert.equal(sNoReader.getBottomBarModel().buttons.applySaved.visible, false);

            const badEvSessions = [
                {dnsPlan: '1', savedRevision: 12, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, verified: false, udp: 'verified', tcp: 'verified', query: 'verified'},
                {dnsPlan: '1', savedRevision: 12, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'pending', query: 'verified'},
                {dnsPlan: '1', savedRevision: 11, loadedRevision: 11, runEpoch: 7, bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'},
            ];
            for (const ev of badEvSessions) {
                const s = pr1BaseSession({readRuntimeEvidence: () => ev});
                assert.equal(s.getUserStatusView().message, C.cleanUnverified, 'incomplete/mismatched runtime evidence must stay unverified: ' + JSON.stringify(ev));
            }
            const sGoodEv = pr1BaseSession({
                readRuntimeEvidence: () => ({dnsPlan: '1', savedRevision: 12, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, verified: true, udp: 'verified', tcp: 'verified', query: 'verified'}),
            });
            assert.equal(sGoodEv.getUserStatusView().state, 'clean');
            assert.equal(sGoodEv.getUserStatusView().message, C.clean, 'real verified runtime evidence allows verified clean copy');
        },
    });

    cases.push({
        id: 'pr2-review-session-old-running-untrusted-no-apply-saved',
        fn: async () => {
            const variants = [
                {savedRevision: 12, loadedRevision: 12, wantApply: false},
                {savedRevision: 13, loadedRevision: null, wantApply: false},
                {savedRevision: 13, loadedRevision: 12, wantApply: true},
            ];
            for (const v of variants) {
                const send = (raw) => {
                    const m = JSON.parse(raw);
                    if (m.method === 'change.preview') return JSON.stringify(pr1PurePreviewEnvelope(m));
                    assert.equal(m.method, 'change.query');
                    return JSON.stringify({v: 1, method: 'change.query', kind: 'response', data: {
                        requestId: m.data.requestId, state: 'old_running', savedRevision: v.savedRevision, loadedRevision: v.loadedRevision,
                        bootId: 'B1', wanEpoch: 4, runEpoch: 7, components: {dns: 'pending'},
                        guardState: 'unchanged', rollback: 'not_required', nextAction: 'apply', failure: null,
                    }});
                };
                const s = D.createDraftSession({
                    schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
                    baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: GOOD_CAPS, send,
                });
                s.setFieldDraft('ss_basic_dns_plan', '2');
                const pv = await s.preview('apply', {requestId: 'U_OR_SESS_1'});
                assert.equal(pv.ok, true);
                s.discardAll({confirmed: true});
                assert.equal(s.getDraftCount(), 0);
                const qr = await s.queryOriginal({requestId: 'U_OR_SESS_1'});
                assert.equal(qr.state, 'old_running');
                assert.equal(s.getLastReceipt().state, 'old_running');
                const uv = s.getUserStatusView();
                if (v.wantApply) {
                    assert.equal(H.countLoadSavedActions(uv, fixture), 1);
                    assert.equal(s.getBottomBarModel().buttons.applySaved.visible, true);
                } else {
                    assert.equal(H.countLoadSavedActions(uv, fixture), 0, 'session old_running without trusted diff must offer 0 apply_saved');
                    assert.equal(s.getBottomBarModel().buttons.applySaved.visible, false, 'bottomBar applySaved must be hidden');
                    assert.notEqual(uv.primaryAction.id, 'apply_saved');
                }
            }
        },
    });

    cases.push({
        id: 'pr311-review-pollOriginal-stops-on-permanent-fault-and-handles-reject',
        fn: async () => {
            for (const permCode of ['SCOPE_DENIED', 'FORBIDDEN', 'UNKNOWN_RECONCILE_REQUIRED']) {
                let calls = 0;
                const s = D.createDraftSession({
                    schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
                    baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: GOOD_CAPS,
                    send: (raw) => {
                        const m = JSON.parse(raw);
                        assert.equal(m.method, 'change.query');
                        calls += 1;
                        return JSON.stringify({v: 1, method: 'change.query', kind: 'error', data: {
                            requestId: m.data.requestId, code: permCode, path: 'scope', retry: 'repair', writes: 0, expected: null, observed: null,
                        }});
                    },
                });
                const updates = [];
                const out = await s.pollOriginal('U_PERM_' + permCode, {
                    maxPolls: 5, pollIntervalMs: 1, maxDurationMs: 2000,
                    onUpdate: u => updates.push(u),
                });
                assert.equal(calls, 1, `${permCode} must terminate after 1 poll without looping to maxPolls`);
                assert.equal(out.pollCount, 1);
                assert.notEqual(out.pollTimedOut, true);
                assert.equal(out.ok, false);
                assert.equal(out.code, permCode);
                assert.equal(updates.length, 1, 'terminal poll notifies once without double buildPollOutput');
            }

            // Async rejection from queryFn is caught cleanly; transient fault does not mutate phase='unknown' mid-poll; cancelToken.cancel() stops sleep immediately.
            let n = 0;
            const phasesDuringInterim = [];
            const sAsync = D.createDraftSession({
                schema: 2, kv: makeRichKv(2), loadedKv: {ss_basic_dns_plan: '1'}, epoch: Object.assign({}, EPOCH12),
                baseRevision: 12, savedRevision: 12, loadedRevision: 12, transport: 'http', capabilities: GOOD_CAPS,
                send: () => { throw new Error('unused'); },
            });
            const token = {cancelled: false};
            const pRes = sAsync.pollOriginal('U_ASYNC_1', {
                maxPolls: 5, pollIntervalMs: 5000, maxDurationMs: 20000, cancelToken: token,
                queryFn: async () => {
                    n += 1;
                    if (n === 1) throw new Error('simulated async rejection');
                    return {ok: false, kind: 'fault', code: 'TRANSPORT_UNAVAILABLE'};
                },
                onUpdate: () => {
                    phasesDuringInterim.push(sAsync.getPhase());
                    if (n === 1 && typeof token.cancel === 'function') token.cancel();
                    else if (n === 1) setTimeout(() => { if (typeof token.cancel === 'function') token.cancel(); else token.cancelled = true; }, 5);
                },
            });
            const t0 = Date.now();
            const outAsync = await pRes;
            assert.equal(outAsync.pollCancelled, true, 'cancelToken cancels sleep cleanly');
            assert.ok(Date.now() - t0 < 2000, 'cancelToken.cancel() wakes sleep immediately instead of waiting 5000ms');
            assert.notEqual(phasesDuringInterim[0], 'unknown', 'intermediate transient poll fault must not mutate session phase to unknown before poll finishes');

            // reconcile({confirmed: true}) clears stale lastReceipt/lastReceiptView so confirmView is clean.
            const recOk = sAsync.reconcile({confirmed: true});
            assert.equal(recOk.ok, true);
            assert.equal(sAsync.getLastReceipt(), null, 'reconcile clears stale lastReceipt');
            assert.equal(sAsync.getConfirmViewModel(null).receiptView, null, 'reconcile clears stale receiptView');
        },
    });

    return cases;
}

async function runPr1UxFlowContract() {
    const H = require('./fixtures/fss4_ux_flow_pr1_helpers.js');
    const fixture = H.loadFixture();
    return H.runNamedSuite('fss4_drafts.js', pr1BuildPr1DraftCases(H, fixture), c => c.fn());
}

const PR1_ONLY = process.env.FSS4_UX_FLOW_PR1_ONLY === '1';
const BASELINE_ONLY = process.env.FSS4_UX_FLOW_BASELINE_ONLY === '1';

(async () => {
    if (!PR1_ONLY) {
        await runAll();
        console.log('BASELINE_OK tests/fss4_drafts.js all pre-existing assertions passed');
    }
    if (!BASELINE_ONLY) {
        const summary = await runPr1UxFlowContract();
        const totals = require('./fixtures/fss4_ux_flow_pr1_helpers.js').summarizeSuites([summary]);
        if (totals.red > 0) process.exitCode = 1;
    }
})().catch(e => {
    console.error('UNEXPECTED_SUITE_FAILURE', e && e.stack ? e.stack : e);
    process.exitCode = 1;
});

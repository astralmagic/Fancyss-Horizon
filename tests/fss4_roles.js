// Node tests for fancyss/res/fss4-roles.js and bridge to ss_fss4_roles.sh + #107 txn DNS minimal path (Issue #81).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MODULE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-roles.js');
const CHANGE_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-change.js');
const ROLES_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_roles.sh');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');

global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
const Change = require(CHANGE_PATH);
const F = require(MODULE_PATH);
delete global.push_data;
delete global.dummy_script;

const cleanSandbox = {Fss4Change: Change};
vm.runInNewContext(fs.readFileSync(MODULE_PATH, 'utf8'), cleanSandbox, {filename: MODULE_PATH});
assert.ok(cleanSandbox.Fss4Roles && typeof cleanSandbox.Fss4Roles.createRoleSession === 'function');

const EPOCH = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
const SECRETS = ['JS-Plain-Password-7788', 'https://sub.js.invalid/link?token=tok_secret_js81', 'uuid-js-secret-81'];
const GOOD_CAPS = {authenticated: true, sameOrigin: true, opaqueHandle: true, queryableResponse: true, prewriteIsolated: true};

function b64(obj) {
    const raw = typeof obj === 'string' ? obj : JSON.stringify(obj);
    return Buffer.from(raw, 'utf8').toString('base64');
}
function b64Json(str) { return JSON.parse(Buffer.from(str, 'base64').toString('utf8')); }
function posix(p) { return String(p).replace(/\\/g, '/'); }
function which(cmd) {
    const p = spawnSync('sh', ['-c', 'command -v "$1"', 'sh', cmd], {encoding: 'utf8'});
    assert.equal(p.status, 0, `missing command ${cmd}`);
    return p.stdout.trim();
}

const JQ = process.env.FSS4_JQ_BIN || process.env.FSS4_TEST_JQ || which('jq');
const BB = process.env.FSS_TEST_BUSYBOX || '';
const USE_BB_BRIDGE = Boolean(BB && process.env.FSS4_ROLES_JS_BUSYBOX === '1');
const USE_APPLETS = process.env.FSS4_BUSYBOX_APPLETS === '1';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-roles-js-'));
process.on('exit', () => { try { fs.rmSync(tmpRoot, {recursive: true, force: true}); } catch (e) {} });
fs.chmodSync(tmpRoot, 0o700);
const tmpDir = path.join(tmpRoot, 'tmp');
fs.mkdirSync(tmpDir, {mode: 0o700});

const appletDir = path.join(tmpRoot, 'applets');
if (USE_APPLETS) {
    assert.ok(BB, 'applet mode requires FSS_TEST_BUSYBOX');
    fs.mkdirSync(appletDir, {recursive: true});
    for (const name of ['sha256sum', 'awk', 'mktemp', 'cat', 'chmod', 'rm', 'mkdir', 'cp', 'mv', 'tr', 'sed', 'sort', 'wc', 'sync', 'head']) {
        fs.symlinkSync(BB, path.join(appletDir, name));
    }
}
const SHA_BIN = USE_APPLETS ? path.join(appletDir, 'sha256sum') : (process.env.FSS4_SHA256SUM_BIN || which('sha256sum'));

const spiesLog = path.join(tmpRoot, 'spies.log');
fs.writeFileSync(spiesLog, '');
const shimsBin = path.join(tmpRoot, 'bin');
fs.mkdirSync(shimsBin);
for (const name of ['service', 'crontab', 'cru', 'dummy_script.sh', 'node-tool', 'logger', 'ssconfig.sh', 'systemctl']) {
    const p = path.join(shimsBin, name);
    fs.writeFileSync(p, `#!/bin/sh\nprintf '%s %s\\n' "${name}" "$*" >> "${posix(spiesLog)}"\nexit 0\n`, {mode: 0o755});
}
// dbus spy: roles KV-file mode and txn must never touch dbus; roles edition uses dedicated mock if invoked (not here).
const dbusSpy = path.join(shimsBin, 'dbus');
fs.writeFileSync(dbusSpy, `#!/bin/sh\nprintf 'dbus %s %s\\n' "\${1:-}" "\${2:-}" >> "${posix(spiesLog)}"\nexit 9\n`, {mode: 0o755});

function shellPrefix() {
    return USE_BB_BRIDGE ? [BB, 'ash'] : ['sh'];
}
function baseEnv(extra) {
    const pathParts = [shimsBin];
    if (USE_APPLETS) pathParts.push(appletDir);
    pathParts.push('/usr/bin:/bin');
    return Object.assign({
        PATH: pathParts.join(':'),
        TMPDIR: posix(tmpDir),
        LC_ALL: 'C',
        FSS4_JQ_BIN: JQ,
        FSS4_SHA256SUM_BIN: SHA_BIN,
    }, extra || {});
}
function assertNoSecrets(raw) {
    for (const s of SECRETS) assert.ok(!String(raw).includes(s), `secret leaked: ${s}`);
}
function assertSpiesClean() {
    assert.equal(fs.readFileSync(spiesLog, 'utf8'), '', 'forbidden command/dbus spy invoked');
}

function makeNode(loc, ident, type, mode, extra) {
    const d = {type: String(type), name: `Node${loc}`, _identity: ident, _id: String(loc), _profile_id: 'A', password: SECRETS[0], port: '443'};
    if (mode !== undefined) d.mode = mode;
    if (extra) Object.assign(d, extra);
    return d;
}
function makeKv(schema, nodes, rules, extra) {
    const kv = {
        fss_data_schema: String(schema),
        ss_basic_shunt_rules: b64(rules),
        ss_basic_dns_plan: '1',
        ss_basic_shunt_ingress_mode: '2',
        ss_basic_shunt_default_dialer_node: 'NONE',
    };
    if (schema === 2) {
        kv.fss_node_order = nodes.map(n => n._id).join(',');
        for (const n of nodes) kv[`fss_node_${n._id}`] = b64(n);
    } else {
        for (const n of nodes) {
            for (const k of Object.keys(n)) {
                if (k === '_id' || k === '_profile_id') continue;
                kv[`ssconf_basic_${k}_${n._id}`] = k === 'password' ? b64(String(n[k])) : String(n[k]);
            }
        }
    }
    return Object.assign(kv, extra);
}

function rolesBase(schema) {
    return {schema, edition: 'full', view: 'saved', snapshotId: 'R12', epoch: Object.assign({}, EPOCH)};
}

function runRolesShell(method, data, kv, extraEnv) {
    const kvPath = path.join(tmpDir, `kv_${Math.random().toString(16).slice(2)}.json`);
    if (kv) fs.writeFileSync(kvPath, JSON.stringify(kv));
    const env = baseEnv(Object.assign({}, kv ? {FSS4_KV_FILE: posix(kvPath)} : {}, extraEnv || {}));
    const cmd = [...shellPrefix(), ROLES_SH, method];
    const p = spawnSync(cmd[0], cmd.slice(1), {input: JSON.stringify({v: 1, method, kind: 'request', data}), encoding: 'utf8', env, timeout: 120000});
    assert.equal(p.status, 0, `roles shell rc=${p.status} stderr=${p.stderr} stdout=${p.stdout}`);
    assert.equal(p.stderr, '');
    assertSpiesClean();
    assertNoSecrets(p.stdout);
    return JSON.parse(p.stdout);
}

function shellPure(filter, inputObj) {
    const inPath = path.join(tmpDir, `pin_${Math.random().toString(16).slice(2)}.json`);
    const outPath = path.join(tmpDir, `pout_${Math.random().toString(16).slice(2)}.json`);
    fs.writeFileSync(inPath, JSON.stringify(inputObj));
    const env = baseEnv();
    const pre = shellPrefix();
    const p = spawnSync(pre[0], [...pre.slice(1), '-c', '. "$1" && fss4_roles_pure_to "$2" "$3" "$4"', 'sh', ROLES_SH, filter, posix(inPath), posix(outPath)], {env, encoding: 'utf8', timeout: 120000});
    assert.equal(p.status, 0, `pure failed: ${p.stderr}`);
    assertSpiesClean();
    return JSON.parse(fs.readFileSync(outPath, 'utf8'));
}

function makeRichFixture(schema, nodeTypeFirst) {
    const tA = nodeTypeFirst || 0;
    const nodes = [
        makeNode(2, 'u2', tA, '3', tA === 0 ? {ss_obfs: '0'} : {}),
        makeNode(8, 'u8', 4, '5'),
        makeNode(41, 'u41', 8, undefined),
    ];
    const rules = [
        {id: 'video', enabled: 1, target_node_id: '2', target_node_identity: 'u2', dialer_node_id: '', dialer_node_identity: '', ipv6_mode: 'node', ipv6_node_id: '41', ipv6_node_identity: 'u41', ipv6_dialer_node_id: 'NONE', remark: 'keep-rule', x_hidden: 'keep-hidden'},
        {id: 'game', enabled: 1, target_node_id: '41', target_node_identity: 'u41', dialer_node_id: '8', dialer_node_identity: 'u8', ipv6_mode: 'inherit'},
    ];
    const sysExtra = schema === 2 ? {fss_node_current: '2', fss_node_failover_backup: '8', fss_node_current_identity: 'u2', fss_node_failover_identity: 'u8'}
        : {ssconf_basic_node: '2', ss_failover_s4_3: '8', fss_node_current_identity: 'u2', fss_failover_node_identity: 'u8'};
    const kv = makeKv(schema, nodes, rules, Object.assign({
        ss_basic_mode: '7', ss_basic_shunt_ingress_mode: '2',
        ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'u2',
        ss_basic_shunt_default_dialer_node: 'NONE',
        ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_node: '41', ss_basic_proxy_ipv6_node_identity: 'u41',
        ss_basic_dns_plan: '1', ss_basic_fw_batch_restore: '1', fss4_saved_revision: '12',
    }, sysExtra));
    if (schema === 2) kv.fss_node_order = '41,2,8';
    return {kv, nodes, rules};
}

function runAll() {
    assert.equal(F.ROLES_SCOPE, 'roles.plan');
    assert.equal(F.isValidNodePreferenceMode('7'), false);
    assert.equal(F.isValidNodePreferenceMode(7), false);
    assert.equal(F.isValidNodePreferenceMode('2'), true);
    assert.deepEqual(Array.from(F.INSTALL_STAGES), ['capture', 'verify', 'stage', 'compare', 'publish']);
    assert.equal(F.targetTokenToBinding('', 'legacy'), 'legacy');
    assert.equal(F.targetTokenToBinding('DIRECT'), 'direct');
    assert.equal(F.targetTokenToBinding('NONE'), 'none');
    assert.equal(F.frontTokenToMode(''), 'inherit');
    assert.equal(F.frontTokenToMode('NONE'), 'none');
    assert.equal(F.frontTokenToMode('8'), 'fixed');

    // Transport capability gating.
    const badProbe = F.probeTransport({transport: 'http', capabilities: Object.assign({}, GOOD_CAPS, {prewriteIsolated: false})});
    assert.equal(badProbe.ok, false);
    assert.equal(badProbe.error.data.code, 'TRANSPORT_UNAVAILABLE');

    for (const schema of [1, 2]) {
        for (const firstType of [0, 4]) {
            const {kv} = makeRichFixture(schema, firstType);
            const base = rolesBase(schema);

            // 1) Read model through adapter bridging to shell (KV-file fixture mode; dbus spy proves zero dbus).
            const kvFilePath = path.join(tmpDir, `adapter_kv_${schema}_${firstType}.json`);
            fs.writeFileSync(kvFilePath, JSON.stringify(kv));
            const bridgeCalls = [];
            function bridgeSend(raw, meta) {
                bridgeCalls.push({raw, meta});
                assert.equal(meta.prewrite, false);
                const cmd = [...shellPrefix(), ROLES_SH, meta.method];
                const p = spawnSync(cmd[0], cmd.slice(1), {
                    input: raw, encoding: 'utf8',
                    env: baseEnv({FSS4_KV_FILE: posix(kvFilePath)}), timeout: 120000,
                });
                assert.equal(p.status, 0, p.stderr);
                assert.equal(p.stderr, '');
                return p.stdout;
            }
            const adapter = F.createRolesAdapter({transport: 'http', capabilities: GOOD_CAPS, send: bridgeSend});
            const readOut = adapter.readRoles(Object.assign({}, base, {focusLocator: 8}));
            assert.equal(readOut.kind, 'response', JSON.stringify(readOut));
            const model = readOut.data;
            assert.equal(model.system.locator, 2);
            assert.equal(model.focus.locator, 8);
            assert.equal(model.singleNodePreference.mode, '3');
            assert.equal(model.nodeModes.length, 3);
            const savedModelSnapshot = F.deepClone(model);
            const savedKvSnapshot = F.deepClone(kv);

            // 2) Pure JS vs shell parity for resolve and migration preview.
            const targetB = {binding: 'fixed', locator: 8, identity: 'u8'};
            const shResolve = runRolesShell('roles.resolve', Object.assign(rolesBase(schema), {target: targetB}), kv).data;
            assert.deepEqual(F.resolveAgainstSystem(model, targetB), shResolve);

            const selCases = [
                {},
                {'def|fallback|both': {binding: 'follow', locator: null, identity: null}, 'nodeMode:41': {mode: '2'}},
                {'def|fallback|both': {binding: 'fixed', locator: 8, identity: 'u8'}, 'front:def|fallback|both': {front: 'fixed', locator: 41, identity: 'u41'}, 'nodeMode:41': {mode: '3'}, singleMode: {mode: '5'}},
            ];
            for (const sel of selCases) {
                const shPv = runRolesShell('roles.migration.preview', Object.assign(rolesBase(schema), {selections: sel}), kv).data;
                const jsPv = F.migrationPreview({model, selections: sel});
                const cleanSh = Object.assign({}, shPv);
                delete cleanSh.planDigest;
                delete cleanSh.planId;
                assert.deepEqual(jsPv, cleanSh, `preview parity schema=${schema} sel=${JSON.stringify(sel)}`);
            }

            // Payload parity including rule change (base64 encoding must match jq sort_obj + @base64).
            const shModelParity = runRolesShell('roles.read', Object.assign(rolesBase(schema), {focusLocator: 8}), kv).data;
            assert.deepEqual(F.projectRoles({
                kv, metaRaw: {}, metaPresent: false, focusLocator: 8, epoch: Object.assign({}, EPOCH),
                snapshotId: 'R12', schema, edition: 'full', view: 'saved'
            }), shModelParity, `projectRoles parity schema=${schema} type=${firstType}`);
            assert.equal(F.storageDigestOf(kv), shModelParity.preserved.kvDigest);

            const selRich = {
                'sys|system|both': {binding: 'fixed', locator: 8, identity: 'u8'},
                'def|fallback|both': {binding: 'follow', locator: null, identity: null},
                'front:def|fallback|both': {front: 'none', locator: null, identity: null},
                'video|service|4': {binding: 'fixed', locator: 8, identity: 'u8'},
                'front:video|service|4': {front: 'fixed', locator: 41, identity: 'u41'},
                'nodeMode:41': {mode: '2'},
            };
            const jsPvRich = F.migrationPreview({model, selections: selRich});
            assert.equal(jsPvRich.migrationState, 'ready_to_confirm', JSON.stringify(jsPvRich.confirmBlockers));
            const shCfPure = shellPure('confirm_payload', {kv, model, preview: jsPvRich, selections: selRich});
            const jsCfPure = F.buildMigrationPayload({kv, model, preview: jsPvRich, selections: selRich});
            assert.deepEqual(jsCfPure, shCfPure, `confirm payload parity schema=${schema}`);

            // 3) Session: mode roundtrips twice for both single and shunt; SS and other protocol nodes.
            for (const recVerified of [false, true]) {
                const sess = F.createRoleSession({model, kv, focusLocator: 2, recovery: recVerified ? F.makeRecoveryDescriptor('RJ_SESS', kv) : null, initialSingleMode: '2'});
                const shuntEntry0 = sess.getShuntPlan();
                assert.equal(shuntEntry0.fallback.binding, 'fixed');
                assert.equal(shuntEntry0.fallbackFront.mode, 'none');  // NONE stays explicit none, not empty inherit

                // Fixed vs follow even when same locator (system A=2 and fixed fallback 2).
                const resolvedSame = F.resolveAgainstSystem(model, {binding: 'fixed', locator: 2, identity: 'u2'});
                assert.equal(resolvedSame.systemTarget.locator, 2);
                assert.equal(model.fallback.binding, 'fixed');
                assert.equal(model.fallback.locator, 2);

                for (let cycle = 1; cycle <= 2; cycle++) {
                    // 7 -> 2 -> select node & save local preference -> 7 (must stay 7, no jump back to 2) -> 2 restores config.
                    sess.switchMode('7');
                    assert.equal(sess.getDraftState().activePlanMode, '7');
                    sess.switchMode('2');
                    assert.equal(sess.getDraftState().activePlanMode, '2');
                    sess.beginEditor('fallback');
                    sess.selectNode(8, 'u8');
                    sess.cancelEditor();
                    assert.deepEqual(sess.getRoleDraft(), {});

                    sess.setSingleNodeLocator(8);
                    sess.setNodePreference(8, '2');
                    sess.browseNode(8);
                    assert.equal(sess.getFocus().locator, 8);
                    assert.equal(sess.getModel().system.locator, 2);  // browsing focus does not change system proxy
                    assert.equal(sess.getShuntPlan().fallback.locator, 2);

                    sess.switchMode('7');
                    assert.equal(sess.getDraftState().activePlanMode, '7');
                    assert.equal(sess.getNodePreference(8).mode, '2');
                    assert.equal(sess.getSinglePlan().nodeModes['8'], '2');
                    assert.equal(sess.getShuntPlan().fallback.locator, 2);
                    assert.equal(sess.getShuntPlan().fallbackFront.mode, 'none');
                    assert.equal(sess.getShuntPlan().rulesUnchanged, true);
                    assert.deepEqual(sess.getShuntPlan().fallback, shuntEntry0.fallback);
                    assert.deepEqual(sess.getShuntPlan().fallbackFront, shuntEntry0.fallbackFront);

                    // Shunt entry draft changes do not bleed into single plan and vice versa.
                    sess.setShuntEntryDraft('5');
                    assert.equal(sess.getSinglePlan().mode, sess.getDraftState().singleMode);
                    sess.switchMode('2');
                    assert.equal(sess.getDraftState().activePlanMode, '2');
                    assert.equal(sess.getSinglePlan().selectedNodeLocator, 8);
                    sess.setSingleMode('5');
                    assert.equal(sess.getSinglePlan().mode, '5');
                    assert.equal(sess.getDraftState().activePlanMode, '2');  // preference edit alone does not switch active scheme
                    sess.switchMode('5');
                    assert.equal(sess.getDraftState().activePlanMode, '5');
                    sess.switchMode('7');
                    assert.equal(sess.getDraftState().activePlanMode, '7');
                    sess.switchMode('5');
                    assert.equal(sess.getDraftState().activePlanMode, '5');

                    assert.deepEqual(sess.getModel(), savedModelSnapshot, 'draft operations mutated saved model');
                    assert.deepEqual(sess.getSavedKv(), savedKvSnapshot, 'draft operations mutated saved kv');
                }

                // Node mode 7 write attempts rejected.
                assert.throws(() => sess.setNodePreference(8, '7'), (e) => e.code === 'INVALID_NODE_MODE');
                assert.throws(() => sess.setSingleMode('7'), (e) => e.code === 'INVALID_NODE_MODE');
                assert.equal(sess.getNodePreference(8).mode === '7', false);

                // Focus cancel restores entry focus without touching role/system drafts.
                sess.browseNode(41);
                assert.equal(sess.getFocus().locator, 41);
                sess.cancelBrowse();
                assert.equal(sess.getFocus().locator, 2);

                // 4) First-open preview / later / cancel are read-only and never call adapter.
                const callsBefore = bridgeCalls.length;
                const pvOpen = sess.openMigrationPreview();
                assert.equal(pvOpen.writes, 0);
                assert.equal(pvOpen.businessPayload, null);
                sess.chooseMigration('nodeMode:41', {mode: '2'});
                const later = sess.laterMigration();
                assert.equal(later.state, 'later');
                assert.equal(later.writes, 0);
                const canc = sess.cancelMigration();
                assert.equal(canc.writes, 0);
                assert.deepEqual(sess.getModel(), savedModelSnapshot);
                assert.equal(bridgeCalls.length, callsBefore, 'later/cancel triggered adapter traffic');

                const confNoFlag = sess.confirmMigration({confirmed: false});
                assert.equal(confNoFlag.code, 'CONFIRMATION_REQUIRED');
                assert.equal(confNoFlag.writes, 0);

                // Confirm without recovery point refused.
                if (!recVerified) {
                    const rNoRec = sess.confirmMigration({confirmed: true});
                    assert.equal(rNoRec.code, 'NO_SNAPSHOT');
                    assert.equal(rNoRec.ok, false);
                    // Boolean recoveryVerified:true alone must never be trusted.
                    const boolOnly = F.createRoleSession({model, kv, recoveryVerified: true});
                    const rBool = boolOnly.confirmMigration({confirmed: true});
                    assert.equal(rBool.code, 'NO_SNAPSHOT');
                    // Well-formed descriptor with savedRevision 99 mismatch is CONFLICT even if caller recomputes choices.
                    const rev99 = F.makeRecoveryDescriptor('RJ99', kv);
                    rev99.savedRevision = 99;
                    const revMismatch = F.createRoleSession({model, kv, recovery: rev99}).confirmMigration({confirmed: true});
                    assert.equal(revMismatch.code, 'CONFLICT');
                    assert.equal(revMismatch.writes, 0);
                    // Wrong storageDigest is CONFLICT.
                    const digBad = F.makeRecoveryDescriptor('RJD', kv);
                    digBad.storageDigest = '0'.repeat(64);
                    assert.equal(F.createRoleSession({model, kv, recovery: digBad}).confirmMigration({confirmed: true}).code, 'CONFLICT');
                } else {
                    // Fresh choices on changed KV with old recovery descriptor -> CONFLICT (binding enforced in JS too).
                    const changedKv = Object.assign({}, kv, {ss_basic_shunt_default_node: '8'});
                    const staleRecSess = F.createRoleSession({model, kv: changedKv, recovery: F.makeRecoveryDescriptor('RJ_SESS', kv)});
                    assert.equal(staleRecSess.confirmMigration({confirmed: true}).code, 'CONFLICT');
                    // Unresolved blockers refused; explicit choices needed.
                    const rUnresolved = sess.confirmMigration({confirmed: true});
                    assert.equal(rUnresolved.ok, false);
                    assert.equal(rUnresolved.code, 'CHOICE_REQUIRED');
                    assert.equal(rUnresolved.persisted, false);

                    // nodeMode 7 choice explicitly refused with INVALID_NODE_MODE.
                    sess.chooseMigration('def|fallback|both', {binding: 'follow', locator: null, identity: null});
                    sess.chooseMigration('nodeMode:41', {mode: '7'});
                    const rMode7 = sess.confirmMigration({confirmed: true});
                    assert.equal(rMode7.ok, false);
                    assert.equal(rMode7.code, 'INVALID_NODE_MODE');

                    sess.chooseMigration('nodeMode:41', {mode: '2'});
                    const rOk = sess.confirmMigration({confirmed: true});
                    assert.equal(rOk.ok, true, JSON.stringify(rOk));
                    assert.equal(rOk.persisted, false);
                    assert.equal(rOk.writes, 0);
                    assert.equal(rOk.payload.scope, 'roles.plan');
                    assert.equal(rOk.payload.planMode, '7');  // scheme mode 7 stays separate from nodeModeChanges
                    for (const nc of rOk.payload.nodeModeChanges) assert.notEqual(nc.after, '7');
                    assert.equal(sess.getMigrationState(), 'confirmed_local');
                    // Confirming local semantics still never rewrites saved storage snapshot.
                    assert.deepEqual(sess.getModel(), savedModelSnapshot);
                    assert.deepEqual(sess.getSavedKv(), savedKvSnapshot);
                }

                // 5) Cancel B then DNS preview wire: only ss_basic_dns_plan in changes/scope (via #107 Fss4Change session).
                const sessDns = F.createRoleSession({model, kv});
                sessDns.beginEditor('system');
                sessDns.selectNode(8, 'u8');
                sessDns.cancelEditor();
                sessDns.beginEditor('fallback');
                sessDns.selectNode('FOLLOW');
                sessDns.cancelEditor();
                sessDns.browseNode(8);
                sessDns.cancelBrowse();
                sessDns.setDnsPlanDraft('2');
                const dnsReq = sessDns.buildDnsSavePreviewRequest();
                assert.equal(dnsReq.method, 'change.preview');
                assert.deepEqual(dnsReq.data.scope, ['dns.plan']);
                assert.deepEqual(dnsReq.data.changes, [{field: 'ss_basic_dns_plan', before: '1', after: '2'}]);
                const wireDns = JSON.stringify(dnsReq);
                for (const forbidden of ['fss_node_current', 'ssconf_basic_node', 'ss_basic_shunt_default_node', 'dialer', 'ss_basic_proxy_ipv6_node', 'ssconf_basic_mode']) {
                    assert.ok(!wireDns.includes(forbidden), `DNS wire carried ${forbidden}: ${wireDns}`);
                }
            }
        }
    }

    // 6. End-to-end #107 change.preview -> confirm -> query on mock store: sole business key ss_basic_dns_plan.
    for (const schema of [1, 2]) {
        for (const mode of ['3', '7']) {
            const {kv} = makeRichFixture(schema, 0);
            kv.ss_basic_mode = mode;
            const loadedKv = {'ss_basic_dns_plan': '1'};
            const storeDoc = {
                schema, snapshotId: 'R12', savedRevision: 12, loadedRevision: 12,
                epoch: Object.assign({}, EPOCH), kv, loadedKv,
            };
            const caseDir = path.join(tmpDir, `txn_${schema}_${mode}`);
            fs.mkdirSync(caseDir, {recursive: true, mode: 0o700});
            const storePath = path.join(caseDir, 'store.json');
            fs.writeFileSync(storePath, JSON.stringify(storeDoc), {mode: 0o600});
            const txnDir = path.join(caseDir, 'txn-v1');
            const lockDir = path.join(caseDir, 'lock');
            fs.mkdirSync(lockDir, {mode: 0o700});
            const txnEnv = baseEnv({
                FSS4_MOCK_STORE_FILE: posix(storePath),
                FSS4_TXN_DIR: posix(txnDir),
                FSS4_LOCK_FILE: posix(path.join(lockDir, 'fss4.writer')),
                FSS4_OPERATOR_ID: 'browser-A',
                FSS4_PREVIEW_NOW_EPOCH: '1790000000',
                FSS4_TEST_MODE: '1',
                FSS4_CHANGE_SH: posix(path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_change.sh')),
            });
            function callTxn(method, data) {
                const pre = shellPrefix();
                const p = spawnSync(pre[0], [...pre.slice(1), TXN_SH, method], {
                    input: JSON.stringify({v: 1, method, kind: 'request', data}),
                    encoding: 'utf8', env: txnEnv, timeout: 120000,
                });
                assert.equal(p.status, 0, `txn rc=${p.status} stderr=${p.stderr} stdout=${p.stdout}`);
                assert.equal(p.stderr, '');
                assertSpiesClean();
                assertNoSecrets(p.stdout);
                return JSON.parse(p.stdout);
            }
            const prevReqData = {
                baseRevision: 12, epoch: Object.assign({}, EPOCH), op: 'save', scope: ['dns.plan'],
                changes: [{field: 'ss_basic_dns_plan', before: '1', after: '2'}], inputHandle: null, grantId: null,
            };
            const pvOut = callTxn('change.preview', prevReqData);
            assert.equal(pvOut.kind, 'response', JSON.stringify(pvOut));
            assert.deepEqual(pvOut.data.changes, [{field: 'ss_basic_dns_plan', before: '1', after: '2'}]);
            assert.deepEqual(pvOut.data.effects, []);

            const plan = pvOut.data;
            const confirmData = {planId: plan.planId, inputDigest: plan.inputDigest, requestId: 'U81_DNS'};
            const c1 = callTxn('change.confirm', confirmData);
            assert.equal(c1.kind, 'response', JSON.stringify(c1));
            assert.equal(c1.data.state, 'saved_only');
            assert.equal(c1.data.savedRevision, 13);
            assert.equal(c1.data.loadedRevision, 12);
            assert.equal(c1.data.nextAction, 'apply');
            const c2 = callTxn('change.confirm', confirmData);  // idempotent original requestId
            assert.equal(c2.kind, 'response');
            assert.equal(c2.data.savedRevision, 13);
            const q1 = callTxn('change.query', {requestId: 'U81_DNS'});
            assert.equal(q1.data.state, 'saved_only');
            assert.equal(q1.data.loadedRevision, 12);

            const afterStore = JSON.parse(fs.readFileSync(storePath, 'utf8'));
            const diffKeys = Array.from(new Set(Object.keys(kv).concat(Object.keys(afterStore.kv))))
                .filter(k => kv[k] !== afterStore.kv[k]).sort();
            assert.deepEqual(diffKeys, ['ss_basic_dns_plan']);
            assert.equal(afterStore.kv.ss_basic_mode, mode);
            assert.equal(afterStore.kv.ss_basic_shunt_default_node, '2');
            assert.equal(afterStore.kv.ss_basic_shunt_default_dialer_node, 'NONE');
            assert.equal(afterStore.kv.ss_basic_shunt_rules, kv.ss_basic_shunt_rules);
            assert.equal(afterStore.loadedKv.ss_basic_dns_plan, '1');
            const redactedDiff = diffKeys.map(k => ({field: k, before: kv[k], after: afterStore.kv[k]}));
            assert.deepEqual(redactedDiff, [{field: 'ss_basic_dns_plan', before: '1', after: '2'}]);
        }
    }

    // 7. Adapter response validation: duplicate keys and method mismatch rejected, HTTP/WS identical wire.
    let httpRaw = null, wsRaw = null;
    const stubReply = JSON.stringify({v: 1, method: 'roles.read', kind: 'response', data: {ok: true, writes: 0}});
    F.createRolesAdapter({transport: 'http', capabilities: GOOD_CAPS, send: (r) => { httpRaw = r; return stubReply; }}).readRoles(rolesBase(1));
    F.createRolesAdapter({transport: 'ws', capabilities: GOOD_CAPS, send: (r) => { wsRaw = r; return stubReply; }}).readRoles(rolesBase(1));
    assert.equal(httpRaw, wsRaw);

    const dupAdapter = F.createRolesAdapter({
        transport: 'http', capabilities: GOOD_CAPS,
        send: () => '{"v":1,"method":"roles.read","kind":"response","kind":"response","data":{"ok":true}}',
    });
    const dupOut = dupAdapter.readRoles(rolesBase(1));
    assert.equal(dupOut.kind, 'error');
    assert.equal(dupOut.data.code, 'INVALID_RESPONSE');

    const wrongMethod = F.createRolesAdapter({transport: 'http', capabilities: GOOD_CAPS, send: () => JSON.stringify({v: 1, method: 'roles.resolve', kind: 'response', data: {}})});
    assert.equal(wrongMethod.readRoles(rolesBase(1)).data.code, 'INVALID_RESPONSE');

    // 8. Standalone browser load WITHOUT Fss4Change: createRolesAdapter works and rejects duplicate JSON keys cleanly.
    const noChangeBox = {atob: s => atob(s), btoa: s => btoa(s), TextDecoder, TextEncoder, Uint8Array};
    vm.runInNewContext(fs.readFileSync(MODULE_PATH, 'utf8'), noChangeBox, {filename: MODULE_PATH});
    const standaloneAdapter = noChangeBox.Fss4Roles.createRolesAdapter({
        transport: 'http', capabilities: GOOD_CAPS,
        send: () => JSON.stringify({v: 1, method: 'roles.read', kind: 'response', data: {ok: true, writes: 0}}),
    });
    assert.equal(standaloneAdapter.readRoles(rolesBase(1)).kind, 'response');
    const standaloneDup = noChangeBox.Fss4Roles.createRolesAdapter({
        transport: 'http', capabilities: GOOD_CAPS,
        send: () => '{"v":1,"method":"roles.read","kind":"response","data":{"a":1,"a":2}}',
    });
    assert.equal(standaloneDup.readRoles(rolesBase(1)).data.code, 'INVALID_RESPONSE');

    // 9. AC 2 independent New vs Edit node defaults & missing/polluted mode re-selection + JS/shell parity.
    assert.equal(F.nodePreferenceSaveMode('3', '7', '2'), '3');
    assert.equal(F.nodePreferenceSaveMode('5', '2', '3'), '5');
    assert.notEqual(F.nodePreferenceSaveMode('', '7', '2'), '7');
    const newDef = F.nodeNewDefaults(4);
    assert.equal(newDef.mode, '2');
    assert.equal(newDef.source, 'new_node_default');
    assert.equal(newDef.requiresReselect, false);
    assert.deepEqual(newDef, shellPure('node_new_defaults(4)', {}));
    const editOk = F.nodeEditDefaults({mode: '3'}, {globalMode: '7'});
    assert.equal(editOk.mode, '3');
    assert.equal(editOk.requiresReselect, false);
    assert.deepEqual(editOk, shellPure('node_edit_defaults({"mode":"3"}; "7")', {}));
    const editMode7 = F.nodeEditDefaults({mode: '7'}, {globalMode: '7'});
    assert.equal(editMode7.mode, null);
    assert.equal(editMode7.requiresReselect, true);
    assert.equal(editMode7.reselectReason, 'shunt_mode_7');
    assert.deepEqual(editMode7, shellPure('node_edit_defaults({"mode":"7"}; "7")', {}));
    const editMissing = F.nodeEditDefaults({}, {globalMode: '5'});
    assert.equal(editMissing.mode, null);
    assert.equal(editMissing.requiresReselect, true);
    assert.deepEqual(editMissing, shellPure('node_edit_defaults({}; "5")', {}));
    const saveNew = F.nodePreferenceSaveMode('', '5', '1', {isNew: true});
    assert.equal(saveNew.mode, '2');
    assert.equal(saveNew.requiresReselect, false);
    const saveEditMissing = F.nodePreferenceSaveMode('', '5', '2', {isNew: false});
    assert.equal(saveEditMissing.mode, null);
    assert.equal(saveEditMissing.requiresReselect, true);
    assert.equal(saveEditMissing.fallbackMode, '2');
    const saveEditPolluted = F.nodePreferenceSaveMode('7', '7', '2', {isNew: false});
    assert.equal(saveEditPolluted.mode, null);
    assert.equal(saveEditPolluted.requiresReselect, true);
    assert.equal(saveEditPolluted.reselectReason, 'shunt_mode_7');
    const saveEditExplicit = F.nodePreferenceSaveMode('', '7', '2', {isNew: false, explicitMode: '3'});
    assert.equal(saveEditExplicit.mode, '3');
    assert.equal(saveEditExplicit.requiresReselect, false);
    const saveEditBad7 = F.nodePreferenceSaveMode('', '7', '2', {isNew: false, explicitMode: '7'});
    assert.equal(saveEditBad7.mode, null);
    assert.equal(saveEditBad7.requiresReselect, true);
    assert.equal(saveEditBad7.error, 'INVALID_NODE_MODE');

    // 10. Blocker 1 & 2 parity: missing ref *_identity, metaRb null-uid mismatch, same-number legacy fallback (system=2, default=2, metaPresent=false).
    {
        const nodes10 = [makeNode(2, 'u2', 4, '3'), makeNode(8, 'u8', 4, '5'), makeNode(41, 'u41', 8, '2')];
        const kvMiss = makeKv(2, nodes10, [
            {id: 'r1', enabled: 1, target_node_id: '8', target_node_identity: '', dialer_node_id: '41', dialer_node_identity: '', ipv6_mode: 'inherit'},
        ], {
            ss_basic_mode: '7', fss_node_current: '2', fss_node_current_identity: 'u2',
            ss_basic_shunt_default_node: '8', ss_basic_shunt_default_node_identity: '',
            ss_basic_shunt_default_dialer_node: '41', ss_basic_shunt_default_dialer_node_identity: '',
        });
        const shMiss = runRolesShell('roles.read', rolesBase(2), kvMiss).data;
        const jsMiss = F.projectRoles({kv: kvMiss, metaRaw: {}, metaPresent: false, epoch: Object.assign({}, EPOCH), snapshotId: 'R12', schema: 2, edition: 'full', view: 'saved'});
        assert.deepEqual(jsMiss, shMiss, 'missing ref identity parity');
        assert.equal(jsMiss.fallback.state, 'identity_missing');
        assert.equal(jsMiss.fallback.uid, null);
        assert.equal(jsMiss.fallback.requiresChoice, true);
        assert.equal(jsMiss.fallback.front.state, 'identity_missing');

        // metaRb fixed binding mismatch when occupant uid is null.
        const kvRb = Object.assign({}, kvMiss, {ss_basic_shunt_default_node_identity: 'u8'});
        const mRb = F.projectRoles({
            kv: kvRb, metaRaw: {uidMap: [], roleBindings: {'def|fallback|both': {binding: 'fixed', uid: 'A:u8'}}},
            metaPresent: true, epoch: Object.assign({}, EPOCH), snapshotId: 'R12', schema: 2, edition: 'full', view: 'saved',
        });
        assert.equal(mRb.fallback.state, 'identity_mismatch');
        assert.equal(mRb.fallback.targetCode, 'IDENTITY_MISMATCH');

        // Same-number legacy fallback (system=2, default=2, metaPresent=false) MUST require user choice in both JS & shell.
        const kvSame = makeKv(2, nodes10, [
            {id: 'r1', enabled: 1, target_node_id: '8', target_node_identity: 'u8', ipv6_mode: 'inherit'},
        ], {
            ss_basic_mode: '7', fss_node_current: '2', fss_node_current_identity: 'u2',
            ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'u2',
            ss_basic_shunt_default_dialer_node: 'NONE',
        });
        const shSamePv = runRolesShell('roles.migration.preview', Object.assign(rolesBase(2), {selections: {}}), kvSame).data;
        const mSame = F.projectRoles({kv: kvSame, metaRaw: {}, metaPresent: false, epoch: Object.assign({}, EPOCH), snapshotId: 'R12', schema: 2, edition: 'full', view: 'saved'});
        const jsSamePv = F.migrationPreview({model: mSame, selections: {}});
        const cleanSameSh = Object.assign({}, shSamePv); delete cleanSameSh.planDigest; delete cleanSameSh.planId;
        assert.deepEqual(jsSamePv, cleanSameSh, 'same-number legacy fallback preview parity');
        assert.equal(jsSamePv.migrationState, 'needs_review');
        assert.ok(jsSamePv.confirmBlockers.includes('def|fallback|both'));
        const fbRow = jsSamePv.rows.find(r => r.slot === 'def|fallback|both');
        assert.equal(fbRow.legacyLinkage, true);
        assert.equal(fbRow.proposedRelation, null);
        assert.equal(fbRow.requiresChoice, true);
    }

    // 11. #88/#89 activeRuleCount, capability/cycle, impactScope, putIf, and editionSummary parity.
    {
        const nodes11 = [
            makeNode(2, 'u2', 4, '3'),
            makeNode(3, 'u3', 0, '2', {ss_obfs: 'tls'}),
            makeNode(5, 'u5', 1, '2'),
            makeNode(6, 'u6', 6, '2', {_dialer_proxy: '8', _dialer_proxy_identity: 'u8'}),
            makeNode(8, 'u8', 4, '5'),
            makeNode(41, 'u41', 8, '2'),
        ];
        const kvScope = makeKv(2, nodes11, [
            {id: 'f1', enabled: 1, target_node_id: 'FOLLOW', target_node_identity: '', ipv6_mode: 'inherit'},
            {id: 'cyc', enabled: 1, target_node_id: '8', target_node_identity: 'u8', dialer_node_id: '8', dialer_node_identity: 'u8', ipv6_mode: 'inherit'},
            {id: 'ssr', enabled: 1, target_node_id: '5', target_node_identity: 'u5', ipv6_mode: 'inherit'},
            {id: 'r6p', enabled: 0, target_node_id: '6', target_node_identity: 'u6', dialer_node_id: '41', dialer_node_identity: 'u41', ipv6_mode: 'inherit'},
        ], {
            ss_basic_mode: '7', fss_node_current: '2', fss_node_current_identity: 'u2',
            ss_basic_shunt_default_node: 'DIRECT', ss_basic_shunt_default_node_identity: '',
            ss_basic_shunt_default_dialer_node: '41', ss_basic_shunt_default_dialer_node_identity: 'u41',
            ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_node: '',
            ss_basic_block_webrtc: '0', ss_basic_block_webrtc_action: 'reject', ss_basic_block_webrtc_node: '',
        });
        const shScopeM = runRolesShell('roles.read', rolesBase(2), kvScope).data;
        const jsScopeM = F.projectRoles({kv: kvScope, metaRaw: {}, metaPresent: false, epoch: Object.assign({}, EPOCH), snapshotId: 'R12', schema: 2, edition: 'full', view: 'saved'});
        assert.deepEqual(jsScopeM, shScopeM, 'scope/capability/cycle model parity');
        assert.equal(jsScopeM.activeRuleCount, 1);  // only f1 FOLLOW counts; cyc & ssr excluded
        assert.equal(jsScopeM.roleDetails['cyc|service|4'].front.state, 'cycle');
        assert.equal(jsScopeM.roleDetails['ssr|service|4'].state, 'incompatible');
        const pvScope = F.migrationPreview({model: jsScopeM, selections: {}});
        const sysRow = pvScope.rows.find(r => r.slot === 'sys|system|both');
        assert.ok(sysRow.impactScope.includes('f1|service|4'));
        assert.ok(sysRow.impactScope.includes('f1|service|6'));
        assert.ok(sysRow.impactScope.includes('sys|ipv6|6'));
        assert.ok(!sysRow.impactScope.includes('rtc|webrtc|4'));
        assert.ok(sysRow.inactiveImpactScope.includes('rtc|webrtc|4'));

        // putIf guard: selecting ONLY planMode never overwrites existing fallback / dialer keys!
        const kvClean = makeKv(2, [makeNode(2, 'u2', 4, '3'), makeNode(8, 'u8', 4, '5'), makeNode(41, 'u41', 8, '2')], [
            {id: 'f1', enabled: 1, target_node_id: 'FOLLOW', target_node_identity: '', ipv6_mode: 'inherit'},
        ], {
            ss_basic_mode: '7', fss_node_current: '2', fss_node_current_identity: 'u2',
            ss_basic_shunt_default_node: 'DIRECT', ss_basic_shunt_default_node_identity: '',
            ss_basic_shunt_default_dialer_node: '41', ss_basic_shunt_default_dialer_node_identity: 'u41',
        });
        const mClean = F.projectRoles({kv: kvClean, metaRaw: {}, metaPresent: false, epoch: Object.assign({}, EPOCH), snapshotId: 'R12', schema: 2, edition: 'full', view: 'saved'});
        const pvPlanOnly = F.migrationPreview({model: mClean, selections: {planMode: {mode: '2'}}});
        const cfPlanOnly = F.buildMigrationPayload({kv: kvClean, model: mClean, preview: pvPlanOnly, selections: {planMode: {mode: '2'}}});
        assert.deepEqual(cfPlanOnly.businessPayload.changedFields, ['ss_basic_mode']);
        assert.deepEqual(cfPlanOnly, shellPure('confirm_payload', {kv: kvClean, model: mClean, preview: pvPlanOnly, selections: {planMode: {mode: '2'}}}), 'putIf parity');

        // editionSummary parity (Full -> Lite quarantine + alternatives excluding SSR/SS+tls, and Lite -> Full restore).
        const rpLiteMock = {
            allowed: true, requiresConfirm: true, issues: [],
            impacts: [{view: 'saved', owner: 'quarantine', role: 'node', family: 'both', path: ['loc:6'], status: 'changed', reason: 'QUARANTINE_FULL_ONLY'}],
        };
        const edInLite = {model: jsScopeM, refsPlan: rpLiteMock, nextEdition: 'lite', quarantineIndex: []};
        const jsEdLite = F.editionSummary(edInLite);
        const shEdLite = shellPure('edition_summary', edInLite);
        assert.deepEqual(jsEdLite, shEdLite, 'editionSummary lite parity');
        assert.equal(jsEdLite.quarantine.length, 1);
        assert.equal(jsEdLite.quarantine[0].dialerProxy, '8');
        assert.equal(jsEdLite.quarantine[0].originalDialers.nodeDialer.locator, 8);

        const kvLiteAfter = makeKv(2, nodes11.filter(n => n.type !== '6'), [
            {id: 'r6p', enabled: 0, target_node_id: '6', target_node_identity: 'u6', dialer_node_id: '41', dialer_node_identity: 'u41', ipv6_mode: 'inherit'},
        ], {
            ss_basic_mode: '7', fss_node_current: '2', fss_node_current_identity: 'u2',
            ss_basic_shunt_default_node: '8', ss_basic_shunt_default_node_identity: 'u8',
        });
        const mLiteAfter = F.projectRoles({kv: kvLiteAfter, metaRaw: {}, metaPresent: false, epoch: Object.assign({}, EPOCH), snapshotId: 'R12', schema: 2, edition: 'lite', view: 'saved'});
        const edInFull = {model: mLiteAfter, refsPlan: {allowed: true, requiresConfirm: true, issues: [], impacts: []}, nextEdition: 'full', quarantineIndex: jsEdLite.quarantine};
        const jsEdFull = F.editionSummary(edInFull);
        const shEdFull = shellPure('edition_summary', edInFull);
        assert.deepEqual(jsEdFull, shEdFull, 'editionSummary full parity');
        assert.equal(jsEdFull.restore[0].rolesInModel.length, 1);
        assert.equal(jsEdFull.restore[0].rolesInModel[0].slot, 'r6p|service|4');
        assert.equal(jsEdFull.restore[0].dialerRecovery.allMatched, true);
    }

    console.log('fss4_roles.js: all assertions passed');
}

try {
    runAll();
} catch (e) {
    console.error(e && e.stack ? e.stack : e);
    process.exitCode = 1;
}

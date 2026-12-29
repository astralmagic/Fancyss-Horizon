// Wave 2A (#82 / #107) JS UMD + ASP integration tests for Fss4Transport + real ss_fss4_bridge.sh + real fancyss/ss/websocket.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const BRIDGE_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_bridge.sh');
const COMMON_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_common.sh');
const WS_SH = path.join(ROOT, 'fancyss', 'ss', 'websocket');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const TRANSPORT_JS_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-transport.js');

const Change = require(path.join(ROOT, 'fancyss', 'res', 'fss4-change.js'));
const Txn = require(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'));
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));
const Maintenance = require(path.join(ROOT, 'fancyss', 'res', 'fss4-maintenance.js'));
const Transport = require(TRANSPORT_JS_PATH);

function which(cmd) {
    const r = spawnSync('sh', ['-c', 'type "$1" >/dev/null 2>&1 && which "$1"', 'sh', cmd], {encoding: 'utf8'});
    assert.equal(r.status, 0, `missing required binary: ${cmd}`);
    return r.stdout.trim().split('\n')[0];
}

// 1. Static source & ASP wiring invariants.
const transportSrc = fs.readFileSync(TRANSPORT_JS_PATH, 'utf8');
assert.ok(!transportSrc.includes('.innerHTML'), 'fss4-transport.js must not use .innerHTML');
assert.ok(!transportSrc.includes('dummy_script.sh') || !/['"]dummy_script\.sh['"]/.test(transportSrc), 'fss4-transport.js must never call dummy_script.sh');
assert.ok(!/\blocalStorage\b/.test(transportSrc), 'fss4-transport.js must never touch localStorage');
assert.ok(!/\bsessionStorage\b/.test(transportSrc), 'fss4-transport.js must never touch sessionStorage');
assert.ok(!transportSrc.includes('\r\n'), 'fss4-transport.js must use LF line endings');

const aspBuf = fs.readFileSync(ASP_PATH);
assert.ok(aspBuf[0] === 0xef && aspBuf[1] === 0xbb && aspBuf[2] === 0xbf, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
const aspText = aspBuf.toString('utf8').slice(1);
const maintTag = '<script language="JavaScript" type="text/javascript" src="/res/fss4-maintenance.js"></script>';
const transportTag = '<script language="JavaScript" type="text/javascript" src="/res/fss4-transport.js"></script>';
const maintIdx = aspText.indexOf(maintTag);
const transportIdx = aspText.indexOf(transportTag);
assert.ok(maintIdx > 0 && transportIdx > maintIdx, 'fss4-transport.js must load right after fss4-maintenance.js');
assert.ok(transportIdx - (maintIdx + maintTag.length) <= 4, 'fss4-transport.js must be immediately after fss4-maintenance.js');
assert.ok(aspText.includes('function fss4_draft_enable_real_dns_bridge('), 'ASP must expose opt-in fss4_draft_enable_real_dns_bridge');
assert.ok(aspText.includes('function fss4_transport_probe('), 'ASP must expose read-only fss4_transport_probe');

// Helper: real router sandbox backed by real ss_fss4_bridge.sh + fancyss/ss/websocket.
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-transport-js-'));
process.on('exit', () => { try { fs.rmSync(tmpRoot, {recursive: true, force: true}); } catch (e) {} });

const JQ = process.env.FSS4_JQ_BIN || which('jq');
const SHA = process.env.FSS4_SHA256SUM_BIN || which('sha256sum');
const FLOCK = process.env.FSS4_FLOCK_BIN || which('flock');

function makeRouterEnv(name, opts = {}) {
    const dir = path.join(tmpRoot, name);
    const txn = path.join(dir, 'txn');
    const lockDir = path.join(dir, 'lock');
    const legacyLockDir = path.join(dir, 'legacy-lock');
    const upload = path.join(dir, 'upload');
    const scratch = path.join(dir, 'scratch');
    const bin = path.join(dir, 'bin');
    const wsLog = path.join(dir, 'ws_logs', 'remote.log');
    for (const d of [lockDir, legacyLockDir, upload, scratch, bin, path.dirname(wsLog)]) {
        fs.mkdirSync(d, {recursive: true, mode: 0o700});
    }
    const dbusState = path.join(dir, 'dbus.json');
    const dbusLog = path.join(dir, 'dbus.log');
    const reloadLog = path.join(dir, 'reload.log');
    const dnsState = path.join(dir, 'dns.json');
    const httpResp = path.join(dir, 'http_resp.out');
    fs.writeFileSync(dbusState, JSON.stringify({
        ss_basic_dns_plan: opts.initialDns || '1',
        ss_basic_enable: opts.serviceEnabled === false ? '0' : '1',
        ss_basic_status: opts.serviceStatus === false ? '0' : '1',
        ss_basic_dns_serverx: '0',
        ...opts.kv,
    }));
    fs.writeFileSync(dbusLog, '');
    fs.writeFileSync(reloadLog, '');
    fs.writeFileSync(dnsState, JSON.stringify({
        plan: opts.initialDns || '1',
        daemon: (opts.initialDns || '1') === '1' ? 'chinadns-ng' : 'smartdns',
        port: 7913, udp_ok: true, tcp_ok: true, query_ok: true,
    }));

    const writeBin = (fname, body) => {
        const p = path.join(bin, fname);
        fs.writeFileSync(p, body, {mode: 0o755});
        return p;
    };

    writeBin('dbus', `#!/usr/bin/env node
const fs = require('fs');
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(dbusLog)}, args.join(' ') + '\\n');
const st = JSON.parse(fs.readFileSync(${JSON.stringify(dbusState)}, 'utf8'));
if (args[0] === 'get') {
    process.stdout.write((st[args[1]] || '') + '\\n');
} else if (args[0] === 'set') {
    for (const kv of args.slice(1)) {
        const i = kv.indexOf('=');
        if (i > 0) st[kv.slice(0, i)] = kv.slice(i + 1);
    }
    fs.writeFileSync(${JSON.stringify(dbusState)}, JSON.stringify(st));
} else if (args[0] === 'remove') {
    for (const k of args.slice(1)) delete st[k];
    fs.writeFileSync(${JSON.stringify(dbusState)}, JSON.stringify(st));
} else if (args[0] === 'list') {
    const p = args[1] || '';
    for (const k of Object.keys(st).sort()) if (!p || k.startsWith(p)) process.stdout.write(k + '=' + st[k] + '\\n');
}
`);
    const ssconfigImpl = path.join(dir, 'ssconfig_impl.js');
    fs.writeFileSync(ssconfigImpl, `const fs = require('fs');
const st = JSON.parse(fs.readFileSync(${JSON.stringify(dbusState)}, 'utf8'));
const plan = st.ss_basic_dns_plan || '1';
const port = st.ss_basic_dns_serverx === '1' ? 53 : 7913;
fs.appendFileSync(${JSON.stringify(reloadLog)}, 'reload ' + plan + ' ' + port + '\\n');
fs.writeFileSync(${JSON.stringify(dnsState)}, JSON.stringify({
    plan, daemon: plan === '1' ? 'chinadns-ng' : 'smartdns', port, udp_ok: true, tcp_ok: true, query_ok: true,
}));
`);
    const ssconfigSh = path.join(dir, 'ssconfig.sh');
    fs.writeFileSync(ssconfigSh, `#!/bin/sh\nexec node ${JSON.stringify(ssconfigImpl)} "$@"\n`, {mode: 0o755});

    writeBin('pidof', `#!/usr/bin/env node
const fs = require('fs');
const st = JSON.parse(fs.readFileSync(${JSON.stringify(dnsState)}, 'utf8'));
const t = process.argv[2] || '';
if (t === 'websocketd') process.exit(0);
process.exit(st.daemon === t && st.udp_ok ? 0 : 1);
`);
    writeBin('netstat', `#!/usr/bin/env node
const fs = require('fs');
const st = JSON.parse(fs.readFileSync(${JSON.stringify(dnsState)}, 'utf8'));
const a = process.argv.slice(2).join(' ');
console.log('Proto Recv-Q Send-Q Local Address Foreign Address State');
if (a.includes('u') && st.udp_ok) console.log('udp 0 0 127.0.0.1:' + st.port + ' 0.0.0.0:*');
if (a.includes('t') && st.tcp_ok) console.log('tcp 0 0 127.0.0.1:' + st.port + ' 0.0.0.0:* LISTEN');
`);
    writeBin('dnsclient', `#!/usr/bin/env node
const fs = require('fs');
const st = JSON.parse(fs.readFileSync(${JSON.stringify(dnsState)}, 'utf8'));
if (!st.query_ok) process.exit(1);
console.log('110.242.68.66');
`);
    writeBin('http_response', `#!/bin/sh\nprintf '%s\\n%s\\n%s\\n' "\${ACTION:-}" "\${ID:-}" "$1" > ${JSON.stringify(httpResp)}\n`);
    writeBin('ip', `#!/bin/sh\necho 'inet 192.168.50.1/24 brd 192.168.50.255 scope global br0'\n`);

    const env = Object.assign({}, process.env, {
        PATH: `${bin}:${process.env.PATH || '/usr/bin:/bin'}`,
        LC_ALL: 'C',
        TMPDIR: scratch,
        KSROOT: path.join(dir, 'ks'),
        FSS4_SKIP_BASE_SH: '1',
        FSS4_COMMON_SH: COMMON_SH,
        FSS4_BRIDGE_SCRIPT: BRIDGE_SH,
        FSS4_TXN_DIR: txn,
        FSS4_WRITER_LOCK: path.join(lockDir, 'fss4.writer'),
        FSS4_LEGACY_LOCK_DIR: legacyLockDir,
        FSS4_PUBLIC_UPLOAD: upload,
        UPLOAD_DIR: upload,
        FSS4_SSCONFIG_SH: ssconfigSh,
        FSS4_WS_LOGFILE: wsLog,
        FSS4_JQ_BIN: JQ,
        FSS4_SHA256SUM_BIN: SHA,
        FSS4_FLOCK_BIN: FLOCK,
        FSS4_BOOT_ID: opts.bootId || 'BOOT-JS-1',
        FSS4_WAN_EPOCH: '4',
        FSS4_NOW_EPOCH: '1790000000',
        FSS4_WS_AVAILABLE: opts.wsAvailable === false ? '0' : '1',
        FSS4_TEST_MODE: '1',
        REMOTE_ADDR: '192.168.50.10',
        REMOTE_PORT: '40000',
    });

    const httpCalls = [];
    const wsCalls = [];
    let dropConfirmReplyOnce = Boolean(opts.dropConfirmReplyOnce);
    let dropFailoverReplyOnce = Boolean(opts.dropFailoverReplyOnce);

    function httpPost(url, body) {
        assert.equal(url, '/_api/', 'HTTP transport must target /_api/');
        assert.equal(body.method, 'ss_fss4_bridge.sh', 'HTTP transport must invoke ss_fss4_bridge.sh');
        assert.equal(body.fields, '', 'HTTP transport must NEVER pre-write fields');
        httpCalls.push(body);
        try { fs.unlinkSync(httpResp); } catch (e) {}
        const args = [BRIDGE_SH, String(body.id)].concat(body.params || []);
        const r = spawnSync('sh', args, {encoding: 'utf8', env, timeout: 30000});
        assert.equal(r.status, 0, `bridge http failed: ${r.stderr}`);
        const lines = fs.readFileSync(httpResp, 'utf8').trim().split('\n');
        assert.equal(lines[0], String(body.id));
        assert.equal(lines[1], String(body.id));
        return {id: body.id, result: lines[2]};
    }

    function wsFactory() {
        const ws = {readyState: 0, onopen: null, onmessage: null, onerror: null, onclose: null, _buf: []};
        setImmediate(() => {
            ws.readyState = 1;
            if (ws.onopen) ws.onopen();
        });
        ws.send = msg => {
            ws._buf.push(String(msg));
            if (ws._buf.length < 2) return;
            const header = ws._buf.shift();
            const payload = ws._buf.shift();
            wsCalls.push({header, payload});
            const r = spawnSync('sh', [WS_SH], {
                input: `${header}\n${payload}\n`,
                encoding: 'utf8',
                env,
                timeout: 30000,
            });
            assert.equal(r.status, 0, `websocket failed: ${r.stderr} ${r.stdout}`);
            if (header === 'fss4_rpc change.confirm' && dropConfirmReplyOnce) {
                // Server executed confirm, then WS drops BEFORE browser receives reply!
                dropConfirmReplyOnce = false;
                ws.readyState = 3;
                setImmediate(() => { if (ws.onclose) ws.onclose(); });
                return;
            }
            if (header === 'fss4_rpc failover.save' && dropFailoverReplyOnce) {
                dropFailoverReplyOnce = false;
                ws.readyState = 3;
                setImmediate(() => { if (ws.onclose) ws.onclose(); });
                return;
            }
            setImmediate(() => {
                if (ws.onmessage) ws.onmessage({data: r.stdout});
            });
        };
        ws.close = () => { ws.readyState = 3; };
        return ws;
    }

    return {
        dir, txn, env, httpPost, wsFactory, httpCalls, wsCalls, dnsState,
        readDbus: () => JSON.parse(fs.readFileSync(dbusState, 'utf8')),
        writeDbus: data => fs.writeFileSync(dbusState, JSON.stringify(data)),
        writeDnsState: data => fs.writeFileSync(dnsState, JSON.stringify(data)),
        dbusSets: () => fs.readFileSync(dbusLog, 'utf8').split('\n').filter(l => l.startsWith('set ')),
        reloads: () => fs.readFileSync(reloadLog, 'utf8').split('\n').filter(Boolean),
    };
}

async function runTests() {
    // 2. Full end-to-end save -> apply flow through Fss4Transport + Fss4Drafts + real bridge + real websocket!
    {
        const env1 = makeRouterEnv('e2e_save_apply');
        const transport = Transport.createRouterTransport({
            httpPost: env1.httpPost,
            wsFactory: env1.wsFactory,
        });
        // Before probe: Fail-Closed!
        const beforeCaps = transport.getCapabilities();
        assert.equal(beforeCaps.authenticated, false);
        const preFail = await transport.send(JSON.stringify({v: 1, method: 'change.query', kind: 'request', data: {requestId: 'R0'}}), {method: 'change.query', prewrite: false});
        assert.equal(preFail.kind, 'error');
        assert.equal(preFail.data.code, 'TRANSPORT_UNAVAILABLE');

        const p = await transport.probe();
        assert.equal(p.ok, true);
        assert.equal(p.transport, 'ws');
        assert.equal(p.hasSessionToken, true);
        assert.equal(p.capabilities.opaqueHandle, true);
        assert.equal(p.dnsBefore, '1');
        assert.equal(p.loadedRevision, null, 'fresh router must report loadedRevision: null');
        assert.equal(p.loadedDns, null, 'fresh router must report loadedDns: null');
        assert.equal(p.externalDrift, false);
        // Raw sessionToken MUST NOT appear on public probe snapshot!
        assert.ok(!('sessionToken' in p), 'public probe object must not expose raw sessionToken');
        assert.ok(!JSON.stringify(transport.getLastProbe()).includes('sessionToken'));

        // URL-safe base64 decoding support (no +, /, =).
        const urlSafeSample = Buffer.from('{"ok":"a+b/c=?"}', 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        assert.equal(Transport.decodeBase64Utf8(urlSafeSample), '{"ok":"a+b/c=?"}');

        // Client-side non-dns.plan scope rejection before hitting network.
        const wsCountBefore = env1.wsCalls.length;
        const badScope = await transport.send(JSON.stringify({
            v: 1, method: 'change.preview', kind: 'request',
            data: {baseRevision: 0, epoch: p.epoch, op: 'save', scope: ['roles.plan'], changes: [{field: 'ssconf_basic_node', before: '1', after: '2'}], inputHandle: null, grantId: null},
        }), {method: 'change.preview', prewrite: false});
        assert.equal(badScope.kind, 'error');
        assert.equal(badScope.data.code, 'SCOPE_DENIED');
        assert.equal(badScope.data.writes, 0);
        assert.equal(env1.wsCalls.length, wsCountBefore, 'client scope rejection should not even hit WS');

        // End-to-end node.ipv4Only / ss_basic_node_ipv4_only reaches bridge and returns REPLAN (writes: 0)!
        for (const [v4Scope, v4Field] of [
            [['dns.plan'], 'ss_basic_node_ipv4_only'],
            [['dns.plan'], 'node.ipv4Only'],
            [['node.ipv4Only'], 'node.ipv4Only'],
        ]) {
            const v4Reply = await transport.send(JSON.stringify({
                v: 1, method: 'change.preview', kind: 'request',
                data: {baseRevision: 0, epoch: p.epoch, op: 'apply', scope: v4Scope, changes: [{field: v4Field, before: '0', after: '1'}], inputHandle: null, grantId: null},
            }), {method: 'change.preview', prewrite: false});
            assert.equal(v4Reply.kind, 'error');
            assert.equal(v4Reply.data.code, 'REPLAN');
            assert.equal(v4Reply.data.writes, 0);
        }

        // Strict exact-key enforcement on change.query data (extra key rejected)!
        const badQuery = await transport.send(JSON.stringify({
            v: 1, method: 'change.query', kind: 'request',
            data: {requestId: 'U_EXTRA_1', extra: true},
        }), {method: 'change.query', prewrite: false});
        assert.equal(badQuery.kind, 'error');
        assert.equal(badQuery.data.code, 'INVALID_REQUEST');

        // Wire into Fss4Drafts.createDraftSession -> runTransaction('save') -> runTransaction('apply')!
        const draftOpts = transport.createDraftSessionOpts();
        assert.deepEqual(draftOpts.loadedKv, {}, 'fresh router loadedDns===null must keep loadedKv empty');
        const session = Drafts.createDraftSession(draftOpts);
        session.setFieldDraft('ss_basic_dns_plan', '2');
        const saveRes = await session.runTransaction('save');
        assert.equal(saveRes.ok, true, JSON.stringify(saveRes));
        assert.equal(saveRes.state, 'saved_only');
        assert.equal(saveRes.savedRevision, 1);
        assert.equal(saveRes.loadedRevision, null);
        assert.deepEqual(env1.dbusSets(), ['set ss_basic_dns_plan=2']);
        assert.deepEqual(env1.reloads(), [], 'save must not reload');

        // Apply already-saved DNS (changes: []) -> real reload + 3-stage verify -> loaded!
        const applyRes = await session.runTransaction('apply', {keys: []});
        assert.equal(applyRes.ok, true, JSON.stringify(applyRes));
        assert.equal(applyRes.state, 'loaded');
        assert.equal(applyRes.loadedVerified, true);
        assert.equal(applyRes.savedRevision, 1);
        assert.equal(applyRes.loadedRevision, 1);
        assert.deepEqual(env1.dbusSets(), ['set ss_basic_dns_plan=2'], 'already-saved apply must not rewrite DBus');
        assert.equal(env1.reloads().length, 1);

        // Compatible with Fss4Maintenance.createMaintenanceCenter via transport.createTxnAdapter()!
        const maint = Maintenance.createMaintenanceCenter({txnAdapter: transport.createTxnAdapter()});
        const tv = await maint.queryTask(applyRes.requestId);
        assert.equal(tv.state, 'loaded');
        assert.equal(tv.loadedVerified, true);
        transport.close();
        console.log('PASS e2e save -> apply -> REPLAN -> Fss4Drafts & Fss4Maintenance integration');
    }

    // 3. WS disconnect mid-change.confirm -> automatic HTTP /_api/ query-first fallback (ZERO duplicate confirm!).
    {
        const env2 = makeRouterEnv('ws_disconnect_confirm', {dropConfirmReplyOnce: true});
        const transport = Transport.createRouterTransport({
            httpPost: env2.httpPost,
            wsFactory: env2.wsFactory,
        });
        const p = await transport.probe();
        assert.equal(p.ok, true);

        const pvEnv = Change.makeRequest({
            baseRevision: p.savedRevision, epoch: p.epoch, op: 'apply', scope: ['dns.plan'],
            changes: [{field: 'ss_basic_dns_plan', before: '1', after: '2'}],
            inputHandle: null, grantId: null,
        });
        const pAdapter = Change.createPreviewAdapter({transport: 'ws', capabilities: transport.getCapabilities(), send: transport.send});
        const pv = await pAdapter.preview(pvEnv);
        assert.equal(pv.kind, 'response');

        const tAdapter = transport.createTxnAdapter();
        const cf = await tAdapter.confirm(Txn.makeConfirmFromPlan(pv.data, 'U_WS_DROP_RECOVER_1'));
        assert.equal(cf.kind, 'response', JSON.stringify(cf));
        assert.equal(cf.method, 'change.confirm');
        assert.equal(cf.data.requestId, 'U_WS_DROP_RECOVER_1');
        assert.equal(cf.data.state, 'loaded');
        assert.equal(cf.data.loadedRevision, 1);

        const st = transport.getStats();
        assert.equal(st.wsConfirms, 1, 'change.confirm must NEVER be resent over WS on disconnect');
        assert.equal(st.wsDisconnectRecoveries, 1);
        assert.equal(st.httpFallbackQueries, 1);
        assert.ok(env2.httpCalls.some(c => c.params[0] === 'query' && c.params[1] === 'U_WS_DROP_RECOVER_1'),
            'HTTP /_api/ query <requestId> fallback must be invoked');
        assert.equal(env2.reloads().length, 1, 'real reload executed exactly once');
        transport.close();
        console.log('PASS WS disconnect mid-confirm -> HTTP query-first recovery (at-most-once confirm)');
    }

    // 4. wsAvailable=false -> writes Fail-Closed TRANSPORT_UNAVAILABLE while HTTP change.query still succeeds!
    {
        const env3 = makeRouterEnv('ws_down_http_query');
        const tOnline = Transport.createRouterTransport({httpPost: env3.httpPost, wsFactory: env3.wsFactory});
        const pOn = await tOnline.probe();
        const sOn = Drafts.createDraftSession(tOnline.createDraftSessionOpts());
        sOn.setFieldDraft('ss_basic_dns_plan', '2');
        const saved = await sOn.runTransaction('save');
        assert.equal(saved.state, 'saved_only');
        const savedRid = saved.requestId;
        tOnline.close();

        // Now simulate websocketd down!
        env3.env.FSS4_WS_AVAILABLE = '0';
        const tDown = Transport.createRouterTransport({httpPost: env3.httpPost, wsFactory: env3.wsFactory});
        const pDown = await tDown.probe();
        assert.equal(pDown.ok, true);
        assert.equal(pDown.wsAvailable, false);
        assert.equal(pDown.capabilities.opaqueHandle, false);
        assert.equal(pDown.capabilities.queryableResponse, true);

        const adapterDown = tDown.createTxnAdapter();
        const blockedConfirm = await adapterDown.confirm({planId: 'P' + 'a'.repeat(64), requestId: 'U_DOWN_1', inputDigest: 'a'.repeat(64)});
        assert.equal(blockedConfirm.kind, 'error');
        assert.equal(blockedConfirm.data.code, 'TRANSPORT_UNAVAILABLE');
        assert.equal(blockedConfirm.data.writes, 0);

        // Read-only HTTP change.query STILL works via Fss4Txn & Fss4Maintenance!
        const qOk = await adapterDown.query(savedRid);
        assert.equal(qOk.kind, 'response', JSON.stringify(qOk));
        assert.equal(qOk.data.state, 'saved_only');
        const maintDown = Maintenance.createMaintenanceCenter({txnAdapter: adapterDown});
        const tvDown = await maintDown.queryTask(savedRid);
        assert.equal(tvDown.state, 'saved_only');
        tDown.close();
        console.log('PASS wsAvailable=false -> write Fail-Closed + HTTP change.query still available');
    }

    // 4b. change.query after WS disconnect refreshes lastRuntimeEvidence for Fss4Drafts.queryOriginal() + non-destructive refreshRuntimeEvidence + same-origin wsUrl!
    {
        const envQ = makeRouterEnv('query_runtime_refresh', {dropConfirmReplyOnce: true});
        let failHttpQueryCount = 1; // Fail transport fallback HTTP query once so confirm pauses at unknown with null runtimeEvidence!
        let failProbeOnce = false;
        const t1 = Transport.createRouterTransport({
            httpPost: (url, body) => {
                if (body.params[0] === 'query' && failHttpQueryCount > 0) {
                    failHttpQueryCount -= 1;
                    throw new Error('simulated network drop during confirm recovery');
                }
                if (body.params[0] === 'probe' && failProbeOnce) {
                    failProbeOnce = false;
                    throw new Error('transient probe hiccup');
                }
                return envQ.httpPost(url, body);
            },
            wsFactory: envQ.wsFactory,
        });
        await t1.probe();
        assert.equal(t1.getRuntimeEvidence(), null, 'fresh router has null runtimeEvidence before apply');

        const s1 = Drafts.createDraftSession(t1.createDraftSessionOpts());
        s1.setFieldDraft('ss_basic_dns_plan', '2');
        const pv = await s1.preview('apply');
        assert.equal(pv.ok, true, JSON.stringify(pv));
        const appliedRid = pv.requestId;

        // Confirm executes on router, then WS + immediate HTTP fallback drop -> session pauses at unknown with lastRuntimeEvidence still null!
        const cfLost = await s1.confirm({confirmed: true, autoQuery: false});
        assert.equal(cfLost.state, 'unknown', JSON.stringify(cfLost));
        assert.equal(t1.getRuntimeEvidence(), null, 'runtimeEvidence is still null before manual queryOriginal');

        // Network returns -> user calls Fss4Drafts.queryOriginal() -> change.query refreshes lastRuntimeEvidence -> loadedVerified === true (NOT RUNTIME_EVIDENCE_MISSING)!
        const qRes = await s1.queryOriginal(appliedRid);
        assert.equal(qRes.ok, true, JSON.stringify(qRes));
        assert.equal(qRes.state, 'loaded');
        assert.equal(qRes.loadedVerified, true, 'change.query must refresh lastRuntimeEvidence so queryOriginal verifies loaded');
        assert.ok(t1.getRuntimeEvidence() && t1.getRuntimeEvidence().lastRequestId === appliedRid);

        // Transient probe failure inside refreshRuntimeEvidence() MUST NOT wipe active sessionToken or liveCaps!
        failProbeOnce = true;
        await t1.refreshRuntimeEvidence();
        assert.equal(t1.getCapabilities().opaqueHandle, true);
        const stillWorks = await t1.send(JSON.stringify({
            v: 1, method: 'change.query', kind: 'request', data: {requestId: appliedRid},
        }), {method: 'change.query', prewrite: false});
        assert.equal(stillWorks.kind, 'response');
        t1.close();

        // Off-origin wsUrl rejected unless allowCustomOrigin === true; HTTPS page still uses plaintext ws://<host>:803/!
        const seenWsUrls = [];
        const tOff = Transport.createRouterTransport({
            wsUrl: 'ws://evil.example:803/',
            httpPost: envQ.httpPost,
            wsFactory: u => { seenWsUrls.push(u); return envQ.wsFactory(u); },
        });
        const pOff = await tOff.probe();
        const offReply = await tOff.send(JSON.stringify({
            v: 1, method: 'change.preview', kind: 'request',
            data: {baseRevision: pOff.savedRevision, epoch: pOff.epoch, op: 'save', scope: ['dns.plan'], changes: [{field: 'ss_basic_dns_plan', before: '2', after: '1'}], inputHandle: null, grantId: null},
        }), {method: 'change.preview', prewrite: false});
        assert.equal(offReply.kind, 'error');
        assert.equal(offReply.data.code, 'TRANSPORT_UNAVAILABLE');
        assert.equal(seenWsUrls.length, 0, 'off-origin wsUrl must never be opened');
        tOff.close();

        // Plaintext ws://<host>:803/ on HTTPS router admin page!
        const prevWin = global.window;
        try {
            global.window = {location: {protocol: 'https:', hostname: '192.168.50.1'}};
            const tHttps = Transport.createRouterTransport({
                httpPost: envQ.httpPost,
                wsFactory: u => { seenWsUrls.push(u); return envQ.wsFactory(u); },
            });
            const pHttps = await tHttps.probe();
            await tHttps.send(JSON.stringify({
                v: 1, method: 'change.preview', kind: 'request',
                data: {baseRevision: pHttps.savedRevision, epoch: pHttps.epoch, op: 'save', scope: ['dns.plan'], changes: [{field: 'ss_basic_dns_plan', before: '2', after: '1'}], inputHandle: null, grantId: null},
            }), {method: 'change.preview', prewrite: false});
            assert.equal(seenWsUrls[0], 'ws://192.168.50.1:803/', 'must use plaintext ws://:803 even on HTTPS admin page');
            tHttps.close();
        } finally {
            if (prevWin === undefined) delete global.window;
            else global.window = prevWin;
        }
        console.log('PASS change.query runtime refresh + non-destructive refresh + same-origin plaintext ws://:803');
    }

    // 5. Module_shadowsocks.asp integration: default OFF preserves stock 3.6.10 save(); opt-in helper + auto-boot + sync + real label!
    {
        const env4 = makeRouterEnv('asp_bridge');
        function extractFns(src, pred) {
            const out = [];
            for (const m of src.matchAll(/^function (\w+)\([^\n]*\)\s*\{[^]*?^\}/gm)) {
                if (pred(m[1])) out.push(m[0]);
            }
            return out.join('\n');
        }
        const aspFns = extractFns(aspText, n =>
            n.startsWith('fss4_draft') || n === 'fss4_transport_probe' || n === 'fss4_html_escape_safe' || n === 'fss4_page_kv_snapshot'
        );
        const autoBootMatch = aspText.match(/^if\s*\(typeof Fss4Drafts != "undefined" && typeof Fss4Transport != "undefined" && fss4_draft_root\(\)\.FSS4_REAL_DNS_TRANSPORT_ENABLED === true\)\s*\{[^]*?^\}/m);
        assert.ok(autoBootMatch, 'ASP must contain opt-in FSS4_REAL_DNS_TRANSPORT_ENABLED auto-boot block');
        assert.ok(autoBootMatch[0].includes('.catch('), 'ASP auto-boot promise must attach .catch(...)');
        assert.ok(aspText.includes('真实 DNS 执行器回读证据'), 'ASP modal must show real DNS executor label for real_dns_executor');

        const elements = {
            ss_basic_dns_plan: {id: 'ss_basic_dns_plan', value: '1', style: {}},
            fss4_draft_bar: {id: 'fss4_draft_bar', innerHTML: '', style: {display: 'none'}},
            fss4_draft_modal: {id: 'fss4_draft_modal', innerHTML: '', style: {display: 'none'}},
        };
        const sandbox = {
            console, JSON, Object, Array, String, Number, Math, Date, Promise, RegExp, Error,
            Fss4Change: Change, Fss4Txn: Txn, Fss4Drafts: Drafts, Fss4Transport: Transport,
            db_ss: {ss_basic_dns_plan: '1', ss_basic_enable: '1'},
            db_fss: {fss_data_schema: '2'},
            get_node_storage_schema: () => 2,
            E: id => elements[id] || null,
            document: {getElementById: id => elements[id] || null, body: {style: {}}},
        };
        sandbox.window = sandbox;
        sandbox.globalThis = sandbox;
        vm.runInNewContext(aspFns, sandbox);

        // Default stock page load: fss4_draft_is_active() MUST be false so 3.6.10 save() is NEVER blocked!
        assert.equal(sandbox.fss4_draft_is_active(), false, 'default stock router must keep drafts OFF');
        assert.equal(sandbox.fss4_draft_legacy_save_gate(), null, 'default stock save() gate must return null');

        // Read-only probe helper keeps drafts OFF.
        const roProbe = await sandbox.fss4_transport_probe({httpPost: env4.httpPost});
        assert.equal(roProbe.ok, true);
        assert.equal(sandbox.fss4_draft_is_active(), false, 'read-only probe must not activate draft gate');

        // Explicit opt-in enables real DNS bridge and wires Fss4Transport into #82 draft session!
        const enabled = await sandbox.fss4_draft_enable_real_dns_bridge({
            httpPost: env4.httpPost,
            wsFactory: env4.wsFactory,
        });
        assert.equal(enabled.ok, true, JSON.stringify(enabled));
        assert.equal(sandbox.fss4_draft_is_active(), true);

        sandbox.fss4_draft_note_setting('ss_basic_dns_plan', '2');
        const applyOut = await sandbox.fss4_draft_get_session().runTransaction('apply');
        assert.equal(applyOut.ok, true, JSON.stringify(applyOut));
        assert.equal(applyOut.state, 'loaded');
        assert.equal(applyOut.loadedVerified, true);
        assert.equal(env4.readDbus().ss_basic_dns_plan, '2');
        assert.equal(env4.reloads().length, 1);

        // Render receipt modal -> must display "真实 DNS 执行器回读证据" for real_dns_executor!
        sandbox.fss4_draft_view_plan();
        assert.ok(elements.fss4_draft_modal.innerHTML.includes('真实 DNS 执行器回读证据'),
            'modal should display real DNS executor evidence label');

        // Sync from dbus re-probes live state instead of clobbering with stale initial revision 0!
        sandbox.fss4_draft_sync_from_dbus();
        await new Promise(r => setTimeout(r, 30));
        assert.equal(sandbox.fss4_draft_get_session().getVersions().savedRevision, 1);
        enabled.transport.close();

        // Execute opt-in auto-boot block in fresh sandbox with FSS4_REAL_DNS_TRANSPORT_ENABLED === true!
        const envBoot = makeRouterEnv('asp_autoboot');
        const bootSb = {
            console, JSON, Object, Array, String, Number, Math, Date, Promise, RegExp, Error,
            Fss4Change: Change, Fss4Txn: Txn, Fss4Drafts: Drafts, Fss4Transport: Transport,
            FSS4_REAL_DNS_TRANSPORT_ENABLED: true,
            FSS4_REAL_DNS_TRANSPORT_OPTS: {httpPost: envBoot.httpPost, wsFactory: envBoot.wsFactory},
            db_ss: {ss_basic_dns_plan: '1', ss_basic_enable: '1'},
            db_fss: {fss_data_schema: '2'},
            get_node_storage_schema: () => 2,
            E: id => elements[id] || null,
            document: {getElementById: id => elements[id] || null, body: {style: {}}},
        };
        bootSb.window = bootSb;
        bootSb.globalThis = bootSb;
        vm.runInNewContext(aspFns + '\n' + autoBootMatch[0], bootSb);
        await new Promise(r => setTimeout(r, 50));
        assert.equal(bootSb.fss4_draft_is_active(), true, 'auto-boot with flag must activate real DNS bridge');
        console.log('PASS Module_shadowsocks.asp default-OFF + opt-in + sync + modal label + auto-boot');
    }

    // 6. Fss4Transport.reconcileGuard & Fss4Transport.saveFailover (instance + top-level exports, zero HTTP fields pre-write)!
    {
        assert.equal(typeof Transport.reconcileGuard, 'function', 'Fss4Transport.reconcileGuard must be exported');
        assert.equal(typeof Transport.saveFailover, 'function', 'Fss4Transport.saveFailover must be exported');

        const s2Node = doc => Buffer.from(JSON.stringify(doc), 'utf8').toString('base64');
        const envFo = makeRouterEnv('reconcile_and_failover', {
            kv: {
                fss_data_schema: '2',
                fss_node_current: '1',
                fss_node_1: s2Node({type: '4', name: 'Sys1'}),
                fss_node_2: s2Node({type: '4', name: 'Bk2', _identity: 'u-node-2', password: 'SecretNodePass99'}),
                fss_node_3: s2Node({type: '10', l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32'}),
                ss_basic_proxy_ipv6: '1',
                ss_basic_proxy_ipv6_outbound: 'follow',
                fss_failover_node_identity: 'stale-id',
            },
        });
        const transport = Transport.createRouterTransport({httpPost: envFo.httpPost, wsFactory: envFo.wsFactory});
        assert.equal(typeof transport.reconcileGuard, 'function');
        assert.equal(typeof transport.saveFailover, 'function');

        // 6a. Top-level saveFailover success (auto-generated requestId, exact ASP values, zero HTTP fields pre-write!).
        const foOk = await Transport.saveFailover({
            schema: 2,
            backupUid: 'u-node-2',
            fields: {
                ss_failover_enable: '1',
                ss_failover_s3_2: '500',
                ss_failover_s4_1: '0',
                ss_basic_interval: '3',
                fss_node_failover_backup: '2',
                fss_node_failover_identity: 'u-node-2',
                fss_failover_node_identity: '',
            },
        }, {httpPost: envFo.httpPost, wsFactory: envFo.wsFactory});
        assert.equal(foOk.ok, true, JSON.stringify(foOk));
        assert.equal(foOk.schema, 2);
        assert.equal(foOk.backupUid, 'u-node-2');
        assert.equal(foOk.readbackVerified, true);
        assert.equal(foOk.writes, 7);
        assert.deepEqual(foOk.appliedKeys, [
            'fss_failover_node_identity', 'fss_node_failover_backup', 'fss_node_failover_identity',
            'ss_basic_interval', 'ss_failover_enable', 'ss_failover_s3_2', 'ss_failover_s4_1',
        ]);
        assert.equal(envFo.readDbus().fss_node_failover_backup, '2');
        assert.equal('fss_failover_node_identity' in envFo.readDbus(), false, 'empty cleanup key must be removed via dbus remove');
        assert.ok(envFo.httpCalls.every(c => c.fields === ''), 'HTTP /_api/ must NEVER carry fields');

        // 6b. Fault cases on saveFailover (client + bridge): SCOPE_DENIED (including cross-schema), INVALID_INPUT, INVALID_BACKUP, L3_NO_V6_LOCAL_ADDR!
        const foDenied = await transport.saveFailover({schema: 2, backupUid: null, fields: {ss_basic_dns_plan: '2'}});
        assert.equal(foDenied.ok, false);
        assert.equal(foDenied.code, 'SCOPE_DENIED');
        assert.equal(foDenied.writes, 0);

        const foCross = await transport.saveFailover({schema: 2, backupUid: 'u-node-2', fields: {ss_failover_s4_3: '2'}});
        assert.equal(foCross.ok, false);
        assert.equal(foCross.code, 'SCOPE_DENIED');
        assert.equal(foCross.writes, 0);

        const foEmpty = await transport.saveFailover({schema: 2, backupUid: null, fields: {}});
        assert.equal(foEmpty.ok, false);
        assert.equal(foEmpty.code, 'INVALID_INPUT');
        assert.equal(foEmpty.writes, 0);

        const foSelf = await transport.saveFailover({
            schema: 2, backupUid: 'u-node-1', requestId: 'FO_SELF_1',
            fields: {fss_node_failover_backup: '1', fss_node_failover_identity: 'u-node-1'},
        });
        assert.equal(foSelf.ok, false);
        assert.equal(foSelf.code, 'INVALID_BACKUP');
        assert.equal(foSelf.writes, 0);

        const foD4 = await transport.saveFailover({
            schema: 2, backupUid: 'u-node-3', requestId: 'FO_D4_1',
            fields: {fss_node_failover_backup: '3', fss_node_failover_identity: 'u-node-3'},
        });
        assert.equal(foD4.ok, false);
        assert.equal(foD4.code, 'L3_NO_V6_LOCAL_ADDR');
        assert.equal(foD4.writes, 0);

        // 6b2. Post-send WS drop during saveFailover MUST return writes: null (unknown, NOT 0!) and allow change.query readback!
        const envDrop = makeRouterEnv('failover_ws_drop', {
            dropFailoverReplyOnce: true,
            kv: {fss_data_schema: '2', ss_failover_enable: '0'},
        });
        const foDropped = await Transport.saveFailover({
            schema: 2, backupUid: null, requestId: 'FO_DROP_1',
            fields: {ss_failover_enable: '1'},
        }, {httpPost: envDrop.httpPost, wsFactory: envDrop.wsFactory});
        assert.equal(foDropped.ok, false);
        assert.equal(foDropped.code, 'TRANSPORT_UNAVAILABLE');
        assert.equal(foDropped.retry, 'query');
        assert.strictEqual(foDropped.writes, null, 'post-send WS drop must report writes: null (unknown), never 0');
        const tDropQ = Transport.createRouterTransport({httpPost: envDrop.httpPost, wsFactory: envDrop.wsFactory});
        const qDrop = await tDropQ.queryViaHttp('FO_DROP_1');
        assert.equal(qDrop.kind, 'response', JSON.stringify(qDrop));
        assert.equal(qDrop.data.requestId, 'FO_DROP_1');
        assert.equal(qDrop.data.state, 'saved_only');
        assert.deepEqual(qDrop.data.components, {failover: 'verified'});
        tDropQ.close();

        // 6c. Guard active -> saveFailover returns CONFLICT, reconcileGuard with broken DNS fails closed, then healthy DNS succeeds!
        fs.mkdirSync(envFo.txn, {recursive: true, mode: 0o700});
        const guardPath = path.join(envFo.txn, 'guard.json');
        fs.writeFileSync(guardPath, JSON.stringify({schema: 1, state: 'active', requestId: 'U_BLK', reason: 'DNS_UDP_FAILED'}), {mode: 0o600});

        const foGuarded = await transport.saveFailover({schema: 2, backupUid: null, fields: {ss_failover_enable: '0'}});
        assert.equal(foGuarded.ok, false);
        assert.equal(foGuarded.code, 'CONFLICT');
        assert.equal(foGuarded.path, 'guard');
        assert.equal(foGuarded.retry, 'reconcile');
        assert.equal(foGuarded.writes, 0);

        envFo.writeDnsState({plan: '1', daemon: 'chinadns-ng', port: 7913, udp_ok: false, tcp_ok: true, query_ok: true});
        const recFail = await transport.reconcileGuard({requestId: 'REC_FAIL_1', reason: 'beta_reconcile'});
        assert.equal(recFail.ok, false, JSON.stringify(recFail));
        assert.equal(recFail.code, 'RECONCILE_VERIFICATION_FAILED');
        assert.equal(recFail.path, 'udp');
        assert.equal(recFail.writes, 0);
        assert.ok(fs.existsSync(guardPath), 'guard.json must stay intact on failed verify');

        envFo.writeDnsState({plan: '1', daemon: 'chinadns-ng', port: 7913, udp_ok: true, tcp_ok: true, query_ok: true});
        const recOk = await Transport.reconcileGuard({
            requestId: 'REC_OK_1',
            reason: 'beta_reconcile',
            httpPost: envFo.httpPost,
            wsFactory: envFo.wsFactory,
        });
        assert.equal(recOk.ok, true, JSON.stringify(recOk));
        assert.equal(recOk.requestId, 'REC_OK_1');
        assert.equal(recOk.reconciled, true);
        assert.equal(recOk.guardState, 'unchanged');
        assert.equal(recOk.loadedRevision, recOk.savedRevision);
        assert.equal(recOk.writes, 0);
        assert.ok(!fs.existsSync(guardPath), 'guard.json must be removed on healthy reconcile');

        // 6d. TRANSPORT_UNAVAILABLE when WS is down!
        envFo.env.FSS4_WS_AVAILABLE = '0';
        const foDown = await Transport.saveFailover({schema: 2, backupUid: null, fields: {ss_failover_enable: '0'}}, {
            httpPost: envFo.httpPost, wsFactory: envFo.wsFactory,
        });
        assert.equal(foDown.ok, false);
        assert.equal(foDown.code, 'TRANSPORT_UNAVAILABLE');
        assert.equal(foDown.writes, 0);

        const recDown = await Transport.reconcileGuard({httpPost: envFo.httpPost, wsFactory: envFo.wsFactory});
        assert.equal(recDown.ok, false);
        assert.equal(recDown.code, 'TRANSPORT_UNAVAILABLE');
        assert.equal(recDown.writes, 0);

        assert.ok(envFo.httpCalls.every(c => c.fields === ''), 'all HTTP calls kept fields === ""');
        transport.close();
        console.log('PASS Fss4Transport.reconcileGuard & Fss4Transport.saveFailover');
    }

    // 7. Fss4Maintenance #main Beta controlled bridge & guard reconcile card (zero auto-network on mount)!
    {
        const envCard = makeRouterEnv('maint_bridge_card');
        fs.mkdirSync(envCard.txn, {recursive: true, mode: 0o700});
        const gPath = path.join(envCard.txn, 'guard.json');
        fs.writeFileSync(gPath, JSON.stringify({schema: 1, state: 'active', requestId: 'U_CARD_G', reason: 'DNS_UDP_FAILED'}), {mode: 0o600});

        class MiniEl {
            constructor(doc, tag) {
                this.ownerDocument = doc; this.tagName = String(tag).toLowerCase();
                this.childNodes = []; this.parentNode = null; this.style = {}; this.attributes = {};
                this.className = ''; this._text = ''; this._listeners = {}; this.disabled = false; this.type = '';
            }
            get firstChild() { return this.childNodes[0] || null; }
            set textContent(v) { this._text = String(v); this.childNodes = []; }
            get textContent() { return this.childNodes.length ? this.childNodes.map(c => c.textContent).join('') + this._text : this._text; }
            appendChild(c) { c.parentNode = this; this.childNodes.push(c); return c; }
            removeChild(c) { const i = this.childNodes.indexOf(c); if (i >= 0) this.childNodes.splice(i, 1); c.parentNode = null; return c; }
            setAttribute(k, v) { this.attributes[k] = String(v); }
            getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
            addEventListener(t, fn) { (this._listeners[t] || (this._listeners[t] = [])).push(fn); }
            click() { if (!this.disabled) for (const fn of (this._listeners.click || []).slice()) fn({type: 'click', target: this}); }
        }
        const doc = {createElement: tag => new MiniEl(doc, tag)};
        const rootEl = doc.createElement('div');
        const findBtn = label => {
            let found = null;
            const walk = n => { if (!found && n.tagName === 'button' && n.textContent.includes(label)) found = n; for (const c of n.childNodes) walk(c); };
            walk(rootEl);
            return found;
        };

        let enableClicks = 0;
        const handle = Maintenance.mountMaintenance(rootEl, {
            document: doc,
            route: 'main',
            transport: Transport,
            transportOpts: {httpPost: envCard.httpPost, wsFactory: envCard.wsFactory},
            enableRealDnsBridge: async () => {
                enableClicks += 1;
                return {ok: true, code: null, writes: 0};
            },
        });
        handle.render();
        assert.equal(envCard.httpCalls.length, 0, 'mounting maintenance card must make zero auto-network calls');
        assert.ok(rootEl.textContent.includes('4.0 受控路由桥与保护态对账（Beta 实机）'));
        assert.equal(findBtn('核对并解除保护态 (Reconcile)').disabled, true, 'reconcile button stays disabled before probe');

        // Explicit probe click -> shows active guard & enables Reconcile button (without leaking sessionToken)!
        await handle.actions.onProbeBridge();
        assert.equal(envCard.httpCalls.length, 1);
        assert.ok(rootEl.textContent.includes('active'));
        assert.ok(rootEl.textContent.includes('dns.plan'));
        assert.ok(!/S[0-9a-f]{64}/.test(rootEl.textContent), 'rendered card must never leak sessionToken');
        assert.equal(findBtn('核对并解除保护态 (Reconcile)').disabled, false, 'reconcile button enabled when guardState !== unchanged');

        // Explicit enable DNS bridge click!
        await handle.actions.onEnableRealDnsBridge();
        assert.equal(enableClicks, 1);
        assert.ok(rootEl.textContent.includes('已在本会话启用 DNS 受控事务桥'));

        // Explicit reconcile click -> clears guard.json and updates rendered card to unchanged!
        await handle.actions.onReconcileBridge();
        assert.ok(!fs.existsSync(gPath));
        assert.ok(rootEl.textContent.includes('已解除保护态'));
        // Even when guardState === 'unchanged', reconcile button remains available once probed
        // so operators can clear unguarded blocking tasks (e.g. crashed loading tasks)!
        assert.equal(findBtn('核对并解除保护态 (Reconcile)').disabled, false, 'reconcile button stays enabled once probed even when guardState === unchanged');

        // Place an unguarded crashed loading task while guardState === 'unchanged' and clear it via the button!
        const blkTaskPath = path.join(envCard.txn, 'tasks', 'unguarded_blk.json');
        fs.writeFileSync(blkTaskPath, JSON.stringify({
            schema: 1, requestId: 'U_UNGUARDED_BLK', operatorId: 'router-admin',
            stage: 'loading', terminal: false, runStarted: true, receipt: {state: 'loading'},
        }), {mode: 0o600});
        await handle.actions.onReconcileBridge();
        assert.ok(rootEl.textContent.includes('已完成对账核对'));
        assert.ok(rootEl.textContent.includes('U_UNGUARDED_BLK'));
        const archivedBlk = JSON.parse(fs.readFileSync(blkTaskPath, 'utf8'));
        assert.equal(archivedBlk.terminal, true);
        assert.equal(archivedBlk.stage, 'reconciled');
        console.log('PASS Fss4Maintenance #main Beta bridge & guard reconcile card');
    }

    console.log('ALL fss4_transport.js tests passed!');
}

module.exports = {makeRouterEnv};
if (require.main === module) runTests().catch(err => {
    console.error(err);
    process.exit(1);
});

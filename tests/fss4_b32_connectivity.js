'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const {execFileSync, spawn, spawnSync} = require('node:child_process');
let makeRouterEnv = null;

const scriptDir = path.join(__dirname, '..', 'fancyss', 'scripts');
const bridgePath = path.join(scriptDir, 'ss_fss4_bridge.sh');
const BB = process.env.FSS_TEST_BUSYBOX || 'busybox';
const BIN_DIR = process.env.FSS4_TEST_STATUS_DIR || path.join(__dirname, '..', 'binaries', 'status-tool');
const ST_BIN = process.env.FSS4_TEST_STATUS_TOOL || path.join(BIN_DIR, 'status-tool-v0.1.4-linux-x86_64');
const SC_BIN = process.env.FSS4_TEST_STATUSCTL || path.join(BIN_DIR, 'statusctl-v0.1.4-linux-x86_64');

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const decodeB64 = (s) => JSON.parse(Buffer.from(String(s).trim(), 'base64url').toString('utf8'));
const encB64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64');
const link = (target, p) => { fs.rmSync(p, {force: true}); fs.symlinkSync(target, p); };
const tcpRow = (ip, port, ino) => `0: ${ip}:${port} 0:0 0A 0 0 0 0 0 ${ino}\n`;

const BASE_KV = {
    ss_basic_enable: '1',
    ss_basic_status: '1',
    ss_basic_status_mode: 'once',
    ss_failover_enable: '0',
    ss_basic_proxy_ipv6: '0',
    ss_basic_curl: 'http://china-check.example.test/204',
    ss_basic_furl: 'http://foreign-check.example.test/204',
};

const DATA_KEYS = ['at', 'china', 'exit', 'foreign4', 'foreign6', 'schema', 'state', 'writes'];
const ITEM_KEYS = ['ms', 'reason', 'result'];

function assertCleanData(data) {
    assert.deepEqual(Object.keys(data).sort(), DATA_KEYS.slice().sort());
    assert.equal(data.schema, 1);
    assert.equal(data.writes, 0);
    assert(Number.isInteger(data.at) && data.at >= 0);
    for (const k of ['china', 'foreign4', 'foreign6']) {
        const v = data[k];
        if (v === null) continue;
        assert.deepEqual(Object.keys(v).sort(), ITEM_KEYS.slice().sort());
        if (v.result === 'unknown') {
            assert.deepEqual(v, {result: 'unknown', ms: null, reason: null});
        } else if (v.result === 'ok') {
            assert(Number.isInteger(v.ms) && v.ms >= 0);
            assert.equal(v.reason, null);
        } else {
            assert.equal(v.result, 'failed');
            assert(Number.isInteger(v.ms) && v.ms >= 0);
            assert(['timeout', 'dns', 'refused', 'network', 'proxy', 'http', 'other'].includes(v.reason));
        }
    }
}

function assertNoLeak(text) {
    const needles = [
        '127.0.0.1', '192.168.', 'example.test', '.invalid', 'node-host',
        '"url"', 'remote_addr', 'ConnectionTimedOut', 'TemporaryNameServerFailure',
        'UnknownHostName', 'Socks', 'socks5://', '/proc/',
    ];
    for (const n of needles) assert.ok(!text.includes(n), `leaked ${n} in ${text}`);
}

function mkItem(name, ok, statusCode, elapsedMs, error) {
    return {
        name, ok, status_code: statusCode, elapsed_ms: elapsedMs, error,
        url: 'http://payload-secret.example.test/probe', remote_addr: '203.0.113.7:443',
    };
}

function writePayload(file, rows, stamp = 1798878279000) {
    fs.writeFileSync(file, JSON.stringify({updated_at_ms: stamp, results: rows}));
}

function putProc(root, pid, name, start, exe, fds = [], withComm = true) {
    const dir = path.join(root, 'proc', String(pid));
    fs.mkdirSync(path.join(dir, 'fd'), {recursive: true});
    if (withComm) fs.writeFileSync(path.join(dir, 'comm'), name + '\n');
    const fields = [String(pid), `(${name})`];
    for (let i = 0; i < 19; i++) fields.push('1');
    fields.push(String(start));
    fs.writeFileSync(path.join(dir, 'stat'), fields.join(' ') + '\n');
    link(exe, path.join(dir, 'exe'));
    for (const pair of fds) link(`socket:[${pair[1]}]`, path.join(dir, 'fd', String(pair[0])));
    return dir;
}

function setupPlainXray(e, kv = {}) {
    const root = e.dir;
    const node = {_id: '1', _schema: 2, type: '4', server: 'node-host.invalid', port: '443'};
    const db = Object.assign({}, e.readDbus(), BASE_KV, kv, {
        fss_data_schema: '2',
        fss_node_current: '1',
        fss_node_1: encB64(node),
        ss_basic_xray_node_hot_switch: '0',
    });
    if (!Object.prototype.hasOwnProperty.call(kv, 'ss_basic_mode')) db.ss_basic_mode = '1';
    e.writeDbus(db);
    putProc(root, 22, 'xray', 4242, '/data/xray', [[1, 101], [2, 102]]);
    fs.writeFileSync(path.join(root, 'proc/net/tcp'),
        tcpRow('0100007F', '5BA0', 101) + tcpRow('00000000', '0D05', 102));
    fs.writeFileSync(path.join(root, 'proc/net/tcp6'), '');
    const cfg = {
        outbounds: [{tag: 'proxy', protocol: 'vless', settings: {vnext: [{address: node.server, port: 443}]}}],
        inbounds: [
            {port: 23456, protocol: 'socks', listen: '127.0.0.1'},
            {port: 3333, protocol: 'dokodemo-door'},
        ],
        routing: {rules: []},
    };
    fs.writeFileSync(path.join(root, 'koolshare/ss/xray.json'), JSON.stringify(cfg));
}

function setupShuntXray(e, kv = {}) {
    const root = e.dir;
    e.writeDbus(Object.assign({}, e.readDbus(), BASE_KV, {
        ss_basic_mode: '7',
        ss_basic_shunt_unified: '1',
        ss_basic_shunt_default_node: '1',
    }, kv));
    putProc(root, 22, 'xray', 5151, '/data/xray', [[1, 201], [2, 202]]);
    fs.writeFileSync(path.join(root, 'proc/net/tcp'),
        tcpRow('0100007F', '2765', 201) + tcpRow('0100007F', '5BA0', 202));
    fs.writeFileSync(path.join(root, 'proc/net/tcp6'), '');
}

function installMockTool(e) {
    const tool = path.join(e.dir, 'koolshare/bin/status-tool');
    const lines = [
        '#!/bin/sh',
        '{ printf "CALL\\n"; for a in "$@"; do printf "%s\\n" "$a"; done; printf "END\\n"; } >> "$MOCK_LOG"',
        'state=""',
        'prev=""',
        'for a in "$@"; do',
        '    if [ "$prev" = "--state-file" ]; then state="$a"; fi',
        '    prev="$a"',
        'done',
        'if [ -n "${MOCK_SLEEP:-}" ]; then sleep "$MOCK_SLEEP"; fi',
        'if [ -n "${MOCK_PRE:-}" ]; then "$MOCK_PRE"; fi',
        'if [ "${MOCK_FAIL:-0}" = "1" ]; then exit 1; fi',
        'if [ "$1" = "once" ]; then',
        '    cat "$MOCK_PAYLOAD"',
        '    exit 0',
        'fi',
        'if [ -n "$state" ]; then',
        '    cp "$MOCK_PAYLOAD" "$state"',
        '    exit 0',
        'fi',
        'exit 9',
        '',
    ];
    fs.writeFileSync(tool, lines.join('\n'), {mode: 0o755});
    fs.chmodSync(tool, 0o755);
    const base = path.join(e.mockDir, 'status-tool');
    const log = base + '.log';
    const payload = base + '.json';
    e.env.MOCK_LOG = log;
    e.env.MOCK_PAYLOAD = payload;
    return {tool, log, payload};
}

function installMockCtl(e) {
    const ctl = path.join(e.dir, 'koolshare/bin/statusctl');
    const lines = [
        '#!/bin/sh',
        '{ printf "CALL\\n"; for a in "$@"; do printf "%s\\n" "$a"; done; printf "END\\n"; } >> "$MOCK_CTL_LOG"',
        'if [ -n "${MOCK_CTL_PRE:-}" ]; then "$MOCK_CTL_PRE"; fi',
        'if [ "${MOCK_CTL_FAIL:-0}" = "1" ]; then echo "error:fail"; exit 1; fi',
        'f="$FSS4_TEST_ROOT/tmp/upload/ss_status_daemon.json"',
        'if [ "${MOCK_CTL_NO_UPDATE:-0}" != "1" ]; then',
        '    jq \'.updated_at_ms = ((.updated_at_ms | floor) + 1000)\' "$f" > "$f.new" && mv "$f.new" "$f"',
        'fi',
        'printf "http://127.0.0.1:9999/legacy-leak remote_addr socks5://canary\\n"',
        'exit 0',
        '',
    ];
    fs.writeFileSync(ctl, lines.join('\n'), {mode: 0o755});
    fs.chmodSync(ctl, 0o755);
    const log = path.join(e.mockDir, 'statusctl.log');
    e.env.MOCK_CTL_LOG = log;
    return {ctl, log};
}

function setServeProducer(e, opts = {}) {
    const root = e.dir;
    const spid = opts.pid || 98765;
    const dir = putProc(root, spid, 'status-tool', opts.start || 777, opts.exe || '/koolshare/bin/status-tool', [], false);
    const args = opts.args || [
        '/koolshare/bin/status-tool', 'serve',
        '--socket-path', '/tmp/status-tool.sock',
        '--china-url', BASE_KV.ss_basic_curl,
        '--foreign-url', BASE_KV.ss_basic_furl,
        '--proxy-ipv6', '0',
        '--foreign-proxy', 'socks5://127.0.0.1:23456',
        '--state-file', '/tmp/upload/ss_status_daemon.json',
    ];
    const argv = typeof args === 'string' ? args.split(' ') : args;
    fs.writeFileSync(path.join(dir, 'cmdline'), argv.join('\0') + '\0');
    fs.writeFileSync(path.join(root, 'var/run/status-tool-serve.pid'), String(spid) + '\n');
    if (opts.socket !== false) fs.writeFileSync(path.join(root, 'tmp/status-tool.sock'), '');
}

function readCalls(file) {
    if (!fs.existsSync(file)) return [];
    const lines = fs.readFileSync(file, 'utf8').split('\n');
    const calls = [];
    let cur = null;
    for (const l of lines) {
        if (l === 'CALL') cur = [];
        else if (l === 'END') { if (cur) calls.push(cur); cur = null; }
        else if (cur !== null) cur.push(l);
    }
    return calls;
}

function checkEnvelope(out, text) {
    assert.equal(out.v, 1);
    assert.equal(out.method, 'connectivity-probe');
    if (out.kind === 'response') {
        assertDeepKeys(out.data);
    } else {
        assert.equal(out.kind, 'error');
        assert.equal(out.data.writes, 0);
    }
    assert(!text.includes('http://evil'));
}

function assertDeepKeys(data) {
    assertCleanData(data);
    assertNoLeak(JSON.stringify(data));
}

function cliEnv(e, extra = {}) {
    const dirs = e.env.PATH.split(path.delimiter);
    const origBin = dirs[0];
    const cleanBin = path.join(e.mockDir, 'clean-bin');
    if (!fs.existsSync(cleanBin)) {
        fs.mkdirSync(cleanBin, {recursive: true});
        for (const f of fs.readdirSync(origBin)) {
            if (f === 'http_response') continue;
            fs.symlinkSync(path.join(origBin, f), path.join(cleanBin, f));
        }
    }
    return Object.assign({}, e.env, extra, {PATH: [cleanBin].concat(dirs.slice(1)).join(path.delimiter)});
}

function callBridge(e, args = ['connectivity-probe'], extraEnv = {}, useSh = false) {
    const argv = useSh ? [bridgePath, '123', ...args] : ['ash', bridgePath, '123', ...args];
    const r = spawnSync(useSh ? 'sh' : BB, argv, {
        env: cliEnv(e, extraEnv), encoding: 'utf8', timeout: 30000,
    });
    assert.equal(r.status, 0, `bridge exit ${r.status}: ${r.stderr}`);
    const b64 = r.stdout.trim();
    assert(b64 && !/[\r\n]/.test(b64), `single-line base64 output: stderr=${r.stderr}`);
    const out = decodeB64(b64);
    checkEnvelope(out, JSON.stringify(out));
    return out;
}

function callBridgeAsync(e, args, extraEnv, ctx) {
    return new Promise((resolve, reject) => {
        const t0 = Date.now();
        const p = spawn(BB, ['ash', bridgePath, '123', ...args], {env: cliEnv(e, extraEnv)});
        ctx.procs.push(p);
        let out = '';
        let err = '';
        p.stdout.on('data', d => { out += d.toString(); });
        p.stderr.on('data', d => { err += d.toString(); });
        p.on('error', reject);
        p.on('close', code => {
            try {
                assert.equal(code, 0, `async exit ${code}: ${err}`);
                const envObj = decodeB64(out.trim());
                checkEnvelope(envObj, JSON.stringify(envObj));
                resolve({envObj, ms: Date.now() - t0});
            } catch (ex) {
                reject(ex);
            }
        });
    });
}

function staticChecks() {
    const b = fs.readFileSync(bridgePath, 'utf8');
    const s = fs.readFileSync(path.join(scriptDir, 'ss_fss4_status_read.sh'), 'utf8');
    assert.ok(b.includes('runtime-read|router-control|dig-sample|connectivity-probe)'));
    assert.match(b, /connectivity-probe\)\s*\n\s*\[ "\$#" = 1 \]/);
    assert.ok(s.includes('fss4_status_capture()') && s.includes('fss4_status_producer()'));
    const added = s.slice(s.indexOf('# connectivity-probe (design 7.3)'));
    assert(added.length > 2000);
    assert.doesNotMatch(added, /dbus\s+(set|remove|call)|nvram\s+set|killall|ssconfig\.sh|dummy_script\.sh/);
}

function part1Basics(ctx) {
    for (const name of ['ss_fss4_bridge.sh', 'ss_fss4_status_read.sh', 'ss_fss4_runtime.sh']) {
        const p = path.join(scriptDir, name);
        execFileSync('sh', ['-n', p]);
        execFileSync(BB, ['ash', '-n', p]);
    }
    const e = ctx.newEnv('basic');
    setupPlainXray(e);
    for (const extra of [['http://evil'], ['http://evil', 'x']]) {
        const bad = callBridge(e, ['connectivity-probe', ...extra]);
        assert.equal(bad.kind, 'error');
        assert.equal(bad.data.writes, 0);
    }
    const hpBad = e.httpPost('/_api/', {method: 'ss_fss4_bridge.sh', id: 4321, fields: '', params: ['connectivity-probe', 'http://evil']});
    const hpBadEnv = decodeB64(hpBad.result);
    assert.equal(hpBadEnv.kind, 'error');
    assert.equal(hpBadEnv.data.writes, 0);

    e.writeDbus(Object.assign({}, e.readDbus(), {ss_basic_enable: '0'}));
    for (const shMode of [false, true]) {
        const r = callBridge(e, ['connectivity-probe'], {}, shMode);
        assert.equal(r.kind, 'response');
        assert.equal(r.data.state, 'disabled');
        assert.equal(r.data.exit, null);
        assert.equal(r.data.china, null);
        assert.equal(r.data.foreign4, null);
        assert.equal(r.data.foreign6, null);
    }
    const hpDis = decodeB64(e.httpPost('/_api/', {method: 'ss_fss4_bridge.sh', id: 4322, fields: '', params: ['connectivity-probe']}).result);
    assert.equal(hpDis.kind, 'response');
    assert.equal(hpDis.method, 'connectivity-probe');
    assert.equal(hpDis.data.state, 'disabled');

    const noOwner = ctx.newEnv('no-owner');
    noOwner.writeDbus(Object.assign({}, noOwner.readDbus(), BASE_KV));
    assert.equal(callBridge(noOwner).data.state, 'unsupported');
    noOwner.writeDbus(Object.assign({}, noOwner.readDbus(), {ss_basic_mode: '7'}));
    assert.equal(callBridge(noOwner).data.state, 'unsupported');

    const noFd = ctx.newEnv('no-fd');
    setupPlainXray(noFd);
    const mkNoFd = installMockTool(noFd);
    fs.unlinkSync(path.join(noFd.dir, 'proc/22/fd/1'));
    assert.equal(callBridge(noFd).data.state, 'unsupported');
    assert.equal(readCalls(mkNoFd.log).length, 0);
}

function argAfter(argv, flag) {
    const i = argv.indexOf(flag);
    assert(i >= 0 && i + 1 < argv.length, `missing ${flag}`);
    return argv[i + 1];
}

function part2Once(ctx) {
    execFileSync('sh', ['-c', '. "$1"; fss4_conn_bounded 1 sleep 3 && exit 9; exit 0', 'b',
        path.join(scriptDir, 'ss_fss4_status_read.sh')], {timeout: 5000});

    const e = ctx.newEnv('once');
    setupPlainXray(e, {ss_basic_status_mode: 'once'});
    const root = e.dir;
    const mock = installMockTool(e);

    writePayload(mock.payload, [
        mkItem('china', true, 204, 24, 'ok'),
        mkItem('foreign4', false, 0, 5000, 'ConnectionTimedOut'),
    ], 1798878279000);
    const r1 = callBridge(e).data;
    assert.equal(r1.state, 'ok');
    assert.equal(r1.exit, 'proxy');
    assert.deepEqual(r1.china, {result: 'ok', ms: 24, reason: null});
    assert.deepEqual(r1.foreign4, {result: 'failed', ms: 5000, reason: 'timeout'});
    assert.equal(r1.foreign6, null);
    assert.equal(r1.at, Math.floor(1798878279000 / 1000));

    const calls = readCalls(mock.log);
    assert.equal(calls.length, 1);
    const argv = calls[0];
    assert.equal(argv[0], 'daemon');
    assert.equal(argAfter(argv, '--china-url'), BASE_KV.ss_basic_curl);
    assert.equal(argAfter(argv, '--foreign-url'), BASE_KV.ss_basic_furl);
    assert.equal(argAfter(argv, '--proxy-ipv6'), '0');
    assert.equal(argAfter(argv, '--foreign-proxy'), 'socks5://127.0.0.1:23456');
    assert(argv.includes('--once'));
    const stateArg = argAfter(argv, '--state-file');
    assert(stateArg.startsWith(e.env.TMPDIR + path.sep));
    assert(!stateArg.startsWith(path.join(root, 'tmp', 'upload')));
    assert.deepEqual(fs.readdirSync(e.env.TMPDIR), []);

    const pairs = [
        ['TimedOut', {result: 'failed', ms: 50, reason: 'timeout'}, 50],
        ['UnknownHostName', {result: 'failed', ms: 12, reason: 'dns'}, 12],
        ['TemporaryNameServerFailure', {result: 'failed', ms: 13, reason: 'dns'}, 13],
        ['ConnectionRefused', {result: 'failed', ms: 3, reason: 'refused'}, 3],
        ['NetworkUnreachable', {result: 'failed', ms: 4, reason: 'network'}, 4],
        ['ConnectionResetByPeer', {result: 'failed', ms: 6, reason: 'network'}, 6],
        ['SocksConnect', {result: 'failed', ms: 11, reason: 'proxy'}, 11],
    ];
    for (const row of pairs) {
        writePayload(mock.payload, [mkItem('china', false, 0, row[2], row[0]), mkItem('foreign4', true, 200, 33, 'ok')]);
        const d = callBridge(e).data;
        assert.equal(d.state, 'ok');
        assert.deepEqual(d.china, row[1], `case ${row[0]}`);
        assert.deepEqual(d.foreign4, {result: 'ok', ms: 33, reason: null});
    }

    writePayload(mock.payload, [mkItem('china', false, 503, 70, 'BadStatus'), mkItem('foreign4', true, 200, 33, 'ok')]);
    assert.deepEqual(callBridge(e).data.china, {result: 'failed', ms: 70, reason: 'http'});
    writePayload(mock.payload, [mkItem('china', true, 500, 71, 'ok'), mkItem('foreign4', true, 200, 33, 'ok')]);
    assert.deepEqual(callBridge(e).data.china, {result: 'failed', ms: 71, reason: 'http'});
    writePayload(mock.payload, [mkItem('china', false, 0, 9, 'WeirdError'), mkItem('foreign4', true, 200, 33, 'ok')]);
    assert.deepEqual(callBridge(e).data.china, {result: 'failed', ms: 9, reason: 'other'});

    const noMs = mkItem('china', false, 0, 0, 'ConnectionRefused');
    delete noMs.elapsed_ms;
    writePayload(mock.payload, [noMs, mkItem('foreign4', true, 200, 33, 'ok')]);
    assert.deepEqual(callBridge(e).data.china, {result: 'failed', ms: 0, reason: 'refused'});

    writePayload(mock.payload, []);
    const m = callBridge(e).data;
    assert.deepEqual(m.china, {result: 'unknown', ms: null, reason: null});
    assert.deepEqual(m.foreign4, {result: 'unknown', ms: null, reason: null});
}

function part2bOnceModes(ctx) {
    const g = ctx.newEnv('once-extra');
    setupPlainXray(g);
    const mock = installMockTool(g);

    writePayload(mock.payload, [{name: 'china', ok: 'yes', status_code: 204, elapsed_ms: 3}]);
    assert.deepEqual(callBridge(g).data.china, {result: 'unknown', ms: null, reason: null});

    writePayload(mock.payload, [
        mkItem('china', true, 204, 20, 'ok'),
        mkItem('foreign4', true, 204, 90, 'ok'),
        mkItem('foreign6', false, 0, 1200, 'SocksAuth'),
    ]);
    g.writeDbus(Object.assign({}, g.readDbus(), {ss_basic_proxy_ipv6: '1'}));
    const r6 = callBridge(g).data;
    assert.equal(r6.state, 'ok');
    assert.deepEqual(r6.foreign6, {result: 'failed', ms: 1200, reason: 'proxy'});
    assert.equal(argAfter(readCalls(mock.log).slice(-1)[0], '--proxy-ipv6'), '1');

    assert.equal(callBridge(g, ['connectivity-probe'], {MOCK_FAIL: '1'}).data.state, 'not_ready');

    const sh = ctx.newEnv('shunt-once');
    setupShuntXray(sh);
    const shMock = installMockTool(sh);
    writePayload(shMock.payload, [mkItem('china', true, 204, 15, 'ok'), mkItem('foreign4', true, 204, 45, 'ok')]);
    const shR = callBridge(sh).data;
    assert.equal(shR.state, 'ok');
    assert.equal(shR.exit, 'proxy');
}

function part2cDirectAndPlain(ctx) {
    const fb = ctx.newEnv('plain-fallback');
    setupPlainXray(fb);
    const fbMock = installMockTool(fb);
    writePayload(fbMock.payload, [mkItem('china', true, 204, 19, 'ok'), mkItem('foreign4', true, 204, 41, 'ok')]);
    fs.unlinkSync(path.join(fb.dir, 'koolshare/ss/xray.json'));
    const fr = callBridge(fb).data;
    assert.equal(fr.state, 'ok');
    assert.equal(fr.china.ms, 19);

    for (const unified of ['1', '0']) {
        const d = ctx.newEnv('direct-mode');
        setupShuntXray(d, {ss_basic_shunt_default_node: 'DIRECT', ss_basic_shunt_unified: unified});
        const dm = installMockTool(d);
        writePayload(dm.payload, [mkItem('china', true, 204, 17, 'ok'), mkItem('foreign4', true, 204, 88, 'ok')]);
        const r = callBridge(d).data;
        assert.equal(r.state, 'ok');
        assert.equal(r.exit, 'direct');
        assert.deepEqual(r.china, {result: 'ok', ms: 17, reason: null});
        assert.equal(r.foreign4, null);
        assert.equal(r.foreign6, null);
        const last = readCalls(dm.log).slice(-1)[0];
        assert.equal(last[0], 'once');
        assert.equal(argAfter(last, '--mode'), 'direct');
        assert.equal(argAfter(last, '--url'), BASE_KV.ss_basic_curl);
        assert(!last.includes('--foreign-proxy'));
        assert(!last.includes('--foreign-url'));
        assert(!last.includes(BASE_KV.ss_basic_furl));
        assert.deepEqual(fs.readdirSync(path.join(d.dir, 'tmp', 'upload')), []);
    }
}
async function part3LockAndSnapshot(ctx) {
    const e = ctx.newEnv('snapshot');
    setupPlainXray(e, {ss_basic_status_mode: 'once'});
    const root = e.dir;
    const mock = installMockTool(e);
    const sentinel = path.join(root, 'tmp/upload/sentinel.bin');
    const sentinelBuf = Buffer.from('do-not-touch-public-upload', 'utf8');
    fs.writeFileSync(sentinel, sentinelBuf);
    const sentMtime = fs.statSync(sentinel).mtimeMs;

    writePayload(mock.payload, [mkItem('china', true, 204, 22, 'ok'), mkItem('foreign4', true, 204, 40, 'ok')]);
    callBridge(e);

    const kvBefore = JSON.stringify(e.readDbus());
    const xrayHash = sha256(fs.readFileSync(path.join(root, 'koolshare/ss/xray.json')));
    const cronHash = sha256(fs.readFileSync(path.join(root, 'etc/crontabs/root')));
    const upBefore = fs.readdirSync(path.join(root, 'tmp/upload')).sort();

    writePayload(mock.payload, [mkItem('china', true, 204, 23, 'ok'), mkItem('foreign4', false, 0, 5000, 'ConnectionTimedOut')]);
    assert.equal(callBridge(e).data.state, 'ok');
    assert.equal(callBridge(e, ['connectivity-probe'], {MOCK_FAIL: '1'}).data.state, 'not_ready');
    assert.equal(callBridge(e, ['connectivity-probe'], {}, true).data.state, 'ok');

    assert.equal(JSON.stringify(e.readDbus()), kvBefore);
    assert.deepEqual(e.dbusSets(), []);
    const dbusTail = fs.readFileSync(path.join(root, 'dbus.log'), 'utf8');
    assert(!/^remove /m.test(dbusTail));
    assert.deepEqual(e.reloads(), []);
    assert.equal(sha256(fs.readFileSync(path.join(root, 'koolshare/ss/xray.json'))), xrayHash);
    assert.equal(sha256(fs.readFileSync(path.join(root, 'etc/crontabs/root'))), cronHash);
    assert.deepEqual(fs.readdirSync(path.join(root, 'tmp/upload')).sort(), upBefore);
    assert.equal(sha256(fs.readFileSync(sentinel)), sha256(sentinelBuf));
    assert.equal(fs.statSync(sentinel).mtimeMs, sentMtime);
    assert.deepEqual(fs.readdirSync(e.env.TMPDIR), []);
    const lockPath = path.join(root, 'tmp', 'fss4-connectivity-probe.lock');
    assert(/^\d+\n?$/.test(fs.readFileSync(lockPath, 'utf8')));

    const lEnv = ctx.newEnv('lock-race');
    setupPlainXray(lEnv, {ss_basic_status_mode: 'once'});
    const lMock = installMockTool(lEnv);
    writePayload(lMock.payload, [mkItem('china', true, 204, 20, 'ok'), mkItem('foreign4', true, 204, 40, 'ok')]);
    const slow = callBridgeAsync(lEnv, ['connectivity-probe'], {MOCK_SLEEP: '8'}, ctx);
    let slowDone = false;
    slow.then(() => { slowDone = true; }, () => {});
    try {
        const lLock = path.join(lEnv.dir, 'tmp', 'fss4-connectivity-probe.lock');
        const lockDeadline = Date.now() + 15000;
        let lockReady = false;
        while (Date.now() < lockDeadline) {
            try {
                if (/^\d+\n?$/.test(fs.readFileSync(lLock, 'utf8'))) { lockReady = true; break; }
            } catch (err) {}
            await new Promise(r => setTimeout(r, 50));
        }
        assert(lockReady, 'lock file holds PID during probe');
        const rBusy = callBridge(lEnv).data;
        assert.equal(rBusy.state, 'busy');
        assert.equal(rBusy.china, null);
        assert.equal(slowDone, false, 'busy returned without queueing');
        const first = await slow;
        assert.equal(first.envObj.data.state, 'ok');
        fs.writeFileSync(lLock, '99999999\n');
        assert.equal(callBridge(lEnv).data.state, 'ok');
    } finally {
        await slow.catch(() => {});
    }
}


function serveArgs(proxy, sub, state) {
    const p = proxy || 'socks5://127.0.0.1:23456';
    const s = sub || 'serve';
    const f = state || '/tmp/upload/ss_status_daemon.json';
    return '/koolshare/bin/status-tool ' + s + ' --foreign-proxy ' + p + ' --state-file ' + f;
}

function part4Serve(ctx) {
    const e = ctx.newEnv('serve');
    setupPlainXray(e, {ss_basic_status_mode: 'serve', ss_failover_enable: '0'});
    const root = e.dir;
    const mc = installMockCtl(e);
    const pubSf = path.join(root, 'tmp/upload/ss_status_daemon.json');
    const sock = path.join(root, 'tmp/status-tool.sock');
    const resetFile = () => {
        putProc(root, 22, 'xray', 4242, '/data/xray', [[1, 101], [2, 102]]);
        setServeProducer(e);
        writePayload(pubSf, [mkItem('china', true, 204, 10, 'ok'), mkItem('foreign4', true, 204, 20, 'ok')], 1700000000000);
    };
    resetFile();
    const r1 = callBridge(e).data;
    assert.equal(r1.state, 'ok');
    assert.equal(r1.exit, 'proxy');
    assert.deepEqual(r1.china, {result: 'ok', ms: 10, reason: null});
    assert.deepEqual(r1.foreign4, {result: 'ok', ms: 20, reason: null});
    assert.equal(r1.at, 1700000001);
    assert.deepEqual(readCalls(mc.log)[0], ['--socket-path', sock, '--timeout-ms', '8000', 'probe-once']);

    fs.unlinkSync(sock);
    assert.equal(callBridge(e).data.state, 'not_ready');
    resetFile();

    fs.renameSync(mc.ctl, mc.ctl + '.off');
    assert.equal(callBridge(e).data.state, 'not_ready');
    fs.renameSync(mc.ctl + '.off', mc.ctl);

    setServeProducer(e, {args: serveArgs('socks5://127.0.0.1:19999')});
    assert.equal(callBridge(e).data.state, 'not_ready');
    setServeProducer(e, {args: serveArgs(null, 'once')});
    assert.equal(callBridge(e).data.state, 'not_ready');
    setServeProducer(e, {args: serveArgs(null, 'serve', 'other.json')});
    assert.equal(callBridge(e).data.state, 'not_ready');
    resetFile();
    setServeProducer(e, {exe: '/bin/sh'});
    assert.equal(callBridge(e).data.state, 'not_ready');
    resetFile();
}

function part4bServeDrift(ctx) {
    const e = ctx.newEnv('serve-drift');
    setupPlainXray(e, {ss_basic_status_mode: 'serve', ss_failover_enable: '0'});
    const root = e.dir;
    installMockCtl(e);
    setServeProducer(e);
    const pubSf = path.join(root, 'tmp/upload/ss_status_daemon.json');
    writePayload(pubSf, [mkItem('china', true, 204, 10, 'ok'), mkItem('foreign4', true, 204, 20, 'ok')], 1700000000000);

    assert.equal(callBridge(e, ['connectivity-probe'], {MOCK_CTL_FAIL: '1'}).data.state, 'not_ready');
    assert.equal(callBridge(e, ['connectivity-probe'], {MOCK_CTL_NO_UPDATE: '1'}).data.state, 'not_ready');
    assert.equal(callBridge(e).data.state, 'ok');

    const driftProxy = path.join(e.mockDir, 'drift-proxy.sh');
    fs.writeFileSync(driftProxy, `#!/bin/sh\nsed -i 's/ 4242$/ 4243/' '${root}/proc/22/stat'\n`, {mode: 0o755});
    fs.chmodSync(driftProxy, 0o755);
    assert.equal(callBridge(e, ['connectivity-probe'], {MOCK_CTL_PRE: driftProxy}).data.state, 'not_ready');

    putProc(root, 22, 'xray', 4242, '/data/xray', [[1, 101], [2, 102]]);
    writePayload(pubSf, [mkItem('china', true, 204, 10, 'ok')], 1700000000000);
    const driftServe = path.join(e.mockDir, 'drift-serve.sh');
    fs.writeFileSync(driftServe, `#!/bin/sh\nsed -i 's/ 777$/ 778/' '${root}/proc/98765/stat'\n`, {mode: 0o755});
    fs.chmodSync(driftServe, 0o755);
    assert.equal(callBridge(e, ['connectivity-probe'], {MOCK_CTL_PRE: driftServe}).data.state, 'not_ready');
}

function part5Daemon(ctx) {
    const e = ctx.newEnv('daemon');
    setupPlainXray(e, {ss_basic_status_mode: 'daemon', ss_failover_enable: '0'});
    const root = e.dir;
    const sf = path.join(root, 'tmp/upload/ss_status_daemon.json');
    const nowMs = Date.now();
    writePayload(sf, [mkItem('china', true, 200, 21, 'ok'), mkItem('foreign4', false, 0, 300, 'UnknownHostName')], nowMs);
    const hBefore = sha256(fs.readFileSync(sf));

    const r1 = callBridge(e).data;
    assert.equal(r1.state, 'ok');
    assert.equal(r1.exit, 'proxy');
    assert.deepEqual(r1.china, {result: 'ok', ms: 21, reason: null});
    assert.deepEqual(r1.foreign4, {result: 'failed', ms: 300, reason: 'dns'});
    assert.equal(r1.at, Math.floor(nowMs / 1000));
    assert.equal(sha256(fs.readFileSync(sf)), hBefore);

    e.writeDbus(Object.assign({}, e.readDbus(), {ss_basic_status_mode: 'serve', ss_failover_enable: '1'}));
    assert.equal(callBridge(e).data.state, 'ok');

    e.writeDbus(Object.assign({}, e.readDbus(), {ss_failover_enable: '0', ss_basic_status_mode: 'daemon'}));
    writePayload(sf, [mkItem('china', true, 204, 25, 'ok'), mkItem('foreign4', true, 204, 35, 'ok')], Date.now() - 45000);
    assert.equal(callBridge(e).data.state, 'not_ready');
    e.writeDbus(Object.assign({}, e.readDbus(), {ss_basic_interval: '5'}));
    assert.equal(callBridge(e).data.state, 'ok');
    writePayload(sf, [mkItem('china', true, 204, 25, 'ok')], Date.now() - 200000);
    assert.equal(callBridge(e).data.state, 'not_ready');
}

function part5bDaemonBadFilesAndDirect(ctx) {
    const e = ctx.newEnv('daemon-bad');
    setupPlainXray(e, {ss_basic_status_mode: 'daemon'});
    const sf = path.join(e.dir, 'tmp/upload/ss_status_daemon.json');
    const goodExternal = path.join(e.mockDir, 'external-valid.json');
    writePayload(goodExternal, [mkItem('china', true, 204, 20, 'ok')], Date.now());
    fs.symlinkSync(goodExternal, sf);
    assert.equal(callBridge(e).data.state, 'not_ready');

    fs.rmSync(sf);
    fs.writeFileSync(sf, '{broken json');
    assert.equal(callBridge(e).data.state, 'not_ready');

    writePayload(sf, [mkItem('china', true, 204, 20, 'ok')], Date.now());
    fs.appendFileSync(sf, ' '.repeat(140000));
    assert.equal(callBridge(e).data.state, 'not_ready');

    const dSh = ctx.newEnv('daemon-direct');
    setupShuntXray(dSh, {ss_basic_status_mode: 'daemon', ss_failover_enable: '1', ss_basic_shunt_default_node: 'DIRECT'});
    const dsf = path.join(dSh.dir, 'tmp/upload/ss_status_daemon.json');
    writePayload(dsf, [mkItem('china', true, 204, 28, 'ok'), mkItem('foreign4', false, 0, 99, 'ConnectionRefused')], Date.now());
    const before = sha256(fs.readFileSync(dsf));
    const r = callBridge(dSh).data;
    assert.equal(r.state, 'ok');
    assert.equal(r.exit, 'direct');
    assert.deepEqual(r.china, {result: 'ok', ms: 28, reason: null});
    assert.equal(r.foreign4, null);
    assert.equal(r.foreign6, null);
    assert.equal(sha256(fs.readFileSync(dsf)), before);
}

function createSocksMock(port, targetPort) {
    return new Promise((resolve) => {
        const srv = net.createServer(s => {
            s.setNoDelay(true);
            let buf = Buffer.alloc(0);
            let phase = 0;
            s.on('data', d => {
                if (phase >= 2) return;
                buf = Buffer.concat([buf, d]);
                if (phase === 0 && buf.length >= 2 + buf[1]) {
                    buf = buf.slice(2 + buf[1]);
                    phase = 1;
                    s.write(Buffer.from([5, 0]));
                }
                if (phase === 1 && buf.length >= 5) {
                    const atyp = buf[3];
                    const need = atyp === 1 ? 10 : (atyp === 4 ? 22 : 7 + buf[4]);
                    if (buf.length >= need) {
                        phase = 2;
                        s.removeAllListeners('data');
                        const up = net.createConnection(targetPort, '127.0.0.1');
                        up.on('connect', () => {
                            up.setNoDelay(true);
                            s.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
                            s.pipe(up);
                            up.pipe(s);
                        });
                        up.on('error', () => s.destroy());
                    }
                }
            });
            s.on('error', () => {});
        });
        srv.once('error', () => resolve({srv, bound: false}));
        srv.listen(port, '127.0.0.1', () => resolve({srv, bound: true}));
    });
}

async function startLocalServers(ctx) {
    const httpSrv = http.createServer((req, res) => { res.writeHead(204); res.end(); });
    await new Promise((res, rej) => { httpSrv.once('error', rej); httpSrv.listen(0, '127.0.0.1', res); });
    const port = httpSrv.address().port;
    const socks = await createSocksMock(23456, port);
    ctx.servers.push(httpSrv, socks.srv);
    return {chinaUrl: `http://127.0.0.1:${port}/cn`, foreignUrl: `http://127.0.0.1:${port}/fr`, socksBound: socks.bound};
}

async function part6RealBinary(ctx) {
    if (!fs.existsSync(ST_BIN) || !fs.existsSync(SC_BIN)) {
        console.log('SKIP real status-tool binaries not found on this host');
        return;
    }
    const s = await startLocalServers(ctx);
    const pause = ms => new Promise(r => setTimeout(r, ms));

    const e = ctx.newEnv('real-serve');
    setupPlainXray(e, {
        ss_basic_status_mode: 'serve', ss_failover_enable: '0',
        ss_basic_curl: s.chinaUrl, ss_basic_furl: s.foreignUrl, ss_basic_proxy_ipv6: '0',
    });
    const root = e.dir;
    const stPath = path.join(root, 'koolshare/bin/status-tool');
    const scPath = path.join(root, 'koolshare/bin/statusctl');
    fs.copyFileSync(ST_BIN, stPath); fs.chmodSync(stPath, 0o755);
    fs.copyFileSync(SC_BIN, scPath); fs.chmodSync(scPath, 0o755);
    const sock = path.join(root, 'tmp/status-tool.sock');
    const sf = path.join(root, 'tmp/upload/ss_status_daemon.json');
    const legacy = path.join(e.mockDir, 'legacy.txt');
    const serve = spawn(stPath, [
        'serve', '--socket-path', sock, '--china-url', s.chinaUrl, '--foreign-url', s.foreignUrl,
        '--proxy-ipv6', '0', '--foreign-proxy', 'socks5://127.0.0.1:23456',
        '--state-file', sf, '--legacy-file', legacy,
    ], {stdio: 'ignore'});
    ctx.procs.push(serve);
    let spid = serve.pid;
    try {
        for (let i = 0; i < 50 && !fs.existsSync(sock); i++) await pause(100);
        assert(fs.existsSync(sock), 'real serve socket created');
        const pd = path.join(root, 'proc', String(spid));
        fs.mkdirSync(pd, {recursive: true});
        fs.writeFileSync(path.join(pd, 'stat'), fs.readFileSync(`/proc/${spid}/stat`));
        fs.writeFileSync(path.join(pd, 'cmdline'), fs.readFileSync(`/proc/${spid}/cmdline`));
        fs.symlinkSync('/koolshare/bin/status-tool', path.join(pd, 'exe'));
        fs.writeFileSync(path.join(root, 'var/run/status-tool-serve.pid'), String(spid) + '\n');

        const r = (await callBridgeAsync(e, ['connectivity-probe'], {}, ctx)).envObj.data;
        assert.equal(r.state, 'ok');
        assert.equal(r.exit, 'proxy');
        assert.equal(r.china.result, 'ok');
        assert(Number.isInteger(r.china.ms) && r.china.ms >= 0);
        if (s.socksBound) {
            assert.equal(r.foreign4.result, 'ok');
            assert(Number.isInteger(r.foreign4.ms) && r.foreign4.ms >= 0);
        }
        assert(Math.abs(r.at - Math.floor(Date.now() / 1000)) < 15);
    } finally {
        serve.kill('SIGTERM');
        await pause(200);
    }

    const o = ctx.newEnv('real-once');
    setupPlainXray(o, {
        ss_basic_status_mode: 'once', ss_failover_enable: '0',
        ss_basic_curl: s.chinaUrl, ss_basic_furl: s.foreignUrl, ss_basic_proxy_ipv6: '0',
    });
    const ot = path.join(o.dir, 'koolshare/bin/status-tool');
    fs.copyFileSync(ST_BIN, ot); fs.chmodSync(ot, 0o755);
    const or = (await callBridgeAsync(o, ['connectivity-probe'], {}, ctx)).envObj.data;
    assert.equal(or.state, 'ok');
    assert.equal(or.china.result, 'ok');
    if (s.socksBound) assert.equal(or.foreign4.result, 'ok');
    assert.deepEqual(fs.readdirSync(path.join(o.dir, 'tmp/upload')), []);

    const d = ctx.newEnv('real-once-direct');
    setupShuntXray(d, {ss_basic_status_mode: 'once', ss_failover_enable: '0',
        ss_basic_shunt_default_node: 'DIRECT', ss_basic_curl: s.chinaUrl, ss_basic_furl: s.foreignUrl, ss_basic_proxy_ipv6: '0'});
    const dt = path.join(d.dir, 'koolshare/bin/status-tool');
    fs.copyFileSync(ST_BIN, dt);
    fs.chmodSync(dt, 0o755);
    const dr = (await callBridgeAsync(d, ['connectivity-probe'], {}, ctx)).envObj.data;
    assert.equal(dr.state, 'ok');
    assert.equal(dr.exit, 'direct');
    assert.equal(dr.china.result, 'ok');
    assert.equal(dr.foreign4, null);
    assert.equal(dr.foreign6, null);
}

function createCtx() {
    const work = fs.mkdtempSync('/tmp/fss4-b32-conn-');
    const roots = [];
    const procs = [];
    const servers = [];
    let seq = 0;
    function newEnv(label, kv = {}) {
        const e = makeRouterEnv(`b32conn-${process.pid}-${++seq}-${label}`, {kv});
        roots.push(e.dir);
        for (const d of ['koolshare/bin', 'koolshare/ss', 'proc/net', 'tmp/upload', 'var/run', 'etc/crontabs']) {
            fs.mkdirSync(path.join(e.dir, d), {recursive: true});
        }
        fs.writeFileSync(path.join(e.dir, 'etc/crontabs/root'), '*/5 * * * * sh /koolshare/scripts/cron.sh\n');
        fs.writeFileSync(path.join(e.dir, 'proc/net/tcp'), '');
        fs.writeFileSync(path.join(e.dir, 'proc/net/tcp6'), '');
        e.env.FSS4_TEST_ROOT = e.dir;
        e.env.FSS4_TEST_MODE = '1';
        e.env.FSS4_SKIP_BASE_SH = '1';
        e.mockDir = fs.mkdtempSync(path.join(work, `${label}-m-`));
        return e;
    }
    return {work, roots, procs, servers, newEnv};
}

async function main() {
    staticChecks();
    if (process.platform !== 'linux') {
        console.log('SKIP fss4_b32_connectivity shell tests on non-linux');
        return;
    }
    makeRouterEnv = require('./fss4_transport').makeRouterEnv;
    let passedParts = 0;
    const ctx = createCtx();
    const run = async (name, fn) => {
        await Promise.resolve().then(fn);
        passedParts++;
        console.log(`OK ${passedParts}: ${name}`);
    };
    try {
        await run('syntax, HTTP/CLI envelopes, disabled, unsupported', () => part1Basics(ctx));
        await run('once args, reason mapping, unknown', () => part2Once(ctx));
        await run('once ipv6, binary failure, mode7, unknown', () => part2bOnceModes(ctx));
        await run('plain fallback and mode7 DIRECT once', () => part2cDirectAndPlain(ctx));
        await run('zero writes snapshot and lock busy race', () => part3LockAndSnapshot(ctx));
        await run('serve ctl args and not_ready validation', () => part4Serve(ctx));
        await run('serve statusctl fail and process drift', () => part4bServeDrift(ctx));
        await run('daemon freshness and failover', () => part5Daemon(ctx));
        await run('daemon corrupt files and direct', () => part5bDaemonBadFilesAndDirect(ctx));
        await run('real status-tool serve/once E2E if present', () => part6RealBinary(ctx));
        console.log(`PASS fss4_b32_connectivity (${passedParts} groups)`);
    } finally {
        for (const p of ctx.procs) { try { p.kill('SIGKILL'); } catch (e) {} }
        for (const s of ctx.servers) {
            try { if (typeof s.closeAllConnections === 'function') s.closeAllConnections(); s.close(); } catch (e) {}
        }
        for (const r of ctx.roots) { try { fs.rmSync(r, {recursive: true, force: true}); } catch (e) {} }
        try { fs.rmSync(ctx.work, {recursive: true, force: true}); } catch (e) {}
    }
}

main().catch(e => { process.stderr.write(String(e && e.stack || e) + '\n'); process.exitCode = 1; });

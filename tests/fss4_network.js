#!/usr/bin/env node
/* Comprehensive unit + real shell bridge parity tests for Issue #90 (fancyss/res/fss4-network.js).
 * Covers:
 * - #108 Fss4Acl + Fss4Routes (routes.compile / routes.trace) + real ss_fss4_acl.sh & ss_fss4_routes.sh parity
 * - #106 / #89 Fss4Refs (refs.plan) + real ss_fss4_refs.sh parity
 * - Stage 0 cases: S106-16, S106-18, S108-01, S108-02, S108-13, S108-14, S108-15, S108-16, S109-18
 * - Same MAC with 2 IPv4 addresses (TCP/UDP + IPv6 fallback), MAC DHCP renewal, wired TV ip_mac (IP-only miss,
 *   MAC-only miss, IP+MAC hit, router self traffic excluded), 4-outcome TV TCP 443 distinction,
 *   3-row IPv6/DNS separation, ingress/mode round-trip with zero scope expansion, Decision F 0->1 & 1->0,
 *   WebRTC 5 keys, hidden-control preservation, 4 binding cases (4 healthy, 7 unsupported, 8 missing/reused, "" follow),
 *   and zero silent fixed-to-follow conversion.
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const NET_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-network.js');
const TXN_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js');
const ACL_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-acl.js');
const ROUTES_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-routes.js');
const REFS_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js');

const ACL_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_acl.sh');
const ROUTES_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_routes.sh');
const REFS_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_refs.sh');
const SNAP_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_snapshot.sh');

// Ensure loading module never touches legacy write functions.
global.push_data = () => { throw new Error('legacy push_data invoked'); };
global.push_data_ws = () => { throw new Error('legacy push_data_ws invoked'); };
global.dummy_script = () => { throw new Error('legacy dummy_script invoked'); };
const Net = require(NET_PATH);
const Txn = require(TXN_PATH);
const Acl = require(ACL_PATH);
const Routes = require(ROUTES_PATH);
const Refs = require(REFS_PATH);
delete global.push_data;
delete global.push_data_ws;
delete global.dummy_script;

const NET_SRC = fs.readFileSync(NET_PATH, 'utf8');
assert.ok(!NET_SRC.includes('.innerHTML'), 'fss4-network.js must never use .innerHTML');
assert.ok(!/\bonclick\s*=/.test(NET_SRC), 'fss4-network.js must never use inline onclick');
assert.ok(!NET_SRC.includes('\r\n'), 'fss4-network.js must use LF line endings');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|localStorage|sessionStorage)\b/.test(NET_SRC), 'fss4-network.js must not reference legacy writers or browser storage');

const EPOCH = {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
const TV_IP = '192.0.2.26';
const TV_MAC = '02:00:00:00:00:26';
const PHONE_IP1 = '192.0.2.27';
const PHONE_IP2 = '192.0.2.28';
const PHONE_MAC = '02:00:00:00:00:27';

function b64(s) { return Buffer.from(s, 'utf8').toString('base64'); }
function posix(p) { return String(p).replace(/\\/g, '/'); }
function which(cmd) {
    const r = spawnSync('sh', ['-c', `command -v ${cmd}`], {encoding: 'utf8'});
    return r.status === 0 ? r.stdout.trim() : '';
}

const SHELL_MODE = (process.env.FSS4_TEST_SHELL_MODE || '').toLowerCase();
const USE_BB = SHELL_MODE === 'busybox' || SHELL_MODE === 'applets' || process.env.FSS4_NETWORK_JS_BUSYBOX === '1';
const USE_APPLETS = SHELL_MODE === 'applets' || process.env.FSS4_BUSYBOX_APPLETS === '1';
const BB = process.env.FSS_TEST_BUSYBOX || which('busybox');
const JQ = process.env.FSS4_TEST_JQ || which('jq');

function shellPrefix() {
    if ((USE_BB || USE_APPLETS) && BB) return [BB, 'ash'];
    return ['sh'];
}

function makeAppletDir(tmpDir) {
    if (!USE_APPLETS) return null;
    assert.ok(BB, 'FSS4_BUSYBOX_APPLETS=1 requires busybox');
    const dir = path.join(tmpDir, 'applets');
    fs.mkdirSync(dir, {recursive: true, mode: 0o700});
    for (const cmd of ['cat', 'sha256sum', 'awk', 'mktemp', 'rm', 'chmod', 'mkdir', 'mv']) {
        const dst = path.join(dir, cmd);
        if (!fs.existsSync(dst)) fs.symlinkSync(BB, dst);
    }
    return dir;
}

function makeTrapBin(tmpDir, extraTraps = []) {
    const bin = path.join(tmpDir, 'trapbin');
    const spyLog = path.join(tmpDir, 'spy.log');
    fs.mkdirSync(bin, {recursive: true, mode: 0o700});
    fs.writeFileSync(spyLog, '', {mode: 0o600});
    const traps = ['service', 'iptables', 'ip6tables', 'xray', 'crontab', 'cru', 'node-tool', 'sub-tool', 'dummy_script.sh', 'systemctl', ...extraTraps];
    for (const name of traps) {
        const fp = path.join(bin, name);
        if (!fs.existsSync(fp)) {
            fs.writeFileSync(fp, `#!/bin/sh\nprintf '%s %s\\n' "${name}" "$*" >> "${posix(spyLog)}"\nexit 97\n`, {mode: 0o755});
        }
    }
    return {bin, spyLog};
}

function runRealAclShell(rawJson, tmpDir) {
    const {bin, spyLog} = makeTrapBin(tmpDir, ['dbus', 'arp', 'ip']);
    const appDir = makeAppletDir(tmpDir);
    const scratch = path.join(tmpDir, 'acl_scratch');
    fs.mkdirSync(scratch, {recursive: true, mode: 0o700});
    const env = Object.assign({}, process.env, {
        PATH: (appDir ? posix(appDir) + ':' : '') + posix(bin) + ':' + (process.env.PATH || '/usr/bin:/bin'),
        TMPDIR: posix(scratch),
        FSS4_JQ_BIN: JQ,
        LC_ALL: 'C',
    });
    const prefix = shellPrefix();
    const p = spawnSync(prefix[0], [...prefix.slice(1), posix(ACL_SH), 'acl.normalize'], {
        input: rawJson, encoding: 'utf8', env, timeout: 60000, cwd: ROOT,
    });
    assert.equal(p.status, 0, `ss_fss4_acl.sh rc=${p.status} stderr=${p.stderr}`);
    assert.equal(p.stderr, '', `ss_fss4_acl.sh stderr=${p.stderr}`);
    assert.equal(fs.readFileSync(spyLog, 'utf8'), '', 'ss_fss4_acl.sh triggered forbidden spy');
    return p.stdout;
}

function createRealRoutesBridge(snapObj, tmpDir) {
    const {bin, spyLog} = makeTrapBin(tmpDir, ['dbus']);
    const appDir = makeAppletDir(tmpDir);
    const snapFile = path.join(tmpDir, 'routes_snap.json');
    const tableDir = path.join(tmpDir, 'routes_tables');
    const scratch = path.join(tmpDir, 'routes_scratch');
    fs.mkdirSync(tableDir, {recursive: true, mode: 0o700});
    fs.mkdirSync(scratch, {recursive: true, mode: 0o700});
    fs.writeFileSync(snapFile, JSON.stringify(snapObj), {mode: 0o600});
    const env = Object.assign({}, process.env, {
        PATH: (appDir ? posix(appDir) + ':' : '') + posix(bin) + ':' + (process.env.PATH || '/usr/bin:/bin'),
        TMPDIR: posix(scratch),
        FSS4_ROUTES_SNAPSHOT_FILE: posix(snapFile),
        FSS4_ROUTES_TABLE_DIR: posix(tableDir),
        FSS4_JQ_BIN: JQ,
        LC_ALL: 'C',
    });
    const caps = {authenticated: true, sameOrigin: true, queryableResponse: true};
    return Routes.createRoutesAdapter({
        capabilities: caps,
        transport: 'real-ss-fss4-routes',
        send(rawJson, meta) {
            const prefix = shellPrefix();
            const p = spawnSync(prefix[0], [...prefix.slice(1), posix(ROUTES_SH), meta.method], {
                input: rawJson, encoding: 'utf8', env, timeout: 60000, cwd: ROOT,
            });
            assert.equal(p.status, 0, `ss_fss4_routes.sh ${meta.method} rc=${p.status} stderr=${p.stderr}`);
            assert.equal(p.stderr, '', `ss_fss4_routes.sh stderr=${p.stderr}`);
            assert.equal(fs.readFileSync(spyLog, 'utf8'), '', 'ss_fss4_routes.sh triggered forbidden spy');
            return p.stdout;
        },
    });
}

function runRealRefsShell(db, metaObj, simObj, reqMsg, tmpDir) {
    const dir = path.join(tmpDir, 'refs_' + Math.random().toString(16).slice(2));
    const bin = path.join(dir, 'bin');
    const qdir = path.join(dir, 'q');
    const scratch = path.join(dir, 'scratch');
    fs.mkdirSync(bin, {recursive: true, mode: 0o700});
    fs.mkdirSync(qdir, {recursive: true, mode: 0o700});
    fs.mkdirSync(scratch, {recursive: true, mode: 0o700});
    const opsLog = path.join(dir, 'ops.log');
    const spyLog = path.join(dir, 'spies.log');
    fs.writeFileSync(opsLog, '', {mode: 0o600});
    fs.writeFileSync(spyLog, '', {mode: 0o600});

    const LIST_ARGS = ['fss_node_', 'ssconf_basic_', 'ss_basic_', 'ss_failover_', 'ss_acl_',
        'fss_data_schema', 'fss_current_node_identity', 'fss_failover_node_identity', 'fss4_saved_revision', 'ss_basic_anytls_udp'];
    for (const pref of LIST_ARGS) {
        const lines = Object.keys(db).sort().filter(k => k.startsWith(pref)).map(k => `${k}=${db[k]}\n`).join('');
        fs.writeFileSync(path.join(qdir, `list_${pref}.txt`), lines, {mode: 0o600});
    }
    fs.writeFileSync(path.join(bin, 'dbus'), [
        '#!/bin/sh',
        'printf \'%s\\t%s\\n\' "${1:-}" "${2:-}" >> "$MOCK_OPS"',
        'if [ "${1:-}" = "list" ]; then f="$MOCK_QDIR/list_${2:-}.txt"; [ -f "$f" ] && cat "$f"; exit 0; fi',
        'if [ "${1:-}" = "get" ]; then f="$MOCK_QDIR/get_${2:-}.txt"; [ -f "$f" ] && cat "$f"; exit 0; fi',
        'exit 9',
        '',
    ].join('\n'), {mode: 0o755});
    for (const s of ['service', 'crontab', 'cru', 'node-tool', 'sub-tool', 'dummy_script.sh', 'systemctl']) {
        fs.writeFileSync(path.join(bin, s), `#!/bin/sh\nprintf '%s\\n' "$0 $*" >> "$MOCK_SPIES"\nexit 0\n`, {mode: 0o755});
    }
    const appDir = makeAppletDir(dir);
    const shaBin = appDir ? path.join(appDir, 'sha256sum') : (process.env.FSS4_SHA256SUM_BIN || which('sha256sum'));
    const metaPath = path.join(dir, 'meta.json');
    const simPath = path.join(dir, 'sim.json');
    fs.writeFileSync(simPath, JSON.stringify(simObj), {mode: 0o600});

    const env = Object.assign({}, process.env, {
        PATH: posix(bin) + ':' + (appDir ? posix(appDir) + ':' : '') + (process.env.PATH || '/usr/bin:/bin'),
        LC_ALL: 'C', TMPDIR: posix(scratch),
        MOCK_OPS: posix(opsLog), MOCK_QDIR: posix(qdir), MOCK_SPIES: posix(spyLog),
        FSS4_JQ_BIN: JQ, FSS4_SHA256SUM_BIN: posix(shaBin), FSS4_SNAPSHOT_SH: posix(SNAP_SH),
        FSS4_METADATA_FILE: posix(metaPath), FSS4_REFS_SIM_FILE: posix(simPath),
        FSS4_TXN_DIR: posix(path.join(dir, 'txn_never')), FSS4_TEST_MODE: '1',
    });
    delete env.FSS4_MOCK_STORE_FILE;

    const collDir = path.join(dir, 'coll');
    const prefix = shellPrefix();
    const digProc = spawnSync(prefix[0], [...prefix.slice(1), '-c', '. "$1" && fss4_collect_kv "$2" "$3" >/dev/null && "$4" "$2/allkv.json"',
        'sh', posix(SNAP_SH), posix(collDir), JQ, posix(shaBin)], {env, encoding: 'utf8'});
    assert.equal(digProc.status, 0, digProc.stderr);
    const meta = Object.assign({}, metaObj, {
        storageDigest: digProc.stdout.trim().split(/\s+/)[0],
        revision: EPOCH.savedRevision,
    });
    fs.writeFileSync(metaPath, JSON.stringify(meta), {mode: 0o600});

    const proc = spawnSync(prefix[0], [...prefix.slice(1), posix(REFS_SH), 'refs.plan'], {
        input: JSON.stringify(reqMsg), encoding: 'utf8', env, timeout: 60000, cwd: ROOT,
    });
    assert.equal(proc.status, 0, `ss_fss4_refs.sh rc=${proc.status} stderr=${proc.stderr} stdout=${proc.stdout}`);
    assert.equal(proc.stderr, '', `ss_fss4_refs.sh stderr=${proc.stderr}`);
    assert.equal(fs.readFileSync(spyLog, 'utf8'), '', 'ss_fss4_refs.sh triggered forbidden spy');
    const ops = fs.readFileSync(opsLog, 'utf8').trim().split('\n').filter(Boolean).map(l => l.split('\t')[0]);
    assert.ok(ops.every(o => o === 'list' || o === 'get'), `non-read dbus op: ${ops}`);
    assert.equal(fs.existsSync(path.join(dir, 'txn_never')), false, 'txn dir created');
    return JSON.parse(proc.stdout);
}

function canonKvSha(kv) {
    const map = {};
    Object.keys(kv).forEach(k => { if (kv[k] !== null && kv[k] !== undefined) map[k] = String(kv[k]); });
    const p = spawnSync(JQ, ['-cS', '.'], {input: JSON.stringify(map), maxBuffer: 16 * 1024 * 1024});
    assert.equal(p.status, 0, p.stderr ? p.stderr.toString() : 'jq failed');
    return crypto.createHash('sha256').update(p.stdout).digest('hex');
}

function makeSampleNodeJson(loc, ident, type, source = 'A') {
    return {
        _schema: 2, _id: String(loc), _rev: 1, _b64_mode: 'raw', _identity: ident, _profile_id: source,
        _source: 'subscribe', _source_scope: 'profile_' + source, type: String(type), name: 'Node-' + ident,
        server: `n${loc}.example.invalid`, port: '443', password: 'Secret-Password-XYZ',
    };
}

/* ============================================================================
 * 1. ACL Match Modes (mac, ip, ip_mac, auto), Same MAC 2 IPv4, TV ip_mac & Router Self Exclusion
 * ==========================================================================*/
function testAclModesSameMacAndIpMac(tmpDir) {
    const aclAdapter = process.platform === 'win32' ? null : Acl.createAclAdapter({
        capabilities: {authenticated: true, sameOrigin: true, queryableResponse: true},
        send: raw => runRealAclShell(raw, tmpDir),
    });

    // 1a. Same MAC with 2 IPv4 addresses using different policies (TCP & UDP separate) + IPv6 effective default!
    const dualIpState = {
        snapshotId: 'R12',
        epoch: Object.assign({}, EPOCH),
        schema: 2,
        edition: 'full',
        kv: {
            ss_basic_mode: '7',
            ss_basic_proxy_ipv6: '1',
            ss_basic_dns_hijack: '1',
            ss_acl_default_mode: 'follow',
            ss_acl_default_mode_format: '2',
            ss_acl_default_ports: '80,443',
            ss_acl_default_udp: '0',
            ss_acl_default_quic: '1',
        },
        nodes: [{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready', name: 'HK2'}],
        aclRows: [
            {index: 1, id: 'phone_ip1', match: 'ip', ip: PHONE_IP1, mac: PHONE_MAC, name: '手机工作IP', mode: '7', port: '443', udp: '1', quic: '0'},
            {index: 2, id: 'phone_ip2', match: 'ip', ip: PHONE_IP2, mac: PHONE_MAC, name: '手机游戏IP', mode: '3', port: 'all', udp: '1', quic: '0'},
        ],
    };
    const probesDual = [
        {id: 'ip1_tcp', entry: 'lan', source4: PHONE_IP1, source6: '2001:db8::27', mac: PHONE_MAC, transport: 'tcp', port: 443, domain: 'video.invalid'},
        {id: 'ip1_udp', entry: 'lan', source4: PHONE_IP1, source6: '2001:db8::27', mac: PHONE_MAC, transport: 'udp', port: 443, domain: 'video.invalid'},
        {id: 'ip2_tcp', entry: 'lan', source4: PHONE_IP2, source6: '2001:db8::27', mac: PHONE_MAC, transport: 'tcp', port: 8080, domain: 'video.invalid'},
        {id: 'ip2_udp', entry: 'lan', source4: PHONE_IP2, source6: '2001:db8::27', mac: PHONE_MAC, transport: 'udp', port: 5000, domain: 'video.invalid'},
    ];
    const dualLocal = Net.evaluateDeviceMatrix(dualIpState, probesDual);
    assert.equal(dualLocal.ok, true);
    if (aclAdapter) {
        const dualShell = Net.evaluateDeviceMatrix(dualIpState, probesDual, {aclAdapter});
        assert.deepEqual(dualShell.aclEnvelope, dualLocal.aclEnvelope, 'same-MAC dual-IPv4 must match real ss_fss4_acl.sh');
    }
    const byPF = (pid, fam) => dualLocal.probeResults.find(x => x.probeId === pid && x.family === fam);
    // IP1 hits phone_ip1 (mode 7, port 443, udp=true); IP2 hits phone_ip2 (mode 3, port all, udp=true)
    assert.equal(byPF('ip1_tcp', '4').aclDecision.aclId, 'phone_ip1');
    assert.equal(byPF('ip1_tcp', '4').aclDecision.effective.mode, 7);
    assert.equal(byPF('ip1_udp', '4').aclDecision.aclId, 'phone_ip1');
    assert.equal(byPF('ip1_udp', '4').aclDecision.entered, true);
    assert.equal(byPF('ip2_tcp', '4').aclDecision.aclId, 'phone_ip2');
    assert.equal(byPF('ip2_tcp', '4').aclDecision.effective.mode, 3);
    assert.equal(byPF('ip2_udp', '4').aclDecision.aclId, 'phone_ip2');
    assert.equal(byPF('ip2_udp', '4').aclDecision.entered, true);
    // Mobile IPv6 skips BOTH explicit ip rows (IP_MODE_NO_IPV6) and uses effective default (udp=false, mode=7)!
    assert.equal(byPF('ip1_tcp', '6').aclDecision.aclId, 'default');
    assert.equal(byPF('ip1_udp', '6').aclDecision.aclId, 'default');
    assert.equal(byPF('ip1_udp', '6').aclDecision.entered, false);
    assert.equal(byPF('ip1_udp', '6').aclDecision.reason, 'UDP_DISABLED');
    assert.equal(dualLocal.devices[0].ipv6.coveredByRow, false);
    assert.equal(dualLocal.devices[0].ipv6.notEnteredReason, 'IP_MODE_NO_IPV6');
    assert.ok(dualLocal.devices[0].ipv6.fallbackNote.includes('IPv6'));

    // 1b. S108-02: MAC-only device changing IP -> BOTH IPv4 and IPv6 still match by MAC!
    const macOnlyState = {
        snapshotId: 'R12', epoch: Object.assign({}, EPOCH), schema: 2, edition: 'full',
        kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_dns_hijack: '1'},
        nodes: [{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready'}],
        aclRows: [{index: 1, id: 'mac_tv', match: 'mac', ip: '', mac: TV_MAC, name: 'MAC电视', mode: '7', port: '443', udp: '1', quic: '1'}],
    };
    const macProbes = [
        {id: 'before_dhcp', entry: 'lan', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC, transport: 'tcp', port: 443, domain: 'video.invalid'},
        {id: 'after_dhcp', entry: 'lan', source4: '192.0.2.88', source6: '2001:db8::88', mac: TV_MAC.toUpperCase(), transport: 'tcp', port: 443, domain: 'video.invalid'},
    ];
    const macRes = Net.evaluateDeviceMatrix(macOnlyState, macProbes, aclAdapter ? {aclAdapter} : {});
    for (const pid of ['before_dhcp', 'after_dhcp']) {
        for (const fam of ['4', '6']) {
            const pr = macRes.probeResults.find(x => x.probeId === pid && x.family === fam);
            assert.equal(pr.aclDecision.aclId, 'mac_tv', `${pid}/v${fam} must stay matched by MAC after IP change`);
            assert.equal(pr.aclDecision.entered, true);
        }
    }
    assert.equal(macRes.devices[0].ipv6.coveredByRow, true);

    // 1c. Wired TV using ip_mac combined match: IP-only miss, MAC-only miss, IP+MAC hit, IPv6 fallback,
    //     and ROUTER LOCAL/SELF TRAFFIC MUST NEVER BE MISTAKENLY INCLUDED!
    const ipMacState = {
        snapshotId: 'R12', epoch: Object.assign({}, EPOCH), schema: 2, edition: 'full',
        kv: {
            ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_dns_hijack: '1',
            ss_acl_default_mode: '0', ss_acl_default_mode_format: '2', ss_acl_default_ports: 'all',
        },
        nodes: [{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready'}],
        aclRows: [{index: 1, id: 'wired_tv', match: 'ip_mac', ip: TV_IP, mac: TV_MAC, name: '有线电视', mode: '7', port: '443', udp: '1', quic: '1'}],
    };
    const ipMacProbes = [
        {id: 'ip_only', entry: 'lan', source4: TV_IP, source6: '2001:db8::26', mac: PHONE_MAC, transport: 'tcp', port: 443, domain: 'video.invalid'},
        {id: 'mac_only', entry: 'lan', source4: '192.0.2.99', source6: '2001:db8::99', mac: TV_MAC, transport: 'tcp', port: 443, domain: 'video.invalid'},
        {id: 'ip_and_mac', entry: 'lan', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC, transport: 'tcp', port: 443, domain: 'video.invalid'},
        {id: 'router_self', entry: 'router', source4: TV_IP, source6: '2001:db8::1', mac: TV_MAC, transport: 'tcp', port: 443, domain: 'video.invalid'},
    ];
    const ipMacLocal = Net.evaluateDeviceMatrix(ipMacState, ipMacProbes);
    if (aclAdapter) {
        const ipMacShell = Net.evaluateDeviceMatrix(ipMacState, ipMacProbes, {aclAdapter});
        assert.deepEqual(ipMacShell.aclEnvelope, ipMacLocal.aclEnvelope, 'ip_mac & router self exclusion must match real ss_fss4_acl.sh');
    }
    const getIM = (pid, fam) => ipMacLocal.probeResults.find(x => x.probeId === pid && x.family === fam);
    // IP-only miss -> falls to default (mode 0 bypass)
    assert.equal(getIM('ip_only', '4').aclDecision.aclId, 'default');
    assert.equal(getIM('ip_only', '4').aclDecision.entered, false);
    // MAC-only miss -> falls to default (mode 0 bypass)
    assert.equal(getIM('mac_only', '4').aclDecision.aclId, 'default');
    assert.equal(getIM('mac_only', '4').aclDecision.entered, false);
    // IP+MAC hit -> hits wired_tv on IPv4!
    assert.equal(getIM('ip_and_mac', '4').aclDecision.aclId, 'wired_tv');
    assert.equal(getIM('ip_and_mac', '4').aclDecision.entered, true);
    // IPv6 for ip_mac row MUST NOT claim IPv6 is included merely because a MAC exists! Falls to default!
    assert.equal(getIM('ip_and_mac', '6').aclDecision.aclId, 'default');
    assert.equal(getIM('ip_and_mac', '6').aclDecision.skipped[0].reason, 'IP_MAC_MODE_NO_IPV6');
    assert.equal(ipMacLocal.devices[0].ipv6.coveredByRow, false);
    assert.equal(ipMacLocal.devices[0].ipv6.notEnteredReason, 'IP_MAC_MODE_NO_IPV6');
    // Router local/self traffic MUST NEVER match wired_tv ip_mac row!
    const rSelf4 = getIM('router_self', '4');
    assert.notEqual(rSelf4.aclDecision.aclId, 'wired_tv', 'router local/self traffic MUST NEVER be captured by ip_mac LAN row');
    assert.equal(rSelf4.aclDecision.skipped[0].reason, 'EXT_NO_IP_MARK');
    assert.equal(rSelf4.routerSelfExcluded, true);
    assert.equal(rSelf4.classified.category, 'ext_policy');

    // 1d. S108-01 legacy auto compatibility (host+MAC -> mac, host no MAC -> ip, cidr -> cidr, missing -> invalid)
    const autoState = {
        snapshotId: 'R12', epoch: Object.assign({}, EPOCH), schema: 2, edition: 'full',
        kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1'},
        nodes: [{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready'}],
        aclRows: [
            {index: 1, match: '', ip: TV_IP, mac: TV_MAC, mode: '7', port: 'all'},
            {index: 2, match: '', ip: '192.0.2.30', mac: '', mode: '2', port: 'all'},
            {index: 3, match: '', ip: '192.0.2.0/24', mac: TV_MAC, mode: '1', port: '443'},
            {index: 4, match: '', ip: '', mac: '', mode: '2', port: 'all'},
        ],
    };
    const autoRes = Net.evaluateDeviceMatrix(autoState, [], aclAdapter ? {aclAdapter} : {});
    const rowDevs = autoRes.devices.filter(d => d.kind === 'row');
    assert.deepEqual(rowDevs.map(d => d.ipv4.label), ['mac', 'ip', 'cidr', 'invalid']);
    assert.deepEqual(rowDevs.map(d => d.ipv6.label), ['mac', null, null, null]);
}

/* ============================================================================
 * 2. 4 Distinct Outcomes for Same TV TCP 443 (NEVER show not_entered as fallback/miss) + Real ss_fss4_routes.sh Parity
 * ==========================================================================*/
function testFourDistinctTvOutcomesAndRoutesParity(tmpDir) {
    const baseNodes = [
        {locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', name: 'HK2', type: 4, state: 'ready', server: 'n2.example.invalid', a: ['203.0.113.2'], aaaa: ['2001:db8::2']},
        {locator: 41, uid: 'A:u41', identity: 'u41', source: 'A', name: 'TW41', type: 8, state: 'ready', server: 'n41.example.invalid', a: ['203.0.113.41'], aaaa: ['2001:db8::41']},
    ];
    const baseRules = [
        {id: 'netflix', enabled: 1, target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'node', ipv6_node_id: '41', ipv6_node_identity: 'u41', domains: ['netflix.invalid']},
    ];
    const tvProbe = domain => ({id: 'tv', entry: 'lan', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC, transport: 'tcp', port: 443, domain});

    function runCase(aclRow, domain, label) {
        const st = {
            snapshotId: 'R12', epoch: Object.assign({}, EPOCH), schema: 2, edition: 'full',
            kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_shunt_default_node: '2', fss_node_current: '2', ss_basic_dns_hijack: '1'},
            nodes: baseNodes,
            rules: baseRules,
            aclRows: [aclRow],
        };
        const localRes = Net.evaluateDeviceMatrix(st, [tvProbe(domain)]);
        if (process.platform !== 'win32') {
            const subDir = path.join(tmpDir, 'tv_' + label);
            fs.mkdirSync(subDir, {recursive: true});
            const routesAdapter = createRealRoutesBridge(Net.buildRoutesSnapshot(st), subDir);
            const aclAdapter = Acl.createAclAdapter({
                capabilities: {authenticated: true, sameOrigin: true, queryableResponse: true},
                send: raw => runRealAclShell(raw, subDir),
            });
            const shellRes = Net.evaluateDeviceMatrix(st, [tvProbe(domain)], {aclAdapter, routesAdapter});
            assert.deepEqual(shellRes.compileEnvelope, localRes.compileEnvelope, `${label}: compile mismatch with ss_fss4_routes.sh`);
            const l4 = localRes.probeResults.find(x => x.family === '4');
            const s4 = shellRes.probeResults.find(x => x.family === '4');
            assert.deepEqual(s4.traceEnvelope, l4.traceEnvelope, `${label}: trace mismatch with ss_fss4_routes.sh`);
            assert.deepEqual(s4.classified.outcomeCode, l4.classified.outcomeCode);
        }
        return localRes.probeResults.find(x => x.family === '4');
    }

    // (1) Device bypassed (not_entered:device_bypass)
    const c1 = runCase({index: 1, id: 'tv', match: 'mac', ip: TV_IP, mac: TV_MAC, name: 'TV', mode: '0', port: 'all'}, 'netflix.invalid', 'bypass');
    assert.equal(c1.classified.outcomeCode, 'not_entered:device_bypass');
    assert.equal(c1.classified.isNotEntered, true);
    assert.equal(c1.classified.isFallback, false);
    assert.equal(c1.classified.nextStep.hash, '#acl');

    // (2) Port excluded (not_entered:port_excluded) — TV only allows port 80, probing TCP 443
    const c2 = runCase({index: 1, id: 'tv', match: 'mac', ip: TV_IP, mac: TV_MAC, name: 'TV', mode: '7', port: '80'}, 'netflix.invalid', 'port_ex');
    assert.equal(c2.classified.outcomeCode, 'not_entered:port_excluded');
    assert.equal(c2.classified.isNotEntered, true);
    assert.equal(c2.classified.isFallback, false);
    assert.equal(c2.classified.nextStep.hash, '#acl');

    // (3) Entered & matched service rule (Netflix)
    const c3 = runCase({index: 1, id: 'tv', match: 'mac', ip: TV_IP, mac: TV_MAC, name: 'TV', mode: '7', port: '443'}, 'netflix.invalid', 'matched');
    assert.equal(c3.classified.outcomeCode, 'entered:service_rule_matched');
    assert.equal(c3.classified.matchedRuleId, 'netflix');
    assert.equal(c3.classified.isNotEntered, false);
    assert.equal(c3.classified.isFallback, false);
    assert.equal(c3.classified.nextStep.hash, '#rules');

    // (4) Entered & missed rules -> fallback
    const c4 = runCase({index: 1, id: 'tv', match: 'mac', ip: TV_IP, mac: TV_MAC, name: 'TV', mode: '7', port: '443'}, 'unmatched.invalid', 'fallback');
    assert.equal(c4.classified.outcomeCode, 'entered:fallback');
    assert.equal(c4.classified.isNotEntered, false);
    assert.equal(c4.classified.isFallback, true);
    assert.equal(c4.classified.nextStep.hash, '#rules');

    // All 4 outcomes must have distinct codes and distinct reasons!
    const codes = [c1, c2, c3, c4].map(x => x.classified.outcomeCode);
    assert.equal(new Set(codes).size, 4, 'all 4 TV TCP 443 outcomes must be distinct');
    const reasons = [c1, c2, c3, c4].map(x => x.classified.reason);
    assert.equal(new Set(reasons).size, 4, 'all 4 TV TCP 443 reasons must be distinct');

    // S108-16 exact 4-case check: next_acl, not_entered, fallback, ext_policy
    const s10816 = [
        Net.evaluateDeviceMatrix({
            snapshotId: 'R12', epoch: EPOCH, schema: 2, kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1'},
            aclRows: [
                {index: 1, match: '', ip: TV_IP, mac: '', mode: '2', port: 'all'},
                {index: 2, match: 'mac', ip: '', mac: TV_MAC, mode: '7', port: '443'},
            ],
        }, [{id: 'tv', entry: 'lan', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC, transport: 'tcp', port: 443, domain: 'video.invalid'}]).probeResults.find(x => x.family === '6').aclDecision.result,
        c2.aclDecision.result,
        Net.evaluateDeviceMatrix({
            snapshotId: 'R12', epoch: EPOCH, schema: 2, kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1'},
            aclRows: [{index: 1, match: 'mac', ip: '', mac: TV_MAC, mode: '7', port: '443'}],
        }, [{id: 'tv', entry: 'lan', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC, transport: 'tcp', port: 443, domain: 'video.invalid', serviceMatched: false}]).probeResults.find(x => x.family === '4').aclDecision.result,
        Net.evaluateDeviceMatrix({
            snapshotId: 'R12', epoch: EPOCH, schema: 2, kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1'},
            aclRows: [{index: 1, match: 'mac', ip: '', mac: TV_MAC, mode: '0', port: 'all'}],
        }, [{id: 'r', entry: 'router', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC, transport: 'tcp', port: 443, domain: 'video.invalid'}]).probeResults.find(x => x.family === '4').aclDecision.result,
    ];
    assert.deepEqual(s10816, ['next_acl', 'not_entered', 'fallback', 'ext_policy']);
}

/* ============================================================================
 * 3. Decision F (S108-13), Legacy Format 1/2 (S108-14), UDP/QUIC Capability Lock (S108-15 & AnyTLS),
 *    3-Row IPv6/DNS Separation, Ingress Preservation & Zero Auto-Expansion
 * ==========================================================================*/
function testDecisionFIpv6ThreeRowsAndIngress(tmpDir) {
    const aclAdapter = process.platform === 'win32' ? null : Acl.createAclAdapter({
        capabilities: {authenticated: true, sameOrigin: true, queryableResponse: true},
        send: raw => runRealAclShell(raw, tmpDir),
    });

    // 3a. S108-13 Decision F: 0 -> 1 and 1 -> 0 with dormant default bypass preserved!
    for (const mainMode of [7, 2]) {
        const st0 = {
            snapshotId: 'R12', epoch: EPOCH, schema: 2,
            kv: {ss_basic_mode: String(mainMode), ss_basic_proxy_ipv6: '1'},
            aclRows: [],
            aclDefaults: {mode: '0', format: '2', udp: '0', quic: '1', ports: 'all', udpAll: '0', blockQuic: '1'},
        };
        const tvRow = Acl.makeRow({index: 9, id: 'acl_9', match: 'mac', ip: '', mac: TV_MAC, name: 'TV', mode: '1', port: 'all'});
        const addPreview = Net.previewAclExceptionTransition(st0, {op: 'upsert', index: 9, position: 0, row: tvRow, defaults: null, confirm: false}, aclAdapter ? {aclAdapter} : {});
        assert.equal(addPreview.ok, true);
        assert.equal(addPreview.transitionKind, 'first_exception_added');
        assert.equal(addPreview.dormantDefaultBypassBefore, true);
        assert.equal(addPreview.otherDeviceBeforeMode, mainMode);
        assert.equal(addPreview.otherDeviceAfterMode, 0);
        assert.equal(addPreview.scopeGateApplicable, true);
        assert.equal(addPreview.scopeExpanded, true);
        assert.equal(addPreview.confirmRequired, true);
        assert.equal(addPreview.allowed, false);
        assert.equal(addPreview.writes, 0);

        const st1 = Object.assign({}, st0, {aclRows: addPreview.candidateRows});
        const delPreview = Net.previewAclExceptionTransition(st1, {op: 'delete', index: 9, position: null, row: null, defaults: null, confirm: false}, aclAdapter ? {aclAdapter} : {});
        assert.equal(delPreview.ok, true);
        assert.equal(delPreview.transitionKind, 'last_exception_deleted');
        assert.equal(delPreview.dormantDefaultBypassAfter, true);
        assert.equal(delPreview.otherDeviceBeforeMode, 0);
        assert.equal(delPreview.otherDeviceAfterMode, mainMode);
        assert.equal(delPreview.confirmRequired, true);
        assert.equal(delPreview.allowed, false);
        assert.equal(delPreview.writes, 0);
    }

    // 3b. S108-14 legacy format 1 vs format 2 default follow
    const fmtResults = ['1', '2'].map(fmt => {
        const st = {
            snapshotId: 'R12', epoch: EPOCH, schema: 2, kv: {ss_basic_mode: '7'},
            aclRows: [{index: 1, match: 'ip', ip: '198.51.100.5', mac: '', mode: '2', port: '22'}],
            aclDefaults: {mode: 'follow', format: fmt, udp: '1', quic: '1', ports: '443', udpAll: '0', blockQuic: '1'},
        };
        const r = Net.evaluateDeviceMatrix(st, [], aclAdapter ? {aclAdapter} : {});
        return r.devices.find(d => d.kind === 'default').ipv4;
    });
    assert.deepEqual(fmtResults.map(x => x.udp ? 1 : 0), [0, 1]);
    assert.deepEqual(fmtResults.map(x => x.ports), ['22,80,443,8080,8443', '443']);
    assert.deepEqual(fmtResults.map(x => x.blockQuic ? 1 : 0), [1, 1]);

    // 3c. S108-15 & AnyTLS UDP capability change (without mutating stored raw udp/quic!)
    const anytlsOffState = {
        snapshotId: 'R12', epoch: EPOCH, schema: 2, edition: 'full', anytlsUdp: '0',
        kv: {ss_basic_mode: '7', fss_node_current: '9', ss_basic_anytls_udp: '0'},
        nodes: [{locator: 9, uid: 'A:u9', identity: 'u9', source: 'A', name: 'AnyTLS-09', type: 9, state: 'ready'}],
        aclRows: [{index: 1, match: 'mac', ip: TV_IP, mac: TV_MAC, name: 'TV', mode: '7', port: '80,443', udp: '1', quic: '0'}],
    };
    const rawBefore = JSON.stringify(anytlsOffState.aclRows);
    const rOff = Net.evaluateDeviceMatrix(anytlsOffState, [], aclAdapter ? {aclAdapter} : {});
    assert.equal(rOff.devices[0].firmwareCapability.udpCapable, false);
    assert.equal(rOff.devices[0].ipv4.udp, false);
    assert.equal(rOff.devices[0].ipv4.blockQuic, true);
    assert.equal(rOff.devices[0].firmwareCapability.udpLocked, true);
    assert.equal(JSON.stringify(anytlsOffState.aclRows), rawBefore, 'raw ACL udp/quic preferences must never be mutated');

    const anytlsOnState = Object.assign({}, anytlsOffState, {
        anytlsUdp: '1',
        kv: Object.assign({}, anytlsOffState.kv, {ss_basic_anytls_udp: '1'}),
    });
    const rOn = Net.evaluateDeviceMatrix(anytlsOnState, [], aclAdapter ? {aclAdapter} : {});
    assert.equal(rOn.devices[0].firmwareCapability.udpCapable, true);
    assert.equal(rOn.devices[0].ipv4.udp, true);
    assert.equal(rOn.devices[0].ipv4.blockQuic, false);

    // 3d. 3-Row IPv6 / DNS Separation + Evidence Layer (prediction_only vs loaded)
    const centerUnverified = Net.createNetworkCenter({
        kv: {
            ss_basic_mode: '7', ss_basic_shunt_ingress_mode: '2', ss_basic_node_ipv4_only: '1',
            ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_outbound: 'follow', ss_basic_proxy_ipv6_priority: 'fallback',
            ss_basic_block_webrtc: '0', ss_basic_proxy_newb: '1',
        },
        rules: [{id: 'ads6', enabled: 1, target_node_id: '2', ipv6_mode: 'reject', domains: ['ads.invalid']}],
        wan6: {state: 'waiting', ready: false, pending: true},
        nodeLookupInput: {nodeA: 0, nodeAAAA: 1, business6: ['node', 'inherit', 'reject']},
    });
    const rows3 = centerUnverified.getIpv6DnsRows();
    assert.equal(rows3.length, 3, 'must split IPv6/DNS into exactly 3 separate rows');
    assert.deepEqual(rows3.map(r => r.key), ['node_dns_v4_only', 'wan6_runtime', 'business_ipv6_egress']);
    assert.equal(rows3[0].doesNotDisableBusinessIpv6, true);
    assert.equal(rows3[0].nodeLookup.code, 'NO_NODE_A');
    assert.equal(rows3[0].evidenceStatus, 'prediction_only');
    assert.equal(rows3[0].verificationState, 'pending_verification');
    assert.equal(rows3[0].loaded, null, 'unverified runtime evidence must NEVER fabricate loaded value');
    assert.equal(rows3[1].runtimeState, 'waiting');
    assert.equal(rows3[1].ipv4Unaffected, true);
    assert.equal(rows3[2].draft.enabled, true);
    assert.equal(rows3[2].draft.outbound, 'follow');

    // 3e. Mode & Ingress round-trip: preserves paused shunt settings, ZERO auto-expansion of ACL/UDP/IPv6/WebRTC,
    //     and separates rule-level REJECT from global blocking!
    const ingBefore = centerUnverified.getIngressSummary();
    assert.equal(ingBefore.ruleRejectSummary.length, 1);
    assert.equal(ingBefore.ruleRejectSummary[0].ruleId, 'ads6');
    assert.equal(ingBefore.ruleRejectSummary[0].scope, 'rule_level_reject');
    assert.equal(ingBefore.shuntIngress.saved, '2');

    const sw1 = centerUnverified.setDraftMainMode(2);
    assert.equal(sw1.aclExpanded, false);
    assert.equal(sw1.udpAutoEnabled, false);
    assert.equal(sw1.ipv6AutoEnabled, false);
    assert.equal(sw1.webrtcAutoEnabled, false);
    assert.equal(sw1.preservedPausedShunt, true);
    const ingSingle = centerUnverified.getIngressSummary();
    assert.equal(ingSingle.shuntIngress.active, false);
    assert.equal(ingSingle.shuntIngress.pausedPreserved, true);
    assert.equal(ingSingle.shuntIngress.draft, '2');

    const swIng = centerUnverified.setDraftShuntIngressMode('5');
    assert.equal(swIng.aclExpanded, false);
    assert.equal(swIng.udpAutoEnabled, false);
    assert.equal(swIng.ipv6AutoEnabled, false);
    assert.equal(swIng.webrtcAutoEnabled, false);

    centerUnverified.setDraftMainMode(7);
    const ingBack = centerUnverified.getIngressSummary();
    assert.equal(ingBack.shuntIngress.active, true);
    assert.equal(ingBack.shuntIngress.saved, '2');
    assert.equal(ingBack.shuntIngress.draft, '5');
    assert.equal(ingBack.shuntIngress.loaded, null);
    assert.equal(centerUnverified.getWebrtcSummary().enabled, false, 'mode/ingress switch never auto-enables WebRTC');
    assert.equal(centerUnverified.getDiagnostics().writes, 0);

    // 3f. Verified loaded evidence separates saved / draft / loaded accurately!
    const centerVerified = Net.createNetworkCenter({
        epoch: Object.assign({}, EPOCH, {savedRevision: 13, loadedRevision: 12}),
        kv: {ss_basic_mode: '7', ss_basic_shunt_ingress_mode: '5', ss_basic_proxy_ipv6: '1', ss_basic_node_ipv4_only: '0'},
        loadedKv: {ss_basic_mode: '7', ss_basic_shunt_ingress_mode: '2', ss_basic_proxy_ipv6: '0', ss_basic_node_ipv4_only: '0'},
        loadedEvidence: {verified: true, loadedRevision: 12, bootId: 'B1', wanEpoch: 4, runEpoch: 7},
        wan6: {state: 'ready', ready: true, pending: false, runtimeObserved: true},
    });
    const ingV = centerVerified.getIngressSummary();
    assert.equal(ingV.evidenceStatus, 'loaded');
    assert.equal(ingV.shuntIngress.saved, '5');
    assert.equal(ingV.shuntIngress.loaded, '2');
    const v6V = centerVerified.getIpv6DnsRows();
    assert.equal(v6V[1].runtimeState, 'ready');
    assert.equal(v6V[2].saved.enabled, true);
    assert.equal(v6V[2].loaded.enabled, false);
}

/* ============================================================================
 * 4. WebRTC 5 Keys, Hidden-Control Preservation, All 4 Binding Cases (4/7/8/""),
 *    S106-16, S106-18 (Real ss_fss4_refs.sh + ss_fss4_routes.sh Parity), S109-18 Failover!
 * ==========================================================================*/
function testWebrtcBindingS106AndS109(tmpDir) {
    // 4a. S106-16 Protocol Capability Matrix parity with Fss4Refs
    const fullCap = Refs.capabilityMatrix('full', '0');
    const liteCap = Refs.capabilityMatrix('lite', '0');
    assert.equal(Object.keys(fullCap).filter(k => Net.capabilityForProtocol(Number(k), '0', 'full', '0').run).length, 10);
    assert.equal(Object.keys(liteCap).filter(k => Net.capabilityForProtocol(Number(k), '0', 'lite', '0').run).length, 7);
    assert.equal(Net.capabilityForProtocol(10, '0', 'full', '0').shunt, true);
    assert.equal(Net.capabilityForProtocol(10, '0', 'full', '0').front, false);
    assert.equal(Net.capabilityForProtocol(6, '0', 'full', '0').udp, false);
    assert.equal(Net.capabilityForProtocol(9, '0', 'full', '0').udp, false);
    assert.equal(Net.capabilityForProtocol(9, '0', 'full', '1').udp, true);
    assert.equal(Net.capabilityForProtocol(0, 'tls', 'full', '1').shunt, false);

    // 4b. Hidden-control preservation & call-impact warning & port preservation (DNS/DHCP/NTP)
    const nodes = [
        {locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', name: 'Sys-VLESS-2', type: 4, state: 'ready', server: 'n2.example.invalid', a: ['203.0.113.2']},
        {locator: 4, uid: 'A:u4', identity: 'u4', source: 'A', name: 'Fixed-VLESS-4', type: 4, state: 'ready', server: 'n4.example.invalid', a: ['203.0.113.4']},
        {locator: 7, uid: 'A:u7', identity: 'u7', source: 'A', name: 'TUIC-7', type: 7, state: 'ready', server: 'n7.example.invalid', a: ['203.0.113.7']},
        {locator: 41, uid: 'A:u41', identity: 'u41', source: 'A', name: 'HY2-41', type: 8, state: 'ready', server: 'n41.example.invalid', a: ['203.0.113.41']},
    ];
    const rtcCenter = Net.createNetworkCenter({
        edition: 'full',
        kv: {
            ss_basic_mode: '7', fss_node_current: '2', ss_basic_shunt_default_node: '2',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy',
            ss_basic_block_webrtc_node: '4', ss_basic_block_webrtc_node_identity: 'u4',
            ss_basic_block_webrtc_ports: 'common', ss_basic_block_webrtc_ipv6: '1',
        },
        nodes,
        webrtcTargetUid: 'A:u4',
    });
    const wInit = rtcCenter.getWebrtcSummary();
    assert.equal(wInit.binding.mode, 'fixed');
    assert.equal(wInit.binding.status, 'healthy');
    assert.equal(wInit.binding.resolvedLocator, 4);
    assert.equal(wInit.binding.resolvedUid, 'A:u4');
    assert.equal(wInit.autoFallbackToSystemCount, 0);
    assert.equal(wInit.controlsVisible.node, true);
    assert.ok(wInit.callImpactWarning.includes('语音/视频'));
    assert.equal(wInit.ports.spec, '3478-3481,5349,19302-19309');

    // Switch forward/proxy -> block/reject: hides node picker WITHOUT clearing ss_basic_block_webrtc_node!
    rtcCenter.setDraftWebrtc({action: 'block'});
    const wBlock = rtcCenter.getWebrtcSummary();
    assert.equal(wBlock.draft.ss_basic_block_webrtc_action, 'reject');
    assert.equal(wBlock.controlsVisible.node, false);
    assert.equal(wBlock.draft.ss_basic_block_webrtc_node, '4', 'switching proxy->reject MUST preserve node value');
    assert.equal(wBlock.hiddenPreserved.nodeValuePreserved, true);
    assert.equal(wBlock.hiddenPreserved.preservedNodeValue, '4');
    assert.equal(wBlock.hiddenPreserved.preservedNodeUid, 'A:u4');

    // Switch ports to 'all' -> explicitly preserves DNS/DHCP/DHCPv6/NTP (matching ssconfig.sh:9870!)
    rtcCenter.setDraftWebrtc({ports: 'all'});
    const wAll = rtcCenter.getWebrtcSummary();
    assert.equal(wAll.ports.value, 'all');
    assert.equal(wAll.ports.preservesCoreUdp, true);
    assert.deepEqual(wAll.ports.preservedPorts.map(p => p.service), ['DNS', 'DHCP', 'DHCPv6', 'NTP']);
    assert.ok(wAll.ports.preservedServices.includes('DHCPv6 (546-547)'));

    // Stale UID retention regression (Review Fix #2): switching fixed #4 -> missing #8 / #999 MUST NOT retain #4's UID!
    rtcCenter.setDraftWebrtc({enabled: true, action: 'proxy', node: '4'});
    assert.equal(rtcCenter.getWebrtcSummary().binding.status, 'healthy');
    assert.equal(rtcCenter.getWebrtcSummary().binding.resolvedUid, 'A:u4');
    rtcCenter.setDraftWebrtc({node: '8'});
    const wMissing8 = rtcCenter.getWebrtcSummary();
    assert.equal(wMissing8.binding.mode, 'fixed');
    assert.equal(wMissing8.binding.status, 'dangling', 'switching #4 -> missing #8 must report dangling, never healthy #4');
    assert.equal(wMissing8.binding.reasonCode, 'REFERENCE_DANGLING');
    assert.equal(wMissing8.binding.resolvedUid, null);
    assert.equal(wMissing8.binding.blocked, true);
    assert.equal(wMissing8.autoFallbackToSystemCount, 0);
    rtcCenter.setDraftWebrtc({node: '999'});
    const wMissing999 = rtcCenter.getWebrtcSummary();
    assert.equal(wMissing999.binding.status, 'dangling');
    assert.equal(wMissing999.binding.resolvedUid, null);
    // Restore back to #4 and test hidden preservation
    rtcCenter.setDraftWebrtc({node: '4'});
    rtcCenter.setDraftWebrtc({action: 'block'});

    // Disable master switch -> hides sub-controls WITHOUT clearing any of the 4 sub-keys!
    rtcCenter.setDraftWebrtc({enabled: false});
    const wOff = rtcCenter.getWebrtcSummary();
    assert.equal(wOff.enabled, false);
    assert.equal(wOff.controlsVisible.action, false);
    assert.equal(wOff.draft.ss_basic_block_webrtc_node, '4');
    assert.equal(wOff.draft.ss_basic_block_webrtc_ports, 'all');
    assert.equal(wOff.draft.ss_basic_block_webrtc_ipv6, '1');

    // Re-enable & switch back to forward -> node 4 & uid A:u4 intact!
    rtcCenter.setDraftWebrtc({enabled: true, action: 'forward'});
    const wBack = rtcCenter.getWebrtcSummary();
    assert.equal(wBack.controlsVisible.node, true);
    assert.equal(wBack.draft.ss_basic_block_webrtc_node, '4');
    assert.equal(wBack.binding.resolvedUid, 'A:u4');

    // 4c. ALL 4 WebRTC Binding Cases:
    // Case (a): Fixed node 4 healthy (verified above)
    assert.equal(wBack.binding.status, 'healthy');

    // Case (b): Fixed node 7 unsupported protocol in Lite (TUIC type 7) -> invalid, refs.plan invoked, ZERO silent follow!
    const caseB = Net.createNetworkCenter({
        edition: 'lite',
        kv: {
            ss_basic_mode: '7', fss_node_current: '2', ss_basic_shunt_default_node: '2',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy',
            ss_basic_block_webrtc_node: '7', ss_basic_block_webrtc_node_identity: 'u7',
            ss_basic_block_webrtc_ports: 'common', ss_basic_block_webrtc_ipv6: '0',
        },
        nodes,
        webrtcTargetUid: 'A:u7',
    }).getWebrtcSummary();
    assert.equal(caseB.binding.mode, 'fixed');
    assert.equal(caseB.binding.status, 'invalid');
    assert.equal(caseB.binding.reasonCode, 'ACTIVE_UNSUPPORTED');
    assert.equal(caseB.binding.blocked, true);
    assert.equal(caseB.binding.keepOldPathOrProtected, true);
    assert.equal(caseB.binding.silentConvertedToFollow, false);
    assert.equal(caseB.autoFallbackToSystemCount, 0);
    assert.equal(caseB.binding.refsPlan.available, true);
    assert.equal(caseB.binding.refsPlan.allowed, false);

    // Case (c1): Fixed node 8 missing/deleted -> dangling (REFERENCE_DANGLING), blocked, ZERO silent follow!
    const caseC1 = Net.createNetworkCenter({
        edition: 'full',
        kv: {
            ss_basic_mode: '7', fss_node_current: '2', ss_basic_shunt_default_node: '2',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy',
            ss_basic_block_webrtc_node: '8', ss_basic_block_webrtc_node_identity: 'u8',
            ss_basic_block_webrtc_ports: 'common', ss_basic_block_webrtc_ipv6: '0',
        },
        nodes, // locator 8 absent!
        rules: [{id: 'R2', enabled: 0, target_node_id: '8', target_node_identity: 'u8', domains: ['paused.invalid']}],
        webrtcTargetUid: 'A:u8',
    }).getWebrtcSummary();
    assert.equal(caseC1.binding.mode, 'fixed');
    assert.equal(caseC1.binding.status, 'dangling');
    assert.equal(caseC1.binding.reasonCode, 'REFERENCE_DANGLING');
    assert.equal(caseC1.binding.blocked, true);
    assert.equal(caseC1.binding.keepOldPathOrProtected, true);
    assert.equal(caseC1.binding.silentConvertedToFollow, false);
    assert.equal(caseC1.autoFallbackToSystemCount, 0);
    assert.equal(caseC1.binding.routeCompileBlocked, true);
    assert.equal(caseC1.binding.routeBlockCode, 'WEBRTC_TARGET_INVALID');
    assert.equal(caseC1.binding.refsPlan.allowed, false);

    // Case (c2): Fixed node 8 identity-reused (locator 8 now holds a DIFFERENT node B:u8_new!) -> IDENTITY_MISMATCH!
    const reusedNodes = nodes.concat([{locator: 8, uid: 'B:u8_new', identity: 'u8_new', source: 'B', name: 'Other-8', type: 4, state: 'ready'}]);
    const caseC2 = Net.createNetworkCenter({
        edition: 'full',
        kv: {
            ss_basic_mode: '7', fss_node_current: '2', ss_basic_shunt_default_node: '2',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy',
            ss_basic_block_webrtc_node: '8', ss_basic_block_webrtc_node_identity: 'u8',
            ss_basic_block_webrtc_ports: 'common', ss_basic_block_webrtc_ipv6: '0',
        },
        nodes: reusedNodes,
        webrtcTargetUid: 'A:u8',
    }).getWebrtcSummary();
    assert.equal(caseC2.binding.mode, 'fixed');
    assert.equal(caseC2.binding.status, 'dangling');
    assert.equal(caseC2.binding.reasonCode, 'IDENTITY_MISMATCH');
    assert.equal(caseC2.binding.blocked, true);
    assert.equal(caseC2.binding.silentConvertedToFollow, false);
    assert.equal(caseC2.autoFallbackToSystemCount, 0);

    // Case (d): Empty "" explicitly following system (healthy + capability-checked!)
    const caseD = Net.createNetworkCenter({
        edition: 'full',
        kv: {
            ss_basic_mode: '7', fss_node_current: '2', ss_basic_shunt_default_node: '2',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy',
            ss_basic_block_webrtc_node: '', ss_basic_block_webrtc_ports: 'common', ss_basic_block_webrtc_ipv6: '1',
        },
        nodes,
    }).getWebrtcSummary();
    assert.equal(caseD.binding.mode, 'follow');
    assert.equal(caseD.binding.explicitFollow, true);
    assert.equal(caseD.binding.status, 'following_system');
    assert.equal(caseD.binding.resolvedUid, 'A:u2');
    assert.equal(caseD.autoFallbackToSystemCount, 0);

    // Review Fix #3a: follow mode MUST check sysNode.capability (Full TUIC / SSR / AnyTLS UDP=0 vs 1)!
    const followTuic = Net.createNetworkCenter({
        edition: 'full',
        kv: {
            ss_basic_mode: '7', fss_node_current: '7',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_node: '',
        },
        nodes, // locator 7 is TUIC (shunt: false in Full!)
    }).getWebrtcSummary();
    assert.equal(followTuic.binding.mode, 'follow');
    assert.equal(followTuic.binding.status, 'invalid');
    assert.equal(followTuic.binding.reasonCode, 'UNSUPPORTED_PROTOCOL');
    assert.equal(followTuic.binding.blocked, true);

    const anytlsNodes = nodes.concat([{locator: 9, uid: 'A:u9', identity: 'u9', source: 'A', name: 'AnyTLS-9', type: 9, state: 'ready'}]);
    const followAnytlsOff = Net.createNetworkCenter({
        edition: 'full', anytlsUdp: '0',
        kv: {ss_basic_mode: '7', fss_node_current: '9', ss_basic_anytls_udp: '0', ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_node: ''},
        nodes: anytlsNodes,
    }).getWebrtcSummary();
    assert.equal(followAnytlsOff.binding.status, 'invalid');
    assert.equal(followAnytlsOff.binding.reasonCode, 'UNSUPPORTED_PROTOCOL');

    const followSsr = Net.createNetworkCenter({
        edition: 'full',
        kv: {ss_basic_mode: '7', fss_node_current: '11', ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_node: ''},
        nodes: [{locator: 11, uid: 'A:u11', identity: 'u11', source: 'A', name: 'SSR-11', type: 1, state: 'ready'}],
    }).getWebrtcSummary();
    assert.equal(followSsr.binding.status, 'invalid');
    assert.equal(followSsr.binding.reasonCode, 'UNSUPPORTED_PROTOCOL');

    // Review Fix #3b & #3c: fallback empty/FOLLOW -> binding:'follow' (Decision C), and rtc.6 NOT active when IPv6 proxy off or outbound!='follow'!
    const refsFollowFb = Net.buildRefsArrayForSnapshot({
        kv: {
            fss_node_current: '2', ss_basic_shunt_default_node: '',
            ss_basic_proxy_ipv6: '0', ss_basic_proxy_ipv6_outbound: 'follow',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_ipv6: '1',
        },
    }, nodes);
    const fbRef = refsFollowFb.find(r => r.role === 'fallback');
    assert.equal(fbRef.binding, 'follow', 'empty ss_basic_shunt_default_node must map to binding:follow per #106 Decision C');
    assert.equal(refsFollowFb.some(r => r.role === 'webrtc' && r.family === '6'), false, 'rtc.6 must not be emitted when ss_basic_proxy_ipv6=0');

    const refsDirectV6 = Net.buildRefsArrayForSnapshot({
        kv: {
            fss_node_current: '2', ss_basic_shunt_default_node: 'FOLLOW',
            ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_outbound: 'direct',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_ipv6: '1',
        },
    }, nodes);
    assert.equal(refsDirectV6.find(r => r.role === 'fallback').binding, 'follow');
    const rtc6Direct = refsDirectV6.find(r => r.role === 'webrtc' && r.family === '6');
    assert.equal(rtc6Direct.active, false, 'rtc.6 must not be active when IPv6 outbound is direct (not follow)');

    // Review Fix #4: NEVER fabricate verified loaded evidence in buildRefsPlanForWebrtc!
    assert.equal(caseC1.binding.refsPlan.loadedEvidenceKnown, false, 'unverified state must not fabricate loadedEvidenceKnown=true');
    assert.equal(caseC1.binding.refsPlan.reconcileRequired, true);
    assert.ok(caseC1.binding.refsPlan.impacts.some(i => i.view === 'loaded' && i.status === 'unknown'), 'unverified refs.plan must surface loaded status=unknown');

    // Review Round 2 Fix #2: Stale loadedEvidence (B1/4/7/rev10) against current state.epoch (B2/9/15/rev12) MUST trigger LOADED_EVIDENCE_STALE!
    const staleKv = {
        ss_basic_mode: '7', fss_node_current: '2', ss_basic_shunt_default_node: '2',
        ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy',
        ss_basic_block_webrtc_node: '8', ss_basic_block_webrtc_node_identity: 'u8',
    };
    const staleRes = Net.createNetworkCenter({
        edition: 'full',
        epoch: {bootId: 'B2', wanEpoch: 9, runEpoch: 15, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'},
        kv: staleKv,
        loadedKv: staleKv,
        loadedEvidence: {verified: true, bootId: 'B1', wanEpoch: 4, runEpoch: 7, loadedRevision: 10, kvDigest: 'abc123digest'},
        nodes,
        webrtcTargetUid: 'A:u8',
    }).getWebrtcSummary();
    assert.equal(staleRes.binding.refsPlan.loadedEvidenceKnown, false, 'stale loadedEvidence must not be treated as known');
    assert.equal(staleRes.binding.refsPlan.loadedEvidenceReason, 'LOADED_EVIDENCE_STALE');
    assert.equal(staleRes.binding.refsPlan.reconcileRequired, true);
    assert.ok(
        staleRes.binding.refsPlan.impacts.some(i => i.view === 'loaded' && i.status === 'unknown' && i.reason === 'LOADED_EVIDENCE_STALE'),
        'Fss4Refs must fire LOADED_EVIDENCE_STALE and unknown loaded reconciliation when loadedEvidence lags state.epoch'
    );

    // 4d. Real ss_fss4_refs.sh + ss_fss4_routes.sh parity for S106-18 (missing WebRTC node 41 + paused rule R2)!
    if (process.platform !== 'win32') {
        const db18 = {
            fss_data_schema: '2', fss_node_order: '2,8', fss_node_next_id: '42',
            fss_node_current: '2', fss_node_current_identity: 'u2',
            ss_basic_mode: '7', ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'u2',
            ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy',
            ss_basic_block_webrtc_node: '41', ss_basic_block_webrtc_node_identity: 'u41',
            ss_basic_block_webrtc_ipv6: '0',
            fss_node_2: b64(JSON.stringify(makeSampleNodeJson(2, 'u2', 4))),
            fss_node_8: b64(JSON.stringify(makeSampleNodeJson(8, 'u8', 3))),
            ss_basic_shunt_rules: b64(JSON.stringify([
                {id: 'R2', enabled: 0, target_node_id: '41', target_node_identity: 'u41'},
            ])),
        };
        const kvDig = canonKvSha(db18);
        const sim18 = {
            edition: 'full', anytlsUdp: '0',
            loadedKv: db18,
            loadedEvidence: {loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, kvDigest: kvDig, verified: true},
        };
        const meta18 = {uidMap: [{locator: 2, uid: 'A:u2', source: 'A', identity: 'u2'}, {locator: 8, uid: 'A:u8', source: 'A', identity: 'u8'}]};
        const req18 = Refs.makeRequest(Refs.makeRefsData({
            snapshotId: 'R12', epoch: EPOCH, op: 'delete', subjects: ['A:u8'],
        }));
        const shRefsOut = runRealRefsShell(db18, meta18, sim18, req18, tmpDir);
        assert.equal(shRefsOut.kind, 'response');
        assert.equal(shRefsOut.data.allowed, false, 'S106-18: real ss_fss4_refs.sh must block on missing active WebRTC node 41');
        assert.ok(shRefsOut.data.issues.some(i => i.path.includes('webrtc') && i.code === 'REFERENCE_DANGLING'), 'missing WebRTC 41 reported as REFERENCE_DANGLING');
        assert.ok(shRefsOut.data.impacts.some(i => i.owner === 'R2' && i.status === 'paused'), 'S106-18: paused rule R2 must be reported');

        // Also check real ss_fss4_routes.sh blocks WEBRTC_TARGET_INVALID for missing node 41!
        const st18 = {
            snapshotId: 'R12', epoch: EPOCH, schema: 2, edition: 'full',
            kv: db18,
            nodes: [
                {locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready', server: 'n2.example.invalid', a: ['203.0.113.2']},
                {locator: 8, uid: 'A:u8', identity: 'u8', source: 'A', type: 3, state: 'ready', server: 'n8.example.invalid', a: ['203.0.113.8']},
            ],
            webrtcTargetUid: 'A:u41',
        };
        const subDir18 = path.join(tmpDir, 's106_18_routes');
        fs.mkdirSync(subDir18, {recursive: true});
        const rtBridge18 = createRealRoutesBridge(Net.buildRoutesSnapshot(st18), subDir18);
        const w18 = Net.createNetworkCenter(Object.assign({}, st18, {routesAdapter: rtBridge18})).getWebrtcSummary();
        assert.equal(w18.binding.blocked, true);
        assert.equal(w18.binding.routeCompileBlocked, true);
        assert.equal(w18.binding.routeBlockCode, 'WEBRTC_TARGET_INVALID');
        assert.equal(w18.binding.silentConvertedToFollow, false);
        assert.equal(w18.autoFallbackToSystemCount, 0);
    }

    // 4e. System Switch A -> B & S109-18 Failover: ONLY explicit follow follows B; fixed A stays fixed on A!
    const followCenter = Net.createNetworkCenter({
        kv: {ss_basic_mode: '7', fss_node_current: '2', ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_node: ''},
        nodes: [
            {locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready'},
            {locator: 8, uid: 'A:u8', identity: 'u8', source: 'A', type: 3, state: 'ready'},
            {locator: 41, uid: 'A:u41', identity: 'u41', source: 'A', type: 8, state: 'ready'},
        ],
    });
    const fixedCenter = Net.createNetworkCenter({
        kv: {ss_basic_mode: '7', fss_node_current: '2', ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_node: '2', ss_basic_block_webrtc_node_identity: 'u2'},
        nodes: [
            {locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready'},
            {locator: 8, uid: 'A:u8', identity: 'u8', source: 'A', type: 3, state: 'ready'},
            {locator: 41, uid: 'A:u41', identity: 'u41', source: 'A', type: 8, state: 'ready'},
        ],
        webrtcTargetUid: 'A:u2',
    });

    // Simple A -> B switch (2 -> 8)
    const folAB = followCenter.previewSystemSwitch({locator: 8, uid: 'A:u8'});
    const fixAB = fixedCenter.previewSystemSwitch({locator: 8, uid: 'A:u8'});
    assert.equal(folAB.followed, true);
    assert.equal(folAB.newTargetLocator, 8);
    assert.equal(folAB.newTargetUid, 'A:u8');
    assert.equal(fixAB.followed, false);
    assert.equal(fixAB.unchanged, true);
    assert.equal(fixAB.newTargetLocator, 2);
    assert.equal(fixAB.newTargetUid, 'A:u2');
    assert.equal(fixAB.autoFallbackToSystemCount, 0);

    // S109-18 three-candidate switch: system=2, backup=8, order=[2,8,41], latency=[null,8,2]
    const s109Input = {system: 2, backup: 8, order: [2, 8, 41], latency: [null, 8, 2]};
    const fol109 = followCenter.previewSystemSwitch(s109Input);
    const fix109 = fixedCenter.previewSystemSwitch(s109Input);
    assert.deepEqual(fol109.chosen, [8, 8, 41]);
    assert.deepEqual(fol109.newBackup, [2, 8, 8]);
    assert.deepEqual(fol109.newFollow, [8, 8, 41]);
    assert.deepEqual(fol109.steps.map(s => s.webrtcTargetLocator), [8, 8, 41]);
    assert.equal(fix109.fixed, 2);
    assert.deepEqual(fix109.steps.map(s => s.webrtcTargetLocator), [2, 2, 2], 'S109-18: fixed WebRTC must stay fixed on 2 across all 3 failover candidates');
    assert.equal(fix109.autoFallbackToSystemCount, 0);
}

/* ============================================================================
 * 5. Dual-DNS Conflicts, Rule Order / statusProbe Isolation, Quick Settings,
 *    #91 Handoff, Full Secret Redaction & Fail-Closed Missing-Dependency VM Sandbox
 * ==========================================================================*/
function testHandoffRedactionAndVmSandbox() {
    let capturedHandoff = null;
    let capturedNav = null;
    const SECRET_NAME_PW = 'DevName-Secr3t!44';
    const SECRET_REMARK_PW = 'Remark-Secr3t!55';
    const c = Net.createNetworkCenter({
        kv: {
            ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_dns_plan: '1',
            ss_basic_password: 'TopSecretPassword!99',
            ss_basic_subscription_url: 'https://sub.invalid/secret?token=ABC999',
            ss_acl_match_1: 'ip_mac', ss_acl_ip_1: TV_IP, ss_acl_mac_1: TV_MAC,
            ss_acl_name_1: `TV ${SECRET_NAME_PW} TopSecretPassword!99`,
            ss_acl_mode_1: '7', ss_acl_port_1: '443',
            fss_node_current: '2',
        },
        nodes: [{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', name: `HK-Node ${SECRET_NAME_PW}`, type: 4, state: 'ready', server: 'n2.example.invalid', a: ['203.0.113.2']}],
        rules: [{id: 'rej_rule', enabled: 1, target_node_id: '2', ipv6_mode: 'reject', domains: ['ads.invalid'], remark: `Rule ${SECRET_REMARK_PW}`}],
        lists: [
            {list: 'direct', line: 1, domains: ['conflict.invalid']},
            {list: 'proxy', line: 2, domains: ['conflict.invalid']},
        ],
        dnsSources: [
            {domain: 'dual.invalid', group: 'china', upstream: 'cn_dns', aaaa: 'keep'},
            {domain: 'dual.invalid', group: 'trust', upstream: 'trust_dns', aaaa: 'filter'},
        ],
        special: {statusProbe: {enabled: true, protocols: ['tcp'], ports: 'all', targetUid: 'A:u2'}},
        secrets: [SECRET_NAME_PW, SECRET_REMARK_PW],
        onDiagHandoff: h => { capturedHandoff = h; },
        onNavigate: (hash, params) => { capturedNav = {hash, params}; },
    });
    const devVm = c.getViewModel('devices');
    // Review Fix #5: quickSettings (5 dimensions), dualDns (DNS_POLICY_CONFLICT + LIST_CONFLICT), routeOrder (order4/order6 + statusProbe), device priority & bindingBasis!
    assert.deepEqual(devVm.quickSettings.map(q => q.key), ['ingress', 'udp', 'ipv6', 'global_exit', 'webrtc']);
    assert.equal(devVm.dualDns.activeResolver, 'china');
    assert.equal(devVm.dualDns.hasConflicts, true);
    assert.ok(devVm.dualDns.listConflicts.some(x => x.code === 'LIST_CONFLICT'), 'LIST_CONFLICT must surface in dualDns');
    assert.ok(devVm.dualDns.policyConflicts.some(x => x.code === 'DNS_POLICY_CONFLICT'), 'DNS_POLICY_CONFLICT must surface in dualDns');
    assert.ok(devVm.routeOrder.order4.includes('statusProbe'), 'statusProbe order surfaced');
    assert.equal(devVm.routeOrder.statusProbeIsolated.v4, true);
    assert.equal(devVm.devices[0].priority, 1);
    assert.ok(devVm.devices[0].bindingBasis.includes('-s ' + TV_IP));

    // Probe skipped & A/AAAA trace surfacing
    const pSkip = c.evaluateProbe({id: 'other_p', entry: 'lan', source4: '192.0.2.99', source6: '2001:db8::99', mac: PHONE_MAC, transport: 'tcp', port: 443, domain: 'ads.invalid'});
    const p6 = pSkip.probeResults.find(x => x.family === '6');
    assert.ok(p6.classified.skipped.length >= 1, 'aclDec.skipped surfaced in classified outcome');
    assert.equal(p6.classified.dnsAAAA, 'filter', 'dnsAAAA surfaced in classified outcome');

    // Single-node policy entry appears when switching to single-node mode
    c.setDraftMainMode(2);
    assert.ok(c.getViewModel('devices').ingress.singleNodeEntry && c.getViewModel('devices').ingress.singleNodeEntry.active === true);
    c.setDraftMainMode(7);

    const handoff = c.triggerDiagHandoff('acl_1', {family: '4', domain: 'netflix.invalid', transport: 'tcp', port: 443});
    assert.deepEqual(handoff, capturedHandoff);
    assert.equal(handoff.hash, '#diag');
    assert.equal(handoff.payload.device.id, 'acl_1');
    assert.equal(handoff.payload.device.source4, TV_IP);
    assert.equal(handoff.payload.device.mac, TV_MAC);
    assert.equal(handoff.payload.family, '4');
    assert.equal(handoff.payload.target.domain, 'netflix.invalid');
    assert.equal(capturedNav.hash, '#diag');

    // Review Fix #6 & Round 2 Fix #3: ZERO secret leakage across device names, node labels, remarks, bindingBasis,
    // lastAclTransitionPreview, lastProbeResults, dualDns.tracePolicies, ViewModel, and handoff!
    const URI_TOK_SECRET = 'https://sub.invalid/tok=XYZ';
    c.previewAclTransition({
        op: 'upsert',
        index: 2,
        position: 1,
        row: Acl.makeRow({
            index: 2, id: 'acl_2', match: 'ip', ip: '192.0.2.99', mac: '',
            name: `Cand TopSecretPassword!99 ${URI_TOK_SECRET}`, mode: '2', port: '443',
        }),
        defaults: null,
        confirm: false,
    });
    c.evaluateProbe({
        id: 'sec_probe', entry: 'lan', source4: TV_IP, source6: '2001:db8::26', mac: TV_MAC,
        transport: 'tcp', port: 443, domain: `sub.TopSecretPassword!99.invalid`,
    });
    const raw = JSON.stringify(c.getViewModel('devices')) + JSON.stringify(c.getViewModel('rtc')) + JSON.stringify(handoff);
    for (const sec of ['TopSecretPassword!99', 'ABC999', URI_TOK_SECRET, 'tok=XYZ', SECRET_NAME_PW, SECRET_REMARK_PW]) {
        assert.ok(!raw.includes(sec), `secret leaked into ViewModel or handoff after previewAclTransition/evaluateProbe: ${sec}`);
    }

    // Browser VM UMD check (full stack)
    const fullCtx = {};
    fullCtx.globalThis = fullCtx;
    vm.createContext(fullCtx);
    for (const p of [TXN_PATH, ACL_PATH, REFS_PATH, ROUTES_PATH, NET_PATH]) {
        vm.runInContext(fs.readFileSync(p, 'utf8'), fullCtx, {filename: p});
    }
    assert.ok(fullCtx.Fss4Network && typeof fullCtx.Fss4Network.createNetworkCenter === 'function');
    const vmRes = fullCtx.Fss4Network.createNetworkCenter(fullCtx.Fss4Network.createSampleFixtures('full')).getViewModel('devices');
    assert.equal(vmRes.ipv6DnsRows.length, 3);
    assert.equal(vmRes.dependencyMissing, false);

    // Review Fix #1: Negative test proving Fail-Closed unknown / DEPENDENCY_MISSING when Fss4Acl is absent!
    const noAclCtx = {};
    noAclCtx.globalThis = noAclCtx;
    vm.createContext(noAclCtx);
    for (const p of [TXN_PATH, REFS_PATH, NET_PATH]) {
        vm.runInContext(fs.readFileSync(p, 'utf8'), noAclCtx, {filename: p});
    }
    const failClosedCenter = noAclCtx.Fss4Network.createNetworkCenter(noAclCtx.Fss4Network.createSampleFixtures('full'));
    const fcVm = failClosedCenter.getViewModel('devices');
    assert.equal(fcVm.dependencyMissing, true, 'must fail closed when Fss4Acl is absent');
    assert.equal(fcVm.evidence.evidenceStatus, 'unknown');
    assert.equal(fcVm.evidence.verificationState, 'dependency_missing');
    assert.equal(fcVm.devices.length, 0, 'must not fabricate mock ACL rows when Fss4Acl is absent');
    const fcPreview = failClosedCenter.previewAclTransition({op: 'delete', index: 1, position: null, row: null, defaults: null, confirm: false});
    assert.equal(fcPreview.ok, false);
    assert.equal(fcPreview.allowed, false, 'Decision F preview must fail closed when Fss4Acl is absent');
    assert.equal(fcPreview.confirmRequired, true);
    assert.equal(fcPreview.reason, 'DEPENDENCY_MISSING');
}

function main() {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-net-js-'));
    try {
        testAclModesSameMacAndIpMac(tmpDir);
        testFourDistinctTvOutcomesAndRoutesParity(tmpDir);
        testDecisionFIpv6ThreeRowsAndIngress(tmpDir);
        testWebrtcBindingS106AndS109(tmpDir);
        testHandoffRedactionAndVmSandbox();
        console.log(`tests/fss4_network.js: all checks passed (busybox=${USE_BB}, applets=${USE_APPLETS})`);
    } finally {
        try { fs.rmSync(tmpDir, {recursive: true, force: true}); } catch (e) {}
    }
}

main();

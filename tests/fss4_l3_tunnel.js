#!/usr/bin/env node
/* Comprehensive Next 4.0 L3 Tunnel (type=10 WireGuard + FinalMask & MASQUE RFC 9484) test suite.
 * Covers D1-D5 across fss4-nav, fss4-refs (+ ss_fss4_refs.sh parity), fss4-routes (+ ss_fss4_routes.sh parity),
 * fss4-node-editor, fss4-imports, fss4-nodes, fss4-shunt-rules, fss4-dualstack, fss4-network,
 * fss4-diagnostics, fss4-acl-editor, fss4-cron-core, Pure ES5 / DOM hygiene, and #93 ASP immutability.
 */
'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const RES = path.join(ROOT, 'fancyss', 'res');
const SCRIPTS = path.join(ROOT, 'fancyss', 'scripts');

const Nav = require(path.join(RES, 'fss4-nav.js'));
const Refs = require(path.join(RES, 'fss4-refs.js'));
const Routes = require(path.join(RES, 'fss4-routes.js'));
const NodeEditor = require(path.join(RES, 'fss4-node-editor.js'));
const Imports = require(path.join(RES, 'fss4-imports.js'));
const Nodes = require(path.join(RES, 'fss4-nodes.js'));
const ShuntRules = require(path.join(RES, 'fss4-shunt-rules.js'));
const Dualstack = require(path.join(RES, 'fss4-dualstack.js'));
const Network = require(path.join(RES, 'fss4-network.js'));
const Diagnostics = require(path.join(RES, 'fss4-diagnostics.js'));
const AclEditor = require(path.join(RES, 'fss4-acl-editor.js'));
const CronCore = require(path.join(RES, 'fss4-cron-core.js'));
const DomHarness = require(path.join(__dirname, 'fss4_dom_harness.js'));

const EPOCH = {
    bootId: 'B1',
    wanEpoch: 4,
    runEpoch: 7,
    savedRevision: 12,
    loadedRevision: 12,
    resourceDigest: 'rules1',
    capabilityDigest: 'cap1',
};

function b64(text) {
    return Buffer.from(String(text), 'utf8').toString('base64');
}

function makeWgKey(byteVal) {
    return Buffer.alloc(32, byteVal).toString('base64');
}

function makeTestP256Keys() {
    const pair = crypto.generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
    const privDer = pair.privateKey.export({type: 'pkcs8', format: 'der'});
    const pubDer = pair.publicKey.export({type: 'spki', format: 'der'});
    return {
        privB64: privDer.toString('base64'),
        pubB64: pubDer.toString('base64'),
    };
}

const WG_PRIV = makeWgKey(0x11);
const WG_PUB = makeWgKey(0x22);
const WG_PSK = makeWgKey(0x33);
const FM_PASS = 'Synthetic-FM-Pass-991';
const MQ_TOKEN = 'Synthetic-MASQUE-Tok-882';
const MQ_PASS = 'Synthetic-MASQUE-Pass-773';
const P256 = makeTestP256Keys();

function runRoutesShell(method, payload, snapObj) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-l3-rt-'));
    try {
        const snapFile = path.join(tmp, 'snap.json');
        const tdir = path.join(tmp, 'tables');
        const scratch = path.join(tmp, 'scratch');
        fs.mkdirSync(tdir, {recursive: true});
        fs.mkdirSync(scratch, {recursive: true});
        fs.writeFileSync(snapFile, JSON.stringify(snapObj));
        const env = Object.assign({}, process.env, {
            TMPDIR: scratch,
            FSS4_ROUTES_SNAPSHOT_FILE: snapFile,
            FSS4_ROUTES_TABLE_DIR: tdir,
            FSS4_JQ_BIN: process.env.FSS4_TEST_JQ || 'jq',
            LC_ALL: 'C',
        });
        const p = spawnSync('sh', [path.join(SCRIPTS, 'ss_fss4_routes.sh'), method], {
            input: typeof payload === 'string' ? payload : JSON.stringify(payload),
            encoding: 'utf8',
            env,
            timeout: 30000,
            cwd: ROOT,
        });
        assert.equal(p.status, 0, `ss_fss4_routes.sh rc=${p.status} stderr=${p.stderr}`);
        assert.equal(p.stderr, '');
        return JSON.parse(p.stdout);
    } finally {
        fs.rmSync(tmp, {recursive: true, force: true});
    }
}

function testNavAndProtocolRegistry() {
    assert.ok(Nav.PROTOCOLS['10'], 'Nav.PROTOCOLS["10"] must exist');
    assert.ok(Nav.PROTOCOLS['10'].name.includes('L3'), 'Nav.PROTOCOLS["10"].name should mention L3');
    assert.equal(Nav.PROTOCOLS['10'].fullOnly, false);
    assert.equal(Nav.PROTOCOLS['10'].shunt, true);
    assert.equal(Nav.PROTOCOLS['10'].front, false);
    assert.equal(Nav.PROTOCOLS['10'].udp, true);
    assert.equal(Nav.PROTOCOLS['10'].l3Tunnel, true);

    const capFullWg = Nav.protocolCapability(10, 'full', {l3Proto: 'wireguard'});
    const capLiteWg = Nav.protocolCapability(10, 'lite', {l3Proto: 'wireguard'});
    const capH3 = Nav.protocolCapability(10, 'full', {l3Proto: 'masque', masqueAlpn: 'h3'});
    const capH2 = Nav.protocolCapability(10, 'full', {l3Proto: 'masque', masqueAlpn: 'h2'});
    const capCustomL3 = Nav.protocolCapability(4, 'full', {customL3Proto: 'wireguard'});
    assert.equal(capFullWg.save && capFullWg.run && capFullWg.shunt, true);
    assert.equal(capFullWg.front, false);
    assert.equal(capFullWg.requiresUdpFront, true);
    assert.equal(capLiteWg.save && capLiteWg.run && capLiteWg.shunt && !capLiteWg.front, true);
    assert.equal(capH3.requiresUdpFront, true);
    assert.equal(capH2.requiresUdpFront, false);
    assert.equal(capCustomL3.l3Tunnel, true);
    assert.equal(capCustomL3.front, false);

    assert.ok(AclEditor.PROTOCOL_NAMES['10'].includes('L3'));
    assert.equal(Network.PROTOCOL_NAMES['10'].includes('L3'), true);
}

function testRefsAndD2Parity() {
    const fullM = Refs.capabilityMatrix('full', '0');
    const liteM = Refs.capabilityMatrix('lite', '0');
    assert.equal(Object.keys(fullM).filter(k => fullM[k].save && fullM[k].run).length, 10);
    assert.equal(Object.keys(liteM).filter(k => liteM[k].save && liteM[k].run).length, 7);
    assert.equal(fullM['10'].shunt, true);
    assert.equal(fullM['10'].front, false);
    assert.equal(liteM['10'].run, true);

    const nodes = [
        {locator: 1, uid: 'A:u1', identity: 'u1', source: 'A', type: 4, state: 'ready'},
        {locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 10, state: 'ready'},
        {locator: 3, uid: 'A:u3', identity: 'u3', source: 'A', type: 4, state: 'ready'},
        {locator: 4, uid: 'A:u4', identity: 'u4', source: 'A', type: 0, state: 'ready'},
        {locator: 5, uid: 'A:u5', identity: 'u5', source: 'A', type: 10, state: 'ready'},
    ];
    const extras = {
        '1': {dialerRaw: '2', dialerIdent: 'u2'},
        '2': {l3Proto: 'wireguard', l3V6Ready: false, wgMtu: 1420, l3HasFm: true, wgLocalAddr: '10.0.0.2/32'},
        '3': {customL3Proto: 'masque', useJson: true},
        '4': {ssObfs: '0'},
        '5': {l3Proto: 'masque', masqueMode: 'standard', masqueAlpn: 'h2', l3V6Ready: true, dialerRaw: '4', dialerIdent: 'u4'},
    };

    const mWg = Refs.l3MetaForNode(nodes[1], extras);
    assert.deepEqual(mWg, {
        isL3: true, proto: 'wireguard', masqueMode: null, masqueAlpn: null,
        requiresUdpFront: true, v6Ready: false, mtu: 1420, hasFinalMask: true,
    });
    const mCustom = Refs.l3MetaForNode(nodes[2], extras);
    assert.equal(mCustom.isL3, true);
    assert.equal(mCustom.proto, 'masque');
    assert.equal(Refs.nodeCap(nodes[2], extras, 'full', '0').front, false);
    const mH2 = Refs.l3MetaForNode(nodes[4], extras);
    assert.equal(mH2.requiresUdpFront, false);
    assert.equal(mH2.v6Ready, true);

    // D2: type=10 as front hop -> L3_FRONT_DISALLOWED
    const view = {nodes, extras, refs: [], kvFlags: {mode: '7'}};
    const ch1 = Refs.expandNodeChain(view, 1, '0', 'full');
    assert.equal(ch1.code, 'L3_FRONT_DISALLOWED');

    // D2: custom MASQUE JSON as front hop -> L3_FRONT_DISALLOWED
    const extras2 = Object.assign({}, extras, {'1': {dialerRaw: '3', dialerIdent: 'u3'}});
    const ch2 = Refs.expandNodeChain({nodes, extras: extras2, refs: [], kvFlags: {mode: '7'}}, 1, '0', 'full');
    assert.equal(ch2.code, 'L3_FRONT_DISALLOWED');

    // Valid chain: MASQUE/H2 over SS -> allowed
    const ch5 = Refs.expandNodeChain(view, 5, '0', 'full');
    assert.equal(ch5.code, null);
    assert.deepEqual(ch5.path, ['A:u4', 'A:u5']);
}

function testRoutesAndShellParity() {
    const nodes = [
        {locator: 1, uid: 'A:u1', identity: 'u1', source: 'A', type: 4, state: 'ready', server: 'n1.example.invalid', a: ['203.0.113.1'], aaaa: ['2001:db8::1']},
        {locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 0, state: 'ready', server: 'n2.example.invalid', a: ['203.0.113.2'], aaaa: ['2001:db8::2']},
        {locator: 3, uid: 'A:u3', identity: 'u3', source: 'A', type: 10, state: 'ready', server: 'n3.example.invalid', a: ['203.0.113.3'], aaaa: ['2001:db8::3']},
        {locator: 4, uid: 'A:u4', identity: 'u4', source: 'A', type: 10, state: 'ready', server: 'n4.example.invalid', a: ['203.0.113.4'], aaaa: ['2001:db8::4']},
        {locator: 5, uid: 'A:u5', identity: 'u5', source: 'A', type: 10, state: 'ready', server: 'n5.example.invalid', a: ['203.0.113.5'], aaaa: ['2001:db8::5']},
        {locator: 6, uid: 'A:u6', identity: 'u6', source: 'A', type: 6, state: 'ready', server: 'n6.example.invalid', a: ['203.0.113.6'], aaaa: ['2001:db8::6']},
    ];
    const extras = {
        '2': {ssObfs: '0'},
        '3': {l3Proto: 'wireguard', l3V6Ready: false, wgMtu: 1420, l3HasFm: true, wgLocalAddr: '10.0.0.2/32', dialerRaw: '2', dialerIdent: 'u2'},
        '4': {l3Proto: 'wireguard', l3V6Ready: true, wgMtu: 1280, l3HasFm: false, wgLocalAddr: '10.0.0.3/32,fd00::3/128', dialerRaw: '1', dialerIdent: 'u1'},
        '5': {l3Proto: 'masque', masqueMode: 'standard', masqueAlpn: 'h2', l3V6Ready: true, dialerRaw: '2', dialerIdent: 'u2'},
    };

    // Direct l3ChainDiagnostics assertions (D2, D3, WG_CHAIN_MTU, L3_CHAIN_FM_SKIPPED, MASQUE/H2)
    const g = {
        byLoc: {'1': nodes[0], '2': nodes[1], '3': nodes[2], '4': nodes[3], '5': nodes[4], '6': nodes[5]},
        extras,
        edition: 'full',
        anytlsUdp: '0',
    };
    const dWgSs = Routes.l3ChainDiagnostics(g, [3, 2]);
    assert.equal(dWgSs.blocked, false);
    assert.ok(dWgSs.warnings.includes('FRONT_SS_NATIVE_UDP'));
    assert.ok(dWgSs.warnings.includes('WG_CHAIN_MTU'));
    assert.ok(dWgSs.warnings.includes('L3_CHAIN_FM_SKIPPED'));

    const dH2Ss = Routes.l3ChainDiagnostics(g, [5, 2]);
    assert.equal(dH2Ss.blocked, false);
    assert.deepEqual(dH2Ss.warnings, [], 'MASQUE/H2 over SS must not emit FRONT_SS_NATIVE_UDP');

    const dWgNoUdp = Routes.l3ChainDiagnostics(g, [3, 6]);
    assert.equal(dWgNoUdp.blocked, true);
    assert.equal(dWgNoUdp.blockCode, 'FRONT_NO_UDP');

    const dH2NoUdp = Routes.l3ChainDiagnostics(g, [5, 6]);
    assert.equal(dH2NoUdp.blocked, false, 'MASQUE/H2 does not require UDP front');

    const dL3Front = Routes.l3ChainDiagnostics(g, [4, 3]);
    assert.equal(dL3Front.blocked, true);
    assert.equal(dL3Front.blockCode, 'L3_FRONT_DISALLOWED');

    // Egress profile checks
    const epWg = Routes.egressProfile(nodes[2], extras, ['A:u2', 'A:u3']);
    assert.equal(epWg.carrier, 'wireguard');
    assert.equal(epWg.protocolLabel, 'WireGuard L3 + FinalMask');
    assert.equal(epWg.eliminatesRttScissors, true);
    assert.equal(epWg.chained, true);

    const epH2 = Routes.egressProfile(nodes[4], extras, ['A:u5']);
    assert.equal(epH2.carrier, 'masque_h2');
    assert.equal(epH2.requiresUdpFront, false);
    assert.equal(epH2.eliminatesRttScissors, true);

    const epL4 = Routes.egressProfile(nodes[0], extras, ['A:u1']);
    assert.equal(epL4.carrier, 'l4_proxy');
    assert.equal(epL4.eliminatesRttScissors, false);

    // D4 compile + shell parity: IPv4-only WG node on active IPv6 rule -> L3_NO_V6_LOCAL_ADDR
    function makeSnap(v6TargetLoc, v6TargetUid, v4FrontRaw) {
        return {
            snapshotId: 'L3T1',
            epoch: Object.assign({}, EPOCH),
            schema: 2,
            edition: 'full',
            nodes,
            extras,
            refs: [
                {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
                {owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
                {owner: 'r1', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u4', locator: 4, front: v4FrontRaw ? 'fixed' : 'inherit', frontUid: v4FrontRaw || null},
                {owner: 'r1', role: 'service', family: '6', active: true, binding: 'fixed', uid: v6TargetUid, locator: v6TargetLoc, front: 'inherit', frontUid: null},
            ],
            rules: [{
                id: 'r1', enabled: 1, target_node_id: '4', target_node_identity: 'u4',
                ipv6_mode: 'node', ipv6_node_id: String(v6TargetLoc), ipv6_node_identity: v6TargetUid.split(':')[1],
                domains: ['l3test.example.invalid'],
            }],
            kv: {
                ss_basic_mode: '7',
                ss_basic_proxy_ipv6: '1',
                ss_basic_proxy_ipv6_priority: 'fallback',
                ss_basic_node_ipv4_only: '0',
                ss_basic_block_webrtc: '0',
            },
            acl: {rows: [], mainMode: 7, dnsHijack: true},
            capabilities: {udp: true, ext: true, mangle: true},
        };
    }

    const cd = Routes.makeCompileData({snapshotId: 'L3T1'});
    // Case A: D4 block (v4-only WG node 3 on explicit IPv6 rule) -> issue L3_NO_V6_LOCAL_ADDR + dns6 excluded + trace reject
    const snapD4 = makeSnap(3, 'A:u3', null);
    const jsD4Det = Routes.computeRoutesCompileDetailed(cd, snapD4);
    const jsD4 = jsD4Det.env;
    const shD4 = runRoutesShell('routes.compile', Routes.makeCompileRequest(cd), snapD4);
    assert.deepEqual(shD4, jsD4, 'ss_fss4_routes.sh vs fss4-routes.js mismatch on D4 L3_NO_V6_LOCAL_ADDR');
    assert.ok(jsD4.data.issues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.path === 'rules.r1'), 'D4 must emit L3_NO_V6_LOCAL_ADDR');
    assert.equal(jsD4.data.dns6.includes('r1'), false, 'Blocked IPv6 rule must be excluded from dns6');
    const trD4 = Routes.computeRoutesTraceEnvelope(
        Routes.makeTraceData({tableId: jsD4.data.tableId, device: Routes.makeDevice({family: '6', domain: 'l3test.example.invalid'})}),
        {table: jsD4Det.table}
    );
    assert.equal(trD4.data.action, 'blocked');
    assert.equal(trD4.data.reason, 'L3_NO_V6_LOCAL_ADDR');

    // Case B: Dual-stack WG node 4 on IPv6 rule -> compiles cleanly & matches shell
    const snapOk = makeSnap(4, 'A:u4', null);
    const jsOkDet = Routes.computeRoutesCompileDetailed(cd, snapOk);
    const jsOk = jsOkDet.env;
    const shOk = runRoutesShell('routes.compile', Routes.makeCompileRequest(cd), snapOk);
    assert.deepEqual(shOk, jsOk, 'ss_fss4_routes.sh vs fss4-routes.js mismatch on dual-stack WG');
    assert.ok(jsOk.data.tableId && jsOk.data.dns6.includes('r1'), 'dual-stack WG must install IPv6 rule cleanly');
    assert.ok(!jsOk.data.issues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR'));

    // Case C: D2 block (L3 node 3 used as rule front hop) -> L3_FRONT_DISALLOWED & matches shell
    const snapD2 = makeSnap(4, 'A:u4', 'A:u3');
    const jsD2Det = Routes.computeRoutesCompileDetailed(cd, snapD2);
    const jsD2 = jsD2Det.env;
    const shD2 = runRoutesShell('routes.compile', Routes.makeCompileRequest(cd), snapD2);
    assert.deepEqual(shD2, jsD2, 'ss_fss4_routes.sh vs fss4-routes.js mismatch on D2 L3_FRONT_DISALLOWED');
    assert.ok(jsD2.data.issues.some(i => i.code === 'L3_FRONT_DISALLOWED'), 'D2 must emit L3_FRONT_DISALLOWED');
    assert.equal(jsD2.data.dns4.includes('r1'), false, 'D2 blocked IPv4 rule must be excluded from dns4');
    const trD2 = Routes.computeRoutesTraceEnvelope(
        Routes.makeTraceData({tableId: jsD2.data.tableId, device: Routes.makeDevice({family: '4', domain: 'l3test.example.invalid'})}),
        {table: jsD2Det.table}
    );
    assert.equal(trD2.data.action, 'blocked');
    assert.equal(trD2.data.reason, 'L3_FRONT_DISALLOWED');

    // Case D: D4 inherit block (IPv4 rule -> v4-only WG node 3, ipv6_mode: 'inherit') -> IPv4 allowed, IPv6 blocked
    const snapInh = makeSnap(3, 'A:u3', null);
    snapInh.refs = snapInh.refs.map(r => {
        if (r.owner === 'r1' && r.family === '4') return Object.assign({}, r, {uid: 'A:u3', locator: 3});
        if (r.owner === 'r1' && r.family === '6') return Object.assign({}, r, {binding: 'inherit', uid: null, locator: null});
        return r;
    });
    snapInh.rules[0] = Object.assign({}, snapInh.rules[0], {target_node_id: '3', target_node_identity: 'u3', ipv6_mode: 'inherit', ipv6_node_id: ''});
    const jsInh = Routes.computeRoutesCompileEnvelope(cd, snapInh);
    const shInh = runRoutesShell('routes.compile', Routes.makeCompileRequest(cd), snapInh);
    assert.deepEqual(shInh, jsInh, 'ss_fss4_routes.sh vs fss4-routes.js mismatch on D4 inherit L3_NO_V6_LOCAL_ADDR');
    assert.equal(jsInh.data.dns4.includes('r1'), true, 'IPv4 path on v4-only WG must still work');
    assert.equal(jsInh.data.dns6.includes('r1'), false, 'Inherited IPv6 path on v4-only WG must be blocked');
    assert.ok(jsInh.data.issues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.path === 'rules.r1'));
}

function testNodeEditorL3Workflow() {
    assert.equal(NodeEditor.CHECKLIST_98.length, 98, 'Historical CHECKLIST_98 count must remain 98');
    assert.equal(NodeEditor.l3ValidateP256Key(P256.privB64, false), true);
    assert.equal(NodeEditor.l3ValidateP256Key(P256.pubB64, true), true);
    assert.equal(NodeEditor.l3ValidateP256Key('not-a-key', false), false);

    // Quick import: .conf INI, wg:// URI, masque:// URI, WARP JSON
    const wgConf = [
        '[Interface]',
        'PrivateKey = ' + WG_PRIV,
        'Address = 10.7.0.2/32, fd00:7::2/128',
        'MTU = 1420',
        'Reserved = 1,2,3',
        '[Peer]',
        'PublicKey = ' + WG_PUB,
        'PresharedKey = ' + WG_PSK,
        'Endpoint = wg-edge.example.invalid:51820',
        'PersistentKeepalive = 25',
    ].join('\n');
    const pConf = NodeEditor.parseL3QuickImport(wgConf);
    assert.equal(pConf.ok, true);
    assert.equal(pConf.proto, 'wireguard');
    assert.equal(pConf.fields.server, 'wg-edge.example.invalid');
    assert.equal(pConf.fields.port, '51820');
    assert.equal(pConf.fields.wg_mtu, '1420');
    assert.equal(pConf.fields.wg_reserved, '1,2,3');
    assert.equal(pConf.secrets.wg_secret_key, WG_PRIV);
    assert.equal(pConf.secrets.wg_preshared_key, WG_PSK);

    const mqUri = 'masque://mq-user:' + encodeURIComponent(MQ_PASS) + '@mq-edge.example.invalid:443?mode=standard&alpn=h2&ip_stack=dual&path=' + encodeURIComponent('/.well-known/masque/ip/{target_host}/{target_port}/') + '#MQ-H2';
    const pMq = NodeEditor.parseL3QuickImport(mqUri);
    assert.equal(pMq.ok, true);
    assert.equal(pMq.proto, 'masque');
    assert.equal(pMq.fields.masque_alpn, 'h2');
    assert.equal(pMq.secrets.masque_pass, MQ_PASS);

    const warpJson = JSON.stringify({
        endpoint: '198.51.100.24:2408',
        private_key: P256.privB64,
        endpoint_public_key: P256.pubB64,
        ipv4: '172.16.0.2/32',
        ipv6: '2001:db8::2/128',
    });
    const pWarp = NodeEditor.parseL3QuickImport(warpJson);
    assert.equal(pWarp.ok, true);
    assert.equal(pWarp.proto, 'masque');
    assert.equal(pWarp.fields.masque_mode, 'warp');
    assert.equal(pWarp.secrets.masque_warp_privkey, P256.privB64);

    // Store end-to-end: D2 exclusion, D3 warning, WG_CHAIN_MTU + 1-click fix, zero secret leaks, DOM mount
    const kv = {
        fss_data_schema: '2',
        fss_node_order: '1,2,3,4',
        fss_node_current: '1',
        ss_basic_mode: '7',
        fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'u1', type: '0', name: 'SS-Front', server: 'ss.example.invalid', port: '8388', ss_obfs: '0'})),
        fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'u2', type: '10', name: 'WG-Peer', server: 'wg2.example.invalid', port: '51820', l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32', wg_public_key: WG_PUB})),
        fss_node_3: b64(JSON.stringify({_id: '3', _identity: 'u3', type: '4', name: 'Custom-WG-JSON', xray_use_json: '1', xray_json: JSON.stringify({outbounds: [{protocol: 'wireguard'}]})})),
        fss_node_4: b64(JSON.stringify({_id: '4', _identity: 'u4', type: '4', name: 'VLESS-Front', server: 'vl.example.invalid', port: '443'})),
    };
    const store = NodeEditor.createNodeEditorStore({edition: 'full', kv});
    store.openAdd(10);
    const impRes = store.applyL3QuickImport(wgConf);
    assert.equal(impRes.ok, true);
    store.setField('name', 'WG-Edge');

    // Verify secrets NEVER appear in sanitized view model
    const vmText = JSON.stringify(store.getViewModel());
    assert.ok(!vmText.includes(WG_PRIV), 'wg_secret_key leaked into NodeEditor viewModel');
    assert.ok(!vmText.includes(WG_PSK), 'wg_preshared_key leaked into NodeEditor viewModel');

    // D2: type=10 (#2) and custom WG JSON (#3) must NOT be in frontOptions
    const eligLocs = store.getViewModel().frontOptions.map(o => o.locator);
    assert.ok(eligLocs.includes(1), 'SS front must be eligible');
    assert.ok(eligLocs.includes(4), 'VLESS front must be eligible');
    assert.ok(!eligLocs.includes(2), 'type=10 must be excluded from eligible fronts');
    assert.ok(!eligLocs.includes(3), 'custom WG JSON must be excluded from eligible fronts');

    // D3 + WG_CHAIN_MTU: set SS (#1) as front hop on WG (MTU=1420)
    store.setField('dialer_proxy', '1');
    const val1 = store.validate();
    assert.equal(val1.ok, true, 'SS front + MTU 1420 should warn and allow');
    const warnCodes1 = val1.warnings.map(w => w.code);
    assert.ok(warnCodes1.includes('FRONT_SS_NATIVE_UDP'), 'D3 warning expected for SS->WG');
    assert.ok(warnCodes1.includes('WG_CHAIN_MTU'), 'WG_CHAIN_MTU warning expected for MTU=1420');

    // 1-click MTU=1280 fix clears WG_CHAIN_MTU
    const fixRes = store.fixL3ChainMtu();
    assert.equal(fixRes.ok, true);
    assert.equal(fixRes.wg_mtu, '1280');
    const val2 = store.validate();
    assert.ok(!val2.warnings.some(w => w.code === 'WG_CHAIN_MTU'), 'WG_CHAIN_MTU must clear after fixL3ChainMtu');

    // D2: forcing type=10 (#2) as front hop must block with L3_FRONT_DISALLOWED
    store.setField('dialer_proxy', '2');
    const valD2 = store.validate();
    assert.equal(valD2.ok, false);
    assert.ok(valD2.errors.some(e => e.code === 'L3_FRONT_DISALLOWED'));

    // MASQUE/H2 over SS (#1) must NOT trigger D3 FRONT_SS_NATIVE_UDP
    store.applyL3QuickImport(mqUri);
    store.setField('dialer_proxy', '1');
    const valH2 = store.validate();
    assert.equal(valH2.ok, true);
    assert.ok(!valH2.warnings.some(w => w.code === 'FRONT_SS_NATIVE_UDP'), 'MASQUE/H2 must not emit D3 warning');

    // Headless DOM render check (zero innerHTML, L3 quick-import & MTU fix present)
    store.applyL3QuickImport(wgConf);
    store.setField('dialer_proxy', '1');
    store.validate();
    const doc = new DomHarness.MiniDocument();
    const root = doc.createElement('div');
    const mounted = NodeEditor.mountNodeEditor(root, {store});
    const html = DomHarness.serializeNode(root);
    assert.ok(html.includes('data-fss4-editor-action="l3-quick-import"'), 'L3 quick import button rendered');
    assert.ok(html.includes('data-fss4-editor-action="fix-l3-mtu"'), 'L3 1-click MTU=1280 button rendered');
    assert.ok(!html.includes(WG_PRIV) && !html.includes(WG_PSK), 'Secrets must not appear in rendered DOM');
    if (mounted && typeof mounted.unmount === 'function') mounted.unmount();
}

function testImportsAndRedaction() {
    assert.ok(Imports.ALLOWED_FILE_EXTS.includes('conf'));
    assert.ok(Imports.URI_SCHEMES.includes('wg'));
    assert.ok(Imports.URI_SCHEMES.includes('wireguard'));
    assert.ok(Imports.URI_SCHEMES.includes('masque'));
    assert.ok(Imports.PROTOCOLS['10']);

    // URI parsing: wg:// and masque://
    const wgUri = 'wg://' + encodeURIComponent(WG_PRIV) + '@wg-imp.example.invalid:51820?publickey=' + encodeURIComponent(WG_PUB) + '&presharedkey=' + encodeURIComponent(WG_PSK) + '&address=' + encodeURIComponent('10.8.0.2/32,fd00:8::2/128') + '&mtu=1280&reserved=7,8,9#WG-Imp';
    const rWg = Imports.parseSingleUriLine(wgUri);
    assert.equal(rWg.ok, true);
    assert.equal(rWg.node.type, 10);
    assert.equal(rWg.node.l3_proto, 'wireguard');
    assert.equal(rWg.node.wg_mtu, '1280');
    assert.equal(rWg.node.wg_secret_key, WG_PRIV);
    assert.equal(rWg.node.wg_preshared_key, WG_PSK);

    const mqUri = 'masque://mq-user:' + encodeURIComponent(MQ_PASS) + '@mq-imp.example.invalid:443?mode=standard&alpn=h3&ip_stack=v4only#MQ-Imp';
    const rMq = Imports.parseSingleUriLine(mqUri);
    assert.equal(rMq.ok, true);
    assert.equal(rMq.node.type, 10);
    assert.equal(rMq.node.l3_proto, 'masque');
    assert.equal(rMq.node.masque_ip_stack, 'v4only');
    assert.equal(rMq.node.masque_pass, MQ_PASS);

    // .conf local file import
    const confText = '[Interface]\nPrivateKey = ' + WG_PRIV + '\nAddress = 10.9.0.2/32\nMTU = 1380\n[Peer]\nPublicKey = ' + WG_PUB + '\nEndpoint = conf.example.invalid:51820\n';
    const fileRes = Imports.parseLocalFile({name: 'home-wg.conf', content: confText});
    assert.equal(fileRes.ok, true);
    assert.equal(fileRes.detectedType, 'wireguard_conf');
    assert.equal(fileRes.rows.length, 1);
    assert.equal(fileRes.rows[0].protocolType, 10);
    assert.equal(fileRes.rows[0].server, 'conf.example.invalid');
    assert.equal(fileRes.rows[0].capability.shunt, true);
    assert.equal(fileRes.rows[0].capability.front, false);
    assert.ok(!JSON.stringify(fileRes).includes(WG_PRIV), 'parseLocalFile preview must never leak WG private key');

    // Clash YAML wireguard & masque
    const clashYaml = [
        'proxies:',
        '  - name: Clash-WG',
        '    type: wireguard',
        '    server: clash-wg.example.invalid',
        '    port: 51820',
        '    ip: 10.10.0.2/32',
        '    ipv6: fd00:10::2/128',
        '    private-key: ' + WG_PRIV,
        '    public-key: ' + WG_PUB,
        '    preshared-key: ' + WG_PSK,
        '    mtu: 1280',
        '    reserved: [10, 20, 30]',
        '  - name: Clash-MQ',
        '    type: masque',
        '    server: clash-mq.example.invalid',
        '    port: 443',
        '    alpn: h2',
        '    username: mq-user',
        '    password: ' + MQ_PASS,
    ].join('\n');
    const parsedClash = Imports.parseClashYamlProxies(clashYaml);
    assert.equal(parsedClash.proxies.length, 2);
    const mWg = Imports.mapClashProxyToNode(parsedClash.proxies[0].proxy);
    assert.equal(mWg.ok, true);
    assert.equal(mWg.node.type, 10);
    assert.equal(mWg.node.l3_proto, 'wireguard');
    assert.equal(mWg.node.wg_reserved, '10,20,30');
    const mMq = Imports.mapClashProxyToNode(parsedClash.proxies[1].proxy);
    assert.equal(mMq.ok, true);
    assert.equal(mMq.node.type, 10);
    assert.equal(mMq.node.l3_proto, 'masque');
    assert.equal(mMq.node.masque_alpn, 'h2');

    // Round-trip share URI & Clash YAML export
    const rtWgUri = Imports.buildShareUriForNode(rWg.node);
    assert.ok(rtWgUri.startsWith('wg://'));
    assert.equal(Imports.parseSingleUriLine(rtWgUri).node.wg_mtu, '1280');
    const rtMqUri = Imports.buildShareUriForNode(rMq.node);
    assert.ok(rtMqUri.startsWith('masque://'));
    const rtYaml = Imports.buildClashYamlForNodes([rWg.node, rMq.node]);
    assert.ok(rtYaml.includes('type: wireguard') && rtYaml.includes('type: masque'));

    // Secret redaction across all 6 L3 secret fields
    const dirtyKv = {
        fss_node_1: b64(JSON.stringify({
            type: '10', wg_secret_key: WG_PRIV, wg_preshared_key: WG_PSK, wg_fm_pass: FM_PASS,
            masque_warp_privkey: P256.privB64, masque_pass: MQ_PASS, l3_finalmask_json: '{"type":"salamander","secret":"' + MQ_TOKEN + '"}',
        })),
    };
    const secrets = Imports.collectSecretsFromKv(dirtyKv);
    const redacted = Imports.redactText(
        `wg://${WG_PRIV}@h:51820?presharedkey=${WG_PSK} PrivateKey = ${WG_PRIV} ${FM_PASS} ${MQ_PASS} ${P256.privB64}`,
        secrets
    );
    for (const sec of [WG_PRIV, WG_PSK, FM_PASS, MQ_PASS, P256.privB64]) {
        assert.ok(!redacted.includes(sec), `L3 secret leaked after redactText: ${sec.slice(0, 8)}`);
    }
}

function testNodeLibraryBadgesAndShare() {
    assert.ok(Nodes.FULL_TYPES.includes(10) && Nodes.LITE_TYPES.includes(10));
    const cases = [
        [{type: 10, l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32'}, 'WG·L3', '[v4]'],
        [{type: 10, l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32,fd00::2/128', wg_fm_mode: 'mkcp-aes128gcm'}, 'WG·FM', '[v4+v6]'],
        [{type: 10, l3_proto: 'masque', masque_mode: 'standard', masque_alpn: 'h3', masque_ip_stack: 'dual'}, 'MQ·H3', '[v4+v6]'],
        [{type: 10, l3_proto: 'masque', masque_mode: 'standard', masque_alpn: 'h2', masque_ip_stack: 'v4only'}, 'MQ·H2', '[v4]'],
        [{type: 10, l3_proto: 'masque', masque_mode: 'warp', masque_alpn: 'h3', masque_local_addr: '172.16.0.2/32,2001:db8::2/128'}, 'MQ·H3·W', '[v4+v6]'],
        [{type: 10, l3_proto: 'masque', masque_mode: 'warp', masque_alpn: 'h2', masque_local_addr: '172.16.0.2/32'}, 'MQ·H2·W', '[v4]'],
        [{type: 4, xray_use_json: '1', customL3Proto: 'wireguard'}, 'WG·JSON', '[v4+v6]'],
        [{type: 4, xray_use_json: '1', customL3Proto: 'masque'}, 'MQ·JSON', '[v4+v6]'],
    ];
    for (const [nodeObj, expBadge, expStack] of cases) {
        const b = Nodes.computeL3NodeBadge(nodeObj.type, nodeObj);
        assert.ok(b, `Expected badge for ${expBadge}`);
        assert.equal(b.carrierBadge, expBadge);
        assert.equal(b.stackBadge, expStack);
    }

    // End-to-end library parse + isolated share URI + masked preview + D2 front validation
    const libKv = {
        fss_data_schema: '2',
        fss_node_order: '1,10',
        fss_node_current: '1',
        fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'u1', type: '4', name: 'VL-1', server: 'vl.example.invalid', port: '443', _dialer_proxy: '10'})),
        fss_node_10: b64(JSON.stringify({
            _id: '10', _identity: 'u10', type: '10', name: 'MyWG',
            server: 'wg-lib.example.invalid', port: '51820', l3_proto: 'wireguard',
            wg_local_addr: '10.0.0.2/32', wg_secret_key: WG_PRIV, wg_public_key: WG_PUB,
            wg_preshared_key: WG_PSK, wg_mtu: '1280',
        })),
    };
    const parsedLib = Nodes.parseLibraryNodes(libKv, 'full', '0');
    const byLoc = {};
    for (const n of parsedLib.nodes) byLoc[String(n.locator)] = n;
    const wgNode = byLoc['10'];
    assert.ok(wgNode && wgNode.l3Badge && wgNode.l3Badge.carrierBadge === 'WG·L3');

    const uriRes = Nodes.buildStandardShareUri(wgNode);
    assert.equal(uriRes.ok, true);
    assert.ok(uriRes.uri && uriRes.uri.startsWith('wg://'));
    const preview = Nodes.buildMaskedCopyPreview(wgNode);
    assert.ok(preview.includes('wg://') && !preview.includes(WG_PRIV) && !preview.includes(WG_PSK));

    // D2 front rejection in NodeLibrary
    const frontCheck = Nodes.validateNodeFrontChain(byLoc['1'], byLoc, 'full');
    assert.equal(frontCheck.ok, false);
    assert.equal(frontCheck.reason, 'INCOMPATIBLE');
    assert.equal(frontCheck.code, 'L3_FRONT_DISALLOWED');
}

function testShuntRulesAndDualstack() {
    const kv = {
        fss_data_schema: '2',
        fss_node_order: '1,2,3,4,5',
        fss_node_current: '2',
        ss_basic_mode: '7',
        ss_basic_proxy_ipv6: '1',
        ss_basic_proxy_ipv6_priority: 'fallback',
        ss_basic_shunt_default_node: '1',
        fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'u1', type: '0', name: 'SS-Front', server: 'ss.example.invalid', port: '8388', ss_obfs: '0'})),
        fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'u2', type: '10', name: 'WG-V4Only', server: 'wg4.example.invalid', port: '51820', l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32', wg_mtu: '1420', wg_secret_key: WG_PRIV, _dialer_proxy: '1'})),
        fss_node_3: b64(JSON.stringify({_id: '3', _identity: 'u3', type: '10', name: 'WG-Dual', server: 'wg6.example.invalid', port: '51820', l3_proto: 'wireguard', wg_local_addr: '10.0.0.3/32,fd00::3/128', wg_mtu: '1280'})),
        fss_node_4: b64(JSON.stringify({_id: '4', _identity: 'u4', type: '10', name: 'MQ-H2', server: 'mq2.example.invalid', port: '443', l3_proto: 'masque', masque_mode: 'standard', masque_alpn: 'h2', masque_ip_stack: 'dual', _dialer_proxy: '1'})),
        fss_node_5: b64(JSON.stringify({_id: '5', _identity: 'u5', type: '4', name: 'Custom-WG', xray_use_json: '1', xray_json: JSON.stringify({outbounds: [{protocol: 'wireguard'}]})})),
    };
    const nodes = [
        {locator: 1, uid: 'A:u1', identity: 'u1', type: 0, name: 'SS-Front', server: 'ss.example.invalid', port: '8388', ssObfs: '0', state: 'ready', a: ['203.0.113.1'], aaaa: ['2001:db8::1']},
        {locator: 2, uid: 'A:u2', identity: 'u2', type: 10, name: 'WG-V4Only', server: 'wg4.example.invalid', port: '51820', l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32', wg_mtu: '1420', dialerRaw: '1', dialerIdent: 'u1', state: 'ready', a: ['203.0.113.2'], aaaa: ['2001:db8::2']},
        {locator: 3, uid: 'A:u3', identity: 'u3', type: 10, name: 'WG-Dual', server: 'wg6.example.invalid', port: '51820', l3_proto: 'wireguard', wg_local_addr: '10.0.0.3/32,fd00::3/128', wg_mtu: '1280', state: 'ready', a: ['203.0.113.3'], aaaa: ['2001:db8::3']},
        {locator: 4, uid: 'A:u4', identity: 'u4', type: 10, name: 'MQ-H2', server: 'mq2.example.invalid', port: '443', l3_proto: 'masque', masque_mode: 'standard', masque_alpn: 'h2', masque_ip_stack: 'dual', dialerRaw: '1', dialerIdent: 'u1', state: 'ready', a: ['203.0.113.4'], aaaa: ['2001:db8::4']},
        {locator: 5, uid: 'A:u5', identity: 'u5', type: 4, name: 'Custom-WG', server: 'cwg.example.invalid', port: '51820', customL3Proto: 'wireguard', state: 'ready', a: ['203.0.113.5'], aaaa: ['2001:db8::5']},
    ];

    // ShuntRules snapshot projection must carry canonical non-secret L3 extras & zero secrets
    const srBuilt = ShuntRules.buildRoutesSnapshot({
        kv,
        nodes,
        rules: [{id: 'ai', enabled: 1, target_node_id: '3', ipv6_mode: 'inherit', domains: ['ai.example.invalid']}],
        edition: 'full',
    });
    const srSnap = srBuilt.snapshot;
    assert.equal(srSnap.extras['2'].l3Proto, 'wireguard');
    assert.equal(srSnap.extras['2'].l3V6Ready, false);
    assert.equal(srSnap.extras['4'].masqueAlpn, 'h2');
    assert.equal(srSnap.extras['5'].customL3Proto, 'wireguard');
    assert.ok(!JSON.stringify(srSnap).includes(WG_PRIV), 'WG_PRIV must never leak into shunt routes snapshot');

    // Dualstack: D2 front rejection, D3 warning, D4 blocking across node / inherit / global6.node / global6.follow + 1-click fix
    const dsRules = [{
        id: 'claude',
        enabled: true,
        action: 'proxy',
        target_node_id: '2',
        target_node_identity: 'u2',
        ipv6_mode: 'node',
        ipv6_node_id: '2',
        ipv6_node_identity: 'u2',
        domains: ['claude.example.invalid'],
    }];
    const dsOpts = {
        edition: 'full',
        kv,
        nodes,
        rules: dsRules,
        entry6: true,
        policy6: 'fallback',
        systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
        fallback: {binding: 'fixed', locator: 1, targetUid: 'A:u1', identity: 'u1'},
    };
    const dsMgr = Dualstack.createDualstackManager(dsOpts);

    // D2: type=10 and custom WG JSON rejected as front hops
    assert.equal(Dualstack.nodeCapability(nodes[1], 'full', '0').front, false);
    assert.equal(Dualstack.nodeCapability(nodes[4], 'full', '0').front, false);
    const badChain = Dualstack.resolveFrontChain(nodes, {id: '3'}, {mode: 'fixed', id: '2'}, {family: 'ipv4', edition: 'full'});
    assert.equal(badChain.ok, false);
    assert.ok(badChain.errors.some(e => e.code === 'L3_FRONT_DISALLOWED'), 'L3 front must fail with L3_FRONT_DISALLOWED');

    // D3 + WG_CHAIN_MTU: SS -> WG emits non-blocking warnings; SS -> MASQUE/H2 emits none
    const wgChain = Dualstack.resolveFrontChain(nodes, {id: '2'}, {mode: 'inherit', id: ''}, {family: 'ipv4', edition: 'full'});
    assert.equal(wgChain.ok, true);
    assert.ok(wgChain.warnings.some(w => w.code === 'FRONT_SS_NATIVE_UDP'));
    assert.ok(wgChain.warnings.some(w => w.code === 'WG_CHAIN_MTU'));
    const h2Chain = Dualstack.resolveFrontChain(nodes, {id: '4'}, {mode: 'inherit', id: ''}, {family: 'ipv4', edition: 'full'});
    assert.equal(h2Chain.ok, true);
    assert.deepEqual(h2Chain.warnings, []);

    // D4: rule 'claude' (ipv6_mode=node -> #2 v4-only WG) blocked with L3_NO_V6_LOCAL_ADDR
    const pre1 = dsMgr.precheck();
    assert.ok(pre1.blockingIssues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.ruleId === 'claude'));

    // Also test global6.follow when system node (#2) is v4-only WG
    dsMgr.updateGlobalIpv6({enabled: true, outbound: 'follow'});
    const preFollow = dsMgr.precheck();
    assert.ok(preFollow.blockingIssues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.path.indexOf('global6') === 0),
        'global6.follow must trigger D4 when system node is v4-only L3');

    // Also test inherit rule with v4-only WG target
    dsMgr.openRuleEditor('claude');
    dsMgr.setEditorIpv6({ipv6_mode: 'inherit'});
    dsMgr.stageRuleToDraft();
    const preInherit = dsMgr.precheck();
    assert.ok(preInherit.blockingIssues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.ruleId === 'claude'),
        'ipv6_mode=inherit must trigger D4 when IPv4 target is v4-only L3');

    // 1-click remediation clears ALL D4 blocks (both rule and global6)
    const rem = dsMgr.fixL3Ipv6BlockToReject();
    assert.equal(rem.ok, true);
    assert.ok(!rem.precheck.blockingIssues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR'),
        '1-click D4 fix must clear all L3_NO_V6_LOCAL_ADDR blocks');

    // Headless DOM test: mountDualstack renders 1-click fix button when D4 blocks
    const dsMgr2 = Dualstack.createDualstackManager(dsOpts);
    dsMgr2.openRuleEditor('claude');
    const doc = new DomHarness.MiniDocument();
    const root = doc.createElement('div');
    const mounted = Dualstack.mountDualstack(root, {manager: dsMgr2, route: '#/shunt/ipv6'});
    const html = DomHarness.serializeNode(root);
    assert.ok(html.includes('data-fss4-ds-action="fix-l3-v6-reject"'), 'Dualstack DOM must render 1-click D4 fix button');
    if (mounted && typeof mounted.unmount === 'function') mounted.unmount();
}

function testNetworkAndDiagnostics() {
    const kv = {
        fss_data_schema: '2',
        fss_node_order: '1,2,3',
        fss_node_current: '2',
        ss_basic_mode: '7',
        fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'u1', type: '4', name: 'VLESS-1', server: 'v1.example.invalid', port: '443'})),
        fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'u2', type: '10', name: 'WG-L3', server: 'wg.example.invalid', port: '51820', l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32,fd00::2/128', wg_secret_key: WG_PRIV, wg_fm_mode: 'mkcp-aes128gcm', wg_fm_pass: FM_PASS})),
        fss_node_3: b64(JSON.stringify({_id: '3', _identity: 'u3', type: '10', name: 'MQ-H2', server: 'mq.example.invalid', port: '443', l3_proto: 'masque', masque_mode: 'standard', masque_alpn: 'h2', masque_pass: MQ_PASS})),
    };
    const nodes = Network.extractNodesFromKv(kv);
    assert.equal(nodes.length, 3);
    assert.equal(nodes[1].l3Meta.proto, 'wireguard');
    assert.equal(nodes[1].l3Meta.v6Ready, true);
    assert.equal(nodes[1].l3Meta.hasFinalMask, true);
    assert.equal(nodes[2].l3Meta.proto, 'masque');
    assert.equal(nodes[2].l3Meta.masqueAlpn, 'h2');
    assert.ok(!JSON.stringify(nodes).includes(WG_PRIV) && !JSON.stringify(nodes).includes(FM_PASS) && !JSON.stringify(nodes).includes(MQ_PASS));

    const snap = Network.buildRoutesSnapshot({kv, nodes, edition: 'full'});
    assert.equal(snap.extras['2'].l3Proto, 'wireguard');
    assert.equal(snap.extras['2'].l3HasFm, true);
    assert.equal(snap.extras['3'].l3Proto, 'masque');
    assert.equal(snap.extras['3'].masqueAlpn, 'h2');
    const sumL3 = Network.buildEgressProfileSummary(nodes[1], snap.extras, ['u2']);
    assert.equal(sumL3.eliminatesRttScissors, true);
    assert.ok(sumL3.summaryText.includes('消除 TCP/TLS RTT 剪刀差'));
    const sumL4 = Network.buildEgressProfileSummary(nodes[0], snap.extras, ['u1']);
    assert.equal(sumL4.eliminatesRttScissors, false);
    assert.ok(sumL4.summaryText.includes('L4 TCP/UDP'));

    const diagL3 = Diagnostics.egressProfile(nodes[2], snap.extras, ['u1', 'u3']);
    assert.equal(diagL3.carrier, 'masque_h2');
    assert.equal(diagL3.eliminatesRttScissors, true);
    assert.equal(diagL3.chained, true);
    assert.ok(diagL3.hardwareNote.includes('物理路由器'));
}

function testHygieneAndAspImmutability() {
    const strictDomFiles = [
        'fss4-refs.js', 'fss4-routes.js', 'fss4-node-editor.js',
        'fss4-imports.js', 'fss4-nodes.js', 'fss4-shunt-rules.js', 'fss4-dualstack.js',
        'fss4-network.js', 'fss4-diagnostics.js', 'fss4-acl-editor.js', 'fss4-cron-core.js',
        'fss4-roles.js', 'fss4-health.js', 'fss4-latency.js',
    ];
    function stripComments(code) {
        return code.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\\])\/\/[^\n]*/g, '$1');
    }
    for (const f of strictDomFiles) {
        const src = stripComments(fs.readFileSync(path.join(RES, f), 'utf8'));
        assert.ok(!/\.innerHTML\b/.test(src), `${f} must not use .innerHTML`);
        assert.ok(!/\b(?:localStorage|sessionStorage)\b/.test(src), `${f} must not use web storage`);
    }
    const navSrc = stripComments(fs.readFileSync(path.join(RES, 'fss4-nav.js'), 'utf8'));
    assert.ok(!/\b(?:localStorage|sessionStorage)\b/.test(navSrc), 'fss4-nav.js must not use web storage');

    // #93 static ASP immutability check: L3 tunnel controls must stay in fss4-node-editor.js, not Module_shadowsocks.asp
    const aspSrc = fs.readFileSync(path.join(ROOT, 'fancyss/webs/Module_shadowsocks.asp'), 'utf8');
    for (const forbiddenAspId of ['ss_basic_l3_proto', 'ss_node_table_l3_proto', 'ss_basic_wg_secret_key', 'ss_basic_masque_warp_privkey']) {
        assert.ok(!aspSrc.includes(forbiddenAspId), `Module_shadowsocks.asp must not add static L3 control ${forbiddenAspId}`);
    }

    // When running inside a git checkout with git installed, also check unstaged res/ diffs for hygiene regressions
    if (fs.existsSync(path.join(ROOT, '.git'))) {
        const diffRes = spawnSync('git', ['diff', '--', 'fancyss/res/'], {cwd: ROOT, encoding: 'utf8'});
        if (!diffRes.error && diffRes.status === 0) {
            const addedLines = diffRes.stdout.split(/\r?\n/).filter(l => l.startsWith('+') && !l.startsWith('+++'));
            for (const line of addedLines) {
                assert.ok(!/\.innerHTML\b/.test(line), `Added line uses .innerHTML: ${line}`);
                assert.ok(!/\b(?:localStorage|sessionStorage)\b/.test(line), `Added line uses web storage: ${line}`);
            }
        }
    }
}

function testCodeReviewRegressions() {
    const BackupUi = require(path.join(RES, 'fss4-backup-ui.js'));
    const Subscribe = require(path.join(RES, 'fss4-subscribe.js'));
    const Health = require(path.join(RES, 'fss4-health.js'));
    const Maintenance = require(path.join(RES, 'fss4-maintenance.js'));
    const Drafts = require(path.join(RES, 'fss4-drafts.js'));
    const Latency = require(path.join(RES, 'fss4-latency.js'));
    const DnsConfig = require(path.join(RES, 'fss4-dns-config.js'));
    const DnsExec = require(path.join(RES, 'fss4-dns-exec.js'));

    // #1: Backup/restore supports type=10 in both Full and Lite (native JSON + legacy .sh)
    const l3BackupKv = {
        ss_basic_mode: '2',
        ss_basic_dns_plan: '1',
        ss_basic_version_local: '3.6.13',
        fss_data_schema: '2',
        fss_node_order: '1',
        fss_node_current: '1',
        fss_node_current_identity: 'u1',
        fss_node_1: b64(JSON.stringify({
            _id: '1', _identity: 'u1', type: '10', name: 'WG-Backup',
            server: 'wg.example.invalid', port: '51820', l3_proto: 'wireguard',
            wg_secret_key: WG_PRIV, wg_public_key: WG_PUB, wg_local_addr: '10.0.0.2/32,fd00::2/128',
        })),
    };
    const l3BackupJson = BackupUi.serializeNativeJsonExport(l3BackupKv, {timestamp: '2026-12-27T00:00:00Z'});
    const pfFull = BackupUi.inspectBackupPreflight(l3BackupJson, {currentKv: l3BackupKv, pkgType: 'full', storeSchema: 2});
    const pfLite = BackupUi.inspectBackupPreflight(l3BackupJson, {currentKv: l3BackupKv, pkgType: 'lite', storeSchema: 2});
    assert.equal(pfFull.ok, true, 'BackupUi Full preflight must accept type=10');
    assert.equal(pfFull.allowed, true, 'BackupUi Full restore must allow type=10');
    assert.equal(pfLite.ok, true, 'BackupUi Lite preflight must accept type=10');
    assert.equal(pfLite.allowed, true, 'BackupUi Lite restore must allow type=10');
    assert.ok(!pfLite.issues.some(i => /UNSUPPORTED_PROTOCOL|INCOMPATIBLE/.test(String(i.code || ''))), 'Lite backup must not reject type=10');
    const l3LegSh = BackupUi.serializeLegacyShExport(l3BackupKv);
    assert.ok(l3LegSh.includes(`ssconf_basic_wg_secret_key_1='${b64(WG_PRIV)}'`), 'Legacy .sh export must base64-encode Schema 2 wg_secret_key once');
    const backupShSrc = fs.readFileSync(path.join(SCRIPTS, 'ss_fss4_backup.sh'), 'utf8');
    assert.ok(backupShSrc.includes('"10"'), 'ss_fss4_backup.sh must include type 10');

    // #2: l3UriDecodeOnce preserves literal '+' in WG Base64 keys and MASQUE passwords
    const wgKeyWithPlus = 'abc+def+ghi+jkl+mno+pqr+stu+vwx+yz012345678=';
    const mqPassWithPlus = 'pass+with+plus=1';
    const impWgPlus = NodeEditor.parseL3QuickImport(`wg://${wgKeyWithPlus}@wg.example.invalid:51820?publickey=${encodeURIComponent(WG_PUB)}&address=10.0.0.2/32#WG+Plus`);
    assert.equal(impWgPlus.ok, true);
    assert.equal(impWgPlus.secrets.wg_secret_key, wgKeyWithPlus, 'WG key literal + must be preserved');
    const impMqPlus = NodeEditor.parseL3QuickImport(`masque://alice:${mqPassWithPlus}@mq.example.invalid:443?alpn=h2&stack=v6only#MQ+Plus`);
    assert.equal(impMqPlus.ok, true);
    assert.equal(impMqPlus.secrets.masque_pass, mqPassWithPlus, 'MASQUE password literal + must be preserved');
    assert.equal(impMqPlus.fields.masque_ip_stack, 'v6only', 'masque_ip_stack=v6only must be preserved in quick import');

    // #3: Schema 2 raw WG key that happens to decode as UTF-8 MUST NOT be double-decoded on share export
    const ascii32 = '0123456789abcdef0123456789abcdef';
    const trickB64Key = Buffer.from(ascii32, 'utf8').toString('base64');
    const kvS2Trick = {
        fss_data_schema: '2',
        fss_node_order: '1',
        fss_node_1: b64(JSON.stringify({
            _id: '1', _identity: 's2trick', type: '10', name: 'WG-S2-Raw',
            server: 'wg.example.invalid', port: '51820', l3_proto: 'wireguard',
            wg_secret_key: trickB64Key, wg_public_key: WG_PUB, wg_local_addr: '10.0.0.2/32,fd00::2/128',
        })),
    };
    const parsedTrick = Nodes.parseLibraryNodes(kvS2Trick, {edition: 'full'});
    const trickUri = Nodes.buildStandardShareUri(parsedTrick.nodes[0]);
    assert.equal(trickUri.ok, true);
    assert.ok(trickUri.uri.includes(encodeURIComponent(trickB64Key)), 'Schema 2 raw WG secret key must not be double-decoded');
    assert.ok(!trickUri.uri.includes(ascii32), 'Schema 2 raw WG secret key must stay base64, not decoded UTF-8');

    // #4: Routes D4 across ALL 5 missing paths + exact JS <-> Shell parity
    const baseNodes = [
        {uid: 'A:u1', source: 'A', identity: 'u1', locator: 1, type: 4, state: 'ready', server: 'v4.example.invalid', a: ['203.0.113.1'], aaaa: ['2001:db8::1']},
        {uid: 'A:u2', source: 'A', identity: 'u2', locator: 2, type: 10, state: 'ready', server: 'wg4.example.invalid', a: ['203.0.113.2'], aaaa: ['2001:db8::2']},
    ];
    const baseExtras = {
        '1': {ssObfs: '0', dialerRaw: '', dialerIdent: ''},
        '2': {ssObfs: '0', dialerRaw: '', dialerIdent: '', l3Proto: 'wireguard', l3V6Ready: false},
    };
    const mkSnap = (extra) => Object.assign({
        snapshotId: 'S_D4_ALL',
        epoch: EPOCH,
        schema: 2,
        edition: 'full',
        anytlsUdp: '0',
        nodes: baseNodes,
        extras: baseExtras,
        refs: [{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null}],
        rules: [{id: 'r1', enabled: 1, target: '2', domains: ['d4.example.invalid']}],
        kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_priority: 'fallback'},
        acl: {rows: [], defaults: {mode: 7, port: 'all', udp: '1', quic: 'allow'}, mainMode: 7, dnsHijack: true},
    }, extra || {});

    // 4a. family='both' service ref on v4-only WG: v4 proxy OK, v6 blocked L3_NO_V6_LOCAL_ADDR
    const snapBoth = mkSnap({
        refs: [
            {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
            {owner: 'r1', role: 'service', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
        ],
    });
    const cd4a = Routes.makeCompileData({snapshotId: 'S_D4_ALL', epoch: EPOCH, entry6: true, policy6: 'fallback'});
    const js4aDet = Routes.computeRoutesCompileDetailed(cd4a, snapBoth);
    const js4a = js4aDet.env;
    const sh4a = runRoutesShell('routes.compile', Routes.makeCompileRequest(cd4a), snapBoth);
    assert.deepEqual(sh4a, js4a, 'Shell vs JS mismatch on family=both D4');
    assert.ok(js4a.data.dns4.includes('r1') && !js4a.data.dns6.includes('r1'), 'family=both must allow v4 and block v6');
    assert.ok(js4a.data.issues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.path === 'rules.r1'));

    // 4b. global6=follow + fallback following v4-only system WG -> fallback.6 issue + IPv6 fallback trace blocked
    const snapFb = mkSnap({
        rules: [{id: 'r1', enabled: 1, target: '1', domains: ['other.example.invalid']}],
        refs: [
            {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
            {owner: 'r1', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
            {owner: 'r1', role: 'service', family: '6', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
        ],
    });
    const js4bDet = Routes.computeRoutesCompileDetailed(cd4a, snapFb);
    const js4b = js4bDet.env;
    const sh4b = runRoutesShell('routes.compile', Routes.makeCompileRequest(cd4a), snapFb);
    assert.deepEqual(sh4b, js4b, 'Shell vs JS mismatch on fallback.6 D4');
    assert.ok(js4b.data.issues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.path === 'fallback.6'));
    const tr4b = Routes.computeRoutesTraceEnvelope(
        Routes.makeTraceData({tableId: js4b.data.tableId, epoch: EPOCH, device: Routes.makeDevice({family: '6', domain: 'unmatched.example.invalid'})}),
        {table: js4bDet.table}
    );
    assert.equal(tr4b.data.action, 'blocked');
    assert.equal(tr4b.data.reason, 'L3_NO_V6_LOCAL_ADDR');

    // 4c. global6=node targeting v4-only WG -> global6 + statusProbe6 blocked + issues emitted
    const snapG6 = mkSnap({
        global6: {mode: 'node', targetUid: 'A:u2'},
        rules: [{id: 'r1', enabled: 1, target: '1', domains: ['other.example.invalid']}],
        refs: [
            {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
            {owner: 'r1', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
            {owner: 'r1', role: 'service', family: '6', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
        ],
    });
    const js4cDet = Routes.computeRoutesCompileDetailed(cd4a, snapG6);
    const js4c = js4cDet.env;
    const sh4c = runRoutesShell('routes.compile', Routes.makeCompileRequest(cd4a), snapG6);
    assert.deepEqual(sh4c, js4c, 'Shell vs JS mismatch on global6+statusProbe6 D4');
    assert.ok(js4c.data.issues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.path === 'global6'));
    assert.ok(js4c.data.issues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.path === 'special.statusProbe6'));

    // 4d. webrtc6 following v4-only system WG -> rtc6 blocked + issue refs.rtc.webrtc.6
    const snapRtc = mkSnap({
        kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_priority: 'fallback', ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_ipv6: '1'},
        rules: [{id: 'r1', enabled: 1, target: '1', domains: ['other.example.invalid']}],
        refs: [
            {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
            {owner: 'r1', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
            {owner: 'r1', role: 'service', family: '6', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
        ],
    });
    const js4dDet = Routes.computeRoutesCompileDetailed(cd4a, snapRtc);
    const js4d = js4dDet.env;
    const sh4d = runRoutesShell('routes.compile', Routes.makeCompileRequest(cd4a), snapRtc);
    assert.deepEqual(sh4d, js4d, 'Shell vs JS mismatch on webrtc6 D4');
    assert.ok(js4d.data.issues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.path === 'refs.rtc.webrtc.6'));

    // 4e. Non-shunt mode (mode=2) IPv6 trace on v4-only WG system node -> blocked L3_NO_V6_LOCAL_ADDR, IPv4 stays proxy
    const snapMode2 = mkSnap({
        kv: {ss_basic_mode: '2', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_priority: 'fallback'},
        acl: {rows: [], defaults: {mode: 2, port: 'all', udp: '1', quic: 'allow'}, mainMode: 2, dnsHijack: true},
    });
    const js4eDet = Routes.computeRoutesCompileDetailed(cd4a, snapMode2);
    const js4e = js4eDet.env;
    const sh4e = runRoutesShell('routes.compile', Routes.makeCompileRequest(cd4a), snapMode2);
    assert.deepEqual(sh4e, js4e, 'Shell vs JS mismatch on non-shunt compile');
    const tr4e6 = Routes.computeRoutesTraceEnvelope(
        Routes.makeTraceData({tableId: js4e.data.tableId, epoch: EPOCH, device: Routes.makeDevice({family: '6', domain: 'any.example.invalid'})}),
        {table: js4eDet.table}
    );
    const tr4e4 = Routes.computeRoutesTraceEnvelope(
        Routes.makeTraceData({tableId: js4e.data.tableId, epoch: EPOCH, device: Routes.makeDevice({family: '4', domain: 'any.example.invalid'})}),
        {table: js4eDet.table}
    );
    assert.equal(tr4e6.data.action, 'blocked');
    assert.equal(tr4e6.data.reason, 'L3_NO_V6_LOCAL_ADDR');
    assert.equal(tr4e4.data.action, 'proxy');

    // #5 & #10: Dualstack extractL3Meta normalization, ipv6_mode=follow, policy6=override with global6=follow, fixed fallback D4, and #dual 1-click button
    const normMeta = Dualstack.nodeCapability({type: 10, l3Meta: {isL3: true, proto: 'wireguard', mtu: 1420, hasFinalMask: true, v6Ready: false}}, 'full', '0');
    assert.equal(normMeta.front, false);
    const dsNodes = [
        {locator: 1, uid: 'A:u1', identity: 'u1', type: 4, name: 'VLESS-1', server: 'v1.example.invalid', port: '443', state: 'ready', a: ['203.0.113.1'], aaaa: ['2001:db8::1']},
        {locator: 2, uid: 'A:u2', identity: 'u2', type: 10, name: 'WG-V4', server: 'wg4.example.invalid', port: '51820', l3Meta: {isL3: true, proto: 'wireguard', mtu: 1420, hasFinalMask: true, v6Ready: false}, state: 'ready', a: ['203.0.113.2'], aaaa: ['2001:db8::2']},
    ];
    const dsMgrFollow = Dualstack.createDualstackManager({
        edition: 'full',
        kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_priority: 'override', ss_basic_proxy_ipv6_outbound: 'follow'},
        nodes: dsNodes,
        rules: [
            {id: 'rFollow', enabled: true, action: 'proxy', target_node_id: '1', target_node_identity: 'u1', ipv6_mode: 'follow', domains: ['rf.example.invalid']},
            {id: 'rInh', enabled: true, action: 'proxy', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'inherit', domains: ['ri.example.invalid']},
        ],
        entry6: true,
        policy6: 'override',
        global6: {mode: 'follow'},
        systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
        fallback: {binding: 'fixed', locator: 2, targetUid: 'A:u2', identity: 'u2'},
    });
    const preDs = dsMgrFollow.precheck();
    assert.ok(preDs.blockingIssues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.ruleId === 'rFollow'), 'ipv6_mode=follow must block on v4-only L3 system node');
    assert.ok(preDs.blockingIssues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.ruleId === 'rInh'), 'policy6=override with global6=follow must STILL block inherit on v4-only L3');
    assert.ok(preDs.blockingIssues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR' && i.path === 'fallback.ipv6'), 'fixed v4-only L3 fallback must block when global6=follow');
    const dualDoc = new DomHarness.MiniDocument();
    const dualRoot = dualDoc.createElement('div');
    const dualMount = Dualstack.mountDualstack(dualRoot, {manager: dsMgrFollow, route: 'dual'});
    const dualHtml = DomHarness.serializeNode(dualRoot);
    assert.ok(dualHtml.includes('data-fss4-ds-action="fix-l3-d4-reject"'), '#dual view must render 1-click D4 remediation button');
    if (dualMount && typeof dualMount.unmount === 'function') dualMount.unmount();
    const fixAll = dsMgrFollow.fixL3Ipv6BlockToReject();
    assert.equal(fixAll.ok, true);
    assert.ok(!fixAll.precheck.blockingIssues.some(i => i.code === 'L3_NO_V6_LOCAL_ADDR'), '1-click D4 fix must clear rule + fallback.ipv6 + global6 blocks');

    // #6: Secret redaction across all remaining JS modules
    const l3LeakSample = `wg://${WG_PRIV}@wg.example.invalid:51820?psk=${WG_PSK}&fmpass=${FM_PASS} masque://u:${MQ_PASS}@mq.example.invalid:443?privkey=${P256.privB64}`;
    const secretsList = [WG_PRIV, WG_PSK, FM_PASS, MQ_PASS, P256.privB64];
    const redactors = [
        ['BackupUi', (s) => BackupUi.redactText(s, secretsList)],
        ['Subscribe', (s) => Subscribe.redactText(s, secretsList)],
        ['Maintenance', (s) => Maintenance.redactText(s, secretsList)],
        ['Drafts', (s) => Drafts.redactText(s, secretsList)],
        ['AclEditor', (s) => AclEditor.redactText(s, secretsList)],
        ['CronCore', (s) => CronCore.redactText(s, secretsList)],
        ['Latency', (s) => Latency.redactText(s, secretsList)],
        ['DnsConfig', (s) => DnsConfig.redactText(s, secretsList)],
        ['DnsExec', (s) => DnsExec.redactText(s, secretsList)],
    ];
    for (const [modName, fn] of redactors) {
        const out = String(fn(l3LeakSample));
        assert.ok(!out.includes(WG_PRIV) && !out.includes(WG_PSK) && !out.includes(FM_PASS) && !out.includes(MQ_PASS) && !out.includes(P256.privB64),
            `${modName} leaked L3 secret: ${out}`);
    }

    // #7: fss4-reference.js B64_FIELDS & TRACKED_FIELDS parity with ss_fss4_ref_lifecycle.sh
    const refJsSrc = fs.readFileSync(path.join(RES, 'fss4-reference.js'), 'utf8');
    for (const k of ['wg_secret_key', 'wg_preshared_key', 'wg_fm_pass', 'masque_pass', 'masque_warp_privkey', 'l3_finalmask_json', 'l3_proto', 'masque_ip_stack']) {
        assert.ok(refJsSrc.includes(`'${k}'`), `fss4-reference.js must include ${k}`);
    }

    // #8, #14, #15, #16: WARP endpoint_pub_key, no j.address fallback, PEM normalization, bare IPv6, multi-line .conf, Clash YAML full export, strict validation, FRONT_MUX_HOL on MASQUE/H2
    const pemPriv = '-----BEGIN PRIVATE KEY-----\n' + P256.privB64.match(/.{1,64}/g).join('\n') + '\n-----END PRIVATE KEY-----';
    const pemPub = '-----BEGIN PUBLIC KEY-----\n' + P256.pubB64.match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----';
    const warpImp = NodeEditor.parseL3QuickImport(JSON.stringify({
        private_key: pemPriv,
        endpoint_pub_key: pemPub,
        address: ['172.16.0.2/32', '2606:4700:110::2/128'],
    }));
    assert.equal(warpImp.ok, true);
    assert.equal(warpImp.fields.server, '162.159.198.1', 'WARP JSON must fall back to 162.159.198.1, never j.address array');
    assert.equal(warpImp.secrets.masque_warp_privkey, P256.privB64, 'WARP PEM private key must normalize to base64 DER');
    assert.equal(warpImp.fields.masque_warp_pubkey, P256.pubB64, 'WARP PEM public key must normalize to base64 DER');
    const warpV6Imp = NodeEditor.parseL3QuickImport(JSON.stringify({
        private_key: P256.privB64,
        endpoint_pub_key: P256.pubB64,
        endpoint_v6: '2606:4700:d0::1',
        address: ['172.16.0.2/32', '2606:4700:110::2/128'],
    }));
    assert.equal(warpV6Imp.ok, true);
    assert.equal(warpV6Imp.fields.server, '2606:4700:d0::1', 'Bare IPv6 endpoint_v6 must not be split on last colon');
    assert.equal(warpV6Imp.fields.port, '443');

    const multiConf = [
        '[Interface]',
        `PrivateKey = ${WG_PRIV}`,
        'Address = 10.66.0.2/32',
        'Address = fd42::2/128',
        'DNS = 1.1.1.1',
        'DNS = 2606:4700:4700::1111',
        '[Peer]',
        `PublicKey = ${WG_PUB}`,
        'Endpoint = wg.example.invalid:51820',
    ].join('\n');
    const confEd = NodeEditor.parseL3QuickImport(multiConf);
    assert.equal(confEd.ok, true);
    assert.equal(confEd.fields.wg_local_addr, '10.66.0.2/32,fd42::2/128');
    assert.equal(confEd.fields.l3_remote_dns, '1.1.1.1,2606:4700:4700::1111');
    const confImp = Imports.parseLocalFile({name: 'multi.conf', content: multiConf, edition: 'full'});
    const singleConf = multiConf.replace('Address = 10.66.0.2/32\nAddress = fd42::2/128', 'Address = 10.66.0.2/32,fd42::2/128')
        .replace('DNS = 1.1.1.1\nDNS = 2606:4700:4700::1111', 'DNS = 1.1.1.1,2606:4700:4700::1111');
    const confImpSingle = Imports.parseLocalFile({name: 'multi.conf', content: singleConf, edition: 'full'});
    assert.equal(confImp.ok, true);
    assert.equal(confImp.summary.added, 1);
    assert.equal(confImp.rows[0].connectionDigest, confImpSingle.rows[0].connectionDigest, 'Repeatable .conf Address/DNS must accumulate identically to comma-separated lines');

    const yamlExport = Imports.buildClashYamlForNodes([{
        type: 10, name: 'WG-Full', server: 'wg.example.invalid', port: '51820', l3_proto: 'wireguard',
        wg_secret_key: WG_PRIV, wg_public_key: WG_PUB, wg_local_addr: '10.0.0.2/32,fd00::2/128',
        wg_reserved: '1,2,3', wg_mtu: '1320', wg_keepalive: '15', wg_fm_mode: 'salamander', wg_fm_pass: FM_PASS,
        l3_domain_strategy: 'UseIPv4', l3_remote_dns: '1.1.1.1',
    }, {
        type: 10, name: 'MQ-V6', server: 'mq.example.invalid', port: '443', l3_proto: 'masque',
        masque_mode: 'standard', masque_alpn: 'h2', masque_sni: 'mq.example.invalid',
        masque_fingerprint: 'firefox', masque_pcs: 'sha256/abc', masque_vcn: 'cn1',
        masque_host: 'h.example.invalid', masque_path: '/masque', masque_user: 'u1', masque_pass: MQ_PASS,
        masque_ip_stack: 'v6only', l3_domain_strategy: 'ForceIPv6', l3_remote_dns: '2606:4700:4700::1111',
    }]);
    assert.ok(yamlExport.includes("reserved: '1,2,3'") && yamlExport.includes('persistent-keepalive: 15') && yamlExport.includes("fm-mode: 'salamander'"));
    assert.ok(yamlExport.includes("ip-stack: 'v6only'") && yamlExport.includes("client-fingerprint: 'firefox'") && yamlExport.includes("path: '/masque'"));

    assert.equal(NodeEditor.OPTIONS.l3_domain_strategy.length, 11, 'All 11 Xray domain strategies must be selectable');
    const badErrs = NodeEditor.validateL3DraftFields({
        server: 'wg.example.invalid', port: '51820', l3_proto: 'wireguard',
        wg_public_key: WG_PUB, wg_local_addr: '999.0.0.1/32', wg_reserved: '999,1,2',
        wg_mtu: '1280', wg_keepalive: '25', wg_fm_mode: 'custom', l3_remote_dns: '1.1.1.1/32',
    }, {wg_secret_key: WG_PRIV, l3_finalmask_json: ''});
    const badCodes = badErrs.map(e => e.code);
    assert.ok(badCodes.includes('INVALID_L3_DNS') && badCodes.includes('INVALID_L3_ADDR') && badCodes.includes('INVALID_RESERVED') && badCodes.includes('REQUIRED'));

    // FRONT_MUX_HOL fires on MASQUE/H2 over VMess Mux
    const kvMux = {
        fss_data_schema: '2', fss_node_order: '1,2',
        fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'm1', type: '3', name: 'VMess-Mux', server: 'v.example.invalid', port: '443', v2ray_mux_enable: '1'})),
        fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'm2', type: '10', name: 'MQ-H2', server: 'mq.example.invalid', port: '443', l3_proto: 'masque', masque_mode: 'standard', masque_alpn: 'h2', _dialer_proxy: '1'})),
    };
    const parsedMux = NodeEditor.parseStoredNodes(kvMux, {edition: 'full'});
    const muxChain = NodeEditor.validateFrontProxyChain(parsedMux, {
        locator: 2, uid: parsedMux.nodes[1].uid, name: 'MQ-H2', type: 10, l3_proto: 'masque', masque_alpn: 'h2', dialer_proxy: '1',
    }, NodeEditor.buildRefsViewFromKv(kvMux, parsedMux, {edition: 'full'}), {edition: 'full'});
    assert.equal(muxChain.ok, true);
    assert.ok(muxChain.warnings.some(w => w.code === 'FRONT_MUX_HOL'), 'MASQUE/H2 over VMess Mux must warn FRONT_MUX_HOL');

    // #9: Custom type=4 WireGuard JSON detected across Nodes, Network, Health (JS+Shell), and Refs
    const customWgDoc = {_id: '5', _identity: 'cwg5', type: '4', name: 'CWG', xray_use_json: '1', xray_json: JSON.stringify({outbounds: [{protocol: 'wireguard', settings: {address: ['10.0.0.5/32']}}]})};
    const kvCustom = {fss_data_schema: '2', fss_node_order: '5', fss_node_5: b64(JSON.stringify(customWgDoc))};
    const libCustom = Nodes.parseLibraryNodes(kvCustom, {edition: 'full'});
    assert.equal(libCustom.nodes[0].capabilities.front, false, 'Nodes must mark custom WG JSON front=false');
    assert.equal(libCustom.nodes[0].l3Badge.carrierBadge, 'WG·JSON');
    const netCustom = Network.extractNodesFromKv(kvCustom, {edition: 'full'});
    assert.equal(netCustom[0].l3Meta.customL3Proto, 'wireguard');
    assert.equal(netCustom[0].l3Meta.v6Ready, false);
    assert.equal(netCustom[0].capability.front, false);

    // Health custom L3 D2 front rejection & D4 v4-only failover candidate rejection (JS + Shell)
    const healthView = {
        edition: 'full',
        kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_outbound: 'follow'},
        nodes: [
            {locator: 1, uid: 'A:u1', identity: 'u1', type: 4, state: 'ready'},
            {locator: 2, uid: 'A:u2', identity: 'u2', type: 4, state: 'ready'},
            {locator: 3, uid: 'A:u3', identity: 'u3', type: 10, state: 'ready'},
        ],
        extras: {
            '1': {ssObfs: '0', dialerRaw: '2', dialerIdent: 'u2'},
            '2': {ssObfs: '0', dialerRaw: '', dialerIdent: '', customL3Proto: 'wireguard', l3V6Ready: true},
            '3': {ssObfs: '0', dialerRaw: '', dialerIdent: '', l3Proto: 'wireguard', l3V6Ready: false},
        },
    };
    const chkCustomFront = Health.candidateNodeCheck('A:u1', {locator: 1}, healthView, {shunt: true});
    assert.equal(chkCustomFront.ok, false, 'Candidate using custom WG JSON as front hop must be rejected');
    assert.equal(chkCustomFront.reason, 'INCOMPATIBLE');
    const chkV4OnlyL3 = Health.candidateNodeCheck('A:u3', {locator: 3}, healthView, {shunt: true});
    assert.equal(chkV4OnlyL3.ok, false, 'IPv4-only L3 candidate must be rejected when IPv6 outbound is follow');
    assert.equal(chkV4OnlyL3.reason, 'INCOMPATIBLE');
    const healthViewV6Rej = Object.assign({}, healthView, {kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_outbound: 'reject'}});
    const chkV4OnlyAllowed = Health.candidateNodeCheck('A:u3', {locator: 3}, healthViewV6Rej, {shunt: true});
    assert.equal(chkV4OnlyAllowed.ok, true, 'IPv4-only L3 candidate is allowed when IPv6 outbound is reject');

    // #13: Empty wg_local_addr / WARP masque_local_addr -> v6Ready=false
    assert.equal(Refs.l3MetaForNode({type: 10, l3_proto: 'wireguard', wg_local_addr: ''}, {}).v6Ready, false);
    assert.equal(Refs.l3MetaForNode({type: 10, l3_proto: 'masque', masque_mode: 'warp', masque_local_addr: ''}, {}).v6Ready, false);

    // #17, #20, and DnsConfig XRAY_NODE_TYPES
    assert.equal(Nav.protocolCapability(4, 'full', {customL3Proto: 'WireGuard'}).front, false);
    const subDiffs = Subscribe.diffNodeFields(
        {type: 10, server: 'wg.example.invalid', port: '51820', l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32'},
        {type: 10, server: 'wg.example.invalid', port: '51820', l3_proto: 'wireguard', wg_local_addr: '10.0.0.2/32,fd00::2/128'}
    );
    assert.ok(subDiffs.some(d => d.field === 'wg_local_addr'), 'Subscribe diffNodeFields must detect L3 field changes');
    const dnsStore = DnsConfig.createDnsConfigStore({
        kv: {ss_basic_mode: '2', ssconf_basic_node: '1', ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_outbound: 'node', ss_basic_proxy_ipv6_node: '1'},
        nodes: [{locator: 1, type: 10, name: 'WG-Dual'}],
    });
    assert.equal(dnsStore.getViewModel().china.aaaa.ipv6Context.rejectFwFallback, false, 'DnsConfig must treat type=10 as Xray core');

    // Post-M4 integration checks: CronCore type=10 hot-switch eligibility, Wblist/Backup L3 secret redaction, Diagnostics inspectBoth + egressProfile
    const Wblist = require(path.join(ROOT, 'fancyss/res/fss4-wblist'));
    const Backup = require(path.join(ROOT, 'fancyss/res/fss4-backup'));
    const cronCenter = CronCore.createCronCoreCenter({
        kv: {ss_basic_mode: '2', ss_basic_type: '10', ss_basic_xray_node_hot_switch: '1'},
    });
    const hotItem = cronCenter.getCoreViewModel().performance.items.find(item => item.field === 'ss_basic_xray_node_hot_switch');
    assert.ok(hotItem && hotItem.runtimeConditionNote.indexOf('不适用') === -1, 'CronCore must recognize type=10 for Xray node hot-switch');
    const wbRedacted = Wblist.redactText('wg://secretkey123@198.51.100.1:51820 wg_secret_key=topsecretval fmpass=fmsecret1 {"l3_finalmask_json":"fmjsonsecret"} masque://u:p@198.51.100.2:443');
    assert.ok(wbRedacted.indexOf('secretkey123') === -1 && wbRedacted.indexOf('topsecretval') === -1 && wbRedacted.indexOf('fmsecret1') === -1 && wbRedacted.indexOf('fmjsonsecret') === -1 && wbRedacted.indexOf('u:p@') === -1, 'Wblist.redactText must scrub L3 URIs, fmpass, and finalmask');
    const ShuntExec = require(path.join(ROOT, 'fancyss/res/fss4-shunt-exec'));
    const seRedacted = ShuntExec.redactText('masque://warp@198.51.100.2:443?privkey=pksecret123 fmpass=fmsecret2 {"l3_finalmask_json":"fmjson2"}');
    assert.ok(seRedacted.indexOf('pksecret123') === -1 && seRedacted.indexOf('fmsecret2') === -1 && seRedacted.indexOf('fmjson2') === -1, 'ShuntExec.redactText must scrub masque://, privkey, fmpass, and finalmask');
    assert.equal(Backup.validateStageDataOut({l3_finalmask_json: 'x'}), false, 'Backup must reject stage output carrying l3_finalmask_json');
    assert.equal(Backup.validateStageDataOut({wg_secret_key: 'x'}), false, 'Backup must reject stage output carrying wg_secret_key');
    assert.equal(typeof Diagnostics.inspectBoth, 'function', 'Diagnostics must preserve inspectBoth alongside egressProfile');
    assert.equal(typeof Diagnostics.egressProfile, 'function', 'Diagnostics must export egressProfile');
    assert.equal(typeof Routes.loadedOk, 'function', 'Routes must preserve loadedOk alongside egressProfile');
    assert.equal(typeof Routes.egressProfile, 'function', 'Routes must export egressProfile');

    // Spec review fixes: Nodes computeNextFailoverCandidate & switchPlan D4 enforcement on IPv4-only L3 under IPv6 follow
    const kvFoL3 = {
        fss_data_schema: '2',
        fss_node_order: '1,2',
        fss_node_current: '1',
        ss_basic_enable: '1',
        ss_basic_status: '1',
        ss_basic_mode: '2',
        ss_basic_proxy_ipv6: '1',
        ss_basic_proxy_ipv6_outbound: 'follow',
        fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'n1', type: '4', name: 'VLESS-1', server: 'v1.example.invalid', port: '443'})),
        fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'n2', type: '10', name: 'WG-V4', l3_proto: 'wireguard', server: '198.51.100.1', port: '51820', wg_secret_key: WG_PRIV, wg_public_key: WG_PUB, wg_local_addr: '10.0.0.2/32'})),
    };
    const parsedFoL3 = Nodes.parseLibraryNodes(kvFoL3, {edition: 'full'});
    const byUidFo = {};
    parsedFoL3.nodes.forEach(n => { byUidFo[n.uid] = n; });
    const foFollow = Nodes.computeNextFailoverCandidate(parsedFoL3.nodes.map(n => n.uid), {
        nodesByUid: byUidFo, kv: kvFoL3, edition: 'full', systemUid: parsedFoL3.nodes[0].uid, strategy: 'next', shuntMode: false,
    });
    assert.equal(foFollow.candidateUid, null, 'computeNextFailoverCandidate must reject IPv4-only L3 node under IPv6 follow');
    const foFollowFb = Nodes.computeNextFailoverCandidate(parsedFoL3.nodes.map(n => n.uid), {
        nodesByUid: byUidFo, kv: kvFoL3, edition: 'full', systemUid: parsedFoL3.nodes[0].uid, strategy: 'next', shuntMode: false, forceFallback: true,
    });
    assert.equal(foFollowFb.candidateUid, null, 'Fallback failover candidate check must also reject IPv4-only L3 under IPv6 follow');
    const kvFoReject = Object.assign({}, kvFoL3, {ss_basic_proxy_ipv6_outbound: 'reject'});
    const foReject = Nodes.computeNextFailoverCandidate(parsedFoL3.nodes.map(n => n.uid), {
        nodesByUid: byUidFo, kv: kvFoReject, edition: 'full', systemUid: parsedFoL3.nodes[0].uid, strategy: 'next', shuntMode: false,
    });
    assert.equal(foReject.candidateUid, parsedFoL3.nodes[1].uid, 'IPv4-only L3 failover candidate allowed when IPv6 outbound is reject');
    const libMgrD4 = Nodes.createNodeLibraryStore({kv: kvFoL3, loadedKv: kvFoL3, edition: 'full'});
    const swAct = libMgrD4.openRoleAction('setSystem', parsedFoL3.nodes[1].uid);
    assert.equal(swAct.ok, true);
    assert.equal(swAct.editor.preview.switchPlan.route, 'blocked');
    assert.equal(swAct.editor.preview.switchPlan.reason, 'L3_NO_V6_LOCAL_ADDR');

    // Custom type=4 IPv4-only WG JSON node rejected by Fss4Health via Nodes.computeNextFailoverCandidate
    const kvFoCustom = {
        fss_data_schema: '2',
        fss_node_order: '1,2',
        fss_node_current: '1',
        ss_basic_mode: '2',
        ss_basic_proxy_ipv6: '1',
        ss_basic_proxy_ipv6_outbound: 'follow',
        fss_node_1: b64(JSON.stringify({_id: '1', _identity: 'n1', type: '4', name: 'VLESS-1', server: 'v1.example.invalid', port: '443'})),
        fss_node_2: b64(JSON.stringify({_id: '2', _identity: 'cwg2', type: '4', name: 'CWG-V4', xray_use_json: '1', xray_json: JSON.stringify({outbounds: [{protocol: 'wireguard', settings: {address: ['10.0.0.5/32']}}]})})),
    };
    const parsedFoC = Nodes.parseLibraryNodes(kvFoCustom, {edition: 'full'});
    const byUidFoC = {};
    parsedFoC.nodes.forEach(n => { byUidFoC[n.uid] = n; });
    const foCustomFollow = Nodes.computeNextFailoverCandidate(parsedFoC.nodes.map(n => n.uid), {
        nodesByUid: byUidFoC, kv: kvFoCustom, edition: 'full', systemUid: parsedFoC.nodes[0].uid, strategy: 'next', shuntMode: false,
    });
    assert.equal(foCustomFollow.candidateUid, null, 'computeNextFailoverCandidate must reject custom type=4 IPv4-only WG JSON under IPv6 follow via Fss4Health');
}

function main() {
    testNavAndProtocolRegistry();
    testRefsAndD2Parity();
    testRoutesAndShellParity();
    testNodeEditorL3Workflow();
    testImportsAndRedaction();
    testNodeLibraryBadgesAndShare();
    testShuntRulesAndDualstack();
    testNetworkAndDiagnostics();
    testCodeReviewRegressions();
    testHygieneAndAspImmutability();
    process.stdout.write('tests/fss4_l3_tunnel.js: all checks passed\n');
}

if (require.main === module) main();

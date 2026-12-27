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

    // Verify zero added ES6/innerHTML/storage regressions in working-tree diff of fancyss/res/
    const diffRes = spawnSync('git', ['diff', '--', 'fancyss/res/'], {cwd: ROOT, encoding: 'utf8'});
    assert.equal(diffRes.status, 0);
    const addedLines = diffRes.stdout.split(/\r?\n/).filter(l => l.startsWith('+') && !l.startsWith('+++'));
    for (const line of addedLines) {
        assert.ok(!/\.innerHTML\b/.test(line), `Added line uses .innerHTML: ${line}`);
        assert.ok(!/\b(?:localStorage|sessionStorage)\b/.test(line), `Added line uses web storage: ${line}`);
    }

    // #93 static ASP immutability check: Module_shadowsocks.asp must be untouched in working tree
    const diffAsp = spawnSync('git', ['diff', '--', 'fancyss/webs/Module_shadowsocks.asp'], {
        cwd: ROOT, encoding: 'utf8',
    });
    assert.equal(diffAsp.status, 0);
    assert.equal(diffAsp.stdout.trim(), '', 'Module_shadowsocks.asp must remain untouched on next/4.0 (#93 baseline)');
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
    testHygieneAndAspImmutability();
    process.stdout.write('tests/fss4_l3_tunnel.js: all checks passed\n');
}

if (require.main === module) main();

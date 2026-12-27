// Comprehensive unit & real Fss4Refs / Fss4Drafts / Fss4Roles integration tests for Issue #96.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const EDITOR_JS_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-node-editor.js');
const EDITOR_SRC = fs.readFileSync(EDITOR_JS_PATH, 'utf8');

const Editor = require(EDITOR_JS_PATH);
const Refs = require(path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js'));
const Roles = require(path.join(ROOT, 'fancyss', 'res', 'fss4-roles.js'));
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));

function b64Json(obj) {
	return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}
function b64Str(s) {
	return Buffer.from(String(s), 'utf8').toString('base64');
}

function makeVerifiedEpochAndEvidence(kv, rev) {
	const r = rev || 12;
	const dig = Roles.storageDigestOf(kv);
	return {
		epoch: {
			bootId: 'B1', wanEpoch: 4, runEpoch: 7,
			savedRevision: r, loadedRevision: r,
			resourceDigest: 'rules1', capabilityDigest: 'cap1'
		},
		evidence: {
			verified: true, loadedRevision: r, runEpoch: 7, bootId: 'B1', wanEpoch: 4, kvDigest: dig
		},
		dig
	};
}

// =========================================================================
// 1. Strict ES5 & Security Static Hygiene Checks on fancyss/res/fss4-node-editor.js
// =========================================================================
{
	assert.ok(!EDITOR_SRC.includes('\r\n'), 'fss4-node-editor.js must use LF line endings');
	assert.ok(!EDITOR_SRC.includes('.innerHTML'), 'fss4-node-editor.js must never use .innerHTML');
	assert.ok(!EDITOR_SRC.includes('insertAdjacentHTML'), 'fss4-node-editor.js must never use insertAdjacentHTML');
	assert.ok(!/\bonclick\s*=/.test(EDITOR_SRC), 'fss4-node-editor.js must never use inline onclick');
	assert.ok(!/\b(localStorage|sessionStorage)\b/.test(EDITOR_SRC), 'fss4-node-editor.js must never touch web storage');
	assert.ok(!/\bObject\.assign\b/.test(EDITOR_SRC), 'fss4-node-editor.js must be strict ES5 without Object.assign');
	assert.ok(!/\bArray\.from\b/.test(EDITOR_SRC), 'fss4-node-editor.js must be strict ES5 without Array.from');
	assert.ok(!/\b(push_data|push_data_ws|dummy_script|add_ss_node_conf|edit_ss_node_conf|update_ss)\s*\(/.test(EDITOR_SRC),
		'fss4-node-editor.js must never call legacy DBus write functions');

	// Strip comments and string literals to verify zero ES6 syntax (let/const/=>/template literals/class)
	const codeNoStrOrComments = EDITOR_SRC
		.replace(/\/\*[\s\S]*?\*\//g, '')
		.replace(/\/\/[^\n]*/g, '')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
	assert.ok(!/\b(let|const|class)\b/.test(codeNoStrOrComments), 'fss4-node-editor.js must contain zero ES6 let/const/class');
	assert.ok(!/=>/.test(codeNoStrOrComments), 'fss4-node-editor.js must contain zero ES6 arrow functions');
	assert.ok(!/`/.test(codeNoStrOrComments), 'fss4-node-editor.js must contain zero ES6 template literals');
}

// =========================================================================
// 2. 90 Full / 79 Lite Synonym Field Map & 98-Item 3.6.10 Checklist Parity
// =========================================================================
{
	const fullSyn = Editor.getSynonymFieldMap('full');
	const liteSyn = Editor.getSynonymFieldMap('lite');
	assert.equal(fullSyn.length, 118, 'Full must unify exact 118 synonym field pairs (90 baseline + 28 L3)');
	assert.equal(liteSyn.length, 107, 'Lite must unify exact 107 synonym field pairs (79 baseline + 28 L3)');
	assert.equal(Editor.CHECKLIST_98.length, 98, '3.6.10 checklist must account for exact 98 historical items');

	// Every synonym pair maps BOTH ss_node_table_* and ss_basic_* to the SAME canonical key
	for (const f of fullSyn) {
		assert.equal(Editor.resolveCanonicalField(f.tableId), f.canonical, 'tableId -> canonical: ' + f.tableId);
		assert.equal(Editor.resolveCanonicalField(f.basicId), f.canonical, 'basicId -> canonical: ' + f.basicId);
	}
	assert.equal(Editor.resolveCanonicalField('ss_node_table_mode'), 'mode');
	assert.equal(Editor.resolveCanonicalField('ss_node_table_name'), 'name');
	assert.equal(Editor.resolveCanonicalField('ss_basic_mode'), null, 'ss_basic_mode is plan mode, NOT single-node synonym');

	// Verify setting via ss_node_table_* and ss_basic_* writes to ONE shared value with zero cross-node bleed
	const st = Editor.createNodeEditorStore({
		edition: 'full',
		kv: {
			fss_data_schema: '2',
			fss_node_order: '2,8',
			fss_node_2: b64Json({_id: '2', type: '4', name: 'NodeA', server: 'a.invalid', port: '443', xray_uuid: 'u-a', xray_network: 'tcp', xray_network_security: 'tls', xray_network_security_sni: 'a.sni.invalid', mode: '2'}),
			fss_node_8: b64Json({_id: '8', type: '5', name: 'NodeB', server: 'b.invalid', port: '443', trojan_uuid: 't-b', trojan_sni: 'b.sni.invalid', mode: '2'})
		}
	});
	st.openEdit('loc:2');
	st.setSynonymField('ss_node_table_xray_network_security_sni', 'sni-via-table.invalid');
	assert.equal(st.getViewModel().fields.xray_network_security_sni, 'sni-via-table.invalid');
	st.setSynonymField('ss_basic_xray_network_security_sni', 'sni-via-basic.invalid');
	assert.equal(st.getViewModel().fields.xray_network_security_sni, 'sni-via-basic.invalid');

	// Switch to NodeB -> ZERO cross-write from NodeA!
	st.switchNode('loc:8');
	assert.equal(st.getViewModel().fields.name, 'NodeB');
	assert.equal(st.getViewModel().fields.xray_network_security_sni, '');
	assert.equal(st.getViewModel().fields.trojan_sni, 'b.sni.invalid');
	assert.equal(st.getViewModel().dirty, false);
}

// =========================================================================
// 3. 6-Dimensional Protocol Capability Matrix (S106-16, SS HTTP vs TLS, AnyTLS UDP, L3 Tunnel D2)
// =========================================================================
{
	const matFull = Editor.buildCapabilityMatrix('full', {anytlsUdp: '0'});
	const matLite = Editor.buildCapabilityMatrix('lite', {anytlsUdp: '0'});
	assert.equal(matFull.supportedTypes.length, 10);
	assert.equal(matLite.supportedTypes.length, 7);
	assert.deepEqual(matFull.supportedTypes, [0, 1, 3, 4, 5, 6, 7, 8, 9, 10]);
	assert.deepEqual(matLite.supportedTypes, [0, 1, 3, 4, 5, 8, 10]);

	// Exact parity with Fss4Refs.capForType across all 10 protocols in Full & Lite
	for (const ed of ['full', 'lite']) {
		for (const t of [0, 1, 3, 4, 5, 6, 7, 8, 9, 10]) {
			const c = Editor.getProtocolCapability(t, ed, {anytlsUdp: '0'});
			const ref = Refs.capForType(t, '0', ed, '0', false);
			assert.equal(c.save, ref.save);
			assert.equal(c.run, ref.run);
			assert.equal(c.landing, ref.shunt);
			assert.equal(c.front, ref.front);
			assert.equal(c.udp, ref.udp);
			assert.equal(c.share, ref.share);
		}
	}

	// S106-16: SS off/http vs SS tls obfs, Naïve UDP=false, AnyTLS UDP strictly controlled by flag (NEVER version name!)
	const ssOff = Editor.getProtocolCapability(0, 'full', {ss_obfs: '0'});
	const ssHttp = Editor.getProtocolCapability(0, 'full', {ss_obfs: 'http'});
	const ssTls = Editor.getProtocolCapability(0, 'full', {ss_obfs: 'tls'});
	assert.equal(ssOff.shunt, true); assert.equal(ssOff.front, true);
	assert.equal(ssHttp.shunt, true); assert.equal(ssHttp.front, true);
	assert.equal(ssTls.save, true); assert.equal(ssTls.run, true);
	assert.equal(ssTls.shunt, false, 'SS TLS obfs MUST NOT be eligible as shunt exit');
	assert.equal(ssTls.front, false, 'SS TLS obfs MUST NOT be eligible as front proxy');

	const naiveCap = Editor.getProtocolCapability(6, 'full', {});
	assert.equal(naiveCap.udp, false, 'S106-16 udp6 must be false');

	// AnyTLS with impressive version string but anytlsUdp='0' MUST remain udp: false!
	const anytlsOff = Editor.getProtocolCapability(9, 'full', {anytlsUdp: '0', anytlsVersion: 'anytls-zig v9.9.9-udp'});
	assert.equal(anytlsOff.udp, false, 'AnyTLS UDP must NEVER unlock from version name alone');
	const anytlsOn = Editor.getProtocolCapability(9, 'full', {anytlsUdp: '1'});
	assert.equal(anytlsOn.udp, true, 'AnyTLS UDP unlocks ONLY when package capability flag is 1');
	assert.equal(anytlsOn.localUdpDnsRelay, false, 'Single-node AnyTLS lacks local UDP DNS relay');

	// Custom JSON disables standard share URI
	const vlessJsonCap = Editor.getProtocolCapability(4, 'full', {xray_use_json: '1'});
	assert.equal(vlessJsonCap.share, false);
	assert.equal(vlessJsonCap.shareReason, 'UNSUPPORTED_SHARE');
}

// =========================================================================
// 4. All 10 Full & 7 Lite Protocols: Add -> Rename -> Validate -> Stage -> Readback
// =========================================================================
{
	const fixtures = {
		'0': {name: 'Add-SS', server: 'ss.example.invalid', port: '8388', password: 'pw-ss-01', method: 'aes-256-gcm', ss_obfs: 'http', ss_obfs_host: 'cdn.invalid'},
		'1': {name: 'Add-SSR', server: 'ssr.example.invalid', port: '8389', password: 'pw-ssr-01', method: 'aes-256-cfb', rss_protocol: 'origin', rss_obfs: 'plain'},
		'3': {name: 'Add-VMess', server: 'vm.example.invalid', port: '443', v2ray_uuid: '11111111-2222-3333-4444-555555555555', v2ray_alterid: '0', v2ray_network: 'ws', v2ray_network_path: '/ws', v2ray_network_security: 'tls', v2ray_network_security_sni: 'vm.example.invalid'},
		'4': {name: 'Add-VLESS', server: 'vl.example.invalid', port: '443', xray_uuid: '22222222-3333-4444-5555-666666666666', xray_encryption: 'none', xray_network: 'tcp', xray_network_security: 'reality', xray_network_security_sni: 'www.example.invalid', xray_publickey: 'PUBKEY_SECRET_VAL', xray_shortid: 'abcdef12', xray_fingerprint: 'chrome'},
		'5': {name: 'Add-Trojan', server: 'tr.example.invalid', port: '443', trojan_uuid: 'tr-pass-01', trojan_sni: 'tr.example.invalid'},
		'6': {name: 'Add-Naive', naive_prot: 'https', naive_server: 'nv.example.invalid', naive_port: '443', naive_user: 'user1', naive_pass: 'nv-pass-01'},
		'7': {name: 'Add-TUIC', tuic_json: JSON.stringify({relay: {server: 'tuic.example.invalid:443', uuid: 'tuic-u', password: 'tuic-p'}})},
		'8': {name: 'Add-Hy2', hy2_server: 'hy2.example.invalid', hy2_port: '443/8443:8445', hy2_pass: 'hy2-pass-01', hy2_obfs: '1', hy2_obfs_pass: 'salamander-pw', hy2_cg: 'bbr', hy2_sni: 'hy2.example.invalid'},
		'9': {name: 'Add-AnyTLS', anytls_server: 'at.example.invalid', anytls_port: '8443', anytls_pass: 'at-pass-01', anytls_sni: 'at.example.invalid'},
		'10': {name: 'Add-L3-WG', server: 'wg.example.invalid', port: '51820', l3_proto: 'wireguard', wg_secret_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', wg_public_key: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=', wg_local_addr: '10.66.0.2/32,fd42::2/128', wg_mtu: '1280', wg_keepalive: '25'}
	};

	for (const [edition, types] of [['full', Editor.FULL_TYPES], ['lite', Editor.LITE_TYPES]]) {
		const store = Editor.createNodeEditorStore({edition, kv: {fss_data_schema: '2', fss_node_order: ''}});
		for (const t of types) {
			const resOpen = store.openAdd(t);
			assert.equal(resOpen.ok, true, `${edition} openAdd(${t})`);
			// Verify AllowInsecure defaults OFF on every new node!
			const blankVm = store.getViewModel();
			assert.equal(blankVm.fields.v2ray_network_security_ai, '', 'new VMess ai default OFF');
			assert.equal(blankVm.fields.xray_network_security_ai, '', 'new VLESS ai default OFF');
			assert.equal(blankVm.fields.trojan_ai, '', 'new Trojan ai default OFF');
			assert.equal(blankVm.fields.hy2_ai, '', 'new Hy2 ai default OFF');
			assert.equal(blankVm.fields.anytls_ai, '', 'new AnyTLS ai default OFF');

			const fx = fixtures[String(t)];
			for (const [k, v] of Object.entries(fx)) {
				const sf = store.setField(k, v);
				assert.equal(sf.ok, true, `${edition} type=${t} setField(${k})`);
			}
			// Rename before staging
			store.setField('name', fx.name + '-Renamed');
			const stg = store.stageToDraft();
			assert.equal(stg.ok, true, `${edition} type=${t} stageToDraft: ${JSON.stringify(stg.errors || stg.code)}`);
			assert.equal(stg.activated, false, 'staging must NEVER activate node');
			assert.equal(stg.entry.name, fx.name + '-Renamed');
			if (t === 8) {
				assert.equal(stg.entry.payloadsRedacted.schema2Redacted['fss_node_' + stg.entry.locator].hy2_port, '443,8443-8445');
			}
		}
		assert.equal(store.getStagedNodes().length, types.length);
		if (edition === 'lite') {
			for (const ft of [6, 7, 9]) {
				assert.equal(store.openAdd(ft).code, 'UNSUPPORTED_IN_LITE');
			}
		}
	}
}

// =========================================================================
// 5. Hysteria2 Port Normalization + 5-Path Consistency & SS/XHTTP/AnyTLS Matrix
// =========================================================================
{
	assert.equal(Editor.normalizeHy2PortSpec('443/8443:8445').normalized, '443,8443-8445');
	assert.equal(Editor.normalizeHy2PortSpec(' 557 , 560-569 ').normalized, '557,560-569');
	assert.equal(Editor.normalizeHy2PortSpec('443').isHopping, false);
	for (const bad of ['', '0', '65536', '0-443', '443-70000', '8445-8443', '59388:58888', '443,', '443/', ',443', '443//8443', '100-200-300', 'abc']) {
		assert.equal(Editor.normalizeHy2PortSpec(bad).ok, false, 'Hy2 bad port must be blocked: ' + JSON.stringify(bad));
	}

	// 5-path consistency for Hy2 port hopping + salamander obfs preserved
	const hy2Proj = Editor.projectNodeConfigs({
		type: '8', name: 'Hy2-Hop', hy2_server: 'hy2.example.invalid', hy2_port: '443/8443:8445',
		hy2_pass: 'SECRET_HY2_PW', hy2_obfs: '1', hy2_obfs_pass: 'SECRET_OBFS_PW', hy2_sni: 'hy2.example.invalid', hy2_cg: 'bbr'
	});
	assert.equal(hy2Proj.ok, true);
	assert.equal(hy2Proj.readback.hy2_port, '443,8443-8445');
	assert.equal(hy2Proj.webtest.port, 443);
	assert.equal(hy2Proj.webtest.portHopping, '443,8443-8445');
	assert.equal(hy2Proj.webtest.obfs, 'salamander');
	assert.equal(hy2Proj.runtime.portHopping, '443,8443-8445');
	assert.equal(hy2Proj.runtime.obfs, 'salamander');
	assert.equal(hy2Proj.importParsed.hy2_port, '443,8443-8445');
	assert.equal(hy2Proj.importParsed.hy2_obfs, '1');
	assert.ok(!JSON.stringify(hy2Proj).includes('SECRET_HY2_PW'));
	assert.ok(!JSON.stringify(hy2Proj).includes('SECRET_OBFS_PW'));

	// SS HTTP vs SS TLS + VLESS XHTTP + AnyTLS 5-path / 3-config consistency (real export -> import parse!)
	const ssHttpP = Editor.projectNodeConfigs({type: '0', name: 'SS-H', server: '198.51.100.1', port: '8388', password: 'PW_HTTP_SECRET', method: 'aes-256-gcm', ss_obfs: 'http', ss_obfs_host: 'h.invalid'});
	const ssTlsP = Editor.projectNodeConfigs({type: '0', name: 'SS-T', server: '198.51.100.2', port: '8388', password: 'PW_TLS_SECRET', method: 'aes-256-gcm', ss_obfs: 'tls', ss_obfs_host: 't.invalid'});
	assert.equal(ssHttpP.readback.ss_obfs, 'http');
	assert.equal(ssHttpP.webtest.engine, 'xray');
	assert.equal(ssHttpP.webtest.shuntEligible, true);
	assert.equal(ssHttpP.runtime.engine, 'xray');
	assert.equal(ssHttpP.runtime.shuntEligible, true);
	assert.equal(ssHttpP.shareUriValid, true);
	assert.equal(ssHttpP.importParsed.ss_obfs, 'http');
	assert.equal(ssHttpP.importParsed.ss_obfs_host, 'h.invalid');
	assert.ok(!JSON.stringify(ssHttpP).includes('PW_HTTP_SECRET'));

	assert.equal(ssTlsP.readback.ss_obfs, 'tls');
	assert.equal(ssTlsP.webtest.engine, 'ss-local+obfs-local');
	assert.equal(ssTlsP.webtest.shuntEligible, false);
	assert.equal(ssTlsP.runtime.engine, 'ss-local+obfs-local');
	assert.equal(ssTlsP.runtime.shuntEligible, false);
	assert.equal(ssTlsP.shareUriValid, true);
	assert.equal(ssTlsP.importParsed.ss_obfs, 'tls');
	assert.equal(ssTlsP.importParsed.ss_obfs_host, 't.invalid');
	assert.ok(!JSON.stringify(ssTlsP).includes('PW_TLS_SECRET'));

	// VLESS XHTTP with independent downlink 3-config + real export->import parity
	const xhttpProj = Editor.projectNodeConfigs({
		type: '4', name: 'VL-XH', server: 'xh.example.invalid', port: '443', xray_uuid: 'XH_UUID_SECRET',
		xray_network: 'xhttp', xray_xhttp_mode: 'packet-up', xray_network_security: 'tls',
		xray_network_security_sni: 'xh-sni.invalid', xray_network_security_alpn_h3: '1',
		xray_xhttp_extra: JSON.stringify({
			downloadSettings: {
				address: 'dl.example.invalid', port: 443, network: 'xhttp',
				security: 'tls', tlsSettings: {serverName: 'dl-sni.invalid', allowInsecure: true, alpn: ['h2']}
			}
		})
	});
	assert.equal(xhttpProj.ok, true);
	assert.equal(xhttpProj.readback.xhttp.hasIndependentDownlink, true);
	assert.equal(xhttpProj.webtest.xhttp.main.sni, 'xh-sni.invalid');
	assert.equal(xhttpProj.webtest.xhttp.downlink.sni, 'dl-sni.invalid');
	assert.equal(xhttpProj.webtest.xhttp.downlink.verifyCert, false);
	assert.equal(xhttpProj.runtime.xhttp.main.verifyCert, true);
	assert.deepEqual(xhttpProj.runtime.alpn, ['h3']);
	assert.equal(xhttpProj.importParsed.xray_network, 'xhttp');
	assert.equal(xhttpProj.importParsed.xray_network_security_sni, 'xh-sni.invalid');
	assert.deepEqual(xhttpProj.importParsed.alpn, ['h3']);
	assert.ok(!JSON.stringify(xhttpProj).includes('XH_UUID_SECRET'));

	// AnyTLS 3-config + real export->import parity (UDP flag off vs on)
	const atOffP = Editor.projectNodeConfigs({type: '9', name: 'AT-Off', anytls_server: 'at.invalid', anytls_port: '8443', anytls_pass: 'AT_PASS_SECRET', anytls_sni: 'at.invalid'}, {anytlsUdp: '0'});
	const atOnP = Editor.projectNodeConfigs({type: '9', name: 'AT-On', anytls_server: 'at.invalid', anytls_port: '8443', anytls_pass: 'AT_PASS_SECRET', anytls_sni: 'at.invalid'}, {anytlsUdp: '1'});
	assert.equal(atOffP.readback.anytls_udp_effective, false);
	assert.equal(atOffP.webtest.anytlsUdpEffective, false);
	assert.equal(atOffP.runtime.anytlsUdpEffective, false);
	assert.equal(atOnP.readback.anytls_udp_effective, true);
	assert.equal(atOnP.webtest.anytlsUdpEffective, true);
	assert.equal(atOnP.runtime.anytlsUdpEffective, true);
	assert.equal(atOnP.runtime.localUdpDnsRelay, false);
	assert.equal(atOnP.importParsed.anytls_server, 'at.invalid');
	assert.equal(atOnP.importParsed.anytls_port, '8443');
	assert.equal(atOnP.importParsed.anytls_sni, 'at.invalid');
	assert.ok(!JSON.stringify(atOnP).includes('AT_PASS_SECRET'));
}

// =========================================================================
// 6. Conditional Visibility: SS Game Mode, JSON, gRPC, TLS, Reality, XHTTP h3 & Independent Downlink
// =========================================================================
{
	// SS game mode (mode=3) hides obfs & obfs_host
	const vSsNorm = Editor.computeFieldVisibility({type: '0', mode: '2', ss_obfs: 'http'}, 'full', 'edit');
	assert.equal(vSsNorm.visible.ss_obfs, true);
	assert.equal(vSsNorm.visible.ss_obfs_host, true);
	const vSsGame = Editor.computeFieldVisibility({type: '0', mode: '3', ss_obfs: 'http'}, 'full', 'edit');
	assert.equal(vSsGame.visible.ss_obfs, false, 'SS obfs hidden in game mode 3');
	assert.equal(vSsGame.visible.ss_obfs_host, false);

	// Hy2 salamander shows hy2_obfs_pass ONLY when enabled
	assert.equal(Editor.computeFieldVisibility({type: '8', hy2_obfs: '0'}, 'full', 'edit').visible.hy2_obfs_pass, false);
	assert.equal(Editor.computeFieldVisibility({type: '8', hy2_obfs: '1'}, 'full', 'edit').visible.hy2_obfs_pass, true);

	// VLESS gRPC -> path label becomes serviceName; Reality shows show/fingerprint/sni/publickey/shortid/spiderx
	const vGrpc = Editor.computeFieldVisibility({type: '4', xray_network: 'grpc', xray_network_security: 'tls'}, 'full', 'edit');
	assert.equal(vGrpc.visible.xray_grpc_mode, true);
	assert.equal(vGrpc.visible.xray_grpc_authority, true);
	assert.equal(vGrpc.dynamicLabels.xray_network_path, 'serviceName');
	assert.equal(vGrpc.visible.xray_network_security_alpn_h3, false, 'h3 hidden for non-xhttp');

	const vReal = Editor.computeFieldVisibility({type: '4', xray_network: 'tcp', xray_network_security: 'reality'}, 'full', 'edit');
	assert.equal(vReal.visible.xray_flow, true);
	assert.equal(vReal.visible.xray_show, true);
	assert.equal(vReal.visible.xray_publickey, true);
	assert.equal(vReal.visible.xray_shortid, true);
	assert.equal(vReal.visible.xray_spiderx, true);
	assert.equal(vReal.visible.xray_network_security_ai, false);

	// XHTTP h3 mutually exclusive with h2 and http/1.1
	const stX = Editor.createNodeEditorStore({edition: 'full', kv: {}});
	stX.openAdd(4);
	stX.setField('name', 'XHTTP-H3');
	stX.setField('server', 'xhttp.example.invalid');
	stX.setField('port', '443');
	stX.setField('xray_uuid', '33333333-4444-5555-6666-777777777777');
	stX.setField('xray_network', 'xhttp');
	stX.setField('xray_xhttp_mode', 'stream-one');
	stX.setField('xray_network_security', 'tls');
	stX.setField('xray_network_security_sni', 'xhttp.example.invalid');
	stX.setField('xray_network_security_alpn_h2', '1');
	stX.setField('xray_network_security_alpn_http', '1');
	assert.equal(stX.getViewModel().fields.xray_network_security_alpn_h2, '1');
	// Checking h3 clears h2 & http/1.1!
	stX.setField('xray_network_security_alpn_h3', '1');
	assert.equal(stX.getViewModel().fields.xray_network_security_alpn_h3, '1');
	assert.equal(stX.getViewModel().fields.xray_network_security_alpn_h2, '');
	assert.equal(stX.getViewModel().fields.xray_network_security_alpn_http, '');
	// Checking h2 clears h3!
	stX.setField('xray_network_security_alpn_h2', '1');
	assert.equal(stX.getViewModel().fields.xray_network_security_alpn_h3, '');
	assert.equal(stX.getViewModel().fields.xray_network_security_alpn_h2, '1');

	// Switching protocol/JSON/security preserves uncommitted inputs in local snapshot!
	stX.setField('xray_network_security_sni', 'keep-this-sni.invalid');
	stX.setField('xray_use_json', '1');
	assert.equal(stX.getViewModel().visibility.visible.xray_json, true);
	assert.equal(stX.getViewModel().visibility.visible.xray_network_security_sni, false);
	// Invalid JSON blocked!
	stX.setField('xray_json', '{not-valid-json');
	assert.equal(stX.validate().ok, false);
	assert.equal(stX.validate().errors[0].code, 'INVALID_JSON');
	// Switch back to form mode -> uncommitted SNI preserved!
	stX.setField('xray_use_json', '');
	assert.equal(stX.getViewModel().fields.xray_network_security_sni, 'keep-this-sni.invalid');

	// XHTTP independent downlink TLS / SNI / verifyCert inspection + downlink h3 conflict rejection
	const xhttpDownlinkJson = JSON.stringify({
		outbounds: [{
			protocol: 'vless',
			settings: {vnext: [{address: 'up.example.invalid', port: 443, users: [{id: 'u1'}]}]},
			streamSettings: {
				network: 'xhttp',
				security: 'tls',
				tlsSettings: {serverName: 'up-sni.example.invalid', allowInsecure: false, alpn: ['h3']},
				xhttpSettings: {
					mode: 'packet-up',
					path: '/up',
					extra: {
						downloadSettings: {
							address: 'down.example.invalid',
							port: 443,
							network: 'xhttp',
							security: 'tls',
							tlsSettings: {serverName: 'down-sni.example.invalid', allowInsecure: true, alpn: ['h2']}
						}
					}
				}
			}
		}]
	});
	const xInsp = Editor.inspectXhttpChannels({type: '4', xray_use_json: '1'}, xhttpDownlinkJson);
	assert.equal(xInsp.isXhttp, true);
	assert.equal(xInsp.hasIndependentDownlink, true);
	assert.equal(xInsp.main.sni, 'up-sni.example.invalid');
	assert.equal(xInsp.main.verifyCert, true);
	assert.deepEqual(xInsp.main.alpn, ['h3']);
	assert.equal(xInsp.downlink.sni, 'down-sni.example.invalid');
	assert.equal(xInsp.downlink.allowInsecure, true);
	assert.equal(xInsp.downlink.verifyCert, false);
	assert.ok(xInsp.downlink.warnings.some(w => w.code === 'ALLOW_INSECURE_NO_PCS'), 'downlink allowInsecure warning captured independently');

	// Downlink ALPN conflict (h3 + h2) MUST be blocked!
	const badDlJson = xhttpDownlinkJson.replace('"alpn":["h2"]', '"alpn":["h3","h2"]');
	const badVal = Editor.validateCustomJson(4, badDlJson);
	assert.equal(badVal.ok, false);
	assert.equal(badVal.code, 'XHTTP_ALPN_H3_CONFLICT');
}

// =========================================================================
// 7. Custom JSON Single-Decode Guarantee (Plain JSON & Schema 1 Legacy Base64)
// =========================================================================
{
	const plainJson = JSON.stringify({outbounds: [{protocol: 'vless', settings: {note: b64Str('inner-b64-must-stay')}}]});
	const dPlain = Editor.decodeStoredJsonOnce(plainJson, {schema: 2});
	assert.equal(dPlain.decodeCount, 0, 'plain JSON must NOT be Base64 decoded');
	assert.equal(dPlain.text, plainJson);

	const b64Once = b64Str(plainJson);
	const dOnce = Editor.decodeStoredJsonOnce(b64Once, {schema: 1});
	assert.equal(dOnce.decodeCount, 1, 'Schema 1 Base64 JSON decoded exactly once');
	assert.equal(dOnce.text, plainJson);

	// Double-encoded input decoded AT MOST ONCE (does NOT unwrap second Base64 layer!)
	const b64Twice = b64Str(b64Once);
	const dTwice = Editor.decodeStoredJsonOnce(b64Twice, {schema: 1});
	assert.equal(dTwice.decodeCount, 1, 'must NEVER double-decode Base64');
	assert.equal(dTwice.text, b64Once, 'inner layer must remain un-decoded');
}

// =========================================================================
// 8. Front Proxy Validation: 8 Hops Valid, 9th Hop & Self / 2-Hop / Indirect Cycles Blocked
// =========================================================================
{
	// Build chain 1 -> 2 -> 3 -> 4 -> 5 -> 6 -> 7 -> 8 (8 hops) and 9 -> 1 (9th hop!)
	const kvChain = {fss_data_schema: '2', fss_node_order: '1,2,3,4,5,6,7,8,9'};
	for (let i = 1; i <= 9; i++) {
		kvChain['fss_node_' + i] = b64Json({
			_id: String(i), _identity: 'local:u' + i, type: '4', name: 'Hop-' + i,
			server: 'h' + i + '.example.invalid', port: '443', xray_uuid: 'uuid-' + i,
			_dialer_proxy: (i >= 2 && i <= 7) ? String(i + 1) : ''
		});
	}
	const stChain = Editor.createNodeEditorStore({edition: 'full', kv: kvChain});

	// Node 1 -> 2 -> 3 -> 4 -> 5 -> 6 -> 7 -> 8 = 8 hops VALID!
	stChain.openEdit('local:u1');
	assert.ok(!stChain.getViewModel().frontOptions.some(o => o.locator === 1), 'front dropdown excludes self');
	stChain.setField('dialer_proxy', '2');
	const v8 = stChain.validate();
	assert.equal(v8.ok, true, '8-hop chain from landing must be valid');
	assert.equal(v8.chainCheck.hopCount, 8);

	// Self-cycle 1 -> 1 BLOCKED!
	stChain.setField('dialer_proxy', '1');
	const vSelf = stChain.validate();
	assert.equal(vSelf.ok, false);
	assert.equal(vSelf.errors[0].code, 'CHAIN_CYCLE');
	assert.equal(vSelf.errors[0].nodeUid, 'local:u1');

	// 2-hop cycle: Node 2 has dialer 3; edit Node 3 -> dialer 2 BLOCKED!
	stChain.openEdit('local:u3');
	stChain.setField('dialer_proxy', '2');
	const v2Cycle = stChain.validate();
	assert.equal(v2Cycle.ok, false);
	assert.equal(v2Cycle.errors[0].code, 'CHAIN_CYCLE');
	assert.ok(v2Cycle.errors[0].cycle.includes('local:u3') && v2Cycle.errors[0].cycle.includes('local:u2'));

	// 9th hop BLOCKED with exact node & branch location!
	// Chain: 1->2->3->4->5->6->7->8 (8 hops); add explicit shunt rule landing on 9 with dialer_node_id=1 -> 9 hops!
	const kv9 = Object.assign({}, kvChain, {
		ss_basic_mode: '7',
		fss_node_1: b64Json({_id: '1', _identity: 'local:u1', type: '4', name: 'Hop-1', server: 'h1.invalid', port: '443', xray_uuid: 'u1', _dialer_proxy: '2'}),
		ss_basic_shunt_rules: b64Json([{id: 'video', enabled: '1', target_node_id: '9', target_node_identity: 'local:u9', dialer_node_id: '1'}])
	});
	const st9 = Editor.createNodeEditorStore({edition: 'full', kv: kv9});
	st9.openEdit('local:u9');
	st9.setField('dialer_proxy', '1');
	const v9 = st9.validate();
	assert.equal(v9.ok, false, '9th hop must be blocked');
	assert.equal(v9.errors[0].code, 'CHAIN_DEPTH');
	assert.equal(v9.errors[0].hopCount, 9);
	assert.ok(v9.errors[0].nodeUid && v9.errors[0].branch, '9-hop error must locate exact node and branch');
}

// =========================================================================
// 9. Shared 2-Service Preview, Alias-Only Edit, Continuous Add (A, B, Cancel C),
//    Escape/Cancel Preserving Unrelated DNS Draft, & Subscription Save-as-Copy
// =========================================================================
{
	const kvR12 = {
		fss_data_schema: '2',
		ss_basic_mode: '7',
		ss_basic_dns_plan: '1',
		ss_basic_proxy_ipv6: '1',
		ss_basic_proxy_ipv6_node: '41',
		ss_basic_block_webrtc: '1',
		ss_basic_block_webrtc_action: 'proxy',
		ss_basic_block_webrtc_node: '',
		fss_node_current: '2',
		fss_node_current_identity: 'u2',
		fss_node_failover_backup: '8',
		fss_node_failover_identity: 'u8',
		ss_basic_shunt_default_node: '2',
		ss_basic_shunt_default_node_identity: 'u2',
		ss_basic_shunt_rules: b64Json([
			{id: 'video', enabled: '1', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'node', ipv6_node_id: '41', ipv6_node_identity: 'u41'},
			{id: 'ai', enabled: '1', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'inherit'}
		]),
		fss_node_order: '2,8,41',
		fss_node_2: b64Json({_id: '2', _source: 'subscribe', _profile_id: 'A', _identity: 'u2', type: '4', name: 'HK-Shared', server: 'hk.invalid', port: '443', xray_uuid: 'REAL_SECRET_UUID_2', xray_network: 'tcp', xray_network_security: 'tls', xray_network_security_ai: '1', mode: '2'}),
		fss_node_8: b64Json({_id: '8', _source: 'subscribe', _profile_id: 'A', _identity: 'u8', type: '3', name: 'JP-Backup', server: 'jp.invalid', port: '443', v2ray_uuid: 'REAL_SECRET_UUID_8', mode: '2'}),
		fss_node_41: b64Json({_id: '41', _source: 'subscribe', _profile_id: 'A', _identity: 'u41', type: '8', name: 'US-Hy2', hy2_server: 'us.invalid', hy2_port: '443', hy2_pass: 'REAL_HY2_PASS_41', mode: '2'})
	};
	const ve = makeVerifiedEpochAndEvidence(kvR12, 12);

	// Connect REAL #82 Drafts session with an active DNS change (1 -> 2)
	const draftSess = Drafts.createDraftSession({
		schema: 2, kv: kvR12, loadedKv: kvR12,
		epoch: ve.epoch, savedRevision: 12, loadedRevision: 12, baseRevision: 12
	});
	draftSess.setIntent({field: 'ss_basic_dns_plan', after: '2', page: '#dns'});
	assert.equal(draftSess.getDiffModel().count, 1);

	const st = Editor.createNodeEditorStore({
		edition: 'full', kv: kvR12, loadedKv: kvR12, loadedEvidence: ve.evidence,
		epoch: ve.epoch, draftSession: draftSess,
		secrets: ['REAL_SECRET_UUID_2', 'REAL_SECRET_UUID_8', 'REAL_HY2_PASS_41']
	});

	// Shared by TWO services (video + ai): alias-only edit lists BOTH services and touches ZERO unrelated items!
	st.openEdit('A:u2');
	assert.equal(st.getViewModel().fields.xray_network_security_ai, '1', 'existing explicit allowInsecure choice preserved');
	st.setField('name', 'HK-Renamed-Only');
	const pvAlias = st.previewCommit();
	assert.equal(pvAlias.ok, true);
	assert.equal(pvAlias.diff.aliasOnly, true);
	assert.deepEqual(pvAlias.diff.changedFields, ['name']);
	assert.equal(pvAlias.requiresLocalCopy, false, 'alias-only edit on subscription node stays on same UID');
	assert.ok(pvAlias.affectedServices.some(s => s.includes('video')), 'preview lists video service');
	assert.ok(pvAlias.affectedServices.some(s => s.includes('ai')), 'preview lists ai service');
	for (const keep of ['system', 'fallback', 'backup', 'acl', 'ipv6', 'webrtc', 'credentials', 'mode', 'allowInsecure']) {
		assert.ok(pvAlias.untouched.includes(keep), 'alias-only edit must leave untouched: ' + keep);
	}
	assert.ok(!JSON.stringify(pvAlias).includes('REAL_SECRET_UUID_2'), 'real secret must NEVER leak into preview');

	// Display masks MUST NEVER overwrite real stored secret!
	const maskRes = st.setField('xray_uuid', '***');
	assert.equal(maskRes.maskIgnored, true);
	assert.equal(st.getViewModel().secretStatus.xray_uuid.modified, false);
	const maskRes2 = st.setField('xray_uuid', '[REDACTED]');
	assert.equal(maskRes2.maskIgnored, true);

	// Cancel / Escape restores exact prior state & zeroes node diff while keeping DNS draft intact!
	st.cancel();
	assert.equal(st.getViewModel().fields.name, 'HK-Shared');
	assert.equal(st.getViewModel().dirty, false);
	assert.equal(draftSess.getDiffModel().items.some(i => i.field === 'ss_basic_dns_plan' && i.modifiedValue === '2'), true,
		'canceling node edit MUST preserve unrelated DNS draft');

	// Reopen by UID, cancel locally, then replace the intent while retaining its original baseline.
	{
		const edited = Editor.createNodeEditorStore({edition: 'full', kv: kvR12, draftSession: draftSess});
		edited.openEdit('A:u2');
		const original = edited.getViewModel().fields.name;
		edited.setField('name', 'Review-A');
		const first = edited.stageToDraft();
		assert.ok(first.ok);
		edited.openEdit('A:u8');
		edited.openEdit('A:u2');
		assert.equal(edited.getViewModel().fields.name, 'Review-A');
		edited.setField('name', 'Cancel');
		edited.cancel();
		assert.equal(edited.getViewModel().fields.name, 'Review-A');
		edited.setField('name', 'Review-B');
		const second = edited.stageToDraft();
		assert.equal(second.entry.stagedId, first.entry.stagedId);
		assert.equal(edited.getStagedNodes().length, 1);
		const changes = draftSess.listDrafts().filter(d => d.field === 'fss4_node_draft_2');
		assert.equal(changes.length, 1);
		assert.equal(changes[0].before, original);
		assert.ok(changes[0].after.includes('Review-B'));
		assert.ok(!JSON.stringify(edited.getStagedNodes()).includes('REAL_SECRET_UUID_2'));
		edited.setField('name', original);
		assert.equal(edited.stageToDraft().stagedCount, 0);
		assert.deepEqual(draftSess.listDrafts().map(d => d.field), ['ss_basic_dns_plan']);
	}

	// Subscription-sourced connection param edit -> requires saveAsCopy, default migrateRoles=false!
	st.setField('server', 'hk-new-conn.invalid');
	const blockedSub = st.stageToDraft();
	assert.equal(blockedSub.ok, false);
	assert.equal(blockedSub.code, 'SUBSCRIPTION_COPY_REQUIRED');
	assert.equal(blockedSub.defaultMigrateRoles, false);
	const copiedSub = st.stageToDraft({saveAsCopy: true});
	assert.equal(copiedSub.ok, true);
	assert.equal(copiedSub.entry.op, 'save_as_copy');
	assert.equal(copiedSub.entry.source, 'local');
	assert.equal(copiedSub.entry.migrateRoles, false, 'saveAsCopy MUST NOT migrate roles by default');
	assert.deepEqual(copiedSub.entry.migratedRoles, []);

	// Continuous Add: add A, add B, start typing C then Cancel -> ONLY A & B in staged drafts!
	const stCont = Editor.createNodeEditorStore({edition: 'full', kv: kvR12});
	stCont.openAdd(5);
	assert.equal(stCont.getViewModel().continueAddVisible, true);
	stCont.setContinueAdd(true);
	stCont.setField('name', 'Node-A'); stCont.setField('server', 'a.invalid'); stCont.setField('port', '443'); stCont.setField('trojan_uuid', 'pwA');
	assert.equal(stCont.stageToDraft().ok, true);
	assert.equal(stCont.getViewModel().fields.name, '', 'continuous add resets form after A');
	stCont.setField('name', 'Node-B'); stCont.setField('server', 'b.invalid'); stCont.setField('port', '443'); stCont.setField('trojan_uuid', 'pwB');
	assert.equal(stCont.stageToDraft().ok, true);
	stCont.setField('name', 'Node-C'); stCont.setField('server', 'c.invalid'); stCont.setField('port', '443'); stCont.setField('trojan_uuid', 'pwC');
	stCont.cancel();
	assert.equal(stCont.getViewModel().fields.name, '');
	assert.deepEqual(stCont.getStagedNodes().map(n => n.name), ['Node-A', 'Node-B']);
}

// =========================================================================
// 10. Real Fss4Refs Integration: S106-13, S106-14, S106-20 & Never Fabricating Loaded Evidence
// =========================================================================
{
	// S106-20: Active VLESS node (4) changed to TUIC (7) -> CAPABILITY_LOSS via real Fss4Refs!
	const kv20 = {
		fss_data_schema: '2', ss_basic_mode: '7',
		fss_node_current: '2', fss_node_current_identity: 'u2',
		ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'u2',
		ss_basic_shunt_rules: b64Json([{id: 'video', enabled: '1', target_node_id: '2', target_node_identity: 'u2'}]),
		fss_node_order: '2,8',
		fss_node_2: b64Json({_id: '2', _source: 'subscribe', _profile_id: 'A', _identity: 'u2', type: '4', name: 'VLESS-Active', server: 'v.invalid', port: '443', xray_uuid: 'u2-secret'}),
		fss_node_8: b64Json({_id: '8', _source: 'subscribe', _profile_id: 'A', _identity: 'u8', type: '4', name: 'VLESS-Spare', server: 's.invalid', port: '443', xray_uuid: 'u8-secret'})
	};
	const ve20 = makeVerifiedEpochAndEvidence(kv20, 12);
	const st20 = Editor.createNodeEditorStore({edition: 'full', kv: kv20, loadedKv: kv20, loadedEvidence: ve20.evidence, epoch: ve20.epoch});
	st20.openEdit('A:u2');
	st20.setProtocol(7);
	st20.setField('tuic_json', JSON.stringify({relay: {server: 't.invalid:443'}}));
	const val20 = st20.validate();
	assert.equal(val20.ok, false);
	assert.ok(val20.errors.some(e => e.code === 'CAPABILITY_LOSS'), 'S106-20: VLESS -> TUIC on active shunt node must fail with CAPABILITY_LOSS');
	assert.equal(val20.impactPrecheck.hasCapabilityLoss, true);
	assert.ok(val20.impactPrecheck.losses.length >= 1);

	// Without loadedEvidence -> NEVER fabricates verified loaded!
	const stNoEv = Editor.createNodeEditorStore({edition: 'full', kv: kv20});
	stNoEv.openEdit('A:u2');
	stNoEv.setProtocol(5);
	stNoEv.setField('trojan_uuid', 'tr-pw');
	const pvNoEv = stNoEv.previewCommit();
	assert.equal(pvNoEv.impactPrecheck.loadedUnknown, true, 'missing loadedEvidence must honestly report loadedUnknown');
	assert.equal(pvNoEv.impactPrecheck.allowed, false);

	// S106-13: Active Full-only nodes (6/7/9) on edition change to Lite -> ACTIVE_UNSUPPORTED, ZERO nodes[0] fallback!
	const kv13 = {
		fss_data_schema: '2', ss_basic_mode: '2',
		fss_node_current: '6', fss_node_current_identity: 'u6',
		fss_node_order: '2,6,7,9',
		fss_node_2: b64Json({_id: '2', _identity: 'u2', type: '4', name: 'First-VLESS', server: 'v.invalid', port: '443', xray_uuid: 'u2'}),
		fss_node_6: b64Json({_id: '6', _identity: 'u6', type: '6', name: 'Active-Naive', naive_server: 'n.invalid', naive_port: '443', naive_user: 'u', naive_pass: 'p'}),
		fss_node_7: b64Json({_id: '7', _identity: 'u7', type: '7', name: 'Dormant-TUIC', tuic_json: JSON.stringify({relay: {server: 't.invalid:443'}})}),
		fss_node_9: b64Json({_id: '9', _identity: 'u9', type: '9', name: 'Dormant-AnyTLS', anytls_server: 'a.invalid', anytls_port: '443', anytls_pass: 'p'})
	};
	const ve13 = makeVerifiedEpochAndEvidence(kv13, 12);
	const st13 = Editor.createNodeEditorStore({edition: 'full', kv: kv13, loadedKv: kv13, loadedEvidence: ve13.evidence, epoch: ve13.epoch});
	const ed13 = st13.evaluateEditionChange('lite');
	assert.equal(ed13.allowed, false);
	assert.equal(ed13.hasActiveUnsupported, true, 'S106-13 active Full-only node blocked with ACTIVE_UNSUPPORTED');
	assert.equal(ed13.useFirstNodeFallback, false);

	// S106-14: Inactive Full-only nodes (6/7/9) with no active refs -> quarantined in Lite (3 isolated, never deleted!)
	const kv14 = Object.assign({}, kv13, {fss_node_current: '2', fss_node_current_identity: 'u2'});
	const ve14 = makeVerifiedEpochAndEvidence(kv14, 12);
	const st14 = Editor.createNodeEditorStore({edition: 'full', kv: kv14, loadedKv: kv14, loadedEvidence: ve14.evidence, epoch: ve14.epoch});
	const ed14 = st14.evaluateEditionChange('lite');
	assert.equal(ed14.allowed, true);
	assert.equal(ed14.quarantined.length, 3, 'S106-14: 3 inactive Full-only nodes quarantined, zero deleted');

	// Opening same backup in Lite preserves all 3 Full-only nodes & allows editing unrelated Lite node #2!
	const stLite = Editor.createNodeEditorStore({edition: 'lite', kv: kv14});
	assert.equal(stLite.getViewModel().nodes.length, 4, 'Lite keeps all 3 Full-only dormant nodes without loss');
	assert.equal(stLite.getViewModel().fullOnlyDormantCount, 3);
	stLite.openEdit('local:u2');
	stLite.setField('name', 'Lite-Edited-OK');
	assert.equal(stLite.stageToDraft().ok, true, 'dormant Full-only nodes must NOT block unrelated Lite edits');
}

// =========================================================================
// 11. Schema 1 Precedence (fss_data_schema === '1'), Legacy SS without type, & Secret Redaction
// =========================================================================
{
	const kvS1 = {
		fss_data_schema: '1',
		// Stray Schema 2 key that MUST be ignored when fss_data_schema === '1'!
		fss_node_order: '99',
		fss_node_99: b64Json({_id: '99', type: '4', name: 'Stray-S2'}),
		// Legacy SS node without explicit ssconf_basic_type_5
		ssconf_basic_name_5: 'Legacy-SS-5',
		ssconf_basic_server_5: 'ss5.example.invalid',
		ssconf_basic_port_5: '8388',
		ssconf_basic_method_5: 'aes-256-gcm',
		ssconf_basic_password_5: b64Str('S1_SECRET_PW_5'),
		ssconf_basic__identity_5: 'subS1:u5',
		ssconf_basic__source_5: 'subscribe',
		ssconf_basic__profile_id_5: 'subS1'
	};
	const stS1 = Editor.createNodeEditorStore({edition: 'full', kv: kvS1});
	assert.equal(stS1.getViewModel().schema, 1, 'explicit fss_data_schema=1 takes precedence');
	assert.equal(stS1.getViewModel().nodes.length, 1);
	assert.equal(stS1.getViewModel().nodes[0].uid, 'subS1:u5');
	assert.equal(stS1.getViewModel().nodes[0].type, 0, 'legacy SS without type defaults to 0');
	const edS1 = stS1.openEdit('subS1:u5');
	assert.equal(edS1.ok, true);
	assert.equal(edS1.decodeAudit.password, 1, 'Schema 1 password decoded once');
	stS1.setField('name', 'Legacy-A');
	assert.equal(stS1.stageToDraft().ok, true);
	stS1.openEdit('subS1:u5');
	assert.equal(stS1.getViewModel().fields.name, 'Legacy-A');
	stS1.setField('name', 'Legacy-B');
	assert.equal(stS1.stageToDraft().stagedCount, 1);
	assert.ok(!JSON.stringify(stS1.getViewModel()).includes('S1_SECRET_PW_5'));

	// Secret redaction covers Bearer tokens, proxy URIs, HTTP URLs, inline JSON secrets
	const red = Editor.sanitizeForLog({
		note: 'Authorization: Bearer tok_998877 https://sub.invalid/k?t=1 vless://u@h:443#n',
		password: 'raw-pw',
		hy2_obfs_pass: 'raw-obfs',
		nested: {xray_publickey: 'raw-pbk', shortId: 'raw-sid', info: 'ok'}
	});
	const redStr = JSON.stringify(red);
	for (const leak of ['tok_998877', 'https://sub.invalid', 'vless://', 'raw-pw', 'raw-obfs', 'raw-pbk', 'raw-sid']) {
		assert.ok(!redStr.includes(leak), 'sanitizeForLog leaked: ' + leak);
	}
}

// =========================================================================
// 12. Round 1 Review Regression Suite (All 8 Clusters)
// =========================================================================
{
	// Cluster 1: Invalid tuic_json secret + URL/Bearer in name/path -> ZERO leak across validate/preview/VM/Drafts!
	const kvSec = {
		fss_data_schema: '2', ss_basic_mode: '2', ss_basic_dns_plan: '1',
		fss_node_order: '2',
		fss_node_2: b64Json({_id: '2', _identity: 'u2', type: '4', name: 'Clean-Node', server: 'v.invalid', port: '443', xray_uuid: 'REAL_UUID_999', xray_network: 'ws', xray_network_path: '/ws'})
	};
	const veSec = makeVerifiedEpochAndEvidence(kvSec, 10);
	const draftSec = Drafts.createDraftSession({schema: 2, kv: kvSec, loadedKv: kvSec, epoch: veSec.epoch, savedRevision: 10, loadedRevision: 10, baseRevision: 10});
	const stSec = Editor.createNodeEditorStore({edition: 'full', kv: kvSec, draftSession: draftSec});

	// Invalid TUIC JSON containing TOP_SECRET_TUIC_PASS_999 -> ZERO characters leak in errors/preview/VM!
	stSec.openAdd(7);
	stSec.setField('name', 'TUIC-Bad');
	stSec.setField('tuic_json', '{"relay":{"password":"TOP_SECRET_TUIC_PASS_999"');
	const vBadTuic = stSec.validate();
	assert.equal(vBadTuic.ok, false);
	assert.equal(vBadTuic.errors[0].code, 'INVALID_JSON');
	const pvBadTuic = stSec.previewCommit();
	const vmBadTuic = stSec.getViewModel();
	const stgBadTuic = stSec.stageToDraft();
	assert.equal(stgBadTuic.ok, false);
	for (const blob of [vBadTuic, pvBadTuic, vmBadTuic, stgBadTuic]) {
		assert.ok(!JSON.stringify(blob).includes('TOP_SECRET_TUIC_PASS_999'), 'invalid TUIC JSON secret must NEVER leak');
	}
	assert.equal(Object.prototype.hasOwnProperty.call(pvBadTuic, '_nextBaselineDoc'), false, 'public previewCommit must never expose _nextBaselineDoc');

	// URL token & Bearer token inside name & xray_network_path -> ZERO leak in preview.diff, VM, and Fss4Drafts!
	stSec.openEdit('local:u2');
	stSec.setField('name', 'https://sub.example.com/api?token=SECRET_URL_TOK');
	stSec.setField('xray_network_path', '/ws?auth=Authorization: Bearer SUPER_BEARER_777');
	const pvUrl = stSec.previewCommit();
	const vmUrl = stSec.getViewModel();
	const stgUrl = stSec.stageToDraft();
	assert.equal(stgUrl.ok, true);
	assert.equal(Object.prototype.hasOwnProperty.call(pvUrl, '_nextBaselineDoc'), false);
	for (const blob of [pvUrl, vmUrl, stgUrl, draftSec.getDiffModel()]) {
		const s = JSON.stringify(blob);
		assert.ok(!s.includes('SECRET_URL_TOK'), 'URL query secret must NEVER leak into diff/VM/Drafts');
		assert.ok(!s.includes('SUPER_BEARER_777'), 'Bearer token must NEVER leak into diff/VM/Drafts');
		assert.ok(!s.includes('REAL_UUID_999'), 'stored UUID must NEVER leak into diff/VM/Drafts');
	}

	// Cluster 2: Preserve untouched hidden compatibility fields on non-alias edit, saveAsCopy, second alias edit, & alpn_h3 toggle!
	const kvHid = {
		fss_data_schema: '2', fss_node_order: '2,3,4',
		fss_node_2: b64Json({_id: '2', _identity: 'u2', type: '0', name: 'SS-Game', server: 'ss.invalid', port: '8388', method: 'aes-256-gcm', password: 'SS_PW', ss_obfs: 'http', ss_obfs_host: 'cdn.invalid', mode: '2'}),
		fss_node_3: b64Json({_id: '3', _source: 'subscribe', _profile_id: 'SubA', _source_scope: 'airport', _identity: 'u3', type: '8', name: 'Sub-Hy2', hy2_server: 'hy2.invalid', hy2_port: '443', hy2_pass: 'HPW', hy2_ai: '1', hy2_hop_interval: '25s', mode: '2'}),
		fss_node_4: b64Json({_id: '4', _identity: 'u4', type: '4', name: 'VL-X', server: 'vl.invalid', port: '443', xray_uuid: 'VU4', xray_network: 'xhttp', xray_network_security: 'tls', xray_network_security_alpn_h3: '1', mode: '2'})
	};
	const stHid = Editor.createNodeEditorStore({edition: 'full', kv: kvHid});
	// 2a. Switching SS to game mode (3) hides ss_obfs/ss_obfs_host in UI but preserves them in stored doc!
	stHid.openEdit('local:u2');
	stHid.setField('mode', '3');
	const pvGame = stHid.previewCommit();
	assert.equal(pvGame.ok, true);
	assert.equal(pvGame.payloadsRedacted.schema2Redacted.fss_node_2.ss_obfs, 'http', 'hidden ss_obfs preserved in game mode');
	assert.equal(pvGame.payloadsRedacted.schema2Redacted.fss_node_2.ss_obfs_host, 'cdn.invalid', 'hidden ss_obfs_host preserved in game mode');

	// 2b. Subscription Hy2 saveAsCopy preserves hy2_hop_interval & hy2_ai while stripping subscription provenance!
	stHid.openEdit('SubA:u3');
	stHid.setField('hy2_server', 'hy2-copy.invalid');
	const stgCopy = stHid.stageToDraft({saveAsCopy: true, migrateRoles: true});
	assert.equal(stgCopy.ok, true);
	const copyDoc = stgCopy.entry.payloadsRedacted.schema2Redacted['fss_node_' + stgCopy.entry.locator];
	assert.equal(copyDoc.hy2_hop_interval, '25s', 'saveAsCopy preserves hy2_hop_interval');
	assert.equal(copyDoc.hy2_ai, '1', 'saveAsCopy preserves hy2_ai');
	assert.equal(copyDoc._profile_id, undefined, 'saveAsCopy strips _profile_id');
	assert.equal(copyDoc._identity, undefined, 'saveAsCopy strips _identity');
	assert.equal(copyDoc._source_scope, undefined, 'saveAsCopy strips _source_scope');
	assert.ok(stHid.getViewModel().notice.text.includes('已勾选迁移已有用途') && !stHid.getViewModel().notice.text.includes('原有用途未迁移'), 'migrateRoles=true notice matches option');

	// 2c. Second alias-only edit on top of staged edit merges onto latest staged doc!
	stHid.openEdit('local:u2');
	stHid.setField('server', 'ss-stage1.invalid');
	assert.equal(stHid.stageToDraft().ok, true);
	stHid.openEdit('local:u2');
	assert.equal(stHid.getViewModel().fields.server, 'ss-stage1.invalid');
	stHid.setField('name', 'SS-Stage2-Alias');
	const stgAlias2 = stHid.stageToDraft();
	assert.equal(stgAlias2.ok, true);
	assert.equal(stgAlias2.entry.diff.aliasOnly, true);
	assert.ok(stgAlias2.entry.payloadsRedacted.changedKeysSchema1.includes('ssconf_basic_server_2'));
	assert.ok(stgAlias2.entry.payloadsRedacted.changedKeysSchema1.includes('ssconf_basic_name_2'));
	assert.equal(stgAlias2.entry.payloadsRedacted.schema2Redacted.fss_node_2.server, 'ss-stage1.invalid', 'second alias edit keeps staged server');
	assert.equal(stgAlias2.entry.payloadsRedacted.schema2Redacted.fss_node_2.name, 'SS-Stage2-Alias');

	// 2d. Toggling xray_network from xhttp -> ws -> xhttp preserves uncommitted alpn_h3!
	stHid.openEdit('local:u4');
	assert.equal(stHid.getViewModel().fields.xray_network_security_alpn_h3, '1');
	stHid.setField('xray_network', 'ws');
	assert.equal(stHid.getViewModel().fields.xray_network_security_alpn_h3, '1', 'uncommitted alpn_h3 preserved while switching network');
	assert.equal(stHid.validate().ok, true, 'ws does not fail validation on hidden alpn_h3');
	stHid.setField('xray_network', 'xhttp');
	assert.equal(stHid.getViewModel().fields.xray_network_security_alpn_h3, '1', 'alpn_h3 intact after switching back to xhttp');

	// Cluster 3: Genuine Step-3 follow/inherit branch 9th-hop & cycle + _dialer_proxy_unresolved!
	// Chain: 1 -> 2 -> 3 -> 4 -> 5 -> 6 -> 7 (7 hops). Node 8 has NO dialer (1 hop). Node 9 has NO dialer.
	// def:fallback:both follows sys (Node 8) with explicit ss_basic_shunt_default_dialer_node='1' -> 8->1->2->3->4->5->6->7 = 8 hops (valid).
	// Now edit Node 7 to set dialer_proxy='9' -> Node 7's own chain is 2 hops (valid!), Node 1's own chain is 8 hops (valid!),
	// ONLY Step-3 follow branch `def:fallback:both` hits 9 hops (8->1->2->3->4->5->6->7->9)!
	const kvFollow9 = {
		fss_data_schema: '2', ss_basic_mode: '7',
		fss_node_current: '8', fss_node_current_identity: 'u8',
		ss_basic_shunt_default_node: 'FOLLOW',
		ss_basic_shunt_default_dialer_node: '1',
		fss_node_order: '1,2,3,4,5,6,7,8,9'
	};
	for (let i = 1; i <= 9; i++) {
		kvFollow9['fss_node_' + i] = b64Json({
			_id: String(i), _identity: 'u' + i, type: '4', name: 'FHop-' + i,
			server: 'fh' + i + '.invalid', port: '443', xray_uuid: 'fu-' + i,
			_dialer_proxy: (i >= 1 && i <= 6) ? String(i + 1) : ''
		});
	}
	const stFollow9 = Editor.createNodeEditorStore({edition: 'full', kv: kvFollow9});
	stFollow9.openEdit('local:u7');
	stFollow9.setField('dialer_proxy', '9');
	const vf9 = stFollow9.validate();
	assert.equal(vf9.ok, false, 'Step-3 follow branch 9th hop must be blocked');
	assert.equal(vf9.errors[0].code, 'CHAIN_DEPTH');
	assert.equal(vf9.errors[0].branch, 'def:fallback:both', 'must pinpoint follow branch def:fallback:both');
	assert.equal(vf9.errors[0].hopCount, 9);

	// Step-3 follow branch indirect cycle: edit Node 7 -> dialer_proxy='8' (Node 7->8 is 2 hops, Node 1->...->7->8 is 8 hops,
	// ONLY def:fallback:both (landing 8, explicit front 1 -> 2 -> ... -> 7 -> 8) closes a cycle!)
	stFollow9.setField('dialer_proxy', '8');
	const vfCyc = stFollow9.validate();
	assert.equal(vfCyc.ok, false, 'Step-3 follow branch cycle must be blocked');
	assert.equal(vfCyc.errors[0].code, 'CHAIN_CYCLE');
	assert.equal(vfCyc.errors[0].branch, 'def:fallback:both');

	// Step-3 inherit IPv6 rule branch (`video:service:6` with ipv6_mode='inherit' & explicit ipv6_dialer_node_id='1')
	const kvInh9 = Object.assign({}, kvFollow9, {
		ss_basic_shunt_default_node: '8',
		ss_basic_shunt_default_dialer_node: '',
		ss_basic_shunt_rules: b64Json([{id: 'video', enabled: '1', target_node_id: '8', target_node_identity: 'u8', ipv6_mode: 'inherit', ipv6_dialer_node_id: '1'}])
	});
	const stInh9 = Editor.createNodeEditorStore({edition: 'full', kv: kvInh9});
	stInh9.openEdit('local:u7');
	stInh9.setField('dialer_proxy', '9');
	const vi9 = stInh9.validate();
	assert.equal(vi9.ok, false, 'Step-3 inherit IPv6 branch 9th hop must be blocked');
	assert.equal(vi9.errors[0].code, 'CHAIN_DEPTH');
	assert.equal(vi9.errors[0].branch, 'video:service:6', 'must pinpoint inherit IPv6 branch video:service:6');

	// _dialer_proxy_unresolved flagged explicitly with FRONT_UNRESOLVED (never silently direct!)
	const kvUnres = {
		fss_data_schema: '2', fss_node_order: '1,2',
		fss_node_1: b64Json({_id: '1', _identity: 'u1', type: '4', name: 'Land-1', server: 'l1.invalid', port: '443', xray_uuid: 'u1'}),
		fss_node_2: b64Json({_id: '2', _identity: 'u2', type: '4', name: 'Up-Broken', server: 'u2.invalid', port: '443', xray_uuid: 'u2', _dialer_proxy_unresolved: '1', _dialer_proxy_name: 'MissingFront'})
	};
	const stUnres = Editor.createNodeEditorStore({edition: 'full', kv: kvUnres});
	stUnres.openEdit('local:u1');
	stUnres.setField('dialer_proxy', '2');
	const vUnres = stUnres.validate();
	assert.equal(vUnres.ok, false);
	assert.equal(vUnres.errors[0].code, 'FRONT_UNRESOLVED');
	assert.equal(vUnres.errors[0].nodeUid, 'local:u2');

	// Cluster 4: resolveNodeUid identity mismatch (including found.identity === null) & IPv6/WebRTC ref fidelity!
	const kvMis = {
		fss_data_schema: '2', ss_basic_mode: '2',
		fss_node_current: '2', fss_node_current_identity: 'expected_u2',
		ss_basic_proxy_ipv6: '1', ss_basic_proxy_ipv6_outbound: 'follow', ss_basic_proxy_ipv6_node: '2',
		ss_basic_block_webrtc: '1', ss_basic_block_webrtc_action: 'proxy', ss_basic_block_webrtc_ipv6: '1', ss_basic_block_webrtc_node: '',
		fss_node_order: '2',
		fss_node_2: b64Json({_id: '2', type: '4', name: 'Unidentified-Occupant', server: 'x.invalid', port: '443', xray_uuid: 'ux'})
	};
	const pMis = Editor.parseStoredNodes(kvMis, {edition: 'full'});
	const vMis = Editor.buildRefsViewFromKv(kvMis, pMis);
	const sysRefMis = vMis.refs.find(r => r.owner === 'sys' && r.role === 'system');
	assert.ok(sysRefMis.uid && sysRefMis.uid.startsWith('mismatch:'), 'non-empty expectedIdent against null identity must fail closed with mismatch sentinel');
	const planMis = Refs.computeRefsPlanModel({
		req: {snapshotId: 'S0', epoch: {bootId: 'B1', wanEpoch: 1, runEpoch: 1, savedRevision: 1, loadedRevision: 1, resourceDigest: 'r', capabilityDigest: 'c'}, op: 'subscription.refresh', subjects: ['local']},
		saved: vMis, loaded: {kvProvided: false, view: null, evidence: null, kvDigest: null},
		edition: 'full', anytlsUdp: '0', sim: {refreshResult: {status: 'unchanged', profile: 'local'}}
	});
	assert.ok(planMis.impacts.some(im => im.reason === 'IDENTITY_MISMATCH' || im.status === 'ambiguous') || planMis.issues.some(is => is.code === 'IDENTITY_MISMATCH'),
		'Fss4Refs must fail closed on mismatch sentinel rather than silently accepting wrong occupant');

	// IPv6 outbound='follow' -> active:false; outbound='node' -> active:true; WebRTC emits BOTH family 4 & 6 when ipv6+webrtc_ipv6 enabled!
	const ipv6RefFollow = vMis.refs.find(r => r.owner === 'sys' && r.role === 'ipv6');
	assert.equal(ipv6RefFollow.active, false, 'ss_basic_proxy_ipv6_outbound=follow must mark ipv6 node ref inactive');
	assert.ok(vMis.refs.some(r => r.owner === 'rtc' && r.role === 'webrtc' && r.family === '4'), 'rtc IPv4 emitted');
	assert.ok(vMis.refs.some(r => r.owner === 'rtc' && r.role === 'webrtc' && r.family === '6'), 'rtc IPv6 emitted when ipv6+webrtc_ipv6=1');

	const kvV6Node = Object.assign({}, kvMis, {ss_basic_proxy_ipv6_outbound: 'node', ss_basic_block_webrtc_ipv6: '0'});
	const vV6Node = Editor.buildRefsViewFromKv(kvV6Node, Editor.parseStoredNodes(kvV6Node, {edition: 'full'}));
	assert.equal(vV6Node.refs.find(r => r.owner === 'sys' && r.role === 'ipv6').active, true, 'outbound=node marks ipv6 node ref active');
	assert.equal(vV6Node.refs.some(r => r.owner === 'rtc' && r.role === 'webrtc' && r.family === '6'), false, 'rtc IPv6 omitted when webrtc_ipv6=0');

	// Cluster 5: XHTTP security==='none' -> verifyCert === false / 'not_applicable' (both form & JSON main/downlink!)
	const xNoneForm = Editor.inspectXhttpChannels({type: '4', xray_network: 'xhttp', xray_network_security: 'none', server: 'plain.invalid'});
	assert.equal(xNoneForm.main.verifyCert, false);
	assert.equal(xNoneForm.main.verifyCertStatus, 'not_applicable');
	const xNoneJson = Editor.inspectXhttpChannels({type: '4', xray_use_json: '1'}, JSON.stringify({
		outbounds: [{
			protocol: 'vless',
			settings: {vnext: [{address: 'p.invalid', port: 80, users: [{id: 'u1'}]}]},
			streamSettings: {
				network: 'xhttp', security: 'none',
				xhttpSettings: {mode: 'auto', extra: {downloadSettings: {network: 'xhttp', security: 'none'}}}
			}
		}]
	}));
	assert.equal(xNoneJson.main.verifyCert, false);
	assert.equal(xNoneJson.main.verifyCertStatus, 'not_applicable');
	assert.equal(xNoneJson.downlink.verifyCert, false);
	assert.equal(xNoneJson.downlink.verifyCertStatus, 'not_applicable');

	// Round 2 Review Fixes (Items 3 & 4): VLESS alpn_{h3,h2,http} & xray_flow submit normalization + isDirty()===false right after stageToDraft!
	const kvVlessNorm = {
		fss_data_schema: '2', fss_node_order: '10,11',
		fss_node_10: b64Json({
			_id: '10', _identity: 'u10', type: '4', xray_prot: 'vless', name: 'VL-XHTTP-H3',
			server: 'xh.invalid', port: '443', xray_uuid: 'UUID_10',
			xray_network: 'xhttp', xray_xhttp_mode: 'stream-one', xray_network_security: 'tls',
			xray_network_security_sni: 'xh.invalid', xray_network_security_alpn_h3: '1', mode: '2'
		}),
		fss_node_11: b64Json({
			_id: '11', _identity: 'u11', type: '4', xray_prot: 'vless', name: 'VL-TCP-Vision',
			server: 'tv.invalid', port: '443', xray_uuid: 'UUID_11',
			xray_network: 'tcp', xray_network_security: 'tls', xray_network_security_sni: 'tv.invalid',
			xray_flow: 'xtls-rprx-vision', xray_network_security_alpn_h2: '1', mode: '2'
		})
	};
	const stVn = Editor.createNodeEditorStore({edition: 'full', kv: kvVlessNorm});

	// 1) xhttp+h3 -> ws+h2: clears alpn_h3 to '' in BOTH Schema 1 diff & Schema 2 payload AND leaves isDirty()===false!
	stVn.openEdit('local:u10');
	stVn.setField('xray_network', 'ws');
	stVn.setField('xray_network_security_alpn_h2', '1');
	const stgXh = stVn.stageToDraft();
	assert.equal(stgXh.ok, true);
	assert.equal(stgXh.entry.payloadsRedacted.schema2Redacted.fss_node_10.xray_network_security_alpn_h3, '', 'ws submit must clear stale alpn_h3 in Schema 2');
	assert.equal(stgXh.entry.payloadsRedacted.schema2Redacted.fss_node_10.xray_network_security_alpn_h2, '1');
	assert.equal(stgXh.entry.payloadsRedacted.schema1DiffRedacted.ssconf_basic_xray_network_security_alpn_h3_10, '', 'ws submit must emit cleared alpn_h3 in Schema 1 diff');
	assert.equal(stgXh.entry.payloadsRedacted.schema1DiffRedacted.ssconf_basic_xray_network_security_alpn_h2_10, '1');
	assert.equal(stVn.isDirty(), false, 'isDirty() must be false immediately after stageToDraft (xhttp+h3 -> ws+h2)');

	// Also test xhttp+h3 -> ws WITHOUT touching alpn_h2 -> alpn_h3 cleared AND isDirty()===false!
	const stVnOnlyNet = Editor.createNodeEditorStore({edition: 'full', kv: kvVlessNorm});
	stVnOnlyNet.openEdit('local:u10');
	stVnOnlyNet.setField('xray_network', 'ws');
	const stgOnlyNet = stVnOnlyNet.stageToDraft();
	assert.equal(stgOnlyNet.ok, true);
	assert.equal(stgOnlyNet.entry.payloadsRedacted.schema2Redacted.fss_node_10.xray_network_security_alpn_h3, '');
	assert.equal(stgOnlyNet.entry.payloadsRedacted.schema1DiffRedacted.ssconf_basic_xray_network_security_alpn_h3_10, '');
	assert.equal(stVnOnlyNet.isDirty(), false, 'isDirty() must be false right after stageToDraft (xhttp+h3 -> ws)');

	// 2) tcp+tls+vision -> ws+tls: clears xray_flow to '' in BOTH Schema 1 diff & Schema 2 payload AND leaves isDirty()===false!
	stVn.openEdit('local:u11');
	stVn.setField('xray_network', 'ws');
	const stgFlow = stVn.stageToDraft();
	assert.equal(stgFlow.ok, true);
	assert.equal(stgFlow.entry.payloadsRedacted.schema2Redacted.fss_node_11.xray_flow, '', 'ws+tls submit must clear stale xray_flow in Schema 2');
	assert.equal(stgFlow.entry.payloadsRedacted.schema1DiffRedacted.ssconf_basic_xray_flow_11, '', 'ws+tls submit must emit cleared xray_flow in Schema 1 diff');
	assert.equal(stVn.isDirty(), false, 'isDirty() must be false immediately after stageToDraft (tcp+vision -> ws)');

	// 3) tls+h2 -> none: clears alpn_h2 to '' in BOTH Schema 1 diff & Schema 2 payload AND leaves isDirty()===false!
	stVn.setField('xray_network_security', 'none');
	const stgNoTls = stVn.stageToDraft();
	assert.equal(stgNoTls.ok, true);
	assert.equal(stgNoTls.entry.payloadsRedacted.schema2Redacted.fss_node_11.xray_network_security_alpn_h2, '');
	assert.equal(stgNoTls.entry.payloadsRedacted.schema1DiffRedacted.ssconf_basic_xray_network_security_alpn_h2_11, '');
	assert.equal(stVn.isDirty(), false, 'isDirty() must be false immediately after stageToDraft (tls+h2 -> none)');

	// 4) vm.notFoundTarget sanitizes embedded URL tokens / secrets!
	stVn.openEdit('https://sub.example.com/api?token=NOTFOUND_SECRET_123');
	assert.ok(!JSON.stringify(stVn.getViewModel()).includes('NOTFOUND_SECRET_123'), 'notFoundTarget must be redacted in ViewModel');
}

console.log('tests/fss4_node_editor.js: all checks passed');

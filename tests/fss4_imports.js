#!/usr/bin/env node
/* Unit + Real Integration Tests for Issue #99 (fancyss/res/fss4-imports.js).
 * Covers:
 * - Pure ES5 static hygiene & 9-item 3.6.10 parity catalog
 * - All 10 URI schemes + Base64 bundle + exact single-pass RFC 3986 decoding (zero double-decoding)
 * - URI & Clash/Mihomo YAML credential round-trip (+, %, :, %3D, %253D, spaces, quotes, %zz) + zero secret leaks
 * - Real #96 Fss4NodeEditor integration (HY2 port ranges, SS HTTP/TLS obfs, XHTTP downlink, TLS/cert policy, Lite gating)
 * - Real #106 Fss4Refs & #82 Fss4Drafts integration (identity dedup, role preservation, untouched drafts)
 * - Unified local file picker/drop pipeline, 4 MiB exact boundary & 4 MiB + 1 rejection, same-file re-selection,
 *   and generation + SHA-256 file-replacement guard
 * - Source tab switching without discarding or submitting previous input
 * - Real #98 Fss4Subscribe ssLinks profile handoff: pre-login confirm, wrong password, timeout,
 *   login-ok + sync-failed split state & retry-sync-only without password, duplicate-click guard,
 *   URL change preserving manual #98 schedule/filter edits, account switch & stale late-response discard
 * - First-time import (#85 #welcome return + exit keeps service stopped) vs existing multi-node return
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const IMP_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-imports.js');
const IMP_SRC = fs.readFileSync(IMP_PATH, 'utf8');

const Imports = require(IMP_PATH);
const NodeEditor = require(path.join(ROOT, 'fancyss', 'res', 'fss4-node-editor.js'));
const Subscribe = require(path.join(ROOT, 'fancyss', 'res', 'fss4-subscribe.js'));
const Refs = require(path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js'));
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));

function b64(s) { return Buffer.from(String(s), 'utf8').toString('base64'); }
function b64Json(o) { return b64(JSON.stringify(o)); }

let passed = 0;
function test(name, fn) {
	fn();
	passed += 1;
	console.log('PASS:', name);
}

/* 1. Pure ES5, Zero innerHTML / Web Storage, LF-only, 9-Item 3.6.10 Catalog */
test('1. Pure ES5 hygiene, zero innerHTML/storage, LF-only, 9-item 3.6.10 parity', () => {
	assert.equal(IMP_SRC.includes('\r\n'), false, 'fss4-imports.js must use LF line endings');
	const stripped = IMP_SRC.replace(/\/\*[\s\S]*?\*\//g, '').replace(/'(?:\\.|[^'\\])*'/g, "''").replace(/"(?:\\.|[^"\\])*"/g, '""');
	for (const re of [
		/\blet\s+[A-Za-z_$]/,
		/\bconst\s+[A-Za-z_$]/,
		/=>/,
		/`/,
		/\bObject\.assign\b/,
		/\bArray\.from\b/,
		/\.startsWith\s*\(/,
		/\.endsWith\s*\(/,
		/\.includes\s*\(/,
		/\.find\s*\(/,
		/\.innerHTML\b/,
		/\.outerHTML\b/,
		/insertAdjacentHTML/,
		/document\.write\b/,
		/\blocalStorage\b/,
		/\bsessionStorage\b/,
		/dummy_script/
	]) {
		assert.equal(re.test(stripped), false, 'forbidden ES6/unsafe pattern in fss4-imports.js: ' + re);
	}
	assert.equal(Imports.MAX_FILE_BYTES, 4194304);
	assert.equal(Imports.LEGACY_CONTROLS_9.length, 9);
	const ids = Imports.LEGACY_CONTROLS_9.map(x => x.id);
	for (const reqId of [
		'submgr_uri_input', 'submgr_yaml_file', 'sslinks_login_email', 'sslinks_login_password',
		'sslinks_sync_profile', 'submit_subscription_uri_from_manager', 'submit_subscription_yaml_from_manager',
		'submit_sslinks_login', 'show_sslinks_login_form'
	]) {
		assert.ok(ids.includes(reqId), 'missing 3.6.10 parity anchor: ' + reqId);
	}
});

/* 2. Exact Single-Pass URI Credential Decoding (Full Parity with test_uri_credentials_decode.py) */
test('2. Exact single-pass URI credential decode & zero double-decoding across all edge cases', () => {
	const b64Ss2022 = b64('2022-blake3-aes-128-gcm:foo+bar/baz==:qux==');
	const b64Ss2022Pct = b64Ss2022.replace(/=+$/, m => '%3D'.repeat(m.length));
	const b64Lit = b64('aes-256-gcm:raw+a%3Dpass%25');
	const b64AtPass = b64('aes-256-gcm:a@b');
	const b64HashPass = b64('aes-256-gcm:a#b');
	const b64Legacy = b64('aes-256-gcm:leg+a%3D1@1.2.3.4:8388');
	const b64LegacyAtRemark = b64('aes-256-gcm:pass@s.example.com:8443#team@home');
	const b64EndpointRemark = b64('aes-256-gcm:a@b#c@s.example.com:8443#user@eu.example.com:9443');
	const b64LegacyBoth = b64('aes-256-gcm:a#b@c@[2001:db8::1]:8443#team@home');

	const lines = [
		'ss://2022-blake3-aes-128-gcm:a+b%2Bc%3Dd%3Ae%40f%25g%253Dh%20i%zz@1.2.3.4:443#SS2022-Plain',
		'ss://2022-blake3-aes-256-gcm%3AkeyA%3D%3D%3AkeyB%3D%3D@1.2.3.4:443#SS2022-Colon',
		'ss://2022-blake3-aes-256-gcm%3AkeyA%3D%3D:keyB%3D%3D@1.2.3.4:443#SS2022-MixedSep',
		`ss://${b64Ss2022Pct}@1.2.3.4:443#SS2022-B64`,
		`ss://${b64Lit}@1.2.3.4:443#SS-Lit`,
		`ss://${b64AtPass}@1.2.3.4:443#SS-B64-At`,
		`ss://${b64HashPass}@1.2.3.4:443#SS-B64-Hash`,
		`ss://${b64Legacy}#SS-Legacy`,
		`ss://${b64LegacyAtRemark}`,
		`ss://${b64EndpointRemark}`,
		`ss://${b64EndpointRemark}#Outer`,
		`ss://${b64LegacyBoth}#SS-Legacy-Both`,
		'trojan://p+1%2B2%3D3%3A4%405%256%253D7%208%zz@t.example.com:443?sni=t.example.com#Trojan-Pct',
		'naive+https://%20u%40%3A+%2541%20:%20p%3A%40%2B%253D%20%zz@[2001:db8::1]:8443/#Naive-H',
		'naive+quic://%20u%40%3A+%2541%20:%20p%3A%40%2B%253D%20%zz@[2001:db8::1]:8443/#Naive-Q'
	];

	const byName = {};
	for (const ln of lines) {
		const p = Imports.parseSingleUriLine(ln);
		assert.equal(p.ok, true, 'failed to parse: ' + ln);
		byName[p.node.name] = p;
	}

	assert.equal(byName['SS2022-Plain'].node.method, '2022-blake3-aes-128-gcm');
	assert.equal(byName['SS2022-Plain'].node.password, 'a+b+c=d:e@f%g%3Dh i%zz');
	assert.equal(byName['SS2022-Plain'].fieldEncodings.password.decodePasses, 1);

	assert.equal(byName['SS2022-Colon'].node.method, '2022-blake3-aes-256-gcm');
	assert.equal(byName['SS2022-Colon'].node.password, 'keyA==:keyB==');
	assert.equal(byName['SS2022-MixedSep'].node.method, '2022-blake3-aes-256-gcm');
	assert.equal(byName['SS2022-MixedSep'].node.password, 'keyA==:keyB==');
	assert.equal(byName['SS2022-B64'].node.password, 'foo+bar/baz==:qux==');
	assert.equal(byName['SS-Lit'].node.password, 'raw+a%3Dpass%25');
	assert.equal(byName['SS-B64-At'].node.server, '1.2.3.4');
	assert.equal(byName['SS-B64-At'].node.password, 'a@b');
	assert.equal(byName['SS-B64-Hash'].node.password, 'a#b');
	assert.equal(byName['SS-Legacy'].node.password, 'leg+a%3D1');
	assert.equal(byName['SS-Legacy'].node.port, '8388');
	assert.equal(byName['team@home'].node.server, 's.example.com');
	assert.equal(byName['team@home'].node.password, 'pass');
	assert.equal(byName['user@eu.example.com:9443'].node.password, 'a@b#c');
	assert.equal(byName['Outer'].node.password, 'a@b#c');
	assert.equal(byName['SS-Legacy-Both'].node.server, '2001:db8::1');
	assert.equal(byName['SS-Legacy-Both'].node.password, 'a#b@c');
	assert.equal(byName['Trojan-Pct'].node.trojan_uuid, 'p+1+2=3:4@5%6%3D7 8%zz');
	assert.equal(byName['Naive-H'].node.naive_prot, 'https');
	assert.equal(byName['Naive-H'].node.naive_user, ' u@:+%41 ');
	assert.equal(byName['Naive-H'].node.naive_pass, ' p:@+%3D %zz');
	assert.equal(byName['Naive-H'].node.naive_server, '2001:db8::1');
	assert.equal(byName['Naive-Q'].node.naive_prot, 'quic');
	assert.equal(byName['Naive-Q'].node.naive_pass, ' p:@+%3D %zz');
});

/* 3. All 10 Protocol Families + Base64 Bundle + URI & YAML Round-Trip + Zero Secret Leakage */
test('3. All 10 protocol families, Base64 bundle, URI & YAML round-trip, and redaction', () => {
	const vmessJson = b64Json({v: '2', ps: 'VMess-Node', add: 'vm.example.com', port: '443', id: '11111111-2222-3333-4444-555555555555', aid: '0', scy: 'auto', net: 'ws', path: '/vm', tls: 'tls', sni: 'vm.example.com'});
	const ssrPayload = b64(`ssr.example.com:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:${b64('SsrPass+1%3D:ok')}/?remarks=${b64('SSR-Node')}`);
	const xhttpExtra = JSON.stringify({
		downloadSettings: {
			address: 'dl.example.com',
			port: 443,
			network: 'xhttp',
			security: 'tls',
			tlsSettings: {serverName: 'dl.example.com', alpn: ['h2']}
		}
	});
	const allTen = [
		'ss://2022-blake3-aes-128-gcm:SS2022+Key%3D%253D:Part2@ss.example.com:443?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-HTTP',
		`ssr://${ssrPayload}`,
		`vmess://${vmessJson}`,
		`vless://22222222-3333-4444-5555-666666666666@vl.example.com:443?type=xhttp&mode=packet-up&host=vl.example.com&path=%2Fxhttp&security=tls&sni=vl.example.com&alpn=h3&extra=${encodeURIComponent(xhttpExtra)}#VLESS-XHTTP`,
		'trojan://Trj+Pass%253D:1%402@tr.example.com:443?sni=tr.example.com#Trojan-1',
		'hy2://Hy2+Pass%253D:3@hy.example.com:443?mport=443,20000-20010&obfs=salamander&obfs-password=Obfs+Sec%253D&sni=hy.example.com#HY2-Hop',
		'hysteria2://Hy2B+Pass%3A4@hy2.example.com:8443?sni=hy2.example.com#HY2-Scheme2',
		'tuic://33333333-4444-5555-6666-777777777777:Tuic+Pass%253D@tuic.example.com:443?sni=tuic.example.com&alpn=h3#TUIC-1',
		'naive+https://u%401+a:Naive+Pass%253D:x@nv.example.com:443#Naive-HTTPS',
		'naive+quic://u%402+b:NaiveQ+Pass%253D:y@nvq.example.com:443#Naive-QUIC',
		'anytls://Any+Pass%253D:z@any.example.com:443?sni=any.example.com#AnyTLS-1'
	];

	const centerFull = Imports.createImportsCenter({edition: 'full', serviceRunning: false});
	const res = centerFull.parseUriInput(allTen.join('\n'));
	assert.equal(res.ok, true);
	assert.equal(res.summary.total, 11);
	assert.equal(res.summary.added, 11);
	assert.equal(res.fourCategoryCounts.acceptable, 11);

	/* Verify Base64 link bundle parsing marks sourceFormat explicitly */
	const bundleRes = Imports.parseUriBlock(b64(allTen.slice(0, 3).join('\n')), {edition: 'full'});
	assert.equal(bundleRes.sourceFormat, 'uri_base64_bundle');
	assert.equal(bundleRes.summary.added, 3);

	/* Round-trip: confirm into center, export back to URI and Clash YAML, re-parse and verify exact special chars! */
	const conf = centerFull.confirmImport({source: 'uri', planId: res.planId, inputGeneration: res.inputGeneration, inputDigest: res.inputDigest});
	assert.equal(conf.ok, true);
	assert.equal(conf.importedCount, 11);
	assert.equal(conf.profilesCreated, 0, 'one-off URI import MUST NOT create a subscription profile');

	const rawNodes = [];
	for (let loc = 1; loc <= 11; loc++) rawNodes.push(centerFull.getRawSavedNodeForTest(loc));
	const ssNode = rawNodes.find(n => n.name === 'SS-HTTP');
	const trjNode = rawNodes.find(n => n.name === 'Trojan-1');
	const nvNode = rawNodes.find(n => n.name === 'Naive-HTTPS');
	const hyNode = rawNodes.find(n => n.name === 'HY2-Hop');
	assert.equal(ssNode.password, 'SS2022+Key=%3D:Part2');
	assert.equal(trjNode.trojan_uuid, 'Trj+Pass%3D:1@2');
	assert.equal(nvNode.naive_pass, 'Naive+Pass%3D:x');
	assert.equal(hyNode.hy2_port, '443,20000-20010');
	assert.equal(hyNode.hy2_pass, 'Hy2+Pass%3D:3');
	assert.equal(hyNode.hy2_obfs_pass, 'Obfs+Sec%3D');

	/* URI round-trip */
	for (const orig of [ssNode, trjNode, nvNode, hyNode]) {
		const reUri = Imports.buildShareUriForNode(orig);
		const reparsed = Imports.parseSingleUriLine(reUri);
		assert.equal(reparsed.ok, true);
		if (orig.type === 0) assert.equal(reparsed.node.password, orig.password);
		if (orig.type === 5) assert.equal(reparsed.node.trojan_uuid, orig.trojan_uuid);
		if (orig.type === 6) {
			assert.equal(reparsed.node.naive_user, orig.naive_user);
			assert.equal(reparsed.node.naive_pass, orig.naive_pass);
		}
		if (orig.type === 8) {
			assert.equal(reparsed.node.hy2_pass, orig.hy2_pass);
			assert.equal(reparsed.node.hy2_obfs_pass, orig.hy2_obfs_pass);
			assert.equal(NodeEditor.normalizeHy2PortSpec(reparsed.node.hy2_port).normalized, orig.hy2_port);
		}
	}

	/* YAML round-trip (zero percent-decoding of literal %2B/%3D/%253D!) via center confirm -> getRawSavedNodeForTest */
	const yamlSynthetic = Imports.buildClashYamlForNodes([
		{type: 0, name: 'Y-SS', server: 's.example.com', port: '443', method: '2022-blake3-aes-128-gcm', password: 'a+b%2B%3D%253D:c'},
		{type: 5, name: 'Y-Trojan', server: 't.example.com', port: '443', trojan_uuid: 'p+1%40%3A%253D'},
		{type: 6, name: 'Y-Naive', naive_prot: 'https', naive_server: 'n.example.com', naive_port: '443', naive_user: ' u+1%3A ', naive_pass: ' p+2%253D '},
		{type: 8, name: 'Y-HY2', hy2_server: 'h.example.com', hy2_port: '443,30000-30020', hy2_pass: 'Hy+2%3D:p', hy2_obfs: '1', hy2_obfs_pass: 'Ob+f%25'}
	]);
	/* Cluster 2: Public parseLocalFile & parseUriBlock MUST strip _node/_secrets and redact raw credentials! */
	const yPub = Imports.parseLocalFile({name: 'roundtrip.yaml', size: Imports.utf8ByteLength(yamlSynthetic), content: yamlSynthetic}, {edition: 'full'});
	assert.equal(yPub.ok, true);
	assert.equal(yPub.summary.added, 4);
	assert.equal(yPub._secrets, undefined, 'public parseLocalFile must strip _secrets');
	assert.equal(yPub.rows[0]._node, undefined, 'public parseLocalFile must strip _node');
	const yPubDump = JSON.stringify(yPub);
	for (const sec of ['a+b%2B%3D%253D:c', 'p+1%40%3A%253D', ' p+2%253D ', 'Hy+2%3D:p', 'Ob+f%25']) {
		assert.equal(yPubDump.includes(sec), false, 'public parseLocalFile leaked credential: ' + sec);
	}
	const uPub = Imports.parseUriBlock(allTen.join('\n'), {edition: 'full'});
	assert.equal(uPub._secrets, undefined, 'public parseUriBlock must strip _secrets');
	assert.equal(uPub.rows[0]._node, undefined, 'public parseUriBlock must strip _node');
	assert.equal(JSON.stringify(uPub).includes('SS2022+Key=%3D:Part2'), false, 'public parseUriBlock leaked credential');

	const yamlCenter = Imports.createImportsCenter({edition: 'full', serviceRunning: false});
	const yIng = yamlCenter.ingestFile({name: 'roundtrip.yaml', size: Imports.utf8ByteLength(yamlSynthetic), content: yamlSynthetic}, {via: 'picker'});
	assert.equal(yIng.ok, true);
	assert.equal(yIng.rows[0].fieldEncodings.password.decodePasses, 0);
	const yConf = yamlCenter.confirmImport({source: 'file', planId: yIng.planId, inputGeneration: yIng.inputGeneration, inputDigest: yIng.inputDigest});
	assert.equal(yConf.ok, true);
	assert.equal(yamlCenter.getRawSavedNodeForTest(1).password, 'a+b%2B%3D%253D:c');
	assert.equal(yamlCenter.getRawSavedNodeForTest(2).trojan_uuid, 'p+1%40%3A%253D');
	assert.equal(yamlCenter.getRawSavedNodeForTest(3).naive_pass, ' p+2%253D ');
	assert.equal(yamlCenter.getRawSavedNodeForTest(4).hy2_port, '443,30000-30020');

	/* Redaction guarantee across VM, logs, parse output, and confirm result */
	const serialized = JSON.stringify({
		parseRes: res,
		confirmRes: conf,
		vm: centerFull.getViewModel(),
		logs: centerFull.getLogs(),
		savedNodes: centerFull.getSavedNodes()
	});
	for (const secret of [
		'SS2022+Key=%3D:Part2', 'SsrPass+1%3D:ok', '11111111-2222-3333-4444-555555555555',
		'22222222-3333-4444-5555-666666666666', 'Trj+Pass%3D:1@2', 'Hy2+Pass%3D:3',
		'Obfs+Sec%3D', '33333333-4444-5555-6666-777777777777', 'Tuic+Pass%3D',
		'Naive+Pass%3D:x', 'Any+Pass%3D:z', 'ss://', 'trojan://', 'hy2://'
	]) {
		assert.equal(serialized.includes(secret), false, 'raw secret leaked into output: ' + secret);
	}
});

/* 4. Lite Mixed Import (HY2 Port Range, SS HTTP/TLS, XHTTP Downlink, Full-Only, Duplicate, Invalid) */
test('4. Lite mixed import: exact counts, per-row reasons, cancel=0 writes, valid-only confirm, zero profiles', () => {
	const existingCenter = Imports.createImportsCenter({
		edition: 'lite',
		serviceRunning: false,
		kv: {
			fss_data_schema: '2',
			ss_basic_enable: '0',
			fss_node_1: b64Json({_id: '1', type: '0', name: 'Existing-SS', server: 'dup.example.com', port: '8388', method: 'aes-256-gcm', password: 'DupPassword99'})
		}
	});
	const xhttpGood = JSON.stringify({
		downloadSettings: {
			address: 'dl.example.com', port: 443, network: 'xhttp', security: 'tls',
			tlsSettings: {serverName: 'dl.example.com', alpn: ['h2']}
		}
	});
	const xhttpBadAlpn = JSON.stringify({
		downloadSettings: {
			address: 'dl.example.com', port: 443, network: 'xhttp', security: 'tls',
			tlsSettings: {serverName: 'dl.example.com', alpn: ['h3', 'h2']}
		}
	});

	const mixed = [
		'hy2://Hy2Sec99@hy.example.com:443?mport=443,20000-20010&sni=hy.example.com#HY2-Range',
		'ss://aes-256-gcm:HttpSec88@ss1.example.com:443?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-HTTP',
		`vless://44444444-5555-6666-7777-888888888888@vl.example.com:443?type=xhttp&mode=auto&security=tls&sni=vl.example.com&alpn=h3&extra=${encodeURIComponent(xhttpGood)}#XHTTP-Good`,
		'ss://aes-256-gcm:TlsSec77@ss2.example.com:443?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dtls.example.com#SS-TLS',
		'ss://aes-256-gcm:DupPassword99@dup.example.com:8388#Existing-SS',
		'ss://aes-256-gcm:SameNameDiffCred88@other.example.com:8388#Existing-SS',
		'anytls://AnySecret55@any.example.com:443?sni=any.example.com#FullOnly-AnyTLS',
		'naive+https://user:NaiveSec44@nv.example.com:443#FullOnly-Naive',
		'tuic://55555555-6666-7777-8888-999999999999:TuicSec33@tuic.example.com:443#FullOnly-TUIC',
		'hy2://BadRangeSec@hy.example.com:443?mport=20010-20000#Bad-HY2-Range',
		`vless://66666666-7777-8888-9999-000000000000@vl2.example.com:443?type=xhttp&security=tls&sni=vl2.example.com&extra=${encodeURIComponent(xhttpBadAlpn)}#Bad-XHTTP-ALPN`,
		'ss://aes-256-gcm:ShadowSec@st.example.com:443?plugin=shadow-tls#Skipped-ShadowTLS',
		'not-a-valid-link-at-all'
	].join('\n');

	const prev = existingCenter.parseUriInput(mixed);
	assert.equal(prev.ok, true);
	const s = prev.summary;
	assert.equal(s.added + s.duplicate + s.skipped + s.incompatible + s.needsFix + s.failed, s.total);
	assert.equal(s.total, 13);
	assert.equal(s.added, 5, 'HY2-Range, SS-HTTP, XHTTP-Good, SS-TLS, SameNameDiffCred');
	assert.equal(s.duplicate, 1, 'Existing-SS exact match');
	assert.equal(s.incompatible, 3, 'AnyTLS, Naive, TUIC on Lite');
	assert.equal(s.needsFix, 2, 'Bad-HY2-Range, Bad-XHTTP-ALPN');
	assert.equal(s.skipped, 1, 'shadow-tls');
	assert.equal(s.failed, 1, 'not-a-valid-link-at-all');
	assert.deepEqual(prev.fourCategoryCounts, {acceptable: 5, duplicate: 1, versionRestricted: 3, needsManualFix: 3});

	/* Verify same-name different-identity is NOT silently merged as duplicate */
	const sameNameRow = prev.rows.find(r => r.lineNo === 6);
	assert.equal(sameNameRow.classification, 'added');
	assert.equal(sameNameRow.sameNameDifferentIdentity, true);

	/* Verify SS HTTP vs SS TLS capability */
	const ssHttpRow = prev.rows.find(r => r.name === 'SS-HTTP');
	const ssTlsRow = prev.rows.find(r => r.name === 'SS-TLS');
	assert.equal(ssHttpRow.capability.shunt, true);
	assert.equal(ssTlsRow.capability.shunt, false);
	assert.equal(ssTlsRow.capability.ssTlsObfs, true);

	/* Verify XHTTP downlink preserved */
	const xhttpRow = prev.rows.find(r => r.name === 'XHTTP-Good');
	assert.equal(xhttpRow.certificatePolicy.hasXhttpDownlink, true);

	/* Cancel -> 0 writes, 0 profiles, editable input preserved */
	const cnl = existingCenter.cancelImport('uri');
	assert.equal(cnl.writes, 0);
	assert.equal(cnl.profilesCreated, 0);
	assert.equal(cnl.editableInputPreserved, true);
	assert.equal(existingCenter.getSavedNodeCount(), 1);

	/* Re-parse & confirm valid only -> 5 added, 0 profiles, service stays stopped */
	const prev2 = existingCenter.parseUriInput();
	const conf = existingCenter.confirmImport({source: 'uri', planId: prev2.planId, inputGeneration: prev2.inputGeneration, inputDigest: prev2.inputDigest});
	assert.equal(conf.ok, true);
	assert.equal(conf.importedCount, 5);
	assert.equal(conf.skippedCount, 8);
	assert.equal(conf.profilesCreated, 0);
	assert.equal(conf.serviceRunning, false);
	assert.equal(conf.serviceStarted, false);
	assert.equal(existingCenter.getSavedNodeCount(), 6);
});

/* 5. Local File Unified Pipeline, 4 MiB Exact Boundary, Over-Limit Rejection, Same-File Re-select & File-Replacement Guard */
test('5. Local file pipeline: empty, malformed, 4 MiB boundary, >4 MiB reject, same-file reselect, file-replacement guard', () => {
	const center = Imports.createImportsCenter({edition: 'full', serviceRunning: false});

	/* Empty file (picker & drop) -> 0 writes */
	const ePick = center.ingestFile({name: 'empty.yaml', size: 0, content: ''}, {via: 'picker'});
	assert.equal(ePick.ok, false);
	assert.equal(ePick.code, 'EMPTY_FILE');
	assert.equal(ePick.canConfirm, false);
	assert.equal(center.confirmImport({source: 'file'}).writes, 0);

	const eDrop = center.ingestFile({name: 'spaces.txt', size: 4, content: '   \n'}, {via: 'drop'});
	assert.equal(eDrop.ok, false);
	assert.equal(eDrop.code, 'EMPTY_FILE');

	/* Unsupported extension -> 0 writes */
	const badExt = center.ingestFile({name: 'bad.json', size: 20, content: '{"a":1}'}, {via: 'picker'});
	assert.equal(badExt.ok, false);
	assert.equal(badExt.code, 'UNSUPPORTED_FILE_TYPE');

	/* Malformed YAML containing a secret -> rejected, 0 writes, secret NOT in logs/error, total===1 matches failed===1! */
	const badYaml = "proxies:\n  - name: 'BadSecretYamlPass999\n";
	const malRes = center.ingestFile({name: 'broken.yaml', size: Imports.utf8ByteLength(badYaml), content: badYaml}, {via: 'drop'});
	assert.equal(malRes.ok, false);
	assert.equal(malRes.code, 'MALFORMED_YAML');
	assert.equal(malRes.loggedRawContent, false);
	assert.equal(malRes.summary.total, 1, 'MALFORMED_YAML summary.total must match failed row count');
	assert.equal(malRes.summary.failed, 1);
	assert.equal(malRes.rows.length, 1);
	assert.equal(malRes.rows[0].classification, 'failed');
	assert.equal(JSON.stringify({malRes, logs: center.getLogs()}).includes('BadSecretYamlPass999'), false);
	/* Public parseLocalFile error return redacts secrets in fileName too */
	const pubErr = Imports.parseLocalFile({name: 'broken_token=FileNameSecret777.yaml', size: Imports.utf8ByteLength(badYaml), content: badYaml}, {edition: 'full'});
	assert.equal(JSON.stringify(pubErr).includes('FileNameSecret777'), false, 'public parseLocalFile error must redact fileName secrets');

	/* Exact 4 MiB (4194304 bytes) -> ACCEPTED! */
	const baseLine = "proxies:\n  - {name: Exact4M, type: trojan, server: t.example.com, port: 443, password: 'Pass4MExact!1'}\n";
	const padLen = 4194304 - Imports.utf8ByteLength(baseLine);
	const exact4M = baseLine + '#' + 'a'.repeat(padLen - 1);
	assert.equal(Imports.utf8ByteLength(exact4M), 4194304);
	const ok4M = center.ingestFile({name: 'exact4m.yaml', size: 4194304, content: exact4M}, {via: 'picker'});
	assert.equal(ok4M.ok, true);
	assert.equal(ok4M.byteSize, 4194304);
	assert.equal(ok4M.summary.added, 1);
	assert.equal(Imports.validateBackendFilePayload({name: 'exact4m.yaml', size: 4194304, content: exact4M}).ok, true);

	/* 4 MiB + 1 byte (4194305 bytes) -> REJECTED both frontend & backend, zero raw content logged! */
	const over4M = exact4M + 'x';
	assert.equal(Imports.utf8ByteLength(over4M), 4194305);
	const rej4M = center.ingestFile({name: 'over4m.yaml', size: 4194305, content: over4M}, {via: 'drop'});
	assert.equal(rej4M.ok, false);
	assert.equal(rej4M.code, 'FILE_TOO_LARGE');
	assert.equal(rej4M.writes, 0);
	assert.equal(rej4M.loggedRawContent, false);
	assert.equal(Imports.validateBackendFilePayload({name: 'over4m.yaml', size: 100, content: over4M}).code, 'FILE_TOO_LARGE',
		'backend size guard must catch spoofed metadata size');
	assert.equal(JSON.stringify(center.getLogs()).includes('Pass4MExact!1'), false);

	/* Same-file re-selection increments selectionSeq & inputGeneration cleanly */
	const txtA = 'trojan://FileASecret!1@a.example.com:443#Node-A\n';
	const pA1 = center.ingestFile({name: 'nodes.txt', size: Imports.utf8ByteLength(txtA), content: txtA}, {via: 'picker'});
	const pA2 = center.ingestFile({name: 'nodes.txt', size: Imports.utf8ByteLength(txtA), content: txtA}, {via: 'picker'});
	assert.equal(pA2.selectionSeq, pA1.selectionSeq + 1);
	assert.equal(pA2.inputGeneration, pA1.inputGeneration + 1);
	assert.equal(pA2.inputDigest, pA1.inputDigest);

	/* File replacement BEFORE confirmation: old plan rejected with INPUT_CHANGED (zero stale writes), new plan succeeds! */
	const txtB = 'trojan://FileBSecret!2@b.example.com:443#Node-B\n';
	const pB = center.ingestFile({name: 'nodes_v2.txt', size: Imports.utf8ByteLength(txtB), content: txtB}, {via: 'drop'});
	assert.notEqual(pB.inputDigest, pA2.inputDigest);

	const staleConfirm = center.confirmImport({
		source: 'file',
		planId: pA2.planId,
		inputGeneration: pA2.inputGeneration,
		inputDigest: pA2.inputDigest
	});
	assert.equal(staleConfirm.ok, false);
	assert.equal(staleConfirm.code, 'INPUT_CHANGED');
	assert.equal(staleConfirm.writes, 0);
	assert.equal(staleConfirm.affectedRequestOnly, true);
	assert.equal(center.getSavedNodeCount(), 0);

	/* Fresh File B confirmation still works cleanly */
	const okB = center.confirmImport({
		source: 'file',
		planId: pB.planId,
		inputGeneration: pB.inputGeneration,
		inputDigest: pB.inputDigest
	});
	assert.equal(okB.ok, true);
	assert.equal(okB.importedCount, 1);
	assert.equal(okB.importedNodes[0].name, 'Node-B');
});

/* 6. Tab Switching Preserves Previous Tab Input Without Submitting */
test('6. Switching source tabs never discards or submits previous tab input', () => {
	const center = Imports.createImportsCenter({edition: 'full'});
	center.setUriInput('trojan://TabKeepSec!1@t.example.com:443#TabKeep');
	const sw1 = center.setActiveTab('file');
	assert.equal(sw1.submittedPrevious, false);
	assert.equal(sw1.writes, 0);
	center.ingestFile({name: 'a.txt', size: 46, content: 'trojan://TabFileSec!2@f.example.com:443#TabFil'}, {via: 'picker'});
	center.setActiveTab('sslinks');
	center.setSsLinksEmail('alice@example.com');
	center.setActiveTab('uri');
	assert.equal(center._getUriInputValue(), 'trojan://TabKeepSec!1@t.example.com:443#TabKeep');
	assert.equal(center.getViewModel().file.fileName, 'a.txt');
	assert.equal(center.getViewModel().sslinks.email, 'alice@example.com');
	assert.equal(center.getSavedNodeCount(), 0);
});

/* 7. ssLinks Full Lifecycle with REAL #98 Fss4Subscribe Integration */
test('7. ssLinks login, pre-login confirm, failures, split sync retry, URL change keeping #98 edits, account switch & stale discard', () => {
	const subEpoch = {bootId: 'B1', wanEpoch: 1, runEpoch: 1, savedRevision: 1, loadedRevision: 1, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
	const subCenter = Subscribe.createSubscribeCenter({
		edition: 'full',
		schema: 2,
		kv: {fss_data_schema: '2'},
		epoch: subEpoch,
		loadedNodes: [],
		loadedRefs: [],
		loadedEvidence: {verified: true, loadedRevision: 1, runEpoch: 1, bootId: 'B1', wanEpoch: 1, kvDigest: 'kv1'},
		loadedKvDigest: 'kv1'
	});
	const center = Imports.createImportsCenter({edition: 'full', subscribeCenter: subCenter, serviceRunning: false});

	const SECRET_PW_A = 'AliceSuperPass!77';
	const SECRET_PW_B = 'BobSuperPass!88';
	const SECRET_TOK_A = 'Bearer SSLINKS_AUTH_TOKEN_A999';
	const SECRET_URL_A1 = 'https://sub.sslinks.invalid/api/v1/sub?token=SUBTOK_A1_SECRET';
	const SECRET_URL_A2 = 'https://sub.sslinks.invalid/api/v1/sub?token=SUBTOK_A2_NEWSECRET';
	const SECRET_URL_B = 'https://sub.sslinks.invalid/api/v1/sub?token=SUBTOK_B1_SECRET';

	/* 7a. Pre-login confirmation required */
	center.setSsLinksEmail('alice@example.com');
	center.setSsLinksPassword(SECRET_PW_A);
	const noPre = center.submitSsLinksLogin();
	assert.equal(noPre.ok, false);
	assert.equal(noPre.code, 'PRELOGIN_CONFIRM_REQUIRED');
	assert.equal(noPre.writes, 0);

	/* 7b. Wrong password -> login_failed, password cleared, 0 profiles */
	center.setSsLinksPreLoginConfirmed(true);
	const reqBad = center.submitSsLinksLogin({deferSettlement: true});
	assert.equal(reqBad.pending, true);
	assert.equal(center._hasEphemeralPassword(), false, 'password cleared immediately upon submission');
	const settledBad = center.settleSsLinksLogin(reqBad.requestToken, {ok: false, code: 'AUTH_FAILED', reason: '账号或密码错误'});
	assert.equal(settledBad.ok, false);
	assert.equal(settledBad.loginState, 'login_failed');
	assert.equal(subCenter.getViewModel('profiles').profiles.length, 0);

	/* 7c. Timeout -> login_failed, 0 profiles */
	center.setSsLinksPassword(SECRET_PW_A);
	const reqTo = center.submitSsLinksLogin({deferSettlement: true});
	const settledTo = center.settleSsLinksLogin(reqTo.requestToken, {ok: false, timeout: true, reason: '登录超时'});
	assert.equal(settledTo.code, 'LOGIN_TIMEOUT');
	assert.equal(subCenter.getViewModel('profiles').profiles.length, 0);

	/* 7d. Duplicate click blocked while in-flight! */
	center.setSsLinksPassword(SECRET_PW_A);
	const reqOk = center.submitSsLinksLogin({deferSettlement: true});
	const dupClick = center.submitSsLinksLogin({password: SECRET_PW_A, deferSettlement: true});
	assert.equal(dupClick.ok, false);
	assert.equal(dupClick.code, 'LOGIN_IN_FLIGHT');
	assert.equal(dupClick.duplicateClickBlocked, true);

	/* 7e. Login succeeds -> creates 1 profile in REAL #98, but sync FAILS -> split login/sync states! */
	const splitRes = center.settleSsLinksLogin(reqOk.requestToken, {
		ok: true,
		email: 'alice@example.com',
		auth_data: SECRET_TOK_A,
		plan_name: 'Pro Monthly',
		expired_at: Math.floor(Date.now() / 1000) + 86400 * 30,
		transfer_used: 1024 * 1024 * 500,
		transfer_enable: 1024 * 1024 * 1024 * 100,
		subscribe_url: SECRET_URL_A1
	}, {
		incomingSpec: {status: 'failed', code: 'UPSTREAM_502', reason: '订阅拉取 502'}
	});
	assert.equal(splitRes.ok, false);
	assert.equal(splitRes.loginState, 'logged_in');
	assert.equal(splitRes.syncState, 'sync_failed');
	assert.equal(splitRes.canRetrySyncOnly, true);
	assert.equal(splitRes.passwordRequired, false);
	assert.equal(subCenter.getViewModel('profiles').profiles.length, 1, 'exactly 1 independent profile created');
	const profIdA = splitRes.profileId;

	/* 7f. Retry sync ONLY without re-entering password -> succeeds, still exactly 1 profile! */
	assert.equal(center._hasEphemeralPassword(), false);
	const retryRes = center.retrySsLinksSyncOnly({
		status: 'ok',
		nodes: [
			{identity: 'ssl_jp1', name: 'ssLinks-JP1', type: 4, server: 'jp1.example.com', port: '443', xray_uuid: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'}
		]
	});
	assert.equal(retryRes.ok, true);
	assert.equal(retryRes.loginState, 'logged_in');
	assert.equal(retryRes.syncState, 'synced');
	assert.equal(retryRes.syncSummary.added, 1);
	assert.equal(subCenter.getViewModel('profiles').profiles.length, 1);
	assert.equal(subCenter.getNodes().length, 1);

	/* 7g. User manually edits schedule & filter on that ssLinks profile in REAL #98 Fss4Subscribe */
	const manualEditPrev = subCenter.previewSaveProfile(profIdA, {
		schedule_enabled: true,
		schedule_type: '2',
		schedule_week: '3',
		schedule_hour: '4',
		schedule_minute: '30',
		exclude: '过期|测试',
		include: '日本|东京'
	});
	assert.equal(manualEditPrev.ok, true);
	const manualEditConf = subCenter.confirmSaveProfile(manualEditPrev.planId, {requestId: 'MANUAL_EDIT_1', inputDigest: manualEditPrev.inputDigest});
	assert.equal(manualEditConf.ok, true);

	/* 7h. Re-login with SAME account & CHANGED subscribe_url -> updates URL ONLY, preserves manual schedule & filter, 0 duplicate profiles! */
	center.setSsLinksPassword(SECRET_PW_A);
	/* Force new login for same account */
	const reqRelogin = center.submitSsLinksLogin({deferSettlement: true});
	const reloginRes = center.settleSsLinksLogin(reqRelogin.requestToken, {
		ok: true,
		email: 'alice@example.com',
		auth_data: SECRET_TOK_A,
		plan_name: 'Pro Monthly',
		expired_at: Math.floor(Date.now() / 1000) + 86400 * 30,
		transfer_used: 1024 * 1024 * 600,
		transfer_enable: 1024 * 1024 * 1024 * 100,
		subscribe_url: SECRET_URL_A2
	}, {autoSync: false});
	assert.equal(reloginRes.ok, true);
	assert.equal(reloginRes.profileId, profIdA);
	assert.equal(reloginRes.profileCreated, false);
	assert.equal(reloginRes.updatedUrlOnly, true);
	assert.equal(reloginRes.preservedManualSettings, true);
	assert.equal(subCenter.getViewModel('profiles').profiles.length, 1, 'URL change must NEVER create duplicate profile');

	const rawProfAfter = subCenter.getRawProfileForTest(profIdA);
	assert.equal(rawProfAfter.schedule_type, '2', 'manual weekly schedule preserved');
	assert.equal(rawProfAfter.schedule_week, '3', 'manual weekday preserved');
	assert.equal(rawProfAfter.schedule_hour, '4', 'manual hour preserved');
	assert.equal(rawProfAfter.schedule_minute, '30', 'manual minute preserved');
	assert.equal(rawProfAfter.exclude, '过期|测试', 'manual exclude filter preserved');
	assert.equal(rawProfAfter.include, '日本|东京', 'manual include filter preserved');

	/* 7i. Switch account while old login/sync is in-flight -> late old responses discarded cleanly! */
	const syncInFlightA = center.triggerSsLinksSync({deferSettlement: true});
	center.setSsLinksPassword('OldTempSecret!00');
	const swAcc = center.switchSsLinksAccount();
	assert.equal(swAcc.passwordCleared, true);
	assert.equal(center._hasEphemeralPassword(), false);

	/* Start Account B login */
	center.setSsLinksEmail('bob@example.com');
	center.setSsLinksPassword(SECRET_PW_B);
	const reqB = center.submitSsLinksLogin({deferSettlement: true});

	/* Late sync from Account A arrives -> discarded! */
	const lateSyncA = center.settleSsLinksSync(syncInFlightA.requestToken, {status: 'ok', nodes: []});
	assert.equal(lateSyncA.ok, false);
	assert.equal(lateSyncA.discarded, true);
	assert.equal(lateSyncA.code, 'STALE_REQUEST_DISCARDED');

	/* Late login from Account A arrives -> discarded! */
	const lateLoginA = center.settleSsLinksLogin(reqRelogin.requestToken, {ok: true, email: 'alice@example.com', subscribe_url: SECRET_URL_A1});
	assert.equal(lateLoginA.ok, false);
	assert.equal(lateLoginA.discarded, true);
	assert.equal(lateLoginA.code, 'STALE_REQUEST_DISCARDED');

	/* Account B finishes cleanly */
	const okB = center.settleSsLinksLogin(reqB.requestToken, {
		ok: true,
		email: 'bob@example.com',
		plan_name: 'Team',
		expired_at: Math.floor(Date.now() / 1000) + 86400 * 10,
		transfer_used: 0,
		transfer_enable: 1024 * 1024 * 1024 * 50,
		subscribe_url: SECRET_URL_B
	}, {autoSync: false});
	assert.equal(okB.ok, true);
	assert.notEqual(okB.profileId, profIdA);
	assert.equal(subCenter.getViewModel('profiles').profiles.length, 2, 'exactly 1 profile per account');
	assert.equal(center.getViewModel().sslinks.discardedStaleCount, 2);

	/* Zero plaintext credentials/tokens/raw URLs across ALL outputs! */
	const dump = JSON.stringify({
		impVm: center.getViewModel(),
		impLogs: center.getLogs(),
		subVm: subCenter.getViewModel('profiles'),
		subLogs: subCenter.getLogHistory(),
		kv: center.getSanitizedKv()
	});
	for (const secret of [SECRET_PW_A, SECRET_PW_B, 'OldTempSecret!00', SECRET_TOK_A, 'SSLINKS_AUTH_TOKEN_A999', SECRET_URL_A1, 'SUBTOK_A1_SECRET', SECRET_URL_A2, 'SUBTOK_A2_NEWSECRET', SECRET_URL_B, 'SUBTOK_B1_SECRET']) {
		assert.equal(dump.includes(secret), false, 'ssLinks secret leaked: ' + secret);
	}
});

/* 8. First-Time Import (#85 #welcome) vs Multi-Node Return + Real #106 Fss4Refs & #82 Fss4Drafts Isolation */
test('8. First-time single-node import vs multi-node return, stopped-state, #106 Fss4Refs & #82 Fss4Drafts isolation', () => {
	/* 8a. First-time single-node import (0 prior nodes, stopped) -> returns to #welcome, exit keeps stopped */
	const firstCenter = Imports.createImportsCenter({
		edition: 'full',
		serviceRunning: false,
		returnOrigin: 'welcome',
		kv: {fss_data_schema: '2', ss_basic_enable: '0'}
	});
	const p1 = firstCenter.parseUriInput('trojan://FirstNodeSec!1@first.example.com:443#First-Node');
	const c1 = firstCenter.confirmImport({source: 'uri', planId: p1.planId, inputGeneration: p1.inputGeneration, inputDigest: p1.inputDigest});
	assert.equal(c1.ok, true);
	assert.equal(c1.postImportReturn.isFirstTimeImport, true);
	assert.equal(c1.postImportReturn.behavior, 'first_import_return_welcome');
	assert.equal(c1.postImportReturn.targetHash, '#welcome');
	assert.equal(c1.postImportReturn.requiresSeparateEnableConfirm, true);
	assert.equal(c1.serviceRunning, false);
	assert.equal(c1.serviceStarted, false);
	const ex = firstCenter.exitWizard();
	assert.equal(ex.wizardExited, true);
	assert.equal(ex.serviceRunning, false);

	/* 8b. Multi-node setup (Schema 1 + active system/fallback/front/shunt + real #82 Fss4Drafts pending draft!) */
	const draftSess = Drafts.createDraftSession({
		baseRevision: 12,
		savedKv: {ss_basic_dns_plan: '1'},
		loadedKv: {ss_basic_dns_plan: '1'}
	});
	draftSess.setIntent({field: 'ss_basic_dns_plan', after: '2'});
	const draftBefore = JSON.stringify(draftSess.getDiffModel());

	const multiKv = {
		fss_data_schema: '1',
		ss_basic_enable: '1',
		ss_basic_mode: '7',
		ssconf_basic_node: '1',
		ssconf_basic_name_1: 'Sys-Node',
		ssconf_basic_type_1: '4',
		ssconf_basic_server_1: 'sys.example.com',
		ssconf_basic_port_1: '443',
		ssconf_basic_xray_uuid_1: '11111111-1111-1111-1111-111111111111',
		ssconf_basic_name_2: 'Fallback-Node',
		ssconf_basic_type_2: '5',
		ssconf_basic_server_2: 'fb.example.com',
		ssconf_basic_port_2: '443',
		ssconf_basic_trojan_uuid_2: 'FbSecret!22',
		ss_basic_shunt_default_node: '2',
		ss_basic_shunt_default_dialer_node: '1',
		ss_basic_shunt_rules: b64Json([{id: 'netflix', enabled: 1, target_node_id: '2', dialer_node_id: '1'}])
	};
	const multiCenter = Imports.createImportsCenter({
		edition: 'full',
		kv: multiKv,
		returnOrigin: 'nodes',
		refsApi: Refs,
		draftSession: draftSess
	});
	assert.equal(multiCenter.getViewModel().storageSchema, 1);
	assert.equal(multiCenter.getSavedNodeCount(), 2);

	const p2 = multiCenter.parseUriInput('trojan://ExtraNodeSec!3@extra.example.com:443#Extra-Node');
	const c2 = multiCenter.confirmImport({source: 'uri', planId: p2.planId, inputGeneration: p2.inputGeneration, inputDigest: p2.inputDigest});
	assert.equal(c2.ok, true);
	assert.equal(c2.postImportReturn.isFirstTimeImport, false);
	assert.equal(c2.postImportReturn.behavior, 'multi_node_return_caller');
	assert.equal(c2.postImportReturn.targetHash, '#nodes');
	assert.equal(c2.rolesUnchanged, true);
	assert.equal(c2.refsGraphVerified, true, 'real #106 Fss4Refs graph confirmed unchanged');
	assert.equal(c2.rolesSnapshot.systemNode, '1');
	assert.equal(c2.rolesSnapshot.fallbackNode, '2');
	assert.equal(c2.rolesSnapshot.fallbackFront, '1');
	assert.equal(c2.rolesSnapshot.shuntRules[0].target_node_id, '2');
	assert.equal(c2.concurrentDraftsUntouched, true);
	assert.equal(JSON.stringify(draftSess.getDiffModel()), draftBefore, '#82 Fss4Drafts session untouched');

	/* getSanitizedKv redacts schema 1 secrets too */
	const sanKv = JSON.stringify(multiCenter.getSanitizedKv());
	assert.equal(sanKv.includes('FbSecret!22'), false);
	assert.equal(sanKv.includes('11111111-1111-1111-1111-111111111111'), false);
});

/* 9. Round 1 Regression Suite: Clusters 3, 4, 5, 6, 7, 8 & 10 */
test('9. Round 1 regressions: redactText order/Bearer/PSK, ss_subprof_ids & Schema 1/2 detection, ssLinks reload/re-login, YAML proxy-groups & same-indent alpn, XHTTP Reality pbk, isDirty, multi-line B64 & vmess#at', () => {
	/* 9a (Cluster 3): redactText scrubs secrets BEFORE regex, full Bearer with colon, and PSK */
	const rSpace = Imports.redactText('err token MySecretPw!456 trailing', ['token MySecretPw!456']);
	assert.equal(rSpace.includes('MySecretPw!456'), false, 'secrets scrubbed BEFORE regex must not leave suffix');
	const rComma = Imports.redactText('password=abc,def done', ['abc,def']);
	assert.equal(rComma.includes('def'), false);
	const rBearer = Imports.redactText('auth Bearer abcdef12:SECRET_PART_99 ok');
	assert.equal(rBearer.includes('SECRET_PART_99'), false, 'BEARER_BARE_RE must redact colon-separated token');
	const rPsk = Imports.redactText('url?psk=MyPskSecret77&pre_shared_key=PreShared88 psk=InlinePsk99');
	assert.equal(rPsk.includes('MyPskSecret77'), false);
	assert.equal(rPsk.includes('PreShared88'), false);
	assert.equal(rPsk.includes('InlinePsk99'), false);
	assert.equal(Imports.redactTree({psk: 'TreePsk00', pre_shared_key: 'TreePre01'}).psk, '[redacted]');

	/* 9b (Cluster 4): ss_subprof_ids NOT treated as secret + Schema 1 Base64 secret collection + Schema 2 auto-detect without fss_data_schema */
	const kvLegacySub = {
		ss_subprof_ids: 'ssLinks',
		ss_subprof_ssLinks: b64Json({id: 'ssLinks', name: 'ssLinks', url: 'https://sub.legacy.invalid/a?token=LEGTOK1'}),
		ssconf_basic_name_1: 'S1-SS',
		ssconf_basic_type_1: '0',
		ssconf_basic_server_1: 's1.example.com',
		ssconf_basic_port_1: '443',
		ssconf_basic_method_1: 'aes-256-gcm',
		ssconf_basic_password_1: b64('Schema1PlainPass!88'),
		ssconf_basic_name_2: 'S1-TUIC',
		ssconf_basic_type_2: '7',
		ssconf_basic_tuic_json_2: b64Json({relay: {server: 'tuic.example.com:443', uuid: '99999999-8888-7777-6666-555555555555', password: 'TuicS1Password!77'}})
	};
	const secsS1 = Imports.collectSecretsFromKv(kvLegacySub);
	assert.equal(secsS1.includes('ssLinks'), false, 'ss_subprof_ids must NOT be collected as a secret');
	assert.equal(secsS1.includes('Schema1PlainPass!88'), true, 'Schema 1 base64 password decoded and collected');
	assert.equal(secsS1.includes('TuicS1Password!77'), true, 'Schema 1 base64 tuic_json password decoded and collected');
	assert.equal(Imports.sanitizeKv(kvLegacySub).ss_subprof_ids, 'ssLinks', 'ss_subprof_ids preserved in sanitized KV');
	const s1Nodes = Imports.extractExistingNodesFromKv(kvLegacySub, 1);
	assert.equal(s1Nodes[0].password, 'Schema1PlainPass!88');
	assert.equal(s1Nodes[1]._tuic_pass, 'TuicS1Password!77');
	assert.equal(Imports.detectStorageSchema({fss_node_order: '1,2'}), 2, 'detectStorageSchema detects fss_node_order as Schema 2');
	assert.equal(Imports.detectStorageSchema({fss_node_3: b64Json({_id: '3'})}), 2, 'detectStorageSchema detects fss_node_N as Schema 2');

	/* 9c (Cluster 5): Reload/recreate import center against KV-hydrated #98 profile with manual schedule & filter -> re-login with new URL -> updates ONLY URL, 0 duplicates, 0 ID_REUSED! */
	const emailKey = 'reload@example.com';
	const expectedPid = 'sslinks_' + Imports.sha256Hex(emailKey).slice(0, 8);
	const hydratedKv = {
		fss_data_schema: '2',
		ss_subprof_ids: expectedPid,
		['ss_subprof_' + expectedPid]: b64Json({
			id: expectedPid,
			name: 'ssLinks (re***@example.com)',
			url: 'https://old.sslinks.invalid/sub?token=OLD_TOK_111',
			enabled: true,
			filter: {exclude: '旧排除', include: '新加坡'},
			schedule: {enabled: true, type: '2', week: '5', hour: '6', minute: '45'}
		})
	};
	const subEpoch = {bootId: 'B1', wanEpoch: 1, runEpoch: 1, savedRevision: 5, loadedRevision: 5, resourceDigest: 'rules1', capabilityDigest: 'cap1'};
	const sharedSub = Subscribe.createSubscribeCenter({
		edition: 'full', schema: 2, kv: hydratedKv, epoch: subEpoch,
		loadedNodes: [], loadedRefs: [],
		loadedEvidence: {verified: true, loadedRevision: 5, runEpoch: 1, bootId: 'B1', wanEpoch: 1, kvDigest: 'kv5'},
		loadedKvDigest: 'kv5'
	});
	/* First recreated center instance: re-login with NEW URL */
	const centerReload1 = Imports.createImportsCenter({edition: 'full', kv: hydratedKv, subscribeCenter: sharedSub});
	centerReload1.setSsLinksEmail(emailKey);
	centerReload1.setSsLinksPassword('ReloadPass!1');
	centerReload1.setSsLinksPreLoginConfirmed(true);
	const r1 = centerReload1.submitSsLinksLogin({deferSettlement: true});
	const s1 = centerReload1.settleSsLinksLogin(r1.requestToken, {
		ok: true, email: emailKey, plan_name: 'Pro', expired_at: 1800000000,
		transfer_used: 10, transfer_enable: 1000,
		subscribe_url: 'https://new.sslinks.invalid/sub?token=NEW_TOK_222'
	}, {autoSync: false});
	assert.equal(s1.ok, true);
	assert.equal(s1.profileId, expectedPid, 'must match KV-hydrated existing #98 profile by deterministic id');
	assert.equal(s1.profileCreated, false, '0 duplicate profiles created on reload');
	assert.equal(s1.updatedUrlOnly, true);
	assert.equal(sharedSub.getViewModel('profiles').profiles.length, 1);
	assert.ok(s1.accountSummary.expiredAtFormatted && s1.accountSummary.expiredAtFormatted.indexOf('-') !== -1, 'expiredAt formatted visibly');

	/* Second recreated center instance against the SAME sharedSub with yet another URL -> ZERO ID_REUSED! */
	const centerReload2 = Imports.createImportsCenter({edition: 'full', kv: hydratedKv, subscribeCenter: sharedSub});
	centerReload2.setSsLinksEmail(emailKey);
	centerReload2.setSsLinksPassword('ReloadPass!2');
	centerReload2.setSsLinksPreLoginConfirmed(true);
	const r2 = centerReload2.submitSsLinksLogin({deferSettlement: true});
	const s2 = centerReload2.settleSsLinksLogin(r2.requestToken, {
		ok: true, email: emailKey, plan_name: 'Pro', expired_at: 1800000000,
		transfer_used: 20, transfer_enable: 1000,
		subscribe_url: 'https://new2.sslinks.invalid/sub?token=NEW_TOK_333'
	}, {autoSync: false});
	assert.equal(s2.ok, true, 'recreated center must NEVER hit ID_REUSED against shared subscribeCenter');
	assert.equal(s2.profileId, expectedPid);
	assert.equal(sharedSub.getViewModel('profiles').profiles.length, 1);
	const profAfterReload = sharedSub.getRawProfileForTest(expectedPid);
	assert.equal(profAfterReload.schedule_type, '2', 'manual schedule type preserved after reload + URL change');
	assert.equal(profAfterReload.schedule_week, '5', 'manual schedule week preserved');
	assert.equal(profAfterReload.schedule_hour, '6', 'manual schedule hour preserved');
	assert.equal(profAfterReload.schedule_minute, '45', 'manual schedule minute preserved');
	assert.equal(profAfterReload.exclude, '旧排除', 'manual exclude preserved');
	assert.equal(profAfterReload.include, '新加坡', 'manual include preserved');

	/* 9d (Cluster 6): Clash YAML with proxy-groups BEFORE top-level proxies: + same-indent block sequence alpn: */
	const clashYamlWithGroups = [
		'port: 7890',
		'proxy-groups:',
		'  - name: AUTO',
		'    type: select',
		'    proxies:',
		'      - VLESS-SameIndent',
		'      - DIRECT',
		'proxies:',
		'  - name: VLESS-SameIndent',
		'    type: vless',
		'    server: edge.example.com',
		'    port: 443',
		'    uuid: 11111111-2222-3333-4444-555555555555',
		'    tls: true',
		'    alpn:',
		'    - h2',
		'    - http/1.1',
		'    servername: sni.example.com',
		'    skip-cert-verify: true'
	].join('\n');
	const yGrpCenter = Imports.createImportsCenter({edition: 'full'});
	const yGrpRes = yGrpCenter.ingestFile({name: 'clash.yaml', size: Imports.utf8ByteLength(clashYamlWithGroups), content: clashYamlWithGroups}, {via: 'picker'});
	assert.equal(yGrpRes.ok, true, 'proxy-groups before proxies: must not hijack top-level proxies:');
	assert.equal(yGrpRes.summary.added, 1);
	const yGrpConf = yGrpCenter.confirmImport({source: 'file', planId: yGrpRes.planId, inputGeneration: yGrpRes.inputGeneration, inputDigest: yGrpRes.inputDigest});
	assert.equal(yGrpConf.ok, true);
	const savedSameIndent = yGrpCenter.getRawSavedNodeForTest(1);
	assert.equal(savedSameIndent.name, 'VLESS-SameIndent');
	assert.equal(savedSameIndent.xray_network_security_alpn_h2, '1', 'same-indent alpn h2 parsed');
	assert.equal(savedSameIndent.xray_network_security_alpn_http, '1', 'same-indent alpn http/1.1 parsed');
	assert.equal(savedSameIndent.xray_network_security_sni, 'sni.example.com', 'keys AFTER same-indent alpn preserved');
	assert.equal(savedSameIndent.xray_network_security_ai, '1', 'skip-cert-verify AFTER same-indent alpn preserved');

	/* 9e (Cluster 7): VLESS XHTTP + Reality missing pbk MUST classify as needs_fix (REALITY_PUBLICKEY_REQUIRED) */
	const xhttpRealNoPbk = Imports.parseUriBlock('vless://22222222-3333-4444-5555-666666666666@r.example.com:443?type=xhttp&security=reality&sni=r.example.com#XHTTP-Reality-NoPbk', {edition: 'full'});
	assert.equal(xhttpRealNoPbk.summary.added, 0);
	assert.equal(xhttpRealNoPbk.summary.needsFix, 1);
	assert.equal(xhttpRealNoPbk.rows[0].code, 'REALITY_PUBLICKEY_REQUIRED');

	/* 9f (Cluster 8): isDirty() protects active ssLinks logged_in / sync_failed / typed credentials */
	const dirtyCenter = Imports.createImportsCenter({edition: 'full'});
	assert.equal(dirtyCenter.isDirty(), false);
	dirtyCenter.setSsLinksEmail('keep@example.com');
	assert.equal(dirtyCenter.isDirty(), true, 'typed ssLinks email marks center dirty');
	dirtyCenter.switchSsLinksAccount();
	assert.equal(dirtyCenter.isDirty(), false);
	dirtyCenter.setSsLinksEmail('keep@example.com');
	dirtyCenter.setSsLinksPassword('KeepPw!99');
	dirtyCenter.setSsLinksPreLoginConfirmed(true);
	const dlReq = dirtyCenter.submitSsLinksLogin({deferSettlement: true});
	dirtyCenter.settleSsLinksLogin(dlReq.requestToken, {
		ok: true, email: 'keep@example.com', plan_name: 'Pro', expired_at: 1800000000,
		transfer_used: 0, transfer_enable: 1000, subscribe_url: 'https://sub.keep.invalid/a?token=K1'
	}, {incomingSpec: {status: 'failed', reason: 'net error'}});
	assert.equal(dirtyCenter.getViewModel().sslinks.syncState, 'sync_failed');
	assert.equal(dirtyCenter.isDirty(), true, 'logged_in + sync_failed state MUST remain dirty so syncFromDbus does not wipe retry state');

	/* 9g (Cluster 10): Multi-line wrapped Base64 URI bundle + vmess://<b64>#team@home */
	const wrappedB64 = b64('trojan://WrapPass1@w1.example.com:443#Wrap1\ntrojan://WrapPass2@w2.example.com:443#Wrap2\n').match(/.{1,24}/g).join('\n');
	const wrapRes = Imports.parseUriBlock(wrappedB64, {edition: 'full'});
	assert.equal(wrapRes.sourceFormat, 'uri_base64_bundle', 'multi-line wrapped Base64 bundle decoded cleanly');
	assert.equal(wrapRes.summary.added, 2);

	const vmessHashAt = 'vmess://' + b64Json({v: '2', add: 'vm.example.com', port: '443', id: '77777777-8888-9999-aaaa-bbbbbbbbbbbb'}) + '#team@home';
	const vmAtRes = Imports.parseSingleUriLine(vmessHashAt);
	assert.equal(vmAtRes.ok, true, 'vmess://<b64>#team@home must parse as standard Base64 VMess');
	assert.equal(vmAtRes.node.name, 'team@home');
	assert.equal(vmAtRes.node.server, 'vm.example.com');
});

/* 10. Round 2 Surgical Regressions: legacy/renamed single ssLinks profile, unified PSK/key regexes, returnToFix redaction, naive_user redaction */
test('10. Round 2 regressions: legacy/renamed single ssLinks profile in #98, unified PSK/key redaction, returnToFix redaction, naive_user redaction', () => {
	const subEp = {bootId: 'B1', wanEpoch: 1, runEpoch: 1, savedRevision: 3, loadedRevision: 3, resourceDigest: 'rules1', capabilityDigest: 'cap1'};

	/* 10a (Spec #1a): Legacy 3.6.10 single profile ss_subprof_ids:'ssLinks' re-login with new URL -> updates in-place, 1 profile, preserves manual schedule/filter, unredacted profileId */
	const legacyKv = {
		fss_data_schema: '2',
		ss_subprof_ids: 'ssLinks',
		ss_subprof_ssLinks: b64Json({
			id: 'ssLinks',
			name: 'ssLinks',
			url: 'https://old-legacy.sslinks.invalid/sub?token=OLD_LEG_1',
			enabled: true,
			filter: {exclude: '旧过滤', include: '香港'},
			schedule: {enabled: true, type: '2', week: '4', hour: '5', minute: '15'}
		})
	};
	const legacySub = Subscribe.createSubscribeCenter({
		edition: 'full', schema: 2, kv: legacyKv, epoch: subEp,
		loadedNodes: [], loadedRefs: [],
		loadedEvidence: {verified: true, loadedRevision: 3, runEpoch: 1, bootId: 'B1', wanEpoch: 1, kvDigest: 'kv3'},
		loadedKvDigest: 'kv3'
	});
	const legSubVm = legacySub.getViewModel('profiles');
	assert.equal(legSubVm.profiles[0].id, 'ssLinks', '#98 must NOT redact single ss_subprof_ids=ssLinks');
	assert.equal(legSubVm.profiles[0].name, 'ssLinks', '#98 must NOT redact legacy ssLinks profile name');

	const legCenter = Imports.createImportsCenter({edition: 'full', kv: legacyKv, subscribeCenter: legacySub});
	legCenter.setSsLinksEmail('legacy@example.com');
	legCenter.setSsLinksPassword('LegacyPw!1');
	legCenter.setSsLinksPreLoginConfirmed(true);
	const legReq = legCenter.submitSsLinksLogin({deferSettlement: true});
	const legSet = legCenter.settleSsLinksLogin(legReq.requestToken, {
		ok: true, email: 'legacy@example.com', plan_name: 'LegacyPlan', expired_at: 1800000000,
		transfer_used: 0, transfer_enable: 1000,
		subscribe_url: 'https://new-legacy.sslinks.invalid/sub?token=NEW_LEG_2'
	}, {autoSync: false});
	assert.equal(legSet.ok, true);
	assert.equal(legSet.profileId, 'ssLinks');
	assert.equal(legSet.profileCreated, false, 'legacy ssLinks profile updated in-place (no duplicate)');
	assert.equal(legSet.updatedUrlOnly, true);
	assert.equal(legacySub.getViewModel('profiles').profiles.length, 1);
	const legProfAfter = legacySub.getRawProfileForTest('ssLinks');
	assert.equal(legProfAfter.schedule_type, '2');
	assert.equal(legProfAfter.schedule_week, '4');
	assert.equal(legProfAfter.schedule_hour, '5');
	assert.equal(legProfAfter.schedule_minute, '15');
	assert.equal(legProfAfter.exclude, '旧过滤');
	assert.equal(legProfAfter.include, '香港');

	/* 10b (Spec #1b): Renamed single ss_subprof_ids:'sslinks_<hash8>' profile re-login -> preserves manual schedule/filter and returns unredacted profileId */
	const renEmail = 'renamed@example.com';
	const renPid = 'sslinks_' + Imports.sha256Hex(renEmail).slice(0, 8);
	const renKv = {
		fss_data_schema: '2',
		ss_subprof_ids: renPid,
		['ss_subprof_' + renPid]: b64Json({
			id: renPid,
			name: '我的手动改名ssLinks档案',
			url: 'https://old-ren.sslinks.invalid/sub?token=OLD_REN_1',
			enabled: true,
			filter: {exclude: '保留排除', include: '美国'},
			schedule: {enabled: true, type: '1', hour: '2', minute: '20'}
		})
	};
	const renSub = Subscribe.createSubscribeCenter({
		edition: 'full', schema: 2, kv: renKv, epoch: subEp,
		loadedNodes: [], loadedRefs: [],
		loadedEvidence: {verified: true, loadedRevision: 3, runEpoch: 1, bootId: 'B1', wanEpoch: 1, kvDigest: 'kv3'},
		loadedKvDigest: 'kv3'
	});
	assert.equal(renSub.getViewModel('profiles').profiles[0].id, renPid, '#98 must NOT redact renamed single profile id');
	const renCenter = Imports.createImportsCenter({edition: 'full', kv: renKv, subscribeCenter: renSub});
	renCenter.setSsLinksEmail(renEmail);
	renCenter.setSsLinksPassword('RenPw!2');
	renCenter.setSsLinksPreLoginConfirmed(true);
	const renReq = renCenter.submitSsLinksLogin({deferSettlement: true});
	const renSet = renCenter.settleSsLinksLogin(renReq.requestToken, {
		ok: true, email: renEmail, plan_name: 'Pro', expired_at: 1800000000,
		transfer_used: 0, transfer_enable: 1000,
		subscribe_url: 'https://new-ren.sslinks.invalid/sub?token=NEW_REN_2'
	}, {autoSync: false});
	assert.equal(renSet.ok, true);
	assert.equal(renSet.profileId, renPid, 'must return unredacted profileId for renamed single profile');
	assert.equal(renSet.profileCreated, false);
	assert.equal(renSub.getViewModel('profiles').profiles.length, 1);
	const renProfAfter = renSub.getRawProfileForTest(renPid);
	assert.equal(renProfAfter.name, '我的手动改名ssLinks档案', 'manual renamed profile name preserved');
	assert.equal(renProfAfter.schedule_hour, '2');
	assert.equal(renProfAfter.schedule_minute, '20');
	assert.equal(renProfAfter.exclude, '保留排除');
	assert.equal(renProfAfter.include, '美国');

	/* 10c (Standards #1): Unified PSK / pre-shared-key / private-key / api-key redaction across all 4 regexes + settleSsLinksLogin failures */
	assert.equal(Imports.redactText('x?pre-shared-key=PSK_Q_333').includes('PSK_Q_333'), false);
	assert.equal(Imports.redactText('pre-shared-key: PSK_I_333').includes('PSK_I_333'), false);
	assert.equal(Imports.redactText('x?private-key=PRIV_Q_444&api-key=API_Q_555').includes('PRIV_Q_444'), false);
	assert.equal(Imports.redactText('x?private-key=PRIV_Q_444&api-key=API_Q_555').includes('API_Q_555'), false);
	assert.equal(Imports.redactText('private-key: PRIV_I_444, api-key=API_I_555').includes('PRIV_I_444'), false);
	assert.equal(Imports.redactText('private-key: PRIV_I_444, api-key=API_I_555').includes('API_I_555'), false);
	const errFailCenter = Imports.createImportsCenter({edition: 'full'});
	errFailCenter.setSsLinksEmail('err@example.com');
	errFailCenter.setSsLinksPassword('ErrPw!9');
	errFailCenter.setSsLinksPreLoginConfirmed(true);
	const errReq = errFailCenter.submitSsLinksLogin({deferSettlement: true});
	const errSet = errFailCenter.settleSsLinksLogin(errReq.requestToken, {
		ok: false, code: 'AUTH_FAILED', reason: 'upstream rejected pre-shared-key=SSL_PSK_666'
	});
	assert.equal(JSON.stringify({errSet, vm: errFailCenter.getViewModel(), logs: errFailCenter.getLogs()}).includes('SSL_PSK_666'), false,
		'settleSsLinksLogin failure containing pre-shared-key must redact cleanly');

	/* 10d (Standards #2): returnToFix('file') & getFailedLinesForSource redact Row 1 failure echoing Row 2 credential */
	const echoYaml = [
		'proxies:',
		"  - {name: BadRow1, type: mysecretpass999, server: bad.example.com, port: 443}",
		"  - {name: GoodRow2, type: trojan, server: ok.example.com, port: 443, password: 'mysecretpass999'}"
	].join('\n');
	const rtfCenter = Imports.createImportsCenter({edition: 'full'});
	rtfCenter.ingestFile({name: 'echo.yaml', size: Imports.utf8ByteLength(echoYaml), content: echoYaml}, {via: 'picker'});
	const rtfRes = rtfCenter.returnToFix('file');
	assert.equal(rtfRes.failedLines.length, 1);
	assert.equal(JSON.stringify(rtfRes).includes('mysecretpass999'), false, 'returnToFix must redact Row 2 secret echoed in Row 1 failure');

	/* 10e (Standards #3): naive_user collected by collectSecretsFromKv & scrubbed in getSanitizedKv & getSavedNodes (Schema 1 & Schema 2) */
	const naiveKvS1 = {
		fss_data_schema: '1',
		ssconf_basic_name_1: 'NaiveS1',
		ssconf_basic_type_1: '6',
		ssconf_basic_naive_server_1: 'nv1.example.com',
		ssconf_basic_naive_port_1: '443',
		ssconf_basic_naive_user_1: 'NaiveUserS1Secret',
		ssconf_basic_naive_pass_1: b64('NaivePassS1Secret'),
		ss_basic_naive_user: 'NaiveBasicUserSecret'
	};
	const nvSecs1 = Imports.collectSecretsFromKv(naiveKvS1);
	assert.equal(nvSecs1.includes('NaiveUserS1Secret'), true, 'Schema 1 ssconf_basic_naive_user_* collected');
	assert.equal(nvSecs1.includes('NaiveBasicUserSecret'), true, 'Schema 1 ss_basic_naive_user collected');
	const nvCenter1 = Imports.createImportsCenter({edition: 'full', kv: naiveKvS1});
	assert.equal(JSON.stringify(nvCenter1.getSanitizedKv()).includes('NaiveUserS1Secret'), false);
	assert.equal(JSON.stringify(nvCenter1.getSanitizedKv()).includes('NaiveBasicUserSecret'), false);
	assert.equal(JSON.stringify(nvCenter1.getSavedNodes()).includes('NaiveUserS1Secret'), false);

	const naiveKvS2 = {
		fss_data_schema: '2',
		fss_node_1: b64Json({_id: '1', name: 'NaiveS2', type: '6', naive_prot: 'https', naive_server: 'nv2.example.com', naive_port: '443', naive_user: 'NaiveUserS2Secret', naive_pass: 'NaivePassS2Secret'})
	};
	const nvCenter2 = Imports.createImportsCenter({edition: 'full', kv: naiveKvS2});
	assert.equal(JSON.stringify(nvCenter2.getSanitizedKv()).includes('NaiveUserS2Secret'), false);
	assert.equal(JSON.stringify(nvCenter2.getSavedNodes()).includes('NaiveUserS2Secret'), false);
});

console.log(`ALL ${passed} fss4_imports tests passed.`);

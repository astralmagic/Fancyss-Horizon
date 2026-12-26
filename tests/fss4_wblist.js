#!/usr/bin/env node
/* Unit, #94 parity, conflict/broad-coverage, set-ownership/idempotency, dual-stack swap failure
 * & WAN6 recovery concurrency, real Fss4Routes/Fss4Drafts integration, S108-03/04/16/20,
 * redaction, and ES5 static hygiene tests for Issue #101 (fancyss/res/fss4-wblist.js). */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const WB_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-wblist.js');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const WB_SRC = fs.readFileSync(WB_PATH, 'utf8');
const ASP_SRC = fs.readFileSync(ASP_PATH, 'utf8');

const WB = require(WB_PATH);
const Routes = require(path.join(ROOT, 'fancyss', 'res', 'fss4-routes.js'));
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));
const Acl = require(path.join(ROOT, 'fancyss', 'res', 'fss4-acl.js'));

function extractAspJsFunction(name) {
	const re = new RegExp('^function ' + name + '\\([^\\n]*\\)\\s*\\{[\\s\\S]*?^\\}', 'm');
	const m = ASP_SRC.match(re);
	assert.ok(m, 'ASP function not found: ' + name);
	return m[0];
}

function loadLegacy94Validators() {
	const code = [
		extractAspJsFunction('is_valid_static_ipv4_addr'),
		extractAspJsFunction('is_valid_static_ipv6_addr'),
		extractAspJsFunction('is_valid_static_ip_cidr'),
		extractAspJsFunction('validate_static_ip_cidr_textarea'),
		'module.exports = { is_valid_static_ipv4_addr, is_valid_static_ipv6_addr, is_valid_static_ip_cidr, validate_static_ip_cidr_textarea };'
	].join('\n\n');
	const sandbox = {module: {exports: {}}, RegExp, String, parseInt};
	vm.runInNewContext(code, sandbox, {filename: 'legacy-94-validators.js'});
	return sandbox.module.exports;
}

/* 1. Static Pure ES5 & Security Hygiene Checks */
function testStaticEs5AndHygiene() {
	assert.ok(!WB_SRC.includes('\r\n'), 'fss4-wblist.js must use LF line endings');
	/* Strip comments and string literals before scanning for ES6+ syntax */
	const stripped = WB_SRC
		.replace(/\/\*[\s\S]*?\*\//g, ' ')
		.replace(/\/\/[^\n]*/g, ' ')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');

	assert.ok(!/\blet\b/.test(stripped), 'ES5 violation: let found in fss4-wblist.js');
	assert.ok(!/\bconst\b/.test(stripped), 'ES5 violation: const found in fss4-wblist.js');
	assert.ok(!/=>/.test(stripped), 'ES5 violation: arrow function found in fss4-wblist.js');
	assert.ok(!/`/.test(stripped), 'ES5 violation: template literal found in fss4-wblist.js');
	assert.ok(!/\bObject\.assign\b/.test(stripped), 'ES5 violation: Object.assign found in fss4-wblist.js');
	assert.ok(!/\bclass\s+[A-Za-z_]/.test(stripped), 'ES5 violation: class declaration found in fss4-wblist.js');

	for (const forbidden of [
		'.innerHTML', 'insertAdjacentHTML', 'localStorage', 'sessionStorage',
		'dummy_script', 'push_data(', 'push_data_ws(', 'onclick=', 'fss4_draft_get_session('
	]) {
		assert.ok(!WB_SRC.includes(forbidden), 'forbidden pattern in fss4-wblist.js: ' + forbidden);
	}
	new vm.Script(WB_SRC, {filename: 'fss4-wblist.js'});
}

/* 2. #94 Equivalent IPv4/IPv6/CIDR Validation Parity (ASP + Submit + Live + Preview) */
function test94ValidatorParity() {
	const legacy = loadLegacy94Validators();

	const validText = [
		'# full-line comment',
		'192.0.2.1\u30002001:db8::1\u00a0192.0.2.2',
		'  ',
		'1.1.1.1 # inline comment',
		'192.0.2.0/1 198.51.100.1/32',
		'2001:db8::/32',
		'::1',
		'2400:3200::1/128',
		'2001:DB8::1/1',
		'::ffff:192.0.2.1/128',
		'1:2:3:4:5:6:7:8',
		'1.1.1.1'
	].join('\n');

	assert.equal(legacy.validate_static_ip_cidr_textarea(validText, 'IP/CIDR黑名单').ok, true);
	const parsedValid = WB.parseIpCidrList(validText, 'ss_wan_black_ip', {stage: 'live'});
	assert.equal(parsedValid.ok, true);
	assert.equal(parsedValid.counts.blankLines, 1);
	assert.equal(parsedValid.counts.commentLines, 1);
	assert.equal(parsedValid.counts.inlineCommentLines, 1);
	assert.equal(parsedValid.counts.duplicateEntries, 1);
	assert.equal(parsedValid.counts.invalidEntries, 0);
	assert.ok(parsedValid.counts.ipv4Count >= 5);
	assert.ok(parsedValid.counts.ipv6Count >= 6);
	assert.equal(parsedValid.rawText, validText, 'exact rawText with comments/blank lines/spaces preserved');

	const invalidCases = [
		['192.0.2.1\n192.0.2.0/33', 2, '192.0.2.0/33', 'INVALID_IPV4_PREFIX'],
		['2001:db8::1\n2001:db8::/129', 2, '2001:db8::/129', 'INVALID_IPV6_PREFIX'],
		['1.1.1.1\n256.1.1.1', 2, '256.1.1.1', 'INVALID_IP_CIDR'],
		['1.1.1.1\u20032.2.2.2', 1, '1.1.1.1\u20032.2.2.2', 'INVALID_IP_CIDR'],
		['010.1.2.3', 1, '010.1.2.3', 'INVALID_IP_CIDR'],
		['1.2.3.4/0', 1, '1.2.3.4/0', 'INVALID_IPV4_PREFIX'],
		['1.2.3.4/08', 1, '1.2.3.4/08', 'INVALID_IPV4_PREFIX'],
		['2001:db8::/0', 1, '2001:db8::/0', 'INVALID_IPV6_PREFIX'],
		['2001:::1', 1, '2001:::1', 'INVALID_IP_CIDR'],
		['2001:db8::1::2', 1, '2001:db8::1::2', 'INVALID_IP_CIDR'],
		['1:2:3:4:5:6:7::8', 1, '1:2:3:4:5:6:7::8', 'INVALID_IP_CIDR'],
		['fe80::1%eth0', 1, 'fe80::1%eth0', 'INVALID_IP_CIDR'],
		['# ok\nnot-an-ip', 2, 'not-an-ip', 'INVALID_IP_CIDR']
	];

	for (const [raw, expectLine, expectTok, expectCode] of invalidCases) {
		const leg = legacy.validate_static_ip_cidr_textarea(raw, 'IP/CIDR黑名单');
		const live = WB.validateLists({ss_wan_black_ip: raw}, {stage: 'live'});
		const prev = WB.validateLists({ss_wan_black_ip: raw}, {stage: 'preview'});
		const subRaw = WB.validateSubmitPayload({ss_wan_black_ip: raw}, {encoded: false});
		const subB64 = WB.validateSubmitPayload({ss_wan_black_ip: WB.base64EncodeUtf8(raw)}, {encoded: true});

		assert.equal(leg.ok, false);
		assert.equal(leg.line, expectLine);
		assert.equal(leg.token, expectTok);

		for (const res of [live, prev, subRaw, subB64]) {
			assert.equal(res.ok, false, 'must reject ' + expectTok);
			assert.equal(res.canApply, false, 'must block apply for ' + expectTok);
			assert.equal(res.firstError.listKey, 'ss_wan_black_ip');
			assert.equal(res.firstError.lineNumber, expectLine);
			assert.equal(res.firstError.line, expectLine);
			assert.equal(res.firstError.token, expectTok);
			assert.equal(res.firstError.code, expectCode);
			assert.ok(res.firstError.message.includes('第 ' + expectLine + ' 行'));
		}
	}

	/* Fixing line 2 /33 -> /24 and /129 -> /32 allows apply! */
	assert.equal(WB.validateLists({ss_wan_black_ip: '192.0.2.1\n192.0.2.0/24'}, {stage: 'submit'}).canApply, true);
	assert.equal(WB.validateLists({ss_wan_black_ip: '2001:db8::1\n2001:db8::/32'}, {stage: 'submit'}).canApply, true);

	/* Legacy stop-service bypass when ss_basic_enable === '0' */
	const stopRes = WB.validateSubmitPayload({ss_wan_black_ip: '192.0.2.0/33', ss_basic_enable: '0'}, {allowStopBypass: true});
	assert.equal(stopRes.ok, false);
	assert.equal(stopRes.canApply, true);
	assert.equal(stopRes.stopBypassed, true);

	/* Cluster 1: Base64 containing '/' character decodes cleanly AND corrupted Base64 fails closed! */
	const textWithSlashInB64 = '# ?\n192.0.2.0/24\n2001:db8::/32';
	const b64WithSlash = WB.base64EncodeUtf8(textWithSlashInB64);
	assert.ok(b64WithSlash.includes('/'), 'test vector Base64 must literally contain / char: ' + b64WithSlash);
	assert.equal(WB.decodeMaybeBase64(b64WithSlash), textWithSlashInB64, 'decodeMaybeBase64 must decode valid Base64 containing /');
	assert.equal(WB.decodeMaybeBase64('192.0.2.0/24'), '192.0.2.0/24', 'plain CIDR stays plain');
	assert.equal(WB.decodeMaybeBase64('2001:db8::/32'), '2001:db8::/32', 'plain IPv6 CIDR stays plain');
	const subWithSlash = WB.validateSubmitPayload({ss_wan_black_ip: b64WithSlash}, {encoded: true});
	assert.equal(subWithSlash.ok, true);
	assert.equal(subWithSlash.byList.ss_wan_black_ip.counts.ipv4Count, 1);
	assert.equal(subWithSlash.byList.ss_wan_black_ip.counts.ipv6Count, 1);

	const corruptSubmit = WB.validateSubmitPayload({ss_wan_black_ip: '!!!corrupt!!!'}, {encoded: true});
	assert.equal(corruptSubmit.ok, false, 'corrupted Base64 must fail closed');
	assert.equal(corruptSubmit.canApply, false, 'corrupted Base64 must block apply');
	assert.ok(corruptSubmit.errorCount >= 1);
	assert.equal(corruptSubmit.firstError.code, 'INVALID_BASE64_PAYLOAD');
	assert.equal(WB.base64DecodeUtf8('!!!corrupt!!!'), null, 'base64DecodeUtf8 must not silently swallow corrupt Base64 into empty string');

	const mgrCorrupt = WB.createWblistManager({kv: {ss_wan_black_ip: '!!!corrupt!!!'}, rawKvBase64: true});
	assert.equal(mgrCorrupt.validate('live').ok, false);
	assert.equal(mgrCorrupt.precheck().canApply, false);
	assert.equal(mgrCorrupt.precheck().validation.firstError.code, 'INVALID_BASE64_PAYLOAD');
	const mgrCorruptLive = mgrCorrupt.validate('live');
	const mgrCorruptSub = mgrCorrupt.validateSubmit();
	assert.equal(mgrCorruptLive.ok, false);
	assert.equal(mgrCorruptSub.ok, false, 'mgr.validateSubmit() with no args must fail closed on corrupt Base64');
	assert.equal(mgrCorruptSub.canApply, false);
	assert.ok(mgrCorruptSub.errorCount >= 1);
	assert.equal(mgrCorruptSub.firstError.code, 'INVALID_BASE64_PAYLOAD');
	assert.equal(mgrCorruptSub.firstError.listKey, mgrCorruptLive.firstError.listKey);

	/* Cluster 6 minor edge cases:
	 * (a) U+2003-only line 2 rejected as INVALID_IP_CIDR (matches ASP validate_static_ip_cidr_textarea)
	 * (b) 192.0.2.10 + 192.0.2.10/32 count parity: uniqueEntries=1, ipv4Count=1, ipv6Count=0, duplicateEntries=1 */
	const emSpaceOnlyLine2 = '192.0.2.1\n\u2003';
	assert.equal(legacy.validate_static_ip_cidr_textarea(emSpaceOnlyLine2, 'IP/CIDR黑名单').ok, false);
	const emRes = WB.parseIpCidrList(emSpaceOnlyLine2, 'ss_wan_black_ip', {stage: 'live'});
	assert.equal(emRes.ok, false, 'U+2003-only line must be rejected (not treated as blank)');
	assert.equal(emRes.firstError.lineNumber, 2);
	assert.equal(emRes.firstError.code, 'INVALID_IP_CIDR');

	const hostAnd32 = WB.parseIpCidrList('192.0.2.10\n192.0.2.10/32\n2001:db8::1\n2001:0db8::1/128', 'ss_wan_white_ip', {stage: 'live'});
	assert.equal(hostAnd32.ok, true);
	assert.equal(hostAnd32.counts.uniqueEntries, 2);
	assert.equal(hostAnd32.counts.ipv4Count, 1, '192.0.2.10 and 192.0.2.10/32 must dedupe consistently to ipv4Count=1');
	assert.equal(hostAnd32.counts.ipv6Count, 1, '2001:db8::1 and 2001:0db8::1/128 must dedupe consistently to ipv6Count=1');
	assert.equal(hostAnd32.counts.duplicateEntries, 2);
}

/* 3. Domain List Parser vs #87 Custom-Preset Syntax */
function testDomainListParser() {
	const domText = [
		'# 直连域名注释',
		'Example.INVALID',
		'  ',
		'example.invalid # duplicate + inline comment',
		'sub.example.invalid',
		'full:git.example.invalid',
		'*.wild.invalid',
		'192.0.2.5',
		'192.0.2.0/24',
		'2001:db8::/64',
		'https://user:pass@sub.invalid/feed'
	].join('\n');

	const p = WB.parseDomainList(domText, 'ss_wan_white_domain', {stage: 'live'});
	assert.equal(p.ok, false);
	assert.equal(p.counts.totalLines, 11);
	assert.equal(p.counts.blankLines, 1);
	assert.equal(p.counts.commentLines, 1);
	assert.equal(p.counts.inlineCommentLines, 1);
	assert.equal(p.counts.validTokens, 3);
	assert.equal(p.counts.uniqueEntries, 2);
	assert.equal(p.counts.duplicateEntries, 1);
	assert.equal(p.counts.invalidEntries, 6);

	assert.equal(p.errors[0].lineNumber, 6);
	assert.equal(p.errors[0].code, 'SHUNT_SYNTAX_NOT_ALLOWED_IN_WBLIST');
	assert.equal(p.errors[1].lineNumber, 7);
	assert.equal(p.errors[1].code, 'INVALID_DOMAIN_WILDCARD');
	assert.equal(p.errors[2].lineNumber, 8);
	assert.equal(p.errors[2].code, 'IP_IN_DOMAIN_LIST');
	assert.equal(p.errors[3].lineNumber, 9);
	assert.equal(p.errors[3].code, 'IP_IN_DOMAIN_LIST', 'IPv4 CIDR in domain box must report IP_IN_DOMAIN_LIST');
	assert.equal(p.errors[4].lineNumber, 10);
	assert.equal(p.errors[4].code, 'IP_IN_DOMAIN_LIST', 'IPv6 CIDR in domain box must report IP_IN_DOMAIN_LIST');
	assert.equal(p.errors[5].lineNumber, 11);
	assert.equal(p.errors[5].code, 'INVALID_DOMAIN_URI');
	assert.ok(!p.errors[5].message.includes('user:pass'), 'URI secret redacted in domain error message');
	assert.ok(p.rawText.includes('# 直连域名注释'), 'non-secret comments preserved verbatim');
	assert.ok(!p.rawText.includes('user:pass'), 'credentialed URI redacted in parsed rawText');
}

/* 4. Cross-List Exact Conflict, Broad Coverage, Mode Precedence & Preservation */
function testConflictsBroadCoverageAndPreservation() {
	const mgr = WB.createWblistManager({
		mode: '2',
		dnsPlan: '1',
		entry6: true,
		lists: {
			ss_wan_white_ip: '# direct ips\n192.0.2.0/24\n192.0.2.10\n2001:DB8::/32\n2001:DB8:1::1/128',
			ss_wan_black_ip: '# proxy ips\n192.0.2.10/32\n192.0.2.55\n2001:db8:1::1\n2001:db8:2::/48',
			ss_wan_white_domain: '# direct domains\nexample.invalid\nshared.invalid',
			ss_wan_black_domain: '# proxy domains\nSHARED.INVALID\nsub.example.invalid'
		},
		unrelatedDrafts: {
			ss_basic_proxy_ipv6: {before: '0', after: '1'},
			ss_basic_proxy_ipv6_node: {before: '', after: '41'}
		},
		kv: {
			ss_basic_mode: '2',
			ss_basic_dns_plan: '1',
			ss_basic_naive_server: 'naive.hidden.invalid',
			ss_basic_anytls_pass: 'AnyTLS-Hidden-Pass!99'
		}
	});

	const pc = mgr.precheck();
	/* Exact conflicts & broad overlaps MUST NOT be classified as format errors! */
	assert.equal(pc.validation.ok, true, 'conflicts must never be reported as format errors');
	assert.equal(pc.validation.errorCount, 0);
	assert.equal(pc.canApply, true);

	/* 3 exact conflicts: 192.0.2.10 vs 192.0.2.10/32, 2001:DB8:1::1/128 vs 2001:db8:1::1, shared.invalid vs SHARED.INVALID */
	assert.equal(pc.conflicts.length, 3);
	const domConf = pc.conflicts.find(c => c.kind === 'exact_domain');
	assert.ok(domConf);
	assert.equal(domConf.code, 'LIST_CONFLICT');
	assert.equal(domConf.isFormatError, false);
	assert.equal(domConf.direct.listKey, 'ss_wan_white_domain');
	assert.equal(domConf.direct.lineNumber, 3);
	assert.equal(domConf.proxy.listKey, 'ss_wan_black_domain');
	assert.equal(domConf.proxy.lineNumber, 2);
	assert.equal(domConf.proxy.rawToken, 'SHARED.INVALID');

	const v4Conf = pc.conflicts.find(c => c.kind === 'exact_ip' && c.family === '4');
	assert.ok(v4Conf);
	assert.equal(v4Conf.direct.lineNumber, 3);
	assert.equal(v4Conf.proxy.lineNumber, 2);

	/* Broad coverage advisories: 192.0.2.0/24 covers 192.0.2.10/32 & 192.0.2.55; 2001:db8::/32 covers 2001:db8:1::1 & 2001:db8:2::/48; example.invalid covers sub.example.invalid */
	assert.ok(pc.broadOverlaps.length >= 4);
	assert.ok(pc.broadOverlaps.every(o => o.status === 'potential_overlap' && o.advisory === true && o.isFormatError === false));
	assert.ok(pc.broadOverlaps.some(o => o.kind === 'broad_subnet' && o.family === '4' && o.broad.normalized === '192.0.2.0/24' && o.narrow.normalized === '192.0.2.55'));
	assert.ok(pc.broadOverlaps.some(o => o.kind === 'broad_subnet' && o.family === '6' && o.broad.normalized === '2001:db8::/32' && o.narrow.normalized === '2001:db8:2::/48'));
	assert.ok(pc.broadOverlaps.some(o => o.kind === 'parent_domain' && o.broad.canonical === 'example.invalid' && o.narrow.canonical === 'sub.example.invalid'));

	/* Mode-aware precedence + never fabricates loadedVerified: true when absent */
	assert.equal(pc.precedence.winner, 'proxy', 'mode 2 gives forced-proxy precedence');
	assert.equal(pc.precedence.evidenceLevel, 'predicted');
	assert.equal(pc.precedence.loadedVerified, false);

	mgr.setModeContext({mode: '1'});
	assert.equal(mgr.precheck().precedence.winner, 'direct', 'mode 1 GFWList gives direct priority precedence');
	mgr.setModeContext({mode: '5'});
	assert.equal(mgr.precheck().precedence.winner, 'direct', 'mode 5 Global gives direct priority precedence');
	mgr.setModeContext({mode: '7', ingressMode: '2'});
	assert.equal(mgr.precheck().precedence.winner, 'proxy', 'mode 7 ingress=2 checks black sets first');
	mgr.setModeContext({mode: '7', ingressMode: '5'});
	assert.equal(mgr.precheck().precedence.winner, 'direct', 'mode 7 ingress=5 checks white sets first');

	/* Valid Fss4Nav links with source=wan */
	assert.ok(domConf.links.devices.includes('#devices?') && domConf.links.devices.includes('source=wan'));
	assert.ok(domConf.links.dig.includes('#dig?') && domConf.links.dig.includes('source=wan'));
	assert.ok(domConf.links.diag.includes('#diag?') && domConf.links.diag.includes('source=wan'));

	/* Single-box clear isolates ONLY that list; cancel restores exact raw text; unrelated IPv6 drafts & hidden keys intact */
	const savedBefore = mgr.getSavedLists();
	mgr.clearList('ss_wan_black_ip');
	assert.equal(mgr.getLists().ss_wan_black_ip, '');
	assert.equal(mgr.getLists().ss_wan_white_ip, savedBefore.ss_wan_white_ip);
	assert.equal(mgr.getLists().ss_wan_white_domain, savedBefore.ss_wan_white_domain);
	assert.equal(mgr.getLists().ss_wan_black_domain, savedBefore.ss_wan_black_domain);
	assert.equal(mgr.getUnrelatedDrafts().ss_basic_proxy_ipv6.after, '1');
	assert.equal(mgr.getHiddenPreservedKv().ss_basic_naive_server.preserved, true);
	assert.equal(mgr.getHiddenPreservedKv().ss_basic_anytls_pass.redacted, true);

	mgr.cancelDraft();
	assert.deepEqual(mgr.getLists(), savedBefore, 'cancelDraft restores exact raw text including comments & conflicting lines');
	assert.equal(mgr.getStats().dbusWrites, 0);
}

/* 5. Set Ownership, Single-IPv6 Static Edit Preserving black_list6, Digest Idempotency & #110-#112 Failure Recovery */
function testSetOwnershipIdempotencyAndFailureRecovery() {
	const dynBlack6 = ['2606:4700::dyn1', '2606:4700::dyn2'];
	const dynWhite6 = ['2400:da00::dyn1'];
	const shuntRule6 = ['2001:db8:99::/48'];

	const mgr = WB.createWblistManager({
		mode: '7',
		dnsPlan: '1',
		entry6: true,
		epoch: {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, capabilityDigest: 'cap1'},
		lists: {
			ss_wan_white_ip: '203.0.113.10\n2001:db8:a::10',
			ss_wan_black_ip: '198.51.100.10\n2001:db8:b::10',
			ss_wan_white_domain: 'direct.invalid',
			ss_wan_black_domain: 'proxy.invalid'
		},
		runtimeSets: {
			black_list6: dynBlack6,
			white_list6: dynWhite6,
			black_list: ['198.51.100.200'],
			white_list: ['203.0.113.200'],
			fss_shunt_rule6: shuntRule6
		},
		loadedEvidence: {verified: true, loadedRevision: 12, state: 'loaded'}
	});

	/* Same-count different-digest single IPv6 static edit (2001:db8:b::10 -> 2001:db8:b::20) */
	mgr.setListText('ss_wan_black_ip', '198.51.100.10\n2001:db8:b::20');
	const pc1 = mgr.precheck();
	const rowB6 = pc1.setOwnership.rows.find(r => r.name === 'black_static6');
	const rowB4 = pc1.setOwnership.rows.find(r => r.name === 'black_static');
	const rowDynB6 = pc1.setOwnership.rows.find(r => r.name === 'black_list6');
	const rowShunt = pc1.setOwnership.rows.find(r => r.name === 'fss_shunt_rule6');

	assert.equal(rowB6.owner, 'wblist_static');
	assert.equal(rowB6.dirty, true);
	assert.equal(rowB6.sameCountDifferentDigest, true, 'must detect same count with different digest');
	assert.equal(rowB4.dirty, false, 'unchanged IPv4 set must not be dirty');
	assert.equal(rowDynB6.owner, 'dns_resolver_dynamic');
	assert.equal(rowDynB6.dirty, false);
	assert.equal(rowDynB6.preservedOnStaticEdit, true);
	assert.equal(rowShunt.owner, 'shunt_compiler');
	assert.equal(rowShunt.touchedByWblist, false);

	/* Apply single IPv6 static edit: swaps ONLY black_static6, preserves black_list6 & shunt sets! */
	const app1 = mgr.applySimulated({expectedSavedRevision: 12});
	assert.equal(app1.ok, true);
	assert.equal(app1.state, 'loaded');
	assert.deepEqual(app1.swappedSets, ['black_static6']);
	assert.equal(app1.swapsExecuted, 1);
	assert.equal(app1.blackList6Preserved, true);
	assert.equal(app1.dnsLearnedPreserved, true);
	assert.equal(app1.shuntSetsPreserved, true);
	assert.equal(app1.tempSetsRemaining, 0);
	assert.equal(app1.unauthorizedDirectExits, 0);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().staticSets.black_static6.members, ['2001:db8:b::20']);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().dynamicSets.black_list6.members, dynBlack6);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().shuntSets.fss_shunt_rule6.members, shuntRule6);

	/* Repeated apply with identical digest -> idempotent no-op with 0 writes and 0 swaps! */
	const appRepeat = mgr.applySimulated({expectedSavedRevision: 13});
	assert.equal(appRepeat.ok, true);
	assert.equal(appRepeat.idempotent, true);
	assert.equal(appRepeat.noOp, true);
	assert.equal(appRepeat.writes, 0);
	assert.equal(appRepeat.swapsExecuted, 0);

	/* Dual-stack edit + second-family (black_static6) swap failure + concurrent stale WAN6 callback! */
	mgr.setListText('ss_wan_black_ip', '198.51.100.30\n2001:db8:b::30');
	const failSwap = mgr.applySimulated({
		expectedSavedRevision: 13,
		fault: 'swap_fail_v6',
		concurrentWan6: {callbackWanEpoch: 3, currentWanEpoch: 5, ready: true}
	});
	assert.equal(failSwap.ok, false);
	assert.equal(failSwap.code, 'IPSET_SWAP_FAILED');
	assert.equal(failSwap.failedSet, 'black_static6');
	assert.equal(failSwap.state, 'old_running');
	assert.equal(failSwap.rollback, 'restored');
	assert.equal(failSwap.oldPathPreserved, true);
	assert.equal(failSwap.tempSetsRemaining, 0, 'zero temp sets remaining after rollback');
	assert.equal(failSwap.unauthorizedDirectExits, 0);
	assert.equal(failSwap.dnsLearnedPreserved, true);
	assert.equal(failSwap.shuntSetsPreserved, true);
	assert.equal(failSwap.wan6Event.discarded, true, 'stale WAN6 callback discarded');
	assert.equal(failSwap.wan6Event.reason, 'STALE_WAN_EPOCH');
	/* Verify black_static was rolled back cleanly to 198.51.100.10 and black_static6 stayed at 2001:db8:b::20 */
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().staticSets.black_static.members, ['198.51.100.10']);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().staticSets.black_static6.members, ['2001:db8:b::20']);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().dynamicSets.black_list6.members, dynBlack6);

	/* Stale revision retry is rejected before mutation (must re-compare version)! */
	const staleRetry = mgr.applySimulated({expectedSavedRevision: 12});
	assert.equal(staleRetry.ok, false);
	assert.equal(staleRetry.code, 'REVISION_MISMATCH');
	assert.equal(staleRetry.writes, 0);

	/* Valid WAN6 recovery + retry with fresh revision succeeds cleanly across both families! */
	const wan6Ok = mgr.handleWan6RecoveryCallback({callbackWanEpoch: 5, currentWanEpoch: 5, ready: true});
	assert.equal(wan6Ok.discarded, false);
	assert.equal(wan6Ok.wan6Ready, true);
	const retryOk = mgr.applySimulated({expectedSavedRevision: 13});
	assert.equal(retryOk.ok, true);
	assert.equal(retryOk.state, 'loaded');
	assert.deepEqual(retryOk.swappedSets, ['black_static', 'black_static6']);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().staticSets.black_static.members, ['198.51.100.30']);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().staticSets.black_static6.members, ['2001:db8:b::30']);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().dynamicSets.black_list6.members, dynBlack6);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().shuntSets.fss_shunt_rule6.members, shuntRule6);
	assert.equal(mgr.getRuntimeSetsSnapshot().tempSetsRemaining, 0);

	/* Rollback failure -> explicit Fail-Closed protected state with backup retained + split-brain reconcile check! */
	mgr.setListText('ss_wan_black_ip', '198.51.100.40\n2001:db8:b::40');
	const rbFail = mgr.applySimulated({expectedSavedRevision: 14, fault: 'rollback_fail', failTarget: 'black_static6'});
	assert.equal(rbFail.ok, false);
	assert.equal(rbFail.state, 'protected');
	assert.equal(rbFail.guardState, 'active');
	assert.equal(rbFail.loadedRevision, null);
	assert.equal(rbFail.tempSetsRemaining, 0);
	assert.ok(rbFail.backupSetsRetained.length >= 1);
	assert.equal(rbFail.unauthorizedDirectExits, 0);

	/* Cluster 5: Reconcile WITHOUT observed sets fails closed and keeps backups + guardState! */
	const recMissing = mgr.reconcileRuntime({loadedRevision: 14});
	assert.equal(recMissing.ok, false);
	assert.equal(recMissing.code, 'OBSERVED_SETS_REQUIRED');
	assert.equal(recMissing.loadedVerified, false);
	assert.equal(recMissing.publishUnblocked, false);
	assert.ok(recMissing.backupSetsRetained.length >= 1, 'backups must NOT be dropped without observed sets');

	/* Cluster 5: Split-brain observed sets (black_static=new 40, black_static6=old 30) -> keep Fail-Closed protected! */
	const splitRec = mgr.reconcileRuntime({
		loadedRevision: 14,
		staticSets: {
			black_static: ['198.51.100.40'],
			black_static6: ['2001:db8:b::30'],
			white_static: ['203.0.113.10'],
			white_static6: ['2001:db8:a::10']
		}
	});
	assert.equal(splitRec.ok, false);
	assert.equal(splitRec.code, 'RECONCILE_SPLIT_BRAIN');
	assert.equal(splitRec.splitBrain, true);
	assert.equal(splitRec.state, 'protected');
	assert.equal(splitRec.guardState, 'protected');
	assert.equal(splitRec.loadedVerified, false);
	assert.ok(splitRec.backupSetsRetained.length >= 1, 'split-brain reconcile must retain backup sets');
	assert.equal(splitRec.publishUnblocked, false);

	/* Unknown outcome -> blocks further publish until consistent sets observed & reconciled! */
	const unk = mgr.applySimulated({expectedSavedRevision: 14, fault: 'unknown_outcome'});
	assert.equal(unk.ok, false);
	assert.equal(unk.state, 'unknown');
	assert.equal(unk.loadedRevision, null);
	assert.equal(unk.publishBlocked, true);
	assert.equal(mgr.precheck().canApply, false, 'unknown state blocks precheck canApply');
	const blocked = mgr.applySimulated({expectedSavedRevision: 14});
	assert.equal(blocked.ok, false);
	assert.equal(blocked.code, 'UNKNOWN_RECONCILE_REQUIRED');
	assert.equal(blocked.writes, 0);

	/* Cluster 5: verifyDnsResolutionPath while runtimeState === 'unknown' MUST return 'unknown' & loadedVerified: false even if probeVerified: true! */
	const dnsWhileUnknown = mgr.verifyDnsResolutionPath('sub.proxy.invalid', {dnsPlan: '1', probeVerified: true});
	assert.equal(dnsWhileUnknown.evidence, 'unknown', 'unknown runtime must NEVER fabricate probe/predicted');
	assert.equal(dnsWhileUnknown.loadedVerified, false);
	assert.equal(dnsWhileUnknown.matchedProxyDomain, true, 'subdomain sub.proxy.invalid must match proxy.invalid');
	assert.equal(dnsWhileUnknown.forwardingAction, 'proxy');

	/* Reconcile with verified consistent observed sets matching old saved baseline unblocks cleanly! */
	const rec = mgr.reconcileRuntime({
		loadedRevision: 14,
		staticSets: {
			black_static: ['198.51.100.30'],
			black_static6: ['2001:db8:b::30'],
			white_static: ['203.0.113.10'],
			white_static6: ['2001:db8:a::10']
		}
	});
	assert.equal(rec.ok, true);
	assert.equal(rec.reconciled, true);
	assert.equal(rec.publishUnblocked, true);
	assert.equal(rec.loadedVerified, true);
	assert.equal(rec.tempSetsRemaining, 0);
	assert.deepEqual(rec.backupSetsRetained, []);

	/* Cluster 5: Unverified prior state must NEVER be promoted to verified: true on prepare_fail or swap_fail! */
	const unvMgr = WB.createWblistManager({
		lists: {ss_wan_black_ip: '198.51.100.1\n2001:db8::1'},
		epoch: {savedRevision: 5, loadedRevision: 5}
		/* loadedEvidence omitted -> verified: false! */
	});
	unvMgr.setListText('ss_wan_black_ip', '198.51.100.2\n2001:db8::2');
	const unvPrep = unvMgr.applySimulated({expectedSavedRevision: 5, fault: 'prepare_fail'});
	assert.equal(unvPrep.loadedVerified, false, 'prepare_fail must NOT promote unverified loadedRevision to verified: true');
	const unvSwap = unvMgr.applySimulated({expectedSavedRevision: 5, fault: 'swap_fail_v6'});
	assert.equal(unvSwap.loadedVerified, false, 'swap_fail rollback must NOT promote unverified loadedRevision to verified: true');
	assert.equal(unvMgr.verifyDnsResolutionPath('direct.invalid', {probeVerified: true}).loadedVerified, false, 'unverified runtime must not claim loadedVerified via probeVerified');

	const retryAfterRec = mgr.applySimulated({expectedSavedRevision: 14, probeVerified: true});
	assert.equal(retryAfterRec.ok, true);
	assert.equal(retryAfterRec.state, 'loaded');
	assert.equal(retryAfterRec.tempSetsRemaining, 0);
	assert.equal(retryAfterRec.unauthorizedDirectExits, 0);
	assert.deepEqual(mgr.getRuntimeSetsSnapshot().dynamicSets.black_list6.members, dynBlack6);

	/* Verify subdomain matching & both DNS plans after verified load! */
	const dnsChina = mgr.verifyDnsResolutionPath('api.proxy.invalid', {dnsPlan: '1', probeVerified: true});
	const dnsSmart = mgr.verifyDnsResolutionPath('cdn.direct.invalid', {dnsPlan: '2', probeVerified: true});
	assert.equal(dnsChina.dnsPlanLabel, 'ChinaDNS-NG');
	assert.equal(dnsChina.matchedProxyDomain, true);
	assert.equal(dnsChina.forwardingAction, 'proxy');
	assert.equal(dnsChina.evidence, 'probe');
	assert.equal(dnsSmart.dnsPlanLabel, 'SmartDNS');
	assert.equal(dnsSmart.matchedDirectDomain, true);
	assert.equal(dnsSmart.forwardingAction, 'direct');
	assert.equal(dnsSmart.evidence, 'probe');

	/* Cluster 6: Ownership report sets dnsLearnedSetsUntouched=false when domain list digest changes! */
	mgr.setListText('ss_wan_white_domain', 'direct.invalid\nadded-direct.invalid');
	const pcDom = mgr.precheck();
	assert.equal(pcDom.setOwnership.whiteDomainDigestChanged, true);
	assert.equal(pcDom.setOwnership.dnsLearnedSetsUntouched, false, 'domain edit must report dnsLearnedSetsUntouched: false');
}

/* 6. Real Fss4Routes + Fss4Drafts Integration & S108-03/04/16/20 */
function testRoutesDraftsAndS108Cases() {
	/* Real Fss4Drafts session isolation: editing #wan registers draft without touching dns.plan or IPv6 drafts */
	const session = Drafts.createDraftSession({
		baseRevision: 12,
		savedKv: {ss_basic_dns_plan: '1', ss_basic_proxy_ipv6: '0'},
		loadedKv: {ss_basic_dns_plan: '1', ss_basic_proxy_ipv6: '0'}
	});
	session.setFieldDraft('ss_basic_proxy_ipv6', '1', {before: '0'});
	const mgr = WB.createWblistManager({
		mode: '7',
		dnsPlan: '1',
		entry6: true,
		draftSession: session,
		snapshotId: 'R12',
		schema: 2,
		kv: {fss_data_schema: '2', fss_node_current: '2', ss_basic_shunt_default_node: '2', ss_basic_mode: '7', ss_basic_dns_plan: '1'},
		epoch: {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'rules1', capabilityDigest: 'cap1'},
		nodes: [
			{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready'},
			{locator: 41, uid: 'A:u41', identity: 'u41', source: 'A', type: 4, state: 'ready'}
		],
		rules: [{id: 'video', enabled: '1', domains: ['video.invalid'], target_node_id: '2', ipv6_mode: 'node', ipv6_node_id: '41'}],
		acl: {
			mainMode: 7,
			rows: [
				{index: 1, id: 'tv', match: 'ip_mac', ip: '192.0.2.26', mac: '02:00:00:00:00:26', mode: '7', port: '443', udp: '0', quic: '1'},
				{index: 2, id: 'subnet', match: 'ip', ip: '192.0.2.0/24', mac: '', mode: '2', port: 'all', udp: '0', quic: '1'}
			]
		},
		lists: {
			ss_wan_white_ip: '203.0.113.10',
			ss_wan_black_ip: '198.51.100.10',
			ss_wan_white_domain: 'direct.invalid\nshared.invalid\nparent.invalid',
			ss_wan_black_domain: 'proxy.invalid\nshared.invalid\nsub.parent.invalid'
		}
	});

	mgr.setListText('ss_wan_black_ip', '198.51.100.10\n198.51.100.20');
	const diffModel = session.getDiffModel();
	assert.ok(diffModel.items.some(it => it.field === 'ss_basic_proxy_ipv6'), 'unrelated IPv6 draft preserved in Fss4Drafts');
	assert.ok(diffModel.items.some(it => it.field === 'ss_wan_black_ip'), 'wblist draft tracked in Fss4Drafts');
	mgr.cancelDraft();
	assert.ok(session.getDiffModel().items.some(it => it.field === 'ss_basic_proxy_ipv6'), 'canceling wblist preserves IPv6 draft in Fss4Drafts');
	assert.ok(!session.getDiffModel().items.some(it => it.field === 'ss_wan_black_ip'));

	/* Cluster 2: Real Fss4Routes compile receives exact array schema -> populated tbl.lists, LIST_CONFLICT, LIST_COVERAGE_HINT & real traceRoute list match! */
	const compiled = mgr.compileRoutes({view: 'draft'});
	assert.equal(compiled.available, true);
	assert.equal(compiled.source, 'routes.compile');
	assert.ok(compiled.tableId && typeof compiled.tableId === 'string');
	assert.ok(compiled.table && Array.isArray(compiled.table.lists) && compiled.table.lists.length >= 8, 'Fss4Routes table.lists must be populated from #101 lists array');
	assert.ok(compiled.issues.some(i => i.code === 'LIST_CONFLICT' && i.path === 'lists.shared.invalid'), 'Fss4Routes compile must emit LIST_CONFLICT for shared.invalid');
	assert.ok(compiled.issues.some(i => i.code === 'LIST_COVERAGE_HINT' && i.path === 'lists.sub.parent.invalid'), 'Fss4Routes compile must emit LIST_COVERAGE_HINT for sub.parent.invalid');

	/* traceRoute in mode 7 matches direct whitelist domain -> action: 'direct', source: 'list_direct'! */
	const trDirectDom = mgr.traceRoute({
		entry: 'lan', source4: '192.0.2.26', mac: '02:00:00:00:00:26',
		family: '4', transport: 'tcp', port: 443, domain: 'direct.invalid', address: null, dnsSource: 'trusted'
	});
	assert.equal(trDirectDom.trace.entered, true);
	assert.equal(trDirectDom.trace.action, 'direct');
	assert.equal(trDirectDom.trace.source, 'list_direct');

	/* traceRoute in mode 2 matches forced-proxy blacklist IP -> action: 'proxy', source: 'list_proxy'! */
	const trProxyIp = mgr.traceRoute({
		entry: 'lan', source4: '192.0.2.50', mac: '',
		family: '4', transport: 'tcp', port: 443, domain: null, address: '198.51.100.10', dnsSource: 'trusted'
	});
	assert.equal(trProxyIp.trace.entered, true);
	assert.equal(trProxyIp.trace.action, 'proxy');
	assert.equal(trProxyIp.trace.source, 'list_proxy');

	const pc = mgr.precheck();
	assert.equal(pc.routesCompile.available, true);
	assert.equal(pc.routesCompile.source, 'routes.compile');
	assert.ok(pc.routesCompile.tableId && typeof pc.routesCompile.tableId === 'string');
	assert.equal(pc.routesCompile.resourceDigest, pc.targetPlan.resourceDigest);

	/* S108-03: explicit ip (CIDR) & ip_mac (host vs CIDR HOST_REQUIRED), no IPv6 MAC rules */
	const acl03 = Acl.computeAclNormalizeEnvelope(Acl.makeData({
		snapshotId: 'S108_03',
		epoch: {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'r1', capabilityDigest: 'c1'},
		schema: 2,
		view: 'saved',
		mainMode: 7,
		entry6: true,
		rows: [
			Acl.makeRow({index: 1, id: 'r1', match: 'ip', ip: '192.0.2.0/24', mac: '02:00:00:00:00:26', mode: '7', port: '443'}),
			Acl.makeRow({index: 2, id: 'r2', match: 'ip_mac', ip: '192.0.2.26', mac: '02:00:00:00:00:26', mode: '7', port: '443'}),
			Acl.makeRow({index: 3, id: 'r3', match: 'ip_mac', ip: '192.0.2.0/24', mac: '02:00:00:00:00:26', mode: '7', port: '443'})
		]
	})).data;
	assert.equal(acl03.acl4[0].label, 'cidr');
	assert.equal(acl03.acl4[0].effective.mac, '', 'S108-03 explicit ip clears MAC in effective view');
	assert.equal(acl03.acl6[0].label, null);
	assert.equal(acl03.acl4[1].label, 'ip+mac');
	assert.equal(acl03.acl6[1].label, null);
	assert.equal(acl03.acl4[2].label, 'HOST_REQUIRED');
	assert.ok(acl03.issues.some(iss => iss.code === 'HOST_REQUIRED'), 'S108-03 CIDR with ip_mac must yield HOST_REQUIRED');

	/* S108-04: overlapping rows pick first match; invalid rows emit ACL_INVALID with 0 wildcards */
	const acl04 = Acl.computeAclNormalizeEnvelope(Acl.makeData({
		snapshotId: 'S108_04',
		epoch: {bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12, resourceDigest: 'r1', capabilityDigest: 'c1'},
		schema: 2,
		view: 'saved',
		mainMode: 7,
		entry6: true,
		rows: [
			Acl.makeRow({index: 1, id: 'tv0', match: 'ip', ip: '192.0.2.26', mode: '0', port: 'all'}),
			Acl.makeRow({index: 2, id: 'sub7', match: 'ip', ip: '192.0.2.0/24', mode: '7', port: 'all'}),
			Acl.makeRow({index: 3, id: 'bad', match: 'mac', ip: '', mac: 'not-a-mac', mode: '7', port: 'all'})
		],
		probes: [Acl.makeProbe('tv', {ip: '192.0.2.26', mac: '02:00:00:00:00:26'})]
	})).data;
	const tvDec4 = acl04.decisions.find(d => d.probeId === 'tv' && d.family === '4');
	assert.equal(tvDec4.aclId, 'tv0');
	assert.equal(tvDec4.reason, 'MODE_0_BYPASS');
	assert.ok(acl04.issues.some(iss => iss.code === 'ACL_INVALID'), 'S108-04 invalid MAC must emit ACL_INVALID');
	assert.equal(acl04.acl4[2].effective, null, 'S108-04 invalid row must produce 0 wildcards');

	/* S108-16: distinguish port_excluded (not_entered) vs entered no-service (fallback) vs router_ext */
	const trPortExcl = mgr.traceRoute({
		entry: 'lan', source4: '192.0.2.26', mac: '02:00:00:00:00:26',
		family: '4', transport: 'tcp', port: 80, domain: 'video.invalid', address: null, dnsSource: 'trusted'
	});
	assert.equal(trPortExcl.trace.entered, false, 'S108-16 port_excluded -> not_entered');
	const trFallback = mgr.traceRoute({
		entry: 'lan', source4: '192.0.2.26', mac: '02:00:00:00:00:26',
		family: '4', transport: 'tcp', port: 443, domain: 'other.invalid', address: null, dnsSource: 'trusted'
	});
	assert.equal(trFallback.trace.entered, true);
	assert.equal(Routes.traceResultLabel(trFallback.trace), 'fallback', 'S108-16 no_service -> fallback');
	const trExt = mgr.traceRoute({
		entry: 'ext', source4: '192.0.2.50', mac: '',
		family: '4', transport: 'tcp', port: 443, domain: 'video.invalid', address: null, dnsSource: 'trusted'
	});
	assert.equal(trExt.trace.ext, true, 'S108-16 router_ext -> ext_policy');
	assert.equal(Routes.traceResultLabel(trExt.trace), 'ext_policy');

	/* S108-20: same-count different-digest invalidates tableId and produces deterministic identical order across cold/partial */
	const tableBefore = pc.routesCompile.tableId;
	mgr.setListText('ss_wan_black_ip', '198.51.100.99');
	const pcAfter = mgr.precheck();
	assert.equal(pcAfter.listDiffs.byList.ss_wan_black_ip.sameCountDifferentDigest, true);
	assert.notEqual(pcAfter.routesCompile.tableId, tableBefore, 'S108-20 same-count different-digest must invalidate tableId');
}

/* 7. Complete Redaction Across ALL Return Paths + Non-Secret Reference Comment Preservation */
function testCompleteRedaction() {
	const pw = 'SuperSecretPass!2026';
	const tok = 'tok_live_9988776655';
	const subUrl = 'https://alice:hunter2@sub.secret.invalid/clash?token=' + tok;
	const plainSubUrl = 'https://my-private-sub.invalid/feed/9988';
	const publicRefComment = '# ref https://example.org/list';
	const authText = 'Authorization: Bearer ' + tok + ' | Authorization: Basic QWxhZGRpbjpvcGVu | Authorization: Token ' + pw + ' | Bearer standaloneTok9988';
	const red = WB.redactText(authText + ' ' + subUrl + ' ' + publicRefComment, [plainSubUrl]);
	assert.ok(!red.includes(tok));
	assert.ok(!red.includes('QWxhZGRpbjpvcGVu'));
	assert.ok(!red.includes(pw));
	assert.ok(!red.includes('hunter2'));
	assert.ok(!red.includes('sub.secret.invalid'));
	assert.ok(!red.includes('standaloneTok9988'));
	assert.ok(red.includes(publicRefComment), 'non-secret reference link comment must NOT be clobbered by redaction');

	const nested = WB.redactTree({
		note: 'Config {"password":"' + pw + '","nested":{"token":"' + tok + '"}}',
		creds: {password: pw, access_token: tok, nestedUri: 'vless://uuid-12345@srv.invalid:443#hk'},
		normalToken: '192.0.2.0/33',
		refComment: publicRefComment
	}, [pw, tok]);
	const nestedStr = JSON.stringify(nested);
	assert.ok(!nestedStr.includes(pw));
	assert.ok(!nestedStr.includes(tok));
	assert.ok(!nestedStr.includes('uuid-12345'));
	assert.equal(nested.normalToken, '192.0.2.0/33', 'non-secret IP error token must NOT be corrupted');
	assert.equal(nested.refComment, publicRefComment, 'non-secret reference link must survive redactTree verbatim');

	const draftSession = Drafts.createDraftSession({
		baseRevision: 1,
		savedKv: {ss_basic_dns_plan: '1'},
		loadedKv: {ss_basic_dns_plan: '1'}
	});
	const shuntRuleWithSecret = [{id: 'r1', remark: 'Bearer ' + tok, custom_b64: WB.base64EncodeUtf8('# ' + pw + '\nexample.invalid')}];
	const mgr = WB.createWblistManager({
		draftSession: draftSession,
		routesMod: Routes,
		kv: {
			ss_basic_mode: '2',
			ss_basic_password: pw,
			ss_online_links: plainSubUrl,
			fss_node_1: WB.base64EncodeUtf8(JSON.stringify({name: 'Node1', password: pw, server: 'srv.invalid'})),
			ss_wan_black_ip: WB.base64EncodeUtf8(publicRefComment + '\n192.0.2.1\n# ' + pw),
			ss_basic_shunt_rules: WB.base64EncodeUtf8(JSON.stringify(shuntRuleWithSecret))
		},
		nodes: [{id: '1', uid: 'n1', name: 'Node ' + pw, type: 'xray', enabled: true, ipv4: true, ipv6: true}],
		rules: [{id: 'r1', name: 'Rule ' + pw, domains: ['rule.invalid'], nodeId: '1', enabled: true}],
		acl: {
			kv: {
				ss_acl_match_1: '1',
				ss_acl_ip_1: '192.168.50.88',
				ss_acl_name_1: 'Dev ' + pw,
				ss_acl_mode_1: '2',
				ss_acl_port_1: 'all',
				ss_acl_udp_1: '0',
				ss_acl_quic_1: '0'
			},
			mainMode: 2
		},
		rawKvBase64: true,
		unrelatedDrafts: {note: 'Authorization: Bearer ' + tok + ' ' + pw}
	});

	/* Split-token secret lines in BOTH IP & domain parsers must never leak detached secret token */
	const splitTok = 'tok_live_abc123456';
	const splitInlinePass = 'MyInlinePass999';
	const ipSplitRes = WB.parseIpCidrList('Authorization: Bearer ' + splitTok + '\npassword: ' + splitInlinePass, 'ss_wan_black_ip', {stage: 'live'});
	const domSplitRes = WB.parseDomainList('Authorization: Bearer ' + splitTok + '\npassword: ' + splitInlinePass, 'ss_wan_black_domain', {stage: 'live'});
	assert.equal(ipSplitRes.ok, false);
	assert.equal(domSplitRes.ok, false);
	const splitStr = JSON.stringify({ipSplitRes, domSplitRes});
	assert.ok(!splitStr.includes(splitTok), 'split Bearer token must not leak in IP/domain parser errors');
	assert.ok(!splitStr.includes(splitInlinePass), 'split password token must not leak in IP/domain parser errors');
	assert.ok(ipSplitRes.errors.some(e => e.token === '[REDACTED]'), 'detached IP secret token must be forced to [REDACTED]');
	assert.ok(domSplitRes.errors.some(e => e.token === '[REDACTED]'), 'detached domain secret token must be forced to [REDACTED]');

	/* Edit with both secret, split-token secret & non-secret comment -> verify ALL direct return paths + routes/trace + #82 draftSession are scrubbed! */
	const setRes = mgr.setListText('ss_wan_black_ip', publicRefComment + '\n192.0.2.1\n' + subUrl + '\n# ' + plainSubUrl + '\nAuthorization: Bearer ' + splitTok + '\npassword: ' + splitInlinePass);
	const setDomRes = mgr.setListText('ss_wan_black_domain', 'example.invalid\nAuthorization: Bearer ' + splitTok + '\npassword: ' + splitInlinePass);
	const badKey1 = mgr.setListText('bad_' + pw, 'x');
	const badKey2 = mgr.clearList('Bearer ' + tok);
	const badKey2Secret = mgr.clearList('bad_' + pw);
	const badKey3 = mgr.cancelList('bad_' + subUrl);
	const hiRes = mgr.setHighlightedTarget({listKey: 'ss_wan_black_ip', note: 'Bearer ' + tok + ' ' + pw});
	const valRes = mgr.validate('live');
	const subRes = mgr.validateSubmit();
	const compiledRes = mgr.compileRoutes();
	const tracedRes = mgr.traceRoute({source4: '192.168.50.88', domain: 'example.invalid', family: '4'});
	const sanKv = mgr.getSanitizedKv();
	const decodedSanWan = WB.base64DecodeUtf8(sanKv.ss_wan_black_ip);
	const decodedSanShunt = WB.base64DecodeUtf8(sanKv.ss_basic_shunt_rules);
	const decodedSanShuntObj = JSON.parse(decodedSanShunt);
	const decodedCustomB64 = WB.base64DecodeUtf8(decodedSanShuntObj[0].custom_b64);
	const activeDrafts = draftSession.getDiffModel();
	const activeLists = mgr.getLists();
	const savedLists = mgr.getSavedLists();
	const activeVm = mgr.getViewModel();
	const activePreview = mgr.previewChanges();

	assert.ok(activeDrafts.count >= 1 && activeDrafts.items.some(i => i.field === 'ss_wan_black_ip'), '#82 draftSession should record active wblist draft before cancel');
	assert.ok(decodedSanWan.includes(publicRefComment), 'non-secret reference link preserved in sanitized kv');
	assert.ok(activeVm.lists.ss_wan_black_ip.rawText.includes(publicRefComment), 'non-secret reference link preserved in ViewModel');
	mgr.cancelDraft();
	assert.ok(mgr.getLists().ss_wan_black_ip.includes(publicRefComment), 'non-secret reference link survives cancelDraft verbatim');

	const blob = JSON.stringify({
		activeVm,
		activePreview,
		activeLists,
		savedLists,
		compiledRes,
		tracedRes,
		vmAfterCancel: mgr.getViewModel(),
		previewAfterCancel: mgr.previewChanges(),
		kv: sanKv,
		decodedSanWan,
		decodedSanShunt,
		decodedCustomB64,
		audit: mgr.getAuditLog(),
		activeDrafts,
		draftsAfterCancel: draftSession.getDiffModel(),
		unrelated: mgr.getUnrelatedDrafts(),
		setRes, setDomRes, badKey1, badKey2, badKey2Secret, badKey3, hiRes, valRes, subRes
	});
	for (const leak of [pw, tok, splitTok, splitInlinePass, 'hunter2', 'sub.secret.invalid', 'my-private-sub.invalid', 'fss_node_1', 'ss_online_links']) {
		assert.ok(!blob.includes(leak), 'secret leaked in wblist output: ' + leak);
	}
}

testStaticEs5AndHygiene();
test94ValidatorParity();
testDomainListParser();
testConflictsBroadCoverageAndPreservation();
testSetOwnershipIdempotencyAndFailureRecovery();
testRoutesDraftsAndS108Cases();
testCompleteRedaction();
console.log('tests/fss4_wblist.js: all checks passed');

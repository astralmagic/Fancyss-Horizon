#!/usr/bin/env node
/* Comprehensive unit, pure-ES5, redaction, fail-closed, real Fss4Routes/Fss4Refs/Fss4Drafts/Fss4ShuntRules
 * integration, real ss_fss4_routes.sh parity (default / BusyBox / BusyBox applets), S108-05/07/09/10/11/12/17/18/19,
 * classic Netflix/AI/YouTube dual-stack scenario, 8-hop vs 9-hop & cycles, NO_NODE_A, 4-path last-rule protection,
 * and #124 minimal runtime change plan tests for Issue #88. */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const DUAL_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-dualstack.js');
const ROUTES_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-routes.js');
const REFS_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js');
const ACL_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-acl.js');
const TXN_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js');
const DRAFTS_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js');
const SHUNT_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-shunt-rules.js');
const MANIFEST_JS = path.join(ROOT, 'fancyss', 'res', 'shunt_manifest.json.js');
const ROUTES_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_routes.sh');

global.push_data = () => { throw new Error('legacy push_data must never be called'); };
global.push_data_ws = () => { throw new Error('legacy push_data_ws must never be called'); };
global.dummy_script = () => { throw new Error('legacy dummy_script must never be called'); };

const DS = require(DUAL_JS);
const R = require(ROUTES_JS);
const Refs = require(REFS_JS);
const Drafts = require(DRAFTS_JS);
const SR = require(SHUNT_JS);

delete global.push_data;
delete global.push_data_ws;
delete global.dummy_script;

const EPOCH = {
	bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12,
	resourceDigest: 'rules1', capabilityDigest: 'cap1',
};
const TV_MAC = '02:00:00:00:00:26';

function loadRealManifest() {
	const ctx = {};
	vm.runInNewContext(fs.readFileSync(MANIFEST_JS, 'utf8'), ctx, {filename: 'shunt_manifest.json.js'});
	return ctx.SHUNT_PRESET_MANIFEST;
}

function mkNode(loc, name, uid, extra) {
	return Object.assign({
		locator: loc,
		uid: uid || ('N:u' + loc),
		identity: 'u' + loc,
		source: 'N',
		name: name || ('Node-' + loc),
		type: 4,
		state: 'ready',
		server: 'n' + loc + '.example.invalid',
		a: ['203.0.113.' + loc],
		aaaa: ['2001:db8::' + loc],
	}, extra || {});
}

function aclRow(index, id, mac) {
	return {index, id, match: 'mac', ip: null, mac, name: null, mode: '7', port: 'all', udp: null, quic: null};
}

function runRoutesShell(compileReq, snapshot, traceDevices) {
	if (process.platform === 'win32') return null;
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-ds-rt-'));
	try {
		const snapFile = path.join(tmp, 'snap.json');
		const tdir = path.join(tmp, 'tables');
		const scratch = path.join(tmp, 'scratch');
		const bin = path.join(tmp, 'bin');
		fs.mkdirSync(tdir, {recursive: true});
		fs.mkdirSync(scratch);
		fs.mkdirSync(bin);
		fs.writeFileSync(snapFile, JSON.stringify(snapshot));
		for (const cmdName of ['dbus', 'service', 'iptables', 'ip6tables', 'xray', 'dummy_script.sh']) {
			const fp = path.join(bin, cmdName);
			fs.writeFileSync(fp, '#!/bin/sh\necho "' + cmdName + '" >> "' + path.join(tmp, 'spy.log') + '"\nexit 97\n');
			fs.chmodSync(fp, 0o755);
		}
		let appletDir = null;
		const useBusybox = process.env.FSS4_DUALSTACK_JS_BUSYBOX === '1' || process.env.FSS4_BUSYBOX_APPLETS === '1';
		const busybox = process.env.FSS_TEST_BUSYBOX || 'busybox';
		if (process.env.FSS4_BUSYBOX_APPLETS === '1') {
			appletDir = path.join(tmp, 'applets');
			fs.mkdirSync(appletDir);
			for (const a of ['cat', 'mkdir', 'rm', 'chmod', 'mktemp', 'mv']) {
				fs.symlinkSync(busybox, path.join(appletDir, a));
			}
		}
		const env = Object.assign({}, process.env, {
			PATH: (appletDir ? appletDir + ':' : '') + bin + ':' + process.env.PATH,
			TMPDIR: scratch,
			FSS4_ROUTES_SNAPSHOT_FILE: snapFile,
			FSS4_ROUTES_TABLE_DIR: tdir,
			FSS4_JQ_BIN: process.env.FSS4_TEST_JQ || 'jq',
			LC_ALL: 'C',
		});
		const execCmd = (method, payload) => {
			const cmd = useBusybox ? [busybox, 'ash', ROUTES_SH, method] : ['sh', ROUTES_SH, method];
			const p = spawnSync(cmd[0], cmd.slice(1), {
				input: JSON.stringify(payload), encoding: 'utf8', env, timeout: 60000, cwd: ROOT,
			});
			assert.equal(p.status, 0, `${method} failed rc=${p.status} stderr=${p.stderr}`);
			assert.equal(p.stderr, '');
			return JSON.parse(p.stdout);
		};
		const compileOut = execCmd('routes.compile', {v: 1, method: 'routes.compile', kind: 'request', data: compileReq});
		const traces = {};
		if (compileOut.kind === 'response' && compileOut.data && compileOut.data.tableId && traceDevices) {
			for (const [k, dev] of Object.entries(traceDevices)) {
				traces[k] = execCmd('routes.trace', {
					v: 1, method: 'routes.trace', kind: 'request',
					data: {tableId: compileOut.data.tableId, epoch: compileReq.epoch, device: R.makeDevice(dev)},
				});
			}
		}
		assert.equal(fs.existsSync(path.join(tmp, 'spy.log')), false, 'forbidden side-effect binary invoked');
		return {compile: compileOut, traces};
	} finally {
		fs.rmSync(tmp, {recursive: true, force: true});
	}
}

/* 1. Strict ES5 static check, clean ES5 VM sandbox, complete redaction, and fail-closed when Fss4Routes absent! */
function testEs5SecurityRedactionAndFailClosed() {
	const src = fs.readFileSync(DUAL_JS, 'utf8');
	const stripped = src
		.replace(/\/\*[\s\S]*?\*\//g, ' ')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
	assert.ok(!src.includes('.innerHTML'), 'must never use .innerHTML');
	assert.ok(!src.includes('insertAdjacentHTML'), 'must never use insertAdjacentHTML');
	assert.ok(!/onclick\s*=/i.test(stripped) && !/setAttribute\s*\(\s*['"]onclick/i.test(src), 'must never use inline onclick');
	assert.ok(!/\b(localStorage|sessionStorage|push_data|push_data_ws|dummy_script)\b/.test(stripped), 'must never touch web storage or legacy DBus writes');

	assert.ok(!/\bObject\.assign\b/.test(stripped), 'pure ES5 forbids Object.assign');
	assert.ok(!/\b(const|let)\s+[A-Za-z_$]/.test(stripped), 'pure ES5 forbids const/let');
	assert.ok(!/=>/.test(stripped), 'pure ES5 forbids arrow functions');
	assert.ok(!/`/.test(stripped), 'pure ES5 forbids template literals');

	/* Clean ES5 browser-like VM without Buffer or TextEncoder */
	const ctx = {JSON, Object, Array, String, Number, Boolean, Math, Date, RegExp, Error, isFinite, parseInt};
	ctx.globalThis = ctx;
	vm.createContext(ctx);
	for (const dep of [TXN_JS, ACL_JS, REFS_JS, ROUTES_JS, DUAL_JS]) {
		vm.runInContext(fs.readFileSync(dep, 'utf8'), ctx, {filename: dep});
	}
	assert.ok(ctx.Fss4Dualstack && typeof ctx.Fss4Dualstack.createDualstackManager === 'function');
	const utfSample = '双栈规则 🚀 AAAA 过滤 123';
	assert.equal(ctx.Fss4Dualstack.base64DecodeUtf8(ctx.Fss4Dualstack.base64EncodeUtf8(utfSample)), utfSample);

	/* Complete redaction: Authorization Bearer/Basic/Token, subscription URL, userinfo, nested JSON passwords,
	 * Base64 ss_basic_shunt_rules/custom_presets, and raw-JSON fss_node_N! */
	const BEARER = 'eyJhbGciOiJIUzI1NiJ9.bearerSecret999';
	const BASIC = 'dXNlcjpwYXNzU2VjcmV0ODg4';
	const TOK = 'tok_secret_777666';
	const SUB = 'https://alice:pwSecret123@sub.airport.invalid/feed?token=subTok456';
	const PW = 'NestedJsonPass!5544';
	const RAW_NODE_PW = 'RawJsonNodeSecret!8899';
	const NESTED_INNER_PW = 'InnerXrayJsonPass!7744';
	const rawTree = {
		note: 'Authorization: Bearer ' + BEARER + ' | Authorization: Basic ' + BASIC + ' | Authorization: Token ' + TOK,
		subText: 'feed=' + SUB,
		nested: {jsonStr: '{"password":"' + PW + '","ok":1}', password: PW, _server: 'secret.host.invalid', safe: 'visible'},
	};
	const cleanTree = DS.redactTree(rawTree, [PW]);
	const serialized = JSON.stringify(cleanTree);
	for (const leak of [BEARER, BASIC, TOK, 'pwSecret123', 'subTok456', PW, 'secret.host.invalid']) {
		assert.ok(!serialized.includes(leak), 'redactTree leaked sensitive value: ' + leak);
	}
	assert.equal(cleanTree.nested.safe, 'visible');

	/* Cluster 3: collectSecretsFromKv parses raw-JSON fss_node_N & nested JSON; sanitizeKv scrubs Base64 rules & custom presets */
	const rawKvWithSecrets = {
		ss_basic_mode: '7',
		fss_node_1: JSON.stringify({
			name: 'RawJsonNode',
			server: 'rawjson.secret.invalid',
			password: RAW_NODE_PW,
			xray_json: JSON.stringify({outbounds: [{settings: {password: NESTED_INNER_PW}}]}),
		}),
		ss_basic_shunt_rules: DS.base64EncodeUtf8(JSON.stringify([
			{id: 'r1', enabled: '1', preset: 'netflix', target_node_id: '1', remark: 'Authorization: Bearer ' + BEARER + ' ' + RAW_NODE_PW + ' ' + NESTED_INNER_PW},
		])),
		ss_basic_shunt_custom_presets: DS.base64EncodeUtf8(JSON.stringify([
			{id: 'cp1', label: 'Feed ' + SUB, description: 'Token ' + TOK, domain_b64: DS.base64EncodeUtf8('a.invalid')},
		])),
	};
	const collectedSecs = DS.collectSecretsFromKv(rawKvWithSecrets);
	assert.ok(collectedSecs.includes(RAW_NODE_PW), 'collectSecretsFromKv must extract password from raw-JSON fss_node_N');
	assert.ok(collectedSecs.includes('rawjson.secret.invalid'), 'collectSecretsFromKv must extract server from raw-JSON fss_node_N');
	assert.ok(collectedSecs.includes(NESTED_INNER_PW), 'collectSecretsFromKv must extract nested JSON secrets inside fss_node_N');
	const sanKv = DS.sanitizeKv(rawKvWithSecrets, collectedSecs);
	assert.equal(sanKv.fss_node_1, undefined, 'fss_node_1 must be stripped from sanitizeKv');
	const decRules = DS.base64DecodeUtf8(sanKv.ss_basic_shunt_rules);
	const decPresets = DS.base64DecodeUtf8(sanKv.ss_basic_shunt_custom_presets);
	for (const leak of [BEARER, RAW_NODE_PW, NESTED_INNER_PW, 'pwSecret123', 'subTok456', TOK]) {
		assert.ok(!decRules.includes(leak), 'sanitizeKv leaked secret inside Base64 ss_basic_shunt_rules: ' + leak);
		assert.ok(!decPresets.includes(leak), 'sanitizeKv leaked secret inside Base64 ss_basic_shunt_custom_presets: ' + leak);
	}
	assert.ok(Array.isArray(JSON.parse(decRules)), 'sanitized ss_basic_shunt_rules stays valid Base64 JSON');
	assert.ok(Array.isArray(JSON.parse(decPresets)), 'sanitized ss_basic_shunt_custom_presets stays valid Base64 JSON');

	/* Fail-closed when Fss4Routes is absent! */
	const fcMgr = DS.createDualstackManager({
		routesApi: null,
		nodes: [mkNode(1, 'HK 01', 'HK:u1')],
		rules: [{id: 'nf', preset: 'netflix', action: 'proxy', target_node_id: '1', domains: ['netflix.invalid']}],
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		entry6: true,
	});
	const fcPre = fcMgr.precheck();
	assert.equal(fcPre.available, false);
	assert.equal(fcPre.canApply, false);
	assert.equal(fcPre.evidence, 'unknown');
	assert.ok(fcPre.blockingIssues.some(i => i.code === 'DEPENDENCY_MISSING'));
	const fcMat = fcMgr.getServicePathMatrix();
	assert.equal(fcMat.available, false);
	assert.equal(fcMat.code, 'DEPENDENCY_MISSING');
	assert.equal(fcMat.evidence, 'unknown');
	const fcEd = fcMgr.openRuleEditor('nf', {sourceEntry: 'overview'});
	assert.equal(fcEd.available, false);
	assert.equal(fcEd.canStage, false);
	assert.equal(fcMgr.stageRuleToDraft().ok, false);
}

/* 2. Classic #88 Netflix/AI/YouTube Dual-Stack Scenario + Single-Column Edit Isolation + Cancel + All 5 Entry Points */
function testClassicScenarioAndCrossColumnIsolation() {
	const manifest = loadRealManifest();
	const nodes = [
		mkNode(1, '香港 01', 'HK:u1'),
		mkNode(2, '东京 02', 'JP:u2'),
		mkNode(3, '新加坡 03', 'SG:u3'),
		mkNode(4, '洛杉矶 04', 'LA:u4'),
		mkNode(5, '台北 05', 'TW:u5'),
		mkNode(6, '首尔 06', 'KR:u6'),
	];
	const rules = [
		{
			id: 'netflix', enabled: true, preset: 'netflix', action: 'proxy',
			target_node_id: '2', target_node_uid: 'JP:u2', target_node_identity: 'u2',
			dialer_node_id: '3', dialer_node_uid: 'SG:u3', dialer_node_identity: 'u3',
			ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_uid: 'LA:u4', ipv6_node_identity: 'u4',
			ipv6_dialer_node_id: '',
			domains: ['netflix.invalid'],
		},
		{
			id: 'ai', enabled: true, preset: 'ai', action: 'proxy',
			target_node_id: '2', target_node_uid: 'JP:u2', target_node_identity: 'u2',
			ipv6_mode: 'inherit', domains: ['ai.invalid'],
		},
		{
			id: 'youtube', enabled: true, preset: 'youtube', action: 'proxy',
			target_node_id: '3', target_node_uid: 'SG:u3', target_node_identity: 'u3',
			ipv6_mode: 'inherit', domains: ['youtube.invalid'],
		},
		{
			id: 'gcn', enabled: true, preset: 'google-cn', action: 'direct',
			target_node_id: 'DIRECT', ipv6_mode: 'inherit', domains: ['gcn.invalid'],
		},
		{
			id: 'ads', enabled: true, preset: 'ad-reject', action: 'reject',
			target_node_id: 'REJECT', ipv6_mode: 'inherit', domains: ['ads.invalid'],
		},
	];
	const mgr = DS.createDualstackManager({
		manifest,
		nodes,
		rules,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1', identity: 'u1'},
		global6: {mode: 'node', locator: 5, targetUid: 'TW:u5', identity: 'u5'},
		entry6: true,
		policy6: 'override',
		acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
		unrelatedDrafts: {ss_basic_dns_plan: {before: '1', after: '2'}},
	});

	/* #87 and #88 share staged rules by stable ID. A reorder may not drop an
	 * in-progress column edit, but a delete or disable must invalidate it. */
	{
		const list = SR.createShuntRulesManager({manifest, nodes, rules, onRuleDraft: d => dual.acceptRuleDraft(d)});
		const dual = DS.createDualstackManager({manifest, nodes, rules, entry6: true,
			fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1', identity: 'u1'},
			onRuleDraft: d => list.acceptRuleDraft(d)});
		dual.openRuleEditor('netflix');
		dual.setEditorIpv4({target_node_id: '6'});
		list.moveRuleDown('netflix');
		assert.equal(dual.stageRuleToDraft().ok, true);
		assert.deepEqual(list.getRuleOrderIds(), dual.getRules().map(r => r.id));
		assert.equal(list.getRules()[1].target_node_id, '6');
		assert.equal(list.getRules()[1].ipv6_node_id, '4');
		assert.equal(list.getRules()[1].dialer_node_id, '3');
		list.toggleRuleEnabled('netflix', false);
		assert.equal(dual.stageRuleToDraft().code, 'RULE_DRAFT_CONFLICT');
		dual.cancelRuleEditor();
		assert.equal(dual.getRules()[1].enabled, false);
		dual.openRuleEditor('netflix');
		list.deleteRule('netflix');
		assert.equal(dual.stageRuleToDraft().code, 'RULE_DRAFT_CONFLICT');
		assert.equal(dual.openRuleEditor('netflix').code, 'RULE_NOT_FOUND');
		dual.cancelRuleEditor();
		assert.ok(!dual.getRules().some(r => r.id === 'netflix'));
		list.discardAllShuntDrafts();
		assert.deepEqual(dual.getRules().map(r => r.id), rules.map(r => r.id));
		assert.equal(dual.getRules()[0].target_node_id, '2');
	}

	/* 2a. Verify classic #88 Global IPv6 override vs fallback vs follow via unified #108 engine */
	const matOverride = mgr.getServicePathMatrix();
	assert.equal(matOverride.available, true);
	const byId = m => Object.fromEntries(m.services.map(s => [s.ruleId, s]));
	const ov = byId(matOverride);
	assert.deepEqual(ov.netflix.ipv4.path, ['SG:u3', 'JP:u2'], 'Netflix IPv4: SG 03 -> JP 02');
	assert.deepEqual(ov.netflix.ipv6.path, ['LA:u4'], 'Netflix IPv6 explicit stays LA 04 under override');
	assert.equal(ov.netflix.ipv6.source, 'explicit6');
	assert.deepEqual(ov.ai.ipv6.path, ['TW:u5'], 'AI inherit switches to global TW 05 under override');
	assert.equal(ov.ai.ipv6.source, 'global6');
	assert.deepEqual(ov.youtube.ipv6.path, ['TW:u5'], 'YouTube inherit switches to global TW 05 under override');
	assert.equal(ov.youtube.ipv6.source, 'global6');
	assert.deepEqual(matOverride.fallback.ipv6.path, ['TW:u5'], 'Unmatched fallback uses global TW 05 under override');
	assert.equal(ov.gcn.ipv6.action, 'direct', 'Direct rule NEVER silently becomes proxy under override');
	assert.equal(ov.gcn.ipv6.source, 'inherit4');
	assert.equal(ov.ads.ipv6.action, 'reject', 'Reject rule NEVER silently becomes proxy under override');
	assert.equal(ov.ads.ipv6.source, 'inherit4');

	/* Switch to fallback-only (仅兜底) */
	mgr.setGlobalIpv6Priority('fallback');
	const matFallback = mgr.getServicePathMatrix();
	const fb = byId(matFallback);
	assert.deepEqual(fb.netflix.ipv6.path, ['LA:u4'], 'Netflix stays LA 04 under fallback');
	assert.deepEqual(fb.ai.ipv6.path, ['JP:u2'], 'AI keeps its own path under fallback');
	assert.equal(fb.ai.ipv6.source, 'inherit4');
	assert.deepEqual(fb.youtube.ipv6.path, ['SG:u3'], 'YouTube keeps its own path under fallback');
	assert.equal(fb.youtube.ipv6.source, 'inherit4');
	assert.deepEqual(matFallback.fallback.ipv6.path, ['TW:u5'], 'Unmatched fallback uses TW 05 under fallback');

	/* Conditional visibility checks on #dual */
	const dualVm7Node = mgr.getViewModel('dual');
	assert.equal(dualVm7Node.showNodeSelector, true);
	assert.equal(dualVm7Node.showPrioritySelector, true);
	mgr.setGlobalIpv6Outbound('follow');
	const dualVm7Follow = mgr.getViewModel('dual');
	assert.equal(dualVm7Follow.showNodeSelector, false);
	assert.equal(dualVm7Follow.showPrioritySelector, false);
	assert.deepEqual(dualVm7Follow.matrix.fallback.ipv6.path, ['HK:u1'], 'Global follow -> unmatched uses fallback HK 01');
	mgr.setGlobalIpv6Outbound('reject');
	assert.equal(mgr.getViewModel('dual').showNodeSelector, false);
	assert.equal(mgr.getViewModel('dual').showPrioritySelector, true);
	mgr.setGlobalIpv6Outbound('direct');
	assert.equal(mgr.getViewModel('dual').showNodeSelector, false);
	assert.equal(mgr.getViewModel('dual').showPrioritySelector, true);
	mgr.setMode('2');
	assert.equal(mgr.getViewModel('dual').showPrioritySelector, false, 'Single-node mode hides priority selector');
	mgr.setMode('7');
	mgr.setGlobalIpv6Outbound('node');
	mgr.setGlobalIpv6Priority('override');

	/* Turning IPv6 OFF -> ON preserves explicit Netflix IPv6 branch & configuredTargets quota! */
	const quotaOn = mgr.precheck().quota;
	mgr.setGlobalIpv6Enabled(false);
	const vmOff = mgr.getViewModel('dual');
	assert.equal(vmOff.entry6, false);
	assert.ok(vmOff.disabledNotice.includes('保留'));
	assert.equal(mgr.getRules()[0].ipv6_mode, 'node', 'IPv6 off preserves Netflix ipv6_mode');
	assert.equal(mgr.getRules()[0].ipv6_node_id, '4', 'IPv6 off preserves Netflix LA 04');
	assert.equal(vmOff.quota.configuredTargets, quotaOn.configuredTargets, 'IPv6 off preserves configuredTargets quota');
	assert.ok(vmOff.quota.runtimeTargets < quotaOn.runtimeTargets, 'runtimeTargets drops paused IPv6 targets when entry6=false');
	assert.ok(!vmOff.quota.runtimeTargetIds.includes('LA:u4'), 'paused explicit IPv6 target LA:u4 excluded from runtimeTargetIds');
	mgr.setGlobalIpv6Enabled(true);
	assert.deepEqual(byId(mgr.getServicePathMatrix()).netflix.ipv6.path, ['LA:u4'], 'IPv6 off -> on restores LA 04 cleanly');

	/* 2b. All 5 entry points open the exact same unified dual-stack editor */
	for (const entry of ['overview', 'rules', 'library', 'custom', 'nodes']) {
		const p = mgr.openRuleEditor('netflix', {sourceEntry: entry});
		assert.equal(p.open, true);
		assert.equal(p.sourceEntry, entry);
		assert.equal(p.rule.id, 'netflix');
		assert.ok(p.presetMeta.policyBadge);
	}

	/* 2c. Replace ONLY Netflix IPv4 landing JP 02 -> KR 06; front SG 03, IPv6 LA 04, system & fallback unchanged! */
	mgr.openRuleEditor('netflix', {sourceEntry: 'nodes'});
	const prevEdited = mgr.setEditorIpv4({target_node_id: '6'});
	assert.equal(prevEdited.canStage, true);
	assert.deepEqual(prevEdited.ipv4.chain.path, ['SG:u3', 'KR:u6'], 'Only IPv4 landing changed; SG 03 front preserved!');
	assert.deepEqual(prevEdited.ipv6.chain.path, ['LA:u4'], 'IPv6 LA 04 completely untouched!');
	assert.deepEqual(prevEdited.diff.changed.map(c => c.scope), ['ipv4.target']);
	assert.ok(prevEdited.diff.unchanged.some(u => u.scope === 'ipv4.front'));
	assert.ok(prevEdited.diff.unchanged.some(u => u.scope === 'ipv6.target'));
	assert.ok(prevEdited.diff.unchanged.some(u => u.scope === 'system'));
	assert.ok(prevEdited.diff.unchanged.some(u => u.scope === 'fallback'));

	/* Cancel restores exact original values & zero writes! */
	const cancelRes = mgr.cancelRuleEditor();
	assert.equal(cancelRes.cancelled, true);
	assert.equal(cancelRes.writes, 0);
	assert.equal(mgr.getRules()[0].target_node_id, '2', 'Cancel restored original JP 02');
	assert.equal(mgr.getRules()[0].dialer_node_id, '3', 'Cancel preserved SG 03 front');
	assert.equal(mgr.getRules()[0].ipv6_node_id, '4', 'Cancel preserved LA 04 IPv6');
	assert.deepEqual(mgr.getUnrelatedDrafts(), {ss_basic_dns_plan: {before: '1', after: '2'}});

	/* Editing IPv4 action proxy -> direct -> proxy preserves hidden IPv6 LA 04 AND hidden IPv4 front */
	mgr.openRuleEditor('netflix', {sourceEntry: 'rules'});
	mgr.setEditorIpv4({action: 'direct'});
	assert.equal(mgr.previewEditor().ipv4.showFrontSelector, false, 'Direct hides IPv4 front selector');
	assert.equal(mgr.previewEditor().rule.ipv6_node_id, '4', 'Switching IPv4 to direct preserves hidden IPv6 LA 04');
	mgr.setEditorIpv4({action: 'proxy'});
	assert.deepEqual(mgr.previewEditor().ipv4.chain.path, ['SG:u3', 'JP:u2'], 'Switching IPv4 back restores hidden node & front');
	mgr.cancelRuleEditor();
	assert.equal(mgr.getStats().writes, 0);
}

/* 3. Tri-state front semantics (#106 Decision C), 8-hop vs 9-hop, self/indirect cycle, capability loss, and NO_NODE_A (S108-05/07) */
function testTriStateFrontsChainsCyclesAndNoNodeA() {
	/* 3a. Tri-state front: inherit ("") vs explicit disable ("NONE") vs fixed override */
	const n1 = mkNode(1, 'Landing-1', 'N:1', {dialerRaw: '2', dialerIdent: 'u2'});
	const n2 = mkNode(2, 'DefaultFront-2', 'N:2');
	const n3 = mkNode(3, 'OverrideFront-3', 'N:3');
	const cInh = DS.resolveFrontChain([n1, n2, n3], {id: '1'}, {mode: 'inherit', id: ''}, {family: 'ipv4'});
	const cNone = DS.resolveFrontChain([n1, n2, n3], {id: '1'}, {mode: 'none', id: 'NONE'}, {family: 'ipv4'});
	const cFix = DS.resolveFrontChain([n1, n2, n3], {id: '1'}, {mode: 'fixed', id: '3'}, {family: 'ipv4'});
	assert.deepEqual(cInh.path, ['N:2', 'N:1'], 'inherit ("") follows node _dialer_proxy');
	assert.deepEqual(cNone.path, ['N:1'], 'NONE disables front even when node has _dialer_proxy');
	assert.equal(cNone.frontDisabledExplicitly, true);
	assert.deepEqual(cFix.path, ['N:3', 'N:1'], 'fixed overrides node _dialer_proxy');

	/* 3b. 8-hop valid vs 9-hop CHAIN_DEPTH (pinned to exact family & node!) */
	const chainNodes = [];
	for (let i = 1; i <= 9; i++) {
		chainNodes.push(mkNode(i, 'Hop-' + i, 'H:' + i, i < 9 ? {dialerRaw: String(i + 1), dialerIdent: 'u' + (i + 1)} : {}));
	}
	const hop8 = DS.resolveFrontChain(chainNodes, {id: '2'}, {mode: 'inherit'}, {family: 'ipv4'});
	assert.equal(hop8.ok, true, '8-hop chain (Hop-9 -> ... -> Hop-2) must be valid');
	assert.equal(hop8.hopCount, 8);
	assert.equal(hop8.path[0], 'H:9');
	assert.equal(hop8.path[7], 'H:2');

	const hop9 = DS.resolveFrontChain(chainNodes, {id: '1'}, {mode: 'inherit'}, {family: 'ipv6'});
	assert.equal(hop9.ok, false, '9-hop chain must fail with CHAIN_DEPTH');
	assert.equal(hop9.errors[0].code, 'CHAIN_DEPTH');
	assert.equal(hop9.errors[0].family, 'ipv6', 'Error pinned to ipv6 family');
	assert.equal(hop9.errors[0].nodeUid, 'H:9', 'Error pinned to exact 9th hop node');

	/* 3c. Self-loop & indirect cycle when changing landing node -> blocks staging; fix changes ONLY target branch! */
	const cycNodes = [
		mkNode(1, 'A', 'C:1', {dialerRaw: '2', dialerIdent: 'u2'}),
		mkNode(2, 'B', 'C:2', {dialerRaw: '3', dialerIdent: 'u3'}),
		mkNode(3, 'C', 'C:3', {dialerRaw: '1', dialerIdent: 'u1'}),
		mkNode(4, 'Clean-4', 'C:4'),
		mkNode(5, 'IPv6-5', 'C:5'),
	];
	const cycMgr = DS.createDualstackManager({
		nodes: cycNodes,
		rules: [{
			id: 'r1', enabled: true, preset: 'netflix', action: 'proxy',
			target_node_id: '4', target_node_uid: 'C:4', target_node_identity: 'u4',
			ipv6_mode: 'node', ipv6_node_id: '5', ipv6_node_uid: 'C:5', ipv6_node_identity: 'u5',
			domains: ['netflix.invalid'],
		}],
		fallback: {binding: 'fixed', locator: 4, targetUid: 'C:4'},
		entry6: true,
		epoch: EPOCH,
	});
	cycMgr.openRuleEditor('r1', {sourceEntry: 'rules'});
	/* Self-loop: landing 4 with fixed front 4 */
	const selfPrev = cycMgr.setEditorIpv4({front4Mode: 'fixed', dialer_node_id: '4'});
	assert.equal(selfPrev.canStage, false);
	assert.equal(selfPrev.ipv4.errors[0].code, 'CHAIN_CYCLE');
	assert.equal(selfPrev.ipv4.errors[0].family, 'ipv4');
	assert.equal(cycMgr.stageRuleToDraft().ok, false);
	/* Indirect cycle: landing 1 -> 2 -> 3 -> 1 */
	const indPrev = cycMgr.setEditorIpv4({front4Mode: 'inherit', dialer_node_id: '', target_node_id: '1'});
	assert.equal(indPrev.canStage, false);
	assert.equal(indPrev.ipv4.errors[0].code, 'CHAIN_CYCLE');
	assert.equal(indPrev.ipv4.errors[0].family, 'ipv4');
	assert.equal(indPrev.ipv6.errors.length, 0, 'IPv6 column remains clean');
	/* Fix IPv4 back to clean node 4 -> only target branch valid & IPv6 C:5 preserved */
	const fixPrev = cycMgr.setEditorIpv4({target_node_id: '4'});
	assert.equal(fixPrev.canStage, true);
	assert.deepEqual(fixPrev.ipv6.chain.path, ['C:5']);
	assert.equal(cycMgr.stageRuleToDraft().ok, true);

	/* 3d. Protocol capability enforcement (SS tls obfs, SSR, Lite Full-only 6/7/9) */
	const ssTls = mkNode(10, 'SS-TLS', 'P:10', {type: 0, ssObfs: 'tls'});
	const ssr = mkNode(11, 'SSR', 'P:11', {type: 1});
	const naive = mkNode(12, 'Naive', 'P:12', {type: 6});
	assert.equal(DS.resolveFrontChain([ssTls], {id: '10'}, {mode: 'none'}, {family: 'ipv4', edition: 'full'}).errors[0].code, 'CAPABILITY_LOSS');
	assert.equal(DS.resolveFrontChain([ssr], {id: '11'}, {mode: 'none'}, {family: 'ipv4', edition: 'full'}).errors[0].code, 'CAPABILITY_LOSS');
	assert.equal(DS.resolveFrontChain([naive], {id: '12'}, {mode: 'none'}, {family: 'ipv4', edition: 'lite'}).errors[0].code, 'ACTIVE_UNSUPPORTED');

	/* 3e. S108-05 & S108-07: NO_NODE_A blocks cleanly when nodeV4Only=1 & node has AAAA-only (NEVER direct!) + real ss_fss4_routes.sh parity */
	const v6OnlyNode = mkNode(20, 'AAAA-Only', 'V6:20', {server: 'v6only.example.invalid', a: [], aaaa: ['2001:db8::20'], nodeA: 0, nodeAAAA: 1});
	const okNode = mkNode(21, 'Dual-21', 'OK:21');
	const noAMgr = DS.createDualstackManager({
		nodes: [okNode, v6OnlyNode],
		rules: [{
			id: 'nf', enabled: true, preset: 'netflix', action: 'proxy',
			target_node_id: '20', target_node_uid: 'V6:20', target_node_identity: 'u20',
			ipv6_mode: 'reject', domains: ['netflix.invalid'],
		}],
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'OK:21', locator: 21, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 21, targetUid: 'OK:21'},
		entry6: true,
		nodeV4Only: true,
		dnsRecords: {'v6only.example.invalid': {a: [], aaaa: ['2001:db8::20']}},
		acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	const noAPre = noAMgr.precheck();
	assert.equal(noAPre.canApply, false, 'S108-05: NO_NODE_A must block precheck');
	assert.ok(noAPre.blockingIssues.some(i => i.code === 'NO_NODE_A'));
	const noAEd = noAMgr.openRuleEditor('nf', {sourceEntry: 'rules'});
	assert.equal(noAEd.canStage, false, 'Editor must block staging when NO_NODE_A');
	assert.equal(noAEd.ipv4.errors[0].code, 'NO_NODE_A');
	assert.equal(noAEd.ipv4.errors[0].silentDirect, false, 'MUST NOT silently convert business exit to direct');
	assert.equal(noAEd.ipv4.errors[0].dropAllAAAA, false);

	/* Real ss_fss4_routes.sh parity for S108-05! */
	const builtNoA = noAMgr.buildRoutesSnapshot({view: 'draft'});
	const shNoA = runRoutesShell(builtNoA.compileData, builtNoA.snapshot);
	if (shNoA) {
		assert.equal(shNoA.compile.kind, 'response');
		assert.equal(shNoA.compile.data.tableId, null, 'ss_fss4_routes.sh blocks NO_NODE_A with tableId=null');
		assert.ok(shNoA.compile.data.issues.some(i => i.code === 'NO_NODE_A'));
	}

	/* S108-07: nodeV4Only=false allows AAAA-only node when WAN6 ready, preserving business AAAA keep/keep/filter */
	noAMgr.setNodeIpv4Only(false);
	const okDual = noAMgr.precheck();
	assert.equal(okDual.canApply, true, 'S108-07: nodeV4Only=false allows AAAA-only node');
	const trDual = noAMgr.traceDualstackDomain('netflix.invalid');
	assert.equal(trDual.ipv4.action, 'proxy');
	assert.equal(trDual.ipv6.action, 'reject');
	assert.equal(trDual.ipv6.dnsA, 'keep');
	assert.equal(trDual.ipv6.dnsAAAA, 'filter');
}

/* 4. S108-09 / S108-10 / S108-11 / S108-12 AB Vectors + Real ss_fss4_routes.sh Parity (china & smart!) */
function testAbVectorsAndShellParity() {
	const vectors = [
		{order: 'AB', policy6: 'override', b6: '4', exp4: 1, exp6: 4, filterAAAA: false},
		{order: 'AB', policy6: 'fallback', b6: '4', exp4: 1, exp6: 1, filterAAAA: false},
		{order: 'BA', policy6: 'override', b6: '4', exp4: 2, exp6: 4, filterAAAA: false},
		{order: 'AB', policy6: 'override', b6: 'reject', exp4: 1, exp6: 'reject', filterAAAA: true},
	];
	const nodes = [1, 2, 4, 5].map(i => mkNode(i, 'Node-' + i, 'N:' + i));

	for (const resolver of ['china', 'smart']) {
		for (const vec of vectors) {
			const rA = {id: 'A', enabled: true, action: 'proxy', target_node_id: '1', target_node_uid: 'N:1', target_node_identity: 'u1', ipv6_mode: 'inherit', domains: ['overlap.invalid']};
			const rB = vec.b6 === 'reject'
				? {id: 'B', enabled: true, action: 'proxy', target_node_id: '2', target_node_uid: 'N:2', target_node_identity: 'u2', ipv6_mode: 'reject', domains: ['overlap.invalid']}
				: {id: 'B', enabled: true, action: 'proxy', target_node_id: '2', target_node_uid: 'N:2', target_node_identity: 'u2', ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_uid: 'N:4', ipv6_node_identity: 'u4', domains: ['overlap.invalid']};
			const rules = vec.order === 'AB' ? [rA, rB] : [rB, rA];
			const mgr = DS.createDualstackManager({
				nodes,
				rules,
				systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'N:1', locator: 1, front: 'inherit', frontUid: null},
				fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
				global6: {mode: 'node', locator: 5, targetUid: 'N:5', identity: 'u5'},
				entry6: true,
				policy6: vec.policy6,
				resolver,
				acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
				epoch: EPOCH,
			});
			const dt = mgr.traceDualstackDomain({domain: 'overlap.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC});
			assert.equal(dt.ok, true);
			assert.equal(dt.ipv4Detail.landingLocator, vec.exp4, `v4 mismatch ${resolver} ${vec.order}/${vec.policy6}/${vec.b6}`);
			const actual6 = dt.ipv6.action === 'reject' ? 'reject' : dt.ipv6Detail.landingLocator;
			assert.equal(actual6, vec.exp6, `v6 mismatch ${resolver} ${vec.order}/${vec.policy6}/${vec.b6}`);
			assert.equal(dt.ipv6.dnsA, 'keep', 'A must always be kept');
			assert.equal(dt.ipv6.dnsAAAA === 'filter', vec.filterAAAA, 'AAAA filter mismatch');

			/* Real ss_fss4_routes.sh parity across default/busybox/applets! */
			const built = mgr.buildRoutesSnapshot({view: 'draft'});
			const shRes = runRoutesShell(built.compileData, built.snapshot, {
				v4: {family: '4', domain: 'overlap.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC},
				v6: {family: '6', domain: 'overlap.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC},
			});
			if (shRes) {
				const jsCompile = mgr.compileRoutes({view: 'draft'}).envelope;
				assert.deepEqual(shRes.compile, jsCompile, `shell/JS compile parity failed (${resolver} ${vec.order}/${vec.policy6}/${vec.b6})`);
				assert.deepEqual(shRes.traces.v4.data, dt.ipv4, 'shell/JS v4 trace parity failed');
				assert.deepEqual(shRes.traces.v6.data, dt.ipv6, 'shell/JS v6 trace parity failed');
			}
		}
	}

	/* S108-10: IP literal destination under reject6 -> route6=reject, dns=not_applicable, domainInferred=false (BOTH china & smart!) */
	for (const res10 of ['china', 'smart']) {
		const ipMgr = DS.createDualstackManager({
			nodes,
			rules: [{id: 'ipR', enabled: true, action: 'proxy', target_node_id: '1', target_node_uid: 'N:1', ipv6_mode: 'reject', ips: ['2001:db8::/32']}],
			fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
			entry6: true,
			resolver: res10,
			acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
			epoch: EPOCH,
		});
		const ipTrace = ipMgr.traceRoute({family: '6', domain: null, address: '2001:db8::7', source4: '192.0.2.26', mac: TV_MAC});
		assert.equal(ipTrace.data.action, 'reject', `S108-10 (${res10}) route6=reject`);
		assert.equal(ipTrace.data.dnsA, 'not_applicable', `S108-10 (${res10}) dnsA=not_applicable`);
		assert.equal(ipTrace.data.dnsAAAA, 'not_applicable', `S108-10 (${res10}) dnsAAAA=not_applicable`);
		assert.equal(ipTrace.detail.domainInferred, false, `S108-10 (${res10}) domainInferred=false`);
	}

	/* S108-06: Cached AAAA (cache.AAAA / dialerCache) under BOTH china & smart + real ss_fss4_routes.sh parity! */
	for (const res06 of ['china', 'smart']) {
		const cachedFront = mkNode(11, 'Cached-Front', 'CF:11', {
			server: 'front-cached.example.invalid', a: ['203.0.113.11'], aaaa: ['2001:db8::11'],
			nodeA: 1, nodeAAAA: 1, dialerCache: 'AAAA',
		});
		const cachedLand = mkNode(12, 'Cached-Land', 'CL:12', {
			server: 'land-cached.example.invalid', a: ['203.0.113.12'], aaaa: ['2001:db8::12'],
			nodeA: 1, nodeAAAA: 1, dialerRaw: '11', dialerIdent: 'u11', dialerCache: 'AAAA',
		});
		const s06Mgr = DS.createDualstackManager({
			nodes: [cachedFront, cachedLand],
			rules: [{
				id: 'r06', enabled: true, action: 'proxy',
				target_node_id: '12', target_node_uid: 'CL:12', target_node_identity: 'u12',
				ipv6_mode: 'inherit', domains: ['cached.invalid'],
			}],
			systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'CL:12', locator: 12, front: 'inherit', frontUid: null},
			fallback: {binding: 'fixed', locator: 12, targetUid: 'CL:12'},
			entry6: true,
			nodeV4Only: true,
			resolver: res06,
			cache: {AAAA: {'front-cached.example.invalid': ['2001:db8::11'], 'land-cached.example.invalid': ['2001:db8::12']}},
			acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
			epoch: EPOCH,
		});
		const ed06 = s06Mgr.openRuleEditor('r06', {sourceEntry: 'rules'});
		assert.equal(ed06.canStage, true, `S108-06 (${res06}) with A record succeeds even when cached AAAA exists`);
		assert.ok(ed06.ipv4.chain.dnsChecks.every(d => d.query === 'A' && d.reuseAAAA === false && d.cacheDropped === true),
			`S108-06 (${res06}) must drop cached AAAA and query A only`);
		const comp06 = s06Mgr.compileRoutes({view: 'draft'});
		assert.equal(comp06.detail.canApply, true);
		assert.ok(comp06.detail.nodeLookups.some(nl => nl.uid === 'CF:11' && nl.cacheDropped === true && nl.query === 'A' && nl.reuseAAAA === false),
			`S108-06 (${res06}) Fss4Routes compile nodeLookups must report cacheDropped=true`);
		const tr06 = s06Mgr.traceDualstackDomain({domain: 'cached.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC});
		assert.equal(tr06.ipv4.nodeLookup, 'A');
		assert.equal(tr06.ipv6.dnsA, 'keep');
		assert.equal(tr06.ipv6.dnsAAAA, 'keep', `S108-06 (${res06}) business AAAA stays untouched`);
		const built06 = s06Mgr.buildRoutesSnapshot({view: 'draft'});
		const sh06 = runRoutesShell(built06.compileData, built06.snapshot, {
			v4: {family: '4', domain: 'cached.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC},
			v6: {family: '6', domain: 'cached.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC},
		});
		if (sh06) {
			assert.deepEqual(sh06.compile, comp06.envelope, `S108-06 (${res06}) shell/JS compile parity`);
			assert.deepEqual(sh06.traces.v4.data, tr06.ipv4);
			assert.deepEqual(sh06.traces.v6.data, tr06.ipv6);
		}
	}

	/* All 5 global IPv6 modes (off/follow/node/reject/direct) + explicit rule reject with path, dnsA/dnsAAAA & runtimeMode! */
	const g5Nodes = [mkNode(1, 'HK 01', 'HK:u1'), mkNode(2, 'JP 02', 'JP:u2'), mkNode(5, 'TW 05', 'TW:u5')];
	const g5Rules = [
		{id: 'inh', enabled: true, action: 'proxy', target_node_id: '2', target_node_uid: 'JP:u2', ipv6_mode: 'inherit', domains: ['inh.invalid']},
		{id: 'rej', enabled: true, action: 'proxy', target_node_id: '2', target_node_uid: 'JP:u2', ipv6_mode: 'reject', domains: ['rej.invalid']},
	];
	const g5Cases = [
		{name: 'off', entry6: false, outbound: 'follow', policy6: 'fallback', rtMode: 'off', inhAct: 'none', inhSrc: 'entry6', fbAct: 'none', rejDnsA: 'keep', rejDnsAAAA: 'filter'},
		{name: 'follow', entry6: true, outbound: 'follow', policy6: 'fallback', rtMode: 'tproxy_v6', inhAct: 'proxy', inhSrc: 'inherit4', fbAct: 'proxy', rejDnsA: 'keep', rejDnsAAAA: 'filter'},
		{name: 'node', entry6: true, outbound: 'node', policy6: 'override', rtMode: 'tproxy_v6', inhAct: 'proxy', inhSrc: 'global6', fbAct: 'proxy', rejDnsA: 'keep', rejDnsAAAA: 'filter'},
		{name: 'reject', entry6: true, outbound: 'reject', policy6: 'override', rtMode: 'tproxy_v6', inhAct: 'reject', inhSrc: 'global6', fbAct: 'reject', rejDnsA: 'keep', rejDnsAAAA: 'filter'},
		{name: 'direct', entry6: true, outbound: 'direct', policy6: 'override', rtMode: 'tproxy_v6', inhAct: 'direct', inhSrc: 'global6', fbAct: 'direct', rejDnsA: 'keep', rejDnsAAAA: 'filter'},
	];
	for (const gc of g5Cases) {
		const gm = DS.createDualstackManager({
			nodes: g5Nodes,
			rules: g5Rules,
			systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
			fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
			global6: gc.outbound === 'node' ? {mode: 'node', locator: 5, targetUid: 'TW:u5', identity: 'u5'} : {mode: gc.outbound},
			entry6: gc.entry6,
			policy6: gc.policy6,
			acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
			epoch: EPOCH,
		});
		const vm5 = gm.getViewModel('dual');
		assert.equal(vm5.runtimeMode.runtimeMode, gc.rtMode, `global6 mode=${gc.name} runtimeMode`);
		const trInh = gm.traceDualstackDomain({domain: 'inh.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC});
		const trRej = gm.traceDualstackDomain({domain: 'rej.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC});
		const trFb = gm.traceDualstackDomain({domain: 'unmatched.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC});
		assert.equal(trInh.ipv6.action, gc.inhAct, `global6 mode=${gc.name} inh v6 action`);
		assert.equal(trInh.ipv6.source, gc.inhSrc, `global6 mode=${gc.name} inh v6 source`);
		assert.equal(trFb.ipv6.action, gc.fbAct, `global6 mode=${gc.name} fallback v6 action`);
		if (gc.name === 'node') {
			assert.deepEqual(trInh.ipv6.path, ['TW:u5']);
			assert.deepEqual(trFb.ipv6.path, ['TW:u5']);
		} else if (gc.name === 'follow') {
			assert.deepEqual(trInh.ipv6.path, ['JP:u2']);
			assert.deepEqual(trFb.ipv6.path, ['HK:u1']);
		}
		assert.equal(trRej.ipv6.dnsA, gc.rejDnsA, `global6 mode=${gc.name} explicit reject keeps A`);
		assert.equal(trRej.ipv6.dnsAAAA, gc.rejDnsAAAA, `global6 mode=${gc.name} explicit reject filters AAAA`);
		if (gc.entry6) assert.equal(trRej.ipv6.action, 'reject', `global6 mode=${gc.name} explicit reject stays reject`);
	}

	/* S108-11: Direct & Reject A (inherit) before B6=4 under override stays direct/reject & never uses global */
	for (const act of ['direct', 'reject']) {
		const m11 = DS.createDualstackManager({
			nodes,
			rules: [
				{id: 'A', enabled: true, action: act, target_node_id: act.toUpperCase(), ipv6_mode: 'inherit', domains: ['overlap.invalid']},
				{id: 'B', enabled: true, action: 'proxy', target_node_id: '2', target_node_uid: 'N:2', ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_uid: 'N:4', domains: ['overlap.invalid']},
			],
			fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
			global6: {mode: 'node', locator: 5, targetUid: 'N:5'},
			entry6: true,
			policy6: 'override',
			acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
			epoch: EPOCH,
		});
		const t11 = m11.traceRoute({family: '6', domain: 'overlap.invalid', source4: '192.0.2.26', mac: TV_MAC});
		assert.equal(t11.data.action, act);
		assert.equal(t11.detail.usedGlobal, false);
	}

	/* S108-12: entry6=false -> not_entered; invalid explicit target -> blocked with fallthrough=false */
	const m12Off = DS.createDualstackManager({
		nodes,
		rules: [{id: 'A', enabled: true, action: 'proxy', target_node_id: '1', target_node_uid: 'N:1', ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_uid: 'N:4', domains: ['x.invalid']}],
		fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
		entry6: false,
		acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	const t12Off = m12Off.traceRoute({family: '6', domain: 'x.invalid', source4: '192.0.2.26', mac: TV_MAC});
	assert.equal(t12Off.data.entered, false);
	assert.equal(t12Off.detail.fallthrough, false);

	const m12Bad = DS.createDualstackManager({
		nodes,
		rules: [
			{id: 'A', enabled: true, action: 'proxy', target_node_id: '1', target_node_uid: 'N:1', ipv6_mode: 'node', ipv6_node_id: '999', ipv6_node_uid: 'N:999', domains: ['x.invalid']},
			{id: 'B', enabled: true, action: 'proxy', target_node_id: '2', target_node_uid: 'N:2', ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_uid: 'N:4', domains: ['x.invalid']},
		],
		fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
		entry6: true,
		acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	const t12Bad = m12Bad.traceRoute({family: '6', domain: 'x.invalid', source4: '192.0.2.26', mac: TV_MAC});
	assert.equal(t12Bad.data.action, 'blocked', 'Dangling explicit target must block, never fall through to B');
	assert.equal(t12Bad.detail.fallthrough, false);
}

/* 5. S108-17 (16/17 rows) & S108-18 (8/9 unique enabled targets with dormant IPv6) */
function testQuotaBoundaries() {
	const nodes = Array.from({length: 10}, (_, i) => mkNode(i + 1, 'Node-' + (i + 1), 'Q:' + (i + 1)));
	const rules16 = Array.from({length: 16}, (_, i) => ({
		id: 'r' + (i + 1), enabled: i < 15, action: 'proxy', target_node_id: '1', target_node_uid: 'Q:1', domains: ['d' + i + '.invalid'],
	}));
	assert.equal(DS.computeDualstackQuota(rules16, nodes, {entry6: true}).ok, true, '16 stored rows (incl. disabled) OK');
	const rules17 = rules16.concat([{id: 'r17', enabled: false, action: 'proxy', target_node_id: '1', target_node_uid: 'Q:1', domains: ['d17.invalid']}]);
	const q17 = DS.computeDualstackQuota(rules17, nodes, {entry6: true});
	assert.equal(q17.rowLimitExceeded, true);
	assert.equal(q17.issues[0].code, 'ROW_LIMIT');
	assert.equal(q17.issues[0].truncated, false);

	/* 8 unique targets (including dormant IPv6 when entry6=false) OK; 9th -> TARGET_LIMIT */
	const rules8 = Array.from({length: 4}, (_, i) => ({
		id: 't' + i, enabled: true, action: 'proxy',
		target_node_id: String(i * 2 + 1), target_node_uid: 'Q:' + (i * 2 + 1),
		ipv6_mode: 'node', ipv6_node_id: String(i * 2 + 2), ipv6_node_uid: 'Q:' + (i * 2 + 2),
		domains: ['t' + i + '.invalid'],
	}));
	const q8 = DS.computeDualstackQuota(rules8, nodes, {entry6: false});
	assert.equal(q8.configuredTargets, 8, 'Dormant IPv6 targets still count toward configuredTargets=8');
	assert.equal(q8.runtimeTargets, 4, 'Paused IPv6 targets excluded from runtimeTargets');
	assert.equal(q8.ok, true);

	const rules9 = rules8.concat([{id: 't9', enabled: true, action: 'proxy', target_node_id: '9', target_node_uid: 'Q:9', domains: ['t9.invalid']}]);
	const q9 = DS.computeDualstackQuota(rules9, nodes, {entry6: false});
	assert.equal(q9.configuredTargets, 9);
	assert.equal(q9.targetLimitExceeded, true);
	assert.equal(q9.issues[0].code, 'TARGET_LIMIT');
}

/* 6. Unified 4-Path Last-Rule Protection (S108-19) + 3 Explicit Resolution Choices + Non-DIRECT Guard */
function testUnifiedFourPathLastRuleProtection() {
	const nodes = [mkNode(1, 'HK 01', 'HK:u1'), mkNode(2, 'JP 02', 'JP:u2')];
	const customPreset = {
		id: 'custom_solo', label: '唯一合集', policy: 'proxy',
		domain_b64: DS.base64EncodeUtf8('solo.invalid'), ip_b64: '',
	};
	const makeDirectSoloMgr = (extraRules) => DS.createDualstackManager({
		nodes,
		customPresets: [customPreset],
		rules: [{
			id: 'only_rule', enabled: true, preset: 'custom_solo', action: 'proxy',
			target_node_id: '1', target_node_uid: 'HK:u1', target_node_identity: 'u1',
		}].concat(extraRules || []),
		fallback: {binding: 'direct', targetUid: null, locator: null},
		entry6: true,
		originalSingleMode: '2',
		epoch: EPOCH,
	});

	/* Path 1: Deleting last rule */
	const m1 = makeDirectSoloMgr();
	const r1 = m1.deleteRule('only_rule');
	assert.equal(r1.protected, true);
	assert.equal(r1.code, 'EMPTY_DIRECT_FALLBACK');
	assert.equal(r1.trigger, 'delete_last_rule');
	assert.equal(m1.getFallback().binding, 'direct', 'DIRECT fallback preserved untouched!');
	assert.equal(m1.confirmDraft().code, 'PROTECTION_DECISION_REQUIRED', 'Cannot confirm before explicit user choice');
	/* Choice 1: Keep rule */
	const keep1 = m1.resolveLastRuleProtection({action: 'keep_rule'});
	assert.equal(keep1.ok, true);
	assert.equal(m1.getRules().length, 1);
	assert.equal(m1.getFallback().binding, 'direct');
	assert.equal(m1.getStats().writes, 0);

	/* Path 2: Disabling last enabled rule (leaving only disabled rows) */
	const m2 = makeDirectSoloMgr([{
		id: 'already_disabled', enabled: false, preset: 'custom_solo', action: 'proxy',
		target_node_id: '2', target_node_uid: 'JP:u2',
	}]);
	const r2 = m2.toggleRuleEnabled('only_rule', false);
	assert.equal(r2.protected, true);
	assert.equal(r2.code, 'EMPTY_DIRECT_FALLBACK');
	assert.equal(r2.trigger, 'disable_last_enabled');
	assert.equal(m2.getFallback().binding, 'direct');
	assert.equal(m2.confirmDraft().ok, false);
	/* Choice 2: Explicitly switch fallback to proxy node (empty target MUST be rejected — no nodes[0] auto-bind!) */
	assert.equal(m2.resolveLastRuleProtection({action: 'switch_fallback_proxy', targetNodeId: ''}).ok, false);
	const sw2 = m2.resolveLastRuleProtection({action: 'switch_fallback_proxy', targetNodeId: '2'});
	assert.equal(sw2.ok, true);
	assert.equal(m2.getFallback().binding, 'fixed');
	assert.equal(m2.getFallback().uid, 'JP:u2');
	assert.equal(m2.confirmDraft().ok, true);

	/* Path 3: Custom-preset cascade delete leaving 0 active rules */
	const m3 = makeDirectSoloMgr();
	const r3 = m3.cascadeDeleteCustomPreset('custom_solo');
	assert.equal(r3.protected, true);
	assert.equal(r3.code, 'EMPTY_DIRECT_FALLBACK');
	assert.equal(r3.trigger, 'custom_preset_cascade_delete');
	assert.equal(m3.getFallback().binding, 'direct');
	/* Choice 3: Return to single-node mode (preserving raw fallback!) + diff includes ss_basic_shunt_custom_presets! */
	const ret3 = m3.resolveLastRuleProtection({action: 'return_single_node', singleMode: '2'});
	assert.equal(ret3.ok, true);
	assert.equal(m3.getMode(), '2');
	assert.equal(m3.getFallback().binding, 'direct', 'Raw fallback preserved when returning to single-node mode');
	assert.ok(m3.getDraftDiff().changes.some(c => c.field === 'ss_basic_shunt_custom_presets'),
		'Path-3 cascade delete must report ss_basic_shunt_custom_presets in buildDraftDiff');

	/* Path 4: Subscription / ref invalidation leaving 0 compilable rules */
	const m4 = makeDirectSoloMgr();
	const r4 = m4.applySubscriptionOrRefInvalidation({removedNodeUids: ['HK:u1']});
	assert.equal(r4.protected, true);
	assert.equal(r4.code, 'EMPTY_DIRECT_FALLBACK');
	assert.equal(r4.trigger, 'subscription_or_ref_invalidation');
	assert.equal(m4.getFallback().binding, 'direct');
	assert.equal(m4.confirmDraft().ok, false);
	assert.equal(m4.resolveLastRuleProtection({action: 'switch_fallback_proxy', targetNodeId: '2'}).ok, true);
	assert.equal(m4.getFallback().uid, 'JP:u2');

	/* Non-DIRECT fallback ALSO protects deleting/disabling last active rule before modifying default behavior */
	const mProxy = DS.createDualstackManager({
		nodes,
		customPresets: [customPreset],
		rules: [{id: 'only_rule', enabled: true, preset: 'custom_solo', action: 'proxy', target_node_id: '1', target_node_uid: 'HK:u1'}],
		fallback: {binding: 'fixed', locator: 2, targetUid: 'JP:u2'},
		entry6: false,
		epoch: EPOCH,
	});
	const rp = mProxy.deleteRule('only_rule');
	assert.equal(rp.protected, true);
	assert.equal(rp.code, 'LAST_ACTIVE_RULE_GUARD');
	assert.equal(mProxy.confirmDraft().ok, false);
	assert.equal(mProxy.resolveLastRuleProtection({action: 'keep_rule'}).ok, true);
	assert.equal(mProxy.getRules().length, 1);
}

/* 7. #124 Minimal Runtime Change Plan (Shared Front/Bypass Retention, Obfs/Protocol Restart, Dedicated IPv6 Add/Remove, Accounting, Dangling Loaded Preservation) */
function testRuntimeChangePlan124() {
	const nodes = [
		mkNode(1, 'HK 01', 'HK:u1'),
		mkNode(2, 'JP 02', 'JP:u2'),
		mkNode(3, 'SG 03', 'SG:u3', {type: 0, ssObfs: 'http'}),
		mkNode(4, 'LA 04', 'LA:u4'),
		mkNode(6, 'KR 06', 'KR:u6'),
	];
	const baseRules = [
		{
			id: 'netflix', enabled: true, preset: 'netflix', action: 'proxy',
			target_node_id: '2', target_node_uid: 'JP:u2', target_node_identity: 'u2',
			dialer_node_id: '3', dialer_node_uid: 'SG:u3', dialer_node_identity: 'u3',
			ipv6_mode: 'inherit', domains: ['netflix.invalid'],
		},
		{
			id: 'youtube', enabled: true, preset: 'youtube', action: 'proxy',
			target_node_id: '4', target_node_uid: 'LA:u4', target_node_identity: 'u4',
			dialer_node_id: '3', dialer_node_uid: 'SG:u3', dialer_node_identity: 'u3',
			ipv6_mode: 'inherit', domains: ['youtube.invalid'],
		},
	];
	const verifiedLoaded = {verified: true, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, components: {route: 'verified'}};

	/* 7a. Shared front & bypass retention + hot_reload when proven & no dedicated IPv6! */
	const mgr = DS.createDualstackManager({
		nodes,
		rules: baseRules,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'follow'},
		entry6: false,
		hotReloadEnabled: true,
		runtimeReuseProven: true,
		loadedEvidence: verifiedLoaded,
		epoch: EPOCH,
	});
	/* Change Netflix off SG 03 to direct KR 06 (NONE front), while YouTube STILL uses SG 03! */
	mgr.openRuleEditor('netflix', {sourceEntry: 'rules'});
	mgr.setEditorIpv4({target_node_id: '6', front4Mode: 'none', dialer_node_id: 'NONE'});
	assert.equal(mgr.stageRuleToDraft().ok, true);
	const planShared = mgr.getRuntimeChangePlan();
	assert.equal(planShared.accounting.runningBalanced, true, 'runningCount === updated + retained + removed');
	assert.equal(planShared.accounting.targetBalanced, true, 'targetCount === added + updated + retained');
	assert.equal(planShared.reloadMode, 'hot_reload', 'Pure IPv4 swap with proven reuse & no IPv6 inbound is hot-reloadable');
	assert.ok(planShared.retained.some(o => o.key === 'front:SG:u3'), 'Shared front SG:u3 MUST stay retained while YouTube still uses it!');
	assert.ok(planShared.retained.some(o => o.key === 'bypass:SG:u3'), 'Shared bypass SG:u3 MUST stay retained while YouTube still uses it!');
	assert.ok(!planShared.removed.some(o => o.key === 'front:SG:u3' || o.key === 'bypass:SG:u3'), 'Untouched shared front/bypass MUST NOT be prematurely removed!');
	assert.ok(planShared.removed.some(o => o.key === 'outbound:proxy2_d3' && o.cleanupAfterOldTagGone === true));
	assert.ok(planShared.added.some(o => o.key === 'outbound:proxy6_d0'));

	/* 7b. Front obfs parameter change -> full_restart required! */
	mgr.updateNodeTransportParams('SG:u3', {ssObfs: '0', ss_obfs_host: 'new-obfs.invalid'});
	const planObfs = mgr.getRuntimeChangePlan();
	assert.equal(planObfs.reloadMode, 'full_restart');
	assert.ok(planObfs.restartReasons.some(r => r.code === 'FRONT_PROTOCOL_OR_OBFS_CHANGED'));
	assert.equal(planObfs.accounting.runningBalanced, true);
	assert.equal(planObfs.accounting.targetBalanced, true);

	/* 7c. Dedicated IPv6 inbound added -> full_restart; then removed -> full_restart! */
	const mgrAdd6 = DS.createDualstackManager({
		nodes, rules: baseRules, fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'follow'}, entry6: false, runtimeReuseProven: true, loadedEvidence: verifiedLoaded, epoch: EPOCH,
	});
	mgrAdd6.setGlobalIpv6Enabled(true);
	mgrAdd6.openRuleEditor('netflix', {sourceEntry: 'rules'});
	mgrAdd6.setEditorIpv6({ipv6_mode: 'node', ipv6_node_id: '4'});
	assert.equal(mgrAdd6.stageRuleToDraft().ok, true);
	const planAdd6 = mgrAdd6.getRuntimeChangePlan();
	assert.equal(planAdd6.reloadMode, 'full_restart');
	assert.ok(planAdd6.restartReasons.some(r => r.code === 'DEDICATED_IPV6_INBOUND_ADDED'));
	assert.equal(planAdd6.ipv6InboundBefore, false);
	assert.equal(planAdd6.ipv6InboundAfter, true);
	assert.equal(planAdd6.accounting.runningBalanced, true);

	const mgrRem6 = DS.createDualstackManager({
		nodes,
		rules: [Object.assign({}, baseRules[0], {ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_uid: 'LA:u4', ipv6_node_identity: 'u4'})],
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'follow'}, entry6: true, runtimeReuseProven: true, loadedEvidence: verifiedLoaded, epoch: EPOCH,
	});
	mgrRem6.openRuleEditor('netflix', {sourceEntry: 'rules'});
	mgrRem6.setEditorIpv6({ipv6_mode: 'inherit'});
	assert.equal(mgrRem6.stageRuleToDraft().ok, true);
	const planRem6 = mgrRem6.getRuntimeChangePlan();
	assert.equal(planRem6.reloadMode, 'full_restart');
	assert.ok(planRem6.restartReasons.some(r => r.code === 'DEDICATED_IPV6_INBOUND_REMOVED'));
	assert.equal(planRem6.ipv6InboundBefore, true);
	assert.equal(planRem6.ipv6InboundAfter, false);

	/* 7d. Unproven runtime reuse -> full_restart! */
	const mgrUnproven = DS.createDualstackManager({
		nodes, rules: baseRules, fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'follow'}, entry6: false, loadedEvidence: null, epoch: EPOCH,
	});
	mgrUnproven.openRuleEditor('netflix', {sourceEntry: 'rules'});
	mgrUnproven.setEditorIpv4({target_node_id: '6'});
	assert.equal(mgrUnproven.stageRuleToDraft().ok, true);
	const planUnp = mgrUnproven.getRuntimeChangePlan();
	assert.equal(planUnp.reloadMode, 'full_restart');
	assert.ok(planUnp.restartReasons.some(r => r.code === 'RUNTIME_REUSE_UNPROVEN'));

	/* 7e. Dangling draft ref (target AND FRONT_DANGLING) preserves loaded path WITHOUT fabricating verified: true,
	 * AND verified loadedEvidence surfaces real loaded-vs-draft comparison! */
	const mgrDang = DS.createDualstackManager({
		nodes, rules: baseRules, fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'follow'}, entry6: false, loadedEvidence: null, epoch: EPOCH,
	});
	mgrDang.openRuleEditor('netflix', {sourceEntry: 'rules'});
	const prevDang = mgrDang.setEditorIpv4({target_node_id: '999'});
	assert.equal(prevDang.canStage, false);
	assert.equal(prevDang.runtimePlan.preservedLoadedPaths.length, 1);
	assert.deepEqual(prevDang.runtimePlan.preservedLoadedPaths[0].preservedPath, ['SG:u3', 'JP:u2']);
	assert.equal(prevDang.runtimePlan.preservedLoadedPaths[0].verified, false, 'MUST NEVER fabricate verified: true when loadedEvidence is absent!');
	assert.equal(prevDang.runtimePlan.preservedLoadedPaths[0].evidence, 'unknown');
	assert.equal(prevDang.loadedComparison.verified, false);
	assert.equal(prevDang.loadedComparison.evidence, 'unknown');
	assert.equal(prevDang.runtimePlan.accounting.runningBalanced, true);
	assert.equal(prevDang.runtimePlan.accounting.targetBalanced, true);

	/* FRONT_DANGLING with verified loadedEvidence vs unverified loadedEvidence */
	const mgrFrontDangVerified = DS.createDualstackManager({
		nodes, rules: baseRules,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'follow'}, entry6: false, loadedEvidence: verifiedLoaded, epoch: EPOCH,
	});
	mgrFrontDangVerified.openRuleEditor('netflix', {sourceEntry: 'rules'});
	const prevFrontDang = mgrFrontDangVerified.setEditorIpv4({front4Mode: 'fixed', dialer_node_id: '888'});
	assert.equal(prevFrontDang.canStage, false);
	assert.equal(prevFrontDang.ipv4.errors[0].code, 'FRONT_DANGLING');
	assert.equal(prevFrontDang.runtimePlan.preservedLoadedPaths.length, 1);
	assert.deepEqual(prevFrontDang.runtimePlan.preservedLoadedPaths[0].preservedPath, ['SG:u3', 'JP:u2']);
	assert.equal(prevFrontDang.runtimePlan.preservedLoadedPaths[0].verified, true);
	assert.equal(prevFrontDang.runtimePlan.preservedLoadedPaths[0].evidence, 'loaded');
	assert.equal(prevFrontDang.loadedComparison.verified, true);
	assert.equal(prevFrontDang.loadedComparison.evidence, 'loaded');
	assert.deepEqual(prevFrontDang.loadedComparison.ipv4.path, ['SG:u3', 'JP:u2']);

	/* 7f. Cluster 2: Stale loadedEvidence (mismatched wanEpoch/runEpoch/bootId/loadedRevision or missing component readback)
	 * MUST yield loadedVerified=false, evidence='unknown', runtimeReuseProven=false, and NEVER hot_reload! */
	const staleEvidences = [
		{name: 'wanEpoch', ev: Object.assign({}, verifiedLoaded, {wanEpoch: 99})},
		{name: 'runEpoch', ev: Object.assign({}, verifiedLoaded, {runEpoch: 99})},
		{name: 'bootId', ev: Object.assign({}, verifiedLoaded, {bootId: 'B_OLD'})},
		{name: 'loadedRevision', ev: Object.assign({}, verifiedLoaded, {loadedRevision: 11})},
		{name: 'noReadback', ev: {verified: true, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4}},
		{name: 'unverifiedComp', ev: {verified: true, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, components: {route: 'unknown'}}},
	];
	for (const st of staleEvidences) {
		const mStale = DS.createDualstackManager({
			nodes, rules: baseRules,
			systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
			fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
			global6: {mode: 'follow'}, entry6: false, hotReloadEnabled: true, runtimeReuseProven: true,
			loadedEvidence: st.ev, epoch: EPOCH,
		});
		mStale.openRuleEditor('netflix', {sourceEntry: 'rules'});
		mStale.setEditorIpv4({target_node_id: '6', front4Mode: 'none', dialer_node_id: 'NONE'});
		assert.equal(mStale.stageRuleToDraft().ok, true);
		const plStale = mStale.getRuntimeChangePlan();
		assert.equal(plStale.loadedVerified, false, `stale ${st.name}: loadedVerified must be false`);
		assert.equal(plStale.evidence, 'unknown', `stale ${st.name}: evidence must be unknown`);
		assert.equal(plStale.runtimeReuseProven, false, `stale ${st.name}: runtimeReuseProven must be false`);
		assert.equal(plStale.reloadMode, 'full_restart', `stale ${st.name}: must reject hot_reload`);
		assert.ok(plStale.restartReasons.some(r => r.code === 'RUNTIME_REUSE_UNPROVEN'));
		const matStale = mStale.getServicePathMatrix();
		assert.equal(matStale.loadedVerified, false, `stale ${st.name}: matrix loadedVerified must be false`);
		assert.equal(matStale.loadedEvidence, 'unknown');
	}

	/* 7g. Cluster 2: entry6 toggle (even global6=follow), mode switch (7->2), nodeV4Only toggle -> full_restart;
	 * fallback direct -> follow updates route:fss_default; custom-rule match edit -> hasChanges + dnsReloadRequired! */
	const mToggle6 = DS.createDualstackManager({
		nodes, rules: baseRules,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'follow'}, entry6: false, hotReloadEnabled: true, loadedEvidence: verifiedLoaded, epoch: EPOCH,
	});
	mToggle6.setGlobalIpv6Enabled(true);
	const plT6 = mToggle6.getRuntimeChangePlan();
	assert.equal(plT6.hasChanges, true);
	assert.equal(plT6.reloadMode, 'full_restart', 'Toggling entry6 even with global6=follow MUST trigger full_restart');
	assert.ok(plT6.restartReasons.some(r => r.code === 'IPV6_ENTRY_TOGGLED'));
	mToggle6.discardAllDrafts();

	mToggle6.setMode('2');
	const plMode = mToggle6.getRuntimeChangePlan();
	assert.equal(plMode.reloadMode, 'full_restart', 'Switching mode 7->2 MUST trigger full_restart');
	assert.ok(plMode.restartReasons.some(r => r.code === 'PROXY_MODE_CHANGED'));
	mToggle6.discardAllDrafts();

	mToggle6.setNodeIpv4Only(true);
	const plV4Only = mToggle6.getRuntimeChangePlan();
	assert.equal(plV4Only.reloadMode, 'full_restart', 'Toggling nodeV4Only MUST trigger full_restart');
	assert.ok(plV4Only.restartReasons.some(r => r.code === 'NODE_IPV4_ONLY_TOGGLED'));

	/* Fallback direct -> follow (or fixed to existing system node HK:u1) must produce hasChanges: true via route:fss_default! */
	const mFbChg = DS.createDualstackManager({
		nodes, rules: baseRules,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'direct', targetUid: null, locator: null},
		global6: {mode: 'follow'}, entry6: false, loadedEvidence: verifiedLoaded, epoch: EPOCH,
	});
	mFbChg.setFallback({binding: 'follow'});
	const plFbChg = mFbChg.getRuntimeChangePlan();
	assert.equal(plFbChg.hasChanges, true, 'Changing fallback direct -> follow MUST report hasChanges: true');
	assert.notEqual(plFbChg.reloadMode, 'none');
	assert.ok(plFbChg.updated.some(o => o.key === 'route:fss_default'), 'route:fss_default must be updated');
	assert.equal(plFbChg.accounting.runningBalanced, true);
	assert.equal(plFbChg.accounting.targetBalanced, true);

	/* Custom-rule match domain edit -> hasChanges: true & dnsReloadRequired: true! */
	const mCustEdit = DS.createDualstackManager({
		nodes,
		rules: [{
			id: 'cust1', enabled: true, preset: '', action: 'proxy',
			target_node_id: '2', target_node_uid: 'JP:u2', target_node_identity: 'u2',
			custom_b64: DS.base64EncodeUtf8('domain:old.example.invalid'),
			ipv6_mode: 'inherit', domains: ['old.example.invalid'],
		}],
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'follow'}, entry6: false, loadedEvidence: verifiedLoaded, epoch: EPOCH,
	});
	mCustEdit.openRuleEditor('cust1', {sourceEntry: 'custom'});
	mCustEdit.updateEditorDraft({domains: ['new.example.invalid']});
	assert.equal(mCustEdit.stageRuleToDraft().ok, true);
	const plCust = mCustEdit.getRuntimeChangePlan();
	assert.equal(plCust.hasChanges, true, 'Editing custom-rule match domains MUST report hasChanges: true');
	assert.equal(plCust.dnsReloadRequired, true, 'Editing custom-rule match domains MUST report dnsReloadRequired: true');
	assert.ok(plCust.updated.some(o => o.key === 'route4:cust1'));
	assert.equal(plCust.accounting.runningBalanced, true);
}

/* 8. Cluster 1 (follow fallback fixed front + mismatch guards), Cluster 6 (ACL exception matrix probe), & real Fss4Drafts staging/cancel */
function testFallbackFrontsAclProbeAndRealDrafts() {
	const nodes = [
		mkNode(1, 'HK 01', 'HK:u1'),
		mkNode(2, 'JP 02', 'JP:u2_NEW', {identity: 'u2_NEW'}),
		mkNode(3, 'SG 03', 'SG:u3'),
		mkNode(5, 'TW 05', 'TW:u5'),
	];
	const rules = [
		{id: 'r_nf', enabled: true, preset: 'netflix', action: 'proxy', target_node_id: '2', target_node_uid: 'JP:u2_NEW', target_node_identity: 'u2_NEW', ipv6_mode: 'inherit', domains: ['netflix.invalid']},
	];

	/* 8a. Cluster 1: follow fallback + fixed front (ss_basic_shunt_default_dialer_node=3) -> ZERO bogus FRONT_DANGLING! */
	const mFollowFront = DS.createDualstackManager({
		nodes, rules,
		kv: {
			fss_data_schema: '2',
			fss_node_current: '1',
			fss_node_current_identity: 'u1',
			ss_basic_mode: '7',
			ss_basic_shunt_default_node: 'FOLLOW',
			ss_basic_shunt_default_dialer_node: '3',
			ss_basic_shunt_default_dialer_node_identity: 'u3',
		},
		entry6: false,
		acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	const preFF = mFollowFront.precheck();
	assert.equal(preFF.canApply, true, 'follow fallback with valid fixed front must pass precheck without bogus FRONT_DANGLING');
	assert.ok(!preFF.blockingIssues.some(i => i.code === 'FRONT_DANGLING'));
	const snapFF = mFollowFront.buildRoutesSnapshot({view: 'draft'});
	assert.equal(snapFF.snapshot.fronts['def|fallback|both'].loc, 3, 'fronts["def|fallback|both"] must be populated for follow+fixed front');
	const trFF = mFollowFront.traceDualstackDomain({domain: 'unmatched-fb.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC});
	assert.deepEqual(trFF.ipv4.path, ['SG:u3', 'HK:u1'], 'follow fallback + fixed front 3 must dial SG:u3 -> HK:u1');
	const plFF = mFollowFront.getRuntimeChangePlan();
	assert.ok(plFF.retained.some(o => o.key === 'front:SG:u3' && o.consumers.includes('fallback')),
		'#124 collectRuntimeObjects must track fallback fixed front under follow binding');
	const shFF = runRoutesShell(snapFF.compileData, snapFF.snapshot, {
		fb4: {family: '4', domain: 'unmatched-fb.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC},
	});
	if (shFF) {
		assert.deepEqual(shFF.traces.fb4.data, trFF.ipv4, 'shell/JS parity for follow fallback + fixed front');
	}

	/* 8b. Cluster 1: fixed fallback IDENTITY_MISMATCH must NEVER silently rebind to locator 2 & must block precheck! */
	const mFbMis = DS.createDualstackManager({
		nodes, rules,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 2, identity: 'u2_OLD'},
		entry6: false,
		acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	const snapMis = mFbMis.buildRoutesSnapshot({view: 'draft'}).snapshot;
	const defRefMis = snapMis.refs.find(r => r.role === 'fallback');
	assert.equal(defRefMis.uid, null, 'mismatched fallback ref must emit uid: null');
	assert.equal(defRefMis.locator, null, 'mismatched fallback ref must emit locator: null (NEVER locator: 2!)');
	assert.equal(defRefMis.mismatch, true);
	const preMis = mFbMis.precheck();
	assert.equal(preMis.canApply, false, 'mismatched fallback MUST block precheck');
	assert.ok(preMis.blockingIssues.some(i => i.code === 'IDENTITY_MISMATCH' && i.path === 'fallback'));
	const trMis = mFbMis.traceRoute({family: '4', domain: 'unmatched-fb.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC});
	assert.notEqual(trMis.data.action, 'proxy', 'Fss4Routes must NEVER silently rebind mismatched fallback to new occupant at locator 2');

	/* systemRef IDENTITY_MISMATCH with follow fallback also blocks precheck! */
	const mSysMis = DS.createDualstackManager({
		nodes, rules,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: null, locator: null, identity: 'u1_OLD', mismatch: true, front: 'inherit', frontUid: null},
		fallback: {binding: 'follow'},
		entry6: false,
		epoch: EPOCH,
	});
	const preSysMis = mSysMis.precheck();
	assert.equal(preSysMis.canApply, false);
	assert.ok(preSysMis.blockingIssues.some(i => i.code === 'IDENTITY_MISMATCH' && i.path === 'systemRef'));

	/* 8c. Cluster 6: Real ACL exception (ss_acl_default_mode=0 + mode-7 exception MAC) -> service matrix MUST NOT show direct [acl]! */
	const EX_MAC = 'aa:bb:cc:dd:ee:01';
	const mAclEx = DS.createDualstackManager({
		nodes, rules,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'node', locator: 5, targetUid: 'TW:u5', identity: 'u5'},
		entry6: true, policy6: 'override',
		acl: {
			kv: {
				ss_acl_default_mode: '0',
				ss_acl_match_1: 'mac',
				ss_acl_mac_1: EX_MAC,
				ss_acl_mode_1: '7',
				ss_acl_port_1: 'all',
			},
			mainMode: 7,
		},
		epoch: EPOCH,
	});
	const matAcl = mAclEx.getServicePathMatrix();
	assert.equal(matAcl.probeAclRow, 'acl_1', 'Must pick real mode-7 ACL exception row');
	assert.equal(matAcl.aclDefaultBypassed, true);
	assert.equal(matAcl.services[0].ipv4.action, 'proxy', 'Service row must reflect real mode-7 shunt path, NOT direct [acl]');
	assert.deepEqual(matAcl.services[0].ipv4.path, ['JP:u2_NEW']);
	assert.deepEqual(matAcl.services[0].ipv6.path, ['TW:u5']);

	/* 8d. Cluster 6: Real Fss4Drafts staging & cancel assertions (NOT tautological!) + UID-only global6 buildDraftDiff */
	const draftSess = Drafts.createDraftSession({
		savedKv: {ss_basic_dns_plan: '1', ss_basic_mode: '7', ss_basic_proxy_ipv6_outbound: 'follow'},
		loadedKv: {ss_basic_dns_plan: '1', ss_basic_mode: '7', ss_basic_proxy_ipv6_outbound: 'follow'},
		epoch: EPOCH,
	});
	draftSess.setFieldDraft('ss_basic_dns_plan', '2');
	const beforeDnsSig = JSON.stringify(draftSess.listDrafts());
	assert.equal(draftSess.listDrafts().length, 1);

	const manifest = loadRealManifest();
	const srMgr = SR.createShuntRulesManager({
		manifest,
		nodes: [mkNode(1, 'HK 01', 'HK:u1'), mkNode(2, 'JP 02', 'JP:u2')],
		rules: [{id: 'r_nf', enabled: true, preset: 'netflix', action: 'proxy', target_node_id: '1', target_node_identity: 'u1'}],
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		epoch: EPOCH,
	});
	const dsMgr = DS.createDualstackManager({
		manifest,
		nodes: [mkNode(1, 'HK 01', 'HK:u1'), mkNode(2, 'JP 02', 'JP:u2'), mkNode(5, 'TW 05', 'TW:u5')],
		rules: srMgr.getRules(),
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		global6: {mode: 'node', locator: 2, targetUid: 'JP:u2', identity: 'u2'},
		entry6: true,
		draftSession: draftSess,
		epoch: EPOCH,
	});
	/* Unstaged cancel leaves Fss4Drafts completely untouched */
	dsMgr.openRuleEditor('r_nf', {sourceEntry: 'rules'});
	dsMgr.setEditorIpv4({target_node_id: '2'});
	dsMgr.cancelRuleEditor();
	assert.equal(JSON.stringify(draftSess.listDrafts()), beforeDnsSig, 'Unstaged cancel leaves Fss4Drafts untouched');

	/* Real staging pushes ss_basic_shunt_rules intent alongside untouched ss_basic_dns_plan! */
	dsMgr.openRuleEditor('r_nf', {sourceEntry: 'rules'});
	dsMgr.setEditorIpv4({target_node_id: '2'});
	assert.equal(dsMgr.stageRuleToDraft().ok, true);
	const afterStage = draftSess.listDrafts();
	assert.ok(afterStage.some(d => d.field === 'ss_basic_dns_plan' && d.after === '2'), 'Unrelated dns.plan draft preserved');
	assert.ok(afterStage.some(d => d.field === 'ss_basic_shunt_rules'), 'Real Fss4Drafts must receive staged ss_basic_shunt_rules intent');

	/* Global IPv6 UID-only change shows up in buildDraftDiff AND stages into Fss4Drafts, then cancel reverts ONLY global6! */
	dsMgr.updateGlobalIpv6({targetUid: 'TW:u5', identity: 'u5'});
	assert.ok(dsMgr.getDraftDiff().changes.some(c => c.field === 'ss_basic_proxy_ipv6_node'), 'buildDraftDiff tracks UID/identity global6 changes');
	assert.ok(draftSess.listDrafts().some(d => d.field === 'ss_basic_proxy_ipv6_node'));
	dsMgr.cancelGlobalIpv6Draft();
	assert.ok(!draftSess.listDrafts().some(d => d.field === 'ss_basic_proxy_ipv6_node'), 'cancelGlobalIpv6Draft reverts global6 intent');
	assert.ok(draftSess.listDrafts().some(d => d.field === 'ss_basic_shunt_rules'), 'cancelGlobalIpv6Draft keeps staged rules intent');
	assert.ok(draftSess.listDrafts().some(d => d.field === 'ss_basic_dns_plan' && d.after === '2'));

	/* discardAllDrafts reverts all dualstack intents while keeping unrelated dns.plan draft intact! */
	dsMgr.discardAllDrafts();
	assert.equal(JSON.stringify(draftSess.listDrafts()), beforeDnsSig, 'discardAllDrafts reverts ONLY dualstack intents');
	assert.equal(dsMgr.getStats().writes, 0);
	assert.equal(Refs.capForType(4, '', 'full', '0').shunt, true);
}

/* 9. Round 2 Surgical Regression Tests (Items 2, 3, 4, 5, 7) */
function testRound2Regressions() {
	/* Item 3: Zero dead DefaultDrafts / draftsApi wiring */
	const dualSrc = fs.readFileSync(DUAL_JS, 'utf8');
	assert.ok(!/\bDefaultDrafts\b/.test(dualSrc), 'dead DefaultDrafts wiring must be removed');
	assert.ok(!/\bdraftsApi\b/.test(dualSrc), 'dead draftsApi wiring must be removed');

	/* Item 2: Direct return redaction + customPresets redaction + Fss4Drafts redaction + updateNodeTransportParams _server preservation/redaction */
	const SEC_PW = 'DirectRetPass!4433';
	const SEC_TOK = 'tok_direct_leak_998877';
	const SEC_SRV = 'secret-v4only.direct.invalid';
	const r2Draft = Drafts.createDraftSession({
		savedKv: {ss_basic_dns_plan: '1', ss_basic_mode: '7'},
		loadedKv: {ss_basic_dns_plan: '1', ss_basic_mode: '7'},
		epoch: EPOCH,
	});
	const secMgr = DS.createDualstackManager({
		nodes: [
			mkNode(1, 'HK 01', 'HK:u1', {server: SEC_SRV, a: ['203.0.113.1'], aaaa: ['2001:db8::1'], nodeA: 1, nodeAAAA: 1}),
			mkNode(2, 'JP 02', 'JP:u2'),
		],
		customPresets: [{
			id: 'cp_sec', label: 'MyPreset Authorization: Bearer ' + SEC_TOK,
			description: 'pass=' + SEC_PW, password: SEC_PW,
			domain_b64: DS.base64EncodeUtf8('sec-custom.invalid'), ip_b64: '',
		}],
		rules: [{
			id: 'r_sec', enabled: true, preset: 'cp_sec', action: 'proxy',
			target_node_id: '1', target_node_uid: 'HK:u1', target_node_identity: 'u1',
			ipv6_mode: 'inherit', remark: 'Note Token ' + SEC_TOK + ' ' + SEC_PW,
		}],
		kv: {ss_basic_mode: '7', ss_basic_password: SEC_PW, ssconf_basic_server_1: SEC_SRV},
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		unrelatedDrafts: {other: 'Authorization: Bearer ' + SEC_TOK + ' ' + SEC_PW},
		draftSession: r2Draft,
		entry6: false,
		epoch: EPOCH,
	});

	/* updateNodeTransportParams preserves _server internally (for NO_NODE_A/dnsRecords) AND redacts returned object! */
	const updNode = secMgr.updateNodeTransportParams('HK:u1', {ssObfs: 'http'});
	assert.equal(updNode._server, '[REDACTED]', 'updateNodeTransportParams must redact _server in returned object');
	assert.equal(secMgr.buildRoutesSnapshot({view: 'draft'}).snapshot.nodes[0].server, SEC_SRV, 'internal _server preserved across updateNodeTransportParams');

	/* Stage rule edit + inspect Fss4Drafts intents + direct method returns for zero secret leaks! */
	secMgr.openRuleEditor('r_sec', {sourceEntry: 'custom'});
	secMgr.setEditorIpv4({target_node_id: '2'});
	const stageRes = secMgr.stageRuleToDraft();
	const cancelRes = secMgr.cancelRuleEditor();
	const trOk = secMgr.traceRoute({domain: 'sec-custom.invalid', address: null, family: '4'});
	const invRes = secMgr.applySubscriptionOrRefInvalidation({removedNodeUids: []});
	const diffRes = secMgr.getDraftDiff();
	const allDirectReturns = JSON.stringify({
		stageRes,
		cancelRes,
		trOk,
		invRes,
		diffRes,
		rules: secMgr.getRules(),
		savedRules: secMgr.getSavedRules(),
		global6: secMgr.getGlobalIpv6(),
		fallback: secMgr.getFallback(),
		unrelated: secMgr.getUnrelatedDrafts(),
		drafts: r2Draft.listDrafts().map(d => ({
			field: d.field,
			afterDecoded: (d.field === 'ss_basic_shunt_rules' || d.field === 'ss_basic_shunt_custom_presets') ? DS.base64DecodeUtf8(d.after) : d.after,
		})),
	});
	for (const leak of [SEC_PW, SEC_TOK, SEC_SRV]) {
		assert.ok(!allDirectReturns.includes(leak), 'Direct return or Fss4Drafts leaked secret: ' + leak);
	}
	/* Also verify compileRoutes, blocked traceRoute/traceDualstackDomain, deleteRule, applySubscriptionOrRefInvalidation,
	 * and resolveLastRuleProtection NEVER leak opts.nodes secret server or secret tokens (even without kv!) */
	const NODE_ONLY_SRV = 'opts-only-node.secret.invalid';
	const NODE_ONLY_TOK = 'tok_opts_only_654321';
	const secOptsOnlyMgr = DS.createDualstackManager({
		nodes: [mkNode(1, 'OptsNode-1', 'ON:u1', {server: NODE_ONLY_SRV, a: [], aaaa: ['2001:db8::1'], nodeA: 0, nodeAAAA: 1})],
		rules: [{
			id: 'r_only', enabled: true, action: 'proxy',
			target_node_id: '1', target_node_uid: 'ON:u1',
			domains: ['opts-only.invalid'],
			remark: 'Authorization: Bearer ' + NODE_ONLY_TOK + ' ' + NODE_ONLY_SRV,
		}],
		fallback: {binding: 'direct', note: 'Token ' + NODE_ONLY_TOK + ' ' + NODE_ONLY_SRV},
		nodeV4Only: true,
		entry6: false,
		epoch: EPOCH,
	});
	const compSec = secOptsOnlyMgr.compileRoutes({view: 'draft'});
	assert.equal(compSec.snapshot, undefined, 'compileRoutes must omit internal snapshot');
	const blkTr = secOptsOnlyMgr.traceRoute({domain: 'opts-only.invalid', address: null, family: '4'});
	const blkDual = secOptsOnlyMgr.traceDualstackDomain('opts-only.invalid');
	const delProt = secOptsOnlyMgr.deleteRule('r_only');
	const keepRes = secOptsOnlyMgr.resolveLastRuleProtection({action: 'keep_rule'});
	const invProt = secOptsOnlyMgr.applySubscriptionOrRefInvalidation({removedNodeUids: ['ON:u1']});
	const keepRes2 = secOptsOnlyMgr.resolveLastRuleProtection({action: 'keep_rule'});
	assert.equal(blkTr.ok, false);
	assert.equal(blkDual.ok, false);
	assert.equal(delProt.protected, true);
	assert.equal(invProt.protected, true);
	assert.equal(keepRes.ok, true);
	assert.equal(keepRes2.ok, true);
	const secBundle = JSON.stringify({compSec, blkTr, blkDual, delProt, keepRes, invProt, keepRes2});
	for (const leak of [NODE_ONLY_SRV, NODE_ONLY_TOK]) {
		assert.ok(!secBundle.includes(leak), 'compileRoutes / blocked trace / protection / resolve leaked secret: ' + leak);
	}

	/* Item 4: Fixed fallback with valid landing + mismatched front MUST block (NEVER silently rebind to locator 3!) */
	const nodes4 = [
		mkNode(1, 'HK 01', 'HK:u1'),
		mkNode(2, 'JP 02', 'JP:u2'),
		mkNode(3, 'SG 03 NEW', 'SG:u3_NEW', {identity: 'u3_NEW'}),
		mkNode(4, 'Dup-A', 'DUP:4', {identity: 'dup_ident'}),
		mkNode(5, 'Dup-B', 'DUP:5', {identity: 'dup_ident'}),
	];
	const mFixFbFrontMis = DS.createDualstackManager({
		nodes: nodes4,
		rules: [{id: 'r1', enabled: true, action: 'proxy', target_node_id: '2', target_node_uid: 'JP:u2', domains: ['one.invalid']}],
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1', identity: 'u1', front: 'fixed', frontId: '3', frontIdentity: 'u3_OLD'},
		entry6: false,
		acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	const snapFbFM = mFixFbFrontMis.buildRoutesSnapshot({view: 'draft'}).snapshot;
	assert.equal(snapFbFM.fronts['def|fallback|both'].loc, null, 'Mismatched fixed fallback front must emit loc: null');
	assert.equal(snapFbFM.kv.ss_basic_shunt_default_dialer_node, '', 'Mismatched fixed fallback front must NOT leak locator into kv');
	assert.equal(snapFbFM.fallback.front, null, 'Mismatched fixed fallback front must NOT leak fbFront.id into resolvedFallback.front');
	const trFbFM = mFixFbFrontMis.traceRoute({family: '4', domain: 'unmatched-fb-mis.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC});
	assert.equal(trFbFM.data.action, 'blocked', 'Fss4Routes must block fixed fallback with mismatched front instead of silently rebinding to locator 3');
	assert.equal(mFixFbFrontMis.precheck().canApply, false);

	/* Item 4b: Per-rule AMBIGUOUS fixed front MUST block in Fss4Routes (NEVER silently rebind to locator 4!) */
	const mRuleAmbFront = DS.createDualstackManager({
		nodes: nodes4,
		rules: [{
			id: 'r_amb', enabled: true, action: 'proxy',
			target_node_id: '2', target_node_uid: 'JP:u2', target_node_identity: 'u2',
			front4Mode: 'fixed', dialer_node_id: '4', dialer_node_identity: 'dup_ident',
			ipv6_mode: 'node', ipv6_node_id: '2', ipv6_node_uid: 'JP:u2', ipv6_node_identity: 'u2',
			front6Mode: 'fixed', ipv6_dialer_node_id: '4', ipv6_dialer_node_identity: 'dup_ident',
			domains: ['amb.invalid'],
		}],
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		entry6: true,
		acl: {rows: [aclRow(1, 'tv', TV_MAC)], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	const snapAmb = mRuleAmbFront.buildRoutesSnapshot({view: 'draft'}).snapshot;
	assert.equal(snapAmb.fronts['r_amb|service|4'].loc, null, 'Ambiguous IPv4 rule front must emit loc: null');
	assert.equal(snapAmb.fronts['r_amb|service|6'].loc, null, 'Ambiguous IPv6 rule front must emit loc: null');
	const trAmb = mRuleAmbFront.traceDualstackDomain({domain: 'amb.invalid', address: null, source4: '192.0.2.26', mac: TV_MAC});
	assert.equal(trAmb.ipv4.action, 'blocked', 'Ambiguous IPv4 rule front must block in Fss4Routes instead of rebinding to locator 4');
	assert.equal(trAmb.ipv6.action, 'blocked', 'Ambiguous IPv6 rule front must block in Fss4Routes instead of rebinding to locator 4');
	assert.equal(mRuleAmbFront.precheck().canApply, false);

	/* Item 5: savedRevision !== loadedRevision (e.g. saved 13 vs loaded 12, no separate loaded snapshot) MUST yield loadedVerified=false, evidence='unknown', full_restart! */
	const epochUnapplied = Object.assign({}, EPOCH, {savedRevision: 13, loadedRevision: 12});
	const loadedEv12 = {verified: true, loadedRevision: 12, runEpoch: 7, bootId: 'B1', wanEpoch: 4, components: {route: 'verified'}};
	const mUnapplied = DS.createDualstackManager({
		nodes: [mkNode(1, 'HK 01', 'HK:u1'), mkNode(2, 'JP 02', 'JP:u2'), mkNode(3, 'SG 03', 'SG:u3')],
		rules: [{id: 'r1', enabled: true, action: 'proxy', target_node_id: '2', target_node_uid: 'JP:u2', domains: ['one.invalid']}],
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		entry6: false, hotReloadEnabled: true, runtimeReuseProven: true,
		loadedEvidence: loadedEv12, epoch: epochUnapplied,
	});
	mUnapplied.openRuleEditor('r1', {sourceEntry: 'rules'});
	const edUnapp = mUnapplied.setEditorIpv4({target_node_id: '3'});
	assert.equal(edUnapp.loadedComparison.verified, false, 'savedRev 13 != loadedRev 12 must NOT fabricate loaded comparison');
	assert.equal(edUnapp.loadedComparison.evidence, 'unknown');
	assert.equal(mUnapplied.stageRuleToDraft().ok, true);
	const plUnapp = mUnapplied.getRuntimeChangePlan();
	assert.equal(plUnapp.loadedVerified, false, 'savedRev 13 != loadedRev 12 must yield loadedVerified: false');
	assert.equal(plUnapp.evidence, 'unknown');
	assert.equal(plUnapp.runtimeReuseProven, false);
	assert.equal(plUnapp.reloadMode, 'full_restart', 'savedRev 13 != loadedRev 12 must forbid hot_reload');
	assert.ok(plUnapp.restartReasons.some(r => r.code === 'RUNTIME_REUSE_UNPROVEN'));
	assert.equal(mUnapplied.getServicePathMatrix().loadedVerified, false);

	/* Item 7: ACL-bypassed (ss_acl_default_mode=0, zero mode-7 rows) unmodified rules must compare draft vs loaded with matching ACL override -> changedFromLoaded === false! */
	const mAclBypassParity = DS.createDualstackManager({
		nodes: [mkNode(1, 'HK 01', 'HK:u1'), mkNode(2, 'JP 02', 'JP:u2')],
		rules: [{id: 'r1', enabled: true, action: 'proxy', target_node_id: '2', target_node_uid: 'JP:u2', ipv6_mode: 'inherit', domains: ['one.invalid']}],
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'HK:u1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'HK:u1'},
		entry6: true,
		acl: {kv: {ss_acl_default_mode: '0'}, mainMode: 7},
		loadedEvidence: loadedEv12,
		epoch: EPOCH,
	});
	const matBypass = mAclBypassParity.getServicePathMatrix();
	assert.equal(matBypass.aclDefaultBypassed, true);
	assert.equal(matBypass.loadedVerified, true);
	assert.equal(matBypass.services[0].ipv4.action, 'proxy');
	assert.equal(matBypass.services[0].loaded.ipv4.action, 'proxy');
	assert.equal(matBypass.services[0].changedFromLoaded, false, 'Unmodified rule under ss_acl_default_mode=0 must report changedFromLoaded: false');
	assert.equal(matBypass.fallback.changedFromLoaded, false, 'Unmodified fallback under ss_acl_default_mode=0 must report changedFromLoaded: false');
	const edBypass = mAclBypassParity.openRuleEditor('r1', {sourceEntry: 'rules'});
	assert.equal(edBypass.loadedComparison.verified, true);
	assert.equal(edBypass.loadedComparison.changedFromLoaded, false, 'Unmodified editor preview under ss_acl_default_mode=0 must report changedFromLoaded: false');
}

function main() {
	testEs5SecurityRedactionAndFailClosed();
	testClassicScenarioAndCrossColumnIsolation();
	testTriStateFrontsChainsCyclesAndNoNodeA();
	testAbVectorsAndShellParity();
	testQuotaBoundaries();
	testUnifiedFourPathLastRuleProtection();
	testRuntimeChangePlan124();
	testFallbackFrontsAclProbeAndRealDrafts();
	testRound2Regressions();
	process.stdout.write('tests/fss4_dualstack.js: all tests passed\n');
}

if (require.main === module) main();

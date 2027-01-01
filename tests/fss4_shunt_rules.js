#!/usr/bin/env node
/* Comprehensive unit, pure-ES5, 3.6.10 wire contract, secret-scrubbing, real 40-preset manifest/rules_ng2,
 * Stage 0 S108, real #82 Fss4Drafts isolation, and real ss_fss4_routes.sh parity tests for Issue #87. */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const SHUNT_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-shunt-rules.js');
const ROUTES_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-routes.js');
const DRAFTS_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js');
const TXN_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js');
const ACL_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-acl.js');
const REFS_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js');
const MANIFEST_JS = path.join(ROOT, 'fancyss', 'res', 'shunt_manifest.json.js');
const ROUTES_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_routes.sh');
const RULES_NG2_ROOT = path.join(ROOT, 'fancyss', 'ss', 'rules_ng2');

global.push_data = () => { throw new Error('legacy push_data must never be called'); };
global.push_data_ws = () => { throw new Error('legacy push_data_ws must never be called'); };
global.dummy_script = () => { throw new Error('legacy dummy_script must never be called'); };
global.persist_shunt_custom_presets_state = () => { throw new Error('legacy immediate DBus persist must never be called'); };

const SR = require(SHUNT_JS);
const R = require(ROUTES_JS);
const Drafts = require(DRAFTS_JS);

delete global.push_data;
delete global.push_data_ws;
delete global.dummy_script;
delete global.persist_shunt_custom_presets_state;

function loadRealManifest() {
	const ctx = {};
	vm.runInNewContext(fs.readFileSync(MANIFEST_JS, 'utf8'), ctx, {filename: 'shunt_manifest.json.js'});
	return ctx.SHUNT_PRESET_MANIFEST;
}

function loadRealAssetMaterials(manifest, onlyIds, extraOpts) {
	const siteAssets = {};
	const ipAssets = {};
	const wanted = onlyIds ? new Set(onlyIds) : null;
	for (const p of manifest) {
		if (wanted && !wanted.has(p.id)) continue;
		for (const sa of (p.site_assets || [])) {
			if (siteAssets[sa] !== undefined) continue;
			const fp = path.join(RULES_NG2_ROOT, 'site', sa + '.txt');
			if (fs.existsSync(fp)) siteAssets[sa] = fs.readFileSync(fp, 'utf8');
		}
		for (const ia of (p.ip_assets || [])) {
			if (ipAssets[ia] !== undefined) continue;
			const fp = path.join(RULES_NG2_ROOT, 'ip', ia + '.txt');
			if (fs.existsSync(fp)) ipAssets[ia] = fs.readFileSync(fp, 'utf8');
		}
	}
	return Object.assign({siteAssets, ipAssets}, extraOpts || {});
}

const EPOCH = {
	bootId: 'B1', wanEpoch: 4, runEpoch: 7, savedRevision: 12, loadedRevision: 12,
	resourceDigest: 'rules1', capabilityDigest: 'cap1',
};
const TV_IP = '192.0.2.26';
const TV_MAC = '02:00:00:00:00:26';
const PHONE_MAC = '02:00:00:00:00:27';

function makeNode(loc, uid, ident) {
	return {
		locator: loc,
		uid: uid || ('N:' + loc),
		identity: ident || ('u' + loc),
		source: 'A',
		type: 4,
		name: 'Node-' + loc,
		server: 'n' + loc + '.example.invalid',
		a: ['203.0.113.' + loc],
		aaaa: ['2001:db8::' + loc],
		state: 'ready',
	};
}

function aclRow(index, id, mac, port, extra) {
	return Object.assign({
		index, id, match: 'mac', ip: null, mac, name: null, mode: '7', port: port || 'all', udp: null, quic: null,
	}, extra || {});
}

function runRoutesShell(method, reqEnvelope, snapshot, opts) {
	if (process.platform === 'win32') return null;
	opts = opts || {};
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-sr-rt-'));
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
		const env = Object.assign({}, process.env, {
			PATH: bin + ':' + process.env.PATH,
			TMPDIR: scratch,
			FSS4_ROUTES_SNAPSHOT_FILE: snapFile,
			FSS4_ROUTES_TABLE_DIR: opts.tableDir || tdir,
			FSS4_JQ_BIN: process.env.FSS4_TEST_JQ || 'jq',
			LC_ALL: 'C',
		});
		const shProc = spawnSync('sh', [ROUTES_SH, method], {
			input: JSON.stringify(reqEnvelope),
			encoding: 'utf8',
			env,
			timeout: 60000,
			cwd: ROOT,
		});
		assert.equal(shProc.status, 0, `ss_fss4_routes.sh ${method} failed: rc=${shProc.status} stderr=${shProc.stderr}`);
		assert.equal(shProc.stderr, '');
		assert.equal(fs.existsSync(path.join(tmp, 'spy.log')), false, 'forbidden side-effect binary invoked');
		const parsed = JSON.parse(shProc.stdout);
		let traceReply = null;
		if (opts.traceDevice && parsed.kind === 'response' && parsed.data && parsed.data.tableId) {
			const trReq = {
				v: 1,
				method: 'routes.trace',
				kind: 'request',
				data: {
					tableId: parsed.data.tableId,
					epoch: reqEnvelope.data.epoch,
					device: R.makeDevice(opts.traceDevice),
				},
			};
			const trProc = spawnSync('sh', [ROUTES_SH, 'routes.trace'], {
				input: JSON.stringify(trReq),
				encoding: 'utf8',
				env,
				timeout: 60000,
				cwd: ROOT,
			});
			assert.equal(trProc.status, 0, `ss_fss4_routes.sh trace failed: ${trProc.stderr}`);
			traceReply = JSON.parse(trProc.stdout);
		}
		return {compile: parsed, trace: traceReply};
	} finally {
		fs.rmSync(tmp, {recursive: true, force: true});
	}
}

/* 1. Strict ES5 static hygiene (zero Object.assign / const / let / => / backticks), zero innerHTML, clean VM sandbox. */
function testStaticEs5AndCleanVm() {
	const src = fs.readFileSync(SHUNT_JS, 'utf8');
	assert.ok(!src.includes('.innerHTML'), 'fss4-shunt-rules.js must never use .innerHTML');
	assert.ok(!/onclick\s*=/i.test(src) && !/setAttribute\s*\(\s*['"]onclick/i.test(src), 'fss4-shunt-rules.js must never use inline onclick');
	assert.ok(!/\b(push_data|push_data_ws|dummy_script|persist_shunt_custom_presets_state|delete_shunt_custom_preset_from_form)\s*\(/.test(src),
		'fss4-shunt-rules.js must never invoke legacy DBus write functions');

	/* Strip block comments & string literals to verify pure ES5 syntax strictly! */
	const stripped = src
		.replace(/\/\*[\s\S]*?\*\//g, ' ')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
	assert.ok(!/\bObject\.assign\b/.test(stripped), 'pure ES5 forbids Object.assign');
	assert.ok(!/\b(const|let)\s+[A-Za-z_$]/.test(stripped), 'pure ES5 forbids const/let');
	assert.ok(!/=>/.test(stripped), 'pure ES5 forbids arrow functions');
	assert.ok(!/`/.test(stripped), 'pure ES5 forbids template literals');

	/* Clean browser-like VM without Buffer, TextEncoder, or Object.assign. */
	const es5Object = Object.create(Object);
	const ctx = {JSON, Object, Array, String, Number, Boolean, Math, Date, RegExp, Error, isFinite};
	ctx.globalThis = ctx;
	vm.createContext(ctx);
	for (const dep of [TXN_JS, ACL_JS, REFS_JS, ROUTES_JS, SHUNT_JS]) {
		vm.runInContext(fs.readFileSync(dep, 'utf8'), ctx, {filename: dep});
	}
	assert.ok(ctx.Fss4ShuntRules && typeof ctx.Fss4ShuntRules.createShuntRulesManager === 'function');
	void es5Object;

	const sample = 'Hello 世界 🚀 domain:claude.ai 中文注释 12345';
	assert.equal(ctx.Fss4ShuntRules.utf8ByteLength(sample), Buffer.byteLength(sample, 'utf8'));
	assert.equal(ctx.Fss4ShuntRules.base64EncodeUtf8(sample), Buffer.from(sample, 'utf8').toString('base64'));
	assert.equal(ctx.Fss4ShuntRules.base64DecodeUtf8(ctx.Fss4ShuntRules.base64EncodeUtf8(sample)), sample);
}

/* 2. 3.6.10 ss_node_shunt.sh wire contract, secret scrubbing, stable node identity & zero silent nodes[0] fallback. */
function testWireContractSecretsIdentityAndNoNodes0Fallback() {
	const manifest = loadRealManifest();
	/* 2a. 3.6.10 ss_node_shunt.sh: BOTH built-in presets & custom presets serialize with source="builtin";
	 * ONLY legacy inline custom_b64 rules (no preset) serialize with source="custom"! */
	const sBuiltIn = SR.serializeRuleForDbus({id: 'r1', preset: 'ai', target_node_id: '1', target_node_identity: 'u1'});
	const sCustomPreset = SR.serializeRuleForDbus({
		id: 'r2', source: 'custom', preset: 'custom_work', target_node_id: '2', target_node_identity: 'u2',
	});
	const sInlineLegacy = SR.serializeRuleForDbus({
		id: 'r3', source: 'custom', preset: '', custom_b64: SR.base64EncodeUtf8('domain:legacy.invalid'), target_node_id: '1',
	});
	assert.equal(sBuiltIn.source, 'builtin', 'built-in preset must serialize source="builtin"');
	assert.equal(sCustomPreset.source, 'builtin', 'custom preset must serialize source="builtin" for 3.6.10 ss_node_shunt.sh');
	assert.equal(sCustomPreset.custom_b64, '', 'preset-backed rule must not emit stray custom_b64');
	assert.equal(sInlineLegacy.source, 'custom', 'legacy inline custom_b64 rule must serialize source="custom"');
	assert.equal(sCustomPreset.target_node_identity, 'u2', 'serializeRuleForDbus preserves target_node_identity');

	/* 2b. Secret scrubbing: raw credentials & Authorization: Bearer tokens must NEVER enter sanitized state.kv, snapshot.kv, or ViewModel! */
	const PW_SECRET = 'SuperSecretPass!998877';
	const BEARER_SECRET = 'eyJhbGciOiJIUzI1NiJ9.supersecretbearer999';
	const SUB_SECRET = 'https://user:tok@sub.secret.invalid/feed?token=abc999';
	const NODE_JSON_SECRET = Buffer.from(JSON.stringify({_id: '1', name: 'HK', password: PW_SECRET, server: 'secret.host.invalid'})).toString('base64');
	assert.equal(
		SR.redactSensitiveText('Authorization: Bearer ' + BEARER_SECRET + ' uri=' + SUB_SECRET).includes(BEARER_SECRET),
		false,
		'redactSensitiveText must scrub Authorization: Bearer tokens'
	);
	const rawKvWithSecrets = {
		ss_basic_mode: '7',
		ss_basic_proxy_ipv6: '1',
		ss_basic_password: PW_SECRET,
		ss_online_links: SUB_SECRET,
		ss_subprof_1_url: SUB_SECRET,
		ssconf_basic_password_1: Buffer.from(PW_SECRET).toString('base64'),
		ss_acl_name_1: 'tv Authorization: Bearer ' + BEARER_SECRET,
		fss_node_1: NODE_JSON_SECRET,
		fss_data_schema: '2',
	};
	const mgrSec = SR.createShuntRulesManager({
		manifest,
		nodes: [makeNode(1, 'A:u1', 'u1'), makeNode(2, 'A:u2', 'u2')],
		kv: rawKvWithSecrets,
		fallback: {binding: 'fixed', locator: 1, targetUid: 'A:u1'},
		rules: [{id: 'r_ai', enabled: true, preset: 'ai', action: 'proxy', target_node_id: '1', target_node_identity: 'u1'}],
		epoch: EPOCH,
	});
	const cleanKv = mgrSec.getSanitizedKv();
	const builtSnap = mgrSec.buildRoutesSnapshot({view: 'draft'}).snapshot;
	const serializedAll = JSON.stringify({
		cleanKv,
		snapKv: builtSnap.kv,
		vmRules: mgrSec.getViewModel('rules'),
		vmLib: mgrSec.getViewModel('library'),
		vmCustom: mgrSec.getViewModel('custom'),
	});
	for (const leak of [PW_SECRET, BEARER_SECRET, SUB_SECRET, NODE_JSON_SECRET, 'secret.host.invalid', 'ss_basic_password', 'ss_online_links', 'fss_node_1']) {
		assert.ok(!serializedAll.includes(leak), 'secret leaked into state/snapshot/ViewModel: ' + leak);
	}
	assert.ok(String(cleanKv.ss_acl_name_1 || '').includes('[REDACTED]'), 'Authorization: Bearer inside allowlisted text must be redacted');

	/* 2c. Zero silent nodes[0] fallback:
	 * - Without saved current node or systemRef, snapshot refs has NO fabricated role="system" pointing to nodes[0]!
	 * - Selecting a neutral preset (connectivity-check) requires explicit action choice!
	 * - Selecting a proxy preset (openai) without explicit target returns TARGET_SELECTION_REQUIRED (never binds nodes[0])! */
	assert.equal(builtSnap.refs.some(rf => rf.role === 'system'), false, 'must NOT silently fabricate systemRef from nodes[0]');

	const neutralRes = mgrSec.selectBuiltInPreset('connectivity-check');
	assert.equal(neutralRes.ok, false);
	assert.equal(neutralRes.code, 'EXPLICIT_ACTION_REQUIRED');
	assert.equal(neutralRes.created, false);
	const neutralExplicit = mgrSec.selectBuiltInPreset('connectivity-check', {action: 'direct'});
	assert.equal(neutralExplicit.ok, true);
	assert.equal(neutralExplicit.rule.action, 'direct');

	const proxyNoTarget = mgrSec.selectBuiltInPreset('openai');
	assert.equal(proxyNoTarget.ok, false);
	assert.equal(proxyNoTarget.code, 'TARGET_SELECTION_REQUIRED');
	assert.equal(proxyNoTarget.created, false);
	assert.equal(mgrSec.getViewModel('rules').pendingAddPresetId, 'openai');
	/* addRule directly with action='proxy' and empty target must ALSO reject with TARGET_SELECTION_REQUIRED! */
	const addEmptyProxy = mgrSec.addRule({preset: 'openai', action: 'proxy', target_node_id: ''});
	assert.equal(addEmptyProxy.ok, false);
	assert.equal(addEmptyProxy.code, 'TARGET_SELECTION_REQUIRED');
	const proxyExplicit = mgrSec.selectBuiltInPreset('openai', {target_node_id: '2'});
	assert.equal(proxyExplicit.ok, true);
	assert.equal(proxyExplicit.rule.target_node_id, '2');
	assert.equal(mgrSec.getViewModel('rules').pendingAddPresetId, null, 'successful add clears pendingAddPresetId');

	/* 2d. Stable node identity across renumbering:
	 * Node u2 moved from locator 2 -> locator 7; rule A refers to locator 7 + u2, rule B still holds old locator 2 + u2
	 * -> both resolve to the SAME node A:u2 and count ONCE in configuredTargets (no double-count, no binding to wrong node #2)! */
	const renumberedNodes = [
		makeNode(2, 'A:u99', 'u99'), /* Different node now occupies locator 2! */
		makeNode(7, 'A:u2', 'u2'),   /* Original u2 renumbered to locator 7! */
	];
	const quotaRenumbered = SR.computeQuota([
		{id: 'rA', enabled: true, action: 'proxy', target_node_id: '7', target_node_identity: 'u2', ipv6_mode: 'inherit'},
		{id: 'rB', enabled: true, action: 'proxy', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'node', ipv6_node_id: '2', ipv6_node_identity: 'u2'},
	], {nodes: renumberedNodes});
	assert.equal(quotaRenumbered.configuredTargets, 1, 'renumbered node with stable identity must deduplicate to 1 target');
	assert.deepEqual(quotaRenumbered.configuredTargetIds, ['A:u2']);

	/* Identity mismatch (u_gone not present, locator 2 now occupied by u99): MUST NOT silently bind to u99! */
	const quotaMismatch = SR.computeQuota([
		{id: 'rBad', enabled: true, action: 'proxy', target_node_id: '2', target_node_identity: 'u_gone', ipv6_mode: 'inherit'},
	], {nodes: renumberedNodes});
	assert.deepEqual(quotaMismatch.configuredTargetIds, ['id:u_gone']);
	assert.equal(quotaMismatch.runtimeTargetIds.length, 0, 'mismatched identity must not silently bind to locator 2 (u99)');

	/* 2e. Identity-resolved global6 in snap.global6:
	 * - Renumbered global6 node (old locator 2 + identity u2 -> now locator 7) routes IPv6 to locator 7 (A:u2), NOT locator 2 (A:u99)!
	 * - Mismatched global6 identity (old locator 2 + identity u_gone) emits snap.global6.locator = null and fails closed (never binds A:u99)! */
	const mgrG6Renumbered = SR.createShuntRulesManager({
		manifest,
		nodes: renumberedNodes,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u99', locator: 2, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 2, targetUid: 'A:u99'},
		global6: {mode: 'node', locator: 2, identity: 'u2'},
		policy6: 'override',
		entry6: true,
		rules: [{id: 'r_v6_g', enabled: true, action: 'proxy', target_node_id: '7', target_node_identity: 'u2', ipv6_mode: 'inherit', domains: ['v6renum.invalid']}],
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	const g6Built = mgrG6Renumbered.buildRoutesSnapshot({view: 'draft'}).snapshot;
	assert.equal(g6Built.global6.locator, 7, 'snap.global6 must carry resolved locator 7 for renumbered u2');
	assert.equal(g6Built.global6.targetUid, 'A:u2');
	assert.equal(g6Built.kv.ss_basic_proxy_ipv6_node, '7');
	const g6Compiled = mgrG6Renumbered.compileRoutes({view: 'draft'}).data;
	assert.ok(g6Compiled.order6.includes('global6'), 'override global6 must be compiled into order6');
	const g6Trace = mgrG6Renumbered.traceRoute({family: '6', domain: 'v6renum.invalid', source4: TV_IP, mac: TV_MAC});
	assert.equal(g6Trace.data.action, 'proxy');
	assert.equal(g6Trace.data.source, 'global6');
	assert.deepEqual(g6Trace.data.path, ['A:u2'], 'renumbered global6 must route to resolved A:u2 (locator 7), NOT occupant A:u99 (locator 2)');

	const mgrG6Mismatch = SR.createShuntRulesManager({
		manifest,
		nodes: renumberedNodes,
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u99', locator: 2, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 2, targetUid: 'A:u99'},
		global6: {mode: 'node', locator: 2, identity: 'u_gone'},
		policy6: 'override',
		entry6: true,
		rules: [{id: 'r_v6_m', enabled: true, action: 'proxy', target_node_id: '7', target_node_identity: 'u2', ipv6_mode: 'inherit', domains: ['v6mis.invalid']}],
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	const g6MisBuilt = mgrG6Mismatch.buildRoutesSnapshot({view: 'draft'}).snapshot;
	assert.equal(g6MisBuilt.global6.locator, null, 'mismatched global6 must set snap.global6.locator = null');
	assert.equal(g6MisBuilt.global6.targetUid, null);
	assert.equal(g6MisBuilt.global6.mismatch, true);
	assert.equal(g6MisBuilt.kv.ss_basic_proxy_ipv6_node, '');
	const g6MisTrace = mgrG6Mismatch.traceRoute({family: '6', domain: 'v6mis.invalid', source4: TV_IP, mac: TV_MAC});
	assert.deepEqual(g6MisTrace.data.path, [], 'mismatched global6 must NEVER silently hijack occupant A:u99');
	assert.equal(g6MisTrace.data.action, 'blocked');
	assert.equal(g6MisTrace.data.reason, 'REFERENCE_DANGLING');
}

/* 3. Unified append ordering (proxy, direct including google-cn, reject) & stable rule identity. */
function testUnifiedAppendOrderingAndIdentity() {
	const manifest = loadRealManifest();
	const mats = loadRealAssetMaterials(manifest, ['ai', 'claude', 'google-cn', 'gfw']);
	const mgr = SR.createShuntRulesManager({
		manifest,
		assetMaterials: mats,
		nodes: [makeNode(1), makeNode(2), makeNode(3)],
		systemRef: {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'N:1', locator: 1, front: 'inherit', frontUid: null},
		fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
		rules: [
			{id: 'r_ai', enabled: true, preset: 'ai', action: 'proxy', target_node_id: '1'},
		],
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});

	/* Preview & add google-cn (recommended direct) -> MUST append at index 1 (position 2), NOT prepend! */
	const prevDirect = mgr.previewAddRule({preset: 'google-cn', action: 'direct'});
	assert.equal(prevDirect.insertIndex, 1);
	assert.equal(prevDirect.insertPosition, 2);
	assert.equal(prevDirect.appendedToEnd, true);

	const addDirect = mgr.addRule({id: 'r_gcn', preset: 'google-cn', action: 'direct'});
	assert.equal(addDirect.ok, true);
	assert.equal(addDirect.insertIndex, 1);
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_ai', 'r_gcn'], 'direct rule (google-cn) must append to end');

	/* Add reject rule (large gfw 6,733 lines!) -> MUST append at index 2 AND enter #108 dns4/dns6 cleanly! */
	const t0 = Date.now();
	const addReject = mgr.addRule({id: 'r_rej', preset: 'gfw', action: 'reject'});
	const elapsed = Date.now() - t0;
	assert.equal(addReject.ok, true);
	assert.equal(addReject.insertIndex, 2);
	assert.ok(elapsed < 500, 'large preset (gfw 6733 lines) compile must stay fast, got ' + elapsed + 'ms');
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_ai', 'r_gcn', 'r_rej'], 'reject rule must append to end');

	/* Add proxy rule -> MUST append at index 3 (position 4). */
	const addProxy = mgr.addRule({id: 'r_claude', preset: 'claude', action: 'proxy', target_node_id: '2'});
	assert.equal(addProxy.ok, true);
	assert.equal(addProxy.insertIndex, 3);
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_ai', 'r_gcn', 'r_rej', 'r_claude']);

	/* Verify compiled dual-stack order AND dns4/dns6 include large gfw preset accurately! */
	const comp = mgr.compileRoutes();
	assert.deepEqual(comp.data.order4, ['r_ai', 'r_gcn', 'r_rej', 'r_claude', 'def']);
	assert.deepEqual(comp.data.order6, ['r_ai', 'r_gcn', 'r_rej', 'r_claude', 'def']);
	assert.deepEqual(comp.data.dns4, ['r_ai', 'r_gcn', 'r_rej', 'r_claude'], 'large gfw preset must participate in #108 dns4');
	assert.deepEqual(comp.data.dns6, ['r_ai', 'r_gcn', 'r_rej', 'r_claude'], 'large gfw preset must participate in #108 dns6');
	assert.equal(comp.predictionLimited, true, 'bounded large asset marks predictionLimited');
	const tidBefore = comp.data.tableId;

	/* Explicit reorder (move up, move down, moveBefore) preserves stable IDs and immediately recomputes #108 compile. */
	const mvUp = mgr.moveRuleUp('r_claude');
	assert.equal(mvUp.ok, true);
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_ai', 'r_gcn', 'r_claude', 'r_rej']);
	assert.deepEqual(mvUp.compile.data.order4, ['r_ai', 'r_gcn', 'r_claude', 'r_rej', 'def']);
	assert.notEqual(mvUp.compile.data.tableId, tidBefore);

	const mvBefore = mgr.moveRuleBefore('r_claude', 'r_ai');
	assert.equal(mvBefore.ok, true);
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_claude', 'r_ai', 'r_gcn', 'r_rej']);
	assert.deepEqual(mvBefore.compile.data.order4, ['r_claude', 'r_ai', 'r_gcn', 'r_rej', 'def']);

	/* Verify explicit order metadata and stable enabled state independent of row index. */
	mgr.toggleRuleEnabled('r_gcn', false);
	const vmRules = mgr.getViewModel('rules').rules;
	assert.deepEqual(vmRules.map(r => [r.id, r.order, r.enabled]), [
		['r_claude', 1, true],
		['r_ai', 2, true],
		['r_gcn', 3, false],
		['r_rej', 4, true],
	]);
	assert.equal(mgr.getStats().writes, 0);
}

/* 4. Capacity & Quotas: 16/17 storedRows, 8/9 configuredTargets vs runtimeTargets, 24/25 custom presets & exact UTF-8 Base64 bytes. */
function testCapacityAndQuotas() {
	const manifest = loadRealManifest();
	const nodes = [];
	for (let i = 1; i <= 12; i++) nodes.push(makeNode(i, 'U:' + i, 'u' + i));
	const sysRef = {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'U:1', locator: 1, front: 'inherit', frontUid: null};

	const makeNRules = n => Array.from({length: n}, (_, i) => ({
		id: 'r' + (i + 1),
		enabled: i === n - 1 ? false : true,
		source: 'custom',
		action: 'proxy',
		target_node_id: '1',
		ipv6_mode: 'node',
		ipv6_node_id: '1',
		domains: ['d' + (i + 1) + '.invalid'],
	}));

	const m16 = SR.createShuntRulesManager({
		manifest, nodes, systemRef: sysRef, rules: makeNRules(16),
		fallback: {binding: 'direct'},
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7},
		epoch: EPOCH,
	});
	const pre16 = m16.precheck();
	assert.equal(pre16.canApply, true);
	assert.equal(pre16.storedRows, 16);
	assert.equal(pre16.quota.enabledRows, 15);
	assert.equal(pre16.quota.disabledRows, 1);
	assert.equal(pre16.configuredTargets, 1);
	assert.ok(pre16.tableId);

	const add17 = m16.addRule({id: 'r17', enabled: false, action: 'direct', domains: ['x.invalid']});
	assert.equal(add17.ok, false);
	assert.equal(add17.code, 'ROW_LIMIT');
	assert.equal(add17.truncated, false);
	assert.equal(m16.getRules().length, 16);

	const m17 = SR.createShuntRulesManager({
		manifest, nodes, systemRef: sysRef, rules: makeNRules(17),
		fallback: {binding: 'direct'},
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7},
		epoch: EPOCH,
	});
	assert.equal(m17.getRules().length, 17, 'must never silently truncate 17 stored rules');
	const pre17 = m17.precheck();
	assert.equal(pre17.canApply, false);
	assert.equal(pre17.tableId, null);
	assert.equal(pre17.storedRows, 17);
	assert.ok(pre17.blockingIssues.some(i => i.code === 'ROW_LIMIT'));

	/* 8 vs 9 enabled dual-stack deduplicated proxy targets; DIRECT/REJECT/disabled excluded; IPv6 paused still counts! */
	const buildTargetRules = distinctTargets => {
		const rules = [];
		for (let i = 1; i <= distinctTargets; i++) {
			rules.push({
				id: 't' + i, enabled: true, action: 'proxy',
				target_node_id: '1', ipv6_mode: 'node', ipv6_node_id: String(i),
				domains: ['t' + i + '.invalid'],
			});
		}
		rules.push({id: 'r_dir', enabled: true, action: 'direct', domains: ['dir.invalid']});
		rules.push({id: 'r_rej', enabled: true, action: 'reject', domains: ['rej.invalid']});
		rules.push({id: 'r_dis', enabled: false, action: 'proxy', target_node_id: '11', ipv6_mode: 'node', ipv6_node_id: '12', domains: ['dis.invalid']});
		return rules;
	};

	const m8Paused6 = SR.createShuntRulesManager({
		manifest, nodes, systemRef: sysRef, rules: buildTargetRules(8),
		fallback: {binding: 'direct'}, entry6: false,
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7}, epoch: EPOCH,
	});
	const p8 = m8Paused6.precheck();
	assert.equal(p8.canApply, true);
	assert.equal(p8.configuredTargets, 8);
	assert.equal(p8.runtimeTargets, 1);

	const m9Paused6 = SR.createShuntRulesManager({
		manifest, nodes, systemRef: sysRef, rules: buildTargetRules(9),
		fallback: {binding: 'direct'}, entry6: false,
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7}, epoch: EPOCH,
	});
	assert.equal(m9Paused6.getRules().length, 12);
	const p9 = m9Paused6.precheck();
	assert.equal(p9.canApply, false);
	assert.equal(p9.tableId, null);
	assert.equal(p9.configuredTargets, 9);
	assert.ok(p9.blockingIssues.some(i => i.code === 'TARGET_LIMIT'));

	/* Custom presets quota: 24 ok vs 25 blocked; exact UTF-8 Base64 byte boundaries 61996/62000/65512/65515/65516. */
	const makeCustom = idx => ({
		id: 'custom_preset_' + idx, label: '定制组' + idx, description: 'desc', policy: 'proxy',
		domains: 'c' + idx + '.invalid', ips: '',
	});
	const cp24 = Array.from({length: 24}, (_, i) => makeCustom(i + 1));
	assert.equal(SR.verifyCustomPresetsQuota(cp24).ok, true);
	assert.equal(SR.verifyCustomPresetsQuota(cp24.concat([makeCustom(25)])).ok, false);

	const mCp24 = SR.createShuntRulesManager({manifest, nodes, customPresets: cp24, epoch: EPOCH});
	mCp24.startNewCustomPreset();
	const save25 = mCp24.saveCustomPresetDraft({name: '第25组', policy: 'proxy', domains: 'g25.invalid'});
	assert.equal(save25.ok, false);
	assert.equal(save25.code, 'CUSTOM_PRESET_COUNT_LIMIT');

	assert.deepEqual([
		SR.classifyCustomPayloadBytes(61996).warn,
		SR.classifyCustomPayloadBytes(62000).warn,
		SR.classifyCustomPayloadBytes(65512).overLimit,
		SR.classifyCustomPayloadBytes(65515).overLimit,
		SR.classifyCustomPayloadBytes(65516).overLimit,
	], [false, true, false, false, true]);

	function buildPresetListForExactB64Bytes(targetB64Bytes) {
		assert.equal(targetB64Bytes % 4, 0);
		const targetRawJsonBytes = (targetB64Bytes / 4) * 3;
		const baseItem = {
			id: 'custom_preset_pad', label: '中文容量边界', description: '', policy: 'proxy',
			domain_b64: SR.base64EncodeUtf8('boundary.invalid'), ip_b64: '',
		};
		const padNeeded = targetRawJsonBytes - SR.utf8ByteLength(JSON.stringify([baseItem]));
		baseItem.description = 'a'.repeat(padNeeded);
		const list = [baseItem];
		assert.equal(SR.utf8ByteLength(SR.encodeCustomPresetsPayload(list)), targetB64Bytes);
		return list;
	}

	assert.equal(SR.verifyCustomPresetsQuota(buildPresetListForExactB64Bytes(61996)).warn, false);
	assert.equal(SR.verifyCustomPresetsQuota(buildPresetListForExactB64Bytes(62000)).warn, true);
	assert.equal(SR.verifyCustomPresetsQuota(buildPresetListForExactB64Bytes(65512)).ok, true);
	const list65516 = buildPresetListForExactB64Bytes(65516);
	assert.equal(SR.verifyCustomPresetsQuota(list65516).ok, false);

	const mBytes = SR.createShuntRulesManager({manifest, nodes, epoch: EPOCH});
	mBytes.startNewCustomPreset();
	const edLive = mBytes.updateCustomPresetForm({
		name: list65516[0].label, desc: list65516[0].description, policy: 'proxy', domains: 'boundary.invalid',
	});
	assert.equal(edLive.usageEstimate.overLimit, true);
	const blockedSave = mBytes.saveCustomPresetDraft({id: list65516[0].id});
	assert.equal(blockedSave.ok, false);
	assert.equal(blockedSave.code, 'CUSTOM_PRESET_PAYLOAD_LIMIT');
	assert.equal(blockedSave.verification.payloadBytes, 65516);
}

/* 5. ALL 40 Real Built-in Presets, Per-File Digests, Missing-Asset Detection, Search, Refresh & Disable Repair. */
function testAll40BuiltInPresetsAssetAccountingAndRepair() {
	const manifest = loadRealManifest();
	const presetsMeta = JSON.parse(fs.readFileSync(path.join(RULES_NG2_ROOT, 'meta', 'presets.json'), 'utf8'));
	const countsMeta = JSON.parse(fs.readFileSync(path.join(RULES_NG2_ROOT, 'meta', 'rule_counts.json'), 'utf8'));
	assert.equal(manifest.length, 40);
	assert.equal(presetsMeta.length, 40);

	/* Verify ALL 40 preset IDs exist, match meta/presets.json & meta/rule_counts.json, AND pass both search + selectBuiltInPreset entry! */
	const normAll = SR.normalizeBuiltInManifest(manifest, {}, {version: 'next-4.0', bundled: true});
	assert.equal(normAll.count, 40);
	let neutralCount = 0;
	for (const p of manifest) {
		const entry = normAll.byId[p.id];
		assert.ok(entry, 'missing preset in normalized manifest: ' + p.id);
		assert.equal(entry.manifestCounts.site, countsMeta.preset[p.id].site_count, p.id);
		assert.equal(entry.manifestCounts.ip, countsMeta.preset[p.id].ip_count, p.id);
		assert.equal(entry.manifestCounts.total, countsMeta.preset[p.id].total, p.id);
		const hits = SR.searchBuiltInPresets(normAll.items, p.id);
		assert.ok(hits.some(x => x.id === p.id), 'search must locate preset by id: ' + p.id);

		const probeMgr = SR.createShuntRulesManager({
			manifest,
			nodes: [makeNode(1, 'N:1', 'u1')],
			fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
			rules: [],
			epoch: EPOCH,
		});
		const firstSel = probeMgr.selectBuiltInPreset(p.id);
		if (entry.policy === 'neutral') {
			neutralCount += 1;
			assert.equal(firstSel.ok, false, p.id + ' neutral must prompt explicit action');
			assert.equal(firstSel.code, 'EXPLICIT_ACTION_REQUIRED', p.id);
			const explicitSel = probeMgr.selectBuiltInPreset(p.id, {action: 'direct'});
			assert.equal(explicitSel.ok, true, p.id);
			assert.equal(explicitSel.rule.preset, p.id);
			assert.equal(explicitSel.rule.source, 'builtin');
		} else if (entry.policy === 'proxy') {
			assert.equal(firstSel.ok, false, p.id + ' proxy without target must prompt explicit target');
			assert.equal(firstSel.code, 'TARGET_SELECTION_REQUIRED', p.id);
			const explicitSel = probeMgr.selectBuiltInPreset(p.id, {target_node_id: '1'});
			assert.equal(explicitSel.ok, true, p.id);
			assert.equal(explicitSel.rule.preset, p.id);
			assert.equal(explicitSel.rule.source, 'builtin');
		} else {
			assert.equal(firstSel.ok, true, p.id + ' direct/reject appends directly');
			assert.equal(firstSel.action, 'appended', p.id);
			assert.equal(firstSel.rule.action, entry.policy, p.id);
			assert.equal(firstSel.rule.preset, p.id);
			assert.equal(firstSel.rule.source, 'builtin');
		}
		const secondSel = probeMgr.selectBuiltInPreset(p.id);
		assert.equal(secondSel.action, 'highlight_existing', p.id + ' second click highlights existing');
		assert.equal(secondSel.created, false, p.id);
	}
	assert.ok(neutralCount >= 1, 'manifest must contain at least one neutral preset verified above');

	/* Load partial real materials (5 presets) -> unloaded presets stay integrityStatus='ok' (NOT falsely missing_asset!),
	 * while loaded presets expose real per-file SHA-256 digests and dedup diffs classified as normal! */
	const mats5 = loadRealAssetMaterials(manifest, ['ai', 'claude', 'google-cn', 'chnlist', 'gfw']);
	const mgr = SR.createShuntRulesManager({
		manifest,
		assetMaterials: mats5,
		assetMeta: {version: 'next-4.0-bundled', bundled: true, source: 'fancyss/res/shunt_manifest.json.js', baseRulesVersion: '20261201'},
		nodes: [makeNode(1), makeNode(2)],
		fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
		rules: [{id: 'r_ai', enabled: true, preset: 'ai', action: 'proxy', target_node_id: '1'}],
		epoch: EPOCH,
	});
	const libVm = mgr.getViewModel('library');
	const byId = Object.fromEntries(libVm.presets.map(p => [p.id, p]));
	assert.equal(byId['netflix'].integrityStatus, 'ok', 'unloaded preset in partial asset map must NOT be falsely marked missing_asset');
	assert.match(byId['ai'].assetInfo.fileDigests['site:ai'], /^[0-9a-f]{64}$/, 'per-file SHA-256 digest recorded for site:ai');
	assert.match(byId['chnlist'].assetInfo.fileDigests['ip:private'], /^[0-9a-f]{64}$/, 'per-file SHA-256 digest recorded for ip:private');
	assert.deepEqual([byId['google-cn'].manifestCounts.site, byId['google-cn'].manifestCounts.ip], [104, 0]);
	assert.deepEqual([byId['chnlist'].manifestCounts.site, byId['chnlist'].manifestCounts.ip], [107865, 7783]);
	assert.deepEqual([byId['gfw'].manifestCounts.site, byId['gfw'].manifestCounts.ip], [6666, 0]);
	assert.deepEqual([byId['ai'].manifestCounts.site, byId['ai'].canonicalCounts.site], [241, 243]);
	assert.deepEqual([byId['claude'].manifestCounts.site, byId['claude'].canonicalCounts.site], [42, 44]);
	for (const id of ['ai', 'claude', 'chnlist', 'gfw']) {
		assert.equal(byId[id].countDifference.hasDedupDifference, true);
		assert.equal(byId[id].countDifference.classification, 'dedup_difference_normal');
		assert.equal(byId[id].countDifference.packageCorrupted, false);
		assert.equal(byId[id].integrityStatus, 'ok');
	}

	/* Missing sibling asset check: if chnlist has site:cn + ip:cn loaded but ip:private is missing -> MUST detect missing_asset! */
	const brokenChnMats = {siteAssets: {cn: mats5.siteAssets.cn}, ipAssets: {cn: mats5.ipAssets.cn}};
	const normBroken = SR.normalizeBuiltInManifest(manifest, brokenChnMats, {version: 'broken'});
	assert.equal(normBroken.byId['chnlist'].integrityStatus, 'missing_asset');
	assert.deepEqual(normBroken.byId['chnlist'].missingAssets, ['ip:private']);
	assert.equal(normBroken.byId['netflix'].integrityStatus, 'ok', 'other unloaded presets unaffected');

	/* 3.6.10 baseline manifest fixture (chnlist 107975/7772) works dynamically. */
	const manifest3610 = manifest.map(p => p.id === 'chnlist'
		? Object.assign({}, p, {site_count: 107975, ip_count: 7772, count: 115747})
		: p);
	const norm3610 = SR.normalizeBuiltInManifest(manifest3610, mats5, {version: '3.6.10'});
	assert.deepEqual([norm3610.byId['chnlist'].manifestCounts.site, norm3610.byId['chnlist'].manifestCounts.ip], [107975, 7772]);

	/* Duplicate click on already-added preset highlights existing rule instead of creating duplicate. */
	const dupClick = mgr.selectBuiltInPreset('ai');
	assert.equal(dupClick.action, 'highlight_existing');
	assert.equal(dupClick.created, false);
	assert.equal(dupClick.targetRuleId, 'r_ai');

	/* Direct google-cn appends to end. */
	const gcnClick = mgr.selectBuiltInPreset('google-cn');
	assert.equal(gcnClick.action, 'appended');
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_ai', gcnClick.rule.id]);

	/* Base-rule update never bumps shunt asset version/digest. */
	const baseRef = mgr.applyResourceRefresh({kind: 'base_rules', version: '20261226', digest: 'base-new'});
	assert.equal(baseRef.shuntAssetVersionUnchanged, true);
	assert.equal(baseRef.shuntAssetDigestUnchanged, true);

	/* Shunt asset refresh renaming ai -> ai-v2 (same label 'AI'): pending_repair, NO auto-map, NO auto-reorder! */
	const renamedManifest = manifest.map(p => p.id === 'ai' ? Object.assign({}, p, {id: 'ai-v2', label: 'AI'}) : p);
	const orderBefore = mgr.getRuleOrderIds();
	const shuntRef = mgr.applyResourceRefresh({kind: 'shunt_assets', version: '4.0.1-assets', manifest: renamedManifest});
	assert.equal(shuntRef.orderPreserved, true);
	assert.deepEqual(shuntRef.orderIds, orderBefore);
	assert.equal(shuntRef.autoMappedByLabel, false);
	assert.equal(shuntRef.autoReordered, false);
	assert.deepEqual(shuntRef.pendingRepairRuleIds, ['r_ai']);
	assert.equal(mgr.precheck().canApply, false);

	/* Fix verification: repairRulePreset('r_ai', {action: 'disable'}) MUST clear blocking precheck deadlock! */
	const disRep = mgr.repairRulePreset('r_ai', {action: 'disable'});
	assert.equal(disRep.ok, true);
	assert.equal(disRep.rule.enabled, false);
	assert.equal(disRep.rule.status, 'disabled_pending_repair');
	assert.equal(mgr.precheck().canApply, true, 'disabling broken-preset rule must unblock precheck for remaining valid rules');

	/* Re-enabling without rebinding re-triggers pending_repair; explicit rebind resolves it cleanly. */
	mgr.toggleRuleEnabled('r_ai', true);
	assert.equal(mgr.precheck().canApply, false);
	const rebindRes = mgr.repairRulePreset('r_ai', {action: 'rebind', newPresetId: 'ai-v2'});
	assert.equal(rebindRes.ok, true);
	assert.equal(rebindRes.rule.preset, 'ai-v2');
	assert.equal(rebindRes.rule.source, 'builtin');
	assert.equal(mgr.precheck().canApply, true);
}

/* 6. Real rules_ng2 AI vs Claude 44/44 Overlap + Browser No-Asset Duplicate/Containment + Reversed Order + Refresh + #108 Parity. */
function testRealAiClaudeOverlapBrowserFallbackAndRefresh() {
	const manifest = loadRealManifest();
	const mats = loadRealAssetMaterials(manifest, ['ai', 'claude']);
	const nodes = [makeNode(1, 'N:1'), makeNode(2, 'N:2'), makeNode(3, 'N:3'), makeNode(4, 'N:4')];

	/* 6a. Browser mode (NO raw assetMaterials loaded): duplicate preset & manifest containment STILL detected + predictionLimited! */
	const browserMgr = SR.createShuntRulesManager({
		manifest,
		assetMaterials: {},
		nodes,
		fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
		rules: [
			{id: 'r_ai_1', enabled: true, preset: 'ai', action: 'proxy', target_node_id: '1'},
			{id: 'r_ai_2', enabled: true, preset: 'ai', action: 'proxy', target_node_id: '2'},
			{id: 'r_claude', enabled: true, preset: 'claude', action: 'proxy', target_node_id: '2'},
		],
		epoch: EPOCH,
	});
	const bOv = browserMgr.getOverlaps();
	assert.equal(bOv.predictionLimited, true);
	assert.equal(bOv.duplicateCount, 1, 'duplicate preset detected even without raw asset files');
	assert.ok(bOv.items.some(x => x.kind === 'duplicate_preset' && x.pairKey === 'r_ai_1->r_ai_2'));
	assert.ok(bOv.items.some(x => x.kind === 'potential_shadowing' && x.estimatedFromManifest === true && x.later.ruleId === 'r_claude'));
	assert.deepEqual(browserMgr.compileRoutes().data.dns4, ['r_ai_1', 'r_ai_2', 'r_claude'], 'browser symbolic siteAssets keep dns4 accurate');

	/* 6b. Real rules_ng2 AI vs Claude 44/44 exact intersection + reverse + refresh + real ss_fss4_routes.sh parity! */
	const mgr = SR.createShuntRulesManager({
		manifest,
		assetMaterials: mats,
		nodes,
		fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
		rules: [
			{id: 'r_ai', enabled: true, preset: 'ai', action: 'proxy', target_node_id: '1', ipv6_mode: 'node', ipv6_node_id: '3'},
			{id: 'r_claude', enabled: true, preset: 'claude', action: 'proxy', target_node_id: '2', ipv6_mode: 'node', ipv6_node_id: '4'},
		],
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});

	const ov1 = mgr.getOverlaps();
	assert.equal(ov1.count, 1);
	assert.equal(ov1.predictionLimited, false);
	const pair1 = ov1.items[0];
	assert.equal(pair1.kind, 'potential_shadowing');
	assert.equal(pair1.domainOverlapCount, 44);
	assert.equal(pair1.laterDomainTotal, 44);
	assert.equal(pair1.domainRatioText, '44/44');
	assert.equal(pair1.fullDomainShadow, true);

	mgr.moveRuleBefore('r_claude', 'r_ai');
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_claude', 'r_ai']);
	assert.equal(mgr.getOverlaps().items[0].domainRatioText, '44/243');

	const ref = mgr.applyResourceRefresh({kind: 'shunt_assets', version: '4.0.2-refreshed', assetMaterials: mats});
	assert.equal(ref.orderPreserved, true);
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_claude', 'r_ai']);

	const tClaude4 = mgr.traceRoute({family: '4', domain: 'claude.ai', source4: TV_IP, mac: TV_MAC});
	const tClaude6 = mgr.traceRoute({family: '6', domain: 'claude.ai', source4: TV_IP, mac: TV_MAC});
	const tOpenAi4 = mgr.traceRoute({family: '4', domain: 'openai.com', source4: TV_IP, mac: TV_MAC});
	const tOpenAi6 = mgr.traceRoute({family: '6', domain: 'openai.com', source4: TV_IP, mac: TV_MAC});

	assert.deepEqual([tClaude4.data.ruleId, tClaude4.data.path[0], tClaude4.data.source], ['r_claude', 'N:2', 'explicit4']);
	assert.deepEqual([tClaude6.data.ruleId, tClaude6.data.path[0], tClaude6.data.source], ['r_claude', 'N:4', 'explicit6']);
	assert.deepEqual([tOpenAi4.data.ruleId, tOpenAi4.data.path[0], tOpenAi4.data.source], ['r_ai', 'N:1', 'explicit4']);
	assert.deepEqual([tOpenAi6.data.ruleId, tOpenAi6.data.path[0], tOpenAi6.data.source], ['r_ai', 'N:3', 'explicit6']);

	const built = mgr.buildRoutesSnapshot({view: 'draft'});
	const shRes4 = runRoutesShell('routes.compile', {v: 1, method: 'routes.compile', kind: 'request', data: built.compileData}, built.snapshot, {
		traceDevice: {family: '4', domain: 'claude.ai', source4: TV_IP, mac: TV_MAC},
	});
	if (shRes4) {
		assert.deepEqual(shRes4.compile, mgr.compileRoutes({view: 'draft'}).envelope);
		assert.deepEqual(shRes4.trace.data, tClaude4.data);
		const shRes6 = runRoutesShell('routes.compile', {v: 1, method: 'routes.compile', kind: 'request', data: built.compileData}, built.snapshot, {
			traceDevice: {family: '6', domain: 'claude.ai', source4: TV_IP, mac: TV_MAC},
		});
		assert.deepEqual(shRes6.trace.data, tClaude6.data);
	}
}

/* 7. Custom Preset Full Draft Lifecycle: multi-rule (2+ rules) rename-then-cancel preserving unrelated #rules AND real #82 Fss4Drafts! */
function testCustomPresetDraftLifecycleAndRealDrafts82Isolation() {
	const domParsed = SR.parseDomainRulesText([
		'# comment', 'openai.com', 'full:auth.openai.com', 'domain:claude.ai', 'keyword:anthropic',
		'DOMAIN-SUFFIX,chatgpt.com', 'DOMAIN,api.chatgpt.com', 'DOMAIN-KEYWORD,perplexity',
	].join('\n'));
	assert.equal(domParsed.valid, true);
	assert.deepEqual(domParsed.counts, {bare: 1, full: 2, domain: 2, keyword: 2, invalid: 0});
	assert.equal(SR.parseDomainRulesText('ok.com\nnot a domain\nregexp:.*').counts.invalid, 2);
	assert.deepEqual(SR.parseIpRulesText('1.2.3.0/24\nip-cidr:2001:db8::/32\n203.0.113.5').counts, {ipv4: 2, ipv6: 1, invalid: 0});
	assert.equal(SR.parseIpRulesText('geoip:cn\n999.1.1.1/33').invalidLines[0].reason, 'GEOIP_NOT_SUPPORTED');

	/* Real #82 Fss4Drafts session with an unrelated dns.plan draft! */
	const realDraft82 = Drafts.createDraftSession({
		savedKv: {ss_basic_dns_plan: '1'},
		loadedKv: {ss_basic_dns_plan: '1'},
		epoch: EPOCH,
	});
	realDraft82.setFieldDraft('ss_basic_dns_plan', '2');
	const dnsIntentsBefore = JSON.stringify(realDraft82.listDrafts());
	assert.equal(realDraft82.listDrafts().length, 1);

	const manifest = loadRealManifest();
	const mats = loadRealAssetMaterials(manifest, ['google-cn']);
	const nodes = [makeNode(1, 'N:1'), makeNode(2, 'N:2')];

	/* 2 rules referencing the SAME custom preset (multi-rule test)! */
	const mgr = SR.createShuntRulesManager({
		manifest,
		assetMaterials: mats,
		nodes,
		fallback: {binding: 'direct'},
		draftSession: realDraft82,
		customPresets: [{
			id: 'custom_work',
			label: '办公合集',
			description: '原始描述',
			policy: 'proxy',
			domains: 'corp.invalid\nfull:sso.corp.invalid\nkeyword:internal',
			ips: '203.0.113.0/28',
		}],
		rules: [
			{id: 'r_work_1', enabled: true, preset: 'custom_work', action: 'proxy', target_node_id: '1', remark: '办公合集'},
			{id: 'r_work_2', enabled: true, preset: 'custom_work', action: 'proxy', target_node_id: '2', remark: '办公合集'},
		],
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});

	/* Open custom preset editor, make an UNRELATED #rules edit (add google-cn), then rename & cancel custom preset:
	 * -> MUST restore custom_work original name & both rule remarks, keep unrelated r_gcn rule intact, AND keep real #82 DNS draft intact! */
	mgr.openCustomPresetEditor('custom_work');
	mgr.addRule({id: 'r_gcn_unrelated', preset: 'google-cn', action: 'direct'});
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_work_1', 'r_work_2', 'r_gcn_unrelated']);

	const renamed = mgr.saveCustomPresetDraft({name: '办公合集-改名'});
	assert.equal(renamed.ok, true);
	assert.equal(renamed.preservedId, 'custom_work');
	assert.deepEqual(renamed.referencingRuleIds, ['r_work_1', 'r_work_2']);
	assert.equal(mgr.getRules()[0].source, 'builtin', 'custom preset rule wire source stays "builtin"');
	assert.equal(mgr.getRules()[1].remark, '办公合集-改名');

	const cancelled = mgr.cancelCustomPresetEdit();
	assert.equal(cancelled.ok, true);
	assert.equal(cancelled.unrelatedDraftsIntact, true);
	assert.equal(mgr.getCustomPresets()[0].label, '办公合集');
	assert.deepEqual(mgr.getRules().slice(0, 2).map(r => [r.id, r.preset, r.remark]), [
		['r_work_1', 'custom_work', '办公合集'],
		['r_work_2', 'custom_work', '办公合集'],
	]);
	assert.deepEqual(mgr.getRuleOrderIds(), ['r_work_1', 'r_work_2', 'r_gcn_unrelated'], 'cancelCustomPresetEdit must NOT clobber unrelated #rules edits');
	assert.equal(JSON.stringify(realDraft82.listDrafts()), dnsIntentsBefore, 'real #82 Fss4Drafts DNS draft must remain intact');
	assert.equal(mgr.getStats().writes, 0);

	/* Delete custom preset: cancel, replace_ref (updating both rules cleanly to source='builtin'), then cascade_delete blocking last effective rule! */
	mgr.deleteRule('r_gcn_unrelated');
	const reqDel = mgr.requestDeleteCustomPreset('custom_work');
	assert.equal(reqDel.pendingDelete.referencingRules.length, 2);
	assert.equal(mgr.resolveDeleteCustomPreset('custom_work', {action: 'cancel'}).deleted, false);

	mgr.requestDeleteCustomPreset('custom_work');
	const delReplace = mgr.resolveDeleteCustomPreset('custom_work', {action: 'replace_ref', replacementPresetId: 'google-cn'});
	assert.equal(delReplace.ok, true);
	assert.deepEqual(delReplace.affectedRuleIds, ['r_work_1', 'r_work_2']);
	assert.equal(mgr.getRules()[0].preset, 'google-cn');
	assert.equal(mgr.getRules()[0].source, 'builtin');
	assert.equal(mgr.getRules()[0].presetKind, 'builtin');

	mgr.discardAllShuntDrafts();
	assert.equal(JSON.stringify(realDraft82.listDrafts()), dnsIntentsBefore);

	mgr.requestDeleteCustomPreset('custom_work');
	const delCascade = mgr.resolveDeleteCustomPreset('custom_work', {action: 'cascade_delete'});
	assert.equal(delCascade.ok, true);
	assert.deepEqual(delCascade.removedRuleIds, ['r_work_1', 'r_work_2']);
	assert.equal(delCascade.precheck.canApply, false);
	assert.equal(delCascade.precheck.keepOld, true);
	assert.equal(delCascade.precheck.repair, 'add_valid_or_change_default');
	assert.ok(delCascade.precheck.blockingIssues.some(i => i.code === 'EMPTY_DIRECT_FALLBACK'));
	assert.equal(mgr.getStats().writes, 0);
}

/* 8. Stage 0 Cases S108-09, 10, 11, 16, 17, 18, 19, 20 with real ss_fss4_routes.sh parity! */
function testStage0S108CasesAndShellParity() {
	const nodes = [1, 2, 4, 5].map(i => makeNode(i, 'N:' + i));
	const sysRef = {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'N:1', locator: 1, front: 'inherit', frontUid: null};

	const vectors = [['AB', 'override', 4], ['AB', 'fallback', 4], ['BA', 'override', 4], ['AB', 'override', 'reject']];
	const v4Out = [], v6Out = [], filterOut = [];
	for (const [order, pol, b6] of vectors) {
		const rulesBy = {
			A: {id: 'A', enabled: true, action: 'proxy', target_node_id: '1', ipv6_mode: 'inherit', domains: ['overlap.invalid']},
			B: {id: 'B', enabled: true, action: 'proxy', target_node_id: '2', ipv6_mode: b6 === 'reject' ? 'reject' : 'node', ipv6_node_id: b6 === 'reject' ? '' : String(b6), domains: ['overlap.invalid']},
		};
		const mgr = SR.createShuntRulesManager({
			snapshotId: 'OVL', nodes, systemRef: sysRef,
			rules: order.split('').map(c => rulesBy[c]),
			fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
			global6: {mode: 'node', targetUid: 'N:5', locator: 5, id: 'global'},
			policy6: pol, entry6: true,
			acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all'), aclRow(2, 'rest', PHONE_MAC, 'all')], mainMode: 7, dnsHijack: true},
			epoch: EPOCH,
		});
		const cChina = mgr.compileRoutes({resolver: 'china'});
		const cSmart = mgr.compileRoutes({resolver: 'smart'});
		assert.deepEqual(cChina.data.dns4, cSmart.data.dns4);
		assert.deepEqual(cChina.data.dns6, cSmart.data.dns6);
		const t4 = mgr.traceRoute({family: '4', domain: 'overlap.invalid', source4: TV_IP, mac: TV_MAC});
		const t6 = mgr.traceRoute({family: '6', domain: 'overlap.invalid', source4: TV_IP, mac: TV_MAC});
		v4Out.push(t4.data.action === 'reject' ? 'reject' : t4.detail.landingLocator);
		v6Out.push(t6.data.action === 'reject' ? 'reject' : t6.detail.landingLocator);
		filterOut.push(t6.data.dnsAAAA === 'filter');
		assert.equal(t6.data.dnsA, 'keep');

		if (order === 'AB' && pol === 'override' && b6 === 'reject') {
			const built = mgr.buildRoutesSnapshot({view: 'draft', resolver: 'china'});
			const sh = runRoutesShell('routes.compile', {v: 1, method: 'routes.compile', kind: 'request', data: built.compileData}, built.snapshot, {
				traceDevice: {family: '6', domain: 'overlap.invalid', source4: TV_IP, mac: TV_MAC},
			});
			if (sh) {
				assert.deepEqual(sh.compile, cChina.envelope);
				assert.deepEqual(sh.trace.data, t6.data);
			}
		}
	}
	assert.deepEqual(v4Out, [1, 1, 2, 1]);
	assert.deepEqual(v6Out, [4, 1, 4, 'reject']);
	assert.deepEqual(filterOut, [false, false, false, true]);

	/* S108-10 */
	const m10 = SR.createShuntRulesManager({
		snapshotId: 'S10', nodes, systemRef: sysRef,
		rules: [{id: 'ip6reject', enabled: true, action: 'proxy', target_node_id: '1', ipv6_mode: 'reject', ips: ['2001:db8::/64'], domains: []}],
		fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
		cacheAAAA: {'2001:db8::7': 'overlap.invalid'},
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7, dnsHijack: true},
		epoch: EPOCH,
	});
	assert.deepEqual(m10.compileRoutes().data.dns6, []);
	const t10 = m10.traceRoute({family: '6', domain: null, address: '2001:db8::7', source4: TV_IP, mac: TV_MAC});
	assert.equal(t10.data.action, 'reject');
	assert.deepEqual([t10.data.dnsA, t10.data.dnsAAAA], ['not_applicable', 'not_applicable']);
	assert.equal(t10.detail.domainInferred, false);

	/* S108-11 */
	for (const act4 of ['direct', 'reject']) {
		const m11 = SR.createShuntRulesManager({
			snapshotId: 'S11', nodes, systemRef: sysRef,
			rules: [
				{id: 'A', enabled: true, action: act4, ipv6_mode: 'inherit', domains: ['overlap.invalid']},
				{id: 'B', enabled: true, action: 'proxy', target_node_id: '2', ipv6_mode: 'node', ipv6_node_id: '4', domains: ['overlap.invalid']},
			],
			fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
			global6: {mode: 'node', targetUid: 'N:5', locator: 5, id: 'global'},
			policy6: 'override',
			acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7, dnsHijack: true},
			epoch: EPOCH,
		});
		const t11 = m11.traceRoute({family: '6', domain: 'overlap.invalid', source4: TV_IP, mac: TV_MAC});
		assert.equal(t11.data.action, act4);
		assert.equal(t11.data.ruleId, 'A');
		assert.equal(t11.detail.usedGlobal, false);
	}

	/* S108-16 */
	const s16Cases = [
		[[aclRow(1, 'other', '02:00:00:00:00:99', 'all'), aclRow(2, 'tv', TV_MAC, 'all')], {family: '4', domain: 'video.invalid', source4: TV_IP, mac: TV_MAC}, 'next_acl'],
		[[aclRow(1, 'tv', TV_MAC, '22')], {family: '4', port: 443, domain: 'video.invalid', source4: TV_IP, mac: TV_MAC}, 'not_entered'],
		[[aclRow(1, 'tv', TV_MAC, 'all')], {family: '4', domain: 'unmatched.invalid', source4: TV_IP, mac: TV_MAC}, 'fallback'],
		[[aclRow(1, 'router', '', 'all', {match: 'ip', ip: TV_IP, mac: null})], {entry: 'router', family: '4', domain: 'unmatched.invalid', source4: TV_IP, mac: TV_MAC}, 'ext_policy'],
	];
	for (const [rows, dev, expected] of s16Cases) {
		const m16 = SR.createShuntRulesManager({
			snapshotId: 'S16', nodes, systemRef: sysRef,
			rules: [{id: 'video', enabled: true, action: 'proxy', target_node_id: '1', domains: ['video.invalid']}],
			fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
			acl: {rows, mainMode: 7, dnsHijack: true},
			epoch: EPOCH,
		});
		assert.equal(R.traceResultLabel(m16.traceRoute(dev).data), expected);
	}

	/* S108-17 & S108-18 + shell parity */
	const manyNodes = Array.from({length: 12}, (_, i) => makeNode(i + 1, 'U:' + (i + 1)));
	const sysMany = {owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'U:1', locator: 1, front: 'inherit', frontUid: null};
	const m17s = SR.createShuntRulesManager({
		snapshotId: 'S17', nodes: manyNodes, systemRef: sysMany,
		rules: Array.from({length: 17}, (_, i) => ({id: 'r' + i, enabled: i < 16, action: 'proxy', target_node_id: '1', domains: ['x' + i + '.invalid']})),
		fallback: {binding: 'direct'}, acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7}, epoch: EPOCH,
	});
	const b17 = m17s.buildRoutesSnapshot({view: 'draft'});
	const sh17 = runRoutesShell('routes.compile', {v: 1, method: 'routes.compile', kind: 'request', data: b17.compileData}, b17.snapshot);
	if (sh17) {
		assert.deepEqual(sh17.compile, m17s.compileRoutes().envelope);
		assert.equal(sh17.compile.data.tableId, null);
		assert.equal(sh17.compile.data.storedRows, 17);
	}

	const m18s = SR.createShuntRulesManager({
		snapshotId: 'S18', nodes: manyNodes, systemRef: sysMany, entry6: false,
		rules: Array.from({length: 9}, (_, i) => ({id: 't' + i, enabled: true, action: 'proxy', target_node_id: '1', ipv6_mode: 'node', ipv6_node_id: String(i + 1), domains: ['t' + i + '.invalid']})),
		fallback: {binding: 'direct'}, acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7}, epoch: EPOCH,
	});
	const b18 = m18s.buildRoutesSnapshot({view: 'draft'});
	const sh18 = runRoutesShell('routes.compile', {v: 1, method: 'routes.compile', kind: 'request', data: b18.compileData}, b18.snapshot);
	if (sh18) {
		assert.deepEqual(sh18.compile, m18s.compileRoutes().envelope);
		assert.equal(sh18.compile.data.tableId, null);
		assert.equal(sh18.compile.data.configuredTargets, 9);
	}

	/* S108-19 + shell parity */
	const s19Variants = [
		{name: 'all_disabled', rules: [{id: 'r1', enabled: false, action: 'proxy', target_node_id: '1', domains: ['a.invalid']}], customPresets: []},
		{name: 'no_rules', rules: [], customPresets: []},
		{name: 'empty_custom_preset', rules: [{id: 'r1', enabled: true, preset: 'cp_empty', action: 'proxy', target_node_id: '1'}], customPresets: [{id: 'cp_empty', label: 'Empty', policy: 'proxy', domain_b64: '', ip_b64: ''}]},
		{name: 'dangling_target', rules: [{id: 'r1', enabled: true, action: 'proxy', target_node_id: '999', domains: ['a.invalid']}], customPresets: []},
	];
	for (const v of s19Variants) {
		const m19 = SR.createShuntRulesManager({
			snapshotId: 'S19', nodes, systemRef: sysRef, rules: v.rules, customPresets: v.customPresets,
			fallback: {binding: 'direct'}, acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7}, epoch: EPOCH,
		});
		const pre = m19.precheck();
		assert.equal(pre.canApply, false, v.name);
		assert.equal(pre.repair, 'add_valid_or_change_default');
		assert.ok(pre.blockingIssues.some(i => i.code === 'EMPTY_DIRECT_FALLBACK'));
		const b19 = m19.buildRoutesSnapshot({view: 'draft'});
		const sh19 = runRoutesShell('routes.compile', {v: 1, method: 'routes.compile', kind: 'request', data: b19.compileData}, b19.snapshot);
		if (sh19) assert.deepEqual(sh19.compile, m19.compileRoutes().envelope);
	}

	/* S108-20 */
	const m20 = SR.createShuntRulesManager({
		snapshotId: 'S20', nodes, systemRef: sysRef,
		rules: [
			{id: 'A', enabled: true, action: 'proxy', target_node_id: '1', domains: ['a.invalid']},
			{id: 'B', enabled: true, action: 'proxy', target_node_id: '2', domains: ['b.invalid']},
		],
		fallback: {binding: 'fixed', locator: 1, targetUid: 'N:1'},
		acl: {rows: [aclRow(1, 'tv', TV_MAC, 'all')], mainMode: 7}, epoch: EPOCH,
	});
	const c20a = m20.compileRoutes({resolver: 'china'}).data;
	const c20s = m20.compileRoutes({resolver: 'smart'}).data;
	assert.deepEqual(c20a.order4, c20s.order4);
	assert.deepEqual(c20a.dns4, c20s.dns4);
	assert.deepEqual(c20a.acl4, c20s.acl4);
	assert.notEqual(c20a.tableId, m20.compileRoutes({epochOverride: {resourceDigest: 'rules2'}}).data.tableId);
	m20.reorderRules(['B', 'A']);
	const c20r = m20.compileRoutes({resolver: 'china'}).data;
	assert.notEqual(c20a.tableId, c20r.tableId);
	assert.deepEqual(c20r.order4.slice(0, 2), ['B', 'A']);
}

testStaticEs5AndCleanVm();
testWireContractSecretsIdentityAndNoNodes0Fallback();
testUnifiedAppendOrderingAndIdentity();
testCapacityAndQuotas();
testAll40BuiltInPresetsAssetAccountingAndRepair();
testRealAiClaudeOverlapBrowserFallbackAndRefresh();
testCustomPresetDraftLifecycleAndRealDrafts82Isolation();
testStage0S108CasesAndShellParity();
for (const value of ['', '0', '1']) {
	const mgr = SR.createShuntRulesManager({mode:'7', kv:{ss_basic_shunt_hot_reload:value}});
	const view = mgr.getViewModel('rules');
	assert.match(view.applyNotice, /草稿/);
	assert.match(view.applyNotice, value === '1' ? /按条件热重载/ : /需完整重启/);
	assert.equal(view.writes, 0);
}

// #310 PR4 · rule source view & same-generation hit observation.
{
	const manifest = loadRealManifest();
	const byId = {};
	for (const p of manifest) byId[p.id] = p;
	const cp = SR.serializeCustomPreset({id:'custom_tv', label:'电视', description:'自定义电视域名', domains:'domain:example.org\nkeyword:tvbrand\nfull:full.example.org', ips:'192.0.2.0/24'});
	const norm = SR.normalizeBuiltInManifest(manifest, {}, {bundled:true});
	const genFn = fs.readFileSync(path.join(ROOT, 'scripts/update_geodata_assets.sh'), 'utf8')
		.match(/preset_examples\(\) \(\n[\s\S]*?\n\)\n/);
	assert.ok(genFn, 'preset_examples function present in generator script');
	for (const p of manifest) {
		const res = spawnSync('sh', ['-c', genFn[0] + '\nSITE_DIR="$1"\npreset_examples "$2" "$3"', '_',
			path.join(RULES_NG2_ROOT, 'site'), p.id, JSON.stringify(p.site_assets || [])],
			{env: Object.assign({}, process.env, {PATH: (process.env.PATH || '') + ':' + (process.env.HOME || '') + '/fss4tools'})});
		assert.equal(res.status, 0, 'preset_examples shell status for ' + p.id + ': ' + String(res.stderr));
		assert.deepEqual(JSON.parse(res.stdout.toString()), Array.from(p.examples), 'generator/file examples match for ' + p.id);
	}
	const netRule = SR.normalizeRule({id:'net', preset:'netflix', target_node_id:'2'}, 1);
	const netView = SR.ruleSourceView(netRule, {manifestById: norm.byId, customById:{}, rules:[netRule]});
	assert.equal(netView.kind, 'builtin');
	assert.equal(netView.label, byId.netflix.label);
	assert.equal(netView.description, byId.netflix.description);
	assert.equal(netView.domainCount, byId.netflix.site_count);
	assert.equal(netView.ipCount, byId.netflix.ip_count);
	assert.ok(netView.examples.length > 0 && netView.examples.length <= 3);
	assert.match(netView.referenceSource, /内置/);
	assert.equal(netView.referenceCount, 1);
	for (const p of manifest) {
		assert.ok(Array.isArray(p.examples) && p.examples.length >= 1 && p.examples.length <= 3, p.id);
		assert.deepEqual(Array.from(norm.byId[p.id].examples), Array.from(p.examples), p.id);
		const text = (p.site_assets || []).map(a => {
			const f = path.join(RULES_NG2_ROOT, 'site', a + '.txt');
			return fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '';
		}).join('\n');
		for (const ex of p.examples) {
			assert.ok(ex.indexOf('.') > 0 && ex.indexOf(' ') === -1, ex);
			assert.ok(text.split('\n').some(line => line === 'domain:' + ex || line === 'full:' + ex), p.id + ' example must come from content: ' + ex);
		}
	}
	const customView = SR.ruleSourceView({id:'tv', preset:'custom_tv'}, {manifestById: norm.byId, customById:{custom_tv: SR.normalizeCustomPreset(cp)}});
	assert.equal(customView.kind, 'custom_preset');
	assert.equal(customView.domainCount, 3);
	assert.equal(customView.ipCount, 1);
	assert.deepEqual(customView.examples, ['example.org', 'full.example.org']);
	assert.ok(customView.referenceSource.indexOf('定制') >= 0 && customView.description === '自定义电视域名');
	const ipOnly = SR.ruleSourceView({id:'ip', preset:'custom_ip'}, {manifestById: norm.byId, customById:{custom_ip: SR.normalizeCustomPreset({id:'custom_ip', label:'纯IP', ips:'192.0.2.0/24'})}});
	assert.deepEqual(ipOnly.examples, []);
	assert.equal(ipOnly.ipCount, 1);
	const inlineView = SR.ruleSourceView({id:'in', preset:'', custom_b64: SR.base64EncodeUtf8('full:login.example.net\nkeyword:secretword')}, {});
	assert.ok(inlineView.examples.indexOf('login.example.net') >= 0);
	assert.ok(inlineView.examples.every(d => d.indexOf('secretword') < 0));
	const missing = SR.ruleSourceView({id:'x', preset:'missing_one'}, {manifestById: norm.byId});
	assert.equal(missing.domainCount, null);

	const nowMs = 1700000000000, nowSec = nowMs / 1000;
	const epoch = {loadedRevision:12, runEpoch:3, bootId:'b1', wanEpoch:4};
	let h = SR.ruleHitStatus(null, {capable:false, epoch, now:nowMs});
	assert.equal(h.state, 'unobserved'); assert.doesNotMatch(h.text, /0\s*次/);
	h = SR.ruleHitStatus(null, {capable:true, epoch, now:nowMs});
	assert.equal(h.state, 'unobserved'); assert.doesNotMatch(h.text, /0\s*次/);
	const rec = {ruleId:'net', count:7, sampledAt:nowSec - 2, lastHitAt:nowSec - 5, epoch, writes:0};
	h = SR.ruleHitStatus(rec, {ruleId:'net', capable:true, epoch, now:nowMs, maxAgeMs:60000});
	assert.equal(h.state, 'observed'); assert.equal(h.count, 7); assert.equal(h.lastHitAt, (nowSec-5)*1000);
	h = SR.ruleHitStatus(Object.assign({}, rec, {count:0}), {ruleId:'net', capable:true, epoch, now:nowMs, maxAgeMs:60000});
	assert.equal(h.state, 'observed'); assert.equal(h.count, 0);
	h = SR.ruleHitStatus(Object.assign({}, rec, {sampledAt:nowSec - 90}), {ruleId:'net', capable:true, epoch, now:nowMs, maxAgeMs:60000});
	assert.equal(h.state, 'expired'); assert.equal(h.count, null); assert.doesNotMatch(h.text, /0\s*次/);
	// loadedRevision alone is never sufficient; all four generation fields must exist and match.
	for (const missingKey of ['bootId', 'runEpoch', 'wanEpoch', 'loadedRevision']) {
		const ctxMiss = Object.assign({}, epoch); delete ctxMiss[missingKey];
		const recMissEpoch = Object.assign({}, epoch); delete recMissEpoch[missingKey];
		for (const [rEpoch, cEpoch] of [[epoch, ctxMiss], [recMissEpoch, epoch]]) {
			const hh = SR.ruleHitStatus(Object.assign({}, rec, {epoch:rEpoch}), {ruleId:'net', capable:true, epoch:cEpoch, now:nowMs, maxAgeMs:60000});
			assert.equal(hh.state, 'unobserved', 'missing epoch field ' + missingKey);
			assert.equal(hh.count, null); assert.doesNotMatch(hh.text, /0\s*次|7\s*次/);
		}
	}
	// Loaded revision only (the old bug) must never validate a record.
	h = SR.ruleHitStatus({...rec, epoch:{loadedRevision:12}}, {ruleId:'net', capable:true, epoch:{loadedRevision:12}, now:nowMs, maxAgeMs:60000});
	assert.equal(h.state, 'unobserved'); assert.equal(h.count, null);
	// Cross-restart bootId, wan/run epoch drift, writes!=0 and throwing getters all fail closed to 未观测.
	for (const delta of [{bootId:'b2'}, {wanEpoch:99}, {runEpoch:99}, {loadedRevision:13}]) {
		h = SR.ruleHitStatus(rec, {ruleId:'net', capable:true, epoch:Object.assign({}, epoch, delta), now:nowMs, maxAgeMs:60000});
		assert.equal(h.state, 'unobserved'); assert.equal(h.count, null); assert.doesNotMatch(h.text, /0\s*次|7\s*次/);
	}
	h = SR.ruleHitStatus(Object.assign({}, rec, {writes:1}), {ruleId:'net', capable:true, epoch, now:nowMs, maxAgeMs:60000});
	assert.equal(h.state, 'unobserved'); assert.equal(h.count, null);
	const throwingRec = Object.assign({}, rec);
	Object.defineProperty(throwingRec, 'count', {get() { throw new Error('corrupt record'); }});
	h = SR.ruleHitStatus(throwingRec, {ruleId:'net', capable:true, epoch, now:nowMs, maxAgeMs:60000});
	assert.equal(h.state, 'unobserved'); assert.equal(h.count, null);

	// Representative-domain read-only material pack only exposes proven examples.
	const pack = SR.exampleAssetMaterials(manifest);
	assert.ok(Object.keys(pack.materials.siteAssets).length > 0);
	assert.ok(pack.domainMap['netflix.com'] === true);
	assert.ok(!('unproven-example-domain.invalid' in pack.domainMap));
	const noExPack = SR.exampleAssetMaterials(manifest.map(p => ({id:p.id, site_assets:p.site_assets})));
	assert.deepEqual(Object.keys(noExPack.materials.siteAssets), []);
	assert.deepEqual(Object.keys(noExPack.domainMap), []);
}

console.log('tests/fss4_shunt_rules.js: all checks passed');
if (require.main === module) {
	for (const suite of ['fss4_unified_route', 'fss4_family_routes']) {
		require('node:child_process').execFileSync(process.execPath,[require.resolve('./'+suite)],{stdio:'inherit'});
	}
}

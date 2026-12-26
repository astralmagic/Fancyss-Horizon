#!/usr/bin/env node
/* Unit + real ss_fss4_health.sh (health.evaluate) parity tests for Issue #97 (fancyss/res/fss4-latency.js).
 * Covers:
 * - Strict ES5 static syntax check, zero HTML injection, zero legacy write entry points
 * - Fail-closed verifyRunnerOwnership (omitted/{}/partial proof, proof.canceled, untrusted source without fromBackupFile)
 * - Real Schema 2 Base64 JSON decoding, _identity & _dialer_proxy_identity resolution, sentinel handling, multi-protocol validation
 * - 7-dimension sample key & strict isolation, real-clock isoFromMs, manual vs scheduled TTL + cron-disable fallback
 * - Distinct no_timestamp / clock_skew / expired / 0 ms / runner_unavailable states
 * - Real Fss4Drafts session invariance + service-start spy (zero tautologies)
 * - Real fancyss/scripts/ss_fss4_health.sh (health.evaluate & fss4_health_pure) parity in default / BusyBox / applets modes
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const LATENCY_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-latency.js');
const HEALTH_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-health.js');
const DRAFTS_JS = path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js');
const HEALTH_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_health.sh');

/* Fail immediately if production latency module ever touches legacy write/service entry points. */
let legacyEntryCallCount = 0;
function makeLegacyTripwire(name) {
	return () => { legacyEntryCallCount++; throw new Error('legacy ' + name + ' invoked'); };
}
const LEGACY_TRIPWIRE_NAMES = [
	'push_data', 'push_data_ws', 'dummy_script', 'save_latency_sett',
	'test_latency_now', 'test_latency_single', 'save_ss_node', 'submit_data', 'update_ss'
];
for (const fnName of LEGACY_TRIPWIRE_NAMES) global[fnName] = makeLegacyTripwire(fnName);
const L = require(LATENCY_JS);
const H = require(HEALTH_JS);
const D = require(DRAFTS_JS);

const JQ = process.env.FSS4_TEST_JQ || ((spawnSync('sh', ['-c', 'command -v jq'], {encoding: 'utf8'}).stdout || '').trim()) || 'jq';
const BB = process.env.FSS_TEST_BUSYBOX || '';
const USE_BB_BRIDGE = Boolean(BB && process.env.FSS4_LATENCY_JS_BUSYBOX === '1');
const USE_APPLETS = process.env.FSS4_BUSYBOX_APPLETS === '1';

const EPOCH = {
	bootId: 'B1',
	wanEpoch: 4,
	runEpoch: 7,
	savedRevision: 12,
	loadedRevision: 12,
	resourceDigest: 'rules1',
	capabilityDigest: 'cap1'
};

/* Explicit verified runner startup ownership proof required by fail-closed verifyRunnerOwnership. */
const VALID_OWNERSHIP = {
	runnerPid: 4242,
	generation: 'gen-1',
	listenPort: 10801,
	portVerified: true
};

function b64Json(obj) {
	return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

function makeFakeScheduler() {
	let nextId = 1;
	const timers = new Map();
	return {
		timers,
		setTimeout(fn, ms) {
			const id = nextId++;
			timers.set(id, {kind: 'timeout', fn, ms});
			return id;
		},
		clearTimeout(id) { timers.delete(id); },
		setInterval(fn, ms) {
			const id = nextId++;
			timers.set(id, {kind: 'interval', fn, ms});
			return id;
		},
		clearInterval(id) { timers.delete(id); },
		tickAll() {
			for (const entry of Array.from(timers.values())) entry.fn();
		}
	};
}

function makeFiveProtocolNodes() {
	return [
		{nodeUid: 'A:ss1', locator: '1', name: 'SS-01', type: '0', server: 'ss1.example.invalid', port: '443', connectionDigest: 'c_ss1', savedRevision: 12},
		{nodeUid: 'A:vm3', locator: '2', name: 'VMess-02', type: '3', server: 'vm3.example.invalid', port: '443', connectionDigest: 'c_vm3', savedRevision: 12},
		{nodeUid: 'A:vl4', locator: '3', name: 'VLESS-03', type: '4', server: 'vl4.example.invalid', port: '443', connectionDigest: 'c_vl4', savedRevision: 12},
		{nodeUid: 'A:tr5', locator: '4', name: 'Trojan-04', type: '5', server: 'tr5.example.invalid', port: '443', connectionDigest: 'c_tr5', savedRevision: 12},
		{nodeUid: 'A:hy8', locator: '5', name: 'HY2-05', type: '8', hy2_server: 'hy8.example.invalid', hy2_port: '20000-50000', connectionDigest: 'c_hy8', savedRevision: 12}
	];
}

function stripJsCommentsAndStrings(code) {
	let out = '';
	let i = 0;
	const n = code.length;
	while (i < n) {
		const ch = code[i];
		const nx = code[i + 1];
		if (ch === '/' && nx === '*') {
			i += 2;
			while (i < n && !(code[i] === '*' && code[i + 1] === '/')) i++;
			i += 2;
			out += ' ';
		} else if (ch === '/' && nx === '/') {
			i += 2;
			while (i < n && code[i] !== '\n') i++;
			out += '\n';
		} else if (ch === '"' || ch === "'") {
			const q = ch;
			i++;
			while (i < n) {
				if (code[i] === '\\') { i += 2; continue; }
				if (code[i] === q) { i++; break; }
				i++;
			}
			out += '""';
		} else {
			out += ch;
			i++;
		}
	}
	return out;
}

function makeRealDraftSession(extraKv) {
	const baseKv = Object.assign({ss_basic_enable: '0', ss_basic_dns_plan: '1', ss_basic_mode: '7'}, extraKv || {});
	const sess = D.createDraftSession({
		kv: baseKv,
		savedKv: baseKv,
		loadedKv: baseKv,
		savedRevision: 12,
		loadedRevision: 12,
		epoch: EPOCH
	});
	sess.setFieldDraft('ss_basic_dns_plan', '2');
	return sess;
}

function snapshotDraftSession(sess) {
	return JSON.stringify({
		hasUnsaved: sess.hasUnsaved(),
		versions: sess.getVersions(),
		stats: sess.getStats(),
		writeSet: sess.buildWriteSet()
	});
}

function testStaticHygieneAndStrictEs5() {
	const src = fs.readFileSync(LATENCY_JS, 'utf8');
	assert.ok(!src.includes('\r\n'), 'fss4-latency.js must use LF line endings');
	assert.ok(!src.includes('.innerHTML'), 'fss4-latency.js must never use .innerHTML');
	assert.ok(!/\bonclick\s*=/.test(src), 'fss4-latency.js must never embed inline onclick');
	assert.ok(!/\blocalStorage\b/.test(src), 'fss4-latency.js must never touch localStorage');
	assert.ok(!/\bsessionStorage\b/.test(src), 'fss4-latency.js must never touch sessionStorage');
	assert.ok(!/\b(update_ss|updatelist|push_data|push_data_ws|dummy_script|save_latency_sett|test_latency_now|test_latency_single)\s*\(/.test(src),
		'fss4-latency.js must never invoke legacy write/test entry points');
	new vm.Script(src, {filename: 'fss4-latency.js'});

	/* Explicit ES5 syntax check: forbid const, let, arrow functions, template literals, and ES6 class. */
	const stripped = stripJsCommentsAndStrings(src);
	assert.ok(!/\bconst\b/.test(stripped), 'ES5 violation: const found in fss4-latency.js');
	assert.ok(!/\blet\b/.test(stripped), 'ES5 violation: let found in fss4-latency.js');
	assert.ok(!/=>/.test(stripped), 'ES5 violation: arrow function => found in fss4-latency.js');
	assert.ok(!/`/.test(stripped), 'ES5 violation: template literal backtick found in fss4-latency.js');
	assert.ok(!/\bclass\s+[A-Za-z_$]/.test(stripped), 'ES5 violation: class declaration found in fss4-latency.js');
}

function testFailClosedOwnershipAndUntrustedSources() {
	/* 1. Omitted, null, {}, and partial ownership proofs MUST fail closed (never record node connectivity failure or ok!). */
	const missingProofs = [
		undefined,
		null,
		{},
		{processReady: true},
		{runnerPid: 1001},
		{runnerPid: 1001, generation: 'g1'},
		{runnerPid: 1001, listenPort: 10801},
		{generation: 'g1', portVerified: true},
		{runnerPid: 0, generation: 'g1', portVerified: true}
	];
	for (const proof of missingProofs) {
		const chk = L.verifyRunnerOwnership(proof);
		assert.equal(chk.ok, false, 'proof must fail closed: ' + JSON.stringify(proof));
		assert.equal(chk.code, 'RUNNER_OWNERSHIP_UNVERIFIED');
		for (const raw of [{state: 'ok', latencyMs: 12}, {state: 'timeout'}, {state: 'failed'}]) {
			const cls = L.classifyOutcome(raw, proof);
			assert.equal(cls.runnerVerified, false);
			assert.equal(cls.isNodeConnectivityFailure, false, 'unverified proof must NEVER mark node connectivity failure');
			assert.equal(cls.state, 'process_not_ready');
			assert.equal(cls.code, 'RUNNER_OWNERSHIP_UNVERIFIED');
		}
	}

	/* 2. proof.canceled === true returns cancelled (NOT node failure, NOT ok). */
	const canceledCls = L.classifyOutcome({state: 'timeout'}, Object.assign({}, VALID_OWNERSHIP, {canceled: true}));
	assert.equal(canceledCls.state, 'cancelled');
	assert.equal(canceledCls.runnerVerified, false);
	assert.equal(canceledCls.isNodeConnectivityFailure, false);

	/* 3. Untrusted source names (e.g. webtest_bakcup.txt) fail closed EVEN WITHOUT fromBackupFile: true! */
	for (const badSrc of ['webtest_bakcup.txt', 'webtest_backup', 'log', 'http_log', 'history_log']) {
		const cls = L.classifyOutcome({source: badSrc, state: 'ok', latencyMs: 5}, VALID_OWNERSHIP);
		assert.equal(cls.state, 'process_not_ready', badSrc + ' must fail closed');
		assert.equal(cls.code, 'UNTRUSTED_LOG_SOURCE');
		assert.equal(cls.runnerVerified, false);
		assert.equal(cls.isNodeConnectivityFailure, false);
	}

	/* 4. Valid explicit ownership proof passes for ok (including 0 ms), timeout, and connect_failed. */
	assert.equal(L.verifyRunnerOwnership(VALID_OWNERSHIP).ok, true);
	const ok0 = L.classifyOutcome({state: 'ok', latencyMs: 0}, VALID_OWNERSHIP);
	assert.equal(ok0.state, 'ok');
	assert.equal(ok0.latencyMs, 0);
	assert.equal(ok0.runnerVerified, true);
	assert.equal(L.classifyOutcome('0', VALID_OWNERSHIP).latencyMs, 0);
	assert.equal(L.formatOutcomeLabel('ok', 0), '0 ms');

	const to = L.classifyOutcome({state: 'timeout'}, VALID_OWNERSHIP);
	assert.equal(to.state, 'timeout');
	assert.equal(to.runnerVerified, true);
	assert.equal(to.isNodeConnectivityFailure, true);

	/* 5. Startup ownership faults (parentExited / stalePortHolder / ownerMismatch / listenerReady:false / runtimeConfigOk:false). */
	const faultCases = [
		[{state: 'timeout'}, Object.assign({}, VALID_OWNERSHIP, {parentExited: true}), 'process_not_ready', 'PARENT_SHELL_EXITED'],
		[{state: 'failed'}, Object.assign({}, VALID_OWNERSHIP, {stalePortHolder: true}), 'process_not_ready', 'STALE_PORT_OWNER'],
		[{state: 'ok', latencyMs: 5}, Object.assign({}, VALID_OWNERSHIP, {ownerMismatch: true}), 'process_not_ready', 'PID_OWNER_MISMATCH'],
		[{state: 'ok', latencyMs: 5}, Object.assign({}, VALID_OWNERSHIP, {pidGenerationVerified: false}), 'process_not_ready', 'PID_OWNER_MISMATCH'],
		[{state: 'timeout'}, Object.assign({}, VALID_OWNERSHIP, {portVerified: false}), 'process_not_ready', 'LISTENER_NOT_READY'],
		[{state: 'failed'}, Object.assign({}, VALID_OWNERSHIP, {runtimeConfigOk: false}), 'runtime_config_failed', 'RUNTIME_CONFIG_FAILED'],
		[{state: 'failed'}, Object.assign({}, VALID_OWNERSHIP, {configValid: false}), 'config_invalid', 'CONFIG_INVALID']
	];
	for (const [raw, proof, expState, expCode] of faultCases) {
		const cls = L.classifyOutcome(raw, proof);
		assert.equal(cls.state, expState, JSON.stringify({raw, proof, cls}));
		assert.equal(cls.code, expCode);
		assert.equal(cls.runnerVerified, false);
		assert.equal(cls.isRunnerFault, true);
		assert.equal(cls.isNodeConnectivityFailure, false);
	}
}

function testSchema2Base64MultiProtocolAndRealClock() {
	/* 1. Real-clock isoFromMs MUST format real Unix ms (year 2026, NEVER 2083!), while small synthetic clocks offset cleanly. */
	const realMs = Date.parse('2026-12-26T01:23:45Z');
	assert.equal(L.isoFromMs(realMs), '2026-12-26T01:23:45Z', 'real epoch ms must not be shifted to 2083');
	assert.equal(L.isoFromMs(1000), '2026-12-22T07:00:01Z', 'small synthetic test clock offsets cleanly');

	/* 2. Real Schema 2 Base64 JSON decoding + _identity / _dialer_proxy_identity / sentinel front handling + multi-protocol validation! */
	const secretOnlyInB64 = 'OnlyInsideBase64NodePass!88';
	const nestedTuicPass = 'NestedTuicRelayPass!66';
	const schema1JsonSecret = 'Schema1TuicSecret!55';
	const subProfileUrl = 'https://sub.example.com/secret-token-xyz';
	const dbFss = {
		fss_data_schema: '2',
		fss_node_order: '1,2,3,4,5,6',
		fss_node_1: b64Json({_id: '1', _identity: 'A:hy2_1', type: '8', name: 'HY2-PortHop', hy2_server: 'hy2.example.invalid', hy2_port: '443,20000-50000', hy2_pass: secretOnlyInB64, _dialer_proxy: '0'}),
		fss_node_2: b64Json({_id: '2', _identity: 'A:naive_2', type: '6', name: 'Naive-Full', naive_server: 'naive.example.invalid', naive_port: '443', naive_pass: 'NaivePass!22', _dialer_proxy: 'none'}),
		fss_node_3: b64Json({_id: '3', _identity: 'A:anytls_3', type: '9', name: 'AnyTLS-Full', anytls_server: 'anytls.example.invalid', anytls_port: '8443', anytls_pass: 'AnyTlsPass!33', _dialer_proxy: ''}),
		fss_node_4: b64Json({_id: '4', _identity: 'A:tuic_4', type: '7', name: 'TUIC-Json', tuic_json: JSON.stringify({relay: {server: 'tuic.example.invalid:443', password: nestedTuicPass}})}),
		fss_node_5: b64Json({_id: '5', _identity: 'A:vless_json_5', type: '4', name: 'VLESS-Json', xray_use_json: '1', xray_json: JSON.stringify({outbounds: [{protocol: 'vless'}]}), _dialer_proxy: '1'}),
		fss_node_6: b64Json({_id: '6', _identity: 'A:vmess_chain_6', type: '3', name: 'VMess-DialerId', v2ray_use_json: '1', v2ray_json: JSON.stringify({outbounds: [{protocol: 'vmess'}]}), _dialer_proxy: '1', _dialer_proxy_identity: 'A:explicit_front_id'})
	};
	const dbSs = {
		ss_online_links: 'https://user:pass@sub.example.invalid/feed?token=InlineSubTok99',
		ss_subprof_1: b64Json({name: 'Prof1', url: subProfileUrl}),
		ssconf_basic_tuic_json_1: JSON.stringify({relay: {server: 's1.example.invalid:443', password: schema1JsonSecret}})
	};

	const extracted = L.extractNodesFromLegacyDbus(dbSs, dbFss, {}, ['1', '2', '3', '4', '5', '6'], 'full', 12);
	assert.equal(extracted.length, 6);
	assert.equal(extracted[0].nodeUid, 'A:hy2_1', 'Schema 2 Base64 _identity must decode to nodeUid');
	assert.equal(extracted[0].frontUid, 'none', 'sentinel _dialer_proxy="0" must normalize to "none", NEVER "loc:0"');
	assert.equal(extracted[1].frontUid, 'none', 'sentinel _dialer_proxy="none" must normalize to "none"');
	assert.equal(extracted[2].frontUid, 'none', 'empty _dialer_proxy must normalize to "none"');
	assert.equal(extracted[4].frontUid, 'A:hy2_1', '_dialer_proxy="1" resolves to locator 1 decoded _identity');
	assert.equal(extracted[5].frontUid, 'A:explicit_front_id', '_dialer_proxy_identity takes precedence');
	for (const node of extracted) {
		assert.equal(node.configCheck.valid, true, 'valid protocol node must NOT be flagged config_invalid: ' + node.nodeUid + ' ' + JSON.stringify(node.configCheck));
	}

	/* 2b. Canonical Schema 1 double-underscore keys (ssconf_basic__identity_N, ssconf_basic__dialer_proxy_N, ssconf_basic__dialer_proxy_identity_N)! */
	const schema1Db = {
		ssconf_basic_name_1: 'S1-Front',
		ssconf_basic_type_1: '4',
		ssconf_basic_server_1: 's1front.example.invalid',
		ssconf_basic_port_1: '443',
		ssconf_basic__identity_1: 'S1:front_uid_1',
		ssconf_basic_name_2: 'S1-Chained-By-Ident',
		ssconf_basic_type_2: '3',
		ssconf_basic_server_2: 's1land.example.invalid',
		ssconf_basic_port_2: '443',
		ssconf_basic__identity_2: 'S1:land_uid_2',
		ssconf_basic__dialer_proxy_2: '1',
		ssconf_basic__dialer_proxy_identity_2: 'S1:front_uid_1',
		ssconf_basic_name_3: 'S1-Chained-By-Loc',
		ssconf_basic_type_3: '5',
		ssconf_basic_server_3: 's1land3.example.invalid',
		ssconf_basic_port_3: '443',
		ssconf_basic__identity_3: 'S1:land_uid_3',
		ssconf_basic__dialer_proxy_3: '1'
	};
	const s1Nodes = L.extractNodesFromLegacyDbus(schema1Db, {}, {}, ['1', '2', '3'], 'full', 12);
	assert.equal(s1Nodes[0].nodeUid, 'S1:front_uid_1', 'Schema 1 canonical ssconf_basic__identity_1 must resolve');
	assert.equal(s1Nodes[0].frontUid, 'none');
	assert.equal(s1Nodes[1].nodeUid, 'S1:land_uid_2');
	assert.equal(s1Nodes[1].frontUid, 'S1:front_uid_1', 'Schema 1 canonical ssconf_basic__dialer_proxy_identity_2 must resolve');
	assert.equal(s1Nodes[2].nodeUid, 'S1:land_uid_3');
	assert.equal(s1Nodes[2].frontUid, 'S1:front_uid_1', 'Schema 1 canonical ssconf_basic__dialer_proxy_3 must resolve via locator identity');

	/* Invalid HY2 port spec and malformed JSON still caught! */
	assert.equal(L.validateNodeConfigForTest({nodeUid: 'A:bad_hy2', type: '8', hy2_server: 'h.invalid', hy2_port: '50000-20000'}).valid, false);
	assert.equal(L.validateNodeConfigForTest({nodeUid: 'A:bad_json', type: '4', xray_use_json: '1', xray_json: '{bad json'}).valid, false);

	/* collectSecretsFromKv extracts Base64 fss_node_N, nested tuic_json, Schema 1 ssconf_basic_*_json_N, AND ss_subprof_*.url! */
	const secrets = L.collectSecretsFromKv(Object.assign({}, dbSs, dbFss));
	assert.ok(secrets.includes(secretOnlyInB64), 'must extract secret inside Base64 fss_node_1');
	assert.ok(secrets.includes('NaivePass!22'), 'must extract naive_pass inside Base64 fss_node_2');
	assert.ok(secrets.includes(nestedTuicPass), 'must recursively extract password inside nested tuic_json of fss_node_4');
	assert.ok(secrets.includes(schema1JsonSecret), 'must extract secret inside Schema 1 ssconf_basic_tuic_json_1');
	assert.ok(secrets.includes(subProfileUrl), 'must extract full subscription URL inside ss_subprof_1.url');
	assert.ok(!L.redactText('error downloading ' + subProfileUrl + ' with ' + nestedTuicPass, secrets).includes('secret-token-xyz'),
		'ss_subprof_1.url must be redacted from logs/output');
	assert.ok(!L.redactText('err ' + nestedTuicPass + ' ' + schema1JsonSecret, secrets).includes(nestedTuicPass));
	assert.equal(L.redactUrlForDisplay('http://alice:supersecret@probe.example.invalid/gen?token=tok999&ok=1', secrets), 'http://[redacted]@probe.example.invalid/gen?token=[redacted]&ok=1');
}

function testSampleKeySevenDimensionsAndIsolationWithRealDraftSession() {
	const base = {
		nodeUid: 'A:u8',
		configGeneration: 'rev12:c8',
		targetUrl: 'http://www.google.com/generate_204',
		method: 'webtest',
		family: '4',
		frontUid: 'none',
		landingUid: 'A:u8'
	};
	const baseKey = L.buildSampleKey(base);
	assert.notEqual(L.buildSampleKey(Object.assign({}, base, {nodeUid: 'A:u9'})), baseKey);
	assert.notEqual(L.buildSampleKey(Object.assign({}, base, {configGeneration: 'rev13:c8'})), baseKey);
	assert.notEqual(L.buildSampleKey(Object.assign({}, base, {targetUrl: 'http://cp.cloudflare.com'})), baseKey);
	assert.notEqual(L.buildSampleKey(Object.assign({}, base, {method: 'single'})), baseKey);
	assert.notEqual(L.buildSampleKey(Object.assign({}, base, {method: 'batch'})), baseKey);
	assert.notEqual(L.buildSampleKey(Object.assign({}, base, {method: 'service_probe'})), baseKey);
	assert.notEqual(L.buildSampleKey(Object.assign({}, base, {family: '6'})), baseKey);
	assert.notEqual(L.buildSampleKey(Object.assign({}, base, {frontUid: 'A:front1'})), baseKey);
	assert.notEqual(L.buildSampleKey(Object.assign({}, base, {landingUid: 'A:land9'})), baseKey);

	let clockSec = 1000;
	const settingsSaveEvents = [];
	const stoppedKv = {ss_basic_enable: '0', ss_basic_furl: 'http://www.google.com/generate_204'};
	const draftSession = makeRealDraftSession(stoppedKv);
	const draftBefore = snapshotDraftSession(draftSession);

	const ctrl = L.createLatencyController({
		serviceEnabled: false,
		kv: stoppedKv,
		epoch: EPOCH,
		draftsApi: D,
		onSettingsSave: ev => settingsSaveEvents.push(ev),
		nowSec: () => clockSec,
		nodes: [
			{nodeUid: 'A:u8', locator: '2', name: 'HK-Original', type: '4', server: 's8.example.invalid', port: '443', connectionDigest: 'c8', frontUid: 'none', landingUid: 'A:u8', savedRevision: 12, hasUnsavedEdit: true},
			{nodeUid: 'A:u41', locator: '3', name: 'JP-Direct', type: '3', server: 's41.example.invalid', port: '443', connectionDigest: 'c41', frontUid: 'none', landingUid: 'A:u41', savedRevision: 12}
		]
	});

	/* Browser PR1 no-runner fail-closed check: calling startSingleTest / startBatch without runner or deferExecution fails closed immediately! */
	const noRunnerSingle = ctrl.startSingleTest('A:u8');
	assert.equal(noRunnerSingle.ok, false);
	assert.equal(noRunnerSingle.code, 'RUNNER_UNAVAILABLE');
	assert.equal(noRunnerSingle.isNodeConnectivityFailure, false);
	assert.equal(ctrl.getNodeSampleView('A:u8', 1000).state, 'untested', 'no-runner must NOT stick row in testing');
	const noRunnerBatch = ctrl.startBatch();
	assert.equal(noRunnerBatch.ok, false);
	assert.equal(noRunnerBatch.code, 'RUNNER_UNAVAILABLE');
	assert.equal(ctrl.getBatchProgress().status, 'idle', 'no-runner must NOT stick batch in running/queued');

	/* Service STOPPED: saved-node testing works via deferExecution/runner, default method is 'webtest' (#109 aligned!). */
	const stTok = ctrl.startSingleTest('A:u8', {deferExecution: true});
	assert.equal(stTok.ok, true);
	assert.equal(stTok.token.method, 'webtest', 'startSingleTest must default probe method to webtest for #109 alignment');
	assert.equal(stTok.token.triggerScope, 'single');
	assert.equal(stTok.token.configSource, 'saved');
	assert.equal(legacyEntryCallCount, 0);
	assert.equal(settingsSaveEvents.length, 0);

	const ing = ctrl.ingestSingleResult(stTok.token, {state: 'ok', latencyMs: 42, ownership: VALID_OWNERSHIP, sampledAtSec: 1000});
	assert.equal(ing.accepted, true);
	assert.equal(ing.sample.method, 'webtest');
	assert.equal(ing.sample.configSource, 'saved');
	assert.equal(ing.sample.hasUnsavedEditAtTest, true);
	const vBefore = ctrl.getNodeSampleView('A:u8', 1005);
	assert.equal(vBefore.state, 'ok');
	assert.equal(vBefore.sampleState, 'ok');
	assert.equal(vBefore.latencyMs, 42);
	assert.equal(vBefore.method, 'webtest');
	assert.ok(vBefore.sampledAt);
	assert.ok(vBefore.unsavedEditNotice.includes('已保存配置 R12'));

	/* Service-layer isolation: single-node webtest success NEVER marks service_probe or system probe healthy! */
	assert.equal(ctrl.getServiceProbeState().status, 'unknown');
	assert.equal(ctrl.getServiceProbeState().healthy, null);
	assert.equal(ctrl.getSystemProbeState().status, 'unknown');
	assert.equal(ctrl.getSystemProbeState().healthy, null);

	/* Same landing + different front produces completely separate sample buckets! */
	const frontRec = ctrl.recordSample({
		nodeUid: 'A:u8',
		landingUid: 'A:u8',
		frontUid: 'A:front10',
		configGeneration: vBefore.configGeneration,
		method: 'webtest',
		state: 'ok',
		latencyMs: 118,
		ownership: VALID_OWNERSHIP,
		sampledAtSec: 1001
	});
	assert.equal(frontRec.accepted, true);
	assert.notEqual(frontRec.sample.sampleKey, ing.sample.sampleKey);
	assert.equal(ctrl.getNodeSampleView('A:u8', 1005).latencyMs, 42);
	assert.equal(ctrl.getNodeSampleView('A:u8', 1005, {frontUid: 'A:front10'}).latencyMs, 118);

	/* Rename preserves sample! */
	assert.equal(ctrl.renameNode('A:u8', 'HK-Renamed-Display-Only'), true);
	assert.equal(ctrl.getNodeSampleView('A:u8', 1010).latencyMs, 42);

	/* Front change rejects old sample! */
	assert.equal(ctrl.updateNodeFront('A:u8', 'A:front99'), true);
	assert.equal(ctrl.getNodeSampleView('A:u8', 1010).state, 'untested');
	assert.equal(ctrl.getEligibleSamplesForFailover(1010).eligible.length, 0);
	assert.equal(ctrl.updateNodeFront('A:u8', 'none'), true);

	/* Same-locator replacement rejects old sample & rejects spoofed locator sample! */
	ctrl.replaceNodeAtLocator('2', {
		nodeUid: 'B:new99', name: 'HK-Original', type: '4', server: 's8.example.invalid', port: '443', connectionDigest: 'c8', savedRevision: 12
	});
	assert.equal(ctrl.getNodeSampleView('B:new99', 1010).state, 'untested');
	const spoof = ctrl.recordSample({nodeUid: 'A:u8', locator: '2', state: 'ok', latencyMs: 11, ownership: VALID_OWNERSHIP, sampledAtSec: 1010});
	assert.equal(spoof.accepted, false);
	assert.equal(spoof.reason, 'LOCATOR_IDENTITY_MISMATCH');

	/* Target URL change rejects old sample! */
	ctrl.recordSample({nodeUid: 'A:u41', state: 'ok', latencyMs: 25, ownership: VALID_OWNERSHIP, sampledAtSec: 1010});
	assert.equal(ctrl.getNodeSampleView('A:u41', 1015).latencyMs, 25);
	ctrl.setSettingsDraft({ss_basic_furl: 'http://cp.cloudflare.com'});
	const saveUrl = ctrl.saveSettings();
	assert.equal(saveUrl.targetChanged, true);
	assert.equal(ctrl.getNodeSampleView('A:u41', 1015).state, 'untested');

	/* Real Fss4Drafts session untouched, onSettingsSave recorded only isolated latency save, zero legacy tripwire calls! */
	assert.equal(snapshotDraftSession(draftSession), draftBefore, 'real Fss4Drafts session must remain 100% untouched');
	assert.equal(settingsSaveEvents.length, 1);
	assert.equal(settingsSaveEvents[0].serviceStartOrReload, false);
	assert.equal(settingsSaveEvents[0].commitsRouteDraft, false);
	assert.equal(legacyEntryCallCount, 0);
}

function testBatchFaultIsolationScopedExceptionsAndZeroMs() {
	const nodes = [
		{nodeUid: 'A:badcfg', locator: '90', name: 'BadCfg', type: '4', server: '', port: '99999', configValid: false, savedRevision: 12},
		{nodeUid: 'A:anytls', locator: '91', name: 'AnyTLS-Lite', type: '9', anytls_server: 'at.example.invalid', anytls_port: '443', savedRevision: 12},
		...makeFiveProtocolNodes(),
		{nodeUid: 'A:staleport', locator: '92', name: 'StalePortNode', type: '4', server: 'sp.example.invalid', port: '443', connectionDigest: 'c_sp', savedRevision: 12}
	];
	const ctrl = L.createLatencyController({
		pkgType: 'lite',
		serviceEnabled: false,
		epoch: EPOCH,
		nowSec: () => 2000,
		nodes,
		runner(req) {
			if (req.node.nodeUid === 'A:staleport') {
				return {state: 'timeout', ownership: Object.assign({}, VALID_OWNERSHIP, {stalePortHolder: true}), sampledAtSec: 2000};
			}
			const msByUid = {'A:ss1': 0, 'A:vm3': 35, 'A:vl4': 18, 'A:tr5': 64, 'A:hy8': 22};
			return {state: 'ok', latencyMs: msByUid[req.node.nodeUid], ownership: VALID_OWNERSHIP, sampledAtSec: 2000};
		}
	});

	const bRes = ctrl.startBatch();
	assert.equal(bRes.ok, true);
	assert.equal(bRes.triggerMode, 'manual');
	const prog = ctrl.getBatchProgress();
	assert.equal(prog.status, 'completed');
	assert.equal(prog.okCount, 5, 'all 5 valid protocols (SS/VMess/VLESS/Trojan/HY2 port-hop) must complete');
	assert.equal(prog.nodeFailureCount, 0, 'config_invalid & stale-port runner faults must NEVER count as node connectivity failure');
	assert.equal(prog.runnerFaultCount, 2);
	assert.equal(prog.unsupportedCount, 1);

	assert.equal(ctrl.getNodeSampleView('A:ss1', 2005).latencyMs, 0);
	assert.equal(ctrl.getNodeSampleView('A:ss1', 2005).displayText, '0 ms');
	assert.equal(ctrl.getNodeSampleView('A:hy8', 2005).latencyMs, 22);
	assert.equal(ctrl.getNodeSampleView('A:badcfg', 2005).state, 'config_invalid');
	assert.equal(ctrl.getNodeSampleView('A:anytls', 2005).state, 'static_unsupported');
	assert.equal(ctrl.getNodeSampleView('A:staleport', 2005).state, 'process_not_ready');

	/* Scoped runtime exception clearing: re-testing A:staleport at exact (nodeUid, configGeneration) clears ONLY that entry! */
	const kStale = L.buildExceptionKey('A:staleport', ctrl.getNodeSampleView('A:staleport', 2005).configGeneration);
	const kBad = L.buildExceptionKey('A:badcfg', ctrl.getNodeSampleView('A:badcfg', 2005).configGeneration);
	assert.ok(ctrl.getRuntimeExceptions()[kStale]);
	assert.ok(ctrl.getRuntimeExceptions()[kBad]);
	ctrl.recordSample({
		nodeUid: 'A:staleport', configGeneration: 'rev11:old_conn',
		state: 'runtime_config_failed', ownership: Object.assign({}, VALID_OWNERSHIP, {runtimeConfigOk: false}), sampledAtSec: 2001
	});
	const kStaleOldGen = L.buildExceptionKey('A:staleport', 'rev11:old_conn');
	assert.ok(ctrl.getRuntimeExceptions()[kStaleOldGen]);

	const reTok = ctrl.startSingleTest('A:staleport', {deferExecution: true});
	assert.equal(reTok.ok, true);
	ctrl.ingestSingleResult(reTok.token, {state: 'ok', latencyMs: 19, ownership: VALID_OWNERSHIP, sampledAtSec: 2010});
	const exAfter = ctrl.getRuntimeExceptions();
	assert.equal(exAfter[kStale], undefined, 'exact (nodeUid, configGeneration) cleared');
	assert.ok(exAfter[kBad], 'other node exception preserved');
	assert.ok(exAfter[kStaleOldGen], 'other generation exception preserved');

	/* Eligibility picks 0 ms SS node as best candidate. */
	const elig = ctrl.getEligibleSamplesForFailover(2015);
	assert.equal(elig.bestCandidate.uid, 'A:ss1');
	assert.equal(elig.bestCandidate.latencyMs, 0);
	assert.equal(elig.eligible.length, 6);
}

function testThreePointExpiryManualVsScheduledAndDistinctStates() {
	const baseSec = 10000;

	/* 1. Manual batch while cron enabled (60m = 3600s) MUST STILL default to manual TTL = 900s! */
	const ctrlManVsSched = L.createLatencyController({
		kv: {ss_basic_lt_cru_opts: '1', ss_basic_lt_cru_time: '60'},
		epoch: EPOCH,
		nowSec: () => baseSec,
		nodes: [{nodeUid: 'A:u8', locator: '2', name: 'N8', type: '4', server: 's8.example.invalid', port: '443', connectionDigest: 'c8', savedRevision: 12}],
		runner: () => ({state: 'ok', latencyMs: 15, ownership: VALID_OWNERSHIP, sampledAtSec: baseSec})
	});
	const bMan = ctrlManVsSched.startBatch();
	assert.equal(bMan.ok, true);
	assert.equal(bMan.triggerMode, 'manual', 'interactive startBatch() must default to manual even when cron enabled');
	assert.equal(ctrlManVsSched.getEligibleSamplesForFailover(baseSec + 899).eligible.length, 1);
	assert.equal(ctrlManVsSched.getEligibleSamplesForFailover(baseSec + 900).eligible.length, 0, 'manual batch expires at 900s, NOT 3600s');

	/* 2. Explicit scheduled batch uses active cron period (3600s), AND disabling cron IMMEDIATELY drops TTL back to 900s! */
	const bSched = ctrlManVsSched.startBatch({triggerMode: 'scheduled'});
	assert.equal(bSched.ok, true);
	assert.equal(bSched.triggerMode, 'scheduled');
	assert.equal(ctrlManVsSched.getEligibleSamplesForFailover(baseSec + 3599).eligible.length, 1, 'scheduled 60m valid at 3599s');
	assert.equal(ctrlManVsSched.getEligibleSamplesForFailover(baseSec + 3600).eligible.length, 0, 'scheduled 60m expired at 3600s');

	/* Disable cron -> hidden ss_basic_lt_cru_time ('60') is preserved, yet old scheduled sample MUST immediately expire at 900s! */
	ctrlManVsSched.setSettingsDraft({ss_basic_lt_cru_opts: '0'});
	ctrlManVsSched.saveSettings();
	assert.equal(ctrlManVsSched.getSavedSettingsView().values.ss_basic_lt_cru_time, '60', 'hidden cru_time value preserved');
	assert.equal(L.resolveActiveTtlSec(ctrlManVsSched.getSavedSettingsView().values, 'scheduled'), 900, 'disabled cron must NOT apply hidden cron TTL');
	assert.equal(ctrlManVsSched.getEligibleSamplesForFailover(baseSec + 899).eligible.length, 1);
	assert.equal(ctrlManVsSched.getEligibleSamplesForFailover(baseSec + 900).eligible.length, 0, 'disabled cron drops old scheduled sample TTL to 900s immediately');

	/* 3. Scheduled 3-point boundaries across ALL 4 periods: 15/20/30/60 min = 900/1200/1800/3600s! */
	for (const mins of [15, 20, 30, 60]) {
		const ttl = mins * 60;
		const ctrl = L.createLatencyController({
			kv: {ss_basic_lt_cru_opts: '1', ss_basic_lt_cru_time: String(mins)},
			epoch: EPOCH,
			nowSec: () => baseSec,
			nodes: [{nodeUid: 'A:u8', locator: '2', name: 'N8', type: '4', server: 's8.example.invalid', port: '443', connectionDigest: 'c8', savedRevision: 12}]
		});
		ctrl.recordSample({nodeUid: 'A:u8', state: 'ok', latencyMs: 15, triggerMode: 'scheduled', ownership: VALID_OWNERSHIP, sampledAtSec: baseSec});
		assert.equal(ctrl.getEligibleSamplesForFailover(baseSec + ttl - 1).eligible.length, 1);
		assert.equal(ctrl.getNodeSampleView('A:u8', baseSec + ttl - 1).state, 'ok');
		assert.equal(ctrl.getEligibleSamplesForFailover(baseSec + ttl).eligible.length, 0);
		assert.equal(ctrl.getNodeSampleView('A:u8', baseSec + ttl).state, 'expired');
		assert.equal(ctrl.getEligibleSamplesForFailover(baseSec + ttl + 1).eligible.length, 0);
	}

	/* 4. Distinct states: no_timestamp & clock_skew MUST NOT be collapsed into expired! */
	const ctrlDist = L.createLatencyController({
		epoch: EPOCH,
		nowSec: () => baseSec,
		nodes: [
			{nodeUid: 'A:notime', locator: '1', name: 'NoT', type: '4', server: 'n.example.invalid', port: '443', connectionDigest: 'cn', savedRevision: 12},
			{nodeUid: 'A:future', locator: '2', name: 'Fut', type: '4', server: 'f.example.invalid', port: '443', connectionDigest: 'cf', savedRevision: 12},
			{nodeUid: 'A:exp', locator: '3', name: 'Exp', type: '4', server: 'e.example.invalid', port: '443', connectionDigest: 'ce', savedRevision: 12},
			{nodeUid: 'A:unt', locator: '4', name: 'Unt', type: '4', server: 'u.example.invalid', port: '443', connectionDigest: 'cu', savedRevision: 12},
			{nodeUid: 'A:flt', locator: '5', name: 'Flt', type: '4', server: 'r.example.invalid', port: '443', connectionDigest: 'cr', savedRevision: 12}
		]
	});
	ctrlDist.recordSample({nodeUid: 'A:notime', state: 'ok', latencyMs: 2, ownership: VALID_OWNERSHIP, omitTimestamp: true});
	ctrlDist.recordSample({nodeUid: 'A:future', state: 'ok', latencyMs: 3, ownership: VALID_OWNERSHIP, sampledAtSec: baseSec + 950});
	ctrlDist.recordSample({nodeUid: 'A:exp', state: 'ok', latencyMs: 10, ownership: VALID_OWNERSHIP, sampledAtSec: baseSec});
	ctrlDist.recordSample({nodeUid: 'A:flt', state: 'ok', latencyMs: 5, ownership: {}, sampledAtSec: baseSec + 850});

	assert.equal(ctrlDist.getNodeSampleView('A:notime', baseSec + 900).state, 'no_timestamp', 'NO_TIME must be distinct no_timestamp, NOT expired');
	assert.equal(ctrlDist.getNodeSampleView('A:future', baseSec + 900).state, 'clock_skew', 'FUTURE_SAMPLE must be distinct clock_skew, NOT expired');
	assert.equal(ctrlDist.getNodeSampleView('A:exp', baseSec + 900).state, 'expired');
	assert.equal(ctrlDist.getNodeSampleView('A:unt', baseSec + 900).state, 'untested');
	assert.equal(ctrlDist.getNodeSampleView('A:flt', baseSec + 900).state, 'process_not_ready');

	const elig = ctrlDist.getEligibleSamplesForFailover(baseSec + 900);
	assert.equal(elig.eligible.length, 0);
	assert.equal(elig.bestCandidate, null);
	const byUid = Object.fromEntries(elig.rejected.map(r => [r.uid, r.reason]));
	assert.equal(byUid['A:notime'], 'NO_TIME');
	assert.equal(byUid['A:future'], 'FUTURE_SAMPLE');
	assert.equal(byUid['A:exp'], 'STALE_SAMPLE');
	assert.equal(byUid['A:unt'], 'NO_FRESH_SAMPLE');
	assert.equal(byUid['A:flt'], 'RUNNER_NOT_VERIFIED');
}

function testBatchLifecycleAntiReentrancyLateDiscardAndSettings() {
	const sched = makeFakeScheduler();
	const draftSession = makeRealDraftSession();
	const draftSnapBefore = snapshotDraftSession(draftSession);
	const rawKv = {
		ss_basic_password: 'TopSecretPassword123',
		ss_basic_latency_val: '2',
		ss_basic_furl: 'http://www.google.com/generate_204',
		ss_basic_curl: 'http://www.baidu.com',
		ss_basic_lt_cru_opts: '0',
		ss_basic_lt_cru_time: '20',
		ss_basic_lt_web_time: '60'
	};
	const kvBefore = JSON.stringify(rawKv);
	let savedPayloads = [];
	let urlEvents = [];
	const ctrl = L.createLatencyController({
		kv: rawKv,
		serviceEnabled: false,
		epoch: EPOCH,
		draftsApi: D,
		scheduler: sched,
		pageActive: true,
		documentVisible: true,
		onSettingsSave: p => savedPayloads.push(p),
		nowSec: () => 5000,
		nodes: makeFiveProtocolNodes().slice(0, 3)
	});
	ctrl.subscribeUrlSync(ev => urlEvents.push(ev));

	/* Anti-reentrancy + stop + late response discard. */
	const b1 = ctrl.startBatch({deferExecution: true});
	assert.equal(b1.ok, true);
	const dup = ctrl.startBatch({deferExecution: true});
	assert.equal(dup.ok, false);
	assert.equal(dup.deduplicated, true);
	assert.equal(dup.code, 'BATCH_ALREADY_RUNNING');
	assert.equal(ctrl.getRequestAccounting().activeBatchLaunches, 1);

	assert.equal(ctrl.ingestBatchResult(b1.batchGeneration, 'A:ss1', {state: 'ok', latencyMs: 12, ownership: VALID_OWNERSHIP, sampledAtSec: 5001}).accepted, true);
	/* Duplicate delivery for already-completed batch item MUST be rejected so completed NEVER exceeds total! */
	const dupDelivery = ctrl.ingestBatchResult(b1.batchGeneration, 'A:ss1', {state: 'ok', latencyMs: 12, ownership: VALID_OWNERSHIP, sampledAtSec: 5001});
	assert.equal(dupDelivery.accepted, false);
	assert.equal(dupDelivery.duplicate, true);
	assert.equal(dupDelivery.reason, 'DUPLICATE_BATCH_RESULT');
	assert.equal(ctrl.getBatchProgress().completed, 1, 'duplicate delivery must NOT double-count completed');
	assert.equal(ctrl.getBatchProgress().okCount, 1, 'duplicate delivery must NOT double-count okCount');
	assert.ok(ctrl.getBatchProgress().completed <= ctrl.getBatchProgress().total);

	assert.equal(ctrl.stopBatch().ok, true);
	const lateStop = ctrl.ingestBatchResult(b1.batchGeneration, 'A:vm3', {state: 'ok', latencyMs: 9, ownership: VALID_OWNERSHIP, sampledAtSec: 5002});
	assert.equal(lateStop.accepted, false);
	assert.equal(lateStop.lateDiscarded, true);
	assert.equal(lateStop.reason, 'STALE_BATCH_GENERATION');

	/* Single re-test after stop + clearCache + late discard after clear & targetUrl switch. */
	const s1 = ctrl.startSingleTest('A:vm3', {deferExecution: true});
	assert.equal(s1.ok, true);
	assert.equal(ctrl.clearCache().ok, true);
	const lateClear = ctrl.ingestSingleResult(s1.token, {state: 'ok', latencyMs: 7, ownership: VALID_OWNERSHIP, sampledAtSec: 5005});
	assert.equal(lateClear.accepted, false);
	assert.equal(lateClear.reason, 'STALE_CLEAR_GENERATION');

	/* syncUrlsFromChecks during an in-flight single test clears singleState, allows immediate new single test (no SINGLE_BUSY), and discards old response! */
	const sSync = ctrl.startSingleTest('A:vm3', {deferExecution: true});
	assert.equal(sSync.ok, true);
	assert.equal(ctrl.getNodeSampleView('A:vm3', 5006).state, 'testing');
	const syncRes = ctrl.syncUrlsFromChecks({furl: 'http://www.gstatic.com/generate_204'});
	assert.equal(syncRes.targetChanged, true);
	assert.equal(ctrl.getNodeSampleView('A:vm3', 5006).state, 'untested', 'syncUrlsFromChecks must clear in-flight testing state');
	const lateAfterSync = ctrl.ingestSingleResult(sSync.token, {state: 'ok', latencyMs: 6, ownership: VALID_OWNERSHIP, sampledAtSec: 5006});
	assert.equal(lateAfterSync.accepted, false);
	assert.equal(lateAfterSync.reason, 'STALE_TARGET_GENERATION');
	const sImmediate = ctrl.startSingleTest('A:vm3', {deferExecution: true});
	assert.equal(sImmediate.ok, true, 'syncUrlsFromChecks must NOT leave SINGLE_BUSY blocking new single test');
	assert.equal(ctrl.ingestSingleResult(sImmediate.token, {state: 'ok', latencyMs: 21, ownership: VALID_OWNERSHIP, sampledAtSec: 5007}).accepted, true);

	/* Credential URL redaction across buildSettingsSavePreview(), saveSettings().changes, AND getViewModel()! */
	const s2 = ctrl.startSingleTest('A:vl4', {deferExecution: true});
	assert.equal(s2.ok, true);
	ctrl.setSettingsDraft({ss_basic_furl: 'https://alice:SuperSecretPw9@cp.cloudflare.com/check?token=SECRET_TOK_42', ss_basic_curl: 'https://bob:CurlPass8@www.163.com/?key=CURL_KEY_7', ss_basic_lt_cru_opts: '1'});
	const prev = ctrl.openSettingsSavePreview();
	assert.equal(prev.requiresConfirm, true);
	assert.equal(prev.commitsRouteDraft, false);
	assert.equal(prev.serviceStartOrReload, false);
	assert.ok(prev.independentTask && prev.independentTask.scope === 'task.speedtest');
	const prevJson = JSON.stringify(prev);
	const vmWithPrevJson = JSON.stringify(ctrl.getViewModel(5008));
	for (const leak of ['SuperSecretPw9', 'SECRET_TOK_42', 'CurlPass8', 'CURL_KEY_7']) {
		assert.ok(!prevJson.includes(leak), 'preview leaked raw credential: ' + leak);
		assert.ok(!vmWithPrevJson.includes(leak), 'getViewModel leaked raw credential before save: ' + leak);
	}
	/* Switching to cru_opts='1' preserved hidden web_time='60'! */
	assert.equal(ctrl.getSettingsView().values.ss_basic_lt_web_time, '60');
	assert.equal(ctrl.getSettingsView().values.ss_basic_lt_cru_time, '20');

	/* Save settings persists ss_basic_latency_val too, redacts saveSettings().changes & getViewModel(), emits URL sync, and discards late pre-switch single response! */
	ctrl.setSettingsDraft({ss_basic_latency_val: '0'});
	const saved = ctrl.saveSettings();
	assert.equal(saved.ok, true);
	const savedChangesJson = JSON.stringify(saved.changes);
	const vmAfterSaveJson = JSON.stringify(ctrl.getViewModel(5010));
	for (const leak of ['SuperSecretPw9', 'SECRET_TOK_42', 'CurlPass8', 'CURL_KEY_7']) {
		assert.ok(!savedChangesJson.includes(leak), 'saveSettings().changes leaked raw credential: ' + leak);
		assert.ok(!vmAfterSaveJson.includes(leak), 'getViewModel leaked raw credential after save: ' + leak);
	}
	assert.equal(ctrl.getSavedSettingsView().values.ss_basic_latency_val, '0');
	assert.equal(ctrl.getViewModel(5010).featureEnabled, false);
	assert.equal(savedPayloads.length, 1);
	assert.equal(urlEvents.length, 1);
	assert.equal(legacyEntryCallCount, 0);
	const lateUrl = ctrl.ingestSingleResult(s2.token, {state: 'ok', latencyMs: 5, ownership: VALID_OWNERSHIP, sampledAtSec: 5008});
	assert.equal(lateUrl.accepted, false);
	assert.equal(lateUrl.reason, 'STALE_TARGET_GENERATION');

	/* Original rawKv & real Fss4Drafts session untouched! */
	assert.equal(JSON.stringify(rawKv), kvBefore);
	assert.equal(snapshotDraftSession(draftSession), draftSnapBefore);
	ctrl.destroy();
}

function testRealHealthShParity() {
	if (process.platform === 'win32') return;
	const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fss97-health-parity-'));
	try {
		const scratch = path.join(tmpRoot, 'scratch');
		const binSpy = path.join(tmpRoot, 'spy');
		const appletDir = path.join(tmpRoot, 'applets');
		for (const d of [scratch, binSpy, appletDir]) fs.mkdirSync(d, {recursive: true});
		const spyLog = path.join(tmpRoot, 'spy.log');
		fs.writeFileSync(spyLog, '');
		for (const name of ['dbus', 'service', 'crontab', 'cru', 'rc_service', 'systemctl', 'xray', 'dummy_script.sh', 'curl', 'wget']) {
			fs.writeFileSync(path.join(binSpy, name), `#!/bin/sh\necho "${name} $*" >> "${spyLog}"\nexit 97\n`, {mode: 0o755});
		}
		if (USE_APPLETS) {
			assert.ok(BB, 'applet mode requires FSS_TEST_BUSYBOX');
			for (const name of ['cat', 'mkdir', 'rm', 'chmod', 'mktemp', 'mv']) {
				fs.symlinkSync(BB, path.join(appletDir, name));
			}
		}
		const shellPrefix = USE_BB_BRIDGE && BB ? [BB, 'ash'] : ['sh'];
		const env = Object.assign({}, process.env, {
			PATH: USE_APPLETS ? [binSpy, appletDir].join(':') : [binSpy, process.env.PATH || ''].join(':'),
			TMPDIR: scratch,
			FSS4_JQ_BIN: JQ,
			LC_ALL: 'C'
		});
		delete env.FSS4_HEALTH_CTX_FILE;
		delete env.FSS4_HEALTH_DETAIL_OUT;
		delete env.FSS4_TEST_MODE;

		function runHealthEvaluate(reqData, ctxObj) {
			const ctxFile = path.join(tmpRoot, 'ctx_' + Math.random().toString(36).slice(2) + '.json');
			fs.writeFileSync(ctxFile, JSON.stringify(ctxObj));
			const p = spawnSync(shellPrefix[0], [...shellPrefix.slice(1), HEALTH_SH, 'health.evaluate'], {
				input: JSON.stringify({v: 1, method: 'health.evaluate', kind: 'request', data: reqData}),
				encoding: 'utf8',
				env: Object.assign({}, env, {FSS4_HEALTH_CTX_FILE: ctxFile}),
				cwd: ROOT,
				timeout: 60000
			});
			assert.equal(p.status, 0, p.stderr);
			return JSON.parse(p.stdout);
		}

		function mkFailingWindow(nowMs, targetUrl, method) {
			return [
				H.makeSample({sampleId: 'w1', seq: 1, epoch: EPOCH, source: 'system', uid: 'A:u2', target: targetUrl, family: '4', method: method, protocol: 'vless', connectionDigest: 'c2', chainDigest: 'path2', monoMs: nowMs - 15000, result: 'timeout', latencyMs: null, layer: 'transport'}),
				H.makeSample({sampleId: 'w2', seq: 2, epoch: EPOCH, source: 'system', uid: 'A:u2', target: targetUrl, family: '4', method: method, protocol: 'vless', connectionDigest: 'c2', chainDigest: 'path2', monoMs: nowMs - 10000, result: 'timeout', latencyMs: null, layer: 'transport'}),
				H.makeSample({sampleId: 'w3', seq: 3, epoch: EPOCH, source: 'system', uid: 'A:u2', target: targetUrl, family: '4', method: method, protocol: 'vless', connectionDigest: 'c2', chainDigest: 'path2', monoMs: nowMs - 5000, result: 'timeout', latencyMs: null, layer: 'transport'})
			];
		}

		/* Parity Case A: Single-node test (default method 'webtest') + 0 ms win + 3-point boundaries across 900/1200/1800/3600s! */
		const baseSec = 1000;
		const testTarget = 'http://www.google.com/generate_204';
		for (const periodSec of [900, 1200, 1800, 3600]) {
			const ctrl = L.createLatencyController({
				kv: {ss_basic_lt_cru_opts: '1', ss_basic_lt_cru_time: String(periodSec / 60), ss_basic_furl: testTarget},
				epoch: EPOCH,
				nowSec: () => baseSec,
				nodes: [
					{nodeUid: 'A:u2', locator: '1', name: 'Sys', type: '4', server: 's2.example.invalid', port: '443', protocol: 'vless', connectionDigest: 'c2', chainDigest: 'path2', savedRevision: 12},
					{nodeUid: 'A:u8', locator: '2', name: 'ZeroMs', type: '3', server: 's8.example.invalid', port: '443', protocol: 'vmess', connectionDigest: 'c8', chainDigest: 'path8', savedRevision: 12},
					{nodeUid: 'A:u41', locator: '3', name: 'SlowMs', type: '5', server: 's41.example.invalid', port: '443', protocol: 'trojan', connectionDigest: 'c41', chainDigest: 'path41', savedRevision: 12}
				]
			});
			const tok8 = ctrl.startSingleTest('A:u8', {deferExecution: true});
			const s8 = ctrl.ingestSingleResult(tok8.token, {state: 'ok', latencyMs: 0, triggerMode: 'scheduled', ownership: VALID_OWNERSHIP, sampledAtSec: baseSec}).sample;
			const s41 = ctrl.recordSample({nodeUid: 'A:u41', state: 'ok', latencyMs: 25, triggerMode: 'scheduled', ownership: VALID_OWNERSHIP, sampledAtSec: baseSec}).sample;
			const hs8 = ctrl.toHealthSample(s8);
			const hs41 = ctrl.toHealthSample(s41);
			assert.equal(hs8.method, 'webtest', 'single-test exported health sample must use webtest method (no METHOD_MISMATCH)');
			const meta = {
				'A:u2': {protocol: 'vless', connectionDigest: 'c2', chainDigest: 'path2'},
				'A:u8': {protocol: 'vmess', connectionDigest: 'c8', chainDigest: 'path8'},
				'A:u41': {protocol: 'trojan', connectionDigest: 'c41', chainDigest: 'path41'}
			};

			for (const [deltaSec, expectWin] of [[periodSec - 1, true], [periodSec, false], [periodSec + 1, false]]) {
				const evalSec = baseSec + deltaSec;
				const evalMs = evalSec * 1000;
				const jsGate = ctrl.getEligibleSamplesForFailover({nowSec: evalSec, systemUid: 'A:u2', periodSec});
				const shEnv = runHealthEvaluate({
					epoch: EPOCH,
					policy: H.makePolicy({strategy: 'best_latency', backup: null, testPeriodSec: periodSec}),
					window: mkFailingWindow(evalMs, testTarget, 'webtest'),
					candidates: [hs8, hs41],
					nowMs: evalMs,
					order: ['A:u2', 'A:u8', 'A:u41'],
					system: 'A:u2',
					cooldownUntilMs: 0,
					attempts: 0,
					successStreak: 0,
					warmupRemaining: 0,
					eventId: 'E_' + periodSec + '_' + deltaSec
				}, {meta});
				assert.equal(shEnv.kind, 'response', JSON.stringify(shEnv));
				if (expectWin) {
					assert.equal(jsGate.bestCandidate.uid, 'A:u8');
					assert.equal(jsGate.bestCandidate.latencyMs, 0);
					assert.equal(shEnv.data.decision, 'verify_candidate');
					assert.equal(shEnv.data.candidate, 'A:u8');
				} else {
					assert.equal(jsGate.bestCandidate, null);
					assert.equal(shEnv.data.decision, 'notify');
					assert.equal(shEnv.data.reason, 'NO_CANDIDATE');
					assert.equal(shEnv.data.candidate, null);
					assert.ok(shEnv.data.rejected.some(r => r.uid === 'A:u8' && r.reason === 'STALE_SAMPLE'));
				}
			}
		}

		/* Parity Case B: Untrusted backup source (WITHOUT fromBackupFile!), runner faults & canceled match ss_fss4_health.sh! */
		const classifyPairs = [
			[{source: 'webtest', result: 'fail', latencyMs: null, layer: 'runner'}, Object.assign({}, VALID_OWNERSHIP, {runner: 'no_listener'}), 'runner_error', 'process_not_ready'],
			[{source: 'webtest', result: 'fail', latencyMs: null, layer: 'none'}, Object.assign({}, VALID_OWNERSHIP, {runner: 'wrong_owner', pidOwnerOk: false}), 'runner_error', 'process_not_ready'],
			[{source: 'webtest_bakcup.txt', result: 'ok', latencyMs: 5, layer: 'none'}, VALID_OWNERSHIP, 'unattributable', 'process_not_ready'],
			[{source: 'webtest', result: 'timeout', latencyMs: null, layer: 'none'}, Object.assign({}, VALID_OWNERSHIP, {canceled: true}), 'canceled', 'cancelled']
		];
		const hlItems = classifyPairs.map(([s, p]) => ({sample: H.makeSample(s), prior: p}));
		const rp = spawnSync(shellPrefix[0], [...shellPrefix.slice(1), '-c', '. "$1"; shift; fss4_health_pure "$1"', 'sh', HEALTH_SH, 'map(hl_classify(.sample; .prior))'], {
			input: JSON.stringify(hlItems), encoding: 'utf8', env, cwd: ROOT, timeout: 60000
		});
		assert.equal(rp.status, 0, rp.stderr);
		const shCls = JSON.parse(rp.stdout);
		for (let i = 0; i < classifyPairs.length; i++) {
			const [s, p, expShClass, expLtState] = classifyPairs[i];
			assert.equal(shCls[i].class, expShClass);
			assert.equal(shCls[i].enterWindow, false);
			assert.equal(shCls[i].switchable, false);
			const ltCls = L.classifyOutcome(s, p);
			assert.equal(ltCls.state, expLtState);
			assert.equal(ltCls.isNodeConnectivityFailure, false);
		}

		/* Parity Case C: Unverified proof / front-changed / target-changed samples rejected identically! */
		const ctrlMix = L.createLatencyController({
			kv: {ss_basic_furl: testTarget},
			epoch: EPOCH,
			nowSec: () => 2000,
			nodes: [
				{nodeUid: 'A:u2', locator: '1', name: 'Sys', type: '4', server: 's2.example.invalid', port: '443', protocol: 'vless', connectionDigest: 'c2', chainDigest: 'path2', savedRevision: 12},
				{nodeUid: 'A:u8', locator: '2', name: 'UnverifiedNode', type: '3', server: 's8.example.invalid', port: '443', protocol: 'vmess', connectionDigest: 'c8', chainDigest: 'path8', savedRevision: 12},
				{nodeUid: 'A:u41', locator: '3', name: 'ChainChanged', type: '5', server: 's41.example.invalid', port: '443', protocol: 'trojan', connectionDigest: 'c41', chainDigest: 'path41_new', frontUid: 'A:front2', savedRevision: 12}
			]
		});
		const rfSample = ctrlMix.recordSample({nodeUid: 'A:u8', state: 'ok', latencyMs: 1, ownership: {}, sampledAtSec: 2000}).sample;
		const oldFrontSample = ctrlMix.recordSample({nodeUid: 'A:u41', frontUid: 'none', chainDigest: 'path41_old', state: 'ok', latencyMs: 2, ownership: VALID_OWNERSHIP, sampledAtSec: 2000}).sample;
		assert.equal(ctrlMix.getEligibleSamplesForFailover({nowSec: 2010, systemUid: 'A:u2', periodSec: 900}).eligible.length, 0);

		const shMix = runHealthEvaluate({
			epoch: EPOCH,
			policy: H.makePolicy({strategy: 'best_latency', backup: null, testPeriodSec: 900}),
			window: mkFailingWindow(2010000, testTarget, 'webtest'),
			candidates: [ctrlMix.toHealthSample(rfSample), ctrlMix.toHealthSample(oldFrontSample)],
			nowMs: 2010000,
			order: ['A:u2', 'A:u8', 'A:u41'],
			system: 'A:u2',
			cooldownUntilMs: 0,
			attempts: 0,
			successStreak: 0,
			warmupRemaining: 0,
			eventId: 'E_MIX_REJECT'
		}, {
			meta: {
				'A:u2': {protocol: 'vless', connectionDigest: 'c2', chainDigest: 'path2'},
				'A:u8': {protocol: 'vmess', connectionDigest: 'c8', chainDigest: 'path8'},
				'A:u41': {protocol: 'trojan', connectionDigest: 'c41', chainDigest: 'path41_new'}
			}
		});
		assert.equal(shMix.kind, 'response');
		assert.equal(shMix.data.decision, 'notify');
		assert.equal(shMix.data.reason, 'NO_CANDIDATE');
		assert.equal(shMix.data.candidate, null);
		assert.ok(shMix.data.rejected.some(r => r.uid === 'A:u8' && r.reason === 'NO_SUCCESS'));
		assert.ok(shMix.data.rejected.some(r => r.uid === 'A:u41' && r.reason === 'CHAIN_MISMATCH'));

		/* Zero shell spy side effects! */
		assert.equal(fs.readFileSync(spyLog, 'utf8'), '');
	} finally {
		fs.rmSync(tmpRoot, {recursive: true, force: true});
	}
}

function main() {
	testStaticHygieneAndStrictEs5();
	testFailClosedOwnershipAndUntrustedSources();
	testSchema2Base64MultiProtocolAndRealClock();
	testSampleKeySevenDimensionsAndIsolationWithRealDraftSession();
	testBatchFaultIsolationScopedExceptionsAndZeroMs();
	testThreePointExpiryManualVsScheduledAndDistinctStates();
	testBatchLifecycleAntiReentrancyLateDiscardAndSettings();
	testRealHealthShParity();
	console.log('tests/fss4_latency.js: all checks passed');
}

main();

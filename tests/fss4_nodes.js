// Unit, engine, and real Fss4Roles / Fss4Refs / Fss4Drafts / Fss4Health integration tests for Issue #86.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const NODES_JS_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-nodes.js');
const NODES_SRC = fs.readFileSync(NODES_JS_PATH, 'utf8');

const Nodes = require(NODES_JS_PATH);
const Roles = require(path.join(ROOT, 'fancyss', 'res', 'fss4-roles.js'));
const Refs = require(path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js'));
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));
const Health = require(path.join(ROOT, 'fancyss', 'res', 'fss4-health.js'));

function b64Json(obj) {
	return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

function b64Str(s) {
	return Buffer.from(String(s), 'utf8').toString('base64');
}

function makeNodeBlob(id, overrides) {
	return Object.assign({
		_id: String(id),
		_schema: 2,
		_source: 'subscribe',
		_profile_id: 'subA',
		_identity: 'subA:u' + id,
		name: 'Node-' + id,
		type: '4',
		xray_prot: 'vless',
		server: 'node' + id + '.example.invalid',
		port: '443',
		xray_uuid: '11111111-2222-3333-4444-5555555555' + String(id).padStart(2, '0'),
		xray_network: 'tcp',
		xray_network_security: 'tls',
		xray_network_security_sni: 'sni' + id + '.example.invalid',
		mode: '2'
	}, overrides || {});
}

function makeVerifiedEpochAndEvidence(kv, rev) {
	const r = rev || 12;
	const dig = Roles.storageDigestOf(kv);
	const epoch = {
		bootId: 'B1', wanEpoch: 4, runEpoch: 7,
		savedRevision: r, loadedRevision: r,
		resourceDigest: 'rules1', capabilityDigest: 'cap1'
	};
	const evidence = {
		verified: true, loadedRevision: r, runEpoch: 7, bootId: 'B1', wanEpoch: 4, kvDigest: dig
	};
	return {epoch, evidence, dig};
}

// 1. Static hygiene & ES5 purity checks on fancyss/res/fss4-nodes.js
assert.ok(!NODES_SRC.includes('\r\n'), 'fss4-nodes.js must use LF line endings');
assert.ok(!NODES_SRC.includes('.innerHTML'), 'fss4-nodes.js must never use .innerHTML');
assert.ok(!/\bonclick\s*=/.test(NODES_SRC), 'fss4-nodes.js must never use inline onclick');
assert.ok(!/\b(localStorage|sessionStorage)\b/.test(NODES_SRC), 'fss4-nodes.js must never touch web storage');
assert.ok(!/\bObject\.assign\b/.test(NODES_SRC), 'fss4-nodes.js must be strict ES5 without Object.assign');
assert.ok(!/\bArray\.from\b/.test(NODES_SRC), 'fss4-nodes.js must be strict ES5 without Array.from');
assert.ok(!/\b(push_data|push_data_ws|dummy_script|save_row|update_ss|select_node_card|apply_this_ss_node)\s*\(/.test(NODES_SRC),
	'fss4-nodes.js must never call legacy write or selection side-effect functions');

// 2. Protocol capability parity (Full 9 vs Lite 6, shunt/front/single-node-only)
{
	assert.deepEqual(Nodes.FULL_TYPES, [0, 1, 3, 4, 5, 6, 7, 8, 9, 10]);
	assert.deepEqual(Nodes.LITE_TYPES, [0, 1, 3, 4, 5, 8, 10]);
	for (const t of Nodes.FULL_TYPES) {
		const cFull = Nodes.getProtocolCapability(t, 'full', {});
		const refFull = Refs.capForType(t, '', 'full', '0', false);
		assert.equal(cFull.run, refFull.run, 'full run parity for type ' + t);
		assert.equal(cFull.shunt, refFull.shunt, 'full shunt parity for type ' + t);
		assert.equal(cFull.front, refFull.front, 'full front parity for type ' + t);

		const cLite = Nodes.getProtocolCapability(t, 'lite', {});
		const refLite = Refs.capForType(t, '', 'lite', '0', false);
		assert.equal(cLite.run, refLite.run, 'lite run parity for type ' + t);
		assert.equal(cLite.shunt, refLite.shunt, 'lite shunt parity for type ' + t);
		assert.equal(cLite.unsupportedInLite, [6, 7, 9].includes(t), 'lite fullOnly flag for type ' + t);
	}
	const ssTls = Nodes.getProtocolCapability(0, 'full', {ss_obfs: 'tls'});
	assert.equal(ssTls.run, true);
	assert.equal(ssTls.shunt, false);
	assert.equal(ssTls.singleNodeOnly, true);
}

// 3. Complete usage breakdown: all 9 roles, system _dialer_proxy, loaded vs pending, paused/invalid/dangling,
//    same-name different-source, shared multi-branch fronts, and legacy first_rule linkage!
{
	const rulesLoaded = [
		{
			id: 'video', name: 'Video', enabled: '1',
			target_node_id: '2', target_node_identity: 'subA:u2',
			dialer_node_id: '10', dialer_node_identity: 'subA:u10',
			ipv6_mode: 'node', ipv6_node_id: '41', ipv6_node_identity: 'subA:u41',
			ipv6_dialer_node_id: '10', ipv6_dialer_node_identity: 'subA:u10'
		},
		{
			id: 'paused_game', name: 'Paused Game', enabled: '0',
			target_node_id: '8', target_node_identity: 'subA:u8',
			dialer_node_id: '10', dialer_node_identity: 'subA:u10',
			ipv6_mode: 'inherit'
		},
		{
			id: 'broken_rule', name: 'Broken Rule', enabled: '1',
			target_node_id: '99', target_node_identity: 'subA:u99',
			ipv6_mode: 'inherit'
		}
	];

	const sharedLoadedKv = {
		fss_data_schema: '2',
		ss_basic_mode: '7',
		ss_basic_enable: '1',
		ss_basic_proxy_ipv6: '1',
		ss_basic_proxy_ipv6_node: '41',
		ss_basic_proxy_ipv6_node_identity: 'subA:u41',
		ss_basic_block_webrtc: '1',
		ss_basic_block_webrtc_action: 'proxy',
		ss_basic_block_webrtc_node: '',
		ss_basic_block_webrtc_ipv6: '1',
		fss_node_current: '2',
		fss_node_current_identity: 'subA:u2',
		ss_basic_shunt_default_node: '2',
		ss_basic_shunt_default_node_identity: 'subA:u2',
		ss_basic_shunt_default_dialer_node: '10',
		ss_basic_shunt_default_dialer_node_identity: 'subA:u10',
		fss_node_failover_backup: '8',
		fss_node_failover_identity: 'subA:u8',
		ss_basic_shunt_rules: b64Json(rulesLoaded),
		fss_node_order: '2,8,10,12,41,50,60,70',
		// System node #2 ALSO has its own _dialer_proxy pointing to #10!
		fss_node_2: b64Json(makeNodeBlob(2, {name: 'HK-Same', _profile_id: 'subA', _identity: 'subA:u2', _dialer_proxy: '10', _dialer_proxy_identity: 'subA:u10'})),
		fss_node_12: b64Json(makeNodeBlob(12, {name: 'HK-Same', _profile_id: 'subB', _identity: 'subB:u12'})),
		fss_node_8: b64Json(makeNodeBlob(8, {name: 'JP-Backup', _dialer_proxy: '10', _dialer_proxy_identity: 'subA:u10'})),
		fss_node_10: b64Json(makeNodeBlob(10, {name: 'Relay-Front'})),
		fss_node_41: b64Json(makeNodeBlob(41, {name: 'US-IPv6'})),
		fss_node_50: b64Json(makeNodeBlob(50, {
			name: 'SSR-Single', type: '1', method: 'aes-256-cfb', password: b64Str('ssrpass'),
			rss_protocol: 'origin', rss_obfs: 'plain'
		})),
		fss_node_60: b64Json(makeNodeBlob(60, {
			name: 'AnyTLS-Node', type: '9', anytls_server: 'any.example.invalid', anytls_port: '8443', anytls_pass: 'anypass'
		})),
		fss_node_70: b64Str('{corrupt-json')
	};

	const pendingKv = Object.assign({}, sharedLoadedKv, {
		fss_node_failover_backup: '41',
		fss_node_failover_identity: 'subA:u41'
	});

	const store = Nodes.createNodeLibraryStore({
		edition: 'full',
		kv: pendingKv,
		loadedKv: sharedLoadedKv,
		metaPresent: true,
		latencyByUid: {
			'subA:u2': {status: 'failed', sampledAt: '2026-12-26T00:10:00Z', errorText: '连接超时'},
			'subA:u8': {status: 'ok', ms: 42, sampledAt: '2026-12-26T00:10:01Z'},
			'subA:u41': {status: 'ok', ms: 118, sampledAt: '2026-12-26T00:10:02Z'}
		}
	});

	const vm0 = store.getLibraryViewModel();
	assert.equal(vm0.summary.totalCount, 8);
	assert.equal(vm0.summary.compatibleCount, 7);
	assert.equal(vm0.summary.singleNodeOnlyCount, 2);

	const n2 = vm0.flatNodes.find(n => n.uid === 'subA:u2');
	const n12 = vm0.flatNodes.find(n => n.uid === 'subB:u12');
	const n8 = vm0.flatNodes.find(n => n.uid === 'subA:u8');
	const n10 = vm0.flatNodes.find(n => n.uid === 'subA:u10');
	const n41 = vm0.flatNodes.find(n => n.uid === 'subA:u41');

	// Latency failure NEVER hides usage badges!
	assert.equal(n2.latency.status, 'failed');
	assert.ok(n2.usage.badges.length >= 4);
	// Same-name different-source: zero cross-contamination!
	assert.equal(n12.usage.isReferenced, false);
	// Shared multi-branch front n10 INCLUDES system node #2's _dialer_proxy as well as video4/video6/def/paused_game!
	const n10Fronts = n10.usage.loaded.filter(e => e.role === 'front');
	assert.ok(n10Fronts.some(e => e.owner === 'sys'), 'system node _dialer_proxy must be attributed to front node');
	assert.ok(n10Fronts.some(e => e.owner === 'video' && e.family === '4'));
	assert.ok(n10Fronts.some(e => e.owner === 'video' && e.family === '6'));
	assert.ok(n10Fronts.some(e => e.owner === 'def'));
	assert.ok(n10Fronts.some(e => e.owner === 'paused_game' && e.status === 'paused'));
	// Loaded vs pending + pendingRemoved
	assert.ok(n8.usage.loaded.some(e => e.role === 'backup'));
	assert.ok(n8.usage.pendingRemoved.some(e => e.role === 'backup'));
	assert.ok(n41.usage.pending.some(e => e.role === 'backup'));
	assert.ok(vm0.orphanedInvalidLoaded.some(e => e.owner === 'broken_rule' && e.status === 'dangling'));

	// Legacy first_rule linkage preserved (without falling back to first_node)
	const firstRuleKv = {
		fss_data_schema: '2', ss_basic_mode: '7',
		fss_node_current: '50', fss_node_current_identity: 'subA:u50', // SSR (not shunt-compatible)
		ss_basic_shunt_rules: b64Json([{id: 'r1', enabled: '1', target_node_id: '41', target_node_identity: 'subA:u41'}]),
		fss_node_order: '50,41',
		fss_node_50: b64Json(makeNodeBlob(50, {type: '1', method: 'aes-256-cfb', password: b64Str('p'), rss_protocol: 'origin', rss_obfs: 'plain'})),
		fss_node_41: b64Json(makeNodeBlob(41, {name: 'FirstRuleNode'}))
	};
	const stFr = Nodes.createNodeLibraryStore({edition: 'full', kv: firstRuleKv, loadedKv: firstRuleKv, metaPresent: true});
	const n41Fr = stFr.getLibraryViewModel().flatNodes.find(n => n.uid === 'subA:u41');
	assert.ok(n41Fr.usage.loaded.some(e => e.role === 'fallback' && e.legacyUnconfirmed === true),
		'legacy first_rule linkage must be surfaced on first rule node');
}

// 4. Identity Bug Fixes: replaced locator must NEVER hijack systemUid/backupUid,
//    AND confirming a manual/Schema 1 node clears stale *_identity!
{
	const loadedKv = {
		fss_data_schema: '2', ss_basic_mode: '7',
		fss_node_current: '2', fss_node_current_identity: 'subA:old2',
		fss_node_failover_backup: '8', fss_node_failover_identity: 'subA:old8',
		fss_node_order: '2,8,15',
		fss_node_2: b64Json(makeNodeBlob(2, {name: 'Old2', _identity: 'subA:old2'})),
		fss_node_8: b64Json(makeNodeBlob(8, {name: 'Old8', _identity: 'subA:old8'})),
		fss_node_15: b64Json(makeNodeBlob(15, {name: 'ManualNoIdent', _source: 'manual', _profile_id: '', _identity: ''}))
	};
	const replacedKv = Object.assign({}, loadedKv, {
		fss_node_2: b64Json(makeNodeBlob(2, {name: 'New2', _identity: 'subA:new2'})),
		fss_node_8: b64Json(makeNodeBlob(8, {name: 'New8', _identity: 'subA:new8'}))
	});
	const stRep = Nodes.createNodeLibraryStore({edition: 'full', kv: replacedKv, loadedKv: loadedKv, metaPresent: true});
	const vmRep = stRep.getLibraryViewModel();
	assert.equal(vmRep.flatNodes.find(n => n.uid === 'subA:new2').usage.loaded.length, 0);
	assert.equal(vmRep.flatNodes.find(n => n.uid === 'subA:new2').usage.pending.length, 0);
	// systemUid & backupUid MUST be null (not hijacked by new2/new8)!
	assert.equal(stRep.getPrefsViewModel().order.nextFailoverCandidateDiff.systemUid, null,
		'replaced locator must NOT hijack snap.systemUid');

	// Confirming a manual node (identity === null) clears stale fss_node_current_identity instead of causing IDENTITY_MISMATCH!
	const ds = Drafts.createDraftSession({
		schema: 2, kv: loadedKv, loadedKv: loadedKv,
		epoch: makeVerifiedEpochAndEvidence(loadedKv).epoch,
		savedRevision: 12, loadedRevision: 12, baseRevision: 12
	});
	const stMan = Nodes.createNodeLibraryStore({edition: 'full', kv: loadedKv, loadedKv: loadedKv, draftSession: ds});
	stMan.openRoleAction('setSystem', 'loc:15');
	const cfmMan = stMan.confirmRoleAction();
	assert.equal(cfmMan.ok, true);
	const manNodeAfter = stMan.getLibraryViewModel().flatNodes.find(n => n.uid === 'loc:15');
	assert.ok(manNodeAfter.usage.pending.some(e => e.role === 'system'),
		'manual node without _identity must cleanly become pending system without stale identity mismatch');
	assert.ok(!stMan.getLibraryViewModel().orphanedInvalidPending.some(e => e.role === 'system' && e.status === 'identity_mismatch'),
		'stale fss_node_current_identity must be cleared on confirm');
	// #82 draftSession received BOTH fss_node_current and fss_node_current_identity!
	const dsFields = ds.getDiffModel().items.map(i => i.field);
	assert.ok(dsFields.includes('fss_node_current') && dsFields.includes('fss_node_current_identity'));
}

// 5. #89 Delete/Replace Precheck (`removeOrReplace`) Real Fss4Refs Integration:
//    unused node -> allowed: true; referenced node -> blocked with exact impacts; missing loadedEvidence -> loadedUnknown!
{
	const kv = {
		fss_data_schema: '2', ss_basic_mode: '7', fss4_saved_revision: '12',
		fss_node_current: '2', fss_node_current_identity: 'subA:u2',
		ss_basic_shunt_default_node: '2', ss_basic_shunt_default_node_identity: 'subA:u2',
		ss_basic_shunt_rules: b64Json([{
			id: 'video', name: 'Video', enabled: '1',
			target_node_id: '2', target_node_identity: 'subA:u2',
			dialer_node_id: '10', dialer_node_identity: 'subA:u10',
			ipv6_mode: 'inherit'
		}]),
		fss_node_order: '2,10,30',
		fss_node_2: b64Json(makeNodeBlob(2, {name: 'ActiveSys'})),
		fss_node_10: b64Json(makeNodeBlob(10, {name: 'ActiveFront'})),
		fss_node_30: b64Json(makeNodeBlob(30, {name: 'UnusedNode'}))
	};
	const ver = makeVerifiedEpochAndEvidence(kv, 12);

	// 5a. Verified loadedEvidence: unused node #30 -> allowed: true, zero bogus errors!
	const stVer = Nodes.createNodeLibraryStore({
		edition: 'full', kv: kv, loadedKv: kv,
		loadedEvidence: ver.evidence, epoch: ver.epoch, metaPresent: true
	});
	const rmUnused = stVer.openDetailEntry('removeOrReplace', 'subA:u30');
	assert.equal(rmUnused.ok, true);
	assert.equal(rmUnused.deleted, false);
	assert.equal(rmUnused.writes, 0);
	assert.equal(rmUnused.precheck.allowed, true, 'unused node with verified loadedEvidence MUST be allowed: true');
	assert.equal(rmUnused.precheck.blockedByActiveRef, false);
	assert.equal(rmUnused.precheck.loadedUnknown, false);
	assert.equal(rmUnused.precheck.impacts.length, 0);
	assert.equal(rmUnused.precheck.issues.length, 0);

	// 5b. Verified loadedEvidence: referenced front #10 -> blocked with exact IN_USE impacts, NO bogus FRONT_DANGLING!
	const rmFront = stVer.openDetailEntry('removeOrReplace', 'subA:u10');
	assert.equal(rmFront.precheck.allowed, false);
	assert.equal(rmFront.precheck.blockedByActiveRef, true);
	assert.equal(rmFront.precheck.loadedUnknown, false);
	assert.ok(rmFront.precheck.impacts.some(i => i.owner === 'video' && i.status === 'blocked' && i.reason === 'IN_USE'));
	assert.ok(!rmFront.precheck.issues.some(i => i.code === 'FRONT_DANGLING' || i.code === 'LOADED_EVIDENCE_MISSING'));

	// 5c. Missing loadedEvidence -> NEVER fabricates verified evidence! Surfaces loadedUnknown honestly!
	const stNoEv = Nodes.createNodeLibraryStore({edition: 'full', kv: kv, loadedKv: kv, metaPresent: true});
	const rmNoEv = stNoEv.openDetailEntry('removeOrReplace', 'subA:u30');
	assert.equal(rmNoEv.precheck.allowed, false);
	assert.equal(rmNoEv.precheck.loadedUnknown, true);
	assert.equal(rmNoEv.precheck.loadedUnknownReason, 'LOADED_EVIDENCE_MISSING');
	assert.equal(rmNoEv.precheck.blockedByActiveRef, false);
}

// 6. Multi-Hop Front Conflict Detection (2+ hop cycles, depth > 8, broken/mismatched fixed front, IPv6 dialer!)
{
	const kvFront = {
		fss_data_schema: '2', ss_basic_mode: '7',
		fss_node_current: '2', fss_node_current_identity: 'subA:u2',
		ss_basic_shunt_rules: b64Json([
			{
				id: 'r_cycle', name: 'CycleRule', enabled: '1',
				target_node_id: '2', target_node_identity: 'subA:u2',
				dialer_node_id: '3', dialer_node_identity: 'subA:u3',
				ipv6_mode: 'node', ipv6_node_id: '2', ipv6_node_identity: 'subA:u2',
				ipv6_dialer_node_id: '6', ipv6_dialer_node_identity: 'subA:u6'
			},
			{
				id: 'r_mismatch', name: 'MismatchFrontRule', enabled: '1',
				target_node_id: '2', target_node_identity: 'subA:u2',
				dialer_node_id: '7', dialer_node_identity: 'subA:wrong7'
			}
		]),
		fss_node_order: '2,3,4,5,6,7',
		fss_node_2: b64Json(makeNodeBlob(2)),
		// 2-hop cycle if #5 is assigned as landing for r_cycle: #5 -> (fixed front #3) -> #4 -> #5!
		fss_node_3: b64Json(makeNodeBlob(3, {_dialer_proxy: '4', _dialer_proxy_identity: 'subA:u4'})),
		fss_node_4: b64Json(makeNodeBlob(4, {_dialer_proxy: '5', _dialer_proxy_identity: 'subA:u5'})),
		fss_node_5: b64Json(makeNodeBlob(5)),
		// IPv6 dialer #6 -> #5 (2-hop cycle if #5 assigned to family '6')
		fss_node_6: b64Json(makeNodeBlob(6, {_dialer_proxy: '5', _dialer_proxy_identity: 'subA:u5'})),
		fss_node_7: b64Json(makeNodeBlob(7))
	};
	const stF = Nodes.createNodeLibraryStore({edition: 'full', kv: kvFront, loadedKv: kvFront, metaPresent: true});

	// 2-hop cycle on IPv4 branch front
	const c2hop = stF.openRoleAction('assignToRule', 'subA:u5', {ruleId: 'r_cycle', family: '4'});
	assert.equal(c2hop.editor.blocked, true);
	assert.equal(c2hop.editor.preview.frontConflict.code, 'CHAIN_CYCLE');
	assert.equal(c2hop.editor.delegatedTo, '#88');
	stF.cancelRoleAction();

	// 2-hop cycle on IPv6 branch front (ipv6_dialer_node_id)
	const c2hop6 = stF.openRoleAction('assignToRule', 'subA:u5', {ruleId: 'r_cycle', family: '6'});
	assert.equal(c2hop6.editor.blocked, true);
	assert.equal(c2hop6.editor.preview.frontConflict.code, 'CHAIN_CYCLE');
	assert.equal(c2hop6.editor.delegatedTo, '#88');
	stF.cancelRoleAction();

	// Mismatched fixed front identity
	const cMis = stF.openRoleAction('assignToRule', 'subA:u5', {ruleId: 'r_mismatch', family: '4'});
	assert.equal(cMis.editor.blocked, true);
	assert.equal(cMis.editor.preview.frontConflict.code, 'IDENTITY_MISMATCH');
	assert.equal(cMis.editor.delegatedTo, '#88');
	stF.cancelRoleAction();
}

// 7. #83 Failover Parity: best_latency with Fss4Health AND Health === null fallback (TTL, epoch, front-chain!)
{
	const ep = Health.makeEpoch({savedRevision: 12, loadedRevision: 12});
	const kvH = {
		fss_data_schema: '2', ss_basic_mode: '7', ss_failover_s4_2: '3', // best_latency
		fss_node_current: '2', fss_node_current_identity: 'subA:u2',
		fss_node_order: '2,8,9,10,11',
		fss_node_2: b64Json(makeNodeBlob(2, {name: 'Sys2'})),
		// #8: fast (15ms) BUT stale!
		fss_node_8: b64Json(makeNodeBlob(8, {name: 'StaleFast8'})),
		// #9: fast (20ms) BUT old epoch!
		fss_node_9: b64Json(makeNodeBlob(9, {name: 'OldEpoch9'})),
		// #10: fast (25ms) BUT cyclic _dialer_proxy self-loop!
		fss_node_10: b64Json(makeNodeBlob(10, {name: 'CyclicFront10', _dialer_proxy: '10'})),
		// #11: valid fresh same-epoch sample (45ms) -> MUST win!
		fss_node_11: b64Json(makeNodeBlob(11, {name: 'ValidFresh11'}))
	};
	const nowMs = 1000000;
	const mkCandSample = (id, ms, overrides) => Health.makeSample(Object.assign({
		sampleId: 'sm_' + id, seq: id, batchId: 'b1', epoch: ep, source: 'webtest',
		uid: 'subA:u' + id, target: 'probe1', family: '4', method: 'http204', protocol: 'vless',
		connectionDigest: 'cd_' + id, chainDigest: 'ch_' + id,
		sampledAt: '2026-12-26T00:00:00Z', monoMs: nowMs - 10000, result: 'ok', latencyMs: ms, layer: 'none'
	}, overrides || {}));

	const healthSamples = [
		mkCandSample(8, 15, {monoMs: nowMs - 950000}), // stale (>= 900s)
		mkCandSample(9, 20, {epoch: Health.makeEpoch({savedRevision: 11, loadedRevision: 11})}), // old generation
		mkCandSample(10, 25),
		mkCandSample(11, 45)
	];
	const candidateMetaByUid = {
		'subA:u8': {protocol: 'vless', connectionDigest: 'cd_8', chainDigest: 'ch_8', sampleSource: 'webtest'},
		'subA:u9': {protocol: 'vless', connectionDigest: 'cd_9', chainDigest: 'ch_9', sampleSource: 'webtest'},
		'subA:u10': {protocol: 'vless', connectionDigest: 'cd_10', chainDigest: 'ch_10', sampleSource: 'webtest'},
		'subA:u11': {protocol: 'vless', connectionDigest: 'cd_11', chainDigest: 'ch_11', sampleSource: 'webtest'}
	};

	const stHealth = Nodes.createNodeLibraryStore({
		edition: 'full', kv: kvH, loadedKv: kvH, epoch: ep, nowMs: nowMs,
		healthSamples: healthSamples, candidateMetaByUid: candidateMetaByUid
	});
	const resHealth = stHealth.getLibraryViewModel().failoverNextCandidate;
	assert.equal(resHealth.engine, 'Fss4Health');
	assert.equal(resHealth.candidateUid, 'subA:u11', 'Fss4Health must pick only fresh valid same-epoch clean-front candidate');
	assert.ok(resHealth.rejected.some(r => r.uid === 'subA:u8' && r.reason === 'STALE_SAMPLE'));
	assert.ok(resHealth.rejected.some(r => r.uid === 'subA:u9' && r.reason === 'OLD_GENERATION'));
	assert.ok(resHealth.rejected.some(r => r.uid === 'subA:u10' && r.reason === 'CHAIN_CYCLE'));

	// Exact parity when Health === null (loaded in VM without window.Fss4Health)!
	const noHealthBox = {window: {}, console, JSON, Object, Array, String, Number, Boolean, Date, RegExp, Math, Error, isFinite, encodeURIComponent, decodeURIComponent, Buffer};
	noHealthBox.window = noHealthBox;
	noHealthBox.globalThis = noHealthBox;
	vm.createContext(noHealthBox);
	vm.runInContext(NODES_SRC, noHealthBox, {filename: 'fss4-nodes.nohealth.js'});
	const NodesNoHealth = noHealthBox.Fss4Nodes;
	const stFallback = NodesNoHealth.createNodeLibraryStore({
		edition: 'full', kv: kvH, loadedKv: kvH, epoch: ep, nowMs: nowMs,
		healthSamples: healthSamples, candidateMetaByUid: candidateMetaByUid
	});
	const resFallback = stFallback.getLibraryViewModel().failoverNextCandidate;
	assert.equal(resFallback.engine, 'fallback');
	assert.equal(resFallback.candidateUid, 'subA:u11', 'fallback must match Fss4Health exactly');
	assert.ok(resFallback.rejected.some(r => r.uid === 'subA:u8' && r.reason === 'STALE_SAMPLE'));
	assert.ok(resFallback.rejected.some(r => r.uid === 'subA:u9' && r.reason === 'OLD_GENERATION'));
	assert.ok(resFallback.rejected.some(r => r.uid === 'subA:u10' && r.reason === 'CHAIN_CYCLE'));
}

// 8. Lossless #106 Share URI Serialization Round-Trip + Eligibility Parity + Privacy Redaction
{
	const kvShare = {
		fss_data_schema: '2', ss_basic_qrcode: '1', ss_basic_dragable: '1',
		fss_node_order: '1,2,3,4,5,6,7,8,9',
		// 1: Xray VLESS + WS + TLS + ALPN + pcs/vcn
		fss_node_1: b64Json(makeNodeBlob(1, {
			name: 'Xray-WS-TLS', xray_prot: 'vless', xray_network: 'ws', xray_network_host: 'cdn.example.invalid',
			xray_network_path: '/ws?ed=2048', xray_network_security: 'tls', xray_network_security_sni: 'sni.example.invalid',
			xray_fingerprint: 'firefox', xray_pcs: 'sha256pin1', xray_vcn: 'vcn.example.invalid',
			xray_network_security_alpn_h2: '1', xray_network_security_alpn_http: '1'
		})),
		// 2: Xray VLESS + gRPC + REALITY
		fss_node_2: b64Json(makeNodeBlob(2, {
			name: 'Xray-GRPC-Reality', xray_prot: 'vless', xray_network: 'grpc', xray_network_path: 'svc-name',
			xray_grpc_authority: 'auth.example.invalid', xray_grpc_mode: 'multi',
			xray_network_security: 'reality', xray_network_security_sni: 'real.example.invalid',
			xray_publickey: 'PUBKEY123', xray_shortid: 'ab12', xray_spiderx: '/sp'
		})),
		// 3: Xray VLESS + xhttp + h3 + allowInsecure
		fss_node_3: b64Json(makeNodeBlob(3, {
			name: 'Xray-XHTTP', xray_prot: 'vless', xray_network: 'xhttp', xray_network_host: 'xh.example.invalid',
			xray_network_path: '/xh', xray_xhttp_mode: 'packet-up', xray_network_security: 'tls',
			xray_network_security_ai: '1', xray_network_security_alpn_h3: '1'
		})),
		// 4: Trojan + WS + tfo + SNI + allowInsecure
		fss_node_4: b64Json(makeNodeBlob(4, {
			name: 'Trojan-WS', type: '5', server: 'tr.example.invalid', port: '443', trojan_uuid: 'trpass123',
			trojan_sni: 'trsni.example.invalid', trojan_ai: '1', trojan_tfo: '1',
			trojan_obfs: 'websocket', trojan_obfshost: 'trhost.example.invalid', trojan_obfsuri: '/trws'
		})),
		// 5: HY2 with port-hopping range 20000-30000 + salamander obfs + insecure + pinSHA256!
		fss_node_5: b64Json(makeNodeBlob(5, {
			name: 'HY2-Range', type: '8', hy2_server: 'hy2.example.invalid', hy2_port: '20000-30000',
			hy2_pass: 'hy2secret', hy2_hop_interval: '30', hy2_obfs: '1', hy2_obfs_pass: 'obfspass',
			hy2_sni: 'hy2sni.example.invalid', hy2_ai: '1', hy2_pcs: 'pinsha256val'
		})),
		// 6: TUIC with full query params
		fss_node_6: b64Json(makeNodeBlob(6, {
			name: 'TUIC-Full', type: '7', tuic_json: b64Json({
				relay: {
					server: 'tuic.example.invalid:8443', uuid: 'tuic-u', password: 'tuic-p',
					skip_cert_verify: true, alpn: ['h3', 'h2'], congestion_control: 'bbr',
					udp_relay_mode: 'native', sni: 'tuicsni.example.invalid', zero_rtt_handshake: true
				}
			})
		})),
		// 7: AnyTLS with sni + insecure
		fss_node_7: b64Json(makeNodeBlob(7, {
			name: 'AnyTLS-Full', type: '9', anytls_server: 'any.example.invalid', anytls_port: '9443',
			anytls_pass: 'anysecret', anytls_sni: 'anysni.example.invalid', anytls_ai: '1'
		})),
		// 8: Unsupported xray_prot='trojan' (eligibility MUST match serializer!)
		fss_node_8: b64Json(makeNodeBlob(8, {name: 'BadXrayProt', xray_prot: 'trojan'})),
		// 9: Incomplete SS node missing password (eligibility MUST match serializer!)
		fss_node_9: b64Json(makeNodeBlob(9, {name: 'IncompleteSS', type: '0', method: 'aes-256-gcm', password: ''}))
	};

	const parsed = Nodes.parseLibraryNodes(kvShare, {edition: 'full'});
	const byLoc = {};
	parsed.nodes.forEach(n => { byLoc[n.locator] = n; });

	// 8a. Xray WS+TLS+ALPN+pcs+vcn
	const u1 = new URL(Nodes.buildStandardShareUri(byLoc[1]).uri);
	assert.equal(u1.searchParams.get('type'), 'ws');
	assert.equal(u1.searchParams.get('host'), 'cdn.example.invalid');
	assert.equal(u1.searchParams.get('path'), '/ws?ed=2048');
	assert.equal(u1.searchParams.get('alpn'), 'h2,http/1.1');
	assert.equal(u1.searchParams.get('pcs'), 'sha256pin1');
	assert.equal(u1.searchParams.get('vcn'), 'vcn.example.invalid');

	// 8b. Xray gRPC+REALITY
	const u2 = new URL(Nodes.buildStandardShareUri(byLoc[2]).uri);
	assert.equal(u2.searchParams.get('type'), 'grpc');
	assert.equal(u2.searchParams.get('serviceName'), 'svc-name');
	assert.equal(u2.searchParams.get('authority'), 'auth.example.invalid');
	assert.equal(u2.searchParams.get('mode'), 'multi');
	assert.equal(u2.searchParams.get('pbk'), 'PUBKEY123');
	assert.equal(u2.searchParams.get('sid'), 'ab12');
	assert.equal(u2.searchParams.get('spx'), '/sp');

	// 8c. Xray xhttp+h3+allowInsecure
	const u3 = new URL(Nodes.buildStandardShareUri(byLoc[3]).uri);
	assert.equal(u3.searchParams.get('type'), 'xhttp');
	assert.equal(u3.searchParams.get('mode'), 'packet-up');
	assert.equal(u3.searchParams.get('alpn'), 'h3');
	assert.equal(u3.searchParams.get('allowInsecure'), '1');

	// 8d. Trojan WS+tfo+allowInsecure
	const u4 = new URL(Nodes.buildStandardShareUri(byLoc[4]).uri);
	assert.equal(u4.searchParams.get('type'), 'ws');
	assert.equal(u4.searchParams.get('host'), 'trhost.example.invalid');
	assert.equal(u4.searchParams.get('path'), '/trws');
	assert.equal(u4.searchParams.get('tfo'), '1');
	assert.equal(u4.searchParams.get('allowInsecure'), '1');

	// 8e. HY2 port range: valid numeric authority port 20000 + mport=20000-30000 + obfs + pinSHA256!
	const u5 = new URL(Nodes.buildStandardShareUri(byLoc[5]).uri);
	assert.equal(u5.port, '20000', 'HY2 authority port must be single valid port, never 20000-30000');
	assert.equal(u5.searchParams.get('mport'), '20000-30000');
	assert.equal(u5.searchParams.get('hop-interval'), '30');
	assert.equal(u5.searchParams.get('obfs'), 'salamander');
	assert.equal(u5.searchParams.get('obfs-password'), 'obfspass');
	assert.equal(u5.searchParams.get('insecure'), '1');
	assert.equal(u5.searchParams.get('pinSHA256'), 'pinsha256val');

	// 8f. TUIC full params
	const u6 = new URL(Nodes.buildStandardShareUri(byLoc[6]).uri);
	assert.equal(u6.searchParams.get('allow_insecure'), '1');
	assert.equal(u6.searchParams.get('alpn'), 'h3,h2');
	assert.equal(u6.searchParams.get('congestion_control'), 'bbr');
	assert.equal(u6.searchParams.get('udp_relay_mode'), 'native');
	assert.equal(u6.searchParams.get('zero_rtt_handshake'), '1');

	// 8g. AnyTLS params
	const u7 = new URL(Nodes.buildStandardShareUri(byLoc[7]).uri);
	assert.equal(u7.searchParams.get('sni'), 'anysni.example.invalid');
	assert.equal(u7.searchParams.get('insecure'), '1');

	// 8h. Unified eligibility parity
	assert.equal(Nodes.checkShareEligibility(byLoc[8], {ss_basic_qrcode: '1'}, {}).allowed, false);
	assert.equal(Nodes.buildStandardShareUri(byLoc[8]).ok, false);
	assert.equal(Nodes.checkShareEligibility(byLoc[9], {ss_basic_qrcode: '1'}, {}).allowed, false);
	assert.equal(Nodes.buildStandardShareUri(byLoc[9]).ok, false);

	// 8i. Privacy: temporary hideName masks failover diff summaryText AND createNewRule default ruleName!
	const stPriv = Nodes.createNodeLibraryStore({edition: 'full', kv: kvShare, loadedKv: kvShare});
	stPriv.setTemporaryHide({hideName: true});
	const diffPriv = stPriv.reorderPersistentOrder(stPriv.getPrefsViewModel().order.savedOrderUids.slice().reverse()).nextFailoverCandidateDiff;
	assert.ok(!diffPriv.summaryText.includes('Xray-WS-TLS') && !diffPriv.summaryText.includes('AnyTLS-Full'),
		'failover diff summaryText must mask raw node names when hideName=true');
	const newRuleEd = stPriv.openRoleAction('createNewRule', 'subA:u1');
	assert.ok(!newRuleEd.editor.params.ruleName.includes('Xray-WS-TLS'),
		'createNewRule default ruleName must mask raw node name when hideName=true');

	// 8j. sanitizeForLog covers https URLs, fss_node_*, ss_subprof_*, authorization, cookie, pbk, sid
	const san = Nodes.sanitizeForLog({
		note: 'fetch https://sub.example.invalid/feed?token=SECRET123 and password="my secret"',
		fss_node_1: 'raw-blob', ss_subprof_a: 'raw-sub', authorization: 'Bearer tok', cookie: 'sid=1', pbk: 'pk1', sid: 's1'
	});
	const sanStr = JSON.stringify(san);
	for (const leak of ['SECRET123', 'my secret', 'raw-blob', 'raw-sub', 'Bearer tok', 'pk1', 'sub.example.invalid']) {
		assert.ok(!sanStr.includes(leak), 'sanitizeForLog leaked: ' + leak);
	}
}

// 9. Display Prefs Pending State: applyDisplayPrefsInSession does NOT overwrite savedPrefs; cancel genuinely reverts!
{
	const kvP = {
		fss_data_schema: '2', ss_basic_row: '15', ss_basic_qrcode: '1',
		ss_basic_dragable: '1', ss_basic_node_cards: '1', ss_basic_tablet: '0', ss_basic_noserver: '0',
		fss_node_order: '2', fss_node_2: b64Json(makeNodeBlob(2))
	};
	const stP = Nodes.createNodeLibraryStore({edition: 'full', kv: kvP, loadedKv: kvP});
	stP.setDisplayPrefDraft('ss_basic_row', '20');
	stP.setDisplayPrefDraft('ss_basic_qrcode', '0');
	const appRes = stP.applyDisplayPrefsInSession();
	assert.equal(appRes.savedPrefsUnchanged, true);
	assert.equal(stP.getPrefsViewModel().prefsSaved.ss_basic_row, '15', 'savedPrefs remains unchanged');
	assert.equal(stP.getPrefsViewModel().prefsEffective.ss_basic_row, '20');
	assert.equal(stP.getLibraryViewModel().qrEnabled, false);
	// Cancel genuinely reverts back to savedPrefs!
	stP.cancelDisplayPrefsDraft();
	assert.equal(stP.getPrefsViewModel().prefsEffective.ss_basic_row, '15');
	assert.equal(stP.getLibraryViewModel().qrEnabled, true);
}

// 11. Round 2 Fix 1: metaPresent=true confirmRoleAction (both mapped subscribed node AND unmapped manual node -> zero false IDENTITY_MISMATCH!)
{
	const kvM = {
		fss_data_schema: '2',
		ss_basic_mode: '7',
		fss_node_order: '2,8,41,42',
		fss_node_current: '2',
		fss_node_current_identity: 'subA:u2',
		ss_basic_shunt_default_node: '2',
		ss_basic_shunt_default_node_identity: 'subA:u2',
		fss_node_2: b64Json(makeNodeBlob(2, {_source: 'subscribe', _profile_id: 'subA', _identity: 'subA:u2', name: 'Sub-2'})),
		fss_node_8: b64Json(makeNodeBlob(8, {_source: 'subscribe', _profile_id: 'subA', _identity: 'subA:u8', name: 'Sub-8'})),
		fss_node_41: b64Json(makeNodeBlob(41, {_source: 'local', _identity: '', name: 'Manual-NoIdent'})),
		fss_node_42: b64Json(makeNodeBlob(42, {_source: 'local', _identity: 'local:u42', name: 'Manual-UnmappedIdent'}))
	};
	const metaM = {
		uidMap: {
			'2': {uid: 'uid-2', source: 'subA', identity: 'subA:u2'},
			'8': {uid: 'uid-8', source: 'subA', identity: 'subA:u8'}
		},
		roleBindings: {
			'sys|system|both': {binding: 'fixed', uid: 'uid-2'},
			'def|fallback|both': {binding: 'fixed', uid: 'uid-2'}
		}
	};
	// Case A: confirm mapped subscribed node 8 -> metaUid='uid-8' matches Fss4Roles n.uid
	const stMapped = Nodes.createNodeLibraryStore({edition: 'full', kv: kvM, loadedKv: kvM, metaRaw: metaM, metaPresent: true});
	stMapped.openRoleAction('setSystem', 'uid-8');
	assert.equal(stMapped.confirmRoleAction().ok, true);
	const vmMapped = stMapped.getLibraryViewModel();
	assert.equal(vmMapped.systemUid, 'uid-8', 'mapped node systemUid valid with metaPresent=true');
	assert.equal(vmMapped.orphanedInvalidPending.length, 0, 'zero orphanedInvalidPending for mapped node');
	const dMapped = stMapped.getDetailViewModel('uid-8');
	assert.ok(dMapped.node.usage.pending.some(e => e.role === 'system' && e.status === 'active'), 'mapped node has active pending system usage');

	// Case B: confirm unmapped manual node 41 (no _identity, synthetic uid 'loc:41') -> uid:null clears stale roleBinding, NO IDENTITY_MISMATCH!
	const stManualNoId = Nodes.createNodeLibraryStore({edition: 'full', kv: kvM, loadedKv: kvM, metaRaw: metaM, metaPresent: true});
	stManualNoId.openRoleAction('setSystem', 'loc:41');
	assert.equal(stManualNoId.confirmRoleAction().ok, true);
	const vmNoId = stManualNoId.getLibraryViewModel();
	assert.equal(vmNoId.systemUid, 'loc:41', 'unmapped manual node without identity has valid systemUid');
	assert.equal(vmNoId.orphanedInvalidPending.length, 0, 'zero orphanedInvalidPending for unmapped manual node');
	const dNoId = stManualNoId.getDetailViewModel('loc:41');
	assert.ok(dNoId.node.usage.pending.some(e => e.role === 'system' && e.status === 'active'), 'unmapped manual node has healthy pending system usage');

	// Case C: confirm unmapped node 42 (has _identity 'local:u42', NOT in uidMap) -> uid:null clears stale roleBinding, NO IDENTITY_MISMATCH!
	const stManualId = Nodes.createNodeLibraryStore({edition: 'full', kv: kvM, loadedKv: kvM, metaRaw: metaM, metaPresent: true});
	stManualId.openRoleAction('setFallback', 'local:u42');
	assert.equal(stManualId.confirmRoleAction().ok, true);
	const vmUnmapId = stManualId.getLibraryViewModel();
	assert.equal(vmUnmapId.orphanedInvalidPending.length, 0, 'zero orphanedInvalidPending for unmapped node with identity');
	const dUnmapId = stManualId.getDetailViewModel('local:u42');
	assert.ok(dUnmapId.node.usage.pending.some(e => e.role === 'fallback' && e.status === 'active'), 'unmapped node has healthy pending fallback usage');
}

// 12. Round 2 Fix 2: Schema 1 precedence over leftover Schema 2 keys, canonical __identity/__dialer_proxy & cross-schema draft push
{
	const kvS1 = {
		fss_data_schema: '1',
		// Leftover Schema 2 keys that MUST be ignored when fss_data_schema === '1'!
		fss_node_order: '99',
		fss_node_99: b64Json(makeNodeBlob(99, {name: 'Leftover-S2'})),
		ss_basic_mode: '7',
		ssconf_basic_node: '1',
		fss_current_node_identity: 'sub1:n1',
		ss_basic_shunt_default_node: '2',
		ss_basic_shunt_default_node_identity: 'sub1:n2',
		ssconf_basic_name_1: 'S1-Alpha',
		ssconf_basic_type_1: '4',
		ssconf_basic_xray_prot_1: 'vless',
		ssconf_basic_server_1: 's1-a.example.invalid',
		ssconf_basic_port_1: '443',
		ssconf_basic_mode_1: '2',
		ssconf_basic__identity_1: 'sub1:n1',
		ssconf_basic__dialer_proxy_1: '2',
		ssconf_basic__dialer_proxy_identity_1: 'sub1:n2',
		ssconf_basic_name_2: 'S1-Front',
		ssconf_basic_type_2: '4',
		ssconf_basic_xray_prot_2: 'vless',
		ssconf_basic_server_2: 's1-f.example.invalid',
		ssconf_basic_port_2: '443',
		ssconf_basic_mode_2: '2',
		ssconf_basic__identity_2: 'sub1:n2'
	};
	assert.equal(Nodes.detectStorageSchema(kvS1), 1, 'explicit fss_data_schema=1 must take precedence over leftover fss_node_*');
	const stS1 = Nodes.createNodeLibraryStore({edition: 'full', kv: kvS1, loadedKv: kvS1});
	const vmS1 = stS1.getLibraryViewModel();
	assert.equal(vmS1.schema, 1);
	assert.equal(vmS1.summary.totalCount, 2, 'only Schema 1 nodes parsed, leftover fss_node_99 ignored');
	assert.equal(vmS1.systemUid, 'sub1:n1');
	const dS1Front = stS1.getDetailViewModel('sub1:n2');
	assert.ok(dS1Front.node.usage.loaded.some(e => e.role === 'front' && e.slot === 'sys|system|both'),
		'Schema 1 canonical ssconf_basic__dialer_proxy_1 recognized as system front');

	// Verify Schema 1 cross-schema draft push clears stale fss_node_current_identity and restores valid systemUid!
	const kvS1Cross = Object.assign({}, kvS1, {fss_node_current_identity: 'stale:s2'});
	const draftPushes = [];
	const fakeDraft = {
		setFieldDraft(k, v, meta) { draftPushes.push({k, v, s: meta && meta.scope}); },
		getDraftCount() { return draftPushes.length; }
	};
	const stS1Cross = Nodes.createNodeLibraryStore({edition: 'full', kv: kvS1Cross, loadedKv: kvS1Cross, draftSession: fakeDraft});
	stS1Cross.openRoleAction('setSystem', 'sub1:n2');
	assert.equal(stS1Cross.confirmRoleAction().ok, true);
	assert.ok(draftPushes.some(p => p.k === 'fss_current_node_identity' && p.v === 'sub1:n2'), 'Schema 1 pushes fss_current_node_identity');
	assert.ok(draftPushes.some(p => p.k === 'fss_node_current_identity' && p.v === 'sub1:n2'), 'Schema 1 also pushes cross-schema fss_node_current_identity');
	assert.equal(stS1Cross.getLibraryViewModel().systemUid, 'sub1:n2', 'cross-schema identity sync restores healthy systemUid');

	// Verify Schema 2 cross-schema draft push for fss_current_node_identity too
	const s2Pushes = [];
	const kvS2Cross = {
		fss_data_schema: '2',
		fss_node_order: '2,8',
		fss_node_current: '2',
		fss_node_current_identity: 'subA:u2',
		fss_current_node_identity: 'stale:s1',
		fss_node_2: b64Json(makeNodeBlob(2, {_identity: 'subA:u2'})),
		fss_node_8: b64Json(makeNodeBlob(8, {_identity: 'subA:u8'}))
	};
	const stS2Cross = Nodes.createNodeLibraryStore({
		edition: 'full', kv: kvS2Cross, loadedKv: kvS2Cross,
		draftSession: { setFieldDraft(k, v, meta) { s2Pushes.push({k, v, s: meta && meta.scope}); }, getDraftCount() { return s2Pushes.length; } }
	});
	stS2Cross.openRoleAction('setSystem', 'subA:u8');
	assert.equal(stS2Cross.confirmRoleAction().ok, true);
	assert.ok(s2Pushes.some(p => p.k === 'fss_current_node_identity' && p.v === 'subA:u8'), 'Schema 2 also pushes cross-schema fss_current_node_identity');
}

// 13. Round 2 Fix 3: Authorization: Bearer <token> & Basic <token> full redaction!
{
	const red1 = Nodes.sanitizeForLog('Authorization: Bearer secret_token_123');
	assert.ok(!red1.includes('secret_token_123'), 'Bearer token must be fully redacted: ' + red1);
	const red2 = Nodes.sanitizeForLog('header Authorization: Basic dXNlcjpzZWNyZXQ=, next=ok');
	assert.ok(!red2.includes('dXNlcjpzZWNyZXQ='), 'Basic token must be fully redacted: ' + red2);
	assert.ok(red2.includes('next=ok'), 'non-secret tail preserved');
	const red3 = Nodes.sanitizeForLog('Bearer standalone_tok_999');
	assert.ok(!red3.includes('standalone_tok_999'), 'standalone Bearer token must be redacted: ' + red3);
}

// 14. Round 2 Fix 5: Lite #89 delete precheck with unrelated Full-only node + legacy fallback (kvFlags.legacySysLoc)!
{
	const kvLiteDel = {
		fss_data_schema: '2',
		ss_basic_mode: '7',
		fss_node_order: '2,8,60',
		fss_node_current: '2',
		fss_node_current_identity: 'subA:u2',
		// Legacy unset fallback -> relies on kvFlags.legacySysLoc in Fss4Refs!
		ss_basic_shunt_default_node: '',
		fss_node_2: b64Json(makeNodeBlob(2, {_source: 'subscribe', _profile_id: 'subA', _identity: 'subA:u2', name: 'Lite-Sys'})),
		fss_node_8: b64Json(makeNodeBlob(8, {_source: 'subscribe', _profile_id: 'subA', _identity: 'subA:u8', name: 'Lite-Unused'})),
		fss_node_60: b64Json(makeNodeBlob(60, {_source: 'local', _identity: 'local:u60', name: 'Lite-AnyTLS', type: '9', anytls_server: 'a.example.invalid', anytls_port: '443', anytls_pass: 'sec'}))
	};
	const digLite = Roles.storageDigestOf(kvLiteDel);
	const evLite = {
		verified: true, bootId: 'b-lite', wanEpoch: 1, runEpoch: 1,
		loadedRevision: Roles.savedRevisionOf(kvLiteDel), kvDigest: digLite
	};
	const epLite = {
		bootId: 'b-lite', wanEpoch: 1, runEpoch: 1,
		savedRevision: Roles.savedRevisionOf(kvLiteDel), loadedRevision: Roles.savedRevisionOf(kvLiteDel),
		resourceDigest: '', capabilityDigest: ''
	};
	const stLiteDel = Nodes.createNodeLibraryStore({
		edition: 'lite', kv: kvLiteDel, loadedKv: kvLiteDel,
		loadedEvidence: evLite, loadedKvDigest: digLite, epoch: epLite
	});
	// Deleting unused node 8 in Lite MUST be allowed (unrelated Full-only node 60 must NOT cause fake REFERENCE_DANGLING)!
	const delUnusedLite = stLiteDel.openDetailEntry('removeOrReplace', 'subA:u8');
	assert.equal(delUnusedLite.precheck.allowed, true, 'deleting unused node in Lite must succeed even when unrelated Full-only node exists');
	assert.equal(delUnusedLite.precheck.blockedByActiveRef, false);

	// Deleting system node 2 with legacy unset fallback MUST report BOTH sys|system|both AND legacy def|fallback|both via kvFlags.legacySysLoc!
	const delSysLegacy = stLiteDel.openDetailEntry('removeOrReplace', 'subA:u2');
	assert.equal(delSysLegacy.precheck.allowed, false);
	assert.ok(delSysLegacy.precheck.impacts.some(i => i.owner === 'def' && i.role === 'fallback'),
		'legacy fallback impact must be included via kvFlags.legacySysLoc');
}

// 15. Round 2 Fix 6: Inherited-IPv6 front cycle when assigning IPv4 to an ipv6_mode=inherit rule!
{
	const kvV6Inh = {
		fss_data_schema: '2',
		ss_basic_mode: '7',
		fss_node_order: '2,8,41',
		fss_node_current: '2',
		fss_node_current_identity: 'subA:u2',
		ss_basic_shunt_default_node: '2',
		ss_basic_shunt_default_node_identity: 'subA:u2',
		ss_basic_shunt_rules: b64Json([
			{
				id: 'inh_v6_cycle', name: 'InheritV6Cycle', enabled: '1',
				target_node_id: '2', target_node_identity: 'subA:u2',
				dialer_node_id: '',
				ipv6_mode: 'inherit',
				ipv6_dialer_node_id: '8', ipv6_dialer_node_identity: 'subA:u8'
			}
		]),
		fss_node_2: b64Json(makeNodeBlob(2, {_identity: 'subA:u2'})),
		fss_node_8: b64Json(makeNodeBlob(8, {_identity: 'subA:u8'})),
		fss_node_41: b64Json(makeNodeBlob(41, {_identity: 'local:u41'}))
	};
	const stV6Inh = Nodes.createNodeLibraryStore({edition: 'full', kv: kvV6Inh, loadedKv: kvV6Inh});
	const edInh = stV6Inh.openRoleAction('assignToRule', 'subA:u8', {ruleId: 'inh_v6_cycle', family: '4'});
	assert.equal(edInh.ok, true);
	assert.equal(edInh.editor.blocked, true, 'assigning IPv4 node 8 to ipv6_mode=inherit rule whose ipv6_dialer_node_id is 8 MUST detect CHAIN_CYCLE');
	assert.equal(edInh.editor.preview.frontConflict.code, 'CHAIN_CYCLE');
	assert.equal(edInh.editor.delegatedTo, '#88');
}

// LTS switching belongs to an explicit role preview. No locator-only optimistic success.
{
	const base = {
		fss_data_schema: '2', fss_node_order: '2,8',
		fss_node_current: '2', fss_node_current_identity: 'subA:u2',
		fss_node_2: b64Json(makeNodeBlob(2)), fss_node_8: b64Json(makeNodeBlob(8)),
		ss_basic_enable: '1', ss_basic_status: '1', ss_basic_mode: '2',
		ss_basic_xray_node_hot_switch: '1', ss_basic_shunt_default_node: '2',
		ss_basic_shunt_default_node_identity: 'subA:u2'
	};
	function preview(kvPatch = {}, evidencePatch = {}, action = 'setSystem', params = {}) {
		const kv = {...base, ...kvPatch};
		const {epoch, evidence} = makeVerifiedEpochAndEvidence(kv);
		const drafts = Drafts.createDraftSession({savedKv: kv});
		const store = Nodes.createNodeLibraryStore({kv, loadedKv: kv, epoch,
			loadedEvidence: {...evidence, ...evidencePatch}, draftSession: drafts});
		store.selectNode('subA:u8');
		assert.equal(drafts.getDraftCount(), 0);
		const p = store.openRoleAction(action, 'subA:u8', params).editor.preview.switchPlan;
		assert.equal(p.writes, 0);
		assert.equal(p.loadedVerified, false);
		assert.equal(p.evidence, 'predicted');
		assert.ok(!JSON.stringify(p).includes('example.invalid'));
		assert.deepEqual(store.getSavedKvSnapshot(), kv);
		if (p.route === 'blocked') assert.equal(store.confirmRoleAction().ok, false);
		store.cancelRoleAction();
		assert.equal(drafts.getDraftCount(), 0);
		return p.route;
	}
	assert.equal(preview(), 'hot');
	assert.equal(preview({ss_basic_enable:'0'}), 'draft');
	assert.equal(preview({ss_basic_xray_node_hot_switch:'0'}), 'light');
	assert.equal(preview({ss_basic_xray_node_hot_switch:'0', ss_basic_proxy_ipv6:'1', ss_basic_proxy_ipv6_outbound:'node'}), 'full');
	assert.equal(preview({}, {wanEpoch:5}), 'review');
	assert.equal(preview({}, {kvDigest:'other'}), 'review');
	assert.equal(preview({}, {verified:false}), 'review');
	assert.equal(preview({ss_basic_mode:'7'}, {}, 'singleNodeSwitch', {singleMode:'2'}), 'full');
	assert.equal(preview({ss_basic_mode:'7'}, {}, 'setSystem'), 'shunt');
	assert.equal(preview({ss_basic_mode:'7', ss_basic_shunt_hot_reload:'0'}, {}, 'setFallback'), 'full');
	assert.equal(preview({ss_basic_mode:'7', ss_basic_shunt_hot_reload:'1'}, {}, 'setFallback'), 'shunt');
	assert.equal(preview({fss_node_8:b64Json(makeNodeBlob(8, {_dialer_proxy:'8'}))}), 'blocked');
	assert.equal(preview({fss_node_8:b64Json(makeNodeBlob(8, {xray_use_json:'1'}))}), 'full');
}

console.log('tests/fss4_nodes.js: all checks passed');

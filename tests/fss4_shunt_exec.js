#!/usr/bin/env node
/* Comprehensive unit + real #106/#108/#88/#107/#109 + real Linux shell
 * ss_fss4_shunt.sh / ss_fss4_txn.sh / ss_fss4_exec.sh parity (default sh,
 * BusyBox ash, BusyBox applets) + all 11 Stage 0 indexed cases + redaction +
 * ASP load-order & ES5 hygiene tests for Issue #124.
 */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MOD_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-shunt-exec.js');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const BUILD_SH = path.join(ROOT, 'build.sh');
const SHUNT_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_shunt.sh');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');
const EXEC_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_exec.sh');
const CHANGE_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_change.sh');

const MOD_SRC = fs.readFileSync(MOD_PATH, 'utf8');
const SE = require(MOD_PATH);
const Routes = require(path.join(ROOT, 'fancyss', 'res', 'fss4-routes.js'));
const Refs = require(path.join(ROOT, 'fancyss', 'res', 'fss4-refs.js'));
const Acl = require(path.join(ROOT, 'fancyss', 'res', 'fss4-acl.js'));
const Txn = require(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'));
const Dualstack = require(path.join(ROOT, 'fancyss', 'res', 'fss4-dualstack.js'));
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));
const Health = require(path.join(ROOT, 'fancyss', 'res', 'fss4-health.js'));

const PW_SEC = 'ShuntExecPass-Secret-9911!';
const UUID_SEC = '11223344-5566-4777-8888-9900aabbccdd';
const SUB_URL_SEC = 'https://sub.secret.invalid/feed?token=tok_shunt_9912';
const GRANT_SEC = 'GrantSecretToken-124-9913';
const SRV_SEC = 'srv-hidden-9914';
const BEARER_SEC = 'Bearer SuperSecretBearerToken9915';

const EPOCH_R12 = {
	bootId: 'B1',
	wanEpoch: 4,
	runEpoch: 7,
	savedRevision: 12,
	loadedRevision: 12,
	resourceDigest: 'rules1',
	capabilityDigest: 'cap1'
};

function stripStringsAndComments(code) {
	return code
		.replace(/\/\*[\s\S]*?\*\//g, '')
		.replace(/\/\/[^\n]*/g, '')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
}

function makeNode(id, extra) {
	return Object.assign({
		_id: String(id),
		type: '4',
		name: 'Node-' + id,
		server: SRV_SEC + '-' + id + '.invalid',
		port: '443',
		password: PW_SEC + '-' + id,
		xray_uuid: UUID_SEC,
		_identity: 'u' + id,
		_source: 'local'
	}, extra || {});
}

function makeKv(schema, nodeOverrides) {
	const ov = nodeOverrides || {};
	const nodes = {
		2: makeNode(2, ov[2]),
		3: makeNode(3, ov[3]),
		8: makeNode(8, ov[8]),
		41: makeNode(41, ov[41])
	};
	const kv = {
		ss_basic_mode: '7',
		ss_basic_dns_plan: '1',
		ss_basic_password: PW_SEC,
		ss_basic_subscription_url: SUB_URL_SEC,
		ss_basic_version_local: '3.6.10',
		ss_basic_shunt_default_node: '2',
		ss_basic_shunt_default_dialer_node: '',
		ss_basic_proxy_ipv6_node: '8',
		ss_basic_proxy_ipv6: '1',
		ss_basic_block_webrtc: '0',
		ss_basic_block_webrtc_action: 'reject'
	};
	if (schema === 2) {
		Object.assign(kv, {
			fss_data_schema: '2',
			fss_node_order: '2,3,8,41',
			fss_node_current: '2',
			fss_node_failover_backup: '8',
			fss_node_next_id: '42'
		});
		for (const k of Object.keys(nodes)) {
			kv['fss_node_' + k] = JSON.stringify(nodes[k]);
		}
	} else {
		Object.assign(kv, {
			ssconf_basic_node: '2',
			ss_failover_s4_3: '8'
		});
		for (const k of Object.keys(nodes)) {
			for (const fk of Object.keys(nodes[k])) {
				kv['ssconf_basic_' + fk + '_' + k] = String(nodes[k][fk]);
			}
		}
	}
	return kv;
}

function makeStore(schema, kv) {
	const k = JSON.parse(JSON.stringify(kv || makeKv(schema || 2)));
	return {
		schema: schema || 2,
		snapshotId: 'R12',
		savedRevision: 12,
		loadedRevision: 12,
		epoch: JSON.parse(JSON.stringify(EPOCH_R12)),
		kv: k,
		loadedKv: JSON.parse(JSON.stringify(k))
	};
}

function defaultTables() {
	const rows4 = [
		{id: 'netflix', domains: ['netflix.invalid'], action: 'proxy', target_node_id: '2', front: '41'},
		{id: 'fixed', domains: ['fixed.invalid'], action: 'proxy', target_node_id: '2', front: 'NONE'},
		{id: 'dir', action: 'direct'},
		{id: 'rej', action: 'reject'}
	];
	const rows6 = [
		{id: 'v6fixed', family: '6', domains: ['v6.invalid'], action: 'proxy', target_node_id: '8', front: '41'}
	];
	const lt = {
		tableId: 'T12',
		entry6: true,
		order4: ['netflix', 'fixed', 'dir', 'rej'],
		order6: ['v6fixed'],
		rows: rows4.concat(rows6)
	};
	const ct = JSON.parse(JSON.stringify(lt));
	ct.tableId = 'T13';
	return {ct, lt};
}

function defaultDnsRecords() {
	const d = {};
	for (const i of [2, 3, 8, 41]) {
		d[SRV_SEC + '-' + i + '.invalid'] = {a: ['203.0.113.' + i]};
	}
	return d;
}

function assertNoSecretLeaks(obj, label) {
	const raw = JSON.stringify(obj);
	for (const m of [PW_SEC, UUID_SEC, SUB_URL_SEC, GRANT_SEC, SRV_SEC, BEARER_SEC]) {
		assert.equal(raw.includes(m), false, `secret marker leaked in ${label}: ${m}`);
	}
}

/* =========================================================================
 * 1. Strict ES5, Zero-Unsafe-DOM/Storage/Legacy & ASP Load-Order Hygiene
 * ========================================================================= */
{
	assert.equal(MOD_SRC.includes('\r\n'), false, 'fss4-shunt-exec.js must use LF line endings');
	assert.equal(MOD_SRC.includes('.innerHTML'), false, 'must NEVER use .innerHTML');
	assert.equal(MOD_SRC.includes('outerHTML'), false, 'must NEVER use outerHTML');
	assert.equal(MOD_SRC.includes('insertAdjacentHTML'), false, 'must NEVER use insertAdjacentHTML');
	assert.equal(MOD_SRC.includes('document.write'), false, 'must NEVER use document.write');
	assert.equal(/\bon(click|change|input)\s*=/.test(MOD_SRC), false, 'must NEVER use inline event handlers');
	assert.equal(/\b(localStorage|sessionStorage|indexedDB)\b/.test(MOD_SRC), false, 'must NEVER touch web storage');
	assert.equal(/\bdummy_script\b/.test(MOD_SRC), false, 'must NEVER invoke dummy_script.sh');
	assert.equal(/\b(push_data|push_data_ws|update_ss)\s*\(/.test(MOD_SRC), false, 'must NEVER call legacy write functions');
	assert.equal(/\bObject\.assign\b/.test(MOD_SRC), false, 'pure ES5: no Object.assign');
	assert.equal(/\bArray\.from\b/.test(MOD_SRC), false, 'pure ES5: no Array.from');
	assert.equal(/\.(startsWith|endsWith|includes|find|findIndex)\s*\(/.test(MOD_SRC), false, 'pure ES5: no ES6 string/array helpers');
	const stripped = stripStringsAndComments(MOD_SRC);
	assert.equal(/\b(let|const|class)\b/.test(stripped), false, 'pure ES5: zero let/const/class');
	assert.equal(/=>/.test(stripped), false, 'pure ES5: zero arrow functions');
	assert.equal(/`/.test(stripped), false, 'pure ES5: zero template literals');
	new vm.Script(MOD_SRC, {filename: 'fss4-shunt-exec.js'});

	/* Browser UMD export check */
	const browserCtx = {window: {}, globalThis: undefined};
	browserCtx.globalThis = browserCtx.window;
	vm.runInNewContext(MOD_SRC, browserCtx);
	assert.ok(browserCtx.window.Fss4ShuntExec && typeof browserCtx.window.Fss4ShuntExec.buildShuntExecPlan === 'function', 'UMD browser export window.Fss4ShuntExec missing');

	/* ASP load order & UTF-8 BOM + LF check */
	const aspBytes = fs.readFileSync(ASP_PATH);
	assert.equal(aspBytes[0] === 0xef && aspBytes[1] === 0xbb && aspBytes[2] === 0xbf, true, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
	const aspText = aspBytes.toString('utf8');
	assert.equal(aspText.includes('\r\n'), false, 'Module_shadowsocks.asp must use LF line endings');
	assert.equal((aspText.match(/src="\/res\/fss4-shunt-exec\.js"/g) || []).length, 1, 'Module_shadowsocks.asp must load fss4-shunt-exec.js exactly once');
	const impIdx = aspText.indexOf('src="/res/fss4-imports.js"');
	const seIdx = aspText.indexOf('src="/res/fss4-shunt-exec.js"');
	const dnsIdx = aspText.indexOf('src="/res/dns_servers.json.js"');
	assert.ok(impIdx > 0 && seIdx > impIdx && dnsIdx > seIdx, 'exact script order: fss4-imports.js < fss4-shunt-exec.js < dns_servers.json.js');

	/* build.sh allowlist & mock-script exclusion check */
	const buildSrc = fs.readFileSync(BUILD_SH, 'utf8');
	assert.ok(/(?:^|[\s|])fss4-shunt-exec\.js(?:\||\))/m.test(buildSrc), 'build.sh must allowlist fss4-shunt-exec.js');
	assert.equal(buildSrc.includes('ss_fss4_shunt.sh|') || buildSrc.includes('|ss_fss4_shunt.sh'), false, 'build.sh must keep ss_fss4_shunt.sh excluded from packages');
}

/* =========================================================================
 * 2. Read-Only 4-List Plan: No-Op (View/Rename/Renumber/Disjoint Order) &
 *    Dual-Stack Shared Front IPv4-Only Change ("只换 Netflix IPv4")
 * ========================================================================= */
{
	/* 2a. Pure view -> no_op, writes: 0 */
	const {ct, lt} = defaultTables();
	const pNoop = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: lt,
		candidateTable: ct,
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pNoop.ok, true);
	assert.equal(pNoop.writes, 0);
	assert.equal(pNoop.hasRuntimeChanges, false);
	assert.equal(pNoop.reloadMode, 'no_op');
	assert.equal(pNoop.reloadScope, 'noop');
	assert.deepEqual(pNoop.added, []);
	assert.deepEqual(pNoop.toReclaim, []);
	assert.deepEqual(pNoop.protectedRestartReasons, []);
	assertNoSecretLeaks(pNoop, 'pNoop');

	/* 2b. Pure node rename -> ZERO runtime rebuilds! */
	const stRen = makeStore(2);
	const n2Ren = JSON.parse(stRen.kv.fss_node_2);
	n2Ren.name = 'Renamed-Cosmetic-Only';
	n2Ren.alias = 'Alias-Only';
	n2Ren.remarks = 'Remark-' + PW_SEC;
	stRen.kv.fss_node_2 = JSON.stringify(n2Ren);
	const pRen = SE.buildShuntExecPlan({
		store: stRen,
		loadedTable: lt,
		candidateTable: ct,
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pRen.ok, true);
	assert.equal(pRen.hasRuntimeChanges, false);
	assert.equal(pRen.reloadMode, 'no_op');
	assert.deepEqual(pRen.added, []);
	assert.deepEqual(pRen.toReclaim, []);
	assertNoSecretLeaks(pRen, 'pRen');

	/* 2c. Node renumber (locator 8 -> 9) with identical #106 UID -> zero outbound rebuild! */
	const kvOrig = makeKv(2);
	const kvRen = makeKv(2);
	const n8 = JSON.parse(kvRen.fss_node_8);
	n8._id = '9';
	delete kvRen.fss_node_8;
	kvRen.fss_node_9 = JSON.stringify(n8);
	kvRen.fss_node_order = '2,3,9,41';
	const tUidL = defaultTables().lt;
	const tUidC = defaultTables().ct;
	for (const tbl of [tUidL, tUidC]) {
		for (const r of tbl.rows) {
			if (r.target_node_id) {
				r.target_node_identity = 'u' + r.target_node_id;
				delete r.target_node_id;
			}
		}
	}
	const pRenum = SE.buildShuntExecPlan({
		store: makeStore(2, kvRen),
		loadedKv: kvOrig,
		loadedTable: tUidL,
		candidateTable: tUidC,
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pRenum.ok, true);
	assert.equal(pRenum.added.filter(x => x.kind === 'outbound').length, 0, 'renumber with same UID must not rebuild outbounds');
	assert.equal(pRenum.toReclaim.filter(x => x.kind === 'outbound').length, 0, 'renumber with same UID must not reclaim outbounds');

	/* 2d. Disjoint order change -> no_op; overlapping order swap -> hot_reload */
	const disjRows = [
		{id: 'a', domains: ['a.invalid'], target_node_id: '2', front: 'NONE'},
		{id: 'b', domains: ['b.invalid'], target_node_id: '8', front: 'NONE'}
	];
	const pDisj = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: {order4: ['a', 'b'], rows: disjRows},
		candidateTable: {order4: ['b', 'a'], rows: JSON.parse(JSON.stringify(disjRows))},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pDisj.ok, true);
	assert.equal(pDisj.hasRuntimeChanges, false);
	assert.equal(pDisj.reloadMode, 'no_op');

	const ovRows = [
		{id: 'a', domains: ['same.invalid'], target_node_id: '2', front: 'NONE'},
		{id: 'b', domains: ['same.invalid'], target_node_id: '8', front: 'NONE'}
	];
	const pOv = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: {order4: ['a', 'b'], rows: ovRows},
		candidateTable: {order4: ['b', 'a'], rows: JSON.parse(JSON.stringify(ovRows))},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pOv.ok, true);
	assert.equal(pOv.hasRuntimeChanges, true);
	assert.equal(pOv.reloadMode, 'hot_reload');
	assert.ok(pOv.added.some(x => x.kind === 'route'));
	assert.ok(pOv.toReclaim.some(x => x.kind === 'route'));

	/* 2e. Flagship: Dual-stack sharing ONE front (u41 + helper) while changing ONLY Netflix IPv4 landing (u2 -> u3)! */
	for (const schema of [1, 2]) {
		const kvH = makeKv(schema, {41: {helper: true}});
		const stH = makeStore(schema, kvH);
		const tbls = defaultTables();
		tbls.ct.rows[0].target_node_id = '3';
		const plan = SE.buildShuntExecPlan({
			store: stH,
			loadedTable: tbls.lt,
			candidateTable: tbls.ct,
			dnsRecords: defaultDnsRecords()
		});
		assert.equal(plan.ok, true, `schema ${schema} plan failed`);
		assert.equal(plan.reloadMode, 'hot_reload');
		assert.equal(plan.reloadScope, 'hot');
		assert.deepEqual(plan.protectedRestartReasons, []);
		assert.equal(plan.hasRuntimeChanges, true);

		const addObs = plan.added.filter(x => x.kind === 'outbound');
		const reuseObs = plan.reused.filter(x => x.kind === 'outbound');
		const reclaimObs = plan.toReclaim.filter(x => x.kind === 'outbound');
		assert.equal(addObs.length, 1, 'only new Netflix IPv4 landing outbound should be added');
		assert.deepEqual(addObs[0].pathUids, ['u41', 'u3']);
		assert.equal(reclaimObs.length, 1, 'only old Netflix IPv4 landing outbound should be reclaimed');
		assert.equal(reclaimObs[0].uid, 'u2');
		assert.equal(reclaimObs[0].remainingRefs, 0);
		assert.equal(reclaimObs[0].requiresLiveAbsenceProof, true);
		assert.equal(reclaimObs[0].diskCleanupBlockedUntilVerified, true);

		/* Shared front u41 MUST be in reused with refs >= 2 and NOT in toReclaim! */
		const sharedFront = reuseObs.find(x => x.uid === 'u41' && x.pathUids.length === 1);
		assert.ok(sharedFront, 'shared front u41 must stay in reused');
		assert.ok(sharedFront.refs >= 2, 'shared front u41 ref count must reflect both IPv4 & IPv6 consumers');
		assert.equal(sharedFront.shared, true);
		assert.equal(reclaimObs.some(x => x.uid === 'u41'), false, 'shared front u41 must NEVER be reclaimed');

		/* IPv6 branch (u41 -> u8) & fixed same-locator (NONE -> u2) stay reused! */
		assert.ok(reuseObs.some(x => x.uid === 'u8' && x.pathUids.join('>') === 'u41>u8'), 'IPv6 branch untouched');
		assert.ok(reuseObs.some(x => x.uid === 'u2' && x.pathUids.join('>') === 'u2'), 'fixed same-locator u2 untouched');

		/* Shared helper u41 stays reused, NEVER reclaimed! */
		assert.ok(plan.reused.some(x => x.kind === 'helper' && x.uid === 'u41'));
		assert.equal(plan.toReclaim.some(x => x.kind === 'helper' && x.uid === 'u41'), false);

		/* u2 server bypass is still needed by fixed role -> stays in reused, NOT reclaimed! */
		assert.equal(plan.toReclaim.filter(x => x.kind === 'exception').length, 0, 'u2 bypass still needed by fixed role');

		assert.ok(plan.untouched.includes('ipv6'));
		assert.ok(plan.untouched.includes('direct'));
		assert.ok(plan.untouched.includes('reject'));
		assert.ok(plan.untouched.includes('sharedFronts'));
		assert.ok(plan.untouched.includes('sharedHelpers'));
		assert.deepEqual(plan.frontIdentities, ['u41']);
		assert.equal(plan.optimizationFlags.batchRestore, false, '#67 batchRestore must default OFF');
		assert.equal(plan.optimizationFlags.defaultsPreserved, true);
		assert.equal(plan.optimizationFlags.defaultsMutated, false);
		assertNoSecretLeaks(plan, 'dualstack_schema_' + schema);
	}
}

/* =========================================================================
 * 3. Execution Verification, Downgrade Reasons, Stale Tag / No-Query /
 *    IPv6-Only Server / Obfs Change & Reclaim Gate
 * ========================================================================= */
{
	/* 3a. Listener change (e.g. dedicated IPv6 inbound added/removed or port change) -> explicit LISTENER_CHANGED */
	const tLis = defaultTables();
	tLis.ct.rows[0].target_node_id = '3';
	tLis.ct.listeners = {port: 1088, tcp: true, udp: true, ipv6: true};
	const pLis = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: tLis.lt,
		candidateTable: tLis.ct,
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pLis.reloadMode, 'protected_rebuild');
	assert.ok(pLis.restartReasonCodes.includes('LISTENER_CHANGED'));

	/* 3b. Missing query capability -> NO_LIVE_QUERY_CAPABILITY, protected, old files untouched, addedBypassRemaining === 0 */
	const tNq = defaultTables();
	tNq.ct.rows[0].target_node_id = '3';
	const pNq = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: tNq.lt,
		candidateTable: tNq.ct,
		capabilities: {liveListQueryable: false},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pNq.reloadMode, 'protected_rebuild');
	assert.ok(pNq.restartReasonCodes.includes('NO_LIVE_QUERY_CAPABILITY'));
	const lcNq = SE.evaluateExecLifecycle(pNq, {requestId: 'U-NQ'});
	assert.equal(lcNq.ok, false);
	assert.equal(lcNq.state, 'protected');
	assert.equal(lcNq.receipt.loadedRevision, null);
	assert.equal(lcNq.receipt.guardState, 'protected');
	assert.equal(lcNq.receipt.evidenceLevel, 'unknown');
	assert.equal(lcNq.reclaim.cleanedDisk.length, 0, 'never clean disk without live query capability');
	assert.equal(lcNq.reclaim.oldFilesPreserved, true);
	assert.equal(lcNq.reclaim.addedBypassRemaining, 0, 'newly added bypass residue must be 0');
	assert.equal(lcNq.receipt.manualRepair.required, true);

	/* 3c. Remove command returned OK, but live readback shows old tag STILL PRESENT -> never delete old disk, rollback new bypass! */
	const tStale = defaultTables();
	tStale.ct.rows[0].target_node_id = '3';
	const pStale = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: tStale.lt,
		candidateTable: tStale.ct,
		dnsRecords: defaultDnsRecords()
	});
	const lcStale = SE.evaluateExecLifecycle(pStale, {requestId: 'U-STALE', fault: 'stale_label'});
	assert.equal(lcStale.ok, false);
	assert.equal(lcStale.state, 'old_running');
	assert.equal(lcStale.reclaim.cleanedDisk.length, 0, 'old files must NOT be deleted when old tag is still live');
	assert.equal(lcStale.reclaim.oldFilesPreserved, true);
	assert.equal(lcStale.reclaim.unreclaimedObjects.length, 1);
	assert.equal(lcStale.reclaim.unreclaimedObjects[0].reason, 'OLD_TAG_STILL_PRESENT');
	assert.equal(lcStale.reclaim.unreclaimedObjects[0].diskPreserved, true);
	assert.equal(lcStale.reclaim.addedBypassRemaining, 0);

	/* Stale label + undo:false -> protected, NEVER reports partial success as pass! */
	const lcStaleProt = SE.evaluateExecLifecycle(pStale, {requestId: 'U-STALE-P', fault: 'stale_label', faultSpec: {undo: false}});
	assert.equal(lcStaleProt.ok, false);
	assert.equal(lcStaleProt.state, 'protected');
	assert.equal(lcStaleProt.receipt.guardState, 'protected');
	assert.equal(lcStaleProt.receipt.loadedRevision, null);
	assert.equal(lcStaleProt.reclaim.cleanedDisk.length, 0);

	/* 3d. IPv6-only server: NO_NODE_A when nodeV4Only=1; e6_* bypass when nodeV4Only=0; explicit IPV6_SERVER_BYPASS_FAILED when bypass fails */
	const kvV6Srv = makeKv(2);
	kvV6Srv.fss_node_6 = JSON.stringify(makeNode(6, {server: '2001:db8::66'}));
	const tV6Srv = {
		lt: {order4: [], rows: []},
		ct: {order4: ['sixonly'], rows: [{id: 'sixonly', domains: ['six.invalid'], action: 'proxy', target_node_id: '6', front: 'NONE'}]}
	};
	const pV6Ok = SE.buildShuntExecPlan({
		store: makeStore(2, kvV6Srv),
		loadedTable: tV6Srv.lt,
		candidateTable: tV6Srv.ct
	});
	assert.equal(pV6Ok.ok, true);
	assert.ok(pV6Ok.ipv6OnlyServerUids.includes('u6'));
	const v6Excs = pV6Ok.added.filter(x => x.kind === 'exception');
	assert.equal(v6Excs.length, 1);
	assert.equal(v6Excs[0].family, 'ipv6');
	assert.ok(v6Excs[0].id.startsWith('e6_'));

	const pV6Fail = SE.buildShuntExecPlan({
		store: makeStore(2, kvV6Srv),
		loadedTable: tV6Srv.lt,
		candidateTable: tV6Srv.ct,
		capabilities: {ipv6Bypass: false}
	});
	assert.equal(pV6Fail.reloadMode, 'protected_rebuild');
	assert.ok(pV6Fail.restartReasonCodes.includes('IPV6_SERVER_BYPASS_FAILED'));
	const lcV6Fail = SE.evaluateExecLifecycle(pV6Fail, {requestId: 'U-V6BP'});
	assert.equal(lcV6Fail.ok, false);
	assert.equal(lcV6Fail.reclaim.addedBypassRemaining, 0);

	/* nodeV4Only=1 on AAAA-only domain -> NO_NODE_A */
	const kvNoA = makeKv(2);
	kvNoA.ss_basic_node_ipv4_only = '1';
	const dnsNoA = defaultDnsRecords();
	dnsNoA[SRV_SEC + '-2.invalid'] = {aaaa: ['2001:db8::2']};
	const pNoA = SE.buildShuntExecPlan({
		store: makeStore(2, kvNoA),
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		dnsRecords: dnsNoA
	});
	assert.equal(pNoA.ok, false);
	assert.equal(pNoA.code, 'NO_NODE_A');

	/* 3e. Obfs / transport parameter change (conservative default protected_rebuild + explicit hot capability + helper obfs change NEVER stays in reused!) */
	const kvObfsLoad = makeKv(2, {41: {helper: true, type: '0', ss_obfs: 'tls', obfs: 'tls-v1'}});
	const kvObfsCand = makeKv(2, {2: {obfs: 'tls-v2', ss_obfs: 'tls', hy2_obfs: 'salamander'}, 41: {helper: true, type: '0', ss_obfs: 'tls', obfs: 'tls-v1'}});
	const pObfsDefault = SE.buildShuntExecPlan({
		store: makeStore(2, kvObfsCand),
		loadedKv: kvObfsLoad,
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pObfsDefault.ok, true);
	assert.ok(pObfsDefault.obfsChangedUids.includes('u2'));
	assert.equal(pObfsDefault.reloadMode, 'protected_rebuild', 'obfs change without explicit obfsHotReload must conservatively trigger protected_rebuild');
	assert.ok(pObfsDefault.restartReasonCodes.includes('OBFS_TRANSPORT_CHANGED'));
	assert.ok(pObfsDefault.added.some(x => x.kind === 'outbound' && x.reason === 'OBFS_TRANSPORT_CHANGED'));

	const pObfsHot = SE.buildShuntExecPlan({
		store: makeStore(2, kvObfsCand),
		loadedKv: kvObfsLoad,
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		capabilities: {obfsHotReload: true, helperHotStart: true},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pObfsHot.ok, true);
	assert.equal(pObfsHot.reloadMode, 'hot_reload');
	assert.ok(pObfsHot.added.some(x => x.kind === 'outbound' && x.reason === 'OBFS_TRANSPORT_CHANGED'));

	/* Helper node obfs/connDigest modification MUST NOT remain in reused under hot_reload! */
	const kvHelpObfsCand = makeKv(2, {41: {helper: true, type: '0', ss_obfs: 'http', obfs: 'http-v2'}});
	const pHelpObfs = SE.buildShuntExecPlan({
		store: makeStore(2, kvHelpObfsCand),
		loadedKv: kvObfsLoad,
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pHelpObfs.ok, true);
	assert.equal(pHelpObfs.reused.some(x => x.kind === 'helper' && x.uid === 'u41'), false, 'modified helper MUST NOT stay in reused');
	assert.ok(pHelpObfs.added.some(x => x.kind === 'helper' && x.uid === 'u41' && x.reason === 'HELPER_OBFS_CHANGED'), 'modified helper must be rebuilt in added');
	assert.ok(pHelpObfs.toReclaim.some(x => x.kind === 'helper' && x.uid === 'u41' && x.reason === 'HELPER_OBFS_CHANGED'), 'old helper must enter toReclaim');
	assert.equal(pHelpObfs.reloadMode, 'protected_rebuild', 'modified helper without helperHotStart must degrade to protected_rebuild');
	assert.ok(pHelpObfs.restartReasonCodes.includes('OBFS_TRANSPORT_CHANGED'));
	assert.ok(pHelpObfs.restartReasonCodes.includes('HELPER_HOT_UNSUPPORTED'));
}

/* =========================================================================
 * 4. Fault Injection Matrix (batchRestore false & true), FSS_FC_GUARD /
 *    FSS_FC_GUARD6, NAT/ACL/Full Restart, Cold vs Hot vs Failover & Fingerprints
 * ========================================================================= */
{
	/* 4a. Test BOTH batchRestore=false (legacy default) AND batchRestore=true across fault points */
	for (const batchOn of [false, true]) {
		const kv = makeKv(2);
		if (batchOn) kv.ss_basic_fw_batch_restore = '1';
		const t = defaultTables();
		t.ct.rows[0].target_node_id = '3';
		const plan = SE.buildShuntExecPlan({
			store: makeStore(2, kv),
			loadedTable: t.lt,
			candidateTable: t.ct,
			changes: [{field: 'ss_basic_shunt_default_node', before: '2', after: '3'}],
			dnsRecords: defaultDnsRecords()
		});
		assert.equal(plan.firewallMode, batchOn ? 'batch' : 'legacy');
		assert.equal(plan.optimizationFlags.batchRestore, batchOn);

		for (const fault of ['table2', 'family2', 'listen_verify_fail', 'stale_label', 'helper_exit']) {
			const lc = SE.evaluateExecLifecycle(plan, {requestId: `U-B${batchOn ? 1 : 0}-${fault}`, fault});
			assert.equal(lc.ok, false, `fault=${fault} batch=${batchOn} must not claim ok`);
			assert.equal(lc.state, 'old_running', `fault=${fault} batch=${batchOn} should rollback to old_running`);
			assert.equal(lc.receipt.loadedRevision, 12);
			assert.equal(lc.receipt.savedRevision, 14);
			assert.equal(lc.receipt.guardState, 'restored');
			assert.equal(lc.guards.ipv4.active, false);
			assert.equal(lc.guards.ipv6.active, false);
			assert.equal(lc.reclaim.addedBypassRemaining, 0);
			assert.equal(Txn.validateReceipt(lc.txnReceipt, null), true, 'wire txnReceipt must pass Fss4Txn.validateReceipt');
		}

		/* family2 + undo:false keeps BOTH FSS_FC_GUARD and FSS_FC_GUARD6 active! */
		const lcFamProt = SE.evaluateExecLifecycle(plan, {requestId: `U-FAM6-P-${batchOn ? 1 : 0}`, fault: 'family2', faultSpec: {undo: false}});
		assert.equal(lcFamProt.state, 'protected');
		assert.equal(lcFamProt.receipt.guardState, 'protected');
		assert.equal(lcFamProt.receipt.txnGuardState, 'active');
		assert.equal(lcFamProt.receipt.loadedRevision, null);
		assert.equal(lcFamProt.guards.ipv4.chain, 'FSS_FC_GUARD');
		assert.equal(lcFamProt.guards.ipv6.chain, 'FSS_FC_GUARD6');
		assert.equal(lcFamProt.guards.ipv4.active, true);
		assert.equal(lcFamProt.guards.ipv6.active, true);
		assert.equal(lcFamProt.guards.releaseGuard, false);
		assert.equal(lcFamProt.receipt.manualRepair.required, true);
		assert.equal(Txn.validateReceipt(lcFamProt.txnReceipt, null), true);
	}

	/* Batch requested without capability -> clean legacy fallback before touching live tables */
	const kvB = makeKv(2);
	kvB.ss_basic_fw_batch_restore = '1';
	const pBFb = SE.buildShuntExecPlan({
		store: makeStore(2, kvB),
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		capabilities: {batchRestore: false},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pBFb.firewallMode, 'legacy');
	assert.equal(pBFb.batchFallback, 'batch_capability_missing');

	/* 4b. ACL partial reload, NAT reload, Full restart */
	const pAcl = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		changes: [{field: 'ss_acl_match_1', before: '', after: 'mac'}],
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pAcl.reloadMode, 'hot_reload');
	assert.equal(pAcl.reloadScope, 'acl_reload');
	assert.ok(pAcl.tablesToCommit.every(x => x === 'acl4' || x === 'acl6'));

	const tNat = defaultTables();
	tNat.ct.nat4 = {redirectRule: 'netflix-nat-change'};
	const pNat = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: tNat.lt,
		candidateTable: tNat.ct,
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pNat.reloadMode, 'hot_reload');
	assert.equal(pNat.reloadScope, 'nat_reload');
	assert.deepEqual(pNat.tablesToCommit, ['nat4']);

	const pFull = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		changes: [{field: 'node.ipv4Only', before: '0', after: '1'}],
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pFull.reloadMode, 'full_restart');
	assert.ok(pFull.restartReasonCodes.includes('NODE_IPV4_ONLY_CHANGE'));
	assert.equal(pFull.interruption.simulated, true);
	assert.equal(pFull.interruption.hardwareMeasured, false);
	assert.ok(pFull.interruption.estimateMs > 0);

	/* 4c. Cold start vs hot reload vs failover normalized output equality (failover requires grant + verified chain!) */
	const byRunner = {};
	for (const runner of ['cold', 'hot', 'failover']) {
		const tR = defaultTables();
		tR.ct.rows[0].target_node_id = '3';
		const planInput = {
			store: makeStore(2),
			loadedTable: tR.lt,
			candidateTable: tR.ct,
			runner,
			dnsRecords: defaultDnsRecords()
		};
		if (runner === 'failover') {
			planInput.grantId = GRANT_SEC;
			planInput.candidateChainVerified = true;
			planInput.verifiedPathDigest = SE.sha256Hex('verified-chain-runner-cmp');
		}
		const pR = SE.buildShuntExecPlan(planInput);
		assert.equal(pR.ok, true, `runner=${runner} failed: ${pR.code}`);
		const lcR = SE.evaluateExecLifecycle(pR, {requestId: 'U-RUN-' + runner});
		assert.equal(lcR.ok, true);
		assert.equal(lcR.state, 'loaded');
		byRunner[runner] = lcR;
	}
	const cmp = SE.compareNormalizedOutputs(byRunner);
	assert.equal(cmp.equal, true, JSON.stringify(cmp.diffs));
	assert.equal(cmp.orderedDiff, 0);
	assert.equal(cmp.dnsDiff, 0);
	assert.equal(cmp.aclDiff, 0);

	/* 4d. Fingerprint match vs runtime drift (port / WAN epoch / PID changed -> invalidates!) */
	const kvFp = makeKv(2);
	kvFp.ss_basic_fp_reuse_xray = '1';
	const pFpBase = SE.buildShuntExecPlan({
		store: makeStore(2, kvFp),
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		dnsRecords: defaultDnsRecords()
	});
	const xraySig = pFpBase.fpReuseReport.xray.sig;
	assert.match(xraySig, /^[0-9a-f]{64}$/);
	const pFpHit = SE.buildShuntExecPlan({
		store: makeStore(2, kvFp),
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		runtime: {
			process: {alive: true, port: 1080, pid: 4242},
			fingerprints: {xray: {sig: xraySig, port: 1080, alive: true, wanEpoch: 4, bootId: 'B1', pid: 4242}}
		},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pFpHit.fpReuseReport.xray.hit, true);
	assert.equal(pFpHit.fpReuseReport.dnsmasq.reason, 'disabled', 'unset fp flags stay disabled');

	/* Port drift with matching sig -> invalidates & forces rebuild! */
	const pFpPortDrift = SE.buildShuntExecPlan({
		store: makeStore(2, kvFp),
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		runtime: {
			process: {alive: true, port: 9999, pid: 4242},
			fingerprints: {xray: {sig: xraySig, port: 1080, alive: true, wanEpoch: 4, bootId: 'B1', pid: 4242}}
		},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pFpPortDrift.fpReuseReport.xray.hit, false);
	assert.equal(pFpPortDrift.fpReuseReport.xray.invalidated, true);
	assert.equal(pFpPortDrift.fpReuseReport.xray.reason, 'runtime_drift');
	assert.ok(pFpPortDrift.restartReasonCodes.includes('FINGERPRINT_RUNTIME_DRIFT'));
	assert.ok(pFpPortDrift.restartReasonCodes.includes('PROCESS_PORT_DRIFT'));
	assert.equal(pFpPortDrift.reloadMode, 'protected_rebuild');

	/* WAN epoch drift with matching sig -> invalidates & forces rebuild! */
	const pFpWanDrift = SE.buildShuntExecPlan({
		store: makeStore(2, kvFp),
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		runtime: {
			process: {alive: true, port: 1080, pid: 4242},
			fingerprints: {xray: {sig: xraySig, port: 1080, alive: true, wanEpoch: 99, bootId: 'B1', pid: 4242}}
		},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pFpWanDrift.fpReuseReport.xray.hit, false);
	assert.equal(pFpWanDrift.fpReuseReport.xray.invalidated, true);
	assert.ok(pFpWanDrift.fpReuseReport.xray.driftReasons.includes('WAN_EPOCH_CHANGED'));
	assert.ok(pFpWanDrift.restartReasonCodes.includes('FINGERPRINT_RUNTIME_DRIFT'));
}

/* =========================================================================
 * 5. Shared Preview, Receipt & Page Linkage (#82, #88, #83, #91) +
 *    Honest Evidence Levels + Complete Redaction
 * ========================================================================= */
{
	const t = defaultTables();
	t.ct.rows[0].target_node_id = '3';
	const preview = SE.buildCommitPreview({
		store: makeStore(2),
		loadedTable: t.lt,
		candidateTable: t.ct,
		dnsRecords: defaultDnsRecords(),
		secrets: [BEARER_SEC]
	});
	assert.equal(preview.ok, true);
	assert.equal(preview.writes, 0);
	assert.ok(Array.isArray(preview.added) && preview.added.length > 0);
	assert.ok(Array.isArray(preview.kept) && preview.kept.length > 0);
	assert.deepEqual(preview.kept, preview.reused);
	assert.ok(Array.isArray(preview.reclaimed) && preview.reclaimed.length > 0);
	assert.ok(Array.isArray(preview.restartReasons));
	assertNoSecretLeaks(preview, 'commitPreview');

	const pvEnv = SE.buildPreviewEnvelope(preview, {grantId: GRANT_SEC, changes: [{field: 'shunt.runner', before: 'hot', after: 'failover'}]});
	assert.equal(pvEnv.v, 1);
	assert.equal(pvEnv.method, 'change.preview');
	assert.equal(pvEnv.data.grantId, '[REDACTED]', 'non-wire envelope must redact grantId');
	assertNoSecretLeaks(pvEnv, 'previewEnvelope');

	/* Honest evidence level: forged loaded with missing readback OR savedRevision !== loadedRevision NEVER passes as loadedVerified! */
	const forgedNoReadback = SE.normalizeReceipt({
		requestId: 'U-FORGED-1', state: 'loaded', savedRevision: 13, loadedRevision: 13,
		bootId: 'B1', wanEpoch: 4, runEpoch: 8,
		components: {config: 'verified', runtime: 'verified'},
		guardState: 'unchanged', rollback: 'not_required', nextAction: 'none', failure: null
	}, {readbackVerified: false});
	assert.equal(forgedNoReadback.loadedVerified, false);
	assert.equal(forgedNoReadback.state, 'unknown');
	assert.equal(forgedNoReadback.loadedRevision, null);
	assert.equal(forgedNoReadback.evidenceLevel, 'unknown');
	assert.equal(forgedNoReadback.nextAction, 'reconcile');

	const forgedRevMismatch = SE.normalizeReceipt({
		requestId: 'U-FORGED-2', state: 'loaded', savedRevision: 14, loadedRevision: 12,
		bootId: 'B1', wanEpoch: 4, runEpoch: 7,
		components: {config: 'verified'}, guardState: 'unchanged', rollback: 'not_required', nextAction: 'none', failure: null
	}, {});
	assert.equal(forgedRevMismatch.loadedVerified, false);
	assert.equal(forgedRevMismatch.state, 'unknown');
	assert.equal(forgedRevMismatch.loadedRevision, null);
	assert.equal(forgedRevMismatch.evidenceLevel, 'unknown');

	/* #83 Failover handoff: rejects missing grant & unverified chain; accepts full verified chain */
	const foNoGrant = SE.buildFailoverHandoff({
		candidate: {uid: 'u8', locator: 8},
		candidateChainVerified: true,
		verifiedPathDigest: 'a'.repeat(32)
	});
	assert.equal(foNoGrant.ok, false);
	assert.equal(foNoGrant.persistAllowed, false);
	assert.equal(foNoGrant.code, 'GRANT_REQUIRED');

	const foUnverified = SE.buildFailoverHandoff({
		grantId: GRANT_SEC,
		candidate: {uid: 'u8', locator: 8, chainOk: false},
		candidateChainVerified: false,
		verifiedPathDigest: ''
	});
	assert.equal(foUnverified.ok, false);
	assert.equal(foUnverified.persistAllowed, false);
	assert.equal(foUnverified.code, 'CANDIDATE_CHAIN_UNVERIFIED');
	assertNoSecretLeaks(foUnverified, 'foUnverified');

	const foOk = SE.buildFailoverHandoff({
		grantId: GRANT_SEC,
		currentSystemLocator: 2, currentSystemUid: 'u2',
		currentBackupLocator: 8, currentBackupUid: 'u8',
		candidate: {uid: 'u8', locator: 8, chainOk: true, frontOk: true},
		candidateChainVerified: true,
		verifiedPathDigest: SE.sha256Hex('verified-chain-u8'),
		followOwners: ['rtc', 'def'],
		fixedRoles: ['fixed_video', 'v6_video'],
		epoch: EPOCH_R12
	});
	assert.equal(foOk.ok, true);
	assert.equal(foOk.persistAllowed, true);
	assert.equal(foOk.chosenLocator, '8');
	assert.equal(foOk.newBackupLocator, '2');
	assert.deepEqual(foOk.untouchedFixedRoles, ['fixed_video', 'v6_video']);
	assert.equal(foOk.changes.length, 7);
	assertNoSecretLeaks(foOk, 'foOk');

	/* #91 Diagnostic projection: predicted (plan) vs loaded (verified receipt) vs unknown (protected) */
	const planDiag = SE.buildDiagnosticProjection(SE.buildShuntExecPlan({
		store: makeStore(2), loadedTable: t.lt, candidateTable: t.ct, dnsRecords: defaultDnsRecords()
	}));
	assert.equal(planDiag.readOnly, true);
	assert.equal(planDiag.writes, 0);
	assert.equal(planDiag.evidenceLevel, 'predicted');
	assert.equal(planDiag.loadedVerified, false);

	const lcDiagOk = SE.evaluateExecLifecycle({store: makeStore(2), loadedTable: t.lt, candidateTable: t.ct, dnsRecords: defaultDnsRecords()}, {requestId: 'U-DIAG-1'});
	const diagLoaded = SE.buildDiagnosticProjection(lcDiagOk);
	assert.equal(diagLoaded.evidenceLevel, 'loaded');
	assert.equal(diagLoaded.loadedVerified, true);
	assert.deepEqual(diagLoaded.frontIdentities, ['u41']);

	/* #88 Dualstack + #82 Drafts real read-only lazy linkage (4-list preview & structured receipt, zero writes!) */
	const dsMgr = Dualstack.createDualstackManager({
		nodes: [
			{locator: 2, uid: 'u2', identity: 'u2', name: 'N2', type: 4},
			{locator: 3, uid: 'u3', identity: 'u3', name: 'N3', type: 4},
			{locator: 8, uid: 'u8', identity: 'u8', name: 'N8', type: 4},
			{locator: 41, uid: 'u41', identity: 'u41', name: 'Front41', type: 4}
		],
		rules: [{id: 'netflix', enabled: 1, preset: 'netflix', target_node_id: '2', dialer_node_id: '41', ipv6_mode: 'node', ipv6_node_id: '8', ipv6_dialer_node_id: '41'}],
		entry6: true,
		routesApi: Routes,
		refsApi: Refs
	});
	dsMgr.openRuleEditor('netflix');
	dsMgr.setEditorIpv4({target_node_id: '3'});
	const dsVm = dsMgr.getViewModel('editor');
	assert.ok(dsVm.editor.runtimePlan.retained.some(o => o.key === 'front:u41'), '#88 dualstack must retain shared front u41');
	assert.ok(dsVm.editor.runtimePlan.shuntExecPlan && dsVm.editor.runtimePlan.shuntExecPlan.available, '#88 must expose lazy Fss4ShuntExec 4-list plan');
	assert.equal(dsVm.editor.runtimePlan.shuntExecPlan.writes, 0);
	assert.ok(Array.isArray(dsVm.editor.runtimePlan.shuntExecPlan.added));
	assert.ok(Array.isArray(dsVm.editor.runtimePlan.shuntExecPlan.reused));
	assert.ok(Array.isArray(dsVm.editor.runtimePlan.shuntExecPlan.toReclaim));
	assert.ok(Array.isArray(dsVm.editor.runtimePlan.shuntExecPlan.protectedRestartReasons));
	assert.ok(dsVm.shuntExecPreview && dsVm.shuntExecPreview.available, '#88 viewmodel must expose shuntExecPreview');
	const dsRec = dsMgr.presentExecReceipt(lcDiagOk.txnReceipt, {
		targetRevision: 12,
		tables: lcDiagOk.tables,
		frontIdentities: ['u41'],
		unreclaimedObjects: [],
		readbackVerified: true
	});
	assert.equal(dsRec.taskId, 'U-DIAG-1');
	assert.equal(dsRec.loadedVerified, true);
	assert.deepEqual(dsRec.frontIdentities, ['u41']);
	assert.equal(dsMgr.getViewModel('dual').shuntExecReceipt.taskId, 'U-DIAG-1');

	/* #82 Drafts real lazy linkage: preview 4-list + structured receipt with taskId/revisions/tables/fronts/unreclaimed/guardState */
	const drSess = Drafts.createDraftSession({
		schema: 2,
		kv: makeKv(2),
		epoch: JSON.parse(JSON.stringify(EPOCH_R12)),
		shuntExecContext: {
			store: makeStore(2),
			loadedTable: t.lt,
			candidateTable: t.ct,
			dnsRecords: defaultDnsRecords()
		}
	});
	const drVm = drSess.getConfirmViewModel('apply');
	assert.ok(drVm.shuntExecPreview && drVm.shuntExecPreview.available, '#82 confirm viewmodel must expose shuntExecPreview');
	assert.equal(drVm.shuntExecPreview.writes, 0);
	assert.ok(drVm.shuntExecPreview.added.length > 0);
	assert.ok(drVm.shuntExecPreview.reused.length > 0);
	assert.ok(drVm.shuntExecPreview.toReclaim.length > 0);
	assert.ok(Array.isArray(drVm.shuntExecPreview.protectedRestartReasons));
	assertNoSecretLeaks(drVm.shuntExecPreview, 'draftsShuntExecPreview');
	const drPresRec = drSess.presentShuntExecReceipt(lcDiagOk.txnReceipt, {
		targetRevision: 12,
		tables: lcDiagOk.tables,
		frontIdentities: ['u41'],
		unreclaimedObjects: [],
		readbackVerified: true
	});
	assert.equal(drPresRec.taskId, 'U-DIAG-1');
	assert.equal(drPresRec.targetRevision, 12);
	assert.equal(drPresRec.loadedRevision, 12);
	assert.deepEqual(drPresRec.frontIdentities, ['u41']);
	assert.equal(drPresRec.guardState, 'unchanged');
	assert.deepEqual(drPresRec.unreclaimedObjects, []);
	assertNoSecretLeaks(drPresRec, 'draftsShuntExecReceipt');

	/* Safe no-op when Fss4ShuntExec is absent in browser context */
	const noSeCtx = {window: {}, globalThis: undefined};
	noSeCtx.globalThis = noSeCtx.window;
	vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-txn.js'), 'utf8'), noSeCtx);
	vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-change.js'), 'utf8'), noSeCtx);
	vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'), 'utf8'), noSeCtx);
	const noSeDraft = noSeCtx.window.Fss4Drafts.createDraftSession({schema: 2, kv: makeKv(2), epoch: EPOCH_R12});
	assert.equal(noSeDraft.getShuntExecPreview(), null, '#82 must safely no-op when Fss4ShuntExec is absent');
	assert.equal(noSeDraft.presentShuntExecReceipt(lcDiagOk.txnReceipt), null);
}

/* =========================================================================
 * 6. All 11 Indexed Stage 0 Cases against #80 R12 Snapshots:
 *    S106-07, 08, 19 | S107-05, 06 | S108-04, 11, 12, 20 | S109-18, 20
 * ========================================================================= */
{
	/* S106-07: System switches 2 -> 8 -> follow moves to 8, fixed 2 stays 2, independent6 41 stays 41 */
	const s10607Rows = [
		{id: 'fol', family: '4', domains: ['fol.invalid'], action: 'proxy', target: 'follow', binding: 'follow', front: 'NONE'},
		{id: 'fix', family: '4', domains: ['fix.invalid'], action: 'proxy', target: '2', binding: 'fixed', front: 'NONE'},
		{id: 'ind6', family: '6', domains: ['v6.invalid'], action: 'proxy', target: '41', binding: 'fixed', front: 'NONE'}
	];
	const kv07Load = makeKv(2);
	const kv07Cand = makeKv(2);
	kv07Cand.fss_node_current = '8';
	const p07 = SE.buildShuntExecPlan({
		store: makeStore(2, kv07Cand),
		loadedKv: kv07Load,
		loadedTable: {entry6: true, order4: ['fol', 'fix'], order6: ['ind6'], rows: s10607Rows},
		candidateTable: {entry6: true, order4: ['fol', 'fix'], order6: ['ind6'], rows: JSON.parse(JSON.stringify(s10607Rows))},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(p07.ok, true);
	const r4ById = Object.fromEntries(p07.normalizedDesired.routes4.map(r => [r.matchKey, r]));
	assert.equal(p07.added.some(x => x.kind === 'route' && x.ruleId === 'fol'), true, 'S106-07: follow moves');
	assert.equal(p07.added.some(x => x.kind === 'route' && x.ruleId === 'fix'), false, 'S106-07: fixed 2 stays');
	assert.equal(p07.normalizedDesired.routes6[0].uid, 'u41', 'S106-07: independent6 stays 41');
	assert.ok(Object.keys(r4ById).length === 2);

	/* S106-08: Front tri-state ("", "NONE", 8) stay distinct and never collapse */
	const kv08 = makeKv(2, {2: {_dialer_proxy: '41'}});
	const r08 = [
		{id: 'f_inh', domains: ['1.invalid'], target_node_id: '2', front: ''},
		{id: 'f_none', domains: ['2.invalid'], target_node_id: '2', front: 'NONE'},
		{id: 'f_fix', domains: ['3.invalid'], target_node_id: '2', front: '8'}
	];
	const p08 = SE.buildShuntExecPlan({
		store: makeStore(2, kv08),
		loadedTable: {order4: [], rows: []},
		candidateTable: {order4: ['f_inh', 'f_none', 'f_fix'], rows: r08},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(p08.ok, true);
	const paths08 = p08.normalizedDesired.routes4.map(r => r.pathUids.join('>'));
	assert.deepEqual(paths08, ['u41>u2', 'u2', 'u8>u2'], 'S106-08: effective paths [41->2, 2, 8->2] must not collapse');
	assert.equal(new Set(p08.normalizedDesired.routes4.map(r => r.tag)).size, 3, 'S106-08: 3 distinct tags');

	/* S106-19: Depth 8 ok, Depth 9 -> CHAIN_DEPTH, Cycle [2,8,2] -> CHAIN_CYCLE */
	for (const [depth, expectOk] of [[8, true], [9, false]]) {
		const kvD = makeKv(2);
		for (let i = 0; i < depth - 1; i++) {
			const nid = 51 + i;
			kvD['fss_node_' + nid] = JSON.stringify(makeNode(nid, {_dialer_proxy: i + 1 < depth - 1 ? String(nid + 1) : ''}));
		}
		const n2d = JSON.parse(kvD.fss_node_2);
		n2d._dialer_proxy = '51';
		kvD.fss_node_2 = JSON.stringify(n2d);
		const pD = SE.buildShuntExecPlan({
			store: makeStore(2, kvD),
			loadedTable: {order4: [], rows: []},
			candidateTable: {order4: ['r'], rows: [{id: 'r', domains: ['chain.invalid'], target_node_id: '2'}]}
		});
		if (expectOk) assert.equal(pD.ok, true, 'S106-19 depth 8 must succeed');
		else {
			assert.equal(pD.ok, false);
			assert.equal(pD.code, 'CHAIN_DEPTH', 'S106-19 depth 9 must fail CHAIN_DEPTH');
		}
	}
	const kvCyc = makeKv(2, {2: {_dialer_proxy: '8'}, 8: {_dialer_proxy: '2'}});
	const pCyc = SE.buildShuntExecPlan({
		store: makeStore(2, kvCyc),
		loadedTable: {order4: [], rows: []},
		candidateTable: {order4: ['r'], rows: [{id: 'r', domains: ['cyc.invalid'], target_node_id: '2'}]}
	});
	assert.equal(pCyc.ok, false);
	assert.equal(pCyc.code, 'CHAIN_CYCLE', 'S106-19 cycle must fail CHAIN_CYCLE');

	/* S107-05 & S107-06: Table2 cut + verified undo -> old_running(12, restored); Table2 cut + undoTable1:unknown -> protected(releaseGuard:false) */
	const t07 = defaultTables();
	t07.ct.rows[0].target_node_id = '3';
	const p107 = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: t07.lt,
		candidateTable: t07.ct,
		changes: [{field: 'ss_basic_shunt_default_node', before: '2', after: '3'}],
		dnsRecords: defaultDnsRecords()
	});
	const s10705 = SE.evaluateExecLifecycle(p107, {requestId: 'U-S107-05', fault: 'table2'});
	assert.equal(s10705.state, 'old_running');
	assert.equal(s10705.receipt.loadedRevision, 12);
	assert.equal(s10705.receipt.guardState, 'restored');
	assert.equal(s10705.guards.releaseGuard, true);

	const s10706 = SE.evaluateExecLifecycle(p107, {requestId: 'U-S107-06', fault: 'table2', faultSpec: {undoTable1: 'unknown'}});
	assert.equal(s10706.state, 'protected');
	assert.equal(s10706.receipt.guardState, 'protected');
	assert.equal(s10706.receipt.loadedRevision, null);
	assert.equal(s10706.guards.releaseGuard, false);

	/* S108-04: ACL overlap (TV:0 before subnet:7 -> first 0) through SE.buildShuntExecPlan + invalid rows (bad mac/mode, missing_ip_mac, HOST_REQUIRED, fallback mode '6') */
	const aclOverlapInput = {
		rows: [
			{index: 1, id: 'tv', match: 'mac', ip: null, mac: '02:00:00:00:00:26', name: 'TV', mode: '0', port: 'all', udp: null, quic: null},
			{index: 2, id: 'sub', match: 'ip', ip: '192.0.2.0/24', mac: null, name: 'Subnet', mode: '7', port: 'all', udp: null, quic: null}
		],
		probes: [Acl.makeProbe({id: 'dev_tv', family: '4', ip: '192.0.2.26', mac: '02:00:00:00:00:26'})],
		mainMode: 7,
		dnsHijack: true
	};
	const pAclOverlap = SE.buildShuntExecPlan({
		store: makeStore(2),
		acl: aclOverlapInput,
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pAclOverlap.ok, true, 'S108-04: valid overlap ACL must pass through buildShuntExecPlan');
	assert.equal(pAclOverlap.aclDecisions[0].effective.mode, 0, 'S108-04: first matching TV:0 preserved over subnet:7 inside buildShuntExecPlan');

	const pAclBad = SE.buildShuntExecPlan({
		store: makeStore(2),
		acl: {rows: [{index: 1, id: 'bad', match: 'mac', mac: 'not-a-mac', ip: null, mode: '99'}], mainMode: 7, dnsHijack: true},
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct
	});
	assert.equal(pAclBad.ok, false);
	assert.equal(pAclBad.code, 'ACL_INVALID', 'S108-04: invalid ACL row fails with ACL_INVALID');

	/* S108-04 missing_ip_mac */
	const pAclMissingIpMac = SE.buildShuntExecPlan({
		store: makeStore(2),
		acl: {rows: [{index: 1, id: 'miss', match: 'ip_mac', ip: null, mac: null, mode: '1', port: 'all'}], mainMode: 7, dnsHijack: true},
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct
	});
	assert.equal(pAclMissingIpMac.ok, false);
	assert.equal(pAclMissingIpMac.code, 'ACL_INVALID', 'S108-04: missing_ip_mac must fail with ACL_INVALID');

	/* Fix #8: HOST_REQUIRED (CIDR on ip_mac) MUST NOT be ignored! */
	const pAclHostReq = SE.buildShuntExecPlan({
		store: makeStore(2),
		acl: {rows: [{index: 1, id: 'cidr_mac', match: 'ip_mac', ip: '192.0.2.0/24', mac: '02:00:00:00:00:26', mode: '1', port: 'all'}], mainMode: 7, dnsHijack: true},
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct
	});
	assert.equal(pAclHostReq.ok, false);
	assert.equal(pAclHostReq.code, 'HOST_REQUIRED', 'Fss4Acl HOST_REQUIRED must reject plan');

	/* Fix #8: Fallback validator (aclApi: null) rejects invalid mode '6' and CIDR on ip_mac! */
	const pAclFbMode6 = SE.buildShuntExecPlan({
		store: makeStore(2),
		acl: {rows: [{index: 1, id: 'm6', match: 'mac', mac: '02:00:00:00:00:26', mode: '6'}]},
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct
	}, {aclApi: null});
	assert.equal(pAclFbMode6.ok, false);
	assert.equal(pAclFbMode6.code, 'ACL_INVALID', 'fallback ACL validator must reject invalid row mode 6');
	const pAclFbCidr = SE.buildShuntExecPlan({
		store: makeStore(2),
		acl: {rows: [{index: 1, id: 'cm', match: 'ip_mac', ip: '192.0.2.0/24', mac: '02:00:00:00:00:26', mode: '1'}]},
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct
	}, {aclApi: null});
	assert.equal(pAclFbCidr.ok, false);
	assert.equal(pAclFbCidr.code, 'HOST_REQUIRED');

	/* S108-11: Preserve direct & reject priority on IPv6 inherit even under policy=override */
	for (const act of ['direct', 'reject']) {
		const kv11 = makeKv(2);
		kv11.ss_basic_proxy_ipv6 = '1';
		kv11.ss_basic_proxy_ipv6_outbound = 'node';
		kv11.ss_basic_proxy_ipv6_node = '8';
		kv11.ss_basic_proxy_ipv6_priority = 'override';
		kv11.ss_basic_shunt_rules = JSON.stringify([
			{id: 'A', enabled: 1, domains: ['a.invalid'], action: act, target_node_id: act.toUpperCase(), ipv6_mode: 'inherit'},
			{id: 'B', enabled: 1, domains: ['b.invalid'], action: 'proxy', target_node_id: '2', ipv6_mode: 'node', ipv6_node_id: '41'}
		]);
		const p11 = SE.buildShuntExecPlan({store: makeStore(2, kv11), dnsRecords: defaultDnsRecords()});
		assert.equal(p11.ok, true);
		const rowA6 = p11.normalizedDesired.routes6.find(r => r.matchKey.includes('a.invalid'));
		assert.equal(rowA6.action, act, `S108-11: IPv6 inherit on ${act} rule must remain ${act}, never override with global6`);
	}

	/* S108-12: entry6=false -> v6 not entered; entry6=true + invalid target -> blocked, zero fallthrough */
	const kv12Off = makeKv(2);
	kv12Off.ss_basic_proxy_ipv6 = '0';
	const p12Off = SE.buildShuntExecPlan({
		store: makeStore(2, kv12Off),
		entry6: false,
		loadedTable: {entry6: false, order4: ['fixed'], rows: [{id: 'fixed', domains: ['fixed.invalid'], action: 'proxy', target_node_id: '2', front: 'NONE'}]},
		candidateTable: {entry6: false, order4: ['fixed'], order6: ['v6fixed'], rows: [
			{id: 'fixed', domains: ['fixed.invalid'], action: 'proxy', target_node_id: '2', front: 'NONE'},
			{id: 'v6fixed', family: '6', domains: ['v6.invalid'], action: 'proxy', target_node_id: '8', front: 'NONE'}
		]},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(p12Off.ok, true);
	assert.equal(p12Off.v6EntryState, 'not_entered');
	assert.equal(p12Off.normalizedDesired.routes6.length, 0);

	const p12Bad = SE.buildShuntExecPlan({
		store: makeStore(2),
		entry6: true,
		candidateTable: {entry6: true, order4: [], order6: ['bad6'], rows: [
			{id: 'bad6', family: '6', domains: ['v6.invalid'], action: 'proxy', target_node_id: '999', front: 'NONE'}
		]}
	});
	assert.equal(p12Bad.ok, false);
	assert.equal(p12Bad.code, 'DANGLING_NODE_REF', 'S108-12: invalid v6 target blocked with zero fallthrough');

	/* S108-20: sameCount + digestChanged invalidates chnroute fingerprint; cold vs partial/hot equal across china & smart */
	for (const dnsPlan of ['1', '2']) {
		const kv20 = makeKv(2);
		kv20.ss_basic_dns_plan = dnsPlan;
		kv20.ss_basic_fp_reuse_chnroute = '1';
		const t20 = defaultTables();
		t20.ct.rows[0].target_node_id = '3';
		const base20 = SE.buildShuntExecPlan({store: makeStore(2, kv20), loadedTable: t20.lt, candidateTable: t20.ct, dnsRecords: defaultDnsRecords()});
		const oldChnSig = base20.fpReuseReport.chnroute.sig;
		const cold20 = SE.buildShuntExecPlan({
			store: makeStore(2, kv20), loadedTable: t20.lt, candidateTable: t20.ct, runner: 'cold',
			sameCount: true, digestChanged: true, runtime: {fingerprints: {chnroute: {sig: oldChnSig}}},
			dnsRecords: defaultDnsRecords()
		});
		const hot20 = SE.buildShuntExecPlan({
			store: makeStore(2, kv20), loadedTable: t20.lt, candidateTable: t20.ct, runner: 'hot',
			sameCount: true, digestChanged: true, runtime: {fingerprints: {chnroute: {sig: oldChnSig}}},
			dnsRecords: defaultDnsRecords()
		});
		assert.equal(cold20.fpReuseReport.chnroute.invalidated, true, 'S108-20: sameCount+digestChanged must invalidate');
		assert.equal(hot20.fpReuseReport.chnroute.invalidated, true);
		const cmp20 = SE.compareNormalizedOutputs({
			cold: SE.evaluateExecLifecycle(cold20, {requestId: 'U-20C-' + dnsPlan}),
			partial: SE.evaluateExecLifecycle(hot20, {requestId: 'U-20H-' + dnsPlan})
		});
		assert.equal(cmp20.equal, true);
		assert.equal(cmp20.orderedDiff, 0);
		assert.equal(cmp20.dnsDiff, 0);
		assert.equal(cmp20.aclDiff, 0);
	}

	/* S109-18: Invoke REAL Fss4Health.selectCandidate + computePostSwitch for all 3 strategies (backup, next/order, latency)! */
	assert.ok(Health && typeof Health.selectCandidate === 'function' && typeof Health.computePostSwitch === 'function', 'Fss4Health required for S109-18');
	const uidToLoc = {u2: 2, u8: 8, u41: 41};
	const nowMs18 = 1790000000000;
	const hMeta = {
		u2: {protocol: 'vless', connectionDigest: 'cd_u2', chainDigest: 'ch_u2', sampleSource: 'webtest', chainOk: true, frontOk: true},
		u8: {protocol: 'vless', connectionDigest: 'cd_u8', chainDigest: 'ch_u8', sampleSource: 'webtest', chainOk: true, frontOk: true},
		u41: {protocol: 'vless', connectionDigest: 'cd_u41', chainDigest: 'ch_u41', sampleSource: 'webtest', chainOk: true, frontOk: true}
	};
	const hRefs = [
		{owner: 'system', family: '4', role: 'system', uid: 'u2', locator: 2, binding: 'system', active: true},
		{owner: 'backup', family: '4', role: 'backup', uid: 'u8', locator: 8, binding: 'backup', active: true},
		{owner: 'follow_role', family: '4', role: 'shunt', uid: 'u2', locator: 2, binding: 'follow', active: true},
		{owner: 'fixed_2', family: '4', role: 'shunt', uid: 'u2', locator: 2, binding: 'fixed', active: true}
	];
	const latSamples = [
		Health.makeSample({uid: 'u8', sampleId: 's_u8', seq: 1, batchId: 'b1', source: 'webtest', family: '4', target: 'https://cp.invalid', method: 'http', protocol: 'vless', connectionDigest: 'cd_u8', chainDigest: 'ch_u8', result: 'ok', latencyMs: 120, sampledAt: new Date(nowMs18 - 2000).toISOString(), monoMs: nowMs18 - 2000, layer: 'transport', epoch: EPOCH_R12}),
		Health.makeSample({uid: 'u41', sampleId: 's_u41', seq: 2, batchId: 'b1', source: 'webtest', family: '4', target: 'https://cp.invalid', method: 'http', protocol: 'vless', connectionDigest: 'cd_u41', chainDigest: 'ch_u41', result: 'ok', latencyMs: 35, sampledAt: new Date(nowMs18 - 1000).toISOString(), monoMs: nowMs18 - 1000, layer: 'transport', epoch: EPOCH_R12})
	];
	const s10918Strategies = [
		{strategy: 'backup', expectCand: 'u8', expectNewBak: 'u2'},
		{strategy: 'next', expectCand: 'u8', expectNewBak: 'u8'},
		{strategy: 'best_latency', expectCand: 'u41', expectNewBak: 'u8'}
	];
	for (const stg of s10918Strategies) {
		const sel = Health.selectCandidate({
			strategy: stg.strategy,
			system: 'u2',
			backup: 'u8',
			order: ['u2', 'u8', 'u41'],
			meta: hMeta,
			candidates: stg.strategy === 'best_latency' ? latSamples : [],
			nowMs: nowMs18,
			epoch: EPOCH_R12,
			periodSec: 60,
			target: 'https://cp.invalid',
			method: 'http',
			family: '4'
		});
		assert.equal(sel.reason, 'OK', `Fss4Health.selectCandidate(${stg.strategy}) failed: ${JSON.stringify(sel)}`);
		assert.equal(sel.candidate, stg.expectCand, `S109-18 ${stg.strategy} chosen candidate mismatch`);
		const post = Health.computePostSwitch({
			strategy: stg.strategy,
			candidate: sel.candidate,
			candidateLocator: uidToLoc[sel.candidate],
			system: 'u2',
			systemLocator: 2,
			backup: 'u8',
			refs: hRefs
		});
		assert.equal(post.newSystem, stg.expectCand);
		assert.equal(post.newBackup, stg.expectNewBak);
		assert.equal(post.partialSwap, false);
		const fixedRefAfter = post.refs.find(r => r.owner === 'fixed_2');
		assert.equal(fixedRefAfter.uid, 'u2', 'S109-18: fixed_2 must remain u2');

		const ho = SE.buildFailoverHandoff({
			grantId: GRANT_SEC,
			currentSystemLocator: 2, currentSystemUid: 'u2',
			currentBackupLocator: 8, currentBackupUid: 'u8',
			nextBackupLocator: uidToLoc[post.newBackup],
			nextBackupUid: post.newBackup,
			candidate: {uid: post.newSystem, locator: uidToLoc[post.newSystem], chainOk: true, frontOk: true},
			candidateChainVerified: true,
			verifiedPathDigest: SE.sha256Hex('s109-18-' + stg.strategy + '-' + post.newSystem),
			followOwners: post.followOwners,
			fixedRoles: ['fixed_2']
		});
		assert.equal(ho.ok, true);
		assert.equal(ho.chosenLocator, String(uidToLoc[stg.expectCand]));
		assert.equal(ho.newBackupLocator, String(uidToLoc[stg.expectNewBak]));
		assert.deepEqual(ho.untouchedFixedRoles, ['fixed_2']);
	}

	/* S109-20: Failover cut matrix: load -> old_running, persist -> old_running, undo -> protected, zero partialSwap */
	const ho20 = SE.buildFailoverHandoff({
		grantId: GRANT_SEC,
		currentSystemLocator: 2, currentSystemUid: 'u2',
		currentBackupLocator: 8, currentBackupUid: 'u8',
		candidate: {uid: 'u8', locator: 8, chainOk: true, frontOk: true},
		candidateChainVerified: true,
		verifiedPathDigest: SE.sha256Hex('s109-20'),
		followOwners: ['rtc', 'def'],
		fixedRoles: ['fixed_2'],
		epoch: EPOCH_R12
	}, {forWire: true});
	const p20 = SE.buildShuntExecPlan({
		store: makeStore(2),
		loadedTable: defaultTables().lt,
		candidateTable: defaultTables().ct,
		changes: ho20.changes,
		grantId: GRANT_SEC,
		candidateChainVerified: true,
		verifiedPathDigest: ho20.verifiedPathDigest,
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(p20.ok, true);
	const r20Load = SE.evaluateExecLifecycle(p20, {requestId: 'U-109-20-L', fault: 'load_fail'});
	const r20Persist = SE.evaluateExecLifecycle(p20, {requestId: 'U-109-20-P', fault: 'mid_write'});
	const r20Undo = SE.evaluateExecLifecycle(p20, {requestId: 'U-109-20-U', fault: 'rollback_fail'});
	assert.equal(r20Load.state, 'old_running');
	assert.equal(r20Persist.state, 'old_running');
	assert.equal(r20Undo.state, 'protected');
	assert.equal(r20Undo.receipt.guardState, 'protected');
}

/* =========================================================================
 * 6b. Round 1 Standards & Spec Regression Suite (ALL 13 Hard Checks!)
 * ========================================================================= */
{
	/* R1-S1: Redaction gaps & ss_subprof_ids preservation */
	const redTree = SE.redactTree({
		ss_subprof_ids: 'p1,p2',
		ss_subprof_1_url: 'https://plain-sub.invalid/feed',
		ss_subprof_1_name: 'Airport-A',
		psk: 'wg-psk-secret-99',
		preSharedKey: 'wg-pre-shared-1',
		pre_shared_key: 'wg-pre-shared-2',
		'pre-shared-key': 'wg-pre-shared-3',
		naive_user: 'alice-naive',
		rss_protocol_param: '12345:secret-param',
		url: 'https://any-plain-site.invalid/path',
		rawUrl: 'https://raw-url.invalid/a',
		subscription: 'my-sub-secret',
		notes: [
			'bare uuid 11223344-5566-4777-8888-9900aabbccdd here',
			'raw url https://plain.example.invalid/no/keywords here',
			'naive+quic://alice:secret@node.invalid:443?k=1',
			'Basic dXNlcjpwYXNzMTIz',
			'ftp://alice:secret@files.invalid/dir',
			'ssh://singleTokenUser@bastion.invalid/home',
			'psk=wgPskInline99 naive_user=bobUser rss_protocol_param=999:pw',
			'{"psk":"jPsk","preSharedKey":"jPre","naive_user":"jNaive","rss_protocol_param":"jRss","url":"https://j.invalid","rawUrl":"https://r.invalid","subscription":"jSub"}'
		]
	});
	assert.equal(redTree.ss_subprof_ids, 'p1,p2', 'ss_subprof_ids MUST NOT be over-redacted');
	assert.equal(redTree.ss_subprof_1_url, '[REDACTED]');
	assert.equal(redTree.ss_subprof_1_name, '[REDACTED]');
	for (const k of ['psk', 'preSharedKey', 'pre_shared_key', 'pre-shared-key', 'naive_user', 'rss_protocol_param', 'url', 'rawUrl', 'subscription']) {
		assert.equal(redTree[k], '[REDACTED]', `key ${k} must be redacted`);
	}
	const notesJoined = redTree.notes.join('\n');
	for (const leak of [
		'11223344-5566-4777-8888-9900aabbccdd', 'plain.example.invalid', 'naive+quic://',
		'dXNlcjpwYXNzMTIz', 'alice', 'singleTokenUser', 'wgPskInline99', 'bobUser', '999:pw',
		'jPsk', 'jPre', 'jNaive', 'jRss', 'j.invalid', 'r.invalid', 'jSub'
	]) {
		assert.equal(notesJoined.includes(leak), false, `redactText leaked: ${leak} in ${notesJoined}`);
	}
	assert.ok(redTree.notes[4].includes('ftp://[REDACTED]@files.invalid/dir'), 'full URI userinfo including username must be redacted');
	assert.ok(redTree.notes[5].includes('ssh://[REDACTED]@bastion.invalid/home'), 'single-token URI userinfo must be redacted');

	/* R1-S2: forWire:true MUST STILL redact changes, epoch, and secrets in both buildPreviewEnvelope & buildFailoverHandoff */
	const wireEnv = SE.buildPreviewEnvelope(SE.buildShuntExecPlan({
		store: makeStore(2), loadedTable: defaultTables().lt, candidateTable: defaultTables().ct, dnsRecords: defaultDnsRecords()
	}), {
		forWire: true,
		grantId: 'G_WIRE_ID_124',
		epoch: Object.assign({}, EPOCH_R12, {secret: 'epoch-secret-leak'}),
		changes: [{field: 'ss_basic_password', before: PW_SEC, after: 'psk=inlineSecret99 https://leak.invalid/x'}]
	});
	assert.equal(wireEnv.data.grantId, 'G_WIRE_ID_124', 'forWire preserves non-secret grantId');
	assert.equal(JSON.stringify(wireEnv).includes('epoch-secret-leak'), false, 'forWire must redact epoch secrets');
	assert.equal(JSON.stringify(wireEnv).includes(PW_SEC), false, 'forWire must redact changes secrets');
	assert.equal(JSON.stringify(wireEnv).includes('inlineSecret99'), false, 'forWire must redact inline psk');
	assert.equal(JSON.stringify(wireEnv).includes('leak.invalid'), false, 'forWire must redact raw URLs');

	const wireHo = SE.buildFailoverHandoff({
		grantId: 'G_WIRE_FO_124',
		currentSystemLocator: 2, currentSystemUid: 'u2',
		currentBackupLocator: 8, currentBackupUid: 'u8',
		candidate: {uid: 'u8', locator: 8, chainOk: true, frontOk: true},
		candidateChainVerified: true,
		verifiedPathDigest: SE.sha256Hex('wire-fo-test'),
		epoch: Object.assign({}, EPOCH_R12, {token: 'ho-epoch-secret-99'})
	}, {forWire: true});
	assert.equal(wireHo.previewRequest.data.grantId, 'G_WIRE_FO_124');
	assert.equal(JSON.stringify(wireHo).includes('ho-epoch-secret-99'), false, 'buildFailoverHandoff forWire must redact everything except non-secret grantId');

	/* R1-S4 & R1-S5: Hardened loadedVerified & FSS_FC_GUARD releaseGuard gates */
	const baseLoadedRec = {
		requestId: 'U-GATE-1', state: 'loaded', savedRevision: 13, loadedRevision: 13,
		bootId: 'B1', wanEpoch: 4, runEpoch: 8,
		components: {config: 'verified', runtime: 'verified'},
		guardState: 'restored', rollback: 'not_required', nextAction: 'none', failure: null
	};
	/* rollback: 'failed' -> loadedVerified MUST be false, releaseGuard MUST be false even if ctx.releaseGuard=true */
	const rGateRbFail = SE.normalizeReceipt(Object.assign({}, baseLoadedRec, {rollback: 'failed'}), {readbackVerified: true, releaseGuard: true});
	assert.equal(rGateRbFail.loadedVerified, false);
	assert.equal(rGateRbFail.releaseGuard, false);
	/* table readback: false -> loadedVerified false, releaseGuard false */
	const rGateTabRb = SE.normalizeReceipt(baseLoadedRec, {tables: [{id: 'nat4', done: true, readback: false}], releaseGuard: true});
	assert.equal(rGateTabRb.loadedVerified, false);
	assert.equal(rGateTabRb.releaseGuard, false);
	/* table done: false -> loadedVerified false, releaseGuard false */
	const rGateTabDone = SE.normalizeReceipt(baseLoadedRec, {tables: [{id: 'nat4', done: false, readback: true}], releaseGuard: true});
	assert.equal(rGateTabDone.loadedVerified, false);
	assert.equal(rGateTabDone.releaseGuard, false);
	/* guardStateOverride: 'protected' -> loadedVerified false, releaseGuard false even if ctx.releaseGuard=true */
	const rGateProt = SE.normalizeReceipt(baseLoadedRec, {guardStateOverride: 'protected', releaseGuard: true});
	assert.equal(rGateProt.loadedVerified, false);
	assert.equal(rGateProt.releaseGuard, false);
	/* unreclaimedObjects non-empty -> loadedVerified false, releaseGuard false */
	const rGateUnrec = SE.normalizeReceipt(baseLoadedRec, {unreclaimedObjects: [{tag: 'proxy_old'}], releaseGuard: true});
	assert.equal(rGateUnrec.loadedVerified, false);
	assert.equal(rGateUnrec.releaseGuard, false);
	/* missing verified readback (components all 'unchanged' with no readbackVerified: true) -> loadedVerified false */
	const rGateNoRb = SE.normalizeReceipt(Object.assign({}, baseLoadedRec, {components: {config: 'unchanged'}}), {releaseGuard: true});
	assert.equal(rGateNoRb.loadedVerified, false);
	assert.equal(rGateNoRb.releaseGuard, false);
	/* old_running with verified rollback -> releaseGuard true; old_running with readbackVerified: false -> releaseGuard false! */
	const oldRunRec = Object.assign({}, baseLoadedRec, {state: 'old_running', savedRevision: 14, loadedRevision: 12, rollback: 'restored', nextAction: 'apply'});
	assert.equal(SE.normalizeReceipt(oldRunRec, {readbackVerified: true, releaseGuard: true}).releaseGuard, true);
	assert.equal(SE.normalizeReceipt(oldRunRec, {readbackVerified: false, releaseGuard: true}).releaseGuard, false);
	assert.equal(SE.normalizeReceipt(Object.assign({}, oldRunRec, {guardState: 'active'}), {readbackVerified: true, releaseGuard: true}).releaseGuard, false);

	/* R1-P4: IPv6 branch & override target precedence */
	const kvV6Prec = makeKv(2);
	kvV6Prec.ss_basic_proxy_ipv6 = '1';
	kvV6Prec.ss_basic_proxy_ipv6_outbound = 'node';
	kvV6Prec.ss_basic_proxy_ipv6_node = '8';
	kvV6Prec.ss_basic_proxy_ipv6_priority = 'override';
	kvV6Prec.ss_basic_shunt_rules = JSON.stringify([
		{id: 'dual_explicit', enabled: 1, domains: ['explicit6.invalid'], action: 'proxy', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'node', ipv6_node_id: '41'},
		{id: 'dual_override', enabled: 1, domains: ['override6.invalid'], action: 'proxy', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'inherit'}
	]);
	const pV6Prec = SE.buildShuntExecPlan({store: makeStore(2, kvV6Prec), dnsRecords: defaultDnsRecords()});
	assert.equal(pV6Prec.ok, true);
	const rExp6 = pV6Prec.normalizedDesired.routes6.find(r => r.matchKey.includes('explicit6.invalid'));
	const rOvr6 = pV6Prec.normalizedDesired.routes6.find(r => r.matchKey.includes('override6.invalid'));
	assert.equal(rExp6.uid, 'u41', 'dual-stack ipv6_mode=node ipv6_node_id=41 must resolve IPv6 to u41, NOT u2');
	assert.equal(rOvr6.uid, 'u8', 'override global6 node=8 must resolve IPv6 inherit rule to u8, NOT u2');

	/* Hidden ipv6_node_id on ipv6_mode=inherit under fallback policy must inherit IPv4 target u2 */
	const kvV6Fb = makeKv(2);
	kvV6Fb.ss_basic_proxy_ipv6 = '1';
	kvV6Fb.ss_basic_proxy_ipv6_priority = 'fallback';
	kvV6Fb.ss_basic_shunt_rules = JSON.stringify([
		{id: 'hidden_col', enabled: 1, domains: ['hidden6.invalid'], action: 'proxy', target_node_id: '2', ipv6_mode: 'inherit', ipv6_node_id: '41'}
	]);
	const pV6Fb = SE.buildShuntExecPlan({store: makeStore(2, kvV6Fb), dnsRecords: defaultDnsRecords()});
	assert.equal(pV6Fb.ok, true);
	const rHid6 = pV6Fb.normalizedDesired.routes6.find(r => r.matchKey.includes('hidden6.invalid'));
	assert.equal(rHid6.uid, 'u2', 'hidden ipv6_node_id under ipv6_mode=inherit + fallback must inherit IPv4 u2');

	/* R1-P5: ss_basic_proxy_ipv6="0" AND caps.entry6=false on KV fallback MUST disable IPv6 entry */
	const kvV6Disabled = makeKv(2);
	kvV6Disabled.ss_basic_proxy_ipv6 = '0';
	kvV6Disabled.ss_basic_shunt_rules = JSON.stringify([
		{id: 'r1', enabled: 1, domains: ['a.invalid'], action: 'proxy', target_node_id: '2', ipv6_mode: 'node', ipv6_node_id: '41'}
	]);
	const pV6OffKv = SE.buildShuntExecPlan({store: makeStore(2, kvV6Disabled), dnsRecords: defaultDnsRecords()});
	assert.equal(pV6OffKv.ok, true);
	assert.equal(pV6OffKv.entry6Enabled, false);
	assert.equal(pV6OffKv.v6EntryState, 'not_entered');
	assert.equal(pV6OffKv.normalizedDesired.routes6.length, 0);

	const kvV6CapOff = makeKv(2);
	kvV6CapOff.ss_basic_proxy_ipv6 = '1';
	kvV6CapOff.ss_basic_shunt_rules = kvV6Disabled.ss_basic_shunt_rules;
	const pV6CapOff = SE.buildShuntExecPlan({store: makeStore(2, kvV6CapOff), capabilities: {entry6: false}, dnsRecords: defaultDnsRecords()});
	assert.equal(pV6CapOff.ok, true);
	assert.equal(pV6CapOff.entry6Enabled, false);
	assert.equal(pV6CapOff.v6EntryState, 'not_entered');
	assert.equal(pV6CapOff.normalizedDesired.routes6.length, 0);

	/* R1-P7: Non-failover rejects failover 6 keys with SCOPE_DENIED; failover requires grant + verified candidate chain! */
	for (const foKey of SE.FAILOVER_WRITE_KEYS) {
		const pDenied = SE.buildShuntExecPlan({
			store: makeStore(2),
			loadedTable: defaultTables().lt,
			candidateTable: defaultTables().ct,
			changes: [{field: foKey, before: '2', after: '8'}]
		});
		assert.equal(pDenied.ok, false, `non-failover must reject ${foKey}`);
		assert.equal(pDenied.code, 'SCOPE_DENIED', `non-failover ${foKey} must return SCOPE_DENIED`);
	}
	const pFoNoGrant = SE.buildShuntExecPlan({
		store: makeStore(2), runner: 'failover',
		loadedTable: defaultTables().lt, candidateTable: defaultTables().ct,
		candidateChainVerified: true, verifiedPathDigest: SE.sha256Hex('d1')
	});
	assert.equal(pFoNoGrant.ok, false);
	assert.equal(pFoNoGrant.code, 'GRANT_REQUIRED');
	const pFoNoChain = SE.buildShuntExecPlan({
		store: makeStore(2), runner: 'failover', grantId: GRANT_SEC,
		loadedTable: defaultTables().lt, candidateTable: defaultTables().ct
	});
	assert.equal(pFoNoChain.ok, false);
	assert.equal(pFoNoChain.code, 'CANDIDATE_CHAIN_UNVERIFIED');
	/* Even a hand-forged pre-built failover plan without failoverAuthorized=true is rejected by evaluateExecLifecycle! */
	const forgedPlan = SE.buildShuntExecPlan({
		store: makeStore(2), loadedTable: defaultTables().lt, candidateTable: defaultTables().ct, dnsRecords: defaultDnsRecords()
	});
	forgedPlan.runner = 'failover';
	forgedPlan.failoverAuthorized = false;
	const lcForgedFo = SE.evaluateExecLifecycle(forgedPlan, {requestId: 'U-FORGED-FO'});
	assert.equal(lcForgedFo.ok, false);
	assert.equal(lcForgedFo.code, 'GRANT_REQUIRED');

	/* R1-P8: Two-phase multi-outbound reclaim (stale_label on 2nd outbound -> cleanedDisk: []), clean reclaim -> oldFilesPreserved: false + helper/exception reclaim! */
	const kvMulti = makeKv(2, {2: {helper: true}});
	const ltMulti = {
		entry6: false,
		order4: ['r1', 'r2'],
		rows: [
			{id: 'r1', domains: ['one.invalid'], action: 'proxy', target_node_id: '2', front: 'NONE'},
			{id: 'r2', domains: ['two.invalid'], action: 'proxy', target_node_id: '8', front: 'NONE'}
		]
	};
	const ctMulti = {
		entry6: false,
		order4: ['r1'],
		rows: [
			{id: 'r1', domains: ['one.invalid'], action: 'proxy', target_node_id: '3', front: 'NONE'}
		]
	};
	const pMulti = SE.buildShuntExecPlan({
		store: makeStore(2, kvMulti), loadedTable: ltMulti, candidateTable: ctMulti, dnsRecords: defaultDnsRecords()
	});
	const rmOutsMulti = pMulti.toReclaim.filter(x => x.kind === 'outbound');
	assert.equal(rmOutsMulti.length, 2, 'must have 2 outbounds to reclaim');
	assert.ok(pMulti.toReclaim.some(x => x.kind === 'helper' && x.uid === 'u2'), 'unreferenced helper u2 enters toReclaim');
	assert.ok(pMulti.toReclaim.some(x => x.kind === 'exception'), 'unreferenced exceptions enter toReclaim');

	/* Inject stale_label specifically on the SECOND outbound -> ZERO disk files deleted! */
	const lcStale2nd = SE.evaluateExecLifecycle(pMulti, {
		requestId: 'U-STALE-2ND', fault: 'stale_label', faultSpec: {staleTag: rmOutsMulti[1].tag}
	});
	assert.equal(lcStale2nd.ok, false);
	assert.equal(lcStale2nd.state, 'old_running');
	assert.deepEqual(lcStale2nd.reclaim.cleanedDisk, [], 'stale_label on 2nd outbound MUST leave cleanedDisk empty');
	assert.equal(lcStale2nd.reclaim.oldFilesPreserved, true);
	assert.equal(lcStale2nd.reclaim.unreclaimedObjects[0].tag, rmOutsMulti[1].tag);

	/* Inject stale_helper & stale_exception -> zero cleanup, oldFilesPreserved=true */
	const lcStaleHelp = SE.evaluateExecLifecycle(pMulti, {requestId: 'U-STALE-H', fault: 'stale_helper'});
	assert.equal(lcStaleHelp.ok, false);
	assert.deepEqual(lcStaleHelp.reclaim.cleanedDisk, []);
	assert.equal(lcStaleHelp.reclaim.oldFilesPreserved, true);
	assert.equal(lcStaleHelp.reclaim.unreclaimedObjects[0].kind, 'helper');

	const lcStaleExc = SE.evaluateExecLifecycle(pMulti, {requestId: 'U-STALE-E', fault: 'stale_exception'});
	assert.equal(lcStaleExc.ok, false);
	assert.deepEqual(lcStaleExc.reclaim.cleanedDisk, []);
	assert.equal(lcStaleExc.reclaim.oldFilesPreserved, true);
	assert.equal(lcStaleExc.reclaim.unreclaimedObjects[0].kind, 'exception');

	/* Clean reclaim succeeds -> oldFilesPreserved MUST be cleared to false, and cleanedDisk + cleanedHelpers + cleanedExceptions populated! */
	const lcClean = SE.evaluateExecLifecycle(pMulti, {requestId: 'U-CLEAN-RECLAIM'});
	assert.equal(lcClean.ok, true);
	assert.equal(lcClean.state, 'loaded');
	assert.equal(lcClean.reclaim.cleanedDisk.length, 2);
	assert.deepEqual(lcClean.reclaim.cleanedHelpers, ['u2']);
	assert.ok(lcClean.reclaim.cleanedExceptions.length >= 2);
	assert.equal(lcClean.reclaim.oldFilesPreserved, false, 'clean reclaim must set oldFilesPreserved=false');
	assert.equal(lcClean.receipt.oldFilesPreserved, false);
}

/* =========================================================================
 * 6c. Round 2 Residual Standards & Spec Edge-Case Regression Suite
 * ========================================================================= */
{
	const r2BaseLoaded = {
		requestId: 'U-R2-1', state: 'loaded', savedRevision: 13, loadedRevision: 13,
		bootId: 'B1', wanEpoch: 4, runEpoch: 8,
		components: {config: 'verified', runtime: 'verified'},
		guardState: 'restored', rollback: 'not_required', nextAction: 'none', failure: null
	};

	/* R2-1: Strict tablesAllVerified — omitted done or readback MUST block loadedVerified & releaseGuard! */
	for (const badTab of [{id: 'nat4', intent: true}, {id: 'nat4', done: true}, {id: 'nat4', readback: true}, {}]) {
		const resTab = SE.normalizeReceipt(r2BaseLoaded, {tables: [badTab], releaseGuard: true, readbackVerified: true});
		assert.equal(resTab.loadedVerified, false, 'incomplete table entry must block loadedVerified: ' + JSON.stringify(badTab));
		assert.equal(resTab.releaseGuard, false, 'incomplete table entry must block releaseGuard: ' + JSON.stringify(badTab));
	}
	const resTabOk = SE.normalizeReceipt(r2BaseLoaded, {tables: [{id: 'nat4', intent: true, done: true, readback: true}], releaseGuard: true, readbackVerified: true});
	assert.equal(resTabOk.loadedVerified, true);
	assert.equal(resTabOk.releaseGuard, true);

	/* R2-2: Strict ctx.guards ipv4/ipv6 active & guardStateOverride allowlist! */
	const resGuardV4 = SE.normalizeReceipt(r2BaseLoaded, {guards: {ipv4: {chain: 'FSS_FC_GUARD', active: true}, ipv6: {chain: 'FSS_FC_GUARD6', active: false}}, releaseGuard: true});
	assert.equal(resGuardV4.loadedVerified, false, 'active ipv4 guard must block loadedVerified');
	assert.equal(resGuardV4.releaseGuard, false, 'active ipv4 guard must block releaseGuard');
	assert.equal(resGuardV4.guardState, 'protected');

	const resGuardV6 = SE.normalizeReceipt(r2BaseLoaded, {guards: {ipv4: {chain: 'FSS_FC_GUARD', active: false}, ipv6: {chain: 'FSS_FC_GUARD6', active: true}}, releaseGuard: true});
	assert.equal(resGuardV6.loadedVerified, false, 'active ipv6 guard must block loadedVerified');
	assert.equal(resGuardV6.releaseGuard, false, 'active ipv6 guard must block releaseGuard');
	assert.equal(resGuardV6.guardState, 'protected');

	const resGuardCustom = SE.normalizeReceipt(r2BaseLoaded, {guardStateOverride: 'held_custom', releaseGuard: true});
	assert.equal(resGuardCustom.loadedVerified, false, 'non-allowlisted guardStateOverride must block loadedVerified');
	assert.equal(resGuardCustom.releaseGuard, false, 'non-allowlisted guardStateOverride must block releaseGuard');

	const resGuardAllow = SE.normalizeReceipt(r2BaseLoaded, {guardStateOverride: 'restored', guards: {ipv4: {active: false}, ipv6: {active: false}}, releaseGuard: true});
	assert.equal(resGuardAllow.loadedVerified, true);
	assert.equal(resGuardAllow.releaseGuard, true);

	/* R2-3: *_json, wg_preshared_key, and JSON-string / Base64 shunt.kvPatch redaction! */
	const r2Red = SE.redactTree({
		xray_json: '{"outbounds":[{"pw":"XrayJsonSec88"}]}',
		v2ray_json: 'V2rayJsonSec88',
		tuic_json: 'TuicJsonSec88',
		naive_json: 'NaiveJsonSec88',
		wg_preshared_key: 'WgPresharedSec88',
		ss_subprof_ids: 'p1,p2'
	});
	assert.equal(r2Red.ss_subprof_ids, 'p1,p2');
	for (const k of ['xray_json', 'v2ray_json', 'tuic_json', 'naive_json', 'wg_preshared_key']) {
		assert.equal(r2Red[k], '[REDACTED]', `${k} must be redacted`);
	}
	const kvPatchJson = JSON.stringify({
		ss_basic_password: 'KvPatchPassSec88',
		wg_preshared_key: 'KvPatchWgPskSec88',
		xray_json: '{"tag":"x","secret":"KvPatchXraySec88"}',
		ss_basic_shunt_default_node: '3'
	});
	const kvPatchB64 = Buffer.from(kvPatchJson, 'utf8').toString('base64');
	const envKvJson = SE.buildPreviewEnvelope(SE.buildShuntExecPlan({
		store: makeStore(2), loadedTable: defaultTables().lt, candidateTable: defaultTables().ct, dnsRecords: defaultDnsRecords()
	}), {
		forWire: true,
		grantId: 'G_R2_WIRE_1',
		changes: [
			{field: 'shunt.kvPatch', after: kvPatchJson},
			{field: 'shunt.kvPatch', after: kvPatchB64}
		]
	});
	const envKvStr = JSON.stringify(envKvJson);
	assert.equal(envKvJson.data.grantId, 'G_R2_WIRE_1');
	for (const leak of ['KvPatchPassSec88', 'KvPatchWgPskSec88', 'KvPatchXraySec88']) {
		assert.equal(envKvStr.includes(leak), false, `shunt.kvPatch leaked ${leak} in buildPreviewEnvelope`);
	}
	assert.equal(JSON.parse(envKvJson.data.changes[0].after).ss_basic_shunt_default_node, '3', 'non-secret key inside JSON shunt.kvPatch preserved');
	assert.equal(JSON.parse(envKvJson.data.changes[1].after).ss_basic_shunt_default_node, '3', 'non-secret key inside B64 shunt.kvPatch preserved');

	/* Plan with xray_json & wg_preshared_key on node + KV leaks zero plaintext */
	const kvR2Node = makeKv(2, {2: {xray_json: '{"pw":"NodeXraySec88"}', wg_preshared_key: 'NodeWgPskSec88'}});
	kvR2Node.wg_preshared_key = 'TopWgPskSec88';
	const pR2Sec = SE.buildShuntExecPlan({
		store: makeStore(2, kvR2Node), loadedTable: defaultTables().lt, candidateTable: defaultTables().ct, dnsRecords: defaultDnsRecords()
	});
	assert.equal(pR2Sec.ok, true);
	for (const leak of ['NodeXraySec88', 'NodeWgPskSec88', 'TopWgPskSec88']) {
		assert.equal(JSON.stringify(pR2Sec).includes(leak), false, `plan leaked ${leak}`);
	}

	/* R2-4: Shared summarizePreviewForUi helper */
	const uiSum = SE.summarizePreviewForUi(SE.buildCommitPreview(pR2Sec));
	assert.equal(uiSum.available, true);
	assert.equal(uiSum.ok, true);
	assert.equal(uiSum.writes, 0);
	assert.ok(Array.isArray(uiSum.added) && Array.isArray(uiSum.reused) && Array.isArray(uiSum.toReclaim) && Array.isArray(uiSum.protectedRestartReasons));

	/* R2-5: #88 Dualstack bridge — follow, UID-only rule, policy6:'override', and ipv6_mode:'inherit' preserving IPv4 fixed front u41! */
	const dsNodesR2 = [
		{locator: 2, uid: 'u2', identity: 'u2', name: 'N2', type: 4},
		{locator: 3, uid: 'u3', identity: 'u3', name: 'N3', type: 4},
		{locator: 8, uid: 'u8', identity: 'u8', name: 'Sys8', type: 4},
		{locator: 41, uid: 'u41', identity: 'u41', name: 'Front41', type: 4}
	];
	const r2LoadedEv = {
		verified: true, readback: true, epoch: EPOCH_R12,
		savedRevision: 12, loadedRevision: 12, bootId: 'B1', wanEpoch: 4, runEpoch: 7
	};
	const dsMgrOverride = Dualstack.createDualstackManager({
		schema: 2,
		kv: {fss_data_schema: '2', fss_node_current: '8', fss_node_current_identity: 'u8'},
		systemRef: {locator: 8, uid: 'u8', identity: 'u8'},
		nodes: dsNodesR2,
		epoch: EPOCH_R12,
		loadedEvidence: r2LoadedEv,
		rules: [
			{id: 'r_fol', enabled: 1, preset: 'openai', action: 'follow', ipv6_mode: 'follow'},
			{id: 'r_uid', enabled: 1, preset: 'netflix', action: 'proxy', target_node_id: '', target_node_uid: 'u3', dialer_node_id: '', dialer_node_uid: 'u41', front4Mode: 'fixed', ipv6_mode: 'inherit'}
		],
		entry6: true,
		policy6: 'override',
		global6: {mode: 'node', locator: 8, targetUid: 'u8', identity: 'u8'},
		routesApi: Routes,
		refsApi: Refs
	});
	const dsPlanOvr = dsMgrOverride.getRuntimeChangePlan();
	assert.ok(dsPlanOvr.shuntExecPlan && dsPlanOvr.shuntExecPlan.ok === true, '#88 bridge with follow + UID-only + policy6:override must succeed without DANGLING_NODE_REF: ' + JSON.stringify(dsPlanOvr.shuntExecPlan));
	assert.ok(dsPlanOvr.shuntExecPlan.reused.some(x => x.kind === 'outbound' && x.uid === 'u8'), '#88 bridge follow & override IPv6 must resolve to system/global6 u8');
	assert.ok(dsPlanOvr.shuntExecPlan.reused.some(x => x.kind === 'outbound' && x.uid === 'u3' && x.pathUids.join('>') === 'u41>u3'), '#88 bridge UID-only rule must resolve u41>u3');

	/* #88 bridge with ipv6_mode:'inherit' & IPv4 fixed front u41 MUST share front u41 across v4 & v6 (refs >= 2)! */
	const dsMgrInhFront = Dualstack.createDualstackManager({
		schema: 2,
		kv: {fss_data_schema: '2', fss_node_current: '8', fss_node_current_identity: 'u8'},
		systemRef: {locator: 8, uid: 'u8', identity: 'u8'},
		nodes: dsNodesR2,
		epoch: EPOCH_R12,
		loadedEvidence: r2LoadedEv,
		rules: [
			{id: 'r_inh', enabled: 1, preset: 'netflix', action: 'proxy', target_node_id: '2', dialer_node_id: '41', front4Mode: 'fixed', ipv6_mode: 'inherit'}
		],
		entry6: true,
		policy6: 'fallback',
		routesApi: Routes,
		refsApi: Refs
	});
	const dsPlanInh = dsMgrInhFront.getRuntimeChangePlan();
	assert.ok(dsPlanInh.shuntExecPlan && dsPlanInh.shuntExecPlan.ok === true, '#88 bridge ipv6_mode=inherit must succeed');
	assert.ok(dsPlanInh.shuntExecPlan.frontIdentities.includes('u41'), '#88 bridge ipv6_mode=inherit must keep front u41');
	const u41Shared = dsPlanInh.shuntExecPlan.reused.find(x => x.kind === 'outbound' && x.uid === 'u41' && x.pathUids.length === 1);
	assert.ok(u41Shared, '#88 bridge must reuse front u41');
	/* Both v4 & v6 inherit u41 -> u2; wait: identical tag u41>u2 is referenced by 2 routes (v4 + v6), so u41>u2 has refs >= 2! */
	const u41u2Out = dsPlanInh.shuntExecPlan.reused.find(x => x.kind === 'outbound' && x.pathUids.join('>') === 'u41>u2');
	assert.ok(u41u2Out && u41u2Out.refs >= 2 && u41u2Out.shared === true, '#88 bridge ipv6_mode=inherit must inherit IPv4 fixed front u41 on IPv6 so u41>u2 has refs >= 2');

	/* R2-6: normalizeRouteRow follow modes & hidden ipv6_dialer_node_id guard on ipv6_mode:'inherit'! */
	const kvSys8 = makeKv(2);
	kvSys8.fss_node_current = '8';
	const pR2Row = SE.buildShuntExecPlan({
		store: makeStore(2, kvSys8),
		loadedTable: {entry6: true, order4: [], order6: [], rows: []},
		candidateTable: {
			entry6: true,
			order4: ['v4fol'],
			order6: ['v6fol', 'v6inh_front'],
			rows: [
				{id: 'v4fol', family: '4', domains: ['v4fol.invalid'], action: 'follow', target_node_id: '2', front: 'NONE'},
				{id: 'v6fol', family: '6', domains: ['v6fol.invalid'], ipv6_mode: 'follow', ipv6_node_id: '41', target_node_id: '2', front6Mode: 'none'},
				{id: 'v6inh_front', family: '6', domains: ['v6inh.invalid'], action: 'proxy', target_node_id: '2', ipv6_mode: 'inherit', ipv6_dialer_node_id: '8', dialer_node_id: '41'}
			]
		},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pR2Row.ok, true, 'R2-6 plan must succeed: ' + pR2Row.code);
	const rV4Fol = pR2Row.normalizedDesired.routes4.find(r => r.matchKey.includes('v4fol.invalid'));
	const rV6Fol = pR2Row.normalizedDesired.routes6.find(r => r.matchKey.includes('v6fol.invalid'));
	const rV6InhF = pR2Row.normalizedDesired.routes6.find(r => r.matchKey.includes('v6inh.invalid'));
	assert.equal(rV4Fol.uid, 'u8', 'action:follow must resolve to system node u8, NOT target_node_id u2');
	assert.equal(rV6Fol.uid, 'u8', 'ipv6_mode:follow must resolve to system node u8, NOT hidden ipv6_node_id u41 or IPv4 u2');
	assert.deepEqual(rV6InhF.pathUids, ['u41', 'u2'], 'ipv6_mode:inherit must inherit IPv4 dialer u41 and NEVER leak hidden ipv6_dialer_node_id u8');

	/* R3-1: #88 bridge policy6:'override' + global6.mode:'follow' + ipv6_mode:'inherit' MUST NOT override (preserves ['u41','u2'] & shared front refs >= 2)! */
	const dsMgrOvrFollow = Dualstack.createDualstackManager({
		schema: 2,
		kv: {fss_data_schema: '2', fss_node_current: '8', fss_node_current_identity: 'u8'},
		systemRef: {locator: 8, uid: 'u8', identity: 'u8'},
		nodes: dsNodesR2,
		epoch: EPOCH_R12,
		loadedEvidence: r2LoadedEv,
		rules: [
			{id: 'r_inh_ovrf', enabled: 1, preset: 'netflix', action: 'proxy', target_node_id: '2', dialer_node_id: '41', front4Mode: 'fixed', ipv6_mode: 'inherit'}
		],
		entry6: true,
		policy6: 'override',
		global6: {mode: 'follow'},
		routesApi: Routes,
		refsApi: Refs
	});
	const dsPlanOvrFollow = dsMgrOvrFollow.getRuntimeChangePlan();
	assert.ok(dsPlanOvrFollow.shuntExecPlan && dsPlanOvrFollow.shuntExecPlan.ok === true, '#88 bridge policy6:override + global6:follow must succeed');
	const u41u2OvrF = dsPlanOvrFollow.shuntExecPlan.reused.find(x => x.kind === 'outbound' && x.pathUids.join('>') === 'u41>u2');
	assert.ok(u41u2OvrF && u41u2OvrF.refs >= 2 && u41u2OvrF.shared === true, '#108: policy6:override + global6.mode:follow must NOT override ipv6_mode:inherit; preserves [u41,u2] with refs >= 2');
	assert.equal(dsPlanOvrFollow.shuntExecPlan.reused.some(x => x.kind === 'outbound' && x.uid === 'u8'), false, 'global6.mode:follow must NOT redirect ipv6_mode:inherit to system u8');

	/* R3-2: normalizeRouteRow ipv6_mode:'inherit' with action:'direct' (+ hidden target_node_id:'2') and action:'reject' resolves cleanly without leaking target_node_id! */
	const pR3InhAct = SE.buildShuntExecPlan({
		store: makeStore(2, kvSys8),
		loadedTable: {entry6: true, order4: [], order6: [], rows: []},
		candidateTable: {
			entry6: true,
			order4: [],
			order6: ['v6dir', 'v6rej'],
			rows: [
				{id: 'v6dir', family: '6', domains: ['v6dir.invalid'], action: 'direct', target_node_id: '2', ipv6_mode: 'inherit'},
				{id: 'v6rej', family: '6', domains: ['v6rej.invalid'], action: 'reject', ipv6_mode: 'inherit'}
			]
		},
		dnsRecords: defaultDnsRecords()
	});
	assert.equal(pR3InhAct.ok, true, 'R3-2 plan must succeed: ' + pR3InhAct.code);
	const rV6Dir = pR3InhAct.normalizedDesired.routes6.find(r => r.matchKey.includes('v6dir.invalid'));
	const rV6Rej = pR3InhAct.normalizedDesired.routes6.find(r => r.matchKey.includes('v6rej.invalid'));
	assert.equal(rV6Dir.action, 'direct', 'ipv6_mode:inherit + action:direct must resolve to direct with zero leak of hidden target_node_id:2');
	assert.equal(rV6Dir.tag, 'direct');
	assert.equal(rV6Rej.action, 'reject', 'ipv6_mode:inherit + action:reject must resolve to reject');
	assert.equal(rV6Rej.tag, 'reject');
}

/* =========================================================================
 * 7. Real Linux Shell Parity against ss_fss4_shunt.sh + ss_fss4_txn.sh +
 *    ss_fss4_exec.sh across Default sh / BusyBox ash / BusyBox Applets!
 * ========================================================================= */
function runRealShellParity() {
	if (process.platform === 'win32') return;
	const useApplets = process.env.FSS4_BUSYBOX_APPLETS === '1';
	const useBusybox = process.env.FSS4_SHUNT_EXEC_JS_BUSYBOX === '1' || useApplets;
	const busybox = process.env.FSS_TEST_BUSYBOX || '/usr/bin/busybox';
	if (useBusybox && !fs.existsSync(busybox)) {
		throw new Error('BusyBox binary missing: ' + busybox);
	}
	const jqBin = process.env.FSS4_JQ_BIN || '/usr/bin/jq';
	const shaBin = process.env.FSS4_SHA256SUM_BIN || '/usr/bin/sha256sum';
	const shellPrefix = useBusybox ? [busybox, 'ash'] : ['sh'];

	const SPY_NAMES = [
		'dbus', 'dummy_script.sh', 'service', 'rc_service', 'systemctl',
		'iptables', 'iptables-restore', 'ip6tables', 'ip6tables-restore',
		'nft', 'ip', 'ipset', 'logger', 'ssconfig.sh', 'xray', 'xapi-tool'
	];
	const APPLET_NAMES = [
		'sha256sum', 'awk', 'mktemp', 'cat', 'chmod', 'rm', 'mkdir', 'cp', 'mv',
		'stat', 'sync', 'flock', 'sleep', 'head', 'df'
	];

	function createSandbox(tag, storeDoc, scopeDoc) {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-se-' + tag + '-'));
		fs.chmodSync(dir, 0o700);
		const storeFile = path.join(dir, 'store.json');
		const scopeFile = path.join(dir, 'scope.json');
		const txnDir = path.join(dir, 'txn-v1');
		const lockDir = path.join(dir, 'lock');
		const scratch = path.join(dir, 'scratch');
		const opFile = path.join(dir, 'operator.json');
		const spyBin = path.join(dir, 'bin_spy');
		const spyLog = path.join(dir, 'spies.log');
		fs.mkdirSync(lockDir, {mode: 0o700});
		fs.mkdirSync(scratch, {mode: 0o700});
		fs.mkdirSync(spyBin, {mode: 0o700});
		fs.writeFileSync(opFile, '{"operatorId":"op-se124"}\n', {mode: 0o600});
		fs.writeFileSync(spyLog, '');

		for (const name of SPY_NAMES) {
			const sp = path.join(spyBin, name);
			fs.writeFileSync(sp, `#!/bin/sh\nprintf "%s %s\\n" "${name}" "$*" >> "${spyLog}"\nexit 99\n`, {mode: 0o755});
		}
		const pathParts = [spyBin];
		if (useApplets) {
			const appDir = path.join(dir, 'bin_applets');
			fs.mkdirSync(appDir, {mode: 0o700});
			const listed = new Set(spawnSync(busybox, ['--list'], {encoding: 'utf8'}).stdout.split(/\s+/));
			for (const a of APPLET_NAMES) {
				if (listed.has(a)) fs.symlinkSync(busybox, path.join(appDir, a));
			}
			pathParts.push(appDir);
		}
		pathParts.push('/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin');

		const env = {
			PATH: pathParts.join(':'),
			LC_ALL: 'C',
			TMPDIR: scratch,
			FSS4_JQ_BIN: jqBin,
			FSS4_SHA256SUM_BIN: useApplets ? path.join(dir, 'bin_applets', 'sha256sum') : shaBin,
			FSS4_MOCK_STORE_FILE: storeFile,
			FSS4_MOCK_SCOPE_STATE_FILE: scopeFile,
			FSS4_TXN_DIR: txnDir,
			FSS4_LOCK_FILE: path.join(lockDir, 'fss4.writer'),
			FSS4_OPERATOR_FILE: opFile,
			FSS4_PREVIEW_NOW_EPOCH: '1790000000',
			FSS4_CHANGE_SH: CHANGE_SH,
			FSS4_EXEC_SH: EXEC_SH,
			FSS4_TXN_SH: TXN_SH,
			FSS4_SHUNT_SH: SHUNT_SH,
			FSS4_TEST_MODE: '1',
			FSS4_LEGACY_LOCK_FILES: ''
		};

		function run(args, input, extraEnv) {
			const res = spawnSync(shellPrefix[0], shellPrefix.slice(1).concat(args), {
				input: input || '',
				encoding: 'utf8',
				env: Object.assign({}, env, extraEnv || {}),
				timeout: 90000
			});
			assert.equal(fs.readFileSync(spyLog, 'utf8'), '', 'forbidden real command invoked: ' + fs.readFileSync(spyLog, 'utf8'));
			let out = null;
			if (res.stdout && res.stdout.trim()) {
				try { out = JSON.parse(res.stdout); } catch (e) { out = null; }
			}
			return {rc: res.status, out, raw: res.stdout, stderr: res.stderr};
		}

		/* Bootstrap live runtime equal to loadedTable using real ss_fss4_shunt.sh model builder */
		const bSt = path.join(dir, 'b.st.json');
		const bSs = path.join(dir, 'b.ss.json');
		const bChg = path.join(dir, 'b.chg.json');
		const bWork = path.join(dir, 'b.work');
		const bOut = path.join(dir, 'b.out.json');
		const bootScope = JSON.parse(JSON.stringify(scopeDoc));
		bootScope.candidateTable = JSON.parse(JSON.stringify(scopeDoc.loadedTable));
		fs.writeFileSync(bSt, JSON.stringify(storeDoc), {mode: 0o600});
		fs.writeFileSync(bSs, JSON.stringify(bootScope), {mode: 0o600});
		fs.writeFileSync(bChg, '[]', {mode: 0o600});
		const bm = run(['-c', '. "$1"; fss4_shunt_build_model "$2" "$3" "$4" "$5" "$6"', 'sh', SHUNT_SH, bSt, bSs, bChg, bWork, bOut]);
		assert.equal(bm.rc, 0, 'boot model failed: ' + bm.stderr);
		const d = JSON.parse(fs.readFileSync(bOut, 'utf8')).desired;
		const obs = JSON.parse(JSON.stringify(d.outbounds));
		for (const k of Object.keys(obs)) {
			obs[k].disk = true; obs[k].marker = true; obs[k].bypass = true;
		}
		scopeDoc.runtime = {
			loadedRevision: storeDoc.loadedRevision,
			runEpoch: storeDoc.epoch.runEpoch,
			bootId: storeDoc.epoch.bootId,
			wanEpoch: storeDoc.epoch.wanEpoch,
			outbounds: obs,
			liveTags: d.liveTags,
			labels: d.liveTags,
			routes4: d.routes4,
			routes6: d.routes6,
			routes: d.routes,
			helpers: d.helpers,
			exceptions: d.exceptions,
			tables: d.tables,
			listeners: d.listeners,
			process: {alive: true, port: d.listeners.port, tcp: d.listeners.tcp, udp: d.listeners.udp, pid: 4242, helperAlive: true},
			guard: d.guard,
			fingerprints: {},
			extraRefs: {},
			retiredOutbounds: [],
			retiredHelpers: [],
			cleanedDisk: []
		};
		fs.rmSync(bWork, {recursive: true, force: true});
		for (const f of [bSt, bSs, bChg, bOut]) fs.rmSync(f, {force: true});

		fs.writeFileSync(storeFile, JSON.stringify(storeDoc), {mode: 0o600});
		fs.writeFileSync(scopeFile, JSON.stringify(scopeDoc), {mode: 0o600});

		/* Register shunt.apply via real ss_fss4_shunt.sh */
		const reg = run([SHUNT_SH, 'register']);
		assert.equal(reg.rc, 0, 'register failed: ' + reg.stderr);
		assert.deepEqual(reg.out, {ok: true});

		return {
			dir, storeFile, scopeFile, txnDir, env, run,
			readStore: () => JSON.parse(fs.readFileSync(storeFile, 'utf8')),
			readScope: () => JSON.parse(fs.readFileSync(scopeFile, 'utf8')),
			preview: (changes, grantId) => {
				const st = JSON.parse(fs.readFileSync(storeFile, 'utf8'));
				const req = {
					v: 1, method: 'change.preview', kind: 'request',
					data: {baseRevision: st.savedRevision, epoch: st.epoch, op: 'apply', scope: ['shunt.apply'], changes: changes || [], inputHandle: null, grantId: grantId || null}
				};
				return run([TXN_SH, 'change.preview'], JSON.stringify(req) + '\n');
			},
			confirm: (plan, rid, fault, spec) => {
				const req = {v: 1, method: 'change.confirm', kind: 'request', data: {planId: plan.planId, requestId: rid, inputDigest: plan.inputDigest}};
				const extra = {};
				if (fault) extra.FSS4_FAULT = fault;
				if (spec) extra.FSS4_FAULT_SPEC = JSON.stringify(spec);
				return run([TXN_SH, 'change.confirm'], JSON.stringify(req) + '\n', extra);
			},
			query: (rid) => run([TXN_SH, 'change.query'], JSON.stringify({v: 1, method: 'change.query', kind: 'request', data: {requestId: rid}}) + '\n'),
			cleanup: () => fs.rmSync(dir, {recursive: true, force: true})
		};
	}

	/* 7a. Dual-stack shared front ("只换 Netflix IPv4") JS vs real ss_fss4_shunt.sh parity! */
	{
		const tbls = defaultTables();
		tbls.ct.rows[0].target_node_id = '3';
		const st = makeStore(2, makeKv(2, {41: {helper: true}}));
		const scDoc = {runner: 'hot', capabilities: {liveListQueryable: true}, loadedTable: tbls.lt, candidateTable: tbls.ct, dnsRecords: defaultDnsRecords()};
		const sb = createSandbox('dual', st, scDoc);
		try {
			const jsPlan = SE.buildShuntExecPlan({store: st, loadedTable: tbls.lt, candidateTable: tbls.ct, dnsRecords: defaultDnsRecords()});
			const shDiff = sb.run([SHUNT_SH, 'diff'], JSON.stringify({store: sb.readStore(), scopeState: sb.readScope(), changes: []}));
			assert.equal(shDiff.rc, 0, shDiff.stderr);
			assert.equal(shDiff.out.mode, jsPlan.reloadScope, 'shell diff mode must match JS reloadScope');
			assert.equal(shDiff.out.businessWrites, 0);
			assert.equal(shDiff.out.add.filter(x => x.kind === 'outbound').length, jsPlan.added.filter(x => x.kind === 'outbound').length);
			assert.equal(shDiff.out.remove.filter(x => x.kind === 'outbound').length, jsPlan.toReclaim.filter(x => x.kind === 'outbound').length);
			assert.ok(shDiff.out.reuse.some(x => x.kind === 'outbound' && x.uid === 'u41' && x.refs >= 2), 'shell must reuse shared front u41 with refs >= 2');
			assert.ok(shDiff.out.reuse.some(x => x.kind === 'helper' && x.uid === 'u41'), 'shell must reuse shared front helper u41');

			const pv = sb.preview([{field: 'ss_basic_shunt_default_node', before: '2', after: '3'}]);
			assert.equal(pv.out.kind, 'response', pv.raw);
			const cf = sb.confirm(pv.out.data, 'U-SH-DUAL');
			assert.equal(cf.out.data.state, 'loaded', cf.raw);
			const normRec = SE.normalizeReceipt(cf.out, {
				frontIdentities: sb.readScope().lastReport.frontUids,
				tables: sb.readScope().lastReport.tables.map(t => ({id: t, intent: true, done: true, readback: true, compensation: 'not_required'}))
			});
			assert.equal(normRec.loadedVerified, true);
			assert.equal(normRec.evidenceLevel, 'loaded');
			assert.deepEqual(normRec.frontIdentities, ['u41']);
			assertNoSecretLeaks(normRec, 'shellDualNormRec');

			const q = sb.query('U-SH-DUAL');
			assert.equal(q.out.data.state, 'loaded');
		} finally {
			sb.cleanup();
		}
	}

	/* 7b. Real shell S107-05 (table2 verified rollback -> old_running) & S107-06 (table2 undoTable1=unknown -> protected) */
	for (const [label, spec, expectState, expectGuard124, expectLoaded] of [
		['s107_05', null, 'old_running', 'restored', 12],
		['s107_06', {undoTable1: 'unknown'}, 'protected', 'protected', null]
	]) {
		const tbls = defaultTables();
		tbls.ct.rows[0].target_node_id = '3';
		const sb = createSandbox(label, makeStore(2), {runner: 'hot', capabilities: {liveListQueryable: true}, loadedTable: tbls.lt, candidateTable: tbls.ct, dnsRecords: defaultDnsRecords()});
		try {
			const pv = sb.preview([{field: 'ss_basic_shunt_default_node', before: '2', after: '3'}]);
			const cf = sb.confirm(pv.out.data, 'U-' + label, 'table2', spec);
			assert.equal(cf.out.data.state, expectState, cf.raw);
			const norm = SE.normalizeReceipt(cf.out, {});
			assert.equal(norm.state, expectState);
			assert.equal(norm.guardState, expectGuard124);
			assert.equal(norm.loadedRevision, expectLoaded);
			if (expectState === 'protected') {
				assert.equal(norm.manualRepair.required, true);
				assert.equal(norm.releaseGuard, false);
			}
			assertNoSecretLeaks(norm, 'shell_' + label);
		} finally {
			sb.cleanup();
		}
	}

	/* 7c. Real shell stale_label -> cleanedDisk empty & zero new bypass residue */
	{
		const tbls = defaultTables();
		tbls.ct.rows[0].target_node_id = '3';
		const sb = createSandbox('stale', makeStore(2), {runner: 'hot', capabilities: {liveListQueryable: true}, loadedTable: tbls.lt, candidateTable: tbls.ct, dnsRecords: defaultDnsRecords()});
		try {
			const origExcs = Object.keys(sb.readScope().runtime.exceptions).sort();
			const pv = sb.preview([{field: 'ss_basic_shunt_default_node', before: '2', after: '3'}]);
			const cf = sb.confirm(pv.out.data, 'U-SH-STALE', 'stale_label');
			assert.equal(cf.out.data.state, 'old_running', cf.raw);
			const rtAfter = sb.readScope().runtime;
			assert.deepEqual(rtAfter.cleanedDisk, [], 'real shell stale_label must NEVER delete old disk files');
			assert.deepEqual(Object.keys(rtAfter.exceptions).sort(), origExcs, 'real shell stale_label must leave 0 new bypass residue');
		} finally {
			sb.cleanup();
		}
	}

	/* 7d. Real shell cold vs hot vs failover normalized output equality (S108-20) */
	{
		const shNorms = {};
		for (const runner of ['cold', 'hot', 'failover']) {
			const tbls = defaultTables();
			tbls.ct.rows[0].target_node_id = '3';
			const sb = createSandbox('cmp_' + runner, makeStore(2), {runner, capabilities: {liveListQueryable: true}, loadedTable: tbls.lt, candidateTable: tbls.ct, dnsRecords: defaultDnsRecords()});
			try {
				const pv = sb.preview([], runner === 'failover' ? GRANT_SEC : null);
				assert.equal(pv.out.kind, 'response', pv.raw);
				const cf = sb.confirm(pv.out.data, 'U-CMP-' + runner);
				assert.equal(cf.out.data.state, 'loaded', cf.raw);
				const nr = sb.run([SHUNT_SH, 'normalized', sb.scopeFile]);
				assert.equal(nr.rc, 0, nr.stderr);
				shNorms[runner] = nr.out;
			} finally {
				sb.cleanup();
			}
		}
		const cmpSh = SE.compareNormalizedOutputs(shNorms);
		assert.equal(cmpSh.equal, true, 'real shell cold vs hot vs failover normalized output mismatch: ' + JSON.stringify(cmpSh.diffs));
		assert.equal(cmpSh.orderedDiff, 0);
		assert.equal(cmpSh.aclDiff, 0);
		assert.equal(cmpSh.dnsDiff, 0);
	}

	/* 7e. Real shell S109-20 failover handoff (generated by Fss4ShuntExec.buildFailoverHandoff) + load_fail rollback */
	{
		const tbls = defaultTables();
		const stFo = makeStore(2);
		Object.assign(stFo.kv, {
			fss_node_current: '2', fss_node_failover_backup: '8',
			fss_node_current_identity: 'u2', fss_node_failover_identity: 'u8',
			ssconf_basic_node: '2', ss_failover_s4_3: '8'
		});
		stFo.loadedKv = JSON.parse(JSON.stringify(stFo.kv));
		const origKv = JSON.parse(JSON.stringify(stFo.kv));
		const sb = createSandbox('fo20', stFo, {runner: 'hot', capabilities: {liveListQueryable: true}, loadedTable: tbls.lt, candidateTable: tbls.ct, dnsRecords: defaultDnsRecords()});
		try {
			const ho = SE.buildFailoverHandoff({
				grantId: GRANT_SEC,
				currentSystemLocator: 2, currentSystemUid: 'u2',
				currentBackupLocator: 8, currentBackupUid: 'u8',
				candidate: {uid: 'u8', locator: 8, chainOk: true, frontOk: true},
				candidateChainVerified: true,
				verifiedPathDigest: SE.sha256Hex('s109-20-real-shell'),
				followOwners: ['def'],
				fixedRoles: ['fixed'],
				epoch: stFo.epoch
			}, {forWire: true});
			const pv = sb.run([TXN_SH, 'change.preview'], JSON.stringify(ho.previewRequest) + '\n');
			assert.equal(pv.out.kind, 'response', pv.raw);
			const cf = sb.confirm(pv.out.data, 'U-FO20-RB', 'load_fail');
			assert.equal(cf.out.data.state, 'old_running', cf.raw);
			assert.equal(cf.out.data.rollback, 'restored');
			assert.equal(cf.out.data.loadedRevision, 12);
			assert.deepEqual(sb.readStore().kv, origKv, 'S109-20 zero partialSwap: all 6 failover keys restored atomically');

			/* S109-20 disconnect -> query reconnect on original task ID without re-executing confirm! */
			const stBeforeConn = sb.readStore();
			const hoConn = SE.buildFailoverHandoff({
				grantId: GRANT_SEC,
				currentSystemLocator: 2, currentSystemUid: 'u2',
				currentBackupLocator: 8, currentBackupUid: 'u8',
				candidate: {uid: 'u8', locator: 8, chainOk: true, frontOk: true},
				candidateChainVerified: true,
				verifiedPathDigest: SE.sha256Hex('s109-20-disconnect-query'),
				followOwners: ['def'],
				fixedRoles: ['fixed'],
				epoch: stBeforeConn.epoch
			}, {forWire: true});
			const pv2 = sb.run([TXN_SH, 'change.preview'], JSON.stringify(hoConn.previewRequest) + '\n');
			assert.equal(pv2.out.kind, 'response', pv2.raw);
			const cf2 = sb.confirm(pv2.out.data, 'U-FO20-DISCONN');
			assert.equal(cf2.out.data.state, 'loaded', cf2.raw);
			const runEpochAfterConfirm = cf2.out.data.runEpoch;
			const savedRevAfterConfirm = sb.readStore().savedRevision;
			/* Simulated client disconnect -> reconnect queries original requestId (NO second confirm!) */
			const qReconn = sb.query('U-FO20-DISCONN');
			assert.equal(qReconn.rc, 0, qReconn.stderr);
			assert.equal(qReconn.out.kind, 'response', qReconn.raw);
			assert.deepEqual(qReconn.out.data, cf2.out.data, 'S109-20 disconnect->query must return identical original receipt');
			assert.equal(qReconn.out.data.runEpoch, runEpochAfterConfirm, 'query must NOT re-execute commit');
			assert.equal(sb.readStore().savedRevision, savedRevAfterConfirm, 'query must perform zero writes');
			const normQ = SE.normalizeReceipt(qReconn.out, {frontIdentities: ['u41']});
			assert.equal(normQ.taskId, 'U-FO20-DISCONN');
			assert.equal(normQ.loadedVerified, true);
			assertNoSecretLeaks(normQ, 's10920DisconnectQueryNorm');
		} finally {
			sb.cleanup();
		}
	}
}

runRealShellParity();
console.log('tests/fss4_shunt_exec.js: all checks passed');

#!/usr/bin/env node
/* Comprehensive Issue #125 test suite (fancyss/res/fss4-dns-exec.js + ss_fss4_dns.sh parity):
 * 1. Strict ES5, zero-innerHTML/storage/DBus/external-probe hygiene & ASP UTF-8 BOM/LF + load-order VM
 * 2. Generation & precheck (ChinaDNS-NG & SmartDNS, Schema 1/2, Full/Lite, cold vs hot equivalence,
 *    strict node/front/business separation, source aggregation & conflict redaction)
 * 3. Staging, scoped bootstrap isolation, dual-protocol readiness (UDP+TCP+bindAddr+owner),
 *    rollback to old_running vs Fail-Closed protected, controlled A/AAAA queries & honest readiness layers
 * 4. WAN6 & concurrency event recovery (stale version/wanEpoch/tableId -> STALE_EVENT_DISCARDED,
 *    wait-period redial/disable/user_close/dns_reload/plan_switch/source_remove/sub_domain, bounded
 *    backoff [60,180,300]s, stale IPv6 cache drop, pure-AAAA NO_NODE_A, set isolation, TCP/DoT idle-close)
 * 5. Shared page linkage ViewModel (#90/#91/#102/#103) & adversarial secret redaction
 * 6. All 12 indexed Stage 0 cases (S107-07,11,14,15; S108-02,05,06,08,09,20; S109-05,08) x both DNS plans
 * 7. Real Linux shell parity against sh fancyss/scripts/ss_fss4_dns.sh (compile, event, node-lookup,
 *    register + ss_fss4_txn.sh preview/confirm/query) across default sh, BusyBox ash & BusyBox applets!
 */
'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MOD_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-dns-exec.js');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const RES_DIR = path.join(ROOT, 'fancyss', 'res');
const DNS_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_dns.sh');
const EXEC_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_exec.sh');
const TXN_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_txn.sh');
const CHANGE_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_change.sh');

const MOD_SRC = fs.readFileSync(MOD_PATH, 'utf8');
const ASP_BUF = fs.readFileSync(ASP_PATH);
const ASP_SRC = ASP_BUF.toString('utf8');

const DnsExec = require(MOD_PATH);
const Network = require(path.join(RES_DIR, 'fss4-network.js'));
const Routes = require(path.join(RES_DIR, 'fss4-routes.js'));
const Wblist = require(path.join(RES_DIR, 'fss4-wblist.js'));
const DnsConfig = require(path.join(RES_DIR, 'fss4-dns-config.js'));
const Health = require(path.join(RES_DIR, 'fss4-health.js'));
const Txn = require(path.join(RES_DIR, 'fss4-txn.js'));

function stripStringsAndComments(code) {
	return code
		.replace(/\/\*[\s\S]*?\*\//g, '')
		.replace(/\/\/[^\n]*/g, '')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
}

function makeEpoch(over) {
	return Object.assign({
		bootId: 'B1',
		wanEpoch: 4,
		runEpoch: 7,
		savedRevision: 12,
		loadedRevision: 12,
		resourceDigest: 'rules1',
		capabilityDigest: 'cap1'
	}, over || {});
}

function makeNodeDoc(id, server, ident, airport, front, extra) {
	const d = {
		_id: String(id),
		type: '4',
		name: 'n' + id,
		server: server,
		port: '443',
		password: 'NodeSecretPassword-7701-' + id,
		xray_uuid: 'NodeUuidSecret-9902-' + id,
		_identity: ident || ('u' + id),
		_source: 'local'
	};
	if (airport) d._airport_identity = airport;
	if (front) d._dialer_proxy = String(front);
	return Object.assign(d, extra || {});
}

function makeStore(schema, dns, over) {
	const nodes = {
		2: makeNodeDoc(2, 'n2.dual.example.invalid', 'u2', 'airA', '41'),
		8: makeNodeDoc(8, 'n8.dual.example.invalid', 'u8'),
		41: makeNodeDoc(41, 'n41.front.example.invalid', 'u41', 'airA'),
		42: makeNodeDoc(42, 'n42.purev6.example.invalid', 'u42'),
		77: makeNodeDoc(77, '198.51.100.77', 'u77')
	};
	const kv = {
		ss_basic_mode: '7',
		ss_basic_dns_plan: String(dns || '1'),
		ss_basic_password: 'NodeSecretPassword-7701',
		ss_basic_subscription_url: 'https://sub.example.invalid/very-secret-token-5501',
		ss_basic_node_ipv4_only: '0',
		ss_basic_proxy_ipv6: '1',
		ss_basic_proxy_ipv6_outbound: 'follow',
		ss_basic_shunt_default_node: '2',
		ss_basic_shunt_default_dialer_node: '',
		ss_basic_chng_china_dns_1_chk: '1',
		ss_basic_chng_china_net_1_typ: 'UDP',
		ss_basic_chng_china_udp_1_opt: '192.0.2.53',
		ss_basic_chng_trust_dns_1_chk: '1',
		ss_basic_chng_trust_net_1_typ: 'DoT',
		ss_basic_chng_trust_dot_1_usr: 'dns-trust.example.invalid'
	};
	if (schema === 2) {
		kv.fss_data_schema = '2';
		kv.fss_node_order = '2,8,41,42,77';
		kv.fss_node_current = '2';
		kv.fss_node_next_id = '78';
		for (const nid of Object.keys(nodes)) {
			kv['fss_node_' + nid] = JSON.stringify(nodes[nid]);
		}
	} else {
		kv.ssconf_basic_node = '2';
		kv.ss_failover_s4_3 = '8';
		for (const nid of Object.keys(nodes)) {
			for (const [k, v] of Object.entries(nodes[nid])) {
				kv['ssconf_basic_' + k + '_' + nid] = String(v);
			}
		}
	}
	const ep = makeEpoch();
	return Object.assign({
		schema: schema,
		snapshotId: 'R12',
		savedRevision: 12,
		loadedRevision: 12,
		epoch: ep,
		kv: kv,
		loadedKv: {ss_basic_dns_plan: String(dns || '1')}
	}, over || {});
}

function baseScopeState(over) {
	return Object.assign({
		businessDomains: ['video.invalid'],
		businessIPv6: {enabled: true, policy6: 'follow', aaaa: 'keep'},
		upstreams: {
			chn: [{proto: 'udp', address: '192.0.2.53', port: 53}],
			gfw: [{proto: 'tls', address: 'dns-trust.example.invalid', port: 853}]
		},
		answers: {
			'n2.dual.example.invalid': {A: ['203.0.113.2'], AAAA: ['2001:db8::2']},
			'n8.dual.example.invalid': {A: ['203.0.113.8'], AAAA: ['2001:db8::8']},
			'n41.front.example.invalid': {A: ['203.0.113.41'], AAAA: ['2001:db8::41']},
			'n42.purev6.example.invalid': {A: [], AAAA: ['2001:db8::42']},
			'video.invalid': {A: ['198.51.100.10'], AAAA: ['2001:db8::99']},
			'dns-trust.example.invalid': {A: ['192.0.2.53'], AAAA: ['2001:db8::53']}
		},
		bootstrap: {'dns-trust.example.invalid': {A: ['192.0.2.53'], ok: true}},
		listeners: {udp: true, tcp: true}
	}, over || {});
}

/* =========================================================================
 * 1. Strict ES5, Security Static Hygiene, SHA-256 & ASP Load-Order VM
 * ========================================================================= */
{
	assert.ok(!MOD_SRC.includes('\r\n'), 'fss4-dns-exec.js must use LF line endings');
	assert.ok(!MOD_SRC.includes('.innerHTML'), 'must NEVER use .innerHTML');
	assert.ok(!MOD_SRC.includes('outerHTML'), 'must NEVER use outerHTML');
	assert.ok(!MOD_SRC.includes('insertAdjacentHTML'), 'must NEVER use insertAdjacentHTML');
	assert.ok(!MOD_SRC.includes('document.write'), 'must NEVER use document.write');
	assert.ok(!/\b(localStorage|sessionStorage|XMLHttpRequest|fetch)\b/.test(MOD_SRC), 'must NEVER touch storage or live network');
	assert.ok(!/\bdummy_script\b/.test(MOD_SRC), 'must NEVER reference dummy_script');
	assert.ok(!/\b(push_data|push_data_ws|update_ss|restart_dnsmaq)\s*\(/.test(MOD_SRC), 'must NEVER call legacy DBus write functions');
	assert.ok(!/\bObject\.assign\b/.test(MOD_SRC), 'pure ES5: no Object.assign');
	assert.ok(!/\bArray\.from\b/.test(MOD_SRC), 'pure ES5: no Array.from');
	assert.ok(!/\.(startsWith|endsWith|includes|find|findIndex)\s*\(/.test(MOD_SRC), 'pure ES5: no ES6 string/array helpers');
	const stripped = stripStringsAndComments(MOD_SRC);
	assert.ok(!/\b(let|const|class)\b/.test(stripped), 'pure ES5: zero let/const/class');
	assert.ok(!/=>/.test(stripped), 'pure ES5: zero arrow functions');
	assert.ok(!/`/.test(stripped), 'pure ES5: zero template literals');
	new vm.Script(MOD_SRC, {filename: 'fss4-dns-exec.js'});

	/* SHA-256 test vectors matching Node crypto */
	for (const sample of ['', 'abc', 'Fancyss Horizon 4.0 中文测试 #125', JSON.stringify({b: 1, a: [true, null, 'x']})]) {
		assert.equal(
			DnsExec.sha256Hex(sample),
			crypto.createHash('sha256').update(sample, 'utf8').digest('hex'),
			'pure ES5 sha256Hex mismatch'
		);
	}

	/* ASP BOM + LF + exact script load order (fss4-imports.js < fss4-dns-exec.js < dns_servers.json.js) */
	assert.ok(ASP_BUF[0] === 0xef && ASP_BUF[1] === 0xbb && ASP_BUF[2] === 0xbf, 'Module_shadowsocks.asp must preserve UTF-8 BOM');
	assert.equal(ASP_SRC.includes('\r\n'), false, 'Module_shadowsocks.asp must stay LF-only');
	assert.equal((ASP_SRC.match(/src="\/res\/fss4-dns-exec\.js"/g) || []).length, 1, 'must load fss4-dns-exec.js exactly once');
	const impIdx = ASP_SRC.indexOf('src="/res/fss4-imports.js"');
	const execIdx = ASP_SRC.indexOf('src="/res/fss4-dns-exec.js"');
	const dnsSrvIdx = ASP_SRC.indexOf('src="/res/dns_servers.json.js"');
	assert.ok(impIdx > 0 && execIdx > impIdx && execIdx < dnsSrvIdx,
		'exact script order must satisfy fss4-imports.js < fss4-dns-exec.js < dns_servers.json.js');

	/* Load ALL fss4-*.js scripts from ASP in exact order inside a clean browser-like VM */
	const aspScripts = Array.from(ASP_SRC.matchAll(/<script[^>]+src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
	assert.ok(aspScripts.includes('fss4-dns-exec.js'));
	const win = {
		navigator: {userAgent: 'vm'},
		location: {hash: '', pathname: '/Module_shadowsocks.asp'},
		history: {replaceState() {}, pushState() {}},
		addEventListener() {},
		removeEventListener() {},
		setTimeout: () => 0,
		clearTimeout: () => {}
	};
	win.window = win;
	win.self = win;
	win.globalThis = win;
	const ctx = vm.createContext(win);
	for (const fname of aspScripts) {
		vm.runInContext(fs.readFileSync(path.join(RES_DIR, fname), 'utf8'), ctx, {filename: fname});
	}
	assert.equal(typeof win.Fss4DnsExec, 'object');
	for (const fn of [
		'compileDnsExecPlan', 'evaluateDnsPublish', 'normalizeDnsReceipt',
		'processRecoveryEvents', 'evaluateNodeLookup', 'trackIdleConnection',
		'buildPageObservation', 'evaluateDualResolverParity', 'evaluateWanFailoverConflict',
		'createDnsExecController', 'redactText', 'redactTree', 'maskDomain', 'sanitizeSourceName', 'sanitizeSourceId', 'sha256Hex'
	]) {
		assert.equal(typeof win.Fss4DnsExec[fn], 'function', 'missing browser export: ' + fn);
	}
	/* Verify lazy browser linkage in #90 (Fss4Network) & #102 (Fss4DnsConfig) AFTER ASP script order loads Fss4DnsExec */
	assert.equal(typeof win.Fss4Network, 'object');
	assert.equal(typeof win.Fss4DnsConfig, 'object');
	const vmNetCenter = win.Fss4Network.createNetworkCenter({
		kv: {ss_basic_mode: '7', ss_basic_dns_plan: '2', ss_basic_node_ipv4_only: '0'},
		epoch: makeEpoch()
	});
	const vmNetObs = vmNetCenter.getViewModel('devices').dnsExecObservation;
	assert.equal(vmNetObs.available, true, '#90 must lazily resolve window.Fss4DnsExec after ASP load');
	assert.equal(vmNetObs.pageId, '#90');
	assert.equal(vmNetObs.expected.dnsPlan, '2');
	assert.equal(vmNetObs.externalProbesSent, 0);

	const vmDnsStore = win.Fss4DnsConfig.createDnsConfigStore({
		kv: {ss_basic_dns_plan: '1', ss_basic_node_ipv4_only: '0'},
		epoch: makeEpoch()
	});
	const vmDnsObs = vmDnsStore.getViewModel('dns').dnsExecObservation;
	assert.equal(vmDnsObs.available, true, '#102 must lazily resolve window.Fss4DnsExec after ASP load');
	assert.equal(vmDnsObs.pageId, '#102');
	assert.equal(vmDnsObs.expected.dnsPlan, '1');
	assert.equal(vmDnsObs.externalProbesSent, 0);
}

/* =========================================================================
 * 2. Generation & Precheck (ChinaDNS-NG & SmartDNS, Schema 1/2, Full/Lite,
 *    Cold vs Hot Equivalence, Source Aggregation & Conflict Redaction)
 * ========================================================================= */
{
	/* Both DNS plans x Schema 1 & Schema 2 + Cold vs Hot equivalence */
	for (const planVal of ['1', '2']) {
		const store2 = makeStore(2, planVal);
		const store1 = makeStore(1, planVal);
		const ss = baseScopeState({
			sources: [
				{id: 'd1', kind: 'node', domain: 'dedup.example.invalid', source: 'subD', group: 'airport_airD', upstream: 'tls://dot-d.example.invalid'}
			],
			bootstrapTargets: ['dot-d.example.invalid'],
			antiInheritDomains: ['direct-override.example.invalid']
		});
		ss.answers['dedup.example.invalid'] = {A: ['203.0.113.50'], AAAA: ['2001:db8::50']};

		const cold = DnsExec.compileDnsExecPlan({store: store2, scopeState: ss, tableId: 'T12', runner: 'cold'});
		const schema1Plan = DnsExec.compileDnsExecPlan({store: store1, scopeState: ss, tableId: 'T12', runner: 'cold'});
		assert.equal(cold.dnsPlan, planVal);
		assert.equal(cold.planName, planVal === '2' ? 'smartdns' : 'chinadns-ng');
		assert.equal(cold.precheck.ok, true);
		assert.equal(cold.precheck.bootstrap.scope, 'precheck_only');
		assert.equal(cold.precheck.bootstrap.persistedToRuntimeCache, false);
		assert.deepEqual(cold.nodeDomains, schema1Plan.nodeDomains, 'schema 1 & 2 nodeDomains must match');
		assert.deepEqual(cold.frontDomains, schema1Plan.frontDomains, 'schema 1 & 2 frontDomains must match');
		assert.ok(cold.directGroups.node.includes('n2.dual.example.invalid'));
		assert.ok(cold.directGroups.node.includes('n41.front.example.invalid'));
		assert.ok(cold.directGroups.byGroup.airport_airD.includes('dedup.example.invalid'));
		assert.ok(!cold.directGroups.node.includes('video.invalid'), 'business domain must NEVER enter node direct group');
		assert.ok(!cold.directGroups.node.includes('198.51.100.77'), 'literal IP must NEVER enter domain direct group');
		assert.equal(cold.literalIpNodes.length, 1);
		assert.ok(cold.businessDomains.includes('video.invalid'));
		assert.equal(cold.businessIPv6Unchanged, true);

		if (planVal === '2') {
			assert.ok(cold.smartdns.antiInherit.includes('node_direct'));
			assert.ok(cold.smartdns.antiInherit.includes('airport_airD'));
			assert.ok(cold.smartdns.antiInherit.includes('chnlist_noipset'));
			/* Anti-loop order: proxy sets BEFORE node_direct BEFORE airport_* BEFORE bootstrap_dns */
			const ord = cold.antiLoopOrder;
			assert.ok(ord.indexOf('shunt_proxy') < ord.indexOf('node_direct'));
			assert.ok(ord.indexOf('node_direct') < ord.indexOf('airport_airD'));
			assert.ok(ord.indexOf('airport_airD') < ord.indexOf('bootstrap_dns'));
			assert.ok(cold.smartdns.ipv6Policy.includes('address /domain-set:bootstrap_dns/-6'));
		} else {
			assert.equal(cold.chinaDnsNg.nodeTag, 'tag:node');
			assert.ok(cold.antiLoopOrder.indexOf('node') < cold.antiLoopOrder.indexOf('black'));
		}

		/* Hot reload with dirty runtime cache/queue/publishCount MUST match cold start byte-for-byte! */
		const dirtySs = JSON.parse(JSON.stringify(ss));
		dirtySs.runtime = {
			published: true,
			publishCount: 9,
			cache: {A: {}, AAAA: {'stale.example.invalid': ['2001:db8::dead']}},
			queue: [{id: 'q-stale', type: 'redial_recover', version: 1, wanEpoch: 1}]
		};
		const hot = DnsExec.compileDnsExecPlan({store: store2, scopeState: dirtySs, tableId: 'T12', runner: 'hot_reload'});
		assert.deepEqual(hot.directGroups, cold.directGroups);
		assert.deepEqual(hot.upstreams, cold.upstreams);
		assert.deepEqual(hot.smartdns, cold.smartdns);
		assert.deepEqual(hot.chinaDnsNg, cold.chinaDnsNg);
		assert.deepEqual(hot.configRefs, cold.configRefs);
		assert.equal(hot.candidateDigest, cold.candidateDigest, 'hot reload vs cold start candidateDigest must match');
	}

	/* nodeV4Only=true isolates node/front/dedicated domains ONLY — NEVER alters business IPv6 or business AAAA!
	 * Also verifies ChinaDNS-NG dedicated-source noIpv6Tags & configRefs parity + NO_NODE_A on BOTH plans! */
	for (const planVal of ['1', '2']) {
		const st = makeStore(2, planVal);
		st.kv.ss_basic_node_ipv4_only = '1';
		const ss = baseScopeState({
			sources: [
				{id: 'd1', kind: 'node', domain: 'dedup.example.invalid', source: 'subD', group: 'airport_airD', upstream: 'tls://dot-d.example.invalid'}
			]
		});
		ss.answers['dedup.example.invalid'] = {A: ['203.0.113.50'], AAAA: ['2001:db8::50']};
		/* Pure-AAAA node42 triggers compileDnsExecPlan precheck NO_NODE_A on BOTH ChinaDNS-NG & SmartDNS! */
		const pNoA = DnsExec.compileDnsExecPlan({store: st, scopeState: ss});
		assert.equal(pNoA.precheck.ok, false, 'NO_NODE_A precheck must fail on plan ' + planVal);
		assert.equal(pNoA.precheck.code, 'NO_NODE_A');
		assert.equal(pNoA.precheck.path, 'nodeV4Only');
		assert.equal(pNoA.nodeAvailability['n42.purev6.example.invalid'].code, 'NO_NODE_A');
		assert.equal(pNoA.nodeAvailability['n42.purev6.example.invalid'].silentDirect, false);

		ss.answers['n42.purev6.example.invalid'].A = ['203.0.113.42'];
		const p = DnsExec.compileDnsExecPlan({store: st, scopeState: ss});
		assert.equal(p.nodeV4Only, true);
		assert.equal(p.precheck.ok, true);
		assert.equal(p.byDomain['n2.dual.example.invalid'].aaaa, 'filter');
		assert.equal(p.byDomain['n41.front.example.invalid'].aaaa, 'filter');
		assert.equal(p.byDomain['dedup.example.invalid'].aaaa, 'filter');
		assert.equal(p.byDomain['video.invalid'].aaaa, 'keep', 'business domain AAAA must stay keep under nodeV4Only');
		assert.equal(p.businessIPv6.enabled, true);
		assert.equal(p.businessIPv6.policy6, 'follow');
		assert.equal(p.businessIPv6.aaaa, 'keep');
		assert.ok(p.smartdns.ipv6Policy.includes('address /domain-set:node_direct/#6'));
		assert.ok(p.smartdns.ipv6Policy.includes('address /domain-set:airport_airD/#6'));
		assert.ok(p.smartdns.ipv6Policy.includes('address /domain-set:bootstrap_dns/-6'));
		assert.ok(p.smartdns.ipv6Policy.every(l => !l.includes('video.invalid')));
		assert.ok(p.chinaDnsNg.noIpv6Tags.includes('tag:node'));
		assert.ok(p.chinaDnsNg.noIpv6Tags.includes('tag:airport_airD'), 'ChinaDNS-NG noIpv6Tags must cover dedicated-source tags');
		if (planVal === '1') {
			assert.ok(p.configRefs.includes('chinadns-ng.no-ipv6.tag:node'));
			assert.ok(p.configRefs.includes('chinadns-ng.no-ipv6.tag:airport_airD'), 'ChinaDNS-NG configRefs must cover dedicated-source no-ipv6 tags');
		}
		assert.equal(p.chinaDnsNg.groups[0].ipset, 'ignlist');
		assert.deepEqual(p.setIsolation.nodeDirectSets, ['ignlist']);
		assert.equal(p.setIsolation.dnsDynamicIsolatedFromStatic, true);
		assert.equal(p.setIsolation.dnsDynamicIsolatedFromShunt, true);
	}

	/* Lite edition skips dormant Full-only node types (6/7/9) cleanly */
	{
		const stLite = makeStore(2, '1');
		stLite.kv.ss_basic_node_ipv4_only = '1';
		stLite.kv.fss_node_99 = JSON.stringify(makeNodeDoc(99, 'dormant-v6.example.invalid', 'u99', '', '', {type: '9'}));
		stLite.kv.fss_node_order = '2,8,41,42,77,99';
		const ssLite = baseScopeState();
		ssLite.answers['n42.purev6.example.invalid'].A = ['203.0.113.42'];
		ssLite.answers['dormant-v6.example.invalid'] = {A: [], AAAA: ['2001:db8::99']};
		const pLite = DnsExec.compileDnsExecPlan({store: stLite, scopeState: ssLite, edition: 'lite'});
		assert.equal(pLite.precheck.ok, true, 'dormant Full-only AnyTLS node must not block Lite DNS precheck');
		assert.equal(pLite.dormantFullOnlyNodes.length, 1);
		assert.ok(!pLite.nodeDomains.includes('dormant-v6.example.invalid'));
	}

	/* Source aggregation: identical policy merges cleanly; conflicting policies list minimal redacted sources & masked domain without inventing priority */
	{
		const st = makeStore(2, '1');
		const ssSame = baseScopeState({
			sources: [
				{id: 's1', kind: 'node', domain: 'same.example.invalid', source: 'subX', group: 'node', upstream: 'chn'},
				{id: 's2', kind: 'front', domain: 'SAME.example.invalid.', source: 'subY', group: 'node', upstream: 'chn'}
			]
		});
		const cSame = DnsExec.compileDnsExecPlan({store: st, scopeState: ssSame});
		assert.equal(cSame.byDomain['same.example.invalid'].policyConflict, false);
		assert.equal(cSame.conflicts.length, 0);
		assert.deepEqual(cSame.byDomain['same.example.invalid'].roles, ['front', 'node']);
		assert.deepEqual(cSame.byDomain['same.example.invalid'].sourceNames, ['subX', 'subY']);

		const srcA = {id: 'sa', kind: 'node', domain: 'shared-node.example.invalid', source: 'subA', group: 'grp_alpha', upstream: 'chn'};
		const srcB = {id: 'sb', sourceId: 'https://user:Pass99@sub.invalid/feed?k=1', kind: 'node', domain: 'shared-node.example.invalid', source: 'https://user:Pass123@sub.example.invalid/feed?token=SECRET_TOK', group: 'grp_beta', upstream: 'tls:198.51.100.9'};
		const cAB = DnsExec.compileDnsExecPlan({store: st, scopeState: baseScopeState({sources: [srcA, srcB]})});
		const cBA = DnsExec.compileDnsExecPlan({store: st, scopeState: baseScopeState({sources: [srcB, srcA]})});
		const cCO = DnsExec.compileDnsExecPlan({store: st, scopeState: baseScopeState({sources: [srcA, srcB], choiceOrder: ['grp_beta']})});

		assert.equal(cAB.conflicts.length, 1);
		assert.equal(cAB.conflicts[0].code, 'DNS_POLICY_CONFLICT');
		assert.equal(cAB.conflicts[0].activeChoice.group, 'grp_alpha');
		assert.equal(cAB.conflicts[0].chosenBy, 'input_order');
		assert.deepEqual(cAB.conflicts[0].sources, ['subA', 'subscription_source']);
		assert.ok(cAB.conflicts[0].domain.includes('***'), 'conflict domain must be masked/redacted');
		assert.ok(!JSON.stringify(cAB).includes('Pass99'), 'URL sourceId credentials must be sanitized before safeToken');
		assert.ok(!JSON.stringify(cAB).includes('https:__user'), 'URL sourceId must never be mangled with credentials');
		assert.ok(!JSON.stringify(cAB.conflicts).includes('Pass123'));
		assert.ok(!JSON.stringify(cAB.conflicts).includes('SECRET_TOK'));
		assert.ok(!JSON.stringify(cAB.conflicts).includes('shared-node.example.invalid'), 'conflicts must expose redacted domain ONLY');
		assert.ok(cAB.byDomain['shared-node.example.invalid'].sources.some(s => s.sourceId === 'subscription_source'));

		assert.equal(cBA.conflicts[0].activeChoice.group, 'grp_beta', 'encounter order determines choice without invented priority');
		assert.equal(cCO.conflicts[0].activeChoice.group, 'grp_beta');
		assert.equal(cCO.conflicts[0].chosenBy, 'choice_order');
	}

	/* SmartDNS 1..16 upstream count boundary check */
	{
		const st2 = makeStore(2, '2');
		const tooMany = [];
		for (let i = 1; i <= 17; i++) tooMany.push({proto: 'udp', address: '192.0.2.' + i, port: 53});
		const ssOver = baseScopeState({upstreams: {chn: tooMany, gfw: [{proto: 'udp', address: '198.51.100.1', port: 53}]}});
		const pOver = DnsExec.compileDnsExecPlan({store: st2, scopeState: ssOver});
		assert.equal(pOver.precheck.ok, false);
		assert.equal(pOver.precheck.code, 'INVALID_DNS_UPSTREAM');
		assert.equal(pOver.precheck.path, 'upstreams.chn');
	}

	/* Binding digest changes with tableId, wanEpoch, and resourceDigest */
	{
		const st = makeStore(2, '1');
		const ss = baseScopeState();
		const p0 = DnsExec.compileDnsExecPlan({store: st, scopeState: ss, tableId: 'T12'});
		const pT = DnsExec.compileDnsExecPlan({store: st, scopeState: ss, tableId: 'T13'});
		const pW = DnsExec.compileDnsExecPlan({store: st, scopeState: ss, tableId: 'T12', epoch: makeEpoch({wanEpoch: 5})});
		const pR = DnsExec.compileDnsExecPlan({store: st, scopeState: ss, tableId: 'T12', resourceDigest: 'rules2'});
		assert.notEqual(p0.binding.bindingDigest, pT.binding.bindingDigest);
		assert.notEqual(p0.binding.bindingDigest, pW.binding.bindingDigest);
		assert.notEqual(p0.binding.bindingDigest, pR.binding.bindingDigest);
		assert.notEqual(p0.candidateDigest, pW.candidateDigest);
		assert.notEqual(p0.candidateDigest, pR.candidateDigest);
	}
}

/* =========================================================================
 * 3. Staging, Bootstrap Isolation, Dual-Protocol Switch & Honest Verification
 * ========================================================================= */
{
	const prevRuntime = {
		published: true,
		version: 12,
		loadedRevision: 12,
		runEpoch: 7,
		candidateDigest: 'a'.repeat(64),
		directGroups: {byGroup: {node: ['old-node.invalid']}, node: ['old-node.invalid']},
		cache: {A: {'old.invalid': ['192.0.2.1']}, AAAA: {'n2.dual.example.invalid': ['2001:db8::2'], 'n41.front.example.invalid': ['2001:db8::41'], 'video.invalid': ['2001:db8::99']}},
		ready: {version: 12, udp: true, tcp: true, marker: 'old-ready'},
		publishCount: 1
	};

	/* Bootstrap failure -> zero writes, old runtime/cache/ready preserved, zero bootstrap leak, retry publishes once */
	const ssBsFail = baseScopeState({bootstrap: {'dns-trust.example.invalid': {A: [], ok: false}}});
	const planFail = DnsExec.compileDnsExecPlan({store: makeStore(2, '2'), scopeState: ssBsFail, tableId: 'T12'});
	assert.equal(planFail.precheck.ok, false);
	assert.equal(planFail.precheck.code, 'BOOTSTRAP_FAILED');
	const pubFail = DnsExec.evaluateDnsPublish(planFail, {previousRuntime: prevRuntime}, {requestId: 'U_BS_1'});
	assert.equal(pubFail.published, false);
	assert.equal(pubFail.state, 'failed');
	assert.equal(pubFail.writes, 0);
	assert.equal(pubFail.bootstrapCacheLeaked, false);
	assert.deepEqual(pubFail.runtime, prevRuntime);
	assert.equal(pubFail.publishCount, 1);

	/* Fix bootstrap -> publishes once, idempotent replay does NOT bump publishCount */
	const ssBsOk = baseScopeState();
	const planOk = DnsExec.compileDnsExecPlan({store: makeStore(2, '2'), scopeState: ssBsOk, tableId: 'T12'});
	const pubOk = DnsExec.evaluateDnsPublish(planOk, {previousRuntime: prevRuntime, listeners: {udp: true, tcp: true, owner: 'smartdns', bindAddr: '::', expectedBindAddr: '::'}, answers: ssBsOk.answers}, {requestId: 'U_BS_OK'});
	assert.equal(pubOk.published, true);
	assert.equal(pubOk.state, 'loaded');
	assert.equal(pubOk.loadedVerified, true);
	assert.equal(pubOk.loadedRevision, 13);
	assert.equal(pubOk.publishCount, 2);
	assert.equal(pubOk.readiness.dns.ready, true);
	assert.equal(pubOk.readiness.firewall.status, 'unverified');
	assert.equal(pubOk.readiness.host.status, 'unverified');
	assert.equal(pubOk.readiness.dnsImpliesFirewallReady, false);
	assert.equal(pubOk.readiness.dnsImpliesHostReady, false);
	assert.equal(pubOk.externalProbesSent, 0);

	const pubReplay = DnsExec.evaluateDnsPublish(planOk, {previousRuntime: pubOk.runtime, listeners: {udp: true, tcp: true, owner: 'smartdns'}, answers: ssBsOk.answers}, {requestId: 'U_BS_OK'});
	assert.equal(pubReplay.replayed, true);
	assert.equal(pubReplay.state, 'loaded');
	assert.equal(pubReplay.loadedVerified, true);
	assert.equal(pubReplay.publishCount, 2, 'replaying same requestId must not double-publish');

	/* Hard Violation 2 regression: replay MUST pass real fault + live listeners (NEVER fabricate loaded when TCP fails or listeners omitted!) */
	const pubReplayFault = DnsExec.evaluateDnsPublish(planOk, {
		previousRuntime: pubOk.runtime,
		listeners: {udp: true, tcp: true, owner: 'smartdns'},
		answers: ssBsOk.answers,
		fault: {tcpReady: false}
	}, {requestId: 'U_BS_OK'});
	assert.equal(pubReplayFault.replayed, true);
	assert.notEqual(pubReplayFault.state, 'loaded', 'replay with tcpReady:false fault must NEVER return loaded');
	assert.equal(pubReplayFault.loadedVerified, false);
	assert.equal(pubReplayFault.loadedRevision, null);
	assert.equal(pubReplayFault.releaseGuard, false);

	const pubReplayMissingL = DnsExec.evaluateDnsPublish(planOk, {
		previousRuntime: pubOk.runtime,
		answers: ssBsOk.answers
	}, {requestId: 'U_BS_OK'});
	assert.equal(pubReplayMissingL.loadedVerified, false, 'replay without listeners must NEVER fabricate loaded');
	assert.notEqual(pubReplayMissingL.state, 'loaded');

	/* Spec Finding 2 regression: explicit empty_cache fault injection retains old groups, recovery publishes current version ONCE on BOTH plans */
	for (const planVal of ['1', '2']) {
		const pEc = DnsExec.compileDnsExecPlan({store: makeStore(2, planVal), scopeState: baseScopeState(), tableId: 'T12'});
		const ecFail = DnsExec.evaluateDnsPublish(pEc, {
			previousRuntime: prevRuntime,
			listeners: {udp: true, tcp: true},
			answers: ssBsOk.answers,
			fault: {fault: 'empty_cache'}
		}, {requestId: 'U_EC_FAIL_' + planVal});
		assert.equal(ecFail.published, false);
		assert.equal(ecFail.state, 'failed');
		assert.equal(ecFail.writes, 0);
		assert.deepEqual(ecFail.runtime.directGroups, prevRuntime.directGroups, 'empty_cache fault must retain old groups');
		assert.equal(ecFail.publishCount, 1);

		const emptyRt = Object.assign({}, prevRuntime, {cache: {A: {}, AAAA: {}}, publishCount: 0, lastPublish: null});
		const ecRecover = DnsExec.evaluateDnsPublish(pEc, {
			previousRuntime: emptyRt,
			listeners: {udp: true, tcp: true},
			answers: ssBsOk.answers
		}, {requestId: 'U_EC_OK_' + planVal});
		assert.equal(ecRecover.state, 'loaded');
		assert.equal(ecRecover.loadedVerified, true);
		assert.equal(ecRecover.publishCount, 1, 'recovery from empty cache publishes current version once');
		const ecReplay = DnsExec.evaluateDnsPublish(pEc, {
			previousRuntime: ecRecover.runtime,
			listeners: {udp: true, tcp: true},
			answers: ssBsOk.answers
		}, {requestId: 'U_EC_OK_' + planVal});
		assert.equal(ecReplay.publishCount, 1, 'replay after empty-cache recovery must not republish');
	}

	/* Single-protocol readiness (UDP-only, TCP-only, missing listeners, missing observedBind when expectedBindAddr set, IPv4-only bind when :: expected, split owner) */
	for (const badListen of [
		{udp: true, tcp: false, wantPath: 'tcp'},
		{udp: false, tcp: true, wantPath: 'udp'},
		{wantPath: 'udp'},
		{udp: true, tcp: true, expectedBindAddr: '::', wantPath: 'udp'},
		{udp: true, tcp: true, bindAddr: '0.0.0.0', expectedBindAddr: '::', wantPath: 'udp'},
		{udp: true, tcp: true, udpOwner: 'smartdns', tcpOwner: 'dnsmasq', wantPath: 'udp'}
	]) {
		const rbOk = DnsExec.evaluateDnsPublish(planOk, {previousRuntime: prevRuntime, listeners: badListen, answers: ssBsOk.answers, oldDns: 'verified'});
		assert.equal(rbOk.published, false);
		assert.equal(rbOk.state, 'old_running');
		assert.equal(rbOk.loadedRevision, 12);
		assert.equal(rbOk.savedRevision, 14, 'monotonic savedRevision on verified rollback');
		assert.equal(rbOk.loadedVerified, false);
		assert.equal(rbOk.rollback, 'restored');
		assert.equal(rbOk.failure.code, 'DNS_PROTOCOL_NOT_READY');
		assert.equal(rbOk.failure.path, badListen.wantPath);
		assert.deepEqual(rbOk.runtime, prevRuntime);

		const prot = DnsExec.evaluateDnsPublish(planOk, {previousRuntime: prevRuntime, listeners: badListen, answers: ssBsOk.answers, oldDns: 'unverified'});
		assert.equal(prot.published, false);
		assert.equal(prot.state, 'protected');
		assert.equal(prot.loadedRevision, null);
		assert.equal(prot.loadedVerified, false);
		assert.equal(prot.guardState, 'active');
		assert.equal(prot.releaseGuard, false);
		assert.equal(prot.retainSnapshot, true);
	}

	/* Spec Finding 7 regression: oldLoaded === null MUST enter Fail-Closed protected (never default oldDnsVerified=true!) */
	{
		const stNoLoaded = makeStore(2, '2', {loadedRevision: null, epoch: makeEpoch({loadedRevision: null})});
		const pNoLoaded = DnsExec.compileDnsExecPlan({store: stNoLoaded, scopeState: ssBsOk});
		const rNoLoaded = DnsExec.evaluateDnsPublish(pNoLoaded, {listeners: {udp: true, tcp: false}, answers: ssBsOk.answers});
		assert.equal(rNoLoaded.state, 'protected', 'null oldLoaded must enter Fail-Closed protected');
		assert.equal(rNoLoaded.loadedRevision, null);
		assert.equal(rNoLoaded.guardState, 'active');
		assert.equal(rNoLoaded.releaseGuard, false);
		assert.equal(rNoLoaded.rollback, 'unavailable');
	}

	/* Controlled query checks: keep+non-empty AAAA+NOERROR OK; keep+SERVFAIL FAILS; refused AAAA expected OK; business AAAA drop FAILS; node AAAA filter leak FAILS */
	{
		const ssRef = baseScopeState();
		ssRef.businessDomains = ['video.invalid', 'refused6.example.invalid'];
		ssRef.answers['refused6.example.invalid'] = {A: ['198.51.100.7'], AAAA: [], aaaaRefused: true};
		const pRef = DnsExec.compileDnsExecPlan({store: makeStore(2, '1'), scopeState: ssRef});
		const rRef = DnsExec.evaluateDnsPublish(pRef, {
			previousRuntime: prevRuntime,
			listeners: {udp: true, tcp: true},
			answers: ssRef.answers,
			localQueries: {
				'video.invalid': {aaaaRcode: 'NOERROR'},
				'refused6.example.invalid': {aaaaRcode: 'NODATA'}
			}
		});
		assert.equal(rRef.state, 'loaded', 'keep policy with non-empty AAAA and NOERROR must pass');
		assert.equal(rRef.verify.aReady, true);
		assert.equal(rRef.verify.aaaaReady, true);

		const rBadRcode = DnsExec.evaluateDnsPublish(pRef, {
			previousRuntime: prevRuntime,
			listeners: {udp: true, tcp: true},
			answers: ssRef.answers,
			localQueries: {'video.invalid': {aaaaRcode: 'SERVFAIL'}}
		});
		assert.equal(rBadRcode.state, 'old_running', 'keep policy with SERVFAIL rcode must fail');
		assert.equal(rBadRcode.failure.code, 'DNS_QUERY_VERIFY_FAILED');

		const rBizDrop = DnsExec.evaluateDnsPublish(pRef, {previousRuntime: prevRuntime, listeners: {udp: true, tcp: true}, answers: ssRef.answers, localQueries: {'video.invalid': {AAAA: []}}});
		assert.equal(rBizDrop.state, 'old_running');
		assert.equal(rBizDrop.failure.code, 'DNS_QUERY_VERIFY_FAILED');
		assert.equal(rBizDrop.failure.path, 'AAAA');

		const stV4 = makeStore(2, '2');
		stV4.kv.ss_basic_node_ipv4_only = '1';
		const ssV4 = baseScopeState();
		ssV4.answers['n42.purev6.example.invalid'].A = ['203.0.113.42'];
		const pV4 = DnsExec.compileDnsExecPlan({store: stV4, scopeState: ssV4});
		const rLeak = DnsExec.evaluateDnsPublish(pV4, {previousRuntime: prevRuntime, listeners: {udp: true, tcp: true}, answers: ssV4.answers, localQueries: {'n2.dual.example.invalid': {AAAA: ['2001:db8::leak']}}});
		assert.equal(rLeak.state, 'old_running');
		assert.equal(rLeak.failure.code, 'DNS_QUERY_VERIFY_FAILED');

		/* Successful nodeV4Only publish purges ONLY stale node/front AAAA cache, keeping business AAAA cache intact! */
		const rV4Ok = DnsExec.evaluateDnsPublish(pV4, {previousRuntime: prevRuntime, listeners: {udp: true, tcp: true}, answers: ssV4.answers});
		assert.equal(rV4Ok.state, 'loaded');
		assert.equal(rV4Ok.runtime.cache.AAAA['n2.dual.example.invalid'], undefined);
		assert.equal(rV4Ok.runtime.cache.AAAA['n41.front.example.invalid'], undefined);
		assert.deepEqual(rV4Ok.runtime.cache.AAAA['video.invalid'], ['2001:db8::99']);
	}

	/* Hard Violation 1 regression: normalizeDnsReceipt strict loadedVerified & releaseGuard checks */
	{
		const baseRec = {
			requestId: 'U_REC_1', state: 'loaded', savedRevision: 13, loadedRevision: 13,
			bootId: 'B1', wanEpoch: 4, runEpoch: 8,
			components: {dns: 'verified', config: 'verified'}, guardState: 'unchanged',
			rollback: 'not_required', nextAction: 'none', failure: null
		};
		/* Missing listeners or missing verify -> NEVER loadedVerified:true or evidenceLevel:'loaded' */
		const noListeners = DnsExec.normalizeDnsReceipt(baseRec, {verify: {udpReady: true, tcpReady: true, queryReady: true}});
		assert.equal(noListeners.loadedVerified, false);
		assert.equal(noListeners.state, 'unknown');
		assert.equal(noListeners.loadedRevision, null);
		assert.equal(noListeners.evidenceLevel, 'unknown');

		const noVerify = DnsExec.normalizeDnsReceipt(baseRec, {listeners: {udp: true, tcp: true}});
		assert.equal(noVerify.loadedVerified, false);
		assert.equal(noVerify.state, 'unknown');
		assert.equal(noVerify.loadedRevision, null);
		assert.equal(noVerify.evidenceLevel, 'unknown');

		/* components.dns='unchanged' without explicit unchangedNoopVerified -> NEVER loadedVerified:true */
		const unchDns = DnsExec.normalizeDnsReceipt(
			Object.assign({}, baseRec, {components: {dns: 'unchanged', config: 'verified'}}),
			{listeners: {udp: true, tcp: true}, verify: {udpReady: true, tcpReady: true, queryReady: true}}
		);
		assert.equal(unchDns.loadedVerified, false);
		assert.equal(unchDns.state, 'unknown');

		/* Explicit unchangedNoopVerified + full readback -> allowed */
		const unchNoopOk = DnsExec.normalizeDnsReceipt(
			Object.assign({}, baseRec, {components: {dns: 'unchanged', config: 'unchanged'}}),
			{listeners: {udp: true, tcp: true}, verify: {udpReady: true, tcpReady: true, queryReady: true}, unchangedNoopVerified: true}
		);
		assert.equal(unchNoopOk.loadedVerified, true);
		assert.equal(unchNoopOk.evidenceLevel, 'loaded');

		/* guardState:'active' or rollback:'failed' MUST force releaseGuard:false regardless of effectiveState */
		const guardAct = DnsExec.normalizeDnsReceipt(
			Object.assign({}, baseRec, {state: 'old_running', loadedRevision: 12, guardState: 'active', rollback: 'restored'})
		);
		assert.equal(guardAct.releaseGuard, false, 'guardState=active must force releaseGuard=false');
		const rbFailed = DnsExec.normalizeDnsReceipt(
			Object.assign({}, baseRec, {state: 'old_running', loadedRevision: 12, guardState: 'restored', rollback: 'failed'})
		);
		assert.equal(rbFailed.releaseGuard, false, 'rollback=failed must force releaseGuard=false');

		const forged = DnsExec.normalizeDnsReceipt(baseRec, {listeners: {udp: true, tcp: false}, verify: {queryReady: false}, oldDns: 'unverified'});
		assert.equal(forged.state, 'protected');
		assert.equal(forged.loadedRevision, null);
		assert.equal(forged.loadedVerified, false);
		assert.equal(forged.releaseGuard, false);

		/* Round 2 Fix 1 regression: verify.udpReady=false / tcpReady=false / aReady=false / aaaaReady=false
		 * MUST trigger protocolBlocked even when listeners claims {udp:true, tcp:true}! */
		for (const badVer of [
			{udpReady: false, tcpReady: true, queryReady: true},
			{udpReady: true, tcpReady: false, queryReady: true},
			{udpReady: true, tcpReady: true, queryReady: true, aReady: false},
			{udpReady: true, tcpReady: true, queryReady: true, aaaaReady: false}
		]) {
			const resMismatch = DnsExec.normalizeDnsReceipt(baseRec, {
				listeners: {udp: true, tcp: true},
				verify: badVer,
				oldDns: 'unverified'
			});
			assert.equal(resMismatch.loadedVerified, false, 'verify failure must block loadedVerified even when listeners true');
			assert.equal(resMismatch.state, 'protected', 'verify failure + unverified oldDns must fail closed to protected');
			assert.equal(resMismatch.loadedRevision, null);
			assert.equal(resMismatch.releaseGuard, false);
		}
	}
}

/* =========================================================================
 * 4. WAN6 & Concurrency Event Recovery, Wait-Period Mutations, Backoff,
 *    Set Isolation & TCP/DoT Idle-Close Tracker (cfaf202)
 * ========================================================================= */
{
	/* WAN6 delayed -> persistent IPv6 switch config6='node' stays intact */
	const st0 = {config6: 'node', runtime6: 'pending', change4: false, queue: [], backoff: {attempts: 0, delaySec: 0, nextAtSec: 0}};
	const ctxWait = {currentVersion: 20, wanEpoch: 6, tableId: 'T20', wan6Ready: false, nowSec: 100};
	const rDefer = DnsExec.processRecoveryEvents(st0, [{id: 'w1', type: 'wan6_delayed', version: 20, wanEpoch: 6, tableId: 'T20'}], ctxWait);
	assert.equal(rDefer.persistentIpv6Preserved, true);
	assert.equal(rDefer.report.persistentWrites, 0);
	assert.equal(rDefer.state.config6, 'node');
	assert.equal(rDefer.state.runtime6, 'pending');
	assert.equal(rDefer.state.queue.length, 1);

	/* Stale callbacks (old wanEpoch, old version, old tableId, MISSING tableId when context tableId is bound) -> STALE_EVENT_DISCARDED */
	for (const staleEv of [
		{id: 'st-wan', type: 'wan6_ready', version: 20, wanEpoch: 5, tableId: 'T20'},
		{id: 'st-ver', type: 'wan6_ready', version: 19, wanEpoch: 6, tableId: 'T20'},
		{id: 'st-tid', type: 'wan6_ready', version: 20, wanEpoch: 6, tableId: 'T19'},
		{id: 'st-tid-miss', type: 'wan6_ready', version: 20, wanEpoch: 6}
	]) {
		const rs = DnsExec.processRecoveryEvents(rDefer.state, [staleEv], ctxWait);
		assert.equal(rs.dirty, false);
		assert.equal(rs.report.discarded, 1);
		assert.equal(rs.report.applied, 0);
		assert.equal(rs.report.businessWrites, 0);
		assert.equal(rs.report.duplicateRules, 0);
		assert.equal(rs.report.discardedEvents[0].code, 'STALE_EVENT_DISCARDED');
		assert.equal(rs.report.discardedEvents[0].writes, 0);
		assert.equal(rs.report.discardedEvents[0].duplicateRules, 0);
	}

	/* Stale tableId (mismatched OR missing) on pre-queued items during drain -> STALE_EVENT_DISCARDED */
	{
		const stPreQ = {
			config6: 'node',
			runtime6: 'pending',
			queue: [
				{id: 'q-stale-tid', type: 'dns_reload', version: 20, wanEpoch: 6, tableId: 'T19', needsWan6: false, nextAtSec: 0, ok: true},
				{id: 'q-null-tid', type: 'dns_reload', version: 20, wanEpoch: 6, tableId: null, needsWan6: false, nextAtSec: 0, ok: true}
			]
		};
		const rDrainStale = DnsExec.processRecoveryEvents(stPreQ, [], Object.assign({}, ctxWait, {wan6Ready: true}));
		assert.equal(rDrainStale.report.discarded, 2);
		assert.equal(rDrainStale.report.applied, 0);
		assert.equal(rDrainStale.state.queue.length, 0);
	}

	/* Hard Violation 3 regression: source_remove with URL credentials must sanitize BEFORE queueing & applying */
	{
		const rawCredSrc = 'https://user:Pass99@sub.invalid/feed?k=1';
		const rQCred = DnsExec.processRecoveryEvents({}, [
			{id: 'rm-cred', type: 'source_remove', version: 20, wanEpoch: 6, tableId: 'T20', sourceId: rawCredSrc}
		], Object.assign({}, ctxWait, {drainQueue: false}));
		assert.ok(!JSON.stringify(rQCred).includes('Pass99'), 'queued source_remove must not leak credentials');
		assert.equal(rQCred.state.queue[0].payload.sourceId, 'subscription_source');
		const rApplyCred = DnsExec.processRecoveryEvents(rQCred.state, [], Object.assign({}, ctxWait, {wan6Ready: true}));
		assert.ok(!JSON.stringify(rApplyCred).includes('Pass99'));
		assert.deepEqual(rApplyCred.state.removedSources, ['subscription_source']);
	}

	/* During WAN6 wait: (a) redial, (b) disable & user_close cancel queue, (c) plan_switch + dns_reload, (d) source_remove */
	const rRedial = DnsExec.processRecoveryEvents(rDefer.state, [{id: 'rd1', type: 'redial', version: 20, wanEpoch: 6, tableId: 'T20', needsWan6: true}], ctxWait);
	assert.equal(rRedial.state.queue.length, 2);
	assert.equal(rRedial.report.duplicateRules, 0);

	for (const cancelType of ['disable', 'user_close']) {
		const rc = DnsExec.processRecoveryEvents(rRedial.state, [{id: 'c-' + cancelType, type: cancelType, version: 20, wanEpoch: 6, tableId: 'T20'}], ctxWait);
		assert.equal(rc.state.queue.length, 0);
		assert.equal(rc.state.enabled, false);
		assert.equal(rc.report.businessWrites, 0);
		const rAfter = DnsExec.processRecoveryEvents(rc.state, [{id: 'after-' + cancelType, type: 'wan6_ready', version: 20, wanEpoch: 6, tableId: 'T20'}], Object.assign({}, ctxWait, {wan6Ready: true}));
		assert.equal(rAfter.state.queue.length, 0);
		assert.equal(rAfter.report.applied, 0);
		assert.ok(rAfter.report.cancelled >= 1);
	}

	const rPlanAndRm = DnsExec.processRecoveryEvents(rDefer.state, [
		{id: 'ps1', type: 'plan_switch', version: 20, wanEpoch: 6, tableId: 'T20', dnsPlan: '2'},
		{id: 'sd1', type: 'sub_domain', version: 20, wanEpoch: 6, tableId: 'T20', payload: {sourceId: 'subKeep', domain: 'kept.example.invalid'}},
		{id: 'sd2', type: 'sub_domain', version: 20, wanEpoch: 6, tableId: 'T20', payload: {sourceId: 'front1', domain: 'front-new.example.invalid'}},
		{id: 'rm1', type: 'source_remove', version: 20, wanEpoch: 6, tableId: 'T20', sourceId: 'subDrop'}
	], ctxWait);
	assert.equal(rPlanAndRm.state.planSwitch, '2');
	assert.equal(rPlanAndRm.state.domainOverrides.subKeep, 'kept.example.invalid');
	assert.equal(rPlanAndRm.state.domainOverrides.front1, 'front-new.example.invalid');
	assert.ok(rPlanAndRm.state.removedSources.includes('subDrop'));

	/* Spec Finding 6 regression: compile honors runtime.planSwitch (switches store '1' -> '2'),
	 * runtime.domainOverrides on BOTH sources AND frontDomains, and removedSources exclusion! */
	const ssPostRm = baseScopeState({
		runtime: rPlanAndRm.state,
		frontDomains: [
			{sourceId: 'front1', source: 'front_explicit', domain: 'front-old.example.invalid'}
		],
		sources: [
			{id: 'k1', kind: 'node', domain: 'kept-orig.example.invalid', source: 'subKeep', sourceId: 'subKeep', group: 'grp_keep'},
			{id: 'd1', kind: 'node', domain: 'dropped.example.invalid', source: 'subDrop', sourceId: 'subDrop', group: 'grp_drop'}
		]
	});
	const compPostRm = DnsExec.compileDnsExecPlan({store: makeStore(2, '1'), scopeState: ssPostRm});
	assert.equal(compPostRm.dnsPlan, '2', 'runtime.planSwitch must switch active DNS plan on compile');
	assert.equal(compPostRm.planName, 'smartdns');
	assert.ok(!compPostRm.nodeDomains.includes('dropped.example.invalid'));
	assert.ok(compPostRm.nodeDomains.includes('kept.example.invalid'), 'runtime.domainOverrides must override sources entry');
	assert.ok(!compPostRm.nodeDomains.includes('kept-orig.example.invalid'));
	assert.ok(compPostRm.frontDomains.includes('front-new.example.invalid'), 'runtime.domainOverrides must override frontDomains entry');
	assert.ok(!compPostRm.frontDomains.includes('front-old.example.invalid'));

	/* Bounded backoff [60, 180, 300]s & maxAttempts exhaustion */
	const bCtx = {currentVersion: 40, wanEpoch: 9, wan6Ready: true, maxAttempts: 3, retryDelays: [60, 180, 300]};
	const b1 = DnsExec.processRecoveryEvents({}, [{id: 'bf', type: 'dns_reload', version: 40, wanEpoch: 9, ok: false}], Object.assign({}, bCtx, {nowSec: 1000}));
	assert.equal(b1.state.backoff.delaySec, 60);
	assert.equal(b1.state.queue[0].nextAtSec, 1060);
	const bEarly = DnsExec.processRecoveryEvents(b1.state, [], Object.assign({}, bCtx, {nowSec: 1059}));
	assert.equal(bEarly.report.retried, 0);
	assert.equal(bEarly.report.deferred, 1);
	const b2 = DnsExec.processRecoveryEvents(b1.state, [], Object.assign({}, bCtx, {nowSec: 1060}));
	assert.equal(b2.state.backoff.delaySec, 180);
	assert.equal(b2.state.queue[0].nextAtSec, 1240);
	const b3 = DnsExec.processRecoveryEvents(b2.state, [], Object.assign({}, bCtx, {nowSec: 1240}));
	assert.equal(b3.state.queue.length, 0);
	assert.equal(b3.report.exhausted, 1);
	assert.equal(b3.state.failedRetries[0].code, 'RETRY_EXHAUSTED');
	const b4 = DnsExec.processRecoveryEvents(b3.state, [], Object.assign({}, bCtx, {nowSec: 999999}));
	assert.equal(b4.dirty, false);
	assert.equal(b4.report.retried, 0);

	/* Multi-hop node lookup drops stale AAAA cache on every hop & never falls back to direct */
	const hopOk = DnsExec.evaluateNodeLookup({
		nodeV4Only: true, nodeA: 1, dialerA: 1, dialerCache: 'AAAA',
		hops: [
			{role: 'landing', domain: 'landing.example.invalid', a: 1, aaaa: 1, cachedFamily: 'AAAA'},
			{role: 'dialer', domain: 'front.example.invalid', a: 1, aaaa: 1, cachedFamily: 'AAAA'}
		]
	});
	assert.equal(hopOk.path, 'ok');
	assert.equal(hopOk.reuseAAAA, false);
	assert.ok(hopOk.hops.every(h => h.cacheDropped === true && h.query === 'A' && h.ok === true));

	const hopNoA = DnsExec.evaluateNodeLookup({
		nodeV4Only: true, nodeA: 1,
		hops: [
			{role: 'landing', domain: 'landing.example.invalid', a: 1, aaaa: 1},
			{role: 'dialer', domain: 'v6front.example.invalid', a: 0, aaaa: 1}
		]
	});
	assert.equal(hopNoA.code, 'NO_NODE_A');
	assert.equal(hopNoA.silentDirect, false);

	/* Set isolation cross-check against real #101 Fss4Wblist */
	assert.deepEqual(DnsExec.SET_ISOLATION_BASE.staticWblistSets.slice().sort(), Wblist.STATIC_SET_NAMES.slice().sort());
	assert.deepEqual(DnsExec.SET_ISOLATION_BASE.dnsDynamicSets.slice().sort(), Wblist.DYNAMIC_SET_NAMES.slice().sort());
	assert.deepEqual(DnsExec.SET_ISOLATION_BASE.shuntDerivedSets.slice().sort(), Wblist.SHUNT_SET_NAMES.slice().sort());

	/* Controlled TCP/DoT upstream idle-connection close handling (cfaf202) */
	const idle0 = DnsExec.trackIdleConnection(null, [
		{type: 'connect', tsSec: 10},
		{type: 'query_ok', tsSec: 11},
		{type: 'idle_close', tsSec: 70},
		{type: 'reconnect_ok', tsSec: 71},
		{type: 'query_timeout', tsSec: 130},
		{type: 'reconnect_ok', tsSec: 131}
	], {protocol: 'dot', upstream: 'dns-trust.example.invalid:853'});
	assert.equal(idle0.closedIdleCount, 1);
	assert.equal(idle0.reconnectCount, 2);
	assert.equal(idle0.timeoutErrorCount, 1);
	assert.equal(idle0.unrecoveredTimeoutCount, 0);
	assert.equal(idle0.activeConnections, 1);
	assert.equal(idle0.leakedConnections, 0);
	assert.equal(idle0.healthy, true);
	assert.equal(idle0.telemetry.timeoutErrorCount, 1);
	assert.equal(idle0.telemetry.reconnectCount, 2);
	assert.equal(idle0.telemetry.peakConnections, 1);
	assert.equal(idle0.externalProbesSent, 0);
	assert.equal(idle0.evidence.simulatedHarness, 'pass');
	assert.equal(idle0.evidence.realNetworkTransport, 'untested', 'must honestly mark real network transport untested');
	assert.equal(idle0.evidence.routerHardware, 'untested', 'must honestly mark router hardware untested');

	/* Spec Finding 8 regression: unrecovered timeout MUST mark healthy:false and record timeout/occupancy telemetry */
	const idleTimeoutFail = DnsExec.trackIdleConnection(null, [
		{type: 'connect', tsSec: 10},
		{type: 'query_timeout', tsSec: 40}
	], {protocol: 'dot', upstream: 'dns-trust.example.invalid:853', maxConnections: 4});
	assert.equal(idleTimeoutFail.timeoutErrorCount, 1);
	assert.equal(idleTimeoutFail.unrecoveredTimeoutCount, 1);
	assert.equal(idleTimeoutFail.healthy, false, 'unrecovered timeout must mark healthy:false');
	assert.equal(idleTimeoutFail.evidence.simulatedHarness, 'fail');
	assert.equal(idleTimeoutFail.telemetry.unrecoveredTimeoutCount, 1);
	assert.equal(idleTimeoutFail.telemetry.peakConnections, 1);
}

/* =========================================================================
 * 5. Shared Page Linkage (#90/#91/#102/#103), Real #90/#102 Wiring &
 *    Adversarial Redaction
 * ========================================================================= */
{
	const SECRETS = [
		'SUPER_SECRET_PASS_8811',
		'eyJhbGciOiJIUzI1NiJ9.SECRET_JWT_PAYLOAD_125',
		'https://alice:SecretPwd99@sub.example.invalid/feed?token=TOK_SUB_999',
		'vless://uuid-1234-secret@edge.example.invalid:443#secret'
	];
	const st = makeStore(2, '2');
	st.kv.ss_basic_password = SECRETS[0];
	st.kv.ss_online_links = SECRETS[2];
	const ss = baseScopeState({
		sources: [
			{id: 'c1', kind: 'node', domain: 'conflict-secret.example.invalid', source: SECRETS[2], group: 'grp_one', upstream: 'chn'},
			{id: 'c2', kind: 'node', domain: 'conflict-secret.example.invalid', source: 'airClean', group: 'grp_two', upstream: 'tls:198.51.100.9'}
		]
	});
	const ctrl = DnsExec.createDnsExecController({
		store: st,
		scopeState: ss,
		epoch: makeEpoch(),
		tableId: 'T_OBS_12',
		secrets: SECRETS
	});
	ctrl.recordIdleEvents([{type: 'connect'}, {type: 'idle_close'}, {type: 'reconnect_ok'}]);
	ctrl.simulatePublish({listeners: {udp: true, tcp: false}, oldDns: 'unverified', answers: ss.answers});

	assert.deepEqual(DnsExec.LINKED_PAGES, ['#90', '#91', '#102', '#103']);
	for (const [page, wantId] of [
		['#90', '#90'], ['devices', '#90'], ['network', '#90'], ['net', '#90'], ['wan', '#90'], ['dualstack', '#90'],
		['#91', '#91'], ['diag', '#91'], ['checks', '#91'],
		['#102', '#102'], ['dns', '#102'], ['dns-config', '#102'], ['china', '#102'], ['smart', '#102'],
		['#103', '#103'], ['dig', '#103'], ['logs', '#103'], ['dns-test', '#103'], ['history-logs', '#103']
	]) {
		const vmObs = ctrl.getObservation(page);
		assert.equal(vmObs.ok, true);
		assert.equal(vmObs.page, page);
		assert.equal(vmObs.pageId, wantId);
		assert.deepEqual(vmObs.linkedPages, ['#90', '#91', '#102', '#103']);
		assert.equal(vmObs.expected.dnsPlan, '2');
		assert.equal(vmObs.listeners.udp.ready, true);
		assert.equal(vmObs.listeners.tcp.ready, false);
		assert.equal(vmObs.listeners.dualProtocolReady, false);
		assert.equal(vmObs.running.state, 'protected');
		assert.equal(vmObs.running.loadedRevision, null);
		assert.equal(vmObs.running.loadedVerified, false);
		assert.equal(vmObs.resourceDigest.expected, 'rules1');
		assert.equal(vmObs.lastFailure.code, 'DNS_PROTOCOL_NOT_READY');
		assert.equal(vmObs.sourceConflicts.length, 1);
		assert.deepEqual(vmObs.sourceConflicts[0].sources, ['airClean', 'subscription_source']);
		assert.ok(vmObs.sourceConflicts[0].domain.includes('***'));
		assert.equal(vmObs.externalProbesSent, 0);
		assert.equal(vmObs.defaultExternalProbe, false);
		assert.equal(vmObs.idleConnection.evidence.realNetworkTransport, 'untested');
		const rawObs = JSON.stringify(vmObs);
		for (const leak of [
			'SUPER_SECRET_PASS_8811', 'SECRET_JWT_PAYLOAD_125', 'SecretPwd99', 'TOK_SUB_999',
			'NodeSecretPassword-7701', 'NodeUuidSecret-9902', 'very-secret-token-5501',
			'conflict-secret.example.invalid', 'https://alice:'
		]) {
			assert.ok(!rawObs.includes(leak), 'page observation leaked secret/raw domain: ' + leak);
		}
	}

	/* Spec Finding 3 & Round 2 Fix 3 regression: unrequested pages (#83/#85/failover/health/nodes/shunt) strictly rejected */
	for (const badPage of ['#83', '#85', 'nodes', 'shunt', 'health', 'failover', 'fail']) {
		const badObs = ctrl.getObservation(badPage);
		assert.equal(badObs.ok, false, 'unrequested page must be rejected: ' + badPage);
		assert.equal(badObs.code, 'UNSUPPORTED_PAGE');
		assert.equal(badObs.pageId, null);
		assert.deepEqual(badObs.linkedPages, ['#90', '#91', '#102', '#103']);
	}

	/* Round 2 Fix 4 regression: omitted verify.ownerOk stays null (not coerced to false) */
	{
		const obsOmitOwner = DnsExec.buildPageObservation({
			page: '#102',
			plan: ctrl.getPlan(),
			listeners: {udp: true, tcp: true},
			verify: {udpReady: true, tcpReady: true, queryReady: true}
		});
		assert.strictEqual(obsOmitOwner.listeners.ownerOk, null, 'omitted verify.ownerOk must stay null');
	}

	/* Hard Violation 2 regression: buildPageObservation NEVER synthesizes running.state='loaded' or non-null loadedRevision solely from rt.published! */
	{
		const rawRtOnly = DnsExec.buildPageObservation({
			page: '#102',
			plan: ctrl.getPlan(),
			runtime: {published: true, dnsPlan: '2', loadedRevision: 12, resourceDigest: 'rules1'}
		});
		assert.equal(rawRtOnly.running.loadedVerified, false);
		assert.equal(rawRtOnly.running.loadedRevision, null, 'must never report non-null loadedRevision when unverified');
		assert.equal(rawRtOnly.running.state, 'reconcile_required');
		assert.notEqual(rawRtOnly.running.state, 'loaded');
		assert.equal(rawRtOnly.evidenceLevel, 'unknown');
		assert.equal(rawRtOnly.readinessLayers.dns.evidenceLevel, 'unknown');
	}

	/* Spec Finding 1 regression: real read-only linkage in #90 (Fss4Network) & #102 (Fss4DnsConfig) + safe absent fallback */
	{
		const netCenter = Network.createNetworkCenter({
			kv: st.kv,
			epoch: makeEpoch(),
			dnsExecScopeState: ss,
			dnsExecListeners: {udp: true, tcp: false},
			dnsExecLastFailure: {code: 'DNS_PROTOCOL_NOT_READY', path: 'tcp'},
			dnsExecBackoff: {attempts: 1, delaySec: 60, nextAtSec: 1060},
			secrets: SECRETS
		});
		const netVm = netCenter.getViewModel('devices');
		assert.equal(netVm.dnsExecObservation.available, true);
		assert.equal(netVm.dnsExecObservation.pageId, '#90');
		assert.equal(netVm.dnsExecObservation.expected.dnsPlan, '2');
		assert.equal(netVm.dnsExecObservation.listeners.udp.ready, true);
		assert.equal(netVm.dnsExecObservation.listeners.tcp.ready, false);
		assert.equal(netVm.dnsExecObservation.sourceConflicts.length, 1);
		assert.equal(netVm.dnsExecObservation.lastFailure.code, 'DNS_PROTOCOL_NOT_READY');
		assert.equal(netVm.dnsExecObservation.nextRetryAt.delaySec, 60);
		assert.equal(netVm.dnsExecObservation.externalProbesSent, 0);
		assert.ok(!JSON.stringify(netVm.dnsExecObservation).includes('SecretPwd99'));

		const netFallback = Network.createNetworkCenter({kv: st.kv, epoch: makeEpoch(), dnsExec: null});
		assert.equal(netFallback.getViewModel('devices').dnsExecObservation.available, false);
		assert.equal(netFallback.getViewModel('devices').dnsExecObservation.evidenceLevel, 'unknown');

		const dnsStore = DnsConfig.createDnsConfigStore({
			kv: st.kv,
			epoch: makeEpoch(),
			dnsSources: ss.sources,
			runtimeEvidence: {
				state: 'protected', savedRevision: 13, loadedRevision: null,
				listeners: {udp: true, tcp: false},
				failure: {code: 'DNS_PROTOCOL_NOT_READY', path: 'tcp'}
			},
			dnsExecBackoff: {attempts: 2, delaySec: 180, nextAtSec: 1180},
			secrets: SECRETS
		});
		const dnsVm = dnsStore.getViewModel('dns');
		assert.equal(dnsVm.dnsExecObservation.available, true);
		assert.equal(dnsVm.dnsExecObservation.pageId, '#102');
		assert.equal(dnsVm.dnsExecObservation.expected.dnsPlan, '2');
		assert.equal(dnsVm.dnsExecObservation.running.state, 'protected');
		assert.equal(dnsVm.dnsExecObservation.running.loadedRevision, null);
		assert.equal(dnsVm.dnsExecObservation.listeners.udp.ready, true);
		assert.equal(dnsVm.dnsExecObservation.listeners.tcp.ready, false);
		assert.equal(dnsVm.dnsExecObservation.sourceConflicts.length, 1);
		assert.equal(dnsVm.dnsExecObservation.lastFailure.code, 'DNS_PROTOCOL_NOT_READY');
		assert.equal(dnsVm.dnsExecObservation.nextRetryAt.delaySec, 180);
		assert.equal(dnsVm.dnsExecObservation.externalProbesSent, 0);
		assert.ok(!JSON.stringify(dnsVm.dnsExecObservation).includes('SecretPwd99'));

		const dnsFallback = DnsConfig.createDnsConfigStore({kv: st.kv, epoch: makeEpoch(), dnsExec: null});
		assert.equal(dnsFallback.getViewModel('dns').dnsExecObservation.available, false);
		assert.equal(dnsFallback.getViewModel('dns').dnsExecObservation.evidenceLevel, 'unknown');

		/* Round 2 Fix 2 regression: #102 absent runtimeEvidence MUST report unknown listeners (NOT fabricated failed!),
		 * AND verified loaded runtimeEvidence MUST preserve loadedVerified:true & running.state:'loaded'! */
		const dnsNoEv = DnsConfig.createDnsConfigStore({kv: st.kv, epoch: makeEpoch(), secrets: SECRETS});
		const noEvObs = dnsNoEv.getDnsExecObservation('dns');
		assert.equal(noEvObs.available, true);
		assert.strictEqual(noEvObs.listeners.udp.ready, null, 'absent runtimeEvidence must not fabricate udp ready=false');
		assert.equal(noEvObs.listeners.udp.status, 'unknown');
		assert.strictEqual(noEvObs.listeners.tcp.ready, null, 'absent runtimeEvidence must not fabricate tcp ready=false');
		assert.equal(noEvObs.listeners.tcp.status, 'unknown');
		assert.equal(noEvObs.running.state, 'unknown');
		assert.equal(noEvObs.running.loadedVerified, false);

		const dnsLoadedEv = DnsConfig.createDnsConfigStore({
			kv: st.kv,
			epoch: makeEpoch(),
			runtimeEvidence: {
				state: 'loaded',
				savedRevision: 12,
				loadedRevision: 12,
				generation: 'verified',
				process: 'verified',
				listeners: {udp: true, tcp: true},
				query: {queryReady: true, aReady: true, aaaaReady: true},
				firewall: 'verified',
				guardState: 'unchanged',
				rollback: 'not_required'
			},
			secrets: SECRETS
		});
		const loadedEvObs = dnsLoadedEv.getDnsExecObservation('dns');
		assert.equal(loadedEvObs.available, true);
		assert.equal(loadedEvObs.running.state, 'loaded', 'verified loaded runtimeEvidence in #102 must preserve loaded state');
		assert.equal(loadedEvObs.running.loadedVerified, true);
		assert.equal(loadedEvObs.running.loadedRevision, 12);
		assert.equal(loadedEvObs.evidenceLevel, 'loaded');
		assert.equal(loadedEvObs.listeners.udp.status, 'verified');
		assert.equal(loadedEvObs.listeners.tcp.status, 'verified');
		assert.equal(loadedEvObs.listeners.query.ready, true);
		assert.equal(loadedEvObs.listeners.query.aReady, true);
		assert.equal(loadedEvObs.listeners.query.aaaaReady, true);
	}

	/* Hard Violation 4 regression: redactTree covers subscription & bare token while preserving ss_subprof_ids;
	 * redactText strips userinfo from ALL URI schemes (e.g., tls://alice:secret@host:853 -> tls://[REDACTED]@host:853) */
	{
		const treeOut = DnsExec.redactTree({
			ss_basic_subscription_url: 'https://clean-sub.example.invalid/list',
			ss_subprof_1_url: 'https://profile.example.invalid/feed',
			ss_subprof_ids: '1,2,3',
			token: 'BARE_TOKEN_VAL_99',
			normalKey: 'ok'
		}, SECRETS);
		assert.equal(treeOut.ss_basic_subscription_url, '[REDACTED]');
		assert.equal(treeOut.ss_subprof_1_url, '[REDACTED]');
		assert.equal(treeOut.ss_subprof_ids, '1,2,3', 'ss_subprof_ids MUST stay preserved/unredacted');
		assert.equal(treeOut.token, '[REDACTED]');
		assert.equal(treeOut.normalKey, 'ok');

		const tlsRed = DnsExec.redactText('tls://alice:secret@host.example.invalid:853 dot://bob:pw99@dns.example.invalid:853');
		assert.equal(tlsRed, 'tls://[REDACTED]@host.example.invalid:853 dot://[REDACTED]@dns.example.invalid:853');
		assert.ok(!tlsRed.includes('alice:secret') && !tlsRed.includes('bob:pw99'));

		const red = DnsExec.redactText(
			'Authorization: Bearer ' + SECRETS[1] + ' Cookie: sid=COOKIE_999 ' + SECRETS[3] + ' password="QUOTED_PW_125" ' + SECRETS[2],
			SECRETS
		);
		for (const leak of [SECRETS[1], 'COOKIE_999', 'uuid-1234-secret', 'QUOTED_PW_125', 'SecretPwd99', 'TOK_SUB_999']) {
			assert.ok(!red.includes(leak), 'redactText leaked: ' + leak);
		}
	}
}

/* =========================================================================
 * 6. All 12 Indexed Stage 0 Cases across BOTH ChinaDNS-NG & SmartDNS
 *    (S107-07,11,14,15; S108-02,05,06,08,09,20; S109-05,08)
 * ========================================================================= */
{
	assert.equal(DnsExec.INDEXED_STAGE0_CASES.length, 12);
	const EP = makeEpoch();

	/* S107-07: DNS UDP-only with unverified old DNS -> protected, loadedRevision: null, releaseGuard: false (both plans) */
	for (const planVal of ['1', '2']) {
		const p = DnsExec.compileDnsExecPlan({store: makeStore(2, planVal), scopeState: baseScopeState(), tableId: 'T12'});
		const r = DnsExec.evaluateDnsPublish(p, {listeners: {udp: true, tcp: false}, oldDns: 'unverified'});
		assert.equal(r.state, 'protected', 'S107-07 plan ' + planVal);
		assert.equal(r.loadedRevision, null);
		assert.equal(r.releaseGuard, false);
		assert.equal(r.guardState, 'active');
	}

	/* S107-11: DNS-only plan vs adding nodeV4Only escalates effects [reload_dns -> full_restart] & reusePlan: false */
	for (const planVal of ['1', '2']) {
		const st = makeStore(2, '1');
		const ss = baseScopeState();
		ss.answers['n42.purev6.example.invalid'].A = ['203.0.113.42'];
		const pDnsOnly = DnsExec.compileDnsExecPlan({
			store: st, scopeState: ss,
			changes: [{field: 'ss_basic_dns_plan', before: '1', after: planVal}]
		});
		assert.ok(pDnsOnly.effects.includes('reload_dns'));
		assert.ok(!pDnsOnly.effects.includes('full_restart'));
		const pWithV4 = DnsExec.compileDnsExecPlan({
			store: st, scopeState: ss,
			changes: [
				{field: 'ss_basic_dns_plan', before: '1', after: planVal},
				{field: 'ss_basic_node_ipv4_only', before: '0', after: '1'}
			]
		});
		assert.ok(pWithV4.effects.includes('full_restart'));
		const replan = DnsExec.evaluateDnsPublish(pWithV4, {priorPlan: pDnsOnly});
		assert.equal(replan.code, 'REPLAN');
		assert.equal(replan.reusePlan, false);
		assert.equal(replan.writes, 0);
	}

	/* S107-14: power loss after saved before load -> old_running, autoApply: false */
	for (const planVal of ['1', '2']) {
		const p = DnsExec.compileDnsExecPlan({store: makeStore(2, planVal), scopeState: baseScopeState()});
		const r14 = DnsExec.evaluateDnsPublish(p, {cut: 'saved', saved: 13, loaded: 12, verified: true});
		assert.equal(r14.state, 'old_running');
		assert.equal(r14.savedRevision, 13);
		assert.equal(r14.loadedRevision, 12);
		assert.equal(r14.autoApply, false);
	}

	/* S107-15: disconnect during loading with guard & no runtimeProof -> protected, loadedRevision: null, autoRetry: false */
	for (const planVal of ['1', '2']) {
		const p = DnsExec.compileDnsExecPlan({store: makeStore(2, planVal), scopeState: baseScopeState()});
		const r15 = DnsExec.evaluateDnsPublish(p, {cut: 'loading', runtimeProof: false, guard: true});
		assert.equal(r15.state, 'protected');
		assert.equal(r15.loadedRevision, null);
		assert.equal(r15.autoRetry, false);
		assert.equal(r15.releaseGuard, false);
	}

	/* S108-02: MAC binding across IP renew (v4/v6 mac, dns: TV, ext: false) across BOTH ChinaDNS-NG & SmartDNS */
	{
		const snap02 = {
			snapshotId: 'S108_02', epoch: EP, schema: 2, edition: 'full',
			nodes: [{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready', server: 'n2.invalid', a: ['203.0.113.2'], aaaa: ['2001:db8::2']}],
			refs: [
				{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
				{owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null}
			],
			rules: [],
			kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_node_ipv4_only: '0'},
			acl: {rows: [{index: 1, id: 'TV', match: 'mac', ip: null, mac: '02:00:00:00:00:26', name: 'TV', mode: '7', port: 'all', udp: null, quic: null}], mainMode: 7, dnsHijack: true},
			capabilities: {udp: true, ext: false, mangle: true}
		};
		const par02 = DnsExec.evaluateDualResolverParity({
			snapshot: snap02, epoch: EP, entry6: true, policy6: 'override',
			samples: [
				{label: 'tv_v4_renew', family: '4', source4: '192.0.2.99', mac: '02:00:00:00:00:26', domain: 'app.invalid'},
				{label: 'tv_v6_renew', family: '6', source4: '', mac: '02:00:00:00:00:26', domain: 'app.invalid'}
			]
		});
		assert.equal(par02.ok, true);
		assert.equal(par02.parityOk, true);
		for (const rn of ['china', 'smart']) {
			assert.equal(par02.byResolver[rn].traces[0].trace.aclId, 'TV');
			assert.equal(par02.byResolver[rn].traces[1].trace.aclId, 'TV');
			assert.equal(par02.byResolver[rn].traces[0].trace.ext, false);
		}
	}

	/* S108-05 & S108-06: pure-AAAA NO_NODE_A + multi-hop dialer cache AAAA drop across BOTH ChinaDNS-NG & SmartDNS */
	for (const planVal of ['1', '2']) {
		const st05 = makeStore(2, planVal);
		st05.kv.ss_basic_node_ipv4_only = '1';
		const ss05 = baseScopeState();
		const p05 = DnsExec.compileDnsExecPlan({store: st05, scopeState: ss05, tableId: 'T_S108_05_' + planVal});
		assert.equal(p05.precheck.ok, false, 'S108-05 compile precheck must fail on plan ' + planVal);
		assert.equal(p05.precheck.code, 'NO_NODE_A');
		assert.equal(p05.businessIPv6.aaaa, 'keep');

		const nl05 = DnsExec.evaluateNodeLookup({nodeV4Only: true, nodeA: 0, nodeAAAA: 1, business6: ['node', 'inherit', 'reject']});
		assert.equal(nl05.code, 'NO_NODE_A');
		assert.equal(nl05.silentDirect, false);
		assert.equal(nl05.dropAllAAAA, false);
		assert.deepEqual(nl05.businessAAAA, ['keep', 'keep', 'filter']);
		assert.equal(nl05.code, Routes.nodeLookupDecision({nodeV4Only: true, nodeA: 0, nodeAAAA: 1, business6: ['node', 'inherit', 'reject']}).code);
		assert.equal(nl05.code, DnsConfig.evaluateNodeLookup({nodeV4Only: true, nodeA: 0, nodeAAAA: 1, business6: ['node', 'inherit', 'reject']}).code);

		/* S108-06: multi-hop dialer cache AAAA drop verified on publish + lookup for BOTH plans */
		ss05.answers['n42.purev6.example.invalid'].A = ['203.0.113.42'];
		const p06 = DnsExec.compileDnsExecPlan({store: st05, scopeState: ss05, tableId: 'T_S108_06_' + planVal});
		const pub06 = DnsExec.evaluateDnsPublish(p06, {
			previousRuntime: {
				published: true, version: 12, loadedRevision: 12, runEpoch: 7,
				cache: {A: {}, AAAA: {'n2.dual.example.invalid': ['2001:db8::2'], 'n41.front.example.invalid': ['2001:db8::41'], 'video.invalid': ['2001:db8::99']}}
			},
			listeners: {udp: true, tcp: true},
			answers: ss05.answers
		});
		assert.equal(pub06.state, 'loaded');
		assert.equal(pub06.runtime.cache.AAAA['n41.front.example.invalid'], undefined, 'S108-06 front dialer AAAA cache must drop on plan ' + planVal);
		assert.deepEqual(pub06.runtime.cache.AAAA['video.invalid'], ['2001:db8::99']);

		const nl06 = DnsExec.evaluateNodeLookup({nodeV4Only: true, landingA: 1, dialerCache: 'AAAA', dialerA: 1});
		assert.equal(nl06.reuseAAAA, false);
		assert.equal(nl06.query, 'A');
		assert.equal(nl06.path, 'ok');
		assert.equal(nl06.dialer.cacheDropped, true);
	}

	/* S108-08: WAN6 delayed + stale callback epoch 4 vs wanEpoch 5 across BOTH ChinaDNS-NG & SmartDNS */
	for (const planVal of ['1', '2']) {
		const p08 = DnsExec.compileDnsExecPlan({store: makeStore(2, planVal), scopeState: baseScopeState(), epoch: makeEpoch({wanEpoch: 5}), tableId: 'T_S108_08_' + planVal});
		const r08 = DnsExec.processRecoveryEvents(
			{config6: 'node', runtime6: 'pending', change4: false, queue: []},
			[{id: 'cb4', type: 'wan6_callback', version: 12, wanEpoch: 4, tableId: p08.tableId}],
			{currentVersion: 13, wanEpoch: 5, tableId: p08.tableId, wan6Ready: true, nowSec: 110}
		);
		assert.equal(r08.dirty, false);
		assert.equal(r08.report.discarded, 1);
		assert.equal(r08.state.config6, 'node');
		assert.equal(r08.state.runtime6, 'pending');
		assert.equal(r08.state.change4, false);
	}

	/* S108-09: overlapping domain across 4 vectors (AB/BA x override/fallback/reject) on BOTH ChinaDNS-NG & SmartDNS */
	{
		const vectors = [
			{order: 'AB', policy: 'override', b6: '4', wantV4: '1', wantV6: '4', wantFilter: false},
			{order: 'AB', policy: 'fallback', b6: '4', wantV4: '1', wantV6: '1', wantFilter: false},
			{order: 'BA', policy: 'override', b6: '4', wantV4: '2', wantV6: '4', wantFilter: false},
			{order: 'AB', policy: 'override', b6: 'reject', wantV4: '1', wantV6: 'reject', wantFilter: true}
		];
		for (const vec of vectors) {
			const ruleA = {id: 'A', enabled: 1, target_node_id: '1', ipv6_mode: 'inherit', domains: ['overlap.invalid']};
			const ruleB = {id: 'B', enabled: 1, target_node_id: '2', ipv6_mode: vec.b6 === 'reject' ? 'reject' : 'node', ipv6_node_id: vec.b6 === 'reject' ? null : '4', domains: ['overlap.invalid']};
			const rules = vec.order === 'AB' ? [ruleA, ruleB] : [ruleB, ruleA];
			const snap09 = {
				snapshotId: 'S108_09', epoch: EP, schema: 2, edition: 'full',
				nodes: [
					{locator: 1, uid: 'A:u1', identity: 'u1', source: 'A', type: 4, state: 'ready', server: 'n1.invalid', a: ['203.0.113.1'], aaaa: ['2001:db8::1']},
					{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready', server: 'n2.invalid', a: ['203.0.113.2'], aaaa: ['2001:db8::2']},
					{locator: 4, uid: 'A:u4', identity: 'u4', source: 'A', type: 4, state: 'ready', server: 'n4.invalid', a: ['203.0.113.4'], aaaa: ['2001:db8::4']},
					{locator: 5, uid: 'A:u5', identity: 'u5', source: 'A', type: 4, state: 'ready', server: 'n5.invalid', a: ['203.0.113.5'], aaaa: ['2001:db8::5']}
				],
				refs: [
					{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
					{owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
					{owner: 'sys', role: 'ipv6', family: '6', active: true, binding: 'fixed', uid: 'A:u5', locator: 5, front: 'inherit', frontUid: null},
					{owner: 'A', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u1', locator: 1, front: 'inherit', frontUid: null},
					{owner: 'A', role: 'service', family: '6', active: true, binding: 'inherit', uid: null, locator: null, front: 'inherit', frontUid: null},
					{owner: 'B', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
					vec.b6 === 'reject'
						? {owner: 'B', role: 'service', family: '6', active: true, binding: 'reject', uid: null, locator: null, front: 'inherit', frontUid: null}
						: {owner: 'B', role: 'service', family: '6', active: true, binding: 'fixed', uid: 'A:u4', locator: 4, front: 'inherit', frontUid: null}
				],
				rules: rules,
				global6: {mode: 'node', targetUid: 'A:u5', id: 'global'},
				kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_node_ipv4_only: '0', ss_basic_proxy_ipv6_priority: vec.policy},
				acl: {rows: [], mainMode: 7, dnsHijack: true},
				capabilities: {udp: true, ext: true, mangle: true}
			};
			const par09 = DnsExec.evaluateDualResolverParity({
				snapshot: snap09, epoch: EP, entry6: true, policy6: vec.policy,
				samples: [
					{label: 'v4', family: '4', domain: 'overlap.invalid'},
					{label: 'v6', family: '6', domain: 'overlap.invalid'}
				]
			});
			assert.equal(par09.parityOk, true, 'S108-09 china vs smart parity');
			for (const rn of ['china', 'smart']) {
				const t4 = par09.byResolver[rn].traces[0].trace;
				const t6 = par09.byResolver[rn].traces[1].trace;
				assert.ok(t4.path.includes('A:u' + vec.wantV4), 'S108-09 v4 target');
				if (vec.wantV6 === 'reject') {
					assert.equal(t6.action, 'reject');
					assert.equal(t6.dnsAAAA, 'filter');
					assert.equal(t4.dnsA, 'keep');
				} else {
					assert.ok(t6.path.includes('A:u' + vec.wantV6), 'S108-09 v6 target');
					assert.equal(t6.dnsAAAA === 'filter', vec.wantFilter);
				}
			}
		}
	}

	/* S108-20: sameCount + digestChanged -> invalidate: true, orderedDiff/dnsDiff/aclDiff === 0 across cold/partial x china/smart */
	{
		const stOld = makeStore(2, '1');
		const stNew = makeStore(2, '1');
		stNew.epoch.resourceDigest = 'rules2';
		const ss = baseScopeState();
		for (const planVal of ['1', '2']) {
			stOld.kv.ss_basic_dns_plan = planVal;
			stNew.kv.ss_basic_dns_plan = planVal;
			const pOld = DnsExec.compileDnsExecPlan({store: stOld, scopeState: ss, runner: 'cold'});
			const pNewCold = DnsExec.compileDnsExecPlan({store: stNew, scopeState: ss, runner: 'cold'});
			const pNewPartial = DnsExec.compileDnsExecPlan({store: stNew, scopeState: ss, runner: 'partial'});
			assert.notEqual(pOld.candidateDigest, pNewCold.candidateDigest, 'S108-20 digest change must invalidate');
			assert.equal(pNewCold.candidateDigest, pNewPartial.candidateDigest, 'S108-20 cold vs partial must match');
			assert.deepEqual(pNewCold.directGroups, pNewPartial.directGroups);
			assert.deepEqual(pNewCold.configRefs, pNewPartial.configRefs);
		}
	}

	/* S109-05 (redial + switch concurrency) & S109-08 (3-success recovery streak & restart cap) across BOTH DNS plans via REAL Fss4Health */
	for (const planVal of ['1', '2']) {
		const tid = 'T_S109_' + planVal;
		const s10905 = DnsExec.evaluateWanFailoverConflict({
			sampleEpoch: 4, wanEpoch: 5, coreRestart: true, tableId: tid,
			queuedCallbacks: [
				{id: 'cb-stale-4', type: 'wan6_ready', version: 12, wanEpoch: 4, tableId: tid},
				{id: 'cb-cur-5', type: 'wan6_ready', version: 12, wanEpoch: 5, tableId: tid}
			]
		});
		assert.equal(s10905.engine, 'Fss4Health');
		assert.equal(s10905.first, 'wan');
		assert.equal(s10905.effectiveWanEpoch, 5);
		assert.equal(s10905.window, 0);
		assert.equal(s10905.switches, 0);
		assert.equal(s10905.staleCallbacksDiscarded, 1);
		assert.equal(s10905.currentCallbacksApplied, 1);
		assert.equal(s10905.oldCallbacksReplayed, 0);

		const s10908 = DnsExec.evaluateWanFailoverConflict({
			successIds: ['s1', 's1', 's2', 's3'],
			restartAttempts: 3,
			wanEpoch: 5
		});
		assert.equal(s10908.engine, 'Fss4Health');
		assert.deepEqual(s10908.streak, [1, 1, 2, 3]);
		assert.equal(s10908.resetAt, 's3');
		assert.equal(s10908.restartLockedBeforeReset, true);
		assert.equal(s10908.restartLockedAfterStreak, false);
		assert.equal(s10908.fourthBeforeReset, false);
		assert.ok(Health && typeof Health.computeHealthEvaluate === 'function', 'Fss4Health loaded alongside Fss4DnsExec');
	}
}

/* =========================================================================
 * 7. Real Linux Shell Parity against ss_fss4_dns.sh + ss_fss4_txn.sh
 *    (Default sh, BusyBox ash, and BusyBox Applets)
 * ========================================================================= */
function runRealShellParity() {
	if (process.platform === 'win32') return;
	const useBusybox = process.env.FSS4_DNS_EXEC_JS_BUSYBOX === '1' || process.env.FSS4_BUSYBOX_APPLETS === '1';
	const busybox = process.env.FSS_TEST_BUSYBOX || '/usr/bin/busybox';
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-dnsexec-sh-'));
	try {
		const binSpy = path.join(tmp, 'bin_spy');
		const scratch = path.join(tmp, 'scratch');
		const txnDir = path.join(tmp, 'txn');
		const lockDir = path.join(tmp, 'lock');
		fs.mkdirSync(binSpy, {mode: 0o700});
		fs.mkdirSync(scratch, {mode: 0o700});
		fs.mkdirSync(lockDir, {mode: 0o700});

		const spyLog = path.join(tmp, 'spies.log');
		fs.writeFileSync(spyLog, '');
		for (const spy of ['dbus', 'dummy_script.sh', 'service', 'iptables', 'ip6tables', 'nft', 'chinadns-ng', 'smartdns', 'dnsmasq', 'dig', 'nslookup', 'curl', 'ping']) {
			const sp = path.join(binSpy, spy);
			fs.writeFileSync(sp, '#!/bin/sh\nprintf "%s $*\\n" "' + spy + '" >> "' + spyLog + '"\nexit 0\n', {mode: 0o755});
		}

		let appletDir = null;
		if (process.env.FSS4_BUSYBOX_APPLETS === '1') {
			appletDir = path.join(tmp, 'applets');
			fs.mkdirSync(appletDir, {mode: 0o700});
			const listRes = spawnSync(busybox, ['--list'], {encoding: 'utf8', timeout: 15000});
			const listed = new Set(listRes.stdout.split(/\s+/).filter(Boolean));
			for (const a of ['sha256sum', 'awk', 'mktemp', 'cat', 'chmod', 'rm', 'mkdir', 'cp', 'mv', 'stat', 'sync', 'flock', 'sleep', 'head', 'df', 'sort', 'wc', 'tr', 'sed']) {
				if (listed.has(a)) fs.symlinkSync(busybox, path.join(appletDir, a));
			}
		}

		const storePath = path.join(tmp, 'store.json');
		const ssPath = path.join(tmp, 'scope-state.json');
		const opPath = path.join(tmp, 'operator.json');
		const stInit = makeStore(2, '1');
		const ssInit = baseScopeState({
			sources: [
				{id: 's1', kind: 'node', domain: 'dedup.example.invalid', source: 'subD', group: 'airport_airD', upstream: 'tls://dot-d.example.invalid'},
				{id: 'c1', kind: 'node', domain: 'shared-conflict.example.invalid', source: 'subA', group: 'grp_a', upstream: 'chn'},
				{id: 'c2', kind: 'node', domain: 'shared-conflict.example.invalid', source: 'https://user:TopSecretPass@sub.example.invalid/feed?token=TOK99', group: 'grp_b', upstream: 'tls:198.51.100.9'}
			],
			bootstrapTargets: ['dot-d.example.invalid'],
			antiInheritDomains: ['override.example.invalid']
		});
		ssInit.answers['dedup.example.invalid'] = {A: ['203.0.113.50'], AAAA: ['2001:db8::50']};
		ssInit.answers['shared-conflict.example.invalid'] = {A: ['203.0.113.60'], AAAA: ['2001:db8::60']};
		fs.writeFileSync(storePath, JSON.stringify(stInit), {mode: 0o600});
		fs.writeFileSync(ssPath, JSON.stringify(ssInit), {mode: 0o600});
		fs.writeFileSync(opPath, JSON.stringify({operatorId: 'op-dnsexec'}), {mode: 0o600});

		const pathParts = [binSpy];
		if (appletDir) pathParts.push(appletDir);
		pathParts.push(process.env.PATH || '/usr/bin:/bin');
		const env = Object.assign({}, process.env, {
			PATH: pathParts.join(':'),
			LC_ALL: 'C',
			TMPDIR: scratch,
			FSS4_JQ_BIN: process.env.FSS4_TEST_JQ || 'jq',
			FSS4_MOCK_STORE_FILE: storePath,
			FSS4_MOCK_SCOPE_STATE_FILE: ssPath,
			FSS4_TXN_DIR: txnDir,
			FSS4_LOCK_FILE: path.join(lockDir, 'fss4.writer'),
			FSS4_OPERATOR_FILE: opPath,
			FSS4_PREVIEW_NOW_EPOCH: '1790000000',
			FSS4_CHANGE_SH: CHANGE_SH,
			FSS4_EXEC_SH: EXEC_SH,
			FSS4_TXN_SH: TXN_SH,
			FSS4_TEST_MODE: '1',
			FSS4_LEGACY_LOCK_FILES: ''
		});

		const runSh = (scriptPath, args, stdinObj, extraEnv) => {
			const cmd = useBusybox ? [busybox, 'ash', scriptPath].concat(args) : ['sh', scriptPath].concat(args);
			const res = spawnSync(cmd[0], cmd.slice(1), {
				input: stdinObj === undefined ? '' : (typeof stdinObj === 'string' ? stdinObj : JSON.stringify(stdinObj)),
				encoding: 'utf8',
				env: Object.assign({}, env, extraEnv || {}),
				timeout: 60000,
				cwd: ROOT
			});
			assert.equal(fs.readFileSync(spyLog, 'utf8'), '', 'forbidden real command invoked: ' + fs.readFileSync(spyLog, 'utf8'));
			assert.equal(res.status, 0, `${path.basename(scriptPath)} ${args.join(' ')} rc=${res.status} stderr=${res.stderr} out=${res.stdout}`);
			return JSON.parse(res.stdout);
		};

		/* 7a. Real ss_fss4_dns.sh compile parity — EXACT 64-hex candidateDigest match for BOTH ChinaDNS-NG & SmartDNS,
		 * including nodeV4Only dedicated-source tags, runtime.planSwitch, runtime.domainOverrides, and URL sourceId redaction! */
		for (const planVal of ['1', '2']) {
			const changes = planVal === '1' ? [] : [{field: 'ss_basic_dns_plan', before: '1', after: '2'}];
			const shComp = runSh(DNS_SH, ['compile'], {store: stInit, scopeState: ssInit, req: {changes: changes, epoch: stInit.epoch}});
			const jsComp = DnsExec.compileDnsExecPlan({store: stInit, scopeState: ssInit, changes: changes, epoch: stInit.epoch});
			assert.equal(jsComp.candidateDigest, shComp.candidateDigest, 'exact SHA-256 candidateDigest mismatch for plan ' + planVal);
			assert.deepEqual(jsComp.directGroups, shComp.directGroups);
			assert.deepEqual(jsComp.upstreams, shComp.upstreams);
			assert.deepEqual(jsComp.smartdns, shComp.smartdns);
			assert.deepEqual(jsComp.chinaDnsNg, shComp.chinaDnsNg);
			assert.deepEqual(jsComp.configRefs, shComp.configRefs);
			assert.equal(shComp.warnings.length, 1);
			assert.deepEqual(shComp.warnings[0].sources, ['subA', 'subscription_source']);
			assert.ok(!JSON.stringify(shComp).includes('TopSecretPass'));
		}
		{
			const stV4Sh = JSON.parse(JSON.stringify(stInit));
			stV4Sh.kv.ss_basic_node_ipv4_only = '1';
			const ssOvSh = JSON.parse(JSON.stringify(ssInit));
			ssOvSh.frontDomains = [{sourceId: 'f1', source: 'front_explicit', domain: 'old-front.example.invalid'}];
			ssOvSh.sources.push({id: 'ov1', sourceId: 'ov1', kind: 'node', domain: 'old-src.example.invalid', source: 'subOv', group: 'grp_ov', upstream: 'chn'});
			ssOvSh.runtime = {planSwitch: '2', domainOverrides: {ov1: 'new-src.example.invalid', f1: 'new-front.example.invalid'}};
			const shOv = runSh(DNS_SH, ['compile'], {store: stV4Sh, scopeState: ssOvSh, req: {changes: [], epoch: stV4Sh.epoch}});
			const jsOv = DnsExec.compileDnsExecPlan({store: stV4Sh, scopeState: ssOvSh, changes: [], epoch: stV4Sh.epoch});
			assert.equal(jsOv.candidateDigest, shOv.candidateDigest, 'planSwitch + domainOverrides + nodeV4Only digest parity');
			assert.equal(shOv.dnsPlan, '2');
			assert.ok(shOv.nodeDomains.includes('new-src.example.invalid'));
			assert.ok(shOv.frontDomains.includes('new-front.example.invalid'));
			assert.ok(shOv.chinaDnsNg.noIpv6Tags.includes('tag:airport_airD'));
		}

		/* 7b. Real ss_fss4_dns.sh event parity (WAN6 delayed, stale callback, stale/missing tableId drain, URL source_remove) */
		{
			const evCtx = {currentVersion: 20, wanEpoch: 6, tableId: 'T20', wan6Ready: false, nowSec: 200};
			const stIn = {
				config6: 'node',
				queue: [
					{id: 'pre-stale-tid', type: 'dns_reload', version: 20, wanEpoch: 6, tableId: 'T19', needsWan6: false, nextAtSec: 0, ok: true},
					{id: 'pre-miss-tid', type: 'dns_reload', version: 20, wanEpoch: 6, needsWan6: false, nextAtSec: 0, ok: true}
				]
			};
			const evs = [
				{id: 'stale1', type: 'wan6_ready', version: 20, wanEpoch: 5, tableId: 'T20'},
				{id: 'stale2', type: 'wan6_ready', version: 20, wanEpoch: 6, tableId: 'T19'},
				{id: 'stale3', type: 'wan6_ready', version: 20, wanEpoch: 6},
				{id: 'w1', type: 'wan6_delayed', version: 20, wanEpoch: 6, tableId: 'T20'},
				{id: 'rm1', type: 'source_remove', version: 20, wanEpoch: 6, tableId: 'T20', sourceId: 'subDrop'},
				{id: 'rm2', type: 'source_remove', version: 20, wanEpoch: 6, tableId: 'T20', sourceId: 'https://user:Pass99@sub.invalid/feed?k=1'}
			];
			const shEv = runSh(DNS_SH, ['event'], {state: stIn, events: evs, context: evCtx});
			const jsEv = DnsExec.processRecoveryEvents(stIn, evs, evCtx);
			assert.equal(shEv.dirty, jsEv.dirty);
			assert.equal(shEv.report.discarded, jsEv.report.discarded);
			assert.equal(shEv.report.discarded, 5, '3 stale events + 2 stale/missing tableId queued items discarded');
			assert.equal(shEv.report.applied, jsEv.report.applied);
			assert.equal(shEv.state.config6, jsEv.state.config6);
			assert.equal(shEv.state.runtime6, jsEv.state.runtime6);
			assert.deepEqual(shEv.state.removedSources.slice().sort(), jsEv.state.removedSources.slice().sort());
			assert.equal(shEv.state.queue[0].tableId, 'T20', 'queued item must retain bound tableId');
			assert.ok(!JSON.stringify(shEv).includes('Pass99'), 'shell event must not leak URL credentials');
		}

		/* 7c. Real ss_fss4_dns.sh node-lookup parity (S108-05 & S108-06) */
		for (const nlIn of [
			{nodeV4Only: true, nodeA: 0, nodeAAAA: 1, business6: ['node', 'inherit', 'reject']},
			{nodeV4Only: true, nodeA: 1, landingA: 1, dialerCache: 'AAAA', dialerA: 1},
			{nodeV4Only: false, nodeA: 0, nodeAAAA: 1, wan6: true, business6: ['node', 'inherit', 'reject']}
		]) {
			const shNl = runSh(DNS_SH, ['node-lookup'], nlIn);
			const jsNl = DnsExec.evaluateNodeLookup(nlIn);
			assert.deepEqual(jsNl, shNl, 'node-lookup parity mismatch');
		}

		/* 7d. Real ss_fss4_dns.sh register + ss_fss4_txn.sh preview/confirm/query full end-to-end parity! */
		const regOut = runSh(DNS_SH, ['register']);
		assert.deepEqual(regOut, {ok: true});

		const pvReq = {
			v: 1, method: 'change.preview', kind: 'request',
			data: {
				baseRevision: 12, epoch: stInit.epoch, op: 'apply', scope: ['dns.apply'],
				changes: [{field: 'ss_basic_dns_plan', before: '1', after: '2'}],
				inputHandle: null, grantId: null
			}
		};
		const pvOut = runSh(TXN_SH, ['change.preview'], pvReq);
		assert.equal(pvOut.kind, 'response');
		const plan = pvOut.data;

		/* Inject S107-07 single-protocol UDP-only + undo:false via real shell -> protected, loadedRevision: null */
		const cfProt = runSh(TXN_SH, ['change.confirm'], {
			v: 1, method: 'change.confirm', kind: 'request',
			data: {planId: plan.planId, requestId: 'U_SH_PROT', inputDigest: plan.inputDigest}
		}, {FSS4_FAULT: 'udp_only', FSS4_FAULT_SPEC: '{"undo":false}'});
		assert.equal(cfProt.kind, 'response');
		assert.equal(cfProt.data.state, 'protected');
		assert.equal(cfProt.data.loadedRevision, null);
		assert.equal(cfProt.data.failure.path, 'tcp');

		const normProt = DnsExec.normalizeDnsReceipt(cfProt, {listeners: {udp: true, tcp: false}, oldDns: 'unverified'});
		assert.equal(normProt.state, 'protected');
		assert.equal(normProt.loadedVerified, false);
		assert.equal(normProt.releaseGuard, false);

		const qProt = runSh(TXN_SH, ['change.query'], {
			v: 1, method: 'change.query', kind: 'request',
			data: {requestId: 'U_SH_PROT'}
		});
		assert.equal(qProt.data.state, 'protected');

		/* Clean fresh sandbox for happy-path loaded parity + page observation check */
		const txnDir2 = path.join(tmp, 'txn2');
		const store2 = path.join(tmp, 'store2.json');
		const ss2 = path.join(tmp, 'ss2.json');
		fs.writeFileSync(store2, JSON.stringify(stInit), {mode: 0o600});
		fs.writeFileSync(ss2, JSON.stringify(ssInit), {mode: 0o600});
		const env2 = {FSS4_TXN_DIR: txnDir2, FSS4_MOCK_STORE_FILE: store2, FSS4_MOCK_SCOPE_STATE_FILE: ss2};
		assert.deepEqual(runSh(DNS_SH, ['register'], undefined, env2), {ok: true});
		const pv2 = runSh(TXN_SH, ['change.preview'], pvReq, env2);
		const cf2 = runSh(TXN_SH, ['change.confirm'], {
			v: 1, method: 'change.confirm', kind: 'request',
			data: {planId: pv2.data.planId, requestId: 'U_SH_LOAD', inputDigest: pv2.data.inputDigest}
		}, env2);
		assert.equal(cf2.data.state, 'loaded');
		assert.equal(cf2.data.savedRevision, 13);
		assert.equal(cf2.data.loadedRevision, 13);

		const rtSum = JSON.parse(fs.readFileSync(path.join(txnDir2, 'dns-runtime.json'), 'utf8'));
		assert.equal(rtSum.publishCount, 1);
		assert.equal(rtSum.ready.dnsOnly, true);
		assert.equal(rtSum.ready.firewallReady, 'unverified');
		assert.equal(rtSum.ready.hostReady, 'unverified');

		const obsLoaded = DnsExec.buildPageObservation({
			page: 'dns',
			plan: DnsExec.compileDnsExecPlan({store: stInit, scopeState: ssInit, changes: [{field: 'ss_basic_dns_plan', before: '1', after: '2'}], epoch: stInit.epoch}),
			receipt: cf2,
			runtime: rtSum,
			listeners: {udp: rtSum.verify.udpReady, tcp: rtSum.verify.tcpReady},
			verify: rtSum.verify
		});
		assert.equal(obsLoaded.running.loadedVerified, true);
		assert.equal(obsLoaded.evidenceLevel, 'loaded');
		assert.equal(obsLoaded.readinessLayers.firewall.status, 'unverified');
		assert.equal(obsLoaded.externalProbesSent, 0);
		assert.ok(!JSON.stringify(obsLoaded).includes('TopSecretPass'));
		assert.ok(!JSON.stringify(obsLoaded).includes('NodeSecretPassword-7701'));
	} finally {
		fs.rmSync(tmp, {recursive: true, force: true});
	}
}

runRealShellParity();
console.log('tests/fss4_dns_exec.js: all checks passed');

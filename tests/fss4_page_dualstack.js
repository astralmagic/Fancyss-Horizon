#!/usr/bin/env node
/* Page mount, exact ASP <script> order loading, strict no-innerHTML DOM, REAL fancyss/res/fss4-nav.js integration
 * across #rules & #dual, Schema 1 & Schema 2 hydration, zero unsolicited pre-DBus fss4_draft_get_session(),
 * zero DBus writes, focus/IME preservation, cancel restore, history wrapper cleanup, and 3.6.10 legacy preservation (#88). */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '..');
const ASP_PATH = path.join(ROOT, 'fancyss', 'webs', 'Module_shadowsocks.asp');
const ASP_BUF = fs.readFileSync(ASP_PATH);
const ASP = ASP_BUF.toString('utf8');
const RES_DIR = path.join(ROOT, 'fancyss', 'res');
const HARNESS = require(path.join(ROOT, 'tests', 'fss4_dom_harness.js'));

/* 1. Static ASP integrity: UTF-8 BOM, LF-only, exact script order, zero static inputs, zero data-fss4-hash, legacy 3.6.10 intact */
assert.ok(ASP_BUF.slice(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])), 'Module_shadowsocks.asp must preserve UTF-8 BOM');
assert.ok(!ASP_BUF.includes(Buffer.from('\r\n')), 'Module_shadowsocks.asp must stay LF-only');

const aspAllScripts = Array.from(ASP.matchAll(/<script[^>]+src="(\/res\/[^"]+)"/g), m => m[1]);
const aspFss4Scripts = Array.from(ASP.matchAll(/<script[^>]+src="\/res\/(fss4-[^"]+\.js)"/g), m => m[1]);
assert.ok(aspFss4Scripts.includes('fss4-dualstack.js'), 'ASP must load /res/fss4-dualstack.js');
assert.equal(aspFss4Scripts.filter(x => x === 'fss4-dualstack.js').length, 1);
assert.ok(
	aspAllScripts.indexOf('/res/fss4-shunt-rules.js') < aspAllScripts.indexOf('/res/fss4-dualstack.js') &&
	aspAllScripts.indexOf('/res/fss4-dualstack.js') < aspAllScripts.indexOf('/res/dns_servers.json.js'),
	'/res/fss4-dualstack.js MUST load after /res/fss4-shunt-rules.js and before /res/dns_servers.json.js'
);
assert.ok(aspFss4Scripts.indexOf('fss4-acl.js') < aspFss4Scripts.indexOf('fss4-routes.js'));

const rootBlock = ASP.match(/<div id="fss4-dualstack-root"[\s\S]*?<\/div>\s*<\/div>/);
assert.ok(rootBlock, 'fss4-dualstack-root mount block missing');
assert.ok(rootBlock[0].includes('id="fss4-ds-editor"'));
assert.ok(rootBlock[0].includes('data-fss4-dual-route="editor"'));
assert.ok(rootBlock[0].includes('id="fss4-ds-ipv6"'));
assert.ok(rootBlock[0].includes('data-fss4-dual-route="dual"'));
assert.ok(!/data-fss4-hash/.test(rootBlock[0]), 'dualstack mount divs must NEVER carry data-fss4-hash');
assert.ok(!/<(input|select|textarea)\b/i.test(rootBlock[0]), 'dualstack mount HTML must contain ZERO static input/select/textarea controls');

/* Verify sync hooks in both init() and get_dbus_data() */
assert.ok((ASP.match(/fss4_dualstack_sync_from_dbus\(\)/g) || []).length >= 2, 'fss4_dualstack_sync_from_dbus() must be hooked in init() and get_dbus_data()');

for (const legacyFn of [
	'function render_shunt_rule_editor_preview(',
	'function open_shunt_rule_editor(',
	'function delete_shunt_rule(',
	'function validate_shunt_branch_dialer(',
]) {
	assert.ok(ASP.includes(legacyFn), 'legacy 3.6.10 function must remain intact: ' + legacyFn);
}

const styleMatch = ASP.match(/\.fss4-ds-mount[\s\S]*?@media \(max-width: 760px\)\{[\s\S]*?\.fss4-ds-columns[\s\S]*?\}/);
assert.ok(styleMatch, 'scoped responsive .fss4-ds-* CSS with @media (max-width: 760px) required');

const scriptMatch = ASP.match(/<script type="text\/javascript" id="fss4-dualstack-page-script">([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, 'fss4-dualstack-page-script missing');
const bootSrc = scriptMatch[1];
assert.ok(!/\b(push_data|push_data_ws|dummy_script|save_shunt_rule_editor_state)\s*\(/.test(bootSrc));
assert.ok(!bootSrc.includes('innerHTML'));
assert.ok(!bootSrc.includes('<%'));
assert.ok(bootSrc.includes('navigateHash'), 'bootstrap must use Fss4Nav.navigateHash');
new vm.Script(bootSrc, {filename: 'fss4-dualstack-page-script.js'});
new vm.Script(bootSrc.split(/\r?\n/).filter(l => !/^\s*\/\//.test(l)).join('\n'), {filename: 'fss4-dualstack-page-script.release.js'});

const PW_SECRET = 'DualPagePass!9988';
const BEARER_SECRET = 'eyJhbGciOiJIUzI1NiJ9.dualPageBearer777';
const SUB_SECRET = 'https://user:secpw@sub.dualpage.invalid/feed?token=tok888';

function walk(el, fn) {
	fn(el);
	const kids = el._childNodes || el.childNodes || [];
	for (const c of kids.slice()) walk(c, fn);
}
function findAll(root, pred) {
	const out = [];
	walk(root, el => { if (pred(el)) out.push(el); });
	return out;
}
function findActionBtn(root, action) {
	const list = findAll(root, el => String(el.tagName || '').toLowerCase() === 'button' && el.getAttribute && el.getAttribute('data-fss4-ds-action') === action);
	assert.ok(list.length > 0, 'button not found: ' + action);
	return list[0];
}
function findField(root, field) {
	const list = findAll(root, el => el.getAttribute && el.getAttribute('data-fss4-ds-field') === field);
	assert.ok(list.length > 0, 'field not found: ' + field);
	return list[0];
}
function triggerEl(el, type, evObj) {
	const ev = Object.assign({
		type, target: el, currentTarget: el,
		defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, stopPropagation() {},
	}, evObj || {});
	if (Array.isArray(el._listeners)) {
		for (const l of el._listeners.filter(x => x.type === type).slice()) l.fn.call(el, ev);
		return ev;
	}
	if (typeof el.dispatchEvent === 'function') el.dispatchEvent(ev);
	return ev;
}

function makeRealAspSandbox({navEnabled = true, hash = '#rules', rules = null, fallback = '1', emptyDbus = false} = {}) {
	const {win, doc, scheduler} = HARNESS.createMiniWindow({hash});
	/* Strict no-innerHTML guard on our dualstack mounts! */
	const origCreate = doc.createElement.bind(doc);
	doc.createElement = function(tag) {
		const el = origCreate(tag);
		return el;
	};

	win.window = win;
	win.self = win;
	win.top = win;
	win.globalThis = win;
	win.document = doc;
	win.PKG_TYPE = 'full';
	win.PKG_ARCH = 'hnd_v8';
	win.PKG_NAME = 'fancyss';
	win.PKG_EXTA = '';
	win.console = console;

	const $ = HARNESS.createJQueryLite(win, doc);
	win.$ = win.jQuery = $;
	win.E = id => (typeof id === 'string' ? doc.getElementById(id) : id);
	win.showhide = (id, show) => { const el = doc.getElementById(id); if (el) el.style.display = show ? '' : 'none'; };

	for (let i = 0; i <= 10; i++) {
		const t = doc.createElement('div');
		t.setAttribute('id', 'tablet_' + i);
		t.style.display = i === 0 ? 'block' : 'none';
		doc.body.appendChild(t);
	}
	const applyBtn = doc.createElement('div');
	applyBtn.setAttribute('id', 'apply_button');
	doc.body.appendChild(applyBtn);
	const failSave = doc.createElement('input');
	failSave.setAttribute('id', 'ss_failover_save');
	doc.body.appendChild(failSave);

	const dsRoot = doc.createElement('div');
	dsRoot.setAttribute('id', 'fss4-dualstack-root');
	dsRoot.style.display = 'none';
	for (const [id, route] of [['fss4-ds-editor', 'editor'], ['fss4-ds-ipv6', 'dual']]) {
		const m = doc.createElement('div');
		m.setAttribute('id', id);
		m.setAttribute('data-fss4-dual-route', route);
		m.style.display = 'none';
		Object.defineProperty(m, 'innerHTML', {
			get() { return ''; },
			set() { throw new Error('innerHTML strictly forbidden on ' + id); },
		});
		dsRoot.appendChild(m);
	}
	doc.body.appendChild(dsRoot);

	let legacyWrites = 0;
	let draftSessionInitCalls = 0;
	const forbid = () => { legacyWrites++; throw new Error('legacy DBus write called'); };

	win.fss4_draft_is_active = () => false;
	win.fss4_draft_get_session = () => { draftSessionInitCalls++; throw new Error('unsolicited fss4_draft_get_session() called!'); };

	if (emptyDbus) {
		win.db_ss = {};
		win.db_fss = {};
		win.db_acl = {};
	} else {
		const defaultRules = rules !== null ? rules : [
			{
				id: 'r_nf', enabled: '1', source: 'builtin', preset: 'netflix',
				target_node_id: '2', target_node_identity: 'u2',
				dialer_node_id: '3', dialer_node_identity: 'u3',
				ipv6_mode: 'node', ipv6_node_id: '4', ipv6_node_identity: 'u4',
				remark: 'Netflix Authorization: Bearer ' + BEARER_SECRET,
			},
			{
				id: 'r_ai', enabled: '1', source: 'builtin', preset: 'ai',
				target_node_id: '2', target_node_identity: 'u2',
				ipv6_mode: 'inherit', remark: 'AI',
			},
		];
		const n1 = {_id: '1', type: '4', name: 'HK 01', _identity: 'u1', _source: 'A', server: 'hk1.secret.invalid', password: PW_SECRET};
		const n2 = {_id: '2', type: '4', name: 'JP 02', _identity: 'u2', _source: 'A', server: 'jp2.secret.invalid', password: PW_SECRET};
		const n3 = {_id: '3', type: '4', name: 'SG 03', _identity: 'u3', _source: 'A', server: 'sg3.secret.invalid', password: PW_SECRET};
		const n4 = {_id: '4', type: '4', name: 'LA 04', _identity: 'u4', _source: 'A', server: 'la4.secret.invalid', password: PW_SECRET};
		const n5 = {_id: '5', type: '4', name: 'TW 05', _identity: 'u5', _source: 'A', server: 'tw5.secret.invalid', password: PW_SECRET};
		const n6 = {_id: '6', type: '4', name: 'KR 06', _identity: 'u6', _source: 'A', server: 'kr6.secret.invalid', password: PW_SECRET};
		win.db_ss = {
			ss_basic_enable: '1',
			ss_basic_mode: '7',
			ss_basic_proxy_ipv6: '1',
			ss_basic_proxy_ipv6_outbound: 'node',
			ss_basic_proxy_ipv6_node: '5',
			ss_basic_proxy_ipv6_node_identity: 'u5',
			ss_basic_proxy_ipv6_priority: 'override',
			ss_basic_shunt_default_node: fallback,
			ss_basic_shunt_rules: Buffer.from(JSON.stringify(defaultRules), 'utf8').toString('base64'),
			ss_basic_password: PW_SECRET,
			ss_online_links: SUB_SECRET,
			ss_subprof_1_url: SUB_SECRET,
		};
		win.db_fss = {
			fss_data_schema: '2',
			fss_node_current: '1',
			fss_node_current_identity: 'u1',
			fss_node_order: '1,2,3,4,5,6',
			fss_node_1: Buffer.from(JSON.stringify(n1), 'utf8').toString('base64'),
			fss_node_2: Buffer.from(JSON.stringify(n2), 'utf8').toString('base64'),
			fss_node_3: Buffer.from(JSON.stringify(n3), 'utf8').toString('base64'),
			fss_node_4: Buffer.from(JSON.stringify(n4), 'utf8').toString('base64'),
			fss_node_5: Buffer.from(JSON.stringify(n5), 'utf8').toString('base64'),
			fss_node_6: Buffer.from(JSON.stringify(n6), 'utf8').toString('base64'),
		};
		win.db_acl = {
			ss_acl_match_1: 'mac',
			ss_acl_mac_1: '02:00:00:00:00:26',
			ss_acl_mode_1: '7',
			ss_acl_port_1: 'all',
		};
	}

	win.verifyFields = () => {};
	win.update_visibility = () => {};
	win.refresh_shunt_ui = () => {};
	win.stop_front_status_runtime = () => {};
	win.stop_shunt_stats_runtime = () => {};
	win.stop_node_latency_live_runtime = () => {};
	win.stop_shunt_uptime_tick = () => {};
	win.close_optional_socket = () => {};
	win.htmlEscape = s => String(s || '');
	win.push_data = forbid;
	win.push_data_ws = forbid;
	win.dummy_script = forbid;
	win.save = forbid;
	win.fetch = forbid;
	win.XMLHttpRequest = function() { return {open: forbid, send: forbid}; };
	win.setTimeout = scheduler.setTimeout;
	win.clearTimeout = scheduler.clearTimeout;
	win.is_fss4_nav_enabled = () => navEnabled && Boolean(win.Fss4Nav && win.Fss4Nav.isEnabled());

	const ctx = vm.createContext(win);
	/* Load ALL /res/fss4-*.js scripts in EXACT Module_shadowsocks.asp order! */
	for (const scriptName of aspFss4Scripts) {
		vm.runInContext(fs.readFileSync(path.join(RES_DIR, scriptName), 'utf8'), ctx, {filename: scriptName});
	}
	vm.runInContext(fs.readFileSync(path.join(RES_DIR, 'shunt_manifest.json.js'), 'utf8'), ctx, {filename: 'shunt_manifest.json.js'});
	vm.runInContext(bootSrc, ctx, {filename: 'fss4-dualstack-page-script.js'});

	assert.ok(win.Fss4Routes && typeof win.Fss4Routes.computeRoutesCompileDetailed === 'function');
	assert.ok(win.Fss4Dualstack && typeof win.Fss4Dualstack.createDualstackManager === 'function');

	let navCtrl = null;
	if (navEnabled) {
		navCtrl = win.Fss4Nav.createController({
			window: win, document: doc, location: win.location, history: win.history,
			setTimeout: scheduler.setTimeout, clearTimeout: scheduler.clearTimeout,
			ajax: () => ({abort() {}}),
		});
		win.Fss4Nav._setDefaultController(navCtrl);
		navCtrl.start();
	}

	return {
		win, doc, scheduler, navCtrl,
		getLegacyWrites: () => legacyWrites,
		getDraftSessionInitCalls: () => draftSessionInitCalls,
		dbBefore: JSON.stringify(win.db_ss),
	};
}

function runPageTests() {
	/* 1. Empty DBus: zero auto-loaded demo fixtures & zero unsolicited fss4_draft_get_session()! */
	const empty = makeRealAspSandbox({navEnabled: true, hash: '#rules', emptyDbus: true});
	empty.win.Fss4DualstackPage.init({});
	assert.equal(empty.getDraftSessionInitCalls(), 0, 'Must NEVER call fss4_draft_get_session() before DBus sync');
	assert.equal(empty.win.Fss4DualstackPage.getManager().getRules().length, 0, 'Empty DBus must NOT auto-load demo rules');
	assert.equal(empty.win.Fss4DualstackPage.getManager().getNodes().length, 0, 'Empty DBus must NOT auto-load demo nodes');
	empty.navCtrl.stop();

	/* 2. Real Fss4Nav + Schema 2 hydration + secret scrubbing + two-column edit + focus/IME continuity + cancel restore! */
	const nav = makeRealAspSandbox({navEnabled: true, hash: '#rules'});
	nav.win.Fss4DualstackPage.init({});
	nav.win.fss4_dualstack_sync_from_dbus();
	assert.equal(nav.getDraftSessionInitCalls(), 0, 'Must not call fss4_draft_get_session() when fss4_draft_is_active() is false');
	assert.equal(nav.win.Fss4DualstackPage.isNavHosted(), true);

	const mEditor = nav.doc.getElementById('fss4-ds-editor');
	const mIpv6 = nav.doc.getElementById('fss4-ds-ipv6');
	const pRules = nav.doc.getElementById('fss4-page-shunt-rules');
	assert.equal(findAll(pRules, el => el === mEditor).length, 1, '#fss4-ds-editor must mount into #fss4-page-shunt-rules');
	assert.equal(nav.doc.getElementById('fss4-page-ipv6'), null, 'retired classic #fss4-page-ipv6 container absent');
	const dualRouteResolved = nav.win.Fss4Nav.resolveRoute('#dual');
	assert.equal(dualRouteResolved.pageId, 'network-family');
	assert.equal(dualRouteResolved.canonicalHash, '#network');
	assert.equal(dualRouteResolved.params.focus, 'ipv6');
	nav.win.Fss4DualstackPage.getHandle('dual').render();

	const mgr = nav.win.Fss4DualstackPage.getManager();
	const sanRulesDecoded = Buffer.from(mgr.getSanitizedKv().ss_basic_shunt_rules || '', 'base64').toString('utf8');
	const allRendered = JSON.stringify({
		kv: mgr.getSanitizedKv(),
		sanRulesDecoded,
		edText: mEditor.textContent,
		v6Text: mIpv6.textContent,
	});
	for (const leak of [PW_SECRET, BEARER_SECRET, SUB_SECRET, 'hk1.secret.invalid', 'jp2.secret.invalid', 'fss_node_1']) {
		assert.ok(!allRendered.includes(leak), 'secret leaked into DOM or sanitized KV (incl. decoded rules): ' + leak);
	}

	/* Open Netflix rule in unified editor from overview entry -> edit ONLY IPv4 landing JP 02 -> KR 06 */
	nav.win.Fss4DualstackPage.openEditor('r_nf', {sourceEntry: 'overview'});
	assert.ok(mEditor.textContent.includes('方案总览'));
	const v4Target = findField(mEditor, 'ipv4_target');
	v4Target.value = '6';
	triggerEl(v4Target, 'change');
	assert.ok(mEditor.textContent.includes('SG 03 -> KR 06'), 'IPv4 chain must show preserved SG 03 -> KR 06');
	assert.ok(mEditor.textContent.includes('LA 04'), 'IPv6 LA 04 must stay intact');

	/* Focus/IME preservation on remark & probeDomain inputs + XSS safety (zero <img> created!) */
	const remarkEl = findField(mEditor, 'editor_remark');
	remarkEl.value = '<img src=x onerror=alert(1)>Netflix 新备注';
	triggerEl(remarkEl, 'input');
	assert.equal(findField(mEditor, 'editor_remark'), remarkEl, 'typing in editor_remark must NEVER recreate input (focus/IME preserved)');
	assert.equal(findAll(mEditor, el => String(el.tagName || '').toLowerCase() === 'img').length, 0);

	const probeEl = findField(mEditor, 'editor_probe_domain');
	probeEl.value = 'netflix.invalid';
	triggerEl(probeEl, 'input');
	assert.equal(findField(mEditor, 'editor_probe_domain'), probeEl, 'typing in editor_probe_domain must NEVER recreate input');

	/* Cancel restores exact original JP 02 with zero writes! */
	findActionBtn(mEditor, 'editor-cancel').click();
	assert.equal(mgr.getRules()[0].target_node_id, '2', 'Cancel restored original JP 02');
	assert.equal(mgr.getRules()[0].dialer_node_id, '3', 'Cancel kept SG 03');
	assert.equal(mgr.getRules()[0].ipv6_node_id, '4', 'Cancel kept LA 04');
	assert.equal(nav.getLegacyWrites(), 0);

	/* Navigate to #dual via button -> real Fss4Nav.navigateHash -> check global IPv6 controls & #108 service matrix! */
	findActionBtn(mEditor, 'goto-dual').click();
	assert.equal(nav.navCtrl.getDiagnostics().activePageId, 'network-family', 'Real Fss4Nav must switch to canonical network-family (#dual -> #network)');
	nav.win.Fss4DualstackPage.getHandle('dual').render();
	assert.ok(mIpv6.textContent.includes('LA 04'));
	assert.ok(mIpv6.textContent.includes('TW 05'));

	/* Toggle ss_basic_proxy_ipv6 OFF -> ON via DOM select -> branches preserved! */
	const g6En = findField(mIpv6, 'ss_basic_proxy_ipv6');
	g6En.value = '0';
	triggerEl(g6En, 'change');
	assert.ok(mIpv6.textContent.includes('已完整保留'));
	assert.equal(mgr.getRules()[0].ipv6_node_id, '4');
	const g6En2 = findField(mIpv6, 'ss_basic_proxy_ipv6');
	g6En2.value = '1';
	triggerEl(g6En2, 'change');
	assert.equal(mgr.getRules()[0].ipv6_node_id, '4');

	/* Cross-page link with serialized query params onto targetHash for Fss4Nav.navigateHash(fullHash) */
	findActionBtn(mIpv6, 'dual-goto-dns').click();
	assert.equal(nav.navCtrl.getDiagnostics().activePageId, 'dns-plan', 'Cross-link must navigate to #dns');
	assert.ok(String(nav.win.location.hash).includes('field=ss_basic_node_ipv4_only'), 'Query params must be serialized onto targetHash');
	assert.equal(nav.getLegacyWrites(), 0);
	assert.equal(JSON.stringify(nav.win.db_ss), nav.dbBefore);
	nav.navCtrl.stop();

	/* 3. Last-Rule Protection in DOM (deleting last rule under DIRECT fallback -> 3 explicit choices!) */
	const protBox = makeRealAspSandbox({
		navEnabled: true,
		hash: '#rules',
		fallback: 'DIRECT',
		rules: [{id: 'r_solo', enabled: '1', source: 'builtin', preset: 'netflix', target_node_id: '2', target_node_identity: 'u2', ipv6_mode: 'inherit', remark: 'Netflix'}],
	});
	protBox.win.Fss4DualstackPage.init({});
	const pEd = protBox.doc.getElementById('fss4-ds-editor');
	findActionBtn(pEd, 'delete-rule-r_solo').click();
	assert.ok(pEd.textContent.includes('EMPTY_DIRECT_FALLBACK'));
	assert.equal(protBox.win.Fss4DualstackPage.getManager().getFallback().binding, 'direct', 'DIRECT fallback preserved');
	findActionBtn(pEd, 'protect-keep').click();
	assert.equal(protBox.win.Fss4DualstackPage.getManager().getRules().length, 1);
	/* Now disable last enabled rule -> trigger protection -> empty node click MUST show error notice -> then switch to node 2! */
	findActionBtn(pEd, 'toggle-rule-r_solo').click();
	assert.ok(pEd.textContent.includes('EMPTY_DIRECT_FALLBACK'));
	findActionBtn(pEd, 'protect-switch-fallback').click();
	assert.ok(pEd.textContent.includes('必须明确选择一个有效的兼容代理节点'), 'Clicking switch-fallback with empty node must display error notice');
	assert.equal(protBox.win.Fss4DualstackPage.getManager().getFallback().binding, 'direct', 'Empty node selection must keep DIRECT fallback intact');
	const fbNodeSel = findField(pEd, 'protect_fallback_node');
	fbNodeSel.value = '2';
	triggerEl(fbNodeSel, 'change');
	findActionBtn(pEd, 'protect-switch-fallback').click();
	assert.equal(protBox.win.Fss4DualstackPage.getManager().getFallback().binding, 'fixed');
	assert.equal(protBox.win.Fss4DualstackPage.getManager().getFallback().locator, 2);
	assert.equal(protBox.getLegacyWrites(), 0);
	protBox.navCtrl.stop();

	/* 4. Standalone fallback + history.pushState/replaceState wrapper & unmount() restore + multi-mount unique IDs */
	const stand = makeRealAspSandbox({navEnabled: false, hash: ''});
	let pushCalls = 0;
	let replaceCalls = 0;
	const origPush = function(_s, _t, url) { pushCalls += 1; if (url && String(url).includes('#')) stand.win.location.hash = String(url).slice(String(url).indexOf('#')); };
	const origReplace = function(_s, _t, url) { replaceCalls += 1; if (url && String(url).includes('#')) stand.win.location.hash = String(url).slice(String(url).indexOf('#')); };
	stand.win.history.pushState = origPush;
	stand.win.history.replaceState = origReplace;
	stand.win.Fss4DualstackPage.init({});
	assert.notEqual(stand.win.history.pushState, origPush);
	assert.notEqual(stand.win.history.replaceState, origReplace);
	stand.win.history.pushState({}, '', '#dual');
	assert.equal(pushCalls, 1);
	assert.equal(stand.doc.getElementById('fss4-ds-ipv6').style.display, 'block');
	stand.win.history.replaceState({}, '', '#home');
	assert.equal(replaceCalls, 1);
	assert.equal(stand.doc.getElementById('fss4-dualstack-root').style.display, 'none');

	const boxA = stand.doc.createElement('div');
	const boxB = stand.doc.createElement('div');
	const mA = stand.win.Fss4Dualstack.mountDualstack(boxA, {document: stand.doc, route: 'dual', manager: stand.win.Fss4DualstackPage.getManager()});
	const mB = stand.win.Fss4Dualstack.mountDualstack(boxB, {document: stand.doc, route: 'dual', manager: stand.win.Fss4DualstackPage.getManager()});
	const idsA = findAll(boxA, el => el.getAttribute && Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
	const idsB = findAll(boxB, el => el.getAttribute && Boolean(el.getAttribute('id'))).map(el => el.getAttribute('id'));
	assert.ok(idsA.length >= 2 && idsB.length >= 2);
	for (const idA of idsA) assert.ok(!idsB.includes(idA), 'duplicate mount element ID: ' + idA);
	mA.unmount();
	mB.unmount();

	assert.equal(stand.win.Fss4DualstackPage.unmount(), true);
	assert.equal(stand.win.history.pushState, origPush, 'unmount() must restore original history.pushState');
	assert.equal(stand.win.history.replaceState, origReplace, 'unmount() must restore original history.replaceState');

	/* 5. Real Schema 1 hydration: fss_data_schema === '1' precedence, legacy SS without type, ssconf_basic__identity_* & _dialer_proxy_*! */
	const s1Box = makeRealAspSandbox({
		navEnabled: true,
		hash: '#rules',
		rules: [{id: 'r_s1', enabled: '1', source: 'builtin', preset: 'netflix', target_node_id: '2', target_node_identity: 's1_u2', ipv6_mode: 'inherit'}],
	});
	s1Box.win.db_ss.fss_data_schema = '1';
	s1Box.win.db_ss.ssconf_basic_node = '1';
	s1Box.win.db_ss.ss_basic_proxy_ipv6_outbound = 'follow';
	s1Box.win.db_ss.ss_basic_proxy_ipv6_node = '';
	s1Box.win.db_ss.ss_basic_proxy_ipv6_node_identity = '';
	s1Box.win.db_ss.ssconf_basic_name_1 = 'Legacy-SS-NoType';
	s1Box.win.db_ss.ssconf_basic_server_1 = 'legacy.secret.invalid';
	s1Box.win.db_ss.ssconf_basic__identity_1 = 's1_u1';
	s1Box.win.db_ss.ssconf_basic_ss_obfs_1 = 'http';
	s1Box.win.db_ss.ssconf_basic_name_2 = 'Schema1-Xray';
	s1Box.win.db_ss.ssconf_basic_type_2 = '4';
	s1Box.win.db_ss.ssconf_basic__identity_2 = 's1_u2';
	s1Box.win.db_ss.ssconf_basic__dialer_proxy_2 = '1';
	s1Box.win.db_ss.ssconf_basic__dialer_proxy_identity_2 = 's1_u1';
	s1Box.win.db_fss = {
		fss_data_schema: '2',
		fss_node_current: '99',
		fss_node_current_identity: 'ghost99',
		fss_node_order: '99',
		fss_node_99: Buffer.from(JSON.stringify({name: 'Ghost-Schema2', type: 4, _identity: 'ghost99'})).toString('base64'),
	};
	s1Box.win.Fss4DualstackPage.init({});
	const s1Mgr = s1Box.win.Fss4DualstackPage.getManager();
	const s1Nodes = s1Mgr.getNodes();
	assert.deepEqual(Array.from(s1Nodes).map(n => n.locator), [1, 2], 'Schema 1 must ignore residual fss_node_99');
	assert.equal(s1Nodes[0].name, 'Legacy-SS-NoType', 'Legacy SS without ssconf_basic_type_N must NOT be dropped');
	assert.equal(s1Nodes[0].type, 0);
	assert.equal(s1Nodes[0].identity, 's1_u1');
	assert.equal(s1Nodes[1].dialerRaw, '1');
	assert.ok(!JSON.stringify(s1Nodes).includes('Ghost-Schema2'));
	assert.ok(!JSON.stringify(s1Nodes).includes('legacy.secret.invalid'));
	/* Round 2 Item 6: Schema 1 MUST ignore residual db_fss.fss_node_current_identity (no bogus IDENTITY_MISMATCH!) */
	const s1SysRef = s1Mgr.buildRoutesSnapshot({view: 'draft'}).snapshot.refs.find(r => r.role === 'system');
	assert.equal(s1SysRef.uid, 's1_u1', 'Schema 1 systemRef must resolve to Schema 1 node 1, ignoring residual db_fss.fss_node_current_identity');
	assert.equal(s1SysRef.mismatch, undefined);
	const s1Pre = s1Mgr.precheck();
	assert.equal(s1Pre.canApply, true, 'Schema 1 must ignore residual db_fss.fss_node_current_identity');
	assert.ok(!s1Pre.blockingIssues.some(i => i.code === 'IDENTITY_MISMATCH' && i.path === 'systemRef'));
	/* Inherited front from Schema 1 _dialer_proxy_2 -> node 1! */
	const s1Prev = s1Mgr.openRuleEditor('r_s1', {sourceEntry: 'rules'});
	assert.deepEqual(Array.from(s1Prev.ipv4.chain.path), ['s1_u1', 's1_u2']);
	s1Box.navCtrl.stop();

	/* 6. Cluster 4: Empty Schema 2 store MUST NOT resurrect residual Schema 1 nodes; Schema 2 omitted type defaults to 0 (legacy SS)! */
	const s2EmptyBox = makeRealAspSandbox({navEnabled: true, hash: '#rules', emptyDbus: true});
	s2EmptyBox.win.db_ss = {
		fss_data_schema: '2',
		ss_basic_mode: '7',
		ssconf_basic_name_1: 'Residual-Schema1-Ghost',
		ssconf_basic_type_1: '4',
		ssconf_basic__identity_1: 'ghost_s1',
	};
	s2EmptyBox.win.db_fss = {fss_data_schema: '2', fss_node_order: ''};
	s2EmptyBox.win.Fss4DualstackPage.init({});
	assert.equal(s2EmptyBox.win.Fss4DualstackPage.getManager().getNodes().length, 0,
		'Empty Schema 2 store MUST NOT resurrect residual Schema 1 ssconf_basic_* nodes');
	s2EmptyBox.win.db_fss.fss_node_order = '1';
	s2EmptyBox.win.db_fss.fss_node_1 = JSON.stringify({name: 'LegacyNoTypeS2', _identity: 's2_nt1', server: 's2nt.secret.invalid', password: PW_SECRET});
	s2EmptyBox.win.fss4_dualstack_sync_from_dbus();
	const s2NoTypeNodes = s2EmptyBox.win.Fss4DualstackPage.getManager().getNodes();
	assert.equal(s2NoTypeNodes.length, 1);
	assert.equal(s2NoTypeNodes[0].type, 0, 'Omitted Schema 2 docObj.type MUST default to 0 (legacy SS), NOT 4 (VLESS)');
	assert.ok(!JSON.stringify(s2NoTypeNodes).includes('s2nt.secret.invalid'));
	s2EmptyBox.navCtrl.stop();

	/* 7. Cluster 5 + Round 2 Item 1: Stacked history wrapper safe unwrap & closure invocation after out-of-order unmount! */
	const stackBox = makeRealAspSandbox({navEnabled: false, hash: ''});
	let basePushCalls = 0;
	let baseReplaceCalls = 0;
	const basePush = function(_s, _t, url) { basePushCalls += 1; if (url && String(url).includes('#')) stackBox.win.location.hash = String(url).slice(String(url).indexOf('#')); };
	const baseReplace = function(_s, _t, url) { baseReplaceCalls += 1; if (url && String(url).includes('#')) stackBox.win.location.hash = String(url).slice(String(url).indexOf('#')); };
	stackBox.win.history.pushState = basePush;
	stackBox.win.history.replaceState = baseReplace;
	stackBox.win.Fss4DualstackPage.init({});
	const dsWrappedPush = stackBox.win.history.pushState;
	const outer87Push = function() { return dsWrappedPush.apply(this, arguments); };
	stackBox.win.history.pushState = outer87Push;
	stackBox.win.Fss4DualstackPage.unmount();
	assert.equal(stackBox.win.history.pushState, outer87Push, 'Out-of-order unmount MUST NOT clobber outer stacked history wrapper');
	assert.equal(stackBox.win.history.replaceState, baseReplace, 'Unstacked replaceState still restored cleanly');
	/* Round 2 Item 1: Invoking pushState AFTER out-of-order unmount MUST NOT throw TypeError and MUST invoke basePush without reviving dualstack! */
	stackBox.win.history.pushState({}, '', '#dual');
	assert.equal(basePushCalls, 1, 'Stacked outer wrapper must still forward to captured local origPush');
	assert.equal(stackBox.doc.getElementById('fss4-ds-ipv6').style.display, 'none', 'Unmounted dualstack must NOT revive on post-unmount pushState');
	assert.equal(baseReplaceCalls, 0);

	/* Round 2 Item 2: Custom presets in DBus with secrets are scrubbed before reaching manager & DOM */
	const cpSecBox = makeRealAspSandbox({navEnabled: true, hash: '#rules'});
	cpSecBox.win.db_ss.ss_basic_shunt_custom_presets = Buffer.from(JSON.stringify([
		{id: 'cp_leak', label: 'MyFeed Authorization: Bearer ' + BEARER_SECRET, description: SUB_SECRET, domain_b64: Buffer.from('cp.invalid', 'utf8').toString('base64')},
	]), 'utf8').toString('base64');
	cpSecBox.win.Fss4DualstackPage.init({});
	cpSecBox.win.Fss4DualstackPage.openEditor('r_nf', {sourceEntry: 'custom'});
	const cpRendered = cpSecBox.doc.getElementById('fss4-ds-editor').textContent + JSON.stringify(cpSecBox.win.Fss4DualstackPage.getManager().getViewModel('editor'));
	assert.ok(!cpRendered.includes(BEARER_SECRET), 'Custom preset Bearer secret must not leak into DOM/VM');
	assert.ok(!cpRendered.includes('secpw'), 'Custom preset subscription URL credentials must not leak into DOM/VM');
	cpSecBox.navCtrl.stop();

	const domEdgeBox = makeRealAspSandbox({
		navEnabled: true,
		hash: '#rules',
		rules: [{
			id: 'r_inline', enabled: '1', source: 'custom', preset: '',
			custom_b64: Buffer.from('domain:custom-inline.invalid', 'utf8').toString('base64'),
			target_node_id: '999', dialer_node_id: '888',
			ipv6_mode: 'node', ipv6_node_id: '777', ipv6_dialer_node_id: '666',
		}],
	});
	domEdgeBox.win.db_ss.ss_basic_proxy_ipv6_node = '555';
	domEdgeBox.win.db_ss.ss_basic_proxy_ipv6_node_identity = 'u555_missing';
	domEdgeBox.win.Fss4DualstackPage.init({});
	domEdgeBox.win.Fss4DualstackPage.openEditor('r_inline', {sourceEntry: 'custom'});
	const edgeEd = domEdgeBox.doc.getElementById('fss4-ds-editor');
	const edgeV6 = domEdgeBox.doc.getElementById('fss4-ds-ipv6');
	assert.equal(findField(edgeEd, 'editor_preset').value, '', 'Inline custom_b64 preset stays selected as ""');
	assert.ok(findAll(findField(edgeEd, 'editor_preset'), el => el.getAttribute && el.getAttribute('data-fss4-ds-inline-custom') === '1').length === 1);
	assert.equal(findField(edgeEd, 'ipv4_target').value, '999', 'Dangling IPv4 target option preserved');
	assert.equal(findField(edgeEd, 'ipv4_front').value, '888', 'Dangling IPv4 fixed front preserved (NEVER collapses to inherit!)');
	assert.equal(findField(edgeEd, 'ipv6_target').value, '777', 'Dangling IPv6 target option preserved');
	assert.equal(findField(edgeEd, 'ipv6_front').value, '666', 'Dangling IPv6 fixed front preserved');
	assert.equal(findField(edgeV6, 'ss_basic_proxy_ipv6_node').value, '555', 'Dangling global IPv6 node option preserved');
	assert.ok(findAll(edgeEd, el => el.getAttribute && el.getAttribute('data-fss4-ds-section') === 'editor-blocking-errors').length === 1,
		'Editor blocking errors box must render visibly');
	assert.ok(findAll(edgeV6, el => el.getAttribute && el.getAttribute('data-fss4-ds-section') === 'dual-blocking-issues').length === 1,
		'Dual view precheck blocking issues box must render visibly');
	assert.ok(edgeV6.textContent.includes('REFERENCE_DANGLING') || edgeV6.textContent.includes('IDENTITY_MISMATCH'));

	/* 8. Cluster 6: Co-hosting with #87 (#fss4-shunt-rules-main) inside #fss4-page-shunt-rules avoids duplicating rule rows! */
	const pRulesEdge = domEdgeBox.doc.getElementById('fss4-page-shunt-rules');
	const hostParent = edgeEd.parentNode;
	const fake87 = domEdgeBox.doc.createElement('div');
	fake87.setAttribute('id', 'fss4-shunt-rules-main');
	fake87.appendChild(domEdgeBox.doc.createElement('div'));
	hostParent.appendChild(fake87);
	domEdgeBox.win.Fss4DualstackPage.getHandle('editor').render();
	assert.equal(findAll(edgeEd, el => el.getAttribute && el.getAttribute('data-fss4-ds-cohosted-87') === '1').length, 1);
	assert.equal(findAll(edgeEd, el => el.getAttribute && Boolean(el.getAttribute('data-fss4-ds-rule-id'))).length, 0,
		'When #87 is co-hosted, #fss4-ds-editor hides duplicate rule list rows while keeping unified editor active');
	assert.ok(findAll(edgeEd, el => el.getAttribute && el.getAttribute('data-fss4-ds-section') === 'dualstack-editor').length === 1);
	assert.ok(pRulesEdge);
	domEdgeBox.navCtrl.stop();
}

runPageTests();
process.stdout.write('tests/fss4_page_dualstack.js: all checks passed\n');
